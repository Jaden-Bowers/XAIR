#pragma once
#include "engine.hpp"
#include <set>
namespace xv {
// Materialize a finite family of typed objects. Selectors are immutable
// input words. A selector of zero denotes null. A positive selector names
// one of the objects of the declared type. All links are independent.
inline void bind_heap(Program &p, Function &f, unsigned count, unsigned extent, Id owner = none) {
    require(extent && extent <= 64, "buffer extent must be 1..64");
    bool partial = p.abi.find(":partial") != std::string::npos;
    require(count && count <= 255, "heap size must be 1..255 per type");
    require(f.params <= f.slots.size(), "invalid heap parameter count");
    if (std::none_of(f.slots.begin(), f.slots.begin() + f.params, [](auto &s) { return s.pointer; }))
        return;
    decltype(f.heap_types) models;
    std::map<std::string, std::string> types;
    std::vector<std::string> work;
    // Only the outer frame takes selectors. All calls back to the entry
    // must receive ordinary arguments and share the original object graph.
    std::string inner = "$heap.body." + f.name;
    bool recursive = false;
    for (auto &[name, fn] : p.functions) {
        for (auto &op : fn.code)
            if (op.op == Op::call && op.name == f.name) {
                recursive = true;
                op.name = inner;
            } else if (op.op == Op::function && op.name == f.name) {
                require(partial, "recursive or indirect heap entry");
                op.op = Op::unsupported;
                op.name = "recursive or indirect heap entry";
            }
        for (auto &[type, fields] : fn.heap_types)
            for (auto &[key, s] : fields) {
                auto [it, added] = models[type].emplace(key, s);
                auto &other = it->second;
                require(added ||
                            (other.count == s.count && other.bits == s.bits && other.sign == s.sign &&
                             other.pointer == s.pointer && other.fp == s.fp && other.type == s.type),
                        "conflicting heap layouts");
            }
    }
    if (recursive) {
        auto [it, added] = p.functions.emplace(inner, f);
        require(added, "reserved heap body name");
        it->second.name = inner;
    }
    for (Id j = 0; j < f.params; ++j)
        if (f.slots[j].pointer) {
            auto &s = f.slots[j];
            // A single direct recovery supplies a conditional backing type
            // for a void handle. Ambiguous handles retain opaque identity.
            bool byteInput =
                (s.type == "unsigned char" || s.type == "char" || s.type == "signed char") &&
                p.abi.find(":typed-buffers") != std::string::npos;
            bool recovered = false;
            if (partial && (s.type == "void" || byteInput)) {
                std::string target;
                // Collect candidate views across pointer copies and direct
                // argument forwarding. Conflicting views stay opaque.
                std::set<std::pair<const Function *, Id>> visited;
                std::deque<std::pair<const Function *, Id>> queue{{&f, j}};
                bool conflict = false;
                size_t scanned = 0;
                while (!queue.empty() && !conflict) {
                    auto [body, id] = queue.front();
                    queue.pop_front();
                    if (!visited.emplace(body, id).second)
                        continue;
                    if ((scanned += body->code.size()) > 65536) {
                        conflict = true;
                        break;
                    }
                    for (const auto &op : body->code) {
                        if (op.op == Op::view && op.a == id) {
                            if (!target.empty() && target != op.name) {
                                conflict = true;
                                break;
                            }
                            target = op.name;
                        }
                        if (op.op == Op::copy && op.a == id && op.dst != none &&
                            body->slots.at(op.dst).pointer)
                            queue.emplace_back(body, op.dst);
                        if (op.op != Op::call || !p.functions.count(op.name))
                            continue;
                        auto &callee = p.functions.at(op.name);
                        for (Id k = 0; k < op.args.size() && k < callee.params; ++k)
                            if (op.args[k] == id && callee.slots.at(k).pointer)
                                queue.emplace_back(&callee, k);
                    }
                }
                if (conflict)
                    target.clear();
                if (!target.empty() && models.count(target) &&
                    (!byteInput ||
                     (models.at(target).count("") && models.at(target).at("").bits >= 8))) {
                    recovered = true;
                    s.type = target;
                    p.abi += ":view(" + s.name + "=" + target + ")";
                } else if (!byteInput && extent > 1 &&
                           std::any_of(f.code.begin(), f.code.end(), [&](auto &op) {
                               return (op.op == Op::offset && op.a == j && op.imm == 1) ||
                                      (op.op == Op::call &&
                                       (op.name == "@memcpy" || op.name == "@memmove" ||
                                        op.name == "@memset" || op.name == "@memcmp" ||
                                        op.name == "@memchr") &&
                                       std::find(op.args.begin(), op.args.end(), j) != op.args.end());
                           })) {
                    s.type = "unsigned char";
                    models[s.type][""] = {"", 8, false, 1, false, false, s.type};
                    p.abi += ":view(" + s.name + "=unsigned char)";
                }
            }
            if (!recovered && f.pointees.count(j))
                models[s.type][""] = f.pointees.at(j);
            if (f.object_inputs.count(j) || partial)
                models.try_emplace(s.type);
            require(!s.type.empty() && models.count(s.type), "unknown heap element type");
            if (types.emplace(s.type, s.name).second)
                work.push_back(s.type);
        }
    if (types.empty())
        return;
    // Follow only accessed fields. Intern each type once, including cycles.
    for (size_t i = 0; i < work.size(); ++i) {
        auto &fields = models.at(work[i]);
        require(!fields.count("") || fields.size() == 1, "mixed heap type");
        for (auto &[key, s] : fields)
            if (s.pointer) {
                if (partial)
                    models.try_emplace(s.type);
                require(models.count(s.type), "missing heap pool for " + s.type);
                if (types.emplace(s.type, "$pool" + std::to_string(work.size())).second)
                    work.push_back(s.type);
            }
    }
    struct Binding {
        Id selector, old;
        std::string type;
        Slot link;
    };
    std::vector<Binding> pending;
    std::vector<Slot> inputs;
    std::vector<Id> map(f.slots.size(), none);
    auto input = [&](Slot s) {
        require(inputs.size() < 512, "heap input budget");
        inputs.push_back(std::move(s));
        return Id(inputs.size() - 1);
    };
    for (Id j = 0; j < f.params; ++j) {
        auto &s = f.slots[j];
        if (s.pointer) {
            pending.push_back({input({s.name + ".ref", 8}), j, s.type, {}});
        } else
            map[j] = input(s);
    }
    struct Object {
        std::string name, type;
        std::map<std::string, Id> members, links;
        std::map<std::string, std::vector<Id>> arrays;
        Id scalar = none;
        std::vector<Id> elements;
    };
    std::vector<Object> objects;
    for (auto &[type, prefix] : types)
        for (unsigned i = 1; i <= count; ++i) {
            Object obj;
            obj.type = type;
            obj.name = prefix + "[" + std::to_string(i) + "]";
            auto &fields = models.at(type);
            if (fields.count("")) {
                auto cell = fields.at("");
                cell.name = obj.name;
                if (extent == 1)
                    obj.scalar = input(cell);
                else
                    for (unsigned j = 0; j < extent; ++j) {
                        cell.name = obj.name + "[" + std::to_string(j) + "]";
                        obj.elements.push_back(input(cell));
                    }
            } else {
                for (auto &[key, original] : fields) {
                    auto s = original;
                    s.name = obj.name + original.name;
                    if (s.pointer) {
                        require(types.count(s.type), "missing heap pool for " + s.type);
                        obj.links[key] = pending.size();
                        pending.push_back({input({s.name + ".ref", 8}), none, s.type, s});
                    } else if (s.count > 1) {
                        auto name = s.name;
                        auto length = s.count;
                        s.count = 1;
                        for (Id k = 0; k < length; ++k) {
                            s.name = name + "[" + std::to_string(k) + "]";
                            obj.arrays[key].push_back(input(s));
                        }
                    } else
                        obj.members[key] = input(s);
                }
            }
            objects.push_back(std::move(obj));
        }
    f.params = inputs.size();
    for (Id j = 0; j < f.slots.size(); ++j)
        if (map[j] == none) {
            map[j] = inputs.size();
            inputs.push_back(f.slots[j]);
        }
    f.slots = std::move(inputs);
    for (auto &op : f.code) {
        for (auto *arg : {&op.dst, &op.a, &op.b})
            if (*arg != none)
                *arg = map.at(*arg);
        for (auto &arg : op.args)
            arg = map.at(arg);
    }
    auto old = std::move(f.records);
    f.records.clear();
    for (auto &[owner, members] : old)
        for (auto &[key, id] : members)
            f.records[map.at(owner)][key] = map.at(id);
    std::map<std::string, std::vector<Id>> pools;
    for (auto &binding : pending) {
        if (binding.old != none)
            binding.old = map.at(binding.old);
        else {
            binding.old = f.slots.size();
            f.slots.push_back(binding.link);
        }
    }
    auto entry = f.entry;
    f.entry = f.code.size();
    for (auto &obj : objects) {
        Id root = obj.scalar;
        auto array = [&](const std::vector<Id> &elements) {
            auto cell = f.slots.at(elements.front());
            require(cell.bits >= 8, "unsupported buffer element");
            cell.name = "$" + cell.name.substr(0, cell.name.rfind('['));
            cell.count = elements.size();
            Id root = f.slots.size();
            f.slots.push_back(cell);
            auto temp = [&](Slot s) {
                Id j = f.slots.size();
                s.name = "$buf" + std::to_string(j);
                f.slots.push_back(s);
                return j;
            };
            auto emit = [&](Op op, Id dst, Id a, Id b, Word imm = 0) {
                auto &x = f.code.emplace_back();
                x.op = op;
                x.dst = dst;
                x.a = a;
                x.b = b;
                x.imm = imm;
            };
            auto base = temp({"", 64, false, 1, true}), ptr = temp({"", 64, false, 1, true}),
                 index = temp({"", 32});
            emit(Op::address, base, root, none);
            for (unsigned k = 0; k < elements.size(); ++k) {
                emit(Op::constant, index, none, none, k);
                emit(Op::offset, ptr, base, index, cell.bits / 8);
                emit(Op::store, none, ptr, elements[k]);
            }
            return root;
        };
        if (!obj.elements.empty()) {
            root = array(obj.elements);
        } else if (root == none) {
            for (auto &[key, elements] : obj.arrays)
                obj.members[key] = array(elements);
            root = f.slots.size();
            f.slots.push_back({"$" + obj.name, 8, false, 1, false, false, obj.type});
            for (auto &[key, index] : obj.links)
                obj.members[key] = pending.at(index).old;
            f.records[root] = std::move(obj.members);
        }
        pools[obj.type].push_back(root);
    }
    for (auto &binding : pending) {
        auto &op = f.code.emplace_back();
        op.op = Op::choose;
        if (binding.type.rfind("@callback-zero:", 0) == 0)
            op.name = binding.type;
        if (owner != none)
            op.imm = binding.old == map.at(owner) ? 1 : 2;
        op.a = binding.selector;
        op.dst = binding.old;
        op.args = pools.at(binding.type);
    }
    f.code.back().next = entry;
    p.abi += ":typed-heap-" + std::to_string(count);
    if (extent > 1)
        p.abi += ":buffer-" + std::to_string(extent);
}
} // namespace xv
