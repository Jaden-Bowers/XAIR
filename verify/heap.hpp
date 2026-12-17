#pragma once
#include "engine.hpp"
#include <set>
namespace xv {
// Materialize a finite family of typed objects. Selectors are immutable
// input words. A selector of zero denotes null. A positive selector names
// one of the objects of the declared type. All links are independent.
inline void bind_heap(Program &p, Function &f, unsigned count, unsigned extent, Id owner = none,
                      size_t trailing = 0) {
    require(extent && extent <= 64, "buffer extent must be 1..64");
    bool partial = p.abi.find(":partial") != std::string::npos;
    require(count && count <= 255, "heap size must be 1..255 per type");
    require(f.params <= f.slots.size(), "invalid heap parameter count");
    if (std::none_of(f.slots.begin(), f.slots.begin() + f.params, [](auto &s) { return s.pointer; }))
        return;
    decltype(f.heap_types) models;
    std::map<std::string, std::set<Word>> strides;
    bool pointerTags = false;
    std::map<std::string, std::string> types;
    std::vector<std::string> work;
    // Only the outer frame takes selectors. All calls back to the entry
    // must receive ordinary arguments and share the original object graph.
    std::string inner = "$heap.body." + f.name;
    bool recursive = false;
    for (auto &[name, fn] : p.functions) {
        for (auto &op : fn.code)
            if (op.op == Op::call && op.name == "@mutex-destroy") {
                models.try_emplace("pthread_mutex_t");
                if (p.abi.find(":idle-mutex-v1") == std::string::npos)
                    p.abi += ":idle-mutex-v1";
            }
        for (auto &op : fn.code)
            pointerTags |= op.op == Op::call && op.name == "@pointer-tag";
        if (partial && count > 1 && count < 255)
            for (auto &op : fn.code)
                if (op.op == Op::offset && op.a < fn.slots.size() && op.imm)
                    strides[fn.slots[op.a].type].insert(op.imm);
        if (fn.entry < fn.code.size()) {
            auto &tag = fn.code[fn.entry];
            if (tag.op == Op::nop && tag.name.rfind("@callback-body:", 0) == 0)
                p.callbackBodies[tag.name.substr(15)].push_back(name);
        }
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
        // A callee accepting T** supplies a concrete table layout for a
        // void* handle recovered as T**. Require the canonical pointer
        // spelling as well as the pointee metadata, excluding callbacks
        // and differently qualified cells.
        if (partial)
            for (auto &[id, cell] : fn.pointees) {
                auto &type = fn.slots.at(id).type;
                if (cell.pointer && !cell.type.empty() && type == cell.type + " *")
                    models[type].try_emplace("", cell);
            }
    }
    if (recursive) {
        auto [it, added] = p.functions.emplace(inner, f);
        require(added, "reserved heap body name");
        it->second.name = inner;
    }
    // Concrete source callbacks can constrain the backing type of
    // their arguments just like direct calls. Merge all candidate
    // demands and leave conflicting types opaque.
    using Origin = std::pair<const Function *, Id>;
    std::map<std::string, std::set<std::string>> addressed;
    std::map<Origin, std::string> localMembers;
    std::map<std::string, std::vector<Origin>> memberReads;
    if (partial)
        for (auto &[name, body] : p.functions) {
            for (auto &[obj, layout] : body.records)
                for (auto &[key, id] : layout)
                    if (body.slots.at(id).pointer)
                        localMembers[{&body, id}] = key;
            std::map<Id, std::string> fields;
            std::map<Id, std::string> functions;
            for (auto &op : body.code) {
                if (op.op == Op::function && p.functions.count(op.name))
                    functions.emplace(op.dst, op.name);
                if (op.op == Op::call && p.functions.count(op.name)) {
                    auto &callee = p.functions.at(op.name);
                    for (Id i = 0; i < callee.params && i < op.args.size(); ++i)
                        if (functions.count(op.args[i]) &&
                            callee.slots.at(i).type.rfind("@callback-zero:", 0) == 0)
                            addressed[callee.slots.at(i).type].insert(functions.at(op.args[i]));
                }
                if (op.op == Op::function && p.functions.count(op.name) &&
                    op.dst < body.slots.size() &&
                    body.slots[op.dst].type.rfind("@callback-zero:", 0) == 0)
                    addressed[body.slots[op.dst].type].insert(op.name);
                if (op.op == Op::field)
                    fields.emplace(op.dst, op.name);
                if (op.op == Op::load && fields.count(op.a) && body.slots.at(op.dst).pointer)
                    memberReads[fields.at(op.a)].emplace_back(&body, op.dst);
            }
        }
    auto eachTarget = [&](const Inst &op, auto visit) {
        if (op.op == Op::call && p.functions.count(op.name))
            visit(p.functions.at(op.name));
        if (op.op == Op::indirect && p.callbackBodies.count(op.name))
            for (auto &name : p.callbackBodies.at(op.name))
                visit(p.functions.at(name));
        if (op.op == Op::indirect && addressed.count(op.name) && addressed.at(op.name).size() <= 16)
            for (auto &name : addressed.at(op.name))
                visit(p.functions.at(name));
    };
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
                std::string candidate;
                // Collect candidate views across pointer copies and direct
                // argument forwarding. Conflicting views stay opaque.
                std::set<std::pair<const Function *, Id>> visited;
                std::deque<std::pair<const Function *, Id>> queue{{&f, j}};
                bool conflict = false;
                size_t scanned = 0;
                while (!queue.empty() && !conflict) {
                    auto body = queue.front().first;
                    auto id = queue.front().second;
                    queue.pop_front();
                    if (!visited.emplace(body, id).second)
                        continue;
                    // A callback adapter may forward a void* through a
                    // local record. Match complete layout keys, never
                    // infer a concrete backing type from a name alone.
                    if (auto field = localMembers.find({body, id}); field != localMembers.end())
                        for (auto use : memberReads[field->second])
                            queue.push_back(use);
                    if ((scanned += body->code.size()) > 65536) {
                        conflict = true;
                        break;
                    }
                    for (const auto &op : body->code) {
                        if (op.op == Op::view && op.a == id) {
                            if (!target.empty() && target != op.name) {
                                // Both views may inspect the same byte object.
                                // Preserve signed-char distinctions and never
                                // infer a wider object from a byte access.
                                if ((target == "char" || target == "unsigned char") &&
                                    (op.name == "char" || op.name == "unsigned char")) {
                                    target = "unsigned char";
                                    continue;
                                }
                                // Distinct concrete callbacks may recover a
                                // different type for the same input. Try a
                                // data record before a callback adapter.
                                auto adapter = [&](const std::string &type) {
                                    return models.count(type) && std::any_of(
                                        models.at(type).begin(), models.at(type).end(),
                                        [](auto &entry) {
                                            return entry.second.type.rfind("@callback-zero:", 0) == 0;
                                        });
                                };
                                if (pointerTags && !p.callbackBodies.empty() &&
                                    adapter(target) != adapter(op.name))
                                    candidate = adapter(target) ? op.name : target;
                                // The entry's own cast can precede every
                                // callback. Keep its unique direct view as
                                // a witness candidate when optional callees
                                // disagree. Replay checks every later cast.
                                if (candidate.empty() && body != &f && !p.callbackBodies.empty()) {
                                    std::set<std::string> direct;
                                    for (auto &inst : f.code)
                                        if (inst.op == Op::view && inst.a == j)
                                            direct.insert(inst.name);
                                    if (direct.size() == 1)
                                        candidate = *direct.begin();
                                }
                                conflict = true;
                                break;
                            }
                            target = op.name;
                        }
                        if (op.op == Op::copy && op.a == id && op.dst != none &&
                            body->slots.at(op.dst).pointer)
                            queue.emplace_back(body, op.dst);
                        eachTarget(op, [&](const Function &callee) {
                            for (Id k = 0; k < op.args.size() && k < callee.params; ++k)
                                if (op.args[k] == id && callee.slots.at(k).pointer)
                                    queue.emplace_back(&callee, k);
                        });
                    }
                }
                if (conflict)
                    target = candidate;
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
    // Walk backwards from checked views through pointer copies and direct
    // argument forwarding. Record up to two distinct views per slot. Two
    // already mean conflict, and stopping there bounds recursive call cycles.
    std::map<std::string, std::set<std::string>> fieldViews;
    std::map<std::pair<std::string, Id>, std::string> indexedTypes;
    if (partial) {
        using Node = std::pair<const Function *, Id>;
        std::map<Node, std::vector<Node>> sources;
        std::map<Node, std::string> loads;
        std::map<Node, std::set<std::string>> seen;
        std::deque<std::pair<Node, std::string>> views;
        auto propagate = [&](Node slot, const std::string &type) {
            auto &known = seen[slot];
            if (known.size() < 2 && known.insert(type).second)
                views.emplace_back(slot, type);
        };
        for (const auto &entry : p.functions) {
            auto &body = entry.second;
            std::map<Id, std::string> addresses;
            std::map<Id, Word> constants;
            for (const auto &op : body.code) {
                if (op.op == Op::constant)
                    constants.emplace(op.dst, op.imm);
                else if (op.op == Op::field)
                    addresses.emplace(op.dst, op.name);
                else if (op.op == Op::offset && op.imm == 8 && addresses.count(op.a) &&
                         constants.count(op.b) && constants.at(op.b) < 128)
                    addresses.emplace(op.dst, addresses.at(op.a) + "[" +
                                              std::to_string(constants.at(op.b)) + "]");
                else if (op.op == Op::load && addresses.count(op.a) && body.slots.at(op.dst).pointer)
                    loads.emplace(Node{&body, op.dst}, addresses.at(op.a));
                else if (op.op == Op::view)
                    propagate({&body, op.a}, op.name);
                else if (op.op == Op::copy && op.dst != none && body.slots.at(op.dst).pointer)
                    sources[{&body, op.dst}].emplace_back(&body, op.a);
                else
                    eachTarget(op, [&](const Function &callee) {
                        for (Id k = 0; k < op.args.size() && k < callee.params; ++k)
                            if (callee.slots.at(k).pointer)
                                sources[{&callee, k}].emplace_back(&body, op.args[k]);
                    });
            }
        }
        while (!views.empty()) {
            auto [slot, type] = std::move(views.front());
            views.pop_front();
            if (auto src = loads.find(slot); src != loads.end())
                fieldViews[src->second].insert(type);
            if (auto prev = sources.find(slot); prev != sources.end())
                for (auto from : prev->second)
                    propagate(from, type);
        }
    }
    // Follow only accessed fields. Intern each type once, including cycles.
    for (size_t i = 0; i < work.size(); ++i) {
        auto &fields = models.at(work[i]);
        require(!fields.count("") || fields.size() == 1, "mixed heap type");
        for (auto &[key, s] : fields)
            if (s.pointer) {
                // Each constant index in a heterogeneous pointer table can
                // select a different pool. Leave the array storage void*.
                if (partial && s.type == "void" && s.count > 1)
                    for (Id k = 0; k < s.count; ++k) {
                        auto index = key + "[" + std::to_string(k) + "]";
                        auto use = fieldViews.find(index);
                        if (use == fieldViews.end() || use->second.size() != 1)
                            continue;
                        const auto &target = *use->second.begin();
                        if (target == "void" || !models.count(target) || models.at(target).empty())
                            continue;
                        indexedTypes[{key, k}] = target;
                        p.abi += ":field-view(" + index + "=" + target + ")";
                        if (types.emplace(target, "$pool" + std::to_string(work.size())).second)
                            work.push_back(target);
                    }
                auto views = fieldViews.find(key);
                if (s.type == "void" && s.count == 1 && views != fieldViews.end() &&
                    views->second.size() == 1) {
                    const auto &target = *views->second.begin();
                    if (target != "void" && models.count(target) && !models.at(target).empty()) {
                        s.type = target;
                        p.abi += ":field-view(" + key + "=" + target + ")";
                    }
                }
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
        Word factor = 0;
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
        std::map<std::string, std::vector<Id>> pointerArrays;
        Id scalar = none;
        std::vector<Id> elements;
    };
    std::vector<Object> objects;
    // Preserve the original interface whenever it fits. For large closures
    // retain every object and field, packing independent nested links as
    // digits in base (count+1). Entry selectors remain separate for ranges
    // and ownership. Seven digits fit even at 255 objects per type.
    // Preserve the full extent of large inline character buffers. Only
    // supply input bytes up to the requested buffer bound. The remaining
    // bytes start undefined, so a missing terminator cannot be invented.
    std::map<std::pair<std::string, std::string>, Id> fullSize;
    if (partial)
        for (auto &[type, prefix] : types)
            for (auto &[key, field] : models.at(type))
                if (!key.empty() && field.count > 128 && field.bits == 8 && !field.pointer &&
                    (field.type == "char" || field.type == "unsigned char" || field.type == "signed char")) {
                    fullSize[{type, key}] = field.count;
                    field.count = extent;
                }
    if (!fullSize.empty())
        p.abi += ":bounded-chars-v1";
    size_t words = inputs.size() + trailing, links = 0;
    for (const auto &[type, prefix] : types)
        for (const auto &[key, field] : models.at(type)) {
            size_t n = size_t(count) * (key.empty() ? extent : field.count);
            words += n;
            if (field.pointer && field.type.rfind("@callback-zero:", 0) != 0)
                links += n;
        }
    // A closure can reference thousands of numeric cells through cold
    // helpers. In partial mode defer whole large fields only if even
    // packing all data links cannot fit the input budget. A missing field
    // stops replay and symbolic specialization on access. Never substitute
    // zeros, shorten an array or omit the previously supported <=64 fields.
    if (partial && words - links + (links + 6) / 7 > 512) {
        for (const auto &[type, prefix] : types) {
            auto &fields = models.at(type);
            for (auto it = fields.begin(); it != fields.end();) {
                const auto &field = it->second;
                if (!it->first.empty() && !field.pointer && field.count > 64 &&
                    words - links + (links + 6) / 7 > 512) {
                    p.abi += ":deferred-array(" + it->first + ")";
                    words -= size_t(count) * field.count;
                    it = fields.erase(it);
                } else
                    ++it;
            }
        }
    }
    const bool compact = words > 512;
    Id group = none;
    Word factor = 1;
    unsigned digits = 0;
    auto link = [&](const Slot &s, const std::string &pool) {
        if (!compact || pool.rfind("@callback-zero:", 0) == 0) {
            pending.push_back({input({s.name + ".ref", 8}), none, pool, s});
            return;
        }
        if (group == none || digits == 7) {
            group = input({"$links[" + std::to_string(inputs.size()) + "]", 64});
            factor = 1;
            digits = 0;
        }
        pending.push_back({group, none, pool, s, factor});
        factor *= count + 1;
        ++digits;
    };
    if (compact)
        p.abi += ":packed-links-v1";
    for (auto &[type, prefix] : types)
        for (unsigned i = 1; i <= count; ++i) {
            Object obj;
            obj.type = type;
            obj.name = prefix + "[" + std::to_string(i) + "]";
            auto pointerArray = [&](const std::string &key, Slot s, unsigned length) {
                auto name = s.name;
                s.count = 1;
                for (unsigned k = 0; k < length; ++k) {
                    s.name = name + "[" + std::to_string(k) + "]";
                    obj.pointerArrays[key].push_back(Id(pending.size()));
                    auto found = indexedTypes.find({key, k});
                    const auto &pool = found == indexedTypes.end() ? s.type : found->second;
                    link(s, pool);
                }
            };
            auto &fields = models.at(type);
            if (fields.count("")) {
                auto cell = fields.at("");
                cell.name = obj.name;
                if (cell.pointer)
                    pointerArray("", cell, extent);
                else if (extent == 1)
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
                    if (s.pointer && s.count > 1) {
                        pointerArray(key, s, s.count);
                    } else if (s.pointer) {
                        require(types.count(s.type), "missing heap pool for " + s.type);
                        obj.links[key] = pending.size();
                        link(s, s.type);
                    } else if (s.count > 1 || fullSize.count({obj.type, key})) {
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
    // An argument of a whole-field copy may point into a distinct
    // instance of the same record. Keep the scalar buffers unchanged
    // and append only exact, declared array members as extra choices.
    std::map<std::string, std::pair<std::string, std::string>> aliases;
    if (partial && extent > 1 && count < 255 && !compact) {
        std::set<std::string> scalarRoots;
        for (Id j = 0; j < f.params; ++j) {
            const auto &slot = f.slots[j];
            if (slot.pointer && models.at(slot.type).count("") &&
                !models.at(slot.type).at("").pointer)
                scalarRoots.insert(slot.type);
        }
        for (const auto &[name, body] : p.functions) {
            std::map<Id, std::string> fields;
            std::map<Id, Word> lengths;
            for (auto &op : body.code) {
                if (op.op == Op::constant)
                    lengths[op.dst] = op.imm;
                if (op.op == Op::field)
                    fields[op.dst] = op.name;
                if (op.op != Op::call || op.name != "@memcpy" || op.args.size() != 3 ||
                    !lengths.count(op.args[2]))
                    continue;
                for (unsigned i : {0u, 1u}) {
                    auto arg = op.args[i];
                    auto member = fields.find(op.args[1 - i]);
                    if (member == fields.end() || arg >= body.params)
                        continue;
                    const auto &type = body.slots.at(arg).type;
                    if (aliases.count(type) || !scalarRoots.count(type))
                        continue;
                    for (auto &[record, layout] : body.heap_types) {
                        if (!layout.count(member->second))
                            continue;
                        auto cell = layout.at(member->second);
                        if (cell.type != type || cell.pointer || cell.count <= extent ||
                            cell.count > 128 || cell.bits < 8 || cell.bits % 8 ||
                            lengths.at(op.args[2]) != cell.count * (cell.bits / 8))
                            continue;
                        if (!types.count(record)) {
                            if (inputs.size() + trailing + cell.count > 512)
                                continue;
                            Object obj;
                            obj.type = record;
                            obj.name = "$member" + std::to_string(objects.size()) + "[1]";
                            auto length = cell.count;
                            cell.count = 1;
                            auto prefix = obj.name + cell.name;
                            for (Id k = 0; k < length; ++k) {
                                cell.name = prefix + "[" + std::to_string(k) + "]";
                                obj.arrays[member->second].push_back(input(cell));
                            }
                            objects.push_back(std::move(obj));
                        }
                        aliases[type] = {record, member->second};
                        p.abi += ":member-alias(" + member->second + ")";
                        break;
                    }
                }
            }
        }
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
    bool recordArray = false;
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
    std::vector<Inst> initPointers;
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
                auto &x = (cell.pointer ? initPointers : f.code).emplace_back();
                if (op == Op::store && cell.pointer)
                    x.name = "@input-table";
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
        for (auto &[key, indices] : obj.pointerArrays) {
            std::vector<Id> elements;
            for (auto i : indices)
                elements.push_back(pending.at(i).old);
            if (key.empty())
                root = array(elements);
            else
                obj.members[key] = array(elements);
        }
        if (!obj.elements.empty()) {
            root = array(obj.elements);
        } else if (root == none) {
            for (auto &[key, elements] : obj.arrays) {
                obj.members[key] = array(elements);
                if (auto it = fullSize.find({obj.type, key}); it != fullSize.end())
                    f.slots.at(obj.members.at(key)).count = it->second;
            }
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
        op.imm |= binding.factor << 2;
        op.a = binding.selector;
        op.dst = binding.old;
        op.args = pools.at(binding.type);
        if (pointerTags && !compact && count < 255 && binding.type == "void" &&
            models.at(binding.type).empty()) {
            // A small integer converted to void* is an opaque token,
            // never an address into a caller allocation.
            op.name = "@opaque-tag";
            auto placeholder = op.args.back();
            op.args.push_back(placeholder);
        }
        // Group an existing pool into one contiguous array. Keep the
        // original independent-object selectors and their numbering.
        if (!compact && op.name.empty() && strides.count(binding.type) &&
            op.args.size() == count && f.records.count(op.args.front())) {
            auto &layout = f.records.at(op.args.front());
            for (Word step : strides.at(binding.type))
                if (!layout.empty() && step <= UINT32_MAX && layout.begin()->first.rfind(
                        binding.type + "@" + std::to_string(step * 8) + ":", 0) == 0) {
                    auto first = op.args.front();
                    op.args.push_back(first);
                    recordArray = true;
                    break;
                }
        }
        if (auto it = aliases.find(binding.type); it != aliases.end() &&
            f.slots[op.a].name.find('[') == std::string::npos) {
            const auto &[record, key] = it->second;
            for (auto root : pools.at(record))
                if (f.records.at(root).count(key)) {
                    op.args.push_back(f.records.at(root).at(key));
                    break;
                }
        }
        if (auto it = p.callbackBodies.find(op.name); it != p.callbackBodies.end()) {
            require(op.args.size() + it->second.size() <= 255, "callback selector budget");
            auto placeholder = op.args.front();
            op.args.insert(op.args.end(), it->second.size(), placeholder);
        }
    }
    // Build the arrays only after all selectors have been resolved. This
    // permits cycles, shared pointees and independently null elements.
    f.code.insert(f.code.end(), initPointers.begin(), initPointers.end());
    f.code.back().next = entry;
    if (recordArray)
        p.abi += ":record-array-v1";
    if (pointerTags)
        p.abi += ":pointer-tag-v1";
    p.abi += ":typed-heap-" + std::to_string(count);
    if (extent > 1)
        p.abi += ":buffer-" + std::to_string(extent);
}
} // namespace xv
