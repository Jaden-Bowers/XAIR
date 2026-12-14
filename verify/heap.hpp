#pragma once
#include "engine.hpp"
namespace xv {
// Materialize a finite family of typed objects. Selectors are immutable
// input words. A selector of zero denotes null. A positive selector names
// one of the objects of the declared type. All links are independent.
inline void bind_heap(Program &p, Function &f, unsigned count) {
    require(count && count <= 16, "heap size must be 1..16 per type");
    require(f.params <= f.slots.size(), "invalid heap parameter count");
    if (std::none_of(f.slots.begin(), f.slots.begin() + f.params, [](auto &s) { return s.pointer; }))
        return;
    decltype(f.heap_types) models;
    std::map<std::string, std::string> types;
    std::vector<std::string> work;
    for (auto &[name, fn] : p.functions) {
        for (auto &op : fn.code)
            require(op.op != Op::indirect && !(op.op == Op::call && op.name == f.name),
                    "recursive or indirect heap entry");
        for (auto &[type, fields] : fn.heap_types)
            for (auto &[key, s] : fields) {
                auto [it, added] = models[type].emplace(key, s);
                auto &other = it->second;
                require(added ||
                            (other.bits == s.bits && other.sign == s.sign &&
                             other.pointer == s.pointer && other.fp == s.fp && other.type == s.type),
                        "conflicting heap layouts");
            }
    }
    for (Id j = 0; j < f.params; ++j)
        if (f.slots[j].pointer) {
            auto &s = f.slots[j];
            if (f.pointees.count(j))
                models[s.type][""] = f.pointees.at(j);
            if (f.object_inputs.count(j))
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
        require(inputs.size() < 64, "heap input budget");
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
        Id scalar = none;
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
                obj.scalar = input(cell);
            } else {
                for (auto &[key, original] : fields) {
                    auto s = original;
                    s.name = obj.name + original.name;
                    if (s.pointer) {
                        require(types.count(s.type), "missing heap pool for " + s.type);
                        obj.links[key] = pending.size();
                        pending.push_back({input({s.name + ".ref", 8}), none, s.type, s});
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
    for (auto &obj : objects) {
        Id root = obj.scalar;
        if (root == none) {
            root = f.slots.size();
            f.slots.push_back({"$" + obj.name, 8, false, 1, false, false, obj.type});
            for (auto &[key, index] : obj.links)
                obj.members[key] = pending.at(index).old;
            f.records[root] = std::move(obj.members);
        }
        pools[obj.type].push_back(root);
    }
    auto entry = f.entry;
    f.entry = f.code.size();
    for (auto &binding : pending) {
        auto &op = f.code.emplace_back();
        op.op = Op::choose;
        op.a = binding.selector;
        op.dst = binding.old;
        op.args = pools.at(binding.type);
    }
    f.code.back().next = entry;
    p.abi += ":typed-heap-" + std::to_string(count);
}
} // namespace xv
