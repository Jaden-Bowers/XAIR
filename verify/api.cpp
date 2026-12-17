#include "engine.hpp"
#include "heap.hpp"
#include "numeric.hpp"
#include "horn_program.hpp"
#include <atomic>
#include <charconv>
#include <cstdio>
#include <memory>
#include <set>
#include <sstream>
namespace xv {
namespace {
// A solver context is short lived. Concurrent sessions share a process
// quota so independent callers cannot accumulate unbounded live contexts.
struct SolverSlot {
    inline static std::atomic<unsigned> active{0};
    SolverSlot() {
        if (active.fetch_add(1) >= 4) {
            --active;
            throw std::runtime_error("solver concurrency budget");
        }
    }
    ~SolverSlot() { --active; }
};
std::string str(const char *p) {
    require(p && *p, "empty identifier");
    std::string name(p);
    require(name.size() <= 4096, "identifier too long");
    return name;
}
Id numeric(const std::string &s, size_t bound) {
    Id x = none;
    auto end = s.data() + s.size();
    auto parsed = std::from_chars(s.data() + 1, end, x);
    require(parsed.ec == std::errc{} && parsed.ptr == end && x < bound, "invalid index");
    return x;
}
Id slot(const Function &f, const char *p) {
    auto s = str(p);
    if (s[0] == '#')
        return numeric(s, f.slots.size());
    Id id = none;
    for (Id k = 0; k < f.slots.size(); ++k)
        if (f.slots[k].name == s) {
            require(id == none, "ambiguous slot " + s);
            id = k;
        }
    require(id != none, "missing slot " + s);
    return id;
}
Id location(const Function &f, const char *p) {
    auto s = str(p);
    if (s[0] == '#')
        return numeric(s, f.code.size());
    Id id = none;
    for (Id k = 0; k < f.code.size(); ++k)
        if (s == "$return" ? f.code[k].op == Op::ret : f.code[k].label == s) {
            require(id == none, "ambiguous operation " + s);
            id = k;
        }
    require(id != none, "missing operation " + s);
    return id;
}
Predicate predicate(const Function &f, Id pc, const xv_predicate &q) {
    auto id = str(q.slot) == "$result" && f.code.at(pc).op == Op::ret ? f.code[pc].a : slot(f, q.slot);
    auto &v = f.slots.at(id);
    if (v.pointer) {
        require(q.comparison == XV_EQ || q.comparison == XV_NE, "pointer predicates require eq or ne");
        bool known = q.value == 0;
        for (auto &i : f.code)
            if (i.op == Op::choose)
                for (auto obj : i.args)
                    known |= q.value == Word(obj) + 1;
        require(known, "unknown pointer object ID");
        return {id, Cmp(q.comparison), q.value};
    }
    require(!f.records.count(id) && !v.pointer && v.count == 1 && q.value <= mask(v.bits) &&
                unsigned(q.comparison) <= XV_GE,
            "invalid scalar predicate");
    return {id, Cmp(q.comparison), q.value};
}
const char *operation(Op op) {
    static const char *names[] = {
        "nop",    "constant", "copy",        "cast",    "add",    "sub",   "mul",   "div",
        "rem",    "shl",      "shr",         "and",     "or",     "xor",   "eq",    "ne",
        "lt",     "le",       "gt",          "ge",      "neg",    "bnot",  "lnot",  "branch",
        "return", "call",     "indirect",    "address", "offset", "load",  "store", "function",
        "begin",  "end",      "unsupported", "field",   "view",   "choose"};
    return names[unsigned(op)];
}
// Explicit, narrower domain. Reuse parameter cells as the actual backing
// storage and append a binding prologue to preserve every original PC.
Program bindObjects(Program p, const xv_config &cfg) {
    auto &f = p.functions.at(cfg.entry);
    // Project helper accesses through &owner.member onto the same flattened
    // keys used by owner.member.field, including nested chains.
    for (unsigned depth = 0; depth <= 12; ++depth) {
        bool added = false;
        for (auto &[name, fn] : p.functions)
            for (auto &op : fn.code) {
                if (op.op != Op::field || op.name.rfind("@sub:", 0))
                    continue;
                auto &parent = fn.slots.at(op.a).type;
                auto &child = fn.slots.at(op.dst).type;
                if (parent.empty() || child.empty())
                    continue;
                require(parent != child, "recursive inline record");
                for (auto &[helper, body] : p.functions) {
                    auto layout = body.heap_types.find(child);
                    if (layout == body.heap_types.end())
                        continue;
                    auto &fields = fn.heap_types[parent];
                    for (auto &[key, member] : layout->second) {
                        if (key.empty())
                            continue;
                        auto [it, fresh] = fields.emplace(op.name.substr(5) + key, member);
                        if (fresh) {
                            it->second.name = "." + op.name.substr(5) + member.name;
                            added = true;
                        }
                        require(fields.size() <= 4096, "nested field budget");
                    }
                }
            }
        if (!added)
            break;
        require(depth < 12, "nested record depth");
    }
    require(!cfg.buffer_elements || cfg.heap_objects, "buffers require heap mode");
    require(!cfg.owned_parameter || cfg.heap_objects, "ownership requires heap mode");
    if (cfg.heap_objects)
        require(!cfg.distinct_objects && !cfg.alias_count, "use one pointer input model");
    require(!cfg.alias_count || (cfg.distinct_objects && cfg.aliases && cfg.alias_count <= f.params),
            "invalid alias configuration");
    std::map<Id, Id> aliases;
    for (size_t j = 0; j < cfg.alias_count; ++j) {
        auto a = slot(f, cfg.aliases[j].parameter), b = slot(f, cfg.aliases[j].owner);
        require(a != b && f.object_inputs.count(a) && f.object_inputs.count(b) &&
                    aliases.emplace(a, b).second,
                "invalid record alias");
        auto &left = f.object_inputs.at(a), &right = f.object_inputs.at(b);
        require(!left.empty() && left.size() == right.size(), "incompatible record aliases");
        for (auto &[key, s] : left)
            require(right.count(key), "incompatible field layouts");
    }
    for (auto &[a, b] : aliases)
        require(!aliases.count(b), "alias chains are unsupported");
    if (cfg.distinct_objects && !f.object_inputs.empty()) {
        std::unordered_set<std::string> used;
        for (auto &[name, fn] : p.functions)
            for (auto &op : fn.code) {
                require(op.op != Op::indirect && !(op.op == Op::call && op.name == f.name),
                        "object-bound entry cannot be called recursively");
                if (op.op == Op::field)
                    used.insert(op.name);
            }
        std::vector<Slot> params;
        std::vector<Id> map(f.slots.size(), none);
        decltype(f.records) fields;
        for (Id j = 0; j < f.params; ++j) {
            if (!f.slots[j].pointer) {
                map[j] = params.size();
                params.push_back(f.slots[j]);
                continue;
            }
            require(f.object_inputs.count(j), "unsupported pointer binding");
            if (aliases.count(j))
                continue;
            for (auto &[key, s] : f.object_inputs.at(j))
                if (used.count(key)) {
                    fields[j][key] = s.pointer ? none : Id(params.size());
                    if (!s.pointer)
                        params.push_back(s);
                }
            require(fields.count(j), "no modeled fields for object input");
        }
        require(params.size() <= 64, "object input budget");
        f.params = params.size();
        for (Id j = 0; j < f.slots.size(); ++j)
            if (map[j] == none) {
                map[j] = params.size();
                params.push_back(f.slots[j]);
            }
        f.slots = std::move(params);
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
        Id entry = f.entry;
        f.entry = f.code.size();
        for (auto &[param, members] : fields) {
            for (auto &[key, id] : members)
                if (id == none) {
                    id = f.slots.size();
                    f.slots.push_back(f.object_inputs.at(param).at(key));
                    auto &zero = f.code.emplace_back();
                    zero.op = Op::constant;
                    zero.dst = id;
                }
            Id root = f.slots.size();
            f.slots.push_back({"$object" + std::to_string(param), 8});
            f.slots.back().type = f.slots.at(map.at(param)).type;
            f.records[root] = std::move(members);
            auto &i = f.code.emplace_back();
            i.op = Op::address;
            i.dst = map.at(param);
            i.a = root;
        }
        for (auto &[alias, owner] : aliases) {
            auto &i = f.code.emplace_back();
            i.op = Op::copy;
            i.dst = map.at(alias);
            i.a = map.at(owner);
        }
        f.code.back().next = entry;
        p.abi += ":nonnull-records:null-pointer-fields";
        for (auto &[alias, owner] : aliases)
            p.abi += ":alias(" + std::to_string(alias) + "," + std::to_string(owner) + ")";
    }
    std::map<std::string, Slot> globals;
    bool callbackState = false;
    auto addState = [&](const std::string &name, const Slot &s) {
        callbackState |= s.pointer && s.type.rfind("@callback-zero:", 0) == 0;
        require(s.count && s.count <= 128 && s.bits && s.bits <= 64, "invalid state input");
        for (Id i = 0; i < s.count; ++i) {
            auto key = stateElement(name, s.count, i);
            auto [it, added] = globals.emplace(key,
                Slot{key, s.pointer ? 1u : s.bits, false, 1, false, false, s.type});
            require(added || (it->second.bits == (s.pointer ? 1u : s.bits) &&
                              it->second.type == s.type), "conflicting state layout");
            require(globals.size() <= 512, "state input budget");
        }
    };
    std::map<std::string, std::string> owners;
    std::map<std::string, Word> extents;
    for (const auto &[name, fn] : p.functions)
        for (const auto &op : fn.code) {
            if (op.op != Op::call)
                continue;
            if (op.name.rfind("@environment:", 0) == 0) {
                globals.emplace(op.name, Slot{op.name, 1});
                if (p.abi.find(":environment-v1") == std::string::npos)
                    p.abi += ":environment-v1";
            }
            if (op.name.rfind("@array-state:", 0) == 0 || op.name.rfind("@opaque:", 0) == 0) {
                auto &type = fn.slots.at(op.dst).type;
                auto [it, added] = owners.emplace(op.name, type);
                require(added || it->second == type, "conflicting global type");
                if (op.name.rfind("@array-state:", 0) == 0) {
                    require(op.imm >> 8 && (op.imm >> 8) <= 64, "invalid state extent");
                    auto [prior, fresh] = extents.emplace(op.name, op.imm);
                    require(fresh || prior->second == op.imm, "conflicting state extent");
                    addState(op.name, {"", unsigned(op.imm & 255), false, Id(op.imm >> 8),
                                      false, false, type});
                }
            }
        }
    for (auto &[id, fn] : p.functions)
        for (auto &op : fn.code) {
            if (op.op != Op::nop || op.name.rfind("@record-link:", 0) != 0)
                continue;
            auto split = op.name.find('|'), last = op.name.find('|', split + 1);
            require(split != std::string::npos && last != std::string::npos, "bad state link");
            auto key = op.name.substr(13, split - 13);
            auto name = op.name.substr(split + 1, last - split - 1);
            auto type = op.name.substr(last + 1);
            auto [link, fresh] = p.stateLinks.emplace(key, std::make_pair(name, type));
            require(fresh || link->second == std::make_pair(name, type), "conflicting state link");
            auto [it, added] = owners.emplace(name, type);
            require(added || it->second == type, "conflicting target type");
        }
    for (auto &[name, type] : owners) {
        if (name.rfind("@opaque:", 0) != 0)
            continue;
        for (auto &[id, fn] : p.functions) {
            auto layout = fn.heap_types.find(type);
            if (layout == fn.heap_types.end())
                continue;
            for (auto &[key, field] : layout->second) {
                if (key.empty() || field.name.empty() || field.bits < 8 || field.count > 128)
                    continue;
                auto [it, added] = p.stateFields[name].emplace(key, field);
                require(added || (it->second.count == field.count && it->second.type == field.type &&
                                  it->second.bits == field.bits && it->second.pointer == field.pointer),
                        "conflicting global field type");
                if (added)
                    addState(stateMember(name, field), field);
            }
        }
    }
    for (auto &[name, fn] : p.functions)
        for (auto &op : fn.code)
            if (op.op == Op::call && (op.name.rfind("@state:", 0) == 0 ||
                                      op.name.rfind("@pointer-state:", 0) == 0)) {
                auto &type = fn.slots.at(op.dst).type;
                auto [it, added] = globals.emplace(
                    op.name, Slot{op.name, unsigned(op.imm), false, 1, false, false, type});
                require(added || (it->second.bits == op.imm && it->second.type == type),
                        "conflicting global input types");
            }
    if (callbackState)
        p.abi += ":global-callback-zero-v1";
    bool allocation = false;
    for (auto &[name, fn] : p.functions)
        for (auto &i : fn.code)
            if (i.op == Op::call && (i.name == "@malloc" || i.name == "@zero" || i.name == "@dup" ||
                                     i.name == "@calloc" || i.name == "@realloc"))
                allocation = true;
    // Reserve the exact number of trailing state words before choosing
    // the heap encoding. Keep those state inputs in their original order.
    if (cfg.heap_objects) {
        Id owner = cfg.owned_parameter ? slot(f, cfg.owned_parameter) : none;
        require(owner == none || (owner < f.params && f.slots.at(owner).pointer), "invalid owner");
        bind_heap(p, f, cfg.heap_objects, cfg.buffer_elements ? cfg.buffer_elements : 1, owner,
                  globals.size() + size_t(allocation));
    }
    if (allocation || !globals.empty()) {
        // Allocation choices are witness inputs, including calls in helpers.
        auto at = f.params;
        require(at <= f.slots.size(), "invalid allocator parameters");
        std::vector<Slot> extra;
        for (auto &[key, s] : globals) {
            if (key.rfind("@pointer-state:@opaque:", 0) == 0 && p.callbackBodies.count(s.type))
                s.bits = 8;
            extra.push_back(s);
        }
        if (allocation)
            extra.push_back({"$alloc_fail", 32});
        f.slots.insert(f.slots.begin() + at, extra.begin(), extra.end());
        f.params += extra.size();
        auto remap = [&](Id id) { return id == none || id < at ? id : id + Id(extra.size()); };
        for (auto &i : f.code) {
            for (auto *id : {&i.a, &i.b, &i.dst})
                *id = remap(*id);
            for (auto &id : i.args)
                id = remap(id);
        }
        auto records = std::move(f.records);
        f.records.clear();
        for (auto &[owner, fields] : records) {
            auto &dest = f.records[remap(owner)];
            for (auto &[key, id] : fields)
                dest[key] = remap(id);
        }
        if (allocation)
            p.abi += ":allocation-mask32";
    }
    for (auto &[name, fn] : p.functions)
        fn.object_inputs.clear();
    for (auto &[name, fn] : p.functions) {
        fn.pointees.clear();
        if (!allocation)
            fn.heap_types.clear();
    }
    return p;
}
} // namespace
Session::Session(Program p, const xv_config &cfg)
    : program(bindObjects(std::move(p), cfg)), fn(program.functions.at(cfg.entry)),
      cache(program, cfg.cache_dir) {
    size_t max = cfg.max_ir_bytes ? cfg.max_ir_bytes : 64u * 1024 * 1024;
    for (auto &[key, f] : program.functions) {
        require(key == f.name && f.params <= f.slots.size() && f.entry < f.code.size(),
                "invalid function " + key);
        bytes += sizeof(Function) + key.size() + f.name.size() + sizeof(Inst) * f.code.capacity() +
                 sizeof(Slot) * f.slots.capacity();
        for (auto &v : f.slots) {
            require(v.bits && v.bits <= 64 && v.count && (!v.pointer || v.bits == 64), "invalid slot");
            bytes += v.name.size() + v.type.size();
            require(!v.fp || (!v.pointer && (v.bits == 32 || v.bits == 64)), "invalid floating type");
        }
        for (auto &[owner, members] : f.records)
            for (auto &[key, id] : members)
                bytes += sizeof(key) + sizeof(id) + key.size();
        for (auto &[type, fields] : f.heap_types) {
            bytes += type.size();
            for (auto &[key, v] : fields)
                bytes += key.size() + sizeof(v) + v.name.size() + v.type.size();
        }
        for (auto &op : f.code)
            bytes += op.name.size() + op.label.size() + op.args.capacity() * sizeof(Id);
        require(bytes <= max, "decoded IR budget");
    }
}
void Run::check() {
    auto &q = request;
    auto &f = s.fn;
    result.ir_bytes = s.bytes;
    result.functions = s.program.functions.size();
    require(f.params <= (s.program.abi.find(":typed-heap-") != std::string::npos ? 512u : 64u),
            "argument budget");
    require(!q.range_count || (q.ranges && q.range_count <= f.params), "invalid ranges");
    require(!q.trace_count || (q.trace && q.trace_count <= 65536), "invalid trace");
    require(!q.invariant_count || (q.invariants && q.invariant_count <= 256), "invalid invariants");
    bool effect = str(q.target.location) == "$exit";
    auto pc = effect ? f.entry : location(f, q.target.location);
    require(!q.condition_count || (!effect && q.conditions && q.condition_count <= 256),
            "invalid conjunction");
    for (size_t i = 0; i < q.condition_count; ++i) {
        auto &condition = q.conditions[i];
        require(location(f, condition.location) == pc, "conditions must share the target location");
        conditions.push_back(predicate(f, pc, condition));
    }
    bool summary = s.program.abi.find(":return-summary") != std::string::npos;
    require(!q.waypoint_count || (!summary && q.waypoints && q.waypoint_count <= 256),
            "invalid waypoint sequence");
    for (size_t j = 0; j < q.waypoint_count; ++j) {
        auto &test = q.waypoints[j];
        auto at = location(f, test.location);
        waypoints.push_back({at, predicate(f, at, test)});
    }
    if (summary && str(q.target.location) == "$return")
        require(s.program.abi.find(":unique-return") != std::string::npos,
                "return summary requires an explicit return site");
    if (summary)
        require(!effect && conditions.empty() && !q.witness && !q.witness_count && !q.invariant_count && !q.trace_count &&
                    !q.range_count && !q.replay_only && str(q.target.slot) == "$result",
                "only a return expression is available");
    if (effect) {
        auto name = str(q.target.slot);
        require(name == "$written" || name == "$changed" || name == "$released",
                "use $written, $changed or $released at $exit");
        require(!q.after && !q.invariant_count && q.target.value <= 1 &&
                    (q.target.comparison == XV_EQ || q.target.comparison == XV_NE),
                "invalid memory effect query");
        require(std::any_of(f.code.begin(), f.code.end(), [](auto &i) { return i.op == Op::choose; }) ||
                    (name != "$released" && (!s.program.stateFields.empty() ||
                     std::any_of(s.program.functions.begin(), s.program.functions.end(),
                                 [](auto &entry) {
                                     return std::any_of(entry.second.code.begin(),
                                                        entry.second.code.end(), [](auto &i) {
                                                            return i.op == Op::call &&
                                                                   (i.name.rfind("@global:", 0) == 0 ||
                                                                    i.name.rfind("@array-state:", 0) == 0 ||
                                                                    i.name.rfind("@state:", 0) == 0 ||
                                                                    i.name.rfind("@pointer-state:", 0) == 0);
                                                        });
                                 }))),
                "no modeled caller storage");
        goal = {pc,
                false,
                {0, Cmp(q.target.comparison), q.target.value},
                {},
                name == "$changed"    ? Effect::changed
                : name == "$released" ? Effect::released
                                      : Effect::written};
    } else
        goal = {pc, q.after != 0, predicate(f, pc, q.target), {}};
    for (auto &test : conditions)
        if (!f.slots.at(test.slot).pointer)
            goal.conjunction.push_back(test);
    std::vector<Word> args;
    for (Id i = 0; i < f.params; ++i) {
        auto &v = f.slots[i];
        require(!v.pointer && v.count == 1, "entry requires scalar bindings");
        goal.inputs.push_back({i, 0, mask(v.bits)});
        if (v.bits == 8 && v.name.rfind("@pointer-state:@opaque:", 0) == 0 &&
            s.program.callbackBodies.count(v.type))
            goal.inputs.back().hi = s.program.callbackBodies.at(v.type).size() + 1;
    }
    for (auto &op : f.code)
        if (op.op == Op::choose)
            goal.inputs.at(op.a).hi = (op.imm >> 2) ? (op.imm >> 2) * (op.args.size() + 1) - 1
                                                     : op.args.size();
    std::unordered_set<Id> seen;
    for (size_t j = 0; j < q.range_count; ++j) {
        auto &a = q.ranges[j];
        Id id = slot(f, a.parameter);
        require(id < f.params && seen.insert(id).second && a.lo <= a.hi && a.hi <= goal.inputs[id].hi,
                "invalid range");
        goal.inputs[id] = {id, a.lo, a.hi};
    }
    auto valid = [&](const std::vector<Word> &v) {
        if (v.size() != f.params)
            return false;
        for (auto &range : goal.inputs)
            if (v[range.slot] < range.lo || v[range.slot] > range.hi)
                return false;
        return true;
    };
    std::ostringstream problem;
    problem << f.name << ' ' << int(goal.effect) << ' ' << pc << ' ' << goal.after << ' '
            << goal.test.slot << ' ' << int(goal.test.cmp) << ' ' << goal.test.value;
    for (auto &a : goal.inputs) {
        args.push_back(a.lo);
        problem << ' ' << a.lo << ' ' << a.hi;
    }
    for (auto &p : conditions)
        problem << " and " << p.slot << ' ' << int(p.cmp) << ' ' << p.value;
    for (auto &w : waypoints)
        problem << " via " << w.pc << ' ' << w.test.slot << ' ' << int(w.test.cmp) << ' '
                << w.test.value;
    auto key = problem.str();
    auto accept = [&](std::string reason) {
        result.verdict = XV_REACHABLE;
        if (callbackWrite)
            reason += "; caller callback #2 stored a zero byte";
        s.reason = std::move(reason);
        std::ostringstream w;
        w << "trace " << s.cache.scope << " " << s.witness.size();
        for (auto x : s.witness)
            w << " " << x;
        s.proof = w.str();
        s.cache.write(key, s.proof + "\nv1 witness empty-external-frame " + key + "\n");
    };
    auto exclude = [&](const Answer &a) {
        result.verdict = XV_UNREACHABLE;
        s.reason = a.reason;
        s.proof = a.proof;
        if (a.proof.size() <= 262144 && !s.exclusions.count(key)) {
            if (s.recent.size() >= 16) {
                s.exclusions.erase(s.recent.front());
                s.recent.pop_front();
            }
            s.recent.push_back(key);
            s.exclusions.emplace(key, a);
        }
        const char *kind = a.reason == "checked inductive invariant" ? "invariant" : "exclusion";
        s.cache.write(key, std::string(kind) + " " + s.cache.scope + " " + digest(key) + "\n" +
                               "v1 exact-query empty-external-frame " + key + "\n" + a.proof);
    };
    if (q.witness || q.witness_count || q.trace_count) {
        result.proposal = XV_INCOMPLETE;
        require(!q.invariant_count, "supply one evidence type");
        if (q.witness_count != f.params || (f.params && !q.witness)) {
            result.proposal = XV_REJECTED;
            s.reason = "argument count";
            return;
        }
        if (f.params)
            args.assign(q.witness, q.witness + f.params);
        if (valid(args) && replay(*this, args)) {
            accept("checked concrete execution");
            result.proposal = XV_ACCEPTED;
        } else {
            result.proposal = XV_REJECTED;
            s.reason = "proposed execution does not establish target";
        }
        return;
    }
    auto validate = [&](const std::vector<Invariant> &inv) {
        SolverSlot lease;
        Timer timer{result.solver_us};
        return horn(f, goal, inv, timeout());
    };
    if (q.invariant_count) {
        result.proposal = XV_INCOMPLETE;
        std::vector<Invariant> invariants;
        for (size_t j = 0; j < q.invariant_count; ++j) {
            auto &x = q.invariants[j];
            Id at = location(f, x.location);
            invariants.push_back({at, predicate(f, at, x)});
        }
        auto answer = validate(invariants);
        if (answer.kind == Answer::excluded) {
            exclude(answer);
            result.proposal = XV_ACCEPTED;
        } else {
            s.reason = answer.reason;
            if (s.reason.rfind("invalid invariant", 0) == 0)
                result.proposal = XV_REJECTED;
        }
        return;
    }
    if (!q.replay_only) {
        auto &site = f.code.at(pc);
        if ((goal.effect == Effect::written || goal.effect == Effect::changed) &&
            !s.program.writeProof.empty() &&
            ((goal.test.cmp == Cmp::eq && goal.test.value == 1) ||
             (goal.test.cmp == Cmp::ne && goal.test.value == 0))) {
            exclude({Answer::excluded, "source caller-write invariant", {}, s.program.writeProof});
            return;
        }
        if (goal.effect == Effect::released && !s.program.releaseProof.empty() &&
            ((goal.test.cmp == Cmp::eq && goal.test.value == 1) ||
             (goal.test.cmp == Cmp::ne && goal.test.value == 0))) {
            exclude({Answer::excluded, "source release invariant", {}, s.program.releaseProof});
            return;
        }
        if (!effect && site.op == Op::ret && site.name == "@string-result" &&
            str(q.target.slot) == "$result" && site.a == goal.test.slot && f.slots.at(site.a).pointer &&
            goal.test.cmp == Cmp::eq && !goal.test.value) {
            exclude({Answer::excluded, "string literal cannot equal null", {},
                     "C string literal denotes a static array at #" + std::to_string(pc)});
            return;
        }
        if (!effect && site.op == Op::ret && site.name == "@offset-result" &&
            str(q.target.slot) == "$result" && site.a == goal.test.slot && f.slots.at(site.a).pointer &&
            goal.test.cmp == Cmp::eq && !goal.test.value) {
            exclude({Answer::excluded,
                     "array position cannot equal null",
                     {},
                     "C pointer arithmetic yields an element or one-past pointer at #" +
                         std::to_string(pc)});
            return;
        }
        if (!effect && site.op == Op::ret && site.name == "@integer-result" &&
            str(q.target.slot) == "$result" && site.a == goal.test.slot) {
            auto &type = f.slots.at(site.a);
            require(!type.pointer && !type.fp && site.imm <= mask(type.bits), "invalid return fact");
            auto a = number(site.imm, type), b = number(goal.test.value, type);
            auto cmp = goal.test.cmp;
            bool matches = cmp == Cmp::eq   ? a == b
                           : cmp == Cmp::ne ? a != b
                           : cmp == Cmp::lt ? a < b
                           : cmp == Cmp::le ? a <= b
                           : cmp == Cmp::gt ? a > b
                                            : a >= b;
            if (!matches) {
                exclude({Answer::excluded,
                         "constant return contradicts predicate",
                         {},
                         "Clang integer constant expression at #" + std::to_string(pc) +
                             " has raw bits " + std::to_string(site.imm) + " for every incoming state"});
                return;
            }
        }
        require(!summary, "return expression alone cannot establish reachability");
        auto hit = s.exclusions.find(key);
        if (hit != s.exclusions.end()) {
            ++result.cache_hits;
            result.verdict = XV_UNREACHABLE;
            s.reason = "reused " + hit->second.reason;
            s.proof = hit->second.proof;
            return;
        }
    }
    std::istringstream record(s.cache.read(key));
    std::string kind, scope;
    size_t count = 0;
    record >> kind >> scope;
    if (!q.replay_only && kind == "invariant" && scope == s.cache.scope) {
        std::string id, meta;
        record >> id;
        std::getline(record, meta);
        std::getline(record, meta);
        std::vector<Invariant> inv;
        unsigned cmp;
        Invariant item{};
        while (inv.size() < 256 && record >> item.pc >> item.test.slot >> cmp >> item.test.value) {
            if (cmp > XV_GE || item.pc >= f.code.size() || item.test.slot >= f.slots.size() ||
                item.test.value > mask(f.slots[item.test.slot].bits)) {
                inv.clear();
                break;
            }
            item.test.cmp = Cmp(cmp);
            inv.push_back(item);
        }
        if (id == digest(key) && !inv.empty() && record.eof()) {
            auto checked = validate(inv);
            if (checked.kind == Answer::excluded) {
                ++result.cache_hits;
                exclude(checked);
                return;
            }
        }
    }
    if (kind == "trace" && scope == s.cache.scope && record >> count && count == f.params) {
        std::vector<Word> inputs(count);
        for (auto &x : inputs)
            record >> x;
        if (record && valid(inputs) && replay(*this, inputs)) {
            ++result.cache_hits;
            accept("replayed cached witness");
            return;
        }
    }
    size_t limit = q.max_cases ? q.max_cases : 256;
    bool small = true;
    size_t combinations = 1;
    for (auto a : goal.inputs) {
        if (a.hi - a.lo >= limit / combinations) {
            small = false;
            break;
        }
        combinations *= size_t(a.hi - a.lo + 1);
    }
    bool cyclic = false;
    for (Id i = 0; i < f.code.size(); ++i)
        cyclic |= f.code[i].next <= i || f.code[i].alt <= i;
    // Pointer-returning routines commonly reject a negative length or
    // descriptor before accessing any state. Probe that path directly.
    if (!small && !effect && !q.replay_only && limit >= 32 &&
        str(q.target.slot) == "$result" && f.slots.at(goal.test.slot).pointer) {
        auto probe = args;
        for (const auto &r : goal.inputs) {
            const auto &s = f.slots[r.slot];
            if (s.sign && !s.fp && s.name.find('[') == std::string::npos)
                probe[r.slot] = std::clamp(mask(s.bits), r.lo, r.hi);
        }
        if (probe != args) {
            --limit;
            try {
                if (replay(*this, probe, 512)) {
                    accept("replayed signed input boundary");
                    return;
                }
            } catch (const std::exception &) { /* Fall through to full verification. */ }
        }
    }
    // Try the first enumeration case before building a solver for a
    // branching integer routine. Keep the original order and total case
    // budget, and retry a truncated probe in the ordinary fallback.
    bool firstChecked = false;
    if (!small && !effect && !q.replay_only && limit >= 32 &&
        (!q.max_steps || q.max_steps >= 16384) &&
        std::none_of(f.slots.begin(), f.slots.end(),
                     [](const Slot &s) { return s.pointer || s.fp; }) &&
        std::any_of(f.code.begin(), f.code.end(),
                    [](const Inst &op) { return op.op == Op::branch; })) {
        --limit;
        try {
            if (replay(*this, args, 512)) {
                accept("replayed scalar lower bounds");
                return;
            }
            firstChecked = true;
        } catch (const std::exception &) {
            // A failed probe is never an exclusion.
        }
    }
    if (!q.replay_only && !small && s.program.abi.find(":environment-v1") != std::string::npos) {
        for (auto &r : goal.inputs) {
            if (limit < 32 || f.slots[r.slot].name.rfind("@environment:", 0) != 0 || !r.hi)
                continue;
            auto probe = args;
            probe[r.slot] = 1;
            --limit;
            try {
                if (replay(*this, probe, 16384)) {
                    accept("replayed explicit environment");
                    return;
                }
            } catch (const std::exception &) { /* A probe never proves exclusion. */ }
        }
    }
    if (!small && !q.replay_only && limit >= 32 &&
        s.program.abi.find(":member-alias(") != std::string::npos) {
        // A field-sized copy may need more space than the scalar buffer.
        // Pair each eligible root with a full member and leave unrelated
        // roots null. Try both directions of the initial byte difference.
        std::set<Id> members;
        for (auto &[obj, fields] : f.records)
            for (auto &[key, id] : fields)
                members.insert(id);
        for (Word seed : {1u, 0u}) {
            auto probe = args;
            for (const auto &r : goal.inputs) {
                const auto &name = f.slots[r.slot].name;
                Word v = r.lo;
                if (s.program.stateLinks.count(name))
                    v = 1;
                else if (name.rfind("$member", 0) == 0 && name.size() >= 3 &&
                         name.compare(name.size() - 3, 3, "[0]") == 0)
                    v = seed;
                else if (name.rfind("@state:", 0) == 0)
                    v = 1 - seed;
                probe[r.slot] = std::clamp(v, r.lo, r.hi);
            }
            for (auto &op : f.code)
                if (op.op == Op::choose && op.name.empty() && !(op.imm >> 2) &&
                    !op.args.empty() && members.count(op.args.back())) {
                    const auto &r = goal.inputs.at(op.a);
                    probe[op.a] = std::clamp(Word(op.args.size()), r.lo, r.hi);
                }
            --limit;
            try {
                if (replay(*this, probe, 16384)) {
                    accept("replayed record member buffer");
                    return;
                }
            } catch (const std::exception &) { /* Failed probes never prove exclusion. */
            }
        }
    }
    if (!small && !q.replay_only && limit >= 32 &&
        (!s.program.stateLinks.empty() ||
         s.program.abi.find(":global-callback-zero-v1") != std::string::npos ||
         std::any_of(f.slots.begin(), f.slots.begin() + f.params,
                    [](auto &v) { return v.name.rfind("@state:", 0) == 0; }))) {
        // Initial state is independent of the pointer graph and allocator
        // choices. Vary them together without relaxing any supplied ranges.
        unsigned alternatives = 0;
        for (auto &r : goal.inputs)
            if (f.slots[r.slot].name.rfind("@pointer-state:@opaque:", 0) == 0 &&
                s.program.callbackBodies.count(f.slots[r.slot].type))
                alternatives = std::max(alternatives, unsigned(r.hi > 1 ? r.hi - 1 : 0));
        // A null context may select a global callback table. Keep the
        // other roots live so the selected callback can operate on them.
        for (unsigned k = 0; k < 12 + std::min(16u, 2 * alternatives); ++k) {
            auto probe = args;
            for (auto &range : goal.inputs) {
                auto &slot = f.slots[range.slot];
                Word v = k & 4 ? 1 : 0;
                if (slot.name.rfind("@state:", 0) == 0)
                    v = 1;
                if (slot.name.rfind("@pointer-state:", 0) == 0)
                    v = 0;
                if (slot.name == "$alloc_fail")
                    v = (k & 1) ? 1 : 0;
                probe[range.slot] = std::clamp(v, range.lo, range.hi);
            }
            if ((k & 1) || k >= 12)
                for (auto &range : goal.inputs)
                    if (s.program.stateLinks.count(f.slots[range.slot].name) ||
                        (k >= 8 && f.slots[range.slot].name.rfind("@pointer-state:", 0) == 0 &&
                         f.slots[range.slot].type.rfind("@callback-zero:", 0) == 0))
                        probe[range.slot] = std::clamp(Word(k >= 12 ? 2 + (k - 12) / 2 : 1),
                                                       range.lo, range.hi);
            for (auto &op : f.code)
                if (op.op == Op::choose) {
                    auto &r = goal.inputs.at(op.a);
                    Word v = ((k & 2) || k >= 12) ? 1 : 0;
                    if (k >= 12 && (k & 1) && !op.a)
                        v = 0;
                    if (k >= 8 && f.slots[op.a].name.find('[') != std::string::npos)
                        v = 0;
                    probe[op.a] = std::clamp(v, r.lo, r.hi);
                }
            --limit;
            try {
                if (replay(*this, probe, 16384)) {
                    accept("replayed global state");
                    return;
                }
            } catch (const std::exception &) {
            }
        }
    }
    // Check boundary shapes before allocating a solver for the closure.
    // These probes can establish reachability only.
    if (!small && !q.replay_only && limit >= 16 &&
        s.program.abi.find(":typed-heap-") != std::string::npos) {
        std::vector<Id> selectors;
        // Do not let one cyclic object graph starve every later candidate.
        // Retried inputs start from a fresh machine and pay both budgets again.
        std::vector<std::vector<Word>> deferred;
        Word slice = std::min<Word>(16384, (q.max_steps ? q.max_steps : 1000000u) / 32);
        std::vector<Id> pointerStates;
        for (auto &r : goal.inputs)
            if (f.slots[r.slot].name.rfind("@pointer-state:", 0) == 0)
                pointerStates.push_back(r.slot);
        auto explore = [&](std::vector<Word> probe, const char *reason) {
            if (!limit)
                return false;
            for (auto id : pointerStates)
                probe[id] = goal.inputs[id].lo;
            if (!valid(probe))
                return false;
            --limit;
            try {
                if (replay(*this, probe, slice)) {
                    accept(reason);
                    return true;
                }
            } catch (const ProbeLimit &) {
                deferred.push_back(probe);
            } catch (const std::exception &) { /* No exclusion from probes. */
            }
            return false;
        };
        for (auto &i : f.code)
            if (i.op == Op::choose)
                selectors.push_back(i.a);
        if (effect && limit >= 48 &&
            (s.program.abi.find(":record-array-v1") != std::string::npos ||
             s.program.abi.find(":pointer-tag-v1") != std::string::npos)) {
            // Try an empty first bucket followed by a populated record.
            std::set<Id> heads, tails;
            auto contiguous = [](const Inst &op) {
                return op.op == Op::choose && op.name.empty() && !(op.imm >> 2) &&
                       op.args.size() >= 3 && op.args.front() == op.args.back();
            };
            for (auto &op : f.code)
                if (contiguous(op) && f.records.count(op.args.front()) && f.records.count(op.args[1])) {
                    for (auto &[key, id] : f.records.at(op.args.front()))
                        heads.insert(id);
                    for (auto &[key, id] : f.records.at(op.args[1]))
                        tails.insert(id);
                }
            // Identify scalar siblings of the table and the payload of
            // its first live element. Keep optional filters null.
            std::set<Id> counts, payload, tables;
            bool callbackInput = false;
            for (auto &op : f.code)
                if (op.op == Op::choose && !op.args.empty()) {
                    if (contiguous(op))
                        tables.insert(op.dst);
                    if (op.name.rfind("@callback-zero:", 0) == 0 &&
                        f.slots[op.a].name.find('[') == std::string::npos)
                        callbackInput = true;
                    if (tails.count(op.dst) && f.records.count(op.args.front()))
                        for (auto &[key, id] : f.records.at(op.args.front()))
                            payload.insert(id);
                }
            for (auto &[root, fields] : f.records)
                if (std::any_of(fields.begin(), fields.end(),
                                [&](auto &item) { return tables.count(item.second); }))
                    for (auto &[key, id] : fields)
                        counts.insert(id);
            unsigned retries = 20;
            for (Word pick : {1u, 3u, 4u, 5u}) {
                auto probe = args;
                if (!tails.empty() && !counts.empty()) {
                    for (auto &r : goal.inputs) {
                        Word value = counts.count(r.slot) ? 2 : tails.count(r.slot) || payload.count(r.slot);
                        probe[r.slot] = std::clamp(value, r.lo, r.hi);
                    }
                    for (auto &op : f.code)
                        if (op.op == Op::choose && !op.args.empty()) {
                            auto &r = goal.inputs.at(op.a);
                            bool root = f.slots[op.a].name.find('[') == std::string::npos;
                            Word value = 0;
                            if (contiguous(op))
                                value = op.args.size();
                            else if (root && !op.name.empty())
                                value = pick;
                            else if ((root || tails.count(op.dst)) && f.records.count(op.args.front()))
                                value = 1;
                            probe[op.a] = std::clamp(value, r.lo, r.hi);
                        }
                    if (explore(probe, "replayed record payload"))
                        return;
                }
                for (auto &r : goal.inputs) {
                    auto &slot = f.slots[r.slot];
                    Word value = heads.count(r.slot) ? 0 : 2;
                    if (slot.bits == 8 && slot.name.size() >= 3 && slot.name.back() == ']')
                        value = pick != 3 && slot.name.substr(slot.name.size() - 3) == "[0]";
                    probe[r.slot] = std::clamp(value, r.lo, r.hi);
                }
                for (auto &op : f.code)
                    if (op.op == Op::choose) {
                        auto &r = goal.inputs[op.a];
                        Word value = contiguous(op) ? op.args.size() : !heads.count(op.dst);
                        if (value && op.name == "@opaque-tag")
                            value = op.args.size();
                        else if (value && !op.name.empty())
                            value = pick == 3 ? op.args.size() : pick;
                        else if (callbackInput && pick == 3 && !op.args.empty() &&
                                 f.slots[op.a].name.find('[') == std::string::npos &&
                                 f.slots.at(op.args.front()).bits == 8 &&
                                 f.slots.at(op.args.front()).count > 1)
                            value = 0;
                        probe[op.a] = std::clamp(value, r.lo, r.hi);
                    }
                guide = true;
                bool hit = explore(probe, "replayed sparse record array");
                guide = false;
                if (hit)
                    return;
                // Empty buckets and computed keys often occur together.
                // Retry observed key comparisons with trailing links absent.
                if (s.program.abi.find(":pointer-tag-v1") != std::string::npos) {
                    auto first = hints;
                    for (auto [id, value] : first) {
                        if (!retries || !tails.count(id) || id >= f.params ||
                            value <= 2 || value == probe[id])
                            continue;
                        auto next = probe;
                        next[id] = value;
                        --retries;
                        if (explore(next, "replayed computed key"))
                            return;
                        for (auto &op : f.code)
                            if (retries && op.op == Op::choose && tails.count(op.dst) &&
                                op.name.empty() && !goal.inputs[op.a].lo) {
                                --retries;
                                next[op.a] = 0;
                                if (explore(next, "replayed partial key"))
                                    return;
                                next[op.a] = probe[op.a];
                            }
                    }
                }
            }
        }
        if (effect && limit >= 48 && !s.program.callbackBodies.empty()) {
            for (auto &[type, names] : s.program.callbackBodies)
                for (size_t i = 0; i < names.size() && limit >= 2; ++i)
                    for (Word seed : {1u, 0u, 2u}) {
                        if (!limit)
                            break;
                        auto probe = args;
                        for (auto &r : goal.inputs) {
                            // An entry can request a nonempty batch of
                            // records whose own element counts are zero.
                            auto &name = f.slots[r.slot].name;
                            Word value = seed == 2 ? Word(!name.empty() && name.front() != '$' &&
                                                         name.find('[') == std::string::npos) : seed;
                            probe[r.slot] = std::clamp(value, r.lo, r.hi);
                        }
                        for (auto &op : f.code)
                            if (op.op == Op::choose) {
                                auto &r = goal.inputs.at(op.a);
                                Word value = op.name == type ? op.args.size() - names.size() + i + 1 : 1;
                                probe[op.a] = std::clamp(value, r.lo, r.hi);
                            }
                        if (explore(probe, "replayed source callback"))
                            return;
                    }
            // An empty chain can still dispatch through its enclosing
            // record. Supply the callback with at most one private link.
            unsigned sparse = 12;
            for (auto &[type, names] : s.program.callbackBodies)
                for (size_t i = 0; i < names.size() && limit >= 16 && sparse; ++i) {
                    auto probe = args;
                    for (auto &r : goal.inputs)
                        probe[r.slot] = std::clamp(Word(1), r.lo, r.hi);
                    std::vector<Id> links;
                    bool bound = false;
                    for (auto &op : f.code)
                        if (op.op == Op::choose) {
                            auto &r = goal.inputs.at(op.a);
                            if (op.name == type) {
                                Word choice = op.args.size() - names.size() + i + 1;
                                probe[op.a] = std::clamp(choice, r.lo, r.hi);
                                bound |= probe[op.a] == choice;
                            } else if (f.slots[op.a].name.find('[') != std::string::npos) {
                                probe[op.a] = r.lo;
                                if (op.name.empty() && r.hi && !r.lo && links.size() < 4)
                                    links.push_back(op.a);
                            }
                        }
                    if (!bound)
                        continue;
                    --sparse;
                    if (explore(probe, "replayed sparse callback"))
                        return;
                    for (auto id : links) {
                        if (!sparse)
                            break;
                        --sparse;
                        probe[id] = 1;
                        if (explore(probe, "replayed callback with data"))
                            return;
                        probe[id] = 0;
                    }
                }
        }
        if (effect && limit >= 48 &&
            s.program.abi.find(":callback-output-byte-v1") != std::string::npos &&
            std::any_of(f.code.begin(), f.code.end(), [](const Inst &op) {
                return op.op == Op::choose && !op.name.empty() && op.args.size() >= 2;
            })) {
            for (Word seed : {1u, 0u}) {
                auto probe = args;
                for (auto &r : goal.inputs)
                    probe[r.slot] = std::clamp(seed, r.lo, r.hi);
                for (auto &op : f.code)
                    if (op.op == Op::choose) {
                        auto &r = goal.inputs.at(op.a);
                        probe[op.a] = std::clamp(Word(op.name.empty() ? 1 : 2), r.lo, r.hi);
                    }
                if (explore(probe, "replayed callback selection"))
                    return;
            }
        }
        if (s.program.abi.find(":packed-links-v1") != std::string::npos && limit >= 48) {
            // Exercise every digit, including the last partial word. Bounds
            // constrain the whole encoded word, never an individual link.
            for (unsigned shape = 0; shape < 16; ++shape) {
                auto probe = args;
                for (auto &r : goal.inputs)
                    probe[r.slot] = std::clamp(Word(f.slots[r.slot].name == "$alloc_fail"
                                                       ? (shape >> 1) & 1
                                                       : shape & 1), r.lo, r.hi);
                for (auto id : selectors)
                    probe[id] = 0;
                for (const auto &op : f.code) {
                    if (op.op != Op::choose)
                        continue;
                    Word factor = op.imm >> 2;
                    auto &name = f.slots[op.dst].name;
                    bool nested = name.find('[') != std::string::npos;
                    Word digit = 1;
                    if (nested && (shape & 4) &&
                        (f.slots[op.dst].type == "void" || !op.name.empty()))
                        digit = 0;
                    if (nested && (shape & 8) && name.find("[1]") == std::string::npos)
                        digit = 0;
                    probe[op.a] += (factor ? factor : 1) * digit;
                }
                for (auto id : selectors)
                    probe[id] = std::clamp(probe[id], goal.inputs[id].lo, goal.inputs[id].hi);
                if (explore(probe, "replayed packed heap"))
                    return;
            }
        }
        // A live pointer table can contain null entries. In particular a
        // counted stack can pop a null item and still update its length.
        if (limit >= 48 && std::any_of(f.code.begin(), f.code.end(), [](const Inst &op) {
                return op.op == Op::store && op.name == "@input-table";
            })) {
            for (Word count = 1; count <= 4; ++count) {
                for (Word mode = 0; mode < 4; ++mode) {
                    auto probe = args;
                    for (const auto &r : goal.inputs) {
                        auto &name = f.slots[r.slot].name;
                        Word v = name == "$alloc_fail" ? 0 : count;
                        if (mode & 1)
                            v = name.find('[') == std::string::npos ? 0 : count;
                        probe[r.slot] = std::clamp(v, r.lo, r.hi);
                    }
                    for (auto &i : f.code) {
                        if (i.op != Op::choose)
                            continue;
                        auto &r = goal.inputs[i.a];
                        auto &name = f.slots[i.a].name;
                        bool element = name.find("][") != std::string::npos;
                        bool nested = name.find('[') != std::string::npos;
                        bool table = !i.args.empty() && f.slots.at(i.args.front()).pointer;
                        Word v = !nested || table || (!(mode & 2) && !element);
                        probe[i.a] = std::clamp(v, r.lo, r.hi);
                    }
                    if (explore(probe, "replayed nullable pointer table"))
                        return;
                }
            }
        }
        // Construct terminating chains from recursive field layouts.
        // These are input proposals only. Replay verifies every step,
        // including any update of a link or alias in the caller.
        if (selectors.size() > 2 && limit >= 48 && !f.records.empty()) {
            std::map<Id, const Inst *> bySlot;
            for (const auto &op : f.code)
                if (op.op == Op::choose)
                    bySlot[op.dst] = &op;
            unsigned attempts = 0;
            for (const auto &root : f.code) {
                if (root.op != Op::choose || root.args.size() < 2 ||
                    f.slots.at(root.a).name.find('[') != std::string::npos ||
                    !f.records.count(root.args.front()))
                    continue;
                // A container may point to a circular sentinel. Connect the
                // forward and backward fields to a single distinct element.
                for (auto &[headKey, head] : f.records.at(root.args.front())) {
                    if (attempts >= 8 || !bySlot.count(head))
                        continue;
                    auto &link = *bySlot.at(head);
                    if (link.args.size() < 2 || !f.records.count(link.args[0]) ||
                        !f.records.count(link.args[1]))
                        continue;
                    auto probe = args;
                    auto set = [&](Id id, Word value) {
                        auto &range = goal.inputs.at(id);
                        probe[id] = std::clamp(value, range.lo, range.hi);
                    };
                    set(root.a, 1);
                    set(link.a, 1);
                    unsigned edges = 0;
                    for (unsigned j = 0; j < 2; ++j)
                        for (auto &[key, field] : f.records.at(link.args[j]))
                            if (bySlot.count(field) && bySlot.at(field)->args == link.args) {
                                set(bySlot.at(field)->a, 2 - j);
                                ++edges;
                            }
                    if (edges >= 2) {
                        ++attempts;
                        if (explore(probe, "replayed circular list"))
                            return;
                    }
                }
                for (auto &[key, field] : f.records.at(root.args.front())) {
                    if (!bySlot.count(field) || bySlot.at(field)->args != root.args)
                        continue;
                    for (Word length : {goal.test.value, Word(root.args.size()), Word(2)}) {
                        if (attempts >= 8 || length < 2 || length > root.args.size())
                            continue;
                        auto probe = args;
                        auto select = [&](Id id, Word value) {
                            auto &r = goal.inputs.at(id);
                            if (value < r.lo || value > r.hi)
                                return false;
                            probe[id] = value;
                            return true;
                        };
                        bool ok = select(root.a, 1);
                        for (size_t j = 0; ok && j < length; ++j) {
                            auto owner = f.records.find(root.args[j]);
                            if (owner == f.records.end() || !owner->second.count(key)) {
                                ok = false;
                                break;
                            }
                            auto link = bySlot.find(owner->second.at(key));
                            ok = link != bySlot.end() && link->second->args == root.args &&
                                 select(link->second->a, j + 1 == length ? 0 : j + 2);
                        }
                        if (ok) {
                            ++attempts;
                            if (explore(probe, "replayed finite object chain"))
                                return;
                        }
                    }
                }
            }
        }
        // Exercise parsers on short terminated strings, leaving unrelated
        // counters at zero. Every candidate still needs exact replay.
        if (effect && !selectors.empty() && limit >= 48) {
            std::vector<Id> heads;
            for (auto &range : goal.inputs) {
                auto &s = f.slots[range.slot];
                if (s.bits == 8 && !s.pointer && s.name.size() >= 3 &&
                    s.name.compare(s.name.size() - 3, 3, "[0]") == 0)
                    heads.push_back(range.slot);
            }
            if (!heads.empty() && goal.effect != Effect::released && limit >= 64) {
                // Pair a one-byte string with a sparse destination object.
                // Exercise small discriminants and spare capacities both
                // with an empty destination and with a live byte buffer.
                std::set<Id> roots, buffers;
                for (auto &op : f.code)
                    if (op.op == Op::choose && !op.args.empty() &&
                        f.slots[op.a].name.find('[') == std::string::npos) {
                        auto first = op.args.front();
                        if (f.records.count(first))
                            roots.insert(first);
                        else if (f.slots[first].bits == 8 && f.slots[first].count > 1)
                            buffers.insert(first);
                    }
                if (!buffers.empty() && !roots.empty()) {
                    auto seed = args;
                    for (auto &r : goal.inputs)
                        seed[r.slot] = r.lo;
                    auto enable = [&](Id id, Word v) {
                        auto &r = goal.inputs.at(id);
                        seed[id] = std::clamp(v, r.lo, r.hi);
                    };
                    for (auto id : heads)
                        enable(id, 1);
                    for (auto &op : f.code)
                        if (op.op == Op::choose && f.slots[op.a].name.find('[') == std::string::npos)
                            enable(op.a, 1);
                    unsigned attempts = 0;
                    for (unsigned phase = 0; phase < 2; ++phase) {
                        if (phase)
                            for (auto &op : f.code)
                                if (op.op == Op::choose && !op.args.empty() &&
                                    buffers.count(op.args.front()) && !(op.imm >> 2))
                                    enable(op.a, 1);
                        for (auto root : roots)
                            for (auto &[key, id] : f.records.at(root)) {
                                if (id >= f.params || f.slots[id].fp || f.slots[id].bits < 16 ||
                                    attempts >= 6 * (phase + 1))
                                    continue;
                                auto original = seed[id];
                                for (Word value : {2u, 3u, 4u}) {
                                    enable(id, value);
                                    ++attempts;
                                    if (explore(seed, "replayed bounded string and record"))
                                        return;
                                }
                                seed[id] = original;
                            }
                    }
                }
            }
            // For comparisons of two fields try a one-element capacity
            // with a zero cursor, including bounds inside helpers.
            std::set<std::string> upper;
            if (!heads.empty())
                for (auto &[name, fn] : s.program.functions) {
                    std::map<Id, std::string> origin;
                    for (auto &op : fn.code) {
                        if (op.op == Op::field)
                            origin[op.dst] = op.name;
                        else if (op.op == Op::load && origin.count(op.a))
                            origin[op.dst] = origin.at(op.a);
                        else if ((op.op == Op::ge || op.op == Op::lt) &&
                                 origin.count(op.a) && origin.count(op.b))
                            upper.insert(origin.at(op.b));
                    }
                }
            if (!heads.empty())
                for (Word ch : {'1', 'a', ' ', '*', '/', '<', '\n'}) {
                    auto probe = args;
                    for (auto &range : goal.inputs)
                        probe[range.slot] = range.lo;
                    for (auto id : selectors)
                        probe[id] = std::clamp(Word(1), goal.inputs[id].lo, goal.inputs[id].hi);
                    for (auto &op : f.code)
                        if (op.op == Op::choose && !op.args.empty() &&
                            f.slots.at(op.a).name.find('[') != std::string::npos &&
                            (f.slots.at(op.dst).type == "void" ||
                             (f.records.count(op.args.front()) && f.records.at(op.args.front()).empty())))
                            probe[op.a] = goal.inputs[op.a].lo;
                    for (auto &[owner, fields] : f.records)
                        for (auto &[key, id] : fields)
                            if (id < f.params && upper.count(key))
                                probe[id] = std::clamp(Word(1), goal.inputs[id].lo, goal.inputs[id].hi);
                    for (auto id : heads)
                        probe[id] = std::clamp(ch, goal.inputs[id].lo, goal.inputs[id].hi);
                    if (explore(probe, "replayed terminated byte sequence"))
                        return;
                }
        }
        // Many buffer transforms copy between separate objects while
        // optional stages remain absent. Vary the data independently of
        // the small channel counts and keep nested links null.
        if (effect && goal.effect != Effect::released && limit >= 48 && !f.records.empty() &&
            std::any_of(f.code.begin(), f.code.end(), [](const Inst &op) {
                return op.op == Op::call && (op.name == "@memmove" || op.name == "@memcpy");
            })) {
            auto probe = args;
            for (auto &r : goal.inputs) {
                auto &slot = f.slots[r.slot];
                Word value = slot.fp ? (slot.bits == 32 ? 0x3f800000ULL : 0x3ff0000000000000ULL) : 1;
                if (slot.name == "$alloc_fail" || slot.name.find("[2]") != std::string::npos)
                    value = 0;
                probe[r.slot] = std::clamp(value, r.lo, r.hi);
            }
            std::map<Id, unsigned> roots;
            for (auto &op : f.code) {
                if (op.op != Op::choose || op.args.empty())
                    continue;
                auto &range = goal.inputs[op.a];
                bool root = f.slots[op.a].name.find('[') == std::string::npos;
                Word pick = root ? 1 + roots[op.args.front()]++ % op.args.size() : 0;
                probe[op.a] = std::clamp(pick, range.lo, range.hi);
            }
            if (explore(probe, "replayed independent buffers"))
                return;
        }
        // Packed descriptors frequently test a flag and compare equal
        // subfields of two formats. Seed one bit in each observed slice
        // while leaving ordinary scalar counts small. This lightweight
        // def-use scan proposes values only. Replay checks the whole path.
        if (effect && goal.effect != Effect::released && limit >= 48 && !f.records.empty()) {
            std::map<std::string, Word> bits;
            bool shifted = false;
            for (auto &[name, fn] : s.program.functions) {
                if (std::none_of(fn.code.begin(), fn.code.end(),
                                 [](const Inst &op) { return op.op == Op::band; }))
                    continue;
                std::map<Id, std::pair<std::string, unsigned>> sources;
                std::map<Id, Word> values;
                for (auto &op : fn.code) {
                    if (op.dst == none)
                        continue;
                    sources.erase(op.dst);
                    values.erase(op.dst);
                    if (op.op == Op::field)
                        sources[op.dst] = {op.name, 0};
                    else if (op.op == Op::constant)
                        values[op.dst] = op.imm;
                    else if (op.op == Op::copy || op.op == Op::cast || op.op == Op::load) {
                        if (sources.count(op.a))
                            sources[op.dst] = sources.at(op.a);
                        if (op.op != Op::load && values.count(op.a))
                            values[op.dst] = values.at(op.a);
                    } else if (sources.count(op.a) && values.count(op.b)) {
                        auto [key, shift] = sources.at(op.a);
                        auto literal = values.at(op.b);
                        if (op.op == Op::shr && literal < 64 - shift)
                            sources[op.dst] = {key, shift + unsigned(literal)};
                        if (op.op == Op::band && literal) {
                            shifted |= shift != 0;
                            bits[key] |= (literal & (Word(0) - literal)) << shift;
                        }
                    }
                }
            }
            if (shifted) {
                auto probe = args;
                for (auto &r : goal.inputs)
                    probe[r.slot] = std::clamp(Word(f.slots[r.slot].name != "$alloc_fail"),
                                               r.lo, r.hi);
                std::map<Id, unsigned> roots;
                for (auto &op : f.code)
                    if (op.op == Op::choose && !op.args.empty()) {
                        auto &r = goal.inputs[op.a];
                        bool root = f.slots[op.a].name.find('[') == std::string::npos;
                        Word pick = root ? 1 + roots[op.args.front()]++ % op.args.size() : 1;
                        probe[op.a] = std::clamp(pick, r.lo, r.hi);
                    }
                std::vector<Id> packed;
                for (auto &[owner, fields] : f.records)
                    for (auto &[key, id] : fields)
                        if (id < f.params && bits.count(key)) {
                            auto &r = goal.inputs[id];
                            probe[id] = std::clamp(bits.at(key) | 1, r.lo, r.hi);
                            packed.push_back(id);
                        }
                if (!packed.empty()) {
                    // Seed inline scratch arrays like a zero-initialized
                    // local, and keep the second external buffer distinct.
                    for (auto &r : goal.inputs) {
                        auto &name = f.slots[r.slot].name;
                        if (name.find("[2][") != std::string::npos ||
                            (name.find("].") != std::string::npos && name.back() == ']'))
                            probe[r.slot] = r.lo;
                    }
                    if (explore(probe, "replayed packed descriptor"))
                        return;
                    unsigned callbacks = 12;
                    for (auto &[type, names] : s.program.callbackBodies)
                        for (size_t i = 0; i < names.size() && callbacks && limit >= 16; ++i) {
                            auto selected = probe;
                            for (auto &op : f.code)
                                if (op.op == Op::choose && op.name == type) {
                                    auto &r = goal.inputs[op.a];
                                    Word choice = op.args.size() - names.size() + i + 1;
                                    selected[op.a] = std::clamp(choice, r.lo, r.hi);
                                }
                            if (selected != probe) {
                                --callbacks;
                                if (explore(selected, "replayed packed callback"))
                                    return;
                            }
                        }
                    // Disable one optional stage while preserving both
                    // descriptor values and all function inputs.
                    // Prefer direct fields of argument records. Unrelated
                    // pooled objects may occur first in the heap layout.
                    std::set<Id> direct;
                    for (auto &root : f.code)
                        if (root.op == Op::choose && !root.args.empty() &&
                            f.slots[root.a].name.find('[') == std::string::npos &&
                            f.records.count(root.args.front()))
                            for (auto &[key, id] : f.records.at(root.args.front()))
                                direct.insert(id);
                    std::vector<Id> stages, fallback;
                    for (auto &op : f.code) {
                        if (op.op != Op::choose || !op.name.empty() || (op.imm >> 2) ||
                            goal.inputs[op.a].lo || !probe[op.a] ||
                            f.slots[op.a].name.find('[') == std::string::npos)
                            continue;
                        auto &list = direct.count(op.dst) || direct.count(op.a) ? stages : fallback;
                        if (list.size() < 4)
                            list.push_back(op.a);
                    }
                    stages.insert(stages.end(), fallback.begin(), fallback.end());
                    for (size_t i = 0; i < std::min<size_t>(4, stages.size()); ++i) {
                        auto next = probe;
                        next[stages[i]] = 0;
                        if (explore(next, "replayed optional packed stage"))
                            return;
                    }
                    for (size_t k = 0; k < std::min<size_t>(packed.size(), 4); ++k) {
                        auto next = probe;
                        auto id = packed[k];
                        auto &r = goal.inputs[id];
                        next[id] = std::clamp((next[id] & ~Word(1)) | 2, r.lo, r.hi);
                        if (explore(next, "replayed distinct packed descriptors"))
                            return;
                    }
                }
            }
        }
        // Raw integer probes near zero produce subnormals, not 1.0.
        // Try ordinary denominators and zero numerators before asking
        // the solver to bit-blast floating-point division.
        if (limit >= 48 && std::any_of(f.slots.begin(), f.slots.begin() + f.params,
                                       [](auto &s) { return s.fp; })) {
            auto unit = args;
            std::vector<Id> fields;
            for (auto &range : goal.inputs) {
                auto &s = f.slots[range.slot];
                if (!s.fp)
                    continue;
                Word one = s.bits == 32 ? 0x3f800000ULL : 0x3ff0000000000000ULL;
                unit[range.slot] = std::clamp(one, range.lo, range.hi);
                if (!range.lo)
                    fields.push_back(range.slot);
            }
            for (auto id : selectors) {
                auto &r = goal.inputs[id];
                unit[id] = std::clamp(Word(1), r.lo, r.hi);
            }
            if (explore(unit, "replayed floating unit inputs"))
                return;
            // Give one input its own zero-valued record while the other
            // operands retain unit values, including aliased input types.
            unsigned records = 0;
            for (auto &op : f.code) {
                if (op.op != Op::choose || op.args.size() < 2 || records >= 6)
                    continue;
                auto &r = goal.inputs.at(op.a);
                if (r.lo > 2 || r.hi < 2 || !f.records.count(op.args[1]))
                    continue;
                auto probe = unit;
                bool changed = false;
                for (auto &field : f.records.at(op.args[1])) {
                    auto id = field.second;
                    if (id < f.params && f.slots[id].fp && !goal.inputs[id].lo) {
                        probe[id] = 0;
                        changed = true;
                    }
                }
                if (!changed)
                    continue;
                ++records;
                probe[op.a] = 2;
                if (explore(probe, "replayed distinct floating record"))
                    return;
            }
            for (size_t j = 0; j < std::min<size_t>(12, fields.size()); ++j) {
                auto probe = unit;
                probe[fields[j]] = 0;
                if (explore(probe, "replayed floating boundary"))
                    return;
            }
        }
        for (size_t k = 0; limit && k < std::min<size_t>(16, selectors.size() + 8); ++k) {
            auto probe = args;
            for (size_t j = 0; j < selectors.size(); ++j) {
                auto id = selectors[j];
                auto range = goal.inputs.at(id);
                Word v = k == 0 ? 0 : k == 2 ? 1 + j % 2 : k >= 8 && k - 8 == j ? 0 : 1;
                probe[id] = std::clamp(v, range.lo, range.hi);
            }
            if (k >= 4 && k <= 7) {
                for (auto &range : goal.inputs)
                    probe[range.slot] = std::clamp(Word(k == 4   ? 0
                                                        : k == 5 ? 1
                                                        : k == 6 ? 2
                                                                 : 4),
                                                   range.lo, range.hi);
                for (auto id : selectors)
                    probe[id] = std::clamp(Word(k % 2 ? 1 : 2), goal.inputs[id].lo, goal.inputs[id].hi);
                if (f.params && f.slots[f.params - 1].name == "$alloc_fail") {
                    auto &mask = goal.inputs.back();
                    probe.back() = std::clamp(Word(k == 4 ? 1 : 0), mask.lo, mask.hi);
                }
            }
            if (effect && k == 2) {
                // Distinct nonzero byte patterns make plain copies visible.
                for (auto &range : goal.inputs)
                    probe[range.slot] = std::clamp(Word(1 + range.slot % 127), range.lo, range.hi);
                for (size_t j = 0; j < selectors.size(); ++j) {
                    auto id = selectors[j];
                    probe[id] = std::clamp(Word(1 + j % 2), goal.inputs[id].lo, goal.inputs[id].hi);
                }
                if (f.params && f.slots[f.params - 1].name == "$alloc_fail")
                    probe.back() = goal.inputs.back().lo;
            }
            if (k == 3)
                for (auto &range : goal.inputs)
                    probe[range.slot] = std::clamp(Word(1), range.lo, range.hi);
            if (explore(probe, "replayed heap boundary"))
                return;
        }
        // Probe finite lists and records independently of their nullable links.
        // The original all-live patterns often form cycles or select self aliases.
        for (unsigned pattern = 0; pattern < 8 && limit > 8; ++pattern) {
            timeout();
            auto probe = args;
            size_t root = 0;
            for (auto &range : goal.inputs) {
                auto &slot = f.slots[range.slot];
                Word v = pattern & 1 ? 1 : 0;
                if (slot.name == "$alloc_fail")
                    v = pattern >= 6;
                probe[range.slot] = std::clamp(v, range.lo, range.hi);
            }
            for (auto id : selectors) {
                auto &name = f.slots[id].name;
                auto &range = goal.inputs[id];
                Word v = 0;
                if (name.find('[') == std::string::npos)
                    v = pattern & 2 ? 1 + root++ % 2 : 1;
                else if (pattern >= 4 && name.find("[1]") != std::string::npos && range.hi >= 2)
                    v = 2;
                probe[id] = std::clamp(v, range.lo, range.hi);
            }
            if (explore(probe, "replayed heap with nullable links"))
                return;
        }
        // Instantiate record preconditions from comparisons such as
        // node->kind == K. These are hints only. Loads through aliases,
        // assignments and branches still have to pass ordinary replay.
        if (!f.records.empty() && limit >= 32) {
            std::map<Id, std::string> fields;
            std::map<Id, Word> literals;
            std::set<std::pair<std::string, Word>> tested;
            for (const auto &op : f.code) {
                if (limit <= 16 || tested.size() >= 12)
                    break;
                if (op.op == Op::field)
                    fields[op.dst] = op.name;
                else if (op.op == Op::constant)
                    literals[op.dst] = op.imm;
                else if (op.op == Op::load || op.op == Op::copy || op.op == Op::cast) {
                    if (fields.count(op.a))
                        fields[op.dst] = fields.at(op.a);
                    if (literals.count(op.a))
                        literals[op.dst] = literals.at(op.a);
                } else if ((op.op == Op::eq || op.op == Op::ne) && fields.count(op.a) &&
                           literals.count(op.b)) {
                    const auto &field = fields.at(op.a);
                    Word value = literals.at(op.b);
                    if (!tested.emplace(field, value).second)
                        continue;
                    auto probe = args;
                    for (auto &range : goal.inputs)
                        probe[range.slot] = std::clamp(Word(f.slots[range.slot].name != "$alloc_fail"),
                                                       range.lo, range.hi);
                    bool matched = false;
                    for (const auto &record : f.records) {
                        auto found = record.second.find(field);
                        if (found == record.second.end() || found->second >= f.params)
                            continue;
                        auto &range = goal.inputs.at(found->second);
                        if (value >= range.lo && value <= range.hi) {
                            probe[range.slot] = value;
                            matched = true;
                        }
                    }
                    if (matched && explore(probe, "replayed record comparison"))
                        return;
                }
            }
        }
        // Vary one nullable edge independently. A single live link can
        // reach a terminal record where making every link live forms cycles.
        if (selectors.size() > 1 && limit >= 48) {
            auto sparse = args;
            for (const auto &r : goal.inputs)
                sparse[r.slot] = std::clamp(Word(f.slots[r.slot].name != "$alloc_fail"), r.lo, r.hi);
            std::vector<Id> links, roots;
            for (Id id : selectors) {
                const auto &r = goal.inputs.at(id);
                bool link = f.slots[id].name.find('[') != std::string::npos;
                (link ? links : roots).push_back(id);
                sparse[id] = std::clamp(Word(!link), r.lo, r.hi);
            }
            size_t budget = std::min<size_t>(24, limit - 24);
            for (Id id : links) {
                if (!budget)
                    break;
                const auto &r = goal.inputs.at(id);
                if (r.lo == r.hi)
                    continue;
                auto probe = sparse;
                probe[id] = std::min<Word>(2, r.hi);
                if (probe[id] < r.lo || probe[id] == sparse[id])
                    continue;
                --budget;
                if (explore(probe, "replayed single live heap link"))
                    return;
            }
            for (Id id : roots) {
                if (!budget || roots.size() < 2)
                    break;
                auto probe = sparse;
                for (Id other : roots) {
                    const auto &r = goal.inputs.at(other);
                    probe[other] = std::clamp(Word(id == other), r.lo, r.hi);
                }
                --budget;
                if (explore(probe, "replayed isolated heap root"))
                    return;
            }
        }
        std::map<Id, const Inst *> digits;
        for (auto &op : f.code)
            if (op.op == Op::choose && (op.imm >> 2))
                digits.emplace(op.dst, &op);
        auto setDigit = [&](std::vector<Word> &probe, const Inst &op, Word value) {
            auto &range = goal.inputs.at(op.a);
            Word factor = op.imm >> 2;
            Word raw = probe[op.a];
            Word old = (raw / factor) % (op.args.size() + 1);
            if (value > op.args.size() || value == old)
                return false;
            Word next = raw - old * factor + value * factor;
            if (next < range.lo || next > range.hi)
                return false;
            probe[op.a] = next;
            return true;
        };
        // Follow the provenance of a failed null read back to its input.
        // Each retry starts from scratch. Never alter a fixed-null input.
        if (!selectors.empty() && limit >= 32) {
            for (Word fill : {0u, 1u}) {
                auto probe = args;
                for (const auto &range : goal.inputs)
                    probe[range.slot] = std::clamp(fill, range.lo, range.hi);
                for (Id id : selectors)
                    probe[id] = goal.inputs.at(id).lo;
                for (unsigned depth = 0; depth < 12 && limit > 16; ++depth) {
                    if (explore(probe, "replayed demand-driven nonnull inputs"))
                        return;
                    Id id = missing;
                    if (auto it = digits.find(id); it != digits.end()) {
                        if (!setDigit(probe, *it->second, 1))
                            break;
                        continue;
                    }
                    if (id == none || probe.at(id) || !goal.inputs.at(id).hi)
                        break;
                    probe[id] = std::min<Word>(goal.inputs.at(id).hi, depth + 1);
                }
            }
        }
        // Mutate only the input involved in a comparison or null access.
        // Carry successful earlier choices into nested calls and replay
        // each new vector independently. Exhausting the queue proves nothing.
        if (!selectors.empty() && limit >= 64) {
            std::deque<std::vector<Word>> queue;
            std::set<std::vector<Word>> seen;
            std::set<Id> links(selectors.begin(), selectors.end());
            auto enqueue = [&](std::vector<Word> candidate, bool urgent) {
                for (auto id : pointerStates)
                    candidate[id] = goal.inputs[id].lo;
                if (seen.size() >= 128 || !seen.insert(candidate).second)
                    return;
                if (urgent)
                    queue.push_front(std::move(candidate));
                else
                    queue.push_back(std::move(candidate));
            };
            for (unsigned shape = 0; shape < 6; ++shape) {
                auto candidate = args;
                for (auto &r : goal.inputs) {
                    candidate[r.slot] = std::clamp(Word((shape & 1) &&
                        f.slots[r.slot].name != "$alloc_fail"), r.lo, r.hi);
                    auto &slot = f.slots[r.slot];
                    if (shape >= 4 && slot.sign && !slot.fp && slot.name.find('[') == std::string::npos)
                        candidate[r.slot] = std::clamp(Word(1) << (slot.bits - 1), r.lo, r.hi);
                }
                for (auto id : selectors) {
                    auto &r = goal.inputs[id];
                    bool root = f.slots[id].name.find('[') == std::string::npos;
                    candidate[id] = std::clamp(Word(root || (shape & 2)), r.lo, r.hi);
                }
                if (shape & 2)
                    for (const auto &[id, op] : digits)
                        setDigit(candidate, *op, 1);
                enqueue(std::move(candidate), false);
            }
            // Explore shallow, acyclic heaps with empty child objects.
            // In particular, a growable buffer can have a live descriptor
            // while its backing store has not been allocated yet.
            std::vector<std::vector<Word>> failures;
            if (effect && goal.effect != Effect::released && !f.records.empty() && digits.empty()) {
                std::map<Id, const Inst *> linksByField;
                std::map<Id, unsigned> levels;
                for (auto &op : f.code)
                    if (op.op == Op::choose && !op.args.empty()) {
                        linksByField.emplace(op.dst, &op);
                        if (f.slots.at(op.a).name.find('[') == std::string::npos)
                            levels.emplace(op.args.front(), 0);
                    }
                auto probe = args;
                for (auto &r : goal.inputs)
                    probe[r.slot] = r.lo;
                for (auto id : selectors)
                    if (f.slots.at(id).name.find('[') == std::string::npos)
                        probe[id] = std::clamp(Word(1), goal.inputs[id].lo, goal.inputs[id].hi);
                const auto roots = probe;
                for (unsigned depth = 0; depth < 3; ++depth) {
                    for (const auto &[obj, fields] : f.records) {
                        if (!levels.count(obj) || levels.at(obj) != depth)
                            continue;
                        for (const auto &[name, field] : fields) {
                            if (!linksByField.count(field))
                                continue;
                            auto &op = *linksByField.at(field);
                            auto level = levels.emplace(op.args.front(), depth + 1).first->second;
                            if (level <= depth)
                                continue;
                            auto &r = goal.inputs[op.a];
                            probe[op.a] = std::clamp(Word(1), r.lo, r.hi);
                            // Error handling may mutate a parent only when its
                            // child exists but allocating a grandchild fails.
                            if (!depth && failures.size() < 8 && probe[op.a] != roots[op.a] &&
                                f.records.count(op.args.front()) &&
                                f.slots[f.params - 1].name == "$alloc_fail" &&
                                goal.inputs.back().lo == 0 && goal.inputs.back().hi) {
                                auto failed = roots;
                                failed[op.a] = probe[op.a];
                                failed.back() = 1;
                                failures.push_back(std::move(failed));
                            }
                        }
                    }
                    enqueue(probe, false);
                }
            }
            guide = true;
            for (unsigned j = 0; j < 64 && limit > 32 && !queue.empty(); ++j) {
                auto probe = std::move(queue.front());
                queue.pop_front();
                if (explore(probe, "replayed comparison-guided heap"))
                    return;
                if (auto it = digits.find(missing); it != digits.end()) {
                    auto next = probe;
                    if (setDigit(next, *it->second, 2))
                        enqueue(next, false);
                    if (setDigit(next, *it->second, 1))
                        enqueue(std::move(next), true);
                }
                if (links.count(missing) && !probe[missing] &&
                    goal.inputs[missing].hi) {
                    auto next = probe;
                    if (goal.inputs[missing].hi > 1) {
                        next[missing] = 2;
                        enqueue(next, false);
                    }
                    next[missing] = 1;
                    enqueue(std::move(next), true);
                }
                for (auto it = hints.rbegin(); it != hints.rend() && seen.size() < 128; ++it) {
                    auto next = probe;
                    if (auto digit = digits.find(it->first); digit != digits.end()) {
                        if (!setDigit(next, *digit->second, it->second))
                            continue;
                    } else
                        next.at(it->first) = it->second;
                    enqueue(std::move(next), false);
                }
                // A null flip cannot satisfy a comparison requiring distinct
                // live objects. Try another identity without resetting the
                // scalar guards already satisfied on the way to this point.
                for (auto it = hints.rbegin(); it != hints.rend() && seen.size() < 128; ++it) {
                    Id id = it->first;
                    if (!links.count(id))
                        continue;
                    const auto &range = goal.inputs[id];
                    Word first = std::max<Word>(1, range.lo);
                    if (first >= range.hi)
                        continue;
                    auto next = probe;
                    next[id] = probe[id] == first ? first + 1 : first;
                    enqueue(std::move(next), false);
                }
            }
            guide = false;
            for (auto &failed : failures)
                if (limit && explore(failed, "replayed allocation failure in shallow heap"))
                    return;
        }
        for (auto &probe : deferred) {
            if (!limit)
                break;
            --limit;
            try {
                if (replay(*this, probe)) {
                    accept("replayed deferred heap candidate");
                    return;
                }
            } catch (const std::exception &) { /* A failed probe proves nothing. */
            }
        }
    }
    if (!small && !q.replay_only && limit >= 8 && f.params &&
        f.slots[f.params - 1].name == "$alloc_fail") {
        for (unsigned j = 0; j < 6; ++j) {
            auto probe = args;
            auto &range = goal.inputs.back();
            probe.back() = std::clamp(j ? Word(1) << (j - 1) : Word(0), range.lo, range.hi);
            --limit;
            try {
                if (replay(*this, probe)) {
                    accept("replayed allocation choice");
                    return;
                }
            } catch (const std::exception &) {
            }
        }
    }
    // Try integral switch labels before splitting a large dispatch tree.
    // A probe can produce a replayed witness but never an exclusion.
    if (!small && !q.replay_only && limit >= 32 && f.params) {
        size_t probes = 0;
        for (size_t j = effect ? f.code.size() : pc; j > 1 && probes < 16;) {
            --j;
            auto &cmp = f.code[j], &literal = f.code[j - 1];
            if (cmp.op != Op::eq || literal.op != Op::constant || cmp.b != literal.dst ||
                cmp.a >= f.params)
                continue;
            auto &range = goal.inputs.at(cmp.a);
            if (literal.imm < range.lo || literal.imm > range.hi)
                continue;
            auto probe = args;
            probe[cmp.a] = literal.imm;
            --limit;
            ++probes;
            try {
                if (replay(*this, probe)) {
                    accept("replayed comparison constant");
                    return;
                }
            } catch (const std::exception &) {
            }
        }
    }
    const size_t grid = std::min<size_t>(limit, 256);
    // A conversion can encode zero at the unsigned midpoint. A formula
    // such as scale * (x - a/b) can encode it at a rounded constant.
    // Only replay may accept these hints, including on branching paths.
    if (!small && !cyclic && !q.replay_only && limit >= 32 && f.params == 1 &&
        f.code.size() <= 128 && !f.slots.front().pointer &&
        std::any_of(f.slots.begin(), f.slots.end(), [](auto &s) { return s.fp; })) {
        const auto &input = f.slots.front();
        const auto &range = goal.inputs.front();
        std::set<Word> hints;
        if (!input.fp)
            hints.insert(range.hi - (range.hi - range.lo) / 2);
        else {
            std::map<Id, Word> values;
            for (const auto &i : f.code) {
                if (i.dst == none)
                    continue;
                const auto &dst = f.slots.at(i.dst);
                std::optional<Word> value;
                if (dst.fp && i.op == Op::constant)
                    value = i.imm;
                else if (dst.fp && i.op >= Op::add && i.op <= Op::div &&
                         values.count(i.a) && values.count(i.b) &&
                         f.slots.at(i.a).bits == dst.bits && f.slots.at(i.b).bits == dst.bits)
                    value = fpEval(i.op, values.at(i.a), dst, dst, values.at(i.b));
                values.erase(i.dst);
                if (value) {
                    values[i.dst] = *value;
                    hints.insert(fpEval(Op::cast, *value, dst, input, 0));
                }
            }
        }
        auto probe = args;
        size_t tried = 0;
        for (Word value : hints) {
            if (value < range.lo || value > range.hi)
                continue;
            if (++tried > 12)
                break;
            timeout();
            --limit;
            probe[0] = value;
            try {
                if (replay(*this, probe)) {
                    accept("replayed numeric boundary");
                    return;
                }
            } catch (const std::runtime_error &) {
                // Undefined candidates discharge no obligations.
            }
        }
    }
    // Bit-blasting floating division can consume the entire budget before
    // replay sees even the endpoints. Try evenly spaced raw inputs first
    // for small straight-line kernels. A miss never proves exclusion.
    if (!small && !cyclic && !q.replay_only && f.params == 1 && f.code.size() <= 128 &&
        std::any_of(f.slots.begin(), f.slots.end(), [](auto &v) { return v.fp; }) &&
        std::none_of(f.code.begin(), f.code.end(), [](auto &i) {
            return i.op == Op::call || i.op == Op::indirect || i.op == Op::branch;
        })) {
        auto &range = goal.inputs.front();
        // Keep the original spacing. Spending a case on a hint must not
        // shift every interior sample. Reserve both endpoints and spread
        // omitted points evenly over the interior.
        size_t samples = std::min(limit, grid);
        size_t omitted = grid - samples;
        auto probe = args;
        for (size_t k = 0, skip = 1; k < grid; ++k) {
            if (skip <= omitted && k == skip * (grid - 1) / (omitted + 1)) {
                ++skip;
                continue;
            }
            timeout();
            probe[0] =
                range.lo + Word(__uint128_t(range.hi - range.lo) * k / std::max<size_t>(1, grid - 1));
            try {
                if (replay(*this, probe)) {
                    accept("replayed floating-point sample");
                    return;
                }
            } catch (const std::runtime_error &) {
                // Leave invalid inputs to the symbolic checker.
                break;
            }
        }
        limit -= samples;
    }
    // A solver may still find a path that bypasses getenv entirely.
    // Replay its candidate, but never derive exclusions from the two
    // environment examples supplied by the partial input model.
    bool environment = s.program.abi.find(":environment-v1") != std::string::npos;
    bool replayHeap = s.program.abi.find(":bounded-chars-v1") != std::string::npos ||
                      s.program.abi.find(":idle-mutex-v1") != std::string::npos ||
                      s.program.abi.find(":pointer-tag-v1") != std::string::npos ||
                      s.program.abi.find(":record-array-v1") != std::string::npos;
    // A fully specified scalar loop has one concrete execution. Use the same
    // finite replay as for a straight-line singleton before spending its time
    // budget on Horn search. Incomplete executions cannot prove exclusion.
    bool scalarSingleton = small && combinations == 1 && !effect && !environment &&
        std::none_of(f.slots.begin(), f.slots.end(), [](const Slot &s) { return s.pointer || s.fp; }) &&
        std::none_of(f.code.begin(), f.code.end(), [](const Inst &i) {
            return i.op == Op::call || i.op == Op::indirect || i.op == Op::choose ||
                   i.op == Op::unsupported;
        });
    if (!q.replay_only && !replayHeap && ((cyclic && !scalarSingleton) || !small || combinations > 1)) {
        Answer ans;
        {
            SolverSlot lease;
            Timer timer{result.solver_us};
            if (!effect)
                ans = scalar(f, goal, timeout(), conditions);
            if (ans.kind == Answer::unknown && (cyclic || !small)) {
                // Leave bounded time for replay and the concrete fallback.
                auto available = timeout();
                auto reserve = effect ? std::min(available / 8, 80u) : 0u;
                ans = horn_program(s.program, f, goal, available - reserve);
            }
        }
        if (ans.kind == Answer::excluded && !environment) {
            exclude(ans);
            return;
        }
        if (ans.kind == Answer::possible && valid(ans.inputs)) {
            try {
                if (replay(*this, ans.inputs)) {
                    accept(ans.reason + " (replayed)");
                    return;
                }
            } catch (const std::exception &e) {
                ans.reason = e.what();
            }
        }
        s.reason = ans.reason;
    }
    bool complete = true;
    std::string gap;
    auto advance = [&] {
        for (auto a : goal.inputs) {
            if (args[a.slot] < a.hi) {
                ++args[a.slot];
                break;
            }
            args[a.slot] = a.lo;
        }
    };
    if (firstChecked)
        advance();
    for (size_t k = 0; k < (small ? combinations : limit); ++k) {
        timeout();
        try {
            if (replay(*this, args)) {
                accept("concrete execution");
                return;
            }
        } catch (const std::exception &e) {
            complete = false;
            gap = e.what();
            if (gap.find("budget") != std::string::npos)
                break;
        }
        advance();
    }
    if (small && complete && !environment && !replayHeap && s.program.stateLinks.empty() &&
        s.program.abi.find(":global-callback-zero-v1") == std::string::npos &&
        std::none_of(f.code.begin(), f.code.end(), [](auto &op) {
            return op.op == Op::choose && op.name.rfind("@callback-zero:", 0) == 0;
        }))
        exclude({Answer::excluded,
                 "complete finite replay",
                 {},
                 "enumerated " + std::to_string(combinations) + " inputs"});
    else if (!gap.empty())
        s.reason = gap;
    else if (s.reason.empty())
        s.reason = "input enumeration budget";
}
} // namespace xv
extern "C" xair_verify_session *xair_verify_open(const xv_config *cfg, char *err, size_t n) {
    using namespace xv;
    try {
        require(cfg && cfg->files && cfg->file_count && cfg->file_count <= 1024 &&
                    cfg->flag_count <= 1024 && (!cfg->flag_count || cfg->flags),
                "invalid configuration");
        std::vector<std::string> paths, flags;
        auto entry = str(cfg->entry);
        for (size_t i = 0; i < cfg->file_count; ++i)
            paths.push_back(str(cfg->files[i]));
        for (size_t i = 0; i < cfg->flag_count; ++i)
            flags.push_back(str(cfg->flags[i]));
        require(!cfg->graph_json || (paths.size() == 1 && flags.empty()), "graph mode needs one export");
        auto p = cfg->graph_json ? from_json(paths.front(), entry) : from_clang(paths, entry, flags);
        return new xair_verify_session(std::move(p), *cfg);
    } catch (const std::exception &e) {
        if (err && n)
            std::snprintf(err, n, "%s", e.what());
    } catch (...) {
        if (err && n)
            std::snprintf(err, n, "source import failed");
    }
    return nullptr;
}
extern "C" const char *xair_verify_listing(xair_verify_session *handle) {
    if (!handle)
        return nullptr;
    try {
        auto &s = handle->session;
        if (!s.listing.empty())
            return s.listing.c_str();
        auto &f = s.fn;
        std::ostringstream text;
        text << "entry " << f.name << " ABI " << s.program.abi << " scope " << s.cache.scope << "\n";
        std::set<std::string> bindings;
        for (auto &[name, fn] : s.program.functions)
            for (auto &op : fn.code)
                if (op.op == xv::Op::call)
                    bindings.insert(
                        (!op.name.empty() && op.name.front() == '@' ? "model " : "callee ") +
                        op.name);
        for (auto &line : bindings)
            text << line << "\n";
        std::map<xv::Id, size_t> choices;
        for (auto &op : f.code)
            if (op.op == xv::Op::choose)
                choices[op.a] = (op.imm >> 2) ? (op.imm >> 2) * (op.args.size() + 1) - 1
                                              : op.args.size();
        for (xv::Id i = 0; i < f.slots.size(); ++i) {
            auto &v = f.slots[i];
            text << (i < f.params ? "parameter" : "slot") << " #" << i << " " << v.name << " "
                 << (v.pointer ? "ptr"
                     : v.fp    ? "f"
                     : v.sign  ? "i"
                               : "u")
                 << v.bits << " x" << v.count;
            if (choices.count(i))
                text << " selector 0.." << choices.at(i);
            text << "\n";
        }
        for (xv::Id j = 0; j < f.code.size(); ++j) {
            auto &op = f.code[j];
            text << "#" << j << " " << op.label << " " << xv::operation(op.op) << " " << op.name;
            if (op.op == xv::Op::choose) {
                if (op.imm >> 2)
                    text << " digit=(input/" << (op.imm >> 2) << ")%" << op.args.size() + 1;
                text << " objects";
                auto bodies = s.program.callbackBodies.find(op.name);
                auto n = bodies == s.program.callbackBodies.end() ? 0 : bodies->second.size();
                for (size_t k = 0; k < op.args.size() - n; ++k) {
                    text << " " << (k + 1) << "=";
                    if (k + 1 == op.args.size() && op.name == "@opaque-tag")
                        text << "(void*)1";
                    else if (k >= 2 && k + 1 == op.args.size() && op.name.empty() &&
                             op.args.front() == op.args.back())
                        text << "array[" << k << "]";
                    else
                        text << f.slots.at(op.args[k]).name;
                }
                for (size_t k = 0; k < n; ++k)
                    text << " " << (op.args.size() - n + k + 1) << "=" << bodies->second[k];
            }
            if (op.dst != xv::none)
                text << " dst=#" << op.dst;
            if (op.a != xv::none)
                text << " a=#" << op.a;
            if (op.b != xv::none)
                text << " b=#" << op.b;
            if (op.op == xv::Op::constant || (op.op == xv::Op::ret && op.name == "@integer-result"))
                text << " value=" << op.imm;
            if (op.next != xv::none)
                text << " next=#" << op.next;
            if (op.alt != xv::none)
                text << " alt=#" << op.alt;
            text << "\n";
        }
        s.listing = text.str();
        return s.listing.c_str();
    } catch (...) {
        return nullptr;
    }
}
extern "C" xv_result xair_verify_check(xair_verify_session *handle, const xv_request *req) {
    if (!handle || !req) {
        xv_result bad{};
        bad.reason = "invalid request";
        return bad;
    }
    auto &s = handle->session;
    s.witness.clear();
    s.trace.clear();
    s.reason.clear();
    s.owners.clear();
    s.proof.clear();
    xv::Run run{s, *req, {}};
    try {
        run.check();
    } catch (const std::exception &e) {
        run.result.verdict = XV_UNKNOWN;
        try {
            s.reason = e.what();
        } catch (...) {
        }
    } catch (...) {
        run.result.verdict = XV_UNKNOWN;
    }
    if (run.result.verdict == XV_UNKNOWN && !run.candidates.empty()) {
        try {
            std::set<std::string> ordered(run.candidates.begin(), run.candidates.end());
            for (auto &name : ordered) {
                if (!s.owners.empty())
                    s.owners += ", ";
                s.owners += name;
            }
        } catch (...) {
            s.owners.clear();
        }
    }
    auto &v = run.result;
    v.elapsed_us =
        std::chrono::duration_cast<std::chrono::microseconds>(xv::Clock::now() - run.start).count();
    v.reason = s.reason.c_str();
    v.ownership_candidates = s.owners.c_str();
    v.proof = s.proof.c_str();
    v.scope = s.cache.scope.c_str();
    v.witness = s.witness.data();
    v.witness_count = s.witness.size();
    v.trace = s.trace.data();
    v.trace_count = s.trace.size();
    return v;
}
extern "C" void xair_verify_close(xair_verify_session *handle) {
    delete handle;
}
extern "C" {
static int check_v1(xair_verify_session *session, const xv_request *request, xv_result *out) {
    if (!out)
        return 0;
    *out = {};
    if (!session || !request)
        return 0;
    try {
        *out = xair_verify_check(session, request);
        return 1;
    } catch (...) {
        out->reason = "verification failed";
        return 0;
    }
}
const xv_api_v1 *xair_verify_get_api(uint32_t version, size_t table_bytes, size_t config_bytes,
                                    size_t request_bytes, size_t result_bytes) {
    static const xv_api_v1 api{XAIR_VERIFY_ABI_V1, xair_verify_open, xair_verify_listing, check_v1,
                               xair_verify_close};
    if (version != api.version || table_bytes != sizeof(api) || config_bytes != sizeof(xv_config) ||
        request_bytes != sizeof(xv_request) || result_bytes != sizeof(xv_result))
        return nullptr;
    return &api;
}
}
