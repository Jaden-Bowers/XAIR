#include "compact.hpp"
#include "dispatch.hpp"
#include "library.hpp"
#include <sstream>
#include <unordered_set>

namespace flow {
namespace {
// These models describe argument dependencies under ordinary C library
// semantics. They never take precedence over an imported definition.
enum class Model { missing, read, transfer, externalCell, heap, sync, ordered };
Model library(const std::string &key) {
    if (key == "pthread_mutex_lock" || key == "pthread_mutex_unlock" || key == "pthread_mutex_init" ||
        key == "pthread_mutex_destroy")
        return Model::sync;
    if (key == "malloc" || key == "calloc" || key == "strdup" || key == "realloc" || key == "free" ||
        key == "memdup" || key.rfind("allocator:", 0) == 0)
        return Model::heap;
    static const std::unordered_set<std::string> readers{
        "strlen", "strcmp", "strncmp", "memcmp", "strchr", "strrchr", "strstr", "memchr", "strspn",
        "strcspn", "fabs", "fabsf", "pow", "powf", "sqrt", "sqrtf", "ceil", "floor", "sin", "cos", "log",
        "log10", "exp", "atan", "atan2", "abs", "labs", "toupper", "tolower",
        // The glibc assertion handler has no returning write to its
        // arguments. Ordered memory also models its terminating edge.
        "__assert_fail", "atoi", "atol", "atoll", "atof", "strpbrk", "__builtin_isinf_sign",
        "__builtin_isnan", "__builtin_fabs", "__builtin_fabsf", "__builtin_fpclassify", "isalpha",
        "isdigit", "isspace"};
    if (readers.count(key))
        return Model::read;
    if (key == "__errno_location" || key == "__ctype_b_loc")
        return Model::externalCell;
    if (key == "memcpy" || key == "memmove" || key == "memset" || key == "strcpy" || key == "strncpy" ||
        key == "strcat" || key == "strncat")
        return Model::transfer;
    return Model::missing;
}
bool pointer(const Node &n) {
    return n.type.find('*') != std::string::npos;
}
bool ref(const Node &n) {
    return n.type.find('&') != std::string::npos;
}
Id actual(const Node &n, Id pos) {
    for (auto a : n.inputs)
        if (a.argument == pos)
            return a.src;
    return none;
}
bool field(const Node &n) {
    return n.storage == "field";
}
// Stores strictly after a call cannot supply its target, unless there is
// a path back to that call. Missing CFG information keeps the store live.
bool mayPrecede(const Source &s, const Node &write, const Node &call) {
    if (write.block == none || call.block == none)
        return true;
    if (write.block == call.block) {
        auto &body = s.nodes[call.block].body;
        auto pos = [&](const Node &x) {
            return std::find(body.begin(), body.end(), Id(&x - s.nodes.data()));
        };
        if (pos(write) == body.end() || pos(call) == body.end() || pos(write) <= pos(call))
            return true;
    }
    std::vector<Id> pending{call.block};
    std::unordered_set<Id> seen;
    while (!pending.empty()) {
        auto b = pending.back();
        pending.pop_back();
        if (!seen.insert(b).second)
            continue;
        for (auto pred : s.nodes[b].pred) {
            if (pred == write.block)
                return true;
            pending.push_back(pred);
        }
    }
    return false;
}
// Only pure expression trees over by-value parameters and integer literals
// may kill the caller's previous value. Reject loads, calls and partial trees.
bool scalarSources(const std::vector<Node> &nodes, Id root, std::vector<Id> &sources) {
    static const std::unordered_set<std::string> binary{"+", "-", "*",  "/",  "%", "<<", ">>", "|",
                                                        "^", "&", "==", "!=", "<", ">",  "<=", ">="};
    static const std::unordered_set<std::string> unary{"+",
                                                       "-",
                                                       "~",
                                                       "!",
                                                       "IntegralCast",
                                                       "IntegralToBoolean",
                                                       "FloatingCast",
                                                       "IntegralToFloating",
                                                       "FloatingToIntegral"};
    std::vector<Id> work{root};
    std::unordered_set<Id> seen;
    while (!work.empty()) {
        auto i = work.back();
        work.pop_back();
        if (!seen.insert(i).second)
            continue;
        const auto &n = nodes[i];
        if (n.partial || pointer(n) || ref(n) || n.array() || n.indirect || n.base != none)
            return false;
        if (n.param != none)
            sources.push_back(n.param);
        else if (n.kind == "constant" && n.hasConstant)
            continue;
        else if (n.kind == "operation" && ((n.inputs.size() == 2 && binary.count(n.op)) ||
                                           (n.inputs.size() == 1 && unary.count(n.op)))) {
            for (auto a : n.inputs)
                work.push_back(a.src);
        } else
            return false;
    }
    return true;
}
} // namespace

// An API contract describes a family of interchangeable implementations.
// Keep these distinct from function bindings and require an explicit profile.
void CompactProject::loadAllocators(const std::string &path) {
    std::ifstream in(path);
    require(bool(in), "cannot read allocator profile");
    for (std::string line; std::getline(in, line);) {
        if (line.empty() || line.front() == '#')
            continue;
        std::istringstream row(line);
        Allocator model;
        require(bool(row >> model.anchor >> model.slot >> model.alias >> model.kind >> model.argc) &&
                    bool(std::getline(row >> std::ws, model.canonical)) &&
                    library(model.kind) == Model::heap,
                "bad allocator contract");
        allocators.push_back(std::move(model));
    }
}
std::string CompactProject::allocator(const Source &s, const Node &call,
                                      std::vector<std::string> &fallbacks) const {
    Id slot = call.callback;
    const auto &op = s.nodes.at(slot);
    if (op.op == "load" && op.indirect && op.base != none && op.index == 0 && op.inputs.empty())
        slot = op.base;
    const auto &x = s.nodes.at(slot);
    if (x.storage != "global-cell" && x.storage != "field")
        return {};
    for (const auto &a : allocators) {
        auto it = symbols.find(a.anchor);
        if (it == symbols.end() || it->second == none || x.typedefName != a.alias ||
            x.type != a.canonical ||
            (x.storage == "global-cell" ? "global " + a.slot : a.slot) != x.name)
            continue;
        if (std::count_if(call.inputs.begin(), call.inputs.end(),
                          [](auto arg) { return arg.argument != none; }) != a.argc)
            continue;
        for (const auto &op : s.nodes) {
            if (op.update == slot ||
                (op.op == "address" && !op.inputs.empty() && op.inputs.front().src == slot))
                return {};
            if (op.op != "store" || op.base != slot || !mayPrecede(s, op, call))
                continue;
            if (op.indirect || op.inputs.size() != 1)
                return {};
            auto &src = s.nodes[op.inputs.front().src];
            if (src.op != "reference" || src.reference.empty() || src.partial)
                return {};
            auto key = src.reference;
            auto local = s.id.substr(0, s.id.find('.')) + ":" + key;
            if (symbols.count(local))
                key = local;
            auto found = symbols.find(key);
            if (found == symbols.end() || found->second == none ||
                summaries[found->second].params != a.argc)
                return {};
            if (std::find(fallbacks.begin(), fallbacks.end(), key) == fallbacks.end())
                fallbacks.push_back(key);
        }
        return "allocator:" + a.slot + ":" + a.kind;
    }
    return {};
}

// A callback contract is an explicit assumption about all implementations
// installed in one typed API slot. Never manufacture a concrete call edge.
void CompactProject::loadCallbacks(const std::string &path) {
    std::ifstream in(path);
    require(bool(in), "cannot read callback profile");
    for (std::string line; std::getline(in, line);) {
        if (line.empty() || line[0] == '#')
            continue;
        std::istringstream row(line);
        Callback c;
        require(
            bool(row >> c.anchor >> c.storage >> c.slot >> c.alias >> c.role >> c.arity >> c.outputs) &&
                bool(std::getline(row >> std::ws, c.owner, '|')) &&
                bool(std::getline(row, c.canonical)) &&
                (c.storage == "global" || c.storage == "field" || c.storage == "parameter") &&
                c.arity < 64 && (c.outputs >> c.arity) == 0 &&
                c.canonical.find("(*)(") != std::string::npos &&
                (c.role == "stream" || c.role == "report" || c.role == "mutex" || c.role == "notify" ||
                 c.role == "codec"),
            "bad callback contract");
        for (const auto &prior : callbacks)
            require(prior.storage != c.storage || prior.slot != c.slot || prior.owner != c.owner ||
                        prior.alias != c.alias || prior.canonical != c.canonical,
                    "duplicate callback contract");
        callbacks.push_back(std::move(c));
    }
}
const CompactProject::Callback *CompactProject::contract(const Source &s, const Node &call) const {
    Id slot = call.callback;
    const auto &node = s.nodes.at(slot);
    if (node.op == "load" && node.indirect && node.base != none && node.index == 0 &&
        node.inputs.empty())
        slot = node.base;
    const auto &x = s.nodes.at(slot);
    if (x.partial || !x.reference.empty() || !x.table.empty())
        return nullptr;
    const std::string storage = x.param != none              ? "parameter"
                                : x.storage == "global-cell" ? "global"
                                                             : x.storage;
    for (const auto &c : callbacks) {
        auto it = symbols.find(c.anchor);
        if (it == symbols.end() || it->second == none || storage != c.storage || x.type != c.canonical ||
            (c.alias == "-" ? x.typedefName != x.type : x.typedefName != c.alias) ||
            x.name != (storage == "global" ? "global " + c.slot : c.slot))
            continue;
        if (storage == "field" && (x.inputs.size() != 1 || s.nodes[x.inputs[0].src].type != c.owner))
            continue;
        auto count = std::count_if(call.inputs.begin(), call.inputs.end(),
                                   [](auto a) { return a.argument != none; });
        if (count < c.arity || (count != c.arity && x.type.find("...") == std::string::npos))
            continue;
        for (Id j = 0; j < c.arity; ++j)
            if (actual(call, j) == none)
                return nullptr;
        for (const auto &op : s.nodes) {
            if (op.update == slot ||
                (op.op == "address" && !op.inputs.empty() && op.inputs.front().src == slot))
                return nullptr;
            if (op.op != "store" || op.base != slot || !mayPrecede(s, op, call))
                continue;
            // A diagnostic callback parameter may inherit the configured
            // channel. Require an equivalent typed source contract as well.
            if (storage != "parameter" || op.indirect || op.inputs.size() != 1)
                return nullptr;
            auto &src = s.nodes[op.inputs.front().src];
            if (src.type != x.type || !src.reference.empty())
                return nullptr;
            bool covered = false;
            for (auto &other : callbacks)
                if (other.anchor == c.anchor && other.role == c.role && other.outputs == c.outputs &&
                    other.arity == c.arity && other.alias == src.typedefName &&
                    other.canonical == src.type &&
                    ((other.storage == "global" && src.storage == "global-cell" &&
                      src.name == "global " + other.slot) ||
                     (other.storage == "field" && src.storage == "field" && src.name == other.slot &&
                      src.inputs.size() == 1 && s.nodes[src.inputs.front().src].type == other.owner)))
                    covered = true;
            if (!covered)
                return nullptr;
        }
        return &c;
    }
    return nullptr;
}

void CompactProject::addHeader(const Source &s, const std::vector<std::string> &units) {
    auto raw = s.symbol;
    auto prefix = s.id.substr(0, s.id.find('.')) + ":";
    if (raw.rfind(prefix, 0) == 0)
        raw.erase(0, prefix.size());
    if (raw.empty())
        return;
    auto visible = units;
    visible.push_back(s.id.substr(0, s.id.find('.')));
    for (const auto &unit : visible) {
        auto [it, ok] = scoped.emplace(unit + ":" + raw, "@" + s.id);
        if (!ok && it->second != "@" + s.id)
            it->second.clear();
    }
}
void CompactProject::bind(const std::string &unit, std::string &name) const {
    if (scoped.empty() || name.empty() || name.front() == '@' || symbols.count(name))
        return;
    auto it = scoped.find(unit + ":" + name);
    if (it != scoped.end() && !it->second.empty())
        name = it->second;
}
void CompactProject::bindHeaders(Source &s) const {
    auto unit = s.id.substr(0, s.id.find('.'));
    for (auto &op : s.nodes) {
        bind(unit, op.callee);
        bind(unit, op.reference);
        for (auto &item : op.table)
            bind(unit, item);
    }
}

// Summarize effects separately from the return-mask fixed point. A strong
// output needs one unconditional scalar write with an identified RHS.
void CompactProject::record(const Source &s) {
    Id id = narrow(summaries.size());
    symbols.emplace("@" + s.id, id);
    if (!s.symbol.empty() && !symbols.emplace(s.symbol, id).second)
        symbols[s.symbol] = none;
    auto &sig = summaries.emplace_back();
    sig.unit = s.id.substr(0, s.id.find('.'));
    sig.params = s.params;
    sig.variadic = s.nodes.front().type.find("...") != std::string::npos;
    bool simple = s.blocks.size() == 1 && !s.issues;
    sig.readonly = !s.issues;
    Id candidate = none;
    const auto &nodes = s.nodes;
    // A pointer-returning selector can use an input entirely in its
    // predicates. Keep it as control when a wrapper forwards an output
    // to a method on the selected object. No method names are assumed.
    auto result = nodes.front().type.substr(0, nodes.front().type.find('('));
    if (result.find('*') != std::string::npos && !(s.issues & (incomplete | opaque | overflow))) {
        auto projection = lower(s, Mode::gsa);
        Entry e;
        e.targets.resize(projection.calls.size(), none);
        auto mask = evaluate(projection, e, {}, false);
        sig.selectionOnly = mask.bits[control] & ~(mask.bits[data] | mask.bits[address]);
    }
    std::vector<Id> initial(nodes.size(), none), uses(nodes.size());
    std::vector<bool> rebound(nodes.size());
    for (auto &op : nodes) {
        for (auto [dst, src] : op.initializers) {
            if (initial[dst] != none)
                rebound[dst] = true;
            initial[dst] = src;
            ++uses[src];
        }
        for (auto a : op.inputs)
            ++uses[a.src];
        if (op.base != none)
            ++uses[op.base];
        if (op.guard != none)
            ++uses[op.guard];
        Id write = op.op == "store" ? op.base : op.update;
        if (write != none) {
            rebound[write] = true;
            if (op.indirect || field(nodes[write]) || ref(nodes[write]))
                sig.selectionOnly = 0;
        }
        if (op.op == "address" && !op.indirect && !op.inputs.empty())
            rebound[op.inputs.front().src] = true;
        if (op.partial || op.op == "opaque" || (op.op == "store" && op.base == none))
            sig.selectionOnly = 0;
    }
    for (auto &call : nodes)
        if (call.receiver != none && !call.callee.empty()) {
            Id r = call.receiver;
            if (initial[r] != none && !rebound[r])
                r = initial[r];
            const auto &lookup = nodes[r];
            if (lookup.kind != "call" || lookup.callee.empty())
                continue;
            for (auto out : call.inputs)
                if (out.argument != none && nodes[out.src].param != none && pointer(nodes[out.src]) &&
                    uses[out.src] == 1)
                    for (auto key : lookup.inputs)
                        if (key.argument < 64 && nodes[key.src].param != none && uses[key.src] == 1)
                            sig.forwards.push_back({nodes[out.src].param, nodes[key.src].param,
                                                    key.argument, lookup.callee, call.callee});
        }
    WriteRoots roots(s);
    if (s.issues || s.missingOperand || sig.variadic)
        sig.writes.unknown();
    Id relay = none;
    for (Id k = 0; k < nodes.size(); ++k) {
        const auto &op = nodes[k];
        if (op.kind == "parameter" && ref(op))
            sig.refs.push_back(op.param);
        if (op.partial || op.op == "opaque" || op.op == "destroy" || op.op == "CXXConstructExpr" ||
            op.op.find("atomic") != std::string::npos || op.storage == "static") {
            if (op.storage != "static")
                sig.writes.unknown();
            sig.readonly = false;
            simple = false;
        }
        if (op.kind == "call") {
            sig.calls.push_back(op.callee);
            sig.sites.push_back(roots.site(op));
            sig.sites.back().readOnlyModel = libraryEffect(s, k) == LibraryEffect::read;
            relay = k;
        }
        Id x = op.op == "store" ? op.base : op.update;
        if (op.op == "store" || x != none)
            sig.writes.join(roots.trace(x, op.indirect));
        if (x == none) {
            if (op.op == "store") {
                sig.readonly = false;
                simple = false;
            }
            continue;
        }
        if (op.indirect || field(nodes[x]) || ref(nodes[x]) || nodes[x].storage == "global-cell")
            sig.readonly = false;
        if (candidate != none || (nodes[x].param == none && !field(nodes[x])))
            simple = false;
        candidate = k;
    }
    // Only forward exact, single-block accessors. Never pair globals by
    // spelling, even when two private definitions use the same name.
    if (s.blocks.size() == 1 && !s.issues && sig.calls.empty()) {
        Id action = none, cell = none, src = none;
        bool ok = true;
        for (Id k = 0; k < nodes.size(); ++k) {
            auto &op = nodes[k];
            if (op.update != none || op.partial || op.op == "address" || op.indirect ||
                op.op == "opaque")
                ok = false;
            if (op.op == "return" && op.inputs.size() == 1) {
                if (action != none)
                    ok = false;
                action = k;
                cell = op.inputs.front().src;
            }
            if (op.op == "store") {
                if (action != none || op.inputs.size() != 1) {
                    ok = false;
                    continue;
                }
                action = k;
                cell = op.base;
                src = nodes[op.inputs.front().src].param;
                if (src == none)
                    ok = false;
            }
        }
        if (ok && cell != none && !nodes[cell].globalKey.empty() && !pointer(nodes[cell])) {
            sig.globalKey = nodes[cell].globalKey;
            sig.globalName = nodes[cell].name;
            sig.globalType = nodes[cell].type;
            sig.globalSource = src;
        }
    }
    // Keep a returned pointer distinct from a returned *p. Only redirect
    // actuals for a direct scalar load of exactly the first element.
    if (simple && candidate == none && sig.calls.empty()) {
        for (const auto &ret : nodes)
            if (ret.op == "return" && ret.inputs.size() == 1) {
                const auto &load = nodes[ret.inputs.front().src];
                if (load.op == "load" && load.indirect && load.index == 0 && load.base != none &&
                    pointer(nodes[load.base]) && !pointer(load) && !ref(load))
                    sig.getter = nodes[load.base].param;
            }
    }
    if (simple && candidate == none && sig.calls.size() == 1 && !sig.calls.front().empty()) {
        const auto &call = nodes[relay];
        if (call.receiver != none || call.inputs.size() > 64)
            return;
        std::vector<Id> mapping(call.inputs.size(), none);
        for (auto a : call.inputs) {
            if (a.argument >= mapping.size() || mapping[a.argument] != none ||
                nodes[a.src].param == none || ref(nodes[a.src]))
                return;
            mapping[a.argument] = nodes[a.src].param;
        }
        sig.relay = std::move(mapping);
    }
    if (!simple || candidate == none || !sig.calls.empty())
        return;
    const auto &op = nodes[candidate];
    Id x = op.op == "store" ? op.base : op.update;
    if (field(nodes[x])) {
        const auto &member = nodes[x];
        if (member.inputs.size() != 1 || member.name.empty() || member.array() || pointer(member) ||
            ref(member) || op.indirect || op.op != "store")
            return;
        x = member.inputs.front().src;
        if (nodes[x].param == none || !pointer(nodes[x]) || ref(nodes[x]) ||
            nodes[x].type.find("union ") != std::string::npos)
            return;
        sig.member = member.name;
        sig.ownerType = nodes[x].type;
    }
    bool byRef = ref(nodes[x]);
    if ((sig.member.empty() && !byRef && (!op.indirect || op.index != 0 || !pointer(nodes[x]))) ||
        (byRef && op.indirect) || (op.op != "store" && op.op != "+=" && op.op != "-="))
        return;
    if (op.inputs.empty())
        return;
    auto rhs =
        std::find_if(op.inputs.rbegin(), op.inputs.rend(), [](Input a) { return a.role == data; });
    if (rhs == op.inputs.rend() || !scalarSources(nodes, rhs->src, sig.from))
        return;
    sig.output = nodes[x].param;
    sig.reference = byRef;
    sig.accumulate = op.op != "store";
}

// Propagate possible writes backwards, including through recursive cycles.
void CompactProject::finish() {
    std::vector<std::vector<Id>> callers(summaries.size());
    std::vector<std::vector<std::pair<Id, Id>>> transfers(summaries.size());
    std::vector<Id> dirty;
    for (Id i = 0; i < summaries.size(); ++i) {
        auto &sig = summaries[i];
        for (auto &f : sig.forwards) {
            bind(sig.unit, f.lookup);
            bind(sig.unit, f.consumer);
        }
        for (Id slot = 0; slot < sig.calls.size(); ++slot) {
            auto &name = sig.calls[slot];
            bind(sig.unit, name);
            auto it = symbols.find(name);
            if (it != symbols.end() && it->second != none) {
                callers[it->second].push_back(i);
                transfers[it->second].emplace_back(i, slot);
            } else if (it != symbols.end() ||
                       (library(name) != Model::read && library(name) != Model::externalCell &&
                        !sig.sites[slot].readOnlyModel)) {
                sig.readonly = false;
                Model kind = library(name);
                if (it != symbols.end() || kind == Model::missing)
                    sig.writes.unknown();
                else if (kind == Model::sync || kind == Model::transfer) {
                    Destinations first;
                    first.args = 1;
                    sig.sites[slot].map(first, sig.writes);
                }
            }
        }
        if (!sig.readonly)
            dirty.push_back(i);
    }
    // Remap formal destinations through actuals until stable, including
    // recursive cycles. Only the footprints survive the first pass.
    std::vector<bool> queued(summaries.size(), true);
    std::deque<Id> todo;
    for (Id i = 0; i < summaries.size(); ++i)
        todo.push_back(i);
    while (!todo.empty()) {
        Id callee = todo.front();
        todo.pop_front();
        queued[callee] = false;
        for (auto [caller, slot] : transfers[callee]) {
            auto &sig = summaries[caller];
            if (sig.sites[slot].map(summaries[callee].writes, sig.writes) && !queued[caller]) {
                todo.push_back(caller);
                queued[caller] = true;
            }
        }
    }
    for (auto &sig : summaries)
        std::vector<WriteSite>().swap(sig.sites);
    // Propagate setter effects outward only through single-block wrappers
    // with one unconditional call and a complete formal argument mapping.
    std::vector<Id> setters;
    for (Id i = 0; i < summaries.size(); ++i)
        if (summaries[i].output != none)
            setters.push_back(i);
    while (!setters.empty()) {
        Id i = setters.back();
        setters.pop_back();
        const auto &callee = summaries[i];
        if (callee.reference || callee.output >= callee.params)
            continue;
        for (Id caller : callers[i]) {
            auto &sig = summaries[caller];
            if (sig.output != none || sig.relay.size() != callee.params)
                continue;
            sig.output = sig.relay[callee.output];
            sig.member = callee.member;
            sig.ownerType = callee.ownerType;
            sig.accumulate = callee.accumulate;
            for (Id arg : callee.from)
                sig.from.push_back(sig.relay.at(arg));
            setters.push_back(caller);
        }
    }
    while (!dirty.empty()) {
        Id i = dirty.back();
        dirty.pop_back();
        for (Id c : callers[i])
            if (summaries[c].readonly) {
                summaries[c].readonly = false;
                dirty.push_back(c);
            }
    }
}

Source CompactProject::refine(Source s) const {
    s.state = true;
    auto &n = s.nodes;
    // Split a closed dispatch into individually matched return paths.
    // Exclusive arms join both return values and updated state.
    const Id before = narrow(n.size());
    std::unordered_set<Id> open, closed;
    for (Id k = 0; k < before; ++k) {
        if (n[k].kind != "call" || n[k].callback == none)
            continue;
        auto refs = dispatchReferences(s, k);
        std::vector<std::string> targets;
        for (auto key : refs) {
            auto internal = s.id.substr(0, s.id.find('.')) + ":" + key;
            if (symbols.count(internal))
                key = internal;
            auto it = symbols.find(key);
            if (it == symbols.end() || it->second == none) {
                targets.clear();
                break;
            }
            if (std::find(targets.begin(), targets.end(), key) == targets.end())
                targets.push_back(key);
        }
        if (targets.empty()) {
            if (refs.empty() && !callbacks.empty()) {
                if (auto c = contract(s, n[k])) {
                    closed.insert(n[k].callback);
                    n[k].callee = "callback:" + c->role + ":" + c->slot;
                    for (auto &a : n[k].inputs)
                        if (a.src == n[k].callback && a.argument == none)
                            a.role = control;
                    n[k].writtenArgs = c->outputs;
                    n[k].callback = none;
                    if (c->role == "stream" || c->role == "mutex" || c->role == "codec") {
                        Node state;
                        state.name = "incoming " + c->role + " state for " + c->slot;
                        state.kind = "object";
                        state.storage = "external-input";
                        state.line = n[k].line;
                        n[k].inputs.push_back({narrow(n.size())});
                        n.push_back(std::move(state));
                    }
                    continue;
                }
            }
            if (refs.empty() && !allocators.empty()) {
                std::vector<std::string> fallbacks;
                auto model = allocator(s, n[k], fallbacks);
                if (!model.empty()) {
                    closed.insert(n[k].callback);
                    if (!fallbacks.empty()) {
                        // A locally installed default and the incoming API
                        // slot are mutually exclusive call alternatives.
                        fallbacks.push_back(model);
                        expandDispatch(s, k, fallbacks);
                        continue;
                    }
                    n[k].callee = model;
                    for (auto &arg : n[k].inputs)
                        if (arg.src == n[k].callback && arg.argument == none)
                            arg.role = control;
                    n[k].callback = none;
                    continue;
                }
            }
            open.insert(n[k].callback);
            continue;
        }
        closed.insert(n[k].callback);
        for (auto &arg : n[k].inputs)
            if (arg.src == n[k].callback && arg.argument == none)
                arg.role = control;
        if (targets.size() == 1) {
            n[k].callee = targets.front();
            n[k].callback = none;
            continue;
        }
        expandDispatch(s, k, targets);
    }
    for (Id i = 0; i < before; ++i)
        if (n[i].storage == "global-cell" && n[i].reference.empty() &&
            n[i].type.find("(*") != std::string::npos) {
            if (open.count(i))
                s.issues |= memory;
            else if (!closed.count(i))
                n[i].externalStorage = true;
            else
                n[i].tracked = true;
        }
    Source original = s;
    for (auto &op : n)
        if (op.externalStorage)
            s.issues |= memory;
    std::unordered_map<std::string, Id> globals;
    for (Id i = 0; i < n.size(); ++i)
        if (!n[i].globalKey.empty())
            globals.emplace(n[i].globalKey, i);
    const Id primary = narrow(n.size());
    for (Id i = 0; i < primary; ++i)
        if (n[i].kind == "call") {
            auto it = symbols.find(n[i].callee);
            if (it == symbols.end() || it->second == none)
                continue;
            const auto &sig = summaries[it->second];
            if (sig.globalKey.empty())
                continue;
            if (!globals.count(sig.globalKey)) {
                globals.emplace(sig.globalKey, narrow(n.size()));
                Node cell;
                cell.storage = "global-cell";
                cell.kind = "object";
                cell.name = sig.globalName;
                cell.globalKey = sig.globalKey;
                cell.type = sig.globalType;
                n.push_back(std::move(cell));
            }
        }
    Id count = narrow(n.size());
    std::vector<Id> init(count, none), points(count, none);
    std::vector<bool> changed(count), taken(count), escaped(count);
    for (const auto &op : n) {
        for (auto [x, a] : op.initializers) {
            if (init[x] != none)
                changed[x] = true;
            init[x] = a;
        }
        if (op.update != none)
            changed[op.update] = true;
        if (op.op == "store" && !op.indirect && op.base != none)
            changed[op.base] = true;
        if (op.op == "address" && !op.indirect && !op.inputs.empty())
            taken[op.inputs.front().src] = true;
    }
    for (auto &op : n) {
        op.member = field(op);
        Id x = op.op == "store" ? op.base : op.update;
        if (x == none)
            continue;
        if (field(n[x]) && n[x].inputs.size() == 1 && !op.indirect) {
            auto &owner = n[n[x].inputs.front().src];
            if (owner.storage == "stack" && !pointer(owner) && !ref(owner))
                continue;
        }
        if (op.indirect || field(n[x]) || n[x].storage == "global-cell" || n[x].storage == "static" ||
            (n[x].param != none && ref(n[x])))
            op.destination = x;
    }
    // Only propagate singleton bindings. Never pick one target of a merge.
    for (Id i = 0; i < count; ++i) {
        auto &a = n[i];
        if (a.op == "address" && !a.indirect && a.inputs.size() == 1) {
            Id x = a.inputs[0].src;
            if (n[x].variable() && !n[x].array() && !ref(n[x]) && !pointer(n[x]) &&
                (n[x].storage == "stack" || n[x].param != none))
                points[i] = x;
        }
        if (a.storage == "stack" && ref(a) && init[i] != none && n[init[i]].variable() &&
            !ref(n[init[i]]) && !pointer(n[init[i]]) && !n[init[i]].array())
            points[i] = init[i];
    }
    for (Id i = 0; i < count; ++i)
        if (pointer(n[i]) && init[i] != none && !changed[i] && !taken[i]) {
            Id a = init[i];
            for (unsigned depth = 0; depth < 16 && a != none; ++depth) {
                if (points[a] != none) {
                    points[i] = points[a];
                    break;
                }
                if (changed[a] || taken[a])
                    break;
                a = init[a];
            }
        }
    // Rewrite a C++ local reference to its bound cell. A reference assignment
    // writes the object; it does not change the binding.
    for (auto &op : n) {
        auto resolve = [&](Id &x) {
            if (x != none && ref(n[x]) && points[x] != none)
                x = points[x];
        };
        resolve(op.base);
        resolve(op.update);
        resolve(op.guard);
        for (auto &a : op.inputs)
            resolve(a.src);
        for (auto &binding : op.initializers)
            resolve(binding.second);
    }
    auto parameterBase = [&](Id x) {
        for (unsigned depth = 0; depth < 16 && x != none; ++depth) {
            if (!pointer(n[x]) || ref(n[x]) || taken[x] || changed[x])
                break;
            if (n[x].param != none)
                return x;
            if (n[x].storage != "stack" || init[x] == none || n[x].type != n[init[x]].type)
                break;
            x = init[x];
        }
        return none;
    };
    // Canonicalize direct members on stable, type-identical copies of the
    // same incoming object. Leave overlapping and address-taken cells open.
    std::map<std::pair<Id, std::string>, Id> members;
    std::vector<Id> canonical(count, none);
    for (Id i = 0; i < count; ++i) {
        auto &m = n[i];
        if (!field(m) || m.inputs.size() != 1 || m.name.empty() || m.array() || ref(m) || pointer(m))
            continue;
        Id root = parameterBase(m.inputs.front().src);
        if (root == none || n[root].type.find("union ") != std::string::npos)
            continue;
        auto key = std::make_pair(root, m.name);
        auto [it, added] = members.emplace(key, i);
        Id cell = it->second;
        m.inputs.front().src = root;
        if (!added) {
            canonical[i] = cell;
            taken[cell] = taken[cell] || taken[i];
            changed[cell] = changed[cell] || changed[i];
        }
    }
    if (!members.empty())
        for (auto &op : n) {
            auto rewrite = [&](Id &x) {
                if (x != none && canonical[x] != none)
                    x = canonical[x];
            };
            rewrite(op.base);
            rewrite(op.update);
            rewrite(op.guard);
            rewrite(op.receiver);
            for (auto &a : op.inputs)
                rewrite(a.src);
            for (auto &init : op.initializers)
                rewrite(init.second);
        }
    unsigned pointerParams = 0;
    for (const auto &op : n)
        if (op.param != none && (pointer(op) || ref(op)))
            ++pointerParams;
    struct Output {
        Id call, param;
        std::vector<Id> sources;
        bool accumulate;
    };
    std::vector<Output> outputs;
    struct Getter {
        Id call, arg, param;
    };
    std::vector<Getter> getters;
    bool unknownWrite = false, fieldWrites = false;
    for (Id i = 0; i < count; ++i)
        if ((field(n[i]) && changed[i]) || (n[i].op == "store" && n[i].indirect))
            fieldWrites = true;
    for (Id callIndex = 0; callIndex < count; ++callIndex) {
        auto &op = n[callIndex];
        if (op.kind != "call")
            continue;
        if (op.callee.empty() && !op.globalCallback.empty())
            op.callee = "<global:" + op.globalCallback + ">";
        auto it = symbols.find(op.callee);
        const Signature *sig =
            it != symbols.end() && it->second != none ? &summaries[it->second] : nullptr;
        Model model = it == symbols.end() ? library(op.callee) : Model::missing;
        if (it == symbols.end() && model == Model::missing) {
            auto effect = libraryEffect(s, callIndex);
            if (effect == LibraryEffect::read)
                model = Model::read;
            if (effect == LibraryEffect::ordered || op.callee.rfind("callback:", 0) == 0) {
                model = Model::ordered;
                s.issues |= memory;
            }
        }
        if (it == symbols.end() && libraryScan(s, callIndex)) {
            op.callee = "scan-number";
            s.issues |= memory;
            model = Model::transfer;
        }
        if (model == Model::externalCell) {
            if (!op.inputs.empty() || !pointer(op))
                model = Model::missing;
            else
                s.issues |= memory;
        }
        if (model == Model::transfer && op.callee != "strcpy" && op.callee != "strcat" &&
            op.callee != "scan-number") {
            Id len = actual(op, 2);
            if (len != none && n[len].hasConstant && n[len].constant == 0)
                model = Model::read;
        }
        if (model != Model::missing) {
            op.modeled = true;
            op.callee = "model:" + op.callee;
        }
        if (sig && std::count_if(op.inputs.begin(), op.inputs.end(),
                                 [](Input a) { return a.argument != none; }) != sig->params) {
            // Retain the binding and conservatively include variadic actuals.
            for (auto &a : op.inputs)
                if (a.argument >= sig->params)
                    a.argument = none;
            if (!sig->variadic || (sig->params && actual(op, sig->params - 1) == none)) {
                s.issues |= unsupported;
                sig = nullptr;
            }
        }
        if (sig)
            op.referenceArgs = sig->refs;
        if (sig && op.receiver != none) {
            for (auto &arg : op.inputs)
                if (arg.src == op.receiver && arg.argument == none)
                    arg.argument = receiverSlot;
        }
        if (sig && sig->getter != none) {
            Id p = parameterBase(actual(op, sig->getter));
            if (p != none)
                getters.push_back({callIndex, sig->getter, p});
        }
        bool read = (sig && sig->readonly) || model == Model::read || model == Model::externalCell;
        op.bound = sig != nullptr;
        op.readsOnly = read;
        // An unresolved dispatch is still an outgoing transfer. Preserve
        // its arguments for effects queries and retain the unresolved bit.
        op.outgoing = !read;
        if (sig)
            sig->writes.set(op);
        else if (model != Model::missing) {
            Destinations dst;
            if (model == Model::transfer || model == Model::sync)
                dst.args = op.callee == "model:scan-number" ? 4 : 1;
            if (model == Model::ordered) {
                auto arg = libraryDestination(op.callee);
                if (op.callee.rfind("model:callback:", 0) == 0)
                    dst.args = op.writtenArgs;
                else if (arg < 64)
                    dst.args = Mask(1) << arg;
                else
                    dst.unknown();
            }
            dst.set(op);
        }
        if (model == Model::sync) {
            op.name = op.callee + " mutex state";
            op.writeType = "pthread_mutex_t *";
            op.writeField = "mutex state";
        }
        if (sig && !sig->member.empty()) {
            op.writeField = sig->member;
            op.writeType = sig->ownerType;
        }
        if (model == Model::heap) {
            // Allocation creates a fresh region. A resize preserves the
            // common prefix, a duplicate reads its source, and release
            // ends the old lifetime. All actuals remain on the event.
            auto name = op.callee.substr(op.callee.rfind(':') + 1);
            op.fresh = true;
            op.name = name + " region";
            op.tracked = true;
        }
        if (sig && !sig->globalKey.empty() && globals.count(sig->globalKey)) {
            Id slot = globals.at(sig->globalKey);
            if (sig->globalSource == none)
                op.inputs.push_back({slot});
            else if (auto x = actual(op, sig->globalSource); x != none) {
                op.effects[slot] = {x};
                op.tracked = true;
            }
        }
        if (read) {
            op.tracked = true;
            op.referenceArgs.clear();
        }
        if (sig && sig->output != none) {
            Id dst = actual(op, sig->output);
            std::vector<Id> sources;
            for (Id index : sig->from)
                sources.push_back(actual(op, index));
            if (dst != none && std::find(sources.begin(), sources.end(), none) == sources.end()) {
                Id cell = sig->reference ? dst : points[dst];
                if (!sig->member.empty()) {
                    Id root = parameterBase(dst);
                    if (root != none && n[root].type == sig->ownerType) {
                        fieldWrites = true;
                        for (const auto &[key, view] : members) {
                            if (key.second != sig->member || n[key.first].type != sig->ownerType)
                                continue;
                            op.effects[view] = sources;
                            if (pointerParams == 1 && key.first == root && !taken[view])
                                op.tracked = true;
                            else {
                                op.effects[view].push_back(view);
                                op.effectAddress = root;
                                s.issues |= memory;
                            }
                        }
                    }
                } else if (cell != none && n[cell].variable() && !pointer(n[cell]) && !n[cell].array() &&
                           !field(n[cell])) {
                    op.effects[cell] = std::move(sources);
                    if (sig->accumulate)
                        op.effects[cell].push_back(cell);
                    op.referenceArgs.clear();
                    op.tracked = true;
                } else if (!sig->reference && parameterBase(dst) != none) {
                    outputs.push_back(
                        {callIndex, parameterBase(dst), std::move(sources), sig->accumulate});
                    fieldWrites = true;
                    op.tracked = true;
                }
            }
        }
        if (!op.tracked) {
            unknownWrite = true;
            // A partial byte transfer or unknown write must preserve the old
            // label. Add possible new data without claiming a full overwrite.
            for (auto a : op.inputs) {
                if (model == Model::transfer &&
                    a.argument != (op.callee == "model:scan-number" ? 2u : 0u))
                    continue;
                Id base = a.src;
                if (n[base].op == "BitCast" && n[base].inputs.size() == 1)
                    base = n[base].inputs.front().src;
                Id cell = points[base];
                if (cell == none && (n[base].array() || (model == Model::transfer && pointer(n[base]) &&
                                                         n[base].variable())))
                    cell = base;
                if (cell == none)
                    continue;
                auto &deps = op.effects[cell];
                deps.push_back(cell);
                if (sig)
                    for (const auto &f : sig->forwards)
                        if (f.output == a.argument) {
                            auto found = symbols.find(f.lookup);
                            auto consumer = symbols.find(f.consumer);
                            Id key = actual(op, f.selector);
                            if (found != symbols.end() && found->second != none && key != none &&
                                key != cell && consumer != symbols.end() && consumer->second != none &&
                                std::count_if(op.inputs.begin(), op.inputs.end(),
                                              [&](Input in) { return in.src == key; }) == 1 &&
                                (summaries[found->second].selectionOnly & (Mask(1) << f.slot)))
                                op.effectGuards[cell] = key;
                        }
                for (auto arg : op.inputs)
                    if ((arg.argument != none || arg.src == op.receiver) && arg.src != a.src)
                        deps.push_back(arg.src);
                if (!n[cell].array())
                    escaped[cell] = true;
                s.issues |= memory;
            }
        }
        // Read the current contents at the call, rather than the value at
        // address creation. Keep opaque pointer expressions conservative.
        for (auto &a : op.inputs)
            if (points[a.src] != none && a.argument != none)
                a.src = points[a.src];
    }
    // Canonicalize an unchanged local copy of a parameter pointer. A
    // mutable copy can still name that parameter, but only for weak writes.
    std::map<Id, std::unordered_set<Id>> candidates;
    std::vector<bool> weakParam(count);
    auto remember = [&](Id x, Id src) {
        if (points[src] != none)
            candidates[x].insert(points[src]);
        Id param = parameterBase(src);
        if (param != none) {
            candidates[x].insert(param);
            weakParam[param] = true;
        }
    };
    for (Id i = 0; i < count; ++i) {
        auto &op = n[i];
        if (changed[i] && init[i] != none && pointer(op))
            remember(i, init[i]);
        if (op.op == "store" && !op.indirect && op.base != none && pointer(n[op.base]))
            for (auto a : op.inputs)
                remember(op.base, a.src);
        if (points[i] != none) {
            op.tracked = !escaped[points[i]];
            if (op.op == "address" && !op.tracked)
                s.issues |= memory;
        }
        if (op.base != none && op.indirect && points[op.base] != none && op.index == 0) {
            op.destination = none;
            op.base = points[op.base];
            op.indirect = false;
        } else if (op.indirect && op.base != none && points[op.base] != none) {
            s.issues |= memory;
        } else if (op.indirect && op.base != none) {
            Id param = parameterBase(op.base);
            if (param != none)
                op.base = param;
        }
    }
    // Track a single stable pointee as a distinct SSA cell. Parameter
    // identity remains available on the original row for non-load uses.
    std::vector<bool> skip(count), writes(count);
    for (const auto &out : outputs)
        writes[out.param] = true;
    for (const auto &op : n) {
        if (op.base == none || !op.indirect)
            continue;
        if (op.index != 0)
            skip[op.base] = true;
        if (op.op == "store")
            writes[op.base] = true;
    }
    // A single pointer parameter can still alias a named global. A
    // synthetic scalar for *p cannot supply reads of the named object.
    if (std::any_of(n.begin(), n.end(),
                    [](const auto &x) { return x.storage == "global-cell" || x.storage == "static"; }))
        for (Id i = 0; i < count; ++i)
            if (writes[i] && n[i].param != none)
                s.issues |= memory;
    std::vector<Id> cells(count, none);
    for (Id i = 0; i < count; ++i) {
        const auto &x = n[i];
        if (x.param == none || !pointer(x) || !writes[i] || changed[i] || taken[i] || skip[i] ||
            pointerParams != 1 || unknownWrite || weakParam[i] ||
            std::count(x.type.begin(), x.type.end(), '*') != 1)
            continue;
        Node cell;
        cell.kind = "object";
        cell.name = "*" + x.name;
        cell.storage = "stack";
        cell.line = x.line;
        cells[i] = narrow(n.size());
        n.push_back(cell);
    }
    for (Id i = 0; i < count; ++i)
        if (cells[i] != none && !s.blocks.empty())
            n[s.blocks.front()].initializers.emplace_back(cells[i], i);
    // A conditional rebinding is a may-alias, never a strong update.
    // Store only named local candidates and parameter cells actually read.
    std::vector<Id> readParams;
    for (const auto &getter : getters) {
        if (std::find(readParams.begin(), readParams.end(), getter.param) == readParams.end())
            readParams.push_back(getter.param);
        for (auto &a : n[getter.call].inputs)
            if (a.argument == getter.arg)
                a.src = cells[getter.param] != none ? cells[getter.param] : getter.param;
    }
    for (Id i = 0; i < count; ++i) {
        auto &op = n[i];
        if (op.base == none)
            continue;
        if (op.op == "load" && op.indirect && n[op.base].param != none &&
            std::find(readParams.begin(), readParams.end(), op.base) == readParams.end())
            readParams.push_back(op.base);
    }
    for (auto &out : outputs) {
        auto &call = n[out.call];
        Id cell = cells[out.param];
        if (cell != none) {
            if (out.accumulate)
                out.sources.push_back(cell);
            call.effects[cell] = std::move(out.sources);
        } else {
            // A different pointer argument may observe the same write.
            // Preserve both old and new sources when storage is uncertain.
            call.tracked = false;
            call.effectAddress = out.param;
            s.issues |= memory;
            auto weak = [&](Id dst) {
                auto &sources = call.effects[dst];
                sources = out.sources;
                sources.push_back(dst);
            };
            weak(out.param);
            for (Id p : readParams)
                if (p != out.param && n[p].type == n[out.param].type)
                    weak(p);
        }
    }
    // A second incoming pointer can designate the same record. Never
    // equate different member names, even when their scalar types match.
    if (pointerParams > 1 && fieldWrites && !members.empty()) {
        for (Id i = 0; i < count; ++i) {
            auto &op = n[i];
            Id dst = op.op == "store" ? op.base : op.update;
            if (dst == none || !field(n[dst]) || n[dst].inputs.size() != 1 || op.indirect)
                continue;
            Id base = parameterBase(n[dst].inputs.front().src);
            if (base == none)
                continue;
            for (const auto &[key, view] : members) {
                if (key.first == base || key.second != n[dst].name || n[key.first].type != n[base].type)
                    continue;
                op.effects[view] = {view, i};
                op.effectAddress = base;
                s.issues |= memory;
            }
        }
    }
    // Members of a local union share bytes. Keep ordered, weak updates
    // between sibling views, including array members. The export lacks
    // layout information to prove a full overwrite of a different member.
    std::unordered_map<Id, std::vector<Id>> unions;
    for (Id i = 0; i < count; ++i) {
        if (!field(n[i]) || n[i].inputs.size() != 1)
            continue;
        Id root = n[i].inputs.front().src;
        if (n[root].storage != "stack" || pointer(n[root]) || ref(n[root]) ||
            n[root].type.find("union ") == std::string::npos || taken[root] || changed[root])
            continue;
        unions[root].push_back(i);
        n[i].unionMember = true;
    }
    // In a linear local union, an entire scalar can define a same-size
    // sibling view, including a fixed array. Reject escaping or partial
    // writes and reads before the first definition.
    if (s.standardWidths && s.blocks.size() == 1)
        for (const auto &[root, views] : unions) {
            if (views.size() < 2)
                continue;
            Id size = 0;
            bool ok = true, defined = false;
            for (Id id : views) {
                const auto &view = n[id];
                Id bytes = scalarWidth(view.type);
                if (view.array()) {
                    if (view.extent == none || view.extent > 8 ||
                        view.type.find('[') != view.type.rfind('['))
                        ok = false;
                    else
                        bytes *= view.extent;
                }
                if (!bytes || (size && size != bytes) || taken[id])
                    ok = false;
                size = bytes;
            }
            auto memberOf = [&members = views](Id id) {
                return std::find(members.begin(), members.end(), id) != members.end();
            };
            for (Id k : n[s.blocks.front()].body) {
                auto &op = n[k];
                if (op.update != none && memberOf(op.update))
                    ok = false;
                if (!defined) {
                    for (auto a : op.inputs)
                        if (memberOf(a.src))
                            ok = false;
                    for (auto a : op.initializers)
                        if (memberOf(a.second))
                            ok = false;
                    if (op.op == "load" && memberOf(op.base))
                        ok = false;
                }
                if (op.op == "store" && memberOf(op.base)) {
                    if (op.indirect || n[op.base].array())
                        ok = false;
                    defined = true;
                }
                if (op.kind == "call")
                    for (auto a : op.inputs)
                        if (memberOf(a.src))
                            ok = false;
            }
            if (!ok || !defined)
                continue;
            for (Id view : views)
                n[view].tracked = true;
            for (auto &op : n)
                if ((op.op == "store" || op.op == "load") && memberOf(op.base))
                    op.tracked = true;
        }
    for (Id i = 0; i < count; ++i) {
        auto &op = n[i];
        Id dest = op.op == "store" ? op.base : op.update;
        if (dest == none || !n[dest].unionMember || (op.indirect && !n[dest].array()))
            continue;
        for (Id view : unions.at(n[dest].inputs.front().src)) {
            if (view == dest && !op.indirect)
                continue;
            if (n[view].tracked && op.tracked)
                op.effects[view] = {i};
            else {
                op.effects[view] = {view, i};
                s.issues |= memory;
            }
        }
    }
    // A read-only access path may pass through local copies, pointer
    // bitcasts and nested fields. Keep the entire path for explanations.
    // Check the original storage classes before rewriting any field rows.
    std::vector<bool> stable(count);
    if (!fieldWrites && !unknownWrite) {
        for (Id i = 0; i < count; ++i) {
            if (!field(n[i]))
                continue;
            Id cur = i;
            Id snapshot = none;
            for (unsigned depth = 0; depth < 32 && cur != none; ++depth) {
                const auto &node = n[cur];
                if (taken[cur] || node.partial || node.array() || ref(node) ||
                    node.type.find("union ") != std::string::npos ||
                    node.type.find("volatile") != std::string::npos)
                    break;
                if (changed[cur]) {
                    if (pointer(node) && (node.param != none || node.storage == "stack")) {
                        // A local copy captures the old binding even if
                        // the source pointer is reassigned later.
                        n[i].projectionBase = snapshot == none ? cur : snapshot;
                        stable[i] = true;
                    }
                    break;
                }
                if (node.param != none) {
                    stable[i] = true;
                    break;
                }
                if ((field(node) || (node.op == "BitCast" && pointer(node))) && node.inputs.size() == 1)
                    cur = node.inputs.front().src;
                else if (node.storage == "stack" && pointer(node)) {
                    if (snapshot == none)
                        snapshot = cur;
                    cur = init[cur];
                } else
                    break;
            }
        }
    }
    for (Id i = 0; i < count; ++i) {
        auto &op = n[i];
        if (op.base != none && op.indirect && cells[op.base] != none) {
            op.base = cells[op.base];
            op.indirect = false;
        }
        if (op.op == "store" && op.indirect && op.base != none) {
            auto weak = [&](Id dst) {
                auto &sources = op.effects[dst];
                sources.push_back(dst);
                for (auto a : op.inputs)
                    if (a.role == data)
                        sources.push_back(a.src);
                s.issues |= memory;
            };
            if (auto it = candidates.find(op.base); it != candidates.end())
                for (Id cell : it->second)
                    weak(cell);
            // Delay parameter may-alias edges until the memory pass has
            // checked for any reachable observations after the store.
        }
        if (op.op == "load" && op.base != none && n[op.base].storage == "global-cell" &&
            n[op.base].tracked)
            op.tracked = true;
        // Read-only array content has a parameter label and a separate index dependency.
        if (op.op == "load" && op.indirect && op.base != none && n[op.base].param != none &&
            !changed[op.base] && !fieldWrites && !unknownWrite &&
            std::count(n[op.base].type.begin(), n[op.base].type.end(), '*') == 1)
            op.tracked = true;
        if (!field(op) || op.inputs.size() != 1 || op.array())
            continue;
        if (stable[i]) {
            op.storage = "stack";
            op.tracked = true;
            continue;
        }
        Id root = op.inputs.front().src;
        if (!n[root].variable() || changed[root] || taken[root] || n[root].array() ||
            n[root].type.find("union ") != std::string::npos || taken[i])
            continue;
        // The source frontend interns each (base, field) pair. Preserve the
        // original base dependency for paths before the first definition.
        if (pointer(n[root]) &&
            (n[root].param == none || unknownWrite || (pointerParams > 1 && fieldWrites)))
            continue;
        if (n[root].storage == "stack" || n[root].kind == "parameter") {
            op.storage = "stack";
            op.tracked = true;
        }
    }
    modelState(s);
    for (auto &op : n) {
        if (op.op != "store" || !op.indirect || op.base == none || op.tracked ||
            n[op.base].param == none)
            continue;
        auto weak = [&](Id dst) {
            auto &src = op.effects[dst];
            src.push_back(dst);
            for (auto a : op.inputs)
                if (a.role == data)
                    src.push_back(a.src);
            s.issues |= memory;
        };
        weak(op.base);
        for (Id other : readParams)
            if (other != op.base && n[other].type == n[op.base].type)
                weak(other);
    }
    if (!(s.issues & (unsupported | opaque | incomplete | overflow)) &&
        (lower(s, Mode::compact).issues & memory) && versionMemory(original, s))
        return original;
    return s;
}
} // namespace flow
