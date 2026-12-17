#include "source.hpp"
#include <set>
#include <tuple>

namespace flow {
namespace {
// A guard proves the slot non-null only on the corresponding edge. The
// comparison must finish the predecessor so a later assignment in that
// block cannot invalidate it.
bool excludesNull(const std::vector<Node> &n, Id pred, Id block, Id slot) {
    const auto &b = n[pred];
    Id guard = n[block].guard;
    if (guard == none || b.succ.size() != 2 || b.succ[0] == b.succ[1] || b.body.empty() ||
        b.body.back() != guard || n[slot].storage != "stack")
        return false;
    const auto &test = n[guard];
    bool positive = b.succ[0] == block;
    if (test.partial || test.op != (positive ? "!=" : "==") || test.inputs.size() != 2)
        return false;
    Id a = test.inputs[0].src, c = test.inputs[1].src;
    return (a == slot && n[c].op == "NullToPointer") || (c == slot && n[a].op == "NullToPointer");
}
} // namespace
// A dispatch can be closed only if every predecessor path ends in a
// function reference. Copies read the version at the copy site. Loops
// revisit (block, position, slot, non-null proof) until the set stabilizes.
std::vector<Id> reachingTargets(const Source &s, Id call) {
    const auto &n = s.nodes;
    if (n[call].callback == none || n[call].block == none)
        return {};
    std::set<Id> taken, targets;
    for (const auto &op : n)
        if (op.op == "address" && !op.indirect && !op.inputs.empty())
            taken.insert(op.inputs.front().src);
    using State = std::tuple<Id, Id, Id, bool>;
    std::set<State> seen;
    const auto &body = n[n[call].block].body;
    std::vector<State> todo{{n[call].block,
                             narrow(std::find(body.begin(), body.end(), call) - body.begin()),
                             n[call].callback, false}};
    while (!todo.empty()) {
        auto state = todo.back();
        todo.pop_back();
        if (!seen.insert(state).second)
            continue;
        auto [block, pos, slot, nonnull] = state;
        const auto &x = n[slot];
        if (taken.count(slot) || x.partial || x.type.find("volatile") != std::string::npos)
            return {};
        if (nonnull && x.op == "NullToPointer")
            continue;
        if (!x.reference.empty() || !x.table.empty() || x.op == "select" ||
            (x.op == "load" && x.base != none && !n[x.base].table.empty())) {
            targets.insert(slot);
            continue;
        }
        if (x.op == "load" && x.index == 0 && x.inputs.empty() && x.base != none &&
            n[x.base].type.find("(*)(") != std::string::npos) {
            todo.emplace_back(block, pos, x.base, nonnull);
            continue;
        }
        if ((x.op == "NoOp" || x.op == "BitCast") && x.inputs.size() == 1) {
            Id src = x.inputs.front().src;
            // An explicit cast to a matching callback typedef can retain
            // the function type on the input and the pointer on the output.
            auto pointer = x.type.find("(*)(");
            if (n[src].type == x.type ||
                (x.op == "NoOp" && n[src].op == "reference" && pointer != std::string::npos &&
                 x.type.substr(0, pointer) + x.type.substr(pointer + 3) == n[src].type)) {
                todo.emplace_back(block, pos, src, nonnull);
                continue;
            }
        }
        const bool global = x.storage == "global-cell";
        if (!global && x.storage != "stack")
            return {};
        const auto &b = n[block];
        bool found = false;
        for (;;) {
            const auto &op = n[pos ? b.body[pos - 1] : block];
            for (auto [dst, src] : op.initializers)
                if (dst == slot) {
                    todo.emplace_back(block, pos ? pos - 1 : 0, src, nonnull);
                    found = true;
                }
            if (found || !pos)
                break;
            --pos;
            if (op.op == "store" && !op.indirect && op.base == slot) {
                if (op.inputs.size() != 1)
                    return {};
                todo.emplace_back(block, pos, op.inputs.front().src, nonnull);
                found = true;
                break;
            }
            if (op.update == slot || op.partial || op.op == "opaque" ||
                (global && (op.kind == "call" || (op.op == "store" && op.indirect))))
                return {};
        }
        if (!found) {
            if (b.pred.empty() || block == s.blocks.front())
                return {};
            for (Id pred : b.pred)
                todo.emplace_back(pred, narrow(n[pred].body.size()), slot,
                                  nonnull || excludesNull(n, pred, block, slot));
        }
    }
    return {targets.begin(), targets.end()};
}

// Source CFGs can include a syntactic continuation after a terminating
// assertion. Remove only a proven literal arm and the post-termination
// edge, without changing an unknown condition or a user-defined handler.
void trimAssertions(Source &s) {
    auto &n = s.nodes;
    for (Id b : s.blocks) {
        auto &block = n[b];
        auto drop = [&](Id other) {
            auto &pred = n[other].pred;
            pred.erase(std::remove(pred.begin(), pred.end(), b), pred.end());
        };
        for (auto it = block.body.begin(); it != block.body.end(); ++it) {
            if (n[*it].callee != "model:__assert_fail")
                continue;
            for (Id other : block.succ)
                drop(other);
            block.succ.clear();
            block.body.erase(it + 1, block.body.end());
            break;
        }
        if (block.succ.size() != 2 || block.succ[0] == block.succ[1])
            continue;
        Id guard = n[block.succ[0]].guard;
        if (guard == none || guard != n[block.succ[1]].guard || n[guard].kind != "constant" ||
            !n[guard].hasConstant)
            continue;
        Id taken = block.succ[n[guard].constant ? 0 : 1];
        if (std::none_of(n[taken].body.begin(), n[taken].body.end(),
                         [&](Id k) { return n[k].callee == "model:__assert_fail"; }))
            continue;
        drop(block.succ[n[guard].constant ? 1 : 0]);
        block.succ = {taken};
    }
}

// Select an ordered memory domain only when all operations have a
// representation. Keep the original scalar projection and its diagnostics
// for open dispatch, incomplete addresses and unsupported storage.
bool versionMemory(Source &s, const Source &resolved) {
    if (s.issues || s.missingOperand || s.blocks.empty() || !s.standardWidths)
        return false;
    auto &n = s.nodes;
    bool used = false;
    for (Id i = 0; i < n.size(); ++i) {
        auto &x = n[i];
        const auto &old = resolved.nodes[i];
        bool constRef = x.storage == "stack" && x.type.rfind("const ", 0) == 0 && x.type.size() >= 2 &&
                        x.type.substr(x.type.size() - 2) == " &";
        if (constRef) {
            unsigned bindings = 0;
            for (auto &op : n) {
                if (op.update == i || (op.op == "store" && op.base == i))
                    return false;
                for (auto [dest, src] : op.initializers)
                    if (dest == i && src != i)
                        ++bindings;
            }
            if (bindings != 1)
                return false;
            x.tracked = true;
        }
        if (x.partial || x.op == "opaque" || x.op == "destroy" || x.op == "throw" ||
            x.type.find("volatile") != std::string::npos ||
            x.type.find("_Atomic") != std::string::npos ||
            (x.type.find("union ") != std::string::npos && x.storage != "field") ||
            (!constRef && x.type.find('&') != std::string::npos) ||
            x.op.find("atomic") != std::string::npos)
            return false;
        if (x.storage == "field") {
            if (x.inputs.size() != 1 || x.name.empty() || x.inputs[0].src == i)
                return false;
            x.member = true;
            x.resident = true;
        }
        if (x.storage == "global-cell" || x.storage == "static" || (x.variable() && x.array())) {
            if (x.name.empty() || x.type.empty())
                return false;
            x.resident = true;
        }
        if (x.op == "address") {
            if (x.inputs.empty())
                return false;
            // In &p[i] the index may precede p in the edge list. Neither
            // local slot escapes when taking the address of an element.
            if (!x.indirect)
                for (auto a : x.inputs)
                    if (a.role == data && n[a.src].variable())
                        n[a.src].resident = true;
        }
        if (x.kind == "call") {
            if ((!old.modeled && !old.bound) || !old.referenceArgs.empty() || old.callee.empty())
                return false;
            x.callee = old.callee;
            // Carry the resolved slots (including receivers and variadic
            // actuals), without importing later scalar rewrites or extra edges.
            for (size_t j = 0; j < x.inputs.size() && j < old.inputs.size(); ++j)
                if (x.inputs[j].src == old.inputs[j].src)
                    x.inputs[j].argument = old.inputs[j].argument;
            if (old.bound && x.receiver != none)
                for (auto &a : x.inputs)
                    if (a.src == x.receiver && a.argument == none)
                        a.argument = receiverSlot;
            x.bound = old.bound;
            x.modeled = old.modeled;
            x.readsOnly = old.readsOnly;
            x.outgoing = old.outgoing;
            x.tracked = true;
            if (x.modeled)
                x.name = x.callee;
            x.writeField = old.writeField;
            x.writeType = old.writeType;
            x.writesAnyGlobal = old.writesAnyGlobal;
            x.writesAnyArg = old.writesAnyArg;
            x.writtenArgs = old.writtenArgs;
            x.writtenGlobals = old.writtenGlobals;
            x.fresh = old.fresh;
            if (x.outgoing && !old.fresh)
                x.range = x.callee;
            if (x.outgoing)
                used = true;
        }
        if (x.op == "store" || x.op == "load") {
            if (x.base == none || (x.indirect && x.index == none &&
                                   std::none_of(x.inputs.begin(), x.inputs.end(),
                                                [](auto a) { return a.role == address; })))
                return false;
            if (x.op == "store" && x.inputs.empty())
                return false;
        }
    }
    for (auto &op : n) {
        Id x = op.op == "store" ? op.base : op.update;
        if (x != none && (op.indirect || n[x].resident)) {
            if (op.type.empty() && n[x].type.empty())
                return false;
            op.range = op.type.empty() ? n[x].type : op.type;
            if (op.indirect || n[x].member || n[x].storage == "global-cell" || n[x].storage == "static")
                op.destination = x;
            used = true;
        }
        if (op.resident || op.op == "address" || op.op == "load" || op.op == "store" ||
            (op.param != none && op.type.find('*') != std::string::npos)) {
            op.tracked = true;
            used = true;
        }
    }
    if (!used)
        return false;
    trimAssertions(s);
    Node root;
    root.kind = "object";
    root.name = "incoming memory";
    root.storage = "stack";
    s.heap = narrow(n.size());
    n.push_back(std::move(root));
    return true;
}
} // namespace flow
