#pragma once
#include "source.hpp"

namespace flow {
// A signature footprint describes potential destination roots. A pointer
// formal is relative to the caller, separate from implicit global writes.
struct Destinations {
    Mask args = 0;
    std::vector<std::string> globals;
    bool anyArg = false, anyGlobal = false;
    bool join(const Destinations &other) {
        bool changed = false;
        if (other.anyArg && !anyArg) {
            anyArg = true;
            changed = true;
        }
        if (other.anyGlobal && !anyGlobal) {
            anyGlobal = true;
            changed = true;
        }
        if (!anyArg && (other.args & ~args)) {
            args |= other.args;
            changed = true;
        }
        if (!anyGlobal)
            for (const auto &name : other.globals)
                if (std::find(globals.begin(), globals.end(), name) == globals.end()) {
                    changed = true;
                    if (globals.size() >= 32) {
                        anyGlobal = true;
                        break;
                    }
                    globals.push_back(name);
                }
        return changed;
    }
    void unknown() { anyArg = anyGlobal = true; }
    void set(Node &op) const {
        op.writesAnyArg = anyArg;
        op.writtenArgs = args;
        op.writesAnyGlobal = anyGlobal;
        op.writtenGlobals = globals;
    }
};
struct WriteSite {
    bool readOnlyModel = false;
    std::vector<std::pair<Id, Destinations>> actuals;
    bool receiver = false;
    bool map(const Destinations &callee, Destinations &caller) const {
        Destinations out;
        out.globals = callee.globals;
        out.anyGlobal = callee.anyGlobal;
        if (callee.anyArg || receiver)
            out.unknown();
        else {
            Mask unmapped = callee.args;
            for (auto &[pos, dst] : actuals) {
                if (pos >= 64)
                    continue;
                Mask bit = Mask(1) << pos;
                if (callee.args & bit)
                    out.join(dst);
                unmapped &= ~bit;
            }
            if (unmapped)
                out.unknown();
        }
        return caller.join(out);
    }
};

// Flow-insensitive union of all definitions of a possible address.
// A missing base, escaped slot, opaque conversion or unresolved pointee
// keeps the relevant footprint open. Local slots do not escape by name.
class WriteRoots {
    const std::vector<Node> &n;
    std::vector<std::vector<Id>> defs;
    std::vector<bool> taken;

  public:
    explicit WriteRoots(const Source &s) : n(s.nodes), defs(n.size()), taken(n.size()) {
        for (auto &op : n) {
            for (auto [x, a] : op.initializers)
                defs[x].push_back(a);
            if (op.op == "store" && op.base != none && !op.indirect)
                for (auto a : op.inputs)
                    if (a.role == data)
                        defs[op.base].push_back(a.src);
            if (op.op == "address" && !op.indirect)
                for (auto a : op.inputs)
                    if (a.role == data)
                        taken[a.src] = true;
        }
    }
    Destinations trace(Id root, bool dereference) const {
        Destinations result;
        std::vector<std::pair<Id, bool>> todo{{root, dereference}}, seen;
        while (!todo.empty() && !result.anyArg) {
            auto current = todo.back();
            todo.pop_back();
            if (std::find(seen.begin(), seen.end(), current) != seen.end())
                continue;
            seen.push_back(current);
            auto [id, indirect] = current;
            if (id == none || seen.size() > 64) {
                result.unknown();
                break;
            }
            auto &x = n[id];
            if (x.partial || x.kind == "receiver" || x.op == "opaque" ||
                x.type.find("volatile") != std::string::npos) {
                result.unknown();
                break;
            }
            if (x.storage == "field" && x.inputs.size() == 1) {
                if (indirect && !x.array()) {
                    result.unknown();
                    break;
                }
                todo.emplace_back(x.inputs.front().src, x.arrow);
            } else if (x.storage == "static" || x.storage == "global-cell") {
                if (x.name.empty() || (indirect && !x.array()))
                    result.unknown();
                else
                    result.globals.push_back(x.name);
            } else if (x.variable()) {
                if (!indirect && x.type.find('&') == std::string::npos)
                    continue;
                if (taken[id] && !x.array()) {
                    result.unknown();
                    break;
                }
                if (x.param < 64)
                    result.args |= Mask(1) << x.param;
                else if (x.storage != "stack" || (!x.array() && defs[id].empty())) {
                    result.unknown();
                    break;
                }
                if (!x.array())
                    for (Id src : defs[id])
                        todo.emplace_back(src, true);
            } else if (x.op == "address") {
                bool found = false;
                for (auto a : x.inputs)
                    if (a.role == data) {
                        todo.emplace_back(a.src, x.indirect);
                        found = true;
                    }
                if (!found)
                    result.unknown();
            } else if (x.op == "load" && !indirect)
                todo.emplace_back(x.base, x.indirect);
            else if ((x.op == "NoOp" || x.op == "BitCast" || x.op == "ArrayToPointerDecay") &&
                     x.inputs.size() == 1)
                todo.emplace_back(x.inputs.front().src, true);
            else if (x.op == "select" && !x.inputs.empty()) {
                for (auto a : x.inputs)
                    todo.emplace_back(a.src, true);
            } else if (x.op == "NullToPointer" || x.kind == "constant") {
                if (x.op != "NullToPointer" && (!x.hasConstant || x.constant != 0))
                    result.unknown();
            } else
                result.unknown();
        }
        return result;
    }
    WriteSite site(const Node &op) const {
        WriteSite call;
        call.receiver = op.receiver != none;
        for (auto a : op.inputs)
            if (a.argument < 64) {
                auto &x = n[a.src];
                if (x.array() || x.type.find('*') != std::string::npos ||
                    x.type.find('&') != std::string::npos || x.op == "address" ||
                    x.op == "NullToPointer")
                    call.actuals.emplace_back(a.argument, trace(a.src, true));
            }
        return call;
    }
};
} // namespace flow
