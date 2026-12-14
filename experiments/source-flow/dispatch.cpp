#include "dispatch.hpp"
#include <sstream>

namespace flow {
void VirtualDispatch::load(const std::string &path) {
    std::ifstream in(path);
    require(bool(in), "cannot read virtual dispatch profile");
    for (std::string line; std::getline(in, line);) {
        if (line.empty() || line.front() == '#')
            continue;
        std::istringstream row(line);
        std::vector<std::string> targets;
        for (std::string name; row >> name;) {
            require(std::find(targets.begin(), targets.end(), name) == targets.end(),
                    "duplicate virtual target");
            signatures.emplace(name, "");
            targets.push_back(name);
        }
        require(targets.size() >= 2 && slots.emplace(targets.front(), targets).second,
                "bad virtual dispatch slot");
    }
}

void VirtualDispatch::observe(const Source &s) {
    auto it = signatures.find(s.symbol);
    if (it == signatures.end())
        return;
    // Any duplicate, incomplete definition or mismatched prototype keeps
    // the slot open. Restrict this profile to zero-argument methods.
    if (!it->second.empty() || s.issues || s.missingOperand || s.params ||
        s.nodes.front().type.find("()") == std::string::npos)
        it->second = "?";
    else
        it->second = s.name + "\t" + s.nodes.front().type;
}

void VirtualDispatch::attach(Source &s, Id k, const std::string &symbol) const {
    auto it = slots.find(symbol);
    if (it == slots.end())
        return;
    const auto &signature = signatures.at(symbol);
    auto &call = s.nodes[k];
    if (call.receiver == none || call.callback != none || call.block == none ||
        call.inputs.size() != 1 || signature.empty() || signature == "?" ||
        signature.rfind(call.name + "\t", 0) != 0)
        return;
    for (const auto &target : it->second)
        if (signatures.at(target) != signature)
            return;
    // Keep the receiver argument separate from the selector: an override
    // can return 'this' while the base implementation returns a constant.
    Node selector;
    selector.kind = "operation";
    selector.op = "virtual slot";
    selector.name = call.name;
    selector.line = call.line;
    selector.block = call.block;
    selector.inputs = {{call.receiver}};
    selector.table = it->second;
    call.callback = narrow(s.nodes.size());
    auto &body = s.nodes[call.block].body;
    body.insert(std::find(body.begin(), body.end(), k), call.callback);
    s.nodes.push_back(std::move(selector));
}

namespace {
bool collect(const Source &s, Id id, std::vector<std::string> &refs, unsigned depth = 0) {
    if (id == none || depth > 32)
        return false;
    const auto &x = s.nodes[id];
    if (x.partial || x.type.find("volatile") != std::string::npos)
        return false;
    if (x.op == "reference" || x.storage == "global-cell") {
        if (x.reference.empty())
            return false;
        refs.push_back(x.reference);
        return true;
    }
    // A table on an expression contains the complete set after projection
    // and constant indexing. Never collect a bare array as a callee.
    if (!x.table.empty() && !x.array()) {
        refs.insert(refs.end(), x.table.begin(), x.table.end());
        return true;
    }
    if (x.op == "load" && x.base != none) {
        const auto &src = s.nodes[x.base];
        if (src.array() && !src.table.empty() && !src.partial &&
            src.type.find("volatile") == std::string::npos) {
            if (x.index < src.table.size())
                refs.push_back(src.table[x.index]);
            else if (x.index == none && x.inputs.size() == 1 && x.inputs.front().role == address)
                refs.insert(refs.end(), src.table.begin(), src.table.end());
            else
                return false;
            return true;
        }
        if (x.index == 0 && x.inputs.empty() && src.type.find("(*") != std::string::npos)
            return collect(s, x.base, refs, depth + 1);
    }
    if (x.op == "select" && x.inputs.size() == 2)
        return collect(s, x.inputs[0].src, refs, depth + 1) &&
               collect(s, x.inputs[1].src, refs, depth + 1);
    return false;
}
} // namespace

std::vector<std::string> dispatchReferences(const Source &s, Id k) {
    std::vector<std::string> refs;
    if (collect(s, s.nodes[k].callback, refs))
        return refs;
    refs.clear();
    for (Id target : reachingTargets(s, k))
        if (!collect(s, target, refs))
            return {};
    return refs;
}

// Lower a closed target set as exclusive CFG arms. Each arm starts with
// the same incoming memory. The continuation joins both the call result
// and whatever each callee wrote, including when the result is unused.
void expandDispatch(Source &s, Id k, const std::vector<std::string> &targets) {
    auto &n = s.nodes;
    const Node original = n[k];
    Id entry = original.block;
    require(entry != none && targets.size() >= 2, "invalid dispatch");
    auto append = [&](Node node) {
        Id id = narrow(n.size());
        n.push_back(std::move(node));
        return id;
    };
    auto block = [&](Id guard) {
        Node b;
        b.kind = "block";
        b.guard = guard;
        b.line = original.line;
        Id id = append(std::move(b));
        s.blocks.push_back(id);
        return id;
    };
    auto edge = [&](Id from, Id to) {
        n[from].succ.push_back(to);
        n[to].pred.push_back(from);
    };
    Id continuation = block(none);
    auto &head = n[entry].body;
    auto pos = std::find(head.begin(), head.end(), k);
    require(pos != head.end(), "dispatch missing block");
    auto &rest = n[continuation];
    rest.body.assign(pos, head.end());
    head.erase(pos, head.end());
    for (Id op : rest.body)
        n[op].block = continuation;
    rest.succ.swap(n[entry].succ);
    for (Id next : rest.succ)
        for (auto &pred : n[next].pred)
            if (pred == entry)
                pred = continuation;
    for (auto &op : n)
        for (auto &input : op.inputs)
            if (input.pred == entry)
                input.pred = continuation;
    n[k].op = "dispatch";
    n[k].kind = "operation";
    n[k].indirect = false;
    n[k].callback = none;
    n[k].inputs.clear();
    // A balanced tree keeps the guard chain on any arm logarithmic even
    // for large tables. The labels identify sets of actual symbols, not
    // an assumed mapping from the runtime subscript to a target number.
    auto split = [&](auto &&self, Id arm, size_t first, size_t end) -> void {
        if (end - first > 1) {
            size_t mid = first + (end - first) / 2;
            Node match;
            match.op = mid == first + 1 ? "target equals" : "target in";
            match.kind = "operation";
            match.name = targets[first];
            for (size_t i = first + 1; i < mid; ++i)
                match.name += ", " + targets[i];
            match.block = arm;
            match.line = original.line;
            match.inputs = {{original.callback}};
            Id cond = append(std::move(match));
            n[arm].body.push_back(cond);
            Id left = block(cond);
            Id right = block(cond);
            edge(arm, left);
            edge(arm, right);
            self(self, left, first, mid);
            self(self, right, mid, end);
            return;
        }
        Node alt = original;
        alt.block = arm;
        alt.name = alt.callee = targets[first];
        alt.callback = none;
        alt.initializers.clear();
        Id result = append(std::move(alt));
        n[arm].body.push_back(result);
        n[k].inputs.push_back({result, none, arm, data});
        edge(arm, continuation);
    };
    split(split, entry, 0, targets.size());
}
} // namespace flow
