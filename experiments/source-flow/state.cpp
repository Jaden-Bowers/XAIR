#include "source.hpp"
#include <set>

namespace flow {
namespace {
bool pointerLike(const Node &n) {
    return n.array() || n.type.find('*') != std::string::npos || n.type.find('&') != std::string::npos;
}

// Compute the strict future / past of memory events. A loop back edge
// can make even the last store visible to a read at the top of the loop.
std::vector<bool> reaches(const Source &s, const std::vector<bool> &events, bool reverse) {
    const auto &n = s.nodes;
    std::vector<bool> active(n.size()), result(n.size());
    std::vector<Id> todo;
    auto extend = [&](Id b) {
        for (Id other : reverse ? n[b].pred : n[b].succ)
            if (!active[other]) {
                active[other] = true;
                todo.push_back(other);
            }
    };
    for (Id b : s.blocks)
        if (std::any_of(n[b].body.begin(), n[b].body.end(), [&](Id i) { return events[i]; }))
            extend(b);
    while (!todo.empty()) {
        Id b = todo.back();
        todo.pop_back();
        extend(b);
    }
    for (Id b : s.blocks) {
        bool found = active[b];
        const auto &seq = n[b].body;
        for (size_t j = 0; j < seq.size(); ++j) {
            Id i = seq[reverse ? seq.size() - 1 - j : j];
            result[i] = found;
            found = found || events[i];
        }
    }
    return result;
}
// A streaming copy can read overlapping source and destination bytes.
// Represent each address relative to its original pointer value.
Id width(const std::string &t) {
    if (t.rfind("const ", 0) == 0)
        return width(t.substr(6));
    if (t == "char" || t == "unsigned char" || t == "signed char")
        return 1;
    if (t == "short" || t == "unsigned short")
        return 2;
    if (t == "int" || t == "unsigned int" || t == "float")
        return 4;
    if (t == "double")
        return 8;
    return 0;
}
void streams(Source &s) {
    if (!s.standardWidths || s.blocks.size() != 1)
        return;
    auto &n = s.nodes;
    auto &seq = n[s.blocks.front()].body;
    std::map<Id, Id> offsets;
    std::map<Id, std::pair<Id, Id>> positions;
    std::set<Id> loads, stores;
    bool advanced = false;
    std::vector<Id> ops;
    for (Id i : seq) {
        const auto &op = n[i];
        if ((op.kind == "call" &&
             (!op.readsOnly || std::any_of(op.inputs.begin(), op.inputs.end(),
                                           [&](Input a) { return pointerLike(n[a.src]); }))) ||
            op.member || op.partial || op.op == "address")
            return;
        if (op.update != none && n[op.update].param != none) {
            advanced = true;
            const auto &t = n[op.update].type;
            if (std::count(t.begin(), t.end(), '*') != 1 || t.find("volatile") != std::string::npos)
                return;
            Id &off = offsets[op.update];
            if (op.op == "++" && op.postfix)
                positions[i] = {op.update, off++};
            else if (op.op == "+=" && op.inputs.size() == 2) {
                auto &delta = n[op.inputs.back().src];
                if (!delta.hasConstant || delta.constant < 0 || delta.constant > 65535)
                    return;
                off += Id(delta.constant);
            } else
                return;
        }
        if (op.op == "BitCast" && op.inputs.size() == 1) {
            Id base = op.inputs.front().src;
            if (n[base].param != none && pointerLike(n[base]))
                positions[i] = {base, offsets[base]};
        }
        if (op.op != "store" && op.op != "load")
            continue;
        if (!op.indirect || op.base == none || !width(op.type) || !op.effects.empty())
            return;
        if (op.index > 65535)
            return;
        if (positions.count(op.base) && op.index == 0)
            positions[i] = positions.at(op.base);
        else if (n[op.base].param != none && pointerLike(n[op.base]))
            positions[i] = {op.base, offsets[op.base] + op.index};
        else
            return;
        (op.op == "store" ? stores : loads).insert(positions.at(i).first);
        ops.push_back(i);
    }
    if (!advanced || stores.empty() || ops.size() > 32)
        return;
    for (Id l : loads)
        if (stores.count(l))
            return;
    for (Id i : ops) {
        auto &op = n[i];
        op.width = width(op.type);
        op.tracked = true;
        op.streamBase = positions.at(i).first;
        op.elementOffset = positions.at(i).second;
    }
}
} // namespace

Id scalarWidth(const std::string &t) {
    return width(t.substr(0, t.find('[')));
}

void modelState(Source &s) {
    streams(s);
    auto &n = s.nodes;
    const Id count = narrow(n.size());
    std::vector<bool> read(count), write(count), clobber(count), changed(count), addressed(count);
    std::map<std::string, std::set<Id>> writers;
    std::vector<Id> init(count, none);
    auto shared = [&](Id x) {
        return x != none && (n[x].member || n[x].storage == "global-cell" || n[x].storage == "static");
    };
    for (Id i = 0; i < count; ++i) {
        const auto &op = n[i];
        for (auto [x, src] : op.initializers) {
            init[x] = src;
            if (shared(src))
                read[i] = true;
        }
        if (op.op == "address" && !op.indirect && !op.inputs.empty())
            addressed[op.inputs.front().src] = true;
        if (op.op == "load" && op.indirect)
            read[i] = true;
        if (op.kind == "call") {
            for (auto a : op.inputs)
                if (pointerLike(n[a.src]))
                    read[i] = true;
            if (!op.tracked)
                clobber[i] = write[i] = true;
        }
        for (auto a : op.inputs)
            if (shared(a.src))
                read[i] = true;
        if (shared(op.base) && (op.indirect || op.op == "load"))
            read[i] = true;
        if (shared(op.update))
            read[i] = true;
        Id dst = op.op == "store" ? op.base : op.update;
        if (dst != none && !op.indirect)
            changed[dst] = true;
        if (op.destination != none || op.outgoing) {
            write[i] = true;
            if (op.destination != none && n[op.destination].member && !op.indirect)
                writers[n[op.destination].name].insert(op.destination);
            else if (op.indirect)
                clobber[i] = true;
        }
    }
    for (Id b : s.blocks) {
        for (Id succ : n[b].succ) {
            Id g = n[succ].guard;
            if (shared(g) && !n[b].body.empty())
                read[n[b].body.back()] = true;
        }
    }
    auto future = reaches(s, read, true);
    // Treat the incoming value of a defined global like an SSA input,
    // with ordered writes and matched accessors. An escaping address or an
    // unmodeled call can invalidate that version.
    std::vector<unsigned> uses(count), readUses(count);
    bool unknownCall = false;
    for (const auto &op : n) {
        if (op.kind == "call" && !op.tracked)
            unknownCall = true;
        for (auto a : op.inputs) {
            ++uses[a.src];
            if (op.kind == "call" && op.readsOnly && op.bound)
                ++readUses[a.src];
        }
        for (auto p : op.initializers)
            ++uses[p.second];
        if (op.base != none)
            ++uses[op.base];
    }
    std::vector<bool> escaped(count);
    for (Id i = 0; i < count; ++i)
        if (n[i].op == "address" && n[i].inputs.size() == 1) {
            Id x = n[i].inputs.front().src;
            if (n[x].storage != "global-cell")
                continue;
            if (uses[i] != 0 && uses[i] == readUses[i])
                n[i].tracked = true;
            else
                escaped[x] = true;
        }
    for (Id i = 0; i < count; ++i)
        if (!n[i].globalKey.empty()) {
            if (escaped[i] || unknownCall)
                s.issues |= memory;
            else
                n[i].tracked = true;
        }
    auto prior = reaches(s, write, false);
    auto priorUnknown = reaches(s, clobber, false);
    std::vector<bool> exposed(count);
    for (Id i = 0; i < count; ++i)
        if (priorUnknown[i]) {
            for (auto a : n[i].inputs)
                exposed[a.src] = true;
            for (auto a : n[i].initializers)
                exposed[a.second] = true;
            if (n[i].base != none && n[i].indirect)
                exposed[n[i].base] = true;
        }
    for (Id i = 0; i < count; ++i) {
        auto &op = n[i];
        if (op.tracked || op.partial)
            continue;
        // A terminal store needs the exact value, address and guards at
        // its output port. It cannot alter a read earlier in this CFG.
        if (op.op == "store" && op.indirect && op.base != none && !future[i] && op.effects.empty() &&
            !op.inputs.empty() && !n[op.base].partial &&
            (op.index != none ||
             std::any_of(op.inputs.begin(), op.inputs.end(), [](auto a) { return a.role == address; })))
            op.tracked = true;
        if (op.kind == "call" && op.bound && op.outgoing && !future[i] && op.effects.empty() &&
            op.referenceArgs.empty())
            op.tracked = true;
        if (op.op == "load" && op.indirect && op.base != none && !prior[i] && !n[op.base].partial &&
            !n[op.base].unionMember &&
            (op.index != none ||
             std::any_of(op.inputs.begin(), op.inputs.end(), [](auto a) { return a.role == address; })))
            op.tracked = true;
        if (!op.member || op.inputs.size() != 1 || op.unionMember || addressed[i] || op.name.empty() ||
            exposed[i])
            continue;
        Id root = op.inputs.front().src;
        if (n[root].type.find("union ") != std::string::npos || n[root].partial || addressed[root] ||
            n[root].type.find("volatile") != std::string::npos)
            continue;
        auto it = writers.find(op.name);
        if (it == writers.end() || (it->second.count(i) == 0 &&
                                    std::all_of(it->second.begin(), it->second.end(), [&](Id other) {
                                        if (n[other].inputs.size() != 1)
                                            return false;
                                        const auto &a = n[root].type;
                                        const auto &b = n[n[other].inputs.front().src].type;
                                        auto type = [](const std::string &t) {
                                            return t.substr(t.rfind("const ", 0) == 0 ? 6 : 0);
                                        };
                                        return !a.empty() && !b.empty() && type(a) != type(b);
                                    }))) {
            // Read-only projection over a live pointer or stable base.
            if (n[root].variable() && !n[root].member && !n[root].array() &&
                (n[root].param != none || n[root].storage == "stack")) {
                if (changed[root])
                    op.projectionBase = root;
                op.storage = "stack";
                op.tracked = true;
            } else if (n[root].member && n[root].tracked && !changed[root]) {
                op.storage = "stack";
                op.tracked = true;
            } else if (!n[root].variable() && n[root].op == "load" && n[root].tracked) {
                op.storage = "stack";
                op.tracked = true;
            } else if (!n[root].variable() && n[root].kind != "call" && n[root].inputs.size() == 1 &&
                       (n[root].op == "BitCast" || n[root].op == "NoOp")) {
                op.storage = "stack";
                op.tracked = true;
            }
        } else if (it->second.size() == 1 && *it->second.begin() == i && !changed[root] &&
                   (n[root].param != none || (n[root].storage == "stack" && init[root] != none))) {
            op.storage = "stack";
            op.tracked = true;
        }
    }
}
} // namespace flow
