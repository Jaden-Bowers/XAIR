#include "affine.hpp"
#include "library.hpp"
#include <set>
#include <tuple>

namespace flow {
namespace {
struct Vertex {
    std::string label;
    Id line, block, param = none, call = none, region = 0;
    std::vector<Edge> deps;
};
struct Region {
    Id parent, header, size;
    bool loop, yes;
};
using State = std::unordered_map<Id, Id>;

class Lower {
    const Source &s;
    const std::vector<Node> &n;
    bool ssa, regional, poly;
    Plan plan;
    std::vector<Vertex> v;
    std::vector<State> exitDefs, entryDefs;
    std::map<Id, State> referenceWrites;
    std::vector<std::vector<Id>> scopes;
    std::vector<Region> regions{{0, none, 0, false, false}};
    std::vector<Id> conditions;
    std::vector<Id> selectors;
    std::vector<Id> outputs;
    std::map<Id, Id> versions;
    std::map<Id, Id> events;
    std::map<Id, Id> versionAddresses;
    std::map<Id, Id> addresses;
    // Only follow an unescaped local pointer with a single definition.
    // For a rebinding, an address-taken pointer slot or a load through a
    // pointer to pointer, the target remains unknown.
    std::vector<Id> bindings;
    void findBindings() {
        bindings.assign(n.size(), none);
        std::vector<bool> changed(n.size());
        auto bind = [&](Id slot, Id value) {
            if (slot != none) {
                bindings[slot] = changed[slot] ? none : value;
                changed[slot] = true;
            }
        };
        for (auto &op : n) {
            for (auto [x, src] : op.initializers)
                bind(x, src);
            bind(op.update, none);
            if (op.op == "store" && !op.indirect)
                bind(op.base, op.inputs.size() == 1 ? op.inputs.front().src : none);
            if (op.op == "address" && !op.indirect)
                for (auto a : op.inputs)
                    if (a.role == data)
                        bind(a.src, none);
        }
    }
    Id objectOf(Id cell, bool indirect) const {
        for (unsigned depth = 0; cell != none && depth < 32; ++depth) {
            auto &x = n[cell];
            if (x.type.find('&') != std::string::npos)
                return none;
            // A pointer to an array is not a named array object.
            if (indirect && (!x.array() || x.param != none || x.type.find("(*") != std::string::npos)) {
                if (x.storage == "stack")
                    cell = bindings[cell];
                else if (x.op == "address") {
                    cell = none;
                    for (auto a : x.inputs)
                        if (a.role == data) {
                            if (cell != none)
                                return none;
                            cell = a.src;
                        }
                    indirect = x.indirect;
                } else if ((x.op == "NoOp" || x.op == "BitCast" || x.op == "ArrayToPointerDecay") &&
                           x.inputs.size() == 1)
                    cell = x.inputs.front().src;
                else {
                    // Reallocation can preserve the original address.
                    if (!x.fresh || x.callee.find(":realloc") != std::string::npos)
                        return none;
                    return cell;
                }
            } else if (x.member && x.inputs.size() == 1) {
                cell = x.inputs.front().src;
                indirect = x.arrow;
            } else if (x.op == "load") {
                cell = x.base;
                indirect = x.indirect;
            } else if (x.storage == "global-cell" || x.storage == "stack" || x.storage == "static" ||
                       x.param != none)
                return cell;
            else
                break;
        }
        return none;
    }
    bool callDisjoint(const Node &call, Id object) const {
        if (call.receiver != none || call.writesAnyGlobal || call.writesAnyArg)
            return false;
        // Implicit global effects and writes via explicit arguments are
        // independent. A missing actual or an unknown pointee may overlap.
        if (object == none)
            return !call.writtenArgs && call.writtenGlobals.empty();
        auto &obj = n[object];
        if (std::find(call.writtenGlobals.begin(), call.writtenGlobals.end(), obj.name) !=
            call.writtenGlobals.end())
            return false;
        Mask pending = call.writtenArgs;
        for (auto a : call.inputs) {
            if (a.argument >= 64 || !(pending & (Mask(1) << a.argument)))
                continue;
            Id other = objectOf(a.src, true);
            if (other == none || other == object)
                return false;
            pending &= ~(Mask(1) << a.argument);
        }
        return !pending;
    }
    struct Probe {
        Id cell, element;
        bool indirect;
    };
    bool disjoint(const Node &op, Probe p) const {
        auto &read = n[p.cell];
        Id object = objectOf(p.cell, p.indirect);
        if (op.kind == "call" && callDisjoint(op, object))
            return true;
        Id dst = op.op == "store" ? op.base : op.update;
        if (object != none && dst != none) {
            Id written = objectOf(dst, op.indirect);
            if (written != none && written != object)
                return true;
        }
        if (read.member && !p.indirect) {
            const auto &owner = n[read.inputs.front().src].type;
            if (owner.find("union ") != std::string::npos)
                return false;
            if (!op.writeField.empty() && !owner.empty() && owner == op.writeType &&
                op.writeField != read.name)
                return true;
            if (dst != none && n[dst].member && !op.indirect && n[dst].name != read.name &&
                !owner.empty() && n[n[dst].inputs.front().src].type == owner)
                return true;
        }
        return dst != none && object == p.cell && op.indirect && read.array() && op.base == p.cell &&
               p.element != none && op.index != none && p.element != op.index &&
               read.type.find('[') == read.type.rfind('[');
    }
    Id reachingMemory(Id prior, Probe p) const {
        size_t steps = 0;
        while (steps++ < events.size() && events.count(prior) && !v[prior].deps.empty() &&
               disjoint(n[events.at(prior)], p))
            prior = v[prior].deps.front().to;
        return prior;
    }
    using ProbeKey = std::tuple<Id, Id, bool>;
    std::map<ProbeKey, std::vector<std::pair<Id, Id>>> reads;
    std::set<Id> memoryGates, arms;
    void readMemory(Id dest, Id state, Probe p) {
        if (state != s.heap)
            reads[{p.cell, p.element, p.indirect}].emplace_back(dest, narrow(v[dest].deps.size()));
        link(dest, state, data, possibleWrite);
    }
    // Project the persistent memory map at a read, not at a write. Keep
    // all writes on the output ports and on reads of any other location.
    // Only the predecessor edge is versioned; never clone the actual call,
    // store, address computations, or its guard.
    Id project(Id state, Probe p, State &memo, size_t &budget, unsigned depth = 0) {
        if (state == s.heap || depth >= 128 || !budget)
            return state;
        auto [it, fresh] = memo.emplace(state, state);
        if (!fresh)
            return it->second; // A back edge retains the unfiltered state.
        size_t cost = 1 + v[state].deps.size();
        if (cost > budget)
            return state;
        budget -= cost;
        auto follow = [&](Id x) { return project(x, p, memo, budget, depth + 1); };
        Id result = state;
        if (events.count(state) && !v[state].deps.empty()) {
            Id prev = v[state].deps.front().to;
            Id filtered = follow(prev);
            if (disjoint(n[events.at(state)], p))
                result = filtered;
            else if (filtered != prev) {
                Vertex copy = v[state];
                copy.deps.front().to = filtered;
                result = narrow(v.size());
                v.push_back(std::move(copy));
            }
        } else if (memoryGates.count(state) && !v[state].deps.empty()) {
            // A conditional write to a disjoint location can make both
            // arms identical. The branch then cannot select this value.
            Vertex gate = v[state];
            bool changed = false, same = true;
            Id common = none;
            for (auto &edge : gate.deps) {
                Id arm = edge.to;
                bool wrapped = arms.count(arm);
                Id prev = wrapped ? v[arm].deps.back().to : arm;
                Id filtered = follow(prev);
                if (common == none)
                    common = filtered;
                same &= common == filtered;
                if (filtered == prev)
                    continue;
                changed = true;
                if (wrapped) {
                    size_t armCost = 1 + v[arm].deps.size();
                    if (armCost > budget)
                        return state;
                    budget -= armCost;
                    Vertex copy = v[arm];
                    copy.deps.back().to = filtered;
                    edge.to = narrow(v.size());
                    v.push_back(std::move(copy));
                } else
                    edge.to = filtered;
            }
            if (same)
                result = common;
            else if (changed) {
                result = narrow(v.size());
                v.push_back(std::move(gate));
            }
        }
        return memo[state] = result;
    }
    void projectReads() {
        // Bound specialization across the function. Exhaustion retains
        // original memory versions and all of their possible aliases.
        size_t budget = 8 * v.size();
        for (auto &[key, uses] : reads) {
            auto [cell, element, indirect] = key;
            State memo;
            for (auto [dest, edge] : uses) {
                Id state = v[dest].deps.at(edge).to;
                Id filtered = project(state, {cell, element, indirect}, memo, budget);
                v[dest].deps[edge].to = filtered;
            }
        }
    }
    std::vector<bool> crossing;
    std::vector<bool> reachable, assigned;

    Id make(std::string label, Id block, Id line) {
        Id i = narrow(v.size());
        v.push_back({std::move(label), line, block, none, none, 0, {}});
        return i;
    }
    void link(Id dst, Id src, Id role = data, Id arg = none) {
        if (src != none)
            v[dst].deps.push_back({src, role, arg});
        else
            plan.issues |= incomplete;
    }
    // Walk both arms up to a possible back edge. Their difference excludes
    // the common continuation. The exit of a loop is outside the loop body.
    bool mark(Id start, Id stop, std::vector<unsigned char> &seen, unsigned char bit) {
        bool back = false;
        std::vector<Id> work{start};
        while (!work.empty()) {
            Id b = work.back();
            work.pop_back();
            if (b == stop) {
                back = true;
                continue;
            }
            if (seen[b] & bit)
                continue;
            seen[b] |= bit;
            for (Id next : n[b].succ)
                work.push_back(next);
        }
        return back;
    }
    void findRegions() {
        if (s.blocks.empty())
            return;
        std::vector<unsigned char> visit(n.size());
        mark(s.blocks[0], none, visit, 1);
        for (Id b : s.blocks)
            reachable[b] = visit[b];
        if (!ssa)
            return;
        for (Id h : s.blocks) {
            auto &succ = n[h].succ;
            if (!reachable[h] || succ.size() != 2)
                continue;
            if (n[succ[0]].guard == none || n[succ[0]].guard != n[succ[1]].guard) {
                plan.issues |= unsupported;
                continue;
            }
            for (Id b : s.blocks)
                visit[b] = 0;
            bool t = mark(succ[0], h, visit, 1), f = mark(succ[1], h, visit, 2);
            // An enclosing loop can reach both arms again. Treat the
            // selector as a loop only if just one successor comes back.
            if (t && f)
                t = f = false;
            for (int side : {1, 2}) {
                if ((t && side == 2) || (f && side == 1))
                    continue;
                Id id = narrow(regions.size());
                regions.push_back({0, h, 0, t || f, side == 1});
                for (Id b : s.blocks)
                    if (visit[b] == side) {
                        scopes[b].push_back(id);
                        ++regions[id].size;
                    }
            }
        }
        crossing.resize(regions.size());
        for (Id b : s.blocks) {
            auto &path = scopes[b];
            std::sort(path.begin(), path.end(), [&](Id x, Id y) {
                if (regions[x].size != regions[y].size)
                    return regions[x].size > regions[y].size;
                return x < y;
            });
            Id outer = 0;
            for (Id r : path) {
                if (regions[r].parent && regions[r].parent != outer) {
                    if (s.state)
                        crossing[r] = true;
                    else
                        plan.issues |= unsupported;
                }
                regions[r].parent = outer;
                outer = r;
            }
        }
        selectors.resize(regions.size(), none);
        for (Id id = 1; id < regions.size(); ++id) {
            auto &r = regions[id];
            Id cond = n[n[r.header].succ.front()].guard;
            auto name = r.loop ? "repeat" : (r.yes ? "true" : "false");
            selectors[id] = make(name, r.header, n[cond].line);
        }
    }
    void controls(Id dest, Id block, Id outside = none) {
        if (!ssa || block == none)
            return;
        for (Id r : scopes[block]) {
            if (outside != none &&
                std::find(scopes[outside].begin(), scopes[outside].end(), r) != scopes[outside].end())
                continue;
            link(dest, selectors[r], control);
        }
    }
    // Keep each incoming value paired with its own guard, including a
    // predecessor that jumps straight to the join on one outcome.
    void alternative(Id dst, Id src, Id pred, Id join) {
        if (!ssa) {
            link(dst, src);
            return;
        }
        Id arm = make("arm", pred, n[pred].line);
        controls(arm, pred, join);
        if (n[pred].succ.size() == 2)
            for (Id r = 1; r < regions.size(); ++r)
                if (regions[r].header == pred && n[pred].succ[regions[r].yes ? 0 : 1] == join)
                    link(arm, selectors[r], control);
        if (v[arm].deps.empty()) {
            link(dst, src);
            return;
        }
        link(arm, src);
        if (memoryGates.count(dst))
            arms.insert(arm);
        link(dst, arm);
    }
    bool scalar(Id x) const {
        if (n[x].unionMember)
            return true;
        return n[x].variable() && !n[x].array() &&
               (n[x].kind == "parameter" || n[x].storage == "stack" || n[x].storage == "global-cell");
    }
    // Demand SSA construction. Install the incomplete phi before following
    // predecessors so loop-carried definitions can refer to it.
    Id incoming(Id b, Id x, unsigned depth = 0) {
        if (depth > 1024) {
            plan.issues |= incomplete;
            return x;
        }
        auto &memo = entryDefs[b];
        if (memo.count(x))
            return memo.at(x);
        if (n[b].pred.empty() || !assigned[x])
            return x;
        if (n[b].pred.size() == 1) {
            Id p = n[b].pred.front();
            const auto &out = exitDefs[p];
            Id a = out.count(x) ? out.at(x) : incoming(p, x, depth + 1);
            memo[x] = a;
            return a;
        }
        Id phi = make("gate " + n[x].name, b, n[b].line);
        if (x == s.heap)
            memoryGates.insert(phi);
        memo[x] = phi;
        std::vector<std::pair<Id, Id>> inputs;
        std::set<Id> distinct;
        for (Id p : n[b].pred)
            if (reachable[p]) {
                auto &out = exitDefs[p];
                Id a = out.count(x) ? out.at(x) : incoming(p, x, depth + 1);
                inputs.emplace_back(p, a);
                if (a != phi)
                    distinct.insert(a);
            }
        if (distinct.size() < 2) {
            Id k = distinct.empty() ? x : *distinct.begin();
            if (k != phi)
                link(phi, k);
            return memo[x] = k;
        }
        ++plan.gates;
        for (auto [p, a] : inputs)
            alternative(phi, a, p, b);
        return phi;
    }
    Id current(Id x, Id b, const State &now) { return now.count(x) ? now.at(x) : incoming(b, x); }
    // Return true for a full overwrite through the very same SSA pointer.
    // Otherwise expose an explicit overlap predicate with both locations.
    // The fallback includes all older versions, including loop-carried ones.
    bool selectMemory(Id dest, Id prior, Id base, Id element, Id addr, Id b, const Node &read) {
        Probe p{base, element, read.op == "load" && read.indirect};
        Id state = reachingMemory(prior, p);
        if (state == s.heap)
            return false;
        if (events.count(state) && versionAddresses.count(state)) {
            Id k = events.at(state);
            const auto &wr = n[k];
            Id target = versionAddresses.at(state);
            if (read.op == "load" && read.indirect && wr.op == "store" && wr.indirect &&
                read.type == wr.type && !read.type.empty() && addr == target && element != none &&
                element == wr.index) {
                link(dest, k);
                return true;
            }
            auto index = [](Id index) {
                return index == none ? std::string("dynamic") : std::to_string(index);
            };
            auto bytes = [](const std::string &type) {
                auto width = scalarWidth(type);
                return width ? std::to_string(width) : "sizeof(" + type + ")";
            };
            Id check =
                make("overlap read[" + index(element) + "] bytes=" + bytes(read.type) + " write[" +
                         index(wr.index) + "] bytes=" + bytes(wr.range) + " else prior",
                     b, read.line);
            link(check, addr);
            link(check, target, address);
            for (auto a : v[k].deps)
                if (a.role == address)
                    link(check, a.to, address);
            readMemory(check, state, p);
            link(dest, check);
        } else
            readMemory(dest, state, p);
        return false;
    }
    Id location(Id x, Id b, const State &now, Id depth = 0) {
        if (depth > 64) {
            plan.issues |= memory;
            return x;
        }
        auto &cell = n[x];
        if (!cell.member) {
            if (cell.param == none && cell.storage != "stack")
                return x;
            if (!addresses.count(x))
                addresses[x] = make("address of " + cell.name, none, cell.line);
            return addresses.at(x);
        }
        Id owner = cell.inputs.front().src;
        bool shared = n[owner].type.find("union ") != std::string::npos;
        Id path = make("address " + n[owner].type +
                           (shared       ? " +0 union view "
                            : cell.arrow ? "->"
                                         : ".") +
                           cell.name,
                       b, cell.line);
        link(path, cell.arrow ? value(owner, b, now, depth + 1) : location(owner, b, now, depth + 1));
        return path;
    }
    Id value(Id x, Id b, const State &now, Id depth = 0) {
        if (s.heap != none && n[x].resident) {
            if (depth > 64) {
                plan.issues |= memory;
                return x;
            }
            Id addr = location(x, b, now, depth);
            if (n[x].array())
                return addr;
            Id read = make("select " + n[x].type + " " + n[x].name + " if covered else incoming", b,
                           n[x].line);
            link(read, addr);
            if (!n[x].member && scalar(x))
                link(read, current(x, b, now));
            selectMemory(read, current(s.heap, b, now), x, none, addr, b, n[x]);
            return read;
        }
        // The source graph interns field expressions. Re-evaluate a read
        // against the pointer version at this use, including loop phis.
        if (ssa && n[x].projectionBase != none) {
            Id base = n[x].projectionBase;
            Id current = now.count(base) ? now.at(base) : incoming(b, base);
            Id projection = make("read field " + n[x].name, b, n[x].line);
            link(projection, current);
            return projection;
        }
        if (!ssa || !scalar(x))
            return x;
        return now.count(x) ? now.at(x) : incoming(b, x);
    }
    void definitions(Id k, State &out) {
        auto &op = n[k];
        if (s.heap != none && !op.range.empty()) {
            Id version =
                make("memory store " + op.range + " if range overlaps else prior", op.block, op.line);
            versions[k] = version;
            events[version] = k;
            out[s.heap] = version;
        }
        for (const auto &[x, inputs] : op.effects) {
            Id effect = make("write via " + (op.name.empty() ? op.op : op.name) + " to " + n[x].name,
                             op.block, op.line);
            referenceWrites[k][x] = effect;
            out[x] = effect;
        }
        // An in-export reference binding can change the caller's local.
        // Weakly join actuals until per-output summaries are available.
        for (auto index : op.referenceArgs) {
            plan.issues |= memory;
            for (auto arg : op.inputs)
                if (arg.argument == index && scalar(arg.src)) {
                    Id effect = make("reference effect " + n[arg.src].name, op.block, op.line);
                    referenceWrites[k][arg.src] = effect;
                    out[arg.src] = effect;
                }
        }
        if (op.update != none)
            out[op.update] = k;
        if (op.op == "store" && op.base != none && !op.indirect)
            out[op.base] = k;
        for (auto [x, a] : op.initializers) {
            (void)a;
            out[x] = initializer.at(x);
        }
    }
    std::unordered_map<Id, Id> initializer;
    void init(Id k, Id b, State &now) {
        for (auto [x, a] : n[k].initializers) {
            Id dest = initializer.at(x);
            link(dest, value(a, b, now));
            if (!ssa || !scalar(x))
                link(x, dest);
            now[x] = dest;
        }
    }
    // A version denotes a persistent map of addresses to bytes. Selecting
    // from an update exposes its range, source and predecessor. At joins
    // the same SSA construction as for scalars pairs versions with guards.
    void memoryEvent(Id k, Id b, State &now) {
        auto &op = n[k];
        Id prior = current(s.heap, b, now);
        if (op.kind == "call") {
            // Stateful callback contracts include an explicit incoming
            // external object. A repeated invocation also observes prior
            // changes to that state, just as a file operation does.
            if (libraryStateInput(op.callee) ||
                std::any_of(op.inputs.begin(), op.inputs.end(),
                            [&](auto a) { return n[a.src].storage == "external-input"; }))
                link(k, prior, data, possibleWrite);
            for (auto a : op.inputs) {
                // Trailing variadic actuals are unnumbered; keep pointer
                // contents reachable even without a matching formal.
                if (a.argument == none && (!op.bound || a.role != data))
                    continue;
                const auto &src = n[a.src];
                if (src.type.find('*') != std::string::npos || src.array() || src.op == "address") {
                    Id read = make(a.argument == receiverSlot ? "input memory at receiver"
                                   : a.argument == none
                                       ? "input memory at variadic argument"
                                       : "input memory at argument " + std::to_string(a.argument),
                                   b, op.line);
                    Id obj = objectOf(a.src, true);
                    // User code can additionally consume implicit state.
                    // Project only explicit library buffer reads here.
                    if (op.modeled && obj != none && scalarWidth(n[obj].type))
                        readMemory(read, prior, {a.src, none, true});
                    else
                        link(read, prior, data, possibleWrite);
                    if (src.op == "address" && !src.indirect && !src.inputs.empty())
                        link(read, value(src.inputs.front().src, b, now));
                    link(k, read, data, a.argument < 64 ? memoryArg + a.argument : a.argument);
                }
            }
        }
        if (op.op == "load" && op.base != none) {
            Id select = make("select " + op.type + " if range overlaps else incoming", b, op.line);
            Id addr = value(op.base, b, now);
            if (!selectMemory(select, prior, op.base, op.index, addr, b, op))
                link(select, addr);
            for (auto a : op.inputs)
                if (a.role == address)
                    link(select, value(a.src, b, now), address);
            link(k, select);
        }
        if (op.range.empty())
            return;
        Id next = versions.at(k);
        link(next, prior);
        controls(next, b);
        if (op.kind == "call") {
            Id region = make("apply memory effects " + op.name, b, op.line);
            if (op.callee == "model:scan-number")
                v[region].label += " write argument 2 if matched";
            if (op.bound) {
                v[region].call = v[k].call;
                v[region].region = none;
            }
            for (auto edge : v[k].deps)
                link(region, edge.to,
                     op.callee == "model:scan-number" && edge.argument == 2 ? address : edge.role,
                     edge.argument);
            link(next, region);
        } else {
            Id dst = op.op == "store" ? op.base : op.update;
            Id target = op.indirect ? value(dst, b, now) : location(dst, b, now);
            versionAddresses[next] = target;
            link(next, target, address);
            link(next, k);
        }
        now[s.heap] = next;
    }
    void walk(Id b) {
        State now;
        std::vector<Id> streamWrites;
        init(b, b, now);
        for (Id k : n[b].body) {
            const auto &op = n[k];
            if (op.partial || op.op == "opaque" || op.op == "throw" || op.op == "destroy")
                plan.issues |= opaque;
            if (!op.tracked &&
                (op.storage == "field" || op.storage == "static" || op.storage == "global" ||
                 op.op == "address" || op.type.find('&') != std::string::npos))
                plan.issues |= memory;
            if (op.kind == "call") {
                if (!op.modeled)
                    v[k].call = narrow(plan.calls.size());
                plan.calls.push_back(op.callee);
                if (op.callee.empty())
                    plan.issues |= unresolved;
                // Calls may also update referenced storage. Return summaries
                // alone cannot certify absence of this effect.
                for (auto a : op.inputs)
                    if (!op.tracked &&
                        (n[a.src].type.find('*') != std::string::npos || n[a.src].array()))
                        plan.issues |= memory;
            }
            if (op.op == "return" && !op.inputs.empty()) {
                link(0, k);
                controls(k, b);
            }
            if (s.state && (op.destination != none || op.outgoing)) {
                // Record the store event, not the final contents of the
                // memory object. Keep its selector and address separate.
                Id dst = op.destination;
                std::string name =
                    op.outgoing ? "call " + (op.globalCallback.empty() ? op.name : op.globalCallback)
                                : "store ";
                if (!op.outgoing && op.streamBase == none) {
                    name += n[dst].name.empty() ? n[dst].op : n[dst].name;
                    if (op.indirect)
                        name += "[" + (op.index == none ? "?" : std::to_string(op.index)) + "]";
                }
                Id output = make("output " + name, b, op.line);
                outputs.push_back(output);
                controls(output, b);
                if (op.outgoing) {
                    // Use the call ordinal to find the target in the
                    // catalog. This row carries the outgoing actuals,
                    // separate from the callee's return mask.
                    v[output].region = narrow(plan.calls.size());
                    for (auto a : op.inputs)
                        link(output, value(a.src, b, now), a.role, a.argument);
                } else {
                    link(output, k);
                    if (op.streamBase != none) {
                        v[output].label += n[op.streamBase].name + "[" +
                                           std::to_string(op.elementOffset) +
                                           "] bytes=" + std::to_string(op.width);
                        dst = op.streamBase;
                        streamWrites.push_back(k);
                    }
                    if (n[dst].member && !n[dst].inputs.empty())
                        dst = n[dst].inputs.front().src;
                    if (op.streamBase != none)
                        link(output, dst, address);
                    else if (n[dst].storage != "global-cell" && n[dst].storage != "static")
                        link(output, value(dst, b, now), address);
                }
            }
            for (auto arg : op.inputs) {
                Id a = arg.src;
                if (s.heap != none && op.op == "address" && !op.indirect && arg.role == data &&
                    n[a].resident) {
                    link(k, location(a, b, now));
                    continue;
                }
                if (arg.pred != none) {
                    if (s.heap != none && !reachable[arg.pred])
                        continue;
                    a = value(a, arg.pred, exitDefs[arg.pred]);
                    alternative(k, a, arg.pred, b);
                    continue;
                } else
                    a = value(a, b, now);
                link(k, a, arg.role, arg.argument);
            }
            if (op.op == "load") {
                if (op.base == none)
                    plan.issues |= memory;
                else {
                    auto exact = poly && !n[op.base].unionMember ? lastWriter(s, k) : std::nullopt;
                    if (op.streamBase != none && !streamWrites.empty()) {
                        // Read-over-write on bytes, newest matching address
                        // wins. The two arm roles separate data and address.
                        for (Id lane = 0; lane < op.width; ++lane) {
                            Id src = op.streamBase;
                            for (Id w : streamWrites) {
                                const auto &store = n[w];
                                for (Id j = 0; j < store.width; ++j) {
                                    Id choice = make("byte if &" + n[op.streamBase].name + "[" +
                                                         std::to_string(op.elementOffset) + "]+" +
                                                         std::to_string(lane) + " == &" +
                                                         n[store.streamBase].name + "[" +
                                                         std::to_string(store.elementOffset) + "]+" +
                                                         std::to_string(j) + " take lane " +
                                                         std::to_string(j) + " else prior",
                                                     b, op.line);
                                    link(choice, op.streamBase, address);
                                    link(choice, store.streamBase, address);
                                    link(choice, w);
                                    link(choice, src);
                                    src = choice;
                                }
                            }
                            link(k, src);
                        }
                    } else if (s.heap != none && op.indirect) {
                        // The ordered select below also handles a complete kill.
                    } else if (exact) {
                        plan.relations += exact->relations;
                        ++plan.refined;
                        if (exact->iteration >= 0)
                            v[k].label += " at i=" + std::to_string(exact->iteration);
                        else
                            v[k].label += " fixed element";
                        link(k, exact->store);
                    } else {
                        link(k, value(op.base, b, now));
                        if (!op.tracked && op.indirect &&
                            (n[op.base].kind != "parameter" || op.index == none))
                            plan.issues |= memory;
                    }
                }
            }
            if (s.heap != none && (op.kind == "call" || op.op == "load" || !op.range.empty()))
                memoryEvent(k, b, now);
            if (op.op == "store" && op.base != none) {
                if (s.heap == none && !op.effects.count(op.base) &&
                    !(op.indirect && op.tracked && s.state) && (op.indirect || !ssa || !scalar(op.base)))
                    link(op.base, k);
                if (!op.tracked && op.indirect && !n[op.base].array())
                    plan.issues |= memory;
                if (!op.indirect)
                    now[op.base] = k;
            }
            if (op.update != none) {
                if (s.heap == none && (!ssa || !scalar(op.update)))
                    link(op.update, k);
                now[op.update] = k;
            }
            if (auto it = referenceWrites.find(k); it != referenceWrites.end()) {
                for (auto [x, effect] : it->second) {
                    if (op.effects.count(x)) {
                        for (Id src : op.effects.at(x)) {
                            bool guessed = src != x && !op.tracked && !op.modeled;
                            bool guard = op.effectGuards.count(x) && op.effectGuards.at(x) == src;
                            link(effect, value(src, b, now), guard ? control : data,
                                 guessed ? possibleWrite : none);
                        }
                        if (op.op == "store" && op.indirect && op.base != none &&
                            !n[op.base].unionMember)
                            link(effect, value(op.base, b, now), address);
                        if (op.effectAddress != none)
                            link(effect, value(op.effectAddress, b, now), address);
                    } else
                        for (auto edge : v[k].deps)
                            link(effect, edge.to, edge.role);
                    if (!ssa || !scalar(x))
                        link(x, effect);
                }
                for (auto [x, effect] : it->second)
                    now[x] = effect;
            }
            init(k, b, now);
        }
        if (ssa && n[b].succ.size() == 2) {
            Id guard = n[n[b].succ[0]].guard;
            if (guard != none)
                conditions[b] = value(guard, b, now);
        }
    }
    // Route dependencies across nested branch and loop boundaries via shared
    // region ports. This is the structured scalar subset, not a C++ state IR.
    void ports() {
        plan.regions = narrow(regions.size() - 1);
        for (auto &node : v)
            if (node.block != none && !scopes[node.block].empty())
                node.region = scopes[node.block].back();
        std::map<std::tuple<Id, Id, bool>, Id> memo;
        auto port = [&](Id src, Id r, bool in) {
            auto key = std::make_tuple(src, r, in);
            auto it = memo.find(key);
            if (it != memo.end())
                return it->second;
            const auto &reg = regions[r];
            std::string label = reg.loop ? "theta" : "gamma";
            label += in ? ".argument" : ".result";
            Id p = make(label, none, v[src].line);
            v[p].region = in ? r : reg.parent;
            link(p, src);
            return memo[key] = p;
        };
        auto path = [&](Id k) -> const std::vector<Id> & {
            return scopes[v[k].block == none ? 0 : v[k].block];
        };
        Id count = narrow(v.size());
        for (Id k = 0; k < count; ++k) {
            const auto &dst = path(k);
            for (size_t j = 0; j < v[k].deps.size(); ++j) {
                Id a = v[k].deps[j].to;
                const auto &src = path(a);
                size_t i = 0;
                while (i < src.size() && i < dst.size() && src[i] == dst[i])
                    ++i;
                for (size_t h = src.size(); h > i; --h)
                    a = port(a, src[h - 1], false);
                for (; i < dst.size(); ++i)
                    a = port(a, dst[i], true);
                v[k].deps[j].to = a;
            }
        }
    }
    Plan pack() {
        // Drop unreachable provisional phis. Preserve all source operations
        // as selectable roots, even when they do not reach a return.
        std::vector<Id> remap(v.size(), none), live;
        for (Id i = 0; i < n.size(); ++i)
            if (n[i].kind != "block")
                live.push_back(i);
        plan.outputs = {narrow(live.size()), narrow(outputs.size()), narrow(outputs.size())};
        // Keep events on terminating paths queryable. A write reaching
        // only an assertion failure cannot be read after a normal call.
        if (s.heap != none) {
            std::vector<bool> exits(n.size());
            std::vector<Id> pending;
            for (Id b : s.blocks)
                if (reachable[b] && n[b].succ.empty()) {
                    const auto &seq = n[b].body;
                    if (seq.empty() || n[seq.back()].callee != "model:__assert_fail") {
                        exits[b] = true;
                        pending.push_back(b);
                    }
                }
            while (!pending.empty()) {
                Id b = pending.back();
                pending.pop_back();
                for (Id pred : n[b].pred)
                    if (!exits[pred]) {
                        exits[pred] = true;
                        pending.push_back(pred);
                    }
            }
            auto end = std::stable_partition(outputs.begin(), outputs.end(),
                                             [&](Id o) { return exits[v[o].block]; });
            plan.outputs.returning = narrow(end - outputs.begin());
        }
        live.insert(live.end(), outputs.begin(), outputs.end());
        for (Id i = 0; i < live.size(); ++i)
            remap[live[i]] = i;
        for (size_t i = 0; i < live.size(); ++i) {
            for (auto e : v[live[i]].deps)
                if (remap[e.to] == none) {
                    remap[e.to] = narrow(live.size());
                    live.push_back(e.to);
                }
        }
        for (Id k : live) {
            auto &vertex = v[k];
            plan.rows.push_back({narrow(plan.edges.size()), narrow(plan.labels.size()), vertex.line,
                                 vertex.region, vertex.param, vertex.call});
            plan.labels.insert(plan.labels.end(), vertex.label.begin(), vertex.label.end());
            plan.labels.push_back(0);
            for (auto e : vertex.deps) {
                e.to = remap[e.to];
                plan.edges.push_back(e);
            }
        }
        return std::move(plan);
    }

  public:
    Lower(const Source &input, Mode m)
        : s(input), n(s.nodes), ssa(m != Mode::csr), regional(m == Mode::rvsdg || m == Mode::hybrid),
          poly(m == Mode::poly || m == Mode::hybrid || m == Mode::compact), exitDefs(n.size()),
          entryDefs(n.size()), scopes(n.size()), conditions(n.size(), none), reachable(n.size()),
          assigned(n.size()) {}
    Plan run() {
        plan.issues = s.issues;
        for (const auto &op : n) {
            std::string text = op.op.empty() ? op.kind : op.op;
            if (!op.name.empty())
                text += " " + op.name;
            if (op.kind == "constant" && op.hasConstant)
                text += " " + std::to_string(op.constant);
            if ((op.op == "load" || op.op == "store") && op.indirect)
                text += "[" + (op.index == none ? "?" : std::to_string(op.index)) + "]";
            Id id = make(text, op.block, op.line);
            v[id].param = op.param;
            if (s.state && op.kind == "receiver")
                v[id].param = receiverSlot;
            if (!op.tracked && op.param != none &&
                (op.type.find('&') != std::string::npos ||
                 std::count(op.type.begin(), op.type.end(), '*') > 1))
                plan.issues |= memory;
        }
        if (s.heap != none)
            findBindings();
        findRegions();
        for (Id k = 0; k < n.size(); ++k)
            for (auto [x, a] : n[k].initializers) {
                (void)a;
                initializer[x] =
                    make("init " + n[x].name, n[k].kind == "block" ? k : n[k].block, n[x].line);
            }
        for (Id b : s.blocks) {
            definitions(b, exitDefs[b]);
            for (Id k : n[b].body)
                definitions(k, exitDefs[b]);
            for (auto &d : exitDefs[b])
                assigned[d.first] = true;
        }
        for (Id b : s.blocks)
            if (reachable[b])
                walk(b);
        if (s.heap != none)
            projectReads();
        for (Id r = 1; r < regions.size(); ++r) {
            link(selectors[r], conditions[regions[r].header]);
            // Compact has no region ports. Represent overlapping regions
            // by direct links to the guards at the branch's own block.
            if (crossing[r])
                controls(selectors[r], regions[r].header);
        }
        if (v[0].deps.empty())
            plan.issues |= noValue;
        if (regional)
            ports();
        return pack();
    }
};
} // namespace
Plan lower(const Source &s, Mode m) {
    return Lower(s, m).run();
}
} // namespace flow
