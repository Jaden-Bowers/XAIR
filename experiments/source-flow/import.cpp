#include "compact.hpp"
#include "dispatch.hpp"
#include "source.hpp"
#include <chrono>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <memory>
#include <rapidjson/document.h>
#include <string_view>

using namespace flow;
using Object = rapidjson::Value;
using Clock = std::chrono::steady_clock;
namespace {
const Object &field(const Object &obj, const char *k) {
    static const Object null;
    if (!obj.IsObject())
        return null;
    auto it = obj.FindMember(k);
    return it == obj.MemberEnd() ? null : it->value;
}
std::string str(const Object &obj, const char *k) {
    const auto &v = field(obj, k);
    return v.IsString() ? std::string(v.GetString(), v.GetStringLength()) : std::string();
}
bool yes(const Object &obj, const char *k) {
    return field(obj, k).IsTrue();
}
Id number(const Object &obj, const char *k, Id fallback = none) {
    const auto &v = field(obj, k);
    return v.IsUint() && v.GetUint() < none ? v.GetUint() : fallback;
}
std::string symbol(const Object &obj) {
    auto s = str(obj, "symbol");
    auto id = str(obj, "id");
    return str(obj, "linkage") == "internal" ? id.substr(0, id.find('.')) + ":" + s : s;
}

struct Unit {
    struct Link {
        Id from, to;
        const Object *e;
    };
    std::unordered_map<std::string_view, Id> lookup;
    bool configured = true;
    bool standardWidths = true;
    std::vector<const Object *> nodes;
    std::vector<std::vector<Link>> incoming, outgoing;
    std::vector<Id> functions;
    explicit Unit(const Object &root) {
        const auto &meta = field(root, "metadata");
        auto frontend = str(meta, "frontend");
        require(number(root, "version") == 1 &&
                    (frontend == "clang-ast" || frontend == "clang-ast-cfg") &&
                    field(root, "nodes").IsArray() && field(root, "edges").IsArray(),
                "expected XAIR v1 source export");
        const auto &units = field(meta, "units");
        require(units.IsObject(), "expected source unit metadata");
        standardWidths = units.MemberCount() != 0;
        for (const auto &u : units.GetObject()) {
            const auto &sizes = field(u.value, "integer_bits");
            if (number(sizes, "char") != 8 || number(sizes, "short") != 16 ||
                number(sizes, "int") != 32 || number(sizes, "pointer") != 64)
                standardWidths = false;
        }
        for (const auto &u : units.GetObject())
            if (str(u.value, "mode") != "semantic")
                configured = false;
        lookup.reserve(root["nodes"].Size());
        for (const auto &v : root["nodes"].GetArray()) {
            auto o = &v;
            Id k = narrow(nodes.size());
            auto &id = field(*o, "id");
            require(id.IsString() &&
                        lookup.emplace(std::string_view(id.GetString(), id.GetStringLength()), k).second,
                    "bad node ID");
            if (str(*o, "kind") == "function")
                functions.push_back(k);
            nodes.push_back(o);
        }
        incoming.resize(nodes.size());
        outgoing.resize(nodes.size());
        for (const auto &v : root["edges"].GetArray()) {
            auto e = &v;
            require(field(*e, "kind").IsString(), "bad edge");
            Id a = lookup.at(str(*e, "src")), b = lookup.at(str(*e, "dst"));
            if (str(*e, "status") == "inferred")
                continue;
            incoming[b].push_back({a, b, e});
            outgoing[a].push_back({a, b, e});
        }
    }
    // Same-named slots in different translation units may have internal
    // linkage. Report the evidence with its node IDs, never use name-only
    // matches to bind calls across exports.
    void callbackEvidence(std::ostream &out) const {
        for (Id i = 0; i < nodes.size(); ++i) {
            const auto &obj = *nodes[i];
            if (str(obj, "storage") != "global")
                continue;
            bool callback = false;
            for (auto &edge : outgoing[i])
                if (str(*edge.e, "kind") == "type" &&
                    str(*nodes[edge.to], "canonical").find("(*") != std::string::npos)
                    callback = true;
            if (!callback)
                continue;
            for (auto &edge : incoming[i]) {
                if (str(*edge.e, "kind") != "flow")
                    continue;
                const auto &src = *nodes[edge.from];
                auto kind = str(src, "kind");
                auto detail = str(src, "name");
                if (str(src, "opcode") == "reference") {
                    kind = "reference";
                    detail = str(src, "symbol");
                }
                out << str(obj, "name") << '\t' << str(obj, "id") << '\t'
                    << (yes(*edge.e, "global_initializer") ? "initial" : "assignment") << '\t' << kind
                    << '\t' << detail << '\t' << str(src, "id") << '\t'
                    << number(field(src, "origin"), "line", 0) << '\n';
            }
        }
    }
    std::string canonical(Id v) const {
        for (const auto &link : outgoing[v])
            if (str(*link.e, "kind") == "type")
                return str(*nodes[link.to], "canonical");
        return {};
    }
    // The export has initializer positions but no field-layout map. Project
    // only unambiguous rows with one direct callback in the same position,
    // matching the selected member's signature. Reject incomplete rows,
    // additional pointers (even null ones), callback casts and nested aggregates.
    std::vector<std::string> callbackColumn(Id global, Id extent, const std::string &signature) const {
        Id list = none;
        for (const auto &def : incoming[global]) {
            if (str(*def.e, "kind") != "flow")
                continue;
            if (list != none || !yes(*def.e, "global_initializer"))
                return {};
            list = def.from;
        }
        if (list == none || str(*nodes[list], "opcode") != "InitListExpr")
            return {};
        std::vector<std::string> targets(extent);
        Id column = none, rows = 0;
        for (const auto &row : incoming[list]) {
            if (str(*row.e, "kind") != "flow")
                continue;
            Id at = number(*row.e, "index");
            if (at >= extent || !targets[at].empty() ||
                str(*nodes[row.from], "opcode") != "InitListExpr")
                return {};
            ++rows;
            for (const auto &cell : incoming[row.from]) {
                if (str(*cell.e, "kind") != "flow")
                    continue;
                const auto &value = *nodes[cell.from];
                auto type = canonical(cell.from);
                if (str(value, "opcode") != "reference") {
                    if (type.empty() || type.find_first_of("*[(") != std::string::npos ||
                        str(value, "opcode") == "InitListExpr" || yes(value, "implicit") ||
                        str(value, "status") == "unresolved")
                        return {};
                    continue;
                }
                Id index = number(*cell.e, "index");
                if (!targets[at].empty() || type != signature || index == none ||
                    (column != none && column != index))
                    return {};
                column = index;
                targets[at] = str(value, "symbol");
            }
            if (targets[at].empty())
                return {};
        }
        if (rows != extent)
            return {};
        return targets;
    }
    Source function(Id root, bool compact = false, const VirtualDispatch *virtuals = nullptr) const {
        Source s;
        s.standardWidths = standardWidths;
        auto &fn = *nodes[root];
        s.id = str(fn, "id");
        s.name = str(fn, "name");
        s.symbol = symbol(fn);
        if (!configured || yes(fn, "incomplete"))
            s.issues |= incomplete;
        if (yes(fn, "method") && (!compact || str(fn, "ast") != "CXXMethodDecl"))
            s.issues |= unsupported;
        std::vector<Id> ids;
        std::unordered_map<Id, Id> local;
        auto add = [&](Id global, Id block) {
            auto &o = *nodes[global];
            Id id = narrow(ids.size());
            require(local.emplace(global, id).second, "ambiguous containment");
            ids.push_back(global);
            Node n;
            n.kind = str(o, "kind");
            if (compact && n.kind == "receiver")
                n.type = str(o, "spelling");
            n.op = str(o, "opcode");
            if (n.op == "reference")
                n.reference = str(o, "symbol");
            n.name = str(o, "name");
            n.storage = str(o, "storage");
            n.block = block;
            n.indirect = yes(o, "indirect");
            n.postfix = yes(o, "postfix");
            n.arrow = yes(o, "is_arrow");
            n.index = number(o, "index");
            n.extent = number(o, "extent");
            n.partial = str(o, "status") == "unresolved" && n.kind != "call";
            n.line = number(field(o, "origin"), "line", 0);
            if (field(o, "value").IsInt64()) {
                n.constant = o["value"].GetInt64();
                n.hasConstant = true;
            }
            if (n.kind == "parameter") {
                n.param = n.index;
                if (n.param >= 64)
                    s.issues |= overflow;
                if (n.param != none)
                    s.params = std::max(s.params, n.param + 1);
            }
            if (n.kind == "call" && str(o, "dispatch") == "direct")
                n.callee = str(o, "symbol");
            if (compact && str(o, "ast") == "StringLiteral")
                n.reference = str(o, "value");
            if (n.kind == "block")
                s.blocks.push_back(id);
            s.nodes.push_back(std::move(n));
            return id;
        };
        add(root, none);
        for (auto &e : outgoing[root])
            if (str(*e.e, "kind") == "contains") {
                Id k = add(e.to, none);
                if (s.nodes[k].kind != "block")
                    continue;
                for (auto &child : outgoing[e.to])
                    if (str(*child.e, "kind") == "contains") {
                        Id v = add(child.to, k);
                        s.nodes[k].body.push_back(v);
                    }
            }
        // Import just the nonlocal cells used by this function. Never walk
        // their incoming definitions from unrelated callers into this CFG.
        const Id owned = narrow(ids.size());
        if (compact)
            for (Id i = 0; i < owned; ++i)
                for (auto &edge : incoming[ids[i]]) {
                    if (local.count(edge.from))
                        continue;
                    if (str(*nodes[edge.from], "storage") == "heap" &&
                        str(*edge.e, "kind") == "allocate") {
                        Id site = add(edge.from, none);
                        auto &region = s.nodes[site];
                        region.name =
                            "heap " + str(*edge.e, "model") + " at " + str(*nodes[edge.from], "id");
                        region.tracked = true;
                        continue;
                    }
                    if (str(*nodes[edge.from], "storage") != "global")
                        continue;
                    auto k = str(*edge.e, "kind");
                    if (k != "flow" && k != "argument" && k != "return" && k != "read" && k != "write" &&
                        k != "guard" && k != "index" && k != "field" && k != "callee" && k != "receiver")
                        continue;
                    auto id = add(edge.from, none);
                    auto &slot = s.nodes[id];
                    slot.storage = "global-cell";
                    slot.name = "global " + slot.name;
                    for (auto &link : outgoing[edge.from])
                        if (str(*link.e, "kind") == "type") {
                            slot.type = str(*nodes[link.to], "canonical");
                            slot.typedefName = str(*nodes[link.to], "name");
                        }
                    if (slot.type.find("(*const)") != std::string::npos &&
                        incoming[edge.from].size() >= 1) {
                        Id defs = 0;
                        for (auto &link : incoming[edge.from]) {
                            if (str(*link.e, "kind") != "flow")
                                continue;
                            ++defs;
                            auto &src = *nodes[link.from];
                            if (yes(*link.e, "global_initializer") && str(src, "opcode") == "reference")
                                slot.reference = str(src, "symbol");
                        }
                        if (defs != 1)
                            slot.reference.clear();
                    }
                    // Immutable scalar lookup tables have distinct index inputs.
                    // A const pointer element would not imply immutable pointees.
                    slot.tracked = slot.array() && slot.type.rfind("const ", 0) == 0 &&
                                   slot.type.find('*') == std::string::npos &&
                                   slot.type.find("volatile") == std::string::npos &&
                                   slot.type.find("struct ") == std::string::npos &&
                                   slot.type.find("union ") == std::string::npos;
                    if (slot.array() && slot.extent > 0 && slot.extent < 4096 &&
                        (slot.tracked || slot.type.find("(*const[") != std::string::npos)) {
                        Id list = none;
                        for (const auto &def : incoming[edge.from]) {
                            if (str(*def.e, "kind") != "flow")
                                continue;
                            if (list != none || !yes(*def.e, "global_initializer")) {
                                list = none;
                                break;
                            }
                            list = def.from;
                        }
                        if (list != none && str(*nodes[list], "opcode") == "InitListExpr") {
                            std::vector<std::string> targets(slot.extent);
                            bool valid = true;
                            for (auto &item : incoming[list]) {
                                if (str(*item.e, "kind") != "flow")
                                    continue;
                                Id at = number(*item.e, "index");
                                const auto &src = *nodes[item.from];
                                if (at >= slot.extent || !targets[at].empty() ||
                                    str(src, "opcode") != "reference") {
                                    valid = false;
                                    break;
                                }
                                targets[at] = str(src, "symbol");
                            }
                            if (valid && std::all_of(targets.begin(), targets.end(),
                                                     [](auto &t) { return !t.empty(); })) {
                                slot.table = std::move(targets);
                                slot.tracked = true;
                            }
                        }
                    }
                    if (slot.reference.empty() && !slot.tracked) {
                        // Only declarations with a definition in this export can
                        // be identified across calls by a shared graph node ID.
                        const auto &decl = *nodes[edge.from];
                        if (((str(decl, "ast") == "VarDecl" && !yes(decl, "header_declaration")) ||
                             (slot.type.rfind("const ", 0) == 0 &&
                              slot.type.find('*') == std::string::npos)) &&
                            !slot.array() && slot.type.find("volatile") == std::string::npos &&
                            slot.type.find("(*") == std::string::npos && !slot.type.empty())
                            slot.globalKey = str(decl, "id");
                        else if (slot.type.find("(*") == std::string::npos)
                            slot.externalStorage = true;
                    }
                }
        auto ref = [&](const Object &e, const char *key) {
            auto g = lookup.find(str(e, key));
            return g != lookup.end() && local.count(g->second) ? local.at(g->second) : none;
        };
        for (Id v = 0; v < owned; ++v) {
            Node &n = s.nodes[v];
            for (auto &edge : outgoing[ids[v]]) {
                auto kind = str(*edge.e, "kind");
                if (kind == "type") {
                    n.type = str(*nodes[edge.to], "canonical");
                    if (compact && n.type.find("(*") != std::string::npos)
                        n.typedefName = str(*nodes[edge.to], "name");
                }
                if (kind == "calls" && !n.callee.empty()) {
                    if (n.callee.front() == '@') {
                        n.callee.clear();
                        s.issues |= unresolved;
                        continue;
                    }
                    n.callee = "@" + str(*nodes[edge.to], "id");
                    for (auto &child : outgoing[edge.to]) {
                        if (str(*child.e, "kind") != "contains" ||
                            str(*nodes[child.to], "kind") != "parameter")
                            continue;
                        for (auto &ty : outgoing[child.to])
                            if (str(*ty.e, "kind") == "type" &&
                                str(*nodes[ty.to], "canonical").find('&') != std::string::npos)
                                n.referenceArgs.push_back(number(*nodes[child.to], "index"));
                    }
                }
                if (kind == "exceptional")
                    s.issues |= unsupported;
                if (kind == "true" || kind == "false" || kind == "next" || kind == "exceptional") {
                    Id dst = local.at(edge.to);
                    if (kind == "true")
                        n.succ.insert(n.succ.begin(), dst);
                    else
                        n.succ.push_back(dst);
                    s.nodes[dst].pred.push_back(v);
                }
            }
            for (auto &edge : incoming[ids[v]]) {
                auto &e = *edge.e;
                auto k = str(e, "kind");
                if (k != "guard" && k != "read" && k != "write" && k != "index" && k != "argument" &&
                    k != "return" && k != "flow" && k != "receiver" && k != "field" && k != "callee")
                    continue;
                if (!local.count(edge.from)) {
                    s.missingOperand = true;
                    if (k == "callee" && str(*nodes[edge.from], "storage") == "global")
                        n.globalCallback = str(*nodes[edge.from], "name");
                    s.issues |= memory;
                    continue;
                }
                Id a = local.at(edge.from);
                if (k == "receiver")
                    n.receiver = a;
                if (k == "callee" && a >= owned) {
                    n.globalCallback = str(*nodes[edge.from], "name");
                    n.callback = a;
                    n.inputs.push_back({a, none, none, control});
                    continue;
                }
                if (k == "callee")
                    n.callback = a;
                if (k == "callee" && compact) {
                    n.inputs.push_back({a, none, none, control});
                    continue;
                }
                if (k == "guard") {
                    n.guard = a;
                } else if (k == "read" || k == "write") {
                    n.base = a;
                } else if (k == "flow" && n.variable()) {
                    if (yes(e, "initializer")) {
                        Id at = ref(e, "after");
                        if (at == none)
                            at = ref(e, "block");
                        if (at != none)
                            s.nodes[at].initializers.emplace_back(v, a);
                        else
                            s.issues |= incomplete;
                    } else if (s.nodes[a].op == "++" || s.nodes[a].op == "--" ||
                               str(*nodes[ids[a]], "ast") == "CompoundAssignOperator") {
                        s.nodes[a].update = v;
                    }
                    // Plain assignment also has an ordered store in the block.
                } else {
                    Id arg = k == "argument" ? number(e, "index") : none;
                    if (arg != none && arg >= 64)
                        s.issues |= overflow;
                    n.inputs.push_back({a, arg, ref(e, "predecessor"), k == "index" ? address : data});
                }
            }
        }
        if (compact)
            for (auto &member : s.nodes) {
                if (member.storage != "field" || member.arrow || member.inputs.size() != 1)
                    continue;
                constexpr std::string_view pointer = "(*const)";
                auto ptr = member.type.find(pointer);
                if (ptr == std::string::npos)
                    continue;
                auto &owner = s.nodes[member.inputs.front().src];
                if (owner.op != "load" || owner.base == none || owner.partial)
                    continue;
                auto &table = s.nodes[owner.base];
                if (table.storage != "global-cell" || !table.array() || !table.extent ||
                    table.extent >= 4096 || table.type.rfind("const ", 0) != 0 ||
                    table.type.find('*') != std::string::npos ||
                    table.type.find("volatile") != std::string::npos ||
                    table.type.find("union ") != std::string::npos)
                    continue;
                auto signature = member.type;
                signature.erase(ptr, pointer.size());
                auto targets = callbackColumn(ids[owner.base], table.extent, signature);
                if (targets.empty())
                    continue;
                if (owner.index < targets.size())
                    member.table = {targets[owner.index]};
                else if (owner.index == none && owner.inputs.size() == 1 &&
                         owner.inputs[0].role == address)
                    member.table = std::move(targets);
                else
                    continue;
                table.tracked = owner.tracked = member.tracked = true;
                table.externalStorage = false;
            }
        if (virtuals && !virtuals->empty())
            for (Id v = 0; v < owned; ++v)
                if (s.nodes[v].kind == "call" && str(*nodes[ids[v]], "dispatch") == "virtual")
                    virtuals->attach(s, v, str(*nodes[ids[v]], "symbol"));
        if (s.blocks.empty())
            s.issues |= incomplete;
        return s;
    }
};

// Only directory entries and pending symbol references survive a function.
// The matched-call worklist also reopens one function at a time.
struct Builder {
    Mode mode;
    std::filesystem::path path, temp;
    std::ofstream out;
    std::vector<Entry> entries;
    std::vector<std::vector<std::string>> names;
    std::vector<Id> localFlags;
    bool extended = false;
    std::unordered_map<std::string, Id> lookup;
    uint64_t rows = 0, edges = 0, gates = 0, regions = 0, relations = 0, refined = 0, visits = 0;
    double seconds = 0;
    Builder(Mode m, const std::filesystem::path &dir)
        : mode(m), path(dir / (modes[Id(m)] + ".xflow")), temp(path.string() + ".part") {
        out.exceptions(std::ios::failbit | std::ios::badbit);
        out.open(temp, std::ios::binary);
        put(out, Header{});
    }
    void append(const Source &s) {
        auto start = Clock::now();
        Plan p = lower(s, mode);
        extended |= s.state && mode == Mode::compact;
        Id id = narrow(entries.size());
        require(lookup.emplace("@" + s.id, id).second, "duplicate function ID");
        if (!s.symbol.empty() && !lookup.emplace(s.symbol, id).second)
            lookup[s.symbol] = none;
        Entry e;
        e.id = s.id;
        e.name = s.name;
        e.symbol = s.symbol;
        e.params = s.params;
        e.rows = narrow(p.rows.size());
        e.edges = narrow(p.edges.size());
        e.labels = narrow(p.labels.size());
        e.offset = out.tellp();
        e.result.issues = p.issues;
        e.outputs = p.outputs;
        putArray(out, p.rows);
        putArray(out, p.edges);
        putArray(out, p.labels);
        names.push_back(std::move(p.calls));
        entries.push_back(std::move(e));
        rows += p.rows.size();
        edges += p.edges.size();
        gates += p.gates;
        regions += p.regions;
        relations += p.relations;
        refined += p.refined;
        seconds += std::chrono::duration<double>(Clock::now() - start).count();
    }
    void finalize() {
        auto start = Clock::now();
        out.flush();
        for (Id i = 0; i < entries.size(); ++i) {
            for (auto &key : names[i]) {
                Id t = lookup.count(key) ? lookup.at(key) : none;
                entries[i].targets.push_back(t);
                if (t == none && key.rfind("model:", 0) != 0)
                    entries[i].result.issues |= unresolved;
            }
        }
        if (mode == Mode::compact) {
            std::ofstream audit;
            audit.exceptions(std::ios::badbit | std::ios::failbit);
            audit.open(path.string() + ".calls");
            for (Id i = 0; i < entries.size(); ++i) {
                localFlags.push_back(entries[i].result.issues);
                for (Id j = 0; j < names[i].size(); ++j)
                    audit << entries[i].id << '\t' << (entries[i].targets[j] != none) << '\t'
                          << (names[i][j].empty() ? "<indirect>" : names[i][j]) << '\n';
            }
        }
        if (indexed(mode)) {
            std::ifstream in;
            in.exceptions(std::ios::badbit | std::ios::failbit);
            in.open(temp, std::ios::binary);
            visits = summarize(in, entries);
        }
        if (mode == Mode::compact) {
            std::ofstream audit;
            audit.exceptions(std::ios::badbit | std::ios::failbit);
            audit.open(path.string() + ".flags");
            for (Id i = 0; i < entries.size(); ++i)
                audit << entries[i].id << '\t' << localFlags[i] << '\t' << entries[i].result.issues
                      << '\n';
        }
        writeCatalog(out, mode, entries, extended);
        out.close();
        std::filesystem::rename(temp, path);
        seconds += std::chrono::duration<double>(Clock::now() - start).count();
        std::cout << modes[Id(mode)] << ',' << entries.size() << ',' << rows << ',' << edges << ','
                  << gates << ',' << regions << ',' << relations << ',' << refined << ',' << visits
                  << ',' << std::filesystem::file_size(path) << ',' << seconds << '\n';
    }
};
} // namespace

int main(int argc, char **argv) try {
    require(argc >= 4, "usage: flow-build all|csr|gsa|rvsdg|dyck|poly|hybrid|compact|compact-v1 OUTDIR "
                       "SOURCE.json ... [--headers HEADER.json ...]");
    std::vector<std::unique_ptr<Builder>> builders;
    std::filesystem::create_directories(argv[2]);
    std::string request = argv[1];
    bool refine = request == "compact" || request == "all";
    for (Id i = 0; i < modes.size(); ++i)
        if (request == "all" || request == modes[i] ||
            (request == "compact-v1" && Mode(i) == Mode::compact))
            builders.emplace_back(std::make_unique<Builder>(Mode(i), argv[2]));
    require(!builders.empty(), "unknown mode");
    CompactProject project;
    VirtualDispatch virtuals;
    if (refine)
        if (const char *path = std::getenv("XAIR_FLOW_VIRTUALS"))
            virtuals.load(path);
    if (refine)
        if (const char *path = std::getenv("XAIR_FLOW_ALLOCATORS"))
            project.loadAllocators(path);
    if (refine)
        if (const char *path = std::getenv("XAIR_FLOW_CALLBACKS"))
            project.loadCallbacks(path);
    std::ofstream callbacks;
    if (refine) {
        callbacks.exceptions(std::ios::failbit | std::ios::badbit);
        callbacks.open(std::filesystem::path(argv[2]) / "compact.xflow.callbacks");
    }
    int headers = argc;
    for (int i = 3; i < argc; ++i)
        if (std::string(argv[i]) == "--headers") {
            require(request == "compact" && headers == argc && i > 3 && i + 1 < argc,
                    "--headers requires compact, primary exports and scoped header exports");
            headers = i;
        }
    // Keep one export resident. Only small signatures survive the first pass.
    for (int pass = refine ? 0 : 1; pass <= 1; ++pass) {
        if (pass == 1 && refine)
            project.finish();
        for (int i = 3; i < argc; ++i) {
            if (i == headers)
                continue;
            std::vector<std::string> scope;
            if (i > headers && !pass) {
                std::ifstream units(std::string(argv[i]) + ".units");
                for (std::string id; units >> id;)
                    scope.push_back(id);
                require(!scope.empty(), "missing/empty header .units manifest");
            }
            std::ifstream file(argv[i], std::ios::binary | std::ios::ate);
            require(bool(file), std::string("cannot read ") + argv[i]);
            auto bytes = file.tellg();
            require(bytes > 0, "empty export");
            std::vector<char> json(size_t(bytes) + 1);
            file.seekg(0);
            require(bool(file.read(json.data(), bytes)), "short read");
            rapidjson::Document doc;
            doc.ParseInsitu(json.data());
            require(!doc.HasParseError() && doc.IsObject(), "invalid document");
            Unit u(doc);
            if (!pass)
                u.callbackEvidence(callbacks);
            for (Id root : u.functions) {
                auto s = u.function(root, refine, pass ? &virtuals : nullptr);
                if (!pass && !virtuals.empty() && str(*u.nodes[root], "ast") == "CXXMethodDecl")
                    virtuals.observe(s);
                if (i > headers) {
                    if (!pass)
                        project.addHeader(s, scope);
                    s.symbol = "#header:" + s.id;
                }
                if (headers < argc && pass)
                    project.bindHeaders(s);
                if (!pass) {
                    project.record(s);
                    continue;
                }
                // The legacy projections deliberately retain their original
                // import. Do not expose Compact's nonlocal cells to them.
                if (request == "all") {
                    auto legacy = u.function(root);
                    for (auto &b : builders)
                        if (b->mode != Mode::compact)
                            b->append(legacy);
                }
                for (auto &b : builders) {
                    if (refine && b->mode == Mode::compact)
                        b->append(project.refine(s));
                    else if (request != "all")
                        b->append(s);
                }
            }
        }
    }
    std::cout
        << "mode,functions,rows,edges,gates,regions,relations,refined,summary_visits,bytes,build_s\n";
    for (auto &b : builders)
        b->finalize();
    return 0;
} catch (const std::exception &e) {
    std::cerr << "flow-build: " << e.what() << '\n';
    return 1;
}
