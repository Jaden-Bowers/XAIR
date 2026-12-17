#pragma once
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <deque>
#include <fstream>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace flow {
using Id = uint32_t;
using Mask = uint64_t;
constexpr Id none = UINT32_MAX;
// Reserved only on synthetic memory edges, never a formal argument.
constexpr Id possibleWrite = none - 1;
constexpr Id receiverSlot = none - 2;
constexpr Id memoryArg = none - 128;
constexpr uint64_t magic = 0x58414952464c0001ULL;
constexpr uint64_t compactMemoryMagic = 0x58414952464c0002ULL;
enum class Mode : Id { csr, gsa, rvsdg, dyck, poly, hybrid, compact };
inline const std::vector<std::string> modes{"csr", "gsa", "rvsdg", "dyck", "poly", "hybrid", "compact"};
inline bool indexed(Mode m) {
    return m == Mode::dyck || m == Mode::hybrid || m == Mode::compact;
}

inline void require(bool ok, const std::string &error) {
    if (!ok)
        throw std::runtime_error(error);
}
inline Id narrow(size_t n) {
    require(n < none, "record exceeds 32-bit limit");
    return static_cast<Id>(n);
}

enum Role : Id { data, control, address };
enum Issue : Id {
    incomplete = 1,
    memory = 2,
    opaque = 4,
    unresolved = 8,
    mergedArgs = 16,
    overflow = 32,
    noValue = 64,
    unsupported = 128
};
struct Summary {
    Mask bits[3]{};
    Id receiver = 0;
    Id issues = 0;
    bool operator==(const Summary &b) const {
        return receiver == b.receiver && issues == b.issues && std::equal(bits, bits + 3, b.bits);
    }
};

// The file is a local build cache. Fixed-width records use native byte order.
// Rows are reverse CSR: a result points at the operands it needs.
struct Row {
    Id begin, label, line, region, parameter, call;
};
struct Edge {
    Id to, role, argument;
};
// Contiguous local effect roots, needed only while building Compact.
struct OutputRange {
    Id first = 0, count = 0, returning = 0;
};
struct Plan {
    OutputRange outputs;
    std::vector<Row> rows;
    std::vector<Edge> edges;
    std::vector<char> labels;
    std::vector<std::string> calls;
    Id issues = 0, gates = 0, regions = 0, relations = 0, refined = 0;
    std::string label(Id v) const {
        Id i = rows.at(v).label;
        require(i < labels.size(), "invalid label");
        auto end = std::find(labels.begin() + i, labels.end(), 0);
        require(end != labels.end(), "unterminated label");
        return {labels.begin() + i, end};
    }
};
struct Entry {
    std::string id, name, symbol;
    uint64_t offset = 0;
    Id rows = 0, edges = 0, labels = 0, params = 0;
    std::vector<Id> targets;
    Summary result;
    Summary writes;
    OutputRange outputs;
    uint64_t size(bool text = true) const {
        return uint64_t(rows) * sizeof(Row) + uint64_t(edges) * sizeof(Edge) + (text ? labels : 0);
    }
};
struct Header {
    uint64_t format = magic, catalog = 0;
    Id count = 0;
    Mode mode{};
};
template <class T> void put(std::ostream &f, const T &v) {
    static_assert(std::is_trivially_copyable_v<T>);
    f.write(reinterpret_cast<const char *>(&v), sizeof v);
}
template <class T> T get(std::istream &f) {
    static_assert(std::is_trivially_copyable_v<T>);
    T v{};
    f.read(reinterpret_cast<char *>(&v), sizeof v);
    return v;
}
template <class T> void putArray(std::ostream &f, const std::vector<T> &a) {
    static_assert(std::is_trivially_copyable_v<T>);
    if (!a.empty())
        f.write(reinterpret_cast<const char *>(a.data()), sizeof(T) * a.size());
}
template <class T> void readArray(std::istream &f, std::vector<T> &a, Id n) {
    static_assert(std::is_trivially_copyable_v<T>);
    a.resize(n);
    if (n)
        f.read(reinterpret_cast<char *>(a.data()), n * sizeof(T));
}
inline void putString(std::ostream &f, const std::string &s) {
    put(f, narrow(s.size()));
    f.write(s.data(), s.size());
}
inline std::string getString(std::istream &f) {
    auto n = get<Id>(f);
    require(n <= (1u << 24), "invalid string size");
    std::string s(n, 0);
    f.read(s.data(), n);
    return s;
}
inline void writeCatalog(std::ostream &out, Mode mode, const std::vector<Entry> &entries,
                         bool extended) {
    Header h;
    if (extended)
        h.format = compactMemoryMagic;
    h.catalog = out.tellp();
    h.count = narrow(entries.size());
    h.mode = mode;
    for (const auto &e : entries) {
        putString(out, e.id);
        putString(out, e.name);
        putString(out, e.symbol);
        put(out, e.offset);
        put(out, e.rows);
        put(out, e.edges);
        put(out, e.labels);
        put(out, e.params);
        put(out, narrow(e.targets.size()));
        putArray(out, e.targets);
        for (auto m : e.result.bits)
            put(out, m);
        put(out, e.result.issues);
        if (extended) {
            put(out, e.outputs);
            put(out, e.result.receiver);
            put(out, e.writes.receiver);
            for (auto m : e.writes.bits)
                put(out, m);
            put(out, e.writes.issues);
        }
    }
    out.seekp(0);
    put(out, h);
}
inline void readPlan(std::istream &in, const Entry &e, Plan &p, bool text) {
    in.seekg(e.offset);
    readArray(in, p.rows, e.rows);
    readArray(in, p.edges, e.edges);
    readArray(in, p.labels, text ? e.labels : 0);
    p.issues = e.result.issues;
}
struct Store {
    std::ifstream in;
    Mode mode;
    std::vector<Entry> functions;
    explicit Store(const std::string &path) {
        in.exceptions(std::ios::failbit | std::ios::badbit);
        in.open(path, std::ios::binary | std::ios::ate);
        uint64_t bytes = in.tellg();
        in.seekg(0);
        auto h = get<Header>(in);
        bool extended = h.format == compactMemoryMagic && h.mode == Mode::compact;
        require((h.format == magic || extended) && Id(h.mode) < modes.size() && h.catalog >= sizeof(h) &&
                    h.catalog <= bytes,
                "bad flow header");
        mode = h.mode;
        in.seekg(h.catalog);
        uint64_t offset = sizeof(h);
        for (Id i = 0; i < h.count; ++i) {
            Entry e;
            e.id = getString(in);
            e.name = getString(in);
            e.symbol = getString(in);
            e.offset = get<uint64_t>(in);
            e.rows = get<Id>(in);
            e.edges = get<Id>(in);
            e.labels = get<Id>(in);
            e.params = get<Id>(in);
            require(e.offset == offset && e.rows && e.size() <= h.catalog - offset, "bad record bounds");
            offset += e.size();
            Id n = get<Id>(in);
            require(n <= e.rows, "bad call count");
            readArray(in, e.targets, n);
            for (Id k : e.targets)
                require(k == none || k < h.count, "bad call");
            for (auto &m : e.result.bits)
                m = get<Mask>(in);
            e.result.issues = get<Id>(in);
            if (extended) {
                e.outputs = get<OutputRange>(in);
                e.result.receiver = get<Id>(in);
                e.writes.receiver = get<Id>(in);
                require(e.outputs.first <= e.rows && e.outputs.count <= e.rows - e.outputs.first &&
                            e.outputs.returning <= e.outputs.count,
                        "invalid outputs");
                for (auto &m : e.writes.bits)
                    m = get<Mask>(in);
                e.writes.issues = get<Id>(in);
            }
            functions.push_back(std::move(e));
        }
        require(offset == h.catalog && uint64_t(in.tellg()) == bytes, "catalog length mismatch");
    }
};

inline const char *roleName(Id r) {
    return r == data ? "data" : r == control ? "guard" : "address";
}

// A matched call contributes only those actuals whose formal reaches this
// callee's result. An enclosing guard/address overrides inner data roles.
inline Summary evaluate(const Plan &p, const Entry &f, const std::vector<Entry> &all, bool match,
                        Id root = 0, bool explain = false, Id source = none, bool omitGuesses = false,
                        Id rootCount = 1, bool stateSummary = false) {
    Summary answer;
    answer.issues = p.issues;
    std::vector<unsigned char> seen(p.rows.size());
    std::vector<std::pair<Id, Id>> work;
    for (Id i = 0; i < rootCount; ++i)
        work.emplace_back(root + i, data);
    while (!work.empty()) {
        Id v = work.back().first, role = work.back().second;
        work.pop_back();
        if (seen.at(v) & (1u << role))
            continue;
        seen[v] |= 1u << role;
        const Row &row = p.rows[v];
        if (source != none) {
            if (v == source)
                answer.bits[role] |= 1;
        } else if (row.parameter == receiverSlot)
            answer.receiver |= 1u << role;
        else if (row.parameter < 64)
            answer.bits[role] |= Mask(1) << row.parameter;
        if (explain)
            std::cout << roleName(role) << " #" << v << ' ' << p.label(v) << " line=" << row.line
                      << " region=" << row.region << " <-";
        const Summary *callee = nullptr;
        if (stateSummary && v >= root && v - root < rootCount && row.region) {
            Id target = f.targets.at(row.region - 1);
            if (target != none) {
                callee = &all[target].writes;
                answer.issues |= callee->issues;
            }
        }
        if (row.call != none) {
            Id dest = f.targets.at(row.call);
            if (match && dest != none) {
                callee = row.region == none ? &all.at(dest).writes : &all.at(dest).result;
                answer.issues |= callee->issues;
            } else
                answer.issues |= dest == none ? unresolved : mergedArgs;
        }
        Id end = v + 1 < p.rows.size() ? p.rows[v + 1].begin : narrow(p.edges.size());
        require(row.begin <= end && end <= p.edges.size(), "bad CSR offset");
        for (Id j = row.begin; j < end; ++j) {
            const Edge &edge = p.edges[j];
            require(edge.role <= address && edge.to < p.rows.size(), "bad dependency");
            bool guessed = row.call == none && edge.argument == possibleWrite;
            if (guessed && omitGuesses)
                continue;
            auto follow = [&](Id r) {
                work.emplace_back(edge.to, role == data ? r : role);
                if (explain)
                    std::cout << " #" << edge.to << '/' << roleName(r)
                              << (guessed ? "/possible-write" : "");
            };
            if (callee && edge.argument >= memoryArg && edge.argument < memoryArg + 64) {
                // Contents supplied to a pointer argument cannot supply
                // the address of that same argument's storage.
                for (Id r = 0; r < 2; ++r)
                    if (callee->bits[r] & (Mask(1) << (edge.argument - memoryArg)))
                        follow(r);
            } else if (callee && edge.argument == receiverSlot) {
                for (Id r = 0; r < 3; ++r)
                    if (callee->receiver & (1u << r))
                        follow(r);
            } else if (callee && edge.argument < 64) {
                for (Id r = 0; r < 3; ++r)
                    if ((callee->bits[r] >> edge.argument) & 1)
                        follow(r);
            } else
                follow(edge.role);
        }
        if (explain)
            std::cout << '\n';
    }
    return answer;
}

inline uint64_t summarize(std::istream &in, std::vector<Entry> &entries, bool omitGuesses = false) {
    uint64_t visits = 0;
    std::vector<std::vector<Id>> callers(entries.size());
    std::deque<Id> todo;
    std::vector<bool> queued(entries.size(), true);
    for (Id i = 0; i < entries.size(); ++i) {
        for (Id t : entries[i].targets)
            if (t != none)
                callers[t].push_back(i);
        for (auto &bits : entries[i].result.bits)
            bits = 0;
        entries[i].writes = {};
        entries[i].result.receiver = 0;
        todo.push_back(i);
    }
    Plan p;
    while (!todo.empty()) {
        Id i = todo.front();
        todo.pop_front();
        queued[i] = false;
        ++visits;
        auto &e = entries[i];
        readPlan(in, e, p, false);
        auto result = evaluate(p, e, entries, true, 0, false, none, omitGuesses);
        // A callee result may feed a store or outgoing argument without
        // reaching row zero. Include its warnings, keeping return masks separate.
        Summary writes;
        if (e.outputs.count) {
            const auto range = e.outputs;
            auto local =
                evaluate(p, e, entries, true, range.first, false, none, omitGuesses, range.count);
            result.issues |= local.issues;
            writes = evaluate(p, e, entries, true, range.first, false, none, omitGuesses,
                              range.returning, true);
        }
        // A write can be queried independently of whether a value is
        // returned. The function itself always retains the noValue bit.
        writes.issues |= result.issues;
        writes.issues &= ~noValue;
        if (e.result == result && e.writes == writes)
            continue;
        e.writes = writes;
        e.result = result;
        for (Id c : callers[i])
            if (!queued[c]) {
                todo.push_back(c);
                queued[c] = true;
            }
    }
    return visits;
}
} // namespace flow
