#include "store.hpp"
#include <chrono>
#include <numeric>
#include <sys/resource.h>

using namespace flow;
using Clock = std::chrono::steady_clock;
namespace {
Id parse(const std::string &s) {
    size_t end = 0;
    auto k = std::stoull(s, &end);
    require(end == s.size() && k < none, "bad integer");
    return Id(k);
}
long rss() {
    rusage usage{};
    getrusage(RUSAGE_SELF, &usage);
    return usage.ru_maxrss;
}
void show(const Entry &e, const Summary &a) {
    std::cout << e.id << '\t' << e.name << '\t' << e.params;
    for (auto bits : a.bits)
        std::cout << '\t' << bits;
    std::cout << '\t' << a.issues << '\n';
}
Id resolve(const Store &db, const std::string &name) {
    Id result = none;
    for (Id i = 0; i < db.functions.size(); ++i) {
        const auto &f = db.functions[i];
        if (f.id == name || f.name == name || f.symbol == name) {
            require(result == none, "ambiguous name, use graph ID");
            result = i;
        }
    }
    require(result != none, "function not found");
    return result;
}
// Bind a function's formal masks to the calling function's actuals. The
// outer role wins, as in the ordinary return-mask evaluator.
struct Frame {
    std::vector<Summary> args;
    Summary receiver;
    Summary context;
    bool queued = false;
};
bool join(Summary &dst, const Summary &src, Id role = data) {
    auto before = dst;
    for (Id r = 0; r < 3; ++r)
        dst.bits[role == data ? r : role] |= src.bits[r];
    dst.issues |= src.issues;
    return !(before == dst);
}
Summary bindMask(const Summary &local, const Frame &frame) {
    Summary out;
    out.issues = local.issues;
    for (Id r = 0; r < 3; ++r)
        if (local.receiver & (1u << r))
            join(out, frame.receiver, r);
    for (Id r = 0; r < 3; ++r)
        for (Id arg = 0; arg < frame.args.size(); ++arg)
            if (local.bits[r] & (Mask(1) << arg))
                join(out, frame.args[arg], r);
    return out;
}
// Follow only reachable effect ports. Keep one materialized plan at a
// time and merge repeated visits to the same callee to handle recursion.
void effects(Store &db, Id start) {
    std::vector<Frame> frames(db.functions.size());
    std::deque<Id> todo;
    std::vector<bool> seen(frames.size());
    auto schedule = [&](Id id) {
        if (frames[id].queued)
            return;
        frames[id].queued = true;
        todo.push_back(id);
    };
    auto init = [&](Id id) {
        if (seen[id])
            return;
        frames[id].args.resize(std::min<Id>(64, db.functions[id].params));
        seen[id] = true;
        schedule(id);
    };
    init(start);
    for (Id i = 0; i < frames[start].args.size(); ++i)
        frames[start].args[i].bits[data] = Mask(1) << i;
    Plan p;
    while (!todo.empty()) {
        Id id = todo.front();
        todo.pop_front();
        const auto &f = db.functions[id];
        auto &frame = frames[id];
        frame.queued = false;
        readPlan(db.in, f, p, true);
        for (Id i = 0; i < f.rows; ++i) {
            const auto &row = p.rows[i];
            if (!row.region || p.label(i).rfind("output call ", 0) != 0)
                continue;
            Id to = f.targets.at(row.region - 1);
            if (to == none)
                continue;
            init(to);
            auto &dst = frames[to];
            auto context = frame.context;
            context.issues |= f.result.issues;
            bool changed = false;
            Id end = i + 1 < f.rows ? p.rows[i + 1].begin : f.edges;
            for (Id j = row.begin; j < end; ++j) {
                const auto &edge = p.edges.at(j);
                auto bound = bindMask(evaluate(p, f, db.functions, true, edge.to), frame);
                if (edge.argument == receiverSlot)
                    changed |= join(dst.receiver, bound);
                else if (edge.argument < dst.args.size())
                    changed |= join(dst.args[edge.argument], bound);
                else
                    join(context, bound, edge.role);
            }
            if (join(dst.context, context) || changed)
                schedule(to);
        }
    }
    for (Id id = 0; id < frames.size(); ++id)
        if (seen[id]) {
            const auto &f = db.functions[id];
            readPlan(db.in, f, p, true);
            for (Id i = 0; i < f.rows; ++i)
                if (p.label(i).rfind("output ", 0) == 0) {
                    auto out = bindMask(evaluate(p, f, db.functions, true, i), frames[id]);
                    join(out, frames[id].context);
                    std::cout << f.id << '\t' << f.name << '\t' << i << '\t' << p.label(i);
                    for (auto bits : out.bits)
                        std::cout << '\t' << bits;
                    std::cout << '\t' << out.issues << '\n';
                }
        }
}
} // namespace
int main(int argc, char **argv) try {
    require(argc >= 3, "usage: flow-query INDEX dump|evidence|verify|bench [rounds [count]]|scan "
                       "[rounds [count]]|ports|outputs FUNCTION|effects FUNCTION|explain "
                       "FUNCTION [ROW]|list FUNCTION|trace FUNCTION FROM [TO]");
    auto start = Clock::now();
    Store db(argv[1]);
    auto opened = Clock::now();
    std::string cmd = argv[2];
    Plan p;
    bool cache = indexed(db.mode);
    auto query = [&](const Entry &f, bool force) {
        if (cache && !force)
            return f.result;
        readPlan(db.in, f, p, false);
        return evaluate(p, f, db.functions, cache);
    };
    if (cmd == "evidence") {
        require(db.mode == Mode::compact, "expected compact index");
        std::vector<Summary> full;
        for (const auto &f : db.functions)
            full.push_back(f.result);
        summarize(db.in, db.functions, true);
        for (Id i = 0; i < db.functions.size(); ++i) {
            const auto &f = db.functions[i];
            std::cout << f.id << '\t' << f.name;
            for (Id r = 0; r < 3; ++r) {
                Mask remaining = f.result.bits[r], original = full[i].bits[r];
                require(!(remaining & ~original), "filtered mask exceeds original");
                std::cout << '\t' << remaining << '\t' << (original & ~remaining);
            }
            std::cout << '\t' << full[i].issues << '\n';
        }
    } else if (cmd == "dump" || cmd == "verify") {
        for (auto &f : db.functions) {
            if (cmd == "dump")
                show(f, query(f, false));
            else {
                auto result = query(f, true);
                require(!cache || f.result == result, "inconsistent summary");
                readPlan(db.in, f, p, true);
                if (f.outputs.count) {
                    auto writes = evaluate(p, f, db.functions, true, f.outputs.first, false, none, false,
                                           f.outputs.returning, true);
                    writes.issues &= ~noValue;
                    require(writes == f.writes, "inconsistent memory summary");
                    auto local = evaluate(p, f, db.functions, true, f.outputs.first, false, none, false,
                                          f.outputs.count);
                    require(local.issues == f.result.issues, "missing local output warning");
                }
                for (Id i = 0; i < f.rows; ++i) {
                    const auto &row = p.rows[i];
                    require(row.begin <= f.edges && (!i || p.rows[i - 1].begin <= row.begin) &&
                                (row.call == none || row.call < f.targets.size()),
                            "bad row");
                    p.label(i);
                }
                for (auto edge : p.edges)
                    require(edge.to < f.rows && edge.role <= address, "bad edge");
            }
        }
    } else if (cmd == "ports") {
        require(db.mode == Mode::compact, "expected compact index");
        for (auto &f : db.functions) {
            readPlan(db.in, f, p, true);
            Id stores = 0, calls = 0, matched = 0;
            for (Id i = 0; i < f.rows; ++i) {
                if (p.label(i).rfind("output store ", 0) == 0)
                    ++stores;
                if (p.label(i).rfind("output call ", 0) == 0) {
                    Id ordinal = p.rows[i].region;
                    require(ordinal && ordinal <= f.targets.size(), "invalid output-call binding");
                    ++calls;
                    if (f.targets[ordinal - 1] != none)
                        ++matched;
                }
            }
            std::cout << f.id << '\t' << f.name << '\t' << stores << '\t' << calls << '\t' << matched
                      << '\n';
        }
    } else if (cmd == "effects") {
        require(db.mode == Mode::compact && argc == 4, "usage: flow-query INDEX effects FUNCTION");
        effects(db, resolve(db, argv[3]));
    } else if (cmd == "outputs") {
        require(db.mode == Mode::compact && argc == 4, "usage: flow-query INDEX outputs FUNCTION");
        auto &f = db.functions[resolve(db, argv[3])];
        readPlan(db.in, f, p, true);
        for (Id i = 0; i < f.rows; ++i)
            if (p.label(i).rfind("output ", 0) == 0) {
                auto result = evaluate(p, f, db.functions, true, i);
                std::cout << i << '\t' << p.rows[i].line << '\t' << p.label(i);
                for (auto m : result.bits)
                    std::cout << '\t' << m;
                std::cout << '\t' << result.issues << '\n';
            }
    } else if (cmd == "list" || cmd == "explain" || cmd == "trace") {
        require(cmd == "trace" ? (argc == 5 || argc == 6) : (argc == 4 || argc == 5),
                "expected function and row numbers");
        auto &f = db.functions[resolve(db, argv[3])];
        readPlan(db.in, f, p, true);
        if (cmd == "list") {
            for (Id i = 0; i < f.rows; ++i)
                std::cout << i << '\t' << p.rows[i].line << '\t' << p.label(i) << '\n';
        } else if (cmd == "trace") {
            Id source = parse(argv[4]), root = argc == 6 ? parse(argv[5]) : 0;
            require(source < f.rows && root < f.rows, "row out of range");
            auto answer = evaluate(p, f, db.functions, cache, root, false, source);
            bool hit = answer.bits[0] || answer.bits[1] || answer.bits[2];
            std::cout << (hit ? "candidate" : answer.issues ? "unknown" : "no-structural-path");
            for (Id r = 0; r < 3; ++r)
                if (answer.bits[r])
                    std::cout << ' ' << roleName(r);
            std::cout << " issues=" << answer.issues << '\n';
        } else {
            Id root = argc == 5 ? parse(argv[4]) : 0;
            require(root < f.rows, "row out of range");
            show(f, evaluate(p, f, db.functions, cache, root, true));
        }
    } else if (cmd == "bench" || cmd == "scan") {
        bool force = cmd == "scan";
        require(argc <= 5, "too many benchmark arguments");
        Id rounds = argc >= 4 ? parse(argv[3]) : 5;
        require(rounds > 0 && rounds <= 1000 && !db.functions.empty(), "empty index or invalid rounds");
        // Supplemental header functions follow the primary source exports.
        Id count = argc == 5 ? parse(argv[4]) : narrow(db.functions.size());
        require(count > 0 && count <= db.functions.size(), "invalid benchmark prefix");
        std::vector<Id> order(count);
        std::iota(order.begin(), order.end(), 0);
        // Reproducible nonsequential workload for every representation.
        uint32_t random = 17;
        for (size_t n = order.size(); n > 1; --n) {
            random = 1664525u * random + 1013904223u;
            std::swap(order[n - 1], order[random % n]);
        }
        std::vector<double> samples;
        uint64_t checksum = 0, maxBytes = 0;
        for (Id r = 0; r < rounds; ++r) {
            auto before = Clock::now();
            for (Id i : order) {
                auto &f = db.functions[i];
                auto a = query(f, force);
                checksum = checksum * 131 + a.bits[0] + 3 * a.bits[1] + 7 * a.bits[2] + a.issues;
                if (force || !cache)
                    maxBytes = std::max(maxBytes, f.size(false));
            }
            samples.push_back(std::chrono::duration<double, std::micro>(Clock::now() - before).count());
        }
        double first = samples.front();
        if (samples.size() > 1)
            samples.erase(samples.begin());
        std::sort(samples.begin(), samples.end());
        std::cout << modes[Id(db.mode)] << ',' << order.size() << ',' << rounds << ','
                  << std::chrono::duration<double, std::milli>(opened - start).count() << ','
                  << first / 1000 << ',' << samples[samples.size() / 2] / 1000 << ',' << rss() << ','
                  << maxBytes << ',' << checksum << '\n';
    } else
        throw std::runtime_error("unknown command");
    return 0;
} catch (const std::exception &e) {
    std::cerr << "flow-query: " << e.what() << '\n';
    return 1;
}
