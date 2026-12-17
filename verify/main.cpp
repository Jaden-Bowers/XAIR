#include "xair_verify.h"
#include <charconv>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>
#ifdef __linux__
#include <cerrno>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
namespace {
uint64_t integer(std::string s, uint64_t max = UINT64_MAX) {
    uint64_t value = 0;
    auto end = s.data() + s.size();
    auto r = std::from_chars(s.data(), end, value);
    if (r.ec != std::errc{} || r.ptr != end || value > max)
        throw std::runtime_error("expected unsigned decimal");
    return value;
}
int run(int argc, char **argv) {
    if (argc < 4)
        throw std::runtime_error(
            "usage: xair_check FILE ENTRY --list | LOCATION SLOT eq|ne|le|lt|ge|gt VALUE "
            "[--after] [--graph] [--partial] [--allocators|--allocator-contracts] "
            "[--objects] [--heap N] [--buffer N] "
            "[--alias PARAM OWNER] [--initial-globals] [--global-inputs] [--state=NAME=BITS] "
            "[--typed-buffers] "
            "[--callback=SYMBOL=TARGET] [--owned PARAM] "
            "[--input NAME LO HI] "
            "[--witness "
            "VALUE] [--pc INDEX] "
            "[--and LOCATION SLOT CMP VALUE] [--via LOCATION SLOT CMP VALUE] "
            "[--invariant LOCATION SLOT CMP VALUE] [--file PATH] [--flag ARG] [--cache DIRECTORY] "
            "[--timeout MS] [--steps N] [--cases N] [--replay] [--repeat N] [--isolate]");
    xv_config cfg{};
    cfg.entry = argv[2];
    xv_request q{};
    std::vector<const char *> paths{argv[1]}, flags;
    std::vector<xv_range> ranges;
    std::vector<xv_alias> aliases;
    std::vector<uint64_t> witness;
    std::vector<uint32_t> trace;
    std::vector<xv_predicate> props, conditions, waypoints;
    unsigned repeat = 1;
    int i = 3;
    auto arg = [&]() {
        if (i >= argc)
            throw std::runtime_error("missing value");
        return argv[i++];
    };
    auto pred = [&]() {
        xv_predicate p{};
        p.location = arg();
        p.slot = arg();
        std::string op = arg();
        static const std::string names[] = {"eq", "ne", "lt", "le", "gt", "ge"};
        unsigned j = 0;
        while (j < 6 && op != names[j])
            ++j;
        if (j == 6)
            throw std::runtime_error("invalid comparator");
        p.comparison = xv_comparison(j);
        p.value = integer(arg());
        return p;
    };
    bool listing = std::string(argv[i]) == "--list";
    if (listing)
        ++i;
    else
        q.target = pred();
    auto small = [&]() { return unsigned(integer(arg(), UINT32_MAX)); };
    while (i < argc) {
        std::string opt = arg();
        if (opt == "--after")
            q.after = 1;
        else if (opt == "--graph")
            cfg.graph_json = 1;
        else if (opt == "--heap") {
            cfg.heap_objects = small();
            if (!cfg.heap_objects || cfg.heap_objects > 255)
                throw std::runtime_error("heap size must be 1..255");
        } else if (opt == "--objects")
            cfg.distinct_objects = 1;
        else if (opt == "--alias") {
            cfg.distinct_objects = 1;
            aliases.push_back({arg(), arg()});
        } else if (opt == "--partial")
            flags.push_back("--partial");
        else if (opt == "--allocators" || opt == "--allocator-contracts" ||
                 opt == "--initial-globals" || opt == "--typed-buffers" ||
                 opt == "--global-inputs" || opt.rfind("--callback=", 0) == 0 ||
                 opt.rfind("--observer=", 0) == 0 || opt.rfind("--state=", 0) == 0)
            flags.push_back(argv[i - 1]);
        else if (opt == "--owned")
            cfg.owned_parameter = arg();
        else if (opt == "--buffer") {
            cfg.buffer_elements = small();
            if (!cfg.buffer_elements)
                throw std::runtime_error("buffer extent must be positive");
        } else if (opt == "--flag")
            flags.push_back(arg());
        else if (opt == "--file")
            paths.push_back(arg());
        else if (opt == "--cache")
            cfg.cache_dir = arg();
        else if (opt == "--input")
            ranges.push_back({arg(), integer(arg()), integer(arg())});
        else if (opt == "--witness")
            witness.push_back(integer(arg()));
        else if (opt == "--pc")
            trace.push_back(small());
        else if (opt == "--via")
            waypoints.push_back(pred());
        else if (opt == "--and")
            conditions.push_back(pred());
        else if (opt == "--invariant")
            props.push_back(pred());
        else if (opt == "--steps")
            q.max_steps = small();
        else if (opt == "--cases")
            q.max_cases = small();
        else if (opt == "--timeout")
            q.timeout_ms = small();
        else if (opt == "--replay")
            q.replay_only = 1;
        else if (opt == "--repeat") {
            repeat = unsigned(integer(arg(), 100000));
            if (!repeat)
                throw std::runtime_error("invalid count");
        } else if (opt != "--isolate")
            throw std::runtime_error("unknown option " + opt);
    }
    cfg.aliases = aliases.data();
    cfg.alias_count = aliases.size();
    cfg.files = paths.data();
    cfg.file_count = paths.size();
    cfg.flags = flags.data();
    cfg.flag_count = flags.size();
    q.witness = witness.empty() ? nullptr : witness.data();
    q.witness_count = witness.size();
    q.trace = trace.data();
    q.trace_count = trace.size();
    q.ranges = ranges.data();
    q.range_count = ranges.size();
    q.invariants = props.data();
    q.conditions = conditions.data();
    q.condition_count = conditions.size();
    q.waypoints = waypoints.data();
    q.waypoint_count = waypoints.size();
    q.invariant_count = props.size();
    char err[1024]{};
    std::unique_ptr<xair_verify_session, decltype(&xair_verify_close)> session(
        xair_verify_open(&cfg, err, sizeof err), xair_verify_close);
    if (!session)
        throw std::runtime_error(err);
    if (listing) {
        auto text = xair_verify_listing(session.get());
        if (!text)
            throw std::runtime_error("listing failed");
        std::cout << text;
        return 0;
    }
    for (unsigned j = 0; j < repeat; ++j) {
        auto r = xair_verify_check(session.get(), &q);
        const char *verdict[] = {"unknown", "reachable", "unreachable"};
        const char *proposal[] = {"absent", "accepted", "rejected", "incomplete"};
        std::cout << verdict[r.verdict] << " proposal=" << proposal[r.proposal] << " reason=" << r.reason
                  << "\nscope=" << r.scope << " functions=" << r.functions << " ir_bytes=" << r.ir_bytes
                  << " steps=" << r.steps << " cases=" << r.cases << " cache_hits=" << r.cache_hits
                  << " summaries=" << r.summaries << " solver_us=" << r.solver_us
                  << " replay_us=" << r.replay_us << " us=" << r.elapsed_us << "\n";
        if (r.ownership_candidates && *r.ownership_candidates)
            std::cout << "ownership candidates " << r.ownership_candidates << "\n";
        if (r.verdict == XV_REACHABLE) {
            std::cout << "inputs";
            for (size_t k = 0; k < r.witness_count; ++k)
                std::cout << " " << r.witness[k];
            std::cout << "\ntrace";
            for (size_t k = 0; k < r.trace_count; ++k)
                std::cout << " " << r.trace[k];
            std::cout << "\n";
        } else if (r.verdict == XV_UNREACHABLE)
            std::cout << r.proof << "\n";
        if (r.verdict == XV_UNKNOWN)
            return 2;
    }
    return 0;
}
} // namespace
int main(int argc, char **argv) try {
    for (int i = 1; i < argc; ++i)
        if (std::string(argv[i]) == "--isolate") {
#ifdef __linux__
            auto child = fork();
            if (child < 0)
                throw std::runtime_error("fork failed");
            if (child > 0) {
                int status;
                while (waitpid(child, &status, 0) < 0)
                    if (errno != EINTR)
                        throw std::runtime_error("wait failed");
                if (WIFEXITED(status))
                    return WEXITSTATUS(status);
                throw std::runtime_error("isolated verifier stopped");
            }
            alarm(30);
            const rlimit cap{2147483648ULL, 2147483648ULL};
            if (setrlimit(RLIMIT_AS, &cap))
                throw std::runtime_error("worker memory cap unavailable");
            break;
#else
            throw std::runtime_error("isolation requires Linux");
#endif
        }
    return run(argc, argv);
} catch (const std::exception &e) {
    std::cerr << "unknown: " << e.what() << "\n";
    return 2;
}
