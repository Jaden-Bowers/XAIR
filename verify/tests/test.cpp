#include "../store.hpp"
#include "xair_verify.h"
#include <cassert>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>
namespace fs = std::filesystem;
extern "C" unsigned char reference_loop(unsigned char);
extern "C" uint32_t reference_adjust(uint32_t);
extern "C" unsigned reference_switch(unsigned, unsigned);
extern "C" unsigned reference_alias(unsigned, unsigned);
extern "C" unsigned alias_result(unsigned *, unsigned *);
extern "C" unsigned odd_offset(unsigned);
extern "C" unsigned nested_branches(unsigned);
extern "C" unsigned recursive_swap(unsigned);
extern "C" unsigned mutual(unsigned);
extern "C" unsigned affine_result(unsigned);
extern "C" unsigned branch_effect(unsigned *, unsigned *, unsigned);
extern "C" xv_result check_c(xair_verify_session *, const xv_request *);
int main(int argc, char **argv) {
    assert(argc == 2);
    fs::path dir = argv[1];
    auto tmp =
        fs::temp_directory_path() /
        ("xair-test-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    assert(fs::create_directory(tmp));
    auto cache = (tmp / "cache").string();
    std::unique_ptr<xair_verify_session, decltype(&xair_verify_close)> h(nullptr, xair_verify_close);
    xv_request q{};
    auto open = [&](const char *name, bool persist = false, bool graph = false, fs::path source = {},
                    bool objects = false, unsigned heap = 0, unsigned buffer = 0, bool partial = false,
                    const char *owned = nullptr, bool bindings = false, const char *observer = nullptr) {
        if (source.empty())
            source = dir / (graph ? "graph.json" : "sample.c");
        auto file = source.string();
        const char *path = file.c_str();
        xv_config cfg{};
        cfg.files = &path;
        cfg.file_count = 1;
        cfg.entry = name;
        cfg.distinct_objects = objects;
        cfg.heap_objects = heap;
        cfg.buffer_elements = buffer;
        cfg.owned_parameter = owned;
        const char *flags[] = {"--partial", "--initial-globals", "--callback=visit_value=set_value",
                               "--state=external_count=41", "--typed-buffers"};
        if (partial || bindings) {
            cfg.flags = flags;
            cfg.flag_count = bindings ? 5 : 1;
        }
        cfg.graph_json = graph;
        if (observer) {
            cfg.flags = &observer;
            cfg.flag_count = 1;
        }
        cfg.cache_dir = persist ? cache.c_str() : nullptr;
        char err[512]{};
        h.reset(xair_verify_open(&cfg, err, sizeof err));
        if (!h)
            std::fprintf(stderr, "%s\n", err);
        assert(h && xair_verify_listing(h.get()));
        q = {};
        q.max_cases = 1;
        q.timeout_ms = 10000;
        q.target = {"$return", "$result", XV_EQ, 42};
    };
    auto check = [&](xv_verdict verdict, xv_proposal status = XV_ABSENT) {
        auto r = check_c(h.get(), &q);
        if (r.verdict != verdict || r.proposal != status)
            std::fprintf(stderr, "%s: %s (%d,%d)\n", q.target.location, r.reason, r.verdict, r.proposal);
        assert(r.verdict == verdict && r.proposal == status && r.functions && r.ir_bytes);
        return r;
    };
    auto immutable = dir / "immutable_records.c";
    auto savedRecords = tmp / "immutable.xvi";
    {
        xv::Store db(savedRecords.string(), true);
        db.lift(immutable.string(), {"--partial"});
    }
    for (bool saved : {false, true}) {
        auto input = saved ? savedRecords : immutable;
        open("indexed", false, saved, input, false, 0, 0, !saved);
        uint64_t row = 1;
        q.witness = &row;
        q.witness_count = q.replay_only = 1;
        check(XV_REACHABLE, XV_ACCEPTED);
        row = 0;
        check(XV_UNKNOWN, XV_REJECTED);
        row = 3;
        check(XV_UNKNOWN, XV_INCOMPLETE);
        open("unbound", false, saved, input, false, 0, 0, !saved);
        row = 0;
        q.witness = &row;
        q.witness_count = q.replay_only = 1;
        check(XV_UNKNOWN, XV_INCOMPLETE);
    }
    auto domains = dir / "domains.c";
    open("visit_states", false, false, domains);
    xv_predicate visits[] = {{"point", "n", XV_EQ, 3}, {"point", "total", XV_EQ, 5}};
    uint64_t three = 3;
    q.witness = &three;
    q.witness_count = 1;
    q.waypoints = visits;
    q.waypoint_count = 2;
    q.target.value = 6;
    check(XV_REACHABLE, XV_ACCEPTED);
    visits[1].value = 0;
    check(XV_UNKNOWN, XV_REJECTED);
    std::swap(visits[0], visits[1]);
    check(XV_UNKNOWN, XV_REJECTED);
    open("scoped_init", false, false, dir / "domains.cpp");
    q.target.location = "#7";
    uint64_t fortyOne = 41;
    q.witness = &fortyOne;
    q.witness_count = 1;
    check(XV_REACHABLE, XV_ACCEPTED);
    open("caught", false, false, dir / "domains.cpp");
    q.witness = &fortyOne;
    q.witness_count = 1;
    check(XV_REACHABLE, XV_ACCEPTED);
    // Unresolved effects must stop only the path that invokes them.
    auto dispatchIndex = tmp / "dispatch.xvi";
    {
        xv::Store db(dispatchIndex.string(), true);
        db.lift((dir / "domains.cpp").string(), {"--partial"});
    }
    for (bool indexed : {false, true}) {
        for (auto entry : {"dispatch_path", "external_path"}) {
            open(entry, false, indexed, indexed ? dispatchIndex : dir / "domains.cpp",
                 false, 0, 0, !indexed);
            uint64_t enabled = 0;
            q.witness = &enabled;
            q.witness_count = 1;
            q.replay_only = 1;
            check(XV_REACHABLE, XV_ACCEPTED);
            enabled = 1;
            check(XV_UNKNOWN, XV_INCOMPLETE);
        }
    }
    open("guarded_update", false, false, domains, false, 1, 0, true);
    q.target = {"$exit", "$written", XV_EQ, 1};
    uint64_t gated[] = {1, 0, 0};
    q.witness = gated;
    q.witness_count = 3;
    check(XV_REACHABLE, XV_ACCEPTED);
    gated[1] = 1;
    check(XV_UNKNOWN, XV_INCOMPLETE);
    auto domainGraph = tmp / "domain-test.xvi";
    {
        xv::Store db(domainGraph.string(), true);
        db.lift(domains.string(), {"--partial"});
    }
    for (bool graph : {false, true}) {
        auto file = graph ? domainGraph : domains;
        open("release_ring", false, graph, file, false, 2, 0, !graph);
        q.max_cases = 256;
        q.target = {"$exit", "$released", XV_EQ, 1};
        check(XV_REACHABLE);
        open("release_child", false, graph, file, false, 2, 0, !graph);
        uint64_t child[] = {1, 2, 0};
        q.witness = child;
        q.witness_count = 3;
        q.replay_only = 1;
        q.target = {"$exit", "$written", XV_EQ, 0};
        assert(std::string(check(XV_UNKNOWN, XV_INCOMPLETE).ownership_candidates) == "p[1].next");
        open("set_index", false, graph, file, false, 1, 0, !graph);
        uint64_t index[] = {1, 0, 7};
        q.witness = index;
        q.witness_count = 3;
        q.replay_only = 1;
        check(XV_REACHABLE, XV_ACCEPTED);
        index[1] = 1;
        check(XV_UNKNOWN, XV_INCOMPLETE);
        open("read_wiped", false, graph, file, false, 1, 0, !graph);
        q.witness = index;
        q.witness_count = 2;
        q.replay_only = 1;
        check(XV_UNKNOWN, XV_INCOMPLETE);
        open("wipe_node", false, graph, file, false, 1, 0, !graph);
        q.max_cases = 4;
        q.target = {"$exit", "$released", XV_EQ, 1};
        check(XV_REACHABLE);
        open("apply_steps", false, graph, file, false, 1, 0, !graph);
        q.target = {"$exit", "$released", XV_EQ, 1};
        assert(std::string(check(XV_UNREACHABLE).reason) == "source release invariant");
        open("maybe_release", false, graph, file, false, 1, 0, !graph);
        q.target = {"$exit", "$written", XV_EQ, 1};
        assert(std::string(check(XV_UNREACHABLE).reason) == "source caller-write invariant");
        q.target.slot = "$released";
        q.max_cases = 256;
        check(XV_REACHABLE);
        open("via_cleanup", false, graph, file, false, 1, 0, !graph);
        q.target = {"$exit", "$released", XV_EQ, 1};
        check(XV_UNKNOWN);
    }
    {
        const auto src = domains.string();
        const char *file = src.c_str();
        xv_config cfg{};
        cfg.files = &file;
        cfg.file_count = 1;
        cfg.entry = "observe";
        char error[512]{};
        assert(!xair_verify_open(&cfg, error, sizeof error));
        assert(std::string(error).find("log_event") != std::string::npos);
    }
    open("observe", false, false, domains, false, 0, 0, false, nullptr, false, "--observer=log_event");
    uint64_t observed = 42;
    q.witness = &observed;
    q.witness_count = 1;
    check(XV_REACHABLE, XV_ACCEPTED);
    open("pair_sum", false, false, domains);
    q.target.value = 7;
    xv_predicate both[] = {{"$return", "a", XV_EQ, 3}, {"$return", "b", XV_EQ, 4}};
    q.conditions = both;
    q.condition_count = 2;
    check(XV_REACHABLE);
    both[1].value = 5;
    check(XV_UNREACHABLE);
    uint64_t pairInput[] = {3, 4};
    q.witness = pairInput;
    q.witness_count = 2;
    q.replay_only = 1;
    check(XV_UNKNOWN, XV_REJECTED);
    both[1].location = "#0";
    check(XV_UNKNOWN);
    auto sample = [&](const char *name, uint64_t value, std::vector<uint64_t> args, unsigned heap,
                      const fs::path &file, bool partial = false) {
        open(name, false, false, file, false, heap, 0, partial);
        q.witness = args.data();
        q.witness_count = args.size();
        q.target.value = value;
        q.replay_only = 1;
        check(XV_REACHABLE, XV_ACCEPTED);
    };
    sample("initialized", 42, {32}, 0, dir / "domains.cpp");
    sample("fraction", 1, {1}, 0, domains);
    sample("initial", 'g', {1}, 0, domains);
    sample("forwarded", 42, {1, 42}, 1, domains, true);
    sample("notify", 42, {42, 1}, 1, domains, true);
    for (uint64_t n : {0u, 1u, 31u, 32u, 33u, 1000u, 0xffffffffu}) {
        uint32_t expected = 11u;
        if (n <= 1000)
            for (unsigned i = 0; i < n; ++i)
                expected += 3;
        else
            expected = 8;
        sample("accumulated", expected, {1, n, 11}, 1, domains);
    }
    open("accumulated", false, false, domains, false, 1);
    xv_range boundFold[] = {{"p.ref", 1, 1}, {"n", 1000, 1001}, {"p[1]", 11, 11}};
    q.ranges = boundFold;
    q.range_count = 3;
    q.target.value = 3012;
    assert(check(XV_UNREACHABLE).cases == 0);
    q.target.value = 3011;
    check(XV_REACHABLE);
    open("release", false, false, domains, false, 1, 0, true);
    q.target = {"$exit", "$changed", XV_EQ, 1};
    uint64_t ownerInput = 1;
    q.witness = &ownerInput;
    q.witness_count = 1;
    assert(std::string(check(XV_UNKNOWN, XV_INCOMPLETE).ownership_candidates) == "p");
    open("chain", false, false, domains, false, 150);
    std::vector<uint64_t> chain{1, 0};
    for (unsigned i = 2; i <= 150; ++i)
        chain.push_back(i);
    chain.push_back(0);
    q.target = {"#6", "$result", XV_EQ, 150};
    q.witness = chain.data();
    q.witness_count = chain.size();
    q.replay_only = 1;
    assert(check(XV_REACHABLE, XV_ACCEPTED).summaries >= 149);
    q.replay_only = 0;
    q.witness = nullptr;
    q.witness_count = 0;
    q.max_cases = 256;
    check(XV_REACHABLE);
    chain.back() = 1;
    q.witness = chain.data();
    q.witness_count = chain.size();
    q.replay_only = 1;
    q.max_steps = 5000;
    check(XV_UNKNOWN, XV_INCOMPLETE);
    open("nested_link", false, false, domains, false, 2);
    xv_range forceNull{"p.ref", 0, 0};
    q.ranges = &forceNull;
    q.range_count = 1;
    q.target.value = 1;
    q.max_cases = 256;
    check(XV_UNKNOWN);
    auto contracts = dir / "contracts.c";
    open("static_text", false, false, contracts);
    q.target.value = 0;
    check(XV_UNREACHABLE);
    open("optional_text", false, false, contracts);
    q.target.value = 0;
    check(XV_REACHABLE);
    open("recursive_write", false, false, contracts, false, 1);
    q.target = {"$exit", "$changed", XV_EQ, 1};
    uint64_t recursiveArgs[] = {1, 8, 7};
    q.witness = recursiveArgs;
    q.witness_count = 3;
    q.replay_only = 1;
    check(XV_REACHABLE, XV_ACCEPTED);
    recursiveArgs[0] = 0;
    check(XV_UNKNOWN, XV_INCOMPLETE);
    open("resize_payload", false, false, contracts, false, 1, 0, false, "p");
    uint64_t resizeArgs[] = {1, 42, 0};
    q.witness = resizeArgs;
    q.witness_count = 3;
    q.replay_only = 1;
    q.target = {"$exit", "$released", XV_EQ, 1};
    check(XV_REACHABLE, XV_ACCEPTED);
    resizeArgs[2] = 1;
    q.target = {"$return", "$result", XV_EQ, 42};
    check(XV_REACHABLE, XV_ACCEPTED);
    open("string_helpers", false, false, contracts, false, 3, 4);
    uint64_t strings[] = {1, 2, 3, 1, 1, 1, 1, 'a', 0, 0, 0, 'a', 0, 0, 0};
    q.witness = strings;
    q.witness_count = 15;
    q.replay_only = 1;
    q.target.value = 2;
    check(XV_REACHABLE, XV_ACCEPTED);
    strings[1] = 1;
    check(XV_UNKNOWN, XV_INCOMPLETE);
    for (auto name : {"centered_ratio", "centered_integer"}) {
        open(name, false, false, contracts);
        q.target.value = 0;
        q.max_cases = 256;
        auto r = check(XV_REACHABLE);
        assert(std::string(r.reason) == "replayed numeric boundary");
    }
    open("scaled_integer", false, false, contracts);
    q.target.value = 0;
    q.max_cases = 256;
    assert(std::string(check(XV_REACHABLE).reason) == "replayed floating-point sample");
    open("guarded_division", false, false, contracts);
    xv_range domain[] = {{"flag", 0, 0}, {"n", 0, 0}};
    q.ranges = domain;
    q.range_count = 2;
    check(XV_UNREACHABLE);
    domain[0].hi = 1;
    check(XV_UNKNOWN);
    open("affine_result", false, false, contracts);
    q.target.value = 2;
    check(XV_UNREACHABLE);
    for (uint64_t x : {0u, 1u, 31u, 33u, 85u, 256u, 1000u}) {
        q.target.value = affine_result(unsigned(x));
        q.witness = &x;
        q.witness_count = 1;
        q.replay_only = 1;
        auto result = check(XV_REACHABLE, XV_ACCEPTED);
        if (x > 32)
            assert(result.summaries);
    }
    for (auto name : {"nested_branches", "recursive_swap", "mutual"}) {
        open(name, false, false, contracts);
        auto run = std::string(name) == "nested_branches" ? nested_branches
                   : std::string(name) == "mutual"        ? mutual
                                                          : recursive_swap;
        q.target.value = 255;
        check(XV_UNREACHABLE);
        q.target.value = run(5);
        check(XV_REACHABLE);
        for (uint64_t x = 0; x < 64; ++x) {
            q.replay_only = 1;
            q.target.value = run(unsigned(x));
            q.witness = &x;
            q.witness_count = 1;
            check(XV_REACHABLE, XV_ACCEPTED);
        }
    }
    open("branch_effect", false, false, contracts, false, 2);
    xv_range nonnull_pair[] = {{"a.ref", 1, 2}, {"b.ref", 1, 2}};
    q.ranges = nonnull_pair;
    q.range_count = 2;
    q.target.value = 99;
    check(XV_UNREACHABLE);
    // The five x values exercise every branch. Both objects are
    // initialized by the caller before the first helper invocation.
    bool possible[18]{};
    for (unsigned a = 1; a <= 2; ++a)
        for (unsigned b = 1; b <= 2; ++b)
            for (unsigned x = 0; x < 5; ++x) {
                unsigned storage[2] = {0, 0};
                q.target.value = branch_effect(&storage[a - 1], &storage[b - 1], x);
                assert(q.target.value < 18);
                possible[q.target.value] = true;
                uint64_t args[] = {a, b, x, 0, 0};
                q.witness = args;
                q.witness_count = 5;
                q.replay_only = 1;
                check(XV_REACHABLE, XV_ACCEPTED);
            }
    q.witness = nullptr;
    q.witness_count = 0;
    q.replay_only = 0;
    for (unsigned value = 0; value < 18; ++value) {
        q.target.value = value;
        check(possible[value] ? XV_REACHABLE : XV_UNREACHABLE);
    }
    open("alias_result", false, false, contracts, false, 2);
    xv_range inputs[] = {{"a.ref", 1, 2}, {"b.ref", 1, 2}};
    q.ranges = inputs;
    q.range_count = 2;
    q.target.value = 8;
    check(XV_UNREACHABLE);
    q.target.value = 10;
    check(XV_REACHABLE);
    q.target.value = 7;
    check(XV_REACHABLE);
    for (unsigned a = 1; a <= 2; ++a)
        for (unsigned b = 1; b <= 2; ++b) {
            unsigned cells[] = {23, 29};
            auto answer = alias_result(&cells[a - 1], &cells[b - 1]);
            uint64_t args[] = {a, b, 23, 29};
            q.target.value = answer;
            q.witness = args;
            q.witness_count = 4;
            q.replay_only = 1;
            check(XV_REACHABLE, XV_ACCEPTED);
        }
    open("round_trip", false, false, contracts, false, 2);
    q.ranges = inputs;
    q.range_count = 1;
    q.target = {"$exit", "$changed", XV_EQ, 1};
    check(XV_UNREACHABLE);
    q.target.slot = "$written";
    check(XV_REACHABLE);
    open("odd_offset", false, false, contracts);
    q.target.value = 4;
    check(XV_UNREACHABLE);
    for (uint64_t value = 0; value < 256; ++value) {
        q.target.value = odd_offset(unsigned(value));
        q.witness = &value;
        q.witness_count = 1;
        q.replay_only = 1;
        check(XV_REACHABLE, XV_ACCEPTED);
    }
    open("drop", false, false, contracts, false, 2);
    q.target = {"$exit", "$released", XV_EQ, 0};
    xv_range nonnull{"p.ref", 1, 2};
    q.ranges = &nonnull;
    q.range_count = 1;
    check(XV_UNREACHABLE);
    open("copy_pair", false, false, contracts, false, 2, 2);
    inputs[0].hi = 1;
    inputs[1].lo = 2;
    q.ranges = inputs;
    q.range_count = 2;
    q.target = {"$exit", "$written", XV_EQ, 0};
    check(XV_UNREACHABLE);
    inputs[1].lo = inputs[1].hi = 1;
    check(XV_UNKNOWN);
    open("loop");
    q.target = {"done", "x", XV_EQ, 42};
    auto first = check(XV_REACHABLE);
    assert(first.witness_count == 1 && first.trace_count);
    uint64_t n = first.witness[0];
    std::vector<uint32_t> trace(first.trace, first.trace + first.trace_count);
    q.witness = &n;
    q.witness_count = 1;
    q.trace = trace.data();
    q.trace_count = trace.size();
    check(XV_REACHABLE, XV_ACCEPTED);
    trace.back()++;
    check(XV_UNKNOWN, XV_REJECTED);
    q.trace_count = 0;
    xv_range zero{"n", 0, 0};
    q.ranges = &zero;
    q.range_count = 1;
    check(XV_UNKNOWN, XV_REJECTED);
    q.range_count = 0;
    for (n = 0; n < 256; ++n) {
        q.target.value = reference_loop((unsigned char)n);
        check(XV_REACHABLE, XV_ACCEPTED);
        q.target.value ^= 1;
        check(XV_UNKNOWN, XV_REJECTED);
    }
    q.witness = nullptr;
    q.witness_count = 0;
    q.target.value = 43;
    check(XV_UNREACHABLE);
    assert(check(XV_UNREACHABLE).cache_hits);
    q.replay_only = 1;
    check(XV_UNKNOWN);
    q.max_cases = 256;
    assert(check(XV_UNREACHABLE).cases == 256);
    q.max_steps = 1;
    check(XV_UNKNOWN);
    open("loop", false, true);
    q.target = {"e8ab9fc68fc1b19e7d88.9", "x", XV_EQ, 6};
    xv_range two{"n", 0, 1};
    q.ranges = &two;
    q.range_count = 1;
    q.max_cases = 2;
    assert(check(XV_REACHABLE).witness[0] == 1);
    open("bounded", true);
    const xv_predicate inv = {"head", "x", XV_LE, 5};
    const xv_predicate bad = {"head", "x", XV_LE, 4};
    q.target = {"head", "x", XV_GT, 5};
    q.invariants = &inv;
    q.invariant_count = 1;
    check(XV_UNREACHABLE, XV_ACCEPTED);
    q.invariants = &bad;
    check(XV_UNKNOWN, XV_REJECTED);
    open("bounded", true);
    q.target = {"head", "x", XV_GT, 5};
    assert(check(XV_UNREACHABLE).cache_hits == 1);
    open("update");
    xv_range fixed{"n", 7, 7};
    q.ranges = &fixed;
    q.range_count = 1;
    q.target = {"#3", "n", XV_EQ, 7};
    check(XV_REACHABLE);
    q.after = 1;
    check(XV_UNREACHABLE);
    q.target.value = 9;
    check(XV_REACHABLE);
    for (auto name : {"via", "alias"}) {
        open(name);
        n = 7;
        q.witness = &n;
        q.witness_count = 1;
        q.target.value = name[0] == 'v' ? 8 : 7;
        check(XV_REACHABLE, XV_ACCEPTED);
    }
    open("twice");
    q.ranges = &fixed;
    q.range_count = 1;
    q.target.value = 14;
    auto rec = check(XV_REACHABLE);
    assert(rec.cache_hits && rec.summaries == 8);
    assert(check(XV_REACHABLE).summaries == 0);
    open("overflow");
    xv_range mx{"x", 2147483647, 2147483647};
    q.ranges = &mx;
    q.range_count = 1;
    check(XV_UNKNOWN);
    open("shifted");
    q.target.value = 520000;
    assert(check(XV_REACHABLE).witness[0] == 519998);
    open("sum");
    q.target.value = 520000;
    assert(check(XV_REACHABLE).witness[0] == 519993);
    auto file = tmp / "helper.c";
    auto change = [&](int i) {
        std::ofstream(file) << "unsigned inner(unsigned n){return n+" << i
                            << "u;} unsigned outer(unsigned n){return inner(n);}";
        open("outer", true, false, file);
        q.ranges = &fixed;
        q.range_count = 1;
        q.target.value = 8;
    };
    change(1);
    std::string scope = check(XV_REACHABLE).scope;
    change(1);
    assert(check(XV_REACHABLE).cache_hits);
    for (auto &entry : fs::directory_iterator(cache))
        std::ofstream(entry.path()) << "trace " << scope << " 1 9";
    change(1);
    assert(!check(XV_REACHABLE).cache_hits);
    change(2);
    auto stale = check(XV_UNREACHABLE);
    assert(!stale.cache_hits && scope != stale.scope);
    open("test::narrow", false, false, dir / "clang_cpp.cpp");
    n = 261;
    q.witness = &n;
    q.witness_count = 1;
    q.target.value = 5;
    check(XV_REACHABLE, XV_ACCEPTED);
    for (auto name : {"test::apply", "test::fields", "test::reference"}) {
        open(name, false, false, dir / "clang_cpp.cpp");
        q.target.value = 55555;
        auto result = check(XV_REACHABLE);
        assert(result.witness[0] == (std::string(name) == "test::apply" ? 18518u : 55552u));
    }
    open("alias");
    q.target.value = 55555;
    assert(check(XV_REACHABLE).witness[0] == 55555);
    open("present");
    q.target.value = 55555;
    assert(check(XV_REACHABLE).witness[0] == 55554);
    open("indexed");
    q.target.value = 55555;
    assert(check(XV_REACHABLE).witness[0] == 55555);
    q.target.value = 55554;
    check(XV_UNREACHABLE);
    open("select_element");
    xv_range pair[] = {{"i", 0, 1}, {"v", 20, UINT32_MAX}};
    q.ranges = pair;
    q.range_count = 2;
    q.target.value = 15;
    check(XV_UNREACHABLE);
    q.target.value = 11;
    assert(check(XV_REACHABLE).witness[0] == 1);
    pair[0].hi = 2;
    q.target.value = 15;
    check(XV_UNKNOWN);
    open("total");
    q.target.value = 600005;
    auto big = check(XV_REACHABLE);
    assert(big.steps < 10 && big.summaries && ((big.witness[0] * 6 + 5) & UINT32_MAX) == 600005);
    q.target.value = 600006;
    check(XV_UNREACHABLE);
    open("fallback");
    q.target.value = 600006;
    check(XV_UNKNOWN);
    auto snapshot = tmp / "snapshot.xvg";
    {
        xv::Store store(snapshot.string(), true);
        store.build((dir / "graph.json").string());
    }
    open("loop", false, true, snapshot);
    q.target = {"e8ab9fc68fc1b19e7d88.9", "x", XV_EQ, 6};
    q.ranges = &two;
    q.range_count = 1;
    q.max_cases = 2;
    assert(check(XV_REACHABLE).witness[0] == 1);
    std::ofstream(tmp / "bad.json") << "{\"nodes\":[],\"edges\":[";
    try {
        xv::Store store("", true);
        store.build((tmp / "bad.json").string());
        assert(false);
    } catch (const std::runtime_error &) {
    }
    open("byte_view", false, false, dir / "clang_input.c");
    n = 4660;
    q.witness = &n;
    q.witness_count = 1;
    q.target.value = 18;
    check(XV_REACHABLE, XV_ACCEPTED);
    auto a = (dir / "clang_input.c").string(), b = (dir / "clang_other.c").string();
    const char *paths[] = {a.c_str(), b.c_str()};
    xv_config config{};
    config.files = paths;
    config.file_count = 2;
    config.entry = "cross";
    char error[512]{};
    h.reset(xair_verify_open(&config, error, sizeof error));
    assert(h);
    n = 7;
    q.target.value = 21;
    assert(check(XV_REACHABLE, XV_ACCEPTED).functions == 2);
    config.max_ir_bytes = 1;
    assert(!xair_verify_open(&config, error, sizeof error));
    config.max_ir_bytes = 0;
    config.entry = "uses_global";
    assert(!xair_verify_open(&config, error, sizeof error));
    auto records = dir / "records.c";
    for (auto name : {"together", "nested", "link_alias"}) {
        open(name, false, false, records);
        q.target.value = 50000;
        unsigned delta = std::string(name) == "together" ? 10 : std::string(name) == "nested" ? 12 : 5;
        assert(check(XV_REACHABLE).witness[0] == 50000 - delta);
        q.replay_only = 1;
        q.witness = &n;
        q.witness_count = 1;
        for (n = 0; n < 256; ++n) {
            q.target.value = n + delta;
            check(XV_REACHABLE, XV_ACCEPTED);
            ++q.target.value;
            check(XV_UNKNOWN, XV_REJECTED);
        }
    }
    open("apart", false, false, records);
    q.target.value = 6;
    check(XV_UNREACHABLE);
    q.target.value = 5;
    check(XV_REACHABLE);
    open("stale", false, false, records);
    check(XV_UNKNOWN);
    open("dangling", false, false, records);
    check(XV_UNKNOWN);
    open("array_member", false, false, records);
    q.target.value = 50000;
    assert(check(XV_REACHABLE).witness[0] == 49993);
    q.target.value = 50001;
    check(XV_UNREACHABLE);
    open("bound", false, false, records);
    check(XV_UNKNOWN);
    open("bound", false, false, records, true);
    xv_range bindings[] = {{"left.x", 5, 5}, {"right.x", 9, 9}, {"n", 7, 7}};
    q.ranges = bindings;
    q.range_count = 3;
    q.target.value = 16;
    assert(check(XV_REACHABLE).witness_count == 3);
    q.target.value = 14;
    check(XV_UNREACHABLE);
    std::string before = check(XV_UNREACHABLE).scope;
    auto pathName = records.string();
    const char *path = pathName.c_str();
    xv_config grouped{};
    grouped.entry = "bound";
    grouped.files = &path;
    grouped.file_count = 1;
    grouped.distinct_objects = 1;
    xv_alias alias = {"right", "left"};
    grouped.aliases = &alias;
    grouped.alias_count = 1;
    h.reset(xair_verify_open(&grouped, error, sizeof error));
    assert(h);
    q.ranges = bindings + 2;
    q.range_count = 1;
    assert(check(XV_REACHABLE).scope != before);
    q.target.value = 15;
    check(XV_UNREACHABLE);
    alias.owner = "n";
    assert(!xair_verify_open(&grouped, error, sizeof error));
    open("read_link", false, false, records, true);
    q.target = {"#0", "p.value", XV_EQ, 123};
    assert(check(XV_REACHABLE).witness[0] == 123);
    q.target = {"#4", "$result", XV_EQ, 0};
    check(XV_UNREACHABLE);
    q.target = {"#13", "$result", XV_EQ, 76543};
    assert(check(XV_REACHABLE).witness[0] == 76543);
    std::string fileName = records.string();
    const char *recordPath = fileName.c_str();
    config.file_count = 1;
    config.files = &recordPath;
    for (auto name : {"overlap", "bits"}) {
        config.entry = name;
        assert(!xair_verify_open(&config, error, sizeof error));
    }
    auto types = dir / "types.c";
    open("signed_view", false, false, types);
    q.target.value = 0x80000000;
    assert(check(XV_REACHABLE).witness[0] == q.target.value);
    open("signed_store", false, false, types);
    q.target.value = 0;
    check(XV_UNREACHABLE);
    open("test::stage", false, false, dir / "clang_cpp.cpp");
    q.target.value = 1;
    assert(check(XV_REACHABLE).witness[0] == 252);
    open("narrow", false, false, types);
    xv_range tie{"d", 0x3ff0000010000000ull, 0x3ff0000010000000ull};
    q.ranges = &tie;
    q.range_count = 1;
    q.target.value = 0x3f800000;
    check(XV_REACHABLE);
    ++q.target.value;
    check(XV_UNREACHABLE);
    ++tie.lo;
    ++tie.hi;
    check(XV_REACHABLE);
    open("from_int", false, false, types);
    q.max_cases = 5;
    xv_range span{"n", 100, 200};
    q.ranges = &span;
    q.range_count = 1;
    q.target.value = 0x43160000; // 150.0f
    auto sampled = check(XV_REACHABLE);
    assert(sampled.cases == 3 && sampled.witness[0] == 150);
    open("from_int", false, false, types);
    q.target.value = 0x3fc00000;
    check(XV_UNREACHABLE);
    open("adjust", false, false, types);
    q.target.value = 0x3f800000;
    assert(reference_adjust(check(XV_REACHABLE).witness[0]) == 0x3f800000);
    q.witness = &n;
    q.witness_count = 1;
    uint32_t seed = 1327;
    for (unsigned j = 0; j < 4096; ++j) {
        seed = 1664525u * seed + 1013904223u;
        n = seed;
        if ((seed & 0x7f800000u) == 0x7f800000u)
            continue;
        q.target.value = reference_adjust(seed);
        check(XV_REACHABLE, XV_ACCEPTED);
        q.target.value ^= 1;
        check(XV_UNKNOWN, XV_REJECTED);
    }
    open("advance", false, false, types);
    q.target.value = 9;
    assert(check(XV_REACHABLE).witness[0] == 3);
    q.target.value = 2;
    check(XV_UNREACHABLE);
    open("negative", false, false, types);
    q.target.value = 1;
    assert(check(XV_REACHABLE).witness[0] >= 0x80000000);
    open("isnan_test", false, false, types);
    q.target.value = 1;
    auto nan = check(XV_REACHABLE).witness[0];
    assert((nan & 0x7ff0000000000000ull) == 0x7ff0000000000000ull && (nan & 0xfffffffffffffull));
    open("truth", false, false, types);
    q.target.value = 0;
    n = 1ull << 63;
    q.witness = &n;
    q.witness_count = 1;
    check(XV_REACHABLE, XV_ACCEPTED);
    open("truncation", false, false, types);
    n = 0x41e0000000000000ull;
    q.witness = &n;
    q.witness_count = 1;
    check(XV_UNKNOWN, XV_INCOMPLETE);
    n = 0xbff8000000000000ull;
    q.target.value = UINT32_MAX;
    check(XV_REACHABLE, XV_ACCEPTED);
    open("roundtrip", false, false, types);
    assert(check(XV_REACHABLE).witness[0] == 42);
    open("invalid", false, false, types);
    check(XV_UNKNOWN);
    open("aliasPair", false, false, types, false, 2);
    q.target = {"#18", "$result", XV_EQ, 11};
    auto match = check(XV_REACHABLE);
    assert(match.witness[0] && match.witness[0] == match.witness[1]);
    q.target.value = 7;
    auto separate = check(XV_REACHABLE);
    assert(separate.witness[0] != separate.witness[1]);
    q.target.value = 12;
    check(XV_UNREACHABLE);
    for (uint64_t a = 0; a <= 2; ++a)
        for (uint64_t b = 0; b <= 2; ++b) {
            uint64_t args[] = {a, b, 0, 0};
            q.witness = args;
            q.witness_count = 4;
            q.target = {a && b ? "#18" : "#10", "$result", XV_EQ, reference_alias(a, b)};
            check(XV_REACHABLE, XV_ACCEPTED);
        }
    auto typed = tmp / "lift.xvi";
    {
        xv::Store db(typed.string(), true);
        db.lift(types.string(), {});
        assert(sqlite3_exec(db.db, "UPDATE f SET body = body || ' ' WHERE id = 'adjust'", nullptr,
                            nullptr, nullptr) == SQLITE_OK);
        bool rejected = false;
        try {
            db.load("adjust");
        } catch (const std::runtime_error &e) {
            rejected = std::string(e.what()) == "snapshot checksum mismatch";
        }
        assert(rejected);
    }
    std::string direct;
    for (bool indexed : {false, true}) {
        open("mixed", false, indexed, indexed ? typed : types, false, 2);
        auto mixed = check(XV_REACHABLE);
        assert(mixed.witness[0]);
        open("hop", false, indexed, indexed ? typed : types, false, 2);
        auto listing = std::string(xair_verify_listing(h.get()));
        if (indexed)
            assert(listing == direct);
        else
            direct = listing;
        xv_range chain[] = {{"p.ref", 1, 1}, {"p[1].next.ref", 2, 2}, {"p[2].value", 1, 99999}};
        q.ranges = chain;
        q.range_count = 3;
        q.target = {"#17", "$result", XV_EQ, 55555};
        check(XV_REACHABLE);
        q.target.value = 100000;
        check(XV_UNREACHABLE);
    }
    open("twice_hop", false, true, typed, false, 2);
    check(XV_REACHABLE);
    xv_range nullRoot{"p.ref", 0, 0};
    q.ranges = &nullRoot;
    q.range_count = 1;
    check(XV_UNKNOWN);
    auto pathSource = dir / "paths.c";
    xv_range live{"p.ref", 1, 1};
    auto buffer = [&](const char *name) {
        open(name, false, false, pathSource, false, 1, 4);
        q.ranges = &live;
        q.range_count = 1;
    };
    buffer("branch_write");
    assert(check(XV_REACHABLE).witness[1] == 999);
    q.target.value = 43;
    check(XV_UNREACHABLE);
    buffer("switch_write");
    xv_range sw[] = {live, {"k", 2, 2}};
    q.ranges = sw;
    q.range_count = 2;
    q.target.value = 20;
    check(XV_REACHABLE);
    q.target.value = 19;
    check(XV_UNREACHABLE);
    for (unsigned i = 0; i < 4; ++i) {
        uint64_t words[] = {1, i, 0, 255, 0, 0};
        q.ranges = &live;
        q.range_count = 1;
        q.witness = words;
        q.witness_count = 6;
        q.target.value = i < 2 ? 10 : i == 2 ? 20 : 0;
        check(XV_REACHABLE, XV_ACCEPTED);
    }
    for (unsigned k = 0; k < 4; ++k)
        for (unsigned byte = 0; byte < 256; ++byte) {
            uint64_t words[] = {1, k, 0, byte, 0, 0};
            q.witness = words;
            q.witness_count = 6;
            q.target.value = reference_switch(k, byte);
            check(XV_REACHABLE, XV_ACCEPTED);
            q.target.value ^= 1;
            check(XV_UNKNOWN, XV_REJECTED);
        }
    open("switch_loop", false, false, pathSource);
    n = 4;
    q.witness = &n;
    q.witness_count = 1;
    q.target.value = 7;
    check(XV_REACHABLE, XV_ACCEPTED);
    open("identity", false, false, pathSource, false, 2);
    for (unsigned k = 0; k <= 2; ++k) {
        q.target.value = k ? k + 1 : 0;
        assert(check(XV_REACHABLE).witness[0] == k);
    }
    q.ranges = &live;
    q.range_count = 1;
    q.target.value = 3;
    check(XV_UNREACHABLE);
    q.target.value = 0;
    q.target.comparison = XV_NE;
    check(XV_REACHABLE);
    buffer("inside");
    q.target.value = 0;
    check(XV_UNREACHABLE);
    buffer("at");
    xv_range bounded[] = {
        live, {"i", 0, 3}, {"p[1][0]", 0, 0}, {"p[1][1]", 1, 1}, {"p[1][2]", 42, 42}, {"p[1][3]", 0, 0}};
    q.ranges = bounded;
    q.range_count = 6;
    assert(check(XV_REACHABLE).witness[1] == 2);
    bounded[1].lo = bounded[1].hi = 4;
    check(XV_UNKNOWN);
    for (auto name : {"advance_buffer", "copy_overlap"}) {
        buffer(name);
        assert(check(XV_REACHABLE).witness[3] == 42);
    }
    buffer("fill");
    check(XV_REACHABLE);
    q.target.value = 0;
    check(XV_UNREACHABLE);
    uint64_t bytes[] = {1, 1, 2, 0, 4};
    buffer("copy_bad");
    q.witness = bytes;
    q.witness_count = 5;
    check(XV_UNKNOWN, XV_INCOMPLETE);
    buffer("length");
    q.witness = bytes;
    q.witness_count = 5;
    q.target.value = 2;
    check(XV_REACHABLE, XV_ACCEPTED);
    bytes[3] = 3;
    check(XV_UNKNOWN, XV_INCOMPLETE);
    open("load_void", false, false, pathSource);
    n = 0x1234002a;
    q.witness = &n;
    q.witness_count = 1;
    check(XV_REACHABLE, XV_ACCEPTED);
    open("guarded", false, false, pathSource, false, 0, 0, true);
    check(XV_REACHABLE);
    open("from_handle", false, false, pathSource, false, 1, 0, true);
    assert(check(XV_REACHABLE).witness[1] == 42);
    open("assert_arm", false, false, pathSource, false, 0, 0, true);
    n = 0;
    q.witness = &n;
    q.witness_count = 1;
    check(XV_UNKNOWN, XV_INCOMPLETE);
    n = 1;
    check(XV_REACHABLE, XV_ACCEPTED);
    open("external_branch", false, false, pathSource, false, 0, 0, true);
    xv_range external{"n", 1, 1};
    q.ranges = &external;
    q.range_count = 1;
    check(XV_UNKNOWN);
    auto effects = dir / "effects.c";
    {
        auto a = tmp / "a.c", b = tmp / "b.c", snapshot = tmp / "linked.xvi";
        std::ofstream(a) << "static int same(void){return 1;} extern int other(void);"
                            "int read_next(void){int i=same(); return i+other();}";
        std::ofstream(b) << "static int same(void){return 41;} int other(void){return same();}";
        {
            xv::Store db(snapshot.string(), true);
            db.lift(a.string(), {"--partial", "--unit=" + b.string()});
        }
        open("read_next", false, true, snapshot);
        check(XV_REACHABLE);
        auto input = tmp / "globals.xvi";
        {
            xv::Store db(input.string(), true);
            db.lift(effects.string(), {"--partial", "--global-inputs"});
        }
        open("read_next", false, true, input);
        uint64_t initial = 41;
        q.witness = &initial;
        q.witness_count = 1;
        check(XV_REACHABLE, XV_ACCEPTED);
        initial = 40;
        check(XV_UNKNOWN, XV_REJECTED);
    }
    auto savedEffects = tmp / "effects.xvi";
    open("callback_write", false, false, effects, false, 1, 0, true);
    q.target = {"$exit", "$written", XV_EQ, 1};
    check(XV_UNKNOWN);
    {
        xv::Store db(savedEffects.string(), true);
        db.lift(effects.string(),
                {"--partial", "--allocators", "--initial-globals", "--callback=visit_value=set_value",
                 "--state=external_count=41", "--typed-buffers"});
    }
    for (bool graph : {false, true}) {
        auto source = graph ? savedEffects : effects;
        auto modeled = [&](const char *entry, unsigned heap = 0, const char *owner = nullptr) {
            open(entry, false, graph, source, false, heap, 0, false, owner, !graph);
        };
        for (auto name : {"state_steps", "external_steps", "ordered_add"}) {
            modeled(name);
            check(XV_REACHABLE);
        }
        for (auto name : {"typed_words", "misaligned_word"}) {
            open(name, false, graph, source, false, 1, 2, false, nullptr, !graph);
            uint64_t words[] = {1, 0, 0};
            q.witness = words;
            q.witness_count = 3;
            if (std::string(name) == "typed_words")
                check(XV_REACHABLE, XV_ACCEPTED);
            else
                check(XV_UNKNOWN, XV_INCOMPLETE);
        }
        modeled("cursor_copy", 2);
        q.target = {"$exit", "$changed", XV_EQ, 1};
        uint64_t pair[] = {1, 2, 0, 42};
        q.witness = pair;
        q.witness_count = 4;
        check(XV_REACHABLE, XV_ACCEPTED);
        pair[1] = 1;
        check(XV_UNKNOWN, XV_REJECTED);
        uint64_t countView[] = {1, 42};
        modeled("stored_read", 1);
        q.witness = countView;
        q.witness_count = 2;
        check(XV_REACHABLE, XV_ACCEPTED);
        modeled("stored_write", 1);
        q.target = {"$exit", "$written", XV_EQ, 1};
        q.witness = countView;
        q.witness_count = 2;
        check(XV_UNKNOWN, XV_INCOMPLETE);
        modeled("ordered_store", 2);
        q.target = {"$exit", "$changed", XV_EQ, 1};
        q.max_cases = 32;
        check(XV_REACHABLE);
        modeled("conditional_recursive", 1);
        q.target = {"$exit", "$written", XV_EQ, 1};
        auto recursiveProof = check(XV_REACHABLE);
        assert(recursiveProof.witness[1] == 923);
        xv_range fixedN{"n", 9, 9};
        q.ranges = &fixedN;
        q.range_count = 1;
        check(XV_UNKNOWN);
        modeled("uneven_paths", 1);
        q.max_steps = 4096;
        q.max_cases = 16;
        auto fast = check(XV_REACHABLE);
        assert(fast.witness[0] == 1 && fast.steps <= q.max_steps && fast.cases <= q.max_cases);
        modeled("ambiguous_store", 2);
        q.target = {"$exit", "$changed", XV_EQ, 1};
        check(XV_UNKNOWN);
        modeled("separate_elements", 2);
        q.target = {"#7", "$result", XV_EQ, 1};
        check(XV_UNREACHABLE);
        modeled("all_present", 16);
        q.target = {"#17", "$result", XV_EQ, 0};
        check(XV_UNREACHABLE);
        modeled("reset_global");
        check(XV_UNREACHABLE);
        modeled("blocked_multiple");
        q.target.value = 0;
        check(XV_UNKNOWN);
        modeled("blocked_constant");
        q.target.value = 0;
        check(XV_UNREACHABLE);
        q.target.value = UINT32_MAX;
        check(XV_UNKNOWN);
        modeled("blocked_zero");
        q.target.value = 0;
        check(XV_UNKNOWN);
        modeled("escaped_cursor", 1);
        q.target.value = 0;
        q.max_cases = 32;
        check(XV_REACHABLE);
        modeled("contradictory", 2);
        q.target.value = 2;
        check(XV_UNREACHABLE);
        modeled("possible_null", 2);
        q.target.value = 2;
        check(XV_UNKNOWN);
        modeled("advanced", 1);
        q.target.value = 0;
        check(XV_UNREACHABLE);
        modeled("reset_cursor", 1);
        q.target.value = 0;
        q.max_cases = 32;
        check(XV_REACHABLE);
        modeled("optional_step", 1);
        q.target.value = 0;
        q.max_cases = 32;
        check(XV_REACHABLE);
        modeled("invoke_reader", 2);
        q.target.value = 0;
        q.max_cases = 32;
        check(XV_REACHABLE);
        modeled("distance", 1);
        q.target.value = 1;
        q.max_cases = 32;
        check(XV_REACHABLE);
        modeled("global_steps");
        check(XV_REACHABLE);
        q.target = {"$exit", "$changed", XV_EQ, 1};
        check(XV_REACHABLE);
        modeled("global_restore");
        q.target = {"$exit", "$changed", XV_EQ, 1};
        check(XV_UNREACHABLE);
        q.target.slot = "$written";
        check(XV_REACHABLE);
        for (auto name : {"packet_store", "callback_write"}) {
            modeled(name, 1);
            q.target = {"$exit", "$changed", XV_EQ, 1};
            q.max_cases = 32;
            check(XV_REACHABLE);
        }
        modeled("packet");
        n = 0;
        q.witness = &n;
        q.witness_count = 1;
        check(XV_REACHABLE, XV_ACCEPTED);
        modeled("partial_packet");
        q.witness = &n;
        q.witness_count = 1;
        q.target.value = 0;
        check(XV_UNKNOWN, XV_INCOMPLETE);
        uint64_t selected[] = {1, 42, 0};
        for (auto name : {"round_trip", "resize_read"}) {
            modeled(name, 1, "p");
            q.witness = selected;
            q.witness_count = std::string(name) == "round_trip" ? 2 : 3;
            check(XV_REACHABLE, XV_ACCEPTED);
        }
        modeled("resize_owned", 1, "p");
        q.target = {"$exit", "$released", XV_EQ, 1};
        q.witness = selected;
        q.witness_count = 3;
        check(XV_REACHABLE, XV_ACCEPTED);
        selected[2] = 1;
        check(XV_UNKNOWN, XV_REJECTED);
        modeled("release_alias", 2, "p");
        q.target = {"$exit", "$released", XV_EQ, 1};
        selected[1] = 1;
        q.witness = selected;
        q.witness_count = 2;
        check(XV_REACHABLE, XV_ACCEPTED);
        selected[1] = 2;
        check(XV_UNKNOWN, XV_INCOMPLETE);
        open("allocated_record", false, graph, source);
        q.target.location = "#23";
        uint64_t args[] = {42, 0};
        q.witness = args;
        q.witness_count = 2;
        check(XV_REACHABLE, XV_ACCEPTED);
        open("small_record", false, graph, source);
        n = 0;
        q.target.value = 0;
        q.witness = &n;
        q.witness_count = 1;
        check(XV_UNKNOWN, XV_INCOMPLETE);
        open("store", false, graph, source, false, 1, 4);
        q.target = {"$exit", "$changed", XV_EQ, 1};
        uint64_t same[] = {1, 42, 2, 3, 4};
        q.witness = same;
        q.witness_count = 5;
        check(XV_UNKNOWN, XV_REJECTED);
        q.target.slot = "$written";
        check(XV_REACHABLE, XV_ACCEPTED);
        q.target.slot = "$changed";
        same[1] = 41;
        check(XV_REACHABLE, XV_ACCEPTED);
        open("lookup", false, graph, source);
        q.target.value = 99;
        check(XV_UNREACHABLE);
    }
    open("cms_sample", false, true, savedEffects);
    q.target.location = "#16";
    q.target.value = 0;
    n = 0;
    q.witness = &n;
    q.witness_count = 1;
    check(XV_REACHABLE, XV_ACCEPTED);
    q.target.location = "#10";
    q.target.value = 1;
    n = 1;
    check(XV_REACHABLE, XV_ACCEPTED);
    auto effect = [&](const char *name, const char *kind = "$changed") {
        open(name, false, false, effects, false, 1, 4);
        q.target = {"$exit", kind, XV_EQ, 1};
    };
    for (auto name : {"store", "helper", "poke", "conditional"}) {
        effect(name);
        auto proof = check(XV_REACHABLE);
        assert(proof.witness[0] == 1);
        if (std::string(name) == "conditional")
            assert(proof.witness[1] == 923);
    }
    for (auto name : {"dispose", "dispose_pair", "private_only"}) {
        open(name, false, false, effects, false, 2, 1, true);
        q.target = {"$exit", "$released", XV_EQ, 1};
        uint64_t inputs[] = {1, 0};
        q.witness = inputs;
        q.witness_count = 2;
        if (std::string(name) == "dispose") {
            q.witness_count = 1;
            check(XV_REACHABLE, XV_ACCEPTED);
            inputs[0] = 0;
            check(XV_UNKNOWN, XV_REJECTED);
            inputs[0] = 1;
            q.target.slot = "$changed";
            check(XV_UNKNOWN, XV_INCOMPLETE);
        } else if (std::string(name) == "dispose_pair") {
            inputs[1] = 2;
            check(XV_REACHABLE, XV_ACCEPTED);
            inputs[1] = 1;
            check(XV_UNKNOWN, XV_INCOMPLETE);
        } else
            check(XV_UNKNOWN, XV_REJECTED);
    }
    for (auto name : {"restore_value", "touch"}) {
        effect(name);
        check(XV_UNREACHABLE);
        effect(name, "$written");
        check(XV_REACHABLE);
    }
    effect("scratch", "$written");
    check(XV_UNREACHABLE);
    for (auto name : {"string_copy", "allocated_copy"}) {
        effect(name);
        q.max_cases = 256;
        check(XV_REACHABLE);
    }
    open("lookup", false, false, effects);
    assert((check(XV_REACHABLE).witness[0] & 3) == 1);
    q.target.value = 99;
    check(XV_UNREACHABLE);
    open("local_table", false, false, effects);
    q.target.value = 7;
    assert((check(XV_REACHABLE).witness[0] & 3) == 1);
    open("literal", false, false, effects);
    q.target.value = 8;
    check(XV_REACHABLE);
    open("equal", false, false, effects, false, 1, 4);
    uint64_t cat[] = {1, 99, 97, 116, 0};
    q.witness = cat;
    q.witness_count = 5;
    q.target.value = 1;
    check(XV_REACHABLE, XV_ACCEPTED);
    open("match", false, false, effects, false, 1, 4);
    q.witness = cat;
    q.witness_count = 5;
    q.target.value = 1;
    check(XV_REACHABLE, XV_ACCEPTED);
    for (auto name : {"allocate", "resize"}) {
        open(name, false, false, effects);
        q.target.location = std::string(name) == "allocate" ? "#26" : "#32";
        uint64_t values[] = {42, 0};
        q.witness = values;
        q.witness_count = 2;
        check(XV_REACHABLE, XV_ACCEPTED);
        values[1] = 2;
        check(XV_REACHABLE, XV_ACCEPTED);
    }
    for (auto name : {"expired", "uninit"}) {
        open(name, false, false, effects);
        n = 0;
        q.witness = &n;
        q.witness_count = 1;
        check(XV_UNKNOWN, XV_INCOMPLETE);
    }
    open("fail", false, false, effects);
    q.target.value = 1;
    q.max_cases = 8;
    assert(check(XV_REACHABLE).witness[0] == 1);
    for (auto name : {"move4", "convert8"}) {
        open(name, false, false, effects, false, 2, 4, true);
        q.target = {"$exit", "$changed", XV_EQ, 1};
        q.max_cases = 256;
        check(XV_REACHABLE);
    }
    fs::remove_all(tmp);
}
