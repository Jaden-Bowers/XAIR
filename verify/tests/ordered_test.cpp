#include "xair_verify.h"
#include <cassert>
#include <cstdio>
#include <filesystem>
#include <initializer_list>
#include <string>

void test_ordered(const std::filesystem::path &sourceDir) {
    auto name = (sourceDir / "ordered.c").string();
    const char *file = name.c_str();
    const char *flags[] = {"--partial", "--global-inputs"};
    xv_config cfg{};
    cfg.files = &file;
    cfg.file_count = 1;
    cfg.heap_objects = 1;
    cfg.flags = flags;
    cfg.flag_count = 2;
    char error[512]{};
    auto check = [&](const char *entry, std::initializer_list<uint64_t> values, bool accepted) {
        cfg.entry = entry;
        auto *session = xair_verify_open(&cfg, error, sizeof(error));
        if (!session)
            std::fprintf(stderr, "%s: %s\n", entry, error);
        assert(session);
        xv_request q{};
        q.target = {"$return", "$result", XV_EQ, 42};
        const uint64_t empty = 0;
        q.witness = values.size() ? values.begin() : &empty;
        q.witness_count = values.size();
        q.replay_only = 1;
        auto r = xair_verify_check(session, &q);
        if (r.verdict != (accepted ? XV_REACHABLE : XV_UNKNOWN))
            std::fprintf(stderr, "%s: %s\n", entry, r.reason);
        assert(r.verdict == (accepted ? XV_REACHABLE : XV_UNKNOWN));
        assert(r.proposal == (accepted ? XV_ACCEPTED : XV_INCOMPLETE));
        xair_verify_close(session);
    };
    check("guarded_arm", {0}, true);
    check("guarded_arm", {1}, false);
    check("variadic_branch", {0}, true);
    check("variadic_branch", {1}, true);
    check("round_trip", {1, 42, 0}, true);
    check("conditional_publish", {42, 0}, true);
    check("conditional_publish", {42, 1}, false);
    check("forwarded_early", {0}, true);
    check("forwarded_early", {1}, false);
    check("composite", {10}, true);
    check("install", {1, 1, 0, 42}, true);
    check("cast_read", {1, 42}, true);
    check("cast_write", {1, 42}, false);
    cfg.entry = "ambiguous";
    auto *session = xair_verify_open(&cfg, error, sizeof(error));
    assert(!session && std::string(error).find("unspecified operand order") != std::string::npos);
    xair_verify_close(session);
    name = (sourceDir / "variadic.c").string();
    file = name.c_str();
    check("promoted", {}, true);
    check("exhausted", {}, false);
    check("mismatch", {}, false);
    check("copied", {1, 0}, true);
    check("expired", {}, false);
    name = (sourceDir / "variadic_format.c").string();
    file = name.c_str();
    check("truncated", {}, true);
    check("zero_capacity", {}, true);
    check("exact_fit", {}, true);
    check("unsupported_conversion", {}, false);
    check("fixed_precision", {}, true);
    check("fixed_length", {}, true);
    check("wrong_float_type", {}, false);
    check("unknown_format", {1, '%'}, false);
    check("dynamic_format", {UINT32_MAX - 6}, true);
    check("wrong_format_type", {}, false);
    check("overlap", {}, false);
    check("short_buffer", {}, false);
    check("numeric", {}, true);
    cfg.entry = "clear_output";
    session = xair_verify_open(&cfg, error, sizeof(error));
    assert(session);
    for (uint64_t initial : {0u, 1u}) {
        uint64_t witness[] = {1, initial};
        xv_request q{};
        q.witness = witness;
        q.witness_count = 2;
        q.replay_only = 1;
        q.target = {"$exit", "$written", XV_EQ, 1};
        assert(xair_verify_check(session, &q).proposal == XV_ACCEPTED);
        q.target = {"$exit", "$changed", XV_EQ, initial};
        assert(xair_verify_check(session, &q).proposal == XV_ACCEPTED);
    }
    xair_verify_close(session);
}
