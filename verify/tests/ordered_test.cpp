#include "xair_verify.h"
#include <cassert>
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
        assert(session);
        xv_request q{};
        q.target = {"$return", "$result", XV_EQ, 42};
        q.witness = values.begin();
        q.witness_count = values.size();
        q.replay_only = 1;
        auto r = xair_verify_check(session, &q);
        assert(r.verdict == (accepted ? XV_REACHABLE : XV_UNKNOWN));
        assert(r.proposal == (accepted ? XV_ACCEPTED : XV_INCOMPLETE));
        xair_verify_close(session);
    };
    check("guarded_arm", {0}, true);
    check("guarded_arm", {1}, false);
    check("variadic_branch", {0}, true);
    check("variadic_branch", {1}, false);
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
}
