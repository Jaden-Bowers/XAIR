#include "xair_verify.hpp"
#include <cassert>
#include <filesystem>
#include <initializer_list>

void test_control_paths(const std::filesystem::path &sourceDir) {
    auto path = (sourceDir / "control_paths.c").string();
    const char *file = path.c_str();
    const char *flags[] = {"--partial", "--allocators"};
    xv_config cfg{};
    cfg.files = &file;
    cfg.file_count = 1;
    cfg.flags = flags;
    cfg.flag_count = 2;
    cfg.heap_objects = 1;
    cfg.buffer_elements = 3;
    auto check = [&](const char *entry, std::initializer_list<uint64_t> inputs, bool effect,
                     uint64_t value, bool supported = true) {
        cfg.entry = entry;
        xair::verify::Session session(cfg);
        xv_request q{};
        q.target = {effect ? "$exit" : "$return", effect ? "$changed" : "$result", XV_EQ, value};
        q.replay_only = 1;
        q.witness = inputs.begin();
        q.witness_count = inputs.size();
        auto answer = session.check(q);
        assert(answer.verdict == (supported ? XV_REACHABLE : XV_UNKNOWN));
        if (supported)
            assert(answer.proposal == XV_ACCEPTED);
    };
    check("scoped_jump", {6}, false, 42);
    check("snapshot", {40}, false, 42);
    check("record_steps", {2, 0}, false, 2);
    check("record_steps", {3, 0}, false, 3, false);
    check("table_view", {0}, false, 1);
    check("table_view", {1}, false, 0, false);
    check("equal_bytes", {41}, false, 42);
    check("matrix", {1, 1}, false, 42);
    check("matrix", {0, 1}, false, 80);
    check("matrix", {2, 1}, false, 42, false);
    check("matrix", {0, 3}, false, 42, false);
    check("skipped_lifetime", {0}, false, 42);
    check("skipped_lifetime", {1}, false, 42, false);
    check("retained_lifetime", {0}, false, 42);
    check("retained_lifetime", {1}, false, 42, false);
    check("duplicate_local", {0}, false, 42);
    check("assign_members", {1, 1, 42}, true, 1);
    check("assign_elements", {1, 42, 42, 42}, true, 0);
    check("assign_elements", {1, 42, 0, 42}, true, 1);
    check("ambiguous_chain", {1, 1, 0, 0, 0}, true, 1, false);
}
