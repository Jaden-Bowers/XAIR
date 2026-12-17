#include "xair_verify.hpp"
#include <cassert>
#include <filesystem>

void test_partition(const std::filesystem::path &sourceDir) {
    auto path = (sourceDir / "partition.c").string();
    const char *file = path.c_str();
    const char *flags[] = {"--partial", "--global-inputs"};
    xv_config cfg{};
    cfg.files = &file;
    cfg.file_count = 1;
    cfg.flags = flags;
    cfg.flag_count = 2;
    cfg.heap_objects = 2;
    cfg.buffer_elements = 2;
    auto check = [&](const char *name, const char *effect, auto verdict) {
        cfg.entry = name;
        xair::verify::Session session(cfg);
        xv_request query{};
        query.target = {"$exit", effect, XV_EQ, 1};
        query.timeout_ms = 10000;
        auto answer = session.check(query);
        assert(answer.verdict == verdict);
    };
    check("restore_entry", "$changed", XV_UNREACHABLE);
    check("restore_dynamic", "$changed", XV_UNREACHABLE);
    check("restore_entry", "$written", XV_REACHABLE);
    check("copy_entry", "$changed", XV_REACHABLE);
    check("untouched_table", "$changed", XV_UNREACHABLE);
    check("invalid_table", "$changed", XV_UNKNOWN);
    check("restore_global", "$changed", XV_UNREACHABLE);
    check("restore_global", "$written", XV_REACHABLE);
    check("restore_array", "$changed", XV_UNREACHABLE);
    check("restore_array", "$written", XV_REACHABLE);
}
