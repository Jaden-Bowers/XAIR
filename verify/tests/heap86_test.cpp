#include "xair_verify.hpp"
#include <cassert>
#include <filesystem>

void test_heap86(const std::filesystem::path &sourceDir) {
    auto path = (sourceDir / "heap86.c").string();
    const char *file = path.c_str();
    const char *flag = "--partial";
    xv_config cfg{};
    cfg.files = &file;
    cfg.file_count = 1;
    cfg.flags = &flag;
    cfg.flag_count = 1;
    cfg.heap_objects = 1;
    cfg.entry = "forwarded_field";
    xair::verify::Session session(cfg);
    assert(session.listing().find(":field-view(") != std::string::npos);
    xv_request q{};
    q.target = {"$exit", "$changed", XV_EQ, 1};
    auto result = session.check(q);
    assert(result.verdict == XV_REACHABLE);
    q.replay_only = 1;
    q.witness = result.witness.data();
    q.witness_count = result.witness.size();
    assert(session.check(q).proposal == XV_ACCEPTED);
    cfg.entry = "conflicting_field";
    xair::verify::Session conflict(cfg);
    assert(conflict.listing().find(":field-view(") == std::string::npos);
    cfg.entry = "large_fields";
    xair::verify::Session large(cfg);
    assert(large.listing().find(":deferred-array(") != std::string::npos);
    std::vector<uint64_t> args(3 + 3 * 128);
    args[0] = 1;
    q.witness = args.data();
    q.witness_count = args.size();
    assert(large.check(q).proposal == XV_ACCEPTED);
    args[1] = 1;
    auto incomplete = large.check(q);
    assert(incomplete.proposal == XV_INCOMPLETE && incomplete.verdict == XV_UNKNOWN);

    cfg.heap_objects = 2;
    cfg.buffer_elements = 4;
    cfg.entry = "forward_cursor";
    xair::verify::Session forwarded(cfg);
    assert(forwarded.listing().find(":view(p=struct Cursor)") != std::string::npos);
    q = {};
    q.target = {"$exit", "$written", XV_EQ, 1};
    assert(forwarded.check(q).verdict == XV_REACHABLE);
    cfg.entry = "copy_next";
    xair::verify::Session cursor(cfg);
    assert(cursor.listing().find(":record-array-v1") != std::string::npos);
    q = {};
    q.target = {"$exit", "$written", XV_EQ, 1};
    q.replay_only = 1;
    args = {3, 3, 2, 0, 7};
    q.witness = args.data();
    q.witness_count = args.size();
    assert(cursor.check(q).proposal == XV_ACCEPTED);
    args[4] = 0;
    assert(cursor.check(q).proposal == XV_REJECTED);
    args[4] = 7;
    args[1] = 1;
    assert(cursor.check(q).proposal == XV_INCOMPLETE);
    args[1] = 3;
    args[2] = 3;
    assert(cursor.check(q).proposal == XV_INCOMPLETE);
    cfg.entry = "access_past";
    q.witness_count = 3;
    assert(xair::verify::Session(cfg).check(q).proposal == XV_INCOMPLETE);
    cfg.entry = "move_empty";
    xair::verify::Session move(cfg);
    args = {3, 0, 0, 0};
    q.witness = args.data();
    q.witness_count = args.size();
    assert(move.check(q).proposal == XV_ACCEPTED);
    args[1] = 1;
    assert(move.check(q).proposal == XV_INCOMPLETE);
    cfg.entry = "reset_handle";
    xair::verify::Session table(cfg);
    q = {};
    q.target = {"$exit", "$written", XV_EQ, 1};
    auto write = table.check(q);
    assert(write.verdict == XV_REACHABLE);
    q.replay_only = 1;
    q.witness = write.witness.data();
    q.witness_count = write.witness.size();
    assert(table.check(q).proposal == XV_ACCEPTED);

    cfg.entry = "copy_member";
    xair::verify::Session copy(cfg);
    assert(copy.listing().find(":member-alias(") != std::string::npos);
    args.assign(2 + 2 * 4 + 2 * 6, 0);
    args[0] = 3; // first record's inline array
    args[1] = 2; // distinct source record
    q.witness = args.data();
    q.witness_count = args.size();
    assert(copy.check(q).proposal == XV_ACCEPTED);
    args[0] = 1; // standalone buffers still hold only four elements
    assert(copy.check(q).proposal == XV_INCOMPLETE);
    args[0] = 3;
    args[1] = 1; // overlapping memcpy
    assert(copy.check(q).proposal == XV_INCOMPLETE);
    args[1] = 2;
    cfg.entry = "release_member";
    q.target = {"$exit", "$released", XV_EQ, 1};
    assert(xair::verify::Session(cfg).check(q).proposal == XV_INCOMPLETE);
}
