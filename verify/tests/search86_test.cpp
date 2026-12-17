#include "xair_verify.hpp"
#include <cassert>
#include <filesystem>

void test_search86(const std::filesystem::path &dir) {
    auto path = (dir / "search86.c").string();
    const char *file = path.c_str();
    const char *flag = "--partial";
    xv_config cfg{};
    cfg.files = &file;
    cfg.file_count = 1;
    cfg.flags = &flag;
    cfg.flag_count = 1;
    cfg.heap_objects = 2;
    cfg.buffer_elements = 4;
    cfg.entry = "copy_samples";
    xair::verify::Session session(cfg);
    xv_request q{};
    q.target = {"$exit", "$changed", XV_EQ, 1};
    q.max_cases = 256;
    auto result = session.check(q);
    assert(result.verdict == XV_REACHABLE);
    assert(result.witness[0] != result.witness[1]);
    q.replay_only = 1;
    q.witness = result.witness.data();
    q.witness_count = result.witness.size();
    assert(session.check(q).proposal == XV_ACCEPTED);
    result.witness[1] = result.witness[0];
    assert(session.check(q).proposal == XV_REJECTED);

    cfg.entry = "first_only";
    xair::verify::Session chain(cfg);
    q.replay_only = 0;
    q.witness = nullptr;
    q.witness_count = 0;
    auto one = chain.check(q);
    assert(one.verdict == XV_REACHABLE);
    q.replay_only = 1;
    q.witness = one.witness.data();
    q.witness_count = one.witness.size();
    assert(chain.check(q).proposal == XV_ACCEPTED);

    cfg.entry = "transfer";
    xair::verify::Session descriptor(cfg);
    q.replay_only = 0;
    q.witness = nullptr;
    q.witness_count = 0;
    auto transformed = descriptor.check(q);
    assert(transformed.verdict == XV_REACHABLE);
    q.replay_only = 1;
    q.witness = transformed.witness.data();
    q.witness_count = transformed.witness.size();
    assert(descriptor.check(q).proposal == XV_ACCEPTED);

    cfg.entry = "bad_samples";
    cfg.heap_objects = 1;
    uint64_t values[] = {1, 1, 0, 0, 0, 0};
    q.witness = values;
    q.witness_count = 6;
    q.target.slot = "$written";
    assert(xair::verify::Session(cfg).check(q).proposal == XV_INCOMPLETE);
}
