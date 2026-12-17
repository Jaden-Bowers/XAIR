#include "xair_verify.hpp"
#include <cassert>
#include <filesystem>
#include <vector>

void test_packed(const std::filesystem::path &sourceDir) {
    auto path = (sourceDir / "packed.c").string();
    const char *file = path.c_str();
    const char *flags[] = {"--partial", "--global-inputs"};
    xv_config cfg{};
    cfg.files = &file;
    cfg.file_count = 1;
    cfg.entry = "page_values";
    cfg.flags = flags;
    cfg.flag_count = 2;
    cfg.heap_objects = 2;
    xair::verify::Session session(cfg);
    // 512 selectors in 74 words, one root and two pointee values.
    std::vector<uint64_t> values(77);
    values[0] = 1;
    values[1] = 1 + 2 * 729;
    values[75] = 7;
    values[76] = 35;
    xv_request query{};
    query.target = {"$return", "$result", XV_EQ, 42};
    query.replay_only = 1;
    query.witness = values.data();
    query.witness_count = values.size();
    assert(session.check(query).proposal == XV_ACCEPTED);
    values[1] = 1 + 729;
    assert(session.check(query).proposal == XV_REJECTED);
    values[1] = 1;
    assert(session.check(query).proposal == XV_INCOMPLETE);
    values[1] = 2187;
    assert(session.check(query).proposal != XV_ACCEPTED);

    // Demand-driven retries must preserve a[0] while enabling a[6]
    // in the same word, leaving the other arrays' first links null.
    query = {};
    query.target = {"$return", "$result", XV_EQ, 2};
    query.max_cases = 256;
    auto result = session.check(query);
    assert(result.verdict == XV_REACHABLE && result.witness.size() == values.size());
    values = result.witness;
    query.replay_only = 1;
    query.witness = values.data();
    query.witness_count = values.size();
    assert(session.check(query).proposal == XV_ACCEPTED);

    // This heap alone needs only 511 words. Include both state inputs
    // before choosing the encoding, then replay with distinct sentinels.
    cfg.entry = "page_state";
    xair::verify::Session state(cfg);
    values.assign(78, 0);
    values[0] = values[1] = 1;
    values[74] = 7;
    values[76] = 12;
    values[77] = 23;
    query.target.value = 42;
    query.witness = values.data();
    query.witness_count = values.size();
    assert(state.check(query).proposal == XV_ACCEPTED);
}
