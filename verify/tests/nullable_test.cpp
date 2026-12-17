#include "xair_verify.hpp"
#include <cassert>
#include <filesystem>

void test_nullable(const std::filesystem::path &sourceDir) {
    auto path = (sourceDir / "nullable.c").string();
    const char *file = path.c_str();
    xv_config cfg{};
    cfg.files = &file;
    cfg.file_count = 1;
    cfg.heap_objects = 2;
    const char *states[] = {"--partial", "--global-inputs"};
    cfg.flags = states;
    cfg.flag_count = 2;
    uint64_t arg = 41;
    xv_request pooled{};
    pooled.target = {"$return", "$result", XV_EQ, 42};
    pooled.replay_only = 1;
    pooled.witness = &arg;
    pooled.witness_count = 1;
    cfg.entry = "pooling_invariant";
    assert(xair::verify::Session(cfg).check(pooled).proposal == XV_ACCEPTED);
    cfg.entry = "pooling_dependent";
    assert(xair::verify::Session(cfg).check(pooled).proposal == XV_INCOMPLETE);
    pooled.target.value = 41;
    assert(xair::verify::Session(cfg).check(pooled).proposal == XV_INCOMPLETE);
#if defined(__GLIBC__)
    cfg.entry = "classify_digit";
    arg = '7';
    pooled.target.value = 1;
    assert(xair::verify::Session(cfg).check(pooled).proposal == XV_ACCEPTED);
    arg = 'a';
    pooled.target.value = 0;
    assert(xair::verify::Session(cfg).check(pooled).proposal == XV_ACCEPTED);
    arg = 256;
    assert(xair::verify::Session(cfg).check(pooled).proposal == XV_INCOMPLETE);
    cfg.entry = "case_input";
    arg = 0;
    assert(xair::verify::Session(cfg).check(pooled).proposal == XV_ACCEPTED);
    arg = 'a';
    assert(xair::verify::Session(cfg).check(pooled).proposal == XV_INCOMPLETE);
#endif
    cfg.entry = "install_limits";
    xv_request limits{};
    limits.target = {"$exit", "$changed", XV_EQ, 1};
    assert(xair::verify::Session(cfg).check(limits).verdict == XV_REACHABLE);
    cfg.entry = "use_handler";
    auto handled = xair::verify::Session(cfg).check(limits);
    assert(handled.verdict == XV_REACHABLE && handled.witness[0] == 1);
    cfg.entry = "set_last_cell";
    auto last = xair::verify::Session(cfg).check(limits);
    assert(last.verdict == XV_REACHABLE && last.witness.size() == 131);
    cfg.entry = "check_limits";
    limits.target = {"$return", "$result", XV_EQ, 1};
    assert(xair::verify::Session(cfg).check(limits).verdict == XV_REACHABLE);
    cfg.entry = "update_registry";
    limits.target.value = 42;
    auto registry = xair::verify::Session(cfg).check(limits);
    assert(registry.verdict == XV_REACHABLE && registry.witness.size() == 3);
    limits.target = {"$exit", "$changed", XV_EQ, 1};
    assert(xair::verify::Session(cfg).check(limits).verdict == XV_REACHABLE);
    cfg.entry = "callback_buffer";
    const char *callbacks[] = {"--partial", "--callback-outputs"};
    cfg.flags = callbacks;
    cfg.flag_count = 2;
    xv_request output{};
    output.target = {"$exit", "$changed", XV_EQ, 1};
    auto proposal = xair::verify::Session(cfg).check(output);
    assert(proposal.verdict == XV_REACHABLE && proposal.witness[0] == 2);
    assert(proposal.reason.find("callback #2") != std::string::npos);
    output.replay_only = 1;
    output.witness = proposal.witness.data();
    output.witness_count = proposal.witness.size();
    assert(xair::verify::Session(cfg).check(output).proposal == XV_ACCEPTED);
    cfg.entry = "callback_const";
    assert(xair::verify::Session(cfg).check(output).proposal != XV_ACCEPTED);
    cfg.entry = "callback_buffer";
    cfg.flag_count = 1;
    assert(xair::verify::Session(cfg).check(output).proposal == XV_REJECTED);
    cfg.entry = "set_part";
    xair::verify::Session parts(cfg);
    uint64_t row[] = {1, 0, 3, 9};
    xv_request write{};
    write.target = {"$exit", "$changed", XV_EQ, 1};
    write.replay_only = 1;
    write.witness = row;
    write.witness_count = 4;
    assert(parts.check(write).proposal == XV_ACCEPTED);
    row[1] = 1;
    assert(parts.check(write).proposal == XV_INCOMPLETE);
    cfg.entry = "load_char";
    cfg.buffer_elements = 2;
    xair::verify::Session text(cfg);
    uint64_t bytes[] = {1, 1, 4, 42, 8, 9};
    write.target = {"$return", "$result", XV_EQ, 42};
    write.witness = bytes;
    write.witness_count = 6;
    assert(text.check(write).proposal == XV_ACCEPTED);
    bytes[1] = 2;
    write.target.value = 0;
    assert(text.check(write).proposal == XV_INCOMPLETE);
    cfg.buffer_elements = 0;
    cfg.entry = "read_pointer_byte";
    xv_request opaque{};
    uint64_t raw[] = {1, 42, 0};
    opaque.target = {"$return", "$result", XV_EQ, 1};
    opaque.replay_only = 1;
    opaque.witness = raw;
    opaque.witness_count = 3;
    assert(xair::verify::Session(cfg).check(opaque).proposal == XV_INCOMPLETE);
    cfg.entry = "fixed_slot";
    xv_request fixed{};
    fixed.target = {"$return", "$result", XV_EQ, 42};
    assert(xair::verify::Session(cfg).check(fixed).verdict == XV_REACHABLE);
    cfg.entry = "movable_slot";
    cfg.flag_count = 0;
    char error[512]{};
    auto *ambiguous = xair_verify_open(&cfg, error, sizeof(error));
    assert(!ambiguous && std::string(error).find("unspecified assignment order") != std::string::npos);
    xair_verify_close(ambiguous);
    cfg.flag_count = 1;
    for (auto entry : {"update_cells", "choose_two", "release_optional", "guarded_link",
                       "direct_format", "pointer_callback", "clear_embedded"}) {
        cfg.entry = entry;
        xair::verify::Session session(cfg);
        xv_request q{};
        q.target = {"$exit", "$changed", XV_EQ, 1};
        auto answer = session.check(q);
        assert(answer.verdict == XV_REACHABLE);
        q.replay_only = 1;
        q.witness = answer.witness.data();
        q.witness_count = answer.witness.size();
        assert(session.check(q).proposal == XV_ACCEPTED);
        if (std::string(entry) == "release_optional")
            assert(answer.witness[0] && !answer.witness[1] && answer.witness[2] == 73);
        if (std::string(entry) == "guarded_link")
            assert(answer.witness[0] && (answer.witness[1] & 0x8100) == 0x8100);
        if (std::string(entry) == "choose_two") {
            assert(answer.witness[0] && answer.witness[1] &&
                   answer.witness[0] != answer.witness[1] && answer.witness[2] == 37);
            answer.witness[1] = answer.witness[0];
            assert(session.check(q).proposal == XV_REJECTED);
            answer.witness[1] = 0;
            assert(session.check(q).proposal == XV_REJECTED);
        }
    }
    auto client = (sourceDir / "array_client.c").string();
    auto provider = (sourceDir / "array_provider.c").string();
    const char *files[] = {client.c_str(), provider.c_str()};
    cfg.files = files;
    cfg.file_count = 2;
    cfg.entry = "linked_symbol";
    arg = 1;
    pooled.target.value = 42;
    assert(xair::verify::Session(cfg).check(pooled).proposal == XV_ACCEPTED);
    arg = 2;
    assert(xair::verify::Session(cfg).check(pooled).proposal == XV_INCOMPLETE);
    cfg.entry = "wrong_symbol";
    opaque.target = {"$exit", "$written", XV_EQ, 1};
    assert(xair::verify::Session(cfg).check(opaque).proposal == XV_INCOMPLETE);
}
