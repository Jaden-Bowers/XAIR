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
                       "direct_format", "pointer_callback"}) {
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
}
