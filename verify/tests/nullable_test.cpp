#include "xair_verify.hpp"
#include <cassert>
#include <filesystem>

void test_nullable(const std::filesystem::path &sourceDir) {
    auto path = (sourceDir / "nullable.c").string();
    const char *file = path.c_str();
    const char *flag = "--partial";
    xv_config cfg{};
    cfg.files = &file;
    cfg.file_count = 1;
    cfg.flags = &flag;
    cfg.flag_count = 1;
    cfg.heap_objects = 2;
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
    for (auto entry : {"update_cells", "choose_two", "release_optional", "guarded_link"}) {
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
