#include "xair_verify.hpp"
#include "xair/xair_frontend.h"
#include "../store.hpp"
#include <array>
#include <cassert>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>

extern "C" void test_c_client(const char *);
unsigned transform(unsigned);
unsigned guarded_throw(unsigned);
unsigned condition_loop(unsigned);
unsigned mix(unsigned, unsigned);
namespace fs = std::filesystem;
using xair::verify::Session;

static Session openEntry(const char *const &file, const char *name, bool indexed, unsigned heap = 0) {
    xv_config cfg{};
    cfg.files = &file;
    cfg.file_count = 1;
    cfg.entry = name;
    cfg.graph_json = indexed;
    cfg.heap_objects = heap;
    return Session(cfg);
}
#if XAIR_HAVE_ZYDIS
static void crossFrontend(const char *file, bool indexed, xair_arch arch) {
    // add eax,edx / xor eax,edx / imul eax,eax,7 / bswap eax / ret.
    const uint8_t bytes[] = {0x01,0xd0,0x31,0xd0,0x6b,0xc0,7,0x0f,0xc8,0xc3};
    xair_module *module = nullptr;
    xair_image image{};
    xair_lift_options opts{};
    xair_lift_result lift{};
    opts.arch = arch;
    opts.address = 0x4000;
    assert(xair_image_init(&image, bytes, sizeof(bytes), opts.address) == XAIR_OK);
    assert(xair_module_create(&module) == XAIR_OK);
    assert(xair_lift_basic_block(module, &image, &opts, &lift) == XAIR_OK);
    assert(lift.end_kind == XAIR_LIFT_END_RETURN);
    assert(xair_verify_module(module, nullptr) == XAIR_OK);
    xair_value_id output = XAIR_INVALID_ID;
    for (size_t i = 0; i < lift.output_reg_count; ++i)
        if (lift.output_regs[i].reg == XAIR_X86_RAX)
            output = lift.output_regs[i].value;
    assert(output != XAIR_INVALID_ID);
    auto source = openEntry(file, "mix", indexed);
    uint32_t seed = 0;
    for (unsigned i = 0; i < 256; ++i) {
        uint64_t inputs[] = {seed, i ? UINT32_MAX - i : 0};
        seed = seed * 1664525u + 1013904223u;
        auto native = mix(unsigned(inputs[0]), unsigned(inputs[1]));
        xv_request q{};
        q.target = {"$return", "$result", XV_EQ, native};
        q.witness = inputs;
        q.witness_count = 2;
        q.replay_only = 1;
        assert(source.check(q).proposal == XV_ACCEPTED);
        xair_exec_state *state = nullptr;
        xair_exec_result exec{};
        xair_exec_value result{};
        assert(xair_exec_state_create(module, &state) == XAIR_OK);
        for (size_t j = 0; j < lift.input_reg_count; ++j) {
            auto &reg = lift.input_regs[j];
            assert(reg.reg == XAIR_X86_RAX || reg.reg == XAIR_X86_RDX);
            auto value = xair_exec_i(arch == XAIR_ARCH_X86_32 ? 32 : 64, inputs[reg.reg == XAIR_X86_RDX]);
            assert(xair_exec_set_param(state, reg.value, value) == XAIR_OK);
        }
        assert(xair_exec_run(module, lift.block, state, 128, &exec) == XAIR_OK);
        assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
        assert(xair_exec_get_value(state, output, &result) == XAIR_OK && result.lo == native);
        xair_exec_state_destroy(state);
    }
    xair_module_destroy(module);
}
#endif
static void compare(const char *file, bool indexed) {
    {
        auto guarded = openEntry(file, "guarded_throw", indexed);
        for (uint64_t input = 0; input < 256; ++input) {
            xv_request q{};
            q.target = {"$return", "$result", XV_EQ, guarded_throw(unsigned(input))};
            q.witness = &input;
            q.witness_count = 1;
            q.replay_only = 1;
            assert(guarded.check(q).proposal == XV_ACCEPTED);
            q.target.value ^= 1;
            assert(guarded.check(q).proposal == XV_REJECTED);
        }
    }
#if XAIR_HAVE_ZYDIS
    crossFrontend(file, indexed, XAIR_ARCH_X86_32);
    crossFrontend(file, indexed, XAIR_ARCH_X86_64);
#endif
    auto program = openEntry(file, "transform", indexed);
    auto loops = openEntry(file, "condition_loop", indexed);
    {
        xv_range only{"x", 15, 15};
        xv_request fixed{};
        fixed.ranges = &only;
        fixed.range_count = fixed.max_cases = 1;
        fixed.target = {"$return", "$result", XV_EQ, condition_loop(15)};
        // A truncated loop does not prove exclusion, even on a singleton.
        fixed.max_steps = 1;
        assert(loops.check(fixed).verdict == XV_UNKNOWN);
        fixed.max_steps = 0;
        auto hit = loops.check(fixed);
        assert(hit.verdict == XV_REACHABLE && hit.witness.size() == 1 && hit.witness[0] == 15);
        fixed.target.value ^= 1;
        auto miss = loops.check(fixed);
        assert(miss.verdict == XV_UNREACHABLE && miss.cases == 1 && !miss.solver_us);
    }
    xv_request q{};
    q.target = {"$return", "$result", XV_EQ, 0};
    std::set<unsigned> observed;
    for (uint64_t x = 0; x < 256; ++x) {
        unsigned native = transform(unsigned(x));
        observed.insert(native);
        q.witness = &x;
        q.witness_count = q.replay_only = 1;
        q.target.value = condition_loop(unsigned(x));
        assert(loops.check(q).proposal == XV_ACCEPTED);
        q.target.value = native;
        auto answer = program.check(q);
        assert(answer.proposal == XV_ACCEPTED && answer.verdict == XV_REACHABLE);
        q.target.value ^= 1;
        assert(program.check(q).proposal == XV_REJECTED);
        assert(answer.witness.size() == 1 && answer.witness[0] == x);
    }
    xv_range range{"x", 0, 255};
    q.witness = nullptr;
    q.witness_count = q.replay_only = 0;
    q.ranges = &range;
    q.range_count = 1;
    q.max_cases = 256;
    for (unsigned n = 0; n < 32; ++n) {
        q.target.value = n;
        auto verdict = program.check(q).verdict;
        assert(verdict == (observed.count(n) ? XV_REACHABLE : XV_UNREACHABLE));
    }
    q.ranges = nullptr;
    q.range_count = 0;
    q.replay_only = 1;
    for (unsigned width : {16u, 32u, 64u}) {
        auto name = "swap" + std::to_string(width);
        auto swap = openEntry(file, name.c_str(), indexed);
        uint64_t seed = 12345;
        for (unsigned i = 0; i < 128; ++i) {
            seed = seed * UINT64_C(6364136223846793005) + 1;
            uint64_t x = seed >> (64-width), y = x, reversed = 0;
            for (unsigned j = 0; j < width/8; ++j, y /= 256)
                reversed = reversed * 256 + y % 256;
            q.target.value = reversed;
            q.witness = &x;
            q.witness_count = 1;
            assert(swap.check(q).proposal == XV_ACCEPTED);
        }
    }
    for (auto name : {"toggled", "restricted", "set"}) {
        auto memory = openEntry(file, name, indexed, 1);
        for (unsigned n : {0u, 1u, 32u, 33u, 1000000u, 0xffffffffu}) {
            uint64_t inputs[] = {1, n, 51};
            q.witness = inputs;
            q.witness_count = 3;
            unsigned expected = !n ? 51u : name[0] == 't' ? 51u ^ (90u * (n & 1u))
                                         : name[0] == 'r' ? (51u & 90u) : (51u | 90u);
            q.target = {"$return", "$result", XV_EQ, expected};
            auto answer = memory.check(q);
            if (answer.proposal != XV_ACCEPTED)
                std::cerr << name << " " << n << " " << answer.reason << "\n";
            assert(answer.proposal == XV_ACCEPTED);
            if (n > 32) assert(answer.summaries);
            q.target = {"$exit", "$written", XV_EQ, n != 0};
            assert(memory.check(q).proposal == XV_ACCEPTED);
            q.target = {"$exit", "$changed", XV_EQ, expected != 51};
            assert(memory.check(q).proposal == XV_ACCEPTED);
        }
    }
}
static void incremental(const fs::path &dir) {
    auto source = (dir / "unit.c").string();
    auto header = dir / "value.h";
    auto path = (dir / "unit.xvi").string();
    std::ofstream(header) << "#define VALUE 5u\n";
    const char *common = "#include \"value.h\"\nunsigned helper(void){return VALUE;}\n"
                         "unsigned outer(void){return helper();}\nunsigned stable(void){return 8;}\n";
    std::ofstream(source) << common << "unsigned old(void){return 0;}\n";
    xv::Store db(path, true);
    db.lift(source, {});
    assert(db.refresh(source, {}).unchanged == 4);
    std::ofstream(header) << "#define VALUE 6u\n";
    std::ofstream(source) << common << "unsigned added(void){return 9;}\n";
    auto delta = db.refresh(source, {});
    assert(delta.unchanged == 1 && delta.modified == std::vector<std::string>({"helper", "outer"}));
    assert(delta.added == std::vector<std::string>{"added"});
    assert(delta.removed == std::vector<std::string>{"old"});
    auto before = db.rows("SELECT checksum FROM f ORDER BY id");
    // Fail after a changed helper has already been written. The old caller,
    // helper and most recent committed delta must all survive together.
    std::ofstream(header) << "#define VALUE 7u\n";
    assert(sqlite3_exec(db.db, "CREATE TEMP TRIGGER fail_outer BEFORE INSERT ON f "
                        "WHEN NEW.id='outer' BEGIN SELECT RAISE(ABORT,'test failure'); END;",
                        nullptr, nullptr, nullptr) == SQLITE_OK);
    bool failed = false;
    try { db.refresh(source, {}); }
    catch (const std::runtime_error &) { failed = true; }
    assert(failed && before == db.rows("SELECT checksum FROM f ORDER BY id"));
    assert(sqlite3_exec(db.db, "DROP TRIGGER fail_outer", nullptr, nullptr, nullptr) == SQLITE_OK);
    std::ofstream(header) << "#define VALUE 6u\n";
    failed = false;
    try { db.refresh(source, {"--unit=" + (dir / "absent.c").string()}); }
    catch (const std::runtime_error &) { failed = true; }
    assert(failed && before == db.rows("SELECT checksum FROM f ORDER BY id"));
    assert(db.rows("SELECT id FROM last_delta ORDER BY id").size() == 4);
    auto updated = openEntry(path.c_str(), "outer", true);
    xv_request q{};
    q.target = {"$return", "$result", XV_EQ, 6};
    assert(updated.check(q).verdict == XV_REACHABLE);
    assert(db.refresh(source, {}).unchanged == 4);
    assert(db.rows("SELECT id FROM last_delta").empty());
}
void test_parse_reuse(const std::filesystem::path &);
void test_ordered(const std::filesystem::path &);
void test_partition(const std::filesystem::path &);
void test_nullable(const std::filesystem::path &);
void test_control_paths(const std::filesystem::path &);
void test_packed(const std::filesystem::path &);
void test_aggregate86(const std::filesystem::path &);
void test_heap86(const std::filesystem::path &);

static void test_source_effects(const fs::path &dir) {
    auto path = (dir / "guard_effects.c").string();
    const char *file = path.c_str(), *flag = "--partial";
    xv_config cfg{};
    cfg.files = &file;
    cfg.file_count = 1;
    cfg.flags = &flag;
    cfg.flag_count = 1;
    cfg.heap_objects = 2;
    xv_request q{};
    q.target = {"$exit", "$released", XV_EQ, 1};
    cfg.entry = "guard_safe";
    assert(Session(cfg).check(q).verdict == XV_UNREACHABLE);
#if __has_include(<pthread.h>)
    cfg.entry = "mutex_release";
    assert(Session(cfg).check(q).verdict == XV_UNREACHABLE);
#endif
    for (auto entry : {"guard_unknown", "guard_mixed", "guard_changed", "guard_jump"}) {
        cfg.entry = entry;
        assert(Session(cfg).check(q).verdict == XV_UNKNOWN);
    }
    path = (dir / "source_callback.c").string();
    file = path.c_str();
    cfg.entry = "incompatible";
    q.target = {"$exit", "$written", XV_EQ, 1};
    assert(Session(cfg).check(q).verdict == XV_UNKNOWN);
    cfg.entry = "invoke";
    Session session(cfg);
    assert(session.listing().find("3=advance") != std::string::npos);
    auto result = session.check(q);
    assert(result.verdict == XV_REACHABLE);
    q.replay_only = 1;
    q.witness = result.witness.data();
    q.witness_count = result.witness.size();
    assert(session.check(q).proposal == XV_ACCEPTED);
    // Selecting the prior zero-returning implementation cannot cause
    // the new write. Selecting null does not prove absence of a write.
    uint64_t inputs[] = {1, 0, 1, 0, 0};
    q.witness = inputs;
    q.witness_count = 5;
    assert(session.check(q).proposal == XV_REJECTED);
    inputs[2] = 0;
    assert(session.check(q).proposal == XV_INCOMPLETE);
    path = (dir / "callback_forward.c").string();
    file = path.c_str();
    cfg.buffer_elements = 4;
    cfg.entry = "different_signature";
    q = {};
    q.target = {"$exit", "$written", XV_EQ, 1};
    assert(Session(cfg).check(q).verdict == XV_UNKNOWN);
    cfg.entry = "forward_writer";
    Session forwarded(cfg);
    assert(forwarded.listing().find("3=write_value") != std::string::npos);
    auto forwardedResult = forwarded.check(q);
    assert(forwardedResult.verdict == XV_REACHABLE);
    q.witness = forwardedResult.witness.data();
    q.witness_count = forwardedResult.witness.size();
    q.replay_only = 1;
    assert(forwarded.check(q).proposal == XV_ACCEPTED);
    path = (dir / "state_inputs.c").string();
    file = path.c_str();
    const char *stateFlags[] = {"--partial", "--global-inputs"};
    cfg.flags = stateFlags;
    cfg.flag_count = 2;
    auto witness = [&](const char *name, const char *effect) {
        cfg.entry = name;
        Session s(cfg);
        xv_request check{};
        check.target = {"$exit", effect, XV_EQ, 1};
        auto answer = s.check(check);
        if (answer.verdict != XV_REACHABLE)
            std::cerr << name << " " << answer.reason << std::endl;
        assert(answer.verdict == XV_REACHABLE);
        check.replay_only = 1;
        check.witness = answer.witness.data();
        check.witness_count = answer.witness.size();
        assert(s.check(check).proposal == XV_ACCEPTED);
    };
    witness("read_setting", "$changed");
    witness("inspect_tag", "$written");
    witness("run_handler", "$written");
    cfg.entry = "forward_state";
    q = {};
    q.target = {"$exit", "$written", XV_EQ, 1};
    assert(Session(cfg).check(q).verdict == XV_UNREACHABLE);
#if defined(__linux__) && __has_include(<pthread.h>)
    witness("dispose_idle", "$released");
    cfg.entry = "dispose_twice";
    q.target = {"$exit", "$released", XV_EQ, 1};
    assert(Session(cfg).check(q).verdict == XV_UNKNOWN);
#endif
}
void test_search86(const std::filesystem::path &);
static void test_state(const std::string &path, bool indexed) {
    const char *file = path.c_str();
    const char *flags[] = {"--partial", "--global-inputs"};
    xv_config cfg{};
    cfg.files = &file;
    cfg.file_count = 1;
    cfg.flags = flags;
    cfg.flag_count = indexed ? 0 : 2;
    cfg.heap_objects = 1;
    cfg.graph_json = indexed;
    auto check = [&](const char *name, std::initializer_list<uint64_t> args, const char *slot,
                     uint64_t value) {
        cfg.entry = name;
        Session s(cfg);
        xv_request q{};
        q.target = {std::string(slot) == "$result" ? "$return" : "$exit", slot, XV_EQ, value};
        q.witness = args.begin();
        q.witness_count = args.size();
        q.replay_only = 1;
        auto answer = s.check(q);
        if (answer.proposal != XV_ACCEPTED)
            std::cerr << name << " " << answer.reason << "\n";
        assert(answer.proposal == XV_ACCEPTED);
    };
    check("nested", {1, 5}, "$result", 42);
    check("independent_field", {1}, "$result", 1);
    check("nested_only", {1, 5}, "$changed", 1);
    check("shared_field", {3}, "$result", 42);
    check("shared_alias", {42}, "$changed", 0);
    check("shared_alias", {3}, "$written", 1);
    check("global_table", {3, 2, 41}, "$result", 42);
    check("global_float", {0}, "$changed", 1);
    check("partial_clear", {1, 3, 42}, "$result", 42);
    check("reset_shared", {3}, "$changed", 1);
    check("reset_shared", {0}, "$changed", 0);
    check("chained", {21}, "$result", 42);
    check("ordered_bytes", {1, 0}, "$result", 1);
    check("null_cast", {0}, "$result", 1);
    check("literal_names", {41}, "$result", 42);
    check("assignment_test", {1, 42, 1}, "$result", 42);
    check("indirect_store", {1, 0, 1}, "$written", 1);
    cfg.entry = "rebound_store";
    Session changed(cfg);
    uint64_t inputs[] = {1, 0, 1};
    xv_request q{};
    q.target = {"$exit", "$written", XV_EQ, 1};
    q.witness = inputs;
    q.witness_count = 3;
    q.replay_only = 1;
    assert(changed.check(q).verdict == XV_UNKNOWN);
}
static void tables(const std::string &name, bool indexed) {
    const char *file = name.c_str();
    const char *flag = "--partial";
    xv_config cfg{};
    cfg.files = &file;
    cfg.file_count = 1;
    cfg.heap_objects = 1;
    cfg.buffer_elements = 2;
    cfg.flags = &flag;
    cfg.flag_count = indexed ? 0 : 1;
    cfg.graph_json = indexed;
    auto test = [&](const char *entry, std::initializer_list<uint64_t> inputs, const char *slot,
                    uint64_t value, xv_proposal proposal = XV_ACCEPTED) {
        cfg.entry = entry;
        Session session(cfg);
        xv_request q{};
        q.target = {std::string(slot) == "$result" ? "$return" : "$exit", slot, XV_EQ, value};
        q.witness = inputs.begin();
        q.witness_count = inputs.size();
        q.replay_only = 1;
        auto answer = session.check(q);
        if (answer.proposal != proposal)
            std::cerr << entry << " " << slot << " " << answer.reason << "\n";
        assert(answer.proposal == proposal);
    };
    test("peek", {1, 42, 0, 1, 1, 2}, "$result", 42);
    test("peek", {1, 42, 0, 1, 1, 2}, "$written", 0);
    test("peek", {1, 42, 0, 1, 1, 3}, "$result", 42, XV_INCOMPLETE);
    test("peek", {1, 42, 0, 1, 1, 1}, "$result", 42, XV_INCOMPLETE);
    test("table_alias", {1, 42, 1, 0}, "$result", 42);
    test("table_alias", {1, 42, 1, 0}, "$changed", 1);
    test("table_alias", {1, 42, 1, 1}, "$changed", 0);
    test("swap_pair", {1, 1, 0}, "$changed", 1);
    test("swap_pair", {1, 1, 1}, "$written", 1);
    test("swap_pair", {1, 1, 1}, "$changed", 0);
    cfg.entry = "clear_top";
    xv_request q{};
    q.target = {"$exit", "$changed", XV_EQ, 1};
    assert(Session(cfg).check(q).verdict == XV_REACHABLE);
    test("update_handle", {1, 1, 0}, "$changed", 1);
    test("update_handle", {1, 1, 6}, "$changed", 0);
    cfg.entry = "mark_if";
    Session guided(cfg);
    auto result = guided.check(q);
    assert(result.verdict == XV_REACHABLE);
    q.witness = result.witness.data();
    q.witness_count = result.witness.size();
    q.replay_only = 1;
    assert(guided.check(q).proposal == XV_ACCEPTED);
}
int main(int argc, char **argv) {
    assert(argc == 2);
    auto dir = fs::temp_directory_path() / ("xair-oracle-" +
        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    assert(fs::create_directory(dir));
    auto index = (dir / "oracle.xvi").string();
    test_c_client(argv[1]);
    compare(argv[1], false);
    { xv::Store db(index, true); db.lift(argv[1], {}); }
    compare(index.c_str(), true);
    incremental(dir);
    test_parse_reuse(dir);
    test_ordered(fs::path(argv[1]).parent_path());
    test_partition(fs::path(argv[1]).parent_path());
    test_nullable(fs::path(argv[1]).parent_path());
    test_control_paths(fs::path(argv[1]).parent_path());
    test_packed(fs::path(argv[1]).parent_path());
    test_aggregate86(fs::path(argv[1]).parent_path());
    test_heap86(fs::path(argv[1]).parent_path());
    test_source_effects(fs::path(argv[1]).parent_path());
    test_search86(fs::path(argv[1]).parent_path());
    auto states = (fs::path(argv[1]).parent_path() / "state_cells.c").string();
    auto stateIndex = (dir / "states.xvi").string();
    test_state(states, false);
    { xv::Store db(stateIndex, true); db.lift(states, {"--partial", "--global-inputs"}); }
    test_state(stateIndex, true);
    auto source = (fs::path(argv[1]).parent_path() / "tables.c").string();
    auto tableIndex = (dir / "tables.xvi").string();
    tables(source, false);
    { xv::Store db(tableIndex, true); db.lift(source, {"--partial"}); }
    tables(tableIndex, true);
    fs::remove_all(dir);
    std::cout << "Native oracle, replay, exclusions, snapshots, C and C++ clients passed\n";
}
