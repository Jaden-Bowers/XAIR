#include "../store.hpp"
#include <cassert>
#include <filesystem>
#include <fstream>

void test_parse_reuse(const std::filesystem::path &dir) {
    namespace fs = std::filesystem;
    auto file = (dir / "main.c").string();
    auto helper = (dir / "helper.c").string();
    auto path = (dir / "incremental.xvi").string();
    auto fails = [](auto action) {
        try {
            action();
        } catch (const std::exception &) {
            return true;
        }
        return false;
    };
    auto retry = (dir / "initial retry.xvi").string();
    std::ofstream(file) << "int before(void){return 1;}\n";
    auto missing = (dir / "missing.c").string();
    assert(fails([&] { xv::Store::createSnapshot(retry, file, {"--unit=" + missing}); }));
    assert(!fs::exists(retry));
    xv::Store::createSnapshot(retry, file);
    assert(fails([&] { xv::Store::createSnapshot(retry, file); }));
    assert(xv::Store(retry, false).load("before").functions.count("before"));
    auto bad = (dir / "malformed.xvg").string();
    assert(fails([&] { xv::Store::createSnapshot(bad, file); }));
    assert(!fs::exists(bad));
    fs::create_directory(dir / "a");
    fs::create_directory(dir / "b");
    auto value = dir / "b" / "constant.h";
    std::ofstream(value) << "#define N 2\n";
    std::ofstream(dir / "indirect.h") << "#include <constant.h>\n";
    std::ofstream(helper) << "#include \"indirect.h\"\nint aux(void){return N;}\n";
    std::ofstream(file) << "int aux(void);\nint f(void){return aux()+OFFSET;}\n"
                           "#if __has_include(\"new.h\")\nint g(void){return 1;}\n#endif\n";
    std::vector<std::string> args{"--unit=" + helper, "-I" + (dir / "a").string(),
                                  "-I" + (dir / "b").string(), "-DOFFSET=0"};
    xv::Store db(path, true);
    auto unavailable = args;
    unavailable.front() = "--unit=" + missing;
    assert(fails([&] { db.lift(file, unavailable); }));
    assert(sqlite3_get_autocommit(db.db));
    db.lift(file, args);
    auto first = db.refresh(file, args);
    assert(first.reused_parse && first.unchanged == 1);
    auto checkModified = [&] {
        auto delta = db.refresh(file, args);
        assert(!delta.reused_parse && delta.modified == std::vector<std::string>{"f"});
        assert(db.refresh(file, args).reused_parse);
    };
    auto time = fs::last_write_time(value);
    std::ofstream(value) << "#define N 3\n";
    fs::last_write_time(value, time);
    checkModified();
    std::ofstream(dir / "a" / "constant.h") << "#define N 4\n";
    checkModified();
    args.back() = "-DOFFSET=2";
    checkModified();
    std::ofstream(helper) << "#include \"indirect.h\"\nint aux(void){return N+1;}\n";
    checkModified();
    std::ofstream(dir / "new.h") << "\n";
    auto added = db.refresh(file, args);
    assert(!added.reused_parse && added.added == std::vector<std::string>{"g"});
    assert(fails([&] { db.refresh(file, unavailable); }));
    assert(db.load("g").functions.count("g"));
    assert(db.rows("SELECT id FROM last_delta WHERE kind='added'") == added.added);
    assert(db.refresh(file, args).reused_parse);
    assert(sqlite3_exec(db.db, "DELETE FROM f WHERE id='g'", nullptr, nullptr, nullptr) == SQLITE_OK);
    auto repaired = db.refresh(file, args);
    assert(!repaired.reused_parse && repaired.added == std::vector<std::string>{"g"});
    std::ofstream(file) << "int f(void){return __TIME__[0];}\n";
    assert(!db.refresh(file, args).reused_parse);
    assert(!db.refresh(file, args).reused_parse);
}
