#include "store.hpp"
#include "engine.hpp"
#include "source_key.hpp"
#include <cstdio>
#include <fstream>
#include <filesystem>
#include <iomanip>
#include <rapidjson/document.h>
#include <rapidjson/istreamwrapper.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>
#include <sstream>
#include <stdexcept>
namespace xv {
namespace {
void check(bool ok, const char *why) {
    if (!ok)
        throw std::runtime_error(why);
}
void exec(sqlite3 *db, const char *sql) {
    if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK)
        throw std::runtime_error(sqlite3_errmsg(db));
}
struct Transaction {
    sqlite3 *db;
    explicit Transaction(sqlite3 *connection) : db(connection) { exec(db, "BEGIN IMMEDIATE"); }
    ~Transaction() {
        if (!sqlite3_get_autocommit(db))
            sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
    }
    void commit() { exec(db, "COMMIT"); }
};
struct Statement {
    sqlite3_stmt *s = nullptr;
    Statement(sqlite3 *db, const char *sql) {
        check(sqlite3_prepare_v2(db, sql, -1, &s, nullptr) == SQLITE_OK, "invalid graph index");
    }
    ~Statement() { sqlite3_finalize(s); }
    void bind(int i, std::string_view v) {
        check(v.size() <= 67108864 && sqlite3_bind_text(s, i, v.empty() ? "" : v.data(), int(v.size()),
                                                        SQLITE_TRANSIENT) == SQLITE_OK,
              "graph record budget");
    }
    void insert(std::initializer_list<std::string_view> values) {
        int i = 0;
        for (auto v : values)
            bind(++i, v);
        check(sqlite3_step(s) == SQLITE_DONE, "invalid or duplicate graph record");
        sqlite3_reset(s);
    }
};
using namespace rapidjson;
// Forward only one array member at a time. Preserve numeric spellings,
// especially uint64 constants, until the normal typed importer reads them.
struct Split {
    StringBuffer header, row;
    using WriterT = Writer<StringBuffer>;
    WriterT root{header}, item{row};
    Statement node, edge, fn;
    unsigned depth = 0;
    std::string key, section;
    bool writing = false, nodes = false, edges = false;
    explicit Split(sqlite3 *db)
        : node(db, "INSERT INTO n VALUES(?,?)"), edge(db, "INSERT INTO e VALUES(?,?,?)"),
          fn(db, "INSERT INTO f VALUES(?,?,?)") {}
    WriterT &out() {
        check(section.empty() || writing, "expected graph record");
        return writing ? item : root;
    }
    bool Key(const char *p, SizeType n, bool) {
        if (depth == 1)
            key.assign(p, n);
        return out().Key(p, n);
    }
    bool StartObject() {
        if (depth == 2 && !section.empty()) {
            row.Clear();
            item.Reset(row);
            writing = true;
        }
        return ++depth < 256 && out().StartObject();
    }
    bool StartArray() {
        if (!out().StartArray())
            return false;
        if (depth == 1 && (key == "nodes" || key == "edges")) {
            bool &seen = key == "nodes" ? nodes : edges;
            check(!seen, "duplicate graph section");
            seen = true;
            section = key;
        }
        return ++depth < 256;
    }
    bool EndArray(SizeType) {
        if (--depth == 1)
            section.clear();
        return out().EndArray();
    }
    bool EndObject(SizeType) {
        if (!out().EndObject())
            return false;
        if (--depth == 2 && writing) {
            writing = false;
            Document d;
            d.Parse(row.GetString(), row.GetSize());
            check(!d.HasParseError() && d.IsObject(), "invalid record");
            auto attr = [&](const char *k) -> std::string_view {
                auto it = d.FindMember(k);
                if (it == d.MemberEnd() || !it->value.IsString())
                    return {};
                return {it->value.GetString(), it->value.GetStringLength()};
            };
            if (section == "nodes") {
                auto id = attr("id");
                check(!id.empty() && id.find('\0') == id.npos && !attr("kind").empty(), "invalid node");
                node.insert({id, row.GetString()});
                if (attr("kind") == "function")
                    fn.insert({id, attr("name"), attr("symbol")});
            } else if (attr("status") != "inferred") {
                edge.insert({attr("src"), attr("dst"), row.GetString()});
            }
        }
        return true;
    }
    bool String(const char *p, SizeType n, bool) { return out().String(p, n); }
    bool RawNumber(const char *p, SizeType n, bool) { return out().RawValue(p, n, kNumberType); }
    bool Bool(bool x) { return out().Bool(x); }
    bool Null() { return out().Null(); }
    bool Int(int x) { return out().Int(x); }
    bool Uint(unsigned x) { return out().Uint(x); }
    bool Int64(int64_t x) { return out().Int64(x); }
    bool Uint64(uint64_t x) { return out().Uint64(x); }
    bool Double(double x) { return out().Double(x); }
};
} // namespace
Store::Store(const std::string &path, bool create) {
    try {
        check(sqlite3_open_v2(path.c_str(), &db,
                              create ? SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE : SQLITE_OPEN_READONLY,
                              nullptr) == SQLITE_OK,
              "cannot open graph index");
        exec(db, "PRAGMA cache_size=-4096; PRAGMA temp_store=FILE; PRAGMA trusted_schema=OFF; PRAGMA "
                 "foreign_keys=ON;");
        if (!create)
            exec(db, "BEGIN");
    } catch (...) {
        sqlite3_close(db);
        throw;
    }
}
Store::~Store() {
    sqlite3_close(db);
}
void Store::createSnapshot(const std::string &target, const std::string &source,
                           const std::vector<std::string> &flags) {
    const auto extension = std::filesystem::path(target).extension();
    check(extension == ".xvi" || (extension == ".xvg" && flags.empty()), "bad snapshot type");
    check(std::filesystem::is_regular_file(source), "cannot open snapshot source");
    // Reserve exclusively so only the creator can clean up a failed build.
    auto *file = std::fopen(target.c_str(), "wbx");
    check(file, "cannot create new snapshot");
    try {
        check(std::fclose(file) == 0, "cannot close new snapshot");
        Store store(target, true);
        if (extension == ".xvi")
            store.lift(source, flags);
        else
            store.build(source);
    } catch (...) {
        std::error_code ec;
        std::filesystem::remove(target, ec);
        throw;
    }
}
void Store::build(const std::string &json) {
    std::ifstream input(json, std::ios::binary);
    check(bool(input), "cannot open graph");
    Transaction transaction(db);
    exec(db, "CREATE TABLE meta(data TEXT); CREATE TABLE n(id TEXT PRIMARY KEY,data TEXT);"
             "CREATE TABLE e(src TEXT REFERENCES n(id) DEFERRABLE INITIALLY DEFERRED,dst TEXT "
             "REFERENCES n(id) DEFERRABLE INITIALLY DEFERRED,data TEXT);"
             "CREATE TABLE f(id TEXT PRIMARY KEY,name TEXT,symbol TEXT);");
    Split split(db);
    rapidjson::IStreamWrapper stream(input);
    rapidjson::Reader reader;
    check(reader.Parse<rapidjson::kParseNumbersAsStringsFlag | rapidjson::kParseValidateEncodingFlag>(
              stream, split) &&
              input.eof() && !input.bad() && split.nodes && split.edges,
          "invalid source graph");
    rapidjson::Document doc;
    doc.Parse(split.header.GetString());
    check(!doc.HasParseError() && doc.IsObject() && doc.HasMember("version") && doc["version"] == 1 &&
              doc.HasMember("metadata") && doc["metadata"].IsObject(),
          "invalid graph header");
    Statement(db, "INSERT INTO meta VALUES(?)").insert({split.header.GetString()});
    exec(db, "CREATE INDEX outgoing ON e(src); CREATE INDEX incoming ON e(dst); CREATE INDEX symbols ON "
             "f(symbol); CREATE INDEX names ON f(name); PRAGMA user_version=1;");
    transaction.commit();
}
std::vector<std::string> Store::rows(const char *sql, std::string_view key) const {
    Statement q(db, sql);
    if (sqlite3_bind_parameter_count(q.s))
        q.bind(1, key);
    std::vector<std::string> result;
    size_t bytes = 0;
    for (;;) {
        int rc = sqlite3_step(q.s);
        if (rc == SQLITE_DONE)
            return result;
        check(rc == SQLITE_ROW, "graph lookup failed");
        auto p = sqlite3_column_text(q.s, 0);
        auto n = sqlite3_column_bytes(q.s, 0);
        bytes += n;
        check(p && bytes <= 67108864, "graph lookup budget");
        result.emplace_back(reinterpret_cast<const char *>(p), n);
    }
}
namespace {
// Trusted typed snapshot revisions. Each independently checksummed row
// holds exactly one entry closure, including the original PC and slot IDs.
std::string encodeProgram(const Program &p) {
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << "XVI2 " << std::quoted(p.abi) << '\n';
    if (!p.releaseProof.empty())
        out << "N " << std::quoted(p.releaseProof) << '\n';
    if (!p.writeProof.empty())
        out << "W " << std::quoted(p.writeProof) << '\n';
    auto slot = [&](const Slot &s) {
        out << std::quoted(s.name) << ' ' << s.bits << ' ' << s.sign << ' ' << s.count << ' '
            << s.pointer << ' ' << s.fp << ' ' << std::quoted(s.type) << '\n';
    };
    for (auto &[name, f] : p.functions) {
        out << "F " << std::quoted(name) << ' ' << f.params << ' ' << f.entry << '\n';
        for (auto &s : f.slots) {
            out << "S ";
            slot(s);
        }
        for (auto &[base, fields] : f.records)
            for (auto &[key, id] : fields)
                out << "R " << base << ' ' << std::quoted(key) << ' ' << id << '\n';
        for (auto &[base, fields] : f.object_inputs)
            for (auto &[key, s] : fields) {
                out << "M " << base << ' ' << std::quoted(key) << ' ';
                slot(s);
            }
        for (auto &[id, s] : f.pointees) {
            out << "P " << id << ' ';
            slot(s);
        }
        for (auto &[type, fields] : f.heap_types)
            for (auto &[key, s] : fields) {
                out << "T " << std::quoted(type) << ' ' << std::quoted(key) << ' ';
                slot(s);
            }
        for (auto &i : f.code) {
            out << "I " << unsigned(i.op) << ' ' << i.dst << ' ' << i.a << ' ' << i.b << ' ' << i.imm
                << ' ' << i.next << ' ' << i.alt << ' ' << std::quoted(i.name) << ' '
                << std::quoted(i.label) << ' ' << i.args.size();
            for (auto id : i.args)
                out << ' ' << id;
            out << '\n';
        }
    }
    out << "E\n";
    check(bool(out), "snapshot serialization failed");
    return out.str();
}
Program decodeProgram(const std::string &row) {
    std::istringstream in(row);
    in.imbue(std::locale::classic());
    Program p;
    std::string version;
    in >> version >> std::quoted(p.abi);
    check(version == "XVI2", "unknown native snapshot version");
    Function *f = nullptr;
    auto slot = [&] {
        Slot s;
        in >> std::quoted(s.name) >> s.bits >> s.sign >> s.count >> s.pointer >> s.fp >>
            std::quoted(s.type);
        check(in && s.bits && s.bits <= 64 && s.count && s.count <= 4096, "bad snapshot slot");
        return s;
    };
    char tag;
    while (in >> tag) {
        if (tag == 'W') {
            check(!f && p.writeProof.empty() && bool(in >> std::quoted(p.writeProof)) &&
                      p.writeProof.size() <= 4096, "bad write certificate");
            continue;
        }
        if (tag == 'N') {
            check(!f && p.releaseProof.empty() && bool(in >> std::quoted(p.releaseProof)) &&
                      p.releaseProof.size() <= 4096, "bad release certificate");
            continue;
        }
        if (tag == 'E') {
            in >> std::ws;
            check(in.eof(), "trailing snapshot data");
            return p;
        }
        if (tag == 'F') {
            std::string name;
            in >> std::quoted(name);
            check(!name.empty() && !p.functions.count(name) && p.functions.size() < 4096,
                  "bad snapshot function");
            f = &p.functions[name];
            f->name = name;
            in >> f->params >> f->entry;
            continue;
        }
        check(f, "missing function");
        if (tag == 'S') {
            check(f->slots.size() < 65536, "snapshot slot budget");
            f->slots.push_back(slot());
            continue;
        }
        if (tag == 'I') {
            unsigned code = 0;
            size_t n = 0;
            Inst i;
            in >> code >> i.dst >> i.a >> i.b >> i.imm >> i.next >> i.alt >> std::quoted(i.name) >>
                std::quoted(i.label) >> n;
            check(in && code <= unsigned(Op::choose) && n <= 65536 && f->code.size() < 131072,
                  "bad snapshot operation");
            i.op = Op(code);
            i.args.resize(n);
            for (auto &arg : i.args)
                in >> arg;
            check(bool(in), "bad arguments");
            f->code.push_back(std::move(i));
            continue;
        }
        if (tag == 'T') {
            std::string owner, key;
            in >> std::quoted(owner) >> std::quoted(key);
            check(!owner.empty() && f->heap_types[owner].emplace(key, slot()).second,
                  "invalid heap schema");
            continue;
        }
        Id base = none;
        in >> base;
        check(base < f->slots.size(), "invalid field owner");
        if (tag == 'P') {
            f->pointees.emplace(base, slot());
            continue;
        }
        std::string key;
        in >> std::quoted(key);
        if (tag == 'M')
            f->object_inputs[base].emplace(key, slot());
        else if (tag == 'R') {
            Id member = none;
            in >> member;
            check(member < f->slots.size(), "invalid field index");
            f->records[base].emplace(key, member);
        } else
            throw std::runtime_error("invalid snapshot tag");
    }
    throw std::runtime_error("incomplete snapshot");
}
// Check the persisted rows too. A missing or damaged closure must be
// regenerated even if the compilation inputs are unchanged.
std::string rowKey(sqlite3 *db, size_t &count) {
    Statement rows(db, "SELECT id,body,checksum,error FROM f ORDER BY id");
    incremental::Fingerprint key;
    count = 0;
    while (true) {
        auto rc = sqlite3_step(rows.s);
        if (rc == SQLITE_DONE)
            return key.finish();
        check(rc == SQLITE_ROW, "cannot read snapshot rows");
        ++count;
        for (int i = 0; i < 4; ++i) {
            auto p = sqlite3_column_text(rows.s, i);
            if (!p || sqlite3_column_type(rows.s, i) != SQLITE_TEXT)
                return {};
            key.add(llvm::StringRef(reinterpret_cast<const char *>(p), sqlite3_column_bytes(rows.s, i)));
        }
    }
}
void saveKey(sqlite3 *db, const std::string &key, const std::string &path,
             const std::vector<std::string> &flags) {
    exec(db, "CREATE TABLE IF NOT EXISTS parse_key(inputs TEXT NOT NULL,entries TEXT NOT NULL);"
             "DELETE FROM parse_key");
    if (key.empty())
        return;
    // Build inputs should be stable during a refresh. Reject detectable
    // changes across the full parse before publishing its manifest.
    check(incremental::sourceKey(path, flags) == key, "source changed during snapshot build");
    size_t count;
    auto entries = rowKey(db, count);
    check(!entries.empty(), "invalid snapshot rows");
    Statement(db, "INSERT INTO parse_key VALUES(?,?)").insert({key, entries});
}
} // namespace
void Store::lift(const std::string &path, const std::vector<std::string> &flags) {
    auto inputs = incremental::sourceKey(path, flags);
    Transaction transaction(db);
    exec(db, "CREATE TABLE f(id TEXT PRIMARY KEY,body TEXT,checksum TEXT,error TEXT);"
             "CREATE TABLE source_identity(path TEXT NOT NULL);");
    Statement(db, "INSERT INTO source_identity VALUES(?)").insert({std::filesystem::canonical(path).string()});
    Statement insert(db, "INSERT INTO f VALUES(?,?,?,?)");
    each_source(path, flags, [&](const std::string &id, const LoadEntry &load) {
        std::string data, error;
        try {
            data = encodeProgram(load(id));
        } catch (const std::runtime_error &e) {
            error = e.what();
        }
        insert.insert({id, data, digest(id + "\n" + data), error});
    });
    saveKey(db, inputs, path, flags);
    exec(db, "PRAGMA user_version=2;");
    transaction.commit();
}
Changes Store::refresh(const std::string &path, const std::vector<std::string> &flags) {
    // Rescan includes before reusing a parse. On a miss compare complete
    // entry closures. Publish the revision and its dependencies atomically.
    Changes changes;
    exec(db, "BEGIN IMMEDIATE");
    try {
        check(rows("PRAGMA user_version") == std::vector<std::string>{"2"} &&
                  rows("SELECT path FROM source_identity") ==
                      std::vector<std::string>{std::filesystem::canonical(path).string()},
              "snapshot source mismatch");
        auto inputs = incremental::sourceKey(path, flags);
        exec(db, "CREATE TABLE IF NOT EXISTS parse_key(inputs TEXT NOT NULL,entries TEXT NOT NULL);"
                 "CREATE TABLE IF NOT EXISTS last_delta(id TEXT PRIMARY KEY, kind TEXT NOT NULL);"
                 "DELETE FROM last_delta;");
        if (!inputs.empty()) {
            auto expected = rows("SELECT entries FROM parse_key WHERE inputs=?", inputs);
            size_t count;
            if (expected.size() == 1 && !expected.front().empty() &&
                rowKey(db, count) == expected.front()) {
                changes.unchanged = count;
                changes.reused_parse = true;
                exec(db, "COMMIT");
                return changes;
            }
        }
        exec(db, "CREATE TEMP TABLE current_ids(id TEXT PRIMARY KEY)");
        Statement seen(db, "INSERT INTO current_ids VALUES(?)");
        Statement write(db, "INSERT OR REPLACE INTO f(id,body,checksum,error) VALUES(?,?,?,?)");
        each_source(path, flags, [&](const std::string &id, const LoadEntry &load) {
            seen.insert({id});
            std::string data, error;
            try {
                data = encodeProgram(load(id));
            } catch (const std::runtime_error &e) {
                error = e.what();
            }
            auto sum = digest(id + "\n" + data);
            auto old = rows("SELECT checksum FROM f WHERE id=?", id);
            if (!old.empty() && old.front() == sum &&
                rows("SELECT error FROM f WHERE id=?", id).at(0) == error &&
                rows("SELECT body FROM f WHERE id=?", id).at(0) == data) {
                ++changes.unchanged;
                return;
            }
            (old.empty() ? changes.added : changes.modified).push_back(id);
            write.insert({id, data, sum, error});
        });
        changes.removed = rows("SELECT id FROM f EXCEPT SELECT id FROM current_ids ORDER BY id");
        Statement delta(db, "INSERT INTO last_delta VALUES(?,?)");
        for (const auto &id : changes.added)
            delta.insert({id, "added"});
        for (const auto &id : changes.modified)
            delta.insert({id, "modified"});
        for (const auto &id : changes.removed)
            delta.insert({id, "removed"});
        exec(db, "DELETE FROM f WHERE id NOT IN (SELECT id FROM current_ids);"
                 "DROP TABLE current_ids;");
        saveKey(db, inputs, path, flags);
        exec(db, "COMMIT");
    } catch (...) {
        sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
        throw;
    }
    return changes;
}
Program Store::load(const std::string &entry) const {
    auto error = rows("SELECT error FROM f WHERE id=?", entry);
    check(error.size() == 1, "missing native snapshot entry");
    if (!error.front().empty())
        throw std::runtime_error(error.front());
    auto row = rows("SELECT body FROM f WHERE id=?", entry);
    check(row.size() == 1 && digest(entry + "\n" + row.front()) ==
                                 rows("SELECT checksum FROM f WHERE id=?", entry).at(0),
          "snapshot checksum mismatch");
    return decodeProgram(row.front());
}
} // namespace xv
