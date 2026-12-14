#include "store.hpp"
#include <fstream>
#include <rapidjson/document.h>
#include <rapidjson/istreamwrapper.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>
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
void Store::build(const std::string &json) {
    std::ifstream input(json, std::ios::binary);
    check(bool(input), "cannot open graph");
    exec(db, "BEGIN; CREATE TABLE meta(data TEXT); CREATE TABLE n(id TEXT PRIMARY KEY,data TEXT);"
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
             "f(symbol); CREATE INDEX names ON f(name); PRAGMA user_version=1; COMMIT;");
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
} // namespace xv
