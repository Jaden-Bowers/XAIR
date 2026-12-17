#pragma once
#include "ir.hpp"
#include <sqlite3.h>
#include <string>
#include <string_view>
#include <vector>
namespace xv {
struct Changes {
    std::vector<std::string> added, modified, removed;
    size_t unchanged = 0;
    bool reused_parse = false;
};
struct Store {
    sqlite3 *db = nullptr;
    Store(const std::string &path, bool create);
    Store(const Store &) = delete;
    ~Store();
    static void createSnapshot(const std::string &target, const std::string &source,
                               const std::vector<std::string> &flags = {});
    void build(const std::string &json);
    void lift(const std::string &path, const std::vector<std::string> &flags);
    Changes refresh(const std::string &path, const std::vector<std::string> &flags);
    Program load(const std::string &entry) const;
    std::vector<std::string> rows(const char *sql, std::string_view key = "") const;
};
} // namespace xv
