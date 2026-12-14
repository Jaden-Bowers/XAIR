#pragma once
#include <sqlite3.h>
#include <string>
#include <string_view>
#include <vector>
namespace xv {
struct Store {
    sqlite3 *db = nullptr;
    Store(const std::string &path, bool create);
    Store(const Store &) = delete;
    ~Store();
    void build(const std::string &json);
    std::vector<std::string> rows(const char *sql, std::string_view key = "") const;
};
} // namespace xv
