#pragma once
#include "ir.hpp"
#include "xair_verify.h"
#include "xair/xair_bits.h"
#include <algorithm>
#include <chrono>
#include <deque>
#include <limits>
#include <unordered_map>
#include <unordered_set>

namespace xv {
using Clock = std::chrono::steady_clock;
inline void require(bool b, const char *message) {
    if (!b)
        throw std::runtime_error(message);
}
struct Timer {
    uint64_t &value;
    Clock::time_point start = Clock::now();
    ~Timer() {
        value += std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - start).count();
    }
};
inline void require(bool b, const std::string &message) {
    if (!b)
        throw std::runtime_error(message);
}
inline Word mask(unsigned bits) {
    require(bits && bits <= 64, "invalid integer width");
    return xair_low_mask(bits);
}
inline std::string stateElement(const std::string &name, Id count, Id index) {
    return count == 1 ? name : name + "[" + std::to_string(index) + "]";
}
inline std::string stateMember(const std::string &owner, const Slot &field) {
    return (field.pointer ? "@pointer-state:" : "@state:") + owner + field.name;
}
inline bool constantData(const std::string &name) {
    return name.rfind("@array:", 0) == 0 || name.rfind("@literal:", 0) == 0 ||
           name.rfind("@global:", 0) == 0;
}
inline std::vector<Word> constantWords(const Inst &op) {
    auto pos = op.name.rfind(':');
    require(pos != std::string::npos && op.imm >= 8 && op.imm <= 64 && op.imm % 8 == 0,
            "invalid constant format");
    auto digits = op.imm / 4;
    auto n = op.name.size() - pos - 1;
    require(n && n % digits == 0 && n / digits <= 4096, "invalid constant size");
    std::vector<Word> result(static_cast<unsigned>(n / digits));
    for (auto &x : result)
        for (unsigned k = 0; k < op.imm; k += 4) {
            auto ch = op.name.at(++pos);
            require((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'), "invalid literal digit");
            x |= Word(ch <= '9' ? ch - '0' : ch - 'a' + 10) << k;
        }
    return result;
}
inline __int128 number(Word raw, const Slot &s) {
    Word m = mask(s.bits);
    return s.sign && (raw & (Word(1) << (s.bits - 1))) ? __int128(raw) - __int128(m) - 1 : __int128(raw);
}
struct Cache {
    std::string dir, scope;
    std::unordered_map<std::string, Word> known;
    std::deque<std::string> fifo;
    std::unordered_set<std::string> pure;
    Cache(const Program &, const char *);
    void remember(const std::string &, Word);
    std::string read(const std::string &) const;
    void write(const std::string &, const std::string &) const;
};
struct Session {
    Program program;
    const Function &fn;
    Cache cache;
    std::map<std::string, Answer> exclusions;
    std::deque<std::string> recent;
    size_t bytes = 0;
    std::string listing, reason, proof, owners;
    std::vector<Word> witness;
    std::vector<Id> trace;
    Session(Program p, const xv_config &config);
};
struct Run {
    Session &s;
    const xv_request &request;
    Goal goal;
    std::vector<Predicate> conditions{};
    std::vector<Invariant> waypoints{};
    std::unordered_set<std::string> candidates{};
    Id missing = none;
    // Optional replay feedback. Only used to order new witness attempts.
    bool guide = false;
    bool callbackWrite = false;
    std::vector<std::pair<Id, Word>> hints{};
    xv_result result{};
    Clock::time_point start = Clock::now();
    unsigned timeout() const {
        auto spent = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count();
        unsigned limit = request.timeout_ms ? request.timeout_ms : 3000;
        if (spent >= limit)
            throw std::runtime_error("time budget");
        return limit - unsigned(spent);
    }
    void check();
};
struct ProbeLimit : std::exception {};
bool replay(Run &, const std::vector<Word> &, Word slice = 0);
Answer scalar(const Function &, const Goal &, unsigned timeout_ms,
              const std::vector<Predicate> &conditions = {});
std::string digest(const std::string &);
} // namespace xv
struct xair_verify_session {
    xv::Session session;
    xair_verify_session(xv::Program p, const xv_config &cfg) : session(std::move(p), cfg) {}
};
