#pragma once
#include "ir.hpp"
#include "xair_verify.h"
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
    return UINT64_MAX >> (64 - bits);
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
    std::string listing, reason, proof;
    std::vector<Word> witness;
    std::vector<Id> trace;
    Session(Program p, const xv_config &config);
};
struct Run {
    Session &s;
    const xv_request &request;
    Goal goal;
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
bool replay(Run &, const std::vector<Word> &);
Answer scalar(const Function &, const Goal &, unsigned timeout_ms);
std::string digest(const std::string &);
} // namespace xv
struct xair_verify_session {
    xv::Session session;
    xair_verify_session(xv::Program p, const xv_config &cfg) : session(std::move(p), cfg) {}
};
