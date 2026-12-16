#pragma once
#include <cstdint>
#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace xv {
using Id = uint32_t;
using Word = uint64_t;
constexpr Id none = UINT32_MAX;
struct Slot {
    std::string name;
    unsigned bits = 32; // scalar element width 1..64
    bool sign = false;
    Id count = 1;         // >1 for arrays
    bool pointer = false; // opaque 64-bit pointer token, includes function pointers
    bool fp = false;      // IEEE binary32 or binary64, carried as raw bits
    std::string type{};   // canonical storage type, or pointee type on a pointer
};
inline bool compatibleView(const Slot &s, const std::string &target) {
    if (s.pointer)
        return false;
    if (s.type == target)
        return true;
    if (s.fp || s.type.empty())
        return false;
    for (auto name : {"short", "int", "long", "long long", "char", "signed char", "unsigned char",
                      "unsigned short", "unsigned int", "unsigned long", "unsigned long long"}) {
        if (s.type != name)
            continue;
        if (target == "char" || target == "unsigned char")
            return true;
        if (s.type == "char" || s.type == "signed char" || s.type == "unsigned char")
            return false;
        return target == "unsigned " + s.type || s.type == "unsigned " + target;
    }
    return false;
}
enum class Op {
    nop,
    constant,
    copy,
    cast,
    add,
    sub,
    mul,
    div,
    rem,
    shl,
    shr,
    band,
    bor,
    bxor,
    eq,
    ne,
    lt,
    le,
    gt,
    ge,
    neg,
    bnot,
    lnot,
    branch,
    ret,
    call,
    indirect,
    address,
    offset,
    load,
    store,
    function,
    begin,
    end,
    unsupported,
    field,
    view,
    choose
};
// Slots are local to each function. Parameters first, numbered from zero.
// a and b are operand slot indices. Comparisons/div/rem/shr use a's signedness.
// All binary inputs have same width/sign except shifts. copy is same type,
// cast extends according to source sign, truncates, or converts to bool (1 bit).
// branch: a ? next : alt. next=none means pc+1. ret a (none for void).
// call: name + args. indirect: a + args. function: dst=&name.
// address: dst=&slot[a]. offset: dst=pointer a + b*imm bytes.
// load: dst=*a. store: *a=b. begin/end: a starts (uninitialized)/ends lifetime.
// unsupported: reason in name. label must be unique if nonempty.
struct Inst {
    Op op = Op::nop;
    Id dst = none, a = none, b = none;
    Word imm = 0;
    Id next = none, alt = none;
    std::string name, label;
    std::vector<Id> args;
};
struct Function {
    std::string name;
    Id params = 0, entry = 0;
    std::vector<Slot> slots;
    std::vector<Inst> code;
    // Each root owns distinct storage cells. Keys include the record type,
    // layout and field path, so aliases through other frames resolve identically.
    std::map<Id, std::map<std::string, Id>> records;
    std::map<Id, std::map<std::string, Slot>> object_inputs;
    std::map<Id, Slot> pointees;
    std::map<std::string, std::map<std::string, Slot>> heap_types;
};
struct Program {
    std::map<std::string, Function> functions;
    std::string abi;
    // Native entry-specific source proof. Empty for unexamined closures.
    std::string releaseProof{};
    std::string writeProof{};
    // Derived at session binding from all referenced global record layouts.
    std::map<std::string, std::map<std::string, Slot>> stateFields{};
    // Session bindings derived from the source initializer annotations.
    std::map<std::string, std::pair<std::string, std::string>> stateLinks{};
    std::map<std::string, std::vector<std::string>> callbackBodies{};
};
Program from_clang(const std::string &path, const std::string &entry,
                   const std::vector<std::string> &flags);
Program from_clang(const std::vector<std::string> &paths, const std::string &entry,
                   const std::vector<std::string> &flags);
Program from_json(const std::string &path, const std::string &entry);
// Consume each entry synchronously, sharing a single parsed translation unit.
using LoadEntry = std::function<Program(const std::string &)>;
void each_source(const std::string &, const std::vector<std::string> &,
                 const std::function<void(const std::string &, const LoadEntry &)> &);
struct Range {
    Id slot;
    Word lo, hi;
}; // inclusive raw unsigned, entry params only
enum class Cmp { eq, ne, lt, le, gt, ge };
struct Predicate {
    Id slot;
    Cmp cmp;
    Word value;
}; // signedness of slot
enum class Effect { none, written, changed, released };
struct Goal {
    Id pc;
    bool after;
    Predicate test;
    std::vector<Range> inputs;
    Effect effect = Effect::none;
    std::vector<Predicate> conjunction{};
};
struct Invariant {
    Id pc;
    Predicate test;
}; // conjunction per PC, before
struct Answer {
    enum Kind { unknown, possible, excluded } kind = unknown;
    std::string reason;
    std::vector<Word> inputs;
    std::string proof;
};
// Invariant checking only if invariants nonempty. possible requires replay.
struct ProofBank;
Answer horn(const Function &, const Goal &, const std::vector<Invariant> &, unsigned timeout_ms,
            const Program *relations = nullptr, ProofBank *bank = nullptr);
} // namespace xv
