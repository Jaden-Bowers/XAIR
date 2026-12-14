#include "library.hpp"
#include <array>
#include <cstdlib>
#include <string_view>

namespace flow {
namespace {
using Text = std::string_view;

// These describe source-level dependencies, including failed and partial
// operations. An ordered model is usable only with the memory graph. In
// particular, writing a buffer never kills its old value unconditionally.
enum class Shape { integer, real, pointer, stream, list, nothing, any };
using S = Shape;
struct Contract {
    Text name;
    S result;
    std::array<S, 4> args;
    unsigned count;
    Id destination = none; // Only a single named, writable argument.
    bool state = false;    // Also reads implicit process or I/O state.
    bool pure = false;
    Id format = none;
};
constexpr Contract contracts[] = {
    {"__builtin_inff", S::real, {}, 0, none, false, true},
    {"__builtin_nanf", S::real, {S::pointer}, 1, none, false, true},
    {"fmod", S::real, {S::real, S::real}, 2, none, false, true},
    // Sequential file operations consume the previous stream or descriptor
    // state. Reads can update both that state and caller storage.
    {"open", S::integer, {S::pointer, S::integer, S::integer}, 2, none, true},
    {"open64", S::integer, {S::pointer, S::integer, S::integer}, 2, none, true},
    {"close", S::integer, {S::integer}, 1, none, true},
    {"lseek", S::integer, {S::integer, S::integer, S::integer}, 3, none, true},
    {"lseek64", S::integer, {S::integer, S::integer, S::integer}, 3, none, true},
    {"read", S::integer, {S::integer, S::pointer, S::integer}, 3, none, true},
    {"write", S::integer, {S::integer, S::pointer, S::integer}, 3, none, true},
    {"fopen", S::stream, {S::pointer, S::pointer}, 2, none, true},
    {"fopen64", S::stream, {S::pointer, S::pointer}, 2, none, true},
    {"fclose", S::integer, {S::stream}, 1, none, true},
    {"fflush", S::integer, {S::stream}, 1, none, true},
    {"fseek", S::integer, {S::stream, S::integer, S::integer}, 3, none, true},
    {"ftell", S::integer, {S::stream}, 1, none, true},
    {"ferror", S::integer, {S::stream}, 1, none, true},
    {"feof", S::integer, {S::stream}, 1, none, true},
    {"fread", S::integer, {S::pointer, S::integer, S::integer, S::stream}, 4, none, true},
    {"fwrite", S::integer, {S::pointer, S::integer, S::integer, S::stream}, 4, none, true},
    {"fgetc", S::integer, {S::stream}, 1, none, true},
    {"fputc", S::integer, {S::integer, S::stream}, 2, none, true},
    {"remove", S::integer, {S::pointer}, 1, none, true},
    {"stat", S::integer, {S::pointer, S::pointer}, 2, 1, true},
    {"stat64", S::integer, {S::pointer, S::pointer}, 2, 1, true},
    {"getcwd", S::pointer, {S::pointer, S::integer}, 2, 0, true},
    {"getenv", S::pointer, {S::pointer}, 1, none, true},
    {"strerror", S::pointer, {S::integer}, 1, none, true},
    {"time", S::integer, {S::pointer}, 1, 0, true},
    {"gmtime", S::pointer, {S::pointer}, 1, none, true},
    {"ctime", S::pointer, {S::pointer}, 1, none, true},
    // The cursor is stateful even if the caller ignores a return value.
    {"__builtin_va_start", S::nothing, {S::list, S::any}, 2, 0},
    {"__builtin_va_copy", S::nothing, {S::list, S::list}, 2, 0},
    {"__builtin_va_end", S::nothing, {S::list}, 1, 0},
    {"snprintf", S::integer, {S::pointer, S::integer, S::pointer}, 3, 0, false, false, 2},
    {"printf", S::integer, {S::pointer}, 1, none, true, false, 0},
    {"fprintf", S::integer, {S::stream, S::pointer}, 2, none, true, false, 1},
    // The v-variants can also advance the va_list itself.
    {"vsnprintf", S::integer, {S::pointer, S::integer, S::pointer, S::list}, 4, none, false, false, 2},
    {"vfprintf", S::integer, {S::stream, S::pointer, S::list}, 3, none, true, false, 1}};
const Contract *findContract(Text name) {
    for (const auto &c : contracts)
        if (name == c.name)
            return &c;
    return nullptr;
}
const Contract *modeled(Text key) {
    if (key.substr(0, 6) != "model:")
        return nullptr;
    return findContract(key.substr(6));
}

bool fits(const Node &arg, Shape shape) {
    Text type = arg.type;
    if (type.substr(0, 6) == "const ")
        type.remove_prefix(6);
    bool pointer = arg.op == "address" || arg.array() || type.find('*') != Text::npos;
    switch (shape) {
    case S::pointer:
        return pointer;
    case S::stream:
        return pointer && (type.find("FILE") != Text::npos || arg.op == "NullToPointer");
    case S::list:
        return pointer && type.find("va_list") != Text::npos;
    case S::real:
        return type == "double" || type == "float" || type == "long double";
    case S::integer:
        return !pointer && (arg.hasConstant || type == "int" || type == "unsigned int" ||
                            type == "long" || type == "unsigned long" || type == "long long" ||
                            type == "unsigned long long" || type == "size_t" || type == "off_t" ||
                            type == "ssize_t" || type == "time_t" || type == "off64_t");
    case S::nothing:
        return type == "void";
    case S::any:
        return true;
    }
    return false;
}

// Count consumed arguments for ordinary narrow, non-positional formats.
// %n or unknown conversions could add write destinations. Escaped %%
// consumes no argument.
bool formatOK(Text literal, unsigned available, bool viaList) {
    if (literal.size() < 2 || literal.front() != '"' || literal.back() != '"')
        return false;
    literal.remove_prefix(1);
    literal.remove_suffix(1);
    unsigned used = 0;
    while (!literal.empty()) {
        auto c = literal.front();
        literal.remove_prefix(1);
        if (c == '\\') {
            if (literal.empty() || Text("nrtabfv\\\"'?").find(literal.front()) == Text::npos)
                return false;
            literal.remove_prefix(1);
            continue;
        }
        if (c != '%')
            continue;
        auto eat = [&](Text chars) {
            if (literal.empty() || chars.find(literal.front()) == Text::npos)
                return false;
            literal.remove_prefix(1);
            return true;
        };
        if (eat("%"))
            continue;
        while (eat("-+ #0")) {
        }
        auto count = [&] {
            if (eat("*"))
                ++used;
            else
                while (eat("0123456789")) {
                }
        };
        count();
        if (eat("."))
            count();
        if (eat("l"))
            eat("l");
        else if (eat("h"))
            eat("h");
        else
            eat("jztL");
        if (!eat("diouxXfFeEgGaAcsp"))
            return false;
        ++used;
    }
    return viaList || used <= available;
}

// An application may guarantee that its nonliteral narrow formats never
// write to a variadic argument (including %n with any length modifier).
// This setting assumes ordinary printf semantics and valid arguments.
// It never licenses a rejected literal or drops an actual dependency.
bool formatArgument(const Source &s, Id id, unsigned available, bool viaList, unsigned depth = 0) {
    const auto &arg = s.nodes.at(id);
    if (arg.kind == "constant")
        return formatOK(arg.reference, available, viaList);
    if (depth > 6)
        return false;
    if (arg.op == "select" && arg.inputs.size() == 2)
        return formatArgument(s, arg.inputs[0].src, available, viaList, depth + 1) &&
               formatArgument(s, arg.inputs[1].src, available, viaList, depth + 1);
    if (arg.op == "NoOp" && arg.inputs.size() == 1)
        return formatArgument(s, arg.inputs[0].src, available, viaList, depth + 1);
    const char *contract = std::getenv("XAIR_FLOW_NO_PERCENT_N");
    return contract && Text(contract) == "1" && arg.variable() &&
           arg.type.find("char") != std::string::npos;
}

// One numeric or pointer conversion performs at most one scalar store.
// Literal text before or after it can change whether a match succeeds,
// but cannot introduce another output. Reject alternate directives,
// assignment suppression, allocation, and escaped character spellings.
bool scanFormat(const Source &s, Id id, unsigned depth = 0) {
    if (depth > 6)
        return false;
    const auto &arg = s.nodes.at(id);
    if (arg.op == "select" && arg.inputs.size() == 2)
        return scanFormat(s, arg.inputs[0].src, depth + 1) &&
               scanFormat(s, arg.inputs[1].src, depth + 1);
    Text format = arg.reference;
    if (arg.kind != "constant" || format.size() < 4 || format.front() != '"' || format.back() != '"' ||
        format.find('\\') != Text::npos)
        return false;
    format.remove_suffix(1);
    auto marker = format.find('%');
    if (marker == Text::npos || format.find('%', marker + 1) != Text::npos)
        return false;
    format.remove_prefix(marker + 1);
    auto end = format.find_first_not_of("0123456789");
    if (end == Text::npos || format.front() == '0')
        return false;
    format.remove_prefix(end);
    static constexpr Text conversions[] = {"d",  "i",  "u",  "o",   "x",   "X",   "ld",  "li",  "lu",
                                           "lo", "lx", "lX", "lld", "lli", "llu", "llo", "llx", "llX",
                                           "f",  "lf", "e",  "le",  "g",   "lg",  "p"};
    for (auto conversion : conversions)
        if (format.substr(0, conversion.size()) == conversion)
            return true;
    return false;
}
} // namespace

bool libraryScan(const Source &s, Id call) {
    const auto &op = s.nodes.at(call);
    if (op.kind != "call" || op.indirect || op.receiver != none || op.callback != none ||
        !fits(op, S::integer) || op.inputs.size() != 3 ||
        (op.callee != "sscanf" && op.callee != "__isoc23_sscanf" && op.callee != "__isoc99_sscanf"))
        return false;
    Id args[3] = {none, none, none};
    for (auto a : op.inputs) {
        if (a.argument >= 3 || args[a.argument] != none || !fits(s.nodes.at(a.src), S::pointer))
            return false;
        args[a.argument] = a.src;
    }
    return scanFormat(s, args[1]);
}

LibraryEffect libraryEffect(const Source &s, Id call) {
    const auto &op = s.nodes.at(call);
    if (op.kind != "call" || op.indirect || op.receiver != none || op.callback != none)
        return LibraryEffect::missing;
    const auto *model = findContract(op.callee);
    if (!model || !fits(op, model->result))
        return LibraryEffect::missing;
    auto count = op.inputs.size();
    bool viaList = model->format != none && model->name.front() == 'v';
    bool variadic = model->format != none && !viaList;
    bool modeArg = (model->name == "open" || model->name == "open64") && count == 3;
    if (count < model->count || count > 64 || (!modeArg && !variadic && count != model->count))
        return LibraryEffect::missing;
    Mask seen = 0;
    for (auto a : op.inputs) {
        if (a.argument >= count || (seen & (Mask(1) << a.argument)))
            return LibraryEffect::missing;
        seen |= Mask(1) << a.argument;
        const auto &node = s.nodes.at(a.src);
        if ((a.argument < model->count || modeArg) && !fits(node, model->args[a.argument]))
            return LibraryEffect::missing;
        if (a.argument == model->format &&
            !formatArgument(s, a.src, static_cast<unsigned>(count - model->count), viaList))
            return LibraryEffect::missing;
    }
    return model->pure ? LibraryEffect::read : LibraryEffect::ordered;
}
bool libraryStateInput(const std::string &callee) {
    auto c = modeled(callee);
    return c && c->state;
}
Id libraryDestination(const std::string &callee) {
    auto c = modeled(callee);
    return c ? c->destination : none;
}
} // namespace flow
