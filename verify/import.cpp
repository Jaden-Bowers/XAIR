#include "ir.hpp"

#include <algorithm>
#include <charconv>
#include <fstream>
#include <rapidjson/document.h>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace xv {
namespace {
using Json = rapidjson::Value;
using Text = std::string_view;
void need(bool ok, const std::string &reason) {
    if (!ok)
        throw std::runtime_error("v1 source graph: " + reason);
}
const Json &get(const Json &o, const char *key) {
    static const Json absent;
    if (!o.IsObject())
        return absent;
    auto i = o.FindMember(key);
    return i == o.MemberEnd() ? absent : i->value;
}
Text str(const Json &o, const char *key) {
    const auto &s = get(o, key);
    return s.IsString() ? Text(s.GetString(), s.GetStringLength()) : Text{};
}
Id number(const Json &o, const char *key) {
    const auto &v = get(o, key);
    return v.IsUint() ? v.GetUint() : none;
}
Text unit(Text id) {
    return id.substr(0, id.find('.'));
}
Id indexOf(size_t n) {
    need(n < none, "index overflow");
    return static_cast<Id>(n);
}

// The graph is parsed in situ. The index borrows strings from the single
// input buffer. Only the demanded transitive closure is lowered to IR.
struct Node {
    Text id, kind, op;
    const Json *json;
    std::vector<const Json *> in, out;

    Text attr(const char *key) const { return str(*json, key); }
    bool yes(const char *key) const { return get(*json, key).IsTrue(); }
    Text unique(Text role, bool incoming, bool optional = false) const {
        Text result;
        for (auto *e : incoming ? in : out) {
            if (str(*e, "kind") != role)
                continue;
            need(result.empty(), "duplicate " + std::string(role) + " at " + std::string(id));
            result = str(*e, incoming ? "src" : "dst");
        }
        need(optional || !result.empty(), "missing " + std::string(role) + " at " + std::string(id));
        return result;
    }
};

struct Graph {
    const Json &units;
    std::unordered_map<Text, Node> nodes;
    std::unordered_map<Text, std::vector<Text>> symbols;
    std::vector<Text> pending;
    std::unordered_map<Text, std::string> names;
    Program result;

    explicit Graph(const Json &root, const std::string &entry)
        : units(get(get(root, "metadata"), "units")) {
        auto frontend = str(get(root, "metadata"), "frontend");
        need(number(root, "version") == 1 && (frontend == "clang-ast" || frontend == "clang-ast-cfg") &&
                 units.IsObject() && get(root, "nodes").IsArray() && get(root, "edges").IsArray(),
             "expected normalized XAIR v1 Clang source export");
        nodes.reserve(get(root, "nodes").Size());
        Text start;
        for (auto &v : get(root, "nodes").GetArray()) {
            Text id = str(v, "id"), kind = str(v, "kind");
            need(!id.empty() && id.find('\0') == Text::npos && !kind.empty() &&
                     nodes.emplace(id, Node{id, kind, str(v, "opcode"), &v, {}, {}}).second,
                 "missing or duplicated node ID");
            if (kind != "function")
                continue;
            symbols[str(v, "symbol")].push_back(id);
            if (entry == id || entry == str(v, "name") || entry == str(v, "symbol")) {
                need(start.empty(), "ambiguous entry");
                start = id;
            }
        }
        need(!entry.empty() && !start.empty(), "entry not found");
        for (auto &e : get(root, "edges").GetArray()) {
            if (str(e, "status") == "inferred")
                continue;
            auto src = nodes.find(str(e, "src")), dst = nodes.find(str(e, "dst"));
            need(src != nodes.end() && dst != nodes.end(), "edge with invalid endpoint");
            src->second.out.push_back(&e);
            dst->second.in.push_back(&e);
        }
        names.emplace(start, entry);
        pending.push_back(start);
    }
    const Node &node(Text id) const {
        auto it = nodes.find(id);
        need(it != nodes.end(), "missing node");
        return it->second;
    }
    std::string demand(const Node &source) {
        auto symbol = source.attr("symbol");
        auto it = symbols.find(symbol);
        need(!symbol.empty() && it != symbols.end(), "missing callee");
        Text pick;
        for (Text dst : it->second) {
            auto &f = node(dst);
            if (f.attr("linkage") == "internal" && unit(dst) != unit(source.id))
                continue;
            need(pick.empty(), "ambiguous callee");
            pick = dst;
        }
        need(!pick.empty(), "unresolved call");
        auto direct = source.unique("calls", false, true);
        need(direct.empty() || direct == pick, "conflicting call target");
        auto [name, added] = names.emplace(pick, "@" + std::string(pick));
        if (added)
            pending.push_back(pick);
        return name->second;
    }
    Text type(const Node &x) const {
        const auto &t = node(x.unique("type", false));
        need(t.kind == "type" && !t.attr("canonical").empty(), "missing canonical type");
        return t.attr("canonical");
    }
};

Slot ptr() {
    return {"", 64, false, 1, true};
}
bool same(const Slot &a, const Slot &b) {
    return a.bits == b.bits && a.sign == b.sign && a.pointer == b.pointer && a.count == b.count;
}
struct Lower {
    Graph &graph;
    const Node &fn;
    Function f;
    bool charSigned;
    unsigned longBits;
    std::vector<Text> blocks;
    std::unordered_map<Text, Id> slots, targets;
    std::unordered_set<Id> arrays;
    std::unordered_map<Text, std::vector<std::pair<Text, Text>>> init;
    std::unordered_map<Text, std::vector<Text>> joins;
    struct Fix {
        Id pc;
        Text yes, no;
    };
    std::vector<Fix> fix;

    Lower(Graph &g, Text id) : graph(g), fn(g.node(id)) {
        f.name = g.names.at(id);
        need(!fn.yes("incomplete") && !fn.yes("method") && !fn.yes("native_only"),
             "unsupported function");
        auto &u = get(g.units, std::string(unit(id)).c_str());
        auto &bits = get(u, "integer_bits");
        longBits = number(bits, "long");
        need(str(u, "mode") == "semantic" && get(u, "char_signed").IsBool() &&
                 number(bits, "char") == 8 && number(bits, "short") == 16 && number(bits, "int") == 32 &&
                 number(bits, "long long") == 64 && (longBits == 32 || longBits == 64) &&
                 number(bits, "pointer") == 64,
             "unsupported ABI or incomplete source graph");
        charSigned = get(u, "char_signed").GetBool();
        auto abi = std::string("xair-source-v1:") + std::string(str(u, "target")) + ":long" +
                   std::to_string(longBits) + (charSigned ? ":schar" : ":uchar");
        need(g.result.abi.empty() || g.result.abi == abi, "mixed ABIs");
        g.result.abi = abi;
        need(g.type(fn).find("...") == Text::npos, "variadic function");
    }
    Slot parse(Text t) const {
        if (t.substr(0, 6) == "const ")
            t.remove_prefix(6);
        need(t.find("volatile") == Text::npos && t.find("_Atomic") == Text::npos,
             "volatile or atomic storage");
        if (t.find("(*") != Text::npos || (!t.empty() && t.back() == '*'))
            return ptr();
        if (t == "_Bool" || t == "bool")
            return {"", 1, false};
        if (t == "char")
            return {"", 8, charSigned};
        bool sign = t.substr(0, 9) != "unsigned ";
        if (!sign)
            t.remove_prefix(9);
        else if (t.substr(0, 7) == "signed ")
            t.remove_prefix(7);
        if (t == "char")
            return {"", 8, sign};
        if (t == "short" || t == "short int")
            return {"", 16, sign};
        if (t == "int")
            return {"", 32, sign};
        if (t == "long" || t == "long int")
            return {"", longBits, sign};
        if (t == "long long" || t == "long long int")
            return {"", 64, sign};
        throw std::runtime_error("v1 unsupported scalar type: " + std::string(t));
    }
    Slot shape(const Node &x) const {
        if (x.op == "address" || x.op == "reference")
            return ptr();
        auto t = graph.type(x);
        auto bracket = t.find('[');
        if (bracket == Text::npos)
            return parse(t);
        need(x.kind == "object" && t.back() == ']', "nonlocal or multidimensional array");
        Slot s = parse(t.substr(0, bracket));
        auto first = t.data() + bracket + 1, last = t.data() + t.size() - 1;
        auto parsed = std::from_chars(first, last, s.count);
        need(parsed.ec == std::errc{} && parsed.ptr == last && s.count != none && s.count && !s.pointer,
             "unsupported array");
        return s;
    }
    Id slot(Slot s) {
        auto i = indexOf(f.slots.size());
        if (s.name.empty())
            s.name = "$" + std::to_string(i);
        f.slots.push_back(std::move(s));
        return i;
    }
    Id value(Text id) const {
        auto i = slots.find(id);
        need(i != slots.end(), "nonlocal operand " + std::string(id));
        return i->second;
    }
    Inst &emit(Op op, Id dst = none, Id a = none, Id b = none) {
        auto &x = f.code.emplace_back();
        x.op = op;
        x.dst = dst;
        x.a = a;
        x.b = b;
        return x;
    }
    Id decay(Id a) {
        if (!arrays.count(a))
            return a;
        Id address = slot(ptr());
        emit(Op::address, address, a);
        return address;
    }
    Id convert(Id a, Slot s) {
        a = decay(a);
        if (same(f.slots.at(a), s))
            return a;
        need(!s.pointer && !f.slots[a].pointer && s.count == 1 && f.slots[a].count == 1,
             "unsupported conversion");
        s.name.clear();
        Id out = slot(s);
        emit(Op::cast, out, a);
        return out;
    }
    void assign(Id dst, Id src) {
        need(f.slots[dst].count == 1, "array assignment");
        emit(Op::copy, dst, convert(src, f.slots[dst]));
    }
    std::vector<Id> inputs(const Node &x, Text kind) {
        std::vector<std::pair<Id, Id>> indexed;
        for (auto e : x.in)
            if (str(*e, "kind") == kind)
                indexed.emplace_back(number(*e, "index"), value(str(*e, "src")));
        std::sort(indexed.begin(), indexed.end());
        std::vector<Id> args;
        for (auto [index, arg] : indexed) {
            need(index == args.size() || (index == none && indexed.size() == 1),
                 "missing or duplicate argument");
            args.push_back(kind == "argument" ? decay(arg) : arg);
        }
        return args;
    }
    void declare(const Node &x) {
        need(!x.yes("incomplete") && (x.attr("status") != "unresolved" ||
                                      (x.kind == "call" && x.attr("dispatch") == "indirect")),
             "unresolved operation " + std::string(x.id));
        if (x.kind == "object") {
            need(x.attr("storage") == "stack", "unsupported storage");
            for (auto e : x.in)
                if (str(*e, "kind") == "flow" && get(*e, "initializer").IsTrue()) {
                    auto at = str(*e, "after");
                    if (at.empty())
                        at = str(*e, "block");
                    init[at].push_back({x.id, str(*e, "src")});
                }
        }
        if (x.op == "return" || x.op == "end_scope" || x.op == "begin_scope" ||
            (x.kind == "call" && graph.type(x) == "void"))
            return;
        Slot s = shape(x);
        if (x.kind == "object" || x.kind == "parameter")
            s.name = x.attr("name");
        need(slots.emplace(x.id, slot(s)).second, "duplicate slot");
        if (x.kind == "object" && graph.type(x).find('[') != Text::npos)
            arrays.insert(value(x.id));
    }

    // Clang gives the declared lvalue type to ++ and compound updates.
    // Promote for the arithmetic first and truncate only on assignment.
    void update(const Node &x, Id dst, std::vector<Id> args, Op op) {
        bool inc = x.op == "++" || x.op == "--";
        need(args.size() == (inc ? 1u : 2u), "update arity");
        Id lhs = args[0];
        auto &decl = graph.node(x.unique("flow", false));
        need((decl.kind == "object" || decl.kind == "parameter") && value(decl.id) == lhs,
             "unsupported indirect update");
        Slot type = f.slots[lhs];
        need(!type.pointer && type.count == 1 && type.bits != 1, "unsupported update");
        if (x.yes("postfix"))
            assign(dst, lhs);
        if (type.bits < 32)
            type = {"", 32, true};
        Id left = convert(lhs, type), right;
        type.name.clear();
        if (inc) {
            right = slot(type);
            emit(Op::constant, right).imm = 1;
        } else {
            right = args[1];
            auto rhs = f.slots[right];
            need(!rhs.pointer && rhs.count == 1, "noninteger operand");
            if (rhs.bits < 32) {
                right = convert(right, {"", 32, true});
                rhs = f.slots[right];
            }
            if (op != Op::shl && op != Op::shr) {
                if (rhs.bits > type.bits || (rhs.bits == type.bits && !rhs.sign))
                    type = rhs;
                left = convert(left, type);
                right = convert(right, type);
            }
        }
        type.name.clear();
        Id v = slot(type);
        emit(op, v, left, right);
        assign(lhs, v);
        if (!x.yes("postfix"))
            assign(dst, lhs);
    }

    Id address(const Node &x, Id base, const Slot &element) {
        Id addr = base;
        auto index = x.unique("index", true, true);
        need(x.attr("ast") != "ArraySubscriptExpr" || !index.empty(), "missing subscript");
        if (!f.slots[base].pointer) {
            need(!x.yes("indirect") || !index.empty(), "invalid indirect access");
            addr = slot(ptr());
            emit(Op::address, addr, base);
        } else if (!x.yes("indirect")) {
            addr = slot(ptr());
            emit(Op::address, addr, base);
        }
        if (!index.empty()) {
            Id sub = value(index);
            need(!f.slots[sub].pointer && f.slots[sub].count == 1, "invalid index");
            Id offset = slot(ptr());
            emit(Op::offset, offset, addr, sub).imm = (element.bits + 7) / 8;
            addr = offset;
        }
        return addr;
    }
    void memory(const Node &x, Id dst) {
        if (x.op == "address") {
            Id base = value(x.unique("flow", true));
            auto element = parse(graph.type(x));
            emit(Op::copy, dst, address(x, base, element));
        } else if (x.op == "load") {
            Id base = value(x.unique("read", true));
            if (!x.yes("indirect"))
                assign(dst, base);
            else {
                auto element = f.slots[dst];
                emit(Op::load, dst, address(x, base, element));
            }
        } else {
            Id base = value(x.unique("write", true)), src = value(x.unique("flow", true));
            assign(dst, src);
            if (!x.yes("indirect"))
                assign(base, dst);
            else {
                auto element = f.slots[dst];
                emit(Op::store, none, address(x, base, element), dst);
            }
        }
    }
    void operation(const Node &x) {
        if (x.kind == "object") {
            emit(Op::begin, none, value(x.id));
            return;
        }
        if (x.op == "end_scope" || x.op == "begin_scope") {
            // The normalized exporter orders ReturnStmt cleanup markers
            // before the return operand. That operand is evaluated while
            // the local is live. Frame teardown handles its final lifetime.
            if (x.op == "end_scope") {
                auto local = value(x.unique("lifetime_end", true));
                if (x.attr("ast") == "ReturnStmt")
                    emit(Op::nop);
                else
                    emit(Op::end, none, local);
            } else
                emit(Op::begin, none, value(x.unique("lifetime_start", true)));
            return;
        }
        if (x.op == "return") {
            Text ret = graph.type(fn);
            ret = ret.substr(0, ret.find('('));
            while (!ret.empty() && ret.back() == ' ')
                ret.remove_suffix(1);
            Text retVal = x.unique("return", true, true);
            if (ret == "void") {
                need(retVal.empty(), "void return operand");
                emit(Op::ret);
            } else {
                need(!retVal.empty(), "missing return operand");
                emit(Op::ret, none, convert(value(retVal), parse(ret)));
            }
            return;
        }
        if (x.kind == "call") {
            need(x.unique("receiver", true, true).empty(), "method dispatch");
            auto args = inputs(x, "argument");
            Id dst = graph.type(x) == "void" ? none : value(x.id);
            if (x.attr("dispatch") == "direct") {
                auto &call = emit(Op::call, dst);
                call.name = graph.demand(x);
                call.args = std::move(args);
            } else {
                need(x.attr("dispatch") == "indirect", "unmodeled dispatch");
                Id callee = value(x.unique("callee", true));
                need(f.slots[callee].pointer, "non-pointer callee");
                emit(Op::indirect, dst, callee).args = std::move(args);
            }
            return;
        }
        Id dst = value(x.id);
        if (x.kind == "constant" || x.op == "offsetof" || x.op == "value_init") {
            auto &v = get(*x.json, "value");
            need(v.IsUint64() || v.IsInt64() || v.IsBool() || x.op == "value_init", "unknown literal");
            emit(Op::constant, dst).imm = v.IsUint64()  ? v.GetUint64()
                                          : v.IsInt64() ? static_cast<Word>(v.GetInt64())
                                          : v.IsTrue()  ? 1u
                                                        : 0u;
            return;
        }
        need(x.kind == "operation", "unexpected node in block");
        if (x.op == "load" || x.op == "store" || x.op == "address") {
            memory(x, dst);
            return;
        }
        if (x.op == "reference") {
            emit(Op::function, dst).name = graph.demand(x);
            return;
        }
        if (x.op == "select" || x.op == "&&" || x.op == "||") {
            emit(Op::nop);
            return;
        }
        auto args = inputs(x, "flow");
        if (x.op == "++" || x.op == "--") {
            update(x, dst, args, x.op == "++" ? Op::add : Op::sub);
            return;
        }
        if (args.size() == 1) {
            auto a = args[0];
            if (x.op == "IntegralCast" || x.op == "NoOp" || x.op == "IntegralToBoolean" || x.op == "+")
                assign(dst, a);
            else if (x.op == "BitCast" && f.slots[dst].pointer)
                assign(dst, a);
            else if (x.op == "PointerToBoolean") {
                auto tmp = slot({"", 1, false});
                emit(Op::lnot, tmp, decay(a));
                emit(Op::lnot, dst, tmp);
            } else if (x.op == "NullToPointer")
                emit(Op::constant, dst).imm = 0;
            else if (x.op == "!")
                emit(Op::lnot, dst, a);
            else if (x.op == "-")
                emit(Op::neg, dst, a);
            else if (x.op == "~")
                emit(Op::bnot, dst, a);
            else
                throw std::runtime_error("v1 unsupported unary " + std::string(x.op));
            return;
        }
        static const std::map<Text, Op> binary{
            {"+", Op::add}, {"-", Op::sub},  {"*", Op::mul},  {"/", Op::div},
            {"%", Op::rem}, {"<<", Op::shl}, {">>", Op::shr}, {"&", Op::band},
            {"|", Op::bor}, {"^", Op::bxor}, {"==", Op::eq},  {"!=", Op::ne},
            {"<", Op::lt},  {"<=", Op::le},  {">", Op::gt},   {">=", Op::ge}};
        bool compound = x.attr("ast") == "CompoundAssignOperator";
        auto op = binary.find(compound ? x.op.substr(0, x.op.size() - 1) : x.op);
        need(args.size() == 2 && op != binary.end(), "unsupported binary " + std::string(x.op));
        if (compound) {
            update(x, dst, args, op->second);
            return;
        }
        args[0] = decay(args[0]);
        args[1] = decay(args[1]);
        auto &a = f.slots[args[0]], &b = f.slots[args[1]];
        if (a.pointer && b.pointer && (op->second == Op::eq || op->second == Op::ne)) {
            emit(op->second, dst, args[0], args[1]);
            return;
        }
        need(!a.pointer && !b.pointer && a.count == 1 && b.count == 1 &&
                 (same(a, b) || op->second == Op::shl || op->second == Op::shr),
             "unsupported binary operands");
        emit(op->second, dst, args[0], args[1]);
    }
    void initializers(Text position) {
        auto i = init.find(position);
        if (i == init.end())
            return;
        for (auto [dst, src] : i->second)
            assign(value(dst), value(src));
        init.erase(i);
    }

    void merge(Text from, Text to) {
        auto it = joins.find(to);
        if (it == joins.end())
            return;
        for (Text id : it->second) {
            auto &x = graph.node(id);
            Text src;
            for (auto e : x.in)
                if (str(*e, "kind") == "flow" && str(*e, "predecessor") == from) {
                    need(src.empty(), "ambiguous join");
                    src = str(*e, "src");
                }
            need(!src.empty(), "missing join predecessor");
            if (x.op == "select")
                assign(value(id), value(src));
            else {
                Id tmp = slot({"", 1, false});
                emit(Op::lnot, tmp, value(src));
                emit(Op::lnot, value(id), tmp);
            }
        }
    }
    void block(Text id) {
        const auto &b = graph.node(id);
        Text next = b.unique("next", false, true);
        Text yes = b.unique("true", false, true), no = b.unique("false", false, true);
        Id pc = indexOf(f.code.size());
        need(targets.emplace(id, pc).second, "duplicate block");
        emit(Op::nop).label = id;
        initializers(id);
        bool returns = false;
        for (auto e : b.out) {
            auto kind = str(*e, "kind");
            if (kind == "next" || kind == "true" || kind == "false")
                continue;
            need(kind == "contains" && !returns, "unsupported control flow");
            const auto &x = graph.node(str(*e, "dst"));
            operation(x);
            f.code.back().label = x.id;
            initializers(x.id);
            returns = x.op == "return";
        }
        if (returns) {
            need(next.empty() && yes.empty() && no.empty(), "return has successors");
        } else if (!next.empty()) {
            need(yes.empty() && no.empty(), "conflicting successors");
            merge(id, next);
            fix.push_back({indexOf(f.code.size()), next, {}});
            emit(Op::nop);
        } else {
            need(!yes.empty() && !no.empty() && !joins.count(yes) && !joins.count(no),
                 "incomplete branch");
            auto guard = graph.node(yes).unique("guard", true);
            need(guard == graph.node(no).unique("guard", true), "inconsistent guards");
            for (auto target : {yes, no}) {
                for (auto e : graph.node(target).in)
                    if (str(*e, "kind") == "guard")
                        need(get(*e, "truth").IsBool() && get(*e, "truth").GetBool() == (target == yes),
                             "conflicting branch polarity");
            }
            auto condition = decay(value(guard));
            fix.push_back({indexOf(f.code.size()), yes, no});
            emit(Op::branch, none, condition);
        }
    }
    Function run() {
        std::vector<std::pair<Id, Text>> params;
        for (auto e : fn.out)
            if (str(*e, "kind") == "contains") {
                auto &x = graph.node(str(*e, "dst"));
                if (x.kind == "parameter")
                    params.emplace_back(number(*x.json, "index"), x.id);
                else if (x.kind == "block")
                    blocks.push_back(x.id);
                else
                    need(false, "unexpected function member");
            }
        std::sort(params.begin(), params.end());
        for (auto [p, id] : params) {
            need(p == f.params, "invalid parameter order");
            declare(graph.node(id));
            ++f.params;
        }
        need(!blocks.empty(), "missing entry block");
        for (auto id : blocks) {
            for (auto e : graph.node(id).out)
                if (str(*e, "kind") == "contains") {
                    const auto &x = graph.node(str(*e, "dst"));
                    declare(x);
                    if (x.op == "select" || x.op == "&&" || x.op == "||")
                        joins[id].push_back(x.id);
                }
        }
        for (auto id : blocks)
            block(id);
        need(init.empty(), "initializer outside function");
        for (auto &jump : fix) {
            f.code[jump.pc].next = targets.at(jump.yes);
            if (!jump.no.empty())
                f.code[jump.pc].alt = targets.at(jump.no);
        }
        return std::move(f);
    }
};
} // namespace

Program from_json(const std::string &path, const std::string &entry) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    need(bool(file), "cannot open source graph");
    auto size = file.tellg();
    need(size > 0 && static_cast<uint64_t>(size) < UINT32_MAX, "invalid graph size");
    std::vector<char> buffer(static_cast<size_t>(size) + 1);
    file.seekg(0);
    need(bool(file.read(buffer.data(), size)) &&
             std::find(buffer.begin(), buffer.end() - 1, '\0') == buffer.end() - 1,
         "invalid graph data");
    rapidjson::Document doc;
    doc.ParseInsitu<rapidjson::kParseIterativeFlag | rapidjson::kParseValidateEncodingFlag>(
        buffer.data());
    need(!doc.HasParseError(), "malformed JSON");
    Graph g(doc, entry);
    for (size_t i = 0; i < g.pending.size(); ++i) {
        auto f = Lower(g, g.pending[i]).run();
        auto name = f.name;
        need(g.result.functions.emplace(name, std::move(f)).second, "ambiguous function name");
    }
    // Saved exports can contain declarations from multiple translation units.
    // An exact symbol match alone does not guarantee compatible signatures.
    std::map<std::string, Id> returns;
    for (auto &[name, fn] : g.result.functions) {
        for (auto &i : fn.code)
            if (i.op == Op::ret) {
                returns.emplace(name, i.a);
                break;
            }
    }
    for (auto &[name, fn] : g.result.functions) {
        for (auto &i : fn.code)
            if (i.op == Op::call) {
                auto &callee = g.result.functions.at(i.name);
                need(i.args.size() == callee.params, "call arity mismatch in " + name);
                for (Id a = 0; a < callee.params; ++a)
                    need(same(fn.slots.at(i.args[a]), callee.slots[a]),
                         "argument type mismatch in " + name);
                auto ret = returns.find(i.name);
                if (ret != returns.end()) {
                    Id src = ret->second;
                    need((i.dst == none && src == none) ||
                             (i.dst != none && src != none &&
                              same(fn.slots.at(i.dst), callee.slots.at(src))),
                         "return type mismatch in " + name);
                }
            }
    }
    return std::move(g.result);
}
} // namespace xv
