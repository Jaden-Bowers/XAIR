#include "engine.hpp"
#include "format.hpp"
#include "contracts.hpp"
#include "numeric.hpp"
#include "recurrence.hpp"
#include <sstream>
#include <tuple>
namespace xv {
namespace {
struct Cell {
    const Slot *type;
    Word id;
    std::vector<Word> elements, defined;
    bool live = true;
};
struct Frame {
    const Function *fn = nullptr;
    std::vector<Cell> cells;
};
struct Pointer {
    Word frame, object;
    Id slot;
    Word offset;
    std::string function;
    bool readOnly = false;
    std::string fieldPath{};
};
struct Hit {};
struct Machine {
    Run &r;
    Word stopAt = 0;
    std::vector<Frame> frames;
    std::vector<Pointer> pointers{{0, 0, 0, 0, {}}};
    std::vector<Id> trace;
    size_t progress = 0;
    Word serial = 0, allocated = 0;
    std::deque<Slot> backing;
    std::map<std::string, Word> constants;
    std::map<Word, std::string> globalOwners;
    std::unordered_set<Word> readonly, literals, dynamic, opaque;
    // Only enabled for a checked, read-only helper evaluated twice.
    std::pair<Word, Word> distinctLiterals{};
    std::map<Word, std::string> views;
    // Array elements use a common allocation identity and byte offsets.
    std::map<Id, const Inst *> recordArrays;
    std::unordered_set<Id> separateRecords;
    std::unordered_set<Word> destroyedMutexes;
    size_t recordCount(Id slot, Word step) const {
        auto &fn = *frames.front().fn;
        auto &layout = fn.records.at(slot);
        require(step && step <= UINT32_MAX && !layout.empty() && layout.begin()->first.rfind(
                    fn.slots.at(slot).type + "@" + std::to_string(step * 8) + ":", 0) == 0,
                "incompatible record stride");
        return recordArrays.at(slot)->args.size() - 1;
    }
    std::map<Word, std::map<std::string, Word>> members;
    std::map<Word, Word> immutableStride;
    std::unordered_set<Word> rawAccess;
    unsigned attempts = 0;
    Word failures = 0;
    Word storage(Slot type, bool initialized) {
        auto size = type.count;
        require(size && size <= 4096 && allocated + 16 * size + sizeof(Cell) <= 16 * 1024 * 1024 &&
                    backing.size() < 4096,
                "storage budget");
        allocated += 16 * size + sizeof(Cell);
        backing.push_back(std::move(type));
        auto &cells = frames.front().cells;
        auto id = Id(cells.size());
        cells.push_back({&backing.back(), ++serial, std::vector<Word>(size),
                         std::vector<Word>(size, initialized ? mask(backing.back().bits) : 0)});
        return ptr({0, serial, id, 0, {}});
    }
    Word recordStorage(const std::string &name, const std::string &type) {
        auto &token = constants[name];
        if (!token) {
            token = storage({"", 8, false, 1, false, false, type}, false);
            opaque.insert(pointers.at(token).object);
            globalOwners.emplace(pointers.at(token).object, name);
        }
        return token;
    }
    Word stateStorage(const std::string &name, Slot type) {
        auto token = storage(type, true);
        auto &entry = r.s.fn;
        for (Id i = 0; i < type.count; ++i) {
            auto key = stateElement(name, type.count, i);
            Id j = 0;
            while (j < entry.params && entry.slots[j].name != key)
                ++j;
            require(j < entry.params, "missing global input");
            auto initial = read(frames.front().cells.at(j));
            if (type.pointer && initial && type.type.rfind("@callback-zero:", 0) == 0 &&
                r.s.program.abi.find(":global-callback-zero-v1") != std::string::npos) {
                // Same typed zero-returning function as heap selector 1.
                // This is a concrete global input, never an external binding.
                auto name = initial == 1 ? type.type + "#1"
                                         : r.s.program.callbackBodies.at(type.type).at(initial - 2);
                initial = ptr({0, 0, 0, 0, name});
            } else if (type.pointer && initial) {
                auto link = r.s.program.stateLinks.find(key);
                require(link != r.s.program.stateLinks.end(), "unbound nonnull global pointer");
                initial = recordStorage(link->second.first, link->second.second);
            }
            // Creating a target can reallocate the frame's cells.
            auto &cell = deref(pointers.at(token));
            cell.elements[i] = initial;
            if (r.guide) {
                if (type.count == 1)
                    nullSource[cell.id] = j;
                else
                    elementSources[{cell.id, i * stride(type)}] = j;
            }
        }
        if (r.goal.effect != Effect::none)
            watched.insert(pointers.at(token).slot);
        return token;
    }
    Word data(const Inst &op, const Slot &dst) {
        if (auto it = constants.find(op.name); it != constants.end())
            return it->second;
        auto words = constantWords(op);
        auto token =
            storage({"", unsigned(op.imm), false, Id(words.size()), false,
                     dst.type == "float" || dst.type == "double", dst.type}, true);
        auto &c = deref(pointers.at(token));
        c.elements = std::move(words);
        if (op.name.rfind("@global:", 0) != 0)
            readonly.insert(c.id);
        else if (r.goal.effect != Effect::none)
            watched.insert(pointers.at(token).slot);
        if (op.name.rfind("@literal:", 0) == 0)
            literals.insert(c.id);
        constants[op.name] = token;
        return token;
    }
    std::unordered_set<Id> watched;
    std::unordered_set<Id> owned;
    std::unordered_map<Word, Id> nullSource;
    std::map<std::pair<Word, Word>, Id> elementSources;
    bool released = false;
    std::map<Id, std::vector<Word>> before;
    void watch(const Function &fn, const Inst &choice) {
        if (r.goal.effect == Effect::none)
            return;
        for (auto j : choice.args) {
            if (r.goal.effect == Effect::released && !(choice.imm & 3))
                owned.insert(j);
            auto record = fn.records.find(j);
            if (record == fn.records.end())
                watched.insert(j);
            else
                for (auto &[key, id] : record->second)
                    watched.insert(id);
        }
    }
    bool effectHolds() {
        bool hit = r.goal.effect == Effect::written && !before.empty();
        if (r.goal.effect == Effect::released)
            hit = released;
        if (r.goal.effect == Effect::changed)
            for (auto &[id, old] : before) {
                auto &cell = frames.front().cells.at(id);
                require(cell.live, "final contents of released storage");
                if (!cell.type->pointer) {
                    hit |= cell.elements != old;
                    continue;
                }
                for (size_t i = 0; i < old.size(); ++i) {
                    require(cell.defined.at(i) == mask(cell.type->bits), "undefined pointer element");
                    auto a = old[i], b = cell.elements.at(i);
                    auto &p = pointers.at(a), &q = pointers.at(b);
                    if (a && p.function.empty())
                        deref(p);
                    if (b && q.function.empty())
                        deref(q);
                    hit |= p.object != q.object || p.offset != q.offset || p.function != q.function;
                }
            }
        return (hit == r.goal.test.value) == (r.goal.test.cmp == Cmp::eq);
    }
    explicit Machine(Run &run) : r(run) {}
    Word ptr(Pointer p) {
        require(pointers.size() < 65536, "pointer budget");
        pointers.push_back(std::move(p));
        return pointers.size() - 1;
    }
    Cell &deref(const Pointer &p, bool memberAccess = false) {
        require(memberAccess || p.fieldPath.empty(), "unsupported nested record access");
        require(p.function.empty(), "function pointer used as data");
        require(p.object, "null pointer access");
        require(p.frame < frames.size(), "expired pointer frame");
        auto &c = frames.at(p.frame).cells.at(p.slot);
        require(c.live && c.id == p.object, "expired object");
        return c;
    }
    static size_t stride(const Slot &s) { return (s.bits + 7) / 8; }
    static Word read(Cell &c) {
        require(c.live && c.type->count == 1 && c.defined[0] == mask(c.type->bits),
                "uninitialized or expired value");
        return c.elements[0];
    }
    static void write(Cell &c, Word x) {
        require(c.live && c.type->count == 1, "invalid destination");
        auto m = mask(c.type->bits);
        c.elements[0] = x & m;
        c.defined[0] = m;
    }
    Word access(Word token, const Slot &type, bool store, Word value = 0) {
        auto p = pointers.at(token);
        if (!p.fieldPath.empty() && immutableStride.count(p.object)) {
            auto row = immutableStride.at(p.object);
            auto column = pointers.at(members.at(p.object).at(p.fieldPath));
            auto &data = deref(column);
            require(!store && p.offset % row == 0 &&
                        p.offset / row < data.elements.size() &&
                        type.bits == data.type->bits && type.pointer == data.type->pointer &&
                        !type.fp && type.count == 1, "unsupported constant field access");
            return data.elements.at(p.offset / row);
        }
        auto &c = deref(p);
        require(!opaque.count(c.id), "opaque global access");
        require(!store || (!p.readOnly && !readonly.count(c.id)), "write to read-only storage");
        if (dynamic.count(c.id)) {
            require(!members.count(c.id), "byte access to allocated record");
            rawAccess.insert(c.id);
            auto width = stride(type);
            require(!type.pointer && type.count == 1 && type.bits % 8 == 0 && p.offset % width == 0 &&
                        p.offset + width <= c.elements.size(),
                    "unsupported allocation access");
            Word out = 0;
            for (size_t k = 0; k < width; ++k) {
                auto j = p.offset + k;
                if (store) {
                    c.elements[j] = (value >> (k * 8)) & 255;
                    c.defined[j] = 255;
                }
                require(c.defined[j] == 255, "uninitialized allocated byte");
                out |= c.elements[j] << (k * 8);
            }
            return out;
        }
        require(!frames.at(p.frame).fn->records.count(p.slot), "whole record memory view");
        auto bytes = stride(*c.type);
        auto index = p.offset / bytes;
        auto sub = p.offset % bytes;
        require(index < c.type->count && type.count == 1, "outside object");
        bool byte = type.bits == 8 && !type.pointer && !c.type->pointer && c.type->bits % 8 == 0;
        require(byte || (!sub && type.bits == c.type->bits && type.pointer == c.type->pointer),
                "unsupported memory view");
        auto shift = unsigned(sub * 8);
        Word m = mask(type.bits) << shift;
        if (store) {
            if (p.frame == 0 && watched.count(p.slot) && c.type->count > 128 &&
                c.type->bits == 8 && r.goal.effect == Effect::changed)
                require(c.defined[index] == mask(c.type->bits), "unknown initial caller byte");
            if (p.frame == 0 && watched.count(p.slot))
                before.try_emplace(p.slot, c.elements);
            c.elements[index] = (c.elements[index] & ~m) | ((value << shift) & m);
            c.defined[index] |= m;
        }
        require((c.defined[index] & m) == m, "uninitialized memory");
        return (c.elements[index] & m) >> shift;
    }
    bool holds(const Predicate &q, Cell &cell) {
        if (cell.type->pointer) {
            auto token = read(cell);
            bool equal = !token && !q.value;
            if (token) {
                auto &p = pointers.at(token);
                if (p.function.empty()) {
                    deref(p);
                    equal = p.frame == 0 && Word(p.slot) + 1 == q.value;
                }
            }
            return q.cmp == Cmp::eq ? equal : !equal;
        }
        if (cell.type->fp)
            return fpCompare(q.cmp, decode(read(cell), *cell.type), decode(q.value, *cell.type));
        auto a = number(read(cell), *cell.type), b = number(q.value, *cell.type);
        switch (q.cmp) {
        case Cmp::eq:
            return a == b;
        case Cmp::ne:
            return a != b;
        case Cmp::lt:
            return a < b;
        case Cmp::le:
            return a <= b;
        case Cmp::gt:
            return a > b;
        case Cmp::ge:
            return a >= b;
        }
        throw std::runtime_error("invalid comparison");
    }
    Word calculate(const Inst &i, Frame &f) {
        auto &d = *f.cells.at(i.dst).type;
        auto &l = f.cells.at(i.a);
        auto &s = *l.type;
        auto x = read(l);
        if (s.fp || d.fp) {
            if (i.b != none)
                require(f.cells.at(i.b).type->fp && f.cells.at(i.b).type->bits == s.bits,
                        "mixed floating operands");
            return fpEval(i.op, x, s, d, i.b == none ? 0 : read(f.cells.at(i.b)));
        }
        auto a = number(x, s);
        if (i.op == Op::cast || i.op == Op::copy) {
            if (d.bits == 1)
                return x != 0;
            require(d.pointer == s.pointer || x == 0, "pointer conversion");
            return Word(a);
        }
        if (i.op == Op::lnot)
            return !x;
        auto checked = [&](__int128 v) {
            if (d.sign) {
                __int128 lim = __int128(1) << (d.bits - 1);
                require(v >= -lim && v < lim, "signed overflow");
            }
            return Word(v);
        };
        if (i.op == Op::neg) {
            require(!s.pointer, "pointer negation");
            return checked(-a);
        }
        if (i.op == Op::bnot) {
            require(!s.pointer, "pointer complement");
            return ~x;
        }
        auto &right = f.cells.at(i.b);
        auto y = read(right);
        auto b = number(y, *right.type);
        if (s.pointer || right.type->pointer) {
            require((i.op == Op::eq || i.op == Op::ne) && (s.pointer || !x) &&
                        (right.type->pointer || !y),
                    "unsupported pointer comparison");
            auto &p = pointers.at(x);
            auto &q = pointers.at(y);
            if (x && p.function.empty())
                deref(p, true);
            if (y && q.function.empty())
                deref(q, true);
            auto record = [&](const Pointer &v) {
                return globalOwners.count(v.object) || frames.at(v.frame).fn->records.count(v.slot);
            };
            // Two distinct live record roots have disjoint subobjects.
            // A parent and its first member can have the same address.
            require(!x || !y || p.fieldPath == q.fieldPath ||
                        (p.object != q.object && record(p) && record(q)),
                    "ambiguous subobject identity");
            if (x && y && p.object != q.object && literals.count(p.object) &&
                literals.count(q.object)) {
                // Compilers may merge identical literals or their suffixes.
                // A differing byte in the common range rules out equality.
                auto &left = deref(p).elements;
                auto &right = deref(q).elements;
                auto pair = std::make_pair(std::min(p.object, q.object), std::max(p.object, q.object));
                require(!p.offset && !q.offset &&
                        (pair == distinctLiterals ||
                         !std::equal(left.begin(), left.begin() + std::min(left.size(), right.size()),
                                     right.begin())), "unspecified literal pooling");
            }
            if (x && y && p.object != q.object)
                require(!p.offset && !q.offset &&
                            ((!p.function.empty() && !q.function.empty()) ||
                             (p.function.empty() && q.function.empty() &&
                              record(p) == record(q))),
                        "ambiguous adjacent objects");
            bool equal = p.object == q.object && p.offset == q.offset && p.function == q.function;
            return equal == (i.op == Op::eq);
        }
        switch (i.op) {
        case Op::add:
            return checked(a + b);
        case Op::sub:
            return checked(a - b);
        case Op::mul:
            return d.sign ? checked(a * b) : x * y;
        case Op::div:
        case Op::rem:
            require(b != 0, "division by zero");
            require(!s.sign || a != -(__int128(1) << (s.bits - 1)) || b != -1,
                    "signed division overflow");
            return Word(i.op == Op::div ? a / b : a % b);
        case Op::shl:
        case Op::shr:
            require(b >= 0 && b < s.bits, "invalid shift");
            if (i.op == Op::shr)
                return Word(a >> unsigned(b));
            require(a >= 0, "negative left shift");
            return checked(a << unsigned(b));
        case Op::band:
            return x & y;
        case Op::bor:
            return x | y;
        case Op::bxor:
            return x ^ y;
        case Op::eq:
            return a == b;
        case Op::ne:
            return a != b;
        case Op::lt:
            return a < b;
        case Op::le:
            return a <= b;
        case Op::gt:
            return a > b;
        case Op::ge:
            return a >= b;
        default:
            throw std::runtime_error("unsupported operation");
        }
    }
    Word allocation(const std::string &name, const std::vector<Word> &args) {
        auto old = (name == "@free" || name == "@realloc") ? args.at(0) : 0;
        bool transferred = false, record = false;
        if (old) {
            auto &p = pointers.at(old);
            require(!p.readOnly, "release through read-only view");
            auto &block = deref(p);
            require(!p.offset, "interior allocation pointer");
            transferred = p.frame == 0 && owned.count(p.slot);
            require(p.frame || !recordArrays.count(p.slot), "array ownership unsupported");
            if (transferred && r.s.program.abi.find(":member-alias(") != std::string::npos)
                for (auto &[owner, fields] : r.s.fn.records)
                    for (auto &[key, field] : fields)
                        require(field != p.slot, "release of record member");
            if (!transferred && !p.frame && !dynamic.count(block.id)) {
                for (const auto &choice : r.s.fn.code) {
                    if (choice.op != Op::choose || (choice.imm & 3) || choice.a >= r.goal.inputs.size())
                        continue;
                    if (Word factor = choice.imm >> 2) {
                        // A packed member cannot be an owned root. Suggest
                        // clearing this digit while retaining all its peers.
                        Word raw = read(frames.front().cells.at(choice.a));
                        Word selected = (raw / factor) % (choice.args.size() + 1);
                        if (r.guide && selected && choice.args[selected - 1] == p.slot &&
                            r.hints.size() < 64)
                            r.hints.emplace_back(choice.dst, 0);
                        continue;
                    }
                    const auto &name = r.s.fn.slots.at(choice.a).name;
                    if (name.size() <= 4 ||
                        name.compare(name.size() - 4, 4, ".ref") != 0)
                        continue;
                    auto selected = read(frames.front().cells.at(choice.a));
                    if (selected && selected <= choice.args.size() && choice.args[selected - 1] == p.slot) {
                        r.candidates.insert(name.substr(0, name.size() - 4));
                        // An optional input may legitimately be null. Retry
                        // the whole call with that selector cleared, without
                        // assigning ownership to the rejected address.
                        if (r.guide && r.hints.size() < 64 && !r.goal.inputs[choice.a].lo)
                            r.hints.emplace_back(choice.a, 0);
                    }
                }
            }
            require(transferred || dynamic.count(block.id), "allocation ownership not established");
            record = transferred ? frames.front().fn->records.count(p.slot) : members.count(block.id);
            if (name == "@free" && transferred) {
                deref(p).live = false;
                auto &root = frames.front();
                if (auto it = root.fn->records.find(p.slot); it != root.fn->records.end())
                    for (auto &[key, id] : it->second)
                        root.cells.at(id).live = false;
                released = true;
                return 0;
            }
            require(record || (!block.type->pointer && block.type->bits % 8 == 0),
                    "unsupported allocation element");
        }
        if (name == "@free") {
            if (old) {
                auto id = pointers.at(old).object;
                if (members.count(id))
                    for (auto &[key, token] : members.at(id))
                        deref(pointers.at(token)).live = false;
                deref(pointers.at(old)).live = false;
            }
            return 0;
        }
        require(attempts < 32, "allocation decision budget");
        bool fail = (failures >> attempts++) & 1;
        require(!args.empty(), "missing allocation length");
        Word size = args.back();
        if (name == "@calloc") {
            if (size && args.at(0) > UINT64_MAX / size)
                return 0;
            size *= args.at(0);
        }
        require(size != 0, "zero-size allocation");
        if (fail)
            return 0;
        require(size <= 4096, "allocation size budget");
        auto token = storage({"", 8, false, Id(size), false, false, "unsigned char"},
                             name == "@calloc" || name == "@zero");
        auto &cell = deref(pointers.at(token));
        dynamic.insert(cell.id);
        if (old) {
            auto &prior = deref(pointers.at(old));
            rawAccess.insert(cell.id);
            if (record) {
                // Record fields lack byte offsets. Keep preserved bytes
                // undefined until overwritten. Failure left all aliases live.
                if (transferred) {
                    auto &root = frames.front();
                    for (auto &[key, id] : root.fn->records.at(pointers.at(old).slot))
                        root.cells.at(id).live = false;
                } else {
                    for (auto &[key, member] : members.at(prior.id))
                        deref(pointers.at(member)).live = false;
                }
                prior.live = false;
                released |= transferred;
                return token;
            }
            auto width = stride(*prior.type);
            auto n = std::min(prior.elements.size() * width, cell.elements.size());
            for (size_t j = 0; j < n; ++j) {
                auto shift = (j % width) * 8;
                cell.elements[j] = (prior.elements[j / width] >> shift) & 255;
                cell.defined[j] = (prior.defined[j / width] >> shift) & 255;
            }
            prior.live = false;
            released |= transferred;
        }
        if (name == "@dup" && args.at(0))
            builtin("@memcpy", {token, args.at(0), size});
        return token;
    }
    Word builtin(const std::string &name, const std::vector<Word> &args) {
        if (name == "@free" || name == "@malloc" || name == "@realloc" || name == "@calloc" ||
            name == "@dup" || name == "@zero")
            return allocation(name, args);
        auto dst = args.at(0);
        auto p = pointers.at(dst);
        auto capacity = [&](const Pointer &ptr) {
            auto &cell = deref(ptr);
            // No representation bytes are accessed for an empty move.
            // Record-array offsets were validated at pointer creation,
            // including a live, non-null one-past source or destination.
            if (name == "@memmove" && args.at(2) == 0 &&
                !ptr.frame && recordArrays.count(ptr.slot))
                return Word(0);
            // Transfer object representations, never convert a floating
            // value. Byte access checks each source byte's definedness.
            require(!cell.type->pointer && (!cell.type->fp || transferContract(name)) &&
                        cell.type->bits % 8 == 0 &&
                        !frames.at(ptr.frame).fn->records.count(ptr.slot),
                    "unsupported byte storage");
            Word size = stride(*cell.type) * cell.type->count;
            require(ptr.offset <= size, "invalid byte offset");
            return size - ptr.offset;
        };
        auto room = capacity(p);
        Slot byte{"", 8};
        if (name == "@strchr" || name == "@strrchr") {
            Word found = 0;
            for (Word j = 0; j < room; ++j, ++p.offset) {
                auto token = ptr(p);
                auto ch = access(token, byte, false);
                if (ch == (args.at(1) & 255) && (!found || name == "@strrchr"))
                    found = token;
                if (!ch)
                    return found;
            }
            throw std::runtime_error("unterminated string search");
        }
        if (name == "@strcat" || name == "@strncpy") {
            auto src = pointers.at(args.at(1));
            require(src.object != p.object, "overlapping string objects");
            if (name == "@strcat") {
                p.offset += builtin("@strlen", {dst});
                builtin("@strcpy", {ptr(p), args[1]});
                return dst;
            }
            auto n = args.at(2);
            auto readable = capacity(src);
            require(n <= room && n <= 4096, "strncpy bounds");
            bool padding = false;
            for (Word j = 0; j < n; ++j, ++p.offset) {
                Word ch = 0;
                if (!padding) {
                    require(j < readable, "strncpy source bounds");
                    ch = access(ptr(src), byte, false);
                    ++src.offset;
                    padding = !ch;
                }
                access(ptr(p), byte, true, ch);
            }
            return dst;
        }
        if (name == "@memchr") {
            require(args.at(2) <= room, "memchr bounds");
            for (Word j = 0; j < args[2]; ++j, ++p.offset) {
                auto token = ptr(p);
                if (access(token, byte, false) == (args.at(1) & 255))
                    return token;
            }
            return 0;
        }
        if (name == "@strcpy") {
            auto len = builtin("@strlen", {args.at(1)});
            return builtin("@memcpy", {dst, args[1], len + 1});
        }
        if (name == "@memcmp" || name == "@strcmp" || name == "@strncmp") {
            auto q = pointers.at(args.at(1));
            auto limit = name == "@strcmp" ? Word(65536) : args.at(2);
            auto available = std::min(room, capacity(q));
            if (name == "@memcmp")
                require(limit <= available, "memcmp bounds");
            for (Word k = 0; k < limit; ++k, ++p.offset, ++q.offset) {
                require(k < available, "unterminated comparison");
                auto a = access(ptr(p), byte, false), b = access(ptr(q), byte, false);
                if (a != b)
                    return a < b ? ~Word(0) : 1;
                if (!a && name != "@memcmp")
                    return 0;
            }
            return 0;
        }
        if (name == "@strlen") {
            for (Word j = 0; j < room; ++j, ++p.offset)
                if (!access(ptr(p), byte, false))
                    return j;
            throw std::runtime_error("unterminated string");
        }
        Word n = args.at(2);
        auto contract = transferContract(name);
        require(contract && args.size() == 3, "unknown memory contract");
        require(n <= room && n <= 4096, "memory builtin length");
        std::vector<Word> bytes;
        if (contract->fill)
            bytes.assign(n, args.at(1) & 255);
        else {
            auto from = pointers.at(args.at(1));
            require(n <= capacity(from), "memory source bounds");
            require(contract->allows(n, room, capacity(from), from.object == p.object, p.offset,
                                     from.offset),
                    "overlapping memcpy");
            for (Word j = 0; j < n; ++j, ++from.offset)
                bytes.push_back(access(ptr(from), byte, false));
        }
        for (auto x : bytes) {
            access(ptr(p), byte, true, x);
            ++p.offset;
        }
        return dst;
    }
    Word call(const Function &fn, const std::vector<Word> &args,
              const std::vector<Id> &origins = {}) {
        require(args.size() == fn.params && frames.size() < 128, "call signature or depth limit");
        bool root = frames.empty();
        if (!root && args.size() == 2 && args[1] > 32) {
            if (auto folded = memoryRecurrence(fn)) {
                ++r.result.summaries;
                return call(*folded, args, origins);
            }
        }
        if (root && fn.params && fn.slots.at(fn.params - 1).name == "$alloc_fail")
            failures = args.back();
        auto &cache = r.s.cache;
        std::string key;
        if (!root && cache.pure.count(fn.name)) {
            if (args.size() == 1 && args.front() > 32) {
                if (auto relation = recurrence(fn)) {
                    ++r.result.summaries;
                    return relation->at(args.front());
                }
            }
            key = std::to_string(fn.name.size()) + ":" + fn.name;
            for (auto a : args)
                key += ":" + std::to_string(a);
            auto it = cache.known.find(key);
            if (it != cache.known.end()) {
                ++r.result.cache_hits;
                return it->second;
            }
        }
        Frame frame;
        frame.fn = &fn;
        Word cost = 0;
        for (auto &s : fn.slots) {
            cost += sizeof(Cell) + Word(s.count) * 16;
            require(allocated + cost <= 16 * 1024 * 1024, "frame memory budget");
            frame.cells.push_back(
                {&s, ++serial, std::vector<Word>(s.count), std::vector<Word>(s.count)});
        }
        allocated += cost;
        for (Id i = 0; i < args.size(); ++i)
            write(frame.cells[i], args[i]);
        frames.push_back(std::move(frame));
        if (root && r.guide)
            for (Id j = 0; j < args.size(); ++j)
                nullSource[frames.back().cells.at(j).id] = j;
        for (Id j = 0; j < origins.size(); ++j)
            if (origins[j] != none)
                nullSource[frames.back().cells.at(j).id] = origins[j];
        const bool tailSafe = !root && key.empty() &&
            std::none_of(fn.code.begin(), fn.code.end(), [](const Inst &i) { return i.op == Op::address; });
        Id pc = fn.entry;
        for (;;) {
            auto &f = frames.back();
            auto &op = fn.code.at(pc);
            if (stopAt && r.result.steps >= stopAt)
                throw ProbeLimit{};
            if (++r.result.steps > (r.request.max_steps ? r.request.max_steps : 1000000u))
                throw std::runtime_error("step budget");
            if ((r.result.steps & 255u) == 0)
                r.timeout();
            if (root) {
                if (trace.size() >= 65536)
                    throw std::runtime_error("trace budget");
                trace.push_back(pc);
            }
            // Greedy subsequence matching is exact for independent tests.
            // A visit cannot be both the last waypoint and the target.
            const bool ready = progress == r.waypoints.size();
            if (root && !ready) {
                const auto &w = r.waypoints[progress];
                if (w.pc == pc && holds(w.test, f.cells.at(w.test.slot)))
                    ++progress;
            }
            auto hit = [&](bool after) {
                if (root && ready && (r.goal.effect != Effect::none
                                 ? (op.op == Op::ret && after && effectHolds())
                                 : (r.goal.pc == pc && r.goal.after == after &&
                                    holds(r.goal.test, frames.back().cells.at(r.goal.test.slot)) &&
                                    std::all_of(r.conditions.begin(), r.conditions.end(),
                                                [&](const Predicate &test) {
                                                    return holds(test, frames.back().cells.at(test.slot));
                                                })))) {
                    if (r.request.trace_count &&
                        (trace.size() != r.request.trace_count ||
                         !std::equal(trace.begin(), trace.end(), r.request.trace)))
                        return;
                    throw Hit{};
                }
            };
            hit(false);
            auto get = [&](Id id) { return read(f.cells.at(id)); };
            auto origin = [&](Id id) {
                auto it = nullSource.find(f.cells.at(id).id);
                return it == nullSource.end() ? none : it->second;
            };
            auto put = [&](Word x) {
                auto &cell = f.cells.at(op.dst);
                if (cell.type->pointer || r.guide) {
                    Id source = none;
                    if (op.op == Op::choose)
                        // The destination identifies the exact packed digit.
                        // These slots follow all ordinary input parameters.
                        source = (op.imm >> 2) ? op.dst : op.a;
                    else if (op.op == Op::copy || op.op == Op::view || op.op == Op::cast)
                        source = origin(op.a);
                    else if (op.op == Op::load && !immutableStride.count(pointers.at(get(op.a)).object)) {
                        auto &ptr = pointers.at(get(op.a));
                        auto &src = deref(ptr);
                        if (src.type->count > 1) {
                            auto it = elementSources.find({src.id, ptr.offset});
                            if (it != elementSources.end())
                                source = it->second;
                        } else {
                            auto it = nullSource.find(src.id);
                            if (it != nullSource.end())
                                source = it->second;
                        }
                    }
                    if (source != none)
                        nullSource[cell.id] = source;
                    else
                        nullSource.erase(cell.id);
                }
                write(cell, x);
            };
            if ((op.op == Op::load || op.op == Op::store || op.op == Op::field ||
                 op.op == Op::offset) && !get(op.a))
                r.missing = origin(op.a);
            // Propose flips at comparisons reached in this execution. A
            // proposal may be imprecise after truncation or aliasing and is
            // always rechecked from the original entry state.
            if (r.guide && r.hints.size() < 64) {
                auto suggest = [&](Id id, Word target) {
                    auto input = origin(id);
                    if (input != none && input >= r.goal.inputs.size() && r.hints.size() < 64) {
                        r.hints.emplace_back(input, get(id) ? 0 : 1);
                        return;
                    }
                    if (input == none || input >= r.goal.inputs.size())
                        return;
                    auto &range = r.goal.inputs[input];
                    auto &type = *f.cells.at(id).type;
                    if (type.fp)
                        return;
                    Word current = get(id);
                    auto add = [&](Word value) {
                        value &= mask(r.s.fn.slots[input].bits);
                        if (value >= range.lo && value <= range.hi && r.hints.size() < 64)
                            r.hints.emplace_back(input, value);
                    };
                    if (!type.pointer && op.op >= Op::lt && op.op <= Op::ge) {
                        add(target - 1);
                        add(target + 1);
                    }
                    if (type.pointer)
                        target = current ? 0 : 1;
                    else if (target == current)
                        target = current ? 0 : 1;
                    add(target);
                };
                if (op.op == Op::band) {
                    // A flag can guard a nullable link. Toggle the masked
                    // test without destroying previously chosen flag bits.
                    auto toggle = [&](Id value, Word bits) {
                        if (!bits)
                            return;
                        Word current = get(value);
                        suggest(value, (current & bits) ? current & ~bits
                                                       : current | (bits & (Word(0) - bits)));
                    };
                    toggle(op.a, get(op.b));
                    toggle(op.b, get(op.a));
                } else if (op.op >= Op::eq && op.op <= Op::ge) {
                    suggest(op.a, get(op.b));
                    suggest(op.b, get(op.a));
                } else if (op.op == Op::branch || op.op == Op::lnot)
                    suggest(op.a, 0);
            }
            Id next = op.next == none ? pc + 1 : op.next;
            switch (op.op) {
            case Op::nop:
                break;
            case Op::constant:
                put(op.imm);
                break;
            case Op::branch:
                if (f.cells.at(op.a).type->fp ? decode(get(op.a), *f.cells.at(op.a).type).isZero()
                                              : !get(op.a))
                    next = op.alt;
                break;
            case Op::begin:
            case Op::end: {
                auto &c = f.cells.at(op.a);
                c.live = op.op == Op::begin;
                c.id = ++serial;
                std::fill(c.defined.begin(), c.defined.end(), 0);
                break;
            }
            case Op::view: {
                auto token = get(op.a);
                if (token) {
                    auto &p = pointers.at(token);
                    auto &cell = deref(p);
                    if (dynamic.count(cell.id) && !p.offset && op.name != "unsigned char" &&
                        op.name != "char") {
                        auto [it, fresh] = views.emplace(cell.id, op.name);
                        require(fresh || it->second == op.name, "conflicting allocated types");
                    }
                    // Recover an actual T* array through void*, without
                    // interpreting numeric cells or unrelated links as T*.
                    bool table = cell.type->pointer && !cell.type->type.empty() &&
                                 op.name == cell.type->type + " *" && p.offset % 8 == 0;
                    require((dynamic.count(cell.id) && !p.offset) || table ||
                                (compatibleView(*cell.type, op.name) &&
                                 (op.name == "char" || op.name == "unsigned char" ||
                                  p.offset % stride(*cell.type) == 0)),
                            "incompatible pointer recovery");
                    if (op.imm) {
                        auto view = p;
                        view.readOnly = true;
                        token = ptr(view);
                    }
                }
                put(token);
                break;
            }
            case Op::choose: {
                if (root)
                    watch(fn, op);
                auto selected = get(op.a);
                if (op.imm >> 2)
                    selected = (selected / (op.imm >> 2)) % (op.args.size() + 1);
                if (!selected) {
                    put(0);
                    break;
                }
                auto id = op.args.at(selected - 1);
                if (op.name == "@opaque-tag" && selected == op.args.size()) {
                    put(ptr({0, 0, 0, 0, "@integer-token:1"}));
                    break;
                }
                if (op.name.rfind("@callback-zero:", 0) == 0) {
                    auto &bodies = r.s.program.callbackBodies;
                    if (auto it = bodies.find(op.name); it != bodies.end()) {
                        auto base = op.args.size() - it->second.size();
                        if (selected > base) {
                            put(ptr({0, 0, 0, 0, it->second.at(selected - base - 1)}));
                            break;
                        }
                    }
                    put(ptr({0, 0, 0, 0, op.name + "#" + std::to_string(selected)}));
                    break;
                }
                if (root && op.imm == 1)
                    owned.insert(id);
                if (root && op.args.size() >= 3 && op.args.front() == op.args.back() &&
                    fn.records.count(op.args.front())) {
                    auto base = op.args.front();
                    if (selected == op.args.size()) {
                        require(!separateRecords.count(base), "conflicting record pool shapes");
                        recordArrays[base] = &op;
                    } else {
                        require(!recordArrays.count(base), "conflicting record pool shapes");
                        separateRecords.insert(base);
                    }
                }
                auto &cell = f.cells.at(id);
                require(cell.live, "expired input object");
                put(ptr({frames.size() - 1, cell.id, id, 0, {}}));
                break;
            }
            case Op::field: {
                auto p = pointers.at(get(op.a));
                if (immutableStride.count(p.object)) {
                    require(p.fieldPath.empty() && op.imm == immutableStride.at(p.object) &&
                                !(p.offset % op.imm) && p.offset < deref(p).elements.size() &&
                                members.at(p.object).count(op.name), "invalid constant record field");
                    p.fieldPath = op.name;
                    put(ptr(std::move(p)));
                    break;
                }
                if (p.offset && !p.frame && recordArrays.count(p.slot)) {
                    auto count = recordCount(p.slot, op.imm);
                    require(p.offset % op.imm == 0 && p.offset / op.imm < count,
                            "field outside record array");
                    p.slot = recordArrays.at(p.slot)->args.at(p.offset / op.imm);
                    p.object = frames.front().cells.at(p.slot).id;
                    p.offset = 0;
                }
                auto &block = deref(p, true);
                require(!p.offset, "field outside object");
                if (op.name.rfind("@sub:", 0) == 0) {
                    require(!dynamic.count(p.object) && (globalOwners.count(p.object) ||
                            frames.at(p.frame).fn->records.count(p.slot)), "unknown nested owner");
                    p.fieldPath += op.name.substr(5);
                    require(p.fieldPath.size() <= 4096, "nested path budget");
                    put(ptr(std::move(p)));
                    break;
                }
                auto key = p.fieldPath + op.name;
                if (auto g = globalOwners.find(p.object); g != globalOwners.end()) {
                    auto &layout = r.s.program.stateFields.at(g->second);
                    auto &field = layout.at(key);
                    auto &token = members[p.object][key];
                    if (!token)
                        token = stateStorage(stateMember(g->second, field), field);
                    if (p.readOnly) {
                        auto view = pointers.at(token);
                        view.readOnly = true;
                        put(ptr(view));
                    } else
                        put(token);
                    break;
                }
                if (dynamic.count(p.object)) {
                    // Promote a byte-filled block only when every byte has a
                    // known zero value. Partial initialization stays opaque.
                    if (rawAccess.count(p.object) &&
                        std::all_of(block.defined.begin(), block.defined.end(),
                                    [](Word m) { return m == 255; }) &&
                        std::all_of(block.elements.begin(), block.elements.end(),
                                    [](Word x) { return !x; }))
                        rawAccess.erase(p.object);
                    require(!rawAccess.count(p.object) && op.imm && op.imm <= block.elements.size() &&
                                views.count(p.object),
                            "unsupported allocated record layout");
                    auto lookup = fn.heap_types.find(views.at(p.object));
                    require(lookup != fn.heap_types.end() && lookup->second.count(op.name),
                            "missing allocation field type");
                    auto &token = members[p.object][op.name];
                    if (!token) {
                        // Untouched malloc blocks start undefined, calloc
                        // blocks start zeroed. Field and byte models never mix.
                        bool zero = block.defined.at(0) != 0;
                        token = storage(lookup->second.at(op.name), zero);
                    }
                    if (p.readOnly) {
                        auto view = pointers.at(token);
                        view.readOnly = true;
                        put(ptr(view));
                    } else
                        put(token);
                    break;
                }
                auto &owner = frames.at(p.frame);
                require(owner.fn->records.count(p.slot), "unmodeled record owner");
                auto &members = owner.fn->records.at(p.slot);
                auto member = members.find(key);
                require(member != members.end(), "incompatible record layout");
                auto &field = owner.cells.at(member->second);
                require(field.live, "expired field");
                put(ptr({p.frame, field.id, member->second, 0, {}, p.readOnly}));
                break;
            }
            case Op::address: {
                auto &c = f.cells.at(op.a);
                require(c.live, "address of expired object");
                put(ptr({frames.size() - 1, c.id, op.a, 0, {}}));
                break;
            }
            case Op::offset: {
                auto p = pointers.at(get(op.a));
                auto b = number(get(op.b), *f.cells.at(op.b).type);
                // Nested record arrays expose their first element only.
                // Preserve its path through base + 0, never alias a sibling.
                auto &c = deref(p, b == 0);
                require(op.imm && op.imm <= UINT32_MAX, "invalid stride");
                auto off = __int128(p.offset) + b * op.imm;
                auto size = c.type->count * stride(*c.type);
                if (!p.frame && recordArrays.count(p.slot))
                    size = op.imm * recordCount(p.slot, op.imm);
                require(off >= 0 && off <= size, "invalid pointer offset");
                p.offset = Word(off);
                put(ptr(p));
                break;
            }
            case Op::load:
                put(access(get(op.a), *f.cells.at(op.dst).type, false));
                break;
            case Op::store:
                access(get(op.a), *f.cells.at(op.b).type, true, get(op.b));
                if (r.guide || f.cells.at(op.b).type->pointer) {
                    auto &p = pointers.at(get(op.a));
                    auto &target = deref(p);
                    if (target.type->count > 1)
                        elementSources[{target.id, p.offset}] = origin(op.b);
                    else
                        nullSource[target.id] = origin(op.b);
                }
                if (root && pc >= fn.entry && op.name == "@input-table")
                    before.erase(pointers.at(get(op.a)).slot);
                break;
            case Op::function:
                put(ptr({0, 0, 0, 0, op.name}));
                break;
            case Op::call:
            case Op::indirect: {
                auto name = op.op == Op::call ? op.name : pointers.at(get(op.a)).function;
                if (op.op == Op::indirect && name.rfind("@callback-zero:", 0) == 0) {
                    require(name.substr(0, name.rfind('#')) == op.name &&
                                (op.dst == none || !fn.slots.at(op.dst).fp),
                            "callback input signature mismatch");
                    for (auto id : op.args)
                        (void)get(id);
                    if (op.imm && name.substr(name.rfind('#')) == "#2") {
                        require(r.s.program.abi.find(":callback-output-byte-v1") != std::string::npos,
                                "missing callback contract");
                        auto arg = op.args.at(op.imm - 1);
                        require(fn.slots.at(arg).pointer, "invalid callback output type");
                        if (auto token = get(arg)) {
                            access(token, Slot{"", 8}, true, 0);
                            r.callbackWrite = true;
                        }
                    }
                    if (op.dst != none)
                        put(0);
                    break;
                }
                if (op.op == Op::indirect)
                    require(!name.empty() && name != r.s.fn.name, "unresolved or recursive callback");
                if (op.op == Op::call && !name.empty() && name.front() == '@') {
                    if (name.rfind("@array-state:", 0) == 0 || name.rfind("@opaque:", 0) == 0 ||
                        name.rfind("@state:", 0) == 0 ||
                        name.rfind("@pointer-state:", 0) == 0) {
                        auto &token = constants[name];
                        if (!token) {
                            bool pointerInput = name.rfind("@pointer-state:", 0) == 0;
                            auto &type = fn.slots.at(op.dst).type;
                            if (name.rfind("@opaque:", 0) == 0) {
                                token = recordStorage(name, type);
                            } else {
                                bool array = name.rfind("@array-state:", 0) == 0;
                                token = stateStorage(name, {"", pointerInput ? 64u : unsigned(op.imm & 255),
                                    false, array ? Id(op.imm >> 8) : 1, pointerInput,
                                    type == "float" || type == "double", type});
                            }
                        }
                        put(token);
                        break;
                    }
                    if (name == "@mutex-destroy") {
                        // Witness an initialized, unlocked private mutex with no
                        // waiters. The operation ends its lifetime, not the
                        // enclosing allocation. Never infer a memory write.
                        auto p = pointers.at(get(op.args.at(0)));
                        auto &cell = deref(p);
                        require(r.goal.effect == Effect::released && !p.frame && !p.offset &&
                                !p.readOnly && cell.type->type == "pthread_mutex_t" &&
                                owned.count(p.slot) && r.s.fn.records.count(p.slot) &&
                                r.s.fn.records.at(p.slot).empty() &&
                                destroyedMutexes.insert(cell.id).second, "unsupported mutex state");
                        put(0);
                        break;
                    }
                    if (name.rfind("@environment:", 0) == 0) {
                        auto &entry = r.s.fn;
                        Id i = 0;
                        while (i < entry.params && entry.slots.at(i).name != name)
                            ++i;
                        require(i < entry.params, "missing environment selector");
                        auto &token = constants[name];
                        if (!token && read(frames.front().cells.at(i))) {
                            token = storage({"", 8, false, 2, false, false, "char"}, true);
                            auto &cell = deref(pointers.at(token));
                            cell.elements[0] = '1';
                            readonly.insert(cell.id);
                        }
                        put(token);
                        break;
                    }
                    if (name == "@scan-unsigned") {
                        auto p = pointers.at(get(op.args.at(0)));
                        auto out = get(op.args.at(1));
                        require(p.object && p.object != pointers.at(out).object,
                                "invalid or overlapping scan buffers");
                        Word n = 0;
                        for (unsigned j = 0;; ++j, ++p.offset) {
                            auto c = access(ptr(p), Slot{"", 8}, false);
                            if (!c && j)
                                break;
                            require(j < 10 && c >= '0' && c <= '9', "unsupported unsigned input");
                            n = n * 10 + c - '0';
                            require(n <= UINT32_MAX, "unsigned conversion overflow");
                        }
                        access(out, Slot{"", 32}, true, n);
                        put(1);
                        break;
                    }
                    if (name == "@pointer-tag") {
                        auto token = get(op.args.at(0));
                        require(!token || pointers.at(token).function == "@integer-token:1",
                                "object address is not an integer tag");
                        put(token ? 1 : 0);
                        break;
                    }
                    if (name == "@distance") {
                        auto a = pointers.at(get(op.args.at(0))), b = pointers.at(get(op.args.at(1)));
                        if (!a.object || !b.object)
                            r.missing = origin(op.args.at(a.object ? 1 : 0));
                        deref(a);
                        deref(b);
                        auto delta = __int128(a.offset) - b.offset;
                        require(op.imm && a.object == b.object && delta % op.imm == 0,
                                "incompatible pointer difference");
                        put(Word(delta / op.imm));
                        break;
                    }
                    if (name.rfind("@fp:", 0) == 0) {
                        auto id = op.args.at(0);
                        auto value = decode(get(id), fn.slots.at(id));
                        if (name == "@fp:__builtin_isnan")
                            put(value.isNaN());
                        else if (name == "@fp:__builtin_isinf_sign")
                            put(value.isInfinity() ? (value.isNegative() ? Word(-1) : 1) : 0);
                        else {
                            require(!value.isNaN(), "unspecified NaN payload");
                            if (name == "@fp:fabs" || name == "@fp:fabsf")
                                value.clearSign();
                            else if (name == "@fp:floor" || name == "@fp:floorf")
                                value.roundToIntegral(Float::rmTowardNegative);
                            else if (name == "@fp:ceil" || name == "@fp:ceilf")
                                value.roundToIntegral(Float::rmTowardPositive);
                            else
                                throw std::runtime_error("unknown floating builtin");
                            put(value.bitcastToAPInt().getZExtValue());
                        }
                        break;
                    }
                    if (constantData(name)) {
                        put(data(op, fn.slots.at(op.dst)));
                        break;
                    }
                    std::vector<Word> actual;
                    for (auto id : op.args)
                        actual.push_back(get(id));
                    if (name.rfind("@immutable:", 0) == 0) {
                        auto &token = constants[name];
                        require(op.imm && op.imm <= 4096, "invalid constant record extent");
                        if (!token) {
                            token = storage({"", 8, false, Id(op.imm)}, false);
                            auto &p = pointers.at(token);
                            p.readOnly = true;
                            opaque.insert(p.object);
                            readonly.insert(p.object);
                        }
                        put(token);
                        break;
                    }
                    if (name.rfind("@column:", 0) == 0) {
                        auto &p = pointers.at(actual.at(0));
                        auto &col = pointers.at(actual.at(1));
                        require(op.imm && op.imm <= 4096 && opaque.count(p.object) &&
                                    readonly.count(p.object) && readonly.count(col.object) &&
                                    deref(p).elements.size() == op.imm * deref(col).elements.size(),
                                "invalid constant record column");
                        auto row = immutableStride.emplace(p.object, op.imm);
                        auto data = members[p.object].emplace(name.substr(8), actual.at(1));
                        require(row.first->second == op.imm && data.first->second == actual.at(1),
                                "inconsistent constant record");
                        break;
                    }
                    if (name.rfind("@format:", 0) == 0) {
                        put(formatOutput(*this, op, fn, actual));
                        break;
                    }
                    if (name.rfind("@observer:", 0) == 0) {
                        require(op.dst == none, "invalid observer");
                        break;
                    }
                    if (name.rfind("@table:", 0) == 0) {
                        auto &token = constants[name];
                        if (!token) {
                            token = storage({"", 64, false, Id(actual.size()), true}, true);
                            auto &table = deref(pointers.at(token));
                            table.elements = std::move(actual);
                            readonly.insert(table.id);
                        }
                        put(token);
                        break;
                    }
                    if (name.rfind("@record-fill:", 0) == 0) {
                        auto token = actual.at(0);
                        auto p = pointers.at(token);
                        auto &block = deref(p, true);
                        if (dynamic.count(block.id)) {
                            put(builtin("@memset", actual));
                            break;
                        }
                        require(!p.offset && !p.readOnly && !readonly.count(block.id) &&
                                    (!p.fieldPath.empty() || block.type->type == name.substr(13)),
                                "record fill layout");
                        bool zero = !(actual.at(1) & 255);
                        require(zero || r.goal.effect != Effect::changed, "opaque record contents");
                        auto fill = [&](Id id) {
                            auto &field = frames.at(p.frame).cells.at(id);
                            require(field.live, "expired record member");
                            if (!p.frame && watched.count(id))
                                before.try_emplace(id, field.elements);
                            // As with calloc, the target ABI uses all-zero
                            // representations for scalar zero and null.
                            std::fill(field.defined.begin(), field.defined.end(),
                                      zero ? mask(field.type->bits) : 0);
                            if (zero)
                                std::fill(field.elements.begin(), field.elements.end(), 0);
                        };
                        if (auto owner = globalOwners.find(p.object); owner != globalOwners.end()) {
                            auto &layout = r.s.program.stateFields.at(owner->second);
                            for (auto &[key, field] : layout) {
                                if (key.rfind(p.fieldPath, 0))
                                    continue;
                                auto &cell = members[p.object][key];
                                if (!cell)
                                    cell = stateStorage(stateMember(owner->second, field), field);
                                fill(pointers.at(cell).slot);
                            }
                        } else {
                            const auto &fields = frames.at(p.frame).fn->records.at(p.slot);
                            for (auto &[key, id] : fields)
                                if (!key.rfind(p.fieldPath, 0))
                                    fill(id);
                        }
                        put(token);
                        break;
                    }
                    // Surface null accesses inside string and memory
                    // operations to the same retry loop as ordinary loads.
                    if (name != "@free" && name != "@realloc")
                        for (size_t j = 0; j < actual.size(); ++j)
                            if (!actual[j] && f.cells.at(op.args[j]).type->pointer) {
                                r.missing = origin(op.args[j]);
                                break;
                            }
                    auto val = builtin(name, actual);
                    r.missing = none;
                    if (op.dst != none)
                        put(val);
                    break;
                }
                auto it = r.s.program.functions.find(name);
                require(it != r.s.program.functions.end(), "unresolved call " + name);
                if (it->second.code.at(it->second.entry).op == Op::unsupported)
                    throw std::runtime_error("unsupported callee " + name + ": " +
                                             it->second.code.at(it->second.entry).name);
                std::vector<Word> actual;
                for (auto id : op.args) {
                    auto &src = *f.cells.at(id).type;
                    auto &dst = it->second.slots.at(actual.size());
                    require(src.bits == dst.bits && src.pointer == dst.pointer && src.sign == dst.sign &&
                                src.fp == dst.fp,
                            "unmodeled argument conversion");
                    actual.push_back(get(id));
                }
                if (op.op == Op::indirect) {
                    auto &tag = it->second.code.at(it->second.entry);
                    if (tag.op == Op::nop && tag.name.rfind("@callback-body:", 0) == 0)
                        require(tag.name.substr(15) == op.name && actual.size() == it->second.params,
                                "source callback signature mismatch");
                    for (auto &exit : it->second.code)
                        if (exit.op == Op::ret) {
                            require((exit.a == none) == (op.dst == none), "indirect return mismatch");
                            if (exit.a == none)
                                continue;
                            auto &src = it->second.slots.at(exit.a);
                            auto &dst = *f.cells.at(op.dst).type;
                            require(src.bits == dst.bits && src.pointer == dst.pointer &&
                                        src.sign == dst.sign && src.fp == dst.fp,
                                    "indirect return type mismatch");
                        }
                }
                std::vector<Id> sources;
                for (auto id : op.args)
                    sources.push_back(origin(id));
                if (tailSafe && &it->second == &fn && actual.size() == fn.params &&
                    next < fn.code.size() && fn.code[next].op == Op::ret && fn.code[next].a == op.dst) {
                    // No local address can escape. Capture all inputs before
                    // retiring the old private cells, preserving caller storage.
                    for (auto &cell : f.cells) {
                        nullSource.erase(cell.id);
                        cell.id = ++serial;
                        cell.live = true;
                        std::fill(cell.defined.begin(), cell.defined.end(), 0);
                    }
                    for (Id j = 0; j < fn.params; ++j) {
                        write(f.cells[j], actual[j]);
                        if (sources[j] != none)
                            nullSource[f.cells[j].id] = sources[j];
                    }
                    ++r.result.summaries;
                    pc = fn.entry;
                    continue;
                }
                auto value = checkedCall(it->second, actual, sources);
                if (op.dst != none)
                    write(frames.back().cells.at(op.dst), value);
                break;
            }
            case Op::ret: {
                auto value = op.a == none ? 0 : get(op.a);
                hit(true);
                frames.pop_back();
                allocated -= cost;
                if (!key.empty()) {
                    cache.remember(key, value);
                    ++r.result.summaries;
                }
                return value;
            }
            case Op::unsupported:
                throw std::runtime_error("unsupported: " + op.name);
            default:
                put(calculate(op, f));
                break;
            }
            hit(true);
            pc = next;
        }
    }
    // Some string comparisons test identity before walking the bytes. C
    // permits equal literals to share storage. Verify both choices under
    // the same step budget without exposing either choice to the caller.
    Word checkedCall(const Function &fn, const std::vector<Word> &args,
                     const std::vector<Id> &origins) {
        if (args.size() != 2 || !fn.slots.at(0).pointer || !fn.slots.at(1).pointer ||
            literals.size() < 2)
            return call(fn, args, origins);
        auto a = pointers.at(args[0]), b = pointers.at(args[1]);
        if (a.object == b.object || a.offset || b.offset ||
            !literals.count(a.object) || !literals.count(b.object) ||
            deref(a).elements != deref(b).elements ||
            std::any_of(fn.code.begin(), fn.code.end(), [&](const Inst &i) {
                return i.op == Op::call || i.op == Op::indirect || i.op == Op::store ||
                       i.op == Op::choose || i.op == Op::address || i.op == Op::field ||
                       (i.op == Op::ret && (i.a == none || fn.slots.at(i.a).pointer));
            }))
            return call(fn, args, origins);
        distinctLiterals = std::minmax(a.object, b.object);
        auto separate = call(fn, args, origins);
        distinctLiterals = {};
        auto pooled = call(fn, {args[0], args[0]}, origins);
        require(separate == pooled, "unspecified literal pooling");
        return separate;
    }
};
} // namespace
bool replay(Run &r, const std::vector<Word> &args, Word slice) {
    Timer timer{r.result.replay_us};
    r.timeout();
    ++r.result.cases;
    r.callbackWrite = false;
    r.missing = none;
    r.hints.clear();
    Machine m(r);
    if (slice)
        m.stopAt = r.result.steps + slice;
    try {
        m.call(r.s.fn, args);
    } catch (const Hit &) {
        r.s.witness = args;
        r.s.trace = std::move(m.trace);
        return true;
    }
    return false;
}
} // namespace xv
