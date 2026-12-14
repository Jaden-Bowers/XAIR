"""Bounded interprocedural return queries over source CFGs using XAIR_SYM."""
from collections import defaultdict, deque
from copy import deepcopy
from dataclasses import dataclass, field
import re
import subprocess


class Unsupported(Exception):
    pass


class Terminated(Exception):
    pass


@dataclass(frozen=True)
class Value:
    index: int
    bits: int
    signed: bool
    literal: int = None


@dataclass(eq=False)
class Storage:
    # Identity is per invocation and declaration, never a virtual address.
    element: tuple
    extent: int
    array: bool = False
    live: bool = True
    writes: list = field(default_factory=list)
    heap_bytes: Value = None
    slot_type: str = None
    fields: dict = field(default_factory=dict)
    sealed: bool = False
    owned: bool = False
    zeroed: bool = False
    fill: Value = None


@dataclass(frozen=True)
class Pointer:
    target: Storage
    offset: Value
    present: Value


@dataclass(frozen=True)
class FunctionPointer:
    target: str


@dataclass(frozen=True)
class PointerBits:
    pointer: Pointer


@dataclass(frozen=True)
class OpaqueSize:
    record: str
    elements: int = 1


@dataclass(frozen=True)
class Aggregate:
    storage: Storage


@dataclass
class Frame:
    function: str
    block: str
    call: str = None
    values: dict = field(default_factory=dict)
    locals: dict = field(default_factory=dict)
    references: dict = field(default_factory=dict)
    locations: dict = field(default_factory=dict)
    visited: dict = field(default_factory=dict)
    previous: str = None
    position: int = 0


@dataclass
class Probe:
    query: str
    continuation: object


class Path:
    def __init__(self, graph, loop_unroll=1, external_models=None):
        self.graph = graph
        self.loop_unroll = loop_unroll
        self.external_models = external_models or {}
        self.models_used = set()
        self.lines = []
        self.frames = []
        self.path = []
        self.count = 0
        self.aliases = {}
        self.record_aliases = {}
        self.unexplored = set()
        self.field_bindings = {}
        self.struct_fields = None
        self.vectors = {}
        self.deferred_access = None

    @property
    def frame(self):
        return self.frames[-1]

    @property
    def unit(self):
        key = self.frame.function.partition(".")[0]
        return self.graph.metadata.get("units", {}).get(key, {})

    def fork(self):
        # Preserve sharing between aliases and caller/callee locals within
        # one branch. The immutable graph is shared by all paths.
        return deepcopy(self, {id(self.graph): self.graph})

    def emit(self, bits, signed, *tokens):
        if len(self.lines) >= 2047:
            raise Unsupported("expression budget")
        v = Value(self.count, bits, signed, tokens[2] if tokens[0] == "const" else None)
        self.count += 1
        self.lines.append(" ".join(map(str, tokens)))
        return v

    def spelling(self, key):
        typ = next(self.graph.related(key, "type"), None)
        if not typ:
            raise Unsupported("missing scalar type")
        name = self.graph.nodes[typ]["canonical"].strip()
        while name.startswith(("const ", "volatile ", "restrict ")):
            name = name.partition(" ")[2]
        for suffix in ("const", "volatile", "restrict"):
            if name.endswith(suffix) and name[:-len(suffix)].rstrip().endswith(("*", "&")):
                name = name[:-len(suffix)].strip()
            elif name.endswith(" " + suffix):
                name = name[:-(len(suffix)+1)].strip()
        return name

    def type_of(self, key):
        return self.integer(self.spelling(key))

    def record_type(self, name):
        if name not in self.record_aliases:
            matches = {node["canonical"] for node in self.graph.select("type", name=name)}
            self.record_aliases[name] = next(iter(matches)) if len(matches) == 1 else name
        return self.record_aliases[name]

    def integer(self, name):
        name = name.removeprefix("const ").removeprefix("volatile ")
        name = self.unit.get("enum_types", {}).get(name, name)
        if name not in self.aliases:
            matches = {node["canonical"] for node in self.graph.select("type", name=name)}
            self.aliases[name] = next(iter(matches)) if len(matches) == 1 else name
        name = self.aliases[name]
        if name == "char" and isinstance(self.unit.get("char_signed"), bool):
            return self.unit["integer_bits"]["char"], self.unit["char_signed"]
        if name in ("bool", "_Bool"):
            return 1, False
        base = name.removeprefix("unsigned ").removeprefix("signed ").removesuffix(" int")
        bits = self.unit["integer_bits"].get(base)
        if name == "char" or bits not in (8, 16, 32, 64):
            raise Unsupported(f"unsupported scalar type {name}")
        return bits, not name.startswith("unsigned")

    def const(self, bits, signed, number):
        if not isinstance(number, int):
            raise Unsupported("non-integer constant")
        return self.emit(bits, signed, "const", bits, number % (1 << bits))

    def binary(self, op, a, b):
        if a.bits != b.bits:
            raise Unsupported("mismatched operand widths")
        if op in ("eq", "ult", "ule", "slt", "sle"):
            return self.emit(1, False, op, a.index, b.index)
        return self.emit(a.bits, a.signed, op, a.index, b.index)

    def assume(self, condition):
        self.lines.append(f"assume {condition.index}")

    def invert(self, x):
        if isinstance(x, Pointer):
            x = x.present
        return self.binary("eq", x, self.const(x.bits, x.signed, 0))

    def truth(self, x):
        if isinstance(x, Pointer):
            return x.present
        return self.invert(self.invert(x)) if x.bits != 1 else x

    def convert(self, x, bits, signed):
        if bits == 1:
            return self.truth(x)
        if x.bits == bits:
            return Value(x.index, bits, signed, x.literal)
        if x.literal is not None:
            n = x.literal
            if x.signed and n >= (1 << (x.bits - 1)):
                n -= 1 << x.bits
            return self.const(bits, signed, n)
        op = "trunc" if x.bits > bits else "sext" if x.signed else "zext"
        return self.emit(bits, signed, op, x.index, bits)

    def exclude_div_overflow(self, a, b):
        minimum = self.const(a.bits, True, -(1 << (a.bits - 1)))
        minus_one = self.const(b.bits, True, -1)
        overflow = self.binary("and", self.binary("eq", a, minimum),
                               self.binary("eq", b, minus_one))
        self.assume(self.invert(overflow))

    def arithmetic(self, op, a, b):
        if op in ("div", "rem"):
            self.assume(self.truth(b))
            if a.signed:
                # C and C++ require a representable quotient even for %.
                self.exclude_div_overflow(a, b)
            return self.binary(("s" if a.signed else "u") + op, a, b)
        if a.literal is not None and b.literal is not None and not a.signed:
            number = {"add": a.literal + b.literal, "sub": a.literal - b.literal,
                      "mul": a.literal * b.literal}[op]
            return self.const(a.bits, False, number)
        if not a.signed or "-fwrapv" in self.unit["flags"]:
            return self.binary(op, a, b)
        if a.bits == 64:
            # There is no wider scalar sort in the query protocol.
            result = self.binary(op, a, b)
            zero = self.const(64, True, 0)
            if op == "mul":
                # Division by -1 can itself wrap for MIN. Exclude that
                # exceptional product before testing the inverse relation.
                self.exclude_div_overflow(a, b)
                inverse = self.binary("sdiv", result, b)
                self.assume(self.binary("or", self.binary("eq", b, zero),
                                        self.binary("eq", inverse, a)))
            else:
                negative = self.binary("slt", a, zero)
                same = self.binary("eq", negative, self.binary("slt", b, zero))
                changed = self.binary("xor", negative, self.binary("slt", result, zero))
                risk = same if op == "add" else self.invert(same)
                self.assume(self.invert(self.binary("and", risk, changed)))
            return result
        # Restrict signed C arithmetic to defined executions. Widen before
        # computing, then require a lossless round trip through the result type.
        width = a.bits * 2
        wide = self.binary(op, self.convert(a, width, True), self.convert(b, width, True))
        result = self.convert(wide, a.bits, True)
        self.assume(self.binary("eq", self.convert(result, width, True), wide))
        return result

    def address(self, target, present=None):
        return Pointer(target, self.const(64, False, 0),
                       present or self.const(1, False, int(target is not None)))

    def checked(self, condition):
        if condition.literal == 0:
            raise Unsupported("invalid memory access")
        self.assume(condition)

    def extent(self, obj):
        if isinstance(obj.extent, Value):
            return obj.extent
        return self.const(64, False, obj.extent)

    def advance(self, pointer, index, subtract=False):
        obj = pointer.target
        if obj is None or not obj.live or obj.extent is None:
            raise Unsupported("invalid pointer arithmetic")
        self.checked(pointer.present)
        limit = self.extent(obj)
        delta = self.convert(index, 64, False)
        offset = self.binary("sub" if subtract else "add", pointer.offset, delta)
        if pointer.offset.literal is not None and delta.literal is not None:
            difference = -delta.literal if subtract else delta.literal
            offset = Value(offset.index, 64, False, (pointer.offset.literal + difference) % (1 << 64))
        # Prohibit wrap even for a symbolic size close to SIZE_MAX. With a
        # signed displacement, the sign determines which direction is legal.
        a, b = (offset, pointer.offset) if subtract else (pointer.offset, offset)
        grows = self.binary("ule", a, b)
        if index.signed:
            negative = self.binary("slt", delta, self.const(64, False, 0))
            self.assume(self.binary("or", negative, grows))
            self.assume(self.binary("or", self.invert(negative), self.binary("ule", b, a)))
        else:
            self.assume(grows)
        self.assume(self.binary("ule", offset, limit))  # one-past is legal
        return Pointer(obj, offset, pointer.present)

    def location(self, key, relation):
        node = self.graph.nodes[key]
        sources = [e["src"] for e in self.graph.incoming[key]
                   if e["kind"] == relation and e.get("status") != "inferred"]
        if len(sources) != 1:
            raise Unsupported("ambiguous lvalue")
        if not node.get("indirect"):
            return self.reference(sources[0])
        pointer = self.get(sources[0])
        if not isinstance(pointer, Pointer):
            raise Unsupported("non-pointer base")
        index = next(self.graph.related(key, "index", reverse=True), None)
        return self.advance(pointer, self.get(index)) if index else pointer

    def reference(self, key):
        if key in self.frame.references:
            return self.frame.references[key]
        if key in self.frame.locations:
            return self.frame.locations[key]
        if (self.graph.nodes[key]["kind"] == "object" and
                self.graph.nodes[key].get("storage") == "field"):
            self.bind_field(key)
            return self.frame.locations[key]
        if key in self.frame.locals:
            return self.address(self.frame.locals[key])
        raise Unsupported("unsupported reference argument")

    def dereference(self, pointer, key):
        obj = pointer.target
        if obj is None or not obj.live:
            raise Unsupported("null or expired pointer")
        if obj.slot_type:
            spelling = self.spelling(key)
            if spelling != obj.slot_type and (
                    not obj.slot_type.startswith("opaque:") or
                    self.record_type(spelling) !=
                    self.record_type(obj.slot_type.removeprefix("opaque:"))):
                raise Unsupported("incompatible pointer slot")
        elif obj.element != self.type_of(key):
            raise Unsupported("incompatible memory access")
        self.checked(pointer.present)
        self.assume(self.binary("ult", pointer.offset, self.extent(obj)))
        return obj

    def read(self, obj, offset):
        if not obj.writes:
            if obj.fill is not None:
                return obj.fill
            raise Unsupported("uninitialized memory")
        if not obj.array:
            return obj.writes[-1][1]
        # Read-over-write semantics. Only initialized, in-range elements have
        # defined values. Later matching writes override earlier ones.
        valid = result = None
        if obj.fill is not None:
            result = obj.fill
        for index, value in obj.writes:
            hit = self.binary("eq", offset, index)
            if valid is None and result is None:
                valid, result = hit, value
            else:
                valid = self.binary("or", valid, hit) if valid is not None else None
                mask = self.convert(Value(hit.index, 1, True), value.bits, False)
                diff = self.binary("xor", result, value)
                result = self.binary("xor", result, self.binary("and", mask, diff))
        if valid is not None:
            self.assume(valid)
        return result

    def get(self, key):
        if (key not in self.frame.locations and self.graph.nodes[key]["kind"] == "object" and
                self.graph.nodes[key].get("storage") == "field"):
            self.bind_field(key)
        if key in self.frame.references:
            ref = self.frame.references[key]
            if not ref.target.live:
                raise Unsupported("expired reference")
            value = self.read(ref.target, ref.offset)
        elif key in self.frame.locals:
            obj = self.frame.locals[key]
            if not obj.live:
                raise Unsupported("expired local")
            value = (self.address(obj) if obj in self.vectors or obj.array else self.aggregate(obj)
                     if obj.slot_type and obj.slot_type.startswith("opaque:")
                     else self.read(obj, None))
        elif key in self.frame.locations and self.graph.nodes[key]["kind"] == "object":
            ref = self.frame.locations[key]
            value = (self.address(ref.target) if ref.target in self.vectors or ref.target.array
                     else self.read(ref.target, ref.offset))
        elif (self.graph.nodes[key]["kind"] == "object" and
              self.graph.nodes[key].get("storage") == "global"):
            value = self.global_constant(key)
        else:
            value = self.frame.values[key]
        if isinstance(value, Pointer) and value.target and not value.target.live:
            raise Unsupported("expired pointer")
        return value

    def global_constant(self, key):
        typ = next(self.graph.related(key, "type"), None)
        if typ is None or not self.graph.nodes[typ]["canonical"].startswith("const "):
            raise Unsupported("mutable global input")
        roots = [e["src"] for e in self.graph.incoming[key]
                 if e["kind"] == "flow" and e.get("global_initializer")]
        if len(roots) != 1:
            raise Unsupported("nonconstant global initializer")

        def evaluate(node, seen):
            if node in seen:
                raise Unsupported("cyclic global initializer")
            seen = seen | {node}
            item = self.graph.nodes[node]
            if item["kind"] == "constant" and type(item.get("value")) is int:
                return item["value"]
            if item["kind"] != "operation":
                raise Unsupported("nonconstant global initializer")
            args = sorted((e for e in self.graph.incoming[node] if e["kind"] == "flow"),
                          key=lambda e: e.get("index", 0))
            values = [evaluate(e["src"], seen) for e in args]
            op = item.get("opcode")
            if op in ("IntegralCast", "NoOp", "ParenExpr") and len(values) == 1:
                return values[0]
            if op == "*" and len(values) == 2:
                return values[0] * values[1]
            if op == "+" and len(values) == 2:
                return values[0] + values[1]
            if op == "-" and len(values) == 2:
                return values[0] - values[1]
            raise Unsupported("nonconstant global initializer")

        return self.input_value(self.type_of(key), evaluate(roots[0], set()))

    def copy_storage(self, obj):
        clone = Storage(obj.element, obj.extent, obj.array, obj.live,
                        list(obj.writes), obj.heap_bytes, obj.slot_type,
                        sealed=obj.sealed, owned=obj.owned, zeroed=obj.zeroed,
                        fill=obj.fill)
        clone.fields = {name: self.copy_storage(field) for name, field in obj.fields.items()}
        return clone

    def havoc_storage(self, obj, seen=None):
        seen = set() if seen is None else seen
        if obj in seen:
            return
        seen.add(obj)
        for field in obj.fields.values():
            self.havoc_storage(field, seen)
        for _, value in obj.writes:
            if isinstance(value, Pointer) and value.target is not None:
                self.havoc_storage(value.target, seen)
        obj.fields.clear()
        obj.writes.clear()
        obj.fill = None
        obj.zeroed = False
        self.field_bindings.pop(obj, None)

    def aggregate(self, obj):
        if self.struct_fields is None:
            fields = defaultdict(dict)
            for edge in self.graph.edges:
                if edge["kind"] != "field":
                    continue
                base = self.spelling(edge["src"])
                if self.graph.nodes[edge["dst"]].get("is_arrow"):
                    base = base.removesuffix("*").strip()
                base = self.record_type(base)
                field = self.graph.nodes[edge["dst"]]
                fields[base].setdefault(field["name"], field["id"])
            self.struct_fields = fields
        for name, key in self.struct_fields.get(
                self.record_type(obj.slot_type.removeprefix("opaque:")), {}).items():
            ident = self.graph.nodes[key].get("declaration_offset") or name
            if ident not in obj.fields:
                obj.fields[ident] = self.new_field_storage(key, obj)
        copy = self.copy_storage(obj)
        copy.sealed = True
        return Aggregate(copy)

    def declare(self, key):
        name = self.spelling(key)
        if name.endswith("&") and not name.endswith("&&") and self.graph.nodes[key]["kind"] == "parameter":
            name = name[:-1].strip()
        array = re.fullmatch(r"(.+?)\s*\[(\d+)\]", name)
        if array:
            extent = int(array[2])
            if not 0 < extent <= 2**31:
                raise Unsupported("unsupported array extent")
            try:
                obj = Storage(self.integer(array[1]), extent, array=True)
            except Unsupported:
                obj = Storage(None, extent, array=True,
                              slot_type="opaque:" + self.record_type(array[1]))
        elif name.endswith("*"):
            obj = Storage(None, 1, slot_type=name)
        else:
            try:
                obj = Storage(self.integer(name), 1)
            except Unsupported:
                if name == "void":
                    raise
                slot = "function:" if re.search(r"\(\s*\*\s*\)", name) else "opaque:"
                obj = Storage(None, 1, slot_type=slot + self.record_type(name))
        self.frame.locals[key] = obj
        return obj

    def bind_field(self, key):
        node = self.graph.nodes[key]
        bases = list(self.graph.related(key, "field", reverse=True))
        if len(bases) != 1:
            raise Unsupported("unsupported field base")
        if node.get("is_arrow"):
            pointer = self.get(bases[0])
            if not isinstance(pointer, Pointer):
                raise Unsupported(f"non-pointer field base {type(pointer).__name__}")
            if pointer.target is None:
                raise Unsupported("null field base")
            if not pointer.target.live:
                raise Unsupported("expired field base")
            self.checked(pointer.present)
            if pointer.offset.literal != 0:
                raise Unsupported("offset struct field")
            target = pointer.target
        else:
            target = self.frame.locals.get(bases[0])
            if target is None and bases[0] in self.frame.locations:
                target = self.frame.locations[bases[0]].target
            if (target is None and self.graph.nodes[bases[0]]["kind"] == "object" and
                    self.graph.nodes[bases[0]].get("storage") == "field"):
                self.bind_field(bases[0])
                target = self.frame.locations[bases[0]].target
            if target is None:
                raise Unsupported("unsupported direct field base")
        name = node.get("declaration_offset") or node["name"]
        fields = target.fields
        if name not in fields:
            if target.sealed:
                raise Unsupported("field absent from aggregate snapshot")
            fields[name] = self.new_field_storage(key, target)
        self.frame.locations[key] = self.address(fields[name])

    def new_field_storage(self, key, target):
        node = self.graph.nodes[key]
        spelling = self.spelling(key)
        bindings = self.field_bindings.get(target, {})
        present = node["name"] in bindings
        bound = bindings.get(node["name"])
        if target.zeroed:
            if "*" in spelling:
                raise Unsupported("zeroed pointer representation requires target model")
            present = True
            bound = 0
        if re.search(r"\(\s*\*\s*(?:const|volatile|restrict)?\s*\)", spelling):
            if present and bound is not None:
                raise Unsupported("function pointer field binding requires a source reference")
            storage = Storage(None, 1, slot_type="function:" + spelling)
            storage.writes.append((None, Pointer(None, self.const(64, False, 0),
                                                 self.const(1, False, 0) if present else
                                                 self.emit(1, False, "var", 1))))
        elif spelling.endswith("*"):
            pointee = spelling[:-1].strip()
            storage = Storage(None, 1, slot_type=spelling)
            if isinstance(bound, dict):
                if pointee == "void" or not isinstance(bound.get("owned", False), bool) or not isinstance(bound.get("fields", {}), dict):
                    raise Unsupported("invalid opaque pointer field binding")
                referent = Storage(None, 1, slot_type="opaque:" + self.record_type(pointee),
                                   owned=bound.get("owned", False))
                self.field_bindings[referent] = bound.get("fields", {})
                storage.writes.append((None, self.address(referent)))
            elif present:
                storage.writes.append((None, self.input_pointer(spelling, bound)))
            elif pointee != "void":
                try:
                    element = self.integer(pointee)
                except Unsupported:
                    referent = Storage(None, 1, slot_type="opaque:" + self.record_type(pointee))
                else:
                    referent = Storage(element, None, array=True)
                storage.writes.append((None, self.address(referent,
                                                           self.emit(1, False, "var", 1))))
            else:
                referent = Storage(None, 1, slot_type="opaque:void")
                storage.writes.append((None, self.address(referent,
                                                           self.emit(1, False, "var", 1))))
        else:
            try:
                typ = self.integer(spelling)
            except Unsupported:
                storage = Storage(None, 1, slot_type="opaque:" + self.record_type(spelling))
                storage.zeroed = target.zeroed
                vector_element = self.vector_element(spelling)
                if vector_element and bound is not None:
                    self.vectors[storage] = self.input_vector(vector_element, bound)
                elif isinstance(bound, dict):
                    if not isinstance(bound.get("fields", {}), dict):
                        raise Unsupported("invalid aggregate field binding")
                    self.field_bindings[storage] = bound.get("fields", {})
            else:
                storage = Storage(typ, 1)
                storage.writes.append((None, self.input_value(typ, bound)
                                       if bound is not None else self.emit(*typ, "var", typ[0])))
        return storage

    def write(self, obj, value, offset=None):
        if not obj.live:
            raise Unsupported("expired storage")
        if isinstance(value, Aggregate):
            if obj.slot_type != value.storage.slot_type or not obj.slot_type.startswith("opaque:"):
                raise Unsupported("incompatible aggregate assignment")
            obj.fields = {name: self.copy_storage(field)
                          for name, field in value.storage.fields.items()}
            obj.sealed = value.storage.sealed
            obj.zeroed = value.storage.zeroed
            return
        if isinstance(value, tuple) and obj.array:
            if len(value) != obj.extent:
                raise Unsupported("incomplete array initializer")
            for index, element in enumerate(value):
                self.write(obj, element, self.const(64, False, index))
            return
        if obj.array and offset is None:
            raise Unsupported("missing array index")
        if isinstance(value, (Pointer, FunctionPointer)):
            if obj.element is not None:
                raise Unsupported("unexpected pointer")
        elif not isinstance(value, Value) or (value.bits, value.signed) != obj.element:
            raise Unsupported("incompatible assignment")
        obj.writes.append((offset, value))

    def pointer_cast(self, name, pointer):
        if name == "void *" or pointer.target is None:
            return pointer
        if not name.endswith("*"):
            raise Unsupported("pointer conversion")
        obj = pointer.target
        if obj.slot_type and obj.slot_type.startswith("opaque:"):
            pointee = name[:-1].strip()
            if obj.slot_type == "opaque:void":
                obj.slot_type = "opaque:" + self.record_type(pointee)
            elif self.record_type(pointee) != self.record_type(obj.slot_type.removeprefix("opaque:")):
                raise Unsupported("opaque pointer conversion")
            return pointer
        typ = self.integer(name[:-1].strip())
        if obj.heap_bytes is not None and obj.element is None:
            obj.element = typ
            if self.unit["integer_bits"]["char"] != 8:
                raise Unsupported("non-octet target")
            shift = {1: 0, 8: 0, 16: 1, 32: 2, 64: 3}[typ[0]]
            size = obj.heap_bytes
            obj.extent = self.binary("lshr", size, self.const(64, False, shift)) if shift else size
        if obj.element != typ:
            raise Unsupported("pointer reinterpretation")
        return pointer

    def operation(self, key, op, previous):
        node = self.graph.nodes[key]
        edges = [e for e in self.graph.incoming[key] if e["kind"] == "flow"]
        if op == "reference":
            symbol = node.get("symbol")
            targets = [fn["id"] for fn in self.graph.select("function", symbol=symbol)] if symbol else []
            if len(targets) != 1:
                raise Unsupported("unresolved function reference")
            return FunctionPointer(targets[0])
        if op == "address":
            return self.location(key, "flow")
        if op in ("load", "store"):
            pointer = self.location(key, "write" if op == "store" else "read")
            obj = (self.dereference(pointer, key) if node["indirect"] else pointer.target)
            if op == "load":
                self.frame.locations[key] = pointer
                if obj.slot_type and obj.slot_type.startswith("opaque:"):
                    return self.aggregate(obj)
                if obj.slot_type and obj.array:
                    return self.pointer_choices(obj, pointer.offset)
                return self.read(obj, pointer.offset)
            if len(edges) != 1:
                raise Unsupported("ambiguous assignment")
            value = self.get(edges[0]["src"])
            self.write(obj, value, pointer.offset)
            return value
        if op in ("select", "&&", "||"):
            active = [e for e in edges if e.get("predecessor") == previous]
            if len(active) != 1:
                raise Unsupported("missing join predecessor")
            x = self.get(active[0]["src"])
            if op == "select" and isinstance(x, Pointer):
                return x
            return self.convert(x if op == "select" else self.truth(x), *self.type_of(key))
        args = [self.get(e["src"]) for e in edges]
        if op == "ToVoid":
            return None
        if op == "InitListExpr":
            match = re.fullmatch(r"(.+?)\s*\[(\d+)\]", self.spelling(key))
            if match and node.get("zero_fill") and len(args) < int(match[2]):
                if int(match[2]) > 128:
                    raise Unsupported("initializer budget")
                args.extend([self.const(*self.integer(match[1]), 0)] * (int(match[2]) - len(args)))
            if not match and self.spelling(key).startswith(("struct ", "class ")):
                def zero(value):
                    return (value.literal == 0 if isinstance(value, Value) else
                            isinstance(value, tuple) and all(zero(item) for item in value))
                if not all(zero(value) for value in args):
                    raise Unsupported("nonzero aggregate initializer")
                return Aggregate(Storage(None, 1, slot_type="opaque:" +
                                         self.record_type(self.spelling(key)), zeroed=True))
            return tuple(args)
        if op == "NullToPointer":
            return self.address(None)
        if op == "PointerToIntegral" and isinstance(args[0], Pointer):
            if self.type_of(key)[0] != self.unit["integer_bits"].get("pointer"):
                raise Unsupported("narrow pointer integer cast")
            return PointerBits(args[0])
        if op == "IntegralToPointer" and isinstance(args[0], PointerBits):
            return self.pointer_cast(self.spelling(key), args[0].pointer)
        if op in ("BitCast", "NoOp") and isinstance(args[0], Pointer):
            return self.pointer_cast(self.spelling(key), args[0])
        if op in ("BitCast", "NoOp", "FunctionToPointerDecay") and isinstance(args[0], FunctionPointer):
            return args[0]
        if op == "PointerToBoolean":
            return self.truth(args[0])
        if op in ("+", "-") and len(args) == 2:
            a, b = args
            if op == "+" and isinstance(b, Pointer):
                a, b = b, a
            if isinstance(a, Pointer) and isinstance(b, Value):
                return self.advance(a, b, op == "-")
        if op == "value_init":
            array = re.fullmatch(r"(.+?)\s*\[(\d+)\]", self.spelling(key))
            if array:
                count = int(array.group(2))
                if count > 128:
                    raise Unsupported("initializer budget")
                return tuple(self.const(*self.integer(array.group(1)), 0)
                             for _ in range(count))
            return self.const(*self.type_of(key), 0)
        typ = self.type_of(key)
        if op == "sizeof":
            name = node.get("operand_type") or ""
            array = re.fullmatch(r"(.+?)\s*\[(\d+)\]", name)
            if array:
                element, count = array.group(1), int(array.group(2))
                try:
                    bits = self.integer(element)[0]
                except Unsupported:
                    if count > 2**31:
                        raise Unsupported("unsupported array extent")
                    return OpaqueSize(self.record_type(element), count)
                if self.unit["integer_bits"]["char"] != 8:
                    raise Unsupported("unknown target layout")
                return self.const(*typ, count * max(bits // 8, 1))
            if not name.endswith("*"):
                try:
                    bits = self.integer(name)[0]
                except Unsupported:
                    return OpaqueSize(self.record_type(name))
            else:
                bits = self.unit["integer_bits"].get("pointer")
            if not bits or self.unit["integer_bits"]["char"] != 8:
                raise Unsupported("unknown target layout")
            return self.const(*typ, max(bits // 8, 1))
        if op in ("==", "!=") and all(isinstance(x, Pointer) for x in args):
            a, b = args
            if a.target is None or b.target is None:
                equal = self.binary("eq", a.present, b.present)
            elif a.target is b.target:
                equal = self.binary("eq", a.offset, b.offset)
            else:
                raise Unsupported("distinct pointer comparison")
            return self.convert(equal if op == "==" else self.invert(equal), *typ)
        if op != "!" and any(isinstance(x, Pointer) for x in args):
            raise Unsupported("unsupported pointer operation")
        if op == "/" and len(args) == 2 and all(isinstance(x, OpaqueSize) for x in args):
            numerator, denominator = args
            if numerator.record != denominator.record or denominator.elements == 0:
                raise Unsupported("unrelated opaque sizeof operands")
            return self.const(*typ, numerator.elements // denominator.elements)
        updates = {"++": "add", "--": "sub", "+=": "add", "-=": "sub",
                   "*=": "mul", "/=": "div", "%=": "rem", "&=": "and", "|=": "or", "^=": "xor"}
        if op in updates:
            old = args[0]
            rhs = args[1] if len(args) == 2 else self.const(*typ, 1)
            if (old.bits < self.unit["integer_bits"]["int"] or
                    typ != (old.bits, old.signed) or typ != (rhs.bits, rhs.signed)):
                raise Unsupported("compound assignment with promotions")
            operation = updates[op]
            update = self.binary if operation in ("and", "or", "xor") else self.arithmetic
            new = update(operation, old, rhs)
            lhs = edges[0]["src"]
            if (lhs in self.frame.locals or lhs in self.frame.references or
                    (lhs in self.frame.locations and self.graph.nodes[lhs]["kind"] == "object")):
                dest = self.reference(lhs)
                self.write(dest.target, new, dest.offset)
                return old if node.get("postfix") else new
            # For an indirect update the frontend emits a separate store
            # using this new value, and returns the load for postfix uses.
            if self.graph.nodes[lhs].get("opcode") != "load":
                raise Unsupported("unsupported assignment target")
            return new
        if len(args) == 1:
            a = args[0]
            if op in ("IntegralCast", "IntegralToBoolean", "NoOp", "+"):
                return self.convert(a, *typ)
            if op == "!":
                return self.convert(self.invert(a), *typ)
            if op == "-":
                return self.arithmetic("sub", self.const(*typ, 0), a)
            if op == "~":
                return self.binary("xor", a, self.const(*typ, -1))
        if len(args) == 2:
            a, b = args
            if op in ("<<", ">>"):
                amount = self.convert(b, a.bits, False)
                self.assume(self.binary("ult", amount, self.const(a.bits, False, a.bits)))
                if a.signed:
                    zero = self.const(a.bits, True, 0)
                    self.assume(self.invert(self.binary("slt", a, zero)))
                result = self.binary("shl" if op == "<<" else "lshr", a, amount)
                if op == "<<" and a.signed:
                    self.assume(self.invert(self.binary("slt", result, zero)))
                    self.assume(self.binary("eq", self.binary("lshr", result, amount), a))
                return result
            if op in ("+", "-", "*", "/", "%"):
                return self.arithmetic({"+": "add", "-": "sub", "*": "mul",
                                        "/": "div", "%": "rem"}[op], a, b)
            if op in ("&", "|", "^"):
                return self.binary({"&": "and", "|": "or", "^": "xor"}[op], a, b)
            if op in ("==", "!="):
                equal = self.binary("eq", a, b)
                return self.convert(equal if op == "==" else self.invert(equal), *typ)
            if op in ("<", "<=", ">", ">="):
                if op.startswith(">"):
                    a, b = b, a
                cmp = ("s" if a.signed else "u") + ("le" if "=" in op else "lt")
                return self.convert(self.binary(cmp, a, b), *typ)
        raise Unsupported(f"unsupported scalar operation {op}")

    def pointer_choices(self, obj, offset):
        # Pointer selection must preserve the identity and lifetime of the
        # chosen row. Fork on the matching slot, newest assignment first.
        choices = []
        for index, ptr in reversed(obj.writes):
            if offset.literal is not None and index.literal is not None:
                if offset.literal != index.literal:
                    continue
                if not choices:
                    return ptr
            choices.append((self.binary("eq", offset, index), ptr))
        if not choices:
            raise Unsupported("unavailable pointer slot")
        return choices

    def input_value(self, typ, item):
        bits, signed = typ
        limit = 1 << (bits - int(signed))
        if type(item) is not int or not -(limit if signed else 0) <= item < limit:
            raise ValueError("Input value outside parameter type")
        return self.const(*typ, item)

    def input_pointer(self, name, items):
        if items is None:
            return self.address(None)
        element = name[:-1].strip()
        if isinstance(items, (str, bytes)):
            if element not in ("char", "signed char", "unsigned char"):
                raise ValueError("Text and byte strings require a character pointer")
            data = items.encode("utf-8") if isinstance(items, str) else items
            if self.unit["integer_bits"]["char"] != 8:
                raise Unsupported("non-octet string")
            signed = self.integer(element)[1]
            items = [b - 256 if signed and b >= 128 else b for b in data] + [0]
        if not isinstance(items, (list, tuple)) or not 1 <= len(items) <= 128:
            raise ValueError("Expected 1 to 128 elements or a null pointer")
        if element.endswith("*"):
            if element.count("*") != 1:
                raise Unsupported("pointer nesting beyond two levels")
            obj = Storage(None, len(items), array=True, slot_type=element)
        else:
            obj = Storage(self.integer(element), len(items), array=True)
        for index, item in enumerate(items):
            if obj.slot_type:
                v = self.input_pointer(element, item)
            elif item is None:
                v = self.emit(*obj.element, "var", obj.element[0])
            else:
                v = self.input_value(obj.element, item)
            self.write(obj, v, self.const(64, False, index))
        return self.address(obj)

    def vector_element(self, name):
        match = re.fullmatch(r"(?:const )?std::vector<\s*([^,>]+)(?:,[^>]*)?>\s*&?", name)
        return match.group(1).strip() if match else None

    def input_vector(self, element, items):
        if isinstance(items, dict):
            if (not {"length"} <= set(items) <= {"length", "fill"} or
                    type(items["length"]) is not int or not 0 <= items["length"] <= 2**31):
                raise ValueError("Expected a nonnegative vector length")
            obj = Storage(self.integer(element), items["length"], array=True)
            if "fill" in items:
                obj.fill = self.input_value(obj.element, items["fill"])
            return obj
        if not isinstance(items, (list, tuple)) or len(items) > 128:
            raise ValueError("Expected 0 to 128 vector elements")
        obj = Storage(self.integer(element), len(items), array=True)
        for index, item in enumerate(items):
            value = (self.emit(*obj.element, "var", obj.element[0]) if item is None
                     else self.input_value(obj.element, item))
            self.write(obj, value, self.const(64, False, index))
        return obj

    def enter(self, fn, call=None, arguments=None, memory=None, inputs=None, fields=None,
              containers=None, this_fields=None):
        if len(self.frames) >= 12:
            raise Unsupported("call depth")
        g = self.graph
        children = list(g.related(fn, "contains"))
        block = next((k for k in children if g.nodes[k]["kind"] == "block"), None)
        self.frames.append(Frame(fn, block, call))
        if (not block or g.nodes[fn].get("incomplete") or
                self.unit.get("mode") != "semantic" or not self.unit.get("integer_bits")):
            raise Unsupported("incomplete function or target")
        if this_fields is not None:
            if not g.nodes[fn].get("method") or not isinstance(this_fields, dict):
                raise ValueError("Method field bindings require a method and field dictionary")
            receivers = [key for key in children if g.nodes[key]["kind"] == "receiver"]
            if not receivers:
                raise Unsupported("missing method receiver")
            this_type = g.nodes[receivers[0]].get("spelling") or self.spelling(receivers[0])
            if not this_type.endswith("*"):
                raise Unsupported("unsupported method receiver")
            obj = Storage(None, 1, slot_type="opaque:" + self.record_type(this_type[:-1].strip()))
            self.field_bindings[obj] = this_fields
            for receiver in receivers:
                self.frame.values[receiver] = self.address(obj)
        params = [k for k in children if g.nodes[k]["kind"] == "parameter"]
        if arguments is None:
            slots = {g.nodes[k]["index"] for k in params if self.spelling(k).endswith("*")}
            vectors = {g.nodes[k]["index"] for k in params
                       if self.vector_element(self.spelling(k))}
            scalars = {g.nodes[k]["index"] for k in params} - slots - vectors
            for bindings, allowed, kind in ((memory, slots, "pointer"), (inputs, scalars, "scalar")):
                if bindings is not None and (not isinstance(bindings, dict) or any(
                        type(i) is not int or i not in allowed for i in bindings)):
                    raise ValueError(f"Bindings must name {kind} parameter indices")
            if fields is not None and (not isinstance(fields, dict) or any(
                    type(i) is not int or i not in slots or not isinstance(values, dict) or
                    any(not isinstance(name, str) or not isinstance(value, (int, list, tuple, str, bytes, dict, type(None)))
                        for name, value in values.items()) for i, values in fields.items())):
                raise ValueError("Field bindings must name pointer parameters and field values")
            if containers is not None and (not isinstance(containers, dict) or any(
                    type(i) is not int or i not in vectors for i in containers)):
                raise ValueError("Container bindings must name vector parameters")
        elif len(params) != len(arguments):
            raise Unsupported("call arity")
        for key in params:
            index = g.nodes[key]["index"]
            name = self.spelling(key)
            element = self.vector_element(name)
            if element and arguments is None and containers and index in containers:
                wrapper = self.declare(key)
                self.vectors[wrapper] = self.input_vector(element, containers[index])
                continue
            if arguments is not None and name.endswith("&"):
                ref = arguments[index]
                if isinstance(ref, Value):
                    # A literal bound to const T& lives for the whole call.
                    self.write(self.declare(key), ref)
                    continue
                if (not isinstance(ref, Pointer) or not ref.target or not ref.target.live or
                        ref.target.element != self.integer(name[:-1].strip())):
                    raise Unsupported("incompatible scalar reference")
                self.frame.references[key] = ref
                continue
            obj = self.declare(key)
            if arguments is not None:
                value = arguments[index]
            elif memory and index in memory:
                value = self.input_pointer(name, memory[index])
            elif inputs and index in inputs:
                value = self.input_value(obj.element, inputs[index])
            elif obj.element is None:
                if not name.endswith("*"):
                    raise Unsupported("unbound aggregate parameter")
                pointee = name[:-1].strip()
                try:
                    self.integer(pointee)
                except Unsupported:
                    target = Storage(None, 1, slot_type="opaque:" + self.record_type(pointee))
                    value = self.address(target, self.emit(1, False, "var", 1))
                    if fields and index in fields:
                        self.field_bindings[target] = fields[index]
                else:
                    raise Unsupported("unbound pointer parameter")
            else:
                value = self.emit(*obj.element, "var", obj.element[0])
            self.write(obj, value)

    def invoke(self, key):
        g = self.graph
        node = g.nodes[key]
        receivers = list(g.related(key, "receiver", reverse=True))
        if receivers:
            if len(receivers) != 1:
                raise Unsupported("ambiguous member receiver")
            receiver = self.get(receivers[0])
            if not isinstance(receiver, Pointer) or receiver.target not in self.vectors:
                raise Unsupported("member call")
            elements = self.vectors[receiver.target]
            if node.get("name") in ("size", "empty"):
                size = self.extent(elements)
                self.frame.values[key] = (size if node["name"] == "size" else
                                          self.invert(size))
                return False
            if node.get("name") == "operator[]":
                arguments = [e for e in g.incoming[key] if e["kind"] == "argument"]
                if len(arguments) != 1 or arguments[0]["index"] != 0:
                    raise Unsupported("vector index arity")
                index = self.convert(self.get(arguments[0]["src"]), 64, False)
                self.frame.values[key] = Pointer(elements, index, receiver.present)
                return False
            raise Unsupported("unmodeled vector member")
        if node.get("indirect"):
            callee = list(g.related(key, "callee", reverse=True))
            pointer = self.get(callee[0]) if len(callee) == 1 else None
            targets = [pointer.target] if isinstance(pointer, FunctionPointer) else []
            if not targets:
                raise Unsupported("unresolved indirect call")
        else:
            targets = list(g.related(key, "calls"))
        references = set()
        if len(targets) == 1:
            references = {g.nodes[p]["index"] for p in g.related(targets[0], "contains")
                          if g.nodes[p]["kind"] == "parameter" and self.spelling(p).endswith("&")}
        args = {}
        for edge in g.incoming[key]:
            if edge["kind"] == "argument":
                index, arg = edge["index"], edge["src"]
                borrowed = index in references and g.nodes[arg]["kind"] != "constant"
                args[index] = self.reference(arg) if borrowed else self.get(arg)
        if len(targets) == 1:
            self.enter(targets[0], key, args)
            return True
        if node.get("symbol") in ("setjmp", "_setjmp", "__sigsetjmp"):
            # The first invocation returns zero. A later longjmp return is
            # deliberately left open, so this model cannot establish UNSAT.
            self.frame.values[key] = self.const(*self.type_of(key), 0)
            self.unexplored.add("longjmp continuation")
            return False
        symbol = node.get("symbol")
        if symbol == "memcpy" and not targets and len(args) == 3:
            destination, source, size = (args.get(i) for i in range(3))
            if (not isinstance(destination, Pointer) or not isinstance(source, Pointer) or
                    destination.target is None or source.target is None or
                    destination.target is source.target or destination.offset.literal != 0 or
                    source.offset.literal != 0 or not isinstance(size, OpaqueSize) or
                    size.elements != 1 or
                    destination.target.slot_type != "opaque:" + size.record or
                    source.target.slot_type != "opaque:" + size.record):
                raise Unsupported("unsupported memcpy range")
            self.checked(destination.present)
            self.checked(source.present)
            self.write(destination.target, self.aggregate(source.target))
            self.frame.values[key] = destination
            return False
        if symbol == "memset" and not targets and len(args) == 3:
            pointer, fill, size = (args.get(i) for i in range(3))
            if (not isinstance(pointer, Pointer) or pointer.target is None or
                    pointer.offset.literal != 0 or not isinstance(fill, Value) or
                    fill.literal != 0 or not isinstance(size, OpaqueSize) or
                    pointer.target.slot_type != "opaque:" + size.record):
                raise Unsupported("unsupported memset range")
            self.checked(pointer.present)
            pointer.target.fields.clear()
            pointer.target.writes.clear()
            pointer.target.zeroed = True
            self.field_bindings.pop(pointer.target, None)
            self.frame.values[key] = pointer
            return False
        if not targets and not node.get("indirect") and symbol in self.external_models:
            if self.external_models[symbol] == {"effect": "no_return"}:
                self.models_used.add(symbol)
                raise Terminated
            if self.external_models[symbol] != {"effect": "havoc_arguments"}:
                raise Unsupported("invalid external call model")
            for argument in args.values():
                if isinstance(argument, Pointer):
                    if argument.target is None:
                        if argument.present.literal != 0:
                            raise Unsupported("unknown external argument target")
                        continue
                    self.checked(argument.present)
                    self.havoc_storage(argument.target)
                elif isinstance(argument, FunctionPointer):
                    raise Unsupported("external callback effect")
            result_type = self.spelling(key)
            self.frame.values[key] = (None if result_type == "void" else
                                      self.emit(*self.integer(result_type), "var",
                                                self.integer(result_type)[0]))
            self.models_used.add(symbol)
            return False
        if targets or node.get("status") == "unresolved" or len(args) != 1:
            raise Unsupported("unresolved call")
        if node.get("symbol") == "malloc" and any(g.related(key, "allocate", reverse=True)):
            if not isinstance(args[0], Value) or args[0].signed:
                raise Unsupported("expected size_t allocation")
            size = self.convert(args[0], 64, False)
            obj = Storage(None, None, array=True, heap_bytes=size)
            self.frame.values[key] = self.address(obj, self.emit(1, False, "var", 1))
        elif node.get("symbol") == "free" and isinstance(args[0], Pointer):
            pointer = args[0]
            if pointer.target is not None:
                if (pointer.target.heap_bytes is None and not pointer.target.owned) or not pointer.target.live:
                    raise Unsupported("invalid release")
                self.assume(self.invert(pointer.offset))
                pointer.target.live = False
            self.frame.values[key] = None
        else:
            raise Unsupported("unmodeled call")
        return False

    def initialize(self, key, initializers):
        for edge in initializers.get((self.frame.block, key), ()):
            self.write(self.frame.locals[edge["dst"]], self.get(edge["src"]))

    def query_value(self, value, expected):
        if not isinstance(value, Value):
            raise Unsupported("missing scalar query value")
        limit = 1 << (value.bits - int(value.signed))
        if not (-(limit if value.signed else 0) <= expected < limit):
            raise Unsupported("query outside scalar type")
        self.assume(self.binary("eq", value, self.const(value.bits, value.signed, expected)))
        return "\n".join(self.lines + ["check", ""])

    def finish(self, key, initializers, expected):
        frame = self.frame
        result = next(self.graph.related(key, "return", reverse=True), None)
        value = self.get(result) if result else None
        for obj in frame.locals.values():
            obj.live = False
        self.frames.pop()
        if self.frames:
            name = self.spelling(frame.call)
            if isinstance(value, Pointer):
                if not name.endswith("*") or (value.target and not value.target.live):
                    raise Unsupported("expired or mismatched pointer return")
            elif name != "void":
                if not isinstance(value, Value) or self.integer(name) != (value.bits, value.signed):
                    raise Unsupported("missing or incompatible return value")
            elif value is not None:
                raise Unsupported("incompatible void return")
            self.frame.values[frame.call] = value
            self.initialize(frame.call, initializers)
            return [self]
        return self.query_value(value, expected)

    def out_of_bounds(self, key):
        node = self.graph.nodes[key]
        bound = node.get("bound")
        index = next(self.graph.related(key, "index", reverse=True), None)
        if index is not None and type(bound) is int and 0 <= bound < 1 << 64:
            value = self.get(index)
            if not isinstance(value, Value):
                raise Unsupported("non-scalar access index")
            widened = self.convert(value, 64, False)
            return self.invert(self.binary("ult", widened, self.const(64, False, bound)))
        relation = "read" if node["opcode"] == "load" else "write"
        bases = [edge["src"] for edge in self.graph.incoming[key]
                 if edge["kind"] == relation and edge.get("status") != "inferred"]
        if len(bases) != 1:
            raise Unsupported("ambiguous access base")
        pointer = self.get(bases[0])
        if not isinstance(pointer, Pointer) or pointer.target is None or not pointer.target.live:
            raise Unsupported("invalid access base")
        value = self.get(index) if index is not None else pointer.offset
        if not isinstance(value, Value):
            raise Unsupported("non-scalar access index")
        widened = self.convert(value, 64, False)
        if type(bound) is int and 0 <= bound < 1 << 64:
            return self.invert(self.binary("ult", widened, self.const(64, False, bound)))
        self.checked(pointer.present)
        if pointer.target.extent is None:
            raise Unsupported("unknown dynamic extent")
        offset = self.binary("add", pointer.offset, widened) if index is not None else widened
        wraps = (self.invert(self.binary("ule", pointer.offset, offset)) if index is not None
                 else self.const(1, False, 0))
        upper = self.invert(self.binary("ult", offset, self.extent(pointer.target)))
        bad = self.binary("or", wraps, upper)
        if value.signed:
            negative = self.binary("slt", value, self.const(value.bits, True, 0))
            bad = self.binary("or", bad, negative)
        return bad

    def step(self, initializers, expected, goal=None):
        """Run to the next block boundary, call, or return."""
        g = self.graph
        frame = self.frame
        block = frame.block
        if frame.position == 0:
            if frame.visited.get(block, 0) >= self.loop_unroll:
                raise Unsupported("loop unroll limit")
            frame.visited[block] = frame.visited.get(block, 0) + 1
            self.path.append(block)
            for guard in g.incoming[block]:
                if guard["kind"] == "guard":
                    value = self.get(guard["src"])
                    self.assume(self.truth(value) if guard["truth"] else self.invert(value))
        if self.deferred_access is not None:
            key, op, previous = self.deferred_access
            self.deferred_access = None
            self.assume(self.invert(self.out_of_bounds(key)))
            frame.values[key] = self.operation(key, op, previous)
            self.initialize(key, initializers)
        instructions = list(g.related(block, "contains"))
        while frame.position < len(instructions):
            key = instructions[frame.position]
            frame.position += 1
            node = g.nodes[key]
            kind, op = node["kind"], node.get("opcode")
            if kind == "constant":
                spelling = self.spelling(key)
                string = re.fullmatch(r"(const )?char\[(\d+)\]", spelling)
                if string and isinstance(node.get("value"), str):
                    frame.values[key] = self.address(Storage(self.integer("char"),
                                                             int(string[2]), array=True))
                else:
                    frame.values[key] = self.const(*self.type_of(key), node["value"])
            elif kind == "object" and node["storage"] == "stack":
                self.declare(key)
            elif kind == "object" and node["storage"] == "field":
                self.bind_field(key)
            elif kind == "receiver" and key in frame.values:
                pass
            elif kind == "call":
                if goal is not None and goal[0] == "call" and key == goal[1]:
                    argument = next((edge["src"] for edge in g.incoming[key]
                                     if edge["kind"] == "argument" and edge["index"] == goal[2]), None)
                    if argument is None:
                        raise Unsupported("missing call argument")
                    return self.query_value(self.get(argument), expected)
                if self.invoke(key):
                    return [self]
            elif kind != "operation":
                raise Unsupported(f"unsupported node {kind}")
            elif op == "return":
                if goal is not None and len(self.frames) == 1:
                    return None
                return self.finish(key, initializers, expected)
            elif goal is not None and goal[0] == "bounds" and key == goal[1]:
                if len(goal) < 3 or not goal[2]:
                    return self.query_value(self.out_of_bounds(key), expected)
                witness = self.fork()
                query = witness.query_value(witness.out_of_bounds(key), expected)
                self.deferred_access = (key, op, frame.previous)
                return Probe(query, self)
            elif op == "begin_scope":
                for obj in g.related(key, "lifetime_start", reverse=True):
                    self.declare(obj)
            elif op == "end_scope":
                for obj in g.related(key, "lifetime_end", reverse=True):
                    storage = frame.locals.pop(obj)
                    # Return expressions are evaluated before scope cleanup.
                    # A direct reference to a local is the declaration node,
                    # so keep its final rvalue while retiring its storage.
                    if node.get("ast", "ReturnStmt") == "ReturnStmt" and storage.writes and not storage.array:
                        frame.values[obj] = self.read(storage, None)
                    storage.live = False
            else:
                value = self.operation(key, op, frame.previous)
                if isinstance(value, list):
                    paths = []
                    for hit, ptr in value:
                        frame.values[key] = ptr
                        path = self.fork()
                        path.assume(hit)
                        path.initialize(key, initializers)
                        paths.append(path)
                        self.assume(self.invert(hit))
                    return paths
                frame.values[key] = value
            self.initialize(key, initializers)
        successors = list(g.related(block, "next", "true", "false"))
        if not successors or any(g.related(block, "exceptional")):
            raise Unsupported("unsupported continuation")
        paths = [self.fork() for _ in successors[1:]] + [self]
        for successor, path in zip(successors, paths):
            path.frame.previous = block
            path.frame.block = successor
            path.frame.position = 0
        return paths


def check_return(graph, function, expected, *, tool="xair_scalar_check", budget=64, timeout=5,
                 memory=None, inputs=None, fields=None, containers=None, this_fields=None,
                 loop_unroll=1,
                 external_models=None, _goal=None):
    """Check for a defined execution returning an integer. Each block entry
    or call continuation costs one step. Timeout applies per native query.
    Recursion is bounded to 12 frames. Unsupported paths preclude UNSAT.
    Bind pointer parameters by position to distinct arrays of ints or
    symbolic elements (None). A binding of None denotes a null pointer.
    For T** supply a list of T* bindings, one per row. Character strings
    and bytes receive a trailing zero, strings use UTF-8. Scalar inputs
    (including T& roots) bind integer values by position, omitted ones
    are symbolic. Separate root bindings describe distinct storage.
    """
    if (type(expected) is not int or type(loop_unroll) is not int or
            not 1 <= loop_unroll <= 64 or budget < 1 or timeout <= 0):
        raise ValueError("Expected an integer result and positive limits")
    if graph.nodes[function]["kind"] != "function":
        raise ValueError("Expected a function ID")
    if external_models is not None and (not isinstance(external_models, dict) or any(
            not isinstance(name, str) or model not in (
                {"effect": "havoc_arguments"}, {"effect": "no_return"})
            for name, model in external_models.items())):
        raise ValueError("External models must declare supported effects")
    initializers = defaultdict(list)
    for edge in graph.edges:
        if edge.get("initializer"):
            initializers[edge["block"], edge["after"]].append(edge)
    goal_distance = {}
    if _goal is not None:
        block = next(graph.related(_goal[1], "contains", reverse=True), None)
        if block is not None:
            if _goal[0] == "bounds":
                seen = set()
                pending = list(graph.related(block, "next", "true", "false"))
                repeats = False
                while pending:
                    current = pending.pop()
                    if current == block:
                        repeats = True
                        break
                    if current not in seen:
                        seen.add(current)
                        pending.extend(graph.related(current, "next", "true", "false"))
                _goal = (*_goal, repeats)
            goal_distance[block] = 0
            queue = deque([block])
            while queue:
                current = queue.popleft()
                for predecessor in graph.related(current, "next", "true", "false",
                                                 "exceptional", reverse=True):
                    if predecessor not in goal_distance:
                        goal_distance[predecessor] = goal_distance[current] + 1
                        queue.append(predecessor)
    todo = [Path(graph, loop_unroll, external_models)]
    reasons = set()
    sites = set()
    checked_paths = []
    failed_paths = []
    checked = steps = 0

    def infeasible(path):
        # Only a proved infeasible prefix may be discarded.
        query = "\n".join(path.lines + ["check", ""])
        probe = subprocess.run([str(tool)], input=query, text=True,
                               capture_output=True, timeout=timeout)
        return not probe.returncode and probe.stdout.strip() == "unsat"

    while todo and steps < budget:
        path = todo.pop()
        steps += 1
        try:
            if not path.frames:
                path.enter(function, memory=memory, inputs=inputs, fields=fields,
                           containers=containers, this_fields=this_fields)
            elif not path.frame.visited and any(
                    frame.function == path.frame.function for frame in path.frames[:-1]):
                # Avoid consuming the depth budget on an infeasible recursive
                # call. A failed prefix query never discards the path.
                if infeasible(path):
                    continue
            try:
                query = path.step(initializers, expected, _goal)
            except Unsupported:
                # A guarded row (e.g. a null sentinel) can be unreachable.
                if any(line.startswith("assume ") for line in path.lines) and infeasible(path):
                    checked += 1
                    continue
                raise
            if isinstance(query, list):
                # LIFO worklist: place blocks closer to the target last so
                # they are explored first, while retaining other branches.
                ordered = sorted(query, key=lambda child: goal_distance.get(
                    child.frame.block, 1 << 30) if child.frames else 1 << 30,
                    reverse=True) if goal_distance else query
                for child in ordered:
                    # Discard only prefixes the solver proves impossible.
                    # This keeps wide cleanup CFGs from consuming the block
                    # budget on paths ruled out by entry bindings.
                    try:
                        impossible = infeasible(child)
                    except (subprocess.TimeoutExpired, OSError):
                        impossible = False
                    if impossible:
                        checked += 1
                    else:
                        todo.append(child)
                continue
            if query is None:
                continue
            continuation = query.continuation if isinstance(query, Probe) else None
            query = query.query if isinstance(query, Probe) else query
            result = subprocess.run([str(tool)], input=query, text=True, capture_output=True,
                                    timeout=timeout)
            checked += 1
            answer = result.stdout.strip()
            if len(checked_paths) < 16:
                checked_paths.append(dict(answer=answer, blocks=list(path.path),
                                          unexplored=sorted(path.unexplored)))
            if result.returncode or answer not in ("sat", "unsat"):
                reasons.add("solver error or unknown")
            elif answer == "sat":
                return dict(status="sat", checked=checked, path=path.path, constraints=query,
                            unexplored=sorted(path.unexplored),
                            external_models_used=sorted(path.models_used))
            reasons.update(path.unexplored)
            if continuation is not None:
                todo.append(continuation)
        except Terminated:
            checked += 1
            if len(checked_paths) < 16:
                checked_paths.append(dict(answer="unsat", blocks=list(path.path),
                                          external_models_used=sorted(path.models_used)))
        except Unsupported as exc:
            reason = str(exc)
            reasons.add(reason)
            if len(failed_paths) < 16:
                failed_paths.append(dict(reason=reason, blocks=list(path.path)))
            if path.frames:
                frame = path.frame
                instructions = list(graph.related(frame.block, "contains"))
                if 0 < frame.position <= len(instructions):
                    node = graph.nodes[instructions[frame.position-1]]
                    origin = node.get("origin", {})
                    sites.add((reason, origin.get("file"), origin.get("line"),
                               node.get("opcode", node["kind"])))
        except (KeyError, AttributeError) as exc:
            reason = "missing or uninitialized scalar"
            reasons.add(reason)
            if len(failed_paths) < 16:
                failed_paths.append(dict(reason=reason, detail=str(exc), blocks=list(path.path)))
            if path.frames:
                frame = path.frame
                instructions = list(graph.related(frame.block, "contains"))
                if 0 < frame.position <= len(instructions):
                    node = graph.nodes[instructions[frame.position-1]]
                    origin = node.get("origin", {})
                    sites.add((reason, origin.get("file"), origin.get("line"),
                               node.get("opcode", node["kind"])))
        except subprocess.TimeoutExpired:
            reasons.add("timeout")
        except OSError as exc:
            return dict(status="unknown", checked=checked, reasons=[str(exc)])
    if todo:
        reasons.add("budget")
    if not checked and not reasons:
        reasons.add("target node not reached" if _goal else "no return path")
    result = dict(status="unknown" if reasons else "unsat", checked=checked,
                  reasons=sorted(reasons))
    if checked_paths:
        result["checked_paths"] = checked_paths
    if failed_paths:
        result["failed_paths"] = failed_paths
    if sites:
        result["sites"] = [dict(reason=reason, file=file, line=line, operation=op)
                           for reason, file, line, op in sorted(sites, key=lambda site: tuple(map(str, site)))]
    return result


def check_call_argument(graph, function, call, index, expected, *, tool="xair_scalar_check",
                        budget=64, timeout=5, memory=None, inputs=None, fields=None,
                        containers=None,
                        this_fields=None,
                        loop_unroll=1, external_models=None):
    """Check whether a defined source path reaches a call with an integer argument value."""
    if call not in graph.nodes or graph.nodes[call]["kind"] != "call" or type(index) is not int or index < 0:
        raise ValueError("Expected a call ID and nonnegative argument index")
    return check_return(graph, function, expected, tool=tool, budget=budget, timeout=timeout,
                        memory=memory, inputs=inputs, fields=fields, containers=containers,
                        this_fields=this_fields,
                        loop_unroll=loop_unroll,
                        external_models=external_models,
                        _goal=("call", call, index))


def check_out_of_bounds(graph, function, access, *, tool="xair_scalar_check", budget=64,
                        timeout=5, memory=None, inputs=None, fields=None, containers=None,
                        this_fields=None,
                        loop_unroll=1,
                        external_models=None):
    """Find a modeled path reaching a source access outside a known array bound."""
    if access not in graph.nodes or graph.nodes[access].get("opcode") not in ("load", "store"):
        raise ValueError("Expected a load or store ID")
    return check_return(graph, function, 1, tool=tool, budget=budget, timeout=timeout,
                        memory=memory, inputs=inputs, fields=fields, containers=containers,
                        this_fields=this_fields,
                        loop_unroll=loop_unroll,
                        external_models=external_models,
                        _goal=("bounds", access))
