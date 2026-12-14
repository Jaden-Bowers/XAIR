"""Lower main-file Clang JSON AST definitions to the shared graph.

Clang offsets are bytes. Clang's AST pointer IDs are useful only during this
invocation and must never become persisted identities.
"""
from bisect import bisect_right
import re


def _type(node):
    return node.get("type", {}).get("qualType", "")


def _dimensions(node):
    spelling = node.get("type", {}).get("desugaredQualType", _type(node))
    if "(*" in spelling:  # Pointer to an array, not an array object.
        return []
    return [int(x) if x.isdecimal() else x for x in re.findall(r"\[([^]]*)\]", spelling)]


def _children(node):
    return node.get("inner", [])


def _has_label(node):
    return node.get("kind") == "LabelStmt" or any(_has_label(n) for n in _children(node))


def _strip(node):
    while node.get("kind") in ("ParenExpr", "ImplicitCastExpr") and _children(node):
        node = _children(node)[0]
    return node


def _direct(node):
    ref = _strip(node).get("referencedDecl", {})
    return ref if ref.get("kind") == "FunctionDecl" else {}


def _exact_cast(typ, value):
    """Only fold integers representable even at the C minimum target widths."""
    if not isinstance(value, int):
        return None
    unsigned = typ.startswith("unsigned ")
    base = typ.replace("unsigned ", "").replace("signed ", "").removesuffix(" int")
    width = {"char": 8, "short": 16, "int": 16, "long": 32, "long long": 64}.get(base)
    if width:
        maximum = (1 << (width if unsigned else width-1)) - 1
        minimum = 0 if unsigned or typ == "char" else -maximum
        if minimum <= value <= maximum:
            return value
    return None


def lower(ast, text, path, graph):
    """Append one translation unit. The caller supplies unmodified source text."""
    _Unit(graph, text, path).run(ast)


class _Unit:
    def __init__(self, graph, text, path):
        self.graph = graph
        self.path = path
        self.text = text.encode("utf-8")
        self.lines = [0] + [m.end() for m in re.finditer(b"\n", self.text)]
        self.types = {}
        self.decls = {}
        self.enumerators = {}
        self.enum_repr = {}
        self.header_globals = {}
        self.symbols = {}
        self.defaults = {}
        self.constructors = {}
        self.allocators = {}
        self.methods = {}
        self.field_offsets = {}
        self.fields = {}
        self.destructors = set()
        self.block = None
        self.fn = None
        self.scopes = []
        self.loops = []
        self.handlers = []
        self.caught = []
        self.temps = []
        self.temp_paths = {}
        self.bases = {}
        self.failure_actions = []

    def origin(self, node):
        span = node.get("range", {})
        start = span.get("begin", node.get("loc", {}))
        loc = start.get("expansionLoc", start)
        end = span.get("end", loc)
        end = end.get("expansionLoc", end)
        offset = loc.get("offset", 0)
        line = bisect_right(self.lines, offset)
        result = dict(file=self.path, line=line, column=offset-self.lines[line-1]+1,
                      offset=offset, end=end.get("offset", offset)+end.get("tokLen", 0))
        if "spellingLoc" in start:
            result["spelling"] = start["spellingLoc"]
        return result

    def gap(self, node, what=None):
        self.graph.diagnostics.append(dict(
            origin=self.origin(node), severity="warning", status="unresolved",
            message="Unsupported source semantics: " + (what or node.get("kind", "unknown"))))
        if self.fn:
            self.graph.nodes[self.fn]["incomplete"] = True

    def emit(self, kind, node, **attrs):
        ident = self.graph.node(kind, origin=self.origin(node), ast=node.get("kind"), **attrs)
        if self.block:
            self.graph.edge(self.block, ident, "contains")
        typ = node.get("type", {})
        if typ:
            key = (_type(node), typ.get("desugaredQualType", _type(node)))
            if key not in self.types:
                self.types[key] = self.graph.node("type", name=key[0], canonical=key[1],
                                                  dimensions=_dimensions(node))
            self.graph.edge(ident, self.types[key], "type")
        return ident

    def new_block(self, node):
        ident = self.graph.node("block", origin=self.origin(node))
        self.graph.edge(self.fn, ident, "contains")
        return ident

    def obj(self, node, storage):
        dims = _dimensions(node)
        extent = dims[0] if dims else None
        attrs = dict(storage=storage, name=node.get("name", ""), extent=extent)
        if storage == "field":
            attrs.update(is_arrow=node.get("isArrow", False),
                         declaration_offset=self.field_offsets.get(node.get("referencedMemberDecl")))
        if len(dims) == 1 and re.fullmatch(r"(?:const |volatile |signed |unsigned )*char\s*\[\d+\]", _type(node)):
            attrs["extent_bytes"] = extent
        return self.emit("object", node, **attrs)

    @staticmethod
    def legacy_integer(node):
        """Older Clang dumps omit ConstantExpr.value. Stay within portable signed int."""
        if _type(node) != "int":
            return None
        args = [_Unit.legacy_integer(child) for child in _children(node)]
        if None in args:
            return None
        kind, op = node["kind"], node.get("opcode")
        if kind == "IntegerLiteral":
            value = int(node["value"])
        elif kind in ("ConstantExpr", "ParenExpr") and len(args) == 1:
            value = args[0]
        elif kind == "UnaryOperator" and op in ("+", "-") and len(args) == 1:
            value = -args[0] if op == "-" else args[0]
        elif kind == "BinaryOperator" and op == "<<" and len(args) == 2 and (
                args[0] >= 0 and 0 <= args[1] < 16):
            value = args[0] << args[1]
        else:
            return None
        return _exact_cast("int", value)

    def enum_values(self, decl):
        # Clang stores the evaluated integer on ConstantExpr. Only an
        # enumerator without an initializer inherits the running value.
        value = -1
        for item in _children(decl):
            if item.get("kind") != "EnumConstantDecl":
                continue
            init = next((c for c in _children(item) if not c["kind"].endswith("Attr")), None)
            if init:
                while init.get("kind") == "ImplicitCastExpr" and _children(init):
                    init = _children(init)[0]
                raw = str(init.get("value", ""))
                value = int(raw) if init["kind"] == "ConstantExpr" and re.fullmatch(r"-?\d+", raw) else None
                if value is None and init.get("valueCategory") == "rvalue":
                    value = self.legacy_integer(init)
            elif value is not None:
                value += 1
            if value is not None:
                self.enumerators[item["id"]] = value

    def run(self, ast):
        bodies = []
        globals_to_init = []

        def visit(node, specialization=False, prefix=""):
            if node.get("isImplicit"):
                return
            kind = node.get("kind")
            loc = node.get("loc", {})
            header = "includedFrom" in loc.get("expansionLoc", loc)
            if kind in ("FunctionTemplateDecl", "ClassTemplateDecl"):
                concrete = [child for child in _children(node)
                            if child.get("kind") == "ClassTemplateSpecializationDecl" or
                            any(arg.get("kind") == "TemplateArgument" for arg in _children(child))]
                for child in concrete:
                    visit(child, True, prefix)
                if not concrete and not header:
                    self.gap(node, kind + " without instantiation")
            elif kind in ("RecordDecl", "CXXRecordDecl", "NamespaceDecl", "LinkageSpecDecl",
                          "ClassTemplateSpecializationDecl"):
                if node.get("definitionData", {}).get("dtor", {}).get("nonTrivial"):
                    self.destructors.add(node.get("name"))
                    if prefix and node.get("name"):
                        self.destructors.add(prefix + node["name"])
                if node.get("completeDefinition") and node.get("name"):
                    self.bases.setdefault(node["name"], []).append(node.get("bases", []))
                    if prefix:
                        self.bases[prefix + node["name"]] = [node.get("bases", [])]
                if node.get("name") and kind != "LinkageSpecDecl":
                    prefix += node["name"] + "::"
                for child in _children(node):
                    visit(child, specialization or kind == "ClassTemplateSpecializationDecl", prefix)
            elif kind in ("FunctionDecl", "CXXMethodDecl", "CXXConstructorDecl", "CXXDestructorDecl"):
                self.symbols[node["id"]] = node.get("mangledName", node["name"])
                if node["name"] in ("operator new", "operator new[]"):
                    self.allocators[node["id"]] = node
                if kind == "CXXConstructorDecl":
                    self.constructors.setdefault((node["name"], _type(node)), set()).add(node["id"])
                params = (c for c in _children(node) if c.get("kind") == "ParmVarDecl")
                for index, param in enumerate(params):
                    if param.get("init") and _children(param):
                        self.defaults[node["id"], index] = _children(param)[0]
                if kind == "CXXMethodDecl":
                    self.methods[node["id"]] = node
                for child in _children(node):
                    if not header and child.get("kind") == "CompoundStmt":
                        bodies.append((node, child, specialization))
            elif kind == "EnumDecl":
                self.enum_values(node)
                underlying = node.get("fixedUnderlyingType", {}).get("qualType")
                if not underlying:
                    names = {child.get("type", {}).get("qualType") for child in _children(node)
                             if child.get("kind") == "EnumConstantDecl"}
                    if len(names) == 1:
                        underlying = names.pop()
                if not underlying or underlying not in (
                        "char", "signed char", "unsigned char", "short", "unsigned short",
                        "int", "unsigned int", "long", "unsigned long", "long long",
                        "unsigned long long"):
                    values = [self.enumerators.get(child.get("id")) for child in _children(node)
                              if child.get("kind") == "EnumConstantDecl"]
                    if values and all(value is not None and -(1 << 31) <= value < (1 << 31)
                                      for value in values):
                        underlying = "int"
                if underlying in ("char", "signed char", "unsigned char", "short",
                                  "unsigned short", "int", "unsigned int", "long",
                                  "unsigned long", "long long", "unsigned long long"):
                    self.enum_repr[node["id"]] = underlying
                    if node.get("name"):
                        self.graph.metadata.setdefault("enum_types", {})["enum " + node["name"]] = underlying
                        if prefix:
                            self.graph.metadata["enum_types"][prefix + node["name"]] = underlying
            elif kind == "TypedefDecl":
                def enum_id(item):
                    if item.get("kind") == "EnumType":
                        return item.get("decl", {}).get("id")
                    return next((found for child in _children(item)
                                 if (found := enum_id(child))), None)
                underlying = self.enum_repr.get(enum_id(node))
                if underlying and node.get("name"):
                    self.graph.metadata.setdefault("enum_types", {})[node["name"]] = underlying
                    if prefix:
                        self.graph.metadata["enum_types"][prefix + node["name"]] = underlying
            elif header and kind == "VarDecl":
                self.header_globals[node["id"]] = node
            elif not header and kind == "FieldDecl":
                self.field_offsets[node["id"]] = loc.get("offset")
            elif not header and kind == "VarDecl":
                self.decls[node["id"]] = self.obj(node, "global")
                if node.get("init"):
                    globals_to_init.append(node)

        for node in _children(ast):
            visit(node)
        # Preserve declaration order without introducing synthetic functions
        # into the compiler's function inventory. Initializers can branch.
        for index, decl in enumerate(globals_to_init):
            dest = self.decls[decl["id"]]
            self.fn = self.emit("global_initializer", decl, index=index, name=decl["name"])
            self.graph.edge(self.fn, dest, "initializes")
            self.block = self.new_block(decl)
            self.receiver = None
            self.scopes.append([])
            rhs = next((c for c in _children(decl) if not c["kind"].endswith("Attr")), None)
            if rhs:
                value = self.initial_value(rhs)
                self.graph.edge(value, dest, "flow", global_initializer=True, block=self.block)
            else:
                self.gap(decl, "missing global initializer expression")
            self.scopes.pop()
            self.block = self.fn = None
        seen = set()
        for node, body, specialized in bodies:
            if node["id"] in seen:
                continue
            seen.add(node["id"])
            self.receiver = None
            self.fn = self.emit("function", node, name=node["name"], symbol=self.symbols[node["id"]],
                                template_instantiation=specialized, method=node["id"] in self.methods,
                                linkage="internal" if node.get("storageClass") == "static" else "external")
            params = [x for x in _children(node) if x.get("kind") == "ParmVarDecl"]
            for index, param in enumerate(params):
                key = self.emit("parameter", param, name=param.get("name", ""), index=index)
                self.graph.edge(self.fn, key, "contains")
                self.decls[param["id"]] = key
            self.block = self.new_block(body)
            self.labels = {}
            self.jumps = []
            if node.get("kind") == "CXXConstructorDecl":
                for init in _children(node):
                    if init.get("kind") != "CXXCtorInitializer":
                        continue
                    field = init.get("anyInit", {})
                    target = init.get("baseInit") or init.get("delegatingInit")
                    if target and _children(init):
                        rhs = _children(init)[0]
                        this = dict(kind="CXXThisExpr", range=rhs.get("range", {}),
                                    type={"qualType": node["name"] + " *"})
                        receiver = self.expr(this)
                        value = self.initial_value(rhs)
                        op = self.emit("operation", rhs, opcode=(
                            "base_init" if "baseInit" in init else "delegating_init"),
                            target_type=target["qualType"], construction=rhs.get("constructionKind"))
                        self.graph.edge(receiver, op, "receiver")
                        self.graph.edge(value, op, "flow")
                        continue
                    if not _children(init) or not field.get("name"):
                        self.gap(node, "missing constructor initializer")
                        continue
                    rhs = _children(init)[0]
                    value = self.initial_value(rhs)
                    this = dict(kind="CXXThisExpr", range=rhs.get("range", {}),
                                type={"qualType": node["name"] + " *"})
                    member = dict(field, kind="MemberExpr", range=rhs.get("range", {}),
                                  referencedMemberDecl=field["id"], isArrow=True, inner=[this])
                    obj = self.expr(member)
                    op = self.emit("operation", rhs, opcode="member_init")
                    self.graph.edge(value, op, "flow")
                    self.graph.edge(obj, op, "write")
            self.stmt(body)
            if self.block:
                self.emit("operation", body, opcode="return", implicit=True)
            self.resolve_jumps()
            self.block = self.fn = None

    def cleanup(self, depth, node, *, transfer=None):
        for scope in reversed(self.scopes[depth:]):
            self.destroy_items([(obj, dtor, self.temp_paths.get(obj, ()))
                                for obj, dtor in reversed(scope) if obj != transfer], node)

    def destroy_items(self, items, node):
        # Split once per decision, even when both arms constructed temporaries.
        # The saved selection belongs to the original evaluation. Never rerun
        # the condition or read a variable that the expression may have changed.
        index = 0
        while index < len(items):
            obj, destructor, path = items[index]
            if not path:
                index += 1
                if destructor:
                    op = self.emit("operation", node, opcode="destroy", implicit=True)
                    if self.graph.nodes[obj].get("dynamic_cleanup"):
                        self.graph.nodes[op]["if_nontrivial"] = True
                    self.graph.edge(obj, op, "cleanup")
                end = self.emit("operation", node, opcode="end_scope")
                self.graph.edge(obj, end, "lifetime_end")
                continue
            decision = path[0][0]
            arms = {True: [], False: []}
            while index < len(items):
                obj, destructor, path = items[index]
                if not path or path[0][0] != decision:
                    break
                arms[path[0][1]].append((obj, destructor, path[1:]))
                index += 1
            yes, no, join = (self.new_block(node) for _ in range(3))
            self.branch_value(decision, yes, no)
            for truth, block in ((True, yes), (False, no)):
                self.block = block
                self.destroy_items(arms[truth], node)
                self.graph.edge(self.block, join, "next")
            self.block = join

    def scoped(self, node):
        self.scopes.append([])
        self.stmt(node)
        if self.block:
            self.cleanup(len(self.scopes)-1, node)
        self.scopes.pop()

    def branch(self, cond, yes, no):
        value = self.expr(cond)
        self.branch_value(value, yes, no)

    def branch_value(self, value, yes, no):
        for truth, target in ((True, yes), (False, no)):
            self.graph.edge(self.block, target, "true" if truth else "false")
            self.graph.edge(value, target, "guard", truth=truth)

    def switch_stmt(self, node, selector, body):
        """Evaluate the selector once. Guard only dispatch, never fallthrough."""
        if body.get("kind") != "CompoundStmt":
            self.gap(node)
            return
        value = self.expr(selector)
        done = self.new_block(node)
        default = done
        cases = []
        for item in _children(body):
            while item.get("kind") in ("CaseStmt", "DefaultStmt"):
                parts = _children(item)
                target = self.new_block(item)
                cases.append((target, []))
                if item["kind"] == "DefaultStmt" and len(parts) == 1:
                    default = target
                elif item["kind"] == "CaseStmt" and len(parts) == 2:
                    literal = self.expr(parts[0])
                    test = self.emit("operation", dict(item, type={"qualType": "int"}), opcode="==")
                    self.graph.edge(value, test, "flow", index=0)
                    self.graph.edge(literal, test, "flow", index=1)
                    hit, miss = self.new_block(item), self.new_block(item)
                    self.branch_value(test, hit, miss)
                    self.graph.edge(hit, target, "next")
                    self.block = miss
                else:
                    self.gap(item, "switch range or malformed label")
                    return
                item = parts[-1]
            if cases:
                cases[-1][1].append(item)
            else:
                self.gap(item, "statement before switch label")
        self.graph.edge(self.block, default, "next")
        self.loops.append((done, None, len(self.scopes)))
        self.scopes.append([])
        self.block = None
        for target, items in cases:
            if self.block:
                self.graph.edge(self.block, target, "next")
            self.block = target
            for statement in items:
                self.stmt(statement)
        if self.block:
            self.cleanup(len(self.scopes)-1, body)
            self.graph.edge(self.block, done, "next")
        self.scopes.pop()
        self.loops.pop()
        self.block = done

    @staticmethod
    def exception_type(node):
        typ = node.get("type", {}).get("desugaredQualType", _type(node)).rstrip(" &")
        # Top-level cv is ignored. Pointee qualification matters.
        if "*" in typ:
            return re.sub(r"(?:\s*(?:const|volatile))+$", "", typ)
        return re.sub(r"^(?:(?:const|volatile) )+", "", typ)

    def matches_exception(self, thrown, caught):
        if not caught or thrown == caught:
            return True
        if thrown in ("std::nullptr_t", "decltype(nullptr)") and caught.endswith("*"):
            return True
        if thrown.endswith("*") != caught.endswith("*"):
            return False
        if thrown.endswith("*"):
            def pointee(name):
                parts = name[:-1].strip().split()
                cv = set(parts) & {"const", "volatile"}
                return " ".join(p for p in parts if p not in cv), cv
            thrown, src_cv = pointee(thrown)
            caught, dst_cv = pointee(caught)
            if not src_cv <= dst_cv:
                return False
            if caught == "void" or thrown == caught:
                return True
        # Count distinct base subobjects, including inaccessible paths.
        # Virtual bases share a single subobject across diamond paths.
        hits = {}
        def search(name, path, public, visited):
            if name == caught:
                hits[path] = hits.get(path, False) or public
                return
            records = self.bases.get(name, ())
            if len(records) != 1 or name in visited:
                return
            for base in records[0]:
                parent = self.exception_type(base)
                identity = (parent,) if base.get("isVirtual") else path + (parent,)
                search(parent, identity, public and base.get("access") == "public", visited | {name})
        search(thrown, (thrown,), True, set())
        return len(hits) == 1 and any(hits.values())

    def try_stmt(self, node):
        body, *catches = _children(node)
        cases = []
        for handler in catches:
            if len(_children(handler)) != 2:
                self.gap(handler)
                continue
            param, code = _children(handler)
            typ = self.exception_type(param)
            cases.append(dict(typ=typ, param=param, body=code, incoming=[]))
        self.handlers.append((len(self.scopes), cases))
        self.stmt(body)
        self.handlers.pop()
        tails = [self.block] if self.block else []
        for case in cases:
            if not case["incoming"]:
                continue
            self.block = case["block"]
            self.scopes.append([])
            param = case["param"]
            caught = self.emit("operation", case["body"], opcode="catch", catches=case["typ"] or "...")
            for throw in case["incoming"]:
                self.graph.edge(throw, caught, "flow")
            types = {self.graph.nodes[op]["exception_type"] for op in case["incoming"]}
            # A catch parameter is a separate binding. The exception itself
            # survives through the handler and outlives any by-value copy.
            if types & self.destructors or "?" in types:
                if "?" in types or types - self.destructors:
                    self.graph.nodes[caught]["dynamic_cleanup"] = True
                    self.graph.nodes[caught]["exception_types"] = sorted(types)
                self.scopes[-1].append((caught, True))
            if param:
                key = self.obj(param, "stack")
                self.decls[param["id"]] = key
                self.graph.edge(caught, key, "flow")
                self.scopes[-1].append((key, _type(param) in self.destructors))
            self.caught.append((caught, sorted(types)))
            self.stmt(case["body"])
            self.caught.pop()
            if self.block:
                self.cleanup(len(self.scopes)-1, case["body"])
                tails.append(self.block)
            self.scopes.pop()
        self.block = tails[0] if tails else None
        if len(tails) > 1:
            self.block = self.new_block(node)
            for tail in tails:
                self.graph.edge(tail, self.block, "next")

    def throw_stmt(self, node):
        if _children(node):
            operand = _children(node)[0]
            typ = self.exception_type(operand)
            # Clang wraps the throw itself in ExprWithCleanups. Destroy
            # argument temporaries after constructing the exception, before
            # stack unwinding. The exception is owned by the runtime.
            self.temps.append([])
            value = self.initial_value(operand)
            if typ in self.destructors:
                exception = self.obj(operand, "exception")
                self.graph.edge(value, exception, "flow")
                value = exception
            self.finish_temporaries(node)
            self.unwind_expression(node)
        elif self.caught:
            value, types = self.caught[-1]
            self.unwind_expression(node)
            self.route_exception(node, value, types, rethrow=True)
            return
        else:
            self.gap(node, "rethrow without lexical catch")
            value, typ = None, "?"
        self.route_exception(node, value, [typ])

    def call_unwind(self, node, call):
        continuation = self.new_block(node)
        failure = self.new_block(node)
        self.graph.edge(self.block, continuation, "next")
        self.graph.edge(self.block, failure, "exceptional", implicit=True)
        self.block = failure
        self.unwind_expression(node)
        self.route_exception(node, call, ["?"], implicit=True)
        self.block = continuation

    def unwind_expression(self, node):
        for action in reversed(self.failure_actions):
            release = self.emit("operation", node, opcode="initialization_failure_delete", implicit=True)
            self.graph.edge(action, release, "deallocator")
        for pending in reversed(self.temps):
            self.destroy_items([(obj, True, self.temp_paths.get(obj, ()))
                                for obj in reversed(pending)], node)

    def exception_targets(self, typ):
        for level, cases in reversed(self.handlers):
            for case in cases:
                if typ == "?" or self.matches_exception(typ, case["typ"]):
                    yield level, case
                    if typ != "?" or not case["typ"]:
                        return
        yield 0, None

    def route_exception(self, node, value, types, rethrow=False, implicit=False):
        routes = [(typ, level, case) for typ in types for level, case in self.exception_targets(typ)]
        origin = self.block
        for order, (typ, depth, target) in enumerate(routes):
            if len(routes) > 1:
                self.block = self.new_block(node)
                self.graph.edge(origin, self.block, "exceptional", exception_type=typ,
                                handler_order=order, match=target["typ"] or "..." if target else "escape")
            self.cleanup(depth, node, transfer=value if rethrow else None)
            throw = self.emit("operation", node, opcode="throw", rethrow=rethrow,
                              escapes=target is None, exception_type=typ)
            if implicit:
                self.graph.nodes[throw]["implicit"] = True
                self.graph.edge(value, throw, "unwind")
            elif value:
                self.graph.edge(value, throw, "flow")
            if target:
                if not target["incoming"]:
                    target["block"] = self.new_block(target["body"])
                target["incoming"].append(throw)
                self.graph.edge(self.block, target["block"], "exceptional")
        self.block = None

    def initial_value(self, node):
        # A prvalue used directly to initialize a destination (including a
        # return object) must not be destroyed as a separate temporary.
        def elide(n):
            if n.get("kind") == "ConditionalOperator" and len(_children(n)) == 3 and (
                    n.get("valueCategory") in ("prvalue", "rvalue")):
                cond, yes, no = _children(n)
                return dict(n, inner=[cond, elide(yes), elide(no)])
            if len(_children(n)) == 1:
                child = _children(n)[0]
                if n.get("kind") == "CXXBindTemporaryExpr":
                    return child
                if n.get("kind") in ("ExprWithCleanups", "ParenExpr", "CXXFunctionalCastExpr") and (
                        _type(n) == _type(child) and n.get("valueCategory") in ("prvalue", "rvalue")):
                    return dict(n, inner=[elide(child)])
            return n
        return self.expr(elide(node))

    def active_locals(self):
        return tuple(item for scope in self.scopes for item in scope)

    def resolve_jumps(self):
        # Clang label IDs are function-wide. Compare declarations, since a
        # backward jump can leave an object's lifetime within the same scope.
        for self.block, node, active in self.jumps:
            target = self.labels.get(node["targetLabelDeclId"])
            if target is None:
                self.gap(node, "unresolved goto target")
                continue
            label, retained = target
            self.scopes.append([item for item in active if item not in retained])
            self.cleanup(len(self.scopes)-1, node)
            self.scopes.pop()
            # A jump into a C scope bypasses initializers. Materialize only
            # the skipped storage on this path, in declaration order.
            for obj, destructor in retained:
                if (obj, destructor) in active:
                    continue
                if destructor or self.graph.nodes[obj].get("storage") != "stack":
                    self.gap(node, "goto bypasses nontrivial lifetime")
                    continue
                start = self.emit("operation", node, opcode="begin_scope", uninitialized=True)
                self.graph.edge(obj, start, "lifetime_start")
            self.graph.edge(self.block, label, "next", transfer="goto")

    def stmt(self, node):
        if node.get("kind") == "LabelStmt" and "declId" in node:
            label = self.new_block(node)
            self.labels[node["declId"]] = label, self.active_locals()
            if self.block:
                self.graph.edge(self.block, label, "next")
            self.block = label
            for child in _children(node):
                self.stmt(child)
            return
        if not node:
            return
        if not self.block:
            # Keep a detached prefix for a nested jump destination. A goto
            # enters at the label, skipping any enclosing condition or init.
            if not (self.jumps and node["kind"] == "DeclStmt") and not _has_label(node):
                return
            self.block = self.new_block(node)
        kind = node["kind"]
        children = _children(node)
        if kind == "CompoundStmt":
            self.scopes.append([])
            for child in children:
                self.stmt(child)
            if self.block:
                self.cleanup(len(self.scopes)-1, node)
            self.scopes.pop()
        elif kind == "DeclStmt":
            for decl in children:
                if decl.get("kind") == "VarDecl":
                    static = decl.get("storageClass") == "static"
                    key = self.obj(decl, "static" if static else "stack")
                    self.decls[decl["id"]] = key
                    if decl.get("init") and _children(decl):
                        value = self.initial_value(_children(decl)[0])
                        last = next((e["dst"] for e in reversed(self.graph.outgoing[self.block])
                                     if e["kind"] == "contains"), None)
                        self.graph.edge(value, key, "flow", initializer=True,
                                        block=self.block, after=last)
                    if not static:
                        typ = decl["type"].get("desugaredQualType", _type(decl))
                        self.scopes[-1].append((key, typ in self.destructors))
                elif decl.get("kind") == "EnumDecl":
                    self.enum_values(decl)
                elif decl.get("kind") in ("RecordDecl", "CXXRecordDecl"):
                    if decl.get("definitionData", {}).get("dtor", {}).get("nonTrivial"):
                        self.destructors.add(decl.get("name"))
                    for field in _children(decl):
                        if field.get("kind") == "FieldDecl":
                            self.field_offsets[field["id"]] = field.get("loc", {}).get("offset")
                elif decl.get("kind") not in ("TypedefDecl", "TypeAliasDecl", "StaticAssertDecl"):
                    self.gap(decl)
        elif kind == "CXXTryStmt" and children:
            self.try_stmt(node)
        elif kind == "CXXThrowExpr":
            self.throw_stmt(node)
        elif kind == "ExprWithCleanups" and children and children[0].get("kind") == "CXXThrowExpr":
            self.throw_stmt(children[0])
        elif kind == "ReturnStmt":
            result = self.initial_value(children[0]) if children else None
            self.cleanup(0, node)
            op = self.emit("operation", node, opcode="return")
            if result:
                self.graph.edge(result, op, "return")
            self.block = None
        elif (kind == "IfStmt" and not (node.get("hasInit") or node.get("hasVar"))
              and len(children) == (3 if node.get("hasElse") else 2)):
            yes, no = self.new_block(children[1]), self.new_block(children[-1] if node.get("hasElse") else node)
            self.branch(children[0], yes, no)
            self.block = yes
            self.scoped(children[1])
            tail = self.block
            self.block = no
            if node.get("hasElse"):
                self.scoped(children[-1])
            if tail and self.block:
                join = self.new_block(node)
                for src in (tail, self.block):
                    self.graph.edge(src, join, "next")
                self.block = join
            elif tail:
                self.block = tail
        elif kind == "GotoStmt" and "targetLabelDeclId" in node:
            self.jumps.append((self.block, node, self.active_locals()))
            self.block = None
        elif kind == "SwitchStmt" and len(children) == 2:
            self.switch_stmt(node, *children)
        elif kind == "DoStmt" and len(children) == 2:
            body, cond = children
            loop, test, done = self.new_block(body), self.new_block(cond), self.new_block(node)
            self.graph.edge(self.block, loop, "next")
            self.loops.append((done, test, len(self.scopes)))
            self.block = loop
            self.scoped(body)
            self.loops.pop()
            if self.block:
                self.graph.edge(self.block, test, "next")
            self.block = test
            value = self.expr(cond)
            if self.graph.nodes[value]["kind"] == "constant" and self.graph.nodes[value].get("value") == 0:
                self.graph.edge(test, done, "next")
            else:
                repeat, exit_block = self.new_block(cond), self.new_block(cond)
                self.branch_value(value, repeat, exit_block)
                self.graph.edge(repeat, loop, "next")
                self.graph.edge(exit_block, done, "next")
            self.block = done
        elif ((kind == "ForStmt" and len(children) == 5) or
              (kind == "WhileStmt" and len(children) == 2)):
            if kind == "ForStmt":
                init, var, cond, inc, body = children
                if var:
                    self.gap(node)
                    return
            else:
                cond, body = children
                init = inc = {}
            self.scopes.append([])
            self.stmt(init)
            test, loop, done = self.new_block(node), self.new_block(body), self.new_block(node)
            step = self.new_block(inc) if inc else test
            self.graph.edge(self.block, test, "next")
            self.block = test
            if cond:
                self.branch(cond, loop, done)
            else:
                self.graph.edge(test, loop, "next")
            self.loops.append((done, step, len(self.scopes)))
            self.block = loop
            self.scoped(body)
            self.loops.pop()
            if self.block:
                self.graph.edge(self.block, step, "next")
            if inc:
                self.block = step
                self.expr(inc)
                self.graph.edge(self.block, test, "next")
            self.block = done
            self.cleanup(len(self.scopes)-1, node)
            self.scopes.pop()
        elif kind in ("BreakStmt", "ContinueStmt") and self.loops:
            frame = next((loop for loop in reversed(self.loops)
                          if kind == "BreakStmt" or loop[1]), None)
            if not frame:
                self.gap(node)
                return
            done, step, depth = frame
            self.cleanup(depth, node)
            self.graph.edge(self.block, done if kind == "BreakStmt" else step, "next")
            self.block = None
        elif kind == "NullStmt":
            return
        elif kind.endswith("Stmt"):
            self.gap(node)
        else:
            self.expr(node)

    def access(self, node, value=None, address=False):
        """Evaluate an lvalue once. Preserve the referenced field's own bound."""
        node = _strip(node)
        children = _children(node)
        kind = node.get("kind")
        index = None
        if kind == "ArraySubscriptExpr" and len(children) == 2:
            base = self.expr(children[0])
            index = self.expr(children[1])
        elif kind == "UnaryOperator" and node.get("opcode") == "*" and children:
            base = self.expr(children[0])
        elif self.reference_call(node):
            # The returned reference denotes the storage, not the receiver.
            base = self.expr(node)
        elif kind in ("DeclRefExpr", "MemberExpr"):
            base = self.expr(node)
            if value:
                self.graph.edge(value, base, "flow")
        else:
            self.gap(node, "lvalue " + str(kind))
            return self.emit("operation", node, opcode="opaque", status="unresolved")
        opcode = "address" if address else "store" if value else "load"
        offset = self.graph.nodes[index].get("value") if index else 0
        op = self.emit("operation", node, opcode=opcode, index=offset,
                       bound=self.graph.nodes[base].get("extent"),
                       indirect=kind not in ("DeclRefExpr", "MemberExpr"))
        if index:
            self.graph.edge(index, op, "index")
        if address:
            self.graph.edge(base, op, "flow")
        elif value:
            self.graph.edge(base, op, "write", direct=kind == "DeclRefExpr")
            self.graph.edge(value, op, "flow")
        else:
            self.graph.edge(base, op, "read")
        return op

    @staticmethod
    def reference_call(node):
        return (node.get("kind") in ("CXXOperatorCallExpr", "CXXMemberCallExpr", "CallExpr")
                and node.get("valueCategory") in ("lvalue", "xvalue"))

    def argument(self, call, child, index, decl=None):
        if child.get("kind") != "CXXDefaultArgExpr":
            return self.expr(child)
        # Clang 21 includes the expression. Older dumps can omit it, in
        # which case only a resolved declaration can supply the default.
        children = _children(child)
        if not children and decl is None and call["kind"] in ("CXXConstructExpr", "CXXTemporaryObjectExpr"):
            # A legacy dump can omit both the argument and the constructor ID.
            # Never guess between overloads or identical names in different scopes.
            signature = (_type(call), call.get("ctorType", {}).get("qualType"))
            candidates = self.constructors.get(signature, ())
            if len(candidates) == 1:
                decl, = candidates
        default = children[0] if children else self.defaults.get((decl, index))
        if not default:
            self.gap(call, "missing default argument expression")
            return self.emit("operation", dict(child, range=call.get("range", {})),
                             opcode="opaque", status="unresolved")

        # Default arguments are evaluated anew at each use. Their declaration
        # offsets can belong to an included file, outside this source buffer.
        def at_call(expr):
            result = dict(expr, range=call.get("range", {}))
            for key in ("inner", "array_filler"):
                if key in expr:
                    result[key] = [at_call(c) for c in expr[key]]
            return result

        return self.expr(at_call(default))

    def atomic(self, node):
        # Older Clang AST JSON lacks the builtin name. Never infer the
        # operation from the arity alone (load and fence semantics differ).
        start = node.get("range", {}).get("begin", {})
        pos = start.get("offset", 0)
        token = self.text[pos:pos+start.get("tokLen", 0)].decode(errors="replace")
        name = node.get("name", token)
        args = [self.expr(child) for child in _children(node)]
        if name == "__c11_atomic_init" and len(args) == 2:
            op = self.emit("operation", node, opcode="atomic_init", indirect=True, name=name)
            self.graph.edge(args[0], op, "write")
            self.graph.edge(args[1], op, "flow")
            return op
        load = name in ("__c11_atomic_load", "__atomic_load_n") and len(args) == 2
        store = name in ("__c11_atomic_store", "__atomic_store_n") and len(args) == 3
        if not (load or store):
            self.gap(node, "atomic builtin " + name)
            op = self.emit("operation", node, opcode="atomic", name=name, status="unresolved")
            for index, arg in enumerate(args):
                self.graph.edge(arg, op, "flow", index=index)
            return op
        # Clang's AtomicExpr normalizes both forms to address, order[, value].
        op = self.emit("operation", node, opcode="atomic_load" if load else "atomic_store",
                       indirect=True, name=name, memory_order=self.graph.nodes[args[1]].get("value"))
        self.graph.edge(args[0], op, "read" if load else "write")
        self.graph.edge(args[1], op, "operand", role="memory_order")
        if store:
            self.graph.edge(args[2], op, "flow")
        return op

    def placement(self, node, operator, children, array):
        decl = self.allocators.get(operator.get("id"))
        standard = (operator.get("kind") == "FunctionDecl" and
                    re.fullmatch(r"void \*\([^,]+, void \*\) noexcept", _type(operator)))
        params = [p for p in _children(decl or {}) if p.get("kind") == "ParmVarDecl"]
        arity = 1 if standard else len(params) - 1
        # Clang lists the optional bound and initializer before the placement
        # arguments. The bound and allocator must run before initialization.
        if (arity < 1 or len(children) - int(array) - arity not in (0, 1)
                or (decl and (decl.get("variadic") or "..." in _type(decl)))
                or node.get("passAlignment")):
            self.gap(node, "ambiguous or variadic placement arguments")
            return self.emit("operation", node, opcode="opaque", status="unresolved")
        count = self.expr(children[0]) if array else None
        init = children[int(array):-arity]
        args = [self.argument(node, arg, i, operator.get("id"))
                for i, arg in enumerate(children[-arity:], 1)]
        event = None
        if standard:
            result = self.emit("operation", node, opcode="placement_new")
            self.graph.edge(args[0], result, "flow", index=0)
        else:
            # Keep the size symbolic, including implementation-defined array
            # overhead. A custom allocator need not return a placement argument.
            element = _type(node).removesuffix("*").strip()
            size = self.emit("operation", dict(node, type=params[0]["type"]),
                             opcode="allocation_size", element_type=element, array=array)
            if count:
                self.graph.edge(count, size, "extent")
            result = self.emit("call", node, name=operator["name"],
                               symbol=self.symbols[operator["id"]], dispatch="direct",
                               indirect=False, placement=True, array=array,
                               signature=_type(operator), allocator_result=True)
            for i, arg in enumerate([size, *args]):
                self.graph.edge(arg, result, "argument", index=i)
            release = node.get("operatorDeleteDecl")
            if release and init:
                # Describe the failure-only deallocator without executing it
                # on the normal continuation or inventing a heap object.
                event = self.graph.node("placement_deallocation", origin=self.origin(node),
                                        symbol=self.symbols.get(release.get("id"), release["name"]),
                                        signature=_type(release), on="initialization_failure")
                for i, arg in enumerate([result, *args]):
                    self.graph.edge(arg, event, "argument", index=i)
            if self.handlers and not _type(operator).endswith(" noexcept"):
                self.call_unwind(node, result)
        if count:
            self.graph.edge(count, result, "extent")
        if init:
            nullable = not standard and _type(operator).endswith((" noexcept", " throw()"))
            if nullable:
                construct, done = self.new_block(node), self.new_block(node)
                skip = self.new_block(node)
                self.branch_value(result, construct, skip)
                self.graph.edge(skip, done, "next")
                self.block = construct
                pending = self.temps[-1] if self.temps else []
                before = len(pending)
            if event:
                self.failure_actions.append(event)
            value = self.initial_value(init[0])
            if event:
                self.failure_actions.pop()
            write = self.emit("operation", node, opcode="placement_init")
            self.graph.edge(result, write, "write", direct=False)
            self.graph.edge(value, write, "flow")
            if nullable:
                tail = self.block
                self.graph.edge(tail, done, "next")
                self.block = done
                if len(pending) > before:
                    self.save_selection(node, tail, skip, pending[before:], [])
        return result

    def dynamic_storage(self, node):
        allocate = node["kind"] == "CXXNewExpr"
        operator = node.get("operatorNewDecl" if allocate else "operatorDeleteDecl", {})
        children = _children(node)
        array = node.get("isArray", False)
        if allocate and node.get("isPlacement"):
            return self.placement(node, operator, children, array)
        if (operator.get("kind") != "FunctionDecl" or node.get("isPlacement")
                or (not allocate and len(children) != 1) or (array and not children)):
            self.gap(node, "custom or placement allocation/deallocation")
            return self.emit("operation", node, opcode="opaque", status="unresolved")
        name = operator["name"]
        attrs = dict(name=name, symbol=name, dispatch="direct", indirect=False, array=array)
        if not allocate:
            ptr = self.expr(children[0])
            pointee = _type(children[0]).removesuffix("*").strip().removeprefix("const ")
            if pointee.rsplit("::", 1)[-1] in self.destructors:
                destroy = self.emit("operation", node, opcode="destroy", implicit=True,
                                    indirect=True, array=array, nonnull_only=True)
                self.graph.edge(ptr, destroy, "cleanup", indirect=True)
            call = self.emit("call", node, **attrs, nonnull_only=True)
            self.graph.edge(ptr, call, "argument", index=0)
            if self.handlers and not _type(operator).endswith((" noexcept", " throw()")):
                self.call_unwind(node, call)
            return call

        # An array bound is an element count, not the byte size passed to
        # operator new[]. Keep the unit explicit even for dynamic counts.
        count = self.expr(children[0]) if array else None
        extent = self.graph.nodes[count].get("value") if array else 1
        element = _type(node).removesuffix("*").strip()
        heap = self.graph.node("object", storage="heap", origin=self.origin(node),
                               element_type=element, extent=extent,
                               extent_bytes=extent if element in ("char", "signed char", "unsigned char") else None)
        if count:
            self.graph.edge(count, heap, "extent")
        call = self.emit("call", node, **attrs)
        if self.handlers and not _type(operator).endswith((" noexcept", " throw()")):
            self.call_unwind(node, call)
        self.graph.edge(heap, call, "allocate", model=name)
        self.graph.edge(heap, call, "flow")
        for init in children[1 if array else 0:]:
            release = node.get("operatorDeleteDecl") if self.handlers else None
            if release:
                event = self.graph.node("allocation_deallocation", origin=self.origin(node),
                                        symbol=release["name"], on="initialization_failure")
                self.graph.edge(call, event, "argument", index=0)
                self.failure_actions.append(event)
            value = self.initial_value(init)
            if release:
                self.failure_actions.pop()
            self.graph.edge(value, heap, "flow", heap_initializer=True, array=array)
        return call

    def save_selection(self, node, yes, no, left, right):
        join = self.block
        flag = dict(node, type={"qualType": "bool"})
        decision = self.emit("operation", flag, opcode="select", cleanup_decision=True)
        for truth, tail, objects in ((True, yes, left), (False, no, right)):
            self.block = tail
            selected = self.emit("constant", flag, value=int(truth))
            self.graph.edge(selected, decision, "flow", truth=truth, predecessor=tail)
            for obj in objects:
                self.temp_paths[obj] = ((decision, truth),) + self.temp_paths.get(obj, ())
        self.block = join

    def finish_temporaries(self, node):
        self.destroy_items([(obj, True, self.temp_paths.get(obj, ()))
                            for obj in reversed(self.temps.pop())], node)

    def selected_temporaries(self, key):
        if key in self.temps[-1]:
            return [key]
        if self.graph.nodes[key].get("opcode") == "select":
            return [obj for src in self.graph.related(key, "flow", reverse=True)
                    for obj in self.selected_temporaries(src)]
        return []

    def statement_expression(self, node, body):
        # Clang ignores trailing null statements when choosing the result.
        statements = [s for s in _children(body) if s.get("kind") != "NullStmt"]
        has_value = statements and _type(node) != "void"
        self.scopes.append([])
        for statement in (statements[:-1] if has_value else statements):
            self.stmt(statement)
        if not self.block:
            # A transfer inside the expression leaves no reachable continuation.
            self.block = self.new_block(node)
        if has_value:
            value = self.expr(statements[-1])
            # Snapshot the result before destroying the expression's locals.
            result = self.emit("operation", node, opcode="NoOp")
            self.graph.edge(value, result, "flow", index=0)
        else:
            result = self.emit("operation", node, opcode="void")
        self.cleanup(len(self.scopes)-1, node)
        self.scopes.pop()
        return result

    def expr(self, node):
        kind = node.get("kind", "")
        children = _children(node)
        opcode = node.get("opcode")
        if kind == "ExprWithCleanups" and children:
            self.temps.append([])
            result = self.expr(children[0])
            self.finish_temporaries(node)
            return result
        if kind == "MaterializeTemporaryExpr" and children:
            result = self.expr(children[0])
            duration = node.get("storageDuration")
            if duration == "automatic" and self.temps and (extended := self.selected_temporaries(result)):
                for obj in extended:
                    self.temps[-1].remove(obj)
                    self.scopes[-1].append((obj, True))
            elif duration != "full expression":
                self.gap(node, "temporary lifetime extension")
            return result
        if kind == "CXXBindTemporaryExpr" and children:
            value = self.expr(children[0])
            obj = self.obj(node, "temporary")
            self.graph.edge(value, obj, "flow")
            if self.temps:
                self.temps[-1].append(obj)
            else:
                self.gap(node, "temporary destruction outside full expression")
            return obj
        if kind == "StmtExpr" and children and children[0].get("kind") == "CompoundStmt":
            return self.statement_expression(node, children[0])
        if kind in ("CXXNewExpr", "CXXDeleteExpr"):
            return self.dynamic_storage(node)
        if kind == "AtomicExpr":
            return self.atomic(node)
        if kind == "CXXThisExpr":
            if self.receiver is None:
                self.receiver = self.graph.node("receiver", origin=self.origin(node),
                                                name="this", spelling=_type(node))
                self.graph.edge(self.fn, self.receiver, "contains")
            return self.receiver
        if kind == "PredefinedExpr" and children:
            return self.expr(dict(children[0], range=node.get("range", {})))
        if kind == "OffsetOfExpr":
            indices = [self.expr(child) for child in children]
            op = self.emit("operation", node, opcode="offsetof", status="unresolved")
            for i, arg in enumerate(indices):
                self.graph.edge(arg, op, "index", index=i)
            return op
        if kind == "ImplicitValueInitExpr":
            # Value initialization is type-directed. A null pointer, for
            # example, need not have an all-zero byte representation.
            return self.emit("operation", node, opcode="value_init", implicit=True)
        if kind == "DeclRefExpr":
            ref = node.get("referencedDecl", {})
            if ref.get("id") in self.enumerators:
                return self.emit("constant", node, name=ref["name"], value=self.enumerators[ref["id"]])
            if ref.get("id") in self.decls:
                return self.decls[ref["id"]]
            if ref.get("id") in self.header_globals:
                # Materialize only referenced declarations. The origin is the
                # first main-file use, never an offset into an included file.
                decl = self.header_globals[ref["id"]]
                block, self.block = self.block, None
                obj = self.obj(dict(node, name=ref["name"]), "global")
                self.block = block
                self.graph.nodes[obj].update(header_declaration=True, value_known=False,
                                             symbol=decl.get("mangledName", ref["name"]))
                self.decls[ref["id"]] = obj
                return obj
            if ref.get("id") in self.symbols:
                return self.emit("operation", node, opcode="reference", name=ref.get("name"),
                                 symbol=self.symbols[ref["id"]])
            return self.emit("operation", node, opcode="reference", name=ref.get("name"),
                             status="unresolved")
        if kind == "MemberExpr" and children and "name" in node:
            base = self.expr(children[0])
            key = (base, node["name"])
            if key not in self.fields:
                field = self.fields[key] = self.obj(node, "field")
                self.graph.edge(base, field, "field")
            return self.fields[key]
        if kind in ("IntegerLiteral", "CharacterLiteral", "FloatingLiteral", "StringLiteral",
                    "CXXBoolLiteralExpr", "CXXNullPtrLiteralExpr", "GNUNullExpr"):
            value = node.get("value")
            if kind == "IntegerLiteral":
                value = int(value)
            return self.emit("constant", node, value=value)
        if kind in ("ParenExpr", "ConstantExpr") and children:
            return self.expr(children[0])
        if kind == "ImplicitCastExpr" and children and node.get("castKind") in (
                "LValueToRValue", "ArrayToPointerDecay", "FunctionToPointerDecay", "NoOp"):
            if node["castKind"] == "LValueToRValue" and self.reference_call(_strip(children[0])):
                return self.access(children[0])
            return self.expr(children[0])
        if kind in ("CallExpr", "CXXMemberCallExpr", "CXXOperatorCallExpr") and children:
            direct = _direct(children[0])
            callee = _strip(children[0])
            member = self.methods.get(callee.get("referencedMemberDecl"))
            actuals = children[1:]
            receiver = None
            if member and _children(callee):
                direct = member
                receiver = self.expr(_children(callee)[0])
            elif kind == "CXXOperatorCallExpr" and actuals:
                member = self.methods.get(callee.get("referencedDecl", {}).get("id"))
                if member:
                    direct = member
                    receiver, actuals = self.expr(actuals[0]), actuals[1:]
            virtual = bool(member and (member.get("virtual") or
                           any(c.get("kind") == "OverrideAttr" for c in _children(member))))
            target = None if direct else self.expr(children[0])
            args = [self.argument(node, child, i, direct.get("id"))
                    for i, child in enumerate(actuals)]
            call = self.emit("call", node, name=direct.get("name", "<indirect>"),
                             symbol=self.symbols.get(direct.get("id"), direct.get("name")),
                             dispatch="virtual" if virtual else "direct" if direct else "indirect",
                             indirect=virtual or not direct)
            if receiver:
                self.graph.edge(receiver, call, "receiver")
            if target:
                self.graph.edge(target, call, "callee")
            for index, arg in enumerate(args):
                attrs = {"default_argument": True} if actuals[index].get("kind") == "CXXDefaultArgExpr" else {}
                self.graph.edge(arg, call, "argument", index=index, **attrs)
            if self.handlers and not _type(direct or callee).endswith((" noexcept", " throw()")):
                self.call_unwind(node, call)
            return call
        if kind == "BinaryOperator" and opcode == "=" and len(children) == 2:
            return self.access(children[0], value=self.expr(children[1]))
        if kind == "ArraySubscriptExpr" or (kind == "UnaryOperator" and opcode == "*"):
            return self.access(node)
        if kind == "UnaryOperator" and opcode == "&" and children:
            return self.access(children[0], address=True)
        if ((kind == "ConditionalOperator" and len(children) == 3) or
                (kind == "BinaryOperator" and opcode in ("&&", "||") and len(children) == 2)):
            yes, no, join = [self.new_block(node) for _ in range(3)]
            self.branch(children[0], yes, no)
            pending = self.temps[-1] if self.temps else []
            before = len(pending)
            if kind == "ConditionalOperator":
                for index, dead, live in ((1, yes, no), (2, no, yes)):
                    thrown = _strip(children[index])
                    if thrown.get("kind") == "CXXThrowExpr":
                        self.block = dead
                        self.throw_stmt(thrown)
                        self.block = live
                        value = self.expr(children[3-index])
                        self.graph.edge(self.block, join, "next")
                        self.block = join
                        return value
            self.block = yes
            a = self.emit("constant", node, value=1) if opcode == "||" else self.expr(children[1])
            # While lowering the false arm, a throwing call cannot unwind
            # objects that exist only on the true arm.
            true_objects = pending[before:]
            del pending[before:]
            yes_tail = self.block
            self.graph.edge(self.block, join, "next")
            self.block = no
            b = self.emit("constant", node, value=0) if opcode == "&&" else self.expr(children[-1])
            no_tail = self.block
            self.graph.edge(self.block, join, "next")
            self.block = join
            result = self.emit("operation", node, opcode=opcode or "select")
            self.graph.edge(a, result, "flow", truth=True, predecessor=yes_tail)
            self.graph.edge(b, result, "flow", truth=False, predecessor=no_tail)
            if true_objects or len(pending) > before:
                false_objects = pending[before:]
                pending[before:before] = true_objects
                self.save_selection(node, yes_tail, no_tail, true_objects, false_objects)
            return result
        if kind == "UnaryExprOrTypeTraitExpr":
            # sizeof operands normally aren't evaluated. Do not execute nested calls.
            operand = node.get("argType", {}).get("qualType")
            return self.emit("operation", node, opcode=node["name"],
                             operand_type=operand or (_type(children[0]) if children else None))
        if kind in ("BinaryOperator", "UnaryOperator", "CompoundAssignOperator",
                    "InitListExpr", "CXXConstructExpr", "CXXTemporaryObjectExpr") or kind.endswith("CastExpr"):
            filler = node.get("array_filler", [])
            zero_fill = bool(filler and filler[0].get("kind") == "ImplicitValueInitExpr")
            if filler:
                if not zero_fill:
                    self.gap(node, "nontrivial array filler")
                children = filler[1:]
            args = []
            for i, child in enumerate(children):
                if child.get("kind") == "ImplicitValueInitExpr":
                    child = dict(child, range=node.get("range", {}))
                if (i == 0 and (kind == "CompoundAssignOperator" or opcode in ("++", "--"))
                        and self.reference_call(_strip(child))):
                    args.append(self.access(child))
                else:
                    args.append(self.argument(node, child, i))
            op = self.emit("operation", node, opcode=opcode or node.get("castKind", kind),
                           postfix=node.get("isPostfix", False))
            if zero_fill:
                self.graph.nodes[op]["zero_fill"] = True
            for i, arg in enumerate(args):
                attrs = {"default_argument": True} if children[i].get("kind") == "CXXDefaultArgExpr" else {}
                self.graph.edge(arg, op, "flow", index=i, **attrs)
            if (self.handlers and kind in ("CXXConstructExpr", "CXXTemporaryObjectExpr")
                    and not node.get("ctorType", {}).get("qualType", "").endswith((" noexcept", " throw()"))):
                self.call_unwind(node, op)
            if node.get("castKind") == "IntegralCast" and args:
                typ = node["type"].get("desugaredQualType", _type(node))
                value = _exact_cast(typ, self.graph.nodes[args[0]].get("value"))
                if value is not None:
                    self.graph.nodes[op]["value"] = value
            if children and (kind == "CompoundAssignOperator" or opcode in ("++", "--")):
                if _strip(children[0]).get("kind") in ("DeclRefExpr", "MemberExpr"):
                    self.graph.edge(op, args[0], "flow")
                elif self.graph.nodes[args[0]].get("opcode") == "load":
                    # Reuse the evaluated lvalue so a[i++] += n increments i
                    # exactly once. A postfix expression returns the old value.
                    load = self.graph.nodes[args[0]]
                    store = self.emit("operation", children[0], opcode="store", indirect=True,
                                      index=load["index"], bound=load["bound"])
                    self.graph.edge(op, store, "flow")
                    for edge in self.graph.incoming[args[0]]:
                        if edge["kind"] in ("read", "index"):
                            self.graph.edge(edge["src"], store,
                                            "write" if edge["kind"] == "read" else "index")
                    if node.get("isPostfix"):
                        return args[0]
                else:
                    self.gap(node, "compound memory write")
            return op
        self.gap(node)
        return self.emit("operation", node, opcode="opaque", construct=kind, status="unresolved")
