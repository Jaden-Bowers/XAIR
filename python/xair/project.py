"""Isolate Clang driver invocation and translation-unit caching."""
from hashlib import sha256
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
from time import perf_counter

from .graph import Graph


def digest(data):
    return sha256(data).hexdigest()


_PAIRED = ("-I", "-D", "-U", "-isystem", "-iquote", "-include", "-idirafter", "-imacros",
           "-x", "-target", "--target", "-isysroot", "--sysroot")

# Preserve options affecting builtin macros, ABI or language semantics. Never
# forward arbitrary -f*, -m* or -W* arguments to the driver.
_SEMANTIC = {
    "-m32", "-m64", "-fPIC", "-fpic", "-fPIE", "-fpie", "-fno-pic", "-fno-pie",
    "-fwrapv", "-fno-wrapv", "-fno-strict-overflow", "-fstrict-aliasing", "-fno-strict-aliasing",
    "-fexceptions", "-fno-exceptions", "-frtti", "-fno-rtti", "-fno-builtin", "-ffreestanding",
    "-fsigned-char", "-funsigned-char", "-fshort-wchar", "-fshort-enums", "-fms-extensions",
    "-fms-compatibility", "-fno-threadsafe-statics", "-fvisibility-inlines-hidden",
    "-fno-omit-frame-pointer", "-fomit-frame-pointer", "-ffast-math", "-fno-fast-math",
    "-fstack-protector", "-fstack-protector-strong", "-fstack-protector-all", "-fno-stack-protector",
    "-ansi", "-pthread", "-nostdinc", "-nostdinc++", "-nostdlibinc", "-undef", "-fopenmp",
}
_BUILD_ONLY = {
    "-c", "-MD", "-MMD", "-MP", "-fsyntax-only", "/c", "-pedantic", "-pedantic-errors",
    "-pipe", "-w", "-fdiagnostics-color", "-fno-diagnostics-color", "-fcolor-diagnostics",
    "-fno-color-diagnostics", "-ffunction-sections", "-fdata-sections", "-fno-common", "-fcommon",
    "-flto", "-fno-lto", "-fno-plt", "-save-temps", "-fno-fat-lto-objects",
}


def command_flags(args, source, cwd):
    """Extract supported semantic flags. Never launch build commands or plugins."""
    flags = []
    it = iter(args)
    for token in it:
        if not isinstance(token, str) or token.startswith("@"):
            raise ValueError(f"Unsupported compilation argument {token!r}")
        if not token.startswith("-") and (cwd / token).resolve() == source:
            continue
        if token in ("/I", "/D", "/U"):
            token = "-" + token[1:]
        if token in ("-o", "-MF", "-MT", "-MQ", "-MJ"):
            if not next(it, None):
                raise ValueError(f"Missing argument to {token}")
        elif (token in _BUILD_ONLY or token.startswith(("-MF", "-MT", "-MQ", "-MJ", "-o"))
              or re.fullmatch(r"-W[\w=.+-]*|-g(?:gdb|dwarf-?)?[0-5]?|-flto=[\w-]+"
                              r"|-fdiagnostics-color=(?:always|never|auto)", token)):
            continue
        elif token in _PAIRED:
            val = next(it, "")
            if not isinstance(val, str) or not val or val.startswith(("-", "@")):
                raise ValueError(f"Missing or invalid argument to {token}")
            if token == "-x" and val not in ("c", "c++", "c-header", "c++-header"):
                raise ValueError(f"Unsupported source language {val!r}")
            if token in ("--target", "--sysroot"):
                flags.append(token + "=" + val)
            else:
                flags.extend([token, val])
        elif token.startswith(("/I", "/D", "/U")):
            flags.append("-" + token[1:])
        elif (token in _SEMANTIC or token.startswith(("-I", "-D", "-U", "-std=", "--target=",
                  "--sysroot=", "-stdlib=", "-isystem", "-iquote", "-fvisibility=", "-ffp-contract=",
                  "-march=", "-mcpu=", "-mtune=", "-mabi=", "-mfpu=", "-mfloat-abi="))
              or re.fullmatch(r"-O(?:[0-3szg]|fast)?|-m(?:no-)?(?:sse[\d.]*|avx[\w.]*|fma|aes|popcnt)", token)):
            flags.append(token)
        else:
            raise ValueError(f"Unsupported compilation argument {token!r}")
    return flags


def split_command(command):
    if not isinstance(command, str) or not command.strip():
        raise ValueError("Expected a nonempty command string")
    if os.name != "nt":
        return shlex.split(command)
    import ctypes
    count = ctypes.c_int()
    split = ctypes.windll.shell32.CommandLineToArgvW
    split.restype = ctypes.POINTER(ctypes.c_wchar_p)
    argv = split(command.lstrip(), ctypes.byref(count))
    if not argv:
        raise ValueError("Cannot parse compilation command")
    try:
        return argv[:count.value]
    finally:
        ctypes.windll.kernel32.LocalFree(argv)


def database(path):
    path = Path(path).resolve()
    if path.is_dir():
        path /= "compile_commands.json"
    entries = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(entries, list):
        raise ValueError(f"{path}: expected a JSON array")
    for index, entry in enumerate(entries):
        source = "(unknown file)"
        try:
            source = entry["file"]
            cwd = (path.parent / entry["directory"]).resolve()
            source = (cwd / source).resolve()
            args = entry["arguments"] if "arguments" in entry else split_command(entry["command"])
            if not isinstance(args, list) or not args or not all(isinstance(s, str) for s in args):
                raise ValueError("Expected a nonempty arguments array of strings")
            # Only skip the launcher and compiler names. Never execute either one.
            first = 2 if Path(args[0]).stem.lower() in ("ccache", "sccache") else 1
            if len(args) < first or args[first-1].startswith(("-", "@")):
                raise ValueError("Missing compiler name")
            yield source, cwd, command_flags(args[first:], source, cwd)
        except (KeyError, ValueError, TypeError, OSError) as exc:
            raise ValueError(f"{path} entry {index} ({source}): {exc}") from exc


def _run(args, cwd):
    return subprocess.run(args, cwd=cwd, capture_output=True, timeout=120)


@lru_cache(maxsize=64)
def integer_profile(clang, target, cwd):
    """Ask the compiler for integer widths without including project headers."""
    proc = subprocess.run([clang, *target, "-E", "-dM", "-x", "c", "-"],
                          input=b"", capture_output=True, cwd=cwd, timeout=30)
    if proc.returncode:
        return {}, None
    defines = dict(re.findall(r"^#define (\w+) (\d+)$", proc.stdout.decode().replace("\r", ""), re.M))
    bits = int(defines.get("__CHAR_BIT__", 0))
    widths = {name: bits * int(defines.get("__SIZEOF_" + name.upper().replace(" ", "_") + "__", 0))
              for name in ("short", "int", "long", "long long", "pointer")}
    return widths | {"char": bits}, "__CHAR_UNSIGNED__" not in defines


def target_options(flags):
    it = iter(flags)
    for flag in it:
        if flag in ("--target", "-target"):
            yield flag
            yield next(it)
        elif flag.startswith(("--target=", "-march=", "-mcpu=", "-mabi=")) or flag in (
                "-m32", "-m64", "-fsigned-char", "-funsigned-char"):
            yield flag
        elif flag in _PAIRED:
            next(it)


def extract(source, cwd, flags, clang, cache, tolerant, adapter=None, version=None):
    from .source import lower
    source = Path(source).resolve()
    cwd = Path(cwd).resolve()
    flags = command_flags(flags, source, cwd)
    content = source.read_bytes()
    config = dict(file=str(source), directory=str(cwd), flags=flags, compiler=clang,
                  version=version or compiler_version(clang))
    if adapter:
        config["cfg_adapter"] = adapter
    unit = digest(json.dumps(config, sort_keys=True).encode())[:20]
    graph = Graph(unit + ".")
    widths, signed = integer_profile(clang, tuple(target_options(flags)), cwd)
    config.update(id=unit, sha256=digest(content), integer_bits=widths, char_signed=signed)
    base = [clang, *flags, "-fno-color-diagnostics"]
    artifact = None
    if cache:
        # Preprocess again to catch newly shadowed includes and environment changes.
        scan = _run([*base, "-E", "-H", "-dD", str(source)], cwd)
        if not scan.returncode:
            deps = {}
            for line in scan.stderr.decode(errors="replace").splitlines():
                m = re.match(r"^\.+ (.+)$", line)
                if m:
                    header = (cwd / m[1]).resolve()
                    if header.is_file():
                        deps[str(header)] = digest(header.read_bytes())
            config["dependencies"] = deps
            modules = [Path(__file__).with_name(f + ".py") for f in ("source", "project", "graph", "cfg")]
            fingerprint = digest(json.dumps(config, sort_keys=True).encode() + scan.stdout +
                                 b"".join(f.read_bytes() for f in modules))
            artifact = Path(cache) / (fingerprint + ".json")
            if artifact.is_file():
                return json.loads(artifact.read_text(encoding="utf8")), True
    parsed = _run([*base, "-fsyntax-only", "-Xclang", "-ast-dump=json", str(source)], cwd)
    errors = parsed.stderr.decode(errors="replace")
    if parsed.returncode and not tolerant:
        raise ValueError(errors or f"Clang failed on {source}")
    config["mode"] = "partial" if parsed.returncode else "semantic"
    graph.metadata = config
    if errors or parsed.returncode:
        graph.diagnostics.append(dict(file=str(source), message=errors,
                                      status="unresolved" if parsed.returncode else "warning"))
    if parsed.stdout:
        lower(json.loads(parsed.stdout), content.decode("utf8"), str(source), graph)
    if adapter and not parsed.returncode:
        from .cfg import integrate
        native = _run([adapter["path"], str(source), "--", *flags], cwd)
        if native.returncode:
            raise ValueError(native.stderr.decode(errors="replace") or "Clang CFG extraction failed")
        integrate(graph, json.loads(native.stdout), content)
    data = graph.export()
    if artifact and not parsed.returncode:
        publish(data, artifact)
    return data, False


def publish(data, artifact):
    artifact.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=artifact.parent, delete=False) as f:
        try:
            json.dump(data, f)
        except Exception:
            f.close()
            Path(f.name).unlink(missing_ok=True)
            raise
    try:
        os.replace(f.name, artifact)
    finally:
        Path(f.name).unlink(missing_ok=True)


def components(fragments):
    """Group translation units by potential direct calls, including ambiguous targets."""
    definitions = defaultdict(list)
    calls = defaultdict(set)
    links = defaultdict(set)
    for unit, fragment in fragments.items():
        for node in fragment["nodes"]:
            if node["kind"] == "function" and node["linkage"] == "external":
                definitions[node["symbol"]].append(unit)
            elif node["kind"] == "call" and not node.get("indirect"):
                calls[unit].add(node["symbol"])
    for unit, symbols in calls.items():
        for symbol in symbols:
            for target in definitions[symbol]:
                links[unit].add(target)
                links[target].add(unit)
    groups = {}
    membership = {}
    for unit in fragments:
        if unit not in membership:
            groups[unit] = []
            todo = [unit]
            while todo:
                key = todo.pop()
                if key not in membership:
                    membership[key] = unit
                    todo.extend(links[key])
        groups[membership[unit]].append(unit)
    return groups.values()


def link_component(group, fragments, cache, models):
    from .effects import connect
    artifact = None
    if cache and all(fragments[k]["metadata"]["mode"] == "semantic" for k in group):
        # Fingerprint the actual frontend output, including origins, configuration,
        # symbol resolution inputs and the analysis implementation.
        fingerprint = sha256()
        for module in ("project", "graph", "effects"):
            fingerprint.update(Path(__file__).with_name(module + ".py").read_bytes())
        fingerprint.update(json.dumps(models, sort_keys=True).encode())
        for key in group:
            fingerprint.update(json.dumps(fragments[key], sort_keys=True).encode())
        artifact = Path(cache) / "effects" / (fingerprint.hexdigest() + ".json")
        if artifact.is_file():
            for key in group:
                del fragments[key]
            return json.loads(artifact.read_text(encoding="utf8")), True
    linked = Graph(prefix="derived." + group[0] + ".")
    for key in group:
        linked.merge(fragments.pop(key))
    connect(linked, models)
    data = linked.export()
    if artifact:
        publish(data, artifact)
    return data, False


def compiler_version(compiler):
    try:
        result = subprocess.check_output([compiler, "--version"], text=True, timeout=30)
    except subprocess.SubprocessError as exc:
        raise ValueError(f"Cannot query compiler {compiler}: {exc}") from exc
    if not result.strip():
        raise ValueError(f"No version reported by {compiler}")
    return result.splitlines()[0]


def analyze(files=(), *, commands=None, project=None, flags=(), cache=None, tolerant=False, workers=1,
            clang="clang", models=None, clang_cfg=None, profile=False):
    import shutil
    started = perf_counter()
    compiler = shutil.which(clang)
    if not compiler:
        raise ValueError(f"Cannot locate {clang}")
    adapter = None
    if clang_cfg:
        executable = shutil.which(clang_cfg)
        if not executable:
            raise ValueError(f"Cannot locate Clang CFG adapter {clang_cfg}")
        path = Path(executable).resolve()
        adapter = dict(path=str(path), sha256=digest(path.read_bytes()))
    jobs = list(database(commands)) if commands else []
    if project:
        path = Path(project).resolve()
        settings = json.loads(path.read_text(encoding="utf-8-sig"))
        jobs.extend((path.parent / f, path.parent, settings.get("flags", []))
                    for f in settings["files"])
    jobs.extend((Path(f), Path.cwd(), []) for f in files)
    if not jobs:
        raise ValueError("Provide a source file or compilation database")
    graph = Graph()
    units = {}
    fragments = {}
    timings = []
    compiler = str(Path(compiler).resolve())
    version = compiler_version(compiler)

    def process(job):
        source, cwd, args = job
        begin = perf_counter()
        try:
            data, hit = extract(source, cwd, [*args, *flags], compiler, cache, tolerant, adapter, version)
        except subprocess.TimeoutExpired as exc:
            raise ValueError(f"{source}: compiler timed out after {exc.timeout}s") from exc
        except (ValueError, OSError, RecursionError) as exc:
            raise ValueError(f"{source}: {exc}") from exc
        return data, hit, (perf_counter() - begin) * 1000

    # Merge in project order and bound the number of resident ASTs.
    if not 1 <= workers <= 32:
        raise ValueError("workers must be between 1 and 32")
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for start in range(0, len(jobs), workers):
            for data, hit, elapsed in pool.map(process, jobs[start:start + workers]):
                meta = data["metadata"]
                if profile:
                    timings.append(dict(file=meta["file"], unit=meta["id"], reused=hit,
                                        extraction_ms=elapsed, nodes=len(data["nodes"]),
                                        edges=len(data["edges"])))
                if meta["id"] in units:
                    continue
                units[meta["id"]] = dict(meta, reused=hit)
                fragments[meta["id"]] = data
    graph.metadata.update(units=units, frontend="clang-ast-cfg" if adapter else "clang-ast",
                          coverage="subset")
    linking = perf_counter()
    for group in components(fragments):
        linked, reused = link_component(group, fragments, cache, models)
        graph.merge(linked)
        graph.metadata.update(linked["metadata"])
        for key in group:
            units[key]["effects_reused"] = reused
    if adapter:
        from .cfg import virtual_targets
        virtual_targets(graph)
    if profile:
        end = perf_counter()
        graph.metadata["profile"] = dict(elapsed_ms=(end-started)*1000,
                                         linking_ms=(end-linking)*1000, files=timings)
    return graph
