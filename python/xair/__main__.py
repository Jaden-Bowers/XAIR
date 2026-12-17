import argparse
import json
from pathlib import Path
import sys

from .project import analyze
from .store import Store
from .report import report


def main():
    parser = argparse.ArgumentParser(description="Extract XAIR graph v1 without building the target")
    parser.add_argument("files", nargs="*")
    parser.add_argument("-p", "--commands", help="compile_commands.json path")
    parser.add_argument("--project", type=Path, help="JSON file listing files and flags")
    parser.add_argument("-o", "--output", type=Path)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("-j", "--workers", type=int, default=1)
    parser.add_argument("--store", type=Path, help="Publish an indexed SQLite snapshot")
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--clang-cfg", metavar="TOOL", help="Path to the Clang 21.1 CFG adapter")
    parser.add_argument("--models", type=Path)
    parser.add_argument("--profile", action="store_true", help="Include extraction timings")
    parser.add_argument("--report", type=Path, help="Separate JSON summary and query results")
    parser.add_argument("--queries", type=Path, help="JSON list under the queries key, requires --report")
    parser.add_argument("--solver", default="xair_scalar_check", help="Native return checker path")
    parser.add_argument("--tolerant", action="store_true")
    argv = sys.argv[1:]
    split = argv.index("--") if "--" in argv else len(argv)
    args = vars(parser.parse_args(argv[:split]))
    output = args.pop("output")
    store = args.pop("store")
    summary = args.pop("report")
    query_file = args.pop("queries")
    solver = args.pop("solver")
    if query_file and not summary:
        parser.error("--queries requires --report")
    outputs = [p.resolve() for p in (summary, output, store) if p]
    if len(set(outputs)) != len(outputs):
        parser.error("Graph, report and database must use different paths")
    sources = {Path(p).resolve() for p in (query_file, args["commands"], args["project"], args["models"]) if p}
    if args["commands"] and Path(args["commands"]).is_dir():
        sources.add((Path(args["commands"]) / "compile_commands.json").resolve())
    try:
        if args["models"]:
            args["models"] = json.loads(args["models"].read_text(encoding="utf8"))
        graph = analyze(**args, flags=argv[split+1:])
        for unit in graph.metadata["units"].values():
            sources.add(Path(unit["file"]).resolve())
            sources.update(Path(p).resolve() for p in unit.get("dependencies", {}))
        if sources.intersection(outputs):
            parser.error("Output would overwrite an input")
        if summary:
            config = json.loads(query_file.read_text(encoding="utf-8-sig")) if query_file else {"queries": []}
            if not isinstance(config, dict) or "queries" not in config:
                parser.error("Expected an object with a queries key")
            queries = config["queries"]
            if not isinstance(queries, list):
                parser.error("Expected a list of queries")
            summary.write_text(json.dumps(report(graph, queries, solver=solver), indent=2), encoding="utf8")
        if store:
            Store(store).save(graph)
        data = graph.export()
        if output:
            with output.open("w", encoding="utf8") as f:
                json.dump(data, f, indent=2)
        else:
            json.dump(data, sys.stdout, indent=2)
            print()
    except (ValueError, OSError, KeyError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
