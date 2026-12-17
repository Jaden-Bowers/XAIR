# Source flow indexes

These standalone C++17 tools index XAIR source graphs for dependency queries.
The compact index stores function summaries and memory effects on disk.

From this directory, use CMake, RapidJSON headers, Python 3 and Clang.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
mkdir -p build/example
PYTHONPATH=../../python python3 -m xair --project ../../python/examples/mixed/project.json -o build/example/source.json
build/flow-build compact build/example build/example/source.json
build/flow-query build/example/compact.xflow explain score
```

Use `flow-build MODE OUTDIR EXPORT.json ...` with one project's exports.
Available modes are `csr`, `gsa`, `rvsdg`, `dyck`, `poly`, `hybrid`, and `compact`.
Use `flow-query INDEX verify` to recompute and check the stored summaries.
