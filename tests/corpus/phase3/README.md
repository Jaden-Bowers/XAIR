# Approved Phase 3 PE64 corpus

This is the reproducible nonpacked PE32+ corpus used by the FE-004 acceptance
gate. It is constructed locally rather than extracted from Assemblage so CI does
not need the 34 GB archive. The five fixtures cover compiler prologues and CET,
scalar arithmetic including carry/multiply/divide, direct and indirect control
flow, FS-relative TEB-style access, memory bit operations, LOCK/CMPXCHG/XADD,
legacy XMM moves/XOR/comparisons, and REP strings.

`generate_corpus.py` constructs the PE headers and machine-code sections without
a compiler or timestamp. `manifest.json` pins each complete binary by SHA-256 and
records the meaningful `.text` byte count. Use:

```sh
python tests/corpus/phase3/generate_corpus.py --check
ctest --test-dir build -R xair_phase3_corpus --output-on-failure
```

The CTest measurement scans every meaningful instruction, lifts it independently,
reports every opaque source address, requires an exact-lift rate of at least 97%,
and requires every control-flow instruction to be exact or explicitly unresolved.
The checked baseline is 64/64 exact and 10/10 control flow.
