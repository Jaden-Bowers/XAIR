# Memory effects on the original 684 functions

The verifier decided at least one memory-effect query for **349 of 684 functions (51.02%)**, up from [224 (32.75%)](domains.md). Little CMS contributed 189 of 290 and libxml2 contributed 160 of 394. There were 243 distinct functions with a positive witness and 106 with exclusions only. The other 335 remained undecided on all three effects.

| Query | Previous decisions | Reachable | Excluded | Decisions | Previous peak MiB | Peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Changed | 110 | 112 | 81 | 193 | 230.7 | 232.7 |
| Written | 124 | 128 | 81 | 209 | 202.9 | 201.2 |
| Released | 126 | 128 | 171 | 299 | 195.9 | 198.9 |
| Direct return | 1,404 | 884 | 526 | 1,410 | 201.6 | 201.7 |
| Snapshot return | 1,404 | 884 | 526 | 1,410 | 141.5 | 138.9 |

## Measurement and checks

The source-only run kept the same 70 units, helper lists, partial Clang lifting, symbolic integer globals, allocator contracts, two objects per type, four-element effect buffers, 256 cases and one second per query. The IDs in each effect file matched the original skipped IDs in `XAIR-verify-flow`. Each question asks whether the effect is true on a normal return. Only the release question assumes individually freeable pool roots. No extra ownership or observer assumptions were used. A separate trial adding the Little CMS half-float implementation resolved ten release questions and is excluded from this table.

Each function counts once across the three effects. All 368 positive effect answers passed input and trace replay. No prior decision was lost or reversed. The 171 release exclusions came from the source release check. The source write check accounted for 81 exclusions each for changed and written. These checks can rule out an effect without establishing that any invocation returns. Coverage measures decisions under the model. There is no independent ground truth for accuracy.

Direct and snapshot return queries agreed on all 2,711 entries, with 377 unknown, 700 skipped and 224 import failures. All 884 reachable results passed a separate replay check. Eleven five-second timeout retries remained unknown. RSS is the peak for a single process. Summed process wall times were 128.93 seconds for lifting, 98.78 for direct returns, 74.02 for snapshot returns and 146.89 across the effect passes. Jobs ran concurrently. Raw files are in `D:\Datasets\XAIR-verify-six-final`.

## Scope and limits

* The C source checks close recursive call cycles for two preserved flags. General recursive mutations still need summaries, bounds or replay.
* Circular sentinel inputs and indexed record fields cover more linked layouts. Concrete pools still have limits of 255 objects per type and 512 input words. General unbounded list properties remain open.
* C++ supports scoped if initializers, constexpr branch selection and direct side-effect-free integer throws to matching value handlers or catch-all handlers. General stack unwinding, nontrivial destructors and unrestricted virtual dispatch remain unsupported.
* Ownership diagnostics identify aliases through nested pool fields. Actual ownership still needs caller evidence outside the release contract.
* Partial lifting can replay a short-circuit branch that skips an unknown external effect. Executed unknown calls can still block a result. For example, 72 release queries stopped at `__xmlRaiseError`.
* Ordered predicates can span visits in one entry frame. Arbitrary relations between values at different visits or in different frames remain unsupported.

See [the verifier guide](README.md) for the query syntax and trust assumptions.
