# Recursive heap and ownership checks

The 70 source units from libxml2 and Little CMS used the same two-object domain, modeled allocators, symbolic integer globals and one-second query budget as [ce21d30](nested-coverage.md). Memory queries used four-element buffers. Peak RSS is the maximum of the individual processes in each run.

| Query | Previous decisions | Current decisions | Previous MiB | Current MiB |
| --- | ---: | ---: | ---: | ---: |
| Source return | 1,386 / 2,711 | 1,388 / 2,711 | 202.1 | 201.9 |
| Saved return | 1,386 / 2,711 | 1,388 / 2,711 | 141.3 | 140.4 |
| Changed | 108 / 684 | 109 / 684 | 231.5 | 228.5 |
| Written | 123 / 684 | 123 / 684 | 202.7 | 203.7 |
| Released | 123 / 684 | 123 / 684 | 196.8 | 200.2 |

Direct and saved queries agreed. The verifier replayed all 862 positive return witnesses. It excluded 526 return queries. No previously decided verdict reversed. Ten timeout retries at five seconds remained unknown. Coverage measures the fraction decided. Replay checks consistency with the model.

The null-result checks at the selected string literal returns in `NoMeta` and `satob` are now excluded. Other returns in those functions are separate queries. Lowering additional library operations moved the selected constant return in `cmsIT8SetSheetType` from instruction 1 to 19. The exclusion persisted.

An input with a single live link demonstrated a change in `xmlSetDeclaredEncoding`. Its write query was already reachable, so the union of functions with a decided effect stayed at 222 / 684. The final diagnostic for unresolved change queries reported 124 null accesses, up from 98. Of those, 85 had the same diagnostic previously. The other 39 were already unresolved, including 12 previously reporting an unsupported scalar and 12 reporting evaluation order. The final failed input can change when probes consume part of the enumeration budget. These counts cannot establish the cause of every unresolved query.

## Separate ownership experiment

For 74 change queries reporting missing ownership, the checker tried each top-level pointer in isolation as the designated owner via `--owned`. Of 109 configurations, nine functions excluded a change by complete finite replay under the specified ownership assumption. The remaining 100 configurations were unknown. These assumptions require caller evidence and the table excludes this experiment. Ownership of an arbitrary caller object is never inferred from a release attempt.

## Recursion and memory

Initially the saved `hash` unit peaked at 234,108 KiB. The recursive `xmlDictOwns` helper contained an unsupported operation. Avoiding repeated expansion of such partial bodies brought a repeat on that graph to 140,860 KiB. Concrete replay still supports deeper direct calls. Focused tests exercise an eight-step recursive update, shallow solver proofs, an unresolved deeper partition, null inputs, resize success and failure, and string search, copy, concatenation and overlap. General recursive heap summaries and unmodeled external state remain open.

The raw results and scripts are in `D:\Datasets\XAIR-verify-heap-four-final`. See `summary.tsv`, `owned.tsv`, `retries.tsv` and the per-project replay inputs. The intermediate run is in `D:\Datasets\XAIR-verify-heap-four`.
