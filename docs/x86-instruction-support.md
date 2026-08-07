# x86 Instruction Support Matrix

The checked-in [CSV matrix](x86-instruction-support.csv) covers every real mnemonic in the Zydis 5.0.0 `ZydisMnemonic` enum used by the AIRECE preparation baseline.

Columns:

- `mnemonic`: Zydis enumerator suffix, without `ZYDIS_MNEMONIC_`.
- `tier`: the release tier from [the semantic contract](semantics.md#release-boundary).
- `disposition`: required AIRECE v1 treatment: `exact`, `opaque`, or `unsupported`.
- `current_status`: honest present state: `exact`, `partial`, `opaque`, or `unsupported`.
- `semantic_tests`: semicolon-separated `path::test_name` references. Any implemented row requires at least one.
- `notes`: bounded scope or a known non-conformity. “Exact” applies only to accepted operand/mode forms; rejected forms must remain explicit unsupported.

The file is generated deterministically by `tools/generate_instruction_support.py`. Tier 0/1 rows require exact v1 semantics; Tier 2/3 rows default to opaque. The generator contains the reviewed tier and implementation overrides, so changes to instruction support update both the policy source and generated CSV. `tools/check_semantic_contract.py` validates the artifact and writes a JSON coverage report suitable for CI publication.

The completed Phase 3 decoder, register, flag, corpus, and differential-test boundary is documented in [x86-frontend-v1.md](x86-frontend-v1.md). The contract check fails if any Tier 0/Tier 1 row is not `exact`; safe opaque retention alone is never reported as exact support.
