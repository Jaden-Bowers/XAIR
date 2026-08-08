# XA IR binary loader and metadata v1

Status: implemented for Phase 4 on the `AIRCE-prep` branch.

The primary loader target is PE32+ x86-64, with PE32/x86 and little-endian ELF32/ELF64 preserved. The loader accepts either a path or an in-memory byte span. `xair_binary_view_load_bytes_ex` is the canonical parser entry point used by fuzzers; path loading reads a bounded file and delegates to it.

## Structured metadata

`xair_binary_view.metadata` is the canonical record stream. Records have a kind, source, confidence, flags, section identity, address, size, file offset, auxiliary value, ordinal, name, module, and forwarder. The stream represents sections, imports, exports, relocations, function/unwind ranges, TLS callbacks, entry points, load config, GuardCF targets, initializers, overlays, resource/security bounds, and anomalies.

PE imports retain module, name or ordinal, IAT address, and delay-import status. Export forwarders have a forwarder string and no code address. Section records retain their original name and characteristics. The older `symbols` array remains available as a compatibility view derived while canonical records are created.

`pe_directory_status[16]` distinguishes absent, present, malformed, and unsupported directories. A malformed optional metadata directory does not become silently absent and does not cause an out-of-bounds read. Fundamental header or mapping corruption still fails the load.

`xair_binary_view_serialize_json` produces deterministic `xair-binary-metadata-v1` JSON in parser order. It includes target identity, all PE directory statuses, and every structured record. The caller releases it with `xair_binary_serialized_destroy`.

## Supported metadata

- PE32 and PE32+ headers and entry points.
- Section names, characteristics, permissions, duplicate/overlap and executable-section anomalies.
- Standard and delay imports, including ordinal-only imports.
- Named/ordinal exports and forwarded exports.
- Base relocation blocks and types.
- x64 `.pdata` ranges and unwind-info addresses.
- PE32/PE32+ TLS callbacks.
- Load-config bounds and GuardCF function tables.
- Resource and Authenticode/security-directory bounds without trust validation.
- Overlay location.
- ELF program mappings, symbols/import relocations, dynamic initializers, GNU EH-frame roots, PIE identity, and extended program/section counts.

Exception handler language data beyond the `.pdata` unwind-info address is explicitly unsupported for v1; the raw unwind address remains available to downstream consumers.

## Hardening and limits

Default path/in-memory limits are 512 MiB input, 1 GiB accounted loader memory, 65,536 segments, 1,000,000 symbols/directory entries, 2,000,000 metadata records, and 1 MiB per string. Every parser loop additionally observes cancellation and/or a configured structural limit. Segment bytes, temporary ELF section tables, record arrays, and structured strings are charged against the memory budget before allocation.

Range arithmetic is checked before file access or address construction. ELF rejects overlapping load segments, `filesz > memsz`, wrapped address ranges, and excessive extended indexes. PE preserves suspicious section layouts as explicit anomaly records so malware-specific overlap is visible rather than normalized away.

The dedicated `xair_fuzz_pe_loader` and `xair_fuzz_elf_loader` libFuzzer targets call the in-memory bounded API and build with ASan/UBSan. `xair_loader_fuzz_smoke_tests` performs deterministic mutation smoke coverage in ordinary CTest jobs.

The plan's 24 aggregate CPU-hour ASan/UBSan campaign per loader is a release-qualification activity, not something a unit-test run can honestly satisfy. The targets and bounded entry points are ready; accumulated campaign time and any promoted regression inputs must be recorded by release CI before BIN-003 is marked fully qualified.
