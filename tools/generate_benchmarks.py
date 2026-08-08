#!/usr/bin/env python3
"""Generate deterministic, redistributable PE benchmark fixtures."""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import struct


def align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def generate_pe64(path: pathlib.Path, file_size: int, instruction_count: int) -> dict[str, object]:
    file_alignment = 0x200
    section_alignment = 0x1000
    headers_size = 0x200
    text_rva = 0x1000
    raw_size = align(file_size - headers_size, file_alignment)
    if raw_size <= 0 or instruction_count * 4 + 1 > raw_size:
        raise ValueError("requested fixture cannot hold the instruction stream")
    total_size = headers_size + raw_size
    data = bytearray(total_size)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    pe = 0x80
    data[pe : pe + 4] = b"PE\0\0"
    coff = pe + 4
    struct.pack_into("<HHIIIHH", data, coff, 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)
    optional = coff + 20
    struct.pack_into("<HBBIIIIIQ", data, optional, 0x20B, 0, 0, raw_size, 0, 0, text_rva, text_rva, 0x140000000)
    struct.pack_into("<II", data, optional + 32, section_alignment, file_alignment)
    struct.pack_into("<HHHHHH", data, optional + 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<I", data, optional + 52, 0)
    struct.pack_into("<I", data, optional + 56, align(text_rva + raw_size, section_alignment))
    struct.pack_into("<I", data, optional + 60, headers_size)
    struct.pack_into("<I", data, optional + 64, 0)
    struct.pack_into("<HH", data, optional + 68, 3, 0x8160)
    struct.pack_into("<QQQQ", data, optional + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", data, optional + 104, 0, 16)
    section = optional + 0xF0
    data[section : section + 8] = b".text\0\0\0"
    struct.pack_into("<IIIIIIHHI", data, section + 8, raw_size, text_rva, raw_size, headers_size, 0, 0, 0, 0, 0x60000020)
    cursor = headers_size
    add_rax_one = b"\x48\x83\xc0\x01"
    for _ in range(instruction_count):
        data[cursor : cursor + 4] = add_rax_one
        cursor += 4
    data[cursor] = 0xC3
    cursor += 1
    data[cursor:] = b"\xCC" * (len(data) - cursor)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return {
        "path": path.name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "instructions": instruction_count + 1,
        "format": "pe32+",
        "arch": "x86_64",
    }


def generate_adversarial_pe64(path: pathlib.Path, kind: str) -> dict[str, object]:
    record = generate_pe64(path, 1024 * 1024, 0)
    data = bytearray(path.read_bytes())
    section_characteristics = 0x80 + 4 + 20 + 0xF0 + 36
    state = 0x9E3779B9

    if kind == "packed":
        struct.pack_into("<I", data, section_characteristics, 0xE0000020)
        data[0x200] = 0xC3
        for index in range(0x201, len(data)):
            state ^= (state << 13) & 0xFFFFFFFF
            state ^= state >> 17
            state ^= (state << 5) & 0xFFFFFFFF
            data[index] = state & 0xFF
    elif kind == "obfuscated":
        data[0x200:0x202] = b"\xFF\xE0"  # jmp rax: intentionally unresolved
        data[0x202:0x208] = b"\xEB\x02\xCC\xCC\x75\xFA"
    else:
        raise ValueError(f"unknown adversarial fixture kind: {kind}")
    path.write_bytes(data)
    record["sha256"] = hashlib.sha256(data).hexdigest()
    record["bytes"] = len(data)
    record["instructions"] = 1
    record["category"] = kind
    return record


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=pathlib.Path, required=True)
    args = parser.parse_args()
    fixtures = [
        generate_pe64(args.output_dir / "pe64-10mib-100k.exe", 10 * 1024 * 1024, 100_000),
        generate_adversarial_pe64(args.output_dir / "pe64-packed-like.exe", "packed"),
        generate_adversarial_pe64(args.output_dir / "pe64-obfuscated.exe", "obfuscated"),
    ]
    manifest = {"schema": 2, "generator": "xair-generate-benchmarks/2", "fixtures": fixtures}
    (args.output_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
