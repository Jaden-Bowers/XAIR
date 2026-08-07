#!/usr/bin/env python3
"""Build the approved deterministic Phase 3 nonpacked PE64 corpus."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path

FIXTURES = {
    "compiler-prologue.pe64": bytes.fromhex(
        "f30f1efa 55 4889e5 4883ec20 488d442410 488945f8 31c0 4883c420 5d c3"
    ),
    "scalar-arithmetic.pe64": bytes.fromhex(
        "48b80100000000000000 48bb0200000000000000 4801d8 4811d8 4819d8 48ffc0 48ffc8 "
        "48f7d8 4821d8 4809d8 4831d8 4885c0 48d1e0 48d1e8 48d1f8 48d1c0 48d1c8 "
        "48f7e3 480fafc3 48f7f3 c3"
    ),
    "control-flow.pe64": bytes.fromhex(
        "4839d8 7402 7500 0f94c0 480f45c3 e800000000 ffD0 eb00 c3"
    ),
    "memory-atomic.pe64": bytes.fromhex(
        "65488b042560000000 488d4c2410 488708 f0480fb108 f0480fc108 "
        "480fa308 480fab08 480fb308 480fbb08 0fbcC0 0fbdC0 f3480fb8C0 480fC8 c3"
    ),
    "sse-string.pe64": bytes.fromhex(
        "0f28c1 0f10c1 660f6fc1 0f57c1 660fefc1 0f2ec1 f3a4 f3aa f2ae c3"
    ),
}


def align(value: int, amount: int) -> int:
    return (value + amount - 1) & ~(amount - 1)


def pe64(code: bytes) -> bytes:
    file_alignment, section_alignment = 0x200, 0x1000
    headers = bytearray(0x200)
    headers[:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", headers, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)
    opt = 0x98
    struct.pack_into("<HBBIIIIIQ", headers, opt, 0x20B, 0, 0,
                     align(len(code), file_alignment), 0, 0, 0x1000, 0x1000, 0x140000000)
    struct.pack_into("<II", headers, opt + 32, section_alignment, file_alignment)
    struct.pack_into("<HHHHHH", headers, opt + 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<I", headers, opt + 52, 0)
    struct.pack_into("<III", headers, opt + 56, 0x2000, 0x200, 0)
    struct.pack_into("<H", headers, opt + 68, 3)
    struct.pack_into("<H", headers, opt + 70, 0x8160)
    struct.pack_into("<QQQQ", headers, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", headers, opt + 104, 0, 16)
    sec = 0x188
    headers[sec:sec + 8] = b".text\0\0\0"
    struct.pack_into("<IIIIIIHHI", headers, sec + 8, len(code), 0x1000,
                     align(len(code), file_alignment), 0x200, 0, 0, 0, 0, 0x60000020)
    return bytes(headers) + code + bytes(align(len(code), file_alignment) - len(code))


def generate(root: Path) -> dict:
    entries = []
    for name, code in FIXTURES.items():
        data = pe64(code)
        (root / name).write_bytes(data)
        entries.append({
            "file": name,
            "sha256": hashlib.sha256(data).hexdigest(),
            "code_size": len(code),
            "format": "PE32+",
            "packed": False,
        })
    return {"schema": "xair-phase3-corpus-v1", "approved": True,
            "generator": "generate_corpus.py", "fixtures": entries}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    expected_path = root / "manifest.json"
    if args.check:
        expected = json.loads(expected_path.read_text(encoding="utf-8"))
        for item in expected["fixtures"]:
            data = (root / item["file"]).read_bytes()
            generated = pe64(FIXTURES[item["file"]])
            if data != generated or hashlib.sha256(generated).hexdigest() != item["sha256"]:
                raise SystemExit(f"hash mismatch: {item['file']}")
        return 0
    manifest = generate(root)
    expected_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
