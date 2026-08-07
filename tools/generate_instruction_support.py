#!/usr/bin/env python3
"""Generate the pinned Zydis mnemonic readiness matrix deterministically."""

from __future__ import annotations

import argparse
import csv
import re
from pathlib import Path

ENUM_RE = re.compile(r"^\s*ZYDIS_MNEMONIC_([A-Z0-9_]+),\s*$")

TIER0 = {
    "ADC", "ADD", "AND", "CALL", "CBW", "CDQ", "CDQE", "CLC", "CLD", "CMC",
    "CMP", "CMPSB", "CMPSD", "CMPSQ", "CMPSW", "CQO", "CWD", "CWDE", "DEC",
    "DIV", "ENTER", "IDIV", "IMUL", "INC", "JA", "JAE", "JB", "JBE", "JC",
    "JCXZ", "JE", "JECXZ", "JG", "JGE", "JL", "JLE", "JMP", "JNA", "JNAE",
    "JNB", "JNBE", "JNC", "JNE", "JNG", "JNGE", "JNL", "JNLE", "JNO", "JNP",
    "JNS", "JNZ", "JO", "JP", "JPE", "JPO", "JRCXZ", "JS", "JZ", "LEA",
    "LEAVE", "LODSB", "LODSD", "LODSQ", "LODSW", "LOOP", "LOOPE", "LOOPNE",
    "LOOPNZ", "LOOPZ", "MOV", "MOVABS", "MOVSB", "MOVSD", "MOVSQ", "MOVSW",
    "MOVSX", "MOVSXD", "MOVZX", "MUL", "NEG", "NOP", "NOT", "OR", "POP",
    "POPA", "POPAD", "POPF", "POPFD", "POPFQ", "PUSH", "PUSHA", "PUSHAD",
    "PUSHF", "PUSHFD", "PUSHFQ", "RET", "ROL", "ROR", "SAL", "SAR", "SBB",
    "SCASB", "SCASD", "SCASQ", "SCASW", "SETA", "SETAE", "SETB", "SETBE",
    "SETE", "SETG", "SETGE", "SETL", "SETLE", "SETNE", "SETNO", "SETNP",
    "SETNS", "SETO", "SETP", "SETS", "SETZ", "SHL", "SHLD", "SHR", "SHRD",
    "STC", "STD", "STOSB", "STOSD", "STOSQ", "STOSW", "SUB", "TEST", "XCHG",
    "XOR",
}

TIER1 = {
    "ADCX", "ADOX", "BSF", "BSR", "BSWAP", "BT", "BTC", "BTR", "BTS", "BZHI",
    "CLFLUSH", "CLFLUSHOPT",
    "CMOVA", "CMOVAE", "CMOVB", "CMOVBE", "CMOVE", "CMOVG", "CMOVGE", "CMOVL",
    "CMOVLE", "CMOVNE", "CMOVNO", "CMOVNP", "CMOVNS", "CMOVO", "CMOVP", "CMOVS",
    "CMPXCHG", "CMPXCHG16B", "CMPXCHG8B", "CPUID", "CRC32", "ENDBR32", "ENDBR64",
    "IN", "INT", "INT1", "INT3", "INTO", "INVD", "INVLPG", "IRET", "IRETD",
    "IRETQ", "LAHF", "LFENCE", "LZCNT", "MFENCE", "MOVBE", "MOVNTI", "MULX",
    "OUT", "PAUSE", "PDEP", "PEXT", "POPCNT", "PREFETCHNTA", "PREFETCHT0",
    "PREFETCHT1", "PREFETCHT2", "RCL", "RCR", "RDRAND", "RDSEED", "RDPMC", "RDTSC",
    "RDTSCP", "SAHF", "SARX", "SFENCE", "SHLX", "SHRX", "SYSCALL", "SYSENTER",
    "SYSEXIT", "SYSRET", "TZCNT", "UD0", "UD1", "UD2", "WBNOINVD", "XADD",
}

TIER2_MARKERS = (
    "AES", "BF16", "F16", "GF2P8", "SHA", "XMM", "YMM", "ZMM",
)
TIER2_PREFIXES = (
    "F",
    "KADD", "KAND", "KNOT", "KOR", "KSH", "KTEST", "KUNP", "KXNOR", "KXOR",
    "MASKMOV", "PACK", "PADD", "PALIGN", "PAND", "PAVG", "PBLEND", "PCLMUL",
    "PCMPE", "PCMPG", "PCONFLICT", "PERM", "PEXTR", "PHADD", "PHSUB", "PINSR",
    "PMADD", "PMAX", "PMIN", "PMOV", "PMUL", "POR", "PSAD", "PSHUF", "PSIGN",
    "PSLL", "PSRA", "PSRL", "PSUB", "PTEST", "PUNPCK", "PXOR", "VADD", "VALIGN",
    "VAND", "VBLEND", "VBROADCAST", "VCMP", "VCOMPRESS", "VCONFLICT", "VCVT",
    "VDIV", "VEXPAND", "VEXTRACT", "VFIXUP", "VFM", "VFN", "VFP", "VGATHER",
    "VGET", "VINSERT", "VMASK", "VMAX", "VMIN", "VMOV", "VMUL", "VOR", "VP",
    "VRANGE", "VRCP", "VREDUCE", "VRNDSCALE", "VRSQRT", "VSCALE", "VSCATTER",
    "VSHUF", "VSQRT", "VSUB", "VTEST", "VUCOM", "VUNPCK", "VXOR",
)

IMPLEMENTED = {
    "NOP": ("exact", "tests/test_frontend.c::test_lift_mov_add_ret_executes", "accepted no-op form"),
    "MOV": ("exact", "tests/test_frontend.c::test_lift_mov_add_ret_executes", "accepted full-width register/memory/immediate forms"),
    "ADD": ("exact", "tests/test_frontend.c::test_lift_mov_add_ret_executes", "accepted full-width forms"),
    "SUB": ("exact", "tests/test_frontend.c::test_lift_supported_alu_and_jnz_execute", "accepted full-width forms"),
    "AND": ("partial", "tests/test_frontend.c::test_lift_logic_immediate_branch_executes", "undefined AF is not yet represented as Unknown"),
    "OR": ("partial", "tests/test_frontend.c::test_lift_supported_alu_and_jnz_execute", "undefined AF is not yet represented as Unknown"),
    "XOR": ("partial", "tests/test_frontend.c::test_lift_supported_alu_and_jnz_execute", "undefined AF is not yet represented as Unknown"),
    "CMP": ("exact", "tests/test_frontend.c::test_lift_jz_metadata_and_condition", "accepted full-width forms"),
    "TEST": ("partial", "tests/test_frontend.c::test_lift_logic_immediate_branch_executes", "undefined AF is not yet represented as Unknown"),
    "LEA": ("exact", "tests/test_frontend.c::test_lift_stack_frame_memory_executes", "accepted address forms"),
    "PUSH": ("exact", "tests/test_frontend.c::test_lift_stack_frame_memory_executes", "accepted stack-width forms"),
    "POP": ("exact", "tests/test_frontend.c::test_lift_stack_frame_memory_executes", "accepted stack-width forms"),
    "JMP": ("exact", "tests/test_frontend.c::test_lift_direct_jump_metadata", "accepted direct forms"),
    "JZ": ("exact", "tests/test_frontend.c::test_lift_jz_metadata_and_condition", "direct relative form"),
    "JNZ": ("exact", "tests/test_frontend.c::test_lift_supported_alu_and_jnz_execute", "direct relative form"),
    "RET": ("exact", "tests/test_frontend.c::test_lift_mov_add_ret_executes", "near return form"),
}


def parse_mnemonics(header: Path) -> list[str]:
    names = [match.group(1) for line in header.read_text(encoding="utf-8").splitlines()
             if (match := ENUM_RE.match(line))]
    if not names or names[0] != "INVALID":
        raise ValueError(f"could not parse Zydis mnemonic enum from {header}")
    return names[1:]


def tier_for(name: str) -> int:
    if name in TIER0:
        return 0
    if name in TIER1:
        return 1
    if any(marker in name for marker in TIER2_MARKERS) or name.startswith(TIER2_PREFIXES):
        return 2
    return 3


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--zydis-header", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    rows = []
    for name in parse_mnemonics(args.zydis_header):
        tier = tier_for(name)
        disposition = "exact" if tier <= 1 else "opaque"
        current, tests, notes = IMPLEMENTED.get(name, ("unsupported", "", ""))
        rows.append((name, tier, disposition, current, tests, notes))

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output, lineterminator="\n")
        writer.writerow(("mnemonic", "tier", "disposition", "current_status", "semantic_tests", "notes"))
        writer.writerows(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
