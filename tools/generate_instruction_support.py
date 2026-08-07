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
    "MOV": ("exact", "tests/test_frontend.c::test_partial_register_aliases_execute_exactly", "register, memory, immediate and partial-alias forms"),
    "MOVZX": ("exact", "tests/test_frontend.c::test_partial_register_aliases_execute_exactly", "explicit zero extension"),
    "MOVSX": ("exact", "tests/test_frontend.c::test_partial_register_aliases_execute_exactly", "explicit sign extension"),
    "MOVSXD": ("exact", "tests/test_frontend.c::test_partial_register_aliases_execute_exactly", "32-to-64 sign extension"),
    "ADD": ("exact", "tests/test_frontend.c::test_generated_scalar_differential_50000_cases", "modular register/memory/immediate forms"),
    "SUB": ("exact", "tests/test_frontend.c::test_generated_scalar_differential_50000_cases", "modular register/memory/immediate forms"),
    "AND": ("exact", "tests/test_frontend.c::test_generated_scalar_differential_50000_cases", "undefined AF becomes Unknown"),
    "OR": ("exact", "tests/test_frontend.c::test_generated_scalar_differential_50000_cases", "undefined AF becomes Unknown"),
    "XOR": ("exact", "tests/test_frontend.c::test_generated_scalar_differential_50000_cases", "undefined AF becomes Unknown"),
    "CMP": ("exact", "tests/test_frontend.c::test_canonical_decoder_all_conditions", "six modeled flags and all condition consumers"),
    "TEST": ("exact", "tests/test_frontend.c::test_lift_logic_immediate_branch_executes", "undefined AF becomes Unknown"),
    "INC": ("exact", "tests/test_frontend.c::test_canonical_decoder_all_conditions", "preserves CF"),
    "DEC": ("exact", "tests/test_frontend.c::test_canonical_decoder_all_conditions", "preserves CF"),
    "NEG": ("exact", "tests/test_frontend.c::test_canonical_decoder_all_conditions", "subtraction flag formulas"),
    "NOT": ("exact", "tests/test_frontend.c::test_lift_logic_immediate_branch_executes", "flags preserved"),
    "ADC": ("partial", "tests/test_frontend.c::test_canonical_decoder_records_aliases_effects_and_errors", "explicit carry input; exhaustive carry-edge differential coverage remains pending"),
    "SBB": ("partial", "tests/test_frontend.c::test_canonical_decoder_records_aliases_effects_and_errors", "explicit borrow input; exhaustive borrow-edge differential coverage remains pending"),
    "LEA": ("exact", "tests/test_frontend.c::test_lift_stack_frame_memory_executes", "accepted address forms"),
    "PUSH": ("exact", "tests/test_frontend.c::test_lift_stack_frame_memory_executes", "accepted stack-width forms"),
    "POP": ("exact", "tests/test_frontend.c::test_lift_stack_frame_memory_executes", "accepted stack-width forms"),
    "PUSHFQ": ("exact", "tests/test_frontend.c::test_pushf_popf_restore_condition_flags", "packs modeled RFLAGS components"),
    "POPFQ": ("exact", "tests/test_frontend.c::test_pushf_popf_restore_condition_flags", "restores modeled RFLAGS components"),
    "LEAVE": ("exact", "tests/test_frontend.c::test_lift_stack_frame_memory_executes", "frame teardown"),
    "JMP": ("exact", "tests/test_frontend.c::test_lift_indirect_jump_retains_target", "direct target exact; indirect target retained as an unresolved terminator value"),
    "CALL": ("partial", "tests/test_frontend.c::test_lift_win64_call_is_first_class_and_provenanced", "direct Win64 calls exact; indirect target unresolved explicitly"),
    "RET": ("exact", "tests/test_frontend.c::test_lift_mov_add_ret_executes", "near return form"),
    "XCHG": ("exact", "tests/test_frontend.c::test_partial_register_aliases_execute_exactly", "register and memory operand exchange"),
    "SHL": ("exact", "tests/test_frontend.c::test_shift_mask_flags_setcc_and_bit_count_execute", "x86 count masking and conditional flag definition"),
    "SHR": ("exact", "tests/test_frontend.c::test_shift_mask_flags_setcc_and_bit_count_execute", "x86 count masking and conditional flag definition"),
    "SAR": ("exact", "tests/test_frontend.c::test_shift_mask_flags_setcc_and_bit_count_execute", "x86 count masking and conditional flag definition"),
    "ROL": ("exact", "tests/test_frontend.c::test_shift_mask_flags_setcc_and_bit_count_execute", "x86 count masking and conditional flag definition"),
    "ROR": ("exact", "tests/test_frontend.c::test_shift_mask_flags_setcc_and_bit_count_execute", "x86 count masking and conditional flag definition"),
    "BSF": ("exact", "tests/test_frontend.c::test_shift_mask_flags_setcc_and_bit_count_execute", "zero source produces explicit undefined destination"),
    "BSR": ("exact", "tests/test_frontend.c::test_shift_mask_flags_setcc_and_bit_count_execute", "zero source produces explicit undefined destination"),
    "TZCNT": ("exact", "tests/test_frontend.c::test_shift_mask_flags_setcc_and_bit_count_execute", "count and CF/ZF semantics"),
    "LZCNT": ("exact", "tests/test_frontend.c::test_shift_mask_flags_setcc_and_bit_count_execute", "count and CF/ZF semantics"),
    "POPCNT": ("exact", "tests/test_frontend.c::test_shift_mask_flags_setcc_and_bit_count_execute", "count and flag semantics"),
    "BSWAP": ("exact", "tests/test_frontend.c::test_shift_mask_flags_setcc_and_bit_count_execute", "32- and 64-bit forms"),
    "BT": ("partial", "tests/test_frontend.c::test_canonical_decoder_records_aliases_effects_and_errors", "register form exact; cross-unit memory bit addressing pending"),
    "BTS": ("partial", "tests/test_frontend.c::test_canonical_decoder_records_aliases_effects_and_errors", "register form exact; cross-unit memory bit addressing pending"),
    "BTR": ("partial", "tests/test_frontend.c::test_canonical_decoder_records_aliases_effects_and_errors", "register form exact; cross-unit memory bit addressing pending"),
    "BTC": ("partial", "tests/test_frontend.c::test_canonical_decoder_records_aliases_effects_and_errors", "register form exact; cross-unit memory bit addressing pending"),
    "CMPXCHG": ("partial", "tests/test_frontend.c::test_canonical_decoder_records_aliases_effects_and_errors", "atomic effects and aliases explicit; value relation remains opaque"),
    "CPUID": ("partial", "tests/test_frontend.c::test_lift_cpuid_is_modeled_intrinsic", "modeled intrinsic with explicit unknown outputs"),
    "RDTSC": ("partial", "tests/test_frontend.c::test_lift_cpuid_is_modeled_intrinsic", "modeled intrinsic with explicit unknown outputs"),
    "RDTSCP": ("partial", "tests/test_frontend.c::test_lift_cpuid_is_modeled_intrinsic", "modeled intrinsic with explicit unknown outputs"),
    "XGETBV": ("partial", "tests/test_frontend.c::test_lift_cpuid_is_modeled_intrinsic", "modeled intrinsic with explicit unknown outputs"),
    "SYSCALL": ("partial", "tests/test_frontend.c::test_lift_cpuid_is_modeled_intrinsic", "modeled intrinsic with explicit effects"),
    "ENDBR64": ("exact", "tests/test_frontend.c::test_canonical_decoder_records_aliases_effects_and_errors", "architectural no-op in static semantics"),
    "UD2": ("exact", "tests/test_frontend.c::test_canonical_decoder_records_aliases_effects_and_errors", "trap terminator"),
    "INT": ("exact", "tests/test_frontend.c::test_canonical_decoder_records_aliases_effects_and_errors", "trap terminator"),
    "INT3": ("exact", "tests/test_frontend.c::test_canonical_decoder_records_aliases_effects_and_errors", "trap terminator"),
}

for name in ("JO", "JNO", "JB", "JNB", "JZ", "JNZ", "JBE", "JNBE",
             "JS", "JNS", "JP", "JNP", "JL", "JNL", "JLE", "JNLE"):
    IMPLEMENTED[name] = ("exact", "tests/test_frontend.c::test_canonical_decoder_all_conditions",
                         "shared complete condition-code builder")

for name in ("SETO", "SETNO", "SETB", "SETNB", "SETZ", "SETNZ", "SETBE", "SETNBE",
             "SETS", "SETNS", "SETP", "SETNP", "SETL", "SETNL", "SETLE", "SETNLE"):
    IMPLEMENTED[name] = ("exact", "tests/test_frontend.c::test_shift_mask_flags_setcc_and_bit_count_execute",
                         "shared complete condition-code builder")

for name in ("CMOVO", "CMOVNO", "CMOVB", "CMOVNB", "CMOVZ", "CMOVNZ", "CMOVBE", "CMOVNBE",
             "CMOVS", "CMOVNS", "CMOVP", "CMOVNP", "CMOVL", "CMOVNL", "CMOVLE", "CMOVNLE"):
    IMPLEMENTED[name] = ("exact", "tests/test_frontend.c::test_canonical_decoder_all_conditions",
                         "shared complete condition-code builder")

for name in ("LOOP", "LOOPE", "LOOPNE", "JCXZ", "JECXZ", "JRCXZ"):
    IMPLEMENTED[name] = ("exact", "tests/test_frontend.c::test_loopne_has_counter_and_flag_semantics",
                         "counter width, decrement, and ZF dependency modeled explicitly")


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
