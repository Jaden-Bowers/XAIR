#!/usr/bin/env python3
"""Generate the pinned Zydis mnemonic readiness matrix deterministically."""

from __future__ import annotations

import argparse
import csv
import re
from pathlib import Path

ENUM_RE = re.compile(r"^\s*ZYDIS_MNEMONIC_([A-Z0-9_]+),\s*$")

TIER0 = {
    "ADC", "ADD", "AND", "CALL", "CMP", "DEC", "DIV", "IDIV", "IMUL", "INC",
    "JA", "JAE", "JB", "JBE", "JC", "JCXZ", "JE", "JECXZ", "JG", "JGE", "JL",
    "JLE", "JMP", "JNA", "JNAE", "JNB", "JNBE", "JNC", "JNE", "JNG", "JNGE",
    "JNL", "JNLE", "JNO", "JNP", "JNS", "JNZ", "JO", "JP", "JPE", "JPO",
    "JRCXZ", "JS", "JZ", "LEA", "LEAVE", "LOOP", "LOOPE", "LOOPNE", "LOOPNZ",
    "LOOPZ", "MOV", "MOVABS", "MOVSX", "MOVSXD", "MOVZX", "MUL", "NEG", "NOP",
    "NOT", "OR", "POP", "POPF", "POPFD", "POPFQ", "PUSH", "PUSHF", "PUSHFD",
    "PUSHFQ", "RET", "ROL", "ROR", "SAL", "SAR", "SBB", "SETA", "SETAE",
    "SETB", "SETBE", "SETE", "SETG", "SETGE", "SETL", "SETLE", "SETNE", "SETNO",
    "SETNP", "SETNS", "SETO", "SETP", "SETS", "SETZ", "SHL", "SHR", "SUB",
    "TEST", "XCHG", "XOR",
}

TIER1 = {
    "BSF", "BSR", "BSWAP", "BT", "BTC", "BTR", "BTS", "CMOVA", "CMOVAE",
    "CMOVB", "CMOVBE", "CMOVE", "CMOVG", "CMOVGE", "CMOVL", "CMOVLE", "CMOVNE",
    "CMOVNO", "CMOVNP", "CMOVNS", "CMOVO", "CMOVP", "CMOVS", "CMPXCHG", "CPUID",
    "ENDBR64", "INT", "INT3", "LZCNT", "POPCNT", "RDTSC", "RDTSCP", "SYSCALL",
    "TZCNT", "UD2", "XADD", "XGETBV",
    "CMPSB", "CMPSD", "CMPSQ", "CMPSW", "LODSB", "LODSD", "LODSQ", "LODSW",
    "MOVSB", "MOVSD", "MOVSQ", "MOVSW", "SCASB", "SCASD", "SCASQ", "SCASW",
    "STOSB", "STOSD", "STOSQ", "STOSW",
    "MOVAPS", "MOVAPD", "MOVUPS", "MOVUPD", "MOVDQA", "MOVDQU", "MOVD", "MOVQ",
    "MOVSS", "PXOR", "XORPS", "XORPD", "COMISS", "COMISD", "UCOMISS", "UCOMISD",
    "CMPPS", "CMPPD", "CMPSS", "PCMPEQB", "PCMPEQW", "PCMPEQD", "PCMPEQQ",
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
    "ADC": ("exact", "tests/test_native_differential.c::run_arithmetic_family", "two-stage carry formula preserves wraparound CF/OF/AF edges"),
    "SBB": ("exact", "tests/test_native_differential.c::run_arithmetic_family", "two-stage borrow formula preserves wraparound CF/OF/AF edges"),
    "LEA": ("exact", "tests/test_frontend.c::test_lift_stack_frame_memory_executes", "accepted address forms"),
    "PUSH": ("exact", "tests/test_frontend.c::test_lift_stack_frame_memory_executes", "accepted stack-width forms"),
    "POP": ("exact", "tests/test_frontend.c::test_lift_stack_frame_memory_executes", "accepted stack-width forms"),
    "PUSHFQ": ("exact", "tests/test_frontend.c::test_pushf_popf_restore_condition_flags", "packs modeled RFLAGS components"),
    "POPFQ": ("exact", "tests/test_frontend.c::test_pushf_popf_restore_condition_flags", "restores modeled RFLAGS components"),
    "LEAVE": ("exact", "tests/test_frontend.c::test_lift_stack_frame_memory_executes", "frame teardown"),
    "JMP": ("exact", "tests/test_frontend.c::test_lift_indirect_jump_retains_target", "direct target exact; indirect target retained as an unresolved terminator value"),
    "CALL": ("exact", "tests/test_frontend.c::test_lift_win64_call_is_first_class_and_provenanced", "direct and indirect Win64 calls are first-class; indirect target is an explicit input"),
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
    "MOVBE": ("exact", "tests/test_frontend.c::test_movbe_memory", "16/32/64-bit memory load and store with Zydis"),
    "CBW": ("exact", "tests/test_frontend.c::test_accumulator_extensions", "implicit accumulator sign extension"),
    "CDQ": ("exact", "tests/test_frontend.c::test_accumulator_extensions", "implicit accumulator sign extension"),
    "CDQE": ("exact", "tests/test_frontend.c::test_accumulator_extensions", "implicit accumulator sign extension"),
    "CQO": ("exact", "tests/test_frontend.c::test_accumulator_extensions", "implicit accumulator sign extension"),
    "CWD": ("exact", "tests/test_frontend.c::test_accumulator_extensions", "implicit accumulator sign extension"),
    "CWDE": ("exact", "tests/test_frontend.c::test_accumulator_extensions", "implicit accumulator sign extension"),
    "RORX": ("exact", "tests/test_frontend.c::test_flagless_shifts", "32- and 64-bit BMI2 shifts"),
    "SARX": ("exact", "tests/test_frontend.c::test_flagless_shifts", "32- and 64-bit BMI2 shifts"),
    "SHLX": ("exact", "tests/test_frontend.c::test_flagless_shifts", "32- and 64-bit BMI2 shifts"),
    "SHRX": ("exact", "tests/test_frontend.c::test_flagless_shifts", "32- and 64-bit BMI2 shifts"),
    "BT": ("exact", "tests/test_frontend.c::test_memory_bit_address_crosses_units", "register and signed cross-unit memory bit addressing"),
    "BTS": ("exact", "tests/test_frontend.c::test_memory_bit_address_crosses_units", "register and signed cross-unit memory bit addressing"),
    "BTR": ("exact", "tests/test_frontend.c::test_memory_bit_address_crosses_units", "register and signed cross-unit memory bit addressing"),
    "BTC": ("exact", "tests/test_frontend.c::test_memory_bit_address_crosses_units", "register and signed cross-unit memory bit addressing"),
    "CMPXCHG": ("exact", "tests/test_frontend.c::test_cmpxchg_value_and_flags", "accumulator, destination, flags and conditional memory contents are explicit"),
    "CPUID": ("exact", "tests/test_frontend.c::test_lift_cpuid_is_modeled_intrinsic", "versioned modeled intrinsic with explicit unknown outputs"),
    "RDTSC": ("exact", "tests/test_frontend.c::test_lift_cpuid_is_modeled_intrinsic", "versioned modeled intrinsic with explicit unknown outputs"),
    "RDTSCP": ("exact", "tests/test_frontend.c::test_lift_cpuid_is_modeled_intrinsic", "versioned modeled intrinsic with explicit unknown outputs"),
    "XGETBV": ("exact", "tests/test_frontend.c::test_lift_cpuid_is_modeled_intrinsic", "versioned modeled intrinsic with explicit unknown outputs"),
    "SYSCALL": ("exact", "tests/test_frontend.c::test_lift_cpuid_is_modeled_intrinsic", "modeled intrinsic with register, flag, memory and may-fault effects"),
    "MUL": ("exact", "tests/test_frontend.c::test_multiply_forms_execute", "double-width product and architectural accumulator outputs"),
    "IMUL": ("exact", "tests/test_frontend.c::test_multiply_forms_execute", "one-, two- and three-operand signed products with CF/OF"),
    "DIV": ("exact", "tests/test_frontend.c::test_divide_intrinsics_capture_fault_and_outputs", "modeled semantic intrinsic with architectural dividend outputs and explicit fault edge"),
    "IDIV": ("exact", "tests/test_frontend.c::test_divide_intrinsics_capture_fault_and_outputs", "modeled semantic intrinsic with architectural dividend outputs and explicit fault edge"),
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

for name in ("CMPSB", "CMPSD", "CMPSQ", "CMPSW", "LODSB", "LODSD", "LODSQ", "LODSW",
             "MOVSB", "MOVSD", "MOVSQ", "MOVSW", "SCASB", "SCASD", "SCASQ", "SCASW",
             "STOSB", "STOSD", "STOSQ", "STOSW"):
    IMPLEMENTED[name] = ("exact", "tests/test_frontend.c::test_rep_string_intrinsic_contract",
                         "REP state transition is a versioned semantic intrinsic with explicit operands and memory")

for name in ("MOVAPS", "MOVAPD", "MOVUPS", "MOVUPD", "MOVDQA", "MOVDQU", "MOVD", "MOVQ", "MOVSS"):
    IMPLEMENTED[name] = ("exact", "tests/test_frontend.c::test_sse_value_contract",
                         "XMM state and memory/value effects are explicit; full-width moves lower directly")

for name in ("PXOR", "XORPS", "XORPD"):
    IMPLEMENTED[name] = ("exact", "tests/test_frontend.c::test_sse_value_contract",
                         "128-bit XOR lowers to first-class bit-vector semantics")

for name in ("COMISS", "COMISD", "UCOMISS", "UCOMISD", "CMPPS", "CMPPD", "CMPSS",
             "PCMPEQB", "PCMPEQW", "PCMPEQD", "PCMPEQQ"):
    IMPLEMENTED[name] = ("exact", "tests/test_frontend.c::test_sse_value_contract",
                         "comparison is a versioned semantic intrinsic with explicit XMM and flag effects")

IMPLEMENTED["XADD"] = ("exact", "tests/test_frontend.c::test_atomic_xadd_contract",
                       "value exchange, flags, memory and LOCK barriers are explicit")

for name in ("PUSHF", "PUSHFD", "PUSHFQ", "POPF", "POPFD", "POPFQ"):
    IMPLEMENTED[name] = ("exact", "tests/test_frontend.c::test_pushf_popf_restore_condition_flags",
                         "modeled flags are packed/restored at the architectural stack width")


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
