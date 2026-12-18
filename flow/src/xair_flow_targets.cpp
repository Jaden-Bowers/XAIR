#include "xair_flow_targets.hpp"

extern "C" {
#include "../../cfg/src/xair_cfg_internal.h"
}

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace xair_flow {
namespace {

struct Instruction {
  uint64_t va;
  xair_cfg_decoded_inst decoded;
};

struct NamedWriter {
  std::string name;
  uint64_t evidence_va;
  TargetHintKind kind;
  std::vector<uint64_t> candidates;
};

struct ImportedCall {
  uint64_t continuation;
  std::string name;
};

static bool decode_node(const xair_cfg_decoder &decoder,
                        const xair_binary_view *binary,
                        const xair_cfg_node *node,
                        std::vector<Instruction> &out) {
  uint64_t pc;
  out.clear();
  if (node == nullptr || node->end <= node->start) return false;
  pc = node->start;
  while (pc < node->end) {
    xair_cfg_decoded_inst inst{};
    if (xair_cfg_decoder_decode(&decoder, binary, pc, &inst) != XAIR_OK ||
        inst.length == 0 || inst.fallthrough <= pc ||
        inst.fallthrough > node->end)
      return false;
    out.push_back({pc, inst});
    pc = inst.fallthrough;
  }
  return !out.empty();
}

static unsigned modrm_reg(const xair_cfg_decoded_inst &inst,
                          xair_arch arch) {
  return ((inst.modrm >> 3u) & 7u) |
         ((arch == XAIR_ARCH_X86_64 && (inst.rex & 4u)) ? 8u : 0u);
}

static bool is_stack_lea(const xair_cfg_decoded_inst &inst,
                         xair_arch arch, unsigned dst,
                         unsigned &base, int64_t &offset) {
  if (inst.opcode != 0x8du || !inst.has_modrm || inst.mem_is_reg ||
      modrm_reg(inst, arch) != dst || !inst.mem_has_base ||
      inst.mem_has_index || inst.mem_rip_relative ||
      (inst.mem_base_reg != XAIR_X86_RSP &&
       inst.mem_base_reg != XAIR_X86_RBP))
    return false;
  base = inst.mem_base_reg;
  offset = inst.mem_disp;
  return true;
}

static bool find_stack_argument(const std::vector<Instruction> &instructions,
                                xair_arch arch, unsigned dst,
                                unsigned &base, int64_t &offset) {
  if (instructions.empty()) return false;
  for (size_t i = instructions.size() - 1u; i != 0; --i) {
    const auto &inst = instructions[i - 1u].decoded;
    if (is_stack_lea(inst, arch, dst, base, offset)) return true;
    if ((inst.written_gpr_mask & (1u << dst)) != 0) return false;
  }
  return false;
}

static bool find_constant_string_argument(
    const std::vector<Instruction> &instructions, xair_arch arch,
    unsigned dst, uint64_t &address) {
  if (instructions.empty()) return false;
  for (size_t i = instructions.size() - 1u; i != 0; --i) {
    const auto &inst = instructions[i - 1u].decoded;
    if (inst.opcode == 0x8du && inst.has_modrm && !inst.mem_is_reg &&
        modrm_reg(inst, arch) == dst && inst.mem_rip_relative) {
      address = inst.fallthrough + static_cast<uint64_t>(inst.mem_disp);
      return true;
    }
    if ((inst.written_gpr_mask & (1u << dst)) != 0) return false;
  }
  return false;
}

static bool read_export_name(const xair_binary_view *binary, uint64_t address,
                             bool utf16, std::string &out) {
  out.clear();
  for (size_t i = 0; i < 96u; ++i) {
    uint8_t bytes[2]{};
    const size_t width = utf16 ? 2u : 1u;
    if (address > UINT64_MAX - i * width ||
        xair_binary_view_read(binary, address + i * width, bytes,
                              width) != XAIR_OK || (utf16 && bytes[1] != 0))
      return false;
    if (bytes[0] == 0) return !out.empty();
    const unsigned char c = bytes[0];
    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
          (c >= '0' && c <= '9') || c == '_' || c == '@' ||
          c == '?' || c == '$'))
      return false;
    out.push_back(static_cast<char>(c));
  }
  return false;
}

static bool first_store_of_return(const std::vector<Instruction> &instructions,
                                  xair_arch arch, uint64_t &slot,
                                  uint64_t &evidence_va) {
  if (instructions.empty()) return false;
  const auto &inst = instructions.front().decoded;
  if (inst.opcode != 0x89u || !inst.has_modrm || inst.mem_is_reg ||
      !inst.mem_rip_relative || modrm_reg(inst, arch) != XAIR_X86_RAX ||
      inst.operand_bits != (arch == XAIR_ARCH_X86_64 ? 64u : 32u))
    return false;
  slot = inst.fallthrough + static_cast<uint64_t>(inst.mem_disp);
  evidence_va = instructions.front().va;
  return true;
}

static bool exact_bytes(const xair_binary_view *binary,
                        const Instruction &instruction,
                        const uint8_t *bytes, size_t count) {
  if (instruction.decoded.length != count || count > 8u) return false;
  uint8_t actual[8]{};
  return xair_binary_view_read(binary, instruction.va, actual, count) ==
             XAIR_OK &&
         std::equal(actual, actual + count, bytes);
}

static bool conditional_fallback_store(
    const std::vector<Instruction> &instructions,
    const xair_binary_view *binary, uint64_t &slot,
    uint64_t &evidence_va, uint64_t &candidate) {
  if (binary->arch != XAIR_ARCH_X86_64) return false;
  constexpr uint8_t test_rax[] = {0x48, 0x85, 0xc0};
  constexpr uint8_t cmove_rax_rcx[] = {0x48, 0x0f, 0x44, 0xc1};
  uint64_t fallback = 0;
  bool return_live = true;
  bool test_seen = false;
  bool move_seen = false;
  for (const auto &instruction : instructions) {
    const auto &inst = instruction.decoded;
    if (inst.kind == XAIR_CFG_DECODE_DIRECT_CALL ||
        inst.kind == XAIR_CFG_DECODE_INDIRECT_CALL ||
        inst.kind == XAIR_CFG_DECODE_DIRECT_JUMP ||
        inst.kind == XAIR_CFG_DECODE_INDIRECT_JUMP ||
        inst.kind == XAIR_CFG_DECODE_DIRECT_CBRANCH ||
        inst.kind == XAIR_CFG_DECODE_RETURN)
      return false;
    if (move_seen) {
      if (first_store_of_return({instruction}, binary->arch, slot,
                                evidence_va)) {
        candidate = fallback;
        return true;
      }
      if ((inst.written_gpr_mask & (1u << XAIR_X86_RAX)) != 0)
        return false;
      continue;
    }
    if (inst.opcode == 0x8du && inst.has_modrm &&
        inst.mem_rip_relative && !inst.mem_is_reg &&
        modrm_reg(inst, binary->arch) == XAIR_X86_RCX) {
      const uint64_t target =
          inst.fallthrough + static_cast<uint64_t>(inst.mem_disp);
      fallback = xair_binary_view_find_segment(binary, target,
                                                XAIR_BINARY_PERM_EXEC) != nullptr
                     ? target : 0;
      test_seen = false;
      continue;
    }
    if (exact_bytes(binary, instruction, test_rax, sizeof(test_rax))) {
      test_seen = fallback != 0 && return_live;
      continue;
    }
    if (exact_bytes(binary, instruction, cmove_rax_rcx,
                    sizeof(cmove_rax_rcx))) {
      if (!test_seen || fallback == 0 || !return_live) return false;
      move_seen = true;
      continue;
    }
    test_seen = false;
    if ((inst.written_gpr_mask & (1u << XAIR_X86_RAX)) != 0)
      return_live = false;
    if ((inst.written_gpr_mask & (1u << XAIR_X86_RCX)) != 0)
      fallback = 0;
  }
  return false;
}

static bool decode_linear(const xair_cfg_decoder &decoder,
                          const xair_binary_view *binary, uint64_t start,
                          uint64_t end, std::vector<Instruction> &out) {
  out.clear();
  if (end <= start || end - start > 96u ||
      xair_binary_view_find_segment(binary, start,
                                    XAIR_BINARY_PERM_EXEC) == nullptr)
    return false;
  for (uint64_t pc = start; pc < end;) {
    xair_cfg_decoded_inst inst{};
    if (xair_cfg_decoder_decode(&decoder, binary, pc, &inst) != XAIR_OK ||
        inst.length == 0 || inst.fallthrough <= pc || inst.fallthrough > end)
      return false;
    out.push_back({pc, inst});
    pc = inst.fallthrough;
  }
  return !out.empty();
}

static bool import_name_at(const xair_binary_view *binary, uint64_t address,
                           std::string &name) {
  for (size_t i = 0; i < binary->symbol_count; ++i) {
    const auto &symbol = binary->symbols[i];
    if (symbol.va == address && symbol.name != nullptr &&
        (symbol.flags & XAIR_BINARY_SYMBOL_IMPORT) != 0) {
      name = symbol.name;
      return true;
    }
  }
  return false;
}

static bool call_import_name(const xair_cfg_decoder &decoder,
                             const xair_binary_view *binary,
                             const xair_cfg_decoded_inst &call,
                             std::string &name) {
  uint64_t import_address = 0;
  if (call.kind == XAIR_CFG_DECODE_INDIRECT_CALL &&
      call.mem_rip_relative) {
    import_address = call.fallthrough + static_cast<uint64_t>(call.mem_disp);
  } else if (call.kind == XAIR_CFG_DECODE_DIRECT_CALL) {
    import_address = call.target;
    if (!import_name_at(binary, import_address, name)) {
      xair_cfg_decoded_inst thunk{};
      if (xair_cfg_decoder_decode(&decoder, binary, call.target, &thunk) !=
              XAIR_OK ||
          thunk.kind != XAIR_CFG_DECODE_INDIRECT_JUMP ||
          !thunk.mem_rip_relative)
        return false;
      import_address = thunk.fallthrough +
                       static_cast<uint64_t>(thunk.mem_disp);
    } else {
      return true;
    }
  } else {
    return false;
  }
  return import_name_at(binary, import_address, name);
}

static bool call_matches_import(const xair_cfg_decoder &decoder,
                                const xair_binary_view *binary,
                                const std::string &expected_name,
                                const std::vector<Instruction> &instructions) {
  if (instructions.empty()) return false;
  for (size_t i = 0; i + 1u < instructions.size(); ++i) {
    const auto kind = instructions[i].decoded.kind;
    if (kind == XAIR_CFG_DECODE_DIRECT_CALL ||
        kind == XAIR_CFG_DECODE_INDIRECT_CALL ||
        kind == XAIR_CFG_DECODE_DIRECT_JUMP ||
        kind == XAIR_CFG_DECODE_INDIRECT_JUMP ||
        kind == XAIR_CFG_DECODE_RETURN)
      return false;
  }
  std::string actual_name;
  return call_import_name(decoder, binary, instructions.back().decoded,
                          actual_name) && actual_name == expected_name;
}

static bool find_call_prefix(const xair_cfg_decoder &decoder,
                             const xair_binary_view *binary,
                             uint64_t continuation,
                             const std::string &expected_name,
                             bool need_stack, int name_register,
                             unsigned &base, int64_t &offset,
                             uint64_t &name_address,
                             std::vector<Instruction> &instructions) {
  for (uint64_t distance = 1u; distance <= 96u &&
                              distance <= continuation; ++distance) {
    if (!decode_linear(decoder, binary, continuation - distance,
                       continuation, instructions) ||
        !call_matches_import(decoder, binary, expected_name, instructions))
      continue;
    if (need_stack &&
        !find_stack_argument(instructions, binary->arch, XAIR_X86_RCX,
                             base, offset))
      continue;
    if (name_register >= 0 &&
        !find_constant_string_argument(instructions, binary->arch,
                                       static_cast<unsigned>(name_register),
                                       name_address))
      continue;
    return true;
  }
  return false;
}

static std::vector<ImportedCall> collect_import_calls(
    const xair_cfg *cfg, const xair_binary_view *binary,
    const xair_cfg_decoder &decoder) {
  std::vector<ImportedCall> calls;
  std::vector<Instruction> instructions;
  for (size_t i = 0; i < xair_cfg_node_count(cfg); ++i) {
    if (i > UINT32_MAX) break;
    const auto *node = xair_cfg_get_node(
        cfg, static_cast<xair_cfg_node_id>(i));
    if (node == nullptr) continue;
    bool has_call_edge = false;
    for (size_t j = 0; j < node->edge_count; ++j) {
      const uint64_t edge_id = static_cast<uint64_t>(node->edge_offset) + j;
      if (edge_id > UINT32_MAX) break;
      const auto *edge = xair_cfg_get_edge(
          cfg, static_cast<xair_cfg_edge_id>(edge_id));
      has_call_edge |= edge != nullptr &&
          (edge->kind == XAIR_EDGE_CALL ||
           edge->kind == XAIR_EDGE_INDIRECT_CALL ||
           edge->kind == XAIR_EDGE_TAILCALL);
    }
    if (!has_call_edge || !decode_node(decoder, binary, node, instructions))
      continue;
    std::string name;
    if (call_import_name(decoder, binary, instructions.back().decoded,
                         name))
      calls.push_back({node->end, std::move(name)});
  }
  return calls;
}

static std::unordered_multimap<uint64_t, NamedWriter> collect_named_writers(
    const xair_cfg *cfg, const xair_binary_view *binary,
    const xair_cfg_decoder &decoder) {
  std::unordered_multimap<uint64_t, NamedWriter> writers;
  std::vector<Instruction> resolver_instructions, init_instructions,
      continuation_instructions;
  const auto calls = collect_import_calls(cfg, binary, decoder);
  for (const auto &resolver : calls) {
    const std::string &import_name = resolver.name;
    const auto continuation_id =
        xair_cfg_find_node_start(cfg, resolver.continuation);
    if (continuation_id == XAIR_CFG_INVALID_ID ||
        !decode_node(decoder, binary,
                     xair_cfg_get_node(cfg, continuation_id),
                     continuation_instructions))
      continue;
    uint64_t slot = 0, evidence_va = 0;
    uint64_t fallback = 0;
    if (!first_store_of_return(continuation_instructions, binary->arch,
                               slot, evidence_va) &&
        !(import_name == "MmGetSystemRoutineAddress" &&
          conditional_fallback_store(continuation_instructions, binary,
                                      slot, evidence_va, fallback)))
      continue;
    if (xair_binary_view_find_segment(binary, slot,
                                      XAIR_BINARY_PERM_WRITE) == nullptr)
      continue;
    uint64_t name_address = 0;
    std::string name;
    TargetHintKind kind = TargetHintKind::EXTERNAL_RETURN;
    if (import_name == "MmGetSystemRoutineAddress") {
      unsigned resolver_base = 0, init_base = 0;
      int64_t resolver_offset = 0, init_offset = 0;
      bool found = false;
      for (const auto &init : calls) {
        if (init.name != "RtlInitUnicodeString" ||
            resolver.continuation <= init.continuation ||
            resolver.continuation - init.continuation > 96u ||
            !decode_linear(decoder, binary, init.continuation,
                           resolver.continuation, resolver_instructions) ||
            !call_matches_import(decoder, binary, import_name,
                                 resolver_instructions) ||
            !find_stack_argument(resolver_instructions, binary->arch,
                                 XAIR_X86_RCX, resolver_base,
                                 resolver_offset) ||
            !find_call_prefix(decoder, binary, init.continuation,
                              "RtlInitUnicodeString", true, XAIR_X86_RDX,
                              init_base, init_offset, name_address,
                              init_instructions) ||
            resolver_base != init_base || resolver_offset != init_offset)
          continue;
        bool stack_pointer_changed = false;
        for (size_t k = 0; k + 1u < resolver_instructions.size(); ++k)
          stack_pointer_changed |=
              (resolver_instructions[k].decoded.written_gpr_mask &
               (1u << resolver_base)) != 0;
        if (stack_pointer_changed) continue;
        found = true;
        break;
      }
      if (found && read_export_name(binary, name_address, true, name))
        kind = TargetHintKind::RUNTIME_LOOKUP;
      else
        name = import_name;
    } else if (import_name == "FltGetRoutineAddress" ||
               import_name == "GetProcAddress") {
      unsigned unused_base = 0;
      int64_t unused_offset = 0;
      const int name_register = import_name == "FltGetRoutineAddress"
                                    ? XAIR_X86_RCX : XAIR_X86_RDX;
      if (find_call_prefix(decoder, binary, resolver.continuation, import_name,
                           false, name_register, unused_base,
                           unused_offset, name_address,
                           resolver_instructions) &&
          read_export_name(binary, name_address, false, name))
        kind = TargetHintKind::RUNTIME_LOOKUP;
      else
        name = import_name;
    } else {
      name = import_name;
    }
    NamedWriter writer{std::move(name), evidence_va, kind, {}};
    if (fallback != 0) writer.candidates.push_back(fallback);
    writers.emplace(slot, std::move(writer));
  }
  return writers;
}

static bool loaded_global_slot_before_call(
    const std::vector<Instruction> &instructions, xair_arch arch,
    unsigned destination_register, uint64_t &slot) {
  if (instructions.size() < 2u) return false;
  const auto &load = instructions[instructions.size() - 2u].decoded;
  if (load.opcode != 0x8bu || !load.has_modrm || load.mem_is_reg ||
      !load.mem_rip_relative ||
      modrm_reg(load, arch) != destination_register ||
      load.operand_bits != (arch == XAIR_ARCH_X86_64 ? 64u : 32u))
    return false;
  slot = load.fallthrough + static_cast<uint64_t>(load.mem_disp);
  return true;
}

/* The immediate LEA/store/load/call chain proves that this object field can
 * carry a module-owned table. The object may have aliases or later writers, so
 * the resulting target set remains open even when a table entry is readable. */
static bool local_module_table_chain(
    const std::vector<Instruction> &instructions, xair_arch arch,
    const xair_cfg_indirect_operand &operand, const xair_binary_view *binary,
    TargetHint &hint) {
  if (instructions.size() < 4u || !operand.is_memory ||
      !operand.has_base || operand.has_index || operand.rip_relative ||
      operand.displacement < 0 || operand.displacement > 4096)
    return false;
  const size_t end = instructions.size();
  const auto &lea = instructions[end - 4u].decoded;
  const auto &store = instructions[end - 3u].decoded;
  const auto &load = instructions[end - 2u].decoded;
  const unsigned table_register = modrm_reg(lea, arch);
  const unsigned object_register = load.mem_base_reg;
  if (lea.opcode != 0x8du || !lea.has_modrm || lea.mem_is_reg ||
      !lea.mem_rip_relative ||
      lea.operand_bits != (arch == XAIR_ARCH_X86_64 ? 64u : 32u) ||
      store.opcode != 0x89u || !store.has_modrm || store.mem_is_reg ||
      store.mem_rip_relative || store.mem_has_index || !store.mem_has_base ||
      modrm_reg(store, arch) != table_register ||
      store.operand_bits != lea.operand_bits ||
      load.opcode != 0x8bu || !load.has_modrm || load.mem_is_reg ||
      load.mem_rip_relative || load.mem_has_index || !load.mem_has_base ||
      load.operand_bits != lea.operand_bits ||
      modrm_reg(load, arch) != operand.base_register ||
      store.mem_base_reg != object_register ||
      store.mem_disp != load.mem_disp ||
      (store.written_gpr_mask & (1u << object_register)) != 0 ||
      (load.written_gpr_mask & (1u << object_register)) != 0)
    return false;
  const uint64_t table = lea.fallthrough + static_cast<uint64_t>(lea.mem_disp);
  const auto *segment = xair_binary_view_find_segment(binary, table,
                                                       XAIR_BINARY_PERM_READ);
  if (segment == nullptr) return false;
  const uint64_t entry = table + static_cast<uint64_t>(operand.displacement);
  if (entry < table) return false;
  hint.kind = TargetHintKind::MODULE_TABLE;
  hint.slot_va = table;
  hint.byte_offset = operand.displacement;
  hint.base_register = static_cast<uint8_t>(object_register);
  hint.open = true;
  hint.evidence_va = instructions[end - 3u].va;
  const auto *entry_segment = xair_binary_view_find_segment(binary, entry,
                                                             XAIR_BINARY_PERM_READ);
  if (entry_segment != nullptr &&
      (entry_segment->perms & XAIR_BINARY_PERM_WRITE) == 0) {
    const size_t width = arch == XAIR_ARCH_X86_64 ? 8u : 4u;
    uint8_t bytes[8]{};
    if (xair_binary_view_read(binary, entry, bytes, width) == XAIR_OK) {
      uint64_t target = 0;
      for (size_t i = 0; i < width; ++i)
        target |= static_cast<uint64_t>(bytes[i]) << (8u * i);
      if (xair_binary_view_find_segment(binary, target,
                                        XAIR_BINARY_PERM_EXEC) != nullptr)
        hint.candidate_addresses.push_back(target);
    }
  }
  return true;
}

enum class InputOrigin { UNKNOWN, INCOMING_RCX, TABLE_FROM_RCX };

struct InputState {
  InputOrigin origin = InputOrigin::UNKNOWN;
  uint64_t store_va = 0;
};

static bool stack_adjust(const xair_binary_view *binary,
                         const Instruction &instruction, int64_t &delta) {
  uint8_t bytes[7]{};
  const size_t length = instruction.decoded.length;
  if ((length != 4u && length != 7u) ||
      xair_binary_view_read(binary, instruction.va, bytes, length) != XAIR_OK ||
      bytes[0] != 0x48u || bytes[2] != 0xecu ||
      (bytes[1] != 0x83u && bytes[1] != 0x81u))
    return false;
  int64_t amount = 0;
  if (length == 4u && bytes[1] == 0x83u)
    amount = static_cast<int8_t>(bytes[3]);
  else if (length == 7u && bytes[1] == 0x81u) {
    uint32_t raw = 0;
    for (size_t i = 0; i < 4u; ++i)
      raw |= static_cast<uint32_t>(bytes[3u + i]) << (8u * i);
    amount = static_cast<int32_t>(raw);
  } else {
    return false;
  }
  if (amount < 0 || amount > 1'048'576) return false;
  delta -= amount;
  return delta >= -1'048'576;
}

static bool local_input_table_chain(
    const std::vector<Instruction> &instructions, xair_arch arch,
    const xair_cfg_indirect_operand &operand,
    const xair_binary_view *binary, bool function_entry, TargetHint &hint) {
  if (arch != XAIR_ARCH_X86_64 || instructions.size() < 3u ||
      !operand.is_memory || !operand.has_base || operand.has_index ||
      operand.rip_relative || operand.displacement < 0 ||
      operand.displacement > 4096)
    return false;
  std::array<InputState, XAIR_X86_REG_COUNT> registers{};
  registers[XAIR_X86_RCX].origin = InputOrigin::INCOMING_RCX;
  std::unordered_map<int64_t, InputState> stack;
  int64_t rsp_delta = 0;
  for (size_t i = 0; i + 1u < instructions.size(); ++i) {
    const auto &instruction = instructions[i];
    const auto &inst = instruction.decoded;
    if (inst.kind != XAIR_CFG_DECODE_NORMAL) return false;
    if (stack_adjust(binary, instruction, rsp_delta))
      continue;
    if ((inst.written_gpr_mask & (1u << XAIR_X86_RSP)) != 0)
      return false;
    const bool stack_memory = inst.has_modrm && !inst.mem_is_reg &&
                              inst.mem_has_base && !inst.mem_has_index &&
                              inst.mem_base_reg == XAIR_X86_RSP &&
                              inst.mem_disp >= -1'048'576 &&
                              inst.mem_disp <= 1'048'576;
    const int64_t coordinate = stack_memory
                                   ? rsp_delta + inst.mem_disp : 0;
    if (inst.opcode == 0x89u && inst.has_modrm &&
        inst.operand_bits == 64u) {
      const unsigned source = modrm_reg(inst, arch);
      if (source >= registers.size()) return false;
      if (stack_memory) {
        const InputState value = registers[source];
        if (value.origin == InputOrigin::UNKNOWN)
          stack.erase(coordinate);
        else
          stack[coordinate] = {value.origin, instruction.va};
      } else if (inst.mem_is_reg) {
        const unsigned destination = (inst.modrm & 7u) |
            ((inst.rex & 1u) ? 8u : 0u);
        if (destination >= registers.size()) return false;
        registers[destination] = registers[source];
      } else {
        return false;
      }
      continue;
    }
    if (inst.opcode == 0xc7u && stack_memory) {
      stack.erase(coordinate);
      continue;
    }
    if (inst.opcode == 0x8bu && inst.has_modrm &&
        inst.operand_bits == 64u) {
      const unsigned destination = modrm_reg(inst, arch);
      if (destination >= registers.size()) return false;
      InputState value{};
      if (stack_memory) {
        const auto stored = stack.find(coordinate);
        if (stored != stack.end()) value = stored->second;
      } else if (inst.mem_is_reg) {
        const unsigned source = (inst.modrm & 7u) |
            ((inst.rex & 1u) ? 8u : 0u);
        if (source >= registers.size()) return false;
        value = registers[source];
      } else if (inst.mem_has_base && !inst.mem_has_index &&
                 inst.mem_disp == 0 &&
                 inst.mem_base_reg < registers.size() &&
                 registers[inst.mem_base_reg].origin ==
                     InputOrigin::INCOMING_RCX) {
        value = registers[inst.mem_base_reg];
        value.origin = InputOrigin::TABLE_FROM_RCX;
      }
      registers[destination] = value;
      continue;
    }
    if ((inst.opcode == 0x83u || inst.opcode == 0x81u) &&
        inst.has_modrm && inst.mem_is_reg) {
      const unsigned destination = (inst.modrm & 7u) |
          ((inst.rex & 1u) ? 8u : 0u);
      if (destination >= registers.size() ||
          destination == XAIR_X86_RSP)
        return false;
      registers[destination] = {};
      continue;
    }
    return false;
  }
  if (operand.base_register >= registers.size()) return false;
  const InputState source = registers[operand.base_register];
  if (source.origin == InputOrigin::UNKNOWN || source.store_va == 0)
    return false;
  hint.kind = function_entry ? TargetHintKind::INPUT_OBJECT_SLOT
                             : TargetHintKind::INPUT_TABLE_SLOT;
  hint.byte_offset = operand.displacement;
  hint.base_register = XAIR_X86_RCX;
  hint.argument_index = function_entry ? 0u : UINT32_MAX;
  hint.evidence_va = source.store_va;
  hint.open = true;
  return true;
}

} // namespace

std::vector<TargetHint> recover_target_hints(const xair_cfg *cfg,
                                             const xair_binary_view *binary) {
  std::vector<TargetHint> result;
  xair_cfg_decoder decoder{};
  if (cfg == nullptr || binary == nullptr ||
      xair_cfg_decoder_init(&decoder, binary, XAIR_CFG_DECODER_AUTO) !=
          XAIR_OK)
    return result;
  const auto writers = collect_named_writers(cfg, binary, decoder);
  std::unordered_set<uint64_t> function_entries;
  for (size_t i = 0; i < xair_cfg_function_count(cfg); ++i) {
    const auto *function = xair_cfg_get_function(
        cfg, static_cast<xair_function_id>(i));
    if (function != nullptr) function_entries.insert(function->entry);
  }
  std::vector<Instruction> instructions;
  for (size_t i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
    const auto *resolution = xair_cfg_get_indirect(cfg, i);
    if (resolution == nullptr || resolution->candidate_count != 0 ||
        resolution->abstract_target.kind != XAIR_ABS_TOP)
      continue;
    const auto *edge = xair_cfg_get_edge(cfg, resolution->edge);
    if (edge == nullptr || edge->src >= xair_cfg_node_count(cfg)) continue;
    const auto *node = xair_cfg_get_node(cfg, edge->src);
    xair_cfg_indirect_operand operand{};
    if (xair_cfg_indirect_operand_get(cfg, binary, i, &operand) != XAIR_OK)
      continue;
    if (!decode_node(decoder, binary, node, instructions)) continue;
    uint64_t slot = 0;
    bool has_slot = false;
    if (operand.is_memory && operand.rip_relative) {
      slot = operand.instruction_end +
             static_cast<uint64_t>(operand.displacement);
      has_slot = true;
    } else if (!operand.is_memory ||
               (operand.has_base && !operand.has_index &&
                !operand.rip_relative)) {
      has_slot = loaded_global_slot_before_call(
          instructions, binary->arch, operand.base_register, slot);
    }
    if (has_slot) {
      const auto range = writers.equal_range(slot);
      for (auto it = range.first; it != range.second; ++it) {
        TargetHint hint;
        hint.site_va = node->end;
        hint.kind = it->second.kind;
        hint.slot_va = slot;
        hint.byte_offset = operand.is_memory && !operand.rip_relative
                               ? operand.displacement : 0;
        hint.base_register = operand.base_register;
        hint.export_name = it->second.name;
        hint.evidence_va = it->second.evidence_va;
        hint.candidate_addresses = it->second.candidates;
        result.push_back(std::move(hint));
      }
    }
    TargetHint table_hint;
    if (local_module_table_chain(instructions, binary->arch, operand,
                                 binary, table_hint)) {
      table_hint.site_va = node->end;
      result.push_back(std::move(table_hint));
    }
    TargetHint input_hint;
    if (local_input_table_chain(instructions, binary->arch, operand,
                                binary,
                                function_entries.count(node->start) != 0u,
                                input_hint)) {
      input_hint.site_va = node->end;
      result.push_back(std::move(input_hint));
    }
  }
  xair_cfg_decoder_destroy(&decoder);
  return result;
}

} // namespace xair_flow
