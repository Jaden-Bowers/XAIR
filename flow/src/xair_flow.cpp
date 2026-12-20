#include "xair_flow/xair_flow.h"
#include "xair/xair_frontend.h"

#include "xair_flow_targets.hpp"

#include <algorithm>
#include <cstdint>
#include <deque>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace {

constexpr size_t kMaxValues = 64;
constexpr size_t kDefaultMaxSteps = 1048576;
constexpr size_t kMaxPredecessors = 256;

xair_flow_fact empty_fact() {
  xair_flow_fact fact{};
  fact.argument_index = UINT32_MAX;
  fact.base_register = UINT8_MAX;
  return fact;
}

struct Values {
  std::vector<uint64_t> numbers;
  // Store-derived values may still be useful candidates when a mutable
  // image slot keeps the overall target set open.
  std::vector<uint64_t> supported_numbers;
  std::vector<xair_flow_fact> facts;
  // For a memory query, at least one traced path still reaches the image's
  // initial bytes without a definite write to the queried address.
  bool initial_memory_possible = false;
  bool open = false;
  bool budget_limited = false;
};

void add_fact(Values &values, const xair_flow_fact &fact) {
  for (const xair_flow_fact &existing : values.facts) {
    if (existing.kind == fact.kind && existing.address == fact.address &&
        existing.slot_address == fact.slot_address &&
        existing.byte_offset == fact.byte_offset &&
        existing.argument_index == fact.argument_index &&
        existing.base_register == fact.base_register &&
        existing.evidence_va == fact.evidence_va) return;
  }
  if (values.facts.size() == kMaxValues) {
    values.open = true;
    values.budget_limited = true;
    return;
  }
  values.facts.push_back(fact);
}

void add_number(Values &values, uint64_t number) {
  if (std::find(values.numbers.begin(), values.numbers.end(), number) !=
      values.numbers.end()) return;
  if (values.numbers.size() == kMaxValues) {
    values.open = true;
    values.budget_limited = true;
    return;
  }
  values.numbers.push_back(number);
}

void add_supported_number(Values &values, uint64_t number) {
  if (std::find(values.supported_numbers.begin(), values.supported_numbers.end(),
                number) != values.supported_numbers.end()) return;
  if (values.supported_numbers.size() == kMaxValues) {
    values.open = true;
    values.budget_limited = true;
    return;
  }
  values.supported_numbers.push_back(number);
}

void merge(Values &dst, const Values &src) {
  dst.initial_memory_possible |= src.initial_memory_possible;
  dst.open |= src.open;
  dst.budget_limited |= src.budget_limited;
  for (uint64_t number : src.numbers) add_number(dst, number);
  for (uint64_t number : src.supported_numbers) add_supported_number(dst, number);
  for (const auto &fact : src.facts) add_fact(dst, fact);
}

struct ResultStorage {
  std::vector<xair_flow_fact> facts;
  std::vector<uint64_t> candidates;
  std::deque<std::string> names;
  xair_flow_result view{};
  bool ready = false;

  void add_candidate(uint64_t target) {
    if (std::find(candidates.begin(), candidates.end(), target) ==
        candidates.end()) candidates.push_back(target);
  }

  void finish(bool open, bool budget_limited = false) {
    std::sort(candidates.begin(), candidates.end());
    view.facts = facts.empty() ? nullptr : facts.data();
    view.fact_count = facts.size();
    view.candidates = candidates.empty() ? nullptr : candidates.data();
    view.candidate_count = candidates.size();
    view.has_unknown_remainder = open ? 1u : 0u;
    view.budget_limited = budget_limited ? 1u : 0u;
    ready = true;
  }
};

}  // namespace

struct xair_flow_analysis {
  const xair_cfg *cfg = nullptr;
  const xair_binary_view *binary = nullptr;
  const xair_module *module = nullptr;
  size_t max_trace_steps = kDefaultMaxSteps;
  std::unordered_multimap<uint64_t, xair_flow::TargetHint> hints;
  std::vector<std::unique_ptr<ResultStorage>> results;
  std::mutex query_mutex;
  struct ParamOwner {
    xair_block_id block = XAIR_INVALID_ID;
    uint32_t index = 0;
  };
  std::vector<ParamOwner> parameters;
  std::vector<std::vector<xair_block_id>> predecessors;
  std::unordered_map<uint64_t, size_t> function_by_entry;
  std::vector<std::vector<xair_block_id>> function_returns;
  std::vector<uint8_t> function_incomplete;
  std::vector<xair_block_id> function_entry_blocks;
};

namespace {

class Tracer {
  struct DepthGuard {
    explicit DepthGuard(size_t &depth) : depth_(depth) { ++depth_; }
    ~DepthGuard() { --depth_; }
    size_t &depth_;
  };

 public:
  explicit Tracer(const xair_flow_analysis &analysis)
      : analysis_(analysis), max_steps_(analysis.max_trace_steps) {}

  Values trace(xair_value_id value) {
    if (!analysis_.module || value == XAIR_INVALID_ID ||
        value >= xair_module_value_count(analysis_.module)) return unknown();
    if (depth_ >= 2048u) return limited();
    DepthGuard guard(depth_);
    if (++steps_ > max_steps_) return limited();
    if (!active_.insert(value).second) {
      ++cycle_count_;
      return unknown();
    }
    const bool cacheable_context = frames_.empty() && active_calls_.empty();
    if (cacheable_context) {
      auto cached = memo_.find(value);
      if (cached != memo_.end()) {
        active_.erase(value);
        return cached->second;
      }
    }
    const size_t cycles_before = cycle_count_;
    Values result = trace_impl(value);
    active_.erase(value);
    // A trace that saw an active cycle depends on its calling context. Only
    // cache acyclic results without a resource cutoff in the root context.
    if (cacheable_context && cycles_before == cycle_count_ &&
        !result.budget_limited && result.facts.size() <= 16u &&
        result.numbers.size() <= 16u && memo_.size() < 8192u)
      memo_.emplace(value, result);
    return result;
  }

 private:
  const xair_flow_analysis &analysis_;
  const size_t max_steps_;
  size_t steps_ = 0;
  size_t depth_ = 0;
  size_t cycle_count_ = 0;
  std::unordered_set<xair_value_id> active_;
  std::unordered_set<uint64_t> active_calls_;
  std::unordered_map<xair_value_id, Values> memo_;
  struct AddressKey {
    xair_value_id root = XAIR_INVALID_ID;
    int64_t offset = 0;
    uint16_t bits = 0;
  };
  struct MemoryKey {
    xair_value_id memory;
    AddressKey address;
    size_t bytes;
    bool operator==(const MemoryKey &other) const {
      return memory == other.memory && address.root == other.address.root &&
             address.offset == other.address.offset &&
             address.bits == other.address.bits && bytes == other.bytes;
    }
  };
  struct MemoryKeyHash {
    size_t operator()(const MemoryKey &key) const {
      size_t hash = static_cast<size_t>(key.memory);
      hash = hash * 1315423911u + key.address.root;
      hash = hash * 1315423911u + static_cast<size_t>(key.address.offset);
      hash = hash * 1315423911u + key.address.bits;
      return hash * 1315423911u + key.bytes;
    }
  };
  std::unordered_set<MemoryKey, MemoryKeyHash> active_memory_;
  std::unordered_map<MemoryKey, Values, MemoryKeyHash> memory_memo_;
  struct ConcreteMemoryKey {
    xair_value_id memory;
    uint64_t address;
    size_t bytes;
    bool operator==(const ConcreteMemoryKey &other) const {
      return memory == other.memory && address == other.address &&
             bytes == other.bytes;
    }
  };
  struct ConcreteMemoryKeyHash {
    size_t operator()(const ConcreteMemoryKey &key) const {
      size_t hash = static_cast<size_t>(key.memory);
      hash = hash * 1315423911u + static_cast<size_t>(key.address);
      return hash * 1315423911u + key.bytes;
    }
  };
  std::unordered_set<ConcreteMemoryKey, ConcreteMemoryKeyHash>
      active_concrete_memory_;
  std::unordered_map<ConcreteMemoryKey, Values, ConcreteMemoryKeyHash>
      concrete_memory_memo_;
  using Binding = std::pair<xair_value_id, uint32_t>;
  std::vector<std::unordered_map<std::string, Binding>> frames_;
  std::vector<xair_block_id> frame_entry_blocks_;

  static Values unknown() {
    Values result;
    result.open = true;
    return result;
  }

  static Values limited() {
    Values result = unknown();
    result.budget_limited = true;
    return result;
  }

  uint64_t evidence(xair_op_id op) const {
    xair_op_view_v3 view{};
    xair_source_record source{};
    if (xair_module_get_op_v3(analysis_.module, op, &view) != XAIR_OK ||
        view.source == XAIR_INVALID_SOURCE_ID ||
        xair_module_get_source(analysis_.module, view.source, &source) !=
            XAIR_OK) return 0;
    return source.location.instruction_va;
  }

  static uint8_t register_id(const char *name) {
    if (!name) return UINT8_MAX;
    for (uint8_t i = 0; i < XAIR_X86_REG_COUNT; ++i)
      if (std::string(name) == xair_x86_reg_name(static_cast<xair_x86_reg>(i)))
        return i;
    return UINT8_MAX;
  }

  Values trace_parameter(xair_value_id value) {
    const xair_module *module = analysis_.module;
    if (value >= analysis_.parameters.size()) return unknown();
    const auto owner = analysis_.parameters[value];
    if (owner.block == XAIR_INVALID_ID ||
        owner.block >= analysis_.predecessors.size()) return unknown();
    const auto &predecessors = analysis_.predecessors[owner.block];
    if (predecessors.empty()) return trace_call_argument(value);
    if (predecessors.size() > kMaxPredecessors) return limited();
    Values joined;
    for (xair_block_id predecessor : predecessors) {
      xair_term_view term{};
      if (xair_block_terminator(module, predecessor, &term) != XAIR_OK) {
        joined.open = true;
        continue;
      }
      bool matched = false;
      if (term.true_target == owner.block &&
          owner.index < term.true_arg_count) {
        merge(joined, trace(term.true_args[owner.index]));
        matched = true;
      }
      if (term.kind == XAIR_TERM_VIEW_CBRANCH &&
          term.false_target == owner.block &&
          owner.index < term.false_arg_count) {
        merge(joined, trace(term.false_args[owner.index]));
        matched = true;
      }
      if (!matched) joined.open = true;
    }
    return joined;
  }

  Values trace_call_argument(xair_value_id value) {
    const char *name = xair_value_name(analysis_.module, value);
    Values result = unknown();
    if (!name) return result;
    xair_flow_fact fact = empty_fact();
    fact.kind = XAIR_FLOW_FACT_ENTRY_REGISTER;
    fact.argument_index = UINT32_MAX;
    fact.base_register = register_id(name);
    if (!frames_.empty() && value < analysis_.parameters.size() &&
        analysis_.parameters[value].block == frame_entry_blocks_.back()) {
      const auto it = frames_.back().find(name);
      if (it != frames_.back().end()) {
        result = trace(it->second.first);
        fact.kind = XAIR_FLOW_FACT_PARAMETER_ORIGIN;
        fact.argument_index = it->second.second;
      }
    }
    add_fact(result, fact);
    return result;
  }

  const xair_function *find_function(uint64_t address, size_t *out_index) {
    auto it = analysis_.function_by_entry.find(address);
    if (it == analysis_.function_by_entry.end() ||
        it->second == SIZE_MAX) return nullptr;
    *out_index = it->second;
    return xair_cfg_get_function(analysis_.cfg,
                                 static_cast<xair_function_id>(*out_index));
  }

  bool simple_complete_callee(size_t function_index,
                              const xair_cfg_node_id *nodes,
                              size_t node_count) const {
    return nodes && node_count == 1 &&
        analysis_.function_incomplete[function_index] == 0 &&
        analysis_.function_entry_blocks[function_index] != XAIR_INVALID_ID &&
        analysis_.function_returns[function_index].size() == 1 &&
        analysis_.function_returns[function_index][0] ==
            analysis_.function_entry_blocks[function_index];
  }

  static bool may_change_memory(xair_opcode opcode) {
    return opcode == XAIR_OP_CALL || opcode == XAIR_OP_MEMORY_BARRIER ||
        opcode == XAIR_OP_OPAQUE_EFFECT || opcode == XAIR_OP_UNKNOWN ||
        opcode == XAIR_OP_INTRINSIC;
  }

  std::unordered_map<std::string, Binding> call_bindings(
      xair_op_id op, const xair_op_attributes &attributes) {
    static const char *win64[] = {"rcx", "rdx", "r8", "r9"};
    static const char *sysv[] = {"rdi", "rsi", "rdx", "rcx", "r8", "r9"};
    const char *const *names = nullptr;
    size_t name_count = 0;
    if (attributes.calling_convention == XAIR_CC_WIN64) {
      names = win64;
      name_count = 4;
    } else if (attributes.calling_convention == XAIR_CC_SYSV_X64) {
      names = sysv;
      name_count = 6;
    }
    const xair_value_id *inputs = nullptr;
    size_t count = 0;
    std::unordered_map<std::string, Binding> bindings;
    if (xair_op_inputs(analysis_.module, op, &inputs, &count) != XAIR_OK)
      return bindings;
    for (size_t i = 0; i < std::min(count, name_count); ++i)
      bindings.emplace(names[i], Binding{inputs[i], static_cast<uint32_t>(i)});
    return bindings;
  }

  Values trace_call_return(xair_op_id op) {
    xair_op_attributes attributes{};
    if (xair_op_attributes_get(analysis_.module, op, &attributes) != XAIR_OK)
      return unknown();
    if (attributes.call_kind != XAIR_CALL_DIRECT_INTERNAL ||
        attributes.direct_target == 0) {
      Values result = unknown();
      xair_flow_fact fact = empty_fact();
      fact.kind = XAIR_FLOW_FACT_EXTERNAL_RETURN;
      fact.address = attributes.direct_target;
      fact.evidence_va = evidence(op);
      add_fact(result, fact);
      return result;
    }
    size_t function_index = 0;
    const xair_function *function = find_function(attributes.direct_target,
                                                  &function_index);
    if (!function) return unknown();
    if (!active_calls_.insert(attributes.direct_target).second) {
      ++cycle_count_;
      return unknown();
    }
    frames_.push_back(call_bindings(op, attributes));
    frame_entry_blocks_.push_back(analysis_.function_entry_blocks[function_index]);
    Values joined;
    joined.open = analysis_.function_incomplete[function_index] != 0;
    const auto &returns = analysis_.function_returns[function_index];
    if (returns.empty()) joined.open = true;
    if (returns.size() > max_steps_) {
      joined.open = true;
      joined.budget_limited = true;
    }
    else for (xair_block_id block : returns) {
      xair_term_view term{};
      if (xair_block_terminator(analysis_.module, block, &term) !=
          XAIR_OK) {
        joined.open = true;
        continue;
      }
      if (term.true_arg_count == 0)
        joined.open = true;
      else merge(joined, trace(term.true_args[0]));
    }
    frames_.pop_back();
    frame_entry_blocks_.pop_back();
    active_calls_.erase(attributes.direct_target);
    xair_flow_fact fact = empty_fact();
    fact.kind = XAIR_FLOW_FACT_CALL_RETURN;
    fact.address = attributes.direct_target;
    fact.evidence_va = evidence(op);
    add_fact(joined, fact);
    return joined;
  }

  Values trace_call_store(xair_op_id op, uint64_t location, size_t bytes) {
    xair_op_attributes attributes{};
    if (xair_op_attributes_get(analysis_.module, op, &attributes) != XAIR_OK ||
        attributes.call_kind != XAIR_CALL_DIRECT_INTERNAL ||
        attributes.direct_target == 0)
      return unknown();
    size_t function_index = 0;
    const xair_function *function = find_function(attributes.direct_target,
                                                  &function_index);
    if (!function) return unknown();
    if (!active_calls_.insert(attributes.direct_target).second) {
      ++cycle_count_;
      return unknown();
    }
    frames_.push_back(call_bindings(op, attributes));
    frame_entry_blocks_.push_back(analysis_.function_entry_blocks[function_index]);
    size_t node_count = 0;
    const xair_cfg_node_id *nodes = xair_cfg_function_nodes(
        analysis_.cfg, static_cast<xair_function_id>(function_index),
        &node_count);
    Values joined;
    joined.open = true;
    bool must_write = simple_complete_callee(function_index, nodes, node_count);
    size_t write_count = 0;
    Values definite_write;
    if (node_count > max_steps_) joined.budget_limited = true;
    if (nodes && node_count <= max_steps_) for (size_t i = 0; i < node_count; ++i) {
      const xair_cfg_node *node = xair_cfg_get_node(analysis_.cfg, nodes[i]);
      if (!node || node->ir_block == XAIR_INVALID_ID) {
        must_write = false;
        continue;
      }
      if (must_write && node->ir_block !=
          analysis_.function_entry_blocks[function_index])
        must_write = false;
      const xair_op_id *ops = nullptr;
      size_t op_count = 0;
      if (xair_block_ops(analysis_.module, node->ir_block, &ops, &op_count) !=
          XAIR_OK) {
        must_write = false;
        continue;
      }
      for (size_t j = 0; j < op_count && ++steps_ <= max_steps_; ++j) {
        xair_op_view_v3 view{};
        const xair_value_id *inputs = nullptr;
        size_t count = 0;
        if (xair_module_get_op_v3(analysis_.module, ops[j], &view) != XAIR_OK) {
          must_write = false;
          continue;
        }
        if (view.opcode != XAIR_OP_STORE) {
          if (may_change_memory(view.opcode)) must_write = false;
          continue;
        }
        ++write_count;
        if (write_count != 1) must_write = false;
        if (xair_op_inputs(analysis_.module, ops[j], &inputs, &count) !=
                XAIR_OK || count < 3) {
          must_write = false;
          continue;
        }
        Values addresses = trace(inputs[1]);
        xair_op_attributes store_attributes{};
        if (xair_op_attributes_get(analysis_.module, ops[j],
                                   &store_attributes) != XAIR_OK ||
            store_attributes.width_bits != bytes * 8u) {
          must_write = false;
          continue;
        }
        if (!addresses.open && addresses.numbers.size() == 1 &&
            addresses.numbers[0] == location) {
          Values data = trace(inputs[2]);
          xair_flow_fact fact = empty_fact();
          fact.kind = XAIR_FLOW_FACT_STORE_WRITER;
          fact.slot_address = location;
          fact.evidence_va = evidence(ops[j]);
          add_fact(data, fact);
          merge(joined, data);
          if (must_write && !data.open && !data.budget_limited &&
              !data.numbers.empty())
            definite_write = std::move(data);
          else must_write = false;
        } else must_write = false;
      }
    }
    if (steps_ > max_steps_) {
      joined.budget_limited = true;
      must_write = false;
    }
    if (must_write && write_count == 1 &&
        !definite_write.open && !definite_write.budget_limited &&
        !definite_write.numbers.empty())
      joined = std::move(definite_write);
    else
      joined.supported_numbers.clear();
    frames_.pop_back();
    frame_entry_blocks_.pop_back();
    active_calls_.erase(attributes.direct_target);
    return joined;
  }

  Values trace_call_store_symbolic(xair_op_id op, const AddressKey &location,
                                   size_t bytes) {
    Values writes = unknown();
    xair_op_attributes attributes{};
    if (xair_op_attributes_get(analysis_.module, op, &attributes) != XAIR_OK ||
        attributes.call_kind != XAIR_CALL_DIRECT_INTERNAL ||
        attributes.direct_target == 0)
      return writes;
    auto bindings = call_bindings(op, attributes);
    bool possible_binding = false;
    for (const auto &binding : bindings) {
      AddressKey caller{};
      if (address_key(binding.second.first, caller) &&
          caller.root == location.root && caller.bits == location.bits) {
        possible_binding = true;
        break;
      }
    }
    if (!possible_binding) return writes;
    size_t function_index = 0;
    const xair_function *function = find_function(attributes.direct_target,
                                                  &function_index);
    if (!function) return writes;
    if (!active_calls_.insert(attributes.direct_target).second) {
      ++cycle_count_;
      return writes;
    }
    const xair_block_id entry = analysis_.function_entry_blocks[function_index];
    frames_.push_back(bindings);
    frame_entry_blocks_.push_back(entry);
    size_t node_count = 0;
    const xair_cfg_node_id *nodes = xair_cfg_function_nodes(
        analysis_.cfg, static_cast<xair_function_id>(function_index),
        &node_count);
    bool must_write = simple_complete_callee(function_index, nodes, node_count);
    size_t write_count = 0;
    Values definite_write;
    if (node_count > max_steps_) writes.budget_limited = true;
    if (nodes && node_count <= max_steps_) for (size_t i = 0; i < node_count; ++i) {
      const xair_cfg_node *node = xair_cfg_get_node(analysis_.cfg, nodes[i]);
      if (!node || node->ir_block == XAIR_INVALID_ID) {
        must_write = false;
        continue;
      }
      if (must_write && node->ir_block != entry) must_write = false;
      const xair_op_id *ops = nullptr;
      size_t op_count = 0;
      if (xair_block_ops(analysis_.module, node->ir_block, &ops, &op_count) !=
          XAIR_OK) {
        must_write = false;
        continue;
      }
      for (size_t j = 0; j < op_count; ++j) {
        if (++steps_ > max_steps_) {
          writes.budget_limited = true;
          must_write = false;
          break;
        }
        xair_op_view_v3 view{};
        const xair_value_id *inputs = nullptr;
        size_t count = 0;
        if (xair_module_get_op_v3(analysis_.module, ops[j], &view) != XAIR_OK) {
          must_write = false;
          continue;
        }
        if (view.opcode != XAIR_OP_STORE) {
          if (may_change_memory(view.opcode)) must_write = false;
          continue;
        }
        ++write_count;
        if (write_count != 1) must_write = false;
        if (xair_op_inputs(analysis_.module, ops[j], &inputs, &count) !=
                XAIR_OK || count < 3) {
          must_write = false;
          continue;
        }
        xair_op_attributes store_attributes{};
        AddressKey store{};
        const bool keyed = address_key(inputs[1], store);
        if (xair_op_attributes_get(analysis_.module, ops[j],
                                   &store_attributes) != XAIR_OK ||
            store_attributes.width_bits != bytes * 8u ||
            !keyed ||
            store.root >= analysis_.parameters.size() ||
            analysis_.parameters[store.root].block != entry) {
          must_write = false;
          continue;
        }
        const char *name = xair_value_name(analysis_.module, store.root);
        const auto binding = name ? bindings.find(name) : bindings.end();
        if (binding == bindings.end()) {
          must_write = false;
          continue;
        }
        AddressKey caller{};
        if (!address_key(binding->second.first, caller) ||
            caller.bits != store.bits ||
            caller.offset + store.offset < -1048576 ||
            caller.offset + store.offset > 1048576) {
          must_write = false;
          continue;
        }
        caller.offset += store.offset;
        if (alias(caller, bytes, location, bytes) != Alias::MUST) {
          must_write = false;
          continue;
        }
        Values data = trace(inputs[2]);
        xair_flow_fact fact = empty_fact();
        fact.kind = XAIR_FLOW_FACT_STORE_WRITER;
        fact.evidence_va = evidence(ops[j]);
        add_fact(data, fact);
        merge(writes, data);
        if (must_write && !data.open && !data.budget_limited &&
            !data.numbers.empty())
          definite_write = std::move(data);
        else must_write = false;
      }
      if (writes.budget_limited) break;
    }
    if (must_write && write_count == 1 &&
        !definite_write.open && !definite_write.budget_limited &&
        !definite_write.numbers.empty())
      writes = std::move(definite_write);
    else
      writes.supported_numbers.clear();
    frames_.pop_back();
    frame_entry_blocks_.pop_back();
    active_calls_.erase(attributes.direct_target);
    return writes;
  }

  bool object_origin(xair_value_id value, uint8_t *out_register,
                     int64_t *out_offset, unsigned depth = 0) {
    if (depth > 8 || value == XAIR_INVALID_ID ||
        value >= xair_module_value_count(analysis_.module)) return false;
    xair_op_id op = XAIR_INVALID_ID;
    if (xair_value_definition(analysis_.module, value, &op) != XAIR_OK)
      return false;
    if (op == XAIR_INVALID_ID) {
      const uint8_t reg = register_id(xair_value_name(analysis_.module, value));
      if (reg == UINT8_MAX) return false;
      *out_register = reg;
      *out_offset = 0;
      return true;
    }
    xair_op_view_v3 view{};
    const xair_value_id *inputs = nullptr;
    size_t count = 0;
    if (xair_module_get_op_v3(analysis_.module, op, &view) != XAIR_OK ||
        xair_op_inputs(analysis_.module, op, &inputs, &count) != XAIR_OK)
      return false;
    if ((view.opcode == XAIR_OP_INT_TO_ADDR ||
         view.opcode == XAIR_OP_ADDR_TO_INT || view.opcode == XAIR_OP_ZEXT) &&
        count >= 1)
      return object_origin(inputs[0], out_register, out_offset, depth + 1);
    if ((view.opcode == XAIR_OP_ADD || view.opcode == XAIR_OP_SUB ||
         view.opcode == XAIR_OP_ADDR_ADD || view.opcode == XAIR_OP_ADDR_SUB) &&
        count >= 2) {
      for (size_t constant_side = 0; constant_side < 2; ++constant_side) {
        if (constant_side == 0 &&
            (view.opcode == XAIR_OP_SUB ||
             view.opcode == XAIR_OP_ADDR_SUB)) continue;
        xair_op_id constant_op = XAIR_INVALID_ID;
        if (xair_value_definition(analysis_.module, inputs[constant_side],
                                  &constant_op) != XAIR_OK ||
            constant_op == XAIR_INVALID_ID) continue;
        xair_op_view_v3 constant_view{};
        if (xair_module_get_op_v3(analysis_.module, constant_op,
                                  &constant_view) != XAIR_OK ||
            constant_view.opcode != XAIR_OP_CONST_U64) continue;
        uint64_t constant = 0, high = 0;
        if (xair_op_immediate_wide(analysis_.module, constant_op, &constant,
                                  &high) != XAIR_OK || high != 0) continue;
        const xair_type type = xair_value_type(analysis_.module, value);
        if (type.bits == 32u && constant > UINT32_MAX) continue;
        const int64_t signed_constant = type.bits == 32u
            ? static_cast<int32_t>(static_cast<uint32_t>(constant))
            : static_cast<int64_t>(constant);
        if (signed_constant < -1048576 || signed_constant > 1048576) continue;
        int64_t base_offset = 0;
        uint8_t base_register = UINT8_MAX;
        if (!object_origin(inputs[1 - constant_side], &base_register,
                           &base_offset, depth + 1)) continue;
        const int64_t delta = (view.opcode == XAIR_OP_SUB ||
                               view.opcode == XAIR_OP_ADDR_SUB) ?
            -signed_constant : signed_constant;
        if (base_offset + delta < -1048576 ||
            base_offset + delta > 1048576) continue;
        *out_register = base_register;
        *out_offset = base_offset + delta;
        return true;
      }
    }
    return false;
  }

  // A root is one SSA value, not a guessed object identity. Equal roots with
  // equal offsets name the same address even when the root's value is unknown.
  // Different roots may still alias and must remain open.
  bool address_key(xair_value_id value, AddressKey &key, unsigned depth = 0) {
    if (depth > 16 || value == XAIR_INVALID_ID ||
        value >= xair_module_value_count(analysis_.module)) return false;
    const xair_type type = xair_value_type(analysis_.module, value);
    if (type.bits != 32u && type.bits != 64u) return false;
    xair_op_id op = XAIR_INVALID_ID;
    if (xair_value_definition(analysis_.module, value, &op) != XAIR_OK)
      return false;
    if (op != XAIR_INVALID_ID) {
      xair_op_view_v3 view{};
      const xair_value_id *inputs = nullptr;
      size_t count = 0;
      if (xair_module_get_op_v3(analysis_.module, op, &view) != XAIR_OK ||
          xair_op_inputs(analysis_.module, op, &inputs, &count) != XAIR_OK)
        return false;
      if ((view.opcode == XAIR_OP_INT_TO_ADDR ||
           view.opcode == XAIR_OP_ADDR_TO_INT) && count >= 1 &&
          xair_value_type(analysis_.module, inputs[0]).bits == type.bits)
        return address_key(inputs[0], key, depth + 1);
      if ((view.opcode == XAIR_OP_ADD || view.opcode == XAIR_OP_SUB ||
           view.opcode == XAIR_OP_ADDR_ADD || view.opcode == XAIR_OP_ADDR_SUB) &&
          count >= 2) {
        for (size_t side = 0; side < 2; ++side) {
          if (side == 0 && (view.opcode == XAIR_OP_SUB ||
                            view.opcode == XAIR_OP_ADDR_SUB)) continue;
          xair_op_id constant_op = XAIR_INVALID_ID;
          if (xair_value_definition(analysis_.module, inputs[side],
                                    &constant_op) != XAIR_OK ||
              constant_op == XAIR_INVALID_ID) continue;
          xair_op_view_v3 constant_view{};
          uint64_t number = 0, high = 0;
          if (xair_module_get_op_v3(analysis_.module, constant_op,
                                    &constant_view) != XAIR_OK ||
              constant_view.opcode != XAIR_OP_CONST_U64 ||
              xair_op_immediate_wide(analysis_.module, constant_op,
                                     &number, &high) != XAIR_OK || high != 0)
            continue;
          if (type.bits == 32u && number > UINT32_MAX) continue;
          const int64_t delta = type.bits == 32u
              ? static_cast<int32_t>(static_cast<uint32_t>(number))
              : static_cast<int64_t>(number);
          if (delta < -1048576 || delta > 1048576) continue;
          AddressKey base{};
          if (!address_key(inputs[1 - side], base, depth + 1) ||
              base.bits != type.bits) continue;
          const int64_t signed_delta =
              (view.opcode == XAIR_OP_SUB || view.opcode == XAIR_OP_ADDR_SUB)
                  ? -delta : delta;
          if (base.offset + signed_delta < -1048576 ||
              base.offset + signed_delta > 1048576) continue;
          key = {base.root, base.offset + signed_delta, base.bits};
          return true;
        }
      }
    }
    key = {value, 0, type.bits};
    return true;
  }

  enum class Alias { NO, MUST, MAY };
  static Alias alias(const AddressKey &left, size_t left_bytes,
                     const AddressKey &right, size_t right_bytes) {
    if (left.root != right.root || left.bits != right.bits) return Alias::MAY;
    if (left.offset == right.offset && left_bytes == right_bytes)
      return Alias::MUST;
    const int64_t left_end = left.offset + static_cast<int64_t>(left_bytes);
    const int64_t right_end = right.offset + static_cast<int64_t>(right_bytes);
    if (left_end <= right.offset || right_end <= left.offset)
      return Alias::NO;
    return Alias::MAY;
  }

  Values trace_memory_symbolic(xair_value_id memory, AddressKey location,
                               size_t bytes) {
    if (memory == XAIR_INVALID_ID ||
        memory >= xair_module_value_count(analysis_.module)) return unknown();
    if (depth_ >= 2048u) return limited();
    DepthGuard guard(depth_);
    if (++steps_ > max_steps_) return limited();
    const MemoryKey query{memory, location, bytes};
    if (!active_memory_.insert(query).second) {
      ++cycle_count_;
      return unknown();
    }
    const bool cacheable_context = frames_.empty() && active_calls_.empty();
    if (cacheable_context) {
      auto cached = memory_memo_.find(query);
      if (cached != memory_memo_.end()) {
        active_memory_.erase(query);
        return cached->second;
      }
    }
    const size_t cycles_before = cycle_count_;
    Values result = unknown();
    xair_op_id op = XAIR_INVALID_ID;
    if (xair_value_definition(analysis_.module, memory, &op) == XAIR_OK) {
      if (op == XAIR_INVALID_ID) {
        if (memory < analysis_.parameters.size()) {
          const auto owner = analysis_.parameters[memory];
          if (owner.block != XAIR_INVALID_ID &&
              owner.block < analysis_.predecessors.size()) {
            const auto &predecessors = analysis_.predecessors[owner.block];
            if (predecessors.size() > kMaxPredecessors) result = limited();
            else if (!predecessors.empty()) {
              result = Values{};
              for (xair_block_id predecessor : predecessors) {
                xair_term_view term{};
                if (xair_block_terminator(analysis_.module, predecessor,
                                          &term) != XAIR_OK) {
                  result.open = true;
                  continue;
                }
                auto follow = [&](const xair_value_id *arguments, size_t count) {
                  if (owner.index >= count) { result.open = true; return; }
                  AddressKey translated = location;
                  if (location.root < analysis_.parameters.size() &&
                      analysis_.parameters[location.root].block == owner.block) {
                    const auto root_index =
                        analysis_.parameters[location.root].index;
                    AddressKey incoming{};
                    if (root_index >= count ||
                        !address_key(arguments[root_index], incoming) ||
                        incoming.bits != location.bits ||
                        incoming.offset + location.offset < -1048576 ||
                        incoming.offset + location.offset > 1048576) {
                      result.open = true;
                      return;
                    }
                    translated = {incoming.root,
                                  incoming.offset + location.offset,
                                  incoming.bits};
                  }
                  merge(result, trace_memory_symbolic(
                      arguments[owner.index], translated, bytes));
                };
                bool matched = false;
                if (term.true_target == owner.block) {
                  follow(term.true_args, term.true_arg_count);
                  matched = true;
                }
                if (term.kind == XAIR_TERM_VIEW_CBRANCH &&
                    term.false_target == owner.block) {
                  follow(term.false_args, term.false_arg_count);
                  matched = true;
                }
                if (!matched) result.open = true;
              }
            }
          }
        }
      } else {
        xair_op_view_v3 view{};
        const xair_value_id *inputs = nullptr;
        size_t count = 0;
        if (xair_module_get_op_v3(analysis_.module, op, &view) == XAIR_OK &&
            xair_op_inputs(analysis_.module, op, &inputs, &count) == XAIR_OK) {
          if (view.opcode == XAIR_OP_STORE && count >= 3) {
            xair_op_attributes attributes{};
            AddressKey store{};
            if (xair_op_attributes_get(analysis_.module, op, &attributes) ==
                    XAIR_OK && address_key(inputs[1], store) &&
                attributes.width_bits != 0u &&
                attributes.width_bits % 8u == 0u) {
              const size_t store_bytes = attributes.width_bits / 8u;
              const Alias relation = alias(store, store_bytes,
                                           location, bytes);
              if (relation == Alias::MUST) {
                result = trace(inputs[2]);
                xair_flow_fact fact = empty_fact();
                fact.kind = XAIR_FLOW_FACT_STORE_WRITER;
                fact.evidence_va = evidence(op);
                add_fact(result, fact);
              } else if (relation == Alias::NO) {
                result = trace_memory_symbolic(inputs[0], location, bytes);
              } else {
                result = trace_memory_symbolic(inputs[0], location, bytes);
                result.open = true;
              }
            }
          } else if (view.opcode == XAIR_OP_MEMORY_BARRIER && count >= 1) {
            result = trace_memory_symbolic(inputs[0], location, bytes);
          } else if (view.opcode == XAIR_OP_CALL) {
            Values effect = trace_call_store_symbolic(op, location, bytes);
            if (!effect.open && !effect.budget_limited &&
                !effect.numbers.empty()) result = std::move(effect);
            else {
              merge(result, effect);
              for (size_t i = 0; i < count; ++i) {
                if (xair_value_type(analysis_.module, inputs[i]).kind ==
                    XAIR_TYPE_MEM) {
                  merge(result, trace_memory_symbolic(inputs[i], location,
                                                      bytes));
                  break;
                }
              }
              result.open = true;
            }
          }
        }
      }
    }
    active_memory_.erase(query);
    // As with SSA values, a root-context memory result is reusable only if
    // this traversal did not encounter an active dependency or a work cap.
    if (cacheable_context && cycles_before == cycle_count_ &&
        !result.budget_limited && result.facts.size() <= 16u &&
        result.numbers.size() <= 16u && memory_memo_.size() < 8192u)
      memory_memo_.emplace(query, result);
    return result;
  }

  Values trace_load(xair_op_id load_op, xair_value_id memory, xair_value_id address,
                    const xair_op_attributes &attributes) {
    Values addresses = trace(address);
    Values result;
    result.open = addresses.open;
    result.budget_limited = addresses.budget_limited;
    for (const auto &fact : addresses.facts) add_fact(result, fact);
    uint8_t base_register = UINT8_MAX;
    int64_t byte_offset = 0;
    if (object_origin(address, &base_register, &byte_offset)) {
      xair_flow_fact fact = empty_fact();
      fact.kind = (base_register == XAIR_X86_RSP ||
                   base_register == XAIR_X86_RBP) ?
          XAIR_FLOW_FACT_STACK_SLOT : XAIR_FLOW_FACT_OBJECT_SLOT;
      fact.base_register = base_register;
      fact.byte_offset = byte_offset;
      fact.evidence_va = evidence(load_op);
      add_fact(result, fact);
    }
    const uint16_t width = attributes.width_bits;
    const size_t bytes = width == 0 ?
        (analysis_.binary->arch == XAIR_ARCH_X86_64 ? 8u : 4u) : width / 8u;
    if (bytes != 4u && bytes != 8u) return unknown();
    for (uint64_t location : addresses.numbers) {
      Values at = trace_memory(memory, location, bytes);
      const xair_binary_segment *segment = xair_binary_view_find_segment(
          analysis_.binary, location, 0);
      if (segment) {
        xair_flow_fact slot_fact = empty_fact();
        slot_fact.kind = XAIR_FLOW_FACT_GLOBAL_SLOT;
        slot_fact.slot_address = location;
        slot_fact.evidence_va = evidence(load_op);
        add_fact(result, slot_fact);
      }
      if (segment && (segment->perms & XAIR_BINARY_PERM_WRITE)) {
        if (!at.open && !at.budget_limited)
          for (uint64_t number : at.numbers)
            add_supported_number(at, number);
        at.open = true;
      }
      if (at.open) {
        if (segment && (segment->perms & XAIR_BINARY_PERM_READ) &&
            !(segment->perms & XAIR_BINARY_PERM_WRITE)) {
          uint8_t raw[8]{};
          if (xair_binary_view_read(analysis_.binary, location, raw, bytes) ==
              XAIR_OK) {
            uint64_t loaded = 0;
            for (size_t i = 0; i < bytes; ++i)
              loaded |= static_cast<uint64_t>(raw[i]) << (i * 8u);
            add_number(at, loaded);
            if (at.initial_memory_possible)
              add_supported_number(at, loaded);
          }
        }
      }
      merge(result, at);
    }
    if (addresses.numbers.empty()) {
      AddressKey location{};
      if (address_key(address, location)) {
        Values at = trace_memory_symbolic(memory, location, bytes);
        // The address need not be concrete to prove a store/load pair using
        // the same SSA root and offset. Any intervening alias remains open.
        result.open = at.open;
        merge(result, at);
      } else result.open = true;
    }
    result.initial_memory_possible = false;
    return result;
  }

  Values trace_memory(xair_value_id memory, uint64_t location, size_t bytes) {
    if (memory == XAIR_INVALID_ID ||
        memory >= xair_module_value_count(analysis_.module)) return unknown();
    if (depth_ >= 2048u) return limited();
    DepthGuard guard(depth_);
    if (++steps_ > max_steps_) return limited();
    const ConcreteMemoryKey query{memory, location, bytes};
    if (!active_concrete_memory_.insert(query).second) {
      ++cycle_count_;
      return unknown();
    }
    const bool cacheable_context = frames_.empty() && active_calls_.empty();
    if (cacheable_context) {
      auto cached = concrete_memory_memo_.find(query);
      if (cached != concrete_memory_memo_.end()) {
        active_concrete_memory_.erase(query);
        return cached->second;
      }
    }
    const size_t cycles_before = cycle_count_;
    xair_op_id op = XAIR_INVALID_ID;
    Values result = unknown();
    if (xair_value_definition(analysis_.module, memory, &op) == XAIR_OK &&
        op == XAIR_INVALID_ID) {
      result = trace_memory_parameter(memory, location, bytes);
    } else if (op != XAIR_INVALID_ID) {
      xair_op_view_v3 view{};
      const xair_value_id *inputs = nullptr;
      size_t count = 0;
      if (xair_module_get_op_v3(analysis_.module, op, &view) == XAIR_OK &&
          xair_op_inputs(analysis_.module, op, &inputs, &count) == XAIR_OK) {
        if (view.opcode == XAIR_OP_STORE && count >= 3) {
          Values addresses = trace(inputs[1]);
          xair_op_attributes store_attributes{};
          if (xair_op_attributes_get(analysis_.module, op,
                                     &store_attributes) != XAIR_OK) {
            active_concrete_memory_.erase(query);
            return unknown();
          }
          const size_t store_bytes = store_attributes.width_bits / 8u;
          const bool exact_match = !addresses.open &&
              addresses.numbers.size() == 1 &&
              addresses.numbers[0] == location && store_bytes == bytes;
          if (exact_match) {
            result = trace(inputs[2]);
            xair_flow_fact fact = empty_fact();
            fact.kind = XAIR_FLOW_FACT_STORE_WRITER;
            fact.slot_address = location;
            fact.evidence_va = evidence(op);
            add_fact(result, fact);
          } else {
            result = trace_memory(inputs[0], location, bytes);
            result.budget_limited |= addresses.budget_limited;
            bool may_overlap = addresses.open ||
                               addresses.numbers.size() != 1 ||
                               store_bytes == 0;
            for (uint64_t store_address : addresses.numbers) {
              may_overlap |= store_address <= location ?
                  location - store_address < store_bytes :
                  store_address - location < bytes;
            }
            if (may_overlap)
              result.open = true;
          }
        } else if (view.opcode == XAIR_OP_MEMORY_BARRIER && count >= 1) {
          result = trace_memory(inputs[0], location, bytes);
        } else if (view.opcode == XAIR_OP_CALL && count >= 1) {
          result = trace_call_store(op, location, bytes);
          if (result.open || result.budget_limited || result.numbers.empty()) {
            for (size_t input = 0; input < count; ++input) {
              if (xair_value_type(analysis_.module, inputs[input]).kind ==
                  XAIR_TYPE_MEM) {
                merge(result, trace_memory(inputs[input], location, bytes));
                break;
              }
            }
            result.open = true;
          }
        }
      }
    }
    active_concrete_memory_.erase(query);
    if (cacheable_context && cycles_before == cycle_count_ &&
        !result.budget_limited && result.facts.size() <= 16u &&
        result.numbers.size() <= 16u && concrete_memory_memo_.size() < 8192u)
      concrete_memory_memo_.emplace(query, result);
    return result;
  }

  Values trace_memory_parameter(xair_value_id value, uint64_t location,
                                size_t bytes) {
    const xair_module *module = analysis_.module;
    if (value >= analysis_.parameters.size()) return unknown();
    const auto owner = analysis_.parameters[value];
    if (owner.block == XAIR_INVALID_ID ||
        owner.block >= analysis_.predecessors.size()) return unknown();
    const auto &predecessors = analysis_.predecessors[owner.block];
    if (predecessors.empty()) {
      Values initial = unknown();
      initial.initial_memory_possible = true;
      return initial;
    }
    if (predecessors.size() > kMaxPredecessors) return limited();
    Values joined;
    for (xair_block_id predecessor : predecessors) {
      xair_term_view term{};
      if (xair_block_terminator(module, predecessor, &term) != XAIR_OK) {
        joined.open = true;
        continue;
      }
      bool matched = false;
      if (term.true_target == owner.block &&
          owner.index < term.true_arg_count) {
        merge(joined, trace_memory(term.true_args[owner.index], location,
                                   bytes));
        matched = true;
      }
      if (term.kind == XAIR_TERM_VIEW_CBRANCH &&
          term.false_target == owner.block &&
          owner.index < term.false_arg_count) {
        merge(joined, trace_memory(term.false_args[owner.index], location,
                                   bytes));
        matched = true;
      }
      if (!matched) joined.open = true;
    }
    return joined;
  }

  Values trace_impl(xair_value_id value) {
    xair_op_id op = XAIR_INVALID_ID;
    if (xair_value_definition(analysis_.module, value, &op) != XAIR_OK)
      return unknown();
    if (op == XAIR_INVALID_ID) return trace_parameter(value);
    xair_op_view_v3 view{};
    const xair_value_id *inputs = nullptr;
    size_t count = 0;
    if (xair_module_get_op_v3(analysis_.module, op, &view) != XAIR_OK ||
        xair_op_inputs(analysis_.module, op, &inputs, &count) != XAIR_OK)
      return unknown();
    if (view.opcode == XAIR_OP_CONST_U64) {
      uint64_t low = 0, high = 0;
      if (xair_op_immediate_wide(analysis_.module, op, &low, &high) != XAIR_OK)
        return unknown();
      Values result;
      add_number(result, low);
      return result;
    }
    if (view.opcode == XAIR_OP_SELECT && count >= 3) {
      Values condition = trace(inputs[0]);
      if (!condition.open && !condition.numbers.empty()) {
        const bool has_zero = std::find(condition.numbers.begin(),
            condition.numbers.end(), 0) != condition.numbers.end();
        const bool has_nonzero = std::any_of(condition.numbers.begin(),
            condition.numbers.end(), [](uint64_t n) { return n != 0; });
        if (!has_zero) return trace(inputs[1]);
        if (!has_nonzero) return trace(inputs[2]);
      }
      Values result = trace(inputs[1]);
      merge(result, trace(inputs[2]));
      result.open |= condition.open || condition.numbers.empty();
      result.budget_limited |= condition.budget_limited;
      for (const auto &fact : condition.facts) add_fact(result, fact);
      return result;
    }
    if (view.opcode == XAIR_OP_SEXT && count >= 1) {
      Values result = trace(inputs[0]);
      const xair_type source = xair_value_type(analysis_.module, inputs[0]);
      const xair_type target = xair_value_type(analysis_.module, value);
      if (source.bits == 0 || source.bits > 64 ||
          target.bits < source.bits || target.bits > 64) {
        result.numbers.clear();
        result.supported_numbers.clear();
        result.open = true;
        return result;
      }
      const uint64_t source_mask = source.bits == 64 ? UINT64_MAX :
          (UINT64_C(1) << source.bits) - 1;
      const uint64_t sign_bit = UINT64_C(1) << (source.bits - 1);
      const uint64_t target_mask = target.bits == 64 ? UINT64_MAX :
          (UINT64_C(1) << target.bits) - 1;
      auto extend = [&](uint64_t number) {
        number &= source_mask;
        if (number & sign_bit) number |= ~source_mask;
        return number & target_mask;
      };
      for (uint64_t &number : result.numbers) number = extend(number);
      for (uint64_t &number : result.supported_numbers)
        number = extend(number);
      return result;
    }
    if (view.opcode == XAIR_OP_EXTRACT && count >= 1) {
      Values result = trace(inputs[0]);
      const xair_type source = xair_value_type(analysis_.module, inputs[0]);
      const xair_type target = xair_value_type(analysis_.module, value);
      uint64_t offset = 0, high = 0;
      if (source.bits == 0 || source.bits > 64 || target.bits == 0 ||
          target.bits > 64 ||
          xair_op_immediate_wide(analysis_.module, op, &offset, &high) !=
              XAIR_OK || high != 0 || offset > source.bits ||
          target.bits > source.bits - offset) {
        result.numbers.clear();
        result.supported_numbers.clear();
        result.open = true;
        return result;
      }
      const uint64_t mask = target.bits == 64 ? UINT64_MAX :
          (UINT64_C(1) << target.bits) - 1;
      for (uint64_t &number : result.numbers)
        number = (number >> offset) & mask;
      for (uint64_t &number : result.supported_numbers)
        number = (number >> offset) & mask;
      return result;
    }
    if ((view.opcode == XAIR_OP_INT_TO_ADDR ||
         view.opcode == XAIR_OP_ADDR_TO_INT || view.opcode == XAIR_OP_ZEXT ||
         view.opcode == XAIR_OP_TRUNC) && count >= 1) {
      Values result = trace(inputs[0]);
      const xair_type type = xair_value_type(analysis_.module, value);
      if (type.bits > 0 && type.bits < 64) {
        const uint64_t mask = (UINT64_C(1) << type.bits) - 1;
        for (uint64_t &number : result.numbers) number &= mask;
        for (uint64_t &number : result.supported_numbers) number &= mask;
      }
      return result;
    }
    if ((view.opcode == XAIR_OP_ADD || view.opcode == XAIR_OP_SUB ||
         view.opcode == XAIR_OP_ADDR_ADD || view.opcode == XAIR_OP_ADDR_SUB ||
         view.opcode == XAIR_OP_AND || view.opcode == XAIR_OP_OR ||
         view.opcode == XAIR_OP_XOR || view.opcode == XAIR_OP_MUL ||
         view.opcode == XAIR_OP_SHL || view.opcode == XAIR_OP_LSHR ||
         view.opcode == XAIR_OP_ASHR || view.opcode == XAIR_OP_ROL ||
         view.opcode == XAIR_OP_ROR || view.opcode == XAIR_OP_CONCAT) &&
        count >= 2) {
      Values lhs = trace(inputs[0]);
      Values rhs = trace(inputs[1]);
      Values result;
      result.open = lhs.open || rhs.open;
      result.budget_limited = lhs.budget_limited || rhs.budget_limited;
      for (const auto &fact : lhs.facts) add_fact(result, fact);
      for (const auto &fact : rhs.facts) add_fact(result, fact);
      // A Cartesian product invents combinations when two independently
      // traced values have correlated paths. Only identical SSA operands are
      // known to share the same choice.
      if (inputs[0] != inputs[1] && lhs.numbers.size() > 1 &&
          rhs.numbers.size() > 1) {
        result.open = true;
        return result;
      }
      const xair_type result_type = xair_value_type(analysis_.module, value);
      if (result_type.bits == 0 || result_type.bits > 64) {
        result.open = true;
        return result;
      }
      const xair_type left_type = xair_value_type(analysis_.module, inputs[0]);
      const xair_type right_type = xair_value_type(analysis_.module, inputs[1]);
      if (view.opcode == XAIR_OP_CONCAT &&
          (left_type.bits == 0 || right_type.bits == 0 ||
           right_type.bits >= 64 ||
           left_type.bits + right_type.bits != result_type.bits)) {
        result.open = true;
        return result;
      }
      const uint64_t mask = result_type.bits < 64 ?
          (UINT64_C(1) << result_type.bits) - 1 : UINT64_MAX;
      auto combine = [&](uint64_t left, uint64_t right) {
        left &= mask;
        uint64_t value_out = 0;
        switch (view.opcode) {
          case XAIR_OP_ADD: case XAIR_OP_ADDR_ADD: value_out = left + right; break;
          case XAIR_OP_SUB: case XAIR_OP_ADDR_SUB: value_out = left - right; break;
          case XAIR_OP_AND: value_out = left & right; break;
          case XAIR_OP_OR: value_out = left | right; break;
          case XAIR_OP_XOR: value_out = left ^ right; break;
          case XAIR_OP_MUL: value_out = left * right; break;
          case XAIR_OP_CONCAT:
            value_out = ((left & ((UINT64_C(1) << left_type.bits) - 1))
                         << right_type.bits) |
                (right & ((UINT64_C(1) << right_type.bits) - 1));
            break;
          case XAIR_OP_SHL:
            value_out = right >= result_type.bits ? 0 : left << right;
            break;
          case XAIR_OP_LSHR:
            value_out = right >= result_type.bits ? 0 : left >> right;
            break;
          case XAIR_OP_ASHR: {
            const bool negative =
                (left & (UINT64_C(1) << (result_type.bits - 1))) != 0;
            if (right >= result_type.bits) value_out = negative ? mask : 0;
            else if (right == 0) value_out = left;
            else value_out = (left >> right) |
                (negative ? mask << (result_type.bits - right) : 0);
            break;
          }
          case XAIR_OP_ROL: case XAIR_OP_ROR: {
            const uint64_t shift = right % result_type.bits;
            if (shift == 0) value_out = left;
            else if (view.opcode == XAIR_OP_ROL)
              value_out = (left << shift) |
                  (left >> (result_type.bits - shift));
            else value_out = (left >> shift) |
                (left << (result_type.bits - shift));
            break;
          }
          default: break;
        }
        return value_out & mask;
      };
      for (uint64_t left : lhs.numbers) for (uint64_t right : rhs.numbers) {
        if (inputs[0] == inputs[1] && left != right) continue;
        add_number(result, combine(left, right));
      }
      // A value read from an unmodified image slot remains a possible
      // result when combined with a single proven constant.
      if (!rhs.open && rhs.numbers.size() == 1)
        for (uint64_t left : lhs.supported_numbers)
          add_supported_number(result, combine(left, rhs.numbers[0]));
      if (!lhs.open && lhs.numbers.size() == 1)
        for (uint64_t right : rhs.supported_numbers)
          add_supported_number(result, combine(lhs.numbers[0], right));
      return result;
    }
    if (view.opcode == XAIR_OP_LOAD && count >= 2) {
      xair_op_attributes attributes{};
      if (xair_op_attributes_get(analysis_.module, op, &attributes) != XAIR_OK)
        return unknown();
      return trace_load(op, inputs[0], inputs[1], attributes);
    }
    if (view.opcode == XAIR_OP_CALL) {
      const xair_value_id *results = nullptr;
      size_t result_count = 0;
      if (xair_op_results(analysis_.module, op, &results, &result_count) ==
              XAIR_OK && result_count > 0 && results[0] == value)
        return trace_call_return(op);
    }
    return unknown();
  }
};

uint64_t site_va(const xair_flow_analysis &analysis,
                 const xair_indirect_resolution &resolution) {
  const xair_cfg_edge *edge = xair_cfg_get_edge(analysis.cfg, resolution.edge);
  if (!edge) return 0;
  const xair_cfg_node *node = xair_cfg_get_node(analysis.cfg, edge->src);
  return node ? node->end : 0;
}

void add_hint(ResultStorage &storage, const xair_flow::TargetHint &hint) {
  xair_flow_fact fact = empty_fact();
  fact.slot_address = hint.slot_va;
  fact.byte_offset = hint.byte_offset;
  fact.argument_index = hint.argument_index;
  fact.evidence_va = hint.evidence_va;
  switch (hint.kind) {
    case xair_flow::TargetHintKind::INPUT_OBJECT_SLOT:
      fact.kind = XAIR_FLOW_FACT_INPUT_OBJECT_SLOT;
      fact.base_register = hint.base_register;
      break;
    case xair_flow::TargetHintKind::INPUT_TABLE_SLOT:
      fact.kind = XAIR_FLOW_FACT_OBJECT_SLOT;
      fact.base_register = hint.base_register;
      break;
    case xair_flow::TargetHintKind::RUNTIME_LOOKUP:
      fact.kind = XAIR_FLOW_FACT_DYNAMIC_EXPORT;
      break;
    case xair_flow::TargetHintKind::MODULE_TABLE:
      fact.kind = XAIR_FLOW_FACT_MODULE_TABLE;
      fact.base_register = hint.base_register;
      break;
    case xair_flow::TargetHintKind::EXTERNAL_RETURN:
      fact.kind = XAIR_FLOW_FACT_EXTERNAL_RETURN;
      break;
  }
  if (!hint.export_name.empty()) {
    storage.names.push_back(hint.export_name);
    fact.export_name = storage.names.back().c_str();
  }
  storage.facts.push_back(fact);
  for (uint64_t candidate : hint.candidate_addresses)
    storage.add_candidate(candidate);
}

bool executable(const xair_binary_view *binary, uint64_t address) {
  return xair_binary_view_find_segment(binary, address,
                                       XAIR_BINARY_PERM_EXEC) != nullptr;
}

void build_result(xair_flow_analysis &analysis, size_t index,
                  ResultStorage &storage) {
  const xair_indirect_resolution *resolution =
      xair_cfg_get_indirect(analysis.cfg, index);
  if (!resolution) {
    storage.finish(true);
    return;
  }
  bool open = (resolution->flags &
               (XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET |
                XAIR_INDIRECT_RESOLUTION_TRUNCATED |
                XAIR_INDIRECT_RESOLUTION_BUDGET_LIMITED)) != 0 ||
              resolution->abstract_target.kind == XAIR_ABS_TOP ||
              resolution->abstract_target.kind == XAIR_ABS_EXTERNAL;
  bool budget_limited = (resolution->flags &
      (XAIR_INDIRECT_RESOLUTION_BUDGET_LIMITED |
       XAIR_INDIRECT_RESOLUTION_TRUNCATED)) != 0;
  bool mandatory_open = false;
  mandatory_open |= (resolution->flags &
      (XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET |
       XAIR_INDIRECT_RESOLUTION_TRUNCATED |
       XAIR_INDIRECT_RESOLUTION_BUDGET_LIMITED)) != 0;
  mandatory_open |= resolution->abstract_target.kind == XAIR_ABS_EXTERNAL;
  bool hint_open = false;
  const xair_cfg_edge *site_edge = xair_cfg_get_edge(analysis.cfg,
                                                     resolution->edge);
  const xair_cfg_node *site_node = site_edge ?
      xair_cfg_get_node(analysis.cfg, site_edge->src) : nullptr;
  if (!site_node || site_node->semantic_coverage != XAIR_CFG_SEMANTICS_EXACT)
    mandatory_open = true;
  if (site_node && analysis.module &&
      site_node->ir_block != XAIR_INVALID_ID) {
    const xair_op_id *ops = nullptr;
    size_t op_count = 0;
    if (xair_block_ops(analysis.module, site_node->ir_block, &ops,
                       &op_count) == XAIR_OK && op_count != 0) {
      xair_op_view_v3 last{};
      if (xair_module_get_op_v3(analysis.module, ops[op_count - 1],
                                &last) == XAIR_OK &&
          (last.opcode == XAIR_OP_OPAQUE_PURE ||
           last.opcode == XAIR_OP_OPAQUE_EFFECT ||
           last.opcode == XAIR_OP_UNKNOWN))
        mandatory_open = true;
    }
  }
  size_t count = 0;
  const uint64_t *known = xair_cfg_indirect_candidates(analysis.cfg, index,
                                                        &count);
  bool traced_exact = false;

  xair_cfg_indirect_operand operand{};
  if (xair_cfg_indirect_operand_get(analysis.cfg, analysis.binary, index,
                                    &operand) == XAIR_OK) {
    xair_flow_fact fact = empty_fact();
    if (operand.has_base) fact.base_register = operand.base_register;
    fact.byte_offset = operand.displacement;
    fact.evidence_va = operand.instruction_end;
    if (!operand.is_memory) {
      fact.kind = XAIR_FLOW_FACT_REGISTER_VALUE;
    } else if (operand.rip_relative) {
      fact.kind = XAIR_FLOW_FACT_GLOBAL_SLOT;
      fact.slot_address = operand.instruction_end +
                          static_cast<uint64_t>(operand.displacement);
      const xair_binary_segment *segment = xair_binary_view_find_segment(
          analysis.binary, fact.slot_address, 0);
      if (!segment || (segment->perms & XAIR_BINARY_PERM_WRITE))
        mandatory_open = true;
    } else if (operand.has_base &&
               (operand.base_register == XAIR_X86_RSP ||
                operand.base_register == XAIR_X86_RBP)) {
      fact.kind = XAIR_FLOW_FACT_STACK_SLOT;
      mandatory_open = true;
    } else {
      fact.kind = XAIR_FLOW_FACT_OBJECT_SLOT;
      mandatory_open = true;
    }
    storage.facts.push_back(fact);
  } else {
    mandatory_open = true;
  }

  const uint64_t address = site_va(analysis, *resolution);
  auto hints = analysis.hints.equal_range(address);
  for (auto it = hints.first; it != hints.second; ++it) {
    add_hint(storage, it->second);
    hint_open |= it->second.open;
  }

  if (resolution->target_expr != XAIR_INVALID_ID && analysis.module) {
    Tracer tracer(analysis);
    Values traced = tracer.trace(resolution->target_expr);
    budget_limited |= traced.budget_limited;
    for (const auto &fact : traced.facts)
      storage.facts.push_back(fact);
    bool all_executable = !traced.numbers.empty();
    for (uint64_t target : traced.numbers)
      all_executable &= executable(analysis.binary, target);
    traced_exact = !traced.open && all_executable;
    if (traced_exact) open = false;
    else open = true;
    for (uint64_t target : traced.numbers) {
      if (traced.open || !all_executable) continue;
      if (!executable(analysis.binary, target)) continue;
      storage.add_candidate(target);
      xair_flow_fact fact = empty_fact();
      fact.kind = XAIR_FLOW_FACT_CONCRETE;
      fact.address = target;
      fact.evidence_va = address;
      storage.facts.push_back(fact);
    }
    if (traced.open) for (uint64_t target : traced.supported_numbers) {
      if (!executable(analysis.binary, target)) continue;
      storage.add_candidate(target);
      xair_flow_fact fact = empty_fact();
      fact.kind = XAIR_FLOW_FACT_CONCRETE;
      fact.address = target;
      fact.evidence_va = address;
      storage.facts.push_back(fact);
    }
  }
  // A finite SSA proof supersedes the CFG's coarser candidate scan. Keep the
  // CFG candidates when the proof is open, so they remain useful may-targets.
  if (!traced_exact) for (size_t i = 0; i < count; ++i) {
    storage.add_candidate(known[i]);
    xair_flow_fact fact = empty_fact();
    fact.kind = XAIR_FLOW_FACT_CONCRETE;
    fact.address = known[i];
    storage.facts.push_back(fact);
  }
  open |= mandatory_open || hint_open;
  if (storage.candidates.empty()) open = true;
  storage.finish(open, budget_limited);
}

}  // namespace

extern "C" xair_status xair_flow_analysis_create(
    const xair_cfg *cfg, const xair_binary_view *binary,
    xair_flow_analysis **out_analysis) {
  return xair_flow_analysis_create_with_budget(
      cfg, binary, kDefaultMaxSteps, out_analysis);
}

extern "C" xair_status xair_flow_analysis_create_with_budget(
    const xair_cfg *cfg, const xair_binary_view *binary,
    size_t max_trace_steps, xair_flow_analysis **out_analysis) {
  if (!cfg || !binary || !out_analysis || max_trace_steps == 0)
    return XAIR_ERR_BAD_ARG;
  *out_analysis = nullptr;
  const uint64_t cfg_hash = xair_cfg_binary_hash(cfg);
  const uint64_t binary_hash = xair_cfg_binary_view_hash(binary);
  if (cfg_hash != 0 && binary_hash != 0 && cfg_hash != binary_hash)
    return XAIR_ERR_BAD_ARG;
  try {
    std::unique_ptr<xair_flow_analysis> analysis(new xair_flow_analysis);
    analysis->cfg = cfg;
    analysis->binary = binary;
    analysis->module = xair_cfg_module(cfg);
    analysis->max_trace_steps = max_trace_steps;
    analysis->results.resize(xair_cfg_indirect_count(cfg));
    if (analysis->module) {
      const size_t value_count = xair_module_value_count(analysis->module);
      const size_t block_count = xair_module_block_count(analysis->module);
      analysis->parameters.resize(value_count);
      analysis->predecessors.resize(block_count);
      for (size_t block = 0; block < block_count; ++block) {
        const auto id = static_cast<xair_block_id>(block);
        for (size_t i = 0; i < xair_block_param_count(analysis->module, id);
             ++i) {
          xair_value_id value = XAIR_INVALID_ID;
          if (xair_block_param_value(analysis->module, id, i, &value) ==
                  XAIR_OK && value < value_count) {
            analysis->parameters[value].block = id;
            analysis->parameters[value].index = static_cast<uint32_t>(i);
          }
        }
        xair_term_view term{};
        if (xair_block_terminator(analysis->module, id, &term) != XAIR_OK)
          continue;
        if ((term.kind == XAIR_TERM_VIEW_JUMP ||
             term.kind == XAIR_TERM_VIEW_CBRANCH) &&
            term.true_target < block_count)
          analysis->predecessors[term.true_target].push_back(id);
        if (term.kind == XAIR_TERM_VIEW_CBRANCH &&
            term.false_target < block_count &&
            term.false_target != term.true_target)
          analysis->predecessors[term.false_target].push_back(id);
      }
      const size_t function_count = xair_cfg_function_count(cfg);
      analysis->function_returns.resize(function_count);
      analysis->function_incomplete.resize(function_count);
      analysis->function_entry_blocks.resize(function_count, XAIR_INVALID_ID);
      for (size_t i = 0; i < function_count && i <= UINT32_MAX; ++i) {
        const xair_function *function = xair_cfg_get_function(
            cfg, static_cast<xair_function_id>(i));
        if (!function) continue;
        auto inserted = analysis->function_by_entry.emplace(function->entry, i);
        if (!inserted.second) inserted.first->second = SIZE_MAX;
        const xair_cfg_node_id entry_node = xair_cfg_find_node_start(
            cfg, function->entry);
        const xair_cfg_node *entry = xair_cfg_get_node(cfg, entry_node);
        if (entry) analysis->function_entry_blocks[i] = entry->ir_block;
        size_t node_count = 0;
        const xair_cfg_node_id *nodes = xair_cfg_function_nodes(
            cfg, static_cast<xair_function_id>(i), &node_count);
        if (!nodes) continue;
        for (size_t j = 0; j < node_count; ++j) {
          const xair_cfg_node *node = xair_cfg_get_node(cfg, nodes[j]);
          if (!node || node->ir_block == XAIR_INVALID_ID) {
            analysis->function_incomplete[i] = 1;
            continue;
          }
          if (node->semantic_coverage != XAIR_CFG_SEMANTICS_EXACT)
            analysis->function_incomplete[i] = 1;
          size_t edge_count = 0;
          const xair_cfg_edge *edges = xair_cfg_node_edges(cfg, nodes[j],
                                                            &edge_count);
          for (size_t e = 0; edges && e < edge_count; ++e)
            if (edges[e].kind == XAIR_EDGE_INDIRECT_JUMP ||
                edges[e].kind == XAIR_EDGE_UNRESOLVED ||
                edges[e].kind == XAIR_EDGE_EXCEPTION ||
                edges[e].kind == XAIR_EDGE_TAILCALL ||
                edges[e].kind == XAIR_EDGE_EXTERNAL)
              analysis->function_incomplete[i] = 1;
          xair_term_view term{};
          if (xair_block_terminator(analysis->module, node->ir_block, &term) !=
              XAIR_OK || term.kind == XAIR_TERM_VIEW_TRAP ||
              term.kind == XAIR_TERM_VIEW_FAULT)
            analysis->function_incomplete[i] = 1;
          else if (term.kind == XAIR_TERM_VIEW_RETURN)
            analysis->function_returns[i].push_back(node->ir_block);
        }
      }
    }
    for (auto &hint : xair_flow::recover_target_hints(cfg, binary))
      analysis->hints.emplace(hint.site_va, std::move(hint));
    *out_analysis = analysis.release();
    return XAIR_OK;
  } catch (const std::bad_alloc &) {
    return XAIR_ERR_OOM;
  } catch (...) {
    return XAIR_ERR_INTERNAL;
  }
}

extern "C" void xair_flow_analysis_destroy(xair_flow_analysis *analysis) {
  delete analysis;
}

extern "C" xair_status xair_flow_query_indirect(
    xair_flow_analysis *analysis, size_t site_index,
    const xair_flow_result **out_result) {
  if (!analysis || !out_result || site_index >= analysis->results.size())
    return XAIR_ERR_BAD_ARG;
  *out_result = nullptr;
  try {
    std::lock_guard<std::mutex> lock(analysis->query_mutex);
    auto &storage = analysis->results[site_index];
    if (!storage) {
      std::unique_ptr<ResultStorage> pending(new ResultStorage);
      build_result(*analysis, site_index, *pending);
      storage = std::move(pending);
    }
    *out_result = &storage->view;
    return XAIR_OK;
  } catch (const std::bad_alloc &) {
    return XAIR_ERR_OOM;
  } catch (...) {
    return XAIR_ERR_INTERNAL;
  }
}
