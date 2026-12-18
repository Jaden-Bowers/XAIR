#ifndef XAIR_FLOW_TARGETS_HPP
#define XAIR_FLOW_TARGETS_HPP

#include "xair_cfg/xair_cfg.h"

#include <cstdint>
#include <string>
#include <vector>

namespace xair_flow {

enum class TargetHintKind {
  INPUT_TABLE_SLOT,
  INPUT_OBJECT_SLOT,
  RUNTIME_LOOKUP,
  MODULE_TABLE,
  EXTERNAL_RETURN
};

struct TargetHint {
  uint64_t site_va = 0;
  TargetHintKind kind = TargetHintKind::INPUT_TABLE_SLOT;
  uint64_t slot_va = 0;
  int64_t byte_offset = 0;
  uint8_t base_register = 0;
  uint32_t argument_index = UINT32_MAX;
  std::string export_name;
  std::vector<uint64_t> candidate_addresses;
  bool open = true;
  uint64_t evidence_va = 0;
};

/* Evidence about indirect targets. Hints never close an unknown remainder. */
std::vector<TargetHint> recover_target_hints(const xair_cfg *cfg,
                                             const xair_binary_view *binary);

} // namespace xair_flow

#endif
