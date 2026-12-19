#ifndef XAIR_FLOW_H
#define XAIR_FLOW_H

#include "xair_cfg/xair_cfg.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct xair_flow_analysis xair_flow_analysis;

typedef enum {
  XAIR_FLOW_FACT_CONCRETE = 1,
  XAIR_FLOW_FACT_GLOBAL_SLOT,
  XAIR_FLOW_FACT_OBJECT_SLOT,
  XAIR_FLOW_FACT_STACK_SLOT,
  XAIR_FLOW_FACT_REGISTER_VALUE,
  XAIR_FLOW_FACT_DYNAMIC_EXPORT,
  XAIR_FLOW_FACT_MODULE_TABLE,
  XAIR_FLOW_FACT_PARAMETER_ORIGIN,
  XAIR_FLOW_FACT_STORE_WRITER,
  XAIR_FLOW_FACT_CALL_RETURN,
  XAIR_FLOW_FACT_EXTERNAL_RETURN,
  XAIR_FLOW_FACT_ENTRY_REGISTER,
  XAIR_FLOW_FACT_INPUT_OBJECT_SLOT
} xair_flow_fact_kind;

typedef struct {
  xair_flow_fact_kind kind;
  /* A concrete target or direct callee address when the fact kind has one. */
  uint64_t address;
  /* A module slot or table base, if the fact is tied to storage. */
  uint64_t slot_address;
  int64_t byte_offset;
  /* Zero-based caller argument for PARAMETER_ORIGIN or INPUT_OBJECT_SLOT;
   * UINT32_MAX when caller identity is unproven. */
  uint32_t argument_index;
  /* xair_x86_reg for register/object facts; UINT8_MAX if unspecified. */
  uint8_t base_register;
  /* Machine instruction VA that supports the fact, or zero if unavailable. */
  uint64_t evidence_va;
  const char *export_name;
} xair_flow_fact;

typedef struct {
  const xair_flow_fact *facts;
  size_t fact_count;
  const uint64_t *candidates;
  size_t candidate_count;
  /* Candidate addresses are possibilities; this bit covers all other values. */
  uint8_t has_unknown_remainder;
  /* Resource cap reached while tracing this site or in the CFG input. */
  uint8_t budget_limited;
} xair_flow_result;

/* Both cfg and binary must remain alive until analysis destruction. Query
 * results and their arrays are owned by the analysis and remain valid until
 * destruction. Concrete candidates never silently close an unknown source. */
xair_status xair_flow_analysis_create(const xair_cfg *cfg,
                                       const xair_binary_view *binary,
                                       xair_flow_analysis **out_analysis);
/* Work units bound a single indirect-site trace. A larger budget may recover
 * more evidence but does not change the meaning of an open target set. */
xair_status xair_flow_analysis_create_with_budget(
    const xair_cfg *cfg, const xair_binary_view *binary,
    size_t max_trace_steps, xair_flow_analysis **out_analysis);
void xair_flow_analysis_destroy(xair_flow_analysis *analysis);
xair_status xair_flow_query_indirect(xair_flow_analysis *analysis,
                                     size_t site_index,
                                     const xair_flow_result **out_result);

#ifdef __cplusplus
}
#endif
#endif
