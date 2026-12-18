#ifndef XAIR_SYM_INDIRECT_H
#define XAIR_SYM_INDIRECT_H

#include "xair_sym/xair_sym.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t base;
    size_t size;
    uint32_t permissions;
} xair_sym_supplied_object;

typedef struct {
    const char *name;                 /* Lifted entry parameter, e.g. rcx. */
    const uint64_t *values;
    size_t value_count;
} xair_sym_supplied_register;

typedef struct {
    uint64_t address;
    uint16_t bits;                    /* 32 or 64, little endian. */
    const uint64_t *values;
    size_t value_count;
} xair_sym_supplied_pointer;

typedef struct {
    const xair_sym_supplied_object *objects;
    size_t object_count;
    const xair_sym_supplied_register *registers;
    size_t register_count;
    const xair_sym_supplied_pointer *pointers;
    size_t pointer_count;
} xair_sym_indirect_scenario;

/* Apply an observed or assumed state at an entry block. Objects are mapped
 * before pointers are written. Each list of values is an exact finite choice
 * under this scenario, not a claim about all possible driver invocations.
 * Existing binary mappings may be seeded without adding an object. On error
 * discard the partially modified state. */
xair_sym_status xair_sym_indirect_scenario_apply(
    xair_sym_context *context, xair_sym_state *state,
    const xair_module *module, xair_block_id entry,
    const xair_sym_indirect_scenario *scenario);

typedef struct {
    size_t reached_states;
    size_t unavailable_states;
    uint8_t model_complete;
    uint8_t graph_complete;
    uint8_t has_witness;
    uint64_t witness_target;
    xair_sym_explore_result exploration;
} xair_sym_indirect_path_result;

/* Explore from a supplied state and check the target expression after the
 * transfer block's operations. SAT is a feasible target under the scenario.
 * UNSAT requires complete exploration and a complete CFG; otherwise absence
 * is UNKNOWN. The result never turns a conditional model into a claim about
 * other driver states. The caller owns all arrays and the initial state. */
xair_sym_status xair_sym_verify_indirect_paths(
    xair_sym_state *initial, const xair_cfg *cfg, size_t indirect_index,
    const uint64_t *candidates, size_t count,
    const xair_sym_explore_options *options,
    xair_sym_sat *out_candidates, xair_sym_sat *out_other,
    xair_sym_indirect_path_result *out_result);

#ifdef __cplusplus
}
#endif
#endif
