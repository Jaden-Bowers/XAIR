#include "xair_sym/xair_sym.h"

#include <assert.h>
#include <string.h>

int main(void) {
    static uint8_t code[] = {0xff, 0xd0, 0xc3}; /* call rax; ret */
    xair_binary_segment segment;
    xair_binary_view view;
    xair_cfg_options options;
    xair_cfg_builder *builder = NULL;
    xair_cfg *cfg = NULL;
    xair_cfg_stats stats;
    xair_error error;
    const xair_indirect_resolution *site;
    const xair_cfg_edge *edge;
    const xair_cfg_node *node;
    xair_sym_context *context = NULL;
    xair_sym_state *state = NULL;
    xair_sym_expr_id target, constant, equal;
    uint64_t candidates[] = {0x2000, 0x3000};
    xair_sym_sat feasible[2], other;

    memset(&segment, 0, sizeof(segment));
    segment.va = 0x1000;
    segment.mem_size = sizeof(code);
    segment.file_size = sizeof(code);
    segment.perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
    segment.bytes = code;
    memset(&view, 0, sizeof(view));
    view.format = XAIR_BINARY_FORMAT_ELF;
    view.arch = XAIR_ARCH_X86_64;
    view.entry = segment.va;
    view.segments = &segment;
    view.segment_count = 1;
    memset(&options, 0, sizeof(options));
    options.arch = view.arch;
    options.entry = view.entry;
    options.max_block_bytes = 32;
    options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
    options.decoder = XAIR_CFG_DECODER_ZYDIS_MINI;
    memset(&stats, 0, sizeof(stats));
    memset(&error, 0, sizeof(error));
    assert(xair_cfg_builder_create(&view, &options, &builder) == XAIR_OK);
    assert(xair_cfg_add_root(builder, view.entry) == XAIR_OK);
    assert(xair_cfg_build(builder, &cfg, &stats, &error) == XAIR_OK);
    xair_cfg_builder_destroy(builder);
    assert(xair_cfg_indirect_count(cfg) == 1);
    site = xair_cfg_get_indirect(cfg, 0);
    assert(site != NULL && site->target_expr != XAIR_INVALID_ID);
    edge = xair_cfg_get_edge(cfg, site->edge);
    assert(edge != NULL);
    node = xair_cfg_get_node(cfg, edge->src);
    assert(node != NULL);
    assert(xair_sym_context_create(&context) == XAIR_SYM_OK);
    assert(xair_sym_state_create(context, xair_cfg_module(cfg), node->ir_block,
                                 &state) == XAIR_SYM_OK);
    assert(xair_sym_symbol(context, 64, "indirect_target", &target) == XAIR_SYM_OK);
    assert(xair_sym_state_set_value(state, site->target_expr, target) == XAIR_SYM_OK);
    assert(xair_sym_const(context, 64, candidates[0], &constant) == XAIR_SYM_OK);
    assert(xair_sym_binary(context, XAIR_OP_EQ, 1, target, constant, &equal) == XAIR_SYM_OK);
    assert(xair_sym_state_assume(state, equal) == XAIR_SYM_OK);
    assert(xair_sym_check_cfg_indirect_targets(state, cfg, 0, candidates, 2,
                                                feasible, &other) == XAIR_SYM_OK);
    assert(feasible[0] == XAIR_SYM_SAT);
    assert(feasible[1] == XAIR_SYM_UNSAT);
    assert(other == XAIR_SYM_UNSAT);

    xair_sym_state_destroy(state);
    xair_sym_context_destroy(context);
    xair_cfg_destroy(cfg);
    return 0;
}
