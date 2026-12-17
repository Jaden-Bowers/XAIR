#include "xair_sym/xair_sym_wdm.h"
#include "../src/xair_sym_internal.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>

static uint64_t read_integer(xair_sym_context *context,
    xair_sym_state *state, uint64_t address, size_t bytes) {
    uint64_t result = 0;
    size_t i;
    for (i = 0; i < bytes; ++i) {
        xair_sym_expr_id expression;
        xair_sym_expr_view view;
        assert(xair_sym_memory_load8(state, address + i, &expression) == XAIR_SYM_OK);
        assert(xair_sym_expr_get(context, expression, &view) == XAIR_SYM_OK);
        assert(view.kind == XAIR_SYM_EXPR_CONST && view.bits == 8);
        result |= view.immediate << (i * 8u);
    }
    return result;
}

static void test_method(unsigned method, unsigned extension_length,
    unsigned input_length, unsigned output_length) {
    xair_module *module = NULL;
    xair_block_id entry;
    xair_value_id rcx, rdx;
    xair_sym_context *context = NULL;
    xair_sym_state *state = NULL;
    xair_sym_wdm_request_options options;
    xair_sym_wdm_request request;
    xair_sym_expr_id argument;
    xair_sym_expr_view view;
    xair_sym_taint_id taint;
    assert(xair_module_create(&module) == XAIR_OK);
    assert(xair_block_create(module, "dispatch", &entry) == XAIR_OK);
    assert(xair_block_add_param(module, entry, xair_type_addr(64), "rcx", &rcx) == XAIR_OK);
    assert(xair_block_add_param(module, entry, xair_type_addr(64), "rdx", &rdx) == XAIR_OK);
    assert(xair_set_return(module, entry, NULL, 0) == XAIR_OK);
    assert(xair_module_freeze(module) == XAIR_OK);
    assert(xair_sym_context_create(&context) == XAIR_SYM_OK);
    assert(xair_sym_state_create(context, module, entry, &state) == XAIR_SYM_OK);
    state->abi = XAIR_CC_WIN64;
    xair_sym_wdm_request_options_init(&options);
    options.layout = XAIR_SYM_WDM_LAYOUT_X64_28000;
    options.ioctl_code = 0x222000u | method;
    options.input_length = input_length;
    options.output_length = output_length;
    options.device_extension_length = extension_length;
    assert(xair_sym_wdm_dispatch_initialize(context, state, module, entry,
        &options, &request) == XAIR_SYM_OK);
    assert(request.device_object >= UINT64_C(0xffff800000000000));
    assert(request.irp >= UINT64_C(0xffff800000000000));
    if (request.type3_input != 0)
        assert(request.type3_input < UINT64_C(0x0000800000000000));
    if (request.user_buffer != 0)
        assert(request.user_buffer < UINT64_C(0x0000800000000000));
    assert(xair_sym_state_get_value(state, rcx, &argument) == XAIR_SYM_OK);
    assert(xair_sym_expr_get(context, argument, &view) == XAIR_SYM_OK);
    assert(view.kind == XAIR_SYM_EXPR_CONST && view.immediate == request.device_object);
    assert(xair_sym_state_get_value(state, rdx, &argument) == XAIR_SYM_OK);
    assert(xair_sym_expr_get(context, argument, &view) == XAIR_SYM_OK);
    assert(view.kind == XAIR_SYM_EXPR_CONST && view.immediate == request.irp);
    assert(read_integer(context, state, request.device_object + 0x40, 8) == request.device_extension);
    assert((request.device_extension != 0) == (extension_length != 0));
    assert(xair_sym_memory_load8(state, request.device_object + 0x120, &argument) == XAIR_SYM_OK);
    assert(read_integer(context, state, request.irp + 0xb8, 8) == request.io_stack);
    assert(read_integer(context, state, request.irp + 0x40, 1) == 1);
    assert(read_integer(context, state, request.io_stack, 1) == 0x0e);
    assert(read_integer(context, state, request.io_stack + 0x08, 4) == output_length);
    assert(read_integer(context, state, request.io_stack + 0x10, 4) == input_length);
    assert(read_integer(context, state, request.io_stack + 0x18, 4) == options.ioctl_code);
    if (method == 3u) {
        assert(request.system_buffer == 0 && request.type3_input != 0);
        assert(read_integer(context, state, request.io_stack + 0x20, 8) == request.type3_input);
        assert(read_integer(context, state, request.irp + 0x70, 8) == request.user_buffer);
    } else {
        assert((request.system_buffer != 0) == (input_length != 0 ||
            (method == 0u && output_length != 0)));
        assert(request.type3_input == 0);
        assert(read_integer(context, state, request.irp + 0x18, 8) == request.system_buffer);
    }
    assert(read_integer(context, state, request.irp + 0x08, 8) == request.mdl);
    assert((request.mdl != 0) == ((method == 1u || method == 2u) &&
        output_length != 0));
    if (input_length != 0) {
        assert(xair_sym_memory_load_taint8(state,
            method == 3u ? request.type3_input : request.system_buffer, &taint) == XAIR_SYM_OK);
        assert(taint != XAIR_SYM_TAINT_NONE);
    }
    if ((method == 1u || method == 2u) && output_length != 0) {
        assert(xair_sym_memory_load_taint8(state, request.user_buffer, &taint) == XAIR_SYM_OK);
        assert(taint != XAIR_SYM_TAINT_NONE);
        assert(xair_sym_memory_validate_range(state, request.user_buffer, 1u, 1u) == XAIR_SYM_OK);
        assert(xair_sym_memory_validate_range(state, request.user_buffer, 1u, 2u) ==
            (method == 1u ? XAIR_SYM_ERR_RANGE : XAIR_SYM_OK));
    }
    xair_sym_state_destroy(state);
    xair_sym_context_destroy(context);
    xair_module_destroy(module);
}

static void test_dispatch_state_handoff(void) {
    xair_module *module = NULL;
    xair_block_id setup, dispatch;
    xair_value_id setup_value, setup_rsp, setup_rcx, setup_rdx;
    xair_value_id rcx, rdx, dispatch_rsp;
    xair_sym_context *context = NULL;
    xair_sym_state *initial = NULL, *continued = NULL, *alternate = NULL;
    xair_sym_environment *environment = NULL;
    xair_sym_wdm_request_options options;
    xair_sym_wdm_request request;
    xair_sym_wdm_driver_options driver_options;
    xair_sym_wdm_driver_entry driver;
    xair_sym_expr_id value, condition, loaded, first_arg, second_arg;
    xair_sym_taint_id taint, actual_taint;
    xair_sym_object_id object;
    uint64_t target;
    assert(xair_module_create(&module) == XAIR_OK);
    assert(xair_block_create(module, "setup", &setup) == XAIR_OK);
    assert(xair_block_add_param(module, setup, xair_type_i(64),
        "setup_value", &setup_value) == XAIR_OK);
    assert(xair_block_add_param(module, setup, xair_type_addr(64),
        "rsp", &setup_rsp) == XAIR_OK);
    assert(xair_block_add_param(module, setup, xair_type_addr(64),
        "rcx", &setup_rcx) == XAIR_OK);
    assert(xair_block_add_param(module, setup, xair_type_addr(64),
        "rdx", &setup_rdx) == XAIR_OK);
    assert(xair_set_return(module, setup, NULL, 0) == XAIR_OK);
    assert(xair_block_create(module, "dispatch", &dispatch) == XAIR_OK);
    assert(xair_block_add_param(module, dispatch, xair_type_addr(64), "rcx", &rcx) == XAIR_OK);
    assert(xair_block_add_param(module, dispatch, xair_type_addr(64), "rdx", &rdx) == XAIR_OK);
    assert(xair_block_add_param(module, dispatch, xair_type_addr(64),
        "rsp", &dispatch_rsp) == XAIR_OK);
    assert(xair_set_return(module, dispatch, NULL, 0) == XAIR_OK);
    assert(xair_module_freeze(module) == XAIR_OK);
    assert(xair_sym_context_create(&context) == XAIR_SYM_OK);
    assert(xair_sym_state_create(context, module, setup, &initial) == XAIR_SYM_OK);
    initial->abi = XAIR_CC_WIN64;
    assert(xair_sym_environment_create_builtin_snapshot(context, XAIR_ARCH_X86_64,
        XAIR_CC_WIN64, XAIR_SYM_BUILTIN_MODEL_VERSION, UINT64_C(0x70000000),
        0x1000u, UINT64_C(0x90000000), &environment) == XAIR_SYM_OK);
    assert(xair_sym_state_attach_environment(initial, environment) == XAIR_SYM_OK);
    xair_sym_environment_destroy(environment);
    xair_sym_wdm_driver_options_init(&driver_options);
    driver_options.layout = XAIR_SYM_WDM_LAYOUT_X64_28000;
    assert(xair_sym_wdm_driver_entry_initialize(context, initial, module, setup,
        &driver_options, &driver) == XAIR_SYM_OK);
    assert(xair_sym_state_get_value(initial, setup_rcx, &value) == XAIR_SYM_OK);
    assert(xair_sym_state_get_value(initial, setup_rdx, &value) == XAIR_SYM_OK);
    assert(xair_sym_state_get_value(initial, setup_rsp, &value) == XAIR_SYM_OK);
    {
        xair_sym_expr_view view;
        assert(xair_sym_expr_get(context, value, &view) == XAIR_SYM_OK &&
            view.kind == XAIR_SYM_EXPR_CONST &&
            view.immediate == UINT64_C(0x70000fd8));
    }
    assert(xair_sym_wdm_dispatch_target(initial, driver_options.layout,
        driver.driver_object, 0x0eu, &target) == XAIR_SYM_ERR_UNSUPPORTED);
    assert(xair_sym_wdm_dispatch_target(initial, driver_options.layout,
        driver.driver_object, 0x1cu, &target) == XAIR_SYM_ERR_BAD_ARG);
    {
        xair_sym_expr_id choice, pointer_a, pointer_b, selected, target_expr, equals;
        xair_sym_expr_view view;
        xair_sym_sat sat;
        size_t byte_i;
        assert(xair_sym_wdm_dispatch_target_expr(initial, driver_options.layout,
            driver.driver_object, 0x0eu, &target_expr) == XAIR_SYM_OK);
        assert(xair_sym_expr_get(context, target_expr, &view) == XAIR_SYM_OK &&
            view.bits == 64u);
        assert(xair_sym_wdm_dispatch_target_expr(initial, driver_options.layout,
            driver.driver_object, 0x1cu, &target_expr) == XAIR_SYM_ERR_BAD_ARG &&
            target_expr == XAIR_SYM_INVALID_ID);
        assert(xair_sym_symbol(context, 1, "dispatch_choice", &choice) == XAIR_SYM_OK);
        assert(xair_sym_const(context, 64, UINT64_C(0x140001000), &pointer_a) == XAIR_SYM_OK);
        assert(xair_sym_const(context, 64, UINT64_C(0x140002000), &pointer_b) == XAIR_SYM_OK);
        assert(xair_sym_select(context, choice, pointer_a, pointer_b, &selected) == XAIR_SYM_OK);
        for (byte_i = 0; byte_i < 8u; ++byte_i) {
            assert(xair_sym_unary(context, XAIR_OP_EXTRACT, 8, selected,
                byte_i * 8u, &value) == XAIR_SYM_OK);
            assert(xair_sym_memory_store8(initial,
                driver.driver_object + 0xe0u + byte_i, value) == XAIR_SYM_OK);
        }
        assert(xair_sym_wdm_dispatch_target(initial, driver_options.layout,
            driver.driver_object, 0x0eu, &target) == XAIR_SYM_ERR_UNSUPPORTED);
        assert(xair_sym_wdm_dispatch_target_expr(initial, driver_options.layout,
            driver.driver_object, 0x0eu, &target_expr) == XAIR_SYM_OK);
        {
            uint64_t possible[2] = {UINT64_C(0x140001000), UINT64_C(0x140002000)};
            xair_sym_sat feasible[2], other;
            assert(xair_sym_check_target_set(initial, target_expr, possible, 2,
                feasible, &other) == XAIR_SYM_OK);
            assert(feasible[0] == XAIR_SYM_SAT && feasible[1] == XAIR_SYM_SAT &&
                other == XAIR_SYM_UNSAT);
        }
        assert(xair_sym_binary(context, XAIR_OP_EQ, 1, target_expr,
            pointer_a, &equals) == XAIR_SYM_OK);
        assert(xair_sym_check_full(initial, equals, &sat, NULL, 0,
            NULL, NULL) == XAIR_SYM_OK && sat == XAIR_SYM_SAT);
        assert(xair_sym_binary(context, XAIR_OP_EQ, 1, target_expr,
            pointer_b, &equals) == XAIR_SYM_OK);
        assert(xair_sym_check_full(initial, equals, &sat, NULL, 0,
            NULL, NULL) == XAIR_SYM_OK && sat == XAIR_SYM_SAT);
        assert(xair_sym_const(context, 64, UINT64_C(0x140003000),
            &value) == XAIR_SYM_OK);
        assert(xair_sym_binary(context, XAIR_OP_EQ, 1, target_expr,
            value, &equals) == XAIR_SYM_OK);
        assert(xair_sym_check_full(initial, equals, &sat, NULL, 0,
            NULL, NULL) == XAIR_SYM_OK && sat == XAIR_SYM_UNSAT);
        {
            xair_sym_state *symbolic_reentry = NULL;
            assert(xair_sym_state_reenter(initial, dispatch,
                &symbolic_reentry) == XAIR_SYM_OK);
            assert(xair_sym_wdm_dispatch_target_expr(symbolic_reentry,
                driver_options.layout, driver.driver_object, 0x0eu,
                &target_expr) == XAIR_SYM_OK);
            assert(xair_sym_binary(context, XAIR_OP_EQ, 1, target_expr,
                pointer_a, &equals) == XAIR_SYM_OK);
            assert(xair_sym_check_full(symbolic_reentry, equals, &sat,
                NULL, 0, NULL, NULL) == XAIR_SYM_OK && sat == XAIR_SYM_SAT);
            xair_sym_state_destroy(symbolic_reentry);
        }
    }
    {
        size_t byte_i;
        for (byte_i = 0; byte_i < 8u; ++byte_i) {
            assert(xair_sym_const(context, 8,
                (UINT64_C(0x140001000) >> (byte_i * 8u)) & 0xffu,
                &value) == XAIR_SYM_OK);
            assert(xair_sym_memory_store8(initial,
                driver.driver_object + 0xe0u + byte_i, value) == XAIR_SYM_OK);
        }
    }
    assert(xair_sym_wdm_dispatch_target(initial, driver_options.layout,
        driver.driver_object, 0x0eu, &target) == XAIR_SYM_OK &&
        target == UINT64_C(0x140001000));
    assert(xair_sym_const(context, 8, 0x77u, &value) == XAIR_SYM_OK);
    assert(xair_sym_memory_store8(initial, UINT64_C(0x70000f00), value) == XAIR_SYM_OK);
    assert(xair_sym_const(context, 64, 7u, &value) == XAIR_SYM_OK);
    assert(xair_sym_state_set_value(initial, setup_value, value) == XAIR_SYM_OK);
    assert(xair_sym_taint_source(context, "setup_input", &taint) == XAIR_SYM_OK);
    assert(xair_sym_state_set_taint(initial, setup_value, taint) == XAIR_SYM_OK);
    assert(xair_sym_symbol(context, 1, "setup_condition", &condition) == XAIR_SYM_OK);
    assert(xair_sym_state_assume(initial, condition) == XAIR_SYM_OK);
    assert(xair_sym_object_add(initial, UINT64_C(0x50000000), 16u, 3u, &object) == XAIR_SYM_OK);
    assert(xair_sym_const(context, 8, 0x5au, &value) == XAIR_SYM_OK);
    assert(xair_sym_memory_store8(initial, UINT64_C(0x50000000), value) == XAIR_SYM_OK);
    initial->completeness = XAIR_SYM_INCOMPLETE;
    initial->unresolved_operations = 2;
    initial->depth = 12;
    initial->terminate_requested = 1;
    initial->control_taint = taint;
    initial->control_scope_count = 1;
    assert(xair_sym_state_reenter(initial, (xair_block_id)xair_module_block_count(module),
        &continued) == XAIR_SYM_ERR_BAD_ARG && continued == NULL);
    assert(xair_sym_state_reenter(initial, dispatch, &continued) == XAIR_SYM_OK);
    assert(xair_sym_state_reenter(initial, dispatch, &alternate) == XAIR_SYM_OK);
    assert(xair_sym_state_get_value(continued, rcx, &first_arg) == XAIR_SYM_OK);
    assert(xair_sym_state_get_value(alternate, rcx, &second_arg) == XAIR_SYM_OK);
    assert(first_arg != second_arg);
    xair_sym_state_destroy(alternate);
    assert(continued->block == dispatch && continued->depth == 0 &&
        continued->terminate_requested == 0 && continued->control_scope_count == 0 &&
        continued->control_taint == taint);
    assert(continued->completeness == XAIR_SYM_INCOMPLETE &&
        continued->unresolved_operations == 2 &&
        continued->constraints == initial->constraints);
    assert(xair_sym_wdm_dispatch_target(continued, driver_options.layout,
        driver.driver_object, 0x0eu, &target) == XAIR_SYM_OK &&
        target == UINT64_C(0x140001000));
    assert(xair_sym_state_get_value(continued, setup_value, &value) == XAIR_SYM_ERR_BAD_ARG);
    assert(xair_sym_state_get_value(continued, dispatch_rsp, &value) == XAIR_SYM_OK);
    {
        xair_sym_expr_view view;
        assert(xair_sym_expr_get(context, value, &view) == XAIR_SYM_OK);
        assert(view.kind == XAIR_SYM_EXPR_CONST && view.immediate == UINT64_C(0x70000fd8));
    }
    assert(xair_sym_memory_load8(continued, UINT64_C(0x70000f00), &loaded) == XAIR_SYM_ERR_RANGE);
    assert(read_integer(context, initial, UINT64_C(0x70000f00), 1u) == 0x77u);
    assert(xair_sym_state_get_taint(continued, setup_value, &actual_taint) == XAIR_SYM_OK &&
        actual_taint == XAIR_SYM_TAINT_NONE);
    assert(xair_sym_state_get_value(initial, setup_value, &value) == XAIR_SYM_OK);
    assert(xair_sym_state_get_taint(initial, setup_value, &actual_taint) == XAIR_SYM_OK &&
        actual_taint == taint);
    assert(read_integer(context, continued, UINT64_C(0x50000000), 1u) == 0x5au);
    assert(xair_sym_const(context, 8, 0xa5u, &value) == XAIR_SYM_OK);
    assert(xair_sym_memory_store8(continued, UINT64_C(0x50000000), value) == XAIR_SYM_OK);
    assert(read_integer(context, initial, UINT64_C(0x50000000), 1u) == 0x5au);
    xair_sym_wdm_request_options_init(&options);
    options.layout = XAIR_SYM_WDM_LAYOUT_X64_28000;
    options.ioctl_code = 0x222000u;
    options.input_length = 4u;
    options.output_length = 8u;
    assert(xair_sym_wdm_dispatch_initialize(context, continued, module, dispatch,
        &options, &request) == XAIR_SYM_OK);
    assert(read_integer(context, continued, request.io_stack + 0x18u, 4u) ==
        options.ioctl_code);
    assert(xair_sym_state_get_value(continued, rcx, &loaded) == XAIR_SYM_OK);
    assert(xair_sym_state_get_value(continued, rdx, &loaded) == XAIR_SYM_OK);
    assert(continued->completeness == XAIR_SYM_INCOMPLETE &&
        continued->unresolved_operations == 2);
    xair_sym_state_destroy(continued);
    xair_sym_state_destroy(initial);
    xair_sym_context_destroy(context);
    xair_module_destroy(module);
}

int main(void) {
    unsigned method;
    xair_sym_process_options process;
    xair_sym_wdm_process_options_init(&process);
    assert(process.abi == XAIR_CC_WIN64);
    assert(process.stack_base >= UINT64_C(0xffff800000000000));
    assert(process.gs_base >= UINT64_C(0xffff800000000000));
    assert(process.heap_base >= UINT64_C(0xffff800000000000));
    for (method = 0; method < 4; ++method) test_method(method, 4096, 4, 8);
    test_method(0, 0, 4, 8);
    test_method(1, 4096, 0, 0);
    test_dispatch_state_handoff();
    puts("wdm request layout tests passed");
    return 0;
}
