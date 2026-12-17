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
    puts("wdm request layout tests passed");
    return 0;
}
