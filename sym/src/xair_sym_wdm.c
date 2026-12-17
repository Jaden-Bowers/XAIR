#include "xair_sym/xair_sym_wdm.h"
#include "xair_sym_internal.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define WDM_SLOT_SIZE UINT64_C(0x10000)
#define WDM_DEFAULT_BASE UINT64_C(0xffffa10000000000)
#define WDM_DEFAULT_USER_BASE UINT64_C(0x0000510000000000)
#define WDM_MAX_BUFFER_SIZE 65536u

static xair_sym_status map_symbolic_object(xair_sym_context *context,
    xair_sym_state *state, uint64_t base, size_t size, uint32_t permissions) {
    xair_sym_object_id object;
    size_t i;
    xair_sym_status status = xair_sym_object_add(state, base, size, permissions, &object);
    if (status != XAIR_SYM_OK) return status;
    (void)object;
    for (i = 0; i < size; ++i) {
        char name[96];
        xair_sym_expr_id value;
        (void)snprintf(name, sizeof(name), "wdm_%016" PRIx64 "_%zu", base, i);
        status = xair_sym_symbol(context, 8, name, &value);
        if (status == XAIR_SYM_OK) status = xair_sym_memory_initialize8(state, base + i, value);
        if (status != XAIR_SYM_OK) return status;
    }
    return XAIR_SYM_OK;
}

static xair_sym_status store_integer(xair_sym_context *context,
    xair_sym_state *state, uint64_t address, uint64_t value, size_t bytes) {
    size_t i;
    for (i = 0; i < bytes; ++i) {
        xair_sym_expr_id byte;
        xair_sym_status status = xair_sym_const(context, 8,
            (value >> (i * 8u)) & UINT64_C(0xff), &byte);
        if (status == XAIR_SYM_OK)
            status = xair_sym_memory_store8(state, address + i, byte);
        if (status != XAIR_SYM_OK) return status;
    }
    return XAIR_SYM_OK;
}

static xair_sym_status taint_input(xair_sym_context *context,
    xair_sym_state *state, uint64_t address, size_t size) {
    xair_sym_taint_details details;
    xair_sym_taint_id taint;
    size_t i;
    xair_sym_status status;
    if (size == 0) return XAIR_SYM_OK;
    memset(&details, 0, sizeof(details));
    details.category = XAIR_SYM_TAINT_CATEGORY_USER;
    details.source_address = address;
    details.byte_length = size;
    status = xair_sym_taint_source_ex(context, "wdm_ioctl_input", &details, &taint);
    if (status != XAIR_SYM_OK) return status;
    for (i = 0; i < size; ++i) {
        status = xair_sym_memory_initialize_taint8(state, address + i, taint);
        if (status != XAIR_SYM_OK) return status;
    }
    return XAIR_SYM_OK;
}

static xair_sym_status bind_argument(xair_sym_context *context,
    xair_sym_state *state, const xair_module *module, xair_block_id entry,
    const char *register_name, const char *argument_name, uint64_t address) {
    size_t i, count = xair_block_param_count(module, entry);
    for (i = 0; i < count; ++i) {
        xair_value_id parameter;
        xair_type type;
        const char *name;
        xair_sym_expr_id value;
        xair_sym_status status;
        if (xair_block_param_value(module, entry, i, &parameter) != XAIR_OK)
            return XAIR_SYM_ERR_BAD_ARG;
        name = xair_value_name(module, parameter);
        if (name == NULL || (strcmp(name, register_name) != 0 &&
            strcmp(name, argument_name) != 0)) continue;
        type = xair_value_type(module, parameter);
        if ((type.kind != XAIR_TYPE_INT && type.kind != XAIR_TYPE_ADDR) || type.bits != 64)
            return XAIR_SYM_ERR_UNSUPPORTED;
        status = xair_sym_const(context, 64, address, &value);
        if (status == XAIR_SYM_OK)
            status = xair_sym_state_set_value(state, parameter, value);
        if (status != XAIR_SYM_OK) return status;
    }
    return XAIR_SYM_OK;
}

void xair_sym_wdm_request_options_init(xair_sym_wdm_request_options *options) {
    if (options == NULL) return;
    memset(options, 0, sizeof(*options));
    options->struct_size = (uint32_t)sizeof(*options);
    options->device_extension_length = 4096u;
}

void xair_sym_wdm_process_options_init(xair_sym_process_options *options) {
    if (options == NULL) return;
    xair_sym_process_options_init(options, XAIR_ARCH_X86_64);
    options->abi = XAIR_CC_WIN64;
    options->stack_base = UINT64_C(0xffffa20000000000);
    options->gs_base = UINT64_C(0xffffa30000000000);
    options->heap_base = UINT64_C(0xffffa40000000000);
}

xair_sym_status xair_sym_wdm_dispatch_initialize(
    xair_sym_context *context, xair_sym_state *state,
    const xair_module *module, xair_block_id entry,
    const xair_sym_wdm_request_options *options,
    xair_sym_wdm_request *out_request) {
    xair_sym_wdm_request r = {0};
    uint64_t base, user_base;
    unsigned method;
    size_t system_size = 0, type3_size = 0, user_size = 0, input_size;
    xair_sym_status status;
    if (out_request != NULL) memset(out_request, 0, sizeof(*out_request));
    if (context == NULL || state == NULL || module == NULL || options == NULL ||
        out_request == NULL || options->struct_size != sizeof(*options) ||
        options->layout != XAIR_SYM_WDM_LAYOUT_X64_28000 ||
        state->context != context || state->module != module || state->block != entry ||
        state->abi != XAIR_CC_WIN64 ||
        options->device_extension_length > WDM_MAX_BUFFER_SIZE ||
        options->input_length > WDM_MAX_BUFFER_SIZE ||
        options->output_length > WDM_MAX_BUFFER_SIZE)
        return XAIR_SYM_ERR_BAD_ARG;
    base = options->object_base != 0 ? options->object_base : WDM_DEFAULT_BASE;
    user_base = options->user_base != 0 ? options->user_base : WDM_DEFAULT_USER_BASE;
    if ((base & (WDM_SLOT_SIZE - 1u)) != 0 ||
        (user_base & (WDM_SLOT_SIZE - 1u)) != 0 ||
        base < UINT64_C(0xffff800000000000) ||
        base > UINT64_MAX - 8u * WDM_SLOT_SIZE ||
        user_base >= UINT64_C(0x0000800000000000) - 2u * WDM_SLOT_SIZE)
        return XAIR_SYM_ERR_BAD_ARG;
    method = options->ioctl_code & 3u;
    input_size = options->input_length;
    r.device_object = base;
    if (options->device_extension_length != 0)
        r.device_extension = base + WDM_SLOT_SIZE;
    r.irp = base + 2u * WDM_SLOT_SIZE;
    r.io_stack = base + 3u * WDM_SLOT_SIZE;
    if (method != 3u) r.system_buffer = base + 4u * WDM_SLOT_SIZE;
    if (method == 3u) r.type3_input = user_base;
    if (method != 0u) r.user_buffer = user_base + WDM_SLOT_SIZE;
    if ((method == 1u || method == 2u) && options->output_length != 0)
        r.mdl = base + 7u * WDM_SLOT_SIZE;
    if (method == 0u)
        system_size = options->input_length > options->output_length ?
            options->input_length : options->output_length;
    else if (method == 1u || method == 2u)
        system_size = options->input_length;
    else type3_size = options->input_length;
    if (method != 0u) user_size = options->output_length;
    if (system_size == 0) r.system_buffer = 0;
    if (type3_size == 0) r.type3_input = 0;
    if (user_size == 0) r.user_buffer = 0;
    status = map_symbolic_object(context, state, r.device_object, 0x200u, 3u);
    if (status == XAIR_SYM_OK && r.device_extension != 0)
        status = map_symbolic_object(context, state, r.device_extension,
            options->device_extension_length, 3u);
    if (status == XAIR_SYM_OK) status = map_symbolic_object(context, state, r.irp, 0x200u, 3u);
    if (status == XAIR_SYM_OK) status = map_symbolic_object(context, state, r.io_stack, 0x80u, 3u);
    if (status == XAIR_SYM_OK && r.mdl != 0)
        status = map_symbolic_object(context, state, r.mdl, 0x80u, 3u);
    if (status == XAIR_SYM_OK && system_size != 0)
        status = map_symbolic_object(context, state, r.system_buffer, system_size, 3u);
    if (status == XAIR_SYM_OK && type3_size != 0)
        status = map_symbolic_object(context, state, r.type3_input, type3_size, 3u);
    if (status == XAIR_SYM_OK && user_size != 0)
        status = map_symbolic_object(context, state, r.user_buffer, user_size,
            method == 1u ? 1u : 3u);
    if (status != XAIR_SYM_OK) return status;
    status = store_integer(context, state, r.device_object + 0x40u, r.device_extension, 8u);
    if (status == XAIR_SYM_OK) status = store_integer(context, state, r.irp + 0x08u, r.mdl, 8u);
    if (status == XAIR_SYM_OK) status = store_integer(context, state, r.irp + 0x18u, r.system_buffer, 8u);
    if (status == XAIR_SYM_OK) status = store_integer(context, state, r.irp + 0x40u, 1u, 1u);
    if (status == XAIR_SYM_OK && method == 3u)
        status = store_integer(context, state, r.irp + 0x70u, r.user_buffer, 8u);
    if (status == XAIR_SYM_OK) status = store_integer(context, state, r.irp + 0xb8u, r.io_stack, 8u);
    if (status == XAIR_SYM_OK) status = store_integer(context, state, r.io_stack, 0x0eu, 1u);
    if (status == XAIR_SYM_OK) status = store_integer(context, state, r.io_stack + 0x08u, options->output_length, 4u);
    if (status == XAIR_SYM_OK) status = store_integer(context, state, r.io_stack + 0x10u, options->input_length, 4u);
    if (status == XAIR_SYM_OK) status = store_integer(context, state, r.io_stack + 0x18u, options->ioctl_code, 4u);
    if (status == XAIR_SYM_OK && method == 3u)
        status = store_integer(context, state, r.io_stack + 0x20u, r.type3_input, 8u);
    if (status == XAIR_SYM_OK) status = taint_input(context, state,
        method == 3u ? r.type3_input : r.system_buffer, input_size);
    if (status == XAIR_SYM_OK && (method == 1u || method == 2u))
        status = taint_input(context, state, r.user_buffer, user_size);
    if (status == XAIR_SYM_OK) status = bind_argument(context, state, module, entry,
        "rcx", "arg0", r.device_object);
    if (status == XAIR_SYM_OK) status = bind_argument(context, state, module, entry,
        "rdx", "arg1", r.irp);
    if (status != XAIR_SYM_OK) return status;
    *out_request = r;
    return XAIR_SYM_OK;
}
