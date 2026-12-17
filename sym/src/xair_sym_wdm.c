#include "xair_sym/xair_sym_wdm.h"
#include "xair_sym_internal.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define WDM_SLOT_SIZE UINT64_C(0x10000)
#define WDM_DEFAULT_BASE UINT64_C(0xffffa10000000000)
#define WDM_DEFAULT_USER_BASE UINT64_C(0x0000510000000000)
#define WDM_MAX_BUFFER_SIZE 65536u
#define WDM_DRIVER_OBJECT_SIZE 0x150u
#define WDM_DRIVER_MAJOR_OFFSET 0x70u
#define WDM_DRIVER_MAX_MAJOR 0x1bu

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
        (void)snprintf(name, sizeof(name), "wdm_%016" PRIx64 "_%zu_%zu",
            base, i, context->expression_count);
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

void xair_sym_wdm_driver_options_init(xair_sym_wdm_driver_options *options) {
    if (options == NULL) return;
    memset(options, 0, sizeof(*options));
    options->struct_size = (uint32_t)sizeof(*options);
}

xair_sym_status xair_sym_wdm_driver_entry_initialize(
    xair_sym_context *context, xair_sym_state *state,
    const xair_module *module, xair_block_id entry,
    const xair_sym_wdm_driver_options *options,
    xair_sym_wdm_driver_entry *out_entry) {
    xair_sym_wdm_driver_entry result = {0};
    xair_sym_status status;
    if (out_entry != NULL) memset(out_entry, 0, sizeof(*out_entry));
    if (context == NULL || state == NULL || module == NULL || options == NULL ||
        out_entry == NULL || options->struct_size != sizeof(*options) ||
        options->layout != XAIR_SYM_WDM_LAYOUT_X64_28000 ||
        state->context != context || state->module != module || state->block != entry ||
        state->abi != XAIR_CC_WIN64) return XAIR_SYM_ERR_BAD_ARG;
    result.driver_object = options->driver_object_base != 0 ?
        options->driver_object_base : WDM_DEFAULT_BASE + 8u * WDM_SLOT_SIZE;
    result.registry_path = options->registry_path_base != 0 ?
        options->registry_path_base : WDM_DEFAULT_BASE + 9u * WDM_SLOT_SIZE;
    if ((result.driver_object & (WDM_SLOT_SIZE - 1u)) != 0 ||
        (result.registry_path & (WDM_SLOT_SIZE - 1u)) != 0 ||
        result.driver_object < UINT64_C(0xffff800000000000) ||
        result.registry_path < UINT64_C(0xffff800000000000) ||
        result.driver_object > UINT64_MAX - WDM_DRIVER_OBJECT_SIZE ||
        result.registry_path > UINT64_MAX - 16u)
        return XAIR_SYM_ERR_BAD_ARG;
    status = map_symbolic_object(context, state, result.driver_object,
        WDM_DRIVER_OBJECT_SIZE, 3u);
    if (status == XAIR_SYM_OK)
        status = map_symbolic_object(context, state, result.registry_path, 16u, 3u);
    if (status == XAIR_SYM_OK && state->environment != NULL)
        status = xair_sym_environment_prepare_reentry(state, entry);
    if (status == XAIR_SYM_OK)
        status = bind_argument(context, state, module, entry,
            "rcx", "arg0", result.driver_object);
    if (status == XAIR_SYM_OK)
        status = bind_argument(context, state, module, entry,
            "rdx", "arg1", result.registry_path);
    if (status != XAIR_SYM_OK) return status;
    *out_entry = result;
    return XAIR_SYM_OK;
}

xair_sym_status xair_sym_wdm_dispatch_target(
    xair_sym_state *state, uint32_t layout, uint64_t driver_object,
    uint8_t major, uint64_t *out_target) {
    uint64_t value = 0, address;
    size_t i;
    if (out_target != NULL) *out_target = 0;
    if (state == NULL || out_target == NULL || state->abi != XAIR_CC_WIN64 ||
        layout != XAIR_SYM_WDM_LAYOUT_X64_28000 || major > WDM_DRIVER_MAX_MAJOR ||
        driver_object > UINT64_MAX - WDM_DRIVER_MAJOR_OFFSET -
            (uint64_t)major * 8u - 7u) return XAIR_SYM_ERR_BAD_ARG;
    address = driver_object + WDM_DRIVER_MAJOR_OFFSET + (uint64_t)major * 8u;
    for (i = 0; i < 8u; ++i) {
        xair_sym_expr_id byte;
        const xair_sym_expr *expression;
        if (xair_sym_memory_load8(state, address + i, &byte) != XAIR_SYM_OK)
            return XAIR_SYM_ERR_UNSUPPORTED;
        expression = state->context->expressions[byte];
        if (expression->kind != XAIR_SYM_EXPR_CONST || expression->bits != 8)
            return XAIR_SYM_ERR_UNSUPPORTED;
        value |= (expression->immediate & UINT64_C(0xff)) << (i * 8u);
    }
    if (value == 0) return XAIR_SYM_ERR_UNSUPPORTED;
    *out_target = value;
    return XAIR_SYM_OK;
}

xair_sym_status xair_sym_wdm_dispatch_target_expr(
    xair_sym_state *state, uint32_t layout, uint64_t driver_object,
    uint8_t major, xair_sym_expr_id *out_target) {
    uint64_t address;
    xair_sym_expr_id result = XAIR_SYM_INVALID_ID;
    size_t i;
    if (out_target != NULL) *out_target = XAIR_SYM_INVALID_ID;
    if (state == NULL || out_target == NULL || state->context == NULL ||
        state->abi != XAIR_CC_WIN64 ||
        layout != XAIR_SYM_WDM_LAYOUT_X64_28000 || major > WDM_DRIVER_MAX_MAJOR ||
        driver_object > UINT64_MAX - WDM_DRIVER_MAJOR_OFFSET -
            (uint64_t)major * 8u - 7u) return XAIR_SYM_ERR_BAD_ARG;
    address = driver_object + WDM_DRIVER_MAJOR_OFFSET + (uint64_t)major * 8u;
    for (i = 0; i < 8u; ++i) {
        xair_sym_expr_id byte;
        xair_sym_status status = xair_sym_memory_load8(state, address + i, &byte);
        if (status == XAIR_SYM_ERR_RANGE) return XAIR_SYM_ERR_UNSUPPORTED;
        if (status != XAIR_SYM_OK) return status;
        if (result == XAIR_SYM_INVALID_ID) {
            result = byte;
        } else {
            status = xair_sym_binary(state->context, XAIR_OP_CONCAT,
                (uint16_t)((i + 1u) * 8u), byte, result, &result);
            if (status != XAIR_SYM_OK) return status;
        }
    }
    *out_target = result;
    return XAIR_SYM_OK;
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
