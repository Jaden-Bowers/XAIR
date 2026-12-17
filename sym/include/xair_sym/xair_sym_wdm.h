#ifndef XAIR_SYM_WDM_H
#define XAIR_SYM_WDM_H

#include "xair_sym/xair_sym.h"

#ifdef __cplusplus
extern "C" {
#endif

/* This layout was checked against the x64 WDK 10.0.28000 headers. The caller
 * must select it explicitly; no layout is inferred from a PE image. */
#define XAIR_SYM_WDM_LAYOUT_X64_28000 1u

typedef struct {
    uint32_t struct_size;
    uint32_t layout;
    uint32_t ioctl_code;
    uint32_t input_length;
    uint32_t output_length;
    uint32_t device_extension_length;
    uint64_t object_base;
    uint64_t user_base;
} xair_sym_wdm_request_options;

typedef struct {
    uint64_t device_object;
    uint64_t device_extension;
    uint64_t irp;
    uint64_t io_stack;
    uint64_t system_buffer;
    uint64_t type3_input;
    uint64_t user_buffer;
    uint64_t mdl;
} xair_sym_wdm_request;

typedef struct {
    uint32_t struct_size;
    uint32_t layout;
    uint64_t driver_object_base;
    uint64_t registry_path_base;
} xair_sym_wdm_driver_options;

typedef struct {
    uint64_t driver_object;
    uint64_t registry_path;
} xair_sym_wdm_driver_entry;

void xair_sym_wdm_request_options_init(xair_sym_wdm_request_options *options);
void xair_sym_wdm_process_options_init(xair_sym_process_options *options);
void xair_sym_wdm_driver_options_init(xair_sym_wdm_driver_options *options);

/* Seed DriverEntry's DriverObject and RegistryPath arguments. An attached
 * process environment also supplies a fresh stack and entry registers.
 * Kernel-owned fields are symbolic until the driver establishes them. On
 * error, discard the partially initialized state. */
xair_sym_status xair_sym_wdm_driver_entry_initialize(
    xair_sym_context *context, xair_sym_state *state,
    const xair_module *module, xair_block_id entry,
    const xair_sym_wdm_driver_options *options,
    xair_sym_wdm_driver_entry *out_entry);

/* Read a literal dispatch pointer written to MajorFunction[major]. Returns
 * unsupported when any byte is unknown or the slot is unavailable. */
xair_sym_status xair_sym_wdm_dispatch_target(
    xair_sym_state *state, uint32_t layout, uint64_t driver_object,
    uint8_t major, uint64_t *out_target);

/* Return the complete 64-bit MajorFunction pointer as an expression. A
 * consumer can compare it with candidate entry addresses using
 * xair_sym_check_full; a symbolic slot has no single concrete target. */
xair_sym_status xair_sym_wdm_dispatch_target_expr(
    xair_sym_state *state, uint32_t layout, uint64_t driver_object,
    uint8_t major, xair_sym_expr_id *out_target);

/* Seed a dispatch entry for a user-mode DeviceIoControl request. The caller
 * retains ownership of state. On error, discard the partially initialized
 * state. Unspecified object bytes remain symbolic; unsupported layouts fail. */
xair_sym_status xair_sym_wdm_dispatch_initialize(
    xair_sym_context *context, xair_sym_state *state,
    const xair_module *module, xair_block_id entry,
    const xair_sym_wdm_request_options *options,
    xair_sym_wdm_request *out_request);

#ifdef __cplusplus
}
#endif

#endif
