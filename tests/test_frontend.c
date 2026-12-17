#include "xair/xair_binary.h"
#include "xair/xair_frontend.h"
#include "xair/xair_platform.h"
#include "../src/xair_x86_decode.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void require_ok(xair_status status) {
    if (status != XAIR_OK) {
        fprintf(stderr, "unexpected status: %s\n", xair_status_name(status));
        assert(status == XAIR_OK);
    }
}

static void put_le16(uint8_t *bytes, size_t offset, uint16_t value) {
    bytes[offset] = (uint8_t)(value & 0xffu);
    bytes[offset + 1u] = (uint8_t)(value >> 8u);
}

static void put_le32(uint8_t *bytes, size_t offset, uint32_t value) {
    bytes[offset] = (uint8_t)(value & 0xffu);
    bytes[offset + 1u] = (uint8_t)((value >> 8u) & 0xffu);
    bytes[offset + 2u] = (uint8_t)((value >> 16u) & 0xffu);
    bytes[offset + 3u] = (uint8_t)(value >> 24u);
}

static void put_le64(uint8_t *bytes, size_t offset, uint64_t value) {
    put_le32(bytes, offset, (uint32_t)(value & UINT32_C(0xffffffff)));
    put_le32(bytes, offset + 4u, (uint32_t)(value >> 32u));
}

static void write_fixture_file(const char *path, const uint8_t *bytes, size_t size) {
    FILE *file = fopen(path, "wb");

    assert(file != NULL);
    assert(fwrite(bytes, 1, size, file) == size);
    assert(fclose(file) == 0);
}

static const xair_binary_symbol *find_binary_symbol(const xair_binary_view *view, uint64_t va) {
    size_t i;

    for (i = 0; i < view->symbol_count; ++i) {
        if (view->symbols[i].va == va) {
            return &view->symbols[i];
        }
    }
    return NULL;
}

typedef struct { int iterations; int failures; } decoder_stress_argument;

typedef struct {
    xair_mutex mutex;
    xair_condition condition;
    int ready;
    int released;
} condition_test_state;

static int condition_wait_worker(void *opaque) {
    condition_test_state *state = (condition_test_state *)opaque;
    xair_mutex_lock(&state->mutex);
    state->ready = 1;
    xair_condition_signal(&state->condition);
    while (!state->released) xair_condition_wait(&state->condition, &state->mutex);
    xair_mutex_unlock(&state->mutex);
    return 17;
}

static void test_platform_condition_and_thread_contract(void) {
    condition_test_state state;
    xair_thread thread;
    xair_thread inactive;
    int result = 0;
    memset(&state, 0, sizeof(state));
    memset(&thread, 0, sizeof(thread));
    memset(&inactive, 0, sizeof(inactive));
    assert(xair_mutex_init(&state.mutex));
    assert(xair_condition_init(&state.condition));
    assert(!xair_thread_create(NULL, condition_wait_worker, &state));
    assert(!xair_thread_create(&thread, NULL, &state));
    assert(!xair_thread_join(NULL, &result));
    assert(!xair_thread_join(&inactive, &result));
    assert(xair_thread_create(&thread, condition_wait_worker, &state));
    xair_mutex_lock(&state.mutex);
    while (!state.ready) xair_condition_wait(&state.condition, &state.mutex);
    state.released = 1;
    xair_condition_broadcast(&state.condition);
    xair_mutex_unlock(&state.mutex);
    assert(xair_thread_join(&thread, &result));
    assert(result == 17);
    assert(!xair_thread_join(&thread, &result));
    xair_sleep_milliseconds(1u);
    xair_condition_destroy(&state.condition);
    xair_mutex_destroy(&state.mutex);
}

static int decoder_stress_worker(void *opaque) {
    static const uint8_t bytes[] = {0x48, 0x89, 0xd8, 0xc3};
    decoder_stress_argument *argument = (decoder_stress_argument *)opaque;
    int i;
    for (i = 0; i < argument->iterations; ++i) {
        xair_module *module = NULL;
        xair_image image;
        xair_lift_options options;
        xair_lift_result result;
        memset(&options, 0, sizeof(options));
        options.arch = XAIR_ARCH_X86_64;
        options.address = UINT64_C(0x1000);
        options.max_instructions = 4;
        if (xair_module_create(&module) != XAIR_OK ||
            xair_image_init(&image, bytes, sizeof(bytes), UINT64_C(0x1000)) != XAIR_OK ||
            xair_lift_basic_block(module, &image, &options, &result) != XAIR_OK) argument->failures++;
        xair_module_destroy(module);
    }
    return argument->failures;
}

static void test_concurrent_decoder_initialization_and_diagnostics(void) {
    enum { THREAD_COUNT = 12 };
    xair_thread threads[THREAD_COUNT];
    decoder_stress_argument arguments[THREAD_COUNT];
    size_t i;
    for (i = 0; i < THREAD_COUNT; ++i) {
        arguments[i].iterations = 100;
        arguments[i].failures = 0;
        assert(xair_thread_create(&threads[i], decoder_stress_worker, &arguments[i]));
    }
    for (i = 0; i < THREAD_COUNT; ++i) {
        int result = -1;
        assert(xair_thread_join(&threads[i], &result));
        assert(result == 0);
        assert(arguments[i].failures == 0);
    }
    {
        static const uint8_t bytes[] = {0xc3};
        xair_module *module = NULL;
        xair_image image;
        xair_lift_options options;
        xair_lift_result lift;
        xair_analysis_result analysis;
        xair_diagnostic diagnostic;
        xair_cancel_token *token = NULL;
        memset(&options, 0, sizeof(options));
        require_ok(xair_cancel_token_create(&token));
        xair_cancel_token_request(token);
        options.analysis.cancel_token = token;
        options.arch = XAIR_ARCH_X86_64;
        options.address = UINT64_C(0x2000);
        require_ok(xair_module_create(&module));
        require_ok(xair_image_init(&image, bytes, sizeof(bytes), options.address));
        assert(xair_lift_basic_block_ex(module, &image, &options, &lift, &analysis, &diagnostic) == XAIR_ERR_CANCELED);
        assert(analysis.state == XAIR_ANALYSIS_CANCELED);
        assert(diagnostic.status == XAIR_ERR_CANCELED);
        assert(diagnostic.stage == XAIR_STAGE_LIFT);
        assert(diagnostic.address == options.address);
        {
            static const uint8_t binary_bytes[] = {0x7f, 'E', 'L', 'F'};
            const char *path = "xair_canceled_loader_test.bin";
            xair_binary_load_options load_options;
            xair_binary_view view;
            write_fixture_file(path, binary_bytes, sizeof(binary_bytes));
            xair_binary_load_options_init(&load_options);
            load_options.analysis.cancel_token = token;
            assert(xair_binary_view_load_path_ex(path, &load_options, &view,
                &analysis, &diagnostic) == XAIR_ERR_CANCELED);
            assert(analysis.state == XAIR_ANALYSIS_CANCELED);
            assert(diagnostic.status == XAIR_ERR_CANCELED);
            assert(diagnostic.stage == XAIR_STAGE_LOADER);
            xair_cancel_token_reset(token);
            load_options.analysis.max_bytes = 1;
            assert(xair_binary_view_load_path_ex(path, &load_options, &view,
                &analysis, &diagnostic) == XAIR_ERR_RESOURCE_LIMIT);
            assert(analysis.state == XAIR_ANALYSIS_LIMITED);
            assert(diagnostic.status == XAIR_ERR_RESOURCE_LIMIT);
            assert(diagnostic.stage == XAIR_STAGE_LOADER);
            remove(path);
        }
        xair_cancel_token_destroy(token);
        xair_module_destroy(module);
    }
}

static size_t return_index_for_value(const xair_lift_result *result, xair_value_id value) {
    size_t i;

    for (i = 0; i < result->return_count; ++i) {
        if (result->return_values[i] == value) {
            return i;
        }
    }
    assert(0 && "return value not found");
    return 0;
}

static xair_value_id output_reg_value(const xair_lift_result *result, xair_x86_reg reg) {
    size_t i;

    for (i = 0; i < result->output_reg_count; ++i) {
        if (result->output_regs[i].reg == reg) {
            return result->output_regs[i].value;
        }
    }
    assert(0 && "output register not found");
    return XAIR_INVALID_ID;
}

static xair_value_id input_reg_value(const xair_lift_result *result, xair_x86_reg reg) {
    size_t i;

    for (i = 0; i < result->input_reg_count; ++i) {
        if (result->input_regs[i].reg == reg) {
            return result->input_regs[i].value;
        }
    }
    assert(0 && "input register not found");
    return XAIR_INVALID_ID;
}

#if XAIR_HAVE_ZYDIS
static xair_value_id output_flag_value(const xair_lift_result *result, uint8_t bit) {
    size_t i;
    for (i = 0; i < result->output_flag_count; ++i)
        if (result->output_flags[i].bit == bit) return result->output_flags[i].value;
    assert(0 && "output flag not found");
    return XAIR_INVALID_ID;
}

static xair_value_id input_vector_value(const xair_lift_result *result, uint16_t index) {
    size_t i;
    for (i = 0; i < result->input_vector_count; ++i)
        if (result->input_vectors[i].index == index) return result->input_vectors[i].value;
    assert(0 && "input vector not found");
    return XAIR_INVALID_ID;
}
#endif

static const char *expected_default_decoder_name(void) {
#if XAIR_HAVE_ZYDIS
    return "zydis";
#else
    return "x86_stub";
#endif
}

static void test_lift_mov_add_ret_executes(void) {
    static const uint8_t bytes[] = {
        0x48, 0xb8, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xbb, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x01, 0xd8,
        0xc3
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result exec;
    xair_value_id rax;
    size_t rax_index;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x1000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x1000;
    options.max_instructions = 8;

    require_ok(xair_module_create(&module));
    options.decoder = xair_x86_default_decoder();
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_RETURN);
    assert(strcmp(xair_x86_decoder_name(options.decoder), expected_default_decoder_name()) == 0);
    assert(strcmp(lift.decoder_name, expected_default_decoder_name()) == 0);
    assert(lift.instructions == 4);
    assert(lift.bytes_read == sizeof(bytes));
    rax = output_reg_value(&lift, XAIR_X86_RAX);
    rax_index = return_index_for_value(&lift, rax);

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, lift.block, state, 8, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert(exec.return_count == lift.return_count);
    assert(exec.returns[rax_index].lo == 42);

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_ret_exposes_abi_return_registers(void) {
    static const uint8_t bytes[] = {0xc3};
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x1000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = image.base;
    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_RETURN);
    assert(output_reg_value(&lift, XAIR_X86_RAX) != XAIR_INVALID_ID);
    assert(lift.return_count == 1);
    xair_module_destroy(module);
    module = NULL;

    options.arch = XAIR_ARCH_X86_32;
    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(output_reg_value(&lift, XAIR_X86_RAX) != XAIR_INVALID_ID);
    assert(lift.return_count == 1);
    xair_module_destroy(module);
}

static void test_lift_zydis_decoder_explicit_if_available(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t bytes[] = {
        0x48, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xc3
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_x86_decoded_inst decoded;
    xair_module *module = NULL;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x8000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x8000;
    options.max_instructions = 4;
    options.decoder = xair_x86_zydis_decoder();

    assert(options.decoder != NULL);
    require_ok(xair_x86_decode_instruction(
        XAIR_ARCH_X86_64, bytes, sizeof(bytes), 0x8000, &decoded));
    assert(strcmp(xair_x86_decoder_mnemonic_name(decoded.decoder_mnemonic),
                  "mov") == 0);
    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_RETURN);
    assert(strcmp(lift.decoder_name, "zydis") == 0);
    assert(lift.instructions == 2);
    xair_module_destroy(module);
#else
    assert(xair_x86_zydis_decoder() == NULL);
#endif
}

static void test_common_vector_move_forms_are_exact(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t forms[][6] = {
        {0x66, 0x0f, 0x6e, 0xc0, 0xc3, 0x00}, /* movd xmm0,eax */
        {0x66, 0x0f, 0x7e, 0xc0, 0xc3, 0x00}, /* movd eax,xmm0 */
        {0x66, 0x0f, 0x6f, 0xc1, 0xc3, 0x00}, /* movdqa xmm0,xmm1 */
        {0xf3, 0x0f, 0x10, 0xc1, 0xc3, 0x00}  /* movss xmm0,xmm1 */
    };
    size_t index;
    for (index = 0; index < sizeof(forms) / sizeof(forms[0]); ++index) {
        xair_image image;
        xair_lift_options options;
        xair_lift_result lift;
        xair_module *module = NULL;
        require_ok(xair_image_init(&image, forms[index], 5, 0x8800));
        memset(&options, 0, sizeof(options));
        options.arch = XAIR_ARCH_X86_64;
        options.address = 0x8800;
        options.max_instructions = 4;
        options.decoder = xair_x86_zydis_decoder();
        require_ok(xair_module_create(&module));
        require_ok(xair_lift_basic_block(module, &image, &options, &lift));
        assert(lift.end_kind == XAIR_LIFT_END_RETURN);
        assert(lift.instructions == 2);
        assert(lift.opaque_instruction_count == 0);
        xair_module_destroy(module);
    }
#endif
}

static void test_lift_jz_metadata_and_condition(void) {
    static const uint8_t bytes[] = {
        0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x85, 0xc0,
        0x74, 0x05,
        0xc3
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result exec;
    size_t condition_index;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x1000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x1000;
    options.max_instructions = 8;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_DIRECT_CBRANCH);
    assert(lift.fallthrough == 0x100f);
    assert(lift.target == 0x1014);
    assert(lift.branch_condition != XAIR_INVALID_ID);
    condition_index = return_index_for_value(&lift, lift.branch_condition);

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, lift.block, state, 8, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert(exec.returns[condition_index].lo == 1);

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_lift_rip_relative_load_executes(void) {
    static const uint8_t bytes[] = {
        0x48, 0x8b, 0x05, 0x00, 0x00, 0x00, 0x00,
        0xc3
    };
    static const uint8_t memory_value[] = {
        0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result exec;
    xair_value_id rax;
    size_t rax_index;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x2000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x2000;
    options.max_instructions = 4;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_RETURN);
    assert(lift.memory_in != XAIR_INVALID_ID);
    rax = output_reg_value(&lift, XAIR_X86_RAX);
    rax_index = return_index_for_value(&lift, rax);

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, lift.memory_in, xair_exec_mem(0, 64)));
    require_ok(xair_exec_store_bytes(state, 0, 0x2007, memory_value, sizeof(memory_value)));
    require_ok(xair_exec_run(module, lift.block, state, 8, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert(exec.returns[rax_index].lo == 0x1122334455667788ULL);

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_lift_direct_jump_metadata(void) {
    static const uint8_t bytes[] = {0xeb, 0xfe};
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_error error;
    xair_module *module = NULL;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x4000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x4000;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_DIRECT_JUMP);
    assert(lift.next == 0x4002);
    assert(lift.target == 0x4000);
    require_ok(xair_verify_module(module, &error));

    xair_module_destroy(module);
}

static void test_lift_indirect_jump_retains_target(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t bytes[] = {0xff, 0xe0};
    xair_image image; xair_lift_options options; xair_lift_result lift; xair_exec_result exec;
    xair_module *module = NULL; xair_exec_state *state = NULL; xair_value_id rax_in; size_t target_index;
    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x4100));
    memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64; options.address = image.base;
    require_ok(xair_module_create(&module)); require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_INDIRECT_JUMP);
    assert(lift.indirect_target != XAIR_INVALID_ID);
    rax_in = input_reg_value(&lift, XAIR_X86_RAX);
    target_index = return_index_for_value(&lift, lift.indirect_target);
    require_ok(xair_verify_module(module, NULL)); require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, rax_in, xair_exec_i(64, UINT64_C(0x1234567812345678))));
    require_ok(xair_exec_run(module, lift.block, state, 32, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert(exec.returns[target_index].lo == UINT64_C(0x1234567812345678));
    xair_exec_state_destroy(state); xair_module_destroy(module);
#endif
}

static void test_lift_logic_immediate_branch_executes(void) {
    static const uint8_t bytes[] = {
        0x48, 0xb8, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x83, 0xe0, 0x0f,
        0x48, 0x83, 0xf8, 0x0f,
        0x74, 0x03,
        0xc3
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result exec;
    size_t condition_index;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x6000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x6000;
    options.max_instructions = 8;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_DIRECT_CBRANCH);
    assert(lift.branch_condition != XAIR_INVALID_ID);
    condition_index = return_index_for_value(&lift, lift.branch_condition);

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, lift.block, state, 16, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert(exec.returns[condition_index].lo == 1);

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_lift_supported_alu_and_jnz_execute(void) {
    static const uint8_t bytes[] = {
        0x48, 0xb8, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xbb, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x09, 0xd8,
        0x48, 0x31, 0xd8,
        0x48, 0x29, 0xd8,
        0x90,
        0x48, 0x85, 0xc0,
        0x75, 0x02,
        0xc3
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result exec;
    xair_value_id rax;
    size_t rax_index;
    size_t condition_index;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0xa000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0xa000;
    options.max_instructions = 16;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_DIRECT_CBRANCH);
    assert(lift.instructions == 8);
    rax = output_reg_value(&lift, XAIR_X86_RAX);
    rax_index = return_index_for_value(&lift, rax);
    condition_index = return_index_for_value(&lift, lift.branch_condition);

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, lift.block, state, 16, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert(exec.returns[rax_index].lo == 0xe1);
    assert(exec.returns[condition_index].lo == 1);

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_lift_stack_frame_memory_executes(void) {
    static const uint8_t bytes[] = {
        0x55,
        0x48, 0x89, 0xe5,
        0x48, 0x83, 0xec, 0x20,
        0x48, 0x8d, 0x45, 0xf0,
        0x48, 0x89, 0x45, 0xf8,
        0x48, 0x8b, 0x5d, 0xf8,
        0x48, 0x83, 0xc4, 0x20,
        0x5d,
        0xc3
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result exec;
    xair_value_id mem;
    xair_value_id rsp_in;
    xair_value_id rbp_in;
    xair_value_id rax_out;
    xair_value_id rbx_out;
    xair_value_id rsp_out;
    xair_value_id rbp_out;
    size_t rax_index;
    size_t rbx_index;
    size_t rsp_index;
    size_t rbp_index;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x7000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x7000;
    options.max_instructions = 16;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_RETURN);
    assert(lift.memory_in != XAIR_INVALID_ID);
    assert(lift.memory_out != XAIR_INVALID_ID);

    mem = lift.memory_in;
    rsp_in = input_reg_value(&lift, XAIR_X86_RSP);
    rbp_in = input_reg_value(&lift, XAIR_X86_RBP);
    rax_out = output_reg_value(&lift, XAIR_X86_RAX);
    rbx_out = output_reg_value(&lift, XAIR_X86_RBX);
    rsp_out = output_reg_value(&lift, XAIR_X86_RSP);
    rbp_out = output_reg_value(&lift, XAIR_X86_RBP);
    rax_index = return_index_for_value(&lift, rax_out);
    rbx_index = return_index_for_value(&lift, rbx_out);
    rsp_index = return_index_for_value(&lift, rsp_out);
    rbp_index = return_index_for_value(&lift, rbp_out);

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, mem, xair_exec_mem(0, 64)));
    require_ok(xair_exec_set_param(state, rsp_in, xair_exec_i(64, 0x8000)));
    require_ok(xair_exec_set_param(state, rbp_in, xair_exec_i(64, 0x9000)));
    require_ok(xair_exec_run(module, lift.block, state, 64, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert(exec.returns[rax_index].lo == 0x7fe8);
    assert(exec.returns[rbx_index].lo == 0x7fe8);
    assert(exec.returns[rsp_index].lo == 0x8000);
    assert(exec.returns[rbp_index].lo == 0x9000);

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_lift_cpuid_is_modeled_intrinsic(void) {
    static const uint8_t bytes[] = {0x0f, 0xa2};
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_error error;
    xair_module *module = NULL;
    xair_op_view_v3 op;
    const xair_source_id *sources;
    size_t source_count;
    xair_source_record source;
    xair_op_id intrinsic_op = XAIR_INVALID_ID;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x3000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x3000;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_FALLTHROUGH);
    assert(lift.instructions == 1);
    {
        size_t i;
        int found = 0;
        for (i = 0; i < xair_module_op_count(module); ++i) {
            require_ok(xair_module_get_op_v3(module, (xair_op_id)i, &op));
            if (op.opcode == XAIR_OP_INTRINSIC) { found = 1; intrinsic_op = (xair_op_id)i; break; }
        }
        assert(found);
    }
    require_ok(xair_op_sources(module, intrinsic_op, &sources, &source_count));
    assert(source_count == 1);
    require_ok(xair_module_get_source(module, sources[0], &source));
    assert(source.location.instruction_va == 0x3000);
    require_ok(xair_verify_module(module, &error));

    xair_module_destroy(module);
}

static void test_lift_eax_write_zero_extends_rax(void) {
    static const uint8_t bytes[] = {0xb8, 0x01, 0x00, 0x00, 0x00};
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_error error;
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result exec;
    xair_value_id rax;
    size_t rax_index;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x5000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x5000;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_FALLTHROUGH);
    rax = output_reg_value(&lift, XAIR_X86_RAX);
    assert(xair_value_type(module, rax).bits == 64);
    rax_index = return_index_for_value(&lift, rax);
    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, lift.block, state, 8, &exec));
    assert(exec.returns[rax_index].lo == 1);
    require_ok(xair_verify_module(module, &error));

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_lift_x86_32_mov_add_ret_executes(void) {
    static const uint8_t bytes[] = {
        0xb8, 0x28, 0x00, 0x00, 0x00,
        0xbb, 0x02, 0x00, 0x00, 0x00,
        0x01, 0xd8,
        0xc3
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result exec;
    xair_value_id eax;
    size_t eax_index;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x1000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_32;
    options.address = 0x1000;
    options.max_instructions = 8;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_RETURN);
    assert(lift.instructions == 4);
    assert(lift.bytes_read == sizeof(bytes));
    eax = output_reg_value(&lift, XAIR_X86_RAX);
    assert(xair_value_type(module, eax).bits == 32);
    eax_index = return_index_for_value(&lift, eax);

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, lift.block, state, 8, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert(exec.returns[eax_index].type.bits == 32);
    assert(exec.returns[eax_index].lo == 42);

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_lift_block_body_into_existing_block(void) {
    static const uint8_t bytes[] = {
        0x48, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xc3
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_error error;
    xair_module *module = NULL;
    xair_block_id block;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x9000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x9000;
    options.max_instructions = 4;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "cfg_owned_block", &block));
    require_ok(xair_lift_block_body_into(module, &image, &options, block, &lift));
    assert(lift.block == block);
    assert(lift.end_kind == XAIR_LIFT_END_RETURN);
    assert(lift.return_count == 1);
    require_ok(xair_set_return(module, block, lift.return_values, lift.return_count));
    require_ok(xair_verify_module(module, &error));

    xair_module_destroy(module);
}

static void test_binary_loader_reads_elf_dynamic_init_metadata(void) {
    uint8_t bytes[0x420];
    const char *path = "xair_dynamic_metadata_test.bin";
    xair_binary_view view;
    const xair_binary_symbol *dt_init;
    const xair_binary_symbol *init_array;
    const xair_binary_symbol *dt_fini;
    uint32_t expected_flags = XAIR_BINARY_SYMBOL_FUNCTION |
        XAIR_BINARY_SYMBOL_INIT |
        XAIR_BINARY_SYMBOL_DYNAMIC;
    size_t ph0 = 0x40;
    size_t ph1 = ph0 + 56u;
    size_t ph2 = ph1 + 56u;
    size_t dyn = 0x300;

    memset(bytes, 0, sizeof(bytes));
    bytes[0] = 0x7f;
    bytes[1] = 'E';
    bytes[2] = 'L';
    bytes[3] = 'F';
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    put_le16(bytes, 16, 2);
    put_le16(bytes, 18, 62);
    put_le32(bytes, 20, 1);
    put_le64(bytes, 24, 0x401000);
    put_le64(bytes, 32, 0x40);
    put_le16(bytes, 52, 64);
    put_le16(bytes, 54, 56);
    put_le16(bytes, 56, 3);

    put_le32(bytes, ph0, 1);
    put_le32(bytes, ph0 + 4u, 5);
    put_le64(bytes, ph0 + 8u, 0x100);
    put_le64(bytes, ph0 + 16u, 0x401000);
    put_le64(bytes, ph0 + 32u, 0x20);
    put_le64(bytes, ph0 + 40u, 0x20);
    put_le64(bytes, ph0 + 48u, 0x1000);

    put_le32(bytes, ph1, 1);
    put_le32(bytes, ph1 + 4u, 6);
    put_le64(bytes, ph1 + 8u, 0x300);
    put_le64(bytes, ph1 + 16u, 0x403000);
    put_le64(bytes, ph1 + 32u, 0x100);
    put_le64(bytes, ph1 + 40u, 0x100);
    put_le64(bytes, ph1 + 48u, 0x1000);

    put_le32(bytes, ph2, 2);
    put_le32(bytes, ph2 + 4u, 6);
    put_le64(bytes, ph2 + 8u, 0x300);
    put_le64(bytes, ph2 + 16u, 0x403000);
    put_le64(bytes, ph2 + 32u, 0x80);
    put_le64(bytes, ph2 + 40u, 0x80);
    put_le64(bytes, ph2 + 48u, 8);

    bytes[0x100] = 0xc3;
    bytes[0x108] = 0xc3;
    bytes[0x110] = 0xc3;
    bytes[0x118] = 0xc3;

    put_le64(bytes, dyn + 0u, 12);
    put_le64(bytes, dyn + 8u, 0x401008);
    put_le64(bytes, dyn + 16u, 13);
    put_le64(bytes, dyn + 24u, 0x401018);
    put_le64(bytes, dyn + 32u, 25);
    put_le64(bytes, dyn + 40u, 0x403080);
    put_le64(bytes, dyn + 48u, 27);
    put_le64(bytes, dyn + 56u, 8);
    put_le64(bytes, dyn + 64u, 26);
    put_le64(bytes, dyn + 72u, 0x403088);
    put_le64(bytes, dyn + 80u, 28);
    put_le64(bytes, dyn + 88u, 8);
    put_le64(bytes, dyn + 96u, 0);
    put_le64(bytes, dyn + 104u, 0);
    put_le64(bytes, 0x380, 0x401010);
    put_le64(bytes, 0x388, 0x401018);

    memset(&view, 0, sizeof(view));
    remove(path);
    write_fixture_file(path, bytes, sizeof(bytes));
    require_ok(xair_binary_view_load_path(path, &view));
    remove(path);

    assert(view.format == XAIR_BINARY_FORMAT_ELF);
    assert(view.arch == XAIR_ARCH_X86_64);
    dt_init = find_binary_symbol(&view, 0x401008);
    init_array = find_binary_symbol(&view, 0x401010);
    dt_fini = find_binary_symbol(&view, 0x401018);
    assert(dt_init != NULL);
    assert(init_array != NULL);
    assert(dt_fini != NULL);
    assert((dt_init->flags & expected_flags) == expected_flags);
    assert((init_array->flags & expected_flags) == expected_flags);
    assert((dt_fini->flags & expected_flags) == expected_flags);

    xair_binary_view_destroy(&view);
}

static void test_lift_win64_call_is_first_class_and_provenanced(void) {
    static const uint8_t bytes[] = {0xe8, 0x10, 0x00, 0x00, 0x00, 0xc3};
    const uint64_t argument_registers = (UINT64_C(1) << XAIR_X86_RCX) |
        (UINT64_C(1) << XAIR_X86_RDX) | (UINT64_C(1) << XAIR_X86_R8) |
        (UINT64_C(1) << XAIR_X86_R9);
    const uint64_t caller_saved_registers = argument_registers |
        (UINT64_C(1) << XAIR_X86_RAX) | (UINT64_C(1) << XAIR_X86_R10) |
        (UINT64_C(1) << XAIR_X86_R11);
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_op_view_v3 call;
    xair_op_attributes attributes;
    const xair_source_id *sources;
    size_t source_count;
    xair_source_record source;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x140001000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = image.base;
    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_RETURN);
    assert(xair_module_op_count(module) == 1);
    require_ok(xair_module_get_op_v3(module, 0, &call));
    assert(call.opcode == XAIR_OP_CALL);
    assert(call.input_count == 5 && call.result_count == 8);
    require_ok(xair_op_attributes_get(module, 0, &attributes));
    assert(attributes.kind == XAIR_ATTR_CALL);
    assert(attributes.calling_convention == XAIR_CC_WIN64);
    assert(attributes.direct_target == 0x140001015);
    assert(attributes.register_reads == argument_registers);
    assert(attributes.register_writes == caller_saved_registers);
    assert((attributes.effects & (XAIR_EFFECT_READ_MEMORY | XAIR_EFFECT_WRITE_MEMORY |
        XAIR_EFFECT_WRITE_FLAGS | XAIR_EFFECT_MAY_FAULT)) ==
        (XAIR_EFFECT_READ_MEMORY | XAIR_EFFECT_WRITE_MEMORY |
        XAIR_EFFECT_WRITE_FLAGS | XAIR_EFFECT_MAY_FAULT));
    require_ok(xair_op_sources(module, 0, &sources, &source_count));
    assert(source_count == 1);
    require_ok(xair_module_get_source(module, sources[0], &source));
    assert(source.location.instruction_va == image.base);
    assert(source.location.instruction_length == 5);
    require_ok(xair_verify_module(module, NULL));
    xair_module_destroy(module);
}

static void test_lift_sysv_and_x86_calls_use_selected_abi(void) {
    static const uint8_t bytes[] = {0xe8, 0x10, 0x00, 0x00, 0x00, 0xc3};
    static const uint8_t indirect_bytes[] = {0xff, 0xd0};
    xair_image image;
    xair_image indirect_image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_op_view_v3 call;
    xair_op_attributes attributes;
    uint64_t sysv_args = (UINT64_C(1) << XAIR_X86_RDI) |
        (UINT64_C(1) << XAIR_X86_RSI) | (UINT64_C(1) << XAIR_X86_RDX) |
        (UINT64_C(1) << XAIR_X86_RCX) | (UINT64_C(1) << XAIR_X86_R8) |
        (UINT64_C(1) << XAIR_X86_R9);
    uint64_t sysv_clobbers = sysv_args | (UINT64_C(1) << XAIR_X86_RAX) |
        (UINT64_C(1) << XAIR_X86_R10) | (UINT64_C(1) << XAIR_X86_R11);

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x401000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = image.base;
    options.calling_convention = XAIR_CC_SYSV_X64;
    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    require_ok(xair_module_get_op_v3(module, 0, &call));
    require_ok(xair_op_attributes_get(module, 0, &attributes));
    assert(call.opcode == XAIR_OP_CALL);
    assert(call.input_count == 7 && call.result_count == 10);
    assert(attributes.calling_convention == XAIR_CC_SYSV_X64);
    assert((attributes.register_reads & sysv_args) == sysv_args);
    assert((attributes.register_writes & sysv_clobbers) == sysv_clobbers);
    assert((attributes.effects & (XAIR_EFFECT_READ_MEMORY |
                                  XAIR_EFFECT_WRITE_MEMORY)) ==
           (XAIR_EFFECT_READ_MEMORY | XAIR_EFFECT_WRITE_MEMORY));
    require_ok(xair_verify_module(module, NULL));
    xair_module_destroy(module);

    module = NULL;
    require_ok(xair_image_init(&indirect_image, indirect_bytes,
                               sizeof(indirect_bytes), 0x402000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = indirect_image.base;
    options.calling_convention = XAIR_CC_SYSV_X64;
    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &indirect_image, &options, &lift));
    require_ok(xair_module_get_op_v3(module, 0, &call));
    require_ok(xair_op_attributes_get(module, 0, &attributes));
    assert(call.opcode == XAIR_OP_CALL);
    assert(call.input_count == 8 && call.result_count == 10);
    assert(attributes.call_kind == XAIR_CALL_INDIRECT);
    assert(attributes.calling_convention == XAIR_CC_SYSV_X64);
    assert(attributes.direct_target == 0);
    assert((attributes.register_reads & sysv_args) == sysv_args);
    assert((attributes.register_writes & sysv_clobbers) == sysv_clobbers);
    require_ok(xair_verify_module(module, NULL));
    xair_module_destroy(module);

    module = NULL;
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_32;
    options.address = image.base;
    options.calling_convention = XAIR_CC_CDECL_X86;
    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    require_ok(xair_module_get_op_v3(module, 0, &call));
    require_ok(xair_op_attributes_get(module, 0, &attributes));
    assert(call.input_count == 1 && call.result_count == 4);
    assert(attributes.calling_convention == XAIR_CC_CDECL_X86);
    assert(attributes.register_reads == 0);
    assert(attributes.register_writes ==
           ((UINT64_C(1) << XAIR_X86_RAX) |
            (UINT64_C(1) << XAIR_X86_RCX) |
            (UINT64_C(1) << XAIR_X86_RDX)));
    require_ok(xair_verify_module(module, NULL));
    xair_module_destroy(module);
}

static void test_canonical_decoder_records_aliases_effects_and_errors(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t locked_cmpxchg[] = {0xf0, 0x48, 0x0f, 0xb1, 0x0b};
    static const uint8_t truncated[] = {0x0f};
    xair_x86_decoded_inst decoded;
    size_t i;
    int saw_memory = 0, saw_implicit_rax = 0;
    require_ok(xair_x86_decode_instruction(XAIR_ARCH_X86_64, locked_cmpxchg,
        sizeof(locked_cmpxchg), 0x1000, &decoded));
    assert(decoded.mnemonic == XAIR_X86_MNEMONIC_CMPXCHG);
    assert(decoded.length == sizeof(locked_cmpxchg));
    assert(memcmp(decoded.bytes, locked_cmpxchg, sizeof(locked_cmpxchg)) == 0);
    assert((decoded.attributes & XAIR_X86_ATTR_LOCK) != 0);
    assert(decoded.flags_written != 0);
    assert(decoded.operand_count > decoded.visible_operand_count);
    for (i = 0; i < decoded.operand_count; ++i) {
        const xair_x86_operand *operand = &decoded.operands[i];
        if (operand->kind == XAIR_X86_OPERAND_MEMORY) {
            saw_memory = 1;
            assert((operand->actions & (XAIR_X86_ACTION_READ | XAIR_X86_ACTION_WRITE)) != 0);
        }
        if (operand->kind == XAIR_X86_OPERAND_REGISTER &&
            operand->visibility != XAIR_X86_VISIBILITY_EXPLICIT &&
            operand->value.reg.parent == XAIR_X86_RAX) saw_implicit_rax = 1;
    }
    assert(saw_memory && saw_implicit_rax);
    assert(xair_x86_decode_instruction(XAIR_ARCH_X86_64, truncated, sizeof(truncated),
        0x2000, &decoded) == XAIR_ERR_RANGE);
    assert(decoded.error == XAIR_X86_DECODE_TRUNCATED);
#endif
}

static void test_canonical_decoder_all_conditions(void) {
#if XAIR_HAVE_ZYDIS
    static const xair_x86_condition expected[16] = {
        XAIR_X86_COND_O, XAIR_X86_COND_NO, XAIR_X86_COND_B, XAIR_X86_COND_AE,
        XAIR_X86_COND_E, XAIR_X86_COND_NE, XAIR_X86_COND_BE, XAIR_X86_COND_A,
        XAIR_X86_COND_S, XAIR_X86_COND_NS, XAIR_X86_COND_P, XAIR_X86_COND_NP,
        XAIR_X86_COND_L, XAIR_X86_COND_GE, XAIR_X86_COND_LE, XAIR_X86_COND_G
    };
    unsigned i;
    for (i = 0; i < 16; ++i) {
        uint8_t bytes[2] = {(uint8_t)(0x70u + i), 0};
        xair_x86_decoded_inst decoded;
        require_ok(xair_x86_decode_instruction(XAIR_ARCH_X86_64, bytes, sizeof(bytes), 0x3000, &decoded));
        assert(decoded.mnemonic == XAIR_X86_MNEMONIC_JCC);
        assert(decoded.condition == expected[i]);
        assert(decoded.flow == XAIR_X86_FLOW_CONDITIONAL_JUMP);
        assert(decoded.branch_target_valid && decoded.branch_target == 0x3002);
    }
#endif
}

static void test_frontend_names_conditions_and_special_lifts(void) {
    unsigned i;
    assert(strcmp(xair_arch_name(XAIR_ARCH_X86_32), "x86_32") == 0);
    assert(strcmp(xair_arch_name(XAIR_ARCH_X86_64), "x86_64") == 0);
    assert(strcmp(xair_arch_name((xair_arch)0), "unknown") == 0);
    for (i = (unsigned)XAIR_LIFT_END_FALLTHROUGH; i <= (unsigned)XAIR_LIFT_END_INDIRECT_JUMP; ++i) {
        assert(strcmp(xair_lift_end_kind_name((xair_lift_end_kind)i), "unknown") != 0);
    }
    assert(strcmp(xair_lift_end_kind_name((xair_lift_end_kind)99), "unknown") == 0);
    for (i = (unsigned)XAIR_X86_COND_NONE; i <= (unsigned)XAIR_X86_COND_G; ++i) {
        assert(xair_x86_condition_name((xair_x86_condition)i) != NULL);
    }
    assert(strcmp(xair_x86_condition_name((xair_x86_condition)99), "none") == 0);
#if XAIR_HAVE_ZYDIS
    for (i = 0; i < 16u; ++i) {
        uint8_t bytes[2] = {(uint8_t)(0x70u + i), 0u};
        xair_module *module = NULL;
        xair_image image;
        xair_lift_options options;
        xair_lift_result lift;
        require_ok(xair_image_init(&image, bytes, sizeof(bytes), UINT64_C(0x8000) + i * 0x10u));
        memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64; options.address = image.base;
        require_ok(xair_module_create(&module));
        require_ok(xair_lift_basic_block(module, &image, &options, &lift));
        assert(lift.end_kind == XAIR_LIFT_END_DIRECT_CBRANCH);
        require_ok(xair_verify_module(module, NULL));
        xair_module_destroy(module);
    }
    {
        static const uint8_t xchg_bytes[] = {0x48, 0x87, 0xd8, 0xc3};
        static const uint8_t cmov_bytes[] = {0x48, 0x0f, 0x44, 0xc3, 0xc3};
        static const uint8_t leave_bytes[] = {0xc9, 0xc3};
        static const uint8_t ud2_bytes[] = {0x0f, 0x0b};
        static const uint8_t int3_bytes[] = {0xcc};
        static const uint8_t int_bytes[] = {0xcd, 0x80};
        const uint8_t *cases[] = {xchg_bytes, cmov_bytes, leave_bytes, ud2_bytes, int3_bytes, int_bytes};
        const size_t sizes[] = {
            sizeof(xchg_bytes), sizeof(cmov_bytes), sizeof(leave_bytes),
            sizeof(ud2_bytes), sizeof(int3_bytes), sizeof(int_bytes)
        };
        for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            xair_module *module = NULL;
            xair_image image;
            xair_lift_options options;
            xair_lift_result lift;
            require_ok(xair_image_init(&image, cases[i], sizes[i], UINT64_C(0x9000) + i * 0x20u));
            memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64; options.address = image.base;
            require_ok(xair_module_create(&module));
            require_ok(xair_lift_basic_block(module, &image, &options, &lift));
            if (i >= 3u) assert(lift.end_kind == XAIR_LIFT_END_TRAP);
            require_ok(xair_verify_module(module, NULL));
            xair_module_destroy(module);
        }
    }
#endif
}

static void test_partial_register_aliases_execute_exactly(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t bytes[] = {
        0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
        0x66, 0xb8, 0xaa, 0x99,
        0xb0, 0xbb,
        0xb4, 0xcc,
        0xc3
    };
    xair_module *module = NULL; xair_exec_state *state = NULL;
    xair_image image; xair_lift_options options; xair_lift_result lift; xair_exec_result exec;
    xair_value_id rax; size_t index;
    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x4000));
    memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64; options.address = image.base;
    require_ok(xair_module_create(&module)); require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    rax = output_reg_value(&lift, XAIR_X86_RAX); index = return_index_for_value(&lift, rax);
    require_ok(xair_exec_state_create(module, &state)); require_ok(xair_exec_run(module, lift.block, state, 32, &exec));
    assert(exec.returns[index].lo == UINT64_C(0x112233445566ccbb));
    xair_exec_state_destroy(state); xair_module_destroy(module);
#endif
}

static void test_all_gpr_alias_descriptors(void) {
#if XAIR_HAVE_ZYDIS
    unsigned parent;
    for (parent = 0; parent < XAIR_X86_REG_COUNT; ++parent) {
        uint8_t forms[4][12] = {{0}};
        size_t sizes[4];
        unsigned form;
        size_t offset = 0;
        forms[0][offset++] = (uint8_t)(0x48u | (parent >= 8u ? 1u : 0u));
        forms[0][offset++] = (uint8_t)(0xb8u + (parent & 7u)); sizes[0] = offset + 8u;
        offset = 0;
        if (parent >= 8u) forms[1][offset++] = 0x41;
        forms[1][offset++] = (uint8_t)(0xb8u + (parent & 7u)); sizes[1] = offset + 4u;
        offset = 0; forms[2][offset++] = 0x66;
        if (parent >= 8u) forms[2][offset++] = 0x41;
        forms[2][offset++] = (uint8_t)(0xb8u + (parent & 7u)); sizes[2] = offset + 2u;
        offset = 0;
        if (parent >= 4u) forms[3][offset++] = (uint8_t)(0x40u | (parent >= 8u ? 1u : 0u));
        forms[3][offset++] = (uint8_t)(0xb0u + (parent & 7u)); sizes[3] = offset + 1u;
        for (form = 0; form < 4u; ++form) {
            static const uint16_t widths[4] = {64u, 32u, 16u, 8u};
            xair_x86_decoded_inst decoded;
            require_ok(xair_x86_decode_instruction(XAIR_ARCH_X86_64, forms[form], sizes[form], 0, &decoded));
            assert(decoded.operands[0].kind == XAIR_X86_OPERAND_REGISTER);
            assert(decoded.operands[0].value.reg.parent == (xair_x86_reg)parent);
            assert(decoded.operands[0].value.reg.width == widths[form]);
            assert(decoded.operands[0].value.reg.bit_offset == 0);
        }
    }
    for (parent = 0; parent < 4u; ++parent) {
        uint8_t bytes[2] = {(uint8_t)(0xb4u + parent), 0};
        xair_x86_decoded_inst decoded;
        require_ok(xair_x86_decode_instruction(XAIR_ARCH_X86_64, bytes, sizeof(bytes), 0, &decoded));
        assert(decoded.operands[0].value.reg.parent == (xair_x86_reg)parent);
        assert(decoded.operands[0].value.reg.width == 8u);
        assert(decoded.operands[0].value.reg.bit_offset == 8u);
    }
#endif
}

static void test_shift_mask_flags_setcc_and_bit_count_execute(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t bytes[] = {
        0xb8, 0x01, 0x00, 0x00, 0x00,
        0xb9, 0x41, 0x00, 0x00, 0x00,
        0xbb, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xd3, 0xe0,
        0x0f, 0x90, 0xc3,
        0x0f, 0xc8,
        0xf3, 0x0f, 0xb8, 0xc8,
        0xc3
    };
    xair_module *module = NULL; xair_exec_state *state = NULL;
    xair_image image; xair_lift_options options; xair_lift_result lift; xair_exec_result exec;
    xair_value_id rax, rbx, rcx; size_t rax_i, rbx_i, rcx_i;
    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x5000));
    memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64; options.address = image.base;
    require_ok(xair_module_create(&module)); require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    rax = output_reg_value(&lift, XAIR_X86_RAX); rbx = output_reg_value(&lift, XAIR_X86_RBX);
    rcx = output_reg_value(&lift, XAIR_X86_RCX);
    rax_i = return_index_for_value(&lift, rax); rbx_i = return_index_for_value(&lift, rbx); rcx_i = return_index_for_value(&lift, rcx);
    require_ok(xair_exec_state_create(module, &state)); require_ok(xair_exec_run(module, lift.block, state, 512, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert(exec.returns[rax_i].lo == UINT64_C(0x02000000));
    assert((exec.returns[rbx_i].lo & 0xffu) == 0);
    assert(exec.returns[rcx_i].lo == 1);
    xair_exec_state_destroy(state); xair_module_destroy(module);
#endif
}

static void test_carry_stage_overflows_cancel(void) {
#if XAIR_HAVE_ZYDIS
    uint8_t bytes[] = {
        0xb8, 0x80, 0, 0, 0,          /* mov eax, 128 */
        0xba, 0xff, 0xff, 0xff, 0xff, /* mov edx, -1 */
        0xbb, 0, 0, 0, 0,             /* mov ebx, 0 */
        0x39, 0xd0,                   /* cmp eax, edx sets CF */
        0x10, 0xd0,                   /* adc al, dl (or sbb al, dl) */
        0x0f, 0x90, 0xc3,             /* seto bl */
        0x0f, 0x92, 0xc7,             /* setc bh */
        0xc3
    };
    for (unsigned sub = 0; sub < 2; ++sub) {
        xair_module *module = NULL; xair_exec_state *state = NULL;
        xair_image image; xair_lift_options options; xair_lift_result lift; xair_exec_result exec;
        bytes[1] = sub ? 0x7f : 0x80;
        bytes[17] = sub ? 0x18 : 0x10;
        require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x5000));
        memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64; options.address = image.base;
        require_ok(xair_module_create(&module)); require_ok(xair_lift_basic_block(module, &image, &options, &lift));
        require_ok(xair_exec_state_create(module, &state)); require_ok(xair_exec_run(module, lift.block, state, 512, &exec));
        assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
        assert(exec.returns[return_index_for_value(&lift, output_reg_value(&lift, XAIR_X86_RAX))].lo == bytes[1]);
        assert(exec.returns[return_index_for_value(&lift, output_reg_value(&lift, XAIR_X86_RBX))].lo == 0x100u);
        xair_exec_state_destroy(state); xair_module_destroy(module);
    }
#endif
}

static void test_pushf_popf_restore_condition_flags(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t bytes[] = {
        0xb8, 0x01, 0x00, 0x00, 0x00,
        0x83, 0xe8, 0x02,
        0x9c,
        0x31, 0xc0,
        0x9d,
        0x0f, 0x92, 0xc3,
        0xc3
    };
    xair_module *module = NULL; xair_exec_state *state = NULL;
    xair_image image; xair_lift_options options; xair_lift_result lift; xair_exec_result exec;
    xair_value_id rbx, rbx_in, rsp_in, memory_in; size_t rbx_index;
    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x5800));
    memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64; options.address = image.base;
    require_ok(xair_module_create(&module)); require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    rbx = output_reg_value(&lift, XAIR_X86_RBX); rbx_index = return_index_for_value(&lift, rbx);
    rbx_in = input_reg_value(&lift, XAIR_X86_RBX); rsp_in = input_reg_value(&lift, XAIR_X86_RSP);
    memory_in = lift.memory_in;
    require_ok(xair_verify_module(module, NULL));
    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, rbx_in, xair_exec_i(64, 0)));
    require_ok(xair_exec_set_param(state, rsp_in, xair_exec_i(64, 0x9000)));
    require_ok(xair_exec_set_param(state, memory_in, xair_exec_mem(0, 64)));
    require_ok(xair_exec_run(module, lift.block, state, 512, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert((exec.returns[rbx_index].lo & 0xffu) == 1u);
    xair_exec_state_destroy(state); xair_module_destroy(module);
#endif
}

static void test_loopne_has_counter_and_flag_semantics(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t bytes[] = {
        0xb9, 0x02, 0x00, 0x00, 0x00,
        0x31, 0xc0,
        0xe0, 0x00
    };
    xair_module *module = NULL; xair_exec_state *state = NULL;
    xair_image image; xair_lift_options options; xair_lift_result lift; xair_exec_result exec;
    xair_value_id rcx, rax_in; size_t rcx_index, condition_index;
    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x5900));
    memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64; options.address = image.base;
    require_ok(xair_module_create(&module)); require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_DIRECT_CBRANCH);
    rcx = output_reg_value(&lift, XAIR_X86_RCX); rcx_index = return_index_for_value(&lift, rcx);
    rax_in = input_reg_value(&lift, XAIR_X86_RAX);
    condition_index = return_index_for_value(&lift, lift.branch_condition);
    require_ok(xair_verify_module(module, NULL)); require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, rax_in, xair_exec_i(64, 0)));
    require_ok(xair_exec_run(module, lift.block, state, 512, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert(exec.returns[rcx_index].lo == 1u);
    assert(exec.returns[condition_index].lo == 0u);
    xair_exec_state_destroy(state); xair_module_destroy(module);
#endif
}

static void test_decoder_fuzz_15_byte_sequences_do_not_crash(void) {
#if XAIR_HAVE_ZYDIS
    uint32_t state = UINT32_C(0x9e3779b9);
    size_t iteration, i;
    for (iteration = 0; iteration < 10000; ++iteration) {
        uint8_t bytes[XAIR_X86_MAX_INSTRUCTION_LENGTH];
        xair_x86_decoded_inst decoded;
        xair_status status;
        for (i = 0; i < sizeof(bytes); ++i) {
            state ^= state << 13; state ^= state >> 17; state ^= state << 5; bytes[i] = (uint8_t)state;
        }
        status = xair_x86_decode_instruction(XAIR_ARCH_X86_64, bytes, sizeof(bytes), iteration, &decoded);
        assert(status == XAIR_OK || status == XAIR_ERR_RANGE || status == XAIR_ERR_UNSUPPORTED);
        if (status == XAIR_OK) assert(decoded.length >= 1 && decoded.length <= XAIR_X86_MAX_INSTRUCTION_LENGTH);
    }
#endif
}

static void assert_stub_decode_result(xair_status status, const xair_x86_decoded_inst *decoded, size_t size) {
    assert(status == XAIR_OK || status == XAIR_ERR_RANGE || status == XAIR_ERR_UNSUPPORTED);
    if (status == XAIR_OK) {
        assert(decoded->length >= 1u && decoded->length <= size);
        assert(decoded->visible_operand_count == decoded->operand_count);
    }
}

static void test_bootstrap_decoder_instruction_and_error_matrix(void) {
    static const uint8_t modrm_opcodes[] = {
        0x8b, 0x89, 0x8d, 0x01, 0x03, 0x09, 0x0b, 0x21, 0x23,
        0x29, 0x2b, 0x31, 0x33, 0x39, 0x3b, 0x85, 0x81, 0x83
    };
    const xair_x86_decoder_backend *backend = xair_x86_stub_decoder();
    xair_x86_decoded_inst decoded;
    uint8_t bytes[16];
    size_t opcode;
    size_t size;
    size_t family;
    size_t modrm;

    assert(backend != NULL && strcmp(backend->name, "x86_stub") == 0);
    assert(backend->decode32 == xair_x86_decode32 && backend->decode64 == xair_x86_decode64);
    assert(xair_x86_decode32(NULL, 1u, &decoded) == XAIR_ERR_BAD_ARG);
    assert(xair_x86_decode32(bytes, 0u, &decoded) == XAIR_ERR_BAD_ARG);
    assert(xair_x86_decode32(bytes, sizeof(bytes), NULL) == XAIR_ERR_BAD_ARG);
    assert(xair_x86_decode64(NULL, 1u, &decoded) == XAIR_ERR_BAD_ARG);
    assert(xair_x86_decode64(bytes, 0u, &decoded) == XAIR_ERR_BAD_ARG);
    assert(xair_x86_decode64(bytes, sizeof(bytes), NULL) == XAIR_ERR_BAD_ARG);

    /* Every opcode and every truncation boundary is a deterministic decoder property case. */
    for (opcode = 0; opcode <= UINT8_MAX; ++opcode) {
        for (size = 1u; size < sizeof(bytes); ++size) {
            xair_status status;
            size_t i;
            for (i = 0; i < sizeof(bytes); ++i) {
                bytes[i] = (uint8_t)(opcode + i * 37u);
            }
            bytes[0] = (uint8_t)opcode;
            memset(&decoded, 0xa5, sizeof(decoded));
            status = xair_x86_decode32(bytes, size, &decoded);
            assert_stub_decode_result(status, &decoded, size);
            memset(&decoded, 0xa5, sizeof(decoded));
            status = xair_x86_decode64(bytes, size, &decoded);
            assert_stub_decode_result(status, &decoded, size);
        }
    }

    /* Exhaust ModR/M and representative SIB/REX combinations for every supported family. */
    for (family = 0; family < sizeof(modrm_opcodes); ++family) {
        for (modrm = 0; modrm <= UINT8_MAX; ++modrm) {
            static const uint8_t rex_values[] = {0x48, 0x4f};
            size_t rex_index;
            xair_status status;
            memset(bytes, 0, sizeof(bytes));
            bytes[0] = modrm_opcodes[family];
            bytes[1] = (uint8_t)modrm;
            bytes[2] = (uint8_t)(modrm * 29u + 4u);
            bytes[3] = 0x80u;
            bytes[4] = 0xffu;
            bytes[5] = 0x7fu;
            bytes[6] = 0x55u;
            status = xair_x86_decode32(bytes, sizeof(bytes), &decoded);
            assert_stub_decode_result(status, &decoded, sizeof(bytes));
            for (rex_index = 0; rex_index < sizeof(rex_values); ++rex_index) {
                memmove(bytes + 1u, bytes, sizeof(bytes) - 1u);
                bytes[0] = rex_values[rex_index];
                status = xair_x86_decode64(bytes, sizeof(bytes), &decoded);
                assert_stub_decode_result(status, &decoded, sizeof(bytes));
                memmove(bytes, bytes + 1u, sizeof(bytes) - 1u);
            }
        }
    }

    {
        static const uint8_t mov32[] = {0xb8, 0x78, 0x56, 0x34, 0x12};
        static const uint8_t mov64[] = {0x49, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8};
        static const uint8_t rip_load[] = {0x48, 0x8b, 0x05, 0xfc, 0xff, 0xff, 0xff};
        static const uint8_t absolute32[] = {0x8b, 0x05, 0xfc, 0xff, 0xff, 0xff};
        assert(xair_x86_decode32(mov32, sizeof(mov32), &decoded) == XAIR_OK);
        assert(decoded.mnemonic == XAIR_X86_MNEMONIC_MOV && decoded.operands[1].value.imm == 0x12345678u);
        assert(xair_x86_decode64(mov64, sizeof(mov64), &decoded) == XAIR_OK);
        assert(decoded.operands[0].value.reg.parent == XAIR_X86_R8);
        assert(xair_x86_decode64(rip_load, sizeof(rip_load), &decoded) == XAIR_OK);
        assert(decoded.operands[1].value.mem.kind == XAIR_X86_MEM_RIP_REL);
        assert(xair_x86_decode32(absolute32, sizeof(absolute32), &decoded) == XAIR_OK);
        assert(decoded.operands[1].value.mem.kind == XAIR_X86_MEM_BASE_INDEX);
        assert(decoded.operands[1].value.mem.has_base == 0u);
    }
}

static void test_lifter_two_byte_space_is_total(void) {
#if XAIR_HAVE_ZYDIS
    static const xair_arch architectures[] = {XAIR_ARCH_X86_32, XAIR_ARCH_X86_64};
    unsigned first;
    unsigned second;
    for (first = 0; first <= UINT8_MAX; ++first) {
        for (second = 0; second <= UINT8_MAX; ++second) {
            uint8_t bytes[XAIR_X86_MAX_INSTRUCTION_LENGTH];
            size_t i;
            size_t architecture_index;
            bytes[0] = (uint8_t)first;
            bytes[1] = (uint8_t)second;
            for (i = 2u; i < sizeof(bytes); ++i) {
                bytes[i] = (uint8_t)(first * 17u + second * 29u + i * 43u);
            }
            for (architecture_index = 0;
                 architecture_index < sizeof(architectures) / sizeof(architectures[0]);
                 ++architecture_index) {
                xair_module *module = NULL;
                xair_image image;
                xair_lift_options options;
                xair_lift_result lift;
                xair_analysis_result analysis;
                xair_diagnostic diagnostic;
                xair_status status;
                require_ok(xair_image_init(&image, bytes, sizeof(bytes), UINT64_C(0x100000)));
                memset(&options, 0, sizeof(options));
                options.arch = architectures[architecture_index];
                options.address = image.base;
                options.max_instructions = 1u;
                require_ok(xair_module_create(&module));
                status = xair_lift_basic_block_ex(module, &image, &options, &lift, &analysis, &diagnostic);
                assert(status == XAIR_OK || status == XAIR_ERR_RANGE ||
                    status == XAIR_ERR_UNSUPPORTED || status == XAIR_ERR_UNSUPPORTED_INSTRUCTION ||
                    status == XAIR_ERR_INCOMPLETE);
                if (status == XAIR_OK) {
                    assert(lift.block < xair_module_block_count(module));
                    assert(analysis.state == XAIR_ANALYSIS_COMPLETE || analysis.state == XAIR_ANALYSIS_PARTIAL);
                }
                xair_module_destroy(module);
            }
        }
    }
#endif
}

static void test_multiply_forms_execute(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t bytes[] = {
        0x48,0xb8,0x03,0,0,0,0,0,0,0, 0x48,0xbb,0x05,0,0,0,0,0,0,0,
        0x48,0xf7,0xe3, 0xc3
    };
    static const uint8_t imm8_bytes[] = {0x48,0x6b,0xc0,0x28,0xc3};
    xair_module *module = NULL; xair_exec_state *state = NULL; xair_exec_result exec;
    xair_image image; xair_lift_options options; xair_lift_result lift;
    size_t rax_index, rdx_index, cf_index;
    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x7000));
    memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64; options.address = image.base;
    require_ok(xair_module_create(&module)); require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    rax_index = return_index_for_value(&lift, output_reg_value(&lift, XAIR_X86_RAX));
    rdx_index = return_index_for_value(&lift, output_reg_value(&lift, XAIR_X86_RDX));
    cf_index = return_index_for_value(&lift, output_flag_value(&lift, 0));
    require_ok(xair_exec_state_create(module, &state)); require_ok(xair_exec_run(module, lift.block, state, 64, &exec));
    assert(exec.returns[rax_index].lo == 15 && exec.returns[rdx_index].lo == 0 && exec.returns[cf_index].lo == 0);
    xair_exec_state_destroy(state); xair_module_destroy(module);

    module = NULL; state = NULL;
    require_ok(xair_image_init(&image, imm8_bytes, sizeof(imm8_bytes), 0x7020));
    options.address = image.base;
    require_ok(xair_module_create(&module)); require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, input_reg_value(&lift, XAIR_X86_RAX), xair_exec_i(64, 3)));
    require_ok(xair_exec_run(module, lift.block, state, 64, &exec));
    require_ok(xair_exec_get_value(state, output_reg_value(&lift, XAIR_X86_RAX), &exec.returns[0]));
    assert(exec.returns[0].lo == 120);
    xair_exec_state_destroy(state); xair_module_destroy(module);
#endif
}

static void test_cmpxchg_value_and_flags(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t bytes[] = {
        0xb8,5,0,0,0, 0xbb,5,0,0,0, 0xb9,9,0,0,0, 0x0f,0xb1,0xcb, 0xc3
    };
    xair_module *module = NULL; xair_exec_state *state = NULL; xair_exec_result exec;
    xair_image image; xair_lift_options options; xair_lift_result lift;
    size_t rax_index, rbx_index, zf_index;
    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x7100));
    memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64; options.address = image.base;
    require_ok(xair_module_create(&module)); require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    rax_index = return_index_for_value(&lift, output_reg_value(&lift, XAIR_X86_RAX));
    rbx_index = return_index_for_value(&lift, output_reg_value(&lift, XAIR_X86_RBX));
    zf_index = return_index_for_value(&lift, output_flag_value(&lift, 3));
    require_ok(xair_exec_state_create(module, &state)); require_ok(xair_exec_run(module, lift.block, state, 64, &exec));
    assert(exec.returns[rax_index].lo == 5 && exec.returns[rbx_index].lo == 9 && exec.returns[zf_index].lo == 1);
    xair_exec_state_destroy(state); xair_module_destroy(module);
#endif
}

#if XAIR_HAVE_ZYDIS
static uint64_t run_flagless(const uint8_t *code, size_t n, unsigned mode, xair_x86_reg output,
                             uint64_t a, uint64_t c, uint64_t d, unsigned memory_bits) {
    xair_image image;
    xair_lift_options opts;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result exec;
    uint64_t result;
    size_t i;
    memset(&opts, 0, sizeof(opts));
    opts.arch = mode == 64 ? XAIR_ARCH_X86_64 : XAIR_ARCH_X86_32;
    opts.address = 0x4000;
    require_ok(xair_image_init(&image, code, n, opts.address));
    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &opts, &lift));
    require_ok(xair_verify_module(module, NULL));
    assert(lift.end_kind == XAIR_LIFT_END_RETURN && lift.output_flag_count == 0);
    require_ok(xair_exec_state_create(module, &state));
    if (memory_bits) {
        uint8_t bytes[8];
        for (i = 0; i < memory_bits / 8; ++i) bytes[i] = (uint8_t)(d >> (8 * i));
        d = 0x2103;
        require_ok(xair_exec_set_param(state, lift.memory_in, xair_exec_mem(0, (uint16_t)mode)));
        require_ok(xair_exec_store_bytes(state, 0, d, bytes, memory_bits / 8));
    }
    for (i = 0; i < lift.input_reg_count; ++i) {
        xair_x86_reg reg = lift.input_regs[i].reg;
        uint64_t value = reg == XAIR_X86_RAX ? a : reg == XAIR_X86_RCX ? c : d;
        assert(reg == XAIR_X86_RAX || reg == XAIR_X86_RCX || reg == XAIR_X86_RDX);
        require_ok(xair_exec_set_param(state, lift.input_regs[i].value, xair_exec_i((uint16_t)mode, value)));
    }
    require_ok(xair_exec_run(module, lift.block, state, 64, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    result = exec.returns[return_index_for_value(&lift, output_reg_value(&lift, output))].lo;
    for (i = 0; i < lift.output_reg_count; ++i) {
        xair_x86_reg reg = lift.output_regs[i].reg;
        if (reg != output) {
            uint64_t expected = reg == XAIR_X86_RAX ? a : reg == XAIR_X86_RCX ? c : d;
            assert(exec.returns[return_index_for_value(&lift, lift.output_regs[i].value)].lo == expected);
        }
    }
    xair_exec_state_destroy(state);
    xair_module_destroy(module);
    return result;
}
#endif

static void test_accumulator_extensions(void) {
#if XAIR_HAVE_ZYDIS
    unsigned mode, bits, pair, negative;
    for (mode = 32; mode <= 64; mode *= 2)
    for (bits = 16; bits <= mode; bits *= 2)
    for (pair = 0; pair <= 1; ++pair)
    for (negative = 0; negative <= 1; ++negative) {
        uint8_t code[3];
        size_t n = 0;
        unsigned input = pair ? bits : bits / 2;
        uint64_t mask = UINT64_MAX >> (64 - bits);
        uint64_t sign = UINT64_C(1) << (input - 1);
        uint64_t a = negative ? sign : sign - 1;
        uint64_t d = UINT64_C(0xfedcba9876543210) >> (64 - mode);
        uint64_t expected = pair ? (negative ? mask : 0) : (negative ? mask ^ (sign - 1) : a);
        if (bits == 16) {
            code[n++] = 0x66;
            a |= UINT64_C(0xaabb0000);
            expected |= (pair ? d : a) & ~mask;
        }
        if (bits == 64) code[n++] = 0x48;
        code[n++] = pair ? 0x99 : 0x98;
        code[n++] = 0xc3;
        assert(run_flagless(code, n, mode, pair ? XAIR_X86_RDX : XAIR_X86_RAX, a, 0, d, 0) == expected);
    }
#endif
}

static void test_flagless_shifts(void) {
#if XAIR_HAVE_ZYDIS
    unsigned mode, bits, kind, count, variant;
    for (mode = 32; mode <= 64; mode *= 2)
    for (bits = 32; bits <= mode; bits *= 2)
    for (kind = 0; kind < 4; ++kind)
    for (variant = 0; variant < 4; ++variant)
    for (count = 0; count < 130; ++count) {
        uint8_t code[] = {0xc4,0xe2,0x71,0xf7,0xc2,0xc3,0xc3};
        uint64_t mask = UINT64_MAX >> (64 - bits);
        uint64_t d = ((variant & 1) ? UINT64_C(0x81919191c1234567) : UINT64_C(0x1234567876543210)) & mask;
        unsigned shift = count % bits;
        uint64_t expected;
        if (kind == 3) {
            code[1] = 0xe3; code[2] = 0x7b; code[3] = 0xf0; code[5] = (uint8_t)count;
            expected = shift ? (d >> shift) | (d << (bits - shift)) : d;
        } else {
            code[2] += (uint8_t)kind;
            expected = kind == 0 ? d << shift : d >> shift;
            if (kind == 1 && (variant & 1)) expected |= mask ^ (mask >> shift);
        }
        if (bits == 64) code[2] |= 0x80;
        if (variant & 2) code[4] = 0x02;
        assert(run_flagless(code, kind == 3 ? 7 : 6, mode, XAIR_X86_RAX, 0, count, d,
                            (variant & 2) ? bits : 0) == (expected & mask));
    }
#endif
}

static void test_movbe_memory(void) {
#if XAIR_HAVE_ZYDIS
    uint16_t mode;
    unsigned width, store;
    for (mode = 32; mode <= 64; mode += 32)
    for (width = 16; width <= mode; width *= 2)
    for (store = 0; store <= 1; ++store) {
        /* ecx = address, eax = initial low word. Use an unaligned address. */
        uint8_t code[20] = {0xb9,1,0x10,0,0, 0xb8,0x78,0x56,0x34,0x12};
        uint8_t data[] = {1,2,3,4,5,6,7,8}, got[8];
        uint64_t expected = width == 16 ? UINT64_C(0x12340000) : 0;
        size_t n = 10, i;
        xair_module *module = NULL;
        xair_exec_state *state = NULL;
        xair_exec_result exec;
        xair_image image;
        xair_lift_options opts;
        xair_lift_result lift;
        if (width == 16) code[n++] = 0x66;
        if (width == 64) code[n++] = 0x48;
        code[n++] = 0x0f; code[n++] = 0x38; code[n++] = store ? 0xf1 : 0xf0;
        code[n++] = 0x01; code[n++] = 0xc3;
        require_ok(xair_image_init(&image, code, n, 0x7200));
        memset(&opts, 0, sizeof(opts));
        opts.arch = mode == 32 ? XAIR_ARCH_X86_32 : XAIR_ARCH_X86_64;
        opts.address = image.base;
        require_ok(xair_module_create(&module));
        require_ok(xair_lift_basic_block(module, &image, &opts, &lift));
        assert(lift.end_kind == XAIR_LIFT_END_RETURN);
        require_ok(xair_verify_module(module, NULL));
        require_ok(xair_exec_state_create(module, &state));
        require_ok(xair_exec_set_param(state, lift.memory_in, xair_exec_mem(0, mode)));
        require_ok(xair_exec_store_bytes(state, 0, 0x1001, data, sizeof(data)));
        require_ok(xair_exec_run(module, lift.block, state, 64, &exec));
        require_ok(xair_exec_load_bytes(state, 0, 0x1001, got, sizeof(got)));
        for (i = 0; i < width / 8; ++i) {
            unsigned shift = (unsigned)(width - 8 * (i + 1));
            expected |= (uint64_t)data[i] << shift;
            if (store) data[i] = (uint8_t)(UINT64_C(0x12345678) >> shift);
        }
        assert(memcmp(got, data, sizeof(data)) == 0);
        assert(exec.returns[return_index_for_value(&lift, output_reg_value(&lift, XAIR_X86_RAX))].lo ==
               (store ? UINT64_C(0x12345678) : expected));
        xair_exec_state_destroy(state);
        xair_module_destroy(module);
    }
#endif
}

static void test_memory_bit_address_crosses_units(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t bytes[] = {
        0x48,0xb8,0,0x10,0,0,0,0,0,0, 0xb9,35,0,0,0, 0x0f,0xab,0x08, 0xc3
    };
    uint8_t memory[8] = {0}, observed[8] = {0};
    xair_module *module = NULL; xair_exec_state *state = NULL; xair_exec_result exec;
    xair_image image; xair_lift_options options; xair_lift_result lift;
    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x7200));
    memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64; options.address = image.base;
    require_ok(xair_module_create(&module)); require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, lift.memory_in, xair_exec_mem(0, 64)));
    require_ok(xair_exec_store_bytes(state, 0, 0x1000, memory, sizeof(memory)));
    require_ok(xair_exec_run(module, lift.block, state, 64, &exec));
    require_ok(xair_exec_load_bytes(state, 0, 0x1000, observed, sizeof(observed)));
    assert(observed[4] == 8);
    xair_exec_state_destroy(state); xair_module_destroy(module);
#endif
}

static void test_divide_intrinsics_capture_fault_and_outputs(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t bytes[] = {0x48,0xf7,0xf3,0xc3};
    static const uint8_t signed_bytes[] = {0x48,0xf7,0xfb,0xc3};
    xair_module *module = NULL; xair_image image; xair_lift_options options; xair_lift_result lift;
    xair_exec_state *state = NULL; xair_exec_result exec; xair_exec_value quotient, remainder;
    size_t i; int found = 0;
    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x7300));
    memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64; options.address = image.base;
    require_ok(xair_module_create(&module)); require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    for (i = 0; i < xair_module_op_count(module); ++i) {
        xair_op_view op; xair_op_attributes attributes;
        require_ok(xair_module_get_op(module, (xair_op_id)i, &op));
        if (op.opcode != XAIR_OP_INTRINSIC) continue;
        require_ok(xair_op_attributes_get(module, (xair_op_id)i, &attributes));
        assert((attributes.effects & XAIR_EFFECT_MAY_FAULT) != 0);
        assert(strcmp(attributes.semantic_id, "x86.div") == 0);
        found = 1;
    }
    assert(found && lift.output_reg_count >= 2);
    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, input_reg_value(&lift, XAIR_X86_RAX), xair_exec_i(64, 10)));
    require_ok(xair_exec_set_param(state, input_reg_value(&lift, XAIR_X86_RDX), xair_exec_i(64, 0)));
    require_ok(xair_exec_set_param(state, input_reg_value(&lift, XAIR_X86_RBX), xair_exec_i(64, 2)));
    require_ok(xair_exec_run(module, lift.block, state, 64, &exec));
    if (exec.kind != XAIR_EXEC_HALTED_RETURN) fprintf(stderr, "divide-kind=%u code=%u\n", (unsigned)exec.kind, exec.code);
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    require_ok(xair_exec_get_value(state, output_reg_value(&lift, XAIR_X86_RAX), &quotient));
    require_ok(xair_exec_get_value(state, output_reg_value(&lift, XAIR_X86_RDX), &remainder));
    assert(quotient.lo == 5 && remainder.lo == 0); xair_exec_state_destroy(state);
    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, input_reg_value(&lift, XAIR_X86_RAX), xair_exec_i(64, 10)));
    require_ok(xair_exec_set_param(state, input_reg_value(&lift, XAIR_X86_RDX), xair_exec_i(64, 0)));
    require_ok(xair_exec_set_param(state, input_reg_value(&lift, XAIR_X86_RBX), xair_exec_i(64, 0)));
    require_ok(xair_exec_run(module, lift.block, state, 64, &exec)); assert(exec.kind == XAIR_EXEC_HALTED_FAULT);
    xair_exec_state_destroy(state);
    xair_module_destroy(module);

    module = NULL; state = NULL; found = 0;
    require_ok(xair_image_init(&image, signed_bytes, sizeof(signed_bytes), 0x7310));
    options.address = image.base;
    require_ok(xair_module_create(&module)); require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    for (i = 0; i < xair_module_op_count(module); ++i) {
        xair_op_view op; xair_op_attributes attributes;
        require_ok(xair_module_get_op(module, (xair_op_id)i, &op));
        if (op.opcode != XAIR_OP_INTRINSIC) continue;
        require_ok(xair_op_attributes_get(module, (xair_op_id)i, &attributes));
        if (strcmp(attributes.semantic_id, "x86.idiv") == 0) found = 1;
    }
    assert(found);
    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, input_reg_value(&lift, XAIR_X86_RAX), xair_exec_i(64, UINT64_C(0xfffffffffffffff6))));
    require_ok(xair_exec_set_param(state, input_reg_value(&lift, XAIR_X86_RDX), xair_exec_i(64, UINT64_MAX)));
    require_ok(xair_exec_set_param(state, input_reg_value(&lift, XAIR_X86_RBX), xair_exec_i(64, 2)));
    require_ok(xair_exec_run(module, lift.block, state, 64, &exec)); assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    require_ok(xair_exec_get_value(state, output_reg_value(&lift, XAIR_X86_RAX), &quotient));
    require_ok(xair_exec_get_value(state, output_reg_value(&lift, XAIR_X86_RDX), &remainder));
    assert(quotient.lo == UINT64_C(0xfffffffffffffffb) && remainder.lo == 0);
    xair_exec_state_destroy(state); state = NULL;

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, input_reg_value(&lift, XAIR_X86_RAX), xair_exec_i(64, 0)));
    require_ok(xair_exec_set_param(state, input_reg_value(&lift, XAIR_X86_RDX), xair_exec_i(64, 1)));
    require_ok(xair_exec_set_param(state, input_reg_value(&lift, XAIR_X86_RBX), xair_exec_i(64, 1)));
    require_ok(xair_exec_run(module, lift.block, state, 64, &exec)); assert(exec.kind == XAIR_EXEC_HALTED_FAULT);
    xair_exec_state_destroy(state);
    xair_module_destroy(module);
#endif
}

static void test_rep_string_intrinsic_contract(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t bytes[] = {0xf3,0xa4,0xc3};
    xair_module *module = NULL; xair_image image; xair_lift_options options; xair_lift_result lift;
    size_t i; int found = 0;
    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x7400));
    memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64; options.address = image.base;
    require_ok(xair_module_create(&module)); require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    for (i = 0; i < xair_module_op_count(module); ++i) {
        xair_op_view op; xair_op_attributes attributes;
        require_ok(xair_module_get_op(module, (xair_op_id)i, &op));
        if (op.opcode != XAIR_OP_INTRINSIC) continue;
        require_ok(xair_op_attributes_get(module, (xair_op_id)i, &attributes));
        assert(strcmp(attributes.semantic_id, "x86.intrinsic.string") == 0);
        assert((attributes.effects & (XAIR_EFFECT_READ_MEMORY | XAIR_EFFECT_WRITE_MEMORY)) != 0);
        found = 1;
    }
    assert(found); xair_module_destroy(module);
#endif
}

static void test_sse_value_contract(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t bytes[] = {0x0f,0x57,0xc1,0xc3};
    xair_module *module = NULL; xair_exec_state *state = NULL; xair_exec_result exec;
    xair_image image; xair_lift_options options; xair_lift_result lift; xair_exec_value a, b;
    size_t out_index;
    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x7500));
    memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64; options.address = image.base;
    require_ok(xair_module_create(&module)); require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.input_vector_count == 2 && lift.output_vector_count == 1);
    memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b)); a.type = b.type = xair_type_i(128);
    a.lo = UINT64_C(0xaaaaaaaaaaaaaaaa); a.hi = UINT64_C(0x5555555555555555);
    b.lo = UINT64_C(0xffff0000ffff0000); b.hi = UINT64_C(0x0000ffff0000ffff);
    out_index = return_index_for_value(&lift, lift.output_vectors[0].value);
    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, input_vector_value(&lift, 0), a));
    require_ok(xair_exec_set_param(state, input_vector_value(&lift, 1), b));
    require_ok(xair_exec_set_param(state, input_reg_value(&lift, XAIR_X86_RAX), xair_exec_i(64, 0)));
    require_ok(xair_exec_run(module, lift.block, state, 32, &exec));
    assert(exec.returns[out_index].lo == (a.lo ^ b.lo) && exec.returns[out_index].hi == (a.hi ^ b.hi));
    xair_exec_state_destroy(state); xair_module_destroy(module);
#endif
}

static void test_atomic_xadd_contract(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t bytes[] = {0xf0,0x0f,0xc1,0x08,0xc3};
    xair_module *module = NULL; xair_image image; xair_lift_options options; xair_lift_result lift;
    size_t i, barriers = 0;
    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x7600));
    memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64; options.address = image.base;
    require_ok(xair_module_create(&module)); require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    for (i = 0; i < xair_module_op_count(module); ++i) {
        xair_op_view op; require_ok(xair_module_get_op(module, (xair_op_id)i, &op));
        if (op.opcode == XAIR_OP_MEMORY_BARRIER) ++barriers;
    }
    assert(barriers == 2); xair_module_destroy(module);
#endif
}

static void test_fence_instructions_are_barriers(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t bytes[] = {
        0x0f,0xae,0xe8, 0x0f,0xae,0xf0, 0x0f,0xae,0xf8, 0xc3
    };
    xair_module *module = NULL;
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    size_t i, barriers = 0;
    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x7700));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = image.base;
    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.opaque_instruction_count == 0);
    for (i = 0; i < xair_module_op_count(module); ++i) {
        xair_op_view op;
        require_ok(xair_module_get_op(module, (xair_op_id)i, &op));
        if (op.opcode == XAIR_OP_MEMORY_BARRIER) {
            xair_op_attributes attributes;
            require_ok(xair_op_attributes_get(module, (xair_op_id)i, &attributes));
            assert(attributes.effects & XAIR_EFFECT_BARRIER);
            ++barriers;
        }
    }
    assert(barriers == 3);
    xair_module_destroy(module);
#endif
}

static void test_pause_has_no_dataflow_effect(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t bytes[] = {0xf3, 0x90, 0xc3};
    xair_module *module = NULL;
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x7800));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = image.base;
    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.opaque_instruction_count == 0);
    assert(lift.instructions == 2);
    xair_module_destroy(module);
#endif
}

static void test_prefetch_has_no_dataflow_effect(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t bytes[] = {0x0f, 0x18, 0x00, 0xc3};
    xair_module *module = NULL;
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x7900));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = image.base;
    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.opaque_instruction_count == 0);
    assert(lift.instructions == 2);
    xair_module_destroy(module);
#endif
}

static void test_movnti_stores_source_value(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t code32[] = {0x0f, 0xc3, 0x08, 0xc3};
    static const uint8_t code64[] = {0x48, 0x0f, 0xc3, 0x08, 0xc3};
    const uint8_t *codes[] = {code32, code64};
    const size_t lengths[] = {sizeof(code32), sizeof(code64)};
    size_t form;
    for (form = 0; form < 2; ++form) {
        xair_module *module = NULL;
        xair_image image;
        xair_lift_options options;
        xair_lift_result lift;
        size_t i, stores = 0;
        xair_value_id source = XAIR_INVALID_ID;
        require_ok(xair_image_init(&image, codes[form], lengths[form], 0x7a00));
        memset(&options, 0, sizeof(options));
        options.arch = XAIR_ARCH_X86_64;
        options.address = image.base;
        require_ok(xair_module_create(&module));
        require_ok(xair_lift_basic_block(module, &image, &options, &lift));
        assert(lift.opaque_instruction_count == 0);
        assert(lift.memory_out != XAIR_INVALID_ID);
        for (i = 0; i < xair_module_op_count(module); ++i) {
            xair_op_view op;
            require_ok(xair_module_get_op(module, (xair_op_id)i, &op));
            if (op.opcode == XAIR_OP_STORE) {
                const xair_value_id *inputs;
                size_t count;
                require_ok(xair_op_inputs(module, (xair_op_id)i, &inputs, &count));
                assert(count == 3);
                assert(xair_value_type(module, inputs[1]).bits == 64);
                assert(xair_value_type(module, inputs[2]).bits == (form ? 64 : 32));
                source = inputs[2];
                ++stores;
            }
        }
        assert(stores == 1);
        if (form) {
            assert(source == input_reg_value(&lift, XAIR_X86_RCX));
        } else {
            int found_extract = 0;
            for (i = 0; i < xair_module_op_count(module); ++i) {
                xair_op_view op;
                const xair_value_id *inputs, *results;
                size_t input_count, result_count;
                require_ok(xair_module_get_op(module, (xair_op_id)i, &op));
                if (op.opcode != XAIR_OP_EXTRACT) continue;
                require_ok(xair_op_inputs(module, (xair_op_id)i, &inputs, &input_count));
                require_ok(xair_op_results(module, (xair_op_id)i, &results, &result_count));
                if (input_count == 1 && result_count == 1 &&
                    inputs[0] == input_reg_value(&lift, XAIR_X86_RCX) &&
                    results[0] == source) found_extract = 1;
            }
            assert(found_extract);
        }
        xair_module_destroy(module);
    }
#endif
}

static void test_generated_scalar_differential_50000_cases(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t opcodes[] = {0x05, 0x2d, 0x25, 0x0d, 0x35};
    uint32_t random_state = UINT32_C(0x243f6a88);
    size_t family, iteration;
    for (family = 0; family < sizeof(opcodes); ++family) {
        for (iteration = 0; iteration < 10000; ++iteration) {
            uint8_t bytes[11] = {0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc3};
            uint32_t lhs, rhs, expected;
            xair_module *module = NULL; xair_exec_state *exec_state = NULL;
            xair_image image; xair_lift_options options; xair_lift_result lift; xair_exec_result exec;
            xair_value_id eax; size_t eax_index;
            random_state ^= random_state << 13; random_state ^= random_state >> 17; random_state ^= random_state << 5;
            lhs = random_state;
            random_state ^= random_state << 13; random_state ^= random_state >> 17; random_state ^= random_state << 5;
            rhs = random_state;
            bytes[1] = (uint8_t)lhs; bytes[2] = (uint8_t)(lhs >> 8); bytes[3] = (uint8_t)(lhs >> 16); bytes[4] = (uint8_t)(lhs >> 24);
            bytes[5] = opcodes[family];
            bytes[6] = (uint8_t)rhs; bytes[7] = (uint8_t)(rhs >> 8); bytes[8] = (uint8_t)(rhs >> 16); bytes[9] = (uint8_t)(rhs >> 24);
            expected = family == 0 ? lhs + rhs : family == 1 ? lhs - rhs : family == 2 ? lhs & rhs :
                family == 3 ? lhs | rhs : lhs ^ rhs;
            require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x6000));
            memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64; options.address = image.base;
            require_ok(xair_module_create(&module)); require_ok(xair_lift_basic_block(module, &image, &options, &lift));
            eax = output_reg_value(&lift, XAIR_X86_RAX); eax_index = return_index_for_value(&lift, eax);
            require_ok(xair_exec_state_create(module, &exec_state)); require_ok(xair_exec_run(module, lift.block, exec_state, 16, &exec));
            assert((uint32_t)exec.returns[eax_index].lo == expected);
            xair_exec_state_destroy(exec_state); xair_module_destroy(module);
        }
    }
#endif
}

int main(void) {
    test_platform_condition_and_thread_contract();
    test_concurrent_decoder_initialization_and_diagnostics();
    test_lift_mov_add_ret_executes();
    test_ret_exposes_abi_return_registers();
    test_lift_zydis_decoder_explicit_if_available();
    test_common_vector_move_forms_are_exact();
    test_lift_jz_metadata_and_condition();
    test_lift_rip_relative_load_executes();
    test_lift_direct_jump_metadata();
    test_lift_indirect_jump_retains_target();
    test_lift_logic_immediate_branch_executes();
    test_lift_supported_alu_and_jnz_execute();
    test_lift_stack_frame_memory_executes();
    test_lift_cpuid_is_modeled_intrinsic();
    test_lift_eax_write_zero_extends_rax();
    test_lift_x86_32_mov_add_ret_executes();
    test_lift_block_body_into_existing_block();
    test_lift_win64_call_is_first_class_and_provenanced();
    test_lift_sysv_and_x86_calls_use_selected_abi();
    test_canonical_decoder_records_aliases_effects_and_errors();
    test_canonical_decoder_all_conditions();
    test_frontend_names_conditions_and_special_lifts();
    test_partial_register_aliases_execute_exactly();
    test_all_gpr_alias_descriptors();
    test_shift_mask_flags_setcc_and_bit_count_execute();
    test_carry_stage_overflows_cancel();
    test_pushf_popf_restore_condition_flags();
    test_loopne_has_counter_and_flag_semantics();
    test_multiply_forms_execute();
    test_cmpxchg_value_and_flags();
    test_memory_bit_address_crosses_units();
    test_movbe_memory();
    test_accumulator_extensions();
    test_flagless_shifts();
    test_divide_intrinsics_capture_fault_and_outputs();
    test_rep_string_intrinsic_contract();
    test_sse_value_contract();
    test_atomic_xadd_contract();
    test_fence_instructions_are_barriers();
    test_pause_has_no_dataflow_effect();
    test_prefetch_has_no_dataflow_effect();
    test_movnti_stores_source_value();
    test_decoder_fuzz_15_byte_sequences_do_not_crash();
    test_bootstrap_decoder_instruction_and_error_matrix();
    test_lifter_two_byte_space_is_total();
    test_generated_scalar_differential_50000_cases();
    test_binary_loader_reads_elf_dynamic_init_metadata();
    return 0;
}
