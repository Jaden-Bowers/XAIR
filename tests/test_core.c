#include "xair/xair.h"
#include "xair/xair_vex.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void require_ok_at(xair_status status, int line) {
    if (status != XAIR_OK) {
        fprintf(stderr, "unexpected status at line %d: %s\n", line, xair_status_name(status));
        assert(status == XAIR_OK);
    }
}

#define require_ok(status_) require_ok_at((status_), __LINE__)

static void require_text_equal(const char *actual, const char *expected) {
    if (strcmp(actual, expected) != 0) {
        fprintf(stderr, "unexpected text:\n%s\nexpected:\n%s\n", actual, expected);
        assert(strcmp(actual, expected) == 0);
    }
}

static void test_ir_version_is_v03(void) {
    assert(XAIR_IR_VERSION_MAJOR == 0u);
    assert(strcmp(xair_ir_version_string(), "0.3.0") == 0);
    assert(xair_ir_version_u32() == 0x00000300u);
}

static void test_analysis_names_are_not_truncated(void) {
    static const char long_block[] =
        "block_name_that_is_deliberately_longer_than_the_old_thirty_two_character_storage_limit";
    static const char long_value[] =
        "value_name_that_is_deliberately_longer_than_the_old_thirty_two_character_storage_limit";
    xair_module *module = NULL;
    xair_block_id block;
    xair_value_id value;
    char text[1024];
    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, long_block, &block));
    require_ok(xair_build_const_u64(module, block, xair_type_i(8), 1, long_value, &value));
    require_ok(xair_set_return(module, block, &value, 1));
    assert(strcmp(xair_value_name(module, value), long_value) == 0);
    require_ok(xair_format_module(module, text, sizeof(text)));
    assert(strstr(text, long_block) != NULL);
    assert(strstr(text, long_value) != NULL);
    xair_module_destroy(module);
}

static void test_module_fingerprint_is_stable_and_structural(void) {
    xair_module *module = NULL;
    xair_block_id entry;
    xair_value_id value;
    uint64_t first;
    uint64_t second;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(64), 42, "value", &value));
    require_ok(xair_set_return(module, entry, &value, 1));
    require_ok(xair_module_fingerprint(module, &first));
    require_ok(xair_module_fingerprint(module, &second));
    assert(first != 0);
    assert(first == second);
    xair_module_destroy(module);
}

static void test_v0_golden_addr_and_flags_text(void) {
    static const char expected[] =
        "entry(%base:addr64, %delta:i64, %value:i64):\n"
        "  %addr:addr64 = addr_add.addr64 %base, %delta\n"
        "  %flags:flags6 = flags_logic.i64 %value\n"
        "  %zf:i1 = flag_zf.flags6 %flags\n"
        "  return (%addr, %zf)\n"
        "\n";
    xair_module *module = NULL;
    xair_error error;
    xair_block_id entry;
    xair_value_id base;
    xair_value_id delta;
    xair_value_id value;
    xair_value_id addr;
    xair_value_id flags;
    xair_value_id zf;
    xair_value_id returns[2];
    char text[1024];

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_addr(64), "base", &base));
    require_ok(xair_block_add_param(module, entry, xair_type_i(64), "delta", &delta));
    require_ok(xair_block_add_param(module, entry, xair_type_i(64), "value", &value));
    require_ok(xair_build_binary(module, entry, XAIR_OP_ADDR_ADD, xair_type_addr(64), base, delta, "addr", &addr));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAGS_LOGIC, xair_type_flags(6), value, "flags", &flags));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAG_ZF, xair_type_i(1), flags, "zf", &zf));
    returns[0] = addr;
    returns[1] = zf;
    require_ok(xair_set_return(module, entry, returns, 2));

    require_ok(xair_verify_module(module, &error));
    require_ok(xair_format_module(module, text, sizeof(text)));
    require_text_equal(text, expected);
    xair_module_destroy(module);
}

static void test_builder_freeze_makes_module_immutable(void) {
    xair_builder *builder = NULL;
    xair_module *module;
    xair_module *frozen = NULL;
    xair_error error;
    xair_canonicalize_stats stats;
    xair_value_numbering_stats vn_stats;
    xair_block_id entry;
    xair_block_id extra;
    xair_value_id value;
    xair_value_id rejected;
    char text[512];

    require_ok(xair_builder_create(&builder));
    module = xair_builder_module(builder);
    assert(module != NULL);
    assert(!xair_module_is_frozen(module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(64), 7, "value", &value));
    require_ok(xair_set_return(module, entry, &value, 1));
    require_ok(xair_get_value_numbering_stats(module, &vn_stats));
    assert(vn_stats.entries == 1);
    require_ok(xair_builder_freeze(builder, &frozen));
    assert(frozen == module);
    assert(xair_builder_module(builder) == NULL);
    assert(xair_module_is_frozen(frozen));
    require_ok(xair_get_value_numbering_stats(frozen, &vn_stats));
    assert(vn_stats.entries == 0);
    assert(vn_stats.created == 1);

    require_ok(xair_verify_module(frozen, &error));
    require_ok(xair_format_module(frozen, text, sizeof(text)));
    assert(strstr(text, "return (%value)") != NULL);
    assert(xair_block_create(frozen, "extra", &extra) == XAIR_ERR_BAD_ARG);
    assert(xair_build_const_u64(frozen, entry, xair_type_i(64), 9, "rejected", &rejected) == XAIR_ERR_BAD_ARG);
    assert(xair_canonicalize_module(frozen, &stats, &error) == XAIR_ERR_BAD_ARG);

    xair_builder_destroy(builder);
    xair_module_destroy(frozen);
}

static void test_global_constant_pool_reuses_across_blocks(void) {
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result result;
    xair_error error;
    xair_value_numbering_stats stats;
    xair_block_id entry;
    xair_block_id next;
    xair_value_id zero0;
    xair_value_id zero1;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_create(module, "next", &next));

    require_ok(xair_build_const_u64(module, entry, xair_type_i(64), 0, "zero0", &zero0));
    require_ok(xair_set_jump(module, entry, next, NULL, 0));
    require_ok(xair_build_const_u64(module, next, xair_type_i(64), 0, "zero1", &zero1));
    require_ok(xair_set_return(module, next, &zero1, 1));

    assert(zero0 == zero1);
    assert(xair_module_op_count(module) == 1);
    require_ok(xair_get_value_numbering_stats(module, &stats));
    assert(stats.entries == 1);
    assert(stats.created == 1);
    assert(stats.reused == 1);
    require_ok(xair_verify_module(module, &error));

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, next, state, 16, &result));
    assert(result.kind == XAIR_EXEC_HALTED_RETURN);
    assert(result.return_count == 1);
    assert(result.returns[0].lo == 0);
    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_v0_verifier_rejects_bad_memory_token(void) {
    xair_module *module = NULL;
    xair_error error;
    xair_block_id entry;
    xair_value_id not_memory;
    xair_value_id addr;
    xair_value_id loaded;
    xair_status status;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_i(64), "not_memory", &not_memory));
    require_ok(xair_block_add_param(module, entry, xair_type_addr(64), "addr", &addr));
    require_ok(xair_build_load(module, entry, xair_type_i(32), not_memory, addr, XAIR_ENDIAN_LE, "loaded", &loaded));
    require_ok(xair_set_return(module, entry, &loaded, 1));

    status = xair_verify_module(module, &error);
    assert(status == XAIR_ERR_VERIFY);
    assert(strstr(error.message, "memory operation requires") != NULL);
    xair_module_destroy(module);
}

static void test_v0_verifier_rejects_bad_branch_condition(void) {
    xair_module *module = NULL;
    xair_error error;
    xair_block_id entry;
    xair_block_id taken;
    xair_block_id fall;
    xair_value_id condition;
    xair_status status;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_create(module, "taken", &taken));
    require_ok(xair_block_create(module, "fall", &fall));
    require_ok(xair_block_add_param(module, entry, xair_type_i(32), "condition", &condition));
    require_ok(xair_set_return(module, taken, NULL, 0));
    require_ok(xair_set_return(module, fall, NULL, 0));
    require_ok(xair_set_cbranch(module, entry, condition, taken, NULL, 0, fall, NULL, 0));

    status = xair_verify_module(module, &error);
    assert(status == XAIR_ERR_VERIFY);
    assert(strstr(error.message, "conditional branch requires available i1 condition") != NULL);
    xair_module_destroy(module);
}

static void test_v0_verifier_rejects_bad_flag_extract(void) {
    xair_module *module = NULL;
    xair_error error;
    xair_block_id entry;
    xair_value_id not_flags;
    xair_value_id zf;
    xair_status status;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_i(64), "not_flags", &not_flags));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAG_ZF, xair_type_i(1), not_flags, "zf", &zf));
    require_ok(xair_set_return(module, entry, &zf, 1));

    status = xair_verify_module(module, &error);
    assert(status == XAIR_ERR_VERIFY);
    assert(strstr(error.message, "requires flags input") != NULL);
    xair_module_destroy(module);
}

static void test_flags_and_branch(void) {
    xair_module *module = NULL;
    xair_error error;
    xair_block_id entry;
    xair_block_id taken;
    xair_block_id fall;
    xair_value_id rax;
    xair_value_id rbx;
    xair_value_id mem;
    xair_value_id sum;
    xair_value_id flags;
    xair_value_id zf;
    xair_value_id ignored;
    xair_value_id args[2];
    char text[2048];

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_create(module, "taken", &taken));
    require_ok(xair_block_create(module, "fall", &fall));

    require_ok(xair_block_add_param(module, entry, xair_type_i(64), "rax", &rax));
    require_ok(xair_block_add_param(module, entry, xair_type_i(64), "rbx", &rbx));
    require_ok(xair_block_add_param(module, entry, xair_type_mem(0, 64), "m0", &mem));

    require_ok(xair_block_add_param(module, taken, xair_type_i(64), "taken_rax", &ignored));
    require_ok(xair_block_add_param(module, taken, xair_type_mem(0, 64), "taken_mem", &ignored));
    require_ok(xair_set_return(module, taken, NULL, 0));

    require_ok(xair_block_add_param(module, fall, xair_type_i(64), "fall_rax", &ignored));
    require_ok(xair_block_add_param(module, fall, xair_type_mem(0, 64), "fall_mem", &ignored));
    require_ok(xair_set_return(module, fall, NULL, 0));

    require_ok(xair_build_binary(module, entry, XAIR_OP_ADD, xair_type_i(64), rax, rbx, "sum", &sum));
    require_ok(xair_build_binary(module, entry, XAIR_OP_FLAGS_ADD, xair_type_flags(6), rax, rbx, "cc", &flags));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAG_ZF, xair_type_i(1), flags, "zf", &zf));

    args[0] = sum;
    args[1] = mem;
    require_ok(xair_set_cbranch(module, entry, zf, taken, args, 2, fall, args, 2));

    require_ok(xair_verify_module(module, &error));
    require_ok(xair_format_module(module, text, sizeof(text)));
    assert(strstr(text, "flags_add.i64") != NULL);
    assert(strstr(text, "cbranch") != NULL);
    xair_module_destroy(module);
}

static void test_memory_versions(void) {
    xair_module *module = NULL;
    xair_error error;
    xair_block_id entry;
    xair_value_id mem0;
    xair_value_id addr;
    xair_value_id value;
    xair_value_id mem1;
    xair_value_id loaded;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_mem(0, 64), "m0", &mem0));
    require_ok(xair_block_add_param(module, entry, xair_type_addr(64), "addr", &addr));
    require_ok(xair_block_add_param(module, entry, xair_type_i(32), "value", &value));

    require_ok(xair_build_store(module, entry, mem0, addr, value, XAIR_ENDIAN_LE, "m1", &mem1));
    require_ok(xair_build_load(module, entry, xair_type_i(32), mem1, addr, XAIR_ENDIAN_LE, "loaded", &loaded));
    require_ok(xair_set_return(module, entry, &loaded, 1));

    require_ok(xair_verify_module(module, &error));
    xair_module_destroy(module);
}

static void test_type_mismatch_is_rejected(void) {
    xair_module *module = NULL;
    xair_error error;
    xair_block_id entry;
    xair_value_id a;
    xair_value_id b;
    xair_value_id bad;
    xair_status status;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_i(32), "a", &a));
    require_ok(xair_block_add_param(module, entry, xair_type_i(64), "b", &b));
    require_ok(xair_build_binary(module, entry, XAIR_OP_ADD, xair_type_i(32), a, b, "bad", &bad));
    require_ok(xair_set_return(module, entry, &bad, 1));

    status = xair_verify_module(module, &error);
    assert(status == XAIR_ERR_VERIFY);
    assert(strstr(error.message, "matching integer") != NULL);
    xair_module_destroy(module);
}

static void test_plain_add_rejects_addresses(void) {
    xair_module *module = NULL;
    xair_error error;
    xair_block_id entry;
    xair_value_id lhs;
    xair_value_id rhs;
    xair_value_id bad;
    xair_status status;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_addr(64), "lhs", &lhs));
    require_ok(xair_block_add_param(module, entry, xair_type_addr(64), "rhs", &rhs));
    require_ok(xair_build_binary(module, entry, XAIR_OP_ADD, xair_type_addr(64), lhs, rhs, "bad", &bad));
    require_ok(xair_set_return(module, entry, &bad, 1));

    status = xair_verify_module(module, &error);
    assert(status == XAIR_ERR_VERIFY);
    assert(strstr(error.message, "matching integer") != NULL);
    xair_module_destroy(module);
}

static void test_addr_add_accepts_address_and_integer(void) {
    xair_module *module = NULL;
    xair_error error;
    xair_block_id entry;
    xair_value_id base;
    xair_value_id delta;
    xair_value_id next;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_addr(64), "base", &base));
    require_ok(xair_block_add_param(module, entry, xair_type_i(64), "delta", &delta));
    require_ok(xair_build_binary(module, entry, XAIR_OP_ADDR_ADD, xair_type_addr(64), base, delta, "next", &next));
    require_ok(xair_set_return(module, entry, &next, 1));

    require_ok(xair_verify_module(module, &error));
    xair_module_destroy(module);
}

static void test_structural_value_numbering_reuses_nodes(void) {
    xair_module *module = NULL;
    xair_error error;
    xair_value_numbering_stats stats;
    xair_canonicalize_stats canon_stats;
    xair_block_id entry;
    xair_value_id mem0;
    xair_value_id addr;
    xair_value_id value;
    xair_value_id c0;
    xair_value_id c1;
    xair_value_id flags0;
    xair_value_id flags1;
    xair_value_id sum0;
    xair_value_id sum1;
    xair_value_id load0;
    xair_value_id load1;
    xair_value_id store0;
    xair_value_id store1;
    xair_value_id returns[3];

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_mem(0, 64), "m0", &mem0));
    require_ok(xair_block_add_param(module, entry, xair_type_addr(64), "addr", &addr));
    require_ok(xair_block_add_param(module, entry, xair_type_i(64), "value", &value));

    require_ok(xair_build_const_u64(module, entry, xair_type_i(64), 7, "c0", &c0));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(64), 7, "c1", &c1));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAGS_LOGIC, xair_type_flags(6), value, "flags0", &flags0));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAGS_LOGIC, xair_type_flags(6), value, "flags1", &flags1));
    require_ok(xair_build_binary(module, entry, XAIR_OP_ADD, xair_type_i(64), value, c0, "sum0", &sum0));
    require_ok(xair_build_binary(module, entry, XAIR_OP_ADD, xair_type_i(64), value, c0, "sum1", &sum1));
    require_ok(xair_build_load(module, entry, xair_type_i(64), mem0, addr, XAIR_ENDIAN_LE, "load0", &load0));
    require_ok(xair_build_load(module, entry, xair_type_i(64), mem0, addr, XAIR_ENDIAN_LE, "load1", &load1));
    require_ok(xair_build_store(module, entry, mem0, addr, c0, XAIR_ENDIAN_LE, "store0", &store0));
    require_ok(xair_build_store(module, entry, mem0, addr, c0, XAIR_ENDIAN_LE, "store1", &store1));

    assert(c0 == c1);
    assert(flags0 == flags1);
    assert(sum0 == sum1);
    assert(load0 != load1);
    assert(store0 != store1);
    assert(xair_module_op_count(module) == 7);
    require_ok(xair_get_value_numbering_stats(module, &stats));
    assert(stats.entries == 3);
    assert(stats.created == 3);
    assert(stats.reused == 3);

    returns[0] = store0;
    returns[1] = sum0;
    returns[2] = load0;
    require_ok(xair_set_return(module, entry, returns, 3));
    require_ok(xair_verify_module(module, &error));
    require_ok(xair_canonicalize_module(module, &canon_stats, &error));
    require_ok(xair_get_value_numbering_stats(module, &stats));
    assert(stats.entries == 0);
    assert(stats.reused == 3);
    assert(canon_stats.value_number_entries_before == 3);
    assert(canon_stats.value_number_entries_after == 0);
    xair_module_destroy(module);
}

static void test_canonicalizes_commutative_order(void) {
    xair_module *module = NULL;
    xair_error error;
    xair_canonicalize_stats stats;
    xair_block_id entry;
    xair_value_id b;
    xair_value_id a;
    xair_value_id sum;
    char text[1024];

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_i(64), "b", &b));
    require_ok(xair_block_add_param(module, entry, xair_type_i(64), "a", &a));
    require_ok(xair_build_binary(module, entry, XAIR_OP_ADD, xair_type_i(64), b, a, "sum", &sum));
    require_ok(xair_set_return(module, entry, &sum, 1));

    require_ok(xair_canonicalize_module(module, &stats, &error));
    require_ok(xair_format_module(module, text, sizeof(text)));
    assert(strstr(text, "add.i64 %a, %b") != NULL);
    assert(stats.operands_reordered == 1);
    xair_module_destroy(module);
}

static void test_canonicalize_folds_constants_and_is_idempotent(void) {
    xair_module *module = NULL;
    xair_error error;
    xair_canonicalize_stats first;
    xair_canonicalize_stats second;
    xair_block_id entry;
    xair_value_id two;
    xair_value_id three;
    xair_value_id sum;
    char text1[1024];
    char text2[1024];

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(32), 2, "two", &two));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(32), 3, "three", &three));
    require_ok(xair_build_binary(module, entry, XAIR_OP_ADD, xair_type_i(32), three, two, "sum", &sum));
    require_ok(xair_set_return(module, entry, &sum, 1));

    require_ok(xair_canonicalize_module(module, &first, &error));
    require_ok(xair_format_module(module, text1, sizeof(text1)));
    assert(strstr(text1, "%sum:i32 = const.i32 0x5") != NULL);
    assert(first.constants_folded == 1);
    assert(first.operations_after == 1);

    require_ok(xair_canonicalize_module(module, &second, &error));
    require_ok(xair_format_module(module, text2, sizeof(text2)));
    assert(strcmp(text1, text2) == 0);
    assert(second.constants_folded == 0);
    assert(second.dead_operations_removed == 0);
    xair_module_destroy(module);
}

static void test_canonicalize_releases_dead_value_names(void) {
    xair_module *module = NULL;
    xair_error error;
    xair_canonicalize_stats stats;
    xair_block_id entry;
    xair_value_id keep;
    xair_value_id dead_a;
    xair_value_id dead_b;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(32), 1, "keep", &keep));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(32), 2, "dead_a", &dead_a));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(32), 3, "dead_b", &dead_b));
    require_ok(xair_set_return(module, entry, &keep, 1));

    require_ok(xair_canonicalize_module(module, &stats, &error));
    assert(stats.dead_values_removed == 2);
    assert(stats.dead_operations_removed == 2);
    (void)dead_a;
    (void)dead_b;
    xair_module_destroy(module);
}

static void test_canonicalize_folds_flag_extract_and_removes_flag_summary(void) {
    xair_module *module = NULL;
    xair_error error;
    xair_canonicalize_stats stats;
    xair_block_id entry;
    xair_value_id lhs;
    xair_value_id rhs;
    xair_value_id flags;
    xair_value_id zf;
    char text[1024];

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(8), 0xff, "lhs", &lhs));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(8), 1, "rhs", &rhs));
    require_ok(xair_build_binary(module, entry, XAIR_OP_FLAGS_ADD, xair_type_flags(6), lhs, rhs, "flags", &flags));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAG_ZF, xair_type_i(1), flags, "zf", &zf));
    require_ok(xair_set_return(module, entry, &zf, 1));

    require_ok(xair_canonicalize_module(module, &stats, &error));
    require_ok(xair_format_module(module, text, sizeof(text)));
    assert(strstr(text, "%zf:i1 = const.i1 0x1") != NULL);
    assert(strstr(text, "flags_add") == NULL);
    assert(stats.dead_operations_removed == 3);
    xair_module_destroy(module);
}

static void test_canonicalize_folds_logic_flag_extracts(void) {
    xair_module *module = NULL;
    xair_error error;
    xair_canonicalize_stats stats;
    xair_block_id entry;
    xair_value_id zero;
    xair_value_id sign;
    xair_value_id zero_flags;
    xair_value_id sign_flags;
    xair_value_id zf;
    xair_value_id cf;
    xair_value_id of;
    xair_value_id sf;
    xair_value_id returns[4];
    char text[1536];

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(8), 0, "zero", &zero));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(8), 0x80, "sign", &sign));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAGS_LOGIC, xair_type_flags(6), zero, "zero_flags", &zero_flags));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAGS_LOGIC, xair_type_flags(6), sign, "sign_flags", &sign_flags));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAG_ZF, xair_type_i(1), zero_flags, "zf", &zf));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAG_CF, xair_type_i(1), sign_flags, "cf", &cf));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAG_OF, xair_type_i(1), sign_flags, "of", &of));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAG_SF, xair_type_i(1), sign_flags, "sf", &sf));
    returns[0] = zf;
    returns[1] = cf;
    returns[2] = of;
    returns[3] = sf;
    require_ok(xair_set_return(module, entry, returns, 4));

    require_ok(xair_canonicalize_module(module, &stats, &error));
    require_ok(xair_format_module(module, text, sizeof(text)));
    assert(strstr(text, "%zf:i1 = const.i1 0x1") != NULL);
    assert(strstr(text, "%cf:i1 = const.i1 0x0") != NULL);
    assert(strstr(text, "%of:i1 = const.i1 0x0") != NULL);
    assert(strstr(text, "%sf:i1 = const.i1 0x1") != NULL);
    assert(strstr(text, "flags_logic") == NULL);
    assert(stats.constants_folded == 4);
    xair_module_destroy(module);
}

static void test_lazy_shift_flags_and_extra_extracts_execute(void) {
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result result;
    xair_error error;
    xair_canonicalize_stats stats;
    xair_block_id entry;
    xair_value_id lhs;
    xair_value_id shift;
    xair_value_id add_lhs;
    xair_value_id add_rhs;
    xair_value_id shift_flags;
    xair_value_id add_flags;
    xair_value_id zf;
    xair_value_id cf;
    xair_value_id of;
    xair_value_id sf;
    xair_value_id pf;
    xair_value_id shl_af;
    xair_value_id add_af;
    xair_value_id returns[6];

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(8), 0x80, "lhs", &lhs));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(8), 1, "shift", &shift));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(8), 0x0f, "add_lhs", &add_lhs));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(8), 1, "add_rhs", &add_rhs));
    require_ok(xair_build_binary(module, entry, XAIR_OP_FLAGS_ADD, xair_type_flags(6), add_lhs, add_rhs, "add_flags", &add_flags));
    require_ok(xair_build_shift_flags(module, entry, lhs, shift, add_flags, "shift_flags", &shift_flags));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAG_ZF, xair_type_i(1), shift_flags, "zf", &zf));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAG_CF, xair_type_i(1), shift_flags, "cf", &cf));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAG_OF, xair_type_i(1), shift_flags, "of", &of));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAG_SF, xair_type_i(1), shift_flags, "sf", &sf));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAG_PF, xair_type_i(1), shift_flags, "pf", &pf));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAG_AF, xair_type_i(1), shift_flags, "shl_af", &shl_af));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAG_AF, xair_type_i(1), add_flags, "add_af", &add_af));
    returns[0] = zf;
    returns[1] = cf;
    returns[2] = of;
    returns[3] = sf;
    returns[4] = pf;
    returns[5] = add_af;
    require_ok(xair_set_return(module, entry, returns, 6));
    require_ok(xair_verify_module(module, &error));

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, entry, state, 32, &result));
    assert(result.kind == XAIR_EXEC_HALTED_RETURN);
    assert(result.return_count == 6);
    assert(result.returns[0].lo == 1);
    assert(result.returns[1].lo == 1);
    assert(result.returns[2].lo == 1);
    assert(result.returns[3].lo == 0);
    assert(result.returns[4].lo == 1);
    assert(result.returns[5].lo == 1);
    xair_exec_state_destroy(state);

    require_ok(xair_canonicalize_module(module, &stats, &error));
    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, entry, state, 32, &result));
    assert(result.kind == XAIR_EXEC_HALTED_RETURN);
    assert(result.returns[0].lo == 1);
    assert(result.returns[5].lo == 1);
    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_canonicalize_removes_unused_store_and_measures_inflation(void) {
    xair_module *module = NULL;
    xair_error error;
    xair_canonicalize_stats stats;
    xair_module_metrics metrics;
    xair_block_id entry;
    xair_value_id mem0;
    xair_value_id addr;
    xair_value_id value;
    xair_value_id mem1;
    double ratio;
    char text[1024];

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_mem(0, 64), "m0", &mem0));
    require_ok(xair_block_add_param(module, entry, xair_type_addr(64), "addr", &addr));
    require_ok(xair_block_add_param(module, entry, xair_type_i(32), "value", &value));
    require_ok(xair_build_store(module, entry, mem0, addr, value, XAIR_ENDIAN_LE, "m1", &mem1));
    require_ok(xair_set_return(module, entry, &value, 1));

    require_ok(xair_canonicalize_module(module, &stats, &error));
    require_ok(xair_format_module(module, text, sizeof(text)));
    assert(strstr(text, "store") != NULL);
    assert(stats.dead_operations_removed == 0);

    require_ok(xair_get_module_metrics(module, &metrics));
    assert(metrics.operations == 1);
    require_ok(xair_ops_per_instruction(module, 2, &ratio));
    assert(ratio == 0.5);
    (void)mem1;
    xair_module_destroy(module);
}


static xair_source_id add_test_source(xair_module *module, uint64_t va, uint16_t index) {
    xair_source_record source;
    xair_source_id id;
    memset(&source, 0, sizeof(source));
    source.location.instruction_va = va;
    source.location.instruction_length = 3;
    source.location.instruction_index = index;
    source.location.section_id = 2;
    source.kind = XAIR_SOURCE_MACHINE;
    source.confidence = XAIR_CONFIDENCE_EXACT;
    source.decoder_instruction_id = 17;
    source.decoder_name = "test-decoder";
    source.decoder_version = "1.0";
    source.semantic_id = "test.mov";
    require_ok(xair_module_add_source(module, &source, &id));
    return id;
}

static void test_v03_provenance_unknown_and_json(void) {
    xair_module *module = NULL;
    xair_block_id entry;
    xair_value_id constant_a, constant_b, unknown_a, unknown_b;
    xair_value_id returns[3];
    const xair_source_id *sources;
    size_t source_count;
    xair_op_id source_ops[4];
    size_t source_op_count;
    xair_exec_state *state = NULL;
    xair_exec_result result;
    char json[8192];

    require_ok(xair_module_create(&module));
    require_ok(xair_module_set_target(module, "x86_64", "win64"));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_module_set_current_source(module, add_test_source(module, 0x140001000, 0)));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(64), 7, "seven", &constant_a));
    require_ok(xair_module_set_current_source(module, add_test_source(module, 0x140001003, 1)));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(64), 7, "seven_again", &constant_b));
    assert(constant_a == constant_b);
    require_ok(xair_op_sources(module, 0, &sources, &source_count));
    assert(source_count == 2 && sources[0] != sources[1]);
    require_ok(xair_source_operations(module, sources[0], source_ops, 4, &source_op_count));
    assert(source_op_count == 1 && source_ops[0] == 0);
    require_ok(xair_build_unknown(module, entry, xair_type_i(1), "initial.zf", "zf_a", &unknown_a));
    require_ok(xair_build_unknown(module, entry, xair_type_i(1), "initial.cf", "cf_b", &unknown_b));
    assert(unknown_a != unknown_b);
    returns[0] = constant_a; returns[1] = unknown_a; returns[2] = unknown_b;
    require_ok(xair_set_return(module, entry, returns, 3));
    require_ok(xair_verify_module(module, NULL));
    require_ok(xair_format_module_json(module, json, sizeof(json)));
    assert(strstr(json, "140001000") == NULL); /* addresses are emitted deterministically as decimal */
    assert(strstr(json, "5368713216") != NULL);
    assert(strstr(json, "test-decoder") != NULL);
    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, entry, state, 4, &result));
    assert(result.kind == XAIR_EXEC_HALTED_UNKNOWN_VALUE_REQUIRED);
    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_value_numbered_provenance_growth_is_bounded(void) {
    xair_module *module = NULL;
    xair_block_id entry;
    xair_value_id value = XAIR_INVALID_ID;
    xair_value_id first_value = XAIR_INVALID_ID;
    xair_value_id unprovenanced_a = XAIR_INVALID_ID;
    xair_value_id unprovenanced_b = XAIR_INVALID_ID;
    xair_op_id source_op = XAIR_INVALID_ID;
    xair_blob blob = {0};
    xair_value_numbering_stats stats;
    const xair_source_id *terminator_sources = NULL;
    size_t terminator_source_count;
    size_t source_op_count;
    size_t i;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    for (i = 0; i < 4096; ++i) {
        require_ok(xair_module_set_current_source(
            module, add_test_source(module, UINT64_C(0x140100000) + i, (uint16_t)i)));
        require_ok(xair_build_const_u64(
            module, entry, xair_type_i(64), 0, "shared_zero", &value));
        if (i == 0) first_value = value;
    }
    require_ok(xair_module_set_current_source(module, 0));
    require_ok(xair_build_const_u64(
        module, entry, xair_type_i(64), 0, "first_again", &value));
    assert(value == first_value);
    require_ok(xair_module_set_current_source(module, XAIR_INVALID_SOURCE_ID));
    require_ok(xair_build_const_u64(
        module, entry, xair_type_i(64), 0, "unprovenanced_a", &unprovenanced_a));
    require_ok(xair_build_const_u64(
        module, entry, xair_type_i(64), 0, "unprovenanced_b", &unprovenanced_b));
    assert(unprovenanced_a == unprovenanced_b && unprovenanced_a != first_value);
    require_ok(xair_module_set_current_source(module, 4095));
    require_ok(xair_set_return(module, entry, &value, 1));
    require_ok(xair_module_freeze(module));
    require_ok(xair_module_serialize(module, &blob));
    require_ok(xair_get_value_numbering_stats(module, &stats));
    assert(xair_module_op_count(module) == 65);
    assert(stats.collisions < 4096u * 16u);
    require_ok(xair_terminator_sources(
        module, entry, &terminator_sources, &terminator_source_count));
    assert(terminator_source_count == 1 && terminator_sources[0] == 4095);
    for (i = 0; i < 4096; ++i) {
        require_ok(xair_source_operations(
            module, (xair_source_id)i, &source_op, 1, &source_op_count));
        assert(source_op_count == 1 && source_op < xair_module_op_count(module));
    }
    assert(blob.size < 512u * 1024u);
    xair_blob_destroy(&blob);
    xair_module_destroy(module);
}

static void test_v03_multi_result_call_effects_and_introspection(void) {
    xair_module *module = NULL, *copy = NULL;
    xair_block_id entry;
    xair_value_id inputs[2], results[2];
    xair_type result_types[2];
    const char *names[2] = {"rax", "memory_after_call"};
    xair_op_attributes attributes;
    xair_op_attributes copied_attributes;
    xair_op_view legacy_view;
    xair_op_view_v3 view;
    const xair_value_id *span;
    const xair_source_id *source_span;
    size_t count, uses;
    uint64_t wide_lo, wide_hi;
    xair_canonicalize_stats stats;
    xair_blob blob = {0};

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_i(64), "rcx", &inputs[0]));
    require_ok(xair_block_add_param(module, entry, xair_type_mem(0, 64), "memory", &inputs[1]));
    memset(&attributes, 0, sizeof(attributes));
    attributes.kind = XAIR_ATTR_CALL;
    attributes.effects = XAIR_EFFECT_READ_MEMORY | XAIR_EFFECT_WRITE_MEMORY;
    attributes.call_kind = XAIR_CALL_DIRECT_EXTERNAL;
    attributes.calling_convention = XAIR_CC_WIN64;
    attributes.direct_target = 0x180001000;
    attributes.import_module = "KERNEL32.dll";
    attributes.import_name = "GetTickCount64";
    attributes.confidence = XAIR_CONFIDENCE_EXACT;
    result_types[0] = xair_type_i(64); result_types[1] = xair_type_mem(0, 64);
    require_ok(xair_build_call(module, entry, inputs, 2, result_types, names, 2, &attributes, results));
    require_ok(xair_set_return(module, entry, &results[0], 1));
    require_ok(xair_verify_module(module, NULL));
    require_ok(xair_module_get_op(module, 0, &legacy_view));
    require_ok(xair_module_get_op_v3(module, 0, &view));
    assert(view.input_count == 2 && view.result_count == 2);
    assert(xair_module_get_op(NULL, 0, &legacy_view) == XAIR_ERR_BAD_ARG);
    assert(xair_module_get_op(module, 0, NULL) == XAIR_ERR_BAD_ARG);
    assert(xair_module_get_op(module, 99, &legacy_view) == XAIR_ERR_BAD_ARG);
    assert(xair_module_get_op_v3(NULL, 0, &view) == XAIR_ERR_BAD_ARG);
    assert(xair_module_get_op_v3(module, 0, NULL) == XAIR_ERR_BAD_ARG);
    assert(xair_module_get_op_v3(module, 99, &view) == XAIR_ERR_BAD_ARG);
    require_ok(xair_op_inputs(module, 0, &span, &count));
    assert(count == 2 && span[0] == inputs[0] && span[1] == inputs[1]);
    assert(xair_op_inputs(NULL, 0, &span, &count) == XAIR_ERR_BAD_ARG);
    assert(xair_op_inputs(module, 0, NULL, &count) == XAIR_ERR_BAD_ARG);
    assert(xair_op_inputs(module, 0, &span, NULL) == XAIR_ERR_BAD_ARG);
    assert(xair_op_inputs(module, 99, &span, &count) == XAIR_ERR_BAD_ARG);
    require_ok(xair_op_results(module, 0, &span, &count));
    assert(count == 2 && span[0] == results[0] && span[1] == results[1]);
    assert(xair_op_results(NULL, 0, &span, &count) == XAIR_ERR_BAD_ARG);
    assert(xair_op_results(module, 0, NULL, &count) == XAIR_ERR_BAD_ARG);
    assert(xair_op_results(module, 0, &span, NULL) == XAIR_ERR_BAD_ARG);
    assert(xair_op_results(module, 99, &span, &count) == XAIR_ERR_BAD_ARG);
    require_ok(xair_op_attributes_get(module, 0, &copied_attributes));
    assert(copied_attributes.kind == XAIR_ATTR_CALL);
    assert(xair_op_attributes_get(NULL, 0, &copied_attributes) == XAIR_ERR_BAD_ARG);
    assert(xair_op_attributes_get(module, 0, NULL) == XAIR_ERR_BAD_ARG);
    assert(xair_op_attributes_get(module, 99, &copied_attributes) == XAIR_ERR_BAD_ARG);
    require_ok(xair_op_immediate_wide(module, 0, &wide_lo, &wide_hi));
    assert(wide_lo == 0 && wide_hi == 0);
    assert(xair_op_immediate_wide(NULL, 0, &wide_lo, &wide_hi) == XAIR_ERR_BAD_ARG);
    assert(xair_op_immediate_wide(module, 0, NULL, &wide_hi) == XAIR_ERR_BAD_ARG);
    assert(xair_op_immediate_wide(module, 0, &wide_lo, NULL) == XAIR_ERR_BAD_ARG);
    assert(xair_op_immediate_wide(module, 99, &wide_lo, &wide_hi) == XAIR_ERR_BAD_ARG);
    require_ok(xair_op_sources(module, 0, &source_span, &count));
    assert(count == 0 && source_span == NULL);
    assert(xair_op_sources(NULL, 0, &source_span, &count) == XAIR_ERR_BAD_ARG);
    assert(xair_op_sources(module, 0, NULL, &count) == XAIR_ERR_BAD_ARG);
    assert(xair_op_sources(module, 0, &source_span, NULL) == XAIR_ERR_BAD_ARG);
    assert(xair_op_sources(module, 99, &source_span, &count) == XAIR_ERR_BAD_ARG);
    assert(xair_value_uses(module, inputs[0], NULL, 0, &uses) == XAIR_ERR_RANGE && uses == 1);
    require_ok(xair_canonicalize_module(module, &stats, NULL));
    assert(xair_module_op_count(module) == 1);
    require_ok(xair_module_serialize(module, &blob));
    require_ok(xair_module_deserialize(blob.data, blob.size, &copy, NULL));
    require_ok(xair_verify_module(copy, NULL));
    xair_module_destroy(copy);
    xair_blob_destroy(&blob);
    xair_module_destroy(module);
}

static void test_v03_wide_values_serialization_and_passes(void) {
    static const uint8_t left_bytes[16] = {
        0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11,0x00,0xff,0xee,0xdd,0xcc,0xbb,0xaa,0x99};
    static const uint8_t right_bytes[16] = {
        0xff,0x00,0xff,0x00,0xff,0x00,0xff,0x00,0xff,0x00,0xff,0x00,0xff,0x00,0xff,0x00};
    xair_module *module = NULL, *copy = NULL;
    xair_block_id entry;
    xair_value_id left, right, value;
    xair_exec_state *state = NULL;
    xair_exec_result result;
    xair_blob first = {0}, second = {0};
    xair_pass_options passes[2];
    xair_pass_statistics pass_stats;
    uint64_t fingerprint_a, fingerprint_b;
    size_t cutoff;
    uint8_t saved_byte;

    require_ok(xair_module_create(&module));
    require_ok(xair_module_set_target(module, "x86_64", "win64"));
    require_ok(xair_module_set_analysis_fingerprint(module, "sha256:test;zydis=5.0.0;cfg=v1;models=v1"));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_build_const_wide(module, entry, xair_type_i(128), left_bytes, 16, "left", &left));
    require_ok(xair_build_const_wide(module, entry, xair_type_i(128), right_bytes, 16, "right", &right));
    require_ok(xair_build_binary(module, entry, XAIR_OP_XOR, xair_type_i(128), left, right, "xor", &value));
    require_ok(xair_set_return(module, entry, &value, 1));
    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, entry, state, 4, &result));
    assert(result.kind == XAIR_EXEC_HALTED_RETURN);
    assert(result.returns[0].lo == UINT64_C(0x11dd33bb55997777));
    assert(result.returns[0].hi == UINT64_C(0x9955bb33dd11ffff));
    xair_exec_state_destroy(state);
    memset(passes, 0, sizeof(passes));
    passes[0].name = "canonicalize"; passes[0].verify_before = 1; passes[0].verify_after = 1; passes[0].collect_statistics = 1;
    passes[1].name = "verify"; passes[1].verify_before = 1; passes[1].verify_after = 1;
    require_ok(xair_run_passes(module, passes, 2, &pass_stats, NULL));
    assert(pass_stats.passes_run == 2);
    require_ok(xair_module_fingerprint(module, &fingerprint_a));
    require_ok(xair_module_serialize(module, &first));
    require_ok(xair_module_serialize(module, &second));
    assert(first.size == second.size && memcmp(first.data, second.data, first.size) == 0);
    require_ok(xair_module_deserialize(first.data, first.size, &copy, NULL));
    require_ok(xair_module_fingerprint(copy, &fingerprint_b));
    assert(fingerprint_a == fingerprint_b);
    xair_module_destroy(copy); copy = NULL;
    assert(first.size > 177u);
    saved_byte = first.data[177u];
    first.data[177u] = 0x7fu;
    assert(xair_module_deserialize(first.data, first.size, &copy, NULL) != XAIR_OK);
    assert(copy == NULL);
    first.data[177u] = saved_byte;
    for (cutoff = 0; cutoff < first.size; ++cutoff) {
        assert(xair_module_deserialize(first.data, cutoff, &copy, NULL) != XAIR_OK);
        assert(copy == NULL);
    }
    assert(xair_module_serialize(NULL, &second) == XAIR_ERR_BAD_ARG);
    assert(xair_module_serialize(module, NULL) == XAIR_ERR_BAD_ARG);
    assert(xair_module_deserialize(NULL, first.size, &copy, NULL) == XAIR_ERR_BAD_ARG);
    assert(xair_module_deserialize(first.data, first.size, NULL, NULL) == XAIR_ERR_BAD_ARG);
    xair_blob_destroy(NULL);
    xair_blob_destroy(&first); xair_blob_destroy(&second); xair_module_destroy(module);
}

static void test_canonicalize_skips_resultless_deserialized_ops(void) {
    static const uint8_t blob[] = {
        0x58,0x41,0x49,0x52,0x04,0x00,0x00,0x00,0x00,0x03,0x00,0x00,
        0x04,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0xba,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xe1,0x00,0x00,
        0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x15,0xf3,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x49,0x52,0x04,0x00,0x00,0x00,0x00,0xd8,0x00,0x03,0x04,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x04,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00
    };
    xair_module *module = NULL;
    xair_canonicalize_stats stats;
    xair_status status;

    status = xair_module_deserialize(blob, sizeof(blob), &module, NULL);
    if (status == XAIR_OK) {
        require_ok(xair_verify_module(module, NULL));
        require_ok(xair_canonicalize_module(module, &stats, NULL));
        require_ok(xair_verify_module(module, NULL));
        xair_module_destroy(module);
    } else {
        assert(module == NULL);
    }
}

static void test_canonicalize_skips_invalid_commutative_sources(void) {
    static const uint8_t blob[] = {
        0x58,0x41,0x49,0x52,0x04,0x00,0x00,0x00,0x00,0x03,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x01,0x00,0x00,0x00,0x20,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,
        0x02,0x36,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x0a,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x2e,0x00,0x00,0x00,0x00,0x00,0x00
    };
    xair_module *module = NULL;
    xair_canonicalize_stats stats;
    xair_status status;

    status = xair_module_deserialize(blob, sizeof(blob), &module, NULL);
    if (status == XAIR_OK) {
        require_ok(xair_canonicalize_module(module, &stats, NULL));
        xair_module_destroy(module);
    } else {
        assert(module == NULL);
    }
}

static void test_canonicalize_skips_invalid_orphan_input_span(void) {
    static const uint8_t blob[] = {
        0x58,0x41,0x49,0x52,0x04,0x00,0x00,0x00,0x00,0x03,0x00,0x00,
        0x04,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x10,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x10,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
        0x01,0x00,0x04,0x95,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x00,
        0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x03,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,
        0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x02,0x80,0x00,0x58,
        0x00,0x00,0x41,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x10,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
        0x01,0x00,0x04,0x95,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x00,
        0x00,0x00,0x00,0x00,0x00
    };
    xair_module *module = NULL;
    xair_canonicalize_stats stats;
    xair_status status;

    status = xair_module_deserialize(blob, sizeof(blob), &module, NULL);
    if (status == XAIR_OK) {
        require_ok(xair_verify_module(module, NULL));
        require_ok(xair_canonicalize_module(module, &stats, NULL));
        require_ok(xair_verify_module(module, NULL));
        xair_module_destroy(module);
    } else {
        assert(module == NULL);
    }
}

static void test_canonicalizer_rejects_fuzzed_invalid_producer_span(void) {
    static const uint8_t blob[] = {
        0x58,0x41,0x49,0x52,0x04,0x00,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x58,0x41,0x49,0x52,0x04,
        0x00,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x03,
        0x00,0x00,0x00,0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x04,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x02,0x38,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00
    };
    xair_module *module = NULL;
    xair_canonicalize_stats stats;
    xair_status status;

    assert(sizeof(blob) == 535u);
    status = xair_module_deserialize(blob, sizeof(blob), &module, NULL);
    if (status == XAIR_OK) {
        status = xair_canonicalize_module(module, &stats, NULL);
        assert(status == XAIR_OK || status == XAIR_ERR_VERIFY);
        if (status == XAIR_OK) {
            require_ok(xair_verify_module(module, NULL));
        }
        xair_module_destroy(module);
    } else {
        assert(status == XAIR_ERR_MALFORMED_BINARY);
        assert(module == NULL);
    }
}

static void test_serialization_preserves_null_string_identity(void) {
    xair_module *module = NULL, *copy = NULL;
    xair_block_id entry;
    xair_blob blob = {0};
    uint64_t before = 0, after = 0;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, NULL, &entry));
    require_ok(xair_set_return(module, entry, NULL, 0));
    require_ok(xair_module_freeze(module));
    require_ok(xair_module_fingerprint(module, &before));
    require_ok(xair_module_serialize(module, &blob));
    require_ok(xair_module_deserialize(blob.data, blob.size, &copy, NULL));
    require_ok(xair_module_fingerprint(copy, &after));
    assert(before == after);

    xair_module_destroy(copy);
    xair_blob_destroy(&blob);
    xair_module_destroy(module);
}

static void test_exec_flags_branch(void) {
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result result;
    xair_block_id entry;
    xair_block_id taken;
    xair_block_id fall;
    xair_value_id lhs;
    xair_value_id rhs;
    xair_value_id flags;
    xair_value_id zf;
    xair_value_id one;
    xair_value_id zero;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_create(module, "taken", &taken));
    require_ok(xair_block_create(module, "fall", &fall));

    require_ok(xair_block_add_param(module, entry, xair_type_i(8), "lhs", &lhs));
    require_ok(xair_block_add_param(module, entry, xair_type_i(8), "rhs", &rhs));
    require_ok(xair_build_binary(module, entry, XAIR_OP_FLAGS_ADD, xair_type_flags(6), lhs, rhs, "flags", &flags));
    require_ok(xair_build_unary(module, entry, XAIR_OP_FLAG_ZF, xair_type_i(1), flags, "zf", &zf));
    require_ok(xair_set_cbranch(module, entry, zf, taken, NULL, 0, fall, NULL, 0));

    require_ok(xair_build_const_u64(module, taken, xair_type_i(32), 1, "one", &one));
    require_ok(xair_set_return(module, taken, &one, 1));
    require_ok(xair_build_const_u64(module, fall, xair_type_i(32), 0, "zero", &zero));
    require_ok(xair_set_return(module, fall, &zero, 1));

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, lhs, xair_exec_i(8, 0xff)));
    require_ok(xair_exec_set_param(state, rhs, xair_exec_i(8, 1)));
    require_ok(xair_exec_run(module, entry, state, 8, &result));
    assert(result.kind == XAIR_EXEC_HALTED_RETURN);
    assert(result.return_count == 1);
    assert(result.returns[0].lo == 1);

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_exec_memory_roundtrip(void) {
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result result;
    xair_block_id entry;
    xair_value_id mem0;
    xair_value_id addr;
    xair_value_id value;
    xair_value_id mem1;
    xair_value_id loaded;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_mem(0, 64), "m0", &mem0));
    require_ok(xair_block_add_param(module, entry, xair_type_addr(64), "addr", &addr));
    require_ok(xair_block_add_param(module, entry, xair_type_i(32), "value", &value));
    require_ok(xair_build_store(module, entry, mem0, addr, value, XAIR_ENDIAN_LE, "m1", &mem1));
    require_ok(xair_build_load(module, entry, xair_type_i(32), mem1, addr, XAIR_ENDIAN_LE, "loaded", &loaded));
    require_ok(xair_set_return(module, entry, &loaded, 1));

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, mem0, xair_exec_mem(0, 64)));
    require_ok(xair_exec_set_param(state, addr, xair_exec_addr(64, 0x1000)));
    require_ok(xair_exec_set_param(state, value, xair_exec_i(32, 0x11223344)));
    require_ok(xair_exec_run(module, entry, state, 8, &result));
    assert(result.kind == XAIR_EXEC_HALTED_RETURN);
    assert(result.return_count == 1);
    assert(result.returns[0].lo == 0x11223344);

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_exec_wide_memory_endianness(void) {
    static const uint8_t value_bytes[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    uint8_t little_bytes[16];
    uint8_t big_bytes[16];
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result result;
    xair_block_id entry;
    xair_value_id mem0, little_addr, big_addr, value, mem1, mem2;
    size_t i;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_mem(0, 64), "m0", &mem0));
    require_ok(xair_build_const_u64(module, entry, xair_type_addr(64), 0x2000, "little_addr", &little_addr));
    require_ok(xair_build_const_u64(module, entry, xair_type_addr(64), 0x2010, "big_addr", &big_addr));
    require_ok(xair_build_const_wide(module, entry, xair_type_i(128), value_bytes, 16, "value", &value));
    require_ok(xair_build_store(module, entry, mem0, little_addr, value, XAIR_ENDIAN_LE, "m1", &mem1));
    require_ok(xair_build_store(module, entry, mem1, big_addr, value, XAIR_ENDIAN_BE, "m2", &mem2));
    require_ok(xair_set_return(module, entry, &mem2, 1));

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, mem0, xair_exec_mem(0, 64)));
    require_ok(xair_exec_run(module, entry, state, 8, &result));
    assert(result.kind == XAIR_EXEC_HALTED_RETURN);
    require_ok(xair_exec_load_bytes(state, 0, 0x2000, little_bytes, sizeof(little_bytes)));
    require_ok(xair_exec_load_bytes(state, 0, 0x2010, big_bytes, sizeof(big_bytes)));
    assert(memcmp(little_bytes, value_bytes, sizeof(value_bytes)) == 0);
    for (i = 0; i < sizeof(value_bytes); ++i) {
        assert(big_bytes[i] == value_bytes[sizeof(value_bytes) - 1u - i]);
    }

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_exec_step_limit(void) {
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result result;
    xair_block_id entry;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_set_jump(module, entry, entry, NULL, 0));

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, entry, state, 3, &result));
    assert(result.kind == XAIR_EXEC_HALTED_STEP_LIMIT);

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_vex_adapter_register_memory_sequence(void) {
    xair_module *module = NULL;
    xair_vex_adapter *adapter = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result result;
    xair_block_id entry;
    xair_value_id mem0;
    xair_value_id reg;
    xair_value_id one;
    xair_value_id sum;
    xair_value_id addr;
    xair_value_id loaded;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_mem(0, 64), "m0", &mem0));
    require_ok(xair_vex_adapter_create(module, entry, mem0, &adapter));

    require_ok(xair_vex_get_reg(adapter, 16, xair_type_i(64), "r16", &reg));
    require_ok(xair_vex_emit_const(adapter, 1, xair_type_i(64), 1, "one"));
    require_ok(xair_vex_get_tmp(adapter, 1, &one));
    require_ok(xair_vex_emit_binop(adapter, 2, "Iop_Add64", reg, one, "sum"));
    require_ok(xair_vex_get_tmp(adapter, 2, &sum));
    require_ok(xair_vex_put_reg(adapter, 16, sum));

    require_ok(xair_vex_emit_const(adapter, 3, xair_type_addr(64), 0x2000, "addr"));
    require_ok(xair_vex_get_tmp(adapter, 3, &addr));
    require_ok(xair_vex_emit_store(adapter, addr, sum, XAIR_ENDIAN_LE, "m1"));
    require_ok(xair_vex_emit_load(adapter, 4, xair_type_i(64), addr, XAIR_ENDIAN_LE, "loaded"));
    require_ok(xair_vex_get_tmp(adapter, 4, &loaded));
    require_ok(xair_vex_finish_return(adapter, &loaded, 1));

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, mem0, xair_exec_mem(0, 64)));
    require_ok(xair_exec_set_param(state, reg, xair_exec_i(64, 41)));
    require_ok(xair_exec_run(module, entry, state, 16, &result));
    assert(result.kind == XAIR_EXEC_HALTED_RETURN);
    assert(result.return_count == 1);
    assert(result.returns[0].lo == 42);

    xair_exec_state_destroy(state);
    xair_vex_adapter_destroy(adapter);
    xair_module_destroy(module);
}

static void test_vex_adapter_exit_continuation_carries_state(void) {
    xair_module *module = NULL;
    xair_vex_adapter *adapter = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result result;
    xair_error error;
    xair_block_id entry;
    xair_block_id side;
    xair_value_id false_value;
    xair_value_id seven;
    xair_value_id five;
    xair_value_id direct_reg;
    xair_value_id sparse_reg;
    xair_value_id tmp_sum;
    xair_value_id reg_sum;
    xair_value_id sum;
    xair_value_id side_value;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_create(module, "side", &side));
    require_ok(xair_build_const_u64(module, side, xair_type_i(64), 99, "side_value", &side_value));
    require_ok(xair_set_return(module, side, &side_value, 1));

    require_ok(xair_vex_adapter_create(module, entry, XAIR_INVALID_ID, &adapter));
    require_ok(xair_vex_emit_const(adapter, 0, xair_type_i(1), 0, "cond"));
    require_ok(xair_vex_get_tmp(adapter, 0, &false_value));
    require_ok(xair_vex_emit_const(adapter, 1, xair_type_i(64), 7, "seven"));
    require_ok(xair_vex_get_tmp(adapter, 1, &seven));
    require_ok(xair_vex_put_reg(adapter, 16, seven));
    require_ok(xair_vex_put_reg(adapter, 5000, seven));
    require_ok(xair_vex_emit_exit(adapter, false_value, side, NULL, 0, "cont"));

    require_ok(xair_vex_get_tmp(adapter, 1, &seven));
    require_ok(xair_vex_peek_reg(adapter, 16, &direct_reg));
    require_ok(xair_vex_peek_reg(adapter, 5000, &sparse_reg));
    require_ok(xair_vex_emit_const(adapter, 2, xair_type_i(64), 5, "five"));
    require_ok(xair_vex_get_tmp(adapter, 2, &five));
    require_ok(xair_vex_emit_binop(adapter, 3, "Iop_Add64", seven, five, "tmp_sum"));
    require_ok(xair_vex_get_tmp(adapter, 3, &tmp_sum));
    require_ok(xair_vex_emit_binop(adapter, 4, "Iop_Add64", direct_reg, sparse_reg, "reg_sum"));
    require_ok(xair_vex_get_tmp(adapter, 4, &reg_sum));
    require_ok(xair_vex_emit_binop(adapter, 5, "Iop_Add64", tmp_sum, reg_sum, "sum"));
    require_ok(xair_vex_get_tmp(adapter, 5, &sum));
    require_ok(xair_vex_finish_return(adapter, &sum, 1));

    require_ok(xair_verify_module(module, &error));
    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, entry, state, 16, &result));
    assert(result.kind == XAIR_EXEC_HALTED_RETURN);
    assert(result.return_count == 1);
    assert(result.returns[0].lo == 26);

    xair_exec_state_destroy(state);
    xair_vex_adapter_destroy(adapter);
    xair_module_destroy(module);
}

static void test_vex_adapter_operation_and_error_matrix(void) {
    static const char *const binops[] = {
        "Iop_Add8", "Iop_Sub8", "Iop_Mul8", "Iop_And8", "Iop_Or8", "Iop_Xor8",
        "Iop_Shl8", "Iop_Shr8", "Iop_Sar8", "Iop_CmpEQ8", "Iop_CmpNE8",
        "Iop_CmpLT8S", "Iop_CmpLT8U", "Iop_CmpLE8S", "Iop_CmpLE8U"
    };
    xair_module *module = NULL;
    xair_module *jump_module = NULL;
    xair_vex_adapter *adapter = NULL;
    xair_vex_adapter *without_memory = NULL;
    xair_vex_adapter *jump_adapter = NULL;
    xair_block_id entry;
    xair_block_id jump_entry;
    xair_block_id jump_target;
    xair_value_id memory;
    xair_value_id lhs;
    xair_value_id rhs;
    xair_value_id wide;
    xair_value_id address;
    xair_value_id value;
    xair_value_id current_memory;
    size_t i;

    xair_vex_adapter_destroy(NULL);
    assert(xair_vex_current_block(NULL) == XAIR_INVALID_ID);
    assert(xair_vex_adapter_create(NULL, 0, XAIR_INVALID_ID, &adapter) == XAIR_ERR_BAD_ARG);
    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "matrix", &entry));
    assert(xair_vex_adapter_create(module, XAIR_INVALID_ID, XAIR_INVALID_ID, &adapter) == XAIR_ERR_BAD_ARG);
    assert(xair_vex_adapter_create(module, entry, XAIR_INVALID_ID, NULL) == XAIR_ERR_BAD_ARG);
    require_ok(xair_block_add_param(module, entry, xair_type_mem(0, 64), "memory", &memory));
    require_ok(xair_block_add_param(module, entry, xair_type_addr(64), "address", &address));
    require_ok(xair_vex_adapter_create(module, entry, memory, &adapter));
    require_ok(xair_vex_adapter_create(module, entry, XAIR_INVALID_ID, &without_memory));
    assert(xair_vex_current_block(adapter) == entry);
    assert(xair_vex_current_memory(without_memory, &current_memory) == XAIR_ERR_BAD_ARG);
    assert(xair_vex_current_memory(NULL, &current_memory) == XAIR_ERR_BAD_ARG);
    assert(xair_vex_current_memory(adapter, NULL) == XAIR_ERR_BAD_ARG);
    require_ok(xair_vex_current_memory(adapter, &current_memory));
    assert(current_memory == memory);

    assert(xair_vex_emit_const(NULL, 0, xair_type_i(8), 1u, "bad") == XAIR_ERR_BAD_ARG);
    require_ok(xair_vex_emit_const(adapter, 0, xair_type_i(8), 0x81u, "lhs"));
    require_ok(xair_vex_emit_const(adapter, 1, xair_type_i(8), 3u, "rhs"));
    require_ok(xair_vex_emit_const(adapter, 2, xair_type_i(16), 0x1234u, "wide"));
    require_ok(xair_vex_get_tmp(adapter, 0, &lhs));
    require_ok(xair_vex_get_tmp(adapter, 1, &rhs));
    require_ok(xair_vex_get_tmp(adapter, 2, &wide));
    assert(xair_vex_get_tmp(NULL, 0, &value) == XAIR_ERR_BAD_ARG);
    assert(xair_vex_get_tmp(adapter, 0, NULL) == XAIR_ERR_BAD_ARG);
    assert(xair_vex_get_tmp(adapter, 999u, &value) == XAIR_ERR_RANGE);
    assert(xair_vex_set_tmp(NULL, 0, lhs) == XAIR_ERR_BAD_ARG);
    assert(xair_vex_set_tmp(adapter, 0, XAIR_INVALID_ID) == XAIR_ERR_BAD_ARG);

    for (i = 0; i < sizeof(binops) / sizeof(binops[0]); ++i) {
        require_ok(xair_vex_emit_binop(adapter, (uint32_t)(10u + i), binops[i], lhs, rhs, "binop"));
        require_ok(xair_vex_get_tmp(adapter, (uint32_t)(10u + i), &value));
        assert(value != XAIR_INVALID_ID);
    }
    assert(xair_vex_emit_binop(NULL, 40, "Iop_Add8", lhs, rhs, "bad") == XAIR_ERR_BAD_ARG);
    assert(xair_vex_emit_binop(adapter, 40, NULL, lhs, rhs, "bad") == XAIR_ERR_BAD_ARG);
    assert(xair_vex_emit_binop(adapter, 40, "Iop_Add16", lhs, rhs, "bad") == XAIR_ERR_UNSUPPORTED);
    assert(xair_vex_emit_binop(adapter, 40, "Iop_Add65536", lhs, rhs, "bad") == XAIR_ERR_UNSUPPORTED);
    assert(xair_vex_emit_binop(adapter, 40, "Iop_Add", lhs, rhs, "bad") == XAIR_ERR_UNSUPPORTED);
    assert(xair_vex_emit_binop(adapter, 40, "Iop_CmpLT8X", lhs, rhs, "bad") == XAIR_ERR_UNSUPPORTED);
    assert(xair_vex_emit_binop(adapter, 40, "Iop_Unknown8", lhs, rhs, "bad") == XAIR_ERR_UNSUPPORTED);
    assert(xair_vex_emit_binop(adapter, 40, "Iop_Add8", lhs, wide, "bad") == XAIR_ERR_BAD_ARG);

    require_ok(xair_vex_emit_unop(adapter, 50, "Iop_8Uto16", lhs, "zext"));
    require_ok(xair_vex_emit_unop(adapter, 51, "Iop_8Sto16", lhs, "sext"));
    require_ok(xair_vex_emit_unop(adapter, 52, "Iop_16to8", wide, "trunc"));
    assert(xair_vex_emit_unop(NULL, 53, "Iop_8Uto16", lhs, "bad") == XAIR_ERR_BAD_ARG);
    assert(xair_vex_emit_unop(adapter, 53, NULL, lhs, "bad") == XAIR_ERR_BAD_ARG);
    assert(xair_vex_emit_unop(adapter, 53, "bad", lhs, "bad") == XAIR_ERR_BAD_ARG);
    assert(xair_vex_emit_unop(adapter, 53, "Iop_Uto16", lhs, "bad") == XAIR_ERR_UNSUPPORTED);
    assert(xair_vex_emit_unop(adapter, 53, "Iop_8Uto8", lhs, "bad") == XAIR_ERR_UNSUPPORTED);
    assert(xair_vex_emit_unop(adapter, 53, "Iop_8Sto4", lhs, "bad") == XAIR_ERR_UNSUPPORTED);
    assert(xair_vex_emit_unop(adapter, 53, "Iop_16to16", wide, "bad") == XAIR_ERR_UNSUPPORTED);
    assert(xair_vex_emit_unop(adapter, 53, "Iop_8Xto16", lhs, "bad") == XAIR_ERR_UNSUPPORTED);
    assert(xair_vex_emit_unop(adapter, 53, "Iop_16Uto32", lhs, "bad") == XAIR_ERR_UNSUPPORTED);

    assert(xair_vex_get_reg(NULL, 1, xair_type_i(8), "bad", &value) == XAIR_ERR_BAD_ARG);
    assert(xair_vex_get_reg(adapter, 1, xair_type_i(8), "bad", NULL) == XAIR_ERR_BAD_ARG);
    assert(xair_vex_get_reg(adapter, 1, (xair_type){XAIR_TYPE_INVALID, 0, 0}, "bad", &value) == XAIR_ERR_BAD_ARG);
    require_ok(xair_vex_get_reg(adapter, 1, xair_type_i(8), "direct", &value));
    assert(xair_vex_get_reg(adapter, 1, xair_type_i(16), "wrong", &value) == XAIR_ERR_BAD_ARG);
    require_ok(xair_vex_get_reg(adapter, 5001, xair_type_i(8), "sparse", &value));
    assert(xair_vex_get_reg(adapter, 5001, xair_type_i(16), "wrong", &value) == XAIR_ERR_BAD_ARG);
    assert(xair_vex_peek_reg(NULL, 1, &value) == XAIR_ERR_BAD_ARG);
    assert(xair_vex_peek_reg(adapter, 1, NULL) == XAIR_ERR_BAD_ARG);
    assert(xair_vex_peek_reg(adapter, 2, &value) == XAIR_ERR_RANGE);
    assert(xair_vex_peek_reg(adapter, 6000, &value) == XAIR_ERR_RANGE);
    assert(xair_vex_put_reg(NULL, 1, lhs) == XAIR_ERR_BAD_ARG);
    assert(xair_vex_put_reg(adapter, 1, XAIR_INVALID_ID) == XAIR_ERR_BAD_ARG);

    assert(xair_vex_set_memory(NULL, memory) == XAIR_ERR_BAD_ARG);
    assert(xair_vex_set_memory(adapter, lhs) == XAIR_ERR_BAD_ARG);
    require_ok(xair_vex_set_memory(without_memory, memory));
    require_ok(xair_vex_current_memory(without_memory, &current_memory));
    assert(current_memory == memory);
    assert(xair_vex_emit_load(NULL, 70, xair_type_i(8), address, XAIR_ENDIAN_LE, "bad") == XAIR_ERR_BAD_ARG);
    assert(xair_vex_emit_load(adapter, 70, xair_type_i(8), XAIR_INVALID_ID, XAIR_ENDIAN_LE, "bad") == XAIR_ERR_BAD_ARG);
    assert(xair_vex_emit_load(adapter, 70, xair_type_i(8), address, (xair_endian)9, "bad") == XAIR_ERR_BAD_ARG);
    assert(xair_vex_emit_store(NULL, address, lhs, XAIR_ENDIAN_LE, "bad") == XAIR_ERR_BAD_ARG);
    assert(xair_vex_emit_store(adapter, XAIR_INVALID_ID, lhs, XAIR_ENDIAN_LE, "bad") == XAIR_ERR_BAD_ARG);
    assert(xair_vex_emit_store(adapter, address, lhs, (xair_endian)9, "bad") == XAIR_ERR_BAD_ARG);
    assert(xair_vex_emit_exit(NULL, lhs, entry, NULL, 0, "bad") == XAIR_ERR_BAD_ARG);
    assert(xair_vex_emit_exit(adapter, XAIR_INVALID_ID, entry, NULL, 0, "bad") == XAIR_ERR_BAD_ARG);
    assert(xair_vex_emit_exit(adapter, lhs, XAIR_INVALID_ID, NULL, 0, "bad") == XAIR_ERR_BAD_ARG);
    assert(xair_vex_finish_jump(NULL, entry, NULL, 0) == XAIR_ERR_BAD_ARG);
    assert(xair_vex_finish_return(NULL, NULL, 0) == XAIR_ERR_BAD_ARG);
    require_ok(xair_vex_finish_return(adapter, NULL, 0));
    xair_vex_adapter_destroy(without_memory);
    xair_vex_adapter_destroy(adapter);
    xair_module_destroy(module);

    require_ok(xair_module_create(&jump_module));
    require_ok(xair_block_create(jump_module, "jump_entry", &jump_entry));
    require_ok(xair_block_create(jump_module, "jump_target", &jump_target));
    require_ok(xair_set_return(jump_module, jump_target, NULL, 0));
    require_ok(xair_vex_adapter_create(jump_module, jump_entry, XAIR_INVALID_ID, &jump_adapter));
    require_ok(xair_vex_finish_jump(jump_adapter, jump_target, NULL, 0));
    require_ok(xair_verify_module(jump_module, NULL));
    xair_vex_adapter_destroy(jump_adapter);
    xair_module_destroy(jump_module);
}

static void test_v02_total_division_semantics(void) {
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result result;
    xair_error error;
    xair_block_id entry;
    xair_value_id lhs;
    xair_value_id negative;
    xair_value_id divisor;
    xair_value_id zero;
    xair_value_id values[8];

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_i(8), "lhs", &lhs));
    require_ok(xair_block_add_param(module, entry, xair_type_i(8), "negative", &negative));
    require_ok(xair_block_add_param(module, entry, xair_type_i(8), "divisor", &divisor));
    require_ok(xair_block_add_param(module, entry, xair_type_i(8), "zero", &zero));
    require_ok(xair_build_binary(module, entry, XAIR_OP_UDIV, xair_type_i(8), lhs, divisor, "udiv", &values[0]));
    require_ok(xair_build_binary(module, entry, XAIR_OP_UREM, xair_type_i(8), lhs, divisor, "urem", &values[1]));
    require_ok(xair_build_binary(module, entry, XAIR_OP_SDIV, xair_type_i(8), negative, divisor, "sdiv", &values[2]));
    require_ok(xair_build_binary(module, entry, XAIR_OP_SREM, xair_type_i(8), negative, divisor, "srem", &values[3]));
    require_ok(xair_build_binary(module, entry, XAIR_OP_UDIV, xair_type_i(8), lhs, zero, "udiv_zero", &values[4]));
    require_ok(xair_build_binary(module, entry, XAIR_OP_UREM, xair_type_i(8), lhs, zero, "urem_zero", &values[5]));
    require_ok(xair_build_binary(module, entry, XAIR_OP_SDIV, xair_type_i(8), negative, zero, "sdiv_zero", &values[6]));
    require_ok(xair_build_binary(module, entry, XAIR_OP_SREM, xair_type_i(8), negative, zero, "srem_zero", &values[7]));
    require_ok(xair_set_return(module, entry, values, 8));
    require_ok(xair_verify_module(module, &error));

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, lhs, xair_exec_i(8, 200)));
    require_ok(xair_exec_set_param(state, negative, xair_exec_i(8, 156)));
    require_ok(xair_exec_set_param(state, divisor, xair_exec_i(8, 10)));
    require_ok(xair_exec_set_param(state, zero, xair_exec_i(8, 0)));
    require_ok(xair_exec_run(module, entry, state, 8, &result));
    assert(result.kind == XAIR_EXEC_HALTED_RETURN);
    assert(result.returns[0].lo == 20);
    assert(result.returns[1].lo == 0);
    assert(result.returns[2].lo == 246);
    assert(result.returns[3].lo == 0);
    assert(result.returns[4].lo == 255);
    assert(result.returns[5].lo == 200);
    assert(result.returns[6].lo == 1);
    assert(result.returns[7].lo == 156);
    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_v02_bitvector_and_select_semantics(void) {
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result result;
    xair_error error;
    xair_block_id entry;
    xair_value_id value;
    xair_value_id amount;
    xair_value_id condition;
    xair_value_id false_condition;
    xair_value_id true_value;
    xair_value_id false_value;
    xair_value_id values[8];

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_i(8), "value", &value));
    require_ok(xair_block_add_param(module, entry, xair_type_i(8), "amount", &amount));
    require_ok(xair_block_add_param(module, entry, xair_type_i(1), "condition", &condition));
    require_ok(xair_block_add_param(module, entry, xair_type_i(1), "false_condition", &false_condition));
    require_ok(xair_block_add_param(module, entry, xair_type_i(8), "true_value", &true_value));
    require_ok(xair_block_add_param(module, entry, xair_type_i(8), "false_value", &false_value));
    require_ok(xair_build_binary(module, entry, XAIR_OP_SHL, xair_type_i(8), value, amount, "shl", &values[0]));
    require_ok(xair_build_binary(module, entry, XAIR_OP_LSHR, xair_type_i(8), value, amount, "lshr", &values[1]));
    require_ok(xair_build_binary(module, entry, XAIR_OP_ASHR, xair_type_i(8), value, amount, "ashr", &values[2]));
    require_ok(xair_build_binary(module, entry, XAIR_OP_ROL, xair_type_i(8), value, amount, "rol", &values[3]));
    require_ok(xair_build_binary(module, entry, XAIR_OP_ROR, xair_type_i(8), value, amount, "ror", &values[4]));
    require_ok(xair_build_extract(module, entry, xair_type_i(3), value, 2, "slice", &values[5]));
    require_ok(xair_build_select(module, entry, condition, true_value, false_value, "selected_true", &values[6]));
    require_ok(xair_build_select(module, entry, false_condition, true_value, false_value, "selected_false", &values[7]));
    require_ok(xair_set_return(module, entry, values, 8));
    require_ok(xair_verify_module(module, &error));

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, value, xair_exec_i(8, 0xd6)));
    require_ok(xair_exec_set_param(state, amount, xair_exec_i(8, 9)));
    require_ok(xair_exec_set_param(state, condition, xair_exec_i(1, 1)));
    require_ok(xair_exec_set_param(state, false_condition, xair_exec_i(1, 0)));
    require_ok(xair_exec_set_param(state, true_value, xair_exec_i(8, 0xaa)));
    require_ok(xair_exec_set_param(state, false_value, xair_exec_i(8, 0x55)));
    require_ok(xair_exec_run(module, entry, state, 8, &result));
    assert(result.kind == XAIR_EXEC_HALTED_RETURN);
    assert(result.returns[0].lo == 0);
    assert(result.returns[1].lo == 0);
    assert(result.returns[2].lo == 255);
    assert(result.returns[3].lo == 0xad);
    assert(result.returns[4].lo == 0x6b);
    assert(result.returns[5].lo == 5);
    assert(result.returns[6].lo == 0xaa);
    assert(result.returns[7].lo == 0x55);
    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_v02_verifier_rejects_invalid_select_and_extract(void) {
    xair_module *module = NULL;
    xair_error error;
    xair_block_id entry;
    xair_value_id condition;
    xair_value_id wide;
    xair_value_id narrow;
    xair_value_id bad;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_i(8), "condition", &condition));
    require_ok(xair_block_add_param(module, entry, xair_type_i(16), "wide", &wide));
    require_ok(xair_block_add_param(module, entry, xair_type_i(8), "narrow", &narrow));
    require_ok(xair_build_select(module, entry, condition, wide, narrow, "bad", &bad));
    require_ok(xair_set_return(module, entry, &bad, 1));
    assert(xair_verify_module(module, &error) == XAIR_ERR_VERIFY);
    assert(strstr(error.message, "select requires") != NULL);
    xair_module_destroy(module);

    module = NULL;
    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_add_param(module, entry, xair_type_i(8), "narrow", &narrow));
    require_ok(xair_build_extract(module, entry, xair_type_i(4), narrow, 6, "bad", &bad));
    require_ok(xair_set_return(module, entry, &bad, 1));
    assert(xair_verify_module(module, &error) == XAIR_ERR_VERIFY);
    assert(strstr(error.message, "extract requires") != NULL);
    xair_module_destroy(module);
}

static void test_public_metadata_cfg_and_fault_introspection(void) {
    xair_module *module = NULL;
    xair_cancel_token *token = NULL;
    xair_source_record source;
    xair_source_record source_copy;
    xair_source_id source_id;
    xair_block_id entry;
    xair_block_id left;
    xair_block_id right;
    xair_block_id fault;
    xair_block_id blocks[2];
    xair_value_id condition;
    xair_value_id undefined;
    xair_op_id definition;
    const char *architecture;
    const char *abi;
    size_t count;
    int i;

    for (i = (int)XAIR_OK; i <= (int)XAIR_ERR_EXEC_FAULT; ++i) {
        assert(strcmp(xair_status_name((xair_status)i), "unknown status") != 0);
    }
    assert(strcmp(xair_status_name((xair_status)-1), "unknown status") == 0);
    for (i = (int)XAIR_STAGE_NONE; i <= (int)XAIR_STAGE_EXECUTION; ++i) {
        assert(strcmp(xair_stage_name((xair_stage)i), "unknown") != 0);
    }
    assert(strcmp(xair_stage_name((xair_stage)-1), "unknown") == 0);
    for (i = (int)XAIR_ANALYSIS_COMPLETE; i <= (int)XAIR_ANALYSIS_FAILED; ++i) {
        assert(strcmp(xair_analysis_state_name((xair_analysis_state)i), "unknown") != 0);
    }
    assert(strcmp(xair_analysis_state_name((xair_analysis_state)99), "unknown") == 0);
    for (i = (int)XAIR_OP_CONST_U64; i <= (int)XAIR_OP_MEMORY_BARRIER; ++i) {
        const char *name = xair_opcode_name((xair_opcode)i);
        assert(name != NULL && name[0] != '\0');
        if ((xair_opcode)i != XAIR_OP_UNKNOWN) {
            assert(strcmp(name, "unknown") != 0);
        }
    }
    assert(strcmp(xair_opcode_name((xair_opcode)UINT32_MAX), "unknown") == 0);

    assert(xair_type_is_valid(xair_type_void()));
    assert(xair_type_is_valid(xair_type_label8()));
    assert(xair_type_is_valid(xair_type_labelset()));
    assert(!xair_type_is_valid((xair_type){XAIR_TYPE_VOID, 1, 0}));
    assert(!xair_type_is_valid((xair_type){XAIR_TYPE_INT, 0, 0}));
    assert(!xair_type_is_valid((xair_type){XAIR_TYPE_ADDR, 16, 0}));
    assert(!xair_type_is_valid((xair_type){XAIR_TYPE_FLAGS, 33, 0}));
    assert(!xair_type_is_valid((xair_type){XAIR_TYPE_LABEL8, 7, 0}));
    assert(!xair_type_is_valid((xair_type){XAIR_TYPE_LABELSET, 1, 0}));
    assert(!xair_type_is_valid((xair_type){(xair_type_kind)99, 0, 0}));

    assert(xair_cancel_token_create(NULL) == XAIR_ERR_BAD_ARG);
    assert(!xair_cancel_token_requested(NULL));
    xair_cancel_token_request(NULL);
    xair_cancel_token_reset(NULL);
    xair_cancel_token_destroy(NULL);
    require_ok(xair_cancel_token_create(&token));
    assert(!xair_cancel_token_requested(token));
    xair_cancel_token_request(token);
    assert(xair_cancel_token_requested(token));
    xair_cancel_token_reset(token);
    assert(!xair_cancel_token_requested(token));
    xair_cancel_token_destroy(token);

    assert(xair_module_current_source(NULL) == XAIR_INVALID_SOURCE_ID);
    require_ok(xair_module_create(&module));
    assert(xair_module_current_source(module) == XAIR_INVALID_SOURCE_ID);
    memset(&source, 0, sizeof(source));
    source.location.instruction_va = UINT64_C(0x401000);
    source.location.instruction_length = 1u;
    source.kind = XAIR_SOURCE_MACHINE;
    source.confidence = XAIR_CONFIDENCE_EXACT;
    source.decoder_name = "coverage";
    source.decoder_version = "1";
    source.semantic_id = "coverage.introspection";
    require_ok(xair_module_add_source(module, &source, &source_id));
    assert(xair_module_set_current_source(module, source_id + 1u) == XAIR_ERR_BAD_ARG);
    require_ok(xair_module_set_current_source(module, source_id));
    assert(xair_module_current_source(module) == source_id);
    require_ok(xair_module_get_source(module, source_id, &source_copy));
    assert(strcmp(source_copy.semantic_id, source.semantic_id) == 0);

    assert(xair_module_get_target(NULL, &architecture, &abi) == XAIR_ERR_BAD_ARG);
    assert(xair_module_get_target(module, NULL, &abi) == XAIR_ERR_BAD_ARG);
    assert(xair_module_get_target(module, &architecture, NULL) == XAIR_ERR_BAD_ARG);
    require_ok(xair_module_get_target(module, &architecture, &abi));
    assert(strcmp(architecture, "unknown") == 0 && strcmp(abi, "unknown") == 0);
    assert(xair_module_set_target(module, NULL, "abi") == XAIR_ERR_BAD_ARG);
    assert(xair_module_set_target(module, "arch", NULL) == XAIR_ERR_BAD_ARG);
    require_ok(xair_module_set_target(module, "x86_64", "sysv"));
    require_ok(xair_module_get_target(module, &architecture, &abi));
    assert(strcmp(architecture, "x86_64") == 0 && strcmp(abi, "sysv") == 0);

    require_ok(xair_block_create(module, "entry", &entry));
    require_ok(xair_block_create(module, "left", &left));
    require_ok(xair_block_create(module, "right", &right));
    require_ok(xair_block_create(module, "fault", &fault));
    require_ok(xair_build_const_u64(module, entry, xair_type_i(1), 1u, "condition", &condition));
    require_ok(xair_build_undef(module, entry, xair_type_i(32), "uninitialized register", "undef", &undefined));
    require_ok(xair_set_cbranch(module, entry, condition, left, NULL, 0, right, NULL, 0));
    require_ok(xair_set_jump(module, left, fault, NULL, 0));
    require_ok(xair_set_jump(module, right, fault, NULL, 0));
    require_ok(xair_set_fault(module, fault, 0x1234u));
    require_ok(xair_verify_module(module, NULL));

    require_ok(xair_value_definition(module, undefined, &definition));
    assert(definition != XAIR_INVALID_ID);
    assert(xair_value_definition(module, XAIR_INVALID_ID, &definition) == XAIR_ERR_BAD_ARG);
    assert(xair_value_definition(module, undefined, NULL) == XAIR_ERR_BAD_ARG);
    assert(xair_block_successors(module, entry, NULL, 0, &count) == XAIR_ERR_RANGE && count == 2u);
    require_ok(xair_block_successors(module, entry, blocks, 2u, &count));
    assert(count == 2u && blocks[0] == left && blocks[1] == right);
    require_ok(xair_block_successors(module, fault, blocks, 2u, &count));
    assert(count == 0u);
    assert(xair_block_successors(module, entry, NULL, 1u, &count) == XAIR_ERR_BAD_ARG);
    assert(xair_block_successors(module, XAIR_INVALID_ID, blocks, 2u, &count) == XAIR_ERR_BAD_ARG);
    assert(xair_block_predecessors(module, fault, NULL, 0, &count) == XAIR_ERR_RANGE && count == 2u);
    require_ok(xair_block_predecessors(module, fault, blocks, 2u, &count));
    assert(count == 2u && blocks[0] == left && blocks[1] == right);
    require_ok(xair_block_predecessors(module, entry, blocks, 2u, &count));
    assert(count == 0u);
    assert(xair_block_predecessors(module, fault, NULL, 1u, &count) == XAIR_ERR_BAD_ARG);
    assert(xair_block_predecessors(module, XAIR_INVALID_ID, blocks, 2u, &count) == XAIR_ERR_BAD_ARG);

    require_ok(xair_module_freeze(module));
    assert(xair_module_set_target(module, "other", "other") == XAIR_ERR_BAD_ARG);
    assert(xair_module_set_current_source(module, source_id) == XAIR_ERR_BAD_ARG);
    xair_module_destroy(module);
}

static void test_constant_fold_and_flag_property_matrix(void) {
    static const uint64_t lhs_values[] = {0u, 1u, 0x7fu, 0x80u, 0xffu};
    static const uint64_t rhs_values[] = {0u, 1u, 2u, 8u, 0x80u, 0xffu};
    static const xair_opcode binary_ops[] = {
        XAIR_OP_ADD, XAIR_OP_SUB, XAIR_OP_MUL, XAIR_OP_UDIV, XAIR_OP_SDIV,
        XAIR_OP_UREM, XAIR_OP_SREM, XAIR_OP_AND, XAIR_OP_OR, XAIR_OP_XOR,
        XAIR_OP_SHL, XAIR_OP_LSHR, XAIR_OP_ASHR, XAIR_OP_ROL, XAIR_OP_ROR,
        XAIR_OP_EQ, XAIR_OP_NE, XAIR_OP_ULT, XAIR_OP_ULE, XAIR_OP_SLT, XAIR_OP_SLE
    };
    static const xair_opcode flag_extracts[] = {
        XAIR_OP_FLAG_ZF, XAIR_OP_FLAG_CF, XAIR_OP_FLAG_OF,
        XAIR_OP_FLAG_SF, XAIR_OP_FLAG_PF, XAIR_OP_FLAG_AF
    };
    xair_module *module = NULL;
    xair_block_id entry;
    xair_value_id lhs[sizeof(lhs_values) / sizeof(lhs_values[0])];
    xair_value_id rhs[sizeof(rhs_values) / sizeof(rhs_values[0])];
    xair_value_id returns[2048];
    size_t return_count = 0;
    size_t i;
    size_t j;
    size_t op_index;
    xair_error error;

#define KEEP_FOLDED(value_) do { \
    assert(return_count < sizeof(returns) / sizeof(returns[0])); \
    returns[return_count++] = (value_); \
} while (0)

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "fold_matrix", &entry));
    for (i = 0; i < sizeof(lhs_values) / sizeof(lhs_values[0]); ++i) {
        require_ok(xair_build_const_u64(module, entry, xair_type_i(8), lhs_values[i], "lhs", &lhs[i]));
    }
    for (i = 0; i < sizeof(rhs_values) / sizeof(rhs_values[0]); ++i) {
        require_ok(xair_build_const_u64(module, entry, xair_type_i(8), rhs_values[i], "rhs", &rhs[i]));
    }
    for (op_index = 0; op_index < sizeof(binary_ops) / sizeof(binary_ops[0]); ++op_index) {
        for (i = 0; i < sizeof(lhs) / sizeof(lhs[0]); ++i) {
            for (j = 0; j < sizeof(rhs) / sizeof(rhs[0]); ++j) {
                xair_value_id folded;
                xair_type result_type = binary_ops[op_index] >= XAIR_OP_EQ && binary_ops[op_index] <= XAIR_OP_SLE ?
                    xair_type_i(1) : xair_type_i(8);
                require_ok(xair_build_binary(module, entry, binary_ops[op_index], result_type,
                    lhs[i], rhs[j], "folded", &folded));
                KEEP_FOLDED(folded);
            }
        }
    }
    for (i = 0; i < sizeof(lhs) / sizeof(lhs[0]); ++i) {
        xair_value_id zext;
        xair_value_id sext;
        xair_value_id trunc;
        xair_value_id extract;
        xair_value_id wide;
        require_ok(xair_build_unary(module, entry, XAIR_OP_ZEXT, xair_type_i(16), lhs[i], "zext", &zext));
        require_ok(xair_build_unary(module, entry, XAIR_OP_SEXT, xair_type_i(16), lhs[i], "sext", &sext));
        require_ok(xair_build_const_u64(module, entry, xair_type_i(16), lhs_values[i] | 0xff00u, "wide", &wide));
        require_ok(xair_build_unary(module, entry, XAIR_OP_TRUNC, xair_type_i(8), wide, "trunc", &trunc));
        require_ok(xair_build_extract(module, entry, xair_type_i(4), lhs[i], 2u, "extract", &extract));
        KEEP_FOLDED(zext); KEEP_FOLDED(sext); KEEP_FOLDED(trunc); KEEP_FOLDED(extract);
    }
    {
        xair_value_id zero;
        xair_value_id one;
        xair_value_id selected;
        xair_value_id addr;
        xair_value_id integer;
        xair_value_id converted;
        require_ok(xair_build_const_u64(module, entry, xair_type_i(1), 0u, "false", &zero));
        require_ok(xair_build_const_u64(module, entry, xair_type_i(1), 1u, "true", &one));
        require_ok(xair_build_select(module, entry, zero, lhs[0], lhs[1], "select_false", &selected)); KEEP_FOLDED(selected);
        require_ok(xair_build_select(module, entry, one, lhs[0], lhs[1], "select_true", &selected)); KEEP_FOLDED(selected);
        require_ok(xair_build_const_u64(module, entry, xair_type_addr(32), 0x1000u, "addr", &addr));
        require_ok(xair_build_const_u64(module, entry, xair_type_i(32), 0x20u, "integer", &integer));
        require_ok(xair_build_binary(module, entry, XAIR_OP_ADDR_ADD, xair_type_addr(32), addr, integer, "addr_add", &selected)); KEEP_FOLDED(selected);
        require_ok(xair_build_binary(module, entry, XAIR_OP_ADDR_SUB, xair_type_addr(32), addr, integer, "addr_sub", &selected)); KEEP_FOLDED(selected);
        require_ok(xair_build_unary(module, entry, XAIR_OP_ADDR_TO_INT, xair_type_i(32), addr, "addr_to_int", &converted)); KEEP_FOLDED(converted);
        require_ok(xair_build_unary(module, entry, XAIR_OP_INT_TO_ADDR, xair_type_addr(32), integer, "int_to_addr", &converted)); KEEP_FOLDED(converted);
        require_ok(xair_build_binary(module, entry, XAIR_OP_CONCAT, xair_type_i(16), lhs[1], rhs[2], "concat", &selected)); KEEP_FOLDED(selected);
    }
    for (i = 0; i < sizeof(lhs) / sizeof(lhs[0]); ++i) {
        for (j = 0; j < sizeof(rhs) / sizeof(rhs[0]); ++j) {
            xair_value_id add_flags;
            xair_value_id sub_flags;
            xair_value_id logic_flags;
            xair_value_id shift_flags;
            size_t flag;
            require_ok(xair_build_binary(module, entry, XAIR_OP_FLAGS_ADD, xair_type_flags(6), lhs[i], rhs[j], "add_flags", &add_flags));
            require_ok(xair_build_binary(module, entry, XAIR_OP_FLAGS_SUB, xair_type_flags(6), lhs[i], rhs[j], "sub_flags", &sub_flags));
            require_ok(xair_build_unary(module, entry, XAIR_OP_FLAGS_LOGIC, xair_type_flags(6), lhs[i], "logic_flags", &logic_flags));
            require_ok(xair_build_shift_flags(module, entry, lhs[i], rhs[j], add_flags, "shift_flags", &shift_flags));
            for (flag = 0; flag < sizeof(flag_extracts) / sizeof(flag_extracts[0]); ++flag) {
                xair_value_id extracted;
                require_ok(xair_build_unary(module, entry, flag_extracts[flag], xair_type_i(1), add_flags, "add_flag", &extracted)); KEEP_FOLDED(extracted);
                require_ok(xair_build_unary(module, entry, flag_extracts[flag], xair_type_i(1), sub_flags, "sub_flag", &extracted)); KEEP_FOLDED(extracted);
                require_ok(xair_build_unary(module, entry, flag_extracts[flag], xair_type_i(1), logic_flags, "logic_flag", &extracted)); KEEP_FOLDED(extracted);
                require_ok(xair_build_unary(module, entry, flag_extracts[flag], xair_type_i(1), shift_flags, "shift_flag", &extracted)); KEEP_FOLDED(extracted);
            }
        }
    }
    require_ok(xair_set_return(module, entry, returns, return_count));
    require_ok(xair_verify_module(module, &error));
    require_ok(xair_canonicalize_module(module, NULL, &error));
    require_ok(xair_verify_module(module, &error));
    xair_module_destroy(module);
#undef KEEP_FOLDED
}

static void test_exec_wide_binary_property_matrix(void) {
    static const uint64_t limbs[][2] = {
        {UINT64_C(0), UINT64_C(0)},
        {UINT64_C(1), UINT64_C(0)},
        {UINT64_C(2), UINT64_C(0)},
        {UINT64_MAX, UINT64_C(0)},
        {UINT64_C(0), UINT64_MAX},
        {UINT64_MAX, UINT64_MAX},
        {UINT64_C(65), UINT64_C(0)},
        {UINT64_C(127), UINT64_C(0)},
        {UINT64_C(128), UINT64_C(0)},
        {UINT64_C(0), UINT64_C(0x7fffffffffffffff)}
    };
    static const xair_opcode operations[] = {
        XAIR_OP_ADD, XAIR_OP_SUB, XAIR_OP_MUL, XAIR_OP_UDIV, XAIR_OP_SDIV,
        XAIR_OP_UREM, XAIR_OP_SREM, XAIR_OP_AND, XAIR_OP_OR, XAIR_OP_XOR,
        XAIR_OP_SHL, XAIR_OP_LSHR, XAIR_OP_ASHR, XAIR_OP_ROL, XAIR_OP_ROR,
        XAIR_OP_EQ, XAIR_OP_NE, XAIR_OP_ULT, XAIR_OP_ULE, XAIR_OP_SLT, XAIR_OP_SLE
    };
    size_t left_index;
    size_t right_index;

    for (left_index = 0; left_index < sizeof(limbs) / sizeof(limbs[0]); ++left_index) {
        for (right_index = 0; right_index < sizeof(limbs) / sizeof(limbs[0]); ++right_index) {
            xair_module *module = NULL;
            xair_exec_state *state = NULL;
            xair_exec_result result;
            xair_block_id entry;
            xair_value_id left;
            xair_value_id right;
            xair_value_id values[sizeof(operations) / sizeof(operations[0])];
            uint8_t left_bytes[16];
            uint8_t right_bytes[16];
            size_t byte_index;
            size_t operation_index;

            for (byte_index = 0; byte_index < 8u; ++byte_index) {
                left_bytes[byte_index] = (uint8_t)(limbs[left_index][0] >> (byte_index * 8u));
                left_bytes[byte_index + 8u] = (uint8_t)(limbs[left_index][1] >> (byte_index * 8u));
                right_bytes[byte_index] = (uint8_t)(limbs[right_index][0] >> (byte_index * 8u));
                right_bytes[byte_index + 8u] = (uint8_t)(limbs[right_index][1] >> (byte_index * 8u));
            }
            require_ok(xair_module_create(&module));
            require_ok(xair_block_create(module, "wide_exec_matrix", &entry));
            require_ok(xair_build_const_wide(
                module, entry, xair_type_i(128), left_bytes, sizeof(left_bytes), "left", &left));
            require_ok(xair_build_const_wide(
                module, entry, xair_type_i(128), right_bytes, sizeof(right_bytes), "right", &right));
            for (operation_index = 0;
                 operation_index < sizeof(operations) / sizeof(operations[0]);
                 ++operation_index) {
                xair_type result_type =
                    operations[operation_index] >= XAIR_OP_EQ && operations[operation_index] <= XAIR_OP_SLE ?
                    xair_type_i(1) : xair_type_i(128);
                require_ok(xair_build_binary(module, entry, operations[operation_index], result_type,
                    left, right, "wide_result", &values[operation_index]));
            }
            require_ok(xair_set_return(module, entry,
                &values[sizeof(values) / sizeof(values[0]) - 1u], 1u));
            require_ok(xair_verify_module(module, NULL));
            require_ok(xair_exec_state_create(module, &state));
            require_ok(xair_exec_run(module, entry, state, 2u, &result));
            assert(result.kind == XAIR_EXEC_HALTED_RETURN && result.return_count == 1u);
            for (operation_index = 0;
                 operation_index < sizeof(values) / sizeof(values[0]);
                 ++operation_index) {
                xair_exec_value concrete;
                require_ok(xair_exec_get_value(state, values[operation_index], &concrete));
                assert(concrete.type.bits ==
                    (operations[operation_index] >= XAIR_OP_EQ && operations[operation_index] <= XAIR_OP_SLE ?
                    1u : 128u));
            }
            xair_exec_state_destroy(state);
            xair_module_destroy(module);
        }
    }

    {
        xair_module *module = NULL;
        xair_exec_state *state = NULL;
        xair_exec_result result;
        xair_block_id entry;
        xair_value_id high;
        xair_value_id low;
        xair_value_id concatenated;

        require_ok(xair_module_create(&module));
        require_ok(xair_block_create(module, "wide_concat", &entry));
        require_ok(xair_build_const_u64(module, entry, xair_type_i(64),
            UINT64_C(0x0123456789abcdef), "high", &high));
        require_ok(xair_build_const_u64(module, entry, xair_type_i(64),
            UINT64_C(0xfedcba9876543210), "low", &low));
        require_ok(xair_build_binary(module, entry, XAIR_OP_CONCAT, xair_type_i(128),
            high, low, "concatenated", &concatenated));
        require_ok(xair_set_return(module, entry, &concatenated, 1u));
        require_ok(xair_exec_state_create(module, &state));
        require_ok(xair_exec_run(module, entry, state, 2u, &result));
        assert(result.returns[0].lo == UINT64_C(0xfedcba9876543210));
        assert(result.returns[0].hi == UINT64_C(0x0123456789abcdef));
        xair_exec_state_destroy(state);
        xair_module_destroy(module);
    }
}

static void expect_binary_verification_error(
    xair_opcode opcode, xair_type lhs_type, xair_type rhs_type, xair_type result_type) {
    xair_module *module = NULL;
    xair_block_id entry;
    xair_value_id inputs[2];
    xair_value_id result;
    xair_op_spec_v3 spec;
    xair_status status;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "invalid_binary", &entry));
    status = xair_block_add_param(module, entry, lhs_type, "lhs", &inputs[0]);
    if (status != XAIR_OK) {
        assert(status == XAIR_ERR_BAD_ARG);
        xair_module_destroy(module);
        return;
    }
    status = xair_block_add_param(module, entry, rhs_type, "rhs", &inputs[1]);
    if (status != XAIR_OK) {
        assert(status == XAIR_ERR_BAD_ARG);
        xair_module_destroy(module);
        return;
    }
    memset(&spec, 0, sizeof(spec));
    spec.opcode = opcode;
    spec.inputs = inputs;
    spec.input_count = 2u;
    spec.result_types = &result_type;
    spec.result_count = 1u;
    spec.source = XAIR_INVALID_SOURCE_ID;
    status = xair_build_op_v3(module, entry, &spec, &result);
    if (status != XAIR_OK) {
        assert(status == XAIR_ERR_BAD_ARG || status == XAIR_ERR_UNSUPPORTED);
        xair_module_destroy(module);
        return;
    }
    require_ok(xair_set_return(module, entry, &result, 1u));
    assert(xair_verify_module(module, NULL) != XAIR_OK);
    xair_module_destroy(module);
}

static void expect_unary_verification_error(
    xair_opcode opcode, xair_type source_type, xair_type result_type) {
    xair_module *module = NULL;
    xair_block_id entry;
    xair_value_id source;
    xair_value_id result;
    xair_op_spec_v3 spec;
    xair_status status;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "invalid_unary", &entry));
    status = xair_block_add_param(module, entry, source_type, "source", &source);
    if (status != XAIR_OK) {
        assert(status == XAIR_ERR_BAD_ARG);
        xair_module_destroy(module);
        return;
    }
    memset(&spec, 0, sizeof(spec));
    spec.opcode = opcode;
    spec.inputs = &source;
    spec.input_count = 1u;
    spec.result_types = &result_type;
    spec.result_count = 1u;
    spec.source = XAIR_INVALID_SOURCE_ID;
    status = xair_build_op_v3(module, entry, &spec, &result);
    if (status != XAIR_OK) {
        assert(status == XAIR_ERR_BAD_ARG || status == XAIR_ERR_UNSUPPORTED);
        xair_module_destroy(module);
        return;
    }
    require_ok(xair_set_return(module, entry, &result, 1u));
    assert(xair_verify_module(module, NULL) != XAIR_OK);
    xair_module_destroy(module);
}

static void test_public_builder_and_verifier_error_matrix(void) {
    xair_type i1 = xair_type_i(1);
    xair_type i8 = xair_type_i(8);
    xair_type i16 = xair_type_i(16);
    xair_type addr8 = xair_type_addr(8);
    xair_type addr16 = xair_type_addr(16);
    xair_type flags = xair_type_flags(6);
    xair_type memory = xair_type_mem(0, 8);

    expect_binary_verification_error(XAIR_OP_ADD, i8, i16, i8);
    expect_binary_verification_error(XAIR_OP_ADD, addr8, addr8, addr8);
    expect_binary_verification_error(XAIR_OP_ADD, i8, i8, i16);
    expect_binary_verification_error(XAIR_OP_MUL, i8, i16, i8);
    expect_binary_verification_error(XAIR_OP_MUL, addr8, addr8, addr8);
    expect_binary_verification_error(XAIR_OP_MUL, i8, i8, i16);
    expect_binary_verification_error(XAIR_OP_SHL, addr8, i8, addr8);
    expect_binary_verification_error(XAIR_OP_SHL, i8, addr8, i8);
    expect_binary_verification_error(XAIR_OP_SHL, i8, i8, i16);
    expect_binary_verification_error(XAIR_OP_EQ, i8, i16, i1);
    expect_binary_verification_error(XAIR_OP_EQ, memory, memory, i1);
    expect_binary_verification_error(XAIR_OP_EQ, i8, i8, i8);
    expect_binary_verification_error(XAIR_OP_SLT, i8, i16, i1);
    expect_binary_verification_error(XAIR_OP_SLT, addr8, addr8, i1);
    expect_binary_verification_error(XAIR_OP_SLT, i8, i8, i8);
    expect_binary_verification_error(XAIR_OP_CONCAT, addr8, i8, i16);
    expect_binary_verification_error(XAIR_OP_CONCAT, i8, addr8, i16);
    expect_binary_verification_error(XAIR_OP_CONCAT, i8, i8, flags);
    expect_binary_verification_error(XAIR_OP_CONCAT, i8, i8, i8);
    expect_binary_verification_error(XAIR_OP_ADDR_ADD, i8, i8, addr8);
    expect_binary_verification_error(XAIR_OP_ADDR_ADD, addr8, addr8, addr8);
    expect_binary_verification_error(XAIR_OP_ADDR_ADD, addr8, i16, addr8);
    expect_binary_verification_error(XAIR_OP_ADDR_ADD, addr8, i8, addr16);
    expect_binary_verification_error(XAIR_OP_FLAGS_ADD, i8, i16, flags);
    expect_binary_verification_error(XAIR_OP_FLAGS_ADD, addr8, addr8, flags);
    expect_binary_verification_error(XAIR_OP_FLAGS_ADD, i8, i8, i8);
    expect_binary_verification_error((xair_opcode)UINT32_MAX, i8, i8, i8);

    expect_unary_verification_error(XAIR_OP_ZEXT, addr8, i16);
    expect_unary_verification_error(XAIR_OP_ZEXT, i8, addr16);
    expect_unary_verification_error(XAIR_OP_ZEXT, i16, i8);
    expect_unary_verification_error(XAIR_OP_TRUNC, addr16, i8);
    expect_unary_verification_error(XAIR_OP_TRUNC, i16, addr8);
    expect_unary_verification_error(XAIR_OP_TRUNC, i8, i16);
    expect_unary_verification_error(XAIR_OP_INT_TO_ADDR, addr8, addr8);
    expect_unary_verification_error(XAIR_OP_INT_TO_ADDR, i8, i8);
    expect_unary_verification_error(XAIR_OP_INT_TO_ADDR, i8, addr16);
    expect_unary_verification_error(XAIR_OP_ADDR_TO_INT, i8, i8);
    expect_unary_verification_error(XAIR_OP_ADDR_TO_INT, addr8, addr8);
    expect_unary_verification_error(XAIR_OP_ADDR_TO_INT, addr8, i16);
    expect_unary_verification_error(XAIR_OP_FLAGS_LOGIC, addr8, flags);
    expect_unary_verification_error(XAIR_OP_FLAGS_LOGIC, i8, i8);

    {
        xair_module *module = NULL;
        xair_block_id entry;
        xair_value_id input;
        xair_value_id result = XAIR_INVALID_ID;
        xair_op_spec_v3 spec;
        xair_source_record source;
        xair_source_id source_id;
        xair_type invalid = {(xair_type_kind)UINT32_MAX, 0u, 0u};

        require_ok(xair_module_create(&module));
        require_ok(xair_block_create(module, "builder_errors", &entry));
        require_ok(xair_block_add_param(module, entry, i8, "input", &input));
        memset(&spec, 0, sizeof(spec));
        spec.opcode = XAIR_OP_ZEXT;
        spec.inputs = &input;
        spec.input_count = 1u;
        spec.result_types = &i16;
        spec.result_count = 1u;
        spec.source = XAIR_INVALID_SOURCE_ID;
        assert(xair_build_op_v3(NULL, entry, &spec, &result) == XAIR_ERR_BAD_ARG);
        assert(xair_build_op_v3(module, entry, NULL, &result) == XAIR_ERR_BAD_ARG);
        assert(xair_build_op_v3(module, XAIR_INVALID_ID, &spec, &result) == XAIR_ERR_BAD_ARG);
        spec.input_count = (size_t)UINT16_MAX + 1u;
        assert(xair_build_op_v3(module, entry, &spec, &result) == XAIR_ERR_BAD_ARG);
        spec.input_count = 1u;
        spec.result_count = (size_t)UINT16_MAX + 1u;
        assert(xair_build_op_v3(module, entry, &spec, &result) == XAIR_ERR_BAD_ARG);
        spec.result_count = 1u;
        spec.inputs = NULL;
        assert(xair_build_op_v3(module, entry, &spec, &result) == XAIR_ERR_BAD_ARG);
        spec.inputs = &input;
        spec.result_types = NULL;
        assert(xair_build_op_v3(module, entry, &spec, &result) == XAIR_ERR_BAD_ARG);
        spec.result_types = &i16;
        assert(xair_build_op_v3(module, entry, &spec, NULL) == XAIR_ERR_BAD_ARG);
        spec.source = 0u;
        assert(xair_build_op_v3(module, entry, &spec, &result) == XAIR_ERR_BAD_ARG);
        memset(&source, 0, sizeof(source));
        source.kind = XAIR_SOURCE_MACHINE;
        source.confidence = XAIR_CONFIDENCE_EXACT;
        require_ok(xair_module_add_source(module, &source, &source_id));
        spec.source = source_id;
        spec.inputs = &result;
        assert(xair_build_op_v3(module, entry, &spec, &result) == XAIR_ERR_BAD_ARG);
        spec.inputs = &input;
        spec.result_types = &invalid;
        assert(xair_build_op_v3(module, entry, &spec, &result) == XAIR_ERR_BAD_ARG);
        spec.result_types = &i16;
        require_ok(xair_set_return(module, entry, NULL, 0u));
        assert(xair_build_op_v3(module, entry, &spec, &result) == XAIR_ERR_BAD_ARG);
        xair_module_destroy(module);
    }
}

int main(void) {
    test_ir_version_is_v03();
    test_analysis_names_are_not_truncated();
    test_module_fingerprint_is_stable_and_structural();
    test_v0_golden_addr_and_flags_text();
    test_builder_freeze_makes_module_immutable();
    test_global_constant_pool_reuses_across_blocks();
    test_v0_verifier_rejects_bad_memory_token();
    test_v0_verifier_rejects_bad_branch_condition();
    test_v0_verifier_rejects_bad_flag_extract();
    test_flags_and_branch();
    test_memory_versions();
    test_type_mismatch_is_rejected();
    test_plain_add_rejects_addresses();
    test_addr_add_accepts_address_and_integer();
    test_structural_value_numbering_reuses_nodes();
    test_canonicalizes_commutative_order();
    test_canonicalize_folds_constants_and_is_idempotent();
    test_canonicalize_releases_dead_value_names();
    test_canonicalize_folds_flag_extract_and_removes_flag_summary();
    test_canonicalize_folds_logic_flag_extracts();
    test_lazy_shift_flags_and_extra_extracts_execute();
    test_canonicalize_removes_unused_store_and_measures_inflation();
    test_exec_flags_branch();
    test_exec_memory_roundtrip();
    test_exec_wide_memory_endianness();
    test_exec_step_limit();
    test_vex_adapter_register_memory_sequence();
    test_vex_adapter_exit_continuation_carries_state();
    test_vex_adapter_operation_and_error_matrix();
    test_v02_total_division_semantics();
    test_v02_bitvector_and_select_semantics();
    test_v02_verifier_rejects_invalid_select_and_extract();
    test_v03_provenance_unknown_and_json();
    test_value_numbered_provenance_growth_is_bounded();
    test_v03_multi_result_call_effects_and_introspection();
    test_v03_wide_values_serialization_and_passes();
    test_canonicalize_skips_resultless_deserialized_ops();
    test_canonicalize_skips_invalid_commutative_sources();
    test_canonicalize_skips_invalid_orphan_input_span();
    test_canonicalizer_rejects_fuzzed_invalid_producer_span();
    test_serialization_preserves_null_string_identity();
    test_public_metadata_cfg_and_fault_introspection();
    test_constant_fold_and_flag_property_matrix();
    test_exec_wide_binary_property_matrix();
    test_public_builder_and_verifier_error_matrix();
    return 0;
}
