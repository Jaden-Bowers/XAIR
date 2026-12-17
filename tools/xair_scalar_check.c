/* One query per stdin stream. Each expression gets a zero-based ID in input
 * order, even when SYM interns or simplifies it. "assume ID" and the final
 * "check" allocate no IDs. Reject malformed input before invoking Z3. */
#include "xair_sym/xair_sym.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { MAX_LINES = 2048, MAX_LINE_BYTES = 128 };

typedef struct {
    xair_sym_expr_id id;
    uint16_t bits;
} scalar;

typedef enum { ARITHMETIC, COMPARISON, CONVERSION } operation_kind;
static const struct {
    const char *name;
    xair_opcode opcode;
    operation_kind kind;
} operations[] = {
    {"add", XAIR_OP_ADD, ARITHMETIC}, {"sub", XAIR_OP_SUB, ARITHMETIC},
    {"mul", XAIR_OP_MUL, ARITHMETIC}, {"and", XAIR_OP_AND, ARITHMETIC},
    {"or", XAIR_OP_OR, ARITHMETIC}, {"xor", XAIR_OP_XOR, ARITHMETIC},
    {"shl", XAIR_OP_SHL, ARITHMETIC},
    {"lshr", XAIR_OP_LSHR, ARITHMETIC},
    {"ashr", XAIR_OP_ASHR, ARITHMETIC},
    {"sdiv", XAIR_OP_SDIV, ARITHMETIC}, {"udiv", XAIR_OP_UDIV, ARITHMETIC},
    {"srem", XAIR_OP_SREM, ARITHMETIC}, {"urem", XAIR_OP_UREM, ARITHMETIC},
    {"eq", XAIR_OP_EQ, COMPARISON}, {"ult", XAIR_OP_ULT, COMPARISON},
    {"ule", XAIR_OP_ULE, COMPARISON}, {"slt", XAIR_OP_SLT, COMPARISON},
    {"sle", XAIR_OP_SLE, COMPARISON}, {"zext", XAIR_OP_ZEXT, CONVERSION},
    {"sext", XAIR_OP_SEXT, CONVERSION}, {"trunc", XAIR_OP_TRUNC, CONVERSION}
};

static int decimal(const char *text, uint64_t *value) {
    char *end;
    if (!text || *text < '0' || *text > '9') return 0;
    errno = 0;
    *value = strtoull(text, &end, 10);
    return !errno && *end == '\0';
}

static int width(uint64_t bits) {
    return bits == 1 || bits == 8 || bits == 16 || bits == 32 || bits == 64;
}

static int expression(xair_sym_context *ctx, const char *op, uint64_t a, uint64_t b,
                      scalar *values, size_t count) {
    scalar *out = &values[count];
    size_t i;
    if (!strcmp(op, "var") || !strcmp(op, "const")) {
        if (!width(a)) return 0;
        out->bits = (uint16_t)a;
        if (!strcmp(op, "var")) {
            char name[32];
            snprintf(name, sizeof(name), "v%zu", count);
            return xair_sym_symbol(ctx, out->bits, name, &out->id) == XAIR_SYM_OK;
        }
        if (a < 64 && (b >> a) != 0) return 0;
        return xair_sym_const(ctx, out->bits, b, &out->id) == XAIR_SYM_OK;
    }
    if (a >= count) return 0;
    for (i = 0; i < sizeof(operations) / sizeof(operations[0]); ++i) {
        if (strcmp(op, operations[i].name)) continue;
        if (operations[i].kind == CONVERSION) {
            if (!width(b)) return 0;
            out->bits = (uint16_t)b;
            return xair_sym_unary(ctx, operations[i].opcode, out->bits, values[a].id,
                                  0, &out->id) == XAIR_SYM_OK;
        }
        if (b >= count || values[b].bits != values[a].bits) return 0;
        out->bits = operations[i].kind == COMPARISON ? (uint16_t)1 : values[a].bits;
        return xair_sym_binary(ctx, operations[i].opcode, out->bits, values[a].id,
                               values[b].id, &out->id) == XAIR_SYM_OK;
    }
    return 0;
}

static int parse(xair_sym_context *ctx, xair_sym_state *state) {
    scalar values[MAX_LINES];
    size_t count = 0, line;
    for (line = 0; line < MAX_LINES; ++line) {
        char buffer[MAX_LINE_BYTES + 1], *op, *first, *second;
        size_t length = 0;
        uint64_t a, b = 0;
        int c;
        while ((c = getchar()) != EOF && c != '\n') {
            if (!c || length == MAX_LINE_BYTES) return 0;
            buffer[length++] = (char)c;
        }
        buffer[length] = '\0';
        op = strtok(buffer, " \t\r");
        if (!op) return 0;
        first = strtok(NULL, " \t\r");
        if (!strcmp(op, "check")) return !first && getchar() == EOF && !ferror(stdin);
        if (!decimal(first, &a)) return 0;
        second = strtok(NULL, " \t\r");
        if (!strcmp(op, "assume")) {
            if (second || a >= count || values[a].bits != 1 ||
                xair_sym_state_assume(state, values[a].id) != XAIR_SYM_OK) return 0;
            continue;
        }
        if (!strcmp(op, "var")) {
            if (second) return 0;
        } else if (!decimal(second, &b) || strtok(NULL, " \t\r")) return 0;
        if (!expression(ctx, op, a, b, values, count)) return 0;
        ++count;
    }
    return 0;
}

int main(void) {
    xair_module *module = NULL;
    xair_block_id block;
    xair_sym_context *ctx = NULL;
    xair_sym_state *state = NULL;
    xair_sym_sat sat = XAIR_SYM_UNKNOWN;
    xair_analysis_options options;
    int result = EXIT_FAILURE;
    if (xair_module_create(&module) != XAIR_OK ||
        xair_block_create(module, "entry", &block) != XAIR_OK ||
        xair_set_return(module, block, NULL, 0) != XAIR_OK ||
        xair_sym_context_create(&ctx) != XAIR_SYM_OK ||
        xair_sym_state_create(ctx, module, block, &state) != XAIR_SYM_OK) goto done;
    xair_analysis_options_init(&options);
    options.max_wall_time = 5000;
    xair_sym_context_set_analysis_options(ctx, &options);
    if (!parse(ctx, state)) {
        fputs("invalid or oversized scalar query\n", stderr);
        goto done;
    }
    if (xair_sym_check(state, XAIR_SYM_INVALID_ID, &sat) != XAIR_SYM_OK)
        sat = XAIR_SYM_UNKNOWN;
    puts(sat == XAIR_SYM_SAT ? "sat" : sat == XAIR_SYM_UNSAT ? "unsat" : "unknown");
    result = EXIT_SUCCESS;
done:
    xair_sym_state_destroy(state);
    xair_sym_context_destroy(ctx);
    xair_module_destroy(module);
    return result;
}
