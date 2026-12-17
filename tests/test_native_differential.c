#include "xair/xair_frontend.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

enum { CASES_PER_FAMILY = 10000 };
enum { FLAG_CF = 0, FLAG_PF, FLAG_AF, FLAG_ZF, FLAG_SF, FLAG_OF };

typedef struct {
    uint64_t a, b, count, input_flags, result, output_flags;
} native_case;

typedef void (*native_function)(native_case *value);

typedef struct {
    const char *name;
    uint8_t opcode[4];
    uint8_t opcode_size;
    uint32_t compared_flags;
    uint8_t count_mask;
} family;

static const family families[] = {
    {"add",  {0x48,0x01,0xd0,0}, 3, 0x8d5u, 0},
    {"sub",  {0x48,0x29,0xd0,0}, 3, 0x8d5u, 0},
    {"adc",  {0x48,0x11,0xd0,0}, 3, 0x8d5u, 0},
    {"sbb",  {0x48,0x19,0xd0,0}, 3, 0x8d5u, 0},
    {"and",  {0x48,0x21,0xd0,0}, 3, 0x8c5u, 0},
    {"or",   {0x48,0x09,0xd0,0}, 3, 0x8c5u, 0},
    {"xor",  {0x48,0x31,0xd0,0}, 3, 0x8c5u, 0},
    {"shl",  {0x48,0xd3,0xe0,0}, 3, 0x8c5u, 63},
    {"imul", {0x48,0x0f,0xaf,0xc2}, 4, 0x801u, 0},
    {"shr",  {0x48,0xd3,0xe8,0}, 3, 0x8c5u, 63},
    {"sar",  {0x48,0xd3,0xf8,0}, 3, 0x8c5u, 63},
    {"rol",  {0x48,0xd3,0xc0,0}, 3, 0x801u, 63},
    {"ror",  {0x48,0xd3,0xc8,0}, 3, 0x801u, 63},
    {"neg",  {0x48,0xf7,0xd8,0}, 3, 0x8d5u, 0},
    {"bswap32", {0x0f,0xc8,0,0}, 2, 0, 0},
    {"bswap64", {0x48,0x0f,0xc8,0}, 3, 0, 0},
    /* Exercise partial writes and carry/borrow at each narrower width. */
    {"adc8",  {0x10,0xd0,0,0}, 2, 0x8d5u, 0},
    {"adc16", {0x66,0x11,0xd0,0}, 3, 0x8d5u, 0},
    {"adc32", {0x11,0xd0,0,0}, 2, 0x8d5u, 0},
    {"sbb8",  {0x18,0xd0,0,0}, 2, 0x8d5u, 0},
    {"sbb16", {0x66,0x19,0xd0,0}, 3, 0x8d5u, 0},
    {"sbb32", {0x19,0xd0,0,0}, 2, 0x8d5u, 0},
    {"shl32", {0xd3,0xe0,0,0}, 2, 0x8c5u, 31},
    {"shr32", {0xd3,0xe8,0,0}, 2, 0x8c5u, 31},
    {"sar32", {0xd3,0xf8,0,0}, 2, 0x8c5u, 31},
    {"rol32", {0xd3,0xc0,0,0}, 2, 0x801u, 31},
    {"ror32", {0xd3,0xc8,0,0}, 2, 0x801u, 31},
};
enum { FAMILY_COUNT = sizeof(families) / sizeof(families[0]) };

static uint64_t next_random(uint64_t *state) {
    uint64_t value = *state;
    value ^= value << 13; value ^= value >> 7; value ^= value << 17;
    *state = value;
    return value;
}

static native_case make_case(size_t family_index, size_t iteration) {
    uint64_t state = UINT64_C(0x9e3779b97f4a7c15) ^ (uint64_t)family_index * UINT64_C(0x100000001b3);
    native_case result;
    state ^= (uint64_t)iteration * UINT64_C(0xd6e8feb86659fd93);
    memset(&result, 0, sizeof(result));
    result.a = next_random(&state);
    result.b = next_random(&state);
    result.count = next_random(&state) & 127u;
    result.input_flags = UINT64_C(0x202) | (next_random(&state) & UINT64_C(0x8d5));
    if (iteration < 8u) {
        static const uint64_t edges[8] = {0,1,UINT64_MAX,UINT64_C(0x7fffffffffffffff),
            UINT64_C(0x8000000000000000),2,UINT64_C(0xffffffff),UINT64_C(0x100000000)};
        result.a = edges[iteration]; result.b = edges[7u - iteration]; result.count = iteration;
    }
    if (iteration >= 8u && iteration < 16u) {
        /* ADC(min, -1, CF=1) and SBB(max, -1, CF=1) must
           preserve their signed operands without asserting OF. */
        static const unsigned widths[] = {8, 16, 32, 64};
        uint64_t sign = UINT64_C(1) << (widths[(iteration - 8u) / 2u] - 1u);
        result.a = sign - (iteration & 1u);
        result.b = UINT64_MAX;
        result.input_flags |= 1u;
    }
    return result;
}

static void *allocate_executable(const uint8_t *bytes, size_t size) {
#if defined(_WIN32)
    void *memory = VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old_protect;
    if (memory == NULL) return NULL;
    memcpy(memory, bytes, size);
    if (!VirtualProtect(memory, size, PAGE_EXECUTE_READ, &old_protect)) {
        VirtualFree(memory, 0, MEM_RELEASE); return NULL;
    }
    FlushInstructionCache(GetCurrentProcess(), memory, size);
    return memory;
#else
    void *memory = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) return NULL;
    memcpy(memory, bytes, size);
    if (mprotect(memory, size, PROT_READ | PROT_EXEC) != 0) { munmap(memory, size); return NULL; }
    return memory;
#endif
}

static void free_executable(void *memory, size_t size) {
#if defined(_WIN32)
    (void)size; VirtualFree(memory, 0, MEM_RELEASE);
#else
    munmap(memory, size);
#endif
}

static native_function build_native_function(const family *item, void **out_memory, size_t *out_size) {
    uint8_t code[64]; size_t n = 0; native_function function = NULL;
#if defined(_WIN32)
    static const uint8_t move_pointer[] = {0x49,0x89,0xca}; /* r10 = rcx */
#else
    static const uint8_t move_pointer[] = {0x49,0x89,0xfa}; /* r10 = rdi */
#endif
    static const uint8_t prefix[] = {
        0x49,0x8b,0x02, 0x49,0x8b,0x52,0x08, 0x49,0x8b,0x4a,0x10,
        0x4d,0x8b,0x5a,0x18, 0x41,0x53, 0x9d
    };
    static const uint8_t suffix[] = {
        0x9c,0x41,0x5b, 0x49,0x89,0x42,0x20, 0x4d,0x89,0x5a,0x28, 0xc3
    };
    memcpy(code + n, move_pointer, sizeof(move_pointer)); n += sizeof(move_pointer);
    memcpy(code + n, prefix, sizeof(prefix)); n += sizeof(prefix);
    memcpy(code + n, item->opcode, item->opcode_size); n += item->opcode_size;
    memcpy(code + n, suffix, sizeof(suffix)); n += sizeof(suffix);
    *out_memory = allocate_executable(code, n); *out_size = n;
    if (*out_memory != NULL) memcpy(&function, out_memory, sizeof(function));
    return function;
}

static int child_main(const char *path) {
    FILE *output = fopen(path, "wb"); size_t f, i;
    if (output == NULL) return 2;
    for (f = 0; f < FAMILY_COUNT; ++f) {
        void *memory = NULL; size_t size = 0; native_function function = build_native_function(&families[f], &memory, &size);
        if (function == NULL) { fclose(output); return 3; }
        for (i = 0; i < CASES_PER_FAMILY; ++i) {
            native_case value = make_case(f, i);
            function(&value);
            if (fwrite(&value, sizeof(value), 1, output) != 1) { free_executable(memory, size); fclose(output); return 4; }
        }
        free_executable(memory, size);
    }
    return fclose(output) == 0 ? 0 : 5;
}

static int run_child(const char *self, const char *path) {
#if defined(_WIN32)
    STARTUPINFOA startup; PROCESS_INFORMATION process; DWORD code = 1; char command[2048];
    memset(&startup, 0, sizeof(startup)); memset(&process, 0, sizeof(process)); startup.cb = sizeof(startup);
    if (snprintf(command, sizeof(command), "\"%s\" --child \"%s\"", self, path) < 0) return 0;
    if (!CreateProcessA(NULL, command, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &startup, &process)) return 0;
    WaitForSingleObject(process.hProcess, INFINITE); GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hThread); CloseHandle(process.hProcess); return code == 0;
#else
    pid_t child = fork(); int status = 0;
    if (child == 0) { execl(self, self, "--child", path, (char *)NULL); _exit(127); }
    if (child < 0 || waitpid(child, &status, 0) < 0) return 0;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
#endif
}

static xair_value_id find_input_reg(const xair_lift_result *lift, xair_x86_reg reg) {
    size_t i; for (i = 0; i < lift->input_reg_count; ++i) if (lift->input_regs[i].reg == reg) return lift->input_regs[i].value;
    return XAIR_INVALID_ID;
}

static xair_value_id find_output_reg(const xair_lift_result *lift, xair_x86_reg reg) {
    size_t i; for (i = 0; i < lift->output_reg_count; ++i) if (lift->output_regs[i].reg == reg) return lift->output_regs[i].value;
    return XAIR_INVALID_ID;
}

static xair_value_id find_input_flag(const xair_lift_result *lift, uint8_t bit) {
    size_t i; for (i = 0; i < lift->input_flag_count; ++i) if (lift->input_flags[i].bit == bit) return lift->input_flags[i].value;
    return XAIR_INVALID_ID;
}

static xair_value_id find_output_flag(const xair_lift_result *lift, uint8_t bit) {
    size_t i; for (i = 0; i < lift->output_flag_count; ++i) if (lift->output_flags[i].bit == bit) return lift->output_flags[i].value;
    return XAIR_INVALID_ID;
}

static uint64_t flag_mask_for_index(uint8_t bit) {
    static const uint16_t masks[6] = {1u << 0, 1u << 2, 1u << 4, 1u << 6, 1u << 7, 1u << 11};
    return masks[bit];
}

static int run_arithmetic_family(FILE *input, size_t family_index) {
    uint8_t bytes[6]; xair_module *module = NULL; xair_image image; xair_lift_options options; xair_lift_result lift;
    xair_value_id result_value; size_t i;
    memcpy(bytes, families[family_index].opcode, families[family_index].opcode_size);
    bytes[families[family_index].opcode_size] = 0xc3;
    if (xair_module_create(&module) != XAIR_OK || xair_image_init(&image, bytes,
        families[family_index].opcode_size + 1u, 0x1000) != XAIR_OK) return 0;
    memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64; options.address = image.base;
    if (xair_lift_basic_block(module, &image, &options, &lift) != XAIR_OK) { xair_module_destroy(module); return 0; }
    result_value = find_output_reg(&lift, XAIR_X86_RAX);
    for (i = 0; i < CASES_PER_FAMILY; ++i) {
        native_case native; xair_exec_state *state = NULL; xair_exec_result exec; xair_exec_value value;
        uint64_t lifted_flags = 0; uint32_t active_flags = families[family_index].compared_flags; size_t flag;
        memset(&value, 0, sizeof(value));
        if (fread(&native, sizeof(native), 1, input) != 1 || xair_exec_state_create(module, &state) != XAIR_OK) return 0;
#define SET_REG(which, concrete) do { xair_value_id id = find_input_reg(&lift, (which)); if (id != XAIR_INVALID_ID) xair_exec_set_param(state, id, xair_exec_i(64, (concrete))); } while (0)
        SET_REG(XAIR_X86_RAX, native.a); SET_REG(XAIR_X86_RDX, native.b); SET_REG(XAIR_X86_RCX, native.count);
#undef SET_REG
        for (flag = 0; flag < 6; ++flag) {
            xair_value_id id = find_input_flag(&lift, (uint8_t)flag);
            if (id != XAIR_INVALID_ID) xair_exec_set_param(state, id,
                xair_exec_i(1, (native.input_flags & flag_mask_for_index((uint8_t)flag)) != 0));
        }
        if (xair_exec_run(module, lift.block, state, 128, &exec) != XAIR_OK ||
            exec.kind != XAIR_EXEC_HALTED_RETURN || xair_exec_get_value(state, result_value, &value) != XAIR_OK ||
            value.lo != native.result) {
            fprintf(stderr, "native differential mismatch: %s case %zu native=%016llx lifted=%016llx kind=%u bytes",
                families[family_index].name, i, (unsigned long long)native.result,
                (unsigned long long)value.lo, (unsigned)exec.kind);
            for (flag = 0; flag < families[family_index].opcode_size; ++flag) fprintf(stderr, " %02x", bytes[flag]);
            fprintf(stderr, "\n"); xair_exec_state_destroy(state); xair_module_destroy(module); return 0;
        }
        if ((native.count & families[family_index].count_mask) > 1u) active_flags &= ~(1u << 11);
        for (flag = 0; flag < 6; ++flag) {
            xair_value_id id; uint64_t bit_mask = flag_mask_for_index((uint8_t)flag);
            if ((active_flags & bit_mask) == 0) continue;
            id = find_output_flag(&lift, (uint8_t)flag);
            if (id == XAIR_INVALID_ID || xair_exec_get_value(state, id, &value) != XAIR_OK) return 0;
            if (value.lo != 0) lifted_flags |= bit_mask;
        }
        if ((lifted_flags & active_flags) != (native.output_flags & active_flags)) {
            fprintf(stderr, "native flag mismatch: %s case %zu bytes", families[family_index].name, i);
            for (flag = 0; flag < families[family_index].opcode_size; ++flag) fprintf(stderr, " %02x", bytes[flag]);
            fprintf(stderr, "\n"); xair_exec_state_destroy(state); xair_module_destroy(module); return 0;
        }
        xair_exec_state_destroy(state);
    }
    xair_module_destroy(module); return 1;
}

int main(int argc, char **argv) {
    char path[1024]; FILE *input; size_t family_index; int ok = 1;
    if (argc == 3 && strcmp(argv[1], "--child") == 0) return child_main(argv[2]);
#if defined(_WIN32)
    { char directory[MAX_PATH]; if (GetTempPathA(MAX_PATH, directory) == 0 ||
        GetTempFileNameA(directory, "xai", 0, path) == 0) return 2; }
#else
    if (snprintf(path, sizeof(path), "/tmp/xair-native-diff-%ld.bin", (long)getpid()) < 0) return 2;
#endif
    if (!run_child(argv[0], path)) { remove(path); return 3; }
    input = fopen(path, "rb"); if (input == NULL) { remove(path); return 4; }
    for (family_index = 0; family_index < FAMILY_COUNT; ++family_index)
        if (!run_arithmetic_family(input, family_index)) { ok = 0; break; }
    fclose(input); remove(path);
    if (!ok) return 5;
    printf("native differential: %u cases across %u scalar families passed\n",
        (unsigned)(CASES_PER_FAMILY * FAMILY_COUNT), (unsigned)FAMILY_COUNT);
    return 0;
}
