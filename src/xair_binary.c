#include "xair/xair_binary.h"
#include "xair/xair_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define XAIR_PE_MACHINE_I386 0x014cu
#define XAIR_PE_MACHINE_AMD64 0x8664u
#define XAIR_ELF_MACHINE_386 3u
#define XAIR_ELF_MACHINE_X86_64 62u
#define XAIR_ELF_PT_LOAD 1u
#define XAIR_ELF_PT_DYNAMIC 2u
#define XAIR_ELF_PT_GNU_EH_FRAME 0x6474e550u

#define XAIR_ELF_DT_NULL 0u
#define XAIR_ELF_DT_INIT 12u
#define XAIR_ELF_DT_FINI 13u
#define XAIR_ELF_DT_INIT_ARRAY 25u
#define XAIR_ELF_DT_FINI_ARRAY 26u
#define XAIR_ELF_DT_INIT_ARRAYSZ 27u
#define XAIR_ELF_DT_FINI_ARRAYSZ 28u
#define XAIR_ELF_DT_PREINIT_ARRAY 32u
#define XAIR_ELF_DT_PREINIT_ARRAYSZ 33u

#define XAIR_DW_EH_PE_OMIT 0xffu
#define XAIR_DW_EH_PE_ABSPTR 0x00u
#define XAIR_DW_EH_PE_ULEB128 0x01u
#define XAIR_DW_EH_PE_UDATA2 0x02u
#define XAIR_DW_EH_PE_UDATA4 0x03u
#define XAIR_DW_EH_PE_UDATA8 0x04u
#define XAIR_DW_EH_PE_SLEB128 0x09u
#define XAIR_DW_EH_PE_SDATA2 0x0au
#define XAIR_DW_EH_PE_SDATA4 0x0bu
#define XAIR_DW_EH_PE_SDATA8 0x0cu
#define XAIR_DW_EH_PE_PCREL 0x10u
#define XAIR_DW_EH_PE_DATAREL 0x30u
#define XAIR_DW_EH_PE_INDIRECT 0x80u

#define XAIR_PE_SCN_MEM_EXECUTE 0x20000000u
#define XAIR_PE_SCN_MEM_READ 0x40000000u
#define XAIR_PE_SCN_MEM_WRITE 0x80000000u

typedef struct {
    uint32_t virtual_address;
    uint32_t virtual_size;
    uint32_t raw_offset;
    uint32_t raw_size;
    uint32_t characteristics;
    char name[9];
} xair_pe_section_record;

typedef struct {
    uint64_t address;
    uint64_t offset;
    uint64_t size;
    uint64_t entry_size;
    uint32_t type;
    uint32_t link;
} xair_elf_section_record;

static uint16_t read_le16(const uint8_t *bytes, size_t offset) {
    return (uint16_t)(((uint16_t)bytes[offset]) | ((uint16_t)bytes[offset + 1u] << 8u));
}

static uint32_t read_le32(const uint8_t *bytes, size_t offset) {
    return ((uint32_t)bytes[offset]) |
        ((uint32_t)bytes[offset + 1u] << 8u) |
        ((uint32_t)bytes[offset + 2u] << 16u) |
        ((uint32_t)bytes[offset + 3u] << 24u);
}

static uint64_t read_le64(const uint8_t *bytes, size_t offset) {
    return ((uint64_t)read_le32(bytes, offset)) | ((uint64_t)read_le32(bytes, offset + 4u) << 32u);
}

static int range_ok(size_t size, size_t offset, size_t need) {
    return offset <= size && need <= size - offset;
}

static xair_status loader_checkpoint(
    const xair_analysis_options *options,
    uint64_t started_ms) {
    if (options == NULL) return XAIR_OK;
    if (xair_cancel_token_requested(options->cancel_token)) return XAIR_ERR_CANCELED;
    if (options->max_wall_time != 0 &&
        xair_monotonic_milliseconds() - started_ms >= options->max_wall_time) {
        return XAIR_ERR_RESOURCE_LIMIT;
    }
    return XAIR_OK;
}

static uint64_t max_u64(uint64_t lhs, uint64_t rhs) {
    return lhs > rhs ? lhs : rhs;
}

static uint64_t min_u64(uint64_t lhs, uint64_t rhs) {
    return lhs < rhs ? lhs : rhs;
}

static xair_status read_file(const char *path, uint8_t **out_bytes, size_t *out_size) {
    FILE *file;
    long file_size;
    uint8_t *bytes;
    size_t read_count;

    if (path == NULL || out_bytes == NULL || out_size == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    file = fopen(path, "rb");
    if (file == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return XAIR_ERR_BAD_ARG;
    }
    file_size = ftell(file);
    if (file_size < 0) {
        fclose(file);
        return XAIR_ERR_BAD_ARG;
    }
    if (fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return XAIR_ERR_BAD_ARG;
    }
    bytes = (uint8_t *)malloc((size_t)file_size == 0 ? 1u : (size_t)file_size);
    if (bytes == NULL) {
        fclose(file);
        return XAIR_ERR_OOM;
    }
    read_count = fread(bytes, 1, (size_t)file_size, file);
    fclose(file);
    if (read_count != (size_t)file_size) {
        free(bytes);
        return XAIR_ERR_BAD_ARG;
    }
    *out_bytes = bytes;
    *out_size = (size_t)file_size;
    return XAIR_OK;
}

static xair_status append_segment(
    xair_binary_view *view,
    const uint8_t *file_bytes,
    size_t file_size,
    uint64_t va,
    uint64_t mem_size,
    uint64_t file_offset,
    uint64_t segment_file_size,
    uint32_t perms,
    uint32_t section_id) {
    xair_binary_segment *next_segments;
    xair_binary_segment *segment;
    uint8_t *segment_bytes;
    size_t segment_size;

    if (mem_size == 0) {
        return XAIR_OK;
    }
    if (file_offset > (uint64_t)SIZE_MAX || segment_file_size > (uint64_t)SIZE_MAX) {
        return XAIR_ERR_RANGE;
    }
    segment_size = (size_t)segment_file_size;
    if (!range_ok(file_size, (size_t)file_offset, segment_size)) {
        return XAIR_ERR_RANGE;
    }
    if (view->segment_count == (size_t)UINT32_MAX || view->segment_count == SIZE_MAX) {
        return XAIR_ERR_RANGE;
    }
    next_segments = (xair_binary_segment *)realloc(
        view->segments,
        (view->segment_count + 1u) * sizeof(*view->segments));
    if (next_segments == NULL) {
        return XAIR_ERR_OOM;
    }
    view->segments = next_segments;
    segment_bytes = (uint8_t *)malloc(segment_size == 0 ? 1u : segment_size);
    if (segment_bytes == NULL) {
        return XAIR_ERR_OOM;
    }
    if (segment_size != 0) {
        memcpy(segment_bytes, file_bytes + (size_t)file_offset, segment_size);
    }
    segment = &view->segments[view->segment_count++];
    memset(segment, 0, sizeof(*segment));
    segment->va = va;
    segment->mem_size = mem_size;
    segment->file_size = segment_file_size;
    segment->file_offset = file_offset;
    segment->perms = perms;
    segment->section_id = section_id;
    segment->bytes = segment_bytes;
    return XAIR_OK;
}

static char *copy_symbol_name(const char *name) {
    size_t length;
    char *copy;
    if (name == NULL || name[0] == '\0') return NULL;
    length = strlen(name);
    copy = (char *)malloc(length + 1u);
    if (copy != NULL) memcpy(copy, name, length + 1u);
    return copy;
}

static char ascii_lower(char ch) {
    return ch >= 'A' && ch <= 'Z' ? (char)(ch - 'A' + 'a') : ch;
}

static int symbol_char_is_equal(char lhs, char rhs) {
    return ascii_lower(lhs) == ascii_lower(rhs);
}

static int symbol_name_has_prefix(const char *name, const char *prefix) {
    while (*prefix != '\0') {
        if (*name == '\0' || !symbol_char_is_equal(*name, *prefix)) {
            return 0;
        }
        ++name;
        ++prefix;
    }
    return 1;
}

static const char *symbol_name_core(const char *name) {
    if (name == NULL) {
        return "";
    }
    while (*name == '_' || *name == '?') {
        ++name;
    }
    if (symbol_name_has_prefix(name, "imp_")) {
        name += 4;
        while (*name == '_' || *name == '?') {
            ++name;
        }
    }
    return name;
}

static int symbol_core_equals(const char *name, const char *expected) {
    const char *core = symbol_name_core(name);

    while (*expected != '\0') {
        if (*core == '\0' || *core == '@' || *core == '$' || *core == '.' ||
            !symbol_char_is_equal(*core, *expected)) {
            return 0;
        }
        ++core;
        ++expected;
    }
    return *core == '\0' || *core == '@' || *core == '$' || *core == '.';
}

static int symbol_name_is_no_return(const char *name) {
    static const char *const names[] = {
        "abort",
        "exit",
        "_exit",
        "quick_exit",
        "__assert_fail",
        "__stack_chk_fail",
        "__cxa_throw",
        "longjmp",
        "siglongjmp",
        "ExitProcess",
        "TerminateProcess",
        "FatalExit",
        "RaiseException",
        "KeBugCheck",
        "KeBugCheckEx",
        "RtlRaiseException",
        "RtlFailFast",
        "panic"
    };
    size_t i;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        if (symbol_core_equals(name, names[i])) {
            return 1;
        }
    }
    return 0;
}

static const char *bounded_string(const uint8_t *bytes, size_t size, size_t offset) {
    size_t i;

    if (offset >= size) {
        return NULL;
    }
    for (i = offset; i < size; ++i) {
        if (bytes[i] == 0) {
            return (const char *)(bytes + offset);
        }
    }
    return NULL;
}

static const xair_binary_segment *find_segment_any(
    const xair_binary_view *view,
    uint64_t va) {
    size_t i;

    for (i = 0; i < view->segment_count; ++i) {
        const xair_binary_segment *segment = &view->segments[i];

        if (va >= segment->va && va - segment->va < segment->mem_size) {
            return segment;
        }
    }
    return NULL;
}

static int view_va_is_executable(const xair_binary_view *view, uint64_t va) {
    const xair_binary_segment *segment = find_segment_any(view, va);

    return segment != NULL && (segment->perms & XAIR_BINARY_PERM_EXEC) != 0;
}

static uint32_t section_for_va(const xair_binary_view *view, uint64_t va) {
    const xair_binary_segment *segment = find_segment_any(view, va);

    return segment == NULL ? UINT32_MAX : segment->section_id;
}

static xair_status append_symbol_details(
    xair_binary_view *view,
    uint64_t va,
    uint64_t size,
    uint32_t flags,
    const char *name,
    const char *library,
    uint32_t ordinal) {
    xair_binary_symbol *next;
    xair_binary_symbol *symbol;
    size_t i;

    if (symbol_name_is_no_return(name)) {
        flags |= XAIR_BINARY_SYMBOL_NO_RETURN;
    }
    if (va == 0 && (flags & XAIR_BINARY_SYMBOL_EXTERNAL) == 0) {
        return XAIR_OK;
    }
    for (i = 0; i < view->symbol_count; ++i) {
        symbol = &view->symbols[i];
        if (symbol->va == va && symbol->flags == flags) {
            symbol->size = max_u64(symbol->size, size);
            if (symbol->name == NULL && name != NULL) {
                symbol->name = copy_symbol_name(name);
                if (symbol->name == NULL) return XAIR_ERR_OOM;
            }
            if (symbol->library == NULL && library != NULL) {
                symbol->library = copy_symbol_name(library);
                if (symbol->library == NULL) return XAIR_ERR_OOM;
            }
            if (symbol->ordinal == 0) symbol->ordinal = ordinal;
            return XAIR_OK;
        }
    }
    if (view->symbol_count == SIZE_MAX || view->symbol_count == (size_t)UINT32_MAX) {
        return XAIR_ERR_RANGE;
    }
    next = (xair_binary_symbol *)realloc(
        view->symbols,
        (view->symbol_count + 1u) * sizeof(*view->symbols));
    if (next == NULL) {
        return XAIR_ERR_OOM;
    }
    view->symbols = next;
    symbol = &view->symbols[view->symbol_count++];
    memset(symbol, 0, sizeof(*symbol));
    symbol->va = va;
    symbol->size = size;
    symbol->flags = flags;
    symbol->section_id = section_for_va(view, va);
    symbol->name = copy_symbol_name(name);
    symbol->library = copy_symbol_name(library);
    symbol->ordinal = ordinal;
    if ((name != NULL && name[0] != '\0' && symbol->name == NULL) ||
        (library != NULL && library[0] != '\0' && symbol->library == NULL)) {
        free((void *)symbol->name);
        free((void *)symbol->library);
        view->symbol_count--;
        return XAIR_ERR_OOM;
    }
    return XAIR_OK;
}

static xair_status append_symbol(
    xair_binary_view *view,
    uint64_t va,
    uint64_t size,
    uint32_t flags,
    const char *name) {
    return append_symbol_details(view, va, size, flags, name, NULL, 0);
}

static uint32_t pe_section_perms(uint32_t characteristics) {
    uint32_t perms = 0;

    if ((characteristics & XAIR_PE_SCN_MEM_READ) != 0) {
        perms |= XAIR_BINARY_PERM_READ;
    }
    if ((characteristics & XAIR_PE_SCN_MEM_WRITE) != 0) {
        perms |= XAIR_BINARY_PERM_WRITE;
    }
    if ((characteristics & XAIR_PE_SCN_MEM_EXECUTE) != 0) {
        perms |= XAIR_BINARY_PERM_EXEC;
    }
    return perms;
}

static int pe_rva_to_file(
    const xair_pe_section_record *sections,
    size_t section_count,
    uint32_t rva,
    size_t *out_offset) {
    size_t i;

    for (i = 0; i < section_count; ++i) {
        const xair_pe_section_record *section = &sections[i];
        uint64_t span = max_u64(section->virtual_size, section->raw_size);

        if (span == 0) {
            continue;
        }
        if (rva >= section->virtual_address && (uint64_t)(rva - section->virtual_address) < span) {
            uint64_t file_offset = (uint64_t)section->raw_offset + (uint64_t)(rva - section->virtual_address);

            if (file_offset > (uint64_t)SIZE_MAX ||
                file_offset - section->raw_offset >= section->raw_size) {
                return 0;
            }
            *out_offset = (size_t)file_offset;
            return 1;
        }
    }
    return 0;
}

static xair_status parse_pe_exports(
    const uint8_t *bytes,
    size_t size,
    xair_binary_view *view,
    const xair_pe_section_record *sections,
    size_t section_count,
    uint32_t export_rva,
    uint32_t export_size) {
    size_t dir_off;
    uint32_t function_count;
    uint32_t name_count;
    uint32_t functions_rva;
    uint32_t names_rva;
    uint32_t ordinals_rva;
    size_t functions_off;
    size_t i;

    if (export_rva == 0 || export_size == 0 ||
        !pe_rva_to_file(sections, section_count, export_rva, &dir_off) ||
        !range_ok(size, dir_off, 40u)) {
        return XAIR_OK;
    }
    function_count = read_le32(bytes, dir_off + 20u);
    name_count = read_le32(bytes, dir_off + 24u);
    functions_rva = read_le32(bytes, dir_off + 28u);
    names_rva = read_le32(bytes, dir_off + 32u);
    ordinals_rva = read_le32(bytes, dir_off + 36u);
    if (function_count > 100000u ||
        !pe_rva_to_file(sections, section_count, functions_rva, &functions_off) ||
        !range_ok(size, functions_off, (size_t)function_count * 4u)) {
        return XAIR_OK;
    }
    for (i = 0; i < function_count; ++i) {
        uint32_t func_rva = read_le32(bytes, functions_off + i * 4u);
        uint64_t va = view->image_base + func_rva;
        const char *name = NULL;

        if (func_rva == 0 || (func_rva >= export_rva && func_rva - export_rva < export_size) ||
            !view_va_is_executable(view, va)) {
            continue;
        }
        if (name_count <= 100000u && names_rva != 0 && ordinals_rva != 0) {
            size_t names_off;
            size_t ordinals_off;
            size_t j;

            if (pe_rva_to_file(sections, section_count, names_rva, &names_off) &&
                pe_rva_to_file(sections, section_count, ordinals_rva, &ordinals_off) &&
                range_ok(size, names_off, (size_t)name_count * 4u) &&
                range_ok(size, ordinals_off, (size_t)name_count * 2u)) {
                for (j = 0; j < name_count; ++j) {
                    uint16_t ordinal = read_le16(bytes, ordinals_off + j * 2u);

                    if ((size_t)ordinal == i) {
                        uint32_t name_rva = read_le32(bytes, names_off + j * 4u);
                        size_t name_off;

                        if (pe_rva_to_file(sections, section_count, name_rva, &name_off)) {
                            name = bounded_string(bytes, size, name_off);
                        }
                        break;
                    }
                }
            }
        }
        {
            xair_status status = append_symbol(
                view,
                va,
                0,
                XAIR_BINARY_SYMBOL_FUNCTION | XAIR_BINARY_SYMBOL_EXPORT,
                name);

            if (status != XAIR_OK) {
                return status;
            }
        }
    }
    return XAIR_OK;
}

static xair_status parse_pe_pdata(
    const uint8_t *bytes,
    size_t size,
    xair_binary_view *view,
    const xair_pe_section_record *sections,
    size_t section_count,
    uint32_t pdata_rva,
    uint32_t pdata_size) {
    size_t pdata_off;
    size_t count;
    size_t i;

    if (view->arch != XAIR_ARCH_X86_64 || pdata_rva == 0 || pdata_size < 12u ||
        !pe_rva_to_file(sections, section_count, pdata_rva, &pdata_off)) {
        return XAIR_OK;
    }
    count = (size_t)min_u64((uint64_t)(pdata_size / 12u), UINT64_C(100000));
    if (!range_ok(size, pdata_off, count * 12u)) {
        return XAIR_OK;
    }
    for (i = 0; i < count; ++i) {
        uint32_t begin_rva = read_le32(bytes, pdata_off + i * 12u);
        uint32_t end_rva = read_le32(bytes, pdata_off + i * 12u + 4u);
        uint64_t begin = view->image_base + begin_rva;
        uint64_t func_size = end_rva > begin_rva ? (uint64_t)(end_rva - begin_rva) : 0;
        xair_status status;

        if (begin_rva == 0 || !view_va_is_executable(view, begin)) {
            continue;
        }
        status = append_symbol(
            view,
            begin,
            func_size,
            XAIR_BINARY_SYMBOL_FUNCTION | XAIR_BINARY_SYMBOL_UNWIND,
            ".pdata");
        if (status != XAIR_OK) {
            return status;
        }
    }
    return XAIR_OK;
}

static int read_uleb128(
    const uint8_t *bytes,
    size_t size,
    size_t *cursor,
    uint64_t *out_value) {
    uint64_t value = 0;
    unsigned shift = 0;

    while (*cursor < size && shift < 64u) {
        uint8_t byte = bytes[(*cursor)++];

        value |= ((uint64_t)(byte & 0x7fu)) << shift;
        if ((byte & 0x80u) == 0) {
            *out_value = value;
            return 1;
        }
        shift += 7u;
    }
    return 0;
}

static int read_sleb128(
    const uint8_t *bytes,
    size_t size,
    size_t *cursor,
    int64_t *out_value) {
    uint64_t value = 0;
    uint8_t byte = 0;
    unsigned shift = 0;

    while (*cursor < size && shift < 64u) {
        byte = bytes[(*cursor)++];
        value |= ((uint64_t)(byte & 0x7fu)) << shift;
        shift += 7u;
        if ((byte & 0x80u) == 0) {
            if (shift < 64u && (byte & 0x40u) != 0) {
                value |= UINT64_MAX << shift;
            }
            *out_value = (int64_t)value;
            return 1;
        }
    }
    return 0;
}

static int read_eh_encoded_value(
    const uint8_t *bytes,
    size_t size,
    size_t ptr_width,
    uint64_t hdr_va,
    size_t *cursor,
    uint8_t encoding,
    uint64_t *out_value) {
    uint8_t format = (uint8_t)(encoding & 0x0fu);
    uint8_t application = (uint8_t)(encoding & 0x70u);
    uint64_t field_va = hdr_va + (uint64_t)*cursor;
    uint64_t value = 0;
    int64_t signed_value = 0;
    int is_signed = 0;

    if (encoding == XAIR_DW_EH_PE_OMIT || (encoding & XAIR_DW_EH_PE_INDIRECT) != 0) {
        return 0;
    }
    switch (format) {
    case XAIR_DW_EH_PE_ABSPTR:
        if (ptr_width == 8u) {
            if (!range_ok(size, *cursor, 8u)) {
                return 0;
            }
            value = read_le64(bytes, *cursor);
            *cursor += 8u;
        } else {
            if (!range_ok(size, *cursor, 4u)) {
                return 0;
            }
            value = read_le32(bytes, *cursor);
            *cursor += 4u;
        }
        break;
    case XAIR_DW_EH_PE_ULEB128:
        if (!read_uleb128(bytes, size, cursor, &value)) {
            return 0;
        }
        break;
    case XAIR_DW_EH_PE_UDATA2:
        if (!range_ok(size, *cursor, 2u)) {
            return 0;
        }
        value = read_le16(bytes, *cursor);
        *cursor += 2u;
        break;
    case XAIR_DW_EH_PE_UDATA4:
        if (!range_ok(size, *cursor, 4u)) {
            return 0;
        }
        value = read_le32(bytes, *cursor);
        *cursor += 4u;
        break;
    case XAIR_DW_EH_PE_UDATA8:
        if (!range_ok(size, *cursor, 8u)) {
            return 0;
        }
        value = read_le64(bytes, *cursor);
        *cursor += 8u;
        break;
    case XAIR_DW_EH_PE_SLEB128:
        if (!read_sleb128(bytes, size, cursor, &signed_value)) {
            return 0;
        }
        is_signed = 1;
        break;
    case XAIR_DW_EH_PE_SDATA2:
        if (!range_ok(size, *cursor, 2u)) {
            return 0;
        }
        signed_value = (int16_t)read_le16(bytes, *cursor);
        *cursor += 2u;
        is_signed = 1;
        break;
    case XAIR_DW_EH_PE_SDATA4:
        if (!range_ok(size, *cursor, 4u)) {
            return 0;
        }
        signed_value = (int32_t)read_le32(bytes, *cursor);
        *cursor += 4u;
        is_signed = 1;
        break;
    case XAIR_DW_EH_PE_SDATA8:
        if (!range_ok(size, *cursor, 8u)) {
            return 0;
        }
        signed_value = (int64_t)read_le64(bytes, *cursor);
        *cursor += 8u;
        is_signed = 1;
        break;
    default:
        return 0;
    }

    if (is_signed) {
        value = (uint64_t)signed_value;
    }
    if (application == XAIR_DW_EH_PE_PCREL) {
        value += field_va;
    } else if (application == XAIR_DW_EH_PE_DATAREL) {
        value += hdr_va;
    } else if (application != 0) {
        return 0;
    }
    *out_value = value;
    return 1;
}

static xair_status parse_elf_eh_frame_hdr(
    const uint8_t *file_bytes,
    size_t file_size,
    xair_binary_view *view,
    size_t ptr_width,
    uint64_t hdr_va,
    uint64_t hdr_offset,
    uint64_t hdr_size) {
    const uint8_t *bytes;
    size_t size;
    size_t cursor = 4u;
    uint8_t eh_frame_ptr_enc;
    uint8_t fde_count_enc;
    uint8_t table_enc;
    uint64_t ignored;
    uint64_t count;
    size_t i;

    if (hdr_offset > (uint64_t)SIZE_MAX || hdr_size > (uint64_t)SIZE_MAX ||
        !range_ok(file_size, (size_t)hdr_offset, (size_t)hdr_size) ||
        hdr_size < 4u) {
        return XAIR_OK;
    }
    bytes = file_bytes + (size_t)hdr_offset;
    size = (size_t)hdr_size;
    if (bytes[0] != 1u) {
        return XAIR_OK;
    }
    eh_frame_ptr_enc = bytes[1];
    fde_count_enc = bytes[2];
    table_enc = bytes[3];
    if (eh_frame_ptr_enc != XAIR_DW_EH_PE_OMIT &&
        !read_eh_encoded_value(bytes, size, ptr_width, hdr_va, &cursor, eh_frame_ptr_enc, &ignored)) {
        return XAIR_OK;
    }
    if (fde_count_enc == XAIR_DW_EH_PE_OMIT ||
        !read_eh_encoded_value(bytes, size, ptr_width, hdr_va, &cursor, fde_count_enc, &count) ||
        count > UINT64_C(200000) ||
        table_enc == XAIR_DW_EH_PE_OMIT) {
        return XAIR_OK;
    }
    for (i = 0; i < (size_t)count; ++i) {
        uint64_t initial_location;
        xair_status status;

        if (!read_eh_encoded_value(bytes, size, ptr_width, hdr_va, &cursor, table_enc, &initial_location) ||
            !read_eh_encoded_value(bytes, size, ptr_width, hdr_va, &cursor, table_enc, &ignored)) {
            break;
        }
        if (!view_va_is_executable(view, initial_location)) {
            continue;
        }
        status = append_symbol(
            view,
            initial_location,
            0,
            XAIR_BINARY_SYMBOL_FUNCTION | XAIR_BINARY_SYMBOL_UNWIND,
            ".eh_frame_hdr");
        if (status != XAIR_OK) {
            return status;
        }
    }
    return XAIR_OK;
}

static xair_status parse_pe_imports(
    const uint8_t *bytes,
    size_t size,
    xair_binary_view *view,
    const xair_pe_section_record *sections,
    size_t section_count,
    uint32_t import_rva,
    uint32_t import_size) {
    size_t desc_off;
    size_t desc_i;
    size_t ptr_width = view->arch == XAIR_ARCH_X86_64 ? 8u : 4u;

    if (import_rva == 0 || import_size < 20u ||
        !pe_rva_to_file(sections, section_count, import_rva, &desc_off)) {
        return XAIR_OK;
    }
    for (desc_i = 0; desc_i < 4096u && range_ok(size, desc_off + desc_i * 20u, 20u); ++desc_i) {
        size_t off = desc_off + desc_i * 20u;
        uint32_t original_first_thunk = read_le32(bytes, off);
        uint32_t name_rva = read_le32(bytes, off + 12u);
        uint32_t first_thunk = read_le32(bytes, off + 16u);
        uint32_t lookup_rva = original_first_thunk != 0 ? original_first_thunk : first_thunk;
        const char *dll = NULL;
        size_t lookup_off;
        size_t thunk_i;

        if (original_first_thunk == 0 && name_rva == 0 && first_thunk == 0) {
            break;
        }
        if (name_rva != 0) {
            size_t dll_off;

            if (pe_rva_to_file(sections, section_count, name_rva, &dll_off)) {
                dll = bounded_string(bytes, size, dll_off);
                (void)dll;
            }
        }
        if (lookup_rva == 0 || first_thunk == 0 ||
            !pe_rva_to_file(sections, section_count, lookup_rva, &lookup_off)) {
            continue;
        }
        for (thunk_i = 0; thunk_i < 4096u && range_ok(size, lookup_off + thunk_i * ptr_width, ptr_width); ++thunk_i) {
            uint64_t thunk;
            uint64_t ordinal_mask;
            const char *name = NULL;
            uint32_t ordinal = 0;
            uint64_t thunk_va;
            xair_status status;

            if (ptr_width == 8u) {
                thunk = read_le64(bytes, lookup_off + thunk_i * ptr_width);
                ordinal_mask = UINT64_C(0x8000000000000000);
            } else {
                thunk = read_le32(bytes, lookup_off + thunk_i * ptr_width);
                ordinal_mask = UINT64_C(0x80000000);
            }
            if (thunk == 0) {
                break;
            }
            if ((thunk & ordinal_mask) == 0) {
                size_t hint_name_off;

                if (pe_rva_to_file(sections, section_count, (uint32_t)thunk, &hint_name_off) &&
                    range_ok(size, hint_name_off, 2u)) {
                    name = bounded_string(bytes, size, hint_name_off + 2u);
                }
            } else {
                ordinal = (uint32_t)(thunk & UINT64_C(0xffff));
            }
            thunk_va = view->image_base + first_thunk + thunk_i * ptr_width;
            status = append_symbol_details(
                view,
                thunk_va,
                ptr_width,
                XAIR_BINARY_SYMBOL_IMPORT | XAIR_BINARY_SYMBOL_EXTERNAL,
                name,
                dll,
                ordinal);
            if (status != XAIR_OK) {
                return status;
            }
        }
    }
    return XAIR_OK;
}

static xair_status parse_pe_tls_callbacks(
    const uint8_t *bytes,
    size_t size,
    xair_binary_view *view,
    const xair_pe_section_record *sections,
    size_t section_count,
    uint32_t tls_rva,
    uint32_t tls_size) {
    size_t tls_off;
    size_t ptr_width = view->arch == XAIR_ARCH_X86_64 ? 8u : 4u;
    uint64_t callbacks_va;
    size_t callbacks_off;
    size_t i;

    if (tls_rva == 0 || tls_size == 0 ||
        !pe_rva_to_file(sections, section_count, tls_rva, &tls_off)) {
        return XAIR_OK;
    }
    if (view->arch == XAIR_ARCH_X86_64) {
        if (!range_ok(size, tls_off, 32u)) {
            return XAIR_OK;
        }
        callbacks_va = read_le64(bytes, tls_off + 24u);
    } else {
        if (!range_ok(size, tls_off, 24u)) {
            return XAIR_OK;
        }
        callbacks_va = read_le32(bytes, tls_off + 12u);
    }
    if (callbacks_va < view->image_base ||
        !pe_rva_to_file(sections, section_count, (uint32_t)(callbacks_va - view->image_base), &callbacks_off)) {
        return XAIR_OK;
    }
    for (i = 0; i < 4096u && range_ok(size, callbacks_off + i * ptr_width, ptr_width); ++i) {
        uint64_t callback = ptr_width == 8u ?
            read_le64(bytes, callbacks_off + i * ptr_width) :
            read_le32(bytes, callbacks_off + i * ptr_width);
        xair_status status;

        if (callback == 0) {
            break;
        }
        if (!view_va_is_executable(view, callback)) {
            continue;
        }
        status = append_symbol(
            view,
            callback,
            0,
            XAIR_BINARY_SYMBOL_FUNCTION | XAIR_BINARY_SYMBOL_INIT,
            "tls_callback");
        if (status != XAIR_OK) {
            return status;
        }
    }
    return XAIR_OK;
}

static uint32_t elf_segment_perms(uint32_t flags) {
    uint32_t perms = 0;

    if ((flags & 4u) != 0) {
        perms |= XAIR_BINARY_PERM_READ;
    }
    if ((flags & 2u) != 0) {
        perms |= XAIR_BINARY_PERM_WRITE;
    }
    if ((flags & 1u) != 0) {
        perms |= XAIR_BINARY_PERM_EXEC;
    }
    return perms;
}

static xair_status parse_pe_view(
    const uint8_t *bytes,
    size_t size,
    xair_binary_view *out_view,
    const xair_analysis_options *options,
    uint64_t started_ms) {
    uint32_t pe_offset;
    uint16_t machine;
    uint16_t section_count;
    uint16_t optional_size;
    uint16_t magic;
    uint32_t entry_rva;
    uint64_t image_base;
    size_t coff_offset;
    size_t optional_offset;
    size_t section_offset;
    size_t i;
    size_t data_dir_offset;
    uint32_t export_rva = 0;
    uint32_t export_size = 0;
    uint32_t import_rva = 0;
    uint32_t import_size = 0;
    uint32_t exception_rva = 0;
    uint32_t exception_size = 0;
    uint32_t tls_rva = 0;
    uint32_t tls_size = 0;
    xair_pe_section_record *sections;
    xair_status status;

    status = loader_checkpoint(options, started_ms);
    if (status != XAIR_OK) return status;
    if (!range_ok(size, 0, 0x40u) || bytes[0] != 'M' || bytes[1] != 'Z') {
        return XAIR_ERR_UNSUPPORTED;
    }
    pe_offset = read_le32(bytes, 0x3cu);
    #if SIZE_MAX < UINT32_MAX
    if (pe_offset > (uint32_t)SIZE_MAX) {
        return XAIR_ERR_UNSUPPORTED;
    }
    #endif
    if (!range_ok(size, (size_t)pe_offset, 24u) || memcmp(bytes + (size_t)pe_offset, "PE\0\0", 4u) != 0) {
        return XAIR_ERR_UNSUPPORTED;
    }
    coff_offset = (size_t)pe_offset + 4u;
    machine = read_le16(bytes, coff_offset);
    section_count = read_le16(bytes, coff_offset + 2u);
    optional_size = read_le16(bytes, coff_offset + 16u);
    optional_offset = coff_offset + 20u;
    if (!range_ok(size, optional_offset, optional_size) || optional_size < 32u) {
        return XAIR_ERR_RANGE;
    }
    magic = read_le16(bytes, optional_offset);
    entry_rva = read_le32(bytes, optional_offset + 16u);
    if (machine == XAIR_PE_MACHINE_AMD64 && magic == 0x20bu) {
        out_view->arch = XAIR_ARCH_X86_64;
        image_base = read_le64(bytes, optional_offset + 24u);
    } else if (machine == XAIR_PE_MACHINE_I386 && magic == 0x10bu) {
        out_view->arch = XAIR_ARCH_X86_32;
        image_base = read_le32(bytes, optional_offset + 28u);
    } else {
        return XAIR_ERR_UNSUPPORTED;
    }
    out_view->format = XAIR_BINARY_FORMAT_PE;
    out_view->image_base = image_base;
    out_view->entry = image_base + entry_rva;
    section_offset = optional_offset + optional_size;
    if (!range_ok(size, section_offset, (size_t)section_count * 40u)) {
        return XAIR_ERR_RANGE;
    }
    sections = (xair_pe_section_record *)calloc(section_count == 0 ? 1u : section_count, sizeof(*sections));
    if (sections == NULL) {
        return XAIR_ERR_OOM;
    }
    for (i = 0; i < section_count; ++i) {
        size_t off = section_offset + i * 40u;
        uint32_t virtual_size = read_le32(bytes, off + 8u);
        uint32_t virtual_address = read_le32(bytes, off + 12u);
        uint32_t raw_size = read_le32(bytes, off + 16u);
        uint32_t raw_offset = read_le32(bytes, off + 20u);
        uint32_t characteristics = read_le32(bytes, off + 36u);

        status = loader_checkpoint(options, started_ms);
        if (status != XAIR_OK) { free(sections); return status; }
        memcpy(sections[i].name, bytes + off, 8u);
        sections[i].name[8] = '\0';
        sections[i].virtual_address = virtual_address;
        sections[i].virtual_size = virtual_size;
        sections[i].raw_offset = raw_offset;
        sections[i].raw_size = raw_size;
        sections[i].characteristics = characteristics;
        status = append_segment(
            out_view,
            bytes,
            size,
            image_base + virtual_address,
            max_u64(virtual_size, raw_size),
            raw_offset,
            raw_size,
            pe_section_perms(characteristics),
            (uint32_t)i);
        if (status != XAIR_OK) {
            free(sections);
            return status;
        }
    }
    if (out_view->segment_count == 0) {
        free(sections);
        return XAIR_ERR_RANGE;
    }
    data_dir_offset = optional_offset + (magic == 0x20bu ? 112u : 96u);
    if (optional_size >= (data_dir_offset - optional_offset) + 16u * 8u &&
        range_ok(size, data_dir_offset, 16u * 8u)) {
        export_rva = read_le32(bytes, data_dir_offset);
        export_size = read_le32(bytes, data_dir_offset + 4u);
        import_rva = read_le32(bytes, data_dir_offset + 8u);
        import_size = read_le32(bytes, data_dir_offset + 12u);
        exception_rva = read_le32(bytes, data_dir_offset + 24u);
        exception_size = read_le32(bytes, data_dir_offset + 28u);
        tls_rva = read_le32(bytes, data_dir_offset + 72u);
        tls_size = read_le32(bytes, data_dir_offset + 76u);
    }
    status = parse_pe_exports(bytes, size, out_view, sections, section_count, export_rva, export_size);
    if (status == XAIR_OK) {
        status = loader_checkpoint(options, started_ms);
    }
    if (status == XAIR_OK) {
        status = parse_pe_pdata(bytes, size, out_view, sections, section_count, exception_rva, exception_size);
    }
    if (status == XAIR_OK) {
        status = loader_checkpoint(options, started_ms);
    }
    if (status == XAIR_OK) {
        status = parse_pe_imports(bytes, size, out_view, sections, section_count, import_rva, import_size);
    }
    if (status == XAIR_OK) {
        status = loader_checkpoint(options, started_ms);
    }
    if (status == XAIR_OK) {
        status = parse_pe_tls_callbacks(bytes, size, out_view, sections, section_count, tls_rva, tls_size);
    }
    free(sections);
    return status;
}

static xair_status read_view_pointer(
    const xair_binary_view *view,
    uint64_t va,
    size_t ptr_width,
    uint64_t *out_value) {
    uint8_t data[8];
    xair_status status;

    if (ptr_width != 4u && ptr_width != 8u) {
        return XAIR_ERR_BAD_ARG;
    }
    status = xair_binary_view_read(view, va, data, ptr_width);
    if (status != XAIR_OK) {
        return status;
    }
    *out_value = ptr_width == 8u ? read_le64(data, 0) : (uint64_t)read_le32(data, 0);
    return XAIR_OK;
}

static xair_status append_elf_dynamic_function(
    xair_binary_view *view,
    uint64_t target,
    const char *name) {
    if (target == 0 || !view_va_is_executable(view, target)) {
        return XAIR_OK;
    }
    return append_symbol(
        view,
        target,
        0,
        XAIR_BINARY_SYMBOL_FUNCTION | XAIR_BINARY_SYMBOL_INIT | XAIR_BINARY_SYMBOL_DYNAMIC,
        name);
}

static xair_status append_elf_dynamic_array(
    xair_binary_view *view,
    uint64_t array_va,
    uint64_t array_size,
    size_t ptr_width,
    const char *name) {
    uint64_t count;
    uint64_t i;

    if (array_va == 0 || array_size == 0 || ptr_width == 0 || array_size / ptr_width > UINT64_C(100000)) {
        return XAIR_OK;
    }
    count = array_size / ptr_width;
    for (i = 0; i < count; ++i) {
        uint64_t entry_va;
        uint64_t target;
        xair_status status;

        if (i > (UINT64_MAX - array_va) / ptr_width) {
            return XAIR_ERR_RANGE;
        }
        entry_va = array_va + i * ptr_width;
        status = read_view_pointer(view, entry_va, ptr_width, &target);
        if (status != XAIR_OK) {
            continue;
        }
        status = append_elf_dynamic_function(view, target, name);
        if (status != XAIR_OK) {
            return status;
        }
    }
    return XAIR_OK;
}

static xair_status parse_elf_dynamic(
    const uint8_t *bytes,
    size_t size,
    xair_binary_view *view,
    uint64_t dynamic_offset,
    uint64_t dynamic_size,
    size_t ptr_width) {
    uint64_t init = 0;
    uint64_t fini = 0;
    uint64_t init_array = 0;
    uint64_t init_array_size = 0;
    uint64_t fini_array = 0;
    uint64_t fini_array_size = 0;
    uint64_t preinit_array = 0;
    uint64_t preinit_array_size = 0;
    size_t entsize = ptr_width == 8u ? 16u : 8u;
    size_t count;
    size_t i;
    xair_status status;

    if ((ptr_width != 4u && ptr_width != 8u) ||
        dynamic_offset > (uint64_t)SIZE_MAX ||
        dynamic_size > (uint64_t)SIZE_MAX ||
        !range_ok(size, (size_t)dynamic_offset, (size_t)dynamic_size) ||
        dynamic_size / entsize > UINT64_C(100000)) {
        return XAIR_OK;
    }
    count = (size_t)(dynamic_size / entsize);
    for (i = 0; i < count; ++i) {
        size_t off = (size_t)dynamic_offset + i * entsize;
        uint64_t tag;
        uint64_t value;

        if (ptr_width == 8u) {
            tag = read_le64(bytes, off);
            value = read_le64(bytes, off + 8u);
        } else {
            tag = read_le32(bytes, off);
            value = read_le32(bytes, off + 4u);
        }
        if (tag == XAIR_ELF_DT_NULL) {
            break;
        }
        switch (tag) {
        case XAIR_ELF_DT_INIT:
            init = value;
            break;
        case XAIR_ELF_DT_FINI:
            fini = value;
            break;
        case XAIR_ELF_DT_INIT_ARRAY:
            init_array = value;
            break;
        case XAIR_ELF_DT_FINI_ARRAY:
            fini_array = value;
            break;
        case XAIR_ELF_DT_INIT_ARRAYSZ:
            init_array_size = value;
            break;
        case XAIR_ELF_DT_FINI_ARRAYSZ:
            fini_array_size = value;
            break;
        case XAIR_ELF_DT_PREINIT_ARRAY:
            preinit_array = value;
            break;
        case XAIR_ELF_DT_PREINIT_ARRAYSZ:
            preinit_array_size = value;
            break;
        default:
            break;
        }
    }
    status = append_elf_dynamic_function(view, init, "DT_INIT");
    if (status == XAIR_OK) {
        status = append_elf_dynamic_function(view, fini, "DT_FINI");
    }
    if (status == XAIR_OK) {
        status = append_elf_dynamic_array(view, preinit_array, preinit_array_size, ptr_width, "DT_PREINIT_ARRAY");
    }
    if (status == XAIR_OK) {
        status = append_elf_dynamic_array(view, init_array, init_array_size, ptr_width, "DT_INIT_ARRAY");
    }
    if (status == XAIR_OK) {
        status = append_elf_dynamic_array(view, fini_array, fini_array_size, ptr_width, "DT_FINI_ARRAY");
    }
    return status;
}

static xair_status parse_elf_symbols(
    const uint8_t *bytes,
    size_t size,
    xair_binary_view *view,
    const xair_elf_section_record *sections,
    size_t section_count,
    size_t sym_index,
    size_t ptr_width) {
    const xair_elf_section_record *symtab = &sections[sym_index];
    const xair_elf_section_record *strtab;
    size_t entsize = (size_t)symtab->entry_size;
    size_t count;
    size_t i;

    if (symtab->link >= section_count || symtab->offset > (uint64_t)SIZE_MAX ||
        symtab->size > (uint64_t)SIZE_MAX) {
        return XAIR_OK;
    }
    strtab = &sections[symtab->link];
    if (strtab->offset > (uint64_t)SIZE_MAX || strtab->size > (uint64_t)SIZE_MAX ||
        !range_ok(size, (size_t)strtab->offset, (size_t)strtab->size)) {
        return XAIR_OK;
    }
    if (entsize == 0) {
        entsize = ptr_width == 8u ? 24u : 16u;
    }
    if (entsize == 0 || symtab->size / entsize > 200000u ||
        !range_ok(size, (size_t)symtab->offset, (size_t)symtab->size)) {
        return XAIR_OK;
    }
    count = (size_t)(symtab->size / entsize);
    for (i = 0; i < count; ++i) {
        size_t off = (size_t)symtab->offset + i * entsize;
        uint32_t name_off;
        uint8_t info;
        uint16_t shndx;
        uint64_t value;
        uint64_t sym_size;
        uint8_t type;
        uint8_t bind;
        const char *name = NULL;
        uint32_t flags = XAIR_BINARY_SYMBOL_FUNCTION;
        xair_status status;

        if (ptr_width == 8u) {
            if (!range_ok(size, off, 24u)) {
                break;
            }
            name_off = read_le32(bytes, off);
            info = bytes[off + 4u];
            shndx = read_le16(bytes, off + 6u);
            value = read_le64(bytes, off + 8u);
            sym_size = read_le64(bytes, off + 16u);
        } else {
            if (!range_ok(size, off, 16u)) {
                break;
            }
            name_off = read_le32(bytes, off);
            value = read_le32(bytes, off + 4u);
            sym_size = read_le32(bytes, off + 8u);
            info = bytes[off + 12u];
            shndx = read_le16(bytes, off + 14u);
        }
        type = (uint8_t)(info & 0x0fu);
        bind = (uint8_t)(info >> 4u);
        if (type != 2u || shndx == 0 || value == 0 || !view_va_is_executable(view, value)) {
            continue;
        }
        if ((uint64_t)name_off < strtab->size) {
            name = bounded_string(bytes, size, (size_t)strtab->offset + (size_t)name_off);
        }
        if (symtab->type == 11u) {
            flags |= XAIR_BINARY_SYMBOL_DYNAMIC;
        }
        if (bind == 1u || bind == 2u) {
            flags |= XAIR_BINARY_SYMBOL_EXPORT;
        }
        status = append_symbol(view, value, sym_size, flags, name);
        if (status != XAIR_OK) {
            return status;
        }
    }
    return XAIR_OK;
}

static xair_status parse_elf_init_array(
    const uint8_t *bytes,
    size_t size,
    xair_binary_view *view,
    const xair_elf_section_record *section,
    size_t ptr_width,
    const char *name) {
    size_t count;
    size_t i;

    if (section->offset > (uint64_t)SIZE_MAX || section->size > (uint64_t)SIZE_MAX ||
        ptr_width == 0 || section->size / ptr_width > 100000u ||
        !range_ok(size, (size_t)section->offset, (size_t)section->size)) {
        return XAIR_OK;
    }
    count = (size_t)(section->size / ptr_width);
    for (i = 0; i < count; ++i) {
        size_t off = (size_t)section->offset + i * ptr_width;
        uint64_t target = ptr_width == 8u ? read_le64(bytes, off) : read_le32(bytes, off);
        xair_status status;

        if (target == 0 || !view_va_is_executable(view, target)) {
            continue;
        }
        status = append_symbol(
            view,
            target,
            0,
            XAIR_BINARY_SYMBOL_FUNCTION | XAIR_BINARY_SYMBOL_INIT,
            name);
        if (status != XAIR_OK) {
            return status;
        }
    }
    return XAIR_OK;
}

static const char *elf_symbol_name_for_index(
    const uint8_t *bytes,
    size_t size,
    const xair_elf_section_record *sections,
    size_t section_count,
    size_t sym_index,
    uint64_t symbol_index,
    size_t ptr_width,
    uint16_t *out_shndx) {
    const xair_elf_section_record *symtab;
    const xair_elf_section_record *strtab;
    size_t entsize;
    size_t symbol_i;
    size_t off;
    uint32_t name_off;

    if (sym_index >= section_count || out_shndx == NULL ||
        symbol_index > (uint64_t)SIZE_MAX) {
        return NULL;
    }
    symtab = &sections[sym_index];
    if (symtab->link >= section_count || symtab->offset > (uint64_t)SIZE_MAX ||
        symtab->size > (uint64_t)SIZE_MAX) {
        return NULL;
    }
    strtab = &sections[symtab->link];
    if (strtab->offset > (uint64_t)SIZE_MAX || strtab->size > (uint64_t)SIZE_MAX ||
        !range_ok(size, (size_t)strtab->offset, (size_t)strtab->size)) {
        return NULL;
    }
    entsize = (size_t)symtab->entry_size;
    if (entsize == 0) {
        entsize = ptr_width == 8u ? 24u : 16u;
    }
    symbol_i = (size_t)symbol_index;
    if (entsize == 0 || symbol_i > (size_t)UINT32_MAX ||
        symbol_i > (size_t)SIZE_MAX / entsize ||
        symtab->offset > (uint64_t)SIZE_MAX ||
        !range_ok(size, (size_t)symtab->offset, (size_t)symtab->size)) {
        return NULL;
    }
    off = (size_t)symtab->offset + symbol_i * entsize;
    if (ptr_width == 8u) {
        if (!range_ok(size, off, 24u)) {
            return NULL;
        }
        name_off = read_le32(bytes, off);
        *out_shndx = read_le16(bytes, off + 6u);
    } else {
        if (!range_ok(size, off, 16u)) {
            return NULL;
        }
        name_off = read_le32(bytes, off);
        *out_shndx = read_le16(bytes, off + 14u);
    }
    if ((uint64_t)name_off >= strtab->size) {
        return NULL;
    }
    return bounded_string(bytes, size, (size_t)strtab->offset + (size_t)name_off);
}

static xair_status parse_elf_import_relocations(
    const uint8_t *bytes,
    size_t size,
    xair_binary_view *view,
    const xair_elf_section_record *sections,
    size_t section_count,
    size_t reloc_index,
    size_t ptr_width) {
    const xair_elf_section_record *reltab = &sections[reloc_index];
    size_t entsize = (size_t)reltab->entry_size;
    size_t count;
    size_t i;

    if (reltab->link >= section_count || reltab->offset > (uint64_t)SIZE_MAX ||
        reltab->size > (uint64_t)SIZE_MAX ||
        !range_ok(size, (size_t)reltab->offset, (size_t)reltab->size)) {
        return XAIR_OK;
    }
    if (entsize == 0) {
        if (ptr_width == 8u) {
            entsize = reltab->type == 4u ? 24u : 16u;
        } else {
            entsize = reltab->type == 4u ? 12u : 8u;
        }
    }
    if (entsize == 0 || reltab->size / entsize > 200000u) {
        return XAIR_OK;
    }
    count = (size_t)(reltab->size / entsize);
    for (i = 0; i < count; ++i) {
        size_t off = (size_t)reltab->offset + i * entsize;
        uint64_t reloc_va;
        uint64_t info;
        uint64_t symbol_index;
        uint16_t shndx = 0;
        const char *name;
        xair_status status;

        if (ptr_width == 8u) {
            size_t need = reltab->type == 4u ? 24u : 16u;

            if (!range_ok(size, off, need)) {
                break;
            }
            reloc_va = read_le64(bytes, off);
            info = read_le64(bytes, off + 8u);
            symbol_index = info >> 32u;
        } else {
            size_t need = reltab->type == 4u ? 12u : 8u;

            if (!range_ok(size, off, need)) {
                break;
            }
            reloc_va = read_le32(bytes, off);
            info = read_le32(bytes, off + 4u);
            symbol_index = info >> 8u;
        }
        if (reloc_va == 0 || symbol_index == 0) {
            continue;
        }
        name = elf_symbol_name_for_index(
            bytes,
            size,
            sections,
            section_count,
            reltab->link,
            symbol_index,
            ptr_width,
            &shndx);
        if (name == NULL || name[0] == '\0' || shndx != 0) {
            continue;
        }
        status = append_symbol(
            view,
            reloc_va,
            ptr_width,
            XAIR_BINARY_SYMBOL_IMPORT | XAIR_BINARY_SYMBOL_EXTERNAL,
            name);
        if (status != XAIR_OK) {
            return status;
        }
    }
    return XAIR_OK;
}

static xair_status parse_elf_metadata(
    const uint8_t *bytes,
    size_t size,
    xair_binary_view *view,
    const xair_elf_section_record *sections,
    size_t section_count,
    size_t ptr_width,
    const xair_analysis_options *options,
    uint64_t started_ms) {
    size_t i;

    for (i = 0; i < section_count; ++i) {
        xair_status status = loader_checkpoint(options, started_ms);
        if (status != XAIR_OK) return status;

        if (sections[i].type == 2u || sections[i].type == 11u) {
            status = parse_elf_symbols(bytes, size, view, sections, section_count, i, ptr_width);
        } else if (sections[i].type == 4u || sections[i].type == 9u) {
            status = parse_elf_import_relocations(bytes, size, view, sections, section_count, i, ptr_width);
        } else if (sections[i].type == 14u) {
            status = parse_elf_init_array(bytes, size, view, &sections[i], ptr_width, ".init_array");
        } else if (sections[i].type == 15u) {
            status = parse_elf_init_array(bytes, size, view, &sections[i], ptr_width, ".fini_array");
        } else if (sections[i].type == 16u) {
            status = parse_elf_init_array(bytes, size, view, &sections[i], ptr_width, ".preinit_array");
        }
        if (status != XAIR_OK) {
            return status;
        }
    }
    return XAIR_OK;
}

static xair_status parse_elf64_view(
    const uint8_t *bytes,
    size_t size,
    xair_binary_view *out_view,
    const xair_analysis_options *options,
    uint64_t started_ms) {
    uint16_t machine;
    uint64_t entry;
    uint64_t phoff;
    uint64_t shoff;
    uint16_t phentsize;
    uint16_t phnum;
    uint16_t shentsize;
    uint16_t shnum;
    size_t i;
    xair_elf_section_record *sections = NULL;
    xair_status status;

    status = loader_checkpoint(options, started_ms);
    if (status != XAIR_OK) return status;
    if (!range_ok(size, 0, 64u)) {
        return XAIR_ERR_RANGE;
    }
    machine = read_le16(bytes, 18u);
    if (machine != XAIR_ELF_MACHINE_X86_64) {
        return XAIR_ERR_UNSUPPORTED;
    }
    entry = read_le64(bytes, 24u);
    phoff = read_le64(bytes, 32u);
    shoff = read_le64(bytes, 40u);
    phentsize = read_le16(bytes, 54u);
    phnum = read_le16(bytes, 56u);
    shentsize = read_le16(bytes, 58u);
    shnum = read_le16(bytes, 60u);
    if (phoff > (uint64_t)SIZE_MAX || phentsize < 56u ||
        (size_t)phnum > SIZE_MAX / (size_t)phentsize ||
        !range_ok(size, (size_t)phoff, (size_t)phentsize * (size_t)phnum)) {
        return XAIR_ERR_RANGE;
    }
    out_view->format = XAIR_BINARY_FORMAT_ELF;
    out_view->arch = XAIR_ARCH_X86_64;
    out_view->entry = entry;
    out_view->image_base = 0;
    for (i = 0; i < phnum; ++i) {
        size_t off = (size_t)phoff + i * (size_t)phentsize;
        uint32_t type = read_le32(bytes, off);
        uint32_t flags = read_le32(bytes, off + 4u);
        uint64_t file_offset = read_le64(bytes, off + 8u);
        uint64_t vaddr = read_le64(bytes, off + 16u);
        uint64_t filesz = read_le64(bytes, off + 32u);
        uint64_t memsz = read_le64(bytes, off + 40u);

        status = loader_checkpoint(options, started_ms);
        if (status != XAIR_OK) return status;
        if (type == XAIR_ELF_PT_LOAD) {
            status = append_segment(
                out_view,
                bytes,
                size,
                vaddr,
                memsz,
                file_offset,
                filesz,
                elf_segment_perms(flags),
                (uint32_t)i);
            if (status != XAIR_OK) {
                return status;
            }
        }
    }
    if (out_view->segment_count == 0) {
        return XAIR_ERR_RANGE;
    }
    for (i = 0; i < phnum; ++i) {
        size_t off = (size_t)phoff + i * (size_t)phentsize;
        uint32_t type = read_le32(bytes, off);

        status = loader_checkpoint(options, started_ms);
        if (status != XAIR_OK) return status;
        if (type == XAIR_ELF_PT_GNU_EH_FRAME) {
            uint64_t file_offset = read_le64(bytes, off + 8u);
            uint64_t vaddr = read_le64(bytes, off + 16u);
            uint64_t filesz = read_le64(bytes, off + 32u);

            status = parse_elf_eh_frame_hdr(bytes, size, out_view, 8u, vaddr, file_offset, filesz);
            if (status != XAIR_OK) {
                return status;
            }
        } else if (type == XAIR_ELF_PT_DYNAMIC) {
            uint64_t file_offset = read_le64(bytes, off + 8u);
            uint64_t filesz = read_le64(bytes, off + 32u);

            status = parse_elf_dynamic(bytes, size, out_view, file_offset, filesz, 8u);
            if (status != XAIR_OK) {
                return status;
            }
        }
    }
    if (shoff <= (uint64_t)SIZE_MAX && shentsize >= 64u && shnum != 0 &&
        (size_t)shnum <= SIZE_MAX / (size_t)shentsize &&
        range_ok(size, (size_t)shoff, (size_t)shentsize * (size_t)shnum)) {
        sections = (xair_elf_section_record *)calloc(shnum, sizeof(*sections));
        if (sections == NULL) {
            return XAIR_ERR_OOM;
        }
        for (i = 0; i < shnum; ++i) {
            size_t off = (size_t)shoff + i * (size_t)shentsize;

            status = loader_checkpoint(options, started_ms);
            if (status != XAIR_OK) { free(sections); return status; }
            sections[i].type = read_le32(bytes, off + 4u);
            sections[i].address = read_le64(bytes, off + 16u);
            sections[i].offset = read_le64(bytes, off + 24u);
            sections[i].size = read_le64(bytes, off + 32u);
            sections[i].link = read_le32(bytes, off + 40u);
            sections[i].entry_size = read_le64(bytes, off + 56u);
        }
        status = parse_elf_metadata(bytes, size, out_view, sections, shnum, 8u, options, started_ms);
        free(sections);
        if (status != XAIR_OK) {
            return status;
        }
    }
    return XAIR_OK;
}

static xair_status parse_elf32_view(
    const uint8_t *bytes,
    size_t size,
    xair_binary_view *out_view,
    const xair_analysis_options *options,
    uint64_t started_ms) {
    uint16_t machine;
    uint32_t entry;
    uint32_t phoff;
    uint32_t shoff;
    uint16_t phentsize;
    uint16_t phnum;
    uint16_t shentsize;
    uint16_t shnum;
    size_t i;
    xair_elf_section_record *sections = NULL;
    xair_status status;

    status = loader_checkpoint(options, started_ms);
    if (status != XAIR_OK) return status;
    if (!range_ok(size, 0, 52u)) {
        return XAIR_ERR_RANGE;
    }
    machine = read_le16(bytes, 18u);
    if (machine != XAIR_ELF_MACHINE_386) {
        return XAIR_ERR_UNSUPPORTED;
    }
    entry = read_le32(bytes, 24u);
    phoff = read_le32(bytes, 28u);
    shoff = read_le32(bytes, 32u);
    phentsize = read_le16(bytes, 42u);
    phnum = read_le16(bytes, 44u);
    shentsize = read_le16(bytes, 46u);
    shnum = read_le16(bytes, 48u);
    if (phentsize < 32u || (size_t)phnum > SIZE_MAX / (size_t)phentsize ||
        !range_ok(size, phoff, (size_t)phentsize * (size_t)phnum)) {
        return XAIR_ERR_RANGE;
    }
    out_view->format = XAIR_BINARY_FORMAT_ELF;
    out_view->arch = XAIR_ARCH_X86_32;
    out_view->entry = entry;
    out_view->image_base = 0;
    for (i = 0; i < phnum; ++i) {
        size_t off = (size_t)phoff + i * (size_t)phentsize;
        uint32_t type = read_le32(bytes, off);
        uint32_t file_offset = read_le32(bytes, off + 4u);
        uint32_t vaddr = read_le32(bytes, off + 8u);
        uint32_t filesz = read_le32(bytes, off + 16u);
        uint32_t memsz = read_le32(bytes, off + 20u);
        uint32_t flags = read_le32(bytes, off + 24u);

        status = loader_checkpoint(options, started_ms);
        if (status != XAIR_OK) return status;
        if (type == XAIR_ELF_PT_LOAD) {
            status = append_segment(
                out_view,
                bytes,
                size,
                vaddr,
                memsz,
                file_offset,
                filesz,
                elf_segment_perms(flags),
                (uint32_t)i);
            if (status != XAIR_OK) {
                return status;
            }
        }
    }
    if (out_view->segment_count == 0) {
        return XAIR_ERR_RANGE;
    }
    for (i = 0; i < phnum; ++i) {
        size_t off = (size_t)phoff + i * (size_t)phentsize;
        uint32_t type = read_le32(bytes, off);

        status = loader_checkpoint(options, started_ms);
        if (status != XAIR_OK) return status;
        if (type == XAIR_ELF_PT_GNU_EH_FRAME) {
            uint32_t file_offset = read_le32(bytes, off + 4u);
            uint32_t vaddr = read_le32(bytes, off + 8u);
            uint32_t filesz = read_le32(bytes, off + 16u);

            status = parse_elf_eh_frame_hdr(bytes, size, out_view, 4u, vaddr, file_offset, filesz);
            if (status != XAIR_OK) {
                return status;
            }
        } else if (type == XAIR_ELF_PT_DYNAMIC) {
            uint32_t file_offset = read_le32(bytes, off + 4u);
            uint32_t filesz = read_le32(bytes, off + 16u);

            status = parse_elf_dynamic(bytes, size, out_view, file_offset, filesz, 4u);
            if (status != XAIR_OK) {
                return status;
            }
        }
    }
    if (shentsize >= 40u && shnum != 0 &&
        (size_t)shnum <= SIZE_MAX / (size_t)shentsize &&
        range_ok(size, shoff, (size_t)shentsize * (size_t)shnum)) {
        sections = (xair_elf_section_record *)calloc(shnum, sizeof(*sections));
        if (sections == NULL) {
            return XAIR_ERR_OOM;
        }
        for (i = 0; i < shnum; ++i) {
            size_t off = (size_t)shoff + i * (size_t)shentsize;

            status = loader_checkpoint(options, started_ms);
            if (status != XAIR_OK) { free(sections); return status; }
            sections[i].type = read_le32(bytes, off + 4u);
            sections[i].address = read_le32(bytes, off + 12u);
            sections[i].offset = read_le32(bytes, off + 16u);
            sections[i].size = read_le32(bytes, off + 20u);
            sections[i].link = read_le32(bytes, off + 24u);
            sections[i].entry_size = read_le32(bytes, off + 36u);
        }
        status = parse_elf_metadata(bytes, size, out_view, sections, shnum, 4u, options, started_ms);
        free(sections);
        if (status != XAIR_OK) {
            return status;
        }
    }
    return XAIR_OK;
}

static xair_status parse_elf_view(
    const uint8_t *bytes,
    size_t size,
    xair_binary_view *out_view,
    const xair_analysis_options *options,
    uint64_t started_ms) {
    if (!range_ok(size, 0, 16u) || bytes[0] != 0x7fu || bytes[1] != 'E' ||
        bytes[2] != 'L' || bytes[3] != 'F' || bytes[5] != 1u) {
        return XAIR_ERR_UNSUPPORTED;
    }
    if (bytes[4] == 1u) {
        return parse_elf32_view(bytes, size, out_view, options, started_ms);
    }
    if (bytes[4] == 2u) {
        return parse_elf64_view(bytes, size, out_view, options, started_ms);
    }
    return XAIR_ERR_UNSUPPORTED;
}

const char *xair_binary_format_name(xair_binary_format format) {
    switch (format) {
    case XAIR_BINARY_FORMAT_ELF:
        return "elf";
    case XAIR_BINARY_FORMAT_PE:
        return "pe";
    default:
        return "unknown";
    }
}

xair_status xair_binary_view_load_path(const char *path, xair_binary_view *out_view) {
    xair_binary_load_options options;
    xair_binary_load_options_init(&options);
    return xair_binary_view_load_path_ex(path, &options, out_view, NULL, NULL);
}

void xair_binary_load_options_init(xair_binary_load_options *options) {
    if (options != NULL) {
        memset(options, 0, sizeof(*options));
        xair_analysis_options_init(&options->analysis);
    }
}

xair_status xair_binary_view_load_path_ex(
    const char *path,
    const xair_binary_load_options *options,
    xair_binary_view *out_view,
    xair_analysis_result *result,
    xair_diagnostic *diagnostic) {
    uint8_t *file_bytes = NULL;
    size_t file_size = 0;
    xair_status status;
    uint64_t started = xair_monotonic_milliseconds();
    xair_binary_load_options defaults;
    const xair_analysis_options *limits;

    if (path == NULL || out_view == NULL) {
        xair_diagnostic_set(diagnostic, XAIR_ERR_BAD_ARG, XAIR_STAGE_INPUT, 0, 0,
            XAIR_INVALID_ID, XAIR_INVALID_ID, "loader requires a path and output view");
        return XAIR_ERR_BAD_ARG;
    }
    if (options == NULL) {
        xair_binary_load_options_init(&defaults);
        options = &defaults;
    }
    limits = &options->analysis;
    if (result != NULL) {
        memset(result, 0, sizeof(*result));
        result->state = XAIR_ANALYSIS_FAILED;
    }
    xair_diagnostic_init(diagnostic);
    if (xair_cancel_token_requested(limits->cancel_token)) {
        if (result != NULL) { result->state = XAIR_ANALYSIS_CANCELED; result->reason = XAIR_ERR_CANCELED; }
        xair_diagnostic_set(diagnostic, XAIR_ERR_CANCELED, XAIR_STAGE_LOADER, 0, 0,
            XAIR_INVALID_ID, XAIR_INVALID_ID, "binary loading canceled before parsing");
        return XAIR_ERR_CANCELED;
    }
    memset(out_view, 0, sizeof(*out_view));
    out_view->format = XAIR_BINARY_FORMAT_UNKNOWN;
    status = read_file(path, &file_bytes, &file_size);
    if (status != XAIR_OK) {
        xair_diagnostic_set(diagnostic, status, XAIR_STAGE_INPUT, 0, 0,
            XAIR_INVALID_ID, XAIR_INVALID_ID, "unable to read binary input");
        return status;
    }
    if ((limits->max_bytes != 0 && file_size > limits->max_bytes) ||
        (limits->max_memory != 0 && file_size > limits->max_memory)) {
        free(file_bytes);
        if (result != NULL) { result->state = XAIR_ANALYSIS_LIMITED; result->reason = XAIR_ERR_RESOURCE_LIMIT; }
        xair_diagnostic_set(diagnostic, XAIR_ERR_RESOURCE_LIMIT, XAIR_STAGE_LOADER, 0, 0,
            XAIR_INVALID_ID, XAIR_INVALID_ID, "binary byte or memory budget exceeded");
        return XAIR_ERR_RESOURCE_LIMIT;
    }
    if (limits->progress_callback != NULL) limits->progress_callback(XAIR_STAGE_LOADER, 0, file_size, limits->progress_user);
    status = parse_elf_view(file_bytes, file_size, out_view, limits, started);
    if (status == XAIR_ERR_UNSUPPORTED) {
        status = parse_pe_view(file_bytes, file_size, out_view, limits, started);
    }
    free(file_bytes);
    if (status == XAIR_OK && ((limits->max_segments != 0 && out_view->segment_count > limits->max_segments) ||
        (limits->max_symbols != 0 && out_view->symbol_count > limits->max_symbols))) {
        status = XAIR_ERR_RESOURCE_LIMIT;
    }
    if (status == XAIR_OK && xair_cancel_token_requested(limits->cancel_token)) status = XAIR_ERR_CANCELED;
    if (status == XAIR_OK && limits->max_wall_time != 0 &&
        xair_monotonic_milliseconds() - started >= limits->max_wall_time) status = XAIR_ERR_RESOURCE_LIMIT;
    if (status != XAIR_OK) {
        xair_binary_view_destroy(out_view);
        if (result != NULL) {
            result->state = status == XAIR_ERR_CANCELED ? XAIR_ANALYSIS_CANCELED :
                status == XAIR_ERR_RESOURCE_LIMIT ? XAIR_ANALYSIS_LIMITED : XAIR_ANALYSIS_FAILED;
            result->reason = status;
        }
        xair_diagnostic_set(diagnostic, status, XAIR_STAGE_LOADER, 0, 0,
            XAIR_INVALID_ID, XAIR_INVALID_ID, xair_status_name(status));
    } else {
        if (limits->progress_callback != NULL) limits->progress_callback(XAIR_STAGE_LOADER, file_size, file_size, limits->progress_user);
        if (result != NULL) { result->state = XAIR_ANALYSIS_COMPLETE; result->reason = XAIR_OK; result->completed = file_size; result->total = file_size; }
    }
    if (result != NULL) result->elapsed_ms = xair_monotonic_milliseconds() - started;
    return status;
}

void xair_binary_view_destroy(xair_binary_view *view) {
    size_t i;

    if (view == NULL) {
        return;
    }
    for (i = 0; i < view->segment_count; ++i) {
        free(view->segments[i].bytes);
    }
    for (i = 0; i < view->symbol_count; ++i) {
        free((void *)view->symbols[i].name);
        free((void *)view->symbols[i].library);
    }
    free(view->segments);
    free(view->symbols);
    memset(view, 0, sizeof(*view));
}

const xair_binary_segment *xair_binary_view_find_segment(
    const xair_binary_view *view,
    uint64_t va,
    uint32_t required_perms) {
    size_t i;

    if (view == NULL) {
        return NULL;
    }
    for (i = 0; i < view->segment_count; ++i) {
        const xair_binary_segment *segment = &view->segments[i];

        if ((segment->perms & required_perms) == required_perms &&
            va >= segment->va && va - segment->va < segment->mem_size) {
            return segment;
        }
    }
    return NULL;
}

xair_status xair_binary_view_read(
    const xair_binary_view *view,
    uint64_t va,
    void *out_bytes,
    size_t size) {
    const xair_binary_segment *segment;
    uint64_t offset;

    if (view == NULL || out_bytes == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    segment = xair_binary_view_find_segment(view, va, 0);
    if (segment == NULL) {
        return XAIR_ERR_RANGE;
    }
    offset = va - segment->va;
    if (offset > segment->file_size || size > (size_t)(segment->file_size - offset)) {
        return XAIR_ERR_RANGE;
    }
    memcpy(out_bytes, segment->bytes + (size_t)offset, size);
    return XAIR_OK;
}

xair_status xair_binary_load_path(const char *path, xair_binary_image *out_image) {
    xair_binary_view view;
    const xair_binary_segment *segment;
    uint8_t *bytes;
    xair_status status;

    if (path == NULL || out_image == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    memset(out_image, 0, sizeof(*out_image));
    status = xair_binary_view_load_path(path, &view);
    if (status != XAIR_OK) {
        return status;
    }
    segment = xair_binary_view_find_segment(&view, view.entry, XAIR_BINARY_PERM_EXEC);
    if (segment == NULL) {
        segment = xair_binary_view_find_segment(&view, view.entry, 0);
    }
    if (segment == NULL || segment->file_size > (uint64_t)SIZE_MAX) {
        xair_binary_view_destroy(&view);
        return XAIR_ERR_RANGE;
    }
    bytes = (uint8_t *)malloc((size_t)segment->file_size == 0 ? 1u : (size_t)segment->file_size);
    if (bytes == NULL) {
        xair_binary_view_destroy(&view);
        return XAIR_ERR_OOM;
    }
    if (segment->file_size != 0) {
        memcpy(bytes, segment->bytes, (size_t)segment->file_size);
    }
    out_image->format = view.format;
    out_image->arch = view.arch;
    out_image->entry = view.entry;
    out_image->image_base = view.image_base;
    out_image->segment_base = segment->va;
    out_image->segment_bytes = bytes;
    out_image->segment_size = (size_t)segment->file_size;
    xair_binary_view_destroy(&view);
    return XAIR_OK;
}

void xair_binary_image_destroy(xair_binary_image *image) {
    if (image == NULL) {
        return;
    }
    free(image->segment_bytes);
    memset(image, 0, sizeof(*image));
}
