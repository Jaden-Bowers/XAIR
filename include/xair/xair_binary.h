#ifndef XAIR_XAIR_BINARY_H
#define XAIR_XAIR_BINARY_H

#include "xair/xair_frontend.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    XAIR_BINARY_FORMAT_UNKNOWN = 0,
    XAIR_BINARY_FORMAT_ELF,
    XAIR_BINARY_FORMAT_PE
} xair_binary_format;

typedef enum {
    XAIR_BINARY_METADATA_ABSENT = 0,
    XAIR_BINARY_METADATA_PRESENT,
    XAIR_BINARY_METADATA_MALFORMED,
    XAIR_BINARY_METADATA_UNSUPPORTED
} xair_binary_metadata_status;

typedef enum {
    XAIR_BINARY_META_SECTION = 0,
    XAIR_BINARY_META_IMPORT,
    XAIR_BINARY_META_EXPORT,
    XAIR_BINARY_META_RELOCATION,
    XAIR_BINARY_META_FUNCTION_RANGE,
    XAIR_BINARY_META_TLS_CALLBACK,
    XAIR_BINARY_META_ENTRY_POINT,
    XAIR_BINARY_META_LOAD_CONFIG,
    XAIR_BINARY_META_GUARD_CF_TARGET,
    XAIR_BINARY_META_INITIALIZER,
    XAIR_BINARY_META_OVERLAY,
    XAIR_BINARY_META_RESOURCE_BOUNDS,
    XAIR_BINARY_META_SECURITY_BOUNDS,
    XAIR_BINARY_META_ANOMALY,
    XAIR_BINARY_META_UNWIND_HANDLER
} xair_binary_metadata_kind;

typedef enum {
    XAIR_BINARY_META_SOURCE_HEADER = 0,
    XAIR_BINARY_META_SOURCE_PE_SECTION,
    XAIR_BINARY_META_SOURCE_PE_DIRECTORY,
    XAIR_BINARY_META_SOURCE_ELF_PROGRAM_HEADER,
    XAIR_BINARY_META_SOURCE_ELF_SECTION,
    XAIR_BINARY_META_SOURCE_INFERENCE
} xair_binary_metadata_source;

typedef enum {
    XAIR_BINARY_CONFIDENCE_EXACT = 0,
    XAIR_BINARY_CONFIDENCE_DERIVED,
    XAIR_BINARY_CONFIDENCE_HEURISTIC
} xair_binary_metadata_confidence;

#define XAIR_BINARY_META_DELAY_IMPORT 1u
#define XAIR_BINARY_META_BY_ORDINAL 2u
#define XAIR_BINARY_META_EXECUTABLE 4u
#define XAIR_BINARY_META_WRITABLE 8u
#define XAIR_BINARY_META_OVERLAP 16u
#define XAIR_BINARY_META_DUPLICATE 32u
#define XAIR_BINARY_META_ZERO_SIZED 64u
#define XAIR_BINARY_META_UNWIND_EHANDLER 256u
#define XAIR_BINARY_META_UNWIND_UHANDLER 512u
/* UNWIND_HANDLER metadata uses va for the handler address, auxiliary for the
 * covered function's start VA, and file_offset for the encoded handler RVA. */
#define XAIR_BINARY_FLAG_POSITION_INDEPENDENT 1u

typedef struct {
    uint32_t id;
    xair_binary_metadata_kind kind;
    xair_binary_metadata_source source;
    xair_binary_metadata_confidence confidence;
    uint32_t flags;
    uint32_t section_id;
    uint64_t va;
    uint64_t size;
    uint64_t file_offset;
    uint64_t auxiliary;
    uint32_t ordinal;
    const char *name;
    const char *module;
    const char *forwarder;
} xair_binary_metadata;

#define XAIR_BINARY_PERM_READ 1u
#define XAIR_BINARY_PERM_WRITE 2u
#define XAIR_BINARY_PERM_EXEC 4u

#define XAIR_BINARY_SYMBOL_FUNCTION 1u
#define XAIR_BINARY_SYMBOL_EXPORT 2u
#define XAIR_BINARY_SYMBOL_IMPORT 4u
#define XAIR_BINARY_SYMBOL_UNWIND 8u
#define XAIR_BINARY_SYMBOL_INIT 16u
#define XAIR_BINARY_SYMBOL_EXTERNAL 32u
#define XAIR_BINARY_SYMBOL_DYNAMIC 64u
#define XAIR_BINARY_SYMBOL_NO_RETURN 128u

typedef struct {
    uint64_t va;
    uint64_t mem_size;
    uint64_t file_size;
    uint64_t file_offset;
    uint32_t perms;
    uint32_t section_id;
    uint8_t *bytes;
} xair_binary_segment;

typedef struct {
    uint64_t va;
    uint64_t size;
    uint32_t flags;
    uint32_t section_id;
    const char *name;
    const char *library;
    uint32_t ordinal;
} xair_binary_symbol;

typedef struct {
    xair_analysis_options analysis;
    size_t max_metadata_records;
    size_t max_directory_entries;
    size_t max_string_bytes;
} xair_binary_load_options;

typedef struct {
    xair_binary_format format;
    xair_arch arch;
    uint64_t entry;
    uint64_t image_base;
    uint32_t flags;
    xair_binary_segment *segments;
    size_t segment_count;
    xair_binary_symbol *symbols;
    size_t symbol_count;
    xair_binary_metadata *metadata;
    size_t metadata_count;
    xair_binary_metadata_status pe_directory_status[16];
    size_t _memory_limit;
    size_t _memory_used;
    size_t _segment_limit;
    size_t _symbol_limit;
    size_t _metadata_limit;
    size_t _directory_entry_limit;
    size_t _string_limit;
} xair_binary_view;

typedef struct {
    xair_binary_format format;
    xair_arch arch;
    uint64_t entry;
    uint64_t image_base;
    uint64_t segment_base;
    uint8_t *segment_bytes;
    size_t segment_size;
} xair_binary_image;

const char *xair_binary_format_name(xair_binary_format format);
const char *xair_binary_metadata_kind_name(xair_binary_metadata_kind kind);
const char *xair_binary_metadata_status_name(xair_binary_metadata_status status);
xair_status xair_binary_view_load_path(const char *path, xair_binary_view *out_view);
xair_status xair_binary_view_load_path_ex(
    const char *path,
    const xair_binary_load_options *options,
    xair_binary_view *out_view,
    xair_analysis_result *result,
    xair_diagnostic *diagnostic);
xair_status xair_binary_view_load_bytes(
    const void *bytes,
    size_t size,
    xair_binary_view *out_view);
xair_status xair_binary_view_load_bytes_ex(
    const void *bytes,
    size_t size,
    const xair_binary_load_options *options,
    xair_binary_view *out_view,
    xair_analysis_result *result,
    xair_diagnostic *diagnostic);
void xair_binary_load_options_init(xair_binary_load_options *options);
void xair_binary_view_destroy(xair_binary_view *view);
const xair_binary_segment *xair_binary_view_find_segment(
    const xair_binary_view *view,
    uint64_t va,
    uint32_t required_perms);
xair_status xair_binary_view_read(
    const xair_binary_view *view,
    uint64_t va,
    void *out_bytes,
    size_t size);
/* Decode one executable instruction through XAIR's sole production decoder.
 * The returned record is the canonical boundary shared by CFG and lifting. */
xair_status xair_decode_instruction(
    const xair_binary_view *view,
    uint64_t address,
    xair_x86_decoded_inst *out_instruction);
xair_status xair_binary_view_serialize_json(
    const xair_binary_view *view,
    char **out_json,
    size_t *out_size);
void xair_binary_serialized_destroy(void *buffer);
xair_status xair_binary_load_path(const char *path, xair_binary_image *out_image);
void xair_binary_image_destroy(xair_binary_image *image);

#ifdef __cplusplus
}
#endif

#endif
