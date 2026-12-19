#include "xair/xair_binary.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#undef assert
#define assert(condition) do { if (!(condition)) { \
    fprintf(stderr, "assertion failed: %s (%s:%d)\n", #condition, __FILE__, __LINE__); fflush(stderr); exit(99); \
} } while (0)

static void put16(unsigned char *b, size_t o, unsigned v) {
    b[o] = (unsigned char)v; b[o + 1u] = (unsigned char)(v >> 8u);
}
static void put32(unsigned char *b, size_t o, unsigned long v) {
    b[o] = (unsigned char)v; b[o + 1u] = (unsigned char)(v >> 8u);
    b[o + 2u] = (unsigned char)(v >> 16u); b[o + 3u] = (unsigned char)(v >> 24u);
}
static void put64(unsigned char *b, size_t o, unsigned long long v) {
    put32(b, o, (unsigned long)v); put32(b, o + 4u, (unsigned long)(v >> 32u));
}
static void directory(unsigned char *b, size_t optional, size_t index, unsigned rva, unsigned size) {
    put32(b, optional + 112u + index * 8u, rva);
    put32(b, optional + 116u + index * 8u, size);
}
static void make_pe64(unsigned char *b, size_t size, int malformed_resource) {
    const unsigned long long base = 0x140000000ull;
    const size_t pe = 0x80u, coff = pe + 4u, optional = coff + 20u, sections = optional + 240u;
    memset(b, 0, size);
    b[0] = 'M'; b[1] = 'Z'; put32(b, 0x3cu, (unsigned long)pe);
    memcpy(b + pe, "PE\0\0", 4u); put16(b, coff, 0x8664u); put16(b, coff + 2u, 2u);
    put16(b, coff + 16u, 240u); put16(b, optional, 0x20bu); put32(b, optional + 16u, 0x1000u);
    put64(b, optional + 24u, base); put32(b, optional + 32u, 0x1000u);
    put32(b, optional + 36u, 0x200u); put32(b, optional + 56u, 0x3000u);
    put32(b, optional + 60u, 0x400u); put32(b, optional + 108u, 16u);
    memcpy(b + sections, ".text", 5u); put32(b, sections + 8u, 0x200u);
    put32(b, sections + 12u, 0x1000u); put32(b, sections + 16u, 0x200u);
    put32(b, sections + 20u, 0x400u); put32(b, sections + 36u, 0x60000020u);
    memcpy(b + sections + 40u, ".rdata", 6u); put32(b, sections + 48u, 0x800u);
    put32(b, sections + 52u, 0x2000u); put32(b, sections + 56u, 0x800u);
    put32(b, sections + 60u, 0x600u); put32(b, sections + 76u, 0x40000040u);
    b[0x400] = 0xc3u; b[0x410u] = 0xc3u;

    directory(b, optional, 0u, 0x2300u, 0x100u);
    directory(b, optional, 1u, 0x2000u, 40u);
    directory(b, optional, 2u, malformed_resource ? 0x7ffff000u : 0x2600u, 0x20u);
    directory(b, optional, 3u, 0x2420u, 12u);
    directory(b, optional, 4u, 0x1000u, 8u);
    directory(b, optional, 5u, 0x2400u, 12u);
    directory(b, optional, 9u, 0x2480u, 40u);
    directory(b, optional, 10u, 0x2500u, 152u);
    directory(b, optional, 13u, 0x2200u, 64u);

    put32(b, 0x600u, 0x2100u); put32(b, 0x60cu, 0x2140u); put32(b, 0x610u, 0x2120u);
    put64(b, 0x700u, 0x2160u); put64(b, 0x708u, 0x8000000000000007ull);
    memcpy(b + 0x740u, "KERNEL32.dll", 13u); memcpy(b + 0x762u, "CreateFileW", 12u);

    put32(b, 0x800u, 1u); put32(b, 0x804u, 0x2240u); put32(b, 0x80cu, 0x2260u);
    put32(b, 0x810u, 0x2280u); memcpy(b + 0x840u, "USER32.dll", 11u);
    put64(b, 0x880u, 0x22a0u); memcpy(b + 0x8a2u, "MessageBoxW", 12u);

    put32(b, 0x910u, 10u); put32(b, 0x914u, 2u); put32(b, 0x918u, 1u);
    put32(b, 0x91cu, 0x2340u); put32(b, 0x920u, 0x2348u); put32(b, 0x924u, 0x234cu);
    put32(b, 0x940u, 0x1000u); put32(b, 0x944u, 0x2370u); put32(b, 0x948u, 0x2360u);
    put16(b, 0x94cu, 0u); memcpy(b + 0x960u, "Exported", 9u);
    memcpy(b + 0x970u, "KERNEL32.Sleep", 15u);

    put32(b, 0xa00u, 0x1000u); put32(b, 0xa04u, 12u); put16(b, 0xa08u, 0xa008u);
    put32(b, 0xa20u, 0x1000u); put32(b, 0xa24u, 0x1010u); put32(b, 0xa28u, 0x2450u);
    b[0xa50u] = 0x09u; /* V1, EHANDLER, no unwind codes. */
    put32(b, 0xa54u, 0x1010u);
    put64(b, 0xa98u, base + 0x24c0u); put64(b, 0xac0u, base + 0x1000u);

    put32(b, 0xb00u, 152u); put64(b, 0xb80u, base + 0x25a0u);
    put64(b, 0xb88u, 1u); put32(b, 0xb90u, 0x100u); put32(b, 0xba0u, 0x1000u);
    memset(b + 0xc00u, 0x5au, 0x20u); memset(b + 0x1000u, 0xa5u, 8u);
}

static void make_pe32(unsigned char *b, size_t size) {
    const size_t pe = 0x80u, coff = pe + 4u, optional = coff + 20u, section = optional + 224u;
    memset(b, 0, size); b[0] = 'M'; b[1] = 'Z'; put32(b, 0x3cu, (unsigned long)pe);
    memcpy(b + pe, "PE\0\0", 4u); put16(b, coff, 0x14cu); put16(b, coff + 2u, 1u);
    put16(b, coff + 16u, 224u); put16(b, optional, 0x10bu); put32(b, optional + 16u, 0x1000u);
    put32(b, optional + 28u, 0x400000u); put32(b, optional + 32u, 0x1000u);
    put32(b, optional + 36u, 0x200u); put32(b, optional + 56u, 0x2000u);
    put32(b, optional + 60u, 0x200u); put32(b, optional + 92u, 16u);
    memcpy(b + section, ".text", 5u); put32(b, section + 8u, 0x200u);
    put32(b, section + 12u, 0x1000u); put32(b, section + 16u, 0x200u);
    put32(b, section + 20u, 0x200u); put32(b, section + 36u, 0x60000020u); b[0x200u] = 0xc3u;
}

static void make_elf64_extended_pie(unsigned char *b, size_t size) {
    memset(b, 0, size); b[0] = 0x7fu; b[1] = 'E'; b[2] = 'L'; b[3] = 'F'; b[4] = 2u; b[5] = 1u;
    put16(b, 16u, 3u); put16(b, 18u, 62u); put32(b, 20u, 1u); put64(b, 24u, 0x1000u);
    put64(b, 32u, 0x40u); put64(b, 40u, 0x200u); put16(b, 52u, 64u); put16(b, 54u, 56u);
    put16(b, 56u, 0xffffu); put16(b, 58u, 64u); put16(b, 60u, 0u);
    put32(b, 0x40u, 1u); put32(b, 0x44u, 5u); put64(b, 0x48u, 0x100u);
    put64(b, 0x50u, 0x1000u); put64(b, 0x60u, 1u); put64(b, 0x68u, 1u); put64(b, 0x70u, 0x1000u);
    b[0x100u] = 0xc3u; put64(b, 0x220u, 1u); put32(b, 0x22cu, 1u);
}

static void elf32_section(
    unsigned char *b, size_t index, unsigned type, unsigned address,
    unsigned offset, unsigned size, unsigned link, unsigned entry_size) {
    size_t section = 0x300u + index * 40u;
    put32(b, section + 4u, type);
    put32(b, section + 12u, address);
    put32(b, section + 16u, offset);
    put32(b, section + 20u, size);
    put32(b, section + 24u, link);
    put32(b, section + 36u, entry_size);
}

static void make_elf32_metadata_fixture(unsigned char *b, size_t size) {
    size_t dynamic = 0x240u;
    size_t i = 0;
    static const unsigned tags[][2] = {
        {12u, 0x1000u}, {13u, 0x1010u}, {25u, 0x1080u}, {27u, 4u},
        {26u, 0x1084u}, {28u, 4u}, {32u, 0x1088u}, {33u, 4u}, {0u, 0u}
    };

    memset(b, 0, size);
    b[0] = 0x7fu; b[1] = 'E'; b[2] = 'L'; b[3] = 'F'; b[4] = 1u; b[5] = 1u;
    put16(b, 16u, 3u); put16(b, 18u, 3u); put32(b, 20u, 1u);
    put32(b, 24u, 0x1000u); put32(b, 28u, 0x34u); put32(b, 32u, 0x300u);
    put16(b, 40u, 52u); put16(b, 42u, 32u); put16(b, 44u, 3u);
    put16(b, 46u, 40u); put16(b, 48u, 7u);

    put32(b, 0x34u, 1u); put32(b, 0x38u, 0x100u); put32(b, 0x3cu, 0x1000u);
    put32(b, 0x44u, 0x200u); put32(b, 0x48u, 0x200u); put32(b, 0x4cu, 5u);
    put32(b, 0x54u, 0x6474e550u); put32(b, 0x58u, 0x200u); put32(b, 0x5cu, 0x1100u);
    put32(b, 0x64u, 0x40u); put32(b, 0x68u, 0x40u); put32(b, 0x6cu, 4u);
    put32(b, 0x74u, 2u); put32(b, 0x78u, 0x240u); put32(b, 0x7cu, 0x1140u);
    put32(b, 0x84u, 72u); put32(b, 0x88u, 72u); put32(b, 0x8cu, 4u);

    b[0x100u] = 0xc3u;
    put32(b, 0x180u, 0x1020u); put32(b, 0x184u, 0x1030u); put32(b, 0x188u, 0x1040u);
    b[0x200u] = 1u; b[0x201u] = 3u; b[0x202u] = 3u; b[0x203u] = 3u;
    put32(b, 0x204u, 0u); put32(b, 0x208u, 2u);
    put32(b, 0x20cu, 0x1000u); put32(b, 0x210u, 0u);
    put32(b, 0x214u, 0x3000u); put32(b, 0x218u, 0u);
    for (i = 0; i < sizeof(tags) / sizeof(tags[0]); ++i) {
        put32(b, dynamic + i * 8u, tags[i][0]);
        put32(b, dynamic + i * 8u + 4u, tags[i][1]);
    }

    elf32_section(b, 1u, 3u, 0u, 0x500u, 6u, 0u, 0u);
    elf32_section(b, 2u, 11u, 0u, 0x520u, 32u, 1u, 16u);
    elf32_section(b, 3u, 9u, 0u, 0x540u, 8u, 2u, 8u);
    elf32_section(b, 4u, 14u, 0x1080u, 0x180u, 4u, 0u, 4u);
    elf32_section(b, 5u, 15u, 0x1084u, 0x184u, 4u, 0u, 4u);
    elf32_section(b, 6u, 16u, 0x1088u, 0x188u, 4u, 0u, 4u);
    memcpy(b + 0x500u, "\0puts", 6u);
    put32(b, 0x530u, 1u); b[0x53cu] = 0x12u; put16(b, 0x53eu, 0u);
    put32(b, 0x540u, 0x1090u); put32(b, 0x544u, 0x107u);
}

static const xair_binary_metadata *find_meta(
    const xair_binary_view *view, xair_binary_metadata_kind kind, const char *name) {
    size_t i;
    for (i = 0; i < view->metadata_count; ++i) {
        const xair_binary_metadata *m = &view->metadata[i];
        if (m->kind == kind && (name == NULL || (m->name != NULL && strcmp(m->name, name) == 0))) return m;
    }
    return NULL;
}

static void test_pe_import_identity_contract(const xair_binary_view *view) {
    const xair_binary_metadata *item;
    size_t i;
    int found_ordinal = 0;

    item = find_meta(view, XAIR_BINARY_META_IMPORT, "CreateFileW");
    assert(item != NULL && strcmp(item->module, "KERNEL32.dll") == 0 &&
        item->va == UINT64_C(0x140002120));
    item = find_meta(view, XAIR_BINARY_META_IMPORT, "MessageBoxW");
    assert(item != NULL && strcmp(item->module, "USER32.dll") == 0 &&
        (item->flags & XAIR_BINARY_META_DELAY_IMPORT) != 0);
    for (i = 0; i < view->metadata_count; ++i) {
        item = &view->metadata[i];
        if (item->kind == XAIR_BINARY_META_IMPORT && item->ordinal == 7u) {
            assert(item->name == NULL && strcmp(item->module, "KERNEL32.dll") == 0);
            assert((item->flags & XAIR_BINARY_META_BY_ORDINAL) != 0);
            found_ordinal = 1;
        }
    }
    assert(found_ordinal);
}

int main(void) {
    unsigned char bytes[0x1200];
    const char *path = "xair_phase4_pe64.bin";
    xair_binary_view view;
    char *json1 = NULL, *json2 = NULL;
    size_t size1 = 0, size2 = 0;
    FILE *file;
    const xair_binary_metadata *item;
    make_pe64(bytes, sizeof(bytes), 0);
    file = fopen(path, "wb"); assert(file != NULL);
    assert(fwrite(bytes, 1, sizeof(bytes), file) == sizeof(bytes)); assert(fclose(file) == 0);
    {
        xair_status status = xair_binary_view_load_bytes(bytes, sizeof(bytes), &view);
        if (status != XAIR_OK) fprintf(stderr, "phase4 PE fixture load failed: %s\n", xair_status_name(status));
        assert(status == XAIR_OK);
    }
    assert(view.arch == XAIR_ARCH_X86_64);
    test_pe_import_identity_contract(&view);
    item = find_meta(&view, XAIR_BINARY_META_EXPORT, NULL);
    assert(item != NULL && item->ordinal == 10u);
    assert(find_meta(&view, XAIR_BINARY_META_RELOCATION, NULL) != NULL);
    assert(find_meta(&view, XAIR_BINARY_META_FUNCTION_RANGE, ".pdata") != NULL);
    item = find_meta(&view, XAIR_BINARY_META_UNWIND_HANDLER, "unwind_handler");
    assert(item != NULL && item->va == UINT64_C(0x140001010) &&
        item->auxiliary == UINT64_C(0x140001000) &&
        (item->flags & XAIR_BINARY_META_UNWIND_EHANDLER) != 0);
    assert(find_meta(&view, XAIR_BINARY_META_TLS_CALLBACK, "tls_callback") != NULL);
    assert(find_meta(&view, XAIR_BINARY_META_LOAD_CONFIG, "load_config") != NULL);
    assert(find_meta(&view, XAIR_BINARY_META_GUARD_CF_TARGET, "guard_cf") != NULL);
    assert(find_meta(&view, XAIR_BINARY_META_RESOURCE_BOUNDS, ".rsrc") != NULL);
    assert(find_meta(&view, XAIR_BINARY_META_SECURITY_BOUNDS, "authenticode") != NULL);
    assert(find_meta(&view, XAIR_BINARY_META_OVERLAY, "overlay") != NULL);
    assert(xair_binary_view_serialize_json(&view, &json1, &size1) == XAIR_OK);
    assert(xair_binary_view_serialize_json(&view, &json2, &size2) == XAIR_OK);
    assert(size1 == size2 && memcmp(json1, json2, size1) == 0);
    xair_binary_serialized_destroy(json1); xair_binary_serialized_destroy(json2);
    xair_binary_view_destroy(&view);

    make_pe64(bytes, sizeof(bytes), 0);
    bytes[0xa50u] = 0x0bu; /* V3, EHANDLER, one payload word. */
    bytes[0xa52u] = 1u;
    put32(bytes, 0xa58u, 0x1010u);
    assert(xair_binary_view_load_bytes(bytes, sizeof(bytes), &view) == XAIR_OK);
    assert(find_meta(&view, XAIR_BINARY_META_UNWIND_HANDLER, NULL) != NULL);
    xair_binary_view_destroy(&view);

    make_pe64(bytes, sizeof(bytes), 0);
    put32(bytes, 0xa54u, 0x2500u); /* Data is not an executable handler. */
    assert(xair_binary_view_load_bytes(bytes, sizeof(bytes), &view) == XAIR_OK);
    assert(find_meta(&view, XAIR_BINARY_META_UNWIND_HANDLER, NULL) == NULL);
    xair_binary_view_destroy(&view);

    make_pe64(bytes, sizeof(bytes), 0);
    bytes[0xa50u] = 0x21u; /* V1, CHAININFO. */
    put32(bytes, 0xa54u, 0x1000u);
    put32(bytes, 0xa58u, 0x1010u);
    put32(bytes, 0xa5cu, 0x2460u);
    bytes[0xa60u] = 0x09u;
    put32(bytes, 0xa64u, 0x1010u);
    assert(xair_binary_view_load_bytes(bytes, sizeof(bytes), &view) == XAIR_OK);
    assert(find_meta(&view, XAIR_BINARY_META_UNWIND_HANDLER, NULL) != NULL);
    xair_binary_view_destroy(&view);

    {
        static const unsigned char replacements[] = {0x00u, 0x01u, 0x7fu, 0x80u, 0xffu};
        size_t offset;
        size_t replacement;

        /* Keep the PE shape intact while perturbing every field and payload byte. */
        make_pe64(bytes, sizeof(bytes), 0);
        for (offset = 0; offset < sizeof(bytes); ++offset) {
            unsigned char saved = bytes[offset];
            for (replacement = 0; replacement < sizeof(replacements); ++replacement) {
                xair_status status;
                bytes[offset] = replacements[replacement];
                status = xair_binary_view_load_bytes(bytes, sizeof(bytes), &view);
                assert(status == XAIR_OK || status == XAIR_ERR_RANGE ||
                    status == XAIR_ERR_UNSUPPORTED || status == XAIR_ERR_MALFORMED_BINARY ||
                    status == XAIR_ERR_RESOURCE_LIMIT);
                if (status == XAIR_OK) xair_binary_view_destroy(&view);
            }
            bytes[offset] = saved;
        }
    }

    {
        xair_binary_load_options options;
        xair_analysis_result result;
        xair_cancel_token *token = NULL;
        assert(xair_cancel_token_create(&token) == XAIR_OK);
        xair_cancel_token_request(token);
        xair_binary_load_options_init(&options);
        options.analysis.cancel_token = token;
        memset(&view, 0xa5, sizeof(view));
        memset(&result, 0xa5, sizeof(result));
        assert(xair_binary_view_load_path_ex(path, &options, &view, &result, NULL) == XAIR_ERR_CANCELED);
        assert(view.format == XAIR_BINARY_FORMAT_UNKNOWN && view.segments == NULL);
        assert(result.state == XAIR_ANALYSIS_CANCELED && result.reason == XAIR_ERR_CANCELED);
        xair_cancel_token_destroy(token);

        xair_binary_load_options_init(&options);
        options.analysis.max_memory = sizeof(bytes) - 1u;
        memset(&view, 0xa5, sizeof(view));
        assert(xair_binary_view_load_path_ex(path, &options, &view, &result, NULL) == XAIR_ERR_RESOURCE_LIMIT);
        assert(view.format == XAIR_BINARY_FORMAT_UNKNOWN && view.metadata == NULL);
        assert(result.state == XAIR_ANALYSIS_LIMITED && result.reason == XAIR_ERR_RESOURCE_LIMIT);

        memset(&view, 0xa5, sizeof(view));
        assert(xair_binary_view_load_path_ex("xair-no-such-phase4-input.bin", &options,
            &view, &result, NULL) != XAIR_OK);
        assert(view.format == XAIR_BINARY_FORMAT_UNKNOWN && view.symbols == NULL);
        assert(result.state == XAIR_ANALYSIS_FAILED);
    }

    {
        xair_binary_view json_view;
        xair_binary_metadata metadata;
        char invalid_name[2];
        memset(&json_view, 0, sizeof(json_view));
        memset(&metadata, 0, sizeof(metadata));
        memset(invalid_name, 0xff, 1u);
        invalid_name[1] = '\0';
        metadata.kind = XAIR_BINARY_META_ANOMALY;
        metadata.name = invalid_name;
        json_view.metadata = &metadata;
        json_view.metadata_count = 1u;
        assert(xair_binary_view_serialize_json(&json_view, &json1, &size1) == XAIR_OK);
        assert(strstr(json1, "\\u00ff") != NULL);
        xair_binary_serialized_destroy(json1);
        json1 = NULL;
    }

    {
        static const unsigned char utf8_matrix[] = {
            'A', 0xc2,0x80, 0xdf,0xbf, 0xe0,0xa0,0x80, 0xe1,0x80,0x80,
            0xec,0xbf,0xbf, 0xed,0x80,0x80, 0xed,0x9f,0xbf, 0xee,0x80,0x80,
            0xef,0xbf,0xbf, 0xf0,0x90,0x80,0x80, 0xf0,0xbf,0xbf,0xbf,
            0xf1,0x80,0x80,0x80, 0xf3,0xbf,0xbf,0xbf, 0xf4,0x80,0x80,0x80,
            0xf4,0x8f,0xbf,0xbf,
            0xc0, 0xc1, 0xc2,0x7f, 0xdf,0xc0, 0xe0,0x9f,0x80,
            0xe0,0xa0,0x7f, 0xed,0xa0,0x80, 0xf0,0x8f,0x80,0x80,
            0xf4,0x90,0x80,0x80, 0xf5, 0
        };
        xair_binary_view json_view;
        xair_binary_metadata metadata;
        memset(&json_view, 0, sizeof(json_view));
        memset(&metadata, 0, sizeof(metadata));
        metadata.kind = XAIR_BINARY_META_ANOMALY;
        metadata.name = (const char *)utf8_matrix;
        json_view.metadata = &metadata;
        json_view.metadata_count = 1u;
        assert(xair_binary_view_serialize_json(&json_view, &json1, &size1) == XAIR_OK);
        assert(size1 != 0u && strstr(json1, "\\u00c0") != NULL && strstr(json1, "\\u00f5") != NULL);
        xair_binary_serialized_destroy(json1);
        json1 = NULL;
    }

    {
        const size_t optional = 0x80u + 4u + 20u;
        make_pe64(bytes, sizeof(bytes), 0);
        put32(bytes, optional + 108u, 0u);
        assert(xair_binary_view_load_bytes(bytes, sizeof(bytes), &view) == XAIR_OK);
        assert(view.pe_directory_status[0] == XAIR_BINARY_METADATA_ABSENT);
        assert(view.pe_directory_status[1] == XAIR_BINARY_METADATA_ABSENT);
        assert(find_meta(&view, XAIR_BINARY_META_IMPORT, NULL) == NULL);
        xair_binary_view_destroy(&view);

        make_pe64(bytes, sizeof(bytes), 0);
        put64(bytes, optional + 24u, UINT64_MAX - UINT64_C(0x2fff));
        put32(bytes, 0x940u, 0xfffffff0u);
        assert(xair_binary_view_load_bytes(bytes, sizeof(bytes), &view) == XAIR_OK);
        assert(view.pe_directory_status[0] == XAIR_BINARY_METADATA_MALFORMED);
        xair_binary_view_destroy(&view);
    }

    {
        unsigned char pe32[0x400];
        make_pe32(pe32, sizeof(pe32));
        assert(xair_binary_view_load_bytes(pe32, sizeof(pe32), &view) == XAIR_OK);
        assert(view.arch == XAIR_ARCH_X86_32 && view.entry == 0x401000u);
        xair_binary_view_destroy(&view);
    }
    {
        unsigned char elf[0x300];
        make_elf64_extended_pie(elf, sizeof(elf));
        assert(xair_binary_view_load_bytes(elf, sizeof(elf), &view) == XAIR_OK);
        assert(view.format == XAIR_BINARY_FORMAT_ELF && view.arch == XAIR_ARCH_X86_64);
        assert((view.flags & XAIR_BINARY_FLAG_POSITION_INDEPENDENT) != 0);
        assert(find_meta(&view, XAIR_BINARY_META_ENTRY_POINT, "entry_point") != NULL);
        xair_binary_view_destroy(&view);

        make_elf64_extended_pie(elf, sizeof(elf));
        put16(elf, 58u, 1u);
        assert(xair_binary_view_load_bytes(elf, sizeof(elf), &view) == XAIR_ERR_MALFORMED_BINARY);
        assert(view.segments == NULL && view.metadata == NULL);

        make_elf64_extended_pie(elf, sizeof(elf));
        put64(elf, 0x220u, 2u);
        put32(elf, 0x244u, 2u);
        put64(elf, 0x258u, 0x100u);
        put64(elf, 0x260u, 24u);
        put32(elf, 0x268u, 0u);
        put64(elf, 0x278u, 1u);
        assert(xair_binary_view_load_bytes(elf, sizeof(elf), &view) == XAIR_ERR_MALFORMED_BINARY);

        make_elf64_extended_pie(elf, sizeof(elf));
        put16(elf, 60u, 3u);
        put64(elf, 0x220u, 0u);
        put32(elf, 0x244u, 3u);
        put64(elf, 0x258u, 0x180u);
        put64(elf, 0x260u, 8u);
        put32(elf, 0x284u, 2u);
        put64(elf, 0x298u, 0x120u);
        put64(elf, 0x2a0u, 24u);
        put32(elf, 0x2a8u, 1u);
        put64(elf, 0x2b8u, 24u);
        put32(elf, 0x120u, 1u);
        elf[0x124u] = 2u;
        put16(elf, 0x126u, 1u);
        put64(elf, 0x128u, 0x1000u);
        put64(elf, 0x130u, 1u);
        memcpy(elf + 0x180u, "\0toolong", 8u);
        {
            xair_binary_load_options options;
            xair_analysis_result result;
            xair_binary_load_options_init(&options);
            options.max_string_bytes = 4u;
            assert(xair_binary_view_load_bytes_ex(elf, sizeof(elf), &options,
                &view, &result, NULL) == XAIR_ERR_RESOURCE_LIMIT);
            assert(result.state == XAIR_ANALYSIS_LIMITED);
        }
        memset(elf + 0x180u, 'A', 8u);
        assert(xair_binary_view_load_bytes(elf, sizeof(elf), &view) == XAIR_ERR_MALFORMED_BINARY);
    }

    {
        unsigned char elf32[0x800];
        xair_binary_image image;
        xair_binary_load_options options;
        xair_analysis_result result;
        const char *elf_path = "xair_phase4_elf32.bin";

        make_elf32_metadata_fixture(elf32, sizeof(elf32));
        assert(xair_binary_view_load_bytes(elf32, sizeof(elf32), &view) == XAIR_OK);
        assert(view.format == XAIR_BINARY_FORMAT_ELF && view.arch == XAIR_ARCH_X86_32);
        assert((view.flags & XAIR_BINARY_FLAG_POSITION_INDEPENDENT) != 0);
        assert(find_meta(&view, XAIR_BINARY_META_IMPORT, "puts") != NULL);
        assert(find_meta(&view, XAIR_BINARY_META_RELOCATION, "puts") != NULL);
        assert(find_meta(&view, XAIR_BINARY_META_INITIALIZER, "DT_INIT") != NULL);
        assert(find_meta(&view, XAIR_BINARY_META_INITIALIZER, "DT_FINI") != NULL);
        assert(find_meta(&view, XAIR_BINARY_META_INITIALIZER, "DT_INIT_ARRAY") != NULL);
        xair_binary_view_destroy(&view);

        /* Exercise every supported EH encoded-value family through a real ELF header. */
        make_elf32_metadata_fixture(elf32, sizeof(elf32));
        elf32[0x201u] = 2u; elf32[0x202u] = 2u; elf32[0x203u] = 2u;
        put16(elf32, 0x204u, 0u); put16(elf32, 0x206u, 1u);
        put16(elf32, 0x208u, 0x1000u); put16(elf32, 0x20au, 0u);
        assert(xair_binary_view_load_bytes(elf32, sizeof(elf32), &view) == XAIR_OK);
        xair_binary_view_destroy(&view);
        make_elf32_metadata_fixture(elf32, sizeof(elf32));
        elf32[0x201u] = 4u; elf32[0x202u] = 4u; elf32[0x203u] = 4u;
        put64(elf32, 0x204u, 0u); put64(elf32, 0x20cu, 1u);
        put64(elf32, 0x214u, 0x1000u); put64(elf32, 0x21cu, 0u);
        assert(xair_binary_view_load_bytes(elf32, sizeof(elf32), &view) == XAIR_OK);
        xair_binary_view_destroy(&view);
        make_elf32_metadata_fixture(elf32, sizeof(elf32));
        elf32[0x201u] = 0xffu; elf32[0x202u] = 9u; elf32[0x203u] = 9u;
        elf32[0x204u] = 1u; elf32[0x205u] = 0x80u; elf32[0x206u] = 0x20u; elf32[0x207u] = 0u;
        assert(xair_binary_view_load_bytes(elf32, sizeof(elf32), &view) == XAIR_OK);
        xair_binary_view_destroy(&view);
        make_elf32_metadata_fixture(elf32, sizeof(elf32));
        elf32[0x201u] = 0xffu; elf32[0x202u] = 3u; elf32[0x203u] = 0x1bu;
        put32(elf32, 0x204u, 1u); put32(elf32, 0x208u, 0xfffffef8u); put32(elf32, 0x20cu, 0u);
        assert(xair_binary_view_load_bytes(elf32, sizeof(elf32), &view) == XAIR_OK);
        xair_binary_view_destroy(&view);
        make_elf32_metadata_fixture(elf32, sizeof(elf32));
        elf32[0x201u] = 0xffu; elf32[0x202u] = 3u; elf32[0x203u] = 0x33u;
        put32(elf32, 0x204u, 1u); put32(elf32, 0x208u, 0u); put32(elf32, 0x20cu, 0u);
        assert(xair_binary_view_load_bytes(elf32, sizeof(elf32), &view) == XAIR_OK);
        xair_binary_view_destroy(&view);
        make_elf32_metadata_fixture(elf32, sizeof(elf32));
        elf32[0x201u] = 0xffu; elf32[0x202u] = 3u; elf32[0x203u] = 0x0cu;
        put32(elf32, 0x204u, 1u); put64(elf32, 0x208u, 0x1000u); put64(elf32, 0x210u, 0u);
        assert(xair_binary_view_load_bytes(elf32, sizeof(elf32), &view) == XAIR_OK);
        xair_binary_view_destroy(&view);
        make_elf32_metadata_fixture(elf32, sizeof(elf32));
        elf32[0x201u] = 0xffu; elf32[0x202u] = 3u; elf32[0x203u] = 0x43u;
        put32(elf32, 0x204u, 1u);
        assert(xair_binary_view_load_bytes(elf32, sizeof(elf32), &view) == XAIR_OK);
        xair_binary_view_destroy(&view);

        /* Structured single-byte mutation is deterministic and keeps most inputs deep in ELF parsing. */
        make_elf32_metadata_fixture(elf32, sizeof(elf32));
        {
            static const unsigned char replacements[] = {0x00u, 0x01u, 0x7fu, 0x80u, 0xffu};
            size_t offset;
            size_t replacement;
            for (offset = 0; offset < 0x600u; ++offset) {
                unsigned char saved = elf32[offset];
                for (replacement = 0; replacement < sizeof(replacements); ++replacement) {
                    xair_status status;
                    elf32[offset] = replacements[replacement];
                    status = xair_binary_view_load_bytes(elf32, sizeof(elf32), &view);
                    assert(status == XAIR_OK || status == XAIR_ERR_RANGE ||
                        status == XAIR_ERR_UNSUPPORTED || status == XAIR_ERR_MALFORMED_BINARY ||
                        status == XAIR_ERR_RESOURCE_LIMIT);
                    if (status == XAIR_OK) xair_binary_view_destroy(&view);
                }
                elf32[offset] = saved;
            }
        }

        make_elf32_metadata_fixture(elf32, sizeof(elf32)); put16(elf32, 18u, 62u);
        assert(xair_binary_view_load_bytes(elf32, sizeof(elf32), &view) == XAIR_ERR_UNSUPPORTED);
        make_elf32_metadata_fixture(elf32, sizeof(elf32)); put16(elf32, 44u, 0xffffu); put32(elf32, 32u, 0u);
        assert(xair_binary_view_load_bytes(elf32, sizeof(elf32), &view) == XAIR_ERR_MALFORMED_BINARY);
        make_elf32_metadata_fixture(elf32, sizeof(elf32)); put32(elf32, 0x44u, 0x201u);
        assert(xair_binary_view_load_bytes(elf32, sizeof(elf32), &view) == XAIR_ERR_MALFORMED_BINARY);
        make_elf32_metadata_fixture(elf32, sizeof(elf32)); put32(elf32, 0x54u, 1u); put32(elf32, 0x58u, 0x180u);
        put32(elf32, 0x5cu, 0x1080u); put32(elf32, 0x64u, 0x100u); put32(elf32, 0x68u, 0x100u);
        assert(xair_binary_view_load_bytes(elf32, sizeof(elf32), &view) == XAIR_ERR_MALFORMED_BINARY);
        make_elf32_metadata_fixture(elf32, sizeof(elf32));
        xair_binary_load_options_init(&options); options.analysis.max_segments = 2u;
        assert(xair_binary_view_load_bytes_ex(elf32, sizeof(elf32), &options, &view, &result, NULL) == XAIR_ERR_RESOURCE_LIMIT);
        assert(result.state == XAIR_ANALYSIS_LIMITED);

        make_elf32_metadata_fixture(elf32, sizeof(elf32));
        file = fopen(elf_path, "wb"); assert(file != NULL);
        assert(fwrite(elf32, 1, sizeof(elf32), file) == sizeof(elf32)); assert(fclose(file) == 0);
        assert(xair_binary_load_path(NULL, &image) == XAIR_ERR_BAD_ARG);
        assert(xair_binary_load_path(elf_path, NULL) == XAIR_ERR_BAD_ARG);
        assert(xair_binary_load_path(elf_path, &image) == XAIR_OK);
        assert(image.arch == XAIR_ARCH_X86_32 && image.entry == 0x1000u && image.segment_size == 0x200u);
        xair_binary_image_destroy(&image);
        assert(image.segment_bytes == NULL && image.segment_size == 0u);
        xair_binary_image_destroy(NULL);
        assert(remove(elf_path) == 0);
    }

    make_pe64(bytes, sizeof(bytes), 1);
    file = fopen(path, "wb"); assert(file != NULL);
    assert(fwrite(bytes, 1, sizeof(bytes), file) == sizeof(bytes)); assert(fclose(file) == 0);
    assert(xair_binary_view_load_path(path, &view) == XAIR_OK);
    assert(view.pe_directory_status[2] == XAIR_BINARY_METADATA_MALFORMED);
    xair_binary_view_destroy(&view);
    assert(remove(path) == 0);
    return 0;
}
