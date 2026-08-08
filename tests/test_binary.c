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
    b[0x400] = 0xc3u;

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

    make_pe64(bytes, sizeof(bytes), 1);
    file = fopen(path, "wb"); assert(file != NULL);
    assert(fwrite(bytes, 1, sizeof(bytes), file) == sizeof(bytes)); assert(fclose(file) == 0);
    assert(xair_binary_view_load_path(path, &view) == XAIR_OK);
    assert(view.pe_directory_status[2] == XAIR_BINARY_METADATA_MALFORMED);
    xair_binary_view_destroy(&view);
    assert(remove(path) == 0);
    return 0;
}
