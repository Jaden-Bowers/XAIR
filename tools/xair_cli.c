#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "xair/xair.h"
#include "xair/xair_binary.h"
#include "xair_cfg/xair_cfg.h"
#include "../cfg/tools/indirect_coverage.h"
#include "xair_sym/xair_sym.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define XAIR_MAX_OPAQUE_FAMILIES 128u

#ifndef XAIR_CONFIG_ZYDIS_VERSION
#define XAIR_CONFIG_ZYDIS_VERSION "unconfigured"
#endif
#ifndef XAIR_CONFIG_Z3_VERSION
#define XAIR_CONFIG_Z3_VERSION "unconfigured"
#endif
#ifndef XAIR_CONFIG_CFG_VERSION
#define XAIR_CONFIG_CFG_VERSION "unconfigured"
#endif
#ifndef XAIR_CONFIG_SEMANTICS_VERSION
#define XAIR_CONFIG_SEMANTICS_VERSION "unconfigured"
#endif
#ifndef XAIR_CONFIG_ZYDIS_STATIC
#define XAIR_CONFIG_ZYDIS_STATIC 0
#endif
#ifndef XAIR_CONFIG_Z3_STATIC
#define XAIR_CONFIG_Z3_STATIC 0
#endif
#ifndef XAIR_CONFIG_MSVC_STATIC_RUNTIME
#define XAIR_CONFIG_MSVC_STATIC_RUNTIME 0
#endif

#if defined(_WIN32)
#include <io.h>
#include <process.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

typedef struct {
    const char *name;
    uint64_t count;
} xair_opaque_family;

static void usage(const char *program) {
    fprintf(stderr,
        "usage: %s --version [--json]\n"
        "       %s analyze [--json] [--fast|--balanced|--exhaustive] [--graph-only] [--cache PATH] <binary>\n",
        program, program);
}

static void print_json_string(const char *value) {
    const unsigned char *cursor = (const unsigned char *)(value == NULL ? "" : value);
    putchar('"');
    while (*cursor != 0) {
        unsigned char ch = *cursor++;
        switch (ch) {
        case '"': fputs("\\\"", stdout); break;
        case '\\': fputs("\\\\", stdout); break;
        case '\b': fputs("\\b", stdout); break;
        case '\f': fputs("\\f", stdout); break;
        case '\n': fputs("\\n", stdout); break;
        case '\r': fputs("\\r", stdout); break;
        case '\t': fputs("\\t", stdout); break;
        default:
            if (ch < 0x20u) printf("\\u%04x", (unsigned)ch);
            else putchar((int)ch);
            break;
        }
    }
    putchar('"');
}

static int print_version(int json) {
    if (json) {
        printf(
            "{\"schema\":1,\"xair_ir\":\"%s\",\"xair_cfg\":\"%s\",\"xair_cfg_component\":\"%s\",\"xair_sym\":\"%s\","
            "\"semantics\":\"%s\",\"zydis\":\"%s\",\"z3\":\"%s\","
            "\"target\":\"pe32+-x86_64\",\"zydis_static\":%s,\"z3_static\":%s,"
            "\"msvc_static_runtime\":%s}\n",
            xair_ir_version_string(), XAIR_CFG_SCHEMA_VERSION, XAIR_CONFIG_CFG_VERSION,
            xair_sym_version_string(), XAIR_CONFIG_SEMANTICS_VERSION,
            XAIR_CONFIG_ZYDIS_VERSION, XAIR_CONFIG_Z3_VERSION,
            XAIR_CONFIG_ZYDIS_STATIC ? "true" : "false",
            XAIR_CONFIG_Z3_STATIC ? "true" : "false",
            XAIR_CONFIG_MSVC_STATIC_RUNTIME ? "true" : "false");
    } else {
        printf("XA IR %s\n", xair_ir_version_string());
        printf("CFG schema %s\n", XAIR_CFG_SCHEMA_VERSION);
        printf("CFG component %s\n", XAIR_CONFIG_CFG_VERSION);
        printf("Symbolic engine %s\n", xair_sym_version_string());
        printf("Semantic contract %s\n", XAIR_CONFIG_SEMANTICS_VERSION);
        printf("Zydis %s (%s)\n", XAIR_CONFIG_ZYDIS_VERSION,
            XAIR_CONFIG_ZYDIS_STATIC ? "static" : "dynamic");
        printf("Z3 %s (%s)\n", XAIR_CONFIG_Z3_VERSION,
            XAIR_CONFIG_Z3_STATIC ? "static" : "dynamic");
        printf("MSVC runtime %s\n", XAIR_CONFIG_MSVC_STATIC_RUNTIME ? "static" : "dynamic/not-applicable");
    }
    return 0;
}

typedef struct {
    int writable_executable;
    int duplicate_names;
    int overlaps;
} layout_observations;

static layout_observations inspect_layout(const xair_binary_view *binary) {
    layout_observations layout = {0};
    const unsigned wx = XAIR_BINARY_META_EXECUTABLE | XAIR_BINARY_META_WRITABLE;
    size_t i;

    for (i = 0; i < binary->metadata_count; ++i) {
        const xair_binary_metadata *m = &binary->metadata[i];
        if (m->kind == XAIR_BINARY_META_ANOMALY) {
            if (m->flags & XAIR_BINARY_META_DUPLICATE) layout.duplicate_names = 1;
            if (m->flags & XAIR_BINARY_META_OVERLAP) layout.overlaps = 1;
        }
        if (m->kind == XAIR_BINARY_META_SECTION && (m->flags & wx) == wx)
            layout.writable_executable = 1;
    }
    return layout;
}

static void print_diagnostics(const xair_cfg_completeness *c, int graph_only,
    layout_observations layout) {
    const char *sep = "";
    /* Section attributes alone cannot determine whether code was packed. */
    printf("\"packed_or_obfuscated\":null,\"layout\":{"
        "\"writable_executable\":%s,\"duplicate_names\":%s,\"overlaps\":%s},"
        "\"graph_only\":%s,\"analysis_incomplete_reasons\":[",
        layout.writable_executable ? "true" : "false",
        layout.duplicate_names ? "true" : "false",
        layout.overlaps ? "true" : "false", graph_only ? "true" : "false");
    if (c == NULL) {
        printf("\"summary_unavailable\"],\"completeness\":null,");
        return;
    }
    if (c->nodes_partial || c->nodes_opaque) {
        print_json_string(graph_only ? "semantics_not_requested" : "semantic_coverage");
        sep = ",";
    }
    if (c->unresolved_indirects) {
        printf("%s\"unresolved_indirect\"", sep);
        sep = ",";
    }
    if (c->skipped_items) printf("%s\"resource_budget\"", sep);
    printf("],\"completeness\":{\"exact_blocks\":%llu,\"partial_blocks\":%llu,"
        "\"opaque_blocks\":%llu,\"partial_functions\":%llu,"
        "\"unresolved_indirects\":%llu,\"skipped_items\":%llu},",
        (unsigned long long)c->nodes_exact, (unsigned long long)c->nodes_partial,
        (unsigned long long)c->nodes_opaque, (unsigned long long)c->functions_partial,
        (unsigned long long)c->unresolved_indirects, (unsigned long long)c->skipped_items);
}

/* A known import identifies an external dependency, not its runtime address.
 * Keep it in the original unresolved count. Index by edge, not site order. */
static void print_transfer_counts(const xair_cfg *cfg) {
    size_t i, calls = 0, imports = 0, jumps = 0, other = 0, total = 0;
    size_t edges = xair_cfg_edge_count(cfg);
    unsigned char *external = edges ? calloc(edges, 1) : NULL;

    if (external != NULL) {
        for (i = 0; i < xair_cfg_call_site_count(cfg); ++i) {
            const xair_cfg_call_site *site = xair_cfg_get_call_site(cfg, i);
            if (site && site->edge < edges && (site->flags & XAIR_CALL_SITE_IMPORT))
                external[site->edge] = 1;
        }
    }
    for (i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
        const xair_indirect_resolution *r = xair_cfg_get_indirect(cfg, i);
        const xair_cfg_edge *edge;
        if (r == NULL) continue;
        if (r->candidate_count) {
            total = r->candidate_count > SIZE_MAX - total ? SIZE_MAX : total + r->candidate_count;
            continue;
        }
        edge = xair_cfg_get_edge(cfg, r->edge);
        if (edge && edge->kind == XAIR_EDGE_INDIRECT_CALL) {
            ++calls;
            if (external && r->edge < edges && external[r->edge]) ++imports;
        } else if (edge && edge->kind == XAIR_EDGE_INDIRECT_JUMP) {
            ++jumps;
        } else {
            ++other;
        }
    }
    printf("\"indirect_candidates\":%llu,\"unresolved_transfers\":{"
        "\"calls\":%llu,\"jumps\":%llu,\"other\":%llu,\"calls_marked_external\":",
        (unsigned long long)total, (unsigned long long)calls, (unsigned long long)jumps,
        (unsigned long long)other);
    if (external == NULL && calls) printf("null");
    else printf("%llu", (unsigned long long)imports);
    printf("},");
    free(external);
    print_indirect_coverage(cfg, 1, 0);
}

static size_t opaque_families(
    const xair_cfg *cfg, xair_opaque_family families[XAIR_MAX_OPAQUE_FAMILIES],
    uint64_t *out_overflow) {
    const xair_module *module = xair_cfg_module(cfg);
    size_t count = 0;
    size_t op_index;

    *out_overflow = 0;
    if (module == NULL) return 0;
    for (op_index = 0; op_index < xair_module_op_count(module); ++op_index) {
        xair_op_view_v3 op;
        xair_op_attributes attributes;
        const char *semantic_name;
        size_t family_index;

        if (xair_module_get_op_v3(module, (xair_op_id)op_index, &op) != XAIR_OK ||
            (op.opcode != XAIR_OP_OPAQUE_PURE && op.opcode != XAIR_OP_OPAQUE_EFFECT) ||
            xair_op_attributes_get(module, (xair_op_id)op_index, &attributes) != XAIR_OK) {
            continue;
        }
        semantic_name = attributes.semantic_id == NULL ? "unknown" : attributes.semantic_id;
        for (family_index = 0; family_index < count; ++family_index) {
            if (strcmp(families[family_index].name, semantic_name) == 0) break;
        }
        if (family_index < count) {
            ++families[family_index].count;
        } else if (count < XAIR_MAX_OPAQUE_FAMILIES) {
            families[count].name = semantic_name;
            families[count].count = 1;
            ++count;
        } else {
            ++*out_overflow;
        }
    }
    return count;
}

static xair_status read_cache(const char *path, xair_blob *blob) {
    FILE *file;
    long length;

    memset(blob, 0, sizeof(*blob));
    file = fopen(path, "rb");
    if (file == NULL) return XAIR_ERR_BAD_ARG;
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0 ||
        length > 512L * 1024L * 1024L || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return XAIR_ERR_RANGE;
    }
    blob->data = (uint8_t *)malloc(length == 0 ? 1u : (size_t)length);
    if (blob->data == NULL) { fclose(file); return XAIR_ERR_OOM; }
    blob->size = (size_t)length;
    if (blob->size != 0 && fread(blob->data, 1u, blob->size, file) != blob->size) {
        fclose(file);
        xair_blob_destroy(blob);
        return XAIR_ERR_RANGE;
    }
    fclose(file);
    return XAIR_OK;
}

static xair_status write_cache(const char *path, const xair_cfg *cfg) {
    xair_blob blob;
    FILE *file;
    char *temporary;
    size_t temporary_size;
    unsigned long process_id;
    xair_status status = xair_cfg_serialize(cfg, &blob);

    if (status != XAIR_OK) return status;
    temporary_size = strlen(path) + 48u;
    temporary = (char *)malloc(temporary_size);
    if (temporary == NULL) { xair_blob_destroy(&blob); return XAIR_ERR_OOM; }
#if defined(_WIN32)
    process_id = (unsigned long)_getpid();
#else
    process_id = (unsigned long)getpid();
#endif
    if (snprintf(temporary, temporary_size, "%s.tmp.%lu", path, process_id) < 0) {
        free(temporary); xair_blob_destroy(&blob); return XAIR_ERR_RANGE;
    }
    file = fopen(temporary, "wb");
    if (file == NULL) { free(temporary); xair_blob_destroy(&blob); return XAIR_ERR_BAD_ARG; }
    if (blob.size != 0 && fwrite(blob.data, 1u, blob.size, file) != blob.size) status = XAIR_ERR_RANGE;
    if (status == XAIR_OK && fflush(file) != 0) status = XAIR_ERR_RANGE;
#if defined(_WIN32)
    if (status == XAIR_OK && _commit(_fileno(file)) != 0) status = XAIR_ERR_RANGE;
#else
    if (status == XAIR_OK && fsync(fileno(file)) != 0) status = XAIR_ERR_RANGE;
#endif
    if (fclose(file) != 0 && status == XAIR_OK) status = XAIR_ERR_RANGE;
    if (status == XAIR_OK) {
#if defined(_WIN32)
        if (!MoveFileExA(temporary, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            status = XAIR_ERR_RANGE;
#else
        if (rename(temporary, path) != 0) status = XAIR_ERR_RANGE;
#endif
    }
    if (status != XAIR_OK) (void)remove(temporary);
    free(temporary);
    xair_blob_destroy(&blob);
    return status;
}

static int analyze_binary(
    const char *path, const char *cache_path, int json,
    xair_cfg_profile profile, int graph_only) {
    xair_binary_view binary;
    xair_binary_load_options load_options;
    xair_analysis_result load_result;
    xair_diagnostic diagnostic;
    xair_cfg_options options;
    xair_cfg_builder *builder = NULL;
    xair_cfg *cfg = NULL;
    xair_cfg_stats stats;
    xair_analysis_result cfg_result;
    const xair_cfg_completeness *completeness;
    xair_status status;
    size_t i;
    uint64_t exact_instructions = 0;
    uint64_t opaque_instructions = 0;
    uint64_t exact_block_instructions = 0;
    uint64_t failed_instructions = 0;
    uint64_t skipped_instructions = 0;
    uint64_t unique_instructions = 0;
    uint64_t decoded_attempts = 0;
    uint64_t analyzed_instruction_population = 0;
    xair_opaque_family families[XAIR_MAX_OPAQUE_FAMILIES];
    size_t family_count;
    uint64_t family_overflow;
    int cache_hit = 0;
    layout_observations layout;
    int exit_code = 1;

    memset(&binary, 0, sizeof(binary));
    memset(&stats, 0, sizeof(stats));
    xair_binary_load_options_init(&load_options);
    status = xair_binary_view_load_path_ex(path, &load_options, &binary, &load_result, &diagnostic);
    if (status != XAIR_OK) {
        fprintf(stderr, "load failed: %s (%s)\n", xair_status_name(status), diagnostic.message);
        goto done;
    }
    xair_cfg_options_init(&options, profile);
    options.arch = binary.arch;
    options.entry = binary.entry;
    options.flags |= XAIR_CFG_BUILD_BINARY_WIDE_RECURSIVE;
    if (graph_only) {
        options.flags |= XAIR_CFG_BUILD_SKIP_IR;
        if (profile == XAIR_CFG_PROFILE_FAST &&
            (binary.arch == XAIR_ARCH_X86_32 || binary.arch == XAIR_ARCH_X86_64)) {
            options.decoder = XAIR_CFG_DECODER_FAST_X86;
            options.max_block_bytes = 4096u;
        }
    }
    if (cache_path != NULL) {
        xair_blob cache_blob;

        if (read_cache(cache_path, &cache_blob) == XAIR_OK) {
            status = xair_cfg_deserialize(
                cache_blob.data, cache_blob.size,
                xair_cfg_binary_view_hash(&binary), xair_cfg_options_hash(&options),
                &cfg, NULL);
            xair_blob_destroy(&cache_blob);
            if (status == XAIR_OK) cache_hit = 1;
        }
    }
    if (!cache_hit) {
        status = xair_cfg_builder_create(&binary, &options, &builder);
        if (status != XAIR_OK) {
            fprintf(stderr, "CFG builder creation failed: %s\n", xair_status_name(status));
            goto done;
        }
        status = xair_cfg_build_ex(builder, &cfg, &stats, &cfg_result, &diagnostic);
        if (status != XAIR_OK) {
            fprintf(stderr, "CFG build failed: %s (%s)\n", xair_status_name(status), diagnostic.message);
            goto done;
        }
        if (cache_path != NULL && write_cache(cache_path, cfg) != XAIR_OK) {
            fprintf(stderr, "warning: unable to update CFG cache\n");
        }
    }
    completeness = xair_cfg_completeness_summary(cfg);
    for (i = 0; i < xair_cfg_node_count(cfg); ++i) {
        const xair_cfg_node *node = xair_cfg_get_node(cfg, (xair_cfg_node_id)i);
        uint64_t node_instructions;
        uint64_t node_opaque;

        if (node == NULL) continue;
        node_instructions = node->instruction_count;
        node_opaque = node->opaque_instruction_count <= node->instruction_count
            ? node->opaque_instruction_count : node->instruction_count;
        if (node->semantic_coverage == XAIR_CFG_SEMANTICS_EXACT)
            exact_block_instructions += node_instructions - node_opaque;
        unique_instructions += node_instructions;
        opaque_instructions += node_opaque;
        exact_instructions += node_instructions - node_opaque;
    }
    stats.call_sites = xair_cfg_call_site_count(cfg);
    decoded_attempts = stats.instructions_decoded;
    if (unique_instructions > exact_instructions + opaque_instructions) {
        failed_instructions =
            unique_instructions - exact_instructions - opaque_instructions;
    }
    if (!cache_hit && decoded_attempts > unique_instructions) {
        skipped_instructions = decoded_attempts - unique_instructions;
        analyzed_instruction_population = decoded_attempts;
    } else {
        analyzed_instruction_population = unique_instructions;
    }
    family_count = opaque_families(cfg, families, &family_overflow);
    layout = inspect_layout(&binary);
    if (json) {
        putchar('{');
        print_diagnostics(completeness, graph_only, layout);
        print_transfer_counts(cfg);
        printf("\"build_stats_available\":%s,\"instruction_accounting\":{"
            "\"exact_block_instructions\":%llu,\"nonopaque_in_incomplete_blocks\":%llu,"
            "\"lift_failures_measured\":false},",
            cache_hit ? "false" : "true", (unsigned long long)exact_block_instructions,
            (unsigned long long)(exact_instructions - exact_block_instructions));
        printf(
            "\"status\":\"ok\",\"format\":\"%s\",\"arch\":\"%s\","
            "\"entry\":%llu,\"image_base\":%llu,\"fingerprint\":%llu,"
            "\"binary_hash\":%llu,\"functions\":%llu,\"nodes\":%llu,"
            "\"edges\":%llu,"
            "\"analysis_incomplete\":%s,\"cache_hit\":%s,"
            "\"semantic_coverage\":{\"exact_instructions\":%llu,"
            "\"opaque_instructions\":%llu,\"failed_instructions\":%llu,"
            "\"unique_instructions\":%llu,",
            xair_binary_format_name(binary.format), xair_arch_name(binary.arch),
            (unsigned long long)binary.entry, (unsigned long long)binary.image_base,
            (unsigned long long)xair_cfg_stored_fingerprint(cfg),
            (unsigned long long)xair_cfg_binary_hash(cfg),
            (unsigned long long)xair_cfg_function_count(cfg),
            (unsigned long long)xair_cfg_node_count(cfg),
            (unsigned long long)xair_cfg_edge_count(cfg),
            completeness == NULL || !completeness->complete ? "true" : "false",
            cache_hit ? "true" : "false",
            (unsigned long long)exact_instructions,
            (unsigned long long)opaque_instructions,
            (unsigned long long)failed_instructions,
            (unsigned long long)unique_instructions);
        if (cache_hit) {
            printf("\"skipped_instructions\":null,\"decoded_attempts\":null,"
                   "\"analyzed_instruction_population\":null},");
        } else {
            printf("\"skipped_instructions\":%llu,\"decoded_attempts\":%llu,"
                   "\"analyzed_instruction_population\":%llu},",
                   (unsigned long long)skipped_instructions,
                   (unsigned long long)decoded_attempts,
                   (unsigned long long)analyzed_instruction_population);
        }
        printf("\"opaque_families\":{");
        for (i = 0; i < family_count; ++i) {
            if (i != 0) putchar(',');
            print_json_string(families[i].name);
            printf(":%llu", (unsigned long long)families[i].count);
        }
        if (family_overflow != 0) {
            printf("%s\"other\":%llu", family_count == 0 ? "" : ",",
                (unsigned long long)family_overflow);
        }
        printf("},\"stats\":{\"unique_instructions\":%llu,"
               "\"failed_instructions\":%llu,\"call_sites\":%llu,",
               (unsigned long long)unique_instructions,
               (unsigned long long)failed_instructions,
               (unsigned long long)stats.call_sites);
        if (cache_hit) {
            printf("\"instructions_decoded\":null,\"bytes_decoded\":null,"
                   "\"decoded_attempts\":null,\"skipped_instructions\":null,"
                   "\"analyzed_instruction_population\":null,"
                   "\"unsupported_blocks\":null,\"peak_memory_bytes\":null}}\n");
        } else {
            printf("\"instructions_decoded\":%llu,\"bytes_decoded\":%llu,"
                   "\"decoded_attempts\":%llu,\"skipped_instructions\":%llu,"
                   "\"analyzed_instruction_population\":%llu,"
                   "\"unsupported_blocks\":%llu,\"peak_memory_bytes\":%llu}}\n",
                   (unsigned long long)stats.instructions_decoded,
                   (unsigned long long)stats.bytes_decoded,
                   (unsigned long long)decoded_attempts,
                   (unsigned long long)skipped_instructions,
                   (unsigned long long)analyzed_instruction_population,
                   (unsigned long long)stats.unsupported_blocks,
                   (unsigned long long)stats.peak_memory_bytes);
        }
    } else {
        printf("format=%s arch=%s entry=0x%llx\n", xair_binary_format_name(binary.format),
            xair_arch_name(binary.arch), (unsigned long long)binary.entry);
        printf("functions=%llu blocks=%llu edges=%llu instructions=%llu\n",
            (unsigned long long)xair_cfg_function_count(cfg),
            (unsigned long long)xair_cfg_node_count(cfg),
            (unsigned long long)xair_cfg_edge_count(cfg),
            (unsigned long long)analyzed_instruction_population);
        if (cache_hit) {
            printf("exact=%llu opaque=%llu failed=%llu skipped=unavailable decoded_attempts=unavailable complete=%s fingerprint=0x%llx\n",
                (unsigned long long)exact_instructions,
                (unsigned long long)opaque_instructions,
                (unsigned long long)failed_instructions,
                completeness != NULL && completeness->complete ? "yes" : "no",
                (unsigned long long)xair_cfg_stored_fingerprint(cfg));
        } else {
            printf("exact=%llu opaque=%llu failed=%llu skipped=%llu decoded_attempts=%llu complete=%s fingerprint=0x%llx\n",
                (unsigned long long)exact_instructions,
                (unsigned long long)opaque_instructions,
                (unsigned long long)failed_instructions,
                (unsigned long long)skipped_instructions,
                (unsigned long long)decoded_attempts,
                completeness != NULL && completeness->complete ? "yes" : "no",
                (unsigned long long)xair_cfg_stored_fingerprint(cfg));
        }
        printf("packing=unassessed writable_executable=%d duplicate_names=%d overlaps=%d\n",
            layout.writable_executable, layout.duplicate_names, layout.overlaps);
        if (completeness != NULL)
            printf("graph_only=%d partial_blocks=%llu opaque_blocks=%llu unresolved_indirects=%llu skipped_items=%llu\n",
                graph_only, (unsigned long long)completeness->nodes_partial,
                (unsigned long long)completeness->nodes_opaque,
                (unsigned long long)completeness->unresolved_indirects,
                (unsigned long long)completeness->skipped_items);
    }
    exit_code = 0;

done:
    xair_cfg_destroy(cfg);
    xair_cfg_builder_destroy(builder);
    xair_binary_view_destroy(&binary);
    return exit_code;
}

int main(int argc, char **argv) {
    int json = 0;
    int graph_only = 0;
    const char *cache_path = NULL;
    xair_cfg_profile profile = XAIR_CFG_PROFILE_BALANCED;
    int index;

    if (argc >= 2 && strcmp(argv[1], "--version") == 0) {
        if (argc == 3 && strcmp(argv[2], "--json") == 0) json = 1;
        else if (argc != 2) { usage(argv[0]); return 2; }
        return print_version(json);
    }
    if (argc < 3 || strcmp(argv[1], "analyze") != 0) {
        usage(argv[0]);
        return 2;
    }
    for (index = 2; index + 1 < argc; ++index) {
        if (strcmp(argv[index], "--json") == 0) json = 1;
        else if (strcmp(argv[index], "--graph-only") == 0) graph_only = 1;
        else if (strcmp(argv[index], "--cache") == 0 && index + 2 < argc) cache_path = argv[++index];
        else if (strcmp(argv[index], "--fast") == 0) profile = XAIR_CFG_PROFILE_FAST;
        else if (strcmp(argv[index], "--balanced") == 0) profile = XAIR_CFG_PROFILE_BALANCED;
        else if (strcmp(argv[index], "--exhaustive") == 0) profile = XAIR_CFG_PROFILE_EXHAUSTIVE;
        else { usage(argv[0]); return 2; }
    }
    return analyze_binary(argv[argc - 1], cache_path, json, profile, graph_only);
}
