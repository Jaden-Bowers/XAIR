/* Frozen client header from 5d032e8. Do not synchronize with the current API. */
#pragma once
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct xair_verify_session xair_verify_session;
typedef enum { XV_UNKNOWN, XV_REACHABLE, XV_UNREACHABLE } xv_verdict;
typedef enum { XV_ABSENT, XV_ACCEPTED, XV_REJECTED, XV_INCOMPLETE } xv_proposal;
typedef enum { XV_EQ, XV_NE, XV_LT, XV_LE, XV_GT, XV_GE } xv_comparison;
typedef struct {
    const char *location; /* label, #index, $return (unique return), or $exit (any normal return) */
    const char *slot;     /* name or #index. At $exit use $written, $changed, or $released (assumes
                             individually freeable input roots unless owned_parameter is set) with EQ/NE 0 or 1. */
    xv_comparison comparison;
    uint64_t value; /* raw bits. Pointer EQ/NE uses 0 for null, or a listed heap object ID. */
} xv_predicate;
typedef struct {
    const char *parameter;
    uint64_t lo, hi;
} xv_range;
typedef struct {
    const char *parameter, *owner; /* both entry record pointers */
} xv_alias;
typedef struct {
    const char *const *files;
    size_t file_count;
    const char *entry;
    int graph_json;
    const char *const *flags;
    size_t flag_count;
    const char *cache_dir;   /* optional private directory */
    size_t max_ir_bytes;     /* decoded IR budget. Zero selects default */
    int distinct_objects;    /* bind supported entry record pointers to separate,
                               live nonnull objects with symbolic integer fields
                               and initially null pointer fields */
    const xv_alias *aliases; /* optional exceptions to distinct_objects */
    size_t alias_count;
    unsigned heap_objects;    /* 1..255 per type within the input budget, 0 disables input heap */
    unsigned buffer_elements; /* scalar elements per heap object, zero selects one */
    const char
        *owned_parameter; /* optional heap parameter transferring ownership of its selected root */
} xv_config;
typedef struct {
    xv_predicate target;
    int after;
    const xv_range *ranges;
    size_t range_count;
    const uint64_t *witness; /* concrete argument vector when supplied */
    size_t witness_count;
    const uint32_t *trace; /* optional outer-frame PC sequence through target */
    size_t trace_count;
    const xv_predicate *invariants;
    size_t invariant_count;
    unsigned timeout_ms, max_steps, max_cases; /* zero selects defaults */
    int replay_only;                           /* disable automatic theorem solvers */
    const xv_predicate *conditions; /* conjunction with target at the same location and phase */
    size_t condition_count;
    const xv_predicate *waypoints; /* ordered earlier entry-frame visits, before each instruction */
    size_t waypoint_count;
} xv_request;
typedef struct {
    xv_verdict verdict;
    xv_proposal proposal;
    /* Pointers valid until next query on this session or close. */
    const char *reason, *proof, *scope;
    const uint64_t *witness;
    size_t witness_count;
    const uint32_t *trace;
    size_t trace_count;
    uint64_t steps, cases, cache_hits, summaries, elapsed_us, ir_bytes, functions;
    uint64_t solver_us, replay_us;
    const char *ownership_candidates; /* observed input aliases, never an implicit transfer */
} xv_result;
/* A session owns one immutable source snapshot. Use one thread per session.
 * On failure open returns NULL and writes a diagnostic if space is supplied. */
xair_verify_session *xair_verify_open(const xv_config *, char *error, size_t capacity);
const char *xair_verify_listing(xair_verify_session *);
xv_result xair_verify_check(xair_verify_session *, const xv_request *);
void xair_verify_close(xair_verify_session *);

/* ABI 1 freezes the layouts above and this table. Future incompatible
 * layouts must use a new table and preserve the v1 adapters. */
#define XAIR_VERIFY_ABI_V1 1u
typedef struct {
    uint32_t version;
    xair_verify_session *(*open)(const xv_config *, char *, size_t);
    const char *(*listing)(xair_verify_session *);
    int (*check)(xair_verify_session *, const xv_request *, xv_result *);
    void (*close)(xair_verify_session *);
} xv_api_v1;
/* Returns a static table, or NULL on version or layout mismatch. */
const xv_api_v1 *xair_verify_get_api(uint32_t version, size_t table_bytes,
                                    size_t config_bytes, size_t request_bytes, size_t result_bytes);
static inline const xv_api_v1 *xair_verify_v1(void) {
    return xair_verify_get_api(XAIR_VERIFY_ABI_V1, sizeof(xv_api_v1), sizeof(xv_config),
                               sizeof(xv_request), sizeof(xv_result));
}
#ifdef __cplusplus
}
#endif
