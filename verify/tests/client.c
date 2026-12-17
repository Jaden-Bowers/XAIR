#include "xair_verify.h"
#include <assert.h>
#include <stdio.h>
void test_c_client(const char *file) {
    const xv_api_v1 *api = xair_verify_v1();
    xv_config cfg = {0};
    xv_request q = {0};
    xv_result result = {0};
    xair_verify_session *s;
    uint64_t x = 1;
    char error[512];
    assert(api && api->version == 1);
    assert(!xair_verify_get_api(2, sizeof(*api), sizeof(cfg), sizeof(q), sizeof(result)));
    assert(!xair_verify_get_api(1, sizeof(*api), sizeof(cfg), sizeof(q)-1, sizeof(result)));
    assert(!api->check(NULL, &q, &result));
    cfg.files = &file;
    cfg.file_count = 1;
    cfg.entry = "swap32";
    s = api->open(&cfg, error, sizeof(error));
    if (!s) fprintf(stderr, "%s\n", error);
    assert(s && api->listing(s));
    q.target.location = "$return";
    q.target.slot = "$result";
    q.target.value = 16777216;
    q.witness = &x;
    q.witness_count = 1;
    assert(api->check(s, &q, &result));
    assert(result.verdict == XV_REACHABLE && result.proposal == XV_ACCEPTED);
    api->close(s);
}
