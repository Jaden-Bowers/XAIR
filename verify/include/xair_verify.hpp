#pragma once
#include "xair_verify.h"
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace xair::verify {
// Owned copies survive another check or the destruction of a session.
struct Result {
    xv_verdict verdict;
    xv_proposal proposal;
    std::string reason, proof, scope, ownership_candidates;
    std::vector<uint64_t> witness;
    std::vector<uint32_t> trace;
    uint64_t steps, cases, cache_hits, summaries, elapsed_us, ir_bytes, functions, solver_us, replay_us;
};
class Session {
    const xv_api_v1 *api = xair_verify_v1();
    std::unique_ptr<xair_verify_session, decltype(&xair_verify_close)> handle{
        nullptr, api ? api->close : nullptr};
  public:
    explicit Session(const xv_config &cfg) {
        if (!api)
            throw std::runtime_error("XAIR verifier ABI mismatch");
        char error[1024]{};
        handle.reset(api->open(&cfg, error, sizeof(error)));
        if (!handle)
            throw std::runtime_error(error);
    }
    std::string listing() const {
        auto text = api->listing(handle.get());
        if (!text)
            throw std::runtime_error("missing verifier listing");
        return text;
    }
    Result check(const xv_request &q) {
        xv_result r{};
        if (!api->check(handle.get(), &q, &r))
            throw std::runtime_error("invalid verifier call");
        Result result{r.verdict, r.proposal, r.reason, r.proof, r.scope, r.ownership_candidates,
                      {}, {}, r.steps, r.cases, r.cache_hits, r.summaries, r.elapsed_us, r.ir_bytes,
                      r.functions, r.solver_us, r.replay_us};
        if (r.witness_count)
            result.witness.assign(r.witness, r.witness + r.witness_count);
        if (r.trace_count)
            result.trace.assign(r.trace, r.trace + r.trace_count);
        return result;
    }
};
} // namespace xair::verify
