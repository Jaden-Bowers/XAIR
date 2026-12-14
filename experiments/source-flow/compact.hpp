#pragma once
#include "source.hpp"
#include "writes.hpp"

namespace flow {
class CompactProject {
    struct Signature {
        struct Forward {
            Id output, selector, slot;
            std::string lookup, consumer;
        };
        std::vector<Forward> forwards;
        Mask selectionOnly = 0;
        std::string unit;
        bool readonly = true;
        bool variadic = false;
        Id params = 0, output = none, getter = none;
        std::string member, ownerType;
        std::string globalKey, globalName, globalType;
        Id globalSource = none;
        std::vector<Id> from;
        // Callee argument index to wrapper parameter for direct relays.
        std::vector<Id> relay;
        bool reference = false, accumulate = false;
        std::vector<Id> refs;
        std::vector<std::string> calls;
        Destinations writes;
        std::vector<WriteSite> sites;
    };
    std::unordered_map<std::string, Id> symbols;
    std::unordered_map<std::string, std::string> scoped;
    void bind(const std::string &, std::string &) const;
    std::vector<Signature> summaries;
    struct Allocator {
        std::string anchor, slot, alias, canonical, kind;
        Id argc;
    };
    std::vector<Allocator> allocators;
    std::string allocator(const Source &, const Node &, std::vector<std::string> &) const;
    struct Callback {
        std::string anchor, storage, slot, alias, role, owner, canonical;
        Id arity;
        Mask outputs;
    };
    std::vector<Callback> callbacks;
    const Callback *contract(const Source &, const Node &) const;

  public:
    void loadAllocators(const std::string &);
    void loadCallbacks(const std::string &);
    void addHeader(const Source &, const std::vector<std::string> &);
    void bindHeaders(Source &) const;
    void record(const Source &);
    void finish();
    Source refine(Source s) const;
};
} // namespace flow
