#pragma once
#include "source.hpp"

namespace flow {
// Opt-in, closed-world lists for virtual methods. The profile supplies
// hierarchy information absent from XAIR v1. Source definitions still
// have to be present, compatible and visible to the caller.
class VirtualDispatch {
    std::unordered_map<std::string, std::vector<std::string>> slots;
    std::unordered_map<std::string, std::string> signatures;

  public:
    void load(const std::string &);
    void observe(const Source &);
    void attach(Source &, Id, const std::string &) const;
    bool empty() const { return slots.empty(); }
};
std::vector<std::string> dispatchReferences(const Source &, Id);
void expandDispatch(Source &, Id, const std::vector<std::string> &);
} // namespace flow
