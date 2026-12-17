#pragma once
#include "ir.hpp"

namespace xv {
Answer horn_program(const Program &, const Function &, const Goal &, unsigned timeout_ms);
}
