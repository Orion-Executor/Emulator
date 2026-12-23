#pragma once

#include <cstdint>

namespace spoof {

// Calls a native function with up to four integer arguments through a
// synthetic frame chain built from ntdll gadgets. The callee's return address
// and intermediate frames never point into this module.
void* call4(void* fn, uint64_t a0 = 0, uint64_t a1 = 0, uint64_t a2 = 0, uint64_t a3 = 0);

// True once both ntdll gadgets are resolved and the dispatcher can be used.
bool ready();

} // namespace spoof
