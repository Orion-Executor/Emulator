#pragma once

#include "detlog.hpp"

#include <cstdint>

namespace response {

struct Stats {
    uint32_t triggers = 0;
    uint32_t suspicious = 0;
    uint32_t confirmed = 0;
    uint32_t integrity_checks = 0;
    uint32_t integrity_mismatches = 0;
    uint32_t integrity_repairs = 0;
    uint32_t checks_failed = 0;
    uint64_t last_trigger_ms = 0;
    uint64_t boost_until_ms = 0;
};

// Records a non-observed detection event. Lock-free and safe to call from
// detlog::det on any thread; actual repair work is deferred to service().
void observe(detlog::DetKind kind, detlog::DetVerdict verdict);

// Runs deferred adaptive actions and the periodic self-integrity check.
// Throttled; returns true when a repair or verification pass ran.
bool service();

// True while a recent detection event keeps the watchdog at its fast cadence.
bool boost_active();

Stats stats();
void reset();

} // namespace response
