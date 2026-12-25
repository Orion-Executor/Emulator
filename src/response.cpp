#include "response.hpp"

#include "detlog.hpp"
#include "probes.hpp"
#include "raknet_tap.hpp"
#include "state.hpp"
#include "violation.hpp"

#include <atomic>

namespace response {

namespace {

std::atomic<uint32_t> g_triggers{0};
std::atomic<uint32_t> g_suspicious{0};
std::atomic<uint32_t> g_confirmed{0};
std::atomic<uint32_t> g_checks{0};
std::atomic<uint32_t> g_mismatches{0};
std::atomic<uint32_t> g_repairs{0};
std::atomic<uint32_t> g_checks_failed{0};
std::atomic<uint64_t> g_last_trigger{0};
std::atomic<uint64_t> g_boost_until{0};
std::atomic<uint64_t> g_last_check{0};
std::atomic<uint32_t> g_pending{0};

constexpr uint64_t BOOST_MS = 15000;
constexpr uint64_t CHECK_NORMAL_MS = 5000;
constexpr uint64_t CHECK_BOOST_MS = 1000;

} // namespace

void observe(detlog::DetKind kind, detlog::DetVerdict verdict) {
    if (verdict == detlog::DetVerdict::Observed) return;
    g_triggers.fetch_add(1, std::memory_order_relaxed);
    if (verdict == detlog::DetVerdict::Suspicious) {
        g_suspicious.fetch_add(1, std::memory_order_relaxed);
    } else if (verdict == detlog::DetVerdict::Confirmed) {
        g_confirmed.fetch_add(1, std::memory_order_relaxed);
    }
    const uint64_t now = GetTickCount64();
    g_last_trigger.store(now, std::memory_order_relaxed);
    uint64_t until = g_boost_until.load(std::memory_order_acquire);
    while (now + BOOST_MS > until &&
           !g_boost_until.compare_exchange_weak(until, now + BOOST_MS, std::memory_order_acq_rel,
                                                std::memory_order_acquire)) {
    }
    uint32_t bits = 1u;
    if (kind == detlog::DetKind::SelfSeen || kind == detlog::DetKind::PatchFailed ||
        kind == detlog::DetKind::PatchReverted || kind == detlog::DetKind::RawSyscall ||
        kind == detlog::DetKind::StackWalk) {
        bits |= 2u;
    }
    g_pending.fetch_or(bits, std::memory_order_relaxed);
}

bool boost_active() {
    const uint64_t until = g_boost_until.load(std::memory_order_acquire);
    return until != 0 && GetTickCount64() < until;
}

bool service() {
    const uint64_t now = GetTickCount64();
    const uint32_t pending = g_pending.exchange(0, std::memory_order_acq_rel);
    const bool boosted = boost_active();
    const uint64_t last = g_last_check.load(std::memory_order_acquire);
    const uint64_t interval = (pending != 0 || boosted) ? CHECK_BOOST_MS : CHECK_NORMAL_MS;
    if (pending == 0 && last != 0 && now >= last && (now - last) < interval) return false;
    uint64_t expected = last;
    if (!g_last_check.compare_exchange_strong(expected, now, std::memory_order_acq_rel, std::memory_order_acquire)) {
        return false;
    }

    // Adaptive actions: repair ntdll patches, sweep DR watchpoints, rescan
    // raw stubs, and re-run the live Luau guard/profile refresh so the
    // detector noise also tightens the surfaces it probed.
    const probes::IntegrityStats st = probes::verify_nt_integrity(true);
    const probes::EmuIntegrityStats emu = probes::verify_emu_integrity(true);
    g_checks.fetch_add(1, std::memory_order_relaxed);
    g_mismatches.fetch_add(st.mismatches + emu.mismatches, std::memory_order_relaxed);
    g_checks_failed.fetch_add(st.mismatches + emu.mismatches, std::memory_order_relaxed);
    g_repairs.fetch_add(st.repaired + emu.repaired, std::memory_order_relaxed);
    if (st.mismatches != 0) {
        detlog::trace_fmt("response: integrity mismatch=%u repaired=%u monitored=%u", st.mismatches, st.repaired,
                          st.monitored);
    }
    if (emu.mismatches != 0) {
        detlog::trace_fmt("response: emu integrity mismatch=%u repaired=%u monitored=%u", emu.mismatches, emu.repaired,
                          emu.monitored);
    }
    raknet_tap::Summary tap{};
    if (raknet_tap::take_watchdog_summary(tap)) {
        detlog::trace_fmt("tap: tx=%llu rx=%llu bytes=%llu/%llu data=%llu ack=%llu frames=%llu app=%llu top=0x%02X:%llu",
                          static_cast<unsigned long long>(tap.send_datagrams),
                          static_cast<unsigned long long>(tap.recv_datagrams),
                          static_cast<unsigned long long>(tap.send_bytes),
                          static_cast<unsigned long long>(tap.recv_bytes),
                          static_cast<unsigned long long>(tap.data_datagrams),
                          static_cast<unsigned long long>(tap.ack_datagrams),
                          static_cast<unsigned long long>(tap.frames),
                          static_cast<unsigned long long>(tap.app_packets), tap.top_app_id,
                          static_cast<unsigned long long>(tap.top_app_count));
    }
    probes::service_dr_arming();
    if ((pending & 2u) != 0) probes::scan_raw_syscall_surveillance();
    violation::Snapshot snap{};
    violation::refresh(reinterpret_cast<uintptr_t>(state::base()), snap);
    return true;
}

Stats stats() {
    Stats s{};
    s.triggers = g_triggers.load(std::memory_order_acquire);
    s.suspicious = g_suspicious.load(std::memory_order_acquire);
    s.confirmed = g_confirmed.load(std::memory_order_acquire);
    s.integrity_checks = g_checks.load(std::memory_order_acquire);
    s.integrity_mismatches = g_mismatches.load(std::memory_order_acquire);
    s.integrity_repairs = g_repairs.load(std::memory_order_acquire);
    s.checks_failed = g_checks_failed.load(std::memory_order_acquire);
    s.last_trigger_ms = g_last_trigger.load(std::memory_order_acquire);
    s.boost_until_ms = g_boost_until.load(std::memory_order_acquire);
    return s;
}

void reset() {
    g_triggers.store(0, std::memory_order_release);
    g_suspicious.store(0, std::memory_order_release);
    g_confirmed.store(0, std::memory_order_release);
    g_checks.store(0, std::memory_order_release);
    g_mismatches.store(0, std::memory_order_release);
    g_repairs.store(0, std::memory_order_release);
    g_checks_failed.store(0, std::memory_order_release);
    g_last_trigger.store(0, std::memory_order_release);
    g_boost_until.store(0, std::memory_order_release);
    g_last_check.store(0, std::memory_order_release);
    g_pending.store(0, std::memory_order_release);
}

} // namespace response
