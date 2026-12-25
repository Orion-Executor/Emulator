#include "emu_control.hpp"
#include "config.hpp"
#include "detlog.hpp"
#include "init.hpp"
#include "module_trust.hpp"
#include "probes.hpp"
#include "profile.hpp"
#include "raknet_tap.hpp"
#include "response.hpp"
#include "state.hpp"
#include "win.hpp"

#include <cstring>

namespace emu_control {

namespace {

// The console flag is the only one whose bit has a side effect that has to follow
// the value immediately; every other live flag is read where it is used.
constexpr const char* K_CONSOLE_FLAG = "debug_console";

uint32_t clamp_u32(uint64_t v) {
    return v > 0xFFFFFFFFu ? 0xFFFFFFFFu : static_cast<uint32_t>(v);
}

const orion::emu_api::FlagInfo* find_flag(const char* name) {
    const orion::emu_api::FlagInfo* table = config::flag_table();
    const size_t count = config::flag_count();
    for (size_t i = 0; i < count; ++i) {
        if (table[i].name && std::strcmp(table[i].name, name) == 0) return &table[i];
    }
    return nullptr;
}

int api_flag_get(const char* name) {
    if (!name) return orion::emu_api::FLAG_UNKNOWN;
    const orion::emu_api::FlagInfo* flag = find_flag(name);
    if (!flag) return orion::emu_api::FLAG_UNKNOWN;
    return config::flag_get(flag->mask) ? 1 : 0;
}

int api_flag_set(const char* name, int value) {
    if (!name) return orion::emu_api::FLAG_UNKNOWN;
    const orion::emu_api::FlagInfo* flag = find_flag(name);
    if (!flag) return orion::emu_api::FLAG_UNKNOWN;

    const bool on = value != 0;
    config::flag_assign(flag->mask, on);
    if (std::strcmp(flag->name, K_CONSOLE_FLAG) == 0) {
        detlog::console_request(on ? 1 : 0);
    }
    return flag->effect == orion::emu_api::Effect::NextAttach ? orion::emu_api::FLAG_NEXT_ATTACH
                                                             : orion::emu_api::FLAG_LIVE;
}

uint32_t api_seed() {
    return state::seed();
}

int api_seed_set(const char* profile) {
    return config::seed_set(profile);
}

int api_console(int open) {
    return detlog::console_request(open);
}

int api_status(char* out, uint32_t cap) {
    if (!out) return -1;
    return detlog::status_text(out, static_cast<size_t>(cap));
}

const char* api_module_status() {
    return detlog::module_status();
}

int api_telemetry(orion::emu_api::Telemetry* out) {
    if (!out || out->size < 8) return 0;
    const uint32_t caller_size = out->size;
    orion::emu_api::Telemetry t{};
    t.size = static_cast<uint32_t>(sizeof(orion::emu_api::Telemetry));
    t.schema = 6;
    t.uptime_ms = detlog::boot_ms();

    detlog::Stats det{};
    detlog::det_stats(det);
    t.det_total = det.total;
    t.det_suspicious = det.suspicious;
    t.det_confirmed = det.confirmed;
    t.det_self_seen = det.self_seen;
    t.det_debug_checks = det.debug_checks;
    t.det_mem_scans = det.mem_scans;
    t.det_mod_enums = det.mod_enums;
    t.det_thread_stack = det.thread_stack;
    t.det_timing_probes = det.timing_probes;
    t.det_hwid_reads = det.hwid_reads;
    t.det_svc_events = det.svc_events;
    t.det_heat = detlog::det_heat();
    t.det_events = detlog::det_events();
    t.det_rate_drop = detlog::det_rate_drop();
    t.det_last_rva = det.last_rva;
    t.det_last_source = static_cast<uint32_t>(det.last_source);
    t.det_last_kind = static_cast<uint32_t>(det.last_kind);
    t.det_last_verdict = static_cast<uint32_t>(det.last_verdict);

    const response::Stats resp = response::stats();
    t.resp_triggers = resp.triggers;
    t.resp_suspicious = resp.suspicious;
    t.resp_confirmed = resp.confirmed;
    t.integrity_checks = resp.integrity_checks;
    t.integrity_mismatches = resp.integrity_mismatches;
    t.integrity_repairs = resp.integrity_repairs;
    t.integrity_checks_failed = resp.checks_failed;
    t.resp_last_trigger_ms = resp.last_trigger_ms;
    t.resp_boost_until_ms = resp.boost_until_ms;

    const probes::RawSyscallStats raw = probes::raw_syscall_stats();
    t.raw_scans = raw.scans;
    t.raw_regions = raw.regions_seen;
    t.raw_stubs_found = raw.stubs_found;
    t.raw_stubs_patched = raw.stubs_patched;
    t.raw_stubs_skipped = raw.stubs_skipped;
    t.raw_stubs_indirect = raw.stubs_indirect;

    const probes::IntegrityStats nt = probes::verify_nt_integrity(false);
    t.nt_monitored = nt.monitored;
    t.nt_mismatches = nt.mismatches;
    t.nt_thunk_bad = nt.thunk_bad;

    const probes::EmuIntegrityStats emu = probes::verify_emu_integrity(false);
    t.health_flags = (response::boost_active() ? 1u : 0u) | (nt.mismatches == 0 ? 2u : 0u) |
                     (emu.mismatches == 0 ? 4u : 0u);

    const module_trust::Stats trust = module_trust::stats();
    t.mod_trust_checks = trust.checks;
    t.mod_trust_allowed = trust.allowed;
    t.mod_trust_rejected = trust.rejected;
    t.mod_trust_signed_valid = trust.signed_valid;
    t.mod_trust_unsigned = trust.unsigned_files;
    t.mod_trust_invalid = trust.invalid;
    t.mod_trust_pin_matched = trust.pin_matched;
    t.mod_trust_signer_matched = trust.signer_matched;

    const probes::LdrNotifyStats ldr = probes::ldr_notify_stats();
    t.ldr_loads = ldr.loads;
    t.ldr_unloads = ldr.unloads;
    t.ldr_matched_self = ldr.matched_self;
    t.ldr_hidden = ldr.hidden;
    t.ldr_dropped = ldr.dropped;
    t.tls_callbacks_ran = init::tls_callbacks_ran();
    t.tls_callbacks_skipped = init::tls_callbacks_skipped();

    const probes::DrArmStats dr = probes::dr_arming_stats();
    t.dr_sweeps = dr.sweeps;
    t.dr_armed = dr.armed;
    t.dr_verified = dr.verified;
    t.dr_repaired = dr.repaired;
    t.dr_cleared = dr.cleared;

    const init::PebAuditStats peb = init::peb_audit_stats();
    t.peb_audit_checks = peb.checks;
    t.peb_audit_relinked = peb.relinked;

    const raknet_tap::Stats tap = raknet_tap::stats();
    t.tap_send_bytes = tap.send_bytes;
    t.tap_recv_bytes = tap.recv_bytes;
    t.tap_send_datagrams = clamp_u32(tap.send_datagrams);
    t.tap_recv_datagrams = clamp_u32(tap.recv_datagrams);
    t.tap_ack_datagrams = clamp_u32(tap.ack_datagrams);
    t.tap_nak_datagrams = clamp_u32(tap.nak_datagrams);
    t.tap_data_datagrams = clamp_u32(tap.data_datagrams);
    t.tap_other_datagrams = clamp_u32(tap.other_datagrams);
    t.tap_malformed_datagrams = clamp_u32(tap.malformed_datagrams);
    t.tap_frames = clamp_u32(tap.frames);
    t.tap_split_frames = clamp_u32(tap.split_frames);
    t.tap_app_packets = clamp_u32(tap.app_packets);
    t.tap_overlapped_completed = clamp_u32(tap.overlapped_completed);
    t.tap_overlapped_skipped = clamp_u32(tap.overlapped_skipped);
    t.tap_pending_overflows = clamp_u32(tap.pending_overflows);
    t.tap_top_app_id = tap.top_app_id;
    t.tap_top_app_count = clamp_u32(tap.top_app_count);

    const uint32_t copy = caller_size < sizeof(t) ? caller_size : static_cast<uint32_t>(sizeof(t));
    t.size = copy;
    std::memcpy(out, &t, copy);
    return 1;
}

uint32_t api_recent_events(orion::emu_api::TelemetryEvent* out, uint32_t cap) {
    if (!out || cap == 0) return 0;
    constexpr uint32_t MAX_BATCH = 64;
    if (cap > MAX_BATCH) cap = MAX_BATCH;
    detlog::DetEvent evs[MAX_BATCH]{};
    const uint32_t n = detlog::recent_events(evs, cap);
    for (uint32_t i = 0; i < n; ++i) {
        orion::emu_api::TelemetryEvent& dst = out[i];
        std::memset(&dst, 0, sizeof(dst));
        dst.tick = evs[i].tick;
        dst.caller = evs[i].caller;
        dst.a0 = evs[i].a0;
        dst.a1 = evs[i].a1;
        dst.a2 = evs[i].a2;
        dst.a3 = evs[i].a3;
        dst.tid = evs[i].tid;
        dst.kind = evs[i].kind;
        dst.source = evs[i].source;
        dst.verdict = evs[i].verdict;
        dst.seq = evs[i].seq;
    }
    return n;
}

uint32_t api_recent_events_filter(uint32_t source_mask, uint32_t kind, orion::emu_api::TelemetryEvent* out,
                                  uint32_t cap) {
    if (!out || cap == 0) return 0;
    constexpr uint32_t MAX_BATCH = 64;
    if (cap > MAX_BATCH) cap = MAX_BATCH;
    const uint16_t k = kind > 0xFFFFu ? 0xFFFFu : static_cast<uint16_t>(kind);
    detlog::DetEvent evs[MAX_BATCH]{};
    const uint32_t n = detlog::recent_events_filter(evs, cap, source_mask, k);
    for (uint32_t i = 0; i < n; ++i) {
        orion::emu_api::TelemetryEvent& dst = out[i];
        std::memset(&dst, 0, sizeof(dst));
        dst.tick = evs[i].tick;
        dst.caller = evs[i].caller;
        dst.a0 = evs[i].a0;
        dst.a1 = evs[i].a1;
        dst.a2 = evs[i].a2;
        dst.a3 = evs[i].a3;
        dst.tid = evs[i].tid;
        dst.kind = evs[i].kind;
        dst.source = evs[i].source;
        dst.verdict = evs[i].verdict;
        dst.seq = evs[i].seq;
    }
    return n;
}

uint32_t api_tap_recent(orion::emu_api::TapEvent* out, uint32_t cap) {
    if (!out || cap == 0) return 0;
    if (cap > raknet_tap::RECENT_CAP) cap = raknet_tap::RECENT_CAP;
    raknet_tap::Event evs[raknet_tap::RECENT_CAP]{};
    const uint32_t n = raknet_tap::recent(evs, cap);
    for (uint32_t i = 0; i < n; ++i) {
        orion::emu_api::TapEvent& dst = out[i];
        std::memset(&dst, 0, sizeof(dst));
        dst.tick_ms = evs[i].tick_ms;
        dst.seq = evs[i].seq;
        dst.datagram_size = evs[i].datagram_size;
        dst.datagram_seq = evs[i].datagram_seq;
        dst.frame_index = evs[i].frame_index;
        dst.app_len = evs[i].app_len;
        dst.direction = evs[i].direction;
        dst.flags = evs[i].flags;
        dst.reliability = evs[i].reliability;
        dst.app_id = evs[i].app_id;
        dst.split = evs[i].split;
    }
    return n;
}

uint32_t api_tap_histogram(uint32_t* out, uint32_t cap) {
    if (!out || cap == 0) return 0;
    return raknet_tap::app_histogram(out, cap);
}

orion::emu_api::Api build_api() {
    orion::emu_api::Api table{};
    table.version = orion::emu_api::VERSION;
    table.flag_count = static_cast<uint32_t>(config::flag_count());
    table.flags = config::flag_table();
    table.flag_get = api_flag_get;
    table.flag_set = api_flag_set;
    table.seed = api_seed;
    table.seed_set = api_seed_set;
    table.console = api_console;
    table.status = api_status;
    table.build = profile::CLIENT_BUILD;
    table.module_status = api_module_status;
    table.telemetry = api_telemetry;
    table.recent_events = api_recent_events;
    table.recent_events_filter = api_recent_events_filter;
    table.tap_recent = api_tap_recent;
    table.tap_histogram = api_tap_histogram;
    return table;
}

} // namespace

const orion::emu_api::Api* api() {
    static const orion::emu_api::Api kApi = build_api();
    return &kApi;
}

bool attach(void* module) {
    if (!module) return false;
    HMODULE handle = static_cast<HMODULE>(module);
    auto fn = reinterpret_cast<orion::emu_api::AttachFn>(GetProcAddress(handle, orion::emu_api::ATTACH_EXPORT));
    if (!fn) return false;
    fn(api());
    return true;
}

} // namespace emu_control
