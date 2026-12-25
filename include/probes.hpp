#pragma once

#include "win.hpp"

#include <cstdint>

namespace probes {

bool hook(const char* name, void* real, void** out);
void prepare_dr_watch();
void start_dr_arming();
// Periodic reset of the stock DR watchpoint on newly created client threads;
// driven by the existing violation watchdog so no extra helper thread exists.
void service_dr_arming();
// Registers an LdrDllNotification callback so DLLs loaded past the wrapper
// hooks are still observed; self/hidden module loads are queued for hiding.
bool start_ldr_notify();
void service_ldr_notify();
struct LdrNotifyStats {
    uint32_t loads = 0;
    uint32_t unloads = 0;
    uint32_t matched_self = 0;
    uint32_t hidden = 0;
    uint32_t dropped = 0;
};
LdrNotifyStats ldr_notify_stats();
struct DrArmStats {
    uint32_t sweeps = 0;
    uint32_t armed = 0;
    uint32_t verified = 0;
    uint32_t repaired = 0;
    uint32_t cleared = 0;
};
DrArmStats dr_arming_stats();
// Test surfaces for the DR arming helpers.
bool arm_thread_dr_test(DWORD tid, uint64_t target);
bool query_thread_dr_test(DWORD tid, uint64_t& dr0, uint64_t& dr7);
bool clear_thread_dr_test(DWORD tid);
// Queries the kernel for a region's state through the original NtQueryVirtualMemory
// entry, bypassing hidden-region masking (for internal watchdog use only).
bool query_committed_raw(const void* addr);
bool nt_selftest(uint8_t* base);
bool nt_install_check(void* gpa_ptr);
bool install_nt_inline();
size_t populate_nt_ssn_map();
void* nt_wrapper_for_ssn(uint32_t ssn);
uint32_t raw_stub_ssn(const uint8_t* bytes, size_t len);
size_t install_raw_syscall_guard(uint8_t* base);
// Plans an ntdll prologue patch: compact 5-byte rel32 jump to a cave thunk
// when reachable, otherwise the legacy 16-byte absolute jump. Returns the
// number of bytes written into `out` (5 or 16), or 0 on invalid input.
size_t nt_patch_plan(uint8_t out[16], const uint8_t orig[16], uintptr_t stub_addr, uintptr_t wrap_addr,
                     uintptr_t thunk_addr);
bool find_nt_text_cave(uint8_t* module_base, size_t need, uintptr_t& cave, size_t& avail);
struct RawStubInfo {
    uint32_t ssn = 0xFFFFFFFFu;
    uint8_t len = 0;
    uint8_t style = 0; // 0 canonical, 1 canonical indirect, 2 relative jmp, 3 reordered, 4 reordered indirect
};
bool raw_stub_detect(const uint8_t* bytes, size_t len, RawStubInfo& out);
struct RawSyscallStats {
    uint32_t scans = 0;
    uint32_t regions_seen = 0;
    uint32_t stubs_found = 0;
    uint32_t stubs_patched = 0;
    uint32_t stubs_skipped = 0;
    uint32_t stubs_indirect = 0;
};
// Baseline/new-region scanner for canonical direct-syscall stubs.
size_t scan_raw_syscall_surveillance();
void service_raw_syscall_surveillance();
void reset_raw_syscall_surveillance();
RawSyscallStats raw_syscall_stats();
struct IntegrityStats {
    uint32_t checks = 0;
    uint32_t monitored = 0;
    uint32_t mismatches = 0;
    uint32_t repaired = 0;
    uint32_t thunk_bad = 0;
};
// Verifies every installed ntdll patch and its cave thunk; optionally repairs
// drifted bytes in place.
IntegrityStats verify_nt_integrity(bool repair);
// Emulator-owned patches (payload code patches, hooked IAT slots, hook
// trampolines, raw-syscall stubs and relays). Registered right after each
// patch is applied; the watchdog verifies and repairs them alongside ntdll.
struct EmuIntegrityStats {
    uint32_t monitored = 0;
    uint32_t mismatches = 0;
    uint32_t repaired = 0;
};
// Registers `len` expected bytes at `addr` (1..32). Re-registering the same
// address replaces the expected bytes and does not add a slot. Returns false
// for invalid arguments or when the registry is full.
bool register_emu_patch(const void* addr, const void* expected, size_t len);
// Removes a previously registered address (hook removal / test cleanup).
void unregister_emu_patch(const void* addr);
// Drops every emulator integrity record; test-only.
void reset_emu_integrity();
EmuIntegrityStats verify_emu_integrity(bool repair);
struct PatchOp {
    uint8_t* addr = nullptr;
    const uint8_t* orig = nullptr;
    const uint8_t* patch = nullptr;
    size_t len = 0;
};
// Applies a set of code patches, verifies all of them and rolls back every
// applied patch when any step fails.
bool patch_transaction_apply(const PatchOp* ops, size_t count, size_t* applied_out);
// Runs an apply/verify/forced-failure/rollback cycle on a private page.
bool patch_transaction_selftest();

bool dir_entry_layout_for(uint32_t cls, uint32_t& name_len_off, uint32_t& name_off);
void filter_directory_raw(void* buffer, uint32_t& bytes, uint32_t cls);
void filter_modules(void* info, uint32_t len, uintptr_t hidden);
// Hides other RobloxPlayerBeta.exe entries from a SYSTEM_PROCESS_INFORMATION
// (NtQuerySystemInformation class 5) linked list, in place. Returns the new
// returned length; the list stays walkable from the buffer head.
uint32_t filter_process_information(void* info, uint32_t len, uint32_t own_pid);
// Multi-instance singleton object name isolation; test surface for the same
// helpers the kernel32 and ntdll hooks use. isolate_object_name_w_test returns
// `name` unchanged when no isolation applies or the `_<pid>` suffix is already
// present, otherwise returns `out` holding the process-scoped name.
bool is_singleton_name_a_test(const char* name);
bool is_singleton_name_w_test(const wchar_t* name);
const wchar_t* isolate_object_name_w_test(const wchar_t* name, wchar_t (&out)[MAX_PATH]);
uintptr_t wrapper_for(const char* symbol);
bool is_self_module_name_a(const char* name);
bool is_self_module_name_w(const wchar_t* name);
uint64_t smooth_timing_step(uint64_t prev_real, uint64_t cur_real, uint64_t prev_virt, uint64_t max_jump,
                            uint64_t clamp_step);

} // namespace probes
