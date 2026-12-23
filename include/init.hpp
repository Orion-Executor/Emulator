#pragma once

#include "win.hpp"

#include <cstdint>

namespace init {

bool init();
bool prep();
bool ep();
bool ep_a(const void* target);
bool stack(void* old_addr, void* new_addr);
uint32_t scan(uint64_t cur, uint64_t top, uint64_t old_val, uint64_t new_val);
// Closes the gap a module leaves in the PEB when its header cannot be fetched.
bool shim_module_list();
DWORD WINAPI entry(LPVOID);

// TLS callback hardening: callback RVAs must fall inside an executable section
// of the restored image. Counters exposed for status/telemetry.
bool tls_callback_ok(uint8_t* base, uint32_t rva);
uint32_t tls_callbacks_ran();
uint32_t tls_callbacks_skipped();

// PEB/LDR coherence audit: walks the three loader lists and re-hides any
// hidden module that got re-linked; returns the number repaired this pass.
struct PebAuditStats {
    uint32_t checks = 0;
    uint32_t relinked = 0;
};
uint32_t peb_recheck_hidden();
PebAuditStats peb_audit_stats();

// Test helpers
void hide_module(HMODULE module);

} // namespace init
