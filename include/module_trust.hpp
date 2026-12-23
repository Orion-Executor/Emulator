#pragma once

#include <cstddef>
#include <cstdint>

namespace module_trust {

constexpr uint32_t MAX_SLOTS = 8;

// Bounded, one-shot claim for the whole load batch. Fails when the cap is hit.
bool try_claim(uint32_t count);
uint32_t claimed();
void reset();

// Checks the file's Authenticode signature and, when valid, returns the
// SHA-256 thumbprint of the leaf signing certificate in signer[32].
enum class SignatureStatus : uint32_t {
    Invalid = 0,
    Unsigned = 1,
    Valid = 2,
    Unavailable = 3,
};
SignatureStatus verify_signature(const wchar_t* path, uint8_t signer[32]);

struct Stats {
    uint32_t checks = 0;
    uint32_t allowed = 0;
    uint32_t rejected = 0;
    uint32_t signed_valid = 0;
    uint32_t unsigned_files = 0;
    uint32_t invalid = 0;
    uint32_t pin_matched = 0;
    uint32_t signer_matched = 0;
};

// Monotonic trust decision counters, safe to read from any thread.
Stats stats();
void reset_stats();

// Hashes the file and compares it with the configured pin list. With no pins
// configured the load is allowed and reported as unpinned, unless
// module_require_signed or signer pins demand a valid signature.
bool allowed(const wchar_t* path);

// Starts a bounded watcher for one loaded module. Repeated calls are safe.
void watch(void* module, const wchar_t* path);

// Signals every watcher to exit. Called on DLL detach.
void stop();

// Test surface for the pin text parser.
bool parse_pins(const wchar_t* text, size_t len, uint8_t (*out)[32], size_t cap, size_t& count);

// Memory integrity helpers used by the watcher and covered by unit tests.
bool hash_module_memory(uintptr_t base, size_t size, uint8_t out[32]);
bool module_permissions_clean(uintptr_t base, size_t size);

} // namespace module_trust
