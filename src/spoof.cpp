#include "spoof.hpp"

#include "win.hpp"

#include <atomic>
#include <cstring>
#include <mutex>

extern "C" void* emu_spoof_call(void* desc);

namespace spoof {

namespace {

struct Desc {
    void* fn;
    uint64_t a0, a1, a2, a3;
    uint64_t* fake_stack;
    uint64_t* pivot_slot;
};

std::atomic<void*> g_skip_gadget{nullptr};
std::atomic<void*> g_pivot_gadget{nullptr};
std::atomic<uint32_t> g_pivot_slot{0};
std::atomic<bool> g_resolved{false};
std::mutex g_resolve_mu;

alignas(64) thread_local uint8_t g_stack[32768];
thread_local bool g_in_use = false;

void resolve_gadgets() {
    if (g_resolved.load(std::memory_order_acquire)) return;
    std::lock_guard<std::mutex> lock(g_resolve_mu);
    if (g_resolved.load(std::memory_order_relaxed)) return;
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (!nt) return;
    const auto* base = reinterpret_cast<const uint8_t*>(nt);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return;
    const auto* ntheaders = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (ntheaders->Signature != IMAGE_NT_SIGNATURE) return;
    const size_t size = ntheaders->OptionalHeader.SizeOfImage;
    const uint8_t* text = nullptr;
    size_t text_len = 0;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(ntheaders);
    for (WORD i = 0; i < ntheaders->FileHeader.NumberOfSections; ++i, ++sec) {
        if (std::memcmp(sec->Name, ".text", 5) == 0) {
            text = base + sec->VirtualAddress;
            text_len = sec->Misc.VirtualSize;
            break;
        }
    }
    if (!text || text_len < 16 || text_len > size) return;

    // Epilogue gadget: add rsp, N; ret. N must skip the 32-byte home/shadow
    // area so the callee cannot corrupt the remaining synthetic chain.
    const uint8_t kSkip20[5] = {0x48, 0x83, 0xC4, 0x20, 0xC3};
    const uint8_t kSkip28[5] = {0x48, 0x83, 0xC4, 0x28, 0xC3};
    const uint8_t kPivot[2] = {0x5C, 0xC3}; // pop rsp; ret
    void* skip = nullptr;
    void* pivot = nullptr;
    uint32_t skip_delta = 0;
    for (size_t i = 0; i + 5 <= text_len; ++i) {
        if (!skip && std::memcmp(text + i, kSkip20, 5) == 0) {
            skip = const_cast<uint8_t*>(text + i);
            skip_delta = 0x20;
        } else if (!skip && std::memcmp(text + i, kSkip28, 5) == 0) {
            skip = const_cast<uint8_t*>(text + i);
            skip_delta = 0x28;
        }
        if (!pivot && std::memcmp(text + i, kPivot, 2) == 0) {
            pivot = const_cast<uint8_t*>(text + i);
        }
        if (skip && pivot) break;
    }
    if (!skip || !pivot || skip_delta < 0x20 || skip_delta > 0x28) return;
    g_skip_gadget.store(skip, std::memory_order_release);
    g_pivot_gadget.store(pivot, std::memory_order_release);
    g_pivot_slot.store(1u + skip_delta / 8u, std::memory_order_release);
    g_resolved.store(true, std::memory_order_release);
}

inline void* direct_call(void* fn, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    using Fn = void*(*)(uint64_t, uint64_t, uint64_t, uint64_t);
    return reinterpret_cast<Fn>(fn)(a0, a1, a2, a3);
}

} // namespace

bool ready() {
    resolve_gadgets();
    return g_resolved.load(std::memory_order_acquire);
}

void* call4(void* fn, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    if (!fn) return nullptr;
    if (!ready() || g_in_use) return direct_call(fn, a0, a1, a2, a3);
    g_in_use = true;

    // Place the synthetic frame near the top of the thread-local scratch stack
    // so normal stack growth below it stays inside the allocation.
    uintptr_t top = (reinterpret_cast<uintptr_t>(g_stack + sizeof(g_stack)) - 256) & ~uintptr_t(15);
    uint64_t* frame = reinterpret_cast<uint64_t*>(top + 8); // rsp % 16 == 8 at callee entry
    frame[0] = reinterpret_cast<uint64_t>(g_skip_gadget.load(std::memory_order_acquire));
    for (size_t i = 1; i <= 4; ++i) frame[i] = 0; // shadow space
    const uint32_t pivot_slot = g_pivot_slot.load(std::memory_order_acquire);
    frame[pivot_slot] = reinterpret_cast<uint64_t>(g_pivot_gadget.load(std::memory_order_acquire));
    frame[pivot_slot + 1] = 0; // dispatcher writes the original rsp here

    Desc desc{};
    desc.fn = fn;
    desc.a0 = a0;
    desc.a1 = a1;
    desc.a2 = a2;
    desc.a3 = a3;
    desc.fake_stack = frame;
    desc.pivot_slot = &frame[pivot_slot + 1];
    void* result = emu_spoof_call(&desc);
    g_in_use = false;
    return result;
}

} // namespace spoof
