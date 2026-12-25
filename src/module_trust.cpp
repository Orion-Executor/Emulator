#include "module_trust.hpp"

#include "config.hpp"
#include "crypto.hpp"
#include "detlog.hpp"
#include "probes.hpp"
#include "state.hpp"
#include "win.hpp"

#include <atomic>
#include <cstring>
#include <memory>
#include <vector>

#include <wincrypt.h>
#include <wintrust.h>
#include <cstdio>

namespace module_trust {

namespace {

constexpr size_t MAX_PATH_LEN = 512;
constexpr uint32_t WATCH_INTERVAL_MS = 5000;

std::atomic<uint32_t> g_claimed{0};
std::atomic<HANDLE> g_stop{nullptr};

struct AtomicTrustStats {
    std::atomic<uint32_t> checks{0};
    std::atomic<uint32_t> allowed{0};
    std::atomic<uint32_t> rejected{0};
    std::atomic<uint32_t> signed_valid{0};
    std::atomic<uint32_t> unsigned_files{0};
    std::atomic<uint32_t> invalid{0};
    std::atomic<uint32_t> pin_matched{0};
    std::atomic<uint32_t> signer_matched{0};
};
AtomicTrustStats g_trust;

struct CodeSpan {
    uintptr_t base = 0;
    size_t size = 0;
    uint8_t digest[32]{};
};

struct WatchContext {
    HMODULE module = nullptr;
    wchar_t path[MAX_PATH_LEN]{};
    uint8_t digest[32]{};
    size_t mem_size = 0;
    bool mem_baseline = false;
    std::vector<CodeSpan> code_spans;
    bool reported_mem = false;
    bool reported_perm = false;
};

bool readable_protect(DWORD protect) {
    const DWORD base = protect & 0xFFu;
    return base == PAGE_READONLY || base == PAGE_READWRITE || base == PAGE_WRITECOPY ||
           base == PAGE_EXECUTE_READ || base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

bool writable_executable(DWORD protect) {
    if ((protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) return false;
    const DWORD base = protect & 0xFFu;
    return base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

HANDLE stop_event() {
    HANDLE existing = g_stop.load(std::memory_order_acquire);
    if (existing) return existing;
    HANDLE created = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!created) return nullptr;
    HANDLE expected = nullptr;
    if (g_stop.compare_exchange_strong(expected, created, std::memory_order_acq_rel, std::memory_order_acquire)) {
        return created;
    }
    CloseHandle(created);
    return g_stop.load(std::memory_order_acquire);
}

int hex_value(wchar_t c) {
    if (c >= L'0' && c <= L'9') return static_cast<int>(c - L'0');
    if (c >= L'a' && c <= L'f') return static_cast<int>(c - L'a' + 10);
    if (c >= L'A' && c <= L'F') return static_cast<int>(c - L'A' + 10);
    return -1;
}

bool is_separator(wchar_t c) {
    return c == L',' || c == L';' || c == L' ' || c == L'\t' || c == L'\r' || c == L'\n';
}

DWORD WINAPI watcher(LPVOID param) {
    state::add_hidden_tid(GetCurrentThreadId());
    std::unique_ptr<WatchContext> ctx(static_cast<WatchContext*>(param));
    HANDLE stop = stop_event();
    for (;;) {
        if (stop && WaitForSingleObject(stop, WATCH_INTERVAL_MS) == WAIT_OBJECT_0) break;
        if (!stop) Sleep(WATCH_INTERVAL_MS);
        // The module is unlinked from the PEB and its header wiped after load,
        // so a loader lookup would fail on the very first tick. Ask the kernel
        // directly through the original NtQueryVirtualMemory trampoline;
        // VirtualQuery would be masked as MEM_FREE for our own hidden module.
        if (!ctx->module || !probes::query_committed_raw(ctx->module)) {
            break;
        }

        uint8_t now[32]{};
        if (!crypto::sha256_file(ctx->path, now, nullptr)) continue;
        if (std::memcmp(now, ctx->digest, 32) != 0) {
            detlog::det(detlog::DetSource::Emulator, detlog::DetKind::SelfSeen, detlog::DetVerdict::Suspicious,
                        reinterpret_cast<uintptr_t>(ctx->module), 0, 0, 0, 0);
            detlog::fatal("module pin changed on disk");
            break;
        }

        if (ctx->mem_baseline && !ctx->reported_mem) {
            for (const auto& span : ctx->code_spans) {
                uint8_t mem_now[32]{};
                if (hash_module_memory(span.base, span.size, mem_now) &&
                    std::memcmp(mem_now, span.digest, 32) != 0) {
                    ctx->reported_mem = true;
                    detlog::det(detlog::DetSource::Emulator, detlog::DetKind::SelfSeen,
                                detlog::DetVerdict::Suspicious, span.base, span.size, 0, 0, 0);
                    detlog::fatal("module executable memory hash changed");
                    break;
                }
            }
        }

        if (ctx->mem_size != 0 && !module_permissions_clean(reinterpret_cast<uintptr_t>(ctx->module), ctx->mem_size) &&
            !ctx->reported_perm) {
            ctx->reported_perm = true;
            detlog::det(detlog::DetSource::Emulator, detlog::DetKind::SelfSeen, detlog::DetVerdict::Suspicious,
                        reinterpret_cast<uintptr_t>(ctx->module), 0, 0, 0, 0);
            detlog::fatal("module memory has writable-executable pages");
        }
    }
    return 0;
}

} // namespace

bool hash_module_memory(uintptr_t base, size_t size, uint8_t out[32]) {
    if (base == 0 || size == 0 || !out || size > (1ull << 30)) return false;
    if (base > UINTPTR_MAX - size) return false;
    const uintptr_t end = base + size;
    std::vector<uint8_t> bytes;
    bytes.reserve(size);
    uintptr_t cur = base;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
        const uintptr_t rb = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const uintptr_t re = rb + mbi.RegionSize;
        if (re <= cur) return false;
        const uintptr_t next = re < end ? re : end;
        const size_t take = static_cast<size_t>(next - cur);
        if (mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0 &&
            readable_protect(mbi.Protect)) {
            const size_t old = bytes.size();
            bytes.resize(old + take);
            std::memcpy(bytes.data() + old, reinterpret_cast<const void*>(cur), take);
        }
        cur = next;
    }
    if (bytes.empty()) return false;
    return crypto::sha256(bytes.data(), bytes.size(), out);
}

bool module_permissions_clean(uintptr_t base, size_t size) {
    if (base == 0 || size == 0 || base > UINTPTR_MAX - size) return false;
    const uintptr_t end = base + size;
    uintptr_t cur = base;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
        const uintptr_t rb = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        if (mbi.RegionSize == 0) return false;
        const uintptr_t re = rb + mbi.RegionSize;
        if (re <= cur) return false;
        if (mbi.State == MEM_COMMIT && writable_executable(mbi.Protect)) return false;
        cur = re < end ? re : end;
    }
    return true;
}

bool parse_pins(const wchar_t* text, size_t len, uint8_t (*out)[32], size_t cap, size_t& count) {
    count = 0;
    if (!text) return true;
    size_t pos = 0;
    while (pos < len) {
        while (pos < len && is_separator(text[pos])) ++pos;
        if (pos >= len) break;
        size_t begin = pos;
        while (pos < len && !is_separator(text[pos])) ++pos;
        size_t token_len = pos - begin;
        if (token_len != 64 || count >= cap) return false;
        uint8_t digest[32]{};
        for (size_t i = 0; i < 32; ++i) {
            int hi = hex_value(text[begin + i * 2]);
            int lo = hex_value(text[begin + i * 2 + 1]);
            if (hi < 0 || lo < 0) return false;
            digest[i] = static_cast<uint8_t>((hi << 4) | lo);
        }
        std::memcpy(out[count++], digest, 32);
    }
    return true;
}

namespace {

constexpr GUID kVerifyV2 = {0x00aac56b,
                            0xcd44,
                            0x11d0,
                            {0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee}};

bool query_signer_thumbprint(const wchar_t* path, uint8_t out[32]) {
    DWORD encoding = 0, content = 0, format = 0;
    HCERTSTORE store = nullptr;
    HCRYPTMSG msg = nullptr;
    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, path, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                          CERT_QUERY_FORMAT_FLAG_BINARY, 0, &encoding, &content, &format, &store, &msg, nullptr)) {
        return false;
    }
    bool ok = false;
    DWORD size = 0;
    if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &size) && size >= sizeof(CMSG_SIGNER_INFO)) {
        std::vector<uint8_t> buf(size);
        if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, buf.data(), &size)) {
            const auto* si = reinterpret_cast<const CMSG_SIGNER_INFO*>(buf.data());
            CERT_INFO ci{};
            ci.Issuer = si->Issuer;
            ci.SerialNumber = si->SerialNumber;
            PCCERT_CONTEXT cert = CertFindCertificateInStore(
                store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &ci, nullptr);
            if (cert) {
                DWORD hash_len = 32;
                ok = CertGetCertificateContextProperty(cert, CERT_SHA256_HASH_PROP_ID, out, &hash_len) && hash_len == 32;
                CertFreeCertificateContext(cert);
            }
        }
    }
    if (msg) CryptMsgClose(msg);
    if (store) CertCloseStore(store, 0);
    return ok;
}

// A file can carry a PKCS#7 blob whose digest no longer matches the image
// (tampered bytes) and Windows still reports TRUST_E_NOSIGNATURE for it on
// some builds. Presence of the blob is what separates tampered from unsigned.
bool has_embedded_signature(const wchar_t* path) {
    DWORD encoding = 0, content = 0, format = 0;
    HCERTSTORE store = nullptr;
    HCRYPTMSG msg = nullptr;
    const BOOL ok = CryptQueryObject(CERT_QUERY_OBJECT_FILE, path, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                                     CERT_QUERY_FORMAT_FLAG_BINARY, 0, &encoding, &content, &format, &store, &msg,
                                     nullptr);
    if (msg) CryptMsgClose(msg);
    if (store) CertCloseStore(store, 0);
    return ok && (content & CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED) != 0;
}

} // namespace

SignatureStatus verify_signature(const wchar_t* path, uint8_t signer[32]) {
    if (signer) std::memset(signer, 0, 32);
    if (!path || !path[0]) return SignatureStatus::Invalid;
    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = path;
    WINTRUST_DATA wd{};
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    LONG status = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), const_cast<GUID*>(&kVerifyV2), &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), const_cast<GUID*>(&kVerifyV2), &wd);
    if (status == 0) {
        g_trust.signed_valid.fetch_add(1, std::memory_order_relaxed);
        if (signer) query_signer_thumbprint(path, signer);
        return SignatureStatus::Valid;
    }
    {
        const bool emb = has_embedded_signature(path);
        fwprintf(stderr, L"[trustdiag] status=0x%08lX embedded=%d path=%ls\n", static_cast<unsigned long>(status), emb ? 1 : 0, path);
    }
    if (status == static_cast<LONG>(TRUST_E_NOSIGNATURE) && !has_embedded_signature(path)) {
        g_trust.unsigned_files.fetch_add(1, std::memory_order_relaxed);
        return SignatureStatus::Unsigned;
    }
    g_trust.invalid.fetch_add(1, std::memory_order_relaxed);
    return SignatureStatus::Invalid;
}

Stats stats() {
    Stats s{};
    s.checks = g_trust.checks.load(std::memory_order_acquire);
    s.allowed = g_trust.allowed.load(std::memory_order_acquire);
    s.rejected = g_trust.rejected.load(std::memory_order_acquire);
    s.signed_valid = g_trust.signed_valid.load(std::memory_order_acquire);
    s.unsigned_files = g_trust.unsigned_files.load(std::memory_order_acquire);
    s.invalid = g_trust.invalid.load(std::memory_order_acquire);
    s.pin_matched = g_trust.pin_matched.load(std::memory_order_acquire);
    s.signer_matched = g_trust.signer_matched.load(std::memory_order_acquire);
    return s;
}

void reset_stats() {
    g_trust.checks.store(0, std::memory_order_release);
    g_trust.allowed.store(0, std::memory_order_release);
    g_trust.rejected.store(0, std::memory_order_release);
    g_trust.signed_valid.store(0, std::memory_order_release);
    g_trust.unsigned_files.store(0, std::memory_order_release);
    g_trust.invalid.store(0, std::memory_order_release);
    g_trust.pin_matched.store(0, std::memory_order_release);
    g_trust.signer_matched.store(0, std::memory_order_release);
}

bool try_claim(uint32_t count) {
    if (count == 0) return true;
    for (;;) {
        uint32_t cur = g_claimed.load(std::memory_order_acquire);
        if (cur > MAX_SLOTS || count > MAX_SLOTS - cur) return false;
        if (g_claimed.compare_exchange_weak(cur, cur + count, std::memory_order_acq_rel,
                                            std::memory_order_acquire)) {
            return true;
        }
    }
}

uint32_t claimed() {
    return g_claimed.load(std::memory_order_acquire);
}

void reset() {
    g_claimed.store(0, std::memory_order_release);
    HANDLE stop = stop_event();
    if (stop) ResetEvent(stop);
}

namespace {

bool allowed_impl(const wchar_t* path) {
    const wchar_t* text = config::module_pins();
    const size_t len = text ? wcslen(text) : 0;
    const wchar_t* signer_text = config::module_signers();
    const size_t signer_len = signer_text ? wcslen(signer_text) : 0;
    const bool require_signed = config::module_require_signed();

    uint64_t size = 0;
    uint8_t digest[32]{};
    if (len != 0) {
        if (!crypto::sha256_file(path, digest, &size) || size == 0) {
            detlog::fatal("module pin hash failed");
            return false;
        }
    }

    uint8_t signer[32]{};
    const SignatureStatus sig = verify_signature(path, signer);
    if (sig == SignatureStatus::Invalid) {
        detlog::det(detlog::DetSource::Emulator, detlog::DetKind::SelfSeen, detlog::DetVerdict::Confirmed, 0, 0,
                    static_cast<uint64_t>(sig), 0, 0);
        detlog::fatal("module signature invalid");
        return false;
    }

    if (len != 0) {
        uint8_t pins[MAX_SLOTS][32]{};
        size_t count = 0;
        if (!parse_pins(text, len, pins, MAX_SLOTS, count) || count == 0) {
            detlog::fatal("module pin list invalid");
            return false;
        }
        for (size_t i = 0; i < count; ++i) {
            if (std::memcmp(digest, pins[i], 32) == 0) {
                g_trust.pin_matched.fetch_add(1, std::memory_order_relaxed);
                detlog::trace(sig == SignatureStatus::Valid ? "module pin matched, signature valid"
                                                            : "module pin matched");
                return true;
            }
        }
        detlog::det(detlog::DetSource::Emulator, detlog::DetKind::SelfSeen, detlog::DetVerdict::Confirmed, 0, 0,
                    size, 0, 0);
        detlog::fatal("module pin mismatch");
        return false;
    }

    if (signer_len != 0) {
        uint8_t signers[MAX_SLOTS][32]{};
        size_t count = 0;
        if (!parse_pins(signer_text, signer_len, signers, MAX_SLOTS, count) || count == 0) {
            detlog::fatal("module signer pin list invalid");
            return false;
        }
        if (sig != SignatureStatus::Valid) {
            detlog::det(detlog::DetSource::Emulator, detlog::DetKind::SelfSeen, detlog::DetVerdict::Confirmed, 0, 0,
                        static_cast<uint64_t>(sig), 0, 0);
            detlog::fatal("module signer pin requires valid signature");
            return false;
        }
        for (size_t i = 0; i < count; ++i) {
            if (std::memcmp(signer, signers[i], 32) == 0) {
                g_trust.signer_matched.fetch_add(1, std::memory_order_relaxed);
                detlog::trace("module signer matched");
                return true;
            }
        }
        detlog::det(detlog::DetSource::Emulator, detlog::DetKind::SelfSeen, detlog::DetVerdict::Confirmed, 0, 0,
                    static_cast<uint64_t>(sig), 0, 0);
        detlog::fatal("module signer mismatch");
        return false;
    }

    if (require_signed && sig != SignatureStatus::Valid) {
        detlog::det(detlog::DetSource::Emulator, detlog::DetKind::SelfSeen, detlog::DetVerdict::Confirmed, 0, 0,
                    static_cast<uint64_t>(sig), 0, 0);
        detlog::fatal("module unsigned or untrusted");
        return false;
    }
    detlog::trace(sig == SignatureStatus::Valid ? "module unpinned but signature valid; load allowed"
                                                : "module unpinned: load allowed");
    return true;
}

} // namespace

bool allowed(const wchar_t* path) {
    if (!path) return false;
    g_trust.checks.fetch_add(1, std::memory_order_relaxed);
    const bool ok = allowed_impl(path);
    if (ok) {
        g_trust.allowed.fetch_add(1, std::memory_order_relaxed);
    } else {
        g_trust.rejected.fetch_add(1, std::memory_order_relaxed);
    }
    return ok;
}

void watch(void* module, const wchar_t* path) {
    HMODULE mod = static_cast<HMODULE>(module);
    if (!mod || !path) return;

    auto* ctx = new WatchContext();
    ctx->module = mod;
    size_t n = wcslen(path);
    if (n >= MAX_PATH_LEN) n = MAX_PATH_LEN - 1;
    std::memcpy(ctx->path, path, n * sizeof(wchar_t));
    ctx->path[n] = L'\0';

    if (!crypto::sha256_file(ctx->path, ctx->digest, nullptr)) {
        detlog::fatal("module watcher initial hash failed");
        delete ctx;
        return;
    }
    {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(mod);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0) {
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(reinterpret_cast<uintptr_t>(mod) +
                                                                       dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE && nt->OptionalHeader.SizeOfImage > 0x1000) {
                ctx->mem_size = nt->OptionalHeader.SizeOfImage;
                const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
                for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
                    if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) continue;
                    size_t span = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData;
                    if (span == 0 || sec->VirtualAddress >= ctx->mem_size) continue;
                    if (span > ctx->mem_size - sec->VirtualAddress) span = ctx->mem_size - sec->VirtualAddress;
                    CodeSpan cs{};
                    cs.base = reinterpret_cast<uintptr_t>(mod) + sec->VirtualAddress;
                    cs.size = span;
                    if (hash_module_memory(cs.base, cs.size, cs.digest)) ctx->code_spans.push_back(cs);
                }
                ctx->mem_baseline = !ctx->code_spans.empty();
            }
        }
    }

    DWORD tid = 0;
    HANDLE thread = CreateThread(nullptr, 0, watcher, ctx, 0, &tid);
    if (!thread) {
        detlog::fatal("module watcher thread failed");
        delete ctx;
        return;
    }
    state::add_hidden_tid(tid);
    CloseHandle(thread);
}

void stop() {
    HANDLE stop = stop_event();
    if (stop) SetEvent(stop);
}

} // namespace module_trust
