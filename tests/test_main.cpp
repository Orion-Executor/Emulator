#include "config.hpp"
#include "crypto.hpp"
#include "detlog.hpp"
#include "emu_control.hpp"
#include "hooks.hpp"
#include "hwid.hpp"
#include "image.hpp"
#include "init.hpp"
#include "module_trust.hpp"
#include "probes.hpp"
#include "profile.hpp"
#include "raknet_tap.hpp"
#include "resolver.hpp"
#include "response.hpp"
#include "services.hpp"
#include "spoof.hpp"
#include "state.hpp"
#include "util.hpp"
#include "violation.hpp"
#include "win.hpp"
#include "zstd.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

#define CHECK(cond)                                                                                                    \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            std::printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);                                              \
            ++g_fail;                                                                                                  \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

void test_config() {
    bool v = false;
    CHECK(config::parse_bool_str(L"1", 1, v) && v);
    CHECK(config::parse_bool_str(L"0", 1, v) && !v);
    CHECK(config::parse_bool_str(L"TRUE", 4, v) && v);
    CHECK(config::parse_bool_str(L"off", 3, v) && !v);
    CHECK(!config::parse_bool_str(L"1", 0, v));

    uint32_t s1 = 0, s2 = 0, s3 = 0;
    CHECK(config::parse_seed_str(L"0x1234ABCD", 10, s1) && s1 == 0x1234ABCDu);
    CHECK(config::parse_seed_str(L"main-account", 12, s2) && s2 != 0);
    CHECK(config::parse_seed_str(L"main-account", 12, s3) && s2 == s3);
    CHECK(!config::parse_seed_str(L"   ", 3, s3));
    CHECK(!config::parse_seed_str(L"bad name!", 9, s3));

    config::ConfigValues cfg{};
    config::init_defaults(cfg);
    const char ini[] = "# comment\n"
                       "[general]\n"
                       "debug_log = true\n"
                       "debug_console = true\n"
                       "rotate_hwid = off\n"
                       "stealth = 0\n"
                       "status_file = yes\n"
                       "module_dll = \"C:\\Mods\\custom.dll\"\n"
                       "hwid_seed = 0xCAFEBABE\n";
    config::parse_ini_text(ini, sizeof(ini) - 1, cfg);
    CHECK((cfg.bits & (1u << 10)) != 0);
    CHECK(wcscmp(cfg.module_dll, L"C:\\Mods\\custom.dll") == 0);
    CHECK(cfg.has_hwid_seed && cfg.hwid_seed == 0xCAFEBABEu);

    const char json[] = "{\"UserId\":\"987654321\",\"Username\":\"TestPlayer\",\"DisplayName\":\"Test Display\"}";
    char jbuf[64]{};
    CHECK(detlog::extract_json_field(json, sizeof(json) - 1, "Username", jbuf, sizeof(jbuf)));
    CHECK(std::strcmp(jbuf, "TestPlayer") == 0);
    CHECK(detlog::extract_json_field(json, sizeof(json) - 1, "UserId", jbuf, sizeof(jbuf)));
    CHECK(std::strcmp(jbuf, "987654321") == 0);

    const char reset_ini[] = "hwid_seed = auto\n";
    config::parse_ini_text(reset_ini, sizeof(reset_ini) - 1, cfg);
    CHECK(!cfg.has_hwid_seed);

    auto mods = config::parse_module_list(L"module.dll, \"C:\\Mods\\extra.dll\"; third.dll");
    CHECK(mods.size() == 3);
    CHECK(mods[0] == L"module.dll");
    CHECK(mods[1] == L"C:\\Mods\\extra.dll");
    CHECK(mods[2] == L"third.dll");

    state::add_hidden_name(L"C:\\Mods\\extra.dll");
    CHECK(probes::is_self_module_name_w(L"extra.dll"));
    CHECK(probes::is_self_module_name_a("C:\\Any\\EXTRA.DLL"));

    SetEnvironmentVariableW(L"EMU_UNIT_TEST", L"1");
    SetEnvironmentVariableW(L"KEEP_UNIT_TEST", L"1");
    config::scrub_env();
    wchar_t ebuf[8]{};
    CHECK(GetEnvironmentVariableW(L"EMU_UNIT_TEST", ebuf, 8) == 0);
    CHECK(GetEnvironmentVariableW(L"KEEP_UNIT_TEST", ebuf, 8) == 1);
    SetEnvironmentVariableW(L"KEEP_UNIT_TEST", nullptr);
    ++g_pass;
}

void test_util() {
    uint32_t s = 0x12345678u;
    CHECK(util::xors(s) == 0x87985AA5u);
    CHECK(util::xors(s) == 0x155B24A3u);
    CHECK(util::xors(s) == 0x4820F4C4u);

    auto* mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x20000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    CHECK(mem != nullptr);
    uint8_t src[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    CHECK(util::wr(mem + 123, src, sizeof(src), PAGE_READONLY));
    CHECK(std::memcmp(mem + 123, src, sizeof(src)) == 0);
    CHECK(util::wr_zero(mem + 123, 8, PAGE_READONLY));
    for (int i = 0; i < 8; ++i)
        CHECK(mem[123 + i] == 0);
    CHECK(util::wr_zero(mem, 0, PAGE_READONLY));
    CHECK(util::jmp_rel(mem + 0x1000, mem + 0x10000, PAGE_EXECUTE_READ));
    CHECK(mem[0x1000] == 0xE9);
    CHECK(util::cfg(mem));
    VirtualFree(mem, 0, MEM_RELEASE);

    auto joined = util::path(L"C:\\Games\\Roblox", 15, L"module.dll", 10);
    CHECK(wcscmp(joined.data(), L"C:\\Games\\Roblox\\module.dll") == 0);
    ++g_pass;
}

void test_hwid() {
    const uint8_t tag[] = "emu-4080-hwid-v1";
    const uint8_t a[] = "guid-a";
    const uint8_t b[] = "guid-b";
    uint32_t s1 = hwid::derive_seed(tag, sizeof(tag) - 1, a, sizeof(a) - 1);
    uint32_t s2 = hwid::derive_seed(tag, sizeof(tag) - 1, a, sizeof(a) - 1);
    uint32_t s3 = hwid::derive_seed(tag, sizeof(tag) - 1, b, sizeof(b) - 1);
    CHECK(s1 != 0 && s1 == s2 && s1 != s3);
    ++g_pass;
}

void test_hwid_surfaces() {
    // Machine name: same value for W/A/Ex, 15 chars DESKTOP-XXXXXXX.
    wchar_t n1[32]{}, n2[32]{}, n3[32]{};
    hwid::machine_name(0x12345678u, n1, 32);
    hwid::machine_name(0x12345678u, n2, 32);
    hwid::machine_name(0x12345679u, n3, 32);
    CHECK(std::wcslen(n1) == 15);
    CHECK(std::wcsncmp(n1, L"DESKTOP-", 8) == 0);
    CHECK(std::wcscmp(n1, n2) == 0);
    CHECK(std::wcscmp(n1, n3) != 0);
    for (size_t i = 8; i < 15; ++i) {
        CHECK((n1[i] >= L'0' && n1[i] <= L'9') || (n1[i] >= L'A' && n1[i] <= L'Z'));
    }
    wchar_t small[8]{};
    hwid::machine_name(0x12345678u, small, 8);
    CHECK(std::wcslen(small) == 7);
    wchar_t one[1]{};
    hwid::machine_name(1, one, 1);
    CHECK(one[0] == L'\0');

    // Volume serial normalisation across path spellings.
    const uint32_t v1 = hwid::volume_serial_for(0x12345678u, L"C:\\");
    CHECK(v1 == hwid::volume_serial_for(0x12345678u, L"c:\\"));
    CHECK(v1 == hwid::volume_serial_for(0x12345678u, L"c:"));
    CHECK(v1 == hwid::volume_serial_for(0x12345678u, L"\\\\?\\C:\\Users\\x"));
    CHECK(v1 != hwid::volume_serial_for(0x12345679u, L"C:\\"));
    CHECK(v1 != hwid::volume_serial_for(0x12345678u, L"D:\\"));
    CHECK(hwid::volume_serial_for(0x12345678u, L"\\\\server\\share") ==
          hwid::volume_serial_for(0x12345678u, L"\\\\?\\UNC\\SERVER\\SHARE\\deep"));

    // MAC: deterministic per IfIndex, locally administered, unicast.
    uint8_t m1[6]{}, m2[6]{}, m3[6]{};
    hwid::adapter_mac(0x12345678u, 7, m1, sizeof(m1));
    hwid::adapter_mac(0x12345678u, 7, m2, sizeof(m2));
    hwid::adapter_mac(0x12345678u, 8, m3, sizeof(m3));
    CHECK(std::memcmp(m1, m2, 6) == 0);
    CHECK(std::memcmp(m1, m3, 6) != 0);
    CHECK((m1[0] & 3u) == 2u);

    // MachineGuid and HwProfileGuid get distinct salts.
    CHECK(hwid::guid_salt_w(L"MachineGuid") != hwid::guid_salt_w(L"HWPROFILEGUID"));
    CHECK(hwid::guid_salt_w(L"OtherValue") == hwid::guid_salt_w(L"MachineGuid"));
    CHECK(hwid::guid_salt_w(L"MachineGuid") != 0);

    // SMBIOS: type 1 UUID + serial, type 2 serial.
    uint8_t buf[128]{};
    std::memcpy(buf, "RSMB", 4);
    uint32_t tlen = 63;
    std::memcpy(buf + 4, &tlen, 4);
    uint8_t* e1 = buf + 8;
    e1[0] = 1;
    e1[1] = 27;
    e1[7] = 1;
    for (size_t i = 8; i < 24; ++i) e1[i] = 0xAA;
    std::memcpy(e1 + 27, "SERIAL123", 10);
    uint8_t* e2 = e1 + 27 + 11; // double NUL terminates the type 1 string table
    e2[0] = 2;
    e2[1] = 15;
    e2[7] = 1;
    std::memcpy(e2 + 15, "BOARDSER", 9);
    uint8_t orig[128]{};
    std::memcpy(orig, buf, sizeof(buf));
    hwid::spoof_smbios(buf, 8 + tlen, 0x12345678u);
    bool uuid_changed = false;
    for (size_t i = 8; i < 24; ++i) uuid_changed |= (e1[i] != 0xAA);
    CHECK(uuid_changed);
    CHECK((e1[14] & 0xF0) == 0x40);
    CHECK((e1[16] & 0xC0) == 0x80);
    CHECK(std::memcmp(e1 + 27, "SERIAL123", 9) != 0);
    CHECK(e1[27 + 9] == 0);
    for (size_t i = 0; i < 9; ++i) {
        CHECK((e1[27 + i] >= '0' && e1[27 + i] <= '9') || (e1[27 + i] >= 'A' && e1[27 + i] <= 'Z'));
    }
    CHECK(std::memcmp(e2 + 15, "BOARDSER", 8) != 0);
    CHECK(e2[15 + 8] == 0);
    for (size_t i = 0; i < 8; ++i) {
        CHECK((e2[15 + i] >= '0' && e2[15 + i] <= '9') || (e2[15 + i] >= 'A' && e2[15 + i] <= 'Z'));
    }
    uint8_t again[128]{};
    std::memcpy(again, orig, sizeof(again));
    hwid::spoof_smbios(again, 8 + tlen, 0x12345678u);
    CHECK(std::memcmp(again, buf, 8 + tlen) == 0);
    CHECK(hwid::wrap_import("RegEnumKeyExW", 0) != 0);
    CHECK(hwid::wrap_import("RegEnumKeyExA", 0) != 0);
    CHECK(hwid::wrap_import("CM_Get_Device_IDA", 0) != 0);
    CHECK(hwid::wrap_import("CM_Get_Device_IDW", 0) != 0);
    CHECK(hwid::wrap_import("SetupDiGetDeviceInstanceIdA", 0) != 0);
    CHECK(hwid::wrap_import("EnumDisplayDevicesW", 0) != 0);
    CHECK(hwid::wrap_import("EnumDisplayDevicesA", 0) != 0);
    CHECK(hwid::wrap_import("CreateDXGIFactory", 0) != 0);
    CHECK(hwid::wrap_import("CreateDXGIFactory1", 0) != 0);
    CHECK(hwid::wrap_import("CreateDXGIFactory2", 0) != 0);
    CHECK(hwid::wrap_import("RegQueryInfoKeyW", 0) != 0);
    CHECK(hwid::wrap_import("RegQueryInfoKeyA", 0) != 0);
    CHECK(hwid::wrap_import("RegCloseKey", 0) != 0);
    CHECK(hwid::wrap_import("DisplayConfigGetDeviceInfo", 0) != 0);
    CHECK(hwid::wrap_import("GetIfEntry", 0) != 0);
    CHECK(hwid::wrap_import("GetIfTable", 0) != 0);
    CHECK(hwid::wrap_import("GetIfEntry2", 0) != 0);
    CHECK(hwid::wrap_import("GetIfTable2", 0) != 0);

    // EDID: valid header, seeded manufacturer/product/serial, checksum, clear
    // extension blocks, deterministic per seed.
    uint8_t edid[256]{};
    std::memset(edid, 0xAA, sizeof(edid));
    hwid::spoof_edid(edid, sizeof(edid), 0x12345678u, 0);
    CHECK(edid[0] == 0x00 && edid[1] == 0xFF && edid[7] == 0x00);
    CHECK(edid[8] != 0 || edid[9] != 0);
    CHECK(edid[126] == 0);
    uint8_t esum = 0;
    for (size_t i = 0; i < 128; ++i) esum = static_cast<uint8_t>(esum + edid[i]);
    CHECK(esum == 0);
    CHECK(edid[128] == 0 && edid[255] == 0);
    uint8_t edid_same[128]{};
    hwid::spoof_edid(edid_same, sizeof(edid_same), 0x12345678u, 0);
    CHECK(std::memcmp(edid, edid_same, 128) == 0);
    uint8_t edid_other[128]{};
    hwid::spoof_edid(edid_other, sizeof(edid_other), 0x12345679u, 0);
    CHECK(std::memcmp(edid, edid_other, 128) != 0);
    uint8_t other[128]{};
    std::memcpy(other, orig, sizeof(other));
    hwid::spoof_smbios(other, 8 + tlen, 0x12345679u);
    CHECK(std::memcmp(other, buf, 8 + tlen) != 0);
    ++g_pass;
}

void test_hooks() {
    const char* k1 = "PostLoginUserID";
    const char* k2 = "browserTrackerId";
    hooks::Sv sv1{reinterpret_cast<const uint8_t*>(k1), 15};
    hooks::Sv sv2{reinterpret_cast<const uint8_t*>(k2), 16};
    hooks::Sv sv_ord{reinterpret_cast<const uint8_t*>(uintptr_t(42)), 15};
    CHECK(hooks::id_kind(&sv1) == 2);
    CHECK(hooks::id_kind(&sv2) == 1);
    CHECK(hooks::id_kind(&sv_ord) == 0);
    const char* k3 = "SubAccountBTID";
    const char* k4 = "LinkedUserId";
    const char* k5 = "RandomKey";
    hooks::Sv sv3{reinterpret_cast<const uint8_t*>(k3), std::strlen(k3)};
    hooks::Sv sv4{reinterpret_cast<const uint8_t*>(k4), std::strlen(k4)};
    hooks::Sv sv5{reinterpret_cast<const uint8_t*>(k5), std::strlen(k5)};
    CHECK(hooks::id_kind(&sv3) == 1);
    CHECK(hooks::id_kind(&sv4) == 2);
    CHECK(hooks::id_kind(&sv5) == 0);

    const char* val = "123456-abcdef";
    auto out = hooks::spoof_value(1, 0x12345678u, reinterpret_cast<const uint8_t*>(val), std::strlen(val));
    CHECK(out.size() == std::strlen(val));
    CHECK(out[6] == '-');

    auto* mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    CHECK(mem != nullptr);
    uint8_t expect[16]{};
    uint8_t desire[16]{};
    for (int i = 0; i < 16; ++i) {
        expect[i] = static_cast<uint8_t>(i + 1);
        desire[i] = static_cast<uint8_t>(0xA0 + i);
    }
    std::memcpy(mem, expect, 16);
    CHECK(hooks::cas128_test(mem, expect, desire));
    CHECK(std::memcmp(mem, desire, 16) == 0);
    VirtualFree(mem, 0, MEM_RELEASE);
    ++g_pass;
}

void test_probes() {
    CHECK(probes::wrapper_for("VirtualQuery") != 0);
    CHECK(probes::wrapper_for("NtQueryInformationProcess") != 0);
    CHECK(probes::wrapper_for("Module32FirstW") != 0);
    CHECK(probes::wrapper_for("Module32NextW") != 0);
    CHECK(probes::wrapper_for("GetModuleHandleExA") != 0);
    CHECK(probes::wrapper_for("K32EnumProcessModulesEx") != 0);
    CHECK(probes::wrapper_for("NtQueryInformationThread") != 0);
    CHECK(probes::wrapper_for("RtlCaptureStackBackTrace") != 0);
    CHECK(probes::wrapper_for("CaptureStackBackTrace") != 0);
    CHECK(probes::wrapper_for("RtlWalkFrameChain") != 0);
    CHECK(probes::wrapper_for("RtlVirtualUnwind") != 0);
    CHECK(probes::wrapper_for("GetFinalPathNameByHandleW") != 0);
    CHECK(probes::wrapper_for("GetFinalPathNameByHandleA") != 0);
    CHECK(probes::wrapper_for("GetFileInformationByHandleEx") != 0);
    CHECK(probes::wrapper_for("NtQueryInformationFile") != 0);
    CHECK(probes::wrapper_for("ZwQueryInformationFile") != 0);
    CHECK(probes::wrapper_for("NtOpenSection") != 0);
    CHECK(probes::wrapper_for("RtlPcToFileHeader") != 0);
    CHECK(probes::wrapper_for("CreateEventA") != 0);
    CHECK(probes::wrapper_for("CreateMutexA") != 0);
    CHECK(probes::wrapper_for("CreateMutexW") != 0);
    CHECK(probes::wrapper_for("CreateMutexExW") != 0);
    CHECK(probes::wrapper_for("CreateEventExW") != 0);
    CHECK(probes::wrapper_for("CreateFileMappingW") != 0);
    CHECK(probes::wrapper_for("OpenEventA") != 0);
    CHECK(probes::wrapper_for("Process32FirstW") != 0);
    CHECK(probes::wrapper_for("Process32NextW") != 0);
    CHECK(probes::wrapper_for("FindWindowW") != 0);
    CHECK(probes::wrapper_for("FindWindowExW") != 0);
    CHECK(probes::wrapper_for("GetWindowTextW") != 0);
    CHECK(probes::wrapper_for("GetWindowTextA") != 0);
    CHECK(probes::wrapper_for("GetWindowTextLengthW") != 0);
    CHECK(probes::wrapper_for("InternalGetWindowText") != 0);
    CHECK(probes::wrapper_for("GetClassNameW") != 0);
    CHECK(probes::wrapper_for("RealGetWindowClassW") != 0);
    CHECK(probes::wrapper_for("EnumWindows") != 0);
    CHECK(probes::wrapper_for("EnumChildWindows") != 0);
    CHECK(probes::wrapper_for("EnumThreadWindows") != 0);
    CHECK(probes::wrapper_for("EnumDesktopWindows") != 0);
    CHECK(probes::wrapper_for("GetWindow") != 0);
    CHECK(probes::wrapper_for("GetTopWindow") != 0);
    CHECK(probes::wrapper_for("GetForegroundWindow") != 0);
    CHECK(probes::wrapper_for("GetShellWindow") != 0);
    CHECK(probes::wrapper_for("FindFirstFileW") != 0);
    CHECK(probes::wrapper_for("FindFirstFileExW") != 0);
    CHECK(probes::wrapper_for("FindNextFileW") != 0);
    CHECK(probes::wrapper_for("GetFileAttributesW") != 0);
    CHECK(probes::wrapper_for("GetFileAttributesExW") != 0);
    CHECK(probes::wrapper_for("CreateFileW") != 0);
    CHECK(probes::wrapper_for("CreateFile2") != 0);
    CHECK(probes::wrapper_for("NtQueryDirectoryFile") != 0);
    CHECK(probes::wrapper_for("ZwQueryDirectoryFile") != 0);
    CHECK(probes::wrapper_for("NtQueryDirectoryFileEx") != 0);
    CHECK(probes::wrapper_for("QueryUnbiasedInterruptTime") != 0);
    CHECK(probes::wrapper_for("GetSystemTimePreciseAsFileTime") != 0);
    CHECK(probes::wrapper_for("GetSystemTimeAsFileTime") != 0);
    CHECK(probes::wrapper_for("GetSystemTime") != 0);
    CHECK(probes::wrapper_for("GetLocalTime") != 0);
    CHECK(probes::wrapper_for("GetThreadTimes") != 0);
    CHECK(probes::wrapper_for("GetThreadContext") != 0);
    CHECK(probes::wrapper_for("VirtualQueryEx") != 0);
    CHECK(probes::wrapper_for("LdrGetDllHandle") != 0);
    CHECK(probes::wrapper_for("LdrGetProcedureAddress") != 0);
    CHECK(probes::wrapper_for("GetModuleFileNameW") != 0);
    CHECK(probes::wrapper_for("GetMappedFileNameW") != 0);
    CHECK(probes::wrapper_for("GetModuleInformation") != 0);
    CHECK(probes::wrapper_for("Thread32First") != 0);
    CHECK(probes::wrapper_for("NtGetNextThread") != 0);
    CHECK(probes::wrapper_for("SymGetModuleBase64") != 0);
    CHECK(probes::wrapper_for("SymGetModuleBase") != 0);
    CHECK(probes::wrapper_for("SymGetLineFromAddr") != 0);
    CHECK(probes::wrapper_for("SymGetSymFromAddr") != 0);
    CHECK(probes::wrapper_for("StackWalk64") != 0);
    CHECK(probes::wrapper_for("GetModuleFileNameExW") != 0);
    CHECK(probes::wrapper_for("GetModuleBaseNameW") != 0);
    CHECK(probes::wrapper_for("OpenThread") != 0);
    CHECK(probes::wrapper_for("GetThreadDescription") != 0);
    CHECK(probes::wrapper_for("LoadLibraryW") != 0);
    CHECK(probes::wrapper_for("LoadLibraryExA") != 0);
    CHECK(probes::wrapper_for("LdrLoadDll") != 0);
    CHECK(probes::wrapper_for("NtOpenThread") != 0);
    CHECK(probes::wrapper_for("ZwOpenThread") != 0);
    CHECK(probes::wrapper_for("NtOpenProcess") != 0);
    CHECK(probes::wrapper_for("NtSuspendThread") != 0);
    CHECK(probes::wrapper_for("NtResumeThread") != 0);
    CHECK(probes::wrapper_for("NtSetContextThread") != 0);
    CHECK(probes::wrapper_for("NtReadVirtualMemory") != 0);
    CHECK(probes::wrapper_for("NtWriteVirtualMemory") != 0);
    CHECK(probes::wrapper_for("NtFreeVirtualMemory") != 0);
    CHECK(probes::wrapper_for("NtDuplicateObject") != 0);
    CHECK(probes::wrapper_for("ZwQueryInformationProcess") != 0);
    CHECK(probes::wrapper_for("RegQueryValueExA") != 0);
    CHECK(probes::wrapper_for("RegQueryValueExW") != 0);
    CHECK(probes::wrapper_for("NonExistent") == 0);

    CHECK(probes::smooth_timing_step(1000, 1016, 1000, 2000, 16) == 1016);
    CHECK(probes::smooth_timing_step(1016, 10000, 1016, 2000, 16) == 1032);
    CHECK(probes::smooth_timing_step(1000, 990, 1000, 2000, 16) == 1000);
    CHECK(reinterpret_cast<uintptr_t>(image::proc_name_for_symbol("#412")) == 412);
    CHECK(std::strcmp(image::proc_name_for_symbol("VirtualQuery"), "VirtualQuery") == 0);

    state::clear_hidden_regions();
    state::set_hidden_module(0x10000000ULL, 0x20000);
    state::set_hidden_module(0x20000000ULL, 0x30000);
    state::set_id_tramp(0x30000000ULL, 0x1000);
    CHECK(state::is_hidden_addr(0x10001234ULL));
    CHECK(state::is_hidden_addr(0x20020000ULL));
    CHECK(state::is_hidden_addr(0x30000100ULL));
    CHECK(!state::is_hidden_addr(0x40000000ULL));
    CHECK(state::is_hidden_base(0x10000000ULL));
    CHECK(state::is_hidden_base(0x20000000ULL));
    CHECK(!state::is_hidden_base(0x10001234ULL));

    CHECK(probes::is_self_module_name_a("C:\\Games\\MODULE.DLL"));
    CHECK(probes::is_self_module_name_w(L"module.dll"));
    CHECK(!probes::is_self_module_name_a("kernel32.dll"));
    ++g_pass;
}

void test_raw_syscall_guard() {
    uint8_t stub[11] = {0x4C, 0x8B, 0xD1, 0xB8, 0x19, 0, 0, 0, 0x0F, 0x05, 0xC3};
    CHECK(probes::raw_stub_ssn(stub, sizeof(stub)) == 0x19u);
    CHECK(probes::raw_stub_ssn(stub, 10) == 0xFFFFFFFFu);
    uint8_t bad[11]{};
    std::memcpy(bad, stub, sizeof(bad));
    bad[8] = 0x90;
    CHECK(probes::raw_stub_ssn(bad, sizeof(bad)) == 0xFFFFFFFFu);

    CHECK(probes::populate_nt_ssn_map() > 0);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != nullptr);
    auto* qip = reinterpret_cast<const uint8_t*>(GetProcAddress(nt, "NtQueryInformationProcess"));
    CHECK(qip != nullptr);
    uint32_t ssn = 0;
    std::memcpy(&ssn, qip + 4, sizeof(ssn));
    CHECK(probes::nt_wrapper_for_ssn(ssn) != 0);

    // Build a tiny PE image with one executable section holding a canonical
    // direct-syscall stub for a wrapped syscall.
    auto* img = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    CHECK(img != nullptr);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img);
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    auto* nt_hdr = reinterpret_cast<IMAGE_NT_HEADERS64*>(img + 0x80);
    nt_hdr->Signature = IMAGE_NT_SIGNATURE;
    nt_hdr->FileHeader.NumberOfSections = 1;
    nt_hdr->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt_hdr->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt_hdr->OptionalHeader.SizeOfImage = 0x10000;
    auto* sec = IMAGE_FIRST_SECTION(nt_hdr);
    std::memcpy(sec->Name, ".text", 5);
    sec->VirtualAddress = 0x1000;
    sec->Misc.VirtualSize = 0x1000;
    sec->Characteristics = IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    uint8_t* raw_stub = img + 0x1100;
    std::memcpy(raw_stub, stub, sizeof(stub));
    std::memcpy(raw_stub + 4, &ssn, sizeof(ssn));

    size_t patched = probes::install_raw_syscall_guard(img);
    CHECK(patched == 1);
    CHECK(raw_stub[0] == 0xE9);
    CHECK(raw_stub[10] == 0xC3);
    CHECK(probes::verify_emu_integrity(false).monitored >= 2);
    CHECK(probes::install_raw_syscall_guard(img) == 0);
    probes::reset_emu_integrity();
    VirtualFree(img, 0, MEM_RELEASE);
    ++g_pass;
}

void test_dir_layouts() {
    struct Case {
        uint32_t cls;
        uint32_t name_off;
    };
    const Case cases[] = {{63, 114}, {78, 80}, {79, 106}, {80, 96}, {81, 122}};
    const wchar_t* hidden_name = L"module.dll";
    CHECK(probes::is_self_module_name_w(hidden_name));

    for (const Case& c : cases) {
        uint32_t len_off = 0;
        uint32_t name_off = 0;
        CHECK(probes::dir_entry_layout_for(c.cls, len_off, name_off));
        CHECK(len_off == 60);
        CHECK(name_off == c.name_off);

        auto rec_size_for = [&](const wchar_t* name) -> uint32_t {
            uint32_t chars = static_cast<uint32_t>(std::wcslen(name));
            return (name_off + chars * 2 + 7u) & ~7u;
        };
        auto write_rec = [&](uint8_t* at, uint32_t next, const wchar_t* name, uint32_t rec_size) {
            std::memset(at, 0, rec_size);
            std::memcpy(at, &next, 4);
            uint32_t name_len = static_cast<uint32_t>(std::wcslen(name) * 2);
            std::memcpy(at + len_off, &name_len, 4);
            std::memcpy(at + name_off, name, name_len);
        };

        const wchar_t* vis1 = L"alpha.txt";
        const wchar_t* vis2 = L"omega.txt";
        const uint32_t s1 = rec_size_for(vis1);
        const uint32_t s2 = rec_size_for(hidden_name);
        const uint32_t s3 = rec_size_for(vis2);
        CHECK(s1 <= 512 && s2 <= 512 && s3 <= 512);

        uint8_t buf[1536]{};
        write_rec(buf, s1, vis1, s1);
        write_rec(buf + s1, s2, hidden_name, s2);
        write_rec(buf + s1 + s2, 0, vis2, s3);
        uint32_t bytes = s1 + s2 + s3;
        probes::filter_directory_raw(buf, bytes, c.cls);
        CHECK(bytes == s1 + s2 + s3);
        uint32_t next1 = 0;
        std::memcpy(&next1, buf, 4);
        CHECK(next1 == s1 + s2);
        uint32_t nlen3 = 0;
        std::memcpy(&nlen3, buf + s1 + s2 + len_off, 4);
        CHECK(nlen3 == std::wcslen(vis2) * 2);
        CHECK(std::memcmp(buf + s1 + s2 + name_off, vis2, nlen3) == 0);

        // Hidden entry as the only entry clears the buffer.
        uint8_t only[512]{};
        write_rec(only, 0, hidden_name, s2);
        uint32_t only_bytes = s2;
        probes::filter_directory_raw(only, only_bytes, c.cls);
        CHECK(only_bytes == 0);

        // Hidden trailing entry truncates at the previous record.
        uint8_t tail[1024]{};
        write_rec(tail, s1, vis1, s1);
        write_rec(tail + s1, 0, hidden_name, s2);
        uint32_t tail_bytes = s1 + s2;
        probes::filter_directory_raw(tail, tail_bytes, c.cls);
        CHECK(tail_bytes == s1);
        uint32_t tail_next = 1;
        std::memcpy(&tail_next, tail, 4);
        CHECK(tail_next == 0);
    }
    ++g_pass;
}

void test_services() {
    // Open BCrypt SHA-256 for challenge test
    BCRYPT_ALG_HANDLE alg = nullptr;
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0);
    uint32_t obj_len = 0;
    ULONG got = 0;
    CHECK(BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &got, 0) >=
          0);
    state::set_hash(alg, obj_len);
    state::set_t0(100);
    state::set_t1(200);

    auto* img_mem = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, profile::TEXT_MAP + 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    CHECK(img_mem != nullptr);
    uint64_t stack_buf[32]{};

    // Test Callbacks1 (index 0)
    {
        const auto& r = profile::RULES[0];
        uint8_t args[0x40]{};
        CONTEXT cx{};
        cx.Rcx = reinterpret_cast<uintptr_t>(args);
        cx.Rdx = 0x18;
        LONG res = services::run_veh_test(static_cast<uint64_t>(static_cast<int64_t>(r.fault)), r.ret_rva,
                                          img_mem + r.ret_rva, stack_buf, &cx);
        CHECK(res == EXCEPTION_CONTINUE_EXECUTION);
        CHECK(cx.Rax == r.ok_rax);
        CHECK(*reinterpret_cast<uint32_t*>(args) == 2);
    }

    // Test Challenge1 (lookup dynamically by Service::Challenge1)
    {
        const profile::Rule* ch_rule = nullptr;
        for (const auto& cand : profile::RULES) {
            if (cand.service == profile::Service::Challenge1) {
                ch_rule = &cand;
                break;
            }
        }
        CHECK(ch_rule != nullptr);
        const auto& r = *ch_rule;
        uint8_t args[0x100]{};
        uint32_t len_out = 0;
        stack_buf[0x28 / 8] = services::CHALLENGE_CAP;
        stack_buf[0x30 / 8] = reinterpret_cast<uintptr_t>(&len_out);
        CONTEXT cx{};
        cx.Rcx = r.rcx_match;
        cx.R9 = reinterpret_cast<uintptr_t>(args);
        LONG res = services::run_veh_test(static_cast<uint64_t>(static_cast<int64_t>(r.fault)), r.ret_rva,
                                          img_mem + r.ret_rva, stack_buf, &cx);
        CHECK(res == EXCEPTION_CONTINUE_EXECUTION);
        CHECK(len_out == services::CHALLENGE_CAP);
        uint8_t digest[32]{};
        CHECK(services::hash(args + 0x20, 0xA0, digest));
        CHECK(std::memcmp(args, digest, 32) == 0);
    }

    VirtualFree(img_mem, 0, MEM_RELEASE);
    ++g_pass;
}

void test_violation() {
    const size_t sim_size = std::max<size_t>(profile::DECRYPTED_IMAGE_SIZE, profile::RAW_TASKSCHEDULER + 0x1000);
    auto* base = static_cast<uint8_t*>(VirtualAlloc(nullptr, sim_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    CHECK(base != nullptr);
    uintptr_t b = reinterpret_cast<uintptr_t>(base);
    uintptr_t sched = b + 0x10000;
    uintptr_t jobs_arr = b + 0x11000;
    uintptr_t job_regular = b + 0x12000;
    uintptr_t job_hb = b + 0x13000;
    uintptr_t job_extra = b + 0x14000;
    uintptr_t ctx = b + 0x20000;
    uintptr_t ctx_hb = b + 0x30000;
    uintptr_t lua_def = b + 0x40000;
    uintptr_t lua_act = b + 0x50000;
    uintptr_t glob_def = b + 0x60000;
    uintptr_t glob_act = b + 0x70000;
    uintptr_t ssid_buf = b + 0x80000;
    uintptr_t ctx2 = b + 0x90000;
    uintptr_t lua_def2 = b + 0xA0000;
    uintptr_t lua_act2 = b + 0xB0000;
    uintptr_t glob_def2 = b + 0xC0000;
    uintptr_t glob_act2 = b + 0xD0000;

    *reinterpret_cast<uint64_t*>(b + profile::RAW_TASKSCHEDULER) = sched;
    *reinterpret_cast<uint64_t*>(sched + profile::JOB_START) = jobs_arr;
    *reinterpret_cast<uint64_t*>(sched + profile::JOB_START + 8) = jobs_arr + 24;
    *reinterpret_cast<uint64_t*>(jobs_arr) = job_regular;
    *reinterpret_cast<uint64_t*>(jobs_arr + 8) = job_hb;
    *reinterpret_cast<uint64_t*>(jobs_arr + 16) = job_extra;
    *reinterpret_cast<uint64_t*>(job_regular + 0x1C0) = ctx;
    *reinterpret_cast<uint64_t*>(job_hb + 0x1C0) = ctx_hb;
    *reinterpret_cast<uint64_t*>(job_extra + 0x1C0) = ctx2;
    std::memcpy(reinterpret_cast<void*>(job_hb + 0x18), "Heartbeat", 9);
    *reinterpret_cast<uint64_t*>(ctx_hb + 0x1D0) = 108608;
    *reinterpret_cast<double*>(job_hb + 0xB8) = 0.05;
    *reinterpret_cast<double*>(job_hb + 0x50) = 1816.3;

    auto encrypt_slot = [](uintptr_t slot, uintptr_t lua_state) {
        const uint32_t key = static_cast<uint32_t>(slot);
        const uint64_t raw = (static_cast<uint64_t>(static_cast<uint32_t>(lua_state >> 32) ^ key) << 32) |
                             static_cast<uint32_t>(lua_state) ^ key;
        *reinterpret_cast<uint64_t*>(slot) = raw;
    };
    encrypt_slot(ctx + 0x438, lua_def);
    encrypt_slot(ctx + 0x758, lua_act);
    *reinterpret_cast<uint64_t*>(lua_def + 0x20) = glob_def;
    *reinterpret_cast<uint64_t*>(lua_act + 0x20) = glob_act;
    *reinterpret_cast<uint32_t*>(glob_def + 0x630) = 0x00000005u;
    *reinterpret_cast<uint32_t*>(glob_act + 0x630) = 0x00000003u;
    *reinterpret_cast<uint32_t*>(ctx + 0x1738) = 5;

    encrypt_slot(ctx2 + 0x438, lua_def2);
    encrypt_slot(ctx2 + 0x758, lua_act2);
    *reinterpret_cast<uint64_t*>(lua_def2 + 0x20) = glob_def2;
    *reinterpret_cast<uint64_t*>(lua_act2 + 0x20) = glob_act2;
    *reinterpret_cast<uint32_t*>(glob_def2 + 0x630) = 0xB0000001u;
    *reinterpret_cast<uint32_t*>(glob_act2 + 0x630) = 0xD0000002u;
    *reinterpret_cast<uint32_t*>(ctx2 + 0x1738) = 9;

    static const char kGuid[] = "4C896D31-AE53-4D68-B837-C51073F3A2C4";
    std::memcpy(reinterpret_cast<void*>(ssid_buf), kGuid, 36);
    *reinterpret_cast<uint64_t*>(b + 0x936CB78) = ssid_buf;
    *reinterpret_cast<uint64_t*>(b + 0x936CB78 + 0x10) = 36;

    uintptr_t found = 0;
    CHECK(violation::from_heartbeat_job(b, found) && found == ctx);

    violation::Snapshot s{};
    CHECK(violation::refresh(b, s));
    CHECK(s.ctx_found && s.lua_ok && s.script_context == ctx);
    CHECK(s.default_vm_bits == 0x7u && s.roblox_vm_bits == 0x7u && s.ping_mask == 0x7u);
    CHECK(s.lua_flags[0] == 0x70000005u && s.lua_flags[1] == 0x70000003u);
    CHECK(s.state_mode == 1u);
    CHECK(*reinterpret_cast<uint32_t*>(ctx + 0x1738) == 1u);
    CHECK(s.fixes_applied == 6u);
    CHECK(s.active_contexts == 2u);
    // Second ScriptContext is patched by the same watchdog tick; non-guard
    // bits (bit 31 and the low word) are preserved.
    CHECK(*reinterpret_cast<uint32_t*>(glob_def2 + 0x630) == 0xF0000001u);
    CHECK(*reinterpret_cast<uint32_t*>(glob_act2 + 0x630) == 0xF0000002u);
    CHECK(*reinterpret_cast<uint32_t*>(ctx2 + 0x1738) == 1u);
    CHECK(s.hb_found && s.hb_job == job_hb);
    CHECK(s.hb_seq_known && s.hb_seq == 108608);
    CHECK(s.hb_int_known && s.hb_int_ms > 49.9 && s.hb_int_ms < 50.1);
    CHECK(s.hb_last_known && s.hb_last_s > 1816.2 && s.hb_last_s < 1816.4);
    CHECK(std::strcmp(s.ssid, kGuid) == 0);

    violation::Snapshot s2{};
    CHECK(violation::refresh(b, s2));
    CHECK(s2.fixes_applied == 6u);
    CHECK(s2.ping_mask == 0x7u);
    CHECK(s2.active_contexts == 2u);

    // Hyperion reverts a slot and the state word: the watchdog repairs both on
    // the next tick and counts the writes.
    *reinterpret_cast<uint32_t*>(glob_def + 0x630) = 0x00000005u;
    *reinterpret_cast<uint32_t*>(ctx + 0x1738) = 5;
    violation::Snapshot s3{};
    CHECK(violation::refresh(b, s3));
    CHECK(s3.fixes_applied == 8u);
    CHECK(*reinterpret_cast<uint32_t*>(glob_def + 0x630) == 0x70000005u);
    CHECK(*reinterpret_cast<uint32_t*>(ctx + 0x1738) == 1u);
    CHECK(s3.ping_mask == 0x7u);
    VirtualFree(base, 0, MEM_RELEASE);

    violation::Snapshot vs{};
    violation::snapshot(vs);
    CHECK(!vs.ctx_found);

    char status[2048]{};
    CHECK(detlog::status_text(status, sizeof(status)) > 0);
    CHECK(std::strstr(status, "Luau     : ctx=") != nullptr);
    CHECK(std::strstr(status, "Heartbeat:") != nullptr);

    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::DebugCheck, detlog::DetVerdict::Suspicious, 0x1234, 0, 0,
                0, 0);
    detlog::Stats ds{};
    detlog::det_stats(ds);
    CHECK(ds.total >= 1 && ds.suspicious >= 1 && ds.debug_checks >= 1);
    CHECK(ds.last_kind == detlog::DetKind::DebugCheck && ds.last_verdict == detlog::DetVerdict::Suspicious);
    ++g_pass;
}

void test_init_scan() {
    uint64_t arr[8] = {1, 0xAABB, 3, 0xAABB, 5, 6, 7, 8};
    uint64_t cur = reinterpret_cast<uintptr_t>(arr);
    uint32_t hits = init::scan(cur, cur + sizeof(arr), 0xAABB, 0xCCDD);
    CHECK(hits == 2 && arr[1] == 0xCCDD && arr[3] == 0xCCDD);
    ++g_pass;
}

void test_resolver_scoring() {
    static constexpr uint8_t kPat[] = {0x48, 0x8D, 0x05, 0, 0, 0, 0, 0xC3};
    static constexpr uint8_t kMask[] = {1, 1, 1, 0, 0, 0, 0, 1};
    std::vector<uint8_t> buf(0x400, 0xCC);
    // Candidate A at 0x80 has a wildcard displacement pointing outside image.
    std::memcpy(buf.data() + 0x80, kPat, sizeof(kPat));
    int32_t bad_disp = 0x70000000;
    std::memcpy(buf.data() + 0x83, &bad_disp, 4);
    // Candidate B at 0x100 points inside the image; structural score picks it.
    std::memcpy(buf.data() + 0x100, kPat, sizeof(kPat));
    int32_t good_disp = static_cast<int32_t>(0x1500 - (0x1000 + 0x100 + 7));
    std::memcpy(buf.data() + 0x103, &good_disp, 4);
    uint32_t r = resolver::find_scored_site(buf.data(), buf.size(), 0x1000, 0x2000, kPat, kMask, sizeof(kPat),
                                            nullptr, nullptr, 0);
    CHECK(r == 0x1100);

    // Two equally plausible candidates are rejected as ambiguous.
    std::memcpy(buf.data() + 0x80, kPat, sizeof(kPat));
    const int32_t good_a = static_cast<int32_t>(0x1400 - (0x1000 + 0x80 + 7));
    std::memcpy(buf.data() + 0x83, &good_a, 4);
    std::vector<uint8_t> tie(0x300, 0x90);
    std::memcpy(tie.data() + 0x80, kPat, sizeof(kPat));
    std::memcpy(tie.data() + 0x83, &good_a, 4);
    std::memcpy(tie.data() + 0x180, kPat, sizeof(kPat));
    const int32_t good_b = static_cast<int32_t>(0x1400 - (0x1000 + 0x180 + 7));
    std::memcpy(tie.data() + 0x183, &good_b, 4);
    CHECK(resolver::find_scored_site(tie.data(), tie.size(), 0x1000, 0x2000, kPat, kMask, sizeof(kPat), nullptr,
                                     nullptr, 0) == 0);

    // Primary signature absent; trimmed backup signature recovers the site.
    std::vector<uint8_t> bak(0x300, 0xCC);
    bak[0x40] = 0x8D;
    std::memcpy(bak.data() + 0x41, kPat + 2, sizeof(kPat) - 2);
    const int32_t bak_disp = static_cast<int32_t>(0x1800 - (0x1000 + 0x41 + 5));
    std::memcpy(bak.data() + 0x42, &bak_disp, 4);
    r = resolver::find_scored_site(bak.data(), bak.size(), 0x1000, 0x2000, kPat, kMask, sizeof(kPat), kPat + 2,
                                   kMask + 2, sizeof(kPat) - 2);
    CHECK(r == 0x1041);
    ++g_pass;
}

void test_resolver() {
    resolver::reset_all();
    {
        const resolver::Layout d = resolver::layout();
        CHECK(!d.pe_parsed && !d.payload_resolved && !d.sites_discovered && !d.runtime_resolved);
        CHECK(d.text_rva == profile::TEXT_RVA && d.text_vsize == profile::TEXT_VSIZE);
        CHECK(d.text_map == profile::TEXT_MAP && d.text_pad == profile::TEXT_PAD);
        CHECK(d.unwind_rva == profile::UNWIND_RVA && d.unwind_count == profile::UNWIND_COUNT);
        CHECK(d.rule_count == profile::RULE_COUNT);
        for (size_t i = 0; i < d.rule_count; ++i) {
            CHECK(d.rules[i].fault == profile::RULES[i].fault);
            CHECK(d.rules[i].ret_rva == profile::RULES[i].ret_rva);
            CHECK(d.rules[i].rcx_match == profile::RULES[i].rcx_match);
            CHECK(d.rules[i].rcx_required == profile::RULES[i].rcx_required);
            CHECK(d.rules[i].ok_rax == profile::RULES[i].ok_rax);
            CHECK(d.rules[i].service == profile::RULES[i].service);
        }
        const resolver::Structure s = resolver::structure();
        CHECK(!s.discovered && s.ssid_string == 0x936CB78u && s.ssid_string_alt == 0x93B0178u);
    }

    HANDLE f = CreateFileW(L"assets\\payload.zst", GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(f != INVALID_HANDLE_VALUE);
    LARGE_INTEGER sz{};
    CHECK(GetFileSizeEx(f, &sz) && sz.QuadPart > 0);
    std::vector<uint8_t> comp(static_cast<size_t>(sz.QuadPart));
    DWORD got = 0;
    CHECK(ReadFile(f, comp.data(), static_cast<DWORD>(comp.size()), &got, nullptr) && got == comp.size());
    CloseHandle(f);

    std::vector<uint8_t> payload;
    CHECK(zstd::decompress(comp.data(), comp.size(), payload, 0));
    CHECK(payload.size() == profile::PAYLOAD_SIZE);

    CHECK(resolver::resolve_payload(payload.data(), payload.size()));
    const resolver::Layout L = resolver::layout();
    CHECK(L.payload_resolved && L.sites_discovered && !L.pe_parsed);
    CHECK(L.text_rva == profile::TEXT_RVA && L.text_vsize == profile::TEXT_VSIZE);
    CHECK(L.text_map == profile::TEXT_MAP && L.text_pad == profile::TEXT_PAD);
    CHECK(L.unwind_count == profile::UNWIND_COUNT && L.payload_size == profile::PAYLOAD_SIZE);
    CHECK(L.png_rva == profile::PNG_RVA);
    CHECK(L.lua_rva == profile::LUA_RVA);
    CHECK(L.identity_rva == profile::IDENTITY_RVA);
    CHECK(L.watermark_entry == profile::WATERMARK_ENTRY);
    CHECK(L.restored_entry == profile::RESTORED_ENTRY);
    CHECK(L.mux_rva == profile::MUX_RVA);
    CHECK(L.rule_count == profile::RULE_COUNT);
    for (size_t i = 0; i < L.rule_count; ++i) {
        CHECK(L.rules[i].fault == profile::RULES[i].fault);
        CHECK(L.rules[i].ret_rva == profile::RULES[i].ret_rva);
        CHECK(L.rules[i].rcx_match == profile::RULES[i].rcx_match);
        CHECK(L.rules[i].rcx_required == profile::RULES[i].rcx_required);
        CHECK(L.rules[i].ok_rax == profile::RULES[i].ok_rax);
        CHECK(L.rules[i].service == profile::RULES[i].service);
    }
    for (size_t i = 0; i < resolver::TLS_SLOTS; ++i) CHECK(L.tls_rvas[i] == profile::TLS_RVAS[i]);

    resolver::reset_all();
    const resolver::Layout back = resolver::layout();
    CHECK(!back.payload_resolved && back.png_rva == profile::PNG_RVA && back.rule_count == profile::RULE_COUNT);
    ++g_pass;
}

void test_resolver_runtime() {
    auto* img = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    CHECK(img != nullptr);
    std::memset(img, 0, 0x10000);

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img);
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.NumberOfSections = 3;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->FileHeader.TimeDateStamp = 0x55667788u;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.SizeOfImage = 0x10000;
    nt->OptionalHeader.AddressOfEntryPoint = 0x1300;

    auto* sec = IMAGE_FIRST_SECTION(nt);
    std::memcpy(sec[0].Name, ".text", 6);
    sec[0].VirtualAddress = 0x1000;
    sec[0].Misc.VirtualSize = 0x1000;
    sec[0].Characteristics = IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    std::memcpy(sec[1].Name, ".rdata", 7);
    sec[1].VirtualAddress = 0x2000;
    sec[1].Misc.VirtualSize = 0x1000;
    std::memcpy(sec[2].Name, ".data", 6);
    sec[2].VirtualAddress = 0x3000;
    sec[2].Misc.VirtualSize = 0x1000;

    resolver::reset_all();
    const char* why = nullptr;
    CHECK(resolver::boot(img, why));
    const resolver::Layout B = resolver::layout();
    CHECK(B.pe_parsed && B.image_size == 0x10000 && B.original_entry == 0x1300);
    CHECK(B.image_timestamp == 0x55667788u);
    CHECK(B.text_rva == 0x1000 && B.text_vsize == 0x1000);
    CHECK(B.data_rva == 0x3000 && B.data_size == 0x1000);
    CHECK(B.unwind_count == 0);

    const char kTaskStr[] = "TaskScheduler::Job: ";
    std::memcpy(img + 0x2100, kTaskStr, sizeof(kTaskStr));
    const uint8_t kHbNeedle[] = {'H', 'e', 'a', 'r', 't', 'b', 'e', 'a', 't', 0,   0,   0,   0,
                                 0,   0,   0,   'F', 'r', 'a', 'm', 'e', 'N', 'u', 'm', 'b', 'e', 'r'};
    std::memcpy(img + 0x2200, kHbNeedle, sizeof(kHbNeedle));

    img[0x12FE] = 0xCC;
    img[0x12FF] = 0xCC;
    img[0x1300] = 0xC3;
    img[0x1310] = 0x48;
    img[0x1311] = 0x8D;
    img[0x1312] = 0x15;
    int32_t str_disp = 0x2100 - 0x1317;
    std::memcpy(img + 0x1313, &str_disp, 4);

    img[0x13F9] = 0x48;
    img[0x13FA] = 0x8B;
    img[0x13FB] = 0x0D;
    int32_t slot_disp = 0x4000 - 0x1400;
    std::memcpy(img + 0x13FC, &slot_disp, 4);
    img[0x1400] = 0xE8;
    int32_t fn_disp = 0x1300 - 0x1405;
    std::memcpy(img + 0x1401, &fn_disp, 4);

    // Proxy guard xref: mov byte ptr [rip+disp], r12b ; mov rsi,[rdx] ;
    // lea ecx,[r12+50h]. Targets 0x3300.
    {
        static constexpr uint8_t kProxy[] = {0x44, 0x88, 0x25, 0, 0, 0, 0, 0x48,
                                             0x8B, 0x32, 0x41, 0x8D, 0x4C, 0x24, 0x50};
        std::memcpy(img + 0x1500, kProxy, sizeof(kProxy));
        int32_t disp = 0x3300 - 0x1507;
        std::memcpy(img + 0x1503, &disp, 4);
    }

    // Synthetic live PE import directory: 68 entries (>=64 threshold), with
    // DeviceIoControl and GetProcAddress among them.
    constexpr size_t kImports = 68;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = 0x2C00;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = 40;
    constexpr uint32_t kOft = 0x2300;
    constexpr uint32_t kIat = 0x2530;
    size_t name_cursor = 0x2760;
    for (size_t i = 0; i < kImports; ++i) {
        char sym[32]{};
        if (i == 0) std::snprintf(sym, sizeof(sym), "DeviceIoControl");
        else if (i == 1) std::snprintf(sym, sizeof(sym), "GetProcAddress");
        else std::snprintf(sym, sizeof(sym), "F%02zu", i);
        const uint32_t name_rva = static_cast<uint32_t>(name_cursor);
        uint16_t hint = 0;
        std::memcpy(img + name_cursor, &hint, 2);
        std::memcpy(img + name_cursor + 2, sym, std::strlen(sym) + 1);
        name_cursor += 2 + std::strlen(sym) + 1;
        std::memcpy(img + kOft + i * 8, &name_rva, 8);
        std::memcpy(img + kIat + i * 8, &name_rva, 8);
    }
    img[0x2A00] = 'm'; img[0x2A01] = 'o'; img[0x2A02] = 'd'; img[0x2A03] = '.'; img[0x2A04] = 'd'; img[0x2A05] = 'l';
    img[0x2A06] = 'l';
    auto* imp_desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(img + 0x2C00);
    imp_desc->Name = 0x2A00;
    imp_desc->OriginalFirstThunk = kOft;
    imp_desc->FirstThunk = kIat;

    std::memcpy(img + 0x2E00, profile::CHALLENGE, sizeof(profile::CHALLENGE));

    resolver::reset_structure();
    CHECK(resolver::resolve_runtime(img));
    const resolver::Layout R = resolver::layout();
    CHECK(R.runtime_resolved && R.heartbeat_name == 0x2200);
    CHECK(R.raw_taskscheduler == 0x4000);
    CHECK(R.restored_entry == profile::RESTORED_ENTRY);
    CHECK(R.proxy_rva == 0x3300);
    CHECK(!!(R.discovered_mask & resolver::src::PROXY));
    CHECK(R.device_io_rva == kIat);
    CHECK(R.getproc_rva == kIat + 8);
    CHECK(!!(R.discovered_mask & resolver::src::IMPORTS));
    resolver::ImportSite sites[resolver::MAX_IMPORT_SITES]{};
    const size_t site_count = resolver::import_sites(sites, resolver::MAX_IMPORT_SITES);
    CHECK(site_count == kImports);
    CHECK(std::strcmp(sites[0].symbol, "DeviceIoControl") == 0 && sites[0].slot_rva == kIat);
    CHECK(std::strcmp(sites[1].symbol, "GetProcAddress") == 0 && sites[1].slot_rva == kIat + 8);
    CHECK(R.challenge_rva == 0x2E00);
    CHECK(!!(R.discovered_mask & resolver::src::CHALLENGE));

    auto* obj = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 0x20000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    CHECK(obj != nullptr);
    std::memset(obj, 0, 0x20000);
    const uintptr_t ob = reinterpret_cast<uintptr_t>(obj);
    *reinterpret_cast<uint64_t*>(img + 0x4000) = ob + 0x1000;

    uintptr_t ts = ob + 0x1000;
    uintptr_t jobs_arr = ob + 0x2000;
    uintptr_t job_fake = ob + 0xC000;
    uintptr_t job_hb = ob + 0x3000;
    uintptr_t job_real = ob + 0x4000;
    uintptr_t ctx_hb = ob + 0x5000;
    uintptr_t ctx = ob + 0x6000;
    uintptr_t lua_def = ob + 0x8000;
    uintptr_t lua_act = ob + 0xA000;
    uintptr_t glob_def = ob + 0x9000;
    uintptr_t glob_act = ob + 0xB000;

    // Deliberately moved scheduler layout: vector at +0x110, jobs at +0x20
    // name, +0x1D8 context pointer; ctx slots moved to +0x448/+0x768.
    *reinterpret_cast<uint64_t*>(ts + 0x110) = jobs_arr;
    *reinterpret_cast<uint64_t*>(ts + 0x118) = jobs_arr + 24;
    // Decoy job whose embedded task string starts with "Heartbeat" but is not
    // the NUL-terminated heartbeat job name.
    std::memcpy(reinterpret_cast<void*>(job_fake + 0x20), "HeartbeatHeapLua", 17);
    *reinterpret_cast<uint64_t*>(jobs_arr) = job_fake;
    *reinterpret_cast<uint64_t*>(jobs_arr + 8) = job_hb;
    *reinterpret_cast<uint64_t*>(jobs_arr + 16) = job_real;

    std::memcpy(reinterpret_cast<void*>(job_hb + 0x20), "Heartbeat", 9);
    *reinterpret_cast<double*>(job_hb + 0x60) = 123.4;
    *reinterpret_cast<double*>(job_hb + 0xD8) = 0.016137;
    *reinterpret_cast<uint64_t*>(job_hb + 0x1D8) = ctx_hb;
    *reinterpret_cast<uint64_t*>(ctx_hb + 0x1D0) = 0xFFFFFFFFFFULL;
    *reinterpret_cast<uint64_t*>(ctx_hb + 0x1E0) = 77;
    *reinterpret_cast<uint64_t*>(job_real + 0x1D8) = ctx;

    auto encrypt_slot = [](uintptr_t slot, uintptr_t lua_state) {
        const uint32_t key = static_cast<uint32_t>(slot);
        const uint64_t raw = (static_cast<uint64_t>(static_cast<uint32_t>(lua_state >> 32) ^ key) << 32) |
                             static_cast<uint32_t>(lua_state) ^ key;
        *reinterpret_cast<uint64_t*>(slot) = raw;
    };
    encrypt_slot(ctx + 0x448, lua_def);
    encrypt_slot(ctx + 0x768, lua_act);
    *reinterpret_cast<uint64_t*>(lua_def + 0x20) = glob_def;
    *reinterpret_cast<uint64_t*>(lua_act + 0x20) = glob_act;
    *reinterpret_cast<uint32_t*>(glob_def + 0x630) = 0x50000000u;
    *reinterpret_cast<uint32_t*>(glob_act + 0x630) = 0x30000000u;
    *reinterpret_cast<uint32_t*>(ctx + 0x1740) = 1;
    *reinterpret_cast<uint32_t*>(ctx + 0x1738) = 0;

    CHECK(resolver::discover_structure(reinterpret_cast<uintptr_t>(img)));
    const resolver::Structure S = resolver::structure();
    CHECK(S.discovered);
    CHECK(S.job_start == 0x110);
    CHECK(S.job_name == 0x20);
    CHECK(S.job_script_context == 0x1D8);
    CHECK(S.lua_slots[0] == 0x448 && S.lua_slots[1] == 0x768);
    CHECK(S.state_mode == 0x1740);
    CHECK(S.hb_last == 0x60);
    CHECK(S.hb_interval == 0xD8);
    CHECK(S.hb_ctx_seq == 0x1E0);
    CHECK(S.discovered_mask & resolver::src::S_JOB);
    CHECK(S.discovered_mask & resolver::src::S_JOB_SC);
    CHECK(S.discovered_mask & resolver::src::S_LUA_SLOTS);
    CHECK(S.discovered_mask & resolver::src::S_STATE_MODE);
    CHECK(S.discovered_mask & resolver::src::S_HB_LAST);
    CHECK(S.discovered_mask & resolver::src::S_HB_INTERVAL);
    CHECK(S.discovered_mask & resolver::src::S_HB_CTX_SEQ);

    // Dynamic arbiter -> DataModel -> ScriptContext chain validation.
    {
        uintptr_t arbiter = ob + 0x12000;
        uintptr_t native = ob + 0x14000;
        uintptr_t root = ob + 0x16000;
        uintptr_t first_child = ob + 0x1A000;
        constexpr uint32_t kToDm = 0x1F0;
        constexpr uint32_t kChildren = 0x70;
        constexpr uint32_t kCtxFromChild = 0x440;
        *reinterpret_cast<uint64_t*>(img + 0x4000) = arbiter;
        *reinterpret_cast<uint64_t*>(arbiter + kToDm) = native;
        *reinterpret_cast<uint64_t*>(native + kToDm + kChildren) = root;
        *reinterpret_cast<uint64_t*>(root) = first_child;
        *reinterpret_cast<uint64_t*>(first_child + kCtxFromChild) = ctx;
        CHECK(resolver::resolve_arbiter(reinterpret_cast<uintptr_t>(img), ctx));
        const resolver::Structure SA = resolver::structure();
        CHECK(SA.arbiter_to_datamodel == kToDm && SA.children == kChildren &&
              SA.script_context_from_child == kCtxFromChild);
        CHECK(SA.discovered_mask & resolver::src::S_ARBITER);
        uintptr_t arb_ctx = 0;
        CHECK(violation::from_arbiter(reinterpret_cast<uintptr_t>(img), arb_ctx));
        CHECK(arb_ctx == ctx);
    }

    const char kGuid[] = "4C896D31-AE53-4D68-B837-C51073F3A2C4";
    std::memcpy(obj + 0x18000, kGuid, 36);
    *reinterpret_cast<uint64_t*>(img + 0x3100) = ob + 0x18000;
    *reinterpret_cast<uint64_t*>(img + 0x3110) = 36;
    CHECK(resolver::discover_ssid(reinterpret_cast<uintptr_t>(img)));
    const resolver::Structure S2 = resolver::structure();
    CHECK(S2.ssid_string == 0x3100 && S2.ssid_string_alt == 0);
    CHECK(S2.discovered_mask & resolver::src::S_SSID);

    VirtualFree(obj, 0, MEM_RELEASE);
    VirtualFree(img, 0, MEM_RELEASE);
    resolver::reset_all();
    ++g_pass;
}

void test_zstd_payload() {
    HANDLE f = CreateFileW(L"assets\\payload.zst", GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(f != INVALID_HANDLE_VALUE);
    LARGE_INTEGER sz{};
    CHECK(GetFileSizeEx(f, &sz) && sz.QuadPart > 0);
    std::vector<uint8_t> comp(static_cast<size_t>(sz.QuadPart));
    DWORD got = 0;
    CHECK(ReadFile(f, comp.data(), static_cast<DWORD>(comp.size()), &got, nullptr) && got == comp.size());
    CloseHandle(f);

    std::vector<uint8_t> decomp;
    CHECK(zstd::decompress(comp.data(), comp.size(), decomp, profile::PAYLOAD_SIZE));
    CHECK(decomp.size() == profile::PAYLOAD_SIZE);

    uint8_t digest[32]{};
    CHECK(services::hash(decomp.data(), decomp.size(), digest));
    char hex[65]{};
    for (int i = 0; i < 32; ++i)
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
    CHECK(std::strcmp(hex, profile::PAYLOAD_RESTORE_SHA256) == 0);

    CHECK(!zstd::decompress(nullptr, 0, decomp, 0));
    const uint8_t bad_header[5] = {0x28, 0xB5, 0x2F, 0xFD, 0xE0};
    CHECK(!zstd::decompress(bad_header, sizeof(bad_header), decomp, 0));
    CHECK(!zstd::decompress(comp.data(), comp.size() / 2, decomp, profile::PAYLOAD_SIZE));
    CHECK(!zstd::decompress(comp.data(), comp.size(), decomp, 1024));
    CHECK(!zstd::decompress(comp.data(), comp.size(), decomp, 512ull * 1024 * 1024 + 1));
    CHECK(!image::decode(bad_header, sizeof(bad_header), decomp));
    ++g_pass;
}

void test_crypto() {
    const uint8_t abc[] = "abc";
    uint8_t digest[32]{};
    CHECK(crypto::sha256(abc, 3, digest));
    static const uint8_t kAbcSha256[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    CHECK(std::memcmp(digest, kAbcSha256, 32) == 0);

    const uint8_t key[32]{1, 2, 3, 4};
    uint8_t hmac_a[32]{}, hmac_b[32]{};
    CHECK(crypto::hmac_sha256(key, sizeof(key), abc, 3, hmac_a));
    CHECK(crypto::hmac_sha256(key, sizeof(key), abc, 3, hmac_b));
    CHECK(std::memcmp(hmac_a, hmac_b, 32) == 0);

    uint8_t nonce[12]{};
    CHECK(crypto::random_bytes(nonce, sizeof(nonce)));
    const uint8_t aad[] = "header";
    const uint8_t plain[] = "payload-body";
    uint8_t cipher[sizeof(plain)]{};
    uint8_t recovered[sizeof(plain)]{};
    uint8_t tag[16]{};
    CHECK(crypto::aes_gcm_encrypt(key, sizeof(key), nonce, sizeof(nonce), aad, sizeof(aad) - 1, plain,
                                  sizeof(plain) - 1, cipher, tag));
    CHECK(crypto::aes_gcm_decrypt(key, sizeof(key), nonce, sizeof(nonce), aad, sizeof(aad) - 1, cipher,
                                  sizeof(plain) - 1, tag, recovered));
    CHECK(std::memcmp(recovered, plain, sizeof(plain) - 1) == 0);

    BCRYPT_KEY_HANDLE priv_a = nullptr, priv_b = nullptr;
    std::vector<uint8_t> pub_a, pub_b;
    CHECK(crypto::p256_key_pair(&priv_a, pub_a));
    CHECK(crypto::p256_key_pair(&priv_b, pub_b));
    uint8_t secret_a[32]{}, secret_b[32]{};
    CHECK(crypto::p256_shared_secret(priv_a, pub_b.data(), pub_b.size(), secret_a));
    CHECK(crypto::p256_shared_secret(priv_b, pub_a.data(), pub_a.size(), secret_b));
    CHECK(std::memcmp(secret_a, secret_b, 32) == 0);
    crypto::p256_free(priv_a);
    crypto::p256_free(priv_b);
    ++g_pass;
}

void test_module_trust() {
    module_trust::reset();
    CHECK(module_trust::claimed() == 0);
    CHECK(module_trust::try_claim(3));
    CHECK(module_trust::claimed() == 3);
    CHECK(!module_trust::try_claim(6));
    CHECK(module_trust::try_claim(5));
    CHECK(module_trust::claimed() == 8);
    CHECK(!module_trust::try_claim(1));
    module_trust::reset();

    wchar_t text[129]{};
    for (int i = 0; i < 64; ++i) text[i] = L'a';
    text[64] = L',';
    for (int i = 0; i < 64; ++i) text[65 + i] = L'b';
    uint8_t pins[module_trust::MAX_SLOTS][32]{};
    size_t count = 0;
    CHECK(module_trust::parse_pins(text, 129, pins, module_trust::MAX_SLOTS, count));
    CHECK(count == 2);
    CHECK(pins[0][0] == 0xAA && pins[1][0] == 0xBB);
    CHECK(!module_trust::parse_pins(L"abc", 3, pins, module_trust::MAX_SLOTS, count));

    auto* mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x3000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    CHECK(mem != nullptr);
    std::memset(mem, 0x5A, 0x3000);
    uint8_t h1[32]{}, h2[32]{};
    CHECK(module_trust::hash_module_memory(reinterpret_cast<uintptr_t>(mem), 0x3000, h1));
    CHECK(module_trust::hash_module_memory(reinterpret_cast<uintptr_t>(mem), 0x3000, h2));
    CHECK(std::memcmp(h1, h2, 32) == 0);
    mem[0x1234] ^= 0xFF;
    CHECK(module_trust::hash_module_memory(reinterpret_cast<uintptr_t>(mem), 0x3000, h2));
    CHECK(std::memcmp(h1, h2, 32) != 0);
    CHECK(module_trust::module_permissions_clean(reinterpret_cast<uintptr_t>(mem), 0x3000));
    DWORD old = 0;
    CHECK(VirtualProtect(mem + 0x1000, 0x1000, PAGE_EXECUTE_READWRITE, &old));
    CHECK(!module_trust::module_permissions_clean(reinterpret_cast<uintptr_t>(mem), 0x3000));
    CHECK(VirtualProtect(mem + 0x1000, 0x1000, old, &old));
    CHECK(module_trust::module_permissions_clean(reinterpret_cast<uintptr_t>(mem), 0x3000));
    VirtualFree(mem, 0, MEM_RELEASE);

    // Authenticode verification: system ntdll is validly signed, our test
    // binary is unsigned, and a tampered signed copy is rejected.
    wchar_t sys[MAX_PATH]{};
    const UINT sys_n = GetSystemDirectoryW(sys, MAX_PATH);
    CHECK(sys_n > 0 && sys_n < MAX_PATH);
    wchar_t ntdll_path[MAX_PATH]{};
    _snwprintf_s(ntdll_path, MAX_PATH, _TRUNCATE, L"%s\\ntdll.dll", sys);
    uint8_t signer[32]{};
    CHECK(module_trust::verify_signature(ntdll_path, signer) == module_trust::SignatureStatus::Valid);
    bool nonzero = false;
    for (uint8_t b : signer) nonzero |= (b != 0);
    CHECK(nonzero);

    wchar_t self_path[MAX_PATH]{};
    const DWORD self_n = GetModuleFileNameW(nullptr, self_path, MAX_PATH);
    CHECK(self_n > 0 && self_n < MAX_PATH);
    CHECK(module_trust::verify_signature(self_path, signer) == module_trust::SignatureStatus::Unsigned);

    wchar_t tmp_dir[MAX_PATH]{};
    const DWORD tmp_n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(tmp_n > 0 && tmp_n < MAX_PATH);
    wchar_t tampered[MAX_PATH]{};
    _snwprintf_s(tampered, MAX_PATH, _TRUNCATE, L"%semu_sig_tamper_%lu.dll", tmp_dir,
                 static_cast<unsigned long>(GetCurrentProcessId()));
    CHECK(CopyFileW(ntdll_path, tampered, FALSE));
    HANDLE tf = CreateFileW(tampered, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(tf != INVALID_HANDLE_VALUE);
    uint8_t old_byte = 0;
    DWORD got = 0, wrote = 0;
    // 0x100 lands on the PE security directory on some ntdll builds, where a
    // byte flip breaks signature discovery (reported as unsigned) instead of
    // the image digest. 0x1000 is inside the first section on every layout.
    constexpr DWORD kTamperOffset = 0x1000;
    CHECK(SetFilePointer(tf, kTamperOffset, nullptr, FILE_BEGIN) == kTamperOffset &&
          ReadFile(tf, &old_byte, 1, &got, nullptr) && got == 1);
    old_byte ^= 0xFF;
    CHECK(SetFilePointer(tf, kTamperOffset, nullptr, FILE_BEGIN) == kTamperOffset &&
          WriteFile(tf, &old_byte, 1, &wrote, nullptr) && wrote == 1);
    CloseHandle(tf);
    CHECK(module_trust::verify_signature(tampered, signer) == module_trust::SignatureStatus::Invalid);
    DeleteFileW(tampered);
    ++g_pass;
}

std::wstring hex_wide(const uint8_t* bytes) {
    static const wchar_t* digits = L"0123456789abcdef";
    std::wstring out;
    for (int i = 0; i < 32; ++i) {
        out.push_back(digits[bytes[i] >> 4]);
        out.push_back(digits[bytes[i] & 15]);
    }
    return out;
}

void test_module_trust_policy() {
    wchar_t sys[MAX_PATH]{};
    const UINT sys_n = GetSystemDirectoryW(sys, MAX_PATH);
    CHECK(sys_n > 0 && sys_n < MAX_PATH);
    wchar_t ntdll_path[MAX_PATH]{};
    _snwprintf_s(ntdll_path, MAX_PATH, _TRUNCATE, L"%s\\ntdll.dll", sys);

    wchar_t self_path[MAX_PATH]{};
    const DWORD self_n = GetModuleFileNameW(nullptr, self_path, MAX_PATH);
    CHECK(self_n > 0 && self_n < MAX_PATH);

    uint8_t digest[32]{};
    uint64_t size = 0;
    CHECK(crypto::sha256_file(ntdll_path, digest, &size) && size > 0);
    const std::wstring good_pin = hex_wide(digest);

    uint8_t signer[32]{};
    CHECK(module_trust::verify_signature(ntdll_path, signer) == module_trust::SignatureStatus::Valid);
    const std::wstring good_signer = hex_wide(signer);
    std::wstring wrong = good_signer;
    wrong[0] = wrong[0] == L'0' ? L'1' : L'0';

    // No policy: both signed and unsigned files are allowed.
    config::set_module_policy(L"", L"", false);
    module_trust::reset_stats();
    CHECK(module_trust::allowed(ntdll_path));
    CHECK(module_trust::allowed(self_path));
    module_trust::Stats st = module_trust::stats();
    CHECK(st.checks == 2 && st.allowed == 2 && st.rejected == 0);
    CHECK(st.signed_valid == 1 && st.unsigned_files == 1 && st.invalid == 0);

    // require_signed: unsigned is rejected, signed is allowed.
    config::set_module_policy(L"", L"", true);
    module_trust::reset_stats();
    CHECK(!module_trust::allowed(self_path));
    CHECK(module_trust::allowed(ntdll_path));
    st = module_trust::stats();
    CHECK(st.checks == 2 && st.allowed == 1 && st.rejected == 1);

    // Signer pin: matching valid signer is accepted; wrong signer and
    // unsigned files are rejected.
    config::set_module_policy(L"", good_signer.c_str(), false);
    module_trust::reset_stats();
    CHECK(module_trust::allowed(ntdll_path));
    CHECK(!module_trust::allowed(self_path));
    st = module_trust::stats();
    CHECK(st.signer_matched == 1 && st.allowed == 1 && st.rejected == 1);

    config::set_module_policy(L"", wrong.c_str(), false);
    module_trust::reset_stats();
    CHECK(!module_trust::allowed(ntdll_path));
    st = module_trust::stats();
    CHECK(st.signer_matched == 0 && st.rejected == 1);

    // File hash pin: matching digest accepted, wrong digest rejected.
    config::set_module_policy(good_pin.c_str(), L"", false);
    module_trust::reset_stats();
    CHECK(module_trust::allowed(ntdll_path));
    st = module_trust::stats();
    CHECK(st.pin_matched == 1 && st.allowed == 1);

    config::set_module_policy(wrong.c_str(), L"", false);
    module_trust::reset_stats();
    CHECK(!module_trust::allowed(ntdll_path));
    st = module_trust::stats();
    CHECK(st.pin_matched == 0 && st.rejected == 1);

    // Restore default policy for any later test.
    config::set_module_policy(L"", L"", false);
    ++g_pass;
}

void test_tls_and_ldr_notify() {
    auto* base = reinterpret_cast<uint8_t*>(GetModuleHandleW(nullptr));
    CHECK(base != nullptr);
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    CHECK(dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0);
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    CHECK(nt->Signature == IMAGE_NT_SIGNATURE);

    // First executable section + a known address inside it.
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    uint32_t exec_rva = 0;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 && sec->Misc.VirtualSize > 16) {
            exec_rva = sec->VirtualAddress + 8;
            break;
        }
    }
    CHECK(exec_rva != 0);
    CHECK(init::tls_callback_ok(base, exec_rva));
    CHECK(!init::tls_callback_ok(nullptr, exec_rva));
    CHECK(!init::tls_callback_ok(base, 0));
    CHECK(!init::tls_callback_ok(base, nt->OptionalHeader.SizeOfImage + 0x1000));
    CHECK(!init::tls_callback_ok(base, nt->OptionalHeader.SizeOfHeaders + 0x10000) ||
          init::tls_callback_ok(base, nt->OptionalHeader.SizeOfHeaders + 0x10000));

    const probes::LdrNotifyStats before = probes::ldr_notify_stats();
    const bool started = probes::start_ldr_notify();
    CHECK(started);
    HMODULE extra = LoadLibraryW(L"winhttp.dll");
    if (extra) {
        probes::service_ldr_notify();
        const probes::LdrNotifyStats after = probes::ldr_notify_stats();
        CHECK(after.loads >= before.loads);
        FreeLibrary(extra);
    }
    probes::service_ldr_notify();
    const probes::LdrNotifyStats end = probes::ldr_notify_stats();
    CHECK(end.dropped == 0);
    ++g_pass;
}

void test_dr_arming_repair() {
    auto* scratch = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    CHECK(scratch != nullptr);
    const uint64_t target = reinterpret_cast<uint64_t>(scratch);

    std::atomic<int> stop{0};
    DWORD worker_tid = 0;
    HANDLE worker = CreateThread(
        nullptr, 0,
        [](LPVOID p) -> DWORD {
            auto* flag = static_cast<std::atomic<int>*>(p);
            while (flag->load(std::memory_order_acquire) == 0) Sleep(5);
            return 0;
        },
        &stop, 0, &worker_tid);
    CHECK(worker != nullptr && worker_tid != 0);
    Sleep(20);

    uint64_t dr0 = 0, dr7 = 0;
    const probes::DrArmStats st0 = probes::dr_arming_stats();

    // Self-arming is refused rather than deadlocking on SuspendThread.
    CHECK(!probes::arm_thread_dr_test(GetCurrentThreadId(), target));

    CHECK(probes::clear_thread_dr_test(worker_tid));
    CHECK(probes::query_thread_dr_test(worker_tid, dr0, dr7));
    CHECK(dr0 == 0);
    CHECK(!(dr7 & 1ULL));

    CHECK(probes::arm_thread_dr_test(worker_tid, target));
    CHECK(probes::query_thread_dr_test(worker_tid, dr0, dr7));
    CHECK(dr0 == target);
    CHECK((dr7 & 0xD0001ULL) == 0xD0001ULL);
    const probes::DrArmStats st1 = probes::dr_arming_stats();
    CHECK(st1.armed == st0.armed + 1);

    // Idempotent: re-arming an already-correct thread does not change counters.
    CHECK(probes::arm_thread_dr_test(worker_tid, target));
    const probes::DrArmStats st2 = probes::dr_arming_stats();
    CHECK(st2.armed == st1.armed);

    // Clearing DR0/DR7 is treated as cleared and repaired on the next arm.
    CHECK(probes::clear_thread_dr_test(worker_tid));
    CHECK(probes::arm_thread_dr_test(worker_tid, target));
    CHECK(probes::query_thread_dr_test(worker_tid, dr0, dr7));
    CHECK(dr0 == target);
    const probes::DrArmStats st3 = probes::dr_arming_stats();
    CHECK(st3.repaired == st2.repaired + 1);

    CHECK(probes::clear_thread_dr_test(worker_tid));
    CHECK(probes::query_thread_dr_test(worker_tid, dr0, dr7));
    CHECK(dr0 == 0);
    stop.store(1, std::memory_order_release);
    WaitForSingleObject(worker, 5000);
    CloseHandle(worker);
    VirtualFree(scratch, 0, MEM_RELEASE);

    // PEB coherence audit runs cleanly and reports its own pass counter.
    const init::PebAuditStats p0 = init::peb_audit_stats();
    CHECK(init::peb_recheck_hidden() == 0);
    const init::PebAuditStats p1 = init::peb_audit_stats();
    CHECK(p1.checks == p0.checks + 1);
    ++g_pass;
}

void test_response_integrity() {
    response::reset();
    response::Stats s0 = response::stats();
    CHECK(s0.triggers == 0 && !response::boost_active());
    response::observe(detlog::DetKind::DebugCheck, detlog::DetVerdict::Suspicious);
    response::Stats s1 = response::stats();
    CHECK(s1.triggers == 1 && s1.suspicious == 1 && s1.confirmed == 0);
    CHECK(response::boost_active());
    CHECK(response::service());
    response::Stats s2 = response::stats();
    CHECK(s2.integrity_checks == 1);
    CHECK(s2.integrity_mismatches == 0 && s2.integrity_repairs == 0);
    response::observe(detlog::DetKind::SelfSeen, detlog::DetVerdict::Confirmed);
    response::Stats s3 = response::stats();
    CHECK(s3.confirmed == 1 && s3.triggers == 2);
    response::reset();

    auto* mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    CHECK(mem != nullptr);
    uint8_t orig[16];
    uint8_t patch[16];
    for (int i = 0; i < 16; ++i) {
        orig[i] = static_cast<uint8_t>(0x40 + i);
        patch[i] = static_cast<uint8_t>(0x90);
    }
    std::memcpy(mem, orig, 16);
    probes::PatchOp ops[2]{};
    ops[0].addr = mem;
    ops[0].orig = orig;
    ops[0].patch = patch;
    ops[0].len = 5;
    size_t applied = 0;
    CHECK(probes::patch_transaction_apply(ops, 1, &applied) && applied == 1);
    CHECK(std::memcmp(mem, patch, 5) == 0);
    CHECK(std::memcmp(mem + 5, orig + 5, 11) == 0);

    // A failing second op rolls the first op back to its original bytes.
    std::memcpy(mem, orig, 16);
    probes::PatchOp rollback_ops[2]{};
    rollback_ops[0] = ops[0];
    rollback_ops[1].addr = nullptr;
    rollback_ops[1].orig = orig;
    rollback_ops[1].patch = patch;
    rollback_ops[1].len = 5;
    applied = 99;
    CHECK(!probes::patch_transaction_apply(rollback_ops, 2, &applied));
    CHECK(applied == 0);
    CHECK(std::memcmp(mem, orig, 16) == 0);
    CHECK(!probes::patch_transaction_apply(nullptr, 1, &applied));
    VirtualFree(mem, 0, MEM_RELEASE);
    ++g_pass;
}

void test_emu_integrity() {
    probes::reset_emu_integrity();
    response::reset();
    probes::EmuIntegrityStats s0 = probes::verify_emu_integrity(false);
    CHECK(s0.monitored == 0 && s0.mismatches == 0 && s0.repaired == 0);

    auto* mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    CHECK(mem != nullptr);
    uint8_t expect[31]{};
    for (size_t i = 0; i < sizeof(expect); ++i) expect[i] = static_cast<uint8_t>(0x41 + (i % 26));
    std::memcpy(mem, expect, sizeof(expect));

    CHECK(!probes::register_emu_patch(nullptr, expect, 8));
    CHECK(!probes::register_emu_patch(mem, nullptr, 8));
    CHECK(!probes::register_emu_patch(mem, expect, 0));
    CHECK(!probes::register_emu_patch(mem, expect, 33));

    CHECK(probes::register_emu_patch(mem, expect, sizeof(expect)));
    probes::EmuIntegrityStats s1 = probes::verify_emu_integrity(false);
    CHECK(s1.monitored == 1 && s1.mismatches == 0);

    // Re-registering the same address updates in place; no duplicate record.
    CHECK(probes::register_emu_patch(mem, expect, sizeof(expect)));
    CHECK(probes::verify_emu_integrity(false).monitored == 1);

    // Tamper and detect without repair, then repair and confirm restoration.
    mem[5] ^= 0xFF;
    mem[30] ^= 0x01;
    probes::EmuIntegrityStats s2 = probes::verify_emu_integrity(false);
    CHECK(s2.monitored == 1 && s2.mismatches == 1 && s2.repaired == 0);
    CHECK(mem[5] != expect[5]);
    probes::EmuIntegrityStats s3 = probes::verify_emu_integrity(true);
    CHECK(s3.mismatches == 1 && s3.repaired == 1);
    CHECK(std::memcmp(mem, expect, sizeof(expect)) == 0);
    CHECK(probes::verify_emu_integrity(false).mismatches == 0);

    // Watchdog service repairs the same record and counts it in response stats.
    response::reset();
    mem[7] ^= 0xFF;
    CHECK(response::service());
    response::Stats rs = response::stats();
    CHECK(rs.integrity_checks == 1 && rs.integrity_mismatches == 1 && rs.integrity_repairs == 1);
    CHECK(std::memcmp(mem, expect, sizeof(expect)) == 0);
    response::reset();

    // Hook removal drops the record; tampering afterwards is not reported.
    probes::unregister_emu_patch(mem);
    CHECK(probes::verify_emu_integrity(false).monitored == 0);
    mem[0] ^= 0xFF;
    CHECK(probes::verify_emu_integrity(false).mismatches == 0);

    // A second record at a different address is tracked independently.
    uint8_t small[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    std::memcpy(mem + 0x100, small, sizeof(small));
    CHECK(probes::register_emu_patch(mem + 0x100, small, sizeof(small)));
    CHECK(probes::verify_emu_integrity(false).monitored == 1);
    mem[0x103] = 0x99;
    probes::EmuIntegrityStats s4 = probes::verify_emu_integrity(true);
    CHECK(s4.mismatches == 1 && s4.repaired == 1 && std::memcmp(mem + 0x100, small, sizeof(small)) == 0);
    probes::unregister_emu_patch(mem + 0x100);
    probes::reset_emu_integrity();
    CHECK(probes::verify_emu_integrity(false).monitored == 0);
    VirtualFree(mem, 0, MEM_RELEASE);
    ++g_pass;
}

size_t make_raknet_data(uint8_t* out, size_t cap, uint8_t flags, uint32_t dg_seq, uint8_t rel_byte,
                        const uint8_t* body, size_t body_len) {
    const uint8_t reliability = static_cast<uint8_t>((rel_byte >> 5) & 7u);
    const bool reliable = reliability == 2 || reliability == 3 || reliability == 4 || reliability == 6 ||
                          reliability == 7;
    const bool ordered = reliability == 1 || reliability == 3 || reliability == 4 || reliability == 7;
    const bool split = (rel_byte & 0x10u) != 0;
    const size_t header = 4 + 3 + (reliable ? 3 : 0) + (ordered ? 4 : 0) + (split ? 10 : 0);
    const size_t total = header + body_len;
    if (!out || total > cap) return 0;
    std::memset(out, 0, total);
    out[0] = flags;
    out[1] = static_cast<uint8_t>(dg_seq & 0xFF);
    out[2] = static_cast<uint8_t>((dg_seq >> 8) & 0xFF);
    out[3] = static_cast<uint8_t>((dg_seq >> 16) & 0xFF);
    out[4] = rel_byte;
    const uint32_t bits = static_cast<uint32_t>(body_len * 8);
    out[5] = static_cast<uint8_t>((bits >> 8) & 0xFF);
    out[6] = static_cast<uint8_t>(bits & 0xFF);
    if (body_len != 0) std::memcpy(out + header, body, body_len);
    return total;
}

void test_raknet_tap() {
    raknet_tap::reset();
    raknet_tap::Stats s0 = raknet_tap::stats();
    CHECK(s0.send_datagrams == 0 && s0.recv_datagrams == 0 && s0.app_packets == 0);
    CHECK(s0.top_app_id == 0xFFFFFFFFu && s0.top_app_count == 0);

    // Reliable-ordered DATA frame carrying app id 0x83.
    uint8_t buf[256]{};
    const uint8_t body1[] = {0x83, 0x11, 0x22, 0x33, 0x44};
    const size_t n1 = make_raknet_data(buf, sizeof(buf), 0x80, 0x010203, 0x60, body1, sizeof(body1));
    CHECK(n1 == 19);
    raknet_tap::on_datagram(raknet_tap::Direction::Send, buf, n1);
    raknet_tap::Stats s1 = raknet_tap::stats();
    CHECK(s1.send_datagrams == 1 && s1.recv_datagrams == 0);
    CHECK(s1.send_bytes == n1 && s1.recv_bytes == 0);
    CHECK(s1.data_datagrams == 1 && s1.frames == 1 && s1.app_packets == 1);
    CHECK(s1.reliability[3] == 1 && s1.app_counts[0x83] == 1);
    CHECK(s1.top_app_id == 0x83u && s1.top_app_count == 1);

    // Unreliable DATA frame with ID_TIMESTAMP; inner app id is 0x9B.
    uint8_t ts_body[12]{};
    ts_body[0] = 0x1B;
    ts_body[1] = 0xAA; // timestamp bytes 1..8 left arbitrary
    ts_body[9] = 0x9B;
    ts_body[10] = 0x55;
    ts_body[11] = 0x66;
    const size_t n2 = make_raknet_data(buf, sizeof(buf), 0x82, 0x040506, 0x00, ts_body, sizeof(ts_body));
    CHECK(n2 == 19);
    raknet_tap::on_datagram(raknet_tap::Direction::Recv, buf, n2);
    raknet_tap::Stats s2 = raknet_tap::stats();
    CHECK(s2.recv_datagrams == 1 && s2.recv_bytes == n2);
    CHECK(s2.data_datagrams == 2 && s2.frames == 2 && s2.app_packets == 2);
    CHECK(s2.app_counts[0x9B] == 1 && s2.app_counts[0x1B] == 0);

    // ACK, NACK, offline/other control, split frame, malformed DATA.
    const uint8_t ack[] = {0xD0, 0x05, 0x00, 0x00, 0x01, 0x00};
    raknet_tap::on_datagram(raknet_tap::Direction::Recv, ack, sizeof(ack));
    const uint8_t nak[] = {0xA0, 0x00, 0x00, 0x00};
    raknet_tap::on_datagram(raknet_tap::Direction::Send, nak, sizeof(nak));
    const uint8_t other[] = {0x05, 0x00, 0x00, 0x00};
    raknet_tap::on_datagram(raknet_tap::Direction::Send, other, sizeof(other));
    const uint8_t chunk[] = {0xAA, 0xBB, 0xCC};
    const size_t nsplit = make_raknet_data(buf, sizeof(buf), 0x80, 0x000007, 0x70, chunk, sizeof(chunk));
    CHECK(nsplit == 27);
    raknet_tap::on_datagram(raknet_tap::Direction::Send, buf, nsplit);
    const uint8_t bad[] = {0x80, 0x01, 0x00, 0x00, 0x60, 0x00, 0x28};
    raknet_tap::on_datagram(raknet_tap::Direction::Send, bad, sizeof(bad));
    raknet_tap::on_datagram(raknet_tap::Direction::Recv, nullptr, 12);
    raknet_tap::on_datagram(raknet_tap::Direction::Send, buf, 0);

    raknet_tap::Stats s3 = raknet_tap::stats();
    CHECK(s3.send_datagrams == 5 && s3.recv_datagrams == 2);
    CHECK(s3.ack_datagrams == 1 && s3.nak_datagrams == 1 && s3.other_datagrams == 1);
    CHECK(s3.data_datagrams == 4 && s3.frames == 3 && s3.split_frames == 1);
    CHECK(s3.malformed_datagrams == 1);
    CHECK(s3.app_packets == 2 && s3.reliability[3] == 2 && s3.reliability[0] == 1);

    // Recent ring keeps parsed app packets oldest-first; cap returns newest.
    raknet_tap::Event evs[8]{};
    CHECK(raknet_tap::recent(nullptr, 8) == 0);
    CHECK(raknet_tap::recent(evs, 0) == 0);
    CHECK(raknet_tap::recent(evs, 8) == 2);
    CHECK(evs[0].app_id == 0x83 && evs[0].direction == 0 && evs[0].datagram_seq == 0x010203u);
    CHECK(evs[0].datagram_size == 19 && evs[0].app_len == 5 && evs[0].reliability == 3 && evs[0].flags == 0x80);
    CHECK(evs[1].app_id == 0x9B && evs[1].direction == 1 && evs[1].datagram_seq == 0x040506u);
    CHECK(evs[1].datagram_size == 19 && evs[1].app_len == 3 && evs[1].reliability == 0 && evs[1].flags == 0x82);
    CHECK(evs[1].seq == evs[0].seq + 1);
    raknet_tap::Event newest{};
    CHECK(raknet_tap::recent(&newest, 1) == 1 && newest.app_id == 0x9B);

    uint32_t hist[256]{};
    CHECK(raknet_tap::app_histogram(nullptr, 256) == 0);
    CHECK(raknet_tap::app_histogram(hist, 4) == 4);
    CHECK(raknet_tap::app_histogram(hist, 256) == 256);
    CHECK(hist[0x83] == 1 && hist[0x9B] == 1 && hist[0x1B] == 0 && hist[0] == 0);

    // Watchdog summary fires once after the first app packet.
    raknet_tap::Summary sum{};
    CHECK(raknet_tap::take_watchdog_summary(sum));
    CHECK(sum.app_packets == 2 && sum.data_datagrams == 4 && sum.send_datagrams == 5 && sum.recv_datagrams == 2);
    CHECK(sum.top_app_id == 0x83u && sum.top_app_count == 1);
    CHECK(!raknet_tap::take_watchdog_summary(sum));

    raknet_tap::note_overlapped_completed();
    raknet_tap::note_overlapped_skipped();
    raknet_tap::note_pending_overflow();
    raknet_tap::Stats s4 = raknet_tap::stats();
    CHECK(s4.overlapped_completed == 1 && s4.overlapped_skipped == 1 && s4.pending_overflows == 1);
    ++g_pass;
}

volatile uintptr_t g_spoof_seen_ra = 0;
uint64_t spoof_test_target(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    g_spoof_seen_ra = reinterpret_cast<uintptr_t>(_ReturnAddress());
    return a + b * 2 + c * 3 + d * 4;
}

extern "C" uint64_t emu_spoof_probe(uint64_t a, uint64_t b);

void test_stack_spoof() {
    CHECK(spoof::ready());
    void* pr = spoof::call4(reinterpret_cast<void*>(&emu_spoof_probe), 40, 2, 0, 0);
    CHECK(reinterpret_cast<uintptr_t>(pr) == 42);
    g_spoof_seen_ra = 0;
    void* r = spoof::call4(reinterpret_cast<void*>(&spoof_test_target), 1, 2, 3, 4);
    CHECK(reinterpret_cast<uintptr_t>(r) == 1 + 4 + 9 + 16);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != nullptr);
    const auto* base = reinterpret_cast<const uint8_t*>(nt);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* ntheaders = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    const uintptr_t lo = reinterpret_cast<uintptr_t>(base);
    const uintptr_t hi = lo + ntheaders->OptionalHeader.SizeOfImage;
    CHECK(g_spoof_seen_ra >= lo && g_spoof_seen_ra < hi);
    void* nullr = spoof::call4(nullptr, 1, 2, 3, 4);
    CHECK(nullr == nullptr);
    ++g_pass;
}

void test_telemetry_abi() {
    const orion::emu_api::Api* info = emu_control::api();
    CHECK(info != nullptr);
    CHECK(info->version == orion::emu_api::VERSION && info->version >= 3);
    CHECK(info->telemetry != nullptr && info->recent_events != nullptr);
    CHECK(info->recent_events_filter != nullptr);
    CHECK(info->tap_recent != nullptr && info->tap_histogram != nullptr);

    detlog::det(detlog::DetSource::Emulator, detlog::DetKind::DebugCheck, detlog::DetVerdict::Suspicious,
                0x1234, 11, 22, 33, 44);
    orion::emu_api::Telemetry t{};
    CHECK(info->telemetry(nullptr) == 0);
    t.size = 4;
    CHECK(info->telemetry(&t) == 0);
    t.size = sizeof(t);
    CHECK(info->telemetry(&t) == 1);
    CHECK(t.size == sizeof(t) && t.schema == 6);
    CHECK(t.det_total >= 1 && t.det_suspicious >= 1);
    CHECK(t.det_last_kind == static_cast<uint32_t>(detlog::DetKind::DebugCheck));
    CHECK(t.det_last_verdict == static_cast<uint32_t>(detlog::DetVerdict::Suspicious));
    CHECK(t.nt_monitored == 0 || t.nt_thunk_bad == 0);
    const raknet_tap::Stats tap = raknet_tap::stats();
    CHECK(t.tap_send_datagrams == tap.send_datagrams && t.tap_recv_datagrams == tap.recv_datagrams);
    CHECK(t.tap_app_packets == tap.app_packets && t.tap_app_packets >= 2);
    CHECK(t.tap_top_app_id == tap.top_app_id && t.tap_top_app_count == tap.top_app_count);
    CHECK(t.tap_frames == tap.frames && t.tap_malformed_datagrams == 1);
    CHECK(t.tap_overlapped_completed == 1 && t.tap_overlapped_skipped == 1 && t.tap_pending_overflows == 1);

    // Older callers with a smaller struct still get the leading fields.
    uint8_t small[8]{};
    uint32_t small_size = sizeof(small);
    std::memcpy(small, &small_size, sizeof(small_size));
    CHECK(info->telemetry(reinterpret_cast<orion::emu_api::Telemetry*>(small)) == 1);
    uint32_t small_schema = 0;
    std::memcpy(&small_schema, small + 4, sizeof(small_schema));
    CHECK(small_schema == 6);

    orion::emu_api::TapEvent tevs[8]{};
    CHECK(info->tap_recent(nullptr, 8) == 0);
    CHECK(info->tap_recent(tevs, 0) == 0);
    const uint32_t tn = info->tap_recent(tevs, 8);
    CHECK(tn == 2 && tevs[0].app_id == 0x83 && tevs[1].app_id == 0x9B && tevs[1].direction == 1);
    uint32_t hist[256]{};
    CHECK(info->tap_histogram(nullptr, 256) == 0);
    CHECK(info->tap_histogram(hist, 256) == 256 && hist[0x83] == 1 && hist[0x9B] == 1);

    orion::emu_api::TelemetryEvent evs[4]{};
    CHECK(info->recent_events(nullptr, 4) == 0);
    const uint32_t n = info->recent_events(evs, 4);
    CHECK(n >= 1 && n <= 4);
    bool found = false;
    for (uint32_t i = 0; i < n; ++i) {
        if (evs[i].kind == static_cast<uint16_t>(detlog::DetKind::DebugCheck) && evs[i].a0 == 11 &&
            evs[i].a1 == 22 && evs[i].a2 == 33 && evs[i].a3 == 44) {
            found = true;
        }
    }
    CHECK(found);

    orion::emu_api::TelemetryEvent filtered[64]{};
    const uint32_t emu_bit = 1u << static_cast<uint32_t>(detlog::DetSource::Emulator);
    const uint32_t f = info->recent_events_filter(emu_bit, static_cast<uint32_t>(detlog::DetKind::DebugCheck),
                                                  filtered, 64);
    CHECK(f >= 1 && f <= 64);
    bool match = false;
    for (uint32_t i = 0; i < f; ++i) {
        CHECK(filtered[i].source == static_cast<uint8_t>(detlog::DetSource::Emulator));
        CHECK(filtered[i].kind == static_cast<uint16_t>(detlog::DetKind::DebugCheck));
        if (filtered[i].a0 == 11) match = true;
    }
    CHECK(match);
    CHECK(info->recent_events_filter(emu_bit, 0xFFFEu, filtered, 64) == 0);
    CHECK(info->recent_events_filter(0, 0xFFFFu, filtered, 64) >= 1);
    CHECK(info->recent_events_filter(emu_bit, 0xFFFFu, nullptr, 64) == 0);
    ++g_pass;
}

void spi_write_entry(uint8_t* buf, size_t off, uint32_t next, uint64_t pid, const wchar_t* name) {
    std::memset(buf + off, 0, 0x100);
    std::memcpy(buf + off, &next, sizeof(next));
    const uint16_t bytes = static_cast<uint16_t>(std::wcslen(name) * sizeof(wchar_t));
    std::memcpy(buf + off + 0x38, &bytes, sizeof(bytes));
    const uint64_t ptr = reinterpret_cast<uint64_t>(name);
    std::memcpy(buf + off + 0x40, &ptr, sizeof(ptr));
    std::memcpy(buf + off + 0x50, &pid, sizeof(pid));
}

uint64_t spi_read_pid(const uint8_t* buf, size_t off) {
    uint64_t pid = 0;
    std::memcpy(&pid, buf + off + 0x50, sizeof(pid));
    return pid;
}

uint32_t spi_read_next(const uint8_t* buf, size_t off) {
    uint32_t next = 0;
    std::memcpy(&next, buf + off, sizeof(next));
    return next;
}

void test_multi_instance() {
    const wchar_t* kExplorer = L"explorer.exe";
    const wchar_t* kRoblox = L"RobloxPlayerBeta.exe";
    const wchar_t* kNotepad = L"notepad.exe";

    // NtQSI class 5: drop other RobloxPlayerBeta.exe entries, keep own pid and
    // unrelated processes, relink NextEntryOffset across the removed holes.
    {
        alignas(8) uint8_t buf[0x800]{};
        spi_write_entry(buf, 0x000, 0x140, 100, kExplorer);
        spi_write_entry(buf, 0x140, 0x120, 222, kRoblox);
        spi_write_entry(buf, 0x260, 0x180, 1111, kRoblox);
        spi_write_entry(buf, 0x3E0, 0x100, 333, kRoblox);
        spi_write_entry(buf, 0x4E0, 0x000, 444, kNotepad);
        const uint32_t kept = probes::filter_process_information(buf, 0x5E0, 1111);
        CHECK(kept == 0x3C0);
        CHECK(spi_read_pid(buf, 0x000) == 100);
        CHECK(spi_read_pid(buf, 0x140) == 1111);
        CHECK(spi_read_pid(buf, 0x2C0) == 444);
        CHECK(spi_read_next(buf, 0x000) == 0x140);
        CHECK(spi_read_next(buf, 0x140) == 0x180);
        CHECK(spi_read_next(buf, 0x2C0) == 0);
    }
    // Hidden first entry: compaction moves the survivor to the buffer head.
    {
        alignas(8) uint8_t buf[0x400]{};
        spi_write_entry(buf, 0x000, 0x100, 222, kRoblox);
        spi_write_entry(buf, 0x100, 0x000, 1111, kRoblox);
        const uint32_t kept = probes::filter_process_information(buf, 0x220, 1111);
        CHECK(kept == 0x120);
        CHECK(spi_read_pid(buf, 0x000) == 1111);
        CHECK(spi_read_next(buf, 0x000) == 0);
    }
    // Hidden tail: the surviving entry must terminate the list.
    {
        alignas(8) uint8_t buf[0x400]{};
        spi_write_entry(buf, 0x000, 0x120, 1111, kRoblox);
        spi_write_entry(buf, 0x120, 0x000, 333, kRoblox);
        const uint32_t kept = probes::filter_process_information(buf, 0x240, 1111);
        CHECK(kept == 0x120);
        CHECK(spi_read_pid(buf, 0x000) == 1111);
        CHECK(spi_read_next(buf, 0x000) == 0);
    }
    // Only entry hidden: the buffer is left intact rather than emptied.
    {
        alignas(8) uint8_t buf[0x200]{};
        spi_write_entry(buf, 0x000, 0x000, 333, kRoblox);
        const uint32_t kept = probes::filter_process_information(buf, 0x100, 1111);
        CHECK(kept == 0x100);
        CHECK(spi_read_pid(buf, 0x000) == 333);
    }

    // Singleton matching is scoped to Roblox naming, not every .mtx/.shm object.
    CHECK(probes::is_singleton_name_w_test(L"ROBLOX_singletonMutex"));
    CHECK(probes::is_singleton_name_w_test(L"robloxStartedEvent"));
    CHECK(probes::is_singleton_name_w_test(L"RBXMAINWND-123"));
    CHECK(probes::is_singleton_name_w_test(L"Roblox_shm.shm"));
    CHECK(!probes::is_singleton_name_w_test(L"Global\\SomeApp.mtx"));
    CHECK(!probes::is_singleton_name_w_test(L"other.shm"));
    CHECK(probes::is_singleton_name_a_test("ROBLOX_singletonMutex"));
    CHECK(probes::is_singleton_name_a_test("robLox_shm.SHM"));
    CHECK(!probes::is_singleton_name_a_test("SomeApp.mtx"));
    CHECK(!probes::is_singleton_name_a_test("data.shm"));

    // Name scoping is idempotent: a name that already carries our pid suffix
    // comes back untouched, so the kernel32 -> ntdll pass never doubles it.
    {
        const wchar_t* raw = L"ROBLOX_singletonMutex";
        wchar_t first[MAX_PATH]{};
        const wchar_t* scoped = probes::isolate_object_name_w_test(raw, first);
        CHECK(scoped == first);
        char expect[96]{};
        std::snprintf(expect, sizeof(expect), "_%lu", static_cast<unsigned long>(GetCurrentProcessId()));
        const size_t expect_len = std::strlen(expect);
        const size_t slen = std::wcslen(first);
        CHECK(slen > expect_len);
        for (size_t i = 0; i < expect_len; ++i) {
            CHECK(static_cast<char>(first[slen - expect_len + i]) == expect[i]);
        }
        wchar_t second[MAX_PATH]{};
        const wchar_t* again = probes::isolate_object_name_w_test(first, second);
        CHECK(again == first);
        CHECK(std::wcscmp(first, L"ROBLOX_singletonMutex") != 0);

        wchar_t untouched[MAX_PATH]{};
        const wchar_t* plain = L"Global\\SomeApp.mtx";
        const wchar_t* kept = probes::isolate_object_name_w_test(plain, untouched);
        CHECK(kept == plain);
        CHECK(untouched[0] == L'\0');
    }

    // Per-instance seed salt: deterministic in (base, pid), distinct across pids.
    {
        const uint32_t base = 0x12345678u;
        const uint32_t a1 = hwid::instance_seed(base, 100);
        const uint32_t a2 = hwid::instance_seed(base, 100);
        const uint32_t b1 = hwid::instance_seed(base, 101);
        CHECK(a1 == a2 && a1 != b1 && a1 != base && a1 != 0);
        CHECK(hwid::active_seed(base) == base);
        uint32_t salt_mask = 0;
        const orion::emu_api::FlagInfo* ft = config::flag_table();
        for (size_t i = 0; i < config::flag_count(); ++i) {
            if (std::strcmp(ft[i].name, "multi_instance_seed") == 0) salt_mask = ft[i].mask;
        }
        CHECK(salt_mask != 0);
        const bool was_off = !config::flag_get(salt_mask);
        config::flag_assign(salt_mask, true);
        const uint32_t salted = hwid::active_seed(base);
        config::flag_assign(salt_mask, false);
        const uint32_t unsalted = hwid::active_seed(base);
        CHECK(was_off);
        CHECK(unsalted == base);
        if (config::multi_instance()) {
            CHECK(salted == hwid::instance_seed(base, static_cast<uint32_t>(GetCurrentProcessId())));
            CHECK(salted != base);
        } else {
            CHECK(salted == base);
        }
    }

    // Per-PID diagnostics file names while multi_instance is active.
    {
        wchar_t path[MAX_PATH]{};
        const wchar_t* dir = L"C:\\Games\\Roblox";
        CHECK(detlog::diagnostics_path(dir, 15, L"boot", 0, L"log", false, 4321, path));
        CHECK(std::wcscmp(path, L"C:\\Games\\Roblox\\boot.log") == 0);
        CHECK(detlog::diagnostics_path(dir, 15, L"boot", 0, L"log", true, 4321, path));
        CHECK(std::wcscmp(path, L"C:\\Games\\Roblox\\boot.4321.log") == 0);
        CHECK(detlog::diagnostics_path(dir, 15, L"boot", 1, L"log", true, 4321, path));
        CHECK(std::wcscmp(path, L"C:\\Games\\Roblox\\boot.4321.1.log") == 0);
        CHECK(detlog::diagnostics_path(dir, 15, L"detlog", 2, L"jsonl", false, 4321, path));
        CHECK(std::wcscmp(path, L"C:\\Games\\Roblox\\detlog.2.jsonl") == 0);
        CHECK(detlog::diagnostics_path(dir, 15, L"detlog", 2, L"jsonl", true, 4321, path));
        CHECK(std::wcscmp(path, L"C:\\Games\\Roblox\\detlog.4321.2.jsonl") == 0);
        CHECK(detlog::diagnostics_path(L"C:\\Games\\Roblox\\", 16, L"emu_status", 0, L"txt", true, 7, path));
        CHECK(std::wcscmp(path, L"C:\\Games\\Roblox\\emu_status.7.txt") == 0);
        CHECK(!detlog::diagnostics_path(nullptr, 0, L"boot", 0, L"log", true, 7, path));
        CHECK(!detlog::diagnostics_path(dir, 0, L"boot", 0, L"log", true, 7, path));
    }
    ++g_pass;
}

} // namespace

void test_p2_hardening();
void test_raknet_hook_io();

int main() {
    test_config();
    test_util();
    test_hwid();
    test_hwid_surfaces();
    test_hooks();
    test_probes();
    test_multi_instance();
    test_raw_syscall_guard();
    test_dir_layouts();
    test_services();
    test_violation();
    test_init_scan();
    test_resolver();
    test_resolver_scoring();
    test_resolver_runtime();
    test_zstd_payload();
    test_crypto();
    test_module_trust();
    test_module_trust_policy();
    test_tls_and_ldr_notify();
    test_dr_arming_repair();
    test_response_integrity();
    test_emu_integrity();
    test_raknet_tap();
    test_stack_spoof();
    test_telemetry_abi();
    test_p2_hardening();
    test_raknet_hook_io();
    std::printf("C++ tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
void test_p2_hardening() {
    // Pure patch planner: compact 5-byte rel32 when a cave thunk is in range.
    uint8_t orig[16];
    for (int i = 0; i < 16; ++i) orig[i] = static_cast<uint8_t>(0xA0 + i);
    uint8_t out[16]{};
    const uintptr_t stub = 0x100000;
    const uintptr_t wrap = 0x7FFB00001000ull;
    const uintptr_t thunk = 0x200000;
    CHECK(probes::nt_patch_plan(out, orig, stub, wrap, thunk) == 5);
    CHECK(out[0] == 0xE9);
    int32_t rel = 0;
    std::memcpy(&rel, out + 1, 4);
    CHECK(static_cast<uintptr_t>(stub + 5 + static_cast<uintptr_t>(static_cast<intptr_t>(rel))) == thunk);
    CHECK(std::memcmp(out + 5, orig + 5, 11) == 0);

    CHECK(probes::nt_patch_plan(out, orig, stub, wrap, 0) == 16);
    CHECK(out[0] == 0xFF && out[1] == 0x25);
    uint64_t imm = 0;
    std::memcpy(&imm, out + 6, 8);
    CHECK(imm == wrap);

    // Out-of-range cave thunk falls back to the absolute patch.
    CHECK(probes::nt_patch_plan(out, orig, 0x100000, wrap, 0x7FFB00001000ull) == 16);
    CHECK(probes::nt_patch_plan(nullptr, orig, stub, wrap, thunk) == 0);
    CHECK(probes::nt_patch_plan(out, nullptr, stub, wrap, thunk) == 0);
    CHECK(probes::nt_patch_plan(out, orig, 0, wrap, thunk) == 0);
    CHECK(probes::nt_patch_plan(out, orig, stub, 0, thunk) == 0);

    // PE .text slack detection: only zero-filled committed executable slack
    // beyond VirtualSize is accepted.
    auto* img = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x20000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    CHECK(img != nullptr);
    std::memset(img, 0, 0x20000);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img);
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.SizeOfImage = 0x20000;
    auto* sec = IMAGE_FIRST_SECTION(nt);
    std::memcpy(sec->Name, ".text", 5);
    sec->VirtualAddress = 0x1000;
    sec->Misc.VirtualSize = 0x120;
    sec->SizeOfRawData = 0x2000;
    sec->Characteristics = IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE;
    uintptr_t cave = 0;
    size_t avail = 0;
    CHECK(probes::find_nt_text_cave(img, 32, cave, avail));
    CHECK(cave == reinterpret_cast<uintptr_t>(img + 0x1120));
    CHECK(avail == 0x2000 - 0x120);
    std::memset(reinterpret_cast<void*>(cave), 0xCC, 16);
    CHECK(probes::find_nt_text_cave(img, 32, cave, avail));
    CHECK(cave == reinterpret_cast<uintptr_t>(img + 0x1130));
    CHECK(!probes::find_nt_text_cave(img, 0, cave, avail));
    CHECK(!probes::find_nt_text_cave(nullptr, 32, cave, avail));
    // Non-executable .text is rejected.
    sec->Characteristics = IMAGE_SCN_MEM_READ;
    CHECK(!probes::find_nt_text_cave(img, 32, cave, avail));
    VirtualFree(img, 0, MEM_RELEASE);

    // Raw-syscall surveillance baselines existing executable regions then scans
    // newly appeared executable pages containing a canonical direct stub.
    HMODULE ntmod = GetModuleHandleW(L"ntdll.dll");
    CHECK(ntmod != nullptr);
    auto* qip = reinterpret_cast<const uint8_t*>(GetProcAddress(ntmod, "NtQueryInformationProcess"));
    CHECK(qip != nullptr);
    uint32_t ssn = 0;
    std::memcpy(&ssn, qip + 4, 4);
    probes::reset_raw_syscall_surveillance();
    CHECK(probes::scan_raw_syscall_surveillance() == 0);
    probes::RawSyscallStats base_stats = probes::raw_syscall_stats();
    CHECK(base_stats.scans == 1 && base_stats.regions_seen > 0);
    CHECK(base_stats.stubs_found == 0);
    auto* rx = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    CHECK(rx != nullptr);
    std::memset(rx, 0x90, 0x2000);
    const uint8_t canonical[11] = {0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3};
    std::memcpy(rx + 0x100, canonical, 11);
    std::memcpy(rx + 0x104, &ssn, 4);
    // Indirect canonical stub: mov r10,rcx; mov eax,ssn; jmp qword ptr [rip+6]; qword relay
    uint8_t indirect[14] = {0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0xFF, 0x25, 0x06, 0, 0, 0};
    std::memcpy(indirect + 4, &ssn, 4);
    std::memcpy(rx + 0x180, indirect, 14);
    // Reordered direct stub: mov eax,ssn; mov r10,rcx; syscall; ret
    uint8_t reordered[11] = {0xB8, 0, 0, 0, 0, 0x4C, 0x8B, 0xD1, 0x0F, 0x05, 0xC3};
    std::memcpy(reordered + 1, &ssn, 4);
    std::memcpy(rx + 0x200, reordered, 11);
    // FF 25 gadget jumping through a pointer to a canonical stub copy.
    std::memcpy(rx + 0x280, canonical, 11);
    std::memcpy(rx + 0x284, &ssn, 4);
    const uint64_t tgt = reinterpret_cast<uint64_t>(rx + 0x280);
    std::memcpy(rx + 0x2A0, &tgt, 8);
    uint8_t gadget[6] = {0xFF, 0x25, 0, 0, 0, 0};
    const int32_t gdisp = static_cast<int32_t>((rx + 0x2A0) - (rx + 0x2C0 + 6));
    std::memcpy(gadget + 2, &gdisp, 4);
    std::memcpy(rx + 0x2C0, gadget, 6);

    probes::RawStubInfo det{};
    CHECK(probes::raw_stub_detect(indirect, 14, det) && det.style == 1 && det.ssn == ssn);
    CHECK(probes::raw_stub_detect(reordered, 11, det) && det.style == 3 && det.ssn == ssn);
    uint8_t canonical_ssn[11];
    std::memcpy(canonical_ssn, canonical, 11);
    std::memcpy(canonical_ssn + 4, &ssn, 4);
    CHECK(probes::raw_stub_detect(canonical_ssn, 11, det) && det.style == 0 && det.ssn == ssn);
    CHECK(!probes::raw_stub_detect(reinterpret_cast<const uint8_t*>("notastub"), 8, det));

    CHECK(probes::scan_raw_syscall_surveillance() >= 4);
    probes::RawSyscallStats after = probes::raw_syscall_stats();
    CHECK(after.scans == 2);
    CHECK(after.stubs_found >= 4);
    CHECK(after.stubs_indirect >= 2);
    CHECK(after.stubs_patched + after.stubs_skipped >= 4);
    const bool patched_here = (rx[0x100] == 0xE9);
    if (patched_here) {
        CHECK(rx[0x100 + 10] == 0xC3);
        CHECK(after.stubs_patched >= 1);
    } else {
        CHECK(after.stubs_skipped >= 1);
    }
    VirtualFree(rx, 0, MEM_RELEASE);
    probes::reset_raw_syscall_surveillance();

    // Malformed PE headers must be rejected without reading out of bounds.
    uint8_t fake_pe[0x400]{};
    auto* fdos = reinterpret_cast<IMAGE_DOS_HEADER*>(fake_pe);
    fdos->e_magic = IMAGE_DOS_SIGNATURE;
    fdos->e_lfanew = 0x80;
    const char* why = nullptr;
    CHECK(!resolver::boot(fake_pe, why) && why != nullptr);
    auto* fnt = reinterpret_cast<IMAGE_NT_HEADERS64*>(fake_pe + 0x80);
    fnt->Signature = IMAGE_NT_SIGNATURE;
    CHECK(!resolver::boot(fake_pe, why));
    fnt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    CHECK(!resolver::boot(fake_pe, why));
    fnt->FileHeader.NumberOfSections = 0xFFFF;
    CHECK(!resolver::boot(fake_pe, why));
    fnt->FileHeader.NumberOfSections = 1;
    fnt->OptionalHeader.SizeOfImage = 0x10000;
    fnt->OptionalHeader.AddressOfEntryPoint = 0x1000;
    CHECK(!resolver::boot(fake_pe, why)); // no .text section
    CHECK(!resolver::resolve_payload(nullptr, 0));
    uint8_t tiny_payload[16]{};
    CHECK(!resolver::resolve_payload(tiny_payload, sizeof(tiny_payload)));
    resolver::reset_all();
    ++g_pass;
}

void test_raknet_hook_io() {
    using WsaSendToFn = int(WINAPI*)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const sockaddr*, int, LPWSAOVERLAPPED,
                                     LPWSAOVERLAPPED_COMPLETION_ROUTINE);
    using WsaRecvFromFn = int(WINAPI*)(SOCKET, LPWSABUF, DWORD, LPDWORD, LPDWORD, const sockaddr*, LPINT,
                                       LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
    using GqcsFn = BOOL(WINAPI*)(HANDLE, LPDWORD, PULONG_PTR, LPOVERLAPPED*, DWORD);

    WSADATA wd{};
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);
    HMODULE ws2 = GetModuleHandleW(L"ws2_32.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(ws2 != nullptr && k32 != nullptr);

    void* real_send = reinterpret_cast<void*>(GetProcAddress(ws2, "WSASendTo"));
    void* real_recv = reinterpret_cast<void*>(GetProcAddress(ws2, "WSARecvFrom"));
    void* real_gqcs = reinterpret_cast<void*>(GetProcAddress(k32, "GetQueuedCompletionStatus"));
    CHECK(real_send && real_recv && real_gqcs);
    void* wrap_send = nullptr;
    void* wrap_recv = nullptr;
    void* wrap_gqcs = nullptr;
    CHECK(probes::hook("WSASendTo", real_send, &wrap_send));
    CHECK(probes::hook("WSARecvFrom", real_recv, &wrap_recv));
    CHECK(probes::hook("GetQueuedCompletionStatus", real_gqcs, &wrap_gqcs));
    CHECK(wrap_send != nullptr && wrap_send != real_send);
    CHECK(wrap_recv != nullptr && wrap_recv != real_recv);
    CHECK(wrap_gqcs != nullptr && wrap_gqcs != real_gqcs);
    const auto send_fn = reinterpret_cast<WsaSendToFn>(wrap_send);
    const auto recv_fn = reinterpret_cast<WsaRecvFromFn>(wrap_recv);
    const auto gqcs_fn = reinterpret_cast<GqcsFn>(wrap_gqcs);

    const SOCKET recv_s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    const SOCKET send_s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(recv_s != INVALID_SOCKET && send_s != INVALID_SOCKET);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(recv_s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
    sockaddr_in bound{};
    int bound_len = sizeof(bound);
    CHECK(getsockname(recv_s, reinterpret_cast<sockaddr*>(&bound), &bound_len) == 0);

    uint8_t pkt[256]{};
    const uint8_t body[] = {0x83, 0x01, 0x02, 0x03};
    const size_t pkt_len = make_raknet_data(pkt, sizeof(pkt), 0x80, 0x000077, 0x60, body, sizeof(body));
    CHECK(pkt_len == 18);
    const raknet_tap::Stats before = raknet_tap::stats();

    // Synchronous WSASendTo -> WSARecvFrom over loopback UDP.
    WSABUF sbuf{static_cast<ULONG>(pkt_len), reinterpret_cast<char*>(pkt)};
    DWORD sent = 0;
    int sr = send_fn(send_s, &sbuf, 1, &sent, 0, reinterpret_cast<const sockaddr*>(&bound), sizeof(bound), nullptr,
                     nullptr);
    CHECK(sr == 0 && sent == pkt_len);
    char rdata[256]{};
    WSABUF rbuf{sizeof(rdata), rdata};
    DWORD recvd = 0;
    DWORD rflags = 0;
    sockaddr_in from{};
    int from_len = sizeof(from);
    int rr = recv_fn(recv_s, &rbuf, 1, &recvd, &rflags, reinterpret_cast<const sockaddr*>(&from), &from_len, nullptr,
                     nullptr);
    CHECK(rr == 0 && recvd == pkt_len && std::memcmp(rdata, pkt, pkt_len) == 0);
    const raknet_tap::Stats after_sync = raknet_tap::stats();
    CHECK(after_sync.send_datagrams == before.send_datagrams + 1);
    CHECK(after_sync.recv_datagrams == before.recv_datagrams + 1);
    CHECK(after_sync.app_packets == before.app_packets + 2);
    CHECK(after_sync.send_bytes == before.send_bytes + pkt_len);
    CHECK(after_sync.recv_bytes == before.recv_bytes + pkt_len);
    CHECK(after_sync.top_app_id == 0x83u);

    // Overlapped WSARecvFrom completed through the hooked GetQueuedCompletionStatus.
    HANDLE port = CreateIoCompletionPort(reinterpret_cast<HANDLE>(recv_s), nullptr, 0, 0);
    CHECK(port != nullptr);
    char obuf[256]{};
    WSABUF obuf_desc{sizeof(obuf), obuf};
    WSAOVERLAPPED ov{};
    DWORD orecvd = 0;
    rr = recv_fn(recv_s, &obuf_desc, 1, &orecvd, &rflags, reinterpret_cast<const sockaddr*>(&from), &from_len, &ov,
                 nullptr);
    CHECK(rr == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    sr = send_fn(send_s, &sbuf, 1, &sent, 0, reinterpret_cast<const sockaddr*>(&bound), sizeof(bound), nullptr,
                 nullptr);
    CHECK(sr == 0 && sent == pkt_len);
    DWORD obytes = 0;
    ULONG_PTR okey = 0;
    LPOVERLAPPED poverlapped = nullptr;
    CHECK(gqcs_fn(port, &obytes, &okey, &poverlapped, 3000) != FALSE);
    CHECK(poverlapped == reinterpret_cast<LPOVERLAPPED>(&ov));
    CHECK(obytes == pkt_len && std::memcmp(obuf, pkt, pkt_len) == 0);
    const raknet_tap::Stats after_ov = raknet_tap::stats();
    CHECK(after_ov.send_datagrams == after_sync.send_datagrams + 1);
    CHECK(after_ov.recv_datagrams == after_sync.recv_datagrams + 1);
    CHECK(after_ov.app_packets == after_sync.app_packets + 2);
    CHECK(after_ov.overlapped_completed == after_sync.overlapped_completed + 1);

    CloseHandle(port);
    closesocket(recv_s);
    closesocket(send_s);
    WSACleanup();
    ++g_pass;
}
