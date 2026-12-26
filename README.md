<p align="center">
  <img src="assets/logo-mark.png" width="160" alt="Orion logo">
</p>

<h1 align="center">Orion Emulator</h1>

<p align="center">
  Drop-in <code>RobloxPlayerBeta.dll</code> bootstrap, stealth layer and module loader for the Orion executor.
</p>

<p align="center">
  <img alt="Windows" src="https://img.shields.io/badge/platform-Windows%20x64-0078D4">
  <img alt="C++" src="https://img.shields.io/badge/C%2B%2B-20-00599C">
  <img alt="Client" src="https://img.shields.io/badge/client-0.751.0.7511602-1f6feb">
  <img alt="Build" src="https://img.shields.io/badge/build-MSVC%20%2F%20nmake-lightgrey">
</p>

> **Target client:** `0.751.0.7511602` (`version-c1f9d027352b4852`)
> **Output:** `build/RobloxPlayerBeta.dll`
> **Repository:** [Orion-Executor/Emulator](https://github.com/Orion-Executor/Emulator)

---

## Table of Contents

- [Related Repositories](#related-repositories)
- [Overview](#overview)
- [Feature Highlights](#feature-highlights)
- [Runtime Architecture](#runtime-architecture)
- [Requirements](#requirements)
- [Build and Retarget](#build-and-retarget)
- [Automated Updates](#automated-updates)
- [Configuration Reference](#configuration-reference)
- [Stealth and Anti-Detection](#stealth-and-anti-detection)
- [Fingerprint and HWID Coherence](#fingerprint-and-hwid-coherence)
- [GPU, Monitor and Display Coherence](#gpu-monitor-and-display-coherence)
- [Timing and Introspection](#timing-and-introspection)
- [Luau Guard Watchdog and Violation Monitor](#luau-guard-watchdog-and-violation-monitor)
- [Diagnostics and Data Locations](#diagnostics-and-data-locations)
- [Testing and Validation](#testing-and-validation)
- [Repository Layout](#repository-layout)
- [Troubleshooting](#troubleshooting)
- [Contributors and Credits](#contributors-and-credits)

---

## Related Repositories

| Repository | Role |
| --- | --- |
| [Orion-Executor/Emulator](https://github.com/Orion-Executor/Emulator) | This repository: `RobloxPlayerBeta.dll` bootstrapper, stealth layer, payload restore and module loader. |
| [Orion-Executor/Module](https://github.com/Orion-Executor/Module) | The native `Module.dll`: Luau runtime, scripting API, overlay UI, MCP server and diagnostics. |

---

## Overview

**Orion Emulator** is a replacement `RobloxPlayerBeta.dll` for the Orion executor. It loads inside the Roblox Windows client process, validates the client image, restores the runtime payload embedded in the DLL, installs the runtime hooks and loads the Orion module.

The emulator is responsible for:

- Validating the Roblox client image against the active profile.
- Restoring the runtime sections from the embedded `assets/payload.zst` (`RCDATA 101`).
- Applying the startup patches, TLS hooks, scheduler hooks and compatibility shims.
- Providing coherent hardware, GPU, monitor, timing and session identity surfaces.
- Hiding the emulator, module and helper threads from common introspection paths.
- Loading `Module.dll` (and optional extra modules) and handing over the emulator ABI through `orion_emu_attach`.
- Isolating multiple Roblox client instances.
- Monitoring Luau guard flags and reporting violations.
- Providing an optional debug console, status snapshot and diagnostic logs.

The emulator exports `run` and loads the module as a hidden image. The module never resolves the emulator through the normal loader; the emulator passes a pointer to its `orion::emu_api::Api` table directly through the `orion_emu_attach` export.

---

## Feature Highlights

### Client Bootstrap and Image Validation

- Validates the host client PE headers, image size, original entry point, timestamp and `.text` section shape against `include/profile.hpp`; `.text` head drift is logged instead of rejected.
- Decompresses the embedded `assets/payload.zst` payload (`RCDATA 101`) with the bundled zstd decoder without a fixed output size.
- Restores the client `.text` and unwind sections from the payload boundary derived from the live PE unwind metadata.
- Applies the startup, TLS and entry-point patches required by the target build.
- Applies the Luau guard watchdog and optional violation monitor hooks.
- Exports `run` for compatibility with the client bootstrap path.

### Adaptive Offsetless Resolver

- Resolves image, payload, runtime and structure offsets at load time through `include/resolver.hpp` / `src/resolver.cpp`; static profile constants remain verified fallbacks.
- Derives the payload split from the mapped PE headers and unwind section, then scans `.text` for unique PNG, Lua, identity, TLS, watermark and mux patterns and resolves their RIP-relative targets.
- Decodes the service rule table (fault, return RVA, RCX match, expected RAX and service kind) directly from `.text`.
- Locates `Heartbeat` and `TaskScheduler::Job: ` strings by cross-reference to the live TaskScheduler pointer.
- Discovers the scheduler job vector, heartbeat job name/context offsets, decrypt-validated lua_State slots, `state_mode`, heartbeat timer/sequence fields and `.data` SSID GUID strings from live memory.
- Publishes resolved layouts as atomic snapshots and retries structure/SSID discovery lazily from the violation watchdog.
- Records recovered fields in `Layout::discovered_mask` (`resolver::src::*`) so profile fallbacks stay distinguishable from live-image discoveries; import discovery rejects bootstrap/small tables and falls back to the profile manifest when packed imports are absent.

### Module Loading and Trust

- Resolves module paths from `emu.ini` `module_dll` and from sibling `modules/*.dll` files.
- Supports a comma/semicolon-separated module list, absolute paths and paths relative to the DLL directory.
- Waits for the configured module files, loads them with `LoadLibraryW` and watches module trust boundaries. Liveness checks probe committed memory through the original `NtQueryVirtualMemory` trampoline so the hidden module's masked mapping is not mistaken for `MEM_FREE`.
- Calls `orion_emu_attach` with the emulator ABI table (`include/emu_api.hpp`).
- Hides loaded modules and helper threads from PEB, loader, process/module enumeration, memory queries and filesystem queries.
- Supports module status reporting through the emulator API and optional diagnostics.

### Configuration and Diagnostics

- Reads `emu.ini` next to `RobloxPlayerBeta.dll`.
- Precedence: compiled defaults `<` `HKCU\Software\Emu4080` `<` `emu.ini` `<` `EMU_*` environment variables.
- Defaults to a zero-trace diagnostic mode: stealth keeps diagnostics in memory only.
- Optional `emu_status.txt`, `boot.log`, `detlog.jsonl` and debug console.
- Clears `EMU_*` variables from the process environment after configuration load.
- Prep-stage trace markers around TLS callbacks, image hooks and service installation are emitted when `debug_log` is enabled to localize startup failures.
- Exposes flags, profile seed controls, console toggle, status snapshot and module status through the emulator ABI.

### Stealth and Anti-Detection

- PE header and PEB hiding.
- Foreign debug-register scrub (`DR1-DR3`, `DR6`) while preserving the stock `DR0`/`DR7` watchpoint.
- Hidden module, helper thread, stack and section metadata.
- Wrapped `Nt*` exports with inline ntdll stubs and trampolines, including compact 5-byte `E9 rel32` jumps to image-owned `.text` cave relays when slack is reachable (16-byte absolute fallback).
- Canonical direct-syscall stub discovery and redirection through image-owned or hidden relay pages, plus a throttled raw-syscall surveillance pass over newly appearing executable regions.
- Native unwind/stack hooks, path-by-handle leak fixes, and a continuous module watcher with executable-span hashing and WX detection.
- Native introspection and handle/memory guards.
- Registry, filesystem, directory-query and window stealth.
- Multi-instance process/window hiding and singleton isolation.
- Coherent HWID, GPU, monitor, timing and session identity profiles.

### Luau Guard Watchdog and Violation Monitor

- Patches live `ScriptContext` guard bits and repairs `state_mode`.
- Polls at 50 Hz while a context is live (with a place-change grace window) and 4 Hz while idle.
- Preserves non-guard flag bits.
- Optional violation monitor mirroring TrulyyGold's Violation Reader, including the colorized `Orion // Runtime Monitor` console dashboard.

---

## Runtime Architecture

```text
RobloxPlayerBeta.exe
        │
        │  loads replacement DLL
        ▼
RobloxPlayerBeta.dll (Orion Emulator) ──────────────────────────────┐
  ├─ DllMain / image guard / config / init                         │
  ├─ Payload decode + .text/unwind restore                         │
  ├─ TLS, scheduler, entry and anti-detection hooks                │
  ├─ HWID / GPU / monitor / timing coherence                       │
  ├─ Luau guard watchdog + violation monitor                       │
  ├─ Module loader (LODR thread, hidden modules/threads)           │
  │       │                                                        │
  │       │  LoadLibraryW + orion_emu_attach(Api*)                  │
  │       ▼                                                        │
  │   Module.dll (Orion Module)                                    │
  │      ├─ VM / ScriptContext hooks                               │
  │      ├─ Lua environment and libraries                          │
  │      ├─ Script communication (127.0.0.1:6969)                  │
  │      ├─ Overlay UI and diagnostics                             │
  │      └─ MCP server (optional)                                  │
  └────────────────────────────────────────────────────────────────┘
```

Key stages:

1. `RobloxPlayerBeta.exe` starts and loads this DLL in place of the stock `RobloxPlayerBeta.dll`.
2. `DllMain` stores the module instance, initializes configuration and validates the host image guard.
3. The embedded zstd payload is decoded, verified and used to restore the client runtime sections.
4. Runtime hooks, TLS callbacks, guard watchdog and anti-detection layers are installed.
5. The LODR thread loads the configured module DLLs, hides them, and calls the module's `orion_emu_attach` export.
6. The Orion module starts its task scheduler hook, environment, communication listener, overlay and optional MCP server.

---

## Requirements

- **OS:** Windows 10 / 11 (x64)
- **Compiler / Build Tools:** Visual Studio with C++ desktop tools (`cl`, `ml64`, `rc`, `link`, `nmake`)
- **PowerShell:** Windows PowerShell 5.1 or PowerShell 7 for build/retarget scripts
- **Python:** Python 3
- **Python package:** `zstandard` for `retarget.ps1` and tools (`pip install zstandard`)
- **Payload:** `assets/payload.zst` must match `include/profile.hpp`
- **Profile:** `include/profile.hpp` is generated by `tools/gen_profile_cpp.py`; do not hand-edit it
- **Runtime module:** `Module.dll` built from [Orion-Executor/Module](https://github.com/Orion-Executor/Module)

The MSVC build uses C++20 (`/std:c++20`), `/O2`, `/MT`, `/W4` and links `kernel32.lib`, `user32.lib`, `advapi32.lib`, `bcrypt.lib`, `iphlpapi.lib` and `ws2_32.lib`.

---

## Build and Retarget

### Build

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1          # build DLL
powershell -ExecutionPolicy Bypass -File build.ps1 -Test    # build + unit tests
powershell -ExecutionPolicy Bypass -File build.ps1 -Clean   # clean build/
```

`build.ps1` locates Visual Studio through `vswhere.exe`, loads `vcvars64.bat` and runs `nmake` from the repository Makefile.

### Output

- `build/RobloxPlayerBeta.dll`
- `build/emulator_tests.exe` when `-Test` is used

The DLL embeds `assets/payload.zst` as `RCDATA 101` and exports `run`.

### Retargeting a Client Build

```powershell
powershell -ExecutionPolicy Bypass -File retarget.ps1 <decrypted exe|bin>
```

The retarget flow:

1. Extracts the target client profile from the supplied client executable or payload.
2. Downloads or uses the matching payload data.
3. Regenerates `include/profile.hpp`, `src/profile.cpp` and `res/version.rc`.
4. Compresses the payload into `assets/payload.zst`.
5. Rebuilds and validates the emulator.

### Manual nmake Targets

```text
nmake all       Build RobloxPlayerBeta.dll
nmake test      Build and run emulator_tests.exe
nmake clean     Remove build/
```

---

## Automated Updates

`.github/workflows/check-roblox-update.yml` runs every 2 hours and checks Roblox's live and future WindowsPlayer deployments. When a build newer than `include/profile.hpp` appears, it opens an English update issue and runs the Windows update job:

1. `tools/credoxy_update.py` downloads `hyperion.hpp` and `payload.7z` from the Credoxy API, verifies `payload.bin` against the header SHA-256, and downloads the matching `RobloxApp.zip` from Roblox's CDN (using the RDD-style setup buckets).
2. `tools/make_payload.py` compresses `payload.bin` to `assets/payload.zst`; `tools/gen_profile_cpp.py` regenerates `include/profile.hpp`, `src/profile.cpp` and `res/version.rc`.
3. The job builds, runs unit tests and `tools/validate.py`, commits the updated artifacts to `main`, and explicitly dispatches the **Build & Release** workflow (`build.yml`) with `workflow_dispatch` (pushes made with the workflow `GITHUB_TOKEN` do not trigger `push` workflows).
4. `build.yml` builds and validates the new `main` commit, publishes the GitHub release and the update job closes the matching issue.

Credoxy authentication uses the repository secret `CREDOXY_API_KEY`. If Credoxy or the Roblox CDN does not have the matching build yet, the job exits cleanly and retries on the next scheduled run.

The manual **Retarget & Build** workflow (`retarget.yml`) remains available as a fallback. The **Build & Release** workflow (`build.yml`) runs unit tests, `tools/validate.py`, uploads `RobloxPlayerBeta.dll` and `emu.ini`, and creates a release tagged with the target client build when running on `main`.

---

## Configuration Reference

`emu.ini` must be placed next to `RobloxPlayerBeta.dll` (inside the Roblox version folder). The repository copy is a template only.

Precedence, lowest to highest:

```text
compiled defaults  <  HKCU\Software\Emu4080  <  emu.ini  <  EMU_* environment variables
```

### `[general]`

| Key | Default | Effect |
| --- | --- | --- |
| `status_file` | `false` | Writes human-readable status snapshots to `emu_status.txt` next to the DLL. Suppressed while `stealth = true`. |
| `debug_log` | `false` | Enables verbose `boot.log` and `detlog.jsonl` diagnostics (memory-only in stealth). |
| `debug_console` | `false` | Opens the live debug console and violation checker (`R` refresh, `S` save status, `Q` close). |
| `stealth` | `true` | Enables PE/PEB hiding, foreign debug-register scrub, module/thread/stack/section hiding and zero-trace diagnostics. |
| `iat_clean` | `true` | Keeps sensitive IAT slots (`VirtualQuery`, `GetThreadContext`, etc.) pointing to their original system DLLs. |
| `multi_instance` | `true` | Isolates `ROBLOX_singleton*` mutex/event/section objects at both kernel32 and ntdll level, hides other client windows/processes and filters them from `NtQuerySystemInformation(SystemProcessInformation)`. |
| `multi_instance_seed` | `false` | Salt the HWID/ID seed with the process id so concurrent clients derive distinct device fingerprints (requires `multi_instance`; the persisted `ProfileSeed` stays unsalted). |
| `win_crash_dialog` | `false` | Lets Windows show its own crash dialog on a fault; `false` fails silently. |
| `tls_enable` | `true` | Enables TLS callback handling. |
| `violation_enable` | `true` | Enables the violation monitor. |
| `mux_write` | `false` | Enables mux/diagnostic write behavior. |

### `[hwid]`

| Key | Default | Effect |
| --- | --- | --- |
| `rand_hwid` | `true` | Spoofs hardware identifiers. |
| `rand_id` | `true` | Spoofs session identifiers. |
| `rotate_hwid` | `false` | Rotates the stored profile seed on each launch (ignored when `hwid_seed` is pinned). |
| `hwid_seed` | `auto` | `auto` reuses/stores the persistent `ProfileSeed`; a hex value pins the exact seed; any other valid profile name derives a deterministic seed from that name. |

### `[module]`

| Key | Default | Effect |
| --- | --- | --- |
| `load_module` | `true` | Loads secondary payload DLLs after initialization. |
| `module_dll` | `module.dll` | Relative to the DLL directory, absolute path, or a comma/semicolon-separated list. Sibling `modules/*.dll` files are also considered. |
| `module_sha256` | *(empty)* | Comma/semicolon/space-separated SHA-256 file digests accepted for module loads. |
| `module_signers` | *(empty)* | Comma/semicolon/space-separated SHA-256 certificate thumbprints accepted for valid Authenticode signers. |
| `module_require_signed` | `false` | Rejects unsigned or untrusted modules even when no pin list is configured. |

`EMU_*` environment variables are read during configuration load and then removed from the process environment. `EMU_MODULE_DLL`, `EMU_MODULE_SHA256`, `EMU_MODULE_SIGNERS` and `EMU_MODULE_REQUIRE_SIGNED` can override the module policy for the current process.

---

## Stealth and Anti-Detection

### Zero-Trace Defaults

With `stealth = true`, diagnostics stay in memory:

- `emu_status.txt`, `boot.log`, `detlog.jsonl` and `%TEMP%\emu_boot.log` are suppressed.
- The detlog ring uses an anonymous mapping instead of a named `Local\RobloxDetLog_*` section.
- The `Local\RobloxObserve` observer event is not probed.
- Every `EMU_*` environment variable is wiped from the process environment after configuration load.

### PE / PEB / Section Hiding

- Validates and wipes PE headers, PEB module entries and loader metadata for hidden images.
- Module hiding does not rely on rewriting the loader's module list; loader and query wrappers hide the hidden images and threads.
- Preserves the stock `DR0`/`DR7` watchpoint and clears only foreign `DR1-DR3` and `DR6`, keeping reported and actual debug-register state coherent. Armed threads are verified in rotating batches and cleared watchpoints are re-applied.
- Registers an `LdrDllNotification` callback so DLLs loaded past the wrapper hooks are observed; hidden-name loads are queued and re-hidden by the watchdog. TLS callbacks are validated against executable section bounds before being invoked.
- The watchdog walks the three PEB loader lists and re-hides any hidden module that got re-linked, exposing check/relink counters through telemetry.
- Hides helper threads, stacks and section metadata from introspection. All helper threads (module watcher, LOD loader, service reporter, violation watchdog and console UI) register their TIDs as hidden; hidden region capacity is 32 and hidden TID capacity is 24.
- Hidden module names cannot be reloaded through `LoadLibrary(Ex)A/W` or `LdrLoadDll`.
- While stealth is active, the unhandled-exception filter is not registered because its callback would point into the hidden module.

### Ntdll Inline Stubs and Direct-Syscall Stubs

- Wrapped `Nt*`/`Zw*` exports are patched in `ntdll.dll` itself. When `ntdll.dll` `.text` has sufficient committed, executable, zero-filled slack beyond `VirtualSize`, each export gets a 5-byte `E9 rel32` jump to a 14-byte `FF 25` relay thunk in that slack (preserving the rest of the prologue). Otherwise the install falls back to the 16-byte absolute jump. The original prologue plus jump-back is kept in this image's `MEM_IMAGE` `.tramp` pool. Trampolines are built before any ntdll export is patched and the pool ends RX, avoiding persistent private RWX allocations.
- Calls resolved through PEB/export walking, `LdrGetProcedureAddress`, or direct ntdll exports hit the same wrappers even when they bypass the host IAT and `GetProcAddress`.
- Canonical direct-syscall stubs (`mov r10, rcx; mov eax, SSN; syscall; ret`) found in the host executable's code sections are rewritten in place to tail-jump through an RX relay page into the wrapper matching the SSN. The relay prefers the image `.tramp` pool and falls back to a nearby hidden RX page.
- Raw-syscall surveillance baselines committed executable regions and, once per second from the violation watchdog, scans newly appearing executable pages for direct and indirect raw-syscall stub styles: canonical `mov r10,rcx; mov eax,SSN`, `FF 25`/`FF 15` pointer jumps, relative `E9` jumps, reordered `mov eax,SSN; mov r10,rcx`, and `FF 25` gadgets that point at a syscall stub. Matching SSNs are redirected through the relay when reachable and recorded as `DetKind::RawSyscall`; unreachable or unwrapped stubs are counted as skipped.
- Page-protection changes use `PAGE_READWRITE` for non-executable pages and a transient `PAGE_EXECUTE_READWRITE` window for executable pages, restoring the original protection immediately; no page is left RWX.
- Installed ntdll patches and cave thunks are recorded as integrity records. The violation watchdog verifies them on a 1 s boosted / 5 s normal cadence, repairs drifted bytes in place, and logs `response: integrity mismatch=... repaired=... monitored=...`. Patch installs use a verified multi-op transaction that rolls back every applied op if planning or any write fails, with a boot selftest.
- Emulator-owned patches register in a second integrity table (up to 1024 records, 32 bytes each): payload code patches (`png`/`lua`/`proxy`/multiplexer), the ID hook trampoline and inline slot, hooked IAT slots plus their `FF 25` pad stubs, and raw-syscall stub patches and relays. The same watchdog pass checks and repairs them, logging `response: emu integrity mismatch=... repaired=... monitored=...` only when bytes drift; boot traces `emu integrity monitored=... mismatches=...` and telemetry `health_flags` bit 2 reports the table clean.
- Native wrapper forwards use ntdll `add rsp,0x20/0x28; ret` and `pop rsp; ret` gadgets to build a synthetic return-address frame, keeping intermediate callee return addresses out of the hidden module on the stack.
- Non-observed detections feed a lock-free adaptive response queue that raises watchdog cadence for 15 s; runtime telemetry exposes trigger counts, integrity checks/repairs, raw-syscall counters, module-trust counters, DR/PEB/LDR counters and recent events through the v2 `Api` table (telemetry schema 5).
- `syscall` instructions assembled or generated at runtime, non-canonical stubs, and raw syscalls issued outside the host image remain outside user-mode interception reach.

### RakNet Read-Only Tap and Telemetry v3

- `WSASendTo`, `WSARecvFrom`, `sendto`, `recvfrom`, `GetQueuedCompletionStatus`, `GetOverlappedResult`, `GetOverlappedResultEx` and `WSAGetOverlappedResult` are observed through the existing IAT/GetProcAddress hook tables. Wrappers only read caller buffers and forward arguments, return values and last-error values unchanged.
- A bounded parser decodes RakNet datagram flags, 24-bit datagram sequence, ACK/NACK/control classification, per-frame reliability headers (including split frames), and inner app packet IDs (unwrapping `ID_TIMESTAMP`). It keeps aggregate counters, a 256-entry app-id histogram, and a lock-free 128-entry ring of recent parsed app-packet events (direction, flags, reliability, datagram size/seq, frame index, app id, app length).
- Overlapped datagram receives/sends are tracked in a fixed 256-slot pending table keyed by `OVERLAPPED*`; completions are consumed from IOCP `GetQueuedCompletionStatus`, `GetOverlappedResult*`, or `WSAGetOverlappedResult` (or a pass-through completion shim when the caller supplies a completion routine). Table pressure increments `tap_pending_overflows` / `tap_overlapped_skipped` instead of allocating.
- A single watchdog trace fires after the first parsed app packet: `tap: tx=... rx=... bytes=.../... data=... ack=... frames=... app=... top=0x..:..`.
- Telemetry schema 6 (ABI v3) appends `tap_*` summary fields to `Telemetry` and adds `Api::tap_recent` and `Api::tap_histogram`. `api_telemetry` copies only `min(caller_size, sizeof(Telemetry))`, so older module builds still receive the schema-5 prefix.
- Native loopback tests drive the real wrapped `WSASendTo`/`WSARecvFrom` hooks over UDP, including an overlapped receive completed through the wrapped `GetQueuedCompletionStatus`.

### Introspection Surface

Hidden modules and helper threads are hidden from:

- `EnumProcessModules` / `EnumProcessModulesEx`
- `Module32First` / `Module32Next`
- `Thread32First` / `Thread32Next`
- `NtGetNextThread`
- `OpenThread`
- `GetThreadDescription`
- `GetModuleFileNameExA/W`
- `GetModuleBaseNameA/W`
- `K32GetMappedFileNameW`
- `GetModuleInformation`
- `LdrGetDllHandle`
- `LdrGetProcedureAddress`
- `SymGetModuleBase` / `SymGetModuleBase64`
- `SymFromAddr`
- `SymGetLineFromAddr`
- `SymGetSymFromAddr`
- `StackWalk64`

Hidden module names are skipped by `FindFirstFile(A/W)`, `FindFirstFileEx(A/W)` and `FindNextFile(A/W)`, hidden from `GetFileAttributes(A/W)` / `GetFileAttributesEx(A/W)`, and refused by `CreateFile(A/W)` / `CreateFile2` with `ERROR_FILE_NOT_FOUND`.

### Native Directory Query Filtering

`NtQueryDirectoryFile`, `ZwQueryDirectoryFile`, `NtQueryDirectoryFileEx` and `ZwQueryDirectoryFileEx` rewrite returned buffers in place for:

- `FileDirectoryInformation`
- `FileFullDirectoryInformation`
- `FileBothDirectoryInformation`
- `FileNamesInformation`
- `FileIdBothDirectoryInformation`
- `FileIdFullDirectoryInformation`
- `FileIdExtdDirectoryInformation`
- `FileIdExtdBothDirectoryInformation`
- `FileId64ExtdDirectoryInformation`
- `FileId64ExtdBothDirectoryInformation`
- `FileIdAllExtdDirectoryInformation`
- `FileIdAllExtdBothDirectoryInformation`

Hidden entries are unlinked; `STATUS_NO_MORE_FILES` is returned when nothing visible remains.

### Registry Stealth

While `stealth = true`, `HKCU\Software\Emu4080` is hidden from external code:

- `RegOpenKeyExA/W` and `RegGetValueA/W` return `ERROR_FILE_NOT_FOUND`.
- `RegCreateKeyExA/W` returns `ERROR_ACCESS_DENIED`.
- `RegEnumKeyExA/W` skips the key when enumerating `HKCU\Software`.
- `RegQueryInfoKeyA/W` subtracts it from the subkey count.
- Internal seed reads/writes use the module's own untouched imports.

### Window and Process Stealth (Multi-Instance)

In `multi_instance` mode:

- Windows owned by other `RobloxPlayerBeta.exe` processes are filtered from `EnumWindows`, `EnumChildWindows`, `EnumThreadWindows`, `EnumDesktopWindows`, `GetWindow` (`GW_HWNDNEXT`/`GW_HWNDPREV`), `GetTopWindow`, `GetForegroundWindow` and `GetShellWindow`.
- Titles and class names are blanked through `GetWindowText(A/W)`, `GetWindowTextLength(A/W)`, `InternalGetWindowText`, `GetClassName(A/W)` and `RealGetWindowClass(A/W)`.
- `NtOpenProcess` hides other `RobloxPlayerBeta.exe` processes.
- `NtQuerySystemInformation(SystemProcessInformation)` (class 5) drops other `RobloxPlayerBeta.exe` entries in place and relinks the `NextEntryOffset` chain.
- Singleton object names are scoped with a `_<pid>` suffix on `CreateEvent*`/`OpenEvent*`/`CreateMutex*`/`OpenMutex*`/`CreateFileMapping*`/`OpenFileMapping*` and on the ntdll calls `NtCreateEvent`/`NtOpenEvent`/`NtCreateMutant`/`NtOpenMutant`/`NtCreateSection`. The suffix is applied once: the ntdll wrapper skips names that already carry the current process id.
- Only `ROBLOX_singleton*`, `robloxStartedEvent`, `RBXMAINWND-*` and `.mtx`/`.shm` names that also contain `roblox` are scoped; unrelated objects keep their names.
- Diagnostics are written per instance (`boot.<pid>.log`, `detlog.<pid>.jsonl`, `emu_status.<pid>.txt`, `%TEMP%\emu_boot.<pid>.log`) so concurrent clients do not overwrite each other. Single-instance mode keeps the unsuffixed file names.
- With `multi_instance_seed = true`, each process salts the active HWID/ID seed with its pid (`instance_seed`); two concurrent clients do not present identical device fingerprints. The persisted profile seed stays the unsalted base.

### Native Handle and Memory Guards

Dynamically resolved native APIs enforce hidden-object boundaries:

- `NtOpenThread` / `ZwOpenThread` refuse hidden TIDs.
- `NtSuspendThread` / `NtResumeThread` / `NtSetContextThread` refuse hidden thread handles.
- `NtReadVirtualMemory` / `NtWriteVirtualMemory` refuse ranges inside hidden regions.
- `NtFreeVirtualMemory` cannot release hidden regions.
- `NtQueryVirtualMemory` denies hidden addresses for classes 2, 3 and 6 on the current process and zeroes `MemoryWorkingSetExInformation` entries (class 4) that reference hidden pages.
- `NtDuplicateObject` refuses hidden thread handles.

---

## Fingerprint and HWID Coherence

All spoofed hardware and session surfaces derive from one persistent `ProfileSeed` stored at `HKCU\Software\Emu4080\ProfileSeed` (hidden from external code while stealth is enabled).

- `rotate_hwid` defaults to `false` so the profile stays coherent across launches. Set it to `true` for a fresh random coherent profile each launch, or call `seed_set` through the emulator ABI to pin a seed on demand.
- `hwid_seed` accepts `auto`, a hex seed (`0x1234ABCD`) or a profile name (`main-account`).
- One seed drives every surface:
  - Machine GUID (`GetCurrentHwProfileW/A` and registry use the matching HwProfileGuid salt).
  - Computer name (`GetComputerNameW/A` and `GetComputerNameExW/A` return one `DESKTOP-XXXXXXX` value).
  - Volume serial for `GetVolumeInformationW/A` and `GetVolumeInformationByHandleW` (normalized root key).
  - Adapter MAC for `GetAdaptersAddresses`, `GetAdaptersInfo`, `GetIfEntry`, `GetIfTable`, `GetIfEntry2` and `GetIfTable2` (per `IfIndex`/`InterfaceIndex`, locally administered, including `PermanentPhysicalAddress`).
  - Disk serial.
  - SMBIOS system UUID and system/baseboard/chassis serial strings.
  - Device instance IDs (`SetupDiGetDeviceInstanceIdW/A` and `CM_Get_Device_IDA/W` share one suffix transform).
  - Session IDs.
  - Identity hooks covering any `*BTID` / `*TrackerId` / `*UserId` key in addition to explicit client keys.

---

## GPU, Monitor and Display Coherence

- `EnumDisplayDevicesW/A` spoofs adapter `DeviceString`/`DeviceID`/`DeviceKey` and monitor `DeviceID`/`DeviceKey` from the profile seed.
- `CreateDXGIFactory`, `CreateDXGIFactory1` and `CreateDXGIFactory2` patch the returned factory and adapter vtables so `IDXGIFactory::EnumAdapters`, `EnumAdapters1`, `EnumAdapterByLuid`, `EnumAdapterByGpuPreference` and `IDXGIAdapter::GetDesc(1/2/3)` report the same GPU name, PCI IDs, VRAM sizes and adapter LUID as `EnumDisplayDevices` for each adapter index.
- `DisplayConfigGetDeviceInfo` rewrites `GET_TARGET_NAME` (EDID manufacturer/product ID, friendly name, monitor device path) and `GET_ADAPTER_NAME` (PCI device path) from the same seeded monitor/GPU profile.
- `RegQueryValueEx*` / `RegGetValue*` reads of an `EDID` value return a coherent 128-byte base EDID block matching model, serial, manufacturer/product ID and checksum, while clearing stale extension blocks.

---

## Timing and Introspection

- `GetTickCount(64)`, `QueryPerformanceCounter`, `QueryUnbiasedInterruptTime`, `GetSystemTimeAsFileTime`, `GetSystemTimePreciseAsFileTime`, `GetSystemTime` and `GetLocalTime` pass the real system values through in stealth.
- Per-clock virtual-time smoothing was removed because it could produce cross-clock disagreement after stalls and diverged from the service timing table and server time. Timing detlog events are only recorded while the diagnostics ring is active.
- `GetThreadTimes` refuses hidden thread handles.
- Hidden modules and helper threads are excluded from loader, process, thread, symbol and stack introspection as listed above.

---

## Luau Guard Watchdog and Violation Monitor

### Luau Guard Watchdog

- Patches every live `ScriptContext` found in the TaskScheduler job list.
- Handles both Lua state slots (`+0x438` and `+0x758`) and guard bits `28..30`.
- Repairs `state_mode` at `+0x1738`.
- Polls at 50 Hz while a context is live, with a short grace window across place changes, and at 4 Hz while idle.
- Preserves non-guard flag bits.
- The violation watchdog uses a single DR arming path: it arms each new thread once, prunes dead TIDs and skips already-armed threads.
- Guard bits and `state_mode` are written only when wrong, avoiding repeated `VirtualProtect` toggles on an already-clean context.

### Violation Monitor

The violation monitor mirrors the TrulyyGold Violation Reader by `@trulyy.gold` (`c1f9` offsets):

- `ScriptContext` Lua state slots `+0x438/+0x758`
- Global `+0x20`
- Flags `+0x630`
- Guard bits `28..30`

Snapshots include the `ScriptContext`, both raw Luau flag words, combined guard mask, `state_mode`, session GUID, place ID and Heartbeat job diagnostics (job pointer, sequence, interval, last tick). Results are reported in the debug console and in the in-memory status snapshot, including the colorized `Orion // Runtime Monitor` dashboard.

---

## Emulator ABI

`include/emu_api.hpp` defines the control ABI handed to `Module.dll` through `orion_emu_attach`.

- ABI version: `3` (appends telemetry queries after the v1 prefix and RakNet tap queries after the v2 fields; existing fields keep their offsets)
- Attach export: `orion_emu_attach`
- The emulator owns one static `Api` instance and passes its pointer immediately after `LoadLibraryW`.

`Api` exposes:

| Member | Purpose |
| --- | --- |
| `flag_count`, `flags` | Flag metadata with live vs next-attach effect. |
| `flag_get`, `flag_set` | Read/write runtime flags with result codes (`FLAG_LIVE`, `FLAG_NEXT_ATTACH`, `FLAG_UNKNOWN`, `FLAG_REJECTED`). |
| `seed` | Current profile seed. |
| `seed_set` | Set a profile seed from a profile string. |
| `console` | Open, hide or query the debug console. |
| `status` | Copy the in-memory status snapshot. |
| `build` | Target client build info. |
| `module_status` | Current module loading status. |
| `telemetry` | Snapshot of detection stats, adaptive-response counters, integrity health, raw-syscall counters and uptime. |
| `recent_events` | Copy up to 64 recent detection events (`TelemetryEvent`), oldest first, from a lock-free ring kept even in stealth. |
| `recent_events_filter` | Same ring filtered by a source bitmask (`0` = any) and exact event kind (`0xFFFFFFFF` = any). |
| `tap_recent` | Copy up to 128 recent parsed RakNet app-packet events (`TapEvent`), oldest first, from the passive tap ring. |
| `tap_histogram` | Copy up to 256 per-app-id packet counters from the passive tap histogram. |

The ABI is layout-stable and compiled independently on both sides. Keep `include/emu_api.hpp` and `module/src/core/emulator/emu_api.hpp` in sync when changing it.

---

## Diagnostics and Data Locations

| Path / Store | Purpose |
| --- | --- |
| `emu.ini` next to `RobloxPlayerBeta.dll` | Runtime configuration template (repository copy is only a template). |
| `emu_status.txt` | Human-readable status snapshot when `status_file = true` and stealth is off. |
| `boot.log` / `detlog.jsonl` | Verbose boot and detection logs when `debug_log = true` (memory-only in stealth). |
| `%TEMP%\emu_boot.log` | Temporary boot diagnostics (suppressed in stealth). |
| `HKCU\Software\Emu4080` | Emulator settings and `ProfileSeed`; hidden from external code while stealth is on. |
| `build/RobloxPlayerBeta.dll` | Built replacement DLL with embedded `assets/payload.zst` (`RCDATA 101`). |
| `assets/payload.zst` | Compressed runtime payload restored into the client image. |
| `include/profile.hpp` | Generated target-client profile constants (do not edit by hand). |

### Debug Console

Enable with `debug_console = true`:

- `R` — refresh current monitor/status data.
- `S` — save status snapshot.
- `Q` — close the console.

---

## Testing and Validation

### Unit Tests

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1 -Test
```

Builds and runs `build/emulator_tests.exe`. The unit suite covers:

- Configuration parsing (booleans, seed formats, INI parsing, module lists, environment scrubbing).
- Utility helpers (memory writes, protection changes, relative jump patching, path joining).
- HWID derivation and spoofing surfaces.
- Runtime hooks and probes.
- Raw syscall guard scanning and patching.
- Native directory layout handling.
- Service-table verification.
- Violation snapshot logic.
- Init scan behavior.
- zstd payload decoding, including malformed frames, truncation and output-size limits.
- Crypto helpers.
- Module trust boundaries, memory hashing/permission checks, Authenticode verification (valid system signer, unsigned binary, tampered signed copy), and module policy decisions (unpinned, require-signed, signer pins, file-hash pins) with counter checks.
- Robustness and P2/P3/P4 hardening: malformed PE boot, invalid payload, multi-candidate resolver scoring and backup signatures, ntdll compact/full patch planning, `.text` cave validation, synthetic RX-page raw-syscall surveillance with indirect/reordered/gadget stubs, adaptive response + integrity transaction rollback, ntdll-gadget stack spoofing, telemetry ABI/filtered queries, TLS callback bounds validation, loader notification registration, DR watchpoint arm/clear/re-arm checks, and PEB loader-list audit.
- Latest native suite result: **24 passed, 0 failed**.

### Profile and Artifact Validation

```powershell
python tools/validate.py
```

Requires Python 3 and `zstandard`. It validates:

- `include/profile.hpp` and `src/profile.cpp` exist.
- `res/version.rc` matches `CLIENT_BUILD`.
- `assets/payload.zst` decompresses to the expected payload size.
- Decompressed payload SHA-256 matches `PAYLOAD_RESTORE_SHA256`.
- Payload unwind count matches `UNWIND_COUNT`.
- Trap signature count is within the allowed limit.
- Built `build/RobloxPlayerBeta.dll` contains the payload (minimum size check), is an x64 PE and exports `run`.
- Writes `build/artifacts.sha256` with per-artifact SHA-256 hashes for the DLL, `emu.ini`, `assets/payload.zst` and `include/profile.hpp`.

```powershell
python tools/release_smoke.py --manifest build/artifacts.sha256
```

Re-validates every manifest entry, the release DLL size/export/embedded payload, and required `emu.ini` sections. CI runs both scripts after every build, retarget and automated update before uploading or publishing artifacts.

---

## Repository Layout

```text
emulator/
├─ include/
│  ├─ config.hpp            Config flags, parsing and runtime getters
│  ├─ emu_api.hpp           Emulator ↔ Module control ABI
│  ├─ emu_control.hpp       Emulator control implementation
│  ├─ hooks.hpp             Runtime hooks
│  ├─ hwid.hpp              Profile seed and HWID surfaces
│  ├─ image.hpp             Client image validation and payload restore
│  ├─ init.hpp              Initialization and LODR loader
│  ├─ module_trust.hpp      Module trust boundary checks
│  ├─ probes.hpp            Stealth/probe wrappers
│  ├─ profile.hpp           Generated target client profile
│  ├─ services.hpp          Service verification
│  ├─ state.hpp             Shared state and hidden object tracking
│  ├─ violation.hpp         Violation monitor
│  ├─ win.hpp               Win32 helper declarations
│  └─ zstd.hpp              Bundled zstd decoder wrapper
├─ src/
│  ├─ dllmain.cpp           DLL entry and exported run()
│  ├─ init.cpp              Init stages, LODR thread, module loading
│  ├─ image.cpp             PE validation, payload decode and restore
│  ├─ hooks.cpp             Hook installation and runtime patches
│  ├─ probes.cpp            Introspection/stealth wrappers
│  ├─ probe_asm.asm         x64 assembly helpers for probes
│  ├─ hwid.cpp              Coherent profile/HWID/GPU/display spoofing
│  ├─ config.cpp            Config loading, precedence and env scrub
│  ├─ detlog.cpp            Boot/detection log and status snapshot
│  ├─ emu_control.cpp       ABI implementation
│  ├─ module_trust.cpp      Module trust tracking and hiding
│  ├─ services.cpp          Service verification
│  ├─ state.cpp             Process state and hidden handles
│  ├─ violation.cpp         Luau guard watchdog / violation monitor
│  ├─ profile.cpp           Generated profile constants
│  ├─ zstd.cpp              zstd payload decompression
│  ├─ crypto.cpp            Crypto helpers
│  └─ util.cpp              Memory, path and patch utilities
├─ assets/
│  ├─ payload.zst           Embedded runtime payload (RCDATA 101)
│  └─ logo-mark.png         README logo
├─ res/
│  ├─ resources.rc          Resource script (payload embedding)
│  └─ version.rc            Generated version resource
├─ tests/
│  └─ test_main.cpp         Native unit test suite
├─ tools/
│  ├─ validate.py           Profile/payload/DLL validation + SHA manifest
│  ├─ release_smoke.py       Release manifest and artifact smoke verification
│  ├─ credoxy_update.py     Automated Credoxy/CDN artifact fetch
│  ├─ make_payload.py       Payload compression
│  ├─ gen_profile_cpp.py    Profile/version resource generation
│  ├─ build_from_update.py  Update build helper
│  └─ rblx_dumper/          Optional client dump/decryption research tools
├─ .github/workflows/
│  ├─ build.yml             Build, test, validate and release
│  ├─ check-roblox-update.yml  Scheduled Roblox update pipeline
│  └─ retarget.yml          Manual retarget workflow
├─ Makefile                 Native MSVC/nmake build
├─ build.ps1                Visual Studio environment bootstrap build script
├─ retarget.ps1             Retarget profile/payload from a client EXE/BIN
├─ emu.ini                  Configuration template
└─ CHANGELOG.md             Release history
```

---

## Troubleshooting

### Before you start looking for trouble!

If the client exits or crashes instantly on launch **before any emulator diagnostic appears** — no `emu_status.txt`, `boot.log`, `detlog.jsonl` or debug console even with `stealth = false` and `debug_log = true` — check Windows **Control Flow Guard (CFG)** first.

**What you will see:**

- Event Viewer, Reliability Monitor or WER reports `RobloxPlayerBeta.exe` faulting in `ntdll.dll` with exception `0xC0000409` (event type `BEX64`) and parameter `0xA` (`FAST_FAIL_GUARD_ICALL_CHECK_FAILURE`). The fault lands in `ntdll!RtlFailFast2` (`ntdll+0x124ad0` on current builds).
- Crash dumps appear in `%LOCALAPPDATA%\CrashDumps\RobloxPlayerBeta.exe.*.dmp`.
- The window closes before any payload, module or console code runs.

**Why it happens:**

The emulator replaces the client entry point (RVA `0x9973004`, `tempest` section) with a jump into `RobloxPlayerBeta.dll` and registers it with `SetProcessValidCallTargets`. On affected Windows 11 builds (24H2/25H2, build 26100/26200), system CFG is enforced on the initial thread and the loader rejects that patched entry point, calling `RtlFailFast2(FAST_FAIL_GUARD_ICALL_CHECK_FAILURE, entry)` from `RtlpHandleInvalidUserCallTarget`. Because the failure is in the loader before the patched entry stub runs, the emulator never gets to write its diagnostics and disabling stealth does not help. Disabling CFG for `RobloxPlayerBeta.exe` alone lets the patched entry run; system-wide CFG can stay on.

**Fix — disable CFG for `RobloxPlayerBeta.exe` (PowerShell, elevated):**

```powershell
Set-ProcessMitigation -Name RobloxPlayerBeta.exe -Disable Cfg
(Get-ProcessMitigation -Name RobloxPlayerBeta.exe).Cfg
```

Expect `Enable : OFF` (and `StrictControlFlowGuard : OFF`). The rule matches by image name, so every `RobloxPlayerBeta.exe` in any WEAO version folder is covered; no other program or system setting changes.

**Or through the Windows UI:**

1. Open **Windows Security** → **App & browser control** → **Exploit protection** → **Program settings**.
2. Click **Add program to customize** → **Add by program name** and enter `RobloxPlayerBeta.exe` (or **Choose exact file path** and pick the `RobloxPlayerBeta.exe` inside your WEAO version folder).
3. Under **Control Flow Guard (CFG)**, tick **Override system settings**, switch it to **Off**, then click **Apply**.

**Undo:**

```powershell
Set-ProcessMitigation -Name RobloxPlayerBeta.exe -Enable Cfg
```

Do not disable system-wide CFG, Defender or other mitigations as a workaround; only the per-app rule for the client executable is needed. The name-based rule persists across WEAO folder updates; the exact-path UI method must be pointed at the new executable if the version folder changes.

| Symptom | Check |
| --- | --- |
| `build.ps1` fails to find Visual Studio | Install Visual Studio with **Desktop development with C++** and ensure `vswhere.exe` is available under `%ProgramFiles(x86)%\Microsoft Visual Studio\Installer`. |
| `retarget.ps1` or `tools/validate.py` fails importing `zstandard` | Run `pip install zstandard`. |
| `payload.zst` mismatch | Re-run `retarget.ps1` for the current client build or verify `assets/payload.zst` matches `include/profile.hpp` with `tools/validate.py`. |
| `res/version.rc` mismatch | Regenerate with `tools/gen_profile_cpp.py`; do not hand-edit the generated profile. |
| Module does not load | Check `emu.ini` `load_module` / `module_dll`, confirm `Module.dll` exists next to the DLL or in `modules/`, and inspect `boot.log` / `detlog.jsonl` when diagnostics are enabled. |
| Module logs are missing | Module logging is controlled by the module's `%APPDATA%\Orion\logs.on` gate, not by the emulator. |
| Hidden files/registry keys are missing | Expected while `stealth = true`; disable stealth or use internal diagnostic controls/ABI status. |
| Status file or debug log is not created | `stealth = true` suppresses disk diagnostics; enable `debug_console` or disable stealth for file diagnostics. |
| Fingerprint changes between launches | Keep `rotate_hwid = false`; inspect/pin `hwid_seed` or `ProfileSeed`. |
| Violation monitor shows guard hits | Update `include/profile.hpp`/payload to the matching client build, then rebuild and validate. |
| Multiple clients interfere with each other | Keep `multi_instance = true` and verify the client binaries are launched by the same emulator build. |

---

## Contributors and Credits

### Technical Credits

- **Nil (`nildadev`)** and **angek (`angek0870`)** — original emulator development and credits.
- **TrulyyGold (`@trulyy.gold`)** — violation reader logic and `c1f9` offsets adapted for the emulator's violation monitor.
- **credosde_v (Credoxy)** — offsets, `hyperion.hpp` and `payload.7z` sourced via [Credoxy](https://offsets.credosdev.lol).
- Third-party components retain their respective licenses and notices under `tools/` and vendored sources. 
