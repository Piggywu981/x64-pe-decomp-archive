# Console Platform Interface Specification
### `target_app_master.exe` — Console Series X|S (Target/GDK) build

| | |
|---|---|
| **Artifact** | `target_app_master.exe` |
| **Size / format** | 120,181,760 bytes, PE32+ x64 |
| **Image base** | `0x140000000` |
| **Entry point** | `0x1456A1EC8` (initializes the security cookie, then jumps to `__scrt_common_main_seh` at `0x1456A1D54`; the latter calls `WinMain` at `0x145A91BD0` from `0x1456A1E55`) |
| **Target platform** | Console Series X\|S, Target, GDK |
| **Build markers** | Embedded GRDK/GXDK SDK records name RSG-LLVM clang 19.1.7 (`0.0.55` and `0.0.105`). Microsoft x64 calling conventions are observable at call sites; the records do not identify the compiler used for every linked object. |
| **Function count** | 434,591 functions indexed in the audited IDA database |
| **Imports** | 587 ordinary import slots across 68 named modules; 563 distinct symbol-name strings in the IDA import index |
| **Strings** | 28,790 strings indexed in the audited IDA database |
| **`.text`** | `0x140001000`, 99,876,864 mapped bytes (95.25 MiB); PE virtual size `0x5F3F966` before section alignment, `RX` |
| **Spec version** | 1.0. Evidence includes the on-disk image, the audited IDA database, and the read-only verification checks in §17. |

---

## 0. Purpose and reading guide


For Wine compatibility work, §19 groups the observed interfaces by binding and behavior, records the startup and teardown ordering that the title actually enforces, and lists the tests still needed. A desktop API with a similar name is not evidence of an interchangeable binary interface.
This document describes the Console platform interfaces identified in the image: the dynamic XGameRuntime resolver, the 144 X-prefixed entries indexed in its wrapper block, ordinary GDK-related imports, registry and telemetry surfaces, and Console Live integration. It also classifies the apparent syscall-byte cluster in §9 as PE exception metadata rather than a kernel-transition stub chain. The inventory does not establish that every platform interaction was identified.

Addresses written as `0x14…` are preferred-image virtual addresses unless explicitly identified otherwise; subtract `0x140000000` to obtain their RVAs. File offsets, record offsets, and mapped addresses are distinguished where used. Local control-flow observations and indexed references do not establish runtime reachability or the behavior of external implementations.

### 0.1 Evidence classes

| Tag | Meaning |
|---|---|
| **DEC** | Confirmed by decoding the instruction operands at the cited address |
| **XREF** | Confirmed by a cross-reference row of the stated type |
| **DATA** | Confirmed by reading bytes or a string at the cited address |
| **STR** | Confirmed by an IDA-typed string literal |
| **INF** | Inferred from a preceding confirmed fact; stated as inference |

### 0.2 Reachability classes

| Tag | Meaning |
|---|---|
| **R1** | The decoded path has no intervening conditional branch before the cited site, from the specified boot-path entry; execution of that entry was not observed. |
| **R2** | The decoded path to the cited site is conditional, and the controlling test is identified; runtime selection was not observed. |
| **R3** | Wrapper identified, but no caller demonstrated in the stated scope; a call-only count does not exclude tail jumps or indirect use |
| **R4** | Declaration or static entry observed, but invocation or external implementation not demonstrated; not a proof that execution never occurs |

### 0.3 Conventions

Unless otherwise stated, offsets are hexadecimal. A slot such as `+0x10` is a byte displacement from the loaded vtable pointer, not from the object address. In the audited resolver wrappers, the second guarded dispatch often uses `+0x10`; displacement alone does not identify a release method. `CALL [obj+slot]` is schematic shorthand: the decoded guarded sequence can load the vtable and target into registers before calling a guard-dispatch helper (for example, `0x1455DCED7`–`0x1455DCEDE`).

---

## 1. Executive summary

The observed Console platform bindings can be grouped as follows; the groups are not successive stages of a single call path:

```
 group 3  72 ordinary PE import slots across the following eleven modules:
          xmem (12), chad (5), xapu (5), AcpHal (9), xg_xs (2), d3d12_xs (3),
          ConsoleBvhBuilder (7), XCRDAPI (1), GameInput (1), Bink2Target (23), amd_fidelityfx_loader_console (4)
 group 2  144 X-prefixed entries: 143 direct QueryApiImpl callers and one teardown entry
          (the same block contains 44 non-X-prefixed functions, 18 of them direct resolver callers)
 group 1  6 literal lookup names used by GetProcAddress on the runtime module handle
          (LoadLibraryExW uses a global filename pointer initially referencing xgameruntime.dll)
```
Tier 2 uses a shared pool of thirty 16-byte records in `.rdata` at `0x145F41020`–`0x145F411F0`. Across the 161 direct resolver calls, 44 use the same record in `rcx` and `rdx`, 115 use adjacent records, and two use records 23 and 25.

No ordinary PE import slot names `xgameruntime.dll` as its module. The loader passes the filename from global `0x1467E2008` to `LoadLibraryExW` at `0x1455E2A52`. The SRW-locked initializer conditionally looks up six literal names and stores the results in a global slot block (§4). Indexed entries to the initializer include the startup wrapper's tail jump at `0x1455DCF78` and a call from `QueryApiImpl` at `0x1455DE06E`; these references do not establish successful lookup or a runtime initialization count.

**The syscall-byte scan does not establish a kernel-transition path.** The raw `.text` section contains 1,846 `0F 05` pairs; none begins at an indexed instruction head in the mapped `.text`. The 190-pair cluster at `0x14AE8B75E` belongs to `.pdata` exception records, not a chain of stubs (§9).

The 144 X-prefixed entries have **321 indexed direct calls** from **229 distinct containing functions** and **11 indexed jumps**; the two transfer kinds together come from **239 distinct containing functions**. Every entry has at least one indexed call or jump; the three without calls each have a tail jump. This is a reference census, not a runtime reachability result. The local `XMemVirtualAlloc` thunk at `0x145F3FCC0` separately has 23 indexed direct calls from nine functions.

---

## 2. IDA segment map (exclusive end addresses)

| Start | End | Name | Perm | Size |
|---|---|---|---|---|
| `0x140000000` | `0x140001000` | `HEADER` | `---` | `0x1000` |
| `0x140001000` | `0x145F41000` | `.text` | `RX` | `0x5F40000` |
| `0x145F41000` | `0x146793490` | `.rdata` | `R` | `0x852490` |
| `0x146793490` | `0x146794908` | `.idata` | `R` | `0x1478` |
| `0x146794908` | `0x1467E2000` | `.rdata` | `R` | `0x4D6F8` |
| `0x1467E2000` | `0x14ABCF000` | `.data` | `RW` | `0x43ED000` |
| `0x14ABCF000` | `0x14AF3C000` | `.pdata` | `R` | `0x36D000` |
| `0x14AF3C000` | `0x14AF3D000` | `.retplne` | `---` | `0x1000` |
| `0x14AF3D000` | `0x14AF3F000` | `.tls` | `RW` | `0x2000` |
| `0x14AF3F000` | `0x14AF40000` | `.voltbl` | `---` | `0x1000` |
| `0x14AF40000` | `0x14AF41000` | `.xbld` | `RW` | `0x1000` |
| `0x14B06C000` | `0x14B06D000` | `.xbld` | `RW` | `0x1000` |

This table lists the 12 segments in the audited IDA database, not the PE section table. IDA splits the ordinary IAT into `.idata` within the PE `.rdata` section, and the on-disk `.reloc` section (RVA `0x0AF41000`, virtual size `0x12A350`, raw size `0x12A400`) has no separate IDA segment. The interface descriptor pool starts at `0x145F41020`; its last record starts at `0x145F411F0`, so its exclusive end is `0x145F41200`. It lies in `.rdata` before the IAT split. The cluster near `0x14AE8B740` is in `.pdata`; §9 classifies the bytes as exception metadata, not a kernel-stub array. No kernel-stub role has been established for the `.rdata` location at `0x14659EE60`.

---

## 3. Import census

| Module class | Ordinary import slots |
|---|---|
| `api-ms-win-crt-*` API sets | 162 |
| `api-ms-win-core-*` API sets | 118 |
| Named C/C++ runtime (`MSVCP140`, `VCRUNTIME140`, `VCRUNTIME140_1`) | 137 |
| `ext-ms-win-rtcore-ntuser-*` | 7 |
| Other named OS imports (`WINHTTP`, `WS2_32`, `ADVAPI32`, `bcrypt`) | 46 |
| Platform and media groups in §18.1: the 11 modules summarized in §1 (72), plus `libHttpClient.GDK` (38), `MFPlat` (6), and `MFReadWrite` (1) | 117 |
| **Total; ordinary imports, no delay-import directory** | **587** |

### 3.1 GDK import groups

| Module | Ordinary import slots | Role | Spec § |
|---|---|---|---|
| `xmem` | 12 | Physical/virtual memory, working-set accounting | §7.2 |
| `Bink2Target` | 23 | Bink2 video codec | §7.7 |
| `AcpHal` | 9 | APU HAL, address mapping, shape contexts | §7.3 |
| `ConsoleBvhBuilder` | 7 | Console XDXR BVH construction | §7.1 |
| `xapu` | 5 | APU command queue | §7.3 |
| `chad` | 5 | DSP | §7.3 |
| `amd_fidelityfx_loader_console` | 4 | FidelityFX loader | §7.6 |
| `libHttpClient.GDK` | 38 | GDK HTTP stack | §7.5 |
| `d3d12_xs` | 3 | Console D3D12 | §7.1 |
| `xg_xs` | 2 | Texture computer, swizzle | §7.1 |
| `XCRDAPI` | 1 | DirectStorage factory | §7.4 |
| `GameInput` | 1 (ordinal 1) | GameInput module; exact export name not encoded in the import slot | §7.8 |

---

## 4. Tier 1 — XGameRuntime resolution

For compatibility work, separate ordinary module discovery from initializer negotiation, lazy query initialization and module lifetime. See §19.1 for the other dynamic lookups and §19.3 for observed ordering.

### 4.1 Absence of a static import

`xgameruntime.dll` is not named in the ordinary import directory, and the delay-import directory is empty. The initializer contains six named `GetProcAddress` lookup sites that use the runtime module handle; this does not show that all six lookups run or succeed in a particular execution.

### 4.2 Library path global

| Property | Value |
|---|---|
| Global slot | `0x1467E2008` |
| Observed use | Pointer to a NUL-terminated UTF-16LE filename; passed in `LoadLibraryExW`'s `LPCWSTR` argument |
| Initial pointer target | `xgameruntime.dll` (UTF-16LE), `0x14678E9A0` |
| Indexed code readers | Two: the path probe at `0x1455E2989` and the load call's argument setup at `0x1455E2A49` |
| Mapped storage | Writable `.data`; static evidence does not establish the behavior of a substituted runtime |

Encoded bytes at `0x14678E9A0`:

```
78 00 67 00 61 00 6d 00 65 00 72 00 75 00 6e 00 74 00 69 00 6d 00 65 00 2e 00 64 00 6c 00 6c 00 00 00
```

### 4.3 Load path — `LoadGameRuntimeDll` @ `0x1455E29DC` (**DEC**)

```
0x1455E29E0  cmp  cs:hModule, 0            ; already loaded?
0x1455E29E8  jz   0x1455E29EE
0x1455E29EA  xor  eax, eax ; jump at 0x1455E29EC to the shared epilogue with status zero
0x1455E29EE  mov  rax, cs:qword_146E04EA8   ; load-mode global
0x1455E29F8  jnz  0x1455E2A35               ; non-zero → skip probe
0x1455E29FA  lea  rcx, [rsp+arg_0]
0x1455E2A03  call DoesLocalGameRuntimeDllExist   ; negative status or a zero out Boolean skips the policy call
0x1455E2A13  call ShouldUseDllLocalServices      ; reached only after both probe tests; zero AL selects mode 1
0x1455E2A1C  mov  cs:qword_146E04EA8, 2     ; the subsequent jump at 0x1455E2A27 goes directly to 0x1455E2A3B
0x1455E2A29  mov  eax, 1
0x1455E2A2E  mov  cs:qword_146E04EA8, rax   ; mode 1
0x1455E2A35  cmp  rax, 2
0x1455E2A3B  mov  r8d, 0A00h               ; mode 2 → 0xA00
0x1455E2A43  mov  r8d, 800h                ; else   → 0x800
0x1455E2A49  mov  rcx, cs:lpLibFileName
0x1455E2A50  xor  edx, edx
0x1455E2A52  call cs:LoadLibraryExW        ; .idata slot 0x146793540
0x1455E2A58  mov  cs:hModule, rax
0x1455E2A5F  neg rax; sbb eax, eax; not eax; and eax, 89240101h   ; zero for non-null handle
```

**Load flags.** The two immediates are `0x800` (`LOAD_LIBRARY_SEARCH_SYSTEM32`) and `0xA00` (`LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR`), using the [Microsoft LoadLibraryExW flag definitions](https://learn.microsoft.com/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw). The local-file helper returns a status and writes a separate Boolean; the loader tests both, then conditionally evaluates the local-services policy. The decoded branches select the load flags; they do not establish which branch is taken or which file is loaded on a particular system.

**Indexed writers of `qword_146E04EA8`:** `0x1455E2A1C` stores `2`; `0x1455E2A2E` stores `1`, loaded into `EAX` at `0x1455E2A29`. (**XREF**, **DEC**)

**Failure:** handle `NULL` → `0x89240101`.

### 4.4 Local-DLL probe — `DoesLocalGameRuntimeDllExist` @ `0x1455E2910`

The helper clears the caller's Boolean before calling `GetModuleFileNameW(NULL, buffer, 0x104)`. If that call returns zero, it reads `GetLastError`; a positive value is mapped to `0x80070000 | (error & 0xFFFF)`, and a nonpositive value is returned unchanged. On the path with a filename, the helper locates the final backslash and terminates the buffer immediately after it, then appends the configured DLL filename with `wcscat_s` using a capacity of `0x104` UTF-16 code units. It returns `0x80070003` if the separator is absent and `0x8007006F` if `wcscat_s` returns nonzero. Reaching `GetFileAttributesW` produces a zero status and a separate Boolean indicating whether that API returned something other than `0xFFFFFFFF`; this is not a file-type check or proof that a DLL can be loaded.

### 4.5 Local-services probe — `ShouldUseDllLocalServices` @ `0x1455E28D8`

The helper returns true if the registry-policy predicate is true. Otherwise it queries the package family named by the literal `Microsoft.WindowsStore_8wekyb3d8bbwe` and returns true if the package helper returns a negative status or reports no packages. These are local branches; the binary does not establish the package state of any particular system.

`IsUseLocalServicesRegistryOverrideSet` @ `0x1455E286C` calls `RegGetValueW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\GamingServices", L"ForceUseLocalServices", 0x10, 0, &v, &cb)` via a lazily resolved `advapi32!RegGetValueW` (`0x1455E27B4`).

`IsPackageFamilyNameInstalled` (`0x1455E2800`) resolves `kernel32!GetPackagesByPackageFamily` through `0x1455E2768`. It initializes the output Boolean to false and returns `0x80070490` if the lookup produces no target. Otherwise it invokes the resolved function, sets the Boolean only if the returned count is nonzero, and returns zero without testing the API's return status.

### 4.6 Export resolution — `sub_1455E2A70` @ `0x1455E2A70` (**DEC**)

The entry saves `RCX` and `RDX` and uses the low bit of `RCX` locally. The code at `0x1455E2A93` acquires the SRW lock at `0x146E04E80` exclusively. The parameter names and interpretation are local inferences, not a published ABI.

Each of the following six slots is tested for null. A null slot triggers a `GetProcAddress(hModule, name)` lookup, and the result is stored back even if the result is null:

| Slot | Export | Name string |
|---|---|---|
| `0x146E04EB0` | `QueryApiImpl` | `0x14678D8B8` |
| `0x146E04EB8` | `InitializeApiImpl` | `0x14678D8E0` |
| `0x146E04EC0` | `InitializeApiImplEx` | `0x14678D4D8` |
| `0x146E04EC8` | `InitializeApiImplEx2` | `0x14678E1A8` |
| `0x146E04ED0` | `XErrorReport` | `0x14678D550` |
| `0x146E04ED8` | `UninitializeApiImpl` | `0x14678D8C8` |

If `QueryApiImpl`, `XErrorReport`, or `UninitializeApiImpl` is null, or all three initializer slots are null, control reaches `0x1455E2D53` and selects status `0x89240101`. It releases the SRW lock at `0x1455E2D5F` before returning that status.

### 4.7 Initialisation ladder (**DEC**)

| Dispatch site | Target slot | Register arguments prepared locally |
|---|---|---|
| `0x1455E2C93` | `InitializeApiImplEx2` (target loaded at `0x1455E2C90`) | `RCX = 0x633600002712`, `RDX = 0x65F400001EDD`, `R8 = RDI` after `OR RDI, 6`, `R9 = RBP` |
| `0x1455E2CC8` | `InitializeApiImplEx2` (target loaded at `0x1455E2CC5`) | Same immediate values and `R9 = RBP`; `R8 = RDI` after `OR RDI, 2` |
| `0x1455E2CE8` | `InitializeApiImplEx` | Same immediate values; `R8 = RDI` after `OR RDI, 2`; no fourth argument is prepared for this call |
| `0x1455E2D00` | `InitializeApiImpl` | `ECX = 0x6336`, `EDX = 0x2712`; target loaded from `0x146E04EB8` at `0x1455E2CEF` |

The four sites use the guard-dispatch helper. The table describes register setup, not a vendor ABI.

The branch at `0x1455E2C3F` first checks the two cached state bytes and the saved low bit. When that path selects the existing-initialization case, a null saved second argument skips reinitialization. Otherwise, the code tests the Ex2 pointer and either reports an error or loads the call target at `0x1455E2C90` and calls through the guard helper at `0x1455E2C93`.

The main initialization path starts at `0x1455E2C9F`. It tests the Ex2 pointer at `0x1455E2CA3`. If Ex2 is unavailable, the test at `0x1455E2CCC` selects Ex or the legacy initializer.

Both Ex2 sites prepare `R9` from the same saved second argument. The first site's return goes directly to the shared epilogue; the second site's return joins the Ex and legacy results at `0x1455E2D05`.

The dispatch order is conditional. The image does not show that all four sites run, or that every selected external initializer succeeds.

At `0x1455E2D05`, the main initialization path checks the returned status. A negative result exits. On a nonnegative result, an absent Ex2 slot and non-null saved second argument lead to conditional cleanup through `UninitializeApiImpl` and then reporting through `XErrorReport`; otherwise control reaches the state stores.

```text
0x1455E2D05  Save the returned status; a negative result goes to the shared epilogue.
0x1455E2D0B  Test the cached InitializeApiImplEx2 slot.
0x1455E2D15  If that slot is null, test the saved second argument.
0x1455E2D1A  Load the cleanup slot; skip its call if null.
0x1455E2D26  Guarded dispatch through UninitializeApiImpl on the non-null path.
0x1455E2D2B  Load the XErrorReport target for the unsupported-options path.
0x1455E2D39  Select status 0x89240100 on that path.
0x1455E2D43  On the state-publication path, store 1 in byte_146E04E88.
0x1455E2D4A  Store the saved low bit in byte_146E04E89.
```

The packed immediates occur as three `RCX`/`RDX` pairs: `0x1455E2C86`/`0x1455E2C7C`, `0x1455E2CB8`/`0x1455E2CAE`, and `0x1455E2CDE`/`0x1455E2CD4`. The high dword of the second immediate is `0x000065F4`; its low dword is `0x00001EDD`. The separate `.xbld` field at `0x14AF40510` contains the textual value `0x65F41EDD`. Concatenating the two nonzero 16-bit fields reproduces that value numerically; it is not an identical low dword or a verbatim byte match.

After the required-slot checks, the test at `0x1455E2C1A` and the saved-low-bit test at `0x1455E2C1F` select the message at `0x14678E228` and status `0x89240100` if the Ex pointer is null and the saved low bit is set. The existing-initialization arm instead selects `0x8924010A` at `0x1455E2C6B` if the saved second argument is non-null and Ex2 is unavailable. That arm and the main-path cleanup branch use the same outdated-runtime message at `0x14678EE10`; the main-path cleanup branch selects `0x89240100`. These are local branch conditions and statuses.

### 4.8 Tear-down — `XGameRuntimeUninitialize` @ `0x1455DCF80`

The teardown wrapper calls `UninitializeApiImpl` only if the first state byte is nonzero, the second is zero, and the slot is non-null. It clears both bytes and all six slots, conditionally calls `FreeLibrary` for each non-null handle, and tail-jumps to the lock-release import. `WinMain` has an indexed call at `0x145A91C14`; this is not a runtime call count.

### 4.9 Boot sequence

```
__scrt_common_main_seh 0x1456A1D54
 └─ WinMain 0x145A91BD0
     ├─ 0x145A91BD8  call sub_1455DCF74     → sub_1455E2A70(0,0)
     │                                       may call LoadGameRuntimeDll, then LoadLibraryExW if loading is needed
     │                                       selects the initializer through the branches and resolved slots in §4.7
     │    Negative result branches to INT3 (0x145A91C21); the next instruction jumps to 0x145A91BE1 if execution resumes there
     ├─ 0x145A91BE1  call sub_145A91C30  (thunk → sub_145A91C40)
     │    └─ Six calls to sub_141662430(0); results stored at 0x1471B9050, 0x1471B9058, 0x1471B9070, 0x1471B9078, 0x1471B9080, and 0x1471B9088
     │       Call sub_141D109E0(&unk_1471B9090, 1, 1), then tail-jump to sub_141D10A30
     ├─ 0x145A91C08  call sub_141D109B0(argc, argv, sub_140004810); save EAX in ESI at 0x145A91C0D
     ├─ 0x145A91C0F  sub_141D109A0()
     └─ 0x145A91C14  call XGameRuntimeUninitialize; WinMain returns the saved ESI value in EAX
```

`sub_141D10A30` invokes `RegisterAppStateChangeNotification` at `0x141D10A49` with output slot `0x1471B9060`. If that call returns nonzero, it clears the slot and still continues to `RegisterAppConstrainedChangeNotification` at `0x141D10A68`, which uses output slot `0x1471B9068` and has its own nonzero-result clear. The calls do not prove successful registration or callback delivery (§7.9).

---

## 5. Tier 2 — API thunk block

### 5.1 Extent

The half-open range `[0x1455DCA58, 0x1455E2F00)` contains **144 X-prefixed functions** (143 direct resolver callers and `XGameRuntimeUninitialize`) and **44** others, including `sub_1455DCC30`, `sub_1455DD264`, `sub_1455DEAF4`, and `sub_1455DF2B0`. Of the 44, 18 have an indexed direct call to `QueryApiImpl`. The remaining 26 include the resolver itself, the ConsoleMode helper at `0x1455DEB88`, local runtime helpers, and CRT, startup, and TLS routines. Absence of an indexed direct call is not proof of runtime non-use.

### 5.2 Representative resolver and two-dispatch sequence (**DEC**)

```
0x1455DCA58  mov  rax, rsp                                 ; frame
0x1455DCA60  mov  qword ptr [rax-18h], 0FFFFFFFFFFFFFFFEh  ; stack sentinel; not the security cookie
0x1455DCA78  lea  rcx, unk_145F41050                       ; first descriptor argument
0x1455DCA7F  mov  rdx, rcx                                 ; same descriptor as 2nd arg
0x1455DCA82  call QueryApiImpl                             ; R8 points to the zeroed output slot (set at 0x1455DCA74)
0x1455DCA87  test eax, eax
0x1455DCA89  js   0x1455DCAB1                              ; skip both dispatches and return zero in AL
0x1455DCA90  mov  rax, [rcx]                               ; RCX loaded from the output slot at 0x1455DCA8B
0x1455DCA95  mov  rax, [rax+18h]                           ; EDX received the original ECX argument at 0x1455DCA93
0x1455DCA99  call j__guard_dispatch_icall_nop             ; first indirect dispatch through the helper
0x1455DCAA0  mov  rcx, [rsp+48h]                          ; reload object after saving AL in BL at 0x1455DCA9E
0x1455DCAA5  mov  rdx, [rcx]
0x1455DCAA8  mov  rax, [rdx+10h]                           ; second dispatch slot
0x1455DCAAC  call j__guard_dispatch_icall_nop
```

`XGameRuntimeIsFeatureAvailable` loads the returned object and dispatches through two slots on the nonnegative resolver path. It leaves the first dispatch's low byte in `bl` across the second dispatch and moves it back to `al` at `0x1455DCAB1`. The second method's external contract is unverified. The `QueryApiImpl` census contains **161** indexed direct call sites in 161 distinct functions: 143 X-prefixed and 18 others. `sub_1455E2A70` is called by `QueryApiImpl` at `0x1455DE06E`; it is not one of those direct callers.

### 5.3 `QueryApiImpl` — local wrapper @ `0x1455DE048` (**DEC**)

```c
uint32_t QueryApiImpl(void* desc1, void* desc2, void** out) { // schematic local flow; not an external ABI
  if (!byte_146E04E88) { int32_t s = sub_1455E2A70(1, 0); if (s < 0) return (uint32_t)s; }
  uint32_t v7 = qword_146E04EB0(desc1, desc2, out); // guarded indirect dispatch
  if (v7 == 0x80040154) { v7 = 0x89240107;
      if (qword_146E04ED0) qword_146E04ED0(0x89240107, "XGameRuntime is missing required dependencies, run GamingRepair.exe to resolve."); }
  return v7;
}
```

`0x80040154` (`REGDB_E_CLASSNOTREG`) is remapped to `0x89240107`. If the reporter pointer is non-null, the wrapper supplies the `GamingRepair.exe` message. When `byte_146E04E88` is clear, the wrapper calls `sub_1455E2A70(1,0)` and returns a negative result before invoking the resolver export. This orders resolver dispatch after the local initialization check; it does not preclude earlier thunk instructions or other calls from executing. (**DEC**)

### 5.4 Descriptor table

**Descriptor record model.** Of 161 indexed direct calls, 44 pass the same 16-byte record in `RCX` and `RDX`, including `XTaskQueueCreate` (`0x1455DD7C6`/`0x1455DD7CD`) and `XGameRuntimeIsFeatureAvailable` (`0x1455DCA78`/`0x1455DCA7F`). In 115 calls, `RDX` points to the next record after `RCX`, as in `XSpeechSynthesizerCreate` (`0x1455DCEA3` loads `RDX = 0x145F41140`; `0x1455DCEAA` loads `RCX = 0x145F41130`). The other two calls use record 23 followed by record 25. The 30-record pool occupies `[0x145F41020, 0x145F41200)`; `0x145F411F0` is the last record's start. None of the records is all zero. The preceding 16 bytes at `0x145F41010` are an all-ones SIMD constant referenced by vector instructions. The following DWORD, `0x03F0FE74`, is at `0x145F41020` and belongs to record 0. The operands do not establish runtime hashing, preimages, or the vendor's semantic distinction between the arguments.

**Guarded dispatch pattern.** Each of the 161 indexed resolver callers contains two subsequent guard-dispatch calls in address order. This is a static count, not a count per executed path. `XSpeechSynthesizerCreate` uses `+0x48` at `0x1455DCECB` and `+0x10` at `0x1455DCEDE`, loading the same returned object for both. The second call has a release-like local use; the displacement alone does not identify the external method. `XAsyncRun`, `XAppCaptureCloseLocalStream`, and `XPackageEnumeratePackages` have no indexed direct calls to their entries, but each has an indexed tail jump (§5.5).

The records are shared across caller sites, not allocated one per wrapper. The census covers every indexed direct call to `QueryApiImpl`, not all functions in the block. First records 8, 19, 21, and 23 occur at 20, 18, 10, and 44 sites, respectively. Group 23 includes 37 `XStore` entries and seven other caller functions. The tables group by observed descriptor operands, not by established runtime vtable bases.

The same vtable displacement can recur in more than one group. A displacement describes a local dispatch relative to its loaded vtable; a record address or displacement alone does not identify the external target.

#### 5.4.0 `0x145F41020` / `0x145F41030` — display HDR (1)

| First dispatch slot | Wrapper entry | Indexed direct calls to entry |
|---|---|---|
| `+0x20` | `XDisplayTryEnableHdrMode` | 2 |

`XDisplayTryEnableHdrMode` starts at `0x1455DCDFC`, loads the first record address at `0x1455DCE30`, and uses displacements `+0x20` and `+0x10` at guarded calls `0x1455DCE51` and `0x1455DCE64`. `XGameRuntimeUninitialize` (`0x1455DCF80`) is in the block but does not call `QueryApiImpl`; it acquires the SRW lock and conditionally dispatches through `0x146E04ED8` using the guard-dispatch helper after checking the two state bytes and slot (see §4.8).
The following subsections group the remaining observed references by ascending first-record address.

#### 5.4.1 `0x145F41040` — task queue / async (18 same-record resolver callers)

| Slot | Method | Indexed direct calls to entry | Additional indexed evidence |
|---|---|---|---|
| `+0x10` | Second guarded dispatch (release-like use) | — | 18 second dispatch sites in the wrapper bodies; this is not a count of callers to those wrapper entries |
| `+0x18` | `XAsyncGetStatus` | 7 | Two jumps, at `0x141930A92` and `0x142213BC3`; the latter is conditional |
| `+0x20` | `XAsyncGetResultSize` | 5 | No indexed jumps |
| `+0x28` | `XAsyncCancel` | 2 | No indexed jumps |
| `+0x30` | `XAsyncRun` | 0 | One indexed tail jump at `0x142213B34`; runtime invocation not demonstrated |
| `+0x38` | `XAsyncBegin` | 2 | No indexed jumps |
| `+0x48` | `XAsyncSchedule` | 3 | No indexed jumps |
| `+0x50` | `XAsyncComplete` | 8 | Two indexed jumps, at `0x1455EED07` and `0x1455F7519` |
| `+0x58` | `XAsyncGetResult` | 5 | No indexed jumps |
| `+0x60` | `XTaskQueueCreate` | 2 | Directly calls `XThreadAssertNotTimeSensitive` |
| `+0x68` | `XTaskQueueCreateComposite` | 2 | Directly calls `XThreadAssertNotTimeSensitive` |
| `+0x70` | `XTaskQueueGetPort` | 2 | No indexed jumps |
| `+0x78` | `XTaskQueueDuplicateHandle` | 9 | No indexed jumps |
| `+0x80` | `XTaskQueueDispatch` | 5 | No indexed jumps |
| `+0x88` | `XTaskQueueCloseHandle` | **12** | One indexed conditional jump at `0x145613946` |
| `+0x98` | `XTaskQueueSubmitDelayedCallback` | 1 | Direct call at `0x145613E58` |
| `+0xB0` | `XTaskQueueTerminate` | 4 | Directly calls `XThreadAssertNotTimeSensitive` |
| `+0xC8` | `XTaskQueueGetCurrentProcessTaskQueue` | 3 | Directly calls `XThreadAssertNotTimeSensitive` |
| `+0xE8` | `XThreadAssertNotTimeSensitive` | 58 | No indexed jumps |

The incoming counts describe indexed transfers, not guaranteed or observed runtime execution. The assertion is not universal: neither `XAsyncGetStatus` nor the Console Live staging helper at `0x145613ED0` makes a direct call to `XThreadAssertNotTimeSensitive`.

#### 5.4.2 `0x145F41050` — feature query (1)

| First guarded slot | Wrapper entry | Indexed direct calls to entry |
|---|---|---|
| `+0x18` | `XGameRuntimeIsFeatureAvailable` | 2 |

#### 5.4.3 `0x145F41060` — game events (1)

| First guarded slot | Wrapper entry | Indexed direct calls to entry |
|---|---|---|
| `+0x18` | `XGameEventWrite` | 1 |

#### 5.4.4 `0x145F41070` / `0x145F41080` — game launch

| First guarded slot | Wrapper entry | Indexed direct calls to entry |
|---|---|---|
| `+0x18` | helper `sub_1455DD264` | 4 |
| `+0x20` | `XLaunchNewGame` | 2 |

The helper `sub_1455DD264` shares the descriptor pair `0x145F41070`/`0x145F41080` with `XLaunchNewGame` but loads `+0x18` at `0x1455DD2AF`. It copies its incoming first argument from `RCX` to `RDI` at `0x1455DD278` and passes that saved value in `RDX` at `0x1455DD2AC`, not the incoming `RDX`.

`XLaunchNewGame` uses `+0x20` at its first guarded call (`0x1455E2E94`); the helper uses `+0x18` at `0x1455DD2B3`. Both wrappers use `+0x10` at their second guarded calls, at `0x1455E2EA5` and `0x1455DD2C6`, respectively.
The shared descriptor pair therefore does not, by itself, identify the first dispatch slot.

#### 5.4.5 `0x145F41090` — display / broadcast / URI launch

| First guarded slot | Wrapper entry | Indexed direct calls to entry |
|---|---|---|
| `+0x18` | `XLaunchUri` | 1 |
| `+0x20` | `XAppBroadcastShowUI` | 1 |
| `+0x28` | `XDisplayCloseTimeoutDeferralHandle` | 1 |

#### 5.4.6 `0x145F410A0` / `0x145F410B0` — game save

| Guarded slot | Wrapper or helper entry | Indexed direct calls to entry, unless noted |
|---|---|---|
| `+0x10` | Second guarded dispatch | 20 internal dispatch sites; not incoming calls to wrapper entries |
| `+0x20` | `XGameSaveInitializeProviderAsync` | 1 |
| `+0x28` | helper `sub_1455DF2B0` | 1 |
| `+0x30` | `XGameSaveCloseProvider` | 1 |
| `+0x40` | helper `sub_1455DF394` | 1 |
| `+0x48` | helper `sub_1455DF410` | 1 |
| `+0x58` | `XGameSaveDeleteContainerAsync` | 1 |
| `+0x60` | `XGameSaveDeleteContainerResult` | 1 |
| `+0x68` | `XGameSaveGetContainerInfo` | 1 |
| `+0x70` | `XGameSaveEnumerateContainerInfo` | 1 |
| `+0x80` | `XGameSaveCreateContainer` | 1 |
| `+0x88` | `XGameSaveCloseContainer` | 1 |
| `+0x98` | `XGameSaveEnumerateBlobInfoByName` | 1 |
| `+0xA0` | `XGameSaveReadBlobData` | 1 |
| `+0xA8` | `XGameSaveReadBlobDataAsync` | 1 |
| `+0xB0` | `XGameSaveReadBlobDataResult` | 2 |
| `+0xB8` | `XGameSaveCreateUpdate` | 1 |
| `+0xC0` | `XGameSaveCloseUpdate` | 1 |
| `+0xC8` | `XGameSaveSubmitBlobWrite` | 2 |
| `+0xE0` | helper `sub_1455DFC04` | 1 |
| `+0xE8` | `XGameSaveSubmitUpdateResult` | 1 |

All 20 functions in this group (16 named `XGameSave` wrappers and four helpers) pass the same adjacent descriptor pair and contain a second guarded `+0x10` dispatch in address order. This is not a count of executed releases and does not show handle ownership. The four unnamed helpers use first slots `+0x28`, `+0x40`, `+0x48`, and `+0xE0`; the indexed names do not establish whether the vendor exposes equivalent APIs elsewhere.
#### 5.4.6a `0x145F410C0` / `0x145F410D0` — game UI (4 named wrappers, 1 helper)

| First guarded slot | Wrapper or helper entry | Indexed direct calls to entry |
|---|---|---|
| `+0x38` | `XGameUiShowPlayerProfileCardAsync` | 1 |
| `+0x40` | `XGameUiShowPlayerProfileCardResult` | 1 |
| `+0x88` | `XGameUiShowTextEntryAsync` | 2 |
| `+0x90` | helper `sub_1455DFEA8` | 2 |
| `+0x98` | `XGameUiShowTextEntryResult` | 2 |

#### 5.4.7 `0x145F410E0` — system analytics (one resolver caller)

| First guarded slot | Wrapper entry | Indexed direct calls to entry |
|---|---|---|
| `+0x18` | `XSystemGetAnalyticsInfo` | 2 |
`XSystemGetAnalyticsInfo` passes `0x145F410E0` in both descriptor positions. The helper `sub_1455DEAF4` instead passes `0x145F410F0` and `0x145F41100`, as do the two named wrappers in the following group.

#### 5.4.8 `0x145F410F0` / `0x145F41100` — system identity

| First guarded slot | Wrapper or helper entry | Indexed direct calls to entry |
|---|---|---|
| `+0x18` | `XSystemGetConsoleId` | 3 |
| `+0x28` | `XSystemGetAppSpecificDeviceId` | 1 |
| `+0x20` | helper `sub_1455DEAF4` | 4 |

#### 5.4.9 `0x145F41110` — user (21 stubs)

| Slot | Method | Indexed direct calls to entry | Note |
|---|---|---|---|
| `+0x10` | Second guarded dispatch | — | 21 sites inside the wrapper bodies, not incoming references |
| `+0x18` | `XUserDuplicateHandle` | 3 | |
| `+0x18` | `XUserGetGamertag` | 2 | First descriptor `0x145F41110`, second descriptor `0x145F41120`; the displacement alone does not identify the resolved target |
| `+0x20` | `XUserCloseHandle` | 7 | |
| `+0x28` | `XUserCompare` | 1 | |
| `+0x38` | `XUserAddAsync` | 1 | |
| `+0x40` | `XUserAddResult` | 1 | |
| `+0x48` | `XUserGetLocalId` | 2 | |
| `+0x50` | `XUserFindUserByLocalId` | 1 | |
| `+0x58` | `XUserGetId` | 2 | |
| `+0x60` | `XUserFindUserById` | 1 | |
| `+0x68` | `XUserGetIsGuest` | 1 | |
| `+0x70` | `XUserGetState` | 4 | |
| `+0x98` | `XUserGetAgeGroup` | 1 | |
| `+0xA0` | `XUserCheckPrivilege` | 1 | |
| `+0xA8` | `XUserResolvePrivilegeWithUiAsync` | 1 | |
| `+0xB0` | `XUserResolvePrivilegeWithUiResult` | 1 | |
| `+0xB8` | `XUserGetTokenAndSignatureAsync` | 2 | |
| `+0xC0` | `XUserGetTokenAndSignatureResultSize` | 2 | |
| `+0xC8` | `XUserGetTokenAndSignatureResult` | 2 | |
| `+0x108` | `XUserRegisterForChangeEvent` | 1 | |
| `+0x110` | `XUserUnregisterForChangeEvent` | 1 | Also one indexed tail jump at `0x142211042` |

`XUserDuplicateHandle` and `XUserGetGamertag` both use `+0x18`, but pass different second descriptors. The local dispatch displacements for `XUserGetLocalId`, `XUserFindUserByLocalId`, and `XUserGetId` are `+0x48`, `+0x50`, and `+0x58`, respectively. Neither decoded ordering nor a repeated displacement establishes a vendor-wide vtable layout.

#### 5.4.10 `0x145F41130` / `0x145F41140` — speech, storage, capture (10)

| Guarded slot | Wrapper entry | Indexed direct calls to entry, unless noted |
|---|---|---|
| `+0x10` | Second guarded dispatch | Ten sites inside the wrapper bodies; not incoming direct calls |
| `+0x40` | `XPersistentLocalStorageMountForPackage` | 1 |
| `+0x48` | `XSpeechSynthesizerCreate` | 1 |
| `+0x50` | `XSpeechSynthesizerCloseHandle` | 1 |
| `+0x58` | `XAppCaptureGetVideoCaptureSettings` | 1 |
| `+0x60` | `XSpeechSynthesizerSetCustomVoice` | 1 |
| `+0x68` | `XSpeechSynthesizerCreateStreamFromText` | 1 |
| `+0x70` | `XAppCaptureCloseLocalStream` | 0 direct calls; one tail jump at `0x143E41B48` |
| `+0x78` | `XSpeechSynthesizerGetStreamDataSize` | 1 |
| `+0x80` | `XSpeechSynthesizerGetStreamData` | 1 |
| `+0xA8` | `XSpeechSynthesizerCreateStreamFromSsml` | 1 |

#### 5.4.11 `0x145F41150` / `0x145F41160` — package (18 resolver callers)

| Guarded slot | Wrapper or helper entry | Indexed direct calls to entry | Additional static evidence |
|---|---|---|---|
| `+0x10` | Second guarded dispatch | — | 18 sites inside the bodies of 15 XPackage-prefixed entries, two helpers, and one XGameUi entry |
| `+0x18` | `XPackageGetCurrentProcessPackageIdentifier` | 2 | |
| `+0x20` | `XPackageIsPackagedProcess` | 2 | Both indexed callers test the returned `AL` and conditionally branch |
| `+0x28` | `XPackageCreateInstallationMonitor` | 2 | First guarded dispatch at `0x1455E012B` |
| `+0x30` | `XPackageCloseInstallationMonitorHandle` | 4 | First guarded dispatch at `0x1455E01A3` |
| `+0x38` | `XPackageGetInstallationProgress` | 2 | First guarded dispatch at `0x1455E020C` |
| `+0x48` | `XPackageRegisterInstallationProgressChanged` | 3 | First guarded dispatch at `0x1455E0299` |
| `+0x60` | `XPackageFindChunkAvailability` | 4 | First guarded dispatch at `0x1455E033E` |
| `+0x70` | `XPackageChangeChunkInstallOrder` | 1 | First guarded dispatch at `0x1455E03D5` |
| `+0x80` | `XPackageInstallChunksAsync` | 1 | First guarded dispatch at `0x1455E0486` |
| `+0x88` | helper `sub_1455E04BC` | 1 | |
| `+0x90` | `XPackageEstimateDownloadSize` | 2 | First guarded dispatch at `0x1455E05BA` |
| `+0x98` | `XPackageUninstallChunks` | 1 | First guarded dispatch at `0x1455E0654` |
| `+0xC8` | `XPackageGetMountPath` | 1 | First guarded dispatch at `0x1455E0891` |
| `+0xD0` | `XPackageCloseMountHandle` | 1 | First guarded dispatch at `0x1455E090B` |
| `+0x110` | `XPackageUninstallPackage` | 1 | First guarded dispatch at `0x1455E0979` |
| `+0x128` | `XGameUiTextEntryGetExtents` | 1 | |
| `+0x130` | helper `sub_1455E07AC` | 1 | |
| `+0x138` | `XPackageEnumeratePackages` | 0 direct calls | One tail jump at `0x142937C01` |

#### 5.4.12 `0x145F41170` / `0x145F41180` — networking

| Guarded slot | Wrapper or helper entry | Indexed direct calls to entry, unless noted |
|---|---|---|
| `+0x10` | Second guarded dispatch | Ten sites inside the wrapper bodies; not incoming direct calls |
| `+0x18` | helper `sub_1455E0AA8` | 1 |
| `+0x20` | `XNetworkingQueryPreferredLocalUdpMultiplayerPortAsync` | 1 |
| `+0x50` | `XNetworkingQuerySecurityInformationForUrlAsyncResult` | 1 |
| `+0x70` | `XNetworkingVerifyServerCertificate` | 1 |
| `+0x78` | `XGameUiShowErrorDialogResult` | 3 |
| `+0x80` | `XNetworkingRegisterConnectivityHintChanged` | 1 |
| `+0x88` | `XNetworkingUnregisterConnectivityHintChanged` | 1 |

All ten audited wrappers use `0x145F41170` / `0x145F41180`: five `XNetworking` entries, `XGameUiShowErrorDialogResult` (`+0x78`), and four helpers. The helpers are `sub_1455E0AA8` at `+0x18`, `sub_1455E0B8C` at `+0x28`, `sub_1455E0C08` at `+0x40`, and `sub_1455E0C84` at `+0x48`, each with one indexed direct call to its entry.

Four helpers use the store group's adjacent descriptor pair `0x145F41190`/`0x145F411A0`: `sub_1455E1368` at `+0x88`, `sub_1455E13E8` at `+0x90`, and `sub_1455E16B0` at `+0xE0` each have two indexed direct calls to their entries; `sub_1455E1A20` at `+0x130` has one. These offsets are local observations, not evidence about the completeness of the vendor interface.
First descriptor `0x145F41190` is shared by 44 resolver callers: 37 `XStore` entries, four unnamed helpers, two `XGameStreaming` entries, and `XPackageRegisterPackageInstalled`. Forty-two use `0x145F411A0` as the second descriptor; the two durable-license entries use `0x145F411B0`. The grouping describes operands, not a proven external interface ABI.
#### 5.4.13 `0x145F41190` — store group (44 resolver callers; two second descriptors)

| Observed dispatch displacement | Wrapper or helper entry | Indexed direct calls to entry, unless noted |
|---|---|---|
| `+0x10` | Second guarded dispatch | 44 sites inside the caller bodies, not incoming references |
| `+0x18` | `XStoreCreateContext` | 4 |
| `+0x20` | `XStoreCloseContextHandle` | 5 |
| `+0x28` | `XStoreQueryAssociatedProductsAsync` | 1 |
| `+0x30` | `XStoreQueryAssociatedProductsResult` | 1 |
| `+0x48` | `XStoreQueryEntitledProductsAsync` | 1 |
| `+0x50` | `XStoreQueryEntitledProductsResult` | 1 |
| `+0x78` | `XStoreEnumerateProductsQuery` | 2 |
| `+0x80` | `XStoreProductsQueryHasMorePages` | 2 |
| `+0x88` | helper `sub_1455E1368` | 2 |
| `+0x90` | helper `sub_1455E13E8` | 2 |
| `+0x98` | `XGameStreamingHideTouchControlsOnClient` | 2 |
| `+0xA0` | `XStoreAcquireLicenseForPackageAsync` | 2 |
| `+0xA8` | `XGameStreamingIsTouchInputEnabled` | 2 |
| `+0xB0` | `XStoreIsLicenseValid` | 3 |
| `+0xB8` | `XStoreCloseLicenseHandle` | 2 direct calls; tail jump at `0x143DB4011` |
| `+0xE0` | helper `sub_1455E16B0` | 2 |
| `+0xE8` | `XStoreQueryGameLicenseResult` | 2 |
| `+0x108` | `XStoreQueryConsumableBalanceRemainingAsync` | 1 |
| `+0x110` | `XStoreQueryConsumableBalanceRemainingResult` | 1 |
| `+0x118` | `XStoreReportConsumableFulfillmentAsync` | 1 |
| `+0x128` | `XStoreGetUserCollectionsIdAsync` | 1 |
| `+0x130` | helper `sub_1455E1A20` | 1 |
| `+0x138` | `XStoreGetUserCollectionsIdResult` | 1 |
| `+0x140` | `XPackageRegisterPackageInstalled` | 1 |
| `+0x148` | `XStoreGetUserPurchaseIdResultSize` | 1 |
| `+0x150` | `XStoreGetUserPurchaseIdResult` | 1 |
| `+0x188` | `XStoreShowPurchaseUIAsync` | 1 |
| `+0x1A8` | `XStoreShowRedeemTokenUIAsync` | 1 |
| `+0x1B8` | `XStoreQueryGameAndDlcPackageUpdatesAsync` | 1 |
| `+0x1C0` | `XStoreQueryGameAndDlcPackageUpdatesResultCount` | 1 |
| `+0x1C8` | `XStoreQueryGameAndDlcPackageUpdatesResult` | 1 |
| `+0x1E0` | `XStoreDownloadAndInstallPackageUpdatesAsync` | 1 |
| `+0x1E8` | `XStoreDownloadAndInstallPackageUpdatesResult` | 1 |
| `+0x1F0` | `XStoreDownloadAndInstallPackagesAsync` | 1 |
| `+0x1F8` | `XStoreDownloadAndInstallPackagesResultCount` | 1 |
| `+0x200` | `XStoreDownloadAndInstallPackagesResult` | 1 |
| `+0x208` | `XStoreQueryPackageIdentifier` | 2 |
| `+0x210` | `XStoreRegisterGameLicenseChanged` | 2 |
| `+0x218` | `XStoreUnregisterGameLicenseChanged` | 3 |
| `+0x220` | `XStoreRegisterPackageLicenseLost` | 2 |
| `+0x228` | `XStoreUnregisterPackageLicenseLost` | 3 direct calls; tail jump at `0x143DB40E8` |
| `+0x238` | `XStoreAcquireLicenseForDurablesAsync` | 2; second descriptor `0x145F411B0` |
| `+0x240` | `XStoreAcquireLicenseForDurablesResult` | 2; second descriptor `0x145F411B0` |
| `+0x258` | `XStoreShowProductPageUIAsync` | 1 |

All 44 resolver callers in this group contain a second guarded call using displacement `+0x10` in address order. This does not establish execution on a particular path. `XStoreCloseContextHandle` has the most indexed direct calls within the group, at five. The gaps in observed displacements do not establish either contiguous method numbering or the full extent of a runtime vtable.
`XStoreIsLicenseValid` dispatches through `+0xB0` at `0x1455E1626`, saves `AL` in `BL` at `0x1455E162B`, reloads the returned object, and dispatches through `+0x10` at `0x1455E1639`. It restores `AL` at `0x1455E163E`. This verifies byte-sized result handling rather than a 32-bit HRESULT return; the second method's external contract is not established.

#### 5.4.14 `0x145F411C0` / `0x145F411D0` — screenshot capture; `0x145F411E0` / `0x145F411F0` — activation

| Descriptor pair | Slot | Wrapper or dispatch role | Static evidence |
|---|---|---|---|
| `0x145F411C0` / `0x145F411D0` | — | Resolver call in `XAppCaptureTakeScreenshot` | `0x1455DE9C3` |
| `0x145F411C0` / `0x145F411D0` | `+0x28` | `XAppCaptureTakeScreenshot` | Dispatch at `0x1455DE9E0`; one indexed call to its entry |
| `0x145F411C0` / `0x145F411D0` | `+0x10` | Second guarded dispatch | `0x1455DE9F3` |
| `0x145F411E0` / `0x145F411F0` | `+0x20` | `sub_1455E09A0` | Dispatch at `0x1455E0A02`; one indexed direct call and a tail jump at `0x1428CB070` |
| `0x145F411E0` / `0x145F411F0` | `+0x10` | Second guarded dispatch in `sub_1455E09A0` | `0x1455E0A15` |
| `0x145F411E0` / `0x145F411F0` | `+0x28` | `XGameActivationAcceptPendingInvite` | Dispatch at `0x1455E0A83`; one indexed call to its entry |
| `0x145F411E0` / `0x145F411F0` | `+0x10` | Second guarded dispatch in `XGameActivationAcceptPendingInvite` | `0x1455E0A96` |
| `0x145F411E0` / `0x145F411F0` | — | Resolver calls in the two activation wrappers | `0x1455E09E2`, `0x1455E0A69` |

The last four records form two distinct observed pairs. The two activation wrappers use the same pair but distinct method displacements. The table gives guarded call instructions rather than the preceding slot loads.

### 5.5 Indexed reference census

| Metric | Value |
|---|---|
| X-prefixed functions, including teardown | 144 |
| Entries with at least one indexed direct call | 141 |
| Entries with no indexed direct call | 3 (`XAsyncRun` `0x1455DDD30`, `XAppCaptureCloseLocalStream` `0x1455DEFF0`, `XPackageEnumeratePackages` `0x1455E0684`) |
| Indexed direct call sites | 321 |
| Distinct containing functions of indexed direct calls | 229 |
| helper functions calling `QueryApiImpl` | 18 |
| `QueryApiImpl` calls loading distinct records, all caller classes | 117 |
| `QueryApiImpl` calls loading the same record twice, all caller classes | 44 |
| `XGameRuntimeUninitialize` (`0x1455DCF80`) | not a `QueryApiImpl` consumer; slot-based teardown (§4.8) |

Of the 144 entries, 141 have at least one indexed direct call. The other three have tail jumps at `0x142213B34`, `0x143E41B48`, and `0x142937C01`, respectively. Across all 144 entries, 321 indexed direct calls and 11 indexed jumps come from 239 distinct containing functions. Excluding teardown leaves 320 calls and 11 jumps from 238 distinct containing functions. These are static reference counts, not runtime reachability results. The separate `QueryApiImpl` census counts 143 X-prefixed caller functions and 18 non-X-prefixed caller functions, for 161.

### 5.6 Guard
Each resolver caller has two subsequent calls in address order to the thunk at `0x1456A2070`, which jumps through `__guard_dispatch_icall_fptr` at `0x14678F658`. The current IDA bytes at that slot contain `0x1456A2090`, whose instruction is `jmp rax`; `0x1455DCCE4` is an example of a call through the slot without the thunk. This describes the image, not the pointer value or CFG enforcement in a running process.

### 5.7 The 26 non-X entries with no indexed direct resolver call

These 26 functions have neither an X-prefixed name nor an indexed outgoing direct call to `QueryApiImpl`. The table counts incoming references to their own entries, including references to `QueryApiImpl` itself. All 26 have at least one indexed incoming reference; a data reference does not establish a call or execution.

| Address | Symbol | Role | Indexed references to entry |
|---|---|---|---|
| `0x1455DCC0C` | `atexit` | Calls `_onexit` at instruction `0x1455DCC10` | 6,056 calls; 576 jumps; 2 data refs |
| `0x1455DCC30` | `sub_1455DCC30` | Rejects null first or second argument, obtains local state, and dispatches through a returned object's first slot. Separate cleanup paths use atomic decrements at control-block offsets `+0x08` and `+0x0C` and call slots when the preceding count was one. | 9 calls; 1 data ref |
| `0x1455DCF74` | `sub_1455DCF74` | Three-instruction `WinMain` trampoline: clears `EDX` and `ECX`, then tail-jumps to `sub_1455E2A70` | 1 call (`WinMain` at `0x145A91BD8`) |
| `0x1455DD354` | `?__scrt_initialize_thread_safe_statics@@YAHXZ` | Initializes CRT thread-safe statics support | 3 data refs; no direct calls or jumps |
| `0x1455DD424` | `_Init_thread_wait` | Waits on the thread-safe-static initialization path | 1 call; 2 data refs |
| `0x1455DD488` | `_Init_thread_notify` | Signals completion of thread-safe-static initialization | 1 jump; 1 data ref |
| `0x1455DD4CC` | `?__scrt_uninitialize_thread_safe_statics@@YAXXZ` | Tears down thread-safe statics support | 2 data refs, including the callback address loaded at `0x1455DD400` |
| `0x1455DD4F4` | `TlsCallback_0` | Processes reason `2`, checks a per-thread byte, then visits the initializer array | 1 jump; 4 data refs, including callback-table entry `0x146791A18` |
| `0x1455DD55C` | `_onexit` | Registers an exit callback | 1 call (`atexit`); 1 data ref |
| `0x1455DD598` | `__scrt_is_nonwritable_in_current_image` | Tests the write characteristic of the PE section containing the supplied address, not the entire image | 2 calls; 1 data ref |
| `0x1455DD630` | `__scrt_acquire_startup_lock` | Startup lock acquisition helper | 1 call; 2 data refs |
| `0x1455DD66C` | `__scrt_release_startup_lock` | Startup lock release helper | 1 call; 1 data ref |
| `0x1455DD690` | `__scrt_initialize_crt` | CRT initialization helper | 1 call; 2 data refs |
| `0x1455DD6DC` | `__scrt_uninitialize_crt` | CRT teardown helper | 1 call; 1 data ref |
| `0x1455DD708` | `__scrt_initialize_onexit_tables` | Initializes exit callback tables | 2 calls; 1 data ref |
| `0x1455DE048` | `QueryApiImpl` | Local resolver wrapper (§5.3) | 161 calls; 1 data ref |
| `0x1455DEB88` | `sub_1455DEB88` | Reads the four-byte `ConsoleMode` registry value and maps it to a device tier (§8) | 3 calls (`sub_140075140`, `sub_141E1CF60`, `sub_1455FDE00`); 1 data ref |
| `0x1455E2768` | `sub_1455E2768` | Caches a `kernel32.dll` module handle via `LoadLibraryExA` when needed and tail-dispatches through imported `GetProcAddress` for `GetPackagesByPackageFamily` | 1 call; 1 data ref |
| `0x1455E27B4` | `sub_1455E27B4` | Caches an `advapi32.dll` module handle via `LoadLibraryExA` when needed and tail-dispatches through imported `GetProcAddress` for `RegGetValueW` | 1 call; 1 data ref |
| `0x1455E2800` | `?IsPackageFamilyNameInstalled@@YAJPEBGAEA_N@Z` | Uses the dynamically looked-up package API and reports whether its output count is nonzero (§4.5) | 1 call; 1 data ref |
| `0x1455E286C` | `?IsUseLocalServicesRegistryOverrideSet@@YA_NXZ` | Reads the registry policy through the dynamically looked-up `RegGetValueW` (§4.5) | 1 call; 1 data ref |
| `0x1455E28D8` | `?ShouldUseDllLocalServices@@YA_NXZ` | Returns true for the registry predicate or, on the package path, a negative helper status or a zero reported count (§4.5) | 1 call; 1 data ref |
| `0x1455E2910` | `?DoesLocalGameRuntimeDllExist@@YAJAEA_N@Z` | Probes the executable-relative runtime path and reports status and a separate Boolean (§4.4) | 1 call; 1 data ref |
| `0x1455E29DC` | `?LoadGameRuntimeDll@@YAJXZ` | Selects the load flags and caches the mode (§4.3) | 1 call; 1 data ref |
| `0x1455E2A70` | `sub_1455E2A70` | SRW-locked initializer; conditionally loads the runtime and resolves named exports (§4) | 1 call (`0x1455DE06E`); 1 tail jump (`0x1455DCF78`); 2 data refs |
| `0x1455E2EBC` | `TlsCallback_1` | Walks per-thread cleanup records for reasons `0` and `3` | No direct calls or jumps; 3 data refs, including callback-table entry `0x146791A20` |

The loader can call the local-file and local-services probes. The local-file helper calls ordinary imports including `GetModuleFileNameW` and `GetFileAttributesW`. The local-services helpers request the registry and package APIs dynamically; their resolver helpers at `0x1455E27B4` and `0x1455E2768` call imported `LoadLibraryExA` when needed and tail-jump through the imported `GetProcAddress` slot. This does not identify the OS implementation behind the API-set import.
---

## 6. Tier 3 — ordinary PE bindings and local import jumps

For compatibility work, distinguish whether the loader must resolve a PE slot from whether the title reaches a consumer. When the IAT operand is indexed as a data read, follow local jump and register-call consumers rather than treating a zero code-reference count as non-use. See §19.1 for the ordinal and storage examples.

These bindings are ordinary PE imports. The local jump stubs below are distinct from the XGameRuntime resolution path and do not imply that the external DLL implementation is present in the image.

**The 82 documented entries are a slice of a 216-slot import-jump run.** The maximal same-stride sequence with six-byte `jmp [rip+disp32]`, ten `INT3` padding bytes, and a target in the import census spans `[0x145F3FBF0, 0x145F40970)` at 0x10-byte stride. All 216 targets are distinct import slots. The table's 82-entry slice is `[0x145F3FCC0, 0x145F401E0)`. `XMemAllocDefault` at `0x145F3FD40` is a decoded jump but has no IDA function entry in this database; function metadata is not needed for the byte census.

**Some modules are interleaved; others have contiguous runs.** In this 82-entry slice, the `xmem` and `d3d12_xs` entries are interleaved, whereas several smaller vendor groups occupy contiguous spans. The table uses inclusive thunk-start addresses:

| Addresses | Contents |
|---|---|
| `0x145F3FCC0`–`0x145F3FD30` | Seven `xmem` jumps beginning with `XMemVirtualAlloc`, then `WerRegisterFile` |
| `0x145F3FD40`–`0x145F3FDB0` | `XMemAllocDefault`, `XMemFreeDefault`, `D3D12ConfigureVirtualMemoryX`, `XMemTransferMemory`, `D3D12ConsoleCreateDevice`, `XMemAlloc`, `XMemFree`, `D3D12SerializeVersionedRootSignature`; the three `d3d12_xs` slots are interleaved with five `xmem` entries |
| `0x145F3FDC0`–`0x145F3FDF0` | Four `MSVCP140` slots: `_Random_device`, `_Xtime_get_ticks`, `_Getgloballocale`, `_Xbad_function_call` |
| `0x145F3FE00` | `WS2_32` ordinal 151 (displayed as `__WSAFDIsSet` in IDA) |
| `0x145F3FE10`–`0x145F3FE70` | Six `MFPlat` slots and one interleaved `MFReadWrite` slot at `0x145F3FE60` |
| `0x145F3FE80`–`0x145F3FEC0` | Five `MSVCP140` slots: `locale::_Init`, `_Xruntime_error`, `_Xinvalid_argument`, `_Xout_of_range`, `_Fiopen` |
| `0x145F3FED0` | `GameInput` ordinal 1 (single slot; exact export name not encoded) |
| `0x145F3FEE0` | `?classic@locale` |
| `0x145F3FEF0`–`0x145F3FF30` | All five indexed ordinary imports from `chad`, named `XDsp*` |
| `0x145F3FF40`–`0x145F3FF50` | `xg_xs`, both slots |
| `0x145F3FF60`–`0x145F3FF70` | `_Query_perf_*` |
| `0x145F3FF80` | `DStorageGetFactory` |
| `0x145F3FF90`–`0x145F3FFC0` | All four ordinary imports from `amd_fidelityfx_loader_console` |
| `0x145F3FFD0`–`0x145F40070` | MSVCP140 error maps and `basic_streambuf` virtuals |
| `0x145F40080`–`0x145F400C0` | `_Mtx_init/destroy/lock/unlock`, `_Throw_C_error` |
| `0x145F400D0`–`0x145F40100` | `HCTraceSetEtwEnabled`, `HCTraceImplMessage`, `HCInitialize`, `HCCleanupAsync` |
| `0x145F40110`–`0x145F40150` | All five ordinary imports from `xapu`, named `XApu*` |
| `0x145F40160`–`0x145F401D0` | Eight `AcpHal` slots in the 82-entry slice; the ninth, `ApuMapVirtualAddress`, immediately follows at `0x145F401E0` |

The contiguous vendor subgroups include all five `chad`, both `xg_xs`, all four FidelityFX, all five `xapu`, and all nine `AcpHal` imports. `libHttpClient.GDK` has four jumps inside the slice and another 34 immediately after `ApuMapVirtualAddress`, at `0x145F401F0`–`0x145F40400`. Neither `ConsoleBvhBuilder` nor `Bink2Target` has a jump in the full 216-entry run. Outside that run, they have both memory-operand calls through the IAT and register calls associated with IAT loads.

| Module | IAT slots | Slots in the 216-entry run | Indexed calls / jumps to those stubs | Other decoded calls / jumps associated with indexed IAT references |
|---|---:|---:|---:|---:|
| `libHttpClient.GDK` | 38 | 38 | 49 / 23 | 0 / 0 |
| `AcpHal` | 9 | 9 | 15 / 1 | 0 / 0 |
| `xmem` | 12 | 12 | 54 / 3 | 0 / 0 |
| `ConsoleBvhBuilder` | 7 | 0 | 0 / 0 | 27 / 0 (25 calls through a memory operand; two through a register) |
| `Bink2Target` | 23 | 0 | 0 / 0 | 42 / 1 (33 calls and one jump through a memory operand; nine calls through a register) |

The last column excludes the stubs and deduplicates source instructions across IDA reference kinds. The Bink jump at `0x14442FCF8` is classified from the decoded memory operand and its IAT data reference, not from an indexed direct-jump row. Register-call examples are `0x1424904E1` (IAT load into `RSI` at `0x1424904A9`) and `0x14577FA66` (IAT load into `R14` at `0x14577FA36`). These static observations do not establish runtime call counts.

**Indexed call-or-jump distribution for the 82-entry slice:** `{0:9, 1:46, 2:6, 3:6, 4:4, 5:1, 6:1, 12:1, 17:1, 18:2, 21:2, 22:1, 23:1, 33:1}`. Each bin counts entries with the specified number of distinct source addresses carrying an indexed call or jump reference. Data references are excluded; for example, `0x145F3FFF0` has an address reference at `0x145F430F8` but no indexed direct call or jump.

The first entry in the 82-slot slice, `XMemVirtualAlloc` at `0x145F3FCC0`, has **23 indexed direct calls in nine functions**. The count applies to that local thunk and does not include hypothetical indirect use or calls made directly through the import slot. See §7.1.2 and §7.2 for its allocation call shapes.

Within the audited slice the highest transfer-site count is `_Mtx_unlock` at `0x145F400B0`: 33 sites, of which 23 are calls and 10 are jumps. `_Mtx_lock` has 21 sites, `_Mtx_destroy_in_situ` has 18, and `_Throw_C_error` has 21. These are static reference counts, not measurements of contention or evidence of one failure status.

Nine entries in the slice have no indexed call or jump, and 46 have one. These counts do not establish runtime reachability, including for entries referenced as data or used through another object.

---

## 7. Subsystem specifications

For compatibility work, examine outputs, resource ownership and failure behavior as well as entry points. Section 19 groups the resulting host translation candidates and shows where similarly named facilities do not yet establish equivalent behavior.

### 7.1 Graphics — Console D3D12 fork

#### 7.1.1 Device creation — `sub_142478440`

After successful `RegisterClassExA` and `CreateWindowExA` calls (failure branches at `0x1424784DE` and `0x142478543`), the function calls `D3D12ConsoleCreateDevice` at `0x1424785B7` through thunk `0x145F3FD80`. The call passes `RCX = 0`, `RDX` pointing to a stack descriptor, `R8 = 0x1461E0638`, and `R9 = &qword_1475DF048`. The imported implementation and the vendor-defined semantics of the descriptor fields are not established by these instructions.

| Instruction | Observed descriptor write |
|---|---|
| `0x14247857E`, `0x142478582`, `0x142478587` | Three 32-byte zero stores at offsets `+0x00`, `+0x20`, and `+0x30`, covering `[+0x00, +0x50)` with overlap. |
| `0x14247858C`, `0x142478592` | Dwords `0x00020004` at `+0x00` and `0x00100000` (1 MiB if interpreted as bytes) at `+0x08`. |
| `0x142478599`, `0x1424785A3` | Dwords at `+0x20` and `+0x24` come from distinct zero-extended bytes, `byte_14A943957` (load at `0x142478559`) and `byte_14A943958` (load at `0x14247859C`), respectively. Neither final field is sourced from the vector zero-fill. |
| `0x1424785A6`, `0x1424785AD` | Dwords `0x20` at `+0x3C` and `1` at `+0x28`. |

The return code is copied to `EDI` and passed to `sub_144E9B660` at `0x1424785C0`. A negative code branches to `0x1424787A9` at `0x1424785C7`. On the nonnegative path, the comparison at `0x1424785CD` tests `byte_14A9438F4 == 1`; it does not gate device creation. Before the conditional jump at `0x142478628`, the function copies the device pointer from `0x1475DF048` to ten consecutive qwords at `0x1475DEFF8` through `0x1475DF040`, inclusive, and separately to `0x148759D00`. These stores execute regardless of the comparison result.

Only the equality fallthrough calls `XSystemGetAnalyticsInfo` at `0x142478635` with a pointer to stack storage (`[rsp+268h+var_198]`). The code repacks the qword at record offset `+0x08`, compares it unsigned against `0x000A000065F4259C`, and, if at least that threshold, sets `byte_14765A6D9` and calls device slot `+0x188` with additional arguments `0x11F` and `1`. The skip paths and the ordinary return from that dispatch converge on the call at `0x1424786B9`, where the observed `XMemVirtualAlloc` argument values are `0`, `0x10000`, `0x20401000`, `0x283`, and `0x42404` in call order.

The eleven consecutive qwords at `0x1475DF050` through `0x1475DF0A0`, inclusive, instead receive all-ones sentinels at `0x1424789DE` through `0x142478A4C`. Later, `0x14247944F` invokes the `ConsoleBvhBuilder` constructor through the IAT only if the preceding `0x18`-byte allocation returns non-null. It passes the device pointer loaded from `0x1475DF048` at `0x142479442` and a false Boolean argument. Instruction `0x142479455` stores the allocation result (including null on the skip path) to `0x1475DF0A8`.

#### 7.1.2 Virtual-memory configuration — `sub_141E1CF60`

`sub_141E1CF60` returns early if `byte_1471BF9F8` is already nonzero; otherwise it sets the byte at `0x141E1CF7D` and reads the raw `ConsoleMode` tier at `0x141E1CF84`. The range check and the `0x1C2` bit test accept tiers 1, 6, 7, and 8 without a breakpoint. Rejected tiers branch to `INT3` at `0x141E1D574`; if execution proceeds, the next instruction jumps back to the initialization path at `0x141E1CFA0`. This is not a return-on-rejection gate.

**Configuration and reserve allocations.** The size in `RSI` is `(2 | (SeriesS ^ 1)) << 33`: 16 GiB when the cached tier-6 predicate is true and 24 GiB otherwise. The function zeroes 32 bytes of local configuration storage and writes a DWORD at `+0x04`. The argument to `sub_144DA2350` is `((size >> 12) + 0x3FFFFF) >> 22` for these sizes, yielding 1 and 2, respectively. That helper returns its argument unchanged, so the subsequent addition of 2 produces field values 3 and 4. The caller passes the structure to `D3D12ConfigureVirtualMemoryX` at `0x141E1CFE0`; a negative result reaches `INT3` at `0x141E1CFE9`. The following two `XMemVirtualAlloc` calls use the same size and save both results. The external meaning of the configuration field is not established here.

| Call | Size source | Arguments 3, 4, 5 | Return slot | Null-result trap |
|---|---|---|---|---|
| `0x141E1D00A` | `rsi`, also stored to `qword_1471BF980` | `0x20402000`, `0x21`, `4` | `qword_1471BF970` | `0x141E1D01B` |
| `0x141E1D039` | `qword_1471BF980` | `0x20402000`, `3`, `0x801` | `qword_1471BF978` | `0x141E1D04A` |

Both allocation calls pass zero as argument 1. The three globals hold two pointers and a size, not three allocations. The breakpoint instructions do not determine whether execution resumes.

**Descriptor probes.** Each class-specific allocation arm has a separate copy of nine tests. The tested address is a qword at `0x1471C13A8 + 0x10 × probe`, for probe values 0 through 8. This is nine qword tests over 16-byte records, not eighteen tests:

| Probe | Tested qword address |
|---|---|
| 0 | `0x1471C13A8` |
| 1 | `0x1471C13B8` |
| 2 | `0x1471C13C8` |
| 3 | `0x1471C13D8` |
| 4 | `0x1471C13E8` |
| 5 | `0x1471C13F8` |
| 6 | `0x1471C1408` |
| 7 | `0x1471C1418` |
| 8 | `0x1471C1428` |

The first zero selects its 16-byte record in `R12`. If all tests fail, each arm reaches its own breakpoint and then loads `&dword_1471C1438` as its fallback record address if execution continues. That address also holds the thread-safe initialization guard; it is not a tenth tested qword. In the guard path, only the `0xFFFFFFFF` state after `_Init_thread_header` enters the block that clears `[0x1471C13A8, 0x1471C1438)`, stores `&ptr_sub_14221AAB0` at `0x1471C13A0`, and passes `sub_14221A4E0` to `atexit` at `0x141E1D5D7`.

##### 7.1.2.1 Class-size templates — nine loaded qwords per template

`sub_141E1CED0`, called at `0x145C356E4` from `sub_145C356E0`, selects the source `0x146186258 + 0x50 × (SeriesS ^ 1)`. Source records are spaced by `0x50`, but the function copies `0x48` bytes: two 32-byte vectors to `0x1471BF9B0` and `0x1471BF9D0`, and the final qword to `0x1471BF9F0`. The following source qword is not copied. The unadjusted size qwords are:

| Slot | Nominal switch index | Series S template | Other template |
|---|---|---|---|
| 0 | 0 | `0x48A00000` | `0x49400000` |
| 1 | 1 | `0x0` | `0x0` |
| 2 | 2 | `0x4FD00000` | `0x89700000` |
| 3 | 3 | `0x0` | `0x0` |
| 4 | 4 | `0x0C200000` | `0x23300000` |
| 5 | 5 | `0x10200000` | `0x25400000` |
| 6 | default | `0x23800000` | `0x47B00000` |
| 7 | default | `0x127200000` | `0x1C3200000` |
| 8 | default | `0x18700000` | `0x1A100000` |

Slot 0 is 1,218,445,312 bytes (approximately 1.135 GiB) in the Series S template and 1,228,931,072 bytes (approximately 1.145 GiB) in the other template. Slots 1 and 3 are zero in both templates.

The optional adjustment is reached when the original Series S predicate is true: `0x141E1CF16` tests the already-inverted value, and only zero reaches the `+disableSharedPools` query at `0x141E1CF22`. If that query is true, the code subtracts `0x0DC00000` (220 MiB) from **slot 7** at `0x141E1CF33`. The vector add at `0x141E1CF46` changes slots 4 and 5 by `{-0x08D00000, +0x14F00000}`, respectively. The adjusted Series S values for slots 4, 5, and 7 are `0x03500000`, `0x25100000`, and `0x119600000`. Slot 6 is unchanged.

##### 7.1.2.2 Per-case walk

The loop uses `rbx = 8 × slot`, stepping from `0` through `0x40`, `r13b` as the slot number, and `rsi = 0x1471C1440 + 0x20 × slot` as the per-slot record. At `0x141E1D094`, `sub_140515970(rsi)` installs its initial vtable pointer, zeros offsets `+0x08` through `+0x17`, and sets byte `+0x18` to 1. At `0x141E1D099` the routine reads the size qword, and at `0x141E1D09D` it replaces the record's first qword with `ptr_sub_140004810`.

**Zero-size path.** The size check at `0x141E1D0A0` precedes the switch. For the shipped templates it bypasses dispatch in slots 1 and 3. Slot 1 publishes the local record; slot 3 copies the already-published slot-1 pointer at `0x141E1D1A6`–`0x141E1D1AD`.

**Nonzero-size switch.** The signed relative jump table at `0x14674C270` has six entries; index 0 goes to `0x141E1D0C3`, indices 1 and 3 to `0x141E1D38B`, index 2 to `0x141E1D418`, index 4 to `0x141E1D2AB`, and index 5 to `0x141E1D1CA`. Indices above five go straight to the publication path at `0x141E1D3F2`; **the default path does not allocate**. Hypothetical nonzero indices 1 and 3 also go to that publication path rather than to a trap or constructor. The four allocating arms pass `(0, size, 0x20003000, arg4, arg5)`:

| Case | Allocation call | Arg 4 / arg 5 | Exhaustion / null-result traps | Successor and object published |
|---|---|---|---|---|
| 0 | `0x141E1D181` | `0x183` / `0x22004` | `0x141E1D160` / `0x141E1D3A7` | `sub_14221A4F0(base, size)` at `0x141E1D3BA`; publishes `&qword_1471C1560` |
| 2 | `0x141E1D4D6` | `0x283` / `0x2404` | `0x141E1D4B5` / `0x141E1D4E0` | `sub_145B1A7D0(&unk_1471C2808, size, base, 0x20000, &unk_1471C28B0)` at `0x141E1D53D`; publishes `&unk_1471C2808` |
| 4 | `0x141E1D369` | `0x183` / `0x22004` | `0x141E1D348` / `0x141E1D3C8` | `sub_141D14170(&unk_147444B30, base, size)` at `0x141E1D3E5`; publishes `&unk_147444B30` |
| 5 | `0x141E1D288` | `0x183` / `0x22004` | `0x141E1D267` / `0x141E1D390` | Same constructor as case 4, with `&unk_1474438B0`; does not call `sub_145B1A7D0` |

Each allocation arm stores the returned base at `+0x00` and the size at `+0x08` of the record selected by the descriptor probes, not the per-class object later published. On a null result, the breakpoint's successor stores zero and the size there if execution resumes. The four allocating cases converge on `sub_141CFF250` at `0x141E1D3ED` after their constructor calls return; the class pointer is then stored at `0x14AAD45B0 + 8 + RBX`. The zero-size and default paths publish without that common call. At `0x141E1D555` the routine stores `&unk_1471BF9F9` to `0x1471BFA00`, and at `0x141E1D55C` it copies the first published class pointer into `0x14AAD45B0` itself.

**Constructor observations.** `sub_14221A4F0` calls `sub_14221A7D0`, stores `&ptr_sub_14004B940` in `qword_1471C1560`, and calls `sub_141CF0CB0` on its nonempty path. `sub_145B1A7D0` stores fields at `+0x20`, `+0x28`, and `+0x98`, then calls `sub_14554F680` at `0x145B1A81F` before writing `+0x30`. A null base reaches `INT3` at `0x145B1A837`; the following instructions rejoin the same call path if execution resumes. The shared case-4/5 constructor installs vtable `0x146187FE0`, writes `+0x125C = 0`, `+0x1268 = 0x7F`, `+0x1260 = 0xFFFFFFFF00000000`, `+0x1270 = 0`, and `+0x127C = 0x3E8`, clears bit 1 of `+0x125D`, and calls `sub_141F67770` at `0x141D141D7`.

**Teardown and consumers.** The registered `atexit` wrapper `sub_14221A4E0` tail-jumps to `sub_14221A920` with `&qword_1471C13A0`. The separate routine `sub_14221AAE0`, directly called at `0x1421B5D8C`, is gated on `byte_1471BFA08`, calls `sub_1451E1790` and virtual slot `+0x40` on its teardown path, and clears the published globals. Indexed reads of `qword_14AAD45B0` include `0x14289BE4C`, `0x1428A813A`, `0x142B7494F`, and `0x1443A10B5`; these loads alone do not establish a uniform allocate-on-first-use rule.

#### 7.1.3 Ray tracing — `ConsoleBvhBuilder`

| Imported symbol | Role indicated by the symbol | Indexed calls associated with the IAT | Containing functions |
|---|---|---|---|
| `??0ConsoleBvhBuilder@@QEAA@PEAUID3D12Device11@@_N@Z` | constructor | 1 | `142478440` (`0x14247944F`) |
| `??1ConsoleBvhBuilder@@QEAA@XZ` | destructor | 1 | `14248B570` (`0x14248B591`) |
| `?BuildRaytracingAccelerationStructureBatched2X@…` | batch build | 8 (six memory-operand calls and two IAT-loaded register calls) | `140FE4E50`, `142490110` (four each) |
| `?GetRaytracingAccelerationStructurePrebuildInfo@…` | prebuild query | 3 | `140075480`, `144EE2A00`, `1456AC100` |
| `?RehydrateRaytracingAccelerationStructureBatched2X@…` | rehydrate | 4 | `140EA6C60`, `142490A20` |
| `?CopyRaytracingAccelerationStructure@…` | copy | 2 | `140BD96A0`, `1424908F0` |
| `?Set64BitMortonCodes@…` | 64-bit Morton mode | 8 | `140075480`, `140FE4E50`, `142490110`, `1456AC100` |

The seven rows account for 27 indexed calls. The two register calls in the batch-build row are at `0x140FE5221` and `0x1424904E1`; the other 25 calls use memory operands naming the IAT slot. The import names describe the local binding, not the vendor implementation or runtime call frequency.

#### 7.1.4 Texture compute / swizzle — `xg_xs`

`XGCreateTextureComputer` has four indexed calls to thunk `0x145F3FF40`, at `0x140344235`, `0x140979C75`, `0x1416F7141`, and `0x145121A5E`. `XGSuggestSwizzleMode` has two indexed calls to thunk `0x145F3FF50`, at `0x140C4B3CE` and `0x144ECCCA2`.

In `sub_1403441F0`, the path to `XGCreateTextureComputer` tests bit `0x10` of the byte at input offset `+0x0C`. After the import call, the function loads an object from local output storage and dispatches through its vtable at `+0x50` (`0x140344283`). A later loop advances one pointer by 12 bytes (`0x1403442E4`); that stride is a local loop observation, not a vendor parameter type.

#### 7.1.5 Root signature

`D3D12SerializeVersionedRootSignature` uses IAT slot `0x146793C10` and local thunk `0x145F3FDB0`. Its two indexed direct call sites are `0x14247FC80` and `0x1455AC80A`.

### 7.2 Memory — `xmem`

| Imported name | Indexed direct calls to the local jump stub | Distinct containing functions of those calls |
|---|---|---|
| `XMemVirtualAlloc` | 23 | 9 |
| `XMemAllocatePhysicalPages` | 4 | 4 |
| `XMemAlloc` | 3 | 3 |
| Other nine `xmem` imports | `XMemFree`: 2; `XMemFreePhysicalPages`: 3; `XMemMapPhysicalPages`: 12; `XMemMapPhysicalPagesScatter`: 2; `XMemGetWorkingSetStatistics`: 3; `XMemIsToolsMemAvailable` and `XMemTransferMemory`: 1 each; `XMemAllocDefault` and `XMemFreeDefault`: 0 each | Respectively 2, 3, 5, 2, 2, 1 each, and 0 each |

`XMemVirtualAlloc` thunk `0x145F3FCC0` has one call each from `14193DE10`, `142216390`, `142478440`, `145BA6C10`, and `145EB1FA0`; two from `141D6E620`; four from `141E6C110`; and six each from `141E1CF60` and `141E86440`. The three indexed `xmem` jumps are separate: one each to `XMemFree`, `XMemAllocDefault`, and `XMemFreeDefault`.

`XMemAlloc` uses local import jump `0x145F3FD90`, with one indexed direct call each from `141D6BDF0`, `142474500`, and `145B52510`. Across all 12 `xmem` stubs the index contains 54 calls and three jumps.

**Allocation-hooks export:** The PE export directory names `__XMemAllocationHooks__` as non-forwarded ordinal 1 at `0x146844380`. The string at `0x146791A9B` is reached through the name RVA at `0x146791A95`; the export address table entry is at `0x146791A91`. The exported data starts with qwords containing `0x144DEB420`, `0x144E38EC0`, and `0x146188660`; the first two point to executable jump stubs. The index shows a data reference to the export address from the export address table and no indexed code reader of the export address. Neither that absence nor the export name establishes who consumes the object or installs hooks at runtime.

### 7.3 Audio — APU / DSP

Local initializer `sub_1443AD8B0` (**DEC**; schematic control flow):

```
obj = sub_144F97130(0x28)                                  ; call at 0x1443AD8BE
sub_144DAC8B0(obj, "Fake Audio Mixer")
qword_149AEA280 = obj ; sub_1455AA3E0(obj)
qword_149AEA320 = sub_141662430(0)                          ; semaphore helper
qword_149AEA328 = sub_141662430(0)                          ; semaphore helper
CoInitializeEx(nullptr, 0)                                  ; MTA request; status not tested here
byte_149AEA330 = 1 ; if (sub_1443AEA20(a1)) byte_149AEA330 = 0
                                                            ; stores at 0x1443AD90D and 0x1443AD91D
heapSize = uint32(sub_1425A8750()) << 20                    ; SHL EAX, 0x14
heapStatus = ApuCreateHeap(heapSize, 0x226E00)               ; call at 0x1443AD933
if (heapStatus < 0) goto failure
if (!sub_1443AEC40()) goto failure                           ; HAL calls are inside helper
if (!sub_1443AEE50()) goto failure                           ; helper returns XApuConnect status >= 0
if ([a1+0x3CE58] == 0) register {0, sub_1443AEE80} at a1+0x3CE50
If the ring object exists, call sub_145B52510 at 0x1443ADA52; a zero result goes to failure.
If bit 0 of [a1+0x3CEB8] is clear, call sub_141AD0EF0(sub_145B94C00, a1, 0x8000, 0xF, -1, 0xF235B049, 0).
```

The three audio bring-up checks and a zero ring-helper result share the `INT3` at `0x1443AD94E`. The next instructions return zero if execution resumes. The stores to `byte_149AEA330` reflect whether `sub_1443AEA20` returned a nonzero low byte; decoded behavior does not establish an already-open-device state.

Within this routine, successful heap, HAL, and APU checks precede any ring call. The byte at input `+0x3DD78` selects a new `0x4D0`-byte ring object versus reuse of the pointer at `+0x3DD70`; if the resulting pointer is null, the ring call is skipped. The thread-helper and final callback registration are later local operations. This function alone does not establish ordering relative to GPU device creation.

#### 7.3.1 Series-dependent ring — `sub_145B52510`

```
0x145B52518  [rcx+4C8h] = 0                             ; status byte, cleared first
0x145B5251F  al = sub_140075140()                       ; Series S boolean
0x145B52526  mov eax, 18h                                  ; Series S count candidate
0x145B5252B  mov ecx, 1Eh; at 0x145B52530 mov edx, 1E00000h ; default pair
0x145B52535  cmovnz ecx, eax                             ; Series S -> 0x18
0x145B52538  mov eax, 0A00000h; at 0x145B5253D cmovnz edx,eax
0x145B52540  dword_149AEA50C = ecx                        ; count values 30 or 24
0x145B52549  dword_149AEA510 = edx                       ; bytes  31457280 / 10485760
0x145B5254F  call sub_145B525B0; zero AL branches to 0x145B5259E
0x145B5255A  cmp byte_149AEA508, 0
0x145B52567  mov edx, 0F0814000h; at 0x145B5256C cmovz rdx,rax (RAX=0)
0x145B52570  call XMemAlloc; save RAX at 0x145B52575 to qword_149AEA500
0x145B5257C  call sub_141D6BDA0; save RAX at 0x145B52584 to qword_149AEA4D8
0x145B5258B  call sub_145B525D0; store AL at 0x145B52590 into [RSI+0x4C8]
```

The conditional pair uses `cmovnz`; the Series S candidates replace the defaults only when the cached predicate is nonzero. `sub_145B525B0` jumps to `sub_145B525C0`, which clears the DWORD at `+0x4C0` and tail-jumps to `sub_141D6BDF0`. That helper can issue a separate `0x60000`-byte `XMemAlloc` at `0x141D6BE29` when the pointer at `+0x490` is null. Thus the gate can skip the later allocation without implying no allocator call anywhere on that path.

```
obj.status_4C8 = 0
isSeriesS = sub_140075140()
dword_149AEA50C = isSeriesS ? 24 : 30
dword_149AEA510 = isSeriesS ? 10485760 : 31457280
if (low8(sub_145B525B0(obj)) == 0) return obj.status_4C8 & 1
qword_149AEA500 = XMemAlloc(dword_149AEA510, byte_149AEA508 ? 0xF0814000 : 0); qword_149AEA4D8 = sub_141D6BDA0()
obj.status_4C8 = low8(sub_145B525D0(obj)); return obj.status_4C8 & 1
```

The allocation is **gated** — if `sub_145B525B0()` returns false the `XMemAlloc` at `0x145B52570` is skipped entirely and the status byte, cleared on entry, is loaded at `0x145B5259E` and reduced to bit 0. The Series S branch selects 24 instead of 30 descriptors and 10,485,760 instead of 31,457,280 bytes; the `0xF0814000` flags are applied only when `byte_149AEA508` is non-zero, with `cmovz` substituting 0. On the allocation path, the status byte at `[rsi+0x4C8]` comes from `sub_145B525D0()`; the common return masks it with `and al, 1` at `0x145B52596`.

#### 7.3.2 `AcpHal`

| Import | Indexed call or jump evidence |
|---|---|
| `AcpHalCreate` | Direct call at `0x1443AED98` in `sub_1443AEC40` |
| `AcpHalAllocateShapeContexts` | Direct call at `0x1443AEC73` in `sub_1443AEC40` |
| `AcpHalReleaseShapeContexts` | Direct call at `0x1443AE899` |
| `ApuCreateHeap` | `0x1443AD933` |
| `ApuAlloc` | Direct call at `0x1443A6126` in `sub_1443A6110` |
| `ApuFree`, `ApuIsVirtualAddressValid`, `ApuMapApuAddress`, `ApuMapVirtualAddress` | One jump, four calls, two calls, and four calls, respectively |

#### 7.3.3 `xapu`

`XApuConnect` has a call at `0x1443AEE69`; `XApuDisconnect` at `0x1443AE930`; `XApuEnqueueCommand` has four calls at `0x1400483D5`, `0x144EE9978`, `0x144F2092D`, and `0x144F20BB8`; `XApuDequeueResult` and `XApuGetResultCount` are called at `0x144EAA89A` and `0x144EAA86B`. These are indexed transfers to local import stubs.

#### 7.3.4 `chad`

`XDspActivate` and `XDspSubmitCommand` have direct calls at `0x1411D475D` and `0x144E5B20D`; `XDspDeactivate` and `XDspDisconnect` have incoming jumps at `0x141166020` and `0x1443AEA00`. `sub_145B52600` calls `XDspConnectWithMaximumStreamLimit` at `0x145B5262E` and returns whether its 32-bit result was zero:

```
XDspConnectWithMaximumStreamLimit(load_u64(a1+0x490), load_u32(a1+0x498), limit, 0x80, 1, a1+0x488) == 0
```

### 7.4 Storage — DirectStorage

`sub_141D8E4D0` (**DEC**):

```c
// Schematic local control flow; a breakpoint does not establish process termination.
qword_1478F5E80 = &ptr_sub_140DAEFE0;      // store at 0x141D8E4E9, separate from the factory output slot
status = DStorageGetFactory(&unk_1462FC7D8, &qword_1478F5E78);  // 0x141D8E4F0
if (!qword_1478F5E78 || status != 0) INT3;   // 0x141D8E505; reloads the pointer if execution resumes
rcx = qword_1478F5E78;
rax = [rcx];                                // load the vtable
if ((*(rax + 0x40))(rcx, 0x02000000) < 0) INT3;  // negative result reaches 0x141D8E51C
tail_jump sub_145A5AE50;                      // 0x141D8E521
```

`sub_141D8E470` uses a compiler-generated initialization guard at `0x1478F5E88`: it compares the shared epoch with a thread-local epoch, calls `_Init_thread_header` when needed, calls the initializer when the guard equals `-1`, and tail-jumps to `_Init_thread_footer` after that call returns. This is not a separate factory object per thread. The five indexed call sites to the guard helper are `0x14096866A`, `0x141D4C842`, `0x142240D52`, `0x142932608`, and `0x142A8B2BF`.

A null object branches to `0x141D8E505` without testing the factory status. A non-null object reaches the status test, where nonzero also reaches the breakpoint. The `+0x40` displacement selects the ninth pointer of the vtable loaded from the factory output object. The separate global `0x1478F5E80` supplies the dispatch base for the `+0x210` call at `0x142A8B324`; it is not the factory output object.

The binary establishes the literal value `0x02000000` in `EDX` at the factory object's later dispatch. The target implementation and the meaning of the value are not established by the call site.

### 7.5 HTTP — `libHttpClient.GDK`

All 38 `libHttpClient.GDK` imports have a local jump in the 216-slot sequence (§6): four at `0x145F400D0`–`0x145F40100`, and 34 at `0x145F401F0`–`0x145F40400`. The `HCHttpCallSetTracing` thunk at `0x145F40240` has a tail-jump reference at `0x14562F8E7`. `HCHttpCallGetRequestUrl` and `HCHttpCallResponseGetPlatformNetworkErrorMessage` have tail-jump references at `0x14562FBF7` and `0x14562FC07`; their wrappers first load `[rcx+0x80]`. These facts are indexed static transfers, not evidence that the wrappers execute.

Two local construction paths prepare requests differently; neither sequence proves a complete runtime request lifecycle.

`sub_145630950`, the read-back shape:

```
HCHttpCallCreate(&temporaryHandle)                 ; 0x145630977
HCHttpCallRequestGetUrl(load(this+0x80), &arg2, &arg3) ; 0x14563099D
HCHttpCallRequestSetUrl(temporaryHandle, arg2, arg3)   ; 0x1456309B8
HCHttpCallRequestGetRetryAllowed(load(this+0x80), &retryByte) ; 0x1456309D6
```

`sub_145630F80`, the direct shape:

```
HCHttpCallCreate(this+0x80)                        ; address of the handle field, 0x14563100F
store_u32(this+0x7C, 1)                           ; after a nonnegative create result
HCHttpCallRequestSetUrl(load(this+0x80), stringA, stringB) ; local string storage selections, 0x145631047
```

The read-back path reads the existing handle from `+0x80` but writes to the temporary handle loaded from the stack at `0x1456309B4`. The direct path creates the handle in the object field. `HCHttpCallPerformAsync` at `0x14562FBDA` receives `[RDI+0x80]` and `&[RDI+0x30]`; `sub_145614C20(RDI)` is called at `0x14562FBE8` after a nonnegative result.

`HCInitialize` has one indexed call, at `0x1455F6445` in `sub_1455F6360`, with `ECX = 0`. The early status `0x89235207` at `0x1455F6439` is selected when the pointer loaded into `RDI` is non-null; it is not the return from `HCInitialize`. A negative `HCInitialize` result takes a separate return path. On a nonnegative result, `0x1455F6459` requests `0x208` bytes and `0x1455F6464` calls the `GlobalState` initializer. That initializer installs the vtable, zeros DWORDs at `+0x08` and `+0x30` and qwords at `+0x10`, `+0x18`, `+0x20`, and `+0x28`, and calls the mutex initializer with `this + 0x38`.

`HCCleanupAsync` has one indexed call, at `0x1455F92B2` inside `sub_1455F9200`. The caller passes `RSI + 0x10` after storing `RSI` and callback `sub_1455F74C0` at offsets `+0x18` and `+0x20` from `RSI`, respectively. A negative result selects `"HCCleanupAsync Failed"` and `"%hs (hr=0x%08x)"` for `HCTraceImplMessage`, using the `XSAPI` provider descriptor.

Indexed tracing calls: `HCTraceImplMessage` (5), `HCSettingsGetTraceLevel` (1), and `HCTraceSetEtwEnabled` (1). `HCHttpCallSetTracing` has an indexed tail jump; it is not an indexed direct call or an observed runtime invocation.

### 7.6 FidelityFX

Four ordinary imports bind to `amd_fidelityfx_loader_console` through local jump stubs: `ffxCreateContext` has one indexed call (`0x1428EF2CC`), `ffxQuery` three (`0x1428EF30F`, `0x1428EF625`, `0x1428F0651`), `ffxDispatch` one (`0x1428F03DB`), and `ffxDestroyContext` one (`0x1428EF512`). The import module name identifies the binding, not a second loading operation observed at runtime.

### 7.7 Video — `Bink2Target`

`Bink2Target` supplies 23 ordinary imports: `BinkOpenWithOptions`, `BinkDoFrame`, `BinkDoFrameAsyncMulti`, `BinkDoFrameAsyncWait`, `BinkRegisterFrameBuffers`, `BinkGetFrameBuffersInfo`, `BinkSetMemory`, `BinkSetOSFileCallbacks`, `BinkSetSoundSystem`, `BinkStartAsyncThread`, `BinkWaitStopAsyncThreadsMulti`, `BinkRequestStopAsyncThreadsMulti`, `BinkGetKeyFrame`, `BinkGetPlatformInfo`, `BinkGoto`, `BinkNextFrame`, `BinkPause`, `BinkSetVolume`, `BinkSetWillLoop`, `BinkShouldSkip`, `BinkWait`, `BinkFreeGlobals`, and `BinkClose`. The two indexed `BinkOpenWithOptions` calls are at `0x14442EBE6` and `0x14442F056`, through IAT slot `0x146794210`. The transfer census in §6 does not establish playback behavior.

### 7.8 Input

`GameInput` ordinal 1 is the module's sole ordinary PE import: IAT slot `0x146793F10`, local jump `0x145F3FED0`. The indexed call at `0x1459258C3` passes the address of a zero-initialized stack qword in `rcx` and tests the result for sign. This supports a create-like API with an output pointer; the import table does not supply an export name or concrete object type.

**Cached accessor and pointer replacement.** `sub_1459258A0` returns the cached pointer if the initial load from `0x149AB15E8` is non-null. Otherwise it invokes the ordinal import with a local output slot. When the output differs from the reloaded global, it calls vtable slot `+0x08` on the output if non-null, reloads the old pointer after that call, calls the old object's slot `+0x10` if non-null, then stores the new pointer. Both the equal-pointer and replacement paths converge on a call through `+0x10` on the local output at `0x145925909`, then reload the global for return. This sequence is consistent with reference management but does not establish an external type, reference counts, or thread-safe singleton construction.

**Ten indexed direct calls from nine functions:** `sub_142211010`, `sub_142211B40`, `sub_142211BE0`, `sub_142212780`, `sub_1443A0EC0`, `sub_1443A0F00`, `sub_1443A1B50`, `sub_1443A1C30` (two sites), and `sub_1459257E0`. Address clustering and indexed calls alone do not establish that any caller executes during gameplay.

**Conditional path.** The import call is skipped if the initial cached pointer is non-null. Failure to resolve the ordinal is a loader event, distinct from a negative return after binding. A negative result branches to `INT3` at `0x145925915`; if execution resumes at the next instruction, `0x145925916` jumps to the local output load at `0x1459258CC`. The binary does not establish how the breakpoint is handled at runtime.
### 7.9 Lifecycle notifications

`sub_141D10A30` calls `RegisterAppStateChangeNotification` at `0x141D10A49` with callback `sub_142217C70` and token slot `0x1471B9060`, and `RegisterAppConstrainedChangeNotification` at `0x141D10A68` with callback `sub_142217C90` and token slot `0x1471B9068`. `sub_142218290` unregisters and clears each non-null token separately, at call sites `0x1422182A0` and `0x1422182BD`.

Separately, `sub_1455F6360` makes one indexed app-state registration call at `0x1455F666C`, with callback `sub_1455F8720`, a null context, and token storage at `GlobalState + 0x200`. There is no constrained-change registration in this function. Its cleanup path in `sub_1455F6700` reads the token at `+0x200` and calls the app-state unregistration import at `0x1455F679B`. The static sites do not establish successful registration or delivered notifications.

#### 7.9.1 Crash handling — breakpad, and what `__debugbreak()` actually does

Breakpad filter registration, CRT filter registration, CRT fast-fail handling, and individual breakpoint instructions are distinct paths. Static analysis of one does not establish how another behaves at runtime.

The binary contains `google_breakpad::` symbols. In `sub_1455E86A0`, `LoadLibraryW` is called for `dbghelp.dll` and `rpcrt4.dll` at `0x1455E88E4` and `0x1455E8914`. Only a non-null library handle reaches the respective lookup for `MiniDumpWriteDump` or `UuidCreate` at `0x1455E8900` or `0x1455E8930`. At `0x1455E8A6D` this routine can register the Breakpad filter at `0x1455E8C00`; it can also register an invalid-parameter handler and a purecall handler. The install tests are at `0x1455E8A60`, `0x1455E8A7A`, and `0x1455E8A94`, using option bits 1, 2, and 4. Separately, the CRT code at `0x1456A1D3C` calls `__scrt_set_unhandled_exception_filter`, which selects the CRT filter, not `sub_1455E86A0`. The exact timing of Breakpad installation relative to title startup is not established by this call chain.

**`TopLevelExceptionFilter` begins at `0x1455E8C00`.** The code classifier at `0x1455E8C85`–`0x1455E8CA4` groups `0x80000003`, `0x80000004`, `0x40010006`, and `0x4001000A`. The separate comparison at `0x1455E8CA6` handles `0xC0000008`.

| Condition | Verified local result |
|---|---|
| `0xC0000008` and byte `[object+0x142]` nonzero | Selects `-1` at `0x1455E8CB7` |
| One of the four grouped codes and byte `[object+0x141]` zero | Bypasses local dump handling and reaches the previous-filter path at `0x1455E8D03` |
| One of the four grouped codes with byte `[object+0x141]` nonzero, or another code not handled by the `-1` case | Chooses a helper according to `[object+0x18]`: `sub_1455E94C0` at `0x1455E8CE3` or `sub_1455E93F0` at `0x1455E8CF3`. Selects `1` if the helper's `AL` is nonzero; otherwise reaches the previous-filter path. |
| Previous-filter path | Calls the non-null function pointer at `[object+0xC8]` at `0x1455E8D12` and uses its result; otherwise selects `0` |

After selecting an in-range handler object, this path temporarily restores the saved filter and handler pointers at `0x1455E8C61`, `0x1455E8C6E`, and `0x1455E8C7B`. The ordinary epilogue reinstalls the Breakpad filter at `0x1455E8D21` and restores its companion handlers. An out-of-range handler index instead branches to `0x1455E8D60`. The results `-1`, `0`, and `1` are distinct; a nonzero value alone does not imply continuation.

**Separate CRT path.** `__scrt_fastfail` queries processor feature `0x17`; a nonzero result leads to `INT 0x29` at `0x1455E9BF4`. The alternative path calls `_crt_debugger_hook(3)` at `0x1455E9BFB`, captures the context, and passes null to `SetUnhandledExceptionFilter` before calling `UnhandledExceptionFilter` at `0x1455E9CF0`. It calls the hook again at `0x1455E9D01` only if that filter returned zero and the saved `IsDebuggerPresent() == 1` test was false. This does not establish the disposition of an unrelated `INT3`.

**Dump naming and trap evidence.** In `sub_1455E9770`, the wide path format `%s\%s.dmp` is loaded at `0x1455E984A` and passed to the formatting call at `0x1455E9867`; the earlier call at `0x1455E97C5` is distinct. The format and calls do not prove a successful dump. The audio interval `0x1443AD94E`–`0x1443AEECD` contains one indexed `INT3`, at its start. `WinMain` has another indexed `INT3` at `0x145A91C21`. Raw `0xCC` bytes are not necessarily instructions, and runtime disposition was not observed.

### 7.10 Media Foundation

`MFPlat` supplies six named imports: `MFStartup`, `MFShutdown`, `MFCreateAttributes`, `MFCreateMediaType`, `MFCreateSourceResolver`, and `MFGetSystemTime`. `MFReadWrite` supplies `MFCreateSourceReaderFromMediaSource`. All seven have local import jumps (§6).

### 7.11 Networking primitives

`WINHTTP` has 15 named imports: `WinHttpOpen`, `WinHttpConnect`, `WinHttpOpenRequest`, `WinHttpSendRequest`, `WinHttpReceiveResponse`, `WinHttpQueryHeaders`, `WinHttpQueryDataAvailable`, `WinHttpReadData`, `WinHttpWriteData`, `WinHttpAddRequestHeaders`, `WinHttpSetOption`, `WinHttpSetStatusCallback`, `WinHttpSetTimeouts`, `WinHttpCrackUrl`, and `WinHttpCloseHandle`. `WS2_32` has 23 ordinal-only imports and two named imports, `getaddrinfo` and `freeaddrinfo`. These module boundaries do not establish two distinct runtime transports.

The encoded `WS2_32` ordinals are `1, 2, 3, 4, 6, 7, 9, 10, 11, 13, 16, 17, 18, 19, 20, 21, 22, 23, 52, 57, 111, 115, 151` (**DATA**). The importing image does not encode names for those slots or establish why they were linked by ordinal. An IDA alias is not proof of the export mapping in a particular DLL build.

**Three Console Live literals have no indexed direct reference to their starting addresses:** `wss://rta.consolelive.com/connect` at `0x14614F4D0`, `rta.consolelive.com.V2` at `0x14614F4F0`, and `https://sessiondirectory.consolelive.com/connections/` at `0x14614F638`. The `wss://` spelling identifies the URL scheme, not which DLL handles it. The separate URL builder in §11.3 is verified, but does not consume these three starting addresses. Their consumers and any division of network responsibilities among the imported libraries remain unverified.

### 7.12 Cryptography

`bcrypt`: `BCryptOpenAlgorithmProvider`, `BCryptGenRandom`, `BCryptCloseAlgorithmProvider`.

---

## 8. Console configuration

### 8.1 Registry tier read — `sub_1455DEB88` (**DEC**)

```
If RegOpenKeyW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\OEM", &hKey) fails, return 1.
Set Data = 0 and cbData = 4.
Save the result of RegQueryValueExW(hKey, L"ConsoleMode", NULL, NULL, &Data, &cbData).
Call RegCloseKey(hKey); its result is not tested.
If the saved query status is nonzero, return 1. Otherwise map the 32-bit Data value below; the routine did not request the registry type and does not recheck the returned byte count.
```

Mapping:

| `ConsoleMode` | Tier | Meaning |
|---|---|---|
| `0x40` | 3 | |
| `'P'` (0x50) | 4 | |
| `'X'` (0x58) | 5 | |
| `` '`' `` (0x60) | 6 | **Series S class** |
| `'d'` (0x64) | 7 | |
| `0x68` | 8 | |
| `0x10`, `0x20`, `0x21`, `0x30`, `0x31` | 2 | |
| else | 0 | |

At `0x1455DEC07`, an unsigned comparison with `0x40` separates two comparison chains. The upper branch uses individual comparisons for `0x50`, `0x58`, `0x60`, `0x64`, and `0x68`; there is no jump table in this routine.

### 8.2 Tier consumer — `sub_140075140`

```
Read the current thread's TLS block through gs:0x58 and TlsIndex.
Compare the process-wide initialization guard dword_1471B63B4 to the TLS epoch at +0x04 as signed 32-bit integers.
If the guard is greater, call _Init_thread_header on the guard.
Only if the guard is then 0xFFFFFFFF, read the tier with sub_1455DEB88,
store (tier == 6) in byte_1471B63B0, and call _Init_thread_footer.
Return the cached process-wide byte.
```

`byte_1471B63B0` is the cached `tier == 6` predicate used by the local Series S paths; the TLS value is an initialization epoch, not a per-thread tier. The three indexed direct calls to the raw tier reader are at `0x140075185`, `0x141E1CF84`, and `0x1455FEAF6`. The cached accessor at `0x140075140` has 68 indexed direct calls and separate tail jumps at `0x143EA03B0` and `0x145B93B80`. These counts do not establish runtime execution.

### 8.3 Platform identity — `sub_145B5F350`

```c
if (s == NULL || _stricmp(s, "target") == 0 ||
    _stricmp(s, "xbs") == 0 || _stricmp(s, "xbsx") == 0 ||
    _stricmp(s, "Gaming.Console.Target.x64") == 0)
    return 0x7A;
return 0x75;
```

A null pointer or a case-insensitive match against one of the four literals returns `0x7A`; a nonmatching string returns `0x75`. The sole indexed direct call is `0x145B5F314` in `sub_145B5F290`. These values do not establish a vendor platform enumeration.

### 8.4 Device class string — `sub_145C8F630`

This helper returns the address of `"ConsoleSeriesS"` (`0x146786AE1`) when the cached predicate is nonzero and `"ConsoleSeriesX"` (`0x14678640F`) otherwise. Its indexed calls are at `0x14262D4CA` and `0x143D97F1A` in `sub_14262D410` and `sub_143D97AF0`, respectively. The label is a local classification, not an independently verified hardware identity.

---

## 9. Apparent syscall byte sequences

**File and IDB evidence.** The exact PE input has 1,846 `0F 05` pairs in raw `.text`, and the active IDB has the same count in `[0x140001000, 0x145F41000)`. None begins at an indexed instruction head. Of these, 187 lie entirely inside indexed `call` instructions, 1,656 lie entirely inside other indexed instructions, and three cross indexed instruction boundaries. For example, `0x1400931EC` is inside the `mov` beginning at `0x1400931EA`. This does not establish the absence of alternate or runtime-generated instruction streams.

The other raw PE-section counts are 73 pairs in `.rdata`, 28 in `.data`, and 196 in `.pdata`, for 297 pairs outside `.text`. No other raw section contains a pair. These are byte-pattern counts, not counts of executable stubs.

| Location | Verified classification |
|---|---|
| Pair starts `0x14AE8B75E`–`0x14AE8BBCE`, inclusive | 190 pairs in file-backed `.pdata`, inside the PE exception directory; not a `.data` code run |
| `0x14AE8BA66` | Bytes `0F 05 C3` cross a field boundary in the `RUNTIME_FUNCTION` record at `0x14AE8BA64`; they do not establish an instruction followed by a return |
| `0x1470C1000`–`0x1470C15FF` | Part of the virtual `.data` extent beyond its file-backed bytes. The active IDB has neither file offsets nor loaded bytes in this interval. This does not establish runtime contents or writers. |

### 9.1 Why the file-backed cluster is metadata

The PE exception directory starts at `0x14ABCF000` and has size `0x36CBAC`: exactly 299,257 12-byte `RUNTIME_FUNCTION` entries, each consisting of begin, end, and unwind-information RVAs. In the cluster, 95 pairs begin at entry offset `+0x02` and 95 at `+0x06`. These are the upper two bytes of the begin and end RVAs. The entry at `0x14AE8BA64`, for example, is `{0x050FB710, 0x050FBCC3, 0x067A4A08}`. Its raw bytes explain the local `0F 05 C3` sequence without any syscall or return instruction.

The file evidence therefore does not support a fall-through stub chain, an encoded service-number set, a corresponding pointer table, or a host/runtime syscall contract. Runtime behavior is not determined by this byte census.

---

## 10. Telemetry

`sub_1455FDE00` (**DEC**) has one indexed direct call at `0x1455E3DCF` and builds a local dictionary with memory and Console device fields. It zeroes a 64-byte `MEMORYSTATUSEX` buffer, sets `dwLength` to `0x40`, and calls `GlobalMemoryStatusEx` at `0x1455FDEB3`. No return-status test precedes use of the buffer. The table follows the decoded key-reference order.

| Key | Source |
|---|---|
| `memory.load_percent` | `dwMemoryLoad`; key reference `0x1455FDECA` |
| `system.memory.total` | `ullTotalPhys` shifted right by 10 to whole KiB; key reference `0x1455FE02A` |
| `system.memory.free` | `ullAvailPhys` shifted right by 10 to whole KiB; key reference `0x1455FE1A8` |
| `system.memory.swap.total` | `ullTotalPageFile` shifted right by 10 to whole KiB; key reference `0x1455FE328` |
| `system.memory.swap.free` | `ullAvailPageFile` shifted right by 10 to whole KiB; key reference `0x1455FE4A8` |
| `vm.vma.size` | `ullTotalVirtual` shifted right by 10 to whole KiB; key reference `0x1455FE631` |
| `console.id` | Identifier text obtained after the `XSystemGetConsoleId` call at `0x1455FE660`, stored via the key reference at `0x1455FE6B3`, and read back at `0x1455FE7C0` to format a separate copy |
| `guid` | The derived copy is compacted to remove U+002E (`.`), then truncated or padded with U+0030 (`0`) to 32 code units. Hyphens are inserted at offsets 20, 16, 12, and 8 in descending order (`0x1455FEA00`–`0x1455FEA48`). The formatted key is referenced at `0x1455FEA60`. This is formatting, not UUID validation. |
| `console.device_type` | Tier from `sub_1455DEB88` at `0x1455FEAF6`; key reference `0x1455FEB04` |
| `console.os.version` | Analytics record field at `+0x00`; key reference `0x1455FEB2A` |
| `console.os.host_version` | Analytics record field at `+0x08`; key reference `0x1455FEC18` |
| `console.family` | Analytics record field addressed at `+0x10`; key reference `0x1455FECCA` |
| `device.model` | Analytics record field addressed at `+0x50`; key reference `0x1455FED6B` |

`XSystemGetAnalyticsInfo` is called at `0x1455FEB1A` through the local wrapper at `0x1455DEA0C`. The caller passes local output storage and copies 144 bytes from the pointer returned in `RAX`, using 32-byte loads at `+0x00`, `+0x20`, `+0x40`, and `+0x60`, and a 16-byte load at `+0x80`. The two version fields are read as qwords from the copy; the family and model helpers receive field addresses. The audited keys and identifier formatting use 16-bit code units, with an inline-storage threshold of eight code units in the observed operations. Local construction does not establish transmission.

---

## 11. Console Live layer

The provider adapter, operation object, trace sink and service endpoints are separate compatibility boundaries. Test scheduling and cleanup with isolated fixtures before testing external service behavior; see §§19.2 and 19.4.

The XGameRuntime resolver and the Console Live staging helper are distinct. The active IDB has 1,275 function starts in `[0x1455E0000, 0x145660000)` and 74 indexed direct calls to `QueryApiImpl` whose source instructions lie in that range. The direct-call count does not exclude transitive use: `sub_145613ED0` calls `XAsyncBegin`, which calls `QueryApiImpl` at `0x1455DDDE8`.

`sub_145613ED0` has seven indexed direct call sites: `0x1455EBD46`, `0x1455EC6A7`, `0x1455ED306`, `0x1455ED7CA`, `0x1455EF09C`, `0x1455EF28E`, and `0x1455F06A4`. It initially preserves its four incoming arguments in `R14`, `RSI`, `RDI`, and `RBP`, and requests a `0x28`-byte record at `0x145613EF9` with `EDX = 0`. A null result reaches the `std::bad_alloc` throw path. The current IDA slot bytes at `0x146802098` and `0x1468020A0` point to allocator and deallocator helpers that tail-jump through the ordinary `malloc` and `free` imports for a nonzero size or non-null pointer, respectively; these are not observations of the slot values at runtime.

The staging helper first zeroes `+0x00` at `0x145613F0D`, before comparing the third argument's storage address with the new record. On the non-alias path, `0x145613F15`–`0x145613F1E` moves the pointer into the record and clears the source. It stores the second argument at `+0x08`, the fourth at `+0x10`, and zero at `+0x18` and `+0x20`. At `0x145613F69`, `XAsyncBegin` receives the original first argument, the staging record, zero, the original second argument, and callback address `0x145614330`. A nonnegative return is mapped to zero; on a negative result the caller checks the `+0x20` reference, conditionally destroys and frees the object at `+0x00`, frees the record, and returns the negative result.

`sub_145614330` executes `mov r8, rdx; mov edx, ecx; xor ecx, ecx; jmp sub_145614140`. These four instructions reorder the incoming operation selector and callback payload; the selector is not the request HRESULT.

### 11.1 Completion path — `sub_145614140` (**DEC**)

The only indexed code transfer to `sub_145614140` is the jump at `0x145614337`. On that path `rcx` is zero, `edx` holds the operation selector, and `r8` points to a callback payload. The handler saves the payload in `rsi` and loads the separately allocated staging-record pointer from `[r8+0x18]` at `0x14561416E`.

**Staging-record layout** (`rbx`, loaded from callback payload `+0x18`):

| Offset | Width | Meaning |
|---|---|---|
| `+0x00` | 8 | Owned object pointer moved from storage supplied by the caller; its vtable is used by the operation arms |
| `+0x08` | 8 | Identity-name pointer used by the trace call; copied from the `rdx` argument of `sub_145613ED0` |
| `+0x10` | 8 | Fourth staging argument; operation 0 loads its low 32 bits at `0x1456142E0` for the `XAsyncSchedule` call at `0x1456142E6` |
| `+0x18` | 8 | Zeroed during staging; not the callback payload's `+0x18` link to this record |
| `+0x20` | 8 | Pointer slot zeroed during staging; when non-null on cleanup, the pointed-to object's 32-bit count at `+0x0C` is decremented atomically |

**Operation-name lookup.** The unsigned check against `0x1E` at `0x145614176` bounds the indexed loads from `0x145FBF0B0`. Indexes 0–4 point to `Begin`, `DoWork`, `GetResult`, `Cancel`, and `Cleanup` at `0x145FBF068`, `0x145FBF070`, `0x145FBF078`, `0x145FBF084`, and `0x145FBF090`, respectively; the 26 checked entries at indices 5–30 are null. Selectors above 30 take the empty-string initialization path instead of reading the table. Before dispatch, the trace call at `0x1456141F1` uses `RunAsync::XAsyncOp::%s: IdentityName=%s`, with the identity-name pointer taken from staging-record `+0x08`.

The arms:

| op | Arm | Effect |
|---|---|---|
| `0` Begin | `0x1456142E0` | `XAsyncSchedule([rsi], [rbx+0x10])`; negative result returns as-is, else 0 |
| `1`,`2`,`3` | `0x1456142B8` | If the owned object exists, invoke its vtable slot `+0x08` with `(object, op, callback_payload)` and return the low 32 bits of the result; otherwise return zero. |
| `4` cleanup path | `0x145614243` | If present, invoke the owned object's vtable slot `+0x08` with `(object, 4, callback_payload)` and save its 32-bit result; otherwise retain zero. Conditionally decrement the token count, invoke the non-null owned object's slot zero with second argument zero and pass it to the deallocation wrapper, then pass the staging record to that wrapper and return the saved result. |
| `5` | `0x14561423C` | Returns zero without invoking the operation object. |
| other unmatched operation values | `0x14561423C` | returns zero on the normal dispatch |

**The `+0x20` token and its `+0x0C` count.** Two sites decrement the token with `lock xadd [token+0x0C], -1`, and on the transition from 1 to 0 they virtual-call `[token_vt+8]`:

- `0x145614262`–`0x145614281`, on the operation-4 cleanup arm, before the shim is released.
- `0x145613F7D`–`0x145613F93`, on the `XAsyncBegin` failure path in `sub_145613ED0`, before `sub_145613720` frees the sblock.

The callback evidence establishes a reference-count decrement at `token+0x0C` and a virtual call when the previous count was one; it does not identify the public token type. Code elsewhere uses paired counters at `+0x08` and `+0x0C`, as in `sub_1455FBDC0`, but that analogy by itself does not identify this specific token or the object it manages.

`0x80004005` and `0x8000FFFF` are materialized in separate blocks at `0x1456142D9` and `0x1456142F5`; neither block has an indexed incoming reference, and neither is reached by the decoded selector chain. The normal unmatched branch zeros `eax` at `0x14561423C`. The bounds check against `0x1E` applies to the operation-name lookup, not the dispatch result.

### 11.2 Console Live method-label references

The addresses below identify implementations or logging sites carrying the method labels. They are not a PE export list.

| Method label | Containing function and literal reference where verified |
|---|---|
| `XblInitialize` | `sub_1455EA1B0` (`0x1455EA218`) |
| `XblCleanupAsync` | `sub_1455EA320` (`0x1455EA375`) |
| `XblAchievementsGetAchievementsForTitleIdAsync` | `sub_1455EBBF0` (`0x1455EBD37`) |
| `XblAchievementsUpdateAchievementForTitleIdAsync` | `sub_143DB9E20` (`0x143DB9F36`, `0x143DB9F76`) |
| `XblAchievementsUpdateAchievementAsyncInternal` | `sub_1455EC470` (`0x1455EC69D`) |
| `XblPresenceGetPresenceAsync` | `sub_1455EF190` (`0x1455EF284`) |
| `XblPresenceSetPresenceAsync` | `sub_1455EEE70` (`0x1455EF092`) |
| `XblPrivacyCheckPermissionAsync` | `sub_1455ED130` (`0x1455ED2FC`) |
| `XblPrivacyBatchCheckPermissionAsync` | `sub_1455ED410` (`0x1455ED7BB`) |
| `XblStringVerifyStringAsync` | `sub_143DAFA80` (`0x143DAFB1E`, `0x143DAFB5F`) |
| `XblStringVerifyStringsAsync` | `sub_1455F0370` (`0x1455F069A`) |
| `XblDisableAssertsForConsoleLiveThrottlingInDevSandboxes` | `sub_1456329C0` (`0x145632D5B`, literal `XblDisableAssertsForConsoleLiveThrottlingInDevSandboxes()`) |

The image also contains RTTI-style class/result names such as `.?AUXblHttpCall@@`, `.?AUXblContext@@`, `.?AUXblAchievementsResult@@`, `.?AUXblPresenceRecord@@`, and `.?AU?$Allocator@UXblHttpCall@@@services@console@@`. These literals do not assign a concrete type to the object used on every staging or trace path.

### 11.2a Callback payload, operation object, and trace sinks (**DEC**)

The callback consumes two distinct pointer levels before the provider dispatch:

```asm
0x14561416E  mov rbx, [r8+18h]  ; staging record from callback payload
0x145614172  mov r15, [rbx+8]   ; identity-name pointer from staging record
0x1456142B8  mov rcx, [rbx]     ; operation object from staging record
0x1456142C9  mov rax, [rax+8]   ; object's vtable slot, after vtable load
0x1456142CD  call [__guard_dispatch_icall_fptr]
```

Operations 1–3 pass the non-null object, selector, and original callback payload to the vtable slot at `+0x08`. Operation 4 uses the same slot when the object is non-null, then conditionally decrements the record token's count and calls the owned object's slot zero with second argument zero before passing the object to the deallocation wrapper. The trace sink is a separate observation: `sub_145614610` walks 16-byte records between `[rcx]` and `[rcx+0x08]`; it loads the threshold from the *payload* at `0x145614634`, queries `HCSettingsGetTraceLevel`, and invokes the sink's vtable slot zero with `(sink, payload)` at `0x145614657` if the resulting level is at least that threshold in an unsigned comparison. This does not establish that the sink object and the operation object have the same type or slot-zero purpose.

`sub_145614C20` is also distinct: it atomically increments the 32-bit field at `[rcx+0x08]` at `0x145614C2E`. Only on the transition from zero to one does it invoke slot `+0x08` at `0x145614C4F`, move two qwords from the returned storage into the receiving object's `+0x10` and `+0x18`, and clear the source qwords. If the previous `+0x18` pointer is non-null, the routine decrements its `+0x08` counter at `0x145614C7D`. If that counter was one, it invokes slot zero and then decrements `+0x0C` at `0x145614C98`, invoking slot `+0x08` if that counter was also one. These operations do not relocate the staging record's fields or prove a public type for the callback payload.

`sub_145614340` is a trace-object initializer with **36 indexed direct calls in 20 functions**. At `0x145615101` the caller supplies stack storage in `rcx`, a scalar in `edx`, and a pointer to local storage in `r8`. The result's `+0x38` member is passed to stream insertion at `0x145615114` and `0x145615125`. This is evidence for a trace object, not a public `XAsyncBlock` or a provider-vtable constructor. The operation-handler dispatch is a separate path in `sub_145614140`.

### 11.3 URL construction — `sub_145632510`

`"https://"` + host + `".consolelive.com"` + path, via `std::basic_stringstream`. The prefix is read from `0x14678E1F8` at `0x1456325CF` and the suffix from `0x14678D8A8` at `0x1456325F9`. Host and path are appended using their lengths. Eight indexed direct callers: `1455F0850`, `145617A10`, `145618E40`, `145623080`, `145624200`, `145626C80`, `145627660`, `14563EF20`.

### 11.4 Hosts and headers

| Item | Address | Verified form |
|---|---|---|
| `wss://rta.consolelive.com/connect` | `0x14614F4D0` | exact |
| `rta.consolelive.com.V2` | `0x14614F4F0` | exact |
| `https://sessiondirectory.consolelive.com/connections/` | `0x14614F638` | exact |
| `.consolelive.com` suffix | `0x14678D8A8` | exact, consumed by `sub_145632510` at `0x1456325F9` |
| `x-xbl-contract-version` | `0x145FC0070`, `0x145FC1290`, `0x145FC6A60`, `0x145FC6A98` | identical 22-byte key text at all four locations; this is not the value |
| `ms-xbl-%08x` | `0x146778DF1` | exact, consumed by `sub_145C8F8C0` at `0x145C8F8CF` |
| `IsXblSg` | `0x146781447` | exact (`sub_143DC3E70`, `sub_143DC4780`) |
| `XBL CONDITION` | `0x14678E070` | Exact; `sub_145637780` returns a pointer to this literal in `rax`. |

**Header writes, decoded.** At the four verified sites, the code copies 16 bytes of `x-xbl-contract-version`, a 4-byte `ersi` fragment at `+0x10`, a 2-byte `on` fragment at `+0x14`, and NUL at `+0x16`. `0x1456272BA` and `0x145627AEB` read the copy at `0x145FC0070`; `0x1456312AE` and `0x145631BD8` read the copy at `0x145FC1290`. Identical spellings also exist at `0x145FC6A60` and `0x145FC6A98`, but they are not the sources of those four loads. The guarded calls use a separately prepared value; the key copies alone prove neither the value sent on the wire nor the external target's ABI.

---

## 12. Gating summary

| Gate | Locality | Effect |
|---|---|---|
| `byte_146E04E88` | `QueryApiImpl`, `sub_1455E2A70` | A zero byte makes the resolver wrapper call the initializer; a negative initializer result returns before the external resolver call. The byte is not retested on that path. |
| `SRWLock 0x146E04E80` | `sub_1455E2A70` | serialises the handshake |
| `qword_146E04EA8` | `LoadGameRuntimeDll` | When the DLL load is attempted, mode 2 selects flags `0xA00`; other modes reaching the load select `0x800`. |
| `byte_1471B63B0` (`tier == 6`) | `sub_140075140` owns the only indexed direct read and write; the accessor has 68 indexed direct calls and two indexed jumps | Cached predicate consumed by memory configuration and other callers; initialized lazily using a per-thread epoch check. |
| `byte_14A9438F4` | `sub_142478440` | gates the post-creation analytics path, not the device-creation call |
| `XPackageIsPackagedProcess` and object byte `+0x71` | `sub_141CE6E20` | The API Boolean controls whether an unset byte prompts a package-identifier query. A separate test for byte value 1 controls monitor creation. |
| `byte_149AEA508` | `sub_145B52510` | `XMemAlloc` flags `0xF0814000` vs `0` |
| `byte_14A943957`, `byte_14A943958` | `sub_142478440` | distinct device descriptor dwords at `+0x20` and `+0x24`, respectively |

**Lazy `tier == 6` predicate.** `sub_140075140` compares the static guard `dword_1471B63B4` with the 32-bit epoch at `+0x04` in this module's TLS block. If the guard is greater in a signed comparison, it calls `_Init_thread_header(&dword_1471B63B4)`. It evaluates `sub_1455DEB88() == 6`, stores the byte, and calls `_Init_thread_footer` only if the guard is then `0xFFFFFFFF`. All normal return paths load the cached byte. The TLS access does not itself identify a call to `__dyn_tls_init`.

**Cached predicate and its consumers.**

- Every normal return path loads the cached byte at `0x140075165`. The guard controls whether the initializer writes the byte; it is not the byte itself.
- The initializer's normal publication path calls `_Init_thread_footer` after storing the predicate. A consumer that has already used a returned value is distinct from a subsequent call that reads the cached byte again.
- `sub_140075140` has **68 indexed calls and two indexed jumps** to its entry and returns a one-byte predicate, so the flag is read far more widely than the locality column suggests. It is checked, for example, from the heap-class filler `sub_141E1CED0` (`0x141E1CED4`) and from `sub_141E1CF60` (`0x141E1CFB0`); these are static call sites, not evidence of global runtime order.

The decoded accessor and the listed consumers do not establish how the title would behave under modified state.

**Separate conditions in the loader and package-monitor paths.**

- `LoadGameRuntimeDll` stores mode 2 at `0x1455E2A1C` on the qualifying probe path and branches to the load block without executing the mode-1 store at `0x1455E2A2E`. The later comparison at `0x1455E2AC2` affects the initializer flags, not the earlier `LoadLibraryExW` flags.
- In `sub_141CE6E20`, a true packaged-process result and a zero object byte at `+0x71` permit the identifier query. A nonnegative query result sets the byte to 1. Monitor creation separately requires that byte to equal 1, including when it was already 1 on entry; a nonnegative creation result sets `+0x7A` and reaches progress registration.

**Scope of the gate census.** A scan of displayed operands named `byte_`, `word_`, or `dword_` in `sub_1455E2A70`, `sub_1455DCF74`, `sub_1455DEB88`, and `sub_140075140` found nine matching instructions over four globals: `byte_146E04E88`, `byte_146E04E89`, `byte_1471B63B0`, and `dword_1471B63B4`. This is a name-filtered instruction count, not a complete inventory of conditions; it excludes other names, widths, and indirect accesses.

---

## 13. Patch authoring checklist (operational procedures not assessed)

1. **Path**: overwrite the UTF-16 string at `0x14678E9A0` and repoint `0x1467E2008`. Single slot, no code change.
2. **Load flags**: force `qword_146E04EA8 = 2` before `WinMain` to always take `0xA00`; or patch `0x1455E2A35` to `jmp 0x1455E2A43` for `0x800`.
3. **Identity**: title id at `0x1455E2C96`/`0x1455E2CCC`/`0x1455E2CF4`, build at `0x1455E2C9C`/`0x1455E2CD3`.
4. **Exports**: a stub DLL must export all six names in §4.6, and `QueryApiImpl` must write a CFG-valid object whose `+0x10` is Release and whose slots match §5.4.
5. **Debug traps**: `int 3` sites at `0x141E1CFE9`, `0x141E1D01B`, `0x141E1D04A`, `0x141E1D160`, `0x141E1D267`, `0x141E1D348`, `0x141E1D3A7`, `0x141E1D4B5`, `0x141E1D4E0`, `0x141E1D574` will halt under a debugger on any `XMemVirtualAlloc` failure.
6. **Series S shape**: patch `0x140075194` (`setz byte_1471B63B0`) or the compare at `0x14007518A`.
7. **Storage**: `0x141D8E4D0` asserts on a null factory and on a negative `+0x40` result —
8. **Shim vtables**: resolve from the derived IDL (§16), not per-stub inventively. `QueryApiImpl` must answer the single form (`recLo == recHi`), the pair form (`recHi == recLo + 0x10`, method in the adjacent record) and fold the `recLo + 0x20` gap. Every slot must be a valid CFG target for `j__guard_dispatch_icall_nop` (`0x1456A2070`) — a hole crashes instead of defaulting. Pad each table one entry past its highest dispatched slot (§16.2).
10. **Embedded shader pool**: a stub needs the whole identity block of §18.3a — the four 0x20 records, the four 12-byte name-hash tables in table order, and the fourteen-slot id array at `0x14688E0D0` in slot order. The keys are the `+0x18` dwords, not the 64-bit pairs three bytes earlier. A zero-filled key makes every asset invisible while the vtable stays valid, so the failure is silent (§18.3a).
9. **Out-fields**: `r8` is a pointer into the object, so write *at* it with the sign of the derived offset respected (§16.3); the negative offsets are chain walks into the caller's caller's slot. both `__debugbreak`, unpatched.

---

## 14. Build provenance

Six build records occur in two `.xbld` sections. The first five start at `0x14AF40000` and are spaced by `0x150` bytes; the separately mapped sixth starts at `0x14B06C000` in a section with PE virtual size `0xDC` and raw size `0x200`. All six carry `_xbld_edition_name`, `_xbld_edition_full_productbuild`, `_xbld_edition_sdktype`, `_xbld_edition_mscver`, and `_xbld_edition_build`. Only the fifth carries the additional literal `_xbld_edition_clientbldtype=GXDK,profile`, at `0x14AF40690`.

| # | Address | Edition | Product build | sdktype | build |
|---|---|---|---|---|---|
| 1 | `0x14AF40000` | GRDK, April 2025 GRDK Update 2 | 10.0.26100.4061 | 250402 | `0x65F40FDD` |
| 2 | `0x14AF40150` | GXDK, April 2025 GXDK Update 2 | 10.0.26100.4061 | 250402 | `0x65F40FDD` |
| 3 | `0x14AF402A0` | GRDK, April 2026 GRDK Update 1 | 10.0.26100.7839 | 260401 | `0x65F41E9F` |
| 4 | `0x14AF403F0` | GRDK, April 2026 GRDK Update 5 | 10.0.26100.7901 | 260405 | `0x65F41EDD` |
| 5 | `0x14AF40540` | GXDK, April 2026 GXDK Update 5 | 10.0.26100.7901 | 260405 | `0x65F41EDD` |
| 6 | `0x14B06C000` | GRDK, October 2025 GRDK | 10.0.26100.6151 | 251000 | `0x65F41807` |

The embedded `_xbld_edition_mscver` strings identify `clang.19.1.7_rsg-llvm` with `RSG-LLVM 0.0.55  38d77e1a105689927299505b962d32afb4119980` for records 1–2 and `RSG-LLVM 0.0.105  fe0093d9cc5ad9d4f845af1c49b06dda2fb8ce61` for records 3–5. Record 6 carries `_xbld_edition_mscver=GRDK,192930159.0`. These are embedded provenance strings, not proof of the compiler used for each linked object.

Records 4 and 5 identify **April 2026 GRDK/GXDK Update 5 (260405)**, build `0x65F41EDD`. The initialization wrapper loads `rdx` with `0x65F400001EDD` at `0x1455E2C7C` and `0x1455E2CAE`: the upper and lower 32-bit halves are `0x65F4` and `0x1EDD`, rather than the contiguous 32-bit build value. The relationship is a numeric correspondence; it does not establish the external argument's format or the provenance of every linked object.

---

## 15. Residual unknowns — worked

The table distinguishes observations established by decoding from remaining questions about external implementations, argument types, and runtime behavior.

| Item | Status | Resolution / what is left |
|---|---|---|
| `0x02000000` to DirectStorage slot `+0x40` | **partly resolved** | §15.1 confirms the dispatch through the factory output object; the target implementation and argument semantics remain open |
| Low-byte result of the `+0xB0` dispatch in `XStoreIsLicenseValid` | **partly resolved** | One audited caller uses nonzero to enter the loss-notification registration path. Successful registration is separately required before storing the handle. The external method contract remains open (§15.2). |
| Descriptor roles in `QueryApiImpl` | **partly resolved** | The actual record operands and dispatch displacements are decoded. Runtime interpretation, record provenance, and external names remain open (§15.4–§15.5). |
| Same-record versus distinct-record resolver calls | **observed; interpretation open** | 44 same-record and 117 distinct-record calls, including two nonadjacent pairs (§16). The external runtime's exact semantics are not established. |
| `XGameRuntimeUninitialize` reference to `qword_146E04ED8` | **indexed** | The teardown wrapper loads the slot at `0x1455DCFA5`; observed runtime invocation is not established. See §15.3. |
| `XblInitialize` exact argument type | **open** | §15.6: the original input is null-checked and forwarded to an initializer that reads its `+0x08` field; the async-block forwarding belongs to cleanup |

### 15.1 DirectStorage factory output and the separate `+0x210` dispatch

`DStorageGetFactory` receives the address of `qword_1478F5E78` as its output slot. Before calling it, the executable independently stores `&ptr_sub_140DAEFE0` in `qword_1478F5E80` at `0x141D8E4E9`. These globals supply different call sequences; their proximity does not make them the same object or vtable.

| Site | Call |
|---|---|
| `0x141D8E515` | `[[qword_1478F5E78]+0x40](qword_1478F5E78, 0x02000000)`; the first dereference obtains the output object's vtable |
| `0x142A8B324` | `[qword_1478F5E80+0x210](rsi, 0x100, 0, 0, 0)`; the dispatch base is loaded at `0x142A8B307` and the zero stack argument is written at `0x142A8B31C` |
| `sub_1428C8BE0` | If `GetFileAttributesW` does not return `0xFFFFFFFF`, it loads `qword_1478F5E78` into `rcx` and calls slot `+0x20`, with the filename in `rdx`, `unk_1462FDAC8` in `r8`, and a pointer to a stack slot in `r9`. |
| `0x1428C9CD0` | `[+0x28]` and `[+0x30]` read off its first argument |

The initialization path tail-jumps to `sub_145A5AE50` at `0x141D8E521` if execution reaches that instruction. Its continuation clears `ymmword_1478F5E40+0x18`, calls `sub_145A5AE90`, stores `&qword_1478F5E20` at `ymmword_1478F5E40+0x10`, and passes the address of that field to `sub_141B0BC20`. In `sub_142A8B060`, the branch at `0x142A8B301` compares a separate global field with `rsi`; it does not null-check `qword_1478F5E80` before the `+0x210` dispatch.

`0x02000000` has only bit 25 set, but this fact does not establish that the argument is a bitmask or device configuration word. Other subsystem constants (`0x20402000`, `0x20003000`, and `0x20004`) do not identify the semantics of this external call.

### 15.2 `XStoreIsLicenseValid` and `+0xB0`

`XStoreIsLicenseValid` (`0x1455E15DC`) passes two descriptor addresses to the local resolver. On a nonnegative resolver result it dispatches through two slots of the output object:

```
0x1455E160B  QueryApiImpl(&unk_145F41190, &unk_145F411A0, &out)
0x1455E161F  mov  rax, [rax+0B0h]
0x1455E1626  call j__guard_dispatch_icall_nop                       ; slot +0xB0; RCX = out, RDX = original input
0x1455E162B  mov  bl, al                                           ; preserve the low byte of the first result
0x1455E1635  mov  rax, [rdx+10h]                                    ; slot +0x10; guarded call at 0x1455E1639
```

The wrapper returns the preserved byte in `al`; if the resolver result is negative, it skips both dispatches and returns zero in `al`. In `sub_1429299B0`, one arm calls `XStoreAcquireLicenseForDurablesResult`; the other calls the target labeled `XGameStreamingIsTouchInputEnabled`. The paths converge on a test for a nonnegative status and a non-null output handle. Only if both hold does the caller test `XStoreIsLicenseValid`'s low byte. A nonzero byte reaches loss-notification registration at `0x142929A9B`. A nonnegative registration result stores the handle at `[r14+0x38]` and writes state `2` to `[r14+0x61]`. Otherwise, the common path writes `3 + (initial_conjunction | (status == 0x803F9006))`, yielding `3` or `4`; after registration failure, the compared status is the registration result. At `0x142929A5A`, sized `operator delete` receives the original callback argument saved in `rsi`, not the output handle.

This caller establishes that a nonzero low byte permits an attempt to register for license-loss notifications. It does not identify the external `+0xB0` contract, prove that the `+0x10` method releases an object, or show that this caller directly releases the output handle when the low byte is zero.

### 15.3 Teardown state, initializer branches, and cached loader mode

`XGameRuntimeUninitialize` (`0x1455DCF80`) acquires `SRWLock 0x146E04E80`, then dispatches through `qword_146E04ED8` only when `byte_146E04E88` is nonzero, `byte_146E04E89` is zero, and the slot is non-null. It clears both state bytes and all six slots `0x146E04EB0`–`0x146E04ED8`. For each non-null handle in `hModule`, `qword_146E04E90`, and `qword_146E04E98`, it calls `FreeLibrary` and then clears the handle slot without testing the result. It tail-jumps to `ReleaseSRWLockExclusive`.

The initializer stores constant `1` at `0x1455E2D43` and the saved low bit at `0x1455E2D4A`. Both stores are reached from the main path after a nonnegative initializer result if the Ex2 slot is non-null or the saved second argument is null. The earlier Ex2 dispatch at `0x1455E2C93` does not reach these stores.

| Arm | Static branch conditions | State publication | Flag operation | Dispatch | Failure or cleanup |
|---|---|---|---|---|---|
| Existing-initialization path | First state byte nonzero; second byte zero or saved low bit nonzero; saved second argument non-null for dispatch | None at this site | `OR RDI, 6` | Ex2 target loaded at `0x1455E2C90`; guarded call at `0x1455E2C93` | Returns the initializer status if called; selects `0x8924010A` if Ex2 is unavailable for a non-null second argument |
| Main initialization path | First state byte zero, or second byte nonzero with saved low bit zero, after the preceding checks | Conditional stores at `0x1455E2D43` and `0x1455E2D4A` | `OR RDI, 2` | Ex2 target loaded at `0x1455E2CC5`, guarded call at `0x1455E2CC8`; Ex and legacy guarded calls at `0x1455E2CE8` and `0x1455E2D00` | Negative result bypasses publication; the incompatible-options cleanup is described in §4.7 |

The saved low bit comes from the first argument. It is stored only on the state-publication path and is not permanent: teardown clears the byte, and later publication may store zero.

At `0x1455DE069`–`0x1455DE06E`, `QueryApiImpl` supplies first argument `1` and second argument `0`. The `WinMain` wrapper at `0x1455DCF74` supplies zero for both arguments. These are distinct indexed entry paths.

Neither entry site's arguments alone establish whether the conditional teardown dispatch executes.

The initializer's comparison at `0x1455E2AC2` tests the cached mode after the loader returns a nonnegative status. The equality branch at `0x1455E2ACC` sets bit 3 of `RDI`; it does not choose the argument to the already completed `LoadLibraryExW` call. The loader tests the local-file probe's status and Boolean, and its store of mode `2` reaches the load block without passing through the store of mode `1`. The decoded control flow does not support calling either mode branch dead. Actual runtime selection is not demonstrated.

### 15.4 Descriptor operands and resolver register roles

The records are a **shared pool** at `0x145F41020`–`0x145F411F0`, 30 slots of 16 bytes, not one per stub. Slot 2 alone is lea'd by 18 distinct functions (`XAsyncGetStatus`, the whole `XTaskQueue*` set, `XAsyncBegin`/`Schedule`/`Complete`/`GetResult`/`GetResultSize`/`Cancel`/`Run`, `XThreadAssertNotTimeSensitive`), slot 23 by 44 and slot 24 by 42.

The `QueryApiImpl` prologue saves the three arguments (`rcx` in `rsi`, `rdx` in `rdi`, and `r8` in `rbx`), then restores them for the external call. The roles below describe observed operands, not vendor types:

```
rcx saved in rsi: first descriptor pointer, e.g. LEA RCX, unk_145F41040
rdx saved in rdi: second descriptor pointer, e.g. MOV RDX, RCX for the same record or LEA RDX, unk_145F41080 for a distinct record
r8  saved in rbx: address of caller-provided output storage, e.g. LEA R8, [RAX+18h]
```

The duplicate form passes the same pointer twice; the distinct form normally uses adjacent records, with two exceptions listed in §16. Both forms return an object subsequently used for vtable dispatch. The registers alone do not establish the external runtime's naming or descriptor semantics. None of the 30 records matches both the version-1 nibble and the RFC variant bits under either conventional UUID byte order or Windows GUID field order. None is all zero; these tests do not rule out other identifier encodings.

`sub_1455DCC30` has no indexed direct call to `QueryApiImpl`. It obtains a value through `sub_1455FAB90` at `0x1455DCCCC`, takes the object from `[rax]` at `0x1455DCCD2`, and calls its vtable slot zero through `__guard_dispatch_icall_fptr` at `0x1455DCCE4`. The dispatch uses the object in `rcx` and copies back the saved incoming `rdx`, `r8`, and `r9` values. This path does not establish an implicit descriptor argument.

### 15.5 Unverified descriptor encoding and external names

The initializer at `0x1455E2A70` uses six literal names for `GetProcAddress`: `QueryApiImpl` (`0x14678D8B8`), `InitializeApiImpl` (`0x14678D8E0`), `InitializeApiImplEx` (`0x14678D4D8`), `InitializeApiImplEx2` (`0x14678E1A8`), `XErrorReport` (`0x14678D550`), and `UninitializeApiImpl` (`0x14678D8C8`). The indexed string list has one exact `QueryApiImpl` entry. These literals identify lookup requests, not the external DLL's complete export table or a name for each record.

The local call sites establish register operands and observed slot displacements, not that the external runtime hashes records, how they are encoded, or which vendor names correspond to them. Likewise, the initializer's observed OR masks `0x02`, `0x06`, and `0x08` and its saved second argument in `r9` on the Ex2 paths do not establish external option names. In `XLaunchNewGame`, `0x1455E2E68` and `0x1455E2E6F` load the second and first descriptor addresses for one call at `0x1455E2E76`.

**Indexed string search.** No string in the 512,617-entry `MultitouchSupport` index matched `IXGameRuntime|IGameRuntime|ITaskQueue|IXAsync|ApiImpl`. Locally the index contains five strings matching `ApiImpl`, including `QueryApiImpl`; it did not return matches for the four listed interface-name patterns. These are bounded index results, not proof that the names are absent from either input or that either input shares this descriptor pool.

**Evidence needed.** A verified matching runtime DLL, symbols with adequate coverage, or authoritative interface documentation may help identify record semantics and initializer options. A version match or symbol file alone does not guarantee that individual descriptors, flag bits, or dispatch slots have recoverable names.

### 15.6 `XblInitialize` and `XblCleanupAsync` take distinct inputs

`XblInitialize` (`sub_1455EA1B0`) and `XblCleanupAsync` (`sub_1455EA320`) each receive a pointer in `rcx`. Initialization first rejects a null input:

```
0x1455EA1D4  test rcx, rcx
0x1455EA1D7  jnz  short 0x1455EA1E3
0x1455EA1D9  mov  eax, 80070057h          ; E_INVALIDARG
0x1455EA1DE  jmp  0x1455EA2F2
```

On the non-null path, `0x1455EA1E3` calls `sub_1455F6360` with the original input, and the callee reads `[rcx+8]` at `0x1455F6398`. The exact public initialization type is not established by this trace. `0x1455EA2EB` is the second byte of `mov eax, esi`, not a call. Cleanup instead calls `sub_1455F6700` at `0x1455EA44A`. Its `XAsyncBegin` call at `0x1455F67C1` passes the saved input in `rcx`, a context pointer in `rdx`, `sub_1455F6700` in `r8`, the literal `console::services::GlobalState::CleanupAsync` in `r9`, and the callback `sub_1455F91F0` in the fifth argument slot. This establishes the cleanup input role, not the initialization input type.

`sub_1455EAFC0` writes a two-qword pair into caller-provided storage. It obtains the pair through `sub_1456144E0`, which uses the result of `sub_1455F6830` and invokes `sub_1455F6BE0` only when the first field of that intermediate result is non-null. `XblInitialize` passes the first field of the final pair to `sub_145614610` if non-null and conditionally decrements the counters associated with the second field afterward. Separately, `XblInitialize` calls `sub_145614340` on stack-local storage with scalar `5`, appends `XblInitialize` through the stream at `+0x38`, passes the trace object as the second argument to `sub_145614610`, and destroys the stream. The local trace object is distinct from both incoming pointers and does not identify the cleanup provider callback.

---

## 16. Static XGameRuntime resolver inventory

Enumerated all **161** direct `QueryApiImpl` sites in the block using decoded instructions: for each, the descriptor references in `rcx` and `rdx`, the address prepared in `r8`, and the first guarded dispatch's vtable displacement. The historical dump references are `artefacts/xgri_idl.json` and `artefacts/xgri_bands.json`; this census was independently derived from the executable database. Slot values are not unique when grouped by the first descriptor alone: `XUserDuplicateHandle` and `XUserGetGamertag` both dispatch `+0x18` with first descriptor 15 and different second descriptors.

**44 sites pass the same record twice** (`lea rcx, rec; mov rdx, rcx`), and **117 pass distinct records**. Of the latter, 115 pass the immediately adjacent record and two pass `rec23+0x20` (record 25). The two function entries are `0x1455E2658` and `0x1455E26E8`; their resolver calls are at `0x1455E2694` and `0x1455E271D`.

### 16.1 Observed dispatch arguments

The guarded target receives the returned object as its first argument; remaining register and stack arguments depend on the entry. `XAsyncBegin` saves its original `r8` in `rsi` at `0x1455DDDCC`, restores it into dispatch `r9` at `0x1455DDE0D`, and prepares additional arguments at `[rsp+0x20]` and `[rsp+0x28]` before the call at `0x1455DDE1A`. `XSpeechSynthesizerCreate` instead forwards its original input in dispatch `rdx` at `0x1455DCEC4`. The two descriptor arguments belong to the resolver call; their presence does not imply a uniform method arity or an implicit descriptor parameter at the dispatched method.

### 16.2 Call sites grouped by first descriptor

| First descriptor | Resolver call sites | Same record | Distinct records | Largest first-dispatch displacement |
|---|---|---|---|---|
| rec23 | 44 | 0 | 44 | `+0x258` |
| rec15 | 21 | 20 | 1 | `+0x110` |
| rec8 | 20 | 0 | 20 | `+0xE8` |
| rec2 | 18 | 18 | 0 | `+0xE8` |
| rec19 | 18 | 0 | 18 | `+0x138` |
| rec17 | 10 | 0 | 10 | `+0xA8` |
| rec21 | 10 | 0 | 10 | `+0x88` |
| rec10 | 5 | 0 | 5 | `+0x98` |
| rec13 | 3 | 0 | 3 | `+0x28` |
| rec7 | 3 | 3 | 0 | `+0x28` |
| rec5 | 2 | 0 | 2 | `+0x20` |
| rec28 | 2 | 0 | 2 | `+0x28` |
| rec3 | 1 | 1 | 0 | `+0x18` |
| rec0 | 1 | 0 | 1 | `+0x20` |
| rec26 | 1 | 0 | 1 | `+0x28` |
| rec12 | 1 | 1 | 0 | `+0x18` |
| rec4 | 1 | 1 | 0 | `+0x18` |

17 first-descriptor groups are observed; the largest has 44 call sites and reaches dispatch displacement `+0x258`. These maxima describe the call sites, not complete runtime vtable extents; the same first descriptor can be combined with a different second descriptor.

### 16.3 Out-field offsets

All 161 sites use `lea` to prepare `r8` with the address of caller-provided out-object storage: 67 use `rsp` directly and 94 use `rax` previously copied from `rsp`. The printed operand counts are `[rax+18h]` 42, `[rax-18h]` 27, `[rsp+38h+arg_8]` 22, `[rsp+48h+arg_18]` 18, `[rax+20h]` 14, `[rsp+38h+arg_10]` 12, `[rax+10h]` 10, `[rsp+48h+var_18]` 8, `[rsp+58h+var_18]` 4, `[rsp+38h+arg_0]` 2, `[rsp+0D8h+var_B8]` 1, and `[rax-28h]` 1. These are operand forms, not normalized frame offsets. Negative displacement from a saved stack base does not imply a write into the caller's caller.

### 16.4 Single-record and mixed descriptor groups

The five exclusively duplicate-form first-descriptor groups are records 2, 3, 4, 7, and 12. Record 2 is the largest duplicate-only group, with 18 calls and observed dispatch displacements between `+0x18` and `+0xE8`, inclusive. The index has 12 direct calls and one separate conditional tail jump (`0x145613946`) to `XTaskQueueCloseHandle`, and 58 direct calls to `XThreadAssertNotTimeSensitive`. These counts do not establish a runtime bootstrap sequence.

Record 15 has 20 duplicate calls and one distinct pair, `XUserGetGamertag` at `0x1455DE463` (records 15 and 16). Its dispatch at `0x1455DE495` goes through the same guarded call mechanism as the duplicate-form entries. Whether the runtime interprets this pair as a different interface or otherwise changes the result is not established.

### 16.5 What this does and does not give

This census establishes observed record operands, dispatch displacements, and storage forms at the call sites. It does not establish a complete interface definition, a uniform arity, runtime vtable extents, or whether any particular address is accepted by the runtime guard.

The call-site census does not establish a slot-to-export map, the runtime's interpretation of descriptor bytes, or whether the runtime hashes those records (§15.5).

---

## 17. Verification harness

The checks below record independently reproducible expectations for bytes and indexed references in this image. They are read-only checks; they do not prove behavior of absent runtime components, and they do not by themselves establish runtime reachability.

The checks distinguish counts and byte layouts from semantic labels. In particular, descriptor pairing, FFX reference counts, and shader records and arrays can be checked mechanically; identifying the purpose of `sub_145614340` also requires inspecting how its returned object is used.

### 17.1 Record pool census (§5.4, §16.1)

Expect 30 records of 16 bytes starting at `0x145F41020` through the final record start `0x145F411F0`, with exclusive end `0x145F41200`; none is all zero. Expect 44 calls with equal descriptor addresses and 117 with unequal addresses (115 adjacent and two nonadjacent). The two nonadjacent resolver calls, at `0x1455E2694` and `0x1455E271D`, use records 23 and 25. Verify out-argument operand forms separately from descriptor pairing; the first descriptor alone does not establish slot uniqueness.

A mismatch is a reason to recheck the affected §16 inventory and any tables derived from the same observations. Compare the input hash and IDA index before attributing it to a change in the binary.

### 17.2 QueryApiImpl caller count (§5.4, §15.4)

Expect 161 direct call sites from 161 functions to `0x1455DE048`, all inside `[0x1455DCA58, 0x1455E2F00)`: 143 X-prefixed functions and 18 others. `XGameRuntimeUninitialize` at `0x1455DCF80` is the only X-prefixed noncaller in the block. No direct call from `sub_1455E2A70` to `QueryApiImpl` was found.

### 17.3 The `+0x18` key, not the 64-bit pair (§18.3a)

`sub_142441A10` compares `ecx` with the dword at `0x14688E0D0` first. After a miss it sets `edx = 4` and compares the next dword. The routine compares fourteen adjacent dwords at `0x14688E0D0` through `0x14688E104`, with a 4-byte stride. Its success path uses the array start as the return-address base. The comparison chain does not identify a complete shader registry or make the preceding records part of this array.

The four 0x20-byte pointer-bearing records begin at `0x14688E050`, `0x14688E070`, `0x14688E090`, and `0x14688E0B0`. Their dwords at `record + 0x18` are `0xBE7A87CA`, `0xB2397A47`, `0x805510E4`, and `0xA34416E8`; none occurs in the 14-entry comparison chain. The record fields at `+0x10` and `+0x14` are zero in these four records. A qword at `+0x10` reads the two zero dwords, not the key.

| Location | Verified value and interpretation |
|---|---|
| `0x14688E0D0` | `0xF113745B`, array index 0 |
| `0x14688E0E8` | `0x9673C28B`, array index 6 |
| `0x14688E0F8` | `0xFDA6FB0B`, array index 10 |
| `0x14688E100` | `0xA5E257AE`, array index 12 |
| `0x14688E104` | `0xB294F113`, array index 13 |
| `0x14688E108`–`0x14688E10F` | Eight zero bytes, outside the array |
| `0x14688E118` | `0x00000001`, outside the array |
| `0x14688E11C` | Bytes `1A 56 53 5F`, little-endian dword `0x5F53561A`; the `VS_Clear_f05fef9c_Wrapped` text starts at `0x14688E11D` |
| `0x14688E124` | `0x30665F72`, bytes within that text |

Neither padding nor overlapping text constitutes an additional resolver key. An independent record interpretation for bytes after the array has not been established.

### 17.4 Slot ordering and resolver congruence (§18.3a)

The 14 dwords at `0x14688E0D0` must equal `F113745B 93B3BE31 339ED799 9BD7280C E4552DF4 17C6899A 9673C28B 191D47A0 4ACA9531 D8E6B16B FDA6FB0B 390CFE01 A5E257AE B294F113`, with the exclusive end at `0x14688E108`. No per-blob slot test can be based on the identical `PRIV` bytes at offsets 4–7.

For all 14 successful comparisons, `array[offset / 4] == comparison_value`. The offsets are `0, 4, 8, …, 0x34` in comparison order. `0x142441AD4` returns the address `array_base + offset`; on a miss the function returns null. The array order and comparison order coincide.

### 17.5 Shader chunk well-formedness (§18.3)

In the ten listed containers, verify `DXBC` magic, seven 32-bit container-relative chunk offsets aligned to 4 bytes, in-bounds nonoverlapping chunks, the chunk set `{SFI0, ISG1, OSG1, PSV0, HASH, DXIL, PRIV}`, and a 12-byte `PRIV` payload. The little-endian dword at `DXIL` payload offset `0x0C` is `0x00000106` in all ten; the program header at offset zero is `0x00010066` for the vertex shader and `0x00000066` for the pixel shaders. The full entry names occur in `PSV0` and at the end of the `FSSM` payload inflated from the zlib stream at `DXIL` payload offset `0x70`.

### 17.6 Descriptor block extents (§18.3a)

Four 0x20-byte pointer-bearing records end immediately before the array at `0x14688E0D0`. The four 12-byte-row payload tables terminate on `{0x00000000, 0xFFFFFFFFFFFFFFFF}` at `0x1461DC2C4`, `0x1461DC390`, `0x1461DC3B8`, and `0x1461DC3DC`, after 7, 16, 2, and 1 ordinary rows respectively. This check neither assumes a fifth pointer-bearing record nor treats the following array as such a record.

### 17.7 Import ordinal integrity (§7.8, §7.11)

In the ordinary PE import table, 24 64-bit lookup entries bind by ordinal: `GameInput.dll` ordinal 1 and 23 nonzero `WS2_32.dll` ordinals. The active IDA index has the same 24 nameless import rows. If the index and file counts differ, check the PE ordinal bit rather than inferring binding mode from the displayed name.

### 17.8 Debug traps (§13 item 5)

The active IDB has 12 decoded `INT3` instructions in `sub_141E1CF60` and none in `sub_141E1CED0`. The 12 sites are `0x141E1CFE9`, `0x141E1D01B`, `0x141E1D04A`, `0x141E1D160`, `0x141E1D267`, `0x141E1D348`, `0x141E1D390`, `0x141E1D3A7`, `0x141E1D3C8`, `0x141E1D4B5`, `0x141E1D4E0`, and `0x141E1D574`. The census is a static observation; it does not establish the execution or handling of any trap.

### 17.9 Bookkeeping checks

Top-level numbering is contiguous from §0 through §18, and the numbered cross-references have heading targets. Interpret segment ends as exclusive boundaries, and distinguish virtual addresses from constants such as allocation sizes before checking whether an address lies in a mapped segment. The import-slot rows in §18.1 sum to 587.

### 17.10 What the harness cannot check

The harness does not establish the behavior of exports implemented by the absent runtime, the behavior of vendor DLLs, or the title's runtime kernel-transition paths. The §9 file-backed cluster is exception metadata, not a transition path awaiting confirmation.

---

## 18. Dependency deep dive

Section 19 relates these dependency surfaces to observable compatibility tests. Shared export names or a parsed format are grounds for comparison, not proof that the observed object or resource ABI is interchangeable.

§3 inventories the 68 ordinary imported modules; §§7–7.12 describe their subsystem context. This section groups the imports and distinguishes the local call and jump forms from the behavior of external implementations.

Of the 587 ordinary import slots, 117 (19.93%) fall in the platform and media grouping defined in §18.1: 16 graphics, 19 audio, 30 video, 13 memory/storage, one `GameInput`, and 38 `libHttpClient.GDK`. The other 470 are API-set, C/C++ runtime, and other OS slots under that grouping. The resolver dispatch in §16 and the static shader ID array in §18.3a are separate mechanisms; neither is counted as an ordinary import or identifies an external implementation.

The aligned import-jump run in §6 includes local stubs for all 38 `libHttpClient.GDK` slots: four at `0x145F400D0`–`0x145F40100` and 34 at `0x145F401F0`–`0x145F40400`, listing first and last instruction starts. It also contains the `chad`, `xg_xs`, FFX, `xapu`, and `AcpHal` stubs. No entry in the run targets the seven `ConsoleBvhBuilder` slots at `0x146793F78`–`0x146793FA8` or the 23 `Bink2Target` slots; their observed IAT transfers are described in §6. The indexed `ConsoleBvhBuilder` constructor has one memory-operand call site and `Set64BitMortonCodes` has eight.

### 18.1 The dependency population

68 modules, **587** import slots (summed from the import table, not estimated). The split is stark:

| Group | Modules | Slots | Nature |
|---|---|---|---|
| Win32 `api-ms-win-crt-*` / `api-ms-win-core-*` | 43 | 280 | Imported API-set contracts |
| C/C++ runtime (`MSVCP140`, `VCRUNTIME140`, `VCRUNTIME140_1`) | 3 | 137 | DLL imports; `MSVCP140` accounts for 113 slots, including stream and string symbols |
| Other OS (`ADVAPI32`, `bcrypt`, `WINHTTP`, `WS2_32`, and four `ext-ms-win-rtcore-ntuser-*` modules) | 8 | 53 | Registry, cryptography, networking, and windowing imports; the core COM API-set is counted above |
| `libHttpClient.GDK` | 1 | 38 | Console Live HTTP stack |
| Video and media | 3 | 30 | `Bink2Target` 23, `MFPlat` 6, `MFReadWrite` 1 |
| Vendor audio | 3 | 19 | `AcpHal` 9, `chad` 5, `xapu` 5 |
| Vendor graphics | 4 | 16 | `ConsoleBvhBuilder` 7, `amd_fidelityfx_loader_console` 4, `d3d12_xs` 3, `xg_xs` 2 |
| Vendor memory/storage | 2 | 13 | `xmem` 12, `XCRDAPI` 1 |
| Input | 1 | 1 | `GameInput` ordinal 1 |

The six platform and media rows sum to **117 of 587 slots (19.93%)**; the other rows sum to **470 (80.07%)**. These are import counts, not measures of implementation complexity.

These named DLLs are ordinary PE imports. Some symbols use local `jmp [IAT]` thunks; others are called through the IAT directly. For example, `0x14247944F` calls the `ConsoleBvhBuilder` constructor through `0x146793F78` without a local thunk. The import table does not establish a DLL search path, distribution rights, or the behavior of a missing implementation.

`MFPlat` supplies six imports: `MFStartup`, `MFShutdown`, `MFCreateAttributes`, `MFCreateMediaType`, `MFCreateSourceResolver`, and `MFGetSystemTime`. `MFReadWrite` supplies `MFCreateSourceReaderFromMediaSource`. Both Media Foundation imports and Bink imports are present, but those bindings alone do not establish the runtime relationship between their processing paths.

### 18.2 Graphics

`d3d12_xs` is only 3 slots — `D3D12ConsoleCreateDevice`, `D3D12SerializeVersionedRootSignature`, `D3D12ConfigureVirtualMemoryX` — and all three are thunked (`0x145F3FD80`, `0x145F3FDB0`, `0x145F3FD60`). The three import slots do not characterize every D3D12 path, and the unrelated `QueryApiImpl` census does not establish that other D3D12 dispatches use those X-prefixed entries. Device creation is at `0x1424785B7` in `sub_142478440` (§7.1.1); `byte_14A9438F4 == 1` selects the later analytics path after the nonnegative creation result, not the creation call.

**Ray tracing.** Seven imports encode member signatures for `ConsoleBvhBuilder`; the list is not a complete class definition:

```
ConsoleBvhBuilder::ConsoleBvhBuilder(ID3D12Device11 *, bool)
ConsoleBvhBuilder::GetRaytracingAccelerationStructurePrebuildInfo(
    D3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_INPUTS const *,
    D3D12XBOX_XDXR_STREAM_DESC const *,
    D3D12_RAYTRACING_ACCELERATION_STRUCTURE_PREBUILD_INFO *)
ConsoleBvhBuilder::BuildRaytracingAccelerationStructureBatched2X(
    ID3D12GraphicsCommandList6 *, uint,
    D3D12XBOX_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_BATCHED_DESC2 const *)
ConsoleBvhBuilder::RehydrateRaytracingAccelerationStructureBatched2X(
    ID3D12GraphicsCommandList8 *, uint,
    D3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC const *, unsigned __int64 const *)
ConsoleBvhBuilder::CopyRaytracingAccelerationStructure(
    ID3D12GraphicsCommandList4 *, unsigned __int64, unsigned __int64,
    D3D12_RAYTRACING_ACCELERATION_STRUCTURE_COPY_MODE)
ConsoleBvhBuilder::Set64BitMortonCodes(bool)
ConsoleBvhBuilder::~ConsoleBvhBuilder(void)
```

The mangled imports encode `ID3D12Device11` at construction, `ID3D12GraphicsCommandList6` for batched build, and `ID3D12GraphicsCommandList8` for rehydrate. The rehydrate signature includes pointers to `D3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC` and `const unsigned __int64`; the prebuild query signature includes `D3D12XBOX_XDXR_STREAM_DESC`. These are interface names and parameter types encoded in the imports. They do not independently establish the vendor implementation, serialization format, or runtime source of geometry. The seven imported slots have 27 indexed calls associated with the IAT after deduplication: 25 use a memory operand, and two use an IAT-loaded register (see §6). The one indexed constructor call is `0x14247944F` in `sub_142478440`, within the device-creation function; this does not establish a runtime construction count.

**Texture compute.** `xg_xs` supplies two slots. The index contains four calls to `XGCreateTextureComputer` (in `sub_1403441F0`, `sub_140979C40`, `sub_1416F7100`, and `sub_145121980`) and two to `XGSuggestSwizzleMode` (at `0x140C4B3CE` and `0x144ECCCA2`). In `sub_1403441F0`, bit `0x10` of the input byte at `+0x0C` gates descriptor preparation and the call at `0x140344235`. The subsequent `+0x50` dispatch prepares four register arguments, including the object, and three stack arguments. A second dispatch uses `+0x08`; its external purpose is unverified. The routine zeroes the 32-byte output, stores two byte values at `+0x18` and `+0x19`, and on the qualifying path stores a word total and two derived words at `+0x1A`, `+0x1C`, and `+0x1E`. A loop packs a 16-bit field plus values shifted by 16 and 24 bits into 32-bit entries. The field meanings and external method contract are not established by these stores.

**FFX** is `amd_fidelityfx_loader_console` — `ffxCreateContext`, `ffxQuery`, `ffxDispatch`, `ffxDestroyContext`, thunked at `0x145F3FF90`–`0x145F3FFC0`, six indexed call sites in five functions (`sub_1428EF1D0` twice, `sub_1428EF470`, `sub_1428EF560`, `sub_1428EF700`, and `sub_1428F0610`). The four stubs are local PE import jumps; their presence does not establish an exhaustive effect inventory or the absence of effect-specific code.

The local `D3D12SerializeVersionedRootSignature` jump stub has two indexed direct calls, at `0x14247FC80` in `sub_14247FC40` and `0x1455AC80A` in `sub_1455AC630`, with none indexed from `sub_142478440`. The first caller constructs a local root-signature descriptor; the second decodes input data into a descriptor before serialization. These observations do not establish first-PSO timing or rule out pre-serialized root signatures elsewhere.

### 18.3 Embedded shaders — an exact inventory

The ten listed shader containers are in the PE `.data` section, spanning `0x14688E13C` to exclusive end `0x1468915C2`, with individual sizes `0x39C`–`0x3E0`. Each has `DXBC` magic and chunks `SFI0 ISG1 OSG1 PSV0 HASH DXIL PRIV`. In each `DXIL` payload, `XBCH` is at `+0x58` and a zlib stream at `+0x70` inflates to bytes beginning with `FSSM` and ending with the full entry name. All ten names contain the same `_f05fef9c` suffix component; its provenance is not established.

| # | Address | Entry point | Stage | Out |
|---|---|---|---|---|
| 0 | `0x14688E13C` | `VS_Clear_f05fef9c_Wrapped` | VS (`SV_VertexID` → `SV_Position`+`TEXCOORD`) | n/a |
| 1 | `0x14688E608` | `PS_ClearInt32_f05fef9c_Wrapped` | PS | `SV_Target` s32 |
| 2 | `0x14688EA6F` | `PS_ClearUint32_f05fef9c_Wrapped` | PS | `SV_Target` u32 |
| 3 | `0x14688EED6` | `PS_ClearUint64_f05fef9c_Wrapped` | PS | `SV_Target` u32 |
| 4 | `0x14688F346` | `PS_Clear16Unorm_f05fef9c_Wrapped` | PS | `SV_Target` f32 |
| 5 | `0x14688F7DE` | `PS_Clear16Snorm_f05fef9c_Wrapped` | PS | `SV_Target` f32 |
| 6 | `0x14688FC6F` | `PS_Clear_f05fef9c_Wrapped` | PS | `SV_Target` f32 |
| 7 | `0x146890935` | `PS_ClearF32_f05fef9c_Wrapped` | PS | `SV_Target` f32 |
| 8 | `0x146890D91` | `PS_ClearF64_f05fef9c_Wrapped` | PS | `SV_Target` f32 |
| 9 | `0x1468911F6` | `PS_ClearF128_f05fef9c_Wrapped` | PS | `SV_Target` f32 |

The entry names identify a clear-shader family; the `ISG1` and `OSG1` signature chunks identify the vertex semantics and the signed, unsigned, or floating-point `SV_Target` components listed above. The signatures and names do not establish triangle coverage, the precise pixel values written, the reason for each variant, runtime shader selection, or a connection to the ray-tracing types in §18.2.

All ten have `SFI0` word 0 equal to zero. The `DXIL` payload dword at `+0x0C` is `0x00000106`; the program-header dword at `+0x00` is `0x00010066` for the vertex shader and `0x00000066` for each pixel shader. The 12-byte `PRIV` is `DC E2 01 00 00 00 01 00 32 00 00 00` for shader 0 and `DC E2 01 01 00 00 01 00 32 00 00 00` for shaders 1–9. Only byte `+0x03` differs. The entry-point names occur both directly in `PSV0` and at the end of the inflated `FSSM` data.

**Reachability remains open.** The 14-entry array at `0x14688E0D0` and the ten DXBC containers are independently established. The resolver returns an address within the ID array, not an address within a DXBC container. Identical `PRIV` bytes at offsets 4–7 rule out the proposed slot-byte proof. Neither physical order nor absence of a direct cross-reference establishes the ID-to-blob mapping or runtime use.
### 18.3a Shader and asset identity — the `0x14688E050` descriptor block

The nearby metadata contains four pointer-bearing records and a separate lookup array. The array's proximity to the DXBC data does not establish which shader, if any, a given ID selects.

**The descriptor block.** Four 0x20-byte pointer-bearing records start at `0x14688E050`, `0x14688E070`, `0x14688E090`, and `0x14688E0B0`. A distinct 14-dword ID array follows at `0x14688E0D0` and ends at `0x14688E108`, exclusive. Addresses `0x14688E0E0` and `0x14688E100` are inside that array and are not independently established array heads. After eight zero bytes, metadata at `0x14688E110` precedes the `VS_Clear_f05fef9c_Wrapped` text at `0x14688E11D` and the first DXBC container at `0x14688E13C`.

At offsets `+0x00`, `+0x08`, `+0x10`, `+0x14`, `+0x18`, and `+0x1C`, the four records contain an 8-byte payload pointer, an 8-byte zero, two 4-byte zeros, a 4-byte key candidate, and a 4-byte selector. The key dwords are `0xBE7A87CA`, `0xB2397A47`, `0x805510E4`, and `0xA34416E8`; the selectors are `0x90007`, `0x90010`, `0x90002`, and `0x90001`. Respectively, the payloads at `0x1461DC270`, `0x1461DC2D0`, `0x1461DC3A0`, and `0x1461DC3D0` contain 7, 16, 2, and 1 ordinary 12-byte rows, each a 32-bit value followed by a 64-bit ordinal, and terminate with `{0x00000000, 0xFFFFFFFFFFFFFFFF}`. None of the four record pointers targets a DXBC blob. Assigning the selectors to specific pixel formats requires additional evidence.

Viewing the ID array as qwords yields `0x93B3BE31F113745B` at `0x14688E0D0` and `0x17C6899AE4552DF4` at `0x14688E0E0`. Each combines two adjacent dwords, at indices 0–1 and 4–5 respectively; that does not establish an overlay record.

**Registration.** Four thunks at `0x145CA95F0`, `0x145CA9600`, `0x145CA9610`, and `0x145CA9620` load the four descriptor heads in `rcx` and tail-jump to `loc_1406D14D0`. At `0x1423F8E58`–`0x1423F8EB9`, straight-line initialization puts the four code pointers in `qword_1475A4588`, `qword_1475A4598`, `qword_1475A45A8`, and `qword_1475A45B8`, respectively, and stores `&qword_1475A45B8` in `qword_14ABCE390`. The independent consumer `sub_142441A10` references the separate ID array directly.

**The resolver.** `sub_142441A10(int id)` is a 14-way if-chain over the id array and returns `array + 4*slot`, `0` on miss. The switch's enumeration order is slot order: `0xF113745B`→`0`, `0x93B3BE31`→`4`, `0x339ED799`→`8`, `0x9BD7280C`→`0xC`, `0xE4552DF4`→`0x10`, `0x17C6899A`→`0x14`, `0x9673C28B`→`0x18`, `0x191D47A0`→`0x1C`, `0x4ACA9531`→`0x20`, `0xD8E6B16B`→`0x24`, `0xFDA6FB0B`→`0x28`, `0x390CFE01`→`0x2C`, `0xA5E257AE`→`0x30`, `0xB294F113`→`0x34`.

The on-disk array at `0x14688E0D0` is `F113745B 93B3BE31 339ED799 9BD7280C E4552DF4 17C6899A 9673C28B 191D47A0 4ACA9531 D8E6B16B FDA6FB0B 390CFE01 A5E257AE B294F113`. Comparison order is identical to ascending array order.

**A per-asset index is not encoded at the proposed position.** In every observed `PRIV` chunk, bytes `+0x04` through `+0x07` are `00 00 01 00`. The first dword is `0x0001E2DC` in the vertex shader and `0x0101E2DC` in all nine pixel shaders; the last dword is `0x00000032` in all ten. These bytes provide no one-to-one mapping to the fourteen array indices.

Indices 10–13 hold `0xFDA6FB0B`, `0x390CFE01`, `0xA5E257AE`, and `0xB294F113`. Their asset class, association with a container, and runtime construction or streaming behavior are not established. The `_f05fef9c` suffix belongs to the observed entry names, not to the numeric IDs.

**Separate registration and membership paths.** At `0x1406D14D0`, the adapter moves the incoming record pointer from `rcx` to `rdx`, loads `qword_14ABCD240` into `rcx`, and jumps to `sub_14110B880`. That routine reads the record's `+0x18` dword, applies the MurmurHash3 `fmix32` sequence (right shifts 16, 13, 16 and multipliers `0x85EBCA6B` and `0xC2B2AE35`), and probes 16-byte buckets. The key is at bucket `+0x00` and the record pointer at `+0x08`; the code grows the table at the integer threshold `75 * capacity / 100` when inserting into an empty bucket. Separately, `sub_142441950`, for selector `0x0C` and a non-null descriptor, calls `sub_142441A10` with the dword at descriptor `+0x04` and appends one byte: `1` on a hit and `0` on a miss. This does not connect the static ID array to the registration table.

**Verified `+0x18` fields.** The four key candidates at `0x14688E068`, `0x14688E088`, `0x14688E0A8`, and `0x14688E0C8` are `0xBE7A87CA`, `0xB2397A47`, `0x805510E4`, and `0xA34416E8`. The unrelated dword `0xFDA6FB0B` at `0x14688E0F8` is array element 10; `0x00000001` at `0x14688E118` lies outside the array. A qword read at `+0x10` reads zeros in each of the four pointer-bearing records.

The dword at `0x14688E11C` is `0x5F53561A` (bytes `1A 56 53 5F`); the dword at `0x14688E124` is `0x30665F72`. Both readings overlap the entry-name text and neither is in the comparison chain. `0xF113745B` is the first array entry at `0x14688E0D0`, not a text overlay or the last array entry. No additional tail records are established by these coincidences.

**The array is fourteen entries ending at `0x14688E108`**, then eight zero bytes, then dwords `0x01066853`, `0x00040000`, and `0x00000001` at `0x14688E110`–`0x14688E118`. Byte `0x1A` at `0x14688E11C` precedes the NUL-terminated `VS_Clear_f05fef9c_Wrapped` text at `0x14688E11D`. The last resolver comparison reads `0x14688E104` with `edx = 0x34`; the later bytes are not examined by the chain.

**Separate pooled object.** The second pointer at `0x14659D4C0` is `sub_1455C8F70`, which returns `dword_149AB147C`. The PE does not contain file-backed bytes at that global, and the observed reads do not establish its runtime value or equality to any registration record's `+0x18` field. `sub_1420A9BF0` uses the global as a lookup key and, on its allocation path, obtains a pool entry through `qword_14999E558`, using the stride at pool `+0x08`. It installs the vtable, clears the range `[+0x08,+0x30)`, and calls `sub_145290D80`. The cleanup path at `sub_1406D15C0` includes a pool counter decrement, an atomic update involving masks `0x1FFFF` and `0xFFFE0000`, and separate sized-delete calls. These observations do not identify the pooled object with the four static registration records.


**Resolver semantics, corrected twice over.** `sub_142441A10` compares against the array *values* but returns `array + offset`, and that offset is a **byte** offset, so the true slot is `offset / 4`. The chain is exactly congruent with the array: every comparison value sits at its own returned index. Corrected pairs in chain order — `0xF113745B`→offset `0` (index 0), `0x93B3BE31`→`0x4` (1), `0x339ED799`→`0x8` (2), `0x9BD7280C`→`0xC` (3), `0xE4552DF4`→`0x10` (4), `0x17C6899A`→`0x14` (5), `0x9673C28B`→`0x18` (6), `0x191D47A0`→`0x1C` (7), `0x4ACA9531`→`0x20` (8), `0xD8E6B16B`→`0x24` (9), `0xFDA6FB0B`→`0x28` (10), `0x390CFE01`→`0x2C` (11), `0xA5E257AE`→`0x30` (12), `0xB294F113`→`0x34` (13). The slot is recoverable from a returned pointer as `(ptr - 0x14688E0D0) / 4`, and no equality to `dword_149AB147C` follows from the resolver.

**The four `+0x18` values are outside this resolver's key set.** None of `0xBE7A87CA`, `0xB2397A47`, `0x805510E4`, or `0xA34416E8` occurs in the fourteen compared dwords. Whether another consumer resolves those values or they are inert in this build remains open.
**Record layout cross-check.** The four `+0x18` dwords can be displayed as low and high 16-bit halves, but their independent meaning is not established. The 32-bit fields at `+0x10` and `+0x14` are zero; they are not those halves.

**Boundary of the static result.** The recorded bytes, registration references, payload row form, and resolver comparisons establish distinct structures. They do not establish any runtime failure mode for missing keys, any ID-to-DXBC map, or a substitutable runtime contract.

### 18.4 Audio

The audio imports span `chad`, `xapu`, and `AcpHal`. Their names indicate DSP, command submission, heap, and hardware interfaces. The selected indexed transfer sites below distinguish calls from tail jumps:

| Layer | Import | Indexed sites |
|---|---|---|
| chad | `XDspActivate` | Call at `0x1411D475D` in `sub_1411D4750` |
| chad | `XDspSubmitCommand` | Call at `0x144E5B20D` in `sub_144E5B200`; the wrapper swaps the first two register arguments and sets `al` if the 32-bit result equals zero |
| chad | `XDspConnectWithMaximumStreamLimit` / `XDspDeactivate` / `XDspDisconnect` | Call at `0x145B5262E`; tail jumps at `0x141166020` and `0x1443AEA00`, respectively |
| xapu | `XApuEnqueueCommand` | Four calls: `0x1400483D5`, `0x144EE9978`, `0x144F2092D`, `0x144F20BB8` |
| AcpHal | `ApuCreateHeap` / `AcpHalCreate` | Calls at `0x1443AD933` and `0x1443AED98`, respectively |

`AcpHal` has nine ordinary import slots: `ApuCreateHeap`, `ApuAlloc`, `ApuFree`, `ApuMapVirtualAddress`, `ApuMapApuAddress`, `ApuIsVirtualAddressValid`, `AcpHalCreate`, `AcpHalAllocateShapeContexts`, and `AcpHalReleaseShapeContexts`. The names do not identify a particular HRTF or object-audio accounting contract.

`sub_1443AD8B0` passes the literal `Fake Audio Mixer` at `0x14677D76C` to the initialization call at `0x1443AD8D0` and stores the allocated pointer at `qword_149AEA280`. It obtains two semaphore handles via `sub_141662430(0)` before calling `CoInitializeEx`. At `0x1443AD933` it passes the low 32 bits of `sub_1425A8750()` shifted left by 20 in `ecx` and `0x226E00` in `edx`; the latter is numerically 2,256,384, and the call alone does not establish its units. The input byte at `+0x3DD78` selects between a new `0x4D0`-byte ring object and reuse of the pointer at `+0x3DD70`. The new-object arm clears the byte at `+0x4C8`; `sub_145B52510` also clears that byte on entry. The conditional worker call passes `sub_145B94C00`, the input object, `0x8000`, `0xF`, `0xFFFFFFFF`, `0xF235B049`, and zero to `sub_141AD0EF0`; see §7.3 for the local gates.

A negative heap status or a zero low-byte result from either of the next two helpers reaches `INT3` at `0x1443AD94E`. The later ring call reaches the same trap on zero when that call is made. The decoded fall-through after `INT3` returns zero; the instructions do not establish how a running process handles the trap or whether the program can proceed without audio.

### 18.5 Video

`Bink2Target` has 42 indexed call sites across 18 containing functions: 33 calls with a memory operand and nine through registers loaded from the IAT. There is also a separate memory-operand tail jump at `0x14442FCF8`. The function at `0x1402EF0E0` contains 11 of the calls. The counts describe indexed transfers, not runtime dominance or execution frequency.

The 23 imported names cover open and cleanup (`BinkOpenWithOptions`, `BinkClose`, `BinkFreeGlobals`), frame control (`BinkDoFrame`, `BinkNextFrame`, `BinkGoto`, `BinkGetKeyFrame`), asynchronous work (`BinkDoFrameAsyncMulti`, `BinkDoFrameAsyncWait`, `BinkStartAsyncThread`, `BinkWaitStopAsyncThreadsMulti`, `BinkRequestStopAsyncThreadsMulti`), callback registration (`BinkSetMemory`, `BinkSetOSFileCallbacks`), playback and sound (`BinkSetVolume`, `BinkSetWillLoop`, `BinkPause`, `BinkShouldSkip`, `BinkWait`, `BinkSetSoundSystem`), frame buffers (`BinkRegisterFrameBuffers`, `BinkGetFrameBuffersInfo`), and platform information (`BinkGetPlatformInfo`). The names alone do not establish who owns the frame buffers.

`BinkSetMemory` and `BinkSetOSFileCallbacks` are observed import interfaces for supplying callbacks. Their presence does not establish that the external library never allocates or opens files by other means, or where a particular runtime failure would occur.

The Media Foundation bindings include `MFStartup`, `MFCreateAttributes`, `MFCreateSourceResolver`, `MFCreateSourceReaderFromMediaSource`, `MFCreateMediaType`, `MFShutdown`, and `MFGetSystemTime`. In `sub_1433A4C80`, the source-resolver call at `0x1433A4D25` precedes the source-reader call at `0x1433A4D8F` in address order. The binding set does not identify which assets use Media Foundation or whether its inputs are disjoint from Bink's.

### 18.6 Remaining vendor edges

`xmem` supplies twelve imports: `XMemAlloc`, `XMemAllocDefault`, `XMemFree`, `XMemFreeDefault`, `XMemAllocatePhysicalPages`, `XMemFreePhysicalPages`, `XMemMapPhysicalPages`, `XMemMapPhysicalPagesScatter`, `XMemTransferMemory`, `XMemVirtualAlloc`, `XMemGetWorkingSetStatistics`, and `XMemIsToolsMemAvailable`. The working-set statistics stub has three indexed direct calls. The import set does not establish that every allocation uses `xmem` or how runtime memory pressure is handled.

`XCRDAPI` supplies the named `DStorageGetFactory` import (§15.1); `GameInput` supplies one ordinal binding (ordinal 1 at `0x146793F10`). The three `bcrypt` imports are `BCryptOpenAlgorithmProvider`, `BCryptGenRandom`, and `BCryptCloseAlgorithmProvider`; their indexed calls are in one routine with status checks before proceeding. `WS2_32`, `WINHTTP`, and `libHttpClient.GDK` are separate import modules. §7.5 describes the local HTTP transfers; the imports do not establish a mandatory three-layer runtime path.

### 18.7 Evidence limits by dependency group

| Group | Static observation and its limit |
|---|---|
| 43 API-set modules | The ordinary table identifies the requested contract names, not their deployment or runtime host mappings. |
| `d3d12_xs`, `xg_xs`, `ConsoleBvhBuilder`, FidelityFX | The first, second, and fourth groups have local jump stubs; the audited `ConsoleBvhBuilder` calls use its IAT slots. Imported signatures do not establish complete vendor contracts. |
| `AcpHal`, `xapu`, `chad` | The audio initializer checks local status values and can reach the trap described in §18.4. Actual trap handling was not observed. |
| `Bink2Target` | The import list and indexed callback-registration sites identify local dependencies. The external library's behavior on open failure was not established here. |
| `xmem` | Static call sites identify uses of virtual-memory and physical-page interfaces, not all allocation behavior. |
| `GameInput`, `XCRDAPI`, `bcrypt` | The first two contribute one ordinary import slot each; `bcrypt` contributes three. Slot and call-site counts do not establish whether any return value is sufficient for execution to continue. |

---

## 19. Wine compatibility interface inventory

### 19.1 Binding and coverage

Use three separate inventories: ordinary PE bindings (§3), local import jumps and their consumers (§6), and runtime-resolved exports and descriptor dispatch (§§4–5 and 16). A binding can be required to load the image even if no executed call has been observed. An IDA code reference, a memory-operand reference, and an observed runtime call are different evidence. The indexed direct IAT-reference count alone misses consumers behind local jumps and register-loaded calls.

The all-module census covers 68 named module groups and 587 ordinary slots. The 24 ordinal bindings are 23 in `WS2_32` and ordinal 1 in `GameInput`. The IAT slot at `0x146793F10` has a data-read reference from thunk `0x145F3FED0`; the thunk has one indexed direct caller at `0x1459258C3`. `XCRDAPI!DStorageGetFactory` has the analogous path from `0x141D8E4F0` through `0x145F3FF80` to `0x146793FB8`. Do not use a lack of code-type references to either IAT slot as evidence of non-use. `__XMemAllocationHooks__` is a data export at `0x146844380`, not another imported function. Preserve its distinction from the TLS callback entries and process entry shown in IDA's entry list.

The 216-slot aligned jump run covers all ordinary bindings of `libHttpClient.GDK` (38), `xmem` (12), `AcpHal` (9), `chad` (5), `xapu` (5), FidelityFX (4), `d3d12_xs` (3), `xg_xs` (2), `GameInput` (1), and `XCRDAPI` (1). It also covers `MFPlat` (6) and `MFReadWrite` (1). Neither `Bink2Target` (23) nor `ConsoleBvhBuilder` (7) appears in this run; their IAT consumers must be counted separately. The full import list additionally contains four `psm-appnotify` slots across two API-set versions, which cannot be classified as disposable merely because the names resemble desktop contracts.

The `GetProcAddress` slot at `0x146793530` has 12 distinct indexed source addresses in five functions after deduplicating code and data references to the same instruction. Six are the runtime export lookups in `0x1455E2A70`: `QueryApiImpl`, `InitializeApiImpl`, `InitializeApiImplEx`, `InitializeApiImplEx2`, `XErrorReport`, and `UninitializeApiImpl`. The remainder are `SleepConditionVariableCS` and `WakeAllConditionVariable` at `0x1455DD3A4` and `0x1455DD3B7`, `GetPackagesByPackageFamily` at `0x1455E27AC`, `RegGetValueW` at `0x1455E27F8`, and `MiniDumpWriteDump` and `UuidCreate` in `0x1455E86A0`. These six desktop lookups are compatibility dependencies to check separately; this bounded census does not exclude resolution mechanisms that do not reference that slot.

### 19.2 Title-facing interface matrix

The classifications below describe candidate boundaries, not a claim that a particular Wine build provides them. Microsoft x64 calling convention is the working ABI for decoded call sites; structure names, ownership contracts, and thread guarantees are only assigned where independently supported. Verify desktop export presence, ordinal where applicable, forwarder/API-set mapping, implementation status, and semantics in the exact Wine distribution used for tests. The source comparison in §19.5 uses upstream Wine 10.0 as a reference baseline, not as the selected deployment build.

| Surface and binding | Observed caller contract and evidence | Compatibility disposition and missing evidence |
|---|---|---|
| XGameRuntime loader and initializer; named dynamic exports | The loader makes distinct use of filename-probe status and Boolean. The decoded flag values at `0x1455E2A3B` and `0x1455E2A43` are `0xA00` and `0x800`; the module is stored at `0x1455E2A58`. Init uses an exclusive lock and separate export slots; Ex2 has two distinct paths and the early path bypasses the main state-byte stores (§4). | Verify Wine module search and API-set behavior with controlled test modules. Exports alone do not establish initialization compatibility. External initializer argument types and any version guarantees remain unknown. |
| Resolver and guarded methods; descriptor dispatch | `0x1455DE048` preserves and forwards incoming RCX, RDX, and R8. It calls the initializer with first argument 1 and null second argument if the initialized byte is zero; negative status returns before dispatch. The external status `0x80040154` is translated to `0x89240107`, with a diagnostic call only when its slot is non-null (`0x1455DE08E–0x1455DE0B4`). There are 161 indexed direct calls, with 44 same-record pairs, 115 adjacent pairs, and two nonadjacent pairs. | Record the two descriptors, output location, primary slot, subsequent slot and argument origins for each wrapper. Do not infer a global method prototype or a unique interface layout from record adjacency or slot number. In particular, `XAsyncBegin` uses caller arguments and stack positions that contradict a uniform implicit descriptor argument (§16). |
| Async provider and operation object; resolver-dependent XAsync wrappers | `0x145613ED0` allocates a 40-byte record and transfers the object from caller-provided storage on the non-alias path. `XAsyncBegin` receives the original async-block pointer, record, zero, identity and provider adapter. The adapter and selector chain at `0x145614330` and `0x145614140` are separate from trace sinks. Selector 0 preserves negative schedule status and otherwise returns zero; selectors 1–3 and 4 can return the operation object's `+0x08` result, with selector 4 also performing cleanup (§11). | Requires compatible scheduling, lifetime and error semantics, not just a callable export. Queue selection, inline completion, callback thread, cancellation ordering and external object methods require independent evidence. Validate failure and cleanup separately from success. |
| Lifecycle; app-notification API sets | Registration calls at `0x141D10A49` and `0x141D10A68` use distinct token slots. On nonzero status each clears its own slot; first failure does not suppress the second. Console Live uses a different token at `GlobalState + 0x200` (§§7 and 11). | Map state notification semantics and lifecycle, not just the names. Verify callback signature, token width, transitions and post-unregistration behavior on the selected host implementation. |
| `GameInput` ordinal 1 | At `0x1459258C3` the title passes the address of local output storage and tests the returned 32-bit status. It subsequently calls object slots `+0x08` and `+0x10` on the decoded paths in `0x1459258A0`. | Candidate for desktop input translation only after verifying ordinal, object layout and slot semantics. Do not infer interface identity or ownership solely from COM-like slot offsets. |
| `xmem`, graphics virtual-memory configuration, resource layout | `0x141E1CF60` prepares 16 or 24 GiB and configuration DWORD 3 or 4. Four cases publish an allocation base and size before a distinct class pointer; the default path publishes without allocating. The exported allocation hooks, mapped physical pages, and graphics reservations are separate surfaces (§§7 and 18). | Host virtual memory may supply reservations, but physical-page mappings, alignment, resource aliasing, and any GPU-visible layout require separate fidelity tests. Do not equate reserved address space with committed memory. |
| `d3d12_xs`, `xg_xs`, `ConsoleBvhBuilder`, FidelityFX | The root-signature entry shares a desktop spelling, but console device creation and configuration are distinct bindings. At `0x140344283` the texture-computer object supplies slot `+0x50`, with additional stack arguments; the subsequent `+0x08` call is separate. Shader lookup in `0x142441A10` returns an ID-array address, not a container pointer (§18). | Graphics translation candidate; verify observable output, resource layout, format/swizzle semantics, synchronization and error handling. A desktop export name or a parsed shader container is not proof of bindability or format compatibility. |
| `XCRDAPI` storage factory | The factory path at `0x141D8E4D0` traps on null output or nonzero status. The output object supplies the `+0x40` dispatch at `0x141D8E515`; `0x142A8B324` calls `+0x210` through a different global (§7.4). | File I/O alone does not replicate the consumer-visible object ABI. Verify creation, request ordering, completion, failure, and lifetime independently for the two objects. |
| `AcpHal`, `chad`, `xapu`, and title audio | A null ring object skips the helper; a called helper returning zero reaches the shared breakpoint in `0x1443AD8B0`. HAL, DSP, and APU bindings cover distinct responsibilities; apparent fallback labels do not establish a usable host audio path (§18.4). | Requires explicit command, buffer and completion semantics. Validate queue state and timing with controlled data before testing playback. |
| `Bink2Target`, and desktop media imports | The title has direct and register-indirect Bink consumers and registers file, memory and sound callbacks (§18.5). The Target peer exports `BinkOpenWithOptions` at peer address `0x180004710` and `BinkGetPlatformInfo` at `0x1800035E0`; peer `BinkDoFrame` is ordinal 8, whereas that name is ordinal 7 in the Console One peer. | Vendor/media dependency. Shared names do not prove identical callbacks, layouts, or semantics; the ordinal difference alone does not preclude named binding. Verify peer identity and actual vendor contracts before treating either image as applicable. Media Foundation is separately bound and not shown to be a Bink substitute. |
| Console identity, telemetry, and exception handling | `0x1455DEB88` returns raw tier 1 on registry open or query failure. `0x140075140` caches a comparison with six under a shared guard and per-thread epoch. `0x1455FDE00` copies 144 bytes from the analytics pointer and builds local fields, which does not establish transmission. Breakpad and CRT exception paths remain distinct (§§7–10). | Prefer documented host API equivalents where behavior matches; tier/analytics structure and compatibility of callback and exception behavior remain evidence-dependent. No runtime breakpoint disposition is assumed. |
| Users, store, services and HTTP | The license callback at `0x1429299B0` requires nonnegative acquisition status and a non-null handle before checking validity; it saves the handle only after nonnegative loss-notification registration. `libHttpClient.GDK`, WinHTTP, sockets, and Console Live are separately evidenced (§§7 and 11). | Separate public network transport from service, identity and entitlement contracts. Use authorized fixtures and legitimate failure paths; do not simulate success as a substitute for authentic service or license state. |

### 19.3 Startup and teardown: observed partial order

1. Ordinary PE bindings precede transfer to title code in the normal loader model. The PE entry and TLS callback entries are separate from the allocation-hooks data export. The title's direct `WinMain` runtime initialization call is at `0x145A91BD8`; it tests EAX and branches on negative status at `0x145A91BDF`. If the breakpoint returns, the next jump rejoins the normal continuation. This does not predict debugger or exception-handler behavior.
2. The subsequent helper chain enters startup app notifications; independent token publication is described in §7.9. `QueryApiImpl` can also lazily request initialization, so the resolver's guard path is a separate dependency from the explicit startup call. Graphics, storage, audio and services have their own initialization and conditional paths; static call sites do not establish a total order among them.
3. After the application-wrapper call at `0x145A91C08` returns, `WinMain` preserves its result across local cleanup at `0x145A91C0F` and runtime teardown at `0x145A91C14`. This is not the earlier initializer's status. Teardown holds the exclusive lock, conditionally calls the vendor uninitializer if initialized, the second byte is clear, and the slot is non-null, then clears both bytes and the six slots before the first conditional `FreeLibrary` call. Establish whether outstanding work has been drained on each actual path before relying on unload safety.

### 19.4 Proposed compatibility tests; none executed

| Priority | Test and acceptance evidence |
|---|---|
| P0: binding | In an isolated harness using the selected Wine build, compare requested module, name or ordinal, actual provider, load status and output address. Test absent optional export versus absent mandatory binding separately. Save the Wine version, bitness, module search configuration and fixture hashes. |
| P0: ABI and layout | Test only confirmed signatures initially. Verify x64 register and stack arguments, status width and signedness, exact written byte ranges, alignment, unchanged canaries and struct lifetime. Confirm descriptor and slot behavior from call-site-specific evidence rather than a uniform resolver signature. |
| P0: initialization and teardown | Exercise success, documented failure and repeated initialization in a harness. Record selected initializer, published state, each independent token and whether module unload follows cleanup. Confirm failures do not create live objects or return uninitialized output. |
| P1: asynchronous lifetime | Use an authorized, isolated fixture for scheduling success and failure, cancel/completion races, independent registrations, and cleanup. Record callback operation, order, thread/queue identity and exactly-once release where the contract requires it; do not assume timing from static decoding. |
| P1: host resources | Compare memory reserve/commit/alias behavior, texture-layout results, GPU synchronization, storage request completion, audio queues, Bink callback ownership and input state under known workloads. A boot that reaches a menu is not a substitute for those measurements. |
| P2: observable platform behavior | Check registry fallback, device and analytics record bounds, lifecycle transition delivery, exception return behavior and authorized service error handling. Keep local payload construction separate from any permitted transmission test. |

For any proposed desktop or vendor substitute, keep the authoritative source/version, the decoded call-site evidence, and the observed test result as separate columns in the implementation tracker. Until there is a matching implementation or runtime trace, leave unresolved ABI, backend behavior and title-wide reachability explicitly unknown.

### 19.5 Upstream Wine 10.0 comparison

Reference: upstream [`wine-10.0`](https://github.com/wine-mirror/wine/tree/b073859675060c9211fcbccfd90e4e87520dc2c2), commit `b073859675060c9211fcbccfd90e4e87520dc2c2`. Export declarations are source-level binding evidence, not proof that a particular distribution ships the module or that it satisfies the title's runtime contract.

| Title dependency | Wine 10.0 source evidence | Disposition |
|---|---|---|
| `SleepConditionVariableCS`, `WakeAllConditionVariable`, `RegGetValueW`, `GetPackagesByPackageFamily` | [`kernel32.spec`](https://github.com/wine-mirror/wine/blob/b073859675060c9211fcbccfd90e4e87520dc2c2/dlls/kernel32/kernel32.spec) and [`kernelbase.spec`](https://github.com/wine-mirror/wine/blob/b073859675060c9211fcbccfd90e4e87520dc2c2/dlls/kernelbase/kernelbase.spec) declare the relevant exports. `kernel32` forwards the package lookup to `kernelbase`; `WakeAllConditionVariable` names an NTDLL forwarder. [`registry.c`](https://github.com/wine-mirror/wine/blob/b073859675060c9211fcbccfd90e4e87520dc2c2/dlls/kernelbase/registry.c) implements `RegGetValueW`. | Desktop candidates: verify binding through the exact requested DLLs. Package enumeration results and their effect on local-services selection are not established by the forwarder. |
| `MiniDumpWriteDump`, `UuidCreate`, `WinHttpOpen`, `MFStartup`, `MFCreateSourceReaderFromMediaSource`, `BCryptGenRandom` | The tagged `dbghelp`, `rpcrt4`, `winhttp`, `mfplat`, `mfreadwrite`, and `bcrypt` `.spec` files declare these desktop exports. | Desktop binding candidates, not substitutes for Breakpad exception semantics, Console Live, `libHttpClient.GDK`, Bink or console audio. Check the remaining module imports and each consumer's behavior on the selected distribution. |
| App-state and constrained-change notifications; title calls at `0x141D10A49` and `0x141D10A68` | [`apisetschema.spec`](https://github.com/wine-mirror/wine/blob/b073859675060c9211fcbccfd90e4e87520dc2c2/dlls/apisetschema/apisetschema.spec#L104) maps `api-ms-win-core-psm-appnotify-l1-1-0` to `twinapi.appcore.dll`; the exact `l1-1-1` name is not listed in that source. [`twinapi.appcore/main.c`](https://github.com/wine-mirror/wine/blob/b073859675060c9211fcbccfd90e4e87520dc2c2/dlls/twinapi.appcore/main.c#L27-L56) returns `ERROR_CALL_NOT_IMPLEMENTED` for both registrations; both unregister functions are stubs. | Confirm actual API-set version resolution with the loader. If these stubs are the bound providers, they cannot deliver notifications; the title's independent token-clearing paths are the local response to their nonzero status. |
| `d3d12_xs!D3D12SerializeVersionedRootSignature`; IAT `0x146793C10` | The tagged desktop [`d3d12` implementation](https://github.com/wine-mirror/wine/blob/b073859675060c9211fcbccfd90e4e87520dc2c2/dlls/d3d12/d3d12_main.c#L359-L365) takes a versioned descriptor and two blob output pointers, and delegates to vkd3d. | A candidate for controlled descriptor and blob comparison, not an automatic binding: the DLL names differ, and the console data layouts, extensions and error behavior are not established. |
| `GameInput` ordinal 1; console graphics, memory, storage, audio and vendor media modules | No matching provider or equivalent contract was verified in the pinned baseline. The absence of an exact `gameinput.spec` at the probed path does not characterize forks or all loaders. | Keep these as unresolved, translation, or vendor dependencies per §19.2. Verify the exact module and ordinal before treating any desktop input implementation as applicable. |

The reference comparison establishes a concrete lifecycle implementation gap in this baseline even though relevant exports exist. It does not establish which branches an actual Wine session reaches, the behavior of a different Wine distribution, or service and device fidelity.
