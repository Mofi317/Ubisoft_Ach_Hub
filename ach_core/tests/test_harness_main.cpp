#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>

#ifdef _WIN64
static const wchar_t* kR1LoaderName   = L"uplay_r1_loader64.dll";
static const wchar_t* kR1CoreName     = L"uplay_r164.dll";
static const wchar_t* kR2LoaderName   = L"upc_r2_loader64.dll";
static const wchar_t* kR2CoreName     = L"upc_r264.dll";
static const wchar_t* kCompanionName  = L"FC_m64d3d12.dll";
static const char*    kArchTag        = "x64";
#else
static const wchar_t* kR1LoaderName   = L"uplay_r1_loader.dll";
static const wchar_t* kR1CoreName     = L"uplay_r1.dll";
static const wchar_t* kR2LoaderName   = L"upc_r2_loader.dll";
static const wchar_t* kR2CoreName     = L"upc_r2.dll";
static const wchar_t* kCompanionName  = L"FC3_d3d11.dll";
static const char*    kArchTag        = "x86";
#endif

static int g_failures = 0;

#define ASSERT_TRUE(cond, msg)                                                                  \
    do {                                                                                        \
        if (!(cond)) {                                                                          \
            std::fprintf(stderr, "[FAIL][%s] Line %d: %s\n", kArchTag, __LINE__, (msg));        \
            ++g_failures;                                                                       \
        } else {                                                                                \
            std::printf("[PASS][%s] %s\n", kArchTag, (msg));                                    \
        }                                                                                       \
    } while (0)

static DWORD LookupRawPeExportRva(HMODULE hMod, const char* exportName) {
    const uintptr_t base = reinterpret_cast<uintptr_t>(hMod);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress) return 0;
    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + dir.VirtualAddress);
    const auto* names = reinterpret_cast<const DWORD*>(base + exp->AddressOfNames);
    const auto* ords  = reinterpret_cast<const WORD*>(base + exp->AddressOfNameOrdinals);
    const auto* funcs = reinterpret_cast<const DWORD*>(base + exp->AddressOfFunctions);
    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        const char* nm = reinterpret_cast<const char*>(base + names[i]);
        if (std::strcmp(nm, exportName) == 0) {
            return funcs[ords[i]];
        }
    }
    return 0;
}

static std::wstring GetExeDirW() {
    wchar_t buf[MAX_PATH] = {0};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    std::wstring p(buf, n);
    size_t s = p.find_last_of(L"\\/");
    return (s != std::wstring::npos) ? p.substr(0, s) : L".";
}

static std::string ReadFileUtf8(const std::wstring& path) {
    std::ifstream f(path.c_str(), std::ios::binary);
    if (!f.is_open()) return "";
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

int main(int argc, char** argv) {
    bool testExplicitUnload = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--explicit-unload") == 0) {
            testExplicitUnload = true;
        }
    }

    const std::wstring dir = GetExeDirW();
    std::printf("=== Starting ach_core Native Verification Harness (%s) ===\n", kArchTag);

    // 1. Pre-load R1 Loader + Companion Engine DLL BEFORE ach_core attaches (tests initial EnumProcessModules scan)
    HMODULE hR1Loader = LoadLibraryW((dir + L"\\" + kR1LoaderName).c_str());
    ASSERT_TRUE(hR1Loader != nullptr, "Loaded mock R1 loader DLL");
    if (!hR1Loader) return 1;

    HMODULE hCompanion = LoadLibraryW((dir + L"\\" + kCompanionName).c_str());
    ASSERT_TRUE(hCompanion != nullptr, "Loaded mock companion engine DLL");
    if (!hCompanion) return 1;

    // Verify pre-hook PE conditions on mock R1 loader:
    // (a) COMDAT aliasing: UPLAY_ACH_EarnAchievement and UPLAY_ACH_GetAchievementImage share exact same RVA
    const DWORD rvaEarnBefore = LookupRawPeExportRva(hR1Loader, "UPLAY_ACH_EarnAchievement");
    const DWORD rvaImgBefore  = LookupRawPeExportRva(hR1Loader, "UPLAY_ACH_GetAchievementImage");
    ASSERT_TRUE(rvaEarnBefore != 0 && rvaEarnBefore == rvaImgBefore,
                "Pre-check: UPLAY_ACH_EarnAchievement & UPLAY_ACH_GetAchievementImage share identical COMDAT RVA");

    // (b) 3-byte hotpatchable stub address for UPLAY_ACH_Write (`33 C0 C3` preceded by 5x `CC`)
    using FnAchWrite = int(__cdecl*)(uint32_t);
    auto rawWriteFnBefore = reinterpret_cast<FnAchWrite>(reinterpret_cast<void*>(GetProcAddress(hR1Loader, "UPLAY_ACH_Write")));
    ASSERT_TRUE(rawWriteFnBefore != nullptr, "Pre-check: Resolved raw UPLAY_ACH_Write 3-byte stub pointer");
    const auto* rawWriteBytes = reinterpret_cast<const uint8_t*>(reinterpret_cast<void*>(rawWriteFnBefore));
    ASSERT_TRUE(rawWriteBytes[0] == 0x33 && rawWriteBytes[1] == 0xC0 && rawWriteBytes[2] == 0xC3,
                "Pre-check: UPLAY_ACH_Write is exact 3-byte `xor eax, eax; ret` stub");

    // Confirm R2 loader is NOT loaded yet (will be loaded dynamically via Delay-Load later!)
    ASSERT_TRUE(GetModuleHandleW(kR2LoaderName) == nullptr,
                "Pre-check: R2 loader is not yet in memory prior to delay-load");

    // 2. Load ach_core renamed as `version.dll` beside the EXE to test proxy sideloading + InitializeASI()
    HMODULE hAchCore = LoadLibraryW((dir + L"\\version.dll").c_str());
    ASSERT_TRUE(hAchCore != nullptr, "Loaded ach_core deployed as version.dll");
    if (!hAchCore) return 1;

    using FnInitializeASI     = void(__cdecl*)(void);
    using FnIsUniversal       = int(__cdecl*)(void);
    using FnGetCapturedCount  = uint32_t(__cdecl*)(void);
    using FnGetProductId      = uint32_t(__cdecl*)(void);
    using FnGetVerSizeW       = DWORD(WINAPI*)(LPCWSTR, LPDWORD);
    using FnDllCanUnloadNow   = HRESULT(WINAPI*)(void);

    auto pInitASI      = reinterpret_cast<FnInitializeASI>(reinterpret_cast<void*>(GetProcAddress(hAchCore, "InitializeASI")));
    auto pIsUniversal  = reinterpret_cast<FnIsUniversal>(reinterpret_cast<void*>(GetProcAddress(hAchCore, "ACH_CORE_IsUniversalEngine")));
    auto pGetCount     = reinterpret_cast<FnGetCapturedCount>(reinterpret_cast<void*>(GetProcAddress(hAchCore, "ACH_CORE_GetCapturedCount")));
    auto pGetProdId    = reinterpret_cast<FnGetProductId>(reinterpret_cast<void*>(GetProcAddress(hAchCore, "ACH_CORE_GetRuntimeProductId")));
    auto pVerSizeW     = reinterpret_cast<FnGetVerSizeW>(reinterpret_cast<void*>(GetProcAddress(hAchCore, "GetFileVersionInfoSizeW")));
    auto pCanUnload    = reinterpret_cast<FnDllCanUnloadNow>(reinterpret_cast<void*>(GetProcAddress(hAchCore, "DllCanUnloadNow")));

    ASSERT_TRUE(pInitASI && pIsUniversal && pGetCount && pGetProdId && pVerSizeW && pCanUnload,
                "Resolved InitializeASI, diagnostic exports, version.dll export, and PRIVATE dinput8.dll export");

    // Call InitializeASI() multiple times -> must execute single-bootstrap (std::atomic_flag) idempotently
    pInitASI();
    pInitASI();
    ASSERT_TRUE(pIsUniversal() == 2, "ACH_CORE_IsUniversalEngine() == 2 after idempotent InitializeASI()");

    // Test recursion-free system DLL proxy forwarding (`version.dll` & `dinput8.dll`)
    wchar_t sysDir[MAX_PATH] = {0};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    std::wstring kernel32Path = std::wstring(sysDir) + L"\\kernel32.dll";
    DWORD verDummy = 0;
    DWORD verBytes = pVerSizeW(kernel32Path.c_str(), &verDummy);
    ASSERT_TRUE(verBytes > 0, "System version.dll proxy forwarding (GetFileVersionInfoSizeW on kernel32.dll) succeeded without self-recursion");

    HRESULT hrUnload = pCanUnload();
    ASSERT_TRUE(hrUnload == S_OK || hrUnload == S_FALSE,
                "System dinput8.dll proxy forwarding (DllCanUnloadNow) succeeded without self-recursion");

    // 3. Verify Stage 0 EAT Alias Guard + Stage 2 EAT Relay Stub
    const DWORD rvaEarnAfter = LookupRawPeExportRva(hR1Loader, "UPLAY_ACH_EarnAchievement");
    const DWORD rvaImgAfter  = LookupRawPeExportRva(hR1Loader, "UPLAY_ACH_GetAchievementImage");
    const auto* aliasedCodeBytes = reinterpret_cast<const uint8_t*>(reinterpret_cast<uintptr_t>(hR1Loader) + rvaImgBefore);

    ASSERT_TRUE(rvaImgAfter == rvaImgBefore && aliasedCodeBytes[0] != 0xE9 && aliasedCodeBytes[0] != 0xEB,
                "Stage 0: COMDAT-aliased RVA was NOT inline-hooked and UPLAY_ACH_GetAchievementImage RVA untouched");
    ASSERT_TRUE(rvaEarnAfter != rvaEarnBefore,
                "Stage 2: UPLAY_ACH_EarnAchievement EAT slot patched to dedicated EAT relay stub");
#ifdef _WIN64
    ASSERT_TRUE(rvaEarnAfter > 0 && rvaEarnAfter <= 0xFFFFFFF0u,
                "Stage 2 (x64): EAT relay stub RVA is strictly within (ModuleBase, ModuleBase + 0xFFFFFFF0)");
#endif

    // Calling aliased non-achievement export MUST NOT record bogus achievement 9999 or 8888!
    using FnCompNonAch = int(__cdecl*)(uint32_t);
    using FnCompR1Iat  = int(__cdecl*)(uint32_t);
    using FnCompR2Dly  = int32_t(__cdecl*)(int32_t, uint32_t);
    auto pCompNonAch = reinterpret_cast<FnCompNonAch>(reinterpret_cast<void*>(GetProcAddress(hCompanion, "Companion_CallAliasedNonAchImage")));
    auto pCompR1Iat  = reinterpret_cast<FnCompR1Iat>(reinterpret_cast<void*>(GetProcAddress(hCompanion, "Companion_TriggerR1StaticIatUnlock")));
    auto pCompR2Dly  = reinterpret_cast<FnCompR2Dly>(reinterpret_cast<void*>(GetProcAddress(hCompanion, "Companion_TriggerR2DelayLoadInitAndUnlock")));

    using FnGetImg = int(__cdecl*)(uint32_t, void**, void*);
    auto pGetImgDyn = reinterpret_cast<FnGetImg>(reinterpret_cast<void*>(GetProcAddress(hR1Loader, "UPLAY_ACH_GetAchievementImage")));
    void* dummyImg = nullptr;
    pCompNonAch(9999);
    pGetImgDyn(8888, &dummyImg, nullptr);
    ASSERT_TRUE(pGetCount() == 0, "Zero bogus achievements captured when invoking COMDAT-aliased UPLAY_ACH_GetAchievementImage");

    // Calling UPLAY_ACH_EarnAchievement via GetProcAddress (Stage 2 EAT Relay!) returning 0 (SKIDROW/3DM stub!)
    using FnEarn = int(__cdecl*)(uint32_t, void*);
    auto pEarnDyn = reinterpret_cast<FnEarn>(reinterpret_cast<void*>(GetProcAddress(hR1Loader, "UPLAY_ACH_EarnAchievement")));
    int crackRet = pEarnDyn(101, nullptr);
    ASSERT_TRUE(crackRet == 0 && pGetCount() == 1,
                "Stage 2 EAT Relay captured AchID=101 on entry even when SKIDROW/3DM stub returned 0");

    // Calling UPLAY_ACH_EarnAchievement via Companion Engine DLL Static IAT (Stage 3 Multi-Module IAT!)
    int iatRet1 = pCompR1Iat(102);
    int iatRet2 = pCompR1Iat(102); // Duplicate spam in same session -> must deduplicate!
    ASSERT_TRUE(iatRet1 == 0 && iatRet2 == 0 && pGetCount() == 2,
                "Stage 3 Companion DLL Static IAT captured AchID=102 and deduplicated repeat call");

    // 4. Verify Stage 1B Hotpatch Above on 3-byte `UPLAY_ACH_Write` stub
    ASSERT_TRUE(rawWriteBytes[0] == 0xEB && rawWriteBytes[1] == 0xF9 && rawWriteBytes[-5] == 0xE9,
                "Stage 1B: Hotpatch Above wrote `EB F9` at entry and `E9 rel32` in preceding 5-byte padding");
    int writeRet = rawWriteFnBefore(103);
    ASSERT_TRUE(writeRet == 0 && pGetCount() == 3,
                "Stage 1B Hotpatch Above captured AchID=103 and executed relocated 3-byte `xor eax,eax; ret` trampoline");

    // 5. Verify Stage 1A Inline Hooks + Runtime ProductId Capture + Loader->Core Re-entrancy + Actions
    using FnInit       = int(__cdecl*)(void);
    using FnStart      = int(__cdecl*)(uint32_t, uint32_t);
    using FnStartup    = int(__cdecl*)(uint32_t, uint32_t, const char*);
    using FnSetActions = int(__cdecl*)(const char**, uint32_t, void*);
    using FnFwdEarn    = int(__cdecl*)(uint32_t);

    auto pInit       = reinterpret_cast<FnInit>(reinterpret_cast<void*>(GetProcAddress(hR1Loader, "UPLAY_Init")));
    auto pStartup    = reinterpret_cast<FnStartup>(reinterpret_cast<void*>(GetProcAddress(hR1Loader, "UPLAY_Startup")));
    auto pStart      = reinterpret_cast<FnStart>(reinterpret_cast<void*>(GetProcAddress(hR1Loader, "UPLAY_Start")));
    auto pSetActions = reinterpret_cast<FnSetActions>(reinterpret_cast<void*>(GetProcAddress(hR1Loader, "UPLAY_WIN_SetActionsCompleted")));
    auto pFwdEarn    = reinterpret_cast<FnFwdEarn>(reinterpret_cast<void*>(GetProcAddress(hR1Loader, "MOCK_R1_TriggerForwardedCoreEarn")));

    ASSERT_TRUE(pInit() == 1, "Stage 1A UPLAY_Init succeeded");
    pStartup(274, 1, "en-US");
    ASSERT_TRUE(pGetProdId() == 274, "Stage 1A UPLAY_Startup captured runtime ProductId=274");
    pStart(420, 0); // Dynamically loads uplay_r1[64].dll and forwards UPLAY_Start(420, 0) -> Core!
    ASSERT_TRUE(pGetProdId() == 420, "Stage 1A UPLAY_Start captured runtime ProductId=420 and forwarded to R1 Core");
    ASSERT_TRUE(GetModuleHandleW(kR1CoreName) != nullptr, "Dynamic load of internal uplay_r1[64].dll succeeded");

    int fwdRet = pFwdEarn(104);
    ASSERT_TRUE(fwdRet == 1 && pGetCount() == 4,
                "Dynamically loaded internal uplay_r1[64].dll hooked synchronously and captured AchID=104");

    // Test multi-target COMDAT folding inside uplay_r1[64].dll (where MSVC /OPT:ICF folds UPLAY_Init,
    // UPLAY_ACH_Write, and UPLAY_WIN_SetActionsCompleted to the exact same `return 1;` RVA!):
    HMODULE hR1Core = GetModuleHandleW(kR1CoreName);
    auto pCoreInit = reinterpret_cast<FnInit>(reinterpret_cast<void*>(GetProcAddress(hR1Core, "UPLAY_Init")));
    auto pCoreWrite = reinterpret_cast<FnAchWrite>(reinterpret_cast<void*>(GetProcAddress(hR1Core, "UPLAY_ACH_Write")));
    ASSERT_TRUE(pCoreInit && pCoreWrite && pCoreInit() == 1 && pGetCount() == 4,
                "Multi-target COMDAT-folded UPLAY_Init on uplay_r1[64].dll disambiguated cleanly via EAT relay");
    ASSERT_TRUE(pCoreWrite(105) == 1 && pGetCount() == 5,
                "Multi-target COMDAT-folded UPLAY_ACH_Write(105) on uplay_r1[64].dll captured AchID=105 cleanly");

    const char* actions[2] = { "ACT_FIRST_BLOOD", "ACT_DIAG_ONLY" };
    ASSERT_TRUE(pSetActions(actions, 2, nullptr) == 1, "Stage 1A UPLAY_WIN_SetActionsCompleted succeeded");

    // 6. Verify Dynamic R2 Load via Companion DLL IMAGE_DELAYLOAD_DESCRIPTOR (Attributes & 1)
    //    + Unpadded 3-byte UPC_Init stub + R2 Loader->Core re-entrancy guard + null callback immediate capture!
    int32_t r2Ret = pCompR2Dly(5266, 201);
    ASSERT_TRUE(GetModuleHandleW(kR2LoaderName) != nullptr && GetModuleHandleW(kR2CoreName) != nullptr,
                "Delay-load dynamically mapped both upc_r2_loader[64].dll and internal upc_r2[64].dll");
    // Note: Unpadded_UPC_Init is a 3-byte unpadded stub intercepted via Stage 2 EAT Relay when __delayLoadHelper2 called GetProcAddress!
    ASSERT_TRUE(pGetProdId() == 5266,
                "Stage 2/3 Delay-Load intercepted unpadded 3-byte UPC_Init(2, 5266) and captured ProductId=5266");
    ASSERT_TRUE(r2Ret == -1 && pGetCount() == 6,
                "R2 UPC_AchievementUnlock(201) captured immediately on entry once (no Loader->Core double-fire) even when offline stub returned -1 without invoking callback");

    // 7. Verify immediate synchronous flush to disk BEFORE process exit!
    const std::string gseJson = ReadFileUtf8(dir + L"\\gse_out\\achievements.json");
    const std::string eventsJsonl = ReadFileUtf8(dir + L"\\ach_core_events.jsonl");
    const std::string actionsJsonl = ReadFileUtf8(dir + L"\\ach_core_actions.jsonl");

    ASSERT_TRUE(gseJson.find("\"ACH_MAPPED_101\"") != std::string::npos &&
                gseJson.find("\"ACH_PREFIX_102\"") != std::string::npos &&
                gseJson.find("\"ACH_PREFIX_103\"") != std::string::npos &&
                gseJson.find("\"ACH_PREFIX_104\"") != std::string::npos &&
                gseJson.find("\"ACH_PREFIX_105\"") != std::string::npos &&
                gseJson.find("\"ACH_MAPPED_201\"") != std::string::npos &&
                gseJson.find("\"ACH_FROM_ACTION_1\"") != std::string::npos,
                "Synchronous disk flush verified: all 6 numeric unlocks + 1 mapped Club Action present in achievements.json before process exit");

    ASSERT_TRUE(gseJson.find("9999") == std::string::npos &&
                gseJson.find("8888") == std::string::npos &&
                gseJson.find("ACT_DIAG_ONLY") == std::string::npos,
                "Zero contamination in achievements.json from COMDAT-aliased exports or unmapped Club Actions");

    ASSERT_TRUE(actionsJsonl.find("\"ACT_DIAG_ONLY\"") != std::string::npos,
                "Unmapped Club Action recorded cleanly in separate ach_core_actions.jsonl channel");
    ASSERT_TRUE(eventsJsonl.find("\"raw_id\":201") != std::string::npos &&
                eventsJsonl.find("\"product_id\":5266") != std::string::npos,
                "Structured event journal ach_core_events.jsonl flushed synchronously");

    // 8. A Ubisoft DLL is unloaded and loaded again: its unlocks must still be captured.
    int reloads = 0;
    int sameAddress = 0;
    int captured = 0;
    void* blocker = nullptr;
    for (uint32_t i = 0; i < 12; ++i) {
        HMODULE hOld = GetModuleHandleW(kR1CoreName);
        for (int n = 0; n < 50 && GetModuleHandleW(kR1CoreName) != nullptr; ++n) FreeLibrary(GetModuleHandleW(kR1CoreName));
        if (GetModuleHandleW(kR1CoreName) == nullptr) ++reloads;
        if (i == 8) blocker = VirtualAlloc(hOld, 0x1000, MEM_RESERVE, PAGE_NOACCESS); // forces another address
        if (i % 2 == 1) Sleep(30); // the unload notice is sometimes handled before, sometimes after the reload
        const uint32_t before = pGetCount();
        pFwdEarn(1000 + i); // loads the DLL again and unlocks through it
        if (pGetCount() == before + 1) ++captured;
        if (GetModuleHandleW(kR1CoreName) == hOld) ++sameAddress;
    }
    std::printf("  reloads=%d same address=%d captured=%d\n", reloads, sameAddress, captured);
    ASSERT_TRUE(reloads == 12 && sameAddress > 0 && sameAddress < 12, "R1 Core was reloaded at the same and at another address");
    ASSERT_TRUE(captured == 12, "Unlocks through a reloaded R1 Core are all captured");
    if (blocker) VirtualFree(blocker, 0, MEM_RELEASE);

    if (g_failures > 0) {
        std::fprintf(stderr, "=== Harness FAILED with %d failure(s) ===\n", g_failures);
        return 1;
    }

    if (testExplicitUnload) {
        BOOL freed = FreeLibrary(hAchCore);
        ASSERT_TRUE(freed != FALSE, "Explicit FreeLibrary(ach_core) unhooked and unloaded cleanly without deadlock");
        // A save still being flushed keeps the DLL loaded a moment longer.
        for (int n = 0; n < 500 && GetModuleHandleW((dir + L"\\version.dll").c_str()) != nullptr; ++n) Sleep(10);
        ASSERT_TRUE(GetModuleHandleW((dir + L"\\version.dll").c_str()) == nullptr, "ach_core left the process");
        ASSERT_TRUE(pFwdEarn(2000) == 1, "The original function still works after the unload");
        std::printf("=== Harness PASSED (%s, explicit FreeLibrary mode) ===\n", kArchTag);
        return (g_failures == 0) ? 0 : 1;
    }

    std::printf("=== Harness PASSED (%s, crash-safe process exit mode) ===\n", kArchTag);
    std::fflush(stdout);
    // Normal ExitProcess triggers DLL_PROCESS_DETACH with lpvReserved != nullptr (Far Cry 6 exit path)
    ExitProcess(0);
}
