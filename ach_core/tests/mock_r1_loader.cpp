#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>

#ifdef _WIN64
static const wchar_t* kCoreR1DllName = L"uplay_r164.dll";
#else
static const wchar_t* kCoreR1DllName = L"uplay_r1.dll";
#endif

using FnCoreStart = int(__cdecl*)(uint32_t, uint32_t);
using FnCoreEarn  = int(__cdecl*)(uint32_t, void*);

static HMODULE GetOrLoadR1Core() {
    HMODULE h = GetModuleHandleW(kCoreR1DllName);
    if (!h) {
        wchar_t selfPath[MAX_PATH] = {0};
        HMODULE hSelf = nullptr;
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&GetOrLoadR1Core),
            &hSelf
        );
        DWORD n = GetModuleFileNameW(hSelf, selfPath, MAX_PATH);
        for (DWORD i = n; i > 0; --i) {
            if (selfPath[i - 1] == L'\\' || selfPath[i - 1] == L'/') {
                selfPath[i] = L'\0';
                break;
            }
        }
        wchar_t fullCore[MAX_PATH] = {0};
        wsprintfW(fullCore, L"%s%s", selfPath, kCoreR1DllName);
        h = LoadLibraryW(fullCore);
    }
    return h;
}

extern "C" {

// Shared SKIDROW/3DM-style stub returning 0, aliased in mock_r1_loader.def by BOTH:
//   - UPLAY_ACH_EarnAchievement
//   - UPLAY_ACH_GetAchievementImage
// Verifies Stage 0 EAT Alias check (never inline-hooking aliased RVAs) + Stage 2 EAT Relay Stub!
__declspec(noinline) int __cdecl SharedComdatCrackZeroStub(uint32_t aArg0, void* aArg1, void* aArg2) {
    (void)aArg0;
    (void)aArg1;
    (void)aArg2;
    return 0;
}

__declspec(noinline) int __cdecl Loader_UPLAY_Start(uint32_t aUplayId, uint32_t aFlags) {
    HMODULE hCore = GetOrLoadR1Core();
    if (hCore) {
        auto fn = reinterpret_cast<FnCoreStart>(reinterpret_cast<void*>(GetProcAddress(hCore, "UPLAY_Start")));
        if (fn) return fn(aUplayId, aFlags);
    }
    return 0;
}

__declspec(noinline) int __cdecl Loader_UPLAY_Startup(uint32_t aUplayId, uint32_t aGameVersion, const char* aLang) {
    (void)aUplayId;
    (void)aGameVersion;
    (void)aLang;
    return 0;
}

__declspec(noinline) int __cdecl Loader_UPLAY_Init(void) {
    return 1;
}

__declspec(noinline) int __cdecl Loader_UPLAY_WIN_SetActionsCompleted(
    const char** aActionIdsUtf8,
    uint32_t aActionIdsCount,
    void* aOverlapped
) {
    (void)aActionIdsUtf8;
    (void)aActionIdsCount;
    (void)aOverlapped;
    return 1;
}

__declspec(noinline) int __cdecl MOCK_R1_TriggerForwardedCoreEarn(uint32_t aAchId) {
    HMODULE hCore = GetOrLoadR1Core();
    if (hCore) {
        auto fn = reinterpret_cast<FnCoreEarn>(reinterpret_cast<void*>(GetProcAddress(hCore, "UPLAY_ACH_EarnAchievement")));
        if (fn) return fn(aAchId, nullptr);
    }
    return 0;
}

} // extern "C"

BOOL APIENTRY DllMain(HMODULE hMod, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hMod);
    return TRUE;
}
