#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <atomic>
#include <cstdint>

static std::atomic<int> g_coreEarnCalls{0};
static std::atomic<int> g_coreStartCalls{0};

extern "C" {

__declspec(dllexport) int __cdecl UPLAY_Init(void) {
    return 1;
}

__declspec(dllexport) int __cdecl UPLAY_Start(uint32_t aUplayId, uint32_t aFlags) {
    (void)aUplayId;
    (void)aFlags;
    g_coreStartCalls.fetch_add(1, std::memory_order_relaxed);
    return 0;
}

__declspec(dllexport) int __cdecl UPLAY_Startup(uint32_t aUplayId, uint32_t aGameVersion, const char* aLang) {
    (void)aUplayId;
    (void)aGameVersion;
    (void)aLang;
    return 0;
}

__declspec(dllexport) int __cdecl UPLAY_ACH_EarnAchievement(uint32_t aAchId, void* aOverlapped) {
    (void)aAchId;
    (void)aOverlapped;
    g_coreEarnCalls.fetch_add(1, std::memory_order_relaxed);
    return 1;
}

__declspec(dllexport) int __cdecl UPLAY_ACH_Write(uint32_t aAchId) {
    (void)aAchId;
    return 1;
}

__declspec(dllexport) int __cdecl UPLAY_WIN_SetActionsCompleted(const char** aActions, uint32_t aCount, void* aOverlapped) {
    (void)aActions;
    (void)aCount;
    (void)aOverlapped;
    return 1;
}

__declspec(dllexport) int __cdecl MOCK_R1_CORE_GetEarnCalls(void) {
    return g_coreEarnCalls.load(std::memory_order_relaxed);
}

} // extern "C"

BOOL APIENTRY DllMain(HMODULE hMod, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hMod);
    return TRUE;
}
