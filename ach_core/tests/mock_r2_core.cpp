#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <atomic>
#include <cstdint>

static std::atomic<int> g_r2CoreUnlocks{0};

using UPC_Callback = void(__cdecl*)(int32_t, void*);

extern "C" {

__declspec(dllexport) int32_t __cdecl UPC_Init(uint32_t inVersion, int32_t inProductId) {
    (void)inVersion;
    (void)inProductId;
    return 0;
}

__declspec(dllexport) int32_t __cdecl UPC_AchievementUnlock(
    void* inContext,
    uint32_t inId,
    UPC_Callback inOptCallback,
    void* inOptCallbackData
) {
    (void)inContext;
    (void)inId;
    // Simulates offline stub that NEVER invokes inOptCallback and returns error -1
    (void)inOptCallback;
    (void)inOptCallbackData;
    g_r2CoreUnlocks.fetch_add(1, std::memory_order_relaxed);
    return -1;
}

__declspec(dllexport) int __cdecl MOCK_R2_CORE_GetUnlockCalls(void) {
    return g_r2CoreUnlocks.load(std::memory_order_relaxed);
}

} // extern "C"

BOOL APIENTRY DllMain(HMODULE hMod, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hMod);
    return TRUE;
}
