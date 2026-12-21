#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>

using UPC_Callback = void(__cdecl*)(int32_t, void*);

// Statically imported from uplay_r1_loader[64].dll (Stage 3 Multi-Module Static IAT test)
extern "C" __declspec(dllimport) int __cdecl UPLAY_ACH_EarnAchievement(uint32_t aAchId, void* aOverlapped);
extern "C" __declspec(dllimport) int __cdecl UPLAY_ACH_GetAchievementImage(uint32_t aId, void** aOutImg, void* aOverlapped);

// Delay-loaded from upc_r2_loader[64].dll via /DELAYLOAD (Stage 3 IMAGE_DELAYLOAD_DESCRIPTOR Attributes & 1 test)
extern "C" __declspec(dllimport) int32_t __cdecl UPC_Init(uint32_t inVersion, int32_t inProductId);
extern "C" __declspec(dllimport) int32_t __cdecl UPC_AchievementUnlock(
    void* inContext,
    uint32_t inId,
    UPC_Callback inOptCallback,
    void* inOptCallbackData
);

extern "C" {

// Simulates Disrupt_b64.dll / FC64.dll unlocking an R1 achievement via Companion DLL Static IAT
__declspec(dllexport) int __cdecl Companion_TriggerR1StaticIatUnlock(uint32_t achId) {
    return UPLAY_ACH_EarnAchievement(achId, nullptr);
}

// Simulates calling a COMDAT-aliased non-achievement export (MUST NOT record bogus unlock!)
__declspec(dllexport) int __cdecl Companion_CallAliasedNonAchImage(uint32_t imageId) {
    void* outImg = nullptr;
    return UPLAY_ACH_GetAchievementImage(imageId, &outImg, nullptr);
}

// Simulates FC_m64d3d12.dll initializing & unlocking R2 achievements via Delay-Load Descriptor!
__declspec(dllexport) int32_t __cdecl Companion_TriggerR2DelayLoadInitAndUnlock(int32_t productId, uint32_t achId) {
    UPC_Init(2, productId);
    return UPC_AchievementUnlock(reinterpret_cast<void*>(0x1234), achId, nullptr, nullptr);
}

} // extern "C"

BOOL APIENTRY DllMain(HMODULE hMod, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hMod);
    return TRUE;
}
