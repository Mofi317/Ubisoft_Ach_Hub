#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>

#ifdef _WIN64
static const wchar_t* kCoreR2DllName = L"upc_r264.dll";
#else
static const wchar_t* kCoreR2DllName = L"upc_r2.dll";
#endif

using UPC_Callback = void(__cdecl*)(int32_t, void*);
using FnCoreR2Unlock = int32_t(__cdecl*)(void*, uint32_t, UPC_Callback, void*);

static HMODULE GetOrLoadR2Core() {
    HMODULE h = GetModuleHandleW(kCoreR2DllName);
    if (!h) {
        wchar_t selfPath[MAX_PATH] = {0};
        HMODULE hSelf = nullptr;
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&GetOrLoadR2Core),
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
        wsprintfW(fullCore, L"%s%s", selfPath, kCoreR2DllName);
        h = LoadLibraryW(fullCore);
    }
    return h;
}

extern "C" {

// Standard >= 5-byte function forwarding Loader -> Core (tests R2 double-fire prevention!)
__declspec(noinline) int32_t __cdecl Loader_UPC_AchievementUnlock(
    void* inContext,
    uint32_t inId,
    UPC_Callback inOptCallback,
    void* inOptCallbackData
) {
    HMODULE hCore = GetOrLoadR2Core();
    if (hCore) {
        auto fn = reinterpret_cast<FnCoreR2Unlock>(
            reinterpret_cast<void*>(GetProcAddress(hCore, "UPC_AchievementUnlock"))
        );
        if (fn) {
            return fn(inContext, inId, inOptCallback, inOptCallbackData);
        }
    }
    return 0;
}

} // extern "C"

BOOL APIENTRY DllMain(HMODULE hMod, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hMod);
    return TRUE;
}
