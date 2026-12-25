// Small DLLs for test_late_loading.cpp. Compiled once for each PART.
#include <windows.h>

#ifdef _WIN64
#define CORE_NAME "uplay_r164"
#else
#define CORE_NAME "uplay_r1"
#endif

#if defined(PART_CORE)
// The DLL a forwarding loader points to. Its normal C runtime start-up calls LoadLibraryExW.
extern "C" __declspec(dllexport) int __cdecl UPLAY_Start(unsigned, unsigned) { return 0; }
extern "C" __declspec(dllexport) int __cdecl UPLAY_ACH_EarnAchievement(unsigned id, void*) {
    static volatile int calls = 0;
    calls = calls + 1;
    return static_cast<int>(id) + 1;
}

#elif defined(PART_FORWARDER)
#pragma comment(linker, "/export:UPLAY_Start=" CORE_NAME ".UPLAY_Start")
#pragma comment(linker, "/export:UPLAY_ACH_EarnAchievement=" CORE_NAME ".UPLAY_ACH_EarnAchievement")
extern "C" int unused() { return 0; }

#elif defined(PART_PACKED)
// Like a packed loader: the exported code does not exist until DllMain has written it.
#pragma section(".packed", read, execute)
#pragma comment(linker, "/SECTION:.packed,ERW")
extern "C" __declspec(dllexport) __declspec(allocate(".packed")) unsigned char UPLAY_ACH_EarnAchievement[32] = {0};
BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        Sleep(20);
        const unsigned char code[] = {0xB8, 6, 0, 0, 0, 0xC3}; // mov eax, 6 / ret
        for (size_t i = 0; i < sizeof(code); ++i) UPLAY_ACH_EarnAchievement[i] = code[i];
        FlushInstructionCache(GetCurrentProcess(), nullptr, 0);
    }
    return TRUE;
}

#elif defined(PART_ENGINE)
// The game's engine DLL: importing the loader is what loads it.
extern "C" __declspec(dllimport) int __cdecl UPLAY_ACH_EarnAchievement(unsigned, void*);
extern "C" __declspec(dllexport) int __cdecl EngineUnlock(unsigned id) { return UPLAY_ACH_EarnAchievement(id, nullptr); }

#elif defined(PART_BLOCKER)
// Asks for a file version in DllMain, through the game's version.dll (= ach_core), while it holds the loader lock.
BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        Sleep(250);
        typedef DWORD(WINAPI * Fn)(LPCWSTR, LPDWORD);
        DWORD unused = 0;
        if (const Fn fn = reinterpret_cast<Fn>(GetProcAddress(GetModuleHandleW(L"version.dll"), "GetFileVersionInfoSizeW"))) {
            fn(L"C:\\Windows\\System32\\kernel32.dll", &unused);
        }
    }
    return TRUE;
}
#else
#error "PART_* is missing"
#endif
