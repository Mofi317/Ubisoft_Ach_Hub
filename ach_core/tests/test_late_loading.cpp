// Ubisoft DLLs that are loaded while ach_core is already running, each case in its own process:
//   test_late_loading.exe engine          engine.dll loads the loader (forwarding or packed, see the build script)
//   test_late_loading.exe direct          the game loads the loader itself
//   test_late_loading.exe startup <ms>    another DLL calls version.dll in its DllMain while ach_core is starting
//   test_late_loading.exe slot            a second copy of the same loader stays after the first is unloaded
//   test_late_loading.exe both            uplay_r1_loader and upc_r1_loader are loaded at the same time, and both are used
// Exit code 0 = passed, 88 = the process hung, anything else = failed or crashed.
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifdef _WIN64
#define LOADER L"uplay_r1_loader64.dll"
#define UPC_LOADER L"upc_r1_loader64.dll"
#else
#define LOADER L"uplay_r1_loader.dll"
#define UPC_LOADER L"upc_r1_loader.dll"
#endif

typedef int(__cdecl* EarnFn)(unsigned, void*);

static DWORD WINAPI Watchdog(LPVOID) {
    Sleep(6000);
    TerminateProcess(GetCurrentProcess(), 88);
    return 0;
}

static wchar_t g_dir[MAX_PATH];

static HMODULE Load(const wchar_t* name) {
    wchar_t path[MAX_PATH * 2];
    wsprintfW(path, L"%s\\%s", g_dir, name);
    const HMODULE h = LoadLibraryW(path);
    if (h == nullptr) {
        std::printf("could not load %ls (%lu)\n", name, GetLastError());
        std::fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 3);
    }
    return h;
}

template <class F> static F Find(HMODULE h, const char* name) {
    return reinterpret_cast<F>(reinterpret_cast<void*>(GetProcAddress(h, name)));
}

int main(int argc, char** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    if (argc < 2) return 2;
    GetModuleFileNameW(nullptr, g_dir, MAX_PATH);
    *wcsrchr(g_dir, L'\\') = 0;
    SetDllDirectoryW(g_dir);
    CloseHandle(CreateThread(nullptr, 0, &Watchdog, nullptr, 0, nullptr));

    int result = 0;
    unsigned expected = 1;
    const bool startup = std::strcmp(argv[1], "startup") == 0;
    if (startup) Load(LOADER); // ach_core finds it in its first scan
    const HMODULE core = Load(L"version.dll");
    if (startup) {
        Sleep(static_cast<DWORD>(std::atoi(argv[2])));
        Load(L"blocker.dll");
        Sleep(200);
        result = Find<EarnFn>(GetModuleHandleW(LOADER), "UPLAY_ACH_EarnAchievement")(5, nullptr);
    } else {
        Find<void(__cdecl*)()>(core, "InitializeASI")();
        Sleep(100);
        Load(L"plugin.dll"); // wakes the thread that inspects new modules
        Sleep(100);
        if (std::strcmp(argv[1], "engine") == 0) {
            result = Find<int(__cdecl*)(unsigned)>(Load(L"engine.dll"), "EngineUnlock")(5);
        } else if (std::strcmp(argv[1], "direct") == 0) {
            result = Find<EarnFn>(Load(LOADER), "UPLAY_ACH_EarnAchievement")(5, nullptr);
        } else if (std::strcmp(argv[1], "both") == 0) {
            const HMODULE uplay = Load(LOADER);
            Sleep(100);
            const HMODULE upc = Load(UPC_LOADER);
            Sleep(100);
            result = Find<EarnFn>(upc, "UPLAY_ACH_EarnAchievement")(5, nullptr);
            if (Find<EarnFn>(uplay, "UPLAY_ACH_EarnAchievement")(7, nullptr) != 8) result = -1;
            expected = 2;
        } else {
            const HMODULE first = Load(LOADER);
            Sleep(100);
            const HMODULE second = Load(L"copy\\" LOADER);
            Sleep(100);
            FreeLibrary(first);
            Sleep(200);
            result = Find<EarnFn>(second, "UPLAY_ACH_EarnAchievement")(5, nullptr);
        }
    }
    const unsigned captured = Find<unsigned(__cdecl*)()>(core, "ACH_CORE_GetCapturedCount")();
    const bool ok = result == 6 && captured == expected;
    std::printf("[%s] %s: result=%d captured=%u\n", ok ? "PASS" : "FAIL", argv[1], result, captured);
    std::fflush(stdout);
    TerminateProcess(GetCurrentProcess(), ok ? 0 : 1);
}
