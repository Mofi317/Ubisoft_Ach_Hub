#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static CRITICAL_SECTION g_cs;
static volatile LONG g_csInit = 0;
static HMODULE g_hUbi = nullptr;

static void EnsureCS() {
    if (InterlockedCompareExchange(&g_csInit, 1, 0) == 0) {
        InitializeCriticalSection(&g_cs);
        InterlockedExchange(&g_csInit, 2);
    } else {
        while (InterlockedCompareExchange(&g_csInit, 2, 2) != 2) {
            Sleep(0);
        }
    }
}

static HMODULE EnsureUbiLoaded() {
    if (g_hUbi) return g_hUbi;
    EnsureCS();
    EnterCriticalSection(&g_cs);
    if (!g_hUbi) {
        // Match genuine Ubisoft uplay_r1_loader.dll behavior:
        // 1) Read HKLM\SOFTWARE\Ubisoft\Launcher\InstallDir and LoadLibraryW(installDir + "uplay_r1.dll")
        // 2) Fall back to LoadLibraryW(L"uplay_r1.dll")
        // LumaPlay_x86.dll hooks LdrLoadDll -> uplay_r1.dll and redirects to LumaPlayFiles\UbiAPI.dll!
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Ubisoft\\Launcher", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            wchar_t buf[MAX_PATH] = {0};
            DWORD cb = sizeof(buf) - sizeof(wchar_t);
            DWORD type = 0;
            if (RegQueryValueExW(hKey, L"InstallDir", nullptr, &type, reinterpret_cast<LPBYTE>(buf), &cb) == ERROR_SUCCESS &&
                (type == REG_SZ || type == REG_EXPAND_SZ) && buf[0] != L'\0') {
                wchar_t full[MAX_PATH * 2] = {0};
                size_t len = 0;
                while (len < MAX_PATH - 1 && buf[len] != L'\0') {
                    full[len] = buf[len];
                    ++len;
                }
                if (len > 0 && full[len - 1] != L'\\' && full[len - 1] != L'/') {
                    full[len++] = L'\\';
                }
                const wchar_t* suffix = L"uplay_r1.dll";
                for (size_t i = 0; suffix[i] != L'\0'; ++i) {
                    full[len++] = suffix[i];
                }
                full[len] = L'\0';
                g_hUbi = LoadLibraryW(full);
            }
            RegCloseKey(hKey);
        }
        if (!g_hUbi) {
            g_hUbi = LoadLibraryW(L"uplay_r1.dll");
        }
    }
    LeaveCriticalSection(&g_cs);
    return g_hUbi;
}

extern "C" void* __stdcall ResolveUplayExport(const char* name, void** cacheSlot) {
    if (cacheSlot && *cacheSlot) return *cacheSlot;
    HMODULE h = EnsureUbiLoaded();
    if (!h) return nullptr;
    void* p = reinterpret_cast<void*>(GetProcAddress(h, name));
    if (p && cacheSlot) *cacheSlot = p;
    return p;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    (void)lpReserved;
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
    }
    return TRUE;
}
