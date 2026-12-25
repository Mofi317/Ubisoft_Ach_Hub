#include "ach_core_common.h"
#include "ach_core_hooks.h"
#include "ach_core_persistence.h"

#include <atomic>
#include <cstdint>
#include <string>

namespace ach_core {

namespace {

HMODULE               g_hSelf           = nullptr;
uintptr_t             g_selfBase        = 0;
size_t                g_selfImageSize   = 0;

// Non-negotiable single-bootstrap guard (std::atomic_flag) + Win32 INIT_ONCE barrier
std::atomic_flag      g_coreInitialized = ATOMIC_FLAG_INIT;
INIT_ONCE             g_bootstrapOnce   = INIT_ONCE_STATIC_INIT;
std::atomic<bool>     g_coreReady{false};
std::atomic<bool>     g_coreDetaching{false};

BOOL CALLBACK CoreBootstrapOnceCallback(PINIT_ONCE /*InitOnce*/, PVOID /*Parameter*/, PVOID* /*Context*/) {
    if (!g_coreInitialized.test_and_set(std::memory_order_acq_rel)) {
        InitPersistenceEngine(g_hSelf);
        StartHookEngine(g_hSelf);
        g_coreReady.store(true, std::memory_order_release);
    }
    return TRUE;
}

// The scan can wait for a DllMain on another thread, so nobody may wait for the scan: it runs after the INIT_ONCE,
// and the version.dll / dinput8.dll exports do not start anything while the worker thread does it.
void StartCore() noexcept {
    EnsureCoreBootstrapped();
    if (!g_coreDetaching.load(std::memory_order_acquire)) ScanLoadedModules();
}

std::atomic<bool> g_workerStarted{false};

void StartCoreFromExport() noexcept {
    if (!g_workerStarted.load(std::memory_order_acquire)) StartCore();
}

DWORD WINAPI DeferredBootstrapWorkerThread(LPVOID lpParam) {
    HMODULE hPinned = reinterpret_cast<HMODULE>(lpParam);
    if (!g_coreDetaching.load(std::memory_order_acquire)) {
        StartCore();
    }
    HMODULE forever = nullptr; // threads can be inside our hooks at any time, so the DLL must never leave the process
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN, reinterpret_cast<LPCWSTR>(&DeferredBootstrapWorkerThread), &forever);
    if (hPinned != nullptr) {
        FreeLibraryAndExitThread(hPinned, 0);
    }
    return 0;
}

// --- Recursion-Free System Proxy Forwarding (version.dll & dinput8.dll) ---
// Resolved lazily outside DllMain via GetSystemDirectoryW() + LOAD_LIBRARY_SEARCH_SYSTEM32.

HMODULE LoadRealSystemDllSafe(const wchar_t* dllBaseName) noexcept {
    wchar_t sysDir[MAX_PATH] = {0};
    const UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        return nullptr;
    }
    std::wstring fullPath(sysDir, n);
    if (!fullPath.empty() && fullPath.back() != L'\\') {
        fullPath.push_back(L'\\');
    }
    fullPath += dllBaseName;

    HMODULE hSys = LoadLibraryExW(fullPath.c_str(), nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (hSys == nullptr) {
        return nullptr;
    }
    if (hSys == g_hSelf) {
        FreeLibrary(hSys);
        return nullptr;
    }
    return hSys;
}

// System version.dll function pointer table (all 17 exports)
using FnGetFileVersionInfoA        = BOOL(WINAPI*)(LPCSTR, DWORD, DWORD, LPVOID);
using FnGetFileVersionInfoByHandle = BOOL(WINAPI*)(DWORD, HANDLE, LPVOID*, PUINT);
using FnGetFileVersionInfoExA      = BOOL(WINAPI*)(DWORD, LPCSTR, DWORD, DWORD, LPVOID);
using FnGetFileVersionInfoExW      = BOOL(WINAPI*)(DWORD, LPCWSTR, DWORD, DWORD, LPVOID);
using FnGetFileVersionInfoSizeA    = DWORD(WINAPI*)(LPCSTR, LPDWORD);
using FnGetFileVersionInfoSizeExA  = DWORD(WINAPI*)(DWORD, LPCSTR, LPDWORD);
using FnGetFileVersionInfoSizeExW  = DWORD(WINAPI*)(DWORD, LPCWSTR, LPDWORD);
using FnGetFileVersionInfoSizeW    = DWORD(WINAPI*)(LPCWSTR, LPDWORD);
using FnGetFileVersionInfoW        = BOOL(WINAPI*)(LPCWSTR, DWORD, DWORD, LPVOID);
using FnVerFindFileA               = DWORD(WINAPI*)(DWORD, LPCSTR, LPCSTR, LPCSTR, LPSTR, PUINT, LPSTR, PUINT);
using FnVerFindFileW               = DWORD(WINAPI*)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, PUINT, LPWSTR, PUINT);
using FnVerInstallFileA            = DWORD(WINAPI*)(DWORD, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPSTR, PUINT);
using FnVerInstallFileW            = DWORD(WINAPI*)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, PUINT);
using FnVerLanguageNameA           = DWORD(WINAPI*)(DWORD, LPSTR, DWORD);
using FnVerLanguageNameW           = DWORD(WINAPI*)(DWORD, LPWSTR, DWORD);
using FnVerQueryValueA             = BOOL(WINAPI*)(LPCVOID, LPCSTR, LPVOID*, PUINT);
using FnVerQueryValueW             = BOOL(WINAPI*)(LPCVOID, LPCWSTR, LPVOID*, PUINT);

struct VersionProxyTable {
    HMODULE                      hMod = nullptr;
    FnGetFileVersionInfoA        pGetFileVersionInfoA        = nullptr;
    FnGetFileVersionInfoByHandle pGetFileVersionInfoByHandle = nullptr;
    FnGetFileVersionInfoExA      pGetFileVersionInfoExA      = nullptr;
    FnGetFileVersionInfoExW      pGetFileVersionInfoExW      = nullptr;
    FnGetFileVersionInfoSizeA    pGetFileVersionInfoSizeA    = nullptr;
    FnGetFileVersionInfoSizeExA  pGetFileVersionInfoSizeExA  = nullptr;
    FnGetFileVersionInfoSizeExW  pGetFileVersionInfoSizeExW  = nullptr;
    FnGetFileVersionInfoSizeW    pGetFileVersionInfoSizeW    = nullptr;
    FnGetFileVersionInfoW        pGetFileVersionInfoW        = nullptr;
    FnVerFindFileA               pVerFindFileA               = nullptr;
    FnVerFindFileW               pVerFindFileW               = nullptr;
    FnVerInstallFileA            pVerInstallFileA            = nullptr;
    FnVerInstallFileW            pVerInstallFileW            = nullptr;
    FnVerLanguageNameA           pVerLanguageNameA           = nullptr;
    FnVerLanguageNameW           pVerLanguageNameW           = nullptr;
    FnVerQueryValueA             pVerQueryValueA             = nullptr;
    FnVerQueryValueW             pVerQueryValueW             = nullptr;
};

INIT_ONCE         g_versionOnce = INIT_ONCE_STATIC_INIT;
VersionProxyTable g_verTable{};

template <typename FnT>
FnT ResolveSym(HMODULE hMod, const char* name) noexcept {
    return hMod ? reinterpret_cast<FnT>(reinterpret_cast<void*>(GetProcAddress(hMod, name))) : nullptr;
}

BOOL CALLBACK InitVersionProxyCallback(PINIT_ONCE /*InitOnce*/, PVOID Parameter, PVOID* /*Context*/) {
    HMODULE hMod = static_cast<HMODULE>(Parameter);
    g_verTable.hMod                        = hMod;
    g_verTable.pGetFileVersionInfoA        = ResolveSym<FnGetFileVersionInfoA>(hMod, "GetFileVersionInfoA");
    g_verTable.pGetFileVersionInfoByHandle = ResolveSym<FnGetFileVersionInfoByHandle>(hMod, "GetFileVersionInfoByHandle");
    g_verTable.pGetFileVersionInfoExA      = ResolveSym<FnGetFileVersionInfoExA>(hMod, "GetFileVersionInfoExA");
    g_verTable.pGetFileVersionInfoExW      = ResolveSym<FnGetFileVersionInfoExW>(hMod, "GetFileVersionInfoExW");
    g_verTable.pGetFileVersionInfoSizeA    = ResolveSym<FnGetFileVersionInfoSizeA>(hMod, "GetFileVersionInfoSizeA");
    g_verTable.pGetFileVersionInfoSizeExA  = ResolveSym<FnGetFileVersionInfoSizeExA>(hMod, "GetFileVersionInfoSizeExA");
    g_verTable.pGetFileVersionInfoSizeExW  = ResolveSym<FnGetFileVersionInfoSizeExW>(hMod, "GetFileVersionInfoSizeExW");
    g_verTable.pGetFileVersionInfoSizeW    = ResolveSym<FnGetFileVersionInfoSizeW>(hMod, "GetFileVersionInfoSizeW");
    g_verTable.pGetFileVersionInfoW        = ResolveSym<FnGetFileVersionInfoW>(hMod, "GetFileVersionInfoW");
    g_verTable.pVerFindFileA               = ResolveSym<FnVerFindFileA>(hMod, "VerFindFileA");
    g_verTable.pVerFindFileW               = ResolveSym<FnVerFindFileW>(hMod, "VerFindFileW");
    g_verTable.pVerInstallFileA            = ResolveSym<FnVerInstallFileA>(hMod, "VerInstallFileA");
    g_verTable.pVerInstallFileW            = ResolveSym<FnVerInstallFileW>(hMod, "VerInstallFileW");
    g_verTable.pVerLanguageNameA           = ResolveSym<FnVerLanguageNameA>(hMod, "VerLanguageNameA");
    g_verTable.pVerLanguageNameW           = ResolveSym<FnVerLanguageNameW>(hMod, "VerLanguageNameW");
    g_verTable.pVerQueryValueA             = ResolveSym<FnVerQueryValueA>(hMod, "VerQueryValueA");
    g_verTable.pVerQueryValueW             = ResolveSym<FnVerQueryValueW>(hMod, "VerQueryValueW");
    return TRUE;
}

const VersionProxyTable& GetVersionProxy() noexcept {
    StartCoreFromExport();
    BOOL pending = FALSE;
    if (!InitOnceBeginInitialize(&g_versionOnce, INIT_ONCE_CHECK_ONLY, &pending, nullptr)) {
        // LoadLibrary can wait for the loader lock, so it must not run inside the INIT_ONCE
        InitOnceExecuteOnce(&g_versionOnce, &InitVersionProxyCallback, LoadRealSystemDllSafe(L"version.dll"), nullptr);
    }
    return g_verTable;
}

// System dinput8.dll function pointer table (all 5 exports: DirectInput8Create + 4 COM exports)
using FnDirectInput8Create  = HRESULT(WINAPI*)(HINSTANCE, DWORD, const GUID&, LPVOID*, LPVOID);
using FnDllCanUnloadNow     = HRESULT(WINAPI*)(void);
using FnDllGetClassObject   = HRESULT(WINAPI*)(const GUID&, const GUID&, LPVOID*);
using FnDllRegisterServer   = HRESULT(WINAPI*)(void);
using FnDllUnregisterServer = HRESULT(WINAPI*)(void);

struct DInput8ProxyTable {
    HMODULE               hMod                 = nullptr;
    FnDirectInput8Create  pDirectInput8Create  = nullptr;
    FnDllCanUnloadNow     pDllCanUnloadNow     = nullptr;
    FnDllGetClassObject   pDllGetClassObject   = nullptr;
    FnDllRegisterServer   pDllRegisterServer   = nullptr;
    FnDllUnregisterServer pDllUnregisterServer = nullptr;
};

INIT_ONCE         g_dinput8Once = INIT_ONCE_STATIC_INIT;
DInput8ProxyTable g_dinput8Table{};

BOOL CALLBACK InitDInput8ProxyCallback(PINIT_ONCE /*InitOnce*/, PVOID Parameter, PVOID* /*Context*/) {
    HMODULE hMod = static_cast<HMODULE>(Parameter);
    g_dinput8Table.hMod                 = hMod;
    g_dinput8Table.pDirectInput8Create  = ResolveSym<FnDirectInput8Create>(hMod, "DirectInput8Create");
    g_dinput8Table.pDllCanUnloadNow     = ResolveSym<FnDllCanUnloadNow>(hMod, "DllCanUnloadNow");
    g_dinput8Table.pDllGetClassObject   = ResolveSym<FnDllGetClassObject>(hMod, "DllGetClassObject");
    g_dinput8Table.pDllRegisterServer   = ResolveSym<FnDllRegisterServer>(hMod, "DllRegisterServer");
    g_dinput8Table.pDllUnregisterServer = ResolveSym<FnDllUnregisterServer>(hMod, "DllUnregisterServer");
    return TRUE;
}

const DInput8ProxyTable& GetDInput8Proxy() noexcept {
    StartCoreFromExport();
    BOOL pending = FALSE;
    if (!InitOnceBeginInitialize(&g_dinput8Once, INIT_ONCE_CHECK_ONLY, &pending, nullptr)) {
        // LoadLibrary can wait for the loader lock, so it must not run inside the INIT_ONCE
        InitOnceExecuteOnce(&g_dinput8Once, &InitDInput8ProxyCallback, LoadRealSystemDllSafe(L"dinput8.dll"), nullptr);
    }
    return g_dinput8Table;
}

} // namespace

void InitSelfModuleIdentity(HMODULE hSelf) noexcept {
    g_hSelf = hSelf;
    g_selfBase = reinterpret_cast<uintptr_t>(hSelf);
    g_selfImageSize = 0;
    if (g_selfBase == 0) return;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(g_selfBase);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x1000) {
        return;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(g_selfBase + static_cast<uintptr_t>(dos->e_lfanew));
    if (nt->Signature == IMAGE_NT_SIGNATURE) {
        g_selfImageSize = static_cast<size_t>(nt->OptionalHeader.SizeOfImage);
    }
}

HMODULE GetSelfModule() noexcept {
    return g_hSelf;
}

bool IsAddressInSelfModule(const void* addr) noexcept {
    if (!addr || g_selfBase == 0 || g_selfImageSize == 0) return false;
    const uintptr_t p = reinterpret_cast<uintptr_t>(addr);
    return p >= g_selfBase && p < (g_selfBase + g_selfImageSize);
}

void EnsureCoreBootstrapped() noexcept {
    if (g_coreReady.load(std::memory_order_acquire) ||
        g_coreDetaching.load(std::memory_order_acquire)) {
        return;
    }
    InitOnceExecuteOnce(&g_bootstrapOnce, &CoreBootstrapOnceCallback, nullptr, nullptr);
}

} // namespace ach_core

// --- Exported C Entrypoints (matched via ach_core32.def / ach_core64.def with 0 '@' decorations) ---

extern "C" {

// Ultimate-ASI-Loader entrypoint (also supports direct rename to ach_core.asi)
void __cdecl InitializeASI() {
    ach_core::StartCore();
}

int __cdecl ACH_CORE_IsUniversalEngine() {
    return 2; // v2.0 Carbon ach_core
}

uint32_t __cdecl ACH_CORE_GetCapturedCount() {
    return ach_core::GetCapturedUnlockCount();
}

uint32_t __cdecl ACH_CORE_GetRuntimeProductId() {
    return ach_core::GetResolvedProductId();
}

void __cdecl ACH_CORE_DrainNotifications() {
    ach_core::EnsureCoreBootstrapped();
    ach_core::DrainPendingModuleNotifications();
}

// --- version.dll Forwarded Exports (17) ---

BOOL WINAPI GetFileVersionInfoA(LPCSTR lptstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    const auto fn = ach_core::GetVersionProxy().pGetFileVersionInfoA;
    return fn ? fn(lptstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

BOOL WINAPI GetFileVersionInfoByHandle(DWORD dwFlags, HANDLE hFile, LPVOID* lplpData, PUINT puLen) {
    const auto fn = ach_core::GetVersionProxy().pGetFileVersionInfoByHandle;
    return fn ? fn(dwFlags, hFile, lplpData, puLen) : FALSE;
}

BOOL WINAPI GetFileVersionInfoExA(DWORD dwFlags, LPCSTR lpwstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    const auto fn = ach_core::GetVersionProxy().pGetFileVersionInfoExA;
    return fn ? fn(dwFlags, lpwstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

BOOL WINAPI GetFileVersionInfoExW(DWORD dwFlags, LPCWSTR lpwstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    const auto fn = ach_core::GetVersionProxy().pGetFileVersionInfoExW;
    return fn ? fn(dwFlags, lpwstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

DWORD WINAPI GetFileVersionInfoSizeA(LPCSTR lptstrFilename, LPDWORD lpdwHandle) {
    const auto fn = ach_core::GetVersionProxy().pGetFileVersionInfoSizeA;
    return fn ? fn(lptstrFilename, lpdwHandle) : 0;
}

DWORD WINAPI GetFileVersionInfoSizeExA(DWORD dwFlags, LPCSTR lpwstrFilename, LPDWORD lpdwHandle) {
    const auto fn = ach_core::GetVersionProxy().pGetFileVersionInfoSizeExA;
    return fn ? fn(dwFlags, lpwstrFilename, lpdwHandle) : 0;
}

DWORD WINAPI GetFileVersionInfoSizeExW(DWORD dwFlags, LPCWSTR lpwstrFilename, LPDWORD lpdwHandle) {
    const auto fn = ach_core::GetVersionProxy().pGetFileVersionInfoSizeExW;
    return fn ? fn(dwFlags, lpwstrFilename, lpdwHandle) : 0;
}

DWORD WINAPI GetFileVersionInfoSizeW(LPCWSTR lptstrFilename, LPDWORD lpdwHandle) {
    const auto fn = ach_core::GetVersionProxy().pGetFileVersionInfoSizeW;
    return fn ? fn(lptstrFilename, lpdwHandle) : 0;
}

BOOL WINAPI GetFileVersionInfoW(LPCWSTR lptstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    const auto fn = ach_core::GetVersionProxy().pGetFileVersionInfoW;
    return fn ? fn(lptstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

DWORD WINAPI VerFindFileA(DWORD uFlags, LPCSTR szFileName, LPCSTR szWinDir, LPCSTR szAppDir, LPSTR szCurDir, PUINT lpuCurDirLen, LPSTR szDestDir, PUINT lpuDestDirLen) {
    const auto fn = ach_core::GetVersionProxy().pVerFindFileA;
    return fn ? fn(uFlags, szFileName, szWinDir, szAppDir, szCurDir, lpuCurDirLen, szDestDir, lpuDestDirLen) : 0;
}

DWORD WINAPI VerFindFileW(DWORD uFlags, LPCWSTR szFileName, LPCWSTR szWinDir, LPCWSTR szAppDir, LPWSTR szCurDir, PUINT lpuCurDirLen, LPWSTR szDestDir, PUINT lpuDestDirLen) {
    const auto fn = ach_core::GetVersionProxy().pVerFindFileW;
    return fn ? fn(uFlags, szFileName, szWinDir, szAppDir, szCurDir, lpuCurDirLen, szDestDir, lpuDestDirLen) : 0;
}

DWORD WINAPI VerInstallFileA(DWORD uFlags, LPCSTR szSrcFileName, LPCSTR szDestFileName, LPCSTR szSrcDir, LPCSTR szDestDir, LPCSTR szCurDir, LPSTR szTmpFile, PUINT lpuTmpFileLen) {
    const auto fn = ach_core::GetVersionProxy().pVerInstallFileA;
    return fn ? fn(uFlags, szSrcFileName, szDestFileName, szSrcDir, szDestDir, szCurDir, szTmpFile, lpuTmpFileLen) : 0;
}

DWORD WINAPI VerInstallFileW(DWORD uFlags, LPCWSTR szSrcFileName, LPCWSTR szDestFileName, LPCWSTR szSrcDir, LPCWSTR szDestDir, LPCWSTR szCurDir, LPWSTR szTmpFile, PUINT lpuTmpFileLen) {
    const auto fn = ach_core::GetVersionProxy().pVerInstallFileW;
    return fn ? fn(uFlags, szSrcFileName, szDestFileName, szSrcDir, szDestDir, szCurDir, szTmpFile, lpuTmpFileLen) : 0;
}

DWORD WINAPI VerLanguageNameA(DWORD wLang, LPSTR szLang, DWORD nSize) {
    const auto fn = ach_core::GetVersionProxy().pVerLanguageNameA;
    return fn ? fn(wLang, szLang, nSize) : 0;
}

DWORD WINAPI VerLanguageNameW(DWORD wLang, LPWSTR szLang, DWORD nSize) {
    const auto fn = ach_core::GetVersionProxy().pVerLanguageNameW;
    return fn ? fn(wLang, szLang, nSize) : 0;
}

BOOL WINAPI VerQueryValueA(LPCVOID pBlock, LPCSTR lpSubBlock, LPVOID* lplpBuffer, PUINT puLen) {
    const auto fn = ach_core::GetVersionProxy().pVerQueryValueA;
    return fn ? fn(pBlock, lpSubBlock, lplpBuffer, puLen) : FALSE;
}

BOOL WINAPI VerQueryValueW(LPCVOID pBlock, LPCWSTR lpSubBlock, LPVOID* lplpBuffer, PUINT puLen) {
    const auto fn = ach_core::GetVersionProxy().pVerQueryValueW;
    return fn ? fn(pBlock, lpSubBlock, lplpBuffer, puLen) : FALSE;
}

// --- dinput8.dll Forwarded Exports (5: DirectInput8Create + 4 PRIVATE COM Exports) ---

HRESULT WINAPI DirectInput8Create(HINSTANCE hinst, DWORD dwVersion, const GUID& riidltf, LPVOID* ppvOut, LPVOID punkOuter) {
    const auto fn = ach_core::GetDInput8Proxy().pDirectInput8Create;
    return fn ? fn(hinst, dwVersion, riidltf, ppvOut, punkOuter) : E_FAIL;
}

HRESULT WINAPI DllCanUnloadNow() {
    const auto fn = ach_core::GetDInput8Proxy().pDllCanUnloadNow;
    return fn ? fn() : S_FALSE;
}

HRESULT WINAPI DllGetClassObject(const GUID& rclsid, const GUID& riid, LPVOID* ppv) {
    const auto fn = ach_core::GetDInput8Proxy().pDllGetClassObject;
    return fn ? fn(rclsid, riid, ppv) : CLASS_E_CLASSNOTAVAILABLE;
}

HRESULT WINAPI DllRegisterServer() {
    const auto fn = ach_core::GetDInput8Proxy().pDllRegisterServer;
    return fn ? fn() : E_UNEXPECTED;
}

HRESULT WINAPI DllUnregisterServer() {
    const auto fn = ach_core::GetDInput8Proxy().pDllUnregisterServer;
    return fn ? fn() : E_UNEXPECTED;
}

} // extern "C"

// --- Lock-Safe DllMain ---
// Strictly ZERO LoadLibrary, GetProcAddress, hook installation, mutex locking, or file I/O inside DllMain!

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpvReserved) {
    switch (ul_reason_for_call) {
        case DLL_PROCESS_ATTACH: {
            ach_core::InitSelfModuleIdentity(hModule);
            DisableThreadLibraryCalls(hModule);

            // Spawn a short-lived bootstrap thread that runs as soon as OS Loader Lock releases,
            // then immediately exits via FreeLibraryAndExitThread.
            HMODULE hPin = nullptr;
            if (GetModuleHandleExW(
                    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                    reinterpret_cast<LPCWSTR>(&ach_core::DeferredBootstrapWorkerThread),
                    &hPin)) {
                HANDLE hThread = CreateThread(
                    nullptr, 0, &ach_core::DeferredBootstrapWorkerThread, hPin, 0, nullptr
                );
                if (hThread != nullptr) {
                    ach_core::g_workerStarted.store(true, std::memory_order_release);
                    CloseHandle(hThread);
                } else if (hPin != nullptr) {
                    FreeLibrary(hPin);
                }
            }
            return TRUE;
        }

        case DLL_PROCESS_DETACH: {
            ach_core::g_coreDetaching.store(true, std::memory_order_release);
            if (lpvReserved != nullptr) {
                ach_core::MarkHookEngineExiting();
                // Process termination (e.g. Far Cry 6 ntdll.dll exit teardown):
                // Arbitrary threads may be terminated mid-flight. Skip ALL unhooking, FreeLibrary, and heap teardown!
                return TRUE;
            }
            // Explicit FreeLibrary() unload only:
            ach_core::ShutdownHookEngineCleanly();
            if (ach_core::g_verTable.hMod != nullptr) {
                FreeLibrary(ach_core::g_verTable.hMod);
                ach_core::g_verTable.hMod = nullptr;
            }
            if (ach_core::g_dinput8Table.hMod != nullptr) {
                FreeLibrary(ach_core::g_dinput8Table.hMod);
                ach_core::g_dinput8Table.hMod = nullptr;
            }
            return TRUE;
        }

        default:
            return TRUE;
    }
}
