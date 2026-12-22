#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN64
static const char* kArchName = "x64";
static const char* kDefaultLoaderName = "uplay_r1_loader64.dll";
static const wchar_t* const kCandidateLoaderModulesW[] = {
    L"uplay_r1_loader64.dll",
    L"upc_r1_loader64.dll",
};
#else
static const char* kArchName = "x86";
static const char* kDefaultLoaderName = "uplay_r1_loader.dll";
static const wchar_t* const kCandidateLoaderModulesW[] = {
    L"uplay_r1_loader.dll",
    L"upc_r1_loader.dll",
};
#endif

static const char* const kTargetImportLoaderNames[] = {
    "uplay_r1_loader64.dll",
    "uplay_r1_loader.dll",
    "upc_r1_loader64.dll",
    "upc_r1_loader.dll",
};

// Uplay R1 C API prototypes (__cdecl across both x86 and x64)
typedef int(__cdecl* FnVoidInt)(void);
typedef int(__cdecl* FnStartup)(unsigned int, unsigned int, const char*);
typedef int(__cdecl* FnEarnAchievement)(unsigned int, void*);
typedef int(__cdecl* FnAchWrite)(unsigned int);
typedef int(__cdecl* FnSetActionsCompleted)(const char**, unsigned int, void*);

// System version.dll WINAPI (__stdcall) prototypes (all 17 Windows version.dll exports)
typedef WINBOOL(WINAPI* FnGetFileVersionInfoA)(LPCSTR, DWORD, DWORD, LPVOID);
typedef WINBOOL(WINAPI* FnGetFileVersionInfoByHandle)(DWORD, HANDLE, LPVOID*, PUINT);
typedef WINBOOL(WINAPI* FnGetFileVersionInfoExA)(DWORD, LPCSTR, DWORD, DWORD, LPVOID);
typedef WINBOOL(WINAPI* FnGetFileVersionInfoExW)(DWORD, LPCWSTR, DWORD, DWORD, LPVOID);
typedef DWORD(WINAPI* FnGetFileVersionInfoSizeA)(LPCSTR, LPDWORD);
typedef DWORD(WINAPI* FnGetFileVersionInfoSizeExA)(DWORD, LPCSTR, LPDWORD);
typedef DWORD(WINAPI* FnGetFileVersionInfoSizeExW)(DWORD, LPCWSTR, LPDWORD);
typedef DWORD(WINAPI* FnGetFileVersionInfoSizeW)(LPCWSTR, LPDWORD);
typedef WINBOOL(WINAPI* FnGetFileVersionInfoW)(LPCWSTR, DWORD, DWORD, LPVOID);
typedef DWORD(WINAPI* FnVerFindFileA)(DWORD, LPSTR, LPSTR, LPSTR, LPSTR, PUINT, LPSTR, PUINT);
typedef DWORD(WINAPI* FnVerFindFileW)(DWORD, LPWSTR, LPWSTR, LPWSTR, LPWSTR, PUINT, LPWSTR, PUINT);
typedef DWORD(WINAPI* FnVerInstallFileA)(DWORD, LPSTR, LPSTR, LPSTR, LPSTR, LPSTR, LPSTR, PUINT);
typedef DWORD(WINAPI* FnVerInstallFileW)(DWORD, LPWSTR, LPWSTR, LPWSTR, LPWSTR, LPWSTR, LPWSTR, PUINT);
typedef DWORD(WINAPI* FnVerLanguageNameA)(DWORD, LPSTR, DWORD);
typedef DWORD(WINAPI* FnVerLanguageNameW)(DWORD, LPWSTR, DWORD);
typedef WINBOOL(WINAPI* FnVerQueryValueA)(LPCVOID, LPCSTR, LPVOID*, PUINT);
typedef WINBOOL(WINAPI* FnVerQueryValueW)(LPCVOID, LPCWSTR, LPVOID*, PUINT);

static HMODULE g_hSelf = nullptr;
static uintptr_t g_selfBase = 0;
static size_t g_selfImageSize = 0;
static std::atomic<HMODULE> g_hSysVersion{nullptr};
static std::mutex g_mtx;

static std::wstring g_dllDirW;
static std::string g_dllNameUtf8;
static std::string g_exeNameUtf8;
static std::string g_detectedLoaderName = kDefaultLoaderName;
static std::atomic<bool> g_detectedLoaderLoaded{false};

static std::string g_steamAppId;
static std::string g_keyPrefix;
static std::wstring g_customJsonDirW;
static int g_idOffset = 0;
static bool g_writeGSE = true;
static bool g_writeGoldberg = false;
static bool g_writeCodex = false;
static bool g_enableLog = true;
// The debug log never grows past this. A log left full by an earlier run is restarted on the first write.
static const LONGLONG kMaxLogBytes = 1024 * 1024;
static bool g_logSizeChecked = false;
static bool g_earlyLogReady = false;
static std::map<long long, std::string> g_achMap;
static std::map<std::string, std::string> g_actionMap;
static HANDLE g_stopHookEvent = nullptr;

// Original Uplay R1 function pointers saved from main EXE's IAT (never modifying loader DLL memory)
static std::atomic<FnEarnAchievement> g_origEarnAchievement{nullptr};
static std::atomic<FnAchWrite> g_origAchWrite{nullptr};
static std::atomic<FnSetActionsCompleted> g_origSetActionsCompleted{nullptr};
static std::atomic<FnStartup> g_origStartup{nullptr};
static std::atomic<FnVoidInt> g_origInit{nullptr};
static std::atomic<FnVoidInt> g_origQuit{nullptr};

// Per-thread RAII re-entrancy guard
static thread_local int g_tlsReentryDepth = 0;

struct ScopedReentryGuard {
    ScopedReentryGuard() noexcept { ++g_tlsReentryDepth; }
    ~ScopedReentryGuard() noexcept { --g_tlsReentryDepth; }
    ScopedReentryGuard(const ScopedReentryGuard&) = delete;
    ScopedReentryGuard& operator=(const ScopedReentryGuard&) = delete;
};

template <typename FnPtr>
static FnPtr LookupProc(HMODULE hMod, const char* symName) {
    return hMod ? reinterpret_cast<FnPtr>(reinterpret_cast<void*>(GetProcAddress(hMod, symName))) : nullptr;
}

static void EnsureHooksOnCallerThread();

static HMODULE GetSystemVersionModule() {
    EnsureHooksOnCallerThread();
    HMODULE cached = g_hSysVersion.load(std::memory_order_acquire);
    if (cached != nullptr) {
        return cached;
    }
    wchar_t sysDir[MAX_PATH] = {0};
    UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        return nullptr;
    }
    std::wstring fullPath = std::wstring(sysDir, n) + L"\\version.dll";
    // Load strictly outside any mutex so Loader Lock -> mutex lock inversion cannot occur
    HMODULE loaded = LoadLibraryW(fullPath.c_str());
    if (loaded == nullptr || loaded == g_hSelf) {
        return nullptr;
    }
    HMODULE expected = nullptr;
    if (g_hSysVersion.compare_exchange_strong(
            expected, loaded, std::memory_order_acq_rel, std::memory_order_acquire)) {
        return loaded;
    }
    FreeLibrary(loaded);
    return expected;
}

static std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return "";
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), &out[0], needed, nullptr, nullptr);
    return out;
}

static std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) {
        needed = MultiByteToWideChar(CP_ACP, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
        if (needed <= 0) return L"";
        std::wstring out(static_cast<size_t>(needed), L'\0');
        MultiByteToWideChar(CP_ACP, 0, s.c_str(), static_cast<int>(s.size()), &out[0], needed);
        return out;
    }
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &out[0], needed);
    return out;
}

static void StripUtf8Bom(std::string& s) {
    if (s.size() >= 3 &&
        static_cast<unsigned char>(s[0]) == 0xEF &&
        static_cast<unsigned char>(s[1]) == 0xBB &&
        static_cast<unsigned char>(s[2]) == 0xBF) {
        s.erase(0, 3);
    }
}

static std::string Trim(const std::string& s) {
    size_t start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}

static std::string FormatHexPtr(uintptr_t addr) {
    char buf[32] = {0};
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(addr));
    return std::string(buf);
}

static void EnsureDirectoriesW(const std::wstring& path) {
    for (size_t i = 0; i < path.size(); ++i) {
        if (path[i] == L'\\' || path[i] == L'/') {
            if (i > 2) {
                std::wstring sub = path.substr(0, i);
                CreateDirectoryW(sub.c_str(), nullptr);
            }
        }
    }
    CreateDirectoryW(path.c_str(), nullptr);
}

static void WriteLog(const std::string& msg) {
    if (!g_enableLog || g_dllDirW.empty()) return;
    std::wstring logPath = g_dllDirW + L"\\uplay_ach_debug.log";
    HANDLE hFile = CreateFileW(
        logPath.c_str(),
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );
    if (hFile == INVALID_HANDLE_VALUE) return;
    LARGE_INTEGER logSize{};
    if (GetFileSizeEx(hFile, &logSize) && logSize.QuadPart >= kMaxLogBytes) {
        CloseHandle(hFile);
        if (g_logSizeChecked) return;
        g_logSizeChecked = true;
        hFile = CreateFileW(
            logPath.c_str(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            TRUNCATE_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            nullptr
        );
        if (hFile == INVALID_HANDLE_VALUE) return;
    }
    g_logSizeChecked = true;

    SYSTEMTIME st{};
    GetLocalTime(&st);
    char tsBuf[64] = {0};
    std::snprintf(
        tsBuf,
        sizeof(tsBuf),
        "[%04u-%02u-%02u %02u:%02u:%02u][%s] ",
        static_cast<unsigned>(st.wYear),
        static_cast<unsigned>(st.wMonth),
        static_cast<unsigned>(st.wDay),
        static_cast<unsigned>(st.wHour),
        static_cast<unsigned>(st.wMinute),
        static_cast<unsigned>(st.wSecond),
        kArchName
    );
    std::string line = std::string(tsBuf) + msg + "\r\n";
    DWORD written = 0;
    WriteFile(hFile, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
    CloseHandle(hFile);
}

static bool ParseBool(const std::string& val) {
    return (val == "1" || val == "true" || val == "True" || val == "TRUE");
}

static void LoadConfig() {
    std::wstring cfgPath = g_dllDirW + L"\\uplay_ach_map.ini";
    std::ifstream f(cfgPath.c_str());
    if (!f.is_open()) {
        cfgPath = g_dllDirW + L"\\fc3_ach_map.ini";
        f.open(cfgPath.c_str());
        if (!f.is_open()) return;
    }

    std::string line, section;
    bool firstLine = true;
    while (std::getline(f, line)) {
        if (firstLine) {
            firstLine = false;
            StripUtf8Bom(line);
        }
        line = Trim(line);
        if (line.empty() || line[0] == ';' || line[0] == '#') continue;
        if (line.front() == '[' && line.back() == ']') {
            section = Trim(line.substr(1, line.size() - 2));
            continue;
        }
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = Trim(line.substr(0, eq));
        std::string val = Trim(line.substr(eq + 1));

        if (section == "Settings") {
            if (key == "SteamAppId" && !val.empty()) g_steamAppId = val;
            else if (key == "KeyPrefix") g_keyPrefix = val;
            else if (key == "WriteGSE") g_writeGSE = ParseBool(val);
            else if (key == "WriteGoldberg") g_writeGoldberg = ParseBool(val);
            else if (key == "WriteCodex") g_writeCodex = ParseBool(val);
            else if (key == "CustomJsonDir") g_customJsonDirW = Utf8ToWide(val);
            else if (key == "DebugLog") g_enableLog = ParseBool(val);
            else if (key == "IdOffset") {
                try { g_idOffset = std::stoi(val); } catch (...) {}
            }
        } else if (section == "Map" || section == "Achievements") {
            try {
                long long id = std::stoll(key);
                if (!val.empty()) g_achMap[id] = val;
            } catch (...) {}
        } else if (section == "ActionMap") {
            if (!key.empty() && !val.empty()) {
                g_actionMap[key] = val;
            }
        }
    }
}

static void InitSelfBounds(HMODULE hMod) noexcept {
    g_selfBase = reinterpret_cast<uintptr_t>(hMod);
    g_selfImageSize = 0;
    if (g_selfBase == 0) {
        return;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(g_selfBase);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x1000) {
        return;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(
        g_selfBase + static_cast<uintptr_t>(dos->e_lfanew)
    );
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return;
    }
    g_selfImageSize = static_cast<size_t>(nt->OptionalHeader.SizeOfImage);
}

static bool IsAddressInsideSelf(const void* addr) noexcept {
    if (addr == nullptr || g_selfBase == 0 || g_selfImageSize == 0) {
        return false;
    }
    uintptr_t ptr = reinterpret_cast<uintptr_t>(addr);
    return ptr >= g_selfBase && ptr < (g_selfBase + g_selfImageSize);
}

struct LoaderProbeSnapshot {
    bool loaderLoaded = false;
    std::string loaderName;
    HMODULE hExe = nullptr;
};

// Strictly unlocked module probe: NEVER call this while holding g_mtx.
static LoaderProbeSnapshot ProbeModulesUnlocked() {
    LoaderProbeSnapshot snap{};
    snap.hExe = GetModuleHandleW(nullptr);
    for (const wchar_t* modName : kCandidateLoaderModulesW) {
        HMODULE hMod = GetModuleHandleW(modName);
        if (hMod != nullptr) {
            snap.loaderLoaded = true;
            snap.loaderName = WideToUtf8(modName);
            g_detectedLoaderLoaded.store(true, std::memory_order_release);
            break;
        }
    }
    return snap;
}

static void PublishLoaderProbeLocked(const LoaderProbeSnapshot& probe) {
    if (probe.loaderLoaded) {
        g_detectedLoaderLoaded.store(true, std::memory_order_release);
        if (!probe.loaderName.empty()) {
            g_detectedLoaderName = probe.loaderName;
        }
    }
}

static void InitEarlyLoggerLocked(const LoaderProbeSnapshot& probe) {
    PublishLoaderProbeLocked(probe);
    if (g_earlyLogReady) return;
    g_earlyLogReady = true;

    std::vector<wchar_t> pathBuf(4096, L'\0');
    DWORD n = GetModuleFileNameW(g_hSelf, &pathBuf[0], static_cast<DWORD>(pathBuf.size() - 1));
    std::wstring fullPath(n > 0 ? std::wstring(&pathBuf[0], n) : L"");
    size_t slash = fullPath.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        g_dllDirW = fullPath.substr(0, slash);
        g_dllNameUtf8 = WideToUtf8(fullPath.substr(slash + 1));
    } else {
        g_dllNameUtf8 = WideToUtf8(fullPath);
    }

    std::vector<wchar_t> exeBuf(4096, L'\0');
    DWORD en = GetModuleFileNameW(nullptr, &exeBuf[0], static_cast<DWORD>(exeBuf.size() - 1));
    if (en > 0) {
        std::wstring exeFull(&exeBuf[0], en);
        size_t eslash = exeFull.find_last_of(L"\\/");
        g_exeNameUtf8 = WideToUtf8(eslash != std::wstring::npos ? exeFull.substr(eslash + 1) : exeFull);
    } else {
        g_exeNameUtf8 = "main.exe";
    }

    LoadConfig();
    bool isLoaded = g_detectedLoaderLoaded.load(std::memory_order_acquire);

    WriteLog("DLL loaded: Self=" + g_dllNameUtf8 +
             " | Base=" + FormatHexPtr(g_selfBase) +
             " | Orig=" + g_detectedLoaderName +
             " (" + (isLoaded ? "LOADED" : "LAZY") + ")" +
             " | SteamAppId=" + (g_steamAppId.empty() ? "(not set)" : g_steamAppId) +
             " | WriteGSE=" + (g_writeGSE ? "1" : "0") +
             " | WriteGoldberg=" + (g_writeGoldberg ? "1" : "0") +
             " | MapEntries=" + std::to_string(g_achMap.size()) +
             " | IdOffset=" + std::to_string(g_idOffset) +
             " | Mode=SIDELOAD_IAT(" + g_exeNameUtf8 + ")");
}

static std::wstring GetAppDataPathW() {
    wchar_t buf[MAX_PATH] = {0};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, buf))) {
        return std::wstring(buf);
    }
    const wchar_t* env = _wgetenv(L"APPDATA");
    return env ? std::wstring(env) : L"";
}

static std::wstring GetPublicDocsPathW() {
    wchar_t buf[MAX_PATH] = {0};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_DOCUMENTS, nullptr, 0, buf))) {
        return std::wstring(buf);
    }
    return L"C:\\Users\\Public\\Documents";
}

static bool ReadGoldbergJson(const std::wstring& filePath, std::map<std::string, long long>& result) {
    result.clear();
    std::ifstream f(filePath.c_str(), std::ios::binary);
    if (!f.is_open()) return true;

    std::stringstream ss;
    ss << f.rdbuf();
    std::string raw = ss.str();
    StripUtf8Bom(raw);
    std::string content = Trim(raw);
    if (content.empty()) return true;
    if (content.front() != '{' || content.back() != '}') {
        return false;
    }

    size_t pos = 0;
    while (true) {
        size_t q1 = content.find('"', pos);
        if (q1 == std::string::npos) break;
        size_t q2 = content.find('"', q1 + 1);
        if (q2 == std::string::npos) break;
        std::string key = content.substr(q1 + 1, q2 - q1 - 1);

        size_t braceOpen = content.find('{', q2);
        if (braceOpen == std::string::npos) break;
        size_t colon = content.find(':', q2);
        if (colon != std::string::npos && colon < braceOpen) {
            size_t braceClose = content.find('}', braceOpen);
            if (braceClose == std::string::npos) break;
            std::string block = content.substr(braceOpen, braceClose - braceOpen + 1);

            if (block.find("\"earned\"") != std::string::npos && block.find("true") != std::string::npos) {
                long long ts = static_cast<long long>(std::time(nullptr));
                size_t et = block.find("\"earned_time\"");
                if (et != std::string::npos) {
                    size_t c = block.find(':', et);
                    if (c != std::string::npos) {
                        try {
                            ts = std::stoll(Trim(block.substr(c + 1)));
                        } catch (...) {}
                    }
                }
                result[key] = ts;
            }
            pos = braceClose + 1;
        } else {
            pos = q2 + 1;
        }
    }
    return true;
}

static bool AtomicMoveWithRetryW(const std::wstring& srcPath, const std::wstring& dstPath) {
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (MoveFileExW(srcPath.c_str(), dstPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            return true;
        }
        DWORD err = GetLastError();
        if (err != ERROR_ACCESS_DENIED && err != ERROR_SHARING_VIOLATION && err != ERROR_LOCK_VIOLATION) {
            return false;
        }
        Sleep(static_cast<DWORD>(15 * (attempt + 1)));
    }
    return false;
}

static bool AtomicReplaceWithRetryW(const std::wstring& tmpPath, const std::wstring& dstPath) {
    if (AtomicMoveWithRetryW(tmpPath, dstPath)) {
        return true;
    }
    if (CopyFileW(tmpPath.c_str(), dstPath.c_str(), FALSE)) {
        DeleteFileW(tmpPath.c_str());
        return true;
    }
    DeleteFileW(tmpPath.c_str());
    return false;
}

enum class SaveJsonStatus {
    Wrote,
    AlreadyEarned,
    Failed,
};

static SaveJsonStatus SaveGoldbergJsonToDirW(const std::wstring& dir, const std::string& achApiName) {
    EnsureDirectoriesW(dir);
    std::wstring filePath = dir + L"\\achievements.json";
    std::wstring tmpPath = dir + L"\\achievements.json.tmp";

    std::map<std::string, long long> earned;
    if (!ReadGoldbergJson(filePath, earned)) {
        long long ts = static_cast<long long>(std::time(nullptr));
        std::wstring quarantinePath = filePath + L".corrupt-" + std::to_wstring(ts);
        if (GetFileAttributesW(quarantinePath.c_str()) != INVALID_FILE_ATTRIBUTES) {
            quarantinePath += L"-" + std::to_wstring(GetTickCount64());
        }
        if (!AtomicMoveWithRetryW(filePath, quarantinePath)) {
            WriteLog("ERROR: Corrupt achievements.json could not be moved to quarantine (" +
                     WideToUtf8(quarantinePath) + ", err=" + std::to_string(GetLastError()) +
                     "); aborted overwrite.");
            return SaveJsonStatus::Failed;
        }
        WriteLog("WARNING: Quarantined corrupt achievements.json to " +
                 WideToUtf8(quarantinePath) + "; continuing with fresh map.");
        earned.clear();
    }
    if (earned.find(achApiName) != earned.end()) {
        return SaveJsonStatus::AlreadyEarned;
    }
    earned[achApiName] = static_cast<long long>(std::time(nullptr));

    {
        std::ofstream out(tmpPath.c_str(), std::ios::trunc | std::ios::binary);
        if (!out.is_open()) return SaveJsonStatus::Failed;
        out << "{\n";
        size_t idx = 0;
        for (const auto& kv : earned) {
            out << "  \"" << kv.first << "\": {\n";
            out << "    \"earned\": true,\n";
            out << "    \"earned_time\": " << kv.second << "\n";
            out << "  }" << (++idx < earned.size() ? "," : "") << "\n";
        }
        out << "}\n";
        out.flush();
        if (!out.good()) {
            out.close();
            DeleteFileW(tmpPath.c_str());
            return SaveJsonStatus::Failed;
        }
    }

    if (!AtomicReplaceWithRetryW(tmpPath, filePath)) {
        return SaveJsonStatus::Failed;
    }
    if (GetFileAttributesW(filePath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return SaveJsonStatus::Failed;
    }
    return SaveJsonStatus::Wrote;
}

static void SaveCodexIni(const std::string& achApiName) {
    std::wstring dir = GetPublicDocsPathW() + L"\\Steam\\CODEX\\" + Utf8ToWide(g_steamAppId);
    EnsureDirectoriesW(dir);
    std::wstring filePath = dir + L"\\achievements.ini";

    std::ifstream in(filePath.c_str());
    std::string existing;
    if (in.is_open()) {
        std::stringstream ss;
        ss << in.rdbuf();
        existing = ss.str();
        in.close();
    }
    std::string header = "[" + achApiName + "]";
    if (existing.find(header) != std::string::npos) return;

    long long ts = static_cast<long long>(std::time(nullptr));
    std::ofstream out(filePath.c_str(), std::ios::app);
    if (!out.is_open()) return;
    out << header << "\n";
    out << "Achieved=1\n";
    out << "CurProgress=0\n";
    out << "MaxProgress=0\n";
    out << "UnlockTime=" << ts << "\n\n";
}

static void LogSaveJsonOutcome(const char* targetLabel, const std::wstring& dir, const std::string& apiName, SaveJsonStatus st) {
    std::string targetFile = WideToUtf8(dir) + "\\achievements.json (" + apiName + ")";
    if (st == SaveJsonStatus::Wrote) {
        WriteLog(std::string("Wrote ") + targetLabel + " -> " + targetFile);
    } else if (st == SaveJsonStatus::AlreadyEarned) {
        WriteLog(std::string(targetLabel) + " already unlocked -> " + targetFile);
    } else {
        WriteLog(std::string("ERROR: Failed to write ") + targetLabel + " -> " + targetFile);
    }
}

static void WriteAchievementTargetsLocked(const std::string& apiName) {
    if (g_steamAppId.empty()) {
        WriteLog("WARNING: SteamAppId is empty in uplay_ach_map.ini! Cannot write achievement: " + apiName);
        return;
    }

    std::wstring appIdW = Utf8ToWide(g_steamAppId);
    std::wstring appDataW = GetAppDataPathW();
    if (g_writeGSE && !appDataW.empty()) {
        std::wstring gseDir = appDataW + L"\\GSE Saves\\" + appIdW;
        SaveJsonStatus st = SaveGoldbergJsonToDirW(gseDir, apiName);
        LogSaveJsonOutcome("GSE Saves", gseDir, apiName, st);
    }
    if (g_writeGoldberg && !appDataW.empty()) {
        std::wstring gbDir = appDataW + L"\\Goldberg SteamEmu Saves\\" + appIdW;
        SaveJsonStatus st = SaveGoldbergJsonToDirW(gbDir, apiName);
        LogSaveJsonOutcome("Goldberg Saves", gbDir, apiName, st);
    }
    if (!g_customJsonDirW.empty()) {
        SaveJsonStatus st = SaveGoldbergJsonToDirW(g_customJsonDirW, apiName);
        LogSaveJsonOutcome("Custom JSON", g_customJsonDirW, apiName, st);
    }
    if (g_writeCodex) {
        SaveCodexIni(apiName);
    }
}

static void RecordAchievementLocked(unsigned int achId, const char* sourceFn) {
    long long mappedId = static_cast<long long>(achId) + g_idOffset;
    std::string apiName;
    auto it = g_achMap.find(mappedId);
    if (it != g_achMap.end()) {
        apiName = it->second;
    } else if (!g_keyPrefix.empty()) {
        apiName = g_keyPrefix + std::to_string(mappedId);
    } else {
        apiName = "Achievement_" + std::to_string(mappedId);
    }

    WriteLog(std::string(sourceFn) + " -> RawID=" + std::to_string(achId) +
             " | MappedID=" + std::to_string(mappedId) + " -> Key=" + apiName);

    WriteAchievementTargetsLocked(apiName);
}

// --- IAT Hook Replacement Handlers (forward to untouched ALI213 / original loader) ---

static LoaderProbeSnapshot ProbeIfNeededUnlocked() {
    if (g_detectedLoaderLoaded.load(std::memory_order_acquire)) {
        LoaderProbeSnapshot fast{};
        fast.loaderLoaded = true;
        return fast;
    }
    return ProbeModulesUnlocked();
}

static int __cdecl Hook_UPLAY_ACH_EarnAchievement(unsigned int aAchievementId, void* aOverlapped) {
    FnEarnAchievement orig = g_origEarnAchievement.load(std::memory_order_acquire);
    if (g_tlsReentryDepth > 0) {
        return orig ? orig(aAchievementId, aOverlapped) : 1;
    }
    LoaderProbeSnapshot probe = ProbeIfNeededUnlocked();
    {
        ScopedReentryGuard guard;
        std::lock_guard<std::mutex> lock(g_mtx);
        InitEarlyLoggerLocked(probe);
        RecordAchievementLocked(aAchievementId, "UPLAY_ACH_EarnAchievement");
    }
    return orig ? orig(aAchievementId, aOverlapped) : 1;
}

static int __cdecl Hook_UPLAY_ACH_Write(unsigned int aAchievementId) {
    FnAchWrite orig = g_origAchWrite.load(std::memory_order_acquire);
    if (g_tlsReentryDepth > 0) {
        return orig ? orig(aAchievementId) : 1;
    }
    LoaderProbeSnapshot probe = ProbeIfNeededUnlocked();
    {
        ScopedReentryGuard guard;
        std::lock_guard<std::mutex> lock(g_mtx);
        InitEarlyLoggerLocked(probe);
        RecordAchievementLocked(aAchievementId, "UPLAY_ACH_Write");
    }
    return orig ? orig(aAchievementId) : 1;
}

static int __cdecl Hook_UPLAY_WIN_SetActionsCompleted(
    const char** aActionIdsUtf8,
    unsigned int aActionIdsCount,
    void* aOverlapped
) {
    FnSetActionsCompleted orig = g_origSetActionsCompleted.load(std::memory_order_acquire);
    if (g_tlsReentryDepth > 0) {
        return orig ? orig(aActionIdsUtf8, aActionIdsCount, aOverlapped) : 1;
    }
    LoaderProbeSnapshot probe = ProbeIfNeededUnlocked();
    {
        ScopedReentryGuard guard;
        std::lock_guard<std::mutex> lock(g_mtx);
        InitEarlyLoggerLocked(probe);
        if (aActionIdsUtf8 && aActionIdsCount > 0) {
            std::string joined;
            for (unsigned int i = 0; i < aActionIdsCount; ++i) {
                if (i > 0) joined += ", ";
                std::string act = aActionIdsUtf8[i] ? aActionIdsUtf8[i] : "(null)";
                joined += act;
                auto it = g_actionMap.find(act);
                if (it != g_actionMap.end()) {
                    WriteLog("ActionMap match: " + act + " -> " + it->second);
                    WriteAchievementTargetsLocked(it->second);
                }
            }
            WriteLog("UPLAY_WIN_SetActionsCompleted -> " + joined);
        }
    }
    return orig ? orig(aActionIdsUtf8, aActionIdsCount, aOverlapped) : 1;
}

static int __cdecl Hook_UPLAY_Startup(
    unsigned int aUplayId,
    unsigned int aGameVersion,
    const char* aLanguageCountryCodeUtf8
) {
    FnStartup orig = g_origStartup.load(std::memory_order_acquire);
    if (g_tlsReentryDepth > 0) {
        return orig ? orig(aUplayId, aGameVersion, aLanguageCountryCodeUtf8) : 0;
    }
    LoaderProbeSnapshot probe = ProbeIfNeededUnlocked();
    {
        ScopedReentryGuard guard;
        std::lock_guard<std::mutex> lock(g_mtx);
        InitEarlyLoggerLocked(probe);
        std::string lang = aLanguageCountryCodeUtf8 ? aLanguageCountryCodeUtf8 : "(null)";
        WriteLog("UPLAY_Startup called -> UplayId=" + std::to_string(aUplayId) +
                 " | GameVersion=" + std::to_string(aGameVersion) +
                 " | Lang=" + lang);
    }
    return orig ? orig(aUplayId, aGameVersion, aLanguageCountryCodeUtf8) : 0;
}

static int __cdecl Hook_UPLAY_Init() {
    FnVoidInt orig = g_origInit.load(std::memory_order_acquire);
    if (g_tlsReentryDepth > 0) {
        return orig ? orig() : 1;
    }
    LoaderProbeSnapshot probe = ProbeIfNeededUnlocked();
    {
        ScopedReentryGuard guard;
        std::lock_guard<std::mutex> lock(g_mtx);
        InitEarlyLoggerLocked(probe);
        WriteLog("UPLAY_Init called.");
    }
    return orig ? orig() : 1;
}

static int __cdecl Hook_UPLAY_Quit() {
    FnVoidInt orig = g_origQuit.load(std::memory_order_acquire);
    if (g_tlsReentryDepth > 0) {
        return orig ? orig() : 1;
    }
    LoaderProbeSnapshot probe = ProbeIfNeededUnlocked();
    {
        ScopedReentryGuard guard;
        std::lock_guard<std::mutex> lock(g_mtx);
        InitEarlyLoggerLocked(probe);
        WriteLog("UPLAY_Quit called.");
    }
    return orig ? orig() : 1;
}

// --- Main-Executable-Only IAT Patcher (NEVER touches uplay_r1_loader*.dll memory!) ---

static bool IsTargetUplayLoaderImportName(const char* dllName) {
    if (!dllName) return false;
    for (const char* cand : kTargetImportLoaderNames) {
        if (_stricmp(dllName, cand) == 0) {
            return true;
        }
    }
    return false;
}

template <typename FnPtr>
static bool PatchSingleIatSlot(
    IMAGE_THUNK_DATA* thunkIAT,
    const char* fnName,
    FnPtr hookFn,
    std::atomic<FnPtr>& origStorage,
    bool* outNewlyHooked
) {
    if (outNewlyHooked) *outNewlyHooked = false;
    uintptr_t hookAddr = reinterpret_cast<uintptr_t>(reinterpret_cast<void*>(hookFn));
    uintptr_t currentAddr = static_cast<uintptr_t>(thunkIAT->u1.Function);
    if (currentAddr == 0) {
        return false;
    }
    if (currentAddr == hookAddr || IsAddressInsideSelf(reinterpret_cast<const void*>(currentAddr))) {
        return true; // Already points to our hook or inside our module; never overwrite origStorage
    }

    FnPtr existingOrig = origStorage.load(std::memory_order_acquire);
    if (existingOrig == nullptr) {
        origStorage.store(reinterpret_cast<FnPtr>(reinterpret_cast<void*>(currentAddr)), std::memory_order_release);
    } else {
        uintptr_t prevOrigAddr = reinterpret_cast<uintptr_t>(reinterpret_cast<void*>(existingOrig));
        if (currentAddr != prevOrigAddr) {
            // Another component (overlay / ReShade) re-hooked this IAT slot after our initial capture.
            // Preserve the genuine captured original target to prevent trampoline recursion back into our hook.
            WriteLog("IAT Hook notice: external re-hook detected on " + std::string(fnName ? fnName : "UPLAY_*") +
                     " (" + FormatHexPtr(currentAddr) + "); preserving original target " +
                     FormatHexPtr(prevOrigAddr) + " and restoring IAT slot.");
        }
    }

    auto isExecutableProtect = [](DWORD prot) -> bool {
        DWORD baseProt = prot & 0xFF;
        return baseProt == PAGE_EXECUTE ||
               baseProt == PAGE_EXECUTE_READ ||
               baseProt == PAGE_EXECUTE_READWRITE ||
               baseProt == PAGE_EXECUTE_WRITECOPY;
    };

    MEMORY_BASIC_INFORMATION mbi{};
    DWORD desiredProt = PAGE_READWRITE;
    if (VirtualQuery(&thunkIAT->u1.Function, &mbi, sizeof(mbi)) == sizeof(mbi) &&
        isExecutableProtect(mbi.Protect)) {
        desiredProt = PAGE_EXECUTE_READWRITE;
    }

    DWORD oldProt = 0;
    if (!VirtualProtect(&thunkIAT->u1.Function, sizeof(thunkIAT->u1.Function), desiredProt, &oldProt)) {
        return false;
    }
    if (desiredProt != PAGE_EXECUTE_READWRITE && isExecutableProtect(oldProt)) {
        DWORD execOld = 0;
        if (!VirtualProtect(&thunkIAT->u1.Function, sizeof(thunkIAT->u1.Function), PAGE_EXECUTE_READWRITE, &execOld)) {
            DWORD restoreProt = 0;
            VirtualProtect(&thunkIAT->u1.Function, sizeof(thunkIAT->u1.Function), oldProt, &restoreProt);
            return false;
        }
    }
    InterlockedExchangePointer(
        reinterpret_cast<PVOID*>(&thunkIAT->u1.Function),
        reinterpret_cast<PVOID>(hookAddr)
    );
    DWORD dummyProt = 0;
    VirtualProtect(&thunkIAT->u1.Function, sizeof(thunkIAT->u1.Function), oldProt, &dummyProt);
    if (outNewlyHooked) *outNewlyHooked = true;
    return true;
}

static void RunMainExeIatHookPassLocked(const char* passLabel, const LoaderProbeSnapshot& probe) {
    PublishLoaderProbeLocked(probe);

    HMODULE hExe = probe.hExe;
    if (!hExe) {
        WriteLog(std::string("IAT Hook pass [") + passLabel + "] skipped: GetModuleHandleW(NULL) returned null.");
        return;
    }

    uintptr_t base = reinterpret_cast<uintptr_t>(hExe);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x1000) {
        WriteLog(std::string("IAT Hook pass [") + passLabel + "] skipped: invalid DOS header on main EXE.");
        return;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + static_cast<uintptr_t>(dos->e_lfanew));
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        WriteLog(std::string("IAT Hook pass [") + passLabel + "] skipped: invalid NT header on main EXE.");
        return;
    }

    DWORD imageSize = nt->OptionalHeader.SizeOfImage;
    const IMAGE_DATA_DIRECTORY& impDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (impDir.VirtualAddress == 0 || impDir.VirtualAddress >= imageSize || impDir.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        WriteLog(std::string("IAT Hook pass [") + passLabel + "] skipped: main EXE has no static import directory.");
        return;
    }

    auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + impDir.VirtualAddress);
    int newlyHooked = 0;
    std::vector<std::string> activeNames;

    for (size_t d = 0; d < 512; ++d, ++desc) {
        uintptr_t descOffset = reinterpret_cast<uintptr_t>(desc) - base;
        if (descOffset + sizeof(IMAGE_IMPORT_DESCRIPTOR) > imageSize) break;
        if (desc->Name == 0 || desc->FirstThunk == 0) break;
        if (desc->Name >= imageSize || desc->FirstThunk >= imageSize) continue;

        const char* dllName = reinterpret_cast<const char*>(base + desc->Name);
        if (!IsTargetUplayLoaderImportName(dllName)) continue;

        DWORD intRva = desc->OriginalFirstThunk;
        if (intRva == 0 || intRva >= imageSize) {
            WriteLog("WARNING: IAT Hook pass [" + std::string(passLabel) + "] on " + g_exeNameUtf8 +
                     " skipped import descriptor '" + std::string(dllName) +
                     "' (missing or invalid OriginalFirstThunk=" + FormatHexPtr(intRva) + ").");
            continue;
        }

        auto* thunkINT = reinterpret_cast<IMAGE_THUNK_DATA*>(base + intRva);
        auto* thunkIAT = reinterpret_cast<IMAGE_THUNK_DATA*>(base + desc->FirstThunk);

        for (size_t t = 0; t < 4096; ++t, ++thunkINT, ++thunkIAT) {
            uintptr_t intOff = reinterpret_cast<uintptr_t>(thunkINT) - base;
            uintptr_t iatOff = reinterpret_cast<uintptr_t>(thunkIAT) - base;
            if (intOff + sizeof(IMAGE_THUNK_DATA) > imageSize || iatOff + sizeof(IMAGE_THUNK_DATA) > imageSize) {
                break;
            }
            if (thunkINT->u1.AddressOfData == 0 || thunkIAT->u1.Function == 0) {
                break;
            }
            if ((thunkINT->u1.Ordinal & IMAGE_ORDINAL_FLAG) != 0) {
                continue;
            }
            uintptr_t ibnRva = static_cast<uintptr_t>(thunkINT->u1.AddressOfData);
            if (ibnRva + sizeof(IMAGE_IMPORT_BY_NAME) >= imageSize) {
                continue;
            }
            const auto* ibn = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(base + ibnRva);
            const char* fnName = reinterpret_cast<const char*>(ibn->Name);
            if (!fnName) continue;

            bool newly = false;
            bool active = false;
            if (std::strcmp(fnName, "UPLAY_ACH_EarnAchievement") == 0) {
                active = PatchSingleIatSlot(thunkIAT, fnName, &Hook_UPLAY_ACH_EarnAchievement, g_origEarnAchievement, &newly);
            } else if (std::strcmp(fnName, "UPLAY_ACH_Write") == 0) {
                active = PatchSingleIatSlot(thunkIAT, fnName, &Hook_UPLAY_ACH_Write, g_origAchWrite, &newly);
            } else if (std::strcmp(fnName, "UPLAY_WIN_SetActionsCompleted") == 0) {
                active = PatchSingleIatSlot(thunkIAT, fnName, &Hook_UPLAY_WIN_SetActionsCompleted, g_origSetActionsCompleted, &newly);
            } else if (std::strcmp(fnName, "UPLAY_Startup") == 0) {
                active = PatchSingleIatSlot(thunkIAT, fnName, &Hook_UPLAY_Startup, g_origStartup, &newly);
            } else if (std::strcmp(fnName, "UPLAY_Init") == 0) {
                active = PatchSingleIatSlot(thunkIAT, fnName, &Hook_UPLAY_Init, g_origInit, &newly);
            } else if (std::strcmp(fnName, "UPLAY_Quit") == 0) {
                active = PatchSingleIatSlot(thunkIAT, fnName, &Hook_UPLAY_Quit, g_origQuit, &newly);
            }

            if (newly) ++newlyHooked;
            if (active) activeNames.push_back(fnName);
        }
    }

    std::string joined;
    for (size_t i = 0; i < activeNames.size(); ++i) {
        if (i > 0) joined += ", ";
        joined += activeNames[i];
    }
    WriteLog("IAT Hook pass [" + std::string(passLabel) + "] on " + g_exeNameUtf8 +
             ": newly_hooked=" + std::to_string(newlyHooked) +
             ", active=" + std::to_string(activeNames.size()) +
             " [" + (joined.empty() ? "none" : joined) + "]");
}

static std::atomic<bool> g_initialHookDone{false};

static void EnsureHooksOnCallerThread() {
    if (g_initialHookDone.load(std::memory_order_acquire)) {
        return;
    }
    // Probe modules strictly OUTSIDE g_mtx (zero GetModuleHandleW calls under g_mtx)
    LoaderProbeSnapshot probe = ProbeModulesUnlocked();
    std::lock_guard<std::mutex> lock(g_mtx);
    InitEarlyLoggerLocked(probe);
    if (!g_initialHookDone.load(std::memory_order_relaxed) && probe.loaderLoaded) {
        RunMainExeIatHookPassLocked("0/CallerSync", probe);
        g_initialHookDone.store(true, std::memory_order_release);
    }
}

static DWORD WINAPI SideloadIatHookThread(LPVOID lpParam) {
    HMODULE hPinned = reinterpret_cast<HMODULE>(lpParam);

    LoaderProbeSnapshot probe = ProbeModulesUnlocked();
    {
        std::lock_guard<std::mutex> lock(g_mtx);
        InitEarlyLoggerLocked(probe);
    }

    // Wait outside Loader Lock (and outside g_mtx) until Uplay R1 loader module is mapped
    for (int i = 0; i < 40 && !probe.loaderLoaded; ++i) {
        if (g_stopHookEvent && WaitForSingleObject(g_stopHookEvent, 25) == WAIT_OBJECT_0) {
            if (hPinned) FreeLibraryAndExitThread(hPinned, 0);
            return 0;
        }
        probe = ProbeModulesUnlocked();
    }

    {
        std::lock_guard<std::mutex> lock(g_mtx);
        InitEarlyLoggerLocked(probe);
        RunMainExeIatHookPassLocked("1/Initial", probe);
        g_initialHookDone.store(true, std::memory_order_release);
    }

    // Pass 2 (~400ms) & Pass 3 (~1600ms) within the first 2 seconds to verify IAT stability
    const DWORD delaysMs[2] = {400, 1200};
    const char* passTags[2] = {"2/Verify400ms", "3/Verify1600ms"};
    for (int p = 0; p < 2; ++p) {
        if (!g_stopHookEvent) break;
        if (WaitForSingleObject(g_stopHookEvent, delaysMs[p]) != WAIT_TIMEOUT) {
            break;
        }
        LoaderProbeSnapshot verifyProbe = ProbeModulesUnlocked();
        std::lock_guard<std::mutex> lock(g_mtx);
        RunMainExeIatHookPassLocked(passTags[p], verifyProbe);
    }

    if (hPinned) {
        FreeLibraryAndExitThread(hPinned, 0);
    }
    return 0;
}

// --- Forwarded System version.dll Exports (All 17 Standard Windows Functions + Marker) ---

extern "C" {

__declspec(dllexport) int __cdecl UPLAY_SIDELOAD_IsUniversalBridge() {
    return 1;
}

__declspec(dllexport) WINBOOL WINAPI GetFileVersionInfoA(LPCSTR lptstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    auto fn = LookupProc<FnGetFileVersionInfoA>(GetSystemVersionModule(), "GetFileVersionInfoA");
    return fn ? fn(lptstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

__declspec(dllexport) WINBOOL WINAPI GetFileVersionInfoByHandle(DWORD dwFlags, HANDLE hFile, LPVOID* lplpData, PUINT puLen) {
    auto fn = LookupProc<FnGetFileVersionInfoByHandle>(GetSystemVersionModule(), "GetFileVersionInfoByHandle");
    return fn ? fn(dwFlags, hFile, lplpData, puLen) : FALSE;
}

__declspec(dllexport) WINBOOL WINAPI GetFileVersionInfoExA(DWORD dwFlags, LPCSTR lpwstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    auto fn = LookupProc<FnGetFileVersionInfoExA>(GetSystemVersionModule(), "GetFileVersionInfoExA");
    return fn ? fn(dwFlags, lpwstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

__declspec(dllexport) WINBOOL WINAPI GetFileVersionInfoExW(DWORD dwFlags, LPCWSTR lpwstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    auto fn = LookupProc<FnGetFileVersionInfoExW>(GetSystemVersionModule(), "GetFileVersionInfoExW");
    return fn ? fn(dwFlags, lpwstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

__declspec(dllexport) DWORD WINAPI GetFileVersionInfoSizeA(LPCSTR lptstrFilename, LPDWORD lpdwHandle) {
    auto fn = LookupProc<FnGetFileVersionInfoSizeA>(GetSystemVersionModule(), "GetFileVersionInfoSizeA");
    return fn ? fn(lptstrFilename, lpdwHandle) : 0;
}

__declspec(dllexport) DWORD WINAPI GetFileVersionInfoSizeExA(DWORD dwFlags, LPCSTR lpwstrFilename, LPDWORD lpdwHandle) {
    auto fn = LookupProc<FnGetFileVersionInfoSizeExA>(GetSystemVersionModule(), "GetFileVersionInfoSizeExA");
    return fn ? fn(dwFlags, lpwstrFilename, lpdwHandle) : 0;
}

__declspec(dllexport) DWORD WINAPI GetFileVersionInfoSizeExW(DWORD dwFlags, LPCWSTR lpwstrFilename, LPDWORD lpdwHandle) {
    auto fn = LookupProc<FnGetFileVersionInfoSizeExW>(GetSystemVersionModule(), "GetFileVersionInfoSizeExW");
    return fn ? fn(dwFlags, lpwstrFilename, lpdwHandle) : 0;
}

__declspec(dllexport) DWORD WINAPI GetFileVersionInfoSizeW(LPCWSTR lptstrFilename, LPDWORD lpdwHandle) {
    auto fn = LookupProc<FnGetFileVersionInfoSizeW>(GetSystemVersionModule(), "GetFileVersionInfoSizeW");
    return fn ? fn(lptstrFilename, lpdwHandle) : 0;
}

__declspec(dllexport) WINBOOL WINAPI GetFileVersionInfoW(LPCWSTR lptstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    auto fn = LookupProc<FnGetFileVersionInfoW>(GetSystemVersionModule(), "GetFileVersionInfoW");
    return fn ? fn(lptstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

__declspec(dllexport) DWORD WINAPI VerFindFileA(DWORD uFlags, LPSTR szFileName, LPSTR szWinDir, LPSTR szAppDir, LPSTR szCurDir, PUINT lpuCurDirLen, LPSTR szDestDir, PUINT lpuDestDirLen) {
    auto fn = LookupProc<FnVerFindFileA>(GetSystemVersionModule(), "VerFindFileA");
    return fn ? fn(uFlags, szFileName, szWinDir, szAppDir, szCurDir, lpuCurDirLen, szDestDir, lpuDestDirLen) : 0;
}

__declspec(dllexport) DWORD WINAPI VerFindFileW(DWORD uFlags, LPWSTR szFileName, LPWSTR szWinDir, LPWSTR szAppDir, LPWSTR szCurDir, PUINT lpuCurDirLen, LPWSTR szDestDir, PUINT lpuDestDirLen) {
    auto fn = LookupProc<FnVerFindFileW>(GetSystemVersionModule(), "VerFindFileW");
    return fn ? fn(uFlags, szFileName, szWinDir, szAppDir, szCurDir, lpuCurDirLen, szDestDir, lpuDestDirLen) : 0;
}

__declspec(dllexport) DWORD WINAPI VerInstallFileA(DWORD uFlags, LPSTR szSrcFileName, LPSTR szDestFileName, LPSTR szSrcDir, LPSTR szDestDir, LPSTR szCurDir, LPSTR szTmpFile, PUINT lpuTmpFileLen) {
    auto fn = LookupProc<FnVerInstallFileA>(GetSystemVersionModule(), "VerInstallFileA");
    return fn ? fn(uFlags, szSrcFileName, szDestFileName, szSrcDir, szDestDir, szCurDir, szTmpFile, lpuTmpFileLen) : 0;
}

__declspec(dllexport) DWORD WINAPI VerInstallFileW(DWORD uFlags, LPWSTR szSrcFileName, LPWSTR szDestFileName, LPWSTR szSrcDir, LPWSTR szDestDir, LPWSTR szCurDir, LPWSTR szTmpFile, PUINT lpuTmpFileLen) {
    auto fn = LookupProc<FnVerInstallFileW>(GetSystemVersionModule(), "VerInstallFileW");
    return fn ? fn(uFlags, szSrcFileName, szDestFileName, szSrcDir, szDestDir, szCurDir, szTmpFile, lpuTmpFileLen) : 0;
}

__declspec(dllexport) DWORD WINAPI VerLanguageNameA(DWORD wLang, LPSTR szLang, DWORD nSize) {
    auto fn = LookupProc<FnVerLanguageNameA>(GetSystemVersionModule(), "VerLanguageNameA");
    return fn ? fn(wLang, szLang, nSize) : 0;
}

__declspec(dllexport) DWORD WINAPI VerLanguageNameW(DWORD wLang, LPWSTR szLang, DWORD nSize) {
    auto fn = LookupProc<FnVerLanguageNameW>(GetSystemVersionModule(), "VerLanguageNameW");
    return fn ? fn(wLang, szLang, nSize) : 0;
}

__declspec(dllexport) WINBOOL WINAPI VerQueryValueA(LPCVOID pBlock, LPCSTR lpSubBlock, LPVOID* lplpBuffer, PUINT puLen) {
    auto fn = LookupProc<FnVerQueryValueA>(GetSystemVersionModule(), "VerQueryValueA");
    return fn ? fn(pBlock, lpSubBlock, lplpBuffer, puLen) : FALSE;
}

__declspec(dllexport) WINBOOL WINAPI VerQueryValueW(LPCVOID pBlock, LPCWSTR lpSubBlock, LPVOID* lplpBuffer, PUINT puLen) {
    auto fn = LookupProc<FnVerQueryValueW>(GetSystemVersionModule(), "VerQueryValueW");
    return fn ? fn(pBlock, lpSubBlock, lplpBuffer, puLen) : FALSE;
}

} // extern "C"

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        g_hSelf = hModule;
        InitSelfBounds(hModule);
        DisableThreadLibraryCalls(hModule);

        if (!g_stopHookEvent) {
            g_stopHookEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        }
        HMODULE hPin = nullptr;
        if (GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                reinterpret_cast<LPCWSTR>(&SideloadIatHookThread),
                &hPin)) {
            HANDLE hThread = CreateThread(nullptr, 0, &SideloadIatHookThread, hPin, 0, nullptr);
            if (hThread) {
                CloseHandle(hThread);
            } else {
                FreeLibrary(hPin);
            }
        }
    } else if (ul_reason_for_call == DLL_PROCESS_DETACH) {
        if (g_stopHookEvent) {
            SetEvent(g_stopHookEvent);
        }
        if (lpReserved == nullptr) {
            if (g_stopHookEvent) {
                CloseHandle(g_stopHookEvent);
                g_stopHookEvent = nullptr;
            }
            HMODULE hVer = g_hSysVersion.exchange(nullptr, std::memory_order_acq_rel);
            if (hVer) {
                FreeLibrary(hVer);
            }
        }
    }
    return TRUE;
}
