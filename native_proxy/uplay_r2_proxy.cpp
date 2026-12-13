#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <climits>
#include <cstdint>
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
static const char* kDefaultOrigDll = "uplay_r2_orig64.dll";
static const wchar_t* kDefaultOrigDllW = L"uplay_r2_orig64.dll";
#else
static const char* kArchName = "x86";
static const char* kDefaultOrigDll = "uplay_r2_orig32.dll";
static const wchar_t* kDefaultOrigDllW = L"uplay_r2_orig32.dll";
#endif

typedef int(__cdecl* FnUpcInit)(unsigned int, int);
typedef int(__cdecl* FnUpcUninit)(void);
typedef int(__cdecl* FnUpcAchievementUnlock)(void*, unsigned int, void*, void*);

static HMODULE g_hSelf = nullptr;
static uintptr_t g_selfBase = 0;
static uintptr_t g_selfEnd = 0;
static HMODULE g_hOrig = nullptr;
static std::mutex g_mtx;
static std::wstring g_dllDirW;
static std::string g_dllNameUtf8;
static std::string g_steamAppId;
static std::string g_keyPrefix;
static std::wstring g_customJsonDirW;
static int g_idOffset = 0;
static bool g_writeGSE = true;
static bool g_writeGoldberg = false;
static bool g_writeCodex = false;
static bool g_enableLog = true;
static bool g_initialized = false;
static std::map<long long, std::string> g_achMap;

static FnUpcInit g_extUpcInit = nullptr;
static FnUpcUninit g_extUpcUninit = nullptr;
static FnUpcAchievementUnlock g_extUpcAchUnlock = nullptr;
static std::vector<std::string> g_reclaimedNotes;
static volatile int g_landingPadAnchor = 0;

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

static std::string Trim(const std::string& s) {
    size_t start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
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
    std::ofstream f(logPath.c_str(), std::ios::app);
    if (!f.is_open()) return;
    std::time_t now = std::time(nullptr);
    char buf[64] = {0};
    struct tm tmv{};
#ifdef _MSC_VER
    localtime_s(&tmv, &now);
#else
    struct tm* p = std::localtime(&now);
    if (p) tmv = *p;
#endif
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmv);
    f << "[" << buf << "][R2-" << kArchName << "] " << msg << "\n";
}

static bool ParseBool(const std::string& val) {
    return (val == "1" || val == "true" || val == "True" || val == "TRUE");
}

static void LoadConfig() {
    std::wstring cfgPath = g_dllDirW + L"\\uplay_ach_map.ini";
    std::ifstream f(cfgPath.c_str());
    if (!f.is_open()) return;

    std::string line, section;
    bool firstLine = true;
    while (std::getline(f, line)) {
        if (firstLine) {
            firstLine = false;
            if (line.size() >= 3 &&
                static_cast<unsigned char>(line[0]) == 0xEF &&
                static_cast<unsigned char>(line[1]) == 0xBB &&
                static_cast<unsigned char>(line[2]) == 0xBF) {
                line = line.substr(3);
            }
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
        }
    }
}

static void InitSelfBounds(HMODULE hMod) {
    g_selfBase = reinterpret_cast<uintptr_t>(hMod);
    g_selfEnd = 0;
    if (!g_selfBase) return;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(g_selfBase);
    if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(g_selfBase + dos->e_lfanew);
        if (nt->Signature == IMAGE_NT_SIGNATURE) {
            g_selfEnd = g_selfBase + nt->OptionalHeader.SizeOfImage;
        }
    }
}

static bool IsReadableMemory(uintptr_t addr, size_t len) {
    if (addr < 0x10000) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) return false;
    if (mbi.State != MEM_COMMIT) return false;
    const DWORD badProt = PAGE_NOACCESS | PAGE_GUARD;
    if ((mbi.Protect & badProt) != 0) return false;
    uintptr_t regionEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    return (addr + len) <= regionEnd;
}

static bool IsInsideSelf(uintptr_t addr) {
    return (g_selfBase != 0 && g_selfEnd > g_selfBase && addr >= g_selfBase && addr < g_selfEnd);
}

static uintptr_t ResolveRelayTarget(uintptr_t addr) {
    if (!IsReadableMemory(addr, 14)) return addr;
    const uint8_t* t = reinterpret_cast<const uint8_t*>(addr);
    if (t[0] == 0xFF && t[1] == 0x25) {
#ifdef _WIN64
        int32_t disp = 0;
        std::memcpy(&disp, t + 2, sizeof(disp));
        uintptr_t slot = static_cast<uintptr_t>(static_cast<intptr_t>(addr + 6) + disp);
#else
        uint32_t slot32 = 0;
        std::memcpy(&slot32, t + 2, sizeof(slot32));
        uintptr_t slot = static_cast<uintptr_t>(slot32);
#endif
        if (IsReadableMemory(slot, sizeof(uintptr_t))) {
            uintptr_t finalAddr = 0;
            std::memcpy(&finalAddr, reinterpret_cast<const void*>(slot), sizeof(finalAddr));
            if (finalAddr >= 0x10000) return finalAddr;
        }
    }
#ifdef _WIN64
    if (t[0] == 0x48 && t[1] == 0xB8 && t[10] == 0xFF && t[11] == 0xE0) {
        uint64_t imm = 0;
        std::memcpy(&imm, t + 2, sizeof(imm));
        if (imm >= 0x10000) return static_cast<uintptr_t>(imm);
    }
#endif
    return addr;
}

static uintptr_t DetectExternalDetourTarget(const void* exportFn) {
    if (!exportFn || !g_selfBase || g_selfEnd <= g_selfBase) return 0;
    uintptr_t pAddr = reinterpret_cast<uintptr_t>(exportFn);
    if (!IsReadableMemory(pAddr, 14)) return 0;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(pAddr);

    uintptr_t candidate = 0;
    if (p[0] == 0xE9) {
        int32_t rel = 0;
        std::memcpy(&rel, p + 1, sizeof(rel));
        uintptr_t jmpTarget = static_cast<uintptr_t>(static_cast<intptr_t>(pAddr + 5) + rel);
        if (IsInsideSelf(jmpTarget)) return 0;
        candidate = ResolveRelayTarget(jmpTarget);
    } else if (p[0] == 0xFF && p[1] == 0x25) {
        uintptr_t jmpTarget = ResolveRelayTarget(pAddr);
        if (jmpTarget != pAddr && !IsInsideSelf(jmpTarget)) candidate = jmpTarget;
    }
#ifdef _WIN64
    else if (p[0] == 0x48 && p[1] == 0xB8 && p[10] == 0xFF && p[11] == 0xE0) {
        uint64_t imm = 0;
        std::memcpy(&imm, p + 2, sizeof(imm));
        if (imm >= 0x10000 && !IsInsideSelf(static_cast<uintptr_t>(imm))) candidate = static_cast<uintptr_t>(imm);
    }
#else
    else if (p[0] == 0x68 && p[5] == 0xC3) {
        uint32_t imm = 0;
        std::memcpy(&imm, p + 1, sizeof(imm));
        if (imm >= 0x10000 && !IsInsideSelf(static_cast<uintptr_t>(imm))) candidate = static_cast<uintptr_t>(imm);
    }
#endif

    if (candidate >= 0x10000 && !IsInsideSelf(candidate)) return candidate;
    return 0;
}

static bool PatchExportToInternal(void* exportFn, const void* internalFn) {
    uintptr_t src = reinterpret_cast<uintptr_t>(exportFn);
    uintptr_t dst = reinterpret_cast<uintptr_t>(internalFn);
    intptr_t delta = static_cast<intptr_t>(dst) - static_cast<intptr_t>(src + 5);
    if (delta < INT32_MIN || delta > INT32_MAX) return false;

    DWORD oldProt = 0;
    if (!VirtualProtect(exportFn, 8, PAGE_EXECUTE_READWRITE, &oldProt)) return false;
    uint8_t patch[5];
    patch[0] = 0xE9;
    int32_t rel32 = static_cast<int32_t>(delta);
    std::memcpy(patch + 1, &rel32, sizeof(rel32));
    std::memcpy(exportFn, patch, sizeof(patch));
    FlushInstructionCache(GetCurrentProcess(), exportFn, sizeof(patch));
    DWORD dummy = 0;
    VirtualProtect(exportFn, 8, oldProt, &dummy);
    return true;
}

static std::string FormatHexPtr(uintptr_t addr) {
    std::ostringstream oss;
    oss << "0x" << std::hex << addr;
    return oss.str();
}

static void InitProxyLocked() {
    if (g_initialized) return;
    g_initialized = true;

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

    LoadConfig();

    std::wstring origPath = g_dllDirW + L"\\" + kDefaultOrigDllW;
    g_hOrig = GetModuleHandleW(origPath.c_str());
    if (!g_hOrig) {
        g_hOrig = GetModuleHandleW(kDefaultOrigDllW);
    }
    if (!g_hOrig) {
        g_hOrig = LoadLibraryW(origPath.c_str());
    }

    WriteLog("Universal R2 Proxy initialized. Self=" + g_dllNameUtf8 +
             " | Orig=" + std::string(kDefaultOrigDll) +
             " (" + (g_hOrig ? "LOADED" : "MISSING") + ")" +
             " | SteamAppId=" + (g_steamAppId.empty() ? "(not set)" : g_steamAppId) +
             " | WriteGSE=" + (g_writeGSE ? "1" : "0") +
             " | WriteGoldberg=" + (g_writeGoldberg ? "1" : "0") +
             " | MapEntries=" + std::to_string(g_achMap.size()) +
             " | IdOffset=" + std::to_string(g_idOffset));

    for (const auto& note : g_reclaimedNotes) {
        WriteLog(note);
    }
    g_reclaimedNotes.clear();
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
    std::ifstream f(filePath.c_str());
    if (!f.is_open()) return true;

    std::stringstream ss;
    ss << f.rdbuf();
    std::string content = Trim(ss.str());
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

static void AtomicReplaceWithRetryW(const std::wstring& tmpPath, const std::wstring& filePath) {
    SetFileAttributesW(filePath.c_str(), FILE_ATTRIBUTE_NORMAL);
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (MoveFileExW(tmpPath.c_str(), filePath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            return;
        }
        DWORD err = GetLastError();
        if (err != ERROR_ACCESS_DENIED && err != ERROR_SHARING_VIOLATION && err != ERROR_LOCK_VIOLATION) {
            break;
        }
        Sleep(static_cast<DWORD>(15 * (attempt + 1)));
    }
    if (CopyFileW(tmpPath.c_str(), filePath.c_str(), FALSE)) {
        DeleteFileW(tmpPath.c_str());
    }
}

static void SaveGoldbergJsonToDirW(const std::wstring& dir, const std::string& achApiName) {
    if (dir.empty()) return;
    EnsureDirectoriesW(dir);
    std::wstring filePath = dir + L"\\achievements.json";
    std::wstring tmpPath = dir + L"\\achievements.json.tmp";

    std::map<std::string, long long> earned;
    if (!ReadGoldbergJson(filePath, earned)) {
        std::wstring backupPath = filePath + L".corrupt-" + std::to_wstring(static_cast<long long>(std::time(nullptr)));
        CopyFileW(filePath.c_str(), backupPath.c_str(), FALSE);
        WriteLog("ERROR: Corrupt achievements.json detected; backed up to " + WideToUtf8(backupPath) + " and aborted overwrite.");
        return;
    }
    if (earned.find(achApiName) != earned.end()) {
        return;
    }
    earned[achApiName] = static_cast<long long>(std::time(nullptr));

    {
        std::ofstream out(tmpPath.c_str(), std::ios::trunc);
        if (!out.is_open()) return;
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
    }

    AtomicReplaceWithRetryW(tmpPath, filePath);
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

static void WriteAchievementTargetsLocked(const std::string& apiName) {
    if (g_steamAppId.empty()) {
        WriteLog("WARNING: SteamAppId is empty in uplay_ach_map.ini! Cannot write achievement: " + apiName);
        return;
    }

    std::wstring appIdW = Utf8ToWide(g_steamAppId);
    std::wstring appDataW = GetAppDataPathW();
    if (g_writeGSE && !appDataW.empty()) {
        std::wstring gseDir = appDataW + L"\\GSE Saves\\" + appIdW;
        SaveGoldbergJsonToDirW(gseDir, apiName);
        WriteLog("Wrote GSE Saves -> " + WideToUtf8(gseDir) + "\\achievements.json (" + apiName + ")");
    }
    if (g_writeGoldberg && !appDataW.empty()) {
        std::wstring gbDir = appDataW + L"\\Goldberg SteamEmu Saves\\" + appIdW;
        SaveGoldbergJsonToDirW(gbDir, apiName);
        WriteLog("Wrote Goldberg Saves -> " + WideToUtf8(gbDir) + "\\achievements.json (" + apiName + ")");
    }
    if (!g_customJsonDirW.empty()) {
        SaveGoldbergJsonToDirW(g_customJsonDirW, apiName);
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

static __attribute__((noinline)) int __cdecl Internal_UPC_Init(unsigned int inVersion, int inProductId) {
    FnUpcInit ext = nullptr;
    HMODULE hOrig = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_mtx);
        InitProxyLocked();
        WriteLog("UPC_Init called -> Version=" + std::to_string(inVersion) + " | ProductId=" + std::to_string(inProductId));
        ext = g_extUpcInit;
        hOrig = g_hOrig;
    }
    if (ext) return ext(inVersion, inProductId);
    if (hOrig) {
        auto fn = reinterpret_cast<FnUpcInit>(GetProcAddress(hOrig, "UPC_Init"));
        if (fn) return fn(inVersion, inProductId);
    }
    return 0;
}

static __attribute__((noinline)) int __cdecl Internal_UPC_Uninit() {
    FnUpcUninit ext = nullptr;
    HMODULE hOrig = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_mtx);
        InitProxyLocked();
        WriteLog("UPC_Uninit called.");
        ext = g_extUpcUninit;
        hOrig = g_hOrig;
    }
    if (ext) return ext();
    if (hOrig) {
        auto fn = reinterpret_cast<FnUpcUninit>(GetProcAddress(hOrig, "UPC_Uninit"));
        if (fn) return fn();
    }
    return 0;
}

static __attribute__((noinline)) int __cdecl Internal_UPC_AchievementUnlock(
    void* inContext,
    unsigned int inId,
    void* inOptCallback,
    void* inOptCallbackData
) {
    FnUpcAchievementUnlock ext = nullptr;
    HMODULE hOrig = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_mtx);
        InitProxyLocked();
        RecordAchievementLocked(inId, "UPC_AchievementUnlock");
        ext = g_extUpcAchUnlock;
        hOrig = g_hOrig;
    }
    if (ext) return ext(inContext, inId, inOptCallback, inOptCallbackData);
    if (hOrig) {
        auto fn = reinterpret_cast<FnUpcAchievementUnlock>(GetProcAddress(hOrig, "UPC_AchievementUnlock"));
        if (fn) return fn(inContext, inId, inOptCallback, inOptCallbackData);
    }
    return 0;
}

extern "C" {

__declspec(dllexport) int __cdecl UPLAY_PROXY_IsUniversalBridge() {
    return 1;
}

__declspec(dllexport) __attribute__((noinline)) int __cdecl UPC_Init(unsigned int inVersion, int inProductId) {
    int anchor = g_landingPadAnchor;
    if (anchor != 0) {
        g_landingPadAnchor = anchor + 1;
        return 0;
    }
    int res = Internal_UPC_Init(inVersion, inProductId);
    g_landingPadAnchor = anchor;
    return res;
}

__declspec(dllexport) __attribute__((noinline)) int __cdecl UPC_Uninit() {
    int anchor = g_landingPadAnchor;
    if (anchor != 0) {
        g_landingPadAnchor = anchor + 1;
        return 0;
    }
    int res = Internal_UPC_Uninit();
    g_landingPadAnchor = anchor;
    return res;
}

__declspec(dllexport) __attribute__((noinline)) int __cdecl UPC_AchievementUnlock(
    void* inContext,
    unsigned int inId,
    void* inOptCallback,
    void* inOptCallbackData
) {
    int anchor = g_landingPadAnchor;
    if (anchor != 0) {
        g_landingPadAnchor = anchor + 1;
        return 0;
    }
    int res = Internal_UPC_AchievementUnlock(inContext, inId, inOptCallback, inOptCallbackData);
    g_landingPadAnchor = anchor;
    return res;
}

} // extern "C"

template <typename FnPtr>
static int TryReclaimSingleExport(const char* name, void* exportFn, const void* internalFn, FnPtr& outExt) {
    uintptr_t target = DetectExternalDetourTarget(exportFn);
    if (!target) return 0;
    outExt = reinterpret_cast<FnPtr>(target);
    if (PatchExportToInternal(exportFn, internalFn)) {
        std::string note = std::string("Reclaimed external in-memory detour on ") + name + " -> " + FormatHexPtr(target);
        if (g_initialized) {
            WriteLog(note);
        } else {
            g_reclaimedNotes.push_back(note);
        }
        return 1;
    }
    return 0;
}

static int ReclaimDetouredExportsLocked() {
    int count = 0;
    count += TryReclaimSingleExport(
        "UPC_AchievementUnlock",
        reinterpret_cast<void*>(&UPC_AchievementUnlock),
        reinterpret_cast<const void*>(&Internal_UPC_AchievementUnlock),
        g_extUpcAchUnlock
    );
    count += TryReclaimSingleExport(
        "UPC_Init",
        reinterpret_cast<void*>(&UPC_Init),
        reinterpret_cast<const void*>(&Internal_UPC_Init),
        g_extUpcInit
    );
    count += TryReclaimSingleExport(
        "UPC_Uninit",
        reinterpret_cast<void*>(&UPC_Uninit),
        reinterpret_cast<const void*>(&Internal_UPC_Uninit),
        g_extUpcUninit
    );
    return count;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        g_hSelf = hModule;
        InitSelfBounds(hModule);
        DisableThreadLibraryCalls(hModule);
        ReclaimDetouredExportsLocked();
    } else if (ul_reason_for_call == DLL_PROCESS_DETACH && lpReserved == nullptr) {
        if (g_hOrig) {
            FreeLibrary(g_hOrig);
            g_hOrig = nullptr;
        }
    }
    return TRUE;
}
