#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>

#ifdef _WIN64
static const char* kArchName = "x64";
static const char* kDefaultOrigDll = "uplay_r1_orig64.dll";
#else
static const char* kArchName = "x86";
static const char* kDefaultOrigDll = "uplay_r1_orig32.dll";
#endif

static HMODULE g_hSelf = nullptr;
static HMODULE g_hOrig = nullptr;
static std::mutex g_mtx;
static std::string g_dllDir;
static std::string g_dllName;
static std::string g_steamAppId;
static std::string g_keyPrefix;
static std::string g_customJsonDir;
static int g_idOffset = 0;
static bool g_writeGSE = true;
static bool g_writeGoldberg = false;
static bool g_writeCodex = false;
static bool g_enableLog = true;
static bool g_initialized = false;
static std::map<long long, std::string> g_achMap;
static std::map<std::string, std::string> g_actionMap;

static std::string Trim(const std::string& s) {
    size_t start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}

static void EnsureDirectories(const std::string& path) {
    for (size_t i = 0; i < path.size(); ++i) {
        if (path[i] == '\\' || path[i] == '/') {
            if (i > 2) {
                std::string sub = path.substr(0, i);
                CreateDirectoryA(sub.c_str(), nullptr);
            }
        }
    }
    CreateDirectoryA(path.c_str(), nullptr);
}

static void WriteLog(const std::string& msg) {
    if (!g_enableLog || g_dllDir.empty()) return;
    std::ofstream f(g_dllDir + "\\uplay_ach_debug.log", std::ios::app);
    if (!f.is_open()) return;
    std::time_t now = std::time(nullptr);
    char buf[64] = {0};
    struct tm tmv;
#ifdef _MSC_VER
    localtime_s(&tmv, &now);
#else
    struct tm* p = std::localtime(&now);
    if (p) tmv = *p;
#endif
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmv);
    f << "[" << buf << "][" << kArchName << "] " << msg << "\n";
}

static bool ParseBool(const std::string& val) {
    return (val == "1" || val == "true" || val == "True" || val == "TRUE");
}

static void LoadConfig() {
    std::string cfgPath = g_dllDir + "\\uplay_ach_map.ini";
    std::ifstream f(cfgPath);
    if (!f.is_open()) {
        cfgPath = g_dllDir + "\\fc3_ach_map.ini";
        f.open(cfgPath);
        if (!f.is_open()) return;
    }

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
            else if (key == "CustomJsonDir") g_customJsonDir = val;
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

static void InitProxyLocked() {
    if (g_initialized) return;
    g_initialized = true;

    char pathBuf[MAX_PATH] = {0};
    GetModuleFileNameA(g_hSelf, pathBuf, MAX_PATH);
    std::string fullPath(pathBuf);
    size_t slash = fullPath.find_last_of("\\/");
    if (slash != std::string::npos) {
        g_dllDir = fullPath.substr(0, slash);
        g_dllName = fullPath.substr(slash + 1);
    } else {
        g_dllName = fullPath;
    }

    LoadConfig();

    std::string origPath = g_dllDir + "\\" + kDefaultOrigDll;
    g_hOrig = GetModuleHandleA(origPath.c_str());
    if (!g_hOrig) {
        g_hOrig = LoadLibraryA(origPath.c_str());
    }

    WriteLog("Universal Proxy initialized. Self=" + g_dllName +
             " | Orig=" + std::string(kDefaultOrigDll) +
             " (" + (g_hOrig ? "LOADED" : "MISSING") + ")" +
             " | SteamAppId=" + (g_steamAppId.empty() ? "(not set)" : g_steamAppId) +
             " | WriteGSE=" + (g_writeGSE ? "1" : "0") +
             " | WriteGoldberg=" + (g_writeGoldberg ? "1" : "0") +
             " | MapEntries=" + std::to_string(g_achMap.size()) +
             " | IdOffset=" + std::to_string(g_idOffset));
}

static std::string GetAppDataPath() {
    char buf[MAX_PATH] = {0};
    if (SUCCEEDED(SHGetFolderPathA(nullptr, CSIDL_APPDATA, nullptr, 0, buf))) {
        return std::string(buf);
    }
    const char* env = std::getenv("APPDATA");
    return env ? std::string(env) : "";
}

static std::string GetPublicDocsPath() {
    char buf[MAX_PATH] = {0};
    if (SUCCEEDED(SHGetFolderPathA(nullptr, CSIDL_COMMON_DOCUMENTS, nullptr, 0, buf))) {
        return std::string(buf);
    }
    return "C:\\Users\\Public\\Documents";
}

static std::map<std::string, long long> ReadGoldbergJson(const std::string& filePath) {
    std::map<std::string, long long> result;
    std::ifstream f(filePath);
    if (!f.is_open()) return result;

    std::stringstream ss;
    ss << f.rdbuf();
    std::string content = ss.str();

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
    return result;
}

static void SaveGoldbergJsonToDir(const std::string& dir, const std::string& achApiName) {
    if (dir.empty()) return;
    EnsureDirectories(dir);
    std::string filePath = dir + "\\achievements.json";
    std::string tmpPath = dir + "\\achievements.json.tmp";

    auto earned = ReadGoldbergJson(filePath);
    if (earned.find(achApiName) != earned.end()) {
        return; // Already unlocked
    }
    earned[achApiName] = static_cast<long long>(std::time(nullptr));

    {
        std::ofstream out(tmpPath, std::ios::trunc);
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
    }

    SetFileAttributesA(filePath.c_str(), FILE_ATTRIBUTE_NORMAL);
    if (!MoveFileExA(tmpPath.c_str(), filePath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        CopyFileA(tmpPath.c_str(), filePath.c_str(), FALSE);
        DeleteFileA(tmpPath.c_str());
    }
}

static void SaveCodexIni(const std::string& achApiName) {
    std::string dir = GetPublicDocsPath() + "\\Steam\\CODEX\\" + g_steamAppId;
    EnsureDirectories(dir);
    std::string filePath = dir + "\\achievements.ini";

    std::ifstream in(filePath);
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
    std::ofstream out(filePath, std::ios::app);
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

    std::string appData = GetAppDataPath();
    if (g_writeGSE && !appData.empty()) {
        SaveGoldbergJsonToDir(appData + "\\GSE Saves\\" + g_steamAppId, apiName);
        WriteLog("Wrote GSE Saves -> " + appData + "\\GSE Saves\\" + g_steamAppId + "\\achievements.json (" + apiName + ")");
    }
    if (g_writeGoldberg && !appData.empty()) {
        SaveGoldbergJsonToDir(appData + "\\Goldberg SteamEmu Saves\\" + g_steamAppId, apiName);
        WriteLog("Wrote Goldberg Saves -> " + appData + "\\Goldberg SteamEmu Saves\\" + g_steamAppId + "\\achievements.json (" + apiName + ")");
    }
    if (!g_customJsonDir.empty()) {
        SaveGoldbergJsonToDir(g_customJsonDir, apiName);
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

typedef int(__cdecl* FnVoidInt)(void);
typedef int(__cdecl* FnEarnAchievement)(unsigned int, void*);
typedef int(__cdecl* FnAchWrite)(unsigned int);
typedef int(__cdecl* FnSetActionsCompleted)(const char**, unsigned int, void*);

extern "C" {

__declspec(dllexport) int __cdecl UPLAY_PROXY_IsUniversalBridge() {
    return 1;
}

__declspec(dllexport) int __cdecl UPLAY_Init() {
    std::lock_guard<std::mutex> lock(g_mtx);
    InitProxyLocked();
    WriteLog("UPLAY_Init called.");
    if (g_hOrig) {
        auto fn = reinterpret_cast<FnVoidInt>(GetProcAddress(g_hOrig, "UPLAY_Init"));
        if (fn) return fn();
    }
    return 1;
}

__declspec(dllexport) int __cdecl UPLAY_Quit() {
    std::lock_guard<std::mutex> lock(g_mtx);
    InitProxyLocked();
    WriteLog("UPLAY_Quit called.");
    if (g_hOrig) {
        auto fn = reinterpret_cast<FnVoidInt>(GetProcAddress(g_hOrig, "UPLAY_Quit"));
        if (fn) return fn();
    }
    return 1;
}

__declspec(dllexport) int __cdecl UPLAY_ACH_EarnAchievement(unsigned int aAchievementId, void* aOverlapped) {
    std::lock_guard<std::mutex> lock(g_mtx);
    InitProxyLocked();
    RecordAchievementLocked(aAchievementId, "UPLAY_ACH_EarnAchievement");

    if (g_hOrig) {
        auto fn = reinterpret_cast<FnEarnAchievement>(GetProcAddress(g_hOrig, "UPLAY_ACH_EarnAchievement"));
        if (fn) return fn(aAchievementId, aOverlapped);
    }
    return 1;
}

__declspec(dllexport) int __cdecl UPLAY_ACH_Write(unsigned int aAchievementId) {
    std::lock_guard<std::mutex> lock(g_mtx);
    InitProxyLocked();
    RecordAchievementLocked(aAchievementId, "UPLAY_ACH_Write");

    if (g_hOrig) {
        auto fn = reinterpret_cast<FnAchWrite>(GetProcAddress(g_hOrig, "UPLAY_ACH_Write"));
        if (fn) return fn(aAchievementId);
    }
    return 1;
}

__declspec(dllexport) int __cdecl UPLAY_WIN_SetActionsCompleted(const char** aActionIdsUtf8, unsigned int aActionIdsCount, void* aOverlapped) {
    std::lock_guard<std::mutex> lock(g_mtx);
    InitProxyLocked();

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

    if (g_hOrig) {
        auto fn = reinterpret_cast<FnSetActionsCompleted>(GetProcAddress(g_hOrig, "UPLAY_WIN_SetActionsCompleted"));
        if (fn) return fn(aActionIdsUtf8, aActionIdsCount, aOverlapped);
    }
    return 1;
}

} // extern "C"

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        g_hSelf = hModule;
        DisableThreadLibraryCalls(hModule);
    } else if (ul_reason_for_call == DLL_PROCESS_DETACH && lpReserved == nullptr) {
        if (g_hOrig) {
            FreeLibrary(g_hOrig);
            g_hOrig = nullptr;
        }
    }
    return TRUE;
}
