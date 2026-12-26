#include "ach_core_persistence.h"
#include "ach_core_json.h"
#include <shlobj.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <algorithm>
#include <string>
#include <unordered_set>
#include <vector>

namespace ach_core {

namespace {

std::mutex g_persistMtx;
bool g_persistInitialized = false;

std::wstring g_dllDirW;
std::wstring g_exeDirW;
std::string  g_dllNameUtf8;
std::string  g_exeNameUtf8;

std::wstring g_debugLogPathW;
std::wstring g_eventsJsonlPathW;
std::wstring g_actionsJsonlPathW;

std::string  g_steamAppId;
std::string  g_configuredProductId;
std::string  g_keyPrefix;
std::wstring g_customJsonDirW;
std::wstring g_gamesDbPathW;
int          g_idOffset      = 0;
bool         g_writeGSE      = true;
bool         g_writeGoldberg = false; // OFF by default per Save Isolation spec
bool         g_writeCodex    = false;
bool         g_enableLog     = true;

std::map<long long, std::string>   g_achMap;
std::map<std::string, std::string> g_actionMap;
std::unordered_set<uint64_t>       g_sessionUnlockedIds;
std::unordered_set<std::string>    g_sessionCompletedActions;
std::unordered_set<std::string>    g_sessionSavedActions;   // [ActionMap] unlocks that reached a save file
std::map<std::string, ULONGLONG>   g_nextSaveAttempt;       // after a failure: when that call may be tried again

std::atomic<uint32_t> g_capturedUnlockCount{0};
std::atomic<uint32_t> g_runtimeProductId{0};

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return "";
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), &out[0], needed, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    // MB_ERR_INVALID_CHARS: text that is not UTF-8 must fail here, so that the ANSI code page is tried
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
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

void StripUtf8Bom(std::string& s) {
    if (s.size() >= 3 &&
        static_cast<unsigned char>(s[0]) == 0xEF &&
        static_cast<unsigned char>(s[1]) == 0xBB &&
        static_cast<unsigned char>(s[2]) == 0xBF) {
        s.erase(0, 3);
    }
}

std::string Trim(const std::string& s) {
    const size_t start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    const size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}

std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

bool ParseBool(const std::string& val) {
    return (val == "1" || val == "true" || val == "True" || val == "TRUE" || val == "yes" || val == "YES");
}

std::wstring GetEnvVarW(const wchar_t* name) {
    DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
    if (needed == 0) return L"";
    std::wstring buf(static_cast<size_t>(needed), L'\0');
    DWORD written = GetEnvironmentVariableW(name, &buf[0], needed);
    if (written == 0 || written >= needed) return L"";
    buf.resize(written);
    return buf;
}

bool FileExistsW(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD attr = GetFileAttributesW(path.c_str());
    return (attr != INVALID_FILE_ATTRIBUTES) && ((attr & FILE_ATTRIBUTE_DIRECTORY) == 0);
}

void EnsureDirectoriesW(const std::wstring& path) {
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

std::wstring GetAppDataPathW() {
    std::wstring envOverride = GetEnvVarW(L"APPDATA");
    if (!envOverride.empty()) {
        return envOverride;
    }
    wchar_t buf[MAX_PATH] = {0};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, buf))) {
        return std::wstring(buf);
    }
    return L"";
}

std::wstring GetPublicDocsPathW() {
    // The shell call can load a DLL. That needs the loader lock, which must not happen while we hold our mutex.
    const std::wstring shared = GetEnvVarW(L"PUBLIC");
    if (!shared.empty()) return shared + L"\\Documents";
    wchar_t buf[MAX_PATH] = {0};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_DOCUMENTS, nullptr, 0, buf))) {
        return std::wstring(buf);
    }
    return L"C:\\Users\\Public\\Documents";
}

// The debug log stops at this size, like the one of the proxies. The journals have no limit: they hold unlocks.
constexpr LONGLONG kMaxLogBytes = 1024 * 1024;

// True only if the whole line reached the file. With `maxBytes`, a file of that size is left as it is.
bool WriteAppendLineImmediateW(const std::wstring& filePath, const std::string& line, LONGLONG maxBytes = 0) {
    if (filePath.empty()) return false;
    HANDLE hFile = CreateFileW(
        filePath.c_str(),
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );
    if (hFile == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    if (maxBytes > 0 && GetFileSizeEx(hFile, &size) && size.QuadPart >= maxBytes) {
        CloseHandle(hFile);
        return false;
    }
    DWORD written = 0;
    const bool ok = WriteFile(hFile, line.data(), static_cast<DWORD>(line.size()), &written, nullptr) &&
                    written == line.size();
    CloseHandle(hFile);
    return ok;
}

void WriteDebugLogRaw(const std::string& msg) {
    if (!g_enableLog || g_debugLogPathW.empty()) return;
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
    WriteAppendLineImmediateW(g_debugLogPathW, line, kMaxLogBytes);
}

// A session that finds the log half full starts a new one. Otherwise the limit could cut off the session that the
// player wants to look at, and "Check Game Log" would explain a problem that is not there.
void MakeRoomInDebugLog() {
    WIN32_FILE_ATTRIBUTE_DATA info{};
    if (!g_enableLog || !GetFileAttributesExW(g_debugLogPathW.c_str(), GetFileExInfoStandard, &info)) return;
    if (info.nFileSizeHigh == 0 && info.nFileSizeLow < kMaxLogBytes / 2) return;
    HANDLE h = CreateFileW(g_debugLogPathW.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

bool LoadAchCoreIniFromPath(const std::wstring& cfgPath) {
    std::ifstream f(cfgPath.c_str());
    if (!f.is_open()) return false;

    std::string line;
    std::string section;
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
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string key = Trim(line.substr(0, eq));
        const std::string val = Trim(line.substr(eq + 1));

        if (section == "Settings" || section == "AchCore" || section.empty()) {
            if (key == "SteamAppId" && !val.empty()) g_steamAppId = val;
            else if ((key == "ProductId" || key == "UplayId") && !val.empty()) g_configuredProductId = val;
            else if (key == "KeyPrefix") g_keyPrefix = val;
            else if (key == "WriteGSE") g_writeGSE = ParseBool(val);
            else if (key == "WriteGoldberg") g_writeGoldberg = ParseBool(val);
            else if (key == "WriteCodex") g_writeCodex = ParseBool(val);
            else if (key == "CustomJsonDir" && !val.empty()) g_customJsonDirW = Utf8ToWide(val);
            else if (key == "GamesDbPath" && !val.empty()) g_gamesDbPathW = Utf8ToWide(val);
            else if (key == "DebugLog") g_enableLog = ParseBool(val);
            else if (key == "IdOffset") {
                try { g_idOffset = std::stoi(val); } catch (...) {}
            }
        } else if (section == "Map" || section == "Achievements") {
            try {
                const long long id = std::stoll(key);
                if (!val.empty()) g_achMap[id] = val;
            } catch (...) {}
        } else if (section == "ActionMap") {
            if (!key.empty() && !val.empty()) {
                g_actionMap[key] = val;
            }
        }
    }
    return true;
}

// Strictly read-only ProductId fallback scan of existing scene/emulator INIs (never modifies user files!)
void TryReadSceneIniProductIdReadOnly(const std::wstring& folderW) {
    if (!g_configuredProductId.empty() || folderW.empty()) return;

    const wchar_t* const kReadOnlyCandidates[] = {
        L"\\orbit_api.ini",
        L"\\uplay_r2.ini",
        L"\\uplay.ini",
        L"\\3DMGAME.ini",
        L"\\ALI213.ini"
    };

    for (const wchar_t* rel : kReadOnlyCandidates) {
        const std::wstring p = folderW + rel;
        if (!FileExistsW(p)) continue;
        std::ifstream f(p.c_str());
        if (!f.is_open()) continue;
        std::string line;
        while (std::getline(f, line)) {
            line = Trim(line);
            if (line.empty() || line[0] == ';' || line[0] == '#' || line[0] == '[') continue;
            const size_t eq = line.find('=');
            if (eq == std::string::npos) continue;
            const std::string key = Trim(line.substr(0, eq));
            const std::string val = Trim(line.substr(eq + 1));
            if (val.empty()) continue;
            if (_stricmp(key.c_str(), "GameId") == 0 ||
                _stricmp(key.c_str(), "ProductId") == 0 ||
                _stricmp(key.c_str(), "UplayId") == 0 ||
                _stricmp(key.c_str(), "app_id") == 0 ||
                _stricmp(key.c_str(), "AppId") == 0) {
                bool allDigits = true;
                for (char ch : val) {
                    if (ch < '0' || ch > '9') { allDigits = false; break; }
                }
                if (allDigits) {
                    g_configuredProductId = val;
                    return;
                }
            }
        }
    }
}

// Lightweight read-only games_db.json fallback matcher by executable basename or uplay_id
void TryResolveFromGamesDbLocked() {
    if (!g_steamAppId.empty() && !g_configuredProductId.empty()) return;

    std::vector<std::wstring> dbCandidates;
    if (!g_gamesDbPathW.empty()) dbCandidates.push_back(g_gamesDbPathW);
    if (!g_dllDirW.empty()) {
        dbCandidates.push_back(g_dllDirW + L"\\games_db.json");
        dbCandidates.push_back(g_dllDirW + L"\\..\\games_db.json");
    }
    if (!g_exeDirW.empty() && g_exeDirW != g_dllDirW) {
        dbCandidates.push_back(g_exeDirW + L"\\games_db.json");
        dbCandidates.push_back(g_exeDirW + L"\\..\\games_db.json");
    }

    std::string rawJson;
    for (const auto& cand : dbCandidates) {
        if (!FileExistsW(cand)) continue;
        std::ifstream f(cand.c_str(), std::ios::binary);
        if (!f.is_open()) continue;
        std::stringstream ss;
        ss << f.rdbuf();
        rawJson = ss.str();
        if (!rawJson.empty()) break;
    }
    StripUtf8Bom(rawJson);
    GameIds ids;
    if (!FindGameInDb(rawJson, g_exeNameUtf8, g_configuredProductId, ids)) return;
    if (g_steamAppId.empty()) g_steamAppId = ids.steamAppId;
    if (g_keyPrefix.empty()) g_keyPrefix = ids.keyPrefix;
    if (g_configuredProductId.empty()) g_configuredProductId = ids.productId;
}

// Lock shared with the Hub (`interprocess_dir_lock` in core/atomic_io.py): whoever holds
// `.ach_write.lock` open without sharing may read and replace achievements.json in that folder.
// Windows closes and deletes it when the holder exits or crashes, so it can never go stale.
class SaveDirLock {
public:
    SaveDirLock(const std::wstring& dir, DWORD timeoutMs) {
        const std::wstring path = dir + L"\\.ach_write.lock";
        const ULONGLONG deadline = GetTickCount64() + timeoutMs;
        for (;;) {
            h_ = CreateFileW(path.c_str(), GENERIC_WRITE | DELETE, 0, nullptr, OPEN_ALWAYS,
                             FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
            if (h_ != INVALID_HANDLE_VALUE) return;
            const DWORD err = GetLastError();
            // ACCESS_DENIED / DELETE_PENDING: the previous holder's file is just being deleted.
            const bool busy = err == ERROR_SHARING_VIOLATION || err == ERROR_ACCESS_DENIED ||
                              err == ERROR_DELETE_PENDING;
            if (!busy || GetTickCount64() >= deadline) return;
            Sleep(5);
        }
    }
    ~SaveDirLock() {
        if (h_ != INVALID_HANDLE_VALUE) CloseHandle(h_);
    }
    SaveDirLock(const SaveDirLock&) = delete;
    SaveDirLock& operator=(const SaveDirLock&) = delete;
    bool held() const { return h_ != INVALID_HANDLE_VALUE; }

private:
    HANDLE h_ = INVALID_HANDLE_VALUE;
};

// The hooked game thread waits here, so keep this short; a background thread saves the unlock if it runs out.
constexpr DWORD kSaveLockTimeoutMs = 1000;

// Lets the game thread finish its log and journal lines first; a running flush slows those down too.
constexpr DWORD kFlushDelayMs = 200;

// Achievement Watcher Next ignores a change that it handles more than 1 s after the file's time, which
// happens on a slow PC when it first has to be paged back in. So the time is renewed once, after this
// delay. It must stay well below the 10 s after which AW Next considers an unlock too old to show.
constexpr DWORD kSecondSignalDelayMs = 2000;

struct FlushJob {
    std::wstring dir;
    std::wstring file;
    HMODULE      self = nullptr; // keeps this DLL loaded until the thread is done
};

ULONGLONG LastWriteTime(HANDLE h) {
    FILETIME t{};
    if (!GetFileTime(h, nullptr, nullptr, &t)) return 0;
    return (static_cast<ULONGLONG>(t.dwHighDateTime) << 32) | t.dwLowDateTime;
}

// Holds the save lock: Windows refuses to replace a file that is open, so an unlock or a Hub save that
// arrives meanwhile has to wait for the flush instead of failing. Returns the file's time, 0 if unknown.
ULONGLONG FlushSavedFile(const FlushJob& job) {
    const SaveDirLock lock(job.dir, kSaveLockTimeoutMs);
    if (!lock.held()) return 0; // Windows writes the file out by itself a little later
    HANDLE h = CreateFileW(job.file.c_str(), GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0;
    FlushFileBuffers(h);
    const ULONGLONG savedTime = LastWriteTime(h);
    CloseHandle(h);
    return savedTime;
}

// Renews the time of a saved file without touching its content. Does nothing if the file was changed or
// removed since: a newer save gives its own signal.
void SignalSavedFileAgain(const FlushJob& job, ULONGLONG savedTime) {
    const SaveDirLock lock(job.dir, kSaveLockTimeoutMs);
    if (!lock.held()) return;
    HANDLE h = CreateFileW(job.file.c_str(), FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    if (LastWriteTime(h) == savedTime) {
        FILETIME now{};
        GetSystemTimeAsFileTime(&now);
        SetFileTime(h, nullptr, nullptr, &now);
    }
    CloseHandle(h);
}

DWORD WINAPI FlushThread(LPVOID param) {
    HMODULE self = nullptr;
    {
        const std::unique_ptr<FlushJob> job(static_cast<FlushJob*>(param));
        self = job->self;
        Sleep(kFlushDelayMs);
        try {
            const ULONGLONG savedTime = FlushSavedFile(*job);
            if (savedTime != 0) {
                Sleep(kSecondSignalDelayMs - kFlushDelayMs);
                SignalSavedFileAgain(*job, savedTime);
            }
        } catch (...) {}
    }
    FreeLibraryAndExitThread(self, 0);
}

// Waiting for the disk takes about 50 ms, the write itself about 1 ms. A saved file already survives a
// crash or exit of the game; the flush only matters if Windows crashes or the power fails, so it does not
// have to hold up the game thread.
void FlushInBackground(const std::wstring& dir, const std::wstring& file) noexcept {
    std::unique_ptr<FlushJob> job;
    try {
        job.reset(new FlushJob{dir, file});
    } catch (...) {
        return; // the file itself is already saved
    }
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, reinterpret_cast<LPCWSTR>(&FlushThread),
                            &job->self)) {
        return;
    }
    const HMODULE self = job->self;
    HANDLE thread = CreateThread(nullptr, 0, &FlushThread, job.get(), 0, nullptr);
    if (thread == nullptr) {
        FreeLibrary(self);
        return;
    }
    (void)job.release(); // the thread deletes it
    CloseHandle(thread);
}

// Reads the whole file. A missing file is an empty text. Returns false if the file exists but cannot
// be read: treating that as empty would erase the player's earlier achievements.
bool ReadSaveFileW(const std::wstring& path, std::string& out) {
    out.clear();
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 6; ++attempt) {
        h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) break;
        const DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return true;
        Sleep(static_cast<DWORD>(10 * (attempt + 1)));
    }
    if (h == INVALID_HANDLE_VALUE) return false;

    char buf[16384];
    DWORD got = 0;
    bool ok = true;
    for (;;) {
        if (!ReadFile(h, buf, sizeof(buf), &got, nullptr)) {
            ok = false;
            break;
        }
        if (got == 0) break;
        out.append(buf, got);
    }
    CloseHandle(h);
    return ok;
}

bool AtomicMoveWithRetryW(const std::wstring& srcPath, const std::wstring& dstPath) {
    DWORD err = ERROR_SUCCESS;
    for (int attempt = 0; attempt < 6; ++attempt) {
        if (MoveFileExW(srcPath.c_str(), dstPath.c_str(), MOVEFILE_REPLACE_EXISTING)) {
            return true;
        }
        err = GetLastError();
        if (err != ERROR_ACCESS_DENIED && err != ERROR_SHARING_VIOLATION && err != ERROR_LOCK_VIOLATION) {
            return false;
        }
        // Files copied from some packages are read-only, and Windows never replaces such a file. The Hub clears it too.
        const DWORD attr = GetFileAttributesW(dstPath.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_READONLY) != 0 &&
            SetFileAttributesW(dstPath.c_str(), attr & ~static_cast<DWORD>(FILE_ATTRIBUTE_READONLY))) {
            continue;
        }
        Sleep(static_cast<DWORD>(10 * (attempt + 1)));
    }
    SetLastError(err); // Sleep may have changed it; callers log it
    return false;
}

bool WriteAllTempFileW(const std::wstring& tmpPath, const std::string& payload) {
    HANDLE hFile = CreateFileW(
        tmpPath.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );
    if (hFile == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD totalWritten = 0;
    const DWORD toWrite = static_cast<DWORD>(payload.size());
    bool ok = true;
    while (totalWritten < toWrite) {
        DWORD chunkWritten = 0;
        if (!WriteFile(hFile, payload.data() + totalWritten, toWrite - totalWritten, &chunkWritten, nullptr) ||
            chunkWritten == 0) {
            ok = false;
            break;
        }
        totalWritten += chunkWritten;
    }
    CloseHandle(hFile);
    if (!ok) {
        DeleteFileW(tmpPath.c_str());
    }
    return ok;
}

// Copies a damaged file to `<name>.corrupt-<time>` and leaves the original in place. An identical copy
// from an earlier attempt is reused. Returns the copy's path, or empty if none could be made.
std::wstring BackUpCorruptFileW(const std::wstring& path, const std::string& content, long long ts) {
    const size_t slash = path.find_last_of(L"\\/");
    const std::wstring dir = (slash == std::wstring::npos) ? L"" : path.substr(0, slash + 1);
    WIN32_FIND_DATAW fd{};
    HANDLE find = FindFirstFileW((path + L".corrupt-*").c_str(), &fd);
    if (find != INVALID_HANDLE_VALUE) {
        std::wstring same;
        do {
            std::string copy;
            if (fd.nFileSizeHigh == 0 && fd.nFileSizeLow == content.size() &&
                ReadSaveFileW(dir + fd.cFileName, copy) && copy == content) {
                same = dir + fd.cFileName;
            }
        } while (same.empty() && FindNextFileW(find, &fd));
        FindClose(find);
        if (!same.empty()) return same;
    }
    std::wstring target = path + L".corrupt-" + std::to_wstring(ts);
    if (FileExistsW(target)) target += L"-" + std::to_wstring(GetTickCount64());
    return CopyFileW(path.c_str(), target.c_str(), TRUE) ? target : L"";
}

enum class SaveStatus {
    Wrote,
    AlreadyEarned,
    Failed,
    Busy    // like Failed, but only for now: another program or a busy disk was in the way
};

SaveStatus SaveGoldbergJsonImmediateW(const std::wstring& dir, const std::string& apiKey, long long unlockTs) {
    EnsureDirectoriesW(dir);
    const SaveDirLock lock(dir, kSaveLockTimeoutMs);
    if (!lock.held()) {
        WriteDebugLogRaw("WARNING: " + WideToUtf8(dir) + " is locked by another program; will try " + apiKey +
                         " again.");
        return SaveStatus::Busy;
    }

    const std::wstring filePath = dir + L"\\achievements.json";
    std::string existing;
    if (!ReadSaveFileW(filePath, existing)) {
        WriteDebugLogRaw("ERROR: Could not read " + WideToUtf8(filePath) + "; it was not overwritten, will try " + apiKey +
                         " again.");
        return SaveStatus::Busy;
    }
    const std::string original = existing;
    StripUtf8Bom(existing);

    const std::string key = JsonEscape(apiKey);
    std::string merged;
    JsonMergeResult res = MergeUnlockIntoJson(existing, key, unlockTs, merged);
    // Same policy as the Hub (GSESavesWriter._read_existing): never replace a file we cannot understand.
    if (res == JsonMergeResult::Corrupt) {
        const std::wstring backup = BackUpCorruptFileW(filePath, original, unlockTs);
        WriteDebugLogRaw("ERROR: " + WideToUtf8(filePath) + " is damaged and was left as it is (copy: " +
                         (backup.empty() ? std::string("could not be made") : WideToUtf8(backup)) + "); " + apiKey +
                         " was not saved. Repair or remove the file; the Hub then adds it from the event journal.");
        return SaveStatus::Failed;
    }
    if (res == JsonMergeResult::TooDeep) {
        WriteDebugLogRaw("WARNING: " + WideToUtf8(filePath) + " is nested too deeply to edit here; left " + apiKey +
                         " to the Hub.");
        return SaveStatus::Failed;
    }
    if (res == JsonMergeResult::AlreadyEarned) {
        return SaveStatus::AlreadyEarned;
    }

    wchar_t tmpSuffix[64] = {0};
    std::swprintf(
        tmpSuffix,
        64,
        L"\\.ach_core_%lu_%lu.tmp",
        static_cast<unsigned long>(GetCurrentProcessId()),
        static_cast<unsigned long>(GetCurrentThreadId())
    );
    const std::wstring tmpPath = dir + tmpSuffix;
    if (!WriteAllTempFileW(tmpPath, merged)) {
        WriteDebugLogRaw("ERROR: Could not write " + WideToUtf8(tmpPath) + "; will try " + apiKey + " again.");
        return SaveStatus::Busy;
    }
    // Swap only, never copy over the target: a copy cut short would leave a broken file.
    if (!AtomicMoveWithRetryW(tmpPath, filePath)) {
        WriteDebugLogRaw("ERROR: Could not replace " + WideToUtf8(filePath) + " (error " +
                         std::to_string(GetLastError()) + "); will try " + apiKey + " again.");
        DeleteFileW(tmpPath.c_str());
        return SaveStatus::Busy;
    }
    FlushInBackground(dir, filePath);
    return SaveStatus::Wrote;
}

// Unlocks that were in the way of something for a moment. They are already in the event journal, but the Hub that
// reads it may not be running, so a background thread saves them as soon as the file is free again.
struct BusySave {
    std::wstring dir;
    std::string  key;
    long long    ts;
};
std::mutex            g_busyMtx;
std::vector<BusySave> g_busySaves;
bool                  g_busyThreadRuns = false;
bool                  g_busyFresh      = false; // something was added while the thread was waiting
DWORD                 g_busyRetryMs    = 2000; // doubles up to a minute

DWORD WINAPI BusySaveThread(LPVOID self) {
    const DWORD shortest = g_busyRetryMs;
    DWORD delay = shortest;
    for (;;) {
        // In short steps: a new unlock must not wait behind a folder that never works.
        for (DWORD waited = 0; waited < delay; waited += shortest) {
            Sleep((std::min)(shortest, delay - waited));
            std::lock_guard<std::mutex> lock(g_busyMtx);
            if (g_busyFresh) delay = shortest;
            g_busyFresh = false;
        }
        delay = (delay < 30000) ? delay * 2 : 60000;
        try {
            std::vector<BusySave> todo;
            {
                std::lock_guard<std::mutex> lock(g_busyMtx);
                todo = g_busySaves;
            }
            std::set<std::wstring> blocked; // one try per folder and round, and a blocked one must not hold up the others
            for (const BusySave& s : todo) {
                if (blocked.count(s.dir) != 0) continue;
                // Same rule as the Hub (live_earned_time): Achievement Watcher Next skips an unlock that is 10 s old.
                const long long now = static_cast<long long>(std::time(nullptr));
                const long long ts = (now - s.ts >= 3 && now - s.ts <= 60) ? now : s.ts;
                const SaveStatus st = SaveGoldbergJsonImmediateW(s.dir, s.key, ts);
                if (st == SaveStatus::Busy) {
                    blocked.insert(s.dir);
                    continue;
                }
                // Also if the Hub was faster: "Check Game Log" would call the unlock lost otherwise.
                if (st != SaveStatus::Failed) WriteDebugLogRaw("Saved in the background: " + s.key);
                std::lock_guard<std::mutex> lock(g_busyMtx);
                g_busySaves.erase(std::remove_if(g_busySaves.begin(), g_busySaves.end(),
                                                 [&](const BusySave& o) { return o.dir == s.dir && o.key == s.key; }),
                                  g_busySaves.end());
            }
        } catch (...) {}
        std::lock_guard<std::mutex> lock(g_busyMtx);
        if (g_busySaves.empty()) {
            g_busyThreadRuns = false;
            break;
        }
    }
    FreeLibraryAndExitThread(static_cast<HMODULE>(self), 0);
}

// SaveGoldbergJsonImmediateW, and later in the background if something was in the way.
SaveStatus SaveNowOrSoon(const std::wstring& dir, const std::string& apiKey, long long unlockTs) {
    const SaveStatus st = SaveGoldbergJsonImmediateW(dir, apiKey, unlockTs);
    if (st != SaveStatus::Busy) return st;
    std::lock_guard<std::mutex> lock(g_busyMtx);
    for (const BusySave& s : g_busySaves) {
        if (s.dir == dir && s.key == apiKey) return st;
    }
    g_busySaves.push_back({dir, apiKey, unlockTs});
    g_busyFresh = g_busyThreadRuns;
    if (g_busyThreadRuns) return st;
    HMODULE self = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, reinterpret_cast<LPCWSTR>(&BusySaveThread), &self)) {
        return st;
    }
    HANDLE thread = CreateThread(nullptr, 0, &BusySaveThread, self, 0, nullptr);
    if (thread == nullptr) {
        FreeLibrary(self);
        return st;
    }
    g_busyThreadRuns = true;
    CloseHandle(thread);
    return st;
}

void SaveCodexIniImmediate(const std::string& apiKey, long long unlockTs) {
    if (g_steamAppId.empty()) return;
    const std::wstring dir = GetPublicDocsPathW() + L"\\Steam\\CODEX\\" + Utf8ToWide(g_steamAppId);
    EnsureDirectoriesW(dir);
    const std::wstring filePath = dir + L"\\achievements.ini";

    std::ifstream in(filePath.c_str());
    std::string existing;
    if (in.is_open()) {
        std::stringstream ss;
        ss << in.rdbuf();
        existing = ss.str();
    }
    const std::string header = "[" + apiKey + "]";
    if (existing.find(header) != std::string::npos) return;

    std::ostringstream block;
    block << header << "\r\n"
          << "Achieved=1\r\n"
          << "CurProgress=0\r\n"
          << "MaxProgress=0\r\n"
          << "UnlockTime=" << unlockTs << "\r\n\r\n";
    if (WriteAppendLineImmediateW(filePath, block.str())) FlushInBackground(dir, filePath);
}

// An unlock that could not be stored is tried again when the game repeats it, but not on every call: some
// games repeat it each frame, and one attempt can hold the game thread for up to kSaveLockTimeoutMs.
constexpr ULONGLONG kRetryDelayMs = 5000;

// `call` names the game call, not the achievement: a failed action must not hold back a real unlock.
bool SaveAttemptAllowedLocked(const std::string& call) {
    const auto it = g_nextSaveAttempt.find(call);
    return it == g_nextSaveAttempt.end() || GetTickCount64() >= it->second;
}

void NoteSaveResultLocked(const std::string& call, bool stored) {
    if (stored) g_nextSaveAttempt.erase(call);
    else g_nextSaveAttempt[call] = GetTickCount64() + kRetryDelayMs;
}

std::string EffectiveProductIdStringLocked() {
    const uint32_t rt = g_runtimeProductId.load(std::memory_order_acquire);
    if (rt != 0) {
        return std::to_string(rt);
    }
    return g_configuredProductId;
}

void FlushAchievementKeyTargetsLocked(
    const std::string& apiKey,
    long long unlockTs,
    std::string& outPrimaryStatus
) {
    outPrimaryStatus = "journal_only";

    if (!g_customJsonDirW.empty()) {
        const SaveStatus st = SaveNowOrSoon(g_customJsonDirW, apiKey, unlockTs);
        outPrimaryStatus = (st == SaveStatus::Wrote) ? "written"
                         : (st == SaveStatus::AlreadyEarned) ? "already_earned" : "failed";
        WriteDebugLogRaw(std::string("CustomJsonDir [") + outPrimaryStatus + "] -> " +
                         WideToUtf8(g_customJsonDirW) + "\\achievements.json (" + apiKey + ")");
    }

    if (!g_steamAppId.empty()) {
        const std::wstring appIdW = Utf8ToWide(g_steamAppId);
        const std::wstring appDataW = GetAppDataPathW();
        if (g_writeGSE && !appDataW.empty()) {
            const std::wstring gseDir = appDataW + L"\\GSE Saves\\" + appIdW;
            const SaveStatus st = SaveNowOrSoon(gseDir, apiKey, unlockTs);
            outPrimaryStatus = (st == SaveStatus::Wrote) ? "written"
                             : (st == SaveStatus::AlreadyEarned) ? "already_earned" : "failed";
            WriteDebugLogRaw(std::string("GSE Saves [") + outPrimaryStatus + "] -> " +
                             WideToUtf8(gseDir) + "\\achievements.json (" + apiKey + ")");
        }
        if (g_writeGoldberg && !appDataW.empty()) {
            const std::wstring gbDir = appDataW + L"\\Goldberg SteamEmu Saves\\" + appIdW;
            const SaveStatus st = SaveNowOrSoon(gbDir, apiKey, unlockTs);
            WriteDebugLogRaw(std::string("Goldberg Saves [") +
                             ((st == SaveStatus::Wrote) ? "written" :
                              (st == SaveStatus::AlreadyEarned) ? "already_earned" : "failed") +
                             "] -> " + WideToUtf8(gbDir) + "\\achievements.json (" + apiKey + ")");
        }
        if (g_writeCodex) {
            SaveCodexIniImmediate(apiKey, unlockTs);
        }
    } else if (g_customJsonDirW.empty()) {
        WriteDebugLogRaw("NOTICE: SteamAppId not configured; achievement persisted synchronously to ach_core_events.jsonl (" + apiKey + ").");
    }
}

void EnsureInitializedLocked(HMODULE hSelf) {
    if (g_persistInitialized) return;
    g_persistInitialized = true;

    std::vector<wchar_t> modBuf(4096, L'\0');
    const DWORD mn = GetModuleFileNameW(hSelf, modBuf.data(), static_cast<DWORD>(modBuf.size() - 1));
    if (mn > 0) {
        const std::wstring full(modBuf.data(), mn);
        const size_t slash = full.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
            g_dllDirW = full.substr(0, slash);
            g_dllNameUtf8 = WideToUtf8(full.substr(slash + 1));
        } else {
            g_dllNameUtf8 = WideToUtf8(full);
        }
    }

    std::vector<wchar_t> exeBuf(4096, L'\0');
    const DWORD en = GetModuleFileNameW(nullptr, exeBuf.data(), static_cast<DWORD>(exeBuf.size() - 1));
    if (en > 0) {
        const std::wstring fullExe(exeBuf.data(), en);
        const size_t slash = fullExe.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
            g_exeDirW = fullExe.substr(0, slash);
            g_exeNameUtf8 = WideToUtf8(fullExe.substr(slash + 1));
        } else {
            g_exeNameUtf8 = WideToUtf8(fullExe);
        }
    }

    const std::wstring baseDirW = !g_dllDirW.empty() ? g_dllDirW : g_exeDirW;

    // Load config INI (check DLL directory first, then EXE directory if ASI is in scripts/ or plugins/)
    const wchar_t* const kIniNames[] = {
        L"\\ach_core.ini",
        L"\\uplay_ach_map.ini",
        L"\\fc3_ach_map.ini"
    };
    bool iniLoaded = false;
    for (const wchar_t* iniRel : kIniNames) {
        if (!g_dllDirW.empty() && LoadAchCoreIniFromPath(g_dllDirW + iniRel)) {
            iniLoaded = true;
            break;
        }
        if (!g_exeDirW.empty() && g_exeDirW != g_dllDirW && LoadAchCoreIniFromPath(g_exeDirW + iniRel)) {
            iniLoaded = true;
            break;
        }
    }
    (void)iniLoaded;

    // Environment overrides (ProductId fallback tier 2 + harness isolation overrides)
    const std::wstring envProd = GetEnvVarW(L"UBI_ACH_PRODUCT_ID");
    if (!envProd.empty()) {
        g_configuredProductId = WideToUtf8(envProd);
    }
    const std::wstring envAppId = GetEnvVarW(L"UBI_ACH_STEAM_APPID");
    if (!envAppId.empty()) {
        g_steamAppId = WideToUtf8(envAppId);
    }
    const std::wstring envCustomDir = GetEnvVarW(L"UBI_ACH_CUSTOM_JSON_DIR");
    if (!envCustomDir.empty()) {
        g_customJsonDirW = envCustomDir;
    }
    const std::wstring envWriteGse = GetEnvVarW(L"UBI_ACH_WRITE_GSE");
    if (!envWriteGse.empty()) {
        g_writeGSE = ParseBool(WideToUtf8(envWriteGse));
    }

    // Read-only scene INI fallback (orbit_api.ini / uplay_r2.ini) + games_db.json EXE fallback
    TryReadSceneIniProductIdReadOnly(g_exeDirW);
    TryReadSceneIniProductIdReadOnly(g_dllDirW);
    TryResolveFromGamesDbLocked();

    if (!g_configuredProductId.empty() && g_runtimeProductId.load(std::memory_order_relaxed) == 0) {
        try {
            unsigned long parsed = std::stoul(g_configuredProductId);
            if (parsed > 0) {
                g_runtimeProductId.store(static_cast<uint32_t>(parsed), std::memory_order_release);
            }
        } catch (...) {}
    }

    const std::wstring envLogPath = GetEnvVarW(L"UBI_ACH_LOG_PATH");
    g_debugLogPathW = !envLogPath.empty() ? envLogPath : (baseDirW + L"\\uplay_ach_debug.log");
    MakeRoomInDebugLog();

    const std::wstring envEventsPath = GetEnvVarW(L"UBI_ACH_EVENTS_PATH");
    g_eventsJsonlPathW = !envEventsPath.empty() ? envEventsPath : (baseDirW + L"\\ach_core_events.jsonl");
    g_actionsJsonlPathW = baseDirW + L"\\ach_core_actions.jsonl";

    WriteDebugLogRaw(
        "DLL loaded: Self=" + g_dllNameUtf8 +
        " | Base=0x" + ([&]() {
            char b[32];
            std::snprintf(b, sizeof(b), "%llx", static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(hSelf)));
            return std::string(b);
        })() +
        " | Orig=ach_core_dynamic (LAZY)" +
        " | SteamAppId=" + (g_steamAppId.empty() ? "(not set)" : g_steamAppId) +
        " | WriteGSE=" + (g_writeGSE ? "1" : "0") +
        " | WriteGoldberg=" + (g_writeGoldberg ? "1" : "0") +
        " | MapEntries=" + std::to_string(g_achMap.size()) +
        " | IdOffset=" + std::to_string(g_idOffset) +
        " | ProductId=" + (EffectiveProductIdStringLocked().empty() ? "(auto)" : EffectiveProductIdStringLocked()) +
        " | Exe=" + g_exeNameUtf8
    );
}

} // namespace

void InitPersistenceEngine(HMODULE hSelf) noexcept {
    try {
        std::lock_guard<std::mutex> lock(g_persistMtx);
        EnsureInitializedLocked(hSelf);
    } catch (...) {}
}

void LogDebug(const std::string& msg) noexcept {
    try {
        std::lock_guard<std::mutex> lock(g_persistMtx);
        EnsureInitializedLocked(GetSelfModule());
        WriteDebugLogRaw(msg);
    } catch (...) {}
}

void RecordRuntimeProductId(uint32_t productId, UbiGeneration gen, const char* sourceFn, const char* moduleName) noexcept {
    try {
        std::lock_guard<std::mutex> lock(g_persistMtx);
        EnsureInitializedLocked(GetSelfModule());
        if (productId > 0) {
            g_runtimeProductId.store(productId, std::memory_order_release);
        }
        const long long ts = static_cast<long long>(std::time(nullptr));
        const char* genStr = (gen == UbiGeneration::R2) ? "R2" : "R1";
        const std::string fnStr = sourceFn ? sourceFn : "Init";
        const std::string modStr = moduleName ? moduleName : "";

        if (gen == UbiGeneration::R2) {
            WriteDebugLogRaw("UPC_Init called -> Version=1 | ProductId=" + std::to_string(productId) +
                             " | Module=" + modStr);
        } else {
            WriteDebugLogRaw(fnStr + " called -> UplayId=" + std::to_string(productId) +
                             " | Module=" + modStr);
        }

        std::ostringstream jl;
        jl << "{\"event\":\"product_id\",\"gen\":\"" << genStr
           << "\",\"source_fn\":\"" << JsonEscape(fnStr)
           << "\",\"module\":\"" << JsonEscape(modStr)
           << "\",\"product_id\":" << productId
           << ",\"timestamp\":" << ts << "}\n";
        WriteAppendLineImmediateW(g_eventsJsonlPathW, jl.str());
    } catch (...) {}
}

void RecordAchievementUnlockImmediate(
    uint32_t rawAchId,
    UbiGeneration gen,
    const char* sourceFn,
    const char* moduleName
) noexcept {
    try {
        std::lock_guard<std::mutex> lock(g_persistMtx);
        EnsureInitializedLocked(GetSelfModule());

        // Per-session deduplication across loader -> core or game-loop spam
        const uint64_t dedupKey = (static_cast<uint64_t>(static_cast<uint32_t>(gen)) << 32) | static_cast<uint64_t>(rawAchId);
        if (g_sessionUnlockedIds.find(dedupKey) != g_sessionUnlockedIds.end()) {
            return;
        }
        const long long mappedId = static_cast<long long>(rawAchId) + g_idOffset;
        std::string apiKey;
        auto it = g_achMap.find(mappedId);
        if (it != g_achMap.end()) {
            apiKey = it->second;
        } else if (!g_keyPrefix.empty()) {
            apiKey = g_keyPrefix + std::to_string(mappedId);
        } else {
            apiKey = "Achievement_" + std::to_string(mappedId);
        }
        const std::string call = "unlock:" + std::to_string(dedupKey);
        if (!SaveAttemptAllowedLocked(call)) return;

        const long long nowTs = static_cast<long long>(std::time(nullptr));
        const std::string fnStr = sourceFn ? sourceFn : "AchievementUnlock";
        const std::string modStr = moduleName ? moduleName : "";
        const char* genStr = (gen == UbiGeneration::R2) ? "R2" : "R1";

        WriteDebugLogRaw(fnStr + " -> RawID=" + std::to_string(rawAchId) +
                         " | MappedID=" + std::to_string(mappedId) +
                         " -> Key=" + apiKey +
                         " | Module=" + modStr);

        std::string writeStatus;
        FlushAchievementKeyTargetsLocked(apiKey, nowTs, writeStatus);

        const std::string prodStr = EffectiveProductIdStringLocked();
        std::ostringstream jl;
        jl << "{\"event\":\"achievement_unlock\",\"gen\":\"" << genStr
           << "\",\"source_fn\":\"" << JsonEscape(fnStr)
           << "\",\"module\":\"" << JsonEscape(modStr)
           << "\",\"product_id\":\"" << JsonEscape(prodStr)
           << "\",\"steam_appid\":\"" << JsonEscape(g_steamAppId)
           << "\",\"raw_id\":" << rawAchId
           << ",\"mapped_id\":" << mappedId
           << ",\"api_key\":\"" << JsonEscape(apiKey)
           << "\",\"status\":\"" << JsonEscape(writeStatus)
           << "\",\"earned_time\":" << nowTs << "}\n";
        const bool journaled = WriteAppendLineImmediateW(g_eventsJsonlPathW, jl.str());

        // Forget the unlock only once it is stored somewhere: the save file, or the journal the Hub reads.
        const bool stored = journaled || writeStatus == "written" || writeStatus == "already_earned";
        NoteSaveResultLocked(call, stored);
        if (stored) {
            g_sessionUnlockedIds.insert(dedupKey);
            g_capturedUnlockCount.fetch_add(1, std::memory_order_acq_rel);
        } else {
            WriteDebugLogRaw("ERROR: " + apiKey + " could not be stored anywhere; will try again when the game repeats it.");
        }
    } catch (...) {}
}

void RecordActionsCompletedImmediate(
    const char** actionIdsUtf8,
    uint32_t actionCount,
    const char* moduleName
) noexcept {
    if (!actionIdsUtf8 || actionCount == 0) return;
    try {
        std::lock_guard<std::mutex> lock(g_persistMtx);
        EnsureInitializedLocked(GetSelfModule());

        const uint32_t clampedCount = (actionCount > 256) ? 256 : actionCount;
        const long long nowTs = static_cast<long long>(std::time(nullptr));
        const std::string modStr = moduleName ? moduleName : "";
        const std::string prodStr = EffectiveProductIdStringLocked();

        std::string joined;
        std::string actionsBatch;
        for (uint32_t i = 0; i < clampedCount; ++i) {
            const char* rawPtr = actionIdsUtf8[i];
            if (!rawPtr) continue;
            // Safe bounded string read
            size_t len = 0;
            while (len < 256 && rawPtr[len] != '\0') ++len;
            const std::string actName(rawPtr, len);
            if (actName.empty()) continue;

            if (!joined.empty()) joined += ", ";
            joined += actName;

            if (g_sessionCompletedActions.insert(actName).second) {
                std::ostringstream al;
                al << "{\"event\":\"action_completed\",\"gen\":\"R1\",\"module\":\"" << JsonEscape(modStr)
                   << "\",\"product_id\":\"" << JsonEscape(prodStr)
                   << "\",\"action_id\":\"" << JsonEscape(actName)
                   << "\",\"timestamp\":" << nowTs << "}\n";
                actionsBatch += al.str();
            }

            // If [ActionMap] explicitly maps this Club Action to a Steam/GSE achievement key, persist it.
            // The Hub does not read the action journal, so a failed save is tried again here.
            const auto mapIt = g_actionMap.find(actName);
            if (mapIt != g_actionMap.end() && !mapIt->second.empty() &&
                g_sessionSavedActions.count(actName) == 0 && SaveAttemptAllowedLocked("action:" + actName)) {
                std::string st;
                FlushAchievementKeyTargetsLocked(mapIt->second, nowTs, st);
                bool stored = (st == "written" || st == "already_earned");
                if (!stored) {
                    // No save file has it (WriteGSE=0, or the save failed), so the Hub must learn it from the event journal
                    std::ostringstream el;
                    el << "{\"event\":\"achievement_unlock\",\"gen\":\"R1\",\"source_fn\":\"UPLAY_WIN_SetActionsCompleted\""
                       << ",\"module\":\"" << JsonEscape(modStr)
                       << "\",\"product_id\":\"" << JsonEscape(prodStr)
                       << "\",\"steam_appid\":\"" << JsonEscape(g_steamAppId)
                       << "\",\"api_key\":\"" << JsonEscape(mapIt->second)
                       << "\",\"status\":\"" << JsonEscape(st)
                       << "\",\"earned_time\":" << nowTs << "}\n";
                    stored = WriteAppendLineImmediateW(g_eventsJsonlPathW, el.str());
                }
                NoteSaveResultLocked("action:" + actName, stored);
                if (stored) g_sessionSavedActions.insert(actName);
                WriteDebugLogRaw("ActionMap match: " + actName + " -> " + mapIt->second + " (" + st + ")");
            }
        }
        if (!actionsBatch.empty()) {
            WriteAppendLineImmediateW(g_actionsJsonlPathW, actionsBatch);
            // Only if something is new: some games report all their finished actions again and again.
            WriteDebugLogRaw("UPLAY_WIN_SetActionsCompleted -> " + joined + " | Module=" + modStr);
        }
    } catch (...) {}
}

void RecordSessionInit(UbiGeneration gen, const char* sourceFn, const char* moduleName) noexcept {
    try {
        std::lock_guard<std::mutex> lock(g_persistMtx);
        EnsureInitializedLocked(GetSelfModule());
        const std::string fnStr = sourceFn ? sourceFn : "Init";
        const std::string modStr = moduleName ? moduleName : "";
        const char* genStr = (gen == UbiGeneration::R2) ? "R2" : "R1";
        WriteDebugLogRaw(fnStr + " called | Gen=" + genStr + " | Module=" + modStr);
    } catch (...) {}
}

uint32_t GetCapturedUnlockCount() noexcept {
    return g_capturedUnlockCount.load(std::memory_order_acquire);
}

uint32_t GetResolvedProductId() noexcept {
    return g_runtimeProductId.load(std::memory_order_acquire);
}

} // namespace ach_core
