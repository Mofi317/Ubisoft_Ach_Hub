#pragma once

// Saves one unlock into an achievements.json. Shared by the R1 proxy, the R2 proxy and the side-load DLL.
// The file also belongs to the Hub, ach_core and other tools: only the unlocked entry is changed, and a
// file that cannot be read is never replaced, because that would erase the player's earlier achievements.

#include <windows.h>

#include <ctime>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "../ach_core/ach_core_json.h"

namespace proxy_save {

enum class Status {
    Wrote,
    AlreadyEarned,
    Failed,
};

typedef void (*LogFn)(const std::string&);

// The game thread waits here, so keep it short. An unlock that could not be saved is tried again later.
constexpr DWORD kWaitMs = 1000;

struct Pending {
    std::wstring dir;
    std::string  key;
    long long    ts;
};
// Unlocks that no attempt has saved yet, and when their folder may be tried again: some games repeat their
// unlocks on every frame, and one attempt can hold the game thread for a second. Every folder counts for
// itself, so a folder that never works does not stop the others. Used under the caller's lock.
constexpr ULONGLONG kRetryDelayMs = 5000;
inline std::vector<Pending>              g_pending;
inline std::map<std::wstring, ULONGLONG> g_nextTry;

inline std::string Escape(const std::string& s) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    for (const char ch : s) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (c == '"' || c == '\\') {
            out += '\\';
            out += ch;
        } else if (c < 0x20) {
            out += "\\u00";
            out += kHex[c >> 4];
            out += kHex[c & 15];
        } else {
            out += ch;
        }
    }
    return out;
}

// The lock that the Hub (`interprocess_dir_lock` in core/atomic_io.py) and ach_core take as well. Windows
// deletes the file when its holder exits or crashes, so it can never go stale.
class DirLock {
public:
    explicit DirLock(const std::wstring& dir) {
        const std::wstring path = dir + L"\\.ach_write.lock";
        const ULONGLONG deadline = GetTickCount64() + kWaitMs;
        for (;;) {
            h_ = CreateFileW(path.c_str(), GENERIC_WRITE | DELETE, 0, nullptr, OPEN_ALWAYS,
                             FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
            if (h_ != INVALID_HANDLE_VALUE) return;
            const DWORD err = GetLastError();
            const bool busy = err == ERROR_SHARING_VIOLATION || err == ERROR_ACCESS_DENIED ||
                              err == ERROR_DELETE_PENDING;
            if (!busy || GetTickCount64() >= deadline) return;
            Sleep(5);
        }
    }
    ~DirLock() {
        if (h_ != INVALID_HANDLE_VALUE) CloseHandle(h_);
    }
    DirLock(const DirLock&) = delete;
    DirLock& operator=(const DirLock&) = delete;
    bool held() const { return h_ != INVALID_HANDLE_VALUE; }

private:
    HANDLE h_ = INVALID_HANDLE_VALUE;
};

// A missing file is an empty text; false means that it exists but cannot be read.
inline bool ReadAll(const std::wstring& path, std::string& out) {
    out.clear();
    HANDLE h = INVALID_HANDLE_VALUE;
    const ULONGLONG deadline = GetTickCount64() + kWaitMs;
    for (;;) {
        h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) break;
        const DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return true;
        if (GetTickCount64() >= deadline) return false;
        Sleep(15);
    }
    char buf[8192];
    DWORD got = 0;
    bool ok = true;
    while ((ok = ReadFile(h, buf, sizeof(buf), &got, nullptr) != 0) && got != 0) out.append(buf, got);
    CloseHandle(h);
    return ok;
}

inline bool WriteAll(const std::wstring& path, const std::string& data) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD done = 0;
    const bool ok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &done, nullptr) != 0 &&
                    done == data.size();
    CloseHandle(h);
    if (!ok) DeleteFileW(path.c_str());
    return ok;
}

inline bool MoveWithRetry(const std::wstring& from, const std::wstring& to) {
    SetFileAttributesW(to.c_str(), FILE_ATTRIBUTE_NORMAL);
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return true;
        const DWORD err = GetLastError();
        if (err != ERROR_ACCESS_DENIED && err != ERROR_SHARING_VIOLATION && err != ERROR_LOCK_VIOLATION) return false;
        Sleep(static_cast<DWORD>(15 * (attempt + 1)));
    }
    return false;
}

// Removes commas directly before `}` or `]`, the usual slip in a file edited by hand. Text in quotes stays.
inline std::string WithoutTrailingCommas(const std::string& s) {
    std::string out;
    bool quoted = false;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (quoted && c == '\\' && i + 1 < s.size()) {
            out += c;
            out += s[++i];
            continue;
        }
        if (c == '"') quoted = !quoted;
        if (!quoted && c == ',') {
            const size_t next = s.find_first_not_of(" \t\r\n", i + 1);
            if (next != std::string::npos && (s[next] == '}' || s[next] == ']')) continue;
        }
        out += c;
    }
    return out;
}

inline Status SaveOnce(const std::wstring& dir, const std::string& key, long long ts, LogFn log) {
    const DirLock lock(dir);
    if (!lock.held()) {
        log("WARNING: the save folder is locked by another program; will retry " + key);
        return Status::Failed;
    }
    const std::wstring file = dir + L"\\achievements.json";
    std::string text, merged;
    ach_core::JsonMergeResult res = ach_core::JsonMergeResult::Corrupt;
    // A damaged file is read again: a program that does not use the lock may still be writing it.
    for (int attempt = 0; attempt < 3 && res == ach_core::JsonMergeResult::Corrupt; ++attempt) {
        if (attempt > 0) Sleep(50);
        if (!ReadAll(file, text)) {
            log("WARNING: achievements.json is in use by another program and was left as it is; will retry " + key);
            return Status::Failed;
        }
        if (text.compare(0, 3, "\xEF\xBB\xBF") == 0) text.erase(0, 3);
        res = ach_core::MergeUnlockIntoJson(text, Escape(key), ts, merged);
    }
    if (res == ach_core::JsonMergeResult::Corrupt) {
        res = ach_core::MergeUnlockIntoJson(WithoutTrailingCommas(text), Escape(key), ts, merged);
    }
    if (res == ach_core::JsonMergeResult::AlreadyEarned) return Status::AlreadyEarned;
    if (res == ach_core::JsonMergeResult::TooDeep) {
        log("ERROR: achievements.json is nested too deeply to edit; left as it is");
        return Status::Failed;
    }
    if (res == ach_core::JsonMergeResult::Corrupt) {
        std::wstring aside = file + L".corrupt-" + std::to_wstring(ts);
        if (GetFileAttributesW(aside.c_str()) != INVALID_FILE_ATTRIBUTES) {
            aside += L"-" + std::to_wstring(GetTickCount64());
        }
        if (!MoveWithRetry(file, aside)) {
            log("ERROR: Corrupt achievements.json could not be moved to quarantine; aborted overwrite.");
            return Status::Failed;
        }
        log("WARNING: Quarantined corrupt achievements.json (.corrupt-" + std::to_string(ts) +
            "); continuing with a fresh file.");
        ach_core::MergeUnlockIntoJson("", Escape(key), ts, merged);
    }

    const std::wstring tmp = dir + L"\\.ach_proxy_" + std::to_wstring(GetCurrentProcessId()) + L"_" +
                             std::to_wstring(GetCurrentThreadId()) + L".tmp";
    if (!WriteAll(tmp, merged)) return Status::Failed;
    if (MoveWithRetry(tmp, file)) return Status::Wrote;
    const bool copied = CopyFileW(tmp.c_str(), file.c_str(), FALSE) != 0;
    DeleteFileW(tmp.c_str());
    return copied ? Status::Wrote : Status::Failed;
}

// Tries the unlocks again that could not be saved before, with their original time. `now` skips the delay.
inline void RetryPending(LogFn log, bool now = false) {
    std::vector<Pending> left;
    std::set<std::wstring> blocked;
    for (const Pending& p : g_pending) {
        if (blocked.count(p.dir) == 0 && (now || GetTickCount64() >= g_nextTry[p.dir])) {
            if (SaveOnce(p.dir, p.key, p.ts, log) != Status::Failed) {
                log("Saved on retry: " + p.key);
                continue;
            }
            g_nextTry[p.dir] = GetTickCount64() + kRetryDelayMs;
        }
        blocked.insert(p.dir); // keeps the order of the unlocks, and one failure per folder is enough
        left.push_back(p);
    }
    g_pending.swap(left);
}

// `dir` must exist. After `Failed` the unlock is kept for RetryPending.
inline Status Save(const std::wstring& dir, const std::string& key, LogFn log) {
    bool waiting = false;
    for (const Pending& p : g_pending) {
        if (p.dir != dir) continue;
        if (p.key == key) return Status::Failed;
        waiting = true;
    }
    const long long ts = static_cast<long long>(std::time(nullptr));
    if (!waiting || GetTickCount64() >= g_nextTry[dir]) {
        const Status st = SaveOnce(dir, key, ts, log);
        if (st != Status::Failed) return st;
        g_nextTry[dir] = GetTickCount64() + kRetryDelayMs;
    }
    g_pending.push_back({dir, key, ts});
    return Status::Failed;
}

} // namespace proxy_save
