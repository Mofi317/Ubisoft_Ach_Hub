// White-box tests for the achievements.json writer. The source is included directly so its internal
// functions can be tested without loading the DLL into a process.
//   test_save_writer.exe <folder>                          run the checks in a scratch folder
//   test_save_writer.exe --stress <folder> <prefix> <n>    save n unlocks, print those left to the Hub
#include "../ach_core_persistence.cpp"

#include <algorithm>
#include <functional>
#include <thread>

namespace ach_core {
HMODULE GetSelfModule() noexcept { return GetModuleHandleW(nullptr); }
} // namespace ach_core

using namespace ach_core;

namespace {

int g_failures = 0;

void Check(bool ok, const char* what) {
    std::printf("[%s][%s] %s\n", ok ? "PASS" : "FAIL", kArchName, what);
    if (!ok) ++g_failures;
}

std::string Merge(const std::string& text, JsonMergeResult expected, const char* what) {
    std::string out;
    Check(MergeUnlockIntoJson(text, "K", 7, out) == expected, what);
    return out;
}

bool Has(const std::string& text, const char* part) { return text.find(part) != std::string::npos; }

void TestMerge() {
    const auto merged = JsonMergeResult::Merged;
    const auto earned = JsonMergeResult::AlreadyEarned;
    const auto corrupt = JsonMergeResult::Corrupt;
    const std::string fresh = "{\n  \"K\": {\n    \"earned\": true,\n    \"earned_time\": 7\n  }\n}\n";

    Check(Merge("", merged, "empty text") == fresh, "empty text becomes a one-entry file");
    Check(Merge(" \r\n", merged, "blank text") == fresh, "blank text becomes a one-entry file");
    Check(Merge("{}", merged, "empty object") + "\n" == fresh, "empty object gets the entry");

    const std::string other = "{\n  \"A\": {\"displayName\": \"\xD8\xA7 \\\"}{\\\"\", \"progress\": [1, {\"x\": null}], \"earned\": false}\n}\n";
    const std::string withOther = Merge(other, merged, "another entry present");
    Check(withOther.compare(0, other.size() - 3, other, 0, other.size() - 3) == 0, "other entries stay byte-identical");
    Check(Has(withOther, "},\n  \"K\": {"), "new entry is appended after a comma");

    const std::string locked = Merge(
        "{\"K\": {\"description\": \"d\", \"earned\": false, \"earned_time\": 0, \"displayName\": \"n\"}, \"Z\": 1}",
        merged, "locked entry");
    Check(Has(locked, "\"earned\": true") && Has(locked, "\"earned_time\": 7") && !Has(locked, "false"),
          "locked entry becomes earned");
    Check(Has(locked, "\"description\": \"d\"") && Has(locked, "\"displayName\": \"n\"") && Has(locked, "\"Z\": 1"),
          "name, description and later entries are kept");
    Check(Has(Merge("{\"K\": null}", merged, "non-object entry"), "\"earned\": true"), "non-object entry is replaced");

    Merge("{\"K\": {\"earned\": true, \"earned_time\": 1}}", earned, "earned: true is left alone");
    Merge("{\"K\": {\"earned\": 1}}", earned, "earned: 1 is left alone");
    Merge("{\"K\": {\"earned\": \"True\"}}", earned, "earned: \"True\" is left alone");
    Merge("{\"K\": {\"earned\": 0}}", merged, "earned: 0 can be unlocked");

    for (const char* bad : {"[]", "{", "{\"K\": }", "{\"K\": 1,}", "{\"K\": 1} x", "{\"K\" 1}", "{\"K\": {\"earned\": true}", "nope"}) {
        Merge(bad, corrupt, bad);
    }
    Merge(std::string(100000, '['), corrupt, "a file that starts with an array is rejected");
    Merge("{\"a\":" + std::string(100000, '['), JsonMergeResult::TooDeep, "very deep nesting stops early");
    const std::string deep = "{\"a\": " + std::string(40, '[') + std::string(40, ']') + "}";
    Merge(deep, JsonMergeResult::TooDeep, "valid deep nesting is not called corrupt");

    // Keys are compared decoded: \u004B is K.
    Merge("{\"\\u004B\": {\"earned\": true, \"earned_time\": 1}}", earned, "escaped key is recognised");
    Merge("{\"K\": {\"\\u0065arned\": true}}", earned, "escaped field name is recognised");
    const std::string esc = Merge("{\"\\u004b\": {\"progress\": 5}}", merged, "escaped locked key");
    Check(Has(esc, "\"progress\": 5") && !Has(esc, "\"K\""), "escaped key is updated, not added twice");
    Check(json_detail::DecodeString("\\ud83d\\ude00\\u0627\\n\\/") == "\xF0\x9F\x98\x80\xD8\xA7\n/", "escapes decode to UTF-8");
    for (const char* bad : {"{\"\\q\": 1}", "{\"\\u12G4\": 1}", "{\"\\u12\": 1}"}) Merge(bad, corrupt, bad);
}

void TestFiles(const std::wstring& dir) {
    EnsureDirectoriesW(dir);
    const std::wstring file = dir + L"\\achievements.json";
    const std::wstring lockFile = dir + L"\\.ach_write.lock";
    DeleteFileW(file.c_str());

    Check(SaveGoldbergJsonImmediateW(dir, "FIRST", 10) == SaveStatus::Wrote, "first unlock is written");
    Check(SaveGoldbergJsonImmediateW(dir, "FIRST", 20) == SaveStatus::AlreadyEarned, "repeat is already earned");
    std::string before;
    Check(ReadSaveFileW(file, before) && Has(before, "\"earned_time\": 10"), "original unlock time is kept");
    Check(!FileExistsW(lockFile), "lock file is gone after saving");

    // Another program holds the file without sharing: the old code read this as empty and wiped it.
    HANDLE h = CreateFileW(file.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    Check(h != INVALID_HANDLE_VALUE, "opened the file exclusively");
    Check(SaveGoldbergJsonImmediateW(dir, "SECOND", 30) == SaveStatus::Busy, "unreadable file is not overwritten");
    CloseHandle(h);
    std::string after;
    Check(ReadSaveFileW(file, after) && after == before, "unreadable file is unchanged");

    {
        const SaveDirLock held(dir, 5000);
        Check(held.held(), "lock can be taken");
        const ULONGLONG t0 = GetTickCount64();
        Check(SaveGoldbergJsonImmediateW(dir, "SECOND", 30) == SaveStatus::Busy, "save gives up while locked");
        Check(GetTickCount64() - t0 < kSaveLockTimeoutMs + 500, "the game waits only briefly");
    }
    Check(SaveGoldbergJsonImmediateW(dir, "SECOND", 30) == SaveStatus::Wrote, "save works once released");
    Check(ReadSaveFileW(file, after) && Has(after, "FIRST") && Has(after, "SECOND"), "both unlocks are present");

    // Files copied from some packages keep the read-only attribute.
    Check(SetFileAttributesW(file.c_str(), FILE_ATTRIBUTE_READONLY) != 0, "made the file read-only");
    Check(SaveGoldbergJsonImmediateW(dir, "THIRD", 40) == SaveStatus::Wrote, "a read-only file is updated");
    Check(ReadSaveFileW(file, after) && Has(after, "FIRST") && Has(after, "THIRD"), "and keeps its unlocks");
}

// The game thread must not wait for the disk; an unlock right behind another one must still be saved.
void TestSaveIsFast(const std::wstring& dir) {
    EnsureDirectoriesW(dir);
    std::vector<double> ms;
    LARGE_INTEGER freq{}, a{}, b{};
    QueryPerformanceFrequency(&freq);
    bool allWritten = true;
    for (int i = 0; i < 15; ++i) {
        QueryPerformanceCounter(&a);
        allWritten &= SaveGoldbergJsonImmediateW(dir, "T" + std::to_string(i), i) == SaveStatus::Wrote;
        QueryPerformanceCounter(&b);
        ms.push_back(1000.0 * static_cast<double>(b.QuadPart - a.QuadPart) / static_cast<double>(freq.QuadPart));
        Sleep(kFlushDelayMs + 150); // let the background flush finish
    }
    std::sort(ms.begin(), ms.end());
    std::printf("  save time: median %.1f ms, longest %.1f ms\n", ms[ms.size() / 2], ms.back());
    Check(allWritten, "every timed save is written");
    const double limit = GetEnvironmentVariableW(L"CI", nullptr, 0) != 0 ? 500.0 : 20.0; // shared CI disks are slow
    Check(ms[ms.size() / 2] < limit, "a save does not wait for the disk");

    bool burst = true;
    for (int i = 0; i < 8; ++i) burst &= SaveGoldbergJsonImmediateW(dir, "B" + std::to_string(i), i) == SaveStatus::Wrote;
    std::string text;
    Check(burst && ReadSaveFileW(dir + L"\\achievements.json", text) && Has(text, "\"B0\"") && Has(text, "\"B7\"") &&
              Has(text, "\"T0\""), "unlocks in quick succession are all saved");
}

ULONGLONG FileTimeOf(const std::wstring& file) {
    HANDLE h = CreateFileW(file.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0;
    const ULONGLONG t = LastWriteTime(h);
    CloseHandle(h);
    return t;
}

// A slow achievement watcher gets one more change notice; the content must stay the same.
void TestSecondSignal(const std::wstring& dir) {
    const std::wstring once = dir + L"\\once";
    const std::wstring removed = dir + L"\\removed";
    const std::wstring edited = dir + L"\\edited";
    for (const std::wstring& d : {once, removed, edited}) {
        Check(SaveGoldbergJsonImmediateW(d, "K", 7) == SaveStatus::Wrote, "unlock saved");
    }
    const std::wstring file = once + L"\\achievements.json";
    const ULONGLONG first = FileTimeOf(file);
    std::string before;
    ReadSaveFileW(file, before);
    Sleep(kFlushDelayMs + 400); // the flush is done, the second signal is still to come
    Check(FileTimeOf(file) == first, "the flush does not change the file time");
    DeleteFileW((removed + L"\\achievements.json").c_str());
    Check(WriteAllTempFileW(edited + L"\\achievements.json", "{}"), "another program replaces the file");
    const ULONGLONG editedTime = FileTimeOf(edited + L"\\achievements.json");

    Sleep(kSecondSignalDelayMs);
    const ULONGLONG second = FileTimeOf(file);
    const ULONGLONG afterMs = (second - first) / 10000;
    std::printf("  second signal after %llu ms\n", afterMs);
    Check(second > first && afterMs >= 1500 && afterMs < 5000, "the file time is renewed once after about 2 s");
    std::string after;
    Check(ReadSaveFileW(file, after) && after == before, "the content is unchanged");
    Check(!FileExistsW(removed + L"\\achievements.json"), "a removed file is not created again");
    Check(FileTimeOf(edited + L"\\achievements.json") == editedTime, "a file changed by another program is left alone");
    Sleep(kSecondSignalDelayMs);
    Check(FileTimeOf(file) == second, "there is no third signal");
}

int CountCorruptCopies(const std::wstring& dir) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\achievements.json.corrupt-*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int n = 1;
    while (FindNextFileW(h, &fd)) ++n;
    FindClose(h);
    return n;
}

void TestCorruptFileStays(const std::wstring& dir) {
    EnsureDirectoriesW(dir);
    const std::wstring file = dir + L"\\achievements.json";
    const std::string damaged = "\xEF\xBB\xBF{\"OLD\": {\"earned\": true}, oops";
    Check(WriteAllTempFileW(file, damaged), "damaged file prepared");
    const int before = CountCorruptCopies(dir);
    for (long long ts = 50; ts < 53; ++ts) {
        Check(SaveGoldbergJsonImmediateW(dir, "NEW", ts) == SaveStatus::Failed, "damaged file is not replaced");
    }
    std::string now;
    Check(ReadSaveFileW(file, now) && now == damaged, "damaged file is byte-identical");
    Check(before == 0 && CountCorruptCopies(dir) == 1, "exactly one copy is made");
}

// The unlock must survive when both the save file and the journal fail, and be stored once they work again.
void TestUnlockIsRetried(const std::wstring& dir) {
    EnsureDirectoriesW(dir + L"\\journal_blocked"); // a folder cannot be opened as a file
    g_persistInitialized = true;
    g_writeGSE = false;
    g_customJsonDirW = dir;
    g_eventsJsonlPathW = dir + L"\\journal_blocked";
    g_actionsJsonlPathW = dir + L"\\actions.jsonl";
    g_actionMap["ACT"] = "FROM_ACTION";
    g_actionMap["SAME"] = "Achievement_9";
    const char* actions[] = {"ACT"};
    const auto unlock = [] { RecordAchievementUnlockImmediate(7, UbiGeneration::R1, "test", "test"); };
    const std::wstring file = dir + L"\\achievements.json";
    std::string text;
    {
        const SaveDirLock held(dir, 5000);
        Check(held.held(), "save folder is blocked");
        unlock();
        Check(GetCapturedUnlockCount() == 0, "a lost unlock is not counted as captured");
        const ULONGLONG t0 = GetTickCount64();
        for (int i = 0; i < 100; ++i) unlock();
        Check(GetTickCount64() - t0 < 200, "repeats right after a failure do not stall the game");
        RecordActionsCompletedImmediate(actions, 1, "test");
    }
    g_nextSaveAttempt.clear(); // instead of waiting for kRetryDelayMs
    unlock();
    RecordActionsCompletedImmediate(actions, 1, "test");
    Check(ReadSaveFileW(file, text) && Has(text, "Achievement_7"), "unlock is stored on the next try");
    Check(Has(text, "FROM_ACTION"), "mapped action is stored on the next try");
    Check(GetCapturedUnlockCount() == 1, "unlock is counted once");
    DeleteFileW(file.c_str());
    unlock();
    Check(!FileExistsW(file), "a stored unlock is not handled twice");

    // Only the journal works: that is enough, the Hub saves it.
    g_eventsJsonlPathW = dir + L"\\events.jsonl";
    {
        const SaveDirLock held(dir, 5000);
        RecordAchievementUnlockImmediate(8, UbiGeneration::R1, "test", "test");
    }
    const char* same[] = {"SAME"};
    {
        const SaveDirLock held(dir, 5000);
        RecordActionsCompletedImmediate(same, 1, "test");
    }
    Check(ReadSaveFileW(g_eventsJsonlPathW, text) && Has(text, "UPLAY_WIN_SetActionsCompleted") && Has(text, "Achievement_9"),
          "a mapped action that was not saved is in the journal for the Hub");
    RecordAchievementUnlockImmediate(9, UbiGeneration::R1, "test", "test");
    Check(ReadSaveFileW(file, text) && Has(text, "Achievement_9"), "a failed action does not hold back the real unlock");
    Check(GetCapturedUnlockCount() == 3, "a journaled unlock counts as stored");
    Check(ReadSaveFileW(g_eventsJsonlPathW, text) && Has(text, "\"raw_id\":8") && Has(text, "\"status\":\"failed\""),
          "journal line says that the Hub must save it");

    // No save file at all (WriteGSE=0): the Hub must learn a mapped action from the journal, too.
    g_customJsonDirW.clear();
    g_actionMap["JOURNAL"] = "FROM_JOURNAL";
    const char* journal[] = {"JOURNAL"};
    for (int i = 0; i < 2; ++i) RecordActionsCompletedImmediate(journal, 1, "test");
    Check(ReadSaveFileW(g_eventsJsonlPathW, text), "event journal is readable");
    const size_t at = text.find("\"api_key\":\"FROM_JOURNAL\"");
    Check(at != std::string::npos && text.find("FROM_JOURNAL", at + 30) == std::string::npos,
          "a mapped action without a save file is journaled once");
}

// A save that was only in the way of something is made up for in the background, without the Hub or the game.
void TestBusySaveIsMadeUpFor(const std::wstring& dir) {
    EnsureDirectoriesW(dir);
    g_busyRetryMs = 100;
    const std::wstring file = dir + L"\\achievements.json";
    const long long ts = static_cast<long long>(std::time(nullptr));
    std::string text;
    {
        const SaveDirLock held(dir, 5000);
        Check(SaveNowOrSoon(dir, "FIRST", ts) == SaveStatus::Busy && SaveNowOrSoon(dir, "SECOND", ts) == SaveStatus::Busy,
              "a held folder is reported as busy");
        Check(!FileExistsW(file), "nothing is written while the folder is held");
    }
    for (int i = 0; i < 100 && !(ReadSaveFileW(file, text) && Has(text, "SECOND")); ++i) Sleep(50);
    Check(Has(text, "FIRST") && Has(text, "SECOND"), "both unlocks are saved once the folder is free");
    for (int i = 0; i < 100; ++i) {
        Sleep(20);
        std::lock_guard<std::mutex> lock(g_busyMtx);
        if (!g_busyThreadRuns) break;
    }
    {
        std::lock_guard<std::mutex> lock(g_busyMtx);
        Check(g_busySaves.empty() && !g_busyThreadRuns, "the background thread ends when nothing is left");
    }
    Check(WriteAllTempFileW(file, "{broken"), "damaged file prepared");
    Check(SaveNowOrSoon(dir, "THIRD", ts) == SaveStatus::Failed && g_busySaves.empty(),
          "a damaged file is not tried again and again");
    g_busyRetryMs = 600000; // the other tests hold folders, too, and must not be changed from behind
}

// The log has a limit, a new session has room in it, and repeated game calls do not fill it.
void TestLogStaysSmall(const std::wstring& dir) {
    EnsureDirectoriesW(dir);
    g_debugLogPathW = dir + L"\\debug.log";
    g_actionsJsonlPathW = dir + L"\\actions.jsonl";
    std::string text;
    const char* actions[] = {"LOG_A", "LOG_B"};
    for (int i = 0; i < 50; ++i) RecordActionsCompletedImmediate(actions, 2, "test");
    Check(ReadSaveFileW(g_debugLogPathW, text) && Has(text, "LOG_A, LOG_B") && std::count(text.begin(), text.end(), '\n') == 1,
          "the same finished actions are logged once");

    const size_t limit = static_cast<size_t>(kMaxLogBytes);
    Check(WriteAllTempFileW(g_debugLogPathW, std::string(limit - 10, 'x')), "nearly full log prepared");
    for (int i = 0; i < 5; ++i) WriteDebugLogRaw("line");
    Check(ReadSaveFileW(g_debugLogPathW, text) && text.size() > limit - 10 && text.size() < limit + 200, "a full log stops growing");
    Check(WriteAppendLineImmediateW(g_debugLogPathW, "unlock\n"), "a journal has no limit");

    MakeRoomInDebugLog();
    WriteDebugLogRaw("new session");
    Check(ReadSaveFileW(g_debugLogPathW, text) && Has(text, "new session") && text.size() < 200, "a new session starts a new log");
    MakeRoomInDebugLog();
    Check(ReadSaveFileW(g_debugLogPathW, text) && Has(text, "new session"), "a small log is kept");
    DeleteFileW(g_debugLogPathW.c_str());
    MakeRoomInDebugLog();
    Check(!FileExistsW(g_debugLogPathW), "without a log nothing is created");
    g_debugLogPathW.clear();
}

// Runs `work` on a thread while another one holds the Windows loader lock, as it does in every DllMain. The game would
// hang if `work` needed that lock: the DllMain may be waiting for our mutex at the same time.
bool FinishesUnderLoaderLock(const std::function<void()>& work, DWORD waitMs) {
    using LockFn = LONG(NTAPI*)(ULONG, ULONG*, ULONG_PTR*);
    using UnlockFn = LONG(NTAPI*)(ULONG, ULONG_PTR);
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto lockFn = reinterpret_cast<LockFn>(reinterpret_cast<void*>(GetProcAddress(ntdll, "LdrLockLoaderLock")));
    const auto unlockFn = reinterpret_cast<UnlockFn>(reinterpret_cast<void*>(GetProcAddress(ntdll, "LdrUnlockLoaderLock")));
    HANDLE locked = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE release = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE done = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::atomic<int> ready{0};
    std::thread worker([&] {
        ++ready;
        WaitForSingleObject(locked, INFINITE);
        work();
        SetEvent(done);
    });
    std::thread dllMain([&] {
        ++ready;
        while (ready.load() < 2) Sleep(1); // a thread cannot start while the lock is held
        ULONG_PTR cookie = 0;
        lockFn(0, nullptr, &cookie);
        SetEvent(locked);
        WaitForSingleObject(release, INFINITE);
        unlockFn(0, cookie);
    });
    const bool finished = WaitForSingleObject(done, waitMs) == WAIT_OBJECT_0;
    SetEvent(release);
    worker.join();
    dllMain.join();
    for (HANDLE h : {locked, release, done}) CloseHandle(h);
    return finished;
}

void TestSavingNeverNeedsTheLoaderLock(const std::wstring& dir) {
    EnsureDirectoriesW(dir);
    g_customJsonDirW = dir;
    g_eventsJsonlPathW = dir + L"\\events.jsonl";
    const auto unlock = [](uint32_t id) { RecordAchievementUnlockImmediate(id, UbiGeneration::R1, "test", "test"); };
    Check(!FinishesUnderLoaderLock([] { LoadLibraryW(L"winmm.dll"); }, 500), "loading a DLL does wait, so the lock is really held");
    Check(FinishesUnderLoaderLock([&] { unlock(501); }, 3000), "an unlock is saved while another DLL is starting");
    Sleep(kFlushDelayMs + 200);
    const SaveDirLock held(dir, 5000);
    Check(FinishesUnderLoaderLock([&] { unlock(502); }, kSaveLockTimeoutMs + 3000), "and also if its folder is busy");
    g_customJsonDirW.clear();

    // The CODEX file lies in the public documents folder, whose path must not come from a shell call.
    wchar_t before[MAX_PATH] = {0};
    GetEnvironmentVariableW(L"PUBLIC", before, MAX_PATH);
    SetEnvironmentVariableW(L"PUBLIC", dir.c_str());
    g_steamAppId = "1";
    g_writeCodex = true;
    Check(FinishesUnderLoaderLock([&] { unlock(503); }, 3000), "and also with WriteCodex");
    Check(FileExistsW(dir + L"\\Documents\\Steam\\CODEX\\1\\achievements.ini"), "which is written to the public documents folder");
    g_writeCodex = false;
    g_steamAppId.clear();
    SetEnvironmentVariableW(L"PUBLIC", before);
}

bool WaitForBusyThread() {
    for (int i = 0; i < 400; ++i) {
        Sleep(20);
        std::lock_guard<std::mutex> lock(g_busyMtx);
        if (!g_busyThreadRuns) return true;
    }
    return false;
}

void TestRetryThread(const std::wstring& dir) {
    const std::wstring broken = dir + L"\\broken", good = dir + L"\\good", log = dir + L"\\debug.log";
    EnsureDirectoriesW(broken);
    EnsureDirectoriesW(good);
    g_debugLogPathW = log;
    g_busyRetryMs = 100;
    const long long ts = static_cast<long long>(std::time(nullptr));
    std::string text;
    {
        const SaveDirLock held(good, 5000);
        Check(FinishesUnderLoaderLock([&] { SaveNowOrSoon(good, "FIRST", ts); }, kSaveLockTimeoutMs + 3000),
              "the retry thread is started without the loader lock");
        Check(WriteAllTempFileW(good + L"\\achievements.json", "{\"FIRST\": {\"earned\": true, \"earned_time\": 5}}"), "the Hub saves it first");
    }
    Check(WaitForBusyThread() && ReadSaveFileW(log, text) && Has(text, "Saved in the background: FIRST"),
          "an unlock that the Hub saved meanwhile is logged as saved");
    {
        const SaveDirLock never(broken, 5000);
        SaveNowOrSoon(broken, "FIRST", ts);
        Sleep(8500); // the pause between two rounds has grown to more than 3 s
        ULONGLONG freedAt = 0;
        {
            const SaveDirLock held(good, 5000);
            SaveNowOrSoon(good, "SECOND", ts);
            freedAt = GetTickCount64();
        }
        while (GetTickCount64() - freedAt < 6000 && !(ReadSaveFileW(good + L"\\achievements.json", text) && Has(text, "SECOND"))) Sleep(20);
        const ULONGLONG took = GetTickCount64() - freedAt;
        std::printf("  saved %llu ms after the folder was free\n", took);
        Check(took < 2500, "a new unlock does not wait behind a folder that never works");
    }
    Check(WaitForBusyThread(), "the retry thread ends");
    g_debugLogPathW.clear();
}

// A folder that stays blocked must not keep the others waiting.
void TestOneBlockedFolderDoesNotStopTheOther(const std::wstring& dir) {
    const std::wstring blocked = dir + L"\\blocked", freed = dir + L"\\freed";
    EnsureDirectoriesW(blocked);
    EnsureDirectoriesW(freed);
    g_busyRetryMs = 100;
    const long long ts = static_cast<long long>(std::time(nullptr));
    {
        const SaveDirLock always(blocked, 5000);
        {
            const SaveDirLock briefly(freed, 5000);
            SaveNowOrSoon(blocked, "FIRST", ts);
            SaveNowOrSoon(freed, "FIRST", ts);
        }
        for (int i = 0; i < 80 && !FileExistsW(freed + L"\\achievements.json"); ++i) Sleep(50);
        Check(FileExistsW(freed + L"\\achievements.json"), "a free folder is saved although another one stays blocked");
    }
    for (int i = 0; i < 200 && !FileExistsW(blocked + L"\\achievements.json"); ++i) Sleep(50);
    Check(FileExistsW(blocked + L"\\achievements.json"), "the blocked one is saved once it is free");
    for (int i = 0; i < 100; ++i) { // the next test needs a thread of its own
        Sleep(20);
        std::lock_guard<std::mutex> lock(g_busyMtx);
        if (!g_busyThreadRuns) break;
    }
}

// ach_core.ini saved as ANSI: a folder name that is not UTF-8 is read with the ANSI code page.
void TestAnsiText() {
    wchar_t ansi[8] = {0};
    MultiByteToWideChar(CP_ACP, 0, "a\xE8" "b", -1, ansi, 8);
    Check(Utf8ToWide("a\xE8" "b") == ansi, "ANSI text falls back to the ANSI code page");
    Check(Utf8ToWide("a\xC3\xA8" "b") == L"a\u00E8b", "UTF-8 text is read as UTF-8");
}

// Without ids in ach_core.ini the game is looked up in games_db.json. A neighbouring game must never be
// taken: the unlocks would be saved under it.
void TestGameLookup(const std::wstring& dir) {
    EnsureDirectoriesW(dir);
    const auto game = [](const char* exe, const char* ids, const char* appId, const char* prefix, int padding) {
        return std::string("{\"exe\": \"") + exe + "\", \"uplay_ids\": [" + ids + "], \"steam_appid\": \"" + appId +
               "\", \"key_prefix\": \"" + prefix + "\", \"achievements\": {\"1\": {\"name\": \"" +
               std::string(static_cast<size_t>(padding), 'x') + "\"}}}";
    };
    const std::string db = "\xEF\xBB\xBF{\"schema_version\": 3, \"games\": [" +
        game("Before.exe", "\"1\"", "100", "Before_", 50) + "," +
        game("bin/Wanted.exe", "\"2\", \"3\"", "200", "Wanted_", 9000) + "," +
        game("Shared.exe", "\"4\"", "300", "SharedA_", 50) + "," +
        game("Shared.exe", "\"5\"", "400", "SharedB_", 50) + "," +
        game("", "\"6\"", "500", "NoExe_", 50) + "]}";
    g_gamesDbPathW = dir + L"\\games_db.json";
    Check(WriteAllTempFileW(g_gamesDbPathW, db), "game list prepared");
    const auto find = [](const char* exe, const char* product) {
        g_steamAppId.clear();
        g_keyPrefix.clear();
        g_exeNameUtf8 = exe;
        g_configuredProductId = product;
        TryResolveFromGamesDbLocked();
        return g_steamAppId + "|" + g_configuredProductId + "|" + g_keyPrefix;
    };
    Check(find("wanted.EXE", "") == "200|2|Wanted_", "the game's own ids are used, not its neighbour's");
    Check(find("Wanted.exe", "3") == "200|3|Wanted_", "a known product id is kept");
    Check(find("Shared.exe", "") == "||", "an EXE name shared by two games is not guessed");
    Check(find("Shared.exe", "5") == "400|5|SharedB_", "the product id decides between games with one EXE name");
    Check(find("Other.exe", "6") == "500|6|NoExe_", "a game without EXE name is found by its product id");
    Check(find("Other.exe", "") == "||" && find("", "") == "||", "an unknown game stays unknown");
    Check(WriteAllTempFileW(g_gamesDbPathW, db.substr(0, db.size() - 3)), "cut-off game list prepared");
    Check(find("Wanted.exe", "") == "||", "a damaged game list is ignored");
    g_gamesDbPathW.clear();
    find("", "");
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc == 5 && std::wstring(argv[1]) == L"--stress") {
        const std::string prefix = WideToUtf8(argv[3]);
        const int count = _wtoi(argv[4]);
        g_debugLogPathW = std::wstring(argv[2]) + L"\\..\\" + argv[3] + L".log"; // says why a save failed
        for (int i = 0; i < count; ++i) {
            if (SaveGoldbergJsonImmediateW(argv[2], prefix + std::to_string(i), 1000 + i) != SaveStatus::Wrote) {
                std::printf("%s%d\n", prefix.c_str(), i);
            }
            Sleep(10); // a game never saves without a pause; lets the other writers in
        }
        return 0;
    }
    if (argc != 2) return 2;
    TestMerge();
    TestRetryThread(std::wstring(argv[1]) + L"\\retry_thread");
    TestOneBlockedFolderDoesNotStopTheOther(std::wstring(argv[1]) + L"\\two");
    TestBusySaveIsMadeUpFor(std::wstring(argv[1]) + L"\\busy");
    TestFiles(argv[1]);
    TestSaveIsFast(std::wstring(argv[1]) + L"\\fast");
    TestSecondSignal(std::wstring(argv[1]) + L"\\signal");
    TestCorruptFileStays(std::wstring(argv[1]) + L"\\corrupt");
    TestUnlockIsRetried(std::wstring(argv[1]) + L"\\retry");
    TestGameLookup(std::wstring(argv[1]) + L"\\lookup");
    TestSavingNeverNeedsTheLoaderLock(std::wstring(argv[1]) + L"\\loader");
    TestLogStaysSmall(std::wstring(argv[1]) + L"\\log");
    TestAnsiText();
    if (g_failures != 0) {
        std::printf("SAVE WRITER TESTS FAILED (%d)\n", g_failures);
        return 1;
    }
    std::printf("SAVE WRITER TESTS PASSED (%s)\n", kArchName);
    return 0;
}
