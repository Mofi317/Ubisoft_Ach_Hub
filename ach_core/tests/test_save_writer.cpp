// White-box tests for the achievements.json writer. The source is included directly so its internal
// functions can be tested without loading the DLL into a process.
//   test_save_writer.exe <folder>                          run the checks in a scratch folder
//   test_save_writer.exe --stress <folder> <prefix> <n>    save n unlocks, print those left to the Hub
#include "../ach_core_persistence.cpp"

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
    Merge(std::string(100000, '['), corrupt, "very deep nesting is rejected");
    Merge("{\"a\":" + std::string(100000, '['), corrupt, "very deep nested value is rejected");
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
    Check(SaveGoldbergJsonImmediateW(dir, "SECOND", 30) == SaveStatus::Failed, "unreadable file is not overwritten");
    CloseHandle(h);
    std::string after;
    Check(ReadSaveFileW(file, after) && after == before, "unreadable file is unchanged");

    {
        const SaveDirLock held(dir, 100);
        Check(held.held(), "lock can be taken");
        const ULONGLONG t0 = GetTickCount64();
        Check(SaveGoldbergJsonImmediateW(dir, "SECOND", 30) == SaveStatus::Failed, "save gives up while locked");
        Check(GetTickCount64() - t0 < kSaveLockTimeoutMs + 500, "the game waits only briefly");
    }
    Check(SaveGoldbergJsonImmediateW(dir, "SECOND", 30) == SaveStatus::Wrote, "save works once released");
    Check(ReadSaveFileW(file, after) && Has(after, "FIRST") && Has(after, "SECOND"), "both unlocks are present");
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
    TestFiles(argv[1]);
    if (g_failures != 0) {
        std::printf("SAVE WRITER TESTS FAILED (%d)\n", g_failures);
        return 1;
    }
    std::printf("SAVE WRITER TESTS PASSED (%s)\n", kArchName);
    return 0;
}
