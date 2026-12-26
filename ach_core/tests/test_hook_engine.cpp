// White-box tests for the Stage 1 hook installer. The engine source is included directly so its
// internal functions can be tested on synthetic code pages, without any game or Ubisoft DLL.
#include "../ach_core_hooks.cpp"

#include <thread>

namespace ach_core {
// Collaborators of the hook engine that these tests do not exercise.
HMODULE GetSelfModule() noexcept { return GetModuleHandleW(nullptr); }
bool IsAddressInSelfModule(const void*) noexcept { return false; }
void LogDebug(const std::string&) noexcept {}
void RecordRuntimeProductId(uint32_t, UbiGeneration, const char*, const char*) noexcept {}
void RecordAchievementUnlockImmediate(uint32_t, UbiGeneration, const char*, const char*) noexcept {}
void RecordActionsCompletedImmediate(const char**, uint32_t, const char*) noexcept {}
void RecordSessionInit(UbiGeneration, const char*, const char*) noexcept {}
} // namespace ach_core

using namespace ach_core;

namespace {

int g_failures = 0;

void Check(bool ok, const char* what) {
    std::printf("[%s][%s] %s\n", ok ? "PASS" : "FAIL", kArchName, what);
    if (!ok) ++g_failures;
}

bool InstallHook(uintptr_t base, uintptr_t entry, size_t maxBytes, uintptr_t detour,
                 std::atomic<void*>& slot, const char*& method) {
    return TryInstallInlineOrHotpatchLocked(base, 0x1000, entry, maxBytes, detour, slot, method);
}

bool WriteJmp(uintptr_t addr, uintptr_t target, const uint8_t (&expected)[5]) {
    return AtomicWrite5ByteJmp(addr, target, expected, nullptr);
}

using FnTarget = int(__cdecl*)();
constexpr int kOriginalResult = 42;

std::atomic<void*>    g_slot{nullptr};
std::atomic<uint32_t> g_detourCalls{0};
std::atomic<uint32_t> g_missingOriginal{0};
std::atomic<uint32_t> g_wrongResult{0};

int __cdecl Detour() {
    g_detourCalls.fetch_add(1);
    void* orig = g_slot.load(std::memory_order_acquire);
    if (!orig) {
        g_missingOriginal.fetch_add(1);
        return -1;
    }
    return reinterpret_cast<FnTarget>(orig)();
}

uint8_t* NewCodePage() {
    auto* page = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!page) std::abort();
    std::memset(page, 0xCC, 0x1000);
    return page;
}

void ReleaseEngineState() {
    for (const auto& a : g_arenas) {
        if (a.slabBase) VirtualFree(reinterpret_cast<void*>(a.slabBase), 0, MEM_RELEASE);
    }
    g_arenas.clear();
    g_appliedPatches.clear();
}

// Other threads call the function non-stop while it is being hooked. Every call must return the
// original result, and the detour must never run without its original.
void TestCallersDuringInstall(const char* label, const uint8_t* code, size_t codeLen,
                              size_t maxBytes, const char* expectedMethod) {
    constexpr int kRounds = 1500;
    constexpr int kThreads = 2;
    g_detourCalls = 0;
    g_missingOriginal = 0;
    g_wrongResult = 0;

    std::atomic<FnTarget> target{nullptr};
    std::atomic<bool> stop{false};
    std::atomic<uint32_t> calls[kThreads]{};
    std::atomic<bool> busy[kThreads]{};
    std::vector<std::thread> callers;
    for (int t = 0; t < kThreads; ++t) {
        callers.emplace_back([&, t] {
            while (!stop.load()) {
                busy[t].store(true);
                FnTarget fn = target.load();
                if (fn) {
                    if (fn() != kOriginalResult) g_wrongResult.fetch_add(1);
                    calls[t].fetch_add(1);
                }
                busy[t].store(false);
                if (!fn) std::this_thread::yield();
            }
        });
    }
    auto waitForCalls = [&] {
        for (int t = 0; t < kThreads; ++t) {
            const uint32_t seen = calls[t].load();
            while (calls[t].load() - seen < 3) std::this_thread::yield();
        }
    };

    bool installed = true;
    bool methodOk = true;
    for (int round = 0; round < kRounds; ++round) {
        uint8_t* page = NewCodePage();
        uint8_t* entry = page + 0x100;
        std::memcpy(entry, code, codeLen);
        FlushInstructionCache(GetCurrentProcess(), page, 0x1000);
        g_slot.store(nullptr);

        target.store(reinterpret_cast<FnTarget>(entry));
        waitForCalls();
        const char* method = "none";
        installed = InstallHook(reinterpret_cast<uintptr_t>(page), reinterpret_cast<uintptr_t>(entry),
                                maxBytes, reinterpret_cast<uintptr_t>(&Detour), g_slot, method) && installed;
        methodOk = methodOk && std::strcmp(method, expectedMethod) == 0;
        waitForCalls();

        target.store(nullptr);
        for (int t = 0; t < kThreads; ++t) {
            while (busy[t].load()) std::this_thread::yield();
        }
        ReleaseEngineState();
        VirtualFree(page, 0, MEM_RELEASE);
    }
    stop.store(true);
    for (auto& c : callers) c.join();

    std::printf("  %s: detour calls=%u, without original=%u, wrong results=%u\n",
                label, g_detourCalls.load(), g_missingOriginal.load(), g_wrongResult.load());
    Check(installed && methodOk, "hook installs with the expected method");
    Check(g_detourCalls.load() > 0, "callers reach the detour");
    Check(g_missingOriginal.load() == 0, "detour always has its original function");
    Check(g_wrongResult.load() == 0, "every call returns the original result");
}

void TestChangedPrologueIsLeftAlone() {
    uint8_t* page = NewCodePage();
    uint8_t* entry = page + 0x100;
    const uint8_t foreign[8] = {0xE9, 0x10, 0x20, 0x30, 0x00, 0xC3, 0xCC, 0xCC};
    std::memcpy(entry, foreign, 8);
    const uint8_t expected[5] = {0xB8, 0x2A, 0x00, 0x00, 0x00};
    const bool ok = WriteJmp(reinterpret_cast<uintptr_t>(entry), reinterpret_cast<uintptr_t>(page + 0x800), expected);
    Check(!ok, "a prologue changed by another hook is reported as not hooked");
    Check(std::memcmp(entry, foreign, 8) == 0, "a prologue changed by another hook is not overwritten");
    VirtualFree(page, 0, MEM_RELEASE);
}

// The 8-byte swap also covers 3 bytes we do not own. If they change meanwhile, the swap fails and must
// be retried; success may only be reported when the jump is really there.
// The two-byte jump must lie inside the first instruction: a caller may already stand behind a one-byte one.
void TestVeryShortFunctionIsLeftAlone() {
    const uint8_t body[] = {0x50, 0x58, 0xC3}; // push, pop, ret
    uint8_t* page = NewCodePage();
    uint8_t* entry = page + 0x100;
    std::memcpy(entry, body, sizeof(body));
    std::atomic<void*> slot{nullptr};
    const char* method = "none";
    const bool ok = InstallHook(reinterpret_cast<uintptr_t>(page), reinterpret_cast<uintptr_t>(entry), sizeof(body),
                                reinterpret_cast<uintptr_t>(&Detour), slot, method);
    Check(!ok && std::memcmp(entry, body, sizeof(body)) == 0, "a jump is never written across two instructions");
}

// Imports that another tool redirected to its own functions, one per loader: each caller must keep its own.
void TestTwoForeignWrappersAreNotMixedUp() {
    const uintptr_t first = 0x10001000, second = 0x20002000;
    const int a = FindOwningSlotForTargetAddress(first, FN_R1_ACH_WRITE, UbiGeneration::R1, nullptr);
    const int b = FindOwningSlotForTargetAddress(second, FN_R1_ACH_WRITE, UbiGeneration::R1, nullptr);
    const int again = FindOwningSlotForTargetAddress(first, FN_R1_ACH_WRITE, UbiGeneration::R1, nullptr);
    Check(a == SLOT_IAT_EXT_R1 && again == a, "a redirected import is hooked");
    Check(b < 0, "a second one with another target is left alone");
    g_slots[SLOT_IAT_EXT_R1].callableOrig[FN_R1_ACH_WRITE].store(nullptr);
}

void TestSuccessMeansJumpIsWritten() {
    uint8_t* page = NewCodePage();
    uint8_t* entry = page + 0x100;
    const uint8_t code[5] = {0xB8, 0x2A, 0x00, 0x00, 0x00};
    std::atomic<bool> stop{false};
    std::thread neighbour([&] {
        auto* tail = reinterpret_cast<volatile uint8_t*>(entry + 7);
        while (!stop.load(std::memory_order_relaxed)) *tail = static_cast<uint8_t>(*tail + 1);
    });
    int reported = 0;
    int lied = 0;
    for (int i = 0; i < 20000; ++i) {
        for (int b = 0; b < 5; ++b) reinterpret_cast<volatile uint8_t*>(entry)[b] = code[b];
        if (WriteJmp(reinterpret_cast<uintptr_t>(entry), reinterpret_cast<uintptr_t>(page + 0x800), code)) {
            ++reported;
            if (reinterpret_cast<volatile uint8_t*>(entry)[0] != 0xE9) ++lied;
        }
    }
    stop.store(true);
    neighbour.join();
    std::printf("  reported success=%d, jump missing=%d\n", reported, lied);
    Check(reported > 0, "jump is written while neighbouring bytes change");
    Check(lied == 0, "success is reported only when the jump is written");
    VirtualFree(page, 0, MEM_RELEASE);
}

} // namespace

int main() {
    const uint8_t inlineCode[] = {0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3};             // mov eax,42; ret
    const uint8_t hotpatchCode[] = {0x33, 0xC0, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3}; // xor eax,eax; mov eax,42; ret
    TestCallersDuringInstall("inline", inlineCode, sizeof(inlineCode), 6, "Stage1-Inline5B");
    TestCallersDuringInstall("hotpatch", hotpatchCode, sizeof(hotpatchCode), 2, "Stage1-HotpatchAbove");
    TestCallersDuringInstall("hotpatch-preferred", hotpatchCode, sizeof(hotpatchCode), sizeof(hotpatchCode), "Stage1-HotpatchAbove");
    TestChangedPrologueIsLeftAlone();
    TestSuccessMeansJumpIsWritten();
    TestVeryShortFunctionIsLeftAlone();
    TestTwoForeignWrappersAreNotMixedUp();
    std::printf("%s (%d failure(s))\n", g_failures ? "HOOK INSTALL TESTS FAILED" : "HOOK INSTALL TESTS PASSED", g_failures);
    return g_failures ? 1 : 0;
}
