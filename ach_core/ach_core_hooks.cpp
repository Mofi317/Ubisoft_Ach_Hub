#include "ach_core_hooks.h"
#include "ach_core_persistence.h"
#include "hde.h"

#include <intrin.h>
#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace ach_core {

thread_local int g_tlsReentryDepth = 0;

namespace {

thread_local int g_tlsLoadLibHookDepth = 0;

// The unlock this thread is in. A nested call with the same id is the loader calling its core; another id of the same
// generation is a new unlock (sent from a callback) and must be recorded.
thread_local uint64_t g_tlsActiveUnlock = 0;
constexpr uint64_t UnlockKey(UbiGeneration g, uint32_t id) { return (static_cast<uint64_t>(g) << 32) | id; }
struct ScopedActiveUnlock {
    uint64_t prev;
    explicit ScopedActiveUnlock(uint64_t k) noexcept : prev(g_tlsActiveUnlock) { g_tlsActiveUnlock = k; }
    ~ScopedActiveUnlock() noexcept { g_tlsActiveUnlock = prev; }
};
bool IsNestedNewUnlock(uint64_t k) noexcept {
    return g_tlsActiveUnlock != 0 && (g_tlsActiveUnlock >> 32) == (k >> 32) && g_tlsActiveUnlock != k;
}

struct ScopedLoadLibDepthGuard {
    ScopedLoadLibDepthGuard() noexcept { ++g_tlsLoadLibHookDepth; }
    ~ScopedLoadLibDepthGuard() noexcept { --g_tlsLoadLibHookDepth; }
    ScopedLoadLibDepthGuard(const ScopedLoadLibDepthGuard&) = delete;
    ScopedLoadLibDepthGuard& operator=(const ScopedLoadLibDepthGuard&) = delete;
};

std::atomic<bool> g_hooksShuttingDown{false};
std::mutex        g_hookMtx; // Never acquired inside DllMain or LdrDllNotification!

LockFreeLdrRing   g_ldrRing;
HANDLE            g_hLdrNotifyEvent = nullptr;
PTP_WAIT          g_tpWait          = nullptr;
PVOID             g_ldrCookie       = nullptr;
FnLdrUnregisterDllNotification g_pfnLdrUnregister = nullptr;

using FnLoadLibraryExW = HMODULE(WINAPI*)(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags);
std::atomic<void*> g_origLoadLibraryExW{nullptr}; // FnLoadLibraryExW trampoline

std::wstring g_windowsDirLowerW;
std::wstring g_system32DirLowerW;

// Per-slot CallableOriginal function pointers & metadata
struct SlotState {
    std::atomic<HMODULE> hModule{nullptr};
    char                 moduleName[64]{0};
    std::atomic<void*>   callableOrig[FN_COUNT]{};
    uintptr_t            exportEntry[FN_COUNT]{};  // Original ModuleBase + origRva
    uintptr_t            eatRelayAddr[FN_COUNT]{}; // Stage 2 EAT relay address if allocated
};

SlotState g_slots[SLOT_COUNT];

// Registry of reversible memory patches for clean explicit FreeLibrary (lpvReserved == nullptr)
enum class PatchKind : uint8_t {
    Inline8Bytes,
    Hotpatch2Bytes,
    EatRva4Bytes,
    IatPtr
};

struct AppliedPatch {
    PatchKind kind{};
    uintptr_t address = 0;
    uint64_t  origU64 = 0;
    uint32_t  origU32 = 0;
    uint16_t  origU16 = 0;
    uint64_t  written = 0; // what the patched bytes became, see PatchBytes()
};

size_t PatchSize(PatchKind kind) noexcept {
    switch (kind) {
        case PatchKind::Inline8Bytes:   return 5; // only 5 of the 8 swapped bytes are ours
        case PatchKind::Hotpatch2Bytes: return 2;
        case PatchKind::EatRva4Bytes:   return 4;
        default:                        return sizeof(uintptr_t);
    }
}

uint64_t PatchBytes(const AppliedPatch& p) noexcept {
    uint64_t v = 0;
    std::memcpy(&v, reinterpret_cast<const void*>(p.address), PatchSize(p.kind));
    return v;
}

uint64_t OriginalPatchBytes(const AppliedPatch& p) noexcept {
    uint64_t v = 0;
    switch (p.kind) {
        case PatchKind::Hotpatch2Bytes: v = p.origU16; break;
        case PatchKind::EatRva4Bytes:   v = p.origU32; break;
        default: std::memcpy(&v, &p.origU64, PatchSize(p.kind)); break;
    }
    return v;
}

std::vector<AppliedPatch> g_appliedPatches;

struct ModuleArena {
    uintptr_t moduleBase = 0;
    uintptr_t slabBase   = 0;
    size_t    slabSize   = 0;
    size_t    used       = 0;
    bool      within2GB  = false; // True if [slabBase, slabBase+slabSize) is within +-2 GiB of module
    bool      within4GB  = false; // True if (slabBase - moduleBase) in (0, 0xFFFFFFF0) for x64 EAT RVA

    uint8_t* Alloc(size_t bytes, size_t align = 16) noexcept {
        if (slabBase == 0) return nullptr;
        const size_t alignedUsed = (used + (align - 1)) & ~(align - 1);
        if (alignedUsed + bytes > slabSize) return nullptr;
        uint8_t* ptr = reinterpret_cast<uint8_t*>(slabBase + alignedUsed);
        used = alignedUsed + bytes;
        return ptr;
    }
};

std::vector<ModuleArena>      g_arenas;

struct HookedModule {
    DWORD    imageSize  = 0;
    uint64_t generation = 0; // differs for every load, even at the same address
};
std::unordered_map<uintptr_t, HookedModule> g_hookedUbiModules;
uint64_t g_nextModuleGeneration = 0;
// Loaded Ubisoft modules whose slot belongs to another one. They are hooked when that one is unloaded.
std::set<uintptr_t> g_waitingUbiModules;

// Hooked LoadLibraryExW calls that have not returned yet. The pool thread leaves their modules to them.
std::atomic<int> g_loadsInFlight{0};

// Adds a reference so the image cannot be unmapped. With waitInit it also waits for a DllMain that another thread is
// still running: only then is the code of a packed DLL real. Never call it with g_hookMtx held.
HMODULE PinModule(HMODULE hMod, bool waitInit) noexcept {
    HMODULE pin = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, reinterpret_cast<LPCWSTR>(hMod), &pin)) return nullptr;
    if (pin == hMod && waitInit) {
        wchar_t path[1024] = {0};
        const DWORD n = GetModuleFileNameW(pin, path, 1023);
        ScopedLoadLibDepthGuard guard;
        HMODULE again = (n > 0 && n < 1023) ? LoadLibraryExW(path, nullptr, 0) : nullptr;
        if (again) FreeLibrary(again);
        if (again == hMod) return pin;
    } else if (pin == hMod) {
        return pin;
    }
    FreeLibrary(pin);
    return nullptr;
}

std::string FormatHex(uintptr_t val) {
    char buf[32] = {0};
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(val));
    return std::string(buf);
}

std::string WideToUtf8Local(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), &out[0], n, nullptr, nullptr);
    return out;
}

std::wstring ToLowerW(std::wstring s) {
    for (wchar_t& ch : s) {
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch - L'A' + L'a');
        } else if (ch == L'/') {
            ch = L'\\';
        }
    }
    return s;
}

uintptr_t AlignUp(uintptr_t val, uintptr_t gran) noexcept {
    return (val + (gran - 1)) & ~(gran - 1);
}

bool IsExecutableProtect(DWORD prot) noexcept {
    const DWORD base = prot & 0xFF;
    return base == PAGE_EXECUTE ||
           base == PAGE_EXECUTE_READ ||
           base == PAGE_EXECUTE_READWRITE ||
           base == PAGE_EXECUTE_WRITECOPY;
}

bool IsReadableProtect(DWORD prot) noexcept {
    if (prot & (PAGE_NOACCESS | PAGE_GUARD)) return false;
    const DWORD base = prot & 0xFF;
    return base == PAGE_READONLY ||
           base == PAGE_READWRITE ||
           base == PAGE_WRITECOPY ||
           IsExecutableProtect(prot);
}

bool ValidateModulePeHeaders(HMODULE hMod, uintptr_t& outBase, DWORD& outImageSize, const IMAGE_NT_HEADERS*& outNt) noexcept {
    outBase = reinterpret_cast<uintptr_t>(hMod);
    outImageSize = 0;
    outNt = nullptr;
    // Ignore NULL and LOAD_LIBRARY_AS_DATAFILE / IMAGE_RESOURCE tagged handles (low bits set)
    if (outBase < 0x10000 || (outBase & 0xFFFF) != 0) {
        return false;
    }

    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(outBase), &mbi, sizeof(mbi)) != sizeof(mbi)) {
        return false;
    }
    if (mbi.State != MEM_COMMIT || !IsReadableProtect(mbi.Protect) || mbi.RegionSize < sizeof(IMAGE_DOS_HEADER)) {
        return false;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(outBase);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x1000) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(outBase + static_cast<uintptr_t>(dos->e_lfanew));
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
#ifdef _WIN64
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;
#else
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) return false;
#endif
    outImageSize = nt->OptionalHeader.SizeOfImage;
    if (outImageSize < 0x1000) return false;
    outNt = nt;
    return true;
}

// --- Per-Slot Template Detour Functions (9 Module Slots x 8 Target Functions) ---

template <int SlotIdx>
struct SlotDetours {
    static int __cdecl Hook_R1_EarnAchievement(uint32_t aAchievementId, void* aOverlapped) {
        auto orig = reinterpret_cast<FnR1EarnAchievement>(
            g_slots[SlotIdx].callableOrig[FN_R1_ACH_EARN].load(std::memory_order_acquire)
        );
        if (g_tlsReentryDepth > 0 || g_hooksShuttingDown.load(std::memory_order_acquire)) {
            return orig ? orig(aAchievementId, aOverlapped) : 1;
        }
        ScopedReentryGuard guard;
        // Save BEFORE calling original/crack stub!
        RecordAchievementUnlockImmediate(
            aAchievementId, UbiGeneration::R1, "UPLAY_ACH_EarnAchievement", g_slots[SlotIdx].moduleName
        );
        return orig ? orig(aAchievementId, aOverlapped) : 1;
    }

    static int __cdecl Hook_R1_AchWrite(uint32_t aAchievementId) {
        auto orig = reinterpret_cast<FnR1AchWrite>(
            g_slots[SlotIdx].callableOrig[FN_R1_ACH_WRITE].load(std::memory_order_acquire)
        );
        if (g_tlsReentryDepth > 0 || g_hooksShuttingDown.load(std::memory_order_acquire)) {
            return orig ? orig(aAchievementId) : 1;
        }
        ScopedReentryGuard guard;
        RecordAchievementUnlockImmediate(
            aAchievementId, UbiGeneration::R1, "UPLAY_ACH_Write", g_slots[SlotIdx].moduleName
        );
        return orig ? orig(aAchievementId) : 1;
    }

    static int __cdecl Hook_R1_SetActionsCompleted(
        const char** aActionIdsUtf8,
        uint32_t aActionIdsCount,
        void* aOverlapped
    ) {
        auto orig = reinterpret_cast<FnR1SetActionsCompleted>(
            g_slots[SlotIdx].callableOrig[FN_R1_WIN_SET_ACTIONS].load(std::memory_order_acquire)
        );
        if (g_tlsReentryDepth > 0 || g_hooksShuttingDown.load(std::memory_order_acquire)) {
            return orig ? orig(aActionIdsUtf8, aActionIdsCount, aOverlapped) : 1;
        }
        ScopedReentryGuard guard;
        RecordActionsCompletedImmediate(aActionIdsUtf8, aActionIdsCount, g_slots[SlotIdx].moduleName);
        return orig ? orig(aActionIdsUtf8, aActionIdsCount, aOverlapped) : 1;
    }

    static int __cdecl Hook_R1_Start(uint32_t aUplayId, uint32_t aFlags) {
        auto orig = reinterpret_cast<FnR1Start>(
            g_slots[SlotIdx].callableOrig[FN_R1_START].load(std::memory_order_acquire)
        );
        if (g_tlsReentryDepth > 0 || g_hooksShuttingDown.load(std::memory_order_acquire)) {
            return orig ? orig(aUplayId, aFlags) : 0;
        }
        ScopedReentryGuard guard;
        RecordRuntimeProductId(aUplayId, UbiGeneration::R1, "UPLAY_Start", g_slots[SlotIdx].moduleName);
        return orig ? orig(aUplayId, aFlags) : 0;
    }

    static int __cdecl Hook_R1_Startup(
        uint32_t aUplayId,
        uint32_t aGameVersion,
        const char* aLanguageCountryCodeUtf8
    ) {
        auto orig = reinterpret_cast<FnR1Startup>(
            g_slots[SlotIdx].callableOrig[FN_R1_STARTUP].load(std::memory_order_acquire)
        );
        if (g_tlsReentryDepth > 0 || g_hooksShuttingDown.load(std::memory_order_acquire)) {
            return orig ? orig(aUplayId, aGameVersion, aLanguageCountryCodeUtf8) : 0;
        }
        ScopedReentryGuard guard;
        RecordRuntimeProductId(aUplayId, UbiGeneration::R1, "UPLAY_Startup", g_slots[SlotIdx].moduleName);
        return orig ? orig(aUplayId, aGameVersion, aLanguageCountryCodeUtf8) : 0;
    }

    static int __cdecl Hook_R1_Init() {
        auto orig = reinterpret_cast<FnR1Init>(
            g_slots[SlotIdx].callableOrig[FN_R1_INIT].load(std::memory_order_acquire)
        );
        if (g_tlsReentryDepth > 0 || g_hooksShuttingDown.load(std::memory_order_acquire)) {
            return orig ? orig() : 1;
        }
        ScopedReentryGuard guard;
        RecordSessionInit(UbiGeneration::R1, "UPLAY_Init", g_slots[SlotIdx].moduleName);
        return orig ? orig() : 1;
    }

    static int32_t __cdecl Hook_R2_AchievementUnlock(
        void* inContext,
        uint32_t inId,
        UPC_Callback inOptCallback,
        void* inOptCallbackData
    ) {
        auto orig = reinterpret_cast<FnR2AchievementUnlock>(
            g_slots[SlotIdx].callableOrig[FN_R2_ACH_UNLOCK].load(std::memory_order_acquire)
        );
        const uint64_t key = UnlockKey(UbiGeneration::R2, inId);
        if ((g_tlsReentryDepth > 0 && !IsNestedNewUnlock(key)) || g_hooksShuttingDown.load(std::memory_order_acquire)) {
            return orig ? orig(inContext, inId, inOptCallback, inOptCallbackData) : 0;
        }
        ScopedReentryGuard guard;
        ScopedActiveUnlock active(key);
        // Capture immediately on entry (never wait for inOptCallback, forward callback untouched!)
        RecordAchievementUnlockImmediate(
            inId, UbiGeneration::R2, "UPC_AchievementUnlock", g_slots[SlotIdx].moduleName
        );
        return orig ? orig(inContext, inId, inOptCallback, inOptCallbackData) : 0;
    }

    static int32_t __cdecl Hook_R2_Init(uint32_t inVersion, int32_t inProductId) {
        auto orig = reinterpret_cast<FnR2Init>(
            g_slots[SlotIdx].callableOrig[FN_R2_INIT].load(std::memory_order_acquire)
        );
        if (g_tlsReentryDepth > 0 || g_hooksShuttingDown.load(std::memory_order_acquire)) {
            return orig ? orig(inVersion, inProductId) : 0;
        }
        ScopedReentryGuard guard;
        if (inProductId > 0) {
            RecordRuntimeProductId(
                static_cast<uint32_t>(inProductId), UbiGeneration::R2, "UPC_Init", g_slots[SlotIdx].moduleName
            );
        } else {
            RecordSessionInit(UbiGeneration::R2, "UPC_Init", g_slots[SlotIdx].moduleName);
        }
        return orig ? orig(inVersion, inProductId) : 0;
    }
};

template <int SlotIdx>
void* GetDetourForSlotFunc(HookFuncId fnId) noexcept {
    switch (fnId) {
        case FN_R1_ACH_EARN:        return reinterpret_cast<void*>(&SlotDetours<SlotIdx>::Hook_R1_EarnAchievement);
        case FN_R1_ACH_WRITE:       return reinterpret_cast<void*>(&SlotDetours<SlotIdx>::Hook_R1_AchWrite);
        case FN_R1_WIN_SET_ACTIONS: return reinterpret_cast<void*>(&SlotDetours<SlotIdx>::Hook_R1_SetActionsCompleted);
        case FN_R1_START:           return reinterpret_cast<void*>(&SlotDetours<SlotIdx>::Hook_R1_Start);
        case FN_R1_STARTUP:         return reinterpret_cast<void*>(&SlotDetours<SlotIdx>::Hook_R1_Startup);
        case FN_R1_INIT:            return reinterpret_cast<void*>(&SlotDetours<SlotIdx>::Hook_R1_Init);
        case FN_R2_ACH_UNLOCK:      return reinterpret_cast<void*>(&SlotDetours<SlotIdx>::Hook_R2_AchievementUnlock);
        case FN_R2_INIT:            return reinterpret_cast<void*>(&SlotDetours<SlotIdx>::Hook_R2_Init);
        default:                    return nullptr;
    }
}

static_assert(SLOT_COUNT == 9, "GetDetourAddress needs one case for each slot");

void* GetDetourAddress(int slotIdx, HookFuncId fnId) noexcept {
    switch (slotIdx) {
        case 0: return GetDetourForSlotFunc<0>(fnId);
        case 1: return GetDetourForSlotFunc<1>(fnId);
        case 2: return GetDetourForSlotFunc<2>(fnId);
        case 3: return GetDetourForSlotFunc<3>(fnId);
        case 4: return GetDetourForSlotFunc<4>(fnId);
        case 5: return GetDetourForSlotFunc<5>(fnId);
        case 6: return GetDetourForSlotFunc<6>(fnId);
        case 7: return GetDetourForSlotFunc<7>(fnId);
        case 8: return GetDetourForSlotFunc<8>(fnId);
        default: return nullptr;
    }
}

struct TargetExportSpec {
    HookFuncId    fnId;
    UbiGeneration gen;
    const char*   exportName;
};

constexpr TargetExportSpec kTargetExports[] = {
    { FN_R1_ACH_EARN,        UbiGeneration::R1, "UPLAY_ACH_EarnAchievement" },
    { FN_R1_ACH_WRITE,       UbiGeneration::R1, "UPLAY_ACH_Write" },
    { FN_R1_WIN_SET_ACTIONS, UbiGeneration::R1, "UPLAY_WIN_SetActionsCompleted" },
    { FN_R1_START,           UbiGeneration::R1, "UPLAY_Start" },
    { FN_R1_STARTUP,         UbiGeneration::R1, "UPLAY_Startup" },
    { FN_R1_INIT,            UbiGeneration::R1, "UPLAY_Init" },
    { FN_R2_ACH_UNLOCK,      UbiGeneration::R2, "UPC_AchievementUnlock" },
    { FN_R2_INIT,            UbiGeneration::R2, "UPC_Init" },
};

bool LookupTargetFuncByName(const char* fnName, UbiGeneration expectedGen, HookFuncId& outId) noexcept {
    if (!fnName) return false;
    for (const auto& spec : kTargetExports) {
        if ((expectedGen == UbiGeneration::Unknown || spec.gen == expectedGen) &&
            std::strcmp(fnName, spec.exportName) == 0) {
            outId = spec.fnId;
            return true;
        }
    }
    return false;
}

struct TargetModuleMatch {
    bool          matched = false;
    ModuleSlot    slot    = SLOT_R1_UPLAY_LDR;
    UbiGeneration gen     = UbiGeneration::Unknown;
};

TargetModuleMatch ClassifyUbisoftModuleNameA(const char* baseName) noexcept {
    TargetModuleMatch m{};
    if (!baseName || !baseName[0]) return m;

    // R1 Loader variants. Each has its own slot, because a game can load both at once.
    if (_stricmp(baseName, "uplay_r1_loader.dll") == 0 ||
        _stricmp(baseName, "uplay_r1_loader64.dll") == 0) {
        m.matched = true;
        m.slot = SLOT_R1_UPLAY_LDR;
        m.gen = UbiGeneration::R1;
        return m;
    }
    if (_stricmp(baseName, "upc_r1_loader.dll") == 0 ||
        _stricmp(baseName, "upc_r1_loader64.dll") == 0) {
        m.matched = true;
        m.slot = SLOT_R1_UPC_LDR;
        m.gen = UbiGeneration::R1;
        return m;
    }
    // R1 Core variants
    if (_stricmp(baseName, "uplay_r1.dll") == 0 ||
        _stricmp(baseName, "uplay_r164.dll") == 0 ||
        _stricmp(baseName, "uplay_r1_64.dll") == 0) {
        m.matched = true;
        m.slot = SLOT_R1_CORE;
        m.gen = UbiGeneration::R1;
        return m;
    }
    // R2 Loader variants (both uplay_r2_loader[64].dll and upc_r2_loader[64].dll!)
    if (_stricmp(baseName, "uplay_r2_loader.dll") == 0 ||
        _stricmp(baseName, "uplay_r2_loader64.dll") == 0) {
        m.matched = true;
        m.slot = SLOT_R2_UPLAY_LDR;
        m.gen = UbiGeneration::R2;
        return m;
    }
    if (_stricmp(baseName, "upc_r2_loader.dll") == 0 ||
        _stricmp(baseName, "upc_r2_loader64.dll") == 0) {
        m.matched = true;
        m.slot = SLOT_R2_UPC_LDR;
        m.gen = UbiGeneration::R2;
        return m;
    }
    // R2 Core variants
    if (_stricmp(baseName, "uplay_r2.dll") == 0 ||
        _stricmp(baseName, "uplay_r264.dll") == 0 ||
        _stricmp(baseName, "uplay_r2_64.dll") == 0) {
        m.matched = true;
        m.slot = SLOT_R2_UPLAY_COR;
        m.gen = UbiGeneration::R2;
        return m;
    }
    if (_stricmp(baseName, "upc_r2.dll") == 0 ||
        _stricmp(baseName, "upc_r264.dll") == 0 ||
        _stricmp(baseName, "upc_r2_64.dll") == 0) {
        m.matched = true;
        m.slot = SLOT_R2_UPC_COR;
        m.gen = UbiGeneration::R2;
        return m;
    }
    return m;
}

TargetModuleMatch ClassifyUbisoftModuleNameW(const wchar_t* baseNameW) {
    if (!baseNameW || !baseNameW[0]) return {};
    const std::string utf8 = WideToUtf8Local(baseNameW);
    return ClassifyUbisoftModuleNameA(utf8.c_str());
}

// --- Near-Module Executable Arena Allocator ---
// Primary scan: (moduleBase + imageSize, moduleBase + 0x7FFE0000) -> satisfies BOTH signed rel32 (+-2 GiB)
// AND unsigned 32-bit EAT RVA (0, 0xFFFFFFF0) on x64!
// Secondary scan (if requireEatRva && !requireSigned2GB): (moduleBase + 0x7FFE0000, moduleBase + 0xFFFFFFF0).

ModuleArena* GetOrCreateArenaLocked(uintptr_t moduleBase, DWORD imageSize, bool requireSigned2GB, bool requireEatRva) {
    for (auto& a : g_arenas) {
        if (a.moduleBase == moduleBase && (a.used + 128 <= a.slabSize)) {
            if (requireSigned2GB && !a.within2GB) continue;
            if (requireEatRva && !a.within4GB) continue;
            return &a;
        }
    }

    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    const uintptr_t gran = si.dwAllocationGranularity ? static_cast<uintptr_t>(si.dwAllocationGranularity) : 0x10000;
    constexpr size_t kSlabBytes = 0x10000; // 64 KiB

    auto tryScanRange = [&](uintptr_t rangeStart, uintptr_t rangeEnd) -> uintptr_t {
        if (rangeStart >= rangeEnd || rangeEnd - rangeStart < kSlabBytes) return 0;
        uintptr_t cursor = AlignUp(rangeStart, gran);
        while (cursor + kSlabBytes <= rangeEnd) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(cursor), &mbi, sizeof(mbi)) != sizeof(mbi)) {
                break;
            }
            if (mbi.State == MEM_FREE) {
                uintptr_t cand = AlignUp(reinterpret_cast<uintptr_t>(mbi.BaseAddress), gran);
                if (cand < cursor) cand = cursor;
                const uintptr_t regEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
                if (cand + kSlabBytes <= regEnd && cand + kSlabBytes <= rangeEnd) {
                    void* mem = VirtualAlloc(
                        reinterpret_cast<LPVOID>(cand),
                        kSlabBytes,
                        MEM_RESERVE | MEM_COMMIT,
                        PAGE_EXECUTE_READWRITE
                    );
                    if (mem != nullptr) {
                        return reinterpret_cast<uintptr_t>(mem);
                    }
                }
            }
            uintptr_t next = AlignUp(reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize, gran);
            if (next <= cursor) break;
            cursor = next;
        }
        return 0;
    };

    uintptr_t slab = 0;
    bool within2GB = false;
    bool within4GB = false;

#ifdef _WIN64
    const uintptr_t afterMod = moduleBase + static_cast<uintptr_t>(imageSize);
    const uintptr_t limit2GB = moduleBase + 0x7FFE0000ULL;
    const uintptr_t limit4GB = moduleBase + 0xFFFFFFF0ULL;

    // 1. Best range: strictly above moduleBase and within +2 GiB (satisfies both signed rel32 and unsigned 32-bit RVA!)
    if (afterMod < limit2GB) {
        slab = tryScanRange(afterMod, limit2GB);
        if (slab != 0) {
            within2GB = true;
            within4GB = true;
        }
    }
    // 2. If EAT 32-bit RVA is required and +2 GiB was full, scan (+2 GiB, +0xFFFFFFF0)
    if (slab == 0 && requireEatRva && !requireSigned2GB) {
        const uintptr_t startHi = (afterMod > limit2GB) ? afterMod : limit2GB;
        if (startHi < limit4GB) {
            slab = tryScanRange(startHi, limit4GB);
            if (slab != 0) {
                within2GB = false;
                within4GB = true;
            }
        }
    }
    // 3. If signed +-2 GiB is required (inline hook only, e.g. KernelBase.dll) and upward +2 GiB was full, scan downward
    if (slab == 0 && requireSigned2GB && !requireEatRva) {
        const uintptr_t lowStart = (moduleBase > 0x7FFE0000ULL) ? (moduleBase - 0x7FFE0000ULL) : 0x10000ULL;
        slab = tryScanRange(lowStart, moduleBase);
        if (slab != 0) {
            within2GB = true;
            within4GB = false;
        }
    }
#else
    // On 32-bit x86, the entire 32-bit user address space is within signed rel32 AND 32-bit modular EAT RVA!
    const uintptr_t afterMod = moduleBase + static_cast<uintptr_t>(imageSize);
    if (afterMod < 0x7FFE0000u) {
        slab = tryScanRange(afterMod, 0x7FFE0000u);
    }
    if (slab == 0) {
        void* mem = VirtualAlloc(nullptr, kSlabBytes, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        slab = reinterpret_cast<uintptr_t>(mem);
    }
    if (slab != 0) {
        within2GB = true;
        within4GB = true;
    }
#endif

    if (slab == 0) {
        return nullptr;
    }

    ModuleArena arena{};
    arena.moduleBase = moduleBase;
    arena.slabBase = slab;
    arena.slabSize = kSlabBytes;
    arena.used = 0;
    arena.within2GB = within2GB;
    arena.within4GB = within4GB;
    g_arenas.push_back(arena);
    return &g_arenas.back();
}

// Emits an absolute jump stub (14 bytes on x64, 5 bytes on x86) inside `arena` targeting `destAddr`
uintptr_t EmitRelayJumpStub(ModuleArena& arena, uintptr_t destAddr) noexcept {
#ifdef _WIN64
    uint8_t* stub = arena.Alloc(16, 16);
    if (!stub) return 0;
    // FF 25 00 00 00 00 <uint64_t destAddr>
    stub[0] = 0xFF;
    stub[1] = 0x25;
    stub[2] = 0x00;
    stub[3] = 0x00;
    stub[4] = 0x00;
    stub[5] = 0x00;
    std::memcpy(stub + 6, &destAddr, sizeof(uint64_t));
    FlushInstructionCache(GetCurrentProcess(), stub, 14);
    return reinterpret_cast<uintptr_t>(stub);
#else
    uint8_t* stub = arena.Alloc(8, 8);
    if (!stub) return 0;
    const uintptr_t stubAddr = reinterpret_cast<uintptr_t>(stub);
    const int32_t rel = static_cast<int32_t>(destAddr - (stubAddr + 5));
    stub[0] = 0xE9;
    std::memcpy(stub + 1, &rel, sizeof(int32_t));
    FlushInstructionCache(GetCurrentProcess(), stub, 5);
    return stubAddr;
#endif
}

inline bool FitsInSignedRel32(intptr_t rel) noexcept {
    if constexpr (kIs64Bit) {
        return rel >= INT32_MIN && rel <= INT32_MAX;
    } else {
        (void)rel;
        return true;
    }
}

bool BuildRelocatedTrampoline(
    uintptr_t targetAddr,
    size_t minStolenBytes,
    size_t maxAllowedBytes,
    ModuleArena& arena,
    uintptr_t& outTrampoline,
    size_t& outStolenLen
) noexcept {
    outTrampoline = 0;
    outStolenLen = 0;
    if (maxAllowedBytes < minStolenBytes) {
        return false;
    }

    const auto* code = reinterpret_cast<const uint8_t*>(targetAddr);
    hde::DecodedInst insts[10]{};
    size_t instOffsets[10]{};
    size_t count = 0;
    size_t offset = 0;

    while (offset < minStolenBytes) {
        if (count >= 10) return false;
        const size_t rem = maxAllowedBytes - offset;
        if (rem == 0) return false;

        const hde::DecodedInst d = hde::Decode(code + offset, rem, kIs64Bit);
        if (!d.valid || d.unsupported || d.length == 0) {
            return false;
        }
        if (d.is_int3) {
            // Reached 0xCC padding before minStolenBytes -> function body is shorter than minStolenBytes
            return false;
        }

        insts[count] = d;
        instOffsets[count] = offset;
        ++count;
        offset += d.length;

        if (d.stops_flow) {
            if (offset < minStolenBytes) {
                return false; // Function terminated (e.g., 3-byte `xor eax,eax; ret`) before minStolenBytes
            }
            break;
        }
    }

    // Reject if any stolen relative jump targets an interior offset strictly inside (targetAddr, targetAddr + offset)
    for (size_t i = 0; i < count; ++i) {
        if (insts[i].is_rel_branch) {
            const uintptr_t srcAddr = targetAddr + instOffsets[i];
            const uintptr_t dest = static_cast<uintptr_t>(
                static_cast<intptr_t>(srcAddr + insts[i].length) + static_cast<intptr_t>(insts[i].rel_imm)
            );
            if (dest > targetAddr && dest < (targetAddr + offset)) {
                return false;
            }
        }
    }

    uint8_t* tramp = arena.Alloc(112, 16);
    if (!tramp) return false;

    size_t outPos = 0;
    for (size_t i = 0; i < count; ++i) {
        const hde::DecodedInst& d = insts[i];
        const uintptr_t srcInstAddr = targetAddr + instOffsets[i];
        const auto* srcBytes = reinterpret_cast<const uint8_t*>(srcInstAddr);
        const uintptr_t dstInstAddr = reinterpret_cast<uintptr_t>(tramp + outPos);

        if (d.is_rip_relative) {
            const intptr_t absTarget = static_cast<intptr_t>(srcInstAddr + d.length) + static_cast<intptr_t>(d.disp32);
            const intptr_t newDisp = absTarget - static_cast<intptr_t>(dstInstAddr + d.length);
            if (newDisp < INT32_MIN || newDisp > INT32_MAX) {
                return false;
            }
            std::memcpy(tramp + outPos, srcBytes, d.length);
            const int32_t disp32 = static_cast<int32_t>(newDisp);
            std::memcpy(tramp + outPos + d.disp_offset, &disp32, sizeof(int32_t));
            outPos += d.length;
        } else if (d.is_rel_branch) {
            const uintptr_t absDest = static_cast<uintptr_t>(
                static_cast<intptr_t>(srcInstAddr + d.length) + static_cast<intptr_t>(d.rel_imm)
            );
            if (d.is_jmp) {
                const intptr_t rel = static_cast<intptr_t>(absDest) - static_cast<intptr_t>(dstInstAddr + 5);
                if (FitsInSignedRel32(rel)) {
                    const int32_t r32 = static_cast<int32_t>(rel);
                    tramp[outPos] = 0xE9;
                    std::memcpy(tramp + outPos + 1, &r32, sizeof(int32_t));
                    outPos += 5;
                } else {
                    tramp[outPos + 0] = 0xFF;
                    tramp[outPos + 1] = 0x25;
                    std::memset(tramp + outPos + 2, 0, 4);
                    const uint64_t u64 = static_cast<uint64_t>(absDest);
                    std::memcpy(tramp + outPos + 6, &u64, sizeof(uint64_t));
                    outPos += 14;
                }
            } else if (d.is_call) {
                const intptr_t rel = static_cast<intptr_t>(absDest) - static_cast<intptr_t>(dstInstAddr + 5);
                if (FitsInSignedRel32(rel)) {
                    const int32_t r32 = static_cast<int32_t>(rel);
                    tramp[outPos] = 0xE8;
                    std::memcpy(tramp + outPos + 1, &r32, sizeof(int32_t));
                    outPos += 5;
                } else {
                    // call qword ptr [rip+2]; jmp short +8; dq absDest
                    const uint8_t callStub[8] = { 0xFF, 0x15, 0x02, 0x00, 0x00, 0x00, 0xEB, 0x08 };
                    std::memcpy(tramp + outPos, callStub, 8);
                    const uint64_t u64 = static_cast<uint64_t>(absDest);
                    std::memcpy(tramp + outPos + 8, &u64, sizeof(uint64_t));
                    outPos += 16;
                }
            } else if (d.is_jcc) {
                const intptr_t rel = static_cast<intptr_t>(absDest) - static_cast<intptr_t>(dstInstAddr + 6);
                if (FitsInSignedRel32(rel)) {
                    const int32_t r32 = static_cast<int32_t>(rel);
                    tramp[outPos + 0] = 0x0F;
                    tramp[outPos + 1] = static_cast<uint8_t>(0x80 | (d.jcc_cond & 0x0F));
                    std::memcpy(tramp + outPos + 2, &r32, sizeof(int32_t));
                    outPos += 6;
                } else {
                    // Inverted short Jcc skipping 14-byte FF 25 jump
                    tramp[outPos + 0] = static_cast<uint8_t>(0x70 | ((d.jcc_cond ^ 1) & 0x0F));
                    tramp[outPos + 1] = 0x0E;
                    tramp[outPos + 2] = 0xFF;
                    tramp[outPos + 3] = 0x25;
                    std::memset(tramp + outPos + 4, 0, 4);
                    const uint64_t u64 = static_cast<uint64_t>(absDest);
                    std::memcpy(tramp + outPos + 8, &u64, sizeof(uint64_t));
                    outPos += 16;
                }
            } else {
                return false;
            }
        } else {
            std::memcpy(tramp + outPos, srcBytes, d.length);
            outPos += d.length;
        }
    }

    if (!insts[count - 1].stops_flow) {
        const uintptr_t resumeAddr = targetAddr + offset;
        const uintptr_t jmpAddr = reinterpret_cast<uintptr_t>(tramp + outPos);
        const intptr_t rel = static_cast<intptr_t>(resumeAddr) - static_cast<intptr_t>(jmpAddr + 5);
        if (FitsInSignedRel32(rel)) {
            const int32_t r32 = static_cast<int32_t>(rel);
            tramp[outPos] = 0xE9;
            std::memcpy(tramp + outPos + 1, &r32, sizeof(int32_t));
            outPos += 5;
        } else {
            tramp[outPos + 0] = 0xFF;
            tramp[outPos + 1] = 0x25;
            std::memset(tramp + outPos + 2, 0, 4);
            const uint64_t u64 = static_cast<uint64_t>(resumeAddr);
            std::memcpy(tramp + outPos + 6, &u64, sizeof(uint64_t));
            outPos += 14;
        }
    }

    FlushInstructionCache(GetCurrentProcess(), tramp, outPos);
    outTrampoline = reinterpret_cast<uintptr_t>(tramp);
    outStolenLen = offset;
    return true;
}

// Replaces the first 5 bytes at `patchAddr` with `E9 rel32`, but only while they still equal `expected5`
// (the bytes the trampoline was built from). Returns true only if the jump was really written.
bool AtomicWrite5ByteJmp(
    uintptr_t patchAddr,
    uintptr_t jmpTarget,
    const uint8_t (&expected5)[5],
    uint64_t* outOrig8
) noexcept {
    const intptr_t rel = static_cast<intptr_t>(jmpTarget) - static_cast<intptr_t>(patchAddr + 5);
    if (!FitsInSignedRel32(rel)) {
        return false;
    }

    DWORD oldProt = 0;
    if (!VirtualProtect(reinterpret_cast<LPVOID>(patchAddr), 8, PAGE_EXECUTE_READWRITE, &oldProt)) {
        return false;
    }

    const int32_t rel32 = static_cast<int32_t>(rel);
    auto* p64 = reinterpret_cast<volatile LONGLONG*>(patchAddr);
    bool written = false;
    // Retry when only the 3 trailing bytes (not ours) changed between the read and the swap.
    for (int attempt = 0; attempt < 64 && !written; ++attempt) {
        const LONGLONG cur = _InterlockedCompareExchange64(p64, 0, 0);
        uint8_t patchedBytes[8];
        std::memcpy(patchedBytes, &cur, 8);
        if (std::memcmp(patchedBytes, expected5, 5) != 0) {
            break; // Another hook engine changed the prologue: our trampoline would be stale
        }
        patchedBytes[0] = 0xE9;
        std::memcpy(patchedBytes + 1, &rel32, sizeof(int32_t));

        LONGLONG desired = 0;
        std::memcpy(&desired, patchedBytes, 8);
        if (_InterlockedCompareExchange64(p64, desired, cur) == cur) {
            written = true;
            if (outOrig8) {
                *outOrig8 = static_cast<uint64_t>(cur);
            }
        }
    }

    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(patchAddr), 8);
    DWORD dummy = 0;
    VirtualProtect(reinterpret_cast<LPVOID>(patchAddr), 8, oldProt, &dummy);
    return written;
}

bool CheckHotpatchPaddingAbove(uintptr_t entryAddr, uintptr_t moduleBase) noexcept {
    if (entryAddr < moduleBase + 5) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(entryAddr - 5), &mbi, sizeof(mbi)) != sizeof(mbi)) {
        return false;
    }
    if (mbi.State != MEM_COMMIT || !IsExecutableProtect(mbi.Protect)) {
        return false;
    }
    const auto* pad = reinterpret_cast<const uint8_t*>(entryAddr - 5);
    for (int i = 0; i < 5; ++i) {
        if (pad[i] != 0x90 && pad[i] != 0xCC) {
            return false;
        }
    }
    return true;
}

// Generic Stage 1 inline / hotpatch installer (also used for kernelbase!LoadLibraryExW).
// Stores the trampoline in `callableOrig` BEFORE the entry point is patched: other threads can reach the
// detour the instant the jump is live. When this returns false the entry point is not hooked and the
// caller must set `callableOrig` itself.
bool TryInstallInlineOrHotpatchLocked(
    uintptr_t moduleBase,
    DWORD imageSize,
    uintptr_t entryAddr,
    size_t maxAllowedBytes,
    uintptr_t detourAddr,
    std::atomic<void*>& callableOrig,
    const char*& outMethodTag
) {
    uintptr_t trampoline = 0;
    outMethodTag = "none";

    ModuleArena* arena = GetOrCreateArenaLocked(moduleBase, imageSize, /*requireSigned2GB=*/true, /*requireEatRva=*/false);
    if (!arena) return false;

    uintptr_t jmpDest = detourAddr;
#ifdef _WIN64
    const intptr_t directRel = static_cast<intptr_t>(detourAddr) - static_cast<intptr_t>(entryAddr + 5);
    if (directRel < INT32_MIN || directRel > INT32_MAX) {
        jmpDest = EmitRelayJumpStub(*arena, detourAddr);
        if (jmpDest == 0) return false;
    }
#endif

    auto tryInline5B = [&]() -> bool {
        size_t stolenLen = 0;
        uint8_t entryBytes[5] = {0};
        if (maxAllowedBytes < 5) return false;
        std::memcpy(entryBytes, reinterpret_cast<const void*>(entryAddr), 5);
        if (!BuildRelocatedTrampoline(entryAddr, 5, maxAllowedBytes, *arena, trampoline, stolenLen)) {
            return false;
        }
        callableOrig.store(reinterpret_cast<void*>(trampoline), std::memory_order_release);
        uint64_t orig8 = 0;
        if (!AtomicWrite5ByteJmp(entryAddr, jmpDest, entryBytes, &orig8)) {
            return false;
        }
        AppliedPatch rec{};
        rec.kind = PatchKind::Inline8Bytes;
        rec.address = entryAddr;
        rec.origU64 = orig8;
        rec.written = PatchBytes(rec);
        g_appliedPatches.push_back(rec);
        outMethodTag = "Stage1-Inline5B";
        return true;
    };

    const hde::DecodedInst firstInst = (maxAllowedBytes > 0)
        ? hde::Decode(reinterpret_cast<const uint8_t*>(entryAddr), maxAllowedBytes, kIs64Bit)
        : hde::DecodedInst{};

    auto tryHotpatchAbove = [&]() -> bool {
        // The two bytes must belong to one instruction: a caller can already stand behind a one-byte `push`.
        if (!firstInst.valid || firstInst.length < 2 || !CheckHotpatchPaddingAbove(entryAddr, moduleBase)) {
            return false;
        }
        uintptr_t hpDest = jmpDest;
#ifdef _WIN64
        if (hpDest == detourAddr) {
            const intptr_t hpRel = static_cast<intptr_t>(detourAddr) - static_cast<intptr_t>(entryAddr);
            if (hpRel < INT32_MIN || hpRel > INT32_MAX) {
                hpDest = EmitRelayJumpStub(*arena, detourAddr);
                if (hpDest == 0) return false;
            }
        }
#endif
        size_t stolenLen = 0;
        SHORT entry16 = 0;
        std::memcpy(&entry16, reinterpret_cast<const void*>(entryAddr), sizeof(entry16));
        uint8_t padBytes[5];
        std::memcpy(padBytes, reinterpret_cast<const void*>(entryAddr - 5), 5);
        if (!BuildRelocatedTrampoline(entryAddr, 2, maxAllowedBytes, *arena, trampoline, stolenLen)) {
            return false;
        }
        callableOrig.store(reinterpret_cast<void*>(trampoline), std::memory_order_release);
        // 1. Write 5-byte E9 jump into preceding padding [entryAddr - 5, entryAddr)
        if (!AtomicWrite5ByteJmp(entryAddr - 5, hpDest, padBytes, nullptr)) {
            return false;
        }
        // 2. Atomically write 2-byte EB F9 (0xF9EB little-endian) at entryAddr
        DWORD oldProt = 0;
        if (!VirtualProtect(reinterpret_cast<LPVOID>(entryAddr), 4, PAGE_EXECUTE_READWRITE, &oldProt)) {
            return false;
        }
        auto* p16 = reinterpret_cast<volatile SHORT*>(entryAddr);
        const SHORT ebF9 = static_cast<SHORT>(static_cast<uint16_t>(0xF9EBu));
        const bool written = _InterlockedCompareExchange16(p16, ebF9, entry16) == entry16;
        FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(entryAddr), 2);
        DWORD dummy = 0;
        VirtualProtect(reinterpret_cast<LPVOID>(entryAddr), 4, oldProt, &dummy);
        if (!written) {
            return false; // Entry changed under us; the jump left in the padding is unreachable
        }

        AppliedPatch rec{};
        rec.kind = PatchKind::Hotpatch2Bytes;
        rec.address = entryAddr;
        rec.origU16 = static_cast<uint16_t>(entry16);
        rec.written = PatchBytes(rec);
        g_appliedPatches.push_back(rec);
        outMethodTag = "Stage1-HotpatchAbove";
        return true;
    };

    // When the first instruction is 2-4 bytes and hotpatch padding exists above the entry point,
    // prefer Tier 1B (2-byte EB F9 inside the first instruction) over Tier 1A (5-byte inline) so
    // live patching never crosses an instruction boundary while other threads may be executing.
    const bool preferHotpatch = firstInst.valid && !firstInst.unsupported &&
        firstInst.length >= 2 && firstInst.length < 5 &&
        CheckHotpatchPaddingAbove(entryAddr, moduleBase);

    if (preferHotpatch) {
        if (tryHotpatchAbove()) return true;
        if (tryInline5B()) return true;
    } else {
        if (tryInline5B()) return true;
        if (tryHotpatchAbove()) return true;
    }

    return false;
}

// --- Unloaded and reloaded Ubisoft modules ---

// Counts our patches inside a module, and how many of them now hold the original or our own bytes.
struct PatchCheck {
    size_t total    = 0;
    size_t original = 0;
    size_t ours     = 0;
};

PatchCheck CheckModulePatchesLocked(uintptr_t base, DWORD imageSize) noexcept {
    PatchCheck c;
    for (const AppliedPatch& p : g_appliedPatches) {
        if (p.address < base || p.address >= base + imageSize) continue;
        ++c.total;
        const uint64_t now = PatchBytes(p);
        if (now == p.written) ++c.ours;
        else if (now == OriginalPatchBytes(p)) ++c.original;
    }
    return c;
}

// Drops everything known about a module that is gone. Never writes to its memory.
void ForgetModuleLocked(uintptr_t base) {
    const auto it = g_hookedUbiModules.find(base);
    if (it == g_hookedUbiModules.end()) return;
    const uintptr_t end = base + it->second.imageSize;
    g_hookedUbiModules.erase(it);

    g_appliedPatches.erase(
        std::remove_if(g_appliedPatches.begin(), g_appliedPatches.end(),
                       [&](const AppliedPatch& p) { return p.address >= base && p.address < end; }),
        g_appliedPatches.end());

    for (int s = 0; s < SLOT_IAT_EXT_R1; ++s) {
        SlotState& slot = g_slots[s];
        if (reinterpret_cast<uintptr_t>(slot.hModule.load(std::memory_order_acquire)) != base) continue;
        slot.hModule.store(nullptr, std::memory_order_release);
        for (int fn = 0; fn < FN_COUNT; ++fn) {
            void* const orig = slot.callableOrig[fn].exchange(nullptr, std::memory_order_acq_rel);
            // The external slots may hold the same trampoline.
            for (int ext = SLOT_IAT_EXT_R1; ext < SLOT_COUNT; ++ext) {
                void* expected = orig;
                if (orig) g_slots[ext].callableOrig[fn].compare_exchange_strong(expected, nullptr);
            }
            slot.exportEntry[fn] = 0;
            slot.eatRelayAddr[fn] = 0;
        }
    }
    // ... or a plain address inside the module.
    for (int ext = SLOT_IAT_EXT_R1; ext < SLOT_COUNT; ++ext) {
        for (auto& orig : g_slots[ext].callableOrig) {
            const uintptr_t addr = reinterpret_cast<uintptr_t>(orig.load(std::memory_order_acquire));
            if (addr >= base && addr < end) orig.store(nullptr, std::memory_order_release);
        }
    }
}

// --- Stage 0 + Stage 1 + Stage 2: Hook Target Ubisoft R1/R2 Module Exports ---

// GetProcAddress on a forwarded export can load a DLL, so it must run before g_hookMtx is taken.
struct ResolvedExports { FARPROC fn[FN_COUNT]{}; };
ResolvedExports ResolveTargetExports(HMODULE hMod, UbiGeneration gen) noexcept {
    ResolvedExports r;
    ScopedLoadLibDepthGuard guard;
    for (const auto& spec : kTargetExports) if (spec.gen == gen) r.fn[spec.fnId] = GetProcAddress(hMod, spec.exportName);
    return r;
}

void HookUbisoftModuleLocked(HMODULE hMod, const TargetModuleMatch& match, const char* modDisplayName, const ResolvedExports& resolvedExports) {
    uintptr_t base = 0;
    DWORD imageSize = 0;
    const IMAGE_NT_HEADERS* nt = nullptr;
    if (!ValidateModulePeHeaders(hMod, base, imageSize, nt)) {
        return;
    }
    const auto known = g_hookedUbiModules.find(base);
    if (known != g_hookedUbiModules.end()) {
        const DWORD knownSize = known->second.imageSize;
        const PatchCheck c = CheckModulePatchesLocked(base, (knownSize < imageSize) ? knownSize : imageSize);
        if (c.total == 0 || c.original != c.total) {
            return; // Already processed this exact module instance
        }
        // Every patch is back to its original bytes: the DLL was unloaded and loaded again at this address.
        ForgetModuleLocked(base);
    }
    SlotState& slot = g_slots[match.slot];
    const HMODULE owner = slot.hModule.load(std::memory_order_acquire);
    if (owner != nullptr && owner != hMod && g_hookedUbiModules.count(reinterpret_cast<uintptr_t>(owner)) != 0) {
        if (g_waitingUbiModules.insert(base).second) {
            LogDebug("HookEngine: " + std::string(modDisplayName ? modDisplayName : "a second module") +
                     " waits, because " + std::string(slot.moduleName) + " uses the same slot.");
        }
        return;
    }
    g_waitingUbiModules.erase(base);
    g_hookedUbiModules[base] = HookedModule{imageSize, ++g_nextModuleGeneration};
    slot.hModule.store(hMod, std::memory_order_release);
    std::snprintf(slot.moduleName, sizeof(slot.moduleName), "%s", modDisplayName ? modDisplayName : "ubi_module");

    const IMAGE_DATA_DIRECTORY& expDataDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (expDataDir.VirtualAddress == 0 ||
        expDataDir.VirtualAddress >= imageSize ||
        expDataDir.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) {
        LogDebug("HookEngine: target module " + std::string(slot.moduleName) + " has no export directory.");
        return;
    }

    const DWORD expDirRva = expDataDir.VirtualAddress;
    const DWORD expDirEnd = expDirRva + expDataDir.Size;
    const auto* expDir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + expDirRva);

    if (expDir->NumberOfNames == 0 || expDir->NumberOfFunctions == 0 ||
        expDir->AddressOfNames == 0 || expDir->AddressOfNames >= imageSize ||
        expDir->AddressOfNameOrdinals == 0 || expDir->AddressOfNameOrdinals >= imageSize ||
        expDir->AddressOfFunctions == 0 || expDir->AddressOfFunctions >= imageSize) {
        return;
    }

    const auto* namesRva = reinterpret_cast<const DWORD*>(base + expDir->AddressOfNames);
    const auto* ordinals = reinterpret_cast<const WORD*>(base + expDir->AddressOfNameOrdinals);
    auto* funcsRva = reinterpret_cast<DWORD*>(base + expDir->AddressOfFunctions);

    const auto clampCount = [imageSize](DWORD count, DWORD rva, DWORD size) -> DWORD {
        const DWORD fits = (imageSize - rva) / size;
        return (count < fits) ? count : fits;
    };
    const DWORD numFuncs = clampCount(expDir->NumberOfFunctions, expDir->AddressOfFunctions, 4);
    const DWORD numNames = clampCount(clampCount(expDir->NumberOfNames, expDir->AddressOfNames, 4), expDir->AddressOfNameOrdinals, 2);

    // Snapshot original unmodified EAT RVA table BEFORE patching any slots so that when multiple
    // target exports themselves are COMDAT-folded to the same RVA, Stage 0 sees the true alias count
    // for every export (never dropping from 3 -> 2 -> 1 as earlier slots are replaced with relays!).
    const std::vector<DWORD> origFuncsSnapshot(funcsRva, funcsRva + numFuncs);

    // Collect sorted non-zero code RVAs in EAT so we know exact upper bound distance to next export
    std::vector<DWORD> sortedCodeRvas;
    sortedCodeRvas.reserve(numFuncs);
    for (DWORD f = 0; f < numFuncs; ++f) {
        const DWORD r = origFuncsSnapshot[f];
        if (r != 0 && r < imageSize && !(r >= expDirRva && r < expDirEnd)) {
            sortedCodeRvas.push_back(r);
        }
    }
    std::sort(sortedCodeRvas.begin(), sortedCodeRvas.end());

    int hookedCount = 0;
    for (DWORD n = 0; n < numNames; ++n) {
        const DWORD nameRva = namesRva[n];
        if (nameRva == 0 || nameRva >= imageSize) continue;
        const char* expName = reinterpret_cast<const char*>(base + nameRva);

        HookFuncId fnId{};
        if (!LookupTargetFuncByName(expName, match.gen, fnId)) {
            continue;
        }

        const WORD ordIdx = ordinals[n];
        if (ordIdx >= numFuncs) continue;

        const DWORD origRva = origFuncsSnapshot[ordIdx];
        if (origRva == 0 || origRva >= imageSize) continue;

        void* detourPtr = GetDetourAddress(match.slot, fnId);
        if (!detourPtr) continue;
        const uintptr_t detourAddr = reinterpret_cast<uintptr_t>(detourPtr);

        const bool isForwardedString = (origRva >= expDirRva && origRva < expDirEnd);

        // --- Stage 0: Mandatory EAT Alias / COMDAT Folding Pre-Check (against unmodified snapshot!) ---
        size_t aliasCount = 0;
        if (!isForwardedString) {
            for (DWORD f = 0; f < numFuncs; ++f) {
                if (origFuncsSnapshot[f] == origRva) {
                    ++aliasCount;
                }
            }
        }

        size_t maxBytesToNextExport = 64;
        if (!isForwardedString) {
            auto upperIt = std::upper_bound(sortedCodeRvas.begin(), sortedCodeRvas.end(), origRva);
            if (upperIt != sortedCodeRvas.end()) {
                const size_t dist = static_cast<size_t>(*upperIt - origRva);
                if (dist < maxBytesToNextExport) {
                    maxBytesToNextExport = dist;
                }
            }
            if (origRva + maxBytesToNextExport > imageSize) {
                maxBytesToNextExport = static_cast<size_t>(imageSize - origRva);
            }
        }

        const uintptr_t entryAddr = base + static_cast<uintptr_t>(origRva);
        slot.exportEntry[fnId] = isForwardedString ? 0 : entryAddr;

        bool stage1Applied = false;
        const char* stage1Method = "skipped";

        if (isForwardedString) {
            // Forwarded PE export string (e.g. RELOADED forwarder): resolve underlying target via GetProcAddress
            FARPROC resolved = resolvedExports.fn[fnId];
            if (resolved && !IsAddressInSelfModule(reinterpret_cast<const void*>(resolved))) {
                slot.callableOrig[fnId].store(reinterpret_cast<void*>(resolved), std::memory_order_release);
            }
            stage1Method = "Stage0-ForwardedExport";
        } else if (aliasCount > 1) {
            // Stage 0 hard rule: NEVER inline-hook aliased / COMDAT-folded RVAs!
            slot.callableOrig[fnId].store(reinterpret_cast<void*>(entryAddr), std::memory_order_release);
            stage1Method = "Stage0-AliasedSkipInline";
        } else {
            // --- Stage 1: Inline 5-Byte Hook / Hotpatch Above ---
            if (TryInstallInlineOrHotpatchLocked(
                    base, imageSize, entryAddr, maxBytesToNextExport, detourAddr,
                    slot.callableOrig[fnId], stage1Method)) {
                stage1Applied = true;
            } else {
                // Short unpadded stub (< 5 bytes, e.g. 1-byte ret or 3-byte xor eax,eax; ret without padding)
                slot.callableOrig[fnId].store(reinterpret_cast<void*>(entryAddr), std::memory_order_release);
                stage1Method = "Stage1-ShortStubSkipInline";
            }
        }

        // --- Stage 2: EAT Relay Stub within (ModuleBase, ModuleBase + 0xFFFFFFF0) on x64 ---
        // Always applied when Stage 1 was skipped (short stubs, COMDAT-aliased exports, forwarded exports),
        // and also safe alongside Stage 1 so dynamic GetProcAddress routes cleanly without touching aliased siblings.
        bool stage2Applied = false;
        if (!stage1Applied) {
            ModuleArena* eatArena = GetOrCreateArenaLocked(
                base, imageSize, /*requireSigned2GB=*/false, /*requireEatRva=*/true
            );
            if (eatArena) {
                const uintptr_t relayAddr = EmitRelayJumpStub(*eatArena, detourAddr);
                if (relayAddr != 0) {
                    bool validEatDelta = true;
#ifdef _WIN64
                    if (relayAddr <= base || (relayAddr - base) > 0xFFFFFFF0ULL) {
                        validEatDelta = false;
                    }
#endif
                    if (validEatDelta) {
                        const DWORD newRva = static_cast<DWORD>(relayAddr - base);
                        DWORD oldProt = 0;
                        MEMORY_BASIC_INFORMATION eatMbi{};
                        const bool eatExec = VirtualQuery(&funcsRva[ordIdx], &eatMbi, sizeof(eatMbi)) == sizeof(eatMbi) && IsExecutableProtect(eatMbi.Protect);
                        if (VirtualProtect(&funcsRva[ordIdx], sizeof(DWORD), eatExec ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE, &oldProt)) {
                            const DWORD prevRva = funcsRva[ordIdx];
                            InterlockedExchange(
                                reinterpret_cast<volatile LONG*>(&funcsRva[ordIdx]),
                                static_cast<LONG>(newRva)
                            );
                            DWORD dummy = 0;
                            VirtualProtect(&funcsRva[ordIdx], sizeof(DWORD), oldProt, &dummy);

                            slot.eatRelayAddr[fnId] = relayAddr;
                            AppliedPatch eatPatch{};
                            eatPatch.kind = PatchKind::EatRva4Bytes;
                            eatPatch.address = reinterpret_cast<uintptr_t>(&funcsRva[ordIdx]);
                            eatPatch.origU32 = prevRva;
                            eatPatch.written = newRva;
                            g_appliedPatches.push_back(eatPatch);
                            stage2Applied = true;
                        }
                    }
                }
            }
        }

        // Upgrade any Stage 3 external IAT fallback slot that had previously captured `entryAddr`
        // before Stage 1 patched `entryAddr`, preventing IAT -> patched entryAddr loops.
        const int extSlotIdx = (match.gen == UbiGeneration::R2) ? SLOT_IAT_EXT_R2 : SLOT_IAT_EXT_R1;
        void* extCur = g_slots[extSlotIdx].callableOrig[fnId].load(std::memory_order_acquire);
        if (extCur == reinterpret_cast<void*>(entryAddr)) {
            void* upgraded = slot.callableOrig[fnId].load(std::memory_order_acquire);
            if (upgraded) {
                g_slots[extSlotIdx].callableOrig[fnId].store(upgraded, std::memory_order_release);
            }
        }

        ++hookedCount;
        LogDebug("Hooked " + std::string(slot.moduleName) + "!" + std::string(expName) +
                 " | RVA=" + FormatHex(origRva) +
                 " | Aliases=" + std::to_string(aliasCount) +
                 " | Stage1=" + std::string(stage1Method) +
                 " | Stage2_EAT=" + (stage2Applied ? "RELAY_ACTIVE" : (stage1Applied ? "COVERED_BY_INLINE" : "NONE")));
    }

    LogDebug("HookEngine summary for " + std::string(slot.moduleName) +
             " (" + FormatHex(base) + "): hooked_exports=" + std::to_string(hookedCount));
}

// --- Stage 3: Multi-Module IAT + Delay-Load (IMAGE_DELAYLOAD_DESCRIPTOR) Patching ---

int FindOwningSlotForTargetAddress(uintptr_t targetAddr, HookFuncId fnId, UbiGeneration gen, HMODULE hKnownMod) noexcept {
    // 1. Match against an already-hooked Ubisoft module slot by exported entry, EAT relay, or module range
    for (int s = 0; s < SLOT_IAT_EXT_R1; ++s) {
        if (g_slots[s].exportEntry[fnId] != 0 &&
            (targetAddr == g_slots[s].exportEntry[fnId] || targetAddr == g_slots[s].eatRelayAddr[fnId])) {
            return s;
        }
        HMODULE hSlotMod = g_slots[s].hModule.load(std::memory_order_acquire);
        if (hSlotMod != nullptr && hSlotMod == hKnownMod &&
            targetAddr != 0 && g_slots[s].callableOrig[fnId].load(std::memory_order_acquire) == reinterpret_cast<void*>(targetAddr)) {
            return s;
        }
    }

    // 2. Fallback to external IAT slot (preserves raw targetAddr if not yet hooked inline)
    const int extSlot = (gen == UbiGeneration::R2) ? SLOT_IAT_EXT_R2 : SLOT_IAT_EXT_R1;
    void* existing = g_slots[extSlot].callableOrig[fnId].load(std::memory_order_acquire);
    if (!existing && targetAddr != 0) {
        if (g_slots[extSlot].moduleName[0] == '\0') {
            std::snprintf(
                g_slots[extSlot].moduleName,
                sizeof(g_slots[extSlot].moduleName),
                "%s",
                (gen == UbiGeneration::R2) ? "iat_r2" : "iat_r1"
            );
        }
        g_slots[extSlot].callableOrig[fnId].store(reinterpret_cast<void*>(targetAddr), std::memory_order_release);
    } else if (existing != reinterpret_cast<void*>(targetAddr)) {
        return -1; // the slot calls another function, so this import would end up in the wrong one
    }
    return extSlot;
}

bool IsAnyAchCoreDetour(uintptr_t addr) noexcept {
    if (IsAddressInSelfModule(reinterpret_cast<const void*>(addr))) {
        return true;
    }
    for (int s = 0; s < SLOT_COUNT; ++s) {
        for (int f = 0; f < FN_COUNT; ++f) {
            if (g_slots[s].eatRelayAddr[f] != 0 && addr == g_slots[s].eatRelayAddr[f]) {
                return true;
            }
        }
    }
    return false;
}

bool WriteIatFunctionPointer(IMAGE_THUNK_DATA* thunkIAT, uintptr_t newFnAddr) noexcept {
    MEMORY_BASIC_INFORMATION mbi{};
    DWORD desiredProt = PAGE_READWRITE;
    if (VirtualQuery(&thunkIAT->u1.Function, &mbi, sizeof(mbi)) == sizeof(mbi) &&
        IsExecutableProtect(mbi.Protect)) {
        desiredProt = PAGE_EXECUTE_READWRITE;
    }

    DWORD oldProt = 0;
    if (!VirtualProtect(&thunkIAT->u1.Function, sizeof(thunkIAT->u1.Function), desiredProt, &oldProt)) {
        return false;
    }
    const uintptr_t prevVal = static_cast<uintptr_t>(thunkIAT->u1.Function);
    InterlockedExchangePointer(
        reinterpret_cast<PVOID*>(&thunkIAT->u1.Function),
        reinterpret_cast<PVOID>(newFnAddr)
    );
    DWORD dummy = 0;
    VirtualProtect(&thunkIAT->u1.Function, sizeof(thunkIAT->u1.Function), oldProt, &dummy);

    AppliedPatch p{};
    p.kind = PatchKind::IatPtr;
    p.address = reinterpret_cast<uintptr_t>(&thunkIAT->u1.Function);
    p.origU64 = static_cast<uint64_t>(prevVal);
    p.written = static_cast<uint64_t>(newFnAddr);
    // The slot was reset since we last patched it (its DLL was reloaded): the older value is stale.
    g_appliedPatches.erase(
        std::remove_if(g_appliedPatches.begin(), g_appliedPatches.end(),
                       [&](const AppliedPatch& old) { return old.address == p.address; }),
        g_appliedPatches.end());
    g_appliedPatches.push_back(p);
    return true;
}

void PatchThunkPairTableLocked(
    uintptr_t importerBase,
    DWORD importerSize,
    IMAGE_THUNK_DATA* thunkINT,
    IMAGE_THUNK_DATA* thunkIAT,
    const TargetModuleMatch& targetMatch,
    bool isDelayLoad,
    int& ioPatchedCount
) {
    HMODULE hLoadedTarget = g_slots[targetMatch.slot].hModule.load(std::memory_order_acquire);

    for (size_t t = 0; t < 8192; ++t, ++thunkINT, ++thunkIAT) {
        const uintptr_t intOff = reinterpret_cast<uintptr_t>(thunkINT) - importerBase;
        const uintptr_t iatOff = reinterpret_cast<uintptr_t>(thunkIAT) - importerBase;
        if (intOff + sizeof(IMAGE_THUNK_DATA) > importerSize ||
            iatOff + sizeof(IMAGE_THUNK_DATA) > importerSize) {
            break;
        }
        if (thunkINT->u1.AddressOfData == 0 || thunkIAT->u1.Function == 0) {
            break;
        }
        if ((thunkINT->u1.Ordinal & IMAGE_ORDINAL_FLAG) != 0) {
            continue;
        }

        // In VA-based legacy x86 delay-load descriptors, AddressOfData can be a VA instead of RVA
        uintptr_t ibnAddr = 0;
        const uintptr_t rawData = static_cast<uintptr_t>(thunkINT->u1.AddressOfData);
        if (rawData < importerSize) {
            ibnAddr = importerBase + rawData;
        } else {
            if constexpr (!kIs64Bit) {
                if (rawData >= importerBase && rawData + sizeof(IMAGE_IMPORT_BY_NAME) < importerBase + importerSize) {
                    ibnAddr = rawData;
                } else {
                    continue;
                }
            } else {
                continue;
            }
        }
        if (ibnAddr + sizeof(IMAGE_IMPORT_BY_NAME) >= importerBase + importerSize) {
            continue;
        }

        const auto* ibn = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(ibnAddr);
        const char* fnName = reinterpret_cast<const char*>(ibn->Name);

        HookFuncId fnId{};
        if (!LookupTargetFuncByName(fnName, targetMatch.gen, fnId)) {
            continue;
        }

        const uintptr_t curFunc = static_cast<uintptr_t>(thunkIAT->u1.Function);
        if (curFunc == 0 || IsAnyAchCoreDetour(curFunc)) {
            continue;
        }

        // Critical Delay-Load safety check:
        // Before first call, a delay-load IAT slot points INSIDE the importing module itself
        // to the compiler's `__imp_load_<Func>` tail-merge helper (NOT a C-callable function!).
        const bool pointsToInternalDelayStub =
            isDelayLoad && (curFunc >= importerBase && curFunc < (importerBase + importerSize));

        int chosenSlot = -1;
        if (pointsToInternalDelayStub) {
            // Only snap/replace an unresolved delay-load slot if the target Ubisoft DLL is ALREADY
            // loaded and hooked in `targetMatch.slot` (so CallableOriginal is the real C function,
            // never `__imp_load_*`). If not loaded yet, leave `__imp_load_*` intact; LoadLibraryExW
            // post-call + LdrRegisterDllNotification will catch the DLL load synchronously!
            if (hLoadedTarget != nullptr &&
                g_slots[targetMatch.slot].callableOrig[fnId].load(std::memory_order_acquire) != nullptr) {
                chosenSlot = targetMatch.slot;
            } else {
                continue;
            }
        } else {
            chosenSlot = FindOwningSlotForTargetAddress(curFunc, fnId, targetMatch.gen, hLoadedTarget);
        }

        if (chosenSlot < 0) continue;
        void* detour = GetDetourAddress(chosenSlot, fnId);
        if (!detour) continue;

        if (WriteIatFunctionPointer(thunkIAT, reinterpret_cast<uintptr_t>(detour))) {
            ++ioPatchedCount;
        }
    }
}

void PatchImporterModuleIatAndDelayLoadLocked(HMODULE hImporter, const char* importerLabel) {
    if (!hImporter || hImporter == GetSelfModule()) return;

    uintptr_t base = 0;
    DWORD imageSize = 0;
    const IMAGE_NT_HEADERS* nt = nullptr;
    if (!ValidateModulePeHeaders(hImporter, base, imageSize, nt)) {
        return;
    }
    if (g_hookedUbiModules.find(base) != g_hookedUbiModules.end()) {
        return; // Do not patch a Ubisoft R1/R2 loader's own internal import table as a game module
    }

    int staticPatched = 0;
    int delayPatched = 0;

    // 1. Standard Static Import Table (IMAGE_DIRECTORY_ENTRY_IMPORT)
    const IMAGE_DATA_DIRECTORY& impDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (impDir.VirtualAddress != 0 &&
        impDir.VirtualAddress < imageSize &&
        impDir.Size >= sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + impDir.VirtualAddress);
        for (size_t d = 0; d < 1024; ++d, ++desc) {
            const uintptr_t off = reinterpret_cast<uintptr_t>(desc) - base;
            if (off + sizeof(IMAGE_IMPORT_DESCRIPTOR) > imageSize) break;
            if (desc->Name == 0 || desc->FirstThunk == 0) break;
            if (desc->Name >= imageSize || desc->FirstThunk >= imageSize) continue;

            const char* dllName = reinterpret_cast<const char*>(base + desc->Name);
            const TargetModuleMatch m = ClassifyUbisoftModuleNameA(dllName);
            if (!m.matched) continue;

            const DWORD intRva = (desc->OriginalFirstThunk != 0) ? desc->OriginalFirstThunk : desc->FirstThunk;
            if (intRva == 0 || intRva >= imageSize) continue;

            auto* thunkINT = reinterpret_cast<IMAGE_THUNK_DATA*>(base + intRva);
            auto* thunkIAT = reinterpret_cast<IMAGE_THUNK_DATA*>(base + desc->FirstThunk);
            PatchThunkPairTableLocked(base, imageSize, thunkINT, thunkIAT, m, /*isDelayLoad=*/false, staticPatched);
        }
    }

    // 2. Delay-Load Import Table (IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, checking Attributes & 1)
    const IMAGE_DATA_DIRECTORY& delayDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (delayDir.VirtualAddress != 0 &&
        delayDir.VirtualAddress < imageSize &&
        delayDir.Size >= sizeof(IMAGE_DELAYLOAD_DESCRIPTOR)) {
        const auto* ddesc = reinterpret_cast<const IMAGE_DELAYLOAD_DESCRIPTOR*>(base + delayDir.VirtualAddress);
        for (size_t d = 0; d < 512; ++d, ++ddesc) {
            const uintptr_t off = reinterpret_cast<uintptr_t>(ddesc) - base;
            if (off + sizeof(IMAGE_DELAYLOAD_DESCRIPTOR) > imageSize) break;
            if (ddesc->DllNameRVA == 0 || ddesc->ImportAddressTableRVA == 0 || ddesc->ImportNameTableRVA == 0) {
                break;
            }

            // Check `Attributes.AllAttributes & 1` (dlattrRva = VC7+ RVA-based delay-load descriptor)
            const bool isRvaBased = (ddesc->Attributes.AllAttributes & 0x1u) != 0;
            uintptr_t dllNameAddr = 0;
            uintptr_t iatAddr = 0;
            uintptr_t intAddr = 0;

            if (isRvaBased) {
                if (ddesc->DllNameRVA >= imageSize ||
                    ddesc->ImportAddressTableRVA >= imageSize ||
                    ddesc->ImportNameTableRVA >= imageSize) {
                    continue;
                }
                dllNameAddr = base + ddesc->DllNameRVA;
                iatAddr = base + ddesc->ImportAddressTableRVA;
                intAddr = base + ddesc->ImportNameTableRVA;
            } else {
                if constexpr (!kIs64Bit) {
                    // Legacy VC6 VA-based descriptor (32-bit x86 only)
                    if (ddesc->DllNameRVA < base || ddesc->DllNameRVA >= base + imageSize ||
                        ddesc->ImportAddressTableRVA < base || ddesc->ImportAddressTableRVA >= base + imageSize ||
                        ddesc->ImportNameTableRVA < base || ddesc->ImportNameTableRVA >= base + imageSize) {
                        continue;
                    }
                    dllNameAddr = static_cast<uintptr_t>(ddesc->DllNameRVA);
                    iatAddr = static_cast<uintptr_t>(ddesc->ImportAddressTableRVA);
                    intAddr = static_cast<uintptr_t>(ddesc->ImportNameTableRVA);
                } else {
                    continue;
                }
            }

            const char* dllName = reinterpret_cast<const char*>(dllNameAddr);
            const TargetModuleMatch m = ClassifyUbisoftModuleNameA(dllName);
            if (!m.matched) continue;

            auto* thunkINT = reinterpret_cast<IMAGE_THUNK_DATA*>(intAddr);
            auto* thunkIAT = reinterpret_cast<IMAGE_THUNK_DATA*>(iatAddr);
            PatchThunkPairTableLocked(base, imageSize, thunkINT, thunkIAT, m, /*isDelayLoad=*/true, delayPatched);
        }
    }

    if (staticPatched > 0 || delayPatched > 0) {
        LogDebug("Stage3 IAT/DelayLoad patched on " + std::string(importerLabel ? importerLabel : "module") +
                 " (" + FormatHex(base) + "): iat_slots=" + std::to_string(staticPatched) +
                 ", delayload_slots=" + std::to_string(delayPatched));
    }
}

// --- Dynamic Module Enumeration (`std::vector<HMODULE>` auto-resizing) ---

std::vector<HMODULE> EnumerateProcessModulesDynamic() {
    std::vector<HMODULE> mods(256, nullptr);
    const HANDLE hProc = GetCurrentProcess();
    for (int attempt = 0; attempt < 8; ++attempt) {
        const DWORD cbProvided = static_cast<DWORD>(mods.size() * sizeof(HMODULE));
        DWORD cbNeeded = 0;
        if (!K32EnumProcessModules(hProc, mods.data(), cbProvided, &cbNeeded)) {
            return {};
        }
        if (cbNeeded <= cbProvided) {
            mods.resize(cbNeeded / sizeof(HMODULE));
            return mods;
        }
        // Grow vector dynamically with headroom (fixes Watch_Dogs module buffer overflow)
        const size_t newCount = (cbNeeded / sizeof(HMODULE)) + 64;
        mods.assign(newCount, nullptr);
    }
    return {};
}

bool IsWindowsSystemDllPathLower(const std::wstring& lowerPath) {
    if (lowerPath.empty()) return false;
    if (!g_windowsDirLowerW.empty() &&
        lowerPath.size() > g_windowsDirLowerW.size() &&
        lowerPath.compare(0, g_windowsDirLowerW.size(), g_windowsDirLowerW) == 0) {
        return true;
    }
    return false;
}

struct ModulePathInfo {
    HMODULE      hMod = nullptr;
    std::wstring fullPathW;
    std::wstring lowerFullPathW;
    std::wstring baseNameW;
    std::string  baseNameUtf8;
};

ModulePathInfo QueryModulePathUnlocked(HMODULE hMod) {
    ModulePathInfo info{};
    info.hMod = hMod;
    if (!hMod || (reinterpret_cast<uintptr_t>(hMod) & 0xFFFF) != 0) {
        return info;
    }
    wchar_t buf[1024] = {0};
    const DWORD n = K32GetModuleFileNameExW(GetCurrentProcess(), hMod, buf, 1023);
    if (n == 0) return info;
    info.fullPathW.assign(buf, n);
    info.lowerFullPathW = ToLowerW(info.fullPathW);
    const size_t slash = info.fullPathW.find_last_of(L"\\/");
    info.baseNameW = (slash != std::wstring::npos) ? info.fullPathW.substr(slash + 1) : info.fullPathW;
    info.baseNameUtf8 = WideToUtf8Local(info.baseNameW);
    return info;
}

void ScanAllLoadedModulesPass() {
    if (g_hooksShuttingDown.load(std::memory_order_acquire)) return;

    const std::vector<HMODULE> mods = EnumerateProcessModulesDynamic();
    if (mods.empty()) return;

    struct Pins { std::vector<HMODULE> v; ~Pins() { for (HMODULE h : v) FreeLibrary(h); } } pins; // released after the lock
    pins.v.reserve(mods.size());
    std::vector<ModulePathInfo> ubiTargets;
    std::vector<ModulePathInfo> nonSystemImporters;
    nonSystemImporters.reserve(mods.size());

    for (HMODULE hMod : mods) {
        if (!hMod || hMod == GetSelfModule()) continue;
        ModulePathInfo info = QueryModulePathUnlocked(hMod);
        if (info.baseNameW.empty()) continue;
        const bool isUbi = ClassifyUbisoftModuleNameA(info.baseNameUtf8.c_str()).matched;
        if (!isUbi && IsWindowsSystemDllPathLower(info.lowerFullPathW)) continue;
        if (!PinModule(hMod, isUbi)) continue;
        pins.v.push_back(hMod);

        const TargetModuleMatch m = ClassifyUbisoftModuleNameA(info.baseNameUtf8.c_str());
        if (m.matched) {
            ubiTargets.push_back(std::move(info));
            continue;
        }
        if (!IsWindowsSystemDllPathLower(info.lowerFullPathW)) {
            nonSystemImporters.push_back(std::move(info));
        }
    }

    std::vector<ResolvedExports> resolved;
    for (const auto& u : ubiTargets) resolved.push_back(ResolveTargetExports(u.hMod, ClassifyUbisoftModuleNameA(u.baseNameUtf8.c_str()).gen));

    std::lock_guard<std::mutex> lock(g_hookMtx);
    if (g_hooksShuttingDown.load(std::memory_order_acquire)) return;

    // 1. Hook all discovered Ubisoft R1/R2 loader & runtime DLLs first (Stage 0 -> Stage 1 -> Stage 2)
    for (size_t i = 0; i < ubiTargets.size(); ++i) {
        const auto& t = ubiTargets[i];
        const TargetModuleMatch m = ClassifyUbisoftModuleNameA(t.baseNameUtf8.c_str());
        HookUbisoftModuleLocked(t.hMod, m, t.baseNameUtf8.c_str(), resolved[i]);
    }
    // 2. Patch IAT + Delay-Load across main EXE and all companion DLLs (Stage 3)
    for (const auto& imp : nonSystemImporters) {
        PatchImporterModuleIatAndDelayLoadLocked(imp.hMod, imp.baseNameUtf8.c_str());
    }
}

void InspectSingleModuleHandle(HMODULE hMod, const wchar_t* optKnownBaseNameW) {
    if (!hMod || hMod == GetSelfModule() || g_hooksShuttingDown.load(std::memory_order_acquire)) {
        return;
    }
    if ((reinterpret_cast<uintptr_t>(hMod) & 0xFFFF) != 0) {
        return; // Datafile/resource mapping, not an executable image
    }

    TargetModuleMatch fastMatch{};
    std::string baseUtf8;
    bool isSysDll = false;

    if (optKnownBaseNameW && optKnownBaseNameW[0] != L'\0') {
        baseUtf8 = WideToUtf8Local(optKnownBaseNameW);
        fastMatch = ClassifyUbisoftModuleNameA(baseUtf8.c_str());
    }

    if (!fastMatch.matched) {
        const ModulePathInfo info = QueryModulePathUnlocked(hMod);
        if (info.baseNameUtf8.empty()) return;
        baseUtf8 = info.baseNameUtf8;
        fastMatch = ClassifyUbisoftModuleNameA(baseUtf8.c_str());
        isSysDll = IsWindowsSystemDllPathLower(info.lowerFullPathW);
    }

    if (!fastMatch.matched && isSysDll) return;
    if (!PinModule(hMod, fastMatch.matched)) return;
    struct Pin { HMODULE h; ~Pin() { FreeLibrary(h); } } pin{hMod};
    if (fastMatch.matched) {
        const ResolvedExports resolved = ResolveTargetExports(hMod, fastMatch.gen);
        {
            std::lock_guard<std::mutex> lock(g_hookMtx);
            if (g_hooksShuttingDown.load(std::memory_order_acquire)) return;
            HookUbisoftModuleLocked(hMod, fastMatch, baseUtf8.c_str(), resolved);
        }
        // A Ubisoft R1/R2 module just loaded -> rescan non-system modules so resolved delay-load/IAT slots bind too
        ScanAllLoadedModulesPass();
    } else if (!isSysDll) {
        // Companion engine DLL loaded (e.g., Disrupt_b64.dll, FC64.dll, FC_m64d3d12.dll, Unity plugin)
        std::lock_guard<std::mutex> lock(g_hookMtx);
        if (g_hooksShuttingDown.load(std::memory_order_acquire)) return;
        PatchImporterModuleIatAndDelayLoadLocked(hMod, baseUtf8.c_str());
    }
}

// An unload notice can be handled late, when the DLL is already loaded (and maybe hooked) again.
void HandleModuleUnloaded(uintptr_t base) {
    uint64_t generation = 0;
    {
        std::lock_guard<std::mutex> lock(g_hookMtx);
        const auto it = g_hookedUbiModules.find(base);
        if (it == g_hookedUbiModules.end()) return;
        generation = it->second.generation;
    }
    // Takes the loader lock, so not under g_hookMtx. A module found here stays loaded until FreeLibrary.
    HMODULE pinned = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, reinterpret_cast<LPCWSTR>(base), &pinned)) {
        pinned = nullptr;
    }
    bool rehook = false;
    bool slotIsFree = false;
    {
        std::lock_guard<std::mutex> lock(g_hookMtx);
        const auto it = g_hookedUbiModules.find(base);
        if (it != g_hookedUbiModules.end() && it->second.generation == generation &&
            !g_hooksShuttingDown.load(std::memory_order_acquire)) {
            uintptr_t pinnedBase = 0;
            DWORD pinnedSize = 0;
            const IMAGE_NT_HEADERS* nt = nullptr;
            const bool sameBase = pinned != nullptr && ValidateModulePeHeaders(pinned, pinnedBase, pinnedSize, nt) &&
                                  pinnedBase == base;
            const DWORD size = (pinnedSize < it->second.imageSize) ? pinnedSize : it->second.imageSize;
            if (!sameBase || CheckModulePatchesLocked(base, size).ours == 0) {
                ForgetModuleLocked(base);
                rehook = sameBase;
                slotIsFree = !sameBase && !g_waitingUbiModules.empty();
            }
        }
    }
    if (rehook) InspectSingleModuleHandle(pinned, nullptr);
    if (slotIsFree) ScanAllLoadedModulesPass();
    if (pinned) FreeLibrary(pinned);
}

void DrainRingBufferInternal(bool poolThread = false) noexcept {
    if (g_hooksShuttingDown.load(std::memory_order_acquire)) return;
    if (poolThread && g_loadsInFlight.load(std::memory_order_acquire) > 0) return; // that call drains when it returns

    bool sawOverflow = g_ldrRing.ConsumeOverflowFlag();
    LdrNotifyEventItem item{};
    while (!(poolThread && g_loadsInFlight.load(std::memory_order_acquire) > 0) && g_ldrRing.TryPop(item)) {
        if (g_hooksShuttingDown.load(std::memory_order_acquire)) return;
        if (item.reason == kLdrDllNotificationReasonLoaded && item.dllBase != nullptr) {
            InspectSingleModuleHandle(static_cast<HMODULE>(item.dllBase), item.baseName);
        } else if (item.reason == kLdrDllNotificationReasonUnloaded) {
            HandleModuleUnloaded(reinterpret_cast<uintptr_t>(item.dllBase));
        }
    }
    if (sawOverflow && !g_hooksShuttingDown.load(std::memory_order_acquire)) {
        ScanAllLoadedModulesPass();
    }
}

// --- Zero-Lock LdrDllNotification Callback (runs under OS Loader Lock!) ---

VOID CALLBACK OnLdrDllNotificationCallback(
    ULONG NotificationReason,
    PCLdrDllNotificationData NotificationData,
    PVOID /*Context*/
) {
    if (g_hooksShuttingDown.load(std::memory_order_relaxed) || !NotificationData) {
        return;
    }
    bool relevant = NotificationReason == kLdrDllNotificationReasonLoaded;
    if (NotificationReason == kLdrDllNotificationReasonUnloaded) {
        for (int s = 0; s < SLOT_IAT_EXT_R1 && !relevant; ++s) {
            relevant = g_slots[s].hModule.load(std::memory_order_acquire) == NotificationData->Unloaded.DllBase;
        }
    }
    if (relevant) { // both reasons use the same data layout
        g_ldrRing.TryPushFromLoaderLock(
            NotificationReason,
            NotificationData->Loaded.DllBase,
            NotificationData->Loaded.SizeOfImage,
            NotificationData->Loaded.BaseDllName
        );
        HANDLE hEv = g_hLdrNotifyEvent;
        if (hEv != nullptr) {
            SetEvent(hEv);
        }
    }
}

// --- Windows ThreadPool Wait Callback (runs OUTSIDE OS Loader Lock!) ---

VOID CALLBACK OnLdrNotifyTpWaitCallback(
    PTP_CALLBACK_INSTANCE /*Instance*/,
    PVOID /*Context*/,
    PTP_WAIT Wait,
    TP_WAIT_RESULT /*WaitResult*/
) {
    if (g_hooksShuttingDown.load(std::memory_order_acquire)) {
        return;
    }
    DrainRingBufferInternal(true);
    if (!g_hooksShuttingDown.load(std::memory_order_acquire) && g_hLdrNotifyEvent != nullptr) {
        SetThreadpoolWait(Wait, g_hLdrNotifyEvent, nullptr);
        // Drain once more after re-arming to prevent any lost wakeup window
        DrainRingBufferInternal(true);
    }
}

// --- Post-Call Hook on kernelbase!LoadLibraryExW (closes async worker microsecond race!) ---

HMODULE WINAPI Hook_KernelBase_LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    const auto orig = reinterpret_cast<FnLoadLibraryExW>(g_origLoadLibraryExW.load(std::memory_order_acquire));
    if (!orig) {
        return nullptr;
    }
    // Nested call from a DllMain (or from our own code): the outer LoadLibraryExW inspects everything when it returns.
    if (g_hooksShuttingDown.load(std::memory_order_acquire) || g_tlsLoadLibHookDepth > 0) return orig(lpLibFileName, hFile, dwFlags);
    ScopedLoadLibDepthGuard depthGuard;
    g_loadsInFlight.fetch_add(1, std::memory_order_acq_rel);
    HMODULE hResult = orig(lpLibFileName, hFile, dwFlags);
    const DWORD savedLastError = GetLastError();
    DrainRingBufferInternal();
    constexpr DWORD kDataMappingFlags = LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE | LOAD_LIBRARY_AS_IMAGE_RESOURCE;
    if (hResult != nullptr && (dwFlags & kDataMappingFlags) == 0 && (reinterpret_cast<uintptr_t>(hResult) & 0xFFFF) == 0) {
        InspectSingleModuleHandle(hResult, nullptr);
    }
    g_loadsInFlight.fetch_sub(1, std::memory_order_acq_rel);
    DrainRingBufferInternal(); // the pool thread may have left an event to us after the drain above
    SetLastError(savedLastError);
    return hResult;
}

void InstallLoadLibraryExWPostHook() {
    HMODULE hKb = GetModuleHandleW(L"kernelbase.dll");
    const char* hostName = "kernelbase.dll";
    if (!hKb) {
        hKb = GetModuleHandleW(L"kernel32.dll");
        hostName = "kernel32.dll";
    }
    if (!hKb) return;

    uintptr_t base = 0;
    DWORD imageSize = 0;
    const IMAGE_NT_HEADERS* nt = nullptr;
    if (!ValidateModulePeHeaders(hKb, base, imageSize, nt)) return;

    FARPROC proc = GetProcAddress(hKb, "LoadLibraryExW");
    if (!proc) return;
    const uintptr_t targetAddr = reinterpret_cast<uintptr_t>(proc);

    std::lock_guard<std::mutex> lock(g_hookMtx);
    if (g_origLoadLibraryExW.load(std::memory_order_relaxed) != nullptr) return;

    const char* method = "none";
    if (TryInstallInlineOrHotpatchLocked(
            base,
            imageSize,
            targetAddr,
            32,
            reinterpret_cast<uintptr_t>(&Hook_KernelBase_LoadLibraryExW),
            g_origLoadLibraryExW,
            method)) {
        LogDebug(std::string("Installed post-call hook on ") + hostName + "!LoadLibraryExW (" + method + ")");
    } else {
        g_origLoadLibraryExW.store(nullptr, std::memory_order_release);
        LogDebug(std::string("WARNING: Could not inline-hook ") + hostName + "!LoadLibraryExW; relying on LdrRegisterDllNotification.");
    }
}

void RegisterLdrNotificationEngine() {
    g_ldrRing.Init();
    g_hLdrNotifyEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (g_hLdrNotifyEvent) {
        g_tpWait = CreateThreadpoolWait(&OnLdrNotifyTpWaitCallback, nullptr, nullptr);
        if (g_tpWait) {
            SetThreadpoolWait(g_tpWait, g_hLdrNotifyEvent, nullptr);
        }
    }

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return;
    auto pfnReg = reinterpret_cast<FnLdrRegisterDllNotification>(
        reinterpret_cast<void*>(GetProcAddress(hNtdll, "LdrRegisterDllNotification"))
    );
    g_pfnLdrUnregister = reinterpret_cast<FnLdrUnregisterDllNotification>(
        reinterpret_cast<void*>(GetProcAddress(hNtdll, "LdrUnregisterDllNotification"))
    );
    if (pfnReg) {
        PVOID cookie = nullptr;
        const LONG st = pfnReg(0, &OnLdrDllNotificationCallback, nullptr, &cookie);
        if (st == 0 && cookie != nullptr) {
            g_ldrCookie = cookie;
            LogDebug("Registered ntdll!LdrRegisterDllNotification (lock-free 128-slot ring buffer active).");
        }
    }
}

void InitSystemDirectoriesCache() {
    wchar_t winDir[MAX_PATH] = {0};
    const UINT wn = GetWindowsDirectoryW(winDir, MAX_PATH);
    if (wn > 0 && wn < MAX_PATH) {
        std::wstring w(winDir, wn);
        if (!w.empty() && w.back() != L'\\') w.push_back(L'\\');
        g_windowsDirLowerW = ToLowerW(w);
    }
    wchar_t sysDir[MAX_PATH] = {0};
    const UINT sn = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (sn > 0 && sn < MAX_PATH) {
        std::wstring s(sysDir, sn);
        if (!s.empty() && s.back() != L'\\') s.push_back(L'\\');
        g_system32DirLowerW = ToLowerW(s);
    }
}

} // namespace

void StartHookEngine(HMODULE /*hSelf*/) noexcept {
    try {
        g_hooksShuttingDown.store(false, std::memory_order_release);
        InitSystemDirectoriesCache();
        RegisterLdrNotificationEngine();
        InstallLoadLibraryExWPostHook();
    } catch (...) {}
}

void ScanLoadedModules() noexcept {
    try {
        ScanAllLoadedModulesPass();
        DrainRingBufferInternal();
    } catch (...) {}
}

void DrainPendingModuleNotifications() noexcept {
    try {
        DrainRingBufferInternal();
    } catch (...) {}
}

void MarkHookEngineExiting() noexcept { g_hooksShuttingDown.store(true, std::memory_order_release); }

void ShutdownHookEngineCleanly() noexcept {
    g_hooksShuttingDown.store(true, std::memory_order_release);

    if (g_ldrCookie && g_pfnLdrUnregister) {
        g_pfnLdrUnregister(g_ldrCookie);
        g_ldrCookie = nullptr;
    }

    if (g_tpWait) {
        SetThreadpoolWait(g_tpWait, nullptr, nullptr);
        WaitForThreadpoolWaitCallbacks(g_tpWait, TRUE);
        CloseThreadpoolWait(g_tpWait);
        g_tpWait = nullptr;
    }

    if (g_hLdrNotifyEvent) {
        CloseHandle(g_hLdrNotifyEvent);
        g_hLdrNotifyEvent = nullptr;
    }

    // Reverse applied patches in LIFO order (only reached on explicit FreeLibrary, never on process exit)
    std::lock_guard<std::mutex> lock(g_hookMtx);
    for (auto it = g_appliedPatches.rbegin(); it != g_appliedPatches.rend(); ++it) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(it->address), &mbi, sizeof(mbi)) != sizeof(mbi) ||
            mbi.State != MEM_COMMIT || !IsReadableProtect(mbi.Protect) || PatchBytes(*it) != it->written) {
            continue; // not ours any more
        }
        if (it->kind == PatchKind::Inline8Bytes) {
            DWORD oldProt = 0;
            if (VirtualProtect(reinterpret_cast<LPVOID>(it->address), 8, PAGE_EXECUTE_READWRITE, &oldProt)) {
                auto* p64 = reinterpret_cast<volatile LONGLONG*>(it->address);
                LONGLONG cur = 0;
                LONGLONG desired = 0;
                do {
                    cur = _InterlockedCompareExchange64(p64, 0, 0);
                    uint8_t restored[8];
                    std::memcpy(restored, &cur, 8);
                    std::memcpy(restored, &it->origU64, 5); // Restore only the 5 stolen bytes
                    std::memcpy(&desired, restored, 8);
                } while (_InterlockedCompareExchange64(p64, desired, cur) != cur);
                FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(it->address), 8);
                DWORD dummy = 0;
                VirtualProtect(reinterpret_cast<LPVOID>(it->address), 8, oldProt, &dummy);
            }
        } else if (it->kind == PatchKind::Hotpatch2Bytes) {
            DWORD oldProt = 0;
            if (VirtualProtect(reinterpret_cast<LPVOID>(it->address), 4, PAGE_EXECUTE_READWRITE, &oldProt)) {
                auto* p16 = reinterpret_cast<volatile SHORT*>(it->address);
                _InterlockedExchange16(p16, static_cast<SHORT>(it->origU16));
                FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(it->address), 2);
                DWORD dummy = 0;
                VirtualProtect(reinterpret_cast<LPVOID>(it->address), 4, oldProt, &dummy);
            }
        } else if (it->kind == PatchKind::EatRva4Bytes) {
            DWORD oldProt = 0;
            if (VirtualProtect(reinterpret_cast<LPVOID>(it->address), sizeof(DWORD), IsExecutableProtect(mbi.Protect) ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE, &oldProt)) {
                InterlockedExchange(
                    reinterpret_cast<volatile LONG*>(it->address),
                    static_cast<LONG>(it->origU32)
                );
                DWORD dummy = 0;
                VirtualProtect(reinterpret_cast<LPVOID>(it->address), sizeof(DWORD), oldProt, &dummy);
            }
        } else if (it->kind == PatchKind::IatPtr) {
            DWORD oldProt = 0;
            const DWORD wantProt = IsExecutableProtect(mbi.Protect) ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
            if (VirtualProtect(reinterpret_cast<LPVOID>(it->address), sizeof(uintptr_t), wantProt, &oldProt)) {
                InterlockedExchangePointer(
                    reinterpret_cast<PVOID*>(it->address),
                    reinterpret_cast<PVOID>(static_cast<uintptr_t>(it->origU64))
                );
                DWORD dummy = 0;
                VirtualProtect(reinterpret_cast<LPVOID>(it->address), sizeof(uintptr_t), oldProt, &dummy);
            }
        }
    }
    g_appliedPatches.clear();
    // Intentionally keep arena pages committed or free after unhook; safe now that trampolines are detached.
    for (const auto& a : g_arenas) {
        if (a.slabBase != 0) {
            VirtualFree(reinterpret_cast<LPVOID>(a.slabBase), 0, MEM_RELEASE);
        }
    }
    g_arenas.clear();
}

} // namespace ach_core
