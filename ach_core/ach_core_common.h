#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef PSAPI_VERSION
#define PSAPI_VERSION 2
#endif
#include <windows.h>
#include <psapi.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>

namespace ach_core {

#ifdef _WIN64
inline constexpr bool kIs64Bit = true;
inline constexpr const char* kArchName = "x64";
#else
inline constexpr bool kIs64Bit = false;
inline constexpr const char* kArchName = "x86";
#endif

// Uplay Generation Tag
enum class UbiGeneration : uint32_t {
    Unknown = 0,
    R1      = 1,
    R2      = 2
};

// Hook Module Slots (each slot maintains an independent CallableOriginal table so
// loader -> core calls never clobber trampolines or recurse infinitely).
enum ModuleSlot : int {
    SLOT_R1_UPLAY_LDR = 0, // uplay_r1_loader[64].dll
    SLOT_R1_CORE      = 1, // uplay_r1[64].dll / uplay_r1_64.dll
    SLOT_R2_UPLAY_LDR = 2, // uplay_r2_loader[64].dll
    SLOT_R2_UPC_LDR   = 3, // upc_r2_loader[64].dll
    SLOT_R2_UPLAY_COR = 4, // uplay_r2[64].dll / uplay_r2_64.dll
    SLOT_R2_UPC_COR   = 5, // upc_r2[64].dll / upc_r2_64.dll
    SLOT_R1_UPC_LDR   = 6, // upc_r1_loader[64].dll (can be loaded together with uplay_r1_loader)
    // The external slots must stay last: loops over the Ubisoft modules end at SLOT_IAT_EXT_R1.
    SLOT_IAT_EXT_R1   = 7, // Stage 3 IAT/DelayLoad fallback for external R1 detours (e.g., crack DLLs)
    SLOT_IAT_EXT_R2   = 8, // Stage 3 IAT/DelayLoad fallback for external R2 detours
    SLOT_COUNT        = 9
};

// Target functions across R1 & R2
enum HookFuncId : int {
    // R1
    FN_R1_ACH_EARN         = 0, // UPLAY_ACH_EarnAchievement
    FN_R1_ACH_WRITE        = 1, // UPLAY_ACH_Write
    FN_R1_WIN_SET_ACTIONS  = 2, // UPLAY_WIN_SetActionsCompleted
    FN_R1_START            = 3, // UPLAY_Start
    FN_R1_STARTUP          = 4, // UPLAY_Startup
    FN_R1_INIT             = 5, // UPLAY_Init
    // R2
    FN_R2_ACH_UNLOCK       = 6, // UPC_AchievementUnlock
    FN_R2_INIT             = 7, // UPC_Init
    FN_COUNT               = 8
};

// ABI function pointer typedefs (__cdecl on x86, Windows x64 ABI on x64)
using FnR1EarnAchievement     = int(__cdecl*)(uint32_t aAchievementId, void* aOverlapped);
using FnR1AchWrite            = int(__cdecl*)(uint32_t aAchievementId);
using FnR1SetActionsCompleted = int(__cdecl*)(const char** aActionIdsUtf8, uint32_t aActionIdsCount, void* aOverlapped);
using FnR1Start               = int(__cdecl*)(uint32_t aUplayId, uint32_t aFlags);
using FnR1Startup             = int(__cdecl*)(uint32_t aUplayId, uint32_t aGameVersion, const char* aLanguageCountryCodeUtf8);
using FnR1Init                = int(__cdecl*)(void);

using UPC_Callback            = void(__cdecl*)(int32_t inResult, void* inData);
using FnR2AchievementUnlock   = int32_t(__cdecl*)(void* inContext, uint32_t inId, UPC_Callback inOptCallback, void* inOptCallbackData);
using FnR2Init                = int32_t(__cdecl*)(uint32_t inVersion, int32_t inProductId);

// Per-thread RAII re-entrancy guard (prevents loader -> core double-firing & detour loops)
extern thread_local int g_tlsReentryDepth;

struct ScopedReentryGuard {
    ScopedReentryGuard() noexcept { ++g_tlsReentryDepth; }
    ~ScopedReentryGuard() noexcept { --g_tlsReentryDepth; }
    ScopedReentryGuard(const ScopedReentryGuard&) = delete;
    ScopedReentryGuard& operator=(const ScopedReentryGuard&) = delete;
};

// Manual NTDLL LdrRegisterDllNotification definitions (zero <winternl.h> fragility)
struct AchUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
};
using PCAchUnicodeString = const AchUnicodeString*;

inline constexpr ULONG kLdrDllNotificationReasonLoaded   = 1;
inline constexpr ULONG kLdrDllNotificationReasonUnloaded = 2;

struct LdrDllLoadedNotificationData {
    ULONG              Flags;
    PCAchUnicodeString FullDllName;
    PCAchUnicodeString BaseDllName;
    PVOID              DllBase;
    ULONG              SizeOfImage;
};
using LdrDllUnloadedNotificationData = LdrDllLoadedNotificationData;

union LdrDllNotificationData {
    LdrDllLoadedNotificationData   Loaded;
    LdrDllUnloadedNotificationData Unloaded;
};
using PCLdrDllNotificationData = const LdrDllNotificationData*;

using FnLdrDllNotification = VOID(CALLBACK*)(
    ULONG NotificationReason,
    PCLdrDllNotificationData NotificationData,
    PVOID Context
);

using FnLdrRegisterDllNotification = LONG(NTAPI*)(
    ULONG Flags,
    FnLdrDllNotification NotificationFunction,
    PVOID Context,
    PVOID* Cookie
);

using FnLdrUnregisterDllNotification = LONG(NTAPI*)(
    PVOID Cookie
);

// Lock-free bounded MPMC ring buffer for LdrDllNotification callback.
// Strictly zero heap allocations, zero mutexes, zero CRT string functions inside callback.
struct LdrNotifyEventItem {
    uint32_t reason;
    void*    dllBase;
    uint32_t sizeOfImage;
    wchar_t  baseName[64];
};

inline constexpr uint32_t kLdrRingCapacity = 128; // Must be power of 2
inline constexpr uint32_t kLdrRingMask     = kLdrRingCapacity - 1;

struct LdrRingSlot {
    std::atomic<uint32_t> seq;
    LdrNotifyEventItem    item;
};

class LockFreeLdrRing {
public:
    void Init() noexcept {
        for (uint32_t i = 0; i < kLdrRingCapacity; ++i) {
            slots_[i].seq.store(i, std::memory_order_relaxed);
            slots_[i].item.reason = 0;
            slots_[i].item.dllBase = nullptr;
            slots_[i].item.sizeOfImage = 0;
            slots_[i].item.baseName[0] = L'\0';
        }
        head_.store(0, std::memory_order_relaxed);
        tail_.store(0, std::memory_order_relaxed);
        overflow_.store(false, std::memory_order_relaxed);
    }

    // Lock-free, allocation-free producer safe under OS Loader Lock
    bool TryPushFromLoaderLock(
        ULONG reason,
        PVOID dllBase,
        ULONG sizeOfImage,
        PCAchUnicodeString baseDllName
    ) noexcept {
        uint32_t pos = head_.load(std::memory_order_relaxed);
        LdrRingSlot* slot = nullptr;
        for (;;) {
            slot = &slots_[pos & kLdrRingMask];
            const uint32_t seq = slot->seq.load(std::memory_order_acquire);
            const intptr_t diff = static_cast<intptr_t>(seq) - static_cast<intptr_t>(pos);
            if (diff == 0) {
                if (head_.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed)) {
                    break;
                }
            } else if (diff < 0) {
                // Ring full: flag overflow so consumer performs full dynamic EnumProcessModules scan
                overflow_.store(true, std::memory_order_release);
                return false;
            } else {
                pos = head_.load(std::memory_order_relaxed);
            }
        }

        slot->item.reason = static_cast<uint32_t>(reason);
        slot->item.dllBase = dllBase;
        slot->item.sizeOfImage = static_cast<uint32_t>(sizeOfImage);
        slot->item.baseName[0] = L'\0';
        if (baseDllName && baseDllName->Buffer && baseDllName->Length > 0) {
            size_t wcharCount = baseDllName->Length / sizeof(wchar_t);
            if (wcharCount >= 63) {
                wcharCount = 63;
            }
            for (size_t i = 0; i < wcharCount; ++i) {
                slot->item.baseName[i] = baseDllName->Buffer[i];
            }
            slot->item.baseName[wcharCount] = L'\0';
        }

        slot->seq.store(pos + 1, std::memory_order_release);
        return true;
    }

    bool TryPop(LdrNotifyEventItem& outItem) noexcept {
        uint32_t pos = tail_.load(std::memory_order_relaxed);
        LdrRingSlot* slot = nullptr;
        for (;;) {
            slot = &slots_[pos & kLdrRingMask];
            const uint32_t seq = slot->seq.load(std::memory_order_acquire);
            const intptr_t diff = static_cast<intptr_t>(seq) - static_cast<intptr_t>(pos + 1);
            if (diff == 0) {
                if (tail_.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed)) {
                    break;
                }
            } else if (diff < 0) {
                return false; // Empty
            } else {
                pos = tail_.load(std::memory_order_relaxed);
            }
        }

        outItem = slot->item;
        slot->seq.store(pos + kLdrRingCapacity, std::memory_order_release);
        return true;
    }

    bool ConsumeOverflowFlag() noexcept {
        return overflow_.exchange(false, std::memory_order_acq_rel);
    }

private:
    LdrRingSlot           slots_[kLdrRingCapacity]{};
    std::atomic<uint32_t> head_{0};
    std::atomic<uint32_t> tail_{0};
    std::atomic<bool>     overflow_{false};
};

// Self module identity
void InitSelfModuleIdentity(HMODULE hSelf) noexcept;
HMODULE GetSelfModule() noexcept;
bool IsAddressInSelfModule(const void* addr) noexcept;
void EnsureCoreBootstrapped() noexcept;

} // namespace ach_core
