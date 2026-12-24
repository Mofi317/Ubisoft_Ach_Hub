#pragma once
#include "ach_core_common.h"
#include <cstdint>
#include <string>

namespace ach_core {

// Initializes config, log paths, ProductId fallback chain, and persistence state.
// Safe to call multiple times; executes initialization once under persistence lock.
void InitPersistenceEngine(HMODULE hSelf) noexcept;

// Diagnostic logger (thread-safe, synchronous Win32 FILE_APPEND_DATA).
void LogDebug(const std::string& msg) noexcept;

// Captures authoritative runtime ProductId from UPLAY_Start, UPLAY_Startup, or UPC_Init.
void RecordRuntimeProductId(uint32_t productId, UbiGeneration gen, const char* sourceFn, const char* moduleName) noexcept;

// Saves an unlocked achievement before the original/crack stub is called. Waiting for the disk to confirm the
// save file happens on a background thread.
// Deduplicates per session so repeated calls or loader->core chains never double-write.
void RecordAchievementUnlockImmediate(
    uint32_t rawAchId,
    UbiGeneration gen,
    const char* sourceFn,
    const char* moduleName
) noexcept;

// Records Uplay Club Actions (UPLAY_WIN_SetActionsCompleted) in a separate action channel
// without mixing raw action strings into numeric achievement IDs, while honoring [ActionMap].
void RecordActionsCompletedImmediate(
    const char** actionIdsUtf8,
    uint32_t actionCount,
    const char* moduleName
) noexcept;

// Lifecycle marker (UPLAY_Init)
void RecordSessionInit(UbiGeneration gen, const char* sourceFn, const char* moduleName) noexcept;

// Diagnostic getters exported for automated verification & Game Doctor
uint32_t GetCapturedUnlockCount() noexcept;
uint32_t GetResolvedProductId() noexcept;

} // namespace ach_core
