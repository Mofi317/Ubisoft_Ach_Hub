#pragma once
#include "ach_core_common.h"

namespace ach_core {

// Starts dynamic module discovery (LdrRegisterDllNotification + lock-free ring buffer +
// Threadpool Wait + kernelbase!LoadLibraryExW post-call hook) and scans all currently
// loaded modules via dynamically resized EnumProcessModules.
void StartHookEngine(HMODULE hSelf) noexcept;

// Manually drains any pending notifications from the lock-free LdrDllNotification ring buffer.
void DrainPendingModuleNotifications() noexcept;

// Cleanly unhooks and unregisters notifications ONLY on explicit FreeLibrary (lpvReserved == nullptr).
// Must NEVER be called during process termination (lpvReserved != nullptr).
// Hooks the modules that are already loaded. Can wait for a DllMain that another thread is running.
void ScanLoadedModules() noexcept;

// Process exit: makes every hook pass straight through, because global objects are about to be destroyed.
void MarkHookEngineExiting() noexcept;

void ShutdownHookEngineCleanly() noexcept;

} // namespace ach_core
