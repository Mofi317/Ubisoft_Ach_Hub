"""Read-only Ubisoft achievement watcher adapters."""

from .ach_core_events import (
    ACH_CORE_ACTIONS_FILENAME,
    ACH_CORE_EVENTS_FILENAME,
    AchCoreEventRecord,
    AchCoreEventsAdapter,
    AchCoreJsonlTailer,
)
from .base import BaseAdapter
from .goldberg_r2 import GoldbergR2Adapter
from .lumaplay import (
    InMemoryRegistryBackend,
    LumaPlayAdapter,
    WinRegBackend,
    WinRegEventWatcher,
)
from .mini_uplay_r1 import MiniUplayR1Adapter
from .rune_uplay import RuneUplayAdapter
from .ubisoft_spool import UbisoftSpoolAdapter

__all__ = [
    "ACH_CORE_ACTIONS_FILENAME",
    "ACH_CORE_EVENTS_FILENAME",
    "AchCoreEventRecord",
    "AchCoreEventsAdapter",
    "AchCoreJsonlTailer",
    "BaseAdapter",
    "LumaPlayAdapter",
    "WinRegBackend",
    "WinRegEventWatcher",
    "InMemoryRegistryBackend",
    "MiniUplayR1Adapter",
    "GoldbergR2Adapter",
    "UbisoftSpoolAdapter",
    "RuneUplayAdapter",
]
