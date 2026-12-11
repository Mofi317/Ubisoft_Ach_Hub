"""Read-only Ubisoft achievement watcher adapters."""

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
