"""Persistent JSON configuration manager stored in hub_config.json."""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.atomic_io import atomic_write_json, quarantine_corrupt_file
from core.runtime_paths import RUNTIME_DIR as DEFAULT_RUNTIME_DIR

_LOGGER = logging.getLogger("ubisoft_ach_hub")

DEFAULT_UBISOFT_CACHE_PATH = Path(
    r"C:\Program Files (x86)\Ubisoft\Ubisoft Game Launcher\cache\achievements"
)


@dataclass
class RegisteredGameProfile:
    """Registered game entry monitored by Background Auto-Watch."""

    game_key: str
    exe_name: str
    game_dir: str
    adapter_name: str
    game_name: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RegisteredGameProfile":
        return cls(
            game_key=str(data.get("game_key", "")).strip(),
            exe_name=str(data.get("exe_name", "")).strip(),
            game_dir=str(data.get("game_dir", "")).strip(),
            adapter_name=str(data.get("adapter_name", "Mini_Uplay_API_Emu (R1)")).strip(),
            game_name=str(data.get("game_name", "")).strip(),
        )


@dataclass
class HubConfig:
    """Application settings persisted in hub_config.json."""

    steam_api_key: str = ""
    ubisoft_cache_path: str = ""
    mirror_goldberg: bool = True
    tray_autowatch_enabled: bool = False
    registered_games: List[RegisteredGameProfile] = field(default_factory=list)

    def effective_ubisoft_cache_path(self) -> Path:
        override = self.ubisoft_cache_path.strip()
        return Path(override) if override else DEFAULT_UBISOFT_CACHE_PATH

    def to_dict(self) -> Dict[str, Any]:
        return {
            "steam_api_key": self.steam_api_key,
            "ubisoft_cache_path": self.ubisoft_cache_path,
            "mirror_goldberg": bool(self.mirror_goldberg),
            "tray_autowatch_enabled": bool(self.tray_autowatch_enabled),
            "registered_games": [asdict(g) for g in self.registered_games],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "HubConfig":
        raw_games = data.get("registered_games", [])
        profiles: List[RegisteredGameProfile] = []
        if isinstance(raw_games, list):
            for entry in raw_games:
                if isinstance(entry, dict) and entry.get("game_key"):
                    profiles.append(RegisteredGameProfile.from_dict(entry))
        raw_mirror = data.get("mirror_goldberg", True)
        mirror_goldberg = raw_mirror if isinstance(raw_mirror, bool) else True
        return cls(
            steam_api_key=str(data.get("steam_api_key", "") or ""),
            ubisoft_cache_path=str(data.get("ubisoft_cache_path", "") or ""),
            mirror_goldberg=mirror_goldberg,
            tray_autowatch_enabled=bool(data.get("tray_autowatch_enabled", False)),
            registered_games=profiles,
        )


class ConfigManager:
    """Atomically loads and saves HubConfig in hub_config.json."""

    def __init__(self, config_path: Path) -> None:
        self.config_path = Path(config_path)

    def load(self) -> HubConfig:
        if not self.config_path.is_file():
            return HubConfig()
        try:
            raw = json.loads(self.config_path.read_text(encoding="utf-8-sig"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            backup = quarantine_corrupt_file(self.config_path, move=True)
            _LOGGER.warning(
                "Corrupt hub_config.json at '%s' (%s); quarantined to '%s' and loaded defaults.",
                self.config_path,
                exc,
                backup,
            )
            return HubConfig()
        except OSError as exc:
            _LOGGER.warning("Could not read hub_config.json at '%s': %s", self.config_path, exc)
            return HubConfig()

        if not isinstance(raw, dict):
            backup = quarantine_corrupt_file(self.config_path, move=True)
            _LOGGER.warning(
                "Invalid hub_config.json root type (%s) at '%s'; quarantined to '%s' and loaded defaults.",
                type(raw).__name__,
                self.config_path,
                backup,
            )
            return HubConfig()
        return HubConfig.from_dict(raw)

    def save(self, config: HubConfig) -> Path:
        return atomic_write_json(self.config_path, config.to_dict(), prefix=".hubcfg_")

    def register_game(self, profile: RegisteredGameProfile) -> HubConfig:
        """Register or update a game profile for Background Auto-Watch and persist."""
        if not profile.game_key or not profile.exe_name:
            raise ValueError("Registered game profile requires both 'game_key' and 'exe_name'.")
        cfg = self.load()
        updated = False
        for idx, existing in enumerate(cfg.registered_games):
            if existing.game_key.lower() == profile.game_key.lower():
                cfg.registered_games[idx] = profile
                updated = True
                break
        if not updated:
            cfg.registered_games.append(profile)
        self.save(cfg)
        return cfg

    def unregister_game(self, game_key: str) -> HubConfig:
        """Remove a registered game by game_key and persist."""
        cfg = self.load()
        target = game_key.strip().lower()
        cfg.registered_games = [
            g for g in cfg.registered_games if g.game_key.lower() != target
        ]
        self.save(cfg)
        return cfg
