"""Explicit user-triggered Windows Registry Read/Write helper for LumaPlay & Ubisoft Launcher.

Background watchers (`adapters/lumaplay.py`) remain strictly `winreg.KEY_READ | KEY_NOTIFY`.
This module provides explicit, on-demand Read/Write helpers (`winreg.KEY_READ | winreg.KEY_WRITE`)
invoked only on direct user action:
  - Read, set (`REG_DWORD`), delete, or reset `ACH_<N>` values under:
      HKCU\\SOFTWARE\\LumaPlay\\<account>\\<uplayId>\\Achievements
  - Verify or set `InstallDir` (`REG_SZ`) under:
      HKLM\\SOFTWARE\\WOW6432Node\\Ubisoft\\Launcher
"""

from __future__ import annotations

import ntpath
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Protocol, Tuple

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore[assignment]

LUMAPLAY_ROOT_PATH = r"SOFTWARE\LumaPlay"
DEFAULT_LUMAPLAY_ACCOUNT = "c91c91c9-1c91-c91c-91c9-1c91c91c91c9"
UBISOFT_LAUNCHER_KEY_WOW64 = r"SOFTWARE\WOW6432Node\Ubisoft\Launcher"
UBISOFT_LAUNCHER_KEY_NATIVE = r"SOFTWARE\Ubisoft\Launcher"

REG_SZ = 1
REG_DWORD = 4

_ACH_NUM_RE = re.compile(r"^(?:ACH_)?(\d+)$", re.IGNORECASE)
_STRICT_ACH_RE = re.compile(r"^ACH_(\d+)$")


@dataclass(frozen=True)
class RegistryOpResult:
    """Result of an explicit Registry write/delete/reset operation."""

    hive: str  # "HKCU" | "HKLM"
    key_path: str
    value_name: str
    action: str  # "set" | "delete" | "reset"
    value: Any = None
    affected_count: int = 1


class ReadWriteRegistryBackend(Protocol):
    """Protocol supporting both read and explicit user-triggered Registry writes."""

    def enum_subkeys(self, hive: str, path: str) -> List[str]:
        ...

    def enum_values(self, hive: str, path: str) -> List[Tuple[str, Any, int]]:
        ...

    def query_value(self, hive: str, path: str, name: str) -> Optional[Tuple[Any, int]]:
        ...

    def set_value(self, hive: str, path: str, name: str, value: Any, reg_type: int) -> None:
        ...

    def delete_value(self, hive: str, path: str, name: str) -> bool:
        ...


class WinRegReadWriteBackend:
    """Windows Registry backend using `winreg.KEY_READ` for reads and `KEY_READ | KEY_WRITE` for writes."""

    @staticmethod
    def _resolve_hive(hive: str) -> Any:
        if winreg is None:
            raise RuntimeError("winreg is only available on Windows.")
        h = hive.strip().upper()
        if h in ("HKCU", "HKEY_CURRENT_USER"):
            return winreg.HKEY_CURRENT_USER
        if h in ("HKLM", "HKEY_LOCAL_MACHINE"):
            return winreg.HKEY_LOCAL_MACHINE
        raise ValueError(f"Unsupported Registry hive: {hive!r}")

    def enum_subkeys(self, hive: str, path: str) -> List[str]:
        if winreg is None:
            return []
        root = self._resolve_hive(hive)
        try:
            with winreg.OpenKey(root, path, 0, winreg.KEY_READ) as key:
                out: List[str] = []
                idx = 0
                while True:
                    try:
                        out.append(winreg.EnumKey(key, idx))
                        idx += 1
                    except OSError:
                        break
                return out
        except OSError:
            return []

    def enum_values(self, hive: str, path: str) -> List[Tuple[str, Any, int]]:
        if winreg is None:
            return []
        root = self._resolve_hive(hive)
        try:
            with winreg.OpenKey(root, path, 0, winreg.KEY_READ) as key:
                out: List[Tuple[str, Any, int]] = []
                idx = 0
                while True:
                    try:
                        name, data, vtype = winreg.EnumValue(key, idx)
                        out.append((name, data, vtype))
                        idx += 1
                    except OSError:
                        break
                return out
        except OSError:
            return []

    def query_value(self, hive: str, path: str, name: str) -> Optional[Tuple[Any, int]]:
        if winreg is None:
            return None
        root = self._resolve_hive(hive)
        try:
            with winreg.OpenKey(root, path, 0, winreg.KEY_READ) as key:
                val, vtype = winreg.QueryValueEx(key, name)
                return val, vtype
        except OSError:
            return None

    def set_value(self, hive: str, path: str, name: str, value: Any, reg_type: int) -> None:
        if winreg is None:
            raise RuntimeError("winreg is only available on Windows.")
        root = self._resolve_hive(hive)
        access = winreg.KEY_READ | winreg.KEY_WRITE
        try:
            with winreg.CreateKeyEx(root, path, 0, access) as key:
                winreg.SetValueEx(key, name, 0, reg_type, value)
        except PermissionError as exc:
            raise PermissionError(
                f"Access denied writing {hive}\\{path}\\{name}. "
                "Administrator privileges may be required for HKLM keys."
            ) from exc

    def delete_value(self, hive: str, path: str, name: str) -> bool:
        if winreg is None:
            raise RuntimeError("winreg is only available on Windows.")
        root = self._resolve_hive(hive)
        access = winreg.KEY_READ | winreg.KEY_WRITE
        try:
            with winreg.OpenKey(root, path, 0, access) as key:
                winreg.DeleteValue(key, name)
                return True
        except FileNotFoundError:
            return False
        except OSError:
            return False


class InMemoryReadWriteRegistryBackend:
    """In-memory mock HKCU/HKLM Registry backend for isolated unit tests."""

    def __init__(self) -> None:
        self._keys: Dict[Tuple[str, str], Dict[str, Any]] = {}

    @staticmethod
    def _norm(hive: str, path: str) -> Tuple[str, str]:
        return hive.strip().upper(), path.strip("\\").lower()

    def _ensure_key(self, hive: str, path: str) -> Dict[str, Any]:
        h = hive.strip().upper()
        parts = [p for p in path.strip("\\").split("\\") if p]
        prefix = ""
        for part in parts:
            prefix = f"{prefix}\\{part}" if prefix else part
            k = (h, prefix.lower())
            if k not in self._keys:
                self._keys[k] = {"__orig__": prefix, "__vals__": {}}
        return self._keys[(h, path.strip("\\").lower())]

    def enum_subkeys(self, hive: str, path: str) -> List[str]:
        h, base = self._norm(hive, path)
        prefix = f"{base}\\" if base else ""
        out: List[str] = []
        seen = set()
        for (kh, kp), entry in self._keys.items():
            if kh != h or not kp.startswith(prefix) or kp == base:
                continue
            rest = kp[len(prefix) :]
            if "\\" not in rest and rest not in seen:
                seen.add(rest)
                out.append(entry["__orig__"].split("\\")[-1])
        return out

    def enum_values(self, hive: str, path: str) -> List[Tuple[str, Any, int]]:
        entry = self._keys.get(self._norm(hive, path))
        if not entry:
            return []
        return [(name, val, vtype) for name, (val, vtype) in entry["__vals__"].items()]

    def query_value(self, hive: str, path: str, name: str) -> Optional[Tuple[Any, int]]:
        entry = self._keys.get(self._norm(hive, path))
        if not entry:
            return None
        for vname, pair in entry["__vals__"].items():
            if vname.lower() == name.lower():
                return pair
        return None

    def set_value(self, hive: str, path: str, name: str, value: Any, reg_type: int) -> None:
        entry = self._ensure_key(hive, path)
        entry["__vals__"][name] = (value, reg_type)

    def delete_value(self, hive: str, path: str, name: str) -> bool:
        entry = self._keys.get(self._norm(hive, path))
        if not entry:
            return False
        for existing_name in list(entry["__vals__"].keys()):
            if existing_name.lower() == name.lower():
                del entry["__vals__"][existing_name]
                return True
        return False


def normalize_install_dir(install_dir: str) -> str:
    """Normalize and validate an absolute Windows InstallDir path using ntpath.normpath().

    - Rejects empty or relative paths (e.g. `.`, `.\\`, `..\\Ubisoft`, `Games\\AC4`) to
      prevent writing broken relative `InstallDir` values into HKLM.
    - Converts mixed forward/back slashes to Windows backslashes (`\\`).
    - Preserves trailing backslash for drive roots (e.g. `C:` / `C:/` / `C:\\` -> `C:\\`).
    """
    cleaned = str(install_dir or "").strip()
    if not cleaned:
        raise ValueError("install_dir must not be empty.")
    # Bare drive letter like "C:" -> "C:\\" so ntpath.normpath preserves drive root semantics
    if len(cleaned) == 2 and cleaned[0].isalpha() and cleaned[1] == ":":
        return f"{cleaned[0].upper()}:\\"
    norm = ntpath.normpath(cleaned)
    if len(norm) == 2 and norm[0].isalpha() and norm[1] == ":":
        return f"{norm[0].upper()}:\\"
    is_drive_abs = len(norm) >= 3 and norm[0].isalpha() and norm[1] == ":" and norm[2] == "\\"
    is_unc_abs = norm.startswith("\\\\") and len(norm) > 2
    if not (is_drive_abs or is_unc_abs):
        raise ValueError(
            f"install_dir must be an absolute Windows path (got relative path {install_dir!r})."
        )
    if is_drive_abs:
        norm = f"{norm[0].upper()}{norm[1:]}"
    return norm


def format_lumaplay_ach_name(achievement_id: Any) -> str:
    """Normalize an achievement ID (`45`, `'45'`, `'ACH_45'`) to `'ACH_45'`."""
    raw = str(achievement_id or "").strip()
    m = _ACH_NUM_RE.match(raw)
    if not m:
        raise ValueError(f"Invalid LumaPlay achievement ID: {achievement_id!r}")
    return f"ACH_{int(m.group(1))}"


class LumaPlayRegistryManager:
    """Explicit user-triggered Read/Write manager for LumaPlay & Ubisoft Launcher Registry keys."""

    def __init__(self, backend: Optional[ReadWriteRegistryBackend] = None) -> None:
        self.backend: ReadWriteRegistryBackend = backend if backend is not None else WinRegReadWriteBackend()

    def list_accounts(self) -> List[str]:
        return self.backend.enum_subkeys("HKCU", LUMAPLAY_ROOT_PATH)

    def resolve_account(self, preferred_account: Optional[str] = None) -> str:
        if preferred_account and preferred_account.strip():
            return preferred_account.strip()
        existing = self.list_accounts()
        return existing[0] if existing else DEFAULT_LUMAPLAY_ACCOUNT

    @staticmethod
    def achievements_key_path(account: str, uplay_id: str) -> str:
        acct = str(account).strip()
        uid = str(uplay_id).strip()
        if not acct or not uid:
            raise ValueError("Both account and uplay_id must be non-empty.")
        return f"{LUMAPLAY_ROOT_PATH}\\{acct}\\{uid}\\Achievements"

    def read_achievements(self, account: str, uplay_id: str) -> Dict[str, int]:
        key_path = self.achievements_key_path(account, uplay_id)
        out: Dict[str, int] = {}
        for name, val, _vtype in self.backend.enum_values("HKCU", key_path):
            if _STRICT_ACH_RE.match(name.strip()):
                try:
                    out[name] = int(val)
                except (TypeError, ValueError):
                    pass
        return out

    def set_achievement_dword(
        self,
        account: str,
        uplay_id: str,
        achievement_id: Any,
        value: int = 1,
    ) -> RegistryOpResult:
        """Write `ACH_<N>` as `REG_DWORD` (0 or 1) under HKCU\\SOFTWARE\\LumaPlay\\<acct>\\<uid>\\Achievements."""
        ach_name = format_lumaplay_ach_name(achievement_id)
        dword_val = 1 if int(value) != 0 else 0
        key_path = self.achievements_key_path(account, uplay_id)
        self.backend.set_value("HKCU", key_path, ach_name, dword_val, REG_DWORD)
        return RegistryOpResult(
            hive="HKCU",
            key_path=key_path,
            value_name=ach_name,
            action="set",
            value=dword_val,
            affected_count=1,
        )

    def delete_achievement_value(
        self,
        account: str,
        uplay_id: str,
        achievement_id: Any,
    ) -> RegistryOpResult:
        """Delete a single `ACH_<N>` value from the LumaPlay Achievements key."""
        ach_name = format_lumaplay_ach_name(achievement_id)
        key_path = self.achievements_key_path(account, uplay_id)
        deleted = self.backend.delete_value("HKCU", key_path, ach_name)
        return RegistryOpResult(
            hive="HKCU",
            key_path=key_path,
            value_name=ach_name,
            action="delete",
            value=None,
            affected_count=1 if deleted else 0,
        )

    def reset_game_achievements(
        self,
        account: str,
        uplay_id: str,
        *,
        delete_values: bool = False,
    ) -> RegistryOpResult:
        """Reset all `ACH_<N>` DWORDs for a game to 0 (or delete them if `delete_values=True`)."""
        key_path = self.achievements_key_path(account, uplay_id)
        existing = self.read_achievements(account, uplay_id)
        affected = 0
        for name in sorted(existing.keys()):
            if delete_values:
                if self.backend.delete_value("HKCU", key_path, name):
                    affected += 1
            else:
                self.backend.set_value("HKCU", key_path, name, 0, REG_DWORD)
                affected += 1
        return RegistryOpResult(
            hive="HKCU",
            key_path=key_path,
            value_name="ACH_*",
            action="reset",
            value=None if delete_values else 0,
            affected_count=affected,
        )

    def get_ubisoft_launcher_install_dir(self) -> Optional[str]:
        """Read `InstallDir` under HKLM\\SOFTWARE\\WOW6432Node\\Ubisoft\\Launcher (with native fallback)."""
        for path in (UBISOFT_LAUNCHER_KEY_WOW64, UBISOFT_LAUNCHER_KEY_NATIVE):
            res = self.backend.query_value("HKLM", path, "InstallDir")
            if res is not None:
                val, _vtype = res
                if isinstance(val, str) and val.strip():
                    return val.strip()
        return None

    def set_ubisoft_launcher_install_dir(self, install_dir: str) -> RegistryOpResult:
        """Explicitly set normalized `InstallDir` (`REG_SZ`) under HKLM\\SOFTWARE\\WOW6432Node\\Ubisoft\\Launcher."""
        normalized = normalize_install_dir(install_dir)
        self.backend.set_value("HKLM", UBISOFT_LAUNCHER_KEY_WOW64, "InstallDir", normalized, REG_SZ)
        return RegistryOpResult(
            hive="HKLM",
            key_path=UBISOFT_LAUNCHER_KEY_WOW64,
            value_name="InstallDir",
            action="set",
            value=normalized,
            affected_count=1,
        )
