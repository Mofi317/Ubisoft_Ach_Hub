"""Strictly read-only Ubisoft Connect cache archive & configurations parser.

Security & data-integrity guarantees:
- Strictly read-only on disk and Windows Registry (winreg.KEY_READ only).
- Never extracts ZIP files to disk (never calls zipfile.extractall()); reads
  required localization and icon entries strictly in memory with bounded byte caps.
- Rejects Zip-Slip path traversal entries, absolute/drive-prefixed paths, NUL bytes,
  and symbolic-link archive members.
- Decodes Ubisoft's binary-framed `configurations` file strictly as UTF-8.
- Preserves raw leading-zero achievement IDs and flags collisions instead of
  silently merging distinct achievement IDs.
"""

from __future__ import annotations

import math
import os
import re
import stat
import struct
import sys
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]


# Bounded in-memory ZIP read limits to guard against zip bombs / untrusted archives.
MAX_ZIP_ENTRY_BYTES = 16 * 1024 * 1024  # 16 MiB per entry
MAX_ZIP_TOTAL_BYTES = 64 * 1024 * 1024  # 64 MiB total uncompressed across one archive
MAX_ZIP_ENTRIES = 4096

# Ubisoft locale file prefixes (en-US_loc.txt -> english) aligned with Steam API language names.
UBISOFT_LOCALE_MAP: Dict[str, str] = {
    "en-us": "english",
    "en-gb": "english",
    "ar-sa": "arabic",
    "bg-bg": "bulgarian",
    "zh-cn": "schinese",
    "zh-sg": "schinese",
    "zh-tw": "tchinese",
    "cs-cz": "czech",
    "da-dk": "danish",
    "nl-nl": "dutch",
    "fi-fi": "finnish",
    "fr-fr": "french",
    "de-de": "german",
    "el-gr": "greek",
    "hu-hu": "hungarian",
    "id-id": "indonesian",
    "it-it": "italian",
    "ja-jp": "japanese",
    "ko-kr": "koreana",
    "ko-ko": "koreana",
    "ko": "koreana",
    "nb-no": "norwegian",
    "no-no": "norwegian",
    "pl-pl": "polish",
    "pt-pt": "portuguese",
    "pt-br": "brazilian",
    "ro-ro": "romanian",
    "ru-ru": "russian",
    "sk-sk": "slovak",
    "es-es": "spanish",
    "es-mx": "latam",
    "es-419": "latam",
    "sv-se": "swedish",
    "th-th": "thai",
    "tr-tr": "turkish",
    "uk-ua": "ukrainian",
    "vi-vn": "vietnamese",
}

LAUNCHER_TITLE_BLOCKLIST = frozenset(
    {
        "steam",
        "uplay",
        "ubisoft",
        "ubisoft connect",
        "epic",
        "epic games",
        "epic games launcher",
        "ea",
        "ea app",
        "ea desktop",
        "origin",
        "rockstar",
        "rockstar games",
        "rockstar games launcher",
        "rockstar launcher",
        "social club",
        "gog",
        "galaxy",
    }
)

PLACEHOLDER_TITLES = frozenset({"name", "gamename", "title", "displayname", "null", "none"})

_UBISOFT_REG_LAUNCHER_PATHS = (
    r"Software\WOW6432Node\Ubisoft\Launcher",
    r"Software\Ubisoft\Launcher",
)
_UBISOFT_REG_INSTALLS_PATHS = (
    r"Software\WOW6432Node\Ubisoft\Launcher\Installs",
    r"Software\Ubisoft\Launcher\Installs",
)

_LOC_ENTRY_RE = re.compile(r"^([a-z]{2}(?:-[a-z]{2,4})?)_loc\.txt$", re.IGNORECASE)
_PNG_ENTRY_RE = re.compile(r"^(\d+)\.png$", re.IGNORECASE)
_DIGITS_ONLY_RE = re.compile(r"^\d+$")
_SPEC_PREFIX_RE = re.compile(r"^\d+_(.+)$")
_LOC_SLOT_RE = re.compile(r"^l\d+$", re.IGNORECASE)
_TRADEMARK_RE = re.compile(r"[™®©]")
_DRIVE_LETTER_RE = re.compile(r"^[A-Za-z]:")

_CONFIG_BLOCK_RE = re.compile(
    r"version:\s*[^\r\n]+\r?\nroot:\s*[\s\S]*?(?=(?:version:\s*[^\r\n]+\r?\nroot:)|$)"
)
_FIELD_ACHIEVEMENTS_RE = re.compile(r"^\s*achievements:\s*([^\r\n]+)", re.MULTILINE)
_FIELD_GAME_ID_RE = re.compile(r"^\s*game_identifier:\s*([^\r\n]+)", re.MULTILINE)
_FIELD_DISPLAY_NAME_RE = re.compile(r"^\s*display_name:\s*([^\r\n]+)", re.MULTILINE)
_FIELD_ROOT_NAME_RE = re.compile(r"root:\s*[\s\S]*?\n\s+name:\s*([^\r\n]+)", re.MULTILINE)
_FIELD_SORT_STRING_RE = re.compile(r"^\s*sort_string:\s*([^\r\n]+)", re.MULTILINE)
_FIELD_THIRD_PARTY_RE = re.compile(r"^\s*third_party_platform:\s*\r?\n\s*name:\s*([^\r\n]+)", re.MULTILINE)
_FIELD_BG_IMAGE_RE = re.compile(r"^\s*background_image:\s*([^\r\n]+)", re.MULTILINE)
_FIELD_LOGO_IMAGE_RE = re.compile(r"^\s*logo_image:\s*([^\r\n]+)", re.MULTILINE)
_FIELD_ICON_IMAGE_RE = re.compile(r"^\s*icon_image:\s*([^\r\n]+)", re.MULTILINE)
_FIELD_SPACE_ID_RE = re.compile(r"^[ \t]*space_id:[ \t]*([^\r\n]+)", re.MULTILINE)
_FIELD_UPLAY_ID_RE = re.compile(
    r"^[ \t]*(?:uplay_id|product_id|app_id|install_id):[ \t]*(\d+)[ \t]*$",
    re.MULTILINE,
)
_FIELD_EXECUTABLE_RE = re.compile(
    r"^[ \t]*(?:-[ \t]*)?(?:relative|path|exe|executable):[ \t]*([^\r\n]+?\.exe['\"]?)[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)

_HEX32_ASCII_RE = re.compile(rb"^[0-9a-fA-F]{32}$")
_UUID_TEXT_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_LEADING_UPLAY_PREFIX_RE = re.compile(r"^(\d+)_.+$")

UBISOFT_CONFIG_VDAT_ENCRYPTED = "UBISOFT_CONFIG_VDAT_ENCRYPTED"


class UbisoftArchiveError(ValueError):
    """Raised when an untrusted Ubisoft achievement archive is corrupt or unsafe."""


@dataclass(frozen=True)
class LocalizedAchievementEntry:
    """Single localized achievement entry preserving exact raw ID and canonical numeric ID."""

    raw_id: str
    canonical_id: str
    display_name: str
    description: str


@dataclass(frozen=True)
class UbisoftConfigBlock:
    """Parsed (or merged) metadata block from Ubisoft Connect's `configurations` file."""

    achievements_spec: str
    normalized_achievements_spec: str
    game_identifier: str = ""
    display_name: str = ""
    root_name: str = ""
    sort_string: str = ""
    third_party_platform: str = ""
    background_image: str = ""
    logo_image: str = ""
    icon_image: str = ""
    storefronts: Tuple[str, ...] = ()
    title: str = ""
    uplay_id: str = ""
    space_id: str = ""
    executables: Tuple[str, ...] = ()


@dataclass(frozen=True)
class UbisoftConfigurationsStatus:
    """Read-only inspection status for Ubisoft Connect `configurations` / `configurations.vdat`."""

    path: Optional[Path]
    format: str  # "legacy" | "vdat_encrypted" | "missing" | "unreadable"
    diagnostic_code: Optional[str]
    blocks: Tuple[UbisoftConfigBlock, ...] = ()
    message: str = ""


@dataclass(frozen=True)
class UbisoftArchiveData:
    """In-memory representation of a Ubisoft Connect achievement ZIP archive."""

    archive_path: Path
    ids: Tuple[str, ...]
    localizations: Dict[str, Dict[str, LocalizedAchievementEntry]]
    icon_bytes: Dict[str, bytes]
    collisions: Tuple[str, ...] = ()
    rejected_entries: Tuple[str, ...] = ()

    def pick_text(self, ach_id: str, field_name: str, language: str = "english") -> str:
        """Pick display_name or description for ach_id (preferred language -> english -> any)."""
        if field_name not in ("display_name", "description"):
            raise ValueError(f"Unsupported localization field: {field_name}")
        target = str(ach_id)
        for lang_key in (language.lower(), "english"):
            loc_map = self.localizations.get(lang_key)
            if loc_map and target in loc_map:
                val = getattr(loc_map[target], field_name, "")
                if val:
                    return val
        for loc_map in self.localizations.values():
            entry = loc_map.get(target)
            if entry:
                val = getattr(entry, field_name, "")
                if val:
                    return val
        return ""


@dataclass(frozen=True)
class InstalledUbisoftProduct:
    """Installed Ubisoft Connect product resolved read-only from Registry."""

    uplay_id: str
    install_dir: Path
    exists_on_disk: bool


# --- Read-only Registry helpers (injectable for synthetic tests) ---


class _DefaultWinRegReader:
    """Strictly read-only Windows Registry reader (winreg.KEY_READ only)."""

    def get_value(self, hive: str, subkey: str, value_name: str) -> Optional[str]:
        if winreg is None or sys.platform != "win32":
            return None
        root = winreg.HKEY_LOCAL_MACHINE if hive.upper() == "HKLM" else winreg.HKEY_CURRENT_USER
        try:
            with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
                val, val_type = winreg.QueryValueEx(key, value_name)
                if val_type in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) and isinstance(val, str):
                    return os.path.expandvars(val).strip()
        except OSError:
            return None
        return None

    def enum_subkeys(self, hive: str, subkey: str) -> List[str]:
        if winreg is None or sys.platform != "win32":
            return []
        root = winreg.HKEY_LOCAL_MACHINE if hive.upper() == "HKLM" else winreg.HKEY_CURRENT_USER
        out: List[str] = []
        try:
            with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
                idx = 0
                while True:
                    try:
                        out.append(winreg.EnumKey(key, idx))
                        idx += 1
                    except OSError:
                        break
        except OSError:
            return []
        return out


def _is_safe_dir_string(raw: Any) -> Optional[Path]:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().strip('"').strip("'")
    if not cleaned or "\x00" in cleaned:
        return None
    try:
        return Path(cleaned)
    except (TypeError, ValueError):
        return None


def find_ubisoft_launcher_dirs(
    registry_reader: Any = None,
    env: Optional[Mapping[str, str]] = None,
) -> List[Path]:
    """Locate Ubisoft Connect launcher directories (Registry InstallDir first, then fallbacks)."""
    reader = registry_reader or _DefaultWinRegReader()
    environ = env if env is not None else os.environ

    dirs: List[Path] = []
    seen_lower: set[str] = set()

    def _add(candidate: Optional[Path]) -> None:
        if candidate is None:
            return
        norm = os.path.normpath(str(candidate))
        key = norm.lower()
        if key not in seen_lower:
            seen_lower.add(key)
            dirs.append(Path(norm))

    for hive in ("HKLM", "HKCU"):
        for reg_path in _UBISOFT_REG_LAUNCHER_PATHS:
            raw_val = reader.get_value(hive, reg_path, "InstallDir")
            _add(_is_safe_dir_string(raw_val))

    program_data = environ.get("PROGRAMDATA", "")
    if program_data:
        _add(Path(program_data) / "Ubisoft" / "Ubisoft Game Launcher")

    for pf_var in ("ProgramFiles(x86)", "PROGRAMFILES(X86)", "ProgramFiles", "PROGRAMFILES"):
        pf_val = environ.get(pf_var, "")
        if pf_val:
            _add(Path(pf_val) / "Ubisoft" / "Ubisoft Game Launcher")

    return dirs


def find_ubisoft_achievements_cache_dirs(
    registry_reader: Any = None,
    env: Optional[Mapping[str, str]] = None,
    extra_dirs: Optional[Iterable[Path]] = None,
) -> List[Path]:
    """Return candidate `<LauncherDir>/cache/achievements` directories in priority order."""
    roots: List[Path] = []
    seen_lower: set[str] = set()

    def _add(path_obj: Path) -> None:
        norm = os.path.normpath(str(path_obj))
        key = norm.lower()
        if key not in seen_lower:
            seen_lower.add(key)
            roots.append(Path(norm))

    if extra_dirs:
        for extra in extra_dirs:
            _add(Path(extra))

    for launcher_dir in find_ubisoft_launcher_dirs(registry_reader=registry_reader, env=env):
        _add(launcher_dir / "cache" / "achievements")

    return roots


def find_ubisoft_configurations_paths(
    launcher_dirs: Optional[Sequence[Path]] = None,
    registry_reader: Any = None,
    env: Optional[Mapping[str, str]] = None,
    *,
    include_vdat: bool = True,
) -> List[Path]:
    """Return candidate `configurations` and `configurations.vdat` paths in priority order.

    Readable legacy `configurations` paths (`%LOCALAPPDATA%` -> `<LauncherDir>`) are prioritized
    ahead of encrypted `configurations.vdat` paths (`%LOCALAPPDATA%` -> `<LauncherDir>`), keeping
    existing index ordering backward-compatible.
    """
    environ = env if env is not None else os.environ
    candidates: List[Path] = []
    seen_lower: set[str] = set()

    def _add(p: Path) -> None:
        norm = os.path.normpath(str(p))
        key = norm.lower()
        if key not in seen_lower:
            seen_lower.add(key)
            candidates.append(Path(norm))

    local_appdata = environ.get("LOCALAPPDATA", "")
    dirs = (
        list(launcher_dirs)
        if launcher_dirs is not None
        else find_ubisoft_launcher_dirs(registry_reader=registry_reader, env=environ)
    )

    filenames: Sequence[str] = ("configurations", "configurations.vdat") if include_vdat else ("configurations",)
    for filename in filenames:
        if local_appdata:
            _add(Path(local_appdata) / "Ubisoft Game Launcher" / "cache" / "configuration" / filename)
        for launcher_dir in dirs:
            _add(Path(launcher_dir) / "cache" / "configuration" / filename)

    return candidates


def get_installed_ubisoft_products(
    registry_reader: Any = None,
    verify_exists: bool = True,
) -> List[InstalledUbisoftProduct]:
    """Enumerate installed Ubisoft products from Registry Installs subkeys (read-only).

    When `verify_exists=True`, stale Registry entries whose `InstallDir` no longer
    exists on disk are excluded.
    """
    reader = registry_reader or _DefaultWinRegReader()
    results: List[InstalledUbisoftProduct] = []
    seen_ids: set[str] = set()

    for hive in ("HKLM", "HKCU"):
        for base_key in _UBISOFT_REG_INSTALLS_PATHS:
            for sub in reader.enum_subkeys(hive, base_key):
                uid = str(sub).strip()
                if not uid or not _DIGITS_ONLY_RE.match(uid) or uid in seen_ids:
                    continue
                raw_dir = reader.get_value(hive, f"{base_key}\\{uid}", "InstallDir")
                install_path = _is_safe_dir_string(raw_dir)
                if install_path is None:
                    continue
                exists = install_path.is_dir()
                if verify_exists and not exists:
                    continue
                seen_ids.add(uid)
                results.append(
                    InstalledUbisoftProduct(
                        uplay_id=uid,
                        install_dir=install_path,
                        exists_on_disk=exists,
                    )
                )

    return results


# --- Ubisoft Connect `configurations` parser (UTF-8, storefront-aware) ---


def normalize_quoted_text(value: str) -> str:
    """Strip surrounding single/double quotes and whitespace from a configurations field."""
    cleaned = str(value or "").strip()
    cleaned = cleaned.strip("\"'").strip()
    return cleaned


def normalize_achievements_spec(value: str) -> str:
    """Normalize an achievements archive spec (stripping path, `.zip`, and leading `<uplayId>_`)."""
    raw = str(value or "").strip().strip('"').replace("\\", "/")
    if not raw:
        return ""
    base = raw.rsplit("/", 1)[-1].lower()
    if base.endswith(".zip"):
        base = base[:-4]
    m = _SPEC_PREFIX_RE.match(base)
    return m.group(1) if m else base


def is_launcher_title(value: str) -> bool:
    """Return True if a title is empty or merely a storefront/launcher name."""
    cleaned = _TRADEMARK_RE.sub("", str(value or "").strip().lower()).strip()
    return not cleaned or cleaned in LAUNCHER_TITLE_BLOCKLIST


def is_placeholder_title(value: str) -> bool:
    """Return True if a title is an unresolved localization slot or placeholder token."""
    cleaned = str(value or "").strip()
    if not cleaned:
        return True
    if _LOC_SLOT_RE.match(cleaned):
        return True
    if cleaned.lower() in PLACEHOLDER_TITLES:
        return True
    # SCREAMING_SNAKE placeholder (e.g. RELATED_GAMENAME_116); keeps all-caps real titles like "UNO".
    if "_" in cleaned and cleaned == cleaned.upper() and not any(ch.islower() for ch in cleaned):
        return True
    return False


def clean_ubisoft_title(value: str) -> str:
    """Return a clean human-readable title, or '' if launcher/placeholder."""
    if is_launcher_title(value) or is_placeholder_title(value):
        return ""
    return str(value or "").strip()


def merge_config_blocks(blocks: Sequence[UbisoftConfigBlock]) -> Optional[UbisoftConfigBlock]:
    """Merge multiple configuration blocks sharing one achievements spec across storefronts."""
    items = [b for b in blocks if b is not None]
    if not items:
        return None

    def _first_usable(attr: str) -> str:
        for blk in items:
            val = clean_ubisoft_title(getattr(blk, attr, ""))
            if val:
                return val
        return ""

    def _first_raw(attr: str) -> str:
        for blk in items:
            val = str(getattr(blk, attr, "") or "").strip()
            if val:
                return val
        return ""

    storefronts_list: List[str] = []
    seen_sf: set[str] = set()
    for blk in items:
        for candidate in (blk.root_name, blk.third_party_platform, *blk.storefronts):
            norm = _TRADEMARK_RE.sub("", str(candidate or "").strip().lower()).strip()
            if norm in LAUNCHER_TITLE_BLOCKLIST and norm not in seen_sf:
                seen_sf.add(norm)
                storefronts_list.append(norm)

    game_identifier = _first_usable("game_identifier")
    display_name = _first_usable("display_name")
    root_name = _first_usable("root_name")
    title = game_identifier or display_name or root_name

    exe_list: List[str] = []
    seen_exes: set[str] = set()
    for blk in items:
        for exe_item in blk.executables:
            cleaned_exe = str(exe_item or "").strip()
            low_exe = cleaned_exe.lower()
            if cleaned_exe and low_exe not in seen_exes:
                seen_exes.add(low_exe)
                exe_list.append(cleaned_exe)

    return UbisoftConfigBlock(
        achievements_spec=items[0].achievements_spec,
        normalized_achievements_spec=items[0].normalized_achievements_spec,
        game_identifier=game_identifier,
        display_name=display_name,
        root_name=root_name,
        sort_string=_first_usable("sort_string"),
        third_party_platform=_first_raw("third_party_platform"),
        background_image=_first_raw("background_image"),
        logo_image=_first_raw("logo_image"),
        icon_image=_first_raw("icon_image"),
        storefronts=tuple(storefronts_list),
        title=title,
        uplay_id=_first_raw("uplay_id"),
        space_id=_first_raw("space_id"),
        executables=tuple(exe_list),
    )


def _read_protobuf_varint(buf: bytes, pos: int, limit: int) -> Optional[Tuple[int, int]]:
    """Decode a base-128 Protobuf varint from `buf[pos:limit]`, returning `(value, next_pos)`."""
    result = 0
    shift = 0
    cur = pos
    while cur < limit and shift <= 63:
        byte = buf[cur]
        cur += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, cur
        shift += 7
    return None


def _iter_protobuf_fields(
    buf: bytes,
    start: int = 0,
    end: Optional[int] = None,
    max_fields: int = 16384,
) -> Optional[List[Tuple[int, int, Any]]]:
    """Strictly decode a complete Protobuf wire message into `(field_num, wire_type, value)` tuples."""
    limit = len(buf) if end is None else min(end, len(buf))
    if start < 0 or start >= limit:
        return None

    fields: List[Tuple[int, int, Any]] = []
    pos = start
    while pos < limit:
        if len(fields) >= max_fields:
            return None
        tag_res = _read_protobuf_varint(buf, pos, limit)
        if tag_res is None:
            return None
        tag, pos = tag_res
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num <= 0:
            return None

        if wire_type == 0:
            val_res = _read_protobuf_varint(buf, pos, limit)
            if val_res is None:
                return None
            val, pos = val_res
            fields.append((field_num, wire_type, val))
        elif wire_type == 1:
            if pos + 8 > limit:
                return None
            fields.append((field_num, wire_type, buf[pos : pos + 8]))
            pos += 8
        elif wire_type == 2:
            len_res = _read_protobuf_varint(buf, pos, limit)
            if len_res is None:
                return None
            length, pos = len_res
            if length < 0 or pos + length > limit:
                return None
            fields.append((field_num, wire_type, buf[pos : pos + length]))
            pos += length
        elif wire_type == 5:
            if pos + 4 > limit:
                return None
            fields.append((field_num, wire_type, buf[pos : pos + 4]))
            pos += 4
        else:
            return None

    return fields if fields else None


def _shannon_entropy(sample: bytes) -> float:
    if not sample:
        return 0.0
    total = len(sample)
    counts = [0] * 256
    for b in sample:
        counts[b] += 1
    entropy = 0.0
    for count in counts:
        if count:
            p = count / total
            entropy -= p * math.log2(p)
    return entropy


def _is_high_entropy_ciphertext(payload: bytes) -> bool:
    """Return True if `payload` looks like AEAD ciphertext rather than plaintext YAML/padding."""
    if len(payload) < 16:
        return False
    sample = payload[:65536]
    if b"version:" in sample and b"root:" in sample:
        return False

    printable = sum(1 for b in sample if 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D))
    if (printable / len(sample)) >= 0.85:
        return False

    max_possible = min(8.0, math.log2(len(sample)))
    min_required = min(5.5, 0.75 * max_possible)
    return _shannon_entropy(sample) >= min_required


def _collect_length_delimited_nodes(
    fields: Sequence[Tuple[int, int, Any]],
    *,
    max_depth: int = 4,
    max_nested_submessage_bytes: int = 8192,
) -> List[Tuple[bytes, Tuple[int, ...]]]:
    """Collect `(blob, ancestor_indices)` for `wire_type == 2` payloads up to `max_depth`.

    At `depth == 0`, outer container fields of any size are recursed into; at `depth >= 1`,
    only submessages with `len <= max_nested_submessage_bytes` (excluding 12/16-byte IV/tag
    and 32-char hex key IDs) are parsed so large ciphertext blobs are not scanned as submessages.
    """
    nodes: List[Tuple[bytes, Tuple[int, ...]]] = []

    def _walk(
        cur_fields: Sequence[Tuple[int, int, Any]],
        depth: int,
        ancestors: Tuple[int, ...],
    ) -> None:
        for _fnum, wtype, val in cur_fields:
            if wtype != 2 or not isinstance(val, bytes):
                continue
            my_idx = len(nodes)
            nodes.append((val, ancestors))
            if depth >= max_depth:
                continue
            if len(val) in (12, 16) or len(val) < 14 or _HEX32_ASCII_RE.match(val):
                continue
            if depth >= 1 and len(val) > max_nested_submessage_bytes:
                continue
            nested = _iter_protobuf_fields(val)
            if nested:
                _walk(nested, depth + 1, (*ancestors, my_idx))

    _walk(fields, 0, ())
    return nodes


def _find_aead_triple(
    nodes: Sequence[Tuple[bytes, Tuple[int, ...]]],
) -> Optional[Tuple[int, int, int]]:
    """Locate distinct `(key_idx, iv_idx, tag_idx)` nodes for a 32-char hex key ID, 12B IV, and 16B tag."""
    key_idx: Optional[int] = None
    iv_idx: Optional[int] = None
    tag_idx: Optional[int] = None

    for idx, (blob, _ancestors) in enumerate(nodes):
        if key_idx is None and len(blob) == 32 and _HEX32_ASCII_RE.match(blob):
            key_idx = idx
        elif iv_idx is None and len(blob) == 12:
            iv_idx = idx
        elif tag_idx is None and len(blob) == 16:
            tag_idx = idx

    if key_idx is None or iv_idx is None or tag_idx is None:
        return None
    return key_idx, iv_idx, tag_idx


def _has_separate_ciphertext_node(
    nodes: Sequence[Tuple[bytes, Tuple[int, ...]]],
    triple: Tuple[int, int, int],
) -> bool:
    """Return True if `nodes` contains a high-entropy ciphertext blob distinct from the AEAD header tree."""
    key_idx, iv_idx, tag_idx = triple
    excluded = {
        key_idx,
        iv_idx,
        tag_idx,
        *nodes[key_idx][1],
        *nodes[iv_idx][1],
        *nodes[tag_idx][1],
    }
    for idx, (blob, _ancestors) in enumerate(nodes):
        if idx not in excluded and _is_high_entropy_ciphertext(blob):
            return True
    return False


def is_encrypted_vdat_bytes(raw_bytes: bytes) -> bool:
    """Return True if `raw_bytes` matches Ubisoft Connect's encrypted `configurations.vdat` AEAD container.

    Supports both:
    - Layout A (real Ubisoft Connect `.vdat` Protobuf container at offset 0): outer Protobuf
      message wrapping nested AEAD header/params (32-char ASCII hex key ID, 12-byte IV,
      16-byte auth tag up to `max_depth=4`) plus a high-entropy ciphertext field (or trailing bytes).
    - Layout B: 4-byte uint32 header length prefix + Protobuf AEAD header + high-entropy ciphertext.
    """
    if not isinstance(raw_bytes, (bytes, bytearray)) or len(raw_bytes) < 64:
        return False
    buf = bytes(raw_bytes)

    # Layout A1: Complete top-level Protobuf message starting at offset 0
    top_fields = _iter_protobuf_fields(buf)
    if top_fields:
        top_nodes = _collect_length_delimited_nodes(top_fields, max_depth=4)
        top_triple = _find_aead_triple(top_nodes)
        if top_triple is not None and _has_separate_ciphertext_node(top_nodes, top_triple):
            return True

    # Layout A2: Top-level length-delimited Protobuf AEAD header field at offset 0 + raw trailing ciphertext
    tag_res = _read_protobuf_varint(buf, 0, min(len(buf), 4))
    if tag_res is not None:
        tag_val, after_tag = tag_res
        if (tag_val >> 3) > 0 and (tag_val & 0x07) == 2:
            len_res = _read_protobuf_varint(buf, after_tag, min(len(buf), after_tag + 5))
            if len_res is not None:
                hdr_pb_len, hdr_start = len_res
                if 40 <= hdr_pb_len <= min(8192, len(buf) - hdr_start) and (hdr_start + hdr_pb_len) < len(buf):
                    pb_hdr_fields = _iter_protobuf_fields(buf, hdr_start, hdr_start + hdr_pb_len)
                    if pb_hdr_fields:
                        pb_nodes = _collect_length_delimited_nodes(pb_hdr_fields, max_depth=4)
                        if _find_aead_triple(pb_nodes) is not None and _is_high_entropy_ciphertext(
                            buf[hdr_start + hdr_pb_len :]
                        ):
                            return True

    # Layout B: 4-byte uint32 LE/BE header-length prefix + Protobuf AEAD header + trailing/embedded ciphertext
    le_len = struct.unpack_from("<I", buf, 0)[0]
    be_len = struct.unpack_from(">I", buf, 0)[0]
    candidate_lengths: List[int] = []
    for cand_len in (le_len, be_len):
        if 40 <= cand_len <= min(8192, len(buf) - 4) and cand_len not in candidate_lengths:
            candidate_lengths.append(cand_len)

    for hdr_len in candidate_lengths:
        hdr_fields = _iter_protobuf_fields(buf, 4, 4 + hdr_len)
        if not hdr_fields:
            continue

        nodes = _collect_length_delimited_nodes(hdr_fields, max_depth=4)
        triple = _find_aead_triple(nodes)
        if triple is None:
            continue

        trailing_ciphertext = buf[4 + hdr_len :]
        if trailing_ciphertext:
            if _is_high_entropy_ciphertext(trailing_ciphertext):
                return True
        elif _has_separate_ciphertext_node(nodes, triple):
            return True

    return False


def _parse_yaml_config_blocks(
    text: str,
    *,
    default_uplay_id: str = "",
    default_space_id: str = "",
    extra_executables: Sequence[str] = (),
) -> List[UbisoftConfigBlock]:
    """Extract `UbisoftConfigBlock` items from decoded YAML configuration text."""
    blocks: List[UbisoftConfigBlock] = []

    for match in _CONFIG_BLOCK_RE.finditer(text):
        block_text = match.group(0)
        m_ach = _FIELD_ACHIEVEMENTS_RE.search(block_text)
        achievements_spec = normalize_quoted_text(m_ach.group(1)) if m_ach else ""
        if not achievements_spec:
            continue

        def _extract(pattern: re.Pattern[str]) -> str:
            found = pattern.search(block_text)
            return normalize_quoted_text(found.group(1)) if found else ""

        game_identifier = _extract(_FIELD_GAME_ID_RE)
        display_name = _extract(_FIELD_DISPLAY_NAME_RE)
        root_name = _extract(_FIELD_ROOT_NAME_RE)
        sort_string = _extract(_FIELD_SORT_STRING_RE)
        third_party = _extract(_FIELD_THIRD_PARTY_RE)
        space_id = _extract(_FIELD_SPACE_ID_RE) or default_space_id

        uplay_id = default_uplay_id or _extract(_FIELD_UPLAY_ID_RE)
        if not uplay_id:
            ach_base = achievements_spec.replace("\\", "/").rsplit("/", 1)[-1]
            if ach_base.lower().endswith(".zip"):
                ach_base = ach_base[:-4]
            m_uid = _LEADING_UPLAY_PREFIX_RE.match(ach_base)
            if m_uid:
                uplay_id = m_uid.group(1)

        exe_list: List[str] = []
        seen_exes: set[str] = set()
        for raw_exe in (
            *(m.group(1) for m in _FIELD_EXECUTABLE_RE.finditer(block_text)),
            *extra_executables,
        ):
            cleaned_exe = normalize_quoted_text(raw_exe)
            low_exe = cleaned_exe.lower()
            if cleaned_exe and low_exe.endswith(".exe") and low_exe not in seen_exes:
                seen_exes.add(low_exe)
                exe_list.append(cleaned_exe)

        storefronts: List[str] = []
        for sf_raw in (root_name, third_party):
            norm = _TRADEMARK_RE.sub("", sf_raw.strip().lower()).strip()
            if norm in LAUNCHER_TITLE_BLOCKLIST and norm not in storefronts:
                storefronts.append(norm)

        title = (
            clean_ubisoft_title(game_identifier)
            or clean_ubisoft_title(display_name)
            or clean_ubisoft_title(root_name)
        )

        blocks.append(
            UbisoftConfigBlock(
                achievements_spec=achievements_spec,
                normalized_achievements_spec=normalize_achievements_spec(achievements_spec),
                game_identifier=game_identifier,
                display_name=display_name,
                root_name=root_name,
                sort_string=sort_string,
                third_party_platform=third_party,
                background_image=_extract(_FIELD_BG_IMAGE_RE),
                logo_image=_extract(_FIELD_LOGO_IMAGE_RE),
                icon_image=_extract(_FIELD_ICON_IMAGE_RE),
                storefronts=tuple(storefronts),
                title=title,
                uplay_id=uplay_id,
                space_id=space_id,
                executables=tuple(exe_list),
            )
        )

    return blocks


def _extract_protobuf_record_blocks(rec_bytes: bytes) -> List[UbisoftConfigBlock]:
    """Extract `UbisoftConfigBlock` item(s) from a single wire-level Protobuf configuration record."""
    rec_fields = _iter_protobuf_fields(rec_bytes)
    if not rec_fields:
        try:
            direct_text = rec_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return []
        if "version:" in direct_text and "root:" in direct_text:
            return _parse_yaml_config_blocks(direct_text)
        return []

    uplay_id = ""
    space_id = ""
    executables: List[str] = []
    seen_exes: set[str] = set()
    yaml_chunks: List[str] = []
    other_strings: List[Tuple[int, str]] = []

    def _inspect_fields(fields_seq: Sequence[Tuple[int, int, Any]], depth: int = 0) -> None:
        nonlocal uplay_id, space_id
        for fnum, wtype, val in fields_seq:
            if wtype == 0 and isinstance(val, int) and 0 < val < 100_000_000:
                if not uplay_id or (depth == 0 and fnum == 1):
                    uplay_id = str(val)
            elif wtype == 2 and isinstance(val, bytes) and val:
                decoded: Optional[str] = None
                try:
                    cand_str = val.decode("utf-8")
                    if "\x00" not in cand_str:
                        decoded = cand_str
                except UnicodeDecodeError:
                    decoded = None

                if decoded is not None and "version:" in decoded and "root:" in decoded:
                    yaml_chunks.append(decoded)
                    continue

                if depth < 2:
                    nested = _iter_protobuf_fields(val)
                    # Prefer nested submessage recursion if `val` contains control bytes not typical of plain strings
                    if nested and (
                        decoded is None
                        or any(ord(ch) < 0x20 and ch not in "\t\r\n" for ch in decoded)
                    ):
                        _inspect_fields(nested, depth=depth + 1)
                        continue

                if decoded is not None:
                    stripped = normalize_quoted_text(decoded)
                    if not stripped:
                        continue
                    if not space_id and _UUID_TEXT_RE.match(stripped):
                        space_id = stripped
                    elif stripped.lower().endswith(".exe"):
                        low_exe = stripped.lower()
                        if low_exe not in seen_exes:
                            seen_exes.add(low_exe)
                            executables.append(stripped)
                    elif not uplay_id and _DIGITS_ONLY_RE.match(stripped):
                        uplay_id = stripped
                    else:
                        other_strings.append((fnum, stripped))

    _inspect_fields(rec_fields)

    blocks: List[UbisoftConfigBlock] = []
    for chunk in yaml_chunks:
        blocks.extend(
            _parse_yaml_config_blocks(
                chunk,
                default_uplay_id=uplay_id,
                default_space_id=space_id,
                extra_executables=executables,
            )
        )
    if blocks:
        return blocks

    # Pure-Protobuf fallback record (when achievements spec + metadata are stored directly as Protobuf strings)
    ach_spec = ""
    title_candidates: List[str] = []
    for _fnum, text_val in other_strings:
        low_val = text_val.lower()
        if not ach_spec and (
            "achievements" in low_val
            or low_val.endswith(".zip")
            or (_LEADING_UPLAY_PREFIX_RE.match(text_val) is not None)
        ):
            ach_spec = text_val
        else:
            title_candidates.append(text_val)

    if ach_spec:
        if not uplay_id:
            ach_base = ach_spec.replace("\\", "/").rsplit("/", 1)[-1]
            if ach_base.lower().endswith(".zip"):
                ach_base = ach_base[:-4]
            m_uid = _LEADING_UPLAY_PREFIX_RE.match(ach_base)
            if m_uid:
                uplay_id = m_uid.group(1)
        usable_title = ""
        raw_name = title_candidates[0] if title_candidates else ""
        for cand_title in title_candidates:
            cleaned_t = clean_ubisoft_title(cand_title)
            if cleaned_t:
                usable_title = cleaned_t
                break
        blocks.append(
            UbisoftConfigBlock(
                achievements_spec=ach_spec,
                normalized_achievements_spec=normalize_achievements_spec(ach_spec),
                game_identifier=usable_title,
                display_name=raw_name,
                title=usable_title,
                uplay_id=uplay_id,
                space_id=space_id,
                executables=tuple(executables),
            )
        )

    return blocks


def _parse_protobuf_framed_configurations(raw_bytes: bytes) -> List[UbisoftConfigBlock]:
    """Attempt zero-dependency wire-level Protobuf record framing extraction on `configurations` bytes."""
    candidate_slices: List[bytes] = [raw_bytes]
    if len(raw_bytes) > 8:
        for fmt in ("<I", ">I"):
            pref_len = struct.unpack_from(fmt, raw_bytes, 0)[0]
            if pref_len == len(raw_bytes) - 4:
                candidate_slices.append(raw_bytes[4:])

    for buf in candidate_slices:
        top_fields = _iter_protobuf_fields(buf)
        if not top_fields:
            continue
        blocks: List[UbisoftConfigBlock] = []
        has_subrecords = any(wtype == 2 and isinstance(val, bytes) for _fnum, wtype, val in top_fields)
        if has_subrecords:
            for _fnum, wtype, val in top_fields:
                if wtype == 2 and isinstance(val, bytes):
                    blocks.extend(_extract_protobuf_record_blocks(val))
        if not blocks:
            blocks.extend(_extract_protobuf_record_blocks(buf))
        if blocks:
            return blocks

    # Also support sequential length-prefixed (uint32 LE) Protobuf records stream
    if len(raw_bytes) >= 8:
        pos = 0
        seq_blocks: List[UbisoftConfigBlock] = []
        valid_stream = True
        while pos < len(raw_bytes):
            if pos + 4 > len(raw_bytes):
                valid_stream = False
                break
            rec_len = struct.unpack_from("<I", raw_bytes, pos)[0]
            pos += 4
            if rec_len <= 0 or pos + rec_len > len(raw_bytes):
                valid_stream = False
                break
            seq_blocks.extend(_extract_protobuf_record_blocks(raw_bytes[pos : pos + rec_len]))
            pos += rec_len
        if valid_stream and seq_blocks:
            return seq_blocks

    return []


def parse_ubisoft_configurations_bytes(raw_bytes: bytes) -> List[UbisoftConfigBlock]:
    """Parse binary-framed Ubisoft `configurations` bytes strictly as UTF-8 / Protobuf wire records."""
    if not raw_bytes or is_encrypted_vdat_bytes(raw_bytes):
        return []

    proto_blocks = _parse_protobuf_framed_configurations(raw_bytes)
    if proto_blocks:
        return proto_blocks

    text = raw_bytes.decode("utf-8", errors="replace").replace("\x00", "")
    return _parse_yaml_config_blocks(text)


def inspect_ubisoft_configurations(
    launcher_dirs: Optional[Sequence[Path]] = None,
    registry_reader: Any = None,
    env: Optional[Mapping[str, str]] = None,
    candidate_paths: Optional[Sequence[Path]] = None,
) -> UbisoftConfigurationsStatus:
    """Strictly read-only inspection of Ubisoft Connect `configurations` / `configurations.vdat`."""
    paths = (
        [Path(p) for p in candidate_paths]
        if candidate_paths is not None
        else find_ubisoft_configurations_paths(
            launcher_dirs=launcher_dirs,
            registry_reader=registry_reader,
            env=env,
        )
    )

    first_vdat_path: Optional[Path] = None
    first_unreadable_path: Optional[Path] = None
    first_unreadable_reason: str = ""
    first_empty_path: Optional[Path] = None

    for cand in paths:
        if not cand.is_file():
            continue
        try:
            raw = cand.read_bytes()
        except OSError as exc:
            if first_unreadable_path is None:
                first_unreadable_path = cand
                first_unreadable_reason = str(exc)
            continue

        if is_encrypted_vdat_bytes(raw):
            if first_vdat_path is None:
                first_vdat_path = cand
            continue

        blocks = parse_ubisoft_configurations_bytes(raw)
        if blocks:
            return UbisoftConfigurationsStatus(
                path=cand,
                format="legacy",
                diagnostic_code=None,
                blocks=tuple(blocks),
                message=f"Parsed {len(blocks)} configuration block(s) from '{cand.name}'.",
            )

        if first_empty_path is None:
            first_empty_path = cand

    if first_vdat_path is not None:
        return UbisoftConfigurationsStatus(
            path=first_vdat_path,
            format="vdat_encrypted",
            diagnostic_code=UBISOFT_CONFIG_VDAT_ENCRYPTED,
            blocks=(),
            message=(
                f"Detected encrypted Ubisoft Connect '{first_vdat_path.name}' AEAD container; "
                "falling back to direct cache/achievements archive scanning."
            ),
        )

    if first_unreadable_path is not None:
        return UbisoftConfigurationsStatus(
            path=first_unreadable_path,
            format="unreadable",
            diagnostic_code=None,
            blocks=(),
            message=f"Unable to read '{first_unreadable_path.name}': {first_unreadable_reason}",
        )

    if first_empty_path is not None:
        return UbisoftConfigurationsStatus(
            path=first_empty_path,
            format="unreadable",
            diagnostic_code=None,
            blocks=(),
            message=f"No readable configuration blocks found in '{first_empty_path.name}'.",
        )

    return UbisoftConfigurationsStatus(
        path=None,
        format="missing",
        diagnostic_code=None,
        blocks=(),
        message="No Ubisoft Connect configurations or configurations.vdat file found.",
    )


def parse_ubisoft_configurations(configurations_path: Path) -> List[UbisoftConfigBlock]:
    """Read-only parser for Ubisoft Connect's `configurations` index file."""
    path = Path(configurations_path)
    if not path.is_file():
        return []
    try:
        raw = path.read_bytes()
    except OSError:
        return []
    return parse_ubisoft_configurations_bytes(raw)


def resolve_configurations_metadata_for_spec(
    spec: str,
    blocks: Sequence[UbisoftConfigBlock],
) -> Optional[UbisoftConfigBlock]:
    """Match and merge all `configurations` blocks sharing a normalized achievements spec."""
    norm_spec = normalize_achievements_spec(spec)
    if not norm_spec:
        return None
    matched = [blk for blk in blocks if blk.normalized_achievements_spec == norm_spec]
    return merge_config_blocks(matched)


# --- Untrusted ZIP validation & strictly in-memory achievement archive reader ---


def is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    """Return True if a ZipInfo entry carries the Unix S_IFLNK symlink mode bit."""
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_IFMT(unix_mode) == stat.S_IFLNK


def validate_zip_member(
    info: zipfile.ZipInfo,
    max_entry_bytes: int = MAX_ZIP_ENTRY_BYTES,
) -> Optional[str]:
    """Validate an untrusted ZIP member before reading it in memory.

    Returns None if safe, or a short rejection reason string if unsafe.
    """
    name = info.filename
    if not isinstance(name, str) or not name:
        return "empty_entry_name"
    if "\x00" in name:
        return "nul_byte_in_path"
    if name.startswith("/") or name.startswith("\\") or _DRIVE_LETTER_RE.match(name):
        return "absolute_or_drive_path"

    normalized = name.replace("\\", "/")
    parts = normalized.split("/")
    if any(part == ".." for part in parts):
        return "path_traversal"

    if is_zip_symlink(info):
        return "symlink_entry"

    if info.file_size < 0 or info.file_size > max_entry_bytes:
        return f"entry_size_exceeds_limit({info.file_size})"

    return None


def _read_zip_member_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    """Read a ZIP member strictly in memory while enforcing a hard byte cap."""
    with zf.open(info, "r") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise UbisoftArchiveError(
            f"Archive entry '{info.filename}' exceeded safe in-memory read limit ({limit} bytes)."
        )
    return data


def parse_localization_text(
    raw_bytes: bytes,
) -> Tuple[Dict[str, LocalizedAchievementEntry], List[str]]:
    """Parse a Ubisoft `<iso>_loc.txt` TAB-delimited localization file.

    Preserves exact raw IDs (including leading zeros) and NEVER silently merges
    two distinct raw IDs that share the same numeric canonical ID (e.g. '001' and '1').
    Returns `(entries_by_raw_id, collision_messages)`.
    """
    text = raw_bytes.decode("utf-8", errors="replace")
    if text.startswith("\ufeff"):
        text = text[1:]

    entries: Dict[str, LocalizedAchievementEntry] = {}
    canonical_owner: Dict[str, str] = {}
    collisions: List[str] = []

    for line in text.splitlines():
        trimmed = line.strip()
        if not trimmed:
            continue
        parts = trimmed.split("\t")
        if len(parts) < 3:
            continue
        raw_id = parts[0].strip()
        if not _DIGITS_ONLY_RE.match(raw_id):
            continue
        canonical_id = raw_id.lstrip("0") or "0"
        display_name = parts[1].strip()
        description = "\t".join(parts[2:]).strip()

        existing_raw = canonical_owner.get(canonical_id)
        if existing_raw is not None and existing_raw != raw_id:
            collisions.append(
                f"Distinct localization IDs '{existing_raw}' and '{raw_id}' share canonical numeric ID '{canonical_id}'; kept separate."
            )
        else:
            canonical_owner[canonical_id] = raw_id

        entries[raw_id] = LocalizedAchievementEntry(
            raw_id=raw_id,
            canonical_id=canonical_id,
            display_name=display_name,
            description=description,
        )

    return entries, collisions


def read_ubisoft_archive_in_memory(
    archive_path: Path,
    *,
    max_entry_bytes: int = MAX_ZIP_ENTRY_BYTES,
    max_total_bytes: int = MAX_ZIP_TOTAL_BYTES,
    include_icons: bool = True,
) -> UbisoftArchiveData:
    """Read a Ubisoft Connect achievement ZIP archive strictly in memory.

    - Supports extensionless `<uplayId>_<spec>` ZIP files as well as `.zip`.
    - Never extracts files to disk (`extractall` is never used).
    - Rejects Zip-Slip traversal, symlinks, and oversized entries cleanly.
    """
    path = Path(archive_path)
    if not path.is_file():
        raise FileNotFoundError(f"Ubisoft archive not found: {path}")

    localizations: Dict[str, Dict[str, LocalizedAchievementEntry]] = {}
    icon_bytes: Dict[str, bytes] = {}
    collisions: List[str] = []
    rejected: List[str] = []
    total_read = 0

    try:
        with zipfile.ZipFile(path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_ENTRIES:
                raise UbisoftArchiveError(
                    f"Archive '{path.name}' contains too many entries ({len(infos)} > {MAX_ZIP_ENTRIES})."
                )

            for info in infos:
                reason = validate_zip_member(info, max_entry_bytes=max_entry_bytes)
                if reason is not None:
                    rejected.append(f"{info.filename}:{reason}")
                    continue

                if info.is_dir():
                    continue

                # Only match top-level localization/icon files (no nested traversal paths).
                entry_name = info.filename.replace("\\", "/")
                if "/" in entry_name:
                    continue

                loc_match = _LOC_ENTRY_RE.match(entry_name)
                if loc_match:
                    remaining = max_total_bytes - total_read
                    if remaining <= 0:
                        rejected.append(f"{info.filename}:total_budget_exceeded")
                        continue
                    raw = _read_zip_member_bounded(zf, info, min(max_entry_bytes, remaining))
                    total_read += len(raw)

                    iso_key = loc_match.group(1).lower()
                    locale_key = UBISOFT_LOCALE_MAP.get(iso_key) or re.sub(r"[^a-z]", "", iso_key)
                    if locale_key:
                        parsed_loc, loc_collisions = parse_localization_text(raw)
                        if loc_collisions:
                            collisions.extend(f"[{locale_key}] {msg}" for msg in loc_collisions)
                        # Keep existing english entry if both en-US and en-GB exist without dropping keys.
                        if locale_key not in localizations:
                            localizations[locale_key] = parsed_loc
                        else:
                            for k, v in parsed_loc.items():
                                localizations[locale_key].setdefault(k, v)
                    continue

                if include_icons:
                    png_match = _PNG_ENTRY_RE.match(entry_name)
                    if png_match:
                        remaining = max_total_bytes - total_read
                        if remaining <= 0:
                            rejected.append(f"{info.filename}:total_budget_exceeded")
                            continue
                        raw_png = _read_zip_member_bounded(zf, info, min(max_entry_bytes, remaining))
                        total_read += len(raw_png)
                        raw_icon_id = png_match.group(1)
                        canonical_icon_id = raw_icon_id.lstrip("0") or "0"
                        # Avoid silently overwriting distinct icon IDs like "001.png" and "1.png".
                        for existing_icon_id in icon_bytes:
                            if existing_icon_id != raw_icon_id and (existing_icon_id.lstrip("0") or "0") == canonical_icon_id:
                                collisions.append(
                                    f"[icons] Distinct icon IDs '{existing_icon_id}' and '{raw_icon_id}' share canonical ID '{canonical_icon_id}'; kept separate."
                                )
                                break
                        icon_bytes[raw_icon_id] = raw_png
    except UbisoftArchiveError:
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError, OSError, ValueError) as exc:
        raise UbisoftArchiveError(f"Failed to read Ubisoft archive '{path.name}': {exc}") from exc

    id_set: set[str] = set()
    for loc_map in localizations.values():
        id_set.update(loc_map.keys())
    if not id_set:
        id_set.update(icon_bytes.keys())

    sorted_ids = tuple(sorted(id_set, key=lambda x: (int(x), len(x), x)))
    return UbisoftArchiveData(
        archive_path=path,
        ids=sorted_ids,
        localizations=localizations,
        icon_bytes=icon_bytes,
        collisions=tuple(collisions),
        rejected_entries=tuple(rejected),
    )


def find_ubisoft_archive(
    uplay_id: str,
    *,
    cache_dirs: Optional[Sequence[Path]] = None,
    configurations_path: Optional[Path] = None,
    registry_reader: Any = None,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[Path, Optional[UbisoftConfigBlock]]:
    """Locate the best local achievement archive for `uplay_id` across candidate cache dirs.

    Matches `<uplayId>_<spec>` (with or without `.zip` extension). Prefers an archive
    whose normalized spec appears in `configurations`, breaking ties by newest mtime.
    """
    uid = str(uplay_id or "").strip()
    if not uid or not _DIGITS_ONLY_RE.match(uid):
        raise ValueError(f"Invalid Uplay product ID: {uplay_id!r}")

    roots = (
        [Path(d) for d in cache_dirs]
        if cache_dirs is not None
        else find_ubisoft_achievements_cache_dirs(registry_reader=registry_reader, env=env)
    )
    existing_roots = [r for r in roots if r.is_dir()]
    if not existing_roots:
        raise FileNotFoundError("No Ubisoft Connect achievements cache directories found.")

    prefix = f"{uid}_"
    candidates: List[Path] = []
    for root in existing_roots:
        try:
            for item in sorted(root.iterdir()):
                if item.is_file() and (item.name.startswith(prefix) or item.stem == uid):
                    candidates.append(item)
        except OSError:
            continue

    if not candidates:
        raise FileNotFoundError(f"No Ubisoft achievement archive found for Uplay ID '{uid}'.")

    blocks: List[UbisoftConfigBlock] = []
    if configurations_path is not None:
        blocks = parse_ubisoft_configurations(configurations_path)
    else:
        for cfg_path in find_ubisoft_configurations_paths(registry_reader=registry_reader, env=env):
            if cfg_path.is_file():
                blocks = parse_ubisoft_configurations(cfg_path)
                if blocks:
                    break

    best_path: Optional[Path] = None
    best_meta: Optional[UbisoftConfigBlock] = None
    best_score: Tuple[int, float] = (-1, -1.0)

    for candidate in candidates:
        raw_spec = candidate.name[len(prefix) :] if candidate.name.startswith(prefix) else candidate.name
        meta = resolve_configurations_metadata_for_spec(raw_spec, blocks) if blocks else None
        try:
            mtime = candidate.stat().st_mtime
        except OSError:
            mtime = 0.0
        score = (1 if meta is not None else 0, mtime)
        if score > best_score:
            best_score = score
            best_path = candidate
            best_meta = meta

    assert best_path is not None
    return best_path, best_meta
