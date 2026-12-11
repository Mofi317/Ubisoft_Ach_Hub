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

import os
import re
import stat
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
) -> List[Path]:
    """Return candidate `configurations` file paths prioritizing %LOCALAPPDATA% first."""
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
    if local_appdata:
        _add(Path(local_appdata) / "Ubisoft Game Launcher" / "cache" / "configuration" / "configurations")

    dirs = list(launcher_dirs) if launcher_dirs is not None else find_ubisoft_launcher_dirs(
        registry_reader=registry_reader, env=environ
    )
    for launcher_dir in dirs:
        _add(Path(launcher_dir) / "cache" / "configuration" / "configurations")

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
    )


def parse_ubisoft_configurations_bytes(raw_bytes: bytes) -> List[UbisoftConfigBlock]:
    """Parse binary-framed Ubisoft `configurations` bytes strictly as UTF-8."""
    if not raw_bytes:
        return []
    text = raw_bytes.decode("utf-8", errors="replace").replace("\x00", "")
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
            )
        )

    return blocks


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
