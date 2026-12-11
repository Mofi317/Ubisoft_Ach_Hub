"""Format-preserving INI configuration manager.

Supports creating, reading, editing, validating, importing (merge or replace),
and exporting INI files (including LumaPlay.ini, upc_r1.ini, upc_r2.ini,
mappings/*.ini, app_settings.ini, and custom configs) — preserving existing
sections, untouched keys, comments, and blank lines with automatic `.bak`
backups and NTFS read-only clearing before atomic replacement.

Optional key/section restriction checking is opt-in via `enforce_restrictions=True`
(default `False`).
"""

from __future__ import annotations

import codecs
import locale
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from core.atomic_io import (
    atomic_copy_file,
    atomic_write_text as _core_atomic_write_text,
)

_SECTION_RE = re.compile(r"^\s*\[([^\[\]]+)\]\s*(?:[;#].*)?$")
_KEY_VAL_RE = re.compile(r"^(\s*)([^=\s;][^=]*?)(\s*=\s*)(.*)$")

# Isolated restriction: explicit DRM-bypass / unpaid-DLC-unlocker keys & sections.
RESTRICTED_INI_KEYS = frozenset(
    {
        "unlockalldlc",
        "unlock_all_dlc",
        "forcedlcunlock",
        "force_dlc_unlock",
        "bypassdrm",
        "bypass_drm",
        "drmbypass",
        "drm_bypass",
        "bypassownership",
        "bypass_ownership",
        "spoofentitlements",
        "spoof_entitlements",
        "crackmode",
        "crack_mode",
        "disablelicensecheck",
        "disable_license_check",
    }
)

RESTRICTED_INI_SECTIONS = frozenset(
    {
        "drmbypass",
        "drm_bypass",
        "dlcunlocker",
        "dlc_unlocker",
    }
)


class RestrictedIniKeyError(ValueError):
    """Raised when an isolated DRM-bypass or DLC-unlocker INI key/section is encountered."""


class IniValidationError(ValueError):
    """Raised when an INI document fails syntax or schema validation."""


@dataclass(frozen=True)
class IniValidationResult:
    """Result of validating an INI file or text buffer."""

    valid: bool
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    sections: List[str] = field(default_factory=list)
    key_count: int = 0
    restricted_items: List[str] = field(default_factory=list)


def _norm_token(name: str) -> str:
    return re.sub(r"[\s\-]+", "_", name.strip().lower())


def is_restricted_ini_item(section: Optional[str], key: Optional[str] = None) -> Optional[str]:
    """Return an error reason if section or key matches an isolated DRM/DLC-bypass token."""
    if section and _norm_token(section) in RESTRICTED_INI_SECTIONS:
        return f"Isolated restriction: section '[{section}]' is a restricted DRM/DLC-bypass section."
    if key and _norm_token(key) in RESTRICTED_INI_KEYS:
        return f"Isolated restriction: key '{key}' is a restricted DRM/DLC-bypass setting."
    return None


def _looks_like_cp1256_arabic(raw: bytes) -> bool:
    """Detect contiguous Windows-1256 Arabic letter byte runs (0xC1..0xDA, 0xE1..0xED)."""
    run = 0
    for b in raw:
        if (0xC1 <= b <= 0xDA) or (0xE1 <= b <= 0xED):
            run += 1
            if run >= 2:
                return True
        else:
            run = 0
    return False


def read_text_preserving_encoding(
    path: Path,
    encoding: Optional[str] = None,
) -> Tuple[str, str]:
    """Read an INI file without `errors='replace'`, detecting and preserving its encoding.

    Tries UTF-8 BOM, UTF-16 BOM, strict UTF-8, then Windows ANSI encodings (`cp1256` for
    Arabic runs, preferred OS encoding, `cp1252`, `latin-1`) so non-UTF8 INI files are
    never corrupted with `U+FFFD` replacement characters.
    """
    raw = Path(path).read_bytes()
    if encoding:
        return raw.decode(encoding), encoding
    if raw.startswith(codecs.BOM_UTF8):
        return raw.decode("utf-8-sig"), "utf-8-sig"
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16"), "utf-16"
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        pass

    preferred = (locale.getpreferredencoding(False) or "").strip().lower()
    candidates: List[str] = []
    if _looks_like_cp1256_arabic(raw):
        candidates.append("cp1256")
    if preferred and preferred not in ("utf-8", "utf8", "ascii", "ansi_x3.4-1968"):
        if preferred not in candidates:
            candidates.append(preferred)
    for enc in ("cp1252", "cp1256", "latin-1"):
        if enc not in candidates:
            candidates.append(enc)

    for enc in candidates:
        try:
            return raw.decode(enc), enc
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("latin-1"), "latin-1"


def _atomic_write_text(
    path: Path,
    text: str,
    create_backup: bool = False,
    encoding: str = "utf-8",
) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if create_backup and target.is_file():
        bak = target.with_suffix(target.suffix + ".bak")
        atomic_copy_file(target, bak, prefix=".inibak_")
    try:
        return _core_atomic_write_text(target, text, prefix=".ini_", encoding=encoding)
    except UnicodeEncodeError:
        # Fallback to UTF-8 only if newly edited text contains characters outside the original ANSI codepage
        return _core_atomic_write_text(target, text, prefix=".ini_", encoding="utf-8")


@dataclass
class _IniLine:
    kind: str  # "raw" | "section" | "entry"
    raw: str
    section: Optional[str] = None
    key: Optional[str] = None
    value: Optional[str] = None
    indent: str = ""
    sep: str = " = "


class IniDocument:
    """Line-preserving INI representation that keeps comments, untouched entries, and encoding intact."""

    def __init__(self, lines: Optional[List[_IniLine]] = None, encoding: str = "utf-8") -> None:
        self._lines: List[_IniLine] = list(lines) if lines else []
        self.encoding: str = encoding

    @classmethod
    def parse(cls, text: str, *, encoding: str = "utf-8") -> "IniDocument":
        parsed: List[_IniLine] = []
        current_section: Optional[str] = None
        cleaned_text = text.lstrip("\ufeff")
        for raw_line in cleaned_text.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith((";", "#", "//")):
                parsed.append(_IniLine(kind="raw", raw=raw_line, section=current_section))
                continue
            sec_m = _SECTION_RE.match(raw_line)
            if sec_m:
                current_section = sec_m.group(1).strip()
                parsed.append(_IniLine(kind="section", raw=raw_line, section=current_section))
                continue
            kv_m = _KEY_VAL_RE.match(raw_line)
            if kv_m:
                indent, key_raw, sep, val_raw = kv_m.groups()
                parsed.append(
                    _IniLine(
                        kind="entry",
                        raw=raw_line,
                        section=current_section,
                        key=key_raw.strip(),
                        value=val_raw.strip(),
                        indent=indent,
                        sep=sep,
                    )
                )
                continue
            parsed.append(_IniLine(kind="raw", raw=raw_line, section=current_section))
        return cls(parsed, encoding=encoding)

    @classmethod
    def from_file(cls, path: Path, *, encoding: Optional[str] = None) -> "IniDocument":
        text, detected_enc = read_text_preserving_encoding(Path(path), encoding=encoding)
        return cls.parse(text, encoding=detected_enc)

    def to_text(self) -> str:
        out: List[str] = []
        for item in self._lines:
            if item.kind == "entry":
                out.append(f"{item.indent}{item.key}{item.sep}{item.value}")
            else:
                out.append(item.raw)
        if not out:
            return ""
        return "\n".join(out) + "\n"

    def sections(self) -> List[str]:
        seen: List[str] = []
        seen_lower = set()
        for item in self._lines:
            if item.kind == "section" and item.section is not None:
                low = item.section.lower()
                if low not in seen_lower:
                    seen_lower.add(low)
                    seen.append(item.section)
        return seen

    def has_section(self, section: str) -> bool:
        target = section.strip().lower()
        return any(s.lower() == target for s in self.sections())

    def get_section(self, section: str) -> Dict[str, str]:
        target = section.strip().lower()
        result: Dict[str, str] = {}
        for item in self._lines:
            if item.kind == "entry" and item.section and item.section.lower() == target and item.key is not None:
                result[item.key] = item.value or ""
        return result

    def to_dict(self) -> Dict[str, Dict[str, str]]:
        return {sec: self.get_section(sec) for sec in self.sections()}

    def get(self, section: str, key: str, default: Optional[str] = None) -> Optional[str]:
        target_sec = section.strip().lower()
        target_key = key.strip().lower()
        val: Optional[str] = default
        for item in self._lines:
            if (
                item.kind == "entry"
                and item.section
                and item.section.lower() == target_sec
                and item.key is not None
                and item.key.lower() == target_key
            ):
                val = item.value
        return val

    def set(
        self,
        section: str,
        key: str,
        value: Any,
        *,
        enforce_restrictions: bool = False,
    ) -> None:
        """Set a single entry while preserving all other sections, keys, and comments."""
        sec_clean = section.strip()
        key_clean = key.strip()
        val_clean = str(value)
        if not sec_clean:
            raise ValueError("INI section name cannot be empty.")
        if not key_clean or "=" in key_clean:
            raise ValueError(f"Invalid INI key name: {key!r}")

        if enforce_restrictions:
            restricted_reason = is_restricted_ini_item(sec_clean, key_clean)
            if restricted_reason:
                raise RestrictedIniKeyError(restricted_reason)

        sec_low = sec_clean.lower()
        key_low = key_clean.lower()

        # 1. Update in place if section + key already exist
        sec_header_idx: Optional[int] = None
        last_in_section_idx: Optional[int] = None
        for idx, item in enumerate(self._lines):
            if item.kind == "section" and item.section and item.section.lower() == sec_low:
                sec_header_idx = idx
                last_in_section_idx = idx
            elif item.section and item.section.lower() == sec_low:
                if item.kind == "entry" and item.key and item.key.lower() == key_low:
                    item.value = val_clean
                    item.raw = f"{item.indent}{item.key}{item.sep}{item.value}"
                    return
                if item.kind == "entry" or item.raw.strip():
                    last_in_section_idx = idx

        # 2. Section exists, insert key right after the last non-blank line in that section
        if sec_header_idx is not None and last_in_section_idx is not None:
            actual_sec_name = self._lines[sec_header_idx].section or sec_clean
            new_line = _IniLine(
                kind="entry",
                raw=f"{key_clean} = {val_clean}",
                section=actual_sec_name,
                key=key_clean,
                value=val_clean,
            )
            self._lines.insert(last_in_section_idx + 1, new_line)
            return

        # 3. Section does not exist yet: append blank separator (if needed), section header, and entry
        if self._lines and self._lines[-1].raw.strip():
            self._lines.append(_IniLine(kind="raw", raw="", section=None))
        self._lines.append(_IniLine(kind="section", raw=f"[{sec_clean}]", section=sec_clean))
        self._lines.append(
            _IniLine(
                kind="entry",
                raw=f"{key_clean} = {val_clean}",
                section=sec_clean,
                key=key_clean,
                value=val_clean,
            )
        )

    def update_section(
        self,
        section: str,
        entries: Mapping[str, Any],
        *,
        enforce_restrictions: bool = False,
    ) -> None:
        for k, v in entries.items():
            self.set(section, k, v, enforce_restrictions=enforce_restrictions)

    def delete_key(self, section: str, key: str) -> bool:
        sec_low = section.strip().lower()
        key_low = key.strip().lower()
        removed = False
        kept: List[_IniLine] = []
        for item in self._lines:
            if (
                item.kind == "entry"
                and item.section
                and item.section.lower() == sec_low
                and item.key
                and item.key.lower() == key_low
            ):
                removed = True
                continue
            kept.append(item)
        self._lines = kept
        return removed

    def delete_section(self, section: str) -> bool:
        sec_low = section.strip().lower()
        removed = False
        kept: List[_IniLine] = []
        for item in self._lines:
            if item.section and item.section.lower() == sec_low:
                removed = True
                continue
            kept.append(item)
        self._lines = kept
        return removed

    def merge_from(self, other: "IniDocument", *, enforce_restrictions: bool = False) -> None:
        """Merge all sections/entries from other into self, preserving untouched entries in self."""
        for sec in other.sections():
            for k, v in other.get_section(sec).items():
                self.set(sec, k, v, enforce_restrictions=enforce_restrictions)


def validate_ini_text(
    text: str,
    required_sections: Optional[List[str]] = None,
    allowed_values: Optional[Dict[Tuple[str, str], Tuple[str, ...]]] = None,
    enforce_restrictions: bool = False,
) -> IniValidationResult:
    """Validate INI syntax, optional schema requirements, and opt-in key/section restrictions."""
    errors: List[str] = []
    warnings: List[str] = []
    sections: List[str] = []
    seen_sections: Dict[str, int] = {}
    seen_keys: Dict[str, set] = {}
    restricted_items: List[str] = []
    key_count = 0

    current_section: Optional[str] = None
    cleaned_text = text.lstrip("\ufeff")
    for line_no, raw_line in enumerate(cleaned_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith((";", "#", "//")):
            continue

        if stripped.startswith("["):
            sec_m = _SECTION_RE.match(raw_line)
            if not sec_m:
                errors.append(f"Line {line_no}: malformed section header '{stripped}'.")
                continue
            sec_name = sec_m.group(1).strip()
            if not sec_name:
                errors.append(f"Line {line_no}: empty section name.")
                continue
            current_section = sec_name
            sec_low = sec_name.lower()
            if sec_low in seen_sections:
                warnings.append(
                    f"Line {line_no}: duplicate section '[{sec_name}]' (first seen on line {seen_sections[sec_low]})."
                )
            else:
                seen_sections[sec_low] = line_no
                sections.append(sec_name)
                seen_keys[sec_low] = set()

            if enforce_restrictions:
                restricted_reason = is_restricted_ini_item(sec_name)
                if restricted_reason:
                    restricted_items.append(f"[{sec_name}]")
                    errors.append(f"Line {line_no}: {restricted_reason}")
            continue

        kv_m = _KEY_VAL_RE.match(raw_line)
        if not kv_m:
            errors.append(f"Line {line_no}: expected 'key = value' entry, got '{stripped}'.")
            continue

        if current_section is None:
            errors.append(f"Line {line_no}: key/value entry appears before any [Section] header.")
            continue

        key_name = kv_m.group(2).strip()
        val_str = kv_m.group(4).strip()
        key_count += 1

        sec_low = current_section.lower()
        key_low = key_name.lower()
        if key_low in seen_keys[sec_low]:
            warnings.append(f"Line {line_no}: duplicate key '{key_name}' in section '[{current_section}]'.")
        seen_keys[sec_low].add(key_low)

        if enforce_restrictions:
            restricted_reason = is_restricted_ini_item(current_section, key_name)
            if restricted_reason:
                restricted_items.append(f"{current_section}.{key_name}")
                errors.append(f"Line {line_no}: {restricted_reason}")

        if allowed_values:
            for (rule_sec, rule_key), choices in allowed_values.items():
                if rule_sec.lower() == sec_low and rule_key.lower() == key_low:
                    if val_str not in choices:
                        errors.append(
                            f"Line {line_no}: '{key_name}' value '{val_str}' must be one of {list(choices)}."
                        )

    if required_sections:
        present_low = {s.lower() for s in sections}
        for req in required_sections:
            if req.lower() not in present_low:
                errors.append(f"Missing required section '[{req}]'.")

    return IniValidationResult(
        valid=len(errors) == 0,
        errors=errors,
        warnings=warnings,
        sections=sections,
        key_count=key_count,
        restricted_items=restricted_items,
    )


def validate_ini_file(
    path: Path,
    required_sections: Optional[List[str]] = None,
    allowed_values: Optional[Dict[Tuple[str, str], Tuple[str, ...]]] = None,
    enforce_restrictions: bool = False,
) -> IniValidationResult:
    p = Path(path)
    if not p.is_file():
        return IniValidationResult(valid=False, errors=[f"INI file not found: {p}"])
    text, _enc = read_text_preserving_encoding(p)
    return validate_ini_text(
        text,
        required_sections=required_sections,
        allowed_values=allowed_values,
        enforce_restrictions=enforce_restrictions,
    )


class IniManager:
    """High-level INI CRUD, validation, import, and export manager."""

    def __init__(self, enforce_restrictions: bool = False) -> None:
        self.enforce_restrictions = bool(enforce_restrictions)

    def _effective_enforce(self, enforce_restrictions: Optional[bool]) -> bool:
        return self.enforce_restrictions if enforce_restrictions is None else bool(enforce_restrictions)

    def create(
        self,
        path: Path,
        sections: Mapping[str, Mapping[str, Any]],
        header_comment: Optional[str] = None,
        overwrite: bool = False,
        enforce_restrictions: Optional[bool] = None,
    ) -> Path:
        enforce = self._effective_enforce(enforce_restrictions)
        target = Path(path)
        if target.exists() and not overwrite:
            raise FileExistsError(f"INI file already exists: {target}")

        lines: List[_IniLine] = []
        if header_comment:
            for comment_line in header_comment.splitlines():
                prefix = "" if comment_line.lstrip().startswith((";", "#", "//")) else "; "
                lines.append(_IniLine(kind="raw", raw=f"{prefix}{comment_line}"))
            lines.append(_IniLine(kind="raw", raw=""))

        doc = IniDocument(lines)
        for sec, entries in sections.items():
            if enforce:
                restricted = is_restricted_ini_item(sec)
                if restricted:
                    raise RestrictedIniKeyError(restricted)
            if not entries:
                if doc._lines and doc._lines[-1].raw.strip():
                    doc._lines.append(_IniLine(kind="raw", raw=""))
                doc._lines.append(_IniLine(kind="section", raw=f"[{sec}]", section=sec))
            else:
                doc.update_section(sec, entries, enforce_restrictions=enforce)

        return self.save(doc, target, create_backup=False, enforce_restrictions=enforce)

    def load(self, path: Path, *, encoding: Optional[str] = None) -> IniDocument:
        return IniDocument.from_file(Path(path), encoding=encoding)

    def save(
        self,
        doc: IniDocument,
        path: Path,
        create_backup: bool = True,
        enforce_restrictions: Optional[bool] = None,
    ) -> Path:
        enforce = self._effective_enforce(enforce_restrictions)
        text = doc.to_text()
        validation = validate_ini_text(text, enforce_restrictions=enforce)
        if enforce and validation.restricted_items:
            raise RestrictedIniKeyError("; ".join(validation.errors))
        if not validation.valid:
            raise IniValidationError("; ".join(validation.errors))
        return _atomic_write_text(
            Path(path),
            text,
            create_backup=create_backup,
            encoding=getattr(doc, "encoding", "utf-8") or "utf-8",
        )

    def edit_entries(
        self,
        path: Path,
        section: str,
        updates: Mapping[str, Any],
        create_if_missing: bool = True,
        create_backup: bool = True,
        enforce_restrictions: Optional[bool] = None,
    ) -> IniDocument:
        """Update specific entries in an INI file while preserving everything else."""
        enforce = self._effective_enforce(enforce_restrictions)
        target = Path(path)
        if target.is_file():
            doc = self.load(target)
        elif create_if_missing:
            doc = IniDocument()
        else:
            raise FileNotFoundError(f"INI file not found: {target}")

        doc.update_section(section, updates, enforce_restrictions=enforce)
        self.save(doc, target, create_backup=create_backup, enforce_restrictions=enforce)
        return doc

    def delete_entry(self, path: Path, section: str, key: str, create_backup: bool = True) -> bool:
        target = Path(path)
        doc = self.load(target)
        removed = doc.delete_key(section, key)
        if removed:
            self.save(doc, target, create_backup=create_backup)
        return removed

    def import_ini(
        self,
        source_path: Path,
        target_path: Path,
        merge: bool = True,
        create_backup: bool = True,
        enforce_restrictions: Optional[bool] = None,
    ) -> IniDocument:
        """Import a validated INI file into target_path (merging or replacing)."""
        enforce = self._effective_enforce(enforce_restrictions)
        src = Path(source_path)
        dst = Path(target_path)
        validation = validate_ini_file(src, enforce_restrictions=enforce)
        if enforce and validation.restricted_items:
            raise RestrictedIniKeyError("; ".join(validation.errors))
        if not validation.valid:
            raise IniValidationError("; ".join(validation.errors))

        src_doc = self.load(src)
        if merge and dst.is_file():
            dst_doc = self.load(dst)
            dst_doc.merge_from(src_doc, enforce_restrictions=enforce)
            self.save(dst_doc, dst, create_backup=create_backup, enforce_restrictions=enforce)
            return dst_doc

        self.save(src_doc, dst, create_backup=create_backup, enforce_restrictions=enforce)
        return src_doc

    def export_ini(
        self,
        source_path: Path,
        export_path: Path,
        enforce_restrictions: Optional[bool] = None,
    ) -> Path:
        """Validate source_path and export it atomically to export_path."""
        enforce = self._effective_enforce(enforce_restrictions)
        src = Path(source_path)
        validation = validate_ini_file(src, enforce_restrictions=enforce)
        if enforce and validation.restricted_items:
            raise RestrictedIniKeyError("; ".join(validation.errors))
        if not validation.valid:
            raise IniValidationError("; ".join(validation.errors))
        text, detected_enc = read_text_preserving_encoding(src)
        return _atomic_write_text(
            Path(export_path),
            text,
            create_backup=False,
            encoding=detected_enc,
        )


# --- Domain helpers for achievement mappings and application settings ---


def save_achievement_mapping_ini(
    path: Path,
    mapping: Mapping[Any, str],
    section: str = "Achievements",
    preserve_existing: bool = True,
) -> Path:
    """Write or update an achievement mapping INI compatible with core.mapper.load_ini_mapping."""
    if section not in ("Achievements", "Map", "AchievementMap"):
        raise ValueError(f"Unsupported achievement mapping section: {section!r}")
    mgr = IniManager()
    target = Path(path)
    if preserve_existing and target.is_file():
        doc = mgr.load(target)
    else:
        doc = IniDocument(
            [
                _IniLine(kind="raw", raw="; Ubisoft Achievement Hub — Achievement ID Mapping"),
                _IniLine(kind="raw", raw=""),
            ]
        )
    for raw_id, api_name in mapping.items():
        doc.set(section, str(raw_id).strip(), str(api_name).strip())
    return mgr.save(doc, target, create_backup=target.is_file())


DEFAULT_APP_SETTINGS: Dict[str, Dict[str, str]] = {
    "Paths": {
        "game_dir": "",
        "gse_saves_root": "",
        "log_override": "",
        "backup_dir": "state/backups",
        "dll_staging_dir": "",
    },
    "Watcher": {
        "selected_game": "",
        "selected_adapter": "Mini_Uplay_API_Emu (R1)",
        "mirror_goldberg": "false",
        "dry_run": "false",
        "poll_interval": "1.0",
    },
    "Formatting": {
        "key_prefix_override": "",
        "zero_pad_override": "0",
        "save_format": "gse_json",
        "schema_prefixed_keys": "false",
    },
    "Logging": {
        "log_level": "INFO",
        "log_to_file": "false",
    },
}

APP_SETTINGS_ALLOWED_VALUES: Dict[Tuple[str, str], Tuple[str, ...]] = {
    ("Watcher", "mirror_goldberg"): ("true", "false", "1", "0"),
    ("Watcher", "dry_run"): ("true", "false", "1", "0"),
    ("Formatting", "save_format"): ("gse_json", "goldberg_json"),
    ("Formatting", "schema_prefixed_keys"): ("true", "false", "1", "0"),
    ("Logging", "log_level"): ("DEBUG", "INFO", "WARNING", "ERROR"),
    ("Logging", "log_to_file"): ("true", "false", "1", "0"),
}


class AppSettingsManager:
    """Manages persistent legitimate application settings in app_settings.ini."""

    def __init__(self, settings_path: Path, enforce_restrictions: bool = False) -> None:
        self.settings_path = Path(settings_path)
        self.enforce_restrictions = bool(enforce_restrictions)
        self.ini = IniManager(enforce_restrictions=self.enforce_restrictions)

    def load(self) -> Dict[str, Dict[str, str]]:
        merged: Dict[str, Dict[str, str]] = {
            sec: dict(entries) for sec, entries in DEFAULT_APP_SETTINGS.items()
        }
        if not self.settings_path.is_file():
            return merged
        doc = self.ini.load(self.settings_path)
        for sec in doc.sections():
            merged.setdefault(sec, {})
            merged[sec].update(doc.get_section(sec))
        return merged

    def save(self, updates: Mapping[str, Mapping[str, Any]], create_backup: bool = True) -> Path:
        if self.settings_path.is_file():
            doc = self.ini.load(self.settings_path)
        else:
            doc = IniDocument(
                [
                    _IniLine(kind="raw", raw="; Ubisoft Achievement Hub — Application Settings"),
                    _IniLine(kind="raw", raw=""),
                ]
            )
            for sec, defaults in DEFAULT_APP_SETTINGS.items():
                doc.update_section(sec, defaults)

        for sec, entries in updates.items():
            doc.update_section(sec, entries)

        validation = validate_ini_text(
            doc.to_text(),
            allowed_values=APP_SETTINGS_ALLOWED_VALUES,
            enforce_restrictions=self.enforce_restrictions,
        )
        if self.enforce_restrictions and validation.restricted_items:
            raise RestrictedIniKeyError("; ".join(validation.errors))
        if not validation.valid:
            raise IniValidationError("; ".join(validation.errors))

        return self.ini.save(
            doc,
            self.settings_path,
            create_backup=create_backup,
            enforce_restrictions=self.enforce_restrictions,
        )
