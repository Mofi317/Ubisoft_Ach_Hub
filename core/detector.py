"""Strictly read-only PE architecture/DLL inspection, Game Doctor diagnostics, and game matcher."""

from __future__ import annotations

import configparser
import json
import os
import re
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]

PE_MACHINE_X86 = 0x014C
PE_MACHINE_X64 = 0x8664
IMAGE_FILE_DLL = 0x2000

R1_DLLS = ("uplay_r1_loader.dll", "uplay_r1_loader64.dll", "uplay_r164.dll")
R2_DLLS = (
    "upc_r2_loader.dll",
    "upc_r2_loader64.dll",
    "uplay_r2_loader64.dll",
    "uplay_r2_loader.dll",
)
ORBIT_DLLS = ("ubiorbitapi_r2_loader.dll",)

# Executables known to enforce strict DLL digital signature checks (AW Next #213).
STRICT_DLL_SIGNATURE_EXES = frozenset({"watch_dogs.exe"})
LARGE_LOG_THRESHOLD_BYTES = 25 * 1024 * 1024  # 25 MiB (AW Next docs/uplay-reference.md)

GAME_CONFIG_FILES = (
    "LumaPlay.ini",
    "uplay_r1.ini",
    "upc.ini",
    "upc_r1.ini",
    "upc_r2.ini",
    "uplay_r2.ini",
    "uplay_ach_map.ini",
    "achievements_schema.json",
    "upc_r1.log",
    "upc_r2.log",
)


@dataclass(frozen=True)
class PEInfo:
    """Parsed PE COFF header metadata for an executable or DLL."""

    path: Path
    is_pe: bool
    arch: Optional[str]  # "x86", "x64", or None
    is_dll: bool
    machine: Optional[int] = None
    characteristics: Optional[int] = None
    error: Optional[str] = None


@dataclass(frozen=True)
class SchemaValidationResult:
    """Read-only validation outcome for achievements_schema.json in a game folder."""

    present: bool
    path: Optional[Path]
    valid: bool
    error: Optional[str] = None
    double_escaped_warning: bool = False
    achievement_count: int = 0


@dataclass(frozen=True)
class DLLDiagnostic:
    """Read-only diagnostic metadata for an existing Uplay/Ubisoft DLL in a game folder."""

    filename: str
    present: bool
    size: int = 0
    arch: Optional[str] = None
    signature_status: str = "Not present"


@dataclass(frozen=True)
class DetectionResult:
    """Result of a strictly read-only game folder inspection and Game Doctor check."""

    game_dir: Path
    matched_game: Optional[Dict[str, Any]]
    matched_exe: Optional[Path]
    arch: Optional[str]  # "x86", "x64", or None
    uplay_gen: Optional[str]  # "R1", "R2", "ORBIT", or None
    dll_status: Dict[str, bool] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)
    schema_validation: Optional[SchemaValidationResult] = None
    dll_diagnostics: List[DLLDiagnostic] = field(default_factory=list)
    config_files_present: Dict[str, bool] = field(default_factory=dict)
    doctor_summary: str = ""


def inspect_pe_file(file_path: Path) -> PEInfo:
    """Read-only inspection of a Windows PE binary's COFF header (x86/x64 and DLL flag)."""
    target = Path(file_path)
    if not target.is_file():
        return PEInfo(path=target, is_pe=False, arch=None, is_dll=False, error="File does not exist.")
    try:
        with target.open("rb") as fh:
            dos_header = fh.read(0x40)
            if len(dos_header) < 0x40 or dos_header[:2] != b"MZ":
                return PEInfo(path=target, is_pe=False, arch=None, is_dll=False, error="Missing MZ DOS header.")
            (pe_offset,) = struct.unpack_from("<I", dos_header, 0x3C)
            fh.seek(pe_offset)
            coff_header = fh.read(24)
            if len(coff_header) < 24 or coff_header[:4] != b"PE\x00\x00":
                return PEInfo(path=target, is_pe=False, arch=None, is_dll=False, error="Missing PE signature.")
            (machine,) = struct.unpack_from("<H", coff_header, 4)
            (characteristics,) = struct.unpack_from("<H", coff_header, 22)
            if machine == PE_MACHINE_X86:
                arch: Optional[str] = "x86"
            elif machine == PE_MACHINE_X64:
                arch = "x64"
            else:
                arch = None
            is_dll = bool(characteristics & IMAGE_FILE_DLL)
            return PEInfo(
                path=target,
                is_pe=True,
                arch=arch,
                is_dll=is_dll,
                machine=machine,
                characteristics=characteristics,
                error=None if arch else f"Unsupported PE machine type: 0x{machine:04X}",
            )
    except OSError as exc:
        return PEInfo(path=target, is_pe=False, arch=None, is_dll=False, error=str(exc))


def detect_pe_arch(exe_path: Path) -> Optional[str]:
    """Read the PE COFF header of a Windows binary to detect x86 (0x014C) vs x64 (0x8664)."""
    return inspect_pe_file(exe_path).arch


def validate_game_schema_json(game_dir: Path) -> SchemaValidationResult:
    """Read-only validation of achievements_schema.json if present in game_dir.

    Flags JSON syntax errors as well as double-escaped quote anomalies (e.g. `\\\\"` in raw
    JSON or literal `\\"` left inside decoded displayName/description values).
    """
    folder = Path(game_dir)
    schema_path = folder / "achievements_schema.json"
    if not schema_path.is_file():
        return SchemaValidationResult(
            present=False,
            path=None,
            valid=True,
            error=None,
            double_escaped_warning=False,
            achievement_count=0,
        )

    try:
        raw_text = schema_path.read_text(encoding="utf-8")
    except OSError as exc:
        return SchemaValidationResult(
            present=True,
            path=schema_path,
            valid=False,
            error=f"Unable to read file: {exc}",
        )

    # Detect suspicious double-escaped quotes like \\" in raw JSON text
    raw_double_escaped = '\\\\"' in raw_text

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return SchemaValidationResult(
            present=True,
            path=schema_path,
            valid=False,
            error=f"JSON syntax error at line {exc.lineno}, col {exc.colno}: {exc.msg}",
            double_escaped_warning=raw_double_escaped,
        )

    if not isinstance(parsed, (dict, list)):
        return SchemaValidationResult(
            present=True,
            path=schema_path,
            valid=False,
            error="Root JSON value must be an object or array.",
            double_escaped_warning=raw_double_escaped,
        )

    decoded_double_escaped = False
    entries = parsed.values() if isinstance(parsed, dict) else parsed
    for entry in entries:
        if isinstance(entry, dict):
            for field_val in entry.values():
                if isinstance(field_val, str) and '\\"' in field_val:
                    decoded_double_escaped = True
                    break
        if decoded_double_escaped:
            break

    has_double_escape = raw_double_escaped or decoded_double_escaped
    count = len(parsed)
    return SchemaValidationResult(
        present=True,
        path=schema_path,
        valid=not has_double_escape,
        error=(
            "Detected double-escaped quotes (e.g. \\\\\") inside achievements_schema.json."
            if has_double_escape
            else None
        ),
        double_escaped_warning=has_double_escape,
        achievement_count=count,
    )


def inspect_dll_signature_status(dll_path: Path) -> DLLDiagnostic:
    """Strictly read-only binary inspection to report DLL arch, size, and heuristic type/signature."""
    p = Path(dll_path)
    if not p.is_file():
        return DLLDiagnostic(filename=p.name, present=False)

    try:
        size = p.stat().st_size
    except OSError:
        size = 0

    if size == 0:
        return DLLDiagnostic(
            filename=p.name,
            present=True,
            size=0,
            arch=None,
            signature_status="Empty / 0-byte stub",
        )

    arch = detect_pe_arch(p)
    sample = b""
    try:
        with p.open("rb") as fh:
            head = fh.read(262144)
            if size > 262144:
                fh.seek(max(0, size - 65536))
                tail = fh.read(65536)
                sample = head + tail
            else:
                sample = head
    except OSError:
        pass

    lower = sample.lower()
    if b"lumaplay" in lower:
        sig_status = "LumaPlay R1 Emulator DLL"
    elif b"mini_uplay" in lower or b"r1 uplayemu saves" in lower:
        sig_status = "Mini_Uplay_API_Emu R1 DLL"
    elif b"goldberg uplayemu" in lower or b"achsavetype" in lower or b"upc_achievementunlock" in lower:
        sig_status = "Goldberg Uplay R2 DLL"
    elif b"ubisoft" in lower and (
        b"digicert" in lower or b"verisign" in lower or b"globalsign" in lower or b"entrust" in lower
    ):
        sig_status = "Official Signed Ubisoft DLL (heuristic)"
    elif b"ubisoft" in lower:
        sig_status = "Ubisoft Loader DLL (unsigned/unverified)"
    else:
        sig_status = "Custom / Third-Party DLL"

    return DLLDiagnostic(
        filename=p.name,
        present=True,
        size=size,
        arch=arch,
        signature_status=sig_status,
    )


def check_config_files(game_dir: Path) -> Dict[str, bool]:
    """Read-only check for common configuration, schema, and log files in game_dir."""
    folder = Path(game_dir)
    if not folder.is_dir():
        return {name: False for name in GAME_CONFIG_FILES}
    try:
        lower_names = {p.name.lower() for p in folder.iterdir() if p.is_file()}
    except OSError:
        lower_names = set()
    return {name: (name.lower() in lower_names) for name in GAME_CONFIG_FILES}


def detect_uplay_generation(game_dir: Path) -> Tuple[Optional[str], Dict[str, bool]]:
    """Inspect a game folder (read-only) for Uplay R1, Uplay R2, or legacy Orbit loader DLLs."""
    status: Dict[str, bool] = {}
    if not game_dir.is_dir():
        return None, status

    try:
        lower_names = {p.name.lower() for p in game_dir.iterdir() if p.is_file()}
    except OSError:
        return None, status

    for dll in (*R1_DLLS, *R2_DLLS, *ORBIT_DLLS):
        status[dll] = dll.lower() in lower_names

    has_r2 = any(status[d] for d in R2_DLLS)
    has_r1 = any(status[d] for d in R1_DLLS)
    has_orbit = any(status[d] for d in ORBIT_DLLS)

    if has_r2:
        return "R2", status
    if has_r1:
        return "R1", status
    if has_orbit:
        return "ORBIT", status
    return None, status


_COMMON_GAME_SUBDIRS = ("bin", "bin_plus", "src/SYSTEM", "System")


def match_game_by_exe(game_dir: Path, games_db: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], Optional[Path]]:
    """Match a game folder (including common bin/ subfolders) against games_db.json via its main executable."""
    if not game_dir.is_dir():
        return None, None

    games = games_db.get("games", []) if isinstance(games_db, dict) else games_db
    search_dirs = [game_dir] + [game_dir / sub for sub in _COMMON_GAME_SUBDIRS if (game_dir / sub).is_dir()]

    for sdir in search_dirs:
        try:
            files_lower = {p.name.lower(): p for p in sdir.iterdir() if p.is_file()}
        except OSError:
            continue
        for game in games:
            exe_name = str(game.get("exe", "")).strip()
            if not exe_name:
                continue
            stem = Path(exe_name).stem.lower()
            for candidate in (f"{stem}_d3d11.exe", exe_name.lower()):
                if candidate in files_lower:
                    return game, files_lower[candidate]
    return None, None


def scan_game_folder(game_dir: Path, games_db: Dict[str, Any]) -> DetectionResult:
    """Perform a strictly read-only scan and Game Doctor diagnostic of a game directory."""
    folder = Path(game_dir)
    notes: List[str] = []

    uplay_gen, dll_status = detect_uplay_generation(folder)
    matched_game, matched_exe = match_game_by_exe(folder, games_db)

    effective_dir = matched_exe.parent if matched_exe is not None else folder
    if uplay_gen is None and effective_dir != folder:
        uplay_gen, dll_status = detect_uplay_generation(effective_dir)

    if matched_exe is None and folder.is_dir():
        try:
            exes = sorted(
                (p for p in folder.iterdir() if p.is_file() and p.suffix.lower() == ".exe"),
                key=lambda p: p.stat().st_size,
                reverse=True,
            )
            if exes:
                matched_exe = exes[0]
        except OSError:
            pass

    arch = detect_pe_arch(matched_exe) if matched_exe else None

    # Read-only Game Doctor checks
    schema_val = validate_game_schema_json(effective_dir)
    config_present = check_config_files(effective_dir)
    dll_diags: List[DLLDiagnostic] = []
    files_map: Dict[str, Path] = {}
    if folder.is_dir():
        try:
            files_map.update({p.name.lower(): p for p in folder.iterdir() if p.is_file()})
        except OSError:
            pass
    if effective_dir.is_dir() and effective_dir != folder:
        try:
            files_map.update({p.name.lower(): p for p in effective_dir.iterdir() if p.is_file()})
        except OSError:
            pass
    for dll_name, present in dll_status.items():
        if present and dll_name.lower() in files_map:
            dll_diags.append(inspect_dll_signature_status(files_map[dll_name.lower()]))

    r1_r2_dlls_lower = {d.lower() for d in (*R1_DLLS, *R2_DLLS)}
    if arch in ("x86", "x64"):
        exe_arch_label = matched_exe.name if matched_exe is not None else "executable"
        for diag in dll_diags:
            if (
                diag.filename.lower() in r1_r2_dlls_lower
                and diag.arch in ("x86", "x64")
                and diag.arch != arch
            ):
                notes.append(
                    f"PE architecture mismatch: {exe_arch_label} is {arch}, "
                    f"but loader DLL {diag.filename} is {diag.arch}."
                )

    if uplay_gen == "ORBIT":
        notes.append("Detected legacy ubiorbitapi_r2_loader.dll (unsupported by LumaPlay and Mini_Uplay_API_Emu).")
    if effective_dir.is_dir():
        from core.pe_detector import _detect_side_loaded_detours

        detours = _detect_side_loaded_detours(matched_exe, effective_dir)
        if detours:
            notes.append(
                f"Detected side-loaded Uplay detour ({', '.join(detours)}); "
                "LumaPlay will receive 0 calls — use Light Proxy mode."
            )
    if matched_game and arch and matched_game.get("arch") and arch != matched_game.get("arch"):
        notes.append(f"Detected PE arch ({arch}) differs from database arch ({matched_game.get('arch')}).")
    if not matched_game:
        notes.append("No executable match found in games_db.json; use '+ Add / Fetch Game Schema...' or select manually.")
    if schema_val.present and not schema_val.valid:
        notes.append(f"achievements_schema.json issue: {schema_val.error}")
    elif schema_val.present:
        notes.append(f"achievements_schema.json valid ({schema_val.achievement_count} entries).")

    # Check known strict DLL signature-verification executables (AW Next #213)
    if matched_exe and matched_exe.name.lower() in STRICT_DLL_SIGNATURE_EXES:
        notes.append(
            f"{matched_exe.name} enforces strict DLL digital signature checks; replacement R1 DLLs "
            "fail with 'Error checking DLL signature'. Prefer LumaPlay (R1 Registry) adapter."
        )

    # Check loader log bloat (> 25 MB advisory; read-only stat)
    if folder.is_dir():
        for log_name in ("upc_r1.log", "upc_r2.log"):
            log_path = folder / log_name
            if log_path.is_file():
                try:
                    log_size = log_path.stat().st_size
                    if log_size >= LARGE_LOG_THRESHOLD_BYTES:
                        mb = log_size / (1024.0 * 1024.0)
                        notes.append(
                            f"{log_name} is {mb:.1f} MB (> 25 MB); loader logs append indefinitely. "
                            "Hub reads logs incrementally without modifying game files."
                        )
                except OSError:
                    pass

    # Build concise Game Doctor diagnostic summary
    matched_label = matched_game["name"] if matched_game else "Unmatched Game"
    exe_label = matched_exe.name if matched_exe else "None"
    dll_summary = (
        "; ".join(f"{d.filename} [{d.arch or '?'} | {d.signature_status}]" for d in dll_diags)
        if dll_diags
        else "None detected"
    )
    present_cfgs = [k for k, v in config_present.items() if v]
    cfg_summary = ", ".join(present_cfgs) if present_cfgs else "None"
    if not schema_val.present:
        schema_summary = "Not present"
    elif schema_val.valid:
        schema_summary = f"Valid ({schema_val.achievement_count} entries)"
    else:
        schema_summary = f"INVALID ({schema_val.error})"

    doctor_summary = (
        f"Game: {matched_label} ({exe_label}) | PE Arch: {arch or 'Unknown'} | Uplay Gen: {uplay_gen or 'Unknown'}\n"
        f"DLL Diagnostics: {dll_summary}\n"
        f"Configs/Logs Present: {cfg_summary} | achievements_schema.json: {schema_summary}"
    )

    return DetectionResult(
        game_dir=folder,
        matched_game=matched_game,
        matched_exe=matched_exe,
        arch=arch,
        uplay_gen=uplay_gen,
        dll_status=dll_status,
        notes=notes,
        schema_validation=schema_val,
        dll_diagnostics=dll_diags,
        config_files_present=config_present,
        doctor_summary=doctor_summary,
    )


def discover_installed_ubisoft_games(
    registry_reader: Any = None,
    verify_exists: bool = True,
) -> List[Dict[str, Any]]:
    """Read-only discovery of installed Ubisoft Connect products via Registry Installs.

    Filters out stale Registry entries whose `InstallDir` no longer exists on disk
    when `verify_exists=True`.
    """
    from core.ubisoft_cache import get_installed_ubisoft_products

    products = get_installed_ubisoft_products(
        registry_reader=registry_reader,
        verify_exists=verify_exists,
    )
    return [
        {
            "uplay_id": p.uplay_id,
            "install_dir": str(p.install_dir),
            "exists_on_disk": p.exists_on_disk,
        }
        for p in products
    ]


@dataclass(frozen=True)
class AWCompatibilityReport:
    """Read-only compatibility diagnostic for Achievement Watcher 1.6.8 & AW Next."""

    aw_168_detected: bool
    aw_next_detected: bool
    aw_168_lumaplay_enabled: Optional[bool]
    aw_next_lumaplay_enabled: Optional[bool]
    warnings: Tuple[str, ...] = ()


def _read_aw_lumaplay_toggle(options_ini: Path, default_if_missing: bool) -> Optional[bool]:
    if not options_ini.is_file():
        return None
    parser = configparser.ConfigParser()
    try:
        parser.read(options_ini, encoding="utf-8-sig")
    except (OSError, configparser.Error):
        return default_if_missing
    for section in parser.sections():
        if section.lower() == "achievement_source":
            for k, v in parser.items(section):
                if k.lower() == "lumaplay":
                    return v.strip().lower() in ("1", "true", "yes", "on")
    return default_if_missing


def diagnose_aw_compatibility(
    appdata_root: Optional[Path] = None,
    *,
    mirror_goldberg: bool = True,
) -> AWCompatibilityReport:
    """Strictly read-only diagnostic inspecting AW 1.6.8 and AW Next configs for bridge pitfalls."""
    if appdata_root is None:
        env_appdata = os.environ.get("APPDATA")
        base = Path(env_appdata) if env_appdata else Path.home() / "AppData" / "Roaming"
    else:
        base = Path(appdata_root)

    aw168_dir = base / "Achievement Watcher"
    awnext_dir = base / "Achievement Watcher Next"
    aw168_ini = aw168_dir / "cfg" / "options.ini"
    awnext_ini = awnext_dir / "cfg" / "options.ini"

    aw168_present = aw168_dir.is_dir() or aw168_ini.is_file()
    awnext_present = awnext_dir.is_dir() or awnext_ini.is_file()

    # Original AW 1.6.8 fallback bug sets lumaPlay=true when key is omitted on load; AW Next defaults true.
    aw168_lp = _read_aw_lumaplay_toggle(aw168_ini, default_if_missing=True) if aw168_present else None
    awnext_lp = _read_aw_lumaplay_toggle(awnext_ini, default_if_missing=True) if awnext_present else None

    warnings: List[str] = []
    if aw168_present and not mirror_goldberg:
        warnings.append(
            "Achievement Watcher 1.6.8 detected, but 'Mirror to Goldberg SteamEmu Saves' is OFF. "
            "AW 1.6.8 does not watch %APPDATA%\\GSE Saves by default — enable mirroring for live toasts."
        )
    if awnext_present and awnext_lp is True:
        warnings.append(
            "Achievement Watcher Next has the built-in LumaPlay source enabled. When bridging LumaPlay "
            "to GSE Saves, disable LumaPlay in AW Next (or blacklist UPLAY<id>) to avoid duplicate game tiles."
        )
    if aw168_present and aw168_lp is True:
        warnings.append(
            "Achievement Watcher 1.6.8 has lumaPlay=true. Disable it in AW 1.6.8 options.ini when using "
            "the GSE Bridge to avoid duplicate UPLAY<id> tiles and AW 1.6.8's scanLegit() error."
        )

    return AWCompatibilityReport(
        aw_168_detected=aw168_present,
        aw_next_detected=awnext_present,
        aw_168_lumaplay_enabled=aw168_lp,
        aw_next_lumaplay_enabled=awnext_lp,
        warnings=tuple(warnings),
    )


@dataclass(frozen=True)
class EmulatorSaveSourcesReport:
    """Strictly read-only detection summary of local Uplay/Ubisoft emulator save sources."""

    rune_uplay_detected: bool
    rune_uplay_dir: Path
    rune_achievements_detected: bool
    rune_achievements_dir: Path
    goldberg_uplay_detected: bool
    goldberg_uplay_dir: Path
    r1_uplay_detected: bool
    r1_uplay_dir: Path
    lumaplay_detected: bool
    lumaplay_registry_key: str = r"HKCU\Software\LumaPlay"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rune_uplay": {
                "detected": self.rune_uplay_detected,
                "path": str(self.rune_uplay_dir),
                "achievements_detected": self.rune_achievements_detected,
                "achievements_path": str(self.rune_achievements_dir),
            },
            "goldberg_uplay": {
                "detected": self.goldberg_uplay_detected,
                "path": str(self.goldberg_uplay_dir),
            },
            "r1_uplay": {
                "detected": self.r1_uplay_detected,
                "path": str(self.r1_uplay_dir),
            },
            "lumaplay": {
                "detected": self.lumaplay_detected,
                "registry_key": self.lumaplay_registry_key,
            },
        }


def _probe_lumaplay_registry_readonly(registry_reader: Any = None) -> bool:
    """Check whether `HKCU\\Software\\LumaPlay` exists strictly read-only (`winreg.KEY_READ`)."""
    subkey = r"Software\LumaPlay"
    if registry_reader is not None:
        if hasattr(registry_reader, "key_exists"):
            try:
                return bool(registry_reader.key_exists("HKCU", subkey))
            except TypeError:
                return bool(registry_reader.key_exists(subkey))
        if hasattr(registry_reader, "enum_subkeys"):
            try:
                parent_subs = registry_reader.enum_subkeys("HKCU", "Software")
                child_subs = registry_reader.enum_subkeys("HKCU", subkey)
            except TypeError:
                parent_subs = registry_reader.enum_subkeys("Software")
                child_subs = registry_reader.enum_subkeys(subkey)
            if any(str(s).strip().lower() == "lumaplay" for s in (parent_subs or [])):
                return True
            if child_subs:
                return True
        if hasattr(registry_reader, "enum_values"):
            try:
                vals = registry_reader.enum_values(subkey)
                if vals:
                    return True
            except TypeError:
                pass
        return False

    if winreg is None or sys.platform != "win32":
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ):
            return True
    except OSError:
        return False


def detect_emulator_save_sources(
    documents_dir: Optional[Path | str] = None,
    appdata_root: Optional[Path | str] = None,
    registry_reader: Any = None,
) -> EmulatorSaveSourcesReport:
    """Strictly read-only auto-detection of RUNE, Goldberg UplayEmu, R1 UplayEmu, and LumaPlay save sources."""
    from adapters.rune_uplay import default_rune_uplay_root, resolve_documents_dir

    if documents_dir is not None:
        docs_base = Path(documents_dir)
        rune_uplay_dir = docs_base / "RUNE" / "Ubisoft Connect"
        rune_achievements_dir = rune_uplay_dir / "achievements"
    else:
        docs_base = resolve_documents_dir()
        rune_achievements_dir = default_rune_uplay_root()
        rune_uplay_dir = docs_base / "RUNE" / "Ubisoft Connect"

    if appdata_root is not None:
        appdata_base = Path(appdata_root)
    else:
        env_appdata = os.environ.get("APPDATA")
        appdata_base = Path(env_appdata) if env_appdata else Path.home() / "AppData" / "Roaming"

    goldberg_dir = appdata_base / "Goldberg UplayEmu Saves"
    r1_dir = appdata_base / "R1 UplayEmu Saves"

    rune_ach_present = rune_achievements_dir.is_dir()
    rune_present = rune_uplay_dir.is_dir() or rune_ach_present
    goldberg_present = goldberg_dir.is_dir()
    r1_present = r1_dir.is_dir()
    lumaplay_present = _probe_lumaplay_registry_readonly(registry_reader)

    return EmulatorSaveSourcesReport(
        rune_uplay_detected=rune_present,
        rune_uplay_dir=rune_uplay_dir,
        rune_achievements_detected=rune_ach_present,
        rune_achievements_dir=rune_achievements_dir,
        goldberg_uplay_detected=goldberg_present,
        goldberg_uplay_dir=goldberg_dir,
        r1_uplay_detected=r1_present,
        r1_uplay_dir=r1_dir,
        lumaplay_detected=lumaplay_present,
    )


# --- v1.3.0: Achievement Watcher Next "Uplay fix" coexistence check ---

AW_NEXT_BACKUP_DIR_NAME = ".aw-backups"
# AW Next's optional "achievement proxy" (built from this project's native_proxy/) keeps its snapshots here.
AW_NEXT_PROXY_BACKUP_DIR_NAME = ".aw-uplay-proxy-backups"
_AW_PROXY_INI_KEY_RE = re.compile(rb"(?im)^[ \t]*RawUnmappedIds[ \t]*=")
_AW_PROXY_LOADER_TO_ORIG = {
    "uplay_r1_loader.dll": "uplay_r1_orig32.dll",
    "uplay_r1_loader64.dll": "uplay_r1_orig64.dll",
    "upc_r1_loader.dll": "uplay_r1_orig32.dll",
    "upc_r1_loader64.dll": "uplay_r1_orig64.dll",
    "upc_r2_loader.dll": "uplay_r2_orig32.dll",
    "upc_r2_loader64.dll": "uplay_r2_orig64.dll",
    "uplay_r2_loader.dll": "uplay_r2_orig32.dll",
    "uplay_r2_loader64.dll": "uplay_r2_orig64.dll",
}


@dataclass(frozen=True)
class AwNextUplayFixReport:
    """Read-only evidence that AW Next's own Uplay fix was applied to this game folder."""

    detected: bool
    backup_dirs: Tuple[Path, ...] = ()
    backed_up_files: Tuple[str, ...] = ()
    replaced_loaders: Tuple[str, ...] = ()
    message: str = ""
    proxy_installed: bool = False  # AW Next's achievement proxy is active (not its Goldberg fix)


def detect_aw_next_uplay_fix(
    game_dir: Path | str,
    exe_dir: Optional[Path | str] = None,
) -> AwNextUplayFixReport:
    """Look for AW Next's `.aw-backups\\` folder next to the game EXE or in the game root.

    AW Next keeps the original DLLs it replaces in `.aw-backups`. If a backed-up name is a
    Ubisoft loader that still exists in the EXE folder with different content, AW's loader
    is the one currently active. Running the Hub's capture engine on top would make two
    tools write unlocks for the same game, so callers should warn and let the user pick one.

    Also recognises AW Next's achievement proxy: a loader whose original sits beside it as
    `uplay_r<1|2>_orig<32|64>.dll`, plus a `uplay_ach_map.ini` with `RawUnmappedIds`. The Hub uses
    the same file names but never writes that key, so its own proxy is not mistaken for AW's.
    Never modifies anything.
    """
    roots: List[Path] = []
    for raw in (exe_dir, game_dir):
        if raw is None:
            continue
        p = Path(raw)
        if p not in roots:
            roots.append(p)

    backup_dirs: List[Path] = []
    names: List[str] = []
    replaced: List[str] = []
    loader_names = {n.lower() for n in (*R1_DLLS, *R2_DLLS, *ORBIT_DLLS)}
    loader_names.update({"uplay_r1.dll", "uplay_r164.dll", "upc_r1_loader.dll", "upc_r1_loader64.dll"})

    for root in roots:
        cand = root / AW_NEXT_BACKUP_DIR_NAME
        try:
            if not cand.is_dir() or cand.is_symlink():
                continue
            entries = sorted(e for e in cand.iterdir() if e.is_file())
        except OSError:
            continue
        backup_dirs.append(cand)
        for entry in entries[:64]:
            if entry.name not in names:
                names.append(entry.name)
            if entry.name.lower() not in loader_names:
                continue
            live = root / entry.name
            try:
                if live.is_file() and (
                    live.stat().st_size != entry.stat().st_size
                    or live.read_bytes() != entry.read_bytes()
                ):
                    if entry.name not in replaced:
                        replaced.append(entry.name)
            except OSError:
                continue

    proxied: List[str] = []
    proxy_dirs: List[Path] = []
    for root in roots:
        try:
            cand = root / AW_NEXT_PROXY_BACKUP_DIR_NAME
            if cand.is_dir() and not cand.is_symlink():
                proxy_dirs.append(cand)
            map_ini = root / "uplay_ach_map.ini"
            if not map_ini.is_file() or not _AW_PROXY_INI_KEY_RE.search(map_ini.read_bytes()):
                continue
            for loader, orig in _AW_PROXY_LOADER_TO_ORIG.items():
                if loader not in proxied and (root / loader).is_file() and (root / orig).is_file():
                    proxied.append(loader)
        except OSError:
            continue

    if proxied:
        return AwNextUplayFixReport(
            detected=True,
            backup_dirs=tuple(backup_dirs + proxy_dirs),
            backed_up_files=tuple(names),
            replaced_loaders=tuple(dict.fromkeys(replaced + proxied)),
            message=(
                "Achievement Watcher Next's achievement proxy is already installed in this game "
                f"({', '.join(proxied)}). It is built from this project and records the same unlocks, so the "
                "Hub setup is not needed here. To use the Hub instead, turn the proxy off in AW Next first; "
                "that lets AW Next restore the original loader from its own backup."
            ),
            proxy_installed=True,
        )

    if not backup_dirs:
        return AwNextUplayFixReport(detected=False)

    detail = f" AW-replaced loader(s): {', '.join(replaced)}." if replaced else ""
    message = (
        f"Achievement Watcher Next's Uplay fix looks applied to this game "
        f"('{AW_NEXT_BACKUP_DIR_NAME}' found in {', '.join(str(d.parent) for d in backup_dirs)}).{detail} "
        "Using it together with the Hub's capture engine means two tools record the same unlocks "
        "(possible duplicate popups). Pick one: restore AW's fix from AW Next, or skip the Hub setup."
    )
    return AwNextUplayFixReport(
        detected=True,
        backup_dirs=tuple(backup_dirs),
        backed_up_files=tuple(names),
        replaced_loaders=tuple(replaced),
        message=message,
    )
