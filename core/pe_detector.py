"""Pure-Python (struct-only) PE inspector for Ubisoft game folders and loader DLLs.

Inspects Windows PE32 / PE32+ executables and DLLs before deployment with zero
external dependencies:
- Parses Static Import Table (DataDirectory[1]) and Delay Import Table
  (DataDirectory[13]) of the main game executable so unused/stray DLLs in the
  game folder never mislead API detection.
- Detects PE architecture (x86 / x64), imported Ubisoft loader(s), exact
  imported UPLAY_* / UPC_* functions, and the game's API profile:
    * "r1_2011_orbit" — ubiorbitapi_r2_loader + uplay_r1_loader (UPLAY_Init / UPLAY_ACH_Write)
    * "r1_2013"       — uplay_r1_loader with UPLAY_Startup
    * "r1_2018"       — uplay_r1_loader with UPLAY_Start / UPLAY_StartCN
    * "upc_r1"        — upc_r1_loader / upc_r1_loader64
    * "upc_r2"        — upc_r2_loader / upc_r2_loader64 / uplay_r2_loader*
- Inspects existing loader DLLs in the game folder and flags each as
  "CLEAN_ORIGINAL" or "CRACK/MODIFIED" using:
    * Authenticode Security Directory presence + "Ubisoft" in certificate
    * Forwarded exports count == 0 (rejects RELOADED-style forwarded proxies)
    * Static imports include ADVAPI32.dll
- Validates candidate UbiAPI.dll files (InternalName uplay_r1.dll or
  uplay_r164.dll, >= 100 exports, Ubisoft signed, matching arch) before
  deployment into LumaPlayFiles.
"""

from __future__ import annotations

import hashlib
import mmap
import os
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from core.runtime_paths import resolve_runtime_root

# PE constants
PE_MACHINE_X86 = 0x014C
PE_MACHINE_X64 = 0x8664
PE32_MAGIC = 0x10B
PE32PLUS_MAGIC = 0x20B
IMAGE_FILE_DLL = 0x2000

# Data directory indices
DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_RESOURCE = 2
DIR_SECURITY = 4
DIR_DELAY_IMPORT = 13

RT_VERSION = 16

# Safety bounds against malformed/crafted PE files
MAX_SECTIONS = 256
MAX_IMPORT_DESCRIPTORS = 4096
MAX_THUNKS_PER_DLL = 65536
MAX_EXPORTS = 65536
MAX_RESOURCE_DEPTH = 6

# Recognized Ubisoft loader DLL filenames (lowercase)
ORBIT_LOADER_NAMES = frozenset(
    {
        "ubiorbitapi_r2_loader.dll",
        "ubiorbitapi_r2_loader64.dll",
    }
)
UPLAY_R1_LOADER_NAMES = frozenset(
    {
        "uplay_r1_loader.dll",
        "uplay_r1_loader64.dll",
    }
)
UPC_R1_LOADER_NAMES = frozenset(
    {
        "upc_r1_loader.dll",
        "upc_r1_loader64.dll",
    }
)
UPC_R2_LOADER_NAMES = frozenset(
    {
        "upc_r2_loader.dll",
        "upc_r2_loader64.dll",
        "uplay_r2_loader.dll",
        "uplay_r2_loader64.dll",
    }
)
ALL_UBISOFT_LOADER_NAMES = (
    ORBIT_LOADER_NAMES | UPLAY_R1_LOADER_NAMES | UPC_R1_LOADER_NAMES | UPC_R2_LOADER_NAMES
)

# Profile identifiers
PROFILE_R1_2011_ORBIT = "r1_2011_orbit"
PROFILE_R1_2013 = "r1_2013"
PROFILE_R1_2018 = "r1_2018"
PROFILE_UPC_R1 = "upc_r1"
PROFILE_UPC_R2 = "upc_r2"
PROFILE_ORBIT_ONLY = "orbit_only"
PROFILE_R1_UNKNOWN = "r1_unknown"
PROFILE_NONE = "none"

# Loader DLL inspection verdicts
DLL_STATUS_CLEAN_ORIGINAL = "CLEAN_ORIGINAL"
DLL_STATUS_CRACK_MODIFIED = "CRACK/MODIFIED"
DLL_STATUS_INVALID_PE = "INVALID_PE"

# UbiAPI.dll validation constants
VALID_UBIAPI_INTERNAL_NAMES = frozenset(
    {
        "uplay_r1.dll",
        "uplay_r164.dll",
        "ubisoft connect api r1",
        "uplay api r1",
    }
)
_UBIAPI_ARCH_SPECIFIC_NAMES = {
    "uplay_r1.dll": "x86",
    "uplay_r164.dll": "x64",
}
MIN_UBIAPI_EXPORTS = 100

# Non-game helper executable name patterns deprioritized during folder scanning
_ANTI_CHEAT_DIRS = {"easyanticheat": "Easy Anti-Cheat", "easyanticheat_eos": "Easy Anti-Cheat", "battleye": "BattlEye"}
_ANTI_CHEAT_FILES = {
    "start_protected_game.exe": "Easy Anti-Cheat",
    "beservice.exe": "BattlEye",
    "beservice_x64.exe": "BattlEye",
}
_BIN_DIR_NAMES = frozenset({"bin", "bin_plus", "binaries", "win64", "win32", "x64", "x86", "system"})


def find_anti_cheat(folder: Path, exe_dir: Path) -> Optional[str]:
    """Name of the anti-cheat beside the game, or None. Every setup path must refuse such a game."""
    roots = {folder, exe_dir}
    if exe_dir.name.lower() in _BIN_DIR_NAMES:
        roots.add(exe_dir.parent)
    for root in roots:
        try:
            entries = list(root.iterdir())
        except OSError:
            continue
        for entry in entries:
            low = entry.name.lower()
            hit = _ANTI_CHEAT_DIRS.get(low) if entry.is_dir() else _ANTI_CHEAT_FILES.get(low)
            if hit:
                return hit
    return None


def anti_cheat_block_reason(folder: Path, exe_dir: Path) -> Optional[str]:
    """Message for a setup refused because of anti-cheat, or None if the game may be set up."""
    name = find_anti_cheat(folder, exe_dir)
    return f"{name} found in this game. The Hub does not add files to it: that can lead to a ban." if name else None


_IGNORED_EXE_SUBSTRINGS = (
    "unins",
    "uninstall",
    "dxsetup",
    "vcredist",
    "redist",
    "ubisoftconnect",
    "uplayinstaller",
    "lumaplay",
    "crashreport",
    "crashhandler",
    "crashdump",
    "easyanticheat",
    "battleye",
    "beservice",
    "dotNetFx",
    "ndp4",
    "directx",
    "punkbuster",
    "pbsvc",
    "gu.exe",
    "updater",
    "editor",
    "benchmark",
    "launcher",
    "gdf",
    "firewall",
    "setup",
    "install",
    "config",
    "ige_",
    "wpf",
    "injector",
    "quicksfv",
)
# Helper EXEs matched by prefix only, so a game merely containing the word is not skipped.
_IGNORED_EXE_PREFIXES = ("verify", "unins", "lumaplay", "checksum")

# Non-game support/redist subdirectories skipped during EXE and loader scanning
_IGNORED_SCAN_DIRS = frozenset(
    {
        "_redist",
        "redist",
        "_commonredist",
        "support",
        "directx",
        "vcredist",
        "dotnet",
        "nodvd",
        "md5",
        "__pycache__",
    }
)

# Suspicious PE section prefixes commonly emitted by scene cracks / packers
_SUSPICIOUS_CRACK_SECTION_PREFIXES = (
    ".3dm",
    ".rld",
    ".vmp",
    ".upx",
    ".themida",
    ".enigma",
    ".aspack",
    ".newit",
    ".ali213",
)

# ALI213 emulator fingerprints (VMProtect-packed loader that refuses module renaming)
_ALI213_SECTION_PREFIXES = (".ali213",)
_ALI213_SIGNATURE_EXPORTS = frozenset({"THEGFW"})

# Companion side-loaded Uplay detour / emulator DLL names (e.g. binkw64.dll -> codex.dll)
_SIDE_LOADED_DETOUR_DLLS = frozenset(
    {
        "codex.dll",
        "codex64.dll",
        "3dmgame.dll",
        "ali213.dll",
    }
)

_COMMON_SIDELOAD_HOST_DLLS = (
    "binkw64.dll",
    "binkw32.dll",
    "bink2w64.dll",
    "bink2w32.dll",
    "dbghelp.dll",
    "dbghelp64.dll",
    "winmm.dll",
    "version.dll",
    "dinput8.dll",
    "dsound.dll",
    "dxgi.dll",
    "xinput1_3.dll",
)


@dataclass(frozen=True)
class PESection:
    """Single PE section header."""

    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_ptr: int


@dataclass(frozen=True)
class ParsedPE:
    """Parsed structural view of a Windows PE32 / PE32+ binary."""

    path: Path
    is_pe: bool
    arch: Optional[str] = None  # "x86" | "x64" | None
    is_dll: bool = False
    machine: Optional[int] = None
    timestamp: Optional[int] = None
    image_base: int = 0
    sections: Tuple[PESection, ...] = ()
    static_imports: Dict[str, List[str]] = field(default_factory=dict)
    delay_imports: Dict[str, List[str]] = field(default_factory=dict)
    export_names: List[str] = field(default_factory=list)
    export_count: int = 0
    forwarded_exports: List[str] = field(default_factory=list)
    forwarded_export_count: int = 0
    has_security_directory: bool = False
    security_directory_size: int = 0
    has_ubisoft_signature: bool = False
    version_strings: Dict[str, str] = field(default_factory=dict)
    error: Optional[str] = None

    @property
    def internal_name(self) -> Optional[str]:
        return self.version_strings.get("InternalName")


@dataclass(frozen=True)
class ExeImportReport:
    """API classification derived strictly from a game executable's import tables."""

    exe_path: Path
    is_valid_pe: bool
    arch: Optional[str]
    profile: str
    imported_loaders: List[str] = field(default_factory=list)
    static_imported_loaders: List[str] = field(default_factory=list)
    delay_imported_loaders: List[str] = field(default_factory=list)
    imported_uplay_functions: List[str] = field(default_factory=list)
    loader_functions: Dict[str, List[str]] = field(default_factory=dict)
    error: Optional[str] = None


@dataclass(frozen=True)
class LoaderDLLInspection:
    """Integrity/cleanliness verdict for an existing Ubisoft loader DLL."""

    path: Path
    filename: str
    status: str  # "CLEAN_ORIGINAL" | "CRACK/MODIFIED" | "INVALID_PE"
    is_clean_original: bool
    arch: Optional[str]
    has_security_directory: bool
    has_ubisoft_signature: bool
    export_count: int
    forwarded_export_count: int
    forwarded_exports: List[str] = field(default_factory=list)
    imports_advapi32: bool = False
    static_import_dlls: List[str] = field(default_factory=list)
    internal_name: Optional[str] = None
    reasons: List[str] = field(default_factory=list)
    imported_by_exe: Optional[bool] = None
    is_ali213_emulator: bool = False


@dataclass(frozen=True)
class UbiAPIValidationResult:
    """Validation result for a candidate UbiAPI.dll (uplay_r1.dll / uplay_r164.dll)."""

    path: Path
    valid: bool
    arch: Optional[str]
    internal_name: Optional[str]
    export_count: int
    forwarded_export_count: int
    has_ubisoft_signature: bool
    reasons: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class GameFolderInspection:
    """Complete pre-deployment PE inspection result for a Ubisoft game folder."""

    game_dir: Path
    main_exe: Optional[Path]
    exe_report: Optional[ExeImportReport]
    arch: Optional[str]
    profile: str
    recommended_loader_asset: Optional[str]
    folder_loaders: List[LoaderDLLInspection] = field(default_factory=list)
    unused_folder_dlls: List[Path] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    side_loaded_detours: List[str] = field(default_factory=list)


def _read_c_string(data: bytes, offset: Optional[int], max_len: int = 512) -> Optional[str]:
    if offset is None or offset < 0 or offset >= len(data):
        return None
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        return None
    return data[offset:end].decode("ascii", errors="replace")


def _rva_to_offset(rva: int, sections: Sequence[PESection]) -> Optional[int]:
    if rva <= 0:
        return None
    for sec in sections:
        span = max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= rva < sec.virtual_address + span:
            rel = rva - sec.virtual_address
            if rel < sec.raw_size:
                return sec.raw_ptr + rel
            return None
    return None


def _parse_thunk_table(
    data: bytes,
    table_rva: int,
    is_pe64: bool,
    sections: Sequence[PESection],
    image_base: int = 0,
    values_are_va: bool = False,
) -> List[str]:
    table_off = _rva_to_offset(table_rva, sections)
    if table_off is None:
        return []
    entry_size = 8 if is_pe64 else 4
    fmt = "<Q" if is_pe64 else "<I"
    ordinal_flag = 0x8000000000000000 if is_pe64 else 0x80000000

    functions: List[str] = []
    pos = table_off
    for _ in range(MAX_THUNKS_PER_DLL):
        if pos + entry_size > len(data):
            break
        val = struct.unpack_from(fmt, data, pos)[0]
        pos += entry_size
        if val == 0:
            break
        if val & ordinal_flag:
            continue
        name_rva = (val - image_base) if (values_are_va and val >= image_base) else val
        hint_name_off = _rva_to_offset(name_rva, sections)
        if hint_name_off is None or hint_name_off + 2 >= len(data):
            continue
        fn_name = _read_c_string(data, hint_name_off + 2)
        if fn_name:
            functions.append(fn_name)
    return functions


def _parse_static_imports(
    data: bytes,
    imp_rva: int,
    is_pe64: bool,
    sections: Sequence[PESection],
) -> Dict[str, List[str]]:
    imports: Dict[str, List[str]] = {}
    if not imp_rva:
        return imports
    desc_off = _rva_to_offset(imp_rva, sections)
    if desc_off is None:
        return imports

    pos = desc_off
    for _ in range(MAX_IMPORT_DESCRIPTORS):
        if pos + 20 > len(data):
            break
        oft, _ts, _fc, name_rva, ft = struct.unpack_from("<IIIII", data, pos)
        pos += 20
        if oft == 0 and name_rva == 0 and ft == 0:
            break
        dll_name = _read_c_string(data, _rva_to_offset(name_rva, sections))
        if not dll_name:
            continue
        thunk_rva = oft if oft != 0 else ft
        funcs = _parse_thunk_table(data, thunk_rva, is_pe64, sections) if thunk_rva else []
        imports.setdefault(dll_name, []).extend(funcs)
    return imports


def _parse_delay_imports(
    data: bytes,
    delay_rva: int,
    is_pe64: bool,
    image_base: int,
    sections: Sequence[PESection],
) -> Dict[str, List[str]]:
    imports: Dict[str, List[str]] = {}
    if not delay_rva:
        return imports
    desc_off = _rva_to_offset(delay_rva, sections)
    if desc_off is None:
        return imports

    pos = desc_off
    for _ in range(MAX_IMPORT_DESCRIPTORS):
        if pos + 32 > len(data):
            break
        attrs, name_ptr, _hmod, _iat, int_ptr, _biat, _uiat, _ts = struct.unpack_from(
            "<IIIIIIII", data, pos
        )
        pos += 32
        if name_ptr == 0 and int_ptr == 0:
            break
        uses_rva = bool(attrs & 1)
        if uses_rva:
            name_rva = name_ptr
            int_rva = int_ptr
        else:
            name_rva = name_ptr - image_base if name_ptr >= image_base else 0
            int_rva = int_ptr - image_base if int_ptr >= image_base else 0
        dll_name = _read_c_string(data, _rva_to_offset(name_rva, sections))
        if not dll_name:
            continue
        funcs = (
            _parse_thunk_table(
                data,
                int_rva,
                is_pe64,
                sections,
                image_base=image_base,
                values_are_va=not uses_rva,
            )
            if int_rva
            else []
        )
        imports.setdefault(dll_name, []).extend(funcs)
    return imports


def _parse_exports(
    data: bytes,
    exp_rva: int,
    exp_size: int,
    sections: Sequence[PESection],
) -> Tuple[List[str], int, List[str]]:
    if not exp_rva or exp_size <= 0:
        return [], 0, []
    exp_off = _rva_to_offset(exp_rva, sections)
    if exp_off is None or exp_off + 40 > len(data):
        return [], 0, []

    num_funcs, num_names, funcs_rva, names_rva, _ords_rva = struct.unpack_from(
        "<IIIII", data, exp_off + 20
    )
    num_funcs = min(num_funcs, MAX_EXPORTS)
    num_names = min(num_names, MAX_EXPORTS)

    export_names: List[str] = []
    if num_names and names_rva:
        names_off = _rva_to_offset(names_rva, sections)
        if names_off is not None:
            for idx in range(num_names):
                entry_pos = names_off + idx * 4
                if entry_pos + 4 > len(data):
                    break
                nrva = struct.unpack_from("<I", data, entry_pos)[0]
                name = _read_c_string(data, _rva_to_offset(nrva, sections))
                if name:
                    export_names.append(name)

    non_zero_funcs = 0
    forwarded_exports: List[str] = []
    if num_funcs and funcs_rva:
        funcs_off = _rva_to_offset(funcs_rva, sections)
        if funcs_off is not None:
            exp_end = exp_rva + exp_size
            for idx in range(num_funcs):
                entry_pos = funcs_off + idx * 4
                if entry_pos + 4 > len(data):
                    break
                frva = struct.unpack_from("<I", data, entry_pos)[0]
                if frva == 0:
                    continue
                non_zero_funcs += 1
                if exp_rva <= frva < exp_end:
                    target = _read_c_string(data, _rva_to_offset(frva, sections))
                    forwarded_exports.append(target or f"rva:0x{frva:x}")

    export_count = non_zero_funcs if non_zero_funcs > 0 else len(export_names)
    return export_names, export_count, forwarded_exports


def _parse_security_directory(
    data: bytes,
    sec_file_offset: int,
    sec_size: int,
) -> Tuple[bool, int, bool]:
    # Note: DataDirectory[4] uses a raw FILE OFFSET, not an RVA.
    if sec_file_offset <= 0 or sec_size < 8 or sec_file_offset + sec_size > len(data):
        return False, 0, False

    blob = data[sec_file_offset : sec_file_offset + sec_size]
    lower_blob = blob.lower()
    has_ubi = (b"ubisoft" in lower_blob) or ("ubisoft".encode("utf-16le") in lower_blob)
    return True, sec_size, has_ubi


def _align4(pos: int) -> int:
    return (pos + 3) & ~3


def _read_utf16le_z(buf: bytes, pos: int, limit: int) -> Tuple[str, int]:
    """Read a null-terminated UTF-16LE string and return (text, next_pos)."""
    cur = pos
    while cur + 2 <= limit:
        if buf[cur] == 0 and buf[cur + 1] == 0:
            text = buf[pos:cur].decode("utf-16le", errors="replace")
            return text, cur + 2
        cur += 2
    return buf[pos:limit].decode("utf-16le", errors="replace"), limit


def _parse_vs_versioninfo(blob: bytes) -> Dict[str, str]:
    """Parse StringFileInfo key/value strings from a Windows VS_VERSIONINFO blob."""
    result: Dict[str, str] = {}
    if len(blob) < 6:
        return result

    def walk_node(start: int, end: int, parent_key: str = "") -> None:
        if start + 6 > end:
            return
        w_length, w_value_length, w_type = struct.unpack_from("<HHH", blob, start)
        if w_length < 6:
            return
        node_end = min(start + w_length, end)
        key, after_key = _read_utf16le_z(blob, start + 6, node_end)
        val_start = _align4(after_key)

        if key == "VS_VERSION_INFO":
            # Fixed value length is in bytes
            child_pos = _align4(val_start + w_value_length)
            while child_pos + 6 <= node_end:
                c_len = struct.unpack_from("<H", blob, child_pos)[0]
                if c_len < 6:
                    break
                walk_node(child_pos, min(child_pos + c_len, node_end), parent_key=key)
                child_pos = _align4(child_pos + c_len)
        elif key == "StringFileInfo":
            child_pos = val_start
            while child_pos + 6 <= node_end:
                c_len = struct.unpack_from("<H", blob, child_pos)[0]
                if c_len < 6:
                    break
                walk_node(child_pos, min(child_pos + c_len, node_end), parent_key=key)
                child_pos = _align4(child_pos + c_len)
        elif parent_key == "StringFileInfo":
            # Language/codepage StringTable
            child_pos = val_start
            while child_pos + 6 <= node_end:
                c_len = struct.unpack_from("<H", blob, child_pos)[0]
                if c_len < 6:
                    break
                walk_node(child_pos, min(child_pos + c_len, node_end), parent_key="StringTable")
                child_pos = _align4(child_pos + c_len)
        elif parent_key == "StringTable":
            # Individual String entry: wValueLength is in UTF-16 code units (WORDs) for text
            if w_type == 1 and val_start <= node_end:
                if w_value_length > 0:
                    val_end = min(val_start + w_value_length * 2, node_end)
                    val_text = (
                        blob[val_start:val_end]
                        .decode("utf-16le", errors="replace")
                        .rstrip("\x00")
                    )
                else:
                    val_text, _ = _read_utf16le_z(blob, val_start, node_end)
                if key and key not in result:
                    result[key] = val_text

    walk_node(0, len(blob))
    return result


def _parse_version_resource(
    data: bytes,
    res_rva: int,
    sections: Sequence[PESection],
) -> Dict[str, str]:
    if not res_rva:
        return {}
    res_base_off = _rva_to_offset(res_rva, sections)
    if res_base_off is None:
        return {}

    def walk_dir(dir_off: int, depth: int, in_version_branch: bool) -> Optional[bytes]:
        if depth > MAX_RESOURCE_DEPTH or dir_off + 16 > len(data):
            return None
        num_named, num_id = struct.unpack_from("<HH", data, dir_off + 12)
        total = min(num_named + num_id, 512)
        entry_pos = dir_off + 16
        for _ in range(total):
            if entry_pos + 8 > len(data):
                break
            name_or_id, offset_to_data = struct.unpack_from("<II", data, entry_pos)
            entry_pos += 8
            if depth == 0:
                # Top-level resource type: RT_VERSION (ID 16, high bit clear)
                if (name_or_id & 0x80000000) or name_or_id != RT_VERSION:
                    continue
                branch = True
            else:
                branch = in_version_branch
            if not branch:
                continue

            is_subdir = bool(offset_to_data & 0x80000000)
            rel_off = offset_to_data & 0x7FFFFFFF
            target_off = res_base_off + rel_off
            if is_subdir:
                found = walk_dir(target_off, depth + 1, True)
                if found is not None:
                    return found
            else:
                if target_off + 16 > len(data):
                    continue
                data_rva, data_size, _codepage, _reserved = struct.unpack_from(
                    "<IIII", data, target_off
                )
                raw_off = _rva_to_offset(data_rva, sections)
                if raw_off is not None and data_size > 0 and raw_off + data_size <= len(data):
                    return data[raw_off : raw_off + data_size]
        return None

    version_blob = walk_dir(res_base_off, 0, False)
    if not version_blob:
        return {}
    return _parse_vs_versioninfo(version_blob)


def _parse_pe_buffer(target: Path, data: Any) -> ParsedPE:
    """Parse a Windows PE32 / PE32+ buffer (`bytes` or read-only `mmap`)."""
    data_len = len(data)
    if data_len < 0x40 or data[:2] != b"MZ":
        return ParsedPE(path=target, is_pe=False, error="Missing MZ DOS header.")

    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > data_len or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return ParsedPE(path=target, is_pe=False, error="Missing PE signature.")

    machine, num_sections, timestamp, _sym_ptr, _num_syms, opt_size, characteristics = (
        struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    )
    if machine == PE_MACHINE_X86:
        arch: Optional[str] = "x86"
    elif machine == PE_MACHINE_X64:
        arch = "x64"
    else:
        arch = None
    is_dll = bool(characteristics & IMAGE_FILE_DLL)

    opt_off = pe_off + 24
    if opt_size < 2 or opt_off + opt_size > data_len:
        return ParsedPE(
            path=target,
            is_pe=False,
            arch=arch,
            is_dll=is_dll,
            machine=machine,
            error="Truncated optional header.",
        )

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == PE32_MAGIC:
        is_pe64 = False
        image_base = struct.unpack_from("<I", data, opt_off + 28)[0] if opt_size >= 32 else 0
        num_dd_off = opt_off + 92
        dd_off = opt_off + 96
    elif magic == PE32PLUS_MAGIC:
        is_pe64 = True
        image_base = struct.unpack_from("<Q", data, opt_off + 24)[0] if opt_size >= 32 else 0
        num_dd_off = opt_off + 108
        dd_off = opt_off + 112
    else:
        return ParsedPE(
            path=target,
            is_pe=False,
            arch=arch,
            is_dll=is_dll,
            machine=machine,
            error=f"Unsupported optional header magic: 0x{magic:x}",
        )

    num_dd = 0
    if num_dd_off + 4 <= opt_off + opt_size:
        num_dd = min(struct.unpack_from("<I", data, num_dd_off)[0], 16)

    data_dirs: List[Tuple[int, int]] = []
    for idx in range(num_dd):
        entry_off = dd_off + idx * 8
        if entry_off + 8 <= opt_off + opt_size:
            data_dirs.append(struct.unpack_from("<II", data, entry_off))
        else:
            data_dirs.append((0, 0))

    def get_dd(index: int) -> Tuple[int, int]:
        return data_dirs[index] if index < len(data_dirs) else (0, 0)

    sec_off = opt_off + opt_size
    sections: List[PESection] = []
    for idx in range(min(num_sections, MAX_SECTIONS)):
        s_pos = sec_off + idx * 40
        if s_pos + 40 > data_len:
            break
        raw_name = data[s_pos : s_pos + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        vsize, vrva, rsize, rptr = struct.unpack_from("<IIII", data, s_pos + 8)
        sections.append(
            PESection(
                name=raw_name,
                virtual_size=vsize,
                virtual_address=vrva,
                raw_size=rsize,
                raw_ptr=rptr,
            )
        )

    exp_rva, exp_size = get_dd(DIR_EXPORT)
    imp_rva, _imp_size = get_dd(DIR_IMPORT)
    res_rva, _res_size = get_dd(DIR_RESOURCE)
    sec_file_off, sec_dir_size = get_dd(DIR_SECURITY)
    delay_rva, _delay_size = get_dd(DIR_DELAY_IMPORT)

    static_imports = _parse_static_imports(data, imp_rva, is_pe64, sections)
    delay_imports = _parse_delay_imports(data, delay_rva, is_pe64, image_base, sections)
    export_names, export_count, forwarded_exports = _parse_exports(
        data, exp_rva, exp_size, sections
    )
    has_sec, sec_sz, has_ubi_sig = _parse_security_directory(data, sec_file_off, sec_dir_size)
    version_strings = _parse_version_resource(data, res_rva, sections)

    return ParsedPE(
        path=target,
        is_pe=True,
        arch=arch,
        is_dll=is_dll,
        machine=machine,
        timestamp=timestamp,
        image_base=image_base,
        sections=tuple(sections),
        static_imports=static_imports,
        delay_imports=delay_imports,
        export_names=export_names,
        export_count=export_count,
        forwarded_exports=forwarded_exports,
        forwarded_export_count=len(forwarded_exports),
        has_security_directory=has_sec,
        security_directory_size=sec_sz,
        has_ubisoft_signature=has_ubi_sig,
        version_strings=version_strings,
    )


def parse_pe(file_path: Path | str) -> ParsedPE:
    """Parse a Windows PE32 / PE32+ file via read-only `mmap` (immediate close, zero heap copy)."""
    target = Path(file_path)
    if not target.is_file():
        return ParsedPE(path=target, is_pe=False, error="File does not exist.")
    try:
        with target.open("rb") as fh:
            file_size = os.fstat(fh.fileno()).st_size
            if file_size == 0:
                return ParsedPE(path=target, is_pe=False, error="Empty file (0 bytes).")
            if file_size < 0x40:
                return ParsedPE(path=target, is_pe=False, error="Missing MZ DOS header.")
            with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                return _parse_pe_buffer(target, mm)
    except (OSError, ValueError) as exc:
        return ParsedPE(path=target, is_pe=False, error=str(exc))


def _classify_profile(
    imported_loaders_lower: Set[str],
    uplay_functions: Set[str],
) -> str:
    if imported_loaders_lower & UPC_R2_LOADER_NAMES:
        return PROFILE_UPC_R2
    if imported_loaders_lower & UPC_R1_LOADER_NAMES:
        return PROFILE_UPC_R1

    has_orbit = bool(imported_loaders_lower & ORBIT_LOADER_NAMES)
    has_r1 = bool(imported_loaders_lower & UPLAY_R1_LOADER_NAMES)

    if has_r1:
        if "UPLAY_Start" in uplay_functions or "UPLAY_StartCN" in uplay_functions:
            return PROFILE_R1_2018
        if "UPLAY_Startup" in uplay_functions:
            return PROFILE_R1_2013
        if has_orbit or "UPLAY_Init" in uplay_functions:
            return PROFILE_R1_2011_ORBIT
        return PROFILE_R1_UNKNOWN

    if has_orbit:
        return PROFILE_ORBIT_ONLY

    return PROFILE_NONE


def inspect_exe_imports(exe_path: Path | str) -> ExeImportReport:
    """Inspect a game executable's Static & Delay Import Tables to classify its Ubisoft API."""
    target = Path(exe_path)
    pe = parse_pe(target)
    if not pe.is_pe:
        return ExeImportReport(
            exe_path=target,
            is_valid_pe=False,
            arch=pe.arch,
            profile=PROFILE_NONE,
            error=pe.error or "Invalid PE file.",
        )

    static_loaders: List[str] = []
    delay_loaders: List[str] = []
    loader_functions: Dict[str, List[str]] = {}
    uplay_funcs: Set[str] = set()
    imported_loaders_lower: Set[str] = set()

    def collect(table: Dict[str, List[str]], bucket: List[str]) -> None:
        for dll_name, funcs in table.items():
            lower_name = dll_name.lower()
            if lower_name in ALL_UBISOFT_LOADER_NAMES:
                imported_loaders_lower.add(lower_name)
                if lower_name not in {b.lower() for b in bucket}:
                    bucket.append(dll_name)
                existing = loader_functions.setdefault(lower_name, [])
                for fn in funcs:
                    if fn not in existing:
                        existing.append(fn)
                    if fn.startswith(("UPLAY_", "UPC_")):
                        uplay_funcs.add(fn)

    collect(pe.static_imports, static_loaders)
    collect(pe.delay_imports, delay_loaders)

    all_loaders = sorted(imported_loaders_lower)
    profile = _classify_profile(imported_loaders_lower, uplay_funcs)

    return ExeImportReport(
        exe_path=target,
        is_valid_pe=True,
        arch=pe.arch,
        profile=profile,
        imported_loaders=all_loaders,
        static_imported_loaders=static_loaders,
        delay_imported_loaders=delay_loaders,
        imported_uplay_functions=sorted(uplay_funcs),
        loader_functions=loader_functions,
    )


def is_ali213_emulator_pe(pe: ParsedPE) -> Tuple[bool, List[str]]:
    """Return (True, reasons) if a parsed PE matches the ALI213 emulator fingerprint.

    ALI213 Uplay loaders are packed with custom `.ALI2130`/`.ALI2131` sections
    and/or export the `THEGFW` symbol. They perform an anti-rename module-name
    check inside DllMain and terminate with a blank Error dialog if renamed to
    `uplay_r1_orig32.dll` / `uplay_r1_orig64.dll`.
    """
    if not pe.is_pe:
        return False, []

    hits: List[str] = []
    ali_sections = [
        sec.name
        for sec in pe.sections
        if (
            sec.name.strip().lower().startswith(_ALI213_SECTION_PREFIXES)
            or ("." + sec.name.strip().lower()).startswith(_ALI213_SECTION_PREFIXES)
        )
    ]
    if ali_sections:
        hits.append(f"section(s): {', '.join(ali_sections)}")

    ali_exports = [
        exp for exp in pe.export_names if exp.strip().upper() in _ALI213_SIGNATURE_EXPORTS
    ]
    if ali_exports:
        hits.append(f"export(s): {', '.join(ali_exports)}")

    return (len(hits) > 0), hits


def is_ali213_emulator_dll(dll_path: Path | str) -> Tuple[bool, List[str]]:
    """Inspect a DLL file on disk and report whether it matches the ALI213 fingerprint."""
    target = Path(dll_path)
    if not target.is_file():
        return False, []
    return is_ali213_emulator_pe(parse_pe(target))


_SIDELOAD_IAT_ACH_FUNCTIONS = frozenset(
    {
        "UPLAY_ACH_EarnAchievement",
        "UPLAY_ACH_Write",
        "UPLAY_WIN_SetActionsCompleted",
    }
)

SYSTEM_PROXY_DLL_PRIORITY: Tuple[str, ...] = (
    "version.dll",
    "dinput8.dll",
    "dsound.dll",
    "winmm.dll",
)


@dataclass(frozen=True)
class SystemProxySelection:
    """Read-only preflight selection of a non-colliding system proxy DLL from an EXE's static IAT."""

    selected_dll: Optional[str]
    arch: Optional[str]
    imported_candidates: Tuple[str, ...] = ()
    collisions: Tuple[str, ...] = ()
    reason: str = ""


def select_system_proxy_dll(
    exe_path: Path | str,
    exe_dir: Optional[Path | str] = None,
) -> SystemProxySelection:
    """Select the highest-priority non-colliding system proxy DLL statically imported by `exe_path`.

    Priority order: `version.dll` -> `dinput8.dll` -> `dsound.dll` -> `winmm.dll`.
    Strictly read-only: checks `exe_dir` (defaulting to `exe_path.parent`) for existing files
    and verifies PE architecture (`x86` or `x64`) directly from the EXE PE header.
    """
    target = Path(exe_path)
    folder = Path(exe_dir) if exe_dir is not None else target.parent
    pe = parse_pe(target)

    if not pe.is_pe:
        return SystemProxySelection(
            selected_dll=None,
            arch=None,
            imported_candidates=(),
            collisions=(),
            reason=pe.error or "Target is not a valid PE executable.",
        )
    if pe.is_dll:
        return SystemProxySelection(
            selected_dll=None,
            arch=pe.arch if pe.arch in ("x86", "x64") else None,
            imported_candidates=(),
            collisions=(),
            reason=f"'{target.name}' is a PE DLL, not a game executable.",
        )
    if pe.arch not in ("x86", "x64"):
        return SystemProxySelection(
            selected_dll=None,
            arch=None,
            imported_candidates=(),
            collisions=(),
            reason=pe.error or f"Unsupported PE architecture for '{target.name}'.",
        )

    static_lower = {dll_name.lower() for dll_name in pe.static_imports.keys()}
    imported_candidates = tuple(
        cand for cand in SYSTEM_PROXY_DLL_PRIORITY if cand in static_lower
    )
    if not imported_candidates:
        return SystemProxySelection(
            selected_dll=None,
            arch=pe.arch,
            imported_candidates=(),
            collisions=(),
            reason=(
                f"'{target.name}' ({pe.arch}) does not statically import any supported system "
                f"proxy DLL ({', '.join(SYSTEM_PROXY_DLL_PRIORITY)})."
            ),
        )

    existing_lower: Set[str] = set()
    if folder.is_dir():
        try:
            existing_lower = {entry.name.lower() for entry in folder.iterdir()}
        except OSError:
            existing_lower = set()

    selected_dll: Optional[str] = None
    collisions: List[str] = []
    for cand in imported_candidates:
        if cand in existing_lower or (folder / cand).exists():
            collisions.append(cand)
            continue
        if selected_dll is None:
            selected_dll = cand

    if selected_dll is None:
        return SystemProxySelection(
            selected_dll=None,
            arch=pe.arch,
            imported_candidates=imported_candidates,
            collisions=tuple(collisions),
            reason=(
                f"All statically imported system proxy DLL candidates "
                f"({', '.join(imported_candidates)}) already exist in '{folder}'."
            ),
        )

    if collisions:
        reason = (
            f"Selected '{selected_dll}' ({pe.arch}) from static IAT; "
            f"recorded existing DLL collision(s): {', '.join(collisions)}."
        )
    else:
        reason = f"Selected '{selected_dll}' ({pe.arch}) from static IAT."

    return SystemProxySelection(
        selected_dll=selected_dll,
        arch=pe.arch,
        imported_candidates=imported_candidates,
        collisions=tuple(collisions),
        reason=reason,
    )


def can_sideload_version_iat_hook(exe_path: Path | str) -> Tuple[bool, List[str]]:
    """Return (True, matched_ach_imports) if main EXE statically imports VERSION.dll + UPLAY_ACH_* in its IAT."""
    target = Path(exe_path)
    pe = parse_pe(target)
    if not pe.is_pe or pe.is_dll or pe.arch not in ("x86", "x64"):
        return False, ["Target is not a valid x86/x64 game executable."]

    imports_version_dll = any(dll.lower() == "version.dll" for dll in pe.static_imports)
    r1_loader_names = UPLAY_R1_LOADER_NAMES | UPC_R1_LOADER_NAMES
    matched_ach: Set[str] = set()
    for dll_name, funcs in pe.static_imports.items():
        if dll_name.lower() in r1_loader_names:
            for fn in funcs:
                if fn in _SIDELOAD_IAT_ACH_FUNCTIONS:
                    matched_ach.add(fn)

    reasons: List[str] = []
    if not imports_version_dll:
        reasons.append(f"'{target.name}' does not statically import VERSION.dll.")
    if not matched_ach:
        reasons.append(f"'{target.name}' does not expose UPLAY_ACH_* in its own static IAT.")
    if reasons:
        return False, reasons
    return True, sorted(matched_ach)


def inspect_loader_dll(
    dll_path: Path | str,
    imported_by_exe: Optional[bool] = None,
) -> LoaderDLLInspection:
    """Flag an existing Ubisoft loader DLL as CLEAN_ORIGINAL or CRACK/MODIFIED."""
    target = Path(dll_path)
    pe = parse_pe(target)
    if not pe.is_pe or not pe.is_dll:
        reason = pe.error or ("File is not a PE DLL." if pe.is_pe else "Invalid PE file.")
        return LoaderDLLInspection(
            path=target,
            filename=target.name,
            status=DLL_STATUS_INVALID_PE,
            is_clean_original=False,
            arch=pe.arch,
            has_security_directory=False,
            has_ubisoft_signature=False,
            export_count=0,
            forwarded_export_count=0,
            imports_advapi32=False,
            reasons=[reason],
            imported_by_exe=imported_by_exe,
        )

    static_dlls = sorted(pe.static_imports.keys())
    imports_advapi32 = any(name.lower() == "advapi32.dll" for name in static_dlls)

    reasons: List[str] = []
    if not pe.has_security_directory:
        reasons.append("Missing Authenticode Security Directory (unsigned binary).")
    elif not pe.has_ubisoft_signature:
        reasons.append("Security Directory certificate does not contain 'Ubisoft'.")

    if pe.forwarded_export_count > 0:
        reasons.append(
            f"Contains {pe.forwarded_export_count} forwarded export(s) (proxy/cracked DLL detected)."
        )

    if not imports_advapi32:
        reasons.append("Static imports do not include ADVAPI32.dll.")

    suspicious_sections = [
        sec.name
        for sec in pe.sections
        if (
            sec.name.strip().lower().startswith(_SUSPICIOUS_CRACK_SECTION_PREFIXES)
            or ("." + sec.name.strip().lower()).startswith(_SUSPICIOUS_CRACK_SECTION_PREFIXES)
        )
    ]
    if suspicious_sections:
        reasons.append(
            f"Contains suspicious packer/crack PE section(s): {', '.join(suspicious_sections)}."
        )

    ali213_detected, ali213_hits = is_ali213_emulator_pe(pe)
    if ali213_detected:
        reasons.append(
            f"ALI213 emulator DLL detected ({'; '.join(ali213_hits)}); incompatible with Light Proxy renaming."
        )

    is_clean = len(reasons) == 0
    return LoaderDLLInspection(
        path=target,
        filename=target.name,
        status=DLL_STATUS_CLEAN_ORIGINAL if is_clean else DLL_STATUS_CRACK_MODIFIED,
        is_clean_original=is_clean,
        arch=pe.arch,
        has_security_directory=pe.has_security_directory,
        has_ubisoft_signature=pe.has_ubisoft_signature,
        export_count=pe.export_count,
        forwarded_export_count=pe.forwarded_export_count,
        forwarded_exports=list(pe.forwarded_exports),
        imports_advapi32=imports_advapi32,
        static_import_dlls=static_dlls,
        internal_name=pe.internal_name,
        reasons=reasons,
        imported_by_exe=imported_by_exe,
        is_ali213_emulator=ali213_detected,
    )


def validate_ubiapi_dll(
    dll_path: Path | str,
    expected_arch: Optional[str] = None,
) -> UbiAPIValidationResult:
    """Validate a candidate UbiAPI.dll before placing it in LumaPlayFiles.

    Requirements:
    - Valid PE DLL (x86 or x64)
    - Version resource InternalName is `uplay_r1.dll` (x86) or `uplay_r164.dll` (x64)
    - At least 100 exports and 0 forwarded exports
    - Ubisoft digital signature (Security Directory present + "Ubisoft" in cert)
    """
    target = Path(dll_path)
    pe = parse_pe(target)
    if not pe.is_pe or not pe.is_dll:
        reason = pe.error or ("File is not a PE DLL." if pe.is_pe else "Invalid PE file.")
        return UbiAPIValidationResult(
            path=target,
            valid=False,
            arch=pe.arch,
            internal_name=pe.internal_name,
            export_count=0,
            forwarded_export_count=0,
            has_ubisoft_signature=False,
            reasons=[reason],
        )

    reasons: List[str] = []
    internal_name = pe.internal_name
    internal_lower = (internal_name or "").strip().lower()
    orig_lower = (pe.version_strings.get("OriginalFilename") or "").strip().lower()

    if "loader" in internal_lower or "loader" in orig_lower:
        reasons.append(
            f"Invalid InternalName '{internal_name or ''}' "
            "(loader DLL detected; expected genuine uplay_r1.dll / uplay_r164.dll)."
        )
    elif internal_lower not in VALID_UBIAPI_INTERNAL_NAMES:
        reasons.append(
            f"Invalid InternalName '{internal_name or ''}' "
            "(expected 'uplay_r1.dll', 'uplay_r164.dll', or 'Ubisoft Connect API r1')."
        )
    elif internal_lower in _UBIAPI_ARCH_SPECIFIC_NAMES:
        expected_arch_for_name = _UBIAPI_ARCH_SPECIFIC_NAMES[internal_lower]
        if pe.arch in ("x86", "x64") and pe.arch != expected_arch_for_name:
            expected_name_for_arch = "uplay_r1.dll" if pe.arch == "x86" else "uplay_r164.dll"
            reasons.append(
                f"InternalName '{internal_name}' mismatches PE architecture '{pe.arch}' "
                f"(expected '{expected_name_for_arch}')."
            )

    if expected_arch is not None:
        norm_arch = expected_arch.strip().lower()
        if norm_arch not in ("x86", "x64"):
            reasons.append(f"Unsupported expected_arch '{expected_arch}'.")
        elif pe.arch != norm_arch:
            reasons.append(
                f"PE architecture '{pe.arch}' does not match expected '{norm_arch}'."
            )

    if pe.export_count < MIN_UBIAPI_EXPORTS:
        reasons.append(
            f"Export count {pe.export_count} is below minimum {MIN_UBIAPI_EXPORTS}."
        )

    if pe.forwarded_export_count > 0:
        reasons.append(
            f"Contains {pe.forwarded_export_count} forwarded export(s) (not a clean UbiAPI.dll)."
        )

    if not pe.has_security_directory:
        reasons.append("Missing Authenticode Security Directory (unsigned binary).")
    elif not pe.has_ubisoft_signature:
        reasons.append("Security Directory certificate does not contain 'Ubisoft'.")

    return UbiAPIValidationResult(
        path=target,
        valid=len(reasons) == 0,
        arch=pe.arch,
        internal_name=internal_name,
        export_count=pe.export_count,
        forwarded_export_count=pe.forwarded_export_count,
        has_ubisoft_signature=pe.has_ubisoft_signature,
        reasons=reasons,
    )


def _is_ignored_helper_exe(exe_path: Path) -> bool:
    lower = exe_path.name.lower()
    return lower.startswith(_IGNORED_EXE_PREFIXES) or any(
        token.lower() in lower for token in _IGNORED_EXE_SUBSTRINGS
    )


def _is_in_helper_dir(exe_path: Path, game_dir: Path) -> bool:
    """True for EXEs below a `_Name` folder (repack extras such as `_LumaPlay`, `_Verify`)."""
    try:
        parents = exe_path.relative_to(game_dir).parts[:-1]
    except ValueError:
        return False
    return any(part.startswith("_") for part in parents)


def _local_dll_imports_ubisoft_loader(exe_path: Path) -> bool:
    """True if a DLL next to the EXE that it imports pulls in a Ubisoft loader.

    Covers thin EXEs whose engine DLL owns the imports (`Watch_Dogs.exe` -> `Disrupt_b64.dll`).
    """
    pe = parse_pe(exe_path)
    if not pe.is_pe:
        return False
    try:
        local = {p.name.lower(): p for p in exe_path.parent.iterdir() if p.suffix.lower() == ".dll"}
    except OSError:
        return False
    names = dict.fromkeys(name for name, _kind in _pe_import_names(pe))
    for name in names:
        dll = local.get(name)
        if dll is None or name in ALL_UBISOFT_LOADER_NAMES:
            continue
        rep = inspect_exe_imports(dll)
        if rep.is_valid_pe and rep.arch == pe.arch and rep.imported_loaders:
            return True
    return False


def resolve_known_game_exe(game_dir: Path | str, exe_name: str) -> Optional[Path]:
    """Find a games_db executable (or its `_d3d11` variant) in the usual binary folders."""
    known = str(exe_name or "").strip()
    if not known:
        return None
    root = Path(game_dir)
    candidates = (f"{Path(known).stem}_d3d11.exe".lower(), known.lower())
    for folder in (root, root / "bin", root / "bin_plus", root / "src" / "SYSTEM"):
        try:
            by_lower = {p.name.lower(): p for p in folder.iterdir() if p.is_file()}
        except OSError:
            continue
        for cand in candidates:
            if cand in by_lower:
                return by_lower[cand]
    return None


def _iter_files_bounded(root: Path, suffix: str, max_depth: int = 3) -> List[Path]:
    found: List[Path] = []
    suffix_lower = suffix.lower()

    def walk(current: Path, depth: int) -> None:
        if depth > max_depth:
            return
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            return
        for entry in entries:
            if entry.is_symlink():
                continue
            if entry.is_file() and entry.suffix.lower() == suffix_lower:
                found.append(entry)
            elif entry.is_dir() and depth < max_depth and entry.name.lower() not in _IGNORED_SCAN_DIRS:
                walk(entry, depth + 1)

    walk(root, 0)
    return found


def _select_main_game_exe(game_dir: Path) -> Tuple[Optional[Path], Optional[ExeImportReport]]:
    candidates = _iter_files_bounded(game_dir, ".exe", max_depth=3)
    if not candidates:
        return None, None

    best_score: Optional[Tuple[int, int, int, int, int]] = None
    best_exe: Optional[Path] = None
    best_report: Optional[ExeImportReport] = None

    for exe in candidates:
        if _is_ignored_helper_exe(exe):
            continue
        report = inspect_exe_imports(exe)
        if not report.is_valid_pe:
            continue
        if report.imported_loaders:
            loader_rank = 2
        else:
            loader_rank = 1 if _local_dll_imports_ubisoft_loader(exe) else 0
        in_game_dir = 0 if _is_in_helper_dir(exe, game_dir) else 1
        has_known_profile = 1 if report.profile not in (PROFILE_NONE, PROFILE_R1_UNKNOWN) else 0
        try:
            rel_depth = len(exe.relative_to(game_dir).parts)
        except ValueError:
            rel_depth = 99
        try:
            size = exe.stat().st_size
        except OSError:
            size = 0
        score = (loader_rank, in_game_dir, has_known_profile, -rel_depth, size)
        if best_score is None or score > best_score:
            best_score = score
            best_exe = exe
            best_report = report

    return best_exe, best_report


def _recommend_loader_asset(profile: str, arch: Optional[str]) -> Optional[str]:
    if arch == "x64":
        if profile in (PROFILE_R1_2011_ORBIT, PROFILE_R1_2013, PROFILE_R1_2018, PROFILE_R1_UNKNOWN):
            return "runtime/loaders/r1_x64/uplay_r1_loader64.dll"
        if profile == PROFILE_UPC_R2:
            return "runtime/loaders/r2_x64/upc_r2_loader64.dll"
        return None

    if arch == "x86":
        if profile == PROFILE_R1_2011_ORBIT:
            return "runtime/loaders/r1_x86/uplay_r1_loader_2011.dll"
        if profile == PROFILE_R1_2013:
            return "runtime/loaders/r1_x86/uplay_r1_loader_2013.dll"
        if profile == PROFILE_R1_2018:
            return "runtime/loaders/r1_x86/uplay_r1_loader_2018.dll"
        if profile == PROFILE_UPC_R2:
            return "runtime/loaders/r2_x86/upc_r2_loader.dll"
    return None


def _detect_side_loaded_detours(selected_exe: Optional[Path], exe_dir: Path) -> List[str]:
    """Detect side-loaded companion DLL detours (e.g., `binkw64.dll -> codex.dll`).

    Some Uplay R1 releases keep `uplay_r1_loader*.dll` untouched and signed on disk,
    while modifying a companion DLL (such as `binkw64.dll` via `.NewIT`) to load
    `codex.dll` / `3dmgame.dll` / `ali213.dll`, which hooks `UPLAY_*` in memory and
    prevents LumaPlay from receiving any API calls.
    """
    if not exe_dir.is_dir():
        return []

    try:
        files_by_lower = {p.name.lower(): p for p in exe_dir.iterdir() if p.is_file()}
    except OSError:
        return []

    candidate_hosts: List[Path] = []
    seen_hosts: Set[str] = set()

    def _queue_host(dll_name: str) -> None:
        low = dll_name.lower()
        if low in seen_hosts or low in ALL_UBISOFT_LOADER_NAMES:
            return
        local_path = files_by_lower.get(low)
        if local_path is not None and local_path.suffix.lower() == ".dll":
            seen_hosts.add(low)
            candidate_hosts.append(local_path)

    if selected_exe is not None and selected_exe.is_file():
        exe_pe = parse_pe(selected_exe)
        if exe_pe.is_pe:
            for imp_name in (*exe_pe.static_imports.keys(), *exe_pe.delay_imports.keys()):
                _queue_host(imp_name)

    for common_name in _COMMON_SIDELOAD_HOST_DLLS:
        _queue_host(common_name)

    detours: List[str] = []
    referenced_targets: Set[str] = set()

    for host_path in candidate_hosts:
        host_pe = parse_pe(host_path)
        if not host_pe.is_pe:
            continue
        if "?CODEX@@YAXXZ" in set(host_pe.export_names):
            if host_path.name not in detours:
                detours.append(host_path.name)
            referenced_targets.add(host_path.name.lower())
        imported_names = list(host_pe.static_imports.keys()) + list(host_pe.delay_imports.keys())
        for imp_dll in imported_names:
            imp_low = imp_dll.lower()
            if imp_low in _SIDE_LOADED_DETOUR_DLLS:
                label = f"{host_path.name} -> {imp_dll}"
                if label not in detours:
                    detours.append(label)
                referenced_targets.add(imp_low)
                continue
            target_local = files_by_lower.get(imp_low)
            if target_local is not None and imp_low not in ALL_UBISOFT_LOADER_NAMES:
                target_pe = parse_pe(target_local)
                if target_pe.is_pe and "?CODEX@@YAXXZ" in set(target_pe.export_names):
                    label = f"{host_path.name} -> {target_local.name}"
                    if label not in detours:
                        detours.append(label)
                    referenced_targets.add(imp_low)

    for detour_name in ("codex.dll", "codex64.dll"):
        if detour_name in files_by_lower and detour_name not in referenced_targets:
            d_path = files_by_lower[detour_name]
            d_pe = parse_pe(d_path)
            if d_pe.is_pe and "?CODEX@@YAXXZ" in set(d_pe.export_names):
                detours.append(d_path.name)

    return detours


def inspect_game_folder(
    game_dir: Path | str,
    main_exe: Optional[Path | str] = None,
) -> GameFolderInspection:
    """Inspect a Ubisoft game folder before deployment.

    Always classifies the game's API strictly from the main game EXE's Static
    and Delay Import Tables, then audits every Ubisoft loader DLL found in the
    folder as CLEAN_ORIGINAL vs CRACK/MODIFIED and flags unused stray DLLs.
    """
    folder = Path(game_dir)
    warnings: List[str] = []

    if main_exe is not None:
        selected_exe: Optional[Path] = Path(main_exe)
        exe_report: Optional[ExeImportReport] = inspect_exe_imports(selected_exe)
    else:
        selected_exe, exe_report = _select_main_game_exe(folder)

    arch = exe_report.arch if exe_report else None
    profile = exe_report.profile if exe_report else PROFILE_NONE
    imported_set = {name.lower() for name in (exe_report.imported_loaders if exe_report else [])}

    # Companion engine DLL fallback (e.g., Far Cry 4 FarCry4.exe -> FC64.dll, Far Cry 3 farcry3.exe -> FC3_d3d11.dll)
    if selected_exe is not None and profile == PROFILE_NONE:
        exe_parent = selected_exe.parent
        try:
            companion_dlls = sorted(
                (
                    p
                    for p in exe_parent.iterdir()
                    if p.is_file()
                    and p.suffix.lower() == ".dll"
                    and p.name.lower() not in ALL_UBISOFT_LOADER_NAMES
                ),
                key=lambda p: p.stat().st_size,
                reverse=True,
            )[:8]
        except OSError:
            companion_dlls = []
        for comp_dll in companion_dlls:
            comp_rep = inspect_exe_imports(comp_dll)
            if comp_rep.is_valid_pe and comp_rep.profile != PROFILE_NONE:
                merged_arch = comp_rep.arch or arch
                exe_report = ExeImportReport(
                    exe_path=selected_exe,
                    is_valid_pe=True,
                    arch=merged_arch,
                    profile=comp_rep.profile,
                    imported_loaders=list(comp_rep.imported_loaders),
                    static_imported_loaders=list(comp_rep.static_imported_loaders),
                    delay_imported_loaders=list(comp_rep.delay_imported_loaders),
                    imported_uplay_functions=list(comp_rep.imported_uplay_functions),
                    loader_functions={k: list(v) for k, v in comp_rep.loader_functions.items()},
                    error=None,
                )
                arch = merged_arch
                profile = comp_rep.profile
                imported_set.update(name.lower() for name in comp_rep.imported_loaders)
                break

    if selected_exe is None:
        warnings.append("No valid game executable found in folder.")
    elif exe_report and not exe_report.is_valid_pe:
        warnings.append(f"Selected executable is not a valid PE binary: {exe_report.error}")

    # Inspect all Ubisoft loader DLLs present in the folder tree
    dll_paths = [
        p
        for p in _iter_files_bounded(folder, ".dll", max_depth=3)
        if p.name.lower() in ALL_UBISOFT_LOADER_NAMES
    ]
    inspected_loaders: List[LoaderDLLInspection] = []
    unused_dlls: List[Path] = []
    for dll_path in dll_paths:
        is_imported = dll_path.name.lower() in imported_set
        inspection = inspect_loader_dll(dll_path, imported_by_exe=is_imported)
        inspected_loaders.append(inspection)
        if selected_exe is not None and not is_imported:
            unused_dlls.append(dll_path)
            warnings.append(
                f"Unused loader DLL in folder (not imported by {selected_exe.name}): {dll_path.name}"
            )
        if not inspection.is_clean_original:
            warnings.append(
                f"Loader DLL flagged {inspection.status}: {dll_path.name} "
                f"({'; '.join(inspection.reasons)})"
            )

    exe_dir_for_detours = selected_exe.parent if selected_exe is not None else folder
    side_loaded_detours = _detect_side_loaded_detours(selected_exe, exe_dir_for_detours)
    if side_loaded_detours:
        warnings.append(
            f"Side-loaded Uplay detour detected ({', '.join(side_loaded_detours)}) — "
            "in-memory hook bypasses LumaPlay; use Light Proxy mode."
        )

    return GameFolderInspection(
        game_dir=folder,
        main_exe=selected_exe,
        exe_report=exe_report,
        arch=arch,
        profile=profile,
        recommended_loader_asset=_recommend_loader_asset(profile, arch),
        folder_loaders=inspected_loaders,
        unused_folder_dlls=unused_dlls,
        warnings=warnings,
        side_loaded_detours=side_loaded_detours,
    )


# --- ach_core Universal Engine PE Architecture & Ownership Helpers ---

ACH_CORE_MARKER_EXPORT = "ACH_CORE_IsUniversalEngine"
ACH_CORE_DIAGNOSTIC_EXPORTS: frozenset[str] = frozenset(
    {
        "ACH_CORE_IsUniversalEngine",
        "ACH_CORE_GetCapturedCount",
        "ACH_CORE_GetRuntimeProductId",
        "ACH_CORE_DrainNotifications",
        "InitializeASI",
    }
)
ACH_CORE_DLL_BY_MACHINE: Dict[int, str] = {
    PE_MACHINE_X86: "ach_core32.dll",
    PE_MACHINE_X64: "ach_core64.dll",
}
ACH_CORE_DLL_BY_ARCH: Dict[str, str] = {
    "x86": "ach_core32.dll",
    "x64": "ach_core64.dll",
}


def _sha256_file(path: Path) -> Optional[str]:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


@dataclass(frozen=True)
class AchCoreMatchResult:
    """Architecture match mapping a target game `.exe` to `ach_core32.dll` or `ach_core64.dll`."""

    ok: bool
    exe_path: Path
    machine: Optional[int]
    arch: Optional[str]
    dll_name: Optional[str]
    source_path: Optional[Path]
    reason: str = ""


def match_ach_core_for_exe(
    exe_path: Path | str,
    proxy_dir: Optional[Path | str] = None,
) -> AchCoreMatchResult:
    """Match target game `.exe` PE Machine header (`0x014C` -> `ach_core32.dll`, `0x8664` -> `ach_core64.dll`)."""
    target = Path(exe_path)
    pe = parse_pe(target)
    if not pe.is_pe:
        return AchCoreMatchResult(
            ok=False,
            exe_path=target,
            machine=None,
            arch=None,
            dll_name=None,
            source_path=None,
            reason=pe.error or f"'{target.name}' is not a valid PE executable.",
        )
    if pe.is_dll:
        return AchCoreMatchResult(
            ok=False,
            exe_path=target,
            machine=pe.machine,
            arch=pe.arch if pe.arch in ("x86", "x64") else None,
            dll_name=None,
            source_path=None,
            reason=f"'{target.name}' is a PE DLL, not a game executable.",
        )

    dll_name = ACH_CORE_DLL_BY_MACHINE.get(pe.machine or -1)
    if dll_name is None or pe.arch not in ("x86", "x64"):
        return AchCoreMatchResult(
            ok=False,
            exe_path=target,
            machine=pe.machine,
            arch=None,
            dll_name=None,
            source_path=None,
            reason=f"Unsupported PE Machine type ({hex(pe.machine) if pe.machine else 'unknown'}) for '{target.name}'.",
        )

    eff_proxy_dir = (
        Path(proxy_dir)
        if proxy_dir is not None
        else (resolve_runtime_root() / "runtime" / "proxy")
    )
    src_path = eff_proxy_dir / dll_name
    return AchCoreMatchResult(
        ok=True,
        exe_path=target,
        machine=pe.machine,
        arch=pe.arch,
        dll_name=dll_name,
        source_path=src_path,
        reason=f"Matched '{target.name}' ({pe.arch}, machine={hex(pe.machine or 0)}) -> '{dll_name}'.",
    )


@dataclass(frozen=True)
class AchCoreOwnershipResult:
    """Result of verifying whether an existing carrier DLL/ASI belongs to `ach_core`."""

    is_ach_core: bool
    path: Path
    arch: Optional[str] = None
    machine: Optional[int] = None
    has_marker_export: bool = False
    sha256_matched: bool = False
    matched_bundled_name: Optional[str] = None
    sha256: Optional[str] = None
    reason: str = ""


def inspect_ach_core_ownership(
    binary_path: Path | str,
    *,
    bundled_proxy_dir: Optional[Path | str] = None,
) -> AchCoreOwnershipResult:
    """Identify whether `binary_path` (`version.dll` / `dinput8.dll` / `.asi`) is an `ach_core` binary.

    Checks both:
      1. PE export directory for `ACH_CORE_IsUniversalEngine`.
      2. SHA-256 hash match against bundled `ach_core32.dll` / `ach_core64.dll`.
    """
    target = Path(binary_path)
    if not target.is_file():
        return AchCoreOwnershipResult(
            is_ach_core=False,
            path=target,
            reason="File does not exist.",
        )

    file_sha = _sha256_file(target)
    eff_proxy_dir = (
        Path(bundled_proxy_dir)
        if bundled_proxy_dir is not None
        else (resolve_runtime_root() / "runtime" / "proxy")
    )
    matched_bundled: Optional[str] = None
    if file_sha and eff_proxy_dir.is_dir():
        for cand_name in ("ach_core32.dll", "ach_core64.dll"):
            cand_path = eff_proxy_dir / cand_name
            if cand_path.is_file() and _sha256_file(cand_path) == file_sha:
                matched_bundled = cand_name
                break

    pe = parse_pe(target)
    has_marker = bool(pe.is_pe and ACH_CORE_MARKER_EXPORT in set(pe.export_names))
    sha_matched = matched_bundled is not None
    arch = pe.arch if (pe.is_pe and pe.arch in ("x86", "x64")) else None
    if arch is None and matched_bundled is not None:
        arch = "x64" if matched_bundled == "ach_core64.dll" else "x86"

    is_owned = bool(has_marker or sha_matched)
    if is_owned:
        methods: List[str] = []
        if has_marker:
            methods.append(f"export '{ACH_CORE_MARKER_EXPORT}'")
        if sha_matched and matched_bundled:
            methods.append(f"SHA-256 match with '{matched_bundled}'")
        reason = f"Verified ach_core binary via {' + '.join(methods)}."
    else:
        reason = (
            f"'{target.name}' is not an ach_core binary "
            f"(missing '{ACH_CORE_MARKER_EXPORT}' export and no bundled SHA-256 match)."
        )

    return AchCoreOwnershipResult(
        is_ach_core=is_owned,
        path=target,
        arch=arch,
        machine=pe.machine if pe.is_pe else None,
        has_marker_export=has_marker,
        sha256_matched=sha_matched,
        matched_bundled_name=matched_bundled,
        sha256=file_sha,
        reason=reason,
    )


def is_ach_core_binary(
    binary_path: Path | str,
    *,
    bundled_proxy_dir: Optional[Path | str] = None,
) -> bool:
    """Return True if `binary_path` is owned by `ach_core` (PE export and/or bundled SHA-256 match)."""
    return inspect_ach_core_ownership(binary_path, bundled_proxy_dir=bundled_proxy_dir).is_ach_core


# --- v1.3.0: import-aware ach_core carrier analysis ---

ACH_CORE_CARRIER_DLLS: Tuple[str, ...] = ("version.dll", "dinput8.dll")
_CARRIER_SCAN_MAX_LOCAL_DLLS = 16
_CARRIER_SCAN_MAX_DEPTH = 2
_SAFETY_SCAN_MAX_LOCAL_DLLS = 256  # a check that decides whether the game still starts looks at every level


@dataclass(frozen=True)
class CarrierImportAnalysis:
    """Which `ach_core` carrier DLLs are actually loaded by a game EXE or its local engine DLLs.

    `importers` maps a carrier name (e.g. `dinput8.dll`) to the binaries that import it,
    such as `["Disrupt_b64.dll"]` for Watch Dogs. `imported_carriers` follows the
    `ACH_CORE_CARRIER_DLLS` priority order.
    """

    main_exe: Path
    ok: bool
    imported_carriers: Tuple[str, ...] = ()
    importers: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    scanned_local_dlls: Tuple[str, ...] = ()
    reason: str = ""


def _pe_import_names(pe: ParsedPE) -> List[Tuple[str, str]]:
    """Return `(dll_name_lower, kind)` for every static and delay import of `pe`."""
    names: List[Tuple[str, str]] = []
    for dll_name in pe.static_imports:
        names.append((dll_name.lower(), "static"))
    for dll_name in pe.delay_imports:
        names.append((dll_name.lower(), "delay"))
    return names


def _walk_game_modules(
    main_exe: Path,
    folder: Path,
    skip: Iterable[str] = (),
    *,
    max_dlls: int = _SAFETY_SCAN_MAX_LOCAL_DLLS,
    max_depth: int = _SAFETY_SCAN_MAX_LOCAL_DLLS,
) -> Iterator[Tuple[Path, ParsedPE]]:
    """The EXE and the DLLs of `folder` that it imports, directly or through each other (same architecture, bounded)."""
    exe_pe = parse_pe(main_exe)
    if not exe_pe.is_pe or exe_pe.is_dll:
        return
    try:
        local_files = {e.name.lower(): e for e in folder.iterdir() if e.is_file() and e.suffix.lower() == ".dll"}
    except OSError:
        local_files = {}
    visited: Set[str] = {name.lower() for name in skip}
    budget = max_dlls
    queue: List[Tuple[Path, ParsedPE, int]] = [(main_exe, exe_pe, 0)]
    while queue:
        path, pe, depth = queue.pop(0)
        yield path, pe
        if depth >= max_depth:
            continue
        for dll_low, _kind in _pe_import_names(pe):
            local = local_files.get(dll_low)
            if local is None or dll_low in visited or budget <= 0:
                continue
            visited.add(dll_low)
            budget -= 1
            sub_pe = parse_pe(local)
            if sub_pe.is_pe and not (exe_pe.arch and sub_pe.arch and sub_pe.arch != exe_pe.arch):
                queue.append((local, sub_pe, depth + 1))


# Games that verify the signature of their Ubisoft loader stop with this message once it is replaced.
_LOADER_CHECK_TEXTS = (b"checking DLL signature", "checking DLL signature".encode("utf-16-le"))
# Reported by players: Achievement Watcher Next #213 (Watch_Dogs), cs.rin.ru t=112169 (Watch Dogs 2), t=97575 (Legion).
# These games only refuse the Light Proxy. STRICT_DLL_SIGNATURE_EXES in core/detector.py also sends a game to LumaPlay.
LOADER_CHECK_EXES = frozenset({"watch_dogs.exe", "watchdogs2.exe", "watchdogslegion.exe"})


def refuses_replaced_loader(main_exe: Path | str, loader: Path | str) -> bool:
    """True if the game checks the signature of its Ubisoft loader, by its name or by the text of its error message.

    The check only matters while Ubisoft's own signed loader is in place. A crack that brings its own loader has switched
    it off: the Light Proxy works in Far Cry 4 with 3DM's loader, although original copies show the same error.
    """
    if not parse_pe(Path(loader)).has_ubisoft_signature:
        return False
    exe = Path(main_exe)
    if exe.name.lower() in LOADER_CHECK_EXES:
        return True
    for path, _pe in _walk_game_modules(exe, exe.parent):
        try:
            with open(path, "rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
                if any(data.find(text) >= 0 for text in _LOADER_CHECK_TEXTS):
                    return True
        except (OSError, ValueError):
            continue
    return False


def missing_proxy_exports(main_exe: Path | str, loader_name: str, proxy_dll: Path | str) -> List[str]:
    """Functions that the game imports from `loader_name` but `proxy_dll` does not export.

    Windows refuses to start a game with even one of them. Functions that the game looks up while it runs are not seen here.
    """
    provided = set(parse_pe(Path(proxy_dll)).export_names)
    if not provided:
        return []
    exe = Path(main_exe)
    wanted = loader_name.lower()
    needed: Set[str] = set()
    for _path, pe in _walk_game_modules(exe, exe.parent, skip=(wanted,)):
        for table in (pe.static_imports, pe.delay_imports):
            for dll, functions in table.items():
                if dll.lower() == wanted:
                    needed.update(fn for fn in functions if fn.startswith(("UPLAY_", "UPC_")))
    return sorted(needed - provided)


def analyze_ach_core_carrier_imports(
    main_exe: Path | str,
    exe_dir: Optional[Path | str] = None,
) -> CarrierImportAnalysis:
    """Find which carrier DLLs the game will load, following engine DLLs next to the EXE.

    Many engines keep their imports in a large companion DLL instead of the EXE
    (Watch Dogs: `watch_dogs.exe` -> `Disrupt_b64.dll` -> `DINPUT8.dll`). This walks the
    EXE's static + delay imports, and for each imported DLL that sits in `exe_dir`
    (excluding carrier names themselves) parses it too, up to a bounded depth/count.
    Read-only; never raises.
    """
    exe = Path(main_exe)
    folder = Path(exe_dir) if exe_dir is not None else exe.parent
    pe = parse_pe(exe)
    if not pe.is_pe or pe.is_dll:
        return CarrierImportAnalysis(
            main_exe=exe,
            ok=False,
            reason=pe.error or f"'{exe.name}' is not a valid game executable.",
        )

    carrier_set = set(ACH_CORE_CARRIER_DLLS)
    importers: Dict[str, List[str]] = {}
    scanned: List[str] = []
    for path, cur_pe in _walk_game_modules(
        exe, folder, skip=carrier_set, max_dlls=_CARRIER_SCAN_MAX_LOCAL_DLLS, max_depth=_CARRIER_SCAN_MAX_DEPTH
    ):
        if path != exe:
            scanned.append(path.name)
        for dll_low, kind in _pe_import_names(cur_pe):
            if dll_low in carrier_set:
                tag = path.name if kind == "static" else f"{path.name} (delay)"
                bucket = importers.setdefault(dll_low, [])
                if tag not in bucket:
                    bucket.append(tag)

    imported = tuple(c for c in ACH_CORE_CARRIER_DLLS if c in importers)
    if imported:
        parts = [f"{c} <- {', '.join(importers[c])}" for c in imported]
        reason = "Carrier imports found: " + "; ".join(parts)
    else:
        reason = (
            f"Neither '{exe.name}' nor its local engine DLLs import "
            f"{' / '.join(ACH_CORE_CARRIER_DLLS)}; a carrier may only load via LoadLibrary."
        )
    return CarrierImportAnalysis(
        main_exe=exe,
        ok=True,
        imported_carriers=imported,
        importers={k: tuple(v) for k, v in importers.items()},
        scanned_local_dlls=tuple(scanned),
        reason=reason,
    )
