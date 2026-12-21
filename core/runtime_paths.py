"""Centralized path constants and read-only asset layout helpers for `runtime/`.

Defines the folder layout and expected binary paths for user-supplied, verified
LumaPlay and Uplay R1/R2 loader binaries without modifying any existing adapters.
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Tuple


def get_app_dir() -> Path:
    """Return the writable application root (next to the .exe when frozen, else repo root)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def get_bundle_dir() -> Path:
    """Return the read-only bundled resource root (_MEIPASS when frozen, else repo root)."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(getattr(sys, "_MEIPASS")).resolve()
    return Path(__file__).resolve().parent.parent


def is_dir_writable(path: Path) -> bool:
    """Test whether `path` is genuinely writable by creating and deleting a small probe file."""
    target = Path(path)
    try:
        if not target.is_dir():
            return False
        probe = target / f".write_probe_{os.getpid()}_{uuid.uuid4().hex[:8]}.tmp"
        with probe.open("wb") as fh:
            fh.write(b"1")
        probe.unlink()
        return True
    except OSError:
        return False


def default_local_appdata_data_dir() -> Path:
    """Return `%LOCALAPPDATA%\\Ubisoft_Ach_Hub` fallback directory for protected install paths."""
    local_app = os.environ.get("LOCALAPPDATA")
    base = Path(local_app) if local_app else (Path.home() / "AppData" / "Local")
    return base / "Ubisoft_Ach_Hub"


def get_writable_data_dir(app_dir: Optional[Path] = None) -> Path:
    """Resolve writable directory for logs, hub_config.json, save_vault, and deploy_backups.

    - Prefers `app_dir` (portable mode beside the executable) whenever `portable.flag` exists
      or `app_dir` passes a live write probe.
    - Automatically falls back to `%LOCALAPPDATA%\\Ubisoft_Ach_Hub` if `app_dir` is read-only
      (e.g., installed under `C:\\Program Files\\...`).
    """
    base = Path(app_dir).resolve() if app_dir is not None else get_app_dir()
    if (base / "portable.flag").exists():
        return base
    if is_dir_writable(base):
        return base
    fallback = default_local_appdata_data_dir()
    try:
        fallback.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    return fallback


PROJECT_ROOT = get_app_dir()
BUNDLE_ROOT = get_bundle_dir()
DATA_ROOT = get_writable_data_dir(PROJECT_ROOT)


def resolve_runtime_root() -> Path:
    """Resolve the root directory containing `runtime/`.

    In frozen `--onedir` builds, `runtime/` sits directly beside `Ubisoft_Ach_Hub.exe`
    (`Path(sys.executable).resolve().parent`), NOT inside `_internal/`.
    Prefer `<APP_DIR>/runtime` whenever it exists beside the executable (or has binaries),
    and fall back to `_MEIPASS` only if no external `runtime/` directory is present.
    """
    app_dir = get_app_dir()
    bundle_dir = get_bundle_dir()
    ext_runtime = app_dir / "runtime"
    bundle_runtime = bundle_dir / "runtime"
    if ext_runtime.is_dir():
        if not bundle_runtime.is_dir():
            return app_dir
        try:
            has_bins = any(
                p.suffix.lower() in (".dll", ".exe") for p in ext_runtime.rglob("*") if p.is_file()
            )
        except OSError:
            has_bins = False
        if has_bins:
            return app_dir
    if bundle_runtime.is_dir():
        return bundle_dir
    return app_dir


# Root runtime directory & metadata files
RUNTIME_DIR = resolve_runtime_root() / "runtime"
RUNTIME_README_PATH = RUNTIME_DIR / "README.md"
RUNTIME_MANIFEST_PATH = RUNTIME_DIR / "manifest.json"

# LumaPlay directories
LUMAPLAY_DIR = RUNTIME_DIR / "lumaplay"
LUMAPLAY_X86_DIR = LUMAPLAY_DIR / "x86"
LUMAPLAY_X64_DIR = LUMAPLAY_DIR / "x64"

# Loader directories
LOADERS_DIR = RUNTIME_DIR / "loaders"
LOADERS_R1_X86_DIR = LOADERS_DIR / "r1_x86"
LOADERS_R1_X64_DIR = LOADERS_DIR / "r1_x64"
LOADERS_R2_X86_DIR = LOADERS_DIR / "r2_x86"
LOADERS_R2_X64_DIR = LOADERS_DIR / "r2_x64"

# LumaPlay x86 expected binary paths
LUMAPLAY_X86_EXE = LUMAPLAY_X86_DIR / "LumaPlay_x86.exe"
LUMAPLAY_X86_DLL = LUMAPLAY_X86_DIR / "LumaPlay_x86.dll"
LUMAPLAY_X86_UBIAPI_DLL = LUMAPLAY_X86_DIR / "UbiAPI.dll"

# LumaPlay x64 expected binary paths
LUMAPLAY_X64_EXE = LUMAPLAY_X64_DIR / "LumaPlay_x64.exe"
LUMAPLAY_X64_DLL = LUMAPLAY_X64_DIR / "LumaPlay_x64.dll"
LUMAPLAY_X64_UBIAPI_DLL = LUMAPLAY_X64_DIR / "UbiAPI.dll"

# Uplay R1 x86 versioned loader paths (kept separate to preserve Ubisoft Authenticode signatures)
UPLAY_R1_LOADER_2011_DLL = LOADERS_R1_X86_DIR / "uplay_r1_loader_2011.dll"
UPLAY_R1_LOADER_2013_DLL = LOADERS_R1_X86_DIR / "uplay_r1_loader_2013.dll"
UPLAY_R1_LOADER_2018_DLL = LOADERS_R1_X86_DIR / "uplay_r1_loader_2018.dll"

# Uplay R1 x64 loader path
UPLAY_R1_LOADER64_DLL = LOADERS_R1_X64_DIR / "uplay_r1_loader64.dll"

# Optional Ubisoft Connect R2 loader paths
UPC_R2_LOADER_X86_DLL = LOADERS_R2_X86_DIR / "upc_r2_loader.dll"
UPC_R2_LOADER64_DLL = LOADERS_R2_X64_DIR / "upc_r2_loader64.dll"

# Universal ach_core & legacy proxy paths
PROXY_DIR = RUNTIME_DIR / "proxy"
ACH_CORE32_DLL = PROXY_DIR / "ach_core32.dll"
ACH_CORE64_DLL = PROXY_DIR / "ach_core64.dll"
UPLAY_R1_PROXY32_DLL = PROXY_DIR / "uplay_r1_proxy32.dll"
UPLAY_R1_PROXY64_DLL = PROXY_DIR / "uplay_r1_proxy64.dll"

ACH_CORE_VARIANTS: Dict[str, str] = {
    "x86": "ach_core32.dll",
    "x64": "ach_core64.dll",
}

LEGACY_R1_PROXY_VARIANTS: Dict[str, str] = {
    "x86": "uplay_r1_proxy32.dll",
    "x64": "uplay_r1_proxy64.dll",
}

R1_X86_VARIANTS: Dict[str, str] = {
    "2011": "uplay_r1_loader_2011.dll",
    "2013": "uplay_r1_loader_2013.dll",
    "2018": "uplay_r1_loader_2018.dll",
}

R1_X86_VARIANT_MARKERS: Dict[str, str] = {
    "2011": "UPLAY_Init",
    "2013": "UPLAY_Startup",
    "2018": "UPLAY_Start",
}


@dataclass(frozen=True)
class RuntimeAssetSpec:
    """Metadata describing an expected binary inside `runtime/`."""

    key: str
    category: str
    arch: str
    relative_path: str
    expected_exports: Optional[int] = None
    marker_export: Optional[str] = None
    source_binary_name: Optional[str] = None
    optional: bool = False
    notes: str = ""


RUNTIME_ASSET_SPECS: Tuple[RuntimeAssetSpec, ...] = (
    RuntimeAssetSpec(
        key="lumaplay_x86_exe",
        category="lumaplay",
        arch="x86",
        relative_path="runtime/lumaplay/x86/LumaPlay_x86.exe",
        notes="32-bit LumaPlay launcher executable.",
    ),
    RuntimeAssetSpec(
        key="lumaplay_x86_dll",
        category="lumaplay",
        arch="x86",
        relative_path="runtime/lumaplay/x86/LumaPlay_x86.dll",
        notes="32-bit LumaPlay runtime library.",
    ),
    RuntimeAssetSpec(
        key="lumaplay_x86_ubiapi_dll",
        category="lumaplay",
        arch="x86",
        relative_path="runtime/lumaplay/x86/UbiAPI.dll",
        expected_exports=136,
        source_binary_name="uplay_r1.dll",
        notes="Genuine 32-bit Ubisoft uplay_r1.dll (136 exports) placed as UbiAPI.dll.",
    ),
    RuntimeAssetSpec(
        key="lumaplay_x64_exe",
        category="lumaplay",
        arch="x64",
        relative_path="runtime/lumaplay/x64/LumaPlay_x64.exe",
        notes="64-bit LumaPlay launcher executable.",
    ),
    RuntimeAssetSpec(
        key="lumaplay_x64_dll",
        category="lumaplay",
        arch="x64",
        relative_path="runtime/lumaplay/x64/LumaPlay_x64.dll",
        notes="64-bit LumaPlay runtime library.",
    ),
    RuntimeAssetSpec(
        key="lumaplay_x64_ubiapi_dll",
        category="lumaplay",
        arch="x64",
        relative_path="runtime/lumaplay/x64/UbiAPI.dll",
        expected_exports=136,
        source_binary_name="uplay_r164.dll",
        notes="Genuine 64-bit Ubisoft uplay_r164.dll (136 exports) placed as UbiAPI.dll.",
    ),
    RuntimeAssetSpec(
        key="uplay_r1_loader_2011_x86",
        category="loader_r1",
        arch="x86",
        relative_path="runtime/loaders/r1_x86/uplay_r1_loader_2011.dll",
        expected_exports=3,
        marker_export="UPLAY_Init",
        notes="Signed 2011 x86 R1 loader (3 exports: UPLAY_Init, UPLAY_Quit, UPLAY_ACH_Write).",
    ),
    RuntimeAssetSpec(
        key="uplay_r1_loader_2013_x86",
        category="loader_r1",
        arch="x86",
        relative_path="runtime/loaders/r1_x86/uplay_r1_loader_2013.dll",
        expected_exports=66,
        marker_export="UPLAY_Startup",
        notes="Signed 2013 x86 R1 loader (66 exports: UPLAY_Startup / UPLAY_Release).",
    ),
    RuntimeAssetSpec(
        key="uplay_r1_loader_2018_x86",
        category="loader_r1",
        arch="x86",
        relative_path="runtime/loaders/r1_x86/uplay_r1_loader_2018.dll",
        expected_exports=106,
        marker_export="UPLAY_Start",
        notes="Signed 2018 x86 R1 loader (106 exports: UPLAY_Start / UPLAY_StartCN).",
    ),
    RuntimeAssetSpec(
        key="uplay_r1_loader64_x64",
        category="loader_r1",
        arch="x64",
        relative_path="runtime/loaders/r1_x64/uplay_r1_loader64.dll",
        notes="Signed 64-bit Uplay R1 loader.",
    ),
    RuntimeAssetSpec(
        key="upc_r2_loader_x86",
        category="loader_r2",
        arch="x86",
        relative_path="runtime/loaders/r2_x86/upc_r2_loader.dll",
        optional=True,
        notes="Optional signed 32-bit Ubisoft Connect R2 loader.",
    ),
    RuntimeAssetSpec(
        key="upc_r2_loader64_x64",
        category="loader_r2",
        arch="x64",
        relative_path="runtime/loaders/r2_x64/upc_r2_loader64.dll",
        optional=True,
        notes="Optional signed 64-bit Ubisoft Connect R2 loader.",
    ),
    RuntimeAssetSpec(
        key="ach_core32_x86",
        category="proxy",
        arch="x86",
        relative_path="runtime/proxy/ach_core32.dll",
        expected_exports=27,
        marker_export="ACH_CORE_IsUniversalEngine",
        notes="32-bit Universal Ubisoft R1/R2 achievement capture engine (version.dll / dinput8.dll / ASI).",
    ),
    RuntimeAssetSpec(
        key="ach_core64_x64",
        category="proxy",
        arch="x64",
        relative_path="runtime/proxy/ach_core64.dll",
        expected_exports=27,
        marker_export="ACH_CORE_IsUniversalEngine",
        notes="64-bit Universal Ubisoft R1/R2 achievement capture engine (version.dll / dinput8.dll / ASI).",
    ),
    RuntimeAssetSpec(
        key="uplay_r1_proxy32_x86",
        category="proxy",
        arch="x86",
        relative_path="runtime/proxy/uplay_r1_proxy32.dll",
        marker_export="UPLAY_PROXY_IsUniversalBridge",
        optional=True,
        notes="32-bit legacy Uplay R1 loader proxy DLL.",
    ),
    RuntimeAssetSpec(
        key="uplay_r1_proxy64_x64",
        category="proxy",
        arch="x64",
        relative_path="runtime/proxy/uplay_r1_proxy64.dll",
        marker_export="UPLAY_PROXY_IsUniversalBridge",
        optional=True,
        notes="64-bit legacy Uplay R1 loader proxy DLL.",
    ),
)


@dataclass(frozen=True)
class RuntimePaths:
    """Resolved runtime asset directory layout anchored to a project or bundle root."""

    root_dir: Path = resolve_runtime_root()

    @classmethod
    def from_root(cls, root_dir: Path | str = PROJECT_ROOT) -> "RuntimePaths":
        return cls(root_dir=Path(root_dir).resolve())

    @property
    def runtime_dir(self) -> Path:
        return self.root_dir / "runtime"

    @property
    def readme_path(self) -> Path:
        return self.runtime_dir / "README.md"

    @property
    def manifest_path(self) -> Path:
        return self.runtime_dir / "manifest.json"

    @property
    def lumaplay_x86_dir(self) -> Path:
        return self.runtime_dir / "lumaplay" / "x86"

    @property
    def lumaplay_x64_dir(self) -> Path:
        return self.runtime_dir / "lumaplay" / "x64"

    @property
    def loaders_r1_x86_dir(self) -> Path:
        return self.runtime_dir / "loaders" / "r1_x86"

    @property
    def loaders_r1_x64_dir(self) -> Path:
        return self.runtime_dir / "loaders" / "r1_x64"

    @property
    def loaders_r2_x86_dir(self) -> Path:
        return self.runtime_dir / "loaders" / "r2_x86"

    @property
    def loaders_r2_x64_dir(self) -> Path:
        return self.runtime_dir / "loaders" / "r2_x64"

    @property
    def proxy_dir(self) -> Path:
        return self.runtime_dir / "proxy"

    @property
    def ach_core32_dll(self) -> Path:
        return self.proxy_dir / "ach_core32.dll"

    @property
    def ach_core64_dll(self) -> Path:
        return self.proxy_dir / "ach_core64.dll"

    @property
    def uplay_r1_proxy32_dll(self) -> Path:
        return self.proxy_dir / "uplay_r1_proxy32.dll"

    @property
    def uplay_r1_proxy64_dll(self) -> Path:
        return self.proxy_dir / "uplay_r1_proxy64.dll"

    def all_directories(self) -> Tuple[Path, ...]:
        return (
            self.lumaplay_x86_dir,
            self.lumaplay_x64_dir,
            self.loaders_r1_x86_dir,
            self.loaders_r1_x64_dir,
            self.loaders_r2_x86_dir,
            self.loaders_r2_x64_dir,
        )

    def ensure_layout(self) -> Tuple[Path, ...]:
        """Create all expected `runtime/` subdirectories if missing."""
        dirs = self.all_directories()
        for folder in dirs:
            folder.mkdir(parents=True, exist_ok=True)
        return dirs

    def lumaplay_dir(self, arch: str) -> Path:
        norm = arch.strip().lower()
        if norm == "x86":
            return self.lumaplay_x86_dir
        if norm == "x64":
            return self.lumaplay_x64_dir
        raise ValueError(f"Unsupported architecture '{arch}'. Expected 'x86' or 'x64'.")

    def lumaplay_files(self, arch: str) -> Dict[str, Path]:
        norm = arch.strip().lower()
        folder = self.lumaplay_dir(norm)
        return {
            "exe": folder / f"LumaPlay_{norm}.exe",
            "dll": folder / f"LumaPlay_{norm}.dll",
            "ubiapi": folder / "UbiAPI.dll",
        }

    def r1_x86_loader_path(self, variant: str = "2013") -> Path:
        key = str(variant).strip()
        filename = R1_X86_VARIANTS.get(key)
        if not filename:
            valid = ", ".join(sorted(R1_X86_VARIANTS))
            raise ValueError(f"Unknown R1 x86 loader variant '{variant}'. Expected one of: {valid}.")
        return self.loaders_r1_x86_dir / filename

    def loader_path(self, generation: str, arch: str, variant: Optional[str] = None) -> Path:
        gen = generation.strip().upper()
        norm_arch = arch.strip().lower()
        if gen == "R1":
            if norm_arch == "x86":
                return self.r1_x86_loader_path(variant or "2013")
            if norm_arch == "x64":
                return self.loaders_r1_x64_dir / "uplay_r1_loader64.dll"
        elif gen == "R2":
            if norm_arch == "x86":
                return self.loaders_r2_x86_dir / "upc_r2_loader.dll"
            if norm_arch == "x64":
                return self.loaders_r2_x64_dir / "upc_r2_loader64.dll"
        raise ValueError(
            f"Unsupported loader combination: generation='{generation}', arch='{arch}'."
        )

    def resolve_spec(self, spec: RuntimeAssetSpec) -> Path:
        return self.root_dir / Path(spec.relative_path)

    def ach_core_dll(self, arch: str) -> Path:
        """Resolve `ach_core32.dll` (x86) or `ach_core64.dll` (x64) inside `runtime/proxy/`."""
        norm = arch.strip().lower()
        filename = ACH_CORE_VARIANTS.get(norm)
        if not filename:
            raise ValueError(f"Unsupported architecture '{arch}'. Expected 'x86' or 'x64'.")
        return self.proxy_dir / filename

    def uplay_r1_proxy_dll(self, arch: str) -> Path:
        """Resolve `uplay_r1_proxy32.dll` (x86) or `uplay_r1_proxy64.dll` (x64) inside `runtime/proxy/`."""
        norm = arch.strip().lower()
        filename = LEGACY_R1_PROXY_VARIANTS.get(norm)
        if not filename:
            raise ValueError(f"Unsupported architecture '{arch}'. Expected 'x86' or 'x64'.")
        return self.proxy_dir / filename

    def check_presence(self) -> Dict[str, Dict[str, Any]]:
        """Read-only inventory of which expected runtime binaries are currently present."""
        inventory: Dict[str, Dict[str, Any]] = {}
        for spec in RUNTIME_ASSET_SPECS:
            target = self.resolve_spec(spec)
            exists = target.is_file()
            size = target.stat().st_size if exists else 0
            inventory[spec.key] = {
                "path": target,
                "exists": exists,
                "size": size,
                "arch": spec.arch,
                "category": spec.category,
                "expected_exports": spec.expected_exports,
                "marker_export": spec.marker_export,
                "optional": spec.optional,
            }
        return inventory

    def load_manifest(self) -> Optional[Dict[str, Any]]:
        """Load `runtime/manifest.json` if present and valid JSON."""
        if not self.manifest_path.is_file():
            return None
        try:
            data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, ValueError):
            return None


def resolve_ach_core_dll(arch: str, root_dir: Optional[Path | str] = None) -> Path:
    """Resolve `runtime/proxy/ach_core32.dll` or `ach_core64.dll` across dev and frozen PyInstaller layouts."""
    effective_root = Path(root_dir).resolve() if root_dir is not None else resolve_runtime_root()
    return RuntimePaths.from_root(effective_root).ach_core_dll(arch)


def resolve_uplay_r1_proxy_dll(arch: str, root_dir: Optional[Path | str] = None) -> Path:
    """Resolve `runtime/proxy/uplay_r1_proxy32.dll` or `uplay_r1_proxy64.dll` across dev and frozen layouts."""
    effective_root = Path(root_dir).resolve() if root_dir is not None else resolve_runtime_root()
    return RuntimePaths.from_root(effective_root).uplay_r1_proxy_dll(arch)
