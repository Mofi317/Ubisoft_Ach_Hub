# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller `--onedir` specification for Universal Ubisoft Achievements Hub.

Builds a fast-launching windowed directory distribution via COLLECT(...):
  - `Ubisoft_Ach_Hub.exe` sits at the root of the output directory with the
    custom application icon and Windows v1.3.0.0 version metadata.
  - Python runtime, CustomTkinter assets, and `assets/app_icon.ico` live cleanly
    inside `_internal/`.
  - `games_db.json`, `runtime/`, and `HOW_TO_USE.txt` are staged by `build_exe.ps1`
    directly beside `Ubisoft_Ach_Hub.exe` (NOT inside `_internal/`) according to
    `UBIHUB_BUILD_MODE` ("full" vs "public").
"""

import os
import re
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = Path(SPECPATH).resolve()
_ver_text = (ROOT / "core" / "version.py").read_text(encoding="utf-8")
_ver_match = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', _ver_text, re.MULTILINE)
if not _ver_match:
    raise RuntimeError("Could not read __version__ from core/version.py")
APP_VERSION = _ver_match.group(1)
BUILD_MODE = os.environ.get("UBIHUB_BUILD_MODE", "full").strip().lower()
IS_PUBLIC = BUILD_MODE == "public"
DIST_DIR_NAME = (
    f"Ubisoft_Ach_Hub_v{APP_VERSION}_Public"
    if IS_PUBLIC
    else f"Ubisoft_Ach_Hub_v{APP_VERSION}_Full_AIO"
)

datas = collect_data_files("customtkinter")
icon_file = ROOT / "assets" / "app_icon.ico"
if icon_file.is_file():
    datas.append((str(icon_file), "assets"))

# Recovery copy: load_games_db() falls back to it when the file beside the EXE is damaged or missing.
datas.append((str(ROOT / "games_db.json"), "."))

hiddenimports = (
    collect_submodules("adapters")
    + collect_submodules("core")
    + [
        "customtkinter",
        "PIL._tkinter_finder",
        "pystray",
        "psutil",
    ]
)

a = Analysis(
    [str(ROOT / "main.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "unittest", "tests"],
    noarchive=False,
)

pyz = PYZ(a.pure)
version_file = ROOT / "version_info.txt"

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="Ubisoft_Ach_Hub",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(icon_file) if icon_file.is_file() else None,
    version=str(version_file) if version_file.is_file() else None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name=DIST_DIR_NAME,
)
