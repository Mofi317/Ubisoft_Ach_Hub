# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller specification for Ubisoft Achievements Hub.

Supports two build modes controlled via UBIHUB_BUILD_MODE env var:
  - "public": Bundles ONLY 100% original open-source assets (Python GUI,
              games_db.json, and our own compiled R1/R2 Light Proxy DLLs).
              Excludes third-party LumaPlay and proprietary Ubisoft DLLs so the
              resulting EXE is safe for public GitHub Releases.
  - "full"  : (default) Bundles all locally populated runtime/ assets for
              personal offline all-in-one use.
"""

import os
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = Path(SPECPATH).resolve()
BUILD_MODE = os.environ.get("UBIHUB_BUILD_MODE", "full").strip().lower()
IS_PUBLIC = BUILD_MODE == "public"
APP_VERSION = "1.0.0"
EXE_NAME = f"Ubisoft_Ach_Hub_v{APP_VERSION}_Public" if IS_PUBLIC else f"Ubisoft_Ach_Hub_v{APP_VERSION}"

datas = [
    (str(ROOT / "games_db.json"), "."),
]
icon_file = ROOT / "assets" / "app_icon.ico"
if icon_file.is_file():
    datas.append((str(icon_file), "assets"))
datas += collect_data_files("customtkinter")

runtime_dir = ROOT / "runtime"
if runtime_dir.is_dir():
    if IS_PUBLIC:
        # Include documentation, manifest, and ONLY our original open-source compiled proxies
        for meta_name in ("README.md", "manifest.json"):
            meta_file = runtime_dir / meta_name
            if meta_file.is_file():
                datas.append((str(meta_file), "runtime"))
        proxy_dir = runtime_dir / "proxy"
        if proxy_dir.is_dir():
            for file_path in sorted(proxy_dir.glob("*.dll")):
                datas.append((str(file_path), str(Path("runtime") / "proxy")))
        dyn_loader = runtime_dir / "loaders" / "r1_x86" / "uplay_r1_loader_dynamic_all.dll"
        if dyn_loader.is_file():
            datas.append((str(dyn_loader), str(Path("runtime") / "loaders" / "r1_x86")))
    else:
        for file_path in runtime_dir.rglob("*"):
            if file_path.is_file() and file_path.name != ".gitkeep":
                rel_parent = file_path.parent.relative_to(ROOT)
                datas.append((str(file_path), str(rel_parent)))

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
    excludes=["pytest", "unittest"],
    noarchive=False,
)

pyz = PYZ(a.pure)

version_file = ROOT / "version_info.txt"

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name=EXE_NAME,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(icon_file) if icon_file.is_file() else None,
    version=str(version_file) if version_file.is_file() else None,
)
