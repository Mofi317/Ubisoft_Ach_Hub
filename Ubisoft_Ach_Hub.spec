# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller specification for building standalone Ubisoft_Ach_Hub.exe."""

from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = Path(SPECPATH).resolve()

datas = [
    (str(ROOT / "games_db.json"), "."),
]
datas += collect_data_files("customtkinter")

# Bundle runtime/ assets (proxies, loaders, LumaPlay) when present locally
runtime_dir = ROOT / "runtime"
if runtime_dir.is_dir():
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

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="Ubisoft_Ach_Hub",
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
)
