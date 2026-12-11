import json
import os
import shutil
import struct
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


EMULATOR_FOLDERS = {
    "mini_uplay_r1/x86": "Place 32-bit Mini_Uplay_API_Emu files here (uplay_r1_loader.dll).",
    "mini_uplay_r1/x64": "Place 64-bit Mini_Uplay_API_Emu files here (uplay_r1_loader64.dll).",
    "lumaplay/x86": "Place 32-bit LumaPlay files here (LumaPlay_x86.exe, UbiAPI.dll, LumaPlayFiles/, and clean uplay_r1_loader.dll).",
    "lumaplay/x64": "Place 64-bit LumaPlay files here (LumaPlay_x64.exe, UbiAPI.dll, LumaPlayFiles/, and clean uplay_r1_loader64.dll).",
    "goldberg_r2/x86": "Place 32-bit Goldberg Uplay R2 files here (upc_r2_loader.dll) - optional if already installed.",
    "goldberg_r2/x64": "Place 64-bit Goldberg Uplay R2 files here (upc_r2_loader64.dll / uplay_r2_loader64.dll) - optional if already installed.",
    "native_proxy/r1_x86": "Place your compiled 32-bit R1 proxy DLL here (uplay_r1_loader.dll).",
    "native_proxy/r1_x64": "Place your compiled 64-bit R1 proxy DLL here (uplay_r1_loader64.dll).",
    "native_proxy/r2_x64": "Place your compiled 64-bit R2 proxy DLL here (uplay_r2_loader64.dll).",
}

BACKUP_ROOT_NAME = "_ubihub_backup"


def ensure_emulator_dirs(hub_root: str) -> Path:
    emu_root = Path(hub_root) / "emulators"
    for rel, note in EMULATOR_FOLDERS.items():
        d = emu_root / rel
        d.mkdir(parents=True, exist_ok=True)
        readme = d / "README.txt"
        if not readme.exists():
            readme.write_text(
                f"BYOB Drop Folder: {rel}\n\n{note}\n\n"
                "Do NOT commit emulator binaries to GitHub.\n",
                encoding="utf-8",
            )
    return emu_root


def detect_pe_arch(exe_path: Path) -> Optional[str]:
    try:
        data = exe_path.read_bytes()[:4096]
        if len(data) < 0x40 or data[:2] != b"MZ":
            return None
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_off + 6 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
            return None
        machine = struct.unpack_from("<H", data, pe_off + 4)[0]
        if machine == 0x014C:
            return "x86"
        if machine == 0x8664:
            return "x64"
    except OSError:
        return None
    return None


def resolve_game_exe(game_dir: str, game: Dict[str, Any]) -> str:
    gdir = Path(game_dir)
    candidates: List[str] = []
    for field in ("exe", "executable", "main_exe"):
        val = game.get(field)
        if isinstance(val, str) and val.strip():
            candidates.append(val.strip())
    for field in ("executables", "exes"):
        vals = game.get(field)
        if isinstance(vals, list):
            candidates.extend(str(v).strip() for v in vals if str(v).strip())

    for name in candidates:
        if (gdir / name).is_file():
            return name
    if candidates:
        return candidates[0]

    if gdir.is_dir():
        exes = sorted(
            [
                p for p in gdir.glob("*.exe")
                if not any(tok in p.name.lower() for tok in ("lumaplay", "unins", "dxsetup", "vcredist", "uplaybrowser"))
            ],
            key=lambda p: p.stat().st_size,
            reverse=True,
        )
        if exes:
            return exes[0].name
    return "Game.exe"


def resolve_arch_and_gen(game_dir: str, game: Dict[str, Any]) -> Tuple[str, str]:
    gdir = Path(game_dir)
    exe_name = resolve_game_exe(game_dir, game)
    arch = detect_pe_arch(gdir / exe_name) if gdir.is_dir() else None
    if not arch:
        arch = str(game.get("arch", "x86")).lower()
    arch = "x64" if "64" in arch else "x86"

    gen = str(game.get("generation", "")).upper()
    if gen not in ("R1", "R2") and gdir.is_dir():
        lower_names = {p.name.lower() for p in gdir.iterdir() if p.is_file()}
        if lower_names & {"upc_r2_loader.dll", "upc_r2_loader64.dll", "uplay_r2_loader64.dll"}:
            gen = "R2"
        else:
            gen = "R1"
    return arch, (gen if gen in ("R1", "R2") else "R1")


def _primary_uplay_id(game: Dict[str, Any]) -> str:
    ids = game.get("uplay_ids")
    if isinstance(ids, list) and ids:
        return str(ids[0])
    return str(game.get("uplay_id", "0"))


def _iter_achievements(game: Dict[str, Any]) -> List[Tuple[int, str, str, str]]:
    prefix = str(game.get("key_prefix") or game.get("prefix") or "")
    zpad = int(game.get("zero_pad", 0) or 0)
    raw = game.get("achievements", {})
    items: List[Tuple[int, str, str, str]] = []

    def make_entry(raw_id: Any, val: Any) -> Optional[Tuple[int, str, str, str]]:
        digits = "".join(ch for ch in str(raw_id) if ch.isdigit())
        if not digits:
            return None
        num = int(digits)
        padded = str(num).zfill(zpad) if zpad > 0 else str(num)
        default_api = f"{prefix}{padded}"
        if isinstance(val, dict):
            api = str(val.get("api") or val.get("api_name") or val.get("steam_api") or default_api)
            name = str(val.get("name") or val.get("displayName") or f"Achievement {num}")
            desc = str(val.get("desc") or val.get("description") or "")
        else:
            api = default_api
            parts = str(val).split(" - ", 1)
            name = parts[0].strip()
            desc = parts[1].strip() if len(parts) > 1 else ""
        return (num, api, name, desc)

    if isinstance(raw, dict):
        for k, v in raw.items():
            entry = make_entry(k, v)
            if entry:
                items.append(entry)
    elif isinstance(raw, list):
        for idx, v in enumerate(raw, 1):
            raw_id = v.get("id", idx) if isinstance(v, dict) else idx
            entry = make_entry(raw_id, v)
            if entry:
                items.append(entry)

    items.sort(key=lambda x: x[0])
    return items


def _resolve_drop_dir(hub_root: str, backend: str, arch: str, generation: str) -> Path:
    emu_root = ensure_emulator_dirs(hub_root)
    arch_norm = "x64" if str(arch).lower() == "x64" else "x86"
    gen_norm = "r2" if str(generation).upper() == "R2" else "r1"

    if backend == "mini_uplay_r1":
        return emu_root / "mini_uplay_r1" / arch_norm
    if backend == "lumaplay":
        return emu_root / "lumaplay" / arch_norm
    if backend == "goldberg_r2":
        return emu_root / "goldberg_r2" / arch_norm
    if backend == "native_proxy":
        sub = "r2_x64" if gen_norm == "r2" else f"r1_{arch_norm}"
        return emu_root / "native_proxy" / sub
    raise ValueError(f"Unsupported backend: {backend}")


def _list_payload_items(drop_dir: Path) -> List[Path]:
    if not drop_dir.exists():
        return []
    return [p for p in drop_dir.iterdir() if p.name.lower() != "readme.txt"]


def _build_lumaplay_ini(game_dir: str, game: Dict[str, Any]) -> str:
    exe = resolve_game_exe(game_dir, game)
    uplay_id = _primary_uplay_id(game)
    achs = _iter_achievements(game)
    num_ach = len(achs) if achs else int(game.get("num_achievements", 60) or 60)
    uconn_ach = int(game.get("uplay_connection_ach", 1))
    bf_dec = int(game.get("blackflag_decrypted", 1 if uplay_id in ("273", "437") else 0))

    lines = [
        "[LumaPlay]",
        f"GameExe = {exe}",
        "OnlyOwnThisGame = 0",
        f"UnlockDLC = {2 if uplay_id in ('273', '437') else 1}",
        "OfflineMode = 0",
        "Language = en-US",
        "AccountID = 11111111-1111-1111-1111-111111111111",
        "CDkey = 1111-1111-1111-1111",
        "Email = LumaPlay@LumaPlay.com",
        "PlayerName = LumaPlay",
        "Password = LumaPlay",
        "Ticket = LumaPlay",
        "",
        "[DLC]",
    ]
    if uplay_id in ("273", "437"):
        for d in ("518", "519", "520", "521", "522", "523", "565", "567", "607", "620"):
            lines.append(f"DLC_{d} = 1")
        for d in ("515", "516", "517", "524"):
            lines.append(f"DLC_{d} = 0")

    lines += [
        "",
        "[Chunks]",
        "NumChunks = 0",
        "",
        "[Achievements]",
        "GenerateAchievementReportOnExit = 0",
        f"NumberOfAchievements = {num_ach}",
        f"UplayGameID = {uplay_id}",
    ]
    for num, _api, name, desc in achs:
        label = f"{name} - {desc}" if desc else name
        lines.append(f"Achievement_{num} = {label}")

    lines += [
        "",
        "[Log]",
        "LogFile = 1",
        "",
        "[UplayConnection]",
        f"Achievements = {uconn_ach}",
        "Avatar = 1",
        "Chat = 1",
        "Friends = 1",
        "Overlay = 1",
        "Party = 1",
        "Win = 1",
        "User = 1",
        "Options = 1",
        "Store = 1",
        "",
        "[LiberationHD]",
        "DecryptedSaveFiles = 0",
        "",
        "[BlackFlag]",
        f"DecryptedSaveFiles = {bf_dec}",
    ]
    return "\n".join(lines) + "\n"


def _build_mini_uplay_ini(game: Dict[str, Any]) -> str:
    uplay_id = _primary_uplay_id(game)
    steam_id = str(game.get("steam_appid", ""))
    lines = [
        "[Uplay]",
        f"GameUplayId = {uplay_id}",
        "Achievements = 1",
        "Logging = 1",
        "SaveType = 0",
        "SavePath =",
    ]
    if steam_id.isdigit():
        lines.append(f"AchSavePath = %APPDATA%\\GSE Saves\\{steam_id}")
    return "\n".join(lines) + "\n"


def _build_mini_uplay_schema(game: Dict[str, Any]) -> str:
    schema: Dict[str, Any] = {}
    for num, _api, name, desc in _iter_achievements(game):
        schema[str(num)] = {"displayName": name, "earned": 0, "description": desc}
    return json.dumps(schema, indent=2, ensure_ascii=False) + "\n"


def _build_goldberg_r2_ini(game: Dict[str, Any]) -> str:
    steam_id = str(game.get("steam_appid", ""))
    prefix = str(game.get("key_prefix") or game.get("prefix") or "")
    lines = [
        "[Settings]",
        "Achievements = 1",
        "Logging = 1",
        "SaveType = 0",
        "SavePath =",
        "SaveExtension = .save",
        f"AchKeyPrefix = {prefix}",
        "AchSaveType = 1",
        f"AchSavePath = %APPDATA%\\GSE Saves\\{steam_id}" if steam_id.isdigit() else "AchSavePath =",
    ]
    return "\n".join(lines) + "\n"


def _build_native_proxy_ini(game: Dict[str, Any]) -> str:
    steam_id = str(game.get("steam_appid", ""))
    lines = ["[Settings]", f"SteamAppId={steam_id}", "IdOffset=0", "", "[Achievements]"]
    for num, api, _name, _desc in _iter_achievements(game):
        lines.append(f"{num}={api}")
    return "\n".join(lines) + "\n"


def preview_deploy(
    hub_root: str, game_dir: str, game: Dict[str, Any], backend: str
) -> Dict[str, Any]:
    arch_use, gen_use = resolve_arch_and_gen(game_dir, game)
    drop_dir = _resolve_drop_dir(hub_root, backend, arch_use, gen_use)
    payload = _list_payload_items(drop_dir)
    warnings: List[str] = []
    actions: List[str] = []

    if not payload and backend != "goldberg_r2":
        warnings.append(f"Drop folder is empty: {drop_dir}")

    actions.append(f"Backup touched game files -> {Path(game_dir) / BACKUP_ROOT_NAME}")
    if payload:
        names = ", ".join(p.name + ("/" if p.is_dir() else "") for p in payload)
        actions.append(f"Copy user binaries from {drop_dir.name}/: {names}")

    if backend == "lumaplay":
        dll_name = "uplay_r1_loader64.dll" if arch_use == "x64" else "uplay_r1_loader.dll"
        if not any(p.name.lower() == dll_name for p in payload):
            warnings.append(
                f"No clean '{dll_name}' inside {drop_dir}. "
                "Make sure the game folder already contains the original signed Ubisoft DLL."
            )
        actions.append("Generate LumaPlay.ini (OfflineMode=0, GenerateAchievementReportOnExit=0, LogFile=1)")
    elif backend == "mini_uplay_r1":
        actions.append("Generate upc_r1.ini (Achievements=1, AchSavePath=%APPDATA%\\GSE Saves\\<AppId>)")
        actions.append("Generate strictly valid achievements_schema.json")
    elif backend == "goldberg_r2":
        actions.append("Generate upc_r2.ini (AchSaveType=1, AchSavePath, AchKeyPrefix)")
    elif backend == "native_proxy":
        orig_map = {
            ("R1", "x86"): ("uplay_r1_loader.dll", "uplay_r1_orig32.dll"),
            ("R1", "x64"): ("uplay_r1_loader64.dll", "uplay_r1_orig64.dll"),
            ("R2", "x64"): ("uplay_r2_loader64.dll", "uplay_r2_orig64.dll"),
        }
        src_dll, orig_dll = orig_map.get((gen_use, arch_use), ("uplay_r1_loader.dll", "uplay_r1_orig32.dll"))
        actions.append(f"Preserve existing {src_dll} -> {orig_dll} and copy proxy DLL")
        actions.append("Generate uplay_ach_map.ini")

    lines = [
        "=== PRE-SETUP PREVIEW REPORT ===",
        f"Game Folder : {game_dir}",
        f"Game        : {game.get('name', 'Unknown')} ({gen_use} / {arch_use})",
        f"Executable  : {resolve_game_exe(game_dir, game)}",
        f"Backend     : {backend}",
        f"Drop Folder : {drop_dir}",
        "",
        "Planned Actions:",
    ]
    lines += [f"  {i}. {a}" for i, a in enumerate(actions, 1)]
    if warnings:
        lines += ["", "WARNINGS:"] + [f"  [!] {w}" for w in warnings]

    return {
        "can_proceed": bool(payload) or backend == "goldberg_r2",
        "drop_dir": str(drop_dir),
        "warnings": warnings,
        "report": "\n".join(lines),
    }


def apply_deploy(
    hub_root: str, game_dir: str, game: Dict[str, Any], backend: str
) -> Dict[str, Any]:
    gdir = Path(game_dir)
    if not gdir.is_dir():
        raise FileNotFoundError(f"Game folder not found: {game_dir}")

    arch_use, gen_use = resolve_arch_and_gen(game_dir, game)
    drop_dir = _resolve_drop_dir(hub_root, backend, arch_use, gen_use)
    payload = _list_payload_items(drop_dir)

    if not payload and backend != "goldberg_r2":
        raise FileNotFoundError(f"Drop folder is empty: {drop_dir}")

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    bkp_dir = gdir / BACKUP_ROOT_NAME / stamp
    bkp_dir.mkdir(parents=True, exist_ok=True)

    backed_up: List[str] = []
    deployed_files: List[str] = []
    deployed_dirs: List[str] = []

    def backup_if_exists(rel_name: str) -> None:
        target = gdir / rel_name
        dst = bkp_dir / rel_name
        if target.exists() and not dst.exists():
            if target.is_dir():
                shutil.copytree(target, dst, dirs_exist_ok=True)
            else:
                shutil.copy2(target, dst)
            backed_up.append(rel_name)

    if backend == "native_proxy":
        orig_map = {
            ("R1", "x86"): ("uplay_r1_loader.dll", "uplay_r1_orig32.dll"),
            ("R1", "x64"): ("uplay_r1_loader64.dll", "uplay_r1_orig64.dll"),
            ("R2", "x64"): ("uplay_r2_loader64.dll", "uplay_r2_orig64.dll"),
        }
        src_dll, orig_dll = orig_map.get((gen_use, arch_use), ("uplay_r1_loader.dll", "uplay_r1_orig32.dll"))
        if (gdir / src_dll).exists():
            backup_if_exists(src_dll)
            if not (gdir / orig_dll).exists():
                shutil.copy2(gdir / src_dll, gdir / orig_dll)
                deployed_files.append(orig_dll)

    for item in payload:
        backup_if_exists(item.name)
        dst = gdir / item.name
        if item.is_dir():
            shutil.copytree(item, dst, dirs_exist_ok=True)
            deployed_dirs.append(item.name)
        else:
            shutil.copy2(item, dst)
            deployed_files.append(item.name)

    written_configs: List[str] = []
    if backend == "lumaplay":
        backup_if_exists("LumaPlay.ini")
        ini_text = _build_lumaplay_ini(game_dir, game)
        (gdir / "LumaPlay.ini").write_text(ini_text, encoding="utf-8")
        written_configs.append("LumaPlay.ini")
        if (gdir / "LumaPlayFiles").is_dir():
            (gdir / "LumaPlayFiles" / "LumaPlay.ini").write_text(ini_text, encoding="utf-8")
    elif backend == "mini_uplay_r1":
        for cfg_name, content in (
            ("upc_r1.ini", _build_mini_uplay_ini(game)),
            ("achievements_schema.json", _build_mini_uplay_schema(game)),
        ):
            backup_if_exists(cfg_name)
            (gdir / cfg_name).write_text(content, encoding="utf-8")
            written_configs.append(cfg_name)
    elif backend == "goldberg_r2":
        backup_if_exists("upc_r2.ini")
        (gdir / "upc_r2.ini").write_text(_build_goldberg_r2_ini(game), encoding="utf-8")
        written_configs.append("upc_r2.ini")
    elif backend == "native_proxy":
        backup_if_exists("uplay_ach_map.ini")
        (gdir / "uplay_ach_map.ini").write_text(_build_native_proxy_ini(game), encoding="utf-8")
        written_configs.append("uplay_ach_map.ini")

    manifest = {
        "timestamp": stamp,
        "backend": backend,
        "arch": arch_use,
        "backed_up": backed_up,
        "deployed_files": list(dict.fromkeys(deployed_files + written_configs)),
        "deployed_dirs": deployed_dirs,
    }
    (bkp_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    steam_id = str(game.get("steam_appid", ""))
    if steam_id.isdigit():
        (Path(os.environ.get("APPDATA", "")) / "GSE Saves" / steam_id).mkdir(parents=True, exist_ok=True)

    return {
        "backup_dir": str(bkp_dir),
        "deployed_files": manifest["deployed_files"],
        "deployed_dirs": deployed_dirs,
    }


def restore_latest_backup(game_dir: str) -> Dict[str, Any]:
    gdir = Path(game_dir)
    bkp_root = gdir / BACKUP_ROOT_NAME
    if not bkp_root.is_dir():
        raise FileNotFoundError(f"No backup folder found in: {game_dir}")

    snapshots = sorted([p for p in bkp_root.iterdir() if p.is_dir()], reverse=True)
    if not snapshots:
        raise FileNotFoundError("No backup snapshots found.")

    latest = snapshots[0]
    manifest_path = latest / "manifest.json"
    restored: List[str] = []
    removed: List[str] = []

    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for fname in manifest.get("deployed_files", []):
            target = gdir / fname
            if target.is_file():
                target.unlink()
                removed.append(fname)
        for dname in manifest.get("deployed_dirs", []):
            target = gdir / dname
            if target.is_dir() and dname not in manifest.get("backed_up", []):
                shutil.rmtree(target)
                removed.append(dname + "/")

    for item in latest.iterdir():
        if item.name == "manifest.json":
            continue
        dst = gdir / item.name
        if item.is_dir():
            shutil.copytree(item, dst, dirs_exist_ok=True)
        else:
            shutil.copy2(item, dst)
        restored.append(item.name)

    return {"snapshot": latest.name, "removed": removed, "restored": restored}
