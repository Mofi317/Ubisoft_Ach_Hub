"""v1.3.0 native tests: what the R1 proxy, R2 proxy and side-load DLL do to an existing achievements.json.

The host EXE imports the Uplay loader like a game does. For the proxies the loader is the built DLL with a
mock original behind it; for the side-load DLL the loader is the mock and the DLL is `version.dll`.
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List

import pytest

from tests.test_beta_hardening import _find_mingw32_gpp, _find_mingw64_tools, _require_native_tests

ROOT = Path(__file__).resolve().parents[1]

MOCK = r"""
#define X extern "C" __declspec(dllexport) int __cdecl
#ifdef R2
X UPC_AchievementUnlock(void*, unsigned, void*, void*) { return 0; }
X UPC_Uninit() { return 0; }
#else
X UPLAY_ACH_EarnAchievement(unsigned, void*) { return 1; }
X UPLAY_Quit() { return 1; }
#endif
"""

# Calls come from stdin, one per line, and each is answered, so a test can change files in between.
HOST = r"""
#include <windows.h>
#include <cstdio>
#include <cstdlib>
extern "C" DWORD WINAPI GetFileVersionInfoSizeW(LPCWSTR, LPDWORD);
#define I extern "C" __declspec(dllimport) int __cdecl
#ifdef R2
I UPC_AchievementUnlock(void*, unsigned, void*, void*);
I UPC_Uninit();
static void Earn(unsigned id) { UPC_AchievementUnlock(nullptr, id, nullptr, nullptr); }
static void Quit() { UPC_Uninit(); }
#else
I UPLAY_ACH_EarnAchievement(unsigned, void*);
I UPLAY_Quit();
static void Earn(unsigned id) { UPLAY_ACH_EarnAchievement(id, nullptr); }
static void Quit() { UPLAY_Quit(); }
#endif
int main() {
    DWORD d = 0;
    GetFileVersionInfoSizeW(L"C:\\Windows\\System32\\kernel32.dll", &d);
    for (int i = 0; i < 200 && GetFileAttributesW(L"uplay_ach_debug.log") == INVALID_FILE_ATTRIBUTES; ++i) Sleep(25);
    Sleep(300); // the side-load DLL patches the import table right after it writes the log
    char line[64];
    while (std::fgets(line, sizeof(line), stdin)) {
        const ULONGLONG t0 = GetTickCount64();
        if (line[0] == 'q') Quit(); else Earn(static_cast<unsigned>(std::atoi(line)));
        std::printf("%llu\n", static_cast<unsigned long long>(GetTickCount64() - t0));
        std::fflush(stdout);
    }
    return 0;
}
"""


def _skip(reason: str) -> None:
    if _require_native_tests():
        pytest.fail(f"REQUIRE_NATIVE_TESTS=1: {reason}")
    pytest.skip(reason)


@pytest.fixture(scope="module")
def build(tmp_path_factory: pytest.TempPathFactory) -> Callable[[str, str], Path]:
    cache: Dict[str, Path] = {}

    def get(gen: str, arch: str) -> Path:
        key = gen + arch
        if key not in cache:
            tools64 = _find_mingw64_tools()
            gpp = _find_mingw32_gpp() if arch == "32" else (tools64[0] if tools64 else None)
            if gpp is None:
                _skip(f"MinGW g++ for {arch}-bit not found")
            assert gpp is not None
            out = tmp_path_factory.mktemp(key)
            (out / "mock.cpp").write_text(MOCK, encoding="utf-8")
            (out / "host.cpp").write_text(HOST, encoding="utf-8")
            env = dict(os.environ, PATH=f"{gpp.parent};{os.environ.get('PATH', '')}")
            base = [str(gpp), "-O1", "-static"] + (["-DR2"] if gen == "r2" else [])
            loader = _loader(gen, arch)
            subprocess.check_call([*base, "-shared", "mock.cpp", "-o", loader, "-Wl,--out-implib,libm.a"], env=env, cwd=out)
            subprocess.check_call([*base, "host.cpp", "libm.a", "-lversion", "-o", "host.exe"], env=env, cwd=out)
            cache[key] = out
        return cache[key]

    return get


def _loader(gen: str, arch: str) -> str:
    suffix = "64" if arch == "64" else ""
    return f"upc_r2_loader{suffix}.dll" if gen == "r2" else f"uplay_r1_loader{suffix}.dll"


class Game:
    def __init__(self, tmp_path: Path, build: Callable[[str, str], Path], kind: str, arch: str) -> None:
        dll = ROOT / "runtime" / "proxy" / f"uplay_{kind}{arch}.dll"
        if not dll.is_file():
            _skip(f"{dll.name} is not built")
        gen = kind[:2]
        kit = build(gen, arch)
        self.dir = tmp_path / "game"
        self.dir.mkdir()
        self.saves = tmp_path / "out"
        self.saves.mkdir()
        self.file = self.saves / "achievements.json"
        shutil.copy2(kit / "host.exe", self.dir / "host.exe")
        if kind.endswith("sideload"):
            shutil.copy2(kit / _loader(gen, arch), self.dir / _loader(gen, arch))
            shutil.copy2(dll, self.dir / "version.dll")
        else:
            shutil.copy2(kit / _loader(gen, arch), self.dir / f"uplay_{gen}_orig{arch}.dll")
            shutil.copy2(dll, self.dir / _loader(gen, arch))
        (self.dir / "uplay_ach_map.ini").write_text(
            f"[Settings]\nSteamAppId=1\nWriteGSE=0\nKeyPrefix=A_\nCustomJsonDir={self.saves}\n", encoding="utf-8"
        )
        self.proc = subprocess.Popen(
            [str(self.dir / "host.exe")], cwd=self.dir, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )

    def call(self, what: str) -> int:
        """Run one game call and return how many milliseconds the game thread waited."""
        assert self.proc.stdin and self.proc.stdout
        self.proc.stdin.write(what + "\n")
        self.proc.stdin.flush()
        return int(self.proc.stdout.readline())

    def saved(self) -> Dict[str, Any]:
        return json.loads(self.file.read_text(encoding="utf-8"))

    def close(self) -> None:
        self.proc.communicate(timeout=20)
        assert self.proc.returncode == 0


@pytest.fixture(params=[f"{k}-{a}" for k in ("r1_proxy", "r2_proxy", "r1_sideload") for a in ("32", "64")])
def game(request: pytest.FixtureRequest, tmp_path: Path, build: Callable[[str, str], Path]) -> Iterator[Game]:
    kind, arch = request.param.split("-")
    g = Game(tmp_path, build, kind, arch)
    try:
        yield g
    finally:
        g.close()


class Exclusive:
    """Keeps a file open without sharing, like a backup or antivirus program."""

    def __init__(self, path: Path) -> None:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.restype = ctypes.c_void_p
        self._close = k32.CloseHandle
        self._close.argtypes = [ctypes.c_void_p]
        self._h = k32.CreateFileW(str(path), 0x80000000, 0, None, 3, 0x80, None)
        assert self._h not in (None, ctypes.c_void_p(-1).value), ctypes.get_last_error()

    def release(self) -> None:
        self._close(self._h)


EARLIER: Dict[str, Any] = {
    "A_1": {"earned": True, "earned_time": 111, "displayName": "\u0627\u0644\u0623\u0648\u0644", "description": "d1"},
    "A_2": {"earned": False, "earned_time": 0, "displayName": "The Truth", "description": "the true ending"},
    "A_3": {"earned": False, "earned_time": 0, "displayName": "Third", "progress": 4},
}


def _write(game: Game) -> bytes:
    game.file.write_text(json.dumps(EARLIER, ensure_ascii=False, indent=2), encoding="utf-8")
    return game.file.read_bytes()


def test_other_entries_and_details_are_kept(game: Game) -> None:
    _write(game)
    game.call("3")
    game.call("9")
    now = game.saved()
    assert now["A_1"] == EARLIER["A_1"]
    assert now["A_2"] == EARLIER["A_2"], "a locked entry stays locked, whatever its description says"
    assert now["A_3"]["earned"] is True and now["A_3"]["earned_time"] > 0
    assert (now["A_3"]["displayName"], now["A_3"]["progress"]) == ("Third", 4)
    assert now["A_9"]["earned"] is True
    assert sorted(p.name for p in game.saves.iterdir()) == ["achievements.json"]


def test_blocked_file_is_not_replaced_and_the_unlock_is_saved_later(game: Game) -> None:
    before = _write(game)
    held = Exclusive(game.file)
    try:
        waited: List[int] = [game.call("3"), game.call("9"), game.call("3")]
    finally:
        held.release()
    assert game.file.read_bytes() == before
    assert waited[0] < 2500 and max(waited[1:]) < 200, waited
    game.call("q")
    now = game.saved()
    assert now["A_1"] == EARLIER["A_1"] and now["A_3"]["earned"] is True and now["A_9"]["earned"] is True


def test_waits_for_the_hubs_lock(game: Game) -> None:
    from core.atomic_io import interprocess_dir_lock

    before = _write(game)
    with interprocess_dir_lock(game.saves):
        game.call("3")
        assert game.file.read_bytes() == before
    game.call("q")
    assert game.saved()["A_3"]["earned"] is True


def test_damaged_file_is_set_aside(game: Game) -> None:
    game.file.write_text('{"A_1": {"earned": true}, oops', encoding="utf-8")
    game.call("3")
    assert set(game.saved()) == {"A_3"}
    copies = [p for p in game.saves.iterdir() if ".corrupt-" in p.name]
    assert [p.read_text(encoding="utf-8") for p in copies] == ['{"A_1": {"earned": true}, oops']


@pytest.mark.parametrize("text", [
    '{"A_1": {"earned": true, "earned_time": 111},}',
    '{"A_1": {"earned": true, "earned_time": 111,},\n}\n',
])
def test_a_trailing_comma_does_not_cost_the_earlier_achievements(game: Game, text: str) -> None:
    game.file.write_text(text, encoding="utf-8")
    game.call("3")
    now = game.saved()
    assert now["A_1"] == {"earned": True, "earned_time": 111} and now["A_3"]["earned"] is True
    assert sorted(p.name for p in game.saves.iterdir()) == ["achievements.json"]


# The save code alone, with two folders. The DLLs always use the real %APPDATA%, which a test must not touch.
TWO_FOLDERS = r"""
#include <cstdio>
#include <iostream>
#include "proxy_save.h"
static void Log(const std::string&) {}
int main() {
    std::string cmd, dir, key;
    while (std::cin >> cmd >> dir >> key) {
        if (cmd == "save") proxy_save::RetryPending(&Log), proxy_save::Save(std::wstring(dir.begin(), dir.end()), key, &Log);
        else proxy_save::RetryPending(&Log, true);
        std::cout << proxy_save::g_pending.size() << std::endl;
    }
}
"""


def test_a_blocked_folder_does_not_stop_the_other_one(tmp_path: Path) -> None:
    tools = _find_mingw64_tools()
    if tools is None:
        _skip("MinGW g++ not found")
    assert tools is not None
    (tmp_path / "t.cpp").write_text(TWO_FOLDERS, encoding="utf-8")
    env = dict(os.environ, PATH=f"{tools[0].parent};{os.environ.get('PATH', '')}")
    subprocess.check_call([str(tools[0]), "-std=c++17", "-O1", "-static", "-Wall", "-Wextra", "-Werror",
                           "-I", str(ROOT / "native_proxy"), "t.cpp", "-o", "t.exe"], env=env, cwd=tmp_path)
    for name in ("good", "bad"):
        (tmp_path / name).mkdir()
    blocked = tmp_path / "bad" / "achievements.json"
    blocked.write_text("{}", encoding="utf-8")
    proc = subprocess.Popen([str(tmp_path / "t.exe")], cwd=tmp_path, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    assert proc.stdin and proc.stdout

    def run(line: str) -> int:
        assert proc.stdin and proc.stdout
        proc.stdin.write(line + "\n")
        proc.stdin.flush()
        return int(proc.stdout.readline())

    held = Exclusive(blocked)
    try:
        for i, key in enumerate(("K1", "K2", "K3"), 1):
            assert run(f"save bad {key}") == i
            assert run(f"save good {key}") == i
        good = json.loads((tmp_path / "good" / "achievements.json").read_text(encoding="utf-8"))
        assert sorted(good) == ["K1", "K2", "K3"], "the healthy folder gets every unlock at once"
    finally:
        held.release()
    assert run("quit - -") == 0
    proc.communicate(timeout=10)
    assert sorted(json.loads(blocked.read_text(encoding="utf-8"))) == ["K1", "K2", "K3"]
