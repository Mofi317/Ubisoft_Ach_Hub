"""v1.3.0 native tests: RecordOnlyAccepted, RawUnmappedIds and the debug-log cap (R1 + R2, x86 + x64).

A tiny runner EXE loads the built proxy next to a mock original loader whose result depends on the
achievement id, so every accepted/refused case is exercised against the real DLL.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Callable, Dict, List, Set, Tuple

import pytest

from tests.test_beta_hardening import _find_mingw32_gpp, _find_mingw64_tools, _require_native_tests

ROOT = Path(__file__).resolve().parents[1]
LOG = "uplay_ach_debug.log"
CAP = 1024 * 1024

# R1 results are a C bool: only the low byte counts, so 0x100 is a refusal and 0x101 is accepted.
# UPLAY_ACH_Write is different (genuine uplay_r1.dll): 0 = saved, 1 = refused, 2 = no answer.
# R2 results are a UPC_Result: negative is an error, 0 or a pending request id is accepted.
MOCK_ORIG = r"""
#define X extern "C" __declspec(dllexport) int __cdecl
static int R1(unsigned id) { return id == 2 ? 0 : id == 3 ? 0x100 : id == 4 ? 0x101 : 1; }
X UPLAY_ACH_EarnAchievement(unsigned id, void*) { return R1(id); }
X UPLAY_ACH_Write(unsigned id) { return id == 2 ? 1 : id == 3 ? 2 : 0; }
X UPLAY_WIN_SetActionsCompleted(const char**, unsigned n, void*) { return n == 1 ? 1 : 0; }
X UPC_AchievementUnlock(void*, unsigned id, void*, void*) { return id == 2 ? -1 : id == 3 ? -5 : id == 4 ? 77 : 0; }
"""
EMPTY_ORIG = 'extern "C" __declspec(dllexport) int __cdecl Unrelated() { return 1; }\n'

# argv: proxy.dll, then calls such as earn:1 write:2 upc:3 act:NAME act2:NAME repeat:N
RUNNER = r"""
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
typedef int(__cdecl* FEarn)(unsigned, void*);
typedef int(__cdecl* FWrite)(unsigned);
typedef int(__cdecl* FAct)(const char**, unsigned, void*);
typedef int(__cdecl* FUpc)(void*, unsigned, void*, void*);
template <class F> static F Get(HMODULE h, const char* n) { return reinterpret_cast<F>(reinterpret_cast<void*>(GetProcAddress(h, n))); }
int main(int argc, char** argv) {
    HMODULE h = LoadLibraryA(argv[1]);
    if (!h) { std::printf("load failed %lu\n", GetLastError()); return 9; }
    for (int i = 2; i < argc; ++i) {
        char* sep = std::strchr(argv[i], ':');
        *sep = 0;
        const char* v = sep + 1;
        unsigned id = static_cast<unsigned>(std::atoi(v));
        int r = -999;
        if (!std::strcmp(argv[i], "earn")) r = Get<FEarn>(h, "UPLAY_ACH_EarnAchievement")(id, nullptr);
        else if (!std::strcmp(argv[i], "write")) r = Get<FWrite>(h, "UPLAY_ACH_Write")(id);
        else if (!std::strcmp(argv[i], "upc")) r = Get<FUpc>(h, "UPC_AchievementUnlock")(nullptr, id, nullptr, nullptr);
        else if (!std::strcmp(argv[i], "act")) { const char* a[] = {v}; r = Get<FAct>(h, "UPLAY_WIN_SetActionsCompleted")(a, 1, nullptr); }
        else if (!std::strcmp(argv[i], "act2")) { const char* a[] = {v, "OTHER"}; r = Get<FAct>(h, "UPLAY_WIN_SetActionsCompleted")(a, 2, nullptr); }
        else if (!std::strcmp(argv[i], "repeat")) { for (unsigned k = 0; k < id; ++k) r = Get<FWrite>(h, "UPLAY_ACH_Write")(1); }
        std::printf("%d ", r);
    }
    return 0;
}
"""

Kit = Dict[str, Path]


@pytest.fixture(scope="module")
def kits(tmp_path_factory: pytest.TempPathFactory) -> Callable[[str], Kit]:
    cache: Dict[str, Kit] = {}

    def get(arch: str) -> Kit:
        if arch in cache:
            return cache[arch]
        tools64 = _find_mingw64_tools()
        gpp = _find_mingw32_gpp() if arch == "32" else (tools64[0] if tools64 else None)
        if gpp is None:
            _skip(f"MinGW g++ for {arch}-bit not found")
        assert gpp is not None
        out = tmp_path_factory.mktemp(f"kit{arch}")
        env = dict(os.environ, PATH=f"{gpp.parent};{os.environ.get('PATH', '')}")
        kit = {"orig": out / "orig.dll", "empty": out / "empty.dll", "runner": out / "runner.exe"}
        jobs = []
        for name, src, flags in (
            ("orig", MOCK_ORIG, ["-shared"]), ("empty", EMPTY_ORIG, ["-shared"]), ("runner", RUNNER, []),
        ):
            cpp = out / f"{name}.cpp"
            cpp.write_text(src, encoding="utf-8")
            jobs.append(subprocess.Popen([str(gpp), "-O1", "-static", *flags, str(cpp), "-o", str(kit[name])], env=env))
        assert [j.wait() for j in jobs] == [0, 0, 0]
        cache[arch] = kit
        return kit

    return get


def _skip(reason: str) -> None:
    if _require_native_tests():
        pytest.fail(f"REQUIRE_NATIVE_TESTS=1: {reason}")
    pytest.skip(reason)


def _setup(tmp_path: Path, kits: Callable[[str], Kit], gen: str, arch: str, settings: str, orig: str = "orig") -> Tuple[Path, Path]:
    dll = ROOT / "runtime" / "proxy" / f"uplay_{gen}_proxy{arch}.dll"
    if not dll.is_file():
        _skip(f"{dll.name} is not built")
    kit = kits(arch)
    game = tmp_path / "game"
    game.mkdir()
    suffix = "64" if arch == "64" else ""
    loader = game / (f"uplay_r1_loader{suffix}.dll" if gen == "r1" else f"upc_r2_loader{suffix}.dll")
    shutil.copy2(dll, loader)
    shutil.copy2(kit[orig], game / f"uplay_{gen}_orig{arch}.dll")
    shutil.copy2(kit["runner"], game / "runner.exe")
    (game / "uplay_ach_map.ini").write_text(
        f"[Settings]\nSteamAppId=1\nWriteGSE=0\nCustomJsonDir={tmp_path / 'out'}\n{settings}\n"
        "[Map]\n1=A_1\n2=A_2\n3=A_3\n4=A_4\n5=A_5\n[ActionMap]\nCLUB=A_CLUB\n",
        encoding="utf-8",
    )
    return game, loader


def _run(game: Path, loader: Path, *calls: str) -> List[int]:
    res = subprocess.run([str(game / "runner.exe"), str(loader), *calls], cwd=game, capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, res.stdout + res.stderr
    return [int(x) for x in res.stdout.split()]


def _saved(tmp_path: Path) -> Set[str]:
    path = tmp_path / "out" / "achievements.json"
    return set(json.loads(path.read_text(encoding="utf-8"))) if path.is_file() else set()


ARCHES = pytest.mark.parametrize("arch", ["32", "64"])
GENS = pytest.mark.parametrize("gen,call", [("r1", "earn"), ("r1", "write"), ("r2", "upc")])
RESULTS = {"earn": [1, 0, 0x100, 0x101], "write": [0, 1, 2, 0], "upc": [0, -1, -5, 77]}


@ARCHES
@GENS
def test_default_records_even_refused_unlocks(tmp_path: Path, kits, gen: str, call: str, arch: str) -> None:
    game, loader = _setup(tmp_path, kits, gen, arch, "")
    assert _run(game, loader, *[f"{call}:{i}" for i in (1, 2, 3, 4)]) == RESULTS[call]
    assert _saved(tmp_path) == {"A_1", "A_2", "A_3", "A_4"}


@ARCHES
@GENS
def test_record_only_accepted(tmp_path: Path, kits, gen: str, call: str, arch: str) -> None:
    game, loader = _setup(tmp_path, kits, gen, arch, "RecordOnlyAccepted=1")
    # The game still receives the original loader's own result.
    assert _run(game, loader, *[f"{call}:{i}" for i in (1, 2, 3, 4)]) == RESULTS[call]
    assert _saved(tmp_path) == {"A_1", "A_4"}
    log = (game / LOG).read_text(encoding="utf-8")
    assert log.count("refused by the original loader") == 2

    # The Hub's log reader must not list refused calls as unlocks.
    from core.proxy_deployer import parse_proxy_log

    assert parse_proxy_log(game / LOG).unlocked_keys == ["A_1 (RawID=1)", "A_4 (RawID=4)"]


@ARCHES
@GENS
def test_original_without_the_export(tmp_path: Path, kits, gen: str, call: str, arch: str) -> None:
    game, loader = _setup(tmp_path, kits, gen, arch, "RecordOnlyAccepted=1", orig="empty")
    _run(game, loader, f"{call}:1")
    assert _saved(tmp_path) == set()
    assert "not exported" in (game / LOG).read_text(encoding="utf-8")


@ARCHES
@pytest.mark.parametrize("setting,refused_saved", [("", True), ("RecordOnlyAccepted=1", False)])
def test_club_actions(tmp_path: Path, kits, arch: str, setting: str, refused_saved: bool) -> None:
    game, loader = _setup(tmp_path, kits, "r1", arch, setting)
    assert _run(game, loader, "act2:CLUB") == [0]  # refused by the mock
    assert ("A_CLUB" in _saved(tmp_path)) is refused_saved
    assert _run(game, loader, "act:CLUB") == [1]
    assert "A_CLUB" in _saved(tmp_path)


@ARCHES
@pytest.mark.parametrize("gen,call", [("r1", "earn"), ("r2", "upc")])
@pytest.mark.parametrize(
    "setting,expected",
    [("", "Achievement_99"), ("RawUnmappedIds=1", "99"), ("RawUnmappedIds=1\nKeyPrefix=P_", "P_99")],
)
def test_unmapped_ids(tmp_path: Path, kits, gen: str, call: str, arch: str, setting: str, expected: str) -> None:
    game, loader = _setup(tmp_path, kits, gen, arch, setting)
    _run(game, loader, f"{call}:99", f"{call}:1")
    assert _saved(tmp_path) == {expected, "A_1"}


@ARCHES
def test_log_stops_at_cap_and_restarts_next_session(tmp_path: Path, kits, arch: str) -> None:
    game, loader = _setup(tmp_path, kits, "r1", arch, "")
    log = game / LOG
    log.write_bytes(b"x" * (CAP - 1500) + b"\n")
    _run(game, loader, "repeat:40")
    size = log.stat().st_size
    assert CAP <= size < CAP + 1024, "log must stop just past the cap"
    assert log.read_bytes().startswith(b"xxxx"), "a log below the cap is kept"

    _run(game, loader, "write:5")
    text = log.read_text(encoding="utf-8")
    assert len(text) < 8192 and "xxxx" not in text
    assert "DLL loaded:" in text and "Key=A_5" in text
    assert "A_5" in _saved(tmp_path)


@pytest.mark.parametrize("arch", ["32", "64"])
def test_r2_log_restarts_when_full(tmp_path: Path, kits, arch: str) -> None:
    game, loader = _setup(tmp_path, kits, "r2", arch, "")
    (game / LOG).write_bytes(b"x" * (CAP + 10))
    _run(game, loader, "upc:1")
    text = (game / LOG).read_text(encoding="utf-8")
    assert len(text) < 8192 and "Key=A_1" in text


@ARCHES
@pytest.mark.parametrize("gen,call", [("r1", "earn"), ("r2", "upc")])
@pytest.mark.parametrize("encoding", ["utf-8", "mbcs"])
def test_custom_folder_name_in_an_ansi_ini(tmp_path: Path, kits, gen: str, call: str, arch: str, encoding: str) -> None:
    game, loader = _setup(tmp_path, kits, gen, arch, "")
    name = "Succ\u00e8s"
    if name.encode("mbcs", "replace").decode("mbcs") != name:
        pytest.skip("the ANSI code page of this PC has no \u00e8")
    ini = game / "uplay_ach_map.ini"
    text = ini.read_text(encoding="utf-8").replace(str(tmp_path / "out"), str(tmp_path / name))
    ini.write_bytes(text.encode(encoding))
    _run(game, loader, f"{call}:1")
    assert [p.parent.name for p in tmp_path.rglob("achievements.json")] == [name]
