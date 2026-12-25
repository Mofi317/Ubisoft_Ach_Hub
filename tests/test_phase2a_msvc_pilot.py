"""Phase 2A verification tests for MSVC 2022 (/MT) + VERSIONINFO R1 proxy pilot DLLs."""

from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from core.pe_detector import PE_MACHINE_X64, PE_MACHINE_X86, parse_pe
from core.proxy_deployer import is_universal_proxy_dll, parse_proxy_log
from core.version import __version__

ALLOWED_WINDOWS_OS_IMPORTS = frozenset({"kernel32.dll", "shell32.dll"})
FORBIDDEN_RUNTIME_PREFIXES = (
    "vcruntime",
    "msvcp",
    "msvcr",
    "ucrtbase",
    "api-ms-win-crt-",
    "libgcc",
    "libstdc++",
    "libwinpthread",
)


def _require_native_tests() -> bool:
    return os.environ.get("REQUIRE_NATIVE_TESTS", "").strip().lower() in ("1", "true", "yes")


def _parse_def_exports(def_path: Path) -> tuple[list[str], dict[str, str]]:
    """Parse export names and forwarded targets from a module-definition (.def) file."""
    export_names: list[str] = []
    forwarded_targets: dict[str, str] = {}
    for raw_line in def_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split(";", 1)[0].strip()
        if not line or line.upper() == "EXPORTS" or line.upper().startswith("LIBRARY "):
            continue
        if "=" in line:
            name, target = [part.strip() for part in line.split("=", 1)]
            export_names.append(name)
            forwarded_targets[name] = target
        else:
            export_names.append(line)
    return export_names, forwarded_targets


class TestPhase2AMsvcPilot(unittest.TestCase):
    """Verify PE headers, static /MT CRT linking, VERSIONINFO, exports, and live x64 loading."""

    def setUp(self) -> None:
        self.repo_root = Path(__file__).resolve().parent.parent
        self.proxy_dir = self.repo_root / "runtime" / "proxy"
        self.native_dir = self.repo_root / "native_proxy"

    def _skip_or_fail_native(self, reason: str) -> None:
        if _require_native_tests():
            self.fail(f"REQUIRE_NATIVE_TESTS=1: {reason}")
        self.skipTest(reason)

    def _verify_compiled_r1_proxy(
        self,
        *,
        dll_name: str,
        def_name: str,
        expected_arch: str,
        expected_machine: int,
        expected_description: str,
    ) -> None:
        dll_path = self.proxy_dir / dll_name
        if not dll_path.is_file():
            self._skip_or_fail_native(f"Compiled MSVC R1 proxy DLL not present: {dll_path}")

        def_path = self.native_dir / def_name
        self.assertTrue(def_path.is_file(), f"Missing .def file: {def_path}")
        expected_exports, expected_forwards = _parse_def_exports(def_path)

        pe = parse_pe(dll_path)
        if not pe.version_strings and any(d.lower().startswith(("msvcrt.", "api-ms-win-crt-")) for d in pe.static_imports):
            self.skipTest(f"{dll_name} is the MinGW build, which has no version resource; these checks are for MSVC")
        self.assertTrue(pe.is_pe, f"parse_pe failed for {dll_name}: {pe.error}")
        self.assertIsNone(pe.error)
        self.assertTrue(pe.is_dll)
        self.assertEqual(pe.arch, expected_arch)
        self.assertEqual(pe.machine, expected_machine)
        self.assertTrue(is_universal_proxy_dll(dll_path))

        # 1:1 export parity with .def and zero stdcall '@' decoration
        decorated = [name for name in pe.export_names if "@" in name]
        self.assertEqual(decorated, [], f"Unexpected '@' decorated exports in {dll_name}: {decorated}")
        self.assertEqual(len(pe.export_names), len(expected_exports))
        self.assertEqual(set(pe.export_names), set(expected_exports))
        self.assertEqual(pe.export_count, len(expected_exports))
        self.assertEqual(pe.forwarded_export_count, len(expected_forwards))
        self.assertEqual(set(pe.forwarded_exports), set(expected_forwards.values()))

        # Static /MT CRT verification: ONLY standard Windows OS DLLs, zero external VC/UCRT/MinGW DLLs
        self.assertEqual(pe.delay_imports, {})
        imported_dlls_lower = {dll.lower() for dll in pe.static_imports}
        self.assertTrue(imported_dlls_lower, f"Expected static OS imports in {dll_name}")
        for imp_dll in sorted(imported_dlls_lower):
            for bad_prefix in FORBIDDEN_RUNTIME_PREFIXES:
                self.assertFalse(
                    imp_dll.startswith(bad_prefix),
                    f"Forbidden external runtime dependency '{imp_dll}' in {dll_name}",
                )
        self.assertTrue(
            imported_dlls_lower.issubset(ALLOWED_WINDOWS_OS_IMPORTS),
            f"Unexpected non-OS static imports in {dll_name}: {sorted(imported_dlls_lower)}",
        )

        # Embedded VERSIONINFO verification
        expected_ver_quad = f"{__version__}.0"
        self.assertEqual(pe.internal_name, dll_name)
        self.assertEqual(pe.version_strings.get("InternalName"), dll_name)
        self.assertEqual(pe.version_strings.get("OriginalFilename"), dll_name)
        self.assertEqual(pe.version_strings.get("FileDescription"), expected_description)
        self.assertEqual(pe.version_strings.get("CompanyName"), "Ubisoft Achievements Hub")
        self.assertEqual(pe.version_strings.get("FileVersion"), expected_ver_quad)
        self.assertEqual(pe.version_strings.get("ProductVersion"), expected_ver_quad)
        self.assertEqual(
            pe.version_strings.get("ProductName"),
            "Universal Ubisoft Achievements Hub",
        )

    def test_r1_proxy32_pe_exports_static_crt_and_versioninfo(self) -> None:
        self._verify_compiled_r1_proxy(
            dll_name="uplay_r1_proxy32.dll",
            def_name="uplay_r1_proxy32.def",
            expected_arch="x86",
            expected_machine=PE_MACHINE_X86,
            expected_description="Universal Ubisoft Achievements R1 Proxy (x86)",
        )

    def test_r1_proxy64_pe_exports_static_crt_and_versioninfo(self) -> None:
        self._verify_compiled_r1_proxy(
            dll_name="uplay_r1_proxy64.dll",
            def_name="uplay_r1_proxy64.def",
            expected_arch="x64",
            expected_machine=PE_MACHINE_X64,
            expected_description="Universal Ubisoft Achievements R1 Proxy (x64)",
        )

    def test_r1_proxy64_live_unicode_smoke_without_orig_dll(self) -> None:
        if os.name != "nt" or struct.calcsize("P") * 8 != 64:
            self.skipTest("Live x64 DLL smoke test requires 64-bit Python on Windows")

        dll64 = self.proxy_dir / "uplay_r1_proxy64.dll"
        if not dll64.is_file():
            self._skip_or_fail_native(f"Compiled x64 R1 proxy DLL not present: {dll64}")

        with tempfile.TemporaryDirectory() as tmp:
            unicode_game_dir = Path(tmp) / "اختبار_Phase2A_日本語"
            unicode_game_dir.mkdir(parents=True)
            custom_gse_dir = unicode_game_dir / "مخرجات_الإنجازات"
            custom_gse_dir.mkdir()

            loader_copy = unicode_game_dir / "uplay_r1_loader64.dll"
            shutil.copy2(dll64, loader_copy)

            # Write UTF-8 with BOM INI; intentionally omit uplay_r1_orig64.dll
            (unicode_game_dir / "uplay_ach_map.ini").write_bytes(
                (
                    "[Settings]\n"
                    "SteamAppId = 311560\n"
                    "KeyPrefix = ACRogue_Ach_\n"
                    "WriteGSE = 0\n"
                    "WriteGoldberg = 0\n"
                    f"CustomJsonDir = {custom_gse_dir}\n"
                    "DebugLog = 1\n\n"
                    "[Map]\n"
                    "1 = ACRogue_Ach_1\n"
                ).encode("utf-8-sig")
            )

            log_path = unicode_game_dir / "uplay_ach_debug.log"
            smoke_script = (
                "import ctypes, os, sys, time\n"
                "dll = ctypes.CDLL(sys.argv[1])\n"
                "dll.UPLAY_PROXY_IsUniversalBridge.restype = ctypes.c_int\n"
                "rc = dll.UPLAY_PROXY_IsUniversalBridge()\n"
                "assert rc == 1, f'Expected bridge marker 1, got {rc}'\n"
                "deadline = time.time() + 2.0\n"
                "while time.time() < deadline and not os.path.isfile(sys.argv[2]):\n"
                "    time.sleep(0.025)\n"
                "time.sleep(0.05)\n"
            )
            subprocess.check_call(
                [sys.executable, "-c", smoke_script, str(loader_copy), str(log_path)],
                timeout=15,
            )

            self.assertTrue(log_path.is_file(), "Expected early uplay_ach_debug.log in Unicode directory")
            early_log = log_path.read_text(encoding="utf-8")
            self.assertIn("DLL loaded: Self=uplay_r1_loader64.dll", early_log)
            self.assertIn("Orig=uplay_r1_orig64.dll (LAZY)", early_log)
            self.assertIn("Reclaim pass [0/DllMain] completed:", early_log)
            self.assertIn("Reclaim pass [1/PostLoader] completed:", early_log)
            self.assertNotIn("Universal Proxy initialized.", early_log)

            parsed = parse_proxy_log(log_path)
            self.assertTrue(parsed.healthy, f"Unexpected proxy log issues: {parsed.issues}")
            self.assertEqual(parsed.self_dll, "uplay_r1_loader64.dll")
            self.assertEqual(parsed.orig_dll, "uplay_r1_orig64.dll")
            self.assertEqual(parsed.steam_appid, "311560")

            # Also verify UPLAY_ACH_EarnAchievement works gracefully without uplay_r1_orig64.dll
            earn_script = (
                "import ctypes, sys\n"
                "dll = ctypes.CDLL(sys.argv[1])\n"
                "dll.UPLAY_ACH_EarnAchievement.argtypes = [ctypes.c_uint, ctypes.c_void_p]\n"
                "dll.UPLAY_ACH_EarnAchievement.restype = ctypes.c_int\n"
                "assert dll.UPLAY_ACH_EarnAchievement(1, None) == 1\n"
            )
            subprocess.check_call(
                [sys.executable, "-c", earn_script, str(loader_copy)],
                timeout=15,
            )

            ach_json = custom_gse_dir / "achievements.json"
            self.assertTrue(ach_json.is_file())
            earned_data = json.loads(ach_json.read_text(encoding="utf-8"))
            self.assertTrue(earned_data["ACRogue_Ach_1"]["earned"])


if __name__ == "__main__":
    unittest.main()
