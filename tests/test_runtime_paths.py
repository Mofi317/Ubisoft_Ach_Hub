"""Unit tests for runtime/ layout, manifest, and core.runtime_paths helper."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.config import DEFAULT_RUNTIME_DIR
from core.runtime_paths import (
    LOADERS_R1_X64_DIR,
    LOADERS_R1_X86_DIR,
    LOADERS_R2_X64_DIR,
    LOADERS_R2_X86_DIR,
    LUMAPLAY_X64_DIR,
    LUMAPLAY_X64_DLL,
    LUMAPLAY_X64_EXE,
    LUMAPLAY_X64_UBIAPI_DLL,
    LUMAPLAY_X86_DIR,
    LUMAPLAY_X86_DLL,
    LUMAPLAY_X86_EXE,
    LUMAPLAY_X86_UBIAPI_DLL,
    PROJECT_ROOT,
    RUNTIME_ASSET_SPECS,
    RUNTIME_DIR,
    RUNTIME_MANIFEST_PATH,
    RUNTIME_README_PATH,
    UPC_R2_LOADER64_DLL,
    UPC_R2_LOADER_X86_DLL,
    UPLAY_R1_LOADER64_DLL,
    UPLAY_R1_LOADER_2011_DLL,
    UPLAY_R1_LOADER_2013_DLL,
    UPLAY_R1_LOADER_2018_DLL,
    RuntimePaths,
)


class TestRuntimePaths(unittest.TestCase):
    def test_project_runtime_layout_and_docs_exist(self) -> None:
        self.assertEqual(DEFAULT_RUNTIME_DIR, RUNTIME_DIR)
        self.assertTrue(RUNTIME_DIR.is_dir())
        self.assertTrue(RUNTIME_README_PATH.is_file())
        self.assertTrue(RUNTIME_MANIFEST_PATH.is_file())
        for folder in (
            LUMAPLAY_X86_DIR,
            LUMAPLAY_X64_DIR,
            LOADERS_R1_X86_DIR,
            LOADERS_R1_X64_DIR,
            LOADERS_R2_X86_DIR,
            LOADERS_R2_X64_DIR,
        ):
            self.assertTrue(folder.is_dir(), f"Missing runtime folder: {folder}")

    def test_module_path_constants_match_expected_layout(self) -> None:
        self.assertEqual(LUMAPLAY_X86_EXE, RUNTIME_DIR / "lumaplay" / "x86" / "LumaPlay_x86.exe")
        self.assertEqual(LUMAPLAY_X86_DLL, RUNTIME_DIR / "lumaplay" / "x86" / "LumaPlay_x86.dll")
        self.assertEqual(LUMAPLAY_X86_UBIAPI_DLL, RUNTIME_DIR / "lumaplay" / "x86" / "UbiAPI.dll")
        self.assertEqual(LUMAPLAY_X64_EXE, RUNTIME_DIR / "lumaplay" / "x64" / "LumaPlay_x64.exe")
        self.assertEqual(LUMAPLAY_X64_DLL, RUNTIME_DIR / "lumaplay" / "x64" / "LumaPlay_x64.dll")
        self.assertEqual(LUMAPLAY_X64_UBIAPI_DLL, RUNTIME_DIR / "lumaplay" / "x64" / "UbiAPI.dll")
        self.assertEqual(
            UPLAY_R1_LOADER_2011_DLL,
            RUNTIME_DIR / "loaders" / "r1_x86" / "uplay_r1_loader_2011.dll",
        )
        self.assertEqual(
            UPLAY_R1_LOADER_2013_DLL,
            RUNTIME_DIR / "loaders" / "r1_x86" / "uplay_r1_loader_2013.dll",
        )
        self.assertEqual(
            UPLAY_R1_LOADER_2018_DLL,
            RUNTIME_DIR / "loaders" / "r1_x86" / "uplay_r1_loader_2018.dll",
        )
        self.assertEqual(
            UPLAY_R1_LOADER64_DLL,
            RUNTIME_DIR / "loaders" / "r1_x64" / "uplay_r1_loader64.dll",
        )
        self.assertEqual(
            UPC_R2_LOADER_X86_DLL,
            RUNTIME_DIR / "loaders" / "r2_x86" / "upc_r2_loader.dll",
        )
        self.assertEqual(
            UPC_R2_LOADER64_DLL,
            RUNTIME_DIR / "loaders" / "r2_x64" / "upc_r2_loader64.dll",
        )

    def test_manifest_matches_asset_specs(self) -> None:
        rp = RuntimePaths.from_root(PROJECT_ROOT)
        manifest = rp.load_manifest()
        self.assertIsNotNone(manifest)
        assert manifest is not None
        manifest_keys = {entry["key"] for entry in manifest["assets"]}
        spec_keys = {spec.key for spec in RUNTIME_ASSET_SPECS}
        self.assertEqual(manifest_keys, spec_keys)

    def test_runtime_paths_helpers_and_presence_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rp = RuntimePaths.from_root(tmp)
            created = rp.ensure_layout()
            self.assertEqual(len(created), 6)
            for folder in created:
                self.assertTrue(folder.is_dir())

            self.assertEqual(rp.lumaplay_files("x86")["exe"].name, "LumaPlay_x86.exe")
            self.assertEqual(rp.lumaplay_files("x64")["ubiapi"].name, "UbiAPI.dll")
            self.assertEqual(rp.loader_path("R1", "x86", "2011").name, "uplay_r1_loader_2011.dll")
            self.assertEqual(rp.loader_path("R1", "x86", "2013").name, "uplay_r1_loader_2013.dll")
            self.assertEqual(rp.loader_path("R1", "x86", "2018").name, "uplay_r1_loader_2018.dll")
            self.assertEqual(rp.loader_path("R1", "x64").name, "uplay_r1_loader64.dll")
            self.assertEqual(rp.loader_path("R2", "x86").name, "upc_r2_loader.dll")
            self.assertEqual(rp.loader_path("R2", "x64").name, "upc_r2_loader64.dll")

            sample = rp.loader_path("R1", "x86", "2013")
            sample.write_bytes(b"MZ" + b"\x00" * 62)

            presence = rp.check_presence()
            self.assertTrue(presence["uplay_r1_loader_2013_x86"]["exists"])
            self.assertEqual(presence["uplay_r1_loader_2013_x86"]["size"], 64)
            self.assertFalse(presence["uplay_r1_loader_2011_x86"]["exists"])

            with self.assertRaises(ValueError):
                rp.lumaplay_dir("arm64")
            with self.assertRaises(ValueError):
                rp.r1_x86_loader_path("2025")
            with self.assertRaises(ValueError):
                rp.loader_path("ORBIT", "x86")


if __name__ == "__main__":
    unittest.main()
