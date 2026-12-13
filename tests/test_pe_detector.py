"""Unit tests for core.pe_detector pure-Python PE inspection rules."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from core.pe_detector import (
    DLL_STATUS_CLEAN_ORIGINAL,
    DLL_STATUS_CRACK_MODIFIED,
    DLL_STATUS_INVALID_PE,
    PE_MACHINE_X64,
    PE_MACHINE_X86,
    PROFILE_NONE,
    PROFILE_R1_2011_ORBIT,
    PROFILE_R1_2013,
    PROFILE_R1_2018,
    PROFILE_UPC_R1,
    PROFILE_UPC_R2,
    inspect_exe_imports,
    inspect_game_folder,
    inspect_loader_dll,
    parse_pe,
    validate_ubiapi_dll,
)


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def _build_vs_versioninfo(strings: Dict[str, str]) -> bytes:
    """Build a standard binary VS_VERSIONINFO resource containing StringFileInfo."""

    def make_node(key: str, value: bytes, w_type: int, value_len: int, children: bytes = b"") -> bytes:
        key_bytes = (key + "\x00").encode("utf-16le")
        header = bytearray()
        header += struct.pack("<HHH", 0, value_len, w_type)
        header += key_bytes
        while len(header) % 4:
            header += b"\x00"
        body = bytearray(header)
        body += value
        if children:
            while len(body) % 4:
                body += b"\x00"
            body += children
        struct.pack_into("<H", body, 0, len(body))
        return bytes(body)

    string_nodes = bytearray()
    for k, v in strings.items():
        val_bytes = (v + "\x00").encode("utf-16le")
        node = make_node(k, val_bytes, w_type=1, value_len=len(v) + 1)
        if string_nodes:
            while len(string_nodes) % 4:
                string_nodes += b"\x00"
        string_nodes += node

    lang_table = make_node("040904b0", b"", w_type=1, value_len=0, children=bytes(string_nodes))
    sfi = make_node("StringFileInfo", b"", w_type=1, value_len=0, children=lang_table)
    fixed_info = struct.pack("<13I", 0xFEEF04BD, 0x00010000, 0, 0, 0, 0, 0x3F, 0, 4, 2, 0, 0, 0)
    return make_node("VS_VERSION_INFO", fixed_info, w_type=0, value_len=len(fixed_info), children=sfi)


def _build_synthetic_pe(
    *,
    arch: str = "x86",
    is_dll: bool = False,
    static_imports: Optional[Dict[str, Sequence[str]]] = None,
    delay_imports: Optional[Dict[str, Sequence[str]]] = None,
    delay_uses_rva: bool = True,
    exports: Optional[Sequence[str]] = None,
    forwarded_exports: Optional[Dict[str, str]] = None,
    version_strings: Optional[Dict[str, str]] = None,
    cert_signer: Optional[str] = None,
    section_name: str = ".rdata",
) -> bytes:
    """Assemble a valid minimal PE32/PE32+ image with custom tables for unit tests."""
    is_pe64 = arch == "x64"
    machine = PE_MACHINE_X64 if is_pe64 else PE_MACHINE_X86
    magic = 0x20B if is_pe64 else 0x10B
    image_base = 0x140000000 if is_pe64 else 0x00400000
    thunk_size = 8 if is_pe64 else 4
    thunk_fmt = "<Q" if is_pe64 else "<I"

    section_rva = 0x1000
    section_raw_ptr = 0x200
    sec_buf = bytearray()

    def alloc(blob: bytes, align: int = 4) -> int:
        while len(sec_buf) % align:
            sec_buf.append(0)
        rva = section_rva + len(sec_buf)
        sec_buf.extend(blob)
        return rva

    # Reserve a dummy code byte for non-forwarded export targets
    code_target_rva = alloc(b"\xC3\x90\x90\x90", align=4)

    # 1. Static Import Table (DataDirectory[1])
    imp_rva, imp_size = 0, 0
    if static_imports:
        entries: List[Tuple[int, int]] = []
        for dll_name, funcs in static_imports.items():
            name_rva = alloc(dll_name.encode("ascii") + b"\x00")
            hint_rvas = [alloc(struct.pack("<H", i) + fn.encode("ascii") + b"\x00", align=2) for i, fn in enumerate(funcs)]
            thunk_blob = b"".join(struct.pack(thunk_fmt, r) for r in hint_rvas) + struct.pack(thunk_fmt, 0)
            ilt_rva = alloc(thunk_blob, align=thunk_size)
            entries.append((ilt_rva, name_rva))
        desc_blob = bytearray()
        for ilt_rva, name_rva in entries:
            desc_blob += struct.pack("<IIIII", ilt_rva, 0, 0, name_rva, ilt_rva)
        desc_blob += b"\x00" * 20
        imp_rva = alloc(bytes(desc_blob), align=4)
        imp_size = len(desc_blob)

    # 2. Delay Import Table (DataDirectory[13])
    delay_rva, delay_size = 0, 0
    if delay_imports:
        d_entries: List[Tuple[int, int]] = []
        for dll_name, funcs in delay_imports.items():
            name_rva = alloc(dll_name.encode("ascii") + b"\x00")
            hint_rvas = [alloc(struct.pack("<H", i) + fn.encode("ascii") + b"\x00", align=2) for i, fn in enumerate(funcs)]
            thunk_vals = [r if delay_uses_rva else (image_base + r) for r in hint_rvas]
            thunk_blob = b"".join(struct.pack(thunk_fmt, v) for v in thunk_vals) + struct.pack(thunk_fmt, 0)
            int_rva = alloc(thunk_blob, align=thunk_size)
            d_entries.append((name_rva, int_rva))
        d_blob = bytearray()
        attrs = 1 if delay_uses_rva else 0
        for name_rva, int_rva in d_entries:
            n_ptr = name_rva if delay_uses_rva else (image_base + name_rva)
            i_ptr = int_rva if delay_uses_rva else (image_base + int_rva)
            d_blob += struct.pack("<IIIIIIII", attrs, n_ptr, 0, 0, i_ptr, 0, 0, 0)
        d_blob += b"\x00" * 32
        delay_rva = alloc(bytes(d_blob), align=4)
        delay_size = len(d_blob)

    # 3. Export Table (DataDirectory[0])
    exp_rva, exp_size = 0, 0
    all_exports = list(exports or [])
    fwd_map = dict(forwarded_exports or {})
    for fwd_name in fwd_map:
        if fwd_name not in all_exports:
            all_exports.append(fwd_name)
    if all_exports:
        all_exports = sorted(all_exports)
        exp_start_off = _align(len(sec_buf), 4)
        while len(sec_buf) < exp_start_off:
            sec_buf.append(0)
        exp_rva = section_rva + len(sec_buf)
        # Reserve 40 bytes for IMAGE_EXPORT_DIRECTORY
        sec_buf.extend(b"\x00" * 40)

        dll_name_rva = alloc(b"synthetic.dll\x00")
        fwd_target_rvas: Dict[str, int] = {}
        for fn, target in fwd_map.items():
            fwd_target_rvas[fn] = alloc(target.encode("ascii") + b"\x00")

        name_rvas = [alloc(fn.encode("ascii") + b"\x00") for fn in all_exports]
        func_rvas = [fwd_target_rvas.get(fn, code_target_rva) for fn in all_exports]
        funcs_table_rva = alloc(b"".join(struct.pack("<I", r) for r in func_rvas), align=4)
        names_table_rva = alloc(b"".join(struct.pack("<I", r) for r in name_rvas), align=4)
        ords_table_rva = alloc(b"".join(struct.pack("<H", i) for i in range(len(all_exports))), align=2)
        exp_size = (section_rva + len(sec_buf)) - exp_rva

        struct.pack_into(
            "<IIHHIIIIIII",
            sec_buf,
            exp_start_off,
            0,  # Characteristics
            0,  # TimeDateStamp
            0,  # MajorVersion
            0,  # MinorVersion
            dll_name_rva,
            1,  # Base
            len(all_exports),
            len(all_exports),
            funcs_table_rva,
            names_table_rva,
            ords_table_rva,
        )

    # 4. Version Info Resource (DataDirectory[2], RT_VERSION = 16)
    res_rva, res_size = 0, 0
    if version_strings:
        ver_blob = _build_vs_versioninfo(version_strings)
        res_start = _align(len(sec_buf), 4)
        while len(sec_buf) < res_start:
            sec_buf.append(0)
        res_rva = section_rva + res_start

        # 3-level directory tree: Root (24B) -> Type 16 (24B) -> Name 1 (24B) -> DataEntry (16B) -> Blob
        dir_l1_off = 24
        dir_l2_off = 48
        data_entry_off = 72
        blob_off = 88

        res_blob = bytearray()
        # Level 0 (Type = 16)
        res_blob += struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1)
        res_blob += struct.pack("<II", 16, 0x80000000 | dir_l1_off)
        # Level 1 (ID = 1)
        res_blob += struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1)
        res_blob += struct.pack("<II", 1, 0x80000000 | dir_l2_off)
        # Level 2 (Lang = 0x0409)
        res_blob += struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1)
        res_blob += struct.pack("<II", 0x0409, data_entry_off)
        # IMAGE_RESOURCE_DATA_ENTRY
        res_blob += struct.pack("<IIII", res_rva + blob_off, len(ver_blob), 0, 0)
        res_blob += ver_blob

        sec_buf.extend(res_blob)
        res_size = len(res_blob)

    raw_section = bytes(sec_buf).ljust(_align(max(len(sec_buf), 1), 0x200), b"\x00")

    # 5. Optional Authenticode Security Directory appended after raw sections
    sec_file_off, sec_dir_size = 0, 0
    cert_blob = b""
    if cert_signer is not None:
        sec_file_off = section_raw_ptr + len(raw_section)
        payload = f"CN={cert_signer}, O={cert_signer}".encode("utf-8")
        dw_length = _align(8 + len(payload), 8)
        cert_blob = struct.pack("<IHH", dw_length, 0x0200, 0x0002) + payload
        cert_blob = cert_blob.ljust(dw_length, b"\x00")
        sec_dir_size = len(cert_blob)

    # Build DOS + PE + Optional Header + 1 Section Header
    dos_header = bytearray(0x80)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x80)

    opt_size = 240 if is_pe64 else 224
    characteristics = 0x2102 if is_dll else 0x0102
    coff_header = struct.pack(
        "<4sHHIIIHH",
        b"PE\x00\x00",
        machine,
        1,  # NumberOfSections
        0x60000000,
        0,
        0,
        opt_size,
        characteristics,
    )

    opt_header = bytearray(opt_size)
    struct.pack_into("<H", opt_header, 0, magic)
    if is_pe64:
        struct.pack_into("<Q", opt_header, 24, image_base)
        struct.pack_into("<I", opt_header, 108, 16)
        dd_base = 112
    else:
        struct.pack_into("<I", opt_header, 28, image_base)
        struct.pack_into("<I", opt_header, 92, 16)
        dd_base = 96

    def set_dd(idx: int, rva_or_off: int, size: int) -> None:
        struct.pack_into("<II", opt_header, dd_base + idx * 8, rva_or_off, size)

    set_dd(0, exp_rva, exp_size)
    set_dd(1, imp_rva, imp_size)
    set_dd(2, res_rva, res_size)
    set_dd(4, sec_file_off, sec_dir_size)
    set_dd(13, delay_rva, delay_size)

    sec_name_bytes = section_name.encode("ascii", errors="ignore")[:8].ljust(8, b"\x00")
    sec_header = struct.pack(
        "<8sIIIIIIHHI",
        sec_name_bytes,
        len(sec_buf),
        section_rva,
        len(raw_section),
        section_raw_ptr,
        0,
        0,
        0,
        0,
        0x40000040,
    )

    headers = bytes(dos_header) + coff_header + bytes(opt_header) + sec_header
    assert len(headers) <= section_raw_ptr
    headers = headers.ljust(section_raw_ptr, b"\x00")
    return headers + raw_section + cert_blob


class TestPEDetector(unittest.TestCase):
    def test_profile_r1_2011_orbit_ignores_unused_folder_upc_r1_dll(self) -> None:
        """AC Revelations-style folder: EXE imports orbit + uplay_r1 (UPLAY_Init), stray upc_r1_loader.dll ignored."""
        with tempfile.TemporaryDirectory() as tmp:
            game_dir = Path(tmp)
            exe = game_dir / "ACRSP.exe"
            exe.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    static_imports={
                        "KERNEL32.dll": ["CreateFileW"],
                        "ubiorbitapi_r2_loader.dll": ["OrbitStart"],
                        "uplay_r1_loader.dll": ["UPLAY_Init", "UPLAY_ACH_Write", "UPLAY_Quit"],
                    },
                )
            )
            # Stray unused upc_r1_loader.dll sitting in folder
            stray = game_dir / "upc_r1_loader.dll"
            stray.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=True,
                    static_imports={"KERNEL32.dll": ["LoadLibraryW"], "ADVAPI32.dll": ["RegOpenKeyExW"]},
                    exports=["UPLAY_Start"],
                    cert_signer="Ubisoft Entertainment SA",
                )
            )
            # Real imported uplay_r1_loader.dll
            used = game_dir / "uplay_r1_loader.dll"
            used.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=True,
                    static_imports={"KERNEL32.dll": ["LoadLibraryW"], "ADVAPI32.dll": ["RegOpenKeyExW"]},
                    exports=["UPLAY_Init", "UPLAY_ACH_Write", "UPLAY_Quit"],
                    cert_signer="Ubisoft Entertainment",
                )
            )
            # Helper exe that must be deprioritized
            (game_dir / "unins000.exe").write_bytes(
                _build_synthetic_pe(arch="x86", static_imports={"KERNEL32.dll": ["ExitProcess"]})
            )

            result = inspect_game_folder(game_dir)
            self.assertEqual(result.main_exe, exe)
            self.assertEqual(result.arch, "x86")
            self.assertEqual(result.profile, PROFILE_R1_2011_ORBIT)
            self.assertEqual(
                result.recommended_loader_asset,
                "runtime/loaders/r1_x86/uplay_r1_loader_2011.dll",
            )
            self.assertIsNotNone(result.exe_report)
            assert result.exe_report is not None
            self.assertEqual(
                result.exe_report.imported_uplay_functions,
                ["UPLAY_ACH_Write", "UPLAY_Init", "UPLAY_Quit"],
            )
            self.assertEqual(result.unused_folder_dlls, [stray])
            by_name = {d.filename: d for d in result.folder_loaders}
            self.assertTrue(by_name["uplay_r1_loader.dll"].imported_by_exe)
            self.assertFalse(by_name["upc_r1_loader.dll"].imported_by_exe)
            self.assertEqual(by_name["uplay_r1_loader.dll"].status, DLL_STATUS_CLEAN_ORIGINAL)

    def test_profile_r1_2013_and_r1_2018_static_and_delay_imports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # r1_2013 x86 static imports (UPLAY_Startup)
            exe_2013 = root / "AC4BFSP.exe"
            exe_2013.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    static_imports={
                        "uplay_r1_loader.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Release"],
                    },
                )
            )
            rep_2013 = inspect_exe_imports(exe_2013)
            self.assertEqual(rep_2013.arch, "x86")
            self.assertEqual(rep_2013.profile, PROFILE_R1_2013)
            self.assertIn("UPLAY_Startup", rep_2013.imported_uplay_functions)

            # r1_2018 x86 via RVA-based Delay Import Table (UPLAY_Start)
            exe_2018_delay = root / "DelayGame2018.exe"
            exe_2018_delay.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    static_imports={"KERNEL32.dll": ["GetModuleHandleW"]},
                    delay_imports={
                        "uplay_r1_loader.dll": ["UPLAY_Start", "UPLAY_ACH_EarnAchievement"],
                    },
                    delay_uses_rva=True,
                )
            )
            rep_2018 = inspect_exe_imports(exe_2018_delay)
            self.assertEqual(rep_2018.arch, "x86")
            self.assertEqual(rep_2018.profile, PROFILE_R1_2018)
            self.assertEqual(rep_2018.delay_imported_loaders, ["uplay_r1_loader.dll"])
            self.assertEqual(rep_2018.static_imported_loaders, [])

            # r1_2018 x86 via legacy VA-based Delay Import Table (grAttrs == 0)
            exe_2018_va = root / "DelayGameVA.exe"
            exe_2018_va.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    delay_imports={"uplay_r1_loader.dll": ["UPLAY_StartCN"]},
                    delay_uses_rva=False,
                )
            )
            self.assertEqual(inspect_exe_imports(exe_2018_va).profile, PROFILE_R1_2018)

            # r1_2018 x64
            exe_x64 = root / "ACOdyssey.exe"
            exe_x64.write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    static_imports={"uplay_r1_loader64.dll": ["UPLAY_Start", "UPLAY_WIN_GetActions"]},
                )
            )
            rep_x64 = inspect_exe_imports(exe_x64)
            self.assertEqual(rep_x64.arch, "x64")
            self.assertEqual(rep_x64.profile, PROFILE_R1_2018)

    def test_profile_upc_r1_and_upc_r2_x86_and_x64(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            exe_upc_r1 = root / "farcry3.exe"
            exe_upc_r1.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    static_imports={"upc_r1_loader.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement"]},
                )
            )
            self.assertEqual(inspect_exe_imports(exe_upc_r1).profile, PROFILE_UPC_R1)

            exe_upc_r2_x86 = root / "SplinterCell2.exe"
            exe_upc_r2_x86.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    static_imports={"upc_r2_loader.dll": ["UPC_Init", "UPC_AchievementUnlock"]},
                )
            )
            rep_r2_x86 = inspect_exe_imports(exe_upc_r2_x86)
            self.assertEqual(rep_r2_x86.arch, "x86")
            self.assertEqual(rep_r2_x86.profile, PROFILE_UPC_R2)
            self.assertEqual(rep_r2_x86.imported_uplay_functions, ["UPC_AchievementUnlock", "UPC_Init"])

            exe_upc_r2_x64 = root / "TheDivision.exe"
            exe_upc_r2_x64.write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    delay_imports={"upc_r2_loader64.dll": ["UPC_Init", "UPC_Uninit"]},
                )
            )
            rep_r2_x64 = inspect_exe_imports(exe_upc_r2_x64)
            self.assertEqual(rep_r2_x64.arch, "x64")
            self.assertEqual(rep_r2_x64.profile, PROFILE_UPC_R2)

            # EXE with zero Ubisoft imports even if folder has stray DLL
            sub = root / "non_ubi"
            sub.mkdir()
            (sub / "plain.exe").write_bytes(
                _build_synthetic_pe(arch="x64", static_imports={"KERNEL32.dll": ["ExitProcess"]})
            )
            (sub / "uplay_r1_loader64.dll").write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    is_dll=True,
                    static_imports={"ADVAPI32.dll": ["RegCloseKey"]},
                    exports=["UPLAY_Start"],
                    cert_signer="Ubisoft Entertainment SA",
                )
            )
            folder_rep = inspect_game_folder(sub)
            self.assertEqual(folder_rep.profile, PROFILE_NONE)
            self.assertEqual(len(folder_rep.unused_folder_dlls), 1)

    def test_loader_dll_clean_vs_crack_modified_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Clean original Ubisoft DLL
            clean = root / "clean.dll"
            clean.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=True,
                    static_imports={"KERNEL32.dll": ["GetProcAddress"], "ADVAPI32.dll": ["RegOpenKeyExW"]},
                    exports=["UPLAY_Startup", "UPLAY_Quit"],
                    cert_signer="Ubisoft Entertainment SA",
                )
            )
            res_clean = inspect_loader_dll(clean)
            self.assertEqual(res_clean.status, DLL_STATUS_CLEAN_ORIGINAL)
            self.assertTrue(res_clean.is_clean_original)
            self.assertEqual(res_clean.forwarded_export_count, 0)
            self.assertTrue(res_clean.imports_advapi32)
            self.assertTrue(res_clean.has_ubisoft_signature)

            # 2. Unsigned crack DLL
            unsigned = root / "unsigned.dll"
            unsigned.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=True,
                    static_imports={"KERNEL32.dll": ["GetProcAddress"], "ADVAPI32.dll": ["RegOpenKeyExW"]},
                    exports=["UPLAY_Startup"],
                    cert_signer=None,
                )
            )
            res_unsigned = inspect_loader_dll(unsigned)
            self.assertEqual(res_unsigned.status, DLL_STATUS_CRACK_MODIFIED)
            self.assertFalse(res_unsigned.has_security_directory)

            # 3. Wrong certificate signer (non-Ubisoft)
            wrong_cert = root / "wrong_cert.dll"
            wrong_cert.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=True,
                    static_imports={"ADVAPI32.dll": ["RegOpenKeyExW"]},
                    exports=["UPLAY_Startup"],
                    cert_signer="Random Third Party Corp",
                )
            )
            res_wrong = inspect_loader_dll(wrong_cert)
            self.assertEqual(res_wrong.status, DLL_STATUS_CRACK_MODIFIED)
            self.assertTrue(res_wrong.has_security_directory)
            self.assertFalse(res_wrong.has_ubisoft_signature)

            # 4. RELOADED-style forwarded proxy DLL (even if signed & importing ADVAPI32)
            fwd = root / "reloaded_proxy.dll"
            fwd.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=True,
                    static_imports={"KERNEL32.dll": ["LoadLibraryW"], "ADVAPI32.dll": ["RegOpenKeyExW"]},
                    exports=["UPLAY_Quit"],
                    forwarded_exports={"UPLAY_Startup": "uplay_r1_loader_orig.UPLAY_Startup"},
                    cert_signer="Ubisoft Entertainment SA",
                )
            )
            res_fwd = inspect_loader_dll(fwd)
            self.assertEqual(res_fwd.status, DLL_STATUS_CRACK_MODIFIED)
            self.assertEqual(res_fwd.forwarded_export_count, 1)
            self.assertIn("uplay_r1_loader_orig.UPLAY_Startup", res_fwd.forwarded_exports)

            # 5. Missing ADVAPI32.dll static import
            no_advapi = root / "no_advapi.dll"
            no_advapi.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=True,
                    static_imports={"KERNEL32.dll": ["LoadLibraryW"]},
                    exports=["UPLAY_Startup"],
                    cert_signer="Ubisoft Entertainment SA",
                )
            )
            res_no_adv = inspect_loader_dll(no_advapi)
            self.assertEqual(res_no_adv.status, DLL_STATUS_CRACK_MODIFIED)
            self.assertFalse(res_no_adv.imports_advapi32)

            # 6. Invalid PE
            bad = root / "corrupt.dll"
            bad.write_bytes(b"NOT_A_PE_FILE")
            self.assertEqual(inspect_loader_dll(bad).status, DLL_STATUS_INVALID_PE)

    def test_validate_ubiapi_dll_rules(self) -> None:
        exports_136 = [f"UPLAY_Func_{i:03d}" for i in range(136)]
        exports_66 = [f"UPLAY_Func_{i:03d}" for i in range(66)]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Valid x86 UbiAPI.dll (uplay_r1.dll, 136 exports, Ubisoft signed)
            valid_x86 = root / "UbiAPI_x86.dll"
            valid_x86.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=True,
                    exports=exports_136,
                    version_strings={"InternalName": "uplay_r1.dll", "CompanyName": "Ubisoft"},
                    cert_signer="Ubisoft Entertainment Sweden AB",
                )
            )
            res_x86 = validate_ubiapi_dll(valid_x86, expected_arch="x86")
            self.assertTrue(res_x86.valid, res_x86.reasons)
            self.assertEqual(res_x86.internal_name, "uplay_r1.dll")
            self.assertEqual(res_x86.export_count, 136)

            # Valid x64 UbiAPI.dll (uplay_r164.dll, 136 exports, Ubisoft signed)
            valid_x64 = root / "UbiAPI_x64.dll"
            valid_x64.write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    is_dll=True,
                    exports=exports_136,
                    version_strings={"InternalName": "uplay_r164.dll"},
                    cert_signer="Ubisoft Entertainment Sweden AB",
                )
            )
            res_x64 = validate_ubiapi_dll(valid_x64, expected_arch="x64")
            self.assertTrue(res_x64.valid, res_x64.reasons)
            self.assertEqual(res_x64.internal_name, "uplay_r164.dll")

            # Valid modern Ubisoft Connect UbiAPI.dll (InternalName="Ubisoft Connect API r1")
            valid_modern_x86 = root / "UbiAPI_modern_x86.dll"
            valid_modern_x86.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=True,
                    exports=exports_136,
                    version_strings={
                        "InternalName": "Ubisoft Connect API r1",
                        "OriginalFilename": "ubiorbitapi_r1.dll",
                    },
                    cert_signer="Ubisoft Entertainment Sweden AB",
                )
            )
            res_modern = validate_ubiapi_dll(valid_modern_x86, expected_arch="x86")
            self.assertTrue(res_modern.valid, res_modern.reasons)

            # Wrong expected_arch
            self.assertFalse(validate_ubiapi_dll(valid_x86, expected_arch="x64").valid)

            # Wrong InternalName (e.g., loader DLL mistakenly placed as UbiAPI.dll)
            wrong_name = root / "wrong_internal.dll"
            wrong_name.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=True,
                    exports=exports_136,
                    version_strings={"InternalName": "Uplay API r1 loader"},
                    cert_signer="Ubisoft Entertainment Sweden AB",
                )
            )
            res_wn = validate_ubiapi_dll(wrong_name)
            self.assertFalse(res_wn.valid)
            self.assertTrue(any("InternalName" in r for r in res_wn.reasons))

            # InternalName / PE arch mismatch (x86 binary claiming uplay_r164.dll)
            arch_mismatch = root / "mismatch.dll"
            arch_mismatch.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=True,
                    exports=exports_136,
                    version_strings={"InternalName": "uplay_r164.dll"},
                    cert_signer="Ubisoft Entertainment SA",
                )
            )
            self.assertFalse(validate_ubiapi_dll(arch_mismatch).valid)

            # Too few exports (< 100)
            too_few = root / "too_few.dll"
            too_few.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=True,
                    exports=exports_66,
                    version_strings={"InternalName": "uplay_r1.dll"},
                    cert_signer="Ubisoft Entertainment SA",
                )
            )
            res_few = validate_ubiapi_dll(too_few)
            self.assertFalse(res_few.valid)
            self.assertTrue(any("below minimum" in r for r in res_few.reasons))

            # Unsigned UbiAPI.dll rejected
            unsigned = root / "unsigned_ubiapi.dll"
            unsigned.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=True,
                    exports=exports_136,
                    version_strings={"InternalName": "uplay_r1.dll"},
                    cert_signer=None,
                )
            )
            self.assertFalse(validate_ubiapi_dll(unsigned).valid)

            # Forwarded export rejected
            fwd = root / "fwd_ubiapi.dll"
            fwd.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=True,
                    exports=exports_136,
                    forwarded_exports={"UPLAY_Start": "other.UPLAY_Start"},
                    version_strings={"InternalName": "uplay_r1.dll"},
                    cert_signer="Ubisoft Entertainment SA",
                )
            )
            self.assertFalse(validate_ubiapi_dll(fwd).valid)

    def test_parse_pe_missing_and_invalid_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nope.exe"
            self.assertFalse(parse_pe(missing).is_pe)

            truncated = Path(tmp) / "trunc.exe"
            truncated.write_bytes(b"MZ" + b"\x00" * 10)
            self.assertFalse(parse_pe(truncated).is_pe)

    def test_rejects_dll_with_suspicious_crack_section_3dm0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dll_3dm = Path(tmp) / "uplay_r1_loader.dll"
            dll_3dm.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=True,
                    static_imports={"KERNEL32.dll": ["LoadLibraryW"], "ADVAPI32.dll": ["RegOpenKeyExW"]},
                    exports=["UPLAY_Startup", "UPLAY_ACH_EarnAchievement"],
                    cert_signer="Ubisoft Entertainment SA",
                    section_name=".3DM0",
                )
            )
            insp = inspect_loader_dll(dll_3dm)
            self.assertEqual(insp.status, DLL_STATUS_CRACK_MODIFIED)
            self.assertFalse(insp.is_clean_original)
            self.assertTrue(any(".3DM0" in r for r in insp.reasons), insp.reasons)

    def test_rejects_dll_with_suspicious_crack_section_rld0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dll_rld = Path(tmp) / "ubiorbitapi_r2_loader.dll"
            dll_rld.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=True,
                    static_imports={"KERNEL32.dll": ["LoadLibraryW"], "ADVAPI32.dll": ["RegOpenKeyExW"]},
                    exports=["UPLAY_Init", "UPLAY_Quit"],
                    cert_signer="Ubisoft Entertainment SA",
                    section_name=".RLD0",
                )
            )
            insp = inspect_loader_dll(dll_rld)
            self.assertEqual(insp.status, DLL_STATUS_CRACK_MODIFIED)
            self.assertFalse(insp.is_clean_original)
            self.assertTrue(any(".RLD0" in r for r in insp.reasons), insp.reasons)

    def test_orbit_hybrid_prioritizes_newer_r1_profile_and_merges_companion_dll(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Orbit + R1 importing UPLAY_Startup -> PROFILE_R1_2013 (not stuck on r1_2011_orbit)
            exe_fc3_105 = root / "fc3_105.exe"
            exe_fc3_105.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    static_imports={
                        "ubiorbitapi_r2_loader.dll": ["?Update@OrbitClient@orbitclient@mg@@QAEXXZ"],
                        "uplay_r1_loader.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
                    },
                )
            )
            rep_105 = inspect_exe_imports(exe_fc3_105)
            self.assertEqual(rep_105.profile, PROFILE_R1_2013)

            # 2. Orbit + R1 importing UPLAY_Start -> PROFILE_R1_2018
            exe_r18 = root / "hybrid_2018.exe"
            exe_r18.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    static_imports={
                        "ubiorbitapi_r2_loader.dll": ["?Update@OrbitClient@orbitclient@mg@@QAEXXZ"],
                        "uplay_r1_loader.dll": ["UPLAY_Start", "UPLAY_Quit"],
                    },
                )
            )
            self.assertEqual(inspect_exe_imports(exe_r18).profile, PROFILE_R1_2018)

            # 3. Companion engine DLL merge + ignoring support EXEs (GDF/Firewall/Setup/Config)
            fc4_root = root / "FC4"
            bin_dir = fc4_root / "bin"
            bin_dir.mkdir(parents=True)
            (fc4_root / "GDFInstall.exe").write_bytes(
                _build_synthetic_pe(arch="x86", static_imports={"KERNEL32.dll": ["ExitProcess"]}) + b"\x00" * 4096
            )
            (fc4_root / "FirewallSetup.exe").write_bytes(
                _build_synthetic_pe(arch="x86", static_imports={"KERNEL32.dll": ["ExitProcess"]}) + b"\x00" * 4096
            )
            (fc4_root / "GameConfig.exe").write_bytes(
                _build_synthetic_pe(arch="x86", static_imports={"KERNEL32.dll": ["ExitProcess"]}) + b"\x00" * 4096
            )
            (bin_dir / "FarCry4.exe").write_bytes(
                _build_synthetic_pe(arch="x64", static_imports={"KERNEL32.dll": ["LoadLibraryW"]})
            )
            (bin_dir / "FC64.dll").write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    is_dll=True,
                    static_imports={
                        "uplay_r1_loader64.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
                    },
                )
            )
            insp = inspect_game_folder(fc4_root)
            self.assertEqual(insp.main_exe, bin_dir / "FarCry4.exe")
            self.assertEqual(insp.arch, "x64")
            self.assertEqual(insp.profile, PROFILE_R1_2013)
            self.assertIsNotNone(insp.exe_report)
            assert insp.exe_report is not None
            self.assertEqual(insp.exe_report.exe_path, bin_dir / "FarCry4.exe")
            self.assertEqual(insp.exe_report.profile, PROFILE_R1_2013)
            self.assertIn("uplay_r1_loader64.dll", insp.exe_report.imported_loaders)
            self.assertIn("UPLAY_ACH_EarnAchievement", insp.exe_report.imported_uplay_functions)

    def test_detects_side_loaded_codex_detour_via_binkw64(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rogue_dir = Path(tmp) / "AC_Rogue"
            rogue_dir.mkdir(parents=True)
            (rogue_dir / "ACC.exe").write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    static_imports={
                        "binkw64.dll": ["BinkOpen"],
                        "uplay_r1_loader64.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
                    },
                )
            )
            (rogue_dir / "uplay_r1_loader64.dll").write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    is_dll=True,
                    static_imports={"KERNEL32.dll": ["LoadLibraryW"], "ADVAPI32.dll": ["RegOpenKeyExW"]},
                    exports=["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
                    cert_signer="Ubisoft Entertainment SA",
                )
            )
            (rogue_dir / "binkw64.dll").write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    is_dll=True,
                    static_imports={"KERNEL32.dll": ["CloseHandle"], "codex.dll": ["?CODEX@@YAXXZ"]},
                    exports=["BinkOpen"],
                    section_name=".NewIT",
                )
            )
            (rogue_dir / "codex.dll").write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    is_dll=True,
                    static_imports={"KERNEL32.dll": ["GetModuleHandleW"]},
                    exports=["?CODEX@@YAXXZ"],
                )
            )
            insp = inspect_game_folder(rogue_dir)
            self.assertEqual(insp.arch, "x64")
            self.assertEqual(insp.profile, PROFILE_R1_2013)
            self.assertEqual(insp.side_loaded_detours, ["binkw64.dll -> codex.dll"])
            self.assertTrue(any("Side-loaded Uplay detour detected" in w for w in insp.warnings))

    def test_lumaplay_zero_call_log_and_codex_save_vault_and_rogue_db_arch(self) -> None:
        import json
        from adapters.lumaplay import parse_lumaplay_log
        from core.save_vault import detect_save_folders

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lp_log = root / "LumaPlay.log"
            lp_log.write_text(
                "[19:42:20] LumaPlay x64 Loaded!\n[20:25:21] Shutting down LumaPlay x64...\n",
                encoding="utf-8",
            )
            rep = parse_lumaplay_log(lp_log, expected_uplay_id="934")
            self.assertFalse(rep.healthy)
            self.assertTrue(any("Zero UPLAY_* API calls reached LumaPlay" in i for i in rep.issues))

            game_dir = root / "Rogue"
            game_dir.mkdir()
            (game_dir / "codex.ini").write_text("[global]\nprefix=AssassinsCreedRogue\n", encoding="utf-8")
            fake_appdata = root / "AppData" / "Roaming"
            codex_saves = fake_appdata / "uplay" / "CODEX" / "Saves" / "AssassinsCreedRogue"
            codex_saves.mkdir(parents=True)

            detected = detect_save_folders(
                {"uplay_ids": ["934"]},
                game_dir=game_dir,
                appdata_root=fake_appdata,
            )
            codex_hits = [d for d in detected if "CODEX" in d.label and "AssassinsCreedRogue" in d.label]
            self.assertEqual(len(codex_hits), 1)
            self.assertTrue(codex_hits[0].exists)

        db_path = Path(__file__).resolve().parent.parent / "games_db.json"
        db = json.loads(db_path.read_text(encoding="utf-8"))
        rogue = next(g for g in db["games"] if g["slug"] == "ac_rogue")
        self.assertEqual(rogue["arch"], "x64")
        self.assertEqual(rogue["steam_appid"], "311560")


if __name__ == "__main__":
    unittest.main()
