# Runtime Assets Layout

This directory organizes user-supplied, verified **LumaPlay** and **Ubisoft Connect / Uplay R1 & R2** binaries used by **Ubisoft_Ach_Hub**.

> **Note:** No proprietary Ubisoft or third-party `.exe`/`.dll` binaries are shipped in this repository (they are ignored via `.gitignore`). Place your own genuine, verified binaries into the folders below. Never merge or binary-patch digitally signed Ubisoft loader DLLs — keep each API generation separate so Authenticode signatures remain valid.

---

## Directory Structure

```text
runtime/
├── README.md
├── manifest.json
├── lumaplay/
│   ├── x86/
│   │   ├── LumaPlay_x86.exe
│   │   ├── LumaPlay_x86.dll
│   │   └── UbiAPI.dll                # Genuine 32-bit uplay_r1.dll (136 exports)
│   └── x64/
│       ├── LumaPlay_x64.exe
│       ├── LumaPlay_x64.dll
│       └── UbiAPI.dll                # Genuine 64-bit uplay_r164.dll (136 exports)
└── loaders/
    ├── r1_x86/
    │   ├── uplay_r1_loader_2011.dll  # 3 exports  (marker: UPLAY_Init)
    │   ├── uplay_r1_loader_2013.dll  # 66 exports (marker: UPLAY_Startup)
    │   └── uplay_r1_loader_2018.dll  # 106 exports (marker: UPLAY_Start)
    ├── r1_x64/
    │   └── uplay_r1_loader64.dll     # Genuine 64-bit Uplay R1 loader
    ├── r2_x86/                       # Optional 32-bit Ubisoft Connect R2 slot
    │   └── upc_r2_loader.dll
    └── r2_x64/                       # Optional 64-bit Ubisoft Connect R2 slot
        └── upc_r2_loader64.dll
```

---

## Binary Placement & Verification Guide

### 1. LumaPlay (`runtime/lumaplay/`)

| Folder | Filename | Arch | Expected Details |
|---|---|---|---|
| `runtime/lumaplay/x86/` | `LumaPlay_x86.exe` | `x86` | 32-bit LumaPlay launcher |
| `runtime/lumaplay/x86/` | `LumaPlay_x86.dll` | `x86` | 32-bit LumaPlay runtime DLL |
| `runtime/lumaplay/x86/` | `UbiAPI.dll` | `x86` | Official Ubisoft `uplay_r1.dll` (**136 exports**), renamed to `UbiAPI.dll` |
| `runtime/lumaplay/x64/` | `LumaPlay_x64.exe` | `x64` | 64-bit LumaPlay launcher |
| `runtime/lumaplay/x64/` | `LumaPlay_x64.dll` | `x64` | 64-bit LumaPlay runtime DLL |
| `runtime/lumaplay/x64/` | `UbiAPI.dll` | `x64` | Official Ubisoft `uplay_r164.dll` (**136 exports**), renamed to `UbiAPI.dll` |

### 2. Uplay R1 Loaders (`runtime/loaders/r1_x86/` & `runtime/loaders/r1_x64/`)

Keep each signed 32-bit R1 ABI era separate so a game's PE Import Table can be matched to the exact compatible binary:

| Folder | Filename | Arch | Exports | Marker Export | Typical Era |
|---|---|---|---|---|---|
| `runtime/loaders/r1_x86/` | `uplay_r1_loader_2011.dll` | `x86` | **3** | `UPLAY_Init` | Early Uplay R1 (`UPLAY_Init`, `UPLAY_Quit`, `UPLAY_ACH_Write`) |
| `runtime/loaders/r1_x86/` | `uplay_r1_loader_2013.dll` | `x86` | **66** | `UPLAY_Startup` | Mid Uplay R1 (`UPLAY_Startup`, `UPLAY_Release`, e.g., AC4 Black Flag era) |
| `runtime/loaders/r1_x86/` | `uplay_r1_loader_2018.dll` | `x86` | **106** | `UPLAY_Start` | Late Uplay R1 (`UPLAY_Start`, `UPLAY_StartCN`, `UPLAY_WIN_GetActions`) |
| `runtime/loaders/r1_x64/` | `uplay_r1_loader64.dll` | `x64` | — | — | Official signed 64-bit Uplay R1 loader |

### 3. Ubisoft Connect R2 Loaders (Optional: `runtime/loaders/r2_x86/` & `runtime/loaders/r2_x64/`)

| Folder | Filename | Arch | Notes |
|---|---|---|---|
| `runtime/loaders/r2_x86/` | `upc_r2_loader.dll` | `x86` | Optional genuine signed 32-bit R2 loader |
| `runtime/loaders/r2_x64/` | `upc_r2_loader64.dll` | `x64` | Optional genuine signed 64-bit R2 loader |

---

## Programmatic Access

All directory and binary path constants are defined in [`core/runtime_paths.py`](../core/runtime_paths.py) (with `RuntimePaths.from_root(...)` for custom/test roots and `check_presence()` for read-only asset inspection).
