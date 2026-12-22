# Live-Tested Games Matrix

Verified end-to-end field tests on real game builds (achievement unlock interception, `GSE Saves` / `Goldberg` JSON writes, and Achievement Watcher toast notifications).

| Game | Arch | Loader / Crack | Mode | Runtime ID / Steam AppID | Date | Result |
|---|---|---|---|---|---|---|
| **Assassin's Creed Rogue** | x64 | ALI213 (VMProtect) | Side-load IAT (`version.dll` -> `uplay_r1_sideload64.dll`) | UplayId `895` / Steam `311560` | 2026-12-15 | **Passed** — launched cleanly with ALI213 untouched, unlocked `ACRogue_Ach_9`, AW notification + GSE/Goldberg writes verified |
| **Scott Pilgrim vs. The World: Complete Edition** | x64 | Goldberg Uplay R2 | Light R2 Proxy (`uplay_r2_proxy64.dll`) | ProductId `5705` / Steam `2215260` | 2026-12-15 | **Passed** on beta UCRT build — unlocked `ScottPilgrim_Ach_3`, AW notification + GSE/Goldberg writes verified *(previously live-tested 2026-12-10 pre-v1.0.0)* |
| **Far Cry 3** | x86 | AW Next achievement proxy (built from `native_proxy/`) | Installed by Achievement Watcher Next | Steam `220240` | 2026-12-22 | **Passed** — unlocked `FarCry3_Ach_28`, written to `GSE Saves` and picked up by AW Next |
| **Watch_Dogs** | x64 | LumaPlay | `ach_core64.dll` as `dinput8.dll` (v1.3.0 development build) | UplayId `274` / Steam `243470` | 2026-12-22 | **Partial** — unlock captured and written to `GSE Saves`, but the AW Next popup was dropped because the unlock reached the Hub 9 s late. A fix for late unlocks has been added since and is not yet confirmed with this setup |
| **Far Cry 3** | x86 | RELOADED (Orbit + R1) | Light R1 Proxy (`uplay_r1_proxy32.dll`, MinGW, v1.3.0 development build, SHA-256 `47af8295…`) | UplayId `46` / Steam `220240` | 2026-12-22 | **Passed** — unlocked `FarCry3_Ach_28` and `FarCry3_Ach_16`; written to `GSE Saves`, AW Next notification shown within about 1 s, clean exit. The previous build (`46b32c9d…`) also passed the same day with `FarCry3_Ach_16`, `FarCry3_Ach_25` and `FarCry3_Ach_26` |
