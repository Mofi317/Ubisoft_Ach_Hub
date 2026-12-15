# Live-Tested Games Matrix

Verified end-to-end field tests on real game builds (achievement unlock interception, `GSE Saves` / `Goldberg` JSON writes, and Achievement Watcher toast notifications).

| Game | Arch | Loader / Crack | Mode | Runtime ID / Steam AppID | Date | Result |
|---|---|---|---|---|---|---|
| **Assassin's Creed Rogue** | x64 | ALI213 (VMProtect) | Side-load IAT (`version.dll` -> `uplay_r1_sideload64.dll`) | UplayId `895` / Steam `311560` | 2026-12-15 | **Passed** — launched cleanly with ALI213 untouched, unlocked `ACRogue_Ach_9`, AW notification + GSE/Goldberg writes verified |
| **Scott Pilgrim vs. The World: Complete Edition** | x64 | Goldberg Uplay R2 | Light R2 Proxy (`uplay_r2_proxy64.dll`) | ProductId `5705` / Steam `2215260` | 2026-12-15 | **Passed** on beta UCRT build — unlocked `ScottPilgrim_Ach_3`, AW notification + GSE/Goldberg writes verified *(previously live-tested 2026-12-10 pre-v1.0.0)* |
