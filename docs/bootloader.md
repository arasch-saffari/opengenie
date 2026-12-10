# Syrp Genie v1 Bootloader & Flashing Notes

## 1. STM32 Flash Layout

The following is a working flash-layout hypothesis based on the presumed image base (`0x08020000`) and an STM32-like address map. The factory bootloader is not included in the provided image; the exact MCU, sector map and bootloader boundary have not been independently confirmed:

| Region | Address Range | Size | Purpose |
| --- | --- | --- | --- |
| Sectors 0–3 | `0x08000000`–`0x0800FFFF` | 4 × 16 KB (64 KB) | Factory USB Bootloader |
| Sector 4 | `0x08010000`–`0x0801FFFF` | 64 KB | Factory USB Bootloader (total 128 KB) |
| Sector 5+ | `0x08020000`–`...` | Application | Main firmware (`Genie_v2.8.4.bin` = 213,624 bytes, up to `0x08054278`) |

## 2. USB Flash Drive Update Mechanism

- Project notes report that the factory bootloader updates the application from a **FAT32-formatted USB drive** via the side port; this behavior has not been re-tested in the current analysis.
- Holding **Back + OK** while powering on is reported to enter the updater. The precise update format, target address and recovery behavior remain unverified.
- `Genie_v2.8.4.bin` is a **raw unencrypted binary** with no proprietary file header and no appended 32-bit CRC trailer (the last 4 bytes are `0x00000000`).
- Note on `SCB->VTOR` and `RTC_BKP_DR2`: `SystemInit` (`0x0803a288`) writes `0x08000000` to `SCB->VTOR`, and `FUN_08027a80` (called via `0x08033a06`) writes `0x4555` to `RTC_BKP_DR2`. Dumping the factory bootloader (`0x08000000`–`0x0801FFFF`) via SWD is required to verify how the bootloader evaluates `RTC_BKP_DR2` and jumps to `0x08020000`.

## 3. Custom Firmware Safety & Recovery

- **Before flashing custom firmware via USB:** The presumed factory bootloader region is absent from `Genie_v2.8.4.bin`. Do not choose an application link address or vector layout until the actual bootloader launch path and MCU are confirmed. The candidate first vector word does not currently point to recognizable reset initialization; see [open gaps](open_gaps.md).
- **Brick prevention:** If a custom image fails to boot or lacks USB-bootloader re-entry, recovery requires connecting an **SWD programmer (e.g., ST-Link V2)** to the PCB's SWD test pads (`SWDIO`, `SWCLK`, `GND`, `3V3`/`NRST`). Dumping the factory bootloader (`0x08000000`–`0x0801FFFF`) via SWD before any flash experiments is strongly recommended.
