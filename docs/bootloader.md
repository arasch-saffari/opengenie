# Syrp Genie v1 Bootloader & Flashing Notes

## 1. STM32 Flash Layout

The following is a provisional layout hypothesis. Static evidence now favors image base `0x08008000`, while the physical updater destination and exact MCU remain unverified. The factory bootloader is not included in the provided image; the exact MCU, sector map and bootloader boundary have not been independently confirmed. Do not use this table to configure a linker or erase/program operation:

| Candidate region | Provisional address range | Provisional interpretation | Evidence status |
| --- | --- | --- | --- |
| Below the best-supported static app base | `0x08000000`–`0x08007FFF` | Possible bootloader / reserved flash | Unverified; no dump |
| Supplied image mapping candidate | `0x08008000`–`0x0803C277` | 213,624-byte image span | Strong static mapping; updater destination and device mapping unverified |

Exact flash sectors, total capacity, bootloader bounds and whether this binary maps contiguously to flash are unknown until the MCU and bootloader are identified. The end address `0x0803C278` is exclusive under the static mapping hypothesis.

## 2. USB Flash Drive Update Mechanism

- Project notes report that the factory bootloader updates the application from a **FAT32-formatted USB drive** via the side port; this behavior has not been re-tested in the current analysis.
- Holding **Back + OK** while powering on is reported to enter the updater. The precise update format, target address and recovery behavior remain unverified.
- `Genie_v2.8.4.bin` is a **raw unencrypted binary** with no proprietary file header and no appended 32-bit CRC trailer (the last 4 bytes are `0x00000000`).
- Static-analysis findings: code writes `0x08008000` to `SCB->VTOR`; another path appears to write `0x4555` to `RTC_BKP_DR2`. The supplied image itself contains a vector-like table at its start and later sets VTOR to `0x08008000`; the relationship between this image and the physical boot/update flow remains unverified. See [address-base comparison](base_address_comparison.md).

## 3. Custom Firmware Safety & Recovery

Current status: no custom flash is authorized. The USB updater has not been tested on the physical unit. See the explicit [recovery gate](recovery_gate.md) before attempting any firmware update.

- **Before flashing custom firmware via USB:** The presumed factory bootloader region is absent from `Genie_v2.8.4.bin`. Do not choose an application link address or vector layout until the actual bootloader launch path and MCU are confirmed. The candidate first vector word does not currently point to recognizable reset initialization; see [open gaps](open_gaps.md).
- **Recovery requirement:** Do not rely on USB or SWD recovery until it has been practically verified on the actual board revision. SWD pads, pinout, protection state and usable recovery path are not yet confirmed. See [recovery gate](recovery_gate.md).
