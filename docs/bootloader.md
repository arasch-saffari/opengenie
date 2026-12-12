# Syrp Genie v1 Bootloader & Flashing Notes

## 1. STM32 Flash Layout

The following is a provisional layout hypothesis. Static evidence now favors image base `0x08008000`, while the physical updater destination and exact MCU remain unverified. The factory bootloader is not included in the provided image; the exact MCU, sector map and bootloader boundary have not been independently confirmed. Do not use this table to configure a linker or erase/program operation:

| Candidate region | Provisional address range | Provisional interpretation | Evidence status |
| --- | --- | --- | --- |
| Below the best-supported static app base | `0x08000000`–`0x08007FFF` | Possible bootloader / reserved flash | Unverified; no dump |
| Supplied image mapping candidate | `0x08008000`–`0x0803C277` | 213,624-byte image span | Strong static mapping; updater destination and device mapping unverified |

Exact flash sectors, total capacity, bootloader bounds and whether this binary maps contiguously to flash are unknown until the MCU and bootloader are identified. The end address `0x0803C278` is exclusive under the static mapping hypothesis.

## 2. USB Flash Drive Update Mechanism

- The [Syrp Genie v2.8.1 user manual, §14](https://www.lensrentals.com/product-assets/6ae4ce6c-9e2f-4d82-bf02-e46ac3c0a8ed/Genie%20User%20Manual%20v2.8.1pdf.pdf#page=25) documents updating the original Genie from a FAT32 USB drive with the Back and OK buttons. It says an update clears presets and settings. This is manufacturer documentation for a stock update. Actual-board recovery, validation and the flash destination remain unverified.
- The supplied file has a vector-like prefix, directly decodable Thumb instructions, and four trailing zero bytes. Its full-file CRC32 is `0xae8f7ab6`. These observations leave the updater's integrity checks and any file-format requirements unresolved.
- Static-analysis findings: code writes `0x08008000` to `SCB->VTOR`; another path appears to write `0x4555` to `RTC_BKP_DR2`. The supplied image itself contains a vector-like table at its start and later sets VTOR to `0x08008000`; the relationship between this image and the physical boot/update flow remains unverified. See [address-base comparison](base_address_comparison.md).

## 3. Custom Firmware Safety & Recovery

Current status: no custom flash is authorized. The owner reported a successful stock USB update from `2.4.x` to `2.8.4` on the physical unit. Recovery from a failed application remains open. See the explicit [recovery gate](recovery_gate.md) before attempting any firmware update.

- **Before flashing custom firmware via USB:** The presumed factory bootloader region is absent from `Genie_v2.8.4.bin`. Do not choose an application link address or vector layout until the actual bootloader launch path and MCU are confirmed. The reset vector resolves to recognizable startup code under the current static mapping. Verify the actual bootloader launch path separately. See [open gaps](open_gaps.md).
- **Recovery requirement:** Do not rely on USB or SWD recovery until it has been practically verified on the actual board revision. SWD pads, pinout, protection state and usable recovery path are not yet confirmed. See [recovery gate](recovery_gate.md).
