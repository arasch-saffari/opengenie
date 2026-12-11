# Recovery and first-flash gate

## Current state: blocked

- No SWD programmer is currently available.
- The factory USB updater and stock restoration have not been tested on the physical unit. Syrp documents a stock update and reports loss of presets and settings. See [bootloader notes](bootloader.md).
- The supplied `Genie_v2.8.4.bin` is an application-image candidate only; it does not contain the factory bootloader.
- The actual MCU, flash sectors, application launch address and updater file format remain unverified.
- No custom firmware should be built for flashing or written to the device while these conditions hold.

## SOL-02 evidence and handoff

The [startup and memory cross-check](base_address_comparison.md#sol-02-startup-and-memory-bounds) establishes the static file extent, application reset entry, initialized RAM intervals, and two VTOR writes. Review of the repository and local reference artifacts found no actual-board HW-01 identification record or HW-02 stock recovery record. The original Genie's [manufacturer manual, §14](https://www.lensrentals.com/product-assets/6ae4ce6c-9e2f-4d82-bf02-e46ac3c0a8ed/Genie%20User%20Manual%20v2.8.1pdf.pdf#page=25) describes a powered-off FAT32 USB update and loss of presets and settings for the documented beta release. The board-specific restoration and failed-application recovery required here remain unverified.

| Handoff | Evidence needed on the identified unit | Comparison |
| --- | --- | --- |
| HW-01 | Case label/model, readable board revision and MCU marking, stock version from the About screen, and verified MCU flash/SRAM specification for that part. | Check the physical flash sector map, all RAM banks and the two stack values against the static intervals. |
| HW-02, before any write | Matching stock image and hash, read-only calibration/EEPROM backup and a settings/preset record. Identify the updater entry conditions and stock payload/target evidence from the matching updater or a read-only flash map. | Compare the first words, reset entry, payload extent and actual flash placement. Identify the bootloader vector table and handoff sequence from trustworthy updater evidence or a read-only flash and boot observation. |
| HW-02, recovery proof | Matching stock restoration log and evidence of a working boot and operation afterward. Independently demonstrate recovery from an app that does not start, using a safe route as required below. | Record board revision, methods, locations and hashes, as well as boot and firmware-version verification. |

The gate remains closed pending these records. No stock update or hardware write was performed for SOL-02.

## Required evidence before a custom flash

1. Record the device identity and hardware revision, including MCU top marking, board identifiers and current firmware version.
2. Obtain and preserve a verified copy of the exact stock application image for that device revision. Hash it and keep the original artifact read-only.
3. Determine the USB updater's entry condition, media requirements, file naming/container rules, image validation and target range without submitting a modified image.
4. Preserve an independent read-only dump of external EEPROM/calibration data before any operation that could write it. Record the visible settings and presets before a stock restoration. Never use guessed EEPROM layouts or erase/program commands.
5. Successfully restore the matching stock application through the documented updater path and verify that the device boots and operates normally afterward.
6. Demonstrate a recovery route from an application that does not start. If this cannot be safely demonstrated using the factory updater, obtain SWD access, identify the pads electrically, and back up the full MCU flash including bootloader and option-byte state before any custom image is attempted.
7. Verify MCU, memory map, vector format, image bounds, clock configuration and safe pin states before producing a flashable linker configuration.

## Pass/fail rule

The gate passes only when stock restoration and recovery from a failed application boot are both practically demonstrated for the actual board revision, with artifacts and hashes recorded. A USB menu entry, file recognition, or the existence of a stock image alone is not proof of recovery. If no safe route can be demonstrated without SWD, the gate remains closed; analysis, desktop simulation and non-writing bench work may continue.

No step in this document authorizes a flash operation. The currently available evidence does not meet the pass condition.
