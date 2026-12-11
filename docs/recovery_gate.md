# Recovery and first-flash gate

## Current state: blocked

- No SWD programmer is currently available.
- The factory USB updater and stock restoration have not been tested on the physical unit. Syrp documents a stock update and reports loss of presets and settings. See [bootloader notes](bootloader.md).
- The supplied `Genie_v2.8.4.bin` is an application-image candidate only; it does not contain the factory bootloader.
- The actual MCU, flash sectors, application launch address and updater file format remain unverified.
- No custom firmware should be built for flashing or written to the device while these conditions hold.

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
