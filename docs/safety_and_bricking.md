# Safety and anti-bricking status

> Static analysis favors image mapping `0x08008000`, but this does not prove the updater's programmed address or physical flash map. Legacy code addresses in this guide use the old `0x08020000` mapping; subtract `0x18000` to translate them.

## Current decision: no custom flash

The exact MCU, physical application destination, vector layout, bootloader behavior and USB recovery procedure are not confirmed. Static evidence favors image mapping `0x08008000`, but this is not proof of the updater's programmed address. No SWD programmer is currently available, and no stock restoration has been demonstrated. See the [recovery gate](recovery_gate.md). Until it passes, do not produce a flashable custom image or write one to the device.

A guessed load address, a factory-updater menu, an image that looks like raw firmware, or the assumption that an application update cannot affect the bootloader are not sufficient recovery evidence.

## Evidence-bound hazards

- **Unverified MCU and memory map:** the STM32-family interpretation is provisional. Do not select flash sectors, linker bounds, vector address, stack top, clock values or peripheral definitions from the current hypothesis alone.
- **Boot and recovery region:** the provided application image does not include the factory bootloader. The flash region below the statically favored image start `0x08008000`, the bootloader boundary and application start remain hypotheses pending device identification or a read-only dump.
- **Internal flash and option bytes:** no firmware code should erase/program internal flash or change option bytes until the exact part, boot path, data preservation and recovery procedure are independently proven. Never enable readout-protection settings as an experiment.
- **External EEPROM:** the image contains code that appears to read/write I2C EEPROM, including a 76-byte read around logical address `0x0180` and page-write routines. Exact device capacity, address meaning and field layout remain unverified. Keep all EEPROM writes disabled; acquire a verified full read-only dump before any future write-capable firmware work.
- **Motor and GPIO outputs:** existing pin-role interpretations are not yet matched to a measured board revision. Do not drive guessed enable, direction, step, DAC, shutter, sync, LCD or power pins. No current “safe boot pin state” table can be treated as electrically validated.
- **Motion and end stops:** no limit-switch or stall-sensing arrangement has been established. Any later bench bring-up must mechanically unload or secure the carriage, disconnect the motor until output states are measured, and use an explicit hardware stop procedure.
- **Timing and interrupts:** external-memory read (`FUN_0802b708`) and write (`FUN_0802b8c0`) routines execute `CPSID i`; their normal success paths execute `CPSIE i`, but their timeout exits return without re-enabling interrupts. Static analysis cannot establish how often this happens or the duration of the masked interval. Treat it as a firmware fault candidate; do not assume step timing remains safe during storage, display, USB or shutdown work. See [external memory analysis](eeprom_analysis.md).

## Required controls for later bench work

1. Identify and photograph the exact board and MCU markings; record revision and firmware version.
2. Verify electrical ground, supply limits and test points with suitable instruments before connecting programmers or probing signals.
3. Keep all original firmware, bootloader and EEPROM dumps immutable and hash-verified. A stock application image is not a bootloader backup.
4. First verify the vendor stock restore path and recovery from an app that does not start. If this cannot be done safely over USB, obtain SWD and back up the full flash/option-byte state before any custom flash.
5. Disable all motor-output actions in the initial firmware. Validate reset-time pin levels with the motor disconnected; then use a secured, unloaded mechanism and conservative current limits only after pin roles are confirmed.
6. Keep internal flash, option bytes and EEPROM write paths disabled until their layouts, preservation strategy and restore procedures have been reviewed.

These are gates for future work, not permission to probe or flash the device. The [analysis method](analysis_method.md) defines evidence levels; the [open gaps](open_gaps.md) lists unresolved technical questions.
