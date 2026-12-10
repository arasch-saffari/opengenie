# OpenGenie Technical Documentation

This directory contains current reverse-engineering notes with mixed evidence levels for the **Syrp Genie v1** firmware (`Genie_v2.8.4.bin`) and companion protocol.

Some observations come from static analysis using Ghidra, `arm-none-eabi-objdump`, and Python scripts. Interpretations and hardware-level labels are not all independently confirmed; see [analysis method](analysis_method.md) and [open gaps](open_gaps.md).

## Contents

- [Firmware Architecture](firmware_architecture.md) — Current binary observations and provisional MCU/address-map hypotheses.
- [Current GPIO observations & safety notes](pinout_complete.md) — Partial pin-level observations; many roles remain unknown.
- [Selected firmware function map](function_map.md) — Selected functions and address ranges; Ghidra reported 531 functions in the earlier project, which is not a completeness claim.
- [Hardware & Pinout Map](hardware.md) — Current peripheral hypotheses and evidence references.
- [Bootloader & Flashing](bootloader.md) — Unverified bootloader and flash-layout hypotheses.
- [Safety & Anti-Bricking Guide](safety_and_bricking.md) — Known safety questions and conservative development constraints.
- [Open RE Gaps & Deep-Dive Checklist](open_gaps.md) — Known high-priority gaps; this list is not yet a proof of exhaustive coverage.
- [App Features & Porting Matrix](app_features.md) — Features extracted from `com.manfrotto.move` and their feasibility on Genie v1 hardware.

- [Firmware Analysis Status](analysis_status.md) — Fresh Ghidra run, reproducibility details, byte-coverage snapshot and unresolved vector entry.

## Evidence and reproduction

See [analysis method](analysis_method.md) for evidence labels and current boot/vector uncertainties. Use [`scripts/README.md`](../scripts/README.md) for portable commands. Generated reports are local and excluded from Git.

## Script entry points

See [`scripts/README.md`](../scripts/README.md) for all current entry points. Raw-image tools live directly in `scripts/`; Ghidra scripts are in `scripts/ghidra/`. `AuditCoverage.java` exports Ghidra's current functions, instructions, defined data, references and memory blocks. It does not certify that the disassembly is complete or correctly classified.
