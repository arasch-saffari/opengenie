# OpenGenie Technical Documentation

This directory contains current reverse-engineering notes with mixed evidence levels for the **Syrp Genie v1** firmware (`Genie_v2.8.4.bin`) and companion protocol.

Some observations come from static analysis using Ghidra, `arm-none-eabi-objdump`, and Python scripts. Interpretations and hardware-level labels are not all independently confirmed; see [analysis method](analysis_method.md) and [open gaps](open_gaps.md).

## Contents

- [Firmware Architecture](firmware_architecture.md) — Current binary observations and provisional MCU/address-map hypotheses.
- [Current GPIO observations & safety notes](pinout_complete.md) — Partial static observations; physical pin roles remain unverified.
- [Selected firmware function map](function_map.md) — Selected static-analysis candidates; coverage counts and project comparison are in the analysis status.
- [MCU candidates](mcu_candidates.md) — Clock, vector and memory evidence for the STM32F2 shortlist.
- [Offline menu and About screen](offline_menu.md) — Traced Settings navigation, Sync labels, and host fixtures.
- [Hardware & Pinout Map](hardware.md) — Current peripheral hypotheses and evidence references.
- [Bootloader & Flashing](bootloader.md) — Unverified bootloader and flash-layout hypotheses.
- [Safety & Anti-Bricking Guide](safety_and_bricking.md) — Known safety questions and conservative development constraints.
- [Open RE Gaps & Deep-Dive Checklist](open_gaps.md) — Known high-priority gaps; this list is not yet a proof of exhaustive coverage.
- [App Features & Porting Matrix](app_features.md) — App-side product concepts; Genie v1 support remains unverified.

- [Firmware Analysis Status](analysis_status.md) — Fresh Ghidra run, reproducibility details, listing coverage, tool versions and reproduction commands.
- [Verified static data layout](data_layout.md) — Reset-time `.data`/`.bss` copy map, bounded switch table, numeric constants and locale table candidates.
- [Address-base comparison](base_address_comparison.md) — Competing base imports, VTOR evidence, and absolute-pointer-root experiments.
- [Factory/descriptor table analysis](pointer_table_analysis.md) — A 28-case Thumb dispatch and the conflicting implications of its data/callback pointers for the load address.
- [Coverage triage](coverage_triage.md) — Byte accounting and the review workflow for unexplained ranges.
- [App protocol catalog](protocol_catalog.md) — Candidate message IDs from exported app symbols, and original Genie wired Sync evidence.
- [External memory analysis](eeprom_analysis.md) — Static read/write flow and the interrupt-mask timeout fault candidate.
- [Recovery gate](recovery_gate.md) — Conditions that must pass before any custom firmware flash.

## Evidence and reproduction

See [analysis method](analysis_method.md) for evidence labels and current boot/vector uncertainties. Use [`scripts/README.md`](../scripts/README.md) for portable commands. Generated reports are local and excluded from Git.

## Script entry points

See [`scripts/README.md`](../scripts/README.md) for all current entry points. Raw-image tools live directly in `scripts/`; Ghidra scripts are in `scripts/ghidra/`. `AuditCoverage.java` exports Ghidra's current functions, instructions, defined data, references and memory blocks. It does not certify that the disassembly is complete or correctly classified.
