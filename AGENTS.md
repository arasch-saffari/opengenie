# OpenGenie Project Guide

## Goal

Reverse-engineer the Syrp Genie v1 firmware and official mobile protocol to build OpenGenie, replacement firmware and a companion app.

## Repository structure

- `docs/` — evidence-backed findings, method, safety and unresolved work.
- `scripts/` — portable raw-image analysis.
- `scripts/ghidra/` — Ghidra headless scripts.
- `analysis/generated/` — generated local reports; ignored by Git.
- `analysis/local/` — local Ghidra projects and scratch data; ignored by Git.
- `re/` — legacy local reverse-engineering scratch space; ignored by Git.
- `firmware/` and `app/` — future implementation work.

## Companion app evidence

- The extracted ARM64 `libdevice.so` and `libsyrp-protocol.so` are stripped ELF files. Selected demangled symbols remain in the dynamic export tables; do not describe them as unstripped libraries.
- The original Genie (SY0030-0001) and Genie One are distinct products. Prioritize original Genie wired Sync evidence. Treat mobile app message IDs as candidates until device-specific code paths or captures establish support.
- The protocol catalog and recovery gate are maintained in `docs/protocol_catalog.md` and `docs/recovery_gate.md`.

## Source artifacts

The original firmware image, XAPK/APK packages, extracted app files and Ghidra databases are research inputs. Never modify or overwrite them. They are excluded from Git. Do not upload proprietary binaries, app packages, EEPROM dumps or private hardware captures.

## Analysis rules

- Distinguish raw observations, code-flow-confirmed findings, inferences and hardware measurements. Use `docs/analysis_method.md`.
- Use `0x08008000` as the best-supported static image mapping (startup code, VTOR, Newlib pointers and descriptor/callback pairs agree). The physical updater target, exact hardware map and launch path remain unverified; compare addresses by raw file offset.
- Reuse a verified Ghidra run when the inputs, settings, tool versions and analysis scripts match. Use a fresh project for new analysis and retain the successful run manifest. Report listing coverage separately from behavioral evidence.
- Start with the short run summary. Query generated reports by file offset, address, function, or field and read the relevant range. Keep complete logs and exports on disk. Disclose truncated output and heuristic uncertainty.
- Document verified findings in `docs/`; keep unresolved items in `docs/open_gaps.md`.
- Do not begin motor-driving firmware until the MCU, boot path, pin roles, motor outputs and recovery path are supported by evidence.
- Do not flash custom firmware until the recovery gate in `docs/recovery_gate.md` passes for the actual board revision.

## Tools

The historical analysis used Ghidra 12.2, ARM GNU binutils, Python 3 and standard archive utilities. Tool versions and commands must be recorded with new findings. Ghidra 12.2 requires a compatible JDK; configure `JAVA_HOME` locally rather than hardcoding it in scripts.
