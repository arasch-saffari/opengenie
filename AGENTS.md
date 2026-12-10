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

## Source artifacts

The original firmware image, XAPK/APK packages, extracted app files and Ghidra databases are research inputs. Never modify or overwrite them. They are excluded from Git. Do not upload proprietary binaries, app packages, EEPROM dumps or private hardware captures.

## Analysis rules

- Distinguish raw observations, code-flow-confirmed findings, inferences and hardware measurements. Use `docs/analysis_method.md`.
- Treat the `0x08020000` load address and the presumed vector table as unverified hypotheses until the actual launch path is resolved.
- Keep analysis scripts reproducible and parameterized. Never hide output truncation or heuristic uncertainty.
- Document verified findings in `docs/`; keep unresolved items in `docs/open_gaps.md`.
- Do not begin motor-driving firmware until the MCU, boot path, pin roles, motor outputs and recovery path are supported by evidence.

## Tools

The historical analysis used Ghidra 12.2, ARM GNU binutils, Python 3 and standard archive utilities. Tool versions and commands must be recorded with new findings. Ghidra 12.2 requires a compatible JDK; configure `JAVA_HOME` locally rather than hardcoding it in scripts.
