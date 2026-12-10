# Analysis method and evidence labels

## Evidence labels

Use one of these labels for each hardware or firmware claim:

- **Observed in image** — a byte sequence, string, vector word, instruction or constant is present at a recorded file offset.
- **Confirmed by code flow** — a claim is supported by disassembly/decompilation, instruction-aware references and relevant callers/callees.
- **Inferred** — a plausible interpretation of code that has not been independently confirmed. State the alternatives.
- **Measured on hardware** — supported by a recorded measurement on a named device revision, with wiring, instrument and conditions.
- **Unknown** — not resolved. Do not silently promote it to a fact.

Record the firmware filename, byte length, SHA-256, assumed load address, tool/version, script command, evidence file/offset or Ghidra address, and confidence for each important result. A function count, literal hit or UI string does not prove complete coverage or runtime use.

## Current base and reset-vector issue

The working load address `0x08020000` is an assumption derived from several vector-like words and the apparent application/bootloader split. It is not independently verified. At this assumed base, file offset `0x04` contains `0x08021b55`; the target at `0x08021b54` currently disassembles as `mvns r1,r1; uxth r1,r1; strh r1,[r0,#0x14]; bx lr`, a short helper rather than recognizable reset initialization. Do not call it a valid `Reset_Handler` until the firmware's launch mechanism is resolved.

Likewise, `0x20000400` is only the first word at file offset zero. The exact MCU, SRAM extent, usable stack range, and reported large stack frame remain unresolved. Do not infer a 128-KB SRAM top from a family-level peripheral map.

## Coverage standard

A finding is ready to document as confirmed only after checking, where applicable:

1. Raw bytes and address translation.
2. Instruction boundaries and function boundaries in Ghidra/disassembly.
3. Data and control references, including callers, callees, indirect calls and jump tables.
4. Register/argument flow through initialization, use, interrupt and shutdown paths.
5. Conflicting evidence and alternative interpretations.
6. Hardware correlation for physical pin assignments, polarity, analog scaling and timing.

Keep heuristic inventories separate from confirmed xrefs. Track unexplained executable ranges, vector targets, indirect branches, data tables, peripheral accesses and strings in `docs/open_gaps.md` until resolved.
