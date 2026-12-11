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

Static evidence now strongly favors mapping this image at `0x08008000`, though the updater's programmed address and physical flash map are not confirmed. Under this mapping, file offset `0x04` contains reset vector `0x08021b55`, which resolves to startup code at file offset `0x19b54`; that code initializes `.data`/`.bss` and enters application initialization. The earlier conclusion that the reset target was a short helper resulted from interpreting the bytes under the wrong base. Preserve the physical launch path as an open question.

The first word is `0x20000400`; startup later loads MSP from `0x20020000`. The exact MCU, SRAM extent, usable stack range, and reported large stack frame remain unresolved. Do not infer a physical SRAM map from the static address alone.

## Coverage standard

Coverage is byte-accounting, not just a function count. For every byte in the supplied image, record a supported interpretation as code, structured data, strings, assets, padding/reserved bytes, or a bounded unresolved range. Ghidra's executable memory-block flag does not assign a byte to code. Raw entropy, string, or peripheral-constant scans only create candidates.

A finding is ready to document as confirmed only after checking, where applicable:

1. Raw bytes and address translation.
2. Instruction boundaries and function boundaries in Ghidra/disassembly.
3. Data and control references, including callers, callees, indirect calls and jump tables.
4. Register/argument flow through initialization, use, interrupt and shutdown paths.
5. Conflicting evidence and alternative interpretations.
6. Hardware correlation for physical pin assignments, polarity, analog scaling and timing.

Keep heuristic inventories separate from confirmed xrefs. Track unexplained executable ranges, vector targets, indirect branches, data tables, peripheral accesses and strings in `docs/open_gaps.md` until resolved.
