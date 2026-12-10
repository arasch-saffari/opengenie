# Firmware analysis status

Last full scripted run: **2026-12-10**. This records the state of analysis, not a claim that the firmware is completely understood.

## Input and analysis setup

- Input name: `Genie_v2.8.4.bin` (213,624 bytes)
- SHA-256: `44633beddd4052cc2c8371424a485c3014df77911cc5300c1c98204e170db11d`
- Ghidra: 12.2
- Java: OpenJDK 25.0.5.1
- Processor language: `ARM:LE:32:Cortex`
- Raw Binary Loader base supplied: `0x08020000` (working hypothesis)
- `TMode` set on the imported executable block before analysis
- Runner: `scripts/run_ghidra.sh`; all 14 post-scripts plus the Thumb-mode pre-script completed without script errors in the clean run.

The raw loader maps one 213,624-byte block from `0x08020000` through `0x08054277`. Ghidra reports image-base metadata as `0`, so scripts correlate the known address catalogue with the lowest loaded address. That loader behavior does not prove that `0x08020000` is the factory bootloader's actual application base.

## Fresh-import coverage snapshot

The final Ghidra inventory reports:

- 542 functions after the focused audit scripts (the automatic analysis initially found 531)
- 30,031 instructions spanning 79,598 bytes
- 9,187 bytes represented as defined data
- 88,785 unique bytes classified as instructions or defined data: **41.56%** of the loaded image
- 124,839 bytes in 692 ranges remain unclassified by Ghidra's current listing

Every byte in the imported raw block is marked executable by the loader. That flag does not mean every unclassified range contains code. The largest unclassified range is `0x0804b61e`–`0x080541ff` (35,810 bytes), which overlaps the previously suspected font/icon and initialization-data region. Many other gaps are interspersed with code and need case-by-case review. The byte-range report is generated locally at `analysis/generated/ghidra_unclassified_ranges.csv`.

A previous, already annotated Ghidra project reported 771 functions, 41,601 instructions (109,614 instruction bytes) and 12,163 defined-data bytes. It is not directly comparable with the fresh import: Ghidra state, context and manually created functions differ. Do not treat either function count as the amount of firmware understood. Resolve the 229-function discrepancy and compare matching analysis settings before publishing a canonical function count.

## Boot and vector finding

With the working base, file offset `0x0000` contains `0x20000400`; offset `0x0004` contains `0x08021b55`. Ghidra decompiles the target `0x08021b54` as a short helper that stores the bitwise complement of a 16-bit value at `param_1 + 0x14`. It is not recognizable reset initialization. The first words may not be the active vector table, or the factory bootloader may use another launch path. Keep boot entry, vector layout, exact MCU and SRAM map open.

The string audit found no direct Ghidra data references to the selected UI strings in the fresh import. The raw scanner also found no raw 32-bit word byte patterns equal to the selected string addresses. These negative results do not prove the strings are unused; pointer tables, offsets, computed addresses and missed data references remain possible.

## Local reports

Generated reports and the Ghidra project are ignored by Git. Recreate them with:

```sh
scripts/run_ghidra.sh /path/to/Genie_v2.8.4.bin 0x08020000
python3 scripts/analyze_vectors.py /path/to/Genie_v2.8.4.bin --base 0x08020000
python3 scripts/scan_raw_candidates.py /path/to/Genie_v2.8.4.bin --base 0x08020000
```

See [analysis method](analysis_method.md) for evidence labels and [open gaps](open_gaps.md) for remaining work.
