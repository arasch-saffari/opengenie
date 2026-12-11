# Firmware analysis status

## Reference run at `0x08008000` (2026-12-11)

The reset routine, `SCB->VTOR` write, Newlib digit tables and factory descriptor/callback pairs support this static mapping. Startup copies 35,408 bytes from file offsets `0x2b828..0x34277` into RAM at `0x20000000..0x20008a4f`, then clears BSS through `0x2000b167`. The physical updater destination and actual MCU remain open. See [address comparison](base_address_comparison.md).

Both runs use the same 213,624-byte `Genie_v2.8.4.bin` (SHA-256 `44633beddd4052cc2c8371424a485c3014df77911cc5300c1c98204e170db11d`), Ghidra 12.2, OpenJDK 25.0.5.1, the Binary Loader and `ARM:LE:32:Cortex` with Thumb mode set before analysis. The runner and classifiers are at commit `b67d3bf`. The local `run_manifest.json` records the exact headless command and script hashes.

| Run | Functions | Instruction bytes | Defined data bytes | Classified bytes | Unclassified bytes / ranges |
| --- | ---: | ---: | ---: | ---: | ---: |
| Automatic analysis and listing export | 899 | 148,996 | 17,390 | 166,386 (77.89%) | 47,238 / 907 |
| Full classifiers and focused audits | 938 | 156,768 | 54,669 | 211,437 (98.98%) | 2,187 / 866 |

The final listing has 59,526 instruction starts. The full run accounts for every byte in the reset-copied source span as part of the RAM initializer. Many fields in that span are still unknown. Listing coverage tracks code/data entries in Ghidra. Record execution paths, peripheral behavior and field semantics independently.

GNU ARM objdump 2.47.20260726 matched all 1,479 selected instruction starts across 25 function bodies in the automatic listing's gaps, covering 3,490 bytes. That comparison leaves 1,849 instruction starts in those gaps outside its selected bodies. The corrected focused reports include reset entry `0x08021b54` and EEPROM write wrapper `0x0800f8a4`. The 14 bytes in the two orphan math blocks have consistent Thumb boundaries and branch targets. Their incoming roots remain open.

### Reproduce

Run from the repository root with the local firmware image and the Ghidra, Java, Python and GNU ARM tools described in the [script guide](../scripts/README.md).

```sh
mkdir -p analysis/generated
run_dir="$(mktemp -d "$PWD/analysis/generated/compare.XXXXXXXX")"
OPENGENIE_OUTPUT_DIR="$run_dir/full" scripts/run_ghidra.sh Genie_v2.8.4.bin 0x08008000 OpenGenieReviewed
OPENGENIE_OUTPUT_DIR="$run_dir/listing" scripts/run_ghidra.sh --listing-only Genie_v2.8.4.bin 0x08008000 OpenGenieListing
python3 scripts/crosscheck_thumb_objdump.py Genie_v2.8.4.bin "$run_dir/full" --base 0x08008000 \
  --fresh-gaps "$run_dir/listing/ghidra_unclassified_ranges.csv" \
  --objdump "$(command -v arm-none-eabi-objdump)" --summary-only --output "$run_dir/thumb_crosscheck.json"
python3 scripts/triage_unclassified.py Genie_v2.8.4.bin "$run_dir/full/ghidra_unclassified_ranges.csv" \
  --base 0x08008000 --output "$run_dir/unclassified_triage.csv"
```

Local reference artifacts are in `analysis/generated/reference-2026-12-11*`. Evidence62 (98.97%) is an earlier successful snapshot. Evidence63 and Evidence64 encountered individual script errors. Evidence64 produced the same byte totals as the corrected full run, with an incomplete math-block validation. Those runs predate the new manifest and output validation.

## SOL-01 static cross-check

Reused the full `reference-2026-12-11` manifest and the exact stock image above (SHA-256 independently verified). The hashes for the 62 Ghidra scripts agree with the worktree. The three runner/validation files match the recorded commit `b67d3bf` and differ from the existing local edits, so this is a cross-check of the recorded reference rather than a new run of the edited runner. For the selected LM-01 through LM-03 spans, 1,549 instruction encodings and starts agreed in `ghidra_instructions.asm`, GNU ARM objdump 2.47.20260726 and the raw image at `address - 0x08008000`. The selection covers the receive producer and poll, dispatch and stores, EEPROM wrappers and ramp loads, and the motor initialization and update paths. Generate a focused listing with `arm-none-eabi-objdump -Dz -b binary -marm -Mforce-thumb --adjust-vma=0x08008000 --start-address=0x080216a0 --stop-address=0x0802173e Genie_v2.8.4.bin`, changing the range for other paths. Complete local GNU output, span counts and pointer audit are in `analysis/generated/sol01.bnriyY5A/`. No run output was truncated on disk.

| Source task | Reconciled static finding |
| --- | --- |
| LM-01 | USART2 register read through the ISR call at offset `0x196d6` via helper `0x0800a708`, indexed store at `0x196e6`, checksum comparison at `0x1990e` and dispatch call at `0x1848e`. See [the corrected buffer, selectors and local framing](protocol_catalog.md#usart2-receive-loop-and-local-framing). |
| LM-02 | Read and write call sites `0x789a`/`0x78be`; setup copies the read into RAM at `0x4e92` and uses two sets of branch-dependent unsigned halfword loads. See [field inventory](eeprom_analysis.md#field-inventory-for-logical-block-0x0180). |
| LM-03 | Configuration read at `0x5f68`, GPIOB setup at `0x600a`, PB14 AF setup at `0x6052`, TIM1 setup at `0x608a`/`0x60b8`. The motion paths compare against `0x7ff8` and conditionally call the timer helper. See [motor path trace](hardware.md#motor-path-trace-static-physical-roles-remain-candidates). |
| LM-04 | GNU decodes the first 12 bytes at `0x2b730` as a return stub, byte-identical to the preceding stub at `0x2b724`. The gap and the next table start have zero exported incoming Xrefs and no aligned raw pointer values to the interval or table start, including odd Thumb forms. The pointer replay reports 57 instruction starts, 42 function entries and zero incoming references to the run start. The eight bytes after the duplicate and runtime roots remain open. See [indirect-entry check](data_layout.md#lm-04-indirect-entry-check-reference-run-2026-12-11). |

### Device-dependent questions from SOL-01

- **HW-01/HW-02** Record the exact board, MCU, stock version and physical launch/recovery path. Identify the external memory part and obtain a read-only dump for the actual values and calibration data.
- **HW-03** Map the GPIOB, PB14 and PA4/DAC paths to driver nets. Measure polarity, step edge and direction, DAC scale/current, feedback and outputs through init, movement, hold and shutdown.
- **HW-04** Verify which connector nets carry USART2 and bitbang signals, as well as levels, peer identity, wire frames and their correlation with the display. Capture unknown bytes in the known local frame format.
- An independent static search can still find computed roots into the LM-04 interval. Establishing execution of an unrooted interval on stock hardware would require runtime evidence.

## Historical `0x08020000` analysis state (preserved for comparison)

### Input and analysis setup

- Input name: `Genie_v2.8.4.bin` (213,624 bytes)
- SHA-256: `44633beddd4052cc2c8371424a485c3014df77911cc5300c1c98204e170db11d`
- Ghidra: 12.2
- Java: OpenJDK 25.0.5.1
- Processor language: `ARM:LE:32:Cortex`
- Raw Binary Loader base supplied for the historical experiment: `0x08020000` (superseded static model)
- `TMode` set on the imported executable block before analysis
- Local APKPure XAPK SHA-256: `012a3415545a3c0a6c91f059b0737d57d5609a61f0fdeaa1f05d7d3ae4f4a378`. Publisher signing provenance has not been established here.

The historical raw-loader experiment mapped one 213,624-byte block from `0x08020000` through `0x08054277`. The current supported static mapping is `0x08008000` through `0x0803c277`; neither raw-loader base by itself proves the updater's physical destination.

### Fresh-import coverage snapshot

This snapshot uses the earlier `0x08020000` raw-loader base hypothesis. A separate comparison at `0x08000000` and pointer-root experiments changed the coverage totals; see [address-base comparison](base_address_comparison.md) before interpreting these metrics.

The final Ghidra inventory reports:

- 542 functions after the focused audit scripts (the automatic analysis initially found 531)
- 30,031 instructions spanning 79,598 bytes
- 9,187 bytes represented as defined data
- 88,785 unique bytes classified as instructions or defined data: **41.56%** of the loaded image
- 124,839 bytes in 692 ranges remain unclassified by Ghidra's current listing

Every byte in the imported raw block is marked executable by the loader. That flag does not mean every unclassified range contains code. The largest unclassified range is `0x0804b61e`–`0x080541ff` (35,810 bytes), which overlaps the previously suspected font/icon and initialization-data region. Many other gaps are interspersed with code and need case-by-case review. The byte-range report is generated locally at `analysis/generated/ghidra_unclassified_ranges.csv`.


A byte-for-byte comparison of the existing annotated project and fresh import confirmed the same loaded image SHA-256 (`44633bed…db11d`). All 542 fresh function entries and all 30,031 fresh instruction addresses are present in the existing project. The existing project adds 229 function definitions, 11,570 instruction addresses (30,016 bytes), and 2,976 defined-data bytes; its listing accounts for 57.01% of the image. Of its additional functions, 154 have at least one call reference and 75 have none. This explains the count difference as additional analysis state, but does not validate those extra definitions as code. Review the extra ranges and references before treating the older listing as authoritative. Reproduce the comparison with `scripts/compare_ghidra_audits.py`; local outputs are in `analysis/generated/audit_comparison/`.

Re-opening `OpenGenieFinal` and running `AuditCoverage.java` produced a different export of the same image: 764 functions, 41,353 instructions, 108,994 instruction bytes, 12,135 defined-data bytes, and 56.70% listing coverage. The loaded-memory SHA-256 still matches. Treat this as a separate analysis state; do not merge it with the saved 771-function export. The new exporter writes exact, possibly discontiguous `body_ranges`. Comparing those bodies with fresh-import call targets found no direct cross-call into a previous-only function body. The earlier eight apparent hits came from `min/max` span overlap and were false positives. See [coverage triage](coverage_triage.md) for specific instruction overlays that still merit manual review.

An independent GNU Thumb decode matched all 13,044 instruction starts in the 179 re-exported function bodies that intersect fresh gaps (34,192 instruction bytes; zero address/byte mismatches). Of prior-listing instructions inside the fresh gaps, 11,299 starts / 29,340 bytes fall inside those bodies and match exactly. Twenty-three further starts / 56 bytes remain outside the selected function bodies. These are strong static code candidates, not proof of runtime reachability or the correct flash base; see [coverage triage](coverage_triage.md).

For comparison only, adding those 29,340 disjoint cross-decoded bytes to the fresh listing produces provisional extended accounting of 118,125 / 213,624 bytes (55.30%), leaving 95,499 bytes unexplained. The official fresh-import metric remains 41.56%; keep the separate basis visible in reports.

### Boot and vector behavior under the historical mapping

Under the discarded `0x08020000` mapping, file offset `0x0000` contains `0x20000400`; offset `0x0004` contains `0x08021b55`. Ghidra decompiles the target `0x08021b54` as a short helper that stores the bitwise complement of a 16-bit value at `param_1 + 0x14`. It is not recognizable reset initialization. The first words may not be the active vector table, or the factory bootloader may use another launch path. Keep boot entry, vector layout, exact MCU and SRAM map open.

The string audit found no direct Ghidra data references to the selected UI strings in the fresh import. The raw scanner also found no raw 32-bit word byte patterns equal to the selected string addresses. These negative results do not prove the strings are unused; pointer tables, offsets, computed addresses and missed data references remain possible.

## Historical `0x08000000` / `0x08020000` comparison (superseded by current snapshot above)

On 2026-12-10, isolated fresh imports at `0x08000000` and pointer-seeded experiments were added. The unseeded `0x08000000` project classifies 50.39% of bytes, compared with 41.56% at `0x08020000`. Seeding speculative absolute Thumb pointers raises the former to 60.02% but these added roots are not verified; applying the same method to `0x08020000` lowers its listing coverage to 40.14%.

Instruction-level review found code that configures SCB `VTOR` to `0x08008000` (caller operands at file offset `0x1B228`; helper at `0x1670`). This supports a bootloader-resident vector table if the application base is `0x08020000`. The supplied image does not establish what is stored at `0x08008000` or how the bootloader launches the application. Keep both base imports as competing models; see [address-base comparison](base_address_comparison.md).

A newly traced 28-slot/27-destination Thumb dispatch at file offset `0x22034` loads 22 even descriptor-like values and calls paired odd callback candidates through `BLX`. Under base `0x08000000`, its computed call at file offset `0x220bc` targets `FUN_0801bab8`, the function containing the VTOR write at `0x1b228`; the matching base-`0x08020000` re-export has no internal edge to the counterpart because the callback is below the image. Under base `0x08000000`, all 22 data targets fall in the large gap; 16 callback targets start at decoded instructions, and 17 match Ghidra function entries. A reopened base-`0x08000000` project reports 695 refs to 407 unique addresses inside that raw range, versus 503/285 in the saved clean export. Under `0x08020000`, the callbacks fall below the supplied image and one descriptor points at an orphan epilogue. This strengthens the `0x08000000` code/data and static-reachability interpretation, but leaves VTOR unresolved: file offset `0x8000` contains Thumb-like code bytes, not a vector table. Keep the base unresolved; details are in [pointer-table analysis](pointer_table_analysis.md).

## External memory write path

Instruction-level review found that both external-memory routines mask interrupts (`FUN_0802b708` read and `FUN_0802b8c0` write), but their timeout exits return before the success-path `CPSIE i`. This is a static fault candidate: configurable interrupts may remain masked on timeout. No hardware reproduction was attempted, and timeout duration or runtime impact is unknown. The write routine splits transfers at 32-byte boundaries; this code pattern does not identify the memory part or prove physical page geometry. Details and evidence addresses are in [external memory analysis](eeprom_analysis.md).

## Companion app evidence

The extracted ARM64 `libdevice.so` and `libsyrp-protocol.so` are stripped ELF shared objects; their dynamic symbol tables still export useful demangled C++ names. `libdevice.so` SHA-256 is `eb10be5efa42f12e1f8b08354f656d92d16808ff692308ee460aacaed1d2de53`; `libsyrp-protocol.so` SHA-256 is `818621d17787ce5ba4c877be031b87f2448667bdae45c9d2016337fc3f9acbce`.

An exported-template scan found 60 candidate message IDs and payload type names in `libdevice.so`. Native analysis confirmed a four-byte raw header and payload offset. ARM64 instructions establish a little-endian 16-bit message ID in bytes 0–1 and a two-bit message type in byte 3; the other header bits and payload layouts remain partly unresolved. This is app-side evidence, not proof that Genie v1 implements every message. See [protocol catalog](protocol_catalog.md); regenerate candidate reports with `scripts/extract_protocol_candidates.py` and decompiler reports with `scripts/run_protocol_ghidra.sh`.

## Flash and recovery gate

No device-side recovery test was performed. No SWD programmer is available, and the stock USB updater and restoration path are not verified. The supplied application image does not contain the factory bootloader. Therefore a custom firmware build or flash is not safe to authorize. The exact pass conditions are in [recovery gate](recovery_gate.md).

## Local reports

Generated reports and the Ghidra project are ignored by Git. Recreate them with:

```sh
python3 scripts/analyze_vectors.py /path/to/Genie_v2.8.4.bin --base 0x08008000
python3 scripts/scan_raw_candidates.py /path/to/Genie_v2.8.4.bin --base 0x08008000
python3 scripts/extract_protocol_candidates.py re/arm64_libs/lib/arm64-v8a/libdevice.so
```

See [analysis method](analysis_method.md) for evidence labels and [open gaps](open_gaps.md) for remaining work.
