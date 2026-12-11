# Analysis scripts

The scripts separate raw-image heuristics from Ghidra-derived references. Heuristic output is labeled as candidates; confirm each claim in instruction context before adding it as a finding. Generated files default to the gitignored `analysis/generated/` directory. Headless runs get unique report and project directories.

## Raw image tools

```sh
python3 scripts/analyze_vectors.py /path/to/firmware.bin --base 0x08008000 --output analysis/generated/vector_candidates.json
python3 scripts/scan_raw_candidates.py /path/to/firmware.bin --base 0x08008000
python3 scripts/DumpLiteralPools.py /path/to/firmware.bin /path/to/verified-run/decompiled_subsystems.c --base 0x08008000
python3 scripts/triage_unclassified.py /path/to/firmware.bin /path/to/verified-run/ghidra_unclassified_ranges.csv --base 0x08008000
python3 scripts/extract_protocol_candidates.py re/arm64_libs/lib/arm64-v8a/libdevice.so
python3 scripts/extract_protocol_payload_sizes.py re/arm64_libs/lib/arm64-v8a/libdevice.so analysis/generated/protocol_payload_sizes.csv
python3 scripts/compare_ghidra_audits.py analysis/generated analysis/generated/old_project_comparison
```

A base address must be supplied explicitly. `analyze_vectors.py` also accepts `--vector-offset` to inspect a candidate vector table embedded elsewhere in a file. None of these tools proves that its selected offset or image base is correct. The raw scans can produce false positives because arbitrary code bytes may resemble data constants.

`triage_unclassified.py` adds raw-byte statistics to the Ghidra gap list as a review queue; it never confirms a code/data classification. `extract_protocol_candidates.py` indexes message IDs and payload type names from demangled dynamic ELF symbols using `nm -D -C`; these app-side candidates do not prove Genie v1 support or document complete wire fields.

`extract_protocol_payload_sizes.py` disassembles exported `core::size_of<T>()` helpers and records native C++ payload-struct sizes when the exact symbol starts with a constant return followed by `RET`. These ABI sizes are useful for cross-checking fixed-size reader validation, but they do not describe field order or variable-length serialization on their own.

`compare_ghidra_audits.py` compares two `AuditCoverage.java` exports, including address-level function/instruction/data differences and memory hashes when available. It reports listing differences only; it cannot determine which project's extra code/data definitions are correct.

`AuditCoverage.java` exports exact `body_ranges` for each function, including discontiguous code blocks. Older exports without this column require a coarse `min/max` fallback in the analysis scripts.

`analyze_ghidra_delta.py` performs a triage pass over previous-only function definitions using exact body ranges when available. `compare_unclassified_overlays.py` counts prior instruction bytes that overlap fresh unclassified ranges. Both report disagreements between listings only; they do not prove that the older decode is correct.

`crosscheck_thumb_objdump.py` independently decodes selected function bodies with GNU ARM objdump in forced Thumb mode and compares instruction addresses/bytes to Ghidra. It verifies the input SHA-256 and loaded base against the Ghidra summary. Agreement does not prove runtime reachability or the correct address model.

`analyze_fill_runs.py` reports exact zero/`0xff` runs and byte ratios for a chosen file-offset range. These are byte-level observations only; padding, reserved-space and asset interpretations still require references or format evidence.

`extract_switch_literal_targets.py` exports Ghidra computed-switch destinations and literal values from a selected dispatch instruction. It pairs no values semantically; inspect the resulting references and code before labeling cases.

## Ghidra scripts

Java scripts live in `scripts/ghidra/`. The focused legacy reports inspect selected known addresses; they are not whole-program audits. `AuditCoverage.java` exports Ghidra's current functions, instructions, defined data, references and memory blocks so unexplained regions can be reviewed. It cannot certify code that Ghidra failed to disassemble.

Run the whole current Ghidra inventory and focused reports with:

```sh
scripts/run_ghidra.sh /path/to/firmware.bin 0x08008000 OpenGenieBase08000
scripts/run_protocol_ghidra.sh re/arm64_libs/lib/arm64-v8a/libdevice.so re/arm64_libs/lib/arm64-v8a/libsyrp-protocol.so
```

The full firmware runner expects the recorded v2.8.4 image at `0x08008000` because its classifiers encode byte and reference evidence for that image. Use `scripts/run_ghidra.sh --listing-only IMAGE BASE` for fresh automatic listings, other builds or competing bases. Both firmware modes use `ARM:LE:32:Cortex` with Thumb mode set before auto-analysis. The exact MCU and flash map are still open.

Both launchers print a short summary and the report and log paths. The complete Ghidra console log stays in `ghidra-console.log`. Set `OPENGENIE_VERBOSE=1` to display it.

By default the launchers reuse a verified run under `analysis/generated/` when the input names and hashes, workflow, loader settings (including the base), Java/Ghidra versions and ordered Java scripts match. Reuse preserves the original project and reports. Set `OPENGENIE_FRESH=1` to run a fresh analysis. Setting `OPENGENIE_OUTPUT_DIR` to a new directory also requests a fresh run. The launchers preserve existing output directories and use a fresh Ghidra project for every new run.

Set `GHIDRA_HEADLESS` and `JAVA_HOME` to select tools, or `OPENGENIE_PROJECT_ROOT` to change the parent of new projects (default `analysis/local/`). JVM options passed through `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS` or `_JAVA_OPTIONS` start a fresh run. For direct Java script invocations, `OPENGENIE_OUTPUT_DIR` still names the destination path as before.

Check `run_manifest.json` for the successful run's input hashes, command, Ghidra/JDK versions and script hashes. The launcher checks Ghidra's status, console diagnostics and the required reports before releasing them. A failed run leaves diagnostics in the run directory and partial results in `.incomplete/`. The final `ghidra_summary.json` counts listing entries. It says nothing about whether a particular path executes on the board.

The focused scripts translate addresses from the historical `0x08020000` catalogue by file offset. Caller addresses obtained from Ghidra are already relative to the loaded image. These reports cover selected paths. Review unresolved or incomplete decompilation entries against the raw listing.

For a focused investigation, use the summary and query the relevant rows. For example, show references from two addresses in the `0x08008000` listing:

```sh
rg '^(from|08014f4a|08014f62),' /path/to/verified-run/ghidra_references.csv
```

Run the launcher regression checks with `python3 -m unittest discover -s scripts/tests`.

`ClassifyReferencedNullReturnCallbacks.java`, `ClassifyReferencedLiteralPoolBatch.java`, `ClassifyVectorTable.java`, `ClassifyTbhDispatchTable.java`, `ClassifyLocaleAndPow10.java`, `ClassifyDecimalMultipliers.java`, `ClassifyCameraInterfaceStrings.java`, `ClassifyNibbleLookup.java`, `ClassifyReferencedFmodString.java`, `ClassifySignedZeroConstants.java`, `ClassifyOrphanSignAdjustBlock.java`, `ClassifyOrphanSharedEntryPreamble.java`, `ClassifyReferencedTestLabel.java`, `ClassifyReferencedLiteralBatch.java`, `ClassifyNumericFormatDescriptor.java`, `ClassifyCrosscheckedLiteralPool.java`, `ClassifyBatteryVtable.java`, `ClassifyCallbackIteratorThunk.java`, `ClassifyReferencedEtLabel.java`, `ClassifyReferencedCameraModeLabels.java`, `ClassifyReferencedVersionLabels.java`, `ClassifyMenuSettingsVtable.java`, `ClassifySettingsControllerVtable.java`, `ClassifyAdditionalMenuVtables.java`, `ClassifyPeripheralObjectVtable.java`, `ClassifyCallbackInitLiteralPool.java`, `ClassifyOrphanSignBitEntry.java`, `ClassifyOrphanMathTailBlocks.java`, `ClassifyFaultRegisterFormatStrings.java`, `ClassifyFaultLabelLiteralPools.java`, `ClassifyOrphanReturnIsland.java`, `ClassifyFormatLiteralPool.java`, `ClassifyObjectFunctionPointers.java`, `ClassifyFormatModifierTable.java`, `ClassifyReferencedBlankLabel.java`, `ClassifyNewlibNumericData.java`, `ClassifyNewlibSpecialStrings.java`, `ClassifyCalendarTables.java`, `ClassifyIdentifierDispatchData.java`, `ClassifyDateStatusDispatch.java`, `ClassifyBuildMetadataStrings.java`, `ClassifyFaultLiteralPool.java` and `ClassifyDataInitializer.java` apply only byte-, pointer-, control-flow- or content-validated data types. `ClassifyFaultRegisterFormatStrings.java` validates fourteen fault/status format strings through exact literal-pool targets, LDR references, formatter calls and bytes; it replaces competing code decoding and labels zero alignment gaps only when the next referenced string is aligned. `ClassifyFaultLabelLiteralPools.java` validates four label-pointer literals against their LDR/logger call sites and exact target text, and retains the unrooted POP candidate with explicit uncertainty. `ClassifyReferencedLiteralPoolBatch.java` types isolated DWORDs only after checking their exact LDR sites and values; it retains uncertainty about target semantics. `ClassifyReferencedNullReturnCallbacks.java` validates three exact odd Thumb-pointer roots to `BX LR` stubs and their adjacent NOPs. `ClassifyOrphanMathTailBlocks.java` verifies two additional Thumb blocks byte-for-byte, including branch targets, while preserving unknown external reachability. `ClassifyOrphanReturnIsland.java` decodes an unrooted NOP/BX LR/NOP sequence; it deliberately leaves adjacent zero bytes unknown and does not claim runtime reachability. `ClassifyFormatLiteralPool.java` types a NOP and two DWORDs only after checking all four machine-code LDR references; pointed-to semantics remain open. `SeedInitializedCallbackCandidate.java` and `SeedSecondInitializedCallback.java` validate initialized Thumb pointers before seeding callback bodies. `ClassifyIdentifierDispatchData.java` also seeds two referenced four-byte null-return callbacks; GNU objdump matches both two-instruction bodies exactly. `SeedVerifiedGapFunctions.java` adds bodies whose prior Ghidra instruction boundaries were independently matched against GNU objdump. `SeedCallbackIteratorCandidate.java` checks a literal reference and adjacent function boundaries; its 26 instruction starts match GNU objdump, but its runtime reachability remains unproven. `audit_thumb_pointer_run.py` reports a bounded aligned run of odd in-image pointers against the exported instruction/function starts and incoming references; it does not assert table semantics or reachability. The earlier Evidence62 review at `0x08033744` found 57 instruction-target pointers, two zero terminators, and no root reference. `SeedAbsoluteThumbPointers.java` scans runs of in-image odd 32-bit values and seeds candidate Thumb functions before automatic analysis. These are speculative roots and can create incorrect boundaries; run it only in a disposable project, retain its CSV report, and compare the resulting byte listing with an unseeded run. Competing base assumptions change which pointer values appear in range; see [address-base comparison](../docs/base_address_comparison.md).
