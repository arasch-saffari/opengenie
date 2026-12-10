# Analysis scripts

The scripts separate raw-image heuristics from Ghidra-derived references. Heuristic output is labeled as candidates; confirm each claim in instruction context before adding it as a finding. All generated files go to `analysis/generated/` by default, which is ignored by Git. Set `OPENGENIE_OUTPUT_DIR` to change the destination for Ghidra scripts.

## Raw image tools

```sh
python3 scripts/analyze_vectors.py /path/to/firmware.bin --base 0x08020000 --output analysis/generated/vector_candidates.json
python3 scripts/scan_raw_candidates.py /path/to/firmware.bin --base 0x08020000
python3 scripts/DumpLiteralPools.py /path/to/firmware.bin analysis/generated/decompiled_subsystems.c --base 0x08020000
```

A base address must be supplied explicitly. `analyze_vectors.py` also accepts `--vector-offset` to inspect a candidate vector table embedded elsewhere in a file. None of these tools proves that its selected offset or image base is correct. The raw scans can produce false positives because arbitrary code bytes may resemble data constants.

## Ghidra scripts

Java scripts live in `scripts/ghidra/`. The focused legacy reports inspect selected known addresses; they are not whole-program audits. `AuditCoverage.java` exports Ghidra's current functions, instructions, defined data, references and memory blocks so unexplained regions can be reviewed. It cannot certify code that Ghidra failed to disassemble.

Run the whole current Ghidra inventory and focused reports with:

```sh
scripts/run_ghidra.sh /path/to/firmware.bin 0x08020000
```

The runner creates a local project under `analysis/local/`, sets the provided base address, configures Thumb mode for executable blocks, runs Ghidra analysis and writes reports to `analysis/generated/`. The base address is mandatory and remains an assumption to verify. Set `GHIDRA_HEADLESS`, `JAVA_HOME`, or `OPENGENIE_OUTPUT_DIR` to override local paths. The current runner selects Ghidra's `ARM:LE:32:Cortex` language; verify the exact device and processor model before relying on architectural details.

The catalogued Ghidra addresses in the focused scripts were recorded relative to the provisional `0x08020000` firmware base. Scripts rebase them relative to the lowest loaded program address. Their offsets are firmware-version-specific and must be revalidated for another build. Review `ghidra-scripts.log` for compilation/runtime failures: Ghidra headless may return success even when an individual script failed.
