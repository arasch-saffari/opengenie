# Firmware address-base comparison

## Current conclusion: static mapping favors `0x08008000`

The older comparison below covers only `0x08000000` and `0x08020000`; a third, more coherent mapping has since been established. A clean Ghidra export and an updated export of `OpenGenieBase08000` support the raw image mapping at `0x08008000`:

- The reset word `0x08021b55` maps to file offset `0x19b54`, where startup code sets up `.data`/`.bss`, loads an initial stack value from `0x20020000`, and proceeds into initialization. This resolves the earlier “reset vector points to helper” concern, which came from the wrong base.
- A later initializer explicitly writes `0x08008000` to `SCB->VTOR`.
- Newlib's uppercase and lowercase digit lookup pointers resolve to exact `0123021789ABCDEF\0` and `0123021789abcdef\0` tables at file offsets `0x2b3ea` and `0x2b3fb`.
- All 22 factory descriptor pointers resolve to vtable-like records. Each record's first four words are odd Thumb pointers into the mapped image, and its fourth word equals that descriptor's paired factory callback (22/22).

Together these checks are mutually reinforcing static evidence. They favor `0x08008000` over the previous models, but do not prove the updater's programmed address, physical flash layout, hardware revision, or runtime path. Treat the older sections below as historical experiments and reinterpret them through this third base. Continue comparing by raw file offset.

Latest reproducible clean runner (2026-12-10, project `OpenGenieV1Base08000Evidence33`): 931 functions, 59,593 instructions / 156,890 instruction bytes, 54,196 defined-data bytes, 211,102/213,624 classified bytes (98.82%), and 2,522 unclassified bytes across 886 ranges. The export includes validated reset-time data initialization, 97 vector words, the bounded 89-entry TBH table, locale/ctype, decimal powers, the 30-word fault literal pool, calendar lookup tables and the callback-iterator code candidate. The word at `+0x184` and exact physical updater target remain open. See [analysis status](analysis_status.md), [verified data layout](data_layout.md) and [coverage triage](coverage_triage.md).

## Historical `0x08000000` / `0x08020000` comparison

The same 213,624-byte image (`44633beddd4052cc2c8371424a485c3014df77911cc5300c1c98204e170db11d`) has been imported at two candidate bases. Both are exploratory raw-binary mappings; neither alone proves where the factory bootloader places the image.

| Import base | Analysis state | Functions | Instruction bytes | Defined-data bytes | Classified bytes | Unclassified bytes |
|---:|---|---:|---:|---:|---:|---:|
| `0x08020000` | Fresh clean import | 542 | 79,598 | 9,187 | 88,785 (41.56%) | 124,839 |
| `0x08000000` | Fresh clean import | 635 | 95,934 | 11,712 | 107,646 (50.39%) | 105,978 |
| `0x08020000` | Existing-project re-export | 764 | 108,994 | 12,135 | 121,129 (56.70%) | 92,495 |
| `0x08000000` | Existing-project re-export | 804 | 119,760 | 13,273 | 133,033 (62.27%) | 80,591 |

The loaded memory SHA-256 matched the source in every run. The two clean-import rows are the controlled address-base comparison. Re-opening older Ghidra projects and re-running analysis changed their listings (the saved historical exports also included 771 functions at base `0x08020000` and 57.01% coverage). Keep each analysis state separate; its higher listing coverage does not prove that the byte interpretations match the device's runtime map.

## Instruction-level VTOR finding

Raw instruction and literal evidence provides a separate address constraint:

- At file offset `0x00001670`, a helper loads `0xE000ED00`, clears alignment bits in its second argument, ORs the result with its first argument, and stores the value at `[0xE000ED00 + 8]`, the Cortex-M SCB `VTOR` register.
- At file offset `0x0001B228`, the caller sets `r1 = 0x8000`, sets `r0 = 0x08000000`, and calls that helper. The resulting `VTOR` value is `0x08008000`.
- This means the application code is configured to use a vector table at `0x08008000`. That address is outside the supplied file if the file is loaded at `0x08020000`, consistent with a separate bootloader region. Under a `0x08000000` mapping, the same address lands at file offset `0x8000`, where the first raw words are `0xF88D47D8`, `0xF88D47F5`, `0xF8CD4809`, and `0xF8AD4810`; these are Thumb-like instruction encodings, not a conventional initial MSP/vector prefix.

The address-only interpretation favors a bootloader-provided vector table for the `0x08020000` application hypothesis, but the control-flow evidence below changes the balance: under the `0x08000000` model the dispatch table has an indirect callback to the function containing this VTOR write. This makes the VTOR-setting routine reachable through an app-local factory dispatch in that model. It still does not prove runtime execution or resolve why the VTOR target maps to instruction-like bytes at file offset `0x8000`. The relevant function names are Ghidra analysis labels, not symbols embedded in the binary.

## Factory dispatch table as competing base evidence

At file offset `0x22034`, the same bytes form a 28-slot Thumb `TBH` dispatch with 27 unique destinations in both imports. Its case code stores even descriptor-like pointers and invokes paired odd callbacks through `BLX`. Under base `0x08000000`, callbacks such as `0x080187a5`, `0x080183ed`, and `0x080167d9` resolve to app-local Thumb function entries, while descriptor targets such as `0x08032098`, `0x08032018`, and `0x08031dac` land in the large data-like byte range. The saved base-`0x08000000` export reports 503 references to 285 unique targets and 76 defined-data rows there; the latest existing-project re-export reports 695 references to 407 unique targets and 143 rows (514 bytes). These differing totals are analysis-state snapshots, not a byte-format proof.

The latest base-`0x08000000` re-export records a `COMPUTED_CALL` from `0x080220bc` in `FUN_08022034` to `FUN_0801bab8`, which contains the VTOR setup at file offset `0x1b228`; this is an explicit static path from the dispatch table to the VTOR-setting code. The dispatch function also has 14 direct incoming call references. A bounded reverse traversal reaches two functions without incoming direct-call edges in the export, but this does not establish startup reachability because interrupt/vector and indirect entry points are incomplete. The base-`0x08020000` re-export has no corresponding internal call edge because that callback resolves below the image. Under base `0x08020000`, those odd callback addresses could still be resident bootloader APIs, while `0x08032098` maps to file offset `0x12098`, previously decoded as an orphan epilogue. The dispatch and callback pairing plus this internal edge strengthen the base-`0x08000000` model. However, the VTOR target and file-offset `0x8000` bytes remain unexplained, so neither base is resolved. See [factory/descriptor table analysis](pointer_table_analysis.md) for the call sequence, literal offsets and follow-up checks.

## Absolute Thumb-pointer candidates

A raw scan found aligned runs of 32-bit odd values that point inside the file under a `0x08000000` pointer base. The longest run contains 57 entries at file offset `0x2B744`; the full scan found 472 entries in 56 runs (320 unique targets). Many values are plausible Thumb addresses, but the table's purpose and runtime reachability have not been established. If the image is actually loaded at `0x08020000`, values below that address may instead refer to bootloader code absent from the supplied image.

Seeding functions from all of these candidate pointers in a separate `0x08000000` Ghidra project produced a 60.02% listing; this includes speculative code roots and must not be used as confirmed coverage. Seeding only pointer values inside the `0x08020000` image range in a separate project produced 40.14%, lower than the unseeded `0x08020000` run. This demonstrates that pointer-shaped words can lead Ghidra to conflicting boundaries and should be reviewed before promoting code.

The isolated projects and exports are local under `analysis/local/` and `analysis/generated/base_08000000/`, `analysis/generated/pointer_seed_pass_v2/`, and `analysis/generated/pointer_seed_app_base/`. They remain ignored by Git. Reproduce pointer-root experiments with `SeedAbsoluteThumbPointers.java` only in a disposable project:

```sh
analyzeHeadless analysis/local OpenGeniePointerExperiment \
  -import Genie_v2.8.4.bin -loader BinaryLoader \
  -loader-baseAddr 0x08000000 -processor ARM:LE:32:Cortex \
  -overwrite -scriptPath scripts/ghidra \
  -preScript SetThumbMode.java \
  -preScript SeedAbsoluteThumbPointers.java 0x08000000 3 \
  -postScript AuditCoverage.java
```

## Reset/vector ambiguity remains

File offset `0x0000` contains `0x20000400`; offset `0x0004` contains `0x08021B55`. Under a `0x08020000` mapping the target is file offset `0x1B54`, which disassembles as a short `mvns; uxth; strh; bx lr` helper. Under a `0x08000000` mapping the same vector value targets file offset `0x21B54`, which is `pop {r3,r4,r5,pc}`. Neither interpretation is a recognizable reset entry. The zero-offset words therefore remain only vector-like data until the bootloader launch path is identified.

## Required resolution evidence

- Obtain a read-only dump or trustworthy map of the actual bootloader vector table at `0x08008000` and determine how it launches the application.
- Inspect the updater container/target address and compare its payload mapping with the exact board revision.
- Trace the absolute-pointer table's consumers and distinguish bootloader API entries from app-local function pointers.
- Preserve each base run as a separate analysis project; compare functions, instructions, xrefs and data by file offset, not just displayed address.
