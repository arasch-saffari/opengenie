# Firmware byte-coverage triage

## Supported-base triage

Use the [reference run](analysis_status.md) for current totals. The 35,408-byte initializer span is backed by the reset routine's copy loop. Many bytes in that span still have unknown field or table semantics. A zero value, a valid Thumb decode, and the absence of an exported cross-reference each leave interpretation or reachability open.

To regenerate the triage queue using an existing verified export:

```sh
python3 scripts/triage_unclassified.py Genie_v2.8.4.bin \
  /path/to/verified-run/ghidra_unclassified_ranges.csv --base 0x08008000
```

The previous Evidence62-to-Evidence61 comparison found no earlier instruction starts in the Evidence62 residual ranges. Keep it as a historical overlay check. Current residuals and reviewed tables are described in [open gaps](open_gaps.md#6-whole-image-coverage-gaps) and [static data layout](data_layout.md).

## Historical snapshot at `0x08020000`

Fresh Ghidra import on 2026-12-10, using the assumed base `0x08020000`, found 30,031 instruction records (79,598 bytes), 9,187 bytes of defined data, and 124,839 unclassified bytes across 692 ranges. Thus 41.56% of the 213,624-byte file is currently represented in the listing as instruction or defined data. All bytes were imported in an executable memory block; that loader flag is not a classification.

The local `scripts/triage_unclassified.py` report computes range length, byte entropy, printable/zero/`0xff` ratios and candidate patterns. Current heuristic counts: 35 printable-text candidates, 12 mostly-zero candidates, 297 short gaps of at most four bytes, and 348 mixed-byte review ranges. Seventy-five ranges are at least 256 bytes. These labels prioritize human review only. The 35,810-byte range at `0x0804b61e`–`0x080541ff` has 3.10 bits/byte entropy, but no format or function has been established.

For that largest range (file offsets `0x2b61e`–`0x341ff`), a run-length pass finds 16,754 zero bytes (46.79%), 9,641 `0xff` bytes (26.92%), and 115 zero/`0xff` runs of at least 32 bytes. The longest exact zero run is file offset `0x2ce40`–`0x2e24d` (5,134 bytes), corresponding to `0x0804ce40`–`0x0804e24d` under the provisional base. Another 1,058-byte zero run spans file offsets `0x2fc1e`–`0x3003f`. These exact spans can be recorded as zero fill; whether they are reserved space, erased/unused flash, or padding is still unknown. No firmware format or code references have established the purpose of the remaining mixed content. Generate the raw run inventory with `scripts/analyze_fill_runs.py`; its report is local under `analysis/generated/large_gap_fill_runs.json`.

Under the `0x08020000` imports, neither the fresh audit nor the reopened project export reports a Ghidra reference target or defined-data item inside this 35,810-byte range. The saved clean `0x08000000` import reports 503 references to 285 unique targets and 76 defined-data rows within the same raw file-offset range; its reopened project reports 695 references to 407 unique targets and 143 rows. In that latest export, the reference types are 390 `PARAM`, 158 `DATA`, 146 `READ`, and one `COMPUTED_CALL`; 660/695 references (95%) target the compact raw-offset span `0x31874`–`0x33496`, while all targets span `0x2f065`–`0x33608`. This narrows the area with the strongest reference evidence inside the larger gap. A Thumb switch/callback table accounts for several of these references. The base-dependent difference makes the region a useful address-model discriminator; see [pointer-table analysis](pointer_table_analysis.md). Reference counts do not prove all bytes are live or identify their format.

An address-level comparison against the older annotated Ghidra project loaded the exact same firmware bytes (SHA-256 match). Every fresh function/instruction is present in that project, which adds 229 function definitions, 11,570 instruction addresses spanning 30,016 bytes, and 2,976 bytes of defined data. This raises its listing coverage to 57.01%, still leaving 91,847 bytes unclassified. The 229 extra functions include 154 with direct call references and 75 without; the comparison does not establish that any additional function or data definition is correct. The detailed delta queue is in the ignored local `analysis/generated/audit_comparison/` directory.

## Overlay of the older listing on fresh gaps

The 771-function export stored in `analysis/generated/old_project_comparison/` was re-opened and re-exported as a separate audit run. Its memory SHA-256 still matches the source, but it now reports 764 functions, 41,353 instructions, and 56.70% listing coverage. The earlier saved export reported 771 functions, 41,601 instructions, and 57.01%. Keep these as distinct analysis states; do not combine their totals.

The re-export adds exact `body_ranges` to each function record. With these ranges, no call from the 542-function fresh listing lands inside the body of a previous-only function. An earlier check against `min/max` spans had reported eight apparent hits (16 edges); this was a false-positive method because a function's span can include addresses outside its body. For example, calls target `0x080371b8`, while the extra function body at `0x080371b0` ends at `0x080371b7`. Recursive span traversal is therefore not a useful confirmed reachability measure for the older export.

The old instruction listing nevertheless decodes substantial parts of several ranges that are completely unclassified in the fresh import. The most useful overlays to inspect next are:

| Fresh unclassified range | Range bytes | Bytes decoded as instructions in prior export | Share of range |
|---|---:|---:|---:|
| `0x0803d1a4–0x0803e363` | 4,544 | 4,240 | 93.3% |
| `0x08044f20–0x080457db` | 2,236 | 2,026 | 90.6% |
| `0x08038fe4–0x0803975b` | 1,912 | 1,362 | 71.2% |
| `0x08034e40–0x08035327` | 1,256 | 1,218 | 97.0% |
| `0x08045ac0–0x08045f7f` | 1,216 | 1,204 | 99.0% |
| `0x08040ecc–0x0804135b` | 1,168 | 876 | 75.0% |
| `0x0804743c–0x080478db` | 1,184 | 848 | 71.6% |
| `0x08042a88–0x08042dcf` | 840 | 792 | 94.3% |

The listed regions have strong disassembly evidence, and the independent decoder cross-check below agrees with the prior Ghidra instruction boundaries/bytes. This does not establish that each function executes on the target, that its address is based at `0x08020000`, or that every function boundary is correct; some candidate functions have no recorded direct callers. The largest 35,810-byte range has zero instruction starts in the earlier export; its asset/data/padding hypothesis remains unresolved.

## Manual review of orphan candidates

Targeted review refined two candidates from open gap 36. At assumed base `0x08020000`, `0x08032098` is raw file offset `0x12098`. GNU forced-Thumb disassembly from `0x08032080` shows a coherent conditional block: `cmp r1,#17`, a branch to `0x08032088`, then a byte increment/store at `0x08032092`–`0x08032096` followed by the epilogue `add sp,#0x68; pop {r4,r5,r6,pc}` at `0x08032098`–`0x0803209a`. The epilogue is therefore strongly supported as code by its local fall-through context; the block entry and full function boundary remain unresolved, and Ghidra does not classify most of this block. Do not count this as resolved runtime reachability. The absolute descriptor value `0x08032098` from the switch literal has a different file mapping under base `0x08000000` (offset `0x32098`, in the zero-heavy data-like region), so retain the address-model distinction.

At `0x0802f064`–`0x0802f096`, GNU forced-Thumb decoding agrees byte-for-byte with the previous Ghidra listing. The sequence clears object fields at offsets `0x50`, `0x58`, and `0x5c`, calls two helper routines for non-null pointers, then returns with `pop {r3,r4,r5,pc}`. This resembles a cleanup/destructor block, but no incoming code reference to `0x0802f064` appears in the current base-`0x08020000` reference export, and it lies outside the exact body ranges selected for the independent bulk cross-check. Record it as a plausible code block with unproven entry/reachability, not confirmed executed code. The descriptor literal read at `0x08042364` remains an unresolved data/code-pointer semantics question.

## Independent Thumb decoder cross-check

GNU `arm-none-eabi-objdump` was run in forced Thumb mode over the 179 re-exported function bodies that intersect fresh unclassified ranges. It independently decoded all 13,044 Ghidra instruction starts in those full function bodies to identical addresses and byte sequences (34,192 bytes total; zero mismatches). Within the fresh gaps, 11,299 instruction starts / 29,340 bytes lie inside these function bodies and match objdump exactly. Another 23 starts / 56 bytes in the old listing are outside the selected function bodies and remain an orphan-instruction review item.

For tracking only, adding the 29,340 disjoint, cross-decoded code bytes to the fresh import's 88,785 classified bytes gives a **provisional extended accounting of 118,125 / 213,624 bytes (55.30%)** and 95,499 bytes still unexplained. This is separate from the reproducible 41.56% fresh Ghidra metric and from the older project's 56.70–57.01% listing totals. The extra code bytes have strong static instruction evidence, but execution, reachability, loaded base and device-specific relevance remain open.

Reproduce the export and overlays using the saved historical project and its original fresh listing:

```sh
historical_fresh=/path/to/historical/fresh-export
historical_review="$(mktemp -d "$PWD/analysis/generated/historical-review.XXXXXXXX")"
JAVA_HOME=/path/to/jdk OPENGENIE_OUTPUT_DIR="$historical_review" \
  analyzeHeadless analysis/local OpenGenieFinal \
  -process Genie_v2.8.4.bin -readOnly -scriptPath scripts/ghidra -postScript AuditCoverage.java
python3 scripts/analyze_ghidra_delta.py "$historical_fresh" "$historical_review" \
  --output "$historical_review/ghidra_delta_reachability.json"
python3 scripts/compare_unclassified_overlays.py \
  "$historical_fresh/ghidra_unclassified_ranges.csv" "$historical_review" \
  --output "$historical_review/ghidra_unclassified_overlay.csv"
python3 scripts/crosscheck_thumb_objdump.py Genie_v2.8.4.bin "$historical_review" \
  --base 0x08020000 --fresh-gaps "$historical_fresh/ghidra_unclassified_ranges.csv" \
  --output "$historical_review/thumb_objdump_gap_crosscheck.json" --summary-only
python3 scripts/analyze_fill_runs.py Genie_v2.8.4.bin \
  --offset 0x2b61e --length 35810 --base 0x08020000 \
  --output "$historical_review/large_gap_fill_runs.json"
```

## Required workflow for each range

1. Verify file offset/address translation against the image hash and assumed base.
2. Check incoming/outgoing references, nearby control flow, literal pools, function boundaries and ARM/Thumb context in Ghidra.
3. Compare aligned and unaligned data interpretations, strings, repeated structures, address tables, and known graphics/font formats. Heuristic similarity is not confirmation.
4. Where code is plausible, disassemble from evidence-supported entry points and validate branch targets, stack behavior and callers. Do not create a function solely to increase coverage.
5. Record a final category (code, structured data, strings, assets, padding/reserved, or unresolved) with the evidence and confidence. Keep unresolved ranges visible in the queue.
6. Cross-check prior-listing overlays against an independent Thumb decoder, then review references, function boundaries and remaining prior-only definitions/raw gaps. Keep the 23 instructions outside selected bodies separately queued.

Coverage is complete only when every byte is accounted for by a supported category or explicitly bounded unresolved item; the current report does not meet that standard. Never count Ghidra's executable block flag or a raw scan hit as byte-level proof.
## LN-04 candidate interval review (reference run 2026-12-11)

The ten largest intervals in `analysis/generated/reference-2026-12-11/ghidra_unclassified_ranges.csv` were ranked by byte length. Addresses use the supported static image mapping `0x08008000`; file offset is `address - 0x08008000`. The reference input hash and run details are recorded in [analysis status](analysis_status.md#reference-run-at-0x08008000-2026-12-11). Byte strings below are raw image observations, not semantic classifications. The Xref column reports direct references visible in `ghidra_references.csv`; a lack of a direct Xref is not proof that no indirect entry exists.

| Start | End (inclusive) | Bytes | File offset | Raw bytes | Direct Xref / note |
| --- | --- | ---: | ---: | --- | --- |
| `0x08033730` | `0x08033743` | 20 | `0x2b730` | `f8 b5 00 bf f8 bc 08 bc 9e 46 70 47 d8 5b fd 7f 01 00 00 00` | No direct ref in exported Xrefs. Thumb-looking push/nop/pop/mov/bx sequence followed by literal-looking bytes; candidate only. |
| `0x08031aee` | `0x08031af7` | 10 | `0x29aee` | ten `00` bytes | No direct ref; zero-filled gap candidate. |
| `0x08031bde` | `0x08031be7` | 10 | `0x29bde` | ten `00` bytes | No direct ref; zero-filled gap candidate. |
| `0x08031cfa` | `0x08031d03` | 10 | `0x29cfa` | ten `00` bytes | No direct ref; zero-filled gap candidate. |
| `0x08031da2` | `0x08031dab` | 10 | `0x29da2` | ten `00` bytes | No direct ref; zero-filled gap candidate. |
| `0x08031dfe` | `0x08031e07` | 10 | `0x29dfe` | ten `00` bytes | No direct ref; zero-filled gap candidate. |
| `0x0803214a` | `0x08032153` | 10 | `0x2a14a` | ten `00` bytes | No direct ref; zero-filled gap candidate. |
| `0x080325ca` | `0x080325d3` | 10 | `0x2a5ca` | ten `00` bytes | No direct ref; zero-filled gap candidate. |
| `0x080328c6` | `0x080328cf` | 10 | `0x2a8c6` | ten `00` bytes | No direct ref; zero-filled gap candidate. |
| `0x08031fb3` | `0x08031fbb` | 9 | `0x29fb3` | nine `00` bytes | No direct ref; zero-filled gap candidate. |

The largest interval is the only one with a nonzero instruction-like pattern. No direct reference to its start or interior was found in the exported reference table. Its possible function entry is therefore not established; pass `0x08033730–0x08033743` to **LM-04** to check pointer/table roots (including the known `0x08033744` run). The nine remaining intervals are zero-filled and have no direct Xrefs in the export; keep them unclassified absent an indirect root or external evidence. This review is a top-ten size triage, not a claim that every short Ghidra listing gap has been examined.
