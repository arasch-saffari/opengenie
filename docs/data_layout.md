# Verified static data layout

## Reset-time copy map

The reset handler at file offset `0x19b54` has a concrete byte-copy loop. Its literal pool supplies:

| Value | Meaning | Evidence |
|---:|---|---|
| `0x08033828` | Flash source start | Literal at file offset `0x19b8c`; used as the source base in the copy loop |
| `0x20000000` | RAM destination start | Literal at `0x19b90` |
| `0x20008a50` | Initialized-data end, exclusive | Literal at `0x19b94`; loop copies words until destination reaches this bound |
| `0x20008a50` | BSS start | Literal at `0x19b98` |
| `0x2000b168` | BSS end, exclusive | Literal at `0x19b9c`; the next loop writes zero words through this bound |
| `0x20020000` | Value loaded into MSP before application initialization | Literal at `0x19ba0` |

The copy length is `0x8a50` (35,408 bytes). At the statically best-supported base `0x08008000`, source `0x08033828` maps to file offset `0x2b828`; adding the copy length ends at file offset `0x34278`, exactly the image EOF. This proves that file offsets `0x2b828..0x34277` form the reset-time initialized RAM image. It explains the large low-entropy gap as initialized data bytes, but does not identify every contained object's semantic purpose or prove the physical updater destination.

`ClassifyDataInitializer.java` validates the five reset literal values, checks the computed source ends exactly at the loaded image end, and classifies only Ghidra-unlisted bytes in this span as generic byte data. It preserves any already defined instructions/data. Do not treat that generic byte typing as a complete field-level description.

## Confirmed table structures

### Thumb switch table

The instruction at loaded address `0x0802d084` is `TBH [pc,r1]`; the preceding code bounds `r1` to `0x00..0x58`. The 89 unsigned halfword entries therefore occupy `0x0802d088..0x0802d139` (178 bytes), with each target computed as the table base plus twice the entry. All 89 values resolve in-image to 26 unique addresses; all 26 are instruction starts in the prior base-`0x08008000` export. `ClassifyTbhDispatchTable.java` checks the decoded `TBH`, entry bounds and in-image targets before defining an 89-element halfword array. Case-level semantics are not yet documented.

### Fault-handler literal pool

The 120-byte range `0x08021c80..0x08021cf7` is a 30-word literal pool used by the preceding fault handler. Its control-flow boundaries are checked: the handler reaches a self-loop at `0x08021c7e`, and the next handler begins with a `push` at `0x08021cf8`. Each of the 30 aligned words has a code data-read reference from before the pool. `ClassifyFaultLiteralPool.java` validates those bounds and references before typing the range as `DWORD[30]`. This resolves that 120-byte coverage gap; the individual literal meanings still need interpretation.

### Calendar conversion tables

The time-conversion routines use a set of bounded 32-bit lookup tables. A literal at `0x0802b618` points to 12 month lengths at `0x08033314..0x08033343` (`31,28,31,30,...,31`), and the code at `0x0802b45c` indexes that table while normalizing calendar fields. A contiguous 36-word block at `0x08033344..0x080333d3` contains 12 common-year day offsets (`0,31,59,...,334`), 12 common-year month lengths, and 12 leap-year month lengths (`31,29,31,30,...,31`). Code references from the calendar routines reach the offset and month-length arrays; `0x0802b61c` uses the day-offset table when converting fields. `ClassifyCalendarTables.java` checks all 48 words and required references before classifying the two ranges. The table roles are strongly supported by exact value patterns and indexed access; the duplicated common-year month-length layout at `0x08033374` is preserved pending full source-level equivalence analysis.

### Decimal conversion powers

The numeric formatter at `0x0802e320` loads a table pointer from the literal at file offset `0x2663c`, which contains `0x08033520`. Its index is bounded at 22 in one path, and the 25 consecutive binary64 values at `0x08033520..0x080335e7` equal `10^0..10^24`. References from the formatter reach the table base, and indexed `LDRD` operations access its pairs. `ClassifyLocaleAndPow10.java` validates every IEEE-754 value before defining the 25-element array. The five adjacent doubles at `0x080334f8..0x0803351f` equal `10^16`, `10^32`, `10^64`, `10^128`, and `10^256`; literals at `0x0802e62c`, `0x0802e630`, and `0x0802e640` point to the special-value strings and extended table, and formatter `LDRD` operations read the table. `ClassifyNewlibNumericData.java` validates both the 5-element extended table and the `NaN\0` string at `0x08033493`. The 97 zero bytes from `0x08033497..0x080334f7` are recorded separately with their purpose left unknown. The first 12 bytes at `0x080335e8..0x080335f3` are now validated as a three-entry DWORD table `{5,25,125}`. The numeric helper at `0x0802fd00` masks its selector and indexes only entries 0..2; the pointer literal and indexed load are verified. A separate format-string helper table at `0x080335f4` is documented below; adjacent locale strings begin at `0x08033616`.

### Referenced blank setting label

The bytes `0x080325c0..0x080325c9` are nine ASCII spaces followed by NUL. The settings routines `FUN_0801b0c8` and `FUN_0801bab8` contain parameter references to the string start and its final space, respectively. It follows the referenced `Save as\0` string and precedes ten zero-valued unresolved bytes and the next pointer at `0x080325d4`. `ClassifyReferencedBlankLabel.java` validates both references, all string bytes, the preceding string and the next pointer boundary; only the 10-byte blank label is typed. Its UI purpose remains unknown.

### Format-string helper halfword table

The literal at file offset `0x28e4c` points to `0x080335f4`. The parser/formatter helper `FUN_08030738` performs signed indexed halfword loads from this base at `0x08030dce` and `0x08030dda`. Its direct `r9` initializers are `0`, `8`, `10`, and `16`; values returned by the 17-entry table `{10,1,2,...,16}` stay within `0..16`, bounding subsequent indexed reads to `0x080335f4..0x08033615`. `ClassifyFormatModifierTable.java` checks the pointer, both load opcodes, the register initializers, all 17 halfwords, and the next-byte boundary before defining `SHORT[17]`. The table participates in format-string handling; exact modifier semantics remain to be mapped. Immediately after it, `C\0` is typed as an ASCII locale-name candidate because it precedes the separately defined `POSIX\0`; no direct use reference to `C` is established.

### Unrooted Thumb alternate-entry candidate

The former residual bytes `0x08008500..0x08008515` are now decoded as eight coherent Thumb instructions (22 bytes), and all instruction starts and bytes match GNU objdump. They test a 64-bit input for zero, save registers, conditionally negate a signed 64-bit value, and converge at `0x08008516`, inside the discontiguous body of `FUN_080084f0`. The neighboring `0x080084fe` branch also targets `0x08008516`, establishing a shared-tail layout. There is no direct call/data reference or aligned raw pointer to `0x08008500`/`0x08008501`. The bytes are classified as instructions, while the independent-entry/function boundary and runtime reachability remain unresolved.

### Shared-entry numeric-helper preamble

The former 18-byte gap at `0x080090a6..0x080090b7` is now decoded as Thumb instructions. Two aligned stubs at `0x080090a8` and `0x080090b0` load `r12` with `-1` and `+1`, then branch to the shared helper body at `0x080090bc`; NOPs align the entries. The entry at `0x080090b8` falls through to that body and is the known referenced function. The exact bytes and seven instruction boundaries match GNU objdump. The two earlier entries have no known incoming code/data references, so they are classified as instructions without asserting independent function roots. `ClassifyOrphanSharedEntryPreamble.java` checks the byte pattern, bounds and function-tail anchor.

### Shared-entry numeric-helper preamble at `0x08008980`

The former 16-byte gap at `0x08008980..0x0800898f` contains two aligned stubs that set `r12` to `-1` and `+1`, then branch to the common helper body at `0x08008994`. The bytes decode exactly under GNU objdump; six instruction boundaries are now classified. No direct reference or aligned raw pointer targets either entry. The entries are treated as code blocks sharing an existing function body; standalone roots remain unknown.

### Referenced format and UI literals

`ClassifyReferencedLiteralBatch.java` checks exact caller references and bytes for `Stop\0` at `0x080320d4`, `%02d\0` at `0x08032fe8`, `Go!\0` at `0x080326bc`, `%ds\0` at `0x08031c48`, `%d \0` at `0x08033210`, `%d'\0` at `0x08031e50`, and the composite `%d' %d''\0` at `0x08031e54`. The latter also has a separately referenced interior substring at `0x08031e58`. Adjacent zero bytes are excluded because their record boundaries are not established.

### Numeric formatting descriptor

Four DWORDs at `0x0802d430..0x0802d43f` are loaded directly by the formatter at `0x0802d1a6`, `0x0802d308`, `0x0802d318`, `0x0802d33c`, and `0x0802d33e`. They contain a pointer to `0123456789ABCDEF`, the binary64 maximum-finite high word `0x7fefffff`, and pointers to the validated `INF` and `inf` strings. `ClassifyNumericFormatDescriptor.java` checks every field and all five code reads before typing the four-word block.

### Newlib floating-point special-value strings

The full former 18-byte gap at `0x080333d8..0x080333e9` is now typed as a line-feed byte, a NUL separator, and four NUL-terminated special-value strings: `INF`, `inf`, `NAN`, and `nan`. Literal words at `0x0802ba0c`, `0x0802bf80`, `0x0802caa4`, `0x0802caa8`, `0x0802df88`, and `0x0802df8c` point into this block; the `INF` interior substring reference at `0x080333da` is preserved. `ClassifyNewlibSpecialStrings.java` checks all six pointer values and exact bytes before typing the block. The pointer/references and fixed boundaries establish the strings; they do not by themselves prove every formatting path executes on Genie v1.

### Referenced `Test` UI label

The five bytes at `0x080329b0` are the NUL-terminated label `Test\0`. References from `FUN_0801d4dc` and `FUN_0801ed60` pass this address as a parameter. `ClassifyReferencedTestLabel.java` verifies both references and the exact bytes before typing only the string. The two leading zeros at `0x080329ae..0x080329af` and eleven trailing zeros through `0x080329bf` remain unclassified because the surrounding record/alignment boundaries are not established.

### Object setup function-pointer values

Two consecutive words at `0x08033028..0x0803302f` contain odd Thumb pointers `0x08026375` and `0x080265a5`, resolving to function entries `0x08026374` and `0x080265a4`. Object setup routines `0x0802641c` and `0x08026434` load the address of the first word and store that base into objects; the exact targets and incoming references are checked by `ClassifyObjectFunctionPointers.java` before defining the two DWORDs. This supports a function-pointer-table candidate, but does not establish a complete vtable extent or the meaning of either slot. The surrounding zero words remain unclassified.

### Referenced `fmod` label

`FUN_0802ab08` has code-derived references to `0x080332f8`, whose bytes are exactly `fmod\0`. `ClassifyReferencedFmodString.java` confirms the incoming reference and all five bytes before defining the string. The following zero bytes and `0x80000000` are outside the string and remain unexplained; the string's role in the caller is not yet resolved.

### Bounded 16-entry byte lookup

The literal at file offset `0x0b398` contains `0x08031984` and is loaded by the lookup routine at `0x08013350`. The routine forms an index, zero-extends it, compares it against `0x0f`, and only on the in-range path reads `LDRB [base,index]` at `0x0801338c`; otherwise it returns zero. This bounds the lookup to the 16 bytes `0x08031984..0x08031993`, whose exact values are `05 04 04 02 04 03 02 00 04 02 03 00 02 00 00 01`. `ClassifyNibbleLookup.java` checks the pointer, comparison/load opcodes and every table byte before defining `BYTE[16]`. The remaining eight zero bytes through `0x0803199b` are left unclassified by this finding; the table's semantic meaning is unresolved.

### Camera interface option labels

The 31-byte gap at `0x080327bd..0x080327db` contains the five NUL-terminated labels `LINK`, `USB`, `IR`, `LANC`, and `RED`, plus 10 adjacent zero bytes in four bounded runs. The settings routine at `0x0801bf30` has code-derived parameter references to each string start (`0x080327c0`, `0x080327c8`, `0x080327cc`, `0x080327d0`, `0x080327d8`). The same routine passes `Camera interface` and `Camera model` nearby; the option grouping is therefore supported by call context, though the hardware semantics of each label are not resolved. `ClassifyCameraInterfaceStrings.java` checks every string/zero byte and requires an incoming reference from that routine before defining the 31 bytes. Zero-byte purpose remains unspecified.

### Numeric helper multipliers

The literal word at file offset `0x27d98` points to `0x080335e8`, which `FUN_0802fd00` loads as a base. The helper masks its selector to `0..3`, takes the nonzero branch for indices `1..3`, subtracts one, then performs a word-indexed load at `0x0802fd16`; the resulting table index is therefore bounded to `0..2`. The three words at `0x080335e8..0x080335f3` are exactly `5, 25, 125`. `ClassifyDecimalMultipliers.java` validates the pointer and all three values before defining `DWORD[3]`; the selector bounds and indexed access are verified from the disassembly. The following DWORD `10` and halfword sequence `1..16` are adjacent but excluded from this table; their roles are unresolved.

### Parser identifiers and callback pointers

The state/config parser has code references to the identifiers `NUM5\0` at `0x08033280` and `NUM6\0` at `0x08033288`. Adjacent metadata contains two pairs of odd Thumb pointers at `0x08033298..0x0803329f` (`0x0802987d`, `0x08029759`) and `0x080332a8..0x080332af` (`0x080299e1`, `0x080299dd`). The even addresses resolve to two existing function entries and two four-byte null-return stubs at `0x08029758` and `0x080299dc`; both stubs contain `movs r0,#0; bx lr` and match GNU objdump exactly (four starts / eight bytes total). `ClassifyIdentifierDispatchData.java` validates the names, zero fields, pointer values and code entries before classifying the bounded metadata and seeding the two stubs. The dispatch roles and several adjacent zero fields remain unknown.

### Callback iterator code candidate

The former gap at `0x0802f6d2..0x0802f713` separates into a 16-bit NOP at `0x0802f6d2`, a 32-bit literal `0x7ffffc00` at `0x0802f6d4` read by preceding code, and a 60-byte Thumb body beginning at `0x0802f6d8`. The body starts with a register-save prologue, has a coherent loop and callback invocation, and ends before the next function prologue at `0x0802f714`. Its 26 instruction starts / 60 bytes match GNU objdump exactly. It is named `CallbackIterator_0802f6d8` as a candidate; an incoming function-pointer reference or runtime reachability from reset is not yet established. `SeedCallbackIteratorCandidate.java` validates the literal, NOP, prologues and boundary before adding the function.

### Firmware build strings

The bounded 40-byte area at `0x08032a80..0x08032aa3` contains eight zero bytes of unresolved purpose followed by the strings `v2.8.4`, `13:18:01`, and `Mar 27 2019`, each NUL-terminated with zero separators. `ClassifyBuildMetadataStrings.java` verifies every byte before defining the strings and adjacent zero fields. These are build metadata; they do not prove which hardware revision contains the image.

### Initialized callback roots

Two initialized RAM-image words at file offsets `0x341ec` and `0x341f0` hold odd Thumb pointers `0x08031859` and `0x080312b1`. Their target bodies begin at `0x08031858` and `0x080312b0`, respectively. The former is 26 bytes / 12 instruction starts and the latter 36 bytes / 17 starts; both match GNU objdump exactly. Each body is bounded by return/control-flow instructions. `SeedInitializedCallbackCandidate.java` and `SeedSecondInitializedCallback.java` validate the initializer pointers and body extents before seeding them. The 97-byte zero run after `NaN\0` remains semantically unexplained.

### Locale strings and character classes

Two pointers in the initialized RAM image at file offsets `0x341f8` and `0x341fc` resolve to `0x08033620` and `0x0803361e`. The latter begins `".\0"`; the former points two bytes later to a 257-byte table (`0x08033620..0x08033720`) whose byte pattern is consistent with a libc character-class table. The next three bytes through `0x08033723` are zero, followed by code at `0x08033724`. `ClassifyLocaleAndPow10.java` validates these pointer values, string and alignment bytes. The table is a **Newlib-compatible candidate**; its individual flag values have not been exhaustively mapped.

The `file` utility reports a TTComp archive for this binary because its generic magic rule matches the initial bytes `00 04` and a nonzero quadword at offset `0x54` (which is part of the vector table). This is a false positive for a raw firmware image with a coherent Cortex-M vector table and startup code; no archive container is established by that signature.

## Current whole-image byte accounting

The reproducible clean command is:

```sh
JAVA_HOME=/path/to/jdk scripts/run_ghidra.sh /path/to/Genie_v2.8.4.bin 0x08008000 OpenGenieBase08000
```

The current 2026-12-11 clean-runner export (`OpenGenieV1Base08000Evidence62`) reports 938 functions, 59,521 instructions spanning 156,754 bytes, 54,669 bytes of defined data, and 211,423/213,624 bytes classified (98.97%). The 2,201 unclassified bytes remain across 868 ranges. These percentages record listing/byte categorization, not complete semantic understanding. The immutable input hash is `44633beddd4052cc2c8371424a485c3014df77911cc5300c1c98204e170db11d`.

The current ignored review artifacts are under `analysis/generated/base_08008000_final62/`. The validated 120-byte literal pool at `0x08021c80` is now classified. The `NaN` string and 97-byte zero run at `0x08033493` are separately classified; the zero run remains semantically unexplained. The former calendar-table gaps and callback-iterator candidate at `0x0802f6d8` are now represented. The largest remaining residual is 20 bytes at `0x08033730`, followed by all-zero 10-byte ranges at `0x08031aee`, `0x08031bde`, `0x08031cfa`, `0x08031da2`, and `0x08031dfe`. The former zero prefixes at `0x08031f30`, `0x08031f70`, `0x080320dc`, `0x0803253c`, and `0x080329b8` are typed as probable constructor-rooted vtables; three leading bytes before each prefix remain unresolved. The former gap at `0x08013302` is now resolved as a function-end NOP and three directly referenced literal words, including the still-unexplained value `0x60010000`. The 22-byte orphan sign-adjustment block at `0x08008500` is now instruction-classified, but its runtime root remains unknown. The former 19-byte range at `0x080332fd` is now resolved as three alignment zeros and a bounded pair of binary64 signed-zero constants (`+0.0`, `-0.0`) used by the formatter. Ten zero bytes remain after the newly typed blank setting label at `0x080325c0`. The 24-byte gap at `0x08031984` is reduced to an eight-byte unresolved zero run after classifying the referenced table. The two object function-pointer values at `0x08033028..0x0803302f` and `fmod` label at `0x080332f8` are typed; adjacent fields remain open. The 12-byte multiplier table at `0x080335e8` is classified, while adjacent values remain open. The Evidence62 overlay against the Evidence61 base-`0x08008000` export finds no prior instruction starts in the residual gaps; the historical Evidence6 overlay had 80 bytes / 35 starts outside selected bodies, which were candidates rather than proven code. Continue the range-by-range review in [coverage triage](coverage_triage.md) and [open gaps](open_gaps.md). The former `0x0800c29e..0x0800c2a7` range is now partly represented as a six-byte unrooted NOP/BX LR/NOP code candidate; four zero bytes remain unknown. The former pool at `0x0802dd3e..0x0802dd47` is now typed as NOP alignment plus two DWORDs, with four exact LDR readers; the target bytes are read-only image content but their exact semantics remain open. The `Edit`, `Save`, `Help`, `Sony`, and `PASS` strings, the `GMT\0` timezone token, and a slash format delimiter were validated from exact caller references. Fourteen strings in the vector-fault report at `0x08032b58..0x08032c3b` are now bounded by exact literal-pool targets, fourteen LDR/call paths and their NUL terminators; 22 zero alignment/separator bytes were also verified. Ghidra had decoded many of these strings as Thumb instructions. The remaining zero fields elsewhere stay unresolved.

### Unrooted Thumb-pointer run adjacent to the duplicate stub

The aligned words at `0x08033744..0x08033827` form a contiguous run of 57 odd in-image Thumb pointers. Every target matches an instruction start in the Evidence62 Ghidra export; 42 are already function entries. Two zero DWORDs at `0x08033828..0x0803382f` terminate the run, followed by a different byte/table pattern. `scripts/audit_thumb_pointer_run.py` reproduces the extent and target checks in `analysis/generated/base_08008000_final62/pointer_run_08033744.json`. No code/data reference or raw pointer to the run start was found. This supports a pointer-array candidate but does not establish a vtable, constructor list, registry role, or runtime use. The two words at `0x0803373c..0x08033743` immediately before it remain unknown and are not included in the run.

### Unreferenced duplicate return stub candidate

The residual at `0x08033730..0x0803373b` decodes under forced Thumb mode to the exact same 12 bytes as the preceding sequence at `0x08033724..0x0803372f`: push `{r3-r7,lr}`, NOP, restore the saved registers and LR through `r3`, then return via `bx lr`. The earlier copy has two literal data references from code at `0x08008194` and `0x080081b4`; the second copy has no references in the current Evidence62 reference export, and a raw aligned-word scan found no pointer equal to either `0x08033730` or Thumb address `0x08033731`. Treat the second sequence as an **unresolved code-shaped duplicate**, not executable code: the repeated bytes and valid decoding alone do not establish an entry point or runtime reachability. At `0x0803373c..0x08033743`, bytes are `d8 5b fd 7f 01 00 00 00`; the following `0x08033744` value begins a pointer-like table. The purpose and boundaries of these neighboring words remain unresolved.


### Crosschecked renderer literal pool

The former gap at `0x08013302..0x0801330f` consists of a two-byte NOP at the function boundary, followed by three DWORD literals at `0x08013304..0x0801330f`. Five LDR instructions in `Crosschecked_80131e4` read the words: `0x200097d0` twice, `0x200097dc` twice, and `0x60010000` once. The first two are SRAM addresses; the last value's specific role is still unknown. `ClassifyCrosscheckedLiteralPool.java` verifies the raw values and every read before typing the pool.


### Battery object vtable

The 16-byte block at `0x08031a3c..0x08031a4b` contains two zero DWORDs followed by Thumb pointers `0x0801454d` and `0x08014551`. Code at `0x0801455c..0x0801455f` loads the address `0x08031a44` and stores it into an object, supporting `0x08031a44` as a C++ vtable address point. The first target at `0x0801454c` is `bx lr`; it is now a one-instruction function seeded from this table. The second target is the recognized function at `0x08014550`. The two zero words plausibly match the common Itanium C++ ABI offset-to-top/typeinfo prefix, but that interpretation is ABI inference. `ClassifyBatteryVtable.java` checks all four words, the initializer reference, and target functions before typing the table. GNU objdump independently matches the first target instruction.


### Callback-iterator wrapper and E-T label

The 12 bytes at `0x0802f064..0x0802f06f` decode as `ldr r1,[pc,#4]`, a 32-bit tail branch to `0x0802f6d8`, an alignment NOP, and a literal word `0x08030fe9`. The literal points to a decoded function at `0x08030fe8`. Three callers of `0x0802f070` are nearby, but none reference this wrapper; do not treat them as proof that the wrapper executes. `ClassifyCallbackIteratorThunk.java` verifies the instruction boundary, literal reference, target functions and branch destination. Separately, `E-T\0` at `0x08033274..0x08033277` is loaded as a UI label by code at `0x0802984c`; `ClassifyReferencedEtLabel.java` validates its bytes and caller. The eight preceding zero bytes remain unclassified.


### Camera-mode labels

`On\0` at `0x08031b58` is loaded from three call sites (`0x0801551c`, `0x0801699a`, `0x0801c1b6`); `HDR\0` at `0x08031b5c` is loaded from `0x080155b6`. The exact bytes and all four caller references are checked by `ClassifyReferencedCameraModeLabels.java`. Three leading zero bytes and two separator bytes remain unclassified.

The `Mode\0` label at `0x08031cd0..0x08031cd4` is referenced by UI-builder instructions at `0x08015f9c` and `0x08016dfe`. Its bytes and both callers are verified by `ClassifyReferencedCameraModeLabels.java`; surrounding zero bytes stay unclassified.


### Battery UI version-like labels

The strings `0.4\0` and `2.5\0` at `0x08031d40` and `0x08031d44` are each passed by code at `0x0801681a` and `0x08016824` respectively. The byte values and exact references are checked by `ClassifyReferencedVersionLabels.java`. Their role as versions is plausible from their format but is not proven. The three zero bytes before the pair remain unresolved.


### Constructor-rooted settings vtables

The table at `0x08031f30..0x08031f53` has two zero prefix DWORDs and seven Thumb pointers at its address point `0x08031f38`; constructor code at `0x08017e18` loads that address and stores it in the object at `0x08017e26`. All seven method targets match instruction starts, although four do not currently have independent Ghidra function entries. A second table at `0x08031f70..0x08031f93` has the same two-zero prefix and seven Thumb method pointers; constructor code at `0x0802a4d8` stores address point `0x08031f78` at `0x0802a4e0`. All seven targets match instruction starts, four are not function entries, and one slot is repeated. Both tables are bounded by the next strings and are checked by `ClassifyMenuSettingsVtable.java` and `ClassifySettingsControllerVtable.java`. The two-zero ABI prefix interpretation is probable rather than proven. Three preceding zero bytes before each prefix remain unresolved.

Three more constructor-rooted probable C++ vtables were confirmed: `0x080320dc..0x080320ff` has its address point at `0x080320e4` referenced by a constructor store at `0x0802a29c`; `0x0803253c..0x0803255f` has address point `0x08032544` referenced by a constructor store at `0x0802a1aa`. Each has two zero prefix DWORDs and seven Thumb pointers, all landing on decoded instruction starts. The first is followed by the `Pause` label; the second is followed by zero bytes. The third table at `0x080329b8..0x080329db` has address point `0x080329c0`, which constructor code at `0x0802a1ee` loads and stores into an object at `0x0802a1f4`; it also has seven checked Thumb method pointers, followed by the `Panorama settings` label. `ClassifyAdditionalMenuVtables.java` verifies the raw values, constructor references and target starts. Three bytes before each zero prefix remain open; the ABI interpretation of the prefix remains inferred.


### Six-method object vtable at 0x08033054

The table at `0x08033054..0x08033073` begins with two zero DWORDs; its address point is `0x0803305c`. Three constructor-like code paths store that same address point into objects at `0x08026cea`, `0x08026ef6`, and `0x08027132`. Six consecutive odd pointers (`0x08026d15`, `0x0802692d`, `0x08026f29`, `0x08026931`, `0x08026ce1`, `0x08026eed`) each resolve to a decoded instruction start. This supports a shared C++-style object vtable; exact object role and ABI prefix remain inferences. `ClassifyPeripheralObjectVtable.java` verifies the raw fields, instruction targets, and all three stores. The three zero bytes before the prefix remain unresolved.

### Callback initializer literal pool at 0x0802f182

The ten-byte area at `0x0802f182..0x0802f18b` is an alignment NOP, then two DWORDs read at `0x0802f134` and `0x0802f136`. The first is `0x08033310`, an initialized-data address whose value is SRAM address `0x20008394`; the second is Thumb pointer `0x0802f065` to the candidate wrapper at `0x0802f064`. The code loads and uses these values in an initializer path, but the wrapper's runtime reachability is not established. `ClassifyCallbackInitLiteralPool.java` checks the raw values, nested global value, exact references and adjacent code boundaries.


### Unrooted sign-bit helper entry at 0x08008bec

The former ten-byte gap `0x08008bea..0x08008bf3` contains a two-byte NOP after the preceding helper return, a four-byte `EOR.W` that toggles bit 31 of `r0`, a two-byte unconditional branch to shared helper code at `0x08008bf8`, and a second alignment NOP before the separately referenced code entry at `0x08008bf4`. All four instruction starts match GNU objdump. There are direct callers to `0x08008bf4` and `0x08008bf8`, but none to `0x08008bec`; the entry at `0x08008bec` is therefore recorded as an unrooted code candidate rather than asserted runtime-reachable. `ClassifyOrphanSignBitEntry.java` verifies the instruction mnemonics, lengths, and branch flow.

### Evidence62 fault labels, literal pools, and null-return callbacks

The clean Evidence62 runner validates the four fault-label pointers at `0x08021d14`, `0x08021d24`, `0x08021d34`, and `0x08021d44`, their referenced strings, and the logger calls. Three intervening NOPs are classified as pool alignment; the nearby POP candidate remains unrooted. Eleven isolated DWORDs are classified only as LDR-referenced literal-pool entries, with seven preceding NOPs. Their exact values and reads are reproducibly checked by `ClassifyReferencedLiteralPoolBatch.java`; target semantics are intentionally left unresolved. Three `BX LR`/NOP stubs at `0x08018360`, `0x080185a8`, and `0x08029f58` have direct caller-rooted Thumb pointers and exact byte checks; the callback invocation contexts remain unknown.
