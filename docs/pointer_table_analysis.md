# Firmware factory and descriptor table

## Updated descriptor interpretation at base `0x08008000`

The earlier sections below were written while comparing only bases `0x08000000` and `0x08020000`; they therefore incorrectly left the descriptor format/base unresolved. Re-evaluating the same immutable bytes at base `0x08008000` yields a stronger and more internally consistent result: all 22 descriptor targets map to vtable-like records; each of the 22 records starts with four odd Thumb pointers into the image, and its fourth pointer exactly equals the paired factory callback literal (22/22). The startup/reset mapping and Newlib lookup tables independently validate this same base. This supports interpreting these records as C++-style vtables, but their ABI/layout and runtime consumers still need confirmation. This is static mapping evidence; the updater's physical target remains unverified. See [address-base comparison](base_address_comparison.md).

## Code path and evidence

The instruction sequence at file offset `0x22034` is analyzed as `FUN_08042034` with base `0x08020000`, or `FUN_08022034` with base `0x08000000`. The bytes are the same in both imports. The function checks an index against `0x1b`, then dispatches through a Thumb `TBH [pc,r5]` table with 28 halfword slots. The raw table at file offset `0x22062` yields 27 unique destinations; indices 7 and 17 both route to `0x224e8`. Many case blocks call helpers with sizes `0x34` or `0x38`, load a pair of words from a literal pool, store the first word at object offset zero, then pass the object to a shared `BLX r3` call. This is object-factory behavior, but the helper contracts and object layout remain unverified.

Twenty-two of the 27 unique computed destinations load an even descriptor-like value and an odd callback-like value. The five other destinations follow separate direct-call/error paths or have no such pair in their literal reads. The paired values are:

| Case block file offset | Descriptor-like word | Callback-like word |
|---:|---:|---:|
| `0x2209a` | `0x08032778` | `0x0801bab9` |
| `0x2212a` | `0x08032098` | `0x080187a5` |
| `0x2214c` | `0x08032018` | `0x080183ed` |
| `0x2216e` | `0x08031dac` | `0x080167d9` |
| `0x22190` | `0x08032544` | `0x0801ac19` |
| `0x221b2` | `0x08032a64` | `0x0801ed61` |
| `0x221d6` | `0x080329c0` | `0x0801d4dd` |
| `0x221fa` | `0x08032568` | `0x0801adf9` |
| `0x2221c` | `0x0803259c` | `0x0801af2d` |
| `0x22260` | `0x080322d4` | `0x08019239` |
| `0x22282` | `0x080320e4` | `0x08018911` |
| `0x222a4` | `0x08031e08` | `0x08016dc5` |
| `0x222c6` | `0x08032468` | `0x08019909` |
| `0x222e8` | `0x080325d4` | `0x0801b0c9` |
| `0x2230a` | `0x08032154` | `0x08018b35` |
| `0x2232c` | `0x08031be8` | `0x08015119` |
| `0x223f2` | `0x08032a40` | `0x0801dd49` |
| `0x22414` | `0x08031fbc` | `0x08018251` |
| `0x22436` | `0x08031d04` | `0x08015d2d` |
| `0x2247c` | `0x080328d0` | `0x0801bf31` |
| `0x2249e` | `0x08031af8` | `0x08014eb1` |
| `0x224c0` | `0x08031f78` | `0x08017f39` |

The first word is stored in the allocated object; the second is loaded into `r3` and called with `BLX r3`. Under the `0x08000000` mapping, the odd callback values resolve to candidate Thumb function entries in the supplied image: `0x0801bab8`, `0x080187a4`, `0x080183ec`, and `0x080167d8`. The corresponding even descriptor-like values resolve to file offsets `0x32778`, `0x32098`, `0x32018`, and `0x31dac`, all in the large fresh-import gap. Ghidra's base-`0x08000000` export records `DATA` references to the descriptor targets and `PARAM` references to the callback addresses.

Under base `0x08000000`, all 22 descriptor-like targets fall inside the large raw data gap and none is a Ghidra instruction start. Seventeen aligned callback targets match a Ghidra function entry, but only 16 of the 22 callback addresses begin a decoded instruction. GNU objdump independently matched all 2,249 starts (6,188 bytes) in the 17 corresponding function bodies with no byte/address mismatches. Six callback targets remain unresolved as entries: `0x0801ac18`, `0x08019908`, `0x0801b0c8`, `0x08018b34`, `0x0801bf30` (inside a function body but not an instruction start), and `0x0801d4dc` (a Ghidra function body containing no decoded instruction). The references are strong evidence that the large byte range contains referenced non-code tables/objects under this mapping, but they do not prove that the callback semantics are correct or that this is the runtime base. A raw-window audit of the 22 descriptor targets confirms all 22 land inside the supplied image at base `0x08000000`; none is a Ghidra instruction start in the saved base-`0x08000000` imports. In the first four bytes at each target, five prefixes are all zero, ten are all `0xff`, and seven are mixed; across the 16-byte windows, zero bytes account for 36.9% and `0xff` for 48.0%. This pattern is consistent with the region being data-like or containing reserved/erased fields, but it does not identify a structure. The bytes are not yet understood as C++ vtables or any specific format.

Re-opening the existing base-`0x08000000` project yields 804 functions and 62.27% listing coverage, versus 635 functions / 50.39% in the saved clean import. Both exports have the same image hash. In the re-export, a `COMPUTED_CALL` at file offset `0x220bc` targets callback `0x0801bab8`, whose containing function `FUN_0801bab8` includes the VTOR write at file offset `0x1b228`. Thus this dispatch is a recorded static incoming edge to the VTOR-setting routine under base `0x08000000`; it strengthens reachability but does not prove execution on hardware. The dispatch function itself has 14 direct incoming call references in this export. One confirmed callback cycle is visible in the instructions: case 2 invokes callback `0x080183ec`, and that callback calls the dispatcher at `0x08018418` with case index 1. The dispatcher also has direct callers outside this cycle. A bounded reverse traversal reaches two functions with no incoming direct-call edge in the exported graph (`FUN_08006aa8` and `FUN_08012d34`); indirect calls, interrupt entries, and missing vector analysis mean these are not confirmed roots. The corresponding base-`0x08020000` export has no internal incoming edge to its `0x0803b20c` function because the paired callback address is outside the supplied image. Treat coverage totals as separate analysis states, as detailed in [address-base comparison](base_address_comparison.md).

## Conflict with the `0x08020000` model

The same callback literals are below `0x08020000`, so under that model they point outside the supplied application image into the hypothesized bootloader/resident-code area. This is possible if the bootloader exposes shared callbacks, but that code has not been dumped. Conversely, descriptor `0x08032098` maps to file offset `0x12098` under base `0x08020000`; those bytes begin `1a b0 70 bd` and are decoded as an isolated Thumb epilogue in the older Ghidra project. That is a poor match for a descriptor address. Under base `0x08000000`, the same pointer targets file offset `0x32098`, a zero-filled data area. The other descriptor targets also land in the large data-like gap under base `0x08000000`.

This pointer-pair pattern and its computed call edge to the VTOR-setting routine support the `0x08000000` interpretation more directly than the earlier raw pointer scan did. It still leaves the instruction that writes `SCB->VTOR = 0x08008000` unexplained: under a `0x08000000` mapping, file offset `0x8000` contains Thumb-like instructions (`f88d 47d8 f88d 47f5 …`), not an initial stack pointer and vector array. Under base `0x08020000`, that VTOR target is outside the supplied file and could belong to the factory bootloader. Neither model is resolved.

## Required follow-up

- Identify the consumer of the descriptor stored at object offset zero and determine whether it is a data-table pointer, a code pointer, or another type identifier.
- Trace all 28 `TBH` cases and the common indirect-call path; compare the even data targets and odd callback targets as pairs.
- Obtain the bootloader/API region or update-container load address to determine whether the `0x0801xxxx` callbacks are resident code or app-local functions.
- Verify the actual vector table at `0x08008000`; do not infer it from the write to VTOR alone.

The literal values and xrefs are in the ignored exports `analysis/generated/base_08000000/ghidra_references.csv` and `analysis/generated/audit_export_check/ghidra_references.csv`. Recreate the imports with the commands in [address-base comparison](base_address_comparison.md); `AuditCoverage.java` exports code, data and references without modifying the firmware image. Extract the case targets and literal values with:

```sh
python3 scripts/extract_switch_literal_targets.py Genie_v2.8.4.bin \
  analysis/generated/base_08000000_reexport --base 0x08000000 --dispatch 0x0802205e --table-count 28 \
  --output analysis/generated/switch_dispatch_base0.json
python3 scripts/extract_switch_literal_targets.py Genie_v2.8.4.bin \
  analysis/generated/audit_export_check --base 0x08020000 --dispatch 0x0804205e --table-count 28 \
  --output analysis/generated/switch_dispatch_base20000.json
```
