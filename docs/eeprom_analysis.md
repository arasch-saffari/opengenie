# External memory access observations

> **Addressing note:** The function labels below were recorded under historical base `0x08020000`; under the best-supported static mapping `0x08008000`, subtract `0x18000` from each legacy code address. The physical updater target remains unverified.

## Evidence scope

This is static analysis of `Genie_v2.8.4.bin`; legacy addresses below come from the historical base-`0x08020000` listing. The device part, bus target, capacity, write endurance, and physical board wiring have not been confirmed. Revalidate addresses against raw bytes for another firmware build.

## Read path

`FUN_08027888` initializes a 16-bit length to `0x4c` (76) and calls `FUN_0802b708` with logical offset `0x180`. The read routine executes `CPSID i` at `0x0802b712`; it unmasks interrupts at the successful data-read exit (`0x0802b87a`), but its shared timeout exit (`0x0802b85a`) returns status `1` without an interrupt-enable instruction. Thus the same masked-interrupt fault candidate exists in the read path. Caller handling of that status must be reviewed.

## Write path and interrupt-mask fault candidate

`FUN_0802b8c0` is the shared write routine. Its instruction-level flow is:

| Address | Observed operation | Interpretation |
|---|---|---|
| `0x0802b8cc` | `CPSID i` | Masks configurable interrupts on entry. |
| `0x0802b8d2` | Loads requested length through the third argument. |
| `0x0802b8da` | Extracts page count using a shift by 5. |
| Throughout routine | Starts transfers via `FUN_0802b4f0`; advances source and logical address by `0x20` for full pages. | Writes are split on 32-byte boundaries, including partial first/last chunks. |
| `0x0802b96e` | Calls `FUN_0802b634`, then `CPSIE i` at `0x0802b972`, returns zero. | Normal success exit unmasks configurable interrupts. |
| `0x0802bad4` | Sets return value to `0xff` and returns. | Timeout exit bypasses `CPSIE i`. Multiple polling-loop timeout branches target this shared exit. |

This creates a static fault candidate: after a read or write polling timeout, configurable interrupts may remain masked in the caller. The analysis does not prove that the timeout happens on the device, how long the masks last, or the resulting system impact. The timeout counter value (`0x14000`) is a loop bound, not a measured duration. The corrected Ghidra run includes the write routine in `ui_and_risks.c`, the caller inventory in `full_audit.c`, and raw instruction addresses in `ghidra_instructions.asm`. Earlier focused exports could lose callers when they rebased already-loaded addresses a second time.

The success path uses unconditional `CPSIE i` rather than restoring a saved prior mask state. In addition, the inspected wrapper returns after calling the write helper without testing its status. These details warrant caller-by-caller tracing; they do not prove that every storage caller ignores errors or runs with interrupts already masked.

For new firmware, use a critical-section guard that saves and restores the prior interrupt-mask state on every return path. Use bounded I2C waits, report failures, verify written data, and schedule storage away from motion-critical intervals. These design controls do not establish the original board's electrical or recovery behavior.

## Logical address observations

The 76-byte block at logical offset `0x0180` has both read and write paths in the stock image. Under static base `0x08008000`, the read wrapper at `0x0800f888` calls `0x08013708`. The write wrapper at `0x0800f8a4` prepares length `0x4c` and logical offset `0x0180`, then calls `0x080138c0` at `0x0800f8be` (file offset `0x78be`). The write wrapper is present in the new caller report and the call is visible in GNU Thumb disassembly. Runtime callers and the contents of the block remain open. Preserve the stock data before an operation that can write it.

The current caller inventory shows reads/writes at logical offsets `0x0000`, `0x0080`, `0x0100`, `0x0180`, and preset-like regions beginning at `0x0200`, `0x0580`, with apparent `0x80` strides. These are software address patterns only. They do not prove the physical memory's capacity, erase/page geometry, ownership, or whether every listed path is reachable on the target revision. Keep all physical writes disabled until a verified read-only dump and recovery process exist.

## Field inventory for logical block `0x0180`

The wrappers establish that `FUN_0800f888` reads 76 bytes from logical offset `0x0180` into its caller-provided destination, while `FUN_0800f8a4` writes 76 bytes from its source argument to the same offset (`0x0800f8be`, raw offset `0x78be`). The stock motion setup `FUN_0800ce28` reads into a stack buffer at `0x0800ce86`, then copies 76 bytes to `0x20008af0` at `0x0800ce92` (destination literal at file offset `0x509c`). For the branch reached with object byte `+0x948 == 1` and `+0x94a == 0`, unsigned `mode - 1 <= 2` selects the first group when object byte `+0x949` is 1–3. The second group covers the remaining values. The following are the currently traced field reads; offsets are byte offsets from the copied block. They are code-flow observations, not names for calibration quantities.

| Field offset | Width | Access site | Observed use |
|---:|---:|---|---|
| `+0x16` | 2 bytes | `FUN_0800ce28` in `motor_and_timers.c` | Mode 1–3: passed to `FUN_0800bfd4` for both ramp objects. |
| `+0x18` | 2 bytes | same | Mode 1–3: passed to `FUN_0800bfd8` for both ramp objects. |
| `+0x1a` | 2 bytes | same | Mode 1–3: passed to `FUN_0800bfdc` on acceleration object. |
| `+0x1c` | 2 bytes | same | Mode 1–3: passed to `FUN_0800bfdc` on deceleration object. |
| `+0x1e` | 2 bytes | same | Mode 1–3: passed to `FUN_0800bfe0` on acceleration object. |
| `+0x20` | 2 bytes | same | Mode 1–3: passed to `FUN_0800bfe0` on deceleration object. |
| `+0x32` | 2 bytes | same | Other modes: passed to `FUN_0800bfd4` for both ramp objects. |
| `+0x34` | 2 bytes | same | Other modes: passed to `FUN_0800bfd8` for both ramp objects. |
| `+0x36` | 2 bytes | same | Other modes: passed to `FUN_0800bfdc` for acceleration. |
| `+0x38` | 2 bytes | same | Other modes: passed to `FUN_0800bfdc` for deceleration. |
| `+0x3a` | 2 bytes | same | Other modes: passed to `FUN_0800bfe0` for acceleration. |
| `+0x3c` | 2 bytes | same | Other modes: passed to `FUN_0800bfe0` for deceleration. |

At `+0x94a == 1`, a second traced branch uses the following input offsets in setter order (`bfd4`, `bfd8`, `bfdc`, `bfe0`). Loads are unsigned halfwords, and these helpers store the values as 32-bit words at object offsets `+0x0c`, `+0x10`, `+0x14`, `+0x30`, respectively.

| Mode byte | Acceleration at object `+0x60` | Deceleration at object `+0x470` |
| --- | --- | --- |
| 1–3 | `0x24, 0x26, 0x24, 0x2c` | `0x24, 0x26, 0x2a, 0x2e` |
| Other | `0x40, 0x42, 0x40, 0x48` | `0x40, 0x42, 0x46, 0x4a` |

The first branch selects fields at `0x0800d26e–0x0800d2fa` and `0x0800d378–0x0800d390`. The second selects them at `0x0800d0fe–0x0800d19a` and `0x0800d392–0x0800d3ac`. See the [SOL-01 cross-check](analysis_status.md#sol-01-static-cross-check). This inventory is partial: the setup also passes the block to other consumers and copies a separate 0x400-byte region. The named wrapper proves whole-block write availability, not field-level write sites or persistence conditions. The generated Ghidra export does not identify a confirmed per-field writer for these offsets, and no EEPROM dump is available to compare values. Field semantics, signedness/ranges beyond the observed halfword loads, pin mapping and hardware calibration remain unknown. Evidence source: `analysis/generated/reference-2026-12-11/motor_and_timers.c`, `FUN_0800ce28`; wrapper pseudocode in `full_audit.c`; static base `0x08008000`.

## Open work

- Resolve the read routine's error exits and caller return-value handling.
- Identify and inspect all callers of `FUN_0802b8c0`, especially whether any can execute during motor stepping or from interrupt context.
- Reconstruct the 76-byte block at `0x0180` from field reads/writes and cross-check its stride/alignment without assigning physical pin roles prematurely.
- Correlate logical offsets and the apparent 32-byte transfer page with a read-only dump and identified memory part.
