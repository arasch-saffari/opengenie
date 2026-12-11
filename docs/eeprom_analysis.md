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

## Open work

- Resolve the read routine's error exits and caller return-value handling.
- Identify and inspect all callers of `FUN_0802b8c0`, especially whether any can execute during motor stepping or from interrupt context.
- Reconstruct the 76-byte block at `0x0180` from field reads/writes and cross-check its stride/alignment without assigning physical pin roles prematurely.
- Correlate logical offsets and the apparent 32-byte transfer page with a read-only dump and identified memory part.
