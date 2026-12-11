# Open Reverse-Engineering Gaps & Deep-Dive Checklist

This is a current list of known high-priority questions, not an exhaustive proof that every firmware path has been covered. New gaps can emerge from whole-image instruction/reference inventories and hardware correlation. Keep claims classified using [analysis method](analysis_method.md).

---

## 1. Critical Boot, Memory & Interrupt Gaps

1. **Candidate vector table and actual launch path**
   - The best-supported static mapping is now `0x08008000`: reset vector `0x08021b55` maps to startup code at file offset `0x19b54`; that code initializes `.data`/`.bss` and continues to application initialization. The later VTOR write targets `0x08008000`. A 97-word candidate table is classified, and 18 unique vector-root functions were seeded/resolved; the exact MCU IRQ assignment is not proven.
   - **Must resolve:** Confirm updater destination, active board revision, and real vector/boot launch behavior through read-only updater/bootloader evidence. Do not treat the static mapping as a verified physical flash map.
2. **Candidate initial stack value, SRAM size and large stack frame**
   - Word 0 is `0x20000400`; startup later loads MSP from `0x20020000`. Whether the initial vector MSP is intentional and the exact SRAM bounds remain unconfirmed; a very large local frame may reflect a prototype/boundary issue.
   - **Must resolve:** Identify the exact MCU/SRAM map, trace all MSP changes and reconcile the initial MSP with the later stack top and large-frame candidate.
3. **Factory bootloader and flash map**
   - Not present in `Genie_v2.8.4.bin`. Sector geometry and the boundary below the statically favored `0x08008000` mapping are hypotheses until the exact MCU and a read-only dump are available.

---

## 2. Missing Hardware Pinouts & Analog Channels

4. **Exact Button & Joystick Pin Mapping**
   - `PC0`–`PC3` (Input Pull-Up), `PC4` (Output Low), and `EXTI` lines `1`, `11`–`15` are known, plus Pin 15 (`0x8000`) in `0x0802c994`.
   - **Must resolve:** Exact mapping of `Up`, `Down`, `Left`, `Right`, `OK`, `Back`, and `Power` to physical GPIO pins and event IDs in `FUN_0804253c`.
5. **Power-Hold Latch, Charger Reset & Shutdown (`Turn Off` vs. `STOP` Mode)**
   - Firmware diagnostics include `"Charger Reset"` and `"perform a reboot..."`.
   - **Must resolve:** Whether a hardware power-hold GPIO latch exists, which pin triggers `Charger Reset`, how `Post Recording: Turn Off` powers down the board, and how `PD10` (`0x0802c784`) / `PWR_EnterSTOPMode` (`0x0802c76c`) interact.
6. **Position Feedback (4 Hall Sensors vs. Open-Loop) & Sensor Port (`LANC` / Analog)**
   - Firmware diagnostics explicitly include `"Hall sensor 1..4"` and `"Sensor 1/2 input %03.1fv"` + `"With LANC out"`.
   - **Must resolve:** Which exact GPIO/EXTI pins read the **4 Hall sensors** (linear/rotary position feedback), which `ADC1` channels (`PA1`/`PA3`/`PA5`) map to Sensor 1/2 vs. battery, and how `TIM14` (`0x40002000`) & `ADC2` (`0x40012100`) are used.
   - **Also resolve:** Pin assignments for the **Buzzer** and **Status LED** (`"LED test"`, `"Buzzer test"`).
7. **LCD Init Sequence, Backlight Control & Hardware Revisions**
   - `FUN_0802a900` checks a runtime flag (`0x200097e8`) to switch between ILI9341 (`0x2C`) and ILI9325/SSD1289 (`0x22`), proving multiple hardware revisions exist.
   - **Must resolve:** Full LCD init sequence (`0x0802a058`–`0x0802a8ff`) and which GPIO/TIM pin controls the LCD backlight.

---

## 3. Data Structures, Calibration & Protocol Gaps

8. **76-Byte EEPROM Hardware Struct (`0x0180`)**
   - **Must resolve:** Exact byte-offset mapping (`+0`, `+4`, `+6`, `+8`, `+10`, `+14`, `+0x16..0x20`, `+0x32..0x3c`) to `GPIOB` pins (`PB8`–`PB14`) and motor speed/ramp defaults so OpenGenie works across all board revisions.
9. **Mechanical Scaling & Calibration Constants**
   - **Must resolve:** Exact steps/ticks per millimeter (linear) and per degree (panning), plus how `Motor turned 180?` / `Motor turned 360?` calibration computes gear/rope ratios.
10. **Battery Voltage Curve & Charging Detection**
    - **Must resolve:** `ADC1_IN5` (`PA5`) voltage divider math, low-battery cutoff threshold, and charging-state detection.
11. **Shutter Focus/Trigger Timing & Sync/USB Protocols**
    - **Must resolve:** Exact `PA2`/`PA9` focus-before-shutter timing, `USART2` (9600 baud) & 2-wire bitbang (`0x0802c3f0`) protocol frames, and `USB_OTG_FS` (`0x50000000`) device/host role in the app.
12. **External-memory I2C timeout may leave configurable interrupts masked**
    - Confirmed static flow: read routine `0x0802b708` executes `CPSID i` at `0x0802b712`; normal success unmasks at `0x0802b87a`, but timeout returns at `0x0802b85a` without `CPSIE i`. Write routine `0x0802b8c0` executes `CPSID i` at `0x0802b8cc`; normal success unmasks at `0x0802b972`, but shared timeout exit `0x0802bad4` returns `0xff` without `CPSIE i`.
    - This is a firmware fault candidate: on a timeout, configurable interrupts may remain disabled after return. The success paths also use unconditional `CPSIE i` rather than restoring a saved prior mask. At least one inspected wrapper does not check the write return value. Confirm all caller/exception contexts and device behavior before assessing impact. OpenGenie must use bounded interrupt masking and restore the prior mask on every exit; avoid storage operations during time-critical motion. See [external memory analysis](eeprom_analysis.md).

---

## 4. Physics, Power, Memory & Operational Safety Gaps

13. **Stepper Holding Torque on Inclines (Idle Current vs. Disable)**
    - **Must resolve:** In `FUN_08025f60` / `FUN_08026b08`, does the original firmware keep the motor driver enabled with a reduced `DAC1` (`PA4`) holding current between move-shoot-move timelapse shots, or disable `PB10` completely? Disabling `PB10` on an inclined slider could let the camera carriage slide down under gravity.
14. **SRAM Map (`_sbrk` Heap / `.bss` / `.data` Boundaries)**
    - **Must resolve:** Total RAM usage and heap bounds used by `malloc` (`0x08042fe0`), to ensure OpenGenie's memory map fits cleanly within the STM32F2xx SRAM without stack/heap collisions.
15. **Long-Duration Timelapse Timing & LSE/RTC Drift**
    - **Must resolve:** Whether long timelapse intervals use `RTC` (`32.768 kHz` LSE) or `SysTick`/`TIMx` timers, especially when entering `PWR_EnterSTOPMode` (`0x0802c76c`).
16. **USB Flash Drive Bootloader Pre-Flight Check**
    - Current status: not tested on the physical unit. Do not treat updater entry as proof of recovery. Follow [recovery gate](recovery_gate.md) and do not flash custom firmware until stock restoration and failed-app recovery are demonstrated.
17. **Safe Boot State (Zero Uncommanded Motion)**
    - Custom firmware must always boot into `IDLE` with motor outputs disabled/zeroed and never auto-home or auto-resume a motion path on power-up without explicit user confirmation.

---

## 5. Thermal, Power-Fail, USB/VBUS, Display & Real-Time Checks

18. **Thermal Monitoring (`ADC1_IN16` Internal Temp vs. External NTC)**
    - The companion app has `error_getting_warm_message`. **Must resolve:** Whether `Genie_v2.8.4.bin` reads the STM32 internal temperature sensor or an external thermistor on `PA1`/`PA3` to throttle/stop on overheating.
19. **Stepper `DIR` Setup-Time & Backlash at Bounce Turnarounds**
    - **Must resolve:** Exact delay between toggling `GPIOB` direction (`DIR`) and the next `TIM1` step pulse, plus whether any backlash compensation is needed on direction reversal during Bounce loops.
20. **Brown-Out / Power-Fail Under Motor Load (`PVD` vs. `BOR`)**
    - **Must resolve:** Whether `PVD` (IRQ 1) or `ADC1` voltage monitoring handles sudden voltage sag when the motor starts under heavy camera load, so EEPROM writes or motion states don't corrupt on battery drop.
21. **`PA9` Conflict with `USB_OTG_FS` VBUS Sensing**
    - `PA9` is configured as a GPIO Output (`0x0802c314`, `0x0803af18`), whereas STM32F2 normally uses `PA9` for `OTG_FS_VBUS`. **Must resolve:** Confirm `USB_OTG_FS` runs with VBUS sensing disabled (`GCCFG_NOVBUSSENS`) and determine how USB host/device mode is used in the app.
22. **LCD Orientation (`MADCTL`), Font Assets & Touchscreen Check**
    - **Must resolve:** Exact `MADCTL` (`0x36`) orientation and init commands (`0x0802a058`–`0x0802a8ff`), layout of the proportional font table at `DAT_0802b078`, and confirm no touchscreen hardware exists.
23. **NVIC Priority Hierarchy (Zero Step-Jitter During LCD Redraws)**
    - Clearing or redrawing `320×240` RGB565 (`153.6 KB`) over FSMC takes significant CPU time. **Must resolve:** Exact NVIC priority levels in `FUN_08037a14` so `TIM1` / motion scheduling always preempts LCD rendering and UI polling.
24. **Toolchain & Linker-Script Safety Assertions**
    - Once the MCU, application flash region, vector format and SRAM map are confirmed, define linker assertions for the verified vector address, initial MSP and image bounds. Do not encode `0x08020000` or `0x20020000` as settled facts.


## 6. Whole-image coverage gaps

25. **Executable/data coverage and function boundaries** — Export all Ghidra instructions, defined data, references, memory blocks and functions; compare occupied bytes with the imported image. Account for unexplained executable ranges, overlapping code/data interpretations and failed decompilations.
26. **Indirect control flow and callback tables** — Find and resolve computed branches, function-pointer tables, interrupt dispatch, UI callbacks and state/event jump tables. A direct-call graph alone is not complete.
27. **All peripheral accesses, not only known SPL callers** — Inventory address-producing instructions, literal references and direct register accesses. Separate instruction-aware references from raw-word candidates, then trace init/use/IRQ/shutdown paths.
28. **Firmware identity and provenance** — Record SHA-256, file size, version/build strings, image base hypothesis, Ghidra version, loader settings and script command for every analysis run. Confirm the supplied image is the target hardware revision.
29. **Hardware revision correlation** — Record board/chip markings, EEPROM read-only dump hash, continuity observations and instrumented tests by device revision before mapping inferred roles to physical pins.

30. **Reproducibility and analysis-state variance** — The current clean runner at base `0x08008000` classifies 211,423/213,624 bytes (98.97%), leaving 2,201 bytes across 868 ranges. Earlier saved/reopened projects have different function/data totals because Ghidra analysis state varies; do not merge them. The 2026-12-11 current run is `OpenGenieV1Base08000Evidence62`; its image SHA matches the source. Reproduce with `scripts/run_ghidra.sh` and retain the generated `ghidra_summary.json` plus logs. See [analysis status](analysis_status.md) and [coverage triage](coverage_triage.md).

31. **Remaining unexplained bytes and semantics** — 2,201 bytes remain unclassified by the current clean runner. Evidence62 contains no exported reference targets inside those residual ranges, and the Evidence61 overlay contains no prior instruction starts/bytes there; neither check rules out indirect runtime use. The current triage inventory is 560 short gaps (1,120 bytes), 285 mostly-zero ranges (1,061 bytes), and 23 mixed-byte ranges (20 bytes). The 20-byte P2 interval at `0x08033730..0x08033743` remains unresolved: 12 bytes duplicate an earlier referenced return stub without a direct root, and the final eight bytes (`d8 5b fd 7f 01 00 00 00`) have no established meaning. The adjacent 57-entry odd Thumb-pointer run has targets at instruction starts but no reference to its base; its table role and runtime use remain unknown. The 22-byte orphan sign-adjustment block at `0x08008500` is now decoded as code and independently byte/boundary matched against GNU objdump; it still has no known incoming call or pointer root, so reachability and its standalone function boundary remain unresolved. The largest remaining range is 20 bytes at `0x08033730`, followed by all-zero 10-byte ranges at `0x08031aee`, `0x08031bde`, `0x08031cfa`, `0x08031da2`, and `0x08031dfe`. The former 12-byte gap at `0x0802f064` is decoded as an unrooted callback-iterator wrapper; its execution reachability remains unknown. The `E-T\0` string at `0x08033274` is caller-validated and typed, while eight preceding zero bytes remain unresolved. `On\0` and `HDR\0` camera-mode labels at `0x08031b58` and `0x08031b5c` are also caller-validated, as is `Mode\0` at `0x08031cd0`. The version-like `0.4\0` and `2.5\0` strings at `0x08031d40` and `0x08031d44` are caller-validated; their interpretation and three preceding zeros remain open. The former 16-byte gap at `0x08031a3c` is typed as a probable battery vtable, and its first method is now rooted by that table. Two additional seven-method settings vtables at `0x08031f30` and `0x08031f70` are constructor-rooted and verified against instruction starts; their three-byte preceding zero fragments remain unresolved. Three further constructor-rooted seven-method tables at `0x080320dc`, `0x0803253c`, and `0x080329b8` have the same two-zero prefix and instruction-target pointer structure; their three-byte preceding zero fragments also remain unresolved. A six-method table at `0x08033054` is rooted by three constructor stores and has six verified instruction-target pointers; the three preceding zero bytes remain unexplained. A separate ten-byte initializer literal pool at `0x0802f182` is typed from its NOP and two exact reads; the referenced wrapper target remains runtime-unverified. The former ten-byte gap at `0x08008bea..0x08008bf3` is now instruction-decoded as an unrooted sign-bit toggle/branch entry plus two alignment NOPs; GNU objdump agrees on all instruction boundaries. The former 18-byte preamble at `0x080090a6` is now decoded as seven instructions: two unrooted stubs set `r12` to `-1` or `+1` and branch to the referenced helper body at `0x080090bc`; their standalone roots remain unknown. The former 16-byte gap at `0x08008980` is likewise six Thumb instructions that set `r12` to `-1`/`+1` and branch into `0x08008994`; direct entry roots remain unknown. The five-byte `Test\0` label at `0x080329b0` is typed from two call-site references; adjacent zeros remain open. Fourteen directly referenced format/UI/date literals were byte-checked and typed. The four-word numeric formatting descriptor at `0x0802d430` is bounded by five direct code reads and contains the digit-table pointer, `0x7fefffff`, and two special-string pointers. The former 19-byte range at `0x080332fd` is now classified as bounded `+0.0` and `-0.0` binary64 constants plus three alignment bytes, based on the formatter’s stride and paired word loads. The former 18-byte range at `0x080333d8..0x080333e9` is now classified as a line-feed/NUL prefix and four referenced Newlib special-value strings; all six literal pointers and exact bytes are checked. Fourteen directly referenced formatting/UI/date literals have also been bounded, and the 16-byte descriptor at `0x0802d430` is verified from five code reads; the neighboring format-related zeros remain open. At `0x08033730..0x0803373b`, the bytes exactly duplicate the referenced return stub at `0x08033724..0x0803372f`, but have no references in the export or aligned raw pointer hits; keep them unclassified pending an entry/root. The following words at `0x0803373c..0x08033743` are also unresolved. The adjacent aligned run at `0x08033744..0x08033827` contains 57 odd pointers, all landing on decoded instruction starts (42 known function entries), then ends at two zero DWORDs. No reference to the run base is known; its role and runtime use remain unresolved. The audit is reproducible with `scripts/audit_thumb_pointer_run.py`. Ten zero bytes remain after the typed blank setting label at `0x080325c0`. The former 32-byte gap at `0x080335e8` is partly resolved: a bounded 3-entry multiplier table (12 bytes) is validated; adjacent values remain open. The 31-byte gap at `0x080327bd` is now classified as referenced strings and zero separators. The two verified Thumb function-pointer DWORDs at `0x08033028..0x0803302f` are typed; adjacent zero fields and wider table semantics remain open. The 17-entry halfword table at `0x080335f4` is bounded and typed from format-string helper index flows. The referenced blank label at `0x080325c0` is typed; its following zero field remains unresolved. The reset-time RAM initializer resolved the old largest low-entropy gap. Bounded TBH and calendar tables, numeric powers and locale/ctype data are now documented; the callback-iterator candidate is instruction-byte cross-checked but lacks a proven incoming runtime root. The 97-byte zero run after `NaN\0` has known byte values but unknown purpose. Continue the residual range-by-range review, determine the meaning of remaining bytes, and map indirect control flow. See [verified data layout](data_layout.md) and [coverage triage](coverage_triage.md).
32. **Official app protocol wire details** — Native instructions establish the little-endian 16-bit ID in header bytes 0–1, the message type in the two low bits of byte 3, and a four-byte header. Byte 2, the upper six bits of byte 3, most payload layouts, Genie v1 support and device transport remain unresolved. Trace native readers/writers and model gates; see [protocol catalog](protocol_catalog.md).
33. **Native library symbol provenance** — The ARM64 `libdevice.so` and `libsyrp-protocol.so` files are stripped ELF files with selected dynamic exports. Any earlier assumption that they are unstripped is incorrect; do not infer absent methods from the missing full symbol table.
34. **Physical recovery gate** — No SWD programmer is available and the stock USB restoration path has not been demonstrated. Keep all custom flashing blocked until the documented recovery gate passes on the actual board revision.
35. **Physical image placement and MCU confirmation** — Static startup, VTOR, Newlib pointer and 22/22 vtable/callback evidence now favor `0x08008000`. The updater target, actual hardware revision, bootloader contents and MCU flash map are not confirmed. Resolve with a trustworthy read-only updater/bootloader map and board identification; compare every report by file offset. See [address-base comparison](base_address_comparison.md) and [pointer-table analysis](pointer_table_analysis.md).
36. **Prior-only instructions and runtime reachability** — A historical overlay before the Evidence6 run found 80 prior instruction bytes (35 starts) in then-unclassified ranges; they lay outside selected function bodies and were not independently decoded. Comparing the current Evidence33 gaps against Evidence32 finds no prior instruction starts in the residual. Keep both results as analysis-state comparisons, not proof that all runtime paths are represented. The four selected prior function bodies used to recover nearby code were cross-checked against GNU objdump (1,859 starts / 4,492 bytes, zero mismatches); two have direct incoming call references, while the other two remain lower-confidence roots. Review any future prior-only residual candidates and establish reachability from reset, vectors, callbacks or indirect tables before treating them as executed code; the newly seeded callback-iterator candidate also needs an incoming-root analysis. Two tiny parser callback stubs and two status callbacks are referenced by validated pointer pairs and independently decoded; two further callback bodies are rooted by initialized Thumb pointers. See [coverage triage](coverage_triage.md).
