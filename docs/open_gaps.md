# Open Reverse-Engineering Gaps & Deep-Dive Checklist

This is a current list of known high-priority questions, not an exhaustive proof that every firmware path has been covered. New gaps can emerge from whole-image instruction/reference inventories and hardware correlation. Keep claims classified using [analysis method](analysis_method.md).

## Next review order

1. **Board identity and recovery.** Record the device model, board revision and MCU marking. Reconcile the physical flash/launch path and preserve calibration before testing stock restoration under the [recovery gate](recovery_gate.md).
2. **Motor and feedback.** Trace reset, initialization, direction, hold and shutdown to their register writes. Identify and measure the actual driver, feedback signals and timing on the board before implementing motion.
3. **Wired Sync.** Follow the original Genie's firmware paths before investing further in app-side BLE messages. Capture stock Genie/Genie Mini behavior when hardware and a stock cable are available. See [protocol evidence](protocol_catalog.md#original-genie-wired-sync).
   - **Battery display trace (static mapping `0x08008000`):** The displayed value comes from a byte at `0x2000a408` via `FUN_0801f5a8`. The display multiplies it by 10 and formats it as a percentage. The branch selector in `FUN_08020fe8` is now resolved as a 16-bit value assembled from buffer bytes `+5` and `+6`; selector `0x0002` leads to the battery setter at `0x080213fe`, which receives buffer byte `+8`. The USART2 buffer and local framing are now traced. Peer behavior and correlation with the stock display still require a device capture. The firmware label uses the separate RAM block at `0x20004820`; see [Wired Sync](protocol_catalog.md#original-genie-wired-sync).
4. **Static coverage and behavior.** Continue assigning evidence-backed byte categories. Track unresolved state transitions, interrupts, indirect calls and data fields alongside the byte counts.

---

## 1. Critical Boot, Memory & Interrupt Gaps

1. **Candidate vector table and actual launch path**
   - The best-supported static mapping is now `0x08008000`: reset vector `0x08021b55` maps to startup code at file offset `0x19b54`; that code initializes `.data`/`.bss` and continues to application initialization. The later VTOR write targets `0x08008000`. A 97-word candidate table is classified, and 18 unique vector-root functions were seeded/resolved; the exact MCU IRQ assignment is not proven.
   - **Must resolve:** Confirm updater destination, active board revision, and real vector/boot launch behavior through read-only updater/bootloader evidence. Do not treat the static mapping as a verified physical flash map.
2. **Candidate initial stack value, SRAM size and large stack frame**
   - Word 0 is `0x20000400`; startup later loads MSP from `0x20020000`. The physical initial MSP and exact SRAM bounds remain unconfirmed. See the [two VTOR writes and initialized intervals](base_address_comparison.md#sol-02-startup-and-memory-bounds).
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
   - The Syrp [patent application](https://patents.google.com/patent/US20140226963A1/en), figures 4 and 5 and the mode-recognition description, places four Hall sensors at the base for identifying the attached movement assembly. Trace that function first. The role and routing on the production unit and any separate motor-position feedback remain open.
   - **Must resolve:** Which GPIO/EXTI pins read the four Hall sensors and what role they serve on the G01, which `ADC1` channels (`PA1`/`PA3`/`PA5`) map to Sensor 1/2 or battery, and how `TIM14` (`0x40002000`) and `ADC2` (`0x40012100`) are used.
   - **Also resolve:** Pin assignments for the **Buzzer** and **Status LED** (`"LED test"`, `"Buzzer test"`).
7. **LCD Init Sequence, Backlight Control & Hardware Revisions**
   - `FUN_0802a900` branches on `0x200097e8` and uses `0x2c` or `0x22`. These commands suggest alternate LCD controller paths. The actual controller parts, flag source and board revisions remain open.
   - **Must resolve:** Full LCD init sequence (`0x0802a058`–`0x0802a8ff`) and which GPIO/TIM pin controls the LCD backlight.

---

## 3. Data Structures, Calibration & Protocol Gaps

8. **76-byte external-memory block (`0x0180`)**
   - The stock image has both read and write paths. Their runtime use and the contents of the block remain open. See [external memory analysis](eeprom_analysis.md#logical-address-observations).
   - **Must resolve:** Exact byte-offset mapping (`+0`, `+4`, `+6`, `+8`, `+10`, `+14`, `+0x16..0x20`, `+0x32..0x3c`) to `GPIOB` pins (`PB8`–`PB14`) and motor speed/ramp defaults so OpenGenie works across all board revisions.
9. **Mechanical Scaling & Calibration Constants**
   - **Must resolve:** Exact steps/ticks per millimeter (linear) and per degree (panning), plus how `Motor turned 180?` / `Motor turned 360?` calibration computes gear/rope ratios.
10. **Battery Voltage Curve & Charging Detection**
    - **Must resolve:** `ADC1_IN5` (`PA5`) voltage divider math, low-battery cutoff threshold, and charging-state detection.
11. **Shutter Focus/Trigger Timing & Sync/USB Protocols**
    - **Must resolve:** Measure `PA2`/`PA9` focus-before-shutter timing, connector routing, levels and peer traffic against the [local USART2 framing](protocol_catalog.md#usart2-receive-loop-and-local-framing). Establish the role of bitbang candidate `0x080143f0` (static base) and the USB device/host role.
12. **External-memory I2C timeout may leave configurable interrupts masked**
    - Confirmed static flow: read routine `0x0802b708` executes `CPSID i` at `0x0802b712`; normal success unmasks at `0x0802b87a`, but timeout returns at `0x0802b85a` without `CPSIE i`. Write routine `0x0802b8c0` executes `CPSID i` at `0x0802b8cc`; normal success unmasks at `0x0802b972`, but shared timeout exit `0x0802bad4` returns `0xff` without `CPSIE i`.
    - This is a firmware fault candidate: on a timeout, configurable interrupts may remain disabled after return. The success paths also use unconditional `CPSIE i` rather than restoring a saved prior mask. At least one inspected wrapper does not check the write return value. Confirm all caller/exception contexts and device behavior before assessing impact. OpenGenie must use bounded interrupt masking and restore the prior mask on every exit; avoid storage operations during time-critical motion. See [external memory analysis](eeprom_analysis.md).

---

## 4. Physics, Power, Memory & Operational Safety Gaps

13. **Stepper Holding Torque on Inclines (Idle Current vs. Disable)**
    - **Must resolve:** In `FUN_08025f60` / `FUN_08026b08`, does the original firmware keep the motor driver enabled with a reduced `DAC1` (`PA4`) holding current between move-shoot-move timelapse shots, or disable `PB10` completely? Disabling `PB10` on an inclined slider could let the camera carriage slide down under gravity.
14. **SRAM Map (`_sbrk` Heap / `.bss` / `.data` Boundaries)**
    - **Must resolve:** Total RAM usage and heap bounds used by `malloc` (`0x08042fe0`), to ensure OpenGenie's memory map fits within the actual MCU's SRAM without stack/heap collisions.
15. **Long-Duration Timelapse Timing & LSE/RTC Drift**
    - **Must resolve:** Whether long timelapse intervals use `RTC` (`32.768 kHz` LSE) or `SysTick`/`TIMx` timers, especially when entering `PWR_EnterSTOPMode` (`0x0802c76c`).
16. **USB Flash Drive Bootloader Pre-Flight Check**
    - Current status: the owner successfully updated the physical unit from stock `2.4.x` to `2.8.4` over USB. Recovery from a failed application remains open. Follow [recovery gate](recovery_gate.md) and do not flash custom firmware until stock restoration and failed-app recovery are demonstrated.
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

30. **Reproducibility and analysis-state variance** — Use the [reference run](analysis_status.md) and its manifest for current totals. Compare runs with the same input hash and base. Historical saved/reopened projects reflect different analysis states.

31. **Remaining unexplained bytes and semantics** — The largest residual at `0x08033730..0x08033743` contains a 12-byte duplicate of a referenced return stub with no known entry and eight bytes of unknown purpose. The adjacent 57-entry odd Thumb-pointer run has targets at instruction starts and no known incoming reference to its base. Review unresolved zero runs and indirect control flow using the [static data layout](data_layout.md) and [coverage queue](coverage_triage.md).
32. **Official app protocol wire details** — Native instructions establish the little-endian 16-bit ID in header bytes 0–1, the message type in the two low bits of byte 3, and a four-byte header. Byte 2, the upper six bits of byte 3, most payload layouts, Genie v1 support and device transport remain unresolved. Trace native readers/writers and model gates; see [protocol catalog](protocol_catalog.md).
33. **Native library symbol provenance** — The ARM64 `libdevice.so` and `libsyrp-protocol.so` files are stripped ELF files with selected dynamic exports. Any earlier assumption that they are unstripped is incorrect; do not infer absent methods from the missing full symbol table.
34. **Physical recovery gate** — A working stock update is reported. Failed-application recovery has not been demonstrated and no SWD programmer is available. Keep all custom flashing blocked until the documented recovery gate passes on the actual board revision.
35. **Physical image placement and MCU confirmation** — Static startup, VTOR, Newlib pointer and 22/22 vtable/callback evidence now favor `0x08008000`. The updater target, actual hardware revision, bootloader contents and MCU flash map are not confirmed. Resolve with a trustworthy read-only updater/bootloader map and board identification; compare every report by file offset. See [address-base comparison](base_address_comparison.md), [pointer-table analysis](pointer_table_analysis.md), and the [STM32F2 candidate shortlist](mcu_candidates.md).
36. **Prior-only instructions and runtime reachability** — A historical overlay before the Evidence6 run found 80 prior instruction bytes (35 starts) in then-unclassified ranges; they lay outside selected function bodies and were not independently decoded. The historical comparison of Evidence33 gaps against Evidence32 finds no prior instruction starts in the residual. Keep both results as analysis-state comparisons, not proof that all runtime paths are represented. The four selected prior function bodies used to recover nearby code were cross-checked against GNU objdump (1,859 starts / 4,492 bytes, zero mismatches); two have direct incoming call references, while the other two remain lower-confidence roots. Review any future prior-only residual candidates and establish reachability from reset, vectors, callbacks or indirect tables before treating them as executed code; the newly seeded callback-iterator candidate also needs an incoming-root analysis. Two tiny parser callback stubs and two status callbacks are referenced by validated pointer pairs and independently decoded; two further callback bodies are rooted by initialized Thumb pointers. See [coverage triage](coverage_triage.md).
