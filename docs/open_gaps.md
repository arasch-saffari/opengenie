# Open Reverse-Engineering Gaps & Deep-Dive Checklist

This is a current list of known high-priority questions, not an exhaustive proof that every firmware path has been covered. New gaps can emerge from whole-image instruction/reference inventories and hardware correlation. Keep claims classified using [analysis method](analysis_method.md).

---

## 1. Critical Boot, Memory & Interrupt Gaps

1. **Candidate vector table and actual launch path**
   - At the assumed base `0x08020000`, file offset `0x0004` contains `0x08021b55`; `0x08021b54` currently disassembles as a short helper (`mvns; uxth; strh; bx lr`), not recognizable reset initialization. Do not label it `Reset_Handler` yet.
   - Several other candidate vector targets overlap helper/SPL-looking code; the vector table interpretation or image base may be wrong, or the bootloader may use a nonstandard launch path. `SystemInit` is also only a provisional Ghidra label and needs to be tied to a confirmed call path.
   - **Must resolve:** Re-check raw words, Ghidra memory map, branch references, startup/c-runtime patterns and bootloader entry behavior; locate actual ISR handlers without assuming the vector table is valid.
2. **Candidate initial stack value, SRAM size and large stack frame**
   - Word 0 is `0x20000400` if offset zero is treated as a vector table. Ghidra reports a very large local frame in `FUN_08027ac8`; that may be real or a function-boundary/prototype artifact.
   - **Must resolve:** Identify the exact MCU and SRAM map, trace every MSP change and startup routine, and validate the large frame against calling context. Do not assume a `0x20020000` stack top.
3. **Factory bootloader and flash map**
   - Not present in `Genie_v2.8.4.bin`. Sector geometry and the `0x08000000`–`0x0801FFFF` bootloader region are hypotheses until the exact MCU and a read-only dump are available.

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
12. **IRQ-Blocking During EEPROM Writes**
    - `FUN_0802b8c0` disables all IRQs (`disableIRQinterrupts()`) during 32-byte page writes (~5 ms). OpenGenie must avoid EEPROM writes while the motor is stepping.

---

## 4. Physics, Power, Memory & Operational Safety Gaps

13. **Stepper Holding Torque on Inclines (Idle Current vs. Disable)**
    - **Must resolve:** In `FUN_08025f60` / `FUN_08026b08`, does the original firmware keep the motor driver enabled with a reduced `DAC1` (`PA4`) holding current between move-shoot-move timelapse shots, or disable `PB10` completely? Disabling `PB10` on an inclined slider could let the camera carriage slide down under gravity.
14. **SRAM Map (`_sbrk` Heap / `.bss` / `.data` Boundaries)**
    - **Must resolve:** Total RAM usage and heap bounds used by `malloc` (`0x08042fe0`), to ensure OpenGenie's memory map fits cleanly within the STM32F2xx SRAM without stack/heap collisions.
15. **Long-Duration Timelapse Timing & LSE/RTC Drift**
    - **Must resolve:** Whether long timelapse intervals use `RTC` (`32.768 kHz` LSE) or `SysTick`/`TIMx` timers, especially when entering `PWR_EnterSTOPMode` (`0x0802c76c`).
16. **USB Flash Drive Bootloader Pre-Flight Check**
    - Before any custom build, verify the USB recovery path (`Back + OK` at power-on) by re-flashing the stock `Genie_v2.8.4.bin` from a FAT32/MBR USB stick to confirm stick compatibility and bootloader entry.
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

30. **Fresh-import byte coverage and function-count discrepancy** — On 2026-12-10, the reproducible fresh import classified 88,785 of 213,624 bytes (41.56%) as instructions or defined data, leaving 124,839 bytes in 692 ranges. A prior annotated Ghidra project reported 771 functions while the fresh import reported 542 after focused audits. Triage unclassified ranges; compare memory context and manual function creation before using either count as canonical. See [analysis status](analysis_status.md).
