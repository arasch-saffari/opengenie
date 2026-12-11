# Syrp Genie v1 Hardware and Pinout Observations

> **Addressing note:** The motor and USART2 traces use `0x08008000`. Numbered peripheral inventories use the historical `0x08020000` mapping unless marked otherwise. Static evidence now favors `0x08008000`; subtract `0x18000` from legacy code addresses to translate them, or use recorded raw file offsets. Physical updater placement remains unverified.

This document lists peripheral and GPIO-register interpretations from static analysis of `Genie_v2.8.4.bin`. The exact MCU, board revision, electrical nets, polarity and physical functions have not been established by measurement. Treat every function label as a candidate; do not use this document to drive hardware. See [analysis method](analysis_method.md) and [safety status](safety_and_bricking.md).

## Motor path trace (static; physical roles remain candidates)

The checked Ghidra run at base `0x08008000` decompiles the following path segments. Function names and offsets below use that mapping; the generated source is `analysis/generated/reference-2026-12-11/decompiled_subsystems.c` and `motor_and_timers.c`.

| Phase | Code-flow evidence | Register-facing result / limit |
|---|---|---|
| Initialization | `FUN_0800df60` (`0x08025f60`) calls `FUN_0800f888` at `0x0800df68` for [logical block `0x0180`](eeprom_analysis.md#field-inventory-for-logical-block-0x0180). It configures GPIOB mask `0x7f00` at `0x0800e00a`, sets PB14 AF1 at `0x0800e052` and initializes TIM1 at `0x0800e08a` and `0x0800e0b8`. The peripheral literals at `0x0800e164` and `0x0800e168` give GPIOB and TIM1. | TIM1/PB14 is a PWM/step candidate; GPIOB roles and actual motor-driver connections remain unmeasured. |
| Movement/update | `FUN_0800dae8` (`0x08025ae8`) and `FUN_0800dd80` (`0x08025d80`) calculate timer scaling from a movement parameter, update timer period fields when the derived value changes, and invoke the timer update helper when the channel state is not the disabled sentinel. | Confirms a changing timer-output path; does not establish pulse polarity, physical step edge or travel direction. |
| Hold/current path | `FUN_0800eb08` (`0x08026b08`) branches on motion/state flags, manipulates the timer channel and GPIO control, computes ramp/current-related values and reaches the timer update helper. `FUN_0800dae8`/`dd80` also select the TIM1 output based on state. | Static control flow shows state-dependent output handling, but does not prove which state is stationary holding torque or the electrical current at PA4/DAC. |
| Shutdown/deinit | `FUN_0800df60` configures the output path; the inspected shutdown/deinit helpers in `FUN_08011b3c` and `FUN_08011aac` are called by setup orchestration, but their names and callers alone do not prove motor-safe shutdown. | A complete motor-disable exit with measured zero output is not established by this static pass; trace the exact call chain and verify on the identified board before any custom driver work. |

GNU Thumb disassembly and raw bytes independently verify these instruction paths. The PA4 analog setup and DAC register access are at `0x0800df8a–0x0800dfd8` (DAC literal `0x40007400` at file offset `0x6154`). See the [SOL-01 cross-check](analysis_status.md#sol-01-static-cross-check). Physical polarity and safe motor states are unknown. Hardware follow-up needed: identify MCU/board revision and motor driver, use a current-limited supply with motor disconnected initially, probe TIM1/PB14 and DAC/PA4 plus GPIOB control pins during stock init, move, pause/hold and shutdown, and record logic levels, analog voltage/current and timing. Then repeat with motor attached under a secured load to determine direction, step edges, holding torque and feedback correlation. Do not infer a usable motor pinout from the static table alone.

## 1. Candidate peripheral summary

| Peripheral | Base Address | Purpose | Key Functions |
| --- | --- | --- | --- |
| `TIM1` | `0x40010000` | Motor step/PWM generation (`TIM1_CH2N` on `PB14`) | `0x08025f60`, `0x08025ae8`, `0x08025d80`, `0x08026b08` |
| `FSMC` (Bank 1) | `0x60000000` / `0x60010000` | 8-bit 8080 TFT-LCD (`320×240` RGB565, ILI9341 `0x2C` / ILI9325 `0x22`; `A16` = RS/DC) | `0x0802a900`, `0x0802af8c` |
| `DAC` (Ch 1) | `0x40007400` | Candidate analog output (`PA4`); relationship between code and physical voltage is not measured | `0x08025f60`, `0x08025ae8`, `0x0803bbbc` |
| `USART2` | `0x40004400` | Code requests 9,600 baud and feeds the [local receive buffer and frame dispatcher](protocol_catalog.md#usart2-receive-loop-and-local-framing). Connector routing remains unverified. | `0x08014374–0x080143ae`, vector handler `0x080216a0` (static base) |
| `ADC1` / `ADC2` | `0x40012000` / `0x40012100` | Multi-channel analog sensing: `PA1` (Ch 1), `PA3` (Ch 3), `PA5` (Ch 5) — Sensor 1/2 inputs (`0–3.3V`) & battery | `0x0802c638`, `0x0803af18`, `0x08037960` |
| `I2C1` | `0x40005400` | Candidate external EEPROM access; code uses 32-byte page alignment and reads 76 bytes at logical offset `0x0180`. Part and capacity unknown. | `0x08027888`, `0x0802b4f0`, `0x0802b708`, `0x0802b8c0` |
| `TIM2`–`TIM5`, `TIM14` | `0x40000000`–`0x40002000` | `TIM3` (`0x0803a350`), `TIM4` (`0x0803a490`), `TIM5` (`0x0803a3c4`/`0x0803a404`), `TIM14` (`1 MHz` microsecond timer at `0x0803a8b8`) | `0x0803a350`–`0x0803a8f4` |
| `RTC` + `PWR` | `0x40002800`, `0x40007000` | Sleep/wake and real-time alarm | `0x08021e34`, `0x08021f84`, `0x0802c76c` |
| `USB_OTG_FS` | `0x50000000` | USB Full-Speed interface | IRQ 67 |

## 2. GPIO configuration evidence from code (physical mapping unverified)

Mode/register observations below come from the current Ghidra interpretation. Column labels such as “shutter”, “battery” and “motor driver” are inferred roles, not continuity-tested PCB nets.

### `GPIOA` (`0x40020000`)

| Pin | Bitmask | Mode | Function / Evidence |
| --- | --- | --- | --- |
| `PA2` | `0x0004` | Output (`Mode=1`) | Shutter / Sync control output (`0x0802c314`, `0x08029aac`, `0x08029bb8`, `0x0802c568`, `0x0802bce0`) |
| `PA3` | `0x0008` | Alternate Function (`AF7`) | `USART2_RX` (`GPIO_PinAFConfig(GPIOA, 3, 7)` in `0x0802c314`) |
| `PA4` | `0x0010` | Analog (`Mode=3`) | `DAC_OUT1` — motor driver analog reference (`0x08025f60`) |
| `PA5` | `0x0020` | Analog (`Mode=3`) | `ADC1_IN5` — battery/rail voltage measurement (`0x0802c638`) |
| `PA7` | `0x0080` | Output | Cleared on deinit/shutdown (`0x08029b3c`) |
| `PA8` | `0x0100` | Output | Cleared in `0x08029b3c`, set high in `0x08029bb8` |
| `PA9` | `0x0200` | Output (`Mode=1`) | Shutter / Sync control output (`0x0802c314`, `0x08029aac`, `0x08029bb8`, `0x0802c568`, `0x0802bce0`) |

### `GPIOB` (`0x40020400`)

| Pin(s) | Bitmask | Mode | Function / Evidence |
| --- | --- | --- | --- |
| `PB8`–`PB14` | `0x7f00` | Output (`Mode=1`) | Motor driver control signals (enable, direction, microstepping; `0x08025f60`) |
| `PB10` | `0x0400` | Output | Candidate motor driver control, with unverified polarity (`GPIO_WriteBit(GPIOB, 0x400, 1)` in `0x08025ae8`, `0x08025d80`, `0x08026398`, `0x08026570`, `0x08026b08`, `0x08026e70`) |
| `PB14` | `0x4000` | Alternate Function (`AF1`) | `TIM1_CH2N` (`GPIO_PinAFConfig(GPIOB, 0xe, 1)` in `0x08025f60`) — motor PWM/step pulse output |

### `GPIOC` (`0x40020800`) & `GPIOE` (`0x40021000`)

- `FUN_0802b394` enables `RCC_APB1Periph_SPI2` (`0x4000`) and configures `GPIOC`:
  - `PC0`–`PC3` (`0x0f`): Digital Input (`Mode=0`) with Pull-Up (`PuPd=1`) — keypad / button / status inputs.
  - `PC4` (`0x10`): Digital Output (`Mode=1`) with Pull-Up, driven LOW (`GPIO_ResetBits`) at init.
- `FUN_08037a14` enables `EXTI` lines `1`, `11`, `12`, `13`, `14`, `15` (`EXTI1` and `EXTI15_10` IRQs) for button/joystick/encoder interrupts.
- Additional `GPIOC`/`GPIOE` references (`0x0802a058`, `0x0802c994`, `0x0802cc64`, `0x08037a14`, `0x080381bc`, `0x0803a9d4`, `0x0803aeec`–`0x0803bbbc`) handle display/UI I/O; exact pin-by-pin LCD bus mapping remains to be verified on hardware or via further trace of `FUN_0802af8c`/`FUN_0802a900`.

### `RTC` Backup Registers (`0x40002850`)

- `RTC_BKP_DR1`: `0x4291` (written in `0x0803a9d4` and `0x0803bbbc`)
- `RTC_BKP_DR2`: `0x3333` (RTC initialized marker checked in `0x0803a9d4`), `0x4555` (written in `0x08027a80` via `0x08033a06`)
- `RTC_BKP_DR3`: `0x0208` (written in `0x0803bbbc`)

### `GPIOD` (`0x40020c00`)

| Pin | Bitmask | Mode | Function / Evidence |
| --- | --- | --- | --- |
| `PD9` | `0x0200` | Output | Driven low in `0x08029bb8` |
| `PD10` | `0x0400` | Output (`Mode=1`) | 10 ms pulse in `0x0802c784` (buzzer / power or status pulse) |

## 3. Candidate external EEPROM map (`I2C1`; capacity/part not confirmed)

Candidate roles based on inspected references to `FUN_0802b708` (read) and `FUN_0802b8c0` (page-aligned write):

| Address Range | Size | Purpose | Functions |
| --- | --- | --- | --- |
| `0x0000` | `0x58` (88 B) | System / device settings | `0x0802780c`, `0x08027850` |
| `0x0080` | `0x64` (100 B) | Extended settings | `0x08027958` |
| `0x0100` | `0x40` (64 B) | Preset slot allocation table | `0x08027980`, `0x08027a30` |
| `0x0180` | `0x4c` (76 B) | Candidate hardware/calibration data. Stock code reads and writes this range; contents and write conditions are open. | `0x08027888`, `0x080278a4` |
| `0x0200`–`0x0500` | `0x60` (96 B) each | Fixed / built-in preset slots (`0x80` stride) | `0x0802974c`–`0x080298fc` |
| `0x0580 + slot * 0x80` | `0x60` (96 B) each | User preset slots | `0x080278cc`, `0x08027980` |

## 4. Motor-control code observations

From `0x08025f60`, `0x08025ae8`, `0x08026248`, `0x08026398`, `0x08026570`, and `0x08026b08`:
- The code configures a candidate pulse output via `TIM1` (`PB14` / `TIM1_CH2N`) and a candidate analog reference via `DAC1` (`PA4`). The physical connection to the motor driver remains unverified.
- The update routines compare an unsigned half-interval against `0x7ff8`. Above that threshold, they scale the prescaler intermediate by 100 and divide the half-interval by 100 using a reciprocal multiply. Physical step timing remains unmeasured.
- The code configures `GPIOB` (`PB8`–`PB14`) and writes several of those pins. Direction, enable and stepping mode remain candidate roles.
