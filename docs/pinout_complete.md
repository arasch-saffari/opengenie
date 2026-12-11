# Syrp Genie v1 Static GPIO Candidates

> **Addressing note:** Firmware code addresses below use the historical `0x08020000` mapping. Current static evidence favors `0x08008000`; subtract `0x18000` from legacy addresses or use raw file offsets. This does not confirm the physical updater target.

This document records hypotheses from static analysis for ports A–E. It is not a complete physical pinout. The exact MCU, board revision, electrical nets, reset behavior and physical pin functions have not been verified. Address and API interpretations depend on the assumed firmware base. No row below establishes an electrically safe state or authorizes hardware configuration.

> [!NOTE]
> “Not observed configured” means only that this application-image analysis did not find configuration evidence. It does not mean the pin is unused, Hi-Z, safe, or initialized by the bootloader. Confirm the MCU data sheet and board electrically before connecting or driving any pin.

---

## 1. `GPIOA` (`0x40020000`, family-level hypothesis)

| Pin | Bitmask | Candidate mode / AF | Candidate role (unverified) | Static evidence |
| --- | --- | --- | --- | --- |
| `PA0` | `0x0001` | — | No configuration identified for this pin | — |
| `PA1` | `0x0002` | Analog (`Mode=3`) | `ADC1_IN1` (analog sensing) | `0x0803af18` (`0x2a`) |
| `PA2` | `0x0004` | Output (`Mode=1`) | **Shutter / Sync TX** (200 ms active-low pulse in `0x08029c50`/`0x08029c5c`; bitbang TX in `0x0802c3f0`) | `0x0802c314`, `0x08029aac`, `0x08029c50`, `0x0802c3f0` |
| `PA3` | `0x0008` | `AF7` / Input | **`USART2_RX` / Sync RX** (9600 baud in `0x0802c314`; bitbang RX in `0x0802c3f0`; also sampled as `ADC1_IN3` in `0x0803af18`) | `0x0802c314`, `0x0802c3f0`, `0x0803af18` |
| `PA4` | `0x0010` | Analog (`Mode=3`) | **`DAC_OUT1`** — candidate analog reference to the motor driver | `0x08025f60` |
| `PA5` | `0x0020` | Analog (`Mode=3`) | **`ADC1_IN5`** — battery/rail voltage (5-sample average) | `0x0802c638`, `0x0803af18` |
| `PA6` | `0x0040` | — | No configuration identified for this pin | — |
| `PA7` | `0x0080` | Output | Auxiliary / Sync line (cleared in `0x08029b3c`) | `0x08029b3c` |
| `PA8` | `0x0100` | Output | Auxiliary / Sync line (cleared in `0x08029b3c`, set HIGH in `0x08029bb8`) | `0x08029b3c`, `0x08029bb8` |
| `PA9` | `0x0200` | Output (`Mode=1`) | **Camera Focus / Aux Control** (set HIGH in `0x08029c50`, `0x08029c68`, `0x0803af18`, `0x0802c314`, `0x0802bce0`) | `0x0802c314`, `0x08029aac`, `0x0802bce0` |
| `PA10` | `0x0400` | — | No configuration identified for this pin | — |
| `PA11` | `0x0800` | `AF10` (USB) | `USB_OTG_FS_DM` (IRQ 67 `OTG_FS`) | `0x50000000` |
| `PA12` | `0x1000` | `AF10` (USB) | `USB_OTG_FS_DP` (IRQ 67 `OTG_FS`) | `0x50000000` |
| `PA13` | `0x2000` | `AF0` (SWD) | **`SWDIO`** — family-level alternate-function candidate | STM32 Debug |
| `PA14` | `0x4000` | `AF0` (SWD) | **`SWCLK`** — family-level alternate-function candidate | STM32 Debug |
| `PA15` | `0x8000` | — | No configuration identified for this pin | — |

---

## 2. `GPIOB` (`0x40020400`)

| Pin | Bitmask | Candidate mode / AF | Candidate role (unverified) | Static evidence |
| --- | --- | --- | --- | --- |
| `PB0`–`PB7` | `0x00ff` | — | Unverified (`PB6`/`PB7` and `PB8`/`PB9` are possible `I2C1` pin pairs; routing is unknown) | — |
| `PB8`–`PB9` | `0x0300` | Output (`Mode=1`) | Motor driver control lines (relationship to the EEPROM block at `0x0180` still under review) | `0x08025f60` (`0x7f00`) |
| `PB10` | `0x0400` | Output (`Mode=1`) | Candidate motor driver control. Listed routines write `1`; enable polarity is unknown. | `0x08025ae8`, `0x08026b08`, `0x08026e70` |
| `PB11`–`PB13` | `0x3800` | Output (`Mode=1`) | Motor driver control lines (direction and microstep functions are candidates) | `0x08025f60` (`0x7f00`) |
| `PB14` | `0x4000` | `AF1` (`TIM1_CH2N`) | **Motor Step / PWM Pulse Output** (`GPIO_PinAFConfig(GPIOB, 0xe, 1)`) | `0x08025f60` |
| `PB15` | `0x8000` | — | No configuration identified for this pin | — |

---

## 3. `GPIOC` (`0x40020800`)

| Pin | Bitmask | Candidate mode | Candidate role (unverified) | Static evidence |
| --- | --- | --- | --- | --- |
| `PC0`–`PC3` | `0x000f` | Input (`Pull-Up`) | Keypad / Button / Status inputs | `0x0802b394` |
| `PC4` | `0x0010` | Output (`Pull-Up`) | Control / Matrix output (driven LOW at init) | `0x0802b394` |
| `PC5`–`PC15` | `0xffe0` | — | Additional UI / EXTI lines (`EXTI11`–`15` enabled in `0x08037a14`; `0x8000` = Pin 15 polled in `0x0802c994`) | `0x0802c994`, `0x08037a14` |

---

## 4. `GPIOD` (`0x40020c00`) & `GPIOE` (`0x40021000`)

| Pin | Bitmask | Candidate mode | Candidate role (unverified) | Static evidence |
| --- | --- | --- | --- | --- |
| `PD9` | `0x0200` | Output | Driven LOW in `0x08029bb8` | `0x08029bb8` |
| `PD10` | `0x0400` | Output (`Mode=1`) | 10 ms pulse in `0x0802c784` (buzzer / power/status pulse) | `0x0802c784` |
| `PD` / `PE` FSMC | — | FSMC Bank 1 (`AF12` candidate) | **320×240 TFT-LCD** (`0x60000000` Cmd, `0x60010000` Data via `A16` = `PD11`) — initializer ownership unresolved | `0x0802a900`, `0x0802aa1c` |
| `PE*` (Input) | — | Input / EXTI | UI / Button polling (`EXTI1`, `EXTI11`–`15`) | `0x0802c994`, `0x08037a14` |
