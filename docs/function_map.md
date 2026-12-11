# Selected Syrp Genie v1 Firmware Function Map (`Genie_v2.8.4.bin`)

> **Addressing note:** The address catalogue below retains legacy `0x08020000` labels. Current static evidence favors `0x08008000`; subtract `0x18000` from each legacy displayed address to obtain the equivalent address under that mapping. File offsets are unchanged. This translation does not confirm the physical updater target.

The current clean runner at base `0x08008000` reports 931 functions and 98.82% listing/byte categorization, with 2,522 bytes still unclassified. The selected address catalogue below retains legacy `0x08020000` labels; subtract `0x18000` for corresponding addresses under the current static mapping. Prior project totals remain historical and are not authoritative. This is not a confirmed call graph or hardware map. See [analysis status](analysis_status.md), [address-base comparison](base_address_comparison.md), [verified static data layout](data_layout.md), and [coverage triage](coverage_triage.md).

---

## 1. C Runtime, Math & Standard Library

| Address | Size | Role |
| --- | --- | --- |
| `0x08020188`–`0x080201e8` | — | GCC `crt0` / `strlen` (`0x080201c8`) / `strcmp` (`0x080201d8`) |
| `0x080201ec`–`0x08021300` | — | ARM EABI soft-float & 64-bit integer helpers (`__aeabi_dadd`, `fdiv`, `i2d`, `d2iz`, etc.) |
| `0x08043000`–`0x08049a00` | — | Newlib `malloc`/`free` (`0x08042fe0`/`0x08042ff0`), `vfprintf` (`0x08043b0c`, 3752 B), `_dtoa_r` (`0x08046320`, 2878 B), `memcpy` (`0x08043434`) |

---

## 2. STM32F2xx Standard Peripheral Library (SPL)

| Address | Identified Function |
| --- | --- |
| `0x080215f4` / `0x08021608` | `NVIC_PriorityGroupConfig` / `NVIC_Init` |
| `0x080216ac` / `0x080216d4` | `DAC_Init` / `DAC_SetChannel1Data` |
| `0x0802176c`–`0x080217a0` | `EXTI_Init` / `EXTI_ClearITPendingBit` |
| `0x08021870` | `GPIO_Init` |
| `0x08021920` | `GPIO_ReadInputDataBit` |
| `0x0802192c` / `0x08021930` / `0x08021934` | `GPIO_SetBits` / `GPIO_ResetBits` / `GPIO_WriteBit` |
| `0x08021948` | `GPIO_PinAFConfig` |
| `0x08021a6c`–`0x08021b54` | `I2C_GenerateSTART` / `STOP` / `Send7bitAddress` / `SendData` / `ReceiveData` / `CheckEvent` / `ClearFlag` |
| `0x08021bb0` / `0x08021bc0` | `PWR_BackupAccessCmd` / `RCC_RTCCLKConfig` |
| `0x08021be0` | `RCC_GetClocksFreq` |
| `0x08021cc0` / `0x08021cf0` / `0x08021d08` | `RCC_APB2PeriphClockCmd` / `RCC_AHB1PeriphClockCmd` / `RCC_APB1PeriphClockCmd` |
| `0x08021e34` / `0x08021f84` / `0x080222fc` / `0x0802231c` | `RTC_SetTime` / `RTC_GetTime` / `RTC_WriteBackupRegister` / `RTC_ReadBackupRegister` |
| `0x08022438`–`0x0802261c` | `TIM_TimeBaseInit` / `TIM_Cmd` / `TIM_OC1Init` / `TIM_CtrlPWMOutputs` / `TIM_ITConfig` |
| `0x08022628`–`0x08022710` | `USART_Init` / `USART_Cmd` / `USART_ITConfig` |
| `0x0803a250`–`0x0803a2f8` | `SystemInit` candidate (`25 MHz` HSE / `120 MHz` SYSCLK interpretation, `FLASH->ACR = 0x703`, `SCB->VTOR = 0x08000000`); exact MCU and reachable startup path unconfirmed |

---

## 3. Core Application Subsystems

| Address | Size | Subsystem | Description |
| --- | --- | --- | --- |
| `0x08023d6c`–`0x08024098` | — | **Motion / Ramping** | Pre-computes ease-in / ease-out step-interval tables (`param_1 + 0x4c`) and iterates through ramp steps. |
| `0x08024e28` | 1464 B | **Motion / Recording** | Initializes recording state, loads 76-byte motor config from EEPROM `0x0180`, configures accel/decel ramps. |
| `0x08025644` | 2346 B | **Motion / Recording** | Recording completion & post-recording state machine (`Return Home`, `Bounce Back`, `Return & Repeat`). |
| `0x08025ae8` / `0x08025d80` | 198 / 210 B | **Motor Driver** | Updates `TIM1` prescaler/period (`100x` scaling above `0x7ff8`) and `DAC1` reference (`PA4`). |
| `0x08025f60` | 472 B | **Motor Driver** | Initializes `PA4` (`DAC1`), `PB8`–`PB14` (`GPIOB`), and `PB14` (`TIM1_CH2N` `AF1`). |
| `0x08026248`–`0x08026b08` | — | **Motor Driver** | Step execution, direction switching, and speed updates. |
| `0x0802780c`–`0x08027a30` | — | **I2C EEPROM** | High-level EEPROM read/write wrappers (`0x0000`, `0x0080`, `0x0100`, `0x0180`, `0x0580 + slot*0x80`). |
| `0x08027ac8` | 6964 B | **UI / Settings Init** | Largest function: initializes menu tables, built-in presets, and EEPROM-backed parameters. |
| `0x0802974c`–`0x080298fc` | 42 B ea | **I2C EEPROM** | Writes fixed/built-in preset slots `0x0200`–`0x0500` (`0x80` stride). |
| `0x08029aac` / `0x08029b3c` / `0x08029bb8` / `0x08029c50` / `0x08029c5c` | — | **Shutter / Sync** | Camera shutter/focus control (`PA2`, `PA9`, `PD9`, 200 ms trigger pulse). |
| `0x0802a900` / `0x0802aa1c` / `0x0802af8c` | — | **FSMC LCD Driver** | `320×240` RGB565 TFT clear, Bresenham line/rect fill, and proportional font text rendering (`0x60000000`/`0x60010000`). |
| `0x0802b394` | 92 B | **UI / Keypad** | Enables `SPI2` clock and initializes `PC0`–`PC3` (Input Pull-Up) + `PC4` (Output Low). |
| `0x0802b4f0` / `0x0802b634` / `0x0802b708` / `0x0802b8c0` | — | **I2C1 Driver** | Polling I2C1 master read/write with 16-bit addressing and 32-byte page alignment. |
| `0x0802c314` / `0x0802c3f0` | 208 / 262 B | **Sync Port** | `USART2` (`9600` baud, `PA3` RX) + 2-wire bitbang sync protocol (`PA2` TX, `PA3` RX). |
| `0x0802c638` | 216 B | **ADC1 / Battery** | Reads `PA5` (`ADC1_IN5`) with 5-sample rolling average. |
| `0x0802c784` | 112 B | **Status / Buzzer** | Pulses `PD10` for 10 ms and checks battery/ADC state. |
| `0x0802c994` / `0x0802cc64` | 730 / 120 B | **UI Input** | Button polling, 151 ms debounce, 400 ms repeat timer, dispatches events via `0x0804253c`. |
| `0x08037a14` | 536 B | **EXTI & NVIC** | Configures `EXTI` lines `1`, `11`–`15`, `17` and all NVIC IRQ priorities. |
| `0x0803a350`–`0x0803a490` | — | **TIM3–TIM5** | Periodic timer setup and stop helpers. |
| `0x0803af18` / `0x0803b5a8` / `0x0803bbbc` | — | **Factory Test** | Self-test mode: samples `ADC1` (`PA1`/`PA3`/`PA5`), exercises `GPIOB` motor pins, `DAC1` (`0xc1e`), `TIM1` (500 Hz). |
