# Syrp Genie v1 Firmware Architecture (`Genie_v2.8.4.bin`)

> **Addressing note:** This document's legacy code addresses and region candidates were recorded under base `0x08020000`. Static evidence now favors `0x08008000`; translate legacy displayed addresses by subtracting `0x18000`, or use the file offsets wherever given. The physical updater target is still unverified. See [address-base comparison](base_address_comparison.md).

## 1. Binary observations and current hypotheses

| Property | Value | Notes |
| --- | --- | --- |
| Filename | `Genie_v2.8.4.bin` | Official v2.8.4 firmware |
| Size | `213,624` bytes (`0x34278`) | Raw ARM image with no evident outer container/header; load mapping remains a hypothesis |
| Architecture | ARM Thumb code, little-endian interpretation | Exact Cortex-M/STM32 part not established |
| Best-supported static mapping | `0x08008000` | Strong code/data consistency; updater destination and actual device map unverified |
| End Address | `0x0803C278` | Exclusive address under the current static mapping |
| First image word | `0x20000400` | Candidate initial MSP; startup later loads `0x20020000`; MCU SRAM bounds remain unconfirmed |
| Reference Ghidra listing | See [analysis status](analysis_status.md) | Coverage and reproducibility details |
| Build Timestamp | `Mar 27 2019 13:18:01` | Embedded `v2.8.4` build date/time strings |
| Full-file CRC32 | `0xae8f7ab6` | Trailing 4 bytes are `0x00000000` |

### Reset-time initialized data and other raw-image regions
- File offsets `0x2b828..0x34277` (`0x8a50` bytes): exact reset-time initializer source copied to RAM `0x20000000..0x20008a4f`; it includes globals, tables and likely runtime resources whose finer semantics are still under review.
- The 89-entry Thumb jump table at loaded `0x0802d088..0x0802d139`, the formatter's `10^0..10^24` doubles, and a 257-byte libc character-class table have bounded structural evidence.
See [coverage triage](coverage_triage.md) for the residual queue.

The historical coarse entropy-window labels were based on the old `0x08020000` mapping and are not section boundaries; the reset copy loop now provides a stronger initializer span. See [verified static data layout](data_layout.md).

## 2. MCU / address-map hypothesis

The [MCU candidate review](mcu_candidates.md) favors a firmware build for STM32F205/F207/F215/F217 based on the 120 MHz clock setup and vector layout. Compatible STM32F4 parts remain possible. The installed MCU and board revision are still open. The peripheral bases below describe the common register-map evidence.

- `RCC` at `0x40023800` (with `RCC_GetClocksFreq` at `0x08021be0` using `PLLM`, `PLLN`, `PLLP` bitfields)
- `GPIOA`–`GPIOE` at `0x40020000`–`0x40021000`
- `TIM1` (`0x40010000`), `TIM8` (`0x40010400`), `TIM2`–`TIM5` (`0x40000000`–`0x40000c00`)
- `USART1` (`0x40011000`), `USART2` (`0x40004400`)
- `I2C1` (`0x40005400`), `ADC1` (`0x40012000`), `DAC` (`0x40007400`), `PWR` (`0x40007000`), `RTC` (`0x40002800`)
- `USB_OTG_FS` (`0x50000000`)

## 3. Standard Peripheral Library-like routines (candidate names)

Several routines resemble STMicroelectronics' STM32F2xx/F4xx Standard Peripheral Library helpers. Names below are static-analysis labels inferred from code shape and constants; they do not prove the exact chip, linked library version or vendor source:

| Address | Identified SPL Function |
| --- | --- |
| `0x080216ac` | `DAC_Cmd` / `DAC_Init` helper |
| `0x080216d4` | `DAC_SetChannel1Data` |
| `0x08021870` | `GPIO_Init(GPIO_TypeDef*, GPIO_InitTypeDef*)` |
| `0x0802192c` | `GPIO_SetBits` |
| `0x08021930` | `GPIO_ResetBits` |
| `0x08021934` | `GPIO_WriteBit` |
| `0x08021948` | `GPIO_PinAFConfig` |
| `0x08021b54` | `I2C_ClearFlag` |
| `0x08021bb0` | `PWR_BackupAccessCmd` |
| `0x08021be0` | `RCC_GetClocksFreq` |
| `0x08021cc0` | `RCC_APB2PeriphClockCmd` |
| `0x08021cf0` | `RCC_AHB1PeriphClockCmd` |
| `0x08021d08` | `RCC_APB1PeriphClockCmd` |
| `0x08021e34` | `RTC_SetTime` |
| `0x08021f84` | `RTC_GetTime` |
| `0x08022438` | `TIM_TimeBaseInit` |
| `0x08022500` | `TIM_Cmd` |
| `0x0802251c` | `TIM_OC1Init` |
| `0x080225c8` | `TIM_CtrlPWMOutputs` |
| `0x08022628` | `USART_Init` |
| `0x080226ec` | `USART_Cmd` |
| `0x08022710` | `USART_ITConfig` |

## 4. Notable UI & Motion Strings Present in v2.8.4

The following strings are present in plaintext in `Genie_v2.8.4.bin`:
- `Post recording` (`0x08049b60`), `Post Recording: Return Home` (`0x0804a2b0`), `Post Recording: Turn Off` (`0x0804a284`)
- `Return home` (`0x08049b98`), `Return & Repeat` (`0x08049ba4`), `Bounce Back` (`0x08049bb4`)
- `Number of repeats` (`0x08049bcc`), `Unlimited` (`0x08049bc0`), `%d / Unlimited` (`0x0804a2a0`), `Repeat delay`
- `Timelapse settings`, `Panorama settings`, `Genie settings`, `Save as new preset`
- `Genie Mini Battery: `, `Genie Mini Frimware: `
- `Motor turned 180?` (`0x0804af08`), `Motor turned 360?` (`0x0804af4c`)

## 5. Selected subsystem observations

The subsystem roles below are interpretations of static code paths under the provisional base. They have not been correlated against a measured board and must not be used as pin-driving instructions.

### Motion and ramping candidates (`0x08023d6c`–`0x08026b08`)
- `FUN_08023d6c`: Pre-computes a step-interval lookup table (`param_1 + 0x4c`) for `N` acceleration/deceleration steps (`param_1 + 0x30`), supporting both ease-in (`param_1 + 8 == 1`) and ease-out (`param_1 + 8 == 0`).
- `FUN_08023fe8` / `FUN_08024028` / `FUN_08024068` / `FUN_08024098`: Iterator helpers over the pre-computed ramp table (init, fetch next interval, check completion).
- `FUN_08024e28`: Recording setup entry point. Reads the 76-byte (`0x4c`) hardware/motor config from I2C EEPROM `0x0180` (`FUN_08027888`) and initializes two ramp objects: acceleration (`param_1 + 0x60`) and deceleration (`param_1 + 0x470`).
- `FUN_08025644`: Recording completion / post-recording handler (`Return Home`, `Bounce Back`, `Return & Repeat`).
- `FUN_08025f60` / `FUN_08025ae8` / `FUN_08025d80` / `FUN_08026b08`: Motor driver control (`TIM1` prescaler/period scaling with `100x` range switch above `0x7ff8`, `DAC1` analog current reference, `GPIOB` enable/direction).

### Input and debounce candidates (`0x0802c994`, `0x0802cc64`, `0x08037a14`)
- `FUN_08037a14`: Configures `EXTI` lines `1`, `11`, `12`, `13`, `14`, `15`, and `17` (RTC Alarm) and sets NVIC priorities for `EXTI1`, `EXTI15_10`, `TIM1_UP_TIM10`, `TIM3`, `TIM4`, `TIM5`, `TIM8_TRG_COM_TIM14`, `RTC_Alarm`, and `OTG_FS`.
- `FUN_0802c994` / `FUN_0802cc64`: Polls/debounces button states (151 ms / `0x97` debounce window, 400 ms repeat delay) and dispatches UI event codes via `FUN_0804253c`.

### Factory-test and calibration candidates (`0x0803af18`–`0x0803bbbc`)
- `FUN_0803af18`: Initializes `PA1`, `PA3`, `PA5` as analog inputs (`GPIO_Pin_1 | 3 | 5` = `0x2a`), drives `PA9` high, samples `ADC1` Channels `5`, `1`, and `3`, and renders diagnostics on screen (`FUN_0802af8c`).
- `FUN_0803b5a8` / `FUN_0803bbbc`: Exercises all `GPIOB` motor control pins from the EEPROM struct, sets `DAC1` (`0xc1e`), drives `TIM1` at 500 Hz, and updates `RTC_BKP_DR1` (`0x4291`) and `RTC_BKP_DR3` (`0x208`).

### Display-driver candidate (`0x0802a900`–`0x0802af8c`)
- Uses **FSMC Bank 1** (`0x60000000` command, `0x60010000` data via `A16` RS/DC) in 8-bit 8080 parallel mode to drive a **320×240 (`0x12c00` pixels) RGB565 TFT-LCD**.
- A branch controlled by `0x200097e8` selects `0x2c` or `0x22`. Those commands are consistent with ILI9341 and ILI9325/SSD1289-style controllers respectively. The controller part and board revisions remain unverified.

> This legacy catalogue still displays `0x08020000`-based addresses. Translate by subtracting `0x18000` for the current static mapping, or prefer raw file offsets. Physical updater placement, several function boundaries and runtime roles remain unconfirmed.
