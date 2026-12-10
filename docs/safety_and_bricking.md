# Safety, Anti-Bricking & Hardware Protection Guide

Before building or flashing any custom firmware onto the **Syrp Genie v1**, review every item below. The notes below mix code observations, interpretations and unverified hardware assumptions. Check [analysis method](analysis_method.md) before treating any item as a confirmed device fact.

---

## 1. Clock and flash observations (part identification pending)

A code region around `0x0803a250` contains clock/flash-looking register operations under the provisional `0x08020000` base. The existing Ghidra label and register interpretation require instruction-level revalidation:
- **MCU family:** STM32F2/F4-like peripheral map is an inference; exact MCU unknown
- **Possible HSE:** 25 MHz based on the current interpretation of constants; not hardware-confirmed
- **PLL fields:** the current interpretation of `0x05403c19` suggests `PLLM=25`, `PLLN=240`, `PLLP=2`, `PLLQ=5`; verify the correct part and code flow first
- **Flash ACR candidate:** `0x0703`; meaning depends on exact MCU and verified register write.
- **Watchdogs:** the earlier raw scan did not identify obvious accesses; absence is not confirmed until instruction-aware whole-image coverage is complete.

> [!WARNING]
> Setting `SYSCLK` to 120 MHz without first writing `3` Wait States to `FLASH->ACR` will cause immediate HardFaults/BusFaults. Conversely, altering `PLLQ` away from 48 MHz will break USB.

---

## 2. Soft-Brick Risks & Prevention

1. **Never overwrite the Factory Bootloader (`0x08000000`–`0x0801FFFF`)**
   - Always link OpenGenie firmware to **`0x08020000`** (Sector 5+).
   - When using an SWD programmer (ST-Link), **never** run a full chip erase (`mass erase`) unless you have already dumped Sectors 0–4 (`0x08000000`–`0x0801FFFF`) to disk as a backup.
2. **USB Update Recovery**
   - If custom firmware flashed via the USB stick fails to boot or hangs before initializing USB/UI, the factory bootloader (`Back + OK` at power-on) should still be intact as long as Sectors 0–4 were untouched — **provided** the bootloader itself does not require an app-side trigger.
   - **Rule:** Obtain an **ST-Link V2** (~5–10 €) and verify SWD connection + bootloader backup **before** flashing experimental firmware.
3. **Never Reconfigure SWD Debug Pins (`PA13`, `PA14`)**
   - Keep `PA13` (`SWDIO`) and `PA14` (`SWCLK`) in their default Alternate Function (`AF0`) debug state. Reconfiguring them as GPIO/outputs locks out normal SWD attachment (requiring `Connect Under Reset` via `NRST`).
   - Avoid entering `STOP`/`STANDBY` low-power modes during early development without keeping `DBGMCU` active or providing a reliable wake button.
4. **Watch `RTC_BKP_DR2` (`0x4555` Flag in `0x08027a80`)**
   - `FUN_08027a80` writes `0x4555` to `RTC_BKP_DR2` (survives warm resets). Custom firmware should not write arbitrary magic values to `RTC` backup registers until the factory bootloader's handling of `RTC_BKP_DR2` is confirmed.
5. **Never Write to Internal Flash (`FLASH->CR` / Option Bytes)**
   - `Genie_v2.8.4.bin` only accesses `FLASH->ACR` (`0x40023c00`) during `SystemInit` (`0x0803a2f8`). Custom firmware must **never** touch `FLASH->OPTCR` (Option Bytes / Readout Protection `RDP`) or erase/program Flash sectors—setting `RDP Level 2` permanently disables SWD and bricks the MCU forever.

---

## 3. External EEPROM & Calibration Data Risk (New Finding)

- **8 KB I2C EEPROM (`I2C1`, 32-byte pages in `0x0802b8c0`):**
  - During startup, `FUN_08027888` reads **76 bytes (`0x4c`) from EEPROM address `0x0180`** to configure the `GPIOB` motor driver pins/hardware parameters.
  - **Risk:** Writing to the I2C EEPROM (especially `0x0000`–`0x0200`) from experimental firmware can **corrupt factory hardware/motor calibration data**, breaking even the original Syrp firmware if you later revert.
  - **Mitigation:** Dump the entire 8 KB I2C EEPROM (`0x0000`–`0x1FFF`) before writing anything to it, and treat `0x0000`–`0x0200` as strictly **read-only**.

---

## 4. Electrical & Hardware Damage Risks

1. **Motor Driver Current & Enable (`PA4` DAC1 + `PB8`–`PB14` + `PB14` TIM1_CH2N)**
   - `PA4` (`DAC_OUT1`) sets the motor driver's analog current/reference level, and `PB8`–`PB14` control enable, direction, and stepping mode.
   - **Risk:** Driving `DAC_OUT1` to full scale (`4095`) while the motor is enabled and stalled can overheat the motor driver IC or motor windings.
   - **Mitigation:** Start with `PB10` / driver enable **disabled** at boot; initialize `DAC_OUT1` to `0` (or the verified low idle value) before enabling the driver; always disable the driver when idle (`STOP` / pause).
2. **GPIO Push-Pull Contention (Pin Short-Circuit)**
   - **Risk:** Configuring a pin connected to an external output IC (e.g., button matrix, encoder, USB VBUS sense, battery charger status) as a Push-Pull Output (`GPIO_Mode_OUT`) can cause >25 mA short-circuit currents and damage the STM32 I/O cell.
   - **Mitigation:** Leave every unverified GPIO pin in **`GPIO_Mode_IN` (floating/Hi-Z)** until its exact PCB direction and pull-up/down state is confirmed in `Genie_v2.8.4.bin` or with a multimeter.
3. **Camera Shutter / Sync Port (`PA2`, `PA9`, `USART2`)**
   - `PA2` and `PA9` drive shutter/sync lines (optocouplers/transistors). Never drive unknown sync pins high/low continuously without verifying whether they are active-high or active-low optocoupler inputs.
4. **Mechanical End-Stop Collisions**
   - Because the Genie v1 linear carriage has no physical limit switches, firmware bugs in step counting or uncalibrated moves will drive the carriage into the slider end-stops.
   - **Mitigation:** Implement software A–B limits (`0 <= pos <= pos_max`), ramp down before limits, and monitor `ADC1` (`PA1`, `PA3`, `PA5`) + encoder stall detection to cut motor drive immediately on obstruction.

---

## 5. Safe Boot Pin State Checklist (Pre-Firmware Rules)

| Pin / Bus | Safe Boot State | Reason |
| --- | --- | --- |
| `PA13` (`SWDIO`), `PA14` (`SWCLK`) | **Default AF0 (SWD)** | Never reconfigure; keeps ST-Link recovery accessible |
| `PA1`, `PA3`, `PA5` | **Analog (`Mode=3`)** | Multi-channel `ADC1` inputs (battery/rails/sensors) |
| `PA4` (`DAC_OUT1`) | **Analog, value `0`** | Prevents motor driver overcurrent at boot (factory test uses up to `0xc1e`) |
| `PC0`–`PC3` | **Input Pull-Up** | Verified button/keypad inputs (`0x0802b394`) |
| `PB10` (Driver Enable) | **Output LOW / Disabled** | Enable motor driver only after `DAC1` and `TIM1` are configured |
| `PB8`–`PB14` (Motor Ctrl) | **Input (Hi-Z) until mapped** | Avoid driving wrong microstep/dir lines until EEPROM `0x0180` layout is verified |
| `GPIOC` / `GPIOE` (LCD/Keys) | **Input (Hi-Z) until mapped** | Prevents push-pull contention against buttons/LCD before pin-by-pin verification |
| `I2C1` EEPROM (`0x0000`–`0x0200`) | **Strictly Read-Only** | Protects 76-byte factory hardware/motor config at `0x0180` |
| `FLASH->CR` / `OPTCR` | **Do Not Touch** | Prevents accidental bootloader erase or permanent `RDP Level 2` brick |
