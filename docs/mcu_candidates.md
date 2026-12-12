# MCU candidates for the original Genie G01

## Conclusion

The stock v2.8.4 image most strongly points to an **STM32F2 target**, specifically the `STM32F205/F207/F215/F217` group described by RM0033. The clock startup matches ST's published 120 MHz STM32F2 configuration, and the vector-table shape favors the same family. A physically compatible STM32F4 running code built for the common subset, particularly `STM32F405/F407/F415/F417`, remains possible. The image does not establish a specific part, package, flash density, or board revision.

The owner-reported stock update and About screen tie this firmware version and build date to the G01 unit. No chip identification was read from the unit. See the [device record](recovery_gate.md#device-and-update-record).

## Evidence from the reference run

Input: `Genie_v2.8.4.bin`, SHA-256 `44633beddd4052cc2c8371424a485c3014df77911cc5300c1c98204e170db11d`. The hash matches the existing [Ghidra 12.2 reference listing](analysis_status.md#reference-run-at-0x08008000-2026-12-11). Addresses below assume static base `0x08008000`. The three clock/reset functions had 164 matching instruction starts (390 bytes) between this listing and GNU ARM objdump 2.47.20260726.

| Firmware evidence | Interpretation |
| --- | --- |
| Reset calls `0x0802221c` from `0x08021b54` (file offset `0x19b54`). With HSE ready, `0x080222b0` writes literal `0x05403c19` from `0x080222f4` (offset `0x1a2f4`) to `RCC_PLLCFGR` at `0x40023804`. The clock-query routine loads its nominal HSE value, 25 MHz, from `0x08009c74` (offset `0x1c74`). | HSE feeds the PLL with M=25, N=240, P=2 and Q=5. The configured clocks are nominally 120 MHz SYSCLK/HCLK, 30 MHz APB1, 60 MHz APB2 and a 48 MHz PLLQ output. The APB divider writes are at `0x080222a6` and `0x080222ae`. These are firmware settings, not measured frequencies. |
| `0x080222c8` writes `0x703` to `FLASH_ACR` (`0x40023c00`) before switching to PLL at `0x080222d8`. | Prefetch, instruction cache, data cache and three wait states agree with ST's published STM32F2 example. The exact clock tuple, prescalers and Flash settings together are stronger targeting evidence than a 120 MHz clock alone. [ST AN3427, p. 20](https://www.st.com/resource/en/application_note/dm00033267-migrating-a-microcontroller-application-from-stm32f1-to-stm32f2-series-stmicroelectronics.pdf#page=20) |
| The 97-word candidate vector table has 16 core slots and 81 external slots. At file offset `0x180`, the IRQ 80 entry is `0x08021ba5`. The following word at `0x184` is zero and the listing starts decoding code at `0x188`. | The table fits the STM32F2 external IRQ interval through IRQ 80. The F407 definition adds FPU IRQ 81, for which the image has no nonzero vector at `0x184`. This favors an F2 build. An M4 running code built for the common subset could leave that interrupt unused. [ST F207 IRQ definitions](https://github.com/STMicroelectronics/cmsis-device-f2/blob/master/Include/stm32f207xx.h) · [ST F407 IRQ definitions](https://github.com/STMicroelectronics/cmsis-device-f4/blob/master/Include/stm32f407xx.h) |
| The reset handler loads MSP with `0x20020000` at `0x08021b80` (offset `0x19b80`). Its application initialization target `0x08021aa8` starts with a push. | Startup uses stack memory just below `0x20020000`, consistent with the end of 128 KiB of SRAM from `0x20000000`. This also fits the main SRAM of the F405/F407/F415/F417 group, whose extra CCM is at `0x10000000`. It does not show that the device lacks additional RAM. [ST RM0090, memory architecture](https://www.st.com/resource/en/reference_manual/rm0090-stm32f405-415-stm32f407-417-stm32f427-437-and-stm32f429-439-advanced-arm-based-32-bit-mcus-stmicroelectronics.pdf#page=68) |
| Ghidra links byte stores at `0x08011e14/16` to `0x60000000` and byte loads at `0x08011e18/1a` to `0x60010000`. | These LCD accesses are consistent with an FSMC-capable part and package. They do not determine the physical bus width or pinout. Within the F2 group they rule against the 64-pin F205/F215 variants that lack an available FSMC interface. The active stack also rules against the documented F205 density variants with only 64 or 96 KiB of system SRAM. The candidate image end `0x0803c278` requires at least 256 KiB of flash **if** mapped contiguously at the stated base. [ST F205/F207 datasheet](https://www.st.com/resource/en/datasheet/stm32f205vg.pdf#page=14) · [ST F215/F217 datasheet](https://www.st.com/resource/en/datasheet/stm32f215rg.pdf#page=15) |

## Variant checks with the enclosure closed

The v2.8.4 application has a nonzero vector in every external slot through IRQ 80. The Ethernet, DCMI, CRYP and HASH/RNG slots (61, 62, 78, 79 and 80) all point to `0x08021ba5`. The reference listing shows a branch to itself at `0x08021ba4`, so these entries establish placeholder coverage only.

| ST startup template | Empty slots within IRQ 0–80 |
| --- | --- |
| F205 | 61, 62, 78, 79 |
| F207 | 79 |
| F215 | 61, 62, 78 |
| F217 | None |
| Generic STM32F2 template dated 2011-04-18 | None |

The historical generic template creates the same pattern as the F217-specific template. The pattern therefore cannot distinguish the four F2 candidates. The current F405/F407/F415/F417 templates have corresponding entries in IRQ 0–80 and also include FPU IRQ 81. [Current ST F2 templates](https://github.com/STMicroelectronics/cmsis-device-f2/tree/master/Source/Templates/gcc) · [Historical generic ST template](https://shequ.stmicroelectronics.cn/thread-632240-1-1.html) · [Current ST F4 templates](https://github.com/STMicroelectronics/cmsis-device-f4/tree/master/Source/Templates/gcc)

In the 27,499 records of the reference run's `ghidra_references.csv`, the numeric destinations did not fall within any of these register ranges: Ethernet `[0x40028000, 0x4002a000)`, DCMI `[0x50050000, 0x50050400)`, CRYP/HASH `[0x50060000, 0x50060800)`, GPIO F–I `[0x40021400, 0x40022400)`, and FSMC control registers `[0xa0000000, 0xa0001000)`. This leaves computed accesses and bootloader code outside the check. The F205/F207 datasheet lists FSMC A16 (PD11) for LQFP100 and limits its Bank 1 interface to multiplexed NE1. The application LCD addresses alone leave the bus mode and package unresolved. [ST RM0033 memory map](https://www.st.com/resource/en/reference_manual/cd00225773.pdf#page=51) · [ST F205/F207 FSMC restrictions](https://www.st.com/resource/en/datasheet/stm32f205vg.pdf#page=14) · [ST F205/F207 pin table](https://www.st.com/resource/en/datasheet/stm32f205vg.pdf#page=58)

Two independent file versions from a [third-party firmware mirror](https://www.graemesimpsonphotography.co.uk/index.php/2023/10/15/syrp-genie-firmware-2-8-0/) give the same result. Python 3.9.6 read the first 97 little-endian 32-bit words from each binary, checked the next word at `0x184`, and searched each full image for the little-endian words `0x05403c19` (the v2.8.4 PLL configuration), `0xe0042000` (DBGMCU ID register address), and `0x1fff7a22` (F2 flash-size register address). The five listed vectors share one destination in each version. The PLL word occurs in both archived files, and both register-address words are absent. This is a byte comparison. The archived copies were inspected in memory and were not tested on the G01.

| Archived application | Bytes | Reset vector | Shared vector for IRQ 61/62/78/79/80 | PLL word file offset | SHA-256 |
| --- | ---: | --- | --- | --- | --- |
| v2.6.2 | 211100 | `0x0801b635` | `0x0801b68d` | `0x13c90` | `c4769e48601fe276061295342cf6324355366e3cbdc2e7e193c64c5428252b90` |
| v2.8.0 | 214348 | `0x08022105` | `0x08022155` | `0x1a8a4` | `6e70eaeaac5fad0ea7f410a8071b6c3cd64229db50af47af1d6b4265091d4466` |

Both images populate external IRQ 0–80 and have zero at file offset `0x184`.

## Limits and how to resolve them

- The reference export contains no resolved references to `DBGMCU_IDCODE` (`0xe0042000`), `SCB_CPUID` (`0xe000ed00`, offset zero), or `CPACR` (`0xe000ed88`). The SCB base does appear as a literal for other registers, including the VTOR store at `0x0802228e`. A raw little-endian word search found no `0xe0042000` or `0xe000ed88`, and none of the 59,526 listed instruction mnemonics began with `v` (the VFP mnemonic prefix). These are bounded negative checks against the application listing and image. They leave computed references, unclassified regions and the separate bootloader open. A Cortex-M4 can run without using its FPU.
- Nothing in the examined paths distinguishes F205 from F207, F215 or F217 by actual use of their differentiating peripherals. Do not select a suffix or pin map from the clock setup. A legible part marking or trustworthy board documentation can establish it. If a verified read-only debug route becomes available, `DBGMCU_IDCODE & 0x0fff` distinguishes the RM0033 group (`0x411`) from F405/F407/F415/F417 (`0x413`). Each code represents a group. [ST RM0033, DBGMCU ID](https://www.st.com/resource/en/reference_manual/rm0033-stm32f205xx-stm32f207xx-stm32f215xx-and-stm32f217xx-advanced-armbased-32bit-mcus-stmicroelectronics.pdf#page=1307) · [ST RM0090, DBGMCU ID](https://www.st.com/resource/en/reference_manual/rm0090-stm32f407-advanced-armbased-32bit-mcus-stmicroelectronics.pdf#page=1693)
- HW-01 still needs a board and part identification. HW-02 still needs the actual flash destination and a recovery route from a non-starting app. The static candidate list leaves the [recovery gate](recovery_gate.md) closed.
- The owner's working G01 will stay closed. A photo of a production G01 board with a readable chip marking and board revision, or matching board documentation, could resolve HW-01 without opening this unit. The stock USB-stick update is documented, but no external readout of the internal MCU identity has been established.

## Public hardware references

The [G01 user manual](https://www.manualzz.com/doc/7107461/syrp-g01-genie-user-manual) names the model and reports FCC Part 15 Subpart B compliance. The manual and [SY0030-0001 product listing](https://www.manfrotto.com/ca-en/genie-sy0030-0001/) provide no MCU part number. A web and image search for G01 teardowns, repair photos and compliance exhibits did not yield an identifiable production board with a readable MCU marking. The available [Syrp ESP32-PICO module schematic](https://fccid.io/m/3ec2c16e33f3a5b685c229f1470a6869fd5d17a95b2f5ad6a261eeb72f660b25.pdf#page=18) documents a separately identified radio module; it supplies no G01 mainboard identification.

Syrp's [US20140226963A1 patent application](https://patents.google.com/patent/US20140226963A1/en) describes a display PCB (501) and a base power PCB (502) in figures 4 and 5, with a generic microcontroller in the description. Its four Hall sensors (506) are positioned for identification of the attached movement assembly. These are prototype/design references. The production board layout and installed part remain open.

## Reproduce the instruction check

```sh
python3 scripts/crosscheck_thumb_objdump.py Genie_v2.8.4.bin \
  analysis/generated/reference-2026-12-11 --base 0x08008000 \
  --entries 0x08009be0,0x0802221c,0x08021b54 \
  --objdump "$(command -v arm-none-eabi-objdump)" \
  --summary-only --output analysis/generated/mcu-thumb-crosscheck.json
```
