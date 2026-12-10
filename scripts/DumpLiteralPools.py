#!/usr/bin/env python3
"""Map Ghidra DAT_* literal names in a decompilation to words in a raw image.

This maps storage locations to raw values. It cannot determine whether Ghidra's
DAT_ name is a literal pool or prove that machine code uses the value as a pointer.
"""
from __future__ import annotations
import argparse
import re
import struct
from pathlib import Path

PERIPHS = {0x40000000:"TIM2",0x40000400:"TIM3",0x40000800:"TIM4",0x40000C00:"TIM5",0x40001000:"TIM6",0x40001400:"TIM7",0x40002800:"RTC",0x40002C00:"WWDG",0x40003000:"IWDG",0x40004400:"USART2",0x40004800:"USART3",0x40005400:"I2C1",0x40007000:"PWR",0x40007400:"DAC",0x40010000:"TIM1",0x40010400:"TIM8",0x40011000:"USART1",0x40012000:"ADC1",0x40013800:"SYSCFG",0x40013C00:"EXTI",0x40020000:"GPIOA",0x40020400:"GPIOB",0x40020800:"GPIOC",0x40020C00:"GPIOD",0x40021000:"GPIOE",0x40023800:"RCC",0x40026000:"DMA1",0x40026400:"DMA2",0x50000000:"USB_OTG_FS"}

def main() -> None:
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("firmware", type=Path)
    ap.add_argument("decompilation", type=Path)
    ap.add_argument("--base", type=lambda s:int(s,0), required=True)
    args=ap.parse_args()
    data=args.firmware.read_bytes(); src=args.decompilation.read_text(encoding="utf-8", errors="replace")
    names=sorted(set(re.findall(r"DAT_([0-9a-fA-F]{8})", src)))
    print(f"Candidate literal locations in {args.decompilation}: {len(names)}")
    for name in names:
        address=int(name,16); offset=address-args.base
        if offset < 0 or offset > len(data)-4:
            continue
        value=struct.unpack_from("<I",data,offset)[0]; peripheral=PERIPHS.get(value & 0xFFFFFC00)
        if peripheral:
            print(f"DAT_{name} -> raw value 0x{value:08x} ({peripheral} + 0x{value & 0x3ff:03x}); candidate only")

if __name__ == "__main__": main()
