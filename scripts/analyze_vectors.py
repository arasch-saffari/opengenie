#!/usr/bin/env python3
"""Inspect a candidate Cortex-M vector table in a raw firmware image.

A table's presence and the meaning of its first words are not validated merely
by looking like vectors. Confirm the selected image base and reset path in Ghidra.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import struct
from pathlib import Path

CORTEX = ["Initial_SP", "Reset", "NMI", "HardFault", "MemManage", "BusFault", "UsageFault", "Reserved_7", "Reserved_8", "Reserved_9", "Reserved_10", "SVC", "DebugMon", "Reserved_13", "PendSV", "SysTick"]
IRQS = "WWDG PVD TAMP_STAMP RTC_WKUP FLASH RCC EXTI0 EXTI1 EXTI2 EXTI3 EXTI4 DMA1_Stream0 DMA1_Stream1 DMA1_Stream2 DMA1_Stream3 DMA1_Stream4 DMA1_Stream5 DMA1_Stream6 ADC CAN1_TX CAN1_RX0 CAN1_RX1 CAN1_SCE EXTI9_5 TIM1_BRK_TIM9 TIM1_UP_TIM10 TIM1_TRG_COM_TIM11 TIM1_CC TIM2 TIM3 TIM4 I2C1_EV I2C1_ER I2C2_EV I2C2_ER SPI1 SPI2 USART1 USART2 USART3 EXTI15_10 RTC_Alarm OTG_FS_WKUP TIM8_BRK_TIM12 TIM8_UP_TIM13 TIM8_TRG_COM_TIM14 TIM8_CC DMA1_Stream7 FSMC SDIO TIM5 SPI3 UART4 UART5 TIM6_DAC TIM7 DMA2_Stream0 DMA2_Stream1 DMA2_Stream2 DMA2_Stream3 DMA2_Stream4 ETH ETH_WKUP CAN2_TX CAN2_RX0 CAN2_RX1 CAN2_SCE OTG_FS DMA2_Stream5 DMA2_Stream6 DMA2_Stream7 USART6 I2C3_EV I2C3_ER OTG_HS_EP1_OUT OTG_HS_EP1_IN OTG_HS_WKUP OTG_HS DCMI CRYP HASH_RNG FPU".split()

def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("firmware", type=Path)
    ap.add_argument("--base", type=lambda s: int(s, 0), required=True, help="Assumed image load address")
    ap.add_argument("--vector-offset", type=lambda s: int(s, 0), default=0, help="Candidate vector table offset within the file")
    ap.add_argument("--output", type=Path, help="Optional JSON output path")
    args = ap.parse_args()
    data = args.firmware.read_bytes()
    off = args.vector_offset
    if off < 0 or off + 4 > len(data):
        ap.error("vector offset is outside the image")
    count = min(len(CORTEX) + len(IRQS), (len(data) - off) // 4)
    words = struct.unpack_from("<" + "I" * count, data, off)
    sp = words[0]
    report = {"image": str(args.firmware), "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "assumed_load_address": f"0x{args.base:08x}", "candidate_vector_file_offset": off, "candidate_vector_address": f"0x{args.base + off:08x}", "initial_sp": f"0x{sp:08x}", "vectors": []}
    image_end = args.base + len(data)
    for index, value in enumerate(words):
        if index < 16:
            name = CORTEX[index]
        else:
            irq = index - 16
            name = f"IRQ{irq:02d} ({IRQS[irq] if irq < len(IRQS) else 'unknown'})"
        target = value & ~1
        mapped = args.base <= target < image_end
        record = {"index": index, "file_offset": off + index * 4, "name": name, "value": f"0x{value:08x}"}
        if index == 0:
            record["classification"] = "candidate_stack_pointer"
        elif value == 0:
            record["classification"] = "zero_or_reserved"
        else:
            record.update({"target": f"0x{target:08x}", "thumb_bit": bool(value & 1), "target_in_assumed_image": mapped, "classification": "candidate_code_pointer" if mapped else "outside_assumed_image_or_not_code"})
        if index < 16 or value != 0:
            report["vectors"].append(record)
    print(f"Image: {args.firmware} ({len(data)} bytes), SHA-256 {report['sha256']}")
    print(f"Candidate vector table: file+0x{off:x}, assumed address 0x{args.base + off:08x}")
    print("This script does not prove that the selected bytes are the active vector table.")
    for v in report["vectors"]:
        print(f"[{v['index']:3}] +0x{v['file_offset']:04x} {v['name']:<28} {v['value']}  {v.get('classification','')}")
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

if __name__ == "__main__":
    main()
