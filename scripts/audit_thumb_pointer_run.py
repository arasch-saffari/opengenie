#!/usr/bin/env python3
"""Audit one contiguous aligned run of absolute Thumb pointers against a Ghidra export.

This reports structural evidence only. A pointer run does not establish a table's
purpose or runtime reachability.
"""

import argparse
import csv
import json
import struct
from pathlib import Path


def load_addresses(path: Path) -> set[int]:
    result: set[int] = set()
    with path.open() as stream:
        for line in stream:
            try:
                result.add(int(line[:8], 16))
            except ValueError:
                continue
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("export", type=Path, help="Ghidra AuditCoverage export directory")
    parser.add_argument("--base", type=lambda value: int(value, 0), required=True)
    parser.add_argument("--start", type=lambda value: int(value, 0), required=True)
    parser.add_argument("--min-count", type=int, default=3)
    args = parser.parse_args()

    image = args.image.read_bytes()
    end = args.base + len(image)
    if args.start < args.base or (args.start - args.base) % 4:
        parser.error("--start must be in the loaded image and DWORD-aligned relative to --base")

    instructions = load_addresses(args.export / "ghidra_instructions.asm")
    functions: set[int] = set()
    with (args.export / "ghidra_functions.csv").open(newline="") as stream:
        for row in csv.DictReader(stream):
            functions.add(int(row["entry"], 16))

    references_to_start: list[dict[str, str]] = []
    with (args.export / "ghidra_references.csv").open(newline="") as stream:
        for row in csv.DictReader(stream):
            try:
                target = int(row["to"], 16)
            except ValueError:
                continue
            if target in (args.start, args.start | 1):
                references_to_start.append(row)

    entries = []
    address = args.start
    while address + 4 <= end:
        offset = address - args.base
        value = struct.unpack_from("<I", image, offset)[0]
        target = value & ~1
        if not (value & 1 and args.base <= target < end):
            break
        entries.append({
            "slot": f"0x{address:08x}",
            "value": f"0x{value:08x}",
            "target": f"0x{target:08x}",
            "instruction_start": target in instructions,
            "function_entry": target in functions,
        })
        address += 4

    if len(entries) < args.min_count:
        raise SystemExit(f"Only {len(entries)} contiguous odd in-image pointer(s); expected at least {args.min_count}")
    report = {
        "image": str(args.image),
        "image_size": len(image),
        "base": f"0x{args.base:08x}",
        "start": f"0x{args.start:08x}",
        "count": len(entries),
        "last_slot": entries[-1]["slot"],
        "first_non_pointer_slot": f"0x{address:08x}",
        "first_non_pointer_value": f"0x{struct.unpack_from('<I', image, address - args.base)[0]:08x}" if address + 4 <= end else None,
        "instruction_start_count": sum(item["instruction_start"] for item in entries),
        "function_entry_count": sum(item["function_entry"] for item in entries),
        "incoming_references_to_start": references_to_start,
        "entries": entries,
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
