#!/usr/bin/env python3
"""Describe Ghidra-unclassified byte ranges without asserting code/data type.

The output is a review queue: entropy and byte-pattern labels are heuristics,
not evidence that a range is code, a font, a table, or padding.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import math
from collections import Counter
from pathlib import Path


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    return -sum((n / len(data)) * math.log2(n / len(data)) for n in counts.values())


def describe(data: bytes) -> tuple[float, float, float, float, str]:
    if not data:
        return 0.0, 0.0, 0.0, 0.0, "empty"
    zero = data.count(0) / len(data)
    ff = data.count(0xFF) / len(data)
    printable = sum(0x20 <= byte <= 0x7E for byte in data) / len(data)
    printable_runs = [part.decode("ascii", "replace") for part in data.split(b"\x00") if len(part) >= 5 and all(0x20 <= x <= 0x7E for x in part)]
    if zero > 0.95:
        label = "mostly_zero_candidate"
    elif ff > 0.95:
        label = "mostly_ff_candidate"
    elif printable > 0.70:
        label = "printable_text_candidate"
    elif len(data) >= 256 and entropy(data) > 7.2:
        label = "high_entropy_asset_or_compressed_candidate"
    elif len(data) <= 4:
        label = "short_gap_review"
    else:
        label = "mixed_bytes_review"
    snippet = " | ".join(printable_runs[:3])[:180]
    return entropy(data), printable, zero, ff, label, snippet


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", type=Path)
    parser.add_argument("ranges_csv", type=Path, help="Ghidra ghidra_unclassified_ranges.csv")
    parser.add_argument("--base", type=lambda value: int(value, 0), required=True, help="Assumed loaded base")
    parser.add_argument("--output", type=Path, default=Path("analysis/generated/unclassified_triage.csv"))
    args = parser.parse_args()

    image = args.firmware.read_bytes()
    digest = hashlib.sha256(image).hexdigest()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.ranges_csv.open(newline="", encoding="utf-8") as source, args.output.open("w", newline="", encoding="utf-8") as target:
        reader = csv.DictReader(source)
        writer = csv.writer(target)
        writer.writerow(["start", "end", "length", "file_offset", "source_sha256", "entropy_bits_per_byte", "printable_ratio", "zero_ratio", "ff_ratio", "heuristic_candidate", "printable_snippets", "triage_priority"])
        total = 0
        for row in reader:
            start = int(row["start"], 0)
            end = int(row["end"], 0)
            offset = start - args.base
            length = end - start + 1
            if offset < 0 or offset + length > len(image):
                raise SystemExit(f"Range {row['start']}..{row['end']} is outside image at supplied base")
            data = image[offset:offset + length]
            ent, printable, zero, ff, label, snippet = describe(data)
            priority = "P1" if length >= 256 else "P2" if length >= 16 else "P3"
            writer.writerow([row["start"], row["end"], length, offset, digest, f"{ent:.4f}", f"{printable:.4f}", f"{zero:.4f}", f"{ff:.4f}", label, snippet, priority])
            total += length
    print(f"Reviewed {total} unclassified bytes from {args.firmware}; wrote heuristic queue to {args.output}")
    print("Candidate labels are not confirmed code/data classifications.")


if __name__ == "__main__":
    main()
