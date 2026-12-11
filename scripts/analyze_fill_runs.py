#!/usr/bin/env python3
"""Summarize zero/0xff fill runs in a selected firmware byte range."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from collections import Counter
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--offset", type=lambda value: int(value, 0), required=True, help="Start file offset")
    parser.add_argument("--length", type=lambda value: int(value, 0), required=True)
    parser.add_argument("--base", type=lambda value: int(value, 0), required=True, help="Assumed loaded base for address display")
    parser.add_argument("--min-run", type=int, default=32)
    parser.add_argument("--output", type=Path, default=Path("analysis/generated/fill_run_summary.json"))
    args = parser.parse_args()

    data = args.image.read_bytes()
    end = args.offset + args.length
    if args.offset < 0 or args.length <= 0 or end > len(data):
        parser.error("selected range falls outside the supplied image")
    if args.min_run < 1:
        parser.error("--min-run must be positive")
    selected = data[args.offset:end]
    counts = Counter(selected)
    entropy = -sum((count / len(selected)) * math.log2(count / len(selected)) for count in counts.values())
    runs = []
    for fill in (0x00, 0xff):
        index = 0
        while index < len(selected):
            if selected[index] != fill:
                index += 1
                continue
            stop = index + 1
            while stop < len(selected) and selected[stop] == fill:
                stop += 1
            if stop - index >= args.min_run:
                file_start = args.offset + index
                runs.append({
                    "value": f"0x{fill:02x}",
                    "file_offset_start": f"0x{file_start:x}",
                    "file_offset_end_inclusive": f"0x{args.offset + stop - 1:x}",
                    "loaded_address_start_assuming_base": f"0x{args.base + file_start:08x}",
                    "length": stop - index,
                })
            index = stop

    report = {
        "image": str(args.image),
        "image_bytes": len(data),
        "image_sha256": hashlib.sha256(data).hexdigest(),
        "selected_file_offset_start": f"0x{args.offset:x}",
        "selected_file_offset_end_exclusive": f"0x{end:x}",
        "selected_loaded_address_assuming_base": f"0x{args.base + args.offset:08x}",
        "selected_bytes": len(selected),
        "assumed_loaded_base": f"0x{args.base:08x}",
        "entropy_bits_per_byte": round(entropy, 4),
        "zero_bytes": counts[0],
        "zero_ratio": round(counts[0] / len(selected), 6),
        "ff_bytes": counts[0xff],
        "ff_ratio": round(counts[0xff] / len(selected), 6),
        "min_run": args.min_run,
        "fill_runs": sorted(runs, key=lambda row: int(row["file_offset_start"], 16)),
        "warning": "Fill runs and entropy describe bytes only; they do not prove padding, assets, compression, or runtime use.",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    summary = {key: value for key, value in report.items() if key != "fill_runs"}
    summary["reported_fill_run_count"] = len(runs)
    summary["largest_fill_runs"] = sorted(runs, key=lambda row: row["length"], reverse=True)[:10]
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
