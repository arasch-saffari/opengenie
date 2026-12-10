#!/usr/bin/env python3
"""Generate reproducible candidate inventories from a raw ARM firmware image.

The raw constant and MOVW/MOVT scans are heuristic and can contain false positives.
Use Ghidra xrefs and disassembly to confirm each finding before documenting it.
"""
from __future__ import annotations

import argparse
import json
import re
import struct
from collections import defaultdict
from pathlib import Path

DEFAULT_TERMS = [
    "Hall sensor 1", "Keypad test", "LED test", "Buzzer test",
    "Charger Reset", "Hard fault C handler", "Camera test",
    "Sensor 1 input", "With LANC out", "Bounce Back", "Return & Repeat",
]


def decode_movw_movt_candidates(data: bytes, base: int):
    """Find close MOVW/MOVT encodings; this does not prove register dataflow."""
    found = []
    for i in range(0, len(data) - 7, 2):
        hw1, hw2 = struct.unpack_from("<HH", data, i)
        if (hw1 & 0xFBF0) != 0xF240 or (hw2 & 0x8000):
            continue
        rd = (hw2 >> 8) & 0xF
        lo = ((hw1 & 0xF) << 12) | (((hw1 >> 10) & 1) << 11) | (((hw2 >> 12) & 7) << 8) | (hw2 & 0xFF)
        for j in range(i + 4, min(i + 20, len(data) - 3), 2):
            tw1, tw2 = struct.unpack_from("<HH", data, j)
            if (tw1 & 0xFBF0) != 0xF2C0 or (tw2 & 0x8000):
                continue
            if ((tw2 >> 8) & 0xF) != rd:
                continue
            hi = ((tw1 & 0xF) << 12) | (((tw1 >> 10) & 1) << 11) | (((tw2 >> 12) & 7) << 8) | (tw2 & 0xFF)
            found.append({"address": base + i, "movt_address": base + j, "register": f"r{rd}", "value": (hi << 16) | lo, "kind": "heuristic_movw_movt_candidate"})
            break
    return found


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("firmware", type=Path, help="Path to a local, unmodified firmware image")
    ap.add_argument("--base", type=lambda x: int(x, 0), required=True, help="Assumed load address, e.g. 0x08020000")
    ap.add_argument("--output-dir", type=Path, default=Path("analysis/generated"))
    ap.add_argument("--term", action="append", dest="terms", help="Additional string to search (repeatable)")
    args = ap.parse_args()

    image = args.firmware.read_bytes()
    out_dir = args.output_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    strings = [{"address": args.base + m.start(), "offset": m.start(), "text": m.group().decode("ascii", "replace")} for m in re.finditer(rb"[\x20-\x7e]{5,}", image)]
    (out_dir / "strings.txt").write_text("".join(f"0x{s['address']:08x}: {s['text']}\n" for s in strings), encoding="utf-8")

    # Word-aligned raw values are candidate data only; code bytes can match by chance.
    ranges = ((0x40000000, 0x40100000), (0x50000000, 0x50100000), (0x60000000, 0x60020000), (0xE000E000, 0xE0100000))
    constants = defaultdict(list)
    for off in range(0, len(image) - 3, 4):
        value = struct.unpack_from("<I", image, off)[0]
        if any(lo <= value < hi for lo, hi in ranges):
            constants[value & 0xFFFFFC00].append({"offset": off, "address": args.base + off, "value": value, "kind": "raw_word_candidate"})
    pairs = decode_movw_movt_candidates(image, args.base)
    for pair in pairs:
        if any(lo <= pair["value"] < hi for lo, hi in ranges):
            constants[pair["value"] & 0xFFFFFC00].append(pair)
    candidate_report = {
        "firmware": str(args.firmware), "sha256": __import__("hashlib").sha256(image).hexdigest(),
        "assumed_load_address": f"0x{args.base:08x}",
        "warning": "Heuristic raw-word and MOVW/MOVT candidates; confirm using instruction-aware Ghidra references.",
        "peripheral_base_candidates": {f"0x{k:08x}": v for k, v in sorted(constants.items())},
    }
    (out_dir / "peripheral_candidates.json").write_text(json.dumps(candidate_report, indent=2) + "\n", encoding="utf-8")

    terms = list(dict.fromkeys(DEFAULT_TERMS + (args.terms or [])))
    hits = []
    for term in terms:
        for item in strings:
            if term.casefold() in item["text"].casefold():
                needle = struct.pack("<I", item["address"] & 0xFFFFFFFF)
                hits.append({"term": term, "string": item, "raw_pointer_word_offsets": [m.start() for m in re.finditer(re.escape(needle), image)], "warning": "Raw pointer matches are candidates, not proven xrefs."})
    (out_dir / "string_reference_candidates.json").write_text(json.dumps(hits, indent=2) + "\n", encoding="utf-8")
    print(f"Image: {args.firmware} ({len(image)} bytes), SHA-256 {candidate_report['sha256']}")
    print(f"Assumed base: 0x{args.base:08x} (explicit input; not validated by this scanner)")
    print(f"Extracted {len(strings)} printable strings; found {len(constants)} peripheral base candidates.")
    print(f"Wrote candidate reports to {out_dir.resolve()}")


if __name__ == "__main__":
    main()
