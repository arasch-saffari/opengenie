#!/usr/bin/env python3
"""Find earlier Ghidra instruction listings that overlap fresh unclassified ranges.

An overlap measures disagreement between listings only; it does not prove that
the previous project's decode is code or that its instruction boundaries are
correct.
"""
from __future__ import annotations

import argparse
import csv
import re
from collections import Counter
from pathlib import Path

INSTRUCTION_RE = re.compile(r"^([0-9a-fA-F]{8,16})\s+((?:[0-9a-fA-F]{2}\s+)+)")


def read_instructions(path: Path) -> list[tuple[int, int]]:
    result = []
    for line in path.read_text(encoding="utf-8").splitlines():
        match = INSTRUCTION_RE.match(line)
        if match:
            result.append((int(match.group(1), 16), len(bytes.fromhex(match.group(2)))))
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fresh_ranges", type=Path, help="Fresh ghidra_unclassified_ranges.csv")
    parser.add_argument("previous", type=Path, help="Previous AuditCoverage export directory")
    parser.add_argument("--output", type=Path, default=Path("analysis/generated/ghidra_unclassified_overlay.csv"))
    parser.add_argument("--top-functions", type=int, default=5)
    args = parser.parse_args()

    with args.fresh_ranges.open(newline="", encoding="utf-8") as handle:
        gaps = list(csv.DictReader(handle))
    with (args.previous / "ghidra_functions.csv").open(newline="", encoding="utf-8") as handle:
        functions = list(csv.DictReader(handle))
    function_bodies = []
    has_exact_bodies = True
    for function in functions:
        encoded = function.get("body_ranges", "").strip()
        if encoded:
            body = [
                (int(bounds.split("-", 1)[0], 16), int(bounds.split("-", 1)[1], 16) + 1)
                for bounds in encoded.split(";") if bounds
            ]
        else:
            has_exact_bodies = False
            body = [(int(function["min"], 16), int(function["max"], 16) + 1)]
        function_bodies.append(body)
    instructions = read_instructions(args.previous / "ghidra_instructions.asm")
    rows = []
    for gap in gaps:
        start, end = int(gap["start"], 16), int(gap["end"], 16) + 1
        gap_len = end - start
        overlap_bytes = 0
        instruction_starts = 0
        owners: Counter[int] = Counter()
        for address, length in instructions:
            overlap = max(0, min(end, address + length) - max(start, address))
            if not overlap:
                continue
            overlap_bytes += overlap
            instruction_starts += 1
            for idx, body in enumerate(function_bodies):
                if any(start <= address < body_end for start, body_end in body):
                    owners[idx] += overlap
        top = sorted(owners.items(), key=lambda item: (-item[1], int(functions[item[0]]["entry"], 16)))[:args.top_functions]
        rows.append({
            "start": f"0x{start:08x}",
            "end": f"0x{end - 1:08x}",
            "gap_bytes": gap_len,
            "previous_instruction_starts": instruction_starts,
            "previous_instruction_bytes_in_gap": overlap_bytes,
            "previous_listing_overlap_percent": f"{100 * overlap_bytes / gap_len:.2f}",
            "owner_matching_basis": "exact_body_ranges" if has_exact_bodies else "min_max_fallback_for_legacy_rows",
            "top_previous_functions": "; ".join(
                f"{functions[idx]['entry']}:{count}B(refs={functions[idx]['call_references']})"
                for idx, count in top
            ),
        })

    rows.sort(key=lambda row: (-int(row["previous_instruction_bytes_in_gap"]), int(row["start"], 16)))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    fields = ["start", "end", "gap_bytes", "previous_instruction_starts", "previous_instruction_bytes_in_gap", "previous_listing_overlap_percent", "owner_matching_basis", "top_previous_functions"]
    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    print(f"wrote {len(rows)} ranges to {args.output}")


if __name__ == "__main__":
    main()
