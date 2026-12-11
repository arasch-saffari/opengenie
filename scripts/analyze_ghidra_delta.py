#!/usr/bin/env python3
"""Summarize prior-only function definitions reachable from a fresh Ghidra audit.

This is a triage aid, not a validator. It uses exact function body ranges when
the export includes them and falls back to min/max spans for older exports.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

CALL_TARGET_RE = re.compile(r"@([0-9a-fA-F]+)")


def read_functions(path: Path) -> dict[int, dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return {int(row["entry"], 16): row for row in csv.DictReader(handle)}


def targets(row: dict[str, str]) -> list[int]:
    return [int(value, 16) for value in CALL_TARGET_RE.findall(row.get("calls", ""))]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fresh", type=Path, help="Fresh AuditCoverage export directory")
    parser.add_argument("previous", type=Path, help="Earlier/annotated AuditCoverage export directory")
    parser.add_argument("--output", type=Path, default=Path("analysis/generated/ghidra_delta_reachability.json"))
    args = parser.parse_args()

    fresh = read_functions(args.fresh / "ghidra_functions.csv")
    previous = read_functions(args.previous / "ghidra_functions.csv")
    extra_entries = previous.keys() - fresh.keys()
    spans = {}
    for entry in extra_entries:
        row = previous[entry]
        body_ranges = row.get("body_ranges", "").strip()
        if body_ranges:
            spans[entry] = [
                (int(bounds.split("-", 1)[0], 16), int(bounds.split("-", 1)[1], 16) + 1)
                for bounds in body_ranges.split(";") if bounds
            ]
        else:
            spans[entry] = [(int(row["min"], 16), int(row["max"], 16) + 1)]

    def span_hits(address: int, candidates: set[int]) -> list[int]:
        return [entry for entry in candidates if any(start <= address < end for start, end in spans[entry])]

    direct_hits: Counter[int] = Counter()
    direct_sources: defaultdict[int, set[int]] = defaultdict(set)
    for source, row in fresh.items():
        for target in targets(row):
            for entry in span_hits(target, set(extra_entries)):
                direct_hits[entry] += 1
                direct_sources[entry].add(source)

    reachable = set(direct_hits)
    frontier = set(reachable)
    while frontier:
        newly_reached: set[int] = set()
        for source in frontier:
            for target in targets(previous[source]):
                newly_reached.update(set(span_hits(target, set(extra_entries))) - reachable)
        reachable.update(newly_reached)
        frontier = newly_reached

    report = {
        "function_membership_basis": "exact_body_ranges" if all(previous[e].get("body_ranges", "").strip() for e in extra_entries) else "min_max_fallback_for_legacy_rows",
        "fresh_function_count": len(fresh),
        "previous_function_count": len(previous),
        "previous_only_function_count": len(extra_entries),
        "direct_fresh_call_landing_candidate_count": len(direct_hits),
        "direct_fresh_call_landing_edges": sum(direct_hits.values()),
        "recursive_reachability_candidate_count": len(reachable),
        "recursive_candidate_instruction_count": sum(int(previous[e]["address_count"]) for e in reachable),
        "direct_candidates": [
            {
                "entry": f"0x{entry:08x}",
                "name": previous[entry]["name"],
                "body_ranges": [
                    [f"0x{start:08x}", f"0x{end - 1:08x}"] for start, end in spans[entry]
                ],
                "instruction_count": int(previous[entry]["address_count"]),
                "fresh_call_edges_into_span": direct_hits[entry],
                "fresh_callers": [f"0x{source:08x}" for source in sorted(direct_sources[entry])],
            }
            for entry in sorted(direct_hits)
        ],
        "warning": "Reachability is only a candidate. Exports with body_ranges use exact function bodies; older exports fall back to min/max spans, which may include gaps or overlapping code/data. Inspect actual instructions and references before promoting findings.",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
