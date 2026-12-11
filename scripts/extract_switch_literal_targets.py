#!/usr/bin/env python3
"""Export computed-switch cases and literal values from an AuditCoverage export."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import struct
from pathlib import Path


def address(text: str) -> int:
    return int(text, 16)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("export", type=Path, help="AuditCoverage export directory")
    parser.add_argument("--base", type=lambda value: int(value, 0), required=True)
    parser.add_argument("--dispatch", type=lambda value: int(value, 0), required=True, help="Address of the computed branch instruction")
    parser.add_argument("--table-count", type=int, required=True, help="Number of halfword entries in the TBH table")
    parser.add_argument("--output", type=Path, default=Path("analysis/generated/switch_literal_targets.json"))
    args = parser.parse_args()

    data = args.image.read_bytes()
    image_hash = hashlib.sha256(data).hexdigest()
    summary = json.loads((args.export / "ghidra_summary.json").read_text(encoding="utf-8"))
    if image_hash != summary.get("memory_sha256"):
        parser.error("image SHA-256 does not match the Ghidra export")
    if int(summary["lowest_loaded_address"], 16) != args.base:
        parser.error("--base does not match the Ghidra export's lowest loaded address")

    refs = list(csv.DictReader((args.export / "ghidra_references.csv").open(newline="", encoding="utf-8")))
    starts = sorted({address(row["to"]) for row in refs
                     if address(row["from"]) == args.dispatch and row["type"] == "COMPUTED_JUMP"})
    if not starts:
        parser.error("no COMPUTED_JUMP destinations found for --dispatch")
    table_refs = [row for row in refs if address(row["from"]) == args.dispatch and row["type"] == "DATA"]
    if not table_refs:
        parser.error("no TBH table DATA reference found at --dispatch")
    table_address = address(table_refs[0]["to"])
    table_offset = table_address - args.base
    table_size = args.table_count * 2
    if args.table_count <= 0 or table_offset < 0 or table_offset + table_size > len(data):
        parser.error("TBH table falls outside the supplied image or --table-count is invalid")
    table_values = struct.unpack_from("<" + "H" * args.table_count, data, table_offset)
    table_entries = [
        {"index": index, "halfword_offset": f"0x{value:04x}", "target": f"0x{table_address + 2 * value:08x}"}
        for index, value in enumerate(table_values)
    ]
    table_targets = {int(row["target"], 16) for row in table_entries}
    all_case_refs = []
    for index, start in enumerate(starts):
        end = starts[index + 1] if index + 1 < len(starts) else start + 0x100
        case_refs = []
        for row in refs:
            try:
                source = address(row["from"])
                target = address(row["to"])
            except ValueError:
                continue
            if not start <= source < end:
                continue
            entry = {"source": f"0x{source:08x}", "type": row["type"], "target": f"0x{target:08x}"}
            offset = target - args.base
            if row["type"] == "READ" and 0 <= offset <= len(data) - 4:
                value = struct.unpack_from("<I", data, offset)[0]
                entry["literal_value"] = f"0x{value:08x}"
                value_offset = value - args.base
                entry["literal_value_file_offset_if_in_image"] = (
                    f"0x{value_offset:x}" if 0 <= value_offset < len(data) else None
                )
            case_refs.append(entry)
        all_case_refs.append({
            "case_target": f"0x{start:08x}",
            "case_start_file_offset": f"0x{start - args.base:x}",
            "next_case_target_exclusive": f"0x{end:08x}",
            "references_in_interval": case_refs,
        })

    report = {
        "image": str(args.image),
        "image_sha256": image_hash,
        "base": f"0x{args.base:08x}",
        "dispatch_instruction": f"0x{args.dispatch:08x}",
        "table_address": f"0x{table_address:08x}",
        "table_file_offset": f"0x{table_offset:x}",
        "table_entry_count": args.table_count,
        "table_entries": table_entries,
        "table_unique_target_count": len(table_targets),
        "table_matches_ghidra_computed_targets": table_targets == set(starts),
        "computed_jump_destination_count": len(starts),
        "warning": "Case interval grouping follows sorted computed targets; references and literal interpretations are analysis evidence, not proof of case semantics or runtime base.",
        "cases": all_case_refs,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in report.items() if key not in {"cases", "table_entries"}}, indent=2))


if __name__ == "__main__":
    main()
