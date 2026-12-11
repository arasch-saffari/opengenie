#!/usr/bin/env python3
"""Compare two AuditCoverage exports without deciding which listing is correct."""
from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path

INSTRUCTION_RE = re.compile(r"^([0-9a-fA-F]{8,16})\s+((?:[0-9a-fA-F]{2}\s+)+)")


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def read_instructions(path: Path) -> dict[int, tuple[int, str]]:
    result = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = INSTRUCTION_RE.match(line)
        if match:
            address = int(match.group(1), 16)
            hexbytes = bytes.fromhex(match.group(2))
            result[address] = (len(hexbytes), hexbytes.hex())
    return result


def data_bytes(rows: list[dict[str, str]]) -> set[int]:
    out: set[int] = set()
    for row in rows:
        start = int(row["address"], 16)
        length = int(row["length"])
        out.update(range(start, start + length))
    return out


def write_rows(path: Path, header: list[str], rows: list[list[object]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fresh", type=Path, help="Directory with fresh-import AuditCoverage exports")
    parser.add_argument("previous", type=Path, help="Directory with prior/annotated-project AuditCoverage exports")
    parser.add_argument("--output-dir", type=Path, default=Path("analysis/generated/audit_comparison"))
    args = parser.parse_args()
    fresh_functions = read_csv(args.fresh / "ghidra_functions.csv")
    previous_functions = read_csv(args.previous / "ghidra_functions.csv")
    fresh_entries = {int(row["entry"], 16): row for row in fresh_functions}
    previous_entries = {int(row["entry"], 16): row for row in previous_functions}
    fresh_ins = read_instructions(args.fresh / "ghidra_instructions.asm")
    previous_ins = read_instructions(args.previous / "ghidra_instructions.asm")
    fresh_data = data_bytes(read_csv(args.fresh / "ghidra_defined_data.csv"))
    previous_data = data_bytes(read_csv(args.previous / "ghidra_defined_data.csv"))
    args.output_dir.mkdir(parents=True, exist_ok=True)

    previous_only_functions = [previous_entries[key] for key in sorted(previous_entries.keys() - fresh_entries.keys())]
    fresh_only_functions = [fresh_entries[key] for key in sorted(fresh_entries.keys() - previous_entries.keys())]
    previous_only_ins = sorted(previous_ins.keys() - fresh_ins.keys())
    fresh_only_ins = sorted(fresh_ins.keys() - previous_ins.keys())
    previous_only_data = previous_data - fresh_data
    fresh_only_data = fresh_data - previous_data
    hashes = {}
    for name, folder in (("fresh", args.fresh), ("previous", args.previous)):
        summary_path = folder / "ghidra_summary.json"
        if summary_path.exists():
            hashes[name] = json.loads(summary_path.read_text(encoding="utf-8")).get("memory_sha256")
    report = {
        "fresh_directory": str(args.fresh),
        "previous_directory": str(args.previous),
        "memory_sha256": hashes,
        "same_loaded_memory": bool(hashes.get("fresh") and hashes.get("fresh") == hashes.get("previous")),
        "fresh_function_count": len(fresh_entries),
        "previous_function_count": len(previous_entries),
        "shared_function_entries": len(fresh_entries.keys() & previous_entries.keys()),
        "fresh_only_function_entries": len(fresh_only_functions),
        "previous_only_function_entries": len(previous_only_functions),
        "fresh_instruction_count": len(fresh_ins),
        "previous_instruction_count": len(previous_ins),
        "shared_instruction_addresses": len(fresh_ins.keys() & previous_ins.keys()),
        "fresh_only_instruction_addresses": len(fresh_only_ins),
        "previous_only_instruction_addresses": len(previous_only_ins),
        "fresh_only_instruction_bytes": sum(fresh_ins[address][0] for address in fresh_only_ins),
        "previous_only_instruction_bytes": sum(previous_ins[address][0] for address in previous_only_ins),
        "fresh_defined_data_bytes": len(fresh_data),
        "previous_defined_data_bytes": len(previous_data),
        "shared_defined_data_bytes": len(fresh_data & previous_data),
        "fresh_only_defined_data_bytes": len(fresh_only_data),
        "previous_only_defined_data_bytes": len(previous_only_data),
        "warning": "Comparison reports listing differences only; it does not determine whether either project classified code/data correctly.",
    }
    (args.output_dir / "ghidra_comparison_summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    write_rows(args.output_dir / "ghidra_functions_only_previous.csv", ["entry", "name", "min", "max", "address_count", "call_references", "calls"], [[row[k] for k in ("entry", "name", "min", "max", "address_count", "call_references", "calls")] for row in previous_only_functions])
    write_rows(args.output_dir / "ghidra_functions_only_fresh.csv", ["entry", "name", "min", "max", "address_count", "call_references", "calls"], [[row[k] for k in ("entry", "name", "min", "max", "address_count", "call_references", "calls")] for row in fresh_only_functions])
    write_rows(args.output_dir / "ghidra_instruction_addresses_only_previous.csv", ["address", "length", "bytes_hex"], [[f"0x{address:08x}", *previous_ins[address]] for address in previous_only_ins])
    write_rows(args.output_dir / "ghidra_instruction_addresses_only_fresh.csv", ["address", "length", "bytes_hex"], [[f"0x{address:08x}", *fresh_ins[address]] for address in fresh_only_ins])
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
