#!/usr/bin/env python3
"""Independently compare selected Ghidra Thumb function bodies with GNU objdump."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import subprocess
from pathlib import Path

ASM_RE = re.compile(r"^([0-9a-fA-F]{8,16})\s+((?:[0-9a-fA-F]{2}\s+)+)")
OBJDUMP_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{4}\s*)+)\s+[a-zA-Z]")


def ranges(row: dict[str, str]) -> list[tuple[int, int]]:
    encoded = row.get("body_ranges", "").strip()
    if encoded:
        return [(int(a, 16), int(b, 16)) for a, b in (part.split("-", 1) for part in encoded.split(";"))]
    return [(int(row["min"], 16), int(row["max"], 16))]


def parse_ghidra(path: Path) -> dict[int, bytes]:
    result = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = ASM_RE.match(line)
        if match:
            result[int(match.group(1), 16)] = bytes.fromhex(match.group(2))
    return result


def parse_objdump(text: str) -> dict[int, bytes]:
    result = {}
    for line in text.splitlines():
        match = OBJDUMP_RE.match(line)
        if not match:
            continue
        encoded = bytes.fromhex("".join(match.group(2).split()))
        # GNU objdump prints each Thumb halfword as a big-endian hex token;
        # the file bytes are little-endian within each halfword.
        data = b"".join(encoded[i:i + 2][::-1] for i in range(0, len(encoded), 2))
        result[int(match.group(1), 16)] = data
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("export", type=Path, help="AuditCoverage export with ghidra_functions.csv and ghidra_instructions.asm")
    parser.add_argument("--base", type=lambda value: int(value, 0), required=True)
    parser.add_argument("--entries", help="Comma-separated function entry addresses, e.g. 0x0803d1a4,0x08044f24")
    parser.add_argument("--fresh-gaps", type=Path, help="Select exported functions whose bodies overlap these fresh unclassified ranges")
    parser.add_argument("--objdump", type=Path, default=Path("/opt/homebrew/bin/arm-none-eabi-objdump"))
    parser.add_argument("--output", type=Path, default=Path("analysis/generated/thumb_objdump_crosscheck.json"))
    parser.add_argument("--summary-only", action="store_true", help="Print aggregate counts instead of the full JSON report")
    args = parser.parse_args()

    functions = {int(row["entry"], 16): row for row in csv.DictReader(open(args.export / "ghidra_functions.csv", newline="", encoding="utf-8"))}
    ghidra = parse_ghidra(args.export / "ghidra_instructions.asm")
    summary = json.loads((args.export / "ghidra_summary.json").read_text(encoding="utf-8"))
    image_hash = hashlib.sha256(args.image.read_bytes()).hexdigest()
    if image_hash != summary.get("memory_sha256"):
        parser.error("image SHA-256 does not match the Ghidra export's loaded-memory SHA-256")
    if int(summary["lowest_loaded_address"], 16) != args.base:
        parser.error("--base does not match the Ghidra export's lowest loaded address")
    gap_ranges: list[tuple[int, int]] = []
    if args.entries:
        requested = [int(value, 0) for value in args.entries.split(",") if value.strip()]
    elif args.fresh_gaps:
        with args.fresh_gaps.open(newline="", encoding="utf-8") as handle:
            gap_ranges = [(int(row["start"], 16), int(row["end"], 16)) for row in csv.DictReader(handle)]
        requested = [entry for entry, row in functions.items() if any(
            body_start <= gap_end and gap_start <= body_end
            for body_start, body_end in ranges(row) for gap_start, gap_end in gap_ranges
        )]
    else:
        parser.error("provide --entries or --fresh-gaps")
    results = []
    exact_body_starts: set[int] = set()
    failed_body_starts: set[int] = set()
    selected_body_ranges: list[tuple[int, int]] = []
    image_end = args.base + args.image.stat().st_size
    for entry in requested:
        if entry not in functions:
            results.append({"entry": f"0x{entry:08x}", "error": "function entry not found in export"})
            continue
        body = ranges(functions[entry])
        selected_body_ranges.extend(body)
        start = min(a for a, _ in body)
        end = max(b for _, b in body) + 1
        if not args.base <= start < end <= image_end:
            results.append({"entry": f"0x{entry:08x}", "error": "body falls outside supplied image/base"})
            continue
        command = [str(args.objdump), "-D", "-b", "binary", "-marm", "-Mforce-thumb",
                   f"--adjust-vma=0x{args.base:x}", f"--start-address=0x{start:x}",
                   f"--stop-address=0x{end:x}", str(args.image)]
        completed = subprocess.run(command, check=True, capture_output=True, text=True)
        decoded = parse_objdump(completed.stdout)
        expected = {
            address: data for address, data in ghidra.items()
            if any(lo <= address <= hi for lo, hi in body)
        }
        independent = {
            address: data for address, data in decoded.items()
            if any(lo <= address <= hi for lo, hi in body)
        }
        exact = sorted(address for address, data in expected.items() if independent.get(address) == data)
        mismatched = sorted(address for address, data in expected.items() if independent.get(address) != data)
        exact_body_starts.update(exact)
        failed_body_starts.update(mismatched)
        missing_ghidra = sorted(set(independent) - set(expected))
        results.append({
            "entry": f"0x{entry:08x}",
            "name": functions[entry]["name"],
            "ghidra_starts_in_body": len(expected),
            "objdump_starts_in_body": len(independent),
            "exact_matching_starts": len(exact),
            "exact_matching_bytes": sum(len(expected[address]) for address in exact),
            "mismatching_or_missing_objdump_starts": [f"0x{address:08x}" for address in mismatched[:40]],
            "objdump_only_starts": [f"0x{address:08x}" for address in missing_ghidra[:40]],
            "body_ranges": [[f"0x{lo:08x}", f"0x{hi:08x}"] for lo, hi in body],
        })

    gap_starts = {
        address for address in ghidra
        if any(start <= address <= end for start, end in gap_ranges)
    }
    selected_gap_starts = {
        address for address in gap_starts
        if any(start <= address <= end for start, end in selected_body_ranges)
    }
    exact_gap_starts = selected_gap_starts & exact_body_starts
    previous_gap_bytes = sum(
        max(0, min(address + len(ghidra[address]), end + 1) - max(address, start))
        for address in gap_starts for start, end in gap_ranges if start <= address <= end
    )
    selected_gap_bytes = sum(
        max(0, min(address + len(ghidra[address]), end + 1) - max(address, start))
        for address in selected_gap_starts for start, end in gap_ranges if start <= address <= end
    )
    exact_gap_bytes = sum(
        max(0, min(address + len(ghidra[address]), end + 1) - max(address, start))
        for address in exact_gap_starts for start, end in gap_ranges if start <= address <= end
    )
    aggregate = {
        "unique_previous_instruction_starts_in_fresh_gaps": len(gap_starts),
        "unique_previous_instruction_bytes_in_fresh_gaps": previous_gap_bytes,
        "unique_selected_body_instruction_starts_in_fresh_gaps": len(selected_gap_starts),
        "unique_selected_body_instruction_bytes_in_fresh_gaps": selected_gap_bytes,
        "unique_exact_objdump_matches_in_fresh_gaps": len(exact_gap_starts),
        "unique_exact_objdump_match_bytes_in_fresh_gaps": exact_gap_bytes,
        "previous_gap_instruction_starts_outside_selected_bodies": len(gap_starts - selected_gap_starts),
        "unique_selected_body_starts_with_mismatch": len(selected_gap_starts & failed_body_starts),
    }
    report = {
        "image": str(args.image),
        "image_bytes": args.image.stat().st_size,
        "image_sha256": image_hash,
        "assumed_base": f"0x{args.base:08x}",
        "method": "GNU objdump -marm -Mforce-thumb on raw image; matching instruction addresses and bytes against Ghidra export",
        "warning": "Agreement validates decode consistency only, not runtime reachability, code/data identity, function boundaries, or correct base address.",
        "aggregate": aggregate,
        "functions": results,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.summary_only:
        functions_with_results = [row for row in results if "error" not in row]
        summary = {
            "functions_selected": len(requested),
            "functions_checked": len(functions_with_results),
            "ghidra_instruction_starts": sum(row["ghidra_starts_in_body"] for row in functions_with_results),
            "objdump_instruction_starts": sum(row["objdump_starts_in_body"] for row in functions_with_results),
            "exact_matching_starts": sum(row["exact_matching_starts"] for row in functions_with_results),
            "exact_matching_bytes": sum(row["exact_matching_bytes"] for row in functions_with_results),
            "functions_with_any_mismatch": sum(bool(row["mismatching_or_missing_objdump_starts"] or row["objdump_only_starts"]) for row in functions_with_results),
            **aggregate,
            "report": str(args.output),
        }
        print(json.dumps(summary, indent=2))
    else:
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
