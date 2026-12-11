#!/usr/bin/env python3
"""Extract candidate message IDs and payload type names from app ELF exports.

This indexes demangled dynamic symbols only. It does not prove that a message is
used by Genie v1, nor does it fully describe wire fields or byte order.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import re
import subprocess
from collections import defaultdict
from pathlib import Path

MESSAGE_RE = re.compile(r"syrp_protocol::message_(reader|writer)<\(unsigned short\)(\d+)")
WRITER_TYPE_RE = re.compile(r"\(syrp_protocol::message_type\)(\d+)")
PAYLOAD_RE = re.compile(r"syrp_protocol::([A-Za-z0-9_]+)::_(?:read|notify|write)_payload_t")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path, help="ARM64 app ELF, e.g. libdevice.so")
    parser.add_argument("--output", type=Path, default=Path("analysis/generated/protocol_message_candidates.csv"))
    parser.add_argument("--nm", default="nm", help="nm executable (default: nm)")
    args = parser.parse_args()

    result = subprocess.run(
        [args.nm, "-D", "-C", str(args.elf)], check=True, text=True, capture_output=True
    )
    digest = hashlib.sha256(args.elf.read_bytes()).hexdigest()
    records: dict[int, dict[str, set[str]]] = defaultdict(
        lambda: {"reader_payloads": set(), "writer_payloads": set(), "message_types": set()}
    )
    for line in result.stdout.splitlines():
        match = MESSAGE_RE.search(line)
        if not match:
            continue
        direction, raw_id = match.groups()
        message_id = int(raw_id)
        row = records[message_id]
        payload_field = f"{direction}_payloads"
        row[payload_field].update(PAYLOAD_RE.findall(line))
        if direction == "writer":
            row["message_types"].update(WRITER_TYPE_RE.findall(line))

    if not records:
        raise SystemExit("No syrp_protocol message_reader/message_writer template exports found")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["message_id", "writer_message_type_values", "reader_payload_candidates", "writer_payload_candidates", "source_sha256", "evidence"])
        for message_id in sorted(records):
            item = records[message_id]
            writer.writerow([
                message_id,
                ";".join(sorted(item["message_types"], key=int)),
                ";".join(sorted(item["reader_payloads"])),
                ";".join(sorted(item["writer_payloads"])),
                digest,
                "demangled dynamic-symbol template candidate; not Genie v1 confirmation",
            ])
    print(f"Indexed {len(records)} candidate message IDs from {args.elf} -> {args.output}")


if __name__ == "__main__":
    main()
