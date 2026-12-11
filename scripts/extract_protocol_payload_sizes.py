#!/usr/bin/env python3
"""Extract exported native payload sizeof() constants from an ARM64 ELF."""

import argparse
import csv
import re
import subprocess
import sys
from pathlib import Path


SYMBOL_RE = re.compile(r"([0-9a-fA-F]+)\s+\w\s+unsigned long core::size_of<(.+)>\(\)$")
MOV_IMMEDIATE_RE = re.compile(r"\bmov\s+x0, #0x([0-9a-f]+).*?=([0-9]+)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path, help="ARM64 shared library")
    parser.add_argument("output", type=Path, help="CSV output path")
    parser.add_argument("--nm", default="nm", help="nm executable (default: nm)")
    parser.add_argument("--objdump", default="objdump", help="objdump executable (default: objdump)")
    args = parser.parse_args()

    try:
        symbols = subprocess.check_output([args.nm, "-D", "-C", str(args.library)], text=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        parser.error(f"could not read dynamic symbols: {exc}")

    rows = []
    for line in symbols.splitlines():
        match = SYMBOL_RE.match(line)
        if not match:
            continue
        address = int(match.group(1), 16)
        command = [args.objdump, "-d", f"--start-address=0x{address:x}",
                   f"--stop-address=0x{address + 0x20:x}", str(args.library)]
        try:
            body = subprocess.check_output(command, text=True, stderr=subprocess.STDOUT)
        except (OSError, subprocess.CalledProcessError) as exc:
            print(f"warning: disassembly failed at 0x{address:x}: {exc}", file=sys.stderr)
            rows.append((match.group(2), "", f"0x{address:x}", "unresolved"))
            continue

        size = None
        if re.search(r"\bmov\s+x0, xzr\b", body):
            size = 0
        else:
            immediate = MOV_IMMEDIATE_RE.search(body)
            if immediate:
                size = int(immediate.group(2))
        rows.append((match.group(2), "" if size is None else size,
                     f"0x{address:x}", "constant-return" if size is not None else "unresolved"))

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(("payload_type", "native_size_bytes", "symbol_address", "evidence"))
        writer.writerows(sorted(set(rows)))

    resolved = sum(row[1] != "" for row in rows)
    print(f"Found {len(rows)} exported sizeof symbols; resolved {resolved}; wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
