"""Validate headless reports and record the inputs and scripts for a completed run."""
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def digest(path):
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(chunk)
    return checksum.hexdigest()


def require_report(directory, name):
    report = directory / name
    if report.stat().st_size == 0:
        raise ValueError(f"empty report: {name}")
    return report


def validate_listing(directory, image, base):
    for name in (
        "ghidra_functions.csv", "ghidra_instructions.asm", "ghidra_defined_data.csv",
        "ghidra_references.csv", "ghidra_memory_blocks.csv",
    ):
        require_report(directory, name)
    summary = json.loads(require_report(directory, "ghidra_summary.json").read_text())
    total, classified, unclassified = (
        summary[key] for key in ("loaded_bytes", "classified_bytes", "unclassified_bytes")
    )
    if (summary["memory_sha256"] != image["sha256"]
            or int(summary["lowest_loaded_address"], 16) != int(base, 0)
            or total != image["bytes"] or classified + unclassified != total):
        raise ValueError("Ghidra listing does not match the input image, base, or byte totals")
    if summary["instruction_bytes"] + summary["defined_data_bytes"] - summary["overlap_bytes"] != classified:
        raise ValueError("Ghidra instruction and data totals do not match the listing")
    with require_report(directory, "ghidra_unclassified_ranges.csv").open(newline="") as stream:
        gaps = list(csv.DictReader(stream))
    if sum(int(row["length"]) for row in gaps) != unclassified:
        raise ValueError("Ghidra gap ranges do not match the unclassified byte total")
    return {"classified_bytes": classified, "unclassified_bytes": unclassified, "gap_ranges": len(gaps)}


def main():
    workflow, base, directory, source, *arguments = sys.argv[1:]
    separator = arguments.index("--")
    paths = [Path(path) for path in arguments[:separator]]
    command = arguments[separator + 1:]
    directory, source = Path(directory), Path(source)
    inputs = [{"name": path.name, "bytes": path.stat().st_size, "sha256": digest(path)} for path in paths]
    if workflow == "protocol":
        for path in paths:
            for suffix in ("symbols.csv", "core.c"):
                require_report(directory, f"protocol-{path.name}-{suffix}")
        listing = None
    else:
        listing = validate_listing(directory, inputs[0], base)

    java_scripts = [command[i + 1] for i, flag in enumerate(command) if flag in ("-preScript", "-postScript")]
    runner = "run_protocol_ghidra.sh" if workflow == "protocol" else "run_ghidra.sh"
    source_files = [runner, "ghidra_run_common.sh", Path(__file__).name]
    script_snapshot = Path(command[command.index("-scriptPath") + 1])
    script_hashes = {name: digest(source / name) for name in source_files}
    script_hashes.update({"ghidra/" + name: digest(script_snapshot / name) for name in java_scripts})

    installation = Path(command[0]).resolve().parent.parent
    properties = installation / "Ghidra" / "application.properties"
    ghidra_version = None
    if properties.is_file():
        ghidra_version = next(
            (line.split("=", 1)[1] for line in properties.read_text().splitlines()
             if line.startswith("application.version=")),
            None,
        )
    java_info = subprocess.run(["java", "-version"], check=True, text=True, capture_output=True)
    manifest = {
        "workflow": workflow,
        "inputs": inputs,
        "ghidra_version": ghidra_version,
        "java_version": (java_info.stderr or java_info.stdout).splitlines()[0],
        "command": command,
        "scripts": script_hashes,
        "listing": listing,
    }
    (directory / "run_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"Could not validate Ghidra reports: {error}")
