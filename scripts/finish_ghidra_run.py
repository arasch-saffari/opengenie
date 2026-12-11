"""Validate, locate and summarize reusable Ghidra reports."""
import csv
import hashlib
import json
import os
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
    if not report.is_file() or report.stat().st_size == 0:
        raise ValueError(f"missing or empty report: {name}")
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


def validate_reports(directory, workflow, inputs, arguments):
    if workflow == "protocol":
        for item in inputs:
            for suffix in ("symbols.csv", "core.c"):
                require_report(directory, f"protocol-{item['name']}-{suffix}")
        return None
    if workflow == "firmware":
        for name in (
            "audit_boot.txt", "function_catalog.txt", "all_gpio_callers.c", "full_audit.c",
            "decompiled_subsystems.c", "decompiled_remaining.c", "display_and_keys.c",
            "motor_and_timers.c", "ui_and_risks.c", "selected_hardware_paths.c",
        ):
            require_report(directory, name)
    base = arguments[arguments.index("-loader-baseAddr") + 1]
    return validate_listing(directory, inputs[0], base)


def analysis_arguments(command):
    start = command.index("-scriptPath") + 2
    return command[start:command.index("-log", start)]


def input_metadata(arguments):
    inputs = [Path(arguments[i + 1]) for i, flag in enumerate(arguments) if flag == "-import"]
    return [{"name": path.name, "bytes": path.stat().st_size, "sha256": digest(path)} for path in inputs]


def normalized_arguments(arguments):
    normalized = arguments.copy()
    for i, flag in enumerate(arguments):
        if flag == "-import":
            normalized[i + 1] = Path(arguments[i + 1]).name
        elif flag == "-loader-baseAddr":
            normalized[i + 1] = hex(int(arguments[i + 1], 0))
    return normalized


def java_script_hashes(directory, arguments):
    names = [arguments[i + 1] for i, flag in enumerate(arguments) if flag in ("-preScript", "-postScript")]
    return {f"ghidra/{name}": digest(directory / name) for name in names}


def tool_versions(executable):
    installation = Path(executable).resolve().parent.parent
    properties = installation / "Ghidra" / "application.properties"
    ghidra_version = None
    if properties.is_file():
        ghidra_version = next(
            (line.split("=", 1)[1] for line in properties.read_text().splitlines()
             if line.startswith("application.version=")),
            None,
        )
    java_info = subprocess.run(["java", "-version"], check=True, text=True, capture_output=True)
    java_output = (java_info.stderr or java_info.stdout).splitlines()
    if not java_output:
        raise ValueError("could not identify the Java runtime")
    return ghidra_version, java_output[0]


def publish(directory, source, workflow, command):
    arguments = analysis_arguments(command)
    inputs = input_metadata(arguments)
    listing = validate_reports(directory, workflow, inputs, arguments)
    ghidra_version, java_version = tool_versions(command[0])

    runner = "run_protocol_ghidra.sh" if workflow == "protocol" else "run_ghidra.sh"
    source_files = [runner, "ghidra_run_common.sh", Path(__file__).name]
    script_snapshot = Path(command[command.index("-scriptPath") + 1])
    script_hashes = {name: digest(source / name) for name in source_files}
    script_hashes.update(java_script_hashes(script_snapshot, arguments))
    manifest = {
        "workflow": workflow,
        "inputs": inputs,
        "ghidra_version": ghidra_version,
        "java_version": java_version,
        "command": command,
        "scripts": script_hashes,
        "listing": listing,
    }
    (directory / "run_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


def find_run(root, source, workflow, executable, arguments):
    # JVM overrides can affect the analysis. Keep such runs separate from the default reference.
    if any(os.environ.get(key) for key in ("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS")):
        return
    candidates = sorted(
        root.glob("*/run_manifest.json"),
        key=lambda path: (path.parent.name.startswith("reference-"), path.parent.name),
        reverse=True,
    )
    if not candidates:
        return
    ghidra_version, java_version = tool_versions(executable)
    if ghidra_version is None:
        return
    inputs = input_metadata(arguments)
    settings = normalized_arguments(arguments)
    script_hashes = java_script_hashes(source / "ghidra", arguments)
    for path in candidates:
        try:
            manifest = json.loads(path.read_text())
            if (manifest["workflow"] != workflow or manifest["inputs"] != inputs
                    or manifest["ghidra_version"] != ghidra_version or manifest["java_version"] != java_version
                    or normalized_arguments(analysis_arguments(manifest["command"])) != settings
                    or any(manifest["scripts"][name] != sha256 for name, sha256 in script_hashes.items())):
                continue
            if (path.parent / ".incomplete").exists():
                continue
            require_report(path.parent, "ghidra-console.log")
            if validate_reports(path.parent, workflow, inputs, arguments) != manifest["listing"]:
                continue
        except (OSError, ValueError, KeyError, TypeError, IndexError):
            continue
        print(path.parent.resolve())
        return


def print_summary(directory, result):
    directory = directory.resolve()
    manifest = json.loads((directory / "run_manifest.json").read_text())
    workflow = manifest["workflow"]
    if workflow == "protocol":
        counts = []
        for item in manifest["inputs"]:
            name = item["name"]
            with (directory / f"protocol-{name}-symbols.csv").open(newline="") as stream:
                rows = csv.reader(stream)
                next(rows)
                counts.append(f"{name}: {sum(1 for _ in rows)} symbol rows")
        print(f"{result} Ghidra protocol run — {', '.join(counts)}")
    else:
        listing = json.loads((directory / "ghidra_summary.json").read_text())
        print(f"{result} Ghidra {workflow} run — {listing['classified_percent']:.2f}% classified, "
              f"{listing['unclassified_bytes']:,} unclassified bytes, {listing['functions']:,} functions")
    print(f"Reports: {directory}")
    print(f"Full log: {directory / 'ghidra-console.log'}")


def main():
    operation, directory, *arguments = sys.argv[1:]
    directory = Path(directory)
    if operation == "summary":
        print_summary(directory, arguments[0])
        return
    source, workflow, *command = arguments
    if operation == "find":
        find_run(directory, Path(source), workflow, command[0], command[1:])
    elif operation == "publish":
        publish(directory, Path(source), workflow, command)
    else:
        raise ValueError(f"unknown run operation: {operation}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"Could not validate Ghidra reports: {error}")
