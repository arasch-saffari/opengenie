"""Regression tests for failed and repeated headless runs."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


RUNNER = Path(__file__).resolve().parents[1] / "run_ghidra.sh"
SUCCESSFUL_LISTING = r"""
echo 'raw headless detail'
python3 - "$@" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import sys

image = Path(sys.argv[sys.argv.index("-import") + 1])
base = int(sys.argv[sys.argv.index("-loader-baseAddr") + 1], 0)
data = image.read_bytes()
reports = Path(os.environ["OPENGENIE_OUTPUT_DIR"])
summary = {
    "memory_sha256": hashlib.sha256(data).hexdigest(),
    "lowest_loaded_address": f"{base:08x}",
    "loaded_bytes": len(data), "classified_bytes": len(data), "unclassified_bytes": 0,
    "instruction_bytes": len(data), "defined_data_bytes": 0, "overlap_bytes": 0,
    "functions": 1, "classified_percent": 100.0,
}
(reports / "ghidra_summary.json").write_text(json.dumps(summary))
(reports / "ghidra_unclassified_ranges.csv").write_text("length\n")
for name in (
    "ghidra_functions.csv", "ghidra_instructions.asm", "ghidra_defined_data.csv",
    "ghidra_references.csv", "ghidra_memory_blocks.csv",
):
    (reports / name).write_text("fake report\n")
PY
"""


class GhidraRunnerTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.image = self.root / "sample.bin"
        self.image.write_bytes(b"test")
        self.output = self.root / "reports"
        self.java_home = self.root / "jdk"
        (self.java_home / "bin").mkdir(parents=True)
        self.executable(self.java_home / "bin/java", "echo 'test Java version'")
        self.installation = self.root / "ghidra"
        (self.installation / "support").mkdir(parents=True)
        (self.installation / "Ghidra").mkdir()
        (self.installation / "Ghidra/application.properties").write_text("application.version=test\n")
        self.source = self.root / "checkout/scripts"
        (self.source / "ghidra").mkdir(parents=True)
        for path in (
            RUNNER.name, "ghidra_run_common.sh", "finish_ghidra_run.py",
            "ghidra/SetThumbMode.java", "ghidra/AuditCoverage.java",
        ):
            shutil.copy2(RUNNER.parent / path, self.source / path)

    @staticmethod
    def executable(path, commands):
        path.write_text("#!/bin/sh\nset -eu\n" + commands + "\n")
        path.chmod(0o755)
        return path

    def run_listing(self, commands, output=None, base="0x08008000", **overrides):
        headless = self.executable(self.installation / "support/analyzeHeadless", commands)
        env = {key: value for key, value in os.environ.items()
               if key not in ("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS")}
        return subprocess.run(
            [str(self.source / RUNNER.name), "--listing-only", str(self.image), base],
            env={
                **env,
                "GHIDRA_HEADLESS": str(headless),
                "JAVA_HOME": str(self.java_home),
                "OPENGENIE_OUTPUT_DIR": str(output) if output is not None else "",
                "OPENGENIE_PROJECT_ROOT": str(self.root / "projects"),
                "OPENGENIE_FRESH": "0",
                "OPENGENIE_VERBOSE": "0",
                **overrides,
            },
            capture_output=True,
            text=True,
        )

    def test_headless_script_error_quarantines_partial_report_even_with_exit_zero(self):
        result = self.run_listing(
            """echo '{}' >"$OPENGENIE_OUTPUT_DIR/ghidra_summary.json"
echo 'ERROR REPORT SCRIPT ERROR: invalid instruction'
exit 0""", output=self.output,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Ghidra reported an error", result.stderr)
        self.assertFalse((self.output / "ghidra_summary.json").exists())
        self.assertTrue((self.output / ".incomplete/ghidra_summary.json").is_file())
        self.assertFalse((self.output / "run_manifest.json").exists())

    def test_incomplete_listing_is_not_published(self):
        result = self.run_listing('echo "REPORT: Analysis succeeded"', output=self.output)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Could not validate Ghidra reports", result.stderr)
        self.assertFalse((self.output / "run_manifest.json").exists())

    def test_existing_reports_are_preserved(self):
        self.output.mkdir()
        original_report = self.output / "ghidra_summary.json"
        original_report.write_text("original")
        result = self.run_listing('echo "headless unexpectedly started"', output=self.output)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("headless unexpectedly started", result.stdout)
        self.assertEqual(original_report.read_text(), "original")

    def test_quiet_run_keeps_full_log_and_verbose_run_prints_it(self):
        quiet = self.run_listing(SUCCESSFUL_LISTING, output=self.output)
        self.assertEqual(quiet.returncode, 0, quiet.stderr)
        self.assertEqual(len(quiet.stdout.splitlines()), 3)
        self.assertIn("100.00% classified", quiet.stdout)
        self.assertNotIn("raw headless detail", quiet.stdout)
        self.assertIn("raw headless detail", (self.output / "ghidra-console.log").read_text())

        verbose = self.run_listing(SUCCESSFUL_LISTING, output=self.root / "verbose", OPENGENIE_VERBOSE="1")
        self.assertEqual(verbose.returncode, 0, verbose.stderr)
        self.assertIn("raw headless detail", verbose.stdout)

    def test_matching_run_is_reused_and_fresh_override_runs_headless(self):
        initial = self.run_listing(SUCCESSFUL_LISTING)
        self.assertEqual(initial.returncode, 0, initial.stderr)
        reused = self.run_listing('echo "headless must not run"; exit 3', base="0x8008000")
        self.assertEqual(reused.returncode, 0, reused.stderr)
        self.assertIn("Reused Ghidra listing run", reused.stdout)
        self.assertEqual(initial.stdout.splitlines()[1:], reused.stdout.splitlines()[1:])
        fresh = self.run_listing(SUCCESSFUL_LISTING, OPENGENIE_FRESH="1")
        self.assertEqual(fresh.returncode, 0, fresh.stderr)
        self.assertIn("Completed Ghidra listing run", fresh.stdout)
        self.assertNotEqual(initial.stdout.splitlines()[1:], fresh.stdout.splitlines()[1:])

    def test_different_input_base_script_or_missing_report_runs_fresh(self):
        initial = self.run_listing(SUCCESSFUL_LISTING)
        self.assertEqual(initial.returncode, 0, initial.stderr)
        source = self.source / "ghidra/AuditCoverage.java"
        with source.open("a") as stream:
            stream.write("\n// Changed analysis script\n")
        for update in ("script", "image", "base", "report"):
            with self.subTest(update=update):
                if update == "image":
                    self.image.write_bytes(b"other data")
                if update == "report":
                    path = Path(result.stdout.splitlines()[1].removeprefix("Reports: "))
                    (path / "ghidra_instructions.asm").unlink()
                base = "0x08000000" if update in ("base", "report") else "0x08008000"
                result = self.run_listing(SUCCESSFUL_LISTING, base=base)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Completed Ghidra listing run", result.stdout)


if __name__ == "__main__":
    unittest.main()
