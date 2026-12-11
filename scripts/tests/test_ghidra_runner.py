"""Regression tests for failed and repeated headless runs."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


RUNNER = Path(__file__).resolve().parents[1] / "run_ghidra.sh"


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

    @staticmethod
    def executable(path, commands):
        path.write_text("#!/bin/sh\nset -eu\n" + commands + "\n")
        path.chmod(0o755)
        return path

    def run_listing(self, commands):
        headless = self.executable(self.root / "analyzeHeadless", commands)
        return subprocess.run(
            [str(RUNNER), "--listing-only", str(self.image), "0x08008000"],
            env={
                **os.environ,
                "GHIDRA_HEADLESS": str(headless),
                "JAVA_HOME": str(self.java_home),
                "OPENGENIE_OUTPUT_DIR": str(self.output),
                "OPENGENIE_PROJECT_ROOT": str(self.root / "projects"),
            },
            capture_output=True,
            text=True,
        )

    def test_headless_script_error_quarantines_partial_report_even_with_exit_zero(self):
        result = self.run_listing(
            """echo '{}' >"$OPENGENIE_OUTPUT_DIR/ghidra_summary.json"
echo 'ERROR REPORT SCRIPT ERROR: invalid instruction'
exit 0"""
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Ghidra reported an error", result.stderr)
        self.assertFalse((self.output / "ghidra_summary.json").exists())
        self.assertTrue((self.output / ".incomplete/ghidra_summary.json").is_file())
        self.assertFalse((self.output / "run_manifest.json").exists())

    def test_incomplete_listing_is_not_published(self):
        result = self.run_listing('echo "REPORT: Analysis succeeded"')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Could not validate Ghidra reports", result.stderr)
        self.assertFalse((self.output / "run_manifest.json").exists())

    def test_existing_reports_are_preserved(self):
        self.output.mkdir()
        original_report = self.output / "ghidra_summary.json"
        original_report.write_text("original")
        result = self.run_listing('echo "headless unexpectedly started"')
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("headless unexpectedly started", result.stdout)
        self.assertEqual(original_report.read_text(), "original")


if __name__ == "__main__":
    unittest.main()
