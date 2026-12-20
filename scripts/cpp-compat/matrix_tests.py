"""Exercise comparison failures without requiring BPF privileges."""
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from run import compare, run, script_for


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.checks = {
            "GS1": ("probe", "v[0]", "10"),
            "GS10": ("probe", "v[1]", "101"),
        }

    def test_out_of_order(self):
        results, extra = compare(self.checks, "READY\nGS10=101\nGS1=10\n")
        self.assertEqual(extra, [])
        self.assertTrue(all(c["status"] == "pass" for c in results.values()))

    def test_plausible_but_wrong(self):
        results, _ = compare(self.checks, "GS1=101\nGS10=10\n")
        self.assertEqual(results["GS1"]["status"], "mismatch")
        self.assertEqual(results["GS10"]["status"], "mismatch")

    def test_duplicate_missing_and_diagnostic(self):
        results, extra = compare(self.checks, "GS1=10\nGS1=11\nExprError\n")
        self.assertEqual(results["GS1"]["status"], "duplicate")
        self.assertEqual(results["GS10"]["status"], "missing")
        self.assertEqual(extra, ["ExprError"])

    def test_truncation_requires_exact_prefix_and_marker(self):
        marker = " <truncated: capture limit>"
        checks = {"GS0": ("probe", "v", "[10]" + marker)}
        for value in ("[10]", "[11]" + marker, "[10]" + marker):
            results, _ = compare(checks, "GS0=" + value)
            self.assertEqual(results["GS0"]["status"] == "pass", value == "[10]" + marker)

    def test_isolate_llvm_arguments(self):
        checks = {"GS0": ("llvm::f", "arg", "1"), "GS1": ("llvm::f", "other", "2")}
        self.assertEqual(script_for(checks).count("trace llvm::f {"), 2)


class ReportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.manifest = root / "matrix.json"
        self.args = SimpleNamespace(build=root, ghostscope=root / "ghostscope",
                                    report=root / "report.json", jobs=1, select=".", only=None)
        self.row = dict(name="missing-target", build=0)
        self.manifest.write_text(json.dumps([self.row]))

    def test_capture_error_fails_run(self):
        self.assertTrue(run(self.args))
        row, = json.loads(self.args.report.read_text())
        self.assertFalse(row["ok"])
        self.assertIn("error", row)

    def test_checkpoint_is_flushed_in_completion_order(self):
        checkpoint = self.args.report.with_suffix(".partial.jsonl")
        self.args.jobs = 2
        self.manifest.write_text(json.dumps([self.row, dict(name="fast", build=1)]))

        def slow_capture(*_):
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                if checkpoint.exists() and checkpoint.read_bytes().endswith(b"\n"):
                    break
                time.sleep(0.01)
            else:
                self.fail("completed result was blocked by an earlier target")
            self.assertEqual(json.loads(checkpoint.read_text())["name"], "fast")
            raise RuntimeError("slow target failed")

        with patch("run.capture", side_effect=slow_capture):
            self.assertTrue(run(self.args))
        self.assertFalse(checkpoint.exists())
        rows = json.loads(self.args.report.read_text())
        self.assertEqual([r["name"] for r in rows], ["missing-target", "fast"])

    def test_reject_report_as_manifest(self):
        self.row.update(ok=True, ready=True, exit=0, extra=[], checks={"GS0": {"status": "pass"}})
        self.manifest.write_text(json.dumps([self.row]))
        with self.assertRaisesRegex(SystemExit, "previous results"):
            run(self.args)

    def test_report_cannot_overwrite_manifest(self):
        self.args.report = self.manifest
        with self.assertRaisesRegex(SystemExit, "cannot overwrite"):
            run(self.args)
        self.assertEqual(json.loads(self.manifest.read_text()), [self.row])


if __name__ == "__main__":
    unittest.main()
