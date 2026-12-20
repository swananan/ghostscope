"""Exercise CI coverage gates and performance warnings without eBPF."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import ci_report
import generate
import prepare_bench


def passing_rows(seeds):
    checks = {f"GS{i}": {"status": "pass"} for i in range(24)}
    return [dict(name=f"{cc}-O{opt}-d{dwarf}-s{seed}", ok=True, checks=checks)
            for cc in generate.COMPILERS for opt in "023" for dwarf in "45" for seed in seeds]


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.output = io.StringIO()
        redirect = contextlib.redirect_stdout(self.output)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)

    def test_nightly_seeds_replay_without_losing_fixed_coverage(self):
        seeds = generate.nightly_seeds(1234)
        self.assertEqual(seeds, generate.nightly_seeds(1234))
        self.assertNotEqual(seeds, generate.nightly_seeds(1235))
        self.assertEqual(len(set(seeds)), 54)
        rows = passing_rows(seeds)
        self.assertTrue(ci_report.matrix_summary(rows, seeds, True))
        self.assertIn("38,880 / 38,880", self.output.getvalue())
        self.assertFalse(ci_report.matrix_summary(rows, seeds, False))

    def test_incomplete_coverage_and_duplicates_fail(self):
        seeds = generate.FIXED_SEEDS
        rows = passing_rows(seeds)
        self.assertTrue(ci_report.matrix_summary(rows, seeds, False))
        self.assertFalse(ci_report.matrix_summary(rows, [*seeds, seeds[0]], False))
        self.assertFalse(ci_report.matrix_summary(rows[1:], seeds, False))
        self.assertFalse(ci_report.matrix_summary(rows[1:] + [rows[-1]], seeds, False))
        rows[0]["checks"] = {}
        self.assertFalse(ci_report.matrix_summary(rows, seeds, False))

    def test_missing_reports_fail_all_suites(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for suite in ("fixed", "nightly", "weekly"):
                self.assertFalse(ci_report.publish(suite, root / "build", root / "results"))

    def test_failure_keeps_reproducer_and_shows_values(self):
        with tempfile.TemporaryDirectory() as temp:
            build = Path(temp)
            results = build / "results"
            results.mkdir()
            (build / "case_0.c").write_text("int main() {}")
            (build / "seeds.json").write_text("[0, 1, 2, 3]")
            row = dict(name="gcc-O2-d5-s0", ok=False, script="trace f { print x; }",
                       checks={"GS1": dict(status="mismatch", expr="x", expected="-9",
                                           observed=["8"], isolated={"exit": 0})})
            (results / "report.json").write_text(json.dumps([row]))
            self.assertFalse(ci_report.publish("fixed", build, results))
            self.assertIn("gcc-O2-d5-s0 | x | -9 | ['8'] | mismatch", self.output.getvalue())
            self.assertEqual((results / "gcc-O2-d5-s0.gs").read_text(), row["script"])
            self.assertTrue((results / "case_0.c").exists())

    def test_interrupted_run_uses_complete_lines_and_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            build = Path(temp)
            results = build / "results"
            results.mkdir()
            (build / "seeds.json").write_text(json.dumps(generate.FIXED_SEEDS))
            rows = passing_rows(generate.FIXED_SEEDS)
            rows[0]["script"] = "trace f { print x; }"
            (results / "report.json").write_text("[")
            checkpoint = results / "report.partial.jsonl"
            checkpoint.write_text(json.dumps(rows[0]) + '\n{"name":')
            self.assertFalse(ci_report.publish("fixed", build, results))
            self.assertIn("24 / 2,880", self.output.getvalue())
            self.assertEqual((results / f'{rows[0]["name"]}.gs').read_text(), rows[0]["script"])
            checkpoint.write_text("".join(json.dumps(r) + "\n" for r in rows))
            self.assertFalse(ci_report.publish("fixed", build, results))

    def test_soak_requires_duration_complete_batches_and_bpf_evidence(self):
        cycles = [dict(cycle=i, elapsed_seconds=0.01, batches=1, checks=24,
                       objects_released=dict(prog=1, map=1))
                  for i in range(1, 101)]
        cycles[0].update(batches=10000, checks=240000)
        for weekly, length, minimum in [(False, 20, 300), (True, 100, 3600)]:
            with self.subTest(weekly=weekly):
                sample = cycles[:length]
                cycles[0].pop("elapsed_seconds")
                self.assertFalse(ci_report.soak_summary(sample, weekly))
                cycles[0]["elapsed_seconds"] = minimum - 0.01
                self.assertFalse(ci_report.soak_summary(sample, weekly))
                cycles[0]["elapsed_seconds"] = minimum
                self.assertTrue(ci_report.soak_summary(sample, weekly))
                self.assertFalse(ci_report.soak_summary(sample[:-1], weekly))
        cycles[-1]["checks"] = 1
        self.assertFalse(ci_report.soak_summary(cycles, True))
        cycles[-1]["checks"] = 24
        cycles[-1]["objects_released"] = {}
        self.assertFalse(ci_report.soak_summary(cycles, True))


class PreparationTests(unittest.TestCase):
    def test_paired_warmups_are_excluded_and_order_alternates(self):
        order = []

        def measure(cwd, binary, executable):
            order.append(executable)
            return dict(ms=999 if len(order) <= 2 else 120 if executable == "head" else 100,
                        peak_kib=100, bundle_bytes=10)

        with patch.object(prepare_bench, "sample", side_effect=measure), patch.object(
                prepare_bench.subprocess, "check_output", return_value="f\tx\t1\nREADY\n"):
            row = prepare_bench.measure("target", "head", 2, "base")
        self.assertEqual(order, ["head", "base", "base", "head", "head", "base"])
        self.assertEqual(row["median_ms_change_pct"], 20)
        self.assertEqual(len(row["samples"]), 2)
        row["name"] = "case"
        summary, warnings = prepare_bench.comparison([row])
        self.assertIn("+20.0%", summary)
        self.assertEqual(len(warnings), 1)
        row.update(median_ms_change_pct=15, median_peak_kib_change_pct=20)
        self.assertFalse(prepare_bench.comparison([row])[1])
        row["median_peak_kib_change_pct"] = 21
        self.assertTrue(prepare_bench.comparison([row])[1])


if __name__ == "__main__":
    unittest.main()
