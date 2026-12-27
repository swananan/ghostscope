import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import startup_perf as bench


class StartupTests(unittest.TestCase):
    def setUp(self):
        self.args = bench.parse_args(["--observer-cpu", "2", "--repetitions", "2"])
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.target = self.root / "target"
        self.binary = self.root / "ghostscope"
        self.entry = self.root / "cache/v5/entry.bin"
        self.entry.parent.mkdir(parents=True)
        self.entry.touch()
        self.commands = {w: {m: [m] for m in bench.MODES} for w in bench.WORKLOADS}

    def test_preparation_is_shared_and_commands_are_isolated(self):
        def prepare(command, **kwargs):
            if "--prepare" in command:
                self.entry.write_bytes(b"index")
                return subprocess.CompletedProcess(command, 0, stdout="Prepared analysis cache for target")
            self.assertIn("prepare", command)
            Path(command[command.index("-o") + 1]).write_bytes(b"bundle")

        with patch.object(bench.hot, "run_checked", side_effect=prepare) as calls:
            costs, entry, commands = bench.prepare(self.binary, self.target, self.args)
        self.assertEqual(calls.call_count, 3)
        for call in calls.call_args_list:
            self.assertEqual(call.kwargs["timeout"], self.args.prepare_timeout)
        self.assertEqual(entry, self.entry)
        self.assertEqual(costs["cache"]["bytes"], 5)
        for workload, modes in commands.items():
            self.assertEqual(costs["bundles"][workload]["bytes"], 6)
            self.assertEqual(modes["script"][-1], "--no-analysis-cache")
            self.assertEqual(modes["cache"][-2:], ["--analysis-cache-dir", str(self.root / "cache")])
            self.assertEqual(modes["cache"][:-2], modes["script"][:-1])
            self.assertEqual(modes["bundle"], ["run-bundle", str(self.root / f"{workload}.gsb")])

    def test_bundle_timings_are_opt_in_and_summarized_per_phase(self):
        self.args.bundle_timings = True
        self.args.warmups = 0

        def run(target, binary, workload, args, root, *, observer_args=None):
            if observer_args == ["cache"]:
                os.utime(self.entry)
            return {"target_sink": 1, "missing_events": 0, "ready_peak_rss_kib": 9,
                    "attach_latency_ns": 10, "diagnostic_tail": ['Bundle timings (us): {"cfi":42}']}

        with patch.object(bench.perf, "run_once", side_effect=run):
            samples = bench.measure(self.binary, self.target, self.args, self.entry, self.commands)
        for modes in samples.values():
            self.assertNotIn("timings_us", modes["script"][0])
            self.assertEqual(modes["bundle"][0]["timings_us"], {"cfi": 42})
        cost = {"elapsed_ns": 10, "bytes": 10}
        prep = {"cache": cost, "bundles": dict.fromkeys(bench.WORKLOADS, cost)}
        report = bench.markdown({"config": vars(self.args), "environment": {"target_bytes": 12},
                                 "preparation": prep, "workloads": bench.summarize(samples, prep)})
        self.assertIn("| cfi | 42.0 | 42.0 |", report)

    def test_native_index_does_not_count_as_an_analysis_cache(self):
        with patch.object(bench.hot, "run_checked") as run:
            run.return_value.stdout = "Native DWARF index available"
            with self.assertRaisesRegex(bench.hot.BenchmarkError, "fresh analysis cache"):
                bench.prepare(self.binary, self.target, self.args)

    def test_warmups_excluded_and_modes_rotate(self):
        def run(target, binary, workload, args, root, *, observer_args=None):
            if observer_args == ["cache"]:
                os.utime(self.entry)
            return {"target_sink": 1, "missing_events": 0, "ready_peak_rss_kib": 9}

        with patch.object(bench.perf, "run_once", side_effect=run) as calls:
            samples = bench.measure(self.binary, self.target, self.args, self.entry, self.commands)
        self.assertEqual(calls.call_count, 1 + 3 * 6)
        for workload in bench.WORKLOADS:
            for runs in samples[workload].values():
                self.assertEqual(len(runs), 2)
        order = [call.kwargs["observer_args"][0] for call in calls.call_args_list if call.args[2] == "print"]
        self.assertEqual(order, ["bundle", "script", "cache",
                                 "script", "cache", "bundle",
                                 "cache", "bundle", "script"])

    def test_only_untimed_cache_checks_force_recency_updates(self):
        for warmups in (0, 1, 2):
            aged = []

            def run(target, binary, workload, args, root, *, observer_args=None):
                if observer_args == ["cache"] and self.entry.stat().st_mtime <= 1:
                    aged.append(workload)
                    os.utime(self.entry)
                    latency = 999
                else:
                    latency = 10
                return {"target_sink": 1, "missing_events": 0, "ready_peak_rss_kib": 9,
                        "attach_latency_ns": latency}

            self.args.warmups = warmups
            with self.subTest(warmups=warmups), patch.object(bench.perf, "run_once", side_effect=run):
                samples = bench.measure(self.binary, self.target, self.args, self.entry, self.commands)
                self.assertCountEqual(aged, bench.WORKLOADS)
                for workload in bench.WORKLOADS:
                    latencies = [s["attach_latency_ns"] for s in samples[workload]["cache"]]
                    self.assertEqual(latencies, [10, 10])

    def test_cache_fallback_missing_event_and_wrong_checksum_fail_even_in_warmup(self):
        valid = {"target_sink": 1, "missing_events": 0, "ready_peak_rss_kib": 9}
        for change, message in [({}, "cache hit"), ({"missing_events": 1}, "missing events"),
                                ({"target_sink": 2}, "checksum"), ({"ready_peak_rss_kib": None}, "RSS")]:
            with self.subTest(change=change), patch.object(bench.perf, "run_once") as run:
                run.side_effect = [valid, valid | change, valid, valid]
                with self.assertRaisesRegex(bench.hot.BenchmarkError, message):
                    bench.measure(self.binary, self.target, self.args, self.entry, self.commands)

    def test_percentiles_and_break_even_use_script_as_reference(self):
        def samples(values):
            return [{"attach_latency_ns": value, "ready_peak_rss_kib": 1024} for value in values]

        runs = {"print": {"script": samples(range(20, 0, -1)), "bundle": samples([5] * 20),
                          "cache": samples([12] * 20)}}
        prep = {"cache": {"elapsed_ns": 1, "bytes": 32},
                "bundles": {"print": {"elapsed_ns": 12, "bytes": 42}}}
        rows = bench.summarize(runs, prep)
        self.assertEqual(rows["print"]["script"]["p50_ns"], 10.5)
        self.assertEqual(rows["print"]["script"]["p95_ns"], 19)
        self.assertEqual(rows["print"]["bundle"]["break_even_attaches"], 3)
        self.assertAlmostEqual(rows["print"]["bundle"]["speedup"], 2.1)
        self.assertIsNone(rows["print"]["cache"]["break_even_attaches"])
        self.assertIsNone(rows["print"]["script"]["break_even_attaches"])
        report = bench.markdown({"config": vars(self.args), "environment": {"target_bytes": 12},
                                 "preparation": prep, "workloads": rows})
        self.assertIn("2.10x | 3", report)
        self.assertIn("never", report)
