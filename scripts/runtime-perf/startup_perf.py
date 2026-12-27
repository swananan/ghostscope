#!/usr/bin/env python3
"""Compare CLI startup with uncached DWARF, a prepared analysis cache and a trace bundle."""

from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import tempfile
import time

import runtime_perf as perf
from runtime_perf import hot


MODES = ("script", "cache", "bundle")
WORKLOADS = ("print", "backtrace")
GENERATOR = Path(__file__).resolve().parents[1] / "dwarf-perf" / "generate_parse_stress.py"
SOURCE = Path(perf.__file__).with_name("runtime_target.c")


def build_target(compiler: Path, root: Path, corpus: str) -> Path:
    target = root / "runtime_target"
    sources = [str(SOURCE)]
    if corpus != "tiny":
        # Link the corpus without its main so that the probe and call chain stay identical.
        units = root / "corpus"
        options = ["--units", "4", "--functions-per-unit", "8"] if corpus == "small" else []
        hot.run_checked([sys.executable, str(GENERATOR), "--preset", "medium",
                         "--output-dir", str(units), *options])
        sources.extend(str(path) for path in sorted(units.glob("unit_*.c")))
    hot.run_checked([str(compiler), *perf.COMPILER_FLAGS, "-o", str(target), *sources])
    return target


def prepare(binary: Path, target: Path, args: argparse.Namespace) -> tuple[dict, Path, dict]:
    root = target.parent
    config = root / "config.toml"
    # --analysis-cache-dir explicitly opts in for the cache path only.
    config.write_text("[ebpf]\nbacktrace_depth = 8\n[dwarf.analysis_cache]\nenabled = false\n"
                      "[dwarf.debuginfod]\nenabled = \"off\"\n")
    cache_dir = root / "cache"
    prefix = [str(hot.resolve_tool("taskset")), "-c", str(args.observer_cpu), str(binary)]

    def timed(command: list[str]) -> tuple[int, subprocess.CompletedProcess]:
        start = time.monotonic_ns()
        result = hot.run_checked([*prefix, *command], cwd=root, timeout=args.prepare_timeout)
        return time.monotonic_ns() - start, result

    cache_args = ["--analysis-cache-dir", str(cache_dir)]
    elapsed, result = timed(["--prepare", "-t", str(target), "--config", str(config),
                             "--no-log", "--debuginfod", "off", *cache_args])
    entries = list(cache_dir.rglob("*.bin"))
    if "Prepared analysis cache for" not in result.stdout or len(entries) != 1:
        raise hot.BenchmarkError(f"expected one fresh analysis cache entry\n{result.stdout}\n{result.stderr}")
    entry = entries[0]
    preparation = {"cache": {"elapsed_ns": elapsed, "bytes": entry.stat().st_size}, "bundles": {}}
    commands = {}
    for workload in WORKLOADS:
        script = root / f"{workload}.gs"
        script.write_text(perf.SCRIPTS[workload] + "\n")
        bundle = root / f"{workload}.gsb"
        elapsed, _ = timed(["prepare", "-t", str(target), "--config", str(config),
                            "--script-file", str(script), "-o", str(bundle)])
        preparation["bundles"][workload] = {"elapsed_ns": elapsed, "bytes": bundle.stat().st_size}
        normal = perf.script_args(target, script, config)
        commands[workload] = {
            "script": [*normal, "--no-analysis-cache"],
            "cache": [*normal, *cache_args],
            "bundle": ["run-bundle", str(bundle)] + (["--startup-timings"] if args.bundle_timings else []),
        }
    return preparation, entry, commands


def measure(binary: Path, target: Path, args: argparse.Namespace, entry: Path, commands: dict) -> dict:
    samples = {workload: {mode: [] for mode in MODES} for workload in WORKLOADS}
    baseline = perf.run_once(target, None, "baseline", args, target.parent)

    def sample(workload: str, mode: str, *, verify_hit: bool = False) -> dict:
        # A validated hit refreshes an old entry's LRU timestamp. Force this
        # write only during an untimed check so normal recency throttling
        # remains active for every recorded sample.
        if verify_hit:
            os.utime(entry, (1, 1))
        run = perf.run_once(target, binary, workload, args, target.parent,
                            observer_args=commands[workload][mode])
        if verify_hit and entry.stat().st_mtime <= 1:
            raise hot.BenchmarkError("analysis cache hit could not be verified")
        if run["target_sink"] != baseline["target_sink"] or run["missing_events"]:
            raise hot.BenchmarkError(f"{workload}/{mode}: invalid checksum or missing events")
        if not run["ready_peak_rss_kib"]:
            raise hot.BenchmarkError("missing observer peak RSS at readiness")
        if mode == "bundle" and args.bundle_timings:
            prefix = "Bundle timings (us): "
            line = next((line for line in run["diagnostic_tail"] if line.startswith(prefix)), None)
            if line is None:
                raise hot.BenchmarkError("missing bundle startup timings")
            run["timings_us"] = json.loads(line.removeprefix(prefix))
        return run

    if not args.warmups:
        for workload in WORKLOADS:
            sample(workload, "cache", verify_hit=True)
    for rep in range(-args.warmups, args.repetitions):
        # Rotate the starting mode and alternate which workload goes first.
        offset = rep % len(MODES)
        for workload in (reversed(WORKLOADS) if rep % 2 else WORKLOADS):
            for mode in MODES[offset:] + MODES[:offset]:
                print(f"startup-perf: repetition={rep} {workload}/{mode}", flush=True)
                run = sample(workload, mode, verify_hit=mode == "cache" and rep == -1)
                if rep >= 0:
                    samples[workload][mode].append(run)
    return samples


def artifact_for(preparation: dict, workload: str, mode: str) -> dict | None:
    if mode == "script":
        return None
    if mode == "cache":
        return preparation["cache"]
    return preparation["bundles"][workload]


def summarize(samples: dict, preparation: dict) -> dict:
    workloads = {}
    for workload, modes in samples.items():
        raw = statistics.median(run["attach_latency_ns"] for run in modes["script"])
        rows = {}
        for mode, runs in modes.items():
            latencies = sorted(run["attach_latency_ns"] for run in runs)
            median = statistics.median(latencies)
            saved = raw - median
            artifact = artifact_for(preparation, workload, mode)
            break_even = math.ceil(artifact["elapsed_ns"] / saved) if artifact and saved > 0 else None
            rows[mode] = {
                "runs": runs,
                "p50_ns": median,
                "p95_ns": latencies[math.ceil(0.95 * len(latencies)) - 1],
                "median_ready_peak_rss_kib": statistics.median(r["ready_peak_rss_kib"] for r in runs),
                "speedup": raw / median,
                "break_even_attaches": break_even,
            }
        workloads[workload] = rows
    return workloads


def markdown(results: dict) -> str:
    env = results["environment"]
    cfg = results["config"]
    lines = [
        "## GhostScope startup performance", "",
        f"Build {cfg['build_profile']} · Corpus {cfg['corpus']} · Target {env['target_bytes']:,} bytes"
        f" · Samples per row {cfg['repetitions']} · Warmups per row {cfg['warmups']}", "",
        "| Workload | Mode | Ready P50 ms | P95 ms | Peak RSS MiB | Prepare ms | Artifact bytes | Speedup | Break-even attaches |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    prep = results["preparation"]
    for workload, modes in results["workloads"].items():
        for mode, row in modes.items():
            artifact = artifact_for(prep, workload, mode)
            cost = f"{artifact['elapsed_ns'] / 1e6:.2f} | {artifact['bytes']:,}" if artifact else "— | —"
            count = row["break_even_attaches"] or ("never" if artifact else "—")
            lines.append(
                f"| {workload} | {mode} | {row['p50_ns'] / 1e6:.2f} | {row['p95_ns'] / 1e6:.2f} | "
                f"{row['median_ready_peak_rss_kib'] / 1024:.2f} | {cost} | {row['speedup']:.2f}x | {count} |"
            )
    lines += [
        "", "Ready spans observer launch through the post-attach marker. Peak RSS is median VmHWM at ready.",
        "Each artifact was prepared once. Both workloads share the cache. Each bundle contains one script.",
        "Break-even uses the preparation cost divided by median savings over script, rounded up.",
    ]
    if cfg.get("bundle_timings"):
        lines += ["", "### Bundle phases (median µs)", "",
                  "| Phase | " + " | ".join(WORKLOADS) + " |", "|---|" + "---:|" * len(WORKLOADS)]
        samples = [results["workloads"][w]["bundle"]["runs"] for w in WORKLOADS]
        for phase in samples[0][0]["timings_us"]:
            values = [statistics.median(r["timings_us"][phase] for r in runs) for runs in samples]
            lines.append(f"| {phase} | " + " | ".join(f"{value:,.1f}" for value in values) + " |")
    return "\n".join(lines) + "\n"


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", hot.repo_root() / "target"))
    parser.add_argument("--ghostscope-bin", type=Path)
    parser.add_argument("--bundle-timings", action="store_true", help="collect run-bundle phase timings")
    parser.add_argument("--build-profile", choices=["debug", "release", "unspecified"], default="unspecified")
    parser.add_argument("--corpus", choices=["tiny", "small", "medium"], default="small")
    parser.add_argument("--repetitions", type=perf.positive_int, default=20)
    parser.add_argument("--warmups", type=perf.nonnegative_int, default=1)
    parser.add_argument("--target-cpu", type=perf.nonnegative_int)
    parser.add_argument("--observer-cpu", type=perf.nonnegative_int)
    parser.add_argument("--ready-timeout", type=perf.positive_float, default=120)
    parser.add_argument("--prepare-timeout", type=perf.positive_float, default=600)
    parser.add_argument("--output-json", type=Path, default=Path("startup_perf.json"))
    parser.add_argument("--output-markdown", type=Path, default=Path("startup_perf.md"))
    # One validated event is sufficient after the marker. Keep the target alive until drained.
    parser.set_defaults(iterations=1, inner_work=32, target_timeout=30, drain_timeout=5)
    args = parser.parse_args(argv)
    if args.ghostscope_bin is None:
        if args.build_profile == "unspecified":
            args.build_profile = "debug"
        args.ghostscope_bin = target_dir / args.build_profile / "ghostscope"
    if args.output_json.resolve() == args.output_markdown.resolve():
        parser.error("JSON and Markdown outputs must use different paths")
    return args


def main(argv=None):
    args = parse_args(argv)
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise hot.BenchmarkError("startup measurements require Linux x86_64")
    binary = args.ghostscope_bin.expanduser().resolve(strict=True)
    compiler = hot.resolve_compiler()
    cpus = perf.select_cpus(args)
    os.sched_setaffinity(0, cpus["harness"])
    with tempfile.TemporaryDirectory(prefix="ghostscope-startup-") as temp:
        target = build_target(compiler, Path(temp), args.corpus)
        preparation, entry, commands = prepare(binary, target, args)
        samples = measure(binary, target, args, entry, commands)
        results = {
            "schema_version": 1,
            "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "config": {key: getattr(args, key) for key in ("build_profile", "corpus", "repetitions", "warmups", "bundle_timings")},
            "environment": {
                "kernel": platform.release(), "cpu_model": hot.cpu_model_name(), "cpus": cpus,
                "binary": str(binary), "binary_sha256": perf.sha256(binary),
                "compiler": hot.capture_version_line([str(compiler), "--version"]),
                "compiler_flags": perf.COMPILER_FLAGS, "target_bytes": target.stat().st_size,
                "target_sha256": perf.sha256(target), "scripts": {w: perf.SCRIPTS[w] for w in WORKLOADS},
            },
            "preparation": preparation, "workloads": summarize(samples, preparation),
        }
    report = markdown(results)
    for path, content in ((args.output_json, json.dumps(results, indent=2) + "\n"), (args.output_markdown, report)):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        path.chmod(0o644)
    print(report, end="")
    print(f"JSON_RESULT={args.output_json}")
    print(f"MARKDOWN_RESULT={args.output_markdown}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (hot.BenchmarkError, subprocess.TimeoutExpired, OSError) as exc:
        print(f"startup benchmark error: {exc}", file=sys.stderr)
        raise SystemExit(1)
