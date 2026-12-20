"""Measure offline script preparation time and process peak RSS on generated targets."""
import argparse
import json
from pathlib import Path
import platform
import re
import statistics
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cpp-compat"))
import run as matrix


def sample(cwd, binary, ghostscope):
    bundle = cwd / "trace.gsb"
    command = ["/usr/bin/time", "-f", "%M", "-o", "rss", ghostscope,
               "prepare", "-t", binary, "--script-file", "trace.gs",
               "--config", "config.toml", "-o", bundle]
    start = time.monotonic_ns()
    # Wait on pipe EOF. Polling a child without pipes can add nearly 50 ms.
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=90)
    elapsed = (time.monotonic_ns() - start) / 1e6
    if result.returncode:
        raise RuntimeError(f"{ghostscope} on {binary}: {result.stderr}")
    size = bundle.stat().st_size
    bundle.unlink()
    peak = int((cwd / "rss").read_text())
    if peak <= 0 or not size:
        raise RuntimeError("invalid peak RSS or empty bundle")
    return dict(ms=elapsed, peak_kib=peak, bundle_bytes=size)


def summarize(samples):
    return dict(samples=samples, median_ms=statistics.median(s["ms"] for s in samples),
                median_peak_kib=statistics.median(s["peak_kib"] for s in samples))


def measure(binary, ghostscope, repeats, base=None):
    oracle = subprocess.check_output([binary], stdin=subprocess.DEVNULL, text=True, timeout=10)
    script = matrix.script_for(matrix.parse_oracle(oracle))
    with tempfile.TemporaryDirectory() as temp:
        cwd = Path(temp)
        (cwd / "trace.gs").write_text(script)
        (cwd / "config.toml").write_text('[dwarf.debuginfod]\nenabled = "off"\n')
        head_runs, base_runs = [], []
        variants = [(ghostscope, head_runs)]
        if base:
            variants.append((base, base_runs))
        for i in range(repeats + 1):
            for executable, runs in variants:
                result = sample(cwd, binary, executable)
                if i:
                    runs.append(result)
            variants.reverse()
    report = dict(script=script, **summarize(head_runs))
    if base:
        report["base"] = summarize(base_runs)
        for key in ("median_ms", "median_peak_kib"):
            report[key + "_change_pct"] = 100 * (report[key] - report["base"][key]) / report["base"][key]
    return report


def comparison(rows):
    lines = ["## Offline preparation", "",
             "Median of measured runs. Increases above 15% in time or 20% in RSS trigger a warning.", "",
             "| Target | Base ms | Head ms | Change | Base MiB | Head MiB | Change | Result |",
             "|---|---:|---:|---:|---:|---:|---:|---|"]
    warnings = []
    for row in rows:
        name = row["name"]
        base = row["base"]
        wall = row["median_ms_change_pct"]
        rss = row["median_peak_kib_change_pct"]
        result = "Warning" if wall > 15 or rss > 20 else "OK"
        if result == "Warning":
            warnings.append(f"{name} preparation time {wall:+.1f}%, RSS {rss:+.1f}%")
        lines.append(f'| {name} | {base["median_ms"]:.2f} | {row["median_ms"]:.2f} | '
                     f'{wall:+.1f}% | {base["median_peak_kib"]/1024:.2f} | '
                     f'{row["median_peak_kib"]/1024:.2f} | {rss:+.1f}% | {result} |')
    return "\n".join(lines) + "\n", warnings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, default=Path("target/differential/build"))
    parser.add_argument("--ghostscope", type=Path, default=Path("target/debug/ghostscope"))
    parser.add_argument("--base-bin", type=Path, help="compare with a local baseline CLI")
    parser.add_argument("--select", default=r"^(gcc|g\+\+|rustc)-O2-d5-s1$")
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--report", type=Path, default=Path("target/differential/prepare.json"))
    args = parser.parse_args()
    build = args.build.resolve()
    manifest = build / "matrix.json"
    if args.repeats < 1 or (args.report.exists() and args.report.samefile(manifest)):
        parser.error("require positive repetitions and a report separate from matrix.json")
    gs = args.ghostscope.resolve()
    base = args.base_bin.resolve() if args.base_bin else None
    if base and args.report.suffix != ".json":
        parser.error("use a .json report for comparisons")
    rows = json.loads(manifest.read_text())
    measurements = []
    for row in rows:
        if not re.search(args.select, row["name"]):
            continue
        if row["build"]:
            raise RuntimeError(row["diagnostics"])
        sample = measure(build / row["name"], gs, args.repeats, base)
        measurements.append({**row, **sample})
        print(f'{row["name"]}: {sample["median_ms"]:.2f} ms, '
              f'{sample["median_peak_kib"] / 1024:.2f} MiB')
    if not measurements:
        parser.error("no matching builds")
    data = dict(ghostscope=str(gs), version=subprocess.check_output([gs, "--version"], text=True).strip(),
                platform=platform.platform(), measurements=measurements)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    if base:
        data["base_bin"] = str(base)
        summary, data["warnings"] = comparison(measurements)
        args.report.with_suffix(".md").write_text(summary)
        for warning in data["warnings"]:
            print(f"::warning::{warning}")
    args.report.write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    main()
