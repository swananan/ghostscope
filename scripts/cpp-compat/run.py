"""Attach GhostScope to each fixture and compare complete, keyed output lines."""
import argparse
import collections
import json
import re
import signal
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def script_for(checks):
    groups = collections.defaultdict(list)
    for key, (probe, expr, _) in checks.items():
        # A rejected argument must not hide its sibling at the LLVM entry point.
        group = key if probe.startswith("llvm::") else ""
        groups[probe, group].append(f'    print "{key}={{}}", {expr};')
    return "".join("trace " + name + " {\n" + "\n".join(lines) + "\n}\n"
                   for (name, _), lines in groups.items())


def compare(checks, stdout):
    seen = collections.defaultdict(list)
    unexpected = []
    for line in stdout.splitlines():
        if line.strip() in ("", "READY"):
            continue
        key, sep, value = line.lstrip().partition("=")
        if sep and key in checks:
            seen[key].append(value)
        else:
            unexpected.append(line)
    results = {}
    for key, (probe, expr, expected) in checks.items():
        values = seen[key]
        if not values:
            status = "missing"
        elif len(values) != 1:
            status = "duplicate"
        elif values[0] == expected:
            status = "pass"
        elif re.search(
            r"<(?:unavailable|unreadable|internal fields|address compute failed|not expanded)|ExprError",
            values[0],
        ):
            status = "diagnostic"
        else:
            status = "mismatch"
        results[key] = dict(probe=probe, expr=expr, expected=expected,
                            observed=values, status=status)
    return results, unexpected


def wait_for(path, process, predicate, seconds):
    until = time.monotonic() + seconds
    while not predicate(path.read_text()):
        if process.poll() is not None or time.monotonic() >= until:
            return False
        time.sleep(0.02)
    return True


def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def capture(binary, ghostscope, only):
    with tempfile.TemporaryDirectory() as temp:
        cwd = Path(temp)
        oracle, stdout, stderr = (cwd / f for f in ("oracle", "stdout", "stderr"))
        (cwd / "config.toml").write_text(
            "[ebpf]\nmem_dump_cap = 256\n[value_adapters]\nmax_sequence_elements = 4\n"
        )
        with oracle.open("w") as stream:
            target = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=stream, cwd=cwd)
        try:
            if not wait_for(oracle, target, lambda s: s.endswith("READY\n"), 10):
                raise RuntimeError("fixture failed before READY")
            checks = {}
            for i, line in enumerate(oracle.read_text().splitlines()[:-1]):
                probe, expr, value = line.split("\t")
                if not only or only.search(probe + "/" + expr):
                    checks[f"GS{i}"] = (probe, expr, value)
            if not checks:
                raise RuntimeError("empty selection")
            script = script_for(checks)
            (cwd / "trace.gs").write_text(script)
            cmd = [ghostscope, "-p", str(target.pid), "--script-file", "trace.gs",
                   "--script-output", "plain", "--no-status", "--no-log",
                   "--emit-ready-marker", "READY", "--config", "config.toml"]
            with stdout.open("w") as out, stderr.open("w") as err:
                gs = subprocess.Popen(cmd, cwd=cwd, stdout=out, stderr=err)
            try:
                ready = wait_for(stdout, gs, lambda s: "READY" in s.splitlines(), 60)
                if ready:
                    target.stdin.write(b"x")
                    target.stdin.flush()
                    if not wait_for(oracle, target, lambda s: s.endswith("DONE\n"), 5):
                        raise RuntimeError("fixture failed during probes")
                    # Some probes may have failed to compile. Drain the others
                    # and classify every absent key after graceful shutdown.
                    wait_for(stdout, gs, lambda s: s.count("GS") >= len(checks), 2)
            finally:
                stop(gs)
            results, extra = compare(checks, stdout.read_text())
            return dict(ready=ready, exit=gs.returncode, checks=results, extra=extra,
                        script=script, stderr=stderr.read_text(), stdout=stdout.read_text())
        finally:
            target.stdin.close()
            try:
                target.wait(timeout=2)
            except subprocess.TimeoutExpired:
                stop(target)
            if target.returncode:
                raise RuntimeError(f"fixture exited with status {target.returncode}")


def markdown(rows):
    lines = [
        "# GhostScope C++ compatibility",
        "",
        "| Build | Passed | Mismatch | Diagnostic | Missing | Duplicate | Result |",
        "|---|---:|---:|---:|---:|---:|---|",
    ]
    failures = collections.Counter()
    for row in rows:
        counts = collections.Counter()
        for c in row.get("checks", {}).values():
            counts[c["status"]] += 1
            if c["status"] != "pass":
                failures[c["probe"], c["expr"], c["status"]] += 1
        result = "pass" if row["ok"] else "fail"
        if row["build"]:
            result = "build failed"
        elif not row.get("ready"):
            result = "no attachment"
        lines.append(f'| {row["name"]} | {counts["pass"]} | {counts["mismatch"]} | '
                     f'{counts["diagnostic"]} | {counts["missing"]} | '
                     f'{counts["duplicate"]} | {result} |')
    if failures:
        lines.extend(["", "## Failed checks", ""])
        for (probe, expr, status), n in failures.most_common():
            lines.append(f"- `{probe}` → `{expr}` ({status} in {n} builds)")
    lines.extend(["", "See the JSON report for commands, scripts, expected and observed values,",
                  "stderr and isolated reruns. A missing value is never counted as a match.", ""])
    return "\n".join(lines)


def run(args):
    if args.report.suffix != ".json":
        raise SystemExit("--report must end in .json")
    build = args.build.resolve()
    gs = args.ghostscope.resolve()
    manifest = build / "matrix.json"
    if (args.report.resolve() == manifest.resolve()
            or (args.report.exists() and args.report.samefile(manifest))):
        raise SystemExit("--report cannot overwrite the build manifest")
    rows = json.loads(manifest.read_text())
    if any("checks" in row or "ok" in row for row in rows):
        raise SystemExit("matrix.json contains previous results, rebuild the targets")
    rows = [r for r in rows if re.search(args.select, r["name"])]
    if not rows:
        raise SystemExit("empty matrix")
    only = re.compile(args.only) if args.only else None

    def process(build_row):
        row = dict(build_row, ok=False)
        if not row["build"]:
            try:
                row.update(capture(build / row["name"], gs, only))
            except (RuntimeError, OSError, ValueError) as e:
                row["error"] = str(e)
        counts = collections.Counter(c["status"] for c in row.get("checks", {}).values())
        row["ok"] = bool(not row["build"] and "error" not in row and counts
                         and set(counts) == {"pass"} and not row["extra"]
                         and row["ready"] and row["exit"] == 0)
        print(row["name"], dict(counts), row.get("error", ""), flush=True)
        return row

    with ThreadPoolExecutor(args.jobs) as pool:
        report = list(pool.map(process, rows))
    # Rerun a representative for each failure in isolation. Keep the original
    # result even when the isolated script succeeds (e.g. a sibling failed).
    reduced = set()
    for row in report:
        if not row.get("ready"):
            continue
        for check in row["checks"].values():
            path = check["probe"] + "/" + check["expr"]
            signature = (path, check["status"])
            if check["status"] == "pass" or signature in reduced:
                continue
            reduced.add(signature)
            single = re.compile("^" + re.escape(path) + "$")
            try:
                check["isolated"] = capture(build / row["name"], gs, single)
            except (RuntimeError, OSError, ValueError) as e:
                check["isolated"] = {"error": str(e)}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n")
    args.report.with_suffix(".md").write_text(markdown(report))
    return any(not row["ok"] for row in report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, default=Path("target/cpp-compat/build"))
    parser.add_argument("--ghostscope", type=Path, default=Path("target/debug/ghostscope"))
    parser.add_argument("--select", default=".", help="regex matching compiler-Ox-dN")
    parser.add_argument("--only", help="regex matching probe/expression")
    parser.add_argument("--report", type=Path, default=Path("target/cpp-compat/report.json"))
    parser.add_argument("--jobs", type=int, default=2)
    raise SystemExit(run(parser.parse_args()))
