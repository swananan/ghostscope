"""Keep one target alive while repeatedly attaching and stopping GhostScope."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

from generate import build

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cpp-compat"))
import run as matrix


def bpf_ids(pid):
    # Measure just the programs and maps held by this observer. Other users
    # can load or unload unrelated programs during the test.
    ids = {"prog": set(), "map": set()}
    for path in Path(f"/proc/{pid}/fdinfo").iterdir():
        try:
            text = path.read_text()
        except FileNotFoundError:
            continue
        for kind, number in re.findall(r"^(prog|map)_id:\s+(\d+)$", text, re.M):
            ids[kind].add(int(number))
    if not all(ids.values()):
        raise RuntimeError(f"could not identify observer BPF objects: {ids}")
    return ids


def check_released(ids):
    deadline = time.monotonic() + 5
    while True:
        lingering = {}
        for kind, numbers in ids.items():
            data = subprocess.check_output(["bpftool", "-j", kind, "show"], timeout=10)
            remaining = numbers.intersection(obj["id"] for obj in json.loads(data))
            if remaining:
                lingering[kind] = remaining
        if not lingering:
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f"BPF objects still present after shutdown: {lingering}")
        time.sleep(0.1)


def snapshot(pid):
    proc = Path(f"/proc/{pid}")
    rss = next(line for line in (proc / "status").read_text().splitlines()
               if line.startswith("VmRSS:"))
    return dict(fds=len(list((proc / "fd").iterdir())), rss_kib=int(rss.split()[1]))


def exercise(cwd, target, checks, ghostscope, seconds, verify_bpf):
    stdout = cwd / "stdout"
    batches = 0
    peak_rss = 0
    with matrix.attached(cwd, target, ghostscope, matrix.script_for(checks)) as (gs, ready):
        if not ready:
            raise RuntimeError((cwd / "stderr").read_text())
        ids = bpf_ids(gs.pid) if verify_bpf else {}
        started = time.monotonic()
        offset = 0

        def complete(text):
            return text.count("GS") >= len(checks) and text.endswith("\n")

        while True:
            matrix.trigger(cwd, target)
            if not matrix.wait_for(stdout, gs, complete, 3, offset):
                raise RuntimeError(f"incomplete batch: {matrix.read_since(stdout, offset)}")
            text = matrix.read_since(stdout, offset)
            results, extra = matrix.compare(checks, text)
            failures = [c for c in results.values() if c["status"] != "pass"]
            if failures or extra:
                raise RuntimeError(f"failed batch: {failures}, unexpected: {extra}")
            offset += len(text.encode())
            current = snapshot(gs.pid)
            if batches == 0:
                first = current
            batches += 1
            peak_rss = max(peak_rss, current["rss_kib"])
            elapsed = time.monotonic() - started
            if elapsed >= seconds:
                break
            time.sleep(0.2)
    if gs.returncode or matrix.read_since(stdout, offset).strip():
        raise RuntimeError(f"unclean shutdown or extra events: {gs.returncode}, "
                           f"{matrix.read_since(stdout, offset)} {(cwd / 'stderr').read_text()}")
    if ids:
        check_released(ids)
    return dict(elapsed_seconds=elapsed, batches=batches, checks=batches * len(checks),
                objects_released={k: len(v) for k, v in ids.items()},
                first=first, last=current, peak_rss_kib=peak_rss)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghostscope", type=Path, default=Path("target/debug/ghostscope"))
    parser.add_argument("--cycles", type=int, default=20)
    parser.add_argument("--seconds", type=int, default=300, help="duration of first attachment")
    parser.add_argument("--check-bpf", action="store_true", help="require bpftool and verify release")
    args = parser.parse_args()
    if args.cycles < 1 or args.seconds < 0:
        parser.error("expected positive cycles and nonnegative seconds")
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        row, = build(root, ["gcc"], [1], ["2"], ["5"])
        if row["build"]:
            raise RuntimeError(row["diagnostics"])
        with matrix.fixture(root / row["name"]) as (cwd, target, checks):
            initial = snapshot(target.pid)
            for i in range(args.cycles):
                result = exercise(cwd, target, checks, args.ghostscope.resolve(),
                                  args.seconds if i == 0 else 0, args.check_bpf)
                current = snapshot(target.pid)
                if current["fds"] != initial["fds"]:
                    raise RuntimeError(f"target FD count changed: {initial}, {current}")
                print(json.dumps(dict(cycle=i + 1, target=current, **result)), flush=True)


if __name__ == "__main__":
    main()
