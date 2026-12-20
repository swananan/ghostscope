"""Publish bounded CI summaries and check that the requested coverage ran."""
import argparse
from collections import Counter
import itertools
import json
from pathlib import Path
import shutil

from generate import COMPILERS, FIXED_SEEDS


def cell(value):
    return str(value).replace("\n", " ").replace("|", "&#124;").replace("`", "'")[:150]


def matrix_summary(rows, seeds, nightly):
    expected = {f"{cc}-O{opt}-d{dwarf}-s{seed}"
                for cc, opt, dwarf, seed in itertools.product(COMPILERS, "023", "45", seeds)}
    counts = Counter()
    errors = []
    if (len(seeds) != len(set(seeds))
            or len(seeds) != len(FIXED_SEEDS) + (50 if nightly else 0)
            or not set(FIXED_SEEDS).issubset(seeds)):
        errors.append("Incorrect seed coverage")
    if {row["name"] for row in rows} != expected or len(rows) != len(expected):
        errors.append("Incomplete or duplicated build matrix")

    failures = []
    for row in rows:
        name = row["name"]
        checks = row.get("checks", {})
        if not row["ok"] or len(checks) != 24:
            detail = row.get("error") or row.get("diagnostics") or row.get("stderr")
            errors.append(f"{name} — {detail or 'see the artifact for details'}")
        for check in checks.values():
            counts[check["status"]] += 1
            if check["status"] != "pass":
                failures.append((name, check["expr"], check["expected"],
                                 check["observed"], check["status"]))

    print(f"**{counts['pass']:,} / {len(expected) * 24:,} checks passed** "
          f"({len(rows):,} / {len(expected):,} builds reported, {len(seeds)} seeds).")
    if errors:
        print("\nFailed builds or coverage checks\n")
        for error in errors[:10]:
            print(f"- {cell(error)}")
    if failures:
        print("\n| Build | Expression | Expected | Observed | Status |")
        print("|---|---|---|---|---|")
        for failure in failures[:10]:
            print("| " + " | ".join(cell(x) for x in failure) + " |")
    print("\nSee the artifact for compiler commands, sources, seeds, scripts and isolated retries.")
    return not errors and not failures


def soak_summary(cycles, weekly):
    expected = 100 if weekly else 20
    minimum = 3600 if weekly else 300
    elapsed = cycles[0].get("elapsed_seconds", 0) if cycles else 0
    checks = sum(c["checks"] for c in cycles)
    print(f"\n**{len(cycles)} / {expected} attach cycles** with {checks:,} value checks.")
    print(f"First attachment measured {elapsed:.3f} seconds (minimum {minimum}).")
    return ([c["cycle"] for c in cycles] == list(range(1, expected + 1))
            and elapsed >= minimum and cycles[0].get("batches", 0) > 1
            and all(c.get("batches", 0) > 0 and c["checks"] == 24 * c["batches"]
                    and c["objects_released"].get("prog", 0) > 0
                    and c["objects_released"].get("map", 0) > 0 for c in cycles))


def publish(suite, build, results):
    print(f"## Differential regression ({suite})\n")
    results.mkdir(parents=True, exist_ok=True)
    ok = True
    if suite != "weekly":
        for src in build.glob("case_*.*"):
            shutil.copyfile(src, results / src.name)
        for name in ("matrix.json", "seeds.json"):
            if (build / name).exists():
                shutil.copyfile(build / name, results / name)
        report = results / "report.json"
        checkpoint = results / "report.partial.jsonl"
        if (checkpoint.exists() or report.exists()) and (results / "seeds.json").exists():
            if checkpoint.exists():
                # An interrupted write may leave half a JSON object at EOF.
                with checkpoint.open("rb") as stream:
                    rows = [json.loads(line) for line in stream if line.endswith(b"\n")]
                print("Interrupted run. Showing completed targets from report.partial.jsonl.\n")
                ok = False
            else:
                rows = json.loads(report.read_text())
            seeds = json.loads((results / "seeds.json").read_text())
            ok = matrix_summary(rows, seeds, suite == "nightly") and ok
            for row in rows:
                if row.get("script"):
                    (results / f'{Path(row["name"]).name}.gs').write_text(row["script"])
        else:
            print("Missing matrix report or seeds. Check the compilation and tracing logs.")
            ok = False
    if suite != "fixed":
        path = results / "soak.jsonl"
        cycles = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
        ok = soak_summary(cycles, suite == "weekly") and ok
    return ok


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=["fixed", "nightly", "weekly"], required=True)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    args = parser.parse_args()
    raise SystemExit(not publish(args.suite, args.build, args.results))
