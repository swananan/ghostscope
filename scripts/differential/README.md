# Generated variable checks

Each target evaluates the expressions in its own language, prints the expected
values, flushes stdout and waits on stdin. The [comparison driver](../cpp-compat/run.py)
creates a keyed trace script and waits for GhostScope's post-attach marker before
triggering the probes. The object stays alive and unchanged until the observer
stops. Each key must appear exactly once with the entire expected decimal value.
A missing, duplicate, unexpected or diagnostic line fails the run. The JSON
preserves the original verdict even when an isolated retry succeeds.

The four probes cover signed and unsigned integers from 8 to 64 bits, a scalar
argument, pointer fields, first/middle/last array indices, nested records, arrays
of records, two-dimensional arrays and arithmetic. C++ uses a class template.
Rust uses a generic type and its native layout. A seeded shuffle varies field
order and padding. Seeds modulo four select integer extrema, randomized high-bit
values, positive maxima and zero, or values across the full range. Distinct
function bodies prevent optimized builds from folding probe addresses together.

See the [validation report in Chinese](REPORT.md) for a measured example.

## Run from the repository root

Build the CLI first. Run privileged commands only with trusted sources, binaries
and build directories. The host tests need an executable temporary directory
and the toolchains on the test process's PATH.

```sh
cargo build -p ghostscope --all-features
python3 -B scripts/differential/generator_tests.py
python3 -B scripts/cpp-compat/matrix_tests.py
python3 -B scripts/differential/ci_tests.py
sudo -E "$(command -v cargo)" test -p ghostscope-e2e-tests --all-features \
  --test differential_execution test_generated_variable_reads -- --nocapture
```

The Python tests require GCC, G++, rustc, Python 3 and binutils. They check
the native values across languages, probe addresses and the comparison protocol
without eBPF. The standard host smoke test traces three builds at O0, DWARF 5,
seed 1. Container runs skip these host-only targets.

Use the exact filter for each opt-in test. The full matrix adds Clang and
Clang++, with O0/O2/O3, DWARF 4/5 and seeds 0–3 for all five compilers.
It prints the path to the JSON and Markdown reports. Failed comparisons
retain the generated sources and binaries for inspection.

```sh
sudo -E "$(command -v cargo)" test -p ghostscope-e2e-tests --all-features \
  --test differential_execution manual_differential_matrix -- --nocapture
sudo -E "$(command -v cargo)" test -p ghostscope-e2e-tests --all-features \
  --test differential_execution manual_differential_soak -- --nocapture
```

The soak keeps a single target alive for 20 successive CLI sessions, exercising
the first attachment for five minutes. It checks each batch and the target FD
count, reports observer FD and RSS samples, and uses `bpftool` to verify that
program and map IDs visible in the observer's fdinfo disappear after shutdown.
It does not track unrelated objects, kernel memory or every transient allocation.
For longer runs, use `python3 scripts/differential/soak.py --cycles 100 --seconds 3600 --check-bpf`
with tracing privileges.

## CI coverage

The standard host e2e job runs the 72-check smoke test. The separate
[Differential Regression workflow](../../.github/workflows/differential-regression.yml)
uses Ubuntu 24.04 x86-64 and supports all three suites through **Run workflow**.

| Suite | Automatic trigger | Coverage |
| --- | --- | --- |
| `fixed` | PRs to `main` touching GhostScope crates, the harness, toolchain, Cargo manifests or this workflow | 120 builds, 2,880 live checks |
| `nightly` | Daily at 18:17 UTC | Fixed seeds plus 50 generated seeds, 1,620 builds, 38,880 live checks, then 20 attach cycles with a five-minute first attachment |
| `weekly` | Saturday at 20:47 UTC | 100 attach cycles with a one-hour first attachment |

Compilation errors, incorrect reads and incomplete coverage fail the job.
Both soak suites check the first attachment's measured sampling time against
the minimum of 300 or 3,600 seconds, excluding setup and shutdown. They require
24 checks per batch and evidence from `bpftool` that each observer's programs
and maps were released. The summary shows up to ten failing checks with
expected and observed values. The workflow retains available reports, seeds,
compiler commands, sources, trace scripts and soak logs for 30 days. It omits
the generated executables.

Each completed target is flushed to `report.partial.jsonl` in completion order.
After the final JSON and Markdown reports are written and isolated retries
finish, the driver removes this file. If the comparison is interrupted, the
summary uses complete lines from the checkpoint, recovers available trace
scripts and fails the job. Preserve the checkpoint before reusing a report path.

To reproduce a nightly run, use its revision and the run ID in `run.txt`.
Rerunning the same GitHub run reuses its seed sequence. For example, to
regenerate run 76489 locally, use
`python3 scripts/differential/generate.py --nightly-run 76489`.
Use `--seeds` with the recorded values from `seeds.json` to replay across
Python versions. After reducing a failure, add the case to the deterministic
regression tests so it runs on subsequent PRs.

## Reproduce or extend a case

```sh
python3 scripts/differential/generate.py --compilers gcc rustc --opt 2 --dwarf 5 --seeds 1 37
python3 scripts/cpp-compat/run.py --build target/differential/build \
  --select '^rustc-O2-d5-s37$' --only 'probe_math/' \
  --report target/differential/replay.json
```

Only the second command requires tracing privileges. Omit the selection flags
to compare every generated case. Run the generator without arguments for the
full matrix. Run the commands in `matrix.json` from the generator's original
working directory so rustup selects the same toolchain. When replaying CI
artifacts, replace the recorded output directory in both the source and binary
paths with your local directory. A new generation replaces the manifest. Use a fresh
`--out` directory to retain a previous matrix. Record the seed, compiler version,
source and GhostScope revision when reporting failures.

## Offline benchmark

```sh
python3 scripts/differential/generate.py --compilers gcc g++ rustc --opt 2 --dwarf 5 --seeds 1
python3 scripts/differential/prepare_bench.py --ghostscope target/debug/ghostscope
```

This uses GNU `/usr/bin/time` on Linux without tracing privileges. Each build
gets one warmup and five fresh `ghostscope prepare` invocations. The JSON in
`target/differential/prepare.json` contains raw process wall times, peak RSS
in KiB, bundle sizes and scripts. Time includes startup, DWARF indexing, code
generation and writing the bundle. It excludes target compilation, attach and
event handling. Keep build profiles and host load comparable. For target
slowdown and loss use the [runtime benchmark](../runtime-perf/README.md).

Pass `--base-bin /path/to/base/ghostscope` to compare release builds as in
[Runtime Perf Regression](../../.github/workflows/runtime-perf-regression.yml).
The benchmark alternates the order of the two binaries for each pair of runs.
The Markdown summary next to the JSON flags median time increases above 15%
and median peak RSS increases above 20%. These warnings are advisory.
