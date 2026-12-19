# C++ live compatibility matrix

Each build runs a C++20 program that prints its own expected values, then waits
for GhostScope to attach. The driver generates a trace script from these records
and sends one byte to trigger the probes. A check passes only if its identifier
occurs exactly once and the entire rendered value matches. The program keeps the
objects alive and unchanged through the probe hits. Each build covers 67
fixture checks and, with LLVM enabled, two additional checks. The compound
expressions exercise unsigned arithmetic, shifts, comparisons and decimal
output, with a signed negative value as a control.

## Run from the repository root

Build the CLI and the targets as a regular user. Supply the installed C++
compiler names or paths. A small run can use just `g++ --opt 02 --dwarf 5`.

```sh
cargo build -p ghostscope --all-features
python3 scripts/cpp-compat/build.py g++-12 g++-13 clang++-17 clang++-18
python3 scripts/cpp-compat/run.py
```

The last command needs the usual GhostScope tracing privileges. If using
`sudo`, run it only on a trusted checkout, build directory and binaries.
The default directory is `target/cpp-compat/build`. For a separate run, pass
`--out DIR` to the builder and `--build DIR` to the driver.

To also test an unmodified LLVM function, supply a local LLVM source tree
and a generated include tree containing `llvm/Config/llvm-config.h`.
The tested LLVM revision is listed in [the report](REPORT.md).
Only the driver and `lib/Demangle/Demangle.cpp` vary across builds. The
other demangler units are built once with `g++ -O1`. The probe observes
`Result` and `MangledName` on entry to `llvm::nonMicrosoftDemangle`.
The driver supplies a copy of a previously demangled string as the initial
output buffer so the two parameters have distinct, nonempty contents.

```sh
python3 scripts/cpp-compat/build.py g++-12 g++-13 clang++-17 clang++-18 \
    --llvm ../llvm-project/llvm --llvm-include /usr/lib/llvm-22/include
python3 scripts/cpp-compat/run.py --report target/cpp-compat/llvm.json
```

## Inspect a failure

The driver writes JSON and a Markdown summary next to it. The report path
must be separate from the build manifest `matrix.json`. If the manifest
contains prior results, rebuild the targets before tracing again. It exits nonzero
for build failures, missing or duplicate values, unexpected output, value
differences and unsuccessful tracing. The JSON retains the full script,
compiler command, target values, CLI output and stderr. The first failure of
each expression and status is retried as a single print in a fresh process.
The `isolated` record preserves that result without changing the original verdict.

```sh
python3 scripts/cpp-compat/run.py --select '^g\+\+-13-O2-d5$' \
    --only 'probe_width/.*wide' --report target/cpp-compat/width.json
python3 scripts/cpp-compat/matrix_tests.py
```

`--select` and `--only` take regular expressions. `--only` matches
`probe/expression`. Use `--ghostscope PATH` to compare CLI builds against
the same targets. Use `--standalone` at build time to try Clang's
`-fstandalone-debug` separately from its default debug information.

The target computes the expected vector prefix for a 256-byte capture
budget and the expected map prefix for four nested elements. Both the
prefix and truncation reason must match. Adjust the oracle when changing
these limits. The string renderer handles the fixture's ASCII and embedded
NUL inputs. The matrix targets x86-64 Linux and libstdc++.
