"""Build an unprivileged, reproducible C++ probe matrix."""
import argparse
import itertools
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent


def build(args):
    if len({Path(c).name for c in args.cxx}) != len(args.cxx):
        raise SystemExit("use distinct compiler executable names for each version")
    if not set(args.opt) <= set("0123s") or not set(args.dwarf) <= set("45"):
        raise SystemExit("use --opt 0123s and --dwarf 45 or subsets of them")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    manifest = out / "matrix.json"
    manifest.unlink(missing_ok=True)
    sources = [HERE / "fixture.cpp"]
    if args.llvm:
        llvm = args.llvm.resolve()
        lib = llvm / "lib/Demangle"
        includes = ["-I", llvm / "include", "-I", args.llvm_include.resolve()]
        # Only the probed translation unit needs to vary across the matrix.
        others = sorted(set(lib.glob("*.cpp")) - {lib / "Demangle.cpp"})
        subprocess.run(["g++", "-std=c++20", "-O1", *includes, "-c", *others],
                       cwd=out, check=True)
        sources += ["-DWITH_LLVM", *includes, lib / "Demangle.cpp",
                    *(out / p.with_suffix(".o").name for p in others)]

    def compile_one(cell):
        cxx, opt, dwarf = cell
        name = f"{Path(cxx).name}-O{opt}-d{dwarf}"
        flags = ["-std=c++20", f"-O{opt}", "-g", f"-gdwarf-{dwarf}"]
        if args.standalone and "clang" in cxx:
            flags.append("-fstandalone-debug")
        cmd = [cxx, *flags, *sources, "-o", out / name]
        result = subprocess.run(cmd, capture_output=True, text=True)
        print(name, result.returncode, flush=True)
        return dict(name=name, command=list(map(str, cmd)), compiler=versions[cxx],
                    build=result.returncode, diagnostics=result.stderr)

    versions = {c: subprocess.check_output([c, "--version"], text=True).splitlines()[0]
                for c in args.cxx}
    cells = list(dict.fromkeys(itertools.product(args.cxx, args.opt, args.dwarf)))
    if not cells:
        raise SystemExit("empty matrix")
    with ThreadPoolExecutor(args.jobs) as pool:
        rows = list(pool.map(compile_one, cells))
    manifest.write_text(json.dumps(rows, indent=2) + "\n")
    return any(row["build"] for row in rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cxx", nargs="+")
    parser.add_argument("--out", type=Path, default=Path("target/cpp-compat/build"))
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--opt", default="0123s")
    parser.add_argument("--dwarf", default="45")
    parser.add_argument("--standalone", action="store_true")
    parser.add_argument("--llvm", type=Path, help="llvm-project/llvm source directory")
    parser.add_argument("--llvm-include", type=Path, default=Path("/usr/lib/llvm-22/include"))
    raise SystemExit(build(parser.parse_args()))
