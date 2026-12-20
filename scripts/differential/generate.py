"""Generate reproducible C, C++ and Rust targets for the live comparison driver."""
import argparse
import itertools
import json
from pathlib import Path
import random
import subprocess

COMPILERS = {"gcc": "c", "g++": "cpp", "clang": "c", "clang++": "cpp", "rustc": "rs"}
FIXED_SEEDS = (0, 1, 2, 3)


def nightly_seeds(run_id):
    # GitHub preserves the run ID across retries. Store the actual list too
    # so reproductions do not depend on the runner's Python version.
    candidates = random.Random(run_id).sample(range(4, 2**31), 50 + len(FIXED_SEEDS))
    extra = (seed for seed in candidates if seed not in FIXED_SEEDS)
    return [*FIXED_SEEDS, *itertools.islice(extra, 50)]


def generate(seed, language):
    rng = random.Random(seed)
    fields = [(sign, bits) for bits in (8, 16, 32, 64) for sign in "iu"]
    rng.shuffle(fields)
    rust = language == "rs"
    declarations, initializers, checks = [], [], []
    for sign, bits in fields:
        name = f"{sign}{bits}"
        signed = sign == "i"
        # Cycle through boundary, high-bit, low-bit and full-range inputs.
        limit = 1 << (bits - 1)
        if seed % 4 == 0:
            value = -limit if signed else 2 * limit - 1
        elif seed % 4 == 1:
            offset = rng.randrange(limit)
            value = -limit + offset if signed else 2 * limit - 1 - offset
        elif seed % 4 == 2:
            value = limit - 1 if signed else 0
        else:
            value = rng.randrange(-limit, limit) if signed else rng.randrange(2 * limit)
        if rust:
            declarations.append(f"    {name}: {name},")
            initializers.append(f"        {name}: {value},")
        else:
            ctype = ("int" if signed else "uint") + f"{bits}_t"
            literal = "INT64_MIN" if value == -(1 << 63) else f"{value}{'LL' if signed else 'ULL'}"
            declarations.append(f"    {ctype} {name};")
            initializers.append(f"        {literal},")
        checks.append(("probe_scalars", f"p->{name}", signed))

    length = rng.randint(3, 7)
    values = rng.sample(range(-30000, 30001), length + 2)
    array = ", ".join(map(str, values[:-2]))
    left, right = values[-2:]
    a, b, c, d = rng.sample(range(-100000, 100001), 4)
    checks += [
        ("probe_nested", "p->pair.left", True),
        ("probe_nested", "p->pair.right", True),
        ("probe_nested", "p->items[0]", True),
        ("probe_nested", f"p->items[{length // 2}]", True),
        ("probe_nested", f"p->items[{length - 1}]", True),
        ("probe_nested", "delta", True),
        ("probe_layout", "p->rows[0].right", True),
        ("probe_layout", "p->rows[1].left", True),
        ("probe_layout", "p->grid[0][1]", True),
        ("probe_layout", "p->grid[1][0]", True),
        ("probe_math", "p->pair.left + delta", True),
        ("probe_math", "p->i32 / 7", True),
        ("probe_math", "p->i16 % 17", True),
        ("probe_math", "p->u64 / 3", False),
        ("probe_math", "p->u64 >> 13", False),
        ("probe_math", "p->u32 & 255", False),
    ]
    probes = list(dict.fromkeys(probe for probe, _, _ in checks))
    decl = "\n".join(declarations)
    init = "\n".join(initializers)
    # Evaluate each expression in the target language, independently of the
    # generator and GhostScope. The object is alive across every stdin barrier.
    # Give every probe a distinct body. LLVM can fold identical noinline
    # functions to one PC, making every uprobe fire at every call.
    if rust:
        functions = "\n".join(f'''#[no_mangle]
#[inline(never)]
pub extern "C" fn {probe}(p: *const Record, delta: i32) {{
    std::hint::black_box((p, delta, {tag}));
}}''' for tag, probe in enumerate(probes))
        oracle = "\n".join(f'    println!("{probe}\\t{expr}\\t{{}}", {expr.replace("->", ".")});'
                           for probe, expr, _ in checks)
        calls = "\n".join(f"        {probe}(p, delta);" for probe in probes)
        return f'''use std::io::{{self, Read, Write}};
struct Pair<T> {{ left: T, right: T }}
pub struct Record {{
{decl}
    items: [i16; {length}],
    pair: Pair<i32>,
    rows: [Pair<i32>; 2],
    grid: [[i32; 2]; 2],
}}
{functions}
fn main() {{
    let p = &std::hint::black_box(Record {{
{init}
        items: [{array}],
        pair: Pair {{ left: {left}, right: {right} }},
        rows: [Pair {{ left: {a}, right: {b} }}, Pair {{ left: {c}, right: {d} }}],
        grid: [[{a}, {d}], [{b}, {c}]],
    }});
    let delta = std::hint::black_box(-137);
{oracle}
    println!("READY");
    io::stdout().flush().unwrap();
    let mut byte = [0];
    while io::stdin().read_exact(&mut byte).is_ok() && byte[0] == b'x' {{
{calls}
        println!("DONE");
        io::stdout().flush().unwrap();
    }}
}}
'''
    cpp = language == "cpp"
    pair = ("template<class T> struct Pair { T left, right; };" if cpp
            else "typedef struct { int32_t left, right; } Pair;")
    linkage = 'extern "C" ' if cpp else ""
    functions = "\n".join(f'''{linkage}__attribute__((noinline))
void {probe}(const Record *p, int32_t delta) {{
    __asm__ volatile("{'nop; ' * (tag + 1)}" : : "r"(p), "r"(delta) : "memory");
}}''' for tag, probe in enumerate(probes))
    oracle = []
    for probe, expr, signed in checks:
        fmt, cast = ("lld", "long long") if signed else ("llu", "unsigned long long")
        oracle.append(f'    printf("{probe}\\t%s\\t%{fmt}\\n", "{expr}", ({cast})({expr}));')
    calls = "\n".join(f"        {probe}(p, delta);" for probe in probes)
    oracle = "\n".join(oracle)
    return f'''#include <stdint.h>
#include <stdio.h>
{pair}
typedef struct Record {{
{decl}
    int16_t items[{length}];
    {"Pair<int32_t>" if cpp else "Pair"} pair, rows[2];
    int32_t grid[2][2];
}} Record;
{functions}
int main(void) {{
    Record record = {{
{init}
        {{{array}}},
        {{{left}, {right}}},
        {{{{{a}, {b}}}, {{{c}, {d}}}}},
        {{{{{a}, {d}}}, {{{b}, {c}}}}}
    }};
    const Record *p = &record;
    int32_t delta = -137;
    __asm__ volatile("" : "+r"(delta) : "r"(p) : "memory");
{oracle}
    puts("READY");
    fflush(stdout);
    while (getchar() == 'x') {{
{calls}
        puts("DONE");
        fflush(stdout);
    }}
    return 0;
}}
'''


def build(out, compilers, seeds, opts, dwarfs):
    out.mkdir(parents=True, exist_ok=True)
    manifest = out / "matrix.json"
    manifest.unlink(missing_ok=True)
    seeds = list(dict.fromkeys(seeds))
    (out / "seeds.json").write_text(json.dumps(seeds) + "\n")
    rows = []
    for compiler in dict.fromkeys(compilers):
        language = COMPILERS[compiler]
        version = subprocess.check_output([compiler, "--version"], text=True).splitlines()[0]
        for seed, opt, dwarf in dict.fromkeys(itertools.product(seeds, opts, dwarfs)):
            source = out / f"case_{seed}.{language}"
            source.write_text(generate(seed, language))
            name = f"{compiler}-O{opt}-d{dwarf}-s{seed}"
            if language == "rs":
                flags = ["--edition=2021", "--crate-name=fixture", "-Cdebuginfo=2", f"-Copt-level={opt}",
                         f"-Cdwarf-version={dwarf}"]
            else:
                flags = ["-std=c++17" if language == "cpp" else "-std=c11",
                         "-Werror=format", "-g", f"-O{opt}", f"-gdwarf-{dwarf}"]
            # rustup selects the toolchain by working directory. Keep both
            # --version and compilation in the caller's toolchain context.
            command = [compiler, *flags, str(source), "-o", str(out / name)]
            result = subprocess.run(command, capture_output=True, text=True, timeout=90)
            rows.append(dict(name=name, seed=seed, command=command, compiler=version,
                             build=result.returncode, diagnostics=result.stderr))
            if result.returncode:
                print(name, result.stderr, flush=True)
    if not rows:
        raise ValueError("empty matrix")
    manifest.write_text(json.dumps(rows, indent=2) + "\n")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("target/differential/build"))
    parser.add_argument("--compilers", nargs="+", choices=COMPILERS, default=list(COMPILERS))
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--seeds", nargs="+", type=int, default=FIXED_SEEDS)
    group.add_argument("--nightly-run", type=int, help="add 50 seeds derived from this run ID")
    parser.add_argument("--opt", nargs="+", choices=list("0123s"), default=["0", "2", "3"])
    parser.add_argument("--dwarf", nargs="+", choices=["4", "5"], default=["4", "5"])
    args = parser.parse_args()
    seeds = args.seeds if args.nightly_run is None else nightly_seeds(args.nightly_run)
    builds = build(args.out, args.compilers, seeds, args.opt, args.dwarf)
    print(f"Built {len(builds)} cases in {args.out}")
    raise SystemExit(any(row["build"] for row in builds))
