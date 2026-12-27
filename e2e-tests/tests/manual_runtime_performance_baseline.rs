use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn manual_runtime_performance_baseline() {
    run_benchmark("manual_runtime_performance_baseline", "runtime_perf");
}

#[test]
fn manual_bundle_startup_performance() {
    run_benchmark("manual_bundle_startup_performance", "startup_perf");
}

fn run_benchmark(test_name: &str, script: &str) {
    // Standard e2e discovers this test too. Performance measurement needs an
    // explicit filter and an otherwise idle host, rather than concurrent e2e.
    if !std::env::args().any(|arg| arg == test_name) {
        eprintln!("skipping {test_name}; explicitly select this test to measure performance");
        return;
    }

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("e2e crate should live under repo root")
        .to_path_buf();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock should be after unix epoch")
        .as_millis();
    let mut cmd = Command::new("python3");
    cmd.arg(repo_root.join(format!("scripts/runtime-perf/{script}.py")));

    for (env_name, arg_name, extension) in [
        (
            "GHOSTSCOPE_RUNTIME_BENCH_OUTPUT_JSON",
            "--output-json",
            "json",
        ),
        (
            "GHOSTSCOPE_RUNTIME_BENCH_OUTPUT_MARKDOWN",
            "--output-markdown",
            "md",
        ),
    ] {
        let path = std::env::var_os(env_name).map_or_else(
            || {
                PathBuf::from(format!(
                    "/tmp/ghostscope_{script}_{stamp}_{}.{extension}",
                    std::process::id()
                ))
            },
            PathBuf::from,
        );
        cmd.arg(arg_name).arg(path);
    }

    let common = [
        ("GHOSTSCOPE_RUNTIME_BENCH_BIN", "--ghostscope-bin"),
        ("GHOSTSCOPE_RUNTIME_BENCH_PROFILE", "--build-profile"),
        ("GHOSTSCOPE_RUNTIME_BENCH_REPETITIONS", "--repetitions"),
        ("GHOSTSCOPE_RUNTIME_BENCH_WARMUPS", "--warmups"),
        ("GHOSTSCOPE_RUNTIME_BENCH_TARGET_CPU", "--target-cpu"),
        ("GHOSTSCOPE_RUNTIME_BENCH_OBSERVER_CPU", "--observer-cpu"),
    ];
    let runtime = [
        ("GHOSTSCOPE_RUNTIME_BENCH_BASE_BIN", "--base-bin"),
        ("GHOSTSCOPE_RUNTIME_BENCH_ITERATIONS", "--iterations"),
        ("GHOSTSCOPE_RUNTIME_BENCH_INNER_WORK", "--inner-work"),
        (
            "GHOSTSCOPE_RUNTIME_BENCH_MAX_SLOWDOWN_PCT",
            "--max-slowdown-regression-pct",
        ),
        (
            "GHOSTSCOPE_RUNTIME_BENCH_MAX_RSS_PCT",
            "--max-rss-regression-pct",
        ),
        (
            "GHOSTSCOPE_RUNTIME_BENCH_MAX_LOSS_PP",
            "--max-loss-increase-pp",
        ),
    ];
    let startup = [("GHOSTSCOPE_RUNTIME_BENCH_CORPUS", "--corpus")];
    let extra = if script == "startup_perf" {
        startup.as_slice()
    } else {
        runtime.as_slice()
    };
    for (env_name, arg_name) in common.iter().chain(extra) {
        if let Some(value) = std::env::var_os(env_name) {
            cmd.arg(arg_name).arg(value);
        }
    }
    if script == "runtime_perf"
        && std::env::var("GHOSTSCOPE_RUNTIME_BENCH_FAIL_ON_REGRESSION").as_deref() == Ok("1")
    {
        cmd.arg("--fail-on-regression");
    }

    let status = cmd.status().expect("failed to start runtime benchmark");
    assert!(status.success(), "runtime benchmark failed with {status}");
}
