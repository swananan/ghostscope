//! Exercise the two libc++ descriptor generations with real compiler output.
mod common;

use anyhow::{ensure, Context, Result};
use common::sandbox::SandboxHandle;
use ghostscope_dwarf::{DwarfAnalyzer, ValueCapturePlan, VariableAccessPath};
use std::path::{Path, PathBuf};
use std::process::Command;

fn supported_headers(macros: &str) -> bool {
    macros.lines().any(|line| {
        line.strip_prefix("#define _LIBCPP_VERSION ")
            .and_then(|version| version.parse::<u32>().ok())
            .is_some_and(|version| version >= 180_000)
    })
}

#[test]
fn autodiscovery_requires_libcxx_18_or_newer() {
    assert!(!supported_headers("#define _LIBCPP_VERSION 14000"));
    assert!(!supported_headers("#define _LIBCPP_VERSION 170006"));
    assert!(!supported_headers("#define _LIBCPP_VERSIONH 1"));
    assert!(supported_headers("#define _LIBCPP_VERSION 180000"));
    assert!(supported_headers("#define _LIBCPP_VERSION 220108"));
}

fn libcxx_compiler(compiler: &Path) -> Command {
    let mut command = Command::new(compiler);
    command.args(["-std=c++20", "-stdlib=libc++", "-fstandalone-debug"]);
    command
}

fn compilers() -> Result<Vec<PathBuf>> {
    if let Some(paths) = std::env::var_os("GHOSTSCOPE_LIBCXX_CXX") {
        let compilers: Vec<_> = std::env::split_paths(&paths).collect();
        ensure!(!compilers.is_empty(), "expected a libc++ compiler");
        return Ok(compilers);
    }
    let compiler = PathBuf::from("clang++");
    let available = libcxx_compiler(&compiler)
        .args(["-E", "-dM", "-x", "c++", "-include", "version", "-"])
        .output()
        .is_ok_and(|out| {
            out.status.success() && supported_headers(&String::from_utf8_lossy(&out.stdout))
        });
    if !available {
        eprintln!("Skipping libc++ targets because clang++ with libc++ 18 or newer is unavailable");
        return Ok(vec![]);
    }
    // A newer set of headers may preprocess but require compiler builtins
    // that the default clang++ lacks. Probe separately from the fixture so
    // a regression in the fixture itself still fails the test.
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("check.cpp");
    std::fs::write(
        &source,
        r#"
#include <array>
#include <span>
#include <string>
#include <string_view>
#include <vector>
int main() {
    std::vector<std::string> words{"probe"};
    return std::string_view(std::span(words).front()).empty();
}
"#,
    )?;
    let probe = libcxx_compiler(&compiler)
        .arg(source)
        .args(["-lc++abi", "-o"])
        .arg(dir.path().join("check"))
        .output()?;
    if !probe.status.success() {
        eprintln!(
            "Skipping libc++ targets because clang++ cannot compile and link the C++20 probe: {}",
            String::from_utf8_lossy(&probe.stderr)
        );
        return Ok(vec![]);
    }
    Ok(vec![compiler])
}

async fn check_layouts(binary: &Path) -> Result<()> {
    let analyzer = DwarfAnalyzer::from_exec_path(binary).await?;
    let addresses = analyzer.lookup_function_addresses("libcxx_probe");
    let pc = analyzer.resolve_pc(addresses.first().context("missing libcxx_probe")?)?;
    for name in [
        "small", "view", "values", "fixed", "zero", "dynamic", "span", "names", "wide", "flags",
        "fake",
    ] {
        let root = analyzer.plan_cpp_qualified_access(
            &pc,
            &format!("demo::{name}"),
            &VariableAccessPath::default(),
        )?;
        let ty = analyzer
            .resolved_type_for_plan(&root)?
            .context("missing object type")?;
        let plan = analyzer.value_read_plan(&ty, Some(binary))?;
        let obj = analyzer.cpp_object(&ty, Some(binary))?;
        let expected = !matches!(name, "wide" | "flags" | "fake");
        ensure!(obj.is_some() == expected, "incorrect receiver for {name}");
        let valid = match (name, plan.as_ref().map(|p| &p.capture)) {
            ("small", Some(ValueCapturePlan::LibcxxString { .. }))
            | ("view", Some(ValueCapturePlan::IndirectBytes { .. }))
            | ("values", Some(ValueCapturePlan::PointerRange(_)))
            | ("fixed" | "zero" | "span", Some(ValueCapturePlan::Traversal(_)))
            | ("dynamic", Some(ValueCapturePlan::IndirectSequence { .. })) => true,
            ("names", Some(ValueCapturePlan::PointerRange(_))) => {
                plan.is_some_and(|p| p.nested.is_some())
            }
            (_, None) => !expected,
            _ => false,
        };
        ensure!(valid, "unexpected capture for {name}");
    }
    Ok(())
}

const SCRIPT: &str = r#"
trace partial_view.cpp:100 {
    print "PARTIAL:{}", partial;
}
trace split_probe {
    print "SPLIT:{}:{}", window, pair;
    print "HIDING:{}:{}:{}", demo::hidden.val, demo::hidden.Base::val, demo::hidden.other;
}
trace libcxx_probe {
    print "TEXT:{}:{}:{}", demo::small, demo::large, demo::empty;
    print "VIEW:{}:{}", demo::view, arg;
    print "VEC:{}:{}", demo::values,demo::vacant;
    print "NESTED:{}", demo::names;
    print "ARRAY:{}:{}",demo::fixed,demo::zero;
    print "SPAN:{}:{}:{}",demo::dynamic,demo::span,demo::none;
}
trace libcxx_probe {
    let prefix = "a long";
    if demo::small == demo::view && demo::small != "a" && demo::empty.empty() && demo::large.starts_with(prefix) {
        if demo::small[2] == 98 && demo::large.back() == 101 { print "STR:{}:{}:{}:{}", demo::small.length(),demo::large.size(),demo::limit.size(),demo::beyond.size(); }
    }
    if demo::names[1] == demo::large && demo::names[0].size() == 3 { print "MATCH"; }
}
trace libcxx_probe {
    let i = 1;
    if demo::values.capacity() >= 4 && demo::vacant.empty() && demo::dynamic.data() == demo::values.data() && demo::zero.empty() && demo::none.empty() {
        print "ELEMENT:{}:{}:{}:{}:{}",demo::values[i],demo::fixed.back(),demo::dynamic.front(),demo::span.size(),demo::span[1];
    }
    print "INVALID:{}:{}:{}",demo::values[4],demo::empty.front(),demo::dynamic[4];
}
"#;

async fn run_target(compiler: &Path, opt: &str, dwarf: &str) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let binary = dir.path().join("libcxx");
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/libcxx_program/main.cpp");
    let result = libcxx_compiler(compiler)
        .args(["-g", opt, dwarf])
        .arg(source)
        .args(["-lc++abi", "-o"])
        .arg(&binary)
        .output()?;
    ensure!(
        result.status.success(),
        "libc++ build failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    check_layouts(&binary).await?;
    let target = common::targets::TargetLauncher::binary(&binary)
        .current_dir(dir.path())
        .spawn()
        .await?;
    // The default budget truncates each nested element to 20 bytes.
    // A subscript comparison must still see the complete live string.
    let (config, nested) = if opt == "-O0" {
        (
            "[ebpf]\nmem_dump_cap = 256\n",
            r#"NESTED:["a\0b", "a long string that n" <truncated: byte limit>]"#,
        )
    } else {
        (
            "[ebpf]\nmem_dump_cap = 512\n",
            r#"NESTED:["a\0b", "a long string that needs heap storage"]"#,
        )
    };
    let result = common::runner::GhostscopeRunner::new()
        .with_script(SCRIPT)
        .with_config_content(config)
        .attach_to(&target)
        .timeout_secs(5)
        .enable_sysmon_for_target(false)
        .run()
        .await;
    target.terminate().await?;
    let (code, stdout, stderr) = result?;
    let sample = stdout.lines().take(36).collect::<Vec<_>>().join("\n");
    ensure!(code == 0, "{stderr} {sample}");
    let split = stdout
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("SPLIT:"))
        .with_context(|| format!("missing split arguments: {stderr} {sample}"))?;
    if opt == "-O2" {
        ensure!(
            stdout.contains("PARTIAL:")
                && stdout.contains("__data_: <unavailable: optimized out>")
                && stdout.contains("__size_: 3"),
            "missing partial string_view: {sample}"
        );
        ensure!(
            split.contains("__size_") && split.contains("__elems_") && split.contains("37, 53"),
            "missing raw span or array fields: {sample}"
        );
    }
    for expected in [
        "HIDING:23:17:44",
        r#"TEXT:"a\0b":"a long string that needs heap storage":"""#,
        r#"VIEW:"a\0b":"a\0b""#,
        "VEC:[11, -22, 33, 44]:[]",
        nested,
        "ARRAY:[2, 4, 6]:[]",
        "SPAN:[11, -22, 33, 44]:[2, 4, 6]:[]",
        "STR:3:37:22:23",
        "MATCH",
        "ELEMENT:-22:6:11:3:4",
        "INVALID:<address compute failed> (int*):<address compute failed> (char*):<address compute failed> (int*)",
    ] {
        let prefix = expected.split_once(':').map_or(expected, |(name, _)| name);
        let mut lines = stdout.lines().map(str::trim).filter(|s| s.starts_with(prefix)).peekable();
        ensure!(lines.peek().is_some(), "missing {expected}: {stderr} {sample}");
        for line in lines {
            ensure!(line == expected, "expected {expected}, got {line}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn test_libcxx_sequences() -> Result<()> {
    common::init();
    if !SandboxHandle::default_ghostscope()?.is_host_backend()
        || !SandboxHandle::default_target()?.is_host_backend()
    {
        return Ok(());
    }
    for compiler in compilers()? {
        for opt in ["-O0", "-O2"] {
            for dwarf in ["-gdwarf-4", "-gdwarf-5"] {
                let context = format!("{} {opt} {dwarf}", compiler.display());
                println!("Testing libc++ with {context}");
                run_target(&compiler, opt, dwarf)
                    .await
                    .with_context(|| context)?;
            }
        }
    }
    Ok(())
}
