//! Prepared bundles have an unprivileged producer and a DWARF-free consumer.
mod common;

use anyhow::{ensure, Context, Result};
use common::sandbox::SandboxHandle;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

const SCRIPT: &str = r#"trace bundle_probe { print "BUNDLE value={} global={} pid={} tid={}", value, bundle_global, $pid, $tid; }"#;

struct Fixture {
    directory: tempfile::TempDir,
    binary: PathBuf,
    debug: PathBuf,
    config: PathBuf,
    cli_dir: Arc<tempfile::TempDir>,
    diagnostics: bool,
}

// The build directory may be inaccessible to nobody. Share one executable
// across concurrent fixtures, outside their writable work directories.
// A weak reference lets the last fixture clean up even on a test failure.
fn shared_cli_dir() -> Result<Arc<tempfile::TempDir>> {
    static CLI: Mutex<Weak<tempfile::TempDir>> = Mutex::new(Weak::new());
    let mut cached = CLI.lock().expect("CLI fixture lock poisoned");
    if let Some(directory) = cached.upgrade() {
        return Ok(directory);
    }

    let directory = Arc::new(tempfile::tempdir_in("/tmp")?);
    let (binary_command, args) = SandboxHandle::host().ghostscope_command()?;
    ensure!(args.is_empty(), "expected a direct host executable");
    let ghostscope = directory.path().join("ghostscope");
    // Keep writable executable descriptors out of this multithreaded test
    // process: another test can fork while fs::copy holds the destination
    // open, retaining that writer until exec and causing ETXTBSY here.
    successful(
        Command::new("cp")
            .arg("--")
            .arg(binary_command)
            .arg(&ghostscope)
            .output()?,
    )?;
    fs::set_permissions(&ghostscope, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755))?;
    *cached = Arc::downgrade(&directory);
    Ok(directory)
}

impl Fixture {
    fn new(perf: bool) -> Result<Self> {
        Self::from_source(
            perf,
            r#"
#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>
volatile int bundle_global = 73;
__attribute__((noinline)) void bundle_probe(int value) {
    asm volatile("" : : "r"(value) : "memory");
}
void *worker(void *arg) {
    int value = *(int *)arg;
    for (;;) { bundle_probe(value); usleep(10000); }
    return 0;
}
__attribute__((noinline)) void deep_worker(int *value, int depth) {
    if (depth) deep_worker(value, depth - 1);
    else worker(value);
    asm volatile("" ::: "memory");
}
int main(int argc, char **argv) {
    int value = argc > 1 ? atoi(argv[1]) : 42;
    int worker_value = value + 1;
    pthread_t thread;
    pthread_create(&thread, 0, worker, &worker_value);
    if (argc > 2) deep_worker(&value, atoi(argv[2]));
    else worker(&value);
    return 0;
}
"#,
        )
    }

    fn from_source(perf: bool, contents: &str) -> Result<Self> {
        let directory = tempfile::tempdir_in("/tmp")?;
        // Root-run e2e deliberately prepares as nobody, without BPF capabilities.
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o777))?;
        let source = directory.path().join("target.c");
        let binary = directory.path().join("target");
        let debug = directory.path().join("target.debug");
        fs::write(&source, contents)?;
        successful(
            Command::new("cc")
                .args(["-g", "-O0", "-pthread", "-Wl,--build-id"])
                .arg(&source)
                .arg("-o")
                .arg(&binary)
                .output()?,
        )?;
        successful(
            Command::new("objcopy")
                .arg("--only-keep-debug")
                .arg(&binary)
                .arg(&debug)
                .output()?,
        )?;
        successful(
            Command::new("strip")
                .arg("--strip-debug")
                .arg(&binary)
                .output()?,
        )?;
        successful(
            Command::new("objcopy")
                .arg("--add-gnu-debuglink=target.debug")
                .arg(&binary)
                .current_dir(directory.path())
                .output()?,
        )?;
        let config = directory.path().join("config.toml");
        fs::write(&config, format!("[general]\nenable_logging = false\n[ebpf]\nforce_perf_event_array = {perf}\n[dwarf.debuginfod]\nenabled = \"off\"\n"))?;
        Ok(Self {
            directory,
            binary,
            debug,
            config,
            cli_dir: shared_cli_dir()?,
            diagnostics: false,
        })
    }

    fn script(&self) -> String {
        if self.diagnostics {
            SCRIPT.replace("$pid, $tid;", "$pid, $tid; print bundle_large;")
        } else {
            SCRIPT.to_owned()
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(self.cli_dir.path().join("ghostscope"));
        command.current_dir(self.directory.path());
        command
    }

    fn prepare(&self, script: &str, bundle: &Path) -> Result<Output> {
        self.prepare_with_modules(script, bundle, &[])
    }

    fn prepare_with_modules(
        &self,
        script: &str,
        bundle: &Path,
        modules: &[PathBuf],
    ) -> Result<Output> {
        let mut command = self.command();
        command
            .arg("prepare")
            .arg("-t")
            .arg(&self.binary)
            .arg("--script")
            .arg(script)
            .arg("--config")
            .arg(&self.config)
            .arg("-o")
            .arg(bundle);
        for module in modules {
            command.arg("--module").arg(module);
        }
        // SAFETY: geteuid has no arguments or memory effects.
        if unsafe { libc::geteuid() } == 0 {
            command.gid(65534).uid(65534);
        }
        command
            .output()
            .context("could not execute unprivileged prepare")
    }
}

fn successful(output: Output) -> Result<String> {
    ensure!(
        output.status.success(),
        "command failed: {}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8_lossy(&output.stderr).into_owned())
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn capture(fixture: &Fixture, pid: u32, bundle: Option<&Path>) -> Result<(String, Duration)> {
    let out_path = fixture.directory.path().join("stdout");
    let err_path = fixture.directory.path().join("stderr");
    let mut command = fixture.command();
    if let Some(bundle) = bundle {
        command.arg("run-bundle").arg(bundle);
    } else {
        command
            .arg("-t")
            .arg(&fixture.binary)
            .arg("--script")
            .arg(fixture.script())
            .arg("--config")
            .arg(&fixture.config)
            .args([
                "--no-log",
                "--no-save-llvm-ir",
                "--no-save-ebpf",
                "--no-save-ast",
            ]);
    }
    command
        .args([
            "-p",
            &pid.to_string(),
            "--no-status",
            "--script-output",
            if fs::read_to_string(&fixture.config)?.contains("force_perf_event_array = true") {
                "plain"
            } else {
                "pretty"
            },
            "--emit-ready-marker",
            "BUNDLE_READY",
        ])
        .stdout(Stdio::from(File::create(&out_path)?))
        .stderr(Stdio::from(File::create(&err_path)?));
    let started = Instant::now();
    let mut child = ChildGuard(command.spawn()?);
    let mut ready_after = None;
    let deadline = started + Duration::from_secs(60);
    let output = loop {
        let output = fs::read_to_string(&out_path)?;
        if output.contains("BUNDLE_READY") && ready_after.is_none() {
            ready_after = Some(started.elapsed());
        }
        if ready_after.is_some()
            && output.contains("value=42 global=73")
            && output.contains("value=43 global=73")
        {
            break output;
        }
        if let Some(status) = child.0.try_wait()? {
            anyhow::bail!(
                "tracer exited {status}: {output}\n{}",
                fs::read_to_string(&err_path)?
            );
        }
        ensure!(
            Instant::now() < deadline,
            "timed out: {output}\n{}",
            fs::read_to_string(&err_path)?
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    common::termination::send_sigterm(child.0.id(), "bundle tracer")?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.0.try_wait()? {
            ensure!(
                status.success(),
                "tracer failed shutdown: {}",
                fs::read_to_string(&err_path)?
            );
            break;
        }
        ensure!(Instant::now() < deadline, "tracer failed to shut down");
        std::thread::sleep(Duration::from_millis(10));
    }
    let stderr = fs::read_to_string(&err_path)?;
    ensure!(
        !fixture.diagnostics
            || stderr
                .lines()
                .filter(|line| line.contains("Display note")
                    && line.contains("bundle_large")
                    && line.contains("capture-budget"))
                .count()
                == 1,
        "expected exactly one static display diagnostic: {stderr}"
    );
    ensure!(
        !output.contains("Display note"),
        "diagnostics leaked into stdout: {output}"
    );
    for line in output.lines().filter(|line| line.contains("BUNDLE value=")) {
        ensure!(line.contains(&format!(" pid={pid} ")), "wrong PID: {line}");
        ensure!(
            !line.contains("value=99") && !line.contains("value=100"),
            "unrelated process was traced: {line}"
        );
    }
    Ok((output, ready_after.context("missing ready marker")?))
}

fn host_topology() -> Result<bool> {
    Ok(SandboxHandle::default_ghostscope()?.is_host_backend()
        && SandboxHandle::default_target()?.is_host_backend())
}

fn wait_for_bundle_output(
    tracer: &mut ChildGuard,
    stdout: &Path,
    stderr: &Path,
    expected: impl Fn(&str) -> bool,
) -> Result<String> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let output = fs::read_to_string(stdout)?;
        if let Some(status) = tracer.0.try_wait()? {
            anyhow::bail!(
                "bundle tracer exited {status}: {output}\n{}",
                fs::read_to_string(stderr)?
            );
        }
        if expected(&output) {
            return Ok(output);
        }
        ensure!(
            Instant::now() < deadline,
            "timed out waiting for bundle output: {output}\n{}",
            fs::read_to_string(stderr)?
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

const MULTI_MODULE_SCRIPT: &str = r#"
trace bundle_probe { print "MAIN value={} global={} pid={}", value, bundle_global, $pid; }
trace shared_probe { print "LIB value={} global={} pid={}", value, shared_global, $pid; }
"#;

struct MultiModuleFixture {
    base: Fixture,
    libraries: Vec<PathBuf>,
    loader: PathBuf,
    gate: PathBuf,
}

impl MultiModuleFixture {
    fn new(perf: bool) -> Result<Self> {
        let base = Fixture::new(perf)?;
        let dir = base.directory.path();
        let mut libraries = Vec::new();
        for (name, global) in [("a", 101), ("b", 202)] {
            let source = dir.join(format!("libbundle_{name}.c"));
            let library = dir.join(format!("libbundle_{name}.so"));
            // Same function/global names, distinct DWARF scopes and runtime bases.
            fs::write(
                &source,
                format!(
                    r#"
static volatile int shared_global = {global};
__attribute__((noinline)) void shared_probe(int value) {{
    asm volatile("" : : "r"(value), "r"(shared_global) : "memory");
}}
"#
                ),
            )?;
            successful(
                Command::new("cc")
                    .args(["-g", "-O0", "-fPIC", "-shared", "-Wl,--build-id"])
                    .arg(&source)
                    .arg("-o")
                    .arg(&library)
                    .output()?,
            )?;
            split_debug(&library)?;
            libraries.push(library);
        }
        let source = dir.join("target.c");
        fs::write(
            &source,
            r#"
#include <dlfcn.h>
#include <stdlib.h>
#include <unistd.h>
#ifndef ONLY_LIBRARY
volatile int bundle_global = 73;
__attribute__((noinline)) void bundle_probe(int value) {
    asm volatile("" : : "r"(value), "r"(bundle_global) : "memory");
}
#endif
int main(int argc, char **argv) {
    if (argc != 5 && argc != 6) return 2;
    int value = atoi(argv[1]);
    while (access(argv[4], F_OK) != 0) usleep(10000);
    void *a = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
    void *b = argc == 5 ? dlopen(argv[3], RTLD_NOW | RTLD_LOCAL) : 0;
    if (!a || (argc == 5 && !b)) return 3;
    void (*probe_a)(int) = dlsym(a, "shared_probe");
    void (*probe_b)(int) = b ? dlsym(b, "shared_probe") : 0;
    if (!probe_a || (b && !probe_b)) return 4;
    int phase = 0;
    for (;;) {
        /* Optional gate exercises an absent, loaded, then unloaded secondary. */
        if (argc == 6) {
            int wanted = access(argv[5], F_OK) == 0;
            if (wanted && !b) {
                b = dlopen(argv[3], RTLD_NOW | RTLD_LOCAL);
                if (!b) return 3;
                probe_b = dlsym(b, "shared_probe");
                if (!probe_b) return 4;
                phase = 1;
            } else if (!wanted && b) {
                dlclose(b);
                b = 0;
                probe_b = 0;
                phase = 2;
            }
        }
        int current = value + phase * 100;
#ifndef ONLY_LIBRARY
        bundle_probe(current);
#endif
        probe_a(current + 1);
        if (probe_b) probe_b(current + 2);
        usleep(10000);
    }
}
"#,
        )?;
        let loader = dir.join("independent-loader");
        for (binary, only_library) in [(&base.binary, false), (&loader, true)] {
            let mut cc = Command::new("cc");
            cc.args(["-g", "-O0", "-Wl,--build-id"]);
            if only_library {
                cc.arg("-DONLY_LIBRARY");
            }
            successful(cc.arg(&source).args(["-ldl", "-o"]).arg(binary).output()?)?;
            split_debug(binary)?;
        }
        let gate = dir.join("load-libraries");
        Ok(Self {
            base,
            libraries,
            loader,
            gate,
        })
    }

    fn start(&self, value: i32, only_library: bool) -> Result<ChildGuard> {
        Ok(ChildGuard(
            Command::new(if only_library {
                &self.loader
            } else {
                &self.base.binary
            })
            .arg(value.to_string())
            .args(&self.libraries)
            .arg(&self.gate)
            .spawn()?,
        ))
    }

    fn remove_debug_inputs(&self) -> Result<()> {
        for entry in fs::read_dir(self.base.directory.path())? {
            let path = entry?.path();
            if matches!(
                path.extension().and_then(|ext| ext.to_str()),
                Some("c" | "debug")
            ) {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }
}

fn split_debug(binary: &Path) -> Result<()> {
    let debug = binary.with_file_name(format!(
        "{}.debug",
        binary
            .file_name()
            .context("binary filename")?
            .to_string_lossy()
    ));
    successful(
        Command::new("objcopy")
            .arg("--only-keep-debug")
            .arg(binary)
            .arg(&debug)
            .output()?,
    )?;
    successful(
        Command::new("strip")
            .arg("--strip-debug")
            .arg(binary)
            .output()?,
    )?;
    successful(
        Command::new("objcopy")
            .arg(format!("--add-gnu-debuglink={}", debug.display()))
            .arg(binary)
            .output()?,
    )?;
    Ok(())
}

#[test]
fn test_wildcard_function_tracing_dry_run_and_limit() -> Result<()> {
    common::init();
    if !host_topology()? {
        return Ok(());
    }
    let mut source = String::from("int main(void) { return 0; }\n");
    for i in 0..64 {
        source.push_str(&format!("void hit_ok_{i:02}(void) {{}}\n"));
    }
    source.push_str(
        r#"
void hit_extra(void) {}
void hit_ok_alias(void) __attribute__((alias("hit_ok_00")));
"#,
    );
    let fixture = Fixture::from_source(false, &source)?;
    let preview = |pattern: &str| {
        fixture
            .command()
            .arg("-t")
            .arg(&fixture.binary)
            .arg("--config")
            .arg(&fixture.config)
            .args(["--dry-run", "--dry-run-details", "--script"])
            .arg(format!("trace {pattern} {{ print 1; }}"))
            .output()
    };
    let output = preview("target:hit_ok_*")?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    successful(output)?;
    ensure!(
        stdout.contains("Summary: 64 attachable target(s)")
            && stdout.contains("[1] hit_ok_00 ->")
            && stdout.contains("[64] hit_ok_63 ->")
            && stdout.matches("pattern: wildcard target:hit_ok_*").count() == 64
            && !stdout.contains("hit_ok_alias ->"),
        "unexpected preview: {stdout}"
    );
    let rejected = preview("hit_*")?;
    let stderr = String::from_utf8_lossy(&rejected.stderr);
    ensure!(
        !rejected.status.success() && stderr.contains("more than 64 concrete addresses"),
        "{stderr}"
    );
    Ok(())
}

#[test]
fn test_wildcard_function_tracing_excludes_undefined_imports() -> Result<()> {
    common::init();
    if !host_topology()? {
        return Ok(());
    }
    let fixture = Fixture::from_source(
        false,
        r#"
#include <stdio.h>
void put_custom(void) { puts("hello"); }
int main(void) { put_custom(); return 0; }
"#,
    )?;
    let bundle = fixture.directory.path().join("prefix.gsb");
    successful(fixture.prepare("trace put* { print 1; }", &bundle)?)?;
    let contents: serde_json::Value = serde_json::from_slice(&fs::read(bundle)?)?;
    let probes = contents["probes"].as_array().context("probe table")?;
    ensure!(
        probes.len() == 1 && probes[0]["function_name"] == "put_custom",
        "expected only the local definition, got {} probes",
        probes.len()
    );
    Ok(())
}

#[test]
fn test_wildcard_function_tracing_cpp_names_across_indexes() -> Result<()> {
    common::init();
    if !host_topology()? {
        return Ok(());
    }
    let fixture = Fixture::new(false)?;
    let dir = fixture.directory.path();
    let libs = [dir.join("a.so"), dir.join("b.so")];
    let source = dir.join("functions.cc");
    for (lib, extra) in [
        (
            &libs[0],
            r#"namespace wanted { void ping() {} }
unsigned long long operator""_ticks(unsigned long long n) { return n + 1; }"#,
        ),
        (&libs[1], ""),
    ] {
        fs::write(
            &source,
            format!("namespace other {{ void ping() {{}} }}\n{extra}"),
        )?;
        successful(
            Command::new("c++")
                .args(["-g", "-O0", "-shared", "-fPIC", "-Wl,--build-id"])
                .arg(&source)
                .arg("-o")
                .arg(lib)
                .output()?,
        )?;
    }
    let collect = |pattern: &str| -> Result<Vec<(usize, String, u64)>> {
        let bundle = dir.join("prefix.gsb");
        successful(fixture.prepare_with_modules(
            &format!("trace {pattern} {{ print 1; }}"),
            &bundle,
            &libs,
        )?)?;
        let contents: serde_json::Value = serde_json::from_slice(&fs::read(&bundle)?)?;
        fs::remove_file(bundle)?;
        contents["probes"]
            .as_array()
            .context("probe table")?
            .iter()
            .map(|probe| {
                Ok((
                    probe["module"].as_u64().context("module")? as usize,
                    probe["function_name"]
                        .as_str()
                        .context("function")?
                        .to_owned(),
                    probe["function_address"].as_u64().context("address")?,
                ))
            })
            .collect()
    };
    let check = || -> Result<_> {
        let qualified = collect("want*")?;
        assert_eq!(qualified, collect(r#"a.so:"wanted::ping()""#)?);
        assert_eq!(qualified.len(), 1);
        let leaf = collect("ping*")?;
        assert_eq!(leaf.len(), 3);
        assert_eq!(
            leaf.iter().map(|entry| entry.0).collect::<Vec<_>>(),
            [1, 1, 2]
        );
        let literal = collect("a.so:operator*")?;
        assert_eq!(literal, collect(r#"a.so:"operator""""_ticks""#)?);
        Ok((qualified, leaf, literal))
    };
    let plain = check()?;
    match Command::new("gdb-add-index").arg(&libs[0]).output() {
        Ok(output) => {
            successful(output)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("Skipping indexed comparison because gdb-add-index is unavailable");
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    }
    assert_eq!(plain, check()?);
    Ok(())
}

#[test]
fn test_wildcard_function_tracing_bundle_replay() -> Result<()> {
    common::init();
    if !host_topology()?
        || !ghostscope_loader::KernelCapabilities::detect_for_startup(false)?.supports_uprobe_multi
    {
        return Ok(());
    }
    let fixture = Fixture::new(false)?;
    let bundle = fixture.directory.path().join("prefix.gsb");
    successful(fixture.prepare(
        &SCRIPT.replace("trace bundle_probe", "trace target:bundle_pro*"),
        &bundle,
    )?)?;
    fs::remove_file(&fixture.debug)?;
    let target = ChildGuard(Command::new(&fixture.binary).arg("42").spawn()?);
    capture(&fixture, target.0.id(), Some(&bundle))?;
    Ok(())
}

#[test]
fn test_wildcard_function_tracing_bundle_scope() -> Result<()> {
    common::init();
    if !host_topology()? {
        return Ok(());
    }
    let fixture = MultiModuleFixture::new(false)?;
    let bundle = fixture.base.directory.path().join("prefix.gsb");
    for (target, expected) in [
        ("shared_pro*", vec![(1, 1), (2, 2)]),
        ("libbundle_b.so:shared_pro*", vec![(2, 1)]),
    ] {
        successful(fixture.base.prepare_with_modules(
            &format!("trace {target} {{ print value; print shared_global; }}"),
            &bundle,
            &fixture.libraries,
        )?)?;
        let contents: serde_json::Value = serde_json::from_slice(&fs::read(&bundle)?)?;
        let probes = contents["probes"].as_array().context("probe table")?;
        ensure!(
            probes.len() == expected.len(),
            "wrong probe count for {target}"
        );
        for (probe, (module, index)) in probes.iter().zip(expected) {
            ensure!(
                probe["function_name"] == "shared_probe"
                    && probe["module"] == module
                    && probe["resolved_address_index"] == index,
                "wrong probe for {target}"
            );
        }
        fs::remove_file(&bundle)?;
    }
    Ok(())
}

#[test]
fn test_module_qualified_functions_scope_scripts_and_bundles() -> Result<()> {
    common::init();
    if !host_topology()? {
        return Ok(());
    }
    let fixture = MultiModuleFixture::new(false)?;
    let dir = fixture.base.directory.path();
    let script = format!(
        r#"
trace libbundle_a.so:shared_probe {{ print "QUAL_A value={{}} global={{}}", value, shared_global; }}
trace {}:"shared_probe" {{ print "QUAL_B value={{}} global={{}}", value, shared_global; }}
"#,
        fixture.libraries[1].display()
    );
    let bundle = dir.join("qualified.gsb");
    successful(
        fixture
            .base
            .prepare_with_modules(&script, &bundle, &fixture.libraries)?,
    )?;
    let contents: serde_json::Value = serde_json::from_slice(&fs::read(&bundle)?)?;
    let probes = contents["probes"].as_array().context("probe table")?;
    ensure!(
        probes.len() == 2,
        "qualified functions expanded to other modules: {probes:?}"
    );
    ensure!(
        probes[0]["module"] == 1 && probes[1]["module"] == 2,
        "incorrect module selection"
    );

    for (target, expected) in [
        (".so:shared_pro*", "Ambiguous module suffix"),
        ("target:shared_pro*", "No addresses resolved for wildcard"),
        ("missing.so:shared_probe", "not found among loaded modules"),
        (".so:shared_probe", "Ambiguous module suffix"),
        ("target:shared_probe", "in module"),
        ("libbundle_a.so:no_such_function", "in module"),
    ] {
        let rejected = fixture.base.prepare_with_modules(
            &format!("trace {target} {{ print 1; }}"),
            &dir.join("rejected.gsb"),
            &fixture.libraries,
        )?;
        ensure!(!rejected.status.success(), "accepted {target}");
        ensure!(
            String::from_utf8_lossy(&rejected.stderr).contains(expected),
            "unexpected error for {target}: {}",
            String::from_utf8_lossy(&rejected.stderr)
        );
        ensure!(
            !dir.join("rejected.gsb").exists(),
            "published failed preparation"
        );
    }

    let rejected = fixture
        .base
        .command()
        .arg("-t")
        .arg(&fixture.libraries[0])
        .args([
            "--dry-run",
            "--script",
            "trace libbundle_b.so:shared_probe { print 1; }",
        ])
        .arg("--config")
        .arg(&fixture.base.config)
        .output()?;
    ensure!(
        !rejected.status.success()
            && String::from_utf8_lossy(&rejected.stderr).contains("outside -t target"),
        "module selector escaped -t scope: {}",
        String::from_utf8_lossy(&rejected.stderr)
    );

    fs::write(&fixture.gate, b"go")?;
    let target = fixture.start(42, false)?;
    let maps_path = format!("/proc/{}/maps", target.0.id());
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let maps = fs::read_to_string(&maps_path)?;
        if fixture
            .libraries
            .iter()
            .all(|path| maps.contains(path.to_str().unwrap()))
        {
            break;
        }
        ensure!(Instant::now() < deadline, "target libraries did not load");
        std::thread::sleep(Duration::from_millis(10));
    }

    let supports_bundle =
        ghostscope_loader::KernelCapabilities::detect_for_startup(false)?.supports_uprobe_multi;
    for mode in ["script", "bundle-pid", "bundle-target"] {
        if mode != "script" && !supports_bundle {
            continue;
        }
        let mut command = fixture.base.command();
        if mode == "script" {
            command
                .arg("--script")
                .arg(&script)
                .arg("--config")
                .arg(&fixture.base.config);
        } else {
            if mode == "bundle-pid" {
                fixture.remove_debug_inputs()?;
            }
            command.arg("run-bundle").arg(&bundle);
        }
        if mode == "bundle-target" {
            command.arg("-t").arg(&fixture.base.binary);
        } else {
            command.arg("-p").arg(target.0.id().to_string());
        }
        let stdout = dir.join(format!("{mode}.stdout"));
        let stderr = dir.join(format!("{mode}.stderr"));
        let mut tracer = ChildGuard(
            command
                .args(["--no-status", "--script-output", "plain"])
                .stdout(Stdio::from(File::create(&stdout)?))
                .stderr(Stdio::from(File::create(&stderr)?))
                .spawn()?,
        );
        let output = wait_for_bundle_output(&mut tracer, &stdout, &stderr, |output| {
            output.contains("QUAL_A value=43 global=101")
                && output.contains("QUAL_B value=44 global=202")
        })?;
        for line in output.lines() {
            if line.contains("QUAL_A") {
                ensure!(
                    line.contains("QUAL_A value=43 global=101"),
                    "wrong module for A: {line}"
                );
            }
            if line.contains("QUAL_B") {
                ensure!(
                    line.contains("QUAL_B value=44 global=202"),
                    "wrong module for B: {line}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn test_prepared_bundle_multiple_modules_and_late_dlopen() -> Result<()> {
    common::init();
    if !host_topology()?
        || !ghostscope_loader::KernelCapabilities::detect_for_startup(false)?.supports_uprobe_multi
    {
        return Ok(());
    }
    for perf in [false, true] {
        let mut fixture = MultiModuleFixture::new(perf)?;
        let bundle = fixture.base.directory.path().join("multi.gsb");
        successful(fixture.base.prepare_with_modules(
            MULTI_MODULE_SCRIPT,
            &bundle,
            &fixture.libraries,
        )?)?;
        let contents: serde_json::Value = serde_json::from_slice(&fs::read(&bundle)?)?;
        ensure!(
            contents["modules"]
                .as_array()
                .context("module table")?
                .len()
                == 3,
            "missing prepared module"
        );
        for module in 0..3 {
            ensure!(
                contents["probes"]
                    .as_array()
                    .context("probe table")?
                    .iter()
                    .any(|probe| probe["module"] == module),
                "missing probe for module {module}"
            );
        }
        fixture.remove_debug_inputs()?;
        // Relocate a library and remove its original path: runtime must use the
        // matching override for both attachment and offset discovery.
        let relocated = fixture.base.directory.path().join("relocated-b.so");
        successful(
            Command::new("cp")
                .arg("--")
                .arg(&fixture.libraries[1])
                .arg(&relocated)
                .output()?,
        )?;
        fs::remove_file(&fixture.libraries[1])?;
        fixture.libraries[1] = relocated.clone();
        for pid_mode in [true, false] {
            let _ = fs::remove_file(&fixture.gate);
            let existing = if pid_mode {
                Some(fixture.start(42, false)?)
            } else {
                None
            };
            let unrelated = if pid_mode {
                Some(fixture.start(99, false)?)
            } else {
                None
            };
            let stdout = fixture.base.directory.path().join("multi.stdout");
            let stderr = fixture.base.directory.path().join("multi.stderr");
            let mut command = fixture.base.command();
            command
                .arg("run-bundle")
                .arg(&bundle)
                .arg("--module-path")
                .arg(format!("libbundle_b.so={}", relocated.display()))
                .args([
                    "--no-status",
                    "--script-output",
                    "plain",
                    "--emit-ready-marker",
                    "BUNDLE_READY",
                ]);
            if let Some(target) = &existing {
                command.arg("-p").arg(target.0.id().to_string());
            } else {
                command.arg("-t").arg(&fixture.base.binary);
            }
            let mut tracer = ChildGuard(
                command
                    .stdout(Stdio::from(File::create(&stdout)?))
                    .stderr(Stdio::from(File::create(&stderr)?))
                    .spawn()?,
            );
            wait_for_bundle_output(&mut tracer, &stdout, &stderr, |s| {
                s.contains("BUNDLE_READY")
            })?;
            // Both DSOs are first mapped after the tracer is ready, even in -p mode.
            fs::write(&fixture.gate, b"go")?;
            let target = if let Some(existing) = existing {
                existing
            } else {
                fixture.start(42, false)?
            };
            let pid = target.0.id();
            let output = wait_for_bundle_output(&mut tracer, &stdout, &stderr, |s| {
                s.contains(&format!("MAIN value=42 global=73 pid={pid}"))
                    && s.contains(&format!("LIB value=43 global=101 pid={pid}"))
                    && s.contains(&format!("LIB value=44 global=202 pid={pid}"))
            })?;
            if let Some(unrelated) = &unrelated {
                ensure!(
                    !output.contains(&format!("pid={}", unrelated.0.id())),
                    "PID scope leaked: {output}"
                );
            }
            drop(target);
            if !pid_mode {
                // This executable is absent from the bundle and does not map its
                // primary target. Secondary module discovery must be independent.
                for value in [84, 126] {
                    let loader = fixture.start(value, true)?;
                    let pid = loader.0.id();
                    wait_for_bundle_output(&mut tracer, &stdout, &stderr, |s| {
                        s.contains(&format!("LIB value={} global=101 pid={pid}", value + 1))
                            && s.contains(&format!("LIB value={} global=202 pid={pid}", value + 2))
                    })?;
                }
            }
            common::termination::send_sigterm(tracer.0.id(), "multi-module bundle tracer")?;
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(status) = tracer.0.try_wait()? {
                    ensure!(
                        status.success(),
                        "tracer shutdown failed: {}",
                        fs::read_to_string(&stderr)?
                    );
                    break;
                }
                ensure!(Instant::now() < deadline, "tracer failed to shut down");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
    Ok(())
}

#[test]
fn test_prepared_bundle_keeps_other_modules_across_dlopen_and_dlclose() -> Result<()> {
    common::init();
    if !host_topology()?
        || !ghostscope_loader::KernelCapabilities::detect_for_startup(false)?.supports_uprobe_multi
    {
        return Ok(());
    }
    let fixture = MultiModuleFixture::new(false)?;
    let bundle = fixture.base.directory.path().join("partial.gsb");
    successful(fixture.base.prepare_with_modules(
        MULTI_MODULE_SCRIPT,
        &bundle,
        &fixture.libraries,
    )?)?;
    fixture.remove_debug_inputs()?;
    let stdout = fixture.base.directory.path().join("partial.stdout");
    let stderr = fixture.base.directory.path().join("partial.stderr");
    let mut tracer = ChildGuard(
        fixture
            .base
            .command()
            .arg("run-bundle")
            .arg(&bundle)
            .arg("-t")
            .arg(&fixture.base.binary)
            .args([
                "--no-status",
                "--script-output",
                "plain",
                "--emit-ready-marker",
                "BUNDLE_READY",
            ])
            .stdout(Stdio::from(File::create(&stdout)?))
            .stderr(Stdio::from(File::create(&stderr)?))
            .spawn()?,
    );
    wait_for_bundle_output(&mut tracer, &stdout, &stderr, |s| {
        s.contains("BUNDLE_READY")
    })?;
    let secondary_gate = fixture.base.directory.path().join("load-second");
    fs::write(&fixture.gate, b"go")?;
    let target = ChildGuard(
        Command::new(&fixture.base.binary)
            .arg("42")
            .args(&fixture.libraries)
            .arg(&fixture.gate)
            .arg(&secondary_gate)
            .spawn()?,
    );
    let pid = target.0.id();
    for phase in 0..3 {
        match phase {
            1 => fs::write(&secondary_gate, b"load")?,
            2 => fs::remove_file(&secondary_gate)?,
            _ => {}
        }
        let value = 42 + phase * 100;
        wait_for_bundle_output(&mut tracer, &stdout, &stderr, |s| {
            s.contains(&format!("MAIN value={value} global=73 pid={pid}"))
                && s.contains(&format!("LIB value={} global=101 pid={pid}", value + 1))
                && (phase != 1
                    || s.contains(&format!("LIB value={} global=202 pid={pid}", value + 2)))
        })?;
    }
    common::termination::send_sigterm(tracer.0.id(), "partial-module bundle tracer")?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = tracer.0.try_wait()? {
            ensure!(
                status.success(),
                "bundle tracer shutdown failed: {}",
                fs::read_to_string(&stderr)?
            );
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "bundle tracer failed to shut down"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

#[test]
fn test_prepared_bundle_checks_every_module_before_attachment() -> Result<()> {
    common::init();
    if !host_topology()? {
        return Ok(());
    }
    let fixture = MultiModuleFixture::new(false)?;
    let bundle = fixture.base.directory.path().join("multi.gsb");
    let duplicate = fixture.base.prepare_with_modules(
        MULTI_MODULE_SCRIPT,
        &bundle,
        &[fixture.libraries[0].clone(), fixture.libraries[0].clone()],
    )?;
    ensure!(
        !duplicate.status.success() && !bundle.exists(),
        "duplicate module was accepted"
    );
    ensure!(
        String::from_utf8_lossy(&duplicate.stderr).contains("duplicate module"),
        "unexpected duplicate error"
    );
    successful(fixture.base.prepare_with_modules(
        MULTI_MODULE_SCRIPT,
        &bundle,
        &fixture.libraries,
    )?)?;
    let original = fs::read(&bundle)?;
    for (pointer, value, expected) in [
        (
            "/modules/2/sha256",
            serde_json::json!(vec![0; 32]),
            "identity mismatch",
        ),
        (
            "/modules/2/cookie",
            serde_json::from_slice::<serde_json::Value>(&original)?["modules"][1]["cookie"].clone(),
            "duplicate module cookie",
        ),
        (
            "/probes/0/module",
            serde_json::json!(3),
            "invalid probe module index",
        ),
    ] {
        let mut contents: serde_json::Value = serde_json::from_slice(&original)?;
        *contents
            .pointer_mut(pointer)
            .context("missing bundle field")? = value;
        let bad = fixture.base.directory.path().join("bad.gsb");
        fs::write(&bad, serde_json::to_vec(&contents)?)?;
        let output = fixture
            .base
            .command()
            .arg("run-bundle")
            .arg(&bad)
            .arg("-t")
            .arg(&fixture.base.binary)
            .args(["--emit-ready-marker", "BUNDLE_READY"])
            .output()?;
        ensure!(
            !output.status.success(),
            "invalid secondary module accepted"
        );
        ensure!(
            String::from_utf8_lossy(&output.stderr).contains(expected),
            "unexpected error: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        ensure!(
            !String::from_utf8_lossy(&output.stdout).contains("BUNDLE_READY"),
            "attached invalid bundle"
        );
    }
    fs::remove_file(&fixture.libraries[1])?;
    let output = fixture
        .base
        .command()
        .arg("run-bundle")
        .arg(&bundle)
        .arg("-t")
        .arg(&fixture.base.binary)
        .output()?;
    ensure!(
        !output.status.success()
            && String::from_utf8_lossy(&output.stderr).contains("cannot resolve bundle module"),
        "missing secondary module accepted"
    );
    Ok(())
}

#[test]
fn test_prepared_bundle_target_mode_traces_late_start_and_restart() -> Result<()> {
    common::init();
    if !host_topology()? {
        return Ok(());
    }
    if !ghostscope_loader::KernelCapabilities::detect_for_startup(false)?.supports_uprobe_multi {
        eprintln!("bundle target-mode test requires multi-uprobe support");
        return Ok(());
    }
    for perf in [false, true] {
        let fixture = Fixture::new(perf)?;
        let bundle = fixture.directory.path().join("trace.gsb");
        successful(fixture.prepare(SCRIPT, &bundle)?)?;
        fs::remove_file(&fixture.debug)?;
        fs::remove_file(fixture.directory.path().join("target.c"))?;

        // Identical bytes at another inode must not become part of this attachment.
        let other_binary = fixture.directory.path().join("other-target");
        successful(
            Command::new("cp")
                .arg("--")
                .arg(&fixture.binary)
                .arg(&other_binary)
                .output()?,
        )?;
        let _unrelated = ChildGuard(Command::new(&other_binary).arg("99").spawn()?);
        let stdout = fixture.directory.path().join("target-mode.stdout");
        let stderr = fixture.directory.path().join("target-mode.stderr");
        let mut tracer = ChildGuard(
            fixture
                .command()
                .arg("run-bundle")
                .arg(&bundle)
                // Exercise relative path resolution as well as PID-free attachment.
                .args([
                    "-t",
                    "./target",
                    "--no-status",
                    "--script-output",
                    "plain",
                    "--emit-ready-marker",
                    "BUNDLE_READY",
                ])
                .stdout(Stdio::from(File::create(&stdout)?))
                .stderr(Stdio::from(File::create(&stderr)?))
                .spawn()?,
        );
        // No process maps the target inode yet: readiness must not require a PID.
        wait_for_bundle_output(&mut tracer, &stdout, &stderr, |s| {
            s.contains("BUNDLE_READY")
        })?;
        let mut pids = Vec::new();
        for value in [42, 84] {
            let target = ChildGuard(
                Command::new(&fixture.binary)
                    .arg(value.to_string())
                    .spawn()?,
            );
            let pid = target.0.id();
            pids.push(pid);
            wait_for_bundle_output(&mut tracer, &stdout, &stderr, |output| {
                [value, value + 1]
                    .into_iter()
                    .all(|v| output.contains(&format!("BUNDLE value={v} global=73 pid={pid} ")))
            })?;
            // Keep the tracer alive while the first process exits and a new one starts.
            drop(target);
        }
        common::termination::send_sigterm(tracer.0.id(), "target-mode bundle tracer")?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = tracer.0.try_wait()? {
                ensure!(
                    status.success(),
                    "bundle tracer failed shutdown: {}",
                    fs::read_to_string(&stderr)?
                );
                break;
            }
            ensure!(
                Instant::now() < deadline,
                "bundle tracer failed to shut down"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = fs::read_to_string(&stdout)?;
        for line in output.lines().filter(|line| line.contains("BUNDLE value=")) {
            ensure!(
                pids.iter()
                    .any(|pid| line.contains(&format!(" pid={pid} "))),
                "unrelated process was traced: {line}"
            );
            ensure!(
                !line.contains("value=99") && !line.contains("value=100"),
                "unrelated inode was traced: {line}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn test_prepared_bundle_runtime_pid_namespace_binding() -> Result<()> {
    common::init();
    let caps = ghostscope_loader::KernelCapabilities::detect_for_startup(false)?;
    if !caps.supports_uprobe_multi || !caps.supports_ns_current_pid_tgid_helper {
        eprintln!("prepared namespace test requires multi-uprobes and PID namespace helper");
        return Ok(());
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("repo root")?;
    for perf in [false, true] {
        let fixture = Fixture::new(perf)?;
        let bundle = fixture.directory.path().join("namespace.gsb");
        successful(fixture.prepare(r#"trace bundle_probe { print "BOUND value={} global={} pid={} tid={} host={}", value, bundle_global, $pid, $tid, $host_pid; bt full; }"#, &bundle)?)?;
        fs::remove_file(&fixture.debug)?;
        let runtime_dir = tempfile::Builder::new()
            .prefix(".ghostscope-bundle-")
            .tempdir_in(root)?;
        let runtime_binary = runtime_dir.path().join("target");
        let runtime_bundle = runtime_dir.path().join("trace.gsb");
        successful(
            Command::new("cp")
                .arg("--")
                .arg(&fixture.binary)
                .arg(&runtime_binary)
                .output()?,
        )?;
        fs::copy(&bundle, &runtime_bundle)?;
        let target = common::targets::TargetLauncher::binary(&runtime_binary)
            .spawn()
            .await?;
        let other = common::targets::TargetLauncher::binary(&runtime_binary)
            .spawn()
            .await?;
        let expected_pid = target.container_pid().unwrap_or(target.sandbox_pid());
        let (code, output, errors) = common::runner::GhostscopeRunner::new()
            .with_bundle(&runtime_bundle)
            .with_target(&runtime_binary)
            .attach_to(&target)
            .timeout_secs(2)
            .with_cli_args(["--no-status", "--script-output", "plain"])
            .run()
            .await?;
        ensure!(code == 0, "bundle failed: {output}\n{errors}");
        ensure!(
            output.contains("BOUND value=42 global=73")
                && output.contains("BOUND value=43 global=73"),
            "missing main/worker globals: {output}\n{errors}"
        );
        let mut tids = std::collections::HashSet::new();
        for line in output.lines().filter(|line| line.contains("BOUND value=")) {
            ensure!(
                line.contains(&format!("pid={expected_pid} ")),
                "wrong PID view: {line}"
            );
            ensure!(
                line.contains(&format!("host={}", target.host_pid())),
                "unrelated process traced: {line}"
            );
            if let Some(tid) = line
                .split_whitespace()
                .find_map(|part| part.strip_prefix("tid="))
            {
                tids.insert(tid);
            }
        }
        ensure!(tids.len() >= 2, "worker thread missing: {output}");
        ensure!(
            output.contains("#0 bundle_probe")
                && output.contains("#1 worker")
                && output.contains("target.c:"),
            "saved backtrace lost runtime namespace/module binding: {output}\n{errors}"
        );
        target.terminate().await?;
        other.terminate().await?;
    }
    Ok(())
}

#[test]
fn test_inspect_bundle_without_target_files_or_privileges() -> Result<()> {
    common::init();
    let fixture = Fixture::new(false)?;
    let bundle = fixture.directory.path().join("inspect.gsb");
    successful(fixture.prepare(SCRIPT, &bundle)?)?;
    fs::remove_file(&fixture.binary)?;
    fs::remove_file(&fixture.debug)?;
    let mut command = fixture.command();
    command.arg("inspect-bundle").arg(&bundle).arg("--json");
    // SAFETY: geteuid has no arguments or memory effects.
    if unsafe { libc::geteuid() } == 0 {
        command.gid(65534).uid(65534);
    }
    let output = command.output()?;
    ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    ensure!(summary["script"] == SCRIPT);
    ensure!(summary["module_identities_checked"] == false);
    ensure!(summary["probes"]
        .as_array()
        .is_some_and(|probes| !probes.is_empty()));
    ensure!(summary["modules"][0]["sha256"]
        .as_str()
        .is_some_and(|hash| hash.len() == 64));
    ensure!(!String::from_utf8_lossy(&output.stdout).contains("ebpf_bytecode"));

    // An inspection reports incompatibility without pretending the bundle can run.
    let mut contents: serde_json::Value = serde_json::from_slice(&fs::read(&bundle)?)?;
    contents["ghostscope_version"] = serde_json::json!("0.0.0");
    contents["architecture"] = serde_json::json!("another-architecture");
    fs::write(&bundle, serde_json::to_vec(&contents)?)?;
    let output = command.output()?;
    ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    ensure!(summary["version_matches"] == false);
    ensure!(summary["architecture_matches"] == false);
    contents["probes"][0]["module"] = serde_json::json!(999);
    fs::write(&bundle, serde_json::to_vec(&contents)?)?;
    ensure!(
        !command.output()?.status.success(),
        "malformed bundle accepted"
    );
    Ok(())
}

#[test]
fn test_cpp_standard_library_prepared_without_debug_info() -> Result<()> {
    common::init();
    if !host_topology()? {
        return Ok(());
    }
    let fixture = Fixture::new(false)?;
    let dir = fixture.directory.path();
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cpp_complex_program/main.cpp");
    successful(
        Command::new("g++")
            .args(["-g", "-O0", "-std=c++17", "-Wl,--build-id"])
            .arg(source)
            .arg("-o")
            .arg(&fixture.binary)
            .output()?,
    )?;
    split_debug(&fixture.binary)?;
    let bundle = dir.join("cpp.gsb");
    let script = r#"trace ns1::Foo::bar(int) {
        print "CPP:{}:{}:{}", ns1::short_text, ns1::ids, ns1::rows[1].y;
    }"#;
    successful(fixture.prepare(script, &bundle)?)?;
    fs::remove_file(&fixture.debug)?;
    if !ghostscope_loader::KernelCapabilities::detect_for_startup(false)?.supports_uprobe_multi {
        eprintln!("C++ bundle prepared, replay requires process-scoped multi-uprobes");
        return Ok(());
    }
    let target = ChildGuard(Command::new(&fixture.binary).spawn()?);
    let stdout = dir.join("stdout");
    let stderr = dir.join("stderr");
    let mut tracer = ChildGuard(
        fixture
            .command()
            .arg("run-bundle")
            .arg(&bundle)
            .args([
                "-p",
                &target.0.id().to_string(),
                "--no-status",
                "--script-output",
                "plain",
            ])
            .stdout(Stdio::from(File::create(&stdout)?))
            .stderr(Stdio::from(File::create(&stderr)?))
            .spawn()?,
    );
    wait_for_bundle_output(&mut tracer, &stdout, &stderr, |out| {
        out.contains(r#"CPP:"tiny":[10, -20, 30]:42"#)
    })?;
    Ok(())
}

#[test]
fn test_prepared_bundle_literal_deleted_marker_in_target_name() -> Result<()> {
    common::init();
    if !host_topology()? {
        return Ok(());
    }
    let mut fixture = Fixture::new(false)?;
    let script = SCRIPT.replace("$pid, $tid;", "$pid, $tid; bt full;");
    let can_run =
        ghostscope_loader::KernelCapabilities::detect_for_startup(false)?.supports_uprobe_multi;
    for name in ["target (deleted) test", "target (deleted)"] {
        let renamed = fixture.directory.path().join(name);
        fs::rename(&fixture.binary, &renamed)?;
        fixture.binary = renamed;
        let bundle = fixture.directory.path().join(format!("{name}.gsb"));
        successful(fixture.prepare(&script, &bundle)?)?;
        if can_run {
            let target = ChildGuard(Command::new(&fixture.binary).arg("42").spawn()?);
            // capture waits for the correct global value from both target threads.
            capture(&fixture, target.0.id(), Some(&bundle))?;
        }
    }
    Ok(())
}

#[test]
fn test_prepared_bundle_unprivileged_roundtrip_without_debug_info() -> Result<()> {
    common::init();
    if !host_topology()? {
        eprintln!("prepared bundle MVP is host-only; skipping positive cases outside host->host");
        return Ok(());
    }
    for perf in [false, true] {
        let fixture = Fixture::new(perf)?;
        let bundle = fixture.directory.path().join("trace.gsb");
        successful(fixture.prepare(SCRIPT, &bundle)?)?;
        let target = ChildGuard(Command::new(&fixture.binary).arg("42").spawn()?);
        let unrelated = ChildGuard(Command::new(&fixture.binary).arg("99").spawn()?);
        if !ghostscope_loader::KernelCapabilities::detect_for_startup(false)?.supports_uprobe_multi
        {
            // Older supported GhostScope kernels cannot run this bundle profile.
            // Still exercise offline preparation and the explicit refusal path.
            let output = fixture
                .command()
                .arg("run-bundle")
                .arg(&bundle)
                .arg("-p")
                .arg(target.0.id().to_string())
                .output()?;
            ensure!(
                !output.status.success(),
                "unsupported kernel accepted a bundle"
            );
            ensure!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("requires process-scoped multi-uprobe"),
                "unexpected capability error: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            writeln!(std::io::stderr(), "prepared bundle: verified unsupported-kernel rejection; positive attach coverage requires process-scoped multi-uprobes")?;
            continue;
        }
        let mut normal_times = Vec::new();
        for _ in 0..3 {
            normal_times.push(capture(&fixture, target.0.id(), None)?.1);
        }
        // The compiled producer needs this file. The prepared consumer must not.
        fs::remove_file(&fixture.debug)?;
        let mut bundle_times = Vec::new();
        for _ in 0..3 {
            bundle_times.push(capture(&fixture, target.0.id(), Some(&bundle))?.1);
        }
        drop(target);
        let second = ChildGuard(Command::new(&fixture.binary).arg("42").spawn()?);
        capture(&fixture, second.0.id(), Some(&bundle))?;
        drop(unrelated);
        normal_times.sort();
        bundle_times.sort();
        // Direct stderr keeps benchmark evidence visible even without --nocapture.
        writeln!(std::io::stderr(), "prepared bundle perf={perf}: median of 3 normal ready={}ms, bundle ready={}ms (small split-DWARF C fixture)", normal_times[1].as_millis(), bundle_times[1].as_millis())?;
    }
    Ok(())
}

#[test]
#[cfg(target_arch = "x86_64")]
fn test_prepared_bundle_backtrace_stop_status_matches_script() -> Result<()> {
    common::init();
    if !host_topology()?
        || !ghostscope_loader::KernelCapabilities::detect_for_startup(true)?.supports_uprobe_multi
    {
        return Ok(());
    }
    // Only the unwind metadata is synthetic. The first probe reports a caller
    // on the stack (outside any module). The other two recover a real caller,
    // whose CFI directs the next return-address read outside the stack.
    let fixture = Fixture::from_source(
        true,
        r#"
#include <unistd.h>
volatile int value = 73;
__attribute__((naked,noinline,nocf_check)) void unmapped_probe(void) {
    asm(".cfi_val_offset 16, 0\n nop\n ret");
}
__attribute__((noinline)) void partial_probe(void) { asm volatile("nop"); }
__attribute__((noinline)) void failed_probe(void) { asm volatile("nop"); }
__attribute__((noinline)) void caller(void) {
    asm volatile(".cfi_offset 16, -1073741824");
    // Fault in the global before the non-sleepable probe reads it. The print
    // must succeed so the failed unwind produces a partial execution status.
    (void)value;
    partial_probe();
    failed_probe();
}
int main(void) {
    for (;;) { unmapped_probe(); caller(); usleep(10000); }
}
"#,
    )?;
    let script = r#"
trace unmapped_probe { bt raw; }
trace partial_probe { print value; bt raw; }
trace failed_probe { bt raw; }
"#;
    let dir = fixture.directory.path();
    let bundle = dir.join("status.gsb");
    let config =
        fs::read_to_string(&fixture.config)?.replace("[ebpf]", "[ebpf]\nbacktrace_depth = 8");
    fs::write(&fixture.config, config)?;
    successful(fixture.prepare(script, &bundle)?)?;
    let target = ChildGuard(Command::new(&fixture.binary).spawn()?);
    let stdout = dir.join("stdout");
    let stderr = dir.join("stderr");
    let expected = [
        ("unmapped_probe", "offsets_unavailable", 0),
        ("partial_probe", "read_error", 1),
        ("failed_probe", "read_error", 2),
    ];
    for prepared in [false, true] {
        let mut command = fixture.command();
        if prepared {
            command.arg("run-bundle").arg(&bundle);
        } else {
            command
                .arg("-t")
                .arg(&fixture.binary)
                .args(["--script", script, "--config"])
                .arg(&fixture.config);
        }
        let mut tracer = ChildGuard(
            command
                .arg("-p")
                .arg(target.0.id().to_string())
                .args(["--no-status", "--script-output", "jsonl"])
                .stdout(File::create(&stdout)?)
                .stderr(File::create(&stderr)?)
                .spawn()?,
        );
        let output = wait_for_bundle_output(&mut tracer, &stdout, &stderr, |out| {
            out.ends_with('\n') && expected.iter().all(|(name, _, _)| out.contains(name))
        })?;
        common::termination::send_sigterm(tracer.0.id(), "backtrace status tracer")?;
        ensure!(tracer.0.wait()?.success());
        let events = output
            .lines()
            .map(serde_json::from_str::<serde_json::Value>)
            .collect::<Result<Vec<_>, _>>()?;
        for (name, status, execution) in expected {
            let event = events
                .iter()
                .find(|e| {
                    e["trace"]["target"]
                        .as_str()
                        .is_some_and(|t| t.contains(name))
                })
                .context(name)?;
            let bt = event["items"]
                .as_array()
                .context("items")?
                .iter()
                .find(|i| i["kind"] == "backtrace")
                .context("backtrace")?;
            ensure!(
                bt["physical_frame_count"] == 2
                    && bt["status"] == status
                    && event["execution_status"] == execution,
                "prepared={prepared}, expected {status}/{execution}: {event}"
            );
        }
    }
    Ok(())
}

#[test]
fn test_prepared_bundle_raw_backtrace_keeps_cfi_without_display_tables() -> Result<()> {
    common::init();
    if !host_topology()? {
        return Ok(());
    }
    let fixture = Fixture::new(true)?;
    let dir = fixture.directory.path();
    let bundle = dir.join("raw.gsb");
    let script = SCRIPT.replace(
        "$pid, $tid;",
        "$pid, $tid; if true { backtrace raw noinline; }",
    );
    // 34 frames use all 32 one-frame steps. At 35 the step must grow.
    let config = fs::read_to_string(&fixture.config)?;
    let depths = [34, 35, 128];
    for depth in depths {
        fs::write(
            &fixture.config,
            config.replace("[ebpf]", &format!("[ebpf]\nbacktrace_depth = {depth}")),
        )?;
        let bundle = bundle.with_extension(format!("{depth}.gsb"));
        successful(fixture.prepare(&script, &bundle)?)?;
        let saved: serde_json::Value = serde_json::from_slice(&fs::read(&bundle)?)?;
        let module = &saved["modules"][0];
        ensure!(!module["unwind_rows"].as_array().context("CFI")?.is_empty());
        for table in ["files", "signatures", "ranges"] {
            ensure!(
                module["symbols"][table]
                    .as_array()
                    .context("table")?
                    .is_empty(),
                "unexpected raw {table}"
            );
        }
    }
    fs::remove_file(&fixture.debug)?;
    if ghostscope_loader::KernelCapabilities::detect_for_startup(true)?.supports_uprobe_multi {
        let target = ChildGuard(Command::new(&fixture.binary).args(["42", "130"]).spawn()?);
        for depth in depths {
            let bundle = bundle.with_extension(format!("{depth}.gsb"));
            let (out, _) = capture(&fixture, target.0.id(), Some(&bundle))?;
            ensure!(
                out.contains(&format!("#{} 0x", depth - 1))
                    && !out.contains(&format!("#{depth} 0x"))
                    && out.contains(" raw=0x")
                    && out.contains(" cookie=0x"),
                "unexpected raw depth {depth}: {out}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn test_prepared_bundle_backtrace_without_debug_inputs() -> Result<()> {
    common::init();
    if !host_topology()? {
        return Ok(());
    }
    for perf in [false, true] {
        let fixture = MultiModuleFixture::new(perf)?;
        let dir = fixture.base.directory.path();
        let source = dir.join("target.c");
        // More than five frames forces the saved tail-call program to run. No
        // frame pointers: successful unwinding depends on the saved CFI rows.
        let mut wrappers = String::from("__attribute__((noinline)) void bundle_chain_0(void (*f)(int), int v) { f(v); asm volatile(\"\" ::: \"memory\"); }\n");
        for index in 1..7 {
            wrappers.push_str(&format!("__attribute__((noinline)) void bundle_chain_{index}(void (*f)(int), int v) {{ bundle_chain_{}(f, v); asm volatile(\"\" ::: \"memory\"); }}\n", index - 1));
        }
        let code = fs::read_to_string(&source)?
            .replace("int main(", &format!("{wrappers}\nint main("))
            .replace(
                "probe_a(current + 1);",
                "bundle_chain_6(probe_a, current + 1);",
            )
            .replace(
                "probe_b(current + 2);",
                "bundle_chain_6(probe_b, current + 2);",
            );
        fs::write(&source, code)?;
        successful(
            Command::new("cc")
                .args([
                    "-g",
                    "-O1",
                    "-fomit-frame-pointer",
                    "-fno-optimize-sibling-calls",
                    "-Wl,--build-id",
                ])
                .arg(&source)
                .args(["-ldl", "-o"])
                .arg(&fixture.base.binary)
                .output()?,
        )?;
        split_debug(&fixture.base.binary)?;
        let bundle = dir.join("backtrace.gsb");
        successful(fixture.base.prepare_with_modules(
            r#"trace shared_probe { if true { print "SAVED_BT"; bt full; print "RAW_BT"; bt raw; } }"#,
            &bundle, &fixture.libraries)?)?;
        let saved: serde_json::Value = serde_json::from_slice(&fs::read(&bundle)?)?;
        ensure!(
            saved["format_version"] == 5,
            "expected compact display format"
        );
        for module in saved["modules"].as_array().context("module list")? {
            ensure!(
                !module["unwind_rows"]
                    .as_array()
                    .context("CFI rows")?
                    .is_empty(),
                "missing CFI"
            );
            let ranges = module["symbols"]["ranges"]
                .as_array()
                .context("display ranges")?;
            ensure!(!ranges.is_empty(), "missing symbols");
            ensure!(
                ranges.iter().all(|range| range["full"].is_null()),
                "C frames should share both display modes"
            );
        }
        // Produce the v4 representation directly from DWARF, independently
        // of the v5 signature and file tables. Replay both after removing it.
        let mut legacy = saved.clone();
        legacy["format_version"] = 4.into();
        for module in legacy["modules"].as_array_mut().context("module list")? {
            let path = Path::new(module["path"].as_str().context("module path")?);
            let analyzer = ghostscope_dwarf::DwarfAnalyzer::from_exec_path(path).await?;
            let ranges = analyzer.prepare_display_ranges(path, 131_072)?;
            ensure!(!ranges.is_empty(), "missing v4 symbols");
            module.as_object_mut().context("module")?.remove("symbols");
            module["display_ranges"] = serde_json::to_value(ranges)?;
        }
        let legacy_path = dir.join("legacy.gsb");
        fs::write(&legacy_path, serde_json::to_vec(&legacy)?)?;
        successful(
            fixture
                .base
                .command()
                .arg("inspect-bundle")
                .arg(&legacy_path)
                .output()?,
        )?;
        legacy["modules"][0]["display_ranges"][0]["full"] = serde_json::Value::Null;
        let incomplete = dir.join("incomplete.gsb");
        fs::write(&incomplete, serde_json::to_vec(&legacy)?)?;
        ensure!(
            !fixture
                .base
                .command()
                .arg("inspect-bundle")
                .arg(&incomplete)
                .output()?
                .status
                .success(),
            "accepted incomplete v4 frames"
        );
        ensure!(
            saved["probes"][0]["backtrace"]["tail_call_program"].is_string(),
            "missing tail-call program"
        );
        fixture.remove_debug_inputs()?;
        fs::write(&fixture.gate, b"ready")?;
        let target = fixture.start(42, false)?;
        for path in [&bundle, &legacy_path] {
            let stdout = dir.join("bt.stdout");
            let stderr = dir.join("bt.stderr");
            let mut tracer = ChildGuard(
                fixture
                    .base
                    .command()
                    .arg("run-bundle")
                    .arg(path)
                    .arg("-p")
                    .arg(target.0.id().to_string())
                    .args(["--no-status", "--script-output", "plain"])
                    .stdout(Stdio::from(File::create(&stdout)?))
                    .stderr(Stdio::from(File::create(&stderr)?))
                    .spawn()?,
            );
            let output = wait_for_bundle_output(&mut tracer, &stdout, &stderr, |output| {
                output.contains("#8 main")
                    && output.contains("RAW_BT")
                    && output.contains("libbundle_a.so+")
                    && output.contains("libbundle_b.so+")
            })?;
            for name in [
                "#0 shared_probe(int value)",
                "#1 bundle_chain_0",
                "#7 bundle_chain_6",
                "#8 main",
                "target.c:",
                "libbundle_a.c:",
                "libbundle_b.c:",
            ] {
                ensure!(
                    output.contains(name),
                    "missing saved frame {name} in {}: {output}",
                    path.display()
                );
            }
            ensure!(
                !output.contains("stopped: invalid frame")
                    && !output.contains("stopped: read error"),
                "saved CFI failed: {output}"
            );
            common::termination::send_sigterm(tracer.0.id(), "saved backtrace tracer")?;
            ensure!(
                tracer.0.wait()?.success(),
                "saved backtrace tracer failed shutdown"
            );
        }

        // Structural checks must reject invalid providers before any BPF work.
        for (pointer, value, message) in [
            (
                "/probes/0/backtrace/modules/0",
                serde_json::json!(999),
                "invalid backtrace module index",
            ),
            (
                "/modules/0/unwind_rows/0/pc_end",
                serde_json::json!(0),
                "invalid or unsorted",
            ),
            (
                "/modules/0/symbols/ranges/0/short/0",
                serde_json::json!(999999),
                "invalid bundle signature index",
            ),
            (
                "/modules/0/symbols/ranges/0/end",
                serde_json::json!(0),
                "invalid or overlapping",
            ),
        ] {
            let mut invalid = saved.clone();
            *invalid
                .pointer_mut(pointer)
                .context("missing provider field")? = value;
            let path = dir.join("invalid.gsb");
            fs::write(&path, serde_json::to_vec(&invalid)?)?;
            let output = fixture
                .base
                .command()
                .arg("inspect-bundle")
                .arg(&path)
                .output()?;
            ensure!(
                !output.status.success()
                    && String::from_utf8_lossy(&output.stderr).contains(message),
                "invalid provider accepted: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    Ok(())
}

#[test]
fn test_prepared_bundle_target_backtrace_without_sysmon() -> Result<()> {
    common::init();
    if !host_topology()? {
        return Ok(());
    }
    let caps = ghostscope_loader::KernelCapabilities::detect_for_startup(false)?;
    if !caps.supports_uprobe_multi || !caps.supports_ns_current_pid_tgid_helper {
        eprintln!("prepared backtrace test requires multi-uprobes and PID namespace helper");
        return Ok(());
    }
    for perf in [false, true] {
        let fixture = MultiModuleFixture::new(perf)?;
        let dir = fixture.base.directory.path();
        fs::write(
            &fixture.base.config,
            fs::read_to_string(&fixture.base.config)?
                .replace("[ebpf]\n", "[ebpf]\nenable_sysmon_for_target = false\n"),
        )?;
        let bundle = dir.join("target-backtrace.gsb");
        let mut modules = fixture.libraries.clone();
        modules.push(fixture.loader.clone());
        successful(fixture.base.prepare_with_modules(
            r#"trace shared_probe { print "SAVED_BT pid={} value={}", $pid, value; bt full; }"#,
            &bundle,
            &modules,
        )?)?;
        let saved: serde_json::Value = serde_json::from_slice(&fs::read(&bundle)?)?;
        ensure!(
            saved["ebpf"]["enable_sysmon_for_target"] == false,
            "bundle did not preserve disabled sysmon"
        );
        fixture.remove_debug_inputs()?;
        fs::write(&fixture.gate, b"ready")?;
        let targets = [fixture.start(42, false)?, fixture.start(84, true)?];
        // Both processes must have loaded their libraries before attachment:
        // sysmon is disabled, so only the initial mapping snapshot is available.
        for target in &targets {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let maps = fs::read_to_string(format!("/proc/{}/maps", target.0.id()))?;
                if fixture
                    .libraries
                    .iter()
                    .all(|path| maps.contains(path.to_str().unwrap()))
                {
                    break;
                }
                ensure!(Instant::now() < deadline, "target libraries did not load");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let stdout = dir.join("target-bt.stdout");
        let stderr = dir.join("target-bt.stderr");
        let mut tracer = ChildGuard(
            fixture
                .base
                .command()
                .arg("run-bundle")
                .arg(&bundle)
                .arg("-t")
                .arg(&fixture.base.binary)
                .args(["--no-status", "--script-output", "plain"])
                .stdout(Stdio::from(File::create(&stdout)?))
                .stderr(Stdio::from(File::create(&stderr)?))
                .spawn()?,
        );
        wait_for_bundle_output(&mut tracer, &stdout, &stderr, |output| {
            targets.iter().zip([42, 84]).all(|(target, value)| {
                // The second process never maps the primary target. It must
                // still get complete mappings for probes in additional modules.
                [("a", value + 1), ("b", value + 2)]
                    .into_iter()
                    .all(|(library, value)| {
                        output.split("SAVED_BT ").any(|event| {
                            event.starts_with(&format!("pid={} value={value}", target.0.id()))
                                && event.contains("#0 shared_probe")
                                && event.contains("#1 main")
                                && event.contains("target.c:")
                                && event.contains(&format!("libbundle_{library}.c:"))
                        })
                    })
            })
        })?;
        common::termination::send_sigterm(tracer.0.id(), "target backtrace tracer")?;
        ensure!(
            tracer.0.wait()?.success(),
            "target backtrace tracer failed shutdown"
        );
    }
    Ok(())
}

#[test]
fn test_prepare_reports_failed_targets_without_publishing() -> Result<()> {
    common::init();
    if !host_topology()? {
        return Ok(());
    }
    let fixture = Fixture::new(false)?;
    let bundle = fixture.directory.path().join("invalid.gsb");
    let invalid = "trace bundle_probe { print missing_argument; }";
    for script in [invalid.to_owned(), format!("{SCRIPT}\n{invalid}")] {
        let output = fixture.prepare(&script, &bundle)?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        ensure!(!output.status.success() && !bundle.exists(), "{stderr}");
        ensure!(
            stderr.contains("bundle_probe") && stderr.contains("missing_argument"),
            "{stderr}"
        );
    }
    Ok(())
}

#[test]
fn test_prepared_bundle_rejects_mismatch_and_overwrite() -> Result<()> {
    common::init();
    if !host_topology()? {
        return Ok(());
    }
    let fixture = Fixture::new(false)?;
    let bundle = fixture.directory.path().join("trace.gsb");
    successful(fixture.prepare(SCRIPT, &bundle)?)?;
    let original = fs::read(&bundle)?;
    ensure!(
        !fixture.prepare(SCRIPT, &bundle)?.status.success(),
        "existing bundle was overwritten"
    );
    ensure!(fs::read(&bundle)? == original, "existing bundle changed");

    let target = ChildGuard(Command::new(&fixture.binary).arg("42").spawn()?);
    for (field, value, expected) in [
        (
            "/probes/0/uprobe_offset",
            serde_json::json!(u64::MAX),
            "probe offset mismatch",
        ),
        ("/format_version", serde_json::json!(999), "format version"),
        ("/format_version", serde_json::json!(1), "format version"),
        (
            "/architecture",
            serde_json::json!("unsupported"),
            "architecture mismatch",
        ),
        (
            "/ghostscope_version",
            serde_json::json!("0.0.0"),
            "version mismatch",
        ),
        (
            "/modules/0/sha256",
            serde_json::json!(vec![0; 32]),
            "identity mismatch",
        ),
        (
            "/probes/0/module",
            serde_json::json!(1),
            "invalid probe module index",
        ),
    ] {
        let mut contents: serde_json::Value = serde_json::from_slice(&original)?;
        *contents
            .pointer_mut(field)
            .context("missing bundle field")? = value;
        let path = fixture.directory.path().join("bad.gsb");
        fs::write(&path, serde_json::to_vec(&contents)?)?;
        for pid_mode in [false, true] {
            let mut command = fixture.command();
            command.arg("run-bundle").arg(&path);
            if pid_mode {
                command.arg("-p").arg(target.0.id().to_string());
            } else {
                command.arg("-t").arg(&fixture.binary);
            }
            let output = command.output()?;
            ensure!(
                !output.status.success(),
                "invalid {field} accepted (pid_mode={pid_mode})"
            );
            ensure!(
                String::from_utf8_lossy(&output.stderr).contains(expected),
                "unexpected {field} error: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    let output = fixture
        .command()
        .arg("run-bundle")
        .arg(&bundle)
        .arg("-p")
        .arg(std::process::id().to_string())
        .output()?;
    ensure!(!output.status.success(), "unmapped target accepted");
    ensure!(
        String::from_utf8_lossy(&output.stderr).contains("not mapped"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn test_prepared_bundle_replays_static_diagnostics() -> Result<()> {
    common::init();
    if !host_topology()? {
        return Ok(());
    }
    if !ghostscope_loader::KernelCapabilities::detect_for_startup(false)?.supports_uprobe_multi {
        eprintln!("static bundle diagnostics test requires process-scoped multi-uprobes");
        return Ok(());
    }
    for perf in [false, true] {
        let mut fixture = Fixture::new(perf)?;
        fixture.diagnostics = true;
        let source = fixture.directory.path().join("diagnostics.rs");
        fs::write(
            &source,
            r#"
use std::cell::Cell;
#[no_mangle] pub static mut bundle_global: i32 = 73;
#[no_mangle] pub static mut bundle_large: Cell<String> = Cell::new(String::new());
#[inline(never)] #[no_mangle] pub fn bundle_probe(value: i32) { std::hint::black_box(value); std::hint::black_box(unsafe { bundle_global }); }
fn worker(value: i32) { loop { bundle_probe(value); std::thread::sleep(std::time::Duration::from_millis(10)); } }
fn main() {
    unsafe { bundle_large = Cell::new(String::from("cell value")); }
    std::thread::spawn(|| worker(43));
    worker(42);
}
"#,
        )?;
        successful(
            Command::new("rustc")
                .args(["-g", "--edition=2021"])
                .arg(&source)
                .arg("-o")
                .arg(&fixture.binary)
                .output()?,
        )?;
        let config =
            fs::read_to_string(&fixture.config)?.replace("[ebpf]", "[ebpf]\nmem_dump_cap = 24");
        fs::write(&fixture.config, config)?;
        let bundle = fixture.directory.path().join("diagnostics.gsb");
        let preparation = successful(fixture.prepare(&fixture.script(), &bundle)?)?;
        ensure!(
            preparation.contains("capture-budget"),
            "fixture produced no static diagnostic: {preparation}"
        );
        let target = ChildGuard(Command::new(&fixture.binary).spawn()?);
        capture(&fixture, target.0.id(), None)?;
        capture(&fixture, target.0.id(), Some(&bundle))?;
    }
    Ok(())
}
