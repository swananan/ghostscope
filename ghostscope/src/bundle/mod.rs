//! Offline compilation and a DWARF-free, LLVM-free attach path.
mod artifact;
mod inspect;
mod symbols;
pub(crate) use inspect::inspect;
pub(crate) use symbols::SymbolTable;

use anyhow::{ensure, Context, Result};
use clap::Parser;
use ghostscope_loader::KernelCapabilities;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::Instant;

use crate::config::args::{PrepareArgs, RunBundleArgs};
use crate::config::{Args, Config, ResolvedConfig, UserConfig};
use crate::core::GhostSession;
use crate::trace::backtrace_runtime::BacktraceRuntimeRunner;
use artifact::{Bundle, Module, MAX_MODULES};

// This is a compilation profile, not a probe of the preparing machine's kernel.
// Runtime must explicitly verify it before loading any saved bytecode.
fn compilation_profile(user: &UserConfig) -> KernelCapabilities {
    KernelCapabilities {
        supports_uprobe_multi: true,
        supports_ringbuf: !user.ebpf_config.force_perf_event_array,
        supports_perf_event_array: true,
        supports_ns_current_pid_tgid_helper: true,
        supports_sleepable_uprobe: user.ebpf_config.sleepable_uprobe,
        supports_sleepable_tail_calls: false,
    }
}

pub(crate) async fn prepare(args: PrepareArgs) -> Result<()> {
    let started = Instant::now();
    ensure!(
        args.modules.len() < MAX_MODULES,
        "prepare supports at most {MAX_MODULES} modules"
    );
    ensure!(
        !args.output.try_exists()?,
        "output already exists: {}",
        args.output.display()
    );
    let mut trace_args = Args::try_parse_from(["ghostscope"])?;
    trace_args.target = Some(args.target);
    trace_args.script = args.script;
    trace_args.script_file = args.script_file;
    trace_args.debug_file = args.debug_file;
    trace_args.config = args.config.clone();
    let parsed = trace_args.into_parsed()?;
    let mut user = UserConfig::new_with_explicit_config(parsed, args.config)?;
    user.dry_run = true;
    user.tui_mode = false;
    user.dwarf_backtrace_runtime_modules = false;
    user.validate_with_pid_state(false)?;
    ensure!(
        !user.ebpf_config.sleepable_uprobe || !user.ebpf_config.force_perf_event_array,
        "sleepable uprobes require RingBuf output"
    );
    let script = match (&user.script, &user.script_file) {
        (Some(script), _) => script.clone(),
        (_, Some(file)) => std::fs::read_to_string(file).context("cannot read trace script")?,
        _ => anyhow::bail!("prepare requires --script or --script-file"),
    };
    let target = std::fs::canonicalize(user.target_path.as_ref().context("prepare requires -t")?)?;
    let target = ghostscope_process::module_probe::module_path_str(&target)?.to_owned();
    user.target_path = Some(target.clone());
    let additional_paths: Vec<PathBuf> = args
        .modules
        .into_iter()
        .map(std::fs::canonicalize)
        .collect::<std::io::Result<_>>()?;
    let mut modules = vec![Module::capture(target.clone())?];
    let mut cookies = HashSet::from([modules[0].cookie]);
    for path in &additional_paths {
        let module =
            Module::capture(ghostscope_process::module_probe::module_path_str(path)?.to_owned())?;
        ensure!(
            cookies.insert(module.cookie),
            "duplicate module cookie or module alias: {}",
            module.path
        );
        modules.push(module);
    }
    let profile = compilation_profile(&user);
    let config = ResolvedConfig {
        user,
        runtime: Default::default(),
        kernel_capabilities: profile,
    };
    let mut session = GhostSession::new_with_config(&config);
    session.load_binary_parallel().await?;
    session
        .load_additional_binary_modules(&additional_paths)
        .await?;
    let mut options = config.get_compile_options(false, false, false, Some(target.clone()));
    options.runtime_pid_binding = true;
    options.compact_backtrace = true;
    if !additional_paths.is_empty() {
        options.target_binary_path = None;
    }
    let compiled = crate::script::compile_script_for_cli(&script, &mut session, &options)?;
    // A symbolized frame can belong to any prepared module, including callers.
    let needs_symbols = compiled
        .uprobe_configs
        .iter()
        .filter_map(|probe| probe.backtrace.as_ref())
        .any(|bt| bt.needs_symbol_preparation);
    for module in &mut modules {
        if needs_symbols {
            let analyzer = session
                .process_analyzer
                .as_ref()
                .context("missing preparation analyzer")?;
            module.symbols = Some(SymbolTable::prepare(
                analyzer,
                std::path::Path::new(&module.path),
            )?);
        }
        module
            .open_verified(&module.path)
            .context("module changed during preparation")?;
    }
    let bundle = Bundle::from_compilation(
        modules,
        script,
        config.ebpf_config.clone(),
        config.value_adapter_config,
        compiled,
    )?;
    bundle.write(&args.output)?;
    eprintln!(
        "Prepared {} probe(s) in {:.1} ms: {} (no BPF programs loaded)",
        bundle.probes.len(),
        started.elapsed().as_secs_f64() * 1000.0,
        args.output.display()
    );
    Ok(())
}

pub(crate) async fn run(args: RunBundleArgs) -> Result<()> {
    let started = Instant::now();
    let mut bundle = Bundle::read(&args.bundle)?;
    let read = started.elapsed();
    let verify_started = Instant::now();
    let paths = bundle.resolve_module_paths(args.target.as_deref(), &args.module_paths)?;
    // Validate every module before starting sysmon or attaching any probe.
    let verified: Vec<_> = bundle
        .modules
        .iter()
        .zip(&paths)
        .map(|(module, path)| module.open_verified(path))
        .collect::<Result<_>>()?;
    let identity = verify_started.elapsed();
    let mut trace_args = Args::try_parse_from(["ghostscope"])?;
    trace_args.target = Some(paths[0].clone());
    trace_args.pid = args.pid;
    trace_args.script = Some(bundle.script.clone());
    trace_args.script_output = Some(args.script_output);
    trace_args.no_status = args.no_status;
    trace_args.emit_ready_marker = args.emit_ready_marker;
    let mut user = UserConfig::new(trace_args.into_parsed()?, Config::default());
    user.ebpf_config = bundle.ebpf.clone();
    user.value_adapter_config = bundle.value_adapter;
    user.dwarf_backtrace_runtime_modules = false;
    user.should_save_llvm_ir = false;
    user.should_save_ebpf = false;
    user.should_save_ast = false;
    let target = user.target_path.clone().context("bundle has no target")?;
    let process_identity = args
        .pid
        .map(|pid| -> Result<_> {
            let start_time = process_start_time(pid)?;
            ensure_target_is_mapped(pid, verified[0].file())?;
            Ok((pid, start_time))
        })
        .transpose()?;

    let symbols = bundle
        .modules
        .iter_mut()
        .map(|module| {
            (
                module.cookie,
                module.symbols.take().expect("validated symbol table"),
            )
        })
        .collect();
    let script = std::mem::take(&mut bundle.script);
    let compilation = bundle.into_compilation(&verified, args.pid)?;

    crate::util::ensure_privileges();
    let caps_started = Instant::now();
    let caps = if user.ebpf_config.sleepable_uprobe {
        KernelCapabilities::detect_for_startup_with_sleepable_uprobe(
            user.ebpf_config.force_perf_event_array,
        )?
    } else {
        KernelCapabilities::detect_for_startup(user.ebpf_config.force_perf_event_array)?
    };
    let capabilities = caps_started.elapsed();
    ensure!(caps.supports_uprobe_multi, "run-bundle requires process-scoped multi-uprobe support; no recompilation fallback is performed");
    ensure!(
        caps.supports_ns_current_pid_tgid_helper,
        "run-bundle requires bpf_get_ns_current_pid_tgid for runtime PID namespace binding"
    );
    ensure!(
        if user.ebpf_config.force_perf_event_array {
            caps.supports_perf_event_array
        } else {
            caps.supports_ringbuf
        },
        "kernel does not support the bundle event transport; prepare a compatible bundle"
    );
    let config = ResolvedConfig::resolve(user, &caps)?;
    let _cleanup = crate::util::PinnedMapsCleanupGuard::new();
    // No load_binary* call: the process manager only reads ELF mappings/offsets.
    let additional_paths: Vec<PathBuf> = paths[1..].iter().map(PathBuf::from).collect();
    let mut session = GhostSession::new_with_config_and_modules(&config, &additional_paths);
    session.prepared_backtrace_symbols = symbols;
    if session.is_target_mode()
        && compilation
            .uprobe_configs
            .iter()
            .any(|probe| probe.backtrace.is_some())
    {
        // Seed both eBPF ranges and renderer snapshots before any probe can
        // fire, even when sysmon is disabled. Include processes that map only
        // an additional prepared module, without loading their DWARF.
        let max_entries = config.ebpf_config.proc_module_offsets_max_entries as u32;
        ghostscope_process::pinned_bpf_maps::ensure_pinned_proc_offsets_exists(max_entries)?;
        ghostscope_process::pinned_bpf_maps::ensure_pinned_pid_aliases_exists(max_entries)?;
        ghostscope_process::pinned_bpf_maps::ensure_pinned_proc_module_ranges_exist(max_entries)?;
        let mut coordinator = session
            .coordinator
            .lock()
            .expect("coordinator mutex poisoned");
        for path in &paths {
            BacktraceRuntimeRunner::prepare_target_module_mappings(&mut coordinator, path)
                .with_context(|| {
                    format!("cannot initialize prepared backtrace mappings for {path}")
                })?;
        }
    }
    let mut options = config.get_compile_options(false, false, false, Some(target.clone()));
    options.runtime_pid_binding = true;
    options.input_pid = None;
    crate::script::report_value_diagnostics(&compilation);
    // Attach through the retained descriptor, so a pathname replacement cannot
    // substitute another inode after the fingerprint/mapping checks.
    let attach_targets: HashMap<String, String> = verified
        .iter()
        .map(|module| {
            (
                module.path().to_owned(),
                format!("/proc/self/fd/{}", module.file().as_raw_fd()),
            )
        })
        .collect();
    let timings = crate::script::load_compiled_script_for_cli(
        &script,
        compilation,
        &mut session,
        &options,
        Some(&attach_targets),
    )
    .await?;
    if let Some((pid, start_time)) = process_identity {
        ensure!(
            process_start_time(pid)? == start_time,
            "target process changed during bundle attachment"
        );
        ensure_target_is_mapped(pid, verified[0].file())?;
    }
    let elapsed = started.elapsed();
    if args.startup_timings {
        eprintln!(
            "Bundle timings (us): {}",
            serde_json::json!({
                "read": read.as_micros(),
                "identity": identity.as_micros(),
                "capabilities": capabilities.as_micros(),
                "object_load": timings.object_load.as_micros(),
                "cfi": timings.cfi.as_micros(),
                "tail_load": timings.tail_load.as_micros(),
                "program_load": timings.program_load.as_micros(),
                "attach": timings.attach.as_micros(),
                "total": elapsed.as_micros(),
            })
        );
    }
    if config.script_status {
        eprintln!(
            "Bundle attached in {:.1} ms (DWARF parsing and LLVM codegen skipped)",
            elapsed.as_secs_f64() * 1000.0
        );
    }
    crate::cli::script_runtime::monitor_cli_session(session, &config).await
}

fn process_start_time(pid: u32) -> Result<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().nth(19))
        .map(str::to_owned)
        .context("invalid process stat start time")
}

fn ensure_target_is_mapped(pid: u32, file: &File) -> Result<()> {
    let meta = file.metadata()?;
    let dev = meta.dev();
    ensure!(
        ghostscope_process::proc_maps::read_proc_maps(pid)?
            .iter()
            .any(|entry| {
                entry.inode == meta.ino()
                    && entry.dev_major == u64::from(libc::major(dev))
                    && entry.dev_minor == u64::from(libc::minor(dev))
                    && entry.perms.contains('x')
            }),
        "bundle target is not mapped as executable code in PID {pid}"
    );
    Ok(())
}
