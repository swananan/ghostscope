use crate::core::GhostSession;
use anyhow::{Context, Result};
use ghostscope_loader::GhostScopeLoader;
use tracing::{error, info};

use super::runtime_maps::{apply_cached_offsets_for_session_pid, apply_pid_alias_for_session};

fn function_target(module: Option<&str>, name: &str) -> String {
    let quoted = name.replace('"', "\"\"");
    match module {
        Some(module) => format!("{module}:\"{quoted}\""),
        None => format!("\"{quoted}\""),
    }
}

pub(super) fn target_display(config: &ghostscope_compiler::UProbeConfig) -> String {
    format_target(
        &config.trace_pattern,
        config.function_name.as_deref(),
        config.function_address,
    )
}

fn format_target(
    pattern: &ghostscope_compiler::script::TracePattern,
    function: Option<&str>,
    address: u64,
) -> String {
    use ghostscope_compiler::script::{parse_trace_target, TracePattern};
    match (pattern, function) {
        (TracePattern::FunctionInModule { module, name }, _) => function_target(Some(module), name),
        // Save a concrete target with its per-function index, so reloading
        // a single expanded probe cannot expand the entire wildcard again.
        (TracePattern::Wildcard(pattern), Some(name)) => {
            function_target(pattern.split_once(':').map(|(module, _)| module), name)
        }
        (TracePattern::FunctionName(name), _) => {
            if matches!(parse_trace_target(name), Ok(TracePattern::FunctionName(raw)) if raw == *name)
            {
                name.clone()
            } else {
                function_target(None, name)
            }
        }
        (TracePattern::AddressInModule { module, address }, _) => format!("{module}:{address:#x}"),
        _ => function
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{address:#x}")),
    }
}

pub(super) fn log_uprobe_configs(
    uprobe_configs: &[ghostscope_compiler::UProbeConfig],
    include_trace_id: bool,
) {
    info!("Attaching {} uprobe configurations", uprobe_configs.len());
    for (i, config) in uprobe_configs.iter().enumerate() {
        let fallback_name = format!("{:#x}", config.function_address);
        let offset = config
            .uprobe_offset
            .map(|offset| format!("{offset:#x}"))
            .unwrap_or_else(|| "<unresolved>".into());
        let name = config.function_name.as_ref().unwrap_or(&fallback_name);
        if include_trace_id {
            info!(
                "  Config {i}: {name:?} -> {offset} (trace_id: {})",
                config.assigned_trace_id
            );
        } else {
            info!("  Config {i}: {name:?} -> {offset}");
        }
    }
}

pub(super) fn log_attachment_hints() {
    tracing::info!(
        "Attachment hints: check privileges, target binary availability, PID validity, and function addresses if needed."
    );
}

/// Create and attach a loader for a single uprobe configuration.
pub(super) async fn create_and_attach_loader(
    config: &ghostscope_compiler::UProbeConfig,
    attach_pid: Option<u32>,
    session: &mut GhostSession,
    compile_options: &ghostscope_compiler::CompileOptions,
    attach_target: Option<&str>,
) -> Result<GhostScopeLoader> {
    let uprobe_offset = config
        .uprobe_offset
        .context("No uprobe offset available in config")?;
    info!(
        "Creating new eBPF loader with {} bytes of bytecode for trace_id {}",
        config.ebpf_bytecode.len(),
        config.assigned_trace_id
    );

    let max_entries = session
        .config
        .as_ref()
        .map(|c| c.ebpf_config.proc_module_offsets_max_entries as u32)
        .unwrap_or(4096);
    let pin_path = ghostscope_process::pinned_bpf_maps::proc_offsets_pin_path()
        .context("Failed to resolve pinned proc_module_offsets map path")?;
    if let Err(e) =
        ghostscope_process::pinned_bpf_maps::ensure_pinned_proc_offsets_exists(max_entries)
    {
        error!(
            "Failed to ensure pinned proc_module_offsets map exists at {} ({} entries): {:#}",
            pin_path.display(),
            max_entries,
            e
        );
        return Err(e.context(format!(
            "Unable to prepare pinned proc_module_offsets map at {}",
            pin_path.display()
        )));
    }

    let alias_pin_path = ghostscope_process::pinned_bpf_maps::pid_aliases_pin_path()
        .context("Failed to resolve pinned pid_aliases map path")?;
    if let Err(e) =
        ghostscope_process::pinned_bpf_maps::ensure_pinned_pid_aliases_exists(max_entries)
    {
        error!(
            "Failed to ensure pinned pid_aliases map exists at {} ({} entries): {:#}",
            alias_pin_path.display(),
            max_entries,
            e
        );
        return Err(e.context(format!(
            "Unable to prepare pinned pid_aliases map at {}",
            alias_pin_path.display()
        )));
    }

    let range_meta_pin_path =
        ghostscope_process::pinned_bpf_maps::proc_module_range_meta_pin_path()
            .context("Failed to resolve pinned proc_module_range_meta map path")?;
    if let Err(e) =
        ghostscope_process::pinned_bpf_maps::ensure_pinned_proc_module_ranges_exist(max_entries)
    {
        error!(
            "Failed to ensure pinned module range maps at {} ({} entries): {:#}",
            range_meta_pin_path.display(),
            max_entries,
            e
        );
        return Err(e.context(format!(
            "Unable to prepare pinned module range maps at {}",
            range_meta_pin_path.display()
        )));
    }

    let (rows, ranges) = config
        .backtrace
        .as_ref()
        .map(|bt| bt.rows.as_slices())
        .unwrap_or_default();
    let share_backtrace_cfi_maps = !ranges.is_empty();
    if share_backtrace_cfi_maps {
        let unwind_row_entries = compile_options
            .backtrace_unwind_rows_max_entries
            .max(rows.len() as u32)
            .max(1);
        let module_entries = u32::try_from(compile_options.proc_module_offsets_max_entries)
            .unwrap_or(u32::MAX)
            .max(1);
        let rows_pin_path = ghostscope_process::pinned_bpf_maps::bt_unwind_rows_pin_path()
            .context("Failed to resolve pinned bt_unwind_rows map path")?;
        if let Err(e) = ghostscope_process::pinned_bpf_maps::ensure_pinned_backtrace_cfi_maps_exist(
            unwind_row_entries,
            module_entries,
        ) {
            error!(
                "Failed to ensure pinned backtrace CFI maps at {} (rows={}, modules={}): {:#}",
                rows_pin_path.display(),
                unwind_row_entries,
                module_entries,
                e
            );
            return Err(e.context(format!(
                "Unable to prepare pinned backtrace CFI maps at {}",
                rows_pin_path.display()
            )));
        }
    }

    let binding = compile_options.runtime_pid_binding.then(|| {
        let special_namespace = match compile_options.pid_filter_spec {
            Some(ghostscope_compiler::PidFilterSpec::NamespaceTgid { pid_ns, .. }) => Some(pid_ns),
            _ => compile_options.special_pid_ns,
        };
        ghostscope_loader::RuntimePidBinding {
            special_namespace: special_namespace
                .map(|ns| ns.dev_inode())
                .unwrap_or_default(),
            offsets_namespace: compile_options
                .proc_offsets_pid_ns
                .map(|ns| ns.dev_inode())
                .unwrap_or_default(),
        }
    });
    let mut loader = GhostScopeLoader::new_with_runtime_binding(
        &config.ebpf_bytecode,
        share_backtrace_cfi_maps,
        binding,
    )
    .context("Failed to create eBPF loader for uprobe config")?;

    if let Some(cfg) = &session.config {
        loader.set_perf_page_count(cfg.ebpf_config.perf_page_count);
        tracing::info!(
            "Configured PerfEventArray page count: {} pages per CPU",
            cfg.ebpf_config.perf_page_count
        );
    }

    info!(
        "Setting TraceContext for loader: {} strings, {} variables",
        config.trace_context.string_count(),
        config.trace_context.variable_name_count()
    );
    loader.set_trace_context(config.trace_context.clone());
    if let Some(backtrace) = &config.backtrace {
        loader
            .populate_backtrace_unwind_rows_and_module_row_ranges(rows, ranges)
            .context("Failed to populate DWARF backtrace unwind rows")?;
        session
            .seed_backtrace_runtime_rows(&mut loader)
            .context("Failed to seed completed runtime backtrace modules")?;
        loader
            .register_backtrace_tail_call_program(
                backtrace
                    .tail_call_program
                    .as_ref()
                    .map(|program| program.step_program_name.as_str()),
            )
            .context("Failed to register bt tail-call program")?;
    }

    if attach_pid.is_none() {
        let (prefilled, entries) = {
            let mut coordinator = session
                .coordinator
                .lock()
                .expect("coordinator mutex poisoned");
            let prefilled = match coordinator.ensure_prefill_module(&config.binary_path) {
                Ok(count) => count,
                Err(error) if error.is::<ghostscope_process::MultipleLoadInstances>() => {
                    return Err(error);
                }
                Err(_) => 0,
            };
            let entries = coordinator.cached_offsets_for_module(&config.binary_path);
            (prefilled, entries)
        };
        tracing::info!(
            "Coordinator cached offsets for {} pid(s) for module {}",
            prefilled,
            config.binary_path
        );
        if !entries.is_empty() {
            use ghostscope_process::pinned_bpf_maps::ProcModuleOffsetsValue;
            use std::collections::HashMap;

            let mut by_pid: HashMap<u32, Vec<(u64, ProcModuleOffsetsValue)>> = HashMap::new();
            for (pid, cookie, off, base, size) in entries {
                by_pid.entry(pid).or_default().push((
                    cookie,
                    ProcModuleOffsetsValue::new(
                        off.text, off.rodata, off.data, off.bss, base, size,
                    ),
                ));
            }

            let mut total = 0usize;
            for (pid, items) in by_pid {
                if let Err(e) =
                    ghostscope_process::pinned_bpf_maps::insert_offsets_for_pid(pid, &items)
                {
                    tracing::warn!(
                        "Failed to write offsets to pinned map for PID {}: {}",
                        pid,
                        e
                    );
                } else {
                    total += items.len();
                }
            }
            tracing::info!(
                "Applied {} cached offset entries to pinned map for module {}",
                total,
                config.binary_path
            );
        }
    }

    apply_pid_alias_for_session(session, compile_options);
    apply_cached_offsets_for_session_pid(session);

    if let Some(ref function_name) = config.function_name {
        info!(
            "Attaching to function '{}' at offset 0x{:x} in {} using eBPF function '{}'",
            function_name, uprobe_offset, config.binary_path, config.ebpf_function_name
        );
        loader.attach_uprobe_with_program_name(
            attach_target.unwrap_or(&config.binary_path),
            function_name,
            Some(uprobe_offset),
            attach_pid.map(|p| p as i32),
            Some(&config.ebpf_function_name),
        )?;
    } else {
        info!(
            "Attaching to address 0x{:x} in {} using eBPF function '{}'",
            uprobe_offset, config.binary_path, config.ebpf_function_name
        );
        loader.attach_uprobe_with_program_name(
            attach_target.unwrap_or(&config.binary_path),
            &format!("0x{uprobe_offset:x}"),
            Some(uprobe_offset),
            attach_pid.map(|p| p as i32),
            Some(&config.ebpf_function_name),
        )?;
    }

    Ok(loader)
}

pub(super) async fn register_attached_trace(
    session: &mut GhostSession,
    script: &str,
    config: &ghostscope_compiler::UProbeConfig,
    loader: GhostScopeLoader,
) -> Result<ghostscope_protocol::TraceId> {
    let target_display = target_display(config);
    let trace_id = session
        .trace_manager
        .register_attached(crate::trace::manager::AddTraceParams {
            trace_id: config.assigned_trace_id,
            target: target_display.clone(),
            script_content: script.to_string(),
            pc: config.function_address,
            binary_path: config.binary_path.clone(),
            target_display,
            pid_context: crate::trace::instance::TracePidContext {
                attach_pid: session.attach_pid(),
                host_pid: session.host_pid(),
                proc_pid: session.proc_pid(),
            },
            loader: Some(loader),
            supports_backtrace_runtime_updates: config.backtrace.is_some(),
            ebpf_function_name: config.ebpf_function_name.clone(),
            address_global_index: config.resolved_address_index,
            value_diagnostics: config.trace_context.resolved_value_diagnostics(),
        })
        .await
        .with_context(|| format!("Failed to register trace {}", config.assigned_trace_id))?;

    if let Some(backtrace) = &config.backtrace {
        let (_, ranges) = backtrace.rows.as_slices();
        session.record_backtrace_compiled_module_cookies(ranges.iter().map(|(cookie, _)| *cookie));
    }
    info!("Registered and enabled trace {trace_id}");
    Ok(trace_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghostscope_compiler::script::{parse_trace_target, TracePattern};
    use ghostscope_ui::components::command_panel::trace_persistence::{
        SaveFilter, TraceConfig, TracePersistence,
    };
    use ghostscope_ui::events::TraceStatus;
    use std::num::NonZeroUsize;

    #[test]
    fn saved_wildcard_reloads_as_one_concrete_function_twice() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("traces.gs");
        let file = file.to_str().unwrap();
        for (prefix, name) in [("operator*", r#"operator""_ticks"#), ("hit*", "hit.2")] {
            for module in [None, Some("libfoo.so")] {
                let wildcard =
                    module.map_or_else(|| prefix.to_owned(), |m| format!("{m}:{prefix}"));
                let mut pattern = TracePattern::Wildcard(wildcard.clone());
                let mut script = format!("trace {wildcard} {{ print 42; }}");
                for _ in 0..2 {
                    let mut persistence = TracePersistence::new();
                    persistence.add_trace(TraceConfig {
                        id: 1,
                        target: format_target(&pattern, Some(name), 0),
                        script,
                        status: TraceStatus::Active,
                        binary_path: "libfoo.so".into(),
                        selected_index: NonZeroUsize::new(2),
                    });
                    persistence.save_traces(Some(file), SaveFilter::All)?;
                    let traces = TracePersistence::load_traces_from_file(file)?;
                    assert_eq!(traces.len(), 1);
                    let trace = &traces[0];
                    assert_eq!(trace.selected_index, NonZeroUsize::new(2));
                    assert_eq!(trace.script, "print 42;");
                    script = format!("trace {} {{ {} }}", trace.target, trace.script);
                    pattern = parse_trace_target(&trace.target)?;
                    match &pattern {
                        TracePattern::FunctionName(actual) => {
                            assert!(module.is_none());
                            assert_eq!(actual, name);
                        }
                        TracePattern::FunctionInModule {
                            module: scope,
                            name: actual,
                        } => {
                            assert_eq!(module, Some(scope.as_str()));
                            assert_eq!(actual, name);
                        }
                        other => panic!("unexpected saved target {other:?}"),
                    }
                }
            }
        }
        Ok(())
    }
}
