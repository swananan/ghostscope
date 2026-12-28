//! CLI script-mode runtime orchestration.

use crate::config::ResolvedConfig;
use crate::core::{
    BacktraceRuntimeModuleRequest, BacktraceRuntimeRefreshOutcome, BacktraceRuntimeRefreshSchedule,
    GhostSession,
};
use anyhow::Result;
use ghostscope_dwarf::ModuleLoadingEvent;
use std::fmt::Write as _;
use std::io::{self, IsTerminal};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{error, info, trace, warn};

const SCRIPT_OUTPUT_BACKPRESSURE_SLEEP: Duration = Duration::from_millis(10);
const SCRIPT_OUTPUT_DRAIN_TIMEOUT: Duration = Duration::from_millis(100);

#[cfg(unix)]
async fn wait_for_shutdown_signal() -> io::Result<&'static str> {
    use tokio::signal::unix::{signal, SignalKind};

    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;

    tokio::select! {
        _ = sigint.recv() => Ok("SIGINT"),
        _ = sigterm.recv() => Ok("SIGTERM"),
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown_signal() -> io::Result<&'static str> {
    tokio::signal::ctrl_c().await?;
    Ok("Ctrl+C")
}

struct ScriptOutputRateLimiter {
    max_events_per_sec: Option<u64>,
    window_started_at: Instant,
    emitted_in_window: u64,
    suppressed_since_report: u64,
    suppressed_total: u64,
    last_report_at: Instant,
}

impl ScriptOutputRateLimiter {
    fn new(configured_limit: u64) -> Self {
        let now = Instant::now();
        Self {
            max_events_per_sec: (configured_limit > 0).then_some(configured_limit),
            window_started_at: now,
            emitted_in_window: 0,
            suppressed_since_report: 0,
            suppressed_total: 0,
            last_report_at: now,
        }
    }

    fn should_render_event(&mut self, now: Instant) -> bool {
        let Some(max_events_per_sec) = self.max_events_per_sec else {
            return true;
        };

        if now.duration_since(self.window_started_at) >= Duration::from_secs(1) {
            self.window_started_at = now;
            self.emitted_in_window = 0;
        }

        if self.emitted_in_window < max_events_per_sec {
            self.emitted_in_window += 1;
            true
        } else {
            self.suppressed_since_report += 1;
            self.suppressed_total += 1;
            false
        }
    }

    fn take_report(&mut self, now: Instant) -> Option<String> {
        if self.suppressed_since_report == 0
            || now.duration_since(self.last_report_at) < Duration::from_secs(1)
        {
            return None;
        }

        let max_events_per_sec = self.max_events_per_sec?;

        let suppressed = self.suppressed_since_report;
        self.suppressed_since_report = 0;
        self.last_report_at = now;

        let message = format!(
            "script output saturated: suppressed {suppressed} events in the last interval \
             (total {}, limit {max_events_per_sec}/s); kernel buffers may also drop events",
            self.suppressed_total
        );
        warn!("{message}");
        Some(format!("ghostscope: {message}\n"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptOutputRateDecision {
    Silent,
    Render,
    Suppress,
}

fn decide_script_output_rate(
    event: &ghostscope_protocol::ParsedTraceEvent,
    limiter: &mut ScriptOutputRateLimiter,
    now: Instant,
) -> ScriptOutputRateDecision {
    if !event.has_formatted_output() {
        return ScriptOutputRateDecision::Silent;
    }

    if limiter.should_render_event(now) {
        ScriptOutputRateDecision::Render
    } else {
        ScriptOutputRateDecision::Suppress
    }
}

/// Run GhostScope in command line mode with merged configuration
pub async fn run_command_line_runtime_with_config(config: ResolvedConfig) -> Result<()> {
    info!("Starting GhostScope in command line mode");

    // Step 1: Get script content
    let script_content = get_script_content_from_config(&config)?;

    // Step 2: Initialize debug session and DWARF information processing
    info!("Initializing debug session and DWARF information processing...");

    let console_stderr_logging_active =
        is_console_stderr_logging_active(config.enable_logging, config.enable_console_logging);
    let reporter = Arc::new(Mutex::new(
        crate::cli::loading_reporter::CliLoadingReporter::new(
            console_stderr_logging_active,
            config.script_color_mode,
            config.script_status,
        ),
    ));
    if let Ok(mut reporter) = reporter.lock() {
        reporter.set_target_summary(format_startup_target_summary(&config));
    }
    let reporter_task = spawn_loading_reporter(Arc::clone(&reporter));
    let progress_callback = {
        let reporter = Arc::clone(&reporter);
        move |event: ModuleLoadingEvent| {
            if let Ok(mut reporter) = reporter.lock() {
                reporter.handle_event(event);
            }
        }
    };

    let session_result =
        GhostSession::new_with_config_and_progress(&config, progress_callback).await;
    if let Some(task) = reporter_task {
        task.abort();
        let _ = task.await;
    }

    let session = match session_result {
        Ok(session) => {
            if let Ok(mut reporter) = reporter.lock() {
                reporter.finish_success();
            }
            session
        }
        Err(e) => {
            if let Ok(mut reporter) = reporter.lock() {
                reporter.finish_failure(&e.to_string());
            }
            return Err(anyhow::anyhow!("Failed to create debug session: {e}"));
        }
    };

    // Continue with the rest of the CLI runtime logic, using config instead of parsed_args
    run_cli_with_session(session, script_content, &config).await
}

fn spawn_loading_reporter(
    reporter: Arc<Mutex<crate::cli::loading_reporter::CliLoadingReporter>>,
) -> Option<tokio::task::JoinHandle<()>> {
    let enabled = reporter
        .lock()
        .map(|reporter| reporter.is_enabled())
        .unwrap_or(false);
    if !enabled {
        return None;
    }

    Some(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(120));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            ticker.tick().await;
            if let Ok(mut reporter) = reporter.lock() {
                reporter.render_tick();
            } else {
                break;
            }
        }
    }))
}

/// Run CLI session with existing GhostSession and configuration
async fn run_cli_with_session(
    mut session: GhostSession,
    script_content: String,
    config: &ResolvedConfig,
) -> Result<()> {
    let show_cli_status = should_print_cli_status(config);
    let stderr_colors = crate::cli::color::CliColors::for_stderr(config.script_color_mode);

    // Step 3: Display session information
    info!("Debug session created");
    info!("Save LLVM IR files: {}", config.should_save_llvm_ir);
    info!("Save eBPF bytecode files: {}", config.should_save_ebpf);
    info!("Save AST files: {}", config.should_save_ast);

    if let Some(ref binary) = session.target_binary {
        info!("Target binary: {}", binary);
        if !session.target_args.is_empty() {
            info!("Binary arguments: {:?}", session.target_args);
        }
    }
    if let Some(pid_views) = session.pid_views() {
        info!("PID views: {}", pid_views.compact_display());
    } else if let Some(proc_pid) = session.proc_pid() {
        info!("Target PID: {}", proc_pid);
    }
    info!(
        "Runtime environment: {}",
        config.runtime.runtime_env.compact_display()
    );
    if let Some(spec) = config.runtime.pid_filter_spec {
        info!("PID filter strategy: {:?}", spec);
    }

    // Step 4: Validate binary analysis
    if config.runtime.proc_pid.is_some() || config.binary_path.is_some() {
        match session.get_module_stats() {
            Some(stats) => {
                info!("✓ Process analysis successful");
                info!("  Total modules: {}", stats.total_modules);
                info!("  Executable modules: {}", stats.executable_modules);
                info!("  Library modules: {}", stats.library_modules);
                info!("  Total symbols: {}", stats.total_symbols);
                info!(
                    "  Modules with debug info: {}",
                    stats.modules_with_debug_info
                );

                // For source line tracing, we need debug info
                if stats.modules_with_debug_info == 0 {
                    warn!("Warning: No debug information available in any module. Source line tracing (trace file.c:line) will not work.");
                    warn!("To enable source line tracing, compile your target with debug symbols (-g flag).");
                } else {
                    info!("✓ Debug information available for source line tracing");
                }
            }
            None => {
                let host_hint = config
                    .runtime
                    .host_pid
                    .map(|pid| format!(" (host PID for eBPF filter: {pid})"))
                    .unwrap_or_default();
                let requested_pid = config.input_pid.or(config.runtime.proc_pid).unwrap_or(0);
                return Err(anyhow::anyhow!(
                    "Process analysis failed! Cannot proceed without process information. \
                    Possible solutions: 1. Check that PID {requested_pid} exists: ps -p {requested_pid}, \
                    2. Check process permissions, 3. Run with sudo if needed for /proc access{host_hint}"
                ));
            }
        }
    } else {
        info!("No target binary or PID specified - running in standalone mode");
    }

    // Step 5: Show available functions for user reference
    if let Some(_stats) = session.get_module_stats() {
        let functions = session.list_functions();
        if !functions.is_empty() {
            info!("Available functions (showing first 10):");
            for func in functions.iter().take(10) {
                info!("  {}", func);
            }
            if functions.len() > 10 {
                info!("  ... and {} more", functions.len() - 10);
            }
        }
    }

    // Step 6: Build compile options from merged config
    let binary_path_hint = crate::util::derive_binary_path_hint(&session);

    let mut compile_options = config.get_compile_options(
        config.should_save_llvm_ir,
        config.should_save_ebpf,
        config.should_save_ast,
        binary_path_hint,
    );
    if config.dry_run {
        compile_options.save_llvm_ir = false;
        compile_options.save_ebpf = false;
        compile_options.save_ast = false;
    }

    // Step 7: Compile the script and either report the plan or attach uprobes
    if show_cli_status {
        eprintln!(
            "{}",
            stderr_colors.yellow(stderr_colors.bold(if config.dry_run {
                "Compiling script for dry run..."
            } else {
                "Compiling script..."
            }))
        );
    }

    if config.dry_run {
        let compilation_result = match crate::script::compile_script_for_cli(
            &script_content,
            &mut session,
            &compile_options,
        ) {
            Ok(result) => result,
            Err(e) => {
                error!("Failed to compile dry-run script: {:#}", e);
                return Err(e);
            }
        };

        if show_cli_status {
            eprintln!(
                "{}",
                stderr_colors.green("Dry run complete; no uprobes attached.")
            );
        }
        crate::cli::dry_run::print_dry_run_report(
            &compilation_result,
            session.process_analyzer.as_ref(),
            &compile_options.runtime_capabilities,
            crate::cli::dry_run::DryRunReportOptions {
                details: config.dry_run_details,
            },
        );
        return Ok(());
    }

    if let Err(e) = crate::script::compile_and_load_script_for_cli(
        &script_content,
        &mut session,
        &compile_options,
    )
    .await
    {
        error!("Failed to compile and load script: {:#}", e);
        info!("GhostScope encountered an error during script compilation. Exiting gracefully.");
        return Err(e);
    }

    monitor_cli_session(session, config).await
}

/// Share output, loss reporting, cancellation and teardown across compiled and prepared traces.
pub(crate) async fn monitor_cli_session(
    mut session: GhostSession,
    config: &ResolvedConfig,
) -> Result<()> {
    let show_cli_status = should_print_cli_status(config);
    let stderr_colors = crate::cli::color::CliColors::for_stderr(config.script_color_mode);

    // Step 8: Start event monitoring loop using trace_manager
    info!(
        "Starting event monitoring for {} active traces",
        session.trace_manager.active_trace_count()
    );
    crate::util::emit_ready_marker(
        config.emit_ready_marker.as_deref(),
        config.script_output_mode == crate::config::ScriptOutputMode::Jsonl,
    )
    .map_err(|e| anyhow::anyhow!("failed to emit ready marker: {e}"))?;
    if show_cli_status {
        eprintln!(
            "{} {}",
            stderr_colors.green("Attached"),
            stderr_colors.bold(format!(
                "{} trace(s). Waiting for events...",
                session.trace_manager.active_trace_count()
            ))
        );
    }
    let mut output_renderer = crate::cli::script_output::ScriptOutputRenderer::new(
        crate::cli::script_output::ScriptOutputOptions {
            mode: config.script_output_mode,
            timestamp: config.script_timestamp_format,
            color_enabled: should_use_script_stdout_color(config),
        },
    );
    let mut output_writer = super::script_output_writer::ScriptOutputWriter::stdout()?;
    let mut diagnostic_writer = super::script_output_writer::ScriptOutputWriter::stderr()?;
    let mut diagnostics = String::new();
    let mut backtrace_renderer = crate::trace::backtrace::BacktraceRenderer::with_prepared_symbols(
        std::mem::take(&mut session.prepared_backtrace_symbols),
    );
    // Trace metadata is fixed after attachment; avoid cloning scripts and static
    // value diagnostics on every event in a high-volume JSONL stream.
    let output_traces: std::collections::HashMap<_, _> =
        if config.script_output_mode == crate::config::ScriptOutputMode::Jsonl {
            session
                .trace_manager
                .get_all_trace_ids()
                .into_iter()
                .filter_map(|id| {
                    session
                        .trace_manager
                        .get_trace_snapshot(id)
                        .map(|trace| (u64::from(id), trace))
                })
                .collect()
        } else {
            Default::default()
        };
    let mut output_rate_limiter = ScriptOutputRateLimiter::new(config.script_output_events_per_sec);
    let mut ebpf_loss_report_ticker = tokio::time::interval(Duration::from_secs(1));
    ebpf_loss_report_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let shutdown_signal = wait_for_shutdown_signal();
    tokio::pin!(shutdown_signal);
    let mut output_interrupted = false;
    'monitor: loop {
        tokio::select! {
            biased;

            signal = &mut shutdown_signal => {
                report_shutdown_signal(signal);
                break;
            }

            result = output_writer.completed() => {
                return handle_script_output_completion(result);
            }

            result = diagnostic_writer.completed() => {
                return handle_script_output_completion(result);
            }

            _ = ebpf_loss_report_ticker.tick() => {
                diagnostics.push_str(&report_ebpf_output_loss_reports(&mut session.trace_manager).await);
                diagnostics.extend(report_cli_backtrace_runtime_refresh(
                    &mut session,
                    &mut backtrace_renderer,
                    show_cli_status,
                )
                .await);
            }

            result = session.trace_manager.wait_for_all_events_async() => {
                match result {
                    Ok(events) => {
                        let runtime_refresh_request =
                            BacktraceRuntimeModuleRequest::from_events(&events);
                        let process_snapshot = session.process_manager_snapshot();

                        let mut output = Vec::new();
                        let mut suppressed_output = false;
                        for event in events {
                            match decide_script_output_rate(
                                &event,
                                &mut output_rate_limiter,
                                Instant::now(),
                            ) {
                                ScriptOutputRateDecision::Silent => {}
                                ScriptOutputRateDecision::Render
                                    if config.script_output_mode == crate::config::ScriptOutputMode::Plain =>
                                {
                                    backtrace_renderer.write_plain_event(
                                        &event,
                                        session.process_analyzer.as_ref(),
                                        &process_snapshot,
                                        session.proc_pid(),
                                        &mut output,
                                    );
                                }
                                ScriptOutputRateDecision::Render => {
                                    let display_event = backtrace_renderer.render_event_for_tui(
                                        &event,
                                        session.process_analyzer.as_ref(),
                                        &process_snapshot,
                                        session.proc_pid(),
                                    );
                                    output_renderer.write_display_event(
                                        &display_event,
                                        output_traces.get(&event.trace_id),
                                        &mut output,
                                    )?;
                                }
                                ScriptOutputRateDecision::Suppress => {
                                    suppressed_output = true;
                                }
                            }

                            trace!("Raw trace event: {:?}", event);
                        }
                        diagnostics.extend(output_rate_limiter.take_report(Instant::now()));
                        if !output.is_empty() {
                            // This branch has already won the outer select. Keep signals
                            // observable while waiting for the bounded output queue too.
                            tokio::select! {
                                biased;
                                signal = &mut shutdown_signal => {
                                    report_shutdown_signal(signal);
                                    output_interrupted = true;
                                    break 'monitor;
                                }
                                result = output_writer.write(&output) => {
                                    if result.is_err() {
                                        return handle_script_output_completion(result);
                                    }
                                }
                            }
                        }
                        match session
                            .schedule_backtrace_runtime_module_refresh(runtime_refresh_request)
                        {
                            Ok(schedule) => {
                                diagnostics.extend(report_cli_backtrace_runtime_schedule(schedule, show_cli_status));
                            }
                            Err(error) => diagnostics.push_str(&report_cli_backtrace_runtime_error(
                                "failed to schedule backtrace runtime module resolution",
                                &error,
                            )),
                        }
                        // Finish background resolution only after this whole batch has
                        // been rendered and queued. Runtime CFI work must never hold
                        // unrelated events behind a backtrace event.
                        diagnostics.extend(report_cli_backtrace_runtime_refresh(
                            &mut session,
                            &mut backtrace_renderer,
                            show_cli_status,
                        )
                        .await);
                        if suppressed_output {
                            tokio::time::sleep(SCRIPT_OUTPUT_BACKPRESSURE_SLEEP).await;
                        } else {
                            tokio::task::yield_now().await;
                        }
                    }
                    Err(e) => {
                        error!("Fatal error receiving trace events: {}", e);
                        return Err(e);
                    }
                }
            }


        }

        if !diagnostics.is_empty() {
            // Diagnostic backpressure must remain cancellable too, including
            // when stderr shares a blocked stdout pipe through 2>&1.
            tokio::select! {
                biased;
                signal = &mut shutdown_signal => {
                    report_shutdown_signal(signal);
                    break;
                }
                result = output_writer.completed() => {
                    return handle_script_output_completion(result);
                }
                result = diagnostic_writer.write(diagnostics.as_bytes()) => {
                    if result.is_err() {
                        return handle_script_output_completion(result);
                    }
                }
            }
            diagnostics.clear();
        }
    }

    // Release the session before waiting on the consumer. Closing the actor
    // handles starts probe teardown independently of the output worker.
    drop(session);
    let output_abandoned =
        match tokio::time::timeout(SCRIPT_OUTPUT_DRAIN_TIMEOUT, output_writer.finish()).await {
            Ok(result) => {
                handle_script_output_completion(result)?;
                // Even if accepted chunks drained, an interrupted send discarded
                // the rest of the rendered batch before it reached the queue.
                output_interrupted
            }
            Err(_) => true,
        };
    let finish_diagnostics = async move {
        if output_abandoned {
            diagnostic_writer
                .write(b"ghostscope: shutdown is discarding pending script output\n")
                .await?;
        }
        diagnostic_writer.finish().await
    };
    // Drain healthy stderr consumers, but do not let pending warnings delay
    // teardown indefinitely. Dropping the writer cancels queued diagnostics.
    let _ = tokio::time::timeout(SCRIPT_OUTPUT_DRAIN_TIMEOUT, finish_diagnostics).await;
    Ok(())
}

fn report_shutdown_signal(signal: io::Result<&str>) {
    match signal {
        Ok(signal_name) => info!("Received {signal_name}, shutting down..."),
        Err(err) => warn!("Failed to listen for shutdown signal: {err}"),
    }
}

fn handle_script_output_completion(result: io::Result<()>) -> Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(anyhow::anyhow!("Failed to write script output: {error}")),
    }
}

fn report_cli_backtrace_runtime_schedule(
    schedule: BacktraceRuntimeRefreshSchedule,
    show_cli_status: bool,
) -> Option<String> {
    match schedule {
        BacktraceRuntimeRefreshSchedule::Started { timeout } if show_cli_status => Some(format!(
            "ghostscope: resolving a backtrace module in the background ({} ms timeout); events continue with available symbols or raw addresses\n",
            timeout.as_millis()
        )),
        _ => None,
    }
}

async fn report_cli_backtrace_runtime_refresh(
    session: &mut GhostSession,
    renderer: &mut crate::trace::backtrace::BacktraceRenderer,
    show_cli_status: bool,
) -> Option<String> {
    let outcome = match session.poll_backtrace_runtime_module_refresh().await {
        Ok(Some(outcome)) => outcome,
        Ok(None) => return None,
        Err(error) => {
            return Some(report_cli_backtrace_runtime_error(
                "failed to finish backtrace runtime module resolution",
                &error,
            ));
        }
    };

    match outcome {
        BacktraceRuntimeRefreshOutcome::Loaded {
            modules,
            unwind_rows,
            next_started,
        } => {
            *renderer = crate::trace::backtrace::BacktraceRenderer::default();
            let next = if next_started {
                "; resolving the next requested module"
            } else {
                ""
            };
            if modules > 0 && unwind_rows == 0 {
                let message = format!(
                    "resolved a backtrace runtime module but found no usable unwind rows{next}; continuing with raw addresses"
                );
                warn!("{message}");
                Some(format!("ghostscope: warning: {message}\n"))
            } else if modules == 0 && show_cli_status {
                Some(format!(
                    "ghostscope: refreshed backtrace module mappings{next}; tracing remained active\n"
                ))
            } else if show_cli_status {
                Some(format!(
                    "ghostscope: resolved {modules} backtrace runtime module(s) with {unwind_rows} compact unwind row(s){next}; tracing remained active\n"
                ))
            } else {
                None
            }
        }
        BacktraceRuntimeRefreshOutcome::ModuleNotFound { next_started } => {
            *renderer = crate::trace::backtrace::BacktraceRenderer::default();
            let next = if next_started {
                "; trying the next requested module"
            } else {
                ""
            };
            let message = format!(
                "could not match a requested backtrace module to the refreshed process maps{next}; continuing with raw addresses"
            );
            warn!("{message}");
            Some(format!("ghostscope: warning: {message}\n"))
        }
        BacktraceRuntimeRefreshOutcome::Failed {
            error,
            next_started,
        } => {
            *renderer = crate::trace::backtrace::BacktraceRenderer::default();
            let next = if next_started {
                "; trying the next requested module"
            } else {
                ""
            };
            let message = format!(
                "failed to resolve a backtrace runtime module: {error}{next}; continuing with raw addresses"
            );
            warn!("{message}");
            Some(format!("ghostscope: warning: {message}\n"))
        }
        BacktraceRuntimeRefreshOutcome::TimedOut { timeout } => {
            *renderer = crate::trace::backtrace::BacktraceRenderer::default();
            let message = format!(
                "backtrace runtime module resolution exceeded {} ms; automatic runtime module loading is disabled for this session and tracing continues with raw addresses",
                timeout.as_millis()
            );
            warn!("{message}");
            Some(format!("ghostscope: warning: {message}\n"))
        }
        BacktraceRuntimeRefreshOutcome::LimitReached { limit } => {
            *renderer = crate::trace::backtrace::BacktraceRenderer::default();
            let message = format!(
                "backtrace runtime module limit ({limit}) reached; continuing with available symbols or raw addresses"
            );
            warn!("{message}");
            Some(format!("ghostscope: warning: {message}\n"))
        }
    }
}

fn report_cli_backtrace_runtime_error(context: &str, error: &anyhow::Error) -> String {
    let message = format!("{context}: {error:#}; continuing with raw addresses");
    warn!("{message}");
    format!("ghostscope: warning: {message}\n")
}

async fn report_ebpf_output_loss_reports(trace_manager: &mut crate::trace::TraceManager) -> String {
    let mut output = String::new();
    let reports = trace_manager.collect_event_loss_reports().await;
    for report in reports.kernel {
        let message = format!(
            "eBPF output helper failed: trace #{} ({}) lost {} events in kernel before userspace delivery (total {})",
            report.trace_id,
            report.target_display,
            report.lost_since_last,
            report.lost_total
        );
        warn!("{message}");
        let _ = writeln!(output, "ghostscope: {message}");
    }
    for report in reports.delivery {
        let message = format!(
            "trace reader queue dropped {} parsed events for trace #{} ({}) while continuing to drain the kernel buffer (total {})",
            report.dropped_since_last,
            report.trace_id,
            report.target_display,
            report.dropped_total
        );
        warn!("{message}");
        let _ = writeln!(output, "ghostscope: {message}");
    }
    output
}

fn should_print_cli_status(config: &ResolvedConfig) -> bool {
    should_print_cli_status_with_terminal(config, io::stderr().is_terminal())
}

fn should_print_cli_status_with_terminal(
    config: &ResolvedConfig,
    stderr_is_terminal: bool,
) -> bool {
    config.script_status
        && !is_console_stderr_logging_active(config.enable_logging, config.enable_console_logging)
        && stderr_is_terminal
}

fn is_console_stderr_logging_active(enable_logging: bool, enable_console_logging: bool) -> bool {
    enable_logging && enable_console_logging
}

fn format_startup_target_summary(config: &ResolvedConfig) -> String {
    let mut parts = Vec::new();

    match (config.runtime.proc_pid, config.runtime.host_pid) {
        (Some(proc_pid), Some(host_pid)) if proc_pid != host_pid => {
            parts.push(format!("pid={proc_pid} host_pid={host_pid}"));
        }
        (Some(proc_pid), _) => parts.push(format!("pid={proc_pid}")),
        (None, Some(host_pid)) => parts.push(format!("host_pid={host_pid}")),
        (None, None) => {}
    }

    if let Some(target_path) = config.target_path.as_deref() {
        parts.push(format!("target={target_path}"));
    } else if let Some(binary_path) = config.binary_path.as_deref() {
        parts.push(format!("binary={binary_path}"));
    }

    if let Some(debug_file) = config.debug_file.as_ref() {
        parts.push(format!("debug_file={}", debug_file.display()));
    }

    parts.join(" ")
}

fn should_use_script_stdout_color(config: &ResolvedConfig) -> bool {
    crate::cli::color::CliColors::for_stdout(config.script_color_mode).enabled()
}

/// Get script content from merged configuration or provide default
fn get_script_content_from_config(config: &ResolvedConfig) -> Result<String> {
    match (&config.script, &config.script_file) {
        (Some(script), _) => {
            info!("Using inline script from command line");
            Ok(script.clone())
        }
        (None, Some(script_file)) => {
            info!("Loading script from file: {}", script_file.display());
            std::fs::read_to_string(script_file).map_err(|e| {
                anyhow::anyhow!(
                    "Failed to read script file '{}': {}",
                    script_file.display(),
                    e
                )
            })
        }
        (None, None) => {
            warn!("No script provided, using default trace example");
            Ok(r#"
                trace main {
                    print "Entering main function";
                    print $arg0;
                    print $arg1;
                }
            "#
            .to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        decide_script_output_rate, format_startup_target_summary, is_console_stderr_logging_active,
        should_print_cli_status_with_terminal, ScriptOutputRateDecision, ScriptOutputRateLimiter,
    };
    use crate::config::{
        runtime::RuntimeContext,
        settings::{EbpfConfig, LogLevel},
        CliColorMode, LayoutMode, ResolvedConfig, ScriptOutputMode, ScriptTimestampFormat,
        UserConfig,
    };
    use ghostscope_protocol::{ParsedInstruction, ParsedTraceEvent};
    use std::path::PathBuf;
    use std::time::Instant;

    #[test]
    fn console_stderr_logging_requires_logging_to_be_enabled() {
        assert!(!is_console_stderr_logging_active(false, false));
        assert!(!is_console_stderr_logging_active(false, true));
        assert!(!is_console_stderr_logging_active(true, false));
        assert!(is_console_stderr_logging_active(true, true));
    }

    #[test]
    fn script_output_modes_focus_on_stdout_rendering() {
        assert_eq!(ScriptOutputMode::Plain, ScriptOutputMode::Plain);
        assert_eq!(ScriptOutputMode::Pretty, ScriptOutputMode::Pretty);
    }

    fn event_with_instructions(instructions: Vec<ParsedInstruction>) -> ParsedTraceEvent {
        ParsedTraceEvent {
            generation: 0,
            trace_id: 1,
            timestamp: 0,
            pid: 1,
            tid: 1,
            instructions,
        }
    }

    #[test]
    fn silent_events_do_not_consume_script_output_quota() {
        let mut limiter = ScriptOutputRateLimiter::new(1);
        let now = Instant::now();
        let silent_event = event_with_instructions(vec![ParsedInstruction::EndInstruction {
            total_instructions: 0,
            execution_status: 0,
        }]);
        let printed_event = event_with_instructions(vec![ParsedInstruction::PrintString {
            content: "visible".to_string(),
        }]);

        for _ in 0..10 {
            assert_eq!(
                decide_script_output_rate(&silent_event, &mut limiter, now),
                ScriptOutputRateDecision::Silent
            );
        }

        assert_eq!(
            decide_script_output_rate(&printed_event, &mut limiter, now),
            ScriptOutputRateDecision::Render
        );
        assert_eq!(
            decide_script_output_rate(&printed_event, &mut limiter, now),
            ScriptOutputRateDecision::Suppress
        );
    }

    fn sample_config(script_output_mode: ScriptOutputMode, script_status: bool) -> ResolvedConfig {
        ResolvedConfig {
            user: UserConfig {
                binary_path: None,
                target_path: None,
                binary_args: Vec::new(),
                input_pid: None,
                log_file: PathBuf::from("ghostscope.log"),
                emit_ready_marker: None,
                enable_logging: false,
                enable_console_logging: false,
                log_level: LogLevel::Warn,
                debug_file: None,
                script: Some("trace main { print 1; }".to_string()),
                script_file: None,
                script_output_mode,
                script_status,
                script_timestamp_format: ScriptTimestampFormat::Local,
                script_color_mode: CliColorMode::Auto,
                script_output_events_per_sec: 10_000,
                tui_mode: false,
                dry_run: false,
                dry_run_details: false,
                prepare: false,
                should_save_llvm_ir: false,
                should_save_ebpf: false,
                should_save_ast: false,
                layout_mode: LayoutMode::Horizontal,
                default_focus: crate::config::PanelType::InteractiveCommand,
                panel_ratios: [4, 3, 3],
                show_source_panel: true,
                two_panel_ratios: [1, 1],
                history_enabled: true,
                history_max_entries: 100,
                ebpf_max_messages: 1000,
                dwarf_search_paths: Vec::new(),
                dwarf_allow_loose_debug_match: false,
                dwarf_backtrace_runtime_modules: true,
                dwarf_backtrace_runtime_modules_max: 32,
                dwarf_backtrace_runtime_module_timeout_ms: 5_000,
                dwarf_debuginfod: Default::default(),
                value_adapter_config: Default::default(),
                dwarf_analysis_cache_dir: None,
                dwarf_analysis_cache_max_size_mb: 1024,
                ebpf_config: EbpfConfig::default(),
                source: Default::default(),
                config_file_path: None,
            },
            runtime: RuntimeContext::default(),
            kernel_capabilities: ghostscope_loader::KernelCapabilities {
                supports_uprobe_multi: false,
                supports_ringbuf: true,
                supports_perf_event_array: true,
                supports_ns_current_pid_tgid_helper: false,
                supports_sleepable_uprobe: false,
                supports_sleepable_tail_calls: false,
            },
        }
    }

    #[test]
    fn compile_options_include_value_adapter_limits() {
        let mut config = sample_config(ScriptOutputMode::Plain, false);
        config.user.value_adapter_config.max_nesting_depth = 7;
        config.user.value_adapter_config.max_sequence_elements = 3;

        let options = config.get_compile_options(false, false, false, None);
        assert_eq!(options.value_adapter_max_nesting_depth, 7);
        assert_eq!(options.value_adapter_max_sequence_elements, 3);
    }

    #[test]
    fn status_flag_controls_cli_status_on_tty() {
        assert!(should_print_cli_status_with_terminal(
            &sample_config(ScriptOutputMode::Plain, true),
            true,
        ));
        assert!(!should_print_cli_status_with_terminal(
            &sample_config(ScriptOutputMode::Plain, false),
            true,
        ));
        assert!(should_print_cli_status_with_terminal(
            &sample_config(ScriptOutputMode::Pretty, true),
            true,
        ));
    }

    #[test]
    fn startup_target_summary_includes_pid_target_and_debug_file() {
        let mut config = sample_config(ScriptOutputMode::Plain, true);
        config.runtime.proc_pid = Some(42);
        config.runtime.host_pid = Some(4242);
        config.user.target_path = Some("/tmp/app".to_string());
        config.user.debug_file = Some(PathBuf::from("/tmp/app.debug"));

        let summary = format_startup_target_summary(&config);

        assert!(summary.contains("pid=42 host_pid=4242"));
        assert!(summary.contains("target=/tmp/app"));
        assert!(summary.contains("debug_file=/tmp/app.debug"));
    }
}
