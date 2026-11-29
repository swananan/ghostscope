use crate::config::{settings::DebuginfodMode, ResolvedConfig, ResolvedDebuginfodConfig};
use crate::core::GhostSession;
use anyhow::Result;
use ghostscope_dwarf::{AnalysisCacheStatus, ModuleLoadingEvent};
use ghostscope_ui::{
    events::{
        AnalysisCacheStatus as UIAnalysisCacheStatus, ModuleLoadingStats as UIModuleLoadingStats,
    },
    RuntimeStatus,
};
use tracing::info;

/// Convert ModuleLoadingEvent to RuntimeStatus
fn convert_loading_event_to_runtime_status(event: ModuleLoadingEvent) -> RuntimeStatus {
    match event {
        ModuleLoadingEvent::Discovered {
            module_path,
            current: _,
            total,
        } => RuntimeStatus::DwarfModuleDiscovered {
            module_path,
            total_modules: total,
        },
        ModuleLoadingEvent::LoadingStarted {
            module_path,
            current,
            total,
        } => RuntimeStatus::DwarfModuleLoadingStarted {
            module_path,
            current,
            total,
        },
        ModuleLoadingEvent::LoadingCompleted {
            module_path,
            stats,
            current,
            total,
        } => {
            let ui_stats = UIModuleLoadingStats {
                functions: stats.functions,
                variables: stats.variables,
                types: stats.types,
                debug_source: stats.debug_info_source.kind_label().to_string(),
                debug_source_path: stats.debug_info_source.display_path().map(str::to_string),
                dwarf_index: stats.dwarf_index_status.display_label(),
                dwarf_index_warning: stats
                    .dwarf_index_status
                    .rejection_reason()
                    .map(str::to_string),
                load_time_ms: stats.load_time_ms,
                analysis_cache_status: match stats.analysis_cache_status {
                    AnalysisCacheStatus::Disabled => UIAnalysisCacheStatus::Disabled,
                    AnalysisCacheStatus::Hit => UIAnalysisCacheStatus::Hit,
                    AnalysisCacheStatus::Miss => UIAnalysisCacheStatus::Miss,
                    AnalysisCacheStatus::Rejected { reason } => {
                        UIAnalysisCacheStatus::Rejected { reason }
                    }
                },
            };
            RuntimeStatus::DwarfModuleLoadingCompleted {
                module_path,
                stats: ui_stats,
                current,
                total,
            }
        }
        ModuleLoadingEvent::LoadingFailed {
            module_path,
            error,
            current,
            total,
        } => RuntimeStatus::DwarfModuleLoadingFailed {
            module_path,
            error,
            current,
            total,
        },
    }
}

/// Initialize DWARF processing in background
pub async fn initialize_dwarf_processing(
    config: &ResolvedConfig,
    status_sender: tokio::sync::mpsc::UnboundedSender<RuntimeStatus>,
) -> Result<GhostSession> {
    initialize_dwarf_processing_with_progress(config, status_sender).await
}

/// Initialize DWARF processing in background with detailed progress reporting
pub async fn initialize_dwarf_processing_with_progress(
    config: &ResolvedConfig,
    status_sender: tokio::sync::mpsc::UnboundedSender<RuntimeStatus>,
) -> Result<GhostSession> {
    let mut config = config.clone();
    confirm_debuginfod(&mut config.user.dwarf_debuginfod, &status_sender).await?;
    // Send status update: starting DWARF loading
    let _ = status_sender.send(RuntimeStatus::DwarfLoadingStarted);

    // Create progress callback that converts ModuleLoadingEvent to RuntimeStatus
    let progress_callback = {
        let sender = status_sender.clone();
        move |event: ModuleLoadingEvent| {
            let runtime_status = convert_loading_event_to_runtime_status(event);
            let _ = sender.send(runtime_status);
        }
    };

    // Create debug session for DWARF processing with parallel loading and progress
    // Use config to ensure search_paths are available during DWARF loading
    match GhostSession::new_with_config_and_progress(&config, progress_callback).await {
        Ok(session) => {
            // Validate that we have process analysis information
            match session.get_module_stats() {
                Some(stats) => {
                    info!("✓ Process analysis successful in TUI mode");
                    info!("  Total modules: {}", stats.total_modules);
                    info!("  Executable modules: {}", stats.executable_modules);
                    info!("  Library modules: {}", stats.library_modules);
                    info!("  Total symbols: {}", stats.total_symbols);
                    info!(
                        "  Modules with debug info: {}",
                        stats.modules_with_debug_info
                    );

                    // Count available symbols for status update
                    let functions = session.list_functions();
                    let symbols_count = functions.len();

                    // Send success status. Symbol-only modules can still support
                    // function-level tracing; only fail when there is neither
                    // DWARF nor symbol metadata to trace.
                    if stats.modules_with_debug_info == 0 && stats.total_symbols == 0 {
                        let _ = status_sender.send(RuntimeStatus::DwarfLoadingFailed(
                            "No debug information or symbols available. Compile with -g for full functionality"
                                .to_string(),
                        ));
                    } else {
                        let _ = status_sender
                            .send(RuntimeStatus::DwarfLoadingCompleted { symbols_count });
                    }

                    // Return the session for use by runtime coordinator
                    Ok(session)
                }
                None => {
                    let pid_hint = match (config.runtime.proc_pid, config.runtime.host_pid) {
                        (Some(proc_pid), Some(host_pid)) if proc_pid != host_pid => {
                            format!(" (host PID for eBPF filter: {host_pid})")
                        }
                        _ => String::new(),
                    };
                    let error_msg = format!(
                        "Binary analysis failed! Cannot load DWARF information for PID {}{} or binary path {:?}",
                        config.runtime.proc_pid.unwrap_or(0),
                        pid_hint,
                        config.binary_path
                    );
                    let _ =
                        status_sender.send(RuntimeStatus::DwarfLoadingFailed(error_msg.clone()));
                    Err(anyhow::anyhow!(error_msg))
                }
            }
        }
        Err(e) => {
            let error_msg = format!("Failed to create debug session: {e}");
            let _ = status_sender.send(RuntimeStatus::DwarfLoadingFailed(error_msg.clone()));
            Err(anyhow::anyhow!(error_msg))
        }
    }
}

/// Decide once per TUI session, before any client or DWARF loader can download.
async fn confirm_debuginfod(
    config: &mut ResolvedDebuginfodConfig,
    sender: &tokio::sync::mpsc::UnboundedSender<RuntimeStatus>,
) -> Result<()> {
    if config.mode != DebuginfodMode::Ask || config.urls.is_empty() {
        return Ok(());
    }
    let (decision, mut receiver) = tokio::sync::watch::channel(None);
    sender.send(RuntimeStatus::DebuginfodConsentRequested(
        ghostscope_ui::events::DebuginfodConsent {
            urls: config.urls.clone(),
            decision,
        },
    ))?;
    let allowed = receiver
        .wait_for(|decision| decision.is_some())
        .await
        .map_err(|_| anyhow::anyhow!("TUI closed before debuginfod confirmation"))?
        .unwrap_or(false);
    config.mode = if allowed {
        DebuginfodMode::On
    } else {
        DebuginfodMode::Off
    };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn debuginfod_waits_for_consent_and_handles_denial_and_closed_ui() {
        for decision in [Some(true), Some(false), None] {
            let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
            let task = tokio::spawn(async move {
                let mut config = ResolvedDebuginfodConfig {
                    mode: DebuginfodMode::Ask,
                    urls: vec!["https://example.test".into()],
                    ..Default::default()
                };
                let result = confirm_debuginfod(&mut config, &sender).await;
                (result, config.is_effectively_enabled())
            });
            let RuntimeStatus::DebuginfodConsentRequested(prompt) = receiver.recv().await.unwrap()
            else {
                panic!("missing consent prompt");
            };
            assert!(!task.is_finished());
            if let Some(value) = decision {
                prompt.decision.send(Some(value)).unwrap();
            }
            drop(prompt);
            let (result, enabled) = task.await.unwrap();
            assert_eq!(result.is_ok(), decision.is_some());
            assert_eq!(enabled, decision == Some(true));
        }
    }
}
