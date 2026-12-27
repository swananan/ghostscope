use crate::core::GhostSession;
use crate::trace::manager::TraceBatchResult;
use ghostscope_ui::{RuntimeChannels, RuntimeStatus};
use tracing::{error, info};

/// Handle DisableTrace command
pub async fn handle_disable_trace(
    session: &mut Option<GhostSession>,
    runtime_channels: &mut RuntimeChannels,
    trace_id: u32,
) {
    if let Some(ref mut session) = session {
        match session.trace_manager.disable_trace(trace_id).await {
            Ok(_) => {
                info!("✓ Disabled trace {}", trace_id);
                let _ = runtime_channels
                    .status_sender
                    .send(RuntimeStatus::TraceDisabled { trace_id });
            }
            Err(e) => {
                error!("❌ Failed to disable trace {}: {}", trace_id, e);
                let _ = runtime_channels
                    .status_sender
                    .send(RuntimeStatus::TraceDisableFailed {
                        trace_id,
                        error: e.to_string(),
                    });
            }
        }
    } else {
        let _ = runtime_channels
            .status_sender
            .send(RuntimeStatus::TraceDisableFailed {
                trace_id,
                error: "No debug session available".to_string(),
            });
    }
}

/// Handle EnableTrace command
pub async fn handle_enable_trace(
    session: &mut Option<GhostSession>,
    runtime_channels: &mut RuntimeChannels,
    trace_id: u32,
) {
    if let Some(ref mut session) = session {
        match session.trace_manager.enable_trace(trace_id).await {
            Ok(_) => {
                info!("✓ Enabled trace {}", trace_id);
                let _ = runtime_channels
                    .status_sender
                    .send(RuntimeStatus::TraceEnabled { trace_id });
            }
            Err(e) => {
                error!("❌ Failed to enable trace {}: {}", trace_id, e);
                let _ = runtime_channels
                    .status_sender
                    .send(RuntimeStatus::TraceEnableFailed {
                        trace_id,
                        error: e.to_string(),
                    });
            }
        }
    } else {
        let _ = runtime_channels
            .status_sender
            .send(RuntimeStatus::TraceEnableFailed {
                trace_id,
                error: "No debug session available".to_string(),
            });
    }
}

fn batch_summary(batch: TraceBatchResult) -> (usize, Option<String>) {
    // The TUI wraps this span on every redraw. TraceManager logs each full error.
    const MAX_FAILURES: usize = 3;
    const MAX_ERROR_CHARS: usize = 160;

    let count = batch.succeeded;
    if batch.failures.is_empty() {
        return (count, None);
    }

    let total = count + batch.failures.len();
    let omitted = batch.failures.len().saturating_sub(MAX_FAILURES);
    let mut errors = batch
        .failures
        .into_iter()
        .take(MAX_FAILURES)
        .map(|(id, error)| {
            let mut detail = format!("{error:#}");
            if let Some((end, _)) = detail.char_indices().nth(MAX_ERROR_CHARS) {
                detail.truncate(end);
                detail.push('…');
            }
            format!("trace {id}: {detail}")
        })
        .collect::<Vec<_>>()
        .join(", ");
    if omitted > 0 {
        errors.push_str(&format!(" (+{omitted} more)"));
    }
    (
        count,
        Some(format!("{count} of {total} succeeded. Errors for {errors}")),
    )
}

pub async fn handle_set_all_traces_enabled(
    session: &mut Option<GhostSession>,
    runtime_channels: &mut RuntimeChannels,
    enabled: bool,
) {
    let (count, error) = match session {
        Some(session) => batch_summary(session.trace_manager.set_all_traces_enabled(enabled).await),
        None => (0, Some("No debug session available".to_string())),
    };
    let status = if enabled {
        RuntimeStatus::AllTracesEnabled { count, error }
    } else {
        RuntimeStatus::AllTracesDisabled { count, error }
    };
    let _ = runtime_channels.status_sender.send(status);
}

/// Handle DeleteTrace command
pub async fn handle_delete_trace(
    session: &mut Option<GhostSession>,
    runtime_channels: &mut RuntimeChannels,
    trace_id: u32,
) {
    if let Some(ref mut session) = session {
        match session.trace_manager.delete_trace(trace_id).await {
            Ok(_) => {
                info!("✓ Deleted trace {}", trace_id);
                let _ = runtime_channels
                    .status_sender
                    .send(RuntimeStatus::TraceDeleted { trace_id });
            }
            Err(e) => {
                error!("❌ Failed to delete trace {}: {}", trace_id, e);
                let _ = runtime_channels
                    .status_sender
                    .send(RuntimeStatus::TraceDeleteFailed {
                        trace_id,
                        error: e.to_string(),
                    });
            }
        }
    } else {
        let _ = runtime_channels
            .status_sender
            .send(RuntimeStatus::TraceDeleteFailed {
                trace_id,
                error: "No debug session available".to_string(),
            });
    }
}

/// Handle DeleteAllTraces command
pub async fn handle_delete_all_traces(
    session: &mut Option<GhostSession>,
    runtime_channels: &mut RuntimeChannels,
) {
    if let Some(ref mut session) = session {
        match session.trace_manager.delete_all_traces().await {
            Ok(count) => {
                info!("✓ Deleted all traces (count: {})", count);
                let _ = runtime_channels
                    .status_sender
                    .send(RuntimeStatus::AllTracesDeleted { count, error: None });
            }
            Err(e) => {
                error!("❌ Failed to delete all traces: {}", e);
                let _ = runtime_channels
                    .status_sender
                    .send(RuntimeStatus::AllTracesDeleted {
                        count: 0,
                        error: Some(format!("Failed to delete all traces: {e}")),
                    });
            }
        }
    } else {
        let _ = runtime_channels
            .status_sender
            .send(RuntimeStatus::AllTracesDeleted {
                count: 0,
                error: Some("No debug session available".to_string()),
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_summary_distinguishes_empty_success_and_partial_failure() {
        assert_eq!(batch_summary(TraceBatchResult::default()), (0, None));
        let batch = TraceBatchResult {
            succeeded: 2,
            failures: Vec::new(),
        };
        assert_eq!(batch_summary(batch), (2, None));
        let (count, error) = batch_summary(TraceBatchResult {
            succeeded: 1,
            failures: vec![
                (7, anyhow::anyhow!("attach failed")),
                (9, anyhow::anyhow!("actor stopped")),
            ],
        });
        assert_eq!(count, 1);
        let error = error.unwrap();
        assert!(error.contains("1 of 3 succeeded"));
        assert!(error.contains("trace 7: attach failed"));
        assert!(error.contains("trace 9: actor stopped"));
    }

    #[test]
    fn batch_summary_bounds_both_failure_count_and_unicode_detail_length() {
        let (count, error) = batch_summary(TraceBatchResult {
            succeeded: 0,
            failures: (1..=100)
                .map(|id| (id, anyhow::anyhow!("{}", "错".repeat(1024))))
                .collect(),
        });
        assert_eq!(count, 0);
        let error = error.unwrap();
        assert!(error.contains("0 of 100 succeeded"));
        assert!(error.contains("trace 1: 错"));
        assert!(error.contains("trace 3: 错"));
        assert!(!error.contains("trace 4:"));
        assert!(error.contains("97 more"));
        assert_eq!(error.matches('…').count(), 3);
        assert!(error.chars().count() < 600);
    }
}
