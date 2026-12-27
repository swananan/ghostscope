use super::SourcePanelState;
use crate::events::{RuntimeStatus, TraceSourceLocation, TraceStatus};

impl SourcePanelState {
    fn record_trace(&mut self, id: u32, location: Option<&TraceSourceLocation>, active: bool) {
        self.trace_locations.remove(&id);
        self.trace_enabled.remove(&id);
        if let Some(location) = location.filter(|location| location.line_number > 0) {
            self.trace_locations
                .insert(id, (location.file_path.clone(), location.line_number));
            self.trace_enabled.insert(id, active);
            if self.file_path.as_ref() == Some(&location.file_path)
                && self.pending_trace_line == Some(location.line_number)
            {
                self.pending_trace_line = None;
            }
        }
    }

    pub(crate) fn apply_trace_status(&mut self, status: &RuntimeStatus) {
        match status {
            RuntimeStatus::TraceInfo {
                trace_id,
                source_location,
                status,
                ..
            } => {
                self.record_trace(
                    *trace_id,
                    source_location
                        .as_ref()
                        .filter(|_| !matches!(status, TraceStatus::Failed)),
                    matches!(status, TraceStatus::Active),
                );
            }
            RuntimeStatus::TraceInfoAll { traces, .. }
            | RuntimeStatus::TraceLocationsUpdated { traces } => {
                self.trace_locations.clear();
                self.trace_enabled.clear();
                for trace in traces {
                    self.record_trace(
                        trace.trace_id,
                        trace
                            .source_location
                            .as_ref()
                            .filter(|_| !matches!(trace.status, TraceStatus::Failed)),
                        matches!(trace.status, TraceStatus::Active),
                    );
                }
            }
            RuntimeStatus::TraceEnabled { trace_id } => {
                self.trace_enabled.insert(*trace_id, true);
            }
            RuntimeStatus::TraceDisabled { trace_id } => {
                self.trace_enabled.insert(*trace_id, false);
            }
            RuntimeStatus::AllTracesEnabled { error: None, .. } => self
                .trace_enabled
                .values_mut()
                .for_each(|active| *active = true),
            RuntimeStatus::AllTracesDisabled { error: None, .. } => self
                .trace_enabled
                .values_mut()
                .for_each(|active| *active = false),
            RuntimeStatus::TraceDeleted { trace_id } => {
                self.trace_locations.remove(trace_id);
                self.trace_enabled.remove(trace_id);
            }
            RuntimeStatus::AllTracesDeleted { error: None, .. } => {
                self.trace_locations.clear();
                self.trace_enabled.clear();
            }
            _ => return,
        }
        self.refresh_trace_markers();
    }

    /// Recompute from all probes: disabling one probe must not hide an active sibling.
    pub(crate) fn refresh_trace_markers(&mut self) {
        self.traced_lines.clear();
        self.disabled_lines.clear();
        for (id, (file, line)) in &self.trace_locations {
            if self.file_path.as_ref() != Some(file) {
                continue;
            }
            if self.trace_enabled.get(id).copied().unwrap_or(false) {
                self.traced_lines.insert(*line);
            } else {
                self.disabled_lines.insert(*line);
            }
        }
        self.disabled_lines
            .retain(|line| !self.traced_lines.contains(line));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_lines_keep_active_markers_and_follow_file_navigation() {
        let mut state = SourcePanelState::new();
        state.file_path = Some("/src/main.c".into());
        let location = TraceSourceLocation {
            file_path: "/src/main.c".into(),
            line_number: 12,
        };
        state.record_trace(1, Some(&location), true);
        state.record_trace(2, Some(&location), true);
        state.apply_trace_status(&RuntimeStatus::TraceDisabled { trace_id: 1 });
        assert!(state.traced_lines.contains(&12));
        assert!(!state.disabled_lines.contains(&12));
        state.apply_trace_status(&RuntimeStatus::TraceDeleted { trace_id: 2 });
        assert!(state.disabled_lines.contains(&12));
        assert!(state.traced_lines.is_empty());
        state.file_path = Some("/src/other.c".into());
        state.refresh_trace_markers();
        assert!(state.disabled_lines.is_empty());
        state.file_path = Some(location.file_path);
        state.refresh_trace_markers();
        assert!(state.disabled_lines.contains(&12));
        state.apply_trace_status(&RuntimeStatus::AllTracesDeleted {
            count: 1,
            error: None,
        });
        assert!(state.disabled_lines.is_empty());
    }

    #[test]
    fn snapshots_correct_markers_after_partially_successful_batch_operations() {
        let mut state = SourcePanelState::new();
        state.file_path = Some("/src/main.c".into());
        let trace = |trace_id, line_number, status| crate::events::TraceDetailInfo {
            trace_id,
            target_display: "run".into(),
            binary_path: "/app".into(),
            pc: 1,
            status,
            duration: "0s".into(),
            source_location: Some(TraceSourceLocation {
                file_path: "/src/main.c".into(),
                line_number,
            }),
        };
        state.apply_trace_status(&RuntimeStatus::TraceLocationsUpdated {
            traces: vec![
                trace(1, 11, TraceStatus::Active),
                trace(2, 12, TraceStatus::Active),
            ],
        });
        state.apply_trace_status(&RuntimeStatus::AllTracesDisabled {
            count: 1,
            error: Some("trace 2 failed".into()),
        });
        // Only the snapshot can identify which traces changed.
        assert_eq!(state.traced_lines.len(), 2);
        assert!(state.disabled_lines.is_empty());
        state.apply_trace_status(&RuntimeStatus::TraceLocationsUpdated {
            traces: vec![
                trace(1, 11, TraceStatus::Disabled),
                trace(2, 12, TraceStatus::Active),
            ],
        });
        assert!(state.traced_lines.contains(&12));
        assert!(state.disabled_lines.contains(&11));
        assert!(!state.traced_lines.contains(&11));
        assert!(!state.disabled_lines.contains(&12));
    }

    #[test]
    fn function_target_uses_explicit_location_without_parsing_its_name() {
        let mut state = SourcePanelState::new();
        state.file_path = Some("/mapped/source.rs".into());
        state.apply_trace_status(&RuntimeStatus::TraceInfo {
            trace_id: 3,
            target: "lib.so:ns::run".into(),
            status: TraceStatus::Active,
            pid: None,
            host_pid: None,
            binary: "lib.so".into(),
            script_preview: None,
            pc: 0x1234,
            value_diagnostics: vec![],
            source_location: Some(TraceSourceLocation {
                file_path: "/mapped/source.rs".into(),
                line_number: 42,
            }),
        });
        assert!(state.traced_lines.contains(&42));
        state.apply_trace_status(&RuntimeStatus::TraceDisabled { trace_id: 3 });
        assert!(state.disabled_lines.contains(&42));
    }
}
