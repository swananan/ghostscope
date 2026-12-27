use crate::trace::actor::{
    spawn_trace_actor, TraceActorConfig, TraceActorEvent, TraceActorFatal,
    TRACE_EVENT_CHANNEL_CAPACITY,
};
use crate::trace::instance::{TraceInstance, TraceInstanceArgs, TracePidContext};
use crate::trace::snapshot::{TraceSnapshot, TraceSummary};
use anyhow::Result;
use ghostscope_compiler::TraceId;
use ghostscope_loader::{BacktraceUnwindRowsAppendStats, EventLossStats, GhostScopeLoader};
use ghostscope_protocol::BacktraceUnwindRow;
use ghostscope_protocol::ParsedTraceEvent;
use std::collections::{HashMap, VecDeque};
use std::num::NonZeroUsize;
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

const MAX_AGGREGATED_EVENTS_PER_WAIT: usize = 1024;

#[derive(Debug)]
struct DeferredActorError {
    trace_id: u32,
    error: anyhow::Error,
}

/// Manager for all active trace instances
#[derive(Debug)]
pub struct TraceManager {
    traces: HashMap<u32, TraceInstance>,
    next_trace_id: u32,
    event_sender: mpsc::Sender<TraceActorEvent>,
    event_receiver: mpsc::Receiver<TraceActorEvent>,
    fatal_sender: mpsc::UnboundedSender<TraceActorFatal>,
    fatal_receiver: mpsc::UnboundedReceiver<TraceActorFatal>,
    pending_events: VecDeque<ParsedTraceEvent>,
    pending_error: Option<DeferredActorError>,
    minimum_event_generations: HashMap<u32, u64>,
    last_reported_event_loss: HashMap<u32, EventLossStats>,
    last_reported_delivery_loss: HashMap<u32, u64>,
}

/// Parameters for adding a new trace with a pre-allocated ID
#[derive(Debug)]
pub struct AddTraceParams {
    pub trace_id: TraceId,
    pub target: String,
    pub script_content: String,
    pub pc: u64,
    pub binary_path: String,
    pub target_display: String,
    pub pid_context: TracePidContext,
    pub loader: Option<GhostScopeLoader>,
    pub supports_backtrace_runtime_updates: bool,
    pub ebpf_function_name: String,
    pub address_global_index: Option<NonZeroUsize>,
    pub value_diagnostics: Vec<ghostscope_protocol::ValueDiagnostic>,
}

#[derive(Debug, Default)]
pub(crate) struct TraceBatchResult {
    /// Includes traces that were already in the requested state.
    pub succeeded: usize,
    pub failures: Vec<(u32, anyhow::Error)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventLossReport {
    pub trace_id: u32,
    pub target_display: String,
    pub lost_since_last: u64,
    pub lost_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventDeliveryLossReport {
    pub trace_id: u32,
    pub target_display: String,
    pub dropped_since_last: u64,
    pub dropped_total: u64,
}

#[derive(Debug, Default)]
pub struct TraceLossReports {
    pub kernel: Vec<EventLossReport>,
    pub delivery: Vec<EventDeliveryLossReport>,
}

#[derive(Debug)]
pub(crate) struct BacktraceUnwindRowsAppender {
    targets: Vec<(u32, crate::trace::actor::TraceActorHandle)>,
}

#[derive(Debug, Default)]
pub(crate) struct BacktraceUnwindRowsAppendResult {
    updates: Vec<(u32, Result<crate::trace::actor::TraceActorBacktraceUpdate>)>,
}

impl BacktraceUnwindRowsAppender {
    pub async fn append(
        self,
        modules: Vec<(u64, Vec<BacktraceUnwindRow>)>,
    ) -> BacktraceUnwindRowsAppendResult {
        if modules.is_empty() {
            return BacktraceUnwindRowsAppendResult::default();
        }

        let modules = Arc::new(modules);
        let mut updates = Vec::with_capacity(self.targets.len());
        // Loaders serialize all shared-map publishers, including initialization
        // of newly attached traces. Visit actors in order to advance each source
        // generation after the maps have been updated.
        for (trace_id, actor) in self.targets {
            updates.push((
                trace_id,
                actor.append_backtrace_rows(Arc::clone(&modules)).await,
            ));
        }
        BacktraceUnwindRowsAppendResult { updates }
    }
}

impl TraceManager {
    pub fn new() -> Self {
        let (event_sender, event_receiver) = mpsc::channel(TRACE_EVENT_CHANNEL_CAPACITY);
        let (fatal_sender, fatal_receiver) = mpsc::unbounded_channel();
        Self {
            traces: HashMap::new(),
            next_trace_id: ghostscope_protocol::consts::DEFAULT_TRACE_ID as u32,
            event_sender,
            event_receiver,
            fatal_sender,
            fatal_receiver,
            pending_events: VecDeque::new(),
            pending_error: None,
            minimum_event_generations: HashMap::new(),
            last_reported_event_loss: HashMap::new(),
            last_reported_delivery_loss: HashMap::new(),
        }
    }

    /// Get the current next trace ID without reserving it
    /// This is used for script compilation to know the starting trace ID
    pub fn get_next_trace_id(&self) -> u32 {
        self.next_trace_id
    }

    pub fn event_channel_capacity(&self) -> usize {
        TRACE_EVENT_CHANNEL_CAPACITY
    }

    pub async fn register_attached(&mut self, params: AddTraceParams) -> Result<TraceId> {
        let id = params.trace_id;
        self.add_trace_with_id(params)?;
        if let Err(error) = self.enable_trace(id.get()).await {
            // The actor may already have exited. Dropping its last sender also
            // shuts down a live actor. Never recycle a possibly observed ID.
            self.remove_registration(id.get())?;
            return Err(error.context(format!("Failed to enable trace {id}")));
        }
        Ok(id)
    }

    fn add_trace_with_id(&mut self, params: AddTraceParams) -> Result<()> {
        let trace_id = params.trace_id.get();
        let std::collections::hash_map::Entry::Vacant(slot) = self.traces.entry(trace_id) else {
            anyhow::bail!("trace ID {trace_id} is already registered");
        };
        self.next_trace_id = self.next_trace_id.max(params.trace_id.next_cursor());

        self.minimum_event_generations.insert(trace_id, 0);

        let actor = params.loader.map(|loader| {
            spawn_trace_actor(
                loader,
                TraceActorConfig {
                    trace_id,
                    target_display: params.target_display.clone(),
                    pc: params.pc,
                    binary_path: params.binary_path.clone(),
                },
                self.event_sender.clone(),
                self.fatal_sender.clone(),
            )
        });

        let trace_instance = TraceInstance::new(TraceInstanceArgs {
            trace_id,
            target: params.target,
            script_content: params.script_content,
            pc: params.pc,
            binary_path: params.binary_path,
            target_display: params.target_display,
            pid_context: params.pid_context,
            actor,
            supports_backtrace_runtime_updates: params.supports_backtrace_runtime_updates,
            ebpf_function_name: params.ebpf_function_name,
            address_global_index: params.address_global_index,
            value_diagnostics: params.value_diagnostics,
        });

        let trace = slot.insert(trace_instance);

        debug!(
            "Added trace {} to manager with target '{}', next_trace_id updated to {}",
            trace_id, trace.target, self.next_trace_id
        );
        Ok(())
    }

    /// Completely delete a trace by ID, destroying all associated resources
    pub async fn delete_trace(&mut self, trace_id: u32) -> Result<()> {
        if let Some(trace) = self.traces.get(&trace_id) {
            trace.delete().await?;
        }

        self.remove_registration(trace_id)
    }

    fn remove_registration(&mut self, trace_id: u32) -> Result<()> {
        if let Some(trace) = self.traces.remove(&trace_id) {
            self.pending_events
                .retain(|event| event.trace_id != trace_id as u64);
            if self
                .pending_error
                .as_ref()
                .is_some_and(|pending| pending.trace_id == trace_id)
            {
                self.pending_error = None;
            }
            self.minimum_event_generations.remove(&trace_id);
            self.last_reported_event_loss.remove(&trace_id);
            self.last_reported_delivery_loss.remove(&trace_id);

            info!("Deleted trace {} with target '{}'", trace_id, trace.target);
            Ok(())
        } else {
            Err(anyhow::anyhow!("Trace {trace_id} not found"))
        }
    }

    /// Delete all traces
    pub async fn delete_all_traces(&mut self) -> Result<usize> {
        let count = self.traces.len();
        let trace_ids = self.get_all_trace_ids();
        for trace_id in trace_ids {
            self.delete_trace(trace_id).await?;
        }
        self.pending_events.clear();
        self.pending_error = None;
        self.minimum_event_generations.clear();
        self.last_reported_event_loss.clear();
        self.last_reported_delivery_loss.clear();
        info!("Deleted all {} traces", count);
        Ok(count)
    }

    /// Get count of active (enabled) traces
    pub fn active_trace_count(&self) -> usize {
        self.traces.values().filter(|t| t.is_enabled).count()
    }

    /// Get all trace IDs
    pub fn get_all_trace_ids(&self) -> Vec<u32> {
        self.traces.keys().cloned().collect()
    }

    /// Enable a specific trace by ID
    pub async fn enable_trace(&mut self, trace_id: u32) -> Result<()> {
        self.traces
            .get_mut(&trace_id)
            .ok_or_else(|| anyhow::anyhow!("Trace {trace_id} not found"))?
            .enable()
            .await
    }

    /// Disable a specific trace by ID
    pub async fn disable_trace(&mut self, trace_id: u32) -> Result<()> {
        let generation = {
            let trace = self
                .traces
                .get_mut(&trace_id)
                .ok_or_else(|| anyhow::anyhow!("Trace {trace_id} not found"))?;
            trace.disable().await?
        };
        self.invalidate_queued_events(trace_id, generation);
        Ok(())
    }

    /// Attempt every trace even if an earlier actor failed.
    pub(crate) async fn set_all_traces_enabled(&mut self, enabled: bool) -> TraceBatchResult {
        let mut batch = TraceBatchResult::default();
        for trace_id in self.get_all_trace_ids() {
            let result = if enabled {
                self.enable_trace(trace_id).await
            } else {
                self.disable_trace(trace_id).await
            };
            match result {
                Ok(()) => batch.succeeded += 1,
                Err(error) => {
                    warn!(trace_id, enabled, "Failed to change trace state: {error:#}");
                    batch.failures.push((trace_id, error));
                }
            }
        }
        batch.failures.sort_unstable_by_key(|(id, _)| *id);
        batch
    }

    /// Get a snapshot of a specific trace
    pub fn get_trace_snapshot(&self, trace_id: u32) -> Option<TraceSnapshot> {
        self.traces.get(&trace_id).map(|trace| TraceSnapshot {
            trace_id: trace.trace_id,
            target: trace.target.clone(),
            script_content: trace.script_content.clone(),
            binary_path: trace.binary_path.clone(),
            target_display: trace.target_display.clone(),
            pid_context: trace.pid_context,
            is_enabled: trace.is_enabled,
            pc: trace.pc,
            ebpf_function_name: trace.ebpf_function_name.clone(),
            address_global_index: trace.address_global_index,
            value_diagnostics: trace.value_diagnostics.clone(),
        })
    }

    /// Get summary of all traces
    pub fn get_summary(&self) -> TraceSummary {
        let total = self.traces.len();
        let active = self.active_trace_count();
        let disabled = total - active;

        TraceSummary {
            total,
            active,
            disabled,
        }
    }

    pub async fn collect_event_loss_reports(&mut self) -> TraceLossReports {
        let mut reports = TraceLossReports::default();

        for (&trace_id, trace) in self.traces.iter() {
            let stats = match trace.read_loss_stats().await {
                Ok(stats) => stats,
                Err(err) => {
                    warn!(
                        "Failed to read event loss counters for trace {}: {}",
                        trace_id, err
                    );
                    continue;
                }
            };

            if let Some(kernel_stats) = stats.kernel {
                let previous = self
                    .last_reported_event_loss
                    .get(&trace_id)
                    .copied()
                    .unwrap_or_default();
                let delta = kernel_stats.saturating_sub(previous);
                if !delta.is_empty() {
                    self.last_reported_event_loss.insert(trace_id, kernel_stats);
                    reports.kernel.push(EventLossReport {
                        trace_id,
                        target_display: trace.target_display.clone(),
                        lost_since_last: delta.output_failures,
                        lost_total: kernel_stats.output_failures,
                    });
                }
            }

            let previous_delivery = self
                .last_reported_delivery_loss
                .get(&trace_id)
                .copied()
                .unwrap_or_default();
            let delivery_delta = stats.delivery_dropped.saturating_sub(previous_delivery);
            if delivery_delta > 0 {
                self.last_reported_delivery_loss
                    .insert(trace_id, stats.delivery_dropped);
                reports.delivery.push(EventDeliveryLossReport {
                    trace_id,
                    target_display: trace.target_display.clone(),
                    dropped_since_last: delivery_delta,
                    dropped_total: stats.delivery_dropped,
                });
            }
        }

        reports
    }

    pub(crate) fn backtrace_unwind_rows_appender(&self) -> BacktraceUnwindRowsAppender {
        BacktraceUnwindRowsAppender {
            targets: self
                .traces
                .iter()
                .filter(|(_, trace)| trace.supports_backtrace_runtime_updates)
                .filter_map(|(&trace_id, trace)| trace.actor.clone().map(|actor| (trace_id, actor)))
                .collect(),
        }
    }

    pub(crate) fn apply_backtrace_unwind_rows_append(
        &mut self,
        result: BacktraceUnwindRowsAppendResult,
    ) -> BacktraceUnwindRowsAppendStats {
        let mut total = BacktraceUnwindRowsAppendStats::default();
        for (trace_id, update) in result.updates {
            if !self.traces.contains_key(&trace_id) {
                debug!(
                    trace_id,
                    "Ignoring completed runtime bt update for a deleted trace"
                );
                continue;
            }
            match update {
                Ok(update) => self.record_backtrace_actor_update(trace_id, update, &mut total),
                Err(error) => warn!(
                    trace_id,
                    "Failed to append runtime DWARF bt unwind rows: {}", error
                ),
            }
        }
        total
    }

    fn record_backtrace_actor_update(
        &mut self,
        trace_id: u32,
        update: crate::trace::actor::TraceActorBacktraceUpdate,
        total: &mut BacktraceUnwindRowsAppendStats,
    ) {
        // Apply the generation even when this actor inserted no rows: another
        // actor may have updated the shared pinned CFI maps first.
        self.require_event_generation(trace_id, update.event_generation);

        let stats = update.stats;
        if stats.modules == 0 {
            return;
        }
        debug!(
            trace_id,
            modules = stats.modules,
            rows = stats.rows,
            "Appended runtime DWARF bt unwind rows to trace"
        );
        total.modules += stats.modules;
        total.rows += stats.rows;
    }

    fn invalidate_queued_events(&mut self, trace_id: u32, generation: Option<u64>) {
        if let Some(generation) = generation {
            self.require_event_generation(trace_id, generation);
        } else {
            self.pending_events
                .retain(|event| event.trace_id != trace_id as u64);
        }
    }

    fn require_event_generation(&mut self, trace_id: u32, generation: u64) {
        let minimum = self.minimum_event_generations.entry(trace_id).or_default();
        if generation <= *minimum {
            return;
        }

        *minimum = generation;
        // Events deferred by the aggregation limit were necessarily captured
        // before the actor acknowledged the update. Remove them here so they do
        // not hide events captured with the newly installed unwind tables.
        self.pending_events
            .retain(|event| event.trace_id != trace_id as u64);
    }

    /// Wait for events emitted by the independent trace actors.
    pub async fn wait_for_all_events_async(&mut self) -> anyhow::Result<Vec<ParsedTraceEvent>> {
        if let Some(events) = self.take_pending_events() {
            return Ok(events);
        }
        if let Some(pending) = self.pending_error.take() {
            if self.traces.contains_key(&pending.trace_id) {
                return Err(pending.error);
            }
            debug!(
                trace_id = pending.trace_id,
                "Ignoring deferred fatal error from deleted trace actor"
            );
        }

        let mut aggregated_events = Vec::new();
        let mut deferred_by_batch_limit = 0usize;
        let first = loop {
            let event = tokio::select! {
                biased;
                event = self.event_receiver.recv() => Some(event
                    .ok_or_else(|| anyhow::anyhow!("trace actor event channel closed"))?),
                fatal = self.fatal_receiver.recv() => {
                    let fatal = fatal
                        .ok_or_else(|| anyhow::anyhow!("trace actor fatal channel closed"))?;
                    if self.traces.contains_key(&fatal.trace_id) {
                        return Err(actor_fatal_error(fatal));
                    }
                    debug!(
                        trace_id = fatal.trace_id,
                        "Ignoring fatal notification from deleted trace actor"
                    );
                    None
                }
            };
            if let Some(event) = event {
                break event;
            }
        };
        self.append_actor_event(first, &mut aggregated_events, &mut deferred_by_batch_limit);

        while aggregated_events.len() < MAX_AGGREGATED_EVENTS_PER_WAIT {
            match self.event_receiver.try_recv() {
                Ok(event) => {
                    self.append_actor_event(
                        event,
                        &mut aggregated_events,
                        &mut deferred_by_batch_limit,
                    );
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    if aggregated_events.is_empty() {
                        return Err(anyhow::anyhow!("trace actor event channel closed"));
                    }
                    break;
                }
            }
        }

        if let Ok(fatal) = self.fatal_receiver.try_recv() {
            if self.traces.contains_key(&fatal.trace_id) {
                let trace_id = fatal.trace_id;
                let error = actor_fatal_error(fatal);
                if aggregated_events.is_empty() {
                    return Err(error);
                }
                self.pending_error = Some(DeferredActorError { trace_id, error });
            } else {
                debug!(
                    trace_id = fatal.trace_id,
                    "Ignoring fatal notification from deleted trace actor"
                );
            }
        }

        if deferred_by_batch_limit > 0 {
            debug!(
                "Trace manager batch limit reached ({} events returned, {} parsed events deferred)",
                aggregated_events.len(),
                deferred_by_batch_limit
            );
        }
        Ok(aggregated_events)
    }

    fn append_actor_event(
        &mut self,
        event: TraceActorEvent,
        aggregated_events: &mut Vec<ParsedTraceEvent>,
        deferred_by_batch_limit: &mut usize,
    ) {
        match event {
            TraceActorEvent::Events {
                trace_id,
                mut events,
            } => {
                // Delete waits for the actor to tear down its loader, but batches
                // sent before that acknowledgement may still be queued.
                let Some(trace) = self.traces.get(&trace_id) else {
                    return;
                };
                if !trace.is_enabled {
                    return;
                }
                let minimum_generation = self
                    .minimum_event_generations
                    .get(&trace_id)
                    .copied()
                    .unwrap_or_default();
                events.retain(|event| event.generation >= minimum_generation);
                if events.is_empty() {
                    return;
                }
                *deferred_by_batch_limit += append_with_limit(
                    aggregated_events,
                    events,
                    &mut self.pending_events,
                    MAX_AGGREGATED_EVENTS_PER_WAIT,
                );
            }
        }
    }

    fn take_pending_events(&mut self) -> Option<Vec<ParsedTraceEvent>> {
        if self.pending_events.is_empty() {
            return None;
        }

        let take_count = self
            .pending_events
            .len()
            .min(MAX_AGGREGATED_EVENTS_PER_WAIT);
        let mut events = Vec::with_capacity(take_count);
        for _ in 0..take_count {
            if let Some(event) = self.pending_events.pop_front() {
                events.push(event);
            }
        }
        Some(events)
    }
}

fn actor_fatal_error(fatal: TraceActorFatal) -> anyhow::Error {
    error!(
        trace_id = fatal.trace_id,
        "Fatal error waiting for trace events: {}", fatal.error
    );
    anyhow::anyhow!(
        "Fatal error waiting for events from trace {}: {}",
        fatal.trace_id,
        fatal.error
    )
}

fn append_with_limit<T>(
    dst: &mut Vec<T>,
    mut src: Vec<T>,
    pending: &mut VecDeque<T>,
    limit: usize,
) -> usize {
    if dst.len() >= limit {
        let deferred = src.len();
        pending.extend(src);
        return deferred;
    }

    let remaining = limit - dst.len();
    if src.len() <= remaining {
        dst.extend(src);
        0
    } else {
        let deferred_events = src.split_off(remaining);
        let deferred = deferred_events.len();
        dst.extend(src);
        pending.extend(deferred_events);
        deferred
    }
}

impl Default for TraceManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{append_with_limit, AddTraceParams, TraceManager, MAX_AGGREGATED_EVENTS_PER_WAIT};
    use crate::trace::actor::{TraceActorBacktraceUpdate, TraceActorEvent, TraceActorFatal};
    use crate::trace::instance::TracePidContext;
    use ghostscope_loader::BacktraceUnwindRowsAppendStats;
    use ghostscope_protocol::ParsedTraceEvent;
    use std::collections::VecDeque;

    fn event(trace_id: u64) -> ParsedTraceEvent {
        event_with_generation(trace_id, 0)
    }

    fn event_with_generation(trace_id: u64, generation: u64) -> ParsedTraceEvent {
        ParsedTraceEvent {
            generation,
            trace_id,
            timestamp: 0,
            pid: 0,
            tid: 0,
            instructions: Vec::new(),
        }
    }

    fn test_params(trace_id: u32) -> AddTraceParams {
        AddTraceParams {
            trace_id: ghostscope_compiler::TraceId::new(trace_id).unwrap(),
            target: format!("target-{trace_id}"),
            script_content: String::new(),
            pc: 0,
            binary_path: String::new(),
            target_display: format!("trace-{trace_id}"),
            pid_context: TracePidContext::default(),
            loader: None,
            supports_backtrace_runtime_updates: true,
            ebpf_function_name: String::new(),
            address_global_index: None,
            value_diagnostics: Vec::new(),
        }
    }

    #[tokio::test]
    async fn failed_enable_removes_the_registration_without_reusing_its_id() {
        let mut manager = TraceManager::new();
        // No actor is available to acknowledge enable.
        assert!(manager.register_attached(test_params(7)).await.is_err());
        assert!(manager.get_trace_snapshot(7).is_none());
        assert!(manager.minimum_event_generations.is_empty());
        assert_eq!(manager.get_next_trace_id(), 8);
    }

    #[tokio::test]
    async fn batch_state_changes_report_each_failure_and_keep_successes() {
        use crate::trace::actor::TraceActorHandle;
        let mut manager = TraceManager::new();
        for id in [3, 1, 2] {
            add_test_trace(&mut manager, id);
        }
        for id in [3, 1] {
            manager.traces.get_mut(&id).unwrap().actor = Some(TraceActorHandle::closed());
        }

        let (actor, _records) = TraceActorHandle::test_actor();
        manager.traces.get_mut(&2).unwrap().actor = Some(actor);
        let batch = manager.set_all_traces_enabled(false).await;
        assert_eq!(batch.succeeded, 1);
        assert_eq!(
            batch.failures.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            [1, 3]
        );
        assert!(manager.traces[&1].is_enabled);
        assert!(!manager.traces[&2].is_enabled);
        assert!(manager.traces[&3].is_enabled);

        assert_eq!(manager.minimum_event_generations[&2], 1);

        // Actors 1 and 3 stopped with a cached enabled flag. Actor 4
        // stopped while disabled. Only actor 2 can acknowledge enable.
        manager.add_trace_with_id(test_params(4)).unwrap();
        manager.traces.get_mut(&4).unwrap().actor = Some(TraceActorHandle::closed());
        // Repeating the request must still count the live, enabled actor.
        for _ in 0..2 {
            let batch = manager.set_all_traces_enabled(true).await;
            assert_eq!(batch.succeeded, 1);
            assert_eq!(
                batch.failures.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
                [1, 3, 4]
            );
            assert_eq!(manager.active_trace_count(), 1);
            assert!(manager.traces[&2].is_enabled);
        }
    }

    #[tokio::test]
    async fn duplicate_registration_preserves_the_original_trace() {
        let mut manager = TraceManager::new();
        add_test_trace(&mut manager, 7);
        let mut duplicate = test_params(7);
        duplicate.target = "replacement".into();
        assert!(manager.register_attached(duplicate).await.is_err());
        assert_eq!(manager.traces[&7].target, "target-7");
        assert!(manager.traces[&7].is_enabled);
        assert_eq!(manager.get_next_trace_id(), 8);
    }

    fn add_test_trace(manager: &mut TraceManager, trace_id: u32) {
        manager.add_trace_with_id(test_params(trace_id)).unwrap();
        manager
            .traces
            .get_mut(&trace_id)
            .expect("test trace should exist")
            .is_enabled = true;
    }

    #[tokio::test]
    async fn completed_module_publication_uses_replacement_actors() {
        use crate::trace::actor::TraceActorHandle;
        let mut manager = TraceManager::new();
        add_test_trace(&mut manager, 1);
        let (old_actor, mut old_records) = TraceActorHandle::test_actor();
        manager.traces.get_mut(&1).unwrap().actor = Some(old_actor);
        // Loading starts here. All of its original traces disappear before it completes.
        manager.delete_trace(1).await.unwrap();
        add_test_trace(&mut manager, 2);
        let (replacement, mut records) = TraceActorHandle::test_actor();
        manager.traces.get_mut(&2).unwrap().actor = Some(replacement);
        let result = manager
            .backtrace_unwind_rows_appender()
            .append(vec![(0x42, vec![Default::default()])])
            .await;
        manager.apply_backtrace_unwind_rows_append(result);
        assert_eq!(records.recv().await, Some(vec![0x42]));
        assert!(old_records.recv().await.is_none());
    }

    #[test]
    fn append_with_limit_preserves_capacity_under_limit() {
        let mut dst = vec![1, 2];
        let mut pending = VecDeque::new();
        let deferred = append_with_limit(&mut dst, vec![3, 4], &mut pending, 5);

        assert_eq!(deferred, 0);
        assert_eq!(dst, vec![1, 2, 3, 4]);
        assert!(pending.is_empty());
    }

    #[test]
    fn append_with_limit_defers_overflow_items() {
        let mut dst = vec![1, 2];
        let mut pending = VecDeque::new();
        let deferred = append_with_limit(&mut dst, vec![3, 4, 5], &mut pending, 4);

        assert_eq!(deferred, 1);
        assert_eq!(dst, vec![1, 2, 3, 4]);
        assert_eq!(pending.into_iter().collect::<Vec<_>>(), vec![5]);
    }

    #[test]
    fn append_with_limit_defers_all_items_when_full() {
        let mut dst = vec![1, 2];
        let mut pending = VecDeque::new();
        let deferred = append_with_limit(&mut dst, vec![3, 4], &mut pending, 2);

        assert_eq!(deferred, 2);
        assert_eq!(dst, vec![1, 2]);
        assert_eq!(pending.into_iter().collect::<Vec<_>>(), vec![3, 4]);
    }

    #[test]
    fn pending_events_are_returned_before_polling_traces() {
        let mut manager = TraceManager::new();
        for i in 0..(MAX_AGGREGATED_EVENTS_PER_WAIT + 1) {
            manager.pending_events.push_back(event(i as u64));
        }

        let first = manager.take_pending_events().unwrap();
        assert_eq!(first.len(), MAX_AGGREGATED_EVENTS_PER_WAIT);
        assert_eq!(first.first().map(|event| event.trace_id), Some(0));
        assert_eq!(
            first.last().map(|event| event.trace_id),
            Some((MAX_AGGREGATED_EVENTS_PER_WAIT - 1) as u64)
        );

        let second = manager.take_pending_events().unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(
            second.first().map(|event| event.trace_id),
            Some(MAX_AGGREGATED_EVENTS_PER_WAIT as u64)
        );
        assert!(manager.take_pending_events().is_none());
    }

    #[tokio::test]
    async fn actor_batches_are_aggregated_from_the_shared_queue() {
        let mut manager = TraceManager::new();
        add_test_trace(&mut manager, 7);
        manager
            .event_sender
            .send(TraceActorEvent::Events {
                trace_id: 7,
                events: vec![event(7), event(7)],
            })
            .await
            .unwrap();
        manager
            .event_sender
            .send(TraceActorEvent::Events {
                trace_id: 7,
                events: vec![event(7)],
            })
            .await
            .unwrap();

        let events = manager.wait_for_all_events_async().await.unwrap();
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|event| event.trace_id == 7));
    }

    #[tokio::test]
    async fn queued_events_for_a_deleted_trace_are_ignored() {
        let mut manager = TraceManager::new();
        add_test_trace(&mut manager, 7);
        add_test_trace(&mut manager, 8);
        manager
            .event_sender
            .send(TraceActorEvent::Events {
                trace_id: 7,
                events: vec![event(7)],
            })
            .await
            .unwrap();
        manager.delete_trace(7).await.unwrap();
        manager
            .event_sender
            .send(TraceActorEvent::Events {
                trace_id: 8,
                events: vec![event(8)],
            })
            .await
            .unwrap();

        let events = manager.wait_for_all_events_async().await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].trace_id, 8);
    }

    #[tokio::test]
    async fn queued_events_for_a_disabled_trace_stay_invalid_after_reenable() {
        let mut manager = TraceManager::new();
        add_test_trace(&mut manager, 7);
        manager
            .event_sender
            .send(TraceActorEvent::Events {
                trace_id: 7,
                events: vec![event(7)],
            })
            .await
            .unwrap();

        manager.traces.get_mut(&7).unwrap().actor =
            Some(crate::trace::actor::TraceActorHandle::failing_generation_once());
        manager.pending_events.push_back(event(7));
        manager.disable_trace(7).await.unwrap();
        assert!(manager.pending_events.is_empty());
        assert_eq!(manager.minimum_event_generations[&7], 1);
        let error = manager.enable_trace(7).await.unwrap_err();
        assert!(error.to_string().contains("generation write failure"));
        assert!(!manager.get_trace_snapshot(7).unwrap().is_enabled);
        manager.enable_trace(7).await.unwrap();
        assert!(manager.get_trace_snapshot(7).unwrap().is_enabled);
        manager
            .event_sender
            .send(TraceActorEvent::Events {
                trace_id: 7,
                events: vec![event_with_generation(7, 1)],
            })
            .await
            .unwrap();

        let events = manager.wait_for_all_events_async().await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].trace_id, 7);
        assert_eq!(events[0].generation, 1);
    }

    #[tokio::test]
    async fn queued_events_are_not_forwarded_while_trace_is_disabled() {
        let mut manager = TraceManager::new();
        add_test_trace(&mut manager, 7);
        add_test_trace(&mut manager, 8);
        manager
            .event_sender
            .send(TraceActorEvent::Events {
                trace_id: 7,
                events: vec![event(7)],
            })
            .await
            .unwrap();
        manager.traces.get_mut(&7).unwrap().is_enabled = false;
        manager
            .event_sender
            .send(TraceActorEvent::Events {
                trace_id: 8,
                events: vec![event(8)],
            })
            .await
            .unwrap();

        let events = manager.wait_for_all_events_async().await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].trace_id, 8);
    }

    #[test]
    fn shared_cfi_updates_invalidate_batches_for_every_actor() {
        let mut manager = TraceManager::new();
        add_test_trace(&mut manager, 7);
        add_test_trace(&mut manager, 8);
        manager.pending_events.push_back(event(7));
        manager.pending_events.push_back(event(8));
        let mut total = BacktraceUnwindRowsAppendStats::default();

        manager.record_backtrace_actor_update(
            7,
            TraceActorBacktraceUpdate {
                stats: BacktraceUnwindRowsAppendStats {
                    modules: 1,
                    rows: 2,
                },
                event_generation: 1,
            },
            &mut total,
        );
        manager.record_backtrace_actor_update(
            8,
            TraceActorBacktraceUpdate {
                stats: BacktraceUnwindRowsAppendStats::default(),
                event_generation: 1,
            },
            &mut total,
        );

        assert_eq!(manager.minimum_event_generations.get(&7), Some(&1));
        assert_eq!(manager.minimum_event_generations.get(&8), Some(&1));
        assert!(manager.pending_events.is_empty());
        assert_eq!(total.modules, 1);
        assert_eq!(total.rows, 2);
    }

    #[tokio::test]
    async fn stale_event_generations_and_pending_events_are_ignored_after_update() {
        let mut manager = TraceManager::new();
        add_test_trace(&mut manager, 7);
        add_test_trace(&mut manager, 8);
        manager.pending_events.push_back(event(7));
        manager.pending_events.push_back(event(8));
        manager.require_event_generation(7, 1);

        manager
            .event_sender
            .send(TraceActorEvent::Events {
                trace_id: 7,
                events: vec![event(7), event_with_generation(7, 1)],
            })
            .await
            .unwrap();

        let pending = manager.take_pending_events().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].trace_id, 8);

        let events = manager.wait_for_all_events_async().await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].trace_id, 7);
        assert_eq!(events[0].generation, 1);
    }

    #[tokio::test]
    async fn fatal_actor_error_is_deferred_until_queued_events_are_returned() {
        let mut manager = TraceManager::new();
        add_test_trace(&mut manager, 7);
        manager
            .event_sender
            .send(TraceActorEvent::Events {
                trace_id: 7,
                events: vec![event(7)],
            })
            .await
            .unwrap();
        manager
            .fatal_sender
            .send(TraceActorFatal {
                trace_id: 7,
                error: "reader failed".to_string(),
            })
            .unwrap();

        let events = manager.wait_for_all_events_async().await.unwrap();
        assert_eq!(events.len(), 1);

        let error = manager.wait_for_all_events_async().await.unwrap_err();
        assert!(error.to_string().contains("reader failed"));
    }

    #[tokio::test]
    async fn deleting_trace_clears_its_deferred_fatal_error() {
        let mut manager = TraceManager::new();
        add_test_trace(&mut manager, 7);
        add_test_trace(&mut manager, 8);
        manager
            .event_sender
            .send(TraceActorEvent::Events {
                trace_id: 7,
                events: vec![event(7)],
            })
            .await
            .unwrap();
        manager
            .fatal_sender
            .send(TraceActorFatal {
                trace_id: 7,
                error: "reader failed".to_string(),
            })
            .unwrap();

        let events = manager.wait_for_all_events_async().await.unwrap();
        assert_eq!(events.len(), 1);
        manager.delete_trace(7).await.unwrap();
        manager
            .event_sender
            .send(TraceActorEvent::Events {
                trace_id: 8,
                events: vec![event(8)],
            })
            .await
            .unwrap();

        let events = manager.wait_for_all_events_async().await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].trace_id, 8);
    }
}
