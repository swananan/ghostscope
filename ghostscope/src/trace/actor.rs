use anyhow::Result;
use ghostscope_loader::{BacktraceUnwindRowsAppendStats, EventLossStats, GhostScopeLoader};
use ghostscope_protocol::{BacktraceUnwindRow, ParsedTraceEvent};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};
use tracing::{error, info, warn};

// Each slot contains one bounded loader batch (currently at most 128 events).
pub(super) const TRACE_EVENT_CHANNEL_CAPACITY: usize = 64;
const TRACE_COMMAND_CHANNEL_CAPACITY: usize = 8;

#[derive(Debug)]
pub(super) enum TraceActorEvent {
    Events {
        trace_id: u32,
        events: Vec<ParsedTraceEvent>,
    },
}

#[derive(Debug)]
pub(super) struct TraceActorFatal {
    pub trace_id: u32,
    pub error: String,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct TraceActorLossStats {
    pub kernel: Option<EventLossStats>,
    pub delivery_dropped: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct TraceActorBacktraceUpdate {
    pub stats: BacktraceUnwindRowsAppendStats,
    pub event_generation: u64,
}

#[derive(Debug)]
pub(super) struct TraceActorConfig {
    pub trace_id: u32,
    pub target_display: String,
    pub pc: u64,
    pub binary_path: String,
}

enum TraceCommand {
    Enable(oneshot::Sender<Result<()>>),
    Disable(oneshot::Sender<Result<u64>>),
    ReadLossStats(oneshot::Sender<Result<TraceActorLossStats>>),
    AppendBacktraceRows {
        modules: Arc<Vec<(u64, Vec<BacktraceUnwindRow>)>>,
        response: oneshot::Sender<Result<TraceActorBacktraceUpdate>>,
    },
    Delete(oneshot::Sender<Result<()>>),
}

enum CommandOutcome {
    Continue,
    Delete(oneshot::Sender<Result<()>>),
}

#[derive(Clone, Debug)]
pub(super) struct TraceActorHandle {
    command_sender: mpsc::Sender<TraceCommand>,
}

impl TraceActorHandle {
    pub async fn enable(&self) -> Result<()> {
        self.request(TraceCommand::Enable).await
    }

    pub async fn disable(&self) -> Result<u64> {
        self.request(TraceCommand::Disable).await
    }

    pub async fn read_loss_stats(&self) -> Result<TraceActorLossStats> {
        self.request(TraceCommand::ReadLossStats).await
    }

    pub async fn append_backtrace_rows(
        &self,
        modules: Arc<Vec<(u64, Vec<BacktraceUnwindRow>)>>,
    ) -> Result<TraceActorBacktraceUpdate> {
        let (response, receiver) = oneshot::channel();
        self.command_sender
            .send(TraceCommand::AppendBacktraceRows { modules, response })
            .await
            .map_err(|_| anyhow::anyhow!("trace actor command channel closed"))?;
        receiver
            .await
            .map_err(|_| anyhow::anyhow!("trace actor stopped before replying"))?
    }

    pub async fn delete(&self) -> Result<()> {
        let (response, receiver) = oneshot::channel();
        // A closed command channel means the actor already exited and dropped
        // its loader (for example after a fatal parser error), so deletion is
        // already complete from the manager's perspective.
        if self
            .command_sender
            .send(TraceCommand::Delete(response))
            .await
            .is_err()
        {
            return Ok(());
        }
        match receiver.await {
            Ok(result) => result,
            Err(_) => Ok(()),
        }
    }

    async fn request<T>(
        &self,
        build: impl FnOnce(oneshot::Sender<Result<T>>) -> TraceCommand,
    ) -> Result<T> {
        let (response, receiver) = oneshot::channel();
        self.command_sender
            .send(build(response))
            .await
            .map_err(|_| anyhow::anyhow!("trace actor command channel closed"))?;
        receiver
            .await
            .map_err(|_| anyhow::anyhow!("trace actor stopped before replying"))?
    }
}

pub(super) fn spawn_trace_actor(
    mut loader: GhostScopeLoader,
    config: TraceActorConfig,
    event_sender: mpsc::Sender<TraceActorEvent>,
    fatal_sender: mpsc::UnboundedSender<TraceActorFatal>,
) -> TraceActorHandle {
    let (command_sender, mut command_receiver) = mpsc::channel(TRACE_COMMAND_CHANNEL_CAPACITY);
    let handle = TraceActorHandle { command_sender };

    tokio::spawn(async move {
        let mut state = TraceActorState::default();
        let mut delivery_dropped = 0u64;

        loop {
            if !state.enabled {
                let Some(command) = command_receiver.recv().await else {
                    destroy_loader(loader, config.trace_id);
                    break;
                };
                if let CommandOutcome::Delete(response) =
                    handle_command(command, &mut loader, &config, &mut state, delivery_dropped)
                {
                    // Drop the complete loader before acknowledging deletion.
                    // EventMap drops its readiness registrations before their
                    // borrowed fds, then Ebpf drops the remaining program/map fds.
                    let _ = response.send(loader.destroy().map_err(Into::into));
                    break;
                }
                continue;
            }

            // When a command wins, select! cancels and drops the pending read
            // future before entering the command branch. Any readiness guard is
            // therefore gone before Delete can destroy the registered source.
            tokio::select! {
                biased;

                command = command_receiver.recv() => {
                    let Some(command) = command else {
                        destroy_loader(loader, config.trace_id);
                        break;
                    };
                    if let CommandOutcome::Delete(response) = handle_command(
                        command,
                        &mut loader,
                        &config,
                        &mut state,
                        delivery_dropped,
                    ) {
                        let _ = response.send(loader.destroy().map_err(Into::into));
                        break;
                    }
                }

                result = loader.wait_for_events_async() => {
                    match result {
                        Ok(events) if events.is_empty() => {}
                        Ok(events) => {
                            let event_count = events.len() as u64;
                            match event_sender.try_send(TraceActorEvent::Events {
                                trace_id: config.trace_id,
                                events,
                            }) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    delivery_dropped = delivery_dropped.saturating_add(event_count);
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    destroy_loader(loader, config.trace_id);
                                    break;
                                }
                            }
                        }
                        Err(err) => {
                            let error = err.to_string();
                            error!(
                                trace_id = config.trace_id,
                                "Fatal error reading trace events: {error}"
                            );
                            // Fatal notifications use a separate unbounded control
                            // path (at most one per actor), so a saturated bounded
                            // event queue cannot hide failure or delay teardown.
                            let _ = fatal_sender.send(TraceActorFatal {
                                trace_id: config.trace_id,
                                error,
                            });
                            destroy_loader(loader, config.trace_id);
                            break;
                        }
                    }
                    // A hot trace should not monopolize a runtime worker even when
                    // its fd remains continuously readable.
                    tokio::task::yield_now().await;
                }
            }
        }
    });

    handle
}

fn handle_command(
    command: TraceCommand,
    loader: &mut GhostScopeLoader,
    config: &TraceActorConfig,
    state: &mut TraceActorState,
    delivery_dropped: u64,
) -> CommandOutcome {
    match command {
        TraceCommand::Enable(response) => {
            let _ = response.send(state.enable(loader, config));
            CommandOutcome::Continue
        }
        TraceCommand::Disable(response) => {
            let _ = response.send(state.disable(loader, config));
            CommandOutcome::Continue
        }
        TraceCommand::ReadLossStats(response) => {
            let result = loader
                .read_event_loss_stats()
                .map(|kernel| TraceActorLossStats {
                    kernel,
                    delivery_dropped,
                })
                .map_err(Into::into);
            let _ = response.send(result);
            CommandOutcome::Continue
        }
        TraceCommand::AppendBacktraceRows { modules, response } => {
            let result = loader
                .append_backtrace_unwind_rows_for_modules(modules.as_slice())
                .map_err(anyhow::Error::from)
                .and_then(|stats| {
                    // Shared pinned unwind maps may have been populated by a
                    // different actor, in which case this loader reports zero
                    // inserted modules but its queued batches are still stale.
                    state
                        .advance_event_generation(loader)
                        .map(|event_generation| TraceActorBacktraceUpdate {
                            stats,
                            event_generation,
                        })
                });
            let _ = response.send(result);
            CommandOutcome::Continue
        }
        TraceCommand::Delete(response) => CommandOutcome::Delete(response),
    }
}

trait ProbeControl {
    fn is_attached(&self) -> bool;
    fn publish_generation(&mut self, generation: u64) -> Result<()>;
    fn reattach(&mut self) -> Result<()>;
    fn detach(&mut self) -> Result<()>;
}

impl ProbeControl for GhostScopeLoader {
    fn is_attached(&self) -> bool {
        self.is_uprobe_attached()
    }

    fn publish_generation(&mut self, generation: u64) -> Result<()> {
        self.set_event_generation(generation)
            .map_err(|err| anyhow::anyhow!("Failed to publish event generation: {err}"))
    }

    fn reattach(&mut self) -> Result<()> {
        self.reattach_uprobe()
            .map_err(|err| anyhow::anyhow!("Failed to re-attach uprobe: {err}"))
    }

    fn detach(&mut self) -> Result<()> {
        self.detach_uprobe()
            .map_err(|err| anyhow::anyhow!("Failed to detach uprobe: {err}"))
    }
}

#[derive(Default)]
struct TraceActorState {
    enabled: bool,
    generation: u64,
}

impl TraceActorState {
    fn next_generation(&self) -> Result<u64> {
        self.generation
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("Event generation exhausted"))
    }

    fn advance_event_generation(&mut self, probe: &mut impl ProbeControl) -> Result<u64> {
        let next = self.next_generation()?;
        if probe.is_attached() {
            probe.publish_generation(next)?;
        }
        self.generation = next;
        Ok(next)
    }

    fn enable(&mut self, probe: &mut impl ProbeControl, config: &TraceActorConfig) -> Result<()> {
        if !self.enabled && !probe.is_attached() {
            info!(
                "Enabling trace {} for target '{}' at PC 0x{:x} in binary '{}'",
                config.trace_id, config.target_display, config.pc, config.binary_path
            );
            // The manager already rejects the old backlog. Publish the latest
            // generation before letting the probe produce any new records.
            probe.publish_generation(self.generation)?;
            probe.reattach()?;
        }
        self.enabled = true;
        Ok(())
    }

    fn disable(&mut self, probe: &mut impl ProbeControl, config: &TraceActorConfig) -> Result<u64> {
        if self.enabled {
            info!(
                "Disabling trace {} for target '{}' at PC 0x{:x}",
                config.trace_id, config.target_display, config.pc
            );
            // Nothing fallible may follow detach: the manager treats an error
            // as "still enabled". The kernel map can wait until reattachment.
            let next = self.next_generation()?;
            probe.detach()?;
            self.enabled = false;
            self.generation = next;
        }
        Ok(self.generation)
    }
}

fn destroy_loader(loader: GhostScopeLoader, trace_id: u32) {
    if let Err(err) = loader.destroy() {
        warn!(trace_id, "Failed to destroy trace loader: {err}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestProbe {
        attached: bool,
        fail_publish: bool,
        generation: u64,
    }

    impl TestProbe {
        fn attached() -> Self {
            Self {
                attached: true,
                fail_publish: false,
                generation: 0,
            }
        }
    }

    impl ProbeControl for TestProbe {
        fn is_attached(&self) -> bool {
            self.attached
        }

        fn publish_generation(&mut self, generation: u64) -> Result<()> {
            anyhow::ensure!(
                !std::mem::take(&mut self.fail_publish),
                "injected generation write failure"
            );
            self.generation = generation;
            Ok(())
        }

        fn reattach(&mut self) -> Result<()> {
            self.attached = true;
            Ok(())
        }

        fn detach(&mut self) -> Result<()> {
            self.attached = false;
            Ok(())
        }
    }

    impl TraceActorHandle {
        pub(in crate::trace) fn closed() -> Self {
            let (command_sender, _) = mpsc::channel(TRACE_COMMAND_CHANNEL_CAPACITY);
            Self { command_sender }
        }

        pub(in crate::trace) fn test_actor() -> (Self, mpsc::UnboundedReceiver<Vec<u64>>) {
            Self::spawn_test_actor(TestProbe::attached())
        }

        pub(in crate::trace) fn failing_generation_once() -> Self {
            let mut probe = TestProbe::attached();
            probe.fail_publish = true;
            Self::spawn_test_actor(probe).0
        }

        fn spawn_test_actor(mut probe: TestProbe) -> (Self, mpsc::UnboundedReceiver<Vec<u64>>) {
            let (command_sender, mut commands) = mpsc::channel(TRACE_COMMAND_CHANNEL_CAPACITY);
            let (record, records) = mpsc::unbounded_channel();
            tokio::spawn(async move {
                let config = config();
                let mut state = TraceActorState::default();
                state.enable(&mut probe, &config).unwrap();
                while let Some(command) = commands.recv().await {
                    match command {
                        TraceCommand::Enable(response) => {
                            let _ = response.send(state.enable(&mut probe, &config));
                        }
                        TraceCommand::Disable(response) => {
                            let _ = response.send(state.disable(&mut probe, &config));
                        }
                        TraceCommand::AppendBacktraceRows { modules, response } => {
                            let _ =
                                record.send(modules.iter().map(|(cookie, _)| *cookie).collect());
                            let result = state.advance_event_generation(&mut probe).map(
                                |event_generation| TraceActorBacktraceUpdate {
                                    event_generation,
                                    ..Default::default()
                                },
                            );
                            let _ = response.send(result);
                        }
                        TraceCommand::Delete(response) => {
                            let _ = response.send(Ok(()));
                            break;
                        }
                        _ => panic!("unexpected test actor command"),
                    }
                }
            });
            (Self { command_sender }, records)
        }
    }

    fn config() -> TraceActorConfig {
        TraceActorConfig {
            trace_id: 7,
            target_display: "target".into(),
            pc: 1,
            binary_path: "/app".into(),
        }
    }

    #[test]
    fn generation_write_failure_keeps_trace_disabled_until_retry() {
        let config = config();
        let mut state = TraceActorState::default();
        let mut probe = TestProbe::attached();
        probe.fail_publish = true;
        state.enable(&mut probe, &config).unwrap();
        assert_eq!(state.disable(&mut probe, &config).unwrap(), 1);
        assert!(state.enable(&mut probe, &config).is_err());
        assert!(!state.enabled);
        assert!(!probe.attached);
        assert_eq!(probe.generation, 0);

        state.enable(&mut probe, &config).unwrap();
        assert!(state.enabled && probe.attached);
        assert_eq!(probe.generation, 1);
    }

    #[test]
    fn reattach_publishes_the_latest_generation_after_disabled_backtrace_updates() {
        let config = config();
        let mut state = TraceActorState::default();
        let mut probe = TestProbe::attached();
        state.enable(&mut probe, &config).unwrap();
        assert_eq!(state.advance_event_generation(&mut probe).unwrap(), 1);
        assert_eq!(probe.generation, 1);
        assert_eq!(state.disable(&mut probe, &config).unwrap(), 2);
        assert_eq!(state.disable(&mut probe, &config).unwrap(), 2);
        assert_eq!(state.advance_event_generation(&mut probe).unwrap(), 3);
        assert_eq!(probe.generation, 1);
        state.enable(&mut probe, &config).unwrap();
        assert_eq!(probe.generation, 3);
    }

    #[test]
    fn generation_exhaustion_leaves_probe_attached() {
        let mut state = TraceActorState {
            enabled: true,
            generation: u64::MAX,
        };
        let mut probe = TestProbe {
            attached: true,
            fail_publish: false,
            generation: u64::MAX,
        };
        assert!(state.disable(&mut probe, &config()).is_err());
        assert!(state.enabled && probe.attached);
    }
}
