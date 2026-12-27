//! GhostScope eBPF Loader
//!
//! This crate provides the `GhostScopeLoader` which manages the lifecycle of eBPF programs:
//! - Loading eBPF bytecode into the kernel
//! - Attaching/detaching uprobes to target binaries
//! - Reading trace events from RingBuf or PerfEventArray
//! - Managing BPF maps for process module offsets
//!
//! ## Architecture
//!
//! The loader supports two event output mechanisms:
//! - **RingBuf**: Modern kernel (>= 5.8) continuous byte stream
//! - **PerfEventArray**: Legacy kernel (< 5.8) per-CPU independent events
//!
//! Event parsing is handled by `ghostscope_protocol::StreamingTraceParser` which
//! adapts to the event source type automatically.

use aya::{
    maps::{
        perf::{PerfEvent, PerfEventArray},
        Array, HashMap as AyaHashMap, MapData, PerCpuArray, ProgramArray, RingBuf,
    },
    programs::{
        uprobe::{UProbeLinkId, UProbeScope},
        ProgramError, UProbe,
    },
    Ebpf, EbpfLoader, VerifierLogLevel,
};
use ghostscope_protocol::{
    BacktraceModuleRowRange, BacktraceUnwindRow, ParsedTraceEvent, StreamingTraceParser,
    TraceContext, BACKTRACE_UNWIND_ROW_SIZE,
};
use log::log_enabled;
use log::Level as LogLevel;
use std::borrow::Borrow;
use std::collections::HashSet;
use std::convert::TryInto;
use std::future::poll_fn;
use std::num::NonZeroU32;
use std::os::unix::io::AsRawFd;
use std::os::unix::io::RawFd;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::task::Poll;
use std::time::{Duration, Instant};
use std::{io, ops::ControlFlow};
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tracing::{debug, error, info, warn};

const MAX_EVENTS_PER_WAIT: usize = 128;
const MAX_RINGBUF_RECORDS_PER_WAIT: usize = 256;
const PERF_READ_BATCH_SIZE: usize = 64;
const EVENT_LOSS_OUTPUT_FAILURES_KEY: u32 = 0;

// The pinned CFI maps are scoped to this GhostScope process, not to one loader.
// Hold this across reading row_end, allocating rows, and publishing their range.
static BACKTRACE_CFI_PUBLICATION: Mutex<()> = Mutex::new(());

fn backtrace_cfi_publication_guard(shared: bool) -> Result<Option<MutexGuard<'static, ()>>> {
    shared
        .then(|| {
            BACKTRACE_CFI_PUBLICATION.lock().map_err(|_| {
                LoaderError::Generic("shared backtrace CFI publication lock poisoned".into())
            })
        })
        .transpose()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EventLossStats {
    pub output_failures: u64,
}

impl EventLossStats {
    pub fn is_empty(self) -> bool {
        self.output_failures == 0
    }

    pub fn saturating_sub(self, previous: Self) -> Self {
        Self {
            output_failures: self
                .output_failures
                .saturating_sub(previous.output_failures),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BacktraceUnwindRowsAppendStats {
    pub modules: usize,
    pub rows: usize,
}

fn backtrace_rows_that_fit(start: u32, capacity: u32, requested: usize) -> usize {
    requested.min(capacity.saturating_sub(start) as usize)
}

// Export kernel capabilities detection
mod kernel_caps;
pub use kernel_caps::{KernelCapabilities, KernelCapabilityError};

// Export error types
mod error;
pub use error::{LoaderError, Result};

// Internal uprobe module
mod uprobe;
use uprobe::UprobeAttachmentParams;

pub use ghostscope_process::module_probe::FileOffset;

// Use shared map types from ghostscope-process
use ghostscope_process::pinned_bpf_maps::{
    bpffs_mount_hint_for_pin_path, bt_module_row_ranges_pin_path, bt_unwind_rows_pin_path,
    pid_aliases_pin_path, proc_module_range_meta_pin_path, proc_module_ranges_pin_path,
    proc_offsets_pin_dir, proc_offsets_pin_path, BT_MODULE_ROW_RANGES_MAP_NAME,
    BT_UNWIND_ROWS_MAP_NAME, PID_ALIASES_MAP_NAME, PROC_MODULE_RANGES_MAP_NAME,
    PROC_MODULE_RANGE_META_MAP_NAME, PROC_OFFSETS_MAP_NAME,
};

/// Event output map type wrapper
enum EventMap {
    RingBuf(RingBufEventMap),
    PerfEventArray {
        _map: PerfEventArray<MapData>,
        cpu_buffers: Vec<PerfEventCpuBuffer>,
        next_cpu: usize,
    },
}

#[derive(Clone, Copy, Debug)]
struct EventBufferFd(RawFd);

impl AsRawFd for EventBufferFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

struct RingBufEventMap {
    // Fields are dropped in declaration order. Keep readiness first so Tokio
    // deregisters the borrowed fd before RingBuf closes the underlying fd.
    readiness: AsyncFd<EventBufferFd>,
    ringbuf: RingBuf<MapData>,
}

fn write_unwind_rows(
    array: &mut Array<&mut MapData, BacktraceUnwindRow>,
    start: u32,
    rows: &[BacktraceUnwindRow],
) -> Result<()> {
    use aya::maps::IterableMap;
    use aya_obj::generated::{bpf_attr, bpf_cmd};
    use std::os::fd::AsFd;

    if rows.len() > array.len().saturating_sub(start) as usize {
        return Err(LoaderError::Generic(
            "unwind rows exceed bt_unwind_rows capacity".into(),
        ));
    }
    let (start, rows) = batch_unwind_rows(start, rows, |keys, rows| {
        // SAFETY: Zero is valid for all fields of the BPF syscall ABI union.
        let mut attr = unsafe { std::mem::zeroed::<bpf_attr>() };
        attr.batch.map_fd = array.map().fd().as_fd().as_raw_fd() as u32;
        attr.batch.keys = keys.as_ptr() as u64;
        attr.batch.values = rows.as_ptr() as u64;
        attr.batch.count = keys.len() as u32;
        // SAFETY: Aya checked key and row sizes when constructing the array.
        // Both slices contain keys.len() elements and remain live through
        // the synchronous syscall, which updates the batch count in place.
        unsafe {
            (libc::syscall(
                libc::SYS_bpf,
                bpf_cmd::BPF_MAP_UPDATE_BATCH as libc::c_long,
                &mut attr,
                std::mem::size_of::<bpf_attr>(),
            ) == 0)
                .then_some(attr.batch.count)
        }
    });
    for (offset, row) in rows.iter().enumerate() {
        let index = start + offset as u32;
        array
            .set(index, row, 0)
            .map_err(|e| LoaderError::Generic(format!("Failed to set unwind row {index}: {e}")))?;
    }
    Ok(())
}

// Only advance past complete batches. The caller replays the remainder with
// BPF_ANY before publishing any module range, including any partially written rows.
fn batch_unwind_rows(
    mut start: u32,
    mut rows: &[BacktraceUnwindRow],
    mut update: impl FnMut(&[u32], &[BacktraceUnwindRow]) -> Option<u32>,
) -> (u32, &[BacktraceUnwindRow]) {
    // Bound scratch storage even when a large module fills the whole map.
    let mut keys = [0u32; 1024];
    while rows.len() >= 32 {
        let count = rows.len().min(keys.len());
        for (offset, key) in keys[..count].iter_mut().enumerate() {
            *key = start + offset as u32;
        }
        if update(&keys[..count], &rows[..count]) != Some(count as u32) {
            break;
        }
        start += count as u32;
        rows = &rows[count..];
    }
    (start, rows)
}

fn log_backtrace_unwind_row_samples<T: Borrow<MapData>>(
    array: &Array<T, BacktraceUnwindRow>,
    rows: &[BacktraceUnwindRow],
) -> Result<()> {
    fn read_row<T: Borrow<MapData>>(
        array: &Array<T, BacktraceUnwindRow>,
        row_index: usize,
    ) -> Result<BacktraceUnwindRow> {
        let key = row_index as u32;
        array.get(&key, 0).map_err(|e| {
            LoaderError::Generic(format!("Failed to read back unwind row {row_index}: {e}"))
        })
    }

    let mut sample_indices = vec![0usize, rows.len() / 2, rows.len().saturating_sub(1)];
    sample_indices.sort_unstable();
    sample_indices.dedup();

    for index in sample_indices {
        let stored = read_row(array, index)?;
        if stored == rows[index] {
            debug!(index, row = ?stored, "bt unwind row readback sample");
        } else {
            warn!(
                index,
                expected = ?rows[index],
                stored = ?stored,
                "bt unwind row readback mismatch"
            );
        }
    }
    Ok(())
}

struct PerfEventCpuBuffer {
    cpu_id: u32,
    // See RingBufEventMap: reactor registration must be removed before the
    // perf buffer destroys the fd borrowed by EventBufferFd.
    readiness: AsyncFd<EventBufferFd>,
    buffer: aya::maps::perf::PerfEventArrayBuffer,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PerfDrainStats {
    samples_read: usize,
    events_produced: usize,
}

fn round_robin_cpu_indices(cpu_count: usize, next_cpu: usize) -> impl Iterator<Item = usize> {
    let next_cpu = if cpu_count == 0 {
        0
    } else {
        next_cpu % cpu_count
    };
    (0..cpu_count).map(move |offset| (next_cpu + offset) % cpu_count)
}

fn drain_perf_cpu_indices_fairly<E>(
    cpu_count: usize,
    readable_indices: &[usize],
    next_cpu: &mut usize,
    event_capacity: usize,
    mut drain: impl FnMut(usize, usize) -> std::result::Result<PerfDrainStats, E>,
) -> std::result::Result<bool, E> {
    if cpu_count == 0 || readable_indices.is_empty() || event_capacity == 0 {
        return Ok(false);
    }

    debug_assert!(readable_indices.iter().all(|&index| index < cpu_count));

    // Give every readable CPU a share of the output batch before allowing any
    // one CPU to consume the remaining capacity. The cursor rotates whichever
    // CPU receives the final sample to the back of the next batch.
    let first_pass_quota = (event_capacity / readable_indices.len()).clamp(1, PERF_READ_BATCH_SIZE);
    let mut samples_read = vec![0usize; readable_indices.len()];
    let mut remaining_events = event_capacity;
    let mut made_progress = false;

    for (position, &index) in readable_indices.iter().enumerate() {
        if remaining_events == 0 {
            break;
        }

        let sample_limit = first_pass_quota.min(remaining_events);
        let stats = drain(index, sample_limit)?;
        debug_assert!(stats.samples_read <= sample_limit);
        samples_read[position] = stats.samples_read;
        remaining_events = remaining_events.saturating_sub(stats.events_produced);
        if stats.samples_read > 0 {
            made_progress = true;
            *next_cpu = (index + 1) % cpu_count;
        }
    }

    // Spend unused capacity in the same round-robin order, while preserving
    // the existing per-CPU sample limit across both passes.
    for (position, &index) in readable_indices.iter().enumerate() {
        if remaining_events == 0 {
            break;
        }

        let sample_limit = PERF_READ_BATCH_SIZE
            .saturating_sub(samples_read[position])
            .min(remaining_events);
        if sample_limit == 0 {
            continue;
        }

        let stats = drain(index, sample_limit)?;
        debug_assert!(stats.samples_read <= sample_limit);
        remaining_events = remaining_events.saturating_sub(stats.events_produced);
        if stats.samples_read > 0 {
            made_progress = true;
            *next_cpu = (index + 1) % cpu_count;
        }
    }

    Ok(made_progress)
}

fn drain_perf_cpu_buffer(
    entry: &mut PerfEventCpuBuffer,
    parser: &mut StreamingTraceParser,
    trace_context: &TraceContext,
    events: &mut Vec<ParsedTraceEvent>,
    max_samples: usize,
) -> Result<PerfDrainStats> {
    if events.len() >= MAX_EVENTS_PER_WAIT || max_samples == 0 {
        return Ok(PerfDrainStats::default());
    }

    let initial_event_count = events.len();
    let cpu = entry.cpu_id;
    let drain_result = entry.buffer.try_fold(
        (0usize, 0u64),
        |(mut read_count, mut lost_count), event| {
            match event {
                PerfEvent::Sample { head, tail } => {
                    read_count += 1;
                    debug!(
                        "PerfEvent {}: {} bytes - {:02x?}",
                        read_count - 1,
                        head.len() + tail.len(),
                        &head[..head.len().min(32)]
                    );

                    for segment in [head, tail] {
                        if segment.is_empty() {
                            continue;
                        }
                        match parser.process_segment(segment, trace_context) {
                            Ok(Some(parsed_event)) => events.push(parsed_event),
                            Ok(None) => {}
                            Err(e) => {
                                return ControlFlow::Break(Err(LoaderError::Generic(format!(
                                    "Fatal: Failed to parse trace event from PerfEventArray CPU {cpu}: {e}"
                                ))));
                            }
                        }
                    }
                }
                PerfEvent::Lost { count } => {
                    lost_count = lost_count.saturating_add(count);
                }
            }

            if events.len() >= MAX_EVENTS_PER_WAIT || read_count >= max_samples {
                ControlFlow::Break(Ok((read_count, lost_count)))
            } else {
                ControlFlow::Continue((read_count, lost_count))
            }
        },
    );

    let (read_count, lost_count) = match drain_result {
        ControlFlow::Continue(counts) => counts,
        ControlFlow::Break(result) => result?,
    };

    if read_count > 0 {
        info!(
            "Read {} perf samples from CPU {} buffer",
            read_count, entry.cpu_id
        );
    }
    if lost_count > 0 {
        warn!(
            "Lost {} events from CPU {} buffer",
            lost_count, entry.cpu_id
        );
    }

    Ok(PerfDrainStats {
        samples_read: read_count,
        events_produced: events.len().saturating_sub(initial_event_count),
    })
}

fn drain_readable_perf_cpu_buffers(
    cpu_buffers: &mut [PerfEventCpuBuffer],
    next_cpu: &mut usize,
    parser: &mut StreamingTraceParser,
    trace_context: &TraceContext,
    events: &mut Vec<ParsedTraceEvent>,
) -> Result<bool> {
    let cpu_count = cpu_buffers.len();
    let readable_indices: Vec<_> = round_robin_cpu_indices(cpu_count, *next_cpu)
        .filter(|&index| cpu_buffers[index].buffer.readable())
        .collect();
    let event_capacity = MAX_EVENTS_PER_WAIT.saturating_sub(events.len());

    drain_perf_cpu_indices_fairly(
        cpu_count,
        &readable_indices,
        next_cpu,
        event_capacity,
        |index, max_samples| {
            let entry = &mut cpu_buffers[index];
            if !entry.buffer.readable() {
                return Ok(PerfDrainStats::default());
            }
            drain_perf_cpu_buffer(entry, parser, trace_context, events, max_samples)
        },
    )
}

/// Attach one location using the same scope for initial attachment and reattachment.
enum UProbeAttachLocation<'a> {
    AbsoluteOffset(FileOffset),
    Function(&'a str),
}

impl<'a> UProbeAttachLocation<'a> {
    fn attach<T: AsRef<Path>>(
        self,
        program: &mut UProbe,
        target: T,
        pid: Option<i32>,
    ) -> std::result::Result<UProbeLinkId, ProgramError> {
        let scope = uprobe_scope(pid)?;
        match self {
            Self::AbsoluteOffset(offset) => program.attach([offset.get()], target, scope),
            Self::Function(fn_name) => program.attach([fn_name], target, scope),
        }
    }
}

fn uprobe_scope(pid: Option<i32>) -> std::result::Result<UProbeScope, ProgramError> {
    match pid {
        None => Ok(UProbeScope::AllProcesses),
        Some(pid) => {
            let pid = u32::try_from(pid)
                .ok()
                .and_then(NonZeroU32::new)
                .ok_or_else(|| {
                    ProgramError::IOError(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid uprobe PID scope: {pid}"),
                    ))
                })?;
            Ok(UProbeScope::OneProcess(pid))
        }
    }
}

/// PID namespace device/inode pairs supplied when loading a prepared program.
/// A zero pair selects the existing host-PID fallback.
#[derive(Debug, Clone, Copy, Default)]
pub struct RuntimePidBinding {
    /// Namespace used for script PID/TID values and event headers.
    pub special_namespace: (u64, u64),
    /// Namespace used to look up process module offsets.
    pub offsets_namespace: (u64, u64),
}

struct EventOutput {
    map: EventMap,
    parser: StreamingTraceParser,
    loss_counters: Option<PerCpuArray<MapData, u64>>,
}

/// Detaching removes only the link. Queued events and the reattach target survive.
struct UprobeAttachment {
    params: UprobeAttachmentParams,
    link: Option<UProbeLinkId>,
}

enum UprobeState {
    New,
    // Output setup takes ownership of maps, so a failed setup needs a new loader.
    OutputFailed,
    Ready {
        program_name: String,
        output: Box<EventOutput>,
        // Only a successful link creation establishes a reattachment target.
        attachment: Option<UprobeAttachment>,
    },
}

impl UprobeState {
    fn attachment(&self) -> Option<&UprobeAttachment> {
        match self {
            Self::Ready { attachment, .. } => attachment.as_ref(),
            _ => None,
        }
    }

    fn attachment_mut(&mut self) -> Option<(&str, &mut UprobeAttachment)> {
        match self {
            Self::Ready {
                program_name,
                attachment: Some(target),
                ..
            } => Some((program_name, target)),
            _ => None,
        }
    }

    fn output(&self) -> Option<&EventOutput> {
        match self {
            Self::Ready {
                output,
                attachment: Some(_),
                ..
            } => Some(output),
            _ => None,
        }
    }
}

fn loaded_uprobe<'a>(bpf: &'a mut Ebpf, name: &str) -> Result<&'a mut UProbe> {
    bpf.program_mut(name)
        .ok_or_else(|| LoaderError::Generic(format!("Program '{name}' not found")))?
        .try_into()
        .map_err(|e| LoaderError::Generic(format!("Program '{name}' is not a UProbe: {e:?}")))
}

/// Wall time spent in the initial load and attachment calls for one probe.
#[derive(Default)]
pub struct AttachTimings {
    pub object_load: Duration,
    pub cfi: Duration,
    pub tail_load: Duration,
    pub program_load: Duration,
    pub attach: Duration,
}

/// Main eBPF program loader and manager
///
/// Manages the lifecycle of eBPF programs and provides methods for:
/// - Loading eBPF bytecode
/// - Attaching/detaching uprobes
/// - Reading trace events
/// - Managing BPF maps
pub struct GhostScopeLoader {
    timings: AttachTimings,
    /// Loaded eBPF program
    bpf: Ebpf,
    uprobe: UprobeState,
    /// ProgramArray holding bt tail-call targets.
    bt_prog_array: Option<ProgramArray<MapData>>,
    /// String table and metadata for parsing trace events
    trace_context: Option<TraceContext>,
    /// Optional override for PerfEventArray page count (per CPU buffer size in pages)
    perf_page_count: Option<usize>,
    /// Number of compact unwind rows currently written to bt_unwind_rows.
    backtrace_unwind_row_count: u32,
    /// Module cookies already published in bt_module_row_ranges.
    backtrace_module_row_cookies: HashSet<u64>,
    /// Whether bt_unwind_rows and bt_module_row_ranges are shared pinned maps.
    shared_backtrace_maps: bool,
}

impl std::fmt::Debug for GhostScopeLoader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GhostScopeLoader")
            .field("bpf", &"<eBPF object>")
            .field(
                "event_loss_counters",
                &self
                    .uprobe
                    .output()
                    .is_some_and(|output| output.loss_counters.is_some()),
            )
            .field("bt_prog_array", &self.bt_prog_array.is_some())
            .field("uprobe_attached", &self.is_uprobe_attached())
            .field("attachment_params", &self.uprobe.attachment().is_some())
            .field(
                "backtrace_unwind_row_count",
                &self.backtrace_unwind_row_count,
            )
            .field(
                "backtrace_module_row_cookies",
                &self.backtrace_module_row_cookies.len(),
            )
            .field("shared_backtrace_maps", &self.shared_backtrace_maps)
            .finish()
    }
}

impl GhostScopeLoader {
    pub fn attach_timings(&self) -> &AttachTimings {
        &self.timings
    }

    // ============================================================================
    // Lifecycle Management
    // ============================================================================

    /// Create a new loader instance from eBPF bytecode
    pub fn new(bytecode: &[u8]) -> Result<Self> {
        Self::new_with_shared_backtrace_maps(bytecode, false)
    }

    /// Create a new loader instance from eBPF bytecode, optionally binding
    /// module-normalized backtrace CFI maps to the per-process shared pins.
    pub fn new_with_shared_backtrace_maps(
        bytecode: &[u8],
        shared_backtrace_maps: bool,
    ) -> Result<Self> {
        Self::new_with_runtime_binding(bytecode, shared_backtrace_maps, None)
    }

    pub fn new_with_runtime_binding(
        bytecode: &[u8],
        shared_backtrace_maps: bool,
        binding: Option<RuntimePidBinding>,
    ) -> Result<Self> {
        info!(
            "Loading eBPF program from bytecode ({} bytes)",
            bytecode.len()
        );

        // Enforce: proc_module_offsets must be provided as a pinned global map by the process layer
        let pin_path = proc_offsets_pin_path()
            .map_err(|e| LoaderError::Generic(format!("Failed to resolve pinned map path: {e}")))?;
        if !pin_path.exists() {
            let hint = bpffs_mount_hint_for_pin_path(&pin_path)
                .map(|hint| format!(" {hint}"))
                .unwrap_or_default();
            return Err(LoaderError::Generic(format!(
                "Pinned map '{}' not found. Please call ghostscope-process to create it first.{}",
                pin_path.display(),
                hint
            )));
        }
        let alias_pin_path = pid_aliases_pin_path().map_err(|e| {
            LoaderError::Generic(format!("Failed to resolve pinned alias map path: {e}"))
        })?;
        if !alias_pin_path.exists() {
            let hint = bpffs_mount_hint_for_pin_path(&alias_pin_path)
                .map(|hint| format!(" {hint}"))
                .unwrap_or_default();
            return Err(LoaderError::Generic(format!(
                "Pinned map '{}' not found. Please call ghostscope-process to create it first.{}",
                alias_pin_path.display(),
                hint
            )));
        }
        let range_meta_pin_path = proc_module_range_meta_pin_path().map_err(|e| {
            LoaderError::Generic(format!("Failed to resolve pinned range meta map path: {e}"))
        })?;
        if !range_meta_pin_path.exists() {
            let hint = bpffs_mount_hint_for_pin_path(&range_meta_pin_path)
                .map(|hint| format!(" {hint}"))
                .unwrap_or_default();
            return Err(LoaderError::Generic(format!(
                "Pinned map '{}' not found. Please call ghostscope-process to create it first.{}",
                range_meta_pin_path.display(),
                hint
            )));
        }
        let ranges_pin_path = proc_module_ranges_pin_path().map_err(|e| {
            LoaderError::Generic(format!("Failed to resolve pinned ranges map path: {e}"))
        })?;
        if !ranges_pin_path.exists() {
            let hint = bpffs_mount_hint_for_pin_path(&ranges_pin_path)
                .map(|hint| format!(" {hint}"))
                .unwrap_or_default();
            return Err(LoaderError::Generic(format!(
                "Pinned map '{}' not found. Please call ghostscope-process to create it first.{}",
                ranges_pin_path.display(),
                hint
            )));
        }
        let bt_rows_pin_path = if shared_backtrace_maps {
            let path = bt_unwind_rows_pin_path().map_err(|e| {
                LoaderError::Generic(format!(
                    "Failed to resolve pinned bt_unwind_rows map path: {e}"
                ))
            })?;
            if !path.exists() {
                let hint = bpffs_mount_hint_for_pin_path(&path)
                    .map(|hint| format!(" {hint}"))
                    .unwrap_or_default();
                return Err(LoaderError::Generic(format!(
                    "Pinned map '{}' not found. Please call ghostscope-process to create it first.{}",
                    path.display(),
                    hint
                )));
            }
            Some(path)
        } else {
            None
        };
        let bt_ranges_pin_path = if shared_backtrace_maps {
            let path = bt_module_row_ranges_pin_path().map_err(|e| {
                LoaderError::Generic(format!(
                    "Failed to resolve pinned bt_module_row_ranges map path: {e}"
                ))
            })?;
            if !path.exists() {
                let hint = bpffs_mount_hint_for_pin_path(&path)
                    .map(|hint| format!(" {hint}"))
                    .unwrap_or_default();
                return Err(LoaderError::Generic(format!(
                    "Pinned map '{}' not found. Please call ghostscope-process to create it first.{}",
                    path.display(),
                    hint
                )));
            }
            Some(path)
        } else {
            None
        };

        let mut loader = EbpfLoader::new();
        if let Some(binding) = binding.as_ref() {
            // Some scripts do not access globals, so their offsets globals are absent.
            loader.override_global("gs_special_ns_dev", &binding.special_namespace.0, false);
            loader.override_global("gs_special_ns_ino", &binding.special_namespace.1, false);
            loader.override_global("gs_offsets_ns_dev", &binding.offsets_namespace.0, false);
            loader.override_global("gs_offsets_ns_ino", &binding.offsets_namespace.1, false);
        }
        let use_verbose = cfg!(debug_assertions)
            || log_enabled!(LogLevel::Trace)
            || log_enabled!(LogLevel::Debug);
        if use_verbose {
            loader.verifier_log_level(VerifierLogLevel::VERBOSE | VerifierLogLevel::STATS);
            tracing::info!("BPF verifier logs: VERBOSE (debug build/log)");
        } else {
            loader.verifier_log_level(VerifierLogLevel::DEBUG | VerifierLogLevel::STATS);
            tracing::info!("BPF verifier logs: DEBUG (release/info)");
        }
        // Configure Aya loader to reuse pinned maps by name under our per-process pin directory.
        // This makes @proc_module_offsets in the eBPF object bind to the already pinned map
        // created by ghostscope-process instead of creating a new private map.
        let pin_dir = proc_offsets_pin_dir().map_err(|e| {
            LoaderError::Generic(format!("Failed to resolve pinned map directory: {e}"))
        })?;
        if pin_dir.exists() {
            loader.map_pin_path(PROC_OFFSETS_MAP_NAME, pin_path);
            loader.map_pin_path(PID_ALIASES_MAP_NAME, alias_pin_path);
            loader.map_pin_path(PROC_MODULE_RANGE_META_MAP_NAME, range_meta_pin_path);
            loader.map_pin_path(PROC_MODULE_RANGES_MAP_NAME, ranges_pin_path);
            if let (Some(rows_path), Some(ranges_path)) =
                (bt_rows_pin_path.as_ref(), bt_ranges_pin_path.as_ref())
            {
                loader.map_pin_path(BT_UNWIND_ROWS_MAP_NAME, rows_path);
                loader.map_pin_path(BT_MODULE_ROW_RANGES_MAP_NAME, ranges_path);
            }
            tracing::info!(
                "Configured map pin directory for reuse: {}",
                pin_dir.display()
            );
        }
        let started = Instant::now();
        match loader.load(bytecode) {
            Ok(bpf) => {
                info!("Successfully loaded eBPF program");
                let mut loader = Self {
                    timings: AttachTimings {
                        object_load: started.elapsed(),
                        ..Default::default()
                    },
                    bpf,
                    uprobe: UprobeState::New,
                    bt_prog_array: None,
                    trace_context: None,
                    perf_page_count: None,
                    backtrace_unwind_row_count: 0,
                    backtrace_module_row_cookies: HashSet::new(),
                    shared_backtrace_maps,
                };
                loader.set_event_generation(0)?;
                Ok(loader)
            }
            Err(e) => {
                error!("Failed to load BPF program: {:?}", e);
                // Try to provide more specific error information
                match &e {
                    aya::EbpfError::ParseError(parse_err) => {
                        error!("Parse error details: {:?}", parse_err);
                    }
                    aya::EbpfError::BtfError(btf_err) => {
                        error!("BTF error details: {:?}", btf_err);
                    }
                    _ => {
                        error!("Other BPF error: {:?}", e);
                    }
                }
                Err(LoaderError::Aya(e))
            }
        }
    }

    // ============================================================================
    // Uprobe Management
    // ============================================================================

    /// Attach by absolute ELF file offset or, if absent, by function name.
    pub fn attach_uprobe(
        &mut self,
        target_binary: &str,
        function_name: &str,
        offset: Option<FileOffset>,
        pid: Option<i32>,
    ) -> Result<()> {
        self.attach_uprobe_with_program_name(target_binary, function_name, offset, pid, None)
    }

    /// Set PerfEventArray page count override (applies when using Perf backend)
    pub fn set_perf_page_count(&mut self, pages: u32) {
        self.perf_page_count = Some(pages as usize);
    }

    /// Set the generation that new eBPF events snapshot into their headers.
    pub fn set_event_generation(&mut self, generation: u64) -> Result<()> {
        let map = self
            .bpf
            .map_mut("event_generation")
            .ok_or_else(|| LoaderError::MapNotFound("event_generation".to_string()))?;
        let mut generations: Array<_, u64> = map.try_into().map_err(|e| {
            LoaderError::Generic(format!("Failed to convert event_generation map: {e}"))
        })?;
        generations.set(0, &generation, 0).map_err(|e| {
            LoaderError::Generic(format!("Failed to set event generation {generation}: {e}"))
        })
    }

    /// Load and register optional bt tail-call programs before the entry uprobe is attached.
    pub fn register_backtrace_tail_call_program(
        &mut self,
        program_name: Option<&str>,
    ) -> Result<()> {
        let Some(program_name) = program_name else {
            return Ok(());
        };

        info!("Registering bt tail-call step program: {}", program_name);
        let program_ref = self.bpf.program_mut(program_name).ok_or_else(|| {
            LoaderError::Generic(format!("bt tail-call program '{program_name}' not found"))
        })?;
        let program: &mut UProbe = program_ref.try_into().map_err(|e| {
            LoaderError::Generic(format!(
                "bt tail-call program '{program_name}' is not a UProbe: {e:?}"
            ))
        })?;
        let started = Instant::now();
        program.load().map_err(LoaderError::Program)?;
        self.timings.tail_load = started.elapsed();
        let step_fd = program
            .fd()
            .map_err(LoaderError::Program)?
            .try_clone()
            .map_err(|e| {
                LoaderError::Generic(format!(
                    "Failed to clone bt tail-call program fd for '{program_name}': {e}"
                ))
            })?;

        let map = self
            .bpf
            .take_map("bt_prog_array")
            .ok_or_else(|| LoaderError::MapNotFound("bt_prog_array".to_string()))?;
        let mut prog_array: ProgramArray<_> = map.try_into().map_err(|e| {
            LoaderError::Generic(format!("Failed to convert bt_prog_array map: {e}"))
        })?;
        prog_array.set(0, &step_fd, 0).map_err(|e| {
            LoaderError::Generic(format!("Failed to set bt tail-call program fd: {e}"))
        })?;
        self.bt_prog_array = Some(prog_array);
        info!("Registered bt tail-call step program at bt_prog_array[0]");
        Ok(())
    }

    /// Attach to a uprobe with a specific eBPF program name.
    /// After a target attachment error, retry with the same program and new
    /// target parameters. Event output initialization errors require a new loader.
    pub fn attach_uprobe_with_program_name(
        &mut self,
        target_binary: &str,
        function_name: &str,
        offset: Option<FileOffset>,
        pid: Option<i32>,
        program_name: Option<&str>,
    ) -> Result<()> {
        if matches!(self.uprobe, UprobeState::New) {
            self.prepare_uprobe(program_name)?;
        }
        let UprobeState::Ready {
            program_name: loaded_name,
            attachment,
            ..
        } = &mut self.uprobe
        else {
            return Err(LoaderError::Generic(
                "Event output initialization failed. Create a new loader.".into(),
            ));
        };
        if attachment.is_some() {
            return Err(LoaderError::Generic(
                "Uprobe already initialized. Use reattach_uprobe to enable it again.".into(),
            ));
        }
        if program_name.is_some_and(|name| name != loaded_name) {
            return Err(LoaderError::Generic(format!(
                "Retry attachment with the already loaded program '{loaded_name}'"
            )));
        }
        info!("attach_uprobe called with offset: {:?}", offset);
        if let Some(offset) = offset {
            info!(
                "Using offset-based attachment: {} at 0x{:x} ({}) (pid: {:?})",
                target_binary, offset, function_name, pid
            );
        } else {
            info!(
                "Using function name-based attachment: {}:{} (pid: {:?})",
                target_binary, function_name, pid
            );
        }

        let program = loaded_uprobe(&mut self.bpf, loaded_name)?;
        // Attach the uprobe using Aya API via a compatibility helper
        // so argument ordering stays explicit regardless of Aya version.
        let attach_location = match offset {
            Some(offset) => UProbeAttachLocation::AbsoluteOffset(offset),
            None => UProbeAttachLocation::Function(function_name),
        };
        let started = Instant::now();
        let attach_result = attach_location.attach(program, target_binary, pid);
        self.timings.attach = started.elapsed();

        match attach_result {
            Ok(link) => {
                if let Some(offset) = offset {
                    info!(
                        "Uprobe attached successfully to {} at offset 0x{:x}",
                        target_binary, offset
                    );
                } else {
                    info!(
                        "Uprobe attached successfully to {}:{}",
                        target_binary, function_name
                    );
                }

                *attachment = Some(UprobeAttachment {
                    params: UprobeAttachmentParams {
                        target_binary: target_binary.to_string(),
                        function_name: function_name.to_string(),
                        offset,
                        pid,
                    },
                    link: Some(link),
                });
                Ok(())
            }
            Err(e) => {
                if let Some(offset) = offset {
                    error!(
                        "Failed to attach uprobe to {} at offset 0x{:x}: {}",
                        target_binary, offset, e
                    );
                    error!("Detailed error: {:#?}", e);
                } else {
                    error!(
                        "Failed to attach uprobe to {}:{}: {}",
                        target_binary, function_name, e
                    );
                    error!("Detailed error: {:#?}", e);
                }

                // Try to provide more helpful error information
                if let ProgramError::SyscallError(syscall_error) = &e {
                    error!(
                        "Syscall '{}' failed: {}",
                        syscall_error.call, syscall_error.io_error
                    );
                    if let Some(13) = syscall_error.io_error.raw_os_error() {
                        error!("Permission denied - make sure to run with sudo");
                    }
                }

                Err(LoaderError::Program(e))
            }
        }
    }

    fn prepare_uprobe(&mut self, program_name: Option<&str>) -> Result<()> {
        if self.bpf.map("events").is_some()
            && self
                .perf_page_count
                .is_some_and(|pages| !pages.is_power_of_two())
        {
            return Err(LoaderError::Generic(
                "Perf page count must be a power of two".into(),
            ));
        }
        // Collect all available program names first to avoid borrowing conflicts
        let available_programs: Vec<String> = self
            .bpf
            .programs()
            .map(|(name, _)| name.to_string())
            .collect();

        // Debug: Print all available programs
        info!("Available programs:");
        for name in &available_programs {
            info!("  - {}", name);
        }

        // Get the program from the BPF object
        let program_name: String = if let Some(name) = program_name {
            // Use the specified program name
            info!("Using specified program name: {}", name);
            if available_programs.contains(&name.to_string()) {
                name.to_string()
            } else {
                return Err(LoaderError::Generic(format!(
                    "Specified program '{name}' not found in eBPF object"
                )));
            }
        } else {
            // Try different program names: section name first, then function name, then any program
            let program_names = ["uprobe", "main"];
            let mut found_program_name: Option<String> = None;

            for name in &program_names {
                info!("Checking if program exists: {}", name);
                if available_programs.contains(&name.to_string()) {
                    info!("Found program: {}", name);
                    found_program_name = Some(name.to_string());
                    break;
                }
            }

            // If no standard names found, use the first available program
            if found_program_name.is_none() {
                if let Some(first_name) = available_programs.first() {
                    info!(
                        "No standard program names found, using first available: {}",
                        first_name
                    );
                    found_program_name = Some(first_name.clone());
                }
            }

            found_program_name
                .ok_or_else(|| LoaderError::Generic("No suitable program found".to_string()))?
        };

        info!("Attempting to load program: {}", program_name);

        let program_ref = self
            .bpf
            .program_mut(&program_name)
            .ok_or_else(|| LoaderError::Generic(format!("Program '{program_name}' not found")))?;

        info!("Found program, attempting to convert to UProbe");
        info!("Program type: {:?}", program_ref.prog_type());

        // Check what type of program this actually is
        match program_ref {
            aya::programs::Program::UProbe(_) => {
                info!("Program is correctly recognized as UProbe");
            }
            aya::programs::Program::KProbe(_) => {
                error!("Program is incorrectly recognized as KProbe, should be UProbe");
            }
            ref _other => {
                error!("Program is unexpected type (not UProbe or KProbe)");
            }
        }

        let program: &mut UProbe = program_ref.try_into().map_err(|e| {
            LoaderError::Generic(format!("Program '{program_name}' is not a UProbe: {e:?}"))
        })?;

        // Load the program
        info!("About to load eBPF program");
        let started = Instant::now();
        match program.load() {
            Ok(()) => {
                self.timings.program_load = started.elapsed();
                info!("Program loaded successfully");
            }
            Err(e) => {
                error!("eBPF program load failed: {}", e);
                error!("This typically indicates eBPF verifier rejection");

                // Check for specific verifier errors
                if let ProgramError::SyscallError(syscall_error) = &e {
                    error!(
                        "Syscall '{}' failed: {}",
                        syscall_error.call, syscall_error.io_error
                    );

                    // Check for common error codes
                    if let Some(errno) = syscall_error.io_error.raw_os_error() {
                        match errno {
                            22 => error!(
                                "EINVAL (22): Invalid argument - likely eBPF verifier rejection"
                            ),
                            7 => error!("E2BIG (7): Program too large"),
                            13 => error!("EACCES (13): Permission denied"),
                            95 => error!("EOPNOTSUPP (95): Operation not supported"),
                            _ => error!("Unknown errno: {}", errno),
                        }
                    }
                }

                // Log additional debugging info
                error!("Program name: {}", program_name);
                error!("Program type: {:?}", program_ref.prog_type());

                return Err(LoaderError::Program(e));
            }
        }

        // Map ownership cannot be recovered after a partial setup. Once ready,
        // retain the output across target errors without loading the program twice.
        self.uprobe = UprobeState::OutputFailed;
        let output = Box::new(self.prepare_event_output()?);
        self.uprobe = UprobeState::Ready {
            program_name,
            output,
            attachment: None,
        };
        Ok(())
    }

    fn prepare_event_output(&mut self) -> Result<EventOutput> {
        // Try RingBuf first, fall back to PerfEventArray
        let event_map = if let Some(map) = self.bpf.take_map("ringbuf") {
            info!("Initializing RingBuf event map");
            let ringbuf: RingBuf<_> = map
                .try_into()
                .map_err(|e| LoaderError::Generic(format!("Failed to convert ringbuf map: {e}")))?;
            let fd = ringbuf.as_raw_fd();
            // SAFETY: ringbuf owns this stable fd and is stored alongside the
            // registration. RingBufEventMap drops readiness before ringbuf,
            // keeping the fd open until Tokio has deregistered it.
            let registration =
                unsafe { AsyncFd::register_with_interest(EventBufferFd(fd), Interest::READABLE) };
            let readiness = registration.map_err(|err| {
                LoaderError::Generic(format!("Failed to register ring buffer fd: {err}"))
            })?;
            EventMap::RingBuf(RingBufEventMap { readiness, ringbuf })
        } else if let Some(map) = self.bpf.take_map("events") {
            info!("Initializing PerfEventArray event map");
            let mut perf_array: PerfEventArray<_> = map.try_into().map_err(|e| {
                LoaderError::Generic(format!("Failed to convert perf event array map: {e}"))
            })?;

            // Get online CPUs
            let online_cpus = aya::util::online_cpus().map_err(|(_, e)| {
                LoaderError::Generic(format!("Failed to get online CPUs: {e}"))
            })?;

            info!(
                "Opening PerfEventArray buffers for {} online CPUs",
                online_cpus.len()
            );

            // Open buffers for all online CPUs
            let mut cpu_buffers = Vec::new();

            for cpu_id in online_cpus {
                let pages = self.perf_page_count;
                match aya::maps::perf::PerfEventArrayBuffer::open(cpu_id, pages.unwrap_or(2)) {
                    Ok(buffer) => {
                        perf_array.set(cpu_id, &buffer).map_err(|e| {
                            LoaderError::Generic(format!(
                                "Failed to install perf buffer for CPU {cpu_id}: {e}"
                            ))
                        })?;
                        if let Some(p) = pages {
                            info!(
                                "Opened PerfEventArray buffer for CPU {} with {} pages",
                                cpu_id, p
                            );
                        } else {
                            info!(
                                "Opened PerfEventArray buffer for CPU {} (default pages)",
                                cpu_id
                            );
                        }
                        let fd = buffer.as_raw_fd();
                        // SAFETY: buffer owns this stable fd. PerfEventCpuBuffer
                        // stores the registration with that owner and drops
                        // readiness first, before buffer can close the fd.
                        let registration = unsafe {
                            AsyncFd::register_with_interest(EventBufferFd(fd), Interest::READABLE)
                        };
                        let readiness = registration.map_err(|err| {
                            LoaderError::Generic(format!(
                                "Failed to register perf buffer fd for CPU {cpu_id}: {err}"
                            ))
                        })?;
                        cpu_buffers.push(PerfEventCpuBuffer {
                            cpu_id,
                            readiness,
                            buffer,
                        });
                    }
                    Err(e) => {
                        warn!("Failed to open perf buffer for CPU {}: {}", cpu_id, e);
                    }
                }
            }

            if cpu_buffers.is_empty() {
                return Err(LoaderError::Generic(
                    "Failed to open any perf event buffers".to_string(),
                ));
            }

            EventMap::PerfEventArray {
                _map: perf_array,
                cpu_buffers,
                next_cpu: 0,
            }
        } else {
            return Err(LoaderError::MapNotFound(
                "Neither 'ringbuf' nor 'events' map found".to_string(),
            ));
        };

        let loss_counters = if let Some(map) = self.bpf.take_map("event_loss_counters") {
            info!("Initializing eBPF event loss counter map");
            Some(map.try_into().map_err(|e| {
                LoaderError::Generic(format!("Failed to convert event_loss_counters map: {e}"))
            })?)
        } else {
            warn!("No eBPF event loss counter map found; kernel output loss stats unavailable");
            None
        };

        // Set parser event source based on map type
        let event_source = match &event_map {
            EventMap::RingBuf(_) => {
                info!("Using RingBuf mode for parser");
                ghostscope_protocol::EventSource::RingBuf
            }
            EventMap::PerfEventArray { .. } => {
                info!("Using PerfEventArray mode for parser");
                ghostscope_protocol::EventSource::PerfEventArray
            }
        };
        Ok(EventOutput {
            map: event_map,
            parser: StreamingTraceParser::with_event_source(event_source),
            loss_counters,
        })
    }

    /// Disable tracing while retaining the event buffers and reattachment parameters.
    pub fn detach_uprobe(&mut self) -> Result<()> {
        let Some((name, attachment)) = self.uprobe.attachment_mut() else {
            return Ok(());
        };
        let program = loaded_uprobe(&mut self.bpf, name)?;
        if let Some(link) = attachment.link.take() {
            program.detach(link).map_err(LoaderError::Program)?;
            info!("Uprobe detached successfully");
        }
        Ok(())
    }

    /// Re-enable tracing with the original parameters and event buffers.
    pub fn reattach_uprobe(&mut self) -> Result<()> {
        let (name, attachment) = self.uprobe.attachment_mut().ok_or_else(|| {
            LoaderError::Generic(
                "No attachment parameters stored. Call attach_uprobe first.".into(),
            )
        })?;
        if attachment.link.is_some() {
            return Ok(());
        }
        let params = &attachment.params;
        let program = loaded_uprobe(&mut self.bpf, name)?;

        // Attach the uprobe directly (don't load - it's already loaded)
        let attach_location = match params.offset {
            Some(offset) => UProbeAttachLocation::AbsoluteOffset(offset),
            None => UProbeAttachLocation::Function(params.function_name.as_str()),
        };
        let attach_result = attach_location.attach(program, &params.target_binary, params.pid);

        match attach_result {
            Ok(link) => {
                if let Some(offset) = params.offset {
                    info!(
                        "Uprobe reattached successfully to {} at offset 0x{:x}",
                        params.target_binary, offset
                    );
                } else {
                    info!(
                        "Uprobe reattached successfully to {}:{}",
                        params.target_binary, params.function_name
                    );
                }

                // Store the new link handle
                attachment.link = Some(link);
                Ok(())
            }
            Err(e) => {
                error!("Failed to reattach uprobe: {:?}", e);
                Err(LoaderError::Program(e))
            }
        }
    }

    /// Check if the uprobe is currently attached
    pub fn is_uprobe_attached(&self) -> bool {
        self.uprobe
            .attachment()
            .is_some_and(|attachment| attachment.link.is_some())
    }

    /// Release the event registrations before dropping the remaining eBPF resources.
    pub fn destroy(mut self) -> Result<()> {
        // Dropping Ebpf also releases its links. A failed explicit detach must
        // not leave the manager tracking an actor that has already exited.
        if let Err(err) = self.detach_uprobe() {
            warn!("Failed to detach uprobe during destroy: {err}");
        }
        self.uprobe = UprobeState::New;
        Ok(())
    }

    /// Get current attachment status information
    pub fn get_attachment_info(&self) -> Option<String> {
        if let Some(attachment) = self.uprobe.attachment() {
            let params = &attachment.params;
            if let Some(offset) = params.offset {
                Some(format!(
                    "{}:{} (offset: 0x{:x}, pid: {:?}) - {}",
                    params.target_binary,
                    params.function_name,
                    offset,
                    params.pid,
                    if self.is_uprobe_attached() {
                        "attached"
                    } else {
                        "detached"
                    }
                ))
            } else {
                Some(format!(
                    "{}:{} (pid: {:?}) - {}",
                    params.target_binary,
                    params.function_name,
                    params.pid,
                    if self.is_uprobe_attached() {
                        "attached"
                    } else {
                        "detached"
                    }
                ))
            }
        } else {
            None
        }
    }

    // ============================================================================
    // Event Reading
    // ============================================================================

    /// Wait for events asynchronously using AsyncFd
    pub async fn wait_for_events_async(&mut self) -> Result<Vec<ParsedTraceEvent>> {
        let trace_context = self.trace_context.as_ref().ok_or_else(|| {
            LoaderError::Generic(
                "No trace context available - cannot parse trace events".to_string(),
            )
        })?;

        let UprobeState::Ready {
            output,
            attachment: Some(_),
            ..
        } = &mut self.uprobe
        else {
            return Err(LoaderError::Generic(
                "Event map not initialized. Call attach_uprobe first.".to_string(),
            ));
        };

        let mut events = Vec::with_capacity(MAX_EVENTS_PER_WAIT.min(128));

        let EventOutput { map, parser, .. } = output.as_mut();
        match map {
            EventMap::RingBuf(event_map) => {
                // The registration lives for the event map's lifetime. Keep its
                // readiness set when a bounded batch stops before the ring is
                // empty, so the next call resumes immediately even if the fd
                // never transitions through another readiness edge.
                let mut guard = event_map
                    .readiness
                    .readable()
                    .await
                    .map_err(|e| LoaderError::Generic(format!("AsyncFd error: {e}")))?;

                // Drain a bounded batch. Under very hot probes the ringbuf may never
                // become empty, so an unbounded drain would starve output and signals.
                let mut records_read = 0;
                let mut drained_to_empty = false;
                while events.len() < MAX_EVENTS_PER_WAIT
                    && records_read < MAX_RINGBUF_RECORDS_PER_WAIT
                {
                    let Some(item) = event_map.ringbuf.next() else {
                        drained_to_empty = true;
                        break;
                    };
                    records_read += 1;
                    match parser.process_segment(&item, trace_context) {
                        Ok(Some(parsed_event)) => events.push(parsed_event),
                        Ok(None) => {}
                        Err(e) => {
                            return Err(LoaderError::Generic(format!(
                                "Fatal: Failed to parse trace event from RingBuf (async): {e}"
                            )));
                        }
                    }
                }
                if drained_to_empty {
                    // `clear_ready` is tied to this guard's readiness event, so
                    // a later edge is not lost if data arrives after the empty
                    // observation.
                    guard.clear_ready();
                } else {
                    guard.retain_ready();
                }
                if events.len() == MAX_EVENTS_PER_WAIT
                    || records_read == MAX_RINGBUF_RECORDS_PER_WAIT
                {
                    debug!(
                        "RingBuf batch limit reached ({} events, {} records); yielding to caller",
                        events.len(),
                        records_read
                    );
                }
            }
            EventMap::PerfEventArray {
                cpu_buffers,
                next_cpu,
                ..
            } => {
                loop {
                    // Drain any buffers that already report data without waiting.
                    let mut made_progress = drain_readable_perf_cpu_buffers(
                        cpu_buffers,
                        next_cpu,
                        parser,
                        trace_context,
                        &mut events,
                    )?;

                    if made_progress {
                        break;
                    }

                    // Wait for at least one buffer to become readable.
                    let poll_start = *next_cpu;
                    let cpu_count = cpu_buffers.len();
                    poll_fn(|cx| {
                        for idx in round_robin_cpu_indices(cpu_count, poll_start) {
                            let entry = &cpu_buffers[idx];
                            match entry.readiness.poll_read_ready(cx) {
                                Poll::Ready(Ok(mut guard)) => {
                                    guard.clear_ready();
                                    return Poll::Ready(Ok(()));
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Pending => {}
                            }
                        }
                        Poll::Pending
                    })
                    .await
                    .map_err(|e| {
                        LoaderError::Generic(format!(
                            "AsyncFd error while waiting for perf events: {e}"
                        ))
                    })?;

                    // Drain every buffer now advertising data using the same
                    // fair allocation as the non-waiting path.
                    made_progress |= drain_readable_perf_cpu_buffers(
                        cpu_buffers,
                        next_cpu,
                        parser,
                        trace_context,
                        &mut events,
                    )?;

                    if made_progress {
                        if events.len() == MAX_EVENTS_PER_WAIT {
                            debug!(
                                "PerfEventArray event batch limit reached ({} events); yielding to caller",
                                MAX_EVENTS_PER_WAIT
                            );
                        }
                        break;
                    }
                    // No events were produced despite readiness (eg. lost event markers).
                    // Loop back and wait again.
                }
            }
        }

        Ok(events)
    }

    pub fn read_event_loss_stats(&self) -> Result<Option<EventLossStats>> {
        let Some(counters) = self
            .uprobe
            .output()
            .and_then(|output| output.loss_counters.as_ref())
        else {
            return Ok(None);
        };

        let values = counters
            .get(&EVENT_LOSS_OUTPUT_FAILURES_KEY, 0)
            .map_err(|e| {
                LoaderError::Generic(format!("Failed to read event_loss_counters map: {e}"))
            })?;

        Ok(Some(EventLossStats {
            output_failures: values.iter().copied().sum(),
        }))
    }

    /// Set the trace context for parsing trace events
    pub fn set_trace_context(&mut self, trace_context: TraceContext) {
        info!("Setting trace context for trace event parsing");
        self.trace_context = Some(trace_context);
    }

    fn sync_shared_backtrace_row_state(&mut self) -> Result<()> {
        if !self.shared_backtrace_maps {
            return Ok(());
        }

        let Some(map) = self.bpf.map_mut(BT_MODULE_ROW_RANGES_MAP_NAME) else {
            return Ok(());
        };
        let hash: AyaHashMap<_, u64, BacktraceModuleRowRange> = map.try_into().map_err(|e| {
            LoaderError::Generic(format!(
                "Failed to convert shared bt_module_row_ranges map: {e}"
            ))
        })?;
        let keys = hash
            .keys()
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| {
                LoaderError::Generic(format!(
                    "Failed to list shared bt_module_row_ranges keys: {e}"
                ))
            })?;

        let mut max_row_end = self.backtrace_unwind_row_count;
        for cookie in keys {
            match hash.get(&cookie, 0) {
                Ok(range) => {
                    self.backtrace_module_row_cookies.insert(cookie);
                    max_row_end = max_row_end.max(range.row_end);
                }
                Err(e) => {
                    debug!(
                        cookie = format_args!("0x{cookie:016x}"),
                        "Skipped shared bt module row range during sync: {}", e
                    );
                }
            }
        }
        self.backtrace_unwind_row_count = max_row_end;
        Ok(())
    }

    pub fn populate_backtrace_unwind_rows_and_module_row_ranges(
        &mut self,
        rows: &[BacktraceUnwindRow],
        ranges: &[(u64, BacktraceModuleRowRange)],
    ) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }

        let started = Instant::now();
        if !self.shared_backtrace_maps {
            self.populate_backtrace_unwind_rows(rows)?;
            self.populate_backtrace_module_row_ranges(ranges)?;
            self.timings.cfi = started.elapsed();
            return Ok(());
        }

        if ranges.is_empty() {
            return Err(LoaderError::Generic(
                "shared backtrace rows require module ranges for atomic publication".into(),
            ));
        }
        let _publication = backtrace_cfi_publication_guard(true)?;
        self.sync_shared_backtrace_row_state()?;
        for (cookie, range) in ranges.iter().copied() {
            if self.backtrace_module_row_cookies.contains(&cookie) {
                continue;
            }

            let row_start = usize::try_from(range.row_start).map_err(|_| {
                LoaderError::Generic(format!(
                    "Invalid row_start for module cookie 0x{cookie:016x}: {}",
                    range.row_start
                ))
            })?;
            let row_end = usize::try_from(range.row_end).map_err(|_| {
                LoaderError::Generic(format!(
                    "Invalid row_end for module cookie 0x{cookie:016x}: {}",
                    range.row_end
                ))
            })?;
            if row_start > row_end || row_end > rows.len() {
                return Err(LoaderError::Generic(format!(
                    "Invalid bt row range for module cookie 0x{cookie:016x}: \
                     {}..{} with {} rows",
                    range.row_start,
                    range.row_end,
                    rows.len()
                )));
            }

            self.append_backtrace_unwind_rows_for_module_after_sync(
                cookie,
                &rows[row_start..row_end],
            )?;
        }

        self.timings.cfi = started.elapsed();
        Ok(())
    }

    pub fn populate_backtrace_unwind_rows(&mut self, rows: &[BacktraceUnwindRow]) -> Result<()> {
        if self.shared_backtrace_maps {
            return Err(LoaderError::Generic(
                "use combined row and range publication for shared backtrace maps".into(),
            ));
        }
        if rows.is_empty() {
            return Ok(());
        }

        let Some(map) = self.bpf.map_mut("bt_unwind_rows") else {
            return Err(LoaderError::MapNotFound("bt_unwind_rows".to_string()));
        };
        let mut array: Array<_, BacktraceUnwindRow> = map.try_into().map_err(|e| {
            LoaderError::Generic(format!("Failed to convert bt_unwind_rows map: {e}"))
        })?;
        let populate_started_at = Instant::now();
        write_unwind_rows(&mut array, 0, rows)?;
        self.backtrace_unwind_row_count = self.backtrace_unwind_row_count.max(rows.len() as u32);
        info!(
            rows = rows.len(),
            capacity = array.len(),
            row_size = BACKTRACE_UNWIND_ROW_SIZE,
            elapsed_ms = populate_started_at.elapsed().as_millis(),
            "Loaded DWARF unwind rows for bt"
        );
        if log_enabled!(LogLevel::Debug) {
            log_backtrace_unwind_row_samples(&array, rows)?;
        }
        Ok(())
    }

    pub fn populate_backtrace_module_row_ranges(
        &mut self,
        ranges: &[(u64, BacktraceModuleRowRange)],
    ) -> Result<()> {
        if self.shared_backtrace_maps {
            return Err(LoaderError::Generic(
                "use combined row and range publication for shared backtrace maps".into(),
            ));
        }
        if ranges.is_empty() {
            return Ok(());
        }

        let Some(map) = self.bpf.map_mut("bt_module_row_ranges") else {
            return Err(LoaderError::MapNotFound("bt_module_row_ranges".to_string()));
        };
        let mut hash: AyaHashMap<_, u64, BacktraceModuleRowRange> =
            map.try_into().map_err(|e| {
                LoaderError::Generic(format!("Failed to convert bt_module_row_ranges map: {e}"))
            })?;
        let populate_started_at = Instant::now();
        for (cookie, range) in ranges.iter().copied() {
            hash.insert(&cookie, &range, 0).map_err(|e| {
                LoaderError::Generic(format!(
                    "Failed to set bt module row range for cookie 0x{cookie:016x}: {e}"
                ))
            })?;
            self.backtrace_module_row_cookies.insert(cookie);
            self.backtrace_unwind_row_count = self.backtrace_unwind_row_count.max(range.row_end);
        }
        info!(
            modules = ranges.len(),
            elapsed_ms = populate_started_at.elapsed().as_millis(),
            "Loaded DWARF unwind row ranges for bt"
        );
        Ok(())
    }

    pub fn append_backtrace_unwind_rows_for_module(
        &mut self,
        cookie: u64,
        rows: &[BacktraceUnwindRow],
    ) -> Result<Option<BacktraceModuleRowRange>> {
        let _publication = backtrace_cfi_publication_guard(self.shared_backtrace_maps)?;
        if self.shared_backtrace_maps {
            self.sync_shared_backtrace_row_state()?;
        }
        self.append_backtrace_unwind_rows_for_module_after_sync(cookie, rows)
    }

    fn append_backtrace_unwind_rows_for_module_after_sync(
        &mut self,
        cookie: u64,
        rows: &[BacktraceUnwindRow],
    ) -> Result<Option<BacktraceModuleRowRange>> {
        if rows.is_empty() || self.backtrace_module_row_cookies.contains(&cookie) {
            return Ok(None);
        }

        if self.bpf.map("bt_unwind_rows").is_none()
            || self.bpf.map("bt_module_row_ranges").is_none()
        {
            return Ok(None);
        }

        let Some(map) = self.bpf.map_mut("bt_unwind_rows") else {
            return Ok(None);
        };
        let mut array: Array<_, BacktraceUnwindRow> = map.try_into().map_err(|e| {
            LoaderError::Generic(format!("Failed to convert bt_unwind_rows map: {e}"))
        })?;
        let start = self.backtrace_unwind_row_count;
        let retained_count = backtrace_rows_that_fit(start, array.len(), rows.len());
        if retained_count == 0 {
            warn!(
                cookie = format_args!("0x{cookie:016x}"),
                requested_rows = rows.len(),
                capacity = array.len(),
                "No bt unwind row capacity remains for runtime module"
            );
            return Ok(None);
        }
        if retained_count < rows.len() {
            warn!(
                cookie = format_args!("0x{cookie:016x}"),
                requested_rows = rows.len(),
                retained_rows = retained_count,
                capacity = array.len(),
                "Truncating runtime module unwind rows to remaining bt map capacity"
            );
        }
        let retained_rows = &rows[..retained_count];
        let row_count = u32::try_from(retained_count).map_err(|_| {
            LoaderError::Generic(format!(
                "Too many unwind rows for module cookie 0x{cookie:016x}: {retained_count}"
            ))
        })?;
        let end = start.checked_add(row_count).ok_or_else(|| {
            LoaderError::Generic(format!(
                "Unwind row index overflow for module cookie 0x{cookie:016x}"
            ))
        })?;

        write_unwind_rows(&mut array, start, retained_rows)?;

        let range = BacktraceModuleRowRange {
            row_start: start,
            row_end: end,
        };
        let Some(map) = self.bpf.map_mut("bt_module_row_ranges") else {
            return Ok(None);
        };
        let mut hash: AyaHashMap<_, u64, BacktraceModuleRowRange> =
            map.try_into().map_err(|e| {
                LoaderError::Generic(format!("Failed to convert bt_module_row_ranges map: {e}"))
            })?;
        hash.insert(&cookie, &range, 0).map_err(|e| {
            LoaderError::Generic(format!(
                "Failed to append bt module row range for cookie 0x{cookie:016x}: {e}"
            ))
        })?;

        self.backtrace_unwind_row_count = end;
        self.backtrace_module_row_cookies.insert(cookie);
        debug!(
            cookie = format_args!("0x{cookie:016x}"),
            rows = retained_rows.len(),
            row_start = range.row_start,
            row_end = range.row_end,
            "Appended DWARF unwind rows for bt module"
        );

        Ok(Some(range))
    }

    pub fn append_backtrace_unwind_rows_for_modules(
        &mut self,
        modules: &[(u64, Vec<BacktraceUnwindRow>)],
    ) -> Result<BacktraceUnwindRowsAppendStats> {
        let _publication = backtrace_cfi_publication_guard(self.shared_backtrace_maps)?;
        let mut stats = BacktraceUnwindRowsAppendStats::default();
        if self.shared_backtrace_maps {
            self.sync_shared_backtrace_row_state()?;
        }
        for (cookie, rows) in modules {
            if let Some(range) =
                self.append_backtrace_unwind_rows_for_module_after_sync(*cookie, rows)?
            {
                stats.modules += 1;
                stats.rows += range.row_end.saturating_sub(range.row_start) as usize;
            }
        }
        Ok(stats)
    }

    // ============================================================================
    // Information and Debugging
    // ============================================================================

    /// Get information about loaded maps
    pub fn get_map_info(&self) -> Vec<String> {
        self.bpf
            .maps()
            .map(|(name, _map)| format!("Map: {name}"))
            .collect()
    }

    /// Get information about loaded programs
    pub fn get_program_info(&self) -> Vec<String> {
        self.bpf
            .programs()
            .map(|(name, _prog)| format!("Program: {name}"))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unwind_rows_replay_the_entire_incomplete_batch_and_tail() {
        let rows = vec![BacktraceUnwindRow::default(); 2051];
        for incomplete in [None, Some(17)] {
            let mut calls = 0;
            let (start, remaining) = batch_unwind_rows(7, &rows, |keys, batch| {
                assert_eq!(keys.len(), batch.len());
                assert_eq!(keys[0], 7 + 1024 * calls);
                calls += 1;
                if calls == 1 {
                    Some(1024)
                } else {
                    incomplete
                }
            });
            assert_eq!(calls, 2);
            assert_eq!(start, 1031);
            assert!(std::ptr::eq(remaining, &rows[1024..]));
        }
    }

    #[test]
    fn perf_drain_shares_batch_before_draining_surplus() {
        let mut next_cpu = 0;
        let readable_indices: Vec<_> = round_robin_cpu_indices(3, next_cpu).collect();
        let mut calls = Vec::new();
        let mut samples_by_cpu = [0usize; 3];

        let made_progress = drain_perf_cpu_indices_fairly(
            3,
            &readable_indices,
            &mut next_cpu,
            MAX_EVENTS_PER_WAIT,
            |index, limit| {
                calls.push((index, limit));
                samples_by_cpu[index] += limit;
                Ok::<_, ()>(PerfDrainStats {
                    samples_read: limit,
                    events_produced: limit,
                })
            },
        )
        .expect("simulated perf drain should succeed");

        assert!(made_progress);
        assert_eq!(calls, [(0, 42), (1, 42), (2, 42), (0, 2)]);
        assert_eq!(samples_by_cpu, [44, 42, 42]);
        assert_eq!(next_cpu, 1);

        let readable_indices: Vec<_> = round_robin_cpu_indices(3, next_cpu).collect();
        calls.clear();
        samples_by_cpu.fill(0);
        drain_perf_cpu_indices_fairly(
            3,
            &readable_indices,
            &mut next_cpu,
            MAX_EVENTS_PER_WAIT,
            |index, limit| {
                calls.push((index, limit));
                samples_by_cpu[index] += limit;
                Ok::<_, ()>(PerfDrainStats {
                    samples_read: limit,
                    events_produced: limit,
                })
            },
        )
        .expect("simulated perf drain should succeed");

        assert_eq!(calls, [(1, 42), (2, 42), (0, 42), (1, 2)]);
        assert_eq!(samples_by_cpu, [42, 44, 42]);
        assert_eq!(next_cpu, 2);
    }

    #[test]
    fn perf_drain_continues_after_batch_when_cpus_outnumber_capacity() {
        let cpu_count = 200;
        let mut next_cpu = 0;
        let mut samples_by_cpu = vec![0usize; cpu_count];

        for _ in 0..2 {
            let readable_indices: Vec<_> = round_robin_cpu_indices(cpu_count, next_cpu).collect();
            drain_perf_cpu_indices_fairly(
                cpu_count,
                &readable_indices,
                &mut next_cpu,
                MAX_EVENTS_PER_WAIT,
                |index, limit| {
                    samples_by_cpu[index] += limit;
                    Ok::<_, ()>(PerfDrainStats {
                        samples_read: limit,
                        events_produced: limit,
                    })
                },
            )
            .expect("simulated perf drain should succeed");
        }

        assert!(samples_by_cpu.iter().all(|&samples| samples > 0));
        assert_eq!(next_cpu, 56);
    }

    #[test]
    fn perf_drain_preserves_per_cpu_sample_limit_across_passes() {
        let mut next_cpu = 0;
        let readable_indices = [0];
        let mut samples_read = 0;

        drain_perf_cpu_indices_fairly(
            1,
            &readable_indices,
            &mut next_cpu,
            MAX_EVENTS_PER_WAIT,
            |_index, limit| {
                samples_read += limit;
                Ok::<_, ()>(PerfDrainStats {
                    samples_read: limit,
                    events_produced: limit,
                })
            },
        )
        .expect("simulated perf drain should succeed");

        assert_eq!(samples_read, PERF_READ_BATCH_SIZE);
    }

    #[test]
    fn runtime_backtrace_rows_are_bounded_by_remaining_capacity() {
        assert_eq!(backtrace_rows_that_fit(10, 16, 20), 6);
        assert_eq!(backtrace_rows_that_fit(16, 16, 20), 0);
        assert_eq!(backtrace_rows_that_fit(20, 16, 20), 0);
    }
}
