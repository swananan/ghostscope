use ghostscope_dwarf::{
    DwarfAnalyzer, FunctionParameter, LoadedModuleRuntimeInfo, ModuleAddress, PcContext,
};
#[cfg(test)]
use ghostscope_process::ProcessManager;
use ghostscope_process::ProcessManagerSnapshot;
use ghostscope_protocol::trace_event::{
    BacktraceStatus, BACKTRACE_FLAG_FULL, BACKTRACE_FLAG_INLINE, BACKTRACE_FLAG_RAW,
};
use ghostscope_protocol::{ParsedBacktraceFrame, ParsedInstruction, ParsedTraceEvent};
use ghostscope_ui::{BacktraceDisplay, BacktraceDisplayFrame, TraceDisplayItem, UiTraceEvent};
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::path::{Path, PathBuf};

const FRAME_RENDER_CACHE_MAX_ENTRIES: usize = 16_384;
// Keep at most 16 MiB of plain frame payloads. Long signatures and inline
// chains still render in full, but never occupy an unbounded cache slot.
const MAX_PLAIN_FRAME_BYTES: usize = 1024;
const STATUS_CACHE_MAX_ENTRIES: usize = 4_096;

#[derive(Clone)]
struct ResolvedFrameModule {
    module_path: PathBuf,
    cookie: u64,
    pc: u64,
}

struct FrameContext<'a> {
    coordinator: &'a ProcessManagerSnapshot,
    analyzer: Option<&'a DwarfAnalyzer>,
    pids: &'a [u32],
    flags: u8,
}

#[derive(Debug)]
pub struct BacktraceRenderer {
    prepared_symbols: HashMap<u64, crate::bundle::SymbolTable>,
    frame_display_cache: SimpleCache<FrameRenderCacheKey, CachedFrame>,
    status_cache: SimpleCache<StatusCacheKey, BacktraceStatus>,
}

impl Default for BacktraceRenderer {
    fn default() -> Self {
        Self {
            prepared_symbols: HashMap::new(),
            frame_display_cache: SimpleCache::new(FRAME_RENDER_CACHE_MAX_ENTRIES),
            status_cache: SimpleCache::new(STATUS_CACHE_MAX_ENTRIES),
        }
    }
}

#[derive(Debug)]
struct SimpleCache<K, V> {
    entries: HashMap<K, V>,
    insertion_order: VecDeque<K>,
    max_entries: usize,
}

impl<K, V> SimpleCache<K, V>
where
    K: Clone + Eq + Hash,
{
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            insertion_order: VecDeque::new(),
            max_entries,
        }
    }

    fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key)
    }

    fn insert(&mut self, key: K, value: V) {
        if self.max_entries == 0 {
            return;
        }
        if self.entries.insert(key.clone(), value).is_some() {
            return;
        }

        self.insertion_order.push_back(key);
        while self.entries.len() > self.max_entries {
            let Some(oldest) = self.insertion_order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PidCacheKey {
    first: u32,
    second: u32,
    third: u32,
    len: u8,
}

impl PidCacheKey {
    fn from_pids(pids: &[u32]) -> Self {
        Self {
            first: pids.first().copied().unwrap_or_default(),
            second: pids.get(1).copied().unwrap_or_default(),
            third: pids.get(2).copied().unwrap_or_default(),
            len: pids.len().min(3) as u8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FrameRenderCacheKey {
    mapping_generation: u64,
    pids: PidCacheKey,
    analyzer_present: bool,
    index: u16,
    flags: u8,
    module_cookie: u64,
    pc: u64,
    raw_ip: u64,
    frame_flags: u16,
    pc_is_normalized: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct StatusCacheKey {
    mapping_generation: u64,
    pids: PidCacheKey,
    analyzer_present: bool,
    module_cookie: u64,
    pc: u64,
    raw_ip: u64,
    frame_flags: u16,
    status: u8,
    error_code: u16,
}

// A session uses one output format. Keep just that representation under the
// existing mapping-aware key, with the same FIFO lifetime in either mode.
#[derive(Debug)]
enum CachedFrame {
    Structured(Vec<BacktraceDisplayFrame>),
    Plain(Box<[u8]>),
}

enum RenderOutput<'a, T> {
    Structured(&'a mut Vec<T>),
    Plain(&'a mut Vec<u8>),
}

fn append_line(output: &mut Vec<u8>, line: &str) {
    output.extend_from_slice(line.as_bytes());
    output.push(b'\n');
}

impl BacktraceRenderer {
    pub fn with_prepared_symbols(symbols: HashMap<u64, crate::bundle::SymbolTable>) -> Self {
        Self {
            prepared_symbols: symbols,
            ..Self::default()
        }
    }

    pub fn render_event_for_tui(
        &mut self,
        event: &ParsedTraceEvent,
        analyzer: Option<&DwarfAnalyzer>,
        coordinator: &ProcessManagerSnapshot,
        proc_pid_hint: Option<u32>,
    ) -> UiTraceEvent {
        let mut items = Vec::new();
        self.render_event(
            event,
            analyzer,
            coordinator,
            proc_pid_hint,
            RenderOutput::Structured(&mut items),
        );

        let execution_status = event.instructions.iter().rev().find_map(|instruction| {
            if let ParsedInstruction::EndInstruction {
                execution_status, ..
            } = instruction
            {
                Some(*execution_status)
            } else {
                None
            }
        });

        UiTraceEvent {
            trace_id: event.trace_id,
            timestamp: event.timestamp,
            pid: event.pid,
            tid: event.tid,
            items,
            execution_status,
        }
    }

    pub(crate) fn write_plain_event(
        &mut self,
        event: &ParsedTraceEvent,
        analyzer: Option<&DwarfAnalyzer>,
        coordinator: &ProcessManagerSnapshot,
        proc_pid_hint: Option<u32>,
        output: &mut Vec<u8>,
    ) {
        self.render_event(
            event,
            analyzer,
            coordinator,
            proc_pid_hint,
            RenderOutput::Plain(output),
        );
    }

    fn render_event(
        &mut self,
        event: &ParsedTraceEvent,
        analyzer: Option<&DwarfAnalyzer>,
        coordinator: &ProcessManagerSnapshot,
        proc_pid_hint: Option<u32>,
        mut output: RenderOutput<'_, TraceDisplayItem>,
    ) {
        let mut text_chunk = Vec::new();
        for instruction in &event.instructions {
            let ParsedInstruction::Backtrace {
                requested_depth,
                flags,
                status,
                error_code,
                frames,
            } = instruction
            else {
                text_chunk.push(instruction.clone());
                continue;
            };
            flush_text_chunk(event, &mut text_chunk, &mut output);
            let pids = candidate_pids(event.pid, proc_pid_hint, coordinator);
            let mut backtrace = BacktraceDisplay {
                requested_depth: *requested_depth,
                physical_frame_count: frames.len(),
                status: self.display_backtrace_status(
                    *status,
                    *error_code,
                    frames,
                    analyzer,
                    coordinator,
                    &pids,
                ),
                error_code: *error_code,
                raw: (*flags & BACKTRACE_FLAG_RAW) != 0,
                frames: Vec::new(),
            };
            let mut frame_output = match &mut output {
                RenderOutput::Plain(bytes) => {
                    append_line(bytes, &backtrace.header_text());
                    RenderOutput::Plain(bytes)
                }
                RenderOutput::Structured(_) => RenderOutput::Structured(&mut backtrace.frames),
            };
            let context = FrameContext {
                coordinator,
                analyzer,
                pids: &pids,
                flags: *flags,
            };
            for (index, frame) in frames.iter().enumerate() {
                let normalized = backtrace_frame_pc_is_normalized(*status, index, frames.len());
                self.render_frame(&context, index, frame, normalized, &mut frame_output);
            }
            match &mut output {
                RenderOutput::Plain(bytes) => {
                    if let Some(stop) = backtrace.stopped_text() {
                        append_line(bytes, &stop);
                    }
                }
                RenderOutput::Structured(items) => {
                    items.push(TraceDisplayItem::Backtrace(backtrace))
                }
            }
        }
        flush_text_chunk(event, &mut text_chunk, &mut output);
    }

    fn render_frame(
        &mut self,
        context: &FrameContext<'_>,
        index: usize,
        frame: &ParsedBacktraceFrame,
        pc_is_normalized: bool,
        output: &mut RenderOutput<'_, BacktraceDisplayFrame>,
    ) {
        let FrameContext {
            coordinator,
            analyzer,
            pids,
            flags,
        } = *context;
        let key = FrameRenderCacheKey {
            mapping_generation: coordinator.generation(),
            pids: PidCacheKey::from_pids(pids),
            analyzer_present: analyzer.is_some(),
            index: index.min(u16::MAX as usize) as u16,
            flags,
            module_cookie: frame.module_cookie,
            pc: frame.pc,
            raw_ip: frame.raw_ip,
            frame_flags: frame.flags,
            pc_is_normalized,
        };
        match (&mut *output, self.frame_display_cache.get(&key)) {
            (RenderOutput::Plain(bytes), Some(CachedFrame::Plain(lines))) => {
                bytes.extend_from_slice(lines);
                return;
            }
            (RenderOutput::Structured(frames), Some(CachedFrame::Structured(cached))) => {
                frames.extend_from_slice(cached);
                return;
            }
            _ => {}
        }

        // Unresolved frames must be retried when module data becomes available.
        let module = resolve_frame_module(coordinator, analyzer, pids, frame, pc_is_normalized);
        let display = self.display_frame(index, frame, flags, analyzer, module.as_ref());
        match output {
            RenderOutput::Plain(bytes) => {
                let start = bytes.len();
                for frame in display {
                    append_line(bytes, &frame.to_formatted_output());
                }
                let lines = &bytes[start..];
                if module.is_some() && lines.len() <= MAX_PLAIN_FRAME_BYTES {
                    self.frame_display_cache
                        .insert(key, CachedFrame::Plain(lines.into()));
                }
            }
            RenderOutput::Structured(frames) => {
                if module.is_some() {
                    self.frame_display_cache
                        .insert(key, CachedFrame::Structured(display.clone()));
                }
                frames.extend(display);
            }
        }
    }

    fn display_backtrace_status(
        &mut self,
        status: BacktraceStatus,
        error_code: u16,
        frames: &[ParsedBacktraceFrame],
        analyzer: Option<&DwarfAnalyzer>,
        coordinator: &ProcessManagerSnapshot,
        pids: &[u32],
    ) -> BacktraceStatus {
        if !matches!(
            status,
            BacktraceStatus::UnsupportedCfi | BacktraceStatus::NoUnwindRowsForPc
        ) {
            return status;
        }

        let Some(analyzer) = analyzer else {
            return status;
        };
        let Some(last_frame) = frames.last() else {
            return status;
        };

        let cache_key = StatusCacheKey {
            mapping_generation: coordinator.generation(),
            pids: PidCacheKey::from_pids(pids),
            analyzer_present: true,
            module_cookie: last_frame.module_cookie,
            pc: last_frame.pc,
            raw_ip: last_frame.raw_ip,
            frame_flags: last_frame.flags,
            status: status as u8,
            error_code,
        };
        if let Some(&cached) = self.status_cache.get(&cache_key) {
            return cached;
        }

        let pc_is_normalized =
            backtrace_frame_pc_is_normalized(status, frames.len() - 1, frames.len());
        let Some(module) = resolve_frame_module(
            coordinator,
            Some(analyzer),
            pids,
            last_frame,
            pc_is_normalized,
        ) else {
            return status;
        };

        let display_status = if is_process_entry_frame(analyzer, &module.module_path, module.pc) {
            BacktraceStatus::Complete
        } else {
            status
        };
        self.status_cache.insert(cache_key, display_status);
        display_status
    }

    fn display_frame(
        &self,
        index: usize,
        frame: &ParsedBacktraceFrame,
        flags: u8,
        analyzer: Option<&DwarfAnalyzer>,
        module: Option<&ResolvedFrameModule>,
    ) -> Vec<BacktraceDisplayFrame> {
        let raw = (flags & BACKTRACE_FLAG_RAW) != 0;
        let full = (flags & BACKTRACE_FLAG_FULL) != 0;
        let inline = (flags & BACKTRACE_FLAG_INLINE) != 0;
        let frame_pc = module.map(|module| module.pc).unwrap_or(frame.pc);
        let lookup_pc = if index == 0 {
            frame_pc
        } else {
            frame_pc.saturating_sub(1)
        };

        if raw {
            return vec![raw_display_frame(index, frame, module, true)];
        }

        if let Some(module) = module {
            if let Some(frame) = self
                .prepared_symbols
                .get(&module.cookie)
                .and_then(|symbols| symbols.lookup(lookup_pc, full))
            {
                let info = frame.signature;
                let module_text = format_module_offset(&module.module_path, frame_pc);
                let make_frame = |function, location, parameters, inline| BacktraceDisplayFrame {
                    index,
                    inline,
                    function,
                    parameters,
                    address: None,
                    location,
                    module: module_text.clone(),
                    raw_ip: None,
                    cookie: None,
                    flags: None,
                };
                let mut frames = Vec::new();
                if inline {
                    for frame in &info.inline_frames {
                        if frame.function.is_some() {
                            frames.push(make_frame(
                                frame.function.clone(),
                                frame.location.as_ref().map(format_prepared_line_info),
                                Vec::new(),
                                true,
                            ));
                        }
                    }
                }
                frames.push(make_frame(
                    info.function.clone(),
                    frame
                        .location
                        .map(|(file, line, column)| format_source_coordinates(file, line, column)),
                    info.parameters.iter().map(format_parameter).collect(),
                    false,
                ));
                return frames;
            }
        }

        let resolved = analyzer.zip(module).and_then(|(analyzer, module)| {
            let address = ModuleAddress::new(module.module_path.clone(), lookup_pc);
            analyzer.resolve_pc_for_display(&address, full).ok()
        });

        let Some(ctx) = resolved else {
            if let Some(function) = analyzer.zip(module).and_then(|(analyzer, module)| {
                analyzer.find_runtime_function_name_for_display(module.cookie, lookup_pc, full)
            }) {
                let module_text = module
                    .map(|module| format_module_offset(&module.module_path, frame_pc))
                    .unwrap_or_else(|| format!("0x{:x}", frame.pc));
                return vec![BacktraceDisplayFrame {
                    index,
                    inline: false,
                    function: Some(function),
                    parameters: Vec::new(),
                    address: None,
                    location: None,
                    module: module_text,
                    raw_ip: None,
                    cookie: None,
                    flags: None,
                }];
            }
            return vec![raw_display_frame(index, frame, module, false)];
        };

        let module_text = module
            .map(|module| format_module_offset(&module.module_path, frame_pc))
            .unwrap_or_else(|| format!("0x{:x}", frame.pc));

        let mut display_frames = Vec::new();
        if inline {
            for inline_frame in &ctx.inline_chain {
                if let Some(name) = &inline_frame.function_name {
                    display_frames.push(BacktraceDisplayFrame {
                        index,
                        inline: true,
                        function: Some(name.clone()),
                        parameters: Vec::new(),
                        address: None,
                        location: inline_frame.call_site.as_ref().map(format_line_info),
                        module: module_text.clone(),
                        raw_ip: None,
                        cookie: None,
                        flags: None,
                    });
                }
            }
        }

        display_frames.push(BacktraceDisplayFrame {
            index,
            inline: false,
            function: Some(
                ctx.function_name
                    .clone()
                    .unwrap_or_else(|| "<unknown function>".to_string()),
            ),
            parameters: analyzer
                .map(|analyzer| format_function_parameters(analyzer, &ctx))
                .unwrap_or_default(),
            address: None,
            location: ctx.line.as_ref().map(format_line_info),
            module: module_text,
            raw_ip: None,
            cookie: None,
            flags: None,
        });

        display_frames
    }
}

fn flush_text_chunk(
    event: &ParsedTraceEvent,
    text_chunk: &mut Vec<ParsedInstruction>,
    output: &mut RenderOutput<'_, TraceDisplayItem>,
) {
    if text_chunk.is_empty() {
        return;
    }

    let chunk_event = ParsedTraceEvent {
        generation: event.generation,
        trace_id: event.trace_id,
        timestamp: event.timestamp,
        pid: event.pid,
        tid: event.tid,
        instructions: std::mem::take(text_chunk),
    };
    let chunk = UiTraceEvent::from_protocol_event(&chunk_event);
    match output {
        RenderOutput::Structured(items) => items.extend(chunk.items),
        RenderOutput::Plain(bytes) => {
            for line in chunk.to_formatted_output() {
                append_line(bytes, &line);
            }
        }
    }
}

fn is_process_entry_frame(
    analyzer: &DwarfAnalyzer,
    module_path: impl AsRef<Path>,
    pc: u64,
) -> bool {
    let module_path = module_path.as_ref();
    if let Some(entry) = analyzer.module_entry_address(module_path) {
        if pc >= entry && pc < entry.saturating_add(0x100) {
            return true;
        }
    }

    analyzer
        .lookup_function_addresses("_start")
        .into_iter()
        .any(|start| {
            start.module_path.as_path() == module_path
                && pc >= start.address
                && pc < start.address.saturating_add(0x100)
        })
}

fn candidate_pids(
    event_pid: u32,
    proc_pid_hint: Option<u32>,
    coordinator: &ProcessManagerSnapshot,
) -> Vec<u32> {
    coordinator.candidate_proc_pids_for_runtime_pid(event_pid, proc_pid_hint)
}

fn resolve_frame_module(
    coordinator: &ProcessManagerSnapshot,
    analyzer: Option<&DwarfAnalyzer>,
    pids: &[u32],
    frame: &ParsedBacktraceFrame,
    pc_is_normalized: bool,
) -> Option<ResolvedFrameModule> {
    for pid in pids {
        if let Some(entries) = coordinator.cached_offsets_with_paths_for_pid(*pid) {
            if let Some(entry) = entries.iter().find(|entry| {
                frame.raw_ip >= entry.base && frame.raw_ip < entry.base.saturating_add(entry.size)
            }) {
                return Some(ResolvedFrameModule {
                    module_path: PathBuf::from(&entry.module_path),
                    cookie: entry.cookie,
                    pc: frame.raw_ip.saturating_sub(entry.offsets.text),
                });
            }
            if let Some(entry) = entries
                .iter()
                .find(|entry| entry.cookie == frame.module_cookie && frame.pc < entry.size)
            {
                return Some(ResolvedFrameModule {
                    module_path: PathBuf::from(&entry.module_path),
                    cookie: entry.cookie,
                    pc: frame.pc,
                });
            }
        }
    }
    resolve_frame_module_from_analyzer(analyzer, frame, pc_is_normalized)
}

fn resolve_frame_module_from_analyzer(
    analyzer: Option<&DwarfAnalyzer>,
    frame: &ParsedBacktraceFrame,
    pc_is_normalized: bool,
) -> Option<ResolvedFrameModule> {
    let analyzer = analyzer?;
    analyzer
        .loaded_module_runtime_info()
        .into_iter()
        .find_map(|module| {
            let module_path = module.module_path.to_string_lossy();
            let cookie = ghostscope_compiler::module_cookie_for_path(&module_path);
            if cookie != frame.module_cookie {
                return None;
            }
            let pc = analyzer_module_pc(&module, frame, pc_is_normalized)?;
            Some(ResolvedFrameModule {
                module_path: module.module_path,
                cookie,
                pc,
            })
        })
}

fn backtrace_frame_pc_is_normalized(
    status: BacktraceStatus,
    frame_index: usize,
    frame_count: usize,
) -> bool {
    // OffsetsUnavailable describes the final stopping frame. Earlier frames
    // were normalized before the unwinder reached the missing mapping.
    status != BacktraceStatus::OffsetsUnavailable || frame_index < frame_count.saturating_sub(1)
}

fn analyzer_module_pc(
    module: &LoadedModuleRuntimeInfo,
    frame: &ParsedBacktraceFrame,
    pc_is_normalized: bool,
) -> Option<u64> {
    // A path-only analyzer has no runtime bias with which to normalize an
    // offsets-unavailable frame. Equality between raw_ip and pc cannot make
    // that distinction because a non-PIE ET_EXEC legitimately has zero bias.
    if !pc_is_normalized && module.loaded_address.is_none() {
        return None;
    }
    if module.size != 0 && frame.pc >= module.size {
        return None;
    }
    Some(frame.pc)
}

fn raw_display_frame(
    index: usize,
    frame: &ParsedBacktraceFrame,
    module: Option<&ResolvedFrameModule>,
    include_metadata: bool,
) -> BacktraceDisplayFrame {
    let pc = module.map(|module| module.pc).unwrap_or(frame.pc);
    let module_text = module
        .map(|module| format_module_offset(&module.module_path, pc))
        .unwrap_or_else(|| format!("0x{:x}", frame.pc));
    let cookie = include_metadata.then(|| {
        module
            .map(|module| module.cookie)
            .unwrap_or(frame.module_cookie)
    });

    BacktraceDisplayFrame {
        index,
        inline: false,
        function: None,
        parameters: Vec::new(),
        address: Some(format!("0x{pc:x}")),
        location: None,
        module: module_text,
        raw_ip: include_metadata.then_some(frame.raw_ip),
        cookie,
        flags: (include_metadata && frame.flags != 0).then_some(frame.flags),
    }
}

fn format_prepared_line_info(line: &ghostscope_dwarf::PreparedSourceLocation) -> String {
    format_source_coordinates(&line.file_path, line.line_number, line.column)
}

fn format_line_info(line: &ghostscope_dwarf::PcLineInfo) -> String {
    format_source_coordinates(&line.file_path, line.line_number, line.column)
}

fn format_source_coordinates(file: &str, line: u32, column: Option<u32>) -> String {
    match column {
        Some(column) => format!("{file}:{line}:{column}"),
        None => format!("{file}:{line}"),
    }
}

fn format_function_parameters(analyzer: &DwarfAnalyzer, ctx: &PcContext) -> Vec<String> {
    let Ok(mut parameters) = analyzer.function_parameters(ctx) else {
        return Vec::new();
    };
    parameters.retain(|parameter| !parameter.is_artificial);
    parameters.dedup_by(|a, b| a.name == b.name && a.type_name == b.type_name);
    parameters.iter().map(format_parameter).collect::<Vec<_>>()
}

fn format_parameter(parameter: &FunctionParameter) -> String {
    let type_name = normalize_signature_type(&parameter.type_name);
    let name = parameter.name.trim();
    if type_name.is_empty() || type_name == "unknown" {
        return name.to_string();
    }
    if name.is_empty() {
        return type_name;
    }
    format!("{type_name} {name}")
}

fn normalize_signature_type(type_name: &str) -> String {
    type_name.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn format_module_offset(module_path: impl AsRef<Path>, pc: u64) -> String {
    let module_path = module_path.as_ref();
    let name = module_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_else(|| module_path.to_str().unwrap_or("<unknown>"));
    format!("{name}+0x{pc:x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghostscope_protocol::trace_event::BacktraceStatus;

    #[test]
    fn renders_raw_backtrace_without_dwarf_context() {
        let event = ParsedTraceEvent {
            generation: 0,
            trace_id: 1,
            timestamp: 0,
            pid: 10,
            tid: 11,
            instructions: vec![
                ParsedInstruction::PrintString {
                    content: "before".to_string(),
                },
                ParsedInstruction::Backtrace {
                    requested_depth: 3,
                    flags: BACKTRACE_FLAG_RAW,
                    status: BacktraceStatus::UnsupportedCfi,
                    error_code: 0,
                    frames: vec![ParsedBacktraceFrame {
                        module_cookie: 0x1234,
                        pc: 0x5678,
                        raw_ip: 0x7fff_0000_5678,
                        flags: 0,
                    }],
                },
                ParsedInstruction::PrintString {
                    content: "after".to_string(),
                },
            ],
        };
        let coordinator = ProcessManager::new();
        let snapshot = coordinator.snapshot_reader().load();
        let mut bytes = Vec::new();
        let mut renderer = BacktraceRenderer::default();
        renderer.write_plain_event(&event, None, &snapshot, None, &mut bytes);
        assert!(renderer.frame_display_cache.entries.is_empty());
        let output: Vec<_> = std::str::from_utf8(&bytes).unwrap().lines().collect();

        assert_eq!(output[0], "before");
        assert_eq!(output[1], "backtrace: unsupported CFI, 1 frame (max 3)");
        assert!(output.iter().any(|line| line.contains("#0 0x5678")));
        assert!(output
            .iter()
            .any(|line| line.contains("stopped: unsupported CFI")));
        assert_eq!(output.last().copied(), Some("after"));
    }

    fn mapping(name: &str) -> ghostscope_process::PidOffsetsEntry {
        ghostscope_process::PidOffsetsEntry {
            module_path: name.into(),
            cookie: 7,
            offsets: ghostscope_process::SectionOffsets {
                text: 0x1000,
                ..Default::default()
            },
            base: 0x1000,
            size: 0x1000,
        }
    }

    fn backtrace_event(flags: u8) -> ParsedTraceEvent {
        ParsedTraceEvent {
            generation: 0,
            trace_id: 1,
            timestamp: 0,
            pid: 10,
            tid: 11,
            instructions: vec![ParsedInstruction::Backtrace {
                requested_depth: 3,
                flags,
                status: BacktraceStatus::Complete,
                error_code: 0,
                frames: vec![ParsedBacktraceFrame {
                    module_cookie: 7,
                    pc: 0x20,
                    raw_ip: 0x1020,
                    flags: 1,
                }],
            }],
        }
    }

    fn plain_output(
        renderer: &mut BacktraceRenderer,
        event: &ParsedTraceEvent,
        snapshot: &ProcessManagerSnapshot,
    ) -> String {
        let mut bytes = Vec::new();
        renderer.write_plain_event(event, None, snapshot, None, &mut bytes);
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn plain_cache_matches_structured_output_for_mixed_inline_and_raw_frames() {
        let mut manager = ProcessManager::new();
        assert!(manager.apply_runtime_pid_snapshot(10, None, &[mapping("demo")]));
        let snapshot = manager.snapshot_reader().load();
        let symbols = serde_json::from_value(serde_json::json!({
            "files": ["demo.c"],
            "signatures": [{
                "function": "outer",
                "parameters": [{"type_name":"int", "name":"n", "is_artificial":false}],
                "inline_frames": [{"function":"inner", "location": null}]
            }],
            "ranges": [{"start": 16, "end": 48, "short": [0, [0, 42, 2]]}]
        }))
        .unwrap();
        let mut renderer = BacktraceRenderer::with_prepared_symbols(HashMap::from([(7, symbols)]));
        let mut event = backtrace_event(BACKTRACE_FLAG_FULL | BACKTRACE_FLAG_INLINE);
        event.instructions.insert(
            0,
            ParsedInstruction::PrintString {
                content: "before".into(),
            },
        );
        event
            .instructions
            .push(ParsedInstruction::PrintComplexFormat {
                formatted_output: "between".into(),
            });
        event
            .instructions
            .extend(backtrace_event(BACKTRACE_FLAG_RAW).instructions);
        event.instructions.push(ParsedInstruction::Backtrace {
            requested_depth: 3,
            flags: 0,
            status: BacktraceStatus::NoUnwindRowsForPc,
            error_code: 0,
            frames: vec![],
        });
        event.instructions.push(ParsedInstruction::PrintString {
            content: "after".into(),
        });

        let expected = renderer
            .render_event_for_tui(&event, None, &snapshot, None)
            .to_formatted_output()
            .join("\n")
            + "\n";
        assert!(expected
            .contains("  #0.inline inner at ?? [demo+0x20]\n  #0 outer(int n) at demo.c:42:2"));
        assert!(expected.contains("raw=0x1020 cookie=0x0000000000000007 flags=0x1\n"));
        assert!(expected.ends_with("stopped: no unwind rows for PC\nafter\n"));

        let mut bytes = Vec::new();
        for _ in 0..2 {
            renderer.write_plain_event(&event, None, &snapshot, None, &mut bytes);
        }
        assert_eq!(bytes, expected.repeat(2).as_bytes());
        assert_eq!(renderer.frame_display_cache.entries.len(), 2);
        assert!(renderer
            .frame_display_cache
            .entries
            .values()
            .all(|v| matches!(v, CachedFrame::Plain(_))));
        let structured = renderer.render_event_for_tui(&event, None, &snapshot, None);
        assert!(
            matches!(&structured.items[1], TraceDisplayItem::Backtrace(bt) if bt.frames.len() == 2)
        );
        assert_eq!(structured.to_formatted_output().join("\n") + "\n", expected);
    }

    #[test]
    fn plain_cache_tracks_mapping_generation_and_evicts_old_frames() {
        let mut renderer = BacktraceRenderer {
            frame_display_cache: SimpleCache::new(1),
            ..Default::default()
        };
        let mut manager = ProcessManager::new();
        let before = [mapping("old.so")];
        let after = [mapping("new.so")];
        let event = backtrace_event(BACKTRACE_FLAG_RAW);
        assert!(manager.apply_runtime_pid_snapshot(10, None, &before));
        let old = manager.snapshot_reader().load();
        let first = plain_output(&mut renderer, &event, &old);
        assert!(first.contains("[old.so+0x20]"));
        assert!(manager.apply_runtime_pid_snapshot(10, Some(&before), &after));
        let new = manager.snapshot_reader().load();
        assert_eq!(
            plain_output(&mut renderer, &event, &new),
            first.replace("old.so", "new.so")
        );
        let cache = &renderer.frame_display_cache;
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.insertion_order.len(), 1);
        assert_eq!(
            cache.insertion_order[0].mapping_generation,
            new.generation()
        );
    }

    #[test]
    fn plain_cache_skips_oversize_frames_without_truncating_them() {
        let mut manager = ProcessManager::new();
        let name = "x".repeat(MAX_PLAIN_FRAME_BYTES);
        assert!(manager.apply_runtime_pid_snapshot(10, None, &[mapping(&name)]));
        let mut renderer = BacktraceRenderer::default();
        let event = backtrace_event(BACKTRACE_FLAG_RAW);
        let text = plain_output(&mut renderer, &event, &manager.snapshot_reader().load());
        assert!(text.contains(&format!("[{name}+0x20]")));
        assert!(renderer.frame_display_cache.entries.is_empty());
    }

    #[test]
    fn normalized_zero_bias_frame_matches_path_only_executable() {
        let module = LoadedModuleRuntimeInfo {
            module_path: PathBuf::from("/tmp/non-pie-executable"),
            loaded_address: None,
            load_bias: None,
            size: 0,
        };
        let frame = ParsedBacktraceFrame {
            module_cookie: 0x1234,
            pc: 0x401000,
            raw_ip: 0x401000,
            flags: 0,
        };

        assert_eq!(analyzer_module_pc(&module, &frame, true), Some(frame.pc));
        assert_eq!(analyzer_module_pc(&module, &frame, false), None);
    }

    #[test]
    fn offsets_unavailable_marks_only_the_stopping_frame_as_unnormalized() {
        assert!(backtrace_frame_pc_is_normalized(
            BacktraceStatus::OffsetsUnavailable,
            0,
            2
        ));
        assert!(!backtrace_frame_pc_is_normalized(
            BacktraceStatus::OffsetsUnavailable,
            1,
            2
        ));
        assert!(backtrace_frame_pc_is_normalized(
            BacktraceStatus::Complete,
            0,
            1
        ));
    }

    #[test]
    fn candidate_pids_include_runtime_alias_before_event_pid() {
        let mut coordinator = ProcessManager::new();
        coordinator.record_runtime_pid_alias(4242, 42);
        let snapshot = coordinator.snapshot_reader().load();

        assert_eq!(candidate_pids(4242, None, &snapshot), vec![42, 4242]);
        assert_eq!(candidate_pids(4242, Some(7), &snapshot), vec![7, 42, 4242]);
        assert_eq!(
            PidCacheKey::from_pids(&[7, 42, 4242]),
            PidCacheKey {
                first: 7,
                second: 42,
                third: 4242,
                len: 3,
            }
        );
    }

    #[test]
    fn renders_backtrace_as_structured_tui_item() {
        let event = ParsedTraceEvent {
            generation: 0,
            trace_id: 1,
            timestamp: 0,
            pid: 10,
            tid: 11,
            instructions: vec![
                ParsedInstruction::PrintString {
                    content: "before".to_string(),
                },
                ParsedInstruction::Backtrace {
                    requested_depth: 3,
                    flags: BACKTRACE_FLAG_RAW,
                    status: BacktraceStatus::UnsupportedCfi,
                    error_code: 0,
                    frames: vec![ParsedBacktraceFrame {
                        module_cookie: 0x1234,
                        pc: 0x5678,
                        raw_ip: 0x7fff_0000_5678,
                        flags: 0,
                    }],
                },
                ParsedInstruction::PrintString {
                    content: "after".to_string(),
                },
            ],
        };
        let coordinator = ProcessManager::new();
        let snapshot = coordinator.snapshot_reader().load();
        let rendered =
            BacktraceRenderer::default().render_event_for_tui(&event, None, &snapshot, None);

        assert_eq!(rendered.items.len(), 3);
        assert!(matches!(
            &rendered.items[0],
            TraceDisplayItem::Text { content } if content == "before"
        ));
        let TraceDisplayItem::Backtrace(backtrace) = &rendered.items[1] else {
            panic!("expected structured backtrace item");
        };
        assert_eq!(backtrace.status, BacktraceStatus::UnsupportedCfi);
        assert_eq!(backtrace.frames.len(), 1);
        assert_eq!(backtrace.frames[0].address.as_deref(), Some("0x5678"));
        assert!(matches!(
            &rendered.items[2],
            TraceDisplayItem::Text { content } if content == "after"
        ));
    }
}
