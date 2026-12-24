use crate::format_printer::FormatPrinter;
use crate::format_template::FormatTemplateCache;
use crate::trace_context::TraceContext;
use crate::trace_event::*;
use crate::{FormatConversion, FormatPart, FormatTemplate, TypeKind};
use crate::{StringIndex, TypeIndex, VariableNameIndex};
use tracing::{debug, warn};
use zerocopy::FromBytes;

/// Event source type for parser buffer management
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EventSource {
    /// Continuous byte stream from RingBuf - may span multiple reads
    /// Parser preserves residual bytes across events
    #[default]
    RingBuf,
    /// Independent events from PerfEventArray - each event is complete
    /// Parser clears buffer after each event to prevent pollution
    PerfEventArray,
}

/// Parsed instruction from trace event
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum ParsedInstruction {
    PrintString {
        content: String,
    },
    PrintVariable {
        name: String,
        type_encoding: TypeKind,
        formatted_value: String,
        raw_data: Vec<u8>,
    },
    /// Structured runtime expression error/warning
    ExprError {
        expr: String,
        error_code: u8,
        flags: u8,
        failing_addr: u64,
    },
    PrintComplexFormat {
        formatted_output: String,
    },
    PrintComplexVariable {
        name: String,
        access_path: String,
        type_index: u16,
        formatted_value: String,
        raw_data: Vec<u8>,
    },
    Backtrace {
        requested_depth: u8,
        flags: u8,
        status: BacktraceStatus,
        error_code: u16,
        frames: Vec<ParsedBacktraceFrame>,
    },
    EndInstruction {
        total_instructions: u16,
        execution_status: u8,
    },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ParsedBacktraceFrame {
    pub module_cookie: u64,
    pub pc: u64,
    pub raw_ip: u64,
    pub flags: u16,
}

/// Parsed trace event containing header, message, and instructions
#[derive(Debug, Clone)]
pub struct ParsedTraceEvent {
    /// Generation captured in the kernel when event production began.
    pub generation: u64,
    pub trace_id: u64,
    pub timestamp: u64,
    pub pid: u32,
    pub tid: u32,
    pub instructions: Vec<ParsedInstruction>,
}

/// Format a legacy `PrintString` followed by contiguous `PrintVariable`
/// instructions.
///
/// Returns `None` when the string is malformed or has no unescaped default
/// placeholders. The consumed count includes the `PrintString` instruction.
pub fn format_legacy_string_with_variables(
    format_string: &str,
    instructions: &[ParsedInstruction],
    start_index: usize,
) -> Option<(String, usize)> {
    let template = FormatTemplate::parse(format_string).ok()?;
    if !template
        .slots()
        .any(|slot| slot.conversion == FormatConversion::Default)
    {
        return None;
    }

    let mut consumed = 1;
    let mut result = String::new();
    let mut instruction_index = start_index;
    let mut can_substitute = true;

    for part in template.parts() {
        match part {
            FormatPart::Literal(literal) => result.push_str(literal),
            FormatPart::Slot(slot) if slot.conversion == FormatConversion::Default => {
                if can_substitute {
                    if let Some(ParsedInstruction::PrintVariable {
                        formatted_value, ..
                    }) = instructions.get(instruction_index)
                    {
                        result.push_str(formatted_value);
                        consumed += 1;
                        instruction_index += 1;
                        continue;
                    }
                    can_substitute = false;
                }
                result.push_str(&slot.to_string());
            }
            FormatPart::Slot(slot) => result.push_str(&slot.to_string()),
        }
    }

    Some((result, consumed))
}

impl ParsedTraceEvent {
    pub fn has_formatted_output(&self) -> bool {
        self.instructions
            .iter()
            .any(|instruction| !matches!(instruction, ParsedInstruction::EndInstruction { .. }))
    }

    pub fn try_for_each_formatted_output<E>(
        &self,
        mut emit: impl FnMut(&str) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut i = 0;

        while i < self.instructions.len() {
            match &self.instructions[i] {
                ParsedInstruction::PrintString { content } => {
                    if let Some((formatted, consumed)) =
                        format_legacy_string_with_variables(content, &self.instructions, i + 1)
                    {
                        emit(&formatted)?;
                        i += consumed;
                    } else {
                        emit(content)?;
                        i += 1;
                    }
                }

                ParsedInstruction::EndInstruction { .. } => {
                    i += 1;
                }
                instruction => {
                    let line = instruction.to_display_string();
                    emit(&line)?;
                    i += 1;
                }
            }
        }

        Ok(())
    }

    /// Generate a formatted display output by combining format strings with variables
    /// This handles the pattern: PrintString + PrintVariable sequence
    pub fn to_formatted_output(&self) -> Vec<String> {
        let mut output = Vec::new();
        let _ =
            self.try_for_each_formatted_output(|line| -> Result<(), std::convert::Infallible> {
                output.push(line.to_string());
                Ok(())
            });

        output
    }
}

/// State of ongoing trace event parsing
#[derive(Debug, Clone)]
pub enum ParseState {
    WaitingForHeader,
    WaitingForMessage {
        header: TraceEventHeader,
    },
    WaitingForInstructions {
        header: TraceEventHeader,
        message: TraceEventMessage,
        instructions: Vec<ParsedInstruction>,
    },
    Complete,
}

/// Streaming parser for trace events received in segments
/// TraceContext is externally managed by the loader
pub struct StreamingTraceParser {
    parse_state: ParseState,
    buffer: Vec<u8>,
    event_source: EventSource,
    format_templates: FormatTemplateCache,
}

impl Default for StreamingTraceParser {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingTraceParser {
    /// Create a new streaming parser with RingBuf mode (default)
    /// Note: TraceContext is provided by loader during parsing
    pub fn new() -> Self {
        Self::with_event_source(EventSource::RingBuf)
    }

    /// Create a new streaming parser with specified event source
    pub fn with_event_source(event_source: EventSource) -> Self {
        Self {
            parse_state: ParseState::WaitingForHeader,
            buffer: Vec::with_capacity(1024),
            event_source,
            format_templates: FormatTemplateCache::default(),
        }
    }

    /// Process incoming data segment and return complete trace events
    /// TraceContext is provided by the loader (uprobe config after compilation)
    pub fn process_segment(
        &mut self,
        data: &[u8],
        trace_context: &TraceContext,
    ) -> Result<Option<ParsedTraceEvent>, String> {
        // Append incoming data to buffer
        self.buffer.extend_from_slice(data);

        debug!(
            "Processing segment of {} bytes, buffer now has {} bytes, state: {:?}",
            data.len(),
            self.buffer.len(),
            self.parse_state
        );

        // Advance through the buffer by index so parsing several instructions from one
        // segment does not repeatedly move the unread suffix to the front of the Vec.
        let mut cursor = 0;

        // Process buffer in a loop until we can't make progress
        loop {
            let state = std::mem::replace(&mut self.parse_state, ParseState::Complete);
            let consumed = match state {
                ParseState::WaitingForHeader => {
                    // Try to read header
                    let unread = &self.buffer[cursor..];
                    let (header, _rest) = match TraceEventHeader::read_from_prefix(unread) {
                        Ok((h, r)) => (h, r),
                        Err(_) => {
                            self.parse_state = ParseState::WaitingForHeader;
                            debug!(
                                "Waiting for more data for header (have {} bytes, need {})",
                                unread.len(),
                                std::mem::size_of::<TraceEventHeader>()
                            );
                            self.compact_buffer(cursor);
                            return Ok(None);
                        }
                    };

                    // Copy packed fields to avoid unaligned reference
                    let magic = header.magic;
                    if magic != crate::consts::MAGIC {
                        return Err(format!("Invalid magic number: 0x{magic:x}"));
                    }

                    debug!("Received valid header: magic=0x{magic:x}");
                    self.parse_state = ParseState::WaitingForMessage { header };
                    std::mem::size_of::<TraceEventHeader>()
                }

                ParseState::WaitingForMessage { header } => {
                    // Try to read message
                    let unread = &self.buffer[cursor..];
                    let (message, _rest) = match TraceEventMessage::read_from_prefix(unread) {
                        Ok((m, r)) => (m, r),
                        Err(_) => {
                            self.parse_state = ParseState::WaitingForMessage { header };
                            debug!(
                                "Waiting for more data for message (have {} bytes, need {})",
                                unread.len(),
                                std::mem::size_of::<TraceEventMessage>()
                            );
                            self.compact_buffer(cursor);
                            return Ok(None);
                        }
                    };

                    // Copy packed fields to avoid unaligned reference
                    let trace_id = message.trace_id;
                    let pid = message.pid;
                    let tid = message.tid;
                    debug!(
                        "Received message: trace_id={}, pid={}, tid={}",
                        trace_id, pid, tid
                    );

                    self.parse_state = ParseState::WaitingForInstructions {
                        header,
                        message,
                        instructions: Vec::new(),
                    };
                    std::mem::size_of::<TraceEventMessage>()
                }

                ParseState::WaitingForInstructions {
                    header,
                    message,
                    mut instructions,
                } => {
                    // Try to parse instruction from buffer
                    match Self::try_parse_instruction(
                        &self.buffer[cursor..],
                        trace_context,
                        &mut self.format_templates,
                    )? {
                        Some((parsed_instruction, consumed_bytes)) => {
                            // Check if this is EndInstruction
                            if matches!(
                                parsed_instruction,
                                ParsedInstruction::EndInstruction { .. }
                            ) {
                                instructions.push(parsed_instruction);

                                // Complete trace event
                                let complete_event = ParsedTraceEvent {
                                    generation: header.generation,
                                    trace_id: message.trace_id,
                                    timestamp: message.timestamp,
                                    pid: message.pid,
                                    tid: message.tid,
                                    instructions,
                                };

                                debug!(
                                    "Completed trace event with {} instructions",
                                    complete_event.instructions.len()
                                );

                                // Reset state for next event
                                self.parse_state = ParseState::WaitingForHeader;
                                let event_consumed = cursor + consumed_bytes;

                                // Handle buffer cleanup based on event source
                                match self.event_source {
                                    EventSource::RingBuf => {
                                        // RingBuf: continuous stream, preserve residual bytes
                                        self.compact_buffer(event_consumed);
                                        debug!(
                                            "RingBuf mode: consumed {} bytes, {} bytes remain in buffer",
                                            event_consumed,
                                            self.buffer.len()
                                        );
                                    }
                                    EventSource::PerfEventArray => {
                                        // PerfEventArray sends each GhostScope event as one
                                        // bpf_perf_event_output payload. Any bytes after our
                                        // EndInstruction are perf record framing/alignment, not
                                        // the start of another GhostScope event.
                                        self.buffer.clear();
                                        debug!("PerfEventArray mode: cleared buffer after complete event");
                                    }
                                }

                                return Ok(Some(complete_event));
                            } else {
                                // Add instruction and continue waiting
                                instructions.push(parsed_instruction);

                                self.parse_state = ParseState::WaitingForInstructions {
                                    header,
                                    message,
                                    instructions,
                                };
                                consumed_bytes
                            }
                        }
                        None => {
                            self.parse_state = ParseState::WaitingForInstructions {
                                header,
                                message,
                                instructions,
                            };
                            debug!("Waiting for more data for instruction");
                            self.compact_buffer(cursor);
                            return Ok(None);
                        }
                    }
                }

                ParseState::Complete => {
                    warn!("Received data while in Complete state, resetting");
                    self.parse_state = ParseState::WaitingForHeader;
                    continue;
                }
            };

            // Keep parsed bytes in place until the event completes or more data is needed.
            if consumed > 0 {
                cursor += consumed;
                debug!(
                    "Advanced parser cursor by {} bytes, {} unread bytes remain",
                    consumed,
                    self.buffer.len() - cursor
                );
            }
        }
    }

    fn compact_buffer(&mut self, consumed: usize) {
        debug_assert!(consumed <= self.buffer.len());
        if consumed == 0 {
            return;
        }

        if consumed == self.buffer.len() {
            self.buffer.clear();
        } else {
            self.buffer.drain(..consumed);
        }
    }

    /// Try to parse a single instruction from buffer
    /// Returns Some((instruction, consumed_bytes)) if successful, None if need more data
    fn try_parse_instruction(
        data: &[u8],
        trace_context: &TraceContext,
        format_templates: &mut FormatTemplateCache,
    ) -> Result<Option<(ParsedInstruction, usize)>, String> {
        // Try to read instruction header
        let (inst_header, _rest) = match InstructionHeader::read_from_prefix(data) {
            Ok((h, r)) => (h, r),
            Err(_) => return Ok(None),
        };

        let expected_total_size =
            std::mem::size_of::<InstructionHeader>() + inst_header.data_length as usize;
        if data.len() < expected_total_size {
            debug!(
                "Waiting for complete instruction: have {} bytes, need {} bytes",
                data.len(),
                expected_total_size
            );
            return Ok(None);
        }

        let inst_data = &data[std::mem::size_of::<InstructionHeader>()..expected_total_size];

        let instruction = match inst_header.inst_type {
            t if t == InstructionType::PrintStringIndex as u8 => {
                let (data_struct, _) = PrintStringIndexData::read_from_prefix(inst_data)
                    .map_err(|_| "Invalid PrintStringIndex data".to_string())?;

                let string_index = StringIndex::from_wire(data_struct.string_index);
                let string_content = trace_context
                    .get_string(string_index)
                    .ok_or_else(|| format!("Invalid string index: {string_index}"))?;

                ParsedInstruction::PrintString {
                    content: string_content.to_string(),
                }
            }

            t if t == InstructionType::PrintVariableIndex as u8 => {
                let (data_struct, _) = PrintVariableIndexData::read_from_prefix(inst_data)
                    .map_err(|_| "Invalid PrintVariableIndex data".to_string())?;

                let var_name_index = VariableNameIndex::from_wire(data_struct.var_name_index);
                let var_name = trace_context
                    .get_variable_name(var_name_index)
                    .ok_or_else(|| format!("Invalid variable index: {var_name_index}"))?;

                let var_data_offset = std::mem::size_of::<PrintVariableIndexData>();
                if inst_data.len() < var_data_offset + data_struct.data_len as usize {
                    return Err("Invalid variable data length".to_string());
                }

                let var_data =
                    &inst_data[var_data_offset..var_data_offset + data_struct.data_len as usize];

                let type_encoding =
                    TypeKind::from_u8(data_struct.type_encoding).unwrap_or(TypeKind::Unknown);

                // Use FormatPrinter with type context for enhanced formatting
                let type_index = TypeIndex::from_wire(data_struct.type_index); // Copy to avoid packed field alignment issues
                tracing::debug!("streaming_parser - type_index = {}", type_index);
                tracing::debug!(
                    "streaming_parser - TraceContext has {} types",
                    trace_context.types.len()
                );

                let formatted_value = match trace_context.get_type(type_index) {
                    Some(type_info) => {
                        tracing::debug!(
                            "streaming_parser - Found type_info for index {}",
                            type_index
                        );
                        // Use advanced formatting with full type information
                        crate::format_printer::FormatPrinter::format_data_with_presentation(
                            var_data,
                            type_info,
                            trace_context.get_value_presentation(type_index),
                        )
                    }
                    None => {
                        tracing::debug!(
                            "streaming_parser - No type_info found for index {}",
                            type_index
                        );
                        // Type information missing - this indicates a serious compiler bug
                        format!(
                            "<COMPILER_ERROR: type_index {type_index} not found in TraceContext>"
                        )
                    }
                };

                ParsedInstruction::PrintVariable {
                    name: var_name.to_string(),
                    type_encoding,
                    formatted_value,
                    raw_data: var_data.to_vec(),
                }
            }

            t if t == InstructionType::ExprError as u8 => {
                let (data_struct, _) =
                    crate::trace_event::ExprErrorData::read_from_prefix(inst_data)
                        .map_err(|_| "Invalid ExprError data".to_string())?;
                let si = StringIndex::from_wire(data_struct.string_index);
                let expr = match trace_context.get_string(si) {
                    Some(s) => s.to_string(),
                    None => format!("<INVALID_EXPR_INDEX_{si}>"),
                };
                ParsedInstruction::ExprError {
                    expr,
                    error_code: data_struct.error_code,
                    flags: data_struct.flags,
                    failing_addr: data_struct.failing_addr,
                }
            }

            t if t == InstructionType::PrintComplexFormat as u8 => {
                let (format_data, _) = PrintComplexFormatData::read_from_prefix(inst_data)
                    .map_err(|_| "Invalid PrintComplexFormat data".to_string())?;

                // Parse complex variable data
                let mut complex_variables = Vec::with_capacity(format_data.arg_count as usize);
                let mut data_offset = std::mem::size_of::<PrintComplexFormatData>();

                for _ in 0..format_data.arg_count {
                    if data_offset + PRINT_COMPLEX_FORMAT_ARG_ACCESS_PATH_OFFSET > inst_data.len() {
                        return Err("Invalid PrintComplexFormat argument data".to_string());
                    }

                    // Read complex variable header: var_name_index, type_index, access_path_len, status
                    let var_name_index = VariableNameIndex::from_wire(u16::from_le_bytes([
                        inst_data[data_offset + PRINT_COMPLEX_FORMAT_ARG_VAR_NAME_INDEX_OFFSET],
                        inst_data[data_offset + PRINT_COMPLEX_FORMAT_ARG_VAR_NAME_INDEX_OFFSET + 1],
                    ]));
                    let type_index = TypeIndex::from_wire(u16::from_le_bytes([
                        inst_data[data_offset + PRINT_COMPLEX_FORMAT_ARG_TYPE_INDEX_OFFSET],
                        inst_data[data_offset + PRINT_COMPLEX_FORMAT_ARG_TYPE_INDEX_OFFSET + 1],
                    ]));
                    let access_path_len = inst_data
                        [data_offset + PRINT_COMPLEX_FORMAT_ARG_ACCESS_PATH_LEN_OFFSET]
                        as usize;
                    let status = inst_data[data_offset + PRINT_COMPLEX_FORMAT_ARG_STATUS_OFFSET];
                    data_offset += PRINT_COMPLEX_FORMAT_ARG_ACCESS_PATH_OFFSET;

                    // Read access path
                    if data_offset + access_path_len > inst_data.len() {
                        return Err("Invalid PrintComplexFormat access path".to_string());
                    }
                    let access_path_bytes = &inst_data[data_offset..data_offset + access_path_len];
                    let access_path = String::from_utf8_lossy(access_path_bytes);
                    data_offset += access_path_len;

                    // Read data length
                    if data_offset + PRINT_COMPLEX_FORMAT_ARG_DATA_LEN_SIZE > inst_data.len() {
                        return Err("Invalid PrintComplexFormat data length".to_string());
                    }
                    let data_len =
                        u16::from_le_bytes([inst_data[data_offset], inst_data[data_offset + 1]]);
                    data_offset += PRINT_COMPLEX_FORMAT_ARG_DATA_LEN_SIZE;

                    // Read variable data
                    if data_offset + data_len as usize > inst_data.len() {
                        return Err("Invalid PrintComplexFormat variable data".to_string());
                    }
                    let var_data = &inst_data[data_offset..data_offset + data_len as usize];
                    data_offset += data_len as usize;

                    complex_variables.push(crate::format_printer::ParsedComplexVariable {
                        var_name_index,
                        type_index,
                        access_path,
                        status,
                        data: var_data,
                    });
                }

                // Format borrowed arguments before compacting or reusing the input
                // buffer. Only the completed output leaves this instruction parser.
                let format_index = StringIndex::from_wire(format_data.format_string_index);
                let formatted_output = match trace_context.get_string(format_index) {
                    Some(source) => FormatPrinter::format_complex_print_template(
                        format_templates.get_or_parse(format_index, source),
                        &complex_variables,
                        trace_context,
                    ),
                    None => format!("<INVALID_FORMAT_INDEX_{format_index}>"),
                };

                ParsedInstruction::PrintComplexFormat { formatted_output }
            }

            t if t == InstructionType::Backtrace as u8 => {
                let (data_struct, _) = BacktraceData::read_from_prefix(inst_data)
                    .map_err(|_| "Invalid Backtrace data".to_string())?;

                let requested_depth = data_struct.requested_depth;
                let frame_count = data_struct.frame_count;
                let flags = data_struct.flags;
                let status = BacktraceStatus::from_u8(data_struct.status);
                let error_code = data_struct.error_code;
                let frame_offset = BACKTRACE_DATA_SIZE;
                let available_frames =
                    inst_data.len().saturating_sub(frame_offset) / BACKTRACE_FRAME_DATA_SIZE;
                let parsed_frames = frame_count as usize;
                if frame_count > requested_depth || parsed_frames > available_frames {
                    return Err("Invalid Backtrace data".to_string());
                }

                let mut frames = Vec::with_capacity(parsed_frames);
                for index in 0..parsed_frames {
                    let start = frame_offset + index * BACKTRACE_FRAME_DATA_SIZE;
                    let end = start + BACKTRACE_FRAME_DATA_SIZE;
                    let (frame, _) = BacktraceFrameData::read_from_prefix(&inst_data[start..end])
                        .map_err(|_| "Invalid Backtrace frame data".to_string())?;
                    frames.push(ParsedBacktraceFrame {
                        module_cookie: frame.module_cookie,
                        pc: frame.pc,
                        raw_ip: frame.raw_ip,
                        flags: frame.flags,
                    });
                }

                ParsedInstruction::Backtrace {
                    requested_depth,
                    flags,
                    status,
                    error_code,
                    frames,
                }
            }

            t if t == InstructionType::PrintComplexVariable as u8 => {
                let (data_struct, _) = PrintComplexVariableData::read_from_prefix(inst_data)
                    .map_err(|_| "Invalid PrintComplexVariable data".to_string())?;

                // Extract variable name
                let var_name_index = VariableNameIndex::from_wire(data_struct.var_name_index);
                let var_name = trace_context
                    .get_variable_name(var_name_index)
                    .ok_or_else(|| format!("Invalid variable index: {var_name_index}"))?;

                // Extract access path
                let access_path_len = data_struct.access_path_len as usize;
                let struct_size = std::mem::size_of::<PrintComplexVariableData>();

                if inst_data.len() < struct_size + access_path_len {
                    return Err("Invalid PrintComplexVariable access path length".to_string());
                }

                let access_path_bytes = &inst_data[struct_size..struct_size + access_path_len];
                let access_path = String::from_utf8_lossy(access_path_bytes);

                // Extract variable data (either value or error payload)
                let var_data_offset = struct_size + access_path_len;
                if inst_data.len() < var_data_offset + data_struct.data_len as usize {
                    return Err("Invalid PrintComplexVariable data length".to_string());
                }

                let var_data =
                    &inst_data[var_data_offset..var_data_offset + data_struct.data_len as usize];

                // Get type information and format with status-aware printer
                let formatted_value = FormatPrinter::format_complex_variable_with_status(
                    var_name_index,
                    TypeIndex::from_wire(data_struct.type_index),
                    &access_path,
                    var_data,
                    data_struct.status,
                    trace_context,
                );

                ParsedInstruction::PrintComplexVariable {
                    name: var_name.to_string(),
                    access_path: access_path.to_string(),
                    type_index: data_struct.type_index,
                    formatted_value,
                    raw_data: var_data.to_vec(),
                }
            }

            t if t == InstructionType::EndInstruction as u8 => {
                let (data_struct, _) = EndInstructionData::read_from_prefix(inst_data)
                    .map_err(|_| "Invalid EndInstruction data".to_string())?;

                ParsedInstruction::EndInstruction {
                    total_instructions: data_struct.total_instructions,
                    execution_status: data_struct.execution_status,
                }
            }

            _ => {
                return Err(format!(
                    "Unknown instruction type: {}",
                    inst_header.inst_type
                ))
            }
        };

        Ok(Some((instruction, expected_total_size)))
    }

    /// Reset parser state (useful for error recovery)
    pub fn reset(&mut self) {
        self.parse_state = ParseState::WaitingForHeader;
        self.buffer.clear();
    }

    /// Get current parse state for debugging
    pub fn get_state(&self) -> &ParseState {
        &self.parse_state
    }
}

impl ParsedInstruction {
    /// Return a display string for this instruction
    pub fn to_display_string(&self) -> String {
        match self {
            ParsedInstruction::PrintString { content } => {
                format!("print \"{content}\"")
            }
            ParsedInstruction::PrintVariable {
                name,
                type_encoding,
                formatted_value,
                raw_data: _,
            } => {
                format!("{name} ({type_encoding:?}): {formatted_value}")
            }
            ParsedInstruction::ExprError {
                expr,
                error_code,
                flags,
                failing_addr,
            } => {
                // Map code to brief reason aligned with VariableStatus
                // 1: NullDeref, 2: ReadError, 3: AccessError, 4: Truncated, 5: OffsetsUnavailable, 6: ZeroLength
                let reason = match *error_code {
                    1 => "null deref",
                    2 => "read error",
                    3 => "access error",
                    4 => "truncated",
                    5 => "offsets unavailable",
                    6 => "zero length",
                    _ => "error",
                };

                // Human-friendly flags (best-effort based on expr content)
                fn readable_flags(expr: &str, flags: u8) -> Option<String> {
                    if flags == 0 {
                        return None;
                    }
                    let mut tags: Vec<&'static str> = Vec::new();
                    let is_memcmp = expr.contains("memcmp(");
                    let is_strncmp = expr.contains("strncmp(") || expr.contains("starts_with(");
                    if is_memcmp {
                        if (flags & 0x01) != 0 {
                            tags.push("first-arg read-fail");
                        }
                        if (flags & 0x02) != 0 {
                            tags.push("second-arg read-fail");
                        }
                        if (flags & 0x04) != 0 {
                            tags.push("len-clamped");
                        }
                        if (flags & 0x08) != 0 {
                            tags.push("len=0");
                        }
                    } else if is_strncmp {
                        if (flags & 0x01) != 0 {
                            tags.push("read-fail");
                        }
                        if (flags & 0x04) != 0 {
                            tags.push("len-clamped");
                        }
                        if (flags & 0x08) != 0 {
                            tags.push("len=0");
                        }
                    } else {
                        // Unknown producer; fall back to hex for transparency
                        return Some(format!("0x{flags:02x}"));
                    }
                    if tags.is_empty() {
                        None
                    } else {
                        Some(tags.join(","))
                    }
                }

                let flags_text = readable_flags(expr, *flags);
                let addr_text = if *failing_addr != 0 {
                    format!("at 0x{failing_addr:016x}")
                } else {
                    "at NULL".to_string()
                };
                let base = format!("ExprError: {expr} ({reason} {addr_text}");
                match flags_text {
                    Some(f) => format!("{base}, flags: {f})"),
                    None => format!("{base})"),
                }
            }

            ParsedInstruction::PrintComplexFormat { formatted_output } => formatted_output.clone(),
            ParsedInstruction::PrintComplexVariable {
                name: _,
                access_path: _,
                type_index: _,
                formatted_value,
                raw_data: _,
            } => {
                // formatted_value already contains "name = ..." or "name.access = ..."
                formatted_value.clone()
            }
            ParsedInstruction::Backtrace {
                requested_depth,
                status,
                error_code,
                frames,
                ..
            } => {
                let mut lines = vec![format!(
                    "backtrace(max_depth={requested_depth}, frames={}, status={})",
                    frames.len(),
                    status.label()
                )];
                for (index, frame) in frames.iter().enumerate() {
                    lines.push(format!(
                        "  #{index} cookie=0x{:016x} pc=0x{:x} raw=0x{:x}",
                        frame.module_cookie, frame.pc, frame.raw_ip
                    ));
                }
                if *status != BacktraceStatus::Complete {
                    let suffix = match backtrace_error_label(*error_code) {
                        Some("unknown") => format!(" (code={error_code})"),
                        Some(label) => format!(" ({label}, code={error_code})"),
                        None => String::new(),
                    };
                    lines.push(format!("  stopped: {}{}", status.label(), suffix));
                }
                lines.join("\n")
            }
            ParsedInstruction::EndInstruction {
                total_instructions,
                execution_status,
            } => {
                let status_str = match *execution_status {
                    0 => "success",
                    1 => "partial_failure",
                    2 => "complete_failure",
                    _ => "unknown",
                };
                format!("end({total_instructions} instructions, {status_str})")
            }
        }
    }

    /// Return the instruction type as a string
    pub fn instruction_type(&self) -> String {
        match self {
            ParsedInstruction::PrintString { .. } => "PrintString".to_string(),
            ParsedInstruction::PrintVariable { .. } => "PrintVariable".to_string(),
            ParsedInstruction::ExprError { .. } => "ExprError".to_string(),

            ParsedInstruction::PrintComplexFormat { .. } => "PrintComplexFormat".to_string(),
            ParsedInstruction::PrintComplexVariable { .. } => "PrintComplexVariable".to_string(),
            ParsedInstruction::Backtrace { .. } => "Backtrace".to_string(),
            ParsedInstruction::EndInstruction { .. } => "EndInstruction".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn append_instruction_header(
        buffer: &mut Vec<u8>,
        instruction_type: InstructionType,
        data_length: usize,
    ) {
        buffer.push(instruction_type as u8);
        buffer.extend_from_slice(
            &u16::try_from(data_length)
                .expect("test instruction data length fits in u16")
                .to_le_bytes(),
        );
        buffer.push(0);
    }

    fn print_string_event(trace_id: u64, string_index: u16) -> Vec<u8> {
        let mut event = Vec::new();
        let header = TraceEventHeader {
            magic: crate::consts::MAGIC,
            reserved: 0,
            generation: trace_id,
        };
        event.extend_from_slice(zerocopy::IntoBytes::as_bytes(&header));

        let message = TraceEventMessage {
            trace_id,
            timestamp: trace_id + 1,
            pid: 10,
            tid: 11,
        };
        event.extend_from_slice(zerocopy::IntoBytes::as_bytes(&message));

        append_instruction_header(
            &mut event,
            InstructionType::PrintStringIndex,
            std::mem::size_of::<PrintStringIndexData>(),
        );
        event.extend_from_slice(&string_index.to_le_bytes());

        append_instruction_header(
            &mut event,
            InstructionType::EndInstruction,
            std::mem::size_of::<EndInstructionData>(),
        );
        event.extend_from_slice(&1u16.to_le_bytes());
        event.push(0);
        event.push(0);
        event
    }

    fn format_context() -> TraceContext {
        let mut context = TraceContext::new();
        context.add_variable_name("value".into()).unwrap();
        context
            .add_type(crate::TypeInfo::BaseType {
                name: "u64".into(),
                size: 8,
                encoding: gimli::constants::DW_ATE_unsigned.0 as u16,
            })
            .unwrap();
        context
    }

    fn complex_format_event(format_index: u16, values: &[&[u8]]) -> Vec<u8> {
        let mut event = Vec::new();
        let header = TraceEventHeader {
            magic: crate::consts::MAGIC,
            reserved: 0,
            generation: 1,
        };
        event.extend_from_slice(zerocopy::IntoBytes::as_bytes(&header));
        let message = TraceEventMessage {
            trace_id: 1,
            timestamp: 2,
            pid: 3,
            tid: 4,
        };
        event.extend_from_slice(zerocopy::IntoBytes::as_bytes(&message));

        let mut payload = Vec::new();
        payload.extend_from_slice(&format_index.to_le_bytes());
        payload.extend_from_slice(&[values.len() as u8, 0]);
        for value in values {
            payload.extend_from_slice(&0u16.to_le_bytes()); // var_name_index
            payload.extend_from_slice(&0u16.to_le_bytes()); // type_index

            // Exercise lossy access-path decoding as well as borrowed payloads.
            let access_path = b".field\xff";
            payload.push(access_path.len() as u8);
            payload.push(VariableStatus::Ok as u8);
            payload.extend_from_slice(access_path);
            payload.extend_from_slice(&(value.len() as u16).to_le_bytes());
            payload.extend_from_slice(value);
        }
        append_instruction_header(
            &mut event,
            InstructionType::PrintComplexFormat,
            payload.len(),
        );
        event.extend_from_slice(&payload);
        append_instruction_header(
            &mut event,
            InstructionType::EndInstruction,
            std::mem::size_of::<EndInstructionData>(),
        );
        event.extend_from_slice(&[1, 0, 0, 0]);
        event
    }

    #[test]
    fn complex_format_preserves_output_across_segments_and_buffer_reuse() {
        let mut context = format_context();
        let format_index = context
            .add_string("escaped {{}}: {} | {:x.2} | {:s.*} | {:s.n$}".into())
            .unwrap();
        let event = complex_format_event(
            format_index.get(),
            &[
                &42u64.to_le_bytes(),
                &[0xab, 0xcd, 0xef],
                &3i64.to_le_bytes(),
                b"hello",
                &2i64.to_le_bytes(),
                b"world",
            ],
        );
        let expected = ["escaped {}: 42 | ab cd | hel | wo"];

        for source in [EventSource::RingBuf, EventSource::PerfEventArray] {
            let mut parser = StreamingTraceParser::with_event_source(source);
            for split in 0..event.len() {
                assert!(parser
                    .process_segment(&event[..split], &context)
                    .unwrap()
                    .is_none());
                let first = parser
                    .process_segment(&event[split..], &context)
                    .unwrap()
                    .unwrap();
                assert_eq!(first.to_formatted_output(), expected);

                // A subsequent event can clear/overwrite the parser's buffer
                // while the first event's formatted output remains available.
                let second = parser.process_segment(&event, &context).unwrap().unwrap();
                assert_eq!(second.to_formatted_output(), expected);
                assert_eq!(first.to_formatted_output(), expected);
            }
        }
    }

    #[test]
    fn cached_formats_follow_replaced_and_cleared_context_strings() {
        let mut context = format_context();
        context.add_string("first={}".into()).unwrap();
        let event = complex_format_event(0, &[&42u64.to_le_bytes()]);
        let mut parser = StreamingTraceParser::new();
        let first = parser.process_segment(&event, &context).unwrap().unwrap();
        assert_eq!(first.to_formatted_output(), ["first=42"]);

        // A different context can reuse the same string index.
        let mut replacement = context.clone();
        replacement.strings[0] = "{{next}}={:x.1}".into();
        for _ in 0..2 {
            let next = parser
                .process_segment(&event, &replacement)
                .unwrap()
                .unwrap();
            assert_eq!(next.to_formatted_output(), ["{next}=2a"]);
        }

        // Clearing the table must not make a previously cached index valid.
        replacement.strings.clear();
        let missing = parser
            .process_segment(&event, &replacement)
            .unwrap()
            .unwrap();
        assert_eq!(missing.to_formatted_output(), ["<INVALID_FORMAT_INDEX_0>"]);

        // Resetting stream state and reusing an index retains lossy formatting.
        parser.reset();
        replacement.add_string("bad={".into()).unwrap();
        let malformed = parser
            .process_segment(&event, &replacement)
            .unwrap()
            .unwrap();
        assert_eq!(
            malformed.to_formatted_output(),
            ["bad=<MALFORMED_PLACEHOLDER>"]
        );
        let original = parser.process_segment(&event, &context).unwrap().unwrap();
        assert_eq!(original.to_formatted_output(), first.to_formatted_output());
    }

    #[test]
    fn complex_format_rejects_truncated_argument_fields() {
        let mut context = format_context();
        context.add_string("{}".into()).unwrap();
        let event = complex_format_event(0, &[&42u64.to_le_bytes()]);
        let instruction_start =
            std::mem::size_of::<TraceEventHeader>() + std::mem::size_of::<TraceEventMessage>();
        let payload_start = instruction_start + std::mem::size_of::<InstructionHeader>();
        let payload_end = event.len()
            - std::mem::size_of::<InstructionHeader>()
            - std::mem::size_of::<EndInstructionData>();

        for end in payload_start + std::mem::size_of::<PrintComplexFormatData>()..payload_end {
            let mut truncated = event[..end].to_vec();
            let length = (end - payload_start) as u16;
            truncated[instruction_start + 1..instruction_start + 3]
                .copy_from_slice(&length.to_le_bytes());
            let error = StreamingTraceParser::new()
                .process_segment(&truncated, &context)
                .unwrap_err();
            assert!(error.starts_with("Invalid PrintComplexFormat"), "{error}");
        }
    }

    #[test]
    fn test_streaming_parser() {
        let mut trace_context = TraceContext::new();
        let _str_idx = trace_context
            .add_string("hello world".to_string())
            .expect("add test string");

        let mut parser = StreamingTraceParser::new();

        // Create test segments
        let header = TraceEventHeader {
            magic: crate::consts::MAGIC,
            reserved: 0,
            generation: 0,
        };

        let message = TraceEventMessage {
            trace_id: 12345,
            timestamp: 1000,
            pid: 1001,
            tid: 2002,
        };

        // Test header segment (using zerocopy to convert struct to bytes)
        let header_bytes = zerocopy::IntoBytes::as_bytes(&header);
        let result = parser
            .process_segment(header_bytes, &trace_context)
            .unwrap();
        assert!(result.is_none()); // Not complete yet

        // Test message segment (using zerocopy to convert struct to bytes)
        let message_bytes = zerocopy::IntoBytes::as_bytes(&message);
        let result = parser
            .process_segment(message_bytes, &trace_context)
            .unwrap();
        assert!(result.is_none()); // Not complete yet

        // TODO: Add instruction segments and EndInstruction test
        // This demonstrates the pattern: TraceContext is managed externally by loader,
        // not by the parser itself
    }

    #[test]
    fn test_parse_exprerror_instruction() {
        let mut trace_context = TraceContext::new();
        let expr_idx = trace_context
            .add_string("memcmp(buf, hex(\"504f\"), 2)".to_string())
            .expect("add test expression");

        let mut parser = StreamingTraceParser::new();

        // Header
        let header = TraceEventHeader {
            magic: crate::consts::MAGIC,
            reserved: 0,
            generation: 17,
        };
        let header_bytes = zerocopy::IntoBytes::as_bytes(&header);
        assert!(parser
            .process_segment(header_bytes, &trace_context)
            .unwrap()
            .is_none());

        // Message
        let message = TraceEventMessage {
            trace_id: 1,
            timestamp: 0,
            pid: 123,
            tid: 456,
        };
        let message_bytes = zerocopy::IntoBytes::as_bytes(&message);
        assert!(parser
            .process_segment(message_bytes, &trace_context)
            .unwrap()
            .is_none());

        // ExprError instruction: header(4) + payload(12)
        let mut inst = Vec::new();
        // InstructionHeader
        inst.push(InstructionType::ExprError as u8); // inst_type
        inst.extend_from_slice(
            &(std::mem::size_of::<crate::trace_event::ExprErrorData>() as u16).to_le_bytes(),
        ); // data_length
        inst.push(0u8); // reserved
                        // ExprErrorData payload
        inst.extend_from_slice(&expr_idx.get().to_le_bytes()); // string_index
        inst.push(1u8); // error_code
        inst.push(0u8); // flags
        inst.extend_from_slice(&0x1234_5678_9abc_def0u64.to_le_bytes()); // failing_addr

        // EndInstruction
        inst.push(InstructionType::EndInstruction as u8);
        inst.extend_from_slice(&(std::mem::size_of::<EndInstructionData>() as u16).to_le_bytes());
        inst.push(0u8); // reserved
                        // EndInstructionData
                        // EndInstructionData: total_instructions:u16, execution_status:u8, reserved:u8
        inst.extend_from_slice(&1u16.to_le_bytes()); // total_instructions
        inst.push(1u8); // execution_status
        inst.push(0u8); // reserved

        let event = parser
            .process_segment(&inst, &trace_context)
            .unwrap()
            .expect("complete event");
        assert_eq!(event.generation, 17);
        assert_eq!(event.trace_id, 1);
        assert_eq!(event.pid, 123);
        assert_eq!(event.tid, 456);
        assert_eq!(event.instructions.len(), 2);
        match &event.instructions[0] {
            ParsedInstruction::ExprError {
                expr,
                error_code,
                flags,
                failing_addr,
            } => {
                assert_eq!(expr, "memcmp(buf, hex(\"504f\"), 2)");
                assert_eq!(*error_code, 1);
                assert_eq!(*flags, 0);
                assert_eq!(*failing_addr, 0x1234_5678_9abc_def0u64);
            }
            other => panic!("unexpected first instruction: {other:?}"),
        }
        match &event.instructions[1] {
            ParsedInstruction::EndInstruction {
                total_instructions,
                execution_status,
            } => {
                assert_eq!(*total_instructions, 1);
                assert_eq!(*execution_status, 1); // partial_failure
            }
            other => panic!("unexpected last instruction: {other:?}"),
        }
    }

    #[test]
    fn test_parse_backtrace_instruction_with_frames() {
        let trace_context = TraceContext::new();
        let mut parser = StreamingTraceParser::new();

        let header = TraceEventHeader {
            magic: crate::consts::MAGIC,
            reserved: 0,
            generation: 0,
        };
        parser
            .process_segment(zerocopy::IntoBytes::as_bytes(&header), &trace_context)
            .unwrap();

        let message = TraceEventMessage {
            trace_id: 7,
            timestamp: 0,
            pid: 100,
            tid: 101,
        };
        parser
            .process_segment(zerocopy::IntoBytes::as_bytes(&message), &trace_context)
            .unwrap();

        let mut inst = Vec::new();
        inst.push(InstructionType::Backtrace as u8);
        inst.extend_from_slice(
            &((BACKTRACE_DATA_SIZE + BACKTRACE_FRAME_DATA_SIZE) as u16).to_le_bytes(),
        );
        inst.push(0);
        inst.push(8); // requested_depth
        inst.push(1); // frame_count
        inst.push(BACKTRACE_FLAG_INLINE);
        inst.push(BacktraceStatus::UnsupportedCfi as u8);
        inst.extend_from_slice(&0u16.to_le_bytes());
        inst.extend_from_slice(&0u16.to_le_bytes());
        inst.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        inst.extend_from_slice(&0x1234u64.to_le_bytes());
        inst.extend_from_slice(&0x7fff_0000_1234u64.to_le_bytes());
        inst.extend_from_slice(&0u16.to_le_bytes());
        inst.extend_from_slice(&0u16.to_le_bytes());
        inst.extend_from_slice(&0u32.to_le_bytes());

        inst.push(InstructionType::EndInstruction as u8);
        inst.extend_from_slice(&(std::mem::size_of::<EndInstructionData>() as u16).to_le_bytes());
        inst.push(0);
        inst.extend_from_slice(&1u16.to_le_bytes());
        inst.push(1);
        inst.push(0);

        let event = parser
            .process_segment(&inst, &trace_context)
            .unwrap()
            .expect("complete event");
        match &event.instructions[0] {
            ParsedInstruction::Backtrace {
                requested_depth,
                flags,
                status,
                frames,
                ..
            } => {
                assert_eq!(*requested_depth, 8);
                assert_eq!(*flags, BACKTRACE_FLAG_INLINE);
                assert_eq!(*status, BacktraceStatus::UnsupportedCfi);
                assert_eq!(frames.len(), 1);
                assert_eq!(frames[0].module_cookie, 0x1122_3344_5566_7788);
                assert_eq!(frames[0].pc, 0x1234);
                assert_eq!(frames[0].raw_ip, 0x7fff_0000_1234);
            }
            other => panic!("unexpected instruction: {other:?}"),
        }
    }

    #[test]
    fn compacts_parsed_prefix_when_instruction_needs_another_segment() {
        let mut trace_context = TraceContext::new();
        let string_index = trace_context
            .add_string("hello".to_string())
            .expect("add test string");
        let event = print_string_event(7, string_index.get());
        let end_instruction_size =
            std::mem::size_of::<InstructionHeader>() + std::mem::size_of::<EndInstructionData>();
        let split = event.len() - end_instruction_size + 2;
        let mut parser = StreamingTraceParser::new();

        assert!(parser
            .process_segment(&event[..split], &trace_context)
            .expect("parse first segment")
            .is_none());
        assert!(matches!(
            &parser.parse_state,
            ParseState::WaitingForInstructions { .. }
        ));
        assert_eq!(parser.buffer, event[split - 2..split]);

        let parsed = parser
            .process_segment(&event[split..], &trace_context)
            .expect("parse second segment")
            .expect("event completes");
        assert_eq!(parsed.trace_id, 7);
        assert_eq!(parsed.instructions.len(), 2);
        assert!(parser.buffer.is_empty());
    }

    #[test]
    fn ringbuf_preserves_the_next_event_after_completing_one() {
        let mut trace_context = TraceContext::new();
        let string_index = trace_context
            .add_string("hello".to_string())
            .expect("add test string");
        let first = print_string_event(1, string_index.get());
        let second = print_string_event(2, string_index.get());
        let mut segment = first;
        segment.extend_from_slice(&second);
        let mut parser = StreamingTraceParser::new();

        let first = parser
            .process_segment(&segment, &trace_context)
            .expect("parse concatenated events")
            .expect("first event completes");
        assert_eq!(first.trace_id, 1);
        assert_eq!(first.generation, 1);
        assert_eq!(parser.buffer, second);

        let second = parser
            .process_segment(&[], &trace_context)
            .expect("parse buffered event")
            .expect("second event completes");
        assert_eq!(second.trace_id, 2);
        assert_eq!(second.generation, 2);
        assert!(parser.buffer.is_empty());
    }

    #[test]
    fn test_format_string_only_consumes_contiguous_variables() {
        let event = ParsedTraceEvent {
            generation: 0,
            trace_id: 1,
            timestamp: 0,
            pid: 10,
            tid: 11,
            instructions: vec![
                ParsedInstruction::PrintString {
                    content: "{} {}".to_string(),
                },
                ParsedInstruction::PrintString {
                    content: "literal".to_string(),
                },
                ParsedInstruction::PrintVariable {
                    name: "value".to_string(),
                    type_encoding: TypeKind::I32,
                    formatted_value: "42".to_string(),
                    raw_data: vec![42],
                },
                ParsedInstruction::EndInstruction {
                    total_instructions: 3,
                    execution_status: 0,
                },
            ],
        };

        assert_eq!(
            event.to_formatted_output(),
            vec![
                "{} {}".to_string(),
                "literal".to_string(),
                "value (I32): 42".to_string(),
            ]
        );
    }

    #[test]
    fn escaped_braces_do_not_consume_following_variables() {
        let event = ParsedTraceEvent {
            generation: 0,
            trace_id: 1,
            timestamp: 0,
            pid: 10,
            tid: 11,
            instructions: vec![
                ParsedInstruction::PrintString {
                    content: "{{}}".to_string(),
                },
                ParsedInstruction::PrintVariable {
                    name: "value".to_string(),
                    type_encoding: TypeKind::I32,
                    formatted_value: "42".to_string(),
                    raw_data: vec![42],
                },
                ParsedInstruction::EndInstruction {
                    total_instructions: 2,
                    execution_status: 0,
                },
            ],
        };

        assert_eq!(
            event.to_formatted_output(),
            vec!["{{}}".to_string(), "value (I32): 42".to_string(),]
        );
    }

    #[test]
    fn escaped_braces_do_not_hide_real_placeholders() {
        let event = ParsedTraceEvent {
            generation: 0,
            trace_id: 1,
            timestamp: 0,
            pid: 10,
            tid: 11,
            instructions: vec![
                ParsedInstruction::PrintString {
                    content: "{{}} {}".to_string(),
                },
                ParsedInstruction::PrintVariable {
                    name: "value".to_string(),
                    type_encoding: TypeKind::I32,
                    formatted_value: "42".to_string(),
                    raw_data: vec![42],
                },
                ParsedInstruction::EndInstruction {
                    total_instructions: 2,
                    execution_status: 0,
                },
            ],
        };

        assert_eq!(event.to_formatted_output(), vec!["{} 42".to_string()]);
    }
}
