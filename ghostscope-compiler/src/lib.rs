// Keep library clippy-clean without allow attributes

pub mod ebpf;
pub mod script;
mod sema;

use crate::script::compiler::AstCompiler;
use ebpf::context::CodeGenError;
pub use ghostscope_dwarf::RuntimeCapabilities;
use ghostscope_dwarf::{BpfRecoveryKind, BpfRecoveryPlan, CompactUnwindRow};
use ghostscope_process::module_probe;
pub use ghostscope_process::{
    module_probe::FileOffset, HelperPidNamespace, PidFilterSpec, PidNamespaceId,
};
use script::parser::ParseError;
use std::borrow::Cow;
use std::num::NonZeroUsize;
use tracing::info;

pub fn hello() -> &'static str {
    "Hello from ghostscope-compiler!"
}

pub use ghostscope_protocol::bpf_abi::{
    BacktraceTailCallState, BacktraceUnwindRow, BACKTRACE_RA_AT_CFA_OFFSET, BACKTRACE_RA_REGISTER,
    BACKTRACE_RA_SAME_VALUE, BACKTRACE_RA_UNDEFINED, BACKTRACE_RA_VAL_CFA_OFFSET,
    BACKTRACE_RECOVERY_AT_CFA_OFFSET, BACKTRACE_RECOVERY_REGISTER, BACKTRACE_RECOVERY_SAME_VALUE,
    BACKTRACE_RECOVERY_UNDEFINED, BACKTRACE_RECOVERY_VAL_CFA_OFFSET, BACKTRACE_TAIL_NO_NEXT_SLOT,
    BACKTRACE_TAIL_STATE_ACTIVE_SLOT_OFFSET, BACKTRACE_TAIL_STATE_CURRENT_IP_OFFSET,
    BACKTRACE_TAIL_STATE_CURRENT_RBP_AVAILABLE_OFFSET, BACKTRACE_TAIL_STATE_CURRENT_RBP_OFFSET,
    BACKTRACE_TAIL_STATE_CURRENT_RSP_OFFSET, BACKTRACE_TAIL_STATE_ERROR_CODE_OFFSET,
    BACKTRACE_TAIL_STATE_EVENT_SIZE_OFFSET, BACKTRACE_TAIL_STATE_FLAGS_OFFSET,
    BACKTRACE_TAIL_STATE_FRAME_COUNT_OFFSET, BACKTRACE_TAIL_STATE_INST_OFFSET_OFFSET,
    BACKTRACE_TAIL_STATE_MODULE_BIAS_OFFSET, BACKTRACE_TAIL_STATE_MODULE_COOKIE_OFFSET,
    BACKTRACE_TAIL_STATE_NEXT_SLOT_OFFSET, BACKTRACE_TAIL_STATE_OFFSETS_FOUND_OFFSET,
    BACKTRACE_TAIL_STATE_REQUESTED_DEPTH_OFFSET, BACKTRACE_TAIL_STATE_SIZE,
    BACKTRACE_TAIL_STATE_TAIL_CALLS_OFFSET, BACKTRACE_UNWIND_ROW_CFA_OFFSET_OFFSET,
    BACKTRACE_UNWIND_ROW_CFA_REGISTER_OFFSET, BACKTRACE_UNWIND_ROW_PC_END_OFFSET,
    BACKTRACE_UNWIND_ROW_PC_START_OFFSET, BACKTRACE_UNWIND_ROW_RA_KIND_OFFSET,
    BACKTRACE_UNWIND_ROW_RA_OFFSET_OFFSET, BACKTRACE_UNWIND_ROW_RA_REGISTER_OFFSET,
    BACKTRACE_UNWIND_ROW_RBP_KIND_OFFSET, BACKTRACE_UNWIND_ROW_RBP_OFFSET_OFFSET,
    BACKTRACE_UNWIND_ROW_RBP_REGISTER_OFFSET, BACKTRACE_UNWIND_ROW_SIZE,
    BACKTRACE_UNWIND_ROW_UNSUPPORTED_CFI, BACKTRACE_UNWIND_WORDS_PER_ROW,
    BACKTRACE_UNWIND_WORD_CFA_OFFSET, BACKTRACE_UNWIND_WORD_PC_END, BACKTRACE_UNWIND_WORD_PC_START,
    BACKTRACE_UNWIND_WORD_RA_OFFSET, BACKTRACE_UNWIND_WORD_RBP_OFFSET,
    BACKTRACE_UNWIND_WORD_REGISTERS,
};

#[derive(Debug, thiserror::Error)]
pub enum CompileError {
    #[error("Parse error: {0}")]
    Parse(#[from] Box<ParseError>),

    #[error("Code generation error: {0}")]
    CodeGen(#[from] CodeGenError),

    #[error("LLVM error: {0}")]
    LLVM(String),

    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, CompileError>;

impl From<ParseError> for CompileError {
    fn from(err: ParseError) -> Self {
        CompileError::Parse(Box::new(err))
    }
}

impl CompileError {
    pub fn user_message(&self) -> Cow<'_, str> {
        match self {
            CompileError::Parse(err) => Cow::Owned(format!("Parse error: {err}")),
            CompileError::CodeGen(err) => err.user_message(),
            CompileError::LLVM(message) | CompileError::Other(message) => Cow::Borrowed(message),
        }
    }
}

impl CodeGenError {
    pub(crate) fn with_value_adapter_rejection(
        self,
        report: ghostscope_dwarf::ValueAdapterReport,
    ) -> Self {
        debug_assert!(matches!(
            report.outcome,
            ghostscope_dwarf::ValueAdapterOutcome::Rejected { .. }
        ));
        Self::ValueAdapterFallback {
            source: Box::new(self),
            report: Box::new(report),
        }
    }

    pub fn user_message(&self) -> Cow<'_, str> {
        match self {
            CodeGenError::VariableNotInScope(name) => {
                Cow::Owned(format!("Use of variable '{name}' outside of its scope"))
            }
            CodeGenError::VariableUnavailable(message) => Cow::Borrowed(message),
            CodeGenError::TypeSizeNotAvailable(name) => Cow::Owned(format!(
                "Variable '{name}' has no concrete DWARF size at this probe PC"
            )),
            CodeGenError::ValueAdapterFallback { source, report } => {
                let mut message = source.user_message().into_owned();
                if let Some(diagnostic) = format_value_adapter_rejection(report) {
                    message.push_str("\n\n");
                    message.push_str(&diagnostic);
                }
                Cow::Owned(message)
            }
            _ => Cow::Owned(self.to_string()),
        }
    }
}

fn format_value_adapter_rejection(report: &ghostscope_dwarf::ValueAdapterReport) -> Option<String> {
    let ghostscope_dwarf::ValueAdapterOutcome::Rejected { stage, reason } = &report.outcome else {
        return None;
    };
    let reason_code = stage.diagnostic_reason().code();
    let stage = match stage {
        ghostscope_dwarf::ValueAdapterStage::LayoutValidation => "layout-validation",
        ghostscope_dwarf::ValueAdapterStage::ReadPlanConstruction => "read-plan-construction",
    };
    let type_name = report
        .qualified_type_name
        .as_deref()
        .unwrap_or(&report.type_name);
    let mut lines = vec![
        concat!(
            "Rust value adapter diagnostic ",
            "(ordinary DWARF fallback also failed):"
        )
        .to_string(),
        format!(
            "  adapter: {}",
            report.adapter.as_deref().unwrap_or("unknown")
        ),
        format!("  type: {type_name}"),
        format!("  rejected at: {stage}"),
        format!("  reason: {reason}"),
    ];
    if let Some(version) = report.rustc_version {
        lines.push(format!("  target rustc: {version}"));
    }
    if let Some(version) = report.dwarf_version {
        lines.push(format!("  target DWARF: {version}"));
    }
    if let Some(producer) = &report.producer {
        lines.push(format!("  producer: {}", producer.raw));
    }
    lines.push(format!(
        "  Help: docs/value-diagnostics.md#{reason_code} (offline: ghostscope --value-diagnostics-help)"
    ));
    Some(lines.join("\n"))
}

// Public re-exports from script::compiler module
pub use script::compiler::{CompilationResult, TraceId, UProbeConfig};

/// Event output map type for eBPF tracing
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventMapType {
    /// BPF_MAP_TYPE_RINGBUF (requires kernel >= 5.8)
    RingBuf,
    /// BPF_MAP_TYPE_PERF_EVENT_ARRAY (kernel >= 4.3, fallback)
    PerfEventArray,
}

/// Default number of semantic children captured for each nested sequence.
pub const DEFAULT_VALUE_ADAPTER_SEQUENCE_ELEMENTS: usize = 4;

/// Maximum configurable number of semantic children per nested sequence.
pub const MAX_VALUE_ADAPTER_SEQUENCE_ELEMENTS: usize = 16;

/// Smallest event that can carry the fixed trace envelope and end marker.
///
/// Individual scripts require additional bytes for their trace instructions.
pub const MIN_TRACE_EVENT_SIZE: u32 =
    (std::mem::size_of::<ghostscope_protocol::trace_event::TraceEventHeader>()
        + std::mem::size_of::<ghostscope_protocol::trace_event::TraceEventMessage>()
        + std::mem::size_of::<ghostscope_protocol::trace_event::InstructionHeader>()
        + std::mem::size_of::<ghostscope_protocol::trace_event::EndInstructionData>()) as u32;

/// Compilation options including save options and eBPF map configuration
#[derive(Debug, Clone)]
pub struct CompileOptions {
    pub save_llvm_ir: bool,
    pub save_ebpf: bool,
    pub save_ast: bool,
    pub binary_path_hint: Option<String>,
    /// Explicit `-t` target path. When present, trace target resolution is
    /// scoped to this module even if DWARF was loaded from a `-p` PID.
    pub target_binary_path: Option<String>,
    pub ringbuf_size: u64,
    pub proc_module_offsets_max_entries: u64,
    /// Fixed capacity for DWARF compact CFI rows used by `bt`.
    pub backtrace_unwind_rows_max_entries: u32,
    pub perf_page_count: u32,
    pub event_map_type: EventMapType,
    /// Max bytes to read per memory-dump argument (format {:x}/{:s}).
    pub mem_dump_cap: u32,
    /// Maximum semantic child edges followed below a root value.
    pub value_adapter_max_nesting_depth: usize,
    /// Maximum semantic children captured for each nested sequence.
    pub value_adapter_max_sequence_elements: usize,
    /// Max bytes to compare for string/memory comparisons (strncmp/starts_with/memcmp)
    pub compare_cap: u32,
    /// Max total bytes in a single trace event (used for PerfEventArray accumulation buffer size).
    pub max_trace_event_size: u32,
    /// Max DWARF-unwound frames captured by each `bt`/`backtrace` instruction.
    pub backtrace_depth: u8,
    /// Optional single-address filter: if set, only the Nth (1-based) address
    /// resolved for a target will be compiled. When None, compile all.
    pub selected_index: Option<NonZeroUsize>,
    /// Optional PID filter strategy override.
    /// When None, compiler falls back to HostTgid using compile_script(pid).
    pub pid_filter_spec: Option<PidFilterSpec>,
    /// Optional PID namespace context used by special vars like `$pid`/`$tid`.
    /// This is independent of PID filtering and is primarily for `-t` mode.
    pub special_pid_ns: Option<HelperPidNamespace>,
    /// Optional PID namespace context used by `proc_module_offsets` lookups.
    ///
    /// In `-p` mode this only switches to the target PID-namespace view when
    /// GhostScope has an explicit namespace-local target PID that can be
    /// aliased back to the `/proc` key used to populate
    /// `proc_module_offsets`. Otherwise it stays on GhostScope's current
    /// `/proc`-visible PID view.
    ///
    /// In `-t` mode we continue to use GhostScope's own `/proc` view, because
    /// offsets are discovered from `/proc/<pid>/maps` in that namespace.
    pub proc_offsets_pid_ns: Option<HelperPidNamespace>,
    /// Optional original `-p` input PID for `$input_pid`.
    /// This is only available in `-p` mode.
    pub input_pid: Option<u32>,
    /// Leave PID namespace identities in load-time globals for prepared bundles.
    pub runtime_pid_binding: bool,
    /// Runtime/backend capabilities used to validate DWARF variable read plans.
    pub runtime_capabilities: RuntimeCapabilities,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            save_llvm_ir: false,
            save_ebpf: false,
            save_ast: false,
            binary_path_hint: None,
            target_binary_path: None,
            ringbuf_size: 262144,                  // 256KB
            proc_module_offsets_max_entries: 4096, // Default
            backtrace_unwind_rows_max_entries: DEFAULT_BACKTRACE_UNWIND_ROWS_MAX_ENTRIES,
            perf_page_count: 64,                   // 64 pages = 256KB per CPU
            event_map_type: EventMapType::RingBuf, // Default to RingBuf
            mem_dump_cap: 256,                     // Default per-arg dump cap (bytes)
            value_adapter_max_nesting_depth: ghostscope_dwarf::DEFAULT_VALUE_ADAPTER_NESTING_DEPTH,
            value_adapter_max_sequence_elements: DEFAULT_VALUE_ADAPTER_SEQUENCE_ELEMENTS,
            compare_cap: 64, // Default compare cap for strncmp/memcmp (bytes)
            max_trace_event_size: 32768, // Default event size cap (32KB)
            backtrace_depth: DEFAULT_BACKTRACE_DEPTH,
            selected_index: None,
            pid_filter_spec: None,
            special_pid_ns: None,
            proc_offsets_pid_ns: None,
            input_pid: None,
            runtime_pid_binding: false,
            runtime_capabilities: RuntimeCapabilities::default(),
        }
    }
}

pub const DEFAULT_BACKTRACE_DEPTH: u8 = 128;
pub const MAX_BACKTRACE_DEPTH: u8 = 128;
pub const DEFAULT_BACKTRACE_UNWIND_ROWS_MAX_ENTRIES: u32 = 65_536;
pub const MIN_BACKTRACE_UNWIND_ROWS_MAX_ENTRIES: u32 = 1_024;
pub const MAX_BACKTRACE_UNWIND_ROWS_MAX_ENTRIES: u32 = 1_048_576;

pub fn module_cookie_for_path(module_path: &str) -> u64 {
    module_probe::cookie_for_path(module_path)
}

pub fn backtrace_unwind_row_from_compact(
    row: &CompactUnwindRow,
) -> ghostscope_protocol::BacktraceUnwindRow {
    let Ok(plan) = row.bpf_fast_path_plan() else {
        return ghostscope_protocol::BacktraceUnwindRow {
            pc_start: row.pc_start,
            pc_end: row.pc_end,
            ra_kind: BACKTRACE_UNWIND_ROW_UNSUPPORTED_CFI,
            ..Default::default()
        };
    };

    let mut wire = ghostscope_protocol::BacktraceUnwindRow {
        pc_start: plan.pc_start,
        pc_end: plan.pc_end,
        cfa_offset: plan.cfa_offset,
        cfa_register: plan.cfa_register,
        ..Default::default()
    };

    let (ra_kind, ra_register, ra_offset) = backtrace_wire_recovery(plan.return_address);
    wire.ra_kind = ra_kind
        | if plan.return_address_signed {
            ghostscope_protocol::BACKTRACE_RECOVERY_SIGNED_RA
        } else {
            0
        };
    wire.ra_register = ra_register;
    wire.ra_offset = ra_offset;

    let (rbp_kind, rbp_register, rbp_offset) = backtrace_wire_recovery(plan.rbp);
    wire.rbp_kind = rbp_kind;
    wire.rbp_register = rbp_register;
    wire.rbp_offset = rbp_offset;

    wire
}

fn backtrace_wire_recovery(plan: BpfRecoveryPlan) -> (u8, u16, i64) {
    let kind = match plan.kind {
        BpfRecoveryKind::Undefined => BACKTRACE_RECOVERY_UNDEFINED,
        BpfRecoveryKind::SameValue => BACKTRACE_RECOVERY_SAME_VALUE,
        BpfRecoveryKind::Register => BACKTRACE_RECOVERY_REGISTER,
        BpfRecoveryKind::AtCfaOffset => BACKTRACE_RECOVERY_AT_CFA_OFFSET,
        BpfRecoveryKind::ValCfaOffset => BACKTRACE_RECOVERY_VAL_CFA_OFFSET,
    };
    (kind, plan.register, plan.offset)
}

/// Main compilation interface with DwarfAnalyzer (multi-module support)
///
/// This is the new multi-module interface that uses DwarfAnalyzer
/// to perform compilation across main executable and dynamic libraries
pub fn compile_script(
    script_source: &str,
    process_analyzer: &ghostscope_dwarf::DwarfAnalyzer,
    pid: Option<u32>,
    trace_id: Option<u32>,
    compile_options: &CompileOptions,
) -> Result<CompilationResult> {
    info!("Starting unified script compilation with DwarfAnalyzer (multi-module support)");

    // Step 1: Parse script to AST
    let program = script::parser::parse(script_source)?;
    info!("Parsed script with {} statements", program.statements.len());

    // Step 2: Use AstCompiler with full DwarfAnalyzer integration
    let mut compiler = AstCompiler::new(
        Some(process_analyzer),
        compile_options.binary_path_hint.clone(),
        trace_id.unwrap_or(0), // Default starting trace_id is 0 if not provided
        compile_options.clone(),
    );

    // Step 3: Compile using unified interface
    let result = compiler.compile_program(&program, pid)?;

    if result.uprobe_configs.is_empty() {
        if !result.failed_targets.is_empty() {
            tracing::warn!(
                "Compilation produced 0 uprobe configs; {} target(s) failed to compile",
                result.failed_targets.len()
            );
        } else {
            tracing::warn!(
                "Compilation completed with 0 uprobe configs (no attachable targets resolved)"
            );
        }
    } else {
        info!(
            "Successfully compiled script: {} trace points, {} uprobe configs",
            result.trace_count,
            result.uprobe_configs.len()
        );
    }

    // Concise summary for downstream logs
    info!(
        "Compilation summary: trace_points={}, uprobe_configs={}, failed_targets={}",
        result.trace_count,
        result.uprobe_configs.len(),
        result.failed_targets.len()
    );

    Ok(result)
}

/// Print AST for debugging
pub fn print_ast(program: &crate::script::Program) {
    info!("\n=== AST Tree ===");
    info!("Program:");
    for (i, stmt) in program.statements.iter().enumerate() {
        info!("  Statement {}: {:?}", i, stmt);
    }
    info!("=== End AST Tree ===\n");
}

/// Save AST to file
pub fn save_ast_to_file(program: &crate::script::Program, filename: &str) -> Result<()> {
    let mut ast_content = String::new();
    ast_content.push_str("=== AST Tree ===\n");
    ast_content.push_str("Program:\n");
    for (i, stmt) in program.statements.iter().enumerate() {
        ast_content.push_str(&format!("  Statement {i}: {stmt:?}\n"));
    }
    ast_content.push_str("=== End AST Tree ===\n");

    let file_path = format!("{filename}.txt");
    std::fs::write(&file_path, ast_content)
        .map_err(|e| CompileError::Other(format!("Failed to save AST file '{file_path}': {e}")))?;

    Ok(())
}

/// Format eBPF bytecode as hexadecimal string for inspection
pub fn format_ebpf_bytecode(bytecode: &[u8]) -> String {
    bytecode
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<String>>()
        .join(" ")
}

/// Generate filename for AST files
pub fn generate_file_name_for_ast(pid: Option<u32>, binary_path: Option<&str>) -> String {
    let pid_part = pid
        .map(|p| p.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let exec_part = binary_path
        .and_then(|path| std::path::Path::new(path).file_name())
        .and_then(|name| name.to_str())
        .unwrap_or("unknown");

    format!("gs_{pid_part}_{exec_part}_ast")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghostscope_dwarf::{CfaRulePlan, ModuleId, RegisterRecoveryPlan};

    #[test]
    fn user_message_strips_codegen_prefix_for_unavailable_variable() {
        let err = CompileError::CodeGen(CodeGenError::VariableUnavailable(
            "'x' is optimized out at the selected probe PC".to_string(),
        ));

        assert_eq!(
            err.user_message().as_ref(),
            "'x' is optimized out at the selected probe PC"
        );
    }

    #[test]
    fn user_message_formats_scope_errors_for_users() {
        let err = CompileError::CodeGen(CodeGenError::VariableNotInScope("x".to_string()));

        assert_eq!(
            err.user_message().as_ref(),
            "Use of variable 'x' outside of its scope"
        );
    }

    #[test]
    fn user_message_appends_rejected_value_adapter_context() {
        let report = ghostscope_dwarf::ValueAdapterReport {
            source_language: ghostscope_dwarf::SourceLanguage::Rust,
            type_name: "String".to_string(),
            qualified_type_name: Some("alloc::string::String".to_string()),
            adapter: Some("String".to_string()),
            producer: Some(ghostscope_dwarf::ProducerInfo::new(
                "clang LLVM (rustc version 1.88.0)",
            )),
            rustc_version: Some(ghostscope_dwarf::RustcVersion::new(1, 88, 0)),
            dwarf_version: Some(4),
            outcome: ghostscope_dwarf::ValueAdapterOutcome::Rejected {
                stage: ghostscope_dwarf::ValueAdapterStage::LayoutValidation,
                reason: "missing String Vec layout".to_string(),
            },
        };
        let err = CompileError::CodeGen(
            CodeGenError::TypeSizeNotAvailable("value".to_string())
                .with_value_adapter_rejection(report),
        );
        let message = err.user_message();

        assert!(message.contains("Variable 'value' has no concrete DWARF size"));
        assert!(message.contains("adapter: String"));
        assert!(message.contains("type: alloc::string::String"));
        assert!(message.contains("rejected at: layout-validation"));
        assert!(message.contains("reason: missing String Vec layout"));
        assert!(message.contains("target rustc: 1.88.0"));
        assert!(message.contains("target DWARF: 4"));
    }

    #[test]
    fn backtrace_unwind_row_layout_matches_bpf_map_value() {
        assert_eq!(BACKTRACE_UNWIND_ROW_SIZE, 56);
        assert_eq!(BACKTRACE_UNWIND_ROW_PC_START_OFFSET, 0);
        assert_eq!(BACKTRACE_UNWIND_ROW_PC_END_OFFSET, 8);
        assert_eq!(BACKTRACE_UNWIND_ROW_CFA_OFFSET_OFFSET, 16);
        assert_eq!(BACKTRACE_UNWIND_ROW_RA_OFFSET_OFFSET, 24);
        assert_eq!(BACKTRACE_UNWIND_ROW_RBP_OFFSET_OFFSET, 32);
        assert_eq!(BACKTRACE_UNWIND_ROW_CFA_REGISTER_OFFSET, 40);
        assert_eq!(BACKTRACE_UNWIND_ROW_RA_REGISTER_OFFSET, 42);
        assert_eq!(BACKTRACE_UNWIND_ROW_RBP_REGISTER_OFFSET, 44);
        assert_eq!(BACKTRACE_UNWIND_ROW_RA_KIND_OFFSET, 46);
        assert_eq!(BACKTRACE_UNWIND_ROW_RBP_KIND_OFFSET, 47);
    }

    #[test]
    fn backtrace_unwind_row_encoding_covers_the_fast_path_contract() {
        let cases = [
            (
                RegisterRecoveryPlan::Undefined,
                BACKTRACE_RECOVERY_UNDEFINED,
                16,
                0,
            ),
            (
                RegisterRecoveryPlan::SameValue { register: 16 },
                BACKTRACE_RECOVERY_SAME_VALUE,
                16,
                0,
            ),
            (
                RegisterRecoveryPlan::Register { register: 6 },
                BACKTRACE_RECOVERY_REGISTER,
                6,
                0,
            ),
            (
                RegisterRecoveryPlan::AtCfaOffset { offset: -8 },
                BACKTRACE_RECOVERY_AT_CFA_OFFSET,
                16,
                -8,
            ),
            (
                RegisterRecoveryPlan::ValCfaOffset { offset: -16 },
                BACKTRACE_RECOVERY_VAL_CFA_OFFSET,
                16,
                -16,
            ),
        ];

        for (return_address, expected_kind, expected_register, expected_offset) in cases {
            let compact = CompactUnwindRow {
                architecture: ghostscope_platform::TargetArch::X86_64,
                module: ModuleId(1),
                pc_start: 0x1000,
                pc_end: 0x1010,
                cfa: CfaRulePlan::RegPlusOffset {
                    register: 7,
                    offset: 16,
                },
                return_address_register: 16,
                return_address_signed: false,
                return_address,
                sp: None,
                rbp: None,
            };
            let wire = backtrace_unwind_row_from_compact(&compact);

            assert_eq!(wire.ra_kind, expected_kind);
            assert_eq!(wire.ra_register, expected_register);
            assert_eq!(wire.ra_offset, expected_offset);
            assert_eq!(wire.rbp_kind, BACKTRACE_RECOVERY_SAME_VALUE);
            assert_eq!(wire.rbp_register, 6);
            let mut signed = compact;
            signed.return_address_signed = true;
            let signed_wire = backtrace_unwind_row_from_compact(&signed);
            assert_eq!(
                signed_wire.ra_kind,
                expected_kind | ghostscope_protocol::BACKTRACE_RECOVERY_SIGNED_RA
            );
            assert_eq!(signed_wire.ra_register, wire.ra_register);
            assert_eq!(signed_wire.ra_offset, wire.ra_offset);
        }

        let compact = CompactUnwindRow {
            architecture: ghostscope_platform::TargetArch::X86_64,
            module: ModuleId(1),
            pc_start: 0x2000,
            pc_end: 0x2010,
            cfa: CfaRulePlan::RegPlusOffset {
                register: 7,
                offset: 16,
            },
            return_address_register: 16,
            return_address_signed: false,
            return_address: RegisterRecoveryPlan::AtCfaOffset { offset: -8 },
            sp: None,
            rbp: Some(RegisterRecoveryPlan::Undefined),
        };
        let wire = backtrace_unwind_row_from_compact(&compact);
        assert_eq!(wire.rbp_kind, BACKTRACE_RECOVERY_UNDEFINED);
        assert_eq!(wire.rbp_register, 6);
    }

    #[test]
    fn backtrace_unwind_row_encoding_preserves_unsupported_ranges() {
        let compact = CompactUnwindRow {
            architecture: ghostscope_platform::TargetArch::X86_64,
            module: ModuleId(1),
            pc_start: 0x1000,
            pc_end: 0x1010,
            cfa: CfaRulePlan::RegPlusOffset {
                register: 7,
                offset: 16,
            },
            return_address_register: 16,
            return_address_signed: false,
            return_address: RegisterRecoveryPlan::Register { register: 3 },
            sp: None,
            rbp: None,
        };

        let wire = backtrace_unwind_row_from_compact(&compact);
        assert_eq!(wire.pc_start, compact.pc_start);
        assert_eq!(wire.pc_end, compact.pc_end);
        assert_eq!(wire.ra_kind, BACKTRACE_UNWIND_ROW_UNSUPPORTED_CFI);
    }

    #[test]
    fn backtrace_tail_call_state_layout_matches_bpf_accessors() {
        assert_eq!(BACKTRACE_TAIL_STATE_SIZE, 64);
        assert_eq!(BACKTRACE_TAIL_STATE_CURRENT_IP_OFFSET, 0);
        assert_eq!(BACKTRACE_TAIL_STATE_CURRENT_RSP_OFFSET, 8);
        assert_eq!(BACKTRACE_TAIL_STATE_CURRENT_RBP_OFFSET, 16);
        assert_eq!(BACKTRACE_TAIL_STATE_MODULE_BIAS_OFFSET, 24);
        assert_eq!(BACKTRACE_TAIL_STATE_MODULE_COOKIE_OFFSET, 32);
        assert_eq!(BACKTRACE_TAIL_STATE_INST_OFFSET_OFFSET, 40);
        assert_eq!(BACKTRACE_TAIL_STATE_EVENT_SIZE_OFFSET, 44);
        assert_eq!(BACKTRACE_TAIL_STATE_FRAME_COUNT_OFFSET, 48);
        assert_eq!(BACKTRACE_TAIL_STATE_REQUESTED_DEPTH_OFFSET, 49);
        assert_eq!(BACKTRACE_TAIL_STATE_OFFSETS_FOUND_OFFSET, 50);
        assert_eq!(BACKTRACE_TAIL_STATE_TAIL_CALLS_OFFSET, 51);
        assert_eq!(BACKTRACE_TAIL_STATE_FLAGS_OFFSET, 52);
        assert_eq!(BACKTRACE_TAIL_STATE_ACTIVE_SLOT_OFFSET, 53);
        assert_eq!(BACKTRACE_TAIL_STATE_ERROR_CODE_OFFSET, 54);
        assert_eq!(BACKTRACE_TAIL_STATE_NEXT_SLOT_OFFSET, 56);
        assert_eq!(BACKTRACE_TAIL_STATE_CURRENT_RBP_AVAILABLE_OFFSET, 57);
    }
}
