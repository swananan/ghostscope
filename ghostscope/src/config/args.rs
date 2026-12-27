use anyhow::Result;
use clap::{Args as ClapArgs, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use tracing::warn;

use crate::config::settings::DebuginfodMode;

#[derive(Debug, Clone, Copy, PartialEq, ValueEnum, serde::Serialize, serde::Deserialize)]
pub enum LayoutMode {
    /// Horizontal layout: panels arranged side by side (4:3:3 ratio)
    Horizontal,
    /// Vertical layout: panels arranged top to bottom (4:3:3 ratio)
    Vertical,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, serde::Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum ScriptOutputMode {
    #[default]
    Pretty,
    Plain,
    Jsonl,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, serde::Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum ScriptTimestampFormat {
    #[default]
    Local,
    Boot,
    None,
}

#[derive(Debug, Clone)]
pub enum ParsedCommand {
    Trace(Box<ParsedArgs>),
    Prepare(PrepareArgs),
    RunBundle(RunBundleArgs),
    InspectBundle(InspectBundleArgs),
    Bpffs(BpffsCommand),
    ScriptHelp,
    ValueDiagnosticsHelp,
}

#[derive(ClapArgs, Debug, Clone)]
pub struct PrepareArgs {
    /// Primary module to compile against, without attaching to a process
    #[arg(short = 't', long = "target", value_name = "PATH")]
    pub target: String,
    /// Additional ELF module to include in offline script resolution (repeatable)
    #[arg(long = "module", value_name = "PATH")]
    pub modules: Vec<PathBuf>,
    #[arg(
        long,
        required_unless_present = "script_file",
        conflicts_with = "script_file"
    )]
    pub script: Option<String>,
    #[arg(long, value_name = "PATH")]
    pub script_file: Option<PathBuf>,
    /// New bundle file; an existing file is never overwritten
    #[arg(short = 'o', long = "output")]
    pub output: PathBuf,
    #[arg(long)]
    pub config: Option<PathBuf>,
    #[arg(long)]
    pub debug_file: Option<PathBuf>,
}

#[derive(ClapArgs, Debug, Clone)]
pub struct InspectBundleArgs {
    /// Prepared bundle to inspect without opening target modules or loading BPF
    pub bundle: PathBuf,
    /// Emit machine-readable metadata without bytecode or decoding tables
    #[arg(long)]
    pub json: bool,
}

#[derive(ClapArgs, Debug, Clone)]
pub struct RunBundleArgs {
    pub bundle: PathBuf,
    /// Limit tracing to one existing host process; otherwise -t is required
    #[arg(short = 'p', long = "pid", required_unless_present = "target", value_parser = clap::value_parser!(u32).range(1..=i32::MAX as i64))]
    pub pid: Option<u32>,
    /// Primary module path; without -p, trace all prepared modules across processes
    #[arg(short = 't', long = "target")]
    pub target: Option<String>,
    /// Relocate a saved module by its full path or unique path suffix (repeatable)
    #[arg(long = "module-path", value_name = "MODULE=PATH")]
    pub module_paths: Vec<String>,
    #[arg(long, value_enum, default_value = "pretty")]
    pub script_output: ScriptOutputMode,
    #[arg(long)]
    pub no_status: bool,
    /// Print attachment phase durations in microseconds as JSON on stderr
    #[arg(long)]
    pub startup_timings: bool,
    #[arg(long, value_name = "TEXT", hide = true)]
    pub emit_ready_marker: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BpffsCommand {
    Prune(BpffsPruneArgs),
}

#[derive(ClapArgs, Debug, Clone, PartialEq, Eq)]
pub struct BpffsPruneArgs {
    /// Show what would be removed without deleting anything
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub dry_run: bool,

    /// Remove one specific pid-starttime pin directory
    #[arg(long, value_name = "PID-STARTTIME")]
    pub instance: Option<String>,

    /// Remove all pid-starttime pin directories, including live instances
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub all: bool,

    /// Confirm destructive operation for --all
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub force: bool,

    /// Emit machine-readable JSON output
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub json: bool,
}

impl BpffsPruneArgs {
    pub fn validate(&self) -> Result<()> {
        if self.all && self.instance.is_some() {
            return Err(anyhow::anyhow!(
                "--all and --instance cannot be used together"
            ));
        }

        if self.all && !self.force && !self.dry_run {
            return Err(anyhow::anyhow!(
                "--all requires --force because it removes live pid-starttime directories"
            ));
        }

        if self.force && !self.all {
            return Err(anyhow::anyhow!("--force is only valid together with --all"));
        }

        if let Some(instance) = &self.instance {
            if parse_pid_starttime(instance).is_none() {
                return Err(anyhow::anyhow!(
                    "--instance must use pid-starttime format, for example 1234-567890"
                ));
            }
        }

        Ok(())
    }
}

#[derive(Subcommand, Debug)]
enum TopLevelCommand {
    /// Compile a reusable trace bundle without BPF privileges
    Prepare(PrepareArgs),
    /// Attach a prepared trace bundle without DWARF parsing or LLVM codegen
    RunBundle(RunBundleArgs),
    /// Inspect a trace bundle without tracing privileges or target files
    InspectBundle(InspectBundleArgs),
    /// Manage GhostScope bpffs pin directories
    Bpffs(BpffsArgs),
}

#[derive(ClapArgs, Debug)]
struct BpffsArgs {
    #[command(subcommand)]
    command: BpffsSubcommand,
}

#[derive(Subcommand, Debug)]
enum BpffsSubcommand {
    /// Prune stale or explicitly selected GhostScope bpffs pin directories
    Prune(BpffsPruneArgs),
}

#[derive(Parser, Debug)]
#[command(name = "ghostscope")]
#[command(
    about = "A DWARF-aware eBPF tracer with cgdb-like TUI - explore live processes at runtime"
)]
#[command(version = env!("CARGO_PKG_VERSION"))]
pub struct Args {
    /// Binary file to debug (path or name)
    pub binary: Option<String>,

    /// Target file for analysis (executable, shared library, or static library)
    /// Can be an absolute or relative path. Relative paths are converted to absolute paths
    /// based on the command execution directory. Search order for relative paths:
    /// 1. Current working directory
    /// 2. Same directory as the ghostscope command
    ///
    /// - Can be used together with -p to trace this target module in a specific PID
    #[arg(long, short = 't', value_name = "PATH")]
    pub target: Option<String>,

    /// Process ID to attach to
    #[arg(long, short = 'p', value_name = "PID")]
    pub pid: Option<u32>,

    /// Log file path (default: ./ghostscope.log)
    #[arg(long, value_name = "PATH")]
    pub log_file: Option<PathBuf>,

    /// Emit a readiness marker after script compilation and uprobe attachment
    /// (stdout for text output, stderr for JSONL).
    #[arg(long, value_name = "TEXT", hide = true)]
    pub emit_ready_marker: Option<String>,

    /// Enable logging to file (overrides config file)
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub log: bool,

    /// Disable logging completely (overrides config file)
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub no_log: bool,

    /// Enable console/stderr logging in addition to file logging (overrides config file)
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub log_console: bool,

    /// Disable console/stderr logging, file logging only (overrides config file)
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub no_log_console: bool,

    /// Set log level (error, warn, info, debug, trace)
    /// RUST_LOG, when set, controls the final tracing filter. Otherwise
    /// GhostScope uses the effective --log-level/config log_level value.
    #[arg(long, value_name = "LEVEL")]
    pub log_level: Option<String>,

    /// Specify custom configuration file path
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Explicit debug information file path for the target module (overrides auto-detection)
    /// Binding rules:
    /// 1. With -t, applies to that target binary or shared library
    /// 2. With -p only, applies to /proc/<pid>/exe (the main executable)
    /// 3. With -p and -t, applies to the -t target module
    ///
    /// Auto-detection otherwise searches:
    /// 1. Binary itself (.debug_info sections)
    /// 2. Local separate debug files by Build-ID or .gnu_debuglink
    /// 3. debuginfod by Build-ID when enabled
    ///
    /// .gnu_debugdata is not loaded currently. Default local debug search paths
    /// include /usr/lib/debug and /usr/local/lib/debug unless overridden in config.
    #[arg(long, short = 'd', value_name = "PATH")]
    pub debug_file: Option<PathBuf>,

    /// Allow non-strict debug file matching (CRC/Build-ID mismatches)
    /// Default is strict (disabled). When set, CRC/Build-ID mismatches are allowed with WARN logs.
    /// Accepted files must still contain usable .debug_info.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub allow_loose_debug_match: bool,

    /// debuginfod mode: off, on, or ask (confirm once per TUI session; off in CLI).
    #[arg(long, value_name = "MODE", value_enum)]
    pub debuginfod: Option<DebuginfodMode>,

    /// debuginfod server URL. May be passed more than once.
    #[arg(long = "debuginfod-url", value_name = "URL")]
    pub debuginfod_urls: Vec<String>,

    /// debuginfod cache directory.
    #[arg(long = "debuginfod-cache-dir", value_name = "DIR")]
    pub debuginfod_cache_dir: Option<PathBuf>,

    /// debuginfod request timeout in seconds. Use 0 for no request timeout.
    #[arg(long = "debuginfod-timeout-secs", value_name = "SECONDS")]
    pub debuginfod_timeout_secs: Option<u64>,

    /// debuginfod maximum response size in bytes. Use 0 for no explicit cap.
    #[arg(long = "debuginfod-max-size", value_name = "BYTES")]
    pub debuginfod_max_size: Option<u64>,

    /// Script to execute (inline script - optional for TUI mode)
    #[arg(long, short = 's', value_name = "SCRIPT")]
    pub script: Option<String>,

    /// Script file path (optional for debugging - TUI mode accepts user input)
    #[arg(long, value_name = "PATH")]
    pub script_file: Option<PathBuf>,

    /// Print the current embedded GhostScope script reference and exit
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub script_help: bool,

    /// Print the embedded guide to value failures, display fallbacks, and capture limits and exit
    #[arg(long, action = clap::ArgAction::SetTrue, conflicts_with = "script_help")]
    pub value_diagnostics_help: bool,

    /// Start in TUI mode (default behavior when no script provided)
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub tui: bool,

    /// Treat following tokens as the target program and its arguments
    #[arg(long = "args", action = clap::ArgAction::SetTrue)]
    pub args_separator: bool,

    /// Script-mode event stdout formatting: pretty, plain, or versioned jsonl
    #[arg(long, value_name = "MODE", value_enum)]
    pub script_output: Option<ScriptOutputMode>,

    /// Compile and resolve trace targets without attaching uprobes
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub dry_run: bool,

    /// Parse target debug information into the persistent analysis cache and exit
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub prepare: bool,

    /// Directory for persistent parsed DWARF analysis data
    #[arg(long, value_name = "DIR", conflicts_with = "no_analysis_cache")]
    pub analysis_cache_dir: Option<PathBuf>,

    /// Disable persistent parsed DWARF analysis caching
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub no_analysis_cache: bool,

    /// Include detailed target and variable diagnostics in dry-run output
    #[arg(long = "dry-run-details", requires = "dry_run", action = clap::ArgAction::SetTrue)]
    pub dry_run_details: bool,

    /// Enable interactive DWARF/script/attach status prompts on stderr
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub status: bool,

    /// Disable interactive DWARF/script/attach status prompts on stderr
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub no_status: bool,

    /// Timestamp style used by pretty script output: local, boot, or none
    #[arg(long, value_name = "FORMAT", value_enum)]
    pub script_timestamp: Option<ScriptTimestampFormat>,

    /// Maximum script events rendered per second in CLI mode before suppressing output. 0 disables the limiter.
    #[arg(long = "script-output-events-per-sec", value_name = "N")]
    pub script_output_events_per_sec: Option<u64>,

    /// Max DWARF-unwound frames captured by each bt/backtrace instruction.
    #[arg(long = "backtrace-depth", value_name = "N", value_parser = clap::value_parser!(u8).range(1..=128))]
    pub backtrace_depth: Option<u8>,

    /// Keep rendering bt/backtrace with available symbols, module offsets, or raw addresses, but do not load compact CFI for newly mapped modules.
    #[arg(long = "no-backtrace-runtime-modules", action = clap::ArgAction::SetTrue)]
    pub no_backtrace_runtime_modules: bool,

    /// Maximum number of newly mapped modules whose CFI is attempted for bt/backtrace during this run.
    #[arg(long = "backtrace-runtime-modules-max", value_name = "N", value_parser = clap::value_parser!(u32).range(1..=1024))]
    pub backtrace_runtime_modules_max: Option<u32>,

    /// Per-module timeout in milliseconds for runtime bt/backtrace CFI loading.
    #[arg(long = "backtrace-runtime-module-timeout-ms", value_name = "MS", value_parser = clap::value_parser!(u64).range(100..=600_000))]
    pub backtrace_runtime_module_timeout_ms: Option<u64>,

    /// Save LLVM IR files for each trace pattern (debug: true, release: false)
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub save_llvm_ir: bool,

    /// Disable saving LLVM IR files (overrides default behavior)
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub no_save_llvm_ir: bool,

    /// Save eBPF bytecode files for each trace pattern (debug: true, release: false)  
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub save_ebpf: bool,

    /// Disable saving eBPF bytecode files (overrides default behavior)
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub no_save_ebpf: bool,

    /// Save AST files for each trace pattern (debug: true, release: false)
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub save_ast: bool,

    /// Disable saving AST files (overrides default behavior)
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub no_save_ast: bool,

    /// TUI layout mode: horizontal (h) or vertical (v)
    /// horizontal: panels arranged side by side (4:3:3 ratio)
    /// vertical: panels arranged top to bottom (4:3:3 ratio)
    #[arg(long, value_name = "MODE", value_enum, default_value = "horizontal")]
    pub layout: LayoutMode,

    /// Force using PerfEventArray instead of RingBuf (for testing only)
    /// WARNING: This is for testing purposes only. PerfEventArray has performance overhead
    /// compared to RingBuf on kernels >= 5.8
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub force_perf_event_array: bool,

    /// Enable sleepable uprobes for this run. Requires Linux 6.0+ and may
    /// increase probe-hit latency when user-memory pages must be faulted in.
    /// Cannot be combined with --force-perf-event-array.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub sleepable_uprobe: bool,

    /// Re-enable sysmon eBPF for standalone -t if config disabled it.
    /// Standalone -t starts sysmon by default; -t with -p does not use sysmon.
    #[arg(
        long = "enable-sysmon-for-target",
        alias = "enable-sysmon-shared-lib",
        action = clap::ArgAction::SetTrue
    )]
    pub enable_sysmon_for_target: bool,

    /// Show the source panel explicitly (overrides config)
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub source_panel: bool,

    /// Hide the source panel (overrides config)
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub no_source_panel: bool,

    /// Remaining positional arguments passed to the target binary
    pub remaining: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ParsedArgs {
    pub binary_path: Option<String>,
    pub target_path: Option<String>,
    pub binary_args: Vec<String>,
    pub log_file: Option<PathBuf>,
    pub emit_ready_marker: Option<String>,
    pub enable_logging: bool,
    pub enable_console_logging: bool,
    pub log_level: crate::config::settings::LogLevel,
    pub has_explicit_log_flag: bool, // Track if --log/--no-log was explicitly provided
    pub has_explicit_console_log_flag: bool, // Track if --log-console/--no-log-console was explicitly provided
    pub config: Option<PathBuf>,
    pub debug_file: Option<PathBuf>,
    pub script: Option<String>,
    pub script_file: Option<PathBuf>,
    pub pid: Option<u32>,
    pub tui_mode: bool,
    pub dry_run: bool,
    pub dry_run_details: bool,
    pub prepare: bool,
    pub analysis_cache_dir: Option<PathBuf>,
    pub no_analysis_cache: bool,
    pub script_output: Option<ScriptOutputMode>,
    pub status_enabled: bool,
    pub has_explicit_status_flag: bool,
    pub script_timestamp: Option<ScriptTimestampFormat>,
    pub script_output_events_per_sec: Option<u64>,
    pub backtrace_depth: Option<u8>,
    pub no_backtrace_runtime_modules: bool,
    pub backtrace_runtime_modules_max: Option<u32>,
    pub backtrace_runtime_module_timeout_ms: Option<u64>,
    pub should_save_llvm_ir: bool,
    pub should_save_ebpf: bool,
    pub should_save_ast: bool,
    pub layout_mode: LayoutMode,
    pub force_perf_event_array: bool,
    pub sleepable_uprobe: bool,
    pub enable_sysmon_for_target: bool,
    pub allow_loose_debug_match: bool,
    pub debuginfod: Option<DebuginfodMode>,
    pub debuginfod_urls: Vec<String>,
    pub debuginfod_cache_dir: Option<PathBuf>,
    pub debuginfod_timeout_secs: Option<u64>,
    pub debuginfod_max_size: Option<u64>,
    pub source_panel: bool,
    pub no_source_panel: bool,
}

fn parse_pid_starttime(value: &str) -> Option<(u32, u64)> {
    let (pid, starttime) = value.split_once('-')?;
    let pid = pid.parse::<u32>().ok()?;
    let starttime = starttime.parse::<u64>().ok()?;
    Some((pid, starttime))
}

impl Args {
    /// Parse command line arguments with special handling for --args
    pub fn parse_args() -> ParsedCommand {
        let args: Vec<String> = std::env::args().collect();
        Self::parse_args_from(args)
    }

    fn parse_args_from(args: Vec<String>) -> ParsedCommand {
        if matches!(
            args.get(1).map(String::as_str),
            Some("prepare" | "run-bundle" | "inspect-bundle")
        ) {
            return Self::try_parse_dispatch(&args).unwrap_or_else(|e| e.exit());
        }
        let bpffs_prune_invocation = Self::is_bpffs_prune_invocation(&args);
        let args_pos = args.iter().position(|arg| arg == "--args");
        if Self::is_reference_help_invocation(&args, args_pos) {
            // Documentation requests do not inspect the target's arguments.
            return Self::try_parse_dispatch(&args[..args_pos.unwrap_or(args.len())])
                .unwrap_or_else(|e| e.exit());
        }

        if let Some(args_pos) = args_pos {
            // `--args` belongs to trace mode; bpffs maintenance commands do not use it.
            if bpffs_prune_invocation {
                return Self::try_parse_dispatch(&args).unwrap_or_else(|e| e.exit());
            }
            return ParsedCommand::Trace(Box::new(Self::parse_trace_args_with_split(
                args, args_pos,
            )));
        }

        if bpffs_prune_invocation {
            return Self::try_parse_dispatch(&args).unwrap_or_else(|e| e.exit());
        }

        match Self::try_parse_dispatch(&args) {
            Ok(command) => command,
            Err(_err) if matches!(args.get(1).map(String::as_str), Some("bpffs")) => {
                ParsedCommand::Trace(Box::new(Self::parse_trace_args(args)))
            }
            Err(err) => err.exit(),
        }
    }

    fn is_bpffs_prune_invocation(args: &[String]) -> bool {
        matches!(
            (
                args.get(1).map(String::as_str),
                args.get(2).map(String::as_str)
            ),
            (Some("bpffs"), Some("prune"))
        )
    }

    fn is_reference_help_invocation(args: &[String], args_pos: Option<usize>) -> bool {
        args[..args_pos.unwrap_or(args.len())]
            .iter()
            .any(|arg| matches!(arg.as_str(), "--script-help" | "--value-diagnostics-help"))
    }

    fn parse_trace_args(args: Vec<String>) -> ParsedArgs {
        // Look for --args flag
        if let Some(args_pos) = args.iter().position(|arg| arg == "--args") {
            Self::parse_trace_args_with_split(args, args_pos)
        } else {
            // Normal parsing without --args
            let parsed = Args::try_parse_from(&args).unwrap_or_else(|e| e.exit());
            let binary_path = parsed.binary.clone();
            let binary_args = parsed.remaining.clone();
            Self::parsed_trace_args_from_clap(parsed, binary_path, binary_args)
                .unwrap_or_else(|e| e.exit())
        }
    }

    fn parse_trace_args_with_split(args: Vec<String>, args_pos: usize) -> ParsedArgs {
        // Everything after --args is for the target binary
        let (before_args, after_args) = args.split_at(args_pos);

        // Parse options before --args
        let modified_args = before_args.to_vec();

        let parsed = Args::try_parse_from(&modified_args).unwrap_or_else(|e| e.exit());

        // Extract binary and its arguments from after --args
        let after_args = &after_args[1..]; // Skip the --args flag itself
        let (binary_path, binary_args) = if !after_args.is_empty() {
            (Some(after_args[0].clone()), after_args[1..].to_vec())
        } else {
            (None, Vec::new())
        };

        Self::parsed_trace_args_from_clap(parsed, binary_path, binary_args)
            .unwrap_or_else(|e| e.exit())
    }

    fn command_with_subcommands() -> clap::Command {
        TopLevelCommand::augment_subcommands(Args::command())
    }

    fn try_parse_dispatch(args: &[String]) -> std::result::Result<ParsedCommand, clap::Error> {
        let matches =
            Self::command_with_subcommands().try_get_matches_from(args.iter().cloned())?;

        if matches.get_flag("script_help") {
            return Ok(ParsedCommand::ScriptHelp);
        }
        if matches.get_flag("value_diagnostics_help") {
            return Ok(ParsedCommand::ValueDiagnosticsHelp);
        }

        if let Some(("prepare", sub_matches)) = matches.subcommand() {
            return Ok(ParsedCommand::Prepare(PrepareArgs::from_arg_matches(
                sub_matches,
            )?));
        }
        if let Some(("run-bundle", sub_matches)) = matches.subcommand() {
            return Ok(ParsedCommand::RunBundle(RunBundleArgs::from_arg_matches(
                sub_matches,
            )?));
        }
        if let Some(("inspect-bundle", sub_matches)) = matches.subcommand() {
            return Ok(ParsedCommand::InspectBundle(
                InspectBundleArgs::from_arg_matches(sub_matches)?,
            ));
        }
        if let Some(("bpffs", sub_matches)) = matches.subcommand() {
            let bpffs = BpffsArgs::from_arg_matches(sub_matches)?;
            return Ok(ParsedCommand::Bpffs(match bpffs.command {
                BpffsSubcommand::Prune(prune) => BpffsCommand::Prune(prune),
            }));
        }

        let parsed = Args::from_arg_matches(&matches)?;
        let binary_path = parsed.binary.clone();
        let binary_args = parsed.remaining.clone();
        Ok(ParsedCommand::Trace(Box::new(
            Self::parsed_trace_args_from_clap(parsed, binary_path, binary_args)?,
        )))
    }

    pub(crate) fn into_parsed(self) -> std::result::Result<ParsedArgs, clap::Error> {
        let binary = self.binary.clone();
        let remaining = self.remaining.clone();
        Self::parsed_trace_args_from_clap(self, binary, remaining)
    }

    fn parsed_trace_args_from_clap(
        parsed: Args,
        binary_path: Option<String>,
        binary_args: Vec<String>,
    ) -> std::result::Result<ParsedArgs, clap::Error> {
        let should_save_llvm_ir = Self::should_save_llvm_ir(&parsed);
        let should_save_ebpf = Self::should_save_ebpf(&parsed);
        let should_save_ast = Self::should_save_ast(&parsed);
        let tui_mode = Self::determine_tui_mode(&parsed);
        let dry_run = parsed.dry_run;
        let dry_run_details = parsed.dry_run_details;
        let target_path = Self::resolve_target_path(&parsed).map_err(|error| {
            clap::Error::raw(clap::error::ErrorKind::ValueValidation, error.to_string())
        })?;
        let (status_enabled, has_explicit_status_flag) = Self::determine_status_config(&parsed);
        let (
            enable_logging,
            enable_console_logging,
            log_level,
            has_explicit_log_flag,
            has_explicit_console_log_flag,
        ) = Self::determine_logging_config(&parsed);

        Ok(ParsedArgs {
            binary_path,
            target_path,
            binary_args,
            log_file: parsed.log_file,
            emit_ready_marker: parsed.emit_ready_marker,
            enable_logging,
            enable_console_logging,
            log_level,
            has_explicit_log_flag,
            has_explicit_console_log_flag,
            config: parsed.config,
            debug_file: parsed.debug_file,
            script: parsed.script,
            script_file: parsed.script_file,
            pid: parsed.pid,
            tui_mode,
            dry_run,
            dry_run_details,
            prepare: parsed.prepare,
            analysis_cache_dir: parsed.analysis_cache_dir,
            no_analysis_cache: parsed.no_analysis_cache,
            script_output: parsed.script_output,
            status_enabled,
            has_explicit_status_flag,
            script_timestamp: parsed.script_timestamp,
            script_output_events_per_sec: parsed.script_output_events_per_sec,
            backtrace_depth: parsed.backtrace_depth,
            no_backtrace_runtime_modules: parsed.no_backtrace_runtime_modules,
            backtrace_runtime_modules_max: parsed.backtrace_runtime_modules_max,
            backtrace_runtime_module_timeout_ms: parsed.backtrace_runtime_module_timeout_ms,
            should_save_llvm_ir,
            should_save_ebpf,
            should_save_ast,
            layout_mode: parsed.layout,
            force_perf_event_array: parsed.force_perf_event_array,
            sleepable_uprobe: parsed.sleepable_uprobe,
            enable_sysmon_for_target: parsed.enable_sysmon_for_target,
            allow_loose_debug_match: parsed.allow_loose_debug_match,
            debuginfod: parsed.debuginfod,
            debuginfod_urls: parsed.debuginfod_urls,
            debuginfod_cache_dir: parsed.debuginfod_cache_dir,
            debuginfod_timeout_secs: parsed.debuginfod_timeout_secs,
            debuginfod_max_size: parsed.debuginfod_max_size,
            source_panel: parsed.source_panel,
            no_source_panel: parsed.no_source_panel,
        })
    }

    /// Determine whether to save LLVM IR files based on arguments and build type
    fn should_save_llvm_ir(parsed: &Args) -> bool {
        if parsed.no_save_llvm_ir {
            false
        } else if parsed.save_llvm_ir {
            true
        } else {
            // Default behavior: debug = true, release = false
            cfg!(debug_assertions)
        }
    }

    /// Determine whether to save eBPF files based on arguments and build type
    fn should_save_ebpf(parsed: &Args) -> bool {
        if parsed.no_save_ebpf {
            false
        } else if parsed.save_ebpf {
            true
        } else {
            // Default behavior: debug = true, release = false
            cfg!(debug_assertions)
        }
    }

    /// Determine whether to save AST files based on arguments and build type
    fn should_save_ast(parsed: &Args) -> bool {
        if parsed.no_save_ast {
            false
        } else if parsed.save_ast {
            true
        } else {
            // Default behavior: debug = true, release = false
            cfg!(debug_assertions)
        }
    }

    /// Determine whether to start in TUI mode
    fn determine_tui_mode(parsed: &Args) -> bool {
        if parsed.dry_run || parsed.prepare {
            return false;
        }

        // Explicit --tui flag takes precedence
        if parsed.tui {
            return true;
        }

        // If no script or script file provided, default to TUI mode
        parsed.script.is_none() && parsed.script_file.is_none()
    }

    /// Resolve target path with fallback search logic
    fn resolve_target_path(parsed: &Args) -> Result<Option<String>> {
        let Some(target) = &parsed.target else {
            return Ok(None);
        };
        let target_path = PathBuf::from(target);
        let resolved = if target_path.is_absolute() {
            if !target_path.exists() {
                warn!("Target file not found: {}", target);
            }
            target_path
        } else if target_path.exists() {
            // Prefer the current directory, then the executable directory.
            std::env::current_dir()
                .map(|dir| dir.join(&target_path))
                .unwrap_or(target_path)
        } else if let Some(exe_target) = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join(&target_path)))
            .filter(|path| path.exists())
        {
            exe_target
        } else if let Ok(current_dir) = std::env::current_dir() {
            let absolute_target = current_dir.join(target_path);
            warn!(
                "Target file not found, using absolute path: {}",
                absolute_target.display()
            );
            absolute_target
        } else {
            warn!("Cannot determine current directory for target: {}", target);
            target_path
        };
        Ok(Some(
            ghostscope_process::module_probe::module_path_str(&resolved)?.to_owned(),
        ))
    }

    /// Determine logging configuration from command line arguments
    fn determine_logging_config(
        parsed: &Args,
    ) -> (bool, bool, crate::config::settings::LogLevel, bool, bool) {
        // Check if we're in script mode (script provided via --script or --script-file)
        let is_script_mode =
            parsed.prepare || parsed.script.is_some() || parsed.script_file.is_some();

        // Check if explicit log flags were provided
        let has_explicit_log_flag = parsed.log || parsed.no_log;
        let has_explicit_console_log_flag = parsed.log_console || parsed.no_log_console;

        // Determine enable_logging (file logging)
        let enable_logging = if parsed.no_log {
            false // --no-log takes precedence, disables all logging
        } else if parsed.log {
            true // --log takes precedence, enables file logging
        } else if is_script_mode {
            false // Script mode defaults to no logging
        } else {
            true // TUI mode defaults to logging enabled
        };

        // Determine enable_console_logging
        let enable_console_logging = if parsed.no_log || parsed.no_log_console {
            false // --no-log or --no-log-console disables console logging
        } else if parsed.log_console {
            true // --log-console explicitly enables console logging
        } else {
            false // Default: console logging is disabled for cleaner output
        };

        // Determine the preliminary log level. The tracing subscriber still
        // lets RUST_LOG control the final filter when the environment variable
        // is set.
        let log_level = if let Some(ref level_str) = parsed.log_level {
            // --log-level takes highest precedence
            crate::config::settings::LogLevel::from_str(level_str).unwrap_or_else(|_| {
                warn!("Invalid log level '{}', using default 'warn'", level_str);
                crate::config::settings::LogLevel::Warn
            })
        } else if let Ok(rust_log) = std::env::var("RUST_LOG") {
            // RUST_LOG environment variable as second priority
            crate::config::settings::LogLevel::from_str(&rust_log)
                .unwrap_or(crate::config::settings::LogLevel::Warn)
        } else {
            crate::config::settings::LogLevel::Warn // Default level (will be overridden by config file in merged.rs)
        };

        (
            enable_logging,
            enable_console_logging,
            log_level,
            has_explicit_log_flag,
            has_explicit_console_log_flag,
        )
    }

    fn determine_status_config(parsed: &Args) -> (bool, bool) {
        let has_explicit_status_flag = parsed.status || parsed.no_status;
        let status_enabled = !parsed.no_status;
        (status_enabled, has_explicit_status_flag)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::Parser;

    use super::{
        Args, BpffsCommand, BpffsPruneArgs, ParsedCommand, ScriptOutputMode, ScriptTimestampFormat,
    };
    use crate::config::settings::DebuginfodMode;

    #[test]
    fn run_bundle_requires_an_explicit_process_or_target_scope() {
        for (scope, expected_pid, expected_target) in [
            (vec!["-p", "123"], Some(123), None),
            (vec!["-t", "/tmp/app"], None, Some("/tmp/app")),
            (
                vec!["-t", "/tmp/app", "-p", "123"],
                Some(123),
                Some("/tmp/app"),
            ),
        ] {
            let args: Vec<String> = ["ghostscope", "run-bundle", "trace.gsb"]
                .into_iter()
                .chain(scope)
                .map(str::to_owned)
                .collect();
            let ParsedCommand::RunBundle(args) = Args::try_parse_dispatch(&args).unwrap() else {
                panic!("expected run-bundle command");
            };
            assert_eq!(args.pid, expected_pid);
            assert_eq!(args.target.as_deref(), expected_target);
        }
        let args = ["ghostscope", "run-bundle", "trace.gsb"].map(str::to_owned);
        assert_eq!(
            Args::try_parse_dispatch(&args).unwrap_err().kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
    }

    #[test]
    fn parses_bpffs_prune_subcommand() {
        let parsed = Args::parse_args_from(vec![
            "ghostscope".to_string(),
            "bpffs".to_string(),
            "prune".to_string(),
            "--dry-run".to_string(),
            "--json".to_string(),
        ]);

        match parsed {
            ParsedCommand::Bpffs(BpffsCommand::Prune(args)) => {
                assert!(args.dry_run);
                assert!(args.json);
                assert_eq!(args.instance, None);
                assert!(!args.all);
                assert!(!args.force);
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn keeps_positional_binary_named_bpffs_in_trace_mode() {
        let parsed = Args::parse_args_from(vec![
            "ghostscope".to_string(),
            "bpffs".to_string(),
            "--script-file".to_string(),
            "trace.gs".to_string(),
        ]);

        match parsed {
            ParsedCommand::Trace(args) => {
                assert_eq!(args.binary_path.as_deref(), Some("bpffs"));
                assert_eq!(args.script_file, Some(PathBuf::from("trace.gs")));
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn root_help_lists_bpffs_subcommand() {
        let help = Args::command_with_subcommands()
            .render_long_help()
            .to_string();
        assert!(help.contains("bpffs"));
        assert!(help.contains("--script-help"));
        assert!(help.contains("--value-diagnostics-help"));
        assert!(help.contains("--args"));
        assert!(help.contains("--prepare"));
    }

    #[test]
    fn parses_prepare_analysis_cache_flags() {
        let parsed = Args::parse_args_from(vec![
            "ghostscope".to_string(),
            "--prepare".to_string(),
            "--target".to_string(),
            "/tmp/app".to_string(),
            "--analysis-cache-dir".to_string(),
            "/tmp/ghostscope-cache".to_string(),
        ]);

        match parsed {
            ParsedCommand::Trace(args) => {
                assert!(args.prepare);
                assert!(!args.tui_mode);
                assert_eq!(
                    args.analysis_cache_dir,
                    Some(PathBuf::from("/tmp/ghostscope-cache"))
                );
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn parses_positional_target_args() {
        let parsed = Args::parse_args_from(vec![
            "ghostscope".to_string(),
            "--script-file".to_string(),
            "trace.gs".to_string(),
            "/bin/echo".to_string(),
            "hello".to_string(),
            "world".to_string(),
        ]);

        match parsed {
            ParsedCommand::Trace(args) => {
                assert_eq!(args.binary_path.as_deref(), Some("/bin/echo"));
                assert_eq!(args.binary_args, vec!["hello", "world"]);
                assert_eq!(args.script_file, Some(PathBuf::from("trace.gs")));
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn parses_args_separator_target_args() {
        let parsed = Args::parse_args_from(vec![
            "ghostscope".to_string(),
            "--script-file".to_string(),
            "trace.gs".to_string(),
            "--args".to_string(),
            "/bin/echo".to_string(),
            "--help".to_string(),
        ]);

        match parsed {
            ParsedCommand::Trace(args) => {
                assert_eq!(args.binary_path.as_deref(), Some("/bin/echo"));
                assert_eq!(args.binary_args, vec!["--help"]);
                assert_eq!(args.script_file, Some(PathBuf::from("trace.gs")));
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn parses_script_help_flag_as_maintenance_command() {
        let parsed =
            Args::parse_args_from(vec!["ghostscope".to_string(), "--script-help".to_string()]);

        match parsed {
            ParsedCommand::ScriptHelp => {}
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn reference_help_respects_target_argument_boundary() {
        for flag in ["--script-help", "--value-diagnostics-help"] {
            let args = vec![
                "ghostscope".to_string(),
                "--args".to_string(),
                "demo-program".to_string(),
                flag.to_string(),
            ];
            assert!(!Args::is_reference_help_invocation(&args, Some(1)));
            let ParsedCommand::Trace(parsed) = Args::parse_args_from(args) else {
                panic!("target help flag must remain a target argument");
            };
            assert_eq!(parsed.binary_args, vec![flag]);

            let parsed = Args::parse_args_from(vec![
                "ghostscope".to_string(),
                flag.to_string(),
                "--args".to_string(),
                "demo-program".to_string(),
                "--target-only-flag".to_string(),
            ]);
            assert!(matches!(
                (flag, parsed),
                ("--script-help", ParsedCommand::ScriptHelp)
                    | (
                        "--value-diagnostics-help",
                        ParsedCommand::ValueDiagnosticsHelp
                    )
            ));
        }
    }

    #[test]
    fn value_diagnostics_help_bypasses_trace_and_maintenance_actions() {
        for args in [
            vec!["ghostscope", "--value-diagnostics-help"],
            vec![
                "ghostscope",
                "--value-diagnostics-help",
                "--config",
                "/missing/config.toml",
            ],
            vec![
                "ghostscope",
                "--value-diagnostics-help",
                "bpffs",
                "prune",
                "--all",
            ],
        ] {
            assert!(matches!(
                Args::try_parse_dispatch(&args.into_iter().map(String::from).collect::<Vec<_>>()),
                Ok(ParsedCommand::ValueDiagnosticsHelp)
            ));
        }
        let error = Args::try_parse_dispatch(&[
            "ghostscope".to_string(),
            "--script-help".to_string(),
            "--value-diagnostics-help".to_string(),
        ])
        .unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn bpffs_prune_requires_force_with_all() {
        let args = BpffsPruneArgs {
            dry_run: false,
            instance: None,
            all: true,
            force: false,
            json: false,
        };

        let err = args.validate().unwrap_err().to_string();
        assert!(err.contains("--all requires --force"));
    }

    #[test]
    fn bpffs_prune_rejects_bad_instance_format() {
        let args = BpffsPruneArgs {
            dry_run: false,
            instance: Some("1234".to_string()),
            all: false,
            force: false,
            json: false,
        };

        let err = args.validate().unwrap_err().to_string();
        assert!(err.contains("pid-starttime"));
    }

    #[test]
    fn parses_script_output_flags() {
        let parsed = Args::parse_args_from(vec![
            "ghostscope".to_string(),
            "--pid".to_string(),
            "1234".to_string(),
            "--script-file".to_string(),
            "trace.gs".to_string(),
            "--script-output".to_string(),
            "plain".to_string(),
            "--script-timestamp".to_string(),
            "boot".to_string(),
            "--script-output-events-per-sec".to_string(),
            "123".to_string(),
        ]);

        match parsed {
            ParsedCommand::Trace(args) => {
                assert_eq!(args.script_output, Some(ScriptOutputMode::Plain));
                assert_eq!(args.script_timestamp, Some(ScriptTimestampFormat::Boot));
                assert_eq!(args.script_output_events_per_sec, Some(123));
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn parses_jsonl_output_from_cli_and_config() {
        let args = Args::try_parse_from([
            "ghostscope",
            "-p",
            "1234",
            "-s",
            "trace main { print 1; }",
            "--script-output",
            "jsonl",
        ])
        .unwrap();
        assert_eq!(args.script_output, Some(ScriptOutputMode::Jsonl));
        let config: crate::config::settings::ScriptConfig =
            toml::from_str("output = 'jsonl'").unwrap();
        assert_eq!(config.output, ScriptOutputMode::Jsonl);
    }

    #[test]
    fn parses_backtrace_depth_flag() {
        let parsed = Args::parse_args_from(vec![
            "ghostscope".to_string(),
            "--pid".to_string(),
            "1234".to_string(),
            "--script-file".to_string(),
            "trace.gs".to_string(),
            "--backtrace-depth".to_string(),
            "64".to_string(),
        ]);

        match parsed {
            ParsedCommand::Trace(args) => {
                assert_eq!(args.backtrace_depth, Some(64));
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn parses_backtrace_runtime_module_controls() {
        let parsed = Args::parse_args_from(vec![
            "ghostscope".to_string(),
            "--pid".to_string(),
            "1234".to_string(),
            "--script-file".to_string(),
            "trace.gs".to_string(),
            "--no-backtrace-runtime-modules".to_string(),
            "--backtrace-runtime-modules-max".to_string(),
            "7".to_string(),
            "--backtrace-runtime-module-timeout-ms".to_string(),
            "900".to_string(),
        ]);

        match parsed {
            ParsedCommand::Trace(args) => {
                assert!(args.no_backtrace_runtime_modules);
                assert_eq!(args.backtrace_runtime_modules_max, Some(7));
                assert_eq!(args.backtrace_runtime_module_timeout_ms, Some(900));
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn parses_sleepable_uprobe_flag() {
        let parsed = Args::parse_args_from(vec![
            "ghostscope".to_string(),
            "--pid".to_string(),
            "1234".to_string(),
            "--script-file".to_string(),
            "trace.gs".to_string(),
            "--sleepable-uprobe".to_string(),
        ]);

        match parsed {
            ParsedCommand::Trace(args) => assert!(args.sleepable_uprobe),
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn rejects_backtrace_depth_out_of_range() {
        let err = Args::try_parse_from(vec![
            "ghostscope",
            "--pid",
            "1234",
            "--script-file",
            "trace.gs",
            "--backtrace-depth",
            "129",
        ])
        .unwrap_err()
        .to_string();

        assert!(err.contains("--backtrace-depth"));
    }

    #[test]
    fn parses_dry_run_details_flag() {
        let parsed = Args::parse_args_from(vec![
            "ghostscope".to_string(),
            "--pid".to_string(),
            "1234".to_string(),
            "--script".to_string(),
            "trace main { print 1; }".to_string(),
            "--dry-run".to_string(),
            "--dry-run-details".to_string(),
        ]);

        match parsed {
            ParsedCommand::Trace(args) => {
                assert!(args.dry_run);
                assert!(args.dry_run_details);
                assert!(!args.tui_mode);
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn dry_run_details_requires_dry_run() {
        let err = Args::try_parse_from(vec![
            "ghostscope",
            "--pid",
            "1234",
            "--script",
            "trace main { print 1; }",
            "--dry-run-details",
        ])
        .unwrap_err()
        .to_string();

        assert!(err.contains("--dry-run"));
    }

    #[test]
    fn parses_debuginfod_flags() {
        let parsed = Args::parse_args_from(vec![
            "ghostscope".to_string(),
            "--pid".to_string(),
            "1234".to_string(),
            "--debuginfod".to_string(),
            "on".to_string(),
            "--debuginfod-url".to_string(),
            "https://debuginfod.ubuntu.com".to_string(),
            "--debuginfod-url".to_string(),
            "https://debuginfod.archlinux.org".to_string(),
            "--debuginfod-cache-dir".to_string(),
            "/tmp/gs-debug-cache".to_string(),
            "--debuginfod-timeout-secs".to_string(),
            "5".to_string(),
            "--debuginfod-max-size".to_string(),
            "1048576".to_string(),
        ]);

        match parsed {
            ParsedCommand::Trace(args) => {
                assert_eq!(args.debuginfod, Some(DebuginfodMode::On));
                assert_eq!(
                    args.debuginfod_urls,
                    vec![
                        "https://debuginfod.ubuntu.com".to_string(),
                        "https://debuginfod.archlinux.org".to_string()
                    ]
                );
                assert_eq!(
                    args.debuginfod_cache_dir,
                    Some(PathBuf::from("/tmp/gs-debug-cache"))
                );
                assert_eq!(args.debuginfod_timeout_secs, Some(5));
                assert_eq!(args.debuginfod_max_size, Some(1048576));
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn parses_status_flags() {
        let parsed = Args::parse_args_from(vec![
            "ghostscope".to_string(),
            "--pid".to_string(),
            "1234".to_string(),
            "--script-file".to_string(),
            "trace.gs".to_string(),
            "--no-status".to_string(),
        ]);

        match parsed {
            ParsedCommand::Trace(args) => {
                assert!(!args.status_enabled);
                assert!(args.has_explicit_status_flag);
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }
}
