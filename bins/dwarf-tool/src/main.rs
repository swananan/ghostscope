//! DWARF Analysis Tool for Ghostscope
//!
//! Simple, intuitive tool for analyzing DWARF debug information

use anyhow::Result;
use clap::{Parser, Subcommand};
use ghostscope_dwarf::{
    AddressQueryResult, DwarfAnalyzer, DwarfIndexStatus, FunctionQueryResult, ModuleAddress,
    ModuleLoadingEvent, ModuleLoadingStats, SectionType, SourceLanguage, ValueAdapterOutcome,
    ValueAdapterReport, ValueAdapterStage, ValueCapturePlan, ValuePresentation, VariableAccessPath,
};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::warn;

#[derive(Parser)]
#[command(name = "dwarf-tool")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "DWARF debug information analysis tool with multiple analysis modes")]
#[command(author = "swananan")]
#[command(
    after_help = "SUBCOMMANDS:\n  source-line (s)            Analyze variables at specific source file:line location\n  function (f)               Find function addresses and analyze variables at those addresses\n  module-addr (m)            Analyze variables at specific module:address location\n  rust-adapter (ra)          Explain Rust value adaptation for a global variable\n  modules (ls)               List all loaded modules\n  source-files (sf)          List source files grouped by module\n  benchmark                  Performance benchmarking\n  benchmark-source-line      Benchmark a source-line query with a warm analyzer"
)]
struct Cli {
    /// Process ID to analyze
    #[arg(short, long)]
    pid: Option<u32>,

    /// Target file for analysis (executable, shared library, or static library)
    /// Can be an absolute or relative path. Relative paths are converted to absolute paths
    /// based on the command execution directory. Search order for relative paths:
    /// 1. Current working directory
    /// 2. Same directory as the dwarf-tool command
    ///    Can be used together with -p to filter events for specific PID
    #[arg(short, long, value_name = "PATH")]
    target: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Analyze variables at source file:line (e.g., main.c:42)
    #[command(name = "source-line", alias = "s")]
    SourceLine {
        /// Source location (file:line)
        location: String,
        /// Verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Quiet output
        #[arg(short, long)]
        quiet: bool,
        /// JSON output
        #[arg(long)]
        json: bool,
    },
    /// Export all global/static variables (DWARF index only)
    #[command(name = "globals-all", alias = "ga")]
    GlobalsAll {
        /// Quiet output (module and address only)
        #[arg(short, long)]
        quiet: bool,
        /// JSON output
        #[arg(long)]
        json: bool,
        /// Verbose output
        #[arg(short, long)]
        verbose: bool,
    },
    /// Query global/static variables by name (DWARF index only)
    #[command(name = "globals", alias = "g")]
    Globals {
        /// Variable name to search (exact match)
        name: String,
        /// Quiet output (module and address only)
        #[arg(short, long)]
        quiet: bool,
        /// JSON output
        #[arg(long)]
        json: bool,
        /// Verbose output
        #[arg(short, long)]
        verbose: bool,
    },
    /// Find function addresses and analyze variables at those addresses
    #[command(name = "function", alias = "f")]
    Function {
        /// Function name
        name: String,
        /// Verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Quiet output
        #[arg(short, long)]
        quiet: bool,
        /// JSON output
        #[arg(long)]
        json: bool,
    },
    /// Analyze variables at module address (e.g., /lib/libc.so.6 0x1234)
    #[command(name = "module-addr", alias = "m")]
    ModuleAddr {
        /// Module path
        module: String,
        /// Address (hex format: 0x1234 or decimal)
        address: String,
        /// Verbose output
        #[arg(short, long)]
        verbose: bool,
        /// Quiet output
        #[arg(short, long)]
        quiet: bool,
        /// JSON output
        #[arg(long)]
        json: bool,
    },
    /// Explain Rust value adapter selection for a global/static variable
    #[command(name = "rust-adapter", alias = "ra")]
    RustAdapter {
        /// Global/static variable name
        name: String,
        /// Verbose output
        #[arg(short, long)]
        verbose: bool,
        /// JSON output
        #[arg(long)]
        json: bool,
    },
    /// List all loaded modules
    #[command(name = "modules", alias = "ls")]
    ListModules {
        /// Quiet output
        #[arg(short, long)]
        quiet: bool,
        /// JSON output
        #[arg(long)]
        json: bool,
    },
    /// List source files grouped by module
    #[command(name = "source-files", alias = "sf")]
    SourceFiles {
        /// Quiet output (module and full paths only)
        #[arg(short, long)]
        quiet: bool,
        /// JSON output
        #[arg(long)]
        json: bool,
    },
    /// Performance benchmark
    #[command(name = "benchmark", alias = "bench")]
    Benchmark {
        /// Number of runs
        #[arg(long, default_value = "3")]
        runs: usize,
    },
    /// Benchmark a source-line query with one analyzer load and repeated lookups
    #[command(name = "benchmark-source-line", alias = "bench-s")]
    BenchmarkSourceLine {
        /// Source location (file:line)
        location: String,
        /// Number of runs
        #[arg(long, default_value = "10")]
        runs: usize,
        /// Number of unmeasured warmup queries
        #[arg(long, default_value = "10")]
        warmup_runs: usize,
        /// JSON output
        #[arg(long)]
        json: bool,
    },
    /// Compute per-module section offsets (PID mode)
    #[command(name = "offsets", alias = "off")]
    Offsets {
        /// JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, serde::Serialize)]
struct JsonVariableInfo {
    name: String,
    type_name: String,
    location: String,
    is_parameter: bool,
    scope_depth: u32,
}

#[derive(Debug, serde::Serialize)]
struct AddressInfo {
    module: String,
    address: String,
    source_file: Option<String>,
    source_line: Option<u32>,
    source_column: Option<u32>,
    variables: Vec<JsonVariableInfo>,
}

#[derive(Debug, serde::Serialize)]
struct AnalysisResult {
    source_location: String,
    addresses: Vec<AddressInfo>,
    total_variables: usize,
    loading_time_ms: u64,
}

#[derive(Debug, serde::Serialize)]
struct BenchmarkSummary {
    runs: usize,
    first_run_ms: f64,
    average_ms: f64,
    min_ms: f64,
    p50_ms: f64,
    p95_ms: f64,
    max_ms: f64,
}

#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
struct LoadTimingBreakdown {
    module_count: usize,
    parse_time_ms: u64,
    index_time_ms: u64,
    internal_total_time_ms: u64,
    index_usage: IndexUsage,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
struct IndexUsage {
    prepared: usize,
    full_scan: usize,
    gnu_pubnames: usize,
    gdb_index: usize,
    debug_names: usize,
    rejected: usize,
    supplementary: usize,
}

#[derive(Debug, serde::Serialize)]
struct SourceLineBenchmarkResult {
    source_location: String,
    loading_time_ms: u64,
    load_breakdown: LoadTimingBreakdown,
    warmup_runs: usize,
    address_count: usize,
    total_variables: usize,
    first_address: Option<String>,
    benchmark: BenchmarkSummary,
}

#[derive(Debug, serde::Serialize)]
struct FunctionResult {
    function_name: String,
    modules: Vec<FunctionModuleInfo>,
    total_variables: usize,
}

#[derive(Debug, serde::Serialize)]
struct FunctionModuleInfo {
    module: String,
    addresses: Vec<AddressInfo>,
}

#[derive(Debug, serde::Serialize)]
struct ModuleFilesOutput {
    module: String,
    files: Vec<SourceFileOutput>,
}

#[derive(Debug, serde::Serialize)]
struct SourceFileOutput {
    full_path: String,
    directory: String,
    basename: String,
}

#[derive(Debug, serde::Serialize)]
struct ValueAdapterOutput {
    variable: String,
    module: String,
    type_name: String,
    qualified_type_name: Option<String>,
    source_language: String,
    producer: Option<String>,
    rustc_version: Option<String>,
    dwarf_version: Option<u16>,
    adapter: Option<String>,
    status: String,
    stage: Option<String>,
    reason: Option<String>,
    presentation: Option<String>,
    capture: Option<String>,
}

// Helper trait to extract common options from commands
trait CommonOptions {
    fn verbose(&self) -> bool;
    fn quiet(&self) -> bool;
    fn json(&self) -> bool;
}

impl CommonOptions for Commands {
    fn verbose(&self) -> bool {
        match self {
            Commands::SourceLine { verbose, .. } => *verbose,
            Commands::Function { verbose, .. } => *verbose,
            Commands::ModuleAddr { verbose, .. } => *verbose,
            Commands::RustAdapter { verbose, .. } => *verbose,
            Commands::Globals { verbose, .. } => *verbose,
            Commands::GlobalsAll { verbose, .. } => *verbose,
            Commands::BenchmarkSourceLine { .. } => false,
            Commands::Offsets { .. } => false,
            Commands::ListModules { .. } => false,
            Commands::SourceFiles { .. } => false,
            Commands::Benchmark { .. } => false,
        }
    }

    fn quiet(&self) -> bool {
        match self {
            Commands::SourceLine { quiet, .. } => *quiet,
            Commands::Function { quiet, .. } => *quiet,
            Commands::ModuleAddr { quiet, .. } => *quiet,
            Commands::RustAdapter { .. } => false,
            Commands::Globals { quiet, .. } => *quiet,
            Commands::GlobalsAll { quiet, .. } => *quiet,
            Commands::BenchmarkSourceLine { .. } => false,
            Commands::Offsets { .. } => false,
            Commands::ListModules { quiet, .. } => *quiet,
            Commands::SourceFiles { quiet, .. } => *quiet,
            Commands::Benchmark { .. } => false,
        }
    }

    fn json(&self) -> bool {
        match self {
            Commands::SourceLine { json, .. } => *json,
            Commands::Function { json, .. } => *json,
            Commands::ModuleAddr { json, .. } => *json,
            Commands::RustAdapter { json, .. } => *json,
            Commands::Globals { json, .. } => *json,
            Commands::GlobalsAll { json, .. } => *json,
            Commands::BenchmarkSourceLine { json, .. } => *json,
            Commands::Offsets { json, .. } => *json,
            Commands::ListModules { json, .. } => *json,
            Commands::SourceFiles { json, .. } => *json,
            Commands::Benchmark { .. } => false,
        }
    }
}

/// Resolve target path with fallback search logic, always return absolute path
fn resolve_target_path(target: &str) -> Option<String> {
    let target_path = PathBuf::from(target);

    if target_path.is_absolute() {
        // Already absolute path
        if target_path.exists() {
            Some(target.to_string())
        } else {
            warn!("Target file not found: {}", target);
            Some(target.to_string()) // Return anyway for error handling later
        }
    } else {
        // Convert relative path to absolute path
        // 1. Try current working directory first
        if let Ok(current_dir) = std::env::current_dir() {
            let absolute_target = current_dir.join(target);
            if absolute_target.exists() {
                return Some(absolute_target.to_string_lossy().to_string());
            }
        }

        // 2. Try same directory as the command (executable directory)
        if let Ok(exe_path) = std::env::current_exe() {
            if let Some(exe_dir) = exe_path.parent() {
                let exe_target = exe_dir.join(target);
                if exe_target.exists() {
                    return Some(exe_target.to_string_lossy().to_string());
                }
            }
        }

        // 3. If not found, still convert to absolute path based on current directory
        if let Ok(current_dir) = std::env::current_dir() {
            let absolute_target = current_dir.join(target);
            warn!(
                "Target file not found, using absolute path: {}",
                absolute_target.display()
            );
            Some(absolute_target.to_string_lossy().to_string())
        } else {
            warn!("Cannot determine current directory for target: {}", target);
            Some(target.to_string())
        }
    }
}

/// Validate command line arguments for consistency and completeness
fn validate_args(cli: &Cli) -> Result<()> {
    // Must have either PID or target path for meaningful operation
    if cli.pid.is_none() && cli.target.is_none() {
        return Err(anyhow::anyhow!(
            "Must specify either --pid (-p) or --target (-t). Use --help for more information."
        ));
    }

    // Target path validation
    if let Some(target_path) = &cli.target {
        let target_file = PathBuf::from(target_path);
        if !target_file.exists() {
            return Err(anyhow::anyhow!("Target file does not exist: {target_path}"));
        }
        if !target_file.is_file() {
            return Err(anyhow::anyhow!("Target path is not a file: {target_path}"));
        }
        if !cli.command.json() {
            println!("✓ Target file found: {target_path}");
        }
    }

    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut cli = Cli::parse();

    // Initialize logging
    init_logging(&cli.command);

    // Validate arguments
    validate_args(&cli)?;

    // Resolve target path if provided
    if let Some(target) = &cli.target {
        if let Some(resolved_path) = resolve_target_path(target) {
            cli.target = Some(resolved_path);
        }
    }

    // Handle benchmark separately (no need to load modules)
    match &cli.command {
        Commands::Benchmark { runs } => {
            return run_benchmark(cli.pid, cli.target.as_deref(), *runs).await;
        }
        Commands::BenchmarkSourceLine {
            location,
            runs,
            warmup_runs,
            json,
        } => {
            return run_source_line_benchmark(
                cli.pid,
                cli.target.as_deref(),
                location,
                *runs,
                *warmup_runs,
                *json,
            )
            .await;
        }
        _ => {}
    }

    // Load analyzer
    let _loading_time = load_analyzer_and_execute(cli).await?;

    Ok(())
}

fn init_logging(command: &Commands) {
    // Check if RUST_LOG environment variable is set
    if std::env::var("RUST_LOG").is_ok() {
        // Use environment variable setting
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .init();
    } else {
        // Default behavior based on command line flags
        if command.quiet() {
            // Quiet mode: no logs
            tracing_subscriber::fmt().with_env_filter("off").init();
        } else if command.verbose() {
            // Verbose mode: debug level
            tracing_subscriber::fmt().with_env_filter("debug").init();
        } else {
            // Default: no logs (silent by default)
            tracing_subscriber::fmt().with_env_filter("off").init();
        }
    }
}

async fn load_analyzer(pid: Option<u32>, target_path: Option<&str>) -> Result<DwarfAnalyzer> {
    if let Some(pid) = pid {
        DwarfAnalyzer::from_pid_parallel(pid).await
    } else if let Some(target_path) = target_path {
        DwarfAnalyzer::from_exec_path(target_path).await
    } else {
        Err(anyhow::anyhow!(
            "Either PID or target path must be specified"
        ))
    }
}

fn summarize_millis(samples_ms: &[u64]) -> Result<BenchmarkSummary> {
    let durations: Vec<Duration> = samples_ms
        .iter()
        .copied()
        .map(Duration::from_millis)
        .collect();
    summarize_durations(&durations)
}

fn summarize_load_breakdown(stats: &[ModuleLoadingStats]) -> LoadTimingBreakdown {
    let mut out = LoadTimingBreakdown {
        module_count: stats.len(),
        ..Default::default()
    };

    for stat in stats {
        out.parse_time_ms += stat.parse_time_ms;
        out.index_time_ms += stat.index_time_ms;
        out.internal_total_time_ms += stat.module_total_time_ms;
        match stat.dwarf_index_status {
            DwarfIndexStatus::Prepared => out.index_usage.prepared += 1,
            DwarfIndexStatus::FullScan => out.index_usage.full_scan += 1,
            DwarfIndexStatus::GnuPubNames => out.index_usage.gnu_pubnames += 1,
            DwarfIndexStatus::GdbIndex { .. } => out.index_usage.gdb_index += 1,
            DwarfIndexStatus::DebugNames => out.index_usage.debug_names += 1,
            DwarfIndexStatus::Rejected { .. } => out.index_usage.rejected += 1,
        }
        out.index_usage.supplementary += usize::from(stat.supplementary_debug_file.is_some());
    }

    out
}

async fn load_analyzer_with_breakdown(
    pid: Option<u32>,
    target_path: Option<&str>,
) -> Result<(DwarfAnalyzer, LoadTimingBreakdown)> {
    let completed_stats = Arc::new(Mutex::new(Vec::<ModuleLoadingStats>::new()));
    let progress_stats = Arc::clone(&completed_stats);
    let progress_callback = move |event: ModuleLoadingEvent| {
        if let ModuleLoadingEvent::LoadingCompleted { stats, .. } = event {
            progress_stats.lock().unwrap().push(stats);
        }
    };

    let analyzer = if let Some(pid) = pid {
        DwarfAnalyzer::from_pid_parallel_with_progress(pid, progress_callback).await?
    } else if let Some(target_path) = target_path {
        DwarfAnalyzer::from_exec_path_with_config_and_progress(
            target_path,
            &[],
            false,
            progress_callback,
        )
        .await?
    } else {
        return Err(anyhow::anyhow!(
            "Either PID or target path must be specified"
        ));
    };

    let stats = completed_stats.lock().unwrap().clone();
    let breakdown = summarize_load_breakdown(&stats);
    if breakdown.module_count == 0 {
        return Err(anyhow::anyhow!(
            "No module load statistics were captured during analyzer load"
        ));
    }

    Ok((analyzer, breakdown))
}

async fn load_analyzer_and_execute(cli: Cli) -> Result<std::time::Duration> {
    if !cli.command.quiet() && !cli.command.json() {
        if let Some(pid) = cli.pid {
            println!("Loading modules from PID {pid}...");
        } else if let Some(ref target) = cli.target {
            println!("Loading target file {target}...");
        }
    }

    let start = Instant::now();
    let mut analyzer = load_analyzer(cli.pid, cli.target.as_deref()).await?;
    let loading_time = start.elapsed();

    if !cli.command.quiet() && !cli.command.json() {
        println!("Loaded in {}ms", loading_time.as_millis());
    }

    // Execute command
    match &cli.command {
        Commands::SourceLine { location, .. } => {
            analyze_source_location(&mut analyzer, location, &cli.command, loading_time).await?;
        }
        Commands::Function { name, .. } => {
            analyze_function(&mut analyzer, name, &cli.command).await?;
        }
        Commands::ModuleAddr {
            module, address, ..
        } => {
            analyze_module_address(&mut analyzer, module, address, &cli.command).await?;
        }
        Commands::RustAdapter { name, .. } => {
            analyze_rust_adapter(&analyzer, name, &cli.command)?;
        }
        Commands::Globals { name, .. } => {
            analyze_globals(&mut analyzer, cli.pid, name, &cli.command).await?;
        }
        Commands::GlobalsAll { .. } => {
            analyze_globals_all(&mut analyzer, cli.pid, &cli.command).await?;
        }
        Commands::Offsets { .. } => {
            analyze_offsets(&mut analyzer, cli.pid, &cli.command).await?;
        }
        Commands::ListModules { .. } => {
            list_modules(&analyzer, &cli.command);
        }
        Commands::SourceFiles { .. } => {
            list_source_files(&analyzer, &cli.command)?;
        }
        Commands::BenchmarkSourceLine { .. } => unreachable!(), // Handled earlier
        Commands::Benchmark { .. } => unreachable!(),           // Handled earlier
    }

    Ok(loading_time)
}

async fn analyze_source_location(
    analyzer: &mut DwarfAnalyzer,
    source: &str,
    options: &Commands,
    loading_time: std::time::Duration,
) -> Result<()> {
    let (file_path, line_number) = parse_source_line(source)?;
    let addresses = analyzer.query_source_line(file_path, line_number)?;

    if addresses.is_empty() {
        if options.json() {
            let result = AnalysisResult {
                source_location: source.to_string(),
                addresses: vec![],
                total_variables: 0,
                loading_time_ms: loading_time.as_millis() as u64,
            };
            println!("{}", serde_json::to_string_pretty(&result)?);
        } else if !options.quiet() {
            println!("No addresses found for {source}");
        }
        return Ok(());
    }

    if options.json() {
        let result = AnalysisResult {
            source_location: source.to_string(),
            addresses: addresses.iter().map(address_info_from_query).collect(),
            total_variables: total_variables_in_query_results(&addresses),
            loading_time_ms: loading_time.as_millis() as u64,
        };
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        // Print results for each address
        for address in &addresses {
            if !options.quiet() {
                println!(
                    "\n=== {} @ {}:{} → 0x{:x} ===",
                    address.module_path.display(),
                    file_path,
                    line_number,
                    address.address
                );
                if query_address_variable_count(address) == 0 {
                    println!("No variables found");
                } else {
                    print_variables_with_style(iter_address_query_variables(address), options);
                }
            }
        }
    }

    Ok(())
}

fn iter_address_query_variables<'a>(
    address: &'a AddressQueryResult,
) -> impl Iterator<Item = &'a ghostscope_dwarf::VisibleVariable> + 'a {
    address.parameters.iter().chain(address.variables.iter())
}

fn query_address_variable_count(address: &AddressQueryResult) -> usize {
    address.parameters.len() + address.variables.len()
}

fn total_variables_in_query_results(addresses: &[AddressQueryResult]) -> usize {
    addresses.iter().map(query_address_variable_count).sum()
}

fn variable_info_from_query(variable: &ghostscope_dwarf::VisibleVariable) -> JsonVariableInfo {
    JsonVariableInfo {
        name: variable.name.clone(),
        type_name: variable.type_name.clone(),
        location: format!("{}", variable.location),
        is_parameter: variable.is_parameter,
        scope_depth: variable.scope_depth as u32,
    }
}

fn address_info_from_query(address: &AddressQueryResult) -> AddressInfo {
    AddressInfo {
        module: address.module_path.display().to_string(),
        address: format!("0x{:x}", address.address),
        source_file: address.source_file.clone(),
        source_line: address.source_line,
        source_column: address.source_column,
        variables: iter_address_query_variables(address)
            .map(variable_info_from_query)
            .collect(),
    }
}

fn function_result_from_query(query_result: FunctionQueryResult) -> FunctionResult {
    let mut modules = Vec::new();
    let mut current_module: Option<String> = None;
    let mut current_addresses = Vec::new();
    let mut total_variables = 0;

    for address in query_result.addresses {
        let module = address.module_path.display().to_string();
        total_variables += query_address_variable_count(&address);

        if current_module.as_deref() != Some(module.as_str()) {
            if let Some(module_name) = current_module.take() {
                modules.push(FunctionModuleInfo {
                    module: module_name,
                    addresses: current_addresses,
                });
                current_addresses = Vec::new();
            }
            current_module = Some(module.clone());
        }

        current_addresses.push(address_info_from_query(&address));
    }

    if let Some(module_name) = current_module {
        modules.push(FunctionModuleInfo {
            module: module_name,
            addresses: current_addresses,
        });
    }

    FunctionResult {
        function_name: query_result.function_name,
        modules,
        total_variables,
    }
}

async fn analyze_function(
    analyzer: &mut DwarfAnalyzer,
    func_name: &str,
    options: &Commands,
) -> Result<()> {
    let function = analyzer.query_function(func_name)?;

    if function.addresses.is_empty() {
        if !options.quiet() {
            if options.json() {
                let result = FunctionResult {
                    function_name: func_name.to_string(),
                    modules: vec![],
                    total_variables: 0,
                };
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!("Function '{func_name}' not found");
            }
        }
        return Ok(());
    }

    if options.json() {
        println!(
            "{}",
            serde_json::to_string_pretty(&function_result_from_query(function))?
        );
    } else {
        // Text output
        if !options.quiet() {
            println!("\n=== Function: {func_name} ===");
        }

        for address in &function.addresses {
            if !options.quiet() {
                println!("\nModule: {}", address.module_path.display());
            }

            if options.quiet() {
                for var in iter_address_query_variables(address) {
                    // Use DWARF type if available, otherwise fall back to type name
                    let type_str = if let Some(dwarf_type) = &var.dwarf_type {
                        dwarf_type.to_string()
                    } else {
                        format!("{} (no DWARF info)", var.type_name)
                    };

                    println!("{}: {} = {}", var.name, type_str, var.location);
                }
            } else {
                println!("  Address: 0x{:x}", address.address);

                // Display source location if available
                if let (Some(source_file), Some(source_line)) =
                    (&address.source_file, address.source_line)
                {
                    println!("  Source:  {source_file}:{source_line}");
                    if let Some(column) = address.source_column {
                        println!("  Column:  {column}");
                    }
                } else {
                    println!("  Source:  (no source information available)");
                }

                if query_address_variable_count(address) == 0 {
                    println!("    No variables found");
                } else {
                    print_variables_with_indent(iter_address_query_variables(address), "    ");
                }
            }
        }
    }

    Ok(())
}

async fn analyze_module_address(
    analyzer: &mut DwarfAnalyzer,
    module_path: &str,
    address_str: &str,
    options: &Commands,
) -> Result<()> {
    let address = parse_address(address_str)?;

    match analyzer.query_address(module_path, address) {
        Ok(address_info) => {
            if options.json() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&address_info_from_query(&address_info))?
                );
            } else if options.quiet() {
                for var in iter_address_query_variables(&address_info) {
                    println!("{}: {} = {}", var.name, var.type_name, var.location);
                }
            } else {
                println!("\n=== {module_path} @ 0x{address:x} ===");
                if query_address_variable_count(&address_info) == 0 {
                    println!("No variables found");
                } else {
                    print_variables_with_style(
                        iter_address_query_variables(&address_info),
                        options,
                    );
                }
            }
        }
        Err(e) => {
            if !options.quiet() {
                eprintln!("Failed to get variables: {e}");
            }
        }
    }

    Ok(())
}

fn analyze_rust_adapter(
    analyzer: &DwarfAnalyzer,
    variable_name: &str,
    options: &Commands,
) -> Result<()> {
    let preferred_module = analyzer
        .get_main_executable()
        .map(|executable| PathBuf::from(executable.path))
        .or_else(|| {
            analyzer
                .get_loaded_modules()
                .first()
                .map(|path| (*path).clone())
        })
        .ok_or_else(|| anyhow::anyhow!("No loaded module is available for type lookup"))?;
    let Some((module_path, plan)) = analyzer.plan_global_access_read_plan(
        &preferred_module,
        variable_name,
        &VariableAccessPath::default(),
    )?
    else {
        return Err(anyhow::anyhow!(
            "Global/static variable '{variable_name}' was not found"
        ));
    };
    let current = analyzer
        .resolved_type_for_plan(&plan)?
        .ok_or_else(|| anyhow::anyhow!("Variable '{variable_name}' has no usable DWARF type"))?;
    let report = analyzer.explain_value_read_plan(&current, Some(&module_path))?;
    let output = value_adapter_output(variable_name, &module_path, report);

    if options.json() {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!("=== Rust Value Adapter: '{variable_name}' ===");
        println!("Module:     {}", output.module);
        println!("Type:       {}", output.type_name);
        if let Some(qualified_type_name) = &output.qualified_type_name {
            println!("Qualified:  {qualified_type_name}");
        }
        println!("Language:   {}", output.source_language);
        if let Some(producer) = &output.producer {
            println!("Producer:   {producer}");
        }
        if let Some(rustc_version) = &output.rustc_version {
            println!("rustc:      {rustc_version}");
        }
        if let Some(dwarf_version) = output.dwarf_version {
            println!("DWARF:      {dwarf_version}");
        }
        println!(
            "Adapter:    {}",
            output.adapter.as_deref().unwrap_or("(none)")
        );
        println!("Status:     {}", output.status);
        if let Some(stage) = &output.stage {
            println!("Stage:      {stage}");
        }
        if let Some(reason) = &output.reason {
            println!("Reason:     {reason}");
        }
        if let Some(presentation) = &output.presentation {
            println!("Presentation: {presentation}");
        }
        if let Some(capture) = &output.capture {
            println!("Capture:      {capture}");
        }
    }

    Ok(())
}

fn value_adapter_output(
    variable_name: &str,
    module_path: &std::path::Path,
    report: ValueAdapterReport,
) -> ValueAdapterOutput {
    let (status, stage, reason, presentation, capture) = match report.outcome {
        ValueAdapterOutcome::NotApplicable => ("not-applicable", None, None, None, None),
        ValueAdapterOutcome::Applied { plan } => (
            "applied",
            None,
            None,
            Some(value_presentation_name(&plan.presentation).to_string()),
            Some(value_capture_name(&plan.capture).to_string()),
        ),
        ValueAdapterOutcome::Rejected { stage, reason } => (
            "rejected",
            Some(value_adapter_stage_name(stage).to_string()),
            Some(reason),
            None,
            None,
        ),
    };

    ValueAdapterOutput {
        variable: variable_name.to_string(),
        module: module_path.display().to_string(),
        type_name: report.type_name,
        qualified_type_name: report.qualified_type_name,
        source_language: source_language_name(report.source_language),
        producer: report.producer.map(|producer| producer.raw),
        rustc_version: report.rustc_version.map(|version| version.to_string()),
        dwarf_version: report.dwarf_version,
        adapter: report.adapter,
        status: status.to_string(),
        stage,
        reason,
        presentation,
        capture,
    }
}

fn source_language_name(language: SourceLanguage) -> String {
    match language {
        SourceLanguage::C => "C".to_string(),
        SourceLanguage::Cpp => "C++".to_string(),
        SourceLanguage::Rust => "Rust".to_string(),
        SourceLanguage::Other(value) => format!("DW_LANG_0x{value:x}"),
        SourceLanguage::Unknown => "unknown".to_string(),
    }
}

fn value_adapter_stage_name(stage: ValueAdapterStage) -> &'static str {
    match stage {
        ValueAdapterStage::LayoutValidation => "layout-validation",
        ValueAdapterStage::ReadPlanConstruction => "read-plan-construction",
    }
}

fn value_presentation_name(presentation: &ValuePresentation) -> &'static str {
    match presentation {
        ValuePresentation::Dwarf => "dwarf",
        ValuePresentation::Utf8String => "utf8-string",
        ValuePresentation::Sequence { .. } => "sequence",
        ValuePresentation::ByteString => "byte-string",
        ValuePresentation::SingleField { .. } => "single-field",
        ValuePresentation::SignedStateStruct { .. } => "signed-state-struct",
        ValuePresentation::ReferenceCountedStruct { .. } => "reference-counted-struct",
        ValuePresentation::HashTable { .. } => "hash-table",
        ValuePresentation::BTree { .. } => "btree",
        ValuePresentation::Nested { .. } => "nested",
    }
}

fn value_capture_name(capture: &ValueCapturePlan) -> &'static str {
    match capture {
        ValueCapturePlan::ProjectedValue { .. } => "projected-value",
        ValueCapturePlan::InlineView { .. } => "inline-view",
        ValueCapturePlan::ProjectedView { .. } => "projected-view",
        ValueCapturePlan::IndirectBytes { .. } => "indirect-bytes",
        ValueCapturePlan::LibcxxString { .. } => "libcxx-string",
        ValueCapturePlan::Traversal(_) => "bounded-traversal",
        ValueCapturePlan::PointerRange(_) => "pointer-range",
        ValueCapturePlan::IndirectSequence { .. } => "indirect-sequence",
        ValueCapturePlan::IndirectRingSequence { .. } => "indirect-ring-sequence",
        ValueCapturePlan::IndirectHashTable { .. } => "indirect-hash-table",
        ValueCapturePlan::IndirectBTree { .. } => "indirect-btree",
    }
}

fn list_modules(analyzer: &DwarfAnalyzer, options: &Commands) {
    let modules = analyzer.get_loaded_modules();

    if options.json() {
        let module_list: Vec<String> = modules
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        println!("{}", serde_json::to_string_pretty(&module_list).unwrap());
    } else if options.quiet() {
        for module in modules {
            println!("{}", module.display());
        }
    } else {
        println!("Loaded modules ({}):", modules.len());
        for (i, module) in modules.iter().enumerate() {
            println!("  [{}] {}", i + 1, module.display());
        }
    }
}

fn list_source_files(analyzer: &DwarfAnalyzer, options: &Commands) -> Result<()> {
    let mut grouped = analyzer.get_grouped_file_info_by_module()?;
    grouped.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, files) in grouped.iter_mut() {
        files.sort_by(|a, b| a.full_path.cmp(&b.full_path));
    }

    if options.json() {
        let output: Vec<ModuleFilesOutput> = grouped
            .into_iter()
            .map(|(module, files)| ModuleFilesOutput {
                module,
                files: files
                    .into_iter()
                    .map(|file| SourceFileOutput {
                        full_path: file.full_path,
                        directory: file.directory,
                        basename: file.basename,
                    })
                    .collect(),
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else if options.quiet() {
        for (module, files) in grouped {
            for file in files {
                println!("{}\t{}", module, file.full_path);
            }
        }
    } else {
        println!(
            "Source files grouped by module ({} modules):",
            grouped.len()
        );
        for (module, files) in grouped {
            println!("\n{module}");
            if files.is_empty() {
                println!("  (no source files)");
                continue;
            }
            for file in files {
                println!("  {}", file.full_path);
            }
        }
    }

    Ok(())
}

async fn run_benchmark(pid: Option<u32>, target_path: Option<&str>, runs: usize) -> Result<()> {
    if runs == 0 {
        return Err(anyhow::anyhow!("Benchmark runs must be greater than 0"));
    }

    if let Some(pid) = pid {
        println!("Benchmarking module loading for PID {pid} ({runs} runs)...\n");

        print!("Loading: ");
        let mut load_times = Vec::new();
        let mut parse_phase_ms = Vec::with_capacity(runs);
        let mut index_phase_ms = Vec::with_capacity(runs);
        let mut internal_total_phase_ms = Vec::with_capacity(runs);
        let mut module_counts = Vec::with_capacity(runs);
        let mut selected_indexes = None;

        for _ in 0..runs {
            print!(".");
            std::io::Write::flush(&mut std::io::stdout()).unwrap();
            let start = Instant::now();
            let (_analyzer, breakdown) = load_analyzer_with_breakdown(Some(pid), None).await?;
            load_times.push(start.elapsed());
            parse_phase_ms.push(breakdown.parse_time_ms);
            index_phase_ms.push(breakdown.index_time_ms);
            internal_total_phase_ms.push(breakdown.internal_total_time_ms);
            module_counts.push(breakdown.module_count);
            selected_indexes = Some(breakdown.index_usage);
        }
        println!();
        let summary = summarize_durations(&load_times)?;
        let parse_summary = summarize_millis(&parse_phase_ms)?;
        let index_summary = summarize_millis(&index_phase_ms)?;
        let internal_total_summary = summarize_millis(&internal_total_phase_ms)?;
        let module_count = *module_counts.first().unwrap_or(&0);

        println!("\nResults:");
        println!("  Average load time: {:.3}ms", summary.average_ms);
        println!("  P50: {:.3}ms", summary.p50_ms);
        println!("  P95: {:.3}ms", summary.p95_ms);
        println!("  Min: {:.3}ms", summary.min_ms);
        println!("  Max: {:.3}ms", summary.max_ms);
        println!("\nInternal load phases (per-run sums across loaded modules):");
        println!("  Internal module count: {module_count}");
        println!(
            "  Selected DWARF indexes: {}",
            serde_json::to_string(&selected_indexes.unwrap_or_default())?
        );
        println!("  Parse avg: {:.3}ms", parse_summary.average_ms);
        println!("  Parse p50: {:.3}ms", parse_summary.p50_ms);
        println!("  Parse p95: {:.3}ms", parse_summary.p95_ms);
        println!("  Parse min: {:.3}ms", parse_summary.min_ms);
        println!("  Parse max: {:.3}ms", parse_summary.max_ms);
        println!("  Index avg: {:.3}ms", index_summary.average_ms);
        println!("  Index p50: {:.3}ms", index_summary.p50_ms);
        println!("  Index p95: {:.3}ms", index_summary.p95_ms);
        println!("  Index min: {:.3}ms", index_summary.min_ms);
        println!("  Index max: {:.3}ms", index_summary.max_ms);
        println!(
            "  Internal total avg: {:.3}ms",
            internal_total_summary.average_ms
        );
        println!(
            "  Internal total p50: {:.3}ms",
            internal_total_summary.p50_ms
        );
        println!(
            "  Internal total p95: {:.3}ms",
            internal_total_summary.p95_ms
        );
        println!(
            "  Internal total min: {:.3}ms",
            internal_total_summary.min_ms
        );
        println!(
            "  Internal total max: {:.3}ms",
            internal_total_summary.max_ms
        );
    } else if let Some(target) = target_path {
        println!("Benchmarking target file loading for {target} ({runs} runs)...\n");

        print!("Loading: ");
        let mut load_times = Vec::new();
        let mut parse_phase_ms = Vec::with_capacity(runs);
        let mut index_phase_ms = Vec::with_capacity(runs);
        let mut internal_total_phase_ms = Vec::with_capacity(runs);
        let mut module_counts = Vec::with_capacity(runs);
        let mut selected_indexes = None;

        for _ in 0..runs {
            print!(".");
            std::io::Write::flush(&mut std::io::stdout()).unwrap();
            let start = Instant::now();
            let (_analyzer, breakdown) = load_analyzer_with_breakdown(None, Some(target)).await?;
            load_times.push(start.elapsed());
            parse_phase_ms.push(breakdown.parse_time_ms);
            index_phase_ms.push(breakdown.index_time_ms);
            internal_total_phase_ms.push(breakdown.internal_total_time_ms);
            module_counts.push(breakdown.module_count);
            if let Some(previous) = selected_indexes {
                anyhow::ensure!(
                    previous == breakdown.index_usage,
                    "Selected DWARF indexes changed between benchmark runs"
                );
            }
            selected_indexes = Some(breakdown.index_usage);
        }
        println!();
        let summary = summarize_durations(&load_times)?;
        let parse_summary = summarize_millis(&parse_phase_ms)?;
        let index_summary = summarize_millis(&index_phase_ms)?;
        let internal_total_summary = summarize_millis(&internal_total_phase_ms)?;
        let module_count = *module_counts.first().unwrap_or(&0);

        println!("\nResults:");
        println!("  Average load time: {:.3}ms", summary.average_ms);
        println!("  P50: {:.3}ms", summary.p50_ms);
        println!("  P95: {:.3}ms", summary.p95_ms);
        println!("  Min: {:.3}ms", summary.min_ms);
        println!("  Max: {:.3}ms", summary.max_ms);
        println!("\nInternal load phases (per-run sums across loaded modules):");
        println!("  Internal module count: {module_count}");
        println!(
            "  Selected DWARF indexes: {}",
            serde_json::to_string(&selected_indexes.unwrap_or_default())?
        );
        println!("  Parse avg: {:.3}ms", parse_summary.average_ms);
        println!("  Parse p50: {:.3}ms", parse_summary.p50_ms);
        println!("  Parse p95: {:.3}ms", parse_summary.p95_ms);
        println!("  Parse min: {:.3}ms", parse_summary.min_ms);
        println!("  Parse max: {:.3}ms", parse_summary.max_ms);
        println!("  Index avg: {:.3}ms", index_summary.average_ms);
        println!("  Index p50: {:.3}ms", index_summary.p50_ms);
        println!("  Index p95: {:.3}ms", index_summary.p95_ms);
        println!("  Index min: {:.3}ms", index_summary.min_ms);
        println!("  Index max: {:.3}ms", index_summary.max_ms);
        println!(
            "  Internal total avg: {:.3}ms",
            internal_total_summary.average_ms
        );
        println!(
            "  Internal total p50: {:.3}ms",
            internal_total_summary.p50_ms
        );
        println!(
            "  Internal total p95: {:.3}ms",
            internal_total_summary.p95_ms
        );
        println!(
            "  Internal total min: {:.3}ms",
            internal_total_summary.min_ms
        );
        println!(
            "  Internal total max: {:.3}ms",
            internal_total_summary.max_ms
        );
    } else {
        return Err(anyhow::anyhow!(
            "Either PID or target path must be specified for benchmark"
        ));
    }

    Ok(())
}

async fn run_source_line_benchmark(
    pid: Option<u32>,
    target_path: Option<&str>,
    source: &str,
    runs: usize,
    warmup_runs: usize,
    json: bool,
) -> Result<()> {
    if runs == 0 {
        return Err(anyhow::anyhow!("Benchmark runs must be greater than 0"));
    }

    if !json {
        if let Some(pid) = pid {
            println!(
                "Benchmarking source-line query for PID {pid} at {source} \
                 ({warmup_runs} warmup, {runs} measured runs)...\n"
            );
        } else if let Some(target) = target_path {
            println!(
                "Benchmarking source-line query for {target} at {source} \
                 ({warmup_runs} warmup, {runs} measured runs)...\n"
            );
        }
    }

    let (file_path, line_number) = parse_source_line(source)?;

    let load_start = Instant::now();
    let (analyzer, load_breakdown) = load_analyzer_with_breakdown(pid, target_path).await?;
    let loading_time = load_start.elapsed();

    let mut query_times = Vec::with_capacity(runs);
    let mut address_count = 0usize;
    let mut total_variables = 0usize;
    let mut first_address = None;

    if !json {
        println!("Loaded in {}ms", loading_time.as_millis());
        println!(
            "Internal load breakdown: modules={} parse={}ms index={}ms internal_total={}ms",
            load_breakdown.module_count,
            load_breakdown.parse_time_ms,
            load_breakdown.index_time_ms,
            load_breakdown.internal_total_time_ms
        );
        if warmup_runs > 0 {
            print!("Warming: ");
            std::io::Write::flush(&mut std::io::stdout()).unwrap();
        }
    }

    for _ in 0..warmup_runs {
        let _ = execute_source_line_query(&analyzer, file_path, line_number)?;
        if !json {
            print!(".");
            std::io::Write::flush(&mut std::io::stdout()).unwrap();
        }
    }

    if !json {
        if warmup_runs > 0 {
            println!();
        }
        print!("Querying: ");
        std::io::Write::flush(&mut std::io::stdout()).unwrap();
    }

    for run_index in 0..runs {
        if !json {
            print!(".");
            std::io::Write::flush(&mut std::io::stdout()).unwrap();
        }

        let start = Instant::now();
        let (addresses, run_total_variables) =
            execute_source_line_query(&analyzer, file_path, line_number)?;
        query_times.push(start.elapsed());

        if run_index == 0 {
            address_count = addresses.len();
            total_variables = run_total_variables;
            first_address = addresses
                .first()
                .map(|addr| format!("0x{:x}", addr.address));
        }
    }

    if !json {
        println!();
    }

    let result = SourceLineBenchmarkResult {
        source_location: source.to_string(),
        loading_time_ms: loading_time.as_millis() as u64,
        load_breakdown,
        warmup_runs,
        address_count,
        total_variables,
        first_address,
        benchmark: summarize_durations(&query_times)?,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!("\nQuery summary:");
        println!("  Addresses: {}", result.address_count);
        println!("  Total variables: {}", result.total_variables);
        if let Some(first_address) = &result.first_address {
            println!("  First address: {first_address}");
        }
        println!("\nResults:");
        println!("  Warmup runs: {}", result.warmup_runs);
        println!("  First run: {:.3}ms", result.benchmark.first_run_ms);
        println!("  Average query time: {:.3}ms", result.benchmark.average_ms);
        println!("  P50: {:.3}ms", result.benchmark.p50_ms);
        println!("  P95: {:.3}ms", result.benchmark.p95_ms);
        println!("  Min: {:.3}ms", result.benchmark.min_ms);
        println!("  Max: {:.3}ms", result.benchmark.max_ms);
    }

    Ok(())
}

fn execute_source_line_query(
    analyzer: &DwarfAnalyzer,
    file_path: &str,
    line_number: u32,
) -> Result<(Vec<ModuleAddress>, usize)> {
    let addresses = analyzer.lookup_addresses_by_source_line(file_path, line_number);
    let mut total_variables = 0usize;

    for module_address in &addresses {
        let pc_context = analyzer.resolve_pc(module_address)?;
        total_variables += analyzer.visible_variables(&pc_context)?.len();
    }

    Ok((addresses, total_variables))
}

fn summarize_durations(durations: &[std::time::Duration]) -> Result<BenchmarkSummary> {
    if durations.is_empty() {
        return Err(anyhow::anyhow!("Cannot summarize an empty benchmark run"));
    }

    let mut samples_ms: Vec<f64> = durations.iter().map(duration_to_ms).collect();
    samples_ms.sort_by(f64::total_cmp);
    let average_ms = samples_ms.iter().sum::<f64>() / samples_ms.len() as f64;

    Ok(BenchmarkSummary {
        runs: durations.len(),
        first_run_ms: duration_to_ms(&durations[0]),
        average_ms,
        min_ms: *samples_ms.first().unwrap(),
        p50_ms: percentile_nearest_rank(&samples_ms, 0.50),
        p95_ms: percentile_nearest_rank(&samples_ms, 0.95),
        max_ms: *samples_ms.last().unwrap(),
    })
}

fn duration_to_ms(duration: &std::time::Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

fn percentile_nearest_rank(sorted_samples_ms: &[f64], percentile: f64) -> f64 {
    assert!(!sorted_samples_ms.is_empty());

    let rank = (percentile.clamp(0.0, 1.0) * sorted_samples_ms.len() as f64).ceil() as usize;
    let index = rank.saturating_sub(1).min(sorted_samples_ms.len() - 1);
    sorted_samples_ms[index]
}

fn print_variables_with_style<'a>(
    variables: impl IntoIterator<Item = &'a ghostscope_dwarf::VisibleVariable>,
    options: &Commands,
) {
    for (i, var) in variables.into_iter().enumerate() {
        if options.verbose() {
            println!("═══════════════════════════════════════");
            println!("Variable #{}", i + 1);
            println!("───────────────────────────────────────");
            println!("  Name:          {}", var.name);

            // Prioritize DWARF type info over simple type name
            if let Some(dwarf_type) = &var.dwarf_type {
                println!("  Type:          {dwarf_type}");
            } else {
                println!("  Type:          {} (no DWARF type info)", var.type_name);
            }
            println!("  Scope Depth:   {}", var.scope_depth);
            println!("  Is Parameter:  {}", var.is_parameter);
            println!("  Is Artificial: {}", var.is_artificial);
            println!("  Location:      {}", var.location);
            println!();
        } else {
            let param_marker = if var.is_parameter { " (param)" } else { "" };
            let artificial_marker = if var.is_artificial {
                " (artificial)"
            } else {
                ""
            };

            // Use DWARF type if available, otherwise fall back to type name
            let type_str = if let Some(dwarf_type) = &var.dwarf_type {
                dwarf_type.to_string()
            } else {
                format!("{} (no DWARF info)", var.type_name)
            };

            println!(
                "  ├─ {}: {} = {}{}{}",
                var.name, type_str, var.location, param_marker, artificial_marker
            );
        }
    }
}

fn print_variables_with_indent<'a>(
    variables: impl IntoIterator<Item = &'a ghostscope_dwarf::VisibleVariable>,
    indent: &str,
) {
    for var in variables {
        let param_marker = if var.is_parameter { " (param)" } else { "" };
        let artificial_marker = if var.is_artificial {
            " (artificial)"
        } else {
            ""
        };

        // Use DWARF type if available, otherwise fall back to type name
        let type_str = if let Some(dwarf_type) = &var.dwarf_type {
            dwarf_type.to_string()
        } else {
            format!("{} (no DWARF info)", var.type_name)
        };

        println!(
            "{}├─ {}: {} = {}{}{}",
            indent, var.name, type_str, var.location, param_marker, artificial_marker
        );
    }
}

fn parse_source_line(source_str: &str) -> Result<(&str, u32)> {
    let parts: Vec<&str> = source_str.rsplitn(2, ':').collect();
    if parts.len() != 2 {
        return Err(anyhow::anyhow!(
            "Invalid source format. Expected 'file:line', got '{source_str}'"
        ));
    }

    let line_str = parts[0];
    let file_path = parts[1];

    let line_number: u32 = line_str
        .parse()
        .map_err(|_| anyhow::anyhow!("Invalid line number: {line_str}"))?;

    Ok((file_path, line_number))
}

fn parse_address(address_str: &str) -> Result<u64> {
    if address_str.starts_with("0x") || address_str.starts_with("0X") {
        u64::from_str_radix(&address_str[2..], 16)
    } else {
        address_str.parse::<u64>()
    }
    .map_err(|_| anyhow::anyhow!("Invalid address format: {address_str}"))
}

#[cfg(test)]
mod tests {
    use super::{parse_source_line, percentile_nearest_rank, Cli, Commands};
    use clap::Parser;

    #[test]
    fn parses_source_line_with_colons_in_path() {
        let (file_path, line_number) = parse_source_line("/tmp/drive:c/main.c:42").unwrap();
        assert_eq!(file_path, "/tmp/drive:c/main.c");
        assert_eq!(line_number, 42);
    }

    #[test]
    fn computes_percentiles_with_nearest_rank() {
        let samples = [1.0, 2.0, 3.0, 4.0, 5.0];
        assert_eq!(percentile_nearest_rank(&samples, 0.50), 3.0);
        assert_eq!(percentile_nearest_rank(&samples, 0.95), 5.0);
    }

    #[test]
    fn source_line_benchmark_defaults_to_ten_warmup_queries() {
        let cli =
            Cli::try_parse_from(["dwarf-tool", "benchmark-source-line", "query_hotspot.c:17"])
                .unwrap();

        let Commands::BenchmarkSourceLine {
            runs, warmup_runs, ..
        } = cli.command
        else {
            panic!("expected source-line benchmark command");
        };
        assert_eq!(runs, 10);
        assert_eq!(warmup_runs, 10);
    }
}

#[derive(Debug, serde::Serialize)]
struct GlobalVarJsonItem {
    module: String,
    name: String,
    link_address: Option<String>,
    section: Option<String>,
}

async fn analyze_globals(
    analyzer: &mut DwarfAnalyzer,
    pid: Option<u32>,
    var_name: &str,
    options: &Commands,
) -> Result<()> {
    // -t 模式暂不支持全局变量：直接 TODO 警告 + 错误
    if pid.is_none() {
        eprintln!(
            "TODO: -t mode does not support global variables yet (proc offsets unavailable)."
        );
        return Err(anyhow::anyhow!(
            "proc_maps_unavailable: -t mode unsupported for globals"
        ));
    }

    let results = analyzer.find_global_variables_by_name(var_name);

    if options.json() {
        let json_items: Vec<GlobalVarJsonItem> = results
            .iter()
            .map(|(module_path, info)| GlobalVarJsonItem {
                module: module_path.display().to_string(),
                name: info.name.clone(),
                link_address: info.link_address.map(|addr| format!("0x{addr:x}")),
                section: info.section.as_ref().map(|s| match s {
                    SectionType::Text => "text".to_string(),
                    SectionType::Rodata => "rodata".to_string(),
                    SectionType::Data => "data".to_string(),
                    SectionType::Bss => "bss".to_string(),
                    SectionType::Unknown => "unknown".to_string(),
                }),
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&json_items)?);
    } else {
        if results.is_empty() {
            if !options.quiet() {
                println!("No globals named '{var_name}' found");
            }
            return Ok(());
        }

        if !options.quiet() {
            println!("=== Globals: '{var_name}' ===");
        }
        for (module_path, info) in results {
            let module_str = module_path.display();
            let addr_str = info
                .link_address
                .map(|a| format!("0x{a:x}"))
                .unwrap_or_else(|| "<no-address>".to_string());
            let sect_str = info.section.map(|s| match s {
                SectionType::Text => ".text",
                SectionType::Rodata => ".rodata",
                SectionType::Data => ".data",
                SectionType::Bss => ".bss",
                SectionType::Unknown => "(unknown)",
            });

            if options.quiet() {
                println!("{} {} {}", module_str, info.name, addr_str);
            } else {
                match sect_str {
                    Some(s) => println!(
                        "- Module: {module_str}\n  Name:   {}\n  Addr:   {}\n  Sect:   {}\n",
                        info.name, addr_str, s
                    ),
                    None => println!(
                        "- Module: {module_str}\n  Name:   {}\n  Addr:   {}\n  Sect:   (n/a)\n",
                        info.name, addr_str
                    ),
                }
            }
        }
    }

    Ok(())
}

async fn analyze_globals_all(
    analyzer: &mut DwarfAnalyzer,
    pid: Option<u32>,
    options: &Commands,
) -> Result<()> {
    if pid.is_none() {
        eprintln!(
            "TODO: -t mode does not support global variables yet (proc offsets unavailable)."
        );
        return Err(anyhow::anyhow!(
            "proc_maps_unavailable: -t mode unsupported for globals"
        ));
    }

    let results = analyzer.list_all_global_variables();

    if options.json() {
        let json_items: Vec<GlobalVarJsonItem> = results
            .iter()
            .map(|(module_path, info)| GlobalVarJsonItem {
                module: module_path.display().to_string(),
                name: info.name.clone(),
                link_address: info.link_address.map(|a| format!("0x{a:x}")),
                section: info.section.as_ref().map(|s| match s {
                    SectionType::Text => "text".to_string(),
                    SectionType::Rodata => "rodata".to_string(),
                    SectionType::Data => "data".to_string(),
                    SectionType::Bss => "bss".to_string(),
                    SectionType::Unknown => "unknown".to_string(),
                }),
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&json_items)?);
    } else {
        if !options.quiet() {
            println!("=== All Globals (with addresses) ===");
        }
        for (module_path, info) in results {
            let module_str = module_path.display();
            let addr_str = info
                .link_address
                .map(|a| format!("0x{a:x}"))
                .unwrap_or_else(|| "<no-address>".to_string());
            let sect_str = info.section.map(|s| match s {
                SectionType::Text => ".text",
                SectionType::Rodata => ".rodata",
                SectionType::Data => ".data",
                SectionType::Bss => ".bss",
                SectionType::Unknown => "(unknown)",
            });
            if options.quiet() {
                println!("{} {} {}", module_str, info.name, addr_str);
            } else if let Some(s) = sect_str {
                println!(
                    "- Module: {module_str}\n  Name:   {}\n  Addr:   {}\n  Sect:   {}\n",
                    info.name, addr_str, s
                );
            } else {
                println!(
                    "- Module: {module_str}\n  Name:   {}\n  Addr:   {}\n  Sect:   (n/a)\n",
                    info.name, addr_str
                );
            }
        }
    }

    Ok(())
}

#[derive(Debug, serde::Serialize)]
struct ModuleOffsetsJsonItem {
    module: String,
    cookie: String,
    text: String,
    rodata: String,
    data: String,
    bss: String,
}

async fn analyze_offsets(
    _analyzer: &mut DwarfAnalyzer,
    pid: Option<u32>,
    options: &Commands,
) -> Result<()> {
    if pid.is_none() {
        eprintln!(
            "TODO: -t mode does not support offsets computation yet (proc offsets unavailable)."
        );
        return Err(anyhow::anyhow!(
            "proc_maps_unavailable: -t mode unsupported for offsets"
        ));
    }

    let mut coord = ghostscope_process::ProcessManager::new();
    coord.ensure_prefill_pid(pid.unwrap())?;
    let entries = coord
        .cached_offsets_with_paths_for_pid(pid.unwrap())
        .unwrap_or(&[]);

    if options.json() {
        let json_items: Vec<ModuleOffsetsJsonItem> = entries
            .iter()
            .map(|e| ModuleOffsetsJsonItem {
                module: e.module_path.clone(),
                cookie: format!("0x{:x}", e.cookie),
                text: format!("0x{:x}", e.offsets.text),
                rodata: format!("0x{:x}", e.offsets.rodata),
                data: format!("0x{:x}", e.offsets.data),
                bss: format!("0x{:x}", e.offsets.bss),
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&json_items)?);
    } else {
        println!("=== Section Offsets (runtime bias) ===");
        for e in entries {
            println!(
                "- Module: {}\n  cookie=0x{:x}\n  text=0x{:x} rodata=0x{:x} data=0x{:x} bss=0x{:x}\n",
                e.module_path,
                e.cookie,
                e.offsets.text,
                e.offsets.rodata,
                e.offsets.data,
                e.offsets.bss
            );
        }
    }

    Ok(())
}
