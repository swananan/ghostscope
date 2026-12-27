use super::artifact::Bundle;
use crate::config::args::InspectBundleArgs;
use anyhow::Result;
use serde::Serialize;
use std::io::Write;

#[derive(Serialize)]
struct Summary<'a> {
    format_version: u32,
    ghostscope_version: &'a str,
    architecture: &'a str,
    version_matches: bool,
    architecture_matches: bool,
    module_identities_checked: bool,
    requirements: Vec<&'static str>,
    modules: Vec<ModuleSummary<'a>>,
    probes: Vec<ProbeSummary<'a>>,
    script: &'a str,
}

#[derive(Serialize)]
struct ModuleSummary<'a> {
    path: &'a str,
    sha256: String,
    cookie: String,
    unwind_rows: usize,
    symbol_ranges: usize,
}

#[derive(Serialize)]
struct ProbeSummary<'a> {
    trace_id: u32,
    module: usize,
    function: Option<&'a str>,
    address: String,
    file_offset: String,
    bytecode_bytes: usize,
    backtrace: bool,
}

impl<'a> From<&'a Bundle> for Summary<'a> {
    fn from(bundle: &'a Bundle) -> Self {
        let mut requirements = vec![
            "BPF tracing privileges",
            "process-scoped multi-uprobes",
            "bpf_get_ns_current_pid_tgid for runtime PID namespace binding",
            "identical module files",
            if bundle.ebpf.force_perf_event_array {
                "PerfEventArray"
            } else {
                "RingBuf"
            },
        ];
        if bundle.ebpf.sleepable_uprobe {
            requirements.push("sleepable uprobes and bpf_copy_from_user_task");
        }
        Self {
            format_version: bundle.format_version,
            ghostscope_version: &bundle.ghostscope_version,
            architecture: &bundle.architecture,
            version_matches: bundle.ghostscope_version == env!("CARGO_PKG_VERSION"),
            architecture_matches: bundle.architecture == std::env::consts::ARCH,
            module_identities_checked: false,
            requirements,
            modules: bundle
                .modules
                .iter()
                .map(|module| ModuleSummary {
                    path: &module.path,
                    sha256: module
                        .sha256
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect(),
                    cookie: format!("0x{:016x}", module.cookie),
                    unwind_rows: module.unwind_rows.len(),
                    symbol_ranges: module
                        .symbols
                        .as_ref()
                        .expect("validated symbol table")
                        .len(),
                })
                .collect(),
            probes: bundle
                .probes
                .iter()
                .map(|probe| ProbeSummary {
                    trace_id: probe.assigned_trace_id,
                    module: probe.module,
                    function: probe.function_name.as_deref(),
                    address: format!("0x{:x}", probe.function_address),
                    file_offset: format!("0x{:x}", probe.uprobe_offset),
                    bytecode_bytes: probe.ebpf_bytecode.len(),
                    backtrace: probe.backtrace.is_some(),
                })
                .collect(),
            script: &bundle.script,
        }
    }
}

pub(crate) fn inspect(args: InspectBundleArgs) -> Result<()> {
    let bundle = Bundle::read_for_inspection(&args.bundle)?;
    let summary = Summary::from(&bundle);
    let mut output = std::io::stdout().lock();
    if args.json {
        serde_json::to_writer_pretty(&mut output, &summary)?;
        writeln!(output)?;
        return Ok(());
    }
    writeln!(
        output,
        "Bundle format {} | GhostScope {} | {}",
        summary.format_version, summary.ghostscope_version, summary.architecture
    )?;
    writeln!(
        output,
        "Version matches: {} | Architecture matches: {}",
        summary.version_matches, summary.architecture_matches
    )?;
    writeln!(output, "Requires: {}", summary.requirements.join(", "))?;
    writeln!(
        output,
        "Module identities and kernel capabilities have not been checked."
    )?;
    writeln!(output, "Modules ({}):", summary.modules.len())?;
    for (index, module) in summary.modules.iter().enumerate() {
        writeln!(
            output,
            "  [{index}] {}\n      SHA-256: {}\n      Cookie: {}\n      Backtrace: {} unwind rows, {} symbol ranges",
            module.path, module.sha256, module.cookie, module.unwind_rows, module.symbol_ranges
        )?;
    }
    writeln!(output, "Probes ({}):", summary.probes.len())?;
    for probe in summary.probes {
        writeln!(
            output,
            "  #{} module[{}] {} at {} (file offset {}, {} bytecode bytes)",
            probe.trace_id,
            probe.module,
            probe.function.unwrap_or("<address>"),
            probe.address,
            probe.file_offset,
            probe.bytecode_bytes
        )?;
    }
    writeln!(output, "Script:\n{}", summary.script)?;
    Ok(())
}
