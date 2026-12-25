use crate::core::GhostSession;
use anyhow::Result;
use ghostscope_ui::events::{ExecutionStatus, ScriptCompilationDetails, ScriptExecutionResult};
use tracing::{error, info};

use super::attach::{
    create_and_attach_loader, log_attachment_hints, log_uprobe_configs, register_attached_trace,
};
use super::compile::{compile_script_with_session, main_executable_path, SessionCompileError};
use super::runtime_maps::ensure_prefill_for_session_pid;
use super::runtime_prep::prepare_runtime_modules_before_compile;

/// Compile and load script specifically for TUI mode with detailed execution results.
pub async fn compile_and_load_script_for_tui(
    script: &str,
    session: &mut GhostSession,
    compile_options: &ghostscope_compiler::CompileOptions,
) -> Result<ScriptCompilationDetails> {
    let mut compile_options = compile_options.clone();
    prepare_runtime_modules_before_compile(script, session, &mut compile_options).await?;
    let warnings = module_load_warnings(session);

    let binary_path = main_executable_path(session)?;
    // Compilation is synchronous and can be long-running. Mark the section as
    // blocking so Tokio replaces this runtime worker while trace actors keep
    // draining their RingBuf/PerfEventArray sources on other workers.
    let compilation_result = match tokio::task::block_in_place(|| {
        compile_script_with_session(script, session, &compile_options)
    }) {
        Ok(result) => result,
        Err(SessionCompileError::Compile(e)) => {
            let friendly = e.user_message().into_owned();
            error!("Script compilation failed: {}", friendly);
            return Ok(compilation_failed_details(binary_path, friendly, warnings));
        }
        Err(SessionCompileError::Setup(e)) => return Err(e),
    };

    info!(
        "✓ Script compilation successful: {} uprobe configs generated",
        compilation_result.uprobe_configs.len()
    );

    ensure_prefill_for_session_pid(session)?;
    let mut results = Vec::new();
    log_uprobe_configs(&compilation_result.uprobe_configs, true);
    for config in &compilation_result.uprobe_configs {
        let process_analyzer = session.process_analyzer.as_ref().ok_or_else(|| {
            anyhow::anyhow!("Process analyzer is required for script compilation")
        })?;
        let (source_file, source_line, is_inline) = {
            let addr = config.function_address;
            let module_address = ghostscope_dwarf::ModuleAddress::new(
                std::path::PathBuf::from(&config.binary_path),
                addr,
            );
            let src = process_analyzer.lookup_source_location(&module_address);
            let inline = process_analyzer.is_inline_at(&module_address);
            (
                src.as_ref().map(|s| s.file_path.clone()),
                src.as_ref().map(|s| s.line_number),
                inline,
            )
        };

        let registration = match create_and_attach_loader(
            config,
            session.attach_pid(),
            session,
            &compile_options,
            None,
        )
        .await
        {
            Ok(loader) => register_attached_trace(session, script, config, loader).await,
            Err(error) => {
                log_attachment_hints();
                Err(error.context("Failed to attach uprobe"))
            }
        };
        let status = match registration {
            Ok(trace_id) => ExecutionStatus::Success { trace_id },
            Err(error) => {
                error!("Trace {} failed: {error:#}", config.assigned_trace_id);
                ExecutionStatus::Failed(format!("{error:#}"))
            }
        };
        results.push(ScriptExecutionResult {
            pc_address: config.function_address,
            target_name: super::attach::target_display(config),
            binary_path: config.binary_path.clone(),
            status,
            source_file,
            source_line,
            is_inline,
            value_diagnostics: config.trace_context.resolved_value_diagnostics(),
        });
    }

    for failed in &compilation_result.failed_targets {
        results.push(ScriptExecutionResult {
            pc_address: failed.pc_address,
            target_name: failed.target_name.clone(),
            binary_path: binary_path.to_string(),
            status: ExecutionStatus::Failed(failed.error_message.clone()),
            source_file: None,
            source_line: None,
            is_inline: None,
            value_diagnostics: Vec::new(),
        });
    }
    Ok(ScriptCompilationDetails { results, warnings })
}

fn module_load_warnings(session: &GhostSession) -> Vec<String> {
    let failures = session
        .process_analyzer
        .as_ref()
        .map(|analyzer| analyzer.module_load_failures())
        .unwrap_or_default();
    if failures.is_empty() {
        return Vec::new();
    }

    let mut warning = format!(
        "Warning: {} module(s) failed to load; probes in these modules are unavailable:",
        failures.len()
    );
    for failure in failures {
        warning.push_str(&format!("\n  {failure}"));
    }
    vec![warning]
}

fn compilation_failed_details(
    binary_path: String,
    friendly: String,
    warnings: Vec<String>,
) -> ScriptCompilationDetails {
    ScriptCompilationDetails {
        results: vec![ScriptExecutionResult {
            pc_address: 0,
            target_name: "compilation_failed".to_string(),
            binary_path,
            status: ExecutionStatus::Failed(format!("Compilation error: {friendly}")),
            source_file: None,
            source_line: None,
            is_inline: None,
            value_diagnostics: Vec::new(),
        }],
        warnings,
    }
}
