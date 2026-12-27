//! Backtrace semantic planning for eBPF codegen.
//!
//! This module decides which backtrace strategy and data dependencies are
//! required. The LLVM emitters in sibling modules own the actual IR blocks,
//! helper calls, and ABI stores.

use super::*;
use crate::ebpf::context::BacktraceModuleRowRangeEntry;
use crate::script::{BacktraceStatement, Statement};
use ghostscope_dwarf::ModuleAddress;
use std::{path::PathBuf, time::Instant};

// DWARF row lookup expands into BPF branches, so large depths move to the
// tail-call step program after a short prefix to avoid LLVM branch-range limits.
pub(super) const BPF_INLINE_BACKTRACE_FRAME_LIMIT: u8 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BacktraceEmitMode {
    Inline,
    TailCall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BacktraceInstructionPlan {
    pub(super) depth: u8,
    pub(super) flags: u8,
    pub(super) mode: BacktraceEmitMode,
    pub(super) payload_size: usize,
    pub(super) instruction_size: usize,
}

#[derive(Debug, Clone, Default)]
struct PreparedBacktraceUnwindRows {
    rows: Vec<ghostscope_protocol::BacktraceUnwindRow>,
    module_row_ranges: Vec<BacktraceModuleRowRangeEntry>,
    tail_call_slots: u8,
}

#[derive(Debug, Clone, Default)]
struct RuntimeBacktraceUnwindPlan {
    rows: Vec<ghostscope_protocol::BacktraceUnwindRow>,
    module_row_ranges: Vec<BacktraceModuleRowRangeEntry>,
}

impl<'ctx, 'dw> EbpfContext<'ctx, 'dw> {
    pub(crate) fn take_backtrace_config(
        &mut self,
        statements: &[Statement],
    ) -> std::result::Result<Option<crate::script::BacktraceConfig>, crate::CompileError> {
        let usage = backtrace_usage(statements);
        if usage.count == 0 {
            return Ok(None);
        }
        let ranges = self
            .backtrace_module_row_ranges
            .drain(..)
            .map(|entry| (entry.cookie, entry.range))
            .collect();
        Ok(Some(crate::script::BacktraceConfig {
            needs_symbol_preparation: usage.needs_symbols,
            rows: crate::script::UnwindRows::new(
                std::mem::take(&mut self.backtrace_unwind_rows),
                ranges,
            )?,
            tail_call_program: self.backtrace_tail_call_program(),
        }))
    }

    pub(crate) fn prepare_backtrace_unwind_rows(&mut self, statements: &[Statement]) {
        let prepared = self.plan_backtrace_unwind_rows(statements);
        self.backtrace_unwind_rows = prepared.rows;
        self.backtrace_module_row_ranges = prepared.module_row_ranges;
        self.backtrace_tail_call_slots = prepared.tail_call_slots.max(1);
        self.next_backtrace_tail_call_slot = 0;
    }

    fn plan_backtrace_unwind_rows(
        &mut self,
        statements: &[Statement],
    ) -> PreparedBacktraceUnwindRows {
        let mut prepared = PreparedBacktraceUnwindRows {
            tail_call_slots: 1,
            ..PreparedBacktraceUnwindRows::default()
        };
        if backtrace_usage(statements).count == 0 {
            return prepared;
        }

        let Some(analyzer) = self.process_analyzer else {
            return prepared;
        };
        let Some(compile_ctx) = self.current_compile_time_context.clone() else {
            return prepared;
        };

        let runtime_plan = self.runtime_backtrace_unwind_plan(analyzer);
        if !runtime_plan.rows.is_empty() {
            prepared.rows = runtime_plan.rows;
            prepared.module_row_ranges = runtime_plan.module_row_ranges;
            prepared.tail_call_slots = self.required_backtrace_tail_call_slots(statements);
            return prepared;
        }

        let module_address = ModuleAddress::new(
            PathBuf::from(&compile_ctx.module_path),
            compile_ctx.pc_address,
        );
        let Ok(ctx) = analyzer.resolve_pc(&module_address) else {
            return prepared;
        };
        let Ok(Some(table)) = analyzer.compact_unwind_table_for_context(&ctx) else {
            return prepared;
        };

        prepared.rows = table
            .rows
            .iter()
            .map(crate::backtrace_unwind_row_from_compact)
            .collect();
        prepared.rows.sort_by_key(|row| (row.pc_start, row.pc_end));
        prepared.tail_call_slots = self.required_backtrace_tail_call_slots(statements);
        prepared
    }

    fn required_backtrace_tail_call_slots(&self, statements: &[Statement]) -> u8 {
        if !self.backtrace_tail_calls_supported() {
            return 1;
        }
        let depth = self
            .compile_options
            .backtrace_depth
            .clamp(1, crate::MAX_BACKTRACE_DEPTH);
        if depth <= BPF_INLINE_BACKTRACE_FRAME_LIMIT {
            return 1;
        }
        backtrace_usage(statements).count.clamp(1, u8::MAX as usize) as u8
    }

    fn runtime_backtrace_unwind_plan(
        &mut self,
        analyzer: &ghostscope_dwarf::DwarfAnalyzer,
    ) -> RuntimeBacktraceUnwindPlan {
        struct ModuleRows {
            cookie: u64,
            module_path: PathBuf,
            compact_rows: usize,
            bpf_rows: Vec<ghostscope_protocol::BacktraceUnwindRow>,
            unsupported_rows: usize,
            elapsed_ms: u128,
        }

        let started_at = Instant::now();
        let mut modules = Vec::<ModuleRows>::new();
        for module in analyzer.loaded_module_runtime_info() {
            let Some(module_id) = analyzer.module_id_for_path(&module.module_path) else {
                continue;
            };
            let module_started_at = Instant::now();
            let Ok(Some(table)) = analyzer.compact_unwind_table_for_module(module_id) else {
                continue;
            };
            let mut bpf_rows = table
                .rows
                .iter()
                .map(crate::backtrace_unwind_row_from_compact)
                .collect::<Vec<_>>();
            let unsupported_rows = bpf_rows
                .iter()
                .filter(|row| row.ra_kind == crate::BACKTRACE_UNWIND_ROW_UNSUPPORTED_CFI)
                .count();
            bpf_rows.sort_by_key(|row| (row.pc_start, row.pc_end));
            if bpf_rows.is_empty() {
                continue;
            }
            let module_path = module.module_path.to_string_lossy();
            let cookie = self.cookie_for_module_or_fallback(&module_path);
            if modules.iter().any(|module| module.cookie == cookie) {
                continue;
            }
            modules.push(ModuleRows {
                cookie,
                module_path: module.module_path.clone(),
                compact_rows: table.rows.len(),
                bpf_rows,
                unsupported_rows,
                elapsed_ms: module_started_at.elapsed().as_millis(),
            });
        }
        modules.sort_by_key(|module| module.cookie);

        let mut plan = RuntimeBacktraceUnwindPlan::default();
        for module in modules.iter() {
            let row_start = plan.rows.len();
            plan.rows.extend(module.bpf_rows.iter().copied());
            let row_end = plan.rows.len();
            plan.module_row_ranges.push(BacktraceModuleRowRangeEntry {
                cookie: module.cookie,
                range: ghostscope_protocol::BacktraceModuleRowRange {
                    row_start: row_start as u32,
                    row_end: row_end as u32,
                },
            });
            tracing::info!(
                module = %module.module_path.display(),
                compact_rows = module.compact_rows,
                map_rows = module.bpf_rows.len(),
                unsupported_rows = module.unsupported_rows,
                row_start,
                row_end,
                elapsed_ms = module.elapsed_ms,
                "Prepared module-normalized bt unwind rows for module"
            );
        }
        tracing::info!(
            modules = plan.module_row_ranges.len(),
            rows = plan.rows.len(),
            elapsed_ms = started_at.elapsed().as_millis(),
            "Prepared module-normalized runtime DWARF bt unwind rows"
        );
        plan
    }

    pub(super) fn plan_backtrace_instruction(
        &mut self,
        stmt: &BacktraceStatement,
    ) -> BacktraceInstructionPlan {
        let requested_depth = self
            .compile_options
            .backtrace_depth
            .clamp(1, crate::MAX_BACKTRACE_DEPTH);
        let tail_call_required = self.backtrace_tail_call_required(requested_depth);
        let depth = if tail_call_required && !self.backtrace_tail_calls_supported() {
            if !self.warned_sleepable_tail_call_fallback {
                tracing::warn!(
                    requested_depth,
                    inline_depth = BPF_INLINE_BACKTRACE_FRAME_LIMIT,
                    "Sleepable uprobe tail calls are unavailable; limiting bt depth to the inline limit"
                );
                self.warned_sleepable_tail_call_fallback = true;
            }
            BPF_INLINE_BACKTRACE_FRAME_LIMIT
        } else {
            requested_depth
        };
        let flags = backtrace_flags(stmt);
        let payload_size =
            BACKTRACE_DATA_SIZE + depth as usize * std::mem::size_of::<BacktraceFrameData>();
        let instruction_size = INSTRUCTION_HEADER_SIZE + payload_size;
        let mode = if self.backtrace_tail_call_required(depth) {
            BacktraceEmitMode::TailCall
        } else {
            BacktraceEmitMode::Inline
        };

        BacktraceInstructionPlan {
            depth,
            flags,
            mode,
            payload_size,
            instruction_size,
        }
    }

    pub(crate) fn should_generate_backtrace_tail_call_maps(
        &self,
        statements: &[Statement],
    ) -> bool {
        backtrace_usage(statements).count > 0
            && self.backtrace_tail_calls_supported()
            && self.backtrace_tail_call_required(
                self.compile_options
                    .backtrace_depth
                    .clamp(1, crate::MAX_BACKTRACE_DEPTH),
            )
    }

    // The verifier checks every unrolled copy of the CFI and module searches.
    // With one backtrace we can spend the entire tail-call budget on it. Multiple
    // statements share the budget, so retain their original prefix and step size.
    pub(super) fn tail_call_layout(&self, depth: u8) -> (u8, u8) {
        if self.compile_options.compact_backtrace && self.backtrace_tail_call_slots == 1 {
            // Only the probe frame and its statically recovered caller need
            // to be in the entry program. All remaining frames use runtime CFI.
            let remaining = depth.saturating_sub(2);
            return (
                2,
                remaining
                    .div_ceil(BPF_BACKTRACE_MAX_STEP_INVOCATIONS)
                    .max(1),
            );
        }
        // ARM64 also tracks the link register, which increases verifier states.
        let prefix = if TargetArch::current() == TargetArch::Aarch64 {
            2
        } else {
            BPF_INLINE_BACKTRACE_FRAME_LIMIT
        };
        (prefix, BPF_BACKTRACE_FRAMES_PER_TAIL_CALL)
    }

    fn backtrace_tail_call_required(&self, depth: u8) -> bool {
        depth > BPF_INLINE_BACKTRACE_FRAME_LIMIT
            && !self.backtrace_unwind_rows.is_empty()
            && self.current_compile_time_context.is_some()
    }

    fn backtrace_tail_calls_supported(&self) -> bool {
        !self.compile_options.runtime_capabilities.sleepable_uprobe
            || self
                .compile_options
                .runtime_capabilities
                .sleepable_tail_calls
    }
}

#[derive(Default)]
struct BacktraceUsage {
    count: usize,
    needs_symbols: bool,
}

fn backtrace_usage(statements: &[Statement]) -> BacktraceUsage {
    fn visit(statements: &[Statement], usage: &mut BacktraceUsage) {
        for statement in statements {
            match statement {
                Statement::Backtrace(bt) => {
                    usage.count += 1;
                    usage.needs_symbols |= !bt.raw;
                }
                Statement::TracePoint { body, .. } | Statement::Block(body) => visit(body, usage),
                Statement::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    visit(then_body, usage);
                    if let Some(otherwise) = else_body.as_deref() {
                        visit(std::slice::from_ref(otherwise), usage);
                    }
                }
                _ => {}
            }
        }
    }

    let mut usage = BacktraceUsage::default();
    visit(statements, &mut usage);
    usage
}

fn backtrace_flags(stmt: &BacktraceStatement) -> u8 {
    let mut flags = 0u8;
    if stmt.raw {
        flags |= BACKTRACE_FLAG_RAW;
    }
    if stmt.full {
        flags |= BACKTRACE_FLAG_FULL;
    }
    if stmt.inline {
        flags |= BACKTRACE_FLAG_INLINE;
    }
    flags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ebpf::context::CompileTimeContext;

    #[test]
    fn backtrace_usage_walks_nested_control_flow() {
        let bt = Statement::Backtrace(BacktraceStatement {
            raw: true,
            ..Default::default()
        });
        let mut program = vec![
            Statement::Block(vec![bt.clone()]),
            Statement::If {
                condition: crate::script::Expr::Bool(true),
                then_body: vec![bt.clone()],
                else_body: Some(Box::new(Statement::Block(vec![bt]))),
            },
        ];

        let usage = backtrace_usage(&program);
        assert_eq!(usage.count, 3);
        assert!(!usage.needs_symbols);

        program.push(Statement::If {
            condition: crate::script::Expr::Bool(false),
            then_body: vec![],
            else_body: Some(Box::new(
                Statement::Backtrace(BacktraceStatement::default()),
            )),
        });
        assert!(backtrace_usage(&program).needs_symbols);
    }

    #[test]
    fn compact_steps_cover_the_requested_depth_within_the_tail_call_budget() {
        let context = inkwell::context::Context::create();
        let options = crate::CompileOptions {
            compact_backtrace: true,
            ..Default::default()
        };
        let mut ctx = EbpfContext::new(&context, "compact_bt", Some(0), &options).unwrap();
        assert_eq!(ctx.tail_call_layout(8), (2, 1));
        for depth in BPF_INLINE_BACKTRACE_FRAME_LIMIT + 1..=crate::MAX_BACKTRACE_DEPTH {
            let (prefix, step) = ctx.tail_call_layout(depth);
            assert!((depth - prefix).div_ceil(step) <= BPF_BACKTRACE_MAX_STEP_INVOCATIONS);
            assert!(step <= BPF_BACKTRACE_FRAMES_PER_TAIL_CALL);
        }
        ctx.backtrace_tail_call_slots = 2;
        assert_eq!(
            ctx.tail_call_layout(8).1,
            BPF_BACKTRACE_FRAMES_PER_TAIL_CALL
        );
    }

    #[test]
    fn backtrace_flags_follow_statement_options() {
        let flags = backtrace_flags(&BacktraceStatement {
            raw: false,
            full: true,
            inline: false,
        });

        assert_eq!(flags & BACKTRACE_FLAG_RAW, 0);
        assert_eq!(flags & BACKTRACE_FLAG_FULL, BACKTRACE_FLAG_FULL);
        assert_eq!(flags & BACKTRACE_FLAG_INLINE, 0);
    }

    #[test]
    fn instruction_plan_chooses_tail_call_only_when_runtime_rows_are_available() {
        let context = inkwell::context::Context::create();
        let mut ctx = EbpfContext::new(&context, "test", None, &crate::CompileOptions::default())
            .expect("context");
        let stmt = BacktraceStatement::default();

        assert_eq!(
            ctx.plan_backtrace_instruction(&stmt).mode,
            BacktraceEmitMode::Inline
        );

        ctx.backtrace_unwind_rows
            .push(ghostscope_protocol::BacktraceUnwindRow::default());
        ctx.current_compile_time_context = Some(CompileTimeContext {
            pc_address: 0x1234,
            module_path: "/bin/test".to_string(),
        });

        let plan = ctx.plan_backtrace_instruction(&stmt);
        assert_eq!(plan.mode, BacktraceEmitMode::TailCall);
        assert_eq!(
            plan.instruction_size,
            INSTRUCTION_HEADER_SIZE + plan.payload_size
        );
    }

    #[test]
    fn sleepable_backtrace_without_tail_calls_uses_the_inline_limit() {
        let context = inkwell::context::Context::create();
        let mut options = crate::CompileOptions::default();
        options.runtime_capabilities.sleepable_uprobe = true;
        options.runtime_capabilities.sleepable_tail_calls = false;
        let mut ctx = EbpfContext::new(&context, "test", None, &options).expect("context");
        let stmt = BacktraceStatement::default();

        ctx.backtrace_unwind_rows
            .push(ghostscope_protocol::BacktraceUnwindRow::default());
        ctx.current_compile_time_context = Some(CompileTimeContext {
            pc_address: 0x1234,
            module_path: "/bin/test".to_string(),
        });

        let plan = ctx.plan_backtrace_instruction(&stmt);
        assert_eq!(plan.mode, BacktraceEmitMode::Inline);
        assert_eq!(plan.depth, BPF_INLINE_BACKTRACE_FRAME_LIMIT);
        assert!(
            !ctx.should_generate_backtrace_tail_call_maps(&[Statement::Backtrace(stmt.clone())])
        );
    }

    #[test]
    fn sleepable_backtrace_with_tail_calls_keeps_the_tail_call_path() {
        let context = inkwell::context::Context::create();
        let mut options = crate::CompileOptions::default();
        options.runtime_capabilities.sleepable_uprobe = true;
        options.runtime_capabilities.sleepable_tail_calls = true;
        let mut ctx = EbpfContext::new(&context, "test", None, &options).expect("context");
        let stmt = BacktraceStatement::default();

        ctx.backtrace_unwind_rows
            .push(ghostscope_protocol::BacktraceUnwindRow::default());
        ctx.current_compile_time_context = Some(CompileTimeContext {
            pc_address: 0x1234,
            module_path: "/bin/test".to_string(),
        });

        assert_eq!(
            ctx.plan_backtrace_instruction(&stmt).mode,
            BacktraceEmitMode::TailCall
        );
        assert!(ctx.should_generate_backtrace_tail_call_maps(&[Statement::Backtrace(stmt)]));
    }
}
