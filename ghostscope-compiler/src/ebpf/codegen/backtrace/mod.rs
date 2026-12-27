use super::*;
use crate::ebpf::helper_functions::ReadFailureScope;
use crate::script::BacktraceStatement;
use aya_ebpf_bindings::bindings::bpf_func_id::{BPF_FUNC_map_lookup_elem, BPF_FUNC_tail_call};
use ghostscope_dwarf::{CompactUnwindRow, MemoryAccessSize, ModuleAddress};
use inkwell::basic_block::BasicBlock;
use inkwell::values::BasicMetadataValueEnum;
use std::path::PathBuf;

use plan::{BacktraceEmitMode, BacktraceInstructionPlan, BPF_INLINE_BACKTRACE_FRAME_LIMIT};

use ghostscope_platform::{ProbeRegister, TargetArch};
const NATIVE_REGISTERS: ghostscope_platform::architecture::DwarfRegisterRoles =
    match TargetArch::current().dwarf_register_roles() {
        Some(roles) => roles,
        None => panic!("unsupported backtrace architecture"),
    };
const DWARF_FP: u16 = NATIVE_REGISTERS.frame_pointer;
const DWARF_SP: u16 = NATIVE_REGISTERS.stack_pointer;
const DWARF_RA: u16 = NATIVE_REGISTERS.return_address;
const BPF_BACKTRACE_FRAMES_PER_TAIL_CALL: u8 = 4;
const BPF_BACKTRACE_MAX_STEP_INVOCATIONS: u8 = 32;
const BPF_BACKTRACE_STEP_PROG_INDEX: u32 = 0;

struct RuntimeBtUnwindRow<'ctx> {
    found: IntValue<'ctx>,
    unsupported: IntValue<'ctx>,
    cfa_register: IntValue<'ctx>,
    cfa_offset: IntValue<'ctx>,
    ra_kind: IntValue<'ctx>,
    ra_register: IntValue<'ctx>,
    ra_offset: IntValue<'ctx>,
    rbp_kind: IntValue<'ctx>,
    rbp_register: IntValue<'ctx>,
    rbp_offset: IntValue<'ctx>,
}

struct BtFrameModule<'ctx> {
    cookie: IntValue<'ctx>,
    bias: IntValue<'ctx>,
    found: IntValue<'ctx>,
}

struct BtRowBounds<'ctx> {
    start: IntValue<'ctx>,
    end: IntValue<'ctx>,
}

struct BtModuleRangeMeta<'ctx> {
    found: IntValue<'ctx>,
    active_slot: IntValue<'ctx>,
    count: IntValue<'ctx>,
}

struct BtModuleRangeValue<'ctx> {
    found: IntValue<'ctx>,
    base: IntValue<'ctx>,
    end: IntValue<'ctx>,
    text: IntValue<'ctx>,
    cookie: IntValue<'ctx>,
}

struct RuntimeBtRowScratch<'ctx> {
    found_ptr: PointerValue<'ctx>,
    cfa_register_ptr: PointerValue<'ctx>,
    cfa_offset_ptr: PointerValue<'ctx>,
    ra_kind_ptr: PointerValue<'ctx>,
    ra_register_ptr: PointerValue<'ctx>,
    ra_offset_ptr: PointerValue<'ctx>,
    rbp_kind_ptr: PointerValue<'ctx>,
    rbp_register_ptr: PointerValue<'ctx>,
    rbp_offset_ptr: PointerValue<'ctx>,
}

struct BtScratch<'ctx> {
    read_failure_scope: ReadFailureScope,
    row: RuntimeBtRowScratch<'ctx>,
    next_rbp_ptr: PointerValue<'ctx>,
    next_rbp_available_ptr: PointerValue<'ctx>,
    next_error_code_ptr: PointerValue<'ctx>,
}

#[derive(Clone, Copy)]
struct BtRegisterState<'ctx> {
    // Only the interrupted frame has a live link register. After unwinding,
    // a caller must recover its own return address from CFI, not reuse this LR.
    link_register: Option<IntValue<'ctx>>,
    ip: IntValue<'ctx>,
    rsp: IntValue<'ctx>,
    rbp: IntValue<'ctx>,
    rbp_available: IntValue<'ctx>,
}

#[derive(Clone, Copy)]
struct BtNextFrame<'ctx> {
    ip: IntValue<'ctx>,
    rsp: IntValue<'ctx>,
    rbp: IntValue<'ctx>,
    rbp_available: IntValue<'ctx>,
    error_code: IntValue<'ctx>,
}

#[derive(Clone, Copy)]
struct BtRecoveredRegister<'ctx> {
    value: IntValue<'ctx>,
    available: IntValue<'ctx>,
}

struct BtFrameValidation<'ctx> {
    valid: IntValue<'ctx>,
    complete: IntValue<'ctx>,
    error_code: IntValue<'ctx>,
}

enum BacktraceUnwindRowForPc {
    Usable(ghostscope_protocol::BacktraceUnwindRow),
    Missing,
    Unsupported,
}

mod frame_recovery;
mod inline;
mod module_ranges;
mod payload;
mod plan;
mod tail_call;
mod unwind_rows;

impl<'ctx, 'dw> EbpfContext<'ctx, 'dw> {
    pub fn generate_backtrace_instruction(&mut self, stmt: &BacktraceStatement) -> Result<()> {
        let plan = self.plan_backtrace_instruction(stmt);
        if matches!(plan.mode, BacktraceEmitMode::TailCall) {
            return self.generate_tail_call_backtrace_instruction(&plan);
        }

        self.generate_inline_backtrace_instruction(&plan)
    }
}

pub(super) fn backtrace_row_binary_search_steps(row_count: usize) -> usize {
    if row_count <= 1 {
        1
    } else {
        (usize::BITS - (row_count - 1).leading_zeros()) as usize + 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ebpf::context::BacktraceModuleRowRangeEntry;
    use crate::CompileOptions;
    use inkwell::AddressSpace;

    #[test]
    fn binary_search_steps_cover_power_of_two_row_counts() {
        assert_eq!(backtrace_row_binary_search_steps(0), 1);
        assert_eq!(backtrace_row_binary_search_steps(1), 1);
        assert_eq!(backtrace_row_binary_search_steps(2), 2);
        assert_eq!(backtrace_row_binary_search_steps(4), 3);
        assert_eq!(backtrace_row_binary_search_steps(8), 4);
    }

    #[test]
    fn binary_search_steps_cover_non_power_of_two_row_counts() {
        assert_eq!(backtrace_row_binary_search_steps(3), 3);
        assert_eq!(backtrace_row_binary_search_steps(5), 4);
        assert_eq!(backtrace_row_binary_search_steps(9), 5);
    }

    #[test]
    fn runtime_return_address_reads_are_guarded_without_branching_on_availability() {
        let context = inkwell::context::Context::create();
        let opts = CompileOptions::default();
        let mut ctx =
            EbpfContext::new(&context, "bt_ra_recovery_test", Some(0), &opts).expect("ctx");
        let i8_type = context.i8_type();
        let i16_type = context.i16_type();
        let i64_type = context.i64_type();
        let fn_type = i64_type.fn_type(
            &[i8_type.into(), i64_type.into(), context.bool_type().into()],
            false,
        );
        let function = ctx.module.add_function("bt_ra_recovery", fn_type, None);
        let entry = context.append_basic_block(function, "entry");
        ctx.builder.position_at_end(entry);

        let row = RuntimeBtUnwindRow {
            found: context.bool_type().const_all_ones(),
            unsupported: context.bool_type().const_zero(),
            cfa_register: i16_type.const_int(DWARF_FP as u64, false),
            cfa_offset: i64_type.const_int(8, false),
            ra_kind: function
                .get_nth_param(0)
                .expect("RA kind parameter")
                .into_int_value(),
            ra_register: i16_type.const_int(DWARF_FP as u64, false),
            ra_offset: i64_type.const_int(u64::MAX, false),
            rbp_kind: i8_type.const_int(crate::BACKTRACE_RECOVERY_UNDEFINED as u64, false),
            rbp_register: i16_type.const_int(DWARF_FP as u64, false),
            rbp_offset: i64_type.const_zero(),
        };
        let state = BtRegisterState {
            link_register: None,
            ip: i64_type.const_int(0x2000, false),
            rsp: i64_type.const_int(0x3000, false),
            rbp: function
                .get_nth_param(1)
                .expect("RBP parameter")
                .into_int_value(),
            rbp_available: function
                .get_nth_param(2)
                .expect("RBP availability parameter")
                .into_int_value(),
        };
        let scratch = ctx
            .allocate_backtrace_scratch(ReadFailureScope::Event)
            .expect("backtrace scratch");
        let next = ctx
            .recover_next_frame_from_runtime_row(&row, state, &scratch)
            .expect("recover next frame");
        let error_code = ctx
            .builder
            .build_int_z_extend(next.error_code, i64_type, "bt_test_error_code")
            .expect("extend error code");
        ctx.builder
            .build_return(Some(&error_code))
            .expect("return test result");
        ctx.module.verify().expect("verify generated LLVM IR");

        let ir = ctx.module.print_to_string().to_string();
        let memory_start = ir
            .find("bt_ra_from_memory:")
            .expect("return-address memory block");
        let non_memory_start = ir
            .find("bt_ra_non_memory:")
            .expect("return-address non-memory block");
        let join_start = ir.find("bt_ra_join:").expect("return-address join block");
        let memory_block = &ir[memory_start..non_memory_start];
        let non_memory_block = &ir[non_memory_start..join_start];

        assert!(
            !ir.contains("br i1 %bt_required_registers_available"),
            "register availability must remain branchless to avoid multiplying verifier paths across backtrace statements\nIR:\n{ir}"
        );

        assert!(
            ir.contains("br i1 %bt_ra_at_kind, label %bt_ra_from_memory, label %bt_ra_non_memory"),
            "return-address recovery should branch on the memory rule before probing\nIR:\n{ir}"
        );
        assert!(
            memory_block.contains("bt_ra_read") && memory_block.contains("_gs_any_fail"),
            "the return-address probe and failure update should stay in the memory block\nIR:\n{ir}"
        );
        assert!(
            !non_memory_block.contains("bt_ra_read")
                && !non_memory_block.contains("_gs_any_fail"),
            "non-memory return-address recovery must not probe or update read failure state\nIR:\n{ir}"
        );
        assert!(
            ir.contains("bt_ra_register_available")
                && ir.contains("bt_required_registers_available")
                && ir.contains("bt_required_register_unavailable_code"),
            "return-address register availability should select the frame recovery error\nIR:\n{ir}"
        );
    }

    #[test]
    fn tail_step_propagates_stack_read_failures_to_end_instruction() {
        let context = inkwell::context::Context::create();
        let mut ctx = EbpfContext::new(
            &context,
            "bt_step_test",
            Some(0),
            &CompileOptions::default(),
        )
        .expect("ctx");
        for name in [
            "bt_state",
            "bt_prog_array",
            "bt_unwind_rows",
            "event_accum_buffer",
            "event_loss_counters",
            "ringbuf",
        ] {
            let ty = context.i64_type();
            ctx.module
                .add_global(ty, None, name)
                .set_initializer(&ty.const_zero());
        }
        let depth = 8;
        ctx.generate_backtrace_tail_call_step_program(
            &crate::ebpf::context::PendingBacktraceTailCall {
                step_program_name: "step".into(),
                depth,
                instruction_size: INSTRUCTION_HEADER_SIZE
                    + BACKTRACE_DATA_SIZE
                    + usize::from(depth) * BACKTRACE_FRAME_DATA_SIZE,
            },
        )
        .expect("generate backtrace step");
        ctx.module.verify().expect("verify step IR");

        let ir = ctx.module.print_to_string().to_string();
        assert!(ir.contains("bt_ra_error_code") && ir.contains("bt_rbp_error_code"));
        assert!(ir.contains("bt_step_stop_error"));
        assert!(ir.contains("bt_step_read_failed") && ir.contains("bt_status_in_bounds"));
        assert!(ir.contains("bt_step_failure_status") && ir.contains("bt_end_status_ptr"));
    }

    #[test]
    fn runtime_backtrace_frame_module_resolution_generates_range_lookups() {
        let context = inkwell::context::Context::create();
        let opts = CompileOptions::default();
        let mut ctx =
            EbpfContext::new(&context, "bt_frame_module_test", Some(0), &opts).expect("ctx");
        let i64_type = context.i64_type();
        for map_name in ["proc_module_range_meta", "proc_module_ranges"] {
            let map_global =
                ctx.module
                    .add_global(i64_type, Some(AddressSpace::default()), map_name);
            map_global.set_initializer(&i64_type.const_zero());
        }

        let fn_type = context.i32_type().fn_type(&[], false);
        let function = ctx.module.add_function("bt_frame_module", fn_type, None);
        let entry = context.append_basic_block(function, "entry");
        ctx.builder.position_at_end(entry);
        let key_type = context.i32_type().array_type(4);
        ctx.pm_key_alloca = Some(
            ctx.builder
                .build_alloca(key_type, "pm_key")
                .expect("pm_key alloca"),
        );
        ctx.backtrace_module_row_ranges = vec![
            BacktraceModuleRowRangeEntry {
                cookie: 0x1111,
                range: ghostscope_protocol::BacktraceModuleRowRange {
                    row_start: 0,
                    row_end: 1,
                },
            },
            BacktraceModuleRowRangeEntry {
                cookie: 0x2222,
                range: ghostscope_protocol::BacktraceModuleRowRange {
                    row_start: 1,
                    row_end: 2,
                },
            },
        ];

        let frame_module = ctx
            .resolve_backtrace_frame_module(
                i64_type.const_int(0x7f00_1234, false),
                i64_type.const_int(0x1111, false),
                i64_type.const_zero(),
                context.bool_type().const_zero(),
                "test_bt_frame_module",
            )
            .expect("resolve frame module");
        ctx.store_u64_value(
            ctx.pm_key_alloca.expect("pm key"),
            0,
            frame_module.cookie,
            "selected_cookie",
        )
        .expect("store selected cookie");

        let ir = ctx.module.print_to_string().to_string();
        assert!(
            ir.contains("proc_module_range_meta")
                && ir.contains("proc_module_ranges")
                && ir.contains("test_bt_frame_module_0_range_base")
                && ir.contains("test_bt_frame_module_0_range_end"),
            "resolver should use the per-PID module range index\nIR:\n{ir}"
        );
        assert!(
            ir.contains("test_bt_frame_module_0_range_cookie")
                && !ir.contains("proc_module_offsets"),
            "resolver should select a module cookie without scanning offsets\nIR:\n{ir}"
        );
    }

    #[test]
    fn runtime_backtrace_row_bounds_cover_all_prepared_modules() {
        let context = inkwell::context::Context::create();
        let opts = CompileOptions::default();
        let mut ctx =
            EbpfContext::new(&context, "bt_row_bounds_test", Some(0), &opts).expect("ctx");

        let fn_type = context
            .i32_type()
            .fn_type(&[context.i64_type().into()], false);
        let function = ctx.module.add_function("bt_row_bounds", fn_type, None);
        let entry = context.append_basic_block(function, "entry");
        ctx.builder.position_at_end(entry);
        let map_global = ctx.module.add_global(
            context.i64_type(),
            Some(AddressSpace::default()),
            "bt_module_row_ranges",
        );
        map_global.set_initializer(&context.i64_type().const_zero());
        let key_type = context.i32_type().array_type(4);
        ctx.pm_key_alloca = Some(
            ctx.builder
                .build_alloca(key_type, "pm_key")
                .expect("pm_key alloca"),
        );

        ctx.backtrace_module_row_ranges = (0..=32)
            .map(|idx| BacktraceModuleRowRangeEntry {
                cookie: 0x1000 + idx as u64,
                range: ghostscope_protocol::BacktraceModuleRowRange {
                    row_start: (idx * 2) as u32,
                    row_end: (idx * 2 + 2) as u32,
                },
            })
            .collect();

        let bounds = ctx
            .backtrace_unwind_row_bounds_for_module(
                function
                    .get_first_param()
                    .expect("module cookie param")
                    .into_int_value(),
                "test_bt_row_bounds",
            )
            .expect("row bounds");
        ctx.builder
            .build_return(Some(&bounds.end))
            .expect("return bounds end");

        let ir = ctx.module.print_to_string().to_string();
        assert!(
            ir.contains("bt_module_row_ranges")
                && ir.contains("test_bt_row_bounds_row_range_lookup"),
            "row bounds lookup should use the module range map\nIR:\n{ir}"
        );
        assert!(
            !ir.contains("module_matches"),
            "row bounds lookup should not use static candidate comparisons\nIR:\n{ir}"
        );
        assert!(
            !ir.contains("row_range_cookie_lo") && !ir.contains("row_range_cookie_hi"),
            "row bounds lookup should store the native u64 module cookie\nIR:\n{ir}"
        );
    }
}
