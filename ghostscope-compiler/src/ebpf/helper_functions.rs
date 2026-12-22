//! eBPF helper function management
//!
//! This module handles eBPF helper function calls, register mapping, and pt_regs
//! access for different target architectures.

use super::context::{CodeGenError, EbpfContext, Result, RuntimeAddress};
use aya_ebpf_bindings::bindings::bpf_func_id::{
    BPF_FUNC_copy_from_user_task, BPF_FUNC_get_current_pid_tgid, BPF_FUNC_get_current_task,
    BPF_FUNC_get_current_task_btf, BPF_FUNC_ktime_get_ns, BPF_FUNC_map_lookup_elem,
    BPF_FUNC_perf_event_output, BPF_FUNC_probe_read_kernel, BPF_FUNC_probe_read_user,
    BPF_FUNC_probe_read_user_str, BPF_FUNC_ringbuf_output,
};
use ghostscope_dwarf::MemoryAccessSize;
use ghostscope_platform::register_mapping;
use ghostscope_protocol::trace_event::VariableStatus;
use inkwell::types::{BasicType, BasicTypeEnum};
use inkwell::values::{BasicMetadataValueEnum, BasicValueEnum, IntValue, PointerValue};
use inkwell::AddressSpace;

/// Whether a failed read also contributes to the event's execution status.
#[derive(Clone, Copy)]
pub(crate) enum ReadFailureScope {
    Event,
    Local,
}

struct ProbeReadResult<'ctx> {
    loaded_i64: IntValue<'ctx>,
    helper_result: IntValue<'ctx>,
    combined_fail: IntValue<'ctx>,
    not_found: IntValue<'ctx>,
}

pub(crate) struct MemoryReadDiagnostics<'ctx> {
    pub(crate) value: BasicValueEnum<'ctx>,
    pub(crate) helper_result: IntValue<'ctx>,
    pub(crate) combined_fail: IntValue<'ctx>,
    pub(crate) not_found: IntValue<'ctx>,
}

/// Optional output slot for the first helper failure while evaluating a value.
#[derive(Clone, Copy)]
pub(crate) struct MemoryReadErrorCapture<'ctx> {
    pub(crate) status_ptr: PointerValue<'ctx>,
    pub(crate) payload_ptr: PointerValue<'ctx>,
    pub(crate) reserved_len: usize,
}

pub(crate) struct ProcModuleOffsetsLookup<'ctx> {
    pub(crate) found: IntValue<'ctx>,
    pub(crate) text: IntValue<'ctx>,
    pub(crate) rodata: IntValue<'ctx>,
    pub(crate) data: IntValue<'ctx>,
    pub(crate) bss: IntValue<'ctx>,
}

impl<'ctx, 'dw> EbpfContext<'ctx, 'dw> {
    pub(crate) fn with_memory_read_error_capture<T>(
        &mut self,
        capture: MemoryReadErrorCapture<'ctx>,
        read: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        let previous = self.memory_read_error_capture.replace(capture);
        let result = read(self);
        self.memory_read_error_capture = previous;
        result
    }

    fn get_or_create_tls_scratch_buffer(&mut self) -> Result<PointerValue<'ctx>> {
        if let Some(alloca) = self.tls_scratch_alloca {
            return Ok(alloca);
        }

        let current_block = self.builder.get_insert_block().ok_or_else(|| {
            CodeGenError::LLVMError("no current block for TLS scratch allocation".to_string())
        })?;
        let current_fn = current_block.get_parent().ok_or_else(|| {
            CodeGenError::LLVMError("no current function for TLS scratch allocation".to_string())
        })?;
        let entry_block = current_fn.get_first_basic_block().ok_or_else(|| {
            CodeGenError::LLVMError("no entry block for TLS scratch allocation".to_string())
        })?;

        if let Some(first_instruction) = entry_block.get_first_instruction() {
            self.builder.position_before(&first_instruction);
        } else {
            self.builder.position_at_end(entry_block);
        }
        let scratch = self
            .builder
            .build_alloca(self.context.i64_type(), "tls_scratch")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        self.builder.position_at_end(current_block);

        self.tls_scratch_alloca = Some(scratch);
        Ok(scratch)
    }

    fn get_probe_read_scratch_buffer(
        &mut self,
        result_size: usize,
        name_prefix: &str,
    ) -> Result<PointerValue<'ctx>> {
        if result_size <= 4 {
            if let Some(key_alloca) = self.pm_key_alloca {
                // Safe aliasing: the map key stack slot is only reused after the
                // preceding map lookup has consumed it, and before any later
                // lookup rewrites it on the current straight-line code path.
                //
                // Keep this reuse limited to <=4-byte reads. `pm_key_alloca` is a
                // `[4 x i32]` stack slot, so it only guarantees i32 alignment; the
                // U64/pointer read paths later issue an `i64` load and therefore
                // need an 8-byte-aligned scratch buffer.
                let i32_type = self.context.i32_type();
                let key_arr_ty = i32_type.array_type(4);
                let zero = i32_type.const_zero();
                // SAFETY: pm_key_alloca is a [4 x i32] entry-block alloca and
                // [0, 0] addresses its first byte-compatible element.
                return unsafe {
                    self.builder
                        .build_gep(
                            key_arr_ty,
                            key_alloca,
                            &[zero, zero],
                            &format!("{name_prefix}_scratch_i8"),
                        )
                        .map_err(|e| CodeGenError::LLVMError(e.to_string()))
                };
            }
        }

        // An i64 slot provides the alignment required by U64/pointer loads.
        // Reuse it within this invocation, never through shared .bss storage.
        self.get_or_create_invocation_scratch("probe_read_scratch", self.context.i64_type())
    }

    pub fn lookup_proc_pid_alias(
        &mut self,
        runtime_pid: IntValue<'ctx>,
        name_prefix: &str,
    ) -> Result<IntValue<'ctx>> {
        let Some(map_global) = self.module.get_global("pid_aliases") else {
            return Ok(runtime_pid);
        };

        let i32_type = self.context.i32_type();
        let ptr_type = self.context.ptr_type(AddressSpace::default());
        let map_ptr = map_global.as_pointer_value();
        let map_ptr_cast = self
            .builder
            .build_bit_cast(map_ptr, ptr_type, &format!("{name_prefix}_map_ptr"))
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        let key_alloca = self.pm_key_alloca.ok_or_else(|| {
            CodeGenError::LLVMError("pm_key not allocated in entry block".to_string())
        })?;
        let key_arr_ty = i32_type.array_type(4);
        let zero = i32_type.const_zero();
        // SAFETY: key_alloca is the [4 x i32] pm_key stack slot and [0, 0]
        // addresses the pid key element.
        let key_ptr = unsafe {
            self.builder
                .build_gep(
                    key_arr_ty,
                    key_alloca,
                    &[zero, zero],
                    &format!("{name_prefix}_alias_key_ptr"),
                )
                .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
        };
        self.builder
            .build_store(key_ptr, runtime_pid)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let key_arg = self
            .builder
            .build_bit_cast(key_ptr, ptr_type, &format!("{name_prefix}_alias_key_arg"))
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        let lookup_id = self
            .context
            .i64_type()
            .const_int(BPF_FUNC_map_lookup_elem as u64, false);
        let lookup_fn_type = ptr_type.fn_type(&[ptr_type.into(), ptr_type.into()], false);
        let lookup_fn_ptr = self
            .builder
            .build_int_to_ptr(lookup_id, ptr_type, &format!("{name_prefix}_lookup_fn"))
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let lookup_args: Vec<BasicMetadataValueEnum> = vec![map_ptr_cast.into(), key_arg.into()];
        let value_ptr_any = self
            .builder
            .build_indirect_call(
                lookup_fn_type,
                lookup_fn_ptr,
                &lookup_args,
                &format!("{name_prefix}_alias_lookup"),
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .try_as_basic_value()
            .basic()
            .ok_or_else(|| {
                CodeGenError::LLVMError("pid_aliases lookup returned void".to_string())
            })?;

        let value_ptr = match value_ptr_any {
            BasicValueEnum::PointerValue(p) => p,
            _ => {
                return Err(CodeGenError::LLVMError(
                    "pid_aliases lookup did not return pointer".to_string(),
                ));
            }
        };

        let helper_fn = self.current_function("lookup proc pid alias")?;
        let alias_hit_block = self
            .context
            .append_basic_block(helper_fn, &format!("{name_prefix}_alias_hit"));
        let alias_miss_block = self
            .context
            .append_basic_block(helper_fn, &format!("{name_prefix}_alias_miss"));
        let alias_cont_block = self
            .context
            .append_basic_block(helper_fn, &format!("{name_prefix}_alias_cont"));

        let i64_type = self.context.i64_type();
        let value_ptr_int = self
            .builder
            .build_ptr_to_int(
                value_ptr,
                i64_type,
                &format!("{name_prefix}_alias_value_ptr_int"),
            )
            .map_err(|e| CodeGenError::Builder(e.to_string()))?;
        let is_hit = self
            .builder
            .build_int_compare(
                inkwell::IntPredicate::NE,
                value_ptr_int,
                i64_type.const_zero(),
                &format!("{name_prefix}_alias_found"),
            )
            .map_err(|e| CodeGenError::Builder(e.to_string()))?;
        self.builder
            .build_conditional_branch(is_hit, alias_hit_block, alias_miss_block)
            .map_err(|e| CodeGenError::Builder(e.to_string()))?;

        self.builder.position_at_end(alias_hit_block);
        let alias_value = self
            .builder
            .build_load(i32_type, value_ptr, &format!("{name_prefix}_alias_value"))
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .into_int_value();
        self.builder
            .build_unconditional_branch(alias_cont_block)
            .map_err(|e| CodeGenError::Builder(e.to_string()))?;
        let alias_hit_end = self.current_insert_block("finish pid alias hit block")?;

        self.builder.position_at_end(alias_miss_block);
        self.builder
            .build_unconditional_branch(alias_cont_block)
            .map_err(|e| CodeGenError::Builder(e.to_string()))?;
        let alias_miss_end = self.current_insert_block("finish pid alias miss block")?;

        self.builder.position_at_end(alias_cont_block);
        let alias_phi = self
            .builder
            .build_phi(i32_type, &format!("{name_prefix}_alias_pid"))
            .map_err(|e| CodeGenError::Builder(e.to_string()))?;
        alias_phi.add_incoming(&[
            (&alias_value, alias_hit_end),
            (&runtime_pid, alias_miss_end),
        ]);

        Ok(alias_phi.as_basic_value().into_int_value())
    }

    pub(crate) fn proc_module_pid_key(&mut self, name_prefix: &str) -> Result<IntValue<'ctx>> {
        const BPF_FUNC_GET_NS_CURRENT_PID_TGID: u64 = 120;
        const BPF_PIDNS_INFO_SIZE: u64 = 8; // struct { u32 pid; u32 tgid; }

        let i32_type = self.context.i32_type();
        let i64_type = self.context.i64_type();
        let ptr_type = self.context.ptr_type(AddressSpace::default());
        let key_arr_ty = i32_type.array_type(4);
        let key_alloca = self.pm_key_alloca.ok_or_else(|| {
            CodeGenError::LLVMError("pm_key not allocated in entry block".to_string())
        })?;

        let helper_id = i64_type.const_int(BPF_FUNC_get_current_pid_tgid as u64, false);
        let helper_fn_type = i64_type.fn_type(&[], false);
        let helper_fn_ptr = self
            .builder
            .build_int_to_ptr(helper_id, ptr_type, &format!("{name_prefix}_get_pid_fn"))
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let pid_tgid = self
            .builder
            .build_indirect_call(
                helper_fn_type,
                helper_fn_ptr,
                &[],
                &format!("{name_prefix}_pid_tgid"),
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .try_as_basic_value()
            .basic()
            .ok_or_else(|| {
                CodeGenError::LLVMError("get_current_pid_tgid returned void".to_string())
            })?;
        let host_tgid = if let BasicValueEnum::IntValue(v) = pid_tgid {
            let shifted = self
                .builder
                .build_right_shift(
                    v,
                    i64_type.const_int(32, false),
                    false,
                    &format!("{name_prefix}_pid_shift"),
                )
                .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
            self.builder
                .build_int_truncate(shifted, i32_type, &format!("{name_prefix}_pid32"))
                .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
        } else {
            return Err(CodeGenError::LLVMError(
                "pid_tgid is not IntValue".to_string(),
            ));
        };

        let ns_spec = self.pid_namespace_values(true)?;

        let runtime_pid = if let Some((pid_ns_dev, pid_ns_inode)) = ns_spec {
            self.builder
                .build_store(key_alloca, key_arr_ty.const_zero())
                .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
            let pidns_info_ptr = self
                .builder
                .build_bit_cast(
                    key_alloca,
                    ptr_type,
                    &format!("{name_prefix}_pidns_info_ptr"),
                )
                .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
            let helper_args = [
                pid_ns_dev.into(),
                pid_ns_inode.into(),
                pidns_info_ptr,
                i64_type.const_int(BPF_PIDNS_INFO_SIZE, false).into(),
            ];
            let helper_ret = self.create_bpf_helper_call(
                BPF_FUNC_GET_NS_CURRENT_PID_TGID,
                &helper_args,
                i64_type.into(),
                &format!("{name_prefix}_ns_pid_tgid_ret"),
            )?;
            let helper_ret = match helper_ret {
                BasicValueEnum::IntValue(v) => v,
                _ => {
                    return Err(CodeGenError::LLVMError(
                        "bpf_get_ns_current_pid_tgid did not return integer".to_string(),
                    ));
                }
            };
            let helper_ok = self
                .builder
                .build_int_compare(
                    inkwell::IntPredicate::EQ,
                    helper_ret,
                    i64_type.const_zero(),
                    &format!("{name_prefix}_ns_helper_ok"),
                )
                .map_err(|e| CodeGenError::Builder(e.to_string()))?;
            // SAFETY: key_alloca temporarily holds the two-field pid namespace
            // helper result, so [0, 1] addresses the tgid field.
            let ns_tgid_ptr = unsafe {
                self.builder.build_gep(
                    key_arr_ty,
                    key_alloca,
                    &[i32_type.const_zero(), i32_type.const_int(1, false)],
                    &format!("{name_prefix}_ns_tgid_ptr"),
                )
            }
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
            let ns_tgid = self
                .builder
                .build_load(i32_type, ns_tgid_ptr, &format!("{name_prefix}_ns_tgid"))
                .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
                .into_int_value();
            // The proc module maps are populated from `/proc/<proc_pid>/maps`,
            // so their keys must use the same PID namespace view GhostScope used
            // for those `/proc` reads.
            self.builder
                .build_select(
                    helper_ok,
                    ns_tgid,
                    host_tgid,
                    &format!("{name_prefix}_pid_key"),
                )
                .map_err(|e| CodeGenError::Builder(e.to_string()))?
                .into_int_value()
        } else {
            host_tgid
        };

        self.lookup_proc_pid_alias(runtime_pid, name_prefix)
    }

    /// Reuse an invocation-local byte buffer for sequential comparisons.
    /// Callers must consume its contents before requesting the same buffer again.
    pub fn get_or_create_i8_buffer(
        &mut self,
        size: u32,
        name_prefix: &str,
    ) -> Result<(
        inkwell::types::ArrayType<'ctx>,
        inkwell::values::PointerValue<'ctx>,
    )> {
        let array_ty = self.context.i8_type().array_type(size);
        let name = format!("{name_prefix}_{size}");
        let ptr = self.get_or_create_invocation_scratch(&name, array_ty)?;
        // These allocas are placeholders until the total scratch footprint is
        // known. Finalization replaces all of them with owned map slices.
        if !self.comparison_buffers.iter().any(|(_, p, _)| *p == ptr) {
            self.comparison_buffers
                .push((self.current_function("comparison buffer")?, ptr, size));
        }
        // Dynamic and failed reads may leave bytes untouched. Initialize on every
        // use so comparisons never observe uninitialized or previous-read bytes.
        self.builder
            .build_store(ptr, array_ty.const_zero())
            .map_err(|e| CodeGenError::Builder(e.to_string()))?;
        Ok((array_ty, ptr))
    }

    /// Read a user C-string into invocation-local scratch using bpf_probe_read_user_str.
    /// Returns (buffer_ptr, len_including_nul, array_type).
    pub(crate) fn read_user_cstr_into_buffer(
        &mut self,
        src_addr: RuntimeAddress<'ctx>,
        size: u32,
        name_prefix: &str,
    ) -> Result<(
        inkwell::values::PointerValue<'ctx>,
        inkwell::values::IntValue<'ctx>,
        inkwell::types::ArrayType<'ctx>,
    )> {
        let (arr_ty, buf_global) = self.get_or_create_i8_buffer(size, name_prefix)?;

        let ptr_ty = self.context.ptr_type(AddressSpace::default());
        // Cast addresses to void pointers
        let dst_ptr = self
            .builder
            .build_bit_cast(buf_global, ptr_ty, "dst_ptr")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let src_ptr = self
            .builder
            .build_int_to_ptr(src_addr.value, ptr_ty, "src_ptr")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let src_ptr = self
            .builder
            .build_select::<BasicValueEnum<'ctx>, _>(
                src_addr.offsets_found,
                src_ptr.into(),
                ptr_ty.const_null().into(),
                "cstr_src_or_null",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .into_pointer_value();

        // Helper signature: long fn(void *dst, u32 size, const void *src)
        let i64_ty = self.context.i64_type();
        let i32_ty = self.context.i32_type();
        let effective_size = self
            .builder
            .build_select::<BasicValueEnum<'ctx>, _>(
                src_addr.offsets_found,
                i32_ty.const_int(size as u64, false).into(),
                i32_ty.const_zero().into(),
                "cstr_size_or_zero",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .into_int_value();
        let args: [inkwell::values::BasicValueEnum; 3] = [
            dst_ptr,
            effective_size.into(),
            inkwell::values::BasicValueEnum::PointerValue(src_ptr),
        ];
        let ret = self.create_bpf_helper_call(
            BPF_FUNC_probe_read_user_str as u64,
            &args,
            i64_ty.into(),
            "probe_read_user_str",
        )?;
        let len = if let inkwell::values::BasicValueEnum::IntValue(iv) = ret {
            iv
        } else {
            return Err(CodeGenError::LLVMError(
                "probe_read_user_str did not return integer".to_string(),
            ));
        };
        let len = self
            .builder
            .build_select::<BasicValueEnum<'ctx>, _>(
                src_addr.offsets_found,
                len.into(),
                i64_ty.const_zero().into(),
                "cstr_len_or_zero",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .into_int_value();
        Ok((buf_global, len, arr_ty))
    }

    /// Read raw user bytes into invocation-local scratch using bpf_probe_read_user.
    /// Returns (buffer_ptr, status==0?).
    pub(crate) fn read_user_bytes_into_buffer(
        &mut self,
        src_addr: RuntimeAddress<'ctx>,
        size: u32,
        name_prefix: &str,
    ) -> Result<(
        inkwell::values::PointerValue<'ctx>,
        inkwell::values::IntValue<'ctx>,
        inkwell::types::ArrayType<'ctx>,
    )> {
        let (arr_ty, buf_global) = self.get_or_create_i8_buffer(size, name_prefix)?;
        let ptr_ty = self.context.ptr_type(AddressSpace::default());
        let i32_ty = self.context.i32_type();
        let i64_ty = self.context.i64_type();
        // Cast addresses to void pointers
        let dst_ptr = self
            .builder
            .build_bit_cast(buf_global, ptr_ty, "dst_ptr")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let src_ptr = self
            .builder
            .build_int_to_ptr(src_addr.value, ptr_ty, "src_ptr")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let src_ptr = self
            .builder
            .build_select::<BasicValueEnum<'ctx>, _>(
                src_addr.offsets_found,
                src_ptr.into(),
                ptr_ty.const_null().into(),
                "bytes_src_or_null",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .into_pointer_value();
        let effective_size = self
            .builder
            .build_select::<BasicValueEnum<'ctx>, _>(
                src_addr.offsets_found,
                i32_ty.const_int(size as u64, false).into(),
                i32_ty.const_zero().into(),
                "bytes_size_or_zero",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .into_int_value();

        let args: [inkwell::values::BasicValueEnum; 3] = [
            dst_ptr,
            effective_size.into(),
            inkwell::values::BasicValueEnum::PointerValue(src_ptr),
        ];
        // Helper returns long (0 on success, -errno on failure)
        let ret = self.create_bpf_helper_call(
            BPF_FUNC_probe_read_user as u64,
            &args,
            i64_ty.into(),
            "probe_read_user",
        )?;
        let status = if let inkwell::values::BasicValueEnum::IntValue(iv) = ret {
            iv
        } else {
            return Err(CodeGenError::LLVMError(
                "probe_read_user did not return integer".to_string(),
            ));
        };
        let status = self
            .builder
            .build_select::<BasicValueEnum<'ctx>, _>(
                src_addr.offsets_found,
                status.into(),
                i64_ty.const_int(u64::MAX, true).into(),
                "bytes_status_or_missing_offsets",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .into_int_value();
        Ok((buf_global, status, arr_ty))
    }
    pub(crate) fn lookup_proc_module_offsets_value(
        &mut self,
        module_cookie: u64,
        name_prefix: &str,
    ) -> Result<ProcModuleOffsetsLookup<'ctx>> {
        let i64_type = self.context.i64_type();
        let ptr_type = self.context.ptr_type(AddressSpace::default());

        // Resolve map global pointer
        let map_global = self
            .module
            .get_global("proc_module_offsets")
            .ok_or_else(|| {
                CodeGenError::LLVMError("proc_module_offsets map not found".to_string())
            })?;
        let map_ptr = map_global.as_pointer_value();
        let map_ptr_cast = self
            .builder
            .build_bit_cast(map_ptr, ptr_type, &format!("{name_prefix}_map_ptr"))
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        // Use per-invocation key buffer [4 x u32] pre-allocated in entry block
        // struct { u32 pid; u32 pad; u32 cookie_lo; u32 cookie_hi; }
        let i32_type = self.context.i32_type();
        let key_alloca = self.pm_key_alloca.ok_or_else(|| {
            CodeGenError::LLVMError("pm_key not allocated in entry block".to_string())
        })?;
        let pid = self.proc_module_pid_key(name_prefix)?;

        let store_key_u32 = |offset: usize,
                             value: IntValue<'ctx>,
                             name: &str,
                             ctx: &mut EbpfContext<'ctx, 'dw>|
         -> Result<()> {
            let offset_i32 = ctx.context.i32_type().const_int(offset as u64, false);
            // SAFETY: key_alloca is the ProcModuleKey stack slot. `offset`
            // comes from ghostscope_protocol::bpf_abi field offsets.
            let ptr = unsafe {
                ctx.builder
                    .build_gep(ctx.context.i8_type(), key_alloca, &[offset_i32], name)
                    .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            };
            ctx.builder
                .build_store(ptr, value)
                .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
            Ok(())
        };

        store_key_u32(
            ghostscope_protocol::PROC_MODULE_KEY_PID_OFFSET,
            pid,
            &format!("{name_prefix}_pm_key_pid_ptr"),
            self,
        )?;
        store_key_u32(
            ghostscope_protocol::PROC_MODULE_KEY_PAD_OFFSET,
            self.context.i32_type().const_zero(),
            &format!("{name_prefix}_pm_key_pad_ptr"),
            self,
        )?;

        let cookie_lo = i32_type.const_int(module_cookie & 0xffff_ffff, false);
        let cookie_hi = i32_type.const_int(module_cookie >> 32, false);
        store_key_u32(
            ghostscope_protocol::PROC_MODULE_KEY_COOKIE_LO_OFFSET,
            cookie_lo,
            &format!("{name_prefix}_pm_key_cookie_lo_ptr"),
            self,
        )?;
        store_key_u32(
            ghostscope_protocol::PROC_MODULE_KEY_COOKIE_HI_OFFSET,
            cookie_hi,
            &format!("{name_prefix}_pm_key_cookie_hi_ptr"),
            self,
        )?;

        // Call bpf_map_lookup_elem(map, &key)
        let lookup_id = i64_type.const_int(BPF_FUNC_map_lookup_elem as u64, false);
        let lookup_fn_type = ptr_type.fn_type(&[ptr_type.into(), ptr_type.into()], false);
        let lookup_fn_ptr = self
            .builder
            .build_int_to_ptr(lookup_id, ptr_type, &format!("{name_prefix}_lookup_fn"))
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        // Pass pointer to the beginning of the key buffer (void*)
        let key_arg = self
            .builder
            .build_bit_cast(key_alloca, ptr_type, &format!("{name_prefix}_key_arg"))
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let args: Vec<BasicMetadataValueEnum> = vec![map_ptr_cast.into(), key_arg.into()];
        let val_ptr_any = self
            .builder
            .build_indirect_call(
                lookup_fn_type,
                lookup_fn_ptr,
                &args,
                &format!("{name_prefix}_val_ptr_any"),
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .try_as_basic_value()
            .basic()
            .ok_or_else(|| CodeGenError::LLVMError("map_lookup_elem returned void".to_string()))?;

        let null_ptr = ptr_type.const_null();
        let current_fn = self.current_function("generate module offset lookup")?;
        let found_block = self
            .context
            .append_basic_block(current_fn, &format!("{name_prefix}_found_offsets"));
        let miss_block = self
            .context
            .append_basic_block(current_fn, &format!("{name_prefix}_miss_offsets"));
        let cont_block = self
            .context
            .append_basic_block(current_fn, &format!("{name_prefix}_cont_offsets"));

        // Compare against NULL
        let val_ptr = if let BasicValueEnum::PointerValue(p) = val_ptr_any {
            p
        } else {
            null_ptr
        };
        let is_null = self
            .builder
            .build_int_compare(
                inkwell::IntPredicate::EQ,
                self.builder
                    .build_ptr_to_int(val_ptr, i64_type, &format!("{name_prefix}_val_ptr_i64"))
                    .map_err(|e| CodeGenError::LLVMError(e.to_string()))?,
                i64_type.const_zero(),
                &format!("{name_prefix}_is_null_offsets"),
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        self.builder
            .build_conditional_branch(is_null, miss_block, found_block)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        // Found: load fields from ProcModuleOffsetsValue. The
        // byte offsets are shared through ghostscope_protocol::bpf_abi because
        // this map is an ABI between generated eBPF and userspace.
        self.builder.position_at_end(found_block);
        let load_field = |offset: usize,
                          field_name: &str,
                          ctx: &mut EbpfContext<'ctx, 'dw>,
                          base: PointerValue<'ctx>|
         -> Result<IntValue<'ctx>> {
            let offset_i32 = ctx.context.i32_type().const_int(offset as u64, false);
            // SAFETY: `base` points at ProcModuleOffsetsValue returned by
            // bpf_map_lookup_elem. `offset` is one of its u64 field offsets.
            let field_ptr = unsafe {
                ctx.builder
                    .build_gep(ctx.context.i8_type(), base, &[offset_i32], "field_ptr")
                    .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            };
            let loaded = ctx
                .builder
                .build_load(ctx.context.i64_type(), field_ptr, field_name)
                .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
            if let BasicValueEnum::IntValue(iv) = loaded {
                Ok(iv)
            } else {
                Err(CodeGenError::LLVMError("offset load failed".to_string()))
            }
        };
        let off_text = load_field(
            ghostscope_protocol::PROC_MODULE_OFFSETS_VALUE_TEXT_OFFSET,
            &format!("{name_prefix}_text"),
            self,
            val_ptr,
        )?;
        let off_rodata = load_field(
            ghostscope_protocol::PROC_MODULE_OFFSETS_VALUE_RODATA_OFFSET,
            &format!("{name_prefix}_rodata"),
            self,
            val_ptr,
        )?;
        let off_data = load_field(
            ghostscope_protocol::PROC_MODULE_OFFSETS_VALUE_DATA_OFFSET,
            &format!("{name_prefix}_data"),
            self,
            val_ptr,
        )?;
        let off_bss = load_field(
            ghostscope_protocol::PROC_MODULE_OFFSETS_VALUE_BSS_OFFSET,
            &format!("{name_prefix}_bss"),
            self,
            val_ptr,
        )?;
        self.builder
            .build_unconditional_branch(cont_block)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let found_end = self.current_insert_block("finish proc offsets found block")?;

        self.builder.position_at_end(miss_block);
        self.builder
            .build_unconditional_branch(cont_block)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let miss_end = self.current_insert_block("finish proc offsets miss block")?;

        self.builder.position_at_end(cont_block);
        let zero_i64 = i64_type.const_zero();
        let phi_i64 = |ctx: &mut EbpfContext<'ctx, 'dw>,
                       name: &str,
                       hit_value: IntValue<'ctx>|
         -> Result<IntValue<'ctx>> {
            let phi = ctx
                .builder
                .build_phi(i64_type, name)
                .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
            phi.add_incoming(&[(&hit_value, found_end), (&zero_i64, miss_end)]);
            Ok(phi.as_basic_value().into_int_value())
        };
        let found_type = self.context.bool_type();
        let found_phi = self
            .builder
            .build_phi(found_type, &format!("{name_prefix}_found_phi"))
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        found_phi.add_incoming(&[
            (&found_type.const_int(1, false), found_end),
            (&found_type.const_zero(), miss_end),
        ]);

        Ok(ProcModuleOffsetsLookup {
            found: found_phi.as_basic_value().into_int_value(),
            text: phi_i64(self, &format!("{name_prefix}_text_phi"), off_text)?,
            rodata: phi_i64(self, &format!("{name_prefix}_rodata_phi"), off_rodata)?,
            data: phi_i64(self, &format!("{name_prefix}_data_phi"), off_data)?,
            bss: phi_i64(self, &format!("{name_prefix}_bss_phi"), off_bss)?,
        })
    }

    /// Compute runtime address from link-time address using proc_module_offsets map
    /// section_type: 0=text, 1=rodata, 2=data, 3=bss; other values fallback to data
    pub fn generate_runtime_address_from_offsets(
        &mut self,
        link_addr: IntValue<'ctx>,
        section_type: u8,
        module_cookie: u64,
    ) -> Result<(IntValue<'ctx>, IntValue<'ctx>)> {
        let i32_type = self.context.i32_type();
        let offsets = self.lookup_proc_module_offsets_value(module_cookie, "offset")?;
        let mut found = offsets.found;
        if let Ok(compile_context) = self.get_compile_time_context().cloned() {
            let probe_cookie = self.cookie_for_module_or_fallback(&compile_context.module_path);
            let probe_offsets;
            let probe = if probe_cookie == module_cookie {
                &offsets
            } else {
                probe_offsets =
                    self.lookup_proc_module_offsets_value(probe_cookie, "probe_offset")?;
                &probe_offsets
            };
            // Uprobes attach to an inode and offset, so another dlmopen instance
            // also runs this program. Userspace may not have observed the new maps
            // yet. Verify the actual probe PC, not the module's broad VMA range:
            // unrelated read-only mappings can enlarge that range across a new
            // instance. The context retains the probe PC for cross-module reads.
            let regs = self.get_pt_regs_parameter()?;
            let ip = self
                .load_probe_register(ghostscope_platform::ProbeRegister::Pc, regs)?
                .into_int_value();
            let link_pc = self
                .context
                .i64_type()
                .const_int(compile_context.pc_address, false);
            let after_link_pc = self
                .builder
                .build_int_compare(
                    inkwell::IntPredicate::UGE,
                    ip,
                    link_pc,
                    "probe_after_link_pc",
                )
                .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
            let actual_bias = self
                .builder
                .build_int_sub(ip, link_pc, "probe_actual_bias")
                .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
            let matching_bias = self
                .builder
                .build_int_compare(
                    inkwell::IntPredicate::EQ,
                    actual_bias,
                    probe.text,
                    "probe_matching_bias",
                )
                .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
            let matching_instance = self
                .builder
                .build_and(after_link_pc, matching_bias, "probe_matching_instance")
                .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
            let probe_valid = self
                .builder
                .build_and(probe.found, matching_instance, "probe_offsets_valid")
                .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
            found = self
                .builder
                .build_and(found, probe_valid, "instance_offsets_found")
                .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        }

        // Build a bottom-up cascade to preserve earlier choices:
        // tmp  = (section==data)   ? off_data   : off_bss
        // tmp2 = (section==rodata) ? off_rodata : tmp
        // off  = (section==text)   ? off_text  : tmp2
        let st_val = i32_type.const_int(section_type as u64, false);
        let eq_text = self
            .builder
            .build_int_compare(
                inkwell::IntPredicate::EQ,
                st_val,
                i32_type.const_int(0, false),
                "is_text",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let eq_ro = self
            .builder
            .build_int_compare(
                inkwell::IntPredicate::EQ,
                st_val,
                i32_type.const_int(1, false),
                "is_ro",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let eq_da = self
            .builder
            .build_int_compare(
                inkwell::IntPredicate::EQ,
                st_val,
                i32_type.const_int(2, false),
                "is_da",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        let tmp_any = self
            .builder
            .build_select(eq_da, offsets.data, offsets.bss, "sel_data_bss")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let tmp = tmp_any.into_int_value();

        let tmp2_any = self
            .builder
            .build_select(eq_ro, offsets.rodata, tmp, "sel_rodata_else")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let tmp2 = tmp2_any.into_int_value();

        let off_final_any = self
            .builder
            .build_select(eq_text, offsets.text, tmp2, "sel_text_else")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let off_final = off_final_any.into_int_value();
        let rt_addr = self
            .builder
            .build_int_add(link_addr, off_final, "runtime_addr")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let final_addr = self
            .builder
            .build_select::<BasicValueEnum<'ctx>, _>(
                found,
                rt_addr.into(),
                link_addr.into(),
                "addr_or_link",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .into_int_value();

        Ok((final_addr, found))
    }
    /// Load a register value from pt_regs
    pub fn load_register_value(
        &mut self,
        reg_num: u16,
        pt_regs_ptr: PointerValue<'ctx>,
    ) -> Result<BasicValueEnum<'ctx>> {
        // Map DWARF register number to pt_regs offset
        let pt_regs_offset = self.dwarf_reg_to_pt_regs_offset(reg_num)?;

        self.load_context_register_slot(pt_regs_offset, &format!("reg_{reg_num}"), pt_regs_ptr)
    }

    pub(crate) fn load_probe_register(
        &mut self,
        register: ghostscope_platform::ProbeRegister,
        pt_regs_ptr: PointerValue<'ctx>,
    ) -> Result<BasicValueEnum<'ctx>> {
        let offset = ghostscope_platform::TargetArch::current()
            .probe_register_byte_offset(register)
            .ok_or_else(|| {
                CodeGenError::RegisterMappingError(format!(
                    "unsupported probe register {register:?}"
                ))
            })?;
        self.load_context_register_slot(offset / 8, &format!("probe_{register:?}"), pt_regs_ptr)
    }

    fn load_context_register_slot(
        &mut self,
        pt_regs_offset: usize,
        name: &str,
        pt_regs_ptr: PointerValue<'ctx>,
    ) -> Result<BasicValueEnum<'ctx>> {
        // Calculate pointer to register in pt_regs structure
        let i64_type = self.context.i64_type();
        let offset_value = i64_type.const_int(pt_regs_offset as u64, false);

        // SAFETY: pt_regs_offset was converted to a u64 slot index by the platform
        // register mapping, so the generated access targets a pt_regs register slot.
        let reg_ptr = unsafe {
            self.builder
                .build_gep(
                    i64_type,
                    pt_regs_ptr,
                    &[offset_value],
                    &format!("{name}_ptr"),
                )
                .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
        };

        // Load the register value
        let reg_value = self
            .builder
            .build_load(i64_type, reg_ptr, name)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        if let BasicValueEnum::IntValue(_) = reg_value {
            Ok(reg_value)
        } else {
            Err(CodeGenError::RegisterMappingError(format!(
                "Failed to load register {name} as integer"
            )))
        }
    }

    fn probe_read_user_core(
        &mut self,
        address: RuntimeAddress<'ctx>,
        size: MemoryAccessSize,
        name_suffix: &str,
    ) -> Result<ProbeReadResult<'ctx>> {
        let i64_type = self.context.i64_type();
        let ptr_type = self.context.ptr_type(AddressSpace::default());
        let offsets_found = address.offsets_found;
        let not_found = self
            .builder
            .build_not(offsets_found, "offsets_miss")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        let result_size = size.bytes();
        let scratch_buffer = self.get_probe_read_scratch_buffer(result_size, name_suffix)?;
        let scratch_type = match size {
            MemoryAccessSize::U8 => self.context.i8_type(),
            MemoryAccessSize::U16 => self.context.i16_type(),
            MemoryAccessSize::U32 => self.context.i32_type(),
            MemoryAccessSize::U64 => self.context.i64_type(),
        };
        // A missing module issues a zero-sized read; initialize on every use so
        // that path cannot consume a previous read's value or uninitialized stack.
        self.builder
            .build_store(scratch_buffer, scratch_type.const_zero())
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let dst_ptr = self
            .builder
            .build_bit_cast(scratch_buffer, ptr_type, "dst_ptr")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let base_src_ptr = self
            .builder
            .build_int_to_ptr(address.value, ptr_type, "src_ptr")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let null_ptr = ptr_type.const_null();
        let src_ptr = self
            .builder
            .build_select::<BasicValueEnum<'ctx>, _>(
                offsets_found,
                base_src_ptr.into(),
                null_ptr.into(),
                "src_or_null",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .into_pointer_value();

        let i32_type = self.context.i32_type();
        let size_val = i32_type.const_int(result_size as u64, false);
        let zero_i32 = i32_type.const_zero();
        let effective_size = self
            .builder
            .build_select::<BasicValueEnum<'ctx>, _>(
                offsets_found,
                size_val.into(),
                zero_i32.into(),
                "size_or_zero",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .into_int_value();
        let ret_i64 = self
            .create_bpf_helper_call(
                BPF_FUNC_probe_read_user as u64,
                &[dst_ptr, effective_size.into(), src_ptr.into()],
                i64_type.into(),
                "probe_read_result",
            )?
            .into_int_value();
        let read_fail = self
            .builder
            .build_int_compare(
                inkwell::IntPredicate::NE,
                ret_i64,
                i64_type.const_zero(),
                "read_fail",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let combined_fail = self
            .builder
            .build_or(read_fail, not_found, "combined_fail")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        let result_type: BasicTypeEnum = match size {
            MemoryAccessSize::U8 => self.context.i8_type().into(),
            MemoryAccessSize::U16 => self.context.i16_type().into(),
            MemoryAccessSize::U32 => self.context.i32_type().into(),
            MemoryAccessSize::U64 => self.context.i64_type().into(),
        };
        let typed_ptr = self
            .builder
            .build_bit_cast(
                scratch_buffer,
                self.context.ptr_type(AddressSpace::default()),
                "typed_ptr",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let loaded_value = self
            .builder
            .build_load(result_type, typed_ptr.into_pointer_value(), "loaded_value")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let loaded_i64 = if let BasicValueEnum::IntValue(int_val) = loaded_value {
            if int_val.get_type().get_bit_width() < 64 {
                self.builder
                    .build_int_z_extend(int_val, i64_type, "extended")
                    .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            } else {
                int_val
            }
        } else {
            return Err(CodeGenError::MemoryAccessError(
                "Expected integer value from memory read".to_string(),
            ));
        };

        Ok(ProbeReadResult {
            loaded_i64,
            helper_result: ret_i64,
            combined_fail,
            not_found,
        })
    }

    pub(super) fn update_any_fail_flag(
        &mut self,
        combined_fail: IntValue<'ctx>,
        name_suffix: &str,
    ) -> Result<()> {
        let i8_type = self.context.i8_type();
        let fail_i8 = self
            .builder
            .build_int_z_extend(combined_fail, i8_type, &format!("fail_i8_{name_suffix}"))
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let fail_ptr = self.get_or_create_flag_slot("_gs_any_fail")?;
        let cur_fail = self
            .builder
            .build_load(i8_type, fail_ptr, &format!("cur_fail_{name_suffix}"))
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .into_int_value();
        let new_fail = self
            .builder
            .build_or(cur_fail, fail_i8, &format!("fail_or_miss_{name_suffix}"))
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        self.builder
            .build_store(fail_ptr, new_fail)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        Ok(())
    }

    pub(crate) fn store_variable_read_status(
        &mut self,
        status_ptr: PointerValue<'ctx>,
        combined_fail: IntValue<'ctx>,
        not_found: IntValue<'ctx>,
        unavailable_status: VariableStatus,
        name_suffix: &str,
    ) -> Result<()> {
        let cur_status = self
            .builder
            .build_load(
                self.context.i8_type(),
                status_ptr,
                &format!("cur_status_{name_suffix}"),
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .into_int_value();
        let is_ok = self
            .builder
            .build_int_compare(
                inkwell::IntPredicate::EQ,
                cur_status,
                self.context.i8_type().const_zero(),
                &format!("status_is_ok_{name_suffix}"),
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let desired_status = self
            .builder
            .build_select::<BasicValueEnum<'ctx>, _>(
                not_found,
                self.context
                    .i8_type()
                    .const_int(unavailable_status as u64, false)
                    .into(),
                self.context
                    .i8_type()
                    .const_int(VariableStatus::ReadError as u64, false)
                    .into(),
                &format!("desired_read_status_{name_suffix}"),
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let should_store = self
            .builder
            .build_and(
                is_ok,
                combined_fail,
                &format!("should_store_read_status_{name_suffix}"),
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let new_status = self
            .builder
            .build_select::<BasicValueEnum<'ctx>, _>(
                should_store,
                desired_status,
                cur_status.into(),
                &format!("new_status_{name_suffix}"),
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        self.builder
            .build_store(status_ptr, new_status)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        Ok(())
    }

    /// Generate memory read using bpf_probe_read_user
    pub(crate) fn generate_memory_read(
        &mut self,
        address: RuntimeAddress<'ctx>,
        size: MemoryAccessSize,
        status_ptr: Option<PointerValue<'ctx>>,
    ) -> Result<BasicValueEnum<'ctx>> {
        Ok(self
            .generate_memory_read_with_diagnostics(address, size, status_ptr, "probe_read_user")?
            .value)
    }

    pub(crate) fn generate_memory_read_with_diagnostics(
        &mut self,
        address: RuntimeAddress<'ctx>,
        size: MemoryAccessSize,
        status_ptr: Option<PointerValue<'ctx>>,
        name_suffix: &str,
    ) -> Result<MemoryReadDiagnostics<'ctx>> {
        let zero_const = self.context.i64_type().const_zero();
        let ProbeReadResult {
            loaded_i64,
            helper_result,
            combined_fail,
            not_found,
        } = self.probe_read_user_core(address, size, name_suffix)?;

        if let Some(capture) = self.memory_read_error_capture {
            let status = self
                .builder
                .build_load(
                    self.context.i8_type(),
                    capture.status_ptr,
                    "capture_read_status",
                )
                .map_err(|error| CodeGenError::LLVMError(error.to_string()))?
                .into_int_value();
            let is_ok = self
                .builder
                .build_int_compare(
                    inkwell::IntPredicate::EQ,
                    status,
                    self.context.i8_type().const_zero(),
                    "capture_read_is_first",
                )
                .map_err(|error| CodeGenError::LLVMError(error.to_string()))?;
            let offsets_found = self
                .builder
                .build_not(not_found, "capture_read_offsets_found")
                .map_err(|error| CodeGenError::LLVMError(error.to_string()))?;
            let helper_failed = self
                .builder
                .build_and(combined_fail, offsets_found, "capture_read_helper_failed")
                .map_err(|error| CodeGenError::LLVMError(error.to_string()))?;
            let first_failure = self
                .builder
                .build_and(is_ok, helper_failed, "capture_read_first_failure")
                .map_err(|error| CodeGenError::LLVMError(error.to_string()))?;
            let function = self.current_function("capture memory read error")?;
            let error_block = self
                .context
                .append_basic_block(function, "capture_read_error");
            let continue_block = self
                .context
                .append_basic_block(function, "capture_read_continue");
            self.builder
                .build_conditional_branch(first_failure, error_block, continue_block)
                .map_err(|error| CodeGenError::LLVMError(error.to_string()))?;
            self.builder.position_at_end(error_block);
            self.emit_complex_format_read_error_payload(
                capture.payload_ptr,
                capture.reserved_len,
                helper_result,
                address.value,
            )?;
            self.builder
                .build_store(
                    capture.status_ptr,
                    self.context
                        .i8_type()
                        .const_int(VariableStatus::ReadError as u64, false),
                )
                .map_err(|error| CodeGenError::LLVMError(error.to_string()))?;
            self.builder
                .build_unconditional_branch(continue_block)
                .map_err(|error| CodeGenError::LLVMError(error.to_string()))?;
            self.builder.position_at_end(continue_block);
        }

        if let Some(status_ptr) = status_ptr {
            self.store_variable_read_status(
                status_ptr,
                combined_fail,
                not_found,
                address.unavailable_status,
                name_suffix,
            )?;
        }
        self.update_any_fail_flag(combined_fail, name_suffix)?;

        let zero_bv: BasicValueEnum = zero_const.into();
        let val_bv: BasicValueEnum = loaded_i64.into();
        let value = self
            .builder
            .build_select::<BasicValueEnum<'ctx>, _>(
                combined_fail,
                zero_bv,
                val_bv,
                &format!("{name_suffix}_value_or_zero"),
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        Ok(MemoryReadDiagnostics {
            value,
            helper_result,
            combined_fail,
            not_found,
        })
    }

    /// Generate a user memory read and return both the zero-on-failure value and failure flag.
    pub(crate) fn generate_memory_read_with_fail_flag(
        &mut self,
        address: RuntimeAddress<'ctx>,
        size: MemoryAccessSize,
        name_suffix: &str,
        scope: ReadFailureScope,
    ) -> Result<(BasicValueEnum<'ctx>, IntValue<'ctx>)> {
        let zero_const = self.context.i64_type().const_zero();
        let ProbeReadResult {
            loaded_i64,
            combined_fail,
            ..
        } = self.probe_read_user_core(address, size, name_suffix)?;

        if matches!(scope, ReadFailureScope::Event) {
            self.update_any_fail_flag(combined_fail, name_suffix)?;
        }

        let zero_bv: BasicValueEnum = zero_const.into();
        let val_bv: BasicValueEnum = loaded_i64.into();
        let value = self
            .builder
            .build_select::<BasicValueEnum<'ctx>, _>(
                combined_fail,
                zero_bv,
                val_bv,
                &format!("{name_suffix}_value_or_zero"),
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        Ok((value, combined_fail))
    }

    /// Generate memory read with runtime status capture (for control-flow conditions).
    /// On helper failure, sets condition error code (if active) and returns zero value.
    pub(crate) fn generate_memory_read_with_status(
        &mut self,
        address: RuntimeAddress<'ctx>,
        size: MemoryAccessSize,
    ) -> Result<BasicValueEnum<'ctx>> {
        let read =
            self.generate_memory_read_with_diagnostics(address, size, None, "probe_read_user_cf")?;

        let func = self.current_function("generate memory read with status")?;
        let set_block = self.context.append_basic_block(func, "set_cond_err");
        let cont_block = self.context.append_basic_block(func, "read_cont");
        self.builder
            .build_conditional_branch(read.combined_fail, set_block, cont_block)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        self.builder.position_at_end(set_block);
        let _ = self.set_condition_error_if_unset(2u8);
        let _ = self.set_condition_error_addr_if_unset(address.value);
        self.builder
            .build_unconditional_branch(cont_block)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        self.builder.position_at_end(cont_block);

        Ok(read.value)
    }
    /// Map DWARF register number to pt_regs offset (simplified)
    pub fn dwarf_reg_to_pt_regs_offset(&self, dwarf_reg: u16) -> Result<usize> {
        // Use platform-specific register mapping to get byte offset
        let byte_offset = register_mapping::dwarf_reg_to_pt_regs_byte_offset(dwarf_reg)
            .ok_or_else(|| match register_mapping::dwarf_reg_to_name(dwarf_reg) {
                Some(reg_name) if reg_name.starts_with("XMM") || (cfg!(target_arch = "aarch64") && reg_name.starts_with('V')) => {
                    let bank = if reg_name.starts_with("XMM") { "XMM" } else { "SIMD/FP" };
                    CodeGenError::RegisterMappingError(format!(
                        "Unsupported DWARF register: {dwarf_reg} ({reg_name}) is a SIMD/FP register; uprobe pt_regs does not expose {bank} register values, so optimized float by-value parameters are unavailable unless the compiler spills them to memory"
                    ))
                }
                Some(reg_name) => CodeGenError::RegisterMappingError(format!(
                    "Unsupported DWARF register: {dwarf_reg} ({reg_name})"
                )),
                None => CodeGenError::RegisterMappingError(format!(
                    "Unsupported DWARF register: {dwarf_reg}"
                )),
            })?;

        // Convert byte offset to u64 array index for pt_regs access
        let u64_index = byte_offset / core::mem::size_of::<u64>();
        Ok(u64_index)
    }

    /// Create eBPF helper call using the correct calling convention
    /// This creates an indirect call through the eBPF helper mechanism
    pub fn create_bpf_helper_call(
        &mut self,
        helper_id: u64,
        args: &[BasicValueEnum<'ctx>],
        return_type: BasicTypeEnum<'ctx>,
        call_name: &str,
    ) -> Result<BasicValueEnum<'ctx>> {
        if helper_id == BPF_FUNC_probe_read_user as u64
            && self.compile_options.runtime_capabilities.sleepable_uprobe
            && self
                .compile_options
                .runtime_capabilities
                .copy_from_user_task
        {
            return self.create_copy_from_user_task_call(args, return_type, call_name);
        }

        self.create_raw_bpf_helper_call(helper_id, args, return_type, call_name)
    }

    fn create_copy_from_user_task_call(
        &mut self,
        args: &[BasicValueEnum<'ctx>],
        return_type: BasicTypeEnum<'ctx>,
        call_name: &str,
    ) -> Result<BasicValueEnum<'ctx>> {
        if args.len() != 3 {
            return Err(CodeGenError::LLVMError(format!(
                "bpf_copy_from_user_task replacement expected 3 arguments, got {}",
                args.len()
            )));
        }

        let ptr_type = self.context.ptr_type(AddressSpace::default());
        let task = self
            .create_raw_bpf_helper_call(
                BPF_FUNC_get_current_task_btf as u64,
                &[],
                ptr_type.into(),
                "current_task_btf_for_user_read",
            )?
            .into_pointer_value();

        let mut task_args = args.to_vec();
        task_args.push(task.into());
        task_args.push(self.context.i64_type().const_zero().into());
        self.create_raw_bpf_helper_call(
            BPF_FUNC_copy_from_user_task as u64,
            &task_args,
            return_type,
            call_name,
        )
    }

    /// Create one raw eBPF helper call without applying user-memory helper policy.
    fn create_raw_bpf_helper_call(
        &mut self,
        helper_id: u64,
        args: &[BasicValueEnum<'ctx>],
        return_type: BasicTypeEnum<'ctx>,
        call_name: &str,
    ) -> Result<BasicValueEnum<'ctx>> {
        use inkwell::types::BasicMetadataTypeEnum;

        // Create function type for the helper
        let arg_types: Vec<BasicMetadataTypeEnum> =
            args.iter().map(|arg| arg.get_type().into()).collect();
        let fn_type = return_type.fn_type(&arg_types, false);

        // Convert helper ID to function pointer for indirect call
        let i64_type = self.context.i64_type();
        let ptr_type = self.context.ptr_type(AddressSpace::default());

        let helper_id_val = i64_type.const_int(helper_id, false);
        let helper_fn_ptr = self
            .builder
            .build_int_to_ptr(helper_id_val, ptr_type, "helper_fn")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        // Convert args to metadata values
        let metadata_args: Vec<BasicMetadataValueEnum> =
            args.iter().map(|arg| (*arg).into()).collect();

        // Make the indirect call
        let call_result = self
            .builder
            .build_indirect_call(fn_type, helper_fn_ptr, &metadata_args, call_name)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        // Convert CallSiteValue to BasicValueEnum
        Ok(call_result.try_as_basic_value().basic().unwrap_or_else(|| {
            // If it's void, return a null value of the expected type
            return_type.const_zero()
        }))
    }

    /// Get current timestamp using bpf_ktime_get_ns
    pub fn get_current_timestamp(&mut self) -> Result<IntValue<'ctx>> {
        let i64_type = self.context.i64_type();

        // Call bpf_ktime_get_ns() - takes no arguments
        let timestamp = self.create_bpf_helper_call(
            BPF_FUNC_ktime_get_ns as u64,
            &[],
            i64_type.into(),
            "timestamp",
        )?;

        if let BasicValueEnum::IntValue(int_val) = timestamp {
            Ok(int_val)
        } else {
            Err(CodeGenError::LLVMError(
                "bpf_ktime_get_ns did not return integer".to_string(),
            ))
        }
    }

    /// Get current PID/TID using bpf_get_current_pid_tgid
    pub fn get_current_pid_tgid(&mut self) -> Result<IntValue<'ctx>> {
        let i64_type = self.context.i64_type();

        // Call bpf_get_current_pid_tgid() - returns combined PID/TID
        let pid_tgid = self.create_bpf_helper_call(
            BPF_FUNC_get_current_pid_tgid as u64,
            &[],
            i64_type.into(),
            "pid_tgid",
        )?;

        if let BasicValueEnum::IntValue(int_val) = pid_tgid {
            Ok(int_val)
        } else {
            Err(CodeGenError::LLVMError(
                "bpf_get_current_pid_tgid did not return integer".to_string(),
            ))
        }
    }

    pub(crate) fn generate_static_tls_address(
        &mut self,
        tls_offset: RuntimeAddress<'ctx>,
        module_hint: Option<&str>,
    ) -> Result<RuntimeAddress<'ctx>> {
        let module_path = match module_hint {
            Some(module_path) => module_path.to_string(),
            None => self.get_compile_time_context()?.module_path.clone(),
        };
        if ghostscope_process::is_shared_object(std::path::Path::new(&module_path)) {
            return Err(CodeGenError::NotImplemented(format!(
                "dynamic/shared-library TLS is not supported yet for DW_OP_form_tls_address in {module_path}; only executable static TLS is currently supported"
            )));
        }
        let tls_bias =
            ghostscope_platform::static_tls_bias_for_elf(std::path::Path::new(&module_path))
                .map_err(|err| {
                    CodeGenError::LLVMError(format!(
                        "failed to read static TLS layout for {module_path}: {err}"
                    ))
                })?
                .ok_or_else(|| {
                    CodeGenError::LLVMError(format!(
                        "module {module_path} does not contain a PT_TLS segment"
                    ))
                })?;
        let fsbase_offset =
            ghostscope_platform::current_task_thread_pointer_offset().map_err(|err| {
                CodeGenError::LLVMError(format!(
                    "failed to resolve native thread pointer offset from kernel BTF: {err}"
                ))
            })?;

        let i64_type = self.context.i64_type();
        let i32_type = self.context.i32_type();
        let ptr_type = self.context.ptr_type(AddressSpace::default());
        let task_ptr_value = self.create_bpf_helper_call(
            BPF_FUNC_get_current_task as u64,
            &[],
            i64_type.into(),
            "current_task",
        )?;
        let BasicValueEnum::IntValue(task_ptr_int) = task_ptr_value else {
            return Err(CodeGenError::LLVMError(
                "bpf_get_current_task did not return integer".to_string(),
            ));
        };
        let fsbase_field_addr = self
            .builder
            .build_int_add(
                task_ptr_int,
                i64_type.const_int(fsbase_offset, false),
                "task_fsbase_addr",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let src_ptr = self
            .builder
            .build_int_to_ptr(fsbase_field_addr, ptr_type, "task_fsbase_ptr")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let scratch_buffer = self.get_or_create_tls_scratch_buffer()?;
        let dst_ptr = self
            .builder
            .build_bit_cast(scratch_buffer, ptr_type, "tls_fsbase_dst")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        let helper_id = i64_type.const_int(BPF_FUNC_probe_read_kernel as u64, false);
        let helper_fn_type =
            i32_type.fn_type(&[ptr_type.into(), i32_type.into(), ptr_type.into()], false);
        let helper_fn_ptr = self
            .builder
            .build_int_to_ptr(helper_id, ptr_type, "probe_read_kernel_fn")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let call_args: Vec<BasicMetadataValueEnum> = vec![
            dst_ptr.into(),
            i32_type.const_int(8, false).into(),
            src_ptr.into(),
        ];
        let call_site = self
            .builder
            .build_indirect_call(
                helper_fn_type,
                helper_fn_ptr,
                &call_args,
                "probe_read_kernel_result",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let ret_i32 = call_site
            .try_as_basic_value()
            .basic()
            .ok_or_else(|| {
                CodeGenError::LLVMError("Expected integer return from helper".to_string())
            })?
            .into_int_value();
        let read_ok = self
            .builder
            .build_int_compare(
                inkwell::IntPredicate::EQ,
                ret_i32,
                i32_type.const_zero(),
                "tls_fsbase_read_ok",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let read_fail = self
            .builder
            .build_not(read_ok, "tls_fsbase_read_fail")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        self.update_any_fail_flag(read_fail, "tls_fsbase")?;

        let typed_ptr = self
            .builder
            .build_bit_cast(scratch_buffer, ptr_type, "tls_fsbase_typed_ptr")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .into_pointer_value();
        let fsbase = self
            .builder
            .build_load(i64_type, typed_ptr, "tls_fsbase")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .into_int_value();
        let tls_base = self
            .builder
            .build_int_add(
                fsbase,
                i64_type.const_int(tls_bias as u64, true),
                "tls_static_base",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let tls_addr = self
            .builder
            .build_int_add(tls_base, tls_offset.value, "tls_addr")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let offsets_found = self
            .builder
            .build_and(tls_offset.offsets_found, read_ok, "tls_addr_available")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let value = self
            .builder
            .build_select::<BasicValueEnum<'ctx>, _>(
                offsets_found,
                tls_addr.into(),
                i64_type.const_zero().into(),
                "tls_addr_or_zero",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .into_int_value();

        Ok(RuntimeAddress::with_offsets_found(value, offsets_found))
    }

    /// Create event output using either RingBuf or PerfEventArray based on compile options
    /// This is the unified interface that should be used for all event output
    pub fn create_event_output(&mut self, data: PointerValue<'ctx>, size: u64) -> Result<()> {
        match self.compile_options.event_map_type {
            crate::EventMapType::RingBuf => self.create_ringbuf_output_internal(data, size),
            crate::EventMapType::PerfEventArray => {
                self.create_perf_event_output_internal(data, size)
            }
        }
    }

    pub(crate) fn increment_event_loss_counter(&mut self) -> Result<()> {
        let i64_type = self.context.i64_type();

        let counter_ptr = self.lookup_percpu_value_ptr("event_loss_counters", 0)?;
        let current_fn = self
            .builder
            .get_insert_block()
            .and_then(|block| block.get_parent())
            .ok_or_else(|| {
                CodeGenError::LLVMError(
                    "Cannot increment event loss counter outside a function".to_string(),
                )
            })?;
        let counter_hit_block = self
            .context
            .append_basic_block(current_fn, "event_loss_counter_hit");
        let counter_done_block = self
            .context
            .append_basic_block(current_fn, "event_loss_counter_done");
        let is_null = self
            .builder
            .build_is_null(counter_ptr, "event_loss_counter_is_null")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        self.builder
            .build_conditional_branch(is_null, counter_done_block, counter_hit_block)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        self.builder.position_at_end(counter_hit_block);
        // A sleepable invocation can be preempted by another task on this CPU.
        self.builder
            .build_atomicrmw(
                inkwell::AtomicRMWBinOp::Add,
                counter_ptr,
                i64_type.const_int(1, false),
                inkwell::AtomicOrdering::Monotonic,
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        self.builder
            .build_unconditional_branch(counter_done_block)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        self.builder.position_at_end(counter_done_block);
        Ok(())
    }

    fn record_event_output_loss_on_error(&mut self, output_result: IntValue<'ctx>) -> Result<()> {
        let i64_type = self.context.i64_type();
        let current_fn = self
            .builder
            .get_insert_block()
            .and_then(|block| block.get_parent())
            .ok_or_else(|| {
                CodeGenError::LLVMError(
                    "Cannot record event output loss outside a function".to_string(),
                )
            })?;
        let output_failed = self
            .builder
            .build_int_compare(
                inkwell::IntPredicate::SLT,
                output_result,
                i64_type.const_zero(),
                "event_output_failed",
            )
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let loss_block = self
            .context
            .append_basic_block(current_fn, "event_output_loss");
        let cont_block = self
            .context
            .append_basic_block(current_fn, "event_output_after_loss_check");
        self.builder
            .build_conditional_branch(output_failed, loss_block, cont_block)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        self.builder.position_at_end(loss_block);
        self.increment_event_loss_counter()?;
        self.builder
            .build_unconditional_branch(cont_block)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        self.builder.position_at_end(cont_block);
        Ok(())
    }

    /// Create ringbuf output using bpf_ringbuf_output (internal implementation)
    fn create_ringbuf_output_internal(
        &mut self,
        data: PointerValue<'ctx>,
        size: u64,
    ) -> Result<()> {
        let i64_type = self.context.i64_type();

        // Get ringbuf map
        let ringbuf_global = self
            .map_manager
            .get_ringbuf_map(&self.module, "ringbuf")
            .map_err(|e| {
                CodeGenError::MemoryAccessError(format!("Failed to get ringbuf map: {e}"))
            })?;

        // Arguments: map, data, size, flags
        let args = [
            ringbuf_global.into(),
            data.into(),
            i64_type.const_int(size, false).into(),
            i64_type.const_zero().into(), // flags = 0
        ];

        let result = self.create_bpf_helper_call(
            BPF_FUNC_ringbuf_output as u64,
            &args,
            i64_type.into(),
            "ringbuf_output",
        )?;
        let BasicValueEnum::IntValue(result) = result else {
            return Err(CodeGenError::LLVMError(
                "bpf_ringbuf_output did not return integer".to_string(),
            ));
        };
        self.record_event_output_loss_on_error(result)?;

        Ok(())
    }

    /// Create ringbuf output with dynamic size (IntValue)
    pub fn create_ringbuf_output_dynamic(
        &mut self,
        data: PointerValue<'ctx>,
        size: IntValue<'ctx>,
    ) -> Result<()> {
        let i64_type = self.context.i64_type();

        // Get ringbuf map
        let ringbuf_global = self
            .map_manager
            .get_ringbuf_map(&self.module, "ringbuf")
            .map_err(|e| {
                CodeGenError::MemoryAccessError(format!("Failed to get ringbuf map: {e}"))
            })?;

        // Arguments: map, data, size (dynamic), flags
        let args = [
            ringbuf_global.into(),
            data.into(),
            size.into(),
            i64_type.const_zero().into(), // flags = 0
        ];

        let result = self.create_bpf_helper_call(
            BPF_FUNC_ringbuf_output as u64,
            &args,
            i64_type.into(),
            "ringbuf_output",
        )?;
        let BasicValueEnum::IntValue(result) = result else {
            return Err(CodeGenError::LLVMError(
                "bpf_ringbuf_output did not return integer".to_string(),
            ));
        };
        self.record_event_output_loss_on_error(result)?;

        Ok(())
    }

    /// Load the lifecycle generation shared with userspace.
    ///
    /// Array key zero should always exist, but the verifier requires the map
    /// lookup's nullable pointer to be checked before dereferencing it. Falling
    /// back to zero keeps the generated program safe if the lookup ever misses.
    pub(crate) fn load_event_generation(&mut self) -> Result<IntValue<'ctx>> {
        let value_ptr = self.lookup_percpu_value_ptr("event_generation", 0)?;
        let current_fn = self.current_function("load event generation")?;
        let present_block = self
            .context
            .append_basic_block(current_fn, "event_generation_present");
        let missing_block = self
            .context
            .append_basic_block(current_fn, "event_generation_missing");
        let done_block = self
            .context
            .append_basic_block(current_fn, "event_generation_done");

        let is_null = self
            .builder
            .build_is_null(value_ptr, "event_generation_is_null")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        self.builder
            .build_conditional_branch(is_null, missing_block, present_block)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        self.builder.position_at_end(present_block);
        let generation = self
            .builder
            .build_load(self.context.i64_type(), value_ptr, "event_generation")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
            .into_int_value();
        self.builder
            .build_unconditional_branch(done_block)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let present_end = self.current_insert_block("finish event generation present block")?;

        self.builder.position_at_end(missing_block);
        self.builder
            .build_unconditional_branch(done_block)
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let missing_end = self.current_insert_block("finish event generation missing block")?;

        self.builder.position_at_end(done_block);
        let generation_phi = self
            .builder
            .build_phi(self.context.i64_type(), "event_generation_phi")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        generation_phi.add_incoming(&[
            (&generation, present_end),
            (&self.context.i64_type().const_zero(), missing_end),
        ]);
        Ok(generation_phi.as_basic_value().into_int_value())
    }

    /// Lookup map value pointer for a given map name and u32 key constant.
    pub fn lookup_percpu_value_ptr(
        &mut self,
        map_name: &str,
        key_const: u32,
    ) -> Result<PointerValue<'ctx>> {
        let ptr_ty = self.context.ptr_type(AddressSpace::default());
        let i32_ty = self.context.i32_type();
        let map_global = self
            .map_manager
            .get_map(&self.module, map_name)
            .map_err(|e| CodeGenError::LLVMError(format!("Map not found {map_name}: {e}")))?;
        let map_ptr = self
            .builder
            .build_bit_cast(map_global, ptr_ty, "map_ptr")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        // Prepare stack key in the entry-block alloca (reuse pm_key's first i32 slot)
        let key_arr_ty = i32_ty.array_type(4);
        let key_alloca = self.pm_key_alloca.ok_or_else(|| {
            CodeGenError::LLVMError("pm_key not allocated in entry block".to_string())
        })?;
        let zero = i32_ty.const_zero();
        // SAFETY: key_alloca is the [4 x i32] pm_key stack slot and [0, 0]
        // addresses the first key element.
        let base_i32_ptr = unsafe {
            self.builder
                .build_gep(key_arr_ty, key_alloca, &[zero, zero], "percpu_key_i32_ptr")
                .map_err(|e| CodeGenError::LLVMError(e.to_string()))?
        };
        self.builder
            .build_store(base_i32_ptr, i32_ty.const_int(key_const as u64, false))
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;
        let key_ptr = self
            .builder
            .build_bit_cast(base_i32_ptr, ptr_ty, "key_ptr")
            .map_err(|e| CodeGenError::LLVMError(e.to_string()))?;

        // long bpf_map_lookup_elem(void *map, const void *key) -> void *
        let ret = self.create_bpf_helper_call(
            BPF_FUNC_map_lookup_elem as u64,
            &[map_ptr, key_ptr],
            ptr_ty.into(),
            "map_lookup_elem",
        )?;
        let val_ptr = if let BasicValueEnum::PointerValue(p) = ret {
            p
        } else {
            return Err(CodeGenError::LLVMError(
                "map_lookup_elem did not return pointer".to_string(),
            ));
        };
        Ok(val_ptr)
    }

    /// Create perf event output using bpf_perf_event_output (internal implementation)
    fn create_perf_event_output_internal(
        &mut self,
        data: PointerValue<'ctx>,
        size: u64,
    ) -> Result<()> {
        let size_val = self.context.i64_type().const_int(size, false);
        self.create_perf_event_output_dynamic(data, size_val)
    }

    /// Create perf event output with dynamic size (IntValue)
    pub fn create_perf_event_output_dynamic(
        &mut self,
        data: PointerValue<'ctx>,
        size: IntValue<'ctx>,
    ) -> Result<()> {
        let i64_type = self.context.i64_type();

        // Get the current pt_regs pointer (first argument to eBPF program)
        let ctx_param = self
            .builder
            .get_insert_block()
            .and_then(|bb| bb.get_parent())
            .and_then(|func| func.get_first_param())
            .ok_or_else(|| {
                CodeGenError::LLVMError("Failed to get context parameter".to_string())
            })?;

        // Get perf event array map
        let events_global = self
            .map_manager
            .get_perf_map(&self.module, "events")
            .map_err(|e| {
                CodeGenError::MemoryAccessError(format!("Failed to get perf event map: {e}"))
            })?;

        // Arguments: ctx, map, flags, data, size
        // flags = BPF_F_CURRENT_CPU (0xFFFFFFFF) means use current CPU
        let args = [
            ctx_param,
            events_global.into(),
            i64_type.const_int(0xFFFFFFFF_u64, false).into(), // BPF_F_CURRENT_CPU
            data.into(),
            size.into(),
        ];

        let result = self.create_bpf_helper_call(
            BPF_FUNC_perf_event_output as u64,
            &args,
            i64_type.into(),
            "perf_event_output",
        )?;
        let BasicValueEnum::IntValue(result) = result else {
            return Err(CodeGenError::LLVMError(
                "bpf_perf_event_output did not return integer".to_string(),
            ));
        };
        self.record_event_output_loss_on_error(result)?;

        Ok(())
    }
}

#[cfg(test)]
mod architecture_tests {
    use super::*;
    use ghostscope_platform::ProbeRegister;
    use inkwell::values::{AnyValue, BasicValue};

    #[test]
    fn comparison_buffers_are_initialized_reused_and_function_local() {
        let context = inkwell::context::Context::create();
        let options = crate::CompileOptions::default();
        let mut ctx = EbpfContext::new(&context, "buffers", Some(0), &options).unwrap();
        let mut previous = None;
        for name in ["probe_a", "probe_b"] {
            ctx.create_basic_ebpf_function(name).unwrap();
            let function = ctx.current_function("test").unwrap();
            let entry = function.get_first_basic_block().unwrap();
            let body = context.append_basic_block(function, "body");
            ctx.builder.build_unconditional_branch(body).unwrap();
            ctx.builder.position_at_end(body);
            let (_, a) = ctx.get_or_create_i8_buffer(64, "_gs_bi_memcmp_a").unwrap();
            let (_, b) = ctx.get_or_create_i8_buffer(64, "_gs_bi_memcmp_b").unwrap();
            assert_ne!(a, b);
            assert_eq!(a.as_instruction_value().unwrap().get_parent(), Some(entry));
            assert_eq!(
                a,
                ctx.get_or_create_i8_buffer(64, "_gs_bi_memcmp_a")
                    .unwrap()
                    .1
            );
            assert_ne!(
                a,
                ctx.get_or_create_i8_buffer(8, "_gs_bi_memcmp_a").unwrap().1
            );
            if let Some(old) = previous {
                assert_ne!(a, old);
            }
            previous = Some(a);
            // Missing offsets produce zero-sized reads. The destination must
            // still be fully initialized before consumers inspect its bytes.
            let missing = RuntimeAddress {
                unavailable_status:
                    ghostscope_protocol::trace_event::VariableStatus::OffsetsUnavailable,
                value: context.i64_type().const_zero(),
                offsets_found: context.bool_type().const_zero(),
            };
            ctx.read_user_cstr_into_buffer(missing, 16, "_gs_strbuf")
                .unwrap();
            ctx.read_user_bytes_into_buffer(missing, 16, "_gs_arrbuf")
                .unwrap();
            ctx.builder
                .build_return(Some(&context.i32_type().const_zero()))
                .unwrap();
            let body_ir = std::iter::successors(body.get_first_instruction(), |inst| {
                inst.get_next_instruction()
            })
            .map(|inst| inst.print_to_string().to_string())
            .collect::<String>();
            assert_eq!(
                body_ir.matches("store [64 x i8] zeroinitializer").count(),
                3
            );
            assert_eq!(
                body_ir.matches("store [16 x i8] zeroinitializer").count(),
                2
            );
        }
        ctx.map_manager
            .create_event_loss_counter_map(
                &ctx.module,
                &ctx.di_builder,
                &ctx.compile_unit,
                "event_loss_counters",
                1,
            )
            .unwrap();
        ctx.finalize_comparison_buffers().unwrap();
        ctx.module.verify().unwrap();
        for name in ["probe_a", "probe_b"] {
            let ir = ctx
                .module
                .get_function(name)
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(!ir.contains("alloca [64 x i8]") && !ir.contains("alloca [16 x i8]"));
            assert!(ir.contains("comparison_acquire") && ir.contains("comparison_release"));
        }
        for global in ctx.module.get_globals() {
            let name = global.get_name().to_str().unwrap();
            assert!(
                !name.starts_with("_gs_bi_")
                    && !name.starts_with("_gs_strbuf")
                    && !name.starts_with("_gs_arrbuf")
            );
        }
    }

    #[test]
    fn event_scratch_is_local_to_each_generated_function() {
        let context = inkwell::context::Context::create();
        let options = crate::CompileOptions::default();
        let mut ctx = EbpfContext::new(&context, "event_scratch", Some(0), &options).unwrap();
        let mut previous_slots = None;
        for name in ["main_probe", "tail_program"] {
            ctx.create_basic_ebpf_function(name).unwrap();
            let function = ctx.current_function("test").unwrap();
            let entry = function.get_first_basic_block().unwrap();
            let body = context.append_basic_block(function, "body");
            ctx.builder.build_unconditional_branch(body).unwrap();
            ctx.builder.position_at_end(body);

            // Discover scratch after entry is terminated: allocations and initial
            // stores must still dominate their uses, including in another program.
            ctx.mark_any_fail().unwrap();
            ctx.mark_any_success().unwrap();
            ctx.reset_condition_error().unwrap();
            ctx.condition_context_active = true;
            ctx.set_condition_error_if_unset(1).unwrap();
            ctx.set_condition_error_addr_if_unset(context.i64_type().const_int(123, false))
                .unwrap();
            ctx.or_condition_error_flags(context.i8_type().const_int(1, false))
                .unwrap();
            ctx.build_condition_error_predicate().unwrap();
            let slots = [
                ctx.get_or_create_flag_slot("_gs_any_fail").unwrap(),
                ctx.get_or_create_flag_slot("_gs_any_success").unwrap(),
                ctx.get_or_create_cond_error_slot().unwrap(),
                ctx.get_or_create_cond_error_addr_slot().unwrap(),
                ctx.get_or_create_cond_error_flags_slot().unwrap(),
                ctx.get_probe_read_scratch_buffer(8, "first").unwrap(),
            ];
            assert_eq!(
                slots[5],
                ctx.get_probe_read_scratch_buffer(8, "second").unwrap()
            );
            for slot in slots {
                assert_eq!(
                    slot.as_instruction_value().unwrap().get_parent(),
                    Some(entry)
                );
            }
            if let Some(previous) = previous_slots {
                for (current, previous) in slots.iter().zip(previous) {
                    assert_ne!(*current, previous);
                }
            }
            previous_slots = Some(slots);
            assert_eq!(ctx.builder.get_insert_block(), Some(body));
            ctx.builder
                .build_return(Some(&context.i32_type().const_zero()))
                .unwrap();
        }
        ctx.module.verify().unwrap();
        assert_eq!(ctx.module.get_globals().count(), 0);
    }

    #[test]
    fn scalar_reads_never_use_shared_globals() {
        for with_map_key in [false, true] {
            let context = inkwell::context::Context::create();
            let options = crate::CompileOptions::default();
            let mut ctx = EbpfContext::new(&context, "scalar_scratch", Some(0), &options).unwrap();
            ctx.create_basic_ebpf_function("probe").unwrap();
            if with_map_key {
                ctx.__test_alloc_pm_key().unwrap();
            }
            for size in [
                MemoryAccessSize::U8,
                MemoryAccessSize::U16,
                MemoryAccessSize::U32,
                MemoryAccessSize::U64,
            ] {
                for found in [true, false] {
                    let address = RuntimeAddress::with_offsets_found(
                        context.i64_type().const_int(0x1000, false),
                        context.bool_type().const_int(u64::from(found), false),
                    );
                    ctx.generate_memory_read(address, size, None).unwrap();
                }
            }
            ctx.builder
                .build_return(Some(&context.i32_type().const_zero()))
                .unwrap();
            ctx.module.verify().unwrap();
            assert_eq!(ctx.module.get_globals().count(), 0);
            let ir = ctx.module.print_to_string().to_string();
            // There is one aligned fallback slot even with repeated mixed-width reads.
            assert_eq!(ir.matches("alloca i64").count(), 1, "{ir}");
            assert!(ir.contains("alloca i64, align 8"), "{ir}");
        }
    }

    #[test]
    fn probe_pc_and_sp_use_context_slots_not_assumed_dwarf_numbers() {
        let context = inkwell::context::Context::create();
        let options = crate::CompileOptions::default();
        let mut ctx = EbpfContext::new(&context, "probe_registers", Some(0), &options).unwrap();
        ctx.create_basic_ebpf_function("probe_registers").unwrap();
        let regs = ctx.get_pt_regs_parameter().unwrap();
        ctx.load_probe_register(ProbeRegister::Pc, regs).unwrap();
        ctx.load_probe_register(ProbeRegister::Sp, regs).unwrap();
        ctx.builder
            .build_return(Some(&context.i32_type().const_zero()))
            .unwrap();
        let ir = ctx.module.print_to_string().to_string();
        let (pc, sp) = if cfg!(target_arch = "aarch64") {
            (32, 31)
        } else {
            (16, 19)
        };
        assert!(ir.contains(&format!("i64 {pc}")), "{ir}");
        assert!(ir.contains(&format!("i64 {sp}")), "{ir}");
    }
}
