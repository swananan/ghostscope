//! Pure descriptor arithmetic shared by bounded capture and element access.
use super::context::{CodeGenError, EbpfContext, PrintAccessStatus, Result, RuntimeAddress};
use ghostscope_dwarf::MemoryAccessSize;
fn error(e: inkwell::builder::BuilderError) -> CodeGenError {
    CodeGenError::Builder(e.to_string())
}
use ghostscope_protocol::trace_event::VariableStatus;
use inkwell::{
    values::{IntValue, PointerValue},
    IntPredicate,
};

impl<'ctx> EbpfContext<'ctx, '_> {
    pub(super) fn checked_pointer_range(
        &self,
        start: IntValue<'ctx>,
        end: IntValue<'ctx>,
        capacity: IntValue<'ctx>,
        stride: u64,
    ) -> Result<(IntValue<'ctx>, IntValue<'ctx>)> {
        if stride == 0 {
            return Err(CodeGenError::TypeError(
                "zero container element stride".into(),
            ));
        }
        let ty = self.context.i64_type();
        let unit = ty.const_int(stride, false);
        let zero = ty.const_zero();
        let b = &self.builder;
        let error = |e: inkwell::builder::BuilderError| CodeGenError::Builder(e.to_string());
        let allocated = b
            .build_int_compare(IntPredicate::NE, start, zero, "range_has_storage")
            .map_err(error)?;
        let empty = b
            .build_int_compare(IntPredicate::EQ, capacity, zero, "range_empty")
            .map_err(error)?;
        let mut valid = b
            .build_or(allocated, empty, "range_storage_ok")
            .map_err(error)?;
        for (a, z) in [(start, end), (end, capacity)] {
            let ordered = b
                .build_int_compare(IntPredicate::ULE, a, z, "range_ordered")
                .map_err(error)?;
            let delta = b.build_int_sub(z, a, "range_delta").map_err(error)?;
            let remainder = b
                .build_int_unsigned_rem(delta, unit, "range_remainder")
                .map_err(error)?;
            let aligned = b
                .build_int_compare(IntPredicate::EQ, remainder, zero, "range_whole_elements")
                .map_err(error)?;
            let ok = b
                .build_and(ordered, aligned, "range_segment_ok")
                .map_err(error)?;
            valid = b.build_and(valid, ok, "range_valid").map_err(error)?;
        }
        let length = b
            .build_int_sub(end, start, "range_length_bytes")
            .map_err(error)?;
        let count = b
            .build_int_unsigned_div(length, unit, "range_count")
            .map_err(error)?;
        Ok((count, valid))
    }

    pub(super) fn metadata_read(
        &mut self,
        base: RuntimeAddress<'ctx>,
        offset: u64,
        width: MemoryAccessSize,
        status: Option<PointerValue<'ctx>>,
    ) -> Result<RuntimeAddress<'ctx>> {
        let addr = self
            .builder
            .build_int_add(
                base.value,
                self.context.i64_type().const_int(offset, false),
                "metadata_member",
            )
            .map_err(error)?;
        let result = self.generate_memory_read_with_diagnostics(
            base.with_value(addr),
            width,
            status,
            "metadata",
        )?;
        let ready = self
            .builder
            .build_not(result.combined_fail, "metadata_ok")
            .map_err(error)?;
        Ok(RuntimeAddress {
            value: result.value.into_int_value(),
            offsets_found: ready,
            unavailable_status: VariableStatus::AccessError,
        })
    }

    /// The validated low bit selects heap storage. For a short string
    /// the other seven bits of the first byte count inline characters.
    pub(super) fn libcxx_string(
        &mut self,
        base: RuntimeAddress<'ctx>,
        status: Option<PointerValue<'ctx>>,
    ) -> Result<(RuntimeAddress<'ctx>, IntValue<'ctx>)> {
        let ty = self.context.i64_type();
        let k = |n| ty.const_int(n, false);
        let tag = self.metadata_read(base, 0, MemoryAccessSize::U64, status)?;
        let b = &self.builder;
        let flag = b.build_and(tag.value, k(1), "string_tag").map_err(error)?;
        let long = b
            .build_int_compare(IntPredicate::NE, flag, k(0), "long_string")
            .map_err(error)?;
        let inline = b
            .build_int_add(base.value, k(1), "short_data")
            .map_err(error)?;
        let byte = b
            .build_and(tag.value, k(255), "short_header")
            .map_err(error)?;
        let small = b
            .build_right_shift(byte, k(1), false, "short_size")
            .map_err(error)?;
        let fits = b
            .build_int_compare(IntPredicate::ULE, small, k(22), "short_fits")
            .map_err(error)?;
        let short_ok = b
            .build_and(tag.offsets_found, fits, "short_valid")
            .map_err(error)?;
        let func = self.current_function("decode libc++ string")?;
        let heap = self.context.append_basic_block(func, "string_heap");
        let done = self.context.append_basic_block(func, "string_ready");
        let before = self.current_insert_block("short string")?;
        b.build_conditional_branch(long, heap, done)
            .map_err(error)?;
        b.position_at_end(heap);
        let length = self.metadata_read(base, 8, MemoryAccessSize::U64, status)?;
        let data = self.metadata_read(base, 16, MemoryAccessSize::U64, status)?;
        let b = &self.builder;
        // The allocation count includes a trailing NUL. Its low bit is
        // reserved for the tag in this layout.
        let cap = b
            .build_and(tag.value, k(!1), "heap_allocation")
            .map_err(error)?;
        let room = b.build_not(data.value, "heap_room").map_err(error)?;
        let mut valid = tag.offsets_found;
        for check in [
            length.offsets_found,
            data.offsets_found,
            b.build_int_compare(IntPredicate::NE, data.value, k(0), "heap_present")
                .map_err(error)?,
            b.build_int_compare(IntPredicate::ULT, length.value, cap, "heap_length_ok")
                .map_err(error)?,
            b.build_int_compare(IntPredicate::ULE, cap, room, "heap_fits")
                .map_err(error)?,
        ] {
            valid = b.build_and(valid, check, "heap_valid").map_err(error)?;
        }
        let after = self.current_insert_block("long string")?;
        b.build_unconditional_branch(done).map_err(error)?;
        b.position_at_end(done);
        let select = |short: IntValue<'ctx>, long: IntValue<'ctx>, name| {
            let phi = b.build_phi(short.get_type(), name).map_err(error)?;
            phi.add_incoming(&[(&short, before), (&long, after)]);
            Ok::<_, CodeGenError>(phi.as_basic_value().into_int_value())
        };
        let address = RuntimeAddress {
            value: select(inline, data.value, "string_data")?,
            offsets_found: select(short_ok, valid, "string_valid")?,
            unavailable_status: VariableStatus::AccessError,
        };
        Ok((address, select(small, length.value, "string_size")?))
    }

    pub(super) fn split_sequence(
        &mut self,
        plan: &ghostscope_dwarf::VariableReadPlan,
        layout: ghostscope_dwarf::SequenceLayout,
        pc: u64,
        status: Option<PointerValue<'ctx>>,
    ) -> Result<(RuntimeAddress<'ctx>, IntValue<'ctx>)> {
        use ghostscope_dwarf::{SequenceExtent, VariableMaterialization};
        let desc = self.variable_read_plan_to_materialization(plan.clone(), pc)?;
        let (VariableMaterialization::Composite { pieces }, SequenceExtent::Count(length)) =
            (&desc.materialization, layout.extent)
        else {
            return Err(CodeGenError::DwarfError(
                "unsupported split sequence layout".into(),
            ));
        };
        if layout.inline || length == layout.data {
            return Err(CodeGenError::DwarfError("invalid split descriptor".into()));
        }
        let hint = Self::module_path_for_offsets(plan.module_path.as_deref())?;
        let slot = if let Some(slot) = status {
            slot
        } else {
            self.store_flag_value("_gs_split_meta", 0)?;
            self.get_or_create_flag_slot("_gs_split_meta")?
        };
        let mut read = |offset| {
            let piece = pieces
                .iter()
                .find(|p| p.byte_offset as u64 == offset && p.byte_size == 8)
                .ok_or_else(|| {
                    CodeGenError::DwarfError(format!(
                        "missing complete descriptor word at offset {offset}"
                    ))
                })?;
            self.load_piece_value(piece, &plan.name, Some(slot), hint.as_deref())
        };
        let start = read(layout.data)?;
        let count = read(length)?;
        let state = self
            .builder
            .build_load(self.context.i8_type(), slot, "descriptor_status")
            .map_err(error)?
            .into_int_value();
        let ready = self
            .builder
            .build_int_compare(
                IntPredicate::EQ,
                state,
                self.context.i8_type().const_zero(),
                "descriptor_ok",
            )
            .map_err(error)?;
        Ok((self.checked_result(start, ready, status)?, count))
    }

    pub(super) fn sequence_access(
        &mut self,
        base: RuntimeAddress<'ctx>,
        layout: ghostscope_dwarf::SequenceLayout,
        op: crate::sema::SequenceOp,
        index: Option<IntValue<'ctx>>,
        status: Option<PointerValue<'ctx>>,
        split_length: Option<IntValue<'ctx>>,
    ) -> Result<RuntimeAddress<'ctx>> {
        use crate::sema::SequenceOp;
        use ghostscope_dwarf::SequenceExtent;
        let ty = self.context.i64_type();
        let k = |n| ty.const_int(n, false);
        let (start, resolved_length) = if layout.extent == SequenceExtent::LibcxxString {
            let (start, len) = self.libcxx_string(base, status)?;
            (start, Some(len))
        } else if split_length.is_some() {
            (base, split_length)
        } else if layout.inline {
            (
                base.with_value(
                    self.builder
                        .build_int_add(base.value, k(layout.data), "inline_data")
                        .map_err(error)?,
                ),
                None,
            )
        } else {
            (
                self.metadata_read(base, layout.data, MemoryAccessSize::U64, status)?,
                None,
            )
        };
        let stride = k(layout.stride);
        let mut ready = start.offsets_found;
        let mut ring = None;
        let (count, capacity) = match layout.extent {
            SequenceExtent::End { end, capacity } => {
                let end = self.metadata_read(base, end, MemoryAccessSize::U64, status)?;
                let cap = self.metadata_read(base, capacity, MemoryAccessSize::U64, status)?;
                let (count, valid) =
                    self.checked_pointer_range(start.value, end.value, cap.value, layout.stride)?;
                for check in [valid, end.offsets_found, cap.offsets_found] {
                    ready = self
                        .builder
                        .build_and(ready, check, "sequence_valid")
                        .map_err(error)?
                }
                let bytes = self
                    .builder
                    .build_int_sub(cap.value, start.value, "capacity_bytes")
                    .map_err(error)?;
                (
                    count,
                    self.builder
                        .build_int_unsigned_div(bytes, stride, "capacity")
                        .map_err(error)?,
                )
            }
            extent => {
                let mut word = |offset| {
                    let read = self.metadata_read(base, offset, MemoryAccessSize::U64, status)?;
                    ready = self
                        .builder
                        .build_and(ready, read.offsets_found, "metadata_available")
                        .map_err(error)?;
                    Ok::<_, CodeGenError>(read.value)
                };
                let count = match extent {
                    SequenceExtent::LibcxxString => resolved_length.expect("decoded string"),
                    SequenceExtent::Count(offset) => match resolved_length {
                        Some(length) => length,
                        None => word(offset)?,
                    },
                    SequenceExtent::Buffer { length: offset, .. }
                    | SequenceExtent::Ring { length: offset, .. } => word(offset)?,
                    SequenceExtent::Fixed(n) => k(n),
                    SequenceExtent::End { .. } => unreachable!(),
                };
                let capacity = match extent {
                    SequenceExtent::Buffer { .. } | SequenceExtent::Ring { .. }
                        if layout.stride == 0 =>
                    {
                        k(u64::MAX)
                    }
                    SequenceExtent::Buffer { capacity, .. } => word(capacity)?,
                    SequenceExtent::Ring {
                        start, capacity, ..
                    } => {
                        ring = Some(word(start)?);
                        word(capacity)?
                    }
                    _ => count,
                };
                if layout.stride == 0 {
                    let value = match op {
                        SequenceOp::Len => count,
                        SequenceOp::Empty => self.is_zero(count)?,
                        SequenceOp::Capacity => capacity,
                        _ => return Err(CodeGenError::TypeError("zero element stride".into())),
                    };
                    return self.checked_result(value, ready, status);
                }
                let b = &self.builder;
                let room = b.build_not(start.value, "bytes_available").map_err(error)?;
                let max = b
                    .build_int_unsigned_div(room, stride, "max_count")
                    .map_err(error)?;
                let fits = b
                    .build_int_compare(IntPredicate::ULE, capacity, max, "size_fits")
                    .map_err(error)?;
                let empty = b
                    .build_int_compare(IntPredicate::EQ, count, k(0), "sequence_empty")
                    .map_err(error)?;
                let allocated = b
                    .build_int_compare(IntPredicate::NE, start.value, k(0), "sequence_allocated")
                    .map_err(error)?;
                let valid = b.build_or(empty, allocated, "storage_ok").map_err(error)?;
                let bounded = b
                    .build_int_compare(IntPredicate::ULE, count, capacity, "length_within_capacity")
                    .map_err(error)?;
                if let Some(head) = ring {
                    let inside = b
                        .build_int_compare(IntPredicate::ULT, head, capacity, "valid_head")
                        .map_err(error)?;
                    let no_storage = b
                        .build_int_compare(IntPredicate::EQ, head, k(0), "zero_head")
                        .map_err(error)?;
                    let head_ok = b
                        .build_or(inside, no_storage, "head_in_ring")
                        .map_err(error)?;
                    ready = b.build_and(ready, head_ok, "ring_valid").map_err(error)?;
                }
                for check in [fits, valid, bounded] {
                    ready = b.build_and(ready, check, "span_valid").map_err(error)?
                }
                (count, capacity)
            }
        };
        let b = &self.builder;
        let value = match op {
            SequenceOp::Index(_) | SequenceOp::Last => {
                let index = if let Some(i) = index {
                    i
                } else {
                    b.build_int_sub(count, k(1), "last_index").map_err(error)?
                };
                let within = b
                    .build_int_compare(IntPredicate::ULT, index, count, "in_bounds")
                    .map_err(error)?;
                ready = b.build_and(ready, within, "element_ok").map_err(error)?;
                let index = if let Some(head) = ring {
                    // Subtract before wrapping to avoid overflow in head + index.
                    let until_end = b
                        .build_int_sub(capacity, head, "before_wrap")
                        .map_err(error)?;
                    let wraps = b
                        .build_int_compare(IntPredicate::UGE, index, until_end, "wraps")
                        .map_err(error)?;
                    let wrapped = b
                        .build_int_sub(index, until_end, "wrapped")
                        .map_err(error)?;
                    let direct = b.build_int_add(head, index, "direct").map_err(error)?;
                    b.build_select(wraps, wrapped, direct, "ring_index")
                        .map_err(error)?
                        .into_int_value()
                } else {
                    index
                };
                let delta = b
                    .build_int_mul(index, stride, "element_offset")
                    .map_err(error)?;
                b.build_int_add(start.value, delta, "element_address")
                    .map_err(error)?
            }
            SequenceOp::Empty => self.is_zero(count)?,
            SequenceOp::Len => count,
            // Zero-sized inline arrays have only placeholder storage. A
            // zero-length span, in contrast, retains its supplied pointer.
            SequenceOp::Data if layout.inline && layout.extent == SequenceExtent::Fixed(0) => k(0),
            SequenceOp::Data => start.value,
            SequenceOp::Capacity => capacity,
        };
        self.checked_result(value, ready, status)
    }

    pub(super) fn is_zero(&self, value: IntValue<'ctx>) -> Result<IntValue<'ctx>> {
        let zero = self
            .builder
            .build_int_compare(
                IntPredicate::EQ,
                value,
                value.get_type().const_zero(),
                "is_zero",
            )
            .map_err(error)?;
        self.builder
            .build_int_z_extend(zero, self.context.i64_type(), "zero_value")
            .map_err(error)
    }

    pub(super) fn inspect(
        &mut self,
        base: RuntimeAddress<'ctx>,
        op: crate::sema::Inspection,
        status: Option<PointerValue<'ctx>>,
    ) -> Result<RuntimeAddress<'ctx>> {
        use crate::sema::Inspection;
        let ty = self.context.i64_type();
        match op {
            Inspection::Pointer(offset) => {
                let pointer = self.metadata_read(base, offset, MemoryAccessSize::U64, status)?;
                self.checked_result(pointer.value, pointer.offsets_found, status)
            }
            Inspection::Count {
                offset,
                subtract,
                empty,
            } => {
                let read = self.metadata_read(base, offset, MemoryAccessSize::U64, status)?;
                let implicit = ty.const_int(subtract, false);
                let valid = self
                    .builder
                    .build_int_compare(IntPredicate::UGE, read.value, implicit, "valid_count")
                    .map_err(error)?;
                let ready = self
                    .builder
                    .build_and(read.offsets_found, valid, "read_count")
                    .map_err(error)?;
                let value = self
                    .builder
                    .build_int_sub(read.value, implicit, "public_count")
                    .map_err(error)?;
                let value = if empty { self.is_zero(value)? } else { value };
                self.checked_result(value, ready, status)
            }
            Inspection::Flag(offset) => {
                let read = self.metadata_read(base, offset, MemoryAccessSize::U8, status)?;
                let flag = self
                    .builder
                    .build_int_compare(
                        IntPredicate::ULE,
                        read.value,
                        ty.const_int(1, false),
                        "valid_flag",
                    )
                    .map_err(error)?;
                let valid = self
                    .builder
                    .build_and(read.offsets_found, flag, "flag_ok")
                    .map_err(error)?;
                self.checked_result(read.value, valid, status)
            }
            Inspection::VariantIndex { offset, valueless } => {
                // index() returns size_t(-1) for a valueless variant. Only
                // the sentinel widens to all ones, not other high-bit tags.
                let read = self.metadata_read(base, offset, MemoryAccessSize::U8, status)?;
                let empty = self
                    .builder
                    .build_int_compare(
                        IntPredicate::EQ,
                        read.value,
                        ty.const_int(valueless.into(), false),
                        "valueless",
                    )
                    .map_err(error)?;
                let index = self
                    .builder
                    .build_select(empty, ty.const_all_ones(), read.value, "variant_index")
                    .map_err(error)?
                    .into_int_value();
                self.checked_result(index, read.offsets_found, status)
            }
            Inspection::StrongCount {
                control,
                count,
                expired,
            } => {
                let block = self.metadata_read(base, control, MemoryAccessSize::U64, status)?;
                let func = self.current_function("read owner count")?;
                let present = self.context.append_basic_block(func, "has_control");
                let done = self.context.append_basic_block(func, "count_done");
                let before = self
                    .builder
                    .get_insert_block()
                    .ok_or_else(|| CodeGenError::Builder("missing count block".into()))?;
                let allocated = self
                    .builder
                    .build_int_compare(IntPredicate::NE, block.value, ty.const_zero(), "allocated")
                    .map_err(error)?;
                self.builder
                    .build_conditional_branch(allocated, present, done)
                    .map_err(error)?;
                self.builder.position_at_end(present);
                let read = self.metadata_read(block, count, MemoryAccessSize::U32, status)?;
                let after = self
                    .builder
                    .get_insert_block()
                    .ok_or_else(|| CodeGenError::Builder("missing count read".into()))?;
                self.builder
                    .build_unconditional_branch(done)
                    .map_err(error)?;
                self.builder.position_at_end(done);
                let value = self.builder.build_phi(ty, "strong_count").map_err(error)?;
                value.add_incoming(&[(&ty.const_zero(), before), (&read.value, after)]);
                let ready = self
                    .builder
                    .build_phi(self.context.bool_type(), "count_ok")
                    .map_err(error)?;
                ready.add_incoming(&[(&block.offsets_found, before), (&read.offsets_found, after)]);
                let count = value.as_basic_value().into_int_value();
                self.checked_result(
                    if expired { self.is_zero(count)? } else { count },
                    ready.as_basic_value().into_int_value(),
                    status,
                )
            }
        }
    }

    pub(super) fn record_print_access(
        &mut self,
        ready: IntValue<'ctx>,
        failure: VariableStatus,
    ) -> Result<()> {
        if ready.get_zero_extended_constant() == Some(1) {
            return Ok(());
        }
        let slot = match self.print_access_status {
            PrintAccessStatus::Pending => {
                let slot = self.get_or_create_flag_slot("_gs_print_access")?;
                self.print_access_status = PrintAccessStatus::Capturing(slot);
                slot
            }
            PrintAccessStatus::Capturing(slot) => slot,
            PrintAccessStatus::Inactive => return Ok(()),
        };
        self.record_failed_access(slot, ready, failure)
    }

    fn record_failed_access(
        &self,
        slot: PointerValue<'ctx>,
        ready: IntValue<'ctx>,
        failure: VariableStatus,
    ) -> Result<()> {
        let b = &self.builder;
        let byte = self.context.i8_type();
        let old = b
            .build_load(byte, slot, "range_prior_status")
            .map_err(error)?
            .into_int_value();
        let clean = b
            .build_int_compare(IntPredicate::EQ, old, byte.const_zero(), "range_clean")
            .map_err(error)?;
        let failed = b.build_not(ready, "range_failure").map_err(error)?;
        let first = b
            .build_and(clean, failed, "range_first_failure")
            .map_err(error)?;
        let next = b
            .build_select(
                first,
                byte.const_int(failure as u64, false),
                old,
                "range_status",
            )
            .map_err(error)?;
        b.build_store(slot, next).map_err(error)?;
        Ok(())
    }

    pub(super) fn checked_result(
        &mut self,
        value: IntValue<'ctx>,
        ready: IntValue<'ctx>,
        status: Option<PointerValue<'ctx>>,
    ) -> Result<RuntimeAddress<'ctx>> {
        // A condition error produces an ExprError diagnostic. The print
        // argument still needs its own status, even on that same path.
        self.record_print_access(ready, VariableStatus::AccessError)?;
        if let Some(slot) = status {
            self.record_failed_access(slot, ready, VariableStatus::AccessError)?;
        }
        let ty = self.context.i64_type();
        let b = &self.builder;
        let value = b
            .build_select(ready, value, ty.const_zero(), "range_checked_address")
            .map_err(error)?
            .into_int_value();
        Ok(RuntimeAddress {
            value,
            offsets_found: ready,
            unavailable_status: VariableStatus::AccessError,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_require_ordered_whole_elements_and_consistent_storage() {
        let context = inkwell::context::Context::create();
        let options = crate::CompileOptions::default();
        let mut ctx = EbpfContext::new(&context, "range", Some(0), &options).unwrap();
        ctx.create_basic_ebpf_function("probe").unwrap();
        let int = |n| context.i64_type().const_int(n, false);
        for (start, end, capacity, expected) in [
            (0, 0, 0, Some(0)),
            (16, 16, 24, Some(0)),
            (16, 24, 28, Some(2)),
            (0, 0, 4, None),
            (0, 4, 4, None),
            (24, 16, 28, None),
            (16, 28, 24, None),
            (16, 18, 24, None),
            (16, 20, 22, None),
            (u64::MAX - 3, 0, 4, None),
        ] {
            let (count, valid) = ctx
                .checked_pointer_range(int(start), int(end), int(capacity), 4)
                .unwrap();
            assert_eq!(
                valid.get_zero_extended_constant(),
                Some(u64::from(expected.is_some()))
            );
            if expected.is_some() {
                assert_eq!(count.get_zero_extended_constant(), expected);
            }
        }
        assert!(ctx
            .checked_pointer_range(int(0), int(0), int(0), 0)
            .is_err());
    }
}
