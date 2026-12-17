//! Pure descriptor arithmetic shared by bounded capture and element access.
use super::context::{CodeGenError, EbpfContext, Result, RuntimeAddress};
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

    pub(super) fn checked_element_address(
        &mut self,
        base: RuntimeAddress<'ctx>,
        layout: ghostscope_dwarf::PointerRangeLayout,
        index: IntValue<'ctx>,
        status: Option<PointerValue<'ctx>>,
    ) -> Result<RuntimeAddress<'ctx>> {
        let ty = self.context.i64_type();
        let error = |e: inkwell::builder::BuilderError| CodeGenError::Builder(e.to_string());
        let mut readable = base.offsets_found;
        let mut read = |offset, name| {
            let addr = self
                .builder
                .build_int_add(base.value, ty.const_int(offset, false), name)
                .map_err(error)?;
            let result = self.generate_memory_read_with_diagnostics(
                base.with_value(addr),
                ghostscope_dwarf::MemoryAccessSize::U64,
                status,
                name,
            )?;
            let ok = self
                .builder
                .build_not(result.combined_fail, "range_read_ok")
                .map_err(error)?;
            readable = self
                .builder
                .build_and(readable, ok, "range_readable")
                .map_err(error)?;
            Ok::<_, CodeGenError>(result.value.into_int_value())
        };
        let start = read(layout.start, "range_start")?;
        let end = read(layout.end, "range_end")?;
        let cap = read(layout.capacity, "range_capacity")?;
        let (count, valid) = self.checked_pointer_range(start, end, cap, layout.stride)?;
        let b = &self.builder;
        // A signed negative index becomes an out-of-range unsigned index.
        let within = b
            .build_int_compare(IntPredicate::ULT, index, count, "range_in_bounds")
            .map_err(error)?;
        let allowed = b.build_and(valid, within, "range_allowed").map_err(error)?;
        let ready = b
            .build_and(readable, allowed, "range_ready")
            .map_err(error)?;
        let delta = b
            .build_int_mul(index, ty.const_int(layout.stride, false), "range_offset")
            .map_err(error)?;
        let value = b
            .build_int_add(start, delta, "range_address")
            .map_err(error)?;
        let value = b
            .build_select(ready, value, ty.const_zero(), "range_checked_address")
            .map_err(error)?
            .into_int_value();
        if let Some(slot) = status {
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
                    byte.const_int(VariableStatus::AccessError as u64, false),
                    old,
                    "range_status",
                )
                .map_err(error)?;
            b.build_store(slot, next).map_err(error)?;
        }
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
