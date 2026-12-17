//! Bounded sequence operations on pointer tables and linked storage.
use super::context::{CodeGenError, EbpfContext, Result, RuntimeAddress};
use crate::sema::SequenceOp;
use ghostscope_dwarf::{MemoryAccessSize, Traversal, TraversalLayout};
use inkwell::{
    values::{IntValue, PointerValue},
    IntPredicate as P,
};

fn err(e: inkwell::builder::BuilderError) -> CodeGenError {
    CodeGenError::Builder(e.to_string())
}

pub(super) struct Window<'ctx> {
    pub count: IntValue<'ctx>,
    pub valid: IntValue<'ctx>,
    pub blocks: Option<BlockWindow<'ctx>>,
}
pub(super) struct BlockWindow<'ctx> {
    slot: IntValue<'ctx>,
    skip: IntValue<'ctx>,
    per_block: IntValue<'ctx>,
}

impl<'ctx> EbpfContext<'ctx, '_> {
    pub(super) fn traversal_window(
        &mut self,
        base: RuntimeAddress<'ctx>,
        layout: TraversalLayout,
        status: Option<PointerValue<'ctx>>,
    ) -> Result<Window<'ctx>> {
        let ty = self.context.i64_type();
        let k = |n| ty.const_int(n, false);
        let mut valid = base.offsets_found;
        let mut blocks = None;
        let count = match layout.kind {
            Traversal::Fixed { count, .. } => k(count),
            Traversal::Chain { count, .. } | Traversal::Tree { count, .. } => {
                let word = self.metadata_read(base, count, MemoryAccessSize::U64, status)?;
                valid = word.offsets_found;
                word.value
            }
            Traversal::Blocks {
                start,
                finish,
                table,
                slots,
            } => {
                // Snapshot both cursors together. Ten independent helper calls
                // multiply verifier paths and can mix different cursor states.
                let mut offsets = [
                    table,
                    slots,
                    start.slot,
                    finish.slot,
                    start.begin,
                    start.current,
                    start.end,
                    finish.begin,
                    finish.current,
                    finish.end,
                ];
                offsets.sort_unstable();
                let first_offset = offsets[0];
                if offsets.windows(2).any(|w| w[1] - w[0] != 8) {
                    return Err(CodeGenError::TypeError(
                        "non-contiguous deque metadata".into(),
                    ));
                }
                let address = self
                    .builder
                    .build_int_add(base.value, k(first_offset), "cursor_address")
                    .map_err(err)?;
                let (buf, result, _) = self.read_user_bytes_into_buffer(
                    base.with_value(address),
                    (offsets.len() * 8) as u32,
                    "deque_window",
                )?;
                let read = |offset: u64| {
                    // SAFETY: all offsets are in the contiguous array checked above.
                    let ptr = unsafe {
                        self.builder
                            .build_gep(ty, buf, &[k((offset - first_offset) / 8)], "cursor_field")
                            .map_err(err)?
                    };
                    Ok::<_, CodeGenError>(
                        self.builder
                            .build_load(ty, ptr, "cursor_value")
                            .map_err(err)?
                            .into_int_value(),
                    )
                };
                let table = read(table)?;
                let slots = read(slots)?;
                let first = read(start.slot)?;
                let last = read(finish.slot)?;
                let begin = read(start.begin)?;
                let cur = read(start.current)?;
                let end = read(start.end)?;
                let tail_begin = read(finish.begin)?;
                let tail = read(finish.current)?;
                let tail_end = read(finish.end)?;
                let builder = &self.builder;
                let sub = |x, y| builder.build_int_sub(x, y, "distance").map_err(err);
                let div = |x, y| {
                    builder
                        .build_int_unsigned_div(x, y, "quotient")
                        .map_err(err)
                };
                let rem = |x, y| {
                    builder
                        .build_int_unsigned_rem(x, y, "misalignment")
                        .map_err(err)
                };
                let stride = k(layout.stride);
                let width = sub(end, begin)?;
                let prefix = sub(cur, begin)?;
                let suffix = sub(tail, tail_begin)?;
                let first_offset = sub(first, table)?;
                let last_offset = sub(last, table)?;
                let distance = div(sub(last, first)?, k(8))?;
                let per_block = div(width, stride)?;
                let skip = div(prefix, stride)?;
                let used = div(suffix, stride)?;
                // A chain of boolean ANDs materializes a branch for each
                // comparison on BPF. Accumulate invalid bits instead so the
                // verifier explores a single path to the cursor check.
                // User pointers fit in the lower half of the address space.
                // For these operands a negative difference denotes inversion.
                let mut signs = k(0);
                for value in [
                    table,
                    first,
                    last,
                    begin,
                    cur,
                    end,
                    tail_begin,
                    tail,
                    tail_end,
                    sub(table, k(1))?,
                    sub(begin, k(1))?,
                    sub(tail_begin, k(1))?,
                    first_offset,
                    sub(last, first)?,
                    prefix,
                    suffix,
                    sub(sub(end, cur)?, k(1))?,
                    sub(sub(tail_end, tail)?, k(1))?,
                    sub(sub(slots, div(last_offset, k(8))?)?, k(1))?,
                ] {
                    signs = builder
                        .build_or(signs, value, "cursor_signs")
                        .map_err(err)?;
                }
                let mut invalid = builder
                    .build_and(signs, k(1 << 63), "invalid_order")
                    .map_err(err)?;
                // Limit both factors to 32 bits before using their product.
                let factors = builder
                    .build_or(slots, per_block, "extent_factors")
                    .map_err(err)?;
                for violation in [
                    result,
                    builder
                        .build_right_shift(factors, k(32), false, "too_large")
                        .map_err(err)?,
                    sub(width, sub(tail_end, tail_begin)?)?,
                    rem(width, stride)?,
                    rem(prefix, stride)?,
                    rem(suffix, stride)?,
                    rem(first_offset, k(8))?,
                    rem(last_offset, k(8))?,
                ] {
                    invalid = builder
                        .build_or(invalid, violation, "invalid_cursor")
                        .map_err(err)?;
                }
                valid = builder
                    .build_int_compare(P::EQ, invalid, k(0), "cursor_checked")
                    .map_err(err)?;
                let full = builder
                    .build_int_mul(distance, per_block, "whole_blocks")
                    .map_err(err)?;
                let extent = builder.build_int_add(full, used, "extent").map_err(err)?;
                valid = builder
                    .build_and(
                        valid,
                        builder
                            .build_int_compare(P::UGE, extent, skip, "enough_elements")
                            .map_err(err)?,
                        "ordered_cursors",
                    )
                    .map_err(err)?;
                blocks = Some(BlockWindow {
                    slot: first,
                    skip,
                    per_block,
                });
                sub(extent, skip)?
            }
        };
        Ok(Window {
            count,
            valid,
            blocks,
        })
    }

    pub(super) fn block_address(
        &mut self,
        window: &Window<'ctx>,
        index: IntValue<'ctx>,
        stride: u64,
        status: Option<PointerValue<'ctx>>,
    ) -> Result<RuntimeAddress<'ctx>> {
        let block = window
            .blocks
            .as_ref()
            .ok_or_else(|| CodeGenError::TypeError("expected block cursor".into()))?;
        let ty = self.context.i64_type();
        let k = |n| ty.const_int(n, false);
        let b = &self.builder;
        let within = b
            .build_int_compare(P::ULT, index, window.count, "in_range")
            .map_err(err)?;
        let valid = b.build_and(window.valid, within, "block_ok").map_err(err)?;
        let size = b
            .build_select(valid, block.per_block, k(1), "block_size")
            .map_err(err)?
            .into_int_value();
        let raw = b
            .build_int_add(index, block.skip, "absolute_index")
            .map_err(err)?;
        let number = b
            .build_int_unsigned_div(raw, size, "block_number")
            .map_err(err)?;
        let inner = b
            .build_int_unsigned_rem(raw, size, "block_index")
            .map_err(err)?;
        let offset = b.build_int_mul(number, k(8), "slot_offset").map_err(err)?;
        let slot = b.build_int_add(block.slot, offset, "slot").map_err(err)?;
        let address = self.checked_result(slot, valid, status)?;
        let data = self.metadata_read(address, 0, MemoryAccessSize::U64, status)?;
        let b = &self.builder;
        let allocated = b
            .build_int_compare(P::NE, data.value, k(0), "block_allocated")
            .map_err(err)?;
        let bytes = b
            .build_int_mul(inner, k(stride), "block_bytes")
            .map_err(err)?;
        let addr = b
            .build_int_add(data.value, bytes, "block_element")
            .map_err(err)?;
        let fits = b
            .build_int_compare(P::UGE, addr, data.value, "block_fits")
            .map_err(err)?;
        let ok = b
            .build_and(data.offsets_found, allocated, "block_loaded")
            .map_err(err)?;
        let ready = b.build_and(ok, fits, "block_address_ok").map_err(err)?;
        self.checked_result(addr, ready, status)
    }

    pub(super) fn traversal_access(
        &mut self,
        base: RuntimeAddress<'ctx>,
        layout: TraversalLayout,
        op: SequenceOp,
        index: Option<IntValue<'ctx>>,
        status: Option<PointerValue<'ctx>>,
    ) -> Result<RuntimeAddress<'ctx>> {
        let window = self.traversal_window(base, layout, status)?;
        let value = match op {
            SequenceOp::Len => window.count,
            SequenceOp::Empty => self.is_zero(window.count)?,
            SequenceOp::Last | SequenceOp::Index(_) => {
                let idx = match index {
                    Some(i) => i,
                    None => self
                        .builder
                        .build_int_sub(
                            window.count,
                            self.context.i64_type().const_int(1, false),
                            "last",
                        )
                        .map_err(err)?,
                };
                return self.block_address(&window, idx, layout.stride, status);
            }
            _ => {
                return Err(CodeGenError::TypeError(
                    "unsupported segmented operation".into(),
                ))
            }
        };
        self.checked_result(value, window.valid, status)
    }
}
