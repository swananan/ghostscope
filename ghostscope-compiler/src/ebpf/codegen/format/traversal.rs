//! Normalize a bounded walk into the existing sequence payload. Capture
//! nested children at the same node address, without walking the links again.
use super::*;
use ghostscope_dwarf::{MemoryAccessSize, Traversal, TraversalLayout};
use inkwell::{basic_block::BasicBlock, builder::BuilderError, IntPredicate as P};

fn err(e: BuilderError) -> CodeGenError {
    CodeGenError::Builder(e.to_string())
}

impl<'ctx> EbpfContext<'ctx, '_> {
    fn walk_guard(&self, ok: IntValue<'ctx>, failure: BasicBlock<'ctx>) -> Result<()> {
        let func = self.current_function("walk guard")?;
        let next = self.context.append_basic_block(func, "walk_next");
        self.builder
            .build_conditional_branch(ok, next, failure)
            .map_err(err)?;
        self.builder.position_at_end(next);
        Ok(())
    }

    fn walk_link(
        &mut self,
        base: IntValue<'ctx>,
        offset: u64,
        failure: BasicBlock<'ctx>,
    ) -> Result<IntValue<'ctx>> {
        let ptr = self.metadata_read(
            RuntimeAddress::available(base, self.context),
            offset,
            MemoryAccessSize::U64,
            None,
        )?;
        self.walk_guard(ptr.offsets_found, failure)?;
        Ok(ptr.value)
    }

    // In-order successor. Descend to the minimum of the right subtree,
    // or ascend until the current node is a left child. A corrupt cycle
    // or a tree deeper than the walk budget must not emit an invented key.
    fn successor(
        &mut self,
        node: IntValue<'ctx>,
        layout: Traversal,
        failure: BasicBlock<'ctx>,
    ) -> Result<IntValue<'ctx>> {
        let Traversal::Tree {
            left,
            right,
            parent,
            ..
        } = layout
        else {
            unreachable!()
        };
        let ty = self.context.i64_type();
        let zero = ty.const_zero();
        let func = self.current_function("in-order successor")?;
        let done = self.context.append_basic_block(func, "successor_done");
        let child = self.walk_link(node, right, failure)?;
        let descend = self
            .builder
            .build_int_compare(P::NE, child, zero, "has_right")
            .map_err(err)?;
        let mut current = self
            .builder
            .build_select(descend, child, node, "cursor")
            .map_err(err)?
            .into_int_value();
        let mut answers = Vec::new();
        for _ in 0..8 {
            let distance = self
                .builder
                .build_select(
                    descend,
                    ty.const_int(left, false),
                    ty.const_int(parent, false),
                    "link_offset",
                )
                .map_err(err)?
                .into_int_value();
            let link = self
                .builder
                .build_int_add(current, distance, "link")
                .map_err(err)?;
            let next = self.walk_link(link, 0, failure)?;
            // On descent no parent test is needed. Read the current left
            // link instead of following a null pointer at the minimum.
            let candidate = self
                .builder
                .build_select(descend, current, next, "candidate")
                .map_err(err)?
                .into_int_value();
            let left_child = self.walk_link(candidate, left, failure)?;
            let expected = self
                .builder
                .build_select(descend, zero, current, "expected")
                .map_err(err)?
                .into_int_value();
            let found = self
                .builder
                .build_int_compare(P::EQ, left_child, expected, "found_successor")
                .map_err(err)?;
            let step = self.context.append_basic_block(func, "follow_link");
            answers.push((candidate, self.current_insert_block("successor")?));
            self.builder
                .build_conditional_branch(found, done, step)
                .map_err(err)?;
            self.builder.position_at_end(step);
            current = next;
        }
        self.builder
            .build_unconditional_branch(failure)
            .map_err(err)?;
        self.builder.position_at_end(done);
        let result = self.builder.build_phi(ty, "successor").map_err(err)?;
        for (v, block) in answers {
            result.add_incoming(&[(&v, block)])
        }
        Ok(result.as_basic_value().into_int_value())
    }

    pub(super) fn emit_traversal(
        &mut self,
        status: PointerValue<'ctx>,
        payload: PointerValue<'ctx>,
        base: RuntimeAddress<'ctx>,
        layout: TraversalLayout,
        slots: usize,
        value: &NestedValueSource,
    ) -> Result<()> {
        let ty = self.context.i64_type();
        let k = |n| ty.const_int(n, false);
        let byte = self.context.i8_type();
        let state = |s: VariableStatus| byte.const_int(s as u64, false);
        let func = self.current_function("traversal")?;
        let fail = self.context.append_basic_block(func, "invalid_walk");
        let success = self.context.append_basic_block(func, "walk_complete");
        let done = self.context.append_basic_block(func, "walk_done");
        let window = self.traversal_window(base, layout, None)?;
        self.walk_guard(window.valid, fail)?;
        let n = window.count;
        let emitted = self.sequence_payload_ptr(
            payload,
            ghostscope_protocol::INDIRECT_SEQUENCE_CAPTURED_COUNT_OFFSET,
            "emitted",
        )?;
        self.builder.build_store(payload, n).map_err(err)?;
        self.builder.build_store(emitted, k(0)).map_err(err)?;
        let mut node = base.value;
        let mut visited = Vec::new();
        for i in 0..slots {
            let more = self
                .builder
                .build_int_compare(P::ULT, k(i as u64), n, "has_element")
                .map_err(err)?;
            self.walk_guard(more, success)?;
            let (skip, sentinel) = match layout.kind {
                Traversal::Fixed { inline, data, .. } => {
                    if i == 0 {
                        node = if inline {
                            self.builder
                                .build_int_add(base.value, k(data), "inline")
                                .map_err(err)?
                        } else {
                            self.walk_link(base.value, data, fail)?
                        }
                    }
                    (i as u64 * layout.stride, None)
                }
                Traversal::Blocks { .. } => {
                    let ptr = self.block_address(&window, k(i as u64), layout.stride, None)?;
                    self.walk_guard(ptr.offsets_found, fail)?;
                    node = ptr.value;
                    (0, None)
                }
                Traversal::Chain {
                    head,
                    next,
                    payload,
                    sentinel,
                    ..
                } => {
                    node = self.walk_link(node, if i == 0 { head } else { next }, fail)?;
                    (payload, sentinel)
                }
                Traversal::Tree {
                    header,
                    left,
                    payload,
                    ..
                } => {
                    node = if i == 0 {
                        self.walk_link(base.value, header + left, fail)?
                    } else {
                        self.successor(node, layout.kind, fail)?
                    };
                    (payload, Some(header))
                }
            };
            let mut valid = self
                .builder
                .build_int_compare(P::NE, node, k(0), "valid_node")
                .map_err(err)?;
            if let Some(offset) = sentinel {
                let end = self
                    .builder
                    .build_int_add(base.value, k(offset), "sentinel")
                    .map_err(err)?;
                let live = self
                    .builder
                    .build_int_compare(P::NE, node, end, "not_sentinel")
                    .map_err(err)?;
                valid = self
                    .builder
                    .build_and(valid, live, "live_node")
                    .map_err(err)?;
            }
            if matches!(
                layout.kind,
                Traversal::Tree { .. } | Traversal::Chain { .. }
            ) {
                for old in &visited {
                    let fresh = self
                        .builder
                        .build_int_compare(P::NE, node, *old, "not_revisited")
                        .map_err(err)?;
                    valid = self
                        .builder
                        .build_and(valid, fresh, "no_cycle")
                        .map_err(err)?;
                }
                visited.push(node);
            }
            let data = self
                .builder
                .build_int_add(node, k(skip), "node_payload")
                .map_err(err)?;
            let fits = self
                .builder
                .build_int_compare(P::UGE, data, node, "no_wrap")
                .map_err(err)?;
            valid = self
                .builder
                .build_and(valid, fits, "valid_payload")
                .map_err(err)?;
            self.walk_guard(valid, fail)?;
            let address = RuntimeAddress::available(data, self.context);
            let stride = layout.stride as usize;
            let offset = ghostscope_protocol::INDIRECT_SEQUENCE_HEADER_SIZE + i * stride;
            let dst = self.sequence_payload_ptr(payload, offset, "item")?;
            self.emit_complex_format_memdump_at(
                status,
                payload,
                dst,
                &address,
                stride,
                value.root_payload_len,
            )?;
            let read = self
                .builder
                .build_load(byte, status, "item_status")
                .map_err(err)?
                .into_int_value();
            let ok = self
                .builder
                .build_int_compare(P::EQ, read, state(VariableStatus::Ok), "item_ok")
                .map_err(err)?;
            self.walk_guard(ok, done)?;
            self.builder
                .build_store(emitted, k(i as u64 + 1))
                .map_err(err)?;
            if let NestedValueChildrenSource::Sequence {
                first_slot_offset,
                slot_stride,
                element,
                ..
            } = &value.children
            {
                self.emit_nested_child_slot(
                    payload,
                    *first_slot_offset + i * slot_stride,
                    &address,
                    element,
                )?;
            }
        }
        self.builder
            .build_unconditional_branch(success)
            .map_err(err)?;
        self.builder.position_at_end(fail);
        self.builder
            .build_store(status, state(VariableStatus::AccessError))
            .map_err(err)?;
        self.mark_any_fail()?;
        self.builder.build_unconditional_branch(done).map_err(err)?;
        self.builder.position_at_end(success);
        let truncated = self
            .builder
            .build_int_compare(P::UGT, n, k(slots as u64), "walk_truncated")
            .map_err(err)?;
        let result = self
            .builder
            .build_select(
                truncated,
                state(VariableStatus::Truncated),
                state(VariableStatus::Ok),
                "walk_result",
            )
            .map_err(err)?;
        self.builder.build_store(status, result).map_err(err)?;
        self.mark_any_success()?;
        self.builder.build_unconditional_branch(done).map_err(err)?;
        self.builder.position_at_end(done);
        Ok(())
    }
}
