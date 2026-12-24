use super::{DynamicLvalue, DynamicTypeInfo, IndexableElementInfo};
use crate::ebpf::context::{CodeGenError, EbpfContext, Result, RuntimeAddress};
use crate::ebpf::pointer_range::SequenceSource;
use crate::script::Expr;
use ghostscope_dwarf::{
    AmbiguityReason, Availability, IndexableBase, ResolvedType, RuntimeRequirement, TypeIdentity,
    TypeInfo as DwarfType, TypeProjection, TypeProjectionLayout, UnsupportedReason,
    VariableAccessSegment, VariableReadPlan,
};
use inkwell::values::{BasicValueEnum, IntValue, PointerValue};
use std::path::{Path, PathBuf};
use tracing::debug;

impl<'ctx, 'dw> EbpfContext<'ctx, 'dw> {
    /// Compile member access (struct.field)
    pub fn compile_member_access(
        &mut self,
        obj_expr: &Expr,
        field: &str,
    ) -> Result<BasicValueEnum<'ctx>> {
        // Create a MemberAccess expression and use the unified DWARF compilation
        let member_access_expr = Expr::MemberAccess(Box::new(obj_expr.clone()), field.into());
        self.compile_dwarf_expression(&member_access_expr)
    }

    /// Compile pointer dereference (*ptr)
    pub fn compile_pointer_deref(&mut self, expr: &Expr) -> Result<BasicValueEnum<'ctx>> {
        // Create a PointerDeref expression and use the unified DWARF compilation
        let pointer_deref_expr = Expr::PointerDeref(Box::new(expr.clone()));
        self.compile_dwarf_expression(&pointer_deref_expr)
    }

    /// Compile array access (arr[index])
    pub fn compile_array_access(
        &mut self,
        array_expr: &Expr,
        index_expr: &Expr,
    ) -> Result<BasicValueEnum<'ctx>> {
        // Create an ArrayAccess expression and use the unified DWARF compilation
        let array_access_expr =
            Expr::ArrayAccess(Box::new(array_expr.clone()), Box::new(index_expr.clone()));
        self.compile_dwarf_expression(&array_access_expr)
    }

    /// Unified DWARF expression compilation
    pub fn compile_dwarf_expression(
        &mut self,
        expr: &crate::script::Expr,
    ) -> Result<BasicValueEnum<'ctx>> {
        debug!(
            "compile_dwarf_expression: Compiling complex expression: {:?}",
            expr
        );

        if let crate::script::Expr::Cast {
            expr: inner,
            target_type,
        } = expr
        {
            return self.compile_cast_expr_value(inner, target_type);
        }

        if matches!(
            expr,
            Expr::ArrayAccess(..)
                | Expr::MemberAccess(..)
                | Expr::TupleAccess(..)
                | Expr::PointerDeref(_)
        ) {
            if let Some(lvalue) = self.dynamic_lvalue_address_and_type(expr)? {
                if lvalue.type_info.computed {
                    return Ok(lvalue.address.value.into());
                }
                return self.read_dynamic_address_value(
                    lvalue.address,
                    &lvalue.type_info.resolved_type.summary,
                );
            }
        }

        // Query DWARF for the complex expression
        let compile_context = self.get_compile_time_context()?.clone();
        let variable_plan = match self.query_dwarf_for_complex_expr(expr)? {
            Some(var) => var,
            None => {
                let expr_str = Self::expr_to_debug_string(expr);
                return Err(CodeGenError::VariableNotFound(expr_str));
            }
        };

        let materialized =
            self.variable_read_plan_to_materialization(variable_plan, compile_context.pc_address)?;
        let dwarf_type = materialized.dwarf_type.as_ref().ok_or_else(|| {
            CodeGenError::DwarfError("Expression has no DWARF type information".to_string())
        })?;

        debug!(
            "compile_dwarf_expression: Found DWARF info for expression '{}' with type: {:?}",
            materialized.name, dwarf_type
        );

        self.variable_materialization_to_llvm_value(&materialized, compile_context.pc_address, None)
    }

    fn emit_sequence_step(
        &mut self,
        source: SequenceSource<'ctx>,
        op: crate::sema::SequenceOp<Expr>,
        status: Option<PointerValue<'ctx>>,
    ) -> Result<(RuntimeAddress<'ctx>, bool)> {
        use crate::sema::SequenceOp;
        let op = match op {
            SequenceOp::Index(i) => SequenceOp::Index(self.compile_element_offset(&i, 0, 1)?),
            SequenceOp::Last => SequenceOp::Last,
            SequenceOp::Len => SequenceOp::Len,
            SequenceOp::Empty => SequenceOp::Empty,
            SequenceOp::Capacity => SequenceOp::Capacity,
            SequenceOp::Data => SequenceOp::Data,
        };
        let computed = !matches!(op, SequenceOp::Index(_) | SequenceOp::Last);
        Ok((self.sequence_access(source, op, status)?, computed))
    }

    fn emit_bound_access(
        &mut self,
        bound: crate::sema::BoundAccess,
    ) -> Result<DynamicLvalue<'ctx>> {
        use crate::sema::BoundStep;
        let pc = self.get_compile_time_context()?.pc_address;
        let status = if self.condition_context_active {
            Some(self.get_or_create_cond_error_slot()?)
        } else {
            None
        };
        // A split descriptor has no lvalue. Its two words are values, not
        // adjacent user memory. Only the first step can consume these words.
        let mut steps = bound.steps.into_iter().peekable();
        let mut computed = false;
        let split = if matches!(
            bound.prefix.location,
            ghostscope_dwarf::VariableLocation::Pieces(_)
        ) {
            steps.next_if(|step| matches!(step, BoundStep::Sequence { .. }))
        } else {
            None
        };
        let mut address = if let Some(BoundStep::Sequence { layout, op }) = split {
            let source = self.split_sequence(&bound.prefix, layout, pc, status)?;
            let (address, is_computed) = self.emit_sequence_step(source, op, status)?;
            computed = is_computed;
            address
        } else if matches!(
            bound
                .prefix
                .dwarf_type
                .as_ref()
                .map(ghostscope_dwarf::strip_type_aliases),
            Some(DwarfType::PointerType { .. })
        ) {
            let value = self.variable_read_plan_to_llvm_value(&bound.prefix, pc, status)?;
            self.compiled_pointer_value_to_runtime_address(
                value,
                "array_base_int",
                "array_base_ptr",
                "expected an array base pointer",
            )?
        } else {
            self.variable_read_plan_to_runtime_address(&bound.prefix, pc, status)?
        };
        for step in steps {
            computed = false;
            let offset = match step {
                BoundStep::LoadPointer(ty) => {
                    let value = self.read_dynamic_address_value(address, &ty)?;
                    let loaded = self.compiled_pointer_value_to_runtime_address(
                        value,
                        "access_pointer_int",
                        "access_pointer_ptr",
                        "expected an object pointer",
                    )?;
                    address = address.with_value(loaded.value);
                    continue;
                }
                BoundStep::Traversal { layout, op } => {
                    use crate::sema::TraversalOp;
                    let op = match op {
                        TraversalOp::Index(i) => {
                            TraversalOp::Index(self.compile_element_offset(&i, 0, 1)?)
                        }
                        TraversalOp::Last => TraversalOp::Last,
                        TraversalOp::Len => TraversalOp::Len,
                        TraversalOp::Empty => TraversalOp::Empty,
                    };
                    computed = matches!(op, TraversalOp::Len | TraversalOp::Empty);
                    address = self.traversal_access(address, layout, op, status)?;
                    continue;
                }
                BoundStep::Sequence { layout, op } => {
                    (address, computed) = self.emit_sequence_step(
                        SequenceSource::Memory(address, layout),
                        op,
                        status,
                    )?;
                    continue;
                }
                BoundStep::Variant { condition, require } => {
                    computed = !require;
                    address = self.variant_access(address, &condition, require, status)?;
                    continue;
                }
                BoundStep::Inspect(op) => {
                    computed = true;
                    address = self.inspect(address, op, status)?;
                    continue;
                }
                BoundStep::RequirePresent(offset) | BoundStep::RequirePointer(offset) => {
                    let pointer = matches!(step, BoundStep::RequirePointer(_));
                    let width = if pointer {
                        ghostscope_dwarf::MemoryAccessSize::U64
                    } else {
                        ghostscope_dwarf::MemoryAccessSize::U8
                    };
                    let field = self.metadata_read(address, offset, width, status)?;
                    let expected = self
                        .context
                        .i64_type()
                        .const_int(u64::from(!pointer), false);
                    let test = if pointer {
                        inkwell::IntPredicate::NE
                    } else {
                        inkwell::IntPredicate::EQ
                    };
                    let present = self
                        .builder
                        .build_int_compare(test, field.value, expected, "object_present")
                        .map_err(|e| CodeGenError::Builder(e.to_string()))?;
                    let ready = self
                        .builder
                        .build_and(present, field.offsets_found, "object_ok")
                        .map_err(|e| CodeGenError::Builder(e.to_string()))?;
                    address = self.checked_result(
                        if pointer { field.value } else { address.value },
                        ready,
                        status,
                    )?;
                    continue;
                }
                BoundStep::Offset(offset) => self.context.i64_type().const_int(offset, false),
                BoundStep::Index { index, stride } => {
                    self.compile_element_offset(&index, 0, stride)?
                }
            };
            let value = self
                .builder
                .build_int_add(address.value, offset, "access_address")
                .map_err(|e| CodeGenError::Builder(e.to_string()))?;
            address = address.with_value(value);
        }
        let mut type_info = self.dynamic_type_info(bound.result, bound.prefix.module_path);
        type_info.computed = computed;
        Ok(DynamicLvalue { address, type_info })
    }

    pub(in crate::ebpf) fn dynamic_lvalue_address_and_type(
        &mut self,
        expr: &Expr,
    ) -> Result<Option<DynamicLvalue<'ctx>>> {
        if matches!(
            expr,
            Expr::MemberAccess(..)
                | Expr::TupleAccess(..)
                | Expr::ArrayAccess(..)
                | Expr::PointerDeref(_)
        ) {
            let expanded = self.expand_dwarf_aliases(expr)?;
            if let Some(access) = self.plan_access(&expanded)? {
                if !access.is_dynamic() || self.variable_exists(&access.root) {
                    return Ok(None);
                }
                let bound = self.bind_dynamic_access(access)?.ok_or_else(|| {
                    CodeGenError::VariableNotFound(Self::expr_to_debug_string(expr))
                })?;
                return self.emit_bound_access(bound).map(Some);
            }
        }
        if let Expr::Variable(name) = expr {
            if self.alias_variable_exists(name) {
                let expanded = self.expand_alias_variable_expr(expr)?;
                return self.dynamic_lvalue_address_and_type(&expanded);
            }
        }

        if let Expr::Cast {
            expr: inner,
            target_type,
        } = expr
        {
            return self
                .cast_lvalue_address_and_type(inner, target_type)
                .map(Some);
        }

        if let Expr::PointerDeref(inner) = expr {
            let expanded_inner = self.expand_alias_variable_expr(inner)?;
            if matches!(expanded_inner, Expr::Cast { .. }) {
                return self.dynamic_lvalue_address_and_type(&expanded_inner);
            }
            if let Expr::BinaryOp { .. } = expanded_inner {
                if let Some(lvalue) = self.dynamic_lvalue_address_and_type(&expanded_inner)? {
                    return Ok(Some(lvalue));
                }
            }
            if let Some(lvalue) = self.dynamic_lvalue_address_and_type(&expanded_inner)? {
                if matches!(
                    ghostscope_dwarf::strip_type_aliases(&lvalue.type_info.resolved_type.summary),
                    DwarfType::PointerType { .. }
                ) {
                    return self.dynamic_member_base_address_and_type(lvalue);
                }
            }
        }

        if let Expr::ArrayAccess(array_expr, index_expr) = expr {
            return self.compile_dynamic_array_element_address(array_expr, index_expr);
        }

        if let Some(lvalue) = self.dynamic_lvalue_from_const_pointer_arithmetic(expr)? {
            return Ok(Some(lvalue));
        }

        if self.expands_to_nonliteral_pointer_arithmetic(expr)? {
            let Some(element_info) = self.indexable_element_type_and_stride(expr)? else {
                return Ok(None);
            };
            let element_address = self.resolve_runtime_address_from_expr(expr)?;
            return Ok(Some(DynamicLvalue {
                address: element_address,
                type_info: element_info.type_info,
            }));
        }

        let (obj_expr, segment) = match expr {
            Expr::MemberAccess(obj, selector) => (obj, selector.segment()),
            Expr::TupleAccess(obj, index) => (obj, VariableAccessSegment::TupleIndex(*index)),
            _ => return Ok(None),
        };
        let Some(object_lvalue) = self.dynamic_lvalue_address_and_type(obj_expr)? else {
            return Ok(None);
        };
        // Casts and pointer arithmetic already materialize the pointee address.
        let expanded = self.expand_alias_variable_expr(obj_expr)?;
        let projected_pointer = match &expanded {
            Expr::Cast { target_type, .. } => matches!(
                ghostscope_dwarf::strip_type_aliases(&self.resolve_cast_target_type(target_type)?),
                DwarfType::PointerType { .. }
            ),
            Expr::BinaryOp { .. } => true,
            _ => false,
        };
        let pointer = matches!(
            ghostscope_dwarf::strip_type_aliases(&object_lvalue.type_info.resolved_type.summary),
            DwarfType::PointerType { .. }
        );
        let member = segment
            .on_record(pointer || projected_pointer)
            .map_err(|e| CodeGenError::TypeError(e.to_string()))?;
        let base_lvalue = if projected_pointer {
            object_lvalue
        } else {
            self.dynamic_member_base_address_and_type(object_lvalue)?
                .ok_or_else(|| CodeGenError::TypeError("member access requires a record".into()))?
        };
        let projection = self.project_dynamic_type(&base_lvalue.type_info, &member)?;
        let TypeProjectionLayout::Member {
            offset: member_offset,
        } = projection.layout
        else {
            return Err(CodeGenError::DwarfError(
                "member projection did not produce a member layout".to_string(),
            ));
        };
        let member_offset = self.context.i64_type().const_int(member_offset, false);
        let member_address = self
            .builder
            .build_int_add(
                base_lvalue.address.value,
                member_offset,
                "dynamic_member_lvalue_address",
            )
            .map_err(|err| CodeGenError::Builder(err.to_string()))?;
        Ok(Some(DynamicLvalue {
            address: base_lvalue.address.with_value(member_address),
            type_info: self.dynamic_type_info(
                projection.resolved_type,
                base_lvalue.type_info.type_module_path,
            ),
        }))
    }

    fn dynamic_member_base_address_and_type(
        &mut self,
        object: DynamicLvalue<'ctx>,
    ) -> Result<Option<DynamicLvalue<'ctx>>> {
        let fallback_module_path = object.type_info.type_module_path;
        let mut resolved_type = object.type_info.resolved_type;
        resolved_type.summary = self.complete_dynamic_member_element_type(
            resolved_type.summary,
            fallback_module_path.as_deref(),
        );
        let object_type_info = self.dynamic_type_info(resolved_type, fallback_module_path);

        if matches!(
            ghostscope_dwarf::strip_type_aliases(&object_type_info.resolved_type.summary),
            DwarfType::StructType { .. } | DwarfType::UnionType { .. }
        ) {
            return Ok(Some(DynamicLvalue {
                address: object.address,
                type_info: object_type_info,
            }));
        }
        if !matches!(
            ghostscope_dwarf::strip_type_aliases(&object_type_info.resolved_type.summary),
            DwarfType::PointerType { .. }
        ) {
            return Ok(None);
        }

        let projection =
            self.project_dynamic_type(&object_type_info, &VariableAccessSegment::Dereference)?;
        let pointer_value = self
            .read_dynamic_address_value(object.address, &object_type_info.resolved_type.summary)?;
        let pointer_value = match pointer_value {
            BasicValueEnum::IntValue(value) => {
                self.normalize_int_to_i64(value, "dynamic_member_pointer_i64")?
            }
            BasicValueEnum::PointerValue(value) => self
                .builder
                .build_ptr_to_int(value, self.context.i64_type(), "dynamic_member_pointer_ptr")
                .map_err(|err| CodeGenError::Builder(err.to_string()))?,
            _ => {
                return Err(CodeGenError::TypeError(
                    "dynamic member pointer base did not compile to an address".to_string(),
                ))
            }
        };
        let mut target_type_info =
            self.dynamic_type_info(projection.resolved_type, object_type_info.type_module_path);
        target_type_info.resolved_type.summary = self.complete_dynamic_member_element_type(
            target_type_info.resolved_type.summary,
            target_type_info.type_module_path.as_deref(),
        );
        Ok(Some(DynamicLvalue {
            address: RuntimeAddress::available(pointer_value, self.context),
            type_info: target_type_info,
        }))
    }

    pub(super) fn project_dynamic_type(
        &self,
        current: &DynamicTypeInfo,
        segment: &VariableAccessSegment,
    ) -> Result<TypeProjection> {
        if let Some(projection) = current.resolved_type.project_structural(segment) {
            return Ok(projection);
        }
        let analyzer = self
            .process_analyzer
            .ok_or_else(|| CodeGenError::DwarfError("No DWARF analyzer available".to_string()))?;
        let fallback_module_path = self
            .current_compile_time_context
            .as_ref()
            .map(|context| PathBuf::from(&context.module_path));
        let module_path = current
            .type_module_path
            .as_deref()
            .or(fallback_module_path.as_deref());
        analyzer
            .project_resolved_type(&current.resolved_type, segment, module_path)
            .map_err(|error| CodeGenError::DwarfError(error.to_string()))
    }

    fn dynamic_type_info_from_plan(
        &self,
        plan: &VariableReadPlan,
    ) -> Result<Option<DynamicTypeInfo>> {
        let Some(summary) = plan.dwarf_type.clone() else {
            return Ok(None);
        };
        let resolved_type = if let Some(analyzer) = self.process_analyzer {
            analyzer
                .resolved_type_for_plan(plan)
                .map_err(|error| CodeGenError::DwarfError(error.to_string()))?
                .unwrap_or_else(|| {
                    ResolvedType::new(summary, TypeIdentity::from_dwarf(plan.type_id), None)
                })
        } else {
            ResolvedType::new(summary, TypeIdentity::from_dwarf(plan.type_id), None)
        };
        Ok(Some(self.dynamic_type_info(
            resolved_type,
            plan.module_path.clone(),
        )))
    }

    fn dynamic_array_base_from_plan(
        &mut self,
        array_plan: &VariableReadPlan,
        pc_address: u64,
        status_ptr: Option<PointerValue<'ctx>>,
        static_index: i64,
    ) -> Result<(IndexableElementInfo, RuntimeAddress<'ctx>, i64)> {
        let array_type_info = self
            .dynamic_type_info_from_plan(array_plan)?
            .ok_or_else(|| {
                CodeGenError::DwarfError(
                    "Array expression has no DWARF type information".to_string(),
                )
            })?;
        let element_info = self
            .project_indexable_type(&array_type_info)?
            .ok_or_else(|| {
                CodeGenError::TypeError(format!(
                    "dynamic array index requires array or pointer type, got '{}'",
                    array_type_info.resolved_type.summary.type_name()
                ))
            })?;

        match element_info.base {
            IndexableBase::Array => {
                let base_address =
                    self.variable_read_plan_to_runtime_address(array_plan, pc_address, status_ptr)?;
                Ok((element_info, base_address, static_index))
            }
            IndexableBase::Pointer => {
                let pointer_value =
                    self.variable_read_plan_to_llvm_value(array_plan, pc_address, status_ptr)?;
                let base_address = self.compiled_pointer_value_to_runtime_address(
                    pointer_value,
                    "dynamic_array_base_i64",
                    "dynamic_array_base_ptr",
                    "array base pointer did not compile to an address",
                )?;
                Ok((element_info, base_address, static_index))
            }
        }
    }

    pub(super) fn compile_dynamic_array_element_address(
        &mut self,
        array_expr: &Expr,
        index_expr: &Expr,
    ) -> Result<Option<DynamicLvalue<'ctx>>> {
        let literal_index = crate::sema::integer_literal_value(index_expr);
        let expanded_array_expr = self.expand_alias_variable_expr(array_expr)?;
        let has_dynamic_base =
            self.expands_to_nonliteral_pointer_arithmetic(&expanded_array_expr)?;
        let cast_base = self.cast_index_base(&expanded_array_expr)?;

        if literal_index.is_some()
            && !has_dynamic_base
            && cast_base.is_none()
            && crate::sema::access_path_from_expr(&expanded_array_expr)
                .map_err(CodeGenError::TypeError)?
                .is_some()
        {
            return Ok(None);
        }

        let compile_context = self.get_compile_time_context()?.clone();
        let status_ptr = if self.condition_context_active {
            Some(self.get_or_create_cond_error_slot()?)
        } else {
            None
        };

        let (element_info, base_address, static_index) = if let Some((element_info, base_address)) =
            cast_base
        {
            (element_info, base_address, 0)
        } else {
            match self.query_dwarf_for_complex_expr(array_expr)? {
                Some(array_plan) => self.dynamic_array_base_from_plan(
                    &array_plan,
                    compile_context.pc_address,
                    status_ptr,
                    0,
                )?,
                None => {
                    if let Some((base_expr, static_index)) =
                        self.pointer_arithmetic_parts_expanding_aliases(&expanded_array_expr)?
                    {
                        let array_plan = self
                            .query_dwarf_for_complex_expr(&base_expr)?
                            .ok_or_else(|| {
                                CodeGenError::VariableNotFound(Self::expr_to_debug_string(
                                    &base_expr,
                                ))
                            })?;
                        self.dynamic_array_base_from_plan(
                            &array_plan,
                            compile_context.pc_address,
                            status_ptr,
                            static_index,
                        )?
                    } else if has_dynamic_base {
                        let element_info = self
                            .indexable_element_type_and_stride(&expanded_array_expr)?
                            .ok_or_else(|| {
                                CodeGenError::VariableNotFound(Self::expr_to_debug_string(
                                    array_expr,
                                ))
                            })?;
                        let base_address =
                            self.resolve_runtime_address_from_expr(&expanded_array_expr)?;
                        (element_info, base_address, 0)
                    } else if let Some(array_lvalue) =
                        self.dynamic_lvalue_address_and_type(&expanded_array_expr)?
                    {
                        let element_info = self
                            .project_indexable_type(&array_lvalue.type_info)?
                            .ok_or_else(|| {
                                CodeGenError::TypeError(format!(
                                    "dynamic array index requires array or pointer type, got '{}'",
                                    array_lvalue.type_info.resolved_type.summary.type_name()
                                ))
                            })?;
                        match element_info.base {
                            IndexableBase::Array => (element_info, array_lvalue.address, 0),
                            IndexableBase::Pointer => {
                                let pointer_value = self.read_dynamic_address_value(
                                    array_lvalue.address,
                                    &array_lvalue.type_info.resolved_type.summary,
                                )?;
                                let base_address = self.compiled_pointer_value_to_runtime_address(
                                    pointer_value,
                                    "dynamic_array_member_ptr_i64",
                                    "dynamic_array_member_ptr",
                                    "array member pointer did not compile to an address",
                                )?;
                                (element_info, base_address, 0)
                            }
                        }
                    } else {
                        return Err(CodeGenError::VariableNotFound(Self::expr_to_debug_string(
                            array_expr,
                        )));
                    }
                }
            }
        };

        let byte_offset =
            self.compile_element_offset(index_expr, static_index, element_info.stride)?;
        let element_address = self
            .builder
            .build_int_add(
                base_address.value,
                byte_offset,
                "dynamic_array_element_address",
            )
            .map_err(|err| CodeGenError::Builder(err.to_string()))?;

        Ok(Some(DynamicLvalue {
            address: base_address.with_value(element_address),
            type_info: element_info.type_info,
        }))
    }

    fn compile_element_offset(
        &mut self,
        index_expr: &Expr,
        static_index: i64,
        stride: u64,
    ) -> Result<IntValue<'ctx>> {
        let index_value = if let Some(index) = crate::sema::integer_literal_value(index_expr) {
            self.context.i64_type().const_int(index as u64, true)
        } else {
            match self.compile_expr(index_expr)? {
                BasicValueEnum::IntValue(value) => {
                    self.normalize_int_to_i64(value, "dynamic_array_index_i64")?
                }
                _ => {
                    return Err(CodeGenError::TypeError(
                        "array index expression must compile to an integer".to_string(),
                    ))
                }
            }
        };
        let index_value = if static_index == 0 {
            index_value
        } else {
            let static_index_value = self.context.i64_type().const_int(static_index as u64, true);
            self.builder
                .build_int_add(
                    index_value,
                    static_index_value,
                    "dynamic_array_static_index",
                )
                .map_err(|err| CodeGenError::Builder(err.to_string()))?
        };
        let stride_value = self.context.i64_type().const_int(stride, false);
        let byte_offset = self
            .builder
            .build_int_mul(index_value, stride_value, "dynamic_array_byte_offset")
            .map_err(|err| CodeGenError::Builder(err.to_string()))?;
        Ok(byte_offset)
    }

    fn indexable_element_type_and_stride(
        &mut self,
        expr: &Expr,
    ) -> Result<Option<IndexableElementInfo>> {
        use crate::script::ast::BinaryOp as BO;
        use crate::script::ast::Expr as E;

        let expanded = self.expand_alias_variable_expr(expr)?;

        if let Expr::Cast { target_type, .. } = &expanded {
            return self.project_indexable_type(&self.cast_type_info(target_type)?);
        }

        if let Some(plan) = self.query_dwarf_for_complex_expr(&expanded)? {
            if let Some(type_info) = self.dynamic_type_info_from_plan(&plan)? {
                if let Some(info) = self.project_indexable_type(&type_info)? {
                    return Ok(Some(info));
                }
            }
        }

        if let Some((base_expr, _static_index)) =
            self.pointer_arithmetic_parts_expanding_aliases(&expanded)?
        {
            if let Some(plan) = self.query_dwarf_for_complex_expr(&base_expr)? {
                if let Some(type_info) = self.dynamic_type_info_from_plan(&plan)? {
                    if let Some(info) = self.project_indexable_type(&type_info)? {
                        return Ok(Some(info));
                    }
                }
            }
        }

        match expanded {
            E::BinaryOp {
                ref left,
                op: BO::Add,
                ref right,
            } => {
                if let Some(info) = self.indexable_element_type_and_stride(left)? {
                    return Ok(Some(info));
                }
                self.indexable_element_type_and_stride(right)
            }
            E::BinaryOp {
                ref left,
                op: BO::Subtract,
                ..
            } => self.indexable_element_type_and_stride(left),
            _ => Ok(None),
        }
    }

    fn complete_dynamic_member_element_type(
        &self,
        element_type: DwarfType,
        module_path: Option<&Path>,
    ) -> DwarfType {
        let Some(analyzer) = self.process_analyzer else {
            return element_type;
        };
        let fallback_module_path = self
            .current_compile_time_context
            .as_ref()
            .map(|ctx| PathBuf::from(&ctx.module_path));
        let lookup_module_path = module_path.or(fallback_module_path.as_deref());

        if let Some(module_path) = lookup_module_path {
            analyzer.complete_shallow_unknown_aggregate_type_in_module(module_path, element_type)
        } else {
            analyzer.complete_shallow_unknown_aggregate_type(element_type)
        }
    }

    fn read_dynamic_address_value(
        &mut self,
        address: RuntimeAddress<'ctx>,
        dwarf_type: &DwarfType,
    ) -> Result<BasicValueEnum<'ctx>> {
        self.read_address_value(address, dwarf_type, None)
    }

    pub(super) fn expand_alias_variable_expr(&self, expr: &Expr) -> Result<Expr> {
        let mut expanded = expr.clone();
        let mut visited = std::collections::HashSet::new();

        loop {
            let Expr::Variable(name) = &expanded else {
                return Ok(expanded);
            };
            if !self.alias_variable_exists(name) {
                return Ok(expanded);
            }
            if !visited.insert(name.clone()) {
                return Err(CodeGenError::TypeError(format!(
                    "alias cycle detected for '{name}'"
                )));
            }
            let Some(target) = self.get_alias_variable(name) else {
                return Ok(expanded);
            };
            expanded = target;
        }
    }

    pub(super) fn normalize_int_to_i64(
        &self,
        value: IntValue<'ctx>,
        name: &str,
    ) -> Result<IntValue<'ctx>> {
        let width = value.get_type().get_bit_width();
        if width == 64 {
            return Ok(value);
        }

        if width < 64 {
            return self
                .builder
                .build_int_s_extend(value, self.context.i64_type(), name)
                .map_err(|err| CodeGenError::Builder(err.to_string()));
        }

        self.builder
            .build_int_truncate(value, self.context.i64_type(), name)
            .map_err(|err| CodeGenError::Builder(err.to_string()))
    }

    pub(crate) fn dwarf_expression_unavailable_error(
        name: &str,
        availability: &Availability,
        pc_address: u64,
    ) -> CodeGenError {
        let reason = Self::format_availability_reason(availability);
        CodeGenError::VariableUnavailable(format!(
            "'{name}' is {reason}; cannot use it as a value expression at PC 0x{pc_address:x}"
        ))
    }

    pub(crate) fn dwarf_lvalue_address_unavailable_error(
        name: &str,
        availability: &Availability,
        pc_address: u64,
    ) -> CodeGenError {
        let reason = Self::format_availability_reason(availability);
        CodeGenError::VariableUnavailable(format!(
            "'{name}' is {reason}; cannot take its address at PC 0x{pc_address:x}"
        ))
    }

    fn format_availability_reason(availability: &Availability) -> String {
        match availability {
            Availability::OptimizedOut => "optimized out at the selected probe PC".to_string(),
            Availability::NotInScope => "not in scope at the selected probe PC".to_string(),
            Availability::Unsupported(reason) => {
                format!(
                    "unsupported DWARF semantic shape: {}",
                    Self::format_unsupported_reason(reason)
                )
            }
            Availability::Requires(requirement) => {
                format!(
                    "requires unavailable runtime support: {}",
                    Self::format_runtime_requirement(requirement)
                )
            }
            Availability::Ambiguous(reason) => {
                format!(
                    "ambiguous DWARF semantic result: {}",
                    Self::format_ambiguity_reason(reason)
                )
            }
            Availability::Available | Availability::PartiallyAvailable => "available".to_string(),
        }
    }

    fn format_unsupported_reason(reason: &UnsupportedReason) -> String {
        match reason {
            UnsupportedReason::DwarfOp { op } => format!("unsupported DWARF op {op}"),
            UnsupportedReason::ExpressionShape { detail } => {
                format!("unsupported DWARF expression shape: {detail}")
            }
            UnsupportedReason::TypeLayout { detail } => {
                format!("unsupported type layout: {detail}")
            }
            UnsupportedReason::AddressClass { detail } => {
                format!("unsupported address class: {detail}")
            }
            UnsupportedReason::RegisterMapping { dwarf_reg } => {
                format!("unsupported DWARF register mapping for register {dwarf_reg}")
            }
        }
    }

    fn format_runtime_requirement(requirement: &RuntimeRequirement) -> &'static str {
        match requirement {
            RuntimeRequirement::CallerFrame => "caller-frame recovery",
            RuntimeRequirement::SleepableUprobe => "sleepable uprobe support",
            RuntimeRequirement::UserMemoryRead => "user-memory read support",
            RuntimeRequirement::DwarfCfiRecovery => "DWARF CFI recovery",
        }
    }

    fn format_ambiguity_reason(reason: &AmbiguityReason) -> String {
        match reason {
            AmbiguityReason::InlineContext { detail } => {
                format!("ambiguous inline context: {detail}")
            }
            AmbiguityReason::VariableDeclaration { detail } => {
                format!("ambiguous variable declaration: {detail}")
            }
            AmbiguityReason::TypeResolution { detail } => {
                format!("ambiguous type resolution: {detail}")
            }
        }
    }

    /// Helper: Convert expression to string for debugging
    fn expr_to_debug_string(expr: &crate::script::Expr) -> String {
        use crate::script::Expr;

        match expr {
            Expr::Variable(name) => name.clone(),
            Expr::MemberAccess(obj, field) => {
                format!("{}{}", Self::expr_to_debug_string(obj), field)
            }
            Expr::TupleAccess(obj, index) => {
                format!("{}.{}", Self::expr_to_debug_string(obj), index)
            }
            Expr::ArrayAccess(arr, _) => format!("{}[index]", Self::expr_to_debug_string(arr)),
            Expr::Cast { expr, target_type } => format!(
                "cast({}, \"{}\")",
                Self::expr_to_debug_string(expr),
                target_type
            ),
            Expr::PointerDeref(expr) => format!("*{}", Self::expr_to_debug_string(expr)),
            _ => "expr".to_string(),
        }
    }
}
