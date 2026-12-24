//! Expression access planning independent of LLVM and target code generation.
pub(crate) mod cpp;
pub(crate) mod rust;

use crate::script::{Expr, MemberOp, MemberSelector};
use ghostscope_dwarf::{
    strip_type_aliases, DwarfAnalyzer, MemberBase, ModuleAddress, ResolvedType, TypeInfo,
    TypeProjectionLayout, VariableAccessPath, VariableAccessSegment, VariableReadPlan,
};

impl MemberSelector {
    pub(crate) fn segment(&self) -> VariableAccessSegment {
        if self.op == MemberOp::Dot && self.qualifier.is_empty() {
            VariableAccessSegment::Field(self.field.clone())
        } else {
            VariableAccessSegment::ExplicitMember {
                base: if self.op == MemberOp::Arrow {
                    MemberBase::Pointer
                } else {
                    MemberBase::Auto
                },
                qualifier: self.qualifier.clone(),
                field: self.field.clone(),
            }
        }
    }
}

pub(crate) fn integer_literal_value(e: &Expr) -> Option<i64> {
    use crate::script::ast::BinaryOp as BO;
    use crate::script::ast::Expr as E;

    match e {
        E::Int(value) => Some(*value),
        E::BinaryOp {
            left,
            op: BO::Add,
            right,
        } => integer_literal_value(left)?.checked_add(integer_literal_value(right)?),
        E::BinaryOp {
            left,
            op: BO::Subtract,
            right,
        } => integer_literal_value(left)?.checked_sub(integer_literal_value(right)?),
        E::BinaryOp {
            left,
            op: BO::Multiply,
            right,
        } => integer_literal_value(left)?.checked_mul(integer_literal_value(right)?),
        E::BinaryOp {
            left,
            op: BO::Divide,
            right,
        } => integer_literal_value(left)?.checked_div(integer_literal_value(right)?),
        E::BinaryOp {
            left,
            op: BO::Modulo,
            right,
        } => integer_literal_value(left)?.checked_rem(integer_literal_value(right)?),
        E::BinaryOp {
            left,
            op: BO::BitAnd,
            right,
        } => Some(integer_literal_value(left)? & integer_literal_value(right)?),
        E::BinaryOp {
            left,
            op: BO::BitXor,
            right,
        } => Some(integer_literal_value(left)? ^ integer_literal_value(right)?),
        E::BinaryOp {
            left,
            op: BO::BitOr,
            right,
        } => Some(integer_literal_value(left)? | integer_literal_value(right)?),
        E::BinaryOp {
            left,
            op: BO::ShiftLeft,
            right,
        } => {
            let shift = u32::try_from(integer_literal_value(right)?).ok()?;
            integer_literal_value(left)?.checked_shl(shift)
        }
        E::BinaryOp {
            left,
            op: BO::ShiftRight,
            right,
        } => {
            let shift = u32::try_from(integer_literal_value(right)?).ok()?;
            integer_literal_value(left)?.checked_shr(shift)
        }
        E::UnaryBitNot(inner) => Some(!integer_literal_value(inner)?),
        _ => None,
    }
}
pub(crate) fn pointer_arithmetic_parts(expr: &Expr) -> Option<(&Expr, i64)> {
    use crate::script::ast::Expr as E;

    fn collect_offset(expr: &Expr, acc: i64) -> Option<(&Expr, i64)> {
        use crate::script::ast::BinaryOp as BO;
        use crate::script::ast::Expr as E;

        match expr {
            E::BinaryOp {
                left,
                op: BO::Add,
                right,
            } => match (&**left, &**right) {
                (ptr_side, int_expr) if integer_literal_value(int_expr).is_some() => {
                    let index = integer_literal_value(int_expr)?;
                    collect_offset(ptr_side, acc.checked_add(index)?)
                }
                (int_expr, ptr_side) if integer_literal_value(int_expr).is_some() => {
                    let index = integer_literal_value(int_expr)?;
                    collect_offset(ptr_side, acc.checked_add(index)?)
                }
                _ => Some((expr, acc)),
            },
            E::BinaryOp {
                left,
                op: BO::Subtract,
                right,
            } => match &**right {
                int_expr if integer_literal_value(int_expr).is_some() => {
                    let index = integer_literal_value(int_expr)?;
                    collect_offset(left, acc.checked_sub(index)?)
                }
                _ => Some((expr, acc)),
            },
            _ => Some((expr, acc)),
        }
    }

    let E::BinaryOp { .. } = expr else {
        return None;
    };

    let (base, index) = collect_offset(expr, 0)?;
    match base {
        E::BinaryOp { .. } => None,
        _ => Some((base, index)),
    }
}

/// Split an object access at its first runtime index. Only the prefix can
/// be folded into DWARF locations (including registers and DW_OP_piece).
#[derive(Default)]
pub(crate) struct Access {
    pub root: String,
    prefix: VariableAccessPath,
    tail: Vec<Step>,
}

fn integer() -> ResolvedType {
    ResolvedType::synthetic(TypeInfo::BaseType {
        name: "size_t".into(),
        size: 8,
        encoding: ghostscope_dwarf::constants::DW_ATE_unsigned.0 as u16,
    })
}

enum Step {
    Method(String),
    Index(Expr),
    Project(VariableAccessSegment),
}

pub(crate) struct BoundAccess {
    pub prefix: VariableReadPlan,
    pub steps: Vec<BoundStep>,
    pub result: ResolvedType,
}

pub(crate) enum BoundStep {
    LoadPointer(TypeInfo),
    Offset(u64),
    Index {
        index: Expr,
        stride: u64,
    },
    Traversal {
        layout: ghostscope_dwarf::TraversalLayout,
        op: TraversalOp<Expr>,
    },
    Sequence {
        layout: ghostscope_dwarf::SequenceLayout,
        op: SequenceOp<Expr>,
    },
    Variant {
        condition: Box<ghostscope_dwarf::ValueNestedVariantCondition>,
        require: bool,
    },
    RequirePresent(u64),
    RequirePointer(u64),
    Inspect(Inspection),
}

/// The index is an expression during binding and an integer value after lowering.
pub(crate) enum SequenceOp<I> {
    Index(I),
    Last,
    Len,
    Capacity,
    Empty,
    Data,
}

/// Segmented storage exposes neither a contiguous data pointer nor capacity.
pub(crate) enum TraversalOp<I> {
    Index(I),
    Last,
    Len,
    Empty,
}

pub(crate) enum Inspection {
    Pointer(u64),
    Flag(u64),
    Count {
        offset: u64,
        subtract: u64,
        empty: bool,
    },
    VariantIndex {
        offset: u64,
        valueless: u8,
    },
    StrongCount {
        control: u64,
        count: u64,
        expired: bool,
    },
}

impl Access {
    fn push(&mut self, segment: VariableAccessSegment) {
        if self.tail.is_empty() {
            self.prefix.segments.push(segment);
        } else {
            self.tail.push(match segment {
                VariableAccessSegment::ArrayIndex(i) => Step::Index(Expr::Int(i)),
                other => Step::Project(other),
            });
        }
    }

    pub fn variable(name: &str) -> Self {
        Self {
            root: name.to_owned(),
            ..Self::default()
        }
    }

    pub fn from_expr(expr: &Expr) -> Result<Option<Self>, String> {
        let (base, segment) = match expr {
            Expr::Variable(name) => return Ok(Some(Self::variable(name))),
            Expr::MemberAccess(obj, selector) if selector.call => {
                if !selector.qualifier.is_empty() {
                    return Err("qualified method calls are not supported".into());
                }
                let Some(mut access) = Self::from_expr(obj)? else {
                    return Err("read-only method needs a typed object".into());
                };
                // Bind p->observer() exactly like (*p).observer(). This
                // reuses the null and engagement checks of each receiver.
                if selector.op == MemberOp::Arrow {
                    access
                        .tail
                        .push(Step::Project(VariableAccessSegment::Dereference));
                }
                access.tail.push(Step::Method(selector.field.clone()));
                return Ok(Some(access));
            }
            Expr::MemberAccess(obj, selector) if selector.op == MemberOp::Arrow => {
                // Alias expansion may expose an address-of or constant pointer
                // arithmetic. Both select the object before applying the field.
                let record = VariableAccessSegment::ExplicitMember {
                    base: MemberBase::Record,
                    qualifier: selector.qualifier.clone(),
                    field: selector.field.clone(),
                };
                if let Expr::AddressOf(inner) = obj.as_ref() {
                    (inner.as_ref(), record)
                } else if let Some((ptr, offset)) = pointer_arithmetic_parts(obj) {
                    let Some(mut access) = Self::from_expr(ptr)? else {
                        return Ok(None);
                    };
                    access.push(VariableAccessSegment::ArrayIndex(offset));
                    access.push(record);
                    return Ok(Some(access));
                } else {
                    (obj.as_ref(), selector.segment())
                }
            }
            Expr::MemberAccess(obj, selector) => (obj.as_ref(), selector.segment()),
            Expr::TupleAccess(obj, index) => {
                (obj.as_ref(), VariableAccessSegment::TupleIndex(*index))
            }
            Expr::PointerDeref(obj) => {
                if let Expr::AddressOf(inner) = obj.as_ref() {
                    return Self::from_expr(inner);
                }
                match pointer_arithmetic_parts(obj) {
                    Some((ptr, offset)) => (ptr, VariableAccessSegment::ArrayIndex(offset)),
                    None => (obj.as_ref(), VariableAccessSegment::Dereference),
                }
            }
            Expr::ArrayAccess(obj, index) => {
                let Some(literal) = integer_literal_value(index) else {
                    let Some(mut access) = Self::from_expr(obj)? else {
                        return Ok(None);
                    };
                    access.tail.push(Step::Index(*index.clone()));
                    return Ok(Some(access));
                };
                let (ptr, offset) = pointer_arithmetic_parts(obj).unwrap_or((obj, 0));
                let index = offset
                    .checked_add(literal)
                    .ok_or("array index offset overflow after pointer arithmetic")?;
                (ptr, VariableAccessSegment::ArrayIndex(index))
            }
            _ => return Ok(None),
        };
        let Some(mut access) = Self::from_expr(base)? else {
            return Ok(None);
        };
        access.push(segment);
        Ok(Some(access))
    }

    /// Keep native paths in DWARF storage, including register-backed
    /// fields. Split at the first operator requiring a verified adapter.
    pub fn split_object_access(
        &mut self,
        analyzer: &DwarfAnalyzer,
        address: &ModuleAddress,
    ) -> ghostscope_dwarf::Result<()> {
        for (position, segment) in self.prefix.segments.iter().enumerate() {
            if !matches!(
                segment,
                VariableAccessSegment::ArrayIndex(_)
                    | VariableAccessSegment::Dereference
                    | VariableAccessSegment::TupleIndex(_)
                    | VariableAccessSegment::ExplicitMember {
                        base: MemberBase::Pointer,
                        ..
                    }
            ) {
                continue;
            }
            // Tuple fields and -> only need dynamic binding for C++.
            if !matches!(
                segment,
                VariableAccessSegment::ArrayIndex(_) | VariableAccessSegment::Dereference
            ) && !analyzer.is_cpp_scope(&analyzer.resolve_pc(address)?)?
            {
                continue;
            }
            let base = Self {
                root: self.root.clone(),
                prefix: VariableAccessPath::new(self.prefix.segments[..position].to_vec()),
                tail: vec![],
            };
            let Some(plan) = base.bind_prefix(analyzer, address)? else {
                break;
            };
            match plan.dwarf_type.as_ref().map(strip_type_aliases) {
                Some(TypeInfo::StructType { .. }) => {}
                Some(TypeInfo::PointerType { .. })
                    if matches!(segment, VariableAccessSegment::ArrayIndex(_)) =>
                {
                    // A literal subscript would otherwise be folded into
                    // pointer arithmetic before the Rust adapter sees it.
                    let Some(ty) = analyzer.resolved_type_for_plan(&plan)? else {
                        continue;
                    };
                    if analyzer.rust_referent(&ty)?.is_none() {
                        continue;
                    }
                }
                _ => continue,
            }
            if !matches!(segment, VariableAccessSegment::ArrayIndex(_)) {
                let Some(ty) = analyzer.resolved_type_for_plan(&plan)? else {
                    continue;
                };
                if analyzer
                    .cpp_object(&ty, plan.module_path.as_deref())?
                    .is_none()
                    && !matches!(
                        analyzer.rust_object(&ty, plan.module_path.as_deref())?,
                        Some(ghostscope_dwarf::RustObject::Owner { .. })
                    )
                {
                    continue;
                }
            }
            let mut steps = self
                .prefix
                .segments
                .split_off(position)
                .into_iter()
                .map(|seg| match seg {
                    VariableAccessSegment::ArrayIndex(i) => Step::Index(Expr::Int(i)),
                    other => Step::Project(other),
                })
                .collect::<Vec<_>>();
            steps.append(&mut self.tail);
            self.tail = steps;
            break;
        }
        Ok(())
    }

    pub fn is_dynamic(&self) -> bool {
        !self.tail.is_empty()
    }

    pub fn bind_prefix(
        &self,
        analyzer: &DwarfAnalyzer,
        address: &ModuleAddress,
    ) -> ghostscope_dwarf::Result<Option<VariableReadPlan>> {
        let context = analyzer.resolve_pc(address)?;
        if self.root.contains("::") {
            return analyzer
                .plan_cpp_qualified_access(&context, &self.root, &self.prefix)
                .map(Some);
        }
        if let Some(plan) =
            analyzer.plan_variable_access_by_name(&context, &self.root, &self.prefix)?
        {
            return Ok(Some(plan));
        }
        // Only absence of a local declaration permits global lookup.
        Ok(analyzer
            .plan_global_access_read_plan_at_address(address, &self.root, &self.prefix)?
            .map(|(_, plan)| plan))
    }

    /// Project the entire tail without creating LLVM values or evaluating
    /// index expressions. The first index starts from the prefix's array
    /// address or pointer value. Later pointers are loads from that address.
    pub fn bind_tail(
        self,
        analyzer: &DwarfAnalyzer,
        prefix: VariableReadPlan,
    ) -> Result<BoundAccess, String> {
        let mut current = analyzer
            .resolved_type_for_plan(&prefix)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("missing type for '{}'", prefix.name))?;
        let mut steps = Vec::new();
        let project = |ty: &ResolvedType, segment: &VariableAccessSegment| {
            analyzer
                .project_resolved_type(ty, segment, prefix.module_path.as_deref())
                .map_err(|e| e.to_string())
        };
        // Both native and unwrapped receivers expose the referenced object,
        // including when the caller takes the member's address.
        let project_member = |record: &ResolvedType,
                              member: &VariableAccessSegment,
                              steps: &mut Vec<BoundStep>|
         -> Result<ResolvedType, String> {
            let projected = project(record, member)?;
            let TypeProjectionLayout::Member { offset } = projected.layout else {
                return Err("expected a member projection".into());
            };
            steps.push(BoundStep::Offset(offset));
            let ty = projected.resolved_type;
            if matches!(
                strip_type_aliases(&ty.summary),
                TypeInfo::PointerType { .. }
            ) {
                if let Some(id) = ty.identity.layout_dwarf_id() {
                    if let Some(target) = analyzer.cpp_referent(id).map_err(|e| e.to_string())? {
                        steps.push(BoundStep::LoadPointer(ty.summary));
                        return Ok(target);
                    }
                }
            }
            Ok(ty)
        };
        for step in self.tail {
            let mut pointer = matches!(
                strip_type_aliases(&current.summary),
                TypeInfo::PointerType { .. }
            );
            // Pointer-returning observers already produced the pointer value.
            let pointer_value = matches!(
                steps.last(),
                Some(
                    BoundStep::Inspect(Inspection::Pointer(_))
                        | BoundStep::Sequence {
                            op: SequenceOp::Data,
                            ..
                        }
                )
            );
            if pointer && !steps.is_empty() && !pointer_value {
                steps.push(BoundStep::LoadPointer(current.summary.clone()));
            }
            if pointer && matches!(step, Step::Method(_) | Step::Index(_)) {
                // The prefix or LoadPointer above already supplies the
                // first address. Each further reference needs another load.
                let (target, depth) = rust::receiver(analyzer, current)?;
                current = target;
                for _ in 1..depth {
                    steps.push(BoundStep::RequirePointer(0));
                }
                pointer = matches!(
                    strip_type_aliases(&current.summary),
                    TypeInfo::PointerType { .. }
                );
            }
            if matches!(step, Step::Method(_)) && pointer {
                return Err("method receiver does not match . or ->".into());
            }
            let needs_adapter = matches!(step, Step::Method(..))
                || (!pointer
                    && matches!(
                        step,
                        Step::Index(_)
                            | Step::Project(
                                VariableAccessSegment::TupleIndex(_)
                                    | VariableAccessSegment::Dereference
                                    | VariableAccessSegment::ExplicitMember {
                                        base: MemberBase::Pointer,
                                        ..
                                    }
                            )
                    ));
            if matches!(
                step,
                Step::Method(_)
                    | Step::Index(_)
                    | Step::Project(VariableAccessSegment::Dereference)
            ) && current
                .origin
                .as_ref()
                .is_some_and(|o| o.language == ghostscope_dwarf::SourceLanguage::Rust)
                && matches!(
                    strip_type_aliases(&current.summary),
                    TypeInfo::StructType { .. } | TypeInfo::VariantType { .. }
                )
            {
                if let Some(object) = analyzer
                    .rust_object(&current, prefix.module_path.as_deref())
                    .map_err(|e| e.to_string())?
                {
                    current = rust::bind_object(object, step, &mut steps)?;
                    continue;
                }
            }
            // Rust tuples also use .0 on a struct-shaped DWARF type.
            // Preserve native member projection outside C++ receivers.
            if needs_adapter
                && current
                    .origin
                    .as_ref()
                    .is_some_and(|origin| origin.language == ghostscope_dwarf::SourceLanguage::Cpp)
                && matches!(
                    strip_type_aliases(&current.summary),
                    TypeInfo::StructType { .. }
                )
            {
                let object = analyzer
                    .cpp_object(&current, prefix.module_path.as_deref())
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| {
                        format!(
                            "no verified read-only operation for '{}'",
                            current.summary.type_name()
                        )
                    })?;
                let (result, member) = cpp::bind_object(object, step, &mut steps)?;
                current = result;
                if let Some(member) = member {
                    let member = member.on_record(true).map_err(|e| e.to_string())?;
                    current = project_member(&current, &member, &mut steps)?;
                }
                continue;
            }
            match step {
                Step::Method(method) => {
                    return Err(format!("unsupported read-only operation {method}()"))
                }
                Step::Index(index) => {
                    // Only the stride and element identity are requested here.
                    let projected = project(&current, &VariableAccessSegment::ArrayIndex(0))?;
                    let TypeProjectionLayout::Element { stride, .. } = projected.layout else {
                        return Err("expected an element projection".into());
                    };
                    steps.push(BoundStep::Index { index, stride });
                    current = projected.resolved_type;
                }
                Step::Project(VariableAccessSegment::Dereference) => {
                    if pointer_value {
                        steps.push(BoundStep::Offset(0));
                    }
                    current = project(&current, &VariableAccessSegment::Dereference)?.resolved_type;
                }
                Step::Project(member) => {
                    let member = member.on_record(pointer).map_err(|e| e.to_string())?;
                    if pointer {
                        current =
                            project(&current, &VariableAccessSegment::Dereference)?.resolved_type;
                    }
                    current = project_member(&current, &member, &mut steps)?;
                }
            }
        }
        Ok(BoundAccess {
            prefix,
            steps,
            result: current,
        })
    }
}

pub(crate) fn access_path_from_expr(
    expr: &Expr,
) -> Result<Option<(String, VariableAccessPath)>, String> {
    Ok(Access::from_expr(expr)?
        .filter(|a| !a.is_dynamic())
        .map(|a| (a.root, a.prefix)))
}

/// A bitfield shares its storage unit with other fields. The address of
/// that storage unit would misrepresent the selected source-level object.
pub(crate) fn check_addressable_type(ty: &TypeInfo) -> Result<(), String> {
    if matches!(strip_type_aliases(ty), TypeInfo::BitfieldType { .. }) {
        return Err("cannot take the address of a bitfield".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
