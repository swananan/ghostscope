//! Expression access planning independent of LLVM and target code generation.
pub(crate) mod cpp;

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

enum Step {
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
    CheckedIndex {
        index: Expr,
        range: ghostscope_dwarf::PointerRangeLayout,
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

    /// A constant index into a container still depends on its runtime
    /// descriptor. Keep ordinary arrays folded into DWARF storage locations.
    pub fn split_container_index(
        &mut self,
        analyzer: &DwarfAnalyzer,
        address: &ModuleAddress,
    ) -> ghostscope_dwarf::Result<()> {
        for (position, segment) in self.prefix.segments.iter().enumerate() {
            if !matches!(segment, VariableAccessSegment::ArrayIndex(_)) {
                continue;
            }
            if !analyzer.is_cpp_scope(&analyzer.resolve_pc(address)?)? {
                break;
            }
            let base = Self {
                root: self.root.clone(),
                prefix: VariableAccessPath::new(self.prefix.segments[..position].to_vec()),
                tail: vec![],
            };
            let Some(plan) = base.bind_prefix(analyzer, address)? else {
                break;
            };
            if !matches!(
                plan.dwarf_type.as_ref().map(strip_type_aliases),
                Some(TypeInfo::StructType { .. })
            ) {
                continue;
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
        for step in self.tail {
            let pointer = matches!(
                strip_type_aliases(&current.summary),
                TypeInfo::PointerType { .. }
            );
            if pointer && !steps.is_empty() {
                steps.push(BoundStep::LoadPointer(current.summary.clone()));
            }
            match step {
                Step::Index(index) => {
                    if matches!(
                        strip_type_aliases(&current.summary),
                        TypeInfo::StructType { .. }
                    ) {
                        let (range, element) = analyzer
                            .checked_sequence_layout(&current, prefix.module_path.as_deref())
                            .map_err(|e| e.to_string())?;
                        steps.push(BoundStep::CheckedIndex { index, range });
                        current = element;
                        continue;
                    }
                    // Only the stride and element identity are requested here.
                    let projected = project(&current, &VariableAccessSegment::ArrayIndex(0))?;
                    let TypeProjectionLayout::Element { stride } = projected.layout else {
                        return Err("expected an element projection".into());
                    };
                    steps.push(BoundStep::Index { index, stride });
                    current = projected.resolved_type;
                }
                Step::Project(VariableAccessSegment::Dereference) => {
                    current = project(&current, &VariableAccessSegment::Dereference)?.resolved_type;
                }
                Step::Project(member) => {
                    let member = member.on_record(pointer).map_err(|e| e.to_string())?;
                    if pointer {
                        current =
                            project(&current, &VariableAccessSegment::Dereference)?.resolved_type;
                    }
                    let projected = project(&current, &member)?;
                    let TypeProjectionLayout::Member { offset } = projected.layout else {
                        return Err("expected a member projection".into());
                    };
                    steps.push(BoundStep::Offset(offset));
                    current = projected.resolved_type;
                    if matches!(
                        strip_type_aliases(&current.summary),
                        TypeInfo::PointerType { .. }
                    ) {
                        if let Some(id) = current.identity.layout_dwarf_id() {
                            if let Some(target) =
                                analyzer.cpp_referent(id).map_err(|e| e.to_string())?
                            {
                                steps.push(BoundStep::LoadPointer(current.summary));
                                current = target;
                            }
                        }
                    }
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
