//! eBPF expression semantic planning.
//!
//! This module keeps expression classification and policy decisions separate
//! from LLVM IR construction. The emitter still owns block layout and helper
//! calls; the plan records what semantic path should be emitted.

use super::context::{CodeGenError, EbpfContext, Result};
use crate::script::{BinaryOp, Expr};

use ghostscope_dwarf::CIntegerComparisonType;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum BinaryEmitKind {
    LogicalOr,
    LogicalAnd,
    StringComparison(StringComparisonPlan),
    Eager,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct StringComparisonPlan {
    pub(super) literal: String,
    pub(super) literal_on_left: bool,
    pub(super) equal: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct BinaryExprPlan {
    pub(super) op: BinaryOp,
    pub(super) emit_kind: BinaryEmitKind,
    pub(super) unsigned_width: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BuiltinCallPlan {
    Memcmp,
    Strncmp,
    StartsWith,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SpecialVarPlan {
    Pid,
    Tid,
    HostPid,
    InputPid,
    Timestamp,
    Pc,
    Sp,
}

impl SpecialVarPlan {
    pub(super) fn supported_display() -> &'static str {
        "$pid, $tid, $host_pid, $input_pid, $timestamp, $pc, $sp"
    }
}

impl<'ctx, 'dw> EbpfContext<'ctx, 'dw> {
    pub(super) fn plan_builtin_call(&self, name: &str, args: &[Expr]) -> Result<BuiltinCallPlan> {
        match name {
            "memcmp" => {
                if args.len() != 3 {
                    return Err(CodeGenError::TypeError("memcmp expects 3 arguments".into()));
                }
                Ok(BuiltinCallPlan::Memcmp)
            }
            "strncmp" => {
                if args.len() != 3 {
                    return Err(CodeGenError::TypeError(
                        "strncmp expects 3 arguments".into(),
                    ));
                }
                Ok(BuiltinCallPlan::Strncmp)
            }
            "starts_with" | ".starts_with" => {
                if args.len() != 2 {
                    return Err(CodeGenError::TypeError(
                        "starts_with expects 2 arguments".into(),
                    ));
                }
                Ok(BuiltinCallPlan::StartsWith)
            }
            _ => Err(CodeGenError::NotImplemented(format!(
                "Unknown builtin function: {name}"
            ))),
        }
    }

    pub(super) fn plan_special_variable(&self, name: &str) -> Result<SpecialVarPlan> {
        match name {
            "pid" => Ok(SpecialVarPlan::Pid),
            "tid" => Ok(SpecialVarPlan::Tid),
            "host_pid" => Ok(SpecialVarPlan::HostPid),
            "input_pid" => Ok(SpecialVarPlan::InputPid),
            "timestamp" => Ok(SpecialVarPlan::Timestamp),
            "pc" => Ok(SpecialVarPlan::Pc),
            "sp" => Ok(SpecialVarPlan::Sp),
            _ => Err(CodeGenError::NotImplemented(format!(
                "Unknown special variable '${name}'. Supported: {}",
                SpecialVarPlan::supported_display()
            ))),
        }
    }

    /// Preserve script bindings and perform contextual conversions before the
    /// generic integer planner can erase the C++ operand identities.
    pub(super) fn bind_cpp_operands<'a>(
        &mut self,
        left: &'a Expr,
        op: &BinaryOp,
        right: &'a Expr,
    ) -> Result<(&'a Expr, &'a Expr)> {
        use crate::sema::cpp::{bind_comparison, Operand};
        use ghostscope_dwarf::{strip_type_aliases, TypeInfo};
        if !matches!(
            op,
            BinaryOp::Equal
                | BinaryOp::NotEqual
                | BinaryOp::LessThan
                | BinaryOp::LessEqual
                | BinaryOp::GreaterThan
                | BinaryOp::GreaterEqual
        ) {
            return Ok((left, right));
        }
        let (Some(analyzer), Some(context)) = (
            self.process_analyzer,
            self.current_compile_time_context.as_ref(),
        ) else {
            return Ok((left, right));
        };
        let address = ghostscope_dwarf::ModuleAddress::new(
            context.module_path.clone().into(),
            context.pc_address,
        );
        if !analyzer
            .resolve_pc(&address)
            .and_then(|ctx| analyzer.is_cpp_scope(&ctx))
            .map_err(|e| CodeGenError::DwarfError(e.to_string()))?
        {
            return Ok((left, right));
        }
        let mut classify = |expr: &Expr| -> Result<Operand> {
            let layout = match expr {
                Expr::Variable(name) if self.alias_variable_exists(name) => {
                    return Ok(Operand::Pointer)
                }
                Expr::Variable(name) if self.variable_exists(name) => return Ok(Operand::Other),
                Expr::Variable(name) if name == "nullptr" => return Ok(Operand::Nullptr),
                Expr::AddressOf(_) => return Ok(Operand::Pointer),
                Expr::Cast { target_type, .. } => {
                    let ty = self.resolve_cast_target(target_type)?;
                    Some((ty.summary, ty.identity.layout_dwarf_id()))
                }
                _ => self.query_access_layout(expr)?,
            };
            let Some((ty, id)) = layout else {
                return Ok(Operand::Other);
            };
            match strip_type_aliases(&ty) {
                TypeInfo::PointerType { .. } => Ok(Operand::Pointer),
                TypeInfo::ScopedEnumType { .. } => {
                    let missing = || CodeGenError::TypeError("missing scoped enum identity".into());
                    let id = analyzer
                        .cpp_enum_identity(id.ok_or_else(missing)?)
                        .map_err(|e| CodeGenError::DwarfError(e.to_string()))?
                        .ok_or_else(missing)?;
                    Ok(Operand::ScopedEnum(id))
                }
                _ => Ok(Operand::Other),
            }
        };
        bind_comparison(left, op, right, classify(left)?, classify(right)?)
            .map_err(CodeGenError::TypeError)
    }

    pub(super) fn plan_binary_expr(
        &mut self,
        left: &Expr,
        op: &BinaryOp,
        right: &Expr,
    ) -> Result<BinaryExprPlan> {
        let shape = BinaryOpShape::from_op(op);

        if (shape.is_integer_op || shape.is_ordered)
            && (self.is_dwarf_aggregate_expr(left) || self.is_dwarf_aggregate_expr(right))
        {
            return Err(CodeGenError::TypeError(
                "Unsupported arithmetic/ordered comparison involving struct/union/array, or unsupported bitwise operation involving struct/union/array. Select a scalar field (e.g., 'obj.field'), or use '&expr +/- <integer literal>' in an alias/address context if you need a raw address."
                    .to_string(),
            ));
        }

        if shape.is_ordered && (self.is_pointer_like_expr(left) || self.is_pointer_like_expr(right))
        {
            return Err(CodeGenError::TypeError(
                "Pointer ordered comparison ('<', '<=', '>', '>=') is not supported. Use '==' or '!=' to compare addresses. If you need to adjust an address, use '&expr +/- <integer literal>' in an alias/address context; to compare values, select a scalar field (e.g., 'obj.field')."
                    .to_string(),
            ));
        }

        let emit_kind = match op {
            BinaryOp::Equal | BinaryOp::NotEqual => {
                if let Expr::String(literal) = left {
                    BinaryEmitKind::StringComparison(StringComparisonPlan {
                        literal: literal.clone(),
                        literal_on_left: true,
                        equal: matches!(op, BinaryOp::Equal),
                    })
                } else if let Expr::String(literal) = right {
                    BinaryEmitKind::StringComparison(StringComparisonPlan {
                        literal: literal.clone(),
                        literal_on_left: false,
                        equal: matches!(op, BinaryOp::Equal),
                    })
                } else {
                    BinaryEmitKind::Eager
                }
            }
            BinaryOp::LogicalOr => BinaryEmitKind::LogicalOr,
            BinaryOp::LogicalAnd => BinaryEmitKind::LogicalAnd,
            _ => BinaryEmitKind::Eager,
        };

        // Equality also needs the converted operands, even though the result
        // of every comparison is a boolean.
        let operand_type = if shape.is_ordered
            || (matches!(op, BinaryOp::Equal | BinaryOp::NotEqual)
                && matches!(emit_kind, BinaryEmitKind::Eager))
        {
            self.common_integer_type(left, right)
        } else {
            self.binary_integer_result_type(left, op, right)
        };
        let unsigned_width = operand_type
            .filter(|ty| ty.is_unsigned)
            .map(|ty| (ty.size * 8) as u32);

        Ok(BinaryExprPlan {
            op: op.clone(),
            emit_kind,
            unsigned_width,
        })
    }

    // Reuse the same conversions for emission and for the parent expression.
    // A comparison produces a boolean even when its operands are unsigned.
    pub(super) fn binary_integer_result_type(
        &mut self,
        left: &Expr,
        op: &BinaryOp,
        right: &Expr,
    ) -> Option<CIntegerComparisonType> {
        if matches!(op, BinaryOp::ShiftLeft | BinaryOp::ShiftRight) {
            return self
                .dwarf_integer_comparison_expr(left)
                .map(CIntegerComparisonType::promoted);
        }
        if BinaryOpShape::from_op(op).is_integer_op {
            return self.common_integer_type(left, right);
        }
        None
    }

    fn common_integer_type(&mut self, left: &Expr, right: &Expr) -> Option<CIntegerComparisonType> {
        let lhs = self.dwarf_integer_comparison_expr(left);
        let rhs = self.dwarf_integer_comparison_expr(right);
        if lhs.is_none() && rhs.is_none() {
            return None;
        }
        let plan = ghostscope_dwarf::usual_c_arithmetic_comparison_plan(
            lhs.unwrap_or_else(CIntegerComparisonType::signed_i64),
            rhs.unwrap_or_else(CIntegerComparisonType::signed_i64),
        );
        Some(CIntegerComparisonType {
            size: plan.size,
            is_unsigned: plan.is_unsigned,
            bitfield_width: None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BinaryOpShape {
    is_integer_op: bool,
    is_ordered: bool,
}

impl BinaryOpShape {
    fn from_op(op: &BinaryOp) -> Self {
        Self {
            is_integer_op: matches!(
                op,
                BinaryOp::Add
                    | BinaryOp::Subtract
                    | BinaryOp::Multiply
                    | BinaryOp::Divide
                    | BinaryOp::Modulo
                    | BinaryOp::BitAnd
                    | BinaryOp::BitXor
                    | BinaryOp::BitOr
                    | BinaryOp::ShiftLeft
                    | BinaryOp::ShiftRight
            ),
            is_ordered: matches!(
                op,
                BinaryOp::LessThan
                    | BinaryOp::LessEqual
                    | BinaryOp::GreaterThan
                    | BinaryOp::GreaterEqual
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_plan_validates_arity() {
        let context = inkwell::context::Context::create();
        let ctx = EbpfContext::new(&context, "test", None, &crate::CompileOptions::default())
            .expect("context");

        assert_eq!(
            ctx.plan_builtin_call("memcmp", &[Expr::Int(1), Expr::Int(2), Expr::Int(3)])
                .unwrap(),
            BuiltinCallPlan::Memcmp
        );
        assert!(ctx.plan_builtin_call("memcmp", &[Expr::Int(1)]).is_err());
        assert!(ctx.plan_builtin_call("unknown", &[]).is_err());
    }

    #[test]
    fn special_var_plan_accepts_documented_names() {
        let context = inkwell::context::Context::create();
        let ctx = EbpfContext::new(&context, "test", None, &crate::CompileOptions::default())
            .expect("context");

        assert_eq!(
            ctx.plan_special_variable("pid").unwrap(),
            SpecialVarPlan::Pid
        );
        assert_eq!(ctx.plan_special_variable("sp").unwrap(), SpecialVarPlan::Sp);
        assert!(ctx.plan_special_variable("bogus").is_err());
    }

    #[test]
    fn binary_shape_classifies_ops_for_planning() {
        let add = BinaryOpShape::from_op(&BinaryOp::Add);
        assert!(add.is_integer_op);
        assert!(!add.is_ordered);

        let lt = BinaryOpShape::from_op(&BinaryOp::LessThan);
        assert!(!lt.is_integer_op);
        assert!(lt.is_ordered);

        let bit_and = BinaryOpShape::from_op(&BinaryOp::BitAnd);
        assert!(bit_and.is_integer_op);
    }
}
