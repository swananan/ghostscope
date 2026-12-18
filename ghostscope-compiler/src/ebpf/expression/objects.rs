//! Lower validated object comparisons to the existing short-circuit and
//! bounded byte-comparison operators. Never compare a truncated prefix.
use super::{CodeGenError, EbpfContext, Expr, ResolvedType, Result};
use crate::script::{BinaryOp, MemberSelector};
use ghostscope_dwarf::{strip_type_aliases, CppObject, HandleKind, TypeIdentity, TypeInfo};
use inkwell::{values::BasicValueEnum, IntPredicate};

fn call(expr: &Expr, name: &str) -> Expr {
    let mut selector = MemberSelector::from(name);
    selector.call = true;
    Expr::MemberAccess(Box::new(expr.clone()), selector)
}
fn binary(left: Expr, op: BinaryOp, right: Expr) -> Expr {
    Expr::BinaryOp {
        left: Box::new(left),
        op,
        right: Box::new(right),
    }
}

enum ObjectComparison<'a> {
    Null { handle: &'a Expr, null: &'a Expr },
    Bytes { value: &'a Expr, other: &'a Expr },
}

impl<'ctx> EbpfContext<'ctx, '_> {
    fn object_for_expr(&mut self, e: &Expr) -> Result<Option<CppObject>> {
        let Some(analyzer) = self.process_analyzer else {
            return Ok(None);
        };
        if !matches!(
            e,
            Expr::Variable(_)
                | Expr::MemberAccess(..)
                | Expr::ArrayAccess(..)
                | Expr::PointerDeref(..)
                | Expr::TupleAccess(..)
        ) {
            return Ok(None);
        }
        let Some((summary, Some(id))) = self.query_access_layout(e)? else {
            return Ok(None);
        };
        if !matches!(strip_type_aliases(&summary), TypeInfo::StructType { .. }) {
            return Ok(None);
        }
        let origin = analyzer
            .type_origin(id)
            .map_err(|e| CodeGenError::DwarfError(e.to_string()))?;
        let ty = ResolvedType::new(summary, TypeIdentity::Dwarf(id), origin);
        analyzer
            .cpp_object(&ty, analyzer.module_path_for_id(id.module))
            .map_err(|e| CodeGenError::DwarfError(e.to_string()))
    }

    fn plan_object_comparison<'a>(
        &mut self,
        a: &'a Expr,
        op: &BinaryOp,
        b: &'a Expr,
    ) -> Result<Option<ObjectComparison<'a>>> {
        if !matches!(op, BinaryOp::Equal | BinaryOp::NotEqual) {
            return Ok(None);
        }
        let (value, other) =
            if matches!(a, Expr::String(_)) || matches!(a, Expr::Variable(n) if n == "nullptr") {
                (b, a)
            } else {
                (a, b)
            };
        if matches!(other, Expr::Variable(n) if n == "nullptr" && !self.variable_exists(n) && !self.alias_variable_exists(n))
        {
            if matches!(
                self.object_for_expr(value)?,
                Some(CppObject::Handle {
                    kind: HandleKind::Shared | HandleKind::Unique,
                    ..
                })
            ) {
                return Ok(Some(ObjectComparison::Null {
                    handle: value,
                    null: other,
                }));
            }
            return Ok(None);
        }
        if !matches!(
            other,
            Expr::String(_)
                | Expr::Variable(_)
                | Expr::MemberAccess(..)
                | Expr::ArrayAccess(..)
                | Expr::PointerDeref(..)
                | Expr::TupleAccess(..)
        ) || !matches!(
            self.object_for_expr(value)?,
            Some(CppObject::Sequence { bytes: true, .. })
        ) {
            return Ok(None);
        }
        Ok(Some(ObjectComparison::Bytes { value, other }))
    }

    // Printed comparisons lower to memory reads just like explicit memcmp.
    // Request the same diagnostic slot even when no builtin occurs in the AST.
    pub(in crate::ebpf) fn is_object_comparison(
        &mut self,
        a: &Expr,
        op: &BinaryOp,
        b: &Expr,
    ) -> Result<bool> {
        Ok(self.plan_object_comparison(a, op, b)?.is_some())
    }

    pub(super) fn object_comparison(
        &mut self,
        a: &Expr,
        op: &BinaryOp,
        b: &Expr,
    ) -> Result<Option<BasicValueEnum<'ctx>>> {
        let (value, other) = match self.plan_object_comparison(a, op, b)? {
            Some(ObjectComparison::Bytes { value, other }) => (value, other),
            Some(ObjectComparison::Null { handle, null }) => {
                return self
                    .compile_expr(&binary(call(handle, "get"), op.clone(), null.clone()))
                    .map(Some)
            }
            None => return Ok(None),
        };
        let ty = self.context.i64_type();
        let cap = self.compile_options.compare_cap as u64;
        let (rhs, right_len) = if let Expr::String(literal) = other {
            if literal.len() as u64 > cap {
                return Err(CodeGenError::TypeError(
                    "string literal exceeds ebpf.compare_cap".into(),
                ));
            }
            let bytes = Expr::BuiltinCall {
                name: "hex".into(),
                args: vec![Expr::String(
                    literal
                        .as_bytes()
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect(),
                )],
            };
            (bytes, ty.const_int(literal.len() as u64, false))
        } else if matches!(
            self.object_for_expr(other)?,
            Some(CppObject::Sequence { bytes: true, .. })
        ) {
            (
                call(other, "data"),
                self.compile_expr(&call(other, "size"))?.into_int_value(),
            )
        } else {
            return Err(CodeGenError::TypeError(
                "string equality requires a string, string_view or literal".into(),
            ));
        };
        let left_len = self.compile_expr(&call(value, "size"))?.into_int_value();
        let err = |e: inkwell::builder::BuilderError| CodeGenError::Builder(e.to_string());
        let same = self
            .builder
            .build_int_compare(IntPredicate::EQ, left_len, right_len, "lengths_equal")
            .map_err(err)?;
        // Unequal lengths need no reads. Check the complete 64-bit length
        // before the memcmp primitive narrows its argument to 32 bits.
        let len = self
            .builder
            .build_select(same, left_len, ty.const_zero(), "compare_bytes")
            .map_err(err)?
            .into_int_value();
        let fits = self
            .builder
            .build_int_compare(
                IntPredicate::ULE,
                len,
                ty.const_int(cap, false),
                "fits_compare_cap",
            )
            .map_err(err)?;
        let status = if self.condition_context_active {
            Some(self.get_or_create_cond_error_slot()?)
        } else {
            None
        };
        let checked = self.checked_result(len, fits, status)?;
        let bytes = self
            .compare_memory(&call(value, "data"), &rhs, checked.value)?
            .into_int_value();
        let equal = self
            .builder
            .build_and(same, bytes, "equal_strings")
            .map_err(err)?;
        let matched = if *op == BinaryOp::NotEqual {
            self.builder
                .build_not(equal, "unequal_strings")
                .map_err(err)?
        } else {
            equal
        };
        Ok(Some(
            self.builder
                .build_and(fits, matched, "valid_comparison")
                .map_err(err)?
                .into(),
        ))
    }
}
