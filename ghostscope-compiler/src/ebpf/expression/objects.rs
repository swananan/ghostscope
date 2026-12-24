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

#[derive(Clone, Copy)]
enum StringKind {
    Rust,
    Cpp,
}
impl StringKind {
    fn length(self, expr: &Expr) -> Expr {
        call(
            expr,
            match self {
                Self::Rust => "len",
                Self::Cpp => "size",
            },
        )
    }
    fn data(self, expr: &Expr) -> Expr {
        call(
            expr,
            match self {
                Self::Rust => "as_ptr",
                Self::Cpp => "data",
            },
        )
    }
}
enum Comparable {
    String(StringKind),
    Handle,
}

enum ObjectComparison<'a> {
    Null {
        handle: &'a Expr,
        null: &'a Expr,
    },
    Bytes {
        value: &'a Expr,
        other: &'a Expr,
        kind: StringKind,
    },
}

impl<'ctx> EbpfContext<'ctx, '_> {
    fn object_for_expr(&mut self, e: &Expr) -> Result<Option<Comparable>> {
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
        if !matches!(
            strip_type_aliases(&summary),
            TypeInfo::StructType { .. } | TypeInfo::PointerType { .. }
        ) {
            return Ok(None);
        }
        let origin = analyzer
            .type_origin(id)
            .map_err(|e| CodeGenError::DwarfError(e.to_string()))?;
        let ty = ResolvedType::new(summary, TypeIdentity::Dwarf(id), origin);
        let path = analyzer.module_path_for_id(id.die.module);
        if ty
            .origin
            .as_ref()
            .is_some_and(|o| o.language == ghostscope_dwarf::SourceLanguage::Rust)
        {
            let (ty, _) =
                crate::sema::rust::receiver(analyzer, ty).map_err(CodeGenError::DwarfError)?;
            if !matches!(strip_type_aliases(&ty.summary), TypeInfo::StructType { .. }) {
                return Ok(None);
            }
            return Ok(
                match analyzer
                    .rust_object(&ty, path)
                    .map_err(|e| CodeGenError::DwarfError(e.to_string()))?
                {
                    Some(ghostscope_dwarf::RustObject::String(..)) => {
                        Some(Comparable::String(StringKind::Rust))
                    }
                    _ => None,
                },
            );
        }
        if !matches!(strip_type_aliases(&ty.summary), TypeInfo::StructType { .. }) {
            return Ok(None);
        }
        Ok(
            match analyzer
                .cpp_object(&ty, path)
                .map_err(|e| CodeGenError::DwarfError(e.to_string()))?
            {
                Some(CppObject::Sequence { bytes: true, .. }) => {
                    Some(Comparable::String(StringKind::Cpp))
                }
                Some(CppObject::Handle {
                    kind: HandleKind::Shared | HandleKind::Unique,
                    ..
                }) => Some(Comparable::Handle),
                _ => None,
            },
        )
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
        let (value, other) = if self.script_string_bytes(a).is_some()
            || matches!(a, Expr::Variable(n) if n == "nullptr")
        {
            (b, a)
        } else {
            (a, b)
        };
        if matches!(other, Expr::Variable(n) if n == "nullptr" && !self.variable_exists(n) && !self.alias_variable_exists(n))
        {
            if matches!(self.object_for_expr(value)?, Some(Comparable::Handle)) {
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
        ) {
            return Ok(None);
        }
        let Some(Comparable::String(kind)) = self.object_for_expr(value)? else {
            return Ok(None);
        };
        Ok(Some(ObjectComparison::Bytes { value, other, kind }))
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
        let (value, other, kind) = match self.plan_object_comparison(a, op, b)? {
            Some(ObjectComparison::Bytes { value, other, kind }) => (value, other, kind),
            Some(ObjectComparison::Null { handle, null }) => {
                return self
                    .compile_expr(&binary(call(handle, "get"), op.clone(), null.clone()))
                    .map(Some)
            }
            None => return Ok(None),
        };
        self.compare_strings(value, other, kind, op, false)
            .map(Some)
    }

    pub(super) fn object_starts_with(
        &mut self,
        value: &Expr,
        other: &Expr,
    ) -> Result<Option<BasicValueEnum<'ctx>>> {
        let Some(Comparable::String(kind)) = self.object_for_expr(value)? else {
            return Ok(None);
        };
        self.compare_strings(value, other, kind, &BinaryOp::Equal, true)
            .map(Some)
    }

    fn compare_strings(
        &mut self,
        value: &Expr,
        other: &Expr,
        kind: StringKind,
        op: &BinaryOp,
        prefix: bool,
    ) -> Result<BasicValueEnum<'ctx>> {
        let ty = self.context.i64_type();
        let cap = self.compile_options.compare_cap as u64;
        let (rhs, right_len) = if let Some(literal) = self.script_string_bytes(other) {
            if literal.len() as u64 > cap {
                return Err(CodeGenError::TypeError(
                    "string literal exceeds ebpf.compare_cap".into(),
                ));
            }
            let bytes = Expr::BuiltinCall {
                name: "hex".into(),
                args: vec![Expr::String(
                    literal.iter().map(|b| format!("{b:02x}")).collect(),
                )],
            };
            (bytes, ty.const_int(literal.len() as u64, false))
        } else if let Some(Comparable::String(rhs_kind)) = self.object_for_expr(other)? {
            (
                rhs_kind.data(other),
                self.compile_expr(&rhs_kind.length(other))?.into_int_value(),
            )
        } else {
            return Err(CodeGenError::TypeError(
                "string comparison requires a string, string_view or literal".into(),
            ));
        };
        let left_len = self.compile_expr(&kind.length(value))?.into_int_value();
        let err = |e: inkwell::builder::BuilderError| CodeGenError::Builder(e.to_string());
        let same = self
            .builder
            .build_int_compare(
                if prefix {
                    IntPredicate::UGE
                } else {
                    IntPredicate::EQ
                },
                left_len,
                right_len,
                "length_matches",
            )
            .map_err(err)?;
        // Unequal lengths need no reads. Check the complete 64-bit length
        // before the memcmp primitive narrows its argument to 32 bits.
        let len = self
            .builder
            .build_select(same, right_len, ty.const_zero(), "compare_bytes")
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
            .compare_memory(&kind.data(value), &rhs, checked.value)?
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
        Ok(self
            .builder
            .build_and(fits, matched, "valid_comparison")
            .map_err(err)?
            .into())
    }
}
