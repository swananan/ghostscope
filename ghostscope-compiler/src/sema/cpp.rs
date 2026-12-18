//! Conversions that must precede generic integer or pointer lowering.
use crate::script::{BinaryOp, Expr};
use ghostscope_dwarf::TypeId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operand {
    Nullptr,
    Pointer,
    ScopedEnum(TypeId),
    Other,
}

pub(crate) fn bind_comparison<'a>(
    left: &'a Expr,
    op: &BinaryOp,
    right: &'a Expr,
    lhs: Operand,
    rhs: Operand,
) -> Result<(&'a Expr, &'a Expr), String> {
    use Operand::*;
    let equality = matches!(op, BinaryOp::Equal | BinaryOp::NotEqual);
    match (lhs, rhs) {
        (Nullptr, Pointer) if equality => Ok((&Expr::Int(0), right)),
        (Pointer, Nullptr) if equality => Ok((left, &Expr::Int(0))),
        (Nullptr, _) | (_, Nullptr) => Err("nullptr requires == or != with a pointer".into()),
        (ScopedEnum(_), _) | (_, ScopedEnum(_)) if lhs != rhs => {
            Err("scoped enum comparison requires the same enum type".into())
        }
        _ => Ok((left, right)),
    }
}

use super::{BoundStep, Inspection, SequenceOp, Step};
use ghostscope_dwarf::{
    CppObject, HandleKind, ResolvedType, SequenceExtent, TypeInfo, TypeProjection,
    TypeProjectionLayout, VariableAccessSegment,
};

fn offset(p: &TypeProjection) -> Result<u64, String> {
    if let TypeProjectionLayout::Member { offset } = p.layout {
        Ok(offset)
    } else {
        Err("missing field offset".into())
    }
}
fn integer() -> ResolvedType {
    ResolvedType::synthetic(TypeInfo::BaseType {
        name: "size_t".into(),
        size: 8,
        encoding: ghostscope_dwarf::constants::DW_ATE_unsigned.0 as u16,
    })
}
/// Bind an operator on an already validated receiver. No target calls.
pub(super) fn bind_object(
    object: CppObject,
    step: Step,
    out: &mut Vec<BoundStep>,
) -> Result<(ResolvedType, Option<VariableAccessSegment>), String> {
    let method = if let Step::Method(name) = &step {
        Some(name.as_str())
    } else {
        None
    };
    let unsupported = || {
        format!(
            "unsupported read-only operation '{}'",
            method.unwrap_or("operator")
        )
    };
    let mut member = None;
    let mut unwrap = || match &step {
        Step::Project(VariableAccessSegment::Dereference) => Ok(()),
        Step::Project(segment @ VariableAccessSegment::ExplicitMember { .. }) => {
            member = Some(segment.clone());
            Ok(())
        }
        _ => Err(unsupported()),
    };
    let result = match object {
        CppObject::Handle {
            kind,
            pointer,
            target,
            counter,
        } => match method {
            Some("use_count" | "expired")
                if matches!(kind, HandleKind::Shared | HandleKind::Weak)
                    && (method != Some("expired") || kind == HandleKind::Weak) =>
            {
                let (control, count) = counter.ok_or("missing control block layout")?;
                out.push(BoundStep::Inspect(Inspection::StrongCount {
                    control,
                    count,
                    expired: method == Some("expired"),
                }));
                integer()
            }
            Some("get") if matches!(kind, HandleKind::Unique | HandleKind::Shared) => {
                out.push(BoundStep::Inspect(Inspection::Pointer(offset(&pointer)?)));
                pointer.resolved_type
            }
            _ => {
                if kind == HandleKind::Weak {
                    return Err(
                        "weak_ptr cannot be dereferenced without acquiring ownership".into(),
                    );
                }
                if kind == HandleKind::Reference {
                    if method != Some("get") {
                        return Err(unsupported());
                    }
                } else {
                    unwrap()?;
                }
                out.push(BoundStep::RequirePointer(offset(&pointer)?));
                *target
            }
        },
        CppObject::Optional { flag, value } => {
            if method == Some("has_value") {
                out.push(BoundStep::Inspect(Inspection::Flag(flag)));
                integer()
            } else {
                if method != Some("value") {
                    unwrap()?;
                }
                out.push(BoundStep::RequirePresent(flag));
                out.push(BoundStep::Offset(offset(&value)?));
                value.resolved_type
            }
        }
        CppObject::Tuple(fields) => {
            let Step::Project(VariableAccessSegment::TupleIndex(i)) = step else {
                return Err(unsupported());
            };
            let field = fields.get(i as usize).ok_or("tuple index out of range")?;
            out.push(BoundStep::Offset(offset(field)?));
            field.resolved_type.clone()
        }
        CppObject::Variant { tag, valueless } if method == Some("index") => {
            out.push(BoundStep::Inspect(Inspection::VariantIndex {
                offset: tag,
                valueless,
            }));
            integer()
        }
        CppObject::Traversal(layout, element) => {
            let random = matches!(layout.kind, ghostscope_dwarf::Traversal::Blocks { .. });
            let (op, result) = match method {
                Some("size") => (SequenceOp::Len, integer()),
                Some("empty") => (SequenceOp::Empty, integer()),
                Some("front") if random => (SequenceOp::Index(Expr::Int(0)), *element),
                Some("back") if random => (SequenceOp::Last, *element),
                None if random => {
                    let Step::Index(i) = step else {
                        return Err(unsupported());
                    };
                    (SequenceOp::Index(i), *element)
                }
                _ => return Err(unsupported()),
            };
            out.push(BoundStep::Traversal { layout, op });
            result
        }
        CppObject::Sequence {
            layout,
            element,
            pointer,
            bytes,
        } => {
            let (op, ty) = match method {
                Some("size") => (SequenceOp::Len, integer()),
                Some("length") if bytes => (SequenceOp::Len, integer()),
                Some("capacity") if matches!(layout.extent, SequenceExtent::End { .. }) => {
                    (SequenceOp::Capacity, integer())
                }
                Some("empty") => (SequenceOp::Empty, integer()),
                Some("data") => {
                    let ty = pointer.map(|ptr| *ptr).unwrap_or_else(|| {
                        ResolvedType::new(
                            TypeInfo::PointerType {
                                target_type: Box::new(element.summary),
                                size: 8,
                            },
                            ghostscope_dwarf::TypeIdentity::synthetic(
                                ghostscope_dwarf::SyntheticTypeKind::Pointer,
                                element.identity,
                            ),
                            element.origin,
                        )
                    });
                    (SequenceOp::Data, ty)
                }
                Some("front") => (SequenceOp::Index(Expr::Int(0)), *element),
                Some("back") => (SequenceOp::Last, *element),
                None => {
                    let Step::Index(i) = step else {
                        return Err(unsupported());
                    };
                    (SequenceOp::Index(i), *element)
                }
                _ => return Err(unsupported()),
            };
            out.push(BoundStep::Sequence { layout, op });
            ty
        }
        _ => return Err(unsupported()),
    };
    Ok((result, member))
}
