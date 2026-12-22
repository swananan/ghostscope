//! Only bind operations that can be evaluated from DWARF without calling Rust.
use super::{integer, BoundStep, Inspection, SequenceOp, Step};
use ghostscope_dwarf::{
    DwarfAnalyzer, ProjectedValueStep, ResolvedType, RustBranch, RustObject, SequenceExtent,
    VariableAccessSegment,
};

pub(crate) fn receiver(
    analyzer: &DwarfAnalyzer,
    mut ty: ResolvedType,
) -> Result<(ResolvedType, usize), String> {
    // Bound recursive DWARF pointer chains, including malformed cycles.
    for depth in 0..64 {
        let Some(target) = analyzer.rust_referent(&ty).map_err(|e| e.to_string())? else {
            return Ok((ty, depth));
        };
        ty = target;
    }
    Err("Rust reference chain too deep".into())
}

fn branch(
    branch: RustBranch,
    require: bool,
    out: &mut Vec<BoundStep>,
) -> Result<ResolvedType, String> {
    out.push(BoundStep::Variant {
        condition: Box::new(branch.condition),
        require,
    });
    if !require {
        return Ok(integer());
    }
    let (offset, ty) = branch
        .payload
        .ok_or("Rust variant has no verified payload")?;
    out.push(BoundStep::Offset(offset));
    Ok(ty)
}

pub(super) fn bind_object(
    object: RustObject,
    step: Step,
    out: &mut Vec<BoundStep>,
) -> Result<ResolvedType, String> {
    let method = match &step {
        Step::Method(name) => Some(name.as_str()),
        _ => None,
    };
    let unsupported = || {
        format!(
            "unsupported Rust read-only operation '{}'",
            method.unwrap_or("operator")
        )
    };
    match object {
        RustObject::String(layout, pointer) => {
            let (op, result) = match method {
                Some("len") => (SequenceOp::Len, integer()),
                Some("is_empty") => (SequenceOp::Empty, integer()),
                Some("as_ptr") => (SequenceOp::Data, *pointer),
                _ => return Err(unsupported()),
            };
            out.push(BoundStep::Sequence { layout, op });
            Ok(result)
        }
        RustObject::Sequence(layout, element) => {
            let (op, result) = match method {
                Some("len") => (SequenceOp::Len, integer()),
                Some("is_empty") => (SequenceOp::Empty, integer()),
                Some("capacity")
                    if matches!(
                        layout.extent,
                        SequenceExtent::Buffer { .. } | SequenceExtent::Ring { .. }
                    ) =>
                {
                    (SequenceOp::Capacity, integer())
                }
                Some("front") if matches!(layout.extent, SequenceExtent::Ring { .. }) => {
                    (SequenceOp::Index(crate::script::Expr::Int(0)), *element)
                }
                Some("back") if matches!(layout.extent, SequenceExtent::Ring { .. }) => {
                    (SequenceOp::Last, *element)
                }
                None => {
                    let Step::Index(index) = step else {
                        return Err(unsupported());
                    };
                    (SequenceOp::Index(index), *element)
                }
                _ => return Err(unsupported()),
            };
            if layout.stride == 0 && matches!(op, SequenceOp::Index(_) | SequenceOp::Last) {
                return Err("zero-sized Rust elements have no readable bytes".into());
            }
            out.push(BoundStep::Sequence { layout, op });
            Ok(result)
        }
        RustObject::Collection { length } if matches!(method, Some("len" | "is_empty")) => {
            out.push(BoundStep::Inspect(Inspection::Count {
                offset: length,
                subtract: 0,
                empty: method == Some("is_empty"),
            }));
            Ok(integer())
        }
        RustObject::Owner {
            value,
            strong,
            weak,
            implicit_weak,
        } => {
            let (field, subtract) = match method {
                Some("strong_count") => (strong, Some(0)),
                Some("weak_count") => (weak, Some(implicit_weak)),
                None if matches!(step, Step::Project(VariableAccessSegment::Dereference)) => {
                    (value.ok_or("cannot dereference unsized Rust owner")?, None)
                }
                _ => return Err(unsupported()),
            };
            for part in field.steps {
                out.push(match part {
                    ProjectedValueStep::Member { offset } => BoundStep::Offset(offset),
                    ProjectedValueStep::Dereference { pointer_size: 8 } => {
                        BoundStep::RequirePointer(0)
                    }
                    _ => return Err(unsupported()),
                });
            }
            if let Some(subtract) = subtract {
                out.push(BoundStep::Inspect(Inspection::Count {
                    offset: 0,
                    subtract,
                    empty: false,
                }));
                Ok(integer())
            } else {
                Ok(field.resolved_type)
            }
        }
        RustObject::Option { some, none } => match method {
            Some("is_some") => branch(*some, false, out),
            Some("is_none") => branch(*none, false, out),
            Some("unwrap") => branch(*some, true, out),
            _ => Err(unsupported()),
        },
        RustObject::Result { ok, err } => match method {
            Some("is_ok") => branch(*ok, false, out),
            Some("is_err") => branch(*err, false, out),
            Some("unwrap") => branch(*ok, true, out),
            Some("unwrap_err") => branch(*err, true, out),
            _ => Err(unsupported()),
        },
        _ => Err(unsupported()),
    }
}
