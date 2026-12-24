//! Read-only Rust receivers derived from validated display layouts.
//! Keep ABI-specific field paths out of the expression compiler.
use super::composition::nested_variant_condition;
use super::value::sequences::vec_capacity;
use crate::language::ValueAdapterContext;
use crate::{
    strip_type_aliases, ProjectedValueRead, ProjectedViewFieldCapture, ResolvedType,
    RingSequenceLength, SequenceLayout, TypeInfo, TypeProjection, TypeProjectionLayout,
    ValueCapturePlan, ValueNestedVariantCondition, ValuePresentation, ValueReadPlan,
    VariableAccessSegment,
};
use std::path::Path;

#[derive(Debug)]
pub enum RustObject {
    String(SequenceLayout, Box<ResolvedType>),
    Sequence(SequenceLayout, Box<ResolvedType>),
    Collection {
        length: u64,
    },
    Owner {
        value: Option<Box<ProjectedValueRead>>,
        strong: Box<ProjectedValueRead>,
        weak: Box<ProjectedValueRead>,
        implicit_weak: u64,
    },
    Option {
        some: Box<RustBranch>,
        none: Box<RustBranch>,
    },
    Result {
        ok: Box<RustBranch>,
        err: Box<RustBranch>,
    },
}

#[derive(Debug)]
pub struct RustBranch {
    pub condition: ValueNestedVariantCondition,
    pub payload: Option<(u64, ResolvedType)>,
}

fn word(p: &TypeProjection) -> Option<u64> {
    match p.layout {
        TypeProjectionLayout::Member { offset } if p.resolved_type.summary.size() == 8 => {
            Some(offset)
        }
        _ => None,
    }
}

pub(crate) fn describe(plan: ValueReadPlan) -> Option<RustObject> {
    let root = strip_type_aliases(&plan.root_type.summary);
    Some(match plan.capture {
        ValueCapturePlan::IndirectBytes {
            data,
            length,
            excluded_tail_bytes: 0,
        } if plan.presentation == ValuePresentation::Utf8String => {
            let layout = SequenceLayout::Count {
                data: word(&data)?,
                length: word(&length)?,
                stride: 1,
            };
            RustObject::String(layout, Box::new(data.resolved_type))
        }
        ValueCapturePlan::IndirectSequence {
            data,
            length,
            element_stride,
        } => {
            let data = word(&data)?;
            let length = word(&length)?;
            let layout = match vec_capacity(root, data, length) {
                Some(capacity) => SequenceLayout::Buffer {
                    data,
                    length,
                    capacity,
                    stride: element_stride,
                },
                None => SequenceLayout::Count {
                    data,
                    length,
                    stride: element_stride,
                },
            };
            RustObject::Sequence(layout, Box::new(plan.sequence_element?))
        }
        ValueCapturePlan::IndirectRingSequence {
            data,
            length,
            start,
            capacity,
            element_stride,
        } => {
            // Older head/tail representations remain display-only.
            let RingSequenceLength::Explicit(length) = *length else {
                return None;
            };
            let layout = SequenceLayout::Ring {
                data: word(&data)?,
                stride: element_stride,
                length: word(&length)?,
                start: word(&start)?,
                capacity: word(&capacity)?,
            };
            RustObject::Sequence(layout, Box::new(plan.sequence_element?))
        }
        ValueCapturePlan::IndirectHashTable { length, .. }
        | ValueCapturePlan::IndirectBTree { length, .. } => RustObject::Collection {
            length: word(&length)?,
        },
        ValueCapturePlan::ProjectedView {
            fields,
            output_type,
        } => {
            let ValuePresentation::ReferenceCountedStruct {
                strong_field,
                weak_field,
                implicit_weak,
            } = plan.presentation
            else {
                return None;
            };
            let TypeInfo::StructType { members, .. } = output_type else {
                return None;
            };
            let field = |name: &str| {
                let index = members.iter().position(|m| m.name == name)?;
                let field = fields.get(index)?;
                (field.capture == ProjectedViewFieldCapture::Value)
                    .then(|| Box::new(field.value.clone()))
            };
            let strong = field(&strong_field)?;
            let weak = field(&weak_field)?;
            if strong.resolved_type.summary.size() != 8 || weak.resolved_type.summary.size() != 8 {
                return None;
            }
            RustObject::Owner {
                value: field("value"),
                strong,
                weak,
                implicit_weak,
            }
        }
        _ => return None,
    })
}

pub(crate) fn branches(
    context: &dyn ValueAdapterContext,
    root: &ResolvedType,
    name: Option<&str>,
    path: Option<&Path>,
) -> Option<RustObject> {
    let id = root.identity.layout_dwarf_id()?;
    let TypeInfo::VariantType { variant_parts, .. } = strip_type_aliases(&root.summary) else {
        return None;
    };
    let [part] = variant_parts.as_slice() else {
        return None;
    };
    let tag = part.discriminant.as_ref()?;
    if part.variants.len() != 2
        || tag.bit_size.is_some()
        || tag.offset.checked_add(tag.member_type.size())? > root.summary.size()
    {
        return None;
    }
    let branch = |wanted: &str| {
        let index = part
            .variants
            .iter()
            .position(|v| matches!(v.members.as_slice(),[m] if m.name==wanted))?;
        let member = &part.variants[index].members[0];
        let condition = nested_variant_condition(part, index)?;
        if matches!(condition, ValueNestedVariantCondition::Always) {
            return None;
        }
        // A tag test doesn't require an addressable payload. Only unwrap
        // needs the exact wrapper DIE and a verified tuple projection.
        let payload = (|| {
            let wrapper = context
                .variant_member_resolved_type(id, 0, index, 0)
                .ok()??;
            if wrapper.summary != member.member_type {
                return None;
            }
            let p = context
                .project_type(
                    &wrapper,
                    &VariableAccessSegment::Field(super::access::tuple_field_name(0)),
                    path,
                )
                .ok()?;
            let TypeProjectionLayout::Member { offset } = p.layout else {
                return None;
            };
            let at = member.offset.checked_add(offset)?;
            (at.checked_add(p.resolved_type.summary.size())? <= root.summary.size())
                .then_some((at, p.resolved_type))
        })();
        Some(Box::new(RustBranch { condition, payload }))
    };
    let name = name?;
    if name.starts_with("core::option::Option<") {
        Some(RustObject::Option {
            some: branch("Some")?,
            none: branch("None")?,
        })
    } else if name.starts_with("core::result::Result<") {
        Some(RustObject::Result {
            ok: branch("Ok")?,
            err: branch("Err")?,
        })
    } else {
        None
    }
}
