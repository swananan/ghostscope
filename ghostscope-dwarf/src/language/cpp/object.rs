//! Physical C++ standard library layouts. All exposed offsets are relative to the
//! descriptor, except the strong count which belongs to its control block.
use super::value::{self, Layout};
use crate::language::ValueAdapterContext;
use crate::{
    strip_type_aliases, DiscriminantRange, DiscriminantValue, ProjectedValueRead,
    ProjectedValueStep, ResolvedType, StructMember, TypeInfo, TypeProjection, TypeProjectionLayout,
    ValueCapturePlan, ValuePresentation, ValueReadPlan, VariableAccessSegment, VariantCase,
    VariantPart, VariantPayloadPresentation, VariantSelector,
};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleKind {
    Shared,
    Weak,
    Unique,
    Reference,
}

use crate::{SequenceExtent as Extent, SequenceLayout as Sequence};
#[derive(Debug)]
pub enum Object {
    Handle {
        kind: HandleKind,
        pointer: Box<TypeProjection>,
        target: Box<ResolvedType>,
        counter: Option<(u64, u64)>,
    },
    Optional {
        flag: u64,
        value: Box<TypeProjection>,
    },
    Sequence {
        layout: Sequence,
        element: Box<ResolvedType>,
        pointer: Option<Box<ResolvedType>>,
        bytes: bool,
    },
    Tuple(Vec<TypeProjection>),
    Traversal(crate::TraversalLayout, Box<ResolvedType>),
    Variant {
        tag: u64,
        valueless: u8,
    },
}

pub(super) fn offset(p: &TypeProjection) -> Option<u64> {
    match p.layout {
        TypeProjectionLayout::Member { offset } => Some(offset),
        _ => None,
    }
}
pub(super) fn project(
    ctx: &dyn ValueAdapterContext,
    ty: &ResolvedType,
    path: Option<&Path>,
    names: &[&str],
) -> Option<TypeProjection> {
    let field = ctx
        .project_member_path(
            ty,
            &names.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
            path,
        )
        .ok()?;
    let width = field.resolved_type.summary.size();
    (width > 0 && offset(&field)?.checked_add(width)? <= ty.summary.size()).then_some(field)
}
pub(super) fn matches_type(
    ctx: &dyn ValueAdapterContext,
    ty: &ResolvedType,
    element: &ResolvedType,
) -> Option<()> {
    let id = ctx
        .canonical_type_id(ty.identity.layout_dwarf_id()?)
        .ok()??;
    (id == element.identity.layout_dwarf_id()?).then_some(())
}
pub(super) fn check_pointer(
    ctx: &dyn ValueAdapterContext,
    p: &TypeProjection,
    path: Option<&Path>,
) -> Option<ResolvedType> {
    if !matches!(
        strip_type_aliases(&p.resolved_type.summary),
        TypeInfo::PointerType { size: 8, .. }
    ) {
        return None;
    }
    Some(
        ctx.project_type(&p.resolved_type, &VariableAccessSegment::Dereference, path)
            .ok()?
            .resolved_type,
    )
}
pub(crate) fn describe(
    ctx: &dyn ValueAdapterContext,
    root: &ResolvedType,
    path: Option<&Path>,
    layout: Layout,
) -> Option<Object> {
    let id = root.identity.layout_dwarf_id()?;
    let field = |names: &[&str]| project(ctx, root, path, names);
    let parameter = |i| ctx.template_type_parameter(id, i).ok().flatten();
    let sequence = |layout, element, pointer, bytes| {
        Some(Object::Sequence {
            layout,
            element: Box::new(element),
            pointer,
            bytes,
        })
    };
    match layout {
        Layout::TreeMap
        | Layout::TreeSet
        | Layout::HashMap
        | Layout::HashSet
        | Layout::Deque
        | Layout::List => super::containers::recognize(ctx, root, path, layout),
        Layout::Vector
        | Layout::String
        | Layout::View
        | Layout::LibcxxString
        | Layout::LibcxxView
        | Layout::LibcxxVector => {
            let plan = value::build(ctx, root, path, layout)?;
            let (descriptor, ptr, bytes) = match plan.capture {
                ValueCapturePlan::PointerRange(r) => (
                    Sequence {
                        data: r.start,
                        inline: false,
                        stride: r.stride,
                        extent: Extent::End {
                            end: r.end,
                            capacity: r.capacity,
                        },
                    },
                    field(layout.vector_start())?,
                    false,
                ),
                ValueCapturePlan::LibcxxString { data } => (
                    Sequence {
                        data: offset(&data)?,
                        inline: false,
                        stride: 1,
                        extent: Extent::LibcxxString,
                    },
                    data,
                    true,
                ),
                ValueCapturePlan::IndirectBytes { data, length, .. } => (
                    Sequence {
                        data: offset(&data)?,
                        inline: false,
                        stride: 1,
                        extent: Extent::Count(offset(&length)?),
                    },
                    data,
                    true,
                ),
                _ => return None,
            };
            sequence(
                descriptor,
                parameter(0)?,
                Some(Box::new(ptr.resolved_type)),
                bytes,
            )
        }
        Layout::Shared | Layout::Weak | Layout::Unique | Layout::Reference => {
            let target = parameter(0)?;
            let (kind, ptr) = match layout {
                Layout::Reference => (HandleKind::Reference, field(&["_M_data"])?),
                Layout::Unique => {
                    let tuple = field(&["_M_t", "_M_t"])?;
                    let heads = ctx
                        .tuple_heads(tuple.resolved_type.identity.layout_dwarf_id()?)
                        .ok()?;
                    let mut p = heads.into_iter().next()?;
                    let absolute = offset(&tuple)?.checked_add(offset(&p)?)?;
                    if absolute.checked_add(8)? > root.summary.size() {
                        return None;
                    }
                    p.layout = TypeProjectionLayout::Member { offset: absolute };
                    (HandleKind::Unique, p)
                }
                _ => (
                    if layout == Layout::Weak {
                        HandleKind::Weak
                    } else {
                        HandleKind::Shared
                    },
                    field(&["_M_ptr"])?,
                ),
            };
            matches_type(ctx, &check_pointer(ctx, &ptr, path)?, &target)?;
            let counter = (|| {
                let block = field(&["_M_refcount", "_M_pi"])?;
                let block_ty = check_pointer(ctx, &block, path)?;
                let count = project(ctx, &block_ty, path, &["_M_use_count"])?;
                if count.resolved_type.summary.size() != 4
                    || crate::c_integer_comparison_type(&count.resolved_type.summary).is_none()
                {
                    return None;
                }
                Some((offset(&block)?, offset(&count)?))
            })();
            Some(Object::Handle {
                kind,
                pointer: Box::new(ptr),
                target: Box::new(target),
                counter,
            })
        }
        Layout::Optional => {
            let flag = field(&["_M_payload", "_M_engaged"])?;
            let value = field(&["_M_payload", "_M_payload", "_M_value"])?;
            matches_type(ctx, &value.resolved_type, &parameter(0)?)?;
            if flag.resolved_type.summary.size() != 1
                || offset(&flag)?
                    < offset(&value)?.checked_add(value.resolved_type.summary.size())?
            {
                return None;
            }
            Some(Object::Optional {
                flag: offset(&flag)?,
                value: Box::new(value),
            })
        }
        Layout::Tuple => {
            let heads = ctx.tuple_heads(id).ok()?;
            if heads.is_empty()
                || heads.iter().any(|p| {
                    offset(p)
                        .and_then(|o| o.checked_add(p.resolved_type.summary.size()))
                        .is_none_or(|end| end > root.summary.size())
                })
            {
                return None;
            }
            Some(Object::Tuple(heads))
        }
        Layout::Pair => Some(Object::Tuple(vec![field(&["first"])?, field(&["second"])?])),
        Layout::Variant => {
            let tag = field(&["_M_index"])?;
            let ty = &tag.resolved_type.summary;
            (ty.size() == 1 && crate::c_integer_comparison_type(ty)?.is_unsigned).then_some(
                Object::Variant {
                    tag: offset(&tag)?,
                    valueless: u8::MAX,
                },
            )
        }
        Layout::Array | Layout::Span | Layout::LibcxxArray | Layout::LibcxxSpan => {
            let element = parameter(0)?;
            let stride = element.summary.size();
            if stride == 0 {
                return None;
            }
            if matches!(layout, Layout::Array | Layout::LibcxxArray) {
                let storage = field(&[if layout == Layout::LibcxxArray {
                    "__elems_"
                } else {
                    "_M_elems"
                }])?;
                let count = ctx.first_template_value(id).ok()??;
                // Zero-length arrays use implementation-specific placeholder storage.
                if count == 0 {
                    return sequence(
                        Sequence {
                            data: offset(&storage)?,
                            inline: true,
                            extent: Extent::Fixed(0),
                            stride,
                        },
                        element,
                        None,
                        false,
                    );
                }
                let TypeInfo::ArrayType {
                    element_count: Some(n),
                    ..
                } = strip_type_aliases(&storage.resolved_type.summary)
                else {
                    return None;
                };
                let projected = ctx
                    .project_type(
                        &storage.resolved_type,
                        &VariableAccessSegment::ArrayIndex(0),
                        path,
                    )
                    .ok()?;
                matches_type(ctx, &projected.resolved_type, &element)?;
                if *n != count || n.checked_mul(stride)? != storage.resolved_type.summary.size() {
                    return None;
                }
                return sequence(
                    Sequence {
                        data: offset(&storage)?,
                        inline: true,
                        stride,
                        extent: Extent::Fixed(*n),
                    },
                    element,
                    None,
                    false,
                );
            }
            let (ptr_field, count_field) = layout.span_fields();
            let ptr = field(ptr_field)?;
            matches_type(ctx, &check_pointer(ctx, &ptr, path)?, &element)?;
            let extent = if let Some(count) = field(count_field) {
                if (layout == Layout::LibcxxSpan && ctx.first_template_value(id).ok()?? != u64::MAX)
                    || !value::is_length_word(&count)
                    || offset(&ptr)?.abs_diff(offset(&count)?) < 8
                {
                    return None;
                }
                Extent::Count(offset(&count)?)
            } else {
                let n = ctx.first_template_value(id).ok()??;
                if n == u64::MAX {
                    return None;
                }
                n.checked_mul(stride)?;
                Extent::Fixed(n)
            };
            sequence(
                Sequence {
                    data: offset(&ptr)?,
                    inline: false,
                    extent,
                    stride,
                },
                element,
                Some(Box::new(ptr.resolved_type)),
                false,
            )
        }
    }
}

fn member(name: &str, offset: u64, member_type: TypeInfo) -> StructMember {
    StructMember {
        name: name.to_owned(),
        offset,
        member_type,
        bit_offset: None,
        bit_size: None,
    }
}
fn read(p: TypeProjection) -> Option<ProjectedValueRead> {
    Some(ProjectedValueRead {
        steps: vec![ProjectedValueStep::Member {
            offset: offset(&p)?,
        }],
        resolved_type: p.resolved_type,
    })
}
fn case(name: &str, n: u64, p: Option<&TypeProjection>) -> Option<VariantCase> {
    let discr = DiscriminantValue::Unsigned(n);
    let (offset, fields, size, style) = if let Some(p) = p {
        let ty = p.resolved_type.summary.clone();
        (
            offset(p)?,
            vec![member("0", 0, ty.clone())],
            ty.size(),
            VariantPayloadPresentation::Tuple,
        )
    } else {
        (0, vec![], 0, VariantPayloadPresentation::Unit)
    };
    let payload = TypeInfo::StructType {
        name: name.into(),
        size,
        members: fields,
    };
    Some(VariantCase {
        selector: VariantSelector::Ranges(vec![DiscriminantRange {
            start: discr,
            end: discr,
        }]),
        members: vec![member(name, offset, payload)],
        variant_parts: vec![],
        payload_presentation: style,
    })
}
pub(crate) fn build(
    ctx: &dyn ValueAdapterContext,
    root: &ResolvedType,
    path: Option<&Path>,
    layout: Layout,
) -> Option<ValueReadPlan> {
    let object = describe(ctx, root, path, layout)?;
    let size = root.summary.size();
    let inline = |output_type, fields| {
        Some(ValueReadPlan::new(
            root.clone(),
            ValuePresentation::Dwarf,
            ValueCapturePlan::InlineView {
                output_type,
                fields,
            },
        ))
    };
    let variant = |name: &str, tag, variants, fields| {
        inline(
            TypeInfo::VariantType {
                name: name.into(),
                size,
                members: vec![],
                variant_parts: vec![VariantPart {
                    discriminant: Some(tag),
                    variants,
                }],
            },
            fields,
        )
    };
    match object {
        Object::Handle { kind, pointer, .. } => {
            let name = match kind {
                HandleKind::Shared => "shared_ptr",
                HandleKind::Unique => "unique_ptr",
                HandleKind::Weak => "weak_ptr",
                HandleKind::Reference => "reference_wrapper",
            };
            Some(ValueReadPlan::new(
                root.clone(),
                ValuePresentation::SingleField {
                    type_name: name.into(),
                    field_name: "ptr".into(),
                },
                ValueCapturePlan::ProjectedValue { value: *pointer },
            ))
        }
        Object::Tuple(items) => {
            let mut members = vec![];
            let mut fields = vec![];
            for (i, p) in items.into_iter().enumerate() {
                let name = if layout == Layout::Pair {
                    ["first", "second"][i].to_string()
                } else {
                    i.to_string()
                };
                members.push(member(&name, offset(&p)?, p.resolved_type.summary.clone()));
                fields.push(read(p)?);
            }
            inline(
                TypeInfo::StructType {
                    name: if layout == Layout::Pair {
                        "pair"
                    } else {
                        "tuple"
                    }
                    .into(),
                    size,
                    members,
                },
                fields,
            )
        }
        Object::Optional { flag, value } => {
            let tag = member(
                "engaged",
                flag,
                TypeInfo::BaseType {
                    name: "unsigned char".into(),
                    size: 1,
                    encoding: gimli::DW_ATE_unsigned_char.0 as u16,
                },
            );
            variant(
                "optional",
                tag,
                vec![case("empty", 0, None)?, case("value", 1, Some(&value))?],
                vec![read(*value)?],
            )
        }
        Object::Variant { tag, valueless } => {
            let index = project(ctx, root, path, &["_M_index"])?;
            // The declared type pack determines the number and order of
            // alternatives independently of libstdc++'s internal union names.
            let alternatives = ctx
                .template_type_pack(root.identity.layout_dwarf_id()?, 32)
                .ok()??;
            if alternatives.is_empty() {
                return None;
            }
            let mut cases = Vec::with_capacity(alternatives.len() + 1);
            let mut fields = Vec::with_capacity(alternatives.len());
            // Walk each link once and keep offsets relative to the variant.
            let child = |parent: &TypeProjection, name: &str| {
                let mut field = project(ctx, &parent.resolved_type, path, &[name])?;
                field.layout = TypeProjectionLayout::Member {
                    offset: offset(parent)?.checked_add(offset(&field)?)?,
                };
                Some(field)
            };
            let mut union = project(ctx, root, path, &["_M_u"])?;
            for (i, expected) in alternatives.into_iter().enumerate() {
                let first = child(&union, "_M_first")?;
                let mut p = child(&first, "_M_storage")?;
                let ty = ctx
                    .template_type_parameter(first.resolved_type.identity.layout_dwarf_id()?, 0)
                    .ok()??;
                if ty.identity.layout_dwarf_id()? != expected
                    || ty.summary.size() != p.resolved_type.summary.size()
                    || offset(&p)?.checked_add(ty.summary.size())? > tag
                {
                    return None;
                }
                p.resolved_type = ty;
                cases.push(case(&format!("alternative_{i}"), i as u64, Some(&p))?);
                fields.push(read(p)?);
                union = child(&union, "_M_rest")?;
            }
            if !matches!(
                strip_type_aliases(&union.resolved_type.summary),
                TypeInfo::UnionType { members, .. } if members.is_empty()
            ) {
                return None;
            }
            cases.push(case("valueless", u64::from(valueless), None)?);
            variant(
                "variant",
                member("index", tag, index.resolved_type.summary),
                cases,
                fields,
            )
        }
        Object::Traversal(layout, element) => Some(super::containers::plan(root, layout, *element)),
        Object::Sequence {
            layout: seq,
            element,
            ..
        } => match seq.extent {
            Extent::Fixed(count) => Some(super::containers::plan(
                root,
                crate::TraversalLayout {
                    stride: seq.stride,
                    kind: crate::Traversal::Fixed {
                        data: seq.data,
                        inline: seq.inline,
                        count,
                    },
                },
                *element,
            )),
            Extent::Count(_) => {
                let (ptr_field, count_field) = layout.span_fields();
                let data = project(ctx, root, path, ptr_field)?;
                let length = project(ctx, root, path, count_field)?;
                let mut plan = ValueReadPlan::new(
                    root.clone(),
                    ValuePresentation::Sequence {
                        element_type: Box::new(element.summary.clone()),
                        element_stride: seq.stride,
                    },
                    ValueCapturePlan::IndirectSequence {
                        data,
                        length,
                        element_stride: seq.stride,
                    },
                );
                plan.sequence_element = Some(*element);
                Some(plan)
            }
            _ => None,
        },
    }
}

pub(crate) fn nested_variant(
    output: &TypeInfo,
    fields: &[ProjectedValueRead],
    resolve: &mut dyn FnMut(&ResolvedType, &str) -> Option<ValueReadPlan>,
) -> Option<crate::ValueNestedPlan> {
    let TypeInfo::VariantType { variant_parts, .. } = output else {
        return None;
    };
    let part = variant_parts.first()?;
    let member = part.discriminant.as_ref()?;
    let mut nested = vec![];
    let mut payloads = fields.iter();
    for (variant_index, case) in part.variants.iter().enumerate() {
        if case.payload_presentation == VariantPayloadPresentation::Unit {
            continue;
        }
        let field = payloads.next()?;
        let VariantSelector::Ranges(ranges) = &case.selector else {
            return None;
        };
        let path = format!("::{}", case.members.first()?.name);
        if let Some(value) = resolve(&field.resolved_type, &path) {
            nested.push(crate::ValueNestedVariantFieldPlan {
                part_index: 0,
                variant_index,
                member_index: 0,
                payload_field_index: 0,
                steps: field.steps.clone(),
                condition: crate::ValueNestedVariantCondition::Discriminant {
                    member: member.clone(),
                    ranges: ranges.clone(),
                    inverted: false,
                },
                value: Box::new(value),
            });
        }
    }
    (!nested.is_empty()).then_some(crate::ValueNestedPlan::Variant { fields: nested })
}
