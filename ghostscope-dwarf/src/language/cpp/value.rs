//! libstdc++ layouts supported by the read-only value and indexing plans.
use super::super::{adapter::ValueLayoutResolution, ValueAdapterContext};
use crate::{
    strip_type_aliases, PointerRangeLayout, ResolvedType, TypeInfo, TypeProjection,
    TypeProjectionLayout, ValueCapturePlan, ValuePresentation, ValueReadPlan,
};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Layout {
    String,
    View,
    Vector,
    List,
    TreeMap,
    TreeSet,
    HashMap,
    HashSet,
    Deque,
    Shared,
    Weak,
    Unique,
    Reference,
    Optional,
    Pair,
    Tuple,
    Variant,
    Array,
    Span,
}

/// Avoid walking the entire compilation unit for ordinary C++ aggregates.
/// The qualified name and actual field types still have to be verified.
pub(crate) fn is_candidate(name: &str) -> bool {
    let stem = name.split('<').next().unwrap_or(name);
    matches!(
        stem.rsplit("::").next(),
        Some(
            "list"
                | "map"
                | "set"
                | "unordered_map"
                | "unordered_set"
                | "deque"
                | "shared_ptr"
                | "unique_ptr"
                | "weak_ptr"
                | "reference_wrapper"
                | "optional"
                | "pair"
                | "tuple"
                | "variant"
                | "array"
                | "span"
                | "vector"
                | "basic_string"
                | "basic_string_view"
                | "string"
                | "string_view"
        )
    )
}

pub(crate) fn resolve(name: Option<&str>) -> ValueLayoutResolution<Layout> {
    let Some(name) = name else {
        return ValueLayoutResolution::NotApplicable;
    };
    let Some((owner, args)) = name.split_once('<') else {
        return ValueLayoutResolution::NotApplicable;
    };
    let (adapter, layout) = match owner {
        "std::__cxx11::basic_string" => ("libstdc++::string", Layout::String),
        "std::basic_string_view" => ("libstdc++::string_view", Layout::View),
        "std::vector" => ("libstdc++::vector", Layout::Vector),
        "std::__cxx11::list" => ("libstdc++::list", Layout::List),
        "std::map" => ("libstdc++::map", Layout::TreeMap),
        "std::set" => ("libstdc++::set", Layout::TreeSet),
        "std::unordered_map" => ("libstdc++::unordered_map", Layout::HashMap),
        "std::unordered_set" => ("libstdc++::unordered_set", Layout::HashSet),
        "std::deque" => ("libstdc++::deque", Layout::Deque),
        "std::shared_ptr" => ("libstdc++::shared_ptr", Layout::Shared),
        "std::weak_ptr" => ("libstdc++::weak_ptr", Layout::Weak),
        "std::unique_ptr" => ("libstdc++::unique_ptr", Layout::Unique),
        "std::reference_wrapper" => ("libstdc++::reference_wrapper", Layout::Reference),
        "std::optional" => ("libstdc++::optional", Layout::Optional),
        "std::pair" => ("libstdc++::pair", Layout::Pair),
        "std::tuple" => ("libstdc++::tuple", Layout::Tuple),
        "std::variant" => ("libstdc++::variant", Layout::Variant),
        "std::array" => ("libstdc++::array", Layout::Array),
        "std::span" => ("libstdc++::span", Layout::Span),
        _ => return ValueLayoutResolution::NotApplicable,
    };
    if (layout == Layout::Vector && args.split([',', '>']).next() == Some("bool"))
        || (matches!(layout, Layout::String | Layout::View)
            && !args.starts_with("char,")
            && args != "char>")
    {
        return ValueLayoutResolution::Rejected {
            adapter,
            reason: "unsupported standard library specialization",
        };
    }
    ValueLayoutResolution::Applied { adapter, layout }
}

fn offset(projection: &TypeProjection, size: u64) -> Option<u64> {
    let TypeProjectionLayout::Member { offset } = projection.layout else {
        return None;
    };
    (projection.resolved_type.summary.size() == 8
        && offset.checked_add(8)? <= size
        && offset % 8 == 0)
        .then_some(offset)
}

pub(crate) fn build(
    ctx: &dyn ValueAdapterContext,
    root: &ResolvedType,
    path: Option<&Path>,
    layout: Layout,
) -> Option<ValueReadPlan> {
    if !matches!(layout, Layout::String | Layout::View | Layout::Vector) {
        return super::object::build(ctx, root, path, layout);
    }
    let size = root.summary.size();
    let id = root.identity.layout_dwarf_id()?;
    let element = ctx.template_type_parameter(id, 0).ok()??;
    let field = |parts: &[&str]| {
        ctx.project_member_path(
            root,
            &parts.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            path,
        )
        .ok()
    };
    let pointer = |parts: &[&str]| {
        let p = field(parts)?;
        if !matches!(
            strip_type_aliases(&p.resolved_type.summary),
            TypeInfo::PointerType { size: 8, .. }
        ) {
            return None;
        }
        let target = ctx
            .project_type(
                &p.resolved_type,
                &crate::VariableAccessSegment::Dereference,
                path,
            )
            .ok()?;
        let target_id = ctx
            .canonical_type_id(target.resolved_type.identity.layout_dwarf_id()?)
            .ok()??;
        if target_id != element.identity.layout_dwarf_id()? {
            return None;
        }
        offset(&p, size)?;
        Some(p)
    };
    if layout == Layout::Vector {
        let stride = element.summary.size();
        if stride == 0
            || matches!(
                strip_type_aliases(&element.summary),
                TypeInfo::UnknownType { .. } | TypeInfo::OptimizedOut { .. }
            )
        {
            return None;
        }
        let start = offset(&pointer(&["_M_impl", "_M_start"])?, size)?;
        let end = offset(&pointer(&["_M_impl", "_M_finish"])?, size)?;
        let capacity = offset(&pointer(&["_M_impl", "_M_end_of_storage"])?, size)?;
        if start + 8 != end || end + 8 != capacity {
            return None;
        }
        let mut plan = ValueReadPlan::new(
            root.clone(),
            ValuePresentation::Sequence {
                element_type: Box::new(element.summary.clone()),
                element_stride: stride,
            },
            ValueCapturePlan::PointerRange(PointerRangeLayout {
                start,
                end,
                capacity,
                stride,
            }),
        );
        plan.sequence_element = Some(element);
        return Some(plan);
    }
    if element.summary.size() != 1 || element.summary.type_name() != "char" {
        return None;
    }
    let (data, length) = match layout {
        Layout::String => (
            pointer(&["_M_dataplus", "_M_p"])?,
            field(&["_M_string_length"])?,
        ),
        Layout::View => (pointer(&["_M_str"])?, field(&["_M_len"])?),
        _ => unreachable!(),
    };
    if offset(&data, size)? == offset(&length, size)?
        || !crate::c_integer_comparison_type(&length.resolved_type.summary)?.is_unsigned
    {
        return None;
    }
    Some(ValueReadPlan::new(
        root.clone(),
        ValuePresentation::ByteString,
        ValueCapturePlan::IndirectBytes {
            data,
            length,
            excluded_tail_bytes: 0,
        },
    ))
}
