//! Verify node, sentinel, and iterator projections before emitting a
//! language-neutral traversal. No offsets are inferred from a compiler version.
use super::{
    object::{check_pointer, matches_type, offset, project, Object},
    value::Layout,
};
use crate::{
    language::ValueAdapterContext, strip_type_aliases, ResolvedType, TypeInfo, ValueCapturePlan,
    ValuePresentation, ValueReadPlan,
};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockCursor {
    pub current: u64,
    pub begin: u64,
    pub end: u64,
    pub slot: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Traversal {
    Fixed {
        data: u64,
        inline: bool,
        count: u64,
    },
    Chain {
        count: u64,
        head: u64,
        next: u64,
        payload: u64,
        sentinel: Option<u64>,
    },
    Tree {
        count: u64,
        header: u64,
        left: u64,
        right: u64,
        parent: u64,
        payload: u64,
    },
    Blocks {
        start: BlockCursor,
        finish: BlockCursor,
        table: u64,
        slots: u64,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraversalLayout {
    pub stride: u64,
    pub kind: Traversal,
}

pub(super) fn plan(
    root: &ResolvedType,
    layout: TraversalLayout,
    element: ResolvedType,
) -> ValueReadPlan {
    let mut plan = ValueReadPlan::new(
        root.clone(),
        ValuePresentation::Sequence {
            element_type: Box::new(element.summary.clone()),
            element_stride: layout.stride,
        },
        ValueCapturePlan::Traversal(layout),
    );
    plan.sequence_element = Some(element);
    plan
}

pub(super) fn recognize(
    ctx: &dyn ValueAdapterContext,
    root: &ResolvedType,
    path: Option<&Path>,
    layout: Layout,
) -> Option<Object> {
    let field = |names: &[&str]| project(ctx, root, path, names);
    let word = |names: &[&str]| {
        let p = field(names)?;
        (p.resolved_type.summary.size() == 8
            && crate::c_integer_comparison_type(&p.resolved_type.summary)?.is_unsigned)
            .then_some(offset(&p)?)
    };
    let pointer = |ty: &ResolvedType, names: &[&str]| {
        let p = project(ctx, ty, path, names)?;
        let target = check_pointer(ctx, &p, path)?;
        Some((offset(&p)?, target))
    };
    let parameter = |ty: &ResolvedType, i| {
        ctx.template_type_parameter(ty.identity.layout_dwarf_id()?, i)
            .ok()
            .flatten()
    };
    let key = parameter(root, 0)?;
    let element = match layout {
        Layout::TreeMap | Layout::HashMap => {
            let backing = field(&[if layout == Layout::TreeMap {
                "_M_t"
            } else {
                "_M_h"
            }])?;
            let pair = parameter(&backing.resolved_type, 1)?;
            for (i, name) in ["first", "second"].iter().enumerate() {
                let member = project(ctx, &pair, path, &[name])?;
                matches_type(ctx, &member.resolved_type, &parameter(root, i)?)?;
            }
            pair
        }
        _ => key,
    };
    let stride = element.summary.size();
    if stride == 0
        || matches!(
            strip_type_aliases(&element.summary),
            TypeInfo::UnknownType { .. }
        )
    {
        return None;
    }
    let payload = |stem, link_name: &str, link_offset| {
        let node = ctx
            .container_node(element.identity.layout_dwarf_id()?, stem)
            .ok()??;
        if pointer(&node, &[link_name])?.0 != link_offset {
            return None;
        }
        let storage = project(ctx, &node, path, &["_M_storage"])?;
        let storage_ty = parameter(&storage.resolved_type, 0)?;
        matches_type(ctx, &storage_ty, &element)?;
        (storage.resolved_type.summary.size() == stride).then_some(offset(&storage)?)
    };
    let kind = match layout {
        Layout::List => {
            let node = field(&["_M_impl", "_M_node"])?;
            let (head, base) = pointer(root, &["_M_impl", "_M_node", "_M_next"])?;
            let (next, _) = pointer(&base, &["_M_next"])?;
            Traversal::Chain {
                count: word(&["_M_impl", "_M_node", "_M_size"])?,
                head,
                next,
                payload: payload("std::_List_node", "_M_next", next)?,
                sentinel: Some(offset(&node)?),
            }
        }
        Layout::HashSet | Layout::HashMap => {
            let (head, base) = pointer(root, &["_M_h", "_M_before_begin", "_M_nxt"])?;
            let (next, _) = pointer(&base, &["_M_nxt"])?;
            Traversal::Chain {
                count: word(&["_M_h", "_M_element_count"])?,
                head,
                next,
                payload: payload("std::__detail::_Hash_node", "_M_nxt", next)?,
                sentinel: None,
            }
        }
        Layout::TreeSet | Layout::TreeMap => {
            let header = field(&["_M_t", "_M_impl", "_M_header"])?;
            let link = |name| pointer(&header.resolved_type, &[name]).map(|p| p.0);
            let left = link("_M_left")?;
            Traversal::Tree {
                count: word(&["_M_t", "_M_impl", "_M_node_count"])?,
                header: offset(&header)?,
                left,
                right: link("_M_right")?,
                parent: link("_M_parent")?,
                payload: payload("std::_Rb_tree_node", "_M_left", left)?,
            }
        }
        Layout::Deque => {
            let cursor = |name: &str| {
                let ptr = |field| {
                    let (offset, target) = pointer(root, &["_M_impl", name, field])?;
                    matches_type(ctx, &target, &element)?;
                    Some(offset)
                };
                let (slot, indirect) = pointer(root, &["_M_impl", name, "_M_node"])?;
                if !matches!(
                    strip_type_aliases(&indirect.summary),
                    TypeInfo::PointerType { size: 8, .. }
                ) {
                    return None;
                }
                Some(BlockCursor {
                    current: ptr("_M_cur")?,
                    begin: ptr("_M_first")?,
                    end: ptr("_M_last")?,
                    slot,
                })
            };
            Traversal::Blocks {
                start: cursor("_M_start")?,
                finish: cursor("_M_finish")?,
                table: pointer(root, &["_M_impl", "_M_map"])?.0,
                slots: word(&["_M_impl", "_M_map_size"])?,
            }
        }
        _ => return None,
    };
    Some(Object::Traversal(
        TraversalLayout { kind, stride },
        Box::new(element),
    ))
}
