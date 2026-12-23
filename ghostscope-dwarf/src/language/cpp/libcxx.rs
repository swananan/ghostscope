//! Verify the default little-endian libc++ char string layout. Do not infer
//! the representation from sizeof(string) or the inline namespace alone.
use super::object::{check_pointer, matches_type, offset, project};
use crate::language::ValueAdapterContext;
use crate::{
    c_integer_comparison_type, strip_type_aliases, ResolvedType, TypeInfo, TypeProjection,
    ValueCapturePlan, ValuePresentation, ValueReadPlan, VariableAccessSegment,
};
use std::path::Path;

fn bits(field: &TypeProjection, width: u64, shift: u8, count: u8) -> Option<()> {
    let TypeInfo::BitfieldType {
        underlying_type,
        bit_offset,
        bit_size,
    } = strip_type_aliases(&field.resolved_type.summary)
    else {
        return None;
    };
    (offset(field)? == 0
        && underlying_type.size() == width
        && *bit_offset == shift
        && *bit_size == count
        && c_integer_comparison_type(underlying_type)?.is_unsigned)
        .then_some(())
}

pub(super) fn string(
    ctx: &dyn ValueAdapterContext,
    root: &ResolvedType,
    path: Option<&Path>,
    element: &ResolvedType,
) -> Option<ValueReadPlan> {
    let field = |ty: &ResolvedType, name| project(ctx, ty, path, &[name]);
    let rep = field(root, "__rep_").or_else(|| project(ctx, root, path, &["__r_", "__value_"]))?;
    let short = field(&rep.resolved_type, "__s")?;
    let long = field(&rep.resolved_type, "__l")?;
    if root.summary.size() != 24
        || [&rep, &short, &long]
            .iter()
            .any(|p| offset(p) != Some(0) || p.resolved_type.summary.size() != 24)
    {
        return None;
    }
    let short = &short.resolved_type;
    let long = &long.resolved_type;
    bits(&field(short, "__is_long_")?, 1, 0, 1)?;
    bits(&field(short, "__size_")?, 1, 1, 7)?;
    bits(&field(long, "__is_long_")?, 8, 0, 1)?;
    bits(&field(long, "__cap_")?, 8, 1, 63)?;

    let inline = field(short, "__data_")?;
    if offset(&inline)? != 1
        || inline.resolved_type.summary.size() != 23
        || !matches!(
            strip_type_aliases(&inline.resolved_type.summary),
            TypeInfo::ArrayType {
                element_count: Some(23),
                ..
            }
        )
    {
        return None;
    }
    let byte = ctx
        .project_type(
            &inline.resolved_type,
            &VariableAccessSegment::ArrayIndex(0),
            path,
        )
        .ok()?;
    matches_type(ctx, &byte.resolved_type, element)?;
    let length = field(long, "__size_")?;
    let data = field(long, "__data_")?;
    if offset(&length)? != 8 || !super::value::is_length_word(&length) || offset(&data)? != 16 {
        return None;
    }
    matches_type(ctx, &check_pointer(ctx, &data, path)?, element)?;
    Some(ValueReadPlan::new(
        root.clone(),
        ValuePresentation::ByteString,
        ValueCapturePlan::LibcxxString { data },
    ))
}
