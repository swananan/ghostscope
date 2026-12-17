//! Detailed DWARF parser for on-demand traversal and variable resolution
//!
//! This module handles detailed parsing of DWARF tree structures, including:
//! - Tree traversal for variable collection
//! - Variable and parameter DIE parsing
//! - Scope-aware variable resolution

use crate::{
    binary::DwarfReader,
    core::{attr_u64, Availability, ParsedLocation, Result, VariableLocation},
    dwarf_expr::{errors as expr_errors, modes::DwarfExprMode},
    index::{CfiIndex, FunctionBlocks},
    parser::ExpressionEvaluator,
    semantics::{
        resolve_name_with_origins, resolve_type_definition_ref_with_origins,
        resolve_type_ref_in_same_unit_with_origins, resolve_type_ref_with_origins, VisibleVariable,
    },
    TypeInfo,
};
use gimli::Reader;
// Alias gimli constants to upper-case identifiers to satisfy naming lints without allow attributes
use gimli::constants::{
    DW_AT_byte_size as DW_AT_BYTE_SIZE, DW_AT_discr as DW_AT_DISCR,
    DW_AT_discr_list as DW_AT_DISCR_LIST, DW_AT_discr_value as DW_AT_DISCR_VALUE,
    DW_AT_encoding as DW_AT_ENCODING, DW_AT_name as DW_AT_NAME,
    DW_TAG_array_type as DW_TAG_ARRAY_TYPE, DW_TAG_base_type as DW_TAG_BASE_TYPE,
    DW_TAG_class_type as DW_TAG_CLASS_TYPE, DW_TAG_const_type as DW_TAG_CONST_TYPE,
    DW_TAG_enumeration_type as DW_TAG_ENUMERATION_TYPE, DW_TAG_pointer_type as DW_TAG_POINTER_TYPE,
    DW_TAG_restrict_type as DW_TAG_RESTRICT_TYPE, DW_TAG_structure_type as DW_TAG_STRUCTURE_TYPE,
    DW_TAG_subroutine_type as DW_TAG_SUBROUTINE_TYPE, DW_TAG_typedef as DW_TAG_TYPEDEF,
    DW_TAG_union_type as DW_TAG_UNION_TYPE, DW_TAG_variant as DW_TAG_VARIANT,
    DW_TAG_variant_part as DW_TAG_VARIANT_PART, DW_TAG_volatile_type as DW_TAG_VOLATILE_TYPE,
};
use std::collections::HashSet;
// no tracing imports needed here

/// Internal variable record produced before semantic planning.
#[derive(Debug, Clone)]
pub struct ParsedVariable {
    pub name: String,
    pub type_name: String,
    pub dwarf_type: Option<TypeInfo>,
    pub declaration: Option<crate::core::DieRef>,
    pub type_id: Option<crate::core::TypeId>,
    pub location: VariableLocation,
    pub availability: Availability,
    pub scope_depth: usize,
    pub is_parameter: bool,
    pub is_artificial: bool,
    pub is_inline_receiver: bool,
}

impl ParsedVariable {
    pub fn visible_variable(&self) -> VisibleVariable {
        VisibleVariable {
            name: self.name.clone(),
            type_name: self.type_name.clone(),
            dwarf_type: self.dwarf_type.clone(),
            declaration: self.declaration,
            type_id: self.type_id,
            location: self.location.clone(),
            availability: self.availability.clone(),
            scope_depth: self.scope_depth,
            is_parameter: self.is_parameter,
            is_artificial: self.is_artificial,
            is_inline_receiver: self.is_inline_receiver,
        }
    }
}

// Removed full traversal request/context types in shallow mode

/// Detailed DWARF parser for tree traversal and variable collection
#[derive(Debug)]
pub struct DetailedParser {}

impl DetailedParser {
    /// Create new detailed parser
    pub fn new() -> Self {
        Self {}
    }

    fn referenced_type(
        dwarf: &gimli::Dwarf<DwarfReader>,
        unit: &gimli::Unit<DwarfReader>,
        entry: &gimli::DebuggingInformationEntry<DwarfReader>,
        depth: usize,
    ) -> Option<TypeInfo> {
        let loc = resolve_type_definition_ref_with_origins(dwarf, entry, unit)
            .ok()
            .flatten()?;
        if loc.object == crate::binary::references::unit_object(dwarf, unit)
            && unit.header.debug_info_offset() == Some(loc.cu_off)
        {
            return Self::resolve_type_shallow_at_offset_impl_with_depth(
                dwarf,
                unit,
                loc.die_off,
                depth + 1,
            );
        }
        let target = loc.unit(dwarf).ok()?;
        Self::resolve_type_shallow_at_offset_impl_with_depth(dwarf, &target, loc.die_off, depth + 1)
    }

    pub(crate) fn parse_member_at_offset(
        dwarf: &gimli::Dwarf<DwarfReader>,
        unit: &gimli::Unit<DwarfReader>,
        offset: gimli::UnitOffset,
        fallback_name: &str,
    ) -> Option<crate::StructMember> {
        let entry = unit.entry(offset).ok()?;
        let name = entry
            .attr(DW_AT_NAME)
            .and_then(|attr| {
                crate::binary::references::unit_dwarf(dwarf, unit)
                    .ok()?
                    .attr_string(unit, attr.value())
                    .ok()
            })
            .and_then(|value| value.to_string().ok().map(|value| value.into_owned()))
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| fallback_name.to_string());
        let member_type = Self::referenced_type(dwarf, unit, &entry, 0).unwrap_or_else(|| {
            TypeInfo::UnknownType {
                name: "unknown".to_string(),
            }
        });

        let mut member_offset = 0;
        if let Some(location) = entry.attr(gimli::DW_AT_data_member_location) {
            match location.value() {
                gimli::AttributeValue::Exprloc(expression) => {
                    if let Some(value) = expr_errors::downgrade_optional_to_none(
                        DwarfExprMode::ConstOffset,
                        crate::dwarf_expr::const_eval::eval_const_offset(
                            &expression,
                            unit.encoding(),
                        ),
                        "member type display",
                    ) {
                        member_offset = value;
                    }
                }
                value => {
                    if let Some(value) = attr_u64(value) {
                        member_offset = value;
                    }
                }
            }
        }

        let raw_bit_offset = entry
            .attr(gimli::DW_AT_bit_offset)
            .and_then(|attr| attr_u64(attr.value()));
        let data_bit_offset = entry
            .attr(gimli::DW_AT_data_bit_offset)
            .and_then(|attr| attr_u64(attr.value()));
        let bit_size = entry
            .attr(gimli::DW_AT_bit_size)
            .and_then(|attr| attr_u64(attr.value()))
            .and_then(|value| u8::try_from(value).ok());
        let mut bit_offset = None;

        if let Some(data_bit_offset) = data_bit_offset {
            bit_offset = u8::try_from(data_bit_offset % 8).ok();
            member_offset = data_bit_offset / 8;
        } else if let Some(raw_bit_offset) = raw_bit_offset {
            bit_offset = if let Some(bit_size) = bit_size {
                let storage_bits = member_type.size().saturating_mul(8);
                let bit_size = u64::from(bit_size);
                if storage_bits > 0 && raw_bit_offset + bit_size <= storage_bits {
                    u8::try_from(storage_bits - raw_bit_offset - bit_size).ok()
                } else {
                    u8::try_from(raw_bit_offset).ok()
                }
            } else {
                u8::try_from(raw_bit_offset).ok()
            };
        }

        let member_type = if let Some(bit_size) = bit_size {
            TypeInfo::BitfieldType {
                underlying_type: Box::new(member_type),
                bit_offset: bit_offset.unwrap_or(0),
                bit_size,
            }
        } else {
            member_type
        };

        Some(crate::StructMember {
            name,
            member_type,
            offset: member_offset,
            bit_offset,
            bit_size,
        })
    }

    pub(crate) fn static_data_member_offset(
        entry: &gimli::DebuggingInformationEntry<DwarfReader>,
        unit: &gimli::Unit<DwarfReader>,
        reason: &'static str,
    ) -> Option<u64> {
        let Some(location) = entry.attr(gimli::DW_AT_data_member_location) else {
            return Some(0);
        };

        match location.value() {
            gimli::AttributeValue::Exprloc(expression) => expr_errors::downgrade_optional_to_none(
                DwarfExprMode::ConstOffset,
                crate::dwarf_expr::const_eval::eval_const_offset(&expression, unit.encoding()),
                reason,
            ),
            value => attr_u64(value),
        }
    }

    fn parse_inherited_members(
        dwarf: &gimli::Dwarf<DwarfReader>,
        unit: &gimli::Unit<DwarfReader>,
        inheritance: &gimli::DebuggingInformationEntry<DwarfReader>,
        inheritance_depth: usize,
    ) -> Option<Vec<crate::StructMember>> {
        if inheritance
            .attr(gimli::DW_AT_virtuality)
            .is_some_and(|attribute| {
                !matches!(
                    attribute.value(),
                    gimli::AttributeValue::Virtuality(gimli::DW_VIRTUALITY_none)
                )
            })
        {
            return None;
        }

        let base_offset =
            Self::static_data_member_offset(inheritance, unit, "non-virtual base class layout")?;
        let base_loc = resolve_type_definition_ref_with_origins(dwarf, inheritance, unit)
            .ok()
            .flatten()?;
        let base_unit = base_loc.unit(dwarf).ok()?;
        let base_type = Self::resolve_type_shallow_at_offset_impl_with_depth(
            dwarf,
            &base_unit,
            base_loc.die_off,
            inheritance_depth + 1,
        )?;
        let mut members = match base_type {
            TypeInfo::StructType { members, .. } | TypeInfo::VariantType { members, .. } => members,
            _ => return None,
        };
        for member in &mut members {
            member.offset = base_offset.checked_add(member.offset)?;
        }
        Some(members)
    }

    pub(crate) fn discriminant_is_unsigned(type_info: &TypeInfo) -> bool {
        match type_info {
            TypeInfo::BaseType { encoding, .. } => {
                *encoding == gimli::constants::DW_ATE_unsigned.0 as u16
                    || *encoding == gimli::constants::DW_ATE_unsigned_char.0 as u16
            }
            TypeInfo::EnumType { base_type, .. }
            | TypeInfo::ScopedEnumType { base_type, .. }
            | TypeInfo::TypedefType {
                underlying_type: base_type,
                ..
            }
            | TypeInfo::QualifiedType {
                underlying_type: base_type,
                ..
            }
            | TypeInfo::BitfieldType {
                underlying_type: base_type,
                ..
            } => Self::discriminant_is_unsigned(base_type),
            _ => false,
        }
    }

    pub(crate) fn parse_discriminant_attribute<R: gimli::Reader>(
        attribute: &gimli::Attribute<R>,
        unsigned: bool,
        byte_size: u64,
    ) -> Option<crate::DiscriminantValue> {
        use gimli::AttributeValue;

        if unsigned {
            let value = match attribute.value() {
                AttributeValue::Udata(value) => value,
                AttributeValue::Sdata(value) => u64::try_from(value).ok()?,
                AttributeValue::Data1(value) => u64::from(value),
                AttributeValue::Data2(value) => u64::from(value),
                AttributeValue::Data4(value) => u64::from(value),
                AttributeValue::Data8(value) => value,
                _ => return None,
            };
            Some(crate::DiscriminantValue::Unsigned(value))
        } else {
            // Rust 1.35 emits `#[repr(i8)]` value -1 as nonnegative 255 in
            // `DW_FORM_sdata`. Keep negative Sdata values as semantic values,
            // but interpret every nonnegative form as raw bits of the enum's
            // DWARF byte size before matching it against a signed variant.
            let value = match attribute.value() {
                AttributeValue::Sdata(value) if value < 0 => value,
                AttributeValue::Sdata(value) => {
                    Self::sign_extend_discriminant(value as u64, byte_size)
                }
                AttributeValue::Udata(value) | AttributeValue::Data8(value) => {
                    Self::sign_extend_discriminant(value, byte_size)
                }
                AttributeValue::Data1(value) => {
                    Self::sign_extend_discriminant(u64::from(value), byte_size)
                }
                AttributeValue::Data2(value) => {
                    Self::sign_extend_discriminant(u64::from(value), byte_size)
                }
                AttributeValue::Data4(value) => {
                    Self::sign_extend_discriminant(u64::from(value), byte_size)
                }
                _ => return None,
            };
            Some(crate::DiscriminantValue::Signed(value))
        }
    }

    fn sign_extend_discriminant(value: u64, byte_size: u64) -> i64 {
        let bit_size = byte_size.saturating_mul(8);
        if bit_size > 0 && bit_size < 64 {
            let shift = 64 - bit_size;
            ((value << shift) as i64) >> shift
        } else {
            value as i64
        }
    }

    fn parse_discriminant_list<R: gimli::Reader>(
        mut data: R,
        unsigned: bool,
    ) -> Option<Vec<crate::DiscriminantRange>> {
        let mut ranges = Vec::new();
        while !data.is_empty() {
            let marker = data.read_u8().ok()?;
            let is_range = if marker == gimli::constants::DW_DSC_range.0 {
                true
            } else if marker == gimli::constants::DW_DSC_label.0 {
                false
            } else {
                return None;
            };

            let start = if unsigned {
                crate::DiscriminantValue::Unsigned(data.read_uleb128().ok()?)
            } else {
                crate::DiscriminantValue::Signed(data.read_sleb128().ok()?)
            };
            let end = if is_range {
                if unsigned {
                    crate::DiscriminantValue::Unsigned(data.read_uleb128().ok()?)
                } else {
                    crate::DiscriminantValue::Signed(data.read_sleb128().ok()?)
                }
            } else {
                start
            };
            ranges.push(crate::DiscriminantRange { start, end });
        }
        Some(ranges)
    }

    fn parse_variant_at_offset(
        dwarf: &gimli::Dwarf<DwarfReader>,
        unit: &gimli::Unit<DwarfReader>,
        offset: gimli::UnitOffset,
        unsigned: bool,
        byte_size: u64,
    ) -> Option<crate::VariantCase> {
        let entry = unit.entry(offset).ok()?;
        let exact_value = entry.attr(DW_AT_DISCR_VALUE).and_then(|attribute| {
            Self::parse_discriminant_attribute(attribute, unsigned, byte_size)
        });
        let selector = if let Some(value) = exact_value {
            crate::VariantSelector::Ranges(vec![crate::DiscriminantRange {
                start: value,
                end: value,
            }])
        } else if let Some(attribute) = entry.attr(DW_AT_DISCR_LIST) {
            match attribute.value() {
                gimli::AttributeValue::Block(data) if !data.is_empty() => {
                    crate::VariantSelector::Ranges(
                        Self::parse_discriminant_list(data, unsigned).unwrap_or_default(),
                    )
                }
                _ => crate::VariantSelector::Default,
            }
        } else {
            crate::VariantSelector::Default
        };

        let mut members = Vec::new();
        let mut variant_parts = Vec::new();
        let mut tree = unit.entries_tree(Some(offset)).ok()?;
        let root = tree.root().ok()?;
        let mut children = root.children();
        while let Ok(Some(child)) = children.next() {
            let child_entry = child.entry();
            if child_entry.tag() == gimli::DW_TAG_member {
                let fallback_name = format!("member_{}", members.len());
                if let Some(member) =
                    Self::parse_member_at_offset(dwarf, unit, child_entry.offset(), &fallback_name)
                {
                    members.push(member);
                }
            } else if child_entry.tag() == DW_TAG_VARIANT_PART {
                if let Some(part) =
                    Self::parse_variant_part_at_offset(dwarf, unit, child_entry.offset())
                {
                    variant_parts.push(part);
                }
            }
        }

        Some(crate::VariantCase {
            selector,
            members,
            variant_parts,
            payload_presentation: crate::VariantPayloadPresentation::Dwarf,
        })
    }

    /// Parse the standard DWARF variant graph using the same model as GDB:
    /// `DW_AT_discr` identifies the physical member, explicit values and
    /// lists select branches, and a branch without either attribute is the
    /// default. No Rust layout or discriminant offset is inferred here.
    fn parse_variant_part_at_offset(
        dwarf: &gimli::Dwarf<DwarfReader>,
        unit: &gimli::Unit<DwarfReader>,
        offset: gimli::UnitOffset,
    ) -> Option<crate::VariantPart> {
        let entry = unit.entry(offset).ok()?;
        let discriminant = match entry.attr_value(DW_AT_DISCR) {
            Some(gimli::AttributeValue::UnitRef(discriminant_offset)) => {
                Self::parse_member_at_offset(dwarf, unit, discriminant_offset, "<discriminant>")
            }
            _ => None,
        };
        let unsigned = discriminant
            .as_ref()
            .is_some_and(|member| Self::discriminant_is_unsigned(&member.member_type));
        let byte_size = discriminant
            .as_ref()
            .map_or(0, |member| member.member_type.size());

        let mut variants = Vec::new();
        let mut tree = unit.entries_tree(Some(offset)).ok()?;
        let root = tree.root().ok()?;
        let mut children = root.children();
        while let Ok(Some(child)) = children.next() {
            let child_entry = child.entry();
            if child_entry.tag() == DW_TAG_VARIANT {
                if let Some(variant) = Self::parse_variant_at_offset(
                    dwarf,
                    unit,
                    child_entry.offset(),
                    unsigned,
                    byte_size,
                ) {
                    variants.push(variant);
                }
            }
        }

        Some(crate::VariantPart {
            discriminant,
            variants,
        })
    }

    // Full type resolution intentionally removed; only shallow type resolution is supported.

    /// Shallow type resolution (no recursive member expansion).
    ///
    /// The physical graph is parsed first, then the compilation unit's source
    /// language may attach presentation metadata. Producer conventions remain
    /// outside the generic parser implementation.
    pub fn resolve_type_shallow_at_offset(
        dwarf: &gimli::Dwarf<DwarfReader>,
        unit: &gimli::Unit<DwarfReader>,
        type_offset: gimli::UnitOffset,
        source_language: crate::SourceLanguage,
    ) -> Option<TypeInfo> {
        let mut type_info = Self::resolve_type_shallow_at_offset_impl(dwarf, unit, type_offset)?;
        crate::language::annotate_type_info(source_language, &mut type_info);
        Some(type_info)
    }

    fn resolve_type_shallow_at_offset_impl(
        dwarf: &gimli::Dwarf<DwarfReader>,
        unit: &gimli::Unit<DwarfReader>,
        type_offset: gimli::UnitOffset,
    ) -> Option<TypeInfo> {
        Self::resolve_type_shallow_at_offset_impl_with_depth(dwarf, unit, type_offset, 0)
    }

    fn resolve_type_shallow_at_offset_impl_with_depth(
        dwarf: &gimli::Dwarf<DwarfReader>,
        unit: &gimli::Unit<DwarfReader>,
        mut type_offset: gimli::UnitOffset,
        inheritance_depth: usize,
    ) -> Option<TypeInfo> {
        const MAX_INHERITANCE_DEPTH: usize = 64;
        if inheritance_depth >= MAX_INHERITANCE_DEPTH {
            return Some(TypeInfo::UnknownType {
                name: "<inheritance_depth_limit>".to_string(),
            });
        }

        let mut visited = std::collections::HashSet::new();
        // Strip typedef/qualifiers chain but keep last typedef name if it's the canonical alias
        let mut alias_name: Option<String> = None;

        let mut step = 0usize;
        const MAX_STEPS: usize = 64;
        loop {
            if step >= MAX_STEPS || !visited.insert(type_offset) {
                return Some(TypeInfo::UnknownType {
                    name: "<depth_limit>".to_string(),
                });
            }
            step += 1;
            let entry = unit.entry(type_offset).ok()?;
            let tag = entry.tag();
            // Utility to read attr string name
            let mut entry_name: Option<String> = None;
            if let Some(a) = entry.attr(DW_AT_NAME) {
                if let Ok(s) = crate::binary::references::unit_dwarf(dwarf, unit)
                    .ok()?
                    .attr_string(unit, a.value())
                {
                    if let Ok(s_str) = s.to_string() {
                        entry_name = Some(s_str.into_owned());
                    }
                }
            }
            match tag {
                DW_TAG_TYPEDEF => {
                    if alias_name.is_none() {
                        alias_name = entry_name.clone();
                    }
                    if let Some(off) =
                        resolve_type_ref_in_same_unit_with_origins(dwarf, &entry, unit).ok()?
                    {
                        type_offset = off;
                        continue;
                    }
                    let underlying = Self::referenced_type(dwarf, unit, &entry, inheritance_depth)
                        .unwrap_or_else(|| TypeInfo::UnknownType {
                            name: "<unknown>".into(),
                        });
                    return Some(TypeInfo::TypedefType {
                        name: alias_name.unwrap_or_else(|| {
                            entry_name.unwrap_or_else(|| "<anon_typedef>".to_string())
                        }),
                        underlying_type: Box::new(underlying),
                    });
                }
                DW_TAG_CONST_TYPE | DW_TAG_VOLATILE_TYPE | DW_TAG_RESTRICT_TYPE => {
                    if let Some(off) =
                        resolve_type_ref_in_same_unit_with_origins(dwarf, &entry, unit).ok()?
                    {
                        type_offset = off;
                        continue;
                    }
                    let underlying = Self::referenced_type(dwarf, unit, &entry, inheritance_depth)
                        .unwrap_or_else(|| TypeInfo::UnknownType {
                            name: "<unknown>".into(),
                        });
                    return Some(TypeInfo::QualifiedType {
                        qualifier: crate::TypeQualifier::Const,
                        underlying_type: Box::new(underlying),
                    });
                }
                // The expression planner distinguishes reference storage by its exact DIE.
                DW_TAG_POINTER_TYPE
                | gimli::DW_TAG_reference_type
                | gimli::DW_TAG_rvalue_reference_type => {
                    let mut byte_size: u64 = 8;
                    // Default to unknown pointee until we find a concrete base/aggregate
                    let mut target: TypeInfo = TypeInfo::UnknownType {
                        name: "void".to_string(),
                    };
                    if let Some(a) = entry.attr(DW_AT_BYTE_SIZE) {
                        if let gimli::AttributeValue::Udata(sz) = a.value() {
                            byte_size = sz;
                        }
                    }
                    // Very shallow pointee name resolution: unwrap typedef/qualifiers only, without recursion
                    let mut pointee_name: Option<String> = None;
                    if let Some(target_loc) =
                        resolve_type_ref_with_origins(dwarf, &entry, unit).ok()?
                    {
                        let target_unit = target_loc.unit(dwarf).ok()?;
                        let unit = &target_unit;
                        let mut toff = target_loc.die_off;
                        // Unwrap up to a small bound to avoid deep recursion/stack blowups on real-world code
                        for _ in 0..8 {
                            if let Ok(tentry) = unit.entry(toff) {
                                match tentry.tag() {
                                    DW_TAG_TYPEDEF | DW_TAG_CONST_TYPE | DW_TAG_VOLATILE_TYPE
                                    | DW_TAG_RESTRICT_TYPE => {
                                        // Capture typedef name as a fallback pointee name
                                        if tentry.tag() == DW_TAG_TYPEDEF {
                                            if let Some(na) = tentry.attr(DW_AT_NAME) {
                                                if let Ok(s) =
                                                    crate::binary::references::unit_dwarf(
                                                        dwarf, unit,
                                                    )
                                                    .ok()?
                                                    .attr_string(unit, na.value())
                                                {
                                                    if pointee_name.is_none() {
                                                        if let Ok(s_str) = s.to_string() {
                                                            pointee_name = Some(s_str.into_owned());
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if let Some(next) =
                                            resolve_type_ref_in_same_unit_with_origins(
                                                dwarf, &tentry, unit,
                                            )
                                            .ok()?
                                        {
                                            toff = next;
                                            continue;
                                        }
                                        // No further type; bail
                                    }
                                    DW_TAG_BASE_TYPE => {
                                        // Construct BaseType with size+encoding
                                        let mut byte_size = 0u64;
                                        let mut encoding = gimli::constants::DW_ATE_unsigned;
                                        if let Some(a) = tentry.attr(DW_AT_BYTE_SIZE) {
                                            if let gimli::AttributeValue::Udata(sz) = a.value() {
                                                byte_size = sz;
                                            }
                                        }
                                        if let Some(a) = tentry.attr(DW_AT_ENCODING) {
                                            if let gimli::AttributeValue::Encoding(enc) = a.value()
                                            {
                                                encoding = enc;
                                            }
                                        }
                                        let name = if let Some(na) = tentry.attr(DW_AT_NAME) {
                                            if let Ok(s) =
                                                crate::binary::references::unit_dwarf(dwarf, unit)
                                                    .ok()?
                                                    .attr_string(unit, na.value())
                                            {
                                                s.to_string()
                                                    .ok()
                                                    .map(|c| c.into_owned())
                                                    .unwrap_or_else(|| "<base>".into())
                                            } else {
                                                "<base>".into()
                                            }
                                        } else {
                                            "<base>".into()
                                        };
                                        pointee_name = Some(name.clone());
                                        target = TypeInfo::BaseType {
                                            name,
                                            size: byte_size,
                                            encoding: encoding.0 as u16,
                                        };
                                    }
                                    DW_TAG_STRUCTURE_TYPE
                                    | DW_TAG_CLASS_TYPE
                                    | DW_TAG_UNION_TYPE
                                    | DW_TAG_ENUMERATION_TYPE => {
                                        // Do NOT recursively resolve aggregates here to avoid cycles on self-referential types.
                                        // Only record the name; deref-time upgrade will use analyzer's shallow index safely.
                                        if let Some(na) = tentry.attr(DW_AT_NAME) {
                                            if let Ok(s) =
                                                crate::binary::references::unit_dwarf(dwarf, unit)
                                                    .ok()?
                                                    .attr_string(unit, na.value())
                                            {
                                                if let Ok(s_str) = s.to_string() {
                                                    let n = s_str.into_owned();
                                                    pointee_name = Some(n.clone());
                                                    // keep target as UnknownType{name} to avoid deep recursion here
                                                    if matches!(
                                                        target,
                                                        TypeInfo::UnknownType { .. }
                                                    ) {
                                                        target = TypeInfo::UnknownType { name: n };
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                                break;
                            } else {
                                break;
                            }
                        }
                    }
                    // If only a name was found without concrete target, carry it as UnknownType
                    if let Some(n) = pointee_name {
                        if matches!(target, TypeInfo::UnknownType { .. }) {
                            target = TypeInfo::UnknownType { name: n };
                        }
                    }
                    return Some(TypeInfo::PointerType {
                        target_type: Box::new(target),
                        size: byte_size,
                    });
                }
                DW_TAG_BASE_TYPE => {
                    let name = entry_name.unwrap_or_else(|| "<base>".to_string());
                    let mut byte_size = 0u64;
                    let mut encoding = gimli::constants::DW_ATE_unsigned;
                    for a in entry.attrs() {
                        match a.name() {
                            DW_AT_BYTE_SIZE => {
                                if let gimli::AttributeValue::Udata(sz) = a.value() {
                                    byte_size = sz;
                                }
                            }
                            DW_AT_ENCODING => {
                                if let gimli::AttributeValue::Encoding(enc) = a.value() {
                                    encoding = enc;
                                }
                            }
                            _ => {}
                        }
                    }
                    return Some(TypeInfo::BaseType {
                        name,
                        size: byte_size,
                        encoding: encoding.0 as u16,
                    });
                }
                DW_TAG_STRUCTURE_TYPE | DW_TAG_CLASS_TYPE => {
                    let name = alias_name.clone().unwrap_or_else(|| {
                        entry_name.unwrap_or_else(|| "<anon_struct>".to_string())
                    });
                    let mut byte_size = 0u64;
                    if let Some(a) = entry.attr(DW_AT_BYTE_SIZE) {
                        if let gimli::AttributeValue::Udata(sz) = a.value() {
                            byte_size = sz;
                        }
                    }
                    // Direct members shadow inherited members, regardless of DIE order.
                    let mut members: Vec<crate::StructMember> = Vec::new();
                    let mut inherited_members: Vec<crate::StructMember> = Vec::new();
                    let mut variant_parts: Vec<crate::VariantPart> = Vec::new();
                    if let Ok(mut tree) = unit.entries_tree(Some(entry.offset())) {
                        if let Ok(root) = tree.root() {
                            let mut children = root.children();
                            while let Ok(Some(child)) = children.next() {
                                let ce = child.entry();
                                if ce.tag() == gimli::DW_TAG_member {
                                    // member name
                                    let mut m_name = String::new();
                                    if let Some(na) = ce.attr(DW_AT_NAME) {
                                        if let Ok(s) =
                                            crate::binary::references::unit_dwarf(dwarf, unit)
                                                .ok()?
                                                .attr_string(unit, na.value())
                                        {
                                            if let Ok(s_str) = s.to_string() {
                                                m_name = s_str.into_owned();
                                            }
                                        }
                                    }
                                    // member type (shallow)
                                    let mut m_type = TypeInfo::UnknownType {
                                        name: "unknown".to_string(),
                                    };
                                    if let Some(ti) =
                                        Self::referenced_type(dwarf, unit, ce, inheritance_depth)
                                    {
                                        m_type = ti;
                                    }
                                    // member offset (simple evaluation)
                                    let mut m_offset: u64 = 0;
                                    if let Some(ml) = ce.attr(gimli::DW_AT_data_member_location) {
                                        match ml.value() {
                                            gimli::AttributeValue::Exprloc(expr) => {
                                                if let Some(v) = expr_errors::downgrade_optional_to_none(
                                                    DwarfExprMode::ConstOffset,
                                                    crate::dwarf_expr::const_eval::eval_const_offset(
                                                        &expr,
                                                        unit.encoding(),
                                                    ),
                                                    "shallow member type display",
                                                ) {
                                                    m_offset = v;
                                                }
                                            }
                                            value => {
                                                if let Some(v) = attr_u64(value) {
                                                    m_offset = v;
                                                }
                                            }
                                        }
                                    }
                                    // bit offsets/sizes (optional)
                                    let mut bit_offset: Option<u8> = None;
                                    let mut raw_bit_offset: Option<u64> = None;
                                    let mut has_data_bit_offset = false;
                                    let mut bit_size: Option<u8> = None;
                                    if let Some(bo) = ce.attr(gimli::DW_AT_bit_offset) {
                                        if let Some(v) = attr_u64(bo.value()) {
                                            raw_bit_offset = Some(v);
                                        }
                                    }
                                    if let Some(bs) = ce.attr(gimli::DW_AT_data_bit_offset) {
                                        if let Some(v) = attr_u64(bs.value()) {
                                            has_data_bit_offset = true;
                                            bit_offset = u8::try_from(v % 8).ok();
                                            m_offset = v / 8;
                                        }
                                    }
                                    if let Some(bsz) = ce.attr(gimli::DW_AT_bit_size) {
                                        if let Some(v) = attr_u64(bsz.value()) {
                                            bit_size = u8::try_from(v).ok();
                                        }
                                    }
                                    // DW_AT_bit_offset (legacy) is typically counted from the MSB
                                    // of the storage unit; convert to little-endian LSB offset.
                                    // When DW_AT_data_bit_offset is present we already have LSB-based
                                    // layout and should not convert again.
                                    if !has_data_bit_offset {
                                        if let (Some(raw_bo), Some(bs)) = (raw_bit_offset, bit_size)
                                        {
                                            let storage_bits = m_type.size().saturating_mul(8);
                                            let bs_u64 = bs as u64;
                                            if storage_bits > 0 && raw_bo + bs_u64 <= storage_bits {
                                                let le_off = storage_bits - raw_bo - bs_u64;
                                                bit_offset = u8::try_from(le_off).ok();
                                            } else {
                                                bit_offset = u8::try_from(raw_bo).ok();
                                            }
                                        } else if let Some(raw_bo) = raw_bit_offset {
                                            bit_offset = u8::try_from(raw_bo).ok();
                                        }
                                    }
                                    if m_name.is_empty() {
                                        m_name = format!("member_{}", members.len());
                                    }
                                    // Wrap bitfield member type into BitfieldType for standalone printing
                                    let member_type = if let Some(bs) = bit_size {
                                        let bo = bit_offset.unwrap_or(0);
                                        TypeInfo::BitfieldType {
                                            underlying_type: Box::new(m_type),
                                            bit_offset: bo,
                                            bit_size: bs,
                                        }
                                    } else {
                                        m_type
                                    };
                                    members.push(crate::StructMember {
                                        name: m_name,
                                        member_type,
                                        offset: m_offset,
                                        bit_offset,
                                        bit_size,
                                    });
                                } else if ce.tag() == gimli::DW_TAG_inheritance {
                                    if let Some(base_members) = Self::parse_inherited_members(
                                        dwarf,
                                        unit,
                                        ce,
                                        inheritance_depth,
                                    ) {
                                        inherited_members.extend(base_members);
                                    }
                                } else if ce.tag() == DW_TAG_VARIANT_PART {
                                    if let Some(part) =
                                        Self::parse_variant_part_at_offset(dwarf, unit, ce.offset())
                                    {
                                        variant_parts.push(part);
                                    }
                                }
                            }
                        }
                    }
                    let direct_member_names = members
                        .iter()
                        .map(|member| member.name.as_str())
                        .collect::<HashSet<_>>();
                    inherited_members
                        .retain(|member| !direct_member_names.contains(member.name.as_str()));
                    // Keep duplicate inherited names so lookup can reject ambiguous base paths.
                    members.extend(inherited_members);
                    // Post-process: infer array total_size/element_count when missing (from next member offset or struct size)
                    if !members.is_empty() {
                        // Pre-build sorted offsets
                        let mut offsets: Vec<u64> = members.iter().map(|m| m.offset).collect();
                        offsets.sort_unstable();
                        offsets.dedup();

                        for m in &mut members {
                            // Only for array members with missing size info
                            if let TypeInfo::ArrayType {
                                element_type,
                                element_count,
                                total_size,
                            } = &m.member_type
                            {
                                if element_count.is_none() && total_size.is_none() {
                                    let cur_off = m.offset;
                                    let next_off = offsets
                                        .iter()
                                        .cloned()
                                        .filter(|&o| o > cur_off)
                                        .min()
                                        .unwrap_or(byte_size);
                                    let avail = next_off.saturating_sub(cur_off);
                                    if avail > 0 {
                                        let elem_sz = element_type.size();
                                        let mut new_count: Option<u64> = None;
                                        if elem_sz > 0 && avail.is_multiple_of(elem_sz) {
                                            new_count = Some(avail / elem_sz);
                                        }
                                        m.member_type = TypeInfo::ArrayType {
                                            element_type: element_type.clone(),
                                            element_count: new_count,
                                            total_size: Some(avail),
                                        };
                                    }
                                }
                            }
                        }
                    }
                    return if variant_parts.is_empty() {
                        Some(TypeInfo::StructType {
                            name,
                            size: byte_size,
                            members,
                        })
                    } else {
                        Some(TypeInfo::VariantType {
                            name,
                            size: byte_size,
                            members,
                            variant_parts,
                        })
                    };
                }
                DW_TAG_UNION_TYPE => {
                    let name = alias_name.clone().unwrap_or_else(|| {
                        entry_name.unwrap_or_else(|| "<anon_union>".to_string())
                    });
                    let mut byte_size = 0u64;
                    if let Some(a) = entry.attr(DW_AT_BYTE_SIZE) {
                        if let gimli::AttributeValue::Udata(sz) = a.value() {
                            byte_size = sz;
                        }
                    }
                    let mut members: Vec<crate::StructMember> = Vec::new();
                    if let Ok(mut tree) = unit.entries_tree(Some(entry.offset())) {
                        if let Ok(root) = tree.root() {
                            let mut children = root.children();
                            while let Ok(Some(child)) = children.next() {
                                let ce = child.entry();
                                if ce.tag() == gimli::DW_TAG_member {
                                    let mut m_name = String::new();
                                    if let Some(na) = ce.attr(gimli::DW_AT_name) {
                                        if let Ok(s) =
                                            crate::binary::references::unit_dwarf(dwarf, unit)
                                                .ok()?
                                                .attr_string(unit, na.value())
                                        {
                                            if let Ok(s_str) = s.to_string() {
                                                m_name = s_str.into_owned();
                                            }
                                        }
                                    }
                                    let mut m_type = TypeInfo::UnknownType {
                                        name: "unknown".to_string(),
                                    };
                                    if let Some(ti) =
                                        Self::referenced_type(dwarf, unit, ce, inheritance_depth)
                                    {
                                        m_type = ti;
                                    }
                                    if m_name.is_empty() {
                                        m_name = format!("member_{}", members.len());
                                    }
                                    members.push(crate::StructMember {
                                        name: m_name,
                                        member_type: m_type,
                                        offset: 0,
                                        bit_offset: None,
                                        bit_size: None,
                                    });
                                }
                            }
                        }
                    }
                    return Some(TypeInfo::UnionType {
                        name,
                        size: byte_size,
                        members,
                    });
                }
                DW_TAG_ENUMERATION_TYPE => {
                    let name = alias_name
                        .clone()
                        .unwrap_or_else(|| entry_name.unwrap_or_else(|| "<anon_enum>".to_string()));
                    // Parse base type and size
                    let mut byte_size = 0u64;
                    if let Some(a) = entry.attr(DW_AT_BYTE_SIZE) {
                        if let gimli::AttributeValue::Udata(sz) = a.value() {
                            byte_size = sz;
                        }
                    }
                    // Default base type as signed int; size from byte_size or 4
                    let mut base_type: TypeInfo = TypeInfo::BaseType {
                        name: "int".to_string(),
                        size: if byte_size > 0 { byte_size } else { 4 },
                        encoding: gimli::constants::DW_ATE_signed.0 as u16,
                    };
                    // If DW_AT_type refers to a base type, resolve it shallowly
                    if let Some(ti) = Self::referenced_type(dwarf, unit, &entry, inheritance_depth)
                    {
                        // Accept only base/qualified/typedef chain base type as enum underlying type
                        base_type = ti;
                        // If enum size missing, use underlying base type size
                        let bs = base_type.size();
                        if byte_size == 0 && bs > 0 {
                            byte_size = bs;
                        }
                    }
                    let scoped = entry
                        .attr(gimli::DW_AT_enum_class)
                        .is_some_and(|attribute| {
                            matches!(attribute.value(), gimli::AttributeValue::Flag(true))
                        });
                    let unsigned = Self::discriminant_is_unsigned(&base_type);

                    // Collect enum variants (one level). Legacy EnumType keeps
                    // its signed wire representation, while scoped enums retain
                    // the DWARF signedness needed for the full u64 domain.
                    let mut variants: Vec<crate::EnumVariant> = Vec::new();
                    let mut scoped_variants: Vec<crate::ScopedEnumVariant> = Vec::new();
                    let mut variant_index = 0usize;
                    if let Ok(mut tree) = unit.entries_tree(Some(entry.offset())) {
                        if let Ok(root) = tree.root() {
                            let mut children = root.children();
                            while let Ok(Some(child)) = children.next() {
                                let ce = child.entry();
                                if ce.tag() == gimli::DW_TAG_enumerator {
                                    let mut v_name = String::new();
                                    if let Some(na) = ce.attr(gimli::DW_AT_name) {
                                        if let Ok(s) =
                                            crate::binary::references::unit_dwarf(dwarf, unit)
                                                .ok()?
                                                .attr_string(unit, na.value())
                                        {
                                            if let Ok(s_str) = s.to_string() {
                                                v_name = s_str.into_owned();
                                            }
                                        }
                                    }
                                    if v_name.is_empty() {
                                        v_name = format!("variant_{variant_index}");
                                    }
                                    let value = ce
                                        .attr(gimli::DW_AT_const_value)
                                        .and_then(|attribute| {
                                            Self::parse_discriminant_attribute(
                                                attribute, unsigned, byte_size,
                                            )
                                        })
                                        .unwrap_or({
                                            if unsigned {
                                                crate::DiscriminantValue::Unsigned(0)
                                            } else {
                                                crate::DiscriminantValue::Signed(0)
                                            }
                                        });
                                    if scoped {
                                        scoped_variants.push(crate::ScopedEnumVariant {
                                            name: v_name,
                                            value,
                                        });
                                    } else {
                                        let value = match value {
                                            crate::DiscriminantValue::Signed(value) => value,
                                            crate::DiscriminantValue::Unsigned(value) => {
                                                value as i64
                                            }
                                        };
                                        variants.push(crate::EnumVariant {
                                            name: v_name,
                                            value,
                                        });
                                    }
                                    variant_index += 1;
                                }
                            }
                        }
                    }
                    return if scoped {
                        Some(TypeInfo::ScopedEnumType {
                            name,
                            size: byte_size,
                            base_type: Box::new(base_type),
                            variants: scoped_variants,
                        })
                    } else {
                        Some(TypeInfo::EnumType {
                            name,
                            size: byte_size,
                            base_type: Box::new(base_type),
                            variants,
                        })
                    };
                }
                DW_TAG_ARRAY_TYPE => {
                    // C/C++ producers can encode every dimension as a subrange
                    // of one array DIE. Preserve each dimension as an array layer.
                    let mut element = Self::referenced_type(dwarf, unit, &entry, inheritance_depth)
                        .unwrap_or(TypeInfo::UnknownType {
                            name: "<elem>".into(),
                        });
                    let explicit_size = entry
                        .attr(DW_AT_BYTE_SIZE)
                        .and_then(|a| crate::core::attr_u64(a.value()));
                    let mut dimensions = Vec::new();
                    if let Ok(mut tree) = unit.entries_tree(Some(entry.offset())) {
                        if let Ok(root) = tree.root() {
                            let mut children = root.children();
                            while let Ok(Some(child)) = children.next() {
                                let range = child.entry();
                                if range.tag() != gimli::DW_TAG_subrange_type {
                                    continue;
                                }
                                // Non-zero lower bounds and explicit strides need a
                                // different layout model; never assume C layout.
                                if range
                                    .attr(gimli::DW_AT_lower_bound)
                                    .is_some_and(|a| crate::core::attr_u64(a.value()) != Some(0))
                                    || range.attr(gimli::DW_AT_byte_stride).is_some()
                                    || range.attr(gimli::DW_AT_bit_stride).is_some()
                                {
                                    return Some(TypeInfo::UnknownType {
                                        name: "<unsupported array layout>".into(),
                                    });
                                }
                                let count = range
                                    .attr(gimli::DW_AT_count)
                                    .and_then(|a| crate::core::attr_u64(a.value()))
                                    .or_else(|| {
                                        range
                                            .attr(gimli::DW_AT_upper_bound)
                                            .and_then(|a| crate::core::attr_u64(a.value()))
                                            .and_then(|n| n.checked_add(1))
                                    });
                                dimensions.push(count);
                            }
                        }
                    }
                    if entry.attr(gimli::DW_AT_ordering).is_some_and(|a| {
                        a.value() != gimli::AttributeValue::Ordering(gimli::DW_ORD_row_major)
                    }) || entry.attr(gimli::DW_AT_byte_stride).is_some()
                        || entry.attr(gimli::DW_AT_bit_stride).is_some()
                    {
                        return Some(TypeInfo::UnknownType {
                            name: "<unsupported array layout>".into(),
                        });
                    }
                    if dimensions.is_empty() {
                        dimensions.push(None);
                    }
                    for (dimension, count) in dimensions.into_iter().enumerate().rev() {
                        let size = count.and_then(|n| element.size().checked_mul(n));
                        // An unknown inner extent cannot supply a reliable row stride.
                        if (dimension > 0 && (count.is_none() || element.size() == 0))
                            || (count.is_some() && size.is_none())
                        {
                            return Some(TypeInfo::UnknownType {
                                name: "<unknown array stride>".into(),
                            });
                        }
                        element = TypeInfo::ArrayType {
                            element_type: Box::new(element),
                            element_count: count,
                            total_size: if dimension == 0 {
                                explicit_size.or(size)
                            } else {
                                size
                            },
                        };
                    }
                    return Some(element);
                }
                DW_TAG_SUBROUTINE_TYPE => {
                    return Some(TypeInfo::FunctionType {
                        return_type: None,
                        parameters: Vec::new(),
                    });
                }
                _ => {
                    // Fallback: return alias name or entry name
                    let nm = alias_name
                        .or(entry_name)
                        .unwrap_or_else(|| "<unknown>".to_string());
                    return Some(TypeInfo::UnknownType { name: nm });
                }
            }
        }
    }

    // Full variable collection and traversal helpers removed in shallow-only mode

    // parse_variable_entry wrapper removed; use parse_variable_entry_with_mode

    /// Parse a variable and optionally skip full DWARF type resolution
    #[allow(clippy::too_many_arguments)]
    pub fn parse_variable_entry_with_mode(
        &self,
        entry: &gimli::DebuggingInformationEntry<DwarfReader>,
        unit: &gimli::Unit<DwarfReader>,
        dwarf: &gimli::Dwarf<DwarfReader>,
        address: u64,
        get_cfa: Option<&dyn Fn(u64) -> Result<Option<crate::core::CfaResult>>>,
        function_context: Option<&FunctionBlocks>,
        cfi_index: Option<&CfiIndex>,
        scope_depth: usize,
    ) -> Result<Option<ParsedVariable>> {
        // No traversal context retained in shallow mode
        // Resolve basic
        let mut visited = std::collections::HashSet::new();
        let Some(name) = Self::resolve_name_with_origins(entry, unit, dwarf, &mut visited)? else {
            return Ok(None);
        };
        let is_parameter = entry.tag() == gimli::constants::DW_TAG_formal_parameter;
        let type_name = Self::resolve_type_name(entry, unit, dwarf)?;
        let parsed_location = self.parse_location(
            entry,
            unit,
            dwarf,
            address,
            get_cfa,
            function_context,
            cfi_index,
        )?;
        let location = parsed_location.location;
        let availability = parsed_location.availability;
        // Full type resolution disabled in shallow mode
        let dwarf_type = None;
        Ok(Some(ParsedVariable {
            name,
            type_name,
            dwarf_type,
            declaration: None,
            type_id: None,
            location,
            availability,
            scope_depth,
            is_parameter,
            is_artificial: false,
            is_inline_receiver: false,
        }))
    }

    /// Resolve type name for a variable or type DIE.
    ///
    /// This function follows DW_AT_type chains (pointer/const/array/typedef) and
    /// includes a recursion guard to break true cycles (e.g., typedef A->B->A).
    fn resolve_type_name(
        entry: &gimli::DebuggingInformationEntry<DwarfReader>,
        unit: &gimli::Unit<DwarfReader>,
        dwarf: &gimli::Dwarf<DwarfReader>,
    ) -> Result<String> {
        let mut visited_types: HashSet<(
            crate::DwarfObjectId,
            gimli::DebugInfoOffset,
            gimli::UnitOffset,
        )> = HashSet::new();
        Self::resolve_type_name_rec(entry, unit, dwarf, &mut visited_types)
    }

    fn resolve_type_name_rec(
        entry: &gimli::DebuggingInformationEntry<DwarfReader>,
        unit: &gimli::Unit<DwarfReader>,
        dwarf: &gimli::Dwarf<DwarfReader>,
        visited: &mut HashSet<(
            crate::DwarfObjectId,
            gimli::DebugInfoOffset,
            gimli::UnitOffset,
        )>,
    ) -> Result<String> {
        // Follow DW_AT_type if present
        let Some(loc) = resolve_type_ref_with_origins(dwarf, entry, unit)? else {
            // As a fallback, try to use the entry's own name if any
            let mut name_visited = HashSet::new();
            if let Some(n) = Self::resolve_name_with_origins(entry, unit, dwarf, &mut name_visited)?
            {
                return Ok(n);
            }
            return Ok("unknown".to_string());
        };

        // Recursion guard: if we've seen this type offset already, break the cycle
        if visited.len() >= 64 || !visited.insert((loc.object, loc.cu_off, loc.die_off)) {
            return Ok("<recursive>".to_string());
        }

        let target_unit;
        let unit = if loc.object == crate::binary::references::unit_object(dwarf, unit)
            && unit.header.debug_info_offset() == Some(loc.cu_off)
        {
            unit
        } else {
            target_unit = loc.unit(dwarf)?;
            &target_unit
        };
        let mut tree = unit.entries_tree(Some(loc.die_off))?;
        let type_node = tree.root()?;
        let type_entry = type_node.entry();

        // If this DIE has a name, prefer it directly
        let mut name_visited = HashSet::new();
        if let Some(name) =
            Self::resolve_name_with_origins(type_entry, unit, dwarf, &mut name_visited)?
        {
            return Ok(name);
        }

        // Handle wrapper/indirection DIEs by following their DW_AT_type
        match type_entry.tag() {
            gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type => {
                let target = Self::resolve_type_name_rec(type_entry, unit, dwarf, visited)?;
                let suffix = if type_entry.tag() == gimli::DW_TAG_reference_type {
                    "&"
                } else {
                    "&&"
                };
                Ok(format!("{target}{suffix}"))
            }
            gimli::constants::DW_TAG_pointer_type => {
                let pointee = Self::resolve_type_name_rec(type_entry, unit, dwarf, visited)?;
                Ok(format!("{pointee}*"))
            }
            gimli::constants::DW_TAG_const_type => {
                let base = Self::resolve_type_name_rec(type_entry, unit, dwarf, visited)?;
                Ok(format!("const {base}"))
            }
            gimli::constants::DW_TAG_array_type => {
                let elem = Self::resolve_type_name_rec(type_entry, unit, dwarf, visited)?;
                Ok(format!("{elem}[]"))
            }
            gimli::constants::DW_TAG_typedef => {
                // Use typedef's own name if present; otherwise follow underlying type
                let mut tvisited = HashSet::new();
                if let Some(tname) =
                    Self::resolve_name_with_origins(type_entry, unit, dwarf, &mut tvisited)?
                {
                    Ok(tname)
                } else {
                    Self::resolve_type_name_rec(type_entry, unit, dwarf, visited)
                }
            }
            // Fallback: stringify the DWARF tag
            other => Ok(format!("{other:?}")),
        }
    }

    /// Parse location attribute
    #[allow(clippy::too_many_arguments)]
    pub fn parse_location(
        &self,
        entry: &gimli::DebuggingInformationEntry<DwarfReader>,
        unit: &gimli::Unit<DwarfReader>,
        dwarf: &gimli::Dwarf<DwarfReader>,
        address: u64,
        get_cfa: Option<&dyn Fn(u64) -> Result<Option<crate::core::CfaResult>>>,
        function_context: Option<&FunctionBlocks>,
        cfi_index: Option<&CfiIndex>,
    ) -> Result<ParsedLocation> {
        ExpressionEvaluator::lower_location(
            entry,
            unit,
            dwarf,
            address,
            get_cfa,
            function_context,
            cfi_index,
        )
    }

    // extract_name removed; call resolve_name_with_origins directly when needed

    fn resolve_name_with_origins(
        entry: &gimli::DebuggingInformationEntry<DwarfReader>,
        unit: &gimli::Unit<DwarfReader>,
        dwarf: &gimli::Dwarf<DwarfReader>,
        _visited: &mut HashSet<gimli::UnitOffset>,
    ) -> Result<Option<String>> {
        Ok(resolve_name_with_origins(dwarf, unit, entry)?)
    }

    // resolve_flag_with_origins and entry_pc_matches removed with variable traversal helpers
}

impl Default for DetailedParser {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Availability, VariableLocation};

    fn array_fixture(dimensions: &[Option<u64>], upper_bounds: bool) -> TypeInfo {
        array_fixture_with_layout(dimensions, upper_bounds, "contiguous")
    }

    fn array_fixture_with_layout(
        dimensions: &[Option<u64>],
        upper_bounds: bool,
        layout: &str,
    ) -> TypeInfo {
        use gimli::write::{AttributeValue as A, Dwarf, EndianVec, LineProgram, Sections, Unit};
        let mut written = Dwarf::new();
        let id = written.units.add(Unit::new(
            gimli::Encoding {
                format: gimli::Format::Dwarf32,
                version: 5,
                address_size: 8,
            },
            LineProgram::none(),
        ));
        let unit = written.units.get_mut(id);
        let root = unit.root();
        let base = unit.add(root, gimli::DW_TAG_base_type);
        unit.get_mut(base)
            .set(gimli::DW_AT_name, A::String(b"int".to_vec()));
        unit.get_mut(base).set(gimli::DW_AT_byte_size, A::Udata(4));
        unit.get_mut(base)
            .set(gimli::DW_AT_encoding, A::Encoding(gimli::DW_ATE_signed));
        let array = unit.add(root, gimli::DW_TAG_array_type);
        unit.get_mut(array).set(gimli::DW_AT_type, A::UnitRef(base));
        if layout == "column-major" {
            unit.get_mut(array)
                .set(gimli::DW_AT_ordering, A::Ordering(gimli::DW_ORD_col_major));
        }
        if layout == "array-stride" {
            unit.get_mut(array)
                .set(gimli::DW_AT_byte_stride, A::Udata(16));
        }
        for count in dimensions {
            let range = unit.add(array, gimli::DW_TAG_subrange_type);
            if layout == "lower-bound" {
                unit.get_mut(range)
                    .set(gimli::DW_AT_lower_bound, A::Udata(1));
            }
            if layout == "range-stride" {
                unit.get_mut(range)
                    .set(gimli::DW_AT_bit_stride, A::Udata(64));
            }
            if let Some(count) = count {
                unit.get_mut(range).set(
                    if upper_bounds {
                        gimli::DW_AT_upper_bound
                    } else {
                        gimli::DW_AT_count
                    },
                    A::Udata(if upper_bounds { count - 1 } else { *count }),
                );
            }
        }
        let mut sections = Sections::new(EndianVec::new(gimli::LittleEndian));
        written.write(&mut sections).unwrap();
        let dwarf = gimli::Dwarf::load(|id| {
            Ok::<_, gimli::Error>(crate::binary::dwarf_reader_from_arc(std::sync::Arc::from(
                sections.get(id).map_or(&[][..], |section| section.slice()),
            )))
        })
        .unwrap();
        let unit = dwarf.unit(dwarf.units().next().unwrap().unwrap()).unwrap();
        let mut entries = unit.entries();
        while let Some(entry) = entries.next_dfs().unwrap() {
            if entry.tag() == gimli::DW_TAG_array_type {
                return DetailedParser::resolve_type_shallow_at_offset_impl(
                    &dwarf,
                    &unit,
                    entry.offset(),
                )
                .unwrap();
            }
        }
        panic!("missing array DIE")
    }

    #[test]
    fn multidimensional_array_subranges_preserve_counts_and_strides() {
        for upper_bounds in [false, true] {
            let mut ty = array_fixture(&[Some(2), Some(3), Some(4)], upper_bounds);
            for (count, size) in [(2, 96), (3, 48), (4, 16)] {
                let TypeInfo::ArrayType {
                    element_type,
                    element_count,
                    total_size,
                } = ty
                else {
                    panic!("missing array dimension");
                };
                assert_eq!(element_count, Some(count));
                assert_eq!(total_size, Some(size));
                ty = *element_type;
            }
            assert_eq!(ty.size(), 4);
        }
    }

    #[test]
    fn multidimensional_array_non_c_layout_is_rejected() {
        for layout in [
            "column-major",
            "array-stride",
            "lower-bound",
            "range-stride",
        ] {
            assert!(
                matches!(
                    array_fixture_with_layout(&[Some(2), Some(3)], false, layout),
                    TypeInfo::UnknownType { .. }
                ),
                "{layout}"
            );
        }
    }

    #[test]
    fn multidimensional_array_unknown_inner_stride_is_not_guessed() {
        assert!(matches!(
            array_fixture(&[Some(2), None], false),
            TypeInfo::UnknownType { .. }
        ));
        assert!(matches!(
            array_fixture(&[Some(2), Some(u64::MAX)], false),
            TypeInfo::UnknownType { .. }
        ));
        let ty = array_fixture(&[None, Some(3)], false);
        assert_eq!(crate::indexable_element_layout(&ty).unwrap().stride, 12);
    }

    #[test]
    fn local_type_names_reuse_the_supplied_unit_with_a_large_line_table() {
        use gimli::write::{
            AttributeValue as A, Dwarf, EndianVec, LineProgram, LineString, Sections, Unit,
        };
        let encoding = gimli::Encoding {
            format: gimli::Format::Dwarf32,
            version: 4,
            address_size: 8,
        };
        let mut line = LineProgram::new(
            encoding,
            gimli::LineEncoding::default(),
            LineString::String(b"/src".to_vec()),
            None,
            LineString::String(b"main.c".to_vec()),
            None,
        );
        let directory = line.default_directory();
        for index in 0..5_000 {
            line.add_file(
                LineString::String(format!("file_{index}.h").into_bytes()),
                directory,
                None,
            );
        }
        line.begin_sequence(Some(gimli::write::Address::Constant(0x1000)));
        line.generate_row();
        line.end_sequence(1);
        let mut written = Dwarf::new();
        let id = written.units.add(Unit::new(encoding, line));
        let unit = written.units.get_mut(id);
        let root = unit.root();
        let base = unit.add(root, gimli::DW_TAG_base_type);
        unit.get_mut(base)
            .set(gimli::DW_AT_name, A::String(b"int".to_vec()));
        let constant = unit.add(root, gimli::DW_TAG_const_type);
        unit.get_mut(constant)
            .set(gimli::DW_AT_type, A::UnitRef(base));
        let pointer = unit.add(root, gimli::DW_TAG_pointer_type);
        unit.get_mut(pointer)
            .set(gimli::DW_AT_type, A::UnitRef(constant));
        for absolute in [false, true] {
            let variable = unit.add(root, gimli::DW_TAG_variable);
            unit.get_mut(variable)
                .set(gimli::DW_AT_name, A::String(b"value".to_vec()));
            unit.get_mut(variable).set(
                gimli::DW_AT_type,
                if absolute {
                    A::DebugInfoRef(gimli::write::DebugInfoRef::Entry(id, pointer))
                } else {
                    A::UnitRef(pointer)
                },
            );
        }
        let mut sections = Sections::new(EndianVec::new(gimli::LittleEndian));
        written.write(&mut sections).unwrap();
        let mut dwarf = gimli::Dwarf::load(|id| {
            Ok::<_, gimli::Error>(crate::binary::dwarf_reader_from_arc(std::sync::Arc::from(
                sections.get(id).map_or(&[][..], |section| section.slice()),
            )))
        })
        .unwrap();
        let header = dwarf.units().next().unwrap().unwrap();
        let unit = dwarf.unit(header).unwrap();
        assert_eq!(
            unit.line_program
                .as_ref()
                .unwrap()
                .header()
                .file_names()
                .len(),
            5_000
        );
        // The caller already parsed the line table. Make it unavailable for a
        // second parse: local type-name traversal must use the supplied unit.
        dwarf.debug_line = gimli::DebugLine::from(crate::binary::dwarf_reader_from_arc(
            std::sync::Arc::from([]),
        ));
        assert!(dwarf.unit(unit.header.clone()).is_err());
        let mut entries = unit.entries();
        let mut variables = 0;
        while let Some(entry) = entries.next_dfs().unwrap() {
            if entry.tag() == gimli::DW_TAG_variable {
                assert_eq!(
                    DetailedParser::resolve_type_name(entry, &unit, &dwarf).unwrap(),
                    "const int*"
                );
                variables += 1;
            }
        }
        assert_eq!(variables, 2);
    }

    #[test]
    fn parses_unsigned_discriminant_labels_and_ranges() {
        let data = [
            gimli::constants::DW_DSC_label.0,
            5,
            gimli::constants::DW_DSC_range.0,
            8,
            13,
        ];
        let ranges = DetailedParser::parse_discriminant_list(
            gimli::EndianSlice::new(&data, gimli::LittleEndian),
            true,
        )
        .expect("valid unsigned discriminant list");

        assert_eq!(
            ranges,
            vec![
                crate::DiscriminantRange {
                    start: crate::DiscriminantValue::Unsigned(5),
                    end: crate::DiscriminantValue::Unsigned(5),
                },
                crate::DiscriminantRange {
                    start: crate::DiscriminantValue::Unsigned(8),
                    end: crate::DiscriminantValue::Unsigned(13),
                },
            ]
        );
    }

    #[test]
    fn parses_signed_discriminant_labels_and_ranges() {
        let data = [
            gimli::constants::DW_DSC_label.0,
            0x7e,
            gimli::constants::DW_DSC_range.0,
            0x7c,
            3,
        ];
        let ranges = DetailedParser::parse_discriminant_list(
            gimli::EndianSlice::new(&data, gimli::LittleEndian),
            false,
        )
        .expect("valid signed discriminant list");

        assert_eq!(
            ranges,
            vec![
                crate::DiscriminantRange {
                    start: crate::DiscriminantValue::Signed(-2),
                    end: crate::DiscriminantValue::Signed(-2),
                },
                crate::DiscriminantRange {
                    start: crate::DiscriminantValue::Signed(-4),
                    end: crate::DiscriminantValue::Signed(3),
                },
            ]
        );
    }

    #[test]
    fn variable_reports_register_value_location() {
        let variable = ParsedVariable {
            name: "arg".to_string(),
            type_name: "int".to_string(),
            dwarf_type: None,
            declaration: None,
            type_id: None,
            location: VariableLocation::RegisterValue { dwarf_reg: 5 },
            availability: Availability::Available,
            scope_depth: 1,
            is_parameter: true,
            is_artificial: false,
            is_inline_receiver: false,
        };

        assert_eq!(variable.name, "arg");
        assert_eq!(variable.availability, Availability::Available);
        assert_eq!(
            variable.location,
            VariableLocation::RegisterValue { dwarf_reg: 5 }
        );
        assert!(variable.is_parameter);
        assert!(!variable.is_artificial);
    }

    #[test]
    fn variable_reports_optimized_out_location() {
        let variable = ParsedVariable {
            name: "local".to_string(),
            type_name: "int".to_string(),
            dwarf_type: None,
            declaration: None,
            type_id: None,
            location: VariableLocation::OptimizedOut,
            availability: Availability::OptimizedOut,
            scope_depth: 2,
            is_parameter: false,
            is_artificial: false,
            is_inline_receiver: false,
        };

        assert_eq!(variable.availability, Availability::OptimizedOut);
        assert_eq!(variable.location, VariableLocation::OptimizedOut);
    }
}
