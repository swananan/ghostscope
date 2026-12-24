//! Verify indexed C++ names against declaring scopes in this object file.
use super::{
    type_context::{normalize_type_loc, qualified_name_from_dwarf, type_loc},
    LoadedObjfile,
};
use crate::{
    binary::references::unit_object,
    parser::DetailedParser,
    semantics::{
        resolve_name_with_origins, resolve_origin_entry, resolve_type_ref_with_origins, TypeLoc,
    },
    CuId, DieRef, DiscriminantValue, ModuleId, Result, SourceLanguage, TypeId, TypeInfo,
};
use std::collections::HashSet;

pub(crate) struct Constant {
    pub declaration: DieRef,
    pub ty: TypeId,
    pub summary: TypeInfo,
    pub bits: u64,
}

impl LoadedObjfile {
    pub(crate) fn cpp_scope(&self, cu: CuId) -> Result<bool> {
        let offset = gimli::DebugInfoOffset(cu.0 as usize);
        let unit = self.unit_in(cu.1, offset)?;
        Ok(self.compilation_unit_language(offset, &unit) == SourceLanguage::Cpp)
    }

    fn declaring_scope_entry(&self, mut loc: TypeLoc) -> Result<TypeLoc> {
        let dwarf = self.dwarf();
        for _ in 0..64 {
            let unit = loc.unit(dwarf)?;
            let entry = unit.entry(loc.die_off)?;
            let Some(attr) = entry
                .attr_value(gimli::DW_AT_specification)
                .or_else(|| entry.attr_value(gimli::DW_AT_abstract_origin))
            else {
                return Ok(loc);
            };
            let (_, origin, decl) = resolve_origin_entry(dwarf, &unit, attr)?
                .ok_or_else(|| anyhow::anyhow!("unresolved C++ declaration"))?;
            loc = TypeLoc {
                object: unit_object(dwarf, &origin),
                cu_off: origin
                    .header
                    .debug_info_offset()
                    .ok_or_else(|| anyhow::anyhow!("missing declaration unit"))?,
                die_off: decl.offset(),
                importing_cu: None,
            }
            .in_context(loc.semantic_cu());
        }
        anyhow::bail!("C++ declaration chain too deep")
    }

    pub(crate) fn cpp_global(
        &self,
        module: ModuleId,
        cu: Option<CuId>,
        name: &str,
    ) -> Result<Option<TypeLoc>> {
        let leaf = name.rsplit("::").next().unwrap_or(name);
        let mut candidates = self.find_global_variables_by_name_any(name);
        if name != leaf {
            candidates.extend(self.find_global_variables_by_name_any(leaf));
        }
        let mut seen = HashSet::new();
        let mut bindings = Vec::new();
        for candidate in candidates {
            let loc = TypeLoc {
                object: crate::DwarfObjectId::Primary,
                cu_off: candidate.unit_offset,
                die_off: candidate.die_offset,
                importing_cu: None,
            };
            if !seen.insert(loc.type_id(module).die) {
                continue;
            }
            let unit = loc.unit(self.dwarf())?;
            let entry = unit.entry(loc.die_off)?;
            if entry.tag() != gimli::DW_TAG_variable
                || entry.attr(gimli::DW_AT_declaration).is_some()
            {
                continue;
            }
            let decl = self.declaring_scope_entry(loc)?;
            if qualified_name_from_dwarf(self.dwarf(), decl, true)?
                .as_deref()
                .and_then(crate::cpp_qualified_name)
                .as_deref()
                != Some(name)
            {
                continue;
            }
            bindings.push((decl.type_id(module).die, loc));
        }
        if bindings
            .iter()
            .any(|(_, loc)| Some(loc.semantic_cu()) == cu)
        {
            bindings.retain(|(_, loc)| Some(loc.semantic_cu()) == cu);
        }
        let mut declarations = HashSet::new();
        bindings.retain(|(decl, _)| declarations.insert(*decl));
        anyhow::ensure!(bindings.len() <= 1, "Ambiguous C++ global '{name}'");
        Ok(bindings.pop().map(|(_, loc)| loc))
    }

    pub(crate) fn cpp_named_type(&self, name: &str) -> Result<Option<(TypeInfo, TypeLoc)>> {
        use crate::type_syntax::cpp::qualified_name;
        let name = qualified_name(name)
            .ok_or_else(|| anyhow::anyhow!("invalid C++ type path '{name}'"))?;
        let leaf = crate::core::symbol_names::plain_leaf(&name);
        self.ensure_debug_info_for_type_name(leaf)?;
        let candidates = self.type_name_index()?.cpp_candidates(leaf);
        let mut found = None;
        for item in candidates.into_iter().filter(|c| !c.is_declaration) {
            let loc = TypeLoc {
                object: item.object,
                cu_off: item.cu_offset,
                die_off: item.die_offset,
                importing_cu: item.importing_cu,
            };
            let Some(path) = qualified_name_from_dwarf(self.dwarf(), loc, true)? else {
                continue;
            };
            if qualified_name(&path).as_deref() != Some(&name) {
                continue;
            }
            let Some(loc) = normalize_type_loc(self.dwarf(), self, loc)? else {
                continue;
            };
            anyhow::ensure!(
                found.is_none_or(|old| old == loc),
                "ambiguous C++ type '{name}'"
            );
            found = Some(loc)
        }
        Ok(found.and_then(|loc| self.detailed_shallow_type_loc(loc).map(|ty| (ty, loc))))
    }

    /// Class constants and enumerators need no address or ELF symbol.
    pub(crate) fn cpp_constant(
        &self,
        module: ModuleId,
        cu: Option<CuId>,
        name: &str,
    ) -> Result<Option<Constant>> {
        let Some((owner, field)) = name.rsplit_once("::") else {
            return Ok(None);
        };
        let leaf = crate::core::symbol_names::plain_leaf(owner);
        self.ensure_debug_info_for_type_name(leaf)?;
        let mut owners = Vec::new();
        {
            let index = self.type_name_index()?;
            for candidate in index.cpp_candidates(leaf) {
                if !candidate.is_declaration
                    && matches!(
                        candidate.tag,
                        gimli::DW_TAG_enumeration_type
                            | gimli::DW_TAG_class_type
                            | gimli::DW_TAG_structure_type
                    )
                {
                    let loc = TypeLoc {
                        object: candidate.object,
                        cu_off: candidate.cu_offset,
                        die_off: candidate.die_offset,
                        importing_cu: candidate.importing_cu,
                    };
                    if qualified_name_from_dwarf(self.dwarf(), loc, true)?
                        .as_deref()
                        .and_then(crate::cpp_qualified_name)
                        .as_deref()
                        == Some(owner)
                        && !owners.contains(&loc)
                    {
                        owners.push(loc)
                    }
                }
            }
        }
        if owners.iter().any(|loc| Some(loc.semantic_cu()) == cu) {
            owners.retain(|loc| Some(loc.semantic_cu()) == cu)
        }
        anyhow::ensure!(owners.len() <= 1, "Ambiguous C++ type '{owner}'");
        let Some(loc) = owners.pop() else {
            return Ok(None);
        };
        let dwarf = self.dwarf();
        let unit = loc.unit(dwarf)?;
        let mut tree = unit.entries_tree(Some(loc.die_off))?;
        let root = tree.root()?;
        let is_enum = root.entry().tag() == gimli::DW_TAG_enumeration_type;
        if is_enum
            && !matches!(
                root.entry().attr_value(gimli::DW_AT_enum_class),
                Some(gimli::AttributeValue::Flag(true))
            )
        {
            return Ok(None);
        }
        let mut children = root.children();
        while let Some(child) = children.next()? {
            let entry = child.entry();
            if resolve_name_with_origins(dwarf, &unit, entry)?.as_deref() != Some(field) {
                continue;
            }
            let ty = match entry.tag() {
                gimli::DW_TAG_enumerator if is_enum => loc,
                gimli::DW_TAG_variable | gimli::DW_TAG_member
                    if !is_enum && entry.attr(gimli::DW_AT_data_member_location).is_none() =>
                {
                    resolve_type_ref_with_origins(dwarf, entry, &unit)?
                        .ok_or_else(|| anyhow::anyhow!("missing type for '{name}'"))?
                        .in_context(loc.semantic_cu())
                }
                _ => continue,
            };
            let summary = self
                .detailed_shallow_type_loc(ty)
                .ok_or_else(|| anyhow::anyhow!("missing layout for '{name}'"))?;
            let bytes = summary.size();
            anyhow::ensure!(
                matches!(bytes, 1 | 2 | 4 | 8),
                "unsupported constant width for '{name}'"
            );
            let value = entry
                .attr(gimli::DW_AT_const_value)
                .and_then(|attr| {
                    DetailedParser::parse_discriminant_attribute(
                        attr,
                        DetailedParser::discriminant_is_unsigned(&summary),
                        bytes,
                    )
                })
                .ok_or_else(|| anyhow::anyhow!("missing scalar constant for '{name}'"))?;
            let bits = match value {
                DiscriminantValue::Signed(n) => n as u64,
                DiscriminantValue::Unsigned(n) => n,
            };
            return Ok(Some(Constant {
                declaration: TypeLoc {
                    die_off: entry.offset(),
                    ..loc
                }
                .type_id(module)
                .die,
                ty: ty.type_id(module),
                summary,
                bits,
            }));
        }
        Ok(None)
    }

    pub(crate) fn cpp_normalized_type(&self, id: TypeId) -> Result<Option<TypeLoc>> {
        let loc = type_loc(id)?;
        let unit = self.unit_in(loc.object, loc.cu_off)?;
        if self.type_language(loc, &unit) != SourceLanguage::Cpp {
            return Ok(None);
        }
        normalize_type_loc(self.dwarf(), self, loc)
    }
    pub(crate) fn cpp_enum_identity(&self, id: TypeId) -> Result<Option<TypeId>> {
        let Some(loc) = self.cpp_normalized_type(id)? else {
            return Ok(None);
        };
        let unit = loc.unit(self.dwarf())?;
        let entry = unit.entry(loc.die_off)?;
        Ok((entry.tag() == gimli::DW_TAG_enumeration_type
            && matches!(
                entry.attr_value(gimli::DW_AT_enum_class),
                Some(gimli::AttributeValue::Flag(true))
            ))
        .then(|| loc.type_id(id.die.module)))
    }
    pub(crate) fn cpp_referent(&self, id: TypeId) -> Result<Option<(TypeId, TypeInfo)>> {
        let Some(loc) = self.cpp_normalized_type(id)? else {
            return Ok(None);
        };
        let unit = loc.unit(self.dwarf())?;
        let entry = unit.entry(loc.die_off)?;
        if !matches!(
            entry.tag(),
            gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type
        ) {
            return Ok(None);
        }
        anyhow::ensure!(
            entry
                .attr_value(gimli::DW_AT_byte_size)
                .and_then(|a| a.udata_value())
                .unwrap_or(unit.encoding().address_size as u64)
                == 8,
            "unsupported C++ reference width"
        );
        let target = crate::semantics::resolve_type_ref_with_origins(self.dwarf(), &entry, &unit)?
            .ok_or_else(|| anyhow::anyhow!("missing C++ referent"))?
            .in_context(loc.semantic_cu());
        let ty = target.type_id(id.die.module);
        let summary = self
            .detailed_shallow_type_loc(target)
            .ok_or_else(|| anyhow::anyhow!("missing referent type"))?;
        Ok(Some((ty, summary)))
    }
}

impl LoadedObjfile {
    // Use the first non-type parameter DIE. Producers may print integer
    // suffixes differently or omit default arguments from DW_AT_name.
    pub(crate) fn first_template_value(&self, id: TypeId) -> Result<Option<u64>> {
        let Some(loc) = self.cpp_normalized_type(id)? else {
            return Ok(None);
        };
        let unit = loc.unit(self.dwarf())?;
        let mut tree = unit.entries_tree(Some(loc.die_off))?;
        let mut children = tree.root()?.children();
        while let Some(child) = children.next()? {
            if child.entry().tag() == gimli::DW_TAG_template_value_parameter {
                return Ok(child
                    .entry()
                    .attr(gimli::DW_AT_const_value)
                    .and_then(|attr| attr.udata_value()));
            }
        }
        Ok(None)
    }

    pub(crate) fn template_type_pack(
        &self,
        id: TypeId,
        limit: usize,
    ) -> Result<Option<Vec<TypeId>>> {
        let Some(loc) = self.cpp_normalized_type(id)? else {
            return Ok(None);
        };
        let dwarf = self.dwarf();
        let unit = loc.unit(dwarf)?;
        let mut tree = unit.entries_tree(Some(loc.die_off))?;
        let mut children = tree.root()?.children();
        let mut pack = None;
        while let Some(child) = children.next()? {
            if child.entry().tag() != gimli::DW_TAG_GNU_template_parameter_pack {
                continue;
            }
            if pack.is_some() {
                return Ok(None);
            }
            let mut types = Vec::new();
            let mut parameters = child.children();
            while let Some(parameter) = parameters.next()? {
                let entry = parameter.entry();
                if entry.tag() != gimli::DW_TAG_template_type_parameter || types.len() >= limit {
                    return Ok(None);
                }
                let Some(ty) = resolve_type_ref_with_origins(dwarf, entry, &unit)? else {
                    return Ok(None);
                };
                let Some(ty) = normalize_type_loc(dwarf, self, ty)? else {
                    return Ok(None);
                };
                types.push(ty.in_context(loc.semantic_cu()).type_id(id.die.module));
            }
            pack = Some(types);
        }
        Ok(pack)
    }

    // Tuple elements are separate _Head_base<I, T, ...> subobjects, often
    // stored in reverse order. Use I for identity and the DIE for every offset.
    pub(crate) fn cpp_tuple_heads(&self, id: TypeId) -> Result<Vec<(u64, TypeId)>> {
        let dwarf = self.dwarf();
        let Some(root) = self.cpp_normalized_type(id)? else {
            return Ok(vec![]);
        };
        let mut pending = vec![(root, 0u64)];
        let mut fields = std::collections::BTreeMap::new();
        let mut remaining = 128;
        while let Some((loc, base)) = pending.pop() {
            anyhow::ensure!(remaining > 0, "tuple inheritance limit exceeded");
            remaining -= 1;
            let unit = loc.unit(dwarf)?;
            let record = unit.entry(loc.die_off)?;
            let name = resolve_name_with_origins(dwarf, &unit, &record)?.unwrap_or_default();
            let index = if name.starts_with("_Head_base<") {
                self.first_template_value(loc.type_id(id.die.module))?
                    .and_then(|n| usize::try_from(n).ok())
            } else {
                None
            };
            let mut tree = unit.entries_tree(Some(loc.die_off))?;
            let root = tree.root()?;
            let mut children = root.children();
            while let Some(child) = children.next()? {
                let entry = child.entry();
                let inherit = entry.tag() == gimli::DW_TAG_inheritance;
                if !inherit
                    && (index.is_none()
                        || entry.tag() != gimli::DW_TAG_member
                        || resolve_name_with_origins(dwarf, &unit, entry)?.as_deref()
                            != Some("_M_head_impl"))
                {
                    continue;
                }
                anyhow::ensure!(
                    entry.attr(gimli::DW_AT_virtuality).is_none(),
                    "virtual tuple base"
                );
                let offset = DetailedParser::static_data_member_offset(entry, &unit, "tuple field")
                    .and_then(|o| base.checked_add(o))
                    .ok_or_else(|| anyhow::anyhow!("missing tuple offset"))?;
                let ty = resolve_type_ref_with_origins(dwarf, entry, &unit)?
                    .ok_or_else(|| anyhow::anyhow!("missing tuple type"))?;
                let ty = normalize_type_loc(dwarf, self, ty.in_context(loc.semantic_cu()))?
                    .ok_or_else(|| anyhow::anyhow!("incomplete tuple type"))?;
                if inherit {
                    pending.push((ty, offset));
                } else if let Some(i) = index {
                    anyhow::ensure!(
                        fields
                            .insert(i, (offset, ty.type_id(id.die.module)))
                            .is_none(),
                        "duplicate tuple field"
                    );
                }
            }
        }
        anyhow::ensure!(
            fields.keys().copied().eq(0..fields.len()),
            "incomplete tuple fields"
        );
        Ok(fields.into_values().collect())
    }
}

impl LoadedObjfile {
    /// A base link alone cannot prove a node's payload offset. Find a
    /// concrete specialization in this CU with the same first type DIE.
    pub(crate) fn container_node(&self, element: TypeId, stem: &str) -> Result<Option<TypeId>> {
        let leaf = stem.rsplit("::").next().unwrap_or(stem);
        let candidates = self.type_name_index()?.cpp_specializations(leaf);
        let mut node = None;
        for c in candidates {
            let loc = TypeLoc {
                object: c.object,
                cu_off: c.cu_offset,
                die_off: c.die_offset,
                importing_cu: c.importing_cu,
            };
            let id = loc.type_id(element.die.module);
            if id.die.cu != element.die.cu {
                continue;
            }
            let Some((parameter, _)) = self.template_type_parameter(id, 0)? else {
                continue;
            };
            if parameter != element {
                continue;
            }
            let Some(name) = qualified_name_from_dwarf(self.dwarf(), loc, true)? else {
                continue;
            };
            if name.split('<').next() != Some(stem) {
                continue;
            }
            if node.is_some_and(|prior| prior != id) {
                return Ok(None);
            }
            node = Some(id);
        }
        Ok(node)
    }
}
