//! C++ expression binding at an individual probe location.
use super::DwarfAnalyzer;
use crate::{
    semantics::variable_plan::dereference_location, Availability, CuId, PcContext, Provenance,
    ResolvedType, Result, TypeId, TypeIdentity, TypeInfo, VariableAccessPath, VariableLocation,
    VariableReadPlan,
};

fn scope_cu(ctx: &PcContext) -> Option<CuId> {
    ctx.inline_chain
        .last()
        .map(|frame| frame.abstract_origin.unwrap_or(frame.concrete_die).cu)
        .or(ctx.cu)
}

impl DwarfAnalyzer {
    /// Match by DIE even when a producer supplies no name. An outer
    /// receiver must never substitute for a missing or unavailable inner one.
    pub(super) fn select_cpp_receiver(
        pc: u64,
        receiver: crate::DieRef,
        variables: Vec<crate::VisibleVariable>,
    ) -> std::result::Result<crate::VisibleVariable, crate::VariableLookupError> {
        let unavailable = |detail| crate::VariableLookupError::Unavailable {
            name: "this".into(),
            pc,
            detail,
        };
        let variable = variables
            .into_iter()
            .find(|v| v.declaration == Some(receiver))
            .ok_or_else(|| {
                unavailable("C++ object parameter is unavailable in this scope".into())
            })?;
        if !variable.availability.is_available() {
            return Err(unavailable(format!(
                "C++ receiver {:?}",
                variable.availability
            )));
        }
        Ok(variable)
    }

    pub fn is_cpp_scope(&self, ctx: &PcContext) -> Result<bool> {
        let Some(cu) = scope_cu(ctx) else {
            return Ok(false);
        };
        let path = self
            .module_path_for_id(ctx.module)
            .ok_or_else(|| anyhow::anyhow!("missing scope module"))?;
        self.modules[path].cpp_scope(cu)
    }

    /// An explicit root selects only this module. No leaf or external fallback.
    pub fn plan_cpp_qualified_access(
        &self,
        ctx: &PcContext,
        root: &str,
        path: &VariableAccessPath,
    ) -> Result<VariableReadPlan> {
        anyhow::ensure!(self.is_cpp_scope(ctx)?, "'{root}' requires a C++ scope");
        let module_path = self
            .module_path_for_id(ctx.module)
            .ok_or_else(|| anyhow::anyhow!("C++ module is unavailable"))?;
        let module = &self.modules[module_path];
        let name = root.strip_prefix("::").unwrap_or(root);
        let mut plan = if let Some(loc) = module.cpp_global(ctx.module, scope_cu(ctx), name)? {
            self.resolve_variable_read_plan_by_offsets_in_module(
                module_path,
                loc.cu_off,
                loc.die_off,
                Provenance::DirectDie,
            )?
        } else if let Some(c) = module.cpp_constant(ctx.module, scope_cu(ctx), name)? {
            VariableReadPlan {
                name: root.into(),
                type_name: c.summary.type_name(),
                module_path: Some(module_path.into()),
                access_path: VariableAccessPath::default(),
                declaration: Some(c.declaration),
                type_id: Some(c.ty),
                location: VariableLocation::ImplicitValue(
                    c.bits.to_le_bytes()[..c.summary.size() as usize].to_vec(),
                ),
                dwarf_type: Some(c.summary),
                availability: Availability::Available,
                scope_depth: 0,
                is_parameter: false,
                is_artificial: false,
                pc_range: None,
                inline_context: None,
                provenance: Provenance::DirectDie,
            }
        } else {
            anyhow::bail!(
                "Unknown qualified C++ name '{root}' in {}",
                module_path.display()
            )
        };
        plan.name = root.into();
        self.plan_access_path_with_type_completion(module_path, plan, path)
    }

    /// Return the canonical DIE, stripping cv and typedef wrappers only.
    pub fn cpp_enum_identity(&self, id: TypeId) -> Result<Option<TypeId>> {
        let path = self
            .module_path_for_id(id.die.module)
            .ok_or_else(|| anyhow::anyhow!("missing enum module"))?;
        let module = &self.modules[path];
        module.cpp_enum_identity(id)
    }

    /// A reference has pointer-sized storage. Only the original DWARF tag
    /// authorizes the implicit load. The referent can itself be a pointer.
    pub fn cpp_referent(&self, id: TypeId) -> Result<Option<ResolvedType>> {
        if id.array_dimension != 0 {
            return Ok(None);
        }
        let path = self
            .module_path_for_id(id.die.module)
            .ok_or_else(|| anyhow::anyhow!("missing reference module"))?;
        let module = &self.modules[path];
        let Some((ty, summary)) = module.cpp_referent(id)? else {
            return Ok(None);
        };
        Ok(Some(ResolvedType::new(
            summary,
            TypeIdentity::Dwarf(ty),
            self.type_origin(ty)?,
        )))
    }

    pub(super) fn bind_cpp_reference(&self, plan: &mut VariableReadPlan) -> Result<()> {
        let Some(id) = plan.type_id else {
            return Ok(());
        };
        if !matches!(
            plan.dwarf_type.as_ref().map(crate::strip_type_aliases),
            Some(TypeInfo::PointerType { .. })
        ) {
            return Ok(());
        }
        if let Some(object) = self.cpp_referent(id)? {
            anyhow::ensure!(
                !matches!(&plan.location,VariableLocation::ImplicitValue(bytes) if bytes.len()!=8),
                "incomplete C++ reference address"
            );
            plan.location = dereference_location(&plan.location)?;
            plan.type_id = object.identity.layout_dwarf_id();
            plan.type_name = object.summary.type_name();
            plan.dwarf_type = Some(object.summary);
        }
        Ok(())
    }
}

impl DwarfAnalyzer {
    /// Select only ABI-verified read-only operations for this exact object.
    pub fn cpp_object(
        &self,
        ty: &ResolvedType,
        path: Option<&std::path::Path>,
    ) -> Result<Option<crate::CppObject>> {
        use crate::language::{self, ValueLayout, ValueLayoutResolution};
        if !ty
            .origin
            .as_ref()
            .is_some_and(|o| o.language == crate::SourceLanguage::Cpp)
            || !language::requires_dwarf_qualified_name(ty)
        {
            return Ok(None);
        }
        let Some(id) = ty.identity.layout_dwarf_id() else {
            return Ok(None);
        };
        let name = self.qualified_type_name(id)?;
        let ValueLayoutResolution::Applied {
            layout: ValueLayout::Cpp(layout),
            ..
        } = language::resolve_value_layout(ty, name.as_deref())
        else {
            return Ok(None);
        };
        Ok(language::cpp::object::describe(self, ty, path, layout))
    }
}
