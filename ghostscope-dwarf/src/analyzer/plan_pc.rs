use super::DwarfAnalyzer;
use crate::{
    core::{demangle::RustSymbolHashDisplay, ModuleAddress, Provenance, Result},
    semantics::{
        AddressSpaceInfo, FunctionParameter, PcContext, PcLineInfo, PcRange, VariableAccessPath,
        VariableAccessSegment, VariableLookupError, VariableReadPlan, VisibleVariable,
        VisibleVariablesResult,
    },
};
use std::path::Path;

impl DwarfAnalyzer {
    /// Resolve a module-address pair into the first PC-centered semantic context.
    ///
    /// Today `ModuleAddress.address` is the module/DWARF PC used by the existing
    /// query APIs, so `pc` and `normalized_pc` intentionally match. Runtime
    /// rebasing details are preserved in `address_space` for future lowering.
    pub fn resolve_pc(&self, module_address: &ModuleAddress) -> Result<PcContext> {
        self.ensure_module_available(&module_address.module_path)?;
        if let Some(context) = self
            .pc_context_cache
            .read()
            .expect("PC context cache lock poisoned")
            .get(&module_address.module_path, module_address.address)
        {
            return Ok(context);
        }

        let context = self.resolve_pc_uncached(module_address)?;
        self.pc_context_cache
            .write()
            .expect("PC context cache lock poisoned")
            .insert(
                module_address.module_path.clone(),
                module_address.address,
                context.clone(),
            );
        Ok(context)
    }

    /// Resolve a PC while selecting whether user-facing Rust names retain
    /// compiler disambiguators. Semantic identity and address resolution are
    /// unchanged; only physical and inline function names are reformatted.
    pub fn resolve_pc_for_display(
        &self,
        module_address: &ModuleAddress,
        show_rust_hashes: bool,
    ) -> Result<PcContext> {
        let mut context = self.resolve_pc(module_address)?;
        let rust_hashes = if show_rust_hashes {
            RustSymbolHashDisplay::Shown
        } else {
            RustSymbolHashDisplay::Hidden
        };
        context.function_name =
            self.find_function_name_by_module_address_for_display(module_address, rust_hashes);
        if let Some(module_data) = self
            .loaded_module_path_for(&module_address.module_path)
            .and_then(|module_path| self.modules.get(module_path))
        {
            for inline_frame in &mut context.inline_chain {
                inline_frame.function_name =
                    module_data.find_inline_function_name_for_display(inline_frame, rust_hashes);
            }
        }
        Ok(context)
    }

    fn resolve_pc_uncached(&self, module_address: &ModuleAddress) -> Result<PcContext> {
        let module_path = self
            .loaded_module_path_for(&module_address.module_path)
            .ok_or_else(|| {
                anyhow::anyhow!("Module {} not loaded", module_address.module_display())
            })?;
        let module_data = self.modules.get(module_path).ok_or_else(|| {
            anyhow::anyhow!("Module {} not loaded", module_address.module_display())
        })?;
        let module = self.module_id_for_path(module_path).ok_or_else(|| {
            anyhow::anyhow!(
                "Module {} has no semantic module id",
                module_address.module_display()
            )
        })?;

        let (cu, function, lexical_scopes, inline_chain) = module_data
            .resolve_pc_scopes(module, module_address.address)
            .unwrap_or_else(|error| {
                tracing::debug!(
                    "Failed to resolve semantic PC scopes for {}:0x{:x}: {}",
                    module_address.module_display(),
                    module_address.address,
                    error
                );
                (None, None, Vec::new(), Vec::new())
            });
        let source_location = module_data.lookup_source_location(module_address.address);
        let line = source_location.map(|location| PcLineInfo {
            file_path: location.file_path,
            line_number: location.line_number,
            column: location.column,
            address: location.address,
        });
        let function_name = module_data.find_function_name_by_address(module_address.address);
        let is_inline = module_data.is_inline_at(module_address.address);
        let mapping = module_data.module_mapping();

        Ok(PcContext {
            module,
            pc: module_address.address,
            normalized_pc: module_address.address,
            cu,
            function,
            function_name,
            lexical_scopes,
            inline_chain,
            is_inline,
            line,
            address_space: AddressSpaceInfo {
                module_path: Some(mapping.path.clone()),
                runtime_base: mapping.loaded_address,
                link_base: None,
            },
        })
    }

    /// Return variables visible at a previously resolved PC context.
    pub fn visible_variables(&self, ctx: &PcContext) -> Result<Vec<VisibleVariable>> {
        Ok(self.visible_variables_with_diagnostics(ctx)?.variables)
    }

    /// Return only function formal parameters for display.
    ///
    /// This does not evaluate locations, compute frame-base/CFA, or resolve
    /// visible lexical variables. It is intended for inexpensive function
    /// signature rendering in hot paths such as backtrace output.
    pub fn function_parameters(&self, ctx: &PcContext) -> Result<Vec<FunctionParameter>> {
        let Some(function) = ctx.function else {
            return Ok(Vec::new());
        };
        let module_address = self.module_address_for_context(ctx)?;

        self.modules
            .get(&module_address.module_path)
            .ok_or_else(|| {
                anyhow::anyhow!("Module {} not loaded", module_address.module_display())
            })?
            .function_parameters(function)
    }

    /// Return variables visible at a PC context plus non-fatal DWARF diagnostics.
    pub fn visible_variables_with_diagnostics(
        &self,
        ctx: &PcContext,
    ) -> Result<VisibleVariablesResult> {
        let module_address = self.module_address_for_context(ctx)?;

        let (variables, diagnostics) = self
            .modules
            .get(&module_address.module_path)
            .ok_or_else(|| {
                anyhow::anyhow!("Module {} not loaded", module_address.module_display())
            })?
            .get_visible_variables_at_address_best_effort_with_diagnostics(
                ctx.module,
                module_address.address,
            )?;
        let mut variables: Vec<VisibleVariable> = variables
            .into_iter()
            .map(|variable| variable.visible_variable())
            .collect();

        variables.sort_by(|a, b| {
            a.scope_depth
                .cmp(&b.scope_depth)
                .then_with(|| b.is_parameter.cmp(&a.is_parameter))
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(VisibleVariablesResult {
            variables,
            diagnostics,
        })
    }

    pub(super) fn module_address_for_context(&self, ctx: &PcContext) -> Result<ModuleAddress> {
        let module_path = match ctx.address_space.module_path.as_deref() {
            Some(path) => path,
            None => self.module_path_for_id(ctx.module).ok_or_else(|| {
                anyhow::anyhow!("Semantic module id {:?} is not loaded", ctx.module)
            })?,
        };
        Ok(ModuleAddress::new(
            module_path.to_path_buf(),
            ctx.normalized_pc,
        ))
    }

    pub(super) fn read_plan_from_variable(
        variable: crate::parser::ParsedVariable,
        provenance: Provenance,
    ) -> VariableReadPlan {
        VariableReadPlan::from_visible_variable(variable.visible_variable(), provenance)
    }

    fn attach_pc_context(ctx: &PcContext, mut plan: VariableReadPlan) -> VariableReadPlan {
        plan.pc_range = Some(PcRange {
            start: ctx.normalized_pc,
            end: ctx.normalized_pc,
        });
        plan.inline_context = ctx.inline_chain.last().and_then(|frame| frame.context);
        plan.module_path = ctx.address_space.module_path.clone();
        plan
    }

    pub(super) fn plan_access_path_with_type_completion(
        &self,
        module_path: &Path,
        mut plan: VariableReadPlan,
        path: &VariableAccessPath,
    ) -> Result<VariableReadPlan> {
        self.bind_cpp_reference(&mut plan)?;
        for segment in &path.segments {
            let pointer_type_name = plan.type_name.clone();
            self.complete_unknown_pointer_target_type(module_path, &mut plan, &pointer_type_name);
            if matches!(
                segment,
                VariableAccessSegment::Field(_) | VariableAccessSegment::ExplicitMember { .. }
            ) {
                let mut object = self
                    .resolved_type_for_plan(&plan)?
                    .ok_or_else(|| anyhow::anyhow!("missing type for '{}'", plan.name))?;
                let pointer = matches!(
                    crate::strip_type_aliases(&object.summary),
                    crate::TypeInfo::PointerType { .. }
                );
                let member = segment.on_record(pointer)?;
                if pointer {
                    object = self
                        .project_resolved_type(
                            &object,
                            &VariableAccessSegment::Dereference,
                            Some(module_path),
                        )?
                        .resolved_type;
                }
                let projection = self.project_resolved_type(&object, &member, Some(module_path))?;
                plan = plan.plan_projected_member(segment, projection)?;
                self.bind_cpp_reference(&mut plan)?;
                continue;
            }
            let layout_segment = self.layout_access_segment(plan.type_id, segment)?;
            let projected_type_id = match plan.type_id {
                Some(type_id) => self.projected_type_id(type_id, &layout_segment)?,
                None => None,
            };
            plan = plan.plan_resolved_access_segment(segment, &layout_segment)?;
            plan.type_id = projected_type_id;
            if matches!(segment, VariableAccessSegment::Dereference) {
                self.complete_unknown_pointer_target_type(
                    module_path,
                    &mut plan,
                    &pointer_type_name,
                );
            }
        }

        Ok(plan)
    }

    /// Plan a visible variable by source name at a previously resolved PC context.
    ///
    /// Exact names are preferred over producer-synthesized names like `name@...`.
    /// `Ok(None)` means no local binding was found and allows a global lookup.
    /// Unavailable or ambiguous bindings and failed queries must not fall back.
    pub fn plan_variable_by_name(
        &self,
        ctx: &PcContext,
        name: &str,
    ) -> std::result::Result<Option<VariableReadPlan>, VariableLookupError> {
        let VisibleVariablesResult {
            variables: visible_variables,
            diagnostics,
        } = self.visible_variables_with_diagnostics(ctx)?;

        if name == "this" && self.is_cpp_scope(ctx)? {
            let module = self.module_address_for_context(ctx)?;
            let scope = ctx
                .inline_chain
                .last()
                .map(|f| f.concrete_die)
                .or(ctx.function.map(|f| f.declaration))
                .ok_or_else(|| anyhow::anyhow!("no enclosing C++ function for 'this'"))?;
            let receiver = self.modules[&module.module_path]
                .cpp_receiver(scope)?
                .ok_or_else(|| {
                    anyhow::anyhow!("no C++ object parameter for 'this' in this scope")
                })?;
            let variable =
                Self::select_cpp_receiver(ctx.normalized_pc, receiver, visible_variables)?;
            let mut plan = VariableReadPlan::from_visible_variable(variable, Provenance::DirectDie);
            plan.name = name.into();
            return Ok(Some(Self::attach_pc_context(ctx, plan)));
        }
        Self::select_visible_variable_by_name(
            ctx.normalized_pc,
            name,
            visible_variables,
            &diagnostics,
        )
        .map(|variable| {
            variable.map(|variable| {
                Self::attach_pc_context(
                    ctx,
                    VariableReadPlan::from_visible_variable(variable, Provenance::DirectDie),
                )
            })
        })
    }

    pub(super) fn select_visible_variable_by_name(
        pc: u64,
        name: &str,
        visible_variables: Vec<VisibleVariable>,
        diagnostics: &[crate::semantics::VariableQueryDiagnostic],
    ) -> std::result::Result<Option<VisibleVariable>, VariableLookupError> {
        let synthesized_prefix = format!("{name}@");
        let matching_diagnostics = diagnostics
            .iter()
            .filter(|diagnostic| {
                diagnostic.name.as_deref().is_some_and(|diagnostic_name| {
                    diagnostic_name == name || diagnostic_name.starts_with(&synthesized_prefix)
                })
            })
            .collect::<Vec<_>>();

        let exact_matches = visible_variables
            .iter()
            .filter(|variable| variable.name == name)
            .cloned()
            .collect::<Vec<_>>();

        let mut candidates = if exact_matches.is_empty() {
            visible_variables
                .into_iter()
                .filter(|variable| variable.name.starts_with(&synthesized_prefix))
                .collect::<Vec<_>>()
        } else {
            exact_matches
        };

        if candidates.is_empty() {
            if let Some(diagnostic) = matching_diagnostics
                .iter()
                .max_by_key(|diagnostic| diagnostic.scope_depth)
            {
                return Err(VariableLookupError::Unavailable {
                    name: name.to_string(),
                    pc,
                    detail: diagnostic.detail.clone(),
                });
            }
            return Ok(None);
        }

        // An inlined method's receiver can be optimized out while an enclosing
        // method still has a readable receiver. Keep that usable `this` rather
        // than letting an unavailable inline binding or diagnostic hide it.
        // Ordinary locals must continue to obey lexical shadowing.
        let readable_this = name == "this"
            && candidates
                .iter()
                .any(|variable| variable.availability.is_available());
        if readable_this {
            candidates.retain(|variable| {
                !variable.is_inline_receiver || variable.availability.is_available()
            });
        }
        let max_scope_depth = candidates
            .iter()
            .map(|variable| variable.scope_depth)
            .max()
            .unwrap_or(0);
        if let Some(diagnostic) = matching_diagnostics
            .iter()
            .filter(|diagnostic| {
                diagnostic.scope_depth > max_scope_depth
                    && !(readable_this && diagnostic.is_inline_receiver)
            })
            .max_by_key(|diagnostic| diagnostic.scope_depth)
        {
            return Err(VariableLookupError::Unavailable {
                name: name.to_string(),
                pc,
                detail: diagnostic.detail.clone(),
            });
        }
        candidates.retain(|variable| variable.scope_depth == max_scope_depth);

        if candidates.iter().any(|variable| !variable.is_artificial) {
            candidates.retain(|variable| !variable.is_artificial);
        }

        candidates.dedup();
        if candidates.len() > 1 {
            return Err(VariableLookupError::Ambiguous {
                name: name.to_string(),
                pc,
                candidates: candidates
                    .into_iter()
                    .map(|variable| variable.name)
                    .collect(),
            });
        }

        Ok(candidates.into_iter().next())
    }

    /// Plan a visible variable by stable variable id at a previously resolved PC context.
    ///
    /// This is the identity-based path for callers that first enumerate
    /// `visible_variables(ctx)` and then request a read plan without relying on
    /// a potentially ambiguous source name.
    pub fn plan_variable(
        &self,
        ctx: &PcContext,
        variable_id: crate::VariableId,
    ) -> Result<Option<VariableReadPlan>> {
        if variable_id.declaration.module != ctx.module {
            return Err(anyhow::anyhow!(
                "VariableId module {:?} does not match PcContext module {:?}",
                variable_id.declaration.module,
                ctx.module
            ));
        }

        let matches = self
            .visible_variables(ctx)?
            .into_iter()
            .filter(|variable| variable.declaration == Some(variable_id.declaration))
            .collect::<Vec<_>>();

        match matches.as_slice() {
            [] => Ok(None),
            [variable] => Ok(Some(Self::attach_pc_context(
                ctx,
                VariableReadPlan::from_visible_variable(variable.clone(), Provenance::DirectDie),
            ))),
            _ => Err(anyhow::anyhow!(
                "Ambiguous VariableId {:?} at PC 0x{:x}: {} visible matches",
                variable_id,
                ctx.normalized_pc,
                matches.len()
            )),
        }
    }

    /// Plan a source-level access path from a visible variable id at a PC context.
    pub fn plan_variable_access(
        &self,
        ctx: &PcContext,
        variable_id: crate::VariableId,
        path: &VariableAccessPath,
    ) -> Result<Option<VariableReadPlan>> {
        let Some(plan) = self.plan_variable(ctx, variable_id)? else {
            return Ok(None);
        };
        let module_path = self
            .module_path_for_id(ctx.module)
            .ok_or_else(|| anyhow::anyhow!("Semantic module id {:?} is not loaded", ctx.module))?
            .to_path_buf();

        self.plan_access_path_with_type_completion(&module_path, plan, path)
            .map(Some)
    }

    /// Plan a source-level access path from a visible variable at a PC context.
    pub fn plan_variable_access_by_name(
        &self,
        ctx: &PcContext,
        name: &str,
        path: &VariableAccessPath,
    ) -> Result<Option<VariableReadPlan>> {
        if name == "nullptr" && self.is_cpp_scope(ctx)? {
            anyhow::bail!("nullptr requires a pointer equality or inequality comparison")
        }
        let Some(plan) = self.plan_variable_by_name(ctx, name)? else {
            return Ok(None);
        };
        let module_path = self
            .module_path_for_id(ctx.module)
            .ok_or_else(|| anyhow::anyhow!("Semantic module id {:?} is not loaded", ctx.module))?
            .to_path_buf();

        self.plan_access_path_with_type_completion(&module_path, plan, path)
            .map(Some)
    }

    /// Return variables visible at a module address as semantic views.
    ///
    /// # Arguments
    /// * `module_address` - Module address containing both module path and address offset
    pub(super) fn visible_variables_at_address(
        &self,
        module_address: &ModuleAddress,
    ) -> Result<Vec<VisibleVariable>> {
        tracing::info!(
            "Looking up variables at address 0x{:x} in module {}",
            module_address.address,
            module_address.module_display()
        );
        let ctx = self.resolve_pc(module_address)?;
        self.visible_variables(&ctx)
    }
}
