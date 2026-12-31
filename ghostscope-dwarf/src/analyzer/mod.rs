//! Main DWARF analyzer - unified entry point for all DWARF operations

use crate::{
    analysis_cache::AnalysisCache,
    core::{
        demangle::{demangle_by_lang_for_display, RustSymbolHashDisplay},
        mapping::ModuleMapping,
        CallerFrameRecovery, DebugInfoSource, ModuleAddress, Result, SectionType, SourceLocation,
    },
    loader::{DwarfLoadOptions, ExplicitDebugFile},
    objfile::LoadedObjfile,
    semantics::{CompactUnwindRow, CompactUnwindTable, PcContext},
    RuntimeTextSymbol,
};
use ghostscope_debuginfod::DebuginfodClient;
use ghostscope_process::module_probe::FileOffset;
use object::{Object, ObjectSection};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

const RUNTIME_TEXT_SYMBOLS_MAX_TOTAL: usize = 131_072;
const RUNTIME_TEXT_SYMBOL_BYTES_MAX_TOTAL: usize = 16 * 1024 * 1024;

fn runtime_text_symbol_storage_bytes(symbols: &[RuntimeTextSymbol]) -> usize {
    symbols.iter().fold(0usize, |total, symbol| {
        total.saturating_add(std::mem::size_of::<RuntimeTextSymbol>() + symbol.name.len())
    })
}

mod cache;
mod cpp;
#[cfg(test)]
mod module_loading_tests;
mod module_resolution;
mod plan_global;
mod plan_pc;
mod prepared_display;
pub use prepared_display::{
    PreparedDisplayRange, PreparedFrameInfo, PreparedInlineFrame, PreparedSourceLocation,
};
mod source_resolution;
#[cfg(test)]
mod tests;
mod type_context;
mod type_lookup;
mod types;

use cache::PcContextCache;
pub use module_resolution::ModuleDefaultPolicy;
pub use source_resolution::{SourceLineAddressSearch, SourceLineQuerySearch};
pub use type_lookup::TypeLookupAmbiguity;
pub use types::*;

/// DWARF analyzer - unified entry point for all DWARF analysis
#[derive(Debug)]
pub struct DwarfAnalyzer {
    /// Process ID
    pid: u32,
    /// Module path -> module data mapping
    modules: HashMap<PathBuf, LoadedObjfile>,
    /// Append-only module registration order. Runtime refreshes must not change
    /// the meaning of IDs retained in PC contexts, DIE references, or type plans.
    module_paths_by_id: Vec<PathBuf>,
    /// Failed modules remain known to module resolution until a retry succeeds.
    failed_modules: HashMap<PathBuf, ModuleLoadFailure>,
    /// The explicit target, or the loaded module identified by /proc/PID/exe.
    /// Keep this identity stable as shared libraries are discovered later.
    main_module: Option<PathBuf>,
    /// Bounded ELF symbol indexes for runtime modules loaded without full DWARF.
    /// Cookies preserve reusable module identity across paths and PID roots.
    runtime_text_symbols: HashMap<u64, Vec<RuntimeTextSymbol>>,
    /// Cached PC semantic contexts for repeated symbol/source lookups.
    pc_context_cache: RwLock<PcContextCache>,
    /// Persistent target-independent analysis cache used for newly loaded modules.
    analysis_cache: Option<AnalysisCache>,
}

impl DwarfAnalyzer {
    pub fn dwarf_index_status_for_module<P: AsRef<Path>>(
        &self,
        module_path: P,
    ) -> Option<&DwarfIndexStatus> {
        let module_path = module_path.as_ref();
        self.modules
            .iter()
            .find(|(path, _)| Self::module_paths_equivalent(path, module_path))
            .map(|(_, module)| module.dwarf_index_status())
    }

    fn build_address_query_result(
        &self,
        module_address: &ModuleAddress,
    ) -> Result<AddressQueryResult> {
        self.build_address_query_result_with_source_hint(module_address, None)
    }

    fn build_address_query_result_with_source_hint(
        &self,
        module_address: &ModuleAddress,
        source_hint: Option<(&str, u32)>,
    ) -> Result<AddressQueryResult> {
        let mut variables = Vec::new();
        let mut parameters = Vec::new();

        for variable in self.visible_variables_at_address(module_address)? {
            if variable.is_parameter {
                parameters.push(variable);
            } else {
                variables.push(variable);
            }
        }

        let source_location = if let Some((file_path, line_number)) = source_hint {
            self.modules
                .get(&module_address.module_path)
                .and_then(|module_data| {
                    module_data.lookup_source_location_for_source_line(
                        module_address.address,
                        file_path,
                        line_number,
                    )
                })
        } else {
            self.lookup_source_location(module_address)
        };
        let function_name = self.find_function_name_by_module_address(module_address);
        let is_inline = self.is_inline_at(module_address);

        Ok(AddressQueryResult {
            module_path: module_address.module_path.clone(),
            address: module_address.address,
            source_file: source_location.as_ref().map(|sl| sl.file_path.clone()),
            source_line: source_location.as_ref().map(|sl| sl.line_number),
            source_column: source_location.as_ref().and_then(|sl| sl.column),
            function_name,
            is_inline,
            variables,
            parameters,
        })
    }

    fn query_module_addresses(
        &self,
        module_addresses: Vec<ModuleAddress>,
    ) -> Result<Vec<AddressQueryResult>> {
        module_addresses
            .iter()
            .map(|module_address| self.build_address_query_result(module_address))
            .collect()
    }

    fn query_module_addresses_for_source_line(
        &self,
        module_addresses: Vec<ModuleAddress>,
        file_path: &str,
        line_number: u32,
    ) -> Result<Vec<AddressQueryResult>> {
        module_addresses
            .iter()
            .map(|module_address| {
                self.build_address_query_result_with_source_hint(
                    module_address,
                    Some((file_path, line_number)),
                )
            })
            .collect()
    }

    fn query_module_addresses_best_effort(
        &self,
        module_addresses: Vec<ModuleAddress>,
        query_label: &str,
    ) -> Result<Vec<AddressQueryResult>> {
        let mut results = Vec::new();
        let mut first_error: Option<(ModuleAddress, String)> = None;

        for module_address in &module_addresses {
            match self.build_address_query_result(module_address) {
                Ok(result) => results.push(result),
                Err(error) => {
                    let error_string = error.to_string();
                    tracing::warn!(
                        "Skipping failed address query for {} at {}:0x{:x}: {}",
                        query_label,
                        module_address.module_display(),
                        module_address.address,
                        error_string
                    );

                    if first_error.is_none() {
                        first_error = Some((module_address.clone(), error_string));
                    }
                }
            }
        }

        if results.is_empty() {
            if let Some((module_address, error)) = first_error {
                return Err(anyhow::anyhow!(
                    "Failed to analyze any address for {} (first failure at {}:0x{:x}: {})",
                    query_label,
                    module_address.module_display(),
                    module_address.address,
                    error
                ));
            }
        }

        Ok(results)
    }

    fn query_module_addresses_for_source_line_best_effort(
        &self,
        module_addresses: Vec<ModuleAddress>,
        file_path: &str,
        line_number: u32,
        query_label: &str,
    ) -> Result<Vec<AddressQueryResult>> {
        let mut results = Vec::new();
        let mut first_error: Option<(ModuleAddress, String)> = None;

        for module_address in &module_addresses {
            match self.build_address_query_result_with_source_hint(
                module_address,
                Some((file_path, line_number)),
            ) {
                Ok(result) => results.push(result),
                Err(error) => {
                    let error_string = error.to_string();
                    tracing::warn!(
                        "Skipping failed address query for {} at {}:0x{:x}: {}",
                        query_label,
                        module_address.module_display(),
                        module_address.address,
                        error_string
                    );

                    if first_error.is_none() {
                        first_error = Some((module_address.clone(), error_string));
                    }
                }
            }
        }

        if results.is_empty() {
            if let Some((module_address, error)) = first_error {
                return Err(anyhow::anyhow!(
                    "Failed to analyze any address for {} (first failure at {}:0x{:x}: {})",
                    query_label,
                    module_address.module_display(),
                    module_address.address,
                    error
                ));
            }
        }

        Ok(results)
    }

    fn find_function_name_by_module_address(
        &self,
        module_address: &ModuleAddress,
    ) -> Option<String> {
        self.find_function_name_by_module_address_for_display(
            module_address,
            RustSymbolHashDisplay::Shown,
        )
    }

    fn find_function_name_by_module_address_for_display(
        &self,
        module_address: &ModuleAddress,
        rust_hashes: RustSymbolHashDisplay,
    ) -> Option<String> {
        self.loaded_module_path_for(&module_address.module_path)
            .and_then(|module_path| self.modules.get(module_path))
            .and_then(|module_data| {
                module_data
                    .find_function_name_by_address_for_display(module_address.address, rust_hashes)
            })
    }

    fn sorted_module_paths(&self) -> Vec<&PathBuf> {
        let mut paths: Vec<&PathBuf> = self.modules.keys().collect();
        paths.sort();
        paths
    }

    pub(crate) fn loaded_module_path_for<P: AsRef<Path>>(
        &self,
        module_path: P,
    ) -> Option<&PathBuf> {
        let module_path = module_path.as_ref();
        if let Some((path, _)) = self.modules.get_key_value(module_path) {
            return Some(path);
        }

        self.sorted_module_paths()
            .into_iter()
            .find(|path| Self::module_paths_equivalent(path.as_path(), module_path))
    }

    /// Register a loaded object without renumbering previously loaded modules.
    fn insert_module(&mut self, module: LoadedObjfile) {
        let path = module.module_path().clone();
        if self.modules.insert(path.clone(), module).is_none() {
            self.module_paths_by_id.push(path);
        }
    }

    /// Return a module id that remains stable for this analyzer's lifetime.
    pub fn module_id_for_path<P: AsRef<Path>>(&self, module_path: P) -> Option<crate::ModuleId> {
        let module_path = self.loaded_module_path_for(module_path)?;
        self.module_paths_by_id
            .iter()
            .position(|path| path == module_path)
            .map(|index| crate::ModuleId(index as u32))
    }

    /// Resolve a semantic module id back to its loaded module path.
    pub fn module_path_for_id(&self, module: crate::ModuleId) -> Option<&Path> {
        self.module_paths_by_id
            .get(module.0 as usize)
            .map(|path| path.as_path())
    }

    /// Create DWARF analyzer from PID (now uses parallel loading)
    pub async fn from_pid(pid: u32) -> Result<Self> {
        Self::from_pid_parallel(pid).await
    }

    /// Classify whether an address is inside an inlined subroutine instance
    /// Returns Some(true) if inline, Some(false) if a normal (non-inline) context,
    /// or None if the module/address cannot be resolved.
    pub fn is_inline_at(&self, module_address: &ModuleAddress) -> Option<bool> {
        if let Some(module_data) = self
            .loaded_module_path_for(&module_address.module_path)
            .and_then(|module_path| self.modules.get(module_path))
        {
            module_data.is_inline_at(module_address.address)
        } else {
            None
        }
    }

    /// Create DWARF analyzer from PID using parallel loading
    pub async fn from_pid_parallel(pid: u32) -> Result<Self> {
        Self::from_pid_parallel_with_config(pid, &[], false, |_event| {}).await
    }

    /// Create DWARF analyzer from PID using parallel loading with progress callback
    pub async fn from_pid_parallel_with_progress<F>(pid: u32, progress_callback: F) -> Result<Self>
    where
        F: Fn(ModuleLoadingEvent) + Send + Sync + 'static,
    {
        Self::from_pid_parallel_with_config(pid, &[], false, progress_callback).await
    }

    /// Create DWARF analyzer from PID using parallel loading with debug search paths and progress callback
    pub async fn from_pid_parallel_with_config<F>(
        pid: u32,
        debug_search_paths: &[String],
        allow_loose_debug_match: bool,
        progress_callback: F,
    ) -> Result<Self>
    where
        F: Fn(ModuleLoadingEvent) + Send + Sync + 'static,
    {
        Self::from_pid_parallel_with_config_and_debuginfod(
            pid,
            debug_search_paths,
            allow_loose_debug_match,
            None,
            progress_callback,
        )
        .await
    }

    /// Create DWARF analyzer from PID with debug search paths, debuginfod, and progress callback.
    pub async fn from_pid_parallel_with_config_and_debuginfod<F>(
        pid: u32,
        debug_search_paths: &[String],
        allow_loose_debug_match: bool,
        debuginfod_client: Option<Arc<DebuginfodClient>>,
        progress_callback: F,
    ) -> Result<Self>
    where
        F: Fn(ModuleLoadingEvent) + Send + Sync + 'static,
    {
        tracing::info!("Creating DWARF analyzer for PID {} (parallel)", pid);

        let module_runtime_info = Self::discover_pid_runtime_modules(pid)?;

        Self::from_pid_runtime_modules_with_config_and_debuginfod(
            pid,
            module_runtime_info,
            debug_search_paths,
            allow_loose_debug_match,
            debuginfod_client,
            progress_callback,
        )
        .await
    }

    /// Discover runtime module mappings for a PID.
    pub fn discover_pid_runtime_modules(pid: u32) -> Result<Vec<LoadedModuleRuntimeInfo>> {
        let mut coord = ghostscope_process::ProcessManager::new();
        coord.ensure_prefill_pid(pid)?;
        Ok(coord
            .cached_offsets_with_paths_for_pid(pid)
            .map(Self::runtime_modules_from_pid_offsets)
            .unwrap_or_default())
    }

    /// Convert cached process offsets into one runtime mapping per module path.
    pub fn runtime_modules_from_pid_offsets(
        entries: &[ghostscope_process::PidOffsetsEntry],
    ) -> Vec<LoadedModuleRuntimeInfo> {
        let mut seen = std::collections::HashSet::new();
        entries
            .iter()
            .filter(|entry| seen.insert(entry.module_path.clone()))
            .map(|entry| LoadedModuleRuntimeInfo {
                module_path: PathBuf::from(&entry.module_path),
                loaded_address: Some(entry.base),
                load_bias: Some(entry.offsets.text),
                size: entry.size,
            })
            .collect()
    }

    fn runtime_modules_to_module_mappings(
        runtime_modules: Vec<LoadedModuleRuntimeInfo>,
    ) -> Vec<ModuleMapping> {
        runtime_modules
            .into_iter()
            .map(|module| {
                let mut mapping = ModuleMapping::from_path(module.module_path);
                mapping.loaded_address = module.loaded_address;
                mapping.load_bias = module.load_bias;
                mapping.size = module.size;
                mapping
            })
            .collect()
    }

    /// Load newly discovered modules into an existing PID analyzer.
    pub async fn refresh_pid_runtime_modules_with_config_and_debuginfod<F>(
        &mut self,
        runtime_modules: Vec<LoadedModuleRuntimeInfo>,
        debug_search_paths: &[String],
        allow_loose_debug_match: bool,
        debuginfod_client: Option<Arc<DebuginfodClient>>,
        progress_callback: F,
    ) -> Result<usize>
    where
        F: Fn(ModuleLoadingEvent) + Send + Sync + 'static,
    {
        let mut new_runtime_modules = Vec::new();
        let mut updated_existing = 0usize;

        for runtime_module in runtime_modules {
            let existing = self.modules.iter_mut().find(|(path, _)| {
                Self::module_paths_equivalent(path.as_path(), &runtime_module.module_path)
            });

            if let Some((module_path, loaded)) = existing {
                // A failed path may now alias this cached module. Reuse is a
                // successful recovery even when its mapping metadata is unchanged.
                self.failed_modules
                    .retain(|path, _| !Self::module_paths_equivalent(path, module_path));
                let mapping = loaded.module_mapping();
                if mapping.loaded_address != runtime_module.loaded_address
                    || mapping.load_bias != runtime_module.load_bias
                    || mapping.size != runtime_module.size
                {
                    loaded.update_runtime_mapping(
                        runtime_module.loaded_address,
                        runtime_module.load_bias,
                        runtime_module.size,
                    );
                    updated_existing += 1;
                }
            } else {
                new_runtime_modules.push(runtime_module);
            }
        }

        if updated_existing > 0 {
            self.clear_pc_context_cache();
            tracing::debug!(
                "Updated runtime mapping metadata for {} loaded module(s)",
                updated_existing
            );
        }

        if new_runtime_modules.is_empty() {
            self.resolve_main_module_if_missing();
            return Ok(0);
        }

        tracing::info!(
            "Refreshing DWARF analyzer for PID {} with {} newly mapped module(s)",
            self.pid,
            new_runtime_modules.len()
        );

        let module_mappings = Self::runtime_modules_to_module_mappings(new_runtime_modules);
        let required_module = match &self.main_module {
            Some(main) => Some(main.clone()),
            None => Self::pid_main_module_path(self.pid, &module_mappings)?,
        };

        for (index, mapping) in module_mappings.iter().enumerate() {
            progress_callback(ModuleLoadingEvent::Discovered {
                module_path: mapping.path.to_string_lossy().to_string(),
                current: index + 1,
                total: module_mappings.len(),
            });
        }

        let mut loader = crate::loader::ModuleLoader::new(module_mappings)
            .parallel()
            .with_required_module(required_module);
        if !debug_search_paths.is_empty() {
            loader = loader.with_debug_search_paths(debug_search_paths.to_vec());
        }
        loader = loader.with_loose_debug_match(allow_loose_debug_match);
        loader = loader.with_debuginfod_client(debuginfod_client);
        loader = loader.with_analysis_cache(self.analysis_cache.clone());

        let result = loader
            .with_progress_callback(progress_callback)
            .load()
            .await?;
        let loaded_count = result.modules.len();

        for failure in result.failures {
            self.failed_modules
                .retain(|path, _| !Self::module_paths_equivalent(path, &failure.module_path));
            self.failed_modules
                .insert(failure.module_path.clone(), failure);
        }
        for module in result.modules {
            let module_path = module.module_path().clone();
            self.failed_modules
                .retain(|path, _| !Self::module_paths_equivalent(path, &module_path));
            self.insert_module(module);
        }
        self.resolve_main_module_if_missing();

        if loaded_count > 0 {
            self.clear_pc_context_cache();
            tracing::info!(
                "DWARF analyzer for PID {} loaded {} new module(s)",
                self.pid,
                loaded_count
            );
        }

        Ok(loaded_count)
    }

    /// Create DWARF analyzer from an already discovered PID runtime module snapshot.
    pub async fn from_pid_runtime_modules_with_config_and_debuginfod<F>(
        pid: u32,
        runtime_modules: Vec<LoadedModuleRuntimeInfo>,
        debug_search_paths: &[String],
        allow_loose_debug_match: bool,
        debuginfod_client: Option<Arc<DebuginfodClient>>,
        progress_callback: F,
    ) -> Result<Self>
    where
        F: Fn(ModuleLoadingEvent) + Send + Sync + 'static,
    {
        Self::from_pid_runtime_modules_with_config_debuginfod_and_explicit_debug_file(
            pid,
            runtime_modules,
            debug_search_paths,
            allow_loose_debug_match,
            debuginfod_client,
            None,
            progress_callback,
        )
        .await
    }

    /// Create DWARF analyzer from an already discovered PID runtime module snapshot,
    /// with optional debuginfod and a user-provided debug file for one module.
    pub async fn from_pid_runtime_modules_with_config_debuginfod_and_explicit_debug_file<F>(
        pid: u32,
        runtime_modules: Vec<LoadedModuleRuntimeInfo>,
        debug_search_paths: &[String],
        allow_loose_debug_match: bool,
        debuginfod_client: Option<Arc<DebuginfodClient>>,
        explicit_debug_file: Option<ExplicitDebugFile>,
        progress_callback: F,
    ) -> Result<Self>
    where
        F: Fn(ModuleLoadingEvent) + Send + Sync + 'static,
    {
        let options = DwarfLoadOptions {
            debug_search_paths: debug_search_paths.to_vec(),
            allow_loose_debug_match,
            explicit_debug_file,
            debuginfod_client,
            analysis_cache: None,
        };
        Self::from_pid_runtime_modules_with_options_and_progress(
            pid,
            runtime_modules,
            options,
            progress_callback,
        )
        .await
    }

    /// Create a PID analyzer with explicit module-loading options.
    pub async fn from_pid_runtime_modules_with_options_and_progress<F>(
        pid: u32,
        runtime_modules: Vec<LoadedModuleRuntimeInfo>,
        options: DwarfLoadOptions,
        progress_callback: F,
    ) -> Result<Self>
    where
        F: Fn(ModuleLoadingEvent) + Send + Sync + 'static,
    {
        tracing::info!(
            "Creating DWARF analyzer for PID {} from {} runtime module mappings",
            pid,
            runtime_modules.len()
        );

        let module_mappings = Self::runtime_modules_to_module_mappings(runtime_modules);
        let main_module_path = Self::pid_main_module_path(pid, &module_mappings)?;

        tracing::info!(
            "Discovered {} modules for PID {}",
            module_mappings.len(),
            pid
        );

        // Notify discovery completion
        for (index, mapping) in module_mappings.iter().enumerate() {
            progress_callback(ModuleLoadingEvent::Discovered {
                module_path: mapping.path.to_string_lossy().to_string(),
                current: index + 1,
                total: module_mappings.len(),
            });
        }

        // Load all modules in parallel with progress tracking
        let mut loader = crate::loader::ModuleLoader::new(module_mappings)
            .parallel()
            .with_required_module(main_module_path);

        // Configure debug search paths if provided
        if !options.debug_search_paths.is_empty() {
            loader = loader.with_debug_search_paths(options.debug_search_paths);
        }
        loader = loader.with_loose_debug_match(options.allow_loose_debug_match);
        loader = loader.with_explicit_debug_file(options.explicit_debug_file);
        loader = loader.with_debuginfod_client(options.debuginfod_client);
        loader = loader.with_analysis_cache(options.analysis_cache.clone());

        let result = loader
            .with_progress_callback(progress_callback)
            .load()
            .await?;

        tracing::info!(
            "Created DWARF analyzer for PID {} with {} modules (parallel)",
            pid,
            result.modules.len()
        );

        let mut analyzer = Self::from_modules(pid, result.modules);
        analyzer.analysis_cache = options.analysis_cache;
        analyzer.failed_modules = result
            .failures
            .into_iter()
            .map(|failure| (failure.module_path.clone(), failure))
            .collect();
        Ok(analyzer)
    }

    fn pid_main_module_path(pid: u32, mappings: &[ModuleMapping]) -> Result<Option<PathBuf>> {
        if pid == 0 {
            return Ok(None);
        }
        let exe = PathBuf::from(format!("/proc/{pid}/exe"));
        let mut matches = mappings
            .iter()
            .filter(|mapping| Self::module_paths_equivalent(&mapping.path, &exe));
        // A removed executable may be absent from discovery. Keep identity
        // unresolved until its path is restored, as in normal PID resolution.
        let main = matches.next();
        anyhow::ensure!(
            matches.next().is_none(),
            "Main executable for PID {pid} matched multiple runtime modules"
        );
        Ok(main.map(|mapping| mapping.path.clone()))
    }

    /// Create DWARF analyzer from executable path (single module mode, now async parallel)
    pub async fn from_exec_path<P: AsRef<std::path::Path>>(exec_path: P) -> Result<Self> {
        Self::from_exec_path_with_config(exec_path, &[], false).await
    }

    /// Create DWARF analyzer from executable path with debug search paths
    pub async fn from_exec_path_with_config<P: AsRef<std::path::Path>>(
        exec_path: P,
        debug_search_paths: &[String],
        allow_loose_debug_match: bool,
    ) -> Result<Self> {
        Self::from_exec_path_with_config_and_debuginfod(
            exec_path,
            debug_search_paths,
            allow_loose_debug_match,
            None,
        )
        .await
    }

    /// Create DWARF analyzer from executable path with debug search paths and debuginfod.
    pub async fn from_exec_path_with_config_and_debuginfod<P: AsRef<std::path::Path>>(
        exec_path: P,
        debug_search_paths: &[String],
        allow_loose_debug_match: bool,
        debuginfod_client: Option<Arc<DebuginfodClient>>,
    ) -> Result<Self> {
        Self::from_exec_path_with_config_and_debuginfod_and_progress(
            exec_path,
            debug_search_paths,
            allow_loose_debug_match,
            debuginfod_client,
            |_event| {},
        )
        .await
    }

    /// Create DWARF analyzer from executable path with debug search paths and progress callback
    pub async fn from_exec_path_with_config_and_progress<P, F>(
        exec_path: P,
        debug_search_paths: &[String],
        allow_loose_debug_match: bool,
        progress_callback: F,
    ) -> Result<Self>
    where
        P: AsRef<std::path::Path>,
        F: Fn(ModuleLoadingEvent) + Send + Sync + 'static,
    {
        Self::from_exec_path_with_config_and_debuginfod_and_progress(
            exec_path,
            debug_search_paths,
            allow_loose_debug_match,
            None,
            progress_callback,
        )
        .await
    }

    /// Create DWARF analyzer from executable path with debug search paths, debuginfod, and progress callback.
    pub async fn from_exec_path_with_config_and_debuginfod_and_progress<P, F>(
        exec_path: P,
        debug_search_paths: &[String],
        allow_loose_debug_match: bool,
        debuginfod_client: Option<Arc<DebuginfodClient>>,
        progress_callback: F,
    ) -> Result<Self>
    where
        P: AsRef<std::path::Path>,
        F: Fn(ModuleLoadingEvent) + Send + Sync + 'static,
    {
        Self::from_exec_path_with_config_debuginfod_explicit_debug_file_and_progress(
            exec_path,
            debug_search_paths,
            allow_loose_debug_match,
            debuginfod_client,
            None,
            progress_callback,
        )
        .await
    }

    /// Create DWARF analyzer from executable path with debug search paths,
    /// debuginfod, an optional explicit debug file, and progress callback.
    pub async fn from_exec_path_with_config_debuginfod_explicit_debug_file_and_progress<P, F>(
        exec_path: P,
        debug_search_paths: &[String],
        allow_loose_debug_match: bool,
        debuginfod_client: Option<Arc<DebuginfodClient>>,
        explicit_debug_file: Option<PathBuf>,
        progress_callback: F,
    ) -> Result<Self>
    where
        P: AsRef<std::path::Path>,
        F: Fn(ModuleLoadingEvent) + Send + Sync + 'static,
    {
        let exec_path = exec_path.as_ref().to_path_buf();
        let options = DwarfLoadOptions {
            debug_search_paths: debug_search_paths.to_vec(),
            allow_loose_debug_match,
            explicit_debug_file: explicit_debug_file
                .map(|debug_file| ExplicitDebugFile::new(exec_path.clone(), debug_file)),
            debuginfod_client,
            analysis_cache: None,
        };
        Self::from_exec_path_with_options_and_progress(exec_path, options, progress_callback).await
    }

    /// Create an executable analyzer with explicit module-loading options.
    pub async fn from_exec_path_with_options_and_progress<P, F>(
        exec_path: P,
        options: DwarfLoadOptions,
        progress_callback: F,
    ) -> Result<Self>
    where
        P: AsRef<std::path::Path>,
        F: Fn(ModuleLoadingEvent) + Send + Sync + 'static,
    {
        let exec_path = exec_path.as_ref().to_path_buf();
        tracing::info!(
            "Creating DWARF analyzer for executable: {}",
            exec_path.display()
        );

        let mut analyzer = Self {
            pid: 0, // No specific PID in exec mode
            modules: HashMap::new(),
            module_paths_by_id: Vec::new(),
            failed_modules: HashMap::new(),
            main_module: Some(exec_path.clone()),
            runtime_text_symbols: HashMap::new(),
            pc_context_cache: RwLock::new(PcContextCache::default()),
            analysis_cache: options.analysis_cache.clone(),
        };

        // Create a single module mapping for the executable
        // No loaded address since we're not analyzing a running process
        let module_mapping = ModuleMapping {
            path: exec_path.clone(),
            loaded_address: None, // No process mapping in exec path mode
            load_bias: None,
            size: 0, // Will be determined from file size if needed
        };
        let module_path = exec_path.to_string_lossy().to_string();

        progress_callback(ModuleLoadingEvent::Discovered {
            module_path: module_path.clone(),
            current: 1,
            total: 1,
        });
        progress_callback(ModuleLoadingEvent::LoadingStarted {
            module_path: module_path.clone(),
            current: 1,
            total: 1,
        });

        // Load the single module using parallel loading
        let start_time = std::time::Instant::now();
        match LoadedObjfile::load_parallel(
            module_mapping,
            &options.debug_search_paths,
            options.allow_loose_debug_match,
            options
                .explicit_debug_file
                .map(|explicit| explicit.debug_file),
            options.debuginfod_client,
            options.analysis_cache,
        )
        .await
        {
            Ok(module_data) => {
                let (functions, variables, types) = module_data.get_index_stats();
                let (parse_time_ms, index_time_ms, module_total_time_ms) =
                    module_data.get_load_timing_ms();
                progress_callback(ModuleLoadingEvent::LoadingCompleted {
                    module_path,
                    stats: ModuleLoadingStats {
                        functions,
                        variables,
                        types,
                        debug_info_source: module_data.get_debug_info_source().clone(),
                        supplementary_debug_file: module_data.supplementary_debug_file.clone(),
                        dwarf_index_status: module_data.dwarf_index_status().clone(),
                        load_time_ms: start_time.elapsed().as_millis() as u64,
                        parse_time_ms,
                        index_time_ms,
                        module_total_time_ms,
                        analysis_cache_status: module_data.analysis_cache_status().clone(),
                    },
                    current: 1,
                    total: 1,
                });
                analyzer.insert_module(module_data);
                tracing::info!(
                    "Created DWARF analyzer for executable {} with 1 module",
                    exec_path.display()
                );
            }
            Err(e) => {
                progress_callback(ModuleLoadingEvent::LoadingFailed {
                    module_path,
                    error: e.to_string(),
                    current: 1,
                    total: 1,
                });
                return Err(crate::DwarfError::ModuleLoadError(format!(
                    "Failed to load executable {}: {}",
                    exec_path.display(),
                    e
                ))
                .into());
            }
        }

        Ok(analyzer)
    }

    /// Add an explicitly selected offline module while preserving the primary
    /// module and previously registered semantic module IDs.
    pub async fn add_exec_module_with_config(
        &mut self,
        path: PathBuf,
        debug_search_paths: &[String],
        allow_loose_debug_match: bool,
        debuginfod_client: Option<Arc<DebuginfodClient>>,
    ) -> Result<()> {
        anyhow::ensure!(self.pid == 0, "offline modules require an offline analyzer");
        anyhow::ensure!(
            self.loaded_module_path_for(&path).is_none(),
            "module is already loaded: {}",
            path.display()
        );
        let module = LoadedObjfile::load_parallel(
            ModuleMapping::from_path(path),
            debug_search_paths,
            allow_loose_debug_match,
            None,
            debuginfod_client,
            self.analysis_cache.clone(),
        )
        .await?;
        self.insert_module(module);
        self.clear_pc_context_cache();
        Ok(())
    }

    /// Create analyzer from pre-loaded modules (for Builder pattern)
    pub(crate) fn from_modules(pid: u32, mut modules: Vec<LoadedObjfile>) -> Self {
        let mut analyzer = Self {
            pid,
            modules: HashMap::new(),
            module_paths_by_id: Vec::new(),
            failed_modules: HashMap::new(),
            main_module: None,
            runtime_text_symbols: HashMap::new(),
            pc_context_cache: RwLock::new(PcContextCache::default()),
            analysis_cache: None,
        };

        // Preserve deterministic initial IDs regardless of module load order.
        modules.sort_unstable_by(|left, right| left.module_path().cmp(right.module_path()));
        for module in modules {
            analyzer.insert_module(module);
        }

        analyzer.resolve_main_module_if_missing();

        tracing::info!(
            "Created DWARF analyzer for PID {} with {} pre-loaded modules",
            pid,
            analyzer.modules.len()
        );

        analyzer
    }

    /// Retry unresolved PID identity while preserving an already selected target.
    fn resolve_main_module_if_missing(&mut self) {
        if self.pid == 0 || self.main_module.is_some() {
            return;
        }

        let executable = PathBuf::from(format!("/proc/{}/exe", self.pid));
        self.main_module = self.loaded_module_path_for(&executable).cloned();
    }

    fn clear_pc_context_cache(&self) {
        if let Ok(mut cache) = self.pc_context_cache.write() {
            *cache = PcContextCache::default();
        }
    }

    // Saved function indices use the full path's text order. Path::cmp
    // compares components and reverses e.g. "lib.so" and "lib/plugin.so".
    fn cmp_function_module_paths(left: &Path, right: &Path) -> std::cmp::Ordering {
        left.to_string_lossy()
            .cmp(&right.to_string_lossy())
            .then_with(|| left.as_os_str().cmp(right.as_os_str()))
    }

    /// Lookup function addresses across all modules
    /// Returns: Vec<ModuleAddress> - one for each address where the function is found
    pub fn lookup_function_addresses(&self, name: &str) -> Vec<ModuleAddress> {
        let mut results = Vec::new();

        for (module_path, module_data) in &self.modules {
            let addresses = module_data.lookup_function_addresses_any(name);

            // Create a ModuleAddress for each address found in this module
            for address in addresses {
                tracing::debug!(
                    "Function '{}' found in module {} at address: 0x{:x}",
                    name,
                    module_path.display(),
                    address
                );
                results.push(ModuleAddress::new(module_path.clone(), address));
            }
        }

        results.sort_by(|a, b| {
            Self::cmp_function_module_paths(&a.module_path, &b.module_path)
                .then_with(|| a.address.cmp(&b.address))
        });
        results
    }

    /// Expand a literal prefix in a resolved module or across all loaded modules.
    /// Count each (module, address) once, keeping the lexicographically first alias.
    pub fn lookup_function_addresses_by_prefix(
        &self,
        prefix: &str,
        module_scope: Option<&Path>,
        max_results: usize,
    ) -> Result<Vec<FunctionAddressMatch>> {
        use std::collections::{BTreeMap, HashSet};
        use std::num::NonZeroUsize;

        if prefix.is_empty() || max_results == 0 {
            return Ok(Vec::new());
        }

        // Preserve module order for TUI address indices, but only query
        // objects with evidence for this particular name.
        let mut modules = self
            .modules
            .values()
            .filter(|module| module_scope.is_none_or(|scope| module.module_path() == scope))
            .collect::<Vec<_>>();
        modules.sort_by(|a, b| Self::cmp_function_module_paths(a.module_path(), b.module_path()));
        let mut candidates = BTreeMap::new();
        for module in modules {
            for (name, keys) in module.function_names_with_prefix(prefix)? {
                candidates
                    .entry(name)
                    .or_insert_with(Vec::new)
                    .push((module, keys));
            }
        }
        let mut results = Vec::new();
        let mut seen = HashSet::new();
        for (function_name, modules) in candidates {
            // A qualified signature can contribute to the index of an
            // unqualified one without matching the prefix itself.
            if modules.iter().all(|(_, keys)| keys.matched.is_empty()) {
                continue;
            }
            let addresses = modules.into_iter().flat_map(|(module, keys)| {
                let mut pcs = BTreeMap::new();
                for key in keys.matched {
                    for pc in module.indexed_function_addresses(&key) {
                        pcs.insert(pc, true);
                    }
                }
                for key in keys.replay_only {
                    for pc in module.indexed_function_addresses(&key) {
                        pcs.entry(pc).or_insert(false);
                    }
                }
                pcs.into_iter()
                    .map(move |(pc, matched)| (module.module_path(), pc, matched))
            });
            // Count replay-only addresses and previously selected aliases
            // before filtering so that saved indices match exact lookup.
            for (index, (path, address, matched)) in addresses.enumerate() {
                if matched && seen.insert((path, address)) {
                    results.push(FunctionAddressMatch {
                        function_name: function_name.clone(),
                        module_address: ModuleAddress::new(path.clone(), address),
                        function_address_index: NonZeroUsize::MIN.saturating_add(index),
                    });
                    if results.len() == max_results {
                        return Ok(results);
                    }
                }
            }
        }
        Ok(results)
    }

    pub fn cpp_signature_hint(&self, name: &str, module: Option<&std::path::Path>) -> String {
        let Some(sig) = crate::CppSignature::parse(name) else {
            return String::new();
        };
        let mut names = self
            .modules
            .iter()
            .filter(|(path, _)| module.is_none_or(|m| m == path.as_path()))
            .flat_map(|(_, obj)| obj.cpp_overloads(&sig))
            .map(|(name, _)| name)
            .collect::<Vec<_>>();
        names.sort();
        names.dedup();
        names.truncate(8);
        if names.is_empty() {
            " (no matching signature evidence)".into()
        } else {
            format!(". Available signatures: {}", names.join(", "))
        }
    }

    /// Query function debug information across all modules.
    pub fn query_function(&self, name: &str) -> Result<FunctionQueryResult> {
        let module_addresses = self.lookup_function_addresses(name);
        let addresses = self.query_module_addresses(module_addresses)?;
        Ok(FunctionQueryResult {
            function_name: name.to_string(),
            addresses,
        })
    }

    /// Query function debug information across all modules, skipping addresses
    /// that fail to resolve so callers can still display partial results.
    pub fn query_function_best_effort(&self, name: &str) -> Result<FunctionQueryResult> {
        let module_addresses = self.lookup_function_addresses(name);
        let addresses = self
            .query_module_addresses_best_effort(module_addresses, &format!("function '{name}'"))?;
        Ok(FunctionQueryResult {
            function_name: name.to_string(),
            addresses,
        })
    }

    /// Convert a module-relative virtual address (DWARF PC) to an ELF file offset
    /// Returns None if the module is unknown or the address has no file-backed PT_LOAD byte
    pub fn vaddr_to_file_offset<P: AsRef<std::path::Path>>(
        &self,
        module_path: P,
        vaddr: u64,
    ) -> Option<FileOffset> {
        let path_buf = module_path.as_ref().to_path_buf();
        if let Some(module_data) = self.modules.get(&path_buf) {
            module_data.vaddr_to_file_offset(vaddr)
        } else {
            None
        }
    }

    /// Recover the direct caller frame at a module address as PlanExprOp[].
    pub fn recover_caller_frame(
        &self,
        module_address: &ModuleAddress,
        registers: &[u16],
    ) -> Result<Option<CallerFrameRecovery>> {
        self.ensure_module_available(&module_address.module_path)?;
        if let Some(module_data) = self
            .loaded_module_path_for(&module_address.module_path)
            .and_then(|module_path| self.modules.get(module_path))
        {
            module_data.recover_caller_frame(module_address.address, registers)
        } else {
            Ok(None)
        }
    }

    /// Recover the direct caller frame at a previously resolved PC context.
    pub fn recover_caller_frame_for_context(
        &self,
        ctx: &PcContext,
        registers: &[u16],
    ) -> Result<Option<CallerFrameRecovery>> {
        let module_address = self.module_address_for_context(ctx)?;
        self.recover_caller_frame(&module_address, registers)
    }

    /// Build compact unwind rows for the module referenced by a PC context.
    pub fn compact_unwind_table_for_context(
        &self,
        ctx: &PcContext,
    ) -> Result<Option<Arc<CompactUnwindTable>>> {
        let module_path = self
            .module_path_for_id(ctx.module)
            .ok_or_else(|| anyhow::anyhow!("Semantic module id {:?} is not loaded", ctx.module))?;
        self.modules
            .get(module_path)
            .ok_or_else(|| anyhow::anyhow!("Module {} not loaded", module_path.display()))?
            .compact_unwind_table(ctx.module)
    }

    /// Resolve the compact unwind row that covers a previously resolved PC context.
    pub fn compact_unwind_row_for_context(
        &self,
        ctx: &PcContext,
    ) -> Result<Option<CompactUnwindRow>> {
        let module_path = self
            .module_path_for_id(ctx.module)
            .ok_or_else(|| anyhow::anyhow!("Semantic module id {:?} is not loaded", ctx.module))?;
        self.modules
            .get(module_path)
            .ok_or_else(|| anyhow::anyhow!("Module {} not loaded", module_path.display()))?
            .compact_unwind_row(ctx.module, ctx.normalized_pc)
    }

    /// Build compact unwind rows for a loaded semantic module id.
    pub fn compact_unwind_table_for_module(
        &self,
        module: crate::ModuleId,
    ) -> Result<Option<Arc<CompactUnwindTable>>> {
        let module_path = self
            .module_path_for_id(module)
            .ok_or_else(|| anyhow::anyhow!("Semantic module id {module:?} is not loaded"))?;
        self.modules
            .get(module_path)
            .ok_or_else(|| anyhow::anyhow!("Module {} not loaded", module_path.display()))?
            .compact_unwind_table(module)
    }

    /// Get all loaded module paths
    pub fn get_loaded_modules(&self) -> Vec<&PathBuf> {
        self.modules.keys().collect()
    }

    /// Get loaded module paths with process mapping metadata, when available.
    pub fn loaded_module_runtime_info(&self) -> Vec<LoadedModuleRuntimeInfo> {
        let mut modules: Vec<_> = self
            .modules
            .values()
            .map(|module| {
                let mapping = module.module_mapping();
                LoadedModuleRuntimeInfo {
                    module_path: mapping.path.clone(),
                    loaded_address: mapping.loaded_address,
                    load_bias: mapping.load_bias,
                    size: mapping.size,
                }
            })
            .collect();
        modules.sort_by(|left, right| left.module_path.cmp(&right.module_path));
        modules
    }

    /// Add a lightweight ELF text-symbol index for a runtime backtrace module.
    pub fn add_runtime_text_symbols(
        &mut self,
        module_cookie: u64,
        mut symbols: Vec<RuntimeTextSymbol>,
    ) {
        if symbols.is_empty() {
            return;
        }
        let existing_len = self
            .runtime_text_symbols
            .get(&module_cookie)
            .map_or(0, Vec::len);
        let existing_bytes = self
            .runtime_text_symbols
            .get(&module_cookie)
            .map_or(0, |symbols| runtime_text_symbol_storage_bytes(symbols));
        let retained_elsewhere = self
            .runtime_text_symbols
            .values()
            .map(Vec::len)
            .sum::<usize>()
            .saturating_sub(existing_len);
        let retained_bytes_elsewhere = self
            .runtime_text_symbols
            .values()
            .map(|symbols| runtime_text_symbol_storage_bytes(symbols))
            .sum::<usize>()
            .saturating_sub(existing_bytes);
        let remaining_count = RUNTIME_TEXT_SYMBOLS_MAX_TOTAL.saturating_sub(retained_elsewhere);
        let remaining_bytes =
            RUNTIME_TEXT_SYMBOL_BYTES_MAX_TOTAL.saturating_sub(retained_bytes_elsewhere);
        let mut retained_bytes = 0usize;
        let retained_count = symbols
            .iter()
            .take(remaining_count)
            .take_while(|symbol| {
                let symbol_bytes = runtime_text_symbol_storage_bytes(std::slice::from_ref(*symbol));
                let Some(next_bytes) = retained_bytes.checked_add(symbol_bytes) else {
                    return false;
                };
                if next_bytes > remaining_bytes {
                    return false;
                }
                retained_bytes = next_bytes;
                true
            })
            .count();
        if retained_count < symbols.len() {
            tracing::warn!(
                module_cookie = format_args!("0x{module_cookie:016x}"),
                requested = symbols.len(),
                retained = retained_count,
                total_count_limit = RUNTIME_TEXT_SYMBOLS_MAX_TOTAL,
                total_bytes_limit = RUNTIME_TEXT_SYMBOL_BYTES_MAX_TOTAL,
                "Truncating the process-wide runtime ELF text symbol index"
            );
            symbols.truncate(retained_count);
        }
        if symbols.is_empty() {
            return;
        }
        self.runtime_text_symbols.insert(module_cookie, symbols);
    }

    /// Resolve a runtime-only module PC without retaining its full DWARF index.
    pub fn find_runtime_function_name_for_display(
        &self,
        module_cookie: u64,
        address: u64,
        full: bool,
    ) -> Option<String> {
        let symbols = self.runtime_text_symbols.get(&module_cookie)?;
        let upper = symbols.partition_point(|symbol| symbol.address <= address);
        let symbol = symbols[..upper]
            .iter()
            .enumerate()
            .rev()
            .find(|(index, symbol)| {
                let end = if symbol.size == 0 {
                    symbols[index + 1..]
                        .iter()
                        .find(|next| next.address > symbol.address)
                        .map(|next| next.address)
                } else {
                    Some(symbol.address.saturating_add(symbol.size))
                };
                end.is_none_or(|end| address < end)
            })
            .map(|(_, symbol)| symbol)?;
        let rust_hashes = if full {
            RustSymbolHashDisplay::Shown
        } else {
            RustSymbolHashDisplay::Hidden
        };
        Some(
            demangle_by_lang_for_display(None, &symbol.name, rust_hashes)
                .unwrap_or_else(|| symbol.name.clone()),
        )
    }

    /// Get the ELF entry address for a loaded module, when present.
    pub fn module_entry_address<P: AsRef<Path>>(&self, module_path: P) -> Option<u64> {
        self.modules
            .get(module_path.as_ref())
            .and_then(|module| module.entry_address())
    }

    /// Classify the section type for a link-time virtual address in a specific module
    pub fn classify_section_for_address<P: AsRef<Path>>(
        &self,
        module_path: P,
        vaddr: u64,
    ) -> Option<SectionType> {
        let path = module_path.as_ref();
        if let Some(module_data) = self.modules.get(path) {
            module_data.classify_section_for_vaddr(vaddr)
        } else {
            None
        }
    }

    /// Lookup function address by name - returns first match
    /// Returns ModuleAddress for the first function found
    pub fn lookup_function_address_by_name(&self, function_name: &str) -> Option<ModuleAddress> {
        let module_addresses = self.lookup_function_addresses(function_name);

        if let Some(first_module_address) = module_addresses.first() {
            tracing::info!(
                "Found function '{}' in module '{}' at address 0x{:x}",
                function_name,
                first_module_address.module_display(),
                first_module_address.address
            );
            Some(first_module_address.clone())
        } else {
            tracing::warn!("Function '{}' not found in any module", function_name);
            None
        }
    }

    /// Lookup source location by module address
    /// Returns source location for the given module address
    pub fn lookup_source_location(&self, module_address: &ModuleAddress) -> Option<SourceLocation> {
        if let Some(module_data) = self
            .loaded_module_path_for(&module_address.module_path)
            .and_then(|module_path| self.modules.get(module_path))
        {
            module_data.lookup_source_location(module_address.address)
        } else {
            tracing::warn!("Module {} not found", module_address.module_display());
            None
        }
    }

    /// Lookup addresses by source line (cross-module)
    /// Returns: Vec<ModuleAddress> for all matches
    pub fn lookup_addresses_by_source_line(
        &self,
        file_path: &str,
        line_number: u32,
    ) -> Vec<ModuleAddress> {
        let mut results = Vec::new();

        // Check each module for this source:line combination
        for (module_path, module_data) in &self.modules {
            let addresses = module_data.lookup_addresses_by_source_line(file_path, line_number);

            // Add all addresses from this module
            for address in addresses {
                results.push(ModuleAddress::new(module_path.clone(), address));
            }
        }

        if !results.is_empty() {
            tracing::info!(
                "Found {} addresses for {}:{} across {} modules",
                results.len(),
                file_path,
                line_number,
                self.modules.len()
            );
        }

        results.sort_by(|a, b| {
            let pa = a.module_path.to_string_lossy();
            let pb = b.module_path.to_string_lossy();
            match pa.cmp(&pb) {
                std::cmp::Ordering::Equal => a.address.cmp(&b.address),
                other => other,
            }
        });
        results
    }

    /// Query source-line debug information across all modules.
    pub fn query_source_line(
        &self,
        file_path: &str,
        line_number: u32,
    ) -> Result<Vec<AddressQueryResult>> {
        let module_addresses = self.lookup_addresses_by_source_line(file_path, line_number);
        self.query_module_addresses_for_source_line(module_addresses, file_path, line_number)
    }

    /// Query source-line debug information across all modules, skipping
    /// addresses that fail to resolve so callers can still display partial
    /// results.
    pub fn query_source_line_best_effort(
        &self,
        file_path: &str,
        line_number: u32,
    ) -> Result<Vec<AddressQueryResult>> {
        let module_addresses = self.lookup_addresses_by_source_line(file_path, line_number);
        self.query_module_addresses_for_source_line_best_effort(
            module_addresses,
            file_path,
            line_number,
            &format!("source line '{file_path}:{line_number}'"),
        )
    }

    /// Query a specific address within a module.
    pub fn query_address<P: AsRef<Path>>(
        &self,
        module_path: P,
        address: u64,
    ) -> Result<AddressQueryResult> {
        let module_address = ModuleAddress::new(module_path.as_ref().to_path_buf(), address);
        self.build_address_query_result(&module_address)
    }

    /// Get all function names (cross-module)
    pub fn get_all_function_names(&self) -> Vec<String> {
        let mut all_names = std::collections::HashSet::new();
        for module_data in self.modules.values() {
            for name in module_data.get_function_names() {
                all_names.insert(name.clone());
            }
        }
        all_names.into_iter().collect()
    }

    /// Get statistics for debugging
    pub fn get_stats(&self) -> AnalyzerStats {
        let mut total_functions = 0;
        let mut total_variables = 0;
        let mut total_line_headers = 0;

        for module_data in self.modules.values() {
            total_functions += module_data.get_function_names().len();
            total_variables += module_data.get_variable_names().len();
            total_line_headers += module_data.get_line_header_count();
        }

        AnalyzerStats {
            pid: self.pid,
            module_count: self.modules.len(),
            total_functions,
            total_variables,
            total_line_headers,
        }
    }

    /// Get module statistics (compatible with ghostscope-binary's ModuleStats)
    pub fn get_module_stats(&self) -> ModuleStats {
        let mut total_symbols = 0;
        let mut executable_modules = 0;
        let mut library_modules = 0;
        let mut modules_with_debug_info = 0;

        for (module_path, module_data) in &self.modules {
            let function_names = module_data.get_function_names();
            total_symbols += function_names.len();
            if !matches!(
                module_data.get_debug_info_source(),
                DebugInfoSource::Missing
            ) {
                modules_with_debug_info += 1;
            }

            // Check if module is executable (main binary) or library
            if self.is_main_executable_module(module_path) {
                executable_modules += 1;
            } else {
                library_modules += 1;
            }
        }

        ModuleStats {
            total_modules: self.modules.len(),
            executable_modules,
            library_modules,
            total_symbols,
            modules_with_debug_info,
        }
    }

    /// Get the process executable, or the explicitly selected target in -t mode.
    pub fn get_main_executable(&self) -> Option<MainExecutableInfo> {
        self.main_module.as_ref().map(|path| MainExecutableInfo {
            path: path.to_string_lossy().to_string(),
        })
    }

    /// Check the identity captured at construction, without guessing from names.
    fn is_main_executable_module(&self, module_path: &Path) -> bool {
        self.main_module.as_deref() == Some(module_path)
    }

    /// Get list of all function names across all modules
    pub fn list_functions(&self) -> Vec<String> {
        let mut all_functions = Vec::new();

        for module_data in self.modules.values() {
            let function_names = module_data.get_function_names();
            for name in function_names {
                all_functions.push(name.clone());
            }
        }

        // Remove duplicates and sort
        all_functions.sort();
        all_functions.dedup();

        tracing::debug!(
            "Listed {} unique functions across {} modules",
            all_functions.len(),
            self.modules.len()
        );

        all_functions
    }

    /// Lookup functions by pattern (simplified - exact match only for now)
    pub fn lookup_functions_by_pattern(&self, pattern: &str) -> Vec<String> {
        let all_functions = self.list_functions();
        all_functions
            .into_iter()
            .filter(|name| name.contains(pattern))
            .collect()
    }

    /// Get all function names (alias for compatibility)
    pub fn lookup_all_function_names(&self) -> Vec<String> {
        self.list_functions()
    }

    /// Get PID (accessor for private field)
    pub fn get_pid(&self) -> u32 {
        self.pid
    }

    /// Get shared library information (compatibility method)
    pub fn get_shared_library_info(&self) -> Vec<SharedLibraryInfo> {
        self.modules
            .iter()
            .filter(|(path, _)| self.is_shared_library(path))
            .map(|(path, module_data)| {
                let mapping = module_data.module_mapping();
                let debug_file_path = module_data
                    .get_debug_file_path()
                    .map(|p| p.to_string_lossy().to_string());

                SharedLibraryInfo {
                    from_address: mapping.loaded_address.unwrap_or(0),
                    to_address: mapping.loaded_address.map_or(0, |addr| addr + mapping.size),
                    symbols_read: !module_data.get_function_names().is_empty(),
                    // Reflect actual DWARF availability (embedded or via .gnu_debuglink)
                    debug_info_available: module_data.has_dwarf_info(),
                    library_path: path.to_string_lossy().to_string(),
                    size: mapping.size,
                    debug_file_path,
                }
            })
            .collect()
    }

    /// Get executable file information (for "info file" command)
    pub fn get_executable_file_info(&self) -> Option<ExecutableFileInfo> {
        let exe_path = self.main_module.as_ref()?;
        let module_data = self.modules.get(exe_path)?;
        let file_path = exe_path.to_string_lossy().to_string();

        // Parse the ELF file to get detailed information
        let file_bytes = std::fs::read(exe_path).ok()?;
        let obj = object::File::parse(&file_bytes[..]).ok()?;

        // Get file type
        let file_type = match obj.format() {
            object::BinaryFormat::Elf => {
                if obj.is_64() {
                    "ELF 64-bit executable"
                } else {
                    "ELF 32-bit executable"
                }
            }
            _ => "Unknown format",
        }
        .to_string();

        // Check if has symbols
        let has_symbols = !module_data.get_function_names().is_empty()
            || obj.symbols().count() > 0
            || obj.dynamic_symbols().count() > 0;

        // Check if has debug info - check if DWARF was successfully loaded
        // This includes both embedded DWARF and debug link external files
        let has_debug_info = module_data.has_dwarf_info();

        // Get debug file path if using separate debug file (e.g., via .gnu_debuglink)
        let debug_file_path = module_data.get_debug_file_path();

        // Load bias for PID mode from module mapping (if available)
        let load_bias = if self.pid != 0 {
            module_data.module_mapping().load_bias.unwrap_or(0)
        } else {
            0
        };

        // Get entry point (add load bias in PID mode)
        let entry_point = Some(obj.entry() + load_bias);

        // Get .text section info (add load bias in PID mode)
        let text_section = obj.section_by_name(".text").map(|section| {
            let addr = section.address() + load_bias;
            let size = section.size();
            SectionInfo {
                start_address: addr,
                end_address: addr + size,
                size,
            }
        });

        // Get .data section info (add load bias in PID mode)
        let data_section = obj.section_by_name(".data").map(|section| {
            let addr = section.address() + load_bias;
            let size = section.size();
            SectionInfo {
                start_address: addr,
                end_address: addr + size,
                size,
            }
        });

        // Determine mode description based on pid
        let mode_description = if self.pid != 0 {
            format!("Attached to process {} (PID mode)", self.pid)
        } else {
            "Static analysis mode (target file specified with -t)".to_string()
        };

        Some(ExecutableFileInfo {
            file_path,
            file_type,
            entry_point,
            has_symbols,
            has_debug_info,
            debug_file_path: debug_file_path.map(|p| p.to_string_lossy().to_string()),
            text_section,
            data_section,
            mode_description,
        })
    }

    // NOTE: Runtime section offsets are handled by ghostscope-coordinator.

    /// Modules other than the selected target are displayed as dependencies.
    fn is_shared_library(&self, module_path: &Path) -> bool {
        !self.is_main_executable_module(module_path)
    }

    /// Get grouped file info by module (compatibility method)
    pub fn get_grouped_file_info_by_module(&self) -> Result<Vec<(String, Vec<SimpleFileInfo>)>> {
        let mut grouped = Vec::new();

        for (module_path, module_data) in &self.modules {
            let files = module_data.get_all_files();
            if !files.is_empty() {
                let simple_files: Vec<SimpleFileInfo> = files
                    .into_iter()
                    .map(|source_file| SimpleFileInfo {
                        full_path: source_file.full_path,
                        basename: source_file.filename,
                        directory: source_file.directory_path,
                    })
                    .collect();

                grouped.push((module_path.to_string_lossy().to_string(), simple_files));
            }
        }

        Ok(grouped)
    }
}
