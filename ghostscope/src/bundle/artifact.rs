use anyhow::{ensure, Context, Result};
use ghostscope_compiler::{
    script::{BacktraceConfig, TracePattern, UnwindRows},
    CompilationResult, TraceId, UProbeConfig,
};
use ghostscope_process::module_probe::{FileOffset, ModuleProbe};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::num::NonZeroUsize;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use super::SymbolTable;
use crate::config::settings::{EbpfConfig, ValueAdapterConfig};

// Bump when the stored probe/context schema or compiled runtime ABI changes.
const FORMAT_VERSION: u32 = 5;
const MIN_FORMAT_VERSION: u32 = 4;
const MAX_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;
pub(super) const MAX_MODULES: usize = 64;
pub(super) const MAX_DISPLAY_RANGES: usize = 131_072;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Bundle {
    pub format_version: u32,
    pub ghostscope_version: String,
    pub architecture: String,
    /// Module zero is the primary target and default module for bare addresses.
    pub modules: Vec<Module>,
    pub script: String,
    pub ebpf: EbpfConfig,
    pub value_adapter: ValueAdapterConfig,
    pub probes: Vec<Probe>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Module {
    pub path: String,
    pub sha256: [u8; 32],
    pub cookie: u64,
    pub unwind_rows: Vec<ghostscope_protocol::BacktraceUnwindRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbols: Option<SymbolTable>,
    // Accepted on input only, for version 4.
    #[serde(skip_serializing)]
    display_ranges: Option<Vec<ghostscope_dwarf::PreparedDisplayRange>>,
}

/// The file used for replay stays open from identity verification through attach.
pub(super) struct VerifiedModule {
    path: String,
    file: File,
}

impl VerifiedModule {
    pub fn path(&self) -> &str {
        &self.path
    }
    pub fn file(&self) -> &File {
        &self.file
    }
}

impl Module {
    pub fn capture(path: String) -> Result<Self> {
        let (probe, mut file) = ModuleProbe::open_with_file(&path)?;
        let sha256 = fingerprint(&mut file)?;
        let cookie = probe.cookie();
        Ok(Self {
            path,
            sha256,
            cookie,
            unwind_rows: Vec::new(),
            symbols: Some(SymbolTable::default()),
            display_ranges: None,
        })
    }

    pub fn open_verified(&self, path: &str) -> Result<VerifiedModule> {
        let (probe, mut file) = ModuleProbe::open_with_file(path)
            .with_context(|| format!("cannot open bundle module {path}"))?;
        ensure!(
            fingerprint(&mut file)? == self.sha256,
            "bundle module identity mismatch (SHA-256): {path}; prepare it again"
        );
        ensure!(probe.cookie() == self.cookie,
            "bundle module cookie mismatch: {path}; targets without a build ID must retain their file identity");
        Ok(VerifiedModule {
            path: path.to_owned(),
            file,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Probe {
    pub module: usize,
    pub function_name: Option<String>,
    pub function_address: u64,
    pub uprobe_offset: u64,
    pub ebpf_bytecode: Vec<u8>,
    ebpf_function_name: String,
    pub assigned_trace_id: u32,
    trace_context: ghostscope_protocol::TraceContext,
    resolved_address_index: Option<NonZeroUsize>,
    pub backtrace: Option<BacktraceProbe>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BacktraceProbe {
    /// Retain compiler order: bytecode uses indexes into the combined row array.
    modules: Vec<usize>,
    /// The compiler's single-module fallback has no module-range map.
    local_rows: Vec<ghostscope_protocol::BacktraceUnwindRow>,
    tail_call_program: Option<String>,
}

impl BacktraceProbe {
    fn capture(config: BacktraceConfig, modules: &mut [Module]) -> Result<Self> {
        let mut indices = Vec::new();
        let local_rows = match config.rows {
            UnwindRows::Local(rows) => rows,
            UnwindRows::Modules(by_module) => {
                for (cookie, rows) in by_module.iter() {
                    let index = modules
                        .iter()
                        .position(|module| module.cookie == cookie)
                        .context("backtrace module was not prepared")?;
                    let saved = &mut modules[index].unwind_rows;
                    ensure!(
                        saved.is_empty() || saved == rows,
                        "inconsistent compiled backtrace rows"
                    );
                    if saved.is_empty() {
                        saved.extend_from_slice(rows);
                    }
                    indices.push(index);
                }
                Vec::new()
            }
        };
        Ok(Self {
            local_rows,
            modules: indices,
            tail_call_program: config
                .tail_call_program
                .map(|program| program.step_program_name),
        })
    }

    fn resolve(self, modules: &[Module]) -> Result<BacktraceConfig> {
        let mut rows = self.local_rows;
        let mut ranges = Vec::with_capacity(self.modules.len());
        for index in self.modules {
            let module = modules
                .get(index)
                .context("invalid backtrace module index in bundle")?;
            let row_start = u32::try_from(rows.len())?;
            rows.extend_from_slice(&module.unwind_rows);
            ranges.push((
                module.cookie,
                ghostscope_protocol::BacktraceModuleRowRange {
                    row_start,
                    row_end: u32::try_from(rows.len())?,
                },
            ));
        }
        Ok(BacktraceConfig {
            // Replay already has the display tables saved by the producer.
            needs_symbol_preparation: false,
            rows: UnwindRows::new(rows, ranges)?,
            tail_call_program: self.tail_call_program.map(|step_program_name| {
                ghostscope_compiler::ebpf::context::BacktraceTailCallProgram { step_program_name }
            }),
        })
    }
}

impl Bundle {
    pub fn from_compilation(
        mut modules: Vec<Module>,
        script: String,
        ebpf: EbpfConfig,
        value_adapter: ValueAdapterConfig,
        compilation: CompilationResult,
    ) -> Result<Self> {
        if !compilation.failed_targets.is_empty() {
            use std::fmt::Write as _;
            let mut message =
                String::from("prepare refuses a partially compiled script. Failed targets:");
            for failed in &compilation.failed_targets {
                write!(message, "\n  - {failed}")?;
            }
            anyhow::bail!(message);
        }
        ensure!(!compilation.uprobe_configs.is_empty(), "no probes compiled");
        let probes = compilation
            .uprobe_configs
            .into_iter()
            .map(|config| {
                let backtrace = config
                    .backtrace
                    .map(|config| BacktraceProbe::capture(config, &mut modules))
                    .transpose()?;
                let module = modules
                    .iter()
                    .position(|module| module.path == config.binary_path)
                    .with_context(|| {
                        format!("probe module was not prepared: {}", config.binary_path)
                    })?;
                Ok(Probe {
                    module,
                    function_name: config.function_name,
                    function_address: config.function_address,
                    uprobe_offset: config
                        .uprobe_offset
                        .context("probe has no attachment offset")?
                        .get(),
                    ebpf_bytecode: config.ebpf_bytecode,
                    ebpf_function_name: config.ebpf_function_name,
                    assigned_trace_id: config.assigned_trace_id.get(),
                    trace_context: config.trace_context,
                    resolved_address_index: config.resolved_address_index,
                    backtrace,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let bundle = Self {
            format_version: FORMAT_VERSION,
            ghostscope_version: env!("CARGO_PKG_VERSION").into(),
            architecture: std::env::consts::ARCH.into(),
            modules,
            script,
            ebpf,
            value_adapter,
            probes,
        };
        bundle.validate()?;
        Ok(bundle)
    }

    pub fn read(path: &Path) -> Result<Self> {
        let bundle = Self::read_for_inspection(path)?;
        bundle.validate_compatibility()?;
        Ok(bundle)
    }

    /// Inspection validates the artifact but needs neither matching runtime nor target files.
    pub fn read_for_inspection(path: &Path) -> Result<Self> {
        let file = open_regular_file(path)
            .with_context(|| format!("cannot open bundle {}", path.display()))?;
        ensure!(
            file.metadata()?.len() <= MAX_BUNDLE_BYTES,
            "bundle exceeds 64 MiB limit"
        );
        let mut bytes = Vec::new();
        file.take(MAX_BUNDLE_BYTES + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= MAX_BUNDLE_BYTES,
            "bundle exceeds 64 MiB limit"
        );
        // Avoid scanning all bytecode and display ranges twice on a normal load.
        // An incompatible schema can fail before we decode its version field.
        let mut bundle: Self = match serde_json::from_slice(&bytes) {
            Ok(bundle) => bundle,
            Err(error) => {
                #[derive(Deserialize)]
                struct Version {
                    format_version: u32,
                }
                if let Ok(version) = serde_json::from_slice::<Version>(&bytes) {
                    validate_format_version(version.format_version)?;
                }
                return Err(error).context("invalid trace bundle");
            }
        };
        validate_format_version(bundle.format_version)?;
        if bundle.format_version < FORMAT_VERSION {
            for module in &mut bundle.modules {
                ensure!(
                    module.symbols.is_none(),
                    "unexpected indexed symbols in legacy bundle"
                );
                let ranges = module
                    .display_ranges
                    .take()
                    .context("missing legacy display ranges")?;
                ensure!(
                    ranges.len() <= MAX_DISPLAY_RANGES,
                    "bundle symbol range limit exceeded"
                );
                module.symbols = Some(SymbolTable::from_legacy(ranges));
            }
        }
        bundle.validate_structure()?;
        Ok(bundle)
    }

    fn validate(&self) -> Result<()> {
        self.validate_structure()?;
        self.validate_compatibility()
    }

    fn validate_compatibility(&self) -> Result<()> {
        ensure!(
            self.ghostscope_version == env!("CARGO_PKG_VERSION"),
            "bundle GhostScope version mismatch; prepare it again"
        );
        ensure!(
            self.architecture == std::env::consts::ARCH,
            "bundle architecture mismatch"
        );
        Ok(())
    }

    fn validate_structure(&self) -> Result<()> {
        self.ebpf.validate("trace bundle")?;
        self.value_adapter.validate("trace bundle")?;
        validate_format_version(self.format_version)?;
        ensure!(!self.probes.is_empty(), "bundle contains no probes");
        ensure!(
            !self.modules.is_empty() && self.modules.len() <= MAX_MODULES,
            "bundle must contain 1..={MAX_MODULES} modules"
        );
        let mut paths = std::collections::HashSet::new();
        let mut cookies = std::collections::HashSet::new();
        for module in &self.modules {
            validate_unwind_rows(
                &module.unwind_rows,
                self.ebpf.backtrace_unwind_rows_max_entries,
            )?;
            ensure!(
                module.display_ranges.is_none(),
                "unexpected legacy display ranges"
            );
            module
                .symbols
                .as_ref()
                .context("missing bundle symbol table")?
                .validate()?;
            ensure!(
                !module.path.is_empty() && paths.insert(&module.path),
                "empty or duplicate module path in bundle"
            );
            ensure!(
                cookies.insert(module.cookie),
                "duplicate module cookie in bundle: {}",
                module.path
            );
        }
        let mut ids = std::collections::HashSet::new();
        for probe in &self.probes {
            if let Some(backtrace) = &probe.backtrace {
                ensure!(
                    backtrace.modules.is_empty() || backtrace.local_rows.is_empty(),
                    "bundle mixes local and module backtrace rows"
                );
                validate_unwind_rows(
                    &backtrace.local_rows,
                    self.ebpf.backtrace_unwind_rows_max_entries,
                )?;
                let mut row_modules = std::collections::HashSet::new();
                let mut row_count = backtrace.local_rows.len();
                for index in &backtrace.modules {
                    let module = self
                        .modules
                        .get(*index)
                        .context("invalid backtrace module index in bundle")?;
                    ensure!(
                        row_modules.insert(index),
                        "duplicate backtrace module index in bundle"
                    );
                    ensure!(
                        !module.unwind_rows.is_empty(),
                        "empty backtrace module rows in bundle"
                    );
                    row_count += module.unwind_rows.len();
                }
                ensure!(
                    row_count <= self.ebpf.backtrace_unwind_rows_max_entries as usize,
                    "bundle backtrace rows exceed map capacity"
                );
                if let Some(name) = &backtrace.tail_call_program {
                    ensure!(
                        !name.is_empty() && !name.contains('\0'),
                        "invalid backtrace tail-call program name"
                    );
                }
            }
            ensure!(
                probe.module < self.modules.len(),
                "invalid probe module index in bundle"
            );
            ensure!(
                ids.insert(probe.assigned_trace_id),
                "duplicate trace ID in bundle"
            );
            ensure!(
                TraceId::new(probe.assigned_trace_id).is_some(),
                "invalid trace ID in bundle"
            );
            ensure!(
                probe.ebpf_bytecode.starts_with(b"\x7fELF"),
                "probe bytecode is not ELF"
            );
        }
        Ok(())
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        {
            let mut writer = BufWriter::new(file.as_file_mut());
            serde_json::to_writer(&mut writer, self)?;
            writer.flush()?;
        }
        ensure!(
            file.as_file().metadata()?.len() <= MAX_BUNDLE_BYTES,
            "bundle exceeds 64 MiB limit"
        );
        file.flush()?;
        file.as_file().sync_all()?;
        // The serializer has no matching nesting limit. Do not publish a file
        // whose type context the bounded reader cannot deserialize.
        Self::read(file.path()).context("prepared context exceeds bundle decoding limits")?;
        file.persist_noclobber(path).with_context(|| {
            format!(
                "cannot create {}; existing bundles are not overwritten",
                path.display()
            )
        })?;
        Ok(())
    }

    pub fn resolve_module_paths(
        &self,
        primary: Option<&str>,
        overrides: &[String],
    ) -> Result<Vec<String>> {
        let mut paths: Vec<String> = self
            .modules
            .iter()
            .map(|module| module.path.clone())
            .collect();
        let mut changed = std::collections::HashSet::new();
        if let Some(primary) = primary {
            paths[0] = primary.to_owned();
            changed.insert(0);
        }
        for item in overrides {
            let (selector, path) = item
                .split_once('=')
                .context("--module-path expects MODULE=PATH")?;
            ensure!(
                !selector.is_empty() && !path.is_empty(),
                "--module-path expects nonempty MODULE=PATH"
            );
            let matches: Vec<usize> = self
                .modules
                .iter()
                .enumerate()
                .filter(|(_, module)| Path::new(&module.path).ends_with(selector))
                .map(|(index, _)| index)
                .collect();
            let [index] = matches.as_slice() else {
                anyhow::bail!("module selector '{selector}' must match exactly one bundle module (matched {})", matches.len());
            };
            ensure!(
                changed.insert(*index),
                "module path specified more than once: {selector}"
            );
            paths[*index] = path.to_owned();
        }
        paths
            .into_iter()
            .map(|path| {
                let path = std::fs::canonicalize(&path)
                    .with_context(|| format!("cannot resolve bundle module {path}"))?;
                Ok(ghostscope_process::module_probe::module_path_str(&path)?.to_owned())
            })
            .collect()
    }

    pub fn into_compilation(
        self,
        modules: &[VerifiedModule],
        pid: Option<u32>,
    ) -> Result<CompilationResult> {
        let configs: Vec<_> = self
            .probes
            .into_iter()
            .map(|probe| {
                let module = modules
                    .get(probe.module)
                    .context("missing verified probe module")?;
                let offset = FileOffset::from_file(&module.file, probe.function_address)
                    .context("probe address has no file-backed byte")?;
                ensure!(
                    offset.get() == probe.uprobe_offset,
                    "bundle probe offset mismatch for PC {:#x}",
                    probe.function_address
                );
                let backtrace = probe
                    .backtrace
                    .map(|saved| saved.resolve(&self.modules))
                    .transpose()?;
                Ok(UProbeConfig {
                    trace_pattern: TracePattern::Address(probe.function_address),
                    binary_path: module.path.clone(),
                    function_name: probe.function_name,
                    function_address: probe.function_address,
                    uprobe_offset: Some(offset),
                    target_pid: pid,
                    ebpf_bytecode: probe.ebpf_bytecode,
                    ebpf_function_name: probe.ebpf_function_name,
                    assigned_trace_id: TraceId::new(probe.assigned_trace_id)
                        .context("invalid trace ID in bundle")?,
                    trace_context: probe.trace_context,
                    backtrace,
                    resolved_address_index: probe.resolved_address_index,
                })
            })
            .collect::<Result<_>>()?;
        Ok(CompilationResult {
            trace_count: configs.len(),
            target_info: modules
                .iter()
                .map(VerifiedModule::path)
                .collect::<Vec<_>>()
                .join(", "),
            failed_targets: Vec::new(),
            next_available_trace_id: configs
                .iter()
                .map(|p| p.assigned_trace_id.next_cursor())
                .max()
                .unwrap_or(0),
            uprobe_configs: configs,
        })
    }
}

fn validate_format_version(version: u32) -> Result<()> {
    ensure!(
        matches!(version, MIN_FORMAT_VERSION..=FORMAT_VERSION),
        "unsupported bundle format version; prepare it again"
    );
    Ok(())
}

fn validate_unwind_rows(rows: &[ghostscope_protocol::BacktraceUnwindRow], max: u32) -> Result<()> {
    ensure!(
        rows.len() <= max as usize,
        "bundle backtrace rows exceed map capacity"
    );
    let mut previous_start = 0;
    for row in rows {
        ensure!(
            row.pc_start < row.pc_end && row.pc_start >= previous_start,
            "invalid or unsorted bundle backtrace rows"
        );
        ensure!(
            row.reserved == [0; 2],
            "invalid reserved backtrace row bytes"
        );
        previous_start = row.pc_start;
    }
    Ok(())
}

pub(super) fn fingerprint(file: &mut File) -> Result<[u8; 32]> {
    file.seek(SeekFrom::Start(0))?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    Ok(hash.finalize().into())
}

/// Opening a FIFO/device must not block an offline identity check.
pub(super) fn open_regular_file(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "expected a regular file: {}",
        path.display()
    );
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_module_keeps_the_original_inode_after_replacement() -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("module");
        std::fs::write(&path, b"module without a build ID")?;
        let name = path.to_str().unwrap();
        let module = Module::capture(name.to_owned())?;
        let verified = module.open_verified(name)?;
        std::fs::rename(&path, dir.path().join("original"))?;
        std::fs::write(&path, b"module without a build ID")?;
        assert_ne!(verified.file().metadata()?.ino(), path.metadata()?.ino());
        assert!(module
            .open_verified(name)
            .err()
            .unwrap()
            .to_string()
            .contains("cookie mismatch"));
        Ok(())
    }

    #[test]
    fn module_overrides_are_unique_and_probes_keep_their_module() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let replacement = directory.path().join("replacement.so");
        std::fs::write(&replacement, b"test")?;
        use std::os::unix::fs::FileExt;
        let file = File::open(std::env::current_exe()?)?;
        let mut entry = [0; 8];
        file.read_exact_at(&mut entry, 24)?; // ELF64 e_entry
        let pc = u64::from_le_bytes(entry);
        let offset = FileOffset::from_file(&file, pc).context("test executable entry point")?;
        let mut bundle = Bundle {
            format_version: FORMAT_VERSION,
            ghostscope_version: env!("CARGO_PKG_VERSION").into(),
            architecture: std::env::consts::ARCH.into(),
            modules: ["/old/one/lib.so", "/old/two/lib.so"]
                .into_iter()
                .enumerate()
                .map(|(index, path)| Module {
                    path: path.into(),
                    sha256: [0; 32],
                    cookie: index as u64,
                    unwind_rows: Vec::new(),
                    symbols: Some(SymbolTable::default()),
                    display_ranges: None,
                })
                .collect(),
            script: String::new(),
            ebpf: EbpfConfig::default(),
            value_adapter: ValueAdapterConfig::default(),
            probes: (0..2)
                .map(|index| Probe {
                    module: index,
                    function_name: None,
                    function_address: pc,
                    uprobe_offset: offset.get(),
                    ebpf_bytecode: b"\x7fELF".to_vec(),
                    ebpf_function_name: "probe".into(),
                    assigned_trace_id: index as u32,
                    trace_context: Default::default(),
                    resolved_address_index: None,
                    backtrace: None,
                })
                .collect(),
        };
        bundle.validate()?;
        for (selector, expected) in [
            ("lib.so", "matched 2"),
            ("missing.so", "matched 0"),
            ("=", "nonempty"),
            ("no-assignment", "expects MODULE=PATH"),
        ] {
            let item = if selector.contains('=') || selector == "no-assignment" {
                selector.to_owned()
            } else {
                format!("{selector}={}", replacement.display())
            };
            assert!(bundle
                .resolve_module_paths(None, &[item])
                .unwrap_err()
                .to_string()
                .contains(expected));
        }
        let path = replacement.to_str().unwrap();
        let extra = format!("two/lib.so={path}");
        assert!(bundle
            .resolve_module_paths(Some(path), &[extra.clone(), extra.clone()])
            .unwrap_err()
            .to_string()
            .contains("more than once"));
        assert!(bundle
            .resolve_module_paths(Some(path), &[format!("one/lib.so={path}")])
            .unwrap_err()
            .to_string()
            .contains("more than once"));
        assert_eq!(
            bundle.resolve_module_paths(Some(path), &[extra])?,
            vec![path, path]
        );
        bundle.probes[1].module = 2;
        assert!(bundle
            .validate()
            .unwrap_err()
            .to_string()
            .contains("module index"));
        bundle.probes[1].module = 1;
        let result = bundle.into_compilation(
            &[
                VerifiedModule {
                    path: "/new/main".into(),
                    file: file.try_clone()?,
                },
                VerifiedModule {
                    path: "/new/library".into(),
                    file,
                },
            ],
            Some(123),
        )?;
        assert_eq!(result.uprobe_configs[0].function_address, pc);
        assert_eq!(result.uprobe_configs[0].uprobe_offset, Some(offset));
        assert_eq!(result.uprobe_configs[0].binary_path, "/new/main");
        assert_eq!(result.uprobe_configs[1].binary_path, "/new/library");
        assert!(result
            .uprobe_configs
            .iter()
            .all(|config| config.target_pid == Some(123)));
        Ok(())
    }

    #[test]
    fn oversized_bundle_is_rejected_before_json_decoding() -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        file.as_file().set_len(MAX_BUNDLE_BYTES + 1)?;
        assert!(Bundle::read(file.path())
            .unwrap_err()
            .to_string()
            .contains("64 MiB"));
        Ok(())
    }

    #[test]
    fn incompatible_schema_reports_the_version_error() -> Result<()> {
        let mut file = tempfile::NamedTempFile::new()?;
        file.write_all(br#"{"format_version":1,"old_field":[]}"#)?;
        assert!(Bundle::read(file.path())
            .unwrap_err()
            .to_string()
            .contains("unsupported bundle format version"));
        Ok(())
    }

    #[test]
    fn incomplete_bundle_is_rejected() -> Result<()> {
        let mut file = tempfile::NamedTempFile::new()?;
        file.write_all(b"{\"format_version\":1,")?;
        assert!(Bundle::read(file.path())
            .unwrap_err()
            .to_string()
            .contains("invalid trace bundle"));
        Ok(())
    }

    #[test]
    fn unreadable_type_context_is_not_published() -> Result<()> {
        use ghostscope_protocol::TypeInfo;
        let mut ty = TypeInfo::UnknownType {
            name: "deep".into(),
        };
        for _ in 0..128 {
            ty = TypeInfo::PointerType {
                target_type: Box::new(ty),
                size: 8,
            };
        }
        let mut context = ghostscope_protocol::TraceContext::new();
        context.add_type(ty)?;
        let bundle = Bundle {
            format_version: FORMAT_VERSION,
            ghostscope_version: env!("CARGO_PKG_VERSION").into(),
            architecture: std::env::consts::ARCH.into(),
            modules: vec![Module {
                path: "unused".into(),
                sha256: [0; 32],
                unwind_rows: Vec::new(),
                symbols: Some(SymbolTable::default()),
                display_ranges: None,
                cookie: 1,
            }],
            script: String::new(),
            ebpf: EbpfConfig::default(),
            value_adapter: ValueAdapterConfig::default(),
            probes: vec![Probe {
                module: 0,
                function_name: None,
                function_address: 1,
                uprobe_offset: 1,
                ebpf_bytecode: b"\x7fELF".to_vec(),
                ebpf_function_name: "probe".into(),
                assigned_trace_id: 1,
                trace_context: context,
                resolved_address_index: None,
                backtrace: None,
            }],
        };
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("trace.gsb");
        assert!(bundle.write(&path).is_err());
        assert!(!path.exists());
        assert_eq!(directory.path().read_dir()?.count(), 0);
        Ok(())
    }
}
