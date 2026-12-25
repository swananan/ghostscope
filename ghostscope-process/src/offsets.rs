use crate::module_probe::ModuleProbe;
use crate::proc_maps::{
    normalize_mapped_module_path, read_proc_maps, should_skip_mapped_module_path, visit_proc_maps,
    ModuleIdentity, OwnedProcMapEntry,
};
use anyhow::Result;
use object::{Object, ObjectSection, ObjectSegment};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::ops::ControlFlow;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, RwLock};

/// The current `(pid, module cookie)` map cannot identify separate loads of one ELF.
#[derive(Debug)]
pub struct MultipleLoadInstances {
    pub pid: u32,
    pub module_path: String,
    pub count: usize,
}

impl std::fmt::Display for MultipleLoadInstances {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "multiple load instances are not supported: PID {} has {} incompatible load biases for {}",
            self.pid, self.count, self.module_path
        )
    }
}

impl std::error::Error for MultipleLoadInstances {}

/// Per-module section offsets (runtime bias) computed from /proc/PID/maps
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SectionOffsets {
    pub text: u64,
    pub rodata: u64,
    pub data: u64,
    pub bss: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PidOffsetsEntry {
    pub module_path: String,
    pub cookie: u64,
    pub offsets: SectionOffsets,
    pub base: u64,
    pub size: u64,
}

/// ProcessManager for precomputing and caching ASLR section offsets.
#[derive(Debug)]
pub struct ProcessManager {
    module_cache: HashMap<String, Vec<CachedEntry>>,
    prefilled_modules: HashSet<String>,
    pid_cache: HashMap<u32, Vec<PidOffsetsEntry>>,
    prefilled_pids: HashSet<u32>,
    runtime_pid_aliases: HashMap<u32, u32>,
    render_pid_cache: HashMap<u32, Arc<[PidOffsetsEntry]>>,
    render_snapshot: ProcessManagerSnapshotReader,
    render_generation: u64,
}

/// Immutable process-module state used by backtrace rendering.
///
/// The mutable manager can spend noticeable time reading `/proc` and probing
/// ELF files. Renderers consume this separately published view so that work
/// never forces an event to fall back to an empty module map.
#[derive(Debug, Default)]
pub struct ProcessManagerSnapshot {
    generation: u64,
    pid_cache: HashMap<u32, Arc<[PidOffsetsEntry]>>,
    runtime_pid_aliases: HashMap<u32, u32>,
}

impl ProcessManagerSnapshot {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn cached_offsets_with_paths_for_pid(&self, pid: u32) -> Option<&[PidOffsetsEntry]> {
        self.pid_cache.get(&pid).map(|entries| entries.as_ref())
    }

    pub fn resolve_runtime_proc_pid(&self, runtime_pid: u32) -> Option<u32> {
        self.runtime_pid_aliases.get(&runtime_pid).copied()
    }

    pub fn candidate_proc_pids_for_runtime_pid(
        &self,
        runtime_pid: u32,
        proc_pid_hint: Option<u32>,
    ) -> Vec<u32> {
        let mut pids = Vec::with_capacity(3);
        push_unique_pid(&mut pids, proc_pid_hint);
        push_unique_pid(&mut pids, self.resolve_runtime_proc_pid(runtime_pid));
        push_unique_pid(&mut pids, Some(runtime_pid));
        pids
    }
}

/// Cheap reader for the most recently published immutable process-module view.
#[derive(Debug, Clone)]
pub struct ProcessManagerSnapshotReader {
    current: Arc<RwLock<Arc<ProcessManagerSnapshot>>>,
}

impl Default for ProcessManagerSnapshotReader {
    fn default() -> Self {
        Self {
            current: Arc::new(RwLock::new(Arc::new(ProcessManagerSnapshot::default()))),
        }
    }
}

impl ProcessManagerSnapshotReader {
    pub fn load(&self) -> Arc<ProcessManagerSnapshot> {
        let snapshot = self
            .current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(&snapshot)
    }

    fn publish(&self, snapshot: ProcessManagerSnapshot) {
        let mut current = self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *current = Arc::new(snapshot);
    }
}

impl Default for ProcessManager {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
struct CachedEntry {
    pid: u32,
    cookie: u64,
    offsets: SectionOffsets,
    base: u64,
    size: u64,
    /// Full executable mapping identity for the last successful cookie check.
    executable_maps: Vec<OwnedProcMapEntry>,
}

#[derive(Debug, Clone, Default)]
struct ModuleMapSummary {
    candidates: Vec<(u64, u64)>,
    executable_candidates: Vec<(u64, u64)>,
    min_start: Option<u64>,
    max_end: Option<u64>,
}

impl ModuleMapSummary {
    fn observe(&mut self, entry: &OwnedProcMapEntry) {
        self.min_start = Some(self.min_start.map_or(entry.start, |v| v.min(entry.start)));
        self.max_end = Some(self.max_end.map_or(entry.end, |v| v.max(entry.end)));
        self.candidates.push((entry.offset, entry.start));
        if entry.executable() {
            self.executable_candidates.push((entry.offset, entry.start));
        }
    }

    fn base(&self) -> u64 {
        self.min_start.unwrap_or(0)
    }

    fn size(&self) -> u64 {
        let base = self.base();
        self.max_end.unwrap_or(base).saturating_sub(base)
    }

    fn merge(&mut self, other: &Self) {
        self.candidates.extend(other.candidates.iter().copied());
        self.executable_candidates
            .extend(other.executable_candidates.iter().copied());
        if let Some(start) = other.min_start {
            self.min_start = Some(self.min_start.map_or(start, |v| v.min(start)));
        }
        if let Some(end) = other.max_end {
            self.max_end = Some(self.max_end.map_or(end, |v| v.max(end)));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ModuleMapIdentityKey {
    dev_major: u64,
    dev_minor: u64,
    inode: u64,
}

impl ModuleMapIdentityKey {
    fn from_entry(entry: &OwnedProcMapEntry) -> Self {
        Self {
            dev_major: entry.dev_major,
            dev_minor: entry.dev_minor,
            inode: entry.inode,
        }
    }

    fn from_metadata(meta: &fs::Metadata) -> Self {
        let dev = meta.dev() as libc::dev_t;
        Self {
            dev_major: libc::major(dev) as u64,
            dev_minor: libc::minor(dev) as u64,
            inode: meta.ino(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct ModulePathSummaries {
    by_identity: BTreeMap<ModuleMapIdentityKey, ModuleMapSummary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModulePathLookupError {
    MetadataUnavailable,
    NotRegularFile,
    IdentityMismatch,
}

impl ModulePathSummaries {
    fn observe(&mut self, entry: &OwnedProcMapEntry) {
        self.by_identity
            .entry(ModuleMapIdentityKey::from_entry(entry))
            .or_default()
            .observe(entry);
    }

    fn summary_for_inode(&self, inode: u64) -> Option<ModuleMapSummary> {
        let mut matches = self
            .by_identity
            .iter()
            .filter(|(key, _)| key.inode == inode)
            .map(|(_, summary)| summary);
        let mut merged = matches.next()?.clone();
        for summary in matches {
            merged.merge(summary);
        }
        Some(merged)
    }

    fn summary_for_regular_path(
        &self,
        module_path: &str,
    ) -> Result<ModuleMapSummary, ModulePathLookupError> {
        match fs::metadata(module_path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(ModulePathLookupError::NotRegularFile);
                }

                self.by_identity
                    .get(&ModuleMapIdentityKey::from_metadata(&meta))
                    .cloned()
                    // overlayfs compatibility: within the same normalized path bucket, the mapped
                    // file can keep the same inode while reporting a different device number.
                    .or_else(|| self.summary_for_inode(meta.ino()))
                    .ok_or(ModulePathLookupError::IdentityMismatch)
            }
            Err(_) => Err(ModulePathLookupError::MetadataUnavailable),
        }
    }

    fn merged_summary(&self) -> Option<ModuleMapSummary> {
        let mut merged = ModuleMapSummary::default();
        for summary in self.by_identity.values() {
            merged.merge(summary);
        }
        (!merged.candidates.is_empty()).then_some(merged)
    }
}

impl ProcessManager {
    pub fn new() -> Self {
        Self {
            module_cache: HashMap::new(),
            prefilled_modules: HashSet::new(),
            pid_cache: HashMap::new(),
            prefilled_pids: HashSet::new(),
            runtime_pid_aliases: HashMap::new(),
            render_pid_cache: HashMap::new(),
            render_snapshot: ProcessManagerSnapshotReader::default(),
            render_generation: 0,
        }
    }

    pub fn snapshot_reader(&self) -> ProcessManagerSnapshotReader {
        self.render_snapshot.clone()
    }

    /// Private working copy for discovery that may outlive its caller's deadline.
    /// It shares neither mutable caches nor snapshot publication with this manager.
    pub fn fork_for_runtime_discovery(&self) -> Self {
        Self {
            module_cache: self.module_cache.clone(),
            prefilled_modules: self.prefilled_modules.clone(),
            pid_cache: self.pid_cache.clone(),
            prefilled_pids: self.prefilled_pids.clone(),
            runtime_pid_aliases: self.runtime_pid_aliases.clone(),
            ..Self::new()
        }
    }

    /// Apply discovery only if sysmon has not replaced this PID's mapping meanwhile.
    pub fn apply_runtime_pid_snapshot(
        &mut self,
        pid: u32,
        before: Option<&[PidOffsetsEntry]>,
        after: &[PidOffsetsEntry],
    ) -> bool {
        if self.cached_offsets_with_paths_for_pid(pid) != before {
            return false;
        }
        self.pid_cache.insert(pid, after.to_vec());
        self.prefilled_pids.insert(pid);
        self.publish_render_pid_snapshot(pid);
        true
    }

    /// Retain the ELF mapping after validating the opened descriptor against /proc.
    pub fn probe_runtime_module(pid: u32, entry: &PidOffsetsEntry) -> Result<ModuleProbe> {
        let maps = read_proc_maps(pid)?;
        let probe = ModuleProbe::open(&entry.module_path)?;
        let opened = ModuleMapIdentityKey::from_metadata(probe.metadata());
        let matches = maps
            .iter()
            .any(|mapped| runtime_module_matches_map(pid, entry, &opened, mapped));
        anyhow::ensure!(
            matches && probe.cookie() == entry.cookie,
            "runtime module identity changed while opening {}: opened {:?}, \
             mapping_match={}, expected_cookie={:#x}, opened_cookie={:#x}",
            entry.module_path,
            opened,
            matches,
            entry.cookie,
            probe.cookie()
        );
        Ok(probe)
    }

    fn publish_render_snapshot(&mut self) {
        self.render_generation = self.render_generation.wrapping_add(1);
        self.render_snapshot.publish(ProcessManagerSnapshot {
            generation: self.render_generation,
            pid_cache: self.render_pid_cache.clone(),
            runtime_pid_aliases: self.runtime_pid_aliases.clone(),
        });
    }

    fn publish_render_pid_snapshot(&mut self, pid: u32) {
        match self.pid_cache.get(&pid) {
            Some(entries)
                if self
                    .render_pid_cache
                    .get(&pid)
                    .is_some_and(|published| published.as_ref() == entries.as_slice()) =>
            {
                return;
            }
            Some(entries) => {
                self.render_pid_cache
                    .insert(pid, Arc::from(entries.clone()));
            }
            None if self.render_pid_cache.remove(&pid).is_none() => return,
            None => {}
        }
        self.publish_render_snapshot();
    }

    pub fn ensure_prefill_module(&mut self, module_path: &str) -> Result<usize> {
        self.prefill_module(module_path, |error| Err(error.into()))
    }

    fn prefill_module(
        &mut self,
        module_path: &str,
        mut reject_pid: impl FnMut(MultipleLoadInstances) -> Result<()>,
    ) -> Result<usize> {
        if self.prefilled_modules.contains(module_path) {
            return Ok(0);
        }
        let mut pids: BTreeSet<u32> = BTreeSet::new();

        // 1) Fast path for executable targets: compare /proc/*/exe dev+ino
        let (t_dev, t_ino) = if let Ok(meta) = fs::metadata(module_path) {
            (Some(meta.dev()), Some(meta.ino()))
        } else {
            (None, None)
        };
        if let (Some(dev), Some(ino)) = (t_dev, t_ino) {
            if let Ok(dir) = fs::read_dir("/proc") {
                for ent in dir.flatten() {
                    let fname = ent.file_name();
                    if let Ok(pid) = fname.to_string_lossy().parse::<u32>() {
                        let exe_path = format!("/proc/{pid}/exe");
                        if is_same_executable_as_current(pid) {
                            continue; // never treat ghostscope itself as a target process
                        }
                        if let Ok(st) = fs::metadata(&exe_path) {
                            if st.dev() == dev && st.ino() == ino {
                                pids.insert(pid);
                            }
                        }
                    }
                }
            }
        }

        // 2) Shared libraries/modules: scan /proc/<pid>/maps for executable matches.
        let target = ModuleIdentity::from_path(Path::new(module_path));
        if let Ok(dir) = fs::read_dir("/proc") {
            for ent in dir.flatten() {
                let fname = ent.file_name();
                if let Ok(pid) = fname.to_string_lossy().parse::<u32>() {
                    if is_same_executable_as_current(pid) {
                        continue; // skip our own processes even if they mmap the target for reading
                    }
                    let mut hit = false;
                    if visit_proc_maps(pid, |entry| {
                        if !entry.executable() {
                            return ControlFlow::Continue(());
                        }
                        if target.matches(&entry) {
                            hit = true;
                            return ControlFlow::Break(());
                        }
                        ControlFlow::Continue(())
                    })
                    .is_ok()
                        && hit
                    {
                        pids.insert(pid);
                    }
                }
            }
        }
        let mut cached = Vec::new();
        let mut rejected_any = false;
        // Intentionally keep PID list silent to avoid noisy logs in normal runs
        for pid in pids {
            match self.compute_section_offsets_for_process_with_retry(
                pid,
                module_path,
                3,
                std::time::Duration::from_millis(75),
            ) {
                Ok(entry) => cached.push(entry),
                Err(e) if e.is::<MultipleLoadInstances>() => {
                    self.forget_pid(pid);
                    self.prefilled_modules.remove(module_path);
                    rejected_any = true;
                    if let Err(error) = reject_pid(
                        e.downcast::<MultipleLoadInstances>()
                            .expect("error type matched above"),
                    ) {
                        self.module_cache.remove(module_path);
                        return Err(error);
                    }
                }
                Err(e) => tracing::debug!(
                    "ProcessManager: skip pid {} for module {} (offsets failed: {})",
                    pid,
                    module_path,
                    e
                ),
            }
        }
        let new_count = cached.len();
        self.module_cache.insert(module_path.to_string(), cached);
        if !rejected_any {
            self.prefilled_modules.insert(module_path.to_string());
        }
        Ok(new_count)
    }

    pub fn cached_offsets_for_module(
        &self,
        module_path: &str,
    ) -> Vec<(u32, u64, SectionOffsets, u64, u64)> {
        self.module_cache
            .get(module_path)
            .map(|v| {
                v.iter()
                    .map(|e| (e.pid, e.cookie, e.offsets, e.base, e.size))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Force-refresh per-module cache (used when late-start targets appear after initial prefill).
    pub fn refresh_prefill_module(&mut self, module_path: &str) -> Result<usize> {
        self.prefilled_modules.remove(module_path);
        self.ensure_prefill_module(module_path)
    }

    /// Reconcile supported PIDs while letting the publisher invalidate rejected ones.
    /// A partial scan never satisfies a later strict setup prefill.
    pub(crate) fn refresh_prefill_module_with_rejections(
        &mut self,
        module_path: &str,
        reject_pid: impl FnMut(MultipleLoadInstances) -> Result<()>,
    ) -> Result<usize> {
        self.prefilled_modules.remove(module_path);
        self.prefill_module(module_path, reject_pid)
    }

    pub fn ensure_prefill_pid(&mut self, pid: u32) -> Result<usize> {
        if self.prefilled_pids.contains(&pid) {
            return Ok(0);
        }
        let maps = read_proc_maps(pid)?;
        let list = match self.collect_pid_offsets(pid, &maps) {
            Ok(list) => list,
            Err(error) => {
                if error.is::<MultipleLoadInstances>() {
                    self.forget_pid(pid);
                }
                return Err(error);
            }
        };
        self.pid_cache.insert(pid, list);
        self.prefilled_pids.insert(pid);
        self.publish_render_pid_snapshot(pid);
        Ok(self.pid_cache.get(&pid).map(|v| v.len()).unwrap_or(0))
    }

    /// Validate one coherent maps snapshot without publishing it as PID prefill.
    /// Target-mode cookie checks reuse this path, but must leave the initial full
    /// PID publication to sysmon rather than marking its work already complete.
    fn collect_pid_offsets(
        &self,
        pid: u32,
        maps: &[OwnedProcMapEntry],
    ) -> Result<Vec<PidOffsetsEntry>> {
        let mut module_summaries: BTreeMap<String, ModulePathSummaries> = BTreeMap::new();
        for entry in maps {
            let Some(path) = entry.path() else {
                continue;
            };
            if should_skip_mapped_module_path(path) {
                continue;
            }
            module_summaries
                .entry(path.to_string())
                .or_default()
                .observe(entry);
        }
        let mut list: Vec<PidOffsetsEntry> = Vec::new();
        for (mapped_path, summaries) in module_summaries {
            let Some((module_path, summary)) =
                accessible_module_path_for_pid(pid, &mapped_path, &summaries)
            else {
                tracing::debug!(
                    "ProcessManager: skip module {} for pid {}: no accessible file matched current maps identity",
                    mapped_path,
                    pid
                );
                continue;
            };
            if summary.executable_candidates.is_empty() {
                // Reading an ELF through mmap does not load it as a runtime module.
                continue;
            }
            match self.compute_section_offsets_from_candidates(
                pid,
                &module_path,
                &summary.candidates,
                &summary.executable_candidates,
                summary.base(),
                summary.size(),
            ) {
                Ok((cookie, off, base, size)) => {
                    // Cookies prefer Build ID. Hard links and separate copies can
                    // therefore collide even when proc maps lists different paths.
                    if list
                        .iter()
                        .any(|entry| entry.cookie == cookie && entry.offsets.text != off.text)
                    {
                        return Err(MultipleLoadInstances {
                            pid,
                            module_path,
                            count: 2,
                        }
                        .into());
                    }
                    list.push(PidOffsetsEntry {
                        module_path,
                        cookie,
                        offsets: off,
                        base,
                        size,
                    });
                }
                Err(e) => {
                    if e.is::<MultipleLoadInstances>() {
                        return Err(e);
                    }
                    tracing::debug!(
                        "ProcessManager: skip module {} for pid {}: {}",
                        module_path,
                        pid,
                        e
                    )
                }
            }
        }
        Ok(list)
    }

    /// Force-refresh per-PID cache (used when exec-time prefill raced with module mapping).
    pub fn refresh_prefill_pid(&mut self, pid: u32) -> Result<usize> {
        self.prefilled_pids.remove(&pid);
        self.pid_cache.remove(&pid);
        let result = self.ensure_prefill_pid(pid);
        if result.is_err() {
            self.publish_render_pid_snapshot(pid);
        }
        result
    }

    /// Refresh only the module mapping that contains one runtime instruction pointer.
    ///
    /// Runtime backtrace recovery calls this instead of rebuilding every module in a
    /// process. The selected `/proc/PID/maps` identity is validated against the file
    /// that is opened for ELF probing, and an overlapping stale cache entry is
    /// replaced so a later mapping can safely reuse the same virtual address range.
    pub fn refresh_module_for_runtime_ip(
        &mut self,
        pid: u32,
        raw_ip: u64,
    ) -> Result<Option<PidOffsetsEntry>> {
        if raw_ip == 0 {
            return Ok(None);
        }

        let maps = read_proc_maps(pid)?;
        let Some(containing) = maps.iter().find(|entry| {
            entry.executable()
                && raw_ip >= entry.start
                && raw_ip < entry.end
                && entry
                    .path()
                    .is_some_and(|path| !should_skip_mapped_module_path(path))
        }) else {
            if self.remove_pid_offsets_containing(pid, raw_ip) {
                self.publish_render_pid_snapshot(pid);
            }
            return Ok(None);
        };
        let Some(mapped_path) = containing.path() else {
            return Ok(None);
        };
        let selected_identity = ModuleMapIdentityKey::from_entry(containing);
        let mut summaries = ModulePathSummaries::default();
        for entry in &maps {
            if entry.path() == Some(mapped_path)
                && ModuleMapIdentityKey::from_entry(entry) == selected_identity
            {
                summaries.observe(entry);
            }
        }
        // The current maps snapshot is authoritative. Remove any cached
        // identity for this address before opening the mapped file so a
        // failure cannot revive an unloaded module through stale cache data.
        let removed_stale_entry = self.remove_pid_offsets_containing(pid, raw_ip);

        let Some((module_path, summary)) =
            accessible_module_path_for_pid(pid, mapped_path, &summaries)
        else {
            if removed_stale_entry {
                self.publish_render_pid_snapshot(pid);
            }
            return Ok(None);
        };
        let computed = self.compute_section_offsets_from_candidates(
            pid,
            &module_path,
            &summary.candidates,
            &summary.executable_candidates,
            summary.base(),
            summary.size(),
        );
        let (cookie, offsets, base, size) = match computed {
            Ok(computed) => computed,
            Err(error) => {
                if error.is::<MultipleLoadInstances>() {
                    self.forget_pid(pid);
                } else if removed_stale_entry {
                    self.publish_render_pid_snapshot(pid);
                }
                return Err(error);
            }
        };
        let entry = PidOffsetsEntry {
            module_path,
            cookie,
            offsets,
            base,
            size,
        };
        if self.pid_cache.get(&pid).is_some_and(|entries| {
            entries
                .iter()
                .any(|existing| existing.cookie == cookie && existing.offsets.text != offsets.text)
        }) {
            self.forget_pid(pid);
            return Err(MultipleLoadInstances {
                pid,
                module_path: entry.module_path,
                count: 2,
            }
            .into());
        }
        self.upsert_pid_offset(pid, entry.clone());
        Ok(Some(entry))
    }

    fn remove_pid_offsets_containing(&mut self, pid: u32, raw_ip: u64) -> bool {
        let Some(entries) = self.pid_cache.get_mut(&pid) else {
            return false;
        };
        let previous_len = entries.len();
        entries
            .retain(|entry| raw_ip < entry.base || raw_ip >= entry.base.saturating_add(entry.size));
        entries.len() != previous_len
    }

    fn upsert_pid_offset(&mut self, pid: u32, entry: PidOffsetsEntry) {
        let entry_end = entry.base.saturating_add(entry.size);
        let entries = self.pid_cache.entry(pid).or_default();
        entries.retain(|existing| {
            let existing_end = existing.base.saturating_add(existing.size);
            let overlaps = entry.base < existing_end && existing.base < entry_end;
            !overlaps && existing.module_path != entry.module_path
        });
        entries.push(entry);
        entries.sort_by_key(|entry| (entry.base, entry.cookie));
        self.prefilled_pids.insert(pid);
        self.publish_render_pid_snapshot(pid);
    }

    fn compute_section_offsets_for_process(
        &self,
        pid: u32,
        module_path: &str,
    ) -> Result<CachedEntry> {
        let mut candidates: Vec<(u64, u64)> = Vec::new();
        let mut executable_candidates = Vec::new();
        let mut maps = Vec::new();
        let mut min_start: Option<u64> = None;
        let mut max_end: Option<u64> = None;
        let target = ModuleIdentity::from_path(Path::new(module_path));
        visit_proc_maps(pid, |entry| {
            maps.push(OwnedProcMapEntry::from(entry));
            if !target.matches(&entry) {
                return ControlFlow::Continue(());
            }
            min_start = Some(min_start.map_or(entry.start, |v| v.min(entry.start)));
            max_end = Some(max_end.map_or(entry.end, |v| v.max(entry.end)));
            candidates.push((entry.offset, entry.start));
            if entry.executable() {
                executable_candidates.push((entry.offset, entry.start));
            }
            ControlFlow::Continue(())
        })?;
        let executable_maps = maps
            .iter()
            .filter(|entry| entry.executable() && entry.path().is_some())
            .cloned()
            .collect::<Vec<_>>();
        let cookie_check_is_current = self
            .module_cache
            .get(module_path)
            .and_then(|entries| entries.iter().find(|entry| entry.pid == pid))
            .is_some_and(|entry| entry.executable_maps == executable_maps);
        if !cookie_check_is_current {
            // An inode-only target scan misses another file with the same Build
            // ID. Check every loaded cookie using the PID-mode identity rules.
            // Reuse successful checks while the executable mappings are stable
            // so periodic target polling does not reparse every ELF every time.
            self.collect_pid_offsets(pid, &maps)?;
        }
        let base = min_start.unwrap_or(0);
        let size = max_end.unwrap_or(base).saturating_sub(base);
        let (cookie, offsets, base, size) = self.compute_section_offsets_from_candidates(
            pid,
            module_path,
            &candidates,
            &executable_candidates,
            base,
            size,
        )?;
        Ok(CachedEntry {
            pid,
            cookie,
            offsets,
            base,
            size,
            executable_maps,
        })
    }

    fn compute_section_offsets_from_candidates(
        &self,
        pid: u32,
        module_path: &str,
        candidates: &[(u64, u64)],
        executable_candidates: &[(u64, u64)],
        base: u64,
        size: u64,
    ) -> Result<(u64, SectionOffsets, u64, u64)> {
        // The traced process shares this kernel's base page size, including on
        // ARM64 kernels configured for 16 or 64 KiB pages.
        // SAFETY: sysconf reads a process-independent kernel parameter.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        anyhow::ensure!(page_size > 0, "failed to determine kernel page size");
        self.compute_section_offsets_with_page_size(
            pid,
            module_path,
            candidates,
            executable_candidates,
            (base, size),
            page_size as u64,
        )
    }

    fn compute_section_offsets_with_page_size(
        &self,
        pid: u32,
        module_path: &str,
        candidates: &[(u64, u64)],
        executable_candidates: &[(u64, u64)],
        image_range: (u64, u64),
        page_size: u64,
    ) -> Result<(u64, SectionOffsets, u64, u64)> {
        anyhow::ensure!(
            page_size.is_power_of_two(),
            "invalid kernel page size {page_size}"
        );
        let (base, size) = image_range;
        let probe = ModuleProbe::open(module_path)?;
        let obj = probe.object()?;
        let page_mask = !(page_size - 1);
        // Only executable mappings establish a loaded image. An ordinary read-only
        // mmap of the ELF (e.g. by a symbol reader) must not create another instance.
        // Intersect across executable segments: two segments can share a file page,
        // so a union would mistake cross-segment matches for additional instances.
        let mut executable_biases: Option<BTreeSet<u64>> = None;
        let mut observed_executable_biases = BTreeSet::new();
        for seg in obj.segments().filter(|seg| {
            matches!(seg.flags(), object::SegmentFlags::Elf { p_flags, .. }
                if p_flags.contains(object::elf::PF_X))
        }) {
            let key = seg.file_range().0 & page_mask;
            let biases: BTreeSet<_> = executable_candidates
                .iter()
                .filter(|(offset, _)| offset & page_mask == key)
                .filter_map(|(_, start)| start.checked_sub(seg.address() & page_mask))
                .collect();
            if biases.is_empty() {
                continue;
            }
            observed_executable_biases.extend(biases.iter().copied());
            executable_biases = Some(match executable_biases {
                None => biases,
                Some(previous) => previous.intersection(&biases).copied().collect(),
            });
        }
        if let Some(biases) = &executable_biases {
            if biases.len() != 1 {
                return Err(MultipleLoadInstances {
                    pid,
                    module_path: module_path.to_string(),
                    // An empty intersection is contradictory evidence, not a
                    // reason to fall back to the first readable mapping. It can
                    // occur when mprotect leaves different executable segments
                    // active in separate instances of the same ELF.
                    count: if biases.is_empty() {
                        observed_executable_biases.len()
                    } else {
                        biases.len()
                    },
                }
                .into());
            }
        }
        let mut seg_bias: Vec<(u64, u64, u64)> = Vec::new();
        for seg in obj.segments() {
            let (file_off, _sz) = seg.file_range();
            let vaddr = seg.address();
            let key = file_off & page_mask;
            if let Some((_, start)) = candidates
                .iter()
                .find(|(fo, _)| (*fo & page_mask) == key)
                .copied()
            {
                // proc maps describes the page containing the start of PT_LOAD,
                // not p_vaddr itself. Both addresses must refer to that page;
                // otherwise an unaligned segment subtracts its in-page offset
                // twice when a DW_OP_addr is rebased at runtime.
                let bias = start.saturating_sub(vaddr & page_mask);
                seg_bias.push((key, vaddr, bias));
            }
        }
        let find_bias_for = |addr: u64| -> Option<u64> {
            for seg in obj.segments() {
                let vaddr = seg.address();
                let vsize = seg.size();
                if vsize == 0 {
                    continue;
                }
                if addr >= vaddr && addr < vaddr + vsize {
                    let (file_off, _sz) = seg.file_range();
                    let key = file_off & page_mask;
                    if let Some((_, _, b)) = seg_bias.iter().find(|(k, _, _)| *k == key) {
                        return Some(*b);
                    }
                }
            }
            None
        };
        let mut text_addr: Option<u64> = None;
        let mut rodata_addr: Option<u64> = None;
        let mut data_addr: Option<u64> = None;
        let mut bss_addr: Option<u64> = None;
        for sect in obj.sections() {
            if let Ok(name) = sect.name() {
                let addr = sect.address();
                if text_addr.is_none() && (name == ".text" || name.starts_with(".text")) {
                    text_addr = Some(addr);
                } else if rodata_addr.is_none()
                    && (name == ".rodata" || name.starts_with(".rodata"))
                {
                    rodata_addr = Some(addr);
                } else if data_addr.is_none() && (name == ".data" || name.starts_with(".data")) {
                    data_addr = Some(addr);
                } else if bss_addr.is_none() && (name == ".bss" || name.starts_with(".bss")) {
                    bss_addr = Some(addr);
                }
            }
        }
        let mut offsets = SectionOffsets::default();
        // Each DW_OP_addr we encounter is an absolute link-time virtual address (e.g. 0x5798c for
        // G_COUNTER). To rebase it we only need the ASLR bias `module_base`, not per-section
        // runtime starts. Derive that bias from whichever segment we could match, then store it for
        // all four slots so the eBPF helper can simply do `link_addr + bias`.
        let module_base = executable_biases
            .as_ref()
            .and_then(|biases| biases.first().copied())
            .or_else(|| text_addr.and_then(find_bias_for))
            .or_else(|| rodata_addr.and_then(find_bias_for))
            .or_else(|| data_addr.and_then(find_bias_for))
            .or_else(|| bss_addr.and_then(find_bias_for))
            .unwrap_or(0);

        offsets.text = module_base;
        offsets.rodata = module_base;
        offsets.data = module_base;
        offsets.bss = module_base;
        let cookie = probe.cookie_for_object(&obj);
        if offsets.text == 0 && offsets.rodata == 0 && offsets.data == 0 && offsets.bss == 0 {
            if seg_bias.is_empty() {
                // No segment matches at all: genuine failure to map offsets
                tracing::error!(
                    "Offsets all zero for pid={} module='{}' (cookie=0x{:016x}); no segment matches, maps matching failed (dev:inode/path)",
                    pid, module_path, cookie
                );
                return Err(anyhow::anyhow!(
                    "computed zero offsets (no segment matches)"
                ));
            } else {
                // Segments matched but all biases are zero — likely ET_EXEC (Non-PIE) loaded at linked addresses.
                // This is valid: no ASLR rebase is needed.
                tracing::debug!(
                    "Offsets zero with valid segment matches (treat as Non-PIE): pid={} module='{}' cookie=0x{:016x}",
                    pid, module_path, cookie
                );
            }
        }
        let runtime_text = text_addr
            .map(|t| module_base.saturating_add(t))
            .unwrap_or(0);
        let runtime_ro = rodata_addr
            .map(|r| module_base.saturating_add(r))
            .unwrap_or(0);
        let runtime_data = data_addr
            .map(|d| module_base.saturating_add(d))
            .unwrap_or(0);
        let runtime_bss = bss_addr.map(|b| module_base.saturating_add(b)).unwrap_or(0);

        tracing::debug!(
            "computed offsets: pid={} module='{}' cookie=0x{:016x} base=0x{:x} size=0x{:x} module_bias=0x{:x} text=0x{:x} rodata=0x{:x} data=0x{:x} bss=0x{:x}",
            pid,
            module_path,
            cookie,
            base,
            size,
            offsets.text,
            runtime_text,
            runtime_ro,
            runtime_data,
            runtime_bss
        );
        Ok((cookie, offsets, base, size))
    }

    fn compute_section_offsets_for_process_with_retry(
        &self,
        pid: u32,
        module_path: &str,
        attempts: usize,
        backoff: std::time::Duration,
    ) -> Result<CachedEntry> {
        let mut last_err: Option<anyhow::Error> = None;
        for i in 0..attempts {
            match self.compute_section_offsets_for_process(pid, module_path) {
                Ok(v) => return Ok(v),
                Err(e) if e.is::<MultipleLoadInstances>() => return Err(e),
                Err(e) => {
                    last_err = Some(e);
                    if i + 1 < attempts {
                        std::thread::sleep(backoff);
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("offsets compute failed")))
    }

    pub fn cached_offsets_pairs_for_pid(&self, pid: u32) -> Option<Vec<(u64, SectionOffsets)>> {
        self.pid_cache
            .get(&pid)
            .map(|v| v.iter().map(|e| (e.cookie, e.offsets)).collect())
    }

    pub fn cached_offsets_with_paths_for_pid(&self, pid: u32) -> Option<&[PidOffsetsEntry]> {
        self.pid_cache.get(&pid).map(|v| v.as_slice())
    }

    pub fn record_runtime_pid_alias(&mut self, runtime_pid: u32, proc_pid: u32) {
        let changed = if runtime_pid == proc_pid {
            self.runtime_pid_aliases.remove(&runtime_pid).is_some()
        } else {
            self.runtime_pid_aliases.insert(runtime_pid, proc_pid) != Some(proc_pid)
        };
        if changed {
            self.publish_render_snapshot();
        }
    }

    pub fn resolve_runtime_proc_pid(&self, runtime_pid: u32) -> Option<u32> {
        self.runtime_pid_aliases.get(&runtime_pid).copied()
    }

    pub fn candidate_proc_pids_for_runtime_pid(
        &self,
        runtime_pid: u32,
        proc_pid_hint: Option<u32>,
    ) -> Vec<u32> {
        let mut pids = Vec::with_capacity(3);
        push_unique_pid(&mut pids, proc_pid_hint);
        push_unique_pid(&mut pids, self.resolve_runtime_proc_pid(runtime_pid));
        push_unique_pid(&mut pids, Some(runtime_pid));
        pids
    }

    /// Drop per-PID caches when a process exits so PID reuse can prefill again.
    pub fn forget_pid(&mut self, pid: u32) {
        self.prefilled_pids.remove(&pid);
        self.pid_cache.remove(&pid);
        self.runtime_pid_aliases
            .retain(|runtime_pid, proc_pid| *runtime_pid != pid && *proc_pid != pid);
        self.render_pid_cache.remove(&pid);
        for entries in self.module_cache.values_mut() {
            entries.retain(|entry| entry.pid != pid);
        }
        self.publish_render_snapshot();
    }
}

fn push_unique_pid(pids: &mut Vec<u32>, pid: Option<u32>) {
    let Some(pid) = pid else {
        return;
    };
    if !pids.contains(&pid) {
        pids.push(pid);
    }
}

fn accessible_module_path_for_pid(
    pid: u32,
    mapped_path: &str,
    summaries: &ModulePathSummaries,
) -> Option<(String, ModuleMapSummary)> {
    // A literal filename can end in the kernel's deletion marker. Prefer
    // the exact path only when it matches the identity recorded in maps.
    let normalized = normalize_mapped_module_path(mapped_path);
    if normalized != mapped_path {
        for path in
            std::iter::once(mapped_path.to_owned()).chain(proc_root_module_path(pid, mapped_path))
        {
            if let Ok(summary) = summaries.summary_for_regular_path(&path) {
                return Some((path, summary));
            }
        }
    }
    let mapped_path = normalized.replace("/./", "/");
    if let Ok(summary) = summaries.summary_for_regular_path(&mapped_path) {
        return Some((mapped_path.clone(), summary));
    }

    let proc_root_path = proc_root_module_path(pid, &mapped_path)?;
    match summaries.summary_for_regular_path(&proc_root_path) {
        Ok(summary) => Some((proc_root_path, summary)),
        Err(ModulePathLookupError::MetadataUnavailable) => summaries
            .merged_summary()
            .map(|summary| (proc_root_path, summary)),
        Err(ModulePathLookupError::NotRegularFile | ModulePathLookupError::IdentityMismatch) => {
            None
        }
    }
}

fn proc_root_module_path(pid: u32, mapped_path: &str) -> Option<String> {
    mapped_path
        .starts_with('/')
        .then(|| format!("/proc/{pid}/root{mapped_path}"))
}

fn runtime_module_matches_map(
    pid: u32,
    entry: &PidOffsetsEntry,
    opened: &ModuleMapIdentityKey,
    mapped: &OwnedProcMapEntry,
) -> bool {
    let identity = ModuleMapIdentityKey::from_entry(mapped);
    // The access path can be rooted through /proc even though maps contains the
    // target's absolute path. Strip only this exact PID's root for the existing
    // overlayfs same-inode/path fallback; never relax inode or cookie checks.
    let proc_root = format!("/proc/{pid}/root");
    let mapped_path = entry
        .module_path
        .strip_prefix(&proc_root)
        .filter(|path| path.starts_with('/'))
        .unwrap_or(&entry.module_path);
    mapped.executable()
        && mapped.start >= entry.base
        && mapped.start < entry.base.saturating_add(entry.size)
        && (identity == *opened
            || (identity.inode == opened.inode
                && (mapped.path() == Some(mapped_path)
                    || mapped.normalized_path() == Some(mapped_path))))
}

fn is_same_executable_as_current(pid: u32) -> bool {
    // Strongest signal: dev+ino equality on /proc/*/exe
    let self_meta = fs::metadata("/proc/self/exe");
    let pid_meta = fs::metadata(format!("/proc/{pid}/exe"));
    if let (Ok(sm), Ok(pm)) = (self_meta, pid_meta) {
        if sm.dev() == pm.dev() && sm.ino() == pm.ino() {
            return true;
        }
    }

    // Fallback: compare canonicalized exe symlink targets
    let self_path = fs::read_link("/proc/self/exe")
        .ok()
        .and_then(|p| fs::canonicalize(p).ok());
    let pid_path = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|p| fs::canonicalize(p).ok());
    if let (Some(sp), Some(pp)) = (self_path, pid_path) {
        if sp == pp {
            return true;
        }
    }

    // Last resort: process name check via /proc/<pid>/comm (best-effort)
    if let Ok(name) = fs::read_to_string(format!("/proc/{pid}/comm")) {
        let n = name.trim();
        if n.eq("ghostscope") {
            return true;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build an ELF with a controlled PT_LOAD layout, independent of the host linker.
    fn write_load_bias_fixture(path: &Path, file_offset: u64, vaddr: u64) {
        write_load_bias_segments_fixture(path, &[(file_offset, vaddr)]);
    }

    fn write_load_bias_segments_fixture(path: &Path, segments: &[(u64, u64)]) {
        use object::write::elf::{FileHeader, ProgramHeader, SectionHeader, Writer};
        use object::{elf, Endianness};

        let (file_offset, vaddr) = segments[0];
        let file_end = segments
            .iter()
            .map(|(offset, _)| offset + 16)
            .max()
            .unwrap();
        let mut bytes = Vec::new();
        let mut writer = Writer::new(Endianness::Little, true, &mut bytes);
        writer.reserve_file_header();
        writer.reserve_program_headers(segments.len() as u32);
        writer.reserve_until(file_end);
        writer.reserve_section_index();
        let text_name = writer.add_section_name(b".text");
        writer.reserve_shstrtab_section_index();
        writer.reserve_shstrtab().unwrap();
        writer.reserve_section_headers();
        writer
            .write_file_header(&FileHeader {
                os_abi: elf::ELFOSABI_NONE,
                abi_version: 0,
                e_type: elf::ET_DYN,
                e_machine: if cfg!(target_arch = "aarch64") {
                    elf::EM_AARCH64
                } else {
                    elf::EM_X86_64
                },
                e_entry: vaddr,
                e_flags: elf::FileFlags(0),
            })
            .unwrap();
        writer.write_align_program_headers();
        for &(offset, address) in segments {
            writer.write_program_header(&ProgramHeader {
                p_type: elf::PT_LOAD,
                p_flags: elf::PF_R | elf::PF_X,
                p_offset: offset,
                p_vaddr: address,
                p_paddr: address,
                p_filesz: 16,
                p_memsz: 16,
                p_align: 0x1000,
            });
        }
        writer.pad_until(file_end);
        writer.write_shstrtab();
        writer.write_null_section_header();
        writer.write_section_header(&SectionHeader {
            sh_name: writer.section_name_offset(Some(text_name)),
            sh_type: elf::SHT_PROGBITS,
            sh_flags: elf::SHF_ALLOC | elf::SHF_EXECINSTR,
            sh_addr: vaddr,
            sh_offset: file_offset,
            sh_size: 16,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 1,
            sh_entsize: 0,
        });
        writer.write_shstrtab_section_header();
        fs::write(path, bytes).unwrap();
    }

    #[test]
    fn load_bias_uses_kernel_page_size_for_unaligned_segments() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("unaligned-pages.elf");
        write_load_bias_fixture(&path, 0x1b345, 0x2b345);
        let manager = ProcessManager::new();
        let bias = 0x100000;
        for (page_size, file_page, address_page) in [
            (4096, 0x1b000, 0x2b000),
            (16384, 0x18000, 0x28000),
            (65536, 0x10000, 0x20000),
        ] {
            let maps = [(file_page, bias + address_page)];
            let (_, offsets, _, _) = manager
                .compute_section_offsets_with_page_size(
                    42,
                    path.to_str().unwrap(),
                    &maps,
                    &maps,
                    (bias, 0x40000),
                    page_size,
                )
                .unwrap();
            assert_eq!(offsets.text, bias, "page size {page_size}");
        }
    }

    #[test]
    fn load_bias_rebases_non_page_aligned_load_segments() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("unaligned.elf");
        // The executable segment starts 0xf50 bytes into its first mapped page.
        // Its file offset also differs from its link-time address by one page.
        write_load_bias_fixture(&path, 0x27f50, 0x28f50);
        let expected_bias = 0x5555_0000;
        let (_, offsets, _, _) = ProcessManager::new()
            .compute_section_offsets_from_candidates(
                42,
                path.to_str().unwrap(),
                &[(0x27000, expected_bias + 0x28000)],
                &[(0x27000, expected_bias + 0x28000)],
                expected_bias,
                0x30000,
            )
            .unwrap();
        assert_eq!(
            offsets,
            SectionOffsets {
                text: expected_bias,
                rodata: expected_bias,
                data: expected_bias,
                bss: expected_bias,
            }
        );
    }

    #[test]
    fn load_bias_preserves_zero_bias_and_rejects_missing_mappings() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("fixed.elf");
        write_load_bias_fixture(&path, 0x1000, 0x401000);
        let manager = ProcessManager::new();
        let (_, offsets, _, _) = manager
            .compute_section_offsets_from_candidates(
                42,
                path.to_str().unwrap(),
                &[(0x1000, 0x401000)],
                &[(0x1000, 0x401000)],
                0x400000,
                0x2000,
            )
            .unwrap();
        assert_eq!(offsets, SectionOffsets::default());
        assert!(manager
            .compute_section_offsets_from_candidates(42, path.to_str().unwrap(), &[], &[], 0, 0)
            .is_err());
    }

    #[test]
    fn executable_load_instances_are_rejected_but_read_only_copies_are_not() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("multiple.elf");
        write_load_bias_fixture(&path, 0x1000, 0x1000);
        let manager = ProcessManager::new();
        let candidates = [(0x1000, 0x501000), (0x1000, 0x701000)];
        let error = manager
            .compute_section_offsets_from_candidates(
                42,
                path.to_str().unwrap(),
                &candidates,
                &candidates,
                0x500000,
                0x202000,
            )
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<MultipleLoadInstances>().unwrap().count,
            2
        );
        let (_, offsets, _, _) = manager
            .compute_section_offsets_from_candidates(
                42,
                path.to_str().unwrap(),
                &candidates,
                &candidates[1..],
                0x500000,
                0x202000,
            )
            .unwrap();
        assert_eq!(offsets.text, 0x700000);
    }

    #[test]
    fn executable_segments_sharing_a_file_page_keep_the_unique_load_bias() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("shared-page.elf");
        write_load_bias_segments_fixture(&path, &[(0x1000, 0x1000), (0x1800, 0x2800)]);
        let expected_bias = 0x500000;
        let candidates = [
            (0x1000, expected_bias + 0x1000),
            (0x1000, expected_bias + 0x2000),
        ];
        let (_, offsets, _, _) = ProcessManager::new()
            .compute_section_offsets_from_candidates(
                42,
                path.to_str().unwrap(),
                &candidates,
                &candidates,
                expected_bias,
                0x3000,
            )
            .unwrap();
        assert_eq!(offsets.text, expected_bias);
    }

    #[test]
    fn contradictory_executable_segments_do_not_fall_back_to_one_instance() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("contradictory.elf");
        write_load_bias_segments_fixture(&path, &[(0x1000, 0x1000), (0x2000, 0x3000)]);
        let manager = ProcessManager::new();
        let first_bias = 0x500000;
        for second_bias in [first_bias, 0x700000] {
            // mprotect can leave only the first executable segment in one
            // instance and only the second executable segment in another.
            let candidates = [
                (0x1000, first_bias + 0x1000),
                (0x2000, second_bias + 0x3000),
            ];
            let result = manager.compute_section_offsets_from_candidates(
                42,
                path.to_str().unwrap(),
                &candidates,
                &candidates,
                first_bias,
                second_bias + 0x4000 - first_bias,
            );
            if second_bias == first_bias {
                assert_eq!(result.unwrap().1.text, first_bias);
            } else {
                assert_eq!(
                    result
                        .unwrap_err()
                        .downcast_ref::<MultipleLoadInstances>()
                        .unwrap()
                        .count,
                    2
                );
            }
        }
    }

    #[test]
    fn detached_discovery_cannot_publish_or_overwrite_newer_pid_mappings() {
        let entry = |cookie| PidOffsetsEntry {
            module_path: "module.so".into(),
            cookie,
            offsets: Default::default(),
            base: 0x1000,
            size: 0x100,
        };
        let mut manager = ProcessManager::new();
        manager.upsert_pid_offset(42, entry(1));
        let snapshots = manager.snapshot_reader();
        let baseline = manager.fork_for_runtime_discovery();
        let mut worker = baseline.fork_for_runtime_discovery();
        worker.upsert_pid_offset(42, entry(2));
        assert_eq!(
            snapshots
                .load()
                .cached_offsets_with_paths_for_pid(42)
                .unwrap()[0]
                .cookie,
            1
        );
        manager.upsert_pid_offset(42, entry(3));
        assert!(!manager.apply_runtime_pid_snapshot(
            42,
            baseline.cached_offsets_with_paths_for_pid(42),
            worker.cached_offsets_with_paths_for_pid(42).unwrap(),
        ));
        assert_eq!(
            manager.cached_offsets_with_paths_for_pid(42).unwrap()[0].cookie,
            3
        );
    }

    #[test]
    fn runtime_probe_rejects_a_replacement_with_the_same_build_id() {
        let pid = std::process::id();
        let executable = std::env::current_exe().unwrap();
        let mut manager = ProcessManager::new();
        manager.ensure_prefill_pid(pid).unwrap();
        let mut entry = manager
            .cached_offsets_with_paths_for_pid(pid)
            .unwrap()
            .iter()
            .find(|entry| Path::new(&entry.module_path) == executable)
            .unwrap()
            .clone();
        let temp = tempfile::tempdir().unwrap();
        let replacement = temp.path().join("replacement");
        fs::copy(&executable, &replacement).unwrap();
        entry.module_path = replacement.to_str().unwrap().into();
        assert_eq!(
            ModuleProbe::open(&entry.module_path).unwrap().cookie(),
            entry.cookie
        );
        assert!(ProcessManager::probe_runtime_module(pid, &entry).is_err());
    }
    use crate::proc_maps::parse_maps_line;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn dev_pair_differs_from(meta: &std::fs::Metadata, salt: u64) -> (u64, u64) {
        let dev = meta.dev() as libc::dev_t;
        let actual_major = libc::major(dev) as u64;
        let actual_minor = libc::minor(dev) as u64;
        let major = actual_major ^ (0x40 + salt);
        let minor = actual_minor ^ (0x80 + salt);
        if major == actual_major && minor == actual_minor {
            (actual_major + 1, actual_minor)
        } else {
            (major, minor)
        }
    }

    #[test]
    fn forget_pid_clears_pid_caches_and_module_entries() {
        let mut mgr = ProcessManager::new();
        mgr.prefilled_pids.insert(42);
        mgr.record_runtime_pid_alias(4242, 42);
        mgr.record_runtime_pid_alias(4343, 43);
        mgr.pid_cache.insert(
            42,
            vec![PidOffsetsEntry {
                module_path: "/tmp/a.so".to_string(),
                cookie: 1,
                offsets: SectionOffsets::default(),
                base: 0,
                size: 0,
            }],
        );
        mgr.module_cache.insert(
            "/tmp/a.so".to_string(),
            vec![
                CachedEntry {
                    pid: 42,
                    cookie: 1,
                    offsets: SectionOffsets::default(),
                    base: 0,
                    size: 0,
                    executable_maps: Vec::new(),
                },
                CachedEntry {
                    pid: 7,
                    cookie: 2,
                    offsets: SectionOffsets::default(),
                    base: 0,
                    size: 0,
                    executable_maps: Vec::new(),
                },
            ],
        );

        mgr.forget_pid(42);

        assert!(!mgr.prefilled_pids.contains(&42));
        assert!(!mgr.pid_cache.contains_key(&42));
        assert_eq!(mgr.resolve_runtime_proc_pid(4242), None);
        assert_eq!(mgr.resolve_runtime_proc_pid(4343), Some(43));
        let module_entries = mgr.module_cache.get("/tmp/a.so").unwrap();
        assert_eq!(module_entries.len(), 1);
        assert_eq!(module_entries[0].pid, 7);
    }

    #[test]
    fn runtime_pid_aliases_build_ordered_candidate_pids() {
        let mut mgr = ProcessManager::new();
        mgr.record_runtime_pid_alias(4242, 42);

        assert_eq!(
            mgr.candidate_proc_pids_for_runtime_pid(4242, None),
            vec![42, 4242]
        );
        assert_eq!(
            mgr.candidate_proc_pids_for_runtime_pid(4242, Some(7)),
            vec![7, 42, 4242]
        );
        assert_eq!(
            mgr.candidate_proc_pids_for_runtime_pid(4242, Some(42)),
            vec![42, 4242]
        );

        mgr.record_runtime_pid_alias(4242, 4242);
        assert_eq!(mgr.resolve_runtime_proc_pid(4242), None);
        assert_eq!(
            mgr.candidate_proc_pids_for_runtime_pid(4242, None),
            vec![4242]
        );
    }

    #[test]
    fn render_snapshots_remain_available_and_immutable_during_manager_updates() {
        let mut mgr = ProcessManager::new();
        mgr.pid_cache.insert(
            42,
            vec![PidOffsetsEntry {
                module_path: "/tmp/old.so".to_string(),
                cookie: 1,
                offsets: SectionOffsets::default(),
                base: 0x1000,
                size: 0x100,
            }],
        );
        mgr.record_runtime_pid_alias(4242, 42);
        mgr.publish_render_pid_snapshot(42);
        let snapshots = mgr.snapshot_reader();
        let mgr = Arc::new(std::sync::Mutex::new(mgr));

        let old_snapshot = {
            let _coordinator = mgr.lock().unwrap();
            snapshots.load()
        };
        assert_eq!(
            old_snapshot.candidate_proc_pids_for_runtime_pid(4242, None),
            vec![42, 4242]
        );
        assert_eq!(
            old_snapshot.cached_offsets_with_paths_for_pid(42).unwrap()[0].module_path,
            "/tmp/old.so"
        );

        let mut coordinator = mgr.lock().unwrap();
        coordinator.pid_cache.insert(
            42,
            vec![PidOffsetsEntry {
                module_path: "/tmp/new.so".to_string(),
                cookie: 2,
                offsets: SectionOffsets::default(),
                base: 0x2000,
                size: 0x100,
            }],
        );
        coordinator.publish_render_pid_snapshot(42);
        drop(coordinator);

        let new_snapshot = snapshots.load();
        assert!(new_snapshot.generation() > old_snapshot.generation());
        assert_eq!(
            old_snapshot.cached_offsets_with_paths_for_pid(42).unwrap()[0].module_path,
            "/tmp/old.so"
        );
        assert_eq!(
            new_snapshot.cached_offsets_with_paths_for_pid(42).unwrap()[0].module_path,
            "/tmp/new.so"
        );
    }

    #[test]
    fn targeted_runtime_refresh_replaces_an_overlapping_stale_mapping() {
        let mut mgr = ProcessManager::new();
        let stale = PidOffsetsEntry {
            module_path: "/tmp/old.so".to_string(),
            cookie: 1,
            offsets: SectionOffsets::default(),
            base: 0x10_000,
            size: 0x1_000,
        };
        let unrelated = PidOffsetsEntry {
            module_path: "/tmp/other.so".to_string(),
            // Byte-identical modules can legitimately share a cookie while
            // occupying different mappings; only the stale overlap is removed.
            cookie: 2,
            offsets: SectionOffsets::default(),
            base: 0x20_000,
            size: 0x1_000,
        };
        mgr.pid_cache.insert(42, vec![stale, unrelated.clone()]);

        let replacement = PidOffsetsEntry {
            module_path: "/tmp/new.so".to_string(),
            cookie: 2,
            offsets: SectionOffsets::default(),
            base: 0x10_000,
            size: 0x2_000,
        };
        mgr.upsert_pid_offset(42, replacement.clone());

        assert_eq!(
            mgr.cached_offsets_with_paths_for_pid(42),
            Some([replacement, unrelated].as_slice())
        );
    }

    #[test]
    fn missing_current_mapping_evicts_the_stale_cached_range() {
        let mut mgr = ProcessManager::new();
        mgr.pid_cache.insert(
            42,
            vec![PidOffsetsEntry {
                module_path: "/tmp/unloaded.so".to_string(),
                cookie: 1,
                offsets: SectionOffsets::default(),
                base: 0x10_000,
                size: 0x1_000,
            }],
        );

        mgr.remove_pid_offsets_containing(42, 0x10_123);

        assert!(mgr
            .cached_offsets_with_paths_for_pid(42)
            .is_some_and(<[PidOffsetsEntry]>::is_empty));
    }

    #[test]
    fn path_summaries_prefer_current_file_identity_when_metadata_exists() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("ghostscope-offsets-{suffix}.so"));
        std::fs::write(&path, b"current").unwrap();

        let meta = std::fs::metadata(&path).unwrap();
        let dev = meta.dev() as libc::dev_t;
        let dev_major = libc::major(dev) as u64;
        let dev_minor = libc::minor(dev) as u64;
        let inode = meta.ino();
        let path_str = path.to_string_lossy().to_string();

        let current_entry: OwnedProcMapEntry = parse_maps_line(&format!(
            "2000-3000 r-xp 00001000 {dev_major:02x}:{dev_minor:02x} {inode} {path_str}"
        ))
        .unwrap()
        .into();
        let stale_entry: OwnedProcMapEntry = parse_maps_line(&format!(
            "1000-2000 r-xp 00000000 {dev_major:02x}:{dev_minor:02x} {} {path_str}",
            inode + 1
        ))
        .unwrap()
        .into();

        let mut summaries = ModulePathSummaries::default();
        summaries.observe(&stale_entry);
        summaries.observe(&current_entry);

        let summary = summaries.summary_for_regular_path(&path_str).unwrap();
        assert_eq!(summary.candidates, vec![(0x1000, 0x2000)]);
        assert_eq!(summary.base(), 0x2000);
        assert_eq!(summary.size(), 0x1000);

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn path_summaries_keep_unavailable_metadata_separate_from_identity_mismatch() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = format!("/tmp/ghostscope-missing-{suffix}.so");

        let first: OwnedProcMapEntry =
            parse_maps_line(&format!("1000-2000 r-xp 00000000 08:01 10 {path}"))
                .unwrap()
                .into();
        let second: OwnedProcMapEntry =
            parse_maps_line(&format!("3000-5000 r-xp 00002000 08:01 11 {path}"))
                .unwrap()
                .into();

        let mut summaries = ModulePathSummaries::default();
        summaries.observe(&first);
        summaries.observe(&second);

        assert!(matches!(
            summaries.summary_for_regular_path(&path),
            Err(ModulePathLookupError::MetadataUnavailable)
        ));

        let summary = summaries.merged_summary().unwrap();
        assert_eq!(summary.candidates, vec![(0, 0x1000), (0x2000, 0x3000)]);
        assert_eq!(summary.base(), 0x1000);
        assert_eq!(summary.size(), 0x4000);
    }

    #[test]
    fn path_summaries_fallback_to_inode_when_device_differs() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("ghostscope-offsets-overlayfs-{suffix}.so"));
        std::fs::write(&path, b"current").unwrap();

        let meta = std::fs::metadata(&path).unwrap();
        let inode = meta.ino();
        let path_str = path.to_string_lossy().to_string();
        let (dev_major, dev_minor) = dev_pair_differs_from(&meta, 1);

        let overlay_entry: OwnedProcMapEntry = parse_maps_line(&format!(
            "2000-3000 r-xp 00001000 {dev_major:02x}:{dev_minor:02x} {inode} {path_str}"
        ))
        .unwrap()
        .into();

        let mut summaries = ModulePathSummaries::default();
        summaries.observe(&overlay_entry);

        let summary = summaries.summary_for_regular_path(&path_str).unwrap();
        assert_eq!(summary.candidates, vec![(0x1000, 0x2000)]);
        assert_eq!(summary.base(), 0x2000);
        assert_eq!(summary.size(), 0x1000);

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn path_summaries_merge_same_inode_groups_within_path_bucket() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("ghostscope-offsets-overlayfs-{suffix}.so"));
        std::fs::write(&path, b"current").unwrap();

        let meta = std::fs::metadata(&path).unwrap();
        let inode = meta.ino();
        let path_str = path.to_string_lossy().to_string();
        let (lower_dev_major, lower_dev_minor) = dev_pair_differs_from(&meta, 2);
        let (upper_dev_major, upper_dev_minor) = dev_pair_differs_from(&meta, 3);

        let lower_entry: OwnedProcMapEntry = parse_maps_line(&format!(
            "1000-2000 r-xp 00000000 {lower_dev_major:02x}:{lower_dev_minor:02x} {inode} {path_str}"
        ))
        .unwrap()
        .into();
        let upper_entry: OwnedProcMapEntry = parse_maps_line(&format!(
            "3000-5000 r-xp 00002000 {upper_dev_major:02x}:{upper_dev_minor:02x} {inode} {path_str}"
        ))
        .unwrap()
        .into();

        let mut summaries = ModulePathSummaries::default();
        summaries.observe(&lower_entry);
        summaries.observe(&upper_entry);

        let summary = summaries.summary_for_regular_path(&path_str).unwrap();
        let mut candidates = summary.candidates.clone();
        candidates.sort();
        assert_eq!(candidates, vec![(0, 0x1000), (0x2000, 0x3000)]);
        assert_eq!(summary.base(), 0x1000);
        assert_eq!(summary.size(), 0x4000);

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn runtime_probe_accepts_proc_root_overlay_identity_without_accepting_replacements() {
        let mapped: OwnedProcMapEntry =
            parse_maps_line("1000-2000 r-xp 00000000 00:01 42 /usr/lib/libc.so.6")
                .unwrap()
                .into();
        let mut opened = ModuleMapIdentityKey {
            dev_major: 0,
            dev_minor: 2,
            inode: 42,
        };
        let mut entry = PidOffsetsEntry {
            module_path: "/proc/123/root/usr/lib/libc.so.6".into(),
            cookie: 1,
            offsets: Default::default(),
            base: 0x1000,
            size: 0x1000,
        };
        assert!(runtime_module_matches_map(123, &entry, &opened, &mapped));
        assert!(!runtime_module_matches_map(124, &entry, &opened, &mapped));
        opened.inode = 43;
        assert!(!runtime_module_matches_map(123, &entry, &opened, &mapped));
        opened.inode = 42;
        entry.module_path = "/proc/123/root/usr/lib/replacement.so".into();
        assert!(!runtime_module_matches_map(123, &entry, &opened, &mapped));
        entry.module_path = "/proc/123/rooted/usr/lib/libc.so.6".into();
        assert!(!runtime_module_matches_map(123, &entry, &opened, &mapped));
        entry.module_path = "/usr/lib/libc.so.6".into();
        assert!(runtime_module_matches_map(123, &entry, &opened, &mapped));
    }

    #[test]
    fn accessible_proc_root_path_rejects_replaced_file_identity_mismatch() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("ghostscope-offsets-replaced-{suffix}.so"));
        std::fs::write(&path, b"new current file").unwrap();

        let meta = std::fs::metadata(&path).unwrap();
        let dev = meta.dev() as libc::dev_t;
        let dev_major = libc::major(dev) as u64;
        let dev_minor = libc::minor(dev) as u64;
        let stale_inode = if meta.ino() == u64::MAX {
            meta.ino() - 1
        } else {
            meta.ino() + 1
        };
        let path_str = path.to_string_lossy().to_string();

        let stale_entry: OwnedProcMapEntry = parse_maps_line(&format!(
            "1000-2000 r-xp 00000000 {dev_major:02x}:{dev_minor:02x} {stale_inode} {path_str} (deleted)"
        ))
        .unwrap()
        .into();

        let mut summaries = ModulePathSummaries::default();
        summaries.observe(&stale_entry);
        assert!(summaries.merged_summary().is_some());

        let resolved = accessible_module_path_for_pid(
            std::process::id(),
            &format!("{path_str} (deleted)"),
            &summaries,
        );
        assert!(resolved.is_none());

        let _ = std::fs::remove_file(path);
    }
}
