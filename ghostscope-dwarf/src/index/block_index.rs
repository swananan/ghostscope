//! Per-function block/variable index (blockvector-like)
//!
//! This module builds a compact block-level index for each function:
//! - Captures lexical blocks and inlined subroutines with their PC ranges
//! - Associates variables and parameters with the block scopes
//! - Captures caller-side call-site metadata for future entry_value recovery
//! - Provides fast lookup of in-scope variables at a given PC

use crate::{
    binary::DwarfReader,
    core::PlanExprOp,
    dwarf_expr::call_site,
    parser::RangeExtractor,
    semantics::{ranges_contain_pc, resolve_origin_entry},
};
use std::collections::{BTreeMap, HashSet};
use std::sync::RwLock;

/// Reference to a variable DIE within a unit (minimal info)
#[derive(Debug, Clone)]
pub struct VarRef {
    pub object: crate::DwarfObjectId,
    pub cu_offset: gimli::DebugInfoOffset,
    pub die_offset: gimli::UnitOffset,
}

/// A caller-side call-site parameter value binding.
#[derive(Debug, Clone, PartialEq)]
pub struct CallSiteParameter {
    /// Callee entry register described by DW_AT_location.
    pub callee_register: u16,
    /// Caller-side DW_AT_call_value lowered directly into PlanExprOp[].
    pub caller_value_steps: Vec<PlanExprOp>,
}

/// A call-site record keyed by DW_AT_call_return_pc.
#[derive(Debug, Clone, PartialEq)]
pub struct CallSiteRecord {
    /// Compilation unit offset for the caller-side call-site DIE.
    pub cu_offset: gimli::DebugInfoOffset,
    /// DIE offset for the call-site itself.
    pub die_offset: gimli::UnitOffset,
    /// Return PC immediately after the call instruction.
    pub return_pc: u64,
    /// Target callee resolved from DW_AT_call_origin when available.
    pub call_origin: Option<(crate::DwarfObjectId, gimli::DebugInfoOffset)>,
    /// Target callee address from DW_AT_call_target when available.
    pub call_target: Option<u64>,
    /// Callee parameter bindings available at this call site.
    pub parameters: Vec<CallSiteParameter>,
}

/// A lexical block (or inlined_subroutine) node
#[derive(Debug, Clone)]
pub struct BlockNode {
    /// Address ranges for the block
    pub ranges: Vec<(u64, u64)>,
    /// Optional entry_pc for call sites/inlined locations
    pub entry_pc: Option<u64>,
    /// DIE offset for this block (lexical_block/inlined_subroutine)
    pub die_offset: Option<gimli::UnitOffset>,
    /// Variables declared directly in this block
    pub variables: Vec<VarRef>,
    /// Children blocks indices
    pub children: Vec<usize>,
}

impl BlockNode {
    fn new() -> Self {
        Self {
            ranges: Vec::new(),
            entry_pc: None,
            die_offset: None,
            variables: Vec::new(),
            children: Vec::new(),
        }
    }

    #[inline]
    fn contains_pc(&self, pc: u64) -> bool {
        if let Some(epc) = self.entry_pc {
            if pc == epc {
                return true;
            }
        }
        ranges_contain_pc(&self.ranges, pc)
    }
}

/// Block vector for a single function (root is the function scope)
#[derive(Debug, Clone)]
pub struct FunctionBlocks {
    pub cu_offset: gimli::DebugInfoOffset,
    pub die_offset: gimli::UnitOffset,
    /// Absolute DIE offset for this function in .debug_info.
    pub abs_die_offset: Option<gimli::DebugInfoOffset>,
    /// Declaration/abstract origins, including their containing object.
    pub declaration_origins: Vec<(crate::DwarfObjectId, gimli::DebugInfoOffset)>,
    /// Function ranges
    pub ranges: Vec<(u64, u64)>,
    /// Root node is index 0
    pub nodes: Vec<BlockNode>,
    /// Fast map: block start addr -> node index (sparse)
    pub block_addr_map: BTreeMap<u64, usize>,
    /// Caller-side call-site records keyed by DW_AT_call_return_pc.
    pub call_sites: BTreeMap<u64, Vec<CallSiteRecord>>,
    /// Incoming caller-side call-site records for this callee, keyed by the
    /// caller's DW_AT_call_return_pc.
    pub incoming_call_sites: BTreeMap<u64, Vec<CallSiteRecord>>,
}

impl FunctionBlocks {
    fn new(cu_offset: gimli::DebugInfoOffset, die_offset: gimli::UnitOffset) -> Self {
        let mut root = BlockNode::new();
        root.die_offset = Some(die_offset);
        let nodes = vec![root]; // root at 0
        Self {
            cu_offset,
            die_offset,
            abs_die_offset: None,
            declaration_origins: Vec::new(),
            ranges: Vec::new(),
            nodes,
            block_addr_map: BTreeMap::new(),
            call_sites: BTreeMap::new(),
            incoming_call_sites: BTreeMap::new(),
        }
    }

    #[inline]
    fn function_contains_pc(&self, pc: u64) -> bool {
        ranges_contain_pc(&self.ranges, pc)
    }

    /// Return node indices from root to the innermost block containing PC
    pub fn block_path_for_pc(&self, pc: u64) -> Vec<usize> {
        if self.nodes[0].children.is_empty() {
            return vec![0];
        }

        let mut parents = vec![None; self.nodes.len()];
        let mut stack = vec![(0usize, 0usize)]; // (node, depth)
        let mut innermost = (0usize, 0usize);

        while let Some((node_idx, depth)) = stack.pop() {
            for &child in self.nodes[node_idx].children.iter().rev() {
                if self.nodes[child].contains_pc(pc) {
                    let child_depth = depth + 1;
                    parents[child] = Some(node_idx);
                    if child_depth > innermost.1 {
                        innermost = (child, child_depth);
                    }
                    stack.push((child, child_depth));
                }
            }
        }

        let mut path = Vec::with_capacity(innermost.1 + 1);
        let mut current = Some(innermost.0);
        while let Some(node_idx) = current {
            path.push(node_idx);
            current = parents[node_idx];
        }
        path.reverse();
        path
    }

    /// Enumerate all VarRefs visible at PC with their lexical path depth.
    pub fn variables_at_pc_with_scope_depth(&self, pc: u64) -> Vec<(VarRef, usize)> {
        if !self.function_contains_pc(pc) {
            return Vec::new();
        }
        let path = self.block_path_for_pc(pc);
        let mut out = Vec::new();
        for (scope_depth, idx) in path.into_iter().enumerate() {
            out.extend(
                self.nodes[idx]
                    .variables
                    .iter()
                    .cloned()
                    .map(|variable| (variable, scope_depth)),
            );
        }
        out
    }

    /// Collect all incoming caller-side call-site bindings for a callee
    /// register. These drive DW_OP_entry_value recovery without consulting
    /// nested outgoing call sites inside the current function body.
    pub fn incoming_entry_value_parameters(&self, register: u16) -> Vec<(u64, &CallSiteParameter)> {
        let mut out = Vec::new();
        for (return_pc, records) in &self.incoming_call_sites {
            for record in records {
                for parameter in &record.parameters {
                    if parameter.callee_register == register {
                        out.push((*return_pc, parameter));
                    }
                }
            }
        }
        out
    }
}

/// Global per-module block index
#[derive(Debug, Default)]
pub struct BlockIndex {
    pub functions: Vec<FunctionBlocks>,
    /// Map: function start addr -> function index
    pub func_addr_map: BTreeMap<u64, usize>,
    /// A PC in a gap remains a miss after indexing its entire CU. Remember
    /// these scans separately from lazily indexed individual functions.
    indexed_units: HashSet<gimli::DebugInfoOffset>,
}

impl BlockIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Find a function containing PC via start-addr map and range verification
    pub fn find_function_by_pc(&self, pc: u64) -> Option<&FunctionBlocks> {
        self.find_function_index_by_pc(pc)
            .map(|index| &self.functions[index])
    }

    /// Add built functions and update address map
    pub fn add_functions(&mut self, mut list: Vec<FunctionBlocks>) {
        for fb in list.drain(..) {
            let idx = self.functions.len();
            for (lo, _) in &fb.ranges {
                self.func_addr_map.insert(*lo, idx);
            }
            self.functions.push(fb);
        }
        self.rebuild_incoming_call_site_links();
    }

    pub(crate) fn ensure_units(
        index: &RwLock<Self>,
        units: impl IntoIterator<Item = gimli::DebugInfoOffset>,
        mut build: impl FnMut(gimli::DebugInfoOffset) -> Option<Vec<FunctionBlocks>>,
    ) {
        // Scanning a CU can be slow. Readers of already indexed functions
        // must be able to proceed while we build the missing units.
        let missing: Vec<_> = {
            let index = index.read().expect("block index lock poisoned");
            let mut seen = HashSet::new();
            units
                .into_iter()
                .filter(|cu| !index.indexed_units.contains(cu) && seen.insert(*cu))
                .collect()
        };
        let built: Vec<_> = missing
            .into_iter()
            .filter_map(|cu| build(cu).map(|functions| (cu, functions)))
            .collect();
        if built.is_empty() {
            return;
        }
        let mut index = index.write().expect("block index lock poisoned");
        let mut functions = Vec::new();
        for (cu, mut unit) in built {
            // Another lookup may have published the same CU during the scan.
            if index.indexed_units.insert(cu) {
                functions.append(&mut unit);
            }
        }
        if !functions.is_empty() {
            index.add_functions(functions);
        }
    }

    fn find_function_index_by_pc(&self, pc: u64) -> Option<usize> {
        for (_, &fi) in self.func_addr_map.range(..=pc).rev() {
            let f = &self.functions[fi];
            if f.function_contains_pc(pc) {
                return Some(fi);
            }
        }
        None
    }

    fn rebuild_incoming_call_site_links(&mut self) {
        for function in &mut self.functions {
            function.incoming_call_sites.clear();
        }

        let mut functions_by_die = BTreeMap::new();
        for (index, function) in self
            .functions
            .iter()
            .enumerate()
            .filter(|(_, function)| !function.ranges.is_empty())
        {
            for origin in &function.declaration_origins {
                functions_by_die
                    .entry(*origin)
                    .and_modify(|current| {
                        if *current != Some(index) {
                            *current = None;
                        }
                    })
                    .or_insert(Some(index));
            }
        }
        for (index, function) in self
            .functions
            .iter()
            .enumerate()
            .filter(|(_, function)| !function.ranges.is_empty())
        {
            if let Some(abs_die_offset) = function.abs_die_offset {
                functions_by_die
                    .insert((crate::DwarfObjectId::Primary, abs_die_offset), Some(index));
            }
        }

        let incoming_links: Vec<(usize, CallSiteRecord)> = self
            .functions
            .iter()
            .flat_map(|function| function.call_sites.values())
            .flat_map(|records| records.iter())
            .filter_map(|record| {
                let callee_index = record
                    .call_origin
                    .and_then(|origin| functions_by_die.get(&origin).copied().flatten())
                    .or_else(|| {
                        record
                            .call_target
                            .and_then(|target| self.find_function_index_by_pc(target))
                    })?;
                Some((callee_index, record.clone()))
            })
            .collect();

        for (callee_index, record) in incoming_links {
            self.functions[callee_index]
                .incoming_call_sites
                .entry(record.return_pc)
                .or_default()
                .push(record);
        }
    }
}

/// Builder for block index using DWARF data
pub struct BlockIndexBuilder<'a> {
    dwarf: &'a gimli::Dwarf<DwarfReader>,
}

impl<'a> BlockIndexBuilder<'a> {
    pub fn new(dwarf: &'a gimli::Dwarf<DwarfReader>) -> Self {
        Self { dwarf }
    }

    // build(): removed to avoid dead_code warnings; use build_for_unit/build_for_function instead.

    /// Build functions for a single CU offset
    pub fn build_for_unit(&self, cu_offset: gimli::DebugInfoOffset) -> Option<Vec<FunctionBlocks>> {
        let header = self.dwarf.unit_header(cu_offset).ok()?;
        let unit = self.dwarf.unit(header).ok()?;
        let mut entries = unit.entries();
        let mut out: Vec<FunctionBlocks> = Vec::new();
        while let Ok(Some(entry)) = entries.next_dfs() {
            if entry.tag() == gimli::constants::DW_TAG_subprogram {
                let mut fb = FunctionBlocks::new(cu_offset, entry.offset());
                fb.abs_die_offset = entry.offset().to_debug_info_offset(&unit.header);
                fb.declaration_origins = Self::declaration_origins(self.dwarf, &unit, entry);
                if let Ok(ranges) = RangeExtractor::extract_all_ranges(entry, &unit, self.dwarf) {
                    fb.ranges = ranges;
                }
                self.build_blocks_for_function(&unit, entry, &mut fb);
                for (idx, node) in fb.nodes.iter().enumerate() {
                    for (lo, _) in &node.ranges {
                        fb.block_addr_map.insert(*lo, idx);
                    }
                    if let Some(epc) = node.entry_pc {
                        fb.block_addr_map.insert(epc, idx);
                    }
                }
                out.push(fb);
            }
        }
        Some(out)
    }

    /// Build block index for a single subprogram DIE in a CU
    pub fn build_for_function(
        &self,
        cu_offset: gimli::DebugInfoOffset,
        die_offset: gimli::UnitOffset,
    ) -> Option<FunctionBlocks> {
        let header = self.dwarf.unit_header(cu_offset).ok()?;
        let unit = self.dwarf.unit(header).ok()?;
        let entry = unit.entry(die_offset).ok()?;
        if entry.tag() != gimli::constants::DW_TAG_subprogram {
            return None;
        }
        let mut fb = FunctionBlocks::new(cu_offset, die_offset);
        fb.abs_die_offset = entry.offset().to_debug_info_offset(&unit.header);
        fb.declaration_origins = Self::declaration_origins(self.dwarf, &unit, &entry);
        if let Ok(ranges) = RangeExtractor::extract_all_ranges(&entry, &unit, self.dwarf) {
            fb.ranges = ranges;
        }
        self.build_blocks_for_function(&unit, &entry, &mut fb);
        for (idx, node) in fb.nodes.iter().enumerate() {
            for (lo, _) in &node.ranges {
                fb.block_addr_map.insert(*lo, idx);
            }
            if let Some(epc) = node.entry_pc {
                fb.block_addr_map.insert(epc, idx);
            }
        }
        Some(fb)
    }

    /// Scan DWARF directly for caller-side call-site parameters that target `callee`.
    /// This is used as an on-demand fallback when the block index has not yet linked
    /// all callers for a non-inline DW_OP_entry_value lookup.
    pub fn collect_incoming_entry_value_parameters(
        &self,
        callee: &FunctionBlocks,
        register: u16,
    ) -> Vec<(u64, CallSiteParameter)> {
        let mut out = Vec::new();
        let mut units = self.dwarf.units();
        while let Ok(Some(header)) = units.next() {
            let Ok(unit) = self.dwarf.unit(header) else {
                continue;
            };
            let mut entries = unit.entries();
            while let Ok(Some(entry)) = entries.next_dfs() {
                if !matches!(
                    entry.tag(),
                    gimli::constants::DW_TAG_call_site | gimli::constants::DW_TAG_GNU_call_site
                ) {
                    continue;
                }

                let Some(return_pc) =
                    self.resolve_address_attr(&unit, entry, gimli::constants::DW_AT_call_return_pc)
                else {
                    continue;
                };

                let call_origin = Self::resolve_call_site_origin(self.dwarf, &unit, entry);
                let call_target = self.resolve_call_site_target(&unit, entry);
                if !Self::call_site_targets_function(callee, call_origin, call_target) {
                    continue;
                }

                let Ok(mut tree) = unit.entries_tree(Some(entry.offset())) else {
                    continue;
                };
                let Ok(root) = tree.root() else {
                    continue;
                };
                let mut children = root.children();
                while let Ok(Some(child)) = children.next() {
                    let child_entry = child.entry();
                    if !matches!(
                        child_entry.tag(),
                        gimli::constants::DW_TAG_call_site_parameter
                            | gimli::constants::DW_TAG_GNU_call_site_parameter
                    ) {
                        continue;
                    }
                    let Some(parameter) =
                        self.parse_call_site_parameter(&unit, child_entry, return_pc)
                    else {
                        continue;
                    };
                    if parameter.callee_register == register {
                        out.push((return_pc, parameter));
                    }
                }
            }
        }
        out
    }

    fn build_blocks_for_function(
        &self,
        unit: &gimli::Unit<DwarfReader>,
        func_entry: &gimli::DebuggingInformationEntry<DwarfReader>,
        fb: &mut FunctionBlocks,
    ) {
        // DFS but only within this function's subtree
        if let Ok(mut tree) = unit.entries_tree(Some(func_entry.offset())) {
            if let Ok(root) = tree.root() {
                self.walk_children(unit, root, 0, fb);
            }
        }
    }

    fn walk_children(
        &self,
        unit: &gimli::Unit<DwarfReader>,
        node: gimli::EntriesTreeNode<DwarfReader>,
        parent_idx: usize,
        fb: &mut FunctionBlocks,
    ) {
        let mut children = node.children();
        while let Ok(Some(child)) = children.next() {
            let e = child.entry();
            match e.tag() {
                gimli::constants::DW_TAG_formal_parameter | gimli::constants::DW_TAG_variable => {
                    // Only record DIE offsets; evaluation happens on demand
                    let v = VarRef {
                        object: crate::binary::references::unit_object(self.dwarf, unit),
                        cu_offset: match unit.header.debug_info_offset() {
                            Some(off) => off,
                            _ => continue,
                        },
                        die_offset: e.offset(),
                    };
                    fb.nodes[parent_idx].variables.push(v);
                }
                gimli::constants::DW_TAG_lexical_block
                | gimli::constants::DW_TAG_inlined_subroutine => {
                    let mut bn = BlockNode::new();
                    if let Ok(ranges) = RangeExtractor::extract_all_ranges(e, unit, self.dwarf) {
                        bn.ranges = ranges;
                    }
                    bn.entry_pc =
                        self.resolve_address_attr(unit, e, gimli::constants::DW_AT_entry_pc);
                    // Record this block's DIE offset for later attribute lookups (e.g., frame base)
                    bn.die_offset = Some(e.offset());
                    let new_idx = fb.nodes.len();
                    fb.nodes.push(bn);
                    fb.nodes[parent_idx].children.push(new_idx);

                    // If this is an inlined subroutine, import origin parameters ONLY if this inline node
                    // does not already have formal_parameter children (some compilers emit them directly).
                    if e.tag() == gimli::constants::DW_TAG_inlined_subroutine {
                        // Peek direct children of this inline node to detect existing formal_parameter DIEs
                        let mut has_inline_params = false;
                        if let Ok(mut it) = unit.entries_at_offset(e.offset()) {
                            // skip self
                            let _ = it.next_entry();
                            while let Ok(Some(ce)) = it.next_dfs() {
                                if ce.depth() <= 0 {
                                    break;
                                }
                                if ce.depth() > 1 {
                                    continue;
                                }
                                if ce.tag() == gimli::constants::DW_TAG_formal_parameter {
                                    has_inline_params = true;
                                    break;
                                }
                            }
                        }
                        if !has_inline_params {
                            if let Some(attr) = e.attr(gimli::constants::DW_AT_abstract_origin) {
                                if let Ok(Some((_origin_abs, origin_unit, origin_entry))) =
                                    resolve_origin_entry(self.dwarf, unit, attr.value())
                                {
                                    if let Ok(mut iter) =
                                        origin_unit.entries_at_offset(origin_entry.offset())
                                    {
                                        // Skip the origin DIE itself
                                        let _ = iter.next_entry();
                                        while let Ok(Some(ce)) = iter.next_dfs() {
                                            // Only consider direct children of the origin DIE
                                            if ce.depth() <= 0 {
                                                break;
                                            }
                                            if ce.depth() > 1 {
                                                continue;
                                            }
                                            if ce.tag() == gimli::constants::DW_TAG_formal_parameter
                                            {
                                                let v = VarRef {
                                                    object: crate::binary::references::unit_object(
                                                        self.dwarf,
                                                        &origin_unit,
                                                    ),
                                                    cu_offset: match origin_unit
                                                        .header
                                                        .debug_info_offset()
                                                    {
                                                        Some(off) => off,
                                                        _ => continue,
                                                    },
                                                    die_offset: ce.offset(),
                                                };
                                                if let Some(node) = fb.nodes.get_mut(new_idx) {
                                                    node.variables.push(v);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // Recurse into this block
                    self.walk_children(unit, child, new_idx, fb);
                }
                gimli::constants::DW_TAG_call_site | gimli::constants::DW_TAG_GNU_call_site => {
                    self.record_call_site(unit, child, fb);
                }
                // Skip nested subprograms
                gimli::constants::DW_TAG_subprogram => {}
                _ => {}
            }
        }
    }

    fn record_call_site(
        &self,
        unit: &gimli::Unit<DwarfReader>,
        node: gimli::EntriesTreeNode<DwarfReader>,
        fb: &mut FunctionBlocks,
    ) {
        let entry = node.entry();
        let Some(return_pc) =
            self.resolve_address_attr(unit, entry, gimli::constants::DW_AT_call_return_pc)
        else {
            return;
        };

        let mut record = CallSiteRecord {
            cu_offset: fb.cu_offset,
            die_offset: entry.offset(),
            return_pc,
            call_origin: Self::resolve_call_site_origin(self.dwarf, unit, entry),
            call_target: self.resolve_call_site_target(unit, entry),
            parameters: Vec::new(),
        };

        let mut children = node.children();
        while let Ok(Some(child)) = children.next() {
            let child_entry = child.entry();
            if matches!(
                child_entry.tag(),
                gimli::constants::DW_TAG_call_site_parameter
                    | gimli::constants::DW_TAG_GNU_call_site_parameter
            ) {
                if let Some(parameter) =
                    self.parse_call_site_parameter(unit, child_entry, return_pc)
                {
                    record.parameters.push(parameter);
                }
            }
        }

        fb.call_sites.entry(return_pc).or_default().push(record);
    }

    fn declaration_origins(
        dwarf: &gimli::Dwarf<DwarfReader>,
        unit: &gimli::Unit<DwarfReader>,
        entry: &gimli::DebuggingInformationEntry<DwarfReader>,
    ) -> Vec<(crate::DwarfObjectId, gimli::DebugInfoOffset)> {
        fn visit(
            dwarf: &gimli::Dwarf<DwarfReader>,
            unit: &gimli::Unit<DwarfReader>,
            entry: &gimli::DebuggingInformationEntry<DwarfReader>,
            output: &mut Vec<(crate::DwarfObjectId, gimli::DebugInfoOffset)>,
        ) {
            if output.len() >= 64 {
                return;
            }
            for attr in [gimli::DW_AT_specification, gimli::DW_AT_abstract_origin] {
                if let Some(value) = entry.attr_value(attr) {
                    if let Ok(Some((offset, target, origin))) =
                        resolve_origin_entry(dwarf, unit, value)
                    {
                        let key = (
                            crate::binary::references::unit_object(dwarf, &target),
                            offset,
                        );
                        if !output.contains(&key) {
                            output.push(key);
                            visit(dwarf, &target, &origin, output);
                        }
                    }
                }
            }
        }
        if dwarf.sup().is_none() {
            return Vec::new();
        }
        let mut output = Vec::new();
        visit(dwarf, unit, entry, &mut output);
        output
    }

    fn resolve_call_site_origin(
        dwarf: &gimli::Dwarf<DwarfReader>,
        unit: &gimli::Unit<DwarfReader>,
        entry: &gimli::DebuggingInformationEntry<DwarfReader>,
    ) -> Option<(crate::DwarfObjectId, gimli::DebugInfoOffset)> {
        entry
            .attr_value(gimli::constants::DW_AT_call_origin)
            .and_then(|value| {
                resolve_origin_entry(dwarf, unit, value).ok().flatten().map(
                    |(debug_info_offset, target, _)| {
                        (
                            crate::binary::references::unit_object(dwarf, &target),
                            debug_info_offset,
                        )
                    },
                )
            })
    }

    fn resolve_call_site_target(
        &self,
        unit: &gimli::Unit<DwarfReader>,
        entry: &gimli::DebuggingInformationEntry<DwarfReader>,
    ) -> Option<u64> {
        call_site::target_address(self.dwarf, unit, entry)
    }

    fn parse_call_site_parameter(
        &self,
        unit: &gimli::Unit<DwarfReader>,
        entry: &gimli::DebuggingInformationEntry<DwarfReader>,
        return_pc: u64,
    ) -> Option<CallSiteParameter> {
        let parsed = call_site::parameter(self.dwarf, unit, entry, return_pc)?;
        Some(CallSiteParameter {
            callee_register: parsed.callee_register,
            caller_value_steps: parsed.caller_value_steps,
        })
    }

    fn resolve_address_attr(
        &self,
        unit: &gimli::Unit<DwarfReader>,
        entry: &gimli::DebuggingInformationEntry<DwarfReader>,
        attr_name: gimli::DwAt,
    ) -> Option<u64> {
        let attr = entry.attr(attr_name)?;
        match attr.value() {
            gimli::AttributeValue::Addr(addr) => Some(addr),
            gimli::AttributeValue::DebugAddrIndex(index) => self.dwarf.address(unit, index).ok(),
            _ => None,
        }
    }

    fn call_site_targets_function(
        callee: &FunctionBlocks,
        call_origin: Option<(crate::DwarfObjectId, gimli::DebugInfoOffset)>,
        call_target: Option<u64>,
    ) -> bool {
        if call_origin.is_some_and(|origin| callee.declaration_origins.contains(&origin))
            || (callee.abs_die_offset.is_some()
                && call_origin
                    == callee
                        .abs_die_offset
                        .map(|offset| (crate::DwarfObjectId::Primary, offset)))
        {
            return true;
        }
        call_target
            .map(|target| callee.function_contains_pc(target))
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::{dwarf_reader_from_arc, dwarf_reader_from_arc_with_endian};
    use gimli::constants;
    use gimli::write::{
        Address, AttributeValue as WriteAttributeValue, Dwarf as WriteDwarf, EndianVec,
        Expression as WriteExpression, LineProgram, Sections, Unit,
    };
    use gimli::{BigEndian, Format, LittleEndian, Register};
    use std::sync::Arc;

    #[test]
    fn repeated_gap_lookups_build_each_cu_once_and_retry_failed_scans() {
        let cu = gimli::DebugInfoOffset(0);
        let index = RwLock::new(BlockIndex::new());
        BlockIndex::ensure_units(&index, [cu], |_| None);
        let mut scans = 0;
        for pc in [0x1001, 0x1002, 0x1003] {
            BlockIndex::ensure_units(&index, [cu, cu], |offset| {
                scans += 1;
                let mut function = FunctionBlocks::new(offset, gimli::UnitOffset(1));
                function.ranges = vec![(0x1000, 0x1001), (0x1004, 0x1005)];
                Some(vec![function])
            });
            assert!(index.read().unwrap().find_function_by_pc(pc).is_none());
        }
        let index = index.read().unwrap();
        assert_eq!(scans, 1);
        assert_eq!(index.functions.len(), 1);
        assert!(index.find_function_by_pc(0x1004).is_some());
    }

    #[test]
    fn concurrent_unit_scan_can_read_and_publish_without_duplicate_functions() {
        let index = RwLock::new(BlockIndex::new());
        let cu = gimli::DebugInfoOffset(7);
        BlockIndex::ensure_units(&index, [cu], |offset| {
            assert!(index.try_write().is_ok(), "scan holds an index lock");
            // Simulate a competing lookup finishing first.
            BlockIndex::ensure_units(&index, [cu], |_| {
                Some(vec![FunctionBlocks::new(offset, gimli::UnitOffset(1))])
            });
            Some(vec![FunctionBlocks::new(offset, gimli::UnitOffset(2))])
        });
        let index = index.read().unwrap();
        assert_eq!(index.functions.len(), 1);
        assert_eq!(index.functions[0].die_offset, gimli::UnitOffset(1));
    }

    #[test]
    fn block_path_for_pc_ignores_non_containing_siblings() {
        const PC: u64 = 0x2000;
        const NON_MATCHING_SIBLINGS: usize = 8;

        let mut function = FunctionBlocks::new(gimli::DebugInfoOffset(0), gimli::UnitOffset(0));
        for index in 0..NON_MATCHING_SIBLINGS {
            let mut sibling = BlockNode::new();
            let start = 0x1000 + index as u64 * 2;
            sibling.ranges.push((start, start + 1));
            function.nodes.push(sibling);
            function.nodes[0].children.push(index + 1);
        }

        let mut matching_sibling = BlockNode::new();
        matching_sibling.ranges.push((PC, PC + 1));
        function.nodes.push(matching_sibling);
        let matching_index = function.nodes.len() - 1;
        function.nodes[0].children.push(matching_index);

        assert_eq!(function.block_path_for_pc(PC), vec![0, matching_index]);
    }

    #[test]
    fn block_path_for_pc_selects_the_deepest_overlapping_branch() {
        const PC: u64 = 0x2000;

        let mut function = FunctionBlocks::new(gimli::DebugInfoOffset(0), gimli::UnitOffset(0));
        let mut shallow = BlockNode::new();
        shallow.ranges.push((PC, PC + 1));
        function.nodes.push(shallow);
        function.nodes[0].children.push(1);

        let mut outer = BlockNode::new();
        outer.ranges.push((PC, PC + 1));
        function.nodes.push(outer);
        function.nodes[0].children.push(2);

        let mut inner = BlockNode::new();
        inner.ranges.push((PC, PC + 1));
        function.nodes.push(inner);
        function.nodes[2].children.push(3);

        assert_eq!(function.block_path_for_pc(PC), vec![0, 2, 3]);
    }

    fn build_call_site_fixture(
        call_site_tag: gimli::DwTag,
        parameter_tag: gimli::DwTag,
        value_attr: gimli::DwAt,
    ) -> (gimli::Dwarf<DwarfReader>, gimli::DebugInfoOffset) {
        let version = if call_site_tag == constants::DW_TAG_call_site {
            5
        } else {
            4
        };
        let encoding = gimli::Encoding {
            format: Format::Dwarf32,
            version,
            address_size: 8,
        };

        let mut dwarf = WriteDwarf::new();
        let unit_id = dwarf.units.add(Unit::new(encoding, LineProgram::none()));
        let unit = dwarf.units.get_mut(unit_id);
        let root = unit.root();

        let subprogram_id = unit.add(root, constants::DW_TAG_subprogram);
        let subprogram = unit.get_mut(subprogram_id);
        subprogram.set(
            constants::DW_AT_name,
            WriteAttributeValue::String(b"call_site_fixture".to_vec()),
        );
        subprogram.set(
            constants::DW_AT_low_pc,
            WriteAttributeValue::Address(Address::Constant(0x1000)),
        );
        subprogram.set(constants::DW_AT_high_pc, WriteAttributeValue::Udata(0x40));

        let inline_id = unit.add(subprogram_id, constants::DW_TAG_inlined_subroutine);
        let inline_entry = unit.get_mut(inline_id);
        inline_entry.set(
            constants::DW_AT_low_pc,
            WriteAttributeValue::Address(Address::Constant(0x1010)),
        );
        inline_entry.set(constants::DW_AT_high_pc, WriteAttributeValue::Udata(0x10));
        inline_entry.set(
            constants::DW_AT_entry_pc,
            WriteAttributeValue::Address(Address::Constant(0x1010)),
        );

        let call_site_id = unit.add(inline_id, call_site_tag);
        unit.get_mut(call_site_id).set(
            constants::DW_AT_call_return_pc,
            WriteAttributeValue::Address(Address::Constant(0x1018)),
        );

        let first_param_id = unit.add(call_site_id, parameter_tag);
        let first_param = unit.get_mut(first_param_id);
        let mut first_location = WriteExpression::new();
        first_location.op_reg(Register(5));
        first_param.set(
            constants::DW_AT_location,
            WriteAttributeValue::Exprloc(first_location),
        );
        let mut first_value = WriteExpression::new();
        first_value.op_breg(Register(3), -1);
        first_param.set(value_attr, WriteAttributeValue::Exprloc(first_value));

        let second_param_id = unit.add(call_site_id, parameter_tag);
        let second_param = unit.get_mut(second_param_id);
        let mut second_location = WriteExpression::new();
        second_location.op_reg(Register(4));
        second_param.set(
            constants::DW_AT_location,
            WriteAttributeValue::Exprloc(second_location),
        );
        let mut second_value = WriteExpression::new();
        second_value.op_constu(42);
        second_param.set(value_attr, WriteAttributeValue::Exprloc(second_value));

        let mut sections = Sections::new(EndianVec::new(LittleEndian));
        dwarf.write(&mut sections).unwrap();

        let dwarf_sections: gimli::DwarfSections<Vec<u8>> = gimli::DwarfSections::load(|id| {
            Ok::<_, gimli::Error>(
                sections
                    .get(id)
                    .map(|section| section.slice().to_vec())
                    .unwrap_or_default(),
            )
        })
        .unwrap();

        let read_dwarf = dwarf_sections
            .borrow(|section| dwarf_reader_from_arc(Arc::<[u8]>::from(section.as_slice())));
        let mut units = read_dwarf.units();
        let header = units.next().unwrap().unwrap();
        let cu_offset = header.debug_info_offset().unwrap();
        (read_dwarf, cu_offset)
    }

    fn build_incoming_call_site_fixture() -> (gimli::Dwarf<DwarfReader>, gimli::DebugInfoOffset) {
        build_incoming_call_site_fixture_with_target(IncomingCallSiteTarget::CallOrigin)
    }

    #[derive(Clone, Copy)]
    enum IncomingCallSiteTarget {
        CallOrigin,
        CallTargetAttr,
        CallTargetExpr,
        LowPcOnly,
    }

    fn build_incoming_call_site_fixture_with_target(
        target_kind: IncomingCallSiteTarget,
    ) -> (gimli::Dwarf<DwarfReader>, gimli::DebugInfoOffset) {
        let encoding = gimli::Encoding {
            format: Format::Dwarf32,
            version: 5,
            address_size: 8,
        };

        let mut dwarf = WriteDwarf::new();
        let unit_id = dwarf.units.add(Unit::new(encoding, LineProgram::none()));
        let unit = dwarf.units.get_mut(unit_id);
        let root = unit.root();

        let caller_id = unit.add(root, constants::DW_TAG_subprogram);
        let caller = unit.get_mut(caller_id);
        caller.set(
            constants::DW_AT_name,
            WriteAttributeValue::String(b"caller".to_vec()),
        );
        caller.set(
            constants::DW_AT_low_pc,
            WriteAttributeValue::Address(Address::Constant(0x1000)),
        );
        caller.set(constants::DW_AT_high_pc, WriteAttributeValue::Udata(0x40));

        let callee_id = unit.add(root, constants::DW_TAG_subprogram);
        let callee = unit.get_mut(callee_id);
        callee.set(
            constants::DW_AT_name,
            WriteAttributeValue::String(b"callee".to_vec()),
        );
        callee.set(
            constants::DW_AT_low_pc,
            WriteAttributeValue::Address(Address::Constant(0x1200)),
        );
        callee.set(constants::DW_AT_high_pc, WriteAttributeValue::Udata(0x10));

        let call_site_id = unit.add(caller_id, constants::DW_TAG_call_site);
        match target_kind {
            IncomingCallSiteTarget::CallOrigin => {
                unit.get_mut(call_site_id).set(
                    constants::DW_AT_call_origin,
                    WriteAttributeValue::UnitRef(callee_id),
                );
            }
            IncomingCallSiteTarget::CallTargetAttr => {
                unit.get_mut(call_site_id).set(
                    constants::DW_AT_call_target,
                    WriteAttributeValue::Address(Address::Constant(0x1200)),
                );
            }
            IncomingCallSiteTarget::CallTargetExpr => {
                let mut target_expr = WriteExpression::new();
                target_expr.op_addr(Address::Constant(0x1200));
                unit.get_mut(call_site_id).set(
                    constants::DW_AT_call_target,
                    WriteAttributeValue::Exprloc(target_expr),
                );
            }
            IncomingCallSiteTarget::LowPcOnly => {
                unit.get_mut(call_site_id).set(
                    constants::DW_AT_low_pc,
                    WriteAttributeValue::Address(Address::Constant(0x1014)),
                );
            }
        }
        unit.get_mut(call_site_id).set(
            constants::DW_AT_call_return_pc,
            WriteAttributeValue::Address(Address::Constant(0x1018)),
        );

        let param_id = unit.add(call_site_id, constants::DW_TAG_call_site_parameter);
        let param = unit.get_mut(param_id);
        let mut location = WriteExpression::new();
        location.op_reg(Register(5));
        param.set(
            constants::DW_AT_location,
            WriteAttributeValue::Exprloc(location),
        );
        let mut value = WriteExpression::new();
        value.op_constu(42);
        param.set(
            constants::DW_AT_call_value,
            WriteAttributeValue::Exprloc(value),
        );

        let mut sections = Sections::new(EndianVec::new(LittleEndian));
        dwarf.write(&mut sections).unwrap();

        let dwarf_sections: gimli::DwarfSections<Vec<u8>> = gimli::DwarfSections::load(|id| {
            Ok::<_, gimli::Error>(
                sections
                    .get(id)
                    .map(|section| section.slice().to_vec())
                    .unwrap_or_default(),
            )
        })
        .unwrap();

        let read_dwarf = dwarf_sections
            .borrow(|section| dwarf_reader_from_arc(Arc::<[u8]>::from(section.as_slice())));
        let mut units = read_dwarf.units();
        let header = units.next().unwrap().unwrap();
        let cu_offset = header.debug_info_offset().unwrap();
        (read_dwarf, cu_offset)
    }

    fn build_big_endian_call_target_expr_fixture(
    ) -> (gimli::Dwarf<DwarfReader>, gimli::DebugInfoOffset) {
        let encoding = gimli::Encoding {
            format: Format::Dwarf32,
            version: 5,
            address_size: 8,
        };

        let mut dwarf = WriteDwarf::new();
        let unit_id = dwarf.units.add(Unit::new(encoding, LineProgram::none()));
        let unit = dwarf.units.get_mut(unit_id);
        let root = unit.root();

        let caller_id = unit.add(root, constants::DW_TAG_subprogram);
        let caller = unit.get_mut(caller_id);
        caller.set(
            constants::DW_AT_name,
            WriteAttributeValue::String(b"caller".to_vec()),
        );
        caller.set(
            constants::DW_AT_low_pc,
            WriteAttributeValue::Address(Address::Constant(0x1000)),
        );
        caller.set(constants::DW_AT_high_pc, WriteAttributeValue::Udata(0x40));

        let callee_id = unit.add(root, constants::DW_TAG_subprogram);
        let callee = unit.get_mut(callee_id);
        callee.set(
            constants::DW_AT_name,
            WriteAttributeValue::String(b"callee".to_vec()),
        );
        callee.set(
            constants::DW_AT_low_pc,
            WriteAttributeValue::Address(Address::Constant(0x1200)),
        );
        callee.set(constants::DW_AT_high_pc, WriteAttributeValue::Udata(0x10));

        let call_site_id = unit.add(caller_id, constants::DW_TAG_call_site);
        let mut target_expr = WriteExpression::new();
        target_expr.op_addr(Address::Constant(0x1200));
        unit.get_mut(call_site_id).set(
            constants::DW_AT_call_target,
            WriteAttributeValue::Exprloc(target_expr),
        );
        unit.get_mut(call_site_id).set(
            constants::DW_AT_call_return_pc,
            WriteAttributeValue::Address(Address::Constant(0x1018)),
        );

        let param_id = unit.add(call_site_id, constants::DW_TAG_call_site_parameter);
        let param = unit.get_mut(param_id);
        let mut location = WriteExpression::new();
        location.op_reg(Register(5));
        param.set(
            constants::DW_AT_location,
            WriteAttributeValue::Exprloc(location),
        );
        let mut value = WriteExpression::new();
        value.op_constu(42);
        param.set(
            constants::DW_AT_call_value,
            WriteAttributeValue::Exprloc(value),
        );

        let mut sections = Sections::new(EndianVec::new(BigEndian));
        dwarf.write(&mut sections).unwrap();

        let dwarf_sections: gimli::DwarfSections<Vec<u8>> = gimli::DwarfSections::load(|id| {
            Ok::<_, gimli::Error>(
                sections
                    .get(id)
                    .map(|section| section.slice().to_vec())
                    .unwrap_or_default(),
            )
        })
        .unwrap();

        let read_dwarf = dwarf_sections.borrow(|section| {
            dwarf_reader_from_arc_with_endian(
                Arc::<[u8]>::from(section.as_slice()),
                gimli::RunTimeEndian::Big,
            )
        });
        let mut units = read_dwarf.units();
        let header = units.next().unwrap().unwrap();
        let cu_offset = header.debug_info_offset().unwrap();
        (read_dwarf, cu_offset)
    }

    #[test]
    fn build_for_unit_indexes_standard_call_site_values() {
        let (dwarf, cu_offset) = build_call_site_fixture(
            constants::DW_TAG_call_site,
            constants::DW_TAG_call_site_parameter,
            constants::DW_AT_call_value,
        );
        let builder = BlockIndexBuilder::new(&dwarf);
        let functions = builder
            .build_for_unit(cu_offset)
            .expect("fixture CU should build");
        let function = functions
            .first()
            .expect("fixture should contain one function");

        let records = function
            .call_sites
            .get(&0x1018)
            .map(Vec::as_slice)
            .expect("call-site return_pc should be indexed");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].cu_offset, cu_offset);
        assert_eq!(records[0].return_pc, 0x1018);
        assert_eq!(records[0].parameters.len(), 2);
        assert_eq!(records[0].parameters[0].callee_register, 5);
        assert_eq!(
            records[0].parameters[0].caller_value_steps,
            vec![
                PlanExprOp::LoadRegister(3),
                PlanExprOp::PushConstant(-1),
                PlanExprOp::Add,
            ]
        );
        assert_eq!(records[0].parameters[1].callee_register, 4);
        assert_eq!(
            records[0].parameters[1].caller_value_steps,
            vec![PlanExprOp::PushConstant(42)]
        );
    }

    #[test]
    fn build_for_unit_indexes_gnu_call_site_values() {
        let (dwarf, cu_offset) = build_call_site_fixture(
            constants::DW_TAG_GNU_call_site,
            constants::DW_TAG_GNU_call_site_parameter,
            constants::DW_AT_GNU_call_site_value,
        );
        let builder = BlockIndexBuilder::new(&dwarf);
        let functions = builder
            .build_for_unit(cu_offset)
            .expect("fixture CU should build");
        let function = functions
            .first()
            .expect("fixture should contain one function");

        let records = function
            .call_sites
            .get(&0x1018)
            .map(Vec::as_slice)
            .expect("GNU call-site return_pc should be indexed");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].cu_offset, cu_offset);
        assert_eq!(records[0].parameters.len(), 2);
        assert_eq!(records[0].parameters[0].callee_register, 5);
        assert_eq!(
            records[0].parameters[0].caller_value_steps,
            vec![
                PlanExprOp::LoadRegister(3),
                PlanExprOp::PushConstant(-1),
                PlanExprOp::Add,
            ]
        );
    }

    #[test]
    fn build_for_unit_indexes_entry_value_call_site_values_as_caller_register_loads() {
        let version = 5;
        let encoding = gimli::Encoding {
            format: Format::Dwarf32,
            version,
            address_size: 8,
        };

        let mut dwarf = WriteDwarf::new();
        let unit_id = dwarf.units.add(Unit::new(encoding, LineProgram::none()));
        let unit = dwarf.units.get_mut(unit_id);
        let root = unit.root();

        let subprogram_id = unit.add(root, constants::DW_TAG_subprogram);
        let subprogram = unit.get_mut(subprogram_id);
        subprogram.set(
            constants::DW_AT_name,
            WriteAttributeValue::String(b"entry_value_call_site_fixture".to_vec()),
        );
        subprogram.set(
            constants::DW_AT_low_pc,
            WriteAttributeValue::Address(Address::Constant(0x1000)),
        );
        subprogram.set(constants::DW_AT_high_pc, WriteAttributeValue::Udata(0x40));

        let call_site_id = unit.add(subprogram_id, constants::DW_TAG_call_site);
        unit.get_mut(call_site_id).set(
            constants::DW_AT_call_return_pc,
            WriteAttributeValue::Address(Address::Constant(0x1018)),
        );

        let param_id = unit.add(call_site_id, constants::DW_TAG_call_site_parameter);
        let param = unit.get_mut(param_id);
        let mut location = WriteExpression::new();
        location.op_reg(Register(4));
        param.set(
            constants::DW_AT_location,
            WriteAttributeValue::Exprloc(location),
        );
        let mut inner = WriteExpression::new();
        inner.op_reg(Register(4));
        let mut value = WriteExpression::new();
        value.op_entry_value(inner);
        param.set(
            constants::DW_AT_call_value,
            WriteAttributeValue::Exprloc(value),
        );

        let mut sections = Sections::new(EndianVec::new(LittleEndian));
        dwarf.write(&mut sections).unwrap();

        let dwarf_sections: gimli::DwarfSections<Vec<u8>> = gimli::DwarfSections::load(|id| {
            Ok::<_, gimli::Error>(
                sections
                    .get(id)
                    .map(|section| section.slice().to_vec())
                    .unwrap_or_default(),
            )
        })
        .unwrap();

        let read_dwarf = dwarf_sections
            .borrow(|section| dwarf_reader_from_arc(Arc::<[u8]>::from(section.as_slice())));
        let mut units = read_dwarf.units();
        let header = units.next().unwrap().unwrap();
        let cu_offset = header.debug_info_offset().unwrap();

        let builder = BlockIndexBuilder::new(&read_dwarf);
        let functions = builder
            .build_for_unit(cu_offset)
            .expect("fixture CU should build");
        let function = functions
            .first()
            .expect("fixture should contain one function");

        let records = function
            .call_sites
            .get(&0x1018)
            .map(Vec::as_slice)
            .expect("call-site return_pc should be indexed");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].parameters.len(), 1);
        assert_eq!(records[0].parameters[0].callee_register, 4);
        assert_eq!(
            records[0].parameters[0].caller_value_steps,
            vec![PlanExprOp::LoadRegister(4)]
        );
    }

    #[test]
    fn add_functions_links_incoming_call_sites_by_call_origin() {
        let (dwarf, cu_offset) = build_incoming_call_site_fixture();
        let builder = BlockIndexBuilder::new(&dwarf);
        let functions = builder
            .build_for_unit(cu_offset)
            .expect("fixture CU should build");

        let mut block_index = BlockIndex::new();
        block_index.add_functions(functions);

        let callee = block_index
            .find_function_by_pc(0x1200)
            .expect("callee function should be indexed");
        let incoming = callee
            .incoming_call_sites
            .get(&0x1018)
            .map(Vec::as_slice)
            .expect("callee should have one incoming call site");
        assert_eq!(incoming.len(), 1);
        assert_eq!(incoming[0].return_pc, 0x1018);
        assert_eq!(incoming[0].parameters.len(), 1);
        assert_eq!(incoming[0].parameters[0].callee_register, 5);
        assert_eq!(
            incoming[0].parameters[0].caller_value_steps,
            vec![PlanExprOp::PushConstant(42)]
        );
        assert_eq!(
            incoming[0].call_origin,
            callee
                .abs_die_offset
                .map(|offset| (crate::DwarfObjectId::Primary, offset))
        );
    }

    #[test]
    fn supplementary_call_origin_links_to_its_definition_without_offset_collision() {
        for object in [
            crate::DwarfObjectId::Primary,
            crate::DwarfObjectId::Supplementary,
        ] {
            let (dwarf, cu_offset) = build_incoming_call_site_fixture();
            let mut functions = BlockIndexBuilder::new(&dwarf)
                .build_for_unit(cu_offset)
                .unwrap();
            let collision = functions
                .iter()
                .find(|function| function.function_contains_pc(0x1000))
                .unwrap()
                .abs_die_offset
                .unwrap();
            let origin = (
                object,
                if object == crate::DwarfObjectId::Primary {
                    gimli::DebugInfoOffset(0x9999)
                } else {
                    collision
                },
            );
            for function in &mut functions {
                if function.function_contains_pc(0x1200) {
                    function.declaration_origins.push(origin);
                }
                for records in function.call_sites.values_mut() {
                    for record in records {
                        record.call_origin = Some(origin);
                    }
                }
            }
            let mut declaration = FunctionBlocks::new(cu_offset, gimli::UnitOffset(0));
            declaration.abs_die_offset = Some(origin.1);
            functions.push(declaration);
            let mut index = BlockIndex::new();
            index.add_functions(functions);
            assert!(index
                .find_function_by_pc(0x1000)
                .unwrap()
                .incoming_call_sites
                .is_empty());
            assert_eq!(
                index
                    .find_function_by_pc(0x1200)
                    .unwrap()
                    .incoming_call_sites[&0x1018][0]
                    .call_origin,
                Some(origin)
            );
        }
    }

    #[test]
    fn add_functions_links_incoming_call_sites_by_call_target_attr() {
        let (dwarf, cu_offset) =
            build_incoming_call_site_fixture_with_target(IncomingCallSiteTarget::CallTargetAttr);
        let builder = BlockIndexBuilder::new(&dwarf);
        let functions = builder
            .build_for_unit(cu_offset)
            .expect("fixture CU should build");

        let mut block_index = BlockIndex::new();
        block_index.add_functions(functions);

        let callee = block_index
            .find_function_by_pc(0x1200)
            .expect("callee function should be indexed");
        let incoming = callee
            .incoming_call_sites
            .get(&0x1018)
            .map(Vec::as_slice)
            .expect("callee should have one incoming call site");
        assert_eq!(incoming.len(), 1);
        assert_eq!(incoming[0].call_origin, None);
        assert_eq!(incoming[0].call_target, Some(0x1200));
    }

    #[test]
    fn add_functions_links_incoming_call_sites_by_call_target_expr() {
        let (dwarf, cu_offset) =
            build_incoming_call_site_fixture_with_target(IncomingCallSiteTarget::CallTargetExpr);
        let builder = BlockIndexBuilder::new(&dwarf);
        let functions = builder
            .build_for_unit(cu_offset)
            .expect("fixture CU should build");

        let mut block_index = BlockIndex::new();
        block_index.add_functions(functions);

        let callee = block_index
            .find_function_by_pc(0x1200)
            .expect("callee function should be indexed");
        let incoming = callee
            .incoming_call_sites
            .get(&0x1018)
            .map(Vec::as_slice)
            .expect("callee should have one incoming call site");
        assert_eq!(incoming.len(), 1);
        assert_eq!(incoming[0].call_origin, None);
        assert_eq!(incoming[0].call_target, Some(0x1200));
    }

    #[test]
    fn collect_incoming_entry_value_parameters_scans_dwarf_without_preindexed_callers() {
        let (dwarf, _cu_offset) =
            build_incoming_call_site_fixture_with_target(IncomingCallSiteTarget::CallTargetExpr);
        let builder = BlockIndexBuilder::new(&dwarf);
        let callee = FunctionBlocks {
            declaration_origins: Vec::new(),
            cu_offset: gimli::DebugInfoOffset(1),
            die_offset: gimli::UnitOffset(0),
            abs_die_offset: None,
            ranges: vec![(0x1200, 0x1210)],
            nodes: vec![],
            block_addr_map: BTreeMap::new(),
            call_sites: BTreeMap::new(),
            incoming_call_sites: BTreeMap::new(),
        };

        let incoming = builder.collect_incoming_entry_value_parameters(&callee, 5);
        assert_eq!(
            incoming,
            vec![(
                0x1018,
                CallSiteParameter {
                    callee_register: 5,
                    caller_value_steps: vec![PlanExprOp::PushConstant(42)],
                }
            )]
        );
    }

    #[test]
    fn add_functions_does_not_treat_call_site_low_pc_as_callee_target() {
        let (dwarf, cu_offset) =
            build_incoming_call_site_fixture_with_target(IncomingCallSiteTarget::LowPcOnly);
        let builder = BlockIndexBuilder::new(&dwarf);
        let functions = builder
            .build_for_unit(cu_offset)
            .expect("fixture CU should build");

        let mut block_index = BlockIndex::new();
        block_index.add_functions(functions);

        let caller = block_index
            .find_function_by_pc(0x1000)
            .expect("caller function should be indexed");
        let callee = block_index
            .find_function_by_pc(0x1200)
            .expect("callee function should be indexed");
        assert!(
            caller.incoming_call_sites.is_empty(),
            "call-site DW_AT_low_pc should not create a self-link"
        );
        assert!(
            callee.incoming_call_sites.is_empty(),
            "call-site DW_AT_low_pc should not resolve a callee link"
        );
    }

    #[test]
    fn add_functions_links_big_endian_incoming_call_sites_by_call_target_expr() {
        let (dwarf, cu_offset) = build_big_endian_call_target_expr_fixture();
        let builder = BlockIndexBuilder::new(&dwarf);
        let functions = builder
            .build_for_unit(cu_offset)
            .expect("fixture CU should build");

        let mut block_index = BlockIndex::new();
        block_index.add_functions(functions);

        let callee = block_index
            .find_function_by_pc(0x1200)
            .expect("callee function should be indexed");
        let incoming = callee
            .incoming_call_sites
            .get(&0x1018)
            .map(Vec::as_slice)
            .expect("callee should have one incoming call site");
        assert_eq!(incoming.len(), 1);
        assert_eq!(incoming[0].call_origin, None);
        assert_eq!(incoming[0].call_target, Some(0x1200));
    }
}
