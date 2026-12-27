//! Source display metadata that can be read without DWARF at runtime.
use super::DwarfAnalyzer;
use crate::{core::demangle::RustSymbolHashDisplay, FunctionParameter, PcLineInfo};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedDisplayRange {
    pub start: u64,
    pub end: u64,
    pub short: PreparedFrameInfo,
    pub full: PreparedFrameInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedFrameInfo {
    pub function: Option<String>,
    pub parameters: Vec<FunctionParameter>,
    pub location: Option<PreparedSourceLocation>,
    pub inline_frames: Vec<PreparedInlineFrame>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedInlineFrame {
    pub function: Option<String>,
    pub location: Option<PreparedSourceLocation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedSourceLocation {
    pub file_path: String,
    pub line_number: u32,
    pub column: Option<u32>,
}

impl From<PcLineInfo> for PreparedSourceLocation {
    fn from(line: PcLineInfo) -> Self {
        // A call-site address can be the queried PC itself. Only source
        // coordinates are constant throughout a display interval.
        Self {
            file_path: line.file_path,
            line_number: line.line_number,
            column: line.column,
        }
    }
}

impl DwarfAnalyzer {
    pub fn prepare_display_ranges(
        &self,
        path: &Path,
        max_ranges: usize,
    ) -> Result<Vec<PreparedDisplayRange>> {
        let mut result = Vec::new();
        self.visit_prepared_display_ranges(path, max_ranges, |range| result.push(range))?;
        Ok(result)
    }

    /// Emit merged intervals in PC order so bundle writers can share repeated
    /// metadata without first retaining a complete copy of every frame.
    pub fn visit_prepared_display_ranges(
        &self,
        path: &Path,
        max_ranges: usize,
        mut emit: impl FnMut(PreparedDisplayRange),
    ) -> Result<()> {
        let module = self
            .modules
            .get(path)
            .context("prepared symbol module is not loaded")?;
        let boundaries = module.prepared_display_boundaries()?;
        ensure!(
            boundaries.len().saturating_sub(1) <= max_ranges,
            "prepared symbol range limit exceeded for {}",
            path.display()
        );
        let id = self
            .module_id_for_path(path)
            .context("missing semantic module id")?;
        let mut pending: Option<PreparedDisplayRange> = None;
        let mut signatures = HashMap::new();
        for range in boundaries.windows(2) {
            let pc = range[0];
            // This is a single sweep over the module. Keep the interactive PC
            // cache intact and resolve scopes and source coordinates only once.
            let (_, function, _, inline_chain) =
                module.resolve_pc_scopes(id, pc).unwrap_or_default();
            let parameters = match function {
                Some(function) => signatures
                    .entry(function)
                    .or_insert_with(|| {
                        let mut parameters =
                            module.function_parameters(function).unwrap_or_default();
                        parameters.retain(|parameter| !parameter.is_artificial);
                        parameters.dedup_by(|a, b| a.name == b.name && a.type_name == b.type_name);
                        parameters
                    })
                    .as_slice(),
                None => &[],
            };
            let location = module
                .lookup_source_location(pc)
                .map(|line| PreparedSourceLocation {
                    file_path: line.file_path,
                    line_number: line.line_number,
                    column: line.column,
                });
            let display = |hashes| PreparedFrameInfo {
                function: module.find_function_name_by_address_for_display(pc, hashes),
                parameters: parameters.to_vec(),
                location: location.clone(),
                inline_frames: inline_chain
                    .iter()
                    .map(|inline| PreparedInlineFrame {
                        function: module.find_inline_function_name_for_display(inline, hashes),
                        location: inline.call_site.clone().map(Into::into),
                    })
                    .collect(),
            };
            let short = display(RustSymbolHashDisplay::Hidden);
            if short.function.is_none()
                && short.location.is_none()
                && short.inline_frames.is_empty()
            {
                continue;
            }
            let full = display(RustSymbolHashDisplay::Shown);
            if let Some(previous) = pending.as_mut().filter(|previous| {
                previous.end == range[0] && previous.short == short && previous.full == full
            }) {
                previous.end = range[1];
                continue;
            }
            if let Some(previous) = pending.replace(PreparedDisplayRange {
                start: range[0],
                end: range[1],
                short,
                full,
            }) {
                emit(previous);
            }
        }
        if let Some(last) = pending {
            emit(last);
        }
        Ok(())
    }
}
