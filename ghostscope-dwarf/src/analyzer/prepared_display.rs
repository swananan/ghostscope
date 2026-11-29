//! Source display metadata that can be read without DWARF at runtime.
use super::DwarfAnalyzer;
use crate::{FunctionParameter, ModuleAddress, PcLineInfo};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedInlineFrame {
    pub function: Option<String>,
    pub location: Option<PreparedSourceLocation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
        let mut result: Vec<PreparedDisplayRange> = Vec::new();
        for range in boundaries.windows(2) {
            let address = ModuleAddress::new(path.to_owned(), range[0]);
            let display = |full| -> Result<PreparedFrameInfo> {
                let context = self.resolve_pc_for_display(&address, full)?;
                let mut parameters = self.function_parameters(&context).unwrap_or_default();
                parameters.retain(|parameter| !parameter.is_artificial);
                parameters.dedup_by(|a, b| a.name == b.name && a.type_name == b.type_name);
                Ok(PreparedFrameInfo {
                    function: context.function_name,
                    parameters,
                    location: context.line.map(Into::into),
                    inline_frames: context
                        .inline_chain
                        .into_iter()
                        .map(|frame| PreparedInlineFrame {
                            function: frame.function_name,
                            location: frame.call_site.map(Into::into),
                        })
                        .collect(),
                })
            };
            let short = display(false)?;
            if short.function.is_none()
                && short.location.is_none()
                && short.inline_frames.is_empty()
            {
                continue;
            }
            let full = display(true)?;
            if let Some(previous) = result.last_mut().filter(|previous| {
                previous.end == range[0] && previous.short == short && previous.full == full
            }) {
                previous.end = range[1];
                continue;
            }
            result.push(PreparedDisplayRange {
                start: range[0],
                end: range[1],
                short,
                full,
            });
        }
        Ok(result)
    }
}
