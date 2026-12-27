//! Module-local backtrace symbols. Keep ranges indexed during replay so a
//! frequently referenced signature does not have to be expanded on load.
use anyhow::{ensure, Result};
use ghostscope_dwarf::{
    DwarfAnalyzer, FunctionParameter, PreparedDisplayRange, PreparedFrameInfo, PreparedInlineFrame,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::hash::Hash;

use super::artifact::MAX_DISPLAY_RANGES;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SymbolTable {
    files: Vec<String>,
    signatures: Vec<Signature>,
    ranges: Vec<Range>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Signature {
    pub function: Option<String>,
    pub parameters: Vec<FunctionParameter>,
    pub inline_frames: Vec<PreparedInlineFrame>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Range {
    start: u64,
    end: u64,
    short: FrameRef,
    #[serde(skip_serializing_if = "Option::is_none")]
    full: Option<FrameRef>,
}

// Compact JSON tuples for the per-interval data. The primary source location
// often changes on every instruction while the signature stays the same.
#[derive(Debug, Serialize, Deserialize)]
struct FrameRef(usize, Option<Location>);

#[derive(Debug, Serialize, Deserialize)]
struct Location(usize, u32, Option<u32>);

pub(crate) struct Frame<'a> {
    pub signature: &'a Signature,
    pub location: Option<(&'a str, u32, Option<u32>)>,
}

fn intern<T: Clone + Eq + Hash>(
    ids: &mut HashMap<T, usize>,
    values: &mut Vec<T>,
    value: T,
) -> usize {
    *ids.entry(value).or_insert_with_key(|value| {
        values.push(value.clone());
        values.len() - 1
    })
}

#[derive(Default)]
struct Builder {
    table: SymbolTable,
    file_ids: HashMap<String, usize>,
    signature_ids: HashMap<Signature, usize>,
}

impl Builder {
    fn encode(&mut self, frame: PreparedFrameInfo) -> FrameRef {
        let signature = Signature {
            function: frame.function,
            parameters: frame.parameters,
            inline_frames: frame.inline_frames,
        };
        let location = frame.location.map(|line| {
            Location(
                intern(&mut self.file_ids, &mut self.table.files, line.file_path),
                line.line_number,
                line.column,
            )
        });
        FrameRef(
            intern(
                &mut self.signature_ids,
                &mut self.table.signatures,
                signature,
            ),
            location,
        )
    }

    fn push(&mut self, range: PreparedDisplayRange) {
        let distinct = range.full != range.short;
        let short = self.encode(range.short);
        let full = distinct.then(|| self.encode(range.full));
        self.table.ranges.push(Range {
            start: range.start,
            end: range.end,
            short,
            full,
        });
    }
}

impl SymbolTable {
    pub(super) fn prepare(analyzer: &DwarfAnalyzer, path: &std::path::Path) -> Result<Self> {
        let mut builder = Builder::default();
        analyzer
            .visit_prepared_display_ranges(path, MAX_DISPLAY_RANGES, |range| builder.push(range))?;
        Ok(builder.table)
    }

    pub(super) fn from_legacy(ranges: Vec<PreparedDisplayRange>) -> Self {
        let mut builder = Builder::default();
        for range in ranges {
            builder.push(range);
        }
        builder.table
    }

    pub(super) fn len(&self) -> usize {
        self.ranges.len()
    }

    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            self.len() <= MAX_DISPLAY_RANGES,
            "bundle symbol range limit exceeded"
        );
        let mut previous_end = 0;
        for range in &self.ranges {
            ensure!(
                range.start < range.end && range.start >= previous_end,
                "invalid or overlapping bundle symbol ranges"
            );
            previous_end = range.end;
            for FrameRef(signature, location) in std::iter::once(&range.short).chain(&range.full) {
                ensure!(
                    *signature < self.signatures.len(),
                    "invalid bundle signature index"
                );
                if let Some(Location(file, ..)) = location {
                    ensure!(*file < self.files.len(), "invalid bundle source file index");
                }
            }
        }
        Ok(())
    }

    pub(crate) fn lookup(&self, pc: u64, full: bool) -> Option<Frame<'_>> {
        let index = self.ranges.partition_point(|range| range.end <= pc);
        let range = self.ranges.get(index).filter(|range| range.start <= pc)?;
        let FrameRef(signature, location) = if full {
            range.full.as_ref().unwrap_or(&range.short)
        } else {
            &range.short
        };
        Some(Frame {
            signature: &self.signatures[*signature],
            location: location
                .as_ref()
                .map(|Location(file, line, column)| (self.files[*file].as_str(), *line, *column)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghostscope_dwarf::PreparedSourceLocation;

    fn frame(line_number: u32) -> PreparedFrameInfo {
        PreparedFrameInfo {
            function: Some("outer".into()),
            parameters: vec![FunctionParameter {
                name: "x".into(),
                type_name: "u32".into(),
                is_artificial: false,
            }],
            location: Some(PreparedSourceLocation {
                file_path: "source.rs".into(),
                line_number,
                column: Some(3),
            }),
            inline_frames: vec![PreparedInlineFrame {
                function: Some("inner".into()),
                location: None,
            }],
        }
    }

    #[test]
    fn shares_signatures_but_preserves_line_changes_and_inline_hashes() -> Result<()> {
        let mut full = frame(41);
        full.inline_frames[0].function = Some("inner::h1234".into());
        let table = SymbolTable::from_legacy(vec![
            PreparedDisplayRange {
                start: 10,
                end: 20,
                short: frame(40),
                full: frame(40),
            },
            PreparedDisplayRange {
                start: 21,
                end: 30,
                short: frame(41),
                full,
            },
        ]);
        let table: SymbolTable = serde_json::from_slice(&serde_json::to_vec(&table)?)?;
        table.validate()?;
        assert_eq!(table.files, ["source.rs"]);
        assert_eq!(table.signatures.len(), 2);
        for pc in [0, 9, 20, 30, u64::MAX] {
            assert!(table.lookup(pc, false).is_none());
        }
        let first = table.lookup(10, false).unwrap();
        assert_eq!(first.location, Some(("source.rs", 40, Some(3))));
        assert_eq!(table.lookup(19, true).unwrap().signature, first.signature);
        let second = table.lookup(21, false).unwrap();
        assert_eq!(second.location, Some(("source.rs", 41, Some(3))));
        assert!(std::ptr::eq(first.signature, second.signature));
        assert_eq!(second.signature.parameters, frame(41).parameters);
        assert_eq!(second.signature.inline_frames, frame(41).inline_frames);
        assert_eq!(
            table.lookup(29, true).unwrap().signature.inline_frames[0]
                .function
                .as_deref(),
            Some("inner::h1234")
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_references_in_either_display_mode() {
        let mut table = SymbolTable::from_legacy(vec![PreparedDisplayRange {
            start: 10,
            end: 20,
            short: frame(40),
            full: frame(41),
        }]);
        table.ranges[0].full = Some(FrameRef(0, Some(Location(1, 42, None))));
        assert!(table
            .validate()
            .unwrap_err()
            .to_string()
            .contains("source file index"));
        table.ranges[0].full = Some(FrameRef(1, None));
        assert!(table
            .validate()
            .unwrap_err()
            .to_string()
            .contains("signature index"));
        table.ranges[0].full = None;
        table.ranges[0].short = FrameRef(0, Some(Location(1, 42, None)));
        assert!(table.validate().is_err());
    }
}
