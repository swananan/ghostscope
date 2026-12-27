use crate::ebpf::context::BacktraceTailCallProgram;
use crate::CompileError;
use ghostscope_protocol::{BacktraceModuleRowRange, BacktraceUnwindRow};
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct BacktraceConfig {
    /// Whether offline preparation must build display tables for this probe.
    pub needs_symbol_preparation: bool,
    pub rows: UnwindRows,
    pub tail_call_program: Option<BacktraceTailCallProgram>,
}

/// An enabled backtrace can initially have no rows. Runtime discovery can
/// supply more modules after the probe is attached.
#[derive(Debug, Clone)]
pub enum UnwindRows {
    Local(Vec<BacktraceUnwindRow>),
    Modules(ModuleRows),
}

type RangeEntry = (u64, BacktraceModuleRowRange);

/// A nonempty partition of the flat BPF row array, in bytecode order.
#[derive(Debug, Clone)]
pub struct ModuleRows {
    rows: Vec<BacktraceUnwindRow>,
    ranges: Vec<RangeEntry>,
}

impl UnwindRows {
    pub fn new(
        rows: Vec<BacktraceUnwindRow>,
        ranges: Vec<RangeEntry>,
    ) -> Result<Self, CompileError> {
        if ranges.is_empty() {
            return Ok(Self::Local(rows));
        }
        let mut cookies = HashSet::new();
        let mut next = 0;
        for (cookie, range) in &ranges {
            if !cookies.insert(*cookie) || range.row_start != next || range.row_end <= next {
                return Err(CompileError::Other(
                    "invalid backtrace module row ranges".into(),
                ));
            }
            next = range.row_end;
        }
        if next as usize != rows.len() {
            return Err(CompileError::Other(
                "backtrace module ranges must cover all rows".into(),
            ));
        }
        Ok(Self::Modules(ModuleRows { rows, ranges }))
    }

    pub fn as_slices(&self) -> (&[BacktraceUnwindRow], &[RangeEntry]) {
        match self {
            Self::Local(rows) => (rows, &[]),
            Self::Modules(modules) => (&modules.rows, &modules.ranges),
        }
    }
}

impl ModuleRows {
    pub fn iter(&self) -> impl Iterator<Item = (u64, &[BacktraceUnwindRow])> {
        self.ranges.iter().map(|(cookie, range)| {
            (
                *cookie,
                &self.rows[range.row_start as usize..range.row_end as usize],
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_ranges_must_partition_rows_in_order() {
        let range = |row_start, row_end| BacktraceModuleRowRange { row_start, row_end };
        let rows = vec![BacktraceUnwindRow::default(); 2];
        for invalid in [
            vec![(1, range(0, 1))],
            vec![(1, range(0, 3))],
            vec![(1, range(0, 0)), (2, range(0, 2))],
            vec![(1, range(1, 2))],
            vec![(1, range(0, 1)), (1, range(1, 2))],
            vec![(1, range(0, 1)), (2, range(0, 2))],
        ] {
            assert!(UnwindRows::new(rows.clone(), invalid).is_err());
        }
        let UnwindRows::Modules(modules) =
            UnwindRows::new(rows, vec![(4, range(0, 1)), (2, range(1, 2))]).unwrap()
        else {
            panic!("expected per-module rows");
        };
        assert_eq!(
            modules
                .iter()
                .map(|(id, rows)| (id, rows.len()))
                .collect::<Vec<_>>(),
            [(4, 1), (2, 1)]
        );
        assert!(matches!(
            UnwindRows::new(vec![], vec![]),
            Ok(UnwindRows::Local(_))
        ));
    }
}
