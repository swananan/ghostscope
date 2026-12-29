use crate::{
    binary::DwarfReader,
    core::{normalize_demangled_signature, symbol_name_matches_query, Result},
};
use gimli::{Reader, Section};
use std::{
    collections::{hash_map::Entry, HashMap},
    sync::OnceLock,
};

const VERSION_9_HEADER_SIZE: usize = 7 * std::mem::size_of::<u32>();
const LEGACY_HEADER_SIZE: usize = 6 * std::mem::size_of::<u32>();
const CU_RECORD_SIZE: usize = 2 * std::mem::size_of::<u64>();
const TYPE_CU_RECORD_SIZE: usize = 3 * std::mem::size_of::<u64>();
const ADDRESS_RECORD_SIZE: usize = 2 * std::mem::size_of::<u64>() + std::mem::size_of::<u32>();
const SYMBOL_SLOT_SIZE: usize = 2 * std::mem::size_of::<u32>();
const CU_INDEX_MASK: u32 = 0x00ff_ffff;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum GdbSymbolKind {
    Type,
    Variable,
    Function,
    Other,
}

impl GdbSymbolKind {
    fn from_attributes(attributes: u32) -> Option<Self> {
        match (attributes >> 28) & 0x7 {
            1 => Some(Self::Type),
            2 => Some(Self::Variable),
            3 => Some(Self::Function),
            4 => Some(Self::Other),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct GdbSymbol {
    pub(crate) cu_offset: gimli::DebugInfoOffset,
    pub(crate) kind: GdbSymbolKind,
    pub(crate) is_static: bool,
}

#[derive(Debug, Clone, Copy)]
struct GdbIndexLayout {
    cu_list: usize,
    type_cu_list: usize,
    address_area: usize,
    symbol_table: usize,
    shortcut_table: usize,
    constant_pool: usize,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum GdbUnitKind {
    Compilation,
    Type,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct GdbUnit {
    offset: gimli::DebugInfoOffset,
    kind: GdbUnitKind,
}

enum UnitOrder {
    SectionOffset,
    IndexList,
    IdenticalAddresses,
}

impl GdbUnit {
    // The DWARF range list may be unordered, overlapping or split across
    // multiple adjacent entries that GDB coalesced into one address record.
    fn root_ranges(self, dwarf: &gimli::Dwarf<DwarfReader>) -> Result<Vec<gimli::Range>> {
        let unit = dwarf.unit(dwarf.unit_header(self.offset)?)?;
        let mut ranges = dwarf.unit_ranges(&unit)?;
        let mut valid = Vec::new();
        while let Some(range) = ranges.next()? {
            if range.begin < range.end {
                valid.push(range);
            }
        }
        anyhow::ensure!(
            !valid.is_empty(),
            ".gdb_index has ambiguous CU numbering: no root ranges for CU 0x{:x}",
            self.offset.0
        );
        valid.sort_unstable_by_key(|r| r.begin);
        valid.dedup_by(|next, previous| {
            if next.begin <= previous.end {
                previous.end = previous.end.max(next.end);
                true
            } else {
                false
            }
        });
        Ok(valid)
    }
}

#[derive(Debug, Default)]
struct GdbSymbolNames {
    functions: Vec<String>,
    variables: Vec<String>,
    types: Vec<String>,
    others: Vec<String>,
}

impl GdbSymbolNames {
    fn get(&self, kind: GdbSymbolKind) -> &[String] {
        match kind {
            GdbSymbolKind::Function => &self.functions,
            GdbSymbolKind::Variable => &self.variables,
            GdbSymbolKind::Type => &self.types,
            GdbSymbolKind::Other => &self.others,
        }
    }

    fn get_mut(&mut self, kind: GdbSymbolKind) -> &mut Vec<String> {
        match kind {
            GdbSymbolKind::Function => &mut self.functions,
            GdbSymbolKind::Variable => &mut self.variables,
            GdbSymbolKind::Type => &mut self.types,
            GdbSymbolKind::Other => &mut self.others,
        }
    }

    fn sort_and_deduplicate(&mut self) {
        for names in [
            &mut self.functions,
            &mut self.variables,
            &mut self.types,
            &mut self.others,
        ] {
            names.sort_unstable();
            names.dedup();
        }
    }
}

/// Read-only view of a GDB mapped DWARF index.
///
/// The backing reader points directly at the ELF section. All offsets and
/// vector lengths are checked before use so an unusable index can be rejected
/// and the caller can fall back to ordinary DWARF parsing.
#[derive(Debug)]
pub(crate) struct GdbIndex {
    data: DwarfReader,
    version: u32,
    layout: GdbIndexLayout,
    compilation_unit_count: usize,
    type_unit_count: usize,
    units: Vec<GdbUnit>,
    address_count: usize,
    /// Largest end address in each address record and every preceding record.
    address_prefix_max_end: Vec<u64>,
    symbol_slot_count: usize,
    symbol_names: OnceLock<GdbSymbolNames>,
    // Slots for GDB-qualified functions whose DW_AT_name may be unqualified.
    qualified_functions_by_leaf: HashMap<String, Vec<usize>>,
}

impl GdbIndex {
    pub(crate) fn load(data: DwarfReader, dwarf: &gimli::Dwarf<DwarfReader>) -> Result<Self> {
        let (mut index, list_order) = Self::parse(data)?;
        index.validate_debug_info_size(dwarf.debug_info.reader().len())?;
        index.validate_unit_headers(dwarf)?;
        if let Some(units) = list_order {
            match index.order_from_ranges(dwarf, &units)? {
                UnitOrder::SectionOffset => {}
                UnitOrder::IndexList => index.units = units,
                UnitOrder::IdenticalAddresses => {
                    index.qualified_functions_by_leaf = index.validate_symbol_data(Some(&units))?;
                    return Ok(index);
                }
            }
        }
        index.qualified_functions_by_leaf = index.validate_symbol_data(None)?;
        Ok(index)
    }

    fn parse(data: DwarfReader) -> Result<(Self, Option<Vec<GdbUnit>>)> {
        let length = data.len();
        if length < LEGACY_HEADER_SIZE {
            anyhow::bail!(".gdb_index header is truncated");
        }

        let version = Self::read_u32(&data, 0)?;
        if !(7..=9).contains(&version) {
            anyhow::bail!("unsupported .gdb_index version {version}; expected 7 through 9");
        }

        let header_size = if version == 9 {
            VERSION_9_HEADER_SIZE
        } else {
            LEGACY_HEADER_SIZE
        };
        if length < header_size {
            anyhow::bail!(".gdb_index version {version} header is truncated");
        }

        let cu_list = Self::read_offset(&data, 1)?;
        let type_cu_list = Self::read_offset(&data, 2)?;
        let address_area = Self::read_offset(&data, 3)?;
        let symbol_table = Self::read_offset(&data, 4)?;
        let (shortcut_table, constant_pool) = if version == 9 {
            (Self::read_offset(&data, 5)?, Self::read_offset(&data, 6)?)
        } else {
            let constant_pool = Self::read_offset(&data, 5)?;
            (constant_pool, constant_pool)
        };
        let layout = GdbIndexLayout {
            cu_list,
            type_cu_list,
            address_area,
            symbol_table,
            shortcut_table,
            constant_pool,
        };
        Self::validate_layout(length, header_size, version, layout)?;

        let compilation_unit_count = (type_cu_list - cu_list) / CU_RECORD_SIZE;
        let type_unit_count = (address_area - type_cu_list) / TYPE_CU_RECORD_SIZE;
        let unit_count = compilation_unit_count
            .checked_add(type_unit_count)
            .ok_or_else(|| anyhow::anyhow!(".gdb_index CU count overflow"))?;
        let mut units = Vec::with_capacity(unit_count);

        // The index stores compilation units first, then type units.
        for index in 0..compilation_unit_count {
            let record = cu_list + index * CU_RECORD_SIZE;
            let offset = usize::try_from(Self::read_u64(&data, record)?)?;
            units.push(GdbUnit {
                offset: gimli::DebugInfoOffset(offset),
                kind: GdbUnitKind::Compilation,
            });
        }
        for index in 0..type_unit_count {
            let record = type_cu_list + index * TYPE_CU_RECORD_SIZE;
            let offset = usize::try_from(Self::read_u64(&data, record)?)?;
            units.push(GdbUnit {
                offset: gimli::DebugInfoOffset(offset),
                kind: GdbUnitKind::Type,
            });
        }
        // Older GDBs number DWARF5 units by .debug_info offset. GDB 17
        // numbers them in list order, without changing the index version.
        // Keep both candidates only when their ordering differs.
        let mut list_order =
            (version == 9 && type_unit_count != 0 && !units.is_sorted_by_key(|unit| unit.offset.0))
                .then(|| units.clone());
        units.sort_unstable_by_key(|unit| unit.offset.0);
        if units
            .windows(2)
            .any(|pair| pair[0].offset == pair[1].offset)
        {
            anyhow::bail!(".gdb_index contains duplicate CU offsets");
        }
        let address_count = (symbol_table - address_area) / ADDRESS_RECORD_SIZE;
        let symbol_slot_count = (shortcut_table - symbol_table) / SYMBOL_SLOT_SIZE;
        if symbol_slot_count != 0 && !symbol_slot_count.is_power_of_two() {
            anyhow::bail!(".gdb_index symbol table size is not a power of two");
        }

        let mut index = Self {
            data,
            version,
            layout,
            compilation_unit_count,
            type_unit_count,
            units,
            address_count,
            address_prefix_max_end: Vec::with_capacity(address_count),
            symbol_slot_count,
            symbol_names: OnceLock::new(),
            qualified_functions_by_leaf: HashMap::new(),
        };
        let mut previous_low = None;
        let mut max_end = 0;
        for address_index in 0..address_count {
            let (low, high, cu_index) = index.read_address(address_index)?;
            // Only compilation units own addresses. Discard an impossible
            // numbering before consulting DWARF. Every record is checked again
            // against the chosen order in validate_debug_info_size.
            if cu_index >= compilation_unit_count {
                list_order = None;
            } else if let Some(units) =
                list_order.take_if(|_| index.units[cu_index].kind == GdbUnitKind::Type)
            {
                index.units = units;
            }
            if previous_low.is_some_and(|previous| low < previous) {
                anyhow::bail!(".gdb_index address records are not ordered");
            }
            previous_low = Some(low);
            max_end = max_end.max(high);
            index.address_prefix_max_end.push(max_end);
        }
        Ok((index, list_order))
    }

    // Both orders map every address to a compilation unit. Only read CU
    // roots where those units differ, caching the ranges for repeated records.
    fn order_from_ranges(
        &self,
        dwarf: &gimli::Dwarf<DwarfReader>,
        list_order: &[GdbUnit],
    ) -> Result<UnitOrder> {
        let mut cache = HashMap::new();
        let mut covers = |unit: GdbUnit, low, high| -> Result<bool> {
            let ranges = match cache.entry(unit.offset) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(unit.root_ranges(dwarf)?),
            };
            let i = ranges.partition_point(|r| r.end <= low);
            Ok(ranges
                .get(i)
                .is_some_and(|r| r.begin <= low && high <= r.end))
        };

        let mut different = false;
        let mut offset_valid = true;
        let mut list_valid = true;
        for i in 0..self.address_count {
            let (low, high, cu) = self.read_address(i)?;
            if self.units[cu] == list_order[cu] || low >= high {
                continue;
            }
            different = true;
            offset_valid &= covers(self.units[cu], low, high)?;
            list_valid &= covers(list_order[cu], low, high)?;
        }
        match (offset_valid, list_valid) {
            (true, false) => Ok(UnitOrder::SectionOffset),
            (false, true) => Ok(UnitOrder::IndexList),
            (true, true) if !different => Ok(UnitOrder::IdenticalAddresses),
            (true, true) => anyhow::bail!(".gdb_index has ambiguous address CU numbering"),
            (false, false) => anyhow::bail!(".gdb_index addresses conflict with DWARF CU ranges"),
        }
    }

    pub(crate) fn version(&self) -> u32 {
        self.version
    }

    pub(crate) fn compilation_unit_count(&self) -> usize {
        self.compilation_unit_count
    }

    pub(crate) fn compilation_unit_offsets(
        &self,
    ) -> impl Iterator<Item = gimli::DebugInfoOffset> + '_ {
        self.units
            .iter()
            .filter(|unit| unit.kind == GdbUnitKind::Compilation)
            .map(|unit| unit.offset)
    }

    fn validate_debug_info_size(&self, debug_info_size: usize) -> Result<()> {
        for index in 0..self.compilation_unit_count {
            let record = self.layout.cu_list + index * CU_RECORD_SIZE;
            let offset = usize::try_from(Self::read_u64(&self.data, record)?)?;
            let length = usize::try_from(Self::read_u64(
                &self.data,
                record + std::mem::size_of::<u64>(),
            )?)?;
            let end = offset
                .checked_add(length)
                .ok_or_else(|| anyhow::anyhow!(".gdb_index CU range overflow"))?;
            if end > debug_info_size {
                anyhow::bail!(
                    ".gdb_index CU {index} range 0x{offset:x}..0x{end:x} exceeds .debug_info size 0x{debug_info_size:x}"
                );
            }
        }
        for index in 0..self.type_unit_count {
            let record = self.layout.type_cu_list + index * TYPE_CU_RECORD_SIZE;
            let cu_offset = usize::try_from(Self::read_u64(&self.data, record)?)?;
            let type_offset = usize::try_from(Self::read_u64(
                &self.data,
                record + std::mem::size_of::<u64>(),
            )?)?;
            let type_die_offset = cu_offset
                .checked_add(type_offset)
                .ok_or_else(|| anyhow::anyhow!(".gdb_index type CU offset overflow"))?;
            if cu_offset >= debug_info_size || type_die_offset >= debug_info_size {
                anyhow::bail!(
                    ".gdb_index type CU {index} offsets 0x{cu_offset:x}/0x{type_offset:x} exceed .debug_info size 0x{debug_info_size:x}"
                );
            }
        }
        for index in 0..self.address_count {
            let (_, _, cu_index) = self.read_address(index)?;
            let Some(unit) = self.units.get(cu_index) else {
                anyhow::bail!(
                    ".gdb_index address record {index} references invalid CU index {cu_index}"
                );
            };
            if unit.kind != GdbUnitKind::Compilation {
                anyhow::bail!(
                    ".gdb_index address record {index} references type CU index {cu_index}"
                );
            }
        }
        Ok(())
    }

    fn validate_unit_headers(&self, dwarf: &gimli::Dwarf<DwarfReader>) -> Result<()> {
        for (index, unit) in self.units.iter().enumerate() {
            let header = dwarf.unit_header(unit.offset).map_err(|error| {
                anyhow::anyhow!(
                    ".gdb_index CU {index} at 0x{:x} has an invalid DWARF header: {error}",
                    unit.offset.0
                )
            })?;
            let actual_kind = match header.type_() {
                gimli::UnitType::Type { .. } | gimli::UnitType::SplitType { .. } => {
                    GdbUnitKind::Type
                }
                _ => GdbUnitKind::Compilation,
            };
            if actual_kind != unit.kind {
                anyhow::bail!(
                    ".gdb_index CU {index} at 0x{:x} has the wrong DWARF unit type",
                    unit.offset.0
                );
            }
        }
        Ok(())
    }

    // Capture qualified function slots during the existing validation pass.
    // Exact lookups can then load every matching CU without scanning all names.
    fn validate_symbol_data(
        &self,
        alternate: Option<&[GdbUnit]>,
    ) -> Result<HashMap<String, Vec<usize>>> {
        let mut qualified = HashMap::<String, Vec<usize>>::new();
        let unit_count = self.units.len();
        for slot in 0..self.symbol_slot_count {
            let (name_offset, vector_offset) = self.read_symbol_slot(slot)?;
            if name_offset == 0 && vector_offset == 0 {
                continue;
            }

            let name = self.read_pool_string(name_offset)?;
            let mut is_function = false;
            let (values_start, count) = self.symbol_vector(slot)?;
            for index in 0..count {
                let offset = values_start
                    .checked_add(index * std::mem::size_of::<u32>())
                    .ok_or_else(|| anyhow::anyhow!(".gdb_index CU vector offset overflow"))?;
                let attributes = Self::read_u32(&self.data, offset)?;
                is_function |=
                    GdbSymbolKind::from_attributes(attributes) == Some(GdbSymbolKind::Function);
                let cu_index = usize::try_from(attributes & CU_INDEX_MASK)?;
                if cu_index >= unit_count {
                    anyhow::bail!(
                        ".gdb_index symbol slot {slot} references invalid CU index {cu_index}"
                    );
                }
                // Address records may only reference units with identical
                // numbering. Refuse to guess when a symbol would move.
                if alternate.is_some_and(|units| units[cu_index] != self.units[cu_index]) {
                    anyhow::bail!(".gdb_index symbol slot {slot} has ambiguous CU numbering");
                }
            }
            if is_function && name.contains("::") {
                let leaf = crate::core::symbol_names::plain_leaf(&name);
                if leaf != name {
                    qualified.entry(leaf.to_owned()).or_default().push(slot);
                }
            }
        }
        Ok(qualified)
    }

    pub(crate) fn lookup_function_symbols(&self, name: &str) -> Result<Vec<GdbSymbol>> {
        let kind = GdbSymbolKind::Function;
        let mut symbols = self.lookup_symbol(name, kind)?;
        if let Some(slots) = self.qualified_functions_by_leaf.get(name) {
            for &slot in slots {
                symbols.extend(self.symbols_in_slot(slot, Some(kind))?);
            }
        }
        Ok(symbols)
    }

    pub(crate) fn lookup_symbol(&self, name: &str, kind: GdbSymbolKind) -> Result<Vec<GdbSymbol>> {
        let Some(slot) = self.find_symbol_slot(name)? else {
            return Ok(Vec::new());
        };
        self.symbols_in_slot(slot, Some(kind))
    }

    pub(crate) fn lookup_matching_symbols(
        &self,
        query: &str,
        kind: GdbSymbolKind,
    ) -> Result<Vec<GdbSymbol>> {
        let normalized_query = normalize_demangled_signature(query);
        let mut symbols = Vec::new();
        for slot in 0..self.symbol_slot_count {
            let (name_offset, vector_offset) = self.read_symbol_slot(slot)?;
            if name_offset == 0 && vector_offset == 0 {
                continue;
            }
            let candidate = self.read_pool_string(name_offset)?;
            if symbol_name_matches_query(query, normalized_query.as_deref(), &candidate, None) {
                symbols.extend(self.symbols_in_slot(slot, Some(kind))?);
            }
        }
        symbols.sort_unstable_by_key(|symbol| symbol.cu_offset.0);
        symbols.dedup();
        Ok(symbols)
    }

    pub(crate) fn symbol_names(&self, kind: GdbSymbolKind) -> Result<&[String]> {
        if self.symbol_names.get().is_none() {
            let names = self.collect_symbol_names()?;
            let _ = self.symbol_names.set(names);
        }
        Ok(self
            .symbol_names
            .get()
            .expect("GDB symbol names must be initialized")
            .get(kind))
    }

    pub(crate) fn find_cus_by_address(&self, address: u64) -> Result<Vec<gimli::DebugInfoOffset>> {
        let mut left = 0usize;
        let mut right = self.address_count;
        while left < right {
            let middle = left + (right - left) / 2;
            let (low, _, _) = self.read_address(middle)?;
            if low <= address {
                left = middle + 1;
            } else {
                right = middle;
            }
        }

        let mut units = Vec::new();
        for index in (0..left).rev() {
            if self.address_prefix_max_end[index] <= address {
                break;
            }
            let (low, high, cu_index) = self.read_address(index)?;
            if low <= address && address < high {
                let unit = self.unit_offset(cu_index)?;
                if !units.contains(&unit) {
                    units.push(unit);
                }
            }
        }
        Ok(units)
    }

    fn validate_layout(
        length: usize,
        header_size: usize,
        version: u32,
        layout: GdbIndexLayout,
    ) -> Result<()> {
        let offsets = [
            layout.cu_list,
            layout.type_cu_list,
            layout.address_area,
            layout.symbol_table,
            layout.shortcut_table,
            layout.constant_pool,
            length,
        ];
        if layout.cu_list < header_size {
            anyhow::bail!(".gdb_index CU list overlaps its header");
        }
        if offsets.windows(2).any(|pair| pair[0] > pair[1]) {
            anyhow::bail!(".gdb_index areas are not ordered");
        }
        if layout.constant_pool > length {
            anyhow::bail!(".gdb_index constant pool is outside the section");
        }
        if !(layout.type_cu_list - layout.cu_list).is_multiple_of(CU_RECORD_SIZE) {
            anyhow::bail!(".gdb_index CU list has a partial record");
        }
        if !(layout.address_area - layout.type_cu_list).is_multiple_of(TYPE_CU_RECORD_SIZE) {
            anyhow::bail!(".gdb_index type CU list has a partial record");
        }
        if !(layout.symbol_table - layout.address_area).is_multiple_of(ADDRESS_RECORD_SIZE) {
            anyhow::bail!(".gdb_index address area has a partial record");
        }
        if !(layout.shortcut_table - layout.symbol_table).is_multiple_of(SYMBOL_SLOT_SIZE) {
            anyhow::bail!(".gdb_index symbol table has a partial slot");
        }
        if version == 9 && layout.constant_pool - layout.shortcut_table < SYMBOL_SLOT_SIZE {
            anyhow::bail!(".gdb_index shortcut table is truncated");
        }
        Ok(())
    }

    fn find_symbol_slot(&self, name: &str) -> Result<Option<usize>> {
        if self.symbol_slot_count == 0 {
            return Ok(None);
        }

        let hash = self.symbol_hash(name.as_bytes());
        let mask = self.symbol_slot_count - 1;
        let mut slot = hash as usize & mask;
        let step = ((hash as usize).wrapping_mul(17) & mask) | 1;
        for _ in 0..self.symbol_slot_count {
            let (name_offset, vector_offset) = self.read_symbol_slot(slot)?;
            if name_offset == 0 && vector_offset == 0 {
                return Ok(None);
            }
            if self.read_pool_string(name_offset)? == name {
                return Ok(Some(slot));
            }
            slot = slot.wrapping_add(step) & mask;
        }
        Ok(None)
    }

    fn symbol_hash(&self, name: &[u8]) -> u32 {
        name.iter().fold(0u32, |hash, byte| {
            let byte = if self.version >= 5 {
                byte.to_ascii_lowercase()
            } else {
                *byte
            };
            hash.wrapping_mul(67)
                .wrapping_add(u32::from(byte))
                .wrapping_sub(113)
        })
    }

    fn collect_symbol_names(&self) -> Result<GdbSymbolNames> {
        let mut names = GdbSymbolNames::default();
        for slot in 0..self.symbol_slot_count {
            let (name_offset, vector_offset) = self.read_symbol_slot(slot)?;
            if name_offset == 0 && vector_offset == 0 {
                continue;
            }
            let name = self.read_pool_string(name_offset)?;
            for symbol in self.symbols_in_slot(slot, None)? {
                names.get_mut(symbol.kind).push(name.clone());
            }
        }
        names.sort_and_deduplicate();
        Ok(names)
    }

    fn symbols_in_slot(&self, slot: usize, kind: Option<GdbSymbolKind>) -> Result<Vec<GdbSymbol>> {
        let (values_start, count) = self.symbol_vector(slot)?;

        let mut symbols = Vec::new();
        for index in 0..count {
            let offset = values_start
                .checked_add(index * std::mem::size_of::<u32>())
                .ok_or_else(|| anyhow::anyhow!(".gdb_index CU vector offset overflow"))?;
            let attributes = Self::read_u32(&self.data, offset)?;
            let Some(symbol_kind) = GdbSymbolKind::from_attributes(attributes) else {
                continue;
            };
            if kind.is_some_and(|expected| expected != symbol_kind) {
                continue;
            }
            let cu_index = usize::try_from(attributes & CU_INDEX_MASK)?;
            symbols.push(GdbSymbol {
                cu_offset: self.unit_offset(cu_index)?,
                kind: symbol_kind,
                is_static: attributes & (1 << 31) != 0,
            });
        }
        symbols.sort_unstable_by_key(|symbol| symbol.cu_offset.0);
        symbols.dedup();
        Ok(symbols)
    }

    fn symbol_vector(&self, slot: usize) -> Result<(usize, usize)> {
        let (_, vector_offset) = self.read_symbol_slot(slot)?;
        let vector = self.pool_offset(vector_offset)?;
        let count = usize::try_from(Self::read_u32(&self.data, vector)?)?;
        let values_start = vector
            .checked_add(std::mem::size_of::<u32>())
            .ok_or_else(|| anyhow::anyhow!(".gdb_index CU vector offset overflow"))?;
        let available = self
            .data
            .len()
            .checked_sub(values_start)
            .ok_or_else(|| anyhow::anyhow!(".gdb_index CU vector is truncated"))?;
        if count > available / std::mem::size_of::<u32>() {
            anyhow::bail!(".gdb_index CU vector is truncated");
        }
        Ok((values_start, count))
    }

    fn read_address(&self, index: usize) -> Result<(u64, u64, usize)> {
        if index >= self.address_count {
            anyhow::bail!(".gdb_index address index is out of bounds");
        }
        let offset = self.layout.address_area + index * ADDRESS_RECORD_SIZE;
        let low = Self::read_u64(&self.data, offset)?;
        let high = Self::read_u64(&self.data, offset + std::mem::size_of::<u64>())?;
        let cu_index = usize::try_from(Self::read_u32(
            &self.data,
            offset + 2 * std::mem::size_of::<u64>(),
        )?)?;
        Ok((low, high, cu_index))
    }

    fn unit_offset(&self, index: usize) -> Result<gimli::DebugInfoOffset> {
        self.units
            .get(index)
            .map(|unit| unit.offset)
            .ok_or_else(|| anyhow::anyhow!(".gdb_index CU index {index} is out of bounds"))
    }

    fn read_symbol_slot(&self, slot: usize) -> Result<(u32, u32)> {
        if slot >= self.symbol_slot_count {
            anyhow::bail!(".gdb_index symbol slot is out of bounds");
        }
        let offset = self.layout.symbol_table + slot * SYMBOL_SLOT_SIZE;
        Ok((
            Self::read_u32(&self.data, offset)?,
            Self::read_u32(&self.data, offset + std::mem::size_of::<u32>())?,
        ))
    }

    fn read_pool_string(&self, relative_offset: u32) -> Result<String> {
        let offset = self.pool_offset(relative_offset)?;
        let mut reader = self.reader_at(offset)?;
        let string = reader.read_null_terminated_slice()?;
        Ok(string.to_string()?.into_owned())
    }

    fn pool_offset(&self, relative_offset: u32) -> Result<usize> {
        let offset = self
            .layout
            .constant_pool
            .checked_add(usize::try_from(relative_offset)?)
            .ok_or_else(|| anyhow::anyhow!(".gdb_index constant-pool offset overflow"))?;
        if offset >= self.data.len() {
            anyhow::bail!(".gdb_index constant-pool offset is out of bounds");
        }
        Ok(offset)
    }

    fn read_offset(data: &DwarfReader, word_index: usize) -> Result<usize> {
        usize::try_from(Self::read_u32(
            data,
            word_index * std::mem::size_of::<u32>(),
        )?)
        .map_err(Into::into)
    }

    fn read_u32(data: &DwarfReader, offset: usize) -> Result<u32> {
        let mut reader = Self::reader_at_data(data, offset)?;
        Ok(reader.read_u32()?)
    }

    fn read_u64(data: &DwarfReader, offset: usize) -> Result<u64> {
        let mut reader = Self::reader_at_data(data, offset)?;
        Ok(reader.read_u64()?)
    }

    fn reader_at(&self, offset: usize) -> Result<DwarfReader> {
        Self::reader_at_data(&self.data, offset)
    }

    fn reader_at_data(data: &DwarfReader, offset: usize) -> Result<DwarfReader> {
        if offset > data.len() {
            anyhow::bail!(".gdb_index read offset is out of bounds");
        }
        let mut reader = data.clone();
        reader.skip(offset)?;
        Ok(reader)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::dwarf_reader_from_arc_with_endian;
    use std::sync::Arc;

    fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn push_u32(bytes: &mut Vec<u8>, value: u32) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u64(bytes: &mut Vec<u8>, value: u64) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn fixture_with_symbol(
        symbol_name: &str,
        attributes: u32,
        type_unit: Option<(u64, u64, u64)>,
    ) -> Vec<u8> {
        fixture_with_units(symbol_name, attributes, type_unit, &[0x120], 0)
    }

    fn fixture_with_units(
        symbol_name: &str,
        attributes: u32,
        type_unit: Option<(u64, u64, u64)>,
        compilation_units: &[u64],
        address_unit: u32,
    ) -> Vec<u8> {
        let mut bytes = vec![0; VERSION_9_HEADER_SIZE];
        let cu_list = bytes.len();
        for &offset in compilation_units {
            push_u64(&mut bytes, offset);
            push_u64(&mut bytes, 0x80);
        }
        let type_cu_list = bytes.len();
        if let Some((cu_offset, type_offset, signature)) = type_unit {
            push_u64(&mut bytes, cu_offset);
            push_u64(&mut bytes, type_offset);
            push_u64(&mut bytes, signature);
        }
        let address_area = bytes.len();
        push_u64(&mut bytes, 0x4000);
        push_u64(&mut bytes, 0x4100);
        push_u32(&mut bytes, address_unit);
        let symbol_table = bytes.len();
        let slot_count = 8;
        bytes.resize(bytes.len() + slot_count * SYMBOL_SLOT_SIZE, 0);
        let shortcut_table = bytes.len();
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        let constant_pool = bytes.len();
        push_u32(&mut bytes, 1);
        push_u32(&mut bytes, attributes);
        let name_offset = u32::try_from(bytes.len() - constant_pool).unwrap();
        bytes.extend_from_slice(symbol_name.as_bytes());
        bytes.push(0);

        write_u32(&mut bytes, 0, 9);
        for (word, value) in [
            cu_list,
            type_cu_list,
            address_area,
            symbol_table,
            shortcut_table,
            constant_pool,
        ]
        .into_iter()
        .enumerate()
        {
            write_u32(&mut bytes, (word + 1) * 4, u32::try_from(value).unwrap());
        }

        let reader = dwarf_reader_from_arc_with_endian(
            Arc::from(bytes.clone()),
            gimli::RunTimeEndian::Little,
        );
        let index = GdbIndex::parse(reader).unwrap().0;
        let hash = index.symbol_hash(symbol_name.as_bytes());
        let slot = hash as usize & (slot_count - 1);
        write_u32(
            &mut bytes,
            symbol_table + slot * SYMBOL_SLOT_SIZE,
            name_offset,
        );
        write_u32(&mut bytes, symbol_table + slot * SYMBOL_SLOT_SIZE + 4, 0);
        bytes
    }

    fn fixture() -> Vec<u8> {
        fixture_with_symbol("target_function", 3 << 28, None)
    }

    fn overlapping_address_fixture() -> Vec<u8> {
        let mut bytes = vec![0; VERSION_9_HEADER_SIZE];
        let cu_list = bytes.len();
        for offset in [0x120, 0x220] {
            push_u64(&mut bytes, offset);
            push_u64(&mut bytes, 0x80);
        }
        let type_cu_list = bytes.len();
        let address_area = bytes.len();
        for (low, high, cu_index) in [(0x4000, 0x4100, 0), (0x4040, 0x4060, 1)] {
            push_u64(&mut bytes, low);
            push_u64(&mut bytes, high);
            push_u32(&mut bytes, cu_index);
        }
        let symbol_table = bytes.len();
        let shortcut_table = bytes.len();
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        let constant_pool = bytes.len();

        write_u32(&mut bytes, 0, 9);
        for (word, value) in [
            cu_list,
            type_cu_list,
            address_area,
            symbol_table,
            shortcut_table,
            constant_pool,
        ]
        .into_iter()
        .enumerate()
        {
            write_u32(&mut bytes, (word + 1) * 4, u32::try_from(value).unwrap());
        }
        bytes
    }

    fn parse(bytes: Vec<u8>) -> Result<GdbIndex> {
        GdbIndex::parse(dwarf_reader_from_arc_with_endian(
            Arc::from(bytes),
            gimli::RunTimeEndian::Little,
        ))
        .map(|(index, _)| index)
    }

    #[test]
    fn rejects_non_utf8_symbol_names() {
        let mut bytes = fixture();
        let name_end = bytes.len() - 2;
        bytes[name_end] = 0xff;
        let index = parse(bytes).unwrap();
        let error = index.validate_symbol_data(None).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<gimli::Error>(),
            Some(gimli::Error::BadUtf8)
        ));
    }

    #[test]
    fn parses_and_queries_version_9_index() {
        let index = parse(fixture()).unwrap();
        assert_eq!(index.version(), 9);
        assert_eq!(index.compilation_unit_count(), 1);
        assert_eq!(
            index
                .lookup_symbol("target_function", GdbSymbolKind::Function)
                .unwrap(),
            vec![GdbSymbol {
                cu_offset: gimli::DebugInfoOffset(0x120),
                kind: GdbSymbolKind::Function,
                is_static: false,
            }]
        );
        assert!(index
            .lookup_symbol("missing", GdbSymbolKind::Function)
            .unwrap()
            .is_empty());
        assert_eq!(
            index
                .find_cus_by_address(0x4080)
                .unwrap()
                .into_iter()
                .next(),
            Some(gimli::DebugInfoOffset(0x120)),
        );
        assert!(index.find_cus_by_address(0x4100).unwrap().is_empty());
        assert_eq!(
            index.symbol_names(GdbSymbolKind::Function).unwrap(),
            &["target_function".to_string()]
        );
    }

    #[test]
    fn overlapping_address_record_does_not_hide_outer_match() {
        let index = parse(overlapping_address_fixture()).unwrap();
        assert_eq!(
            index.find_cus_by_address(0x4050).unwrap(),
            vec![gimli::DebugInfoOffset(0x220), gimli::DebugInfoOffset(0x120)]
        );
        assert_eq!(
            index.find_cus_by_address(0x4080).unwrap(),
            vec![gimli::DebugInfoOffset(0x120)]
        );
        assert!(index.find_cus_by_address(0x4100).unwrap().is_empty());
    }

    #[test]
    fn resolves_symbols_owned_by_type_units() {
        let index = parse(fixture_with_symbol(
            "target_type",
            (1 << 28) | 1,
            Some((0x220, 0x30, 0x1234_5678_9abc_def0)),
        ))
        .unwrap();
        index.validate_debug_info_size(0x251).unwrap();
        assert_eq!(
            index
                .lookup_symbol("target_type", GdbSymbolKind::Type)
                .unwrap(),
            vec![GdbSymbol {
                cu_offset: gimli::DebugInfoOffset(0x220),
                kind: GdbSymbolKind::Type,
                is_static: false,
            }]
        );
    }

    #[test]
    fn resolves_interleaved_units_in_both_gdb_numbering_orders() {
        // The type unit precedes the compilation unit in .debug_info, but
        // follows it in the index lists. Both producers emit version 9.
        for (cu_index, type_index) in [(1, 0), (0, 1)] {
            let mut bytes = fixture_with_symbol(
                "target_type",
                (1 << 28) | type_index,
                Some((0x20, 0x30, 0x1234_5678_9abc_def0)),
            );
            let address_area = VERSION_9_HEADER_SIZE + CU_RECORD_SIZE + TYPE_CU_RECORD_SIZE;
            write_u32(&mut bytes, address_area + 16, cu_index);
            let index = parse(bytes).unwrap();
            index.validate_debug_info_size(0x200).unwrap();
            assert_eq!(
                index.find_cus_by_address(0x4000).unwrap(),
                vec![gimli::DebugInfoOffset(0x120)]
            );
            let symbols = index
                .lookup_symbol("target_type", GdbSymbolKind::Type)
                .unwrap();
            assert_eq!(symbols.len(), 1);
            assert_eq!(symbols[0].cu_offset, gimli::DebugInfoOffset(0x20));
        }
    }

    // DWARF5 section order [A, TU, B, C], GDB list order [A, B, C, TU].
    // Address index 2 names B or C, both compilation units. Index 0 always
    // names A, so it gives no evidence about which order the symbols use.
    fn interleaved_index(
        address_unit: u32,
        symbol_unit: u32,
        b: (u64, u64),
        c: (u64, u64),
    ) -> Result<GdbIndex> {
        let signature = 0x1234_5678_9abc_def0;
        let mut info = Vec::new();
        for range in [Some((0x4000, 0x4100)), None, Some(b), Some(c)] {
            let end = info.len() + 0x80;
            push_u32(&mut info, 0x80 - 4);
            let kind = if range.is_some() {
                gimli::DW_UT_compile
            } else {
                gimli::DW_UT_type
            };
            info.extend_from_slice(&[5, 0, kind.0, 8]);
            push_u32(&mut info, 0); // abbreviation offset
            if let Some((low, high)) = range {
                info.push(1);
                push_u64(&mut info, low);
                push_u64(&mut info, high);
            } else {
                push_u64(&mut info, signature);
                push_u32(&mut info, 24);
                info.push(2);
            }
            info.resize(end, 0);
        }
        let abbrev = [
            1,
            gimli::DW_TAG_compile_unit.0 as u8,
            0,
            gimli::DW_AT_low_pc.0 as u8,
            gimli::DW_FORM_addr.0 as u8,
            gimli::DW_AT_high_pc.0 as u8,
            gimli::DW_FORM_addr.0 as u8,
            0,
            0,
            2,
            gimli::DW_TAG_type_unit.0 as u8,
            0,
            0,
            0,
            0,
        ];
        let reader = |data: &[u8]| {
            dwarf_reader_from_arc_with_endian(Arc::from(data), gimli::RunTimeEndian::Little)
        };
        let dwarf = gimli::Dwarf::load(|id| -> Result<_> {
            Ok(reader(match id {
                gimli::SectionId::DebugInfo => &info,
                gimli::SectionId::DebugAbbrev => &abbrev,
                _ => &[],
            }))
        })?;
        let bytes = fixture_with_units(
            "target_type",
            (1 << 28) | symbol_unit,
            Some((0x80, 24, signature)),
            &[0, 0x100, 0x180],
            address_unit,
        );
        GdbIndex::load(reader(&bytes), &dwarf)
    }

    #[test]
    fn resolves_both_orders_from_disputed_cu_ranges() {
        let hit = (0x4000, 0x4100);
        let miss = (0x4100, 0x4200);
        for (b, c, type_unit, owner) in [(hit, miss, 1, 0x100), (miss, hit, 3, 0x180)] {
            let index = interleaved_index(2, type_unit, b, c).unwrap();
            assert_eq!(
                index.find_cus_by_address(0x4050).unwrap(),
                vec![gimli::DebugInfoOffset(owner)]
            );
            let symbols = index
                .lookup_symbol("target_type", GdbSymbolKind::Type)
                .unwrap();
            assert_eq!(symbols[0].cu_offset, gimli::DebugInfoOffset(0x80));
        }
    }

    #[test]
    fn rejects_indistinguishable_or_unsupported_address_owners() {
        let hit = (0x4000, 0x4100);
        let miss = (0x4100, 0x4200);
        for (b, c, reason) in [
            (hit, hit, "ambiguous address"),
            (miss, miss, "conflict"),
            ((0, 0), hit, "no root ranges"),
            (miss, (0, 0), "no root ranges"),
        ] {
            let err = interleaved_index(2, 0, b, c).unwrap_err();
            assert!(err.to_string().contains(reason), "{err}");
        }
    }

    #[test]
    fn unresolved_order_only_matters_for_referenced_units() {
        // No CU root ranges are required when all referenced units agree.
        interleaved_index(0, 0, (0, 0), (0, 0)).unwrap();
        let err = interleaved_index(0, 1, (0, 0), (0, 0)).unwrap_err();
        assert!(err.to_string().contains("ambiguous CU numbering"), "{err}");
    }

    #[test]
    fn rejects_address_owned_by_a_type_unit_in_both_orders() {
        let mut bytes = fixture_with_symbol(
            "target_type",
            (1 << 28) | 1,
            Some((0x220, 0x30, 0x1234_5678_9abc_def0)),
        );
        let address_area = VERSION_9_HEADER_SIZE + CU_RECORD_SIZE + TYPE_CU_RECORD_SIZE;
        write_u32(&mut bytes, address_area + 16, 1);
        let index = parse(bytes).unwrap();
        let error = index.validate_debug_info_size(0x300).unwrap_err();
        assert!(error.to_string().contains("references type CU index 1"));
    }

    #[test]
    fn rejects_type_unit_offsets_outside_debug_info() {
        let index = parse(fixture_with_symbol(
            "target_type",
            (1 << 28) | 1,
            Some((0x220, 0x30, 0x1234_5678_9abc_def0)),
        ))
        .unwrap();
        let error = index
            .validate_debug_info_size(0x250)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("type CU 0 offsets"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn rejects_out_of_order_areas() {
        let mut bytes = fixture();
        write_u32(&mut bytes, 3 * 4, 4);
        let error = parse(bytes).unwrap_err().to_string();
        assert!(error.contains("not ordered"), "unexpected error: {error}");
    }

    #[test]
    fn rejects_truncated_cu_vectors_before_allocating() {
        let mut bytes = fixture();
        let constant_pool = u32::from_le_bytes(bytes[24..28].try_into().unwrap()) as usize;
        write_u32(&mut bytes, constant_pool, u32::MAX);
        let index = parse(bytes).unwrap();
        let error = index
            .lookup_symbol("target_function", GdbSymbolKind::Function)
            .unwrap_err()
            .to_string();
        assert!(error.contains("truncated"), "unexpected error: {error}");
    }

    #[test]
    fn validates_symbol_vectors_before_lazy_selection() {
        let mut bytes = fixture();
        let constant_pool = u32::from_le_bytes(bytes[24..28].try_into().unwrap()) as usize;
        write_u32(&mut bytes, constant_pool, u32::MAX);
        let index = parse(bytes).unwrap();
        let error = index.validate_symbol_data(None).unwrap_err().to_string();
        assert!(error.contains("truncated"), "unexpected error: {error}");
    }

    #[test]
    fn validates_symbol_strings_before_lazy_selection() {
        let mut bytes = fixture();
        *bytes.last_mut().unwrap() = b'x';
        let index = parse(bytes).unwrap();
        assert!(index.validate_symbol_data(None).is_err());
    }

    #[test]
    fn validates_compilation_units_against_debug_info_size() {
        let index = parse(fixture()).unwrap();
        index.validate_debug_info_size(0x1a0).unwrap();
        let error = index
            .validate_debug_info_size(0x19f)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("exceeds .debug_info size"),
            "unexpected error: {error}"
        );
    }
}
