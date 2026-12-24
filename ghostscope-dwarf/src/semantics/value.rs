//! Semantic capture plans for values whose source-language meaning is not
//! represented by their physical DWARF aggregate alone.

use super::{ProducerInfo, RustcVersion, SourceLanguage, TypeProjection};
use ghostscope_protocol::{DiscriminantRange, StructMember, ValuePresentation};

/// Default number of semantic child edges followed below a root value.
pub const DEFAULT_VALUE_ADAPTER_NESTING_DEPTH: usize = 4;

/// Maximum configurable semantic value nesting depth.
pub const MAX_VALUE_ADAPTER_NESTING_DEPTH: usize = 16;

/// Options controlling semantic value read-plan construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValueReadPlanOptions {
    /// Maximum number of semantic child edges followed below the root value.
    pub max_nesting_depth: usize,
}

impl Default for ValueReadPlanOptions {
    fn default() -> Self {
        Self {
            max_nesting_depth: DEFAULT_VALUE_ADAPTER_NESTING_DEPTH,
        }
    }
}

/// Adapter selection for code generation. A fallback can carry static notes
/// without replacing the ordinary DWARF capture.
#[derive(Debug, Clone)]
pub enum ValueReadPlanResolution {
    Applied(Box<ValueReadPlan>),
    Fallback(Vec<ghostscope_protocol::ValueDiagnostic>),
    Rejected(Box<ValueAdapterRejection>),
}

impl Default for ValueReadPlanResolution {
    fn default() -> Self {
        Self::Fallback(Vec::new())
    }
}

impl ValueReadPlanResolution {
    pub fn into_plan(self) -> Option<ValueReadPlan> {
        match self {
            Self::Applied(plan) => Some(*plan),
            Self::Fallback(_) | Self::Rejected(_) => None,
        }
    }
}

/// Metadata needed when a rejected adapter falls back to a DWARF read.
#[derive(Debug, Clone, PartialEq)]
pub struct ValueAdapterRejection {
    pub source_language: SourceLanguage,
    pub type_name: String,
    pub adapter: Option<String>,
    pub producer: Option<ProducerInfo>,
    pub rustc_version: Option<RustcVersion>,
    pub dwarf_version: Option<u16>,
    pub stage: ValueAdapterStage,
    pub reason: String,
}

/// A language-selected presentation and the physical reads needed to produce
/// its protocol payload.
#[derive(Debug, Clone, PartialEq)]
pub struct ValueReadPlan {
    pub root_type: crate::ResolvedType,
    pub presentation: ValuePresentation,
    pub capture: ValueCapturePlan,
    /// Exact element identity for sequence captures. Some Rust containers
    /// erase the physical allocation pointer to `u8`, so this cannot always be
    /// recovered by dereferencing the data projection.
    pub sequence_element: Option<crate::ResolvedType>,
    /// Exact field identities for one hash-table entry. The physical entry
    /// presentation retains only normalized DWARF types, which is insufficient
    /// for recursively selecting source-language adapters.
    pub hash_table_fields: Vec<ValueHashTableField>,
    /// Recursively selected adapters for values embedded in this root capture.
    ///
    /// The root capture remains valid on its own. Consumers that do not
    /// implement nested capture can ignore this metadata and retain the
    /// existing one-level presentation.
    pub nested: Option<ValueNestedPlan>,
    /// Static display limits relative to this root, including possible enum
    /// branches. They do not change the capture or assert a runtime failure.
    pub diagnostics: Vec<ghostscope_protocol::ValueDiagnostic>,
}

impl ValueReadPlan {
    pub fn field_path(&self, index: usize) -> String {
        let output = match &self.capture {
            ValueCapturePlan::InlineView { output_type, .. }
            | ValueCapturePlan::ProjectedView { output_type, .. } => output_type,
            _ => &self.root_type.summary,
        };
        if let crate::TypeInfo::StructType { members, .. } = crate::strip_type_aliases(output) {
            if let Some(member) = members.get(index) {
                return format!(".{}", member.name);
            }
        }
        format!(".field{index}")
    }

    pub fn hash_field_path(&self, index: usize) -> &'static str {
        match &self.presentation {
            ValuePresentation::HashTable {
                entry: ghostscope_protocol::HashTableEntryPresentation::Map { .. },
                ..
            } if index == 0 => "[].key",
            _ => "[].value",
        }
    }

    pub fn variant_field_path(&self, field: &ValueNestedVariantFieldPlan) -> String {
        if let crate::TypeInfo::VariantType { variant_parts, .. } =
            crate::strip_type_aliases(&self.root_type.summary)
        {
            if let Some(member) = variant_parts
                .get(field.part_index)
                .and_then(|part| part.variants.get(field.variant_index))
                .and_then(|variant| variant.members.get(field.member_index))
            {
                if let crate::TypeInfo::StructType { members, .. } =
                    crate::strip_type_aliases(&member.member_type)
                {
                    if let Some(payload) = members.get(field.payload_field_index) {
                        return format!("::{}.{}", member.name, payload.name);
                    }
                }
            }
        }
        format!(
            "::variant{}.field{}",
            field.variant_index, field.payload_field_index
        )
    }

    pub(crate) fn new(
        root_type: crate::ResolvedType,
        presentation: ValuePresentation,
        capture: ValueCapturePlan,
    ) -> Self {
        Self {
            root_type,
            presentation,
            capture,
            sequence_element: None,
            hash_table_fields: Vec::new(),
            nested: None,
            diagnostics: Vec::new(),
        }
    }
}

/// Exact source-level identity for one hash-table entry field.
#[derive(Debug, Clone, PartialEq)]
pub struct ValueHashTableField {
    pub field_index: usize,
    pub resolved_type: crate::ResolvedType,
}

/// Adapter plans selected for semantic values embedded in a root capture.
#[derive(Debug, Clone, PartialEq)]
pub enum ValueNestedPlan {
    /// The projected value itself has a semantic adapter.
    ProjectedValue { value: Box<ValueReadPlan> },
    /// Selected fields in a synthetic projected view have semantic adapters.
    ProjectedView { fields: Vec<ValueNestedFieldPlan> },
    /// Every captured sequence element uses the same semantic adapter.
    Sequence { element: Box<ValueReadPlan> },
    /// Selected fields in every occupied hash-table bucket use the same
    /// semantic adapters.
    HashTable {
        fields: Vec<ValueNestedHashTableFieldPlan>,
    },
    /// Selected payload fields in active DWARF variant branches have semantic
    /// adapters.
    Variant {
        fields: Vec<ValueNestedVariantFieldPlan>,
    },
}

/// One projected-view field with a recursively selected semantic adapter.
#[derive(Debug, Clone, PartialEq)]
pub struct ValueNestedFieldPlan {
    pub field_index: usize,
    pub value: Box<ValueReadPlan>,
}

/// One source-level hash-table entry field with a recursively selected adapter.
#[derive(Debug, Clone, PartialEq)]
pub struct ValueNestedHashTableFieldPlan {
    pub field_index: usize,
    pub value: Box<ValueReadPlan>,
}

/// One enum payload field with a recursively selected semantic adapter.
#[derive(Debug, Clone, PartialEq)]
pub struct ValueNestedVariantFieldPlan {
    pub part_index: usize,
    pub variant_index: usize,
    pub member_index: usize,
    pub payload_field_index: usize,
    pub steps: Vec<ProjectedValueStep>,
    pub condition: ValueNestedVariantCondition,
    pub value: Box<ValueReadPlan>,
}

/// Runtime condition selecting the active DWARF variant branch.
#[derive(Debug, Clone, PartialEq)]
pub enum ValueNestedVariantCondition {
    Always,
    Discriminant {
        member: StructMember,
        ranges: Vec<DiscriminantRange>,
        inverted: bool,
    },
}

/// Stage at which a recognized source-language value adapter was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueAdapterStage {
    /// The root type did not satisfy the adapter's physical DWARF constraints.
    LayoutValidation,
    /// The root layout was valid, but dependent DWARF could not form a plan.
    ReadPlanConstruction,
}

impl ValueAdapterStage {
    pub fn diagnostic_reason(self) -> ghostscope_protocol::ValueDiagnosticReason {
        match self {
            Self::LayoutValidation => ghostscope_protocol::ValueDiagnosticReason::LayoutUnsupported,
            Self::ReadPlanConstruction => {
                ghostscope_protocol::ValueDiagnosticReason::ReadPlanUnsupported
            }
        }
    }
}

/// Result of selecting and constructing a source-language value adapter.
#[derive(Debug, Clone, PartialEq)]
pub enum ValueAdapterOutcome {
    /// The type is outside every known adapter identity.
    NotApplicable,
    /// The adapter was fully validated and produced a capture plan.
    Applied { plan: Box<ValueReadPlan> },
    /// The type identity matched, but its target DWARF was insufficient.
    Rejected {
        stage: ValueAdapterStage,
        reason: String,
    },
}

/// Structured explanation of source-language value adapter selection.
///
/// Producer information is diagnostic metadata only. An adapter is applied
/// only after the concrete target DWARF satisfies its identity and layout
/// constraints.
#[derive(Debug, Clone, PartialEq)]
pub struct ValueAdapterReport {
    pub source_language: SourceLanguage,
    pub type_name: String,
    pub qualified_type_name: Option<String>,
    pub adapter: Option<String>,
    pub producer: Option<ProducerInfo>,
    pub rustc_version: Option<RustcVersion>,
    pub dwarf_version: Option<u16>,
    pub outcome: ValueAdapterOutcome,
}

/// Runtime source of a ring sequence's logical element count.
#[derive(Debug, Clone, PartialEq)]
pub enum RingSequenceLength {
    /// Read the element count directly from this member.
    Explicit(TypeProjection),
    /// Compute the wrapped distance from the start index to this end index.
    End(TypeProjection),
}

/// One DWARF-derived address operation used to locate a projected value.
#[derive(Debug, Clone, PartialEq)]
pub enum ProjectedValueStep {
    /// Add a concrete member offset to the current address.
    Member { offset: u64 },
    /// Read a pointer of the exact DWARF width from the current address.
    Dereference { pointer_size: u64 },
}

/// Runtime path and final semantic type for one projected value.
#[derive(Debug, Clone, PartialEq)]
pub struct ProjectedValueRead {
    pub steps: Vec<ProjectedValueStep>,
    pub resolved_type: crate::ResolvedType,
}

/// One field assembled into a synthetic projected-view payload.
#[derive(Debug, Clone, PartialEq)]
pub struct ProjectedViewField {
    pub output_offset: u64,
    pub value: ProjectedValueRead,
    pub capture: ProjectedViewFieldCapture,
}

/// How a projected-view field materializes its final runtime address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectedViewFieldCapture {
    /// Read the value stored at the projected address.
    Value,
    /// Store the projected address itself as a pointer value.
    Address,
}

/// One initialized-slot array embedded in a Rust B-Tree leaf-node layout.
#[derive(Debug, Clone, PartialEq)]
pub struct BTreeArrayCapture {
    pub offset: u64,
    pub slot_stride: u64,
}

/// Child-pointer array embedded in the DWARF-described internal-node layout.
#[derive(Debug, Clone, PartialEq)]
pub struct BTreeEdgesCapture {
    pub offset_from_leaf: u64,
    pub slot_stride: u64,
    pub pointer_offset: u64,
    pub pointer_size: u64,
    pub edge_count: u64,
}

/// Runtime source of physical hash-table bucket bytes.
#[derive(Debug, Clone, PartialEq)]
pub enum HashTableBucketSource {
    /// Buckets start at a dedicated pointer projected from the descriptor.
    Forward { data: Box<TypeProjection> },
    /// Buckets are stored immediately before the control-byte pointer.
    ReverseFromControl,
    /// Rust 1.35 stores pairs after aligned pointer-sized hash words in one
    /// allocation. The low pointer bit is an implementation tag.
    LegacyAfterControl {
        entry_alignment: u64,
        pointer_tag_mask: u64,
    },
}

/// Offsets of three native pointers in a checked contiguous container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerRangeLayout {
    pub start: u64,
    pub end: u64,
    pub capacity: u64,
    pub stride: u64,
}

/// Physical capture strategy used by a semantic value adapter.
#[derive(Debug, Clone, PartialEq)]
pub enum ValueCapturePlan {
    PointerRange(PointerRangeLayout),
    /// Verified libc++ short/long string. The long pointer supplies the data() type.
    LibcxxString {
        data: TypeProjection,
    },
    /// Non-contiguous or fixed-extent sequences, normalized into sequence events.
    Traversal(crate::TraversalLayout),
    /// Read an embedded value at a DWARF-derived member projection and present
    /// it using the projected type rather than the physical wrapper type.
    ProjectedValue {
        value: TypeProjection,
    },
    /// Read the physical root value in place, but register and format it using
    /// a DWARF-derived semantic view of selected embedded fields. `fields`
    /// retains exact identities for optional nested adapter planning.
    InlineView {
        output_type: crate::TypeInfo,
        fields: Vec<ProjectedValueRead>,
    },
    /// Assemble a synthetic struct from independently projected values. Every
    /// member offset, pointer width, and final type is derived from DWARF.
    ProjectedView {
        output_type: crate::TypeInfo,
        fields: Vec<ProjectedViewField>,
    },
    /// Read a pointer and length from an aggregate, then capture a bounded byte
    /// sequence from the pointer.
    IndirectBytes {
        data: TypeProjection,
        length: TypeProjection,
        /// Number of bytes represented by the physical length but omitted
        /// from the logical payload, such as a trailing C-string NUL.
        excluded_tail_bytes: u64,
    },
    /// Read a pointer and logical element count from an aggregate, then capture
    /// a bounded number of complete, contiguous elements.
    IndirectSequence {
        data: TypeProjection,
        length: TypeProjection,
        element_stride: u64,
    },
    /// Read a ring-buffer descriptor, then normalize up to two physical
    /// segments into one logical sequence payload.
    IndirectRingSequence {
        data: TypeProjection,
        start: TypeProjection,
        length: Box<RingSequenceLength>,
        capacity: TypeProjection,
        element_stride: u64,
    },
    /// Read hash-table metadata and capture a bounded prefix of occupancy bytes
    /// plus their corresponding physical entries. The source-language adapter
    /// provides occupancy semantics; all paths, widths, and entry layout are
    /// derived from DWARF.
    IndirectHashTable {
        control: TypeProjection,
        length: TypeProjection,
        bucket_mask: TypeProjection,
        entry_stride: u64,
        occupancy: ghostscope_protocol::HashTableOccupancy,
        buckets: HashTableBucketSource,
        bucket_order: ghostscope_protocol::HashTableBucketOrder,
    },
    /// Capture a bounded breadth-first snapshot of a Rust B-Tree. Root and
    /// node metadata are projections of concrete DIEs; array capacities,
    /// strides, embedded pointer offsets, and widths are likewise DWARF
    /// derived.
    IndirectBTree {
        root_pointer: TypeProjection,
        root_height: TypeProjection,
        length: TypeProjection,
        node_length: Box<TypeProjection>,
        keys: BTreeArrayCapture,
        values: Option<BTreeArrayCapture>,
        edges: BTreeEdgesCapture,
        node_capacity: u64,
    },
}
