//! Ghostscope DWARF Analysis Library
//!
//! High-performance DWARF analysis library with on-demand loading architecture
//! inspired by GDB's cooked index system.

// Core implementation modules
pub(crate) mod core;

// Internal implementation modules
mod analysis_cache;
pub(crate) mod binary;
pub(crate) mod dwarf_expr;
pub(crate) mod index;
pub(crate) mod language;
pub use language::cpp::containers::{BlockCursor, Traversal, TraversalLayout};
pub use language::cpp::object::{HandleKind, Object as CppObject};
pub use language::rust::object::{RustBranch, RustObject};
pub use language::SequenceLayout;
pub(crate) mod loader;
pub(crate) mod objfile;
pub(crate) mod parser;
pub(crate) mod path_match;
mod runtime_unwind;
pub(crate) mod semantics;
pub(crate) mod type_syntax;

// Main entry point
pub(crate) mod analyzer;

// Re-export main public API only
pub use analysis_cache::AnalysisCache;
pub use analyzer::{
    AddressQueryResult, AnalysisCacheStatus, AnalyzerStats, DwarfAnalyzer, DwarfIndexStatus,
    ExecutableFileInfo, FunctionAddressMatch, FunctionQueryResult, LoadedModuleRuntimeInfo,
    MainExecutableInfo, ModuleDefaultPolicy, ModuleLoadFailure, ModuleLoadingEvent,
    ModuleLoadingStats, ModuleStats, PreparedDisplayRange, PreparedFrameInfo, PreparedInlineFrame,
    PreparedSourceLocation, SectionInfo, SharedLibraryInfo, SimpleFileInfo,
    SourceLineAddressSearch, SourceLineQuerySearch, TypeLookupAmbiguity,
};
pub use loader::{DwarfLoadOptions, ExplicitDebugFile};
pub use runtime_unwind::{
    load_runtime_backtrace_metadata, RuntimeBacktraceLoadBudget, RuntimeBacktraceMetadata,
    RuntimeTextSymbol,
};
pub use type_syntax::cpp::{qualified_name as cpp_qualified_name, Signature as CppSignature};

// Re-export essential core and semantic support types.
pub use core::{
    AddressExpr, AmbiguityReason, Availability, CallerFrameRecovery, CfaResult, CuId,
    DebugInfoSource, DieRef, DwarfError, DwarfObjectId, EntryValueCase, FunctionId, FunctionInfo,
    GlobalVariableInfo, HelperMode, InlineContextId, MemoryAccessSize, ModuleAddress, ModuleId,
    PieceLocation, PlanExprOp, Provenance, Result, RuntimeCapabilities, RuntimeRequirement,
    ScopeId, SectionType, SourceLocation, TargetArch, TypeId, UnsupportedReason, VariableId,
    VariableLocation, VerifierRisk,
};

// Re-export semantic contract types.
pub use semantics::{
    indexable_element_layout, is_aggregate_type, is_pointer_or_array_type, member_layout,
    strip_type_aliases, AddressOrigin, AddressSpaceInfo, BTreeArrayCapture, BTreeEdgesCapture,
    BpfRecoveryKind, BpfRecoveryPlan, BpfUnwindRowPlan, BpfUnwindRowRejection, CfaRulePlan,
    CompactUnwindRow, CompactUnwindStats, CompactUnwindTable, CompilationUnitMetadata,
    FunctionParameter, HashTableBucketSource, IndexableBase, IndexableElementLayout, InlineFrame,
    LvalueAddressPlan, MemberBase, MemberLayout, PcContext, PcLineInfo, PcRange, PlannedAddress,
    PlannedAddressKind, PlannedPiece, PlannedPieceSource, PlannedValue, PointerRangeLayout,
    ProducerInfo, ProjectedValueRead, ProjectedValueStep, ProjectedViewField,
    ProjectedViewFieldCapture, RegisterRecoveryPlan, ResolvedType, RingSequenceLength,
    RuntimeComputedExpr, RuntimeComputedKind, RustcVersion, SemanticType, SourceLanguage,
    SyntheticTypeKind, TypeIdentity, TypeLayoutError, TypeOrigin, TypeProjection,
    TypeProjectionLayout, UnwindDiagnostic, UnwindDiagnosticKind, ValueAdapterOutcome,
    ValueAdapterRejection, ValueAdapterReport, ValueAdapterStage, ValueCapturePlan,
    ValueHashTableField, ValueNestedFieldPlan, ValueNestedHashTableFieldPlan, ValueNestedPlan,
    ValueNestedVariantCondition, ValueNestedVariantFieldPlan, ValueReadPlan, ValueReadPlanOptions,
    ValueReadPlanResolution, VariableAccessPath, VariableAccessSegment, VariableLookupError,
    VariableLoweringKind, VariableLoweringPlan, VariableMaterialization,
    VariableMaterializationPlan, VariablePlan, VariableQueryDiagnostic, VariableReadPlan,
    VisibleVariable, VisibleVariablesResult, DEFAULT_VALUE_ADAPTER_NESTING_DEPTH,
    MAX_VALUE_ADAPTER_NESTING_DEPTH,
};

pub use semantics::{
    c_integer_comparison_type, is_c_signed_integer_type, usual_c_arithmetic_comparison_plan,
    CIntegerComparisonPlan, CIntegerComparisonType,
};

#[deprecated(note = "use is_aggregate_type; physical aggregate layout is language-neutral")]
pub use semantics::is_aggregate_type as is_c_aggregate_type;
#[deprecated(note = "use is_pointer_or_array_type; physical type layout is language-neutral")]
pub use semantics::is_pointer_or_array_type as is_c_pointer_or_array_type;

// Re-export type definitions from protocol (avoiding circular dependencies)
pub use ghostscope_protocol::{
    BTreeEntryPresentation, BTreeFieldPresentation, DiscriminantRange, DiscriminantValue,
    EnumVariant, HashTableBucketOrder, HashTableEntryPresentation, HashTableFieldPresentation,
    HashTableOccupancy, ScopedEnumVariant, StructMember, TypeCache, TypeInfo, TypeKind,
    TypeQualifier, ValuePresentation, VariantCase, VariantPart, VariantPayloadPresentation,
    VariantSelector,
};

// Re-export gimli types that external users need
pub use gimli::{constants, DwAte};
