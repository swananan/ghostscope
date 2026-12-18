use super::DwarfAnalyzer;
use crate::{
    core::{Availability, VariableLocation},
    semantics::{VariableLookupError, VisibleVariable},
    RuntimeTextSymbol,
};
use std::path::{Path, PathBuf};

fn global_binding(name: &str, address: u64) -> crate::GlobalVariableInfo {
    crate::GlobalVariableInfo {
        name: name.to_string(),
        lexical_scope: None,
        link_address: Some(address),
        section: None,
        unit_offset: gimli::DebugInfoOffset(0),
        die_offset: gimli::UnitOffset(address as usize),
    }
}

fn visible_var(name: &str, scope_depth: usize) -> VisibleVariable {
    VisibleVariable {
        name: name.to_string(),
        type_name: "int".to_string(),
        dwarf_type: Some(crate::TypeInfo::BaseType {
            name: "int".to_string(),
            size: 4,
            encoding: gimli::constants::DW_ATE_signed.0 as u16,
        }),
        declaration: None,
        type_id: None,
        location: VariableLocation::RegisterValue { dwarf_reg: 0 },
        availability: Availability::Available,
        scope_depth,
        is_parameter: false,
        is_artificial: false,
        is_inline_receiver: false,
    }
}

fn diagnostic(
    name: &str,
    scope_depth: usize,
    detail: &str,
) -> crate::semantics::VariableQueryDiagnostic {
    crate::semantics::VariableQueryDiagnostic {
        pc: 0x1234,
        name: Some(name.to_string()),
        scope_depth,
        is_inline_receiver: false,
        availability: Availability::Unsupported(crate::UnsupportedReason::ExpressionShape {
            detail: detail.to_string(),
        }),
        detail: detail.to_string(),
    }
}

#[test]
fn variable_selection_rejects_inner_diagnostic_over_outer_match() {
    let err = DwarfAnalyzer::select_visible_variable_by_name(
        0x1234,
        "state",
        vec![visible_var("state", 1)],
        &[diagnostic("state", 2, "DW_OP_bad is unsupported")],
    )
    .expect_err("inner unavailable variable should block outer fallback");

    assert!(matches!(
        err,
        VariableLookupError::Unavailable { name, pc: 0x1234, detail }
            if name == "state" && detail == "DW_OP_bad is unsupported"
    ));
}

#[test]
fn variable_selection_rejects_unavailable_binding_without_an_outer_match() {
    let err = DwarfAnalyzer::select_visible_variable_by_name(
        0x1234,
        "state",
        Vec::new(),
        &[diagnostic("state", 2, "location cannot be evaluated")],
    )
    .expect_err("an unavailable binding must not be treated as absent");

    assert!(matches!(
        err,
        VariableLookupError::Unavailable { name, pc: 0x1234, detail }
            if name == "state" && detail == "location cannot be evaluated"
    ));
}

#[test]
fn variable_selection_reports_ambiguous_bindings() {
    let err = DwarfAnalyzer::select_visible_variable_by_name(
        0x1234,
        "state",
        vec![visible_var("state@one", 1), visible_var("state@two", 1)],
        &[],
    )
    .expect_err("multiple visible bindings must not permit global fallback");

    assert!(matches!(
        err,
        VariableLookupError::Ambiguous { name, pc: 0x1234, candidates }
            if name == "state" && candidates == ["state@one", "state@two"]
    ));
}

#[test]
fn variable_selection_returns_none_for_a_missing_binding() {
    let selected = DwarfAnalyzer::select_visible_variable_by_name(
        0x1234,
        "state",
        vec![visible_var("other", 1)],
        &[diagnostic("unrelated", 2, "location cannot be evaluated")],
    )
    .expect("unrelated bindings and diagnostics must not block global lookup");

    assert!(selected.is_none());
}

#[test]
fn variable_selection_keeps_inner_match_over_outer_diagnostic() {
    let selected = DwarfAnalyzer::select_visible_variable_by_name(
        0x1234,
        "state",
        vec![visible_var("state", 2)],
        &[diagnostic("state", 1, "outer variable is unavailable")],
    )
    .expect("outer diagnostic should not block inner match")
    .expect("inner match should be returned");

    assert_eq!(selected.name, "state");
    assert_eq!(selected.scope_depth, 2);
}

#[test]
fn confirmed_cpp_receiver_never_falls_back_to_a_readable_outer_this() {
    let id = crate::DieRef {
        module: crate::ModuleId(1),
        cu: crate::CuId::primary(1),
        offset: 17,
    };
    let mut outer = visible_var("this", 0);
    outer.declaration = Some(crate::DieRef { offset: 8, ..id });
    let mut inner = visible_var("<unnamed>", 2);
    inner.declaration = Some(id);
    inner.is_inline_receiver = true;
    assert_eq!(
        DwarfAnalyzer::select_cpp_receiver(0x1234, id, vec![outer.clone(), inner.clone()]).unwrap(),
        inner
    );
    inner.availability = Availability::OptimizedOut;
    for variables in [vec![outer.clone()], vec![outer, inner]] {
        assert!(matches!(
            DwarfAnalyzer::select_cpp_receiver(0x1234, id, variables),
            Err(VariableLookupError::Unavailable { .. })
        ));
    }
}

#[test]
fn legacy_variable_selection_keeps_readable_this_without_cpp_context() {
    let mut unavailable = visible_var("this", 2);
    unavailable.is_inline_receiver = true;
    unavailable.availability = Availability::OptimizedOut;
    unavailable.location = VariableLocation::OptimizedOut;
    let mut receiver_diagnostic = diagnostic("this", 3, "inline receiver cannot be evaluated");
    receiver_diagnostic.is_inline_receiver = true;
    let selected = DwarfAnalyzer::select_visible_variable_by_name(
        0x1234,
        "this",
        vec![visible_var("this", 0), unavailable],
        &[receiver_diagnostic],
    )
    .unwrap()
    .unwrap();
    assert_eq!(selected.scope_depth, 0);
    assert_eq!(selected.availability, Availability::Available);
}

#[test]
fn variable_selection_prefers_innermost_readable_this() {
    let selected = DwarfAnalyzer::select_visible_variable_by_name(
        0x1234,
        "this",
        vec![visible_var("this", 0), visible_var("this", 2)],
        &[],
    )
    .unwrap()
    .unwrap();
    assert_eq!(selected.scope_depth, 2);
}

#[test]
fn variable_selection_does_not_hide_unavailable_this_without_a_readable_receiver() {
    assert!(matches!(
        DwarfAnalyzer::select_visible_variable_by_name(
            0x1234,
            "this",
            Vec::new(),
            &[diagnostic("this", 2, "inline receiver cannot be evaluated")],
        ),
        Err(VariableLookupError::Unavailable { .. })
    ));
}

#[test]
fn variable_selection_keeps_unavailable_ordinary_local_over_readable_outer_local() {
    let mut unavailable = visible_var("state", 2);
    unavailable.availability = Availability::OptimizedOut;
    unavailable.location = VariableLocation::OptimizedOut;
    let selected = DwarfAnalyzer::select_visible_variable_by_name(
        0x1234,
        "state",
        vec![visible_var("state", 0), unavailable],
        &[],
    )
    .unwrap()
    .unwrap();
    assert_eq!(selected.scope_depth, 2);
    assert_eq!(selected.availability, Availability::OptimizedOut);
}

#[test]
fn ordinary_this_preserves_lexical_shadowing() {
    let mut outer = visible_var("this", 0);
    outer.is_parameter = true;
    let mut inner = visible_var("this", 2);
    inner.availability = Availability::OptimizedOut;
    inner.location = VariableLocation::OptimizedOut;
    let selected = DwarfAnalyzer::select_visible_variable_by_name(
        0x1234,
        "this",
        vec![outer.clone(), inner],
        &[],
    )
    .unwrap()
    .unwrap();
    assert_eq!(selected.scope_depth, 2);
    assert_eq!(selected.availability, Availability::OptimizedOut);
    assert!(matches!(
        DwarfAnalyzer::select_visible_variable_by_name(
            0x1234,
            "this",
            vec![outer],
            &[diagnostic("this", 2, "ordinary this is unavailable")],
        ),
        Err(VariableLookupError::Unavailable { .. })
    ));
}

#[test]
fn ordinary_this_still_shadows_a_confirmed_inline_receiver() {
    let mut receiver = visible_var("this", 1);
    receiver.is_inline_receiver = true;
    receiver.availability = Availability::OptimizedOut;
    receiver.location = VariableLocation::OptimizedOut;
    let mut local = visible_var("this", 2);
    local.availability = Availability::OptimizedOut;
    local.location = VariableLocation::OptimizedOut;
    let selected = DwarfAnalyzer::select_visible_variable_by_name(
        0x1234,
        "this",
        vec![visible_var("this", 0), receiver, local],
        &[],
    )
    .unwrap()
    .unwrap();
    assert_eq!(selected.scope_depth, 2);
    assert_eq!(selected.availability, Availability::OptimizedOut);
}

#[test]
fn global_plan_selection_rejects_ambiguous_matches() {
    let err = DwarfAnalyzer::select_unambiguous_global_binding(
        "state",
        vec![
            (PathBuf::from("/tmp/a"), global_binding("state", 0x1000)),
            (PathBuf::from("/tmp/b"), global_binding("state", 0x2000)),
        ],
    )
    .expect_err("multiple global candidates should be ambiguous");

    assert!(err.to_string().contains("Ambiguous global 'state'"));
    assert!(err.to_string().contains("2 matches"));
}

#[test]
fn global_plan_selection_accepts_single_match() {
    let selected = DwarfAnalyzer::select_unambiguous_global_binding(
        "state",
        vec![(PathBuf::from("/tmp/a"), global_binding("state", 0x1000))],
    )
    .expect("single global candidate should be accepted")
    .expect("single global candidate should be returned");

    assert_eq!(selected.0, PathBuf::from("/tmp/a"));
    assert_eq!(selected.1.name, "state");
}

#[test]
fn global_plan_selection_prefers_current_module_match() {
    let selected = DwarfAnalyzer::select_global_binding_with_preferred_module(
        "state",
        Path::new("/tmp/current"),
        vec![
            (PathBuf::from("/tmp/other"), global_binding("state", 0x2000)),
            (
                PathBuf::from("/tmp/current"),
                global_binding("state", 0x1000),
            ),
        ],
    )
    .expect("current module candidate should be accepted")
    .expect("current module candidate should be returned");

    assert_eq!(selected.0, PathBuf::from("/tmp/current"));
    assert_eq!(selected.1.link_address, Some(0x1000));
}

#[test]
fn global_plan_selection_rejects_ambiguous_current_module_matches() {
    let err = DwarfAnalyzer::select_global_binding_with_preferred_module(
        "state",
        Path::new("/tmp/current"),
        vec![
            (
                PathBuf::from("/tmp/current"),
                global_binding("state", 0x1000),
            ),
            (
                PathBuf::from("/tmp/current"),
                global_binding("state", 0x1004),
            ),
            (PathBuf::from("/tmp/other"), global_binding("state", 0x2000)),
        ],
    )
    .expect_err("duplicate current-module candidates should be ambiguous");

    assert!(err.to_string().contains("Ambiguous global 'state'"));
    assert!(err.to_string().contains("2 matches"));
    assert!(err.to_string().contains("/tmp/current"));
    assert!(!err.to_string().contains("/tmp/other"));
}

#[test]
fn runtime_text_symbols_resolve_without_loading_module_dwarf() {
    let mut analyzer = DwarfAnalyzer::from_modules(0, Vec::new());
    analyzer.add_runtime_text_symbols(
        0x1234,
        vec![RuntimeTextSymbol {
            name: "late_callback".to_string(),
            address: 0x120,
            size: 0x30,
        }],
    );

    assert_eq!(
        analyzer
            .find_runtime_function_name_for_display(0x1234, 0x13f, false)
            .as_deref(),
        Some("late_callback")
    );
    assert!(analyzer
        .find_runtime_function_name_for_display(0x1234, 0x150, false)
        .is_none());
    assert!(analyzer
        .find_runtime_function_name_for_display(0x5678, 0x13f, false)
        .is_none());
}

#[test]
fn zero_sized_runtime_text_symbol_stops_at_next_symbol() {
    let mut analyzer = DwarfAnalyzer::from_modules(0, Vec::new());
    analyzer.add_runtime_text_symbols(
        0x1234,
        vec![
            RuntimeTextSymbol {
                name: "zero_sized".to_string(),
                address: 0x100,
                size: 0,
            },
            RuntimeTextSymbol {
                name: "next_function".to_string(),
                address: 0x120,
                size: 0x10,
            },
        ],
    );

    assert_eq!(
        analyzer
            .find_runtime_function_name_for_display(0x1234, 0x110, false)
            .as_deref(),
        Some("zero_sized")
    );
    assert_eq!(
        analyzer
            .find_runtime_function_name_for_display(0x1234, 0x125, false)
            .as_deref(),
        Some("next_function")
    );
    assert!(analyzer
        .find_runtime_function_name_for_display(0x1234, 0x130, false)
        .is_none());
}
