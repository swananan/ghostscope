use super::*;
use crate::script::BinaryOp;

#[test]
fn a_runtime_index_keeps_the_prefix_and_typed_member_request_separate() {
    let expr = Expr::MemberAccess(
        Box::new(Expr::ArrayAccess(
            Box::new(Expr::MemberAccess(
                Box::new(Expr::Variable("table".into())),
                "entries".into(),
            )),
            Box::new(Expr::Variable("i".into())),
        )),
        MemberSelector {
            op: MemberOp::Arrow,
            call: false,
            qualifier: vec!["ns".into(), "Base".into()],
            field: "x".into(),
            span: None,
        },
    );
    let access = Access::from_expr(&expr).unwrap().unwrap();
    assert_eq!(access.root, "table");
    assert_eq!(access.prefix.suffix(), ".entries");
    assert!(matches!(access.tail.as_slice(),[
        Step::Index(Expr::Variable(name)),
        Step::Project(VariableAccessSegment::ExplicitMember {base:MemberBase::Pointer,qualifier,field})
    ] if name=="i" && qualifier==&["ns","Base"] && field=="x"));
}
#[test]
fn access_path_from_expr_flattens_member_array_member_paths() {
    let expr = Expr::MemberAccess(
        Box::new(Expr::ArrayAccess(
            Box::new(Expr::MemberAccess(
                Box::new(Expr::Variable("request".to_string())),
                "headers".into(),
            )),
            Box::new(Expr::Int(2)),
        )),
        "len".into(),
    );

    let (base, path) = access_path_from_expr(&expr)
        .expect("access path should parse")
        .expect("expression should be flattenable");

    assert_eq!(base, "request");
    assert_eq!(
        path.segments,
        vec![
            VariableAccessSegment::Field("headers".to_string()),
            VariableAccessSegment::ArrayIndex(2),
            VariableAccessSegment::Field("len".to_string()),
        ]
    );
    assert_eq!(format!("{base}{}", path.suffix()), "request.headers[2].len");
}

#[test]
fn access_path_from_expr_preserves_tuple_indices() {
    let expr = Expr::TupleAccess(
        Box::new(Expr::TupleAccess(
            Box::new(Expr::Variable("nested".to_string())),
            1,
        )),
        0,
    );

    let (base, path) = access_path_from_expr(&expr)
        .expect("access path should parse")
        .expect("expression should be flattenable");

    assert_eq!(base, "nested");
    assert_eq!(
        path.segments,
        vec![
            VariableAccessSegment::TupleIndex(1),
            VariableAccessSegment::TupleIndex(0),
        ]
    );
    assert_eq!(format!("{base}{}", path.suffix()), "nested.1.0");
}

#[test]
fn access_path_from_expr_defers_dynamic_array_index() {
    let expr = Expr::ArrayAccess(
        Box::new(Expr::Variable("items".to_string())),
        Box::new(Expr::Variable("idx".to_string())),
    );

    assert!(access_path_from_expr(&expr).unwrap().is_none());
}

#[test]
fn access_path_from_expr_folds_pointer_arithmetic_array_base() {
    let expr = Expr::ArrayAccess(
        Box::new(Expr::BinaryOp {
            left: Box::new(Expr::BinaryOp {
                left: Box::new(Expr::Variable("numbers".to_string())),
                op: BinaryOp::Add,
                right: Box::new(Expr::Int(3)),
            }),
            op: BinaryOp::Subtract,
            right: Box::new(Expr::Int(1)),
        }),
        Box::new(Expr::Int(2)),
    );

    let (base, path) = access_path_from_expr(&expr)
        .expect("access path should parse")
        .expect("expression should be flattenable");

    assert_eq!(base, "numbers");
    assert_eq!(path.segments, vec![VariableAccessSegment::ArrayIndex(4)]);
    assert_eq!(format!("{base}{}", path.suffix()), "numbers[4]");
}

#[test]
fn access_path_from_expr_folds_pointer_arithmetic_deref() {
    let expr = Expr::PointerDeref(Box::new(Expr::BinaryOp {
        left: Box::new(Expr::BinaryOp {
            left: Box::new(Expr::Variable("numbers".to_string())),
            op: BinaryOp::Add,
            right: Box::new(Expr::Int(3)),
        }),
        op: BinaryOp::Subtract,
        right: Box::new(Expr::Int(1)),
    }));

    let (base, path) = access_path_from_expr(&expr)
        .expect("access path should parse")
        .expect("expression should be flattenable");

    assert_eq!(base, "numbers");
    assert_eq!(path.segments, vec![VariableAccessSegment::ArrayIndex(2)]);
    assert_eq!(format!("{base}{}", path.suffix()), "numbers[2]");
}

#[test]
fn access_path_from_expr_flattens_pointer_deref_segments() {
    let expr = Expr::MemberAccess(
        Box::new(Expr::PointerDeref(Box::new(Expr::MemberAccess(
            Box::new(Expr::Variable("request".to_string())),
            "current".into(),
        )))),
        "state".into(),
    );

    let (base, path) = access_path_from_expr(&expr)
        .expect("access path should parse")
        .expect("expression should be flattenable");

    assert_eq!(base, "request");
    assert_eq!(
        path.segments,
        vec![
            VariableAccessSegment::Field("current".to_string()),
            VariableAccessSegment::Dereference,
            VariableAccessSegment::Field("state".to_string()),
        ]
    );
    assert_eq!(
        format!("{base}{}", path.suffix()),
        "request.current.*.state"
    );
}
