//! Conversions that must precede generic integer or pointer lowering.
use crate::script::{BinaryOp, Expr};
use ghostscope_dwarf::TypeId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operand {
    Nullptr,
    Pointer,
    ScopedEnum(TypeId),
    Other,
}

pub(crate) fn bind_comparison<'a>(
    left: &'a Expr,
    op: &BinaryOp,
    right: &'a Expr,
    lhs: Operand,
    rhs: Operand,
) -> Result<(&'a Expr, &'a Expr), String> {
    use Operand::*;
    let equality = matches!(op, BinaryOp::Equal | BinaryOp::NotEqual);
    match (lhs, rhs) {
        (Nullptr, Pointer) if equality => Ok((&Expr::Int(0), right)),
        (Pointer, Nullptr) if equality => Ok((left, &Expr::Int(0))),
        (Nullptr, _) | (_, Nullptr) => Err("nullptr requires == or != with a pointer".into()),
        (ScopedEnum(_), _) | (_, ScopedEnum(_)) if lhs != rhs => {
            Err("scoped enum comparison requires the same enum type".into())
        }
        _ => Ok((left, right)),
    }
}
