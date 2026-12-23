//! Resolve a C++ member against concrete subobjects. Never deduplicate paths
//! by type: two non-virtual bases can have the same DIE and distinct storage.
pub(crate) mod containers;
mod libcxx;
pub(crate) mod object;
pub(crate) mod value;
use crate::{Result, TypeId};

pub(crate) struct Base {
    pub ty: TypeId,
    pub name: String,
    pub offset: u64,
}

pub(crate) enum Children<M> {
    Direct(M),
    Subobjects(Vec<Base>),
}

pub(crate) struct Selection<M> {
    pub member: M,
    pub offset: u64,
}

#[derive(Clone)]
struct Subobject {
    ty: TypeId,
    path: Vec<String>,
    offset: u64,
}

impl Subobject {
    fn descend(&self, base: Base) -> Result<Self> {
        let mut path = self.path.clone();
        path.push(base.name);
        Ok(Self {
            ty: base.ty,
            path,
            offset: self
                .offset
                .checked_add(base.offset)
                .ok_or_else(|| anyhow::anyhow!("base offset overflow"))?,
        })
    }
}

/// With a field name, inspect only direct declarations and anonymous
/// subobjects in this scope. Without a name, enumerate actual bases.
pub(crate) fn select_member<M>(
    root: TypeId,
    qualifier: &[String],
    field: &str,
    mut children: impl FnMut(TypeId, Option<&str>) -> Result<Children<M>>,
) -> Result<Selection<M>> {
    // Qualification must identify a unique subobject even if only one
    // candidate has a readable field. Only then perform normal name hiding.
    let mut pending = vec![Subobject {
        ty: root,
        path: Vec::new(),
        offset: 0,
    }];
    let mut candidates = Vec::new();
    let mut visited = 0;
    let qualifier_name = qualifier.join("::");
    if !qualifier.is_empty() {
        while let Some(node) = pending.pop() {
            let Children::Subobjects(bases) = children(node.ty, None)? else {
                unreachable!()
            };
            for base in bases {
                check_budget(&mut visited, node.path.len())?;
                let matches = base.name == qualifier_name;
                let next = node.descend(base)?;
                if matches {
                    candidates.push(next);
                } else {
                    pending.push(next);
                }
            }
        }
        match candidates.len() {
            0 => anyhow::bail!("'{qualifier_name}' is not a base of the selected object"),
            1 => pending = candidates,
            _ => anyhow::bail!(
                "Ambiguous base '{qualifier_name}': {}",
                candidates
                    .iter()
                    .map(|item| item.path.join(" -> "))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }

    let mut found = Vec::new();
    while let Some(node) = pending.pop() {
        // Injected members hide bases of this particular subobject. A
        // match in a sibling base must still participate in ambiguity checks.
        let previous = found.len();
        let mut scope = vec![node.clone()];
        while let Some(local) = scope.pop() {
            match children(local.ty, Some(field))? {
                Children::Direct(member) => found.push((local, member)),
                Children::Subobjects(anonymous) => {
                    for edge in anonymous {
                        check_budget(&mut visited, local.path.len())?;
                        scope.push(local.descend(edge)?);
                    }
                }
            }
        }
        if found.len() == previous {
            let Children::Subobjects(bases) = children(node.ty, None)? else {
                unreachable!()
            };
            for base in bases {
                check_budget(&mut visited, node.path.len())?;
                pending.push(node.descend(base)?);
            }
        }
    }
    match found.len() {
        0 => anyhow::bail!("Unknown member '{field}' in selected C++ object"),
        1 => {
            let (node, member) = found.pop().unwrap();
            Ok(Selection {
                member,
                offset: node.offset,
            })
        }
        _ => anyhow::bail!(
            "Ambiguous member '{field}': {}",
            found
                .iter()
                .map(|(node, _)| format!("{}::{field}", node.path.join(" -> ")))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn check_budget(visited: &mut usize, depth: usize) -> Result<()> {
    *visited += 1;
    anyhow::ensure!(
        *visited <= 4096 && depth < 64,
        "C++ inheritance search limit exceeded"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CuId, DieRef, ModuleId};

    fn ty(offset: u64) -> TypeId {
        let module = ModuleId(1);
        let cu = CuId::primary(2);
        TypeId {
            module,
            cu,
            die: DieRef { module, cu, offset },
            array_dimension: 0,
            importing_cu: None,
        }
    }

    fn base(id: u64, name: &str, offset: u64) -> Base {
        Base {
            ty: ty(id),
            name: name.into(),
            offset,
        }
    }

    #[test]
    fn qualified_access_can_select_a_hidden_member() {
        let lookup = |id: TypeId, field: Option<&str>| {
            Ok(match (id.die.offset, field) {
                (0, Some("x")) => Children::Direct(ty(3)),
                (0, None) => Children::Subobjects(vec![base(1, "Base", 8)]),
                (1, Some("x")) => Children::Direct(ty(4)),
                _ => panic!("unexpected query"),
            })
        };
        let direct = select_member(ty(0), &[], "x", lookup).unwrap();
        assert_eq!((direct.member, direct.offset), (ty(3), 0));
        let hidden = select_member(ty(0), &["Base".into()], "x", lookup).unwrap();
        assert_eq!((hidden.member, hidden.offset), (ty(4), 8));
    }

    #[test]
    fn diamond_keeps_repeated_base_paths_distinct() {
        let lookup = |id: TypeId, field: Option<&str>| {
            Ok(match id.die.offset {
                0..=2 if field.is_some() => Children::Subobjects(vec![]),
                0 => Children::Subobjects(vec![base(1, "Left", 0), base(2, "Right", 8)]),
                1 | 2 => Children::Subobjects(vec![base(3, "Common", 4)]),
                3 if field.is_none() => Children::Subobjects(vec![]),
                3 => Children::Direct(ty(4)),
                _ => unreachable!(),
            })
        };
        for path in [vec![], vec!["Common".into()]] {
            let error = select_member(ty(0), &path, "x", lookup)
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("Left") && error.contains("Right"), "{error}");
        }
        let right = select_member(ty(0), &["Right".into()], "x", lookup).unwrap();
        assert_eq!((right.member, right.offset), (ty(4), 12));
    }

    #[test]
    fn bad_or_unbounded_layouts_are_never_unique_candidates() {
        for offset in [1, u64::MAX] {
            let error = select_member(ty(0), &[], "x", |_, _| {
                Ok(Children::<TypeId>::Subobjects(vec![base(
                    0, "Cycle", offset,
                )]))
            })
            .err()
            .unwrap()
            .to_string();
            assert!(error.contains("overflow") || error.contains("limit"));
        }
    }
}
