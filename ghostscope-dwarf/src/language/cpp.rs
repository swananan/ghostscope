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

pub(crate) enum LocalLookup<M> {
    Direct(M),
    Anonymous(Vec<Base>),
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

/// Resolve declarations and injected anonymous members before visiting bases.
pub(crate) fn select_member<M>(
    root: TypeId,
    qualifier: &[String],
    field: &str,
    mut bases: impl FnMut(TypeId) -> Result<Vec<Base>>,
    mut lookup: impl FnMut(TypeId, &str) -> Result<LocalLookup<M>>,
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
            for base in bases(node.ty)? {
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
            match lookup(local.ty, field)? {
                LocalLookup::Direct(member) => found.push((local, member)),
                LocalLookup::Anonymous(anonymous) => {
                    for edge in anonymous {
                        check_budget(&mut visited, local.path.len())?;
                        scope.push(local.descend(edge)?);
                    }
                }
            }
        }
        if found.len() == previous {
            for base in bases(node.ty)? {
                check_budget(&mut visited, node.path.len())?;
                pending.push(node.descend(base)?);
            }
        }
    }
    if found.len() > 1 {
        anyhow::bail!(
            "Ambiguous member '{field}': {}",
            found
                .iter()
                .map(|(node, _)| format!("{}::{field}", node.path.join(" -> ")))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let (node, member) = found
        .pop()
        .ok_or_else(|| anyhow::anyhow!("Unknown member '{field}' in selected C++ object"))?;
    Ok(Selection {
        member,
        offset: node.offset,
    })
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
        let bases = |id: TypeId| {
            assert_eq!(id, ty(0));
            Ok(vec![base(1, "Base", 8)])
        };
        let lookup = |id: TypeId, field: &str| {
            Ok(match (id.die.offset, field) {
                (0, "x") => LocalLookup::Direct(ty(3)),
                (1, "x") => LocalLookup::Direct(ty(4)),
                _ => panic!("unexpected query"),
            })
        };
        let direct = select_member(ty(0), &[], "x", bases, lookup).unwrap();
        assert_eq!((direct.member, direct.offset), (ty(3), 0));
        let hidden = select_member(ty(0), &["Base".into()], "x", bases, lookup).unwrap();
        assert_eq!((hidden.member, hidden.offset), (ty(4), 8));
    }

    #[test]
    fn injected_member_stops_lookup_before_bases() {
        let selected = select_member(
            ty(0),
            &[],
            "x",
            |_| panic!("a visible member hides base declarations"),
            |id, _| {
                Ok(match id.die.offset {
                    0 => LocalLookup::Anonymous(vec![base(1, "<anonymous union>", 8)]),
                    1 => LocalLookup::Direct(ty(2)),
                    _ => panic!("unexpected member query"),
                })
            },
        )
        .unwrap();
        assert_eq!((selected.member, selected.offset), (ty(2), 8));
    }

    #[test]
    fn diamond_keeps_repeated_base_paths_distinct() {
        let bases = |id: TypeId| {
            Ok(match id.die.offset {
                0 => vec![base(1, "Left", 0), base(2, "Right", 8)],
                1 | 2 => vec![base(3, "Common", 4)],
                3 => vec![],
                _ => panic!("unexpected base query"),
            })
        };
        let lookup = |id: TypeId, _: &str| {
            Ok(match id.die.offset {
                0..=2 => LocalLookup::Anonymous(vec![]),
                3 => LocalLookup::Direct(ty(4)),
                _ => panic!("unexpected member query"),
            })
        };
        for path in [vec![], vec!["Common".into()]] {
            let error = select_member(ty(0), &path, "x", bases, lookup)
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("Left") && error.contains("Right"), "{error}");
        }
        let right = select_member(ty(0), &["Right".into()], "x", bases, lookup).unwrap();
        assert_eq!((right.member, right.offset), (ty(4), 12));
    }

    #[test]
    fn bad_or_unbounded_layouts_are_never_unique_candidates() {
        for offset in [1, u64::MAX] {
            let error = select_member(
                ty(0),
                &[],
                "x",
                |_| Ok(vec![base(0, "Cycle", offset)]),
                |_, _| Ok(LocalLookup::<TypeId>::Anonymous(vec![])),
            )
            .err()
            .unwrap()
            .to_string();
            assert!(error.contains("overflow") || error.contains("limit"));
        }
    }
}
