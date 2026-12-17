//! Cross-check C++ name hiding and subobject identity with compiler-produced DWARF.
use ghostscope_dwarf::{DwarfAnalyzer, VariableAccessPath, VariableAccessSegment};

#[tokio::test]
async fn cpp_base_projection_uses_the_declaring_type_and_rejects_virtual_offsets() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("members.cc");
    let binary = dir.path().join("members");
    std::fs::write(
        &source,
        r#"
namespace a { struct Base { int x; }; }
namespace b { struct Base { short x; }; }
struct Record : a::Base, b::Base { long long x; };
struct Virtual : virtual a::Base { int own; };
Record record;
Virtual v;
int main() { return record.x + record.a::Base::x + record.b::Base::x + v.own + v.x; }
"#,
    )
    .unwrap();
    let output =
        std::process::Command::new(std::env::var_os("CXX").unwrap_or_else(|| "c++".into()))
            .args(["-g", "-O0"])
            .arg(source)
            .arg("-o")
            .arg(&binary)
            .output()
            .unwrap();
    assert!(output.status.success(), "{output:?}");
    let analyzer = DwarfAnalyzer::from_exec_path(&binary).await.unwrap();
    let read = |object: &str, path: &[&str], field: &str| {
        let segment = if path.is_empty() {
            VariableAccessSegment::Field(field.into())
        } else {
            VariableAccessSegment::ExplicitMember {
                base: ghostscope_dwarf::MemberBase::Auto,
                qualifier: path.iter().map(|s| s.to_string()).collect(),
                field: field.into(),
            }
        };
        analyzer
            .plan_global_access_read_plan(&binary, object, &VariableAccessPath::new(vec![segment]))
            .map(|result| result.expect("global object").1)
    };
    let direct = read("record", &[], "x").unwrap();
    let first = read("record", &["a", "Base"], "x").unwrap();
    let second = read("record", &["b", "Base"], "x").unwrap();
    assert_eq!(direct.dwarf_type.unwrap().size(), 8);
    assert_eq!(first.dwarf_type.unwrap().size(), 4);
    assert_eq!(second.dwarf_type.unwrap().size(), 2);
    assert_ne!(first.location, second.location);
    assert_ne!(first.type_id.unwrap(), second.type_id.unwrap());
    assert!(read("record", &["Base"], "x")
        .unwrap_err()
        .to_string()
        .contains("Ambiguous base"));
    assert!(read("v", &[], "own").is_ok());
    assert!(read("v", &[], "x")
        .unwrap_err()
        .to_string()
        .contains("virtual base"));
}
