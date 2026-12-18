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

#[tokio::test]
async fn qualified_names_are_module_local_and_scoped_constants_keep_their_type() {
    use ghostscope_dwarf::VariableLocation;
    let dir = tempfile::tempdir().unwrap();
    let build = |name: &str, code: &str| {
        let path = dir.path().join(name);
        let source = path.with_extension("cc");
        std::fs::write(&source, code).unwrap();
        let output =
            std::process::Command::new(std::env::var_os("CXX").unwrap_or_else(|| "c++".into()))
                .args(["-g", "-O0", "-std=c++17"])
                .arg(&source)
                .arg("-o")
                .arg(&path)
                .output()
                .unwrap();
        assert!(output.status.success(), "{output:?}");
        path
    };
    let first = build(
        "primary",
        r#"
int value=1;
namespace a {
  int value=2;
  struct Config { static int value; static constexpr int count=19; };
  int Config::value=7;
  enum class State : signed char { Low=-1, High=1 };
  State state=State::Low;
}
namespace b { enum class State : signed char { Low=-1 }; State state=State::Low; }
int main() { static int hidden=3; int value=hidden; return value+a::Config::count; }
"#,
    );
    let second = build(
        "other",
        r#"
namespace a { int value=5; int foreign=6; }
int main() {return a::value+a::foreign;}
"#,
    );
    let mut analyzer = DwarfAnalyzer::from_exec_path(&first).await.unwrap();
    analyzer
        .add_exec_module_with_config(second, &[], false, None)
        .await
        .unwrap();
    let address = analyzer
        .lookup_function_addresses("main")
        .into_iter()
        .find(|p| p.module_path == first)
        .unwrap();
    let pc = analyzer.resolve_pc(&address).unwrap();
    let read =
        |name: &str| analyzer.plan_cpp_qualified_access(&pc, name, &VariableAccessPath::default());
    let global = read("::value").unwrap();
    let namespaced = read("a::value").unwrap();
    let member = read("::a::Config::value").unwrap();
    assert_eq!(namespaced.module_path.as_ref(), Some(&first));
    assert_ne!(global.location, namespaced.location);
    assert_ne!(global.location, member.location);
    assert_ne!(namespaced.location, member.location);
    for invalid in [
        "a::foreign",
        "::hidden",
        "bad::value",
        "a::State::Missing",
        "::State::Low",
    ] {
        assert!(read(invalid).is_err(), "{invalid}");
    }
    let low = read("a::State::Low").unwrap();
    assert_eq!(low.location, VariableLocation::ImplicitValue(vec![255]));
    assert_ne!(low.type_id, read("b::State::Low").unwrap().type_id);
    assert_eq!(low.type_id, read("a::state").unwrap().type_id);
    assert_eq!(
        read("a::Config::count").unwrap().location,
        VariableLocation::ImplicitValue(19i32.to_le_bytes().to_vec())
    );
}
