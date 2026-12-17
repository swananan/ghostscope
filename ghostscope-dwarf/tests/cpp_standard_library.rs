//! Exercise overload resolution and adapter identity with real libstdc++ DWARF.
use ghostscope_dwarf::{DwarfAnalyzer, ValueAdapterOutcome, ValueCapturePlan, VariableAccessPath};

#[tokio::test]
async fn cpp_signatures_and_standard_library_layouts() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("test.cc");
    let binary = dir.path().join("cpp");
    std::fs::write(
        &source,
        r#"
#include <string>
#include <string_view>
#include <vector>
namespace demo {
struct Pair { int x, y; };
template<class T> struct Box { T data; };
struct Api {
  __attribute__((noinline)) int operator()(int i) const {return i;}
  __attribute__((noinline)) int probe(int i) const & {return i+2;}
  __attribute__((noinline)) int probe(int i) & {return i+3;}
};
__attribute__((noinline)) int check(const Box<Box<int>>& p){return p.data.data;}
std::string text="short";
std::string_view view="embedded";
std::vector<int> ids{10,20,30};
std::vector<Pair> rows{{12,22},{32,42}};
std::vector<bool> flags{true};
template<class T> struct vector {
  struct { T *_M_start, *_M_finish, *_M_end_of_storage; } _M_impl;
};
vector<int> fake{};
}
using namespace demo;
int main(){
 Api a;
 const Api b;
 Box<Box<int>> box{{1}};
 return a(5)+a.probe(2)+b.probe(3)+check(box)+ids[0]+rows[0].x+text[0]+view[0]+flags[0]+(fake._M_impl._M_start!=nullptr);
}
"#,
    )
    .unwrap();
    let cxx = std::env::var_os("CXX").unwrap_or_else(|| "c++".into());
    let mut command = std::process::Command::new(&cxx);
    if String::from_utf8_lossy(
        &std::process::Command::new(&cxx)
            .arg("--version")
            .output()
            .unwrap()
            .stdout,
    )
    .contains("clang")
    {
        command.arg("-fstandalone-debug");
    }
    let output = command
        .args(["-std=c++17", "-g", "-O0"])
        .arg(source)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let analyzer = DwarfAnalyzer::from_exec_path(&binary).await.unwrap();
    let pc = analyzer
        .resolve_pc(&analyzer.lookup_function_addresses("main")[0])
        .unwrap();
    let lookup = |name: &str| analyzer.lookup_function_addresses(name);
    let mutable = lookup("demo::Api::probe(int) &");
    let constant = lookup("demo::Api::probe(int) const &");
    assert_eq!((mutable.len(), constant.len()), (1, 1));
    assert_ne!(mutable[0].address, constant[0].address);
    assert_eq!(lookup("demo::Api::operator()(int) const").len(), 1);
    assert!(lookup("demo::Api::probe(int (*)())").is_empty());
    assert!(lookup("demo::Api::probe(int)").is_empty());
    assert!(lookup("demo::Api::probe(double) &").is_empty());
    assert!(lookup("other::Api::probe(int) &").is_empty());
    assert_eq!(
        lookup("demo::check(const demo::Box<demo::Box<int>> &)").len(),
        1
    );
    assert!(analyzer
        .try_resolve_type_spec_in_module(&binary, "demo::Box<demo::Box<int>> const*")
        .unwrap()
        .is_some());
    assert!(analyzer
        .resolve_type_spec_in_module(&binary, "demo::Box<demo::Box<int> > const*")
        .is_some());
    assert!(analyzer
        .resolve_type_spec_in_module(&binary, "other::Box<demo::Box<int>> const*")
        .is_none());
    let hint = analyzer.cpp_signature_hint("demo::Api::probe(double) &", Some(&binary));
    assert!(
        hint.contains("probe(int) const &") && hint.contains("probe(int) &"),
        "{hint}"
    );
    let mut results = vec![];
    for name in ["text", "view", "ids", "rows", "flags", "fake"] {
        let root = analyzer
            .plan_cpp_qualified_access(
                &pc,
                &format!("demo::{name}"),
                &VariableAccessPath::default(),
            )
            .unwrap();
        let ty = analyzer.resolved_type_for_plan(&root).unwrap().unwrap();
        if matches!(name, "flags" | "fake") {
            let report = analyzer
                .explain_value_read_plan_with_options(&ty, Some(&binary), Default::default())
                .unwrap();
            match (name, report.outcome) {
                ("flags", ValueAdapterOutcome::Rejected { .. })
                | ("fake", ValueAdapterOutcome::NotApplicable) => (),
                (_, outcome) => panic!("unexpected adapter status for {name}: {outcome:?}"),
            }
            assert!(analyzer
                .checked_sequence_layout(&ty, Some(&binary))
                .is_err());
        }
        let plan = analyzer.value_read_plan(&ty, Some(&binary)).unwrap();
        results.push(match plan.map(|p| p.capture) {
            Some(ValueCapturePlan::IndirectBytes { .. }) => 1,
            Some(ValueCapturePlan::PointerRange(layout)) => layout.stride,
            None => 0,
            _ => panic!("unexpected capture for {name}"),
        });
    }
    assert_eq!(results, [1, 1, 4, 8, 0, 0]);
}
