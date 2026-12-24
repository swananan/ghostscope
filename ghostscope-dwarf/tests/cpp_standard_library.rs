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
    compile(&source, &binary, "-std=c++17");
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

fn compile(source: &std::path::Path, binary: &std::path::Path, standard: &str) {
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
        .args([standard, "-g", "-O0"])
        .arg(source)
        .arg("-o")
        .arg(binary)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[tokio::test]
async fn cpp_read_only_objects_require_verified_layouts() {
    use ghostscope_dwarf::{CppObject, HandleKind, SequenceLayout, Traversal, ValueNestedPlan};
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("test.cc");
    let binary = dir.path().join("cpp");
    std::fs::write(&source, r#"
#include <array>
#include <deque>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <tuple>
#include <unordered_set>
#include <variant>
#include <vector>
namespace demo {
std::array<int,3> a{1,2,3};
std::span<int,3> view(a);
std::unique_ptr<int> owned(new int(5));
std::tuple<int, long, int> triple(1,2,3);
std::optional<std::vector<int>> group{std::vector<int>{7,9}};
std::variant<int,std::string> choice{"abc"};
std::variant<int,long> numbers{42L};
std::map<std::string,int> map{{"a",42}};
std::list<int> list{1,2,3};
std::deque<int> queue{4,5,6};
std::unordered_set<int> hash{2,3};
template<class T> struct shared_ptr {T *_M_ptr;};
shared_ptr<int> fake{};
}
int main(){ return demo::view[1]+*demo::owned+std::get<2>(demo::triple)+demo::choice.index()+demo::numbers.index()+demo::group->size()+demo::map.size()+demo::list.size()+demo::queue.size()+demo::hash.size()+(demo::fake._M_ptr!=nullptr); }
"#).unwrap();
    compile(&source, &binary, "-std=c++20");
    let analyzer = DwarfAnalyzer::from_exec_path(&binary).await.unwrap();
    let pc = analyzer
        .resolve_pc(&analyzer.lookup_function_addresses("main")[0])
        .unwrap();
    let ty = |name: &str| {
        let root = analyzer
            .plan_cpp_qualified_access(
                &pc,
                &format!("demo::{name}"),
                &VariableAccessPath::default(),
            )
            .unwrap();
        analyzer.resolved_type_for_plan(&root).unwrap().unwrap()
    };
    let object = |name: &str| analyzer.cpp_object(&ty(name), Some(&binary)).unwrap();
    let plan = |name: &str| {
        analyzer
            .value_read_plan(&ty(name), Some(&binary))
            .unwrap()
            .unwrap_or_else(|| panic!("missing read plan for {name}"))
    };
    assert!(object("fake").is_none());
    assert!(matches!(
        object("owned"),
        Some(CppObject::Handle {
            kind: HandleKind::Unique,
            ..
        })
    ));
    assert!(
        matches!(object("triple"),Some(CppObject::Tuple(fields)) if fields.len()==3 && fields[1].resolved_type.summary.size()==8)
    );
    for (name, inline) in [("a", true), ("view", false)] {
        assert!(
            matches!(object(name),Some(CppObject::Sequence{layout: SequenceLayout::Fixed { count: 3, inline: actual, .. }, ..}) if actual == inline)
        );
    }
    assert!(matches!(
        plan("numbers").capture,
        ValueCapturePlan::InlineView { fields, .. } if fields.len() == 2
    ));
    for name in ["group", "choice"] {
        assert!(
            matches!(plan(name).nested,Some(ValueNestedPlan::Variant{fields}) if fields.len()==1 && fields[0].variant_index==1),
            "{name}"
        );
    }
    for name in ["list", "queue", "map", "hash"] {
        let plan = plan(name);
        let ValueCapturePlan::Traversal(layout) = plan.capture else {
            panic!("{name}")
        };
        match (name, layout.kind) {
            (
                "list",
                Traversal::Chain {
                    sentinel: Some(_), ..
                },
            )
            | ("hash", Traversal::Chain { sentinel: None, .. })
            | ("queue", Traversal::Blocks { .. }) => assert_eq!(layout.stride, 4),
            ("map", Traversal::Tree { .. }) => assert!(matches!(
                plan.nested,
                Some(ValueNestedPlan::Sequence { .. })
            )),
            _ => panic!("{name}"),
        }
    }
}

#[tokio::test]
async fn variant_uses_declared_alternatives_instead_of_internal_union_names() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("variant.cc");
    let binary = dir.path().join("variant");
    // Model the same physical storage with a different internal union name.
    // All instances have the same size, even those with incompatible packs.
    std::fs::write(
        &source,
        r#"
template<class T> struct Slot { T _M_storage; };
template<class...> union Chain {};
template<class T, class... Rest> union Chain<T, Rest...> {
  Slot<T> _M_first;
  Chain<Rest...> _M_rest;
};
namespace std {
template<class... Ts> struct variant {
  Chain<int, unsigned, int> _M_u;
  unsigned char _M_index;
};
}
namespace demo {
std::variant<int, unsigned, int> repeated{};
std::variant<unsigned, int, int> reordered{};
std::variant<int, unsigned, int, int> missing{};
std::variant<int, unsigned> extra{};
}
int main() { return demo::repeated._M_index + demo::reordered._M_index + demo::missing._M_index + demo::extra._M_index; }
"#,
    )
    .unwrap();
    compile(&source, &binary, "-std=c++17");
    let analyzer = DwarfAnalyzer::from_exec_path(&binary).await.unwrap();
    let pc = analyzer
        .resolve_pc(&analyzer.lookup_function_addresses("main")[0])
        .unwrap();
    let plan = |name: &str| {
        let root = analyzer
            .plan_cpp_qualified_access(&pc, name, &VariableAccessPath::default())
            .unwrap();
        let ty = analyzer.resolved_type_for_plan(&root).unwrap().unwrap();
        analyzer.value_read_plan(&ty, Some(&binary)).unwrap()
    };
    assert!(matches!(
        plan("demo::repeated").unwrap().capture,
        ValueCapturePlan::InlineView { fields, .. } if fields.len() == 3
    ));
    assert!(plan("demo::reordered").is_none());
    assert!(plan("demo::missing").is_none());
    assert!(plan("demo::extra").is_none());
}

#[tokio::test]
async fn anonymous_union_members_hide_bases_and_keep_nested_offsets() {
    use ghostscope_dwarf::{MemberBase, TypeProjectionLayout, VariableAccessSegment};

    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("anonymous.cc");
    let binary = dir.path().join("anonymous");
    // GCC omits DW_AT_data_member_location on the union's anonymous struct.
    std::fs::write(
        &source,
        r#"
namespace demo {
struct Base { int val; };
struct Derived : Base {
    union { struct { int pad, val; }; int other; };
};
Derived obj{};
}
int main() { return demo::obj.val + demo::obj.Base::val; }
"#,
    )
    .unwrap();
    compile(&source, &binary, "-std=c++20");
    let analyzer = DwarfAnalyzer::from_exec_path(&binary).await.unwrap();
    let pc = analyzer
        .resolve_pc(&analyzer.lookup_function_addresses("main")[0])
        .unwrap();
    let root = analyzer
        .plan_cpp_qualified_access(&pc, "demo::obj", &VariableAccessPath::default())
        .unwrap();
    let ty = analyzer.resolved_type_for_plan(&root).unwrap().unwrap();
    let offset = |segment| {
        let field = analyzer
            .project_resolved_type(&ty, &segment, Some(&binary))
            .unwrap();
        let TypeProjectionLayout::Member { offset } = field.layout else {
            panic!("expected member")
        };
        offset
    };
    assert_eq!(offset(VariableAccessSegment::Field("val".into())), 8);
    assert_eq!(offset(VariableAccessSegment::Field("other".into())), 4);
    assert_eq!(
        offset(VariableAccessSegment::ExplicitMember {
            base: MemberBase::Record,
            qualifier: vec!["Base".into()],
            field: "val".into(),
        }),
        0
    );
}

#[tokio::test]
async fn libcxx_requires_matching_storage_and_template_arguments() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("layout.cc");
    let binary = dir.path().join("layout");
    // A matching name and sizeof are insufficient. In particular, reversing
    // the tag and short length still gives a 24-byte string.
    std::fs::write(
        &source,
        r#"
namespace std { inline namespace __1 {
template<class T, bool Packed = false> struct basic_string {
    union {
        struct { unsigned char __size_:7, __is_long_:1; T __data_[23]; } __s;
        struct { unsigned long __is_long_:1, __cap_:63; unsigned long __size_; T *__data_; } __l;
    } __rep_;
};
template<class T> struct basic_string<T, true> {
    union {
        struct { unsigned char __is_long_:1, __size_:7; T __data_[23]; } __s;
        struct {
            unsigned long __is_long_:1, __cap_:63;
            unsigned long __size_:60, flags:4;
            T *__data_;
        } __l;
    } __rep_;
};
template<class T, bool Packed = false> struct basic_string_view { T *__data_; long __size_; };
template<class T> struct basic_string_view<T, true> {
    T *__data_;
    unsigned long __size_:60, flags:4;
};
template<class T> struct vector { T *__begin_, *__end_; long *__cap_; };
template<class T, unsigned long N> struct array { T __elems_[N+1]; };
template<class T, unsigned long N> struct span { T *__data_; unsigned long __size_; };
template<unsigned long N> struct span<long, N> {
    long *__data_;
    unsigned long __size_:60, flags:4;
};
} }
namespace demo {
std::basic_string<char> bad_tag{};
std::basic_string_view<char> signed_size{};
std::basic_string<char, true> packed_string{};
std::basic_string_view<char, true> packed_view{};
std::span<long, ~0UL> packed_span{};
std::vector<int> wrong_pointer{};
std::array<int, 3> wrong_extent{};
std::span<int, 3> conflicting_extent{};
std::span<int, ~0UL> dynamic{};
}
int main() { return 0; }
"#,
    )
    .unwrap();
    compile(&source, &binary, "-std=c++20");
    let analyzer = DwarfAnalyzer::from_exec_path(&binary).await.unwrap();
    let pc = analyzer
        .resolve_pc(&analyzer.lookup_function_addresses("main")[0])
        .unwrap();
    for name in [
        "bad_tag",
        "signed_size",
        "packed_string",
        "packed_view",
        "packed_span",
        "wrong_pointer",
        "wrong_extent",
        "conflicting_extent",
        "dynamic",
    ] {
        let root = analyzer
            .plan_cpp_qualified_access(
                &pc,
                &format!("demo::{name}"),
                &VariableAccessPath::default(),
            )
            .unwrap();
        let ty = analyzer.resolved_type_for_plan(&root).unwrap().unwrap();
        let expected = name == "dynamic";
        assert_eq!(
            analyzer
                .value_read_plan(&ty, Some(&binary))
                .unwrap()
                .is_some(),
            expected,
            "{name}"
        );
        assert_eq!(
            analyzer.cpp_object(&ty, Some(&binary)).unwrap().is_some(),
            expected,
            "{name}"
        );
    }
}
