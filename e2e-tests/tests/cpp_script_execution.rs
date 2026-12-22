//! C++ program script execution tests (end-to-end)

mod common;

use common::{init, FIXTURES};

const CPP_NESTED_MEMBER_TRACE_LINE: u32 = 44;
const CPP_SIBLING_BLOCK_MEMBER_TRACE_LINE: u32 = 72;
const CPP_INHERITED_MEMBER_TRACE_LINE: u32 = 81;
const CPP_AMBIGUOUS_INHERITED_MEMBER_TRACE_LINE: u32 = 90;

async fn compile_cpp_complex_script(
    script: &str,
) -> anyhow::Result<ghostscope_compiler::CompilationResult> {
    let binary_path = FIXTURES.get_test_binary("cpp_complex_program")?;
    let analyzer = ghostscope_dwarf::DwarfAnalyzer::from_exec_path(&binary_path)
        .await
        .map_err(|e| anyhow::anyhow!("failed to load DWARF for cpp_complex_program: {e}"))?;
    let compile_options = ghostscope_compiler::CompileOptions {
        binary_path_hint: Some(binary_path.to_string_lossy().into_owned()),
        ..Default::default()
    };

    ghostscope_compiler::compile_script(script, &analyzer, None, Some(1), &compile_options)
        .map_err(|e| anyhow::anyhow!("compile_script failed: {e}"))
}

async fn run_ghostscope_with_script_for_target(
    script_content: &str,
    timeout_secs: u64,
    target: &common::targets::TargetHandle,
) -> anyhow::Result<(i32, String, String)> {
    common::runner::GhostscopeRunner::new()
        .with_script(script_content)
        .attach_to(target)
        .timeout_secs(timeout_secs)
        .enable_sysmon_for_target(false)
        .run()
        .await
}

async fn spawn_cpp_complex_program() -> anyhow::Result<common::targets::TargetHandle> {
    let binary_path = FIXTURES.get_test_binary("cpp_complex_program")?;
    let bin_dir = binary_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("cpp_complex_program has no parent directory"))?;
    let target = common::targets::TargetLauncher::binary(&binary_path)
        .current_dir(bin_dir)
        .spawn()
        .await?;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    Ok(target)
}

#[tokio::test]
async fn test_cpp_nested_type_direct_child_member_access_is_not_recursive() -> anyhow::Result<()> {
    init();

    let binary_path = FIXTURES.get_test_binary("cpp_complex_program")?;
    let source_path = binary_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("cpp_complex_program has no parent directory"))?
        .join("main.cpp");

    let valid_script = format!(
        r#"
trace {}:{CPP_NESTED_MEMBER_TRACE_LINE} {{
    print o.nested.shadow;
}}
"#,
        source_path.display()
    );
    let valid = compile_cpp_complex_script(&valid_script).await?;
    assert!(
        !valid.uprobe_configs.is_empty(),
        "expected valid o.nested.shadow to compile; target_info={} failed_targets={:?}",
        valid.target_info,
        valid.failed_targets
    );

    let invalid_script = format!(
        r#"
trace {}:{CPP_NESTED_MEMBER_TRACE_LINE} {{
    print o.shadow;
}}
"#,
        source_path.display()
    );
    if let Ok(invalid) = compile_cpp_complex_script(&invalid_script).await {
        assert!(
            invalid.uprobe_configs.is_empty(),
            "expected o.shadow to be rejected because shadow is only a member of o.nested; target_info={} failed_targets={:?}",
            invalid.target_info,
            invalid.failed_targets
        );
        assert!(
            !invalid.failed_targets.is_empty(),
            "expected at least one failed target for invalid o.shadow access"
        );
    }

    Ok(())
}

#[tokio::test]
async fn test_cpp_member_access_after_many_sibling_blocks_compiles() -> anyhow::Result<()> {
    init();

    let binary_path = FIXTURES.get_test_binary("cpp_complex_program")?;
    let source_path = binary_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("cpp_complex_program has no parent directory"))?
        .join("main.cpp");
    let script = format!(
        r#"
trace {}:{CPP_SIBLING_BLOCK_MEMBER_TRACE_LINE} {{
    print "m={{}}", b.m;
}}
"#,
        source_path.display()
    );

    let result = compile_cpp_complex_script(&script).await?;
    assert!(
        !result.uprobe_configs.is_empty(),
        "expected b.m in the last sibling block to compile; target_info={} failed_targets={:?}",
        result.target_info,
        result.failed_targets
    );

    Ok(())
}

#[tokio::test]
async fn test_cpp_inherited_member_access() -> anyhow::Result<()> {
    init();

    let binary_path = FIXTURES.get_test_binary("cpp_complex_program")?;
    let source_path = binary_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("cpp_complex_program has no parent directory"))?
        .join("main.cpp");
    let script = format!(
        r#"
trace {}:{CPP_INHERITED_MEMBER_TRACE_LINE} {{
    print "INHERITED:{{}}", d.inherited;
}}
"#,
        source_path.display()
    );

    let compiled = compile_cpp_complex_script(&script).await?;
    assert!(
        !compiled.uprobe_configs.is_empty(),
        "expected inherited d.inherited access to compile; target_info={} failed_targets={:?}",
        compiled.target_info,
        compiled.failed_targets
    );

    let target = spawn_cpp_complex_program().await?;
    let (exit_code, stdout, stderr) =
        run_ghostscope_with_script_for_target(&script, 4, &target).await?;
    target.terminate().await?;
    assert_eq!(exit_code, 0, "stderr={stderr} stdout={stdout}");
    assert!(
        stdout.contains("INHERITED:222"),
        "Expected inherited base member value. STDOUT: {stdout}"
    );

    Ok(())
}

#[tokio::test]
async fn test_cpp_ambiguous_inherited_member_access_is_rejected() -> anyhow::Result<()> {
    init();

    let binary_path = FIXTURES.get_test_binary("cpp_complex_program")?;
    let source_path = binary_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("cpp_complex_program has no parent directory"))?
        .join("main.cpp");
    let script = format!(
        r#"
trace {}:{CPP_AMBIGUOUS_INHERITED_MEMBER_TRACE_LINE} {{
    print d.conflict;
}}
"#,
        source_path.display()
    );

    let message = match compile_cpp_complex_script(&script).await {
        Ok(compiled) => {
            assert!(
                compiled.uprobe_configs.is_empty(),
                "ambiguous inherited member access should not compile: {compiled:?}"
            );
            assert!(
                !compiled.failed_targets.is_empty(),
                "ambiguous inherited member access should report a failed target: {compiled:?}"
            );
            compiled
                .failed_targets
                .iter()
                .map(|target| target.error_message.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        }
        Err(error) => error.to_string(),
    };
    assert!(
        message.contains("Ambiguous member 'conflict'"),
        "unexpected compile error: {message}"
    );

    Ok(())
}

#[tokio::test]
async fn test_qualified_function_trace_cpp() -> anyhow::Result<()> {
    init();

    let target = spawn_cpp_complex_program().await?;
    let script = r#"
trace ns1::nested_member_probe {
    print "CPP_QUALIFIED";
}
trace "ns1::Foo::bar(int)" {
    print "CPP_SIGNATURE";
}
"#;

    let result = run_ghostscope_with_script_for_target(script, 4, &target).await;
    target.terminate().await?;
    let (exit_code, stdout, stderr) = result?;
    assert_eq!(exit_code, 0, "stderr={stderr} stdout={stdout}");
    for marker in ["CPP_QUALIFIED", "CPP_SIGNATURE"] {
        assert!(
            stdout.contains(marker),
            "Expected {marker} output. STDOUT: {stdout}\nSTDERR: {stderr}"
        );
    }

    Ok(())
}

#[tokio::test]
async fn test_cpp_script_print_globals() -> anyhow::Result<()> {
    init();

    let target = spawn_cpp_complex_program().await?;

    // Attach at a hot function using DW_AT_name (add), print several globals
    let script = r#"
trace add {
    print "GCNT:{}", g_counter;
    print "SINT:{}", s_internal;
    print "SVAL:{}", s_val;
}
"#;

    let (exit_code, stdout, stderr) =
        run_ghostscope_with_script_for_target(script, 4, &target).await?;
    target.terminate().await?;
    assert_eq!(exit_code, 0, "stderr={stderr} stdout={stdout}");

    assert!(
        stdout.contains("GCNT:"),
        "Expected GCNT output. STDOUT: {stdout}"
    );
    assert!(
        stdout.contains("SINT:"),
        "Expected SINT output. STDOUT: {stdout}"
    );
    assert!(
        stdout.contains("SVAL:"),
        "Expected SVAL output. STDOUT: {stdout}"
    );

    Ok(())
}

#[tokio::test]
async fn test_cpp_script_counter_increments() -> anyhow::Result<()> {
    init();

    let target = spawn_cpp_complex_program().await?;

    let script = r#"
trace add {
    print "CNT:{}", g_counter;
}
"#;

    let (exit_code, stdout, stderr) =
        run_ghostscope_with_script_for_target(script, 5, &target).await?;
    target.terminate().await?;
    assert_eq!(exit_code, 0, "stderr={stderr} stdout={stdout}");

    let mut vals: Vec<i64> = Vec::new();
    for line in stdout.lines() {
        if let Some(pos) = line.find("CNT:") {
            if let Some(num_str) = line[pos + 4..].split_whitespace().next() {
                if let Ok(v) = num_str.parse::<i64>() {
                    vals.push(v);
                }
            }
        }
    }
    assert!(vals.len() >= 2, "Insufficient CNT events. STDOUT: {stdout}");
    let mut non_decreasing = true;
    let mut has_increase = false;
    for w in vals.windows(2) {
        if w[1] < w[0] {
            non_decreasing = false;
            break;
        }
        if w[1] > w[0] {
            has_increase = true;
        }
    }
    assert!(
        non_decreasing,
        "Counter decreased unexpectedly. vals={vals:?}"
    );
    assert!(
        has_increase,
        "Counter did not increase across events. vals={vals:?}"
    );
    Ok(())
}

#[tokio::test]
async fn test_cpp_script_addresses_and_static_member() -> anyhow::Result<()> {
    init();

    let target = spawn_cpp_complex_program().await?;

    let script = r#"
trace add {
    print "&GC:{}", &g_counter;  // '{}' prints pointer as hex
    print "SV:{}", s_val;
}
"#;
    let (exit_code, stdout, stderr) =
        run_ghostscope_with_script_for_target(script, 4, &target).await?;
    target.terminate().await?;
    assert_eq!(exit_code, 0, "stderr={stderr} stdout={stdout}");

    let mut gc_addrs: Vec<String> = Vec::new();
    let mut sv_vals: Vec<i64> = Vec::new();
    for line in stdout.lines() {
        let t = line.trim();
        if let Some(pos) = t.find("&GC:") {
            if let Some(ptr) = t[pos + 4..].split_whitespace().next() {
                if ptr.starts_with("0x") {
                    gc_addrs.push(ptr.to_string());
                }
            }
        }
        if let Some(pos) = t.find("SV:") {
            if let Some(num_str) = t[pos + 3..].split_whitespace().next() {
                if let Ok(v) = num_str.parse::<i64>() {
                    sv_vals.push(v);
                }
            }
        }
    }
    assert!(
        gc_addrs.iter().any(|a| a.starts_with("0x")),
        "Expected GC address. STDOUT: {stdout}"
    );
    if gc_addrs.len() >= 2 {
        assert_eq!(gc_addrs[0], gc_addrs[1], "Address should be stable.");
    }
    assert!(!sv_vals.is_empty(), "Expected static member value.");
    Ok(())
}

#[tokio::test]
async fn test_cpp_qualified_base_members() -> anyhow::Result<()> {
    init();
    let binary = FIXTURES.get_test_binary("cpp_complex_program")?;
    let source = binary.with_file_name("main.cpp");
    let script = format!(
        r#"
trace {}:{CPP_AMBIGUOUS_INHERITED_MEMBER_TRACE_LINE} {{
    let i = 0;
    let p = &d[i];
    let right = &d->RightBase::conflict;
    print "ALIASES:{{}}:{{}}:{{}}", p->LeftBase::conflict, *right, (d + 0)->RightBase::conflict;
    print "BASE:{{}}:{{}}", d->LeftBase::conflict, d->ns1::RightBase::conflict;
    if d->RightBase::code == 23 && d[i].RightBase::code == 23 {{
        print "BITFIELDS_OK";
    }}
    if d->RightBase::conflict == 555 {{
        print "DYNAMIC:{{}}", d[i].RightBase::conflict;
        if &d->LeftBase::conflict == &(*d).LeftBase::conflict &&
           &d->LeftBase::conflict != &d->RightBase::conflict {{
            print "ADDRESSES_OK";
        }}
    }}
}}
"#,
        source.display()
    );
    let compiled = compile_cpp_complex_script(&script).await?;
    assert!(
        !compiled.uprobe_configs.is_empty(),
        "{:?}",
        compiled.failed_targets
    );
    let target = spawn_cpp_complex_program().await?;
    let (code, stdout, stderr) = run_ghostscope_with_script_for_target(&script, 4, &target).await?;
    target.terminate().await?;
    assert_eq!(code, 0, "{stderr} {stdout}");
    for expected in [
        "BASE:444:555",
        "DYNAMIC:555",
        "ADDRESSES_OK",
        "ALIASES:444:555:555",
        "BITFIELDS_OK",
    ] {
        assert!(
            stdout.contains(expected),
            "missing {expected}: {stdout} {stderr}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn test_cpp_invalid_member_selectors() -> anyhow::Result<()> {
    init();
    let binary = FIXTURES.get_test_binary("cpp_complex_program")?;
    let source = binary.with_file_name("main.cpp");
    for (expr, expected) in [
        ("d->conflict", "Ambiguous member 'conflict'"),
        ("d->Missing::conflict", "is not a base"),
        ("d->other::LeftBase::conflict", "is not a base"),
        ("(*d)->LeftBase::conflict", "requires a pointer"),
        ("d->LeftBase::missing", "Unknown member"),
        ("&d->RightBase::code", "address of a bitfield"),
        (
            "(&d)->LeftBase::conflict",
            "cannot dereference a pointer twice",
        ),
    ] {
        let script = format!(
            "trace {}:{CPP_AMBIGUOUS_INHERITED_MEMBER_TRACE_LINE} {{ print {expr}; }}",
            source.display()
        );
        let error = match compile_cpp_complex_script(&script).await {
            Ok(compiled) => {
                assert!(
                    compiled.uprobe_configs.is_empty(),
                    "unexpected success for {expr}"
                );
                format!("{:?}", compiled.failed_targets)
            }
            Err(e) => e.to_string(),
        };
        assert!(error.contains(expected), "{expr}: {error}");
        if expr == "d->conflict" {
            assert!(
                error.contains("LeftBase::conflict") && error.contains("RightBase::conflict"),
                "{error}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn test_cpp_names_and_references() -> anyhow::Result<()> {
    init();
    let binary = FIXTURES.get_test_binary("cpp_complex_program")?;
    let source = binary.with_file_name("main.cpp");
    let script = format!(
        r#"trace {}:112 {{
    print "SCOPE:{{}}:{{}}:{{}}:{{}}", shared_value, ::shared_value, ns1::shared_value, ::ns1::Foo::s_val;
    print "OBJECT:{{}}:{{}}:{{}}:{{}}", this->value, ref.x, number, ptr->y;
    if &ref == original && ptr == &ref {{ print "REF_OK"; }}
    if this.state == ns1::State::Ready && ns1::Worker::limit == 19 {{ print "ENUM_OK"; }}
    if nullptr != this && original != nullptr {{ print "PTR_OK"; }}
    let nullptr = 61;
    if nullptr == 61 {{ print "SHADOW_OK"; }}
}}"#,
        source.display()
    );
    let target = spawn_cpp_complex_program().await?;
    let result = run_ghostscope_with_script_for_target(&script, 4, &target).await;
    target.terminate().await?;
    let (code, stdout, stderr) = result?;
    assert_eq!(code, 0, "{stderr} {stdout}");
    for marker in [
        "SCOPE:99:42:64:7",
        "OBJECT:123:37:17:41",
        "REF_OK",
        "ENUM_OK",
        "PTR_OK",
        "SHADOW_OK",
    ] {
        assert!(
            stdout.contains(marker),
            "missing {marker}: {stdout} {stderr}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn test_cpp_names_reject_invalid_bindings() -> anyhow::Result<()> {
    init();
    let binary = FIXTURES.get_test_binary("cpp_complex_program")?;
    let source = binary.with_file_name("main.cpp");
    for (line, expr, expected) in [
        (112, "bad::Foo::s_val", "Unknown qualified C++ name"),
        (112, "::s_val", "Unknown qualified C++ name"),
        (112, "::ref", "Unknown qualified C++ name"),
        (112, "ns1::State::Missing", "Unknown qualified C++ name"),
        (112, "this->state == ns1::Other::Ready", "same enum type"),
        (112, "this->state == 12", "same enum type"),
        (112, "number == nullptr", "with a pointer"),
        (112, "original < nullptr", "with a pointer"),
        (115, "this->value", "no C++ object parameter"),
    ] {
        let script = format!("trace {}:{line} {{ print {expr}; }}", source.display());
        let error = match compile_cpp_complex_script(&script).await {
            Ok(result) => {
                assert!(
                    result.uprobe_configs.is_empty(),
                    "unexpected success: {expr}"
                );
                format!("{:?}", result.failed_targets)
            }
            Err(e) => e.to_string(),
        };
        assert!(error.contains(expected), "{expr}: {error}");
    }
    Ok(())
}

#[tokio::test]
async fn test_cpp_standard_library() -> anyhow::Result<()> {
    init();
    let target = spawn_cpp_complex_program().await?;
    let result = run_ghostscope_with_script_for_target(
        r#"
trace ns1::Foo::bar(int) {
    print "TXT:{}:{}:{}", ns1::short_text,ns1::heap_text,ns1::bytes;
    print "EMPTY:{}:{}", ns1::empty_text,ns1::empty_ids;
    print "IDS:{}:{}", ns1::ids, ns1::Box<ns1::Box<int>>::count;
    let i=1;
    print "SELECT:{}:{}:{}",ns1::ids[0],ns1::ids[i],ns1::rows[i].y;
    if &ns1::ids[i] == ns1::second_id && ns1::rows[0].x == 12 { print "ELEMENT_OK"; }
    print "OOB:{}:{}",ns1::ids[3],ns1::empty_ids[0];
}
"#,
        5,
        &target,
    )
    .await;
    target.terminate().await?;
    let (code, stdout, stderr) = result?;
    assert_eq!(code, 0, "{stderr} {stdout}");
    for expected in [
        r#"TXT:"tiny":"a string that uses heap storage":"a\0\xff""#,
        r#"EMPTY:"":[]"#,
        "IDS:[10, -20, 30]:37",
        "SELECT:10:-20:42",
        "ELEMENT_OK",
    ] {
        assert!(
            stdout.contains(expected),
            "missing {expected}: {stdout} {stderr}"
        );
    }
    let mut errors = stdout
        .lines()
        .filter(|line| line.trim_start().starts_with("OOB:"))
        .peekable();
    assert!(errors.peek().is_some(), "missing OOB output: {stdout}");
    for line in errors {
        assert_eq!(
            line.matches("<address compute failed>").count(),
            2,
            "{line}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn test_cpp_standard_library_capture_limit_does_not_limit_indexing() -> anyhow::Result<()> {
    init();
    let target = spawn_cpp_complex_program().await?;
    let result = common::runner::GhostscopeRunner::new()
        .with_script(
            r#"trace ns1::Foo::bar(int) {
            print "CAP:{}", ns1::ids;
            print "LAST:{}", ns1::ids[2];
        }"#,
        )
        .with_config_content("[ebpf]\nmem_dump_cap = 9\n")
        .attach_to(&target)
        .timeout_secs(5)
        .enable_sysmon_for_target(false)
        .run()
        .await;
    target.terminate().await?;
    let (code, stdout, stderr) = result?;
    assert_eq!(code, 0, "{stderr} {stdout}");
    assert!(
        stdout.contains("CAP:[10, -20] <truncated: capture limit>") && stdout.contains("LAST:30"),
        "{stdout} {stderr}"
    );
    Ok(())
}

async fn check_cpp_objects(script: &str, expected: &[&str]) -> anyhow::Result<()> {
    init();
    let target = spawn_cpp_complex_program().await?;
    let result = run_ghostscope_with_script_for_target(script, 6, &target).await;
    target.terminate().await?;
    let (code, stdout, stderr) = result?;
    assert_eq!(code, 0, "{stderr} {stdout}");
    assert!(!stdout.contains("UNEXPECTED"), "{stdout}");
    for item in expected {
        assert!(stdout.contains(item), "missing {item}: {stdout} {stderr}");
    }
    Ok(())
}

#[tokio::test]
async fn test_cpp_objects_request() -> anyhow::Result<()> {
    check_cpp_objects(
        r#"
trace api::Server::handle(const std::shared_ptr<api::Request>&) {
    if request != nullptr && request->method == "POST" {
        print "REQ:{}:{}:{}", request->url,request->headers.size(),request->headers.back();
        if request->user.has_value() { print "USER:{}",request->user->id; }
    }
    if api::none != nullptr && api::none->user.has_value(){print "UNEXPECTED";}
    if api::zeros == "a" {print "UNEXPECTED";}
    if api::zeros != "a" {print "BYTES_OK";}
}
"#,
        &[r#"REQ:"/find":3:30"#, "USER:42", "BYTES_OK"],
    )
    .await
}

#[tokio::test]
async fn test_cpp_objects_handles() -> anyhow::Result<()> {
    check_cpp_objects(r#"
trace ns1::Foo::bar(int) {
    print "COUNT:{}:{}:{}:{}",api::request.use_count(),api::none.use_count(),api::expired.expired(),api::weak.use_count();
    print "ID:{}:{}:{}",api::ptr.get()->id,(*api::ptr).id,api::ref.get().id;
    print "PAIR:{}:{}:{}",api::pair.first,api::triple.2,api::choice.index();
    print "MISSING:{}",api::missing.value();
    print "NULL:{}",api::none->user->id;
    print "INDEX:{}",api::group.value()[1].id;
}
"#,&["COUNT:2:0:1:2","ID:51:51:51","PAIR:7:10:1","MISSING:<address compute failed>","NULL:<address compute failed>","INDEX:102"]).await
}

#[tokio::test]
async fn test_cpp_objects_arrow_observers() -> anyhow::Result<()> {
    check_cpp_objects(
        r#"
trace ns1::Foo::bar(int) {
    print "ARROW:{}:{}:{}",api::group->size(),api::group->back().id,api::label->length();
    print "RAW:{}",api::label.get()->size();
    print "DISENGAGED:{}",api::no_group->size();
    print "NO_LABEL:{}",api::no_label->empty();
}
"#,
        &[
            "ARROW:2:102:5",
            "RAW:5",
            "DISENGAGED:<address compute failed>",
            "NO_LABEL:<address compute failed>",
        ],
    )
    .await
}

#[tokio::test]
async fn test_cpp_objects_arrow_reference_members() -> anyhow::Result<()> {
    check_cpp_objects(
        r#"
trace ns1::Foo::bar(int) {
    print "SHARED:{}:{}", api::shared_holder->number, (*api::shared_holder).number;
    print "OPTIONAL:{}:{}", api::optional_holder->number, api::optional_holder.value().number;
    if &api::shared_holder->number == &api::number && &api::optional_holder->number == &api::number {
        print "SAME_ADDRESS";
    }
}
"#,
        &["SHARED:73:73", "OPTIONAL:73:73", "SAME_ADDRESS"],
    )
    .await
}

#[tokio::test]
async fn test_cpp_objects_empty_storage_observers() -> anyhow::Result<()> {
    check_cpp_objects(
        r#"
trace ns1::Foo::bar(int) {
    if api::zero_array.data() == nullptr { print "NULL_ARRAY"; }
    if api::zero_span.data() == api::a.data() && api::zero_span.data() != nullptr { print "SPAN_POINTER"; }
    print "INDEX:{}:{}",api::choice.index(),api::no_value.index();
    print "STATE:{}",api::no_value;
}
"#,
        &["NULL_ARRAY","SPAN_POINTER","INDEX:1:18446744073709551615","STATE:variant::valueless"],
    ).await
}

#[tokio::test]
async fn test_cpp_split_string_views() -> anyhow::Result<()> {
    init();
    let binary = FIXTURES.get_test_binary("cpp_complex_program")?;
    let analyzer = ghostscope_dwarf::DwarfAnalyzer::from_exec_path(&binary).await?;
    let addresses = analyzer.lookup_function_addresses("split_views");
    let pc = analyzer.resolve_pc(addresses.first().expect("missing split_views"))?;
    for name in ["text", "empty", "longer"] {
        let plan = analyzer
            .plan_variable_by_name(&pc, name)?
            .expect("missing argument");
        assert!(
            matches!(plan.location, ghostscope_dwarf::VariableLocation::Pieces(_)),
            "{name} must exercise DW_OP_piece: {plan:?}"
        );
    }

    let target = spawn_cpp_complex_program().await?;
    let result = common::runner::GhostscopeRunner::new()
        .with_script(r#"trace split_views {
    let prefix = "a s";
    let short_text = "abc";
    if text.size() == 3 && empty.empty() && text[0] == 97 && longer != short_text && longer.starts_with(prefix) && longer.starts_with("a s") {
        print "VIEWS:{}:{}:{}", text, empty, longer;
    }
}"#)
        .with_config_content("[ebpf]\nmem_dump_cap = 3\n")
        .attach_to(&target)
        .timeout_secs(5)
        .enable_sysmon_for_target(false)
        .run()
        .await;
    target.terminate().await?;
    let (code, stdout, stderr) = result?;
    assert_eq!(code, 0, "{stderr} {stdout}");
    let mut views = stdout
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("VIEWS:"))
        .peekable();
    assert!(views.peek().is_some(), "{stdout} {stderr}");
    for line in views {
        assert_eq!(line, r#"VIEWS:"a\0\xff":"":"a s" <truncated: byte limit>"#);
    }
    Ok(())
}

#[tokio::test]
async fn test_cpp_integer_expressions_mixed_equality_and_shifts() -> anyhow::Result<()> {
    check_cpp_objects(
        r#"
trace ns1::Foo::bar(int) {
    print "EQ:{}:{}:{}:{}", (cast(0,"unsigned int") + cast(-1,"int")) == cast(-1,"int"),
        cast(-1,"int") != (cast(0,"unsigned int") + cast(-1,"int")),
        cast(-1,"unsigned int") == -1, cast(-1,"int") == cast(-1,"unsigned int");
    print "SHIFT:{}:{}:{}:{}:{}", api::bits.u33 << api::shift, api::shifted,
        api::bits.u40 << 9, api::bits.u48 << 17, api::bits.u56 << 9;
}
"#,
        &[
            "EQ:true:false:false:true",
            "SHIFT:4398046510592:4398046510592:1024:393216:2048",
        ],
    )
    .await
}

#[tokio::test]
async fn test_cpp_integer_expressions_cast_access() -> anyhow::Result<()> {
    check_cpp_objects(
        r#"
trace ns1::Foo::bar(int) {
    let p = cast(api::wide.data(), "unsigned long long *");
    let i = 0;
    print "CAST:{}:{}:{}:{}", cast(api::wide.data(), "unsigned long long *")[0] >> 63,
        (*p) > 99, p[i] / 3, cast(api::wide.data(), "long long *")[0] < 0;
}
trace ns1::nested_member_probe {
    let i = 0;
    print "OFFSET:{}", (*(cast(api::wide.data(), "unsigned long long *") + i)) >> 63;
}
"#,
        &["CAST:1:true:6148914691236517204:true", "OFFSET:1"],
    )
    .await
}

#[tokio::test]
async fn test_cpp_integer_expressions_checked_access() -> anyhow::Result<()> {
    check_cpp_objects(
        r#"
trace ns1::Foo::bar(int) {
    let i = 2;
    print "ACCESS:{}:{}:{}", api::wide[i] + 1, ns1::ids[0] + 1, api::wide[i] == 0;
    print "GUARD:{}:{}", false && api::wide[i] == 0, true || api::wide[i] == 0;
}
trace ns1::nested_member_probe {
    print "EMPTY:{}:{}:{}", ns1::empty_ids.front() + 1, ns1::empty_ids.back() == 0,
        api::missing.value() + ns1::ids[0];
    print api::missing.value() + 1;
}
"#,
        &["ACCESS:<address compute failed> (u64*):11:<address compute failed> (bool*)",
          "GUARD:false:true",
          "EMPTY:<address compute failed> (i64*):<address compute failed> (bool*):<address compute failed> (i64*)",
          "(api::missing.value()+1) = <address compute failed>"],
    ).await
}

#[tokio::test]
async fn test_cpp_integer_expressions_nested_access_status() -> anyhow::Result<()> {
    init();
    let target = spawn_cpp_complex_program().await?;
    let script = r#"
trace ns1::Foo::bar(int) {
    print "INDEX:{}:{}:{}", ns1::ids[api::missing.value()], ns1::ids[0],
        ns1::ids[api::missing.value()] + 1;
}
trace ns1::nested_member_probe {
    print "CAST:{}:{}:{:p}", cast(api::wide[2] + 1, "unsigned long long"),
        cast(api::wide[2] + 1, "unsigned long long *"),
        cast(api::wide[2] + 1, "unsigned long long *");
}
"#;
    let result = run_ghostscope_with_script_for_target(script, 6, &target).await;
    target.terminate().await?;
    let (code, stdout, stderr) = result?;
    assert_eq!(code, 0, "{stderr} {stdout}");
    for (prefix, count) in [("INDEX:", 2), ("CAST:", 3)] {
        let mut lines = stdout
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with(prefix))
            .peekable();
        assert!(lines.peek().is_some(), "missing {prefix} in {stdout}");
        for line in lines {
            assert_eq!(
                line.matches("<address compute failed>").count(),
                count,
                "{line}"
            );
            if prefix == "INDEX:" {
                assert!(line.contains(":10:"), "{line}");
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn test_cpp_integer_expressions_access_with_diagnostic() -> anyhow::Result<()> {
    check_cpp_objects(
        r#"
trace ns1::Foo::bar(int) {
    print "LOGIC:{}:{}", (api::wide[2] == 0) || api::zeros == "z",
        (api::wide[2] == 0) || false;
    print "AFTER:{}", ns1::ids[0];
}
trace ns1::nested_member_probe {
    print "BYTES:{:x.4}", &ns1::ids[api::missing.value()];
    print "LENGTH:{:x.*}", api::missing.value() + 1, &ns1::ids[0];
}
"#,
        &[
            "BYTES:<address compute failed>",
            "LENGTH:<address compute failed>",
            "ExprError:",
            "LOGIC:<address compute failed> (bool*):<address compute failed> (bool*)",
            "AFTER:10",
        ],
    )
    .await
}

#[tokio::test]
async fn test_cpp_unsigned_container_expressions() -> anyhow::Result<()> {
    init();
    let target = spawn_cpp_complex_program().await?;
    // Keep the two groups in separate BPF programs. Verifying all eleven
    // checked accesses together exceeded the kernel's million-instruction limit in CI.
    let script = r#"
trace ns1::Foo::bar(int) {
    let i = 0;
    print "WIDE:{}:{}:{}:{}:{}:{}", api::wide[0], api::wide[0] > 99, 99 < api::wide.back(),
        api::wide[i] >> 63, api::wide.front() / 3, ns1::ids[1] < 0;
}
trace ns1::nested_member_probe {
    let i = 0;
    print "COMPOUND:{}:{}:{}:{}:{}", (api::wide[i] + 0) > 99, (api::wide[0] / 1) > 99,
        (api::wide[0] + 0) >> 63, api::wide.back() / 1, (ns1::ids[1] + 0) < 0;
}
"#;
    let result = run_ghostscope_with_script_for_target(script, 5, &target).await;
    target.terminate().await?;
    let (code, stdout, stderr) = result?;
    assert_eq!(code, 0, "{stderr} {stdout}");
    for (prefix, expected) in [
        (
            "WIDE:",
            "18446744073709551613:true:true:1:6148914691236517204:true",
        ),
        ("COMPOUND:", "true:true:1:18446744073709551613:true"),
    ] {
        let mut values = stdout
            .lines()
            .filter_map(|line| line.trim().strip_prefix(prefix))
            .peekable();
        assert!(
            values.peek().is_some(),
            "missing {prefix} in {stdout} {stderr}"
        );
        for value in values {
            assert_eq!(value, expected, "{prefix}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn test_cpp_objects_sequence() -> anyhow::Result<()> {
    check_cpp_objects(
        r#"
trace ns1::Foo::bar(int) {
    print "SEQ:{}:{}:{}:{}",api::a[2],api::s.size(),api::ss.back(),api::s.front();
    print "META:{}:{}:{}",ns1::ids.capacity(),ns1::empty_ids.empty(),ns1::bytes.length();
    print "EMPTY:{}",ns1::empty_ids.back();
    print "NAMES:{}",api::names;
    print "OPT:{}",api::group;
    print "VAR:{}",api::choice;
    print "PAIR:{}",api::pair;
    print "ITEMS:{}",api::items;
}
"#,
        &[
            "SEQ:23:3:23:21",
            "META:3:1:3",
            "EMPTY:<address compute failed>",
            r#"NAMES:["alpha", "omega"]"#,
            "101",
            "102",
            r#""chosen""#,
            r#""hello""#,
            "shared_ptr",
        ],
    )
    .await
}

#[tokio::test]
async fn test_cpp_objects_nodes() -> anyhow::Result<()> {
    check_cpp_objects(
        r#"
trace ns1::Foo::bar(int) {
    print "BLOCKS:{}",api::queue;
}
"#,
        &["BLOCKS:[126, 127, 128, 129, 130, 131]"],
    )
    .await
}

#[tokio::test]
async fn test_cpp_objects_access() -> anyhow::Result<()> {
    check_cpp_objects(
        r#"
trace ns1::Foo::bar(int) {
    print "AT:{}:{}:{}",api::queue.size(),api::queue[2],api::queue.back();
    print "SPAN:{}:{}",api::ss,api::a;
    print "ZERO:{}:{}",api::zero_array,api::zero_array.empty();
    print "DATA:{}:{}",api::a.data()[1],*api::s.data();
    print "OOB:{}",api::queue[6];
}
"#,
        &[
            "AT:6:128:131",
            "SPAN:[21, 22, 23]:[21, 22, 23]",
            "ZERO:[]:1",
            "DATA:22:21",
            "OOB:<address compute failed>",
        ],
    )
    .await
}

#[tokio::test]
async fn test_cpp_objects_chain() -> anyhow::Result<()> {
    check_cpp_objects(
        r#"
trace ns1::Foo::bar(int) {
    print "LIST:{}:{}",api::chain,api::empty_list;
    print "LIMIT:{}",api::long_list;
    print "HASH:{}:{}",api::hash,api::index;
}
"#,
        &[
            "LIST:[41, 42, 43]:[]",
            "LIMIT:[1, 2, 3, 4, 5, 6, 7, 8] <truncated: capture limit>",
            "HASH:[",
            "12",
            "13",
            "second: 11",
            "second: 22",
        ],
    )
    .await
}

#[tokio::test]
async fn test_cpp_objects_trees() -> anyhow::Result<()> {
    check_cpp_objects(
        r#"
trace ns1::Foo::bar(int) {
    print "ORDERED:{}",api::ordered;
    print "COUNTS:{}",api::counts;
}
"#,
        &[
            "ORDERED:[5, 6, 7]",
            r#"COUNTS:[pair { first: "a", second: 1 }, pair { first: "b", second: 2 }] <truncated: capture limit>"#,
        ],
    )
    .await
}

#[tokio::test]
async fn test_cpp_objects_compare() -> anyhow::Result<()> {
    check_cpp_objects(
        r#"
trace ns1::Foo::bar(int) {
    if api::zeros == api::same { print "SAME"; }
    if api::different != api::zeros { print "DIFFERENT"; }
    if api::zeros == api::different { print "UNEXPECTED"; }
    if "" == ns1::empty_text { print "EMPTY"; }
    if api::oversized == api::oversized { print "UNEXPECTED"; }
}
"#,
        &["SAME", "DIFFERENT", "EMPTY"],
    )
    .await
}

#[tokio::test]
async fn test_cpp_objects_print_literal_first_comparison() -> anyhow::Result<()> {
    check_cpp_objects(
        r#"
trace ns1::Foo::bar(int) {
    print "tiny" == ns1::short_text;
    print "tiny" != ns1::short_text;
}
"#,
        &[
            r#"("tiny"==ns1::short_text) = true"#,
            r#"("tiny"!=ns1::short_text) = false"#,
        ],
    )
    .await
}

#[tokio::test]
async fn test_cpp_objects_print_comparison_reports_capture_limit() -> anyhow::Result<()> {
    check_cpp_objects(
        r#"
trace ns1::Foo::bar(int) {
    print "OVER:{}",api::oversized != api::oversized;
    print "AFTER:{}",api::zeros.size();
}
"#,
        &["ExprError", "OVER:<address compute failed>", "AFTER:3"],
    )
    .await
}

#[tokio::test]
async fn test_cpp_objects_reject_unsafe_operations() -> anyhow::Result<()> {
    init();
    for (expr, diagnostic) in [
        ("api::ptr.reset()", "unsupported read-only operation"),
        ("api::shared_holder->number == nullptr", "with a pointer"),
        ("api::optional_holder->number == nullptr", "with a pointer"),
        ("api::weak->method", "weak_ptr"),
        ("api::weak->size()", "weak_ptr"),
        ("api::label.get().size()", "method receiver"),
        ("api::group->clear()", "unsupported read-only operation"),
        ("api::triple.3", "tuple index out of range"),
        ("&api::ptr.get()", "computed value"),
        ("&api::names.size()", "computed value"),
        ("&api::names.data()", "computed value"),
        ("api::ordered[0]", "unsupported read-only operation"),
    ] {
        let script = format!("trace ns1::Foo::bar(int) {{ print {expr}; }}");
        let error = match compile_cpp_complex_script(&script).await {
            Ok(result) => {
                assert!(
                    result.uprobe_configs.is_empty(),
                    "unexpected success for {expr}"
                );
                format!("{:?}", result.failed_targets)
            }
            Err(e) => e.to_string(),
        };
        assert!(error.contains(diagnostic), "{expr}: {error}");
    }
    Ok(())
}
