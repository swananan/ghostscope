use anyhow::{ensure, Result};
use ghostscope_dwarf::{DwarfAnalyzer, DwarfIndexStatus};
use std::{fs, process::Command};

fn run(command: &mut Command) -> Result<()> {
    let output = command.output()?;
    ensure!(output.status.success(), "{command:?}: {output:?}");
    Ok(())
}

#[tokio::test]
async fn wildcard_alias_uses_the_same_probe_as_its_parameterized_function() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("alias.c");
    let binary = dir.path().join("alias");
    fs::write(
        &source,
        r#"
#include <stdio.h>
void hit_target(int x) {
    printf("%d", x);
}
void hit_alias(int x) __attribute__((alias("hit_target")));
int main(void) { hit_target(1); }
"#,
    )?;
    run(Command::new("cc")
        .args(["-g", "-O0"])
        .arg(source)
        .arg("-o")
        .arg(&binary))?;
    let analyzer = DwarfAnalyzer::from_exec_path(&binary).await?;
    let hits = analyzer.lookup_function_addresses_by_prefix("hit_", None, 65)?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].function_name, "hit_alias");
    for name in ["hit_alias", "hit_target"] {
        assert_eq!(
            analyzer.lookup_function_addresses(name),
            [hits[0].module_address.clone()]
        );
    }
    Ok(())
}

#[tokio::test]
async fn wildcard_gdb_index_preserves_cold_replay_and_linkage_prefixes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let binary = dir.path().join("app");
    let cpp = dir.path().join("cpp.cc");
    let plain = dir.path().join("plain.cc");
    fs::write(
        &cpp,
        r#"
#include <cstdio>
namespace wanted {
void ping(int x) {
    printf("%d", x);
}
}
int main() { wanted::ping(11); }
"#,
    )?;
    fs::write(&plain, r#"extern "C" void ping() {}"#)?;
    run(Command::new("c++")
        .args(["-g", "-O0"])
        .arg(cpp)
        .arg(plain)
        .arg("-o")
        .arg(&binary))?;
    let raw = "_ZN6wanted4pingEi";
    let (leaf, linkage) = {
        let analyzer = DwarfAnalyzer::from_exec_path(&binary).await?;
        let leaf = analyzer.lookup_function_addresses_by_prefix("ping", None, 65)?;
        let linkage = analyzer.lookup_function_addresses_by_prefix("_Z", None, 65)?;
        assert_eq!(leaf.len(), 2);
        assert_eq!(linkage.len(), 1);
        assert_eq!(linkage[0].function_name, raw);
        (leaf, linkage)
    };
    match Command::new("gdb-add-index").arg(&binary).output() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("Skipping indexed comparison because gdb-add-index is unavailable");
            return Ok(());
        }
        output => {
            let output = output?;
            ensure!(output.status.success(), "gdb-add-index: {output:?}");
        }
    }
    for stripped in [false, true] {
        if stripped {
            run(Command::new("objcopy")
                .arg(format!("--strip-symbol={raw}"))
                .arg(&binary))?;
        }
        let analyzer = DwarfAnalyzer::from_exec_path(&binary).await?;
        assert!(matches!(
            analyzer.dwarf_index_status_for_module(&binary),
            Some(DwarfIndexStatus::GdbIndex { .. })
        ));
        assert_eq!(
            analyzer.lookup_function_addresses_by_prefix("_Z", None, 65)?,
            linkage
        );
        let warm = DwarfAnalyzer::from_exec_path(&binary).await?;
        assert_eq!(warm.lookup_function_addresses("main").len(), 1);
        assert_eq!(
            warm.lookup_function_addresses_by_prefix("_Z", None, 65)?,
            linkage
        );
        let prefix = DwarfAnalyzer::from_exec_path(&binary).await?;
        assert_eq!(
            prefix.lookup_function_addresses_by_prefix("ping", None, 65)?,
            leaf
        );
        // TUI saves the concrete spelling and its 1-based index. Recreate
        // the analyzer so a previous wildcard cannot supply missing units.
        for hit in leaf.iter().chain(&linkage) {
            let cold = DwarfAnalyzer::from_exec_path(&binary).await?;
            let addresses = cold.lookup_function_addresses(&hit.function_name);
            assert_eq!(
                addresses.get(hit.function_address_index.get() - 1),
                Some(&hit.module_address)
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn mixed_debug_info_preserves_same_named_local_functions() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let binary = dir.path().join("app");
    for (name, debug, caller) in [("a", "-g", "first"), ("b", "-g0", "main")] {
        let source = dir.path().join(format!("{name}.c"));
        fs::write(
            &source,
            format!(
                r#"
static int hit_local(int x) {{
    return x + 1;
}}
int {caller}(void) {{ return hit_local(1); }}
"#
            ),
        )?;
        run(Command::new("cc")
            .args([debug, "-O0", "-c"])
            .arg(source)
            .arg("-o")
            .arg(dir.path().join(format!("{name}.o"))))?;
    }
    run(Command::new("cc")
        .current_dir(dir.path())
        .args(["a.o", "b.o", "-o", "app"]))?;

    let analyzer = DwarfAnalyzer::from_exec_path(&binary).await?;
    let hits = analyzer.lookup_function_addresses_by_prefix("hit_", None, 65)?;
    let cold = DwarfAnalyzer::from_exec_path(&binary).await?;
    let exact = cold.lookup_function_addresses("hit_local");
    assert_eq!((hits.len(), exact.len()), (2, 2));
    assert_ne!(exact[0], exact[1]);
    for (i, hit) in hits.iter().enumerate() {
        assert_eq!(hit.function_name, "hit_local");
        assert_eq!(hit.function_address_index.get(), i + 1);
        assert_eq!(hit.module_address, exact[i]);
    }
    Ok(())
}

#[tokio::test]
async fn elf_cpp_prefix_replays_at_the_exact_signature_index() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let binary = dir.path().join("app");
    let source = dir.path().join("functions.cc");
    fs::write(
        &source,
        r#"
namespace ns { int ping(int x) { return x + 1; } }
int ping(int x) { return x + 2; }
int main() { return ping(1); }
"#,
    )?;
    run(Command::new("c++")
        .args(["-g0", "-O0"])
        .arg(&source)
        .arg("-o")
        .arg(&binary))?;

    let mut analyzer = DwarfAnalyzer::from_exec_path(&binary).await?;
    let hits = analyzer.lookup_function_addresses_by_prefix("ping", None, 65)?;
    // Only the global spelling starts with "ping", but replaying "ping(int)"
    // by signature also finds ns::ping(int).
    assert_eq!(hits.len(), 1);
    let hit = &hits[0];
    assert_eq!(hit.function_name, "ping(int)");
    let cold = DwarfAnalyzer::from_exec_path(&binary).await?;
    let exact = cold.lookup_function_addresses(&hit.function_name);
    assert_eq!(exact.len(), 2);
    assert_eq!(
        exact[hit.function_address_index.get() - 1],
        hit.module_address
    );

    // An earlier module contributes to the unscoped signature index only.
    let library = dir.path().join("a.so");
    fs::write(&source, "namespace other { int ping(int x) { return x; } }")?;
    run(Command::new("c++")
        .args(["-g0", "-shared", "-fPIC"])
        .arg(source)
        .arg("-o")
        .arg(&library))?;
    analyzer
        .add_exec_module_with_config(library, &[], false, None)
        .await?;
    assert_eq!(
        analyzer.lookup_function_addresses_by_prefix("ping", Some(&binary), 65)?,
        hits
    );
    let all = analyzer.lookup_function_addresses_by_prefix("ping", None, 65)?;
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].module_address, hit.module_address);
    assert_eq!(
        all[0].function_address_index.get(),
        hit.function_address_index.get() + 1
    );
    Ok(())
}

#[tokio::test]
async fn parentheses_in_dwarf_names_survive_prefix_expansion_and_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let binary = dir.path().join("app");
    let source = dir.path().join("names.cc");
    fs::write(
        &source,
        r#"
struct Fun { int operator()(int x) const { return x + 5; } };
int operator+(Fun, int x) { return x + 4; }
template<class T> int get_item(T f) { return f(1); }
int caller(int x) { return x + 3; }
int main() { Fun f; return f(2) + (f + 3) + get_item(&caller); }
"#,
    )?;
    run(Command::new("c++")
        .args(["-g", "-O0"])
        .arg(source)
        .arg("-o")
        .arg(&binary))?;

    for (prefix, expected) in [("operator", 2), ("get_item", 1)] {
        let analyzer = DwarfAnalyzer::from_exec_path(&binary).await?;
        let hits = analyzer.lookup_function_addresses_by_prefix(prefix, None, 65)?;
        assert_eq!(hits.len(), expected);
        assert!(hits.iter().any(|hit| hit.function_name.contains('(')));
        for hit in hits {
            let cold = DwarfAnalyzer::from_exec_path(&binary).await?;
            let replay = cold.lookup_function_addresses(&hit.function_name);
            assert_eq!(
                replay.get(hit.function_address_index.get() - 1),
                Some(&hit.module_address),
                "replaying {}",
                hit.function_name
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn prefix_replay_orders_modules_by_the_full_path_string() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::create_dir(root.join("lib"))?;
    let global = root.join("lib.so");
    let plugin = root.join("lib/plugin.so");
    let source = root.join("functions.cc");
    for (library, code) in [
        (&global, "int ping(int x) { return x + 1; }"),
        (
            &plugin,
            "namespace ns { int ping(int x) { return x + 2; } }",
        ),
    ] {
        fs::write(&source, code)?;
        run(Command::new("c++")
            .args(["-g0", "-shared", "-fPIC"])
            .arg(&source)
            .arg("-o")
            .arg(library))?;
    }

    // "lib.so" precedes "lib/plugin.so" as text but follows it by path
    // component. The namespaced function counts only for signature replay.
    let mut analyzer = DwarfAnalyzer::from_exec_path(&global).await?;
    analyzer
        .add_exec_module_with_config(plugin.clone(), &[], false, None)
        .await?;
    let hits = analyzer.lookup_function_addresses_by_prefix("ping", None, 65)?;
    assert_eq!(hits.len(), 1);
    let hit = &hits[0];
    assert_eq!(hit.module_address.module_path, global);

    let mut cold = DwarfAnalyzer::from_exec_path(&plugin).await?;
    cold.add_exec_module_with_config(global, &[], false, None)
        .await?;
    let replay = cold.lookup_function_addresses(&hit.function_name);
    assert_eq!(replay.len(), 2);
    assert_eq!(replay[0], hit.module_address);
    assert_eq!(
        replay[hit.function_address_index.get() - 1],
        hit.module_address
    );
    Ok(())
}
