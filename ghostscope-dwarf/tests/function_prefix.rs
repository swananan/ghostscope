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
