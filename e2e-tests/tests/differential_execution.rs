//! Generated native targets need host compilers and an executable temp directory.

mod common;

use anyhow::{ensure, Result};
use common::sandbox::SandboxHandle;
use std::path::Path;
use std::process::Command;

fn host_only() -> Result<bool> {
    common::init();
    Ok(SandboxHandle::default_ghostscope()?.is_host_backend()
        && SandboxHandle::default_target()?.is_host_backend())
}

fn python(script: &str) -> Command {
    let mut cmd = Command::new("python3");
    cmd.arg("-B").arg(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../scripts")
            .join(script),
    );
    cmd
}

fn compare(full: bool) -> Result<()> {
    let (ghostscope, args) = SandboxHandle::host().ghostscope_command()?;
    ensure!(args.is_empty());
    let dir = tempfile::Builder::new()
        .prefix("gs-differential-")
        .tempdir()?;
    let build = dir.path().join("build");
    let mut generate = python("differential/generate.py");
    generate.arg("--out").arg(&build);
    if !full {
        generate.args([
            "--compilers",
            "gcc",
            "g++",
            "rustc",
            "--opt",
            "0",
            "--dwarf",
            "5",
            "--seeds",
            "1",
        ]);
    }
    ensure!(
        generate.status()?.success(),
        "failed to build generated targets"
    );
    let status = python("cpp-compat/run.py")
        .arg("--build")
        .arg(&build)
        .arg("--ghostscope")
        .arg(ghostscope)
        .arg("--report")
        .arg(dir.path().join("report.json"))
        .status()?;
    if full && status.success() {
        std::fs::remove_dir_all(build)?;
    }
    if !status.success() || full {
        println!("Differential artifacts: {}", dir.keep().display());
    }
    ensure!(status.success(), "generated variable comparison failed");
    Ok(())
}

#[test]
fn test_generated_variable_reads() -> Result<()> {
    if host_only()? {
        compare(false)?;
    }
    Ok(())
}

#[test]
fn manual_differential_matrix() -> Result<()> {
    if std::env::args().any(|arg| arg == "manual_differential_matrix") && host_only()? {
        compare(true)?;
    }
    Ok(())
}

#[test]
fn manual_differential_soak() -> Result<()> {
    if std::env::args().any(|arg| arg == "manual_differential_soak") && host_only()? {
        let (ghostscope, args) = SandboxHandle::host().ghostscope_command()?;
        ensure!(args.is_empty());
        let status = python("differential/soak.py")
            .arg("--ghostscope")
            .arg(ghostscope)
            .arg("--check-bpf")
            .status()?;
        ensure!(status.success(), "attach/detach soak failed");
    }
    Ok(())
}
