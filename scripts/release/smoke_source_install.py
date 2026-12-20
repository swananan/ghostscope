"""Exercise source installation with real Cargo, offline and without LLVM."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def smoke():
    with tempfile.TemporaryDirectory(prefix="ghostscope-source-install-") as tmp:
        root = Path(tmp)
        scripts = root / "scripts"
        scripts.mkdir()
        installer = scripts / "install.sh"
        shutil.copyfile(Path(__file__).resolve().parents[1] / "install.sh", installer)
        (root / "Cargo.toml").write_text('[package]\nname = "ghostscope"\nversion = "0.0.0"\nedition = "2021"\n')
        (root / "src").mkdir()
        source = root / "src/main.rs"
        source.write_text('fn main() { println!("fresh"); }\n')
        env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=str(root / "custom target"))
        env.pop("DESTDIR", None)
        subprocess.run(["cargo", "generate-lockfile"], cwd=root, env=env, check=True)
        stale = root / "target/debug/ghostscope"
        stale.parent.mkdir(parents=True)
        stale.write_text("#!/bin/sh\necho stale\n")
        stale.chmod(0o755)
        command = ["bash", installer, "--from-source", "--profile", "debug",
                   "--prefix", root / "install", "--skip-config"]
        subprocess.run(command, cwd=root, env=env, check=True)
        binary = root / "install/bin/ghostscope"
        assert subprocess.check_output([binary], text=True).strip() == "fresh"
        binary.write_text("preserve existing installation")
        source.write_text('compile_error!("intentional build failure");\n')
        result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True)
        assert result.returncode and "intentional build failure" in result.stderr, result
        assert binary.read_text() == "preserve existing installation"


if __name__ == "__main__":
    smoke()
