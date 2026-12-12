#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

# Build on a native runner so the packaged binary can be tested on the host.
rustflags="-C link-arg=-Wl,--as-needed"
case "$(uname -m)" in
  x86_64)
    image=ghcr.io/swananan/ghostscope-build@sha256:6ef243d05b1157004a96d87f1abb35c499819d3c5d51d86379f8bf3b7ceb540f
    docker pull "$image"
    llvm=/opt/llvm-22
    ;;
  aarch64)
    image=ghostscope-release-builder:arm64
    docker build -f docker/base-build/Dockerfile.arm64 -t "$image" docker/base-build
    llvm=/usr/lib/llvm-22
    # Prefer the static libffi archive when LLVM requests it.
    rustflags+=" -L native=/opt/static"
    ;;
  *) echo "Unsupported release architecture: $(uname -m)" >&2; exit 1 ;;
esac

mkdir -p target
docker run --rm \
  -v "$PWD:/workspace" -w /workspace \
  -e CARGO_TARGET_DIR=/workspace/target/release-build \
  -e CARGO_HOME=/workspace/target/release-cargo-home \
  -e "RELEASE_OWNER=$(id -u):$(id -g)" \
  -e "LLVM_SYS_221_PREFIX=$llvm" \
  -e "LLVM_CONFIG_PATH=$llvm/bin/llvm-config" \
  -e "RUSTFLAGS=$rustflags" \
  "$image" bash -lc '
    mkdir -p /workspace/target/dist
    trap '\''chown -R "$RELEASE_OWNER" "$CARGO_TARGET_DIR" "$CARGO_HOME" /workspace/target/dist'\'' EXIT
    cargo build --locked --release -p ghostscope
  '
bash scripts/release/package.sh target/release-build/release/ghostscope
