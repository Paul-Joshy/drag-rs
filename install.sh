#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
command -v cargo >/dev/null 2>&1 || {
  echo "Rust/Cargo is required. Install it from https://rustup.rs" >&2
  exit 127
}
cargo install --path . --force
echo "Installed drag to ${CARGO_HOME:-$HOME/.cargo}/bin/drag"
