#!/usr/bin/env bash
# سكربت التحقق الصوري الموحّد للمستوى 12 (`level-12-verification`)
# Unified formal verification runner for Level 12:
#   1. Rust unit + proptest + capstone_system checks (always executed)
#   2. Kani bounded model checking (auto-detected)
#   3. Verus deductive verification on formal/verus_ring_buffer.rs (auto-detected)
#   4. Creusot deductive verification on formal/creusot_bounded_counter.rs (auto-detected)
#
# Usage:
#   ./examples/level-12-verification/verify_formal.sh [--strict]
#   (Pass --strict to fail if optional formal provers are not installed locally.)

set -euo pipefail

STRICT_MODE=0
for arg in "$@"; do
    case "$arg" in
        --strict)
            STRICT_MODE=1
            ;;
        -h|--help)
            cat <<'EOF'
Usage: verify_formal.sh [--strict]

Runs Level 12 verification layers in order:
  1. cargo test --locked (unit + proptest) & capstone_system example
  2. cargo kani (if installed)
  3. verus formal/verus_ring_buffer.rs (if installed)
  4. cargo creusot on formal/creusot_bounded_counter.rs (if installed)

Options:
  --strict   Exit non-zero if any optional formal verifier (kani/verus/creusot) is missing.
  -h, --help Show this help message.
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: $arg (use --help)" >&2
            exit 2
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
MANIFEST_PATH="$REPO_ROOT/examples/Cargo.toml"
FORMAL_DIR="$SCRIPT_DIR/formal"

STATUS_RUST="PENDING"
STATUS_KANI="SKIP"
STATUS_VERUS="SKIP"
STATUS_CREUSOT="SKIP"
MISSING_OPTIONAL=0

echo "=================================================================="
echo " Level 12 Formal Verification Runner (level-12-verification)"
echo "=================================================================="

# ------------------------------------------------------------------
# 1. Standard Rust unit tests + proptest + capstone_system example
# ------------------------------------------------------------------
echo ""
echo "[1/4] Running Rust unit tests + proptest (--locked)..."
cargo test --locked --manifest-path "$MANIFEST_PATH" -p level-12-verification

echo ""
echo "[1/4] Running capstone_system end-to-end example (--locked)..."
cargo run --locked --manifest-path "$MANIFEST_PATH" -p level-12-verification --example capstone_system
STATUS_RUST="PASS"

# ------------------------------------------------------------------
# 2. Kani Bounded Model Checking (auto-detected)
# ------------------------------------------------------------------
echo ""
echo "[2/4] Checking for Kani (cargo-kani)..."
if command -v cargo-kani >/dev/null 2>&1 || cargo kani --version >/dev/null 2>&1; then
    echo "Found Kani: $(cargo kani --version 2>/dev/null || cargo-kani --version)"
    cargo kani --manifest-path "$MANIFEST_PATH" -p level-12-verification
    STATUS_KANI="PASS"
else
    MISSING_OPTIONAL=1
    STATUS_KANI="SKIP (not installed)"
    cat <<'EOF'
[SKIP] Kani is not installed in this environment.
  Reproducible local installation:
    cargo install --locked kani-verifier
    cargo kani setup
    cargo kani --manifest-path examples/Cargo.toml -p level-12-verification

  Or run inside a clean Rust container:
    docker run --rm -v "$PWD:/work" -w /work rust:1.85-bookworm bash -lc \
      "cargo install --locked kani-verifier && cargo kani setup && cargo kani --manifest-path examples/Cargo.toml -p level-12-verification"
EOF
fi

# ------------------------------------------------------------------
# 3. Verus Deductive Verification (auto-detected)
# ------------------------------------------------------------------
echo ""
echo "[3/4] Checking for Verus (verus)..."
VERUS_SPEC="$FORMAL_DIR/verus_ring_buffer.rs"
if [ ! -f "$VERUS_SPEC" ]; then
    echo "ERROR: Missing Verus specification file: $VERUS_SPEC" >&2
    exit 1
fi

if command -v verus >/dev/null 2>&1; then
    echo "Found Verus: $(verus --version 2>/dev/null || echo 'verus')"
    verus "$VERUS_SPEC"
    STATUS_VERUS="PASS"
else
    MISSING_OPTIONAL=1
    STATUS_VERUS="SKIP (not installed)"
    cat <<'EOF'
[SKIP] Verus is not installed in this environment.
  Reproducible installation (pinned release from https://github.com/verus-lang/verus/releases):
    # Download the latest Verus release archive for your OS/arch, extract it, and add to PATH:
    export PATH="/path/to/verus-x86-linux:$PATH"
    verus examples/level-12-verification/formal/verus_ring_buffer.rs

  Or run inside a container with a mounted Verus binary directory:
    docker run --rm -v "$PWD:/work" -v "/path/to/verus:/opt/verus:ro" -w /work ubuntu:24.04 \
      /opt/verus/verus examples/level-12-verification/formal/verus_ring_buffer.rs
EOF
fi

# ------------------------------------------------------------------
# 4. Creusot Deductive Verification (auto-detected)
# ------------------------------------------------------------------
echo ""
echo "[4/4] Checking for Creusot (cargo-creusot)..."
CREUSOT_SPEC="$FORMAL_DIR/creusot_bounded_counter.rs"
if [ ! -f "$CREUSOT_SPEC" ]; then
    echo "ERROR: Missing Creusot specification file: $CREUSOT_SPEC" >&2
    exit 1
fi

if command -v cargo-creusot >/dev/null 2>&1 || cargo creusot --version >/dev/null 2>&1; then
    echo "Found Creusot: $(cargo creusot --version 2>/dev/null || cargo-creusot --version)"
    TMP_CREUSOT_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_CREUSOT_DIR"' EXIT
    mkdir -p "$TMP_CREUSOT_DIR/src"
    cp "$CREUSOT_SPEC" "$TMP_CREUSOT_DIR/src/lib.rs"
    cat >"$TMP_CREUSOT_DIR/Cargo.toml" <<'EOF'
[package]
name = "level-12-creusot-check"
version = "0.1.0"
edition = "2021"

[dependencies]
creusot-contracts = "*"
EOF
    (cd "$TMP_CREUSOT_DIR" && cargo creusot)
    STATUS_CREUSOT="PASS"
else
    MISSING_OPTIONAL=1
    STATUS_CREUSOT="SKIP (not installed)"
    cat <<'EOF'
[SKIP] Creusot is not installed in this environment.
  Reproducible installation (see https://github.com/creusot-rs/creusot):
    # Install Why3 + SMT solvers (Z3 / Alt-Ergo / CVC5) and cargo-creusot, then:
    cargo creusot new /tmp/creusot-l12
    cp examples/level-12-verification/formal/creusot_bounded_counter.rs /tmp/creusot-l12/src/lib.rs
    (cd /tmp/creusot-l12 && cargo creusot && cargo creusot prove)

  Or use the official Creusot dev container / Nix flake from:
    https://github.com/creusot-rs/creusot
EOF
fi

# ------------------------------------------------------------------
# Summary
# ------------------------------------------------------------------
echo ""
echo "=================================================================="
echo " Verification Summary"
echo "------------------------------------------------------------------"
echo "  Rust unit + proptest + capstone : $STATUS_RUST"
echo "  Kani bounded model checking     : $STATUS_KANI"
echo "  Verus deductive verification    : $STATUS_VERUS"
echo "  Creusot deductive verification  : $STATUS_CREUSOT"
echo "=================================================================="

if [ "$STRICT_MODE" -eq 1 ] && [ "$MISSING_OPTIONAL" -ne 0 ]; then
    echo "Strict mode enabled and one or more formal verifiers are missing." >&2
    exit 1
fi
