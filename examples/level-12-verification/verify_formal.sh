#!/usr/bin/env bash
# سكربت التحقق الصوري الموحّد للمستوى 12 (`level-12-verification`)
# Unified formal verification runner for Level 12:
#   1. Rust unit + proptest + capstone_system checks (always executed unless --only is set)
#   2. Kani bounded model checking with -Z function-contracts -Z stubbing (auto-detected or --only kani)
#   3. Verus deductive verification on formal/verus_ring_buffer.rs (auto-detected or --only verus)
#   4. Creusot deductive verification + Why3 proof on formal/creusot_bounded_counter.rs (auto-detected or --only creusot)
#
# Usage:
#   ./examples/level-12-verification/verify_formal.sh [--only kani|verus|creusot] [--strict]
#   (Pass --strict to fail if required formal provers are not installed locally.)

set -euo pipefail

STRICT_MODE=0
ONLY_PROVER=""
CREUSOT_STD_VERSION="${CREUSOT_STD_VERSION:-0.16.0}"
RUST_DOCKER_IMAGE="${RUST_DOCKER_IMAGE:-rust:1.100-bookworm}"
TMP_CREUSOT_DIR=""

cleanup() {
    if [ -n "${TMP_CREUSOT_DIR:-}" ] && [ -d "$TMP_CREUSOT_DIR" ]; then
        rm -rf "$TMP_CREUSOT_DIR"
    fi
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Usage: verify_formal.sh [--only kani|verus|creusot] [--strict]

Runs Level 12 verification layers in order:
  1. cargo test --locked (unit + proptest) & capstone_system example
  2. cargo kani -Z function-contracts -Z stubbing (if installed)
  3. verus formal/verus_ring_buffer.rs (if installed)
  4. cargo creusot on formal/creusot_bounded_counter.rs (if installed)

Options:
  --only PROVER  Run only a single formal prover: kani, verus, or creusot.
  --strict       Exit non-zero if any required formal verifier is missing.
  -h, --help     Show this help message.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --strict)
            STRICT_MODE=1
            shift
            ;;
        --only)
            if [ "$#" -lt 2 ]; then
                echo "Error: --only requires an argument (kani, verus, or creusot)" >&2
                exit 2
            fi
            ONLY_PROVER="$2"
            shift 2
            ;;
        --only=*)
            ONLY_PROVER="${1#--only=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1 (use --help)" >&2
            exit 2
            ;;
    esac
done

RUN_RUST=1
RUN_KANI=1
RUN_VERUS=1
RUN_CREUSOT=1

if [ -n "$ONLY_PROVER" ]; then
    RUN_RUST=0
    RUN_KANI=0
    RUN_VERUS=0
    RUN_CREUSOT=0
    case "$ONLY_PROVER" in
        kani)
            RUN_KANI=1
            ;;
        verus)
            RUN_VERUS=1
            ;;
        creusot)
            RUN_CREUSOT=1
            ;;
        *)
            echo "Error: invalid --only value '$ONLY_PROVER' (expected: kani, verus, or creusot)" >&2
            exit 2
            ;;
    esac
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
MANIFEST_PATH="$REPO_ROOT/examples/Cargo.toml"
FORMAL_DIR="$SCRIPT_DIR/formal"

STATUS_RUST="SKIP (filtered)"
STATUS_KANI="SKIP (filtered)"
STATUS_VERUS="SKIP (filtered)"
STATUS_CREUSOT="SKIP (filtered)"
MISSING_OPTIONAL=0

echo "=================================================================="
echo " Level 12 Formal Verification Runner (level-12-verification)"
if [ -n "$ONLY_PROVER" ]; then
    echo " Mode: --only $ONLY_PROVER (strict=$STRICT_MODE)"
else
    echo " Mode: all layers (strict=$STRICT_MODE)"
fi
echo "=================================================================="

# ------------------------------------------------------------------
# 1. Standard Rust unit tests + proptest + capstone_system example
# ------------------------------------------------------------------
if [ "$RUN_RUST" -eq 1 ]; then
    echo ""
    echo "[1/4] Running Rust unit tests + proptest (--locked)..."
    cargo test --locked --manifest-path "$MANIFEST_PATH" -p level-12-verification

    echo ""
    echo "[1/4] Running capstone_system end-to-end example (--locked)..."
    cargo run --locked --manifest-path "$MANIFEST_PATH" -p level-12-verification --example capstone_system
    STATUS_RUST="PASS"
fi

# ------------------------------------------------------------------
# 2. Kani Bounded Model Checking (auto-detected or --only kani)
# ------------------------------------------------------------------
if [ "$RUN_KANI" -eq 1 ]; then
    echo ""
    echo "[2/4] Checking for Kani (cargo-kani)..."
    if command -v cargo-kani >/dev/null 2>&1 || cargo kani --version >/dev/null 2>&1; then
        echo "Found Kani: $(cargo kani --version 2>/dev/null || cargo-kani --version)"
        cargo kani -Z function-contracts -Z stubbing --manifest-path "$MANIFEST_PATH" -p level-12-verification
        STATUS_KANI="PASS"
    else
        MISSING_OPTIONAL=1
        STATUS_KANI="SKIP (not installed)"
        cat <<EOF
[SKIP] Kani is not installed in this environment.
  Reproducible local installation:
    cargo install --locked kani-verifier --version 0.68.0
    cargo kani setup
    cargo kani -Z function-contracts -Z stubbing --manifest-path examples/Cargo.toml -p level-12-verification

  Or run inside a clean Rust container (override with RUST_DOCKER_IMAGE=...):
    docker run --rm -v "\$PWD:/work" -w /work ${RUST_DOCKER_IMAGE} bash -lc \\
      "cargo install --locked kani-verifier --version 0.68.0 && cargo kani setup && cargo kani -Z function-contracts -Z stubbing --manifest-path examples/Cargo.toml -p level-12-verification"
EOF
    fi
fi

# ------------------------------------------------------------------
# 3. Verus Deductive Verification (auto-detected or --only verus)
# ------------------------------------------------------------------
if [ "$RUN_VERUS" -eq 1 ]; then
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
    # Download the pinned Verus release archive for your OS/arch, extract it, and add to PATH:
    export PATH="/path/to/verus-x86-linux:$PATH"
    verus examples/level-12-verification/formal/verus_ring_buffer.rs

  Or run inside a container with a mounted Verus binary directory:
    docker run --rm -v "$PWD:/work" -v "/path/to/verus:/opt/verus:ro" -w /work ubuntu:24.04 \
      /opt/verus/verus examples/level-12-verification/formal/verus_ring_buffer.rs
EOF
    fi
fi

# ------------------------------------------------------------------
# 4. Creusot Deductive Verification (auto-detected or --only creusot)
# ------------------------------------------------------------------
if [ "$RUN_CREUSOT" -eq 1 ]; then
    echo ""
    echo "[4/4] Checking for Creusot (cargo-creusot)..."
    CREUSOT_SPEC="$FORMAL_DIR/creusot_bounded_counter.rs"
    if [ ! -f "$CREUSOT_SPEC" ]; then
        echo "ERROR: Missing Creusot specification file: $CREUSOT_SPEC" >&2
        exit 1
    fi

    if command -v cargo-creusot >/dev/null 2>&1 || cargo creusot --version >/dev/null 2>&1; then
        echo "Found Creusot: $(cargo creusot version 2>/dev/null || cargo creusot --version 2>/dev/null || echo 'cargo-creusot')"
        TMP_CREUSOT_DIR="$(mktemp -d)"
        (cd "$TMP_CREUSOT_DIR" && cargo creusot new level-12-creusot-check)
        CREUSOT_CRATE_DIR="$TMP_CREUSOT_DIR/level-12-creusot-check"
        cp "$CREUSOT_SPEC" "$CREUSOT_CRATE_DIR/src/lib.rs"
        cat >"$CREUSOT_CRATE_DIR/Cargo.toml" <<EOF
[package]
name = "level-12-creusot-check"
version = "0.1.0"
edition = "2024"

[dependencies]
creusot-std = "=${CREUSOT_STD_VERSION}"

[lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(creusot)'] }
EOF
        (cd "$CREUSOT_CRATE_DIR" && cargo creusot)
        STATUS_CREUSOT="PASS"
    else
        MISSING_OPTIONAL=1
        STATUS_CREUSOT="SKIP (not installed)"
        cat <<EOF
[SKIP] Creusot is not installed in this environment.
  Reproducible installation (see https://github.com/creusot-rs/creusot, tag v${CREUSOT_STD_VERSION}):
    git clone --depth 1 --branch v${CREUSOT_STD_VERSION} https://github.com/creusot-rs/creusot.git /tmp/creusot
    (cd /tmp/creusot && ./INSTALL)

  Then initialize a temporary project pinned to creusot-std = "=${CREUSOT_STD_VERSION}" and run:
    (cd /tmp && cargo creusot new creusot-l12)
    cp examples/level-12-verification/formal/creusot_bounded_counter.rs /tmp/creusot-l12/src/lib.rs
    (cd /tmp/creusot-l12 && cargo creusot)

  Or use the official Creusot dev container / Nix flake from:
    https://github.com/creusot-rs/creusot
EOF
    fi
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
    echo "Strict mode enabled and one or more required formal verifiers are missing." >&2
    exit 1
fi
