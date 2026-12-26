"""Submodule `rust_block` for `verifier.cargo_checks`."""

from __future__ import annotations

import hashlib
import pathlib
import re
import subprocess
import sys
import threading
import tomllib
from typing import Dict, List, Optional, Set, Tuple
from verifier.core import (
    CodeBlock, REQUIRED_WORKSPACE_EDITION, RUSTC_EMITTED_ERROR_CODE_RE, Stats,
    _parse_workspace_members, _split_top_level_commas, classify_block,
    extract_block_expected_error_codes, find_disallowed_block_editions,
    find_redundant_block_editions, first_diagnostic_line, is_miri_compile_only_tool_block,
    prepare_rust_block_source, resolve_block_edition, should_skip_block,
)
from verifier.rust_audit import symbol_index_via_audit
from verifier.snapshot import snapshot_read_text


_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[2]


if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))


def verify_rust_block(
    block: CodeBlock,
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool,
) -> None:
    rel = block.file_path.relative_to(repo_root)
    loc = f"{rel}:{block.line_no}"

    disallowed_editions = find_disallowed_block_editions(block)
    if disallowed_editions:
        errors.append(
            f"{loc}: disallowed legacy Rust edition fence tag(s) {disallowed_editions}; "
            f"only Rust {REQUIRED_WORKSPACE_EDITION} is supported"
        )
        return

    redundant_editions = find_redundant_block_editions(block)
    if redundant_editions:
        errors.append(
            f"{loc}: redundant Rust edition fence tag(s) {redundant_editions}; "
            f"use plain ```rust fences because Rust {REQUIRED_WORKSPACE_EDITION} is the sole course edition"
        )
        return

    skip_reason = should_skip_block(block)
    if skip_reason is not None:
        stats.skipped += 1
        if verbose:
            print(f"  [SKIP] {loc} ({skip_reason})")
        return

    expectation, compile_mode = classify_block(block)

    src_path = tmp_dir / "snippet.rs"
    is_lib_mode = compile_mode in ("nostd_lib", "lib")
    out_path = tmp_dir / ("libsnippet.rlib" if is_lib_mode else "snippet_bin")
    prepared_src = prepare_rust_block_source(block.body, compile_mode, block.info_tokens)
    src_path.write_text(prepared_src, encoding="utf-8")

    edition = resolve_block_edition(block)
    cmd = ["rustc", "--edition", edition, str(src_path), "-o", str(out_path)]
    if expectation in ("positive", "positive_norun"):
        cmd.extend(["-W", "unsafe_op_in_unsafe_fn", "-D", "warnings"])
        if is_miri_compile_only_tool_block(block):
            cmd.extend(["-A", "dead_code"])
    if compile_mode == "test":
        cmd.append("--test")
    elif is_lib_mode:
        cmd.extend(["--crate-type", "lib"])

    try:
        comp = sys.modules["verifier.cargo_checks"].subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        errors.append(f"{loc}: rustc timed out after 30s")
        return

    if expectation == "compile_fail":
        if comp.returncode != 0:
            expected_codes = extract_block_expected_error_codes(block)
            if expected_codes:
                emitted = sorted(set(RUSTC_EMITTED_ERROR_CODE_RE.findall(comp.stderr)))
                emitted_set = set(emitted)
                failed = False
                for expected_code in expected_codes:
                    if expected_code not in emitted_set:
                        observed = ", ".join(emitted) if emitted else "uncoded diagnostic"
                        errors.append(
                            f"{loc}: near-miss block expects {expected_code}, but "
                            f"rustc --edition {edition} emitted {observed} "
                            f"({first_diagnostic_line(comp.stderr)})"
                        )
                        failed = True
                if not failed:
                    stats.nearmiss_ok += 1
                    if verbose:
                        print(f"  [OK near-miss:{','.join(expected_codes)}] {loc}")
            else:
                stats.nearmiss_ok += 1
                if verbose:
                    print(f"  [OK near-miss] {loc}")
        else:
            errors.append(
                f"{loc}: near-miss block (// ❌ or compile_fail) unexpectedly compiled cleanly"
            )
        return

    if comp.returncode != 0:
        errors.append(
            f"{loc}: compilation failed ({compile_mode}): {first_diagnostic_line(comp.stderr)}"
        )
        return

    if expectation == "positive_norun":
        if compile_mode == "nostd_lib":
            stats.nostd_lib_ok += 1
        else:
            stats.positive_ok += 1
        if verbose:
            print(f"  [OK compile-only:{compile_mode}] {loc}")
        return

    try:
        run = sys.modules["verifier.cargo_checks"].subprocess.run([str(out_path)], capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired:
        errors.append(f"{loc}: compiled binary timed out after 15s")
        return

    if expectation == "runtime_fail":
        if run.returncode != 0:
            stats.nearmiss_ok += 1
            if verbose:
                print(f"  [OK runtime-fail] {loc}")
        else:
            errors.append(
                f"{loc}: runtime near-miss block unexpectedly exited with status 0"
            )
        return

    if run.returncode != 0:
        detail = first_diagnostic_line(run.stderr or run.stdout)
        errors.append(f"{loc}: execution failed (exit {run.returncode}): {detail}")
        return

    if compile_mode == "test":
        stats.test_ok += 1
    else:
        stats.positive_ok += 1
    if verbose:
        print(f"  [OK {compile_mode}] {loc}")


# Host-oriented Level 10 external crates referenced across Level 10 lessons.
# Any crate in this set that is present in the locked workspace `extern_map`
# compiles verbatim with zero network access; crates absent from the locked
# workspace are cleanly skipped without breaking `--locked` builds.
LEVEL10_HOST_EXTERNAL_CRATES: frozenset[str] = frozenset(
    {
        "embedded_hal",
        "embedded_hal_mock",
        "seccompiler",
        "landlock",
        "cap_std",
        "rustix",
        "aya",
        "tokio",
        "critical_section",
        "stm32f4",
    }
)


# Internal host-only verifier harness crate(s) under `examples/` that are not
# learner-facing example crates listed in `examples/README.md`.
INTERNAL_VERIFIER_HARNESS_CRATES: frozenset[str] = frozenset({"rl-snippet-externs"})


# Strict explicit allowlist of provably host-impossible external crates (formal provers,
# eBPF kernel crates, fuzzers, concurrency model checkers, and embedded/bare-metal targets).
HOST_IMPOSSIBLE_EXTERNAL_CRATES: frozenset[str] = frozenset(
    {
        "kani",
        "vstd",
        "verus",
        "creusot_contracts",
        "creusot",
        "prusti_contracts",
        "aya_ebpf",
        "libfuzzer_sys",
        "cargo_fuzz",
        "bolero",
        "shuttle",
        "loom",
        "io_uring",
        "cortex_m",
        "rtic",
        "embassy",
        "esp_hal",
        "defmt",
        "probe_rs",
    }
)


# Optional external crates not guaranteed to be present in `examples/Cargo.toml` on all hosts.
# When `available_externs` is supplied, these are checked dynamically against `available_externs`.
_OPTIONAL_NON_WORKSPACE_CRATES: frozenset[str] = frozenset(
    {
        "tokio_uring",
        "quinn",
        "tss_esapi",
        "pasetors",
        "rusty_paseto",
        "oauth2",
        "openidconnect",
        "tower_cookies",
        "axum_extra",
        "sled",
        "cookie",
        "ipnet",
        "x25519_dalek",
        "hkdf",
    }
)


# Backward-compatible compiled pattern of host-impossible external crates (plus `tokio_uring`
# which is handled dynamically when present in `available_externs`).
NON_WORKSPACE_EXTERNAL_CRATE_RE = re.compile(
    r"\b(?:"
    + "|".join(sorted(HOST_IMPOSSIBLE_EXTERNAL_CRATES | {"tokio_uring"}))
    + r")\b"
)


_RUST_NON_CRATE_ROOT_KEYWORDS: frozenset[str] = frozenset(
    {"self", "super", "crate", "std", "core", "alloc", "pub", "as", "in"}
)


_CRATE_ROOT_USE_STMT_RE = re.compile(r"\buse\s+[^;]*;")


_CRATE_ROOT_USE_PREFIX_RE = re.compile(r"\buse\s+(?:::\s*)?([a-z][a-z0-9_]*)\s*::")


_CRATE_ROOT_EXTERN_CRATE_RE = re.compile(r"\bextern\s+crate\s+([a-z][a-z0-9_]*)\b")


_CRATE_ROOT_ATTR_PATH_RE = re.compile(r"#\[\s*([a-z][a-z0-9_]*)\s*::")


_CRATE_ROOT_PATH_PREFIX_RE = re.compile(r"(?<![:.\w])([a-z][a-z0-9_]*)\s*::")


_CRATE_ROOT_IDENT_HEAD_RE = re.compile(r"^\s*(?:::\s*)?([a-z][a-z0-9_]*)")


_EXT_NIGHTLY_FEATURE_RE = re.compile(r"^\s*#!\[feature\(", re.M)


_EXT_FN_MAIN_RE = re.compile(r"\bfn\s+main\s*\(")


_EXT_PROC_MACRO_RE = re.compile(
    r"#\[\s*proc_macro(?:_derive|_attribute)?\b|\buse\s+proc_macro\b"
)


_EXT_TOP_LEVEL_ITEM_RE = re.compile(
    r"\b(?:fn|struct|enum|trait|impl|const|static|type|mod|macro_rules!)\b"
)


_EXT_IDENT_RE = re.compile(r"\b([a-z][a-z0-9_]*)\b")


_EXT_PKG_VER_RE = re.compile(r"@(\d+)\.(\d+)\.(\d+)")


# Empty baseline allowlist: all workspace-eligible external-crate snippets across
# all 12 levels must compile cleanly as-shown (zero allowlisted failures).
PREEXISTING_EXTERNAL_COMPILE_ALLOWLIST: frozenset[Tuple[str, str]] = frozenset()


_EXAMPLES_EXTERNS_CACHE_LOCK = threading.Lock()


_EXAMPLES_EXTERNS_CACHE: Dict[
    Tuple[str, int, bool], Tuple[Dict[str, str], Tuple[str, ...]]
] = {}


def _snippet_sha256_prefix(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]


def _extract_use_tree_roots(tree_str: str) -> Set[str]:
    """Extract top-level crate-root identifiers from a `syn`-formatted `use` tree string."""
    roots: Set[str] = set()
    stripped = tree_str.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        inner = stripped[1:-1]
        for part in _split_top_level_commas(inner):
            roots.update(_extract_use_tree_roots(part))
        return roots
    m = _CRATE_ROOT_IDENT_HEAD_RE.match(stripped)
    if m:
        ident = m.group(1)
        if ident not in _RUST_NON_CRATE_ROOT_KEYWORDS:
            roots.add(ident)
    return roots


def _extract_crate_root_refs(code: str, masked: str) -> Set[str]:
    """Extract crate-root identifiers from `use` trees (via `symbol_index_via_audit`),
    `extern crate`, attribute paths, and root-anchored `<crate>::` prefixes.

    Never matches nested submodule names (e.g. `level_09_crypto_pqc::{hkdf::Prk}`) or
    plain local variables (e.g. `let cookie = 1;`).
    """
    roots: Set[str] = set()
    sym_idx = symbol_index_via_audit(code)
    if sym_idx.parse_ok:
        for use_sym in sym_idx.uses:
            roots.update(_extract_use_tree_roots(use_sym.tree))
        # Scan non-`use` code for `extern crate`, `#[crate::...]`, and root-anchored `crate::...`
        non_use_masked = _CRATE_ROOT_USE_STMT_RE.sub(" ", masked)
        for pat in (_CRATE_ROOT_EXTERN_CRATE_RE, _CRATE_ROOT_ATTR_PATH_RE, _CRATE_ROOT_PATH_PREFIX_RE):
            for m in pat.finditer(non_use_masked):
                ident = m.group(1)
                if ident not in _RUST_NON_CRATE_ROOT_KEYWORDS:
                    roots.add(ident)
        return roots

    # Fallback for unparseable fragments: syntax-anchored crate-root patterns only.
    for m in _CRATE_ROOT_USE_PREFIX_RE.finditer(masked):
        ident = m.group(1)
        if ident not in _RUST_NON_CRATE_ROOT_KEYWORDS:
            roots.add(ident)
    non_use_masked = _CRATE_ROOT_USE_STMT_RE.sub(" ", masked)
    for pat in (_CRATE_ROOT_EXTERN_CRATE_RE, _CRATE_ROOT_ATTR_PATH_RE, _CRATE_ROOT_PATH_PREFIX_RE):
        for m in pat.finditer(non_use_masked):
            ident = m.group(1)
            if ident not in _RUST_NON_CRATE_ROOT_KEYWORDS:
                roots.add(ident)
    return roots


def _has_unavailable_external_crate(
    text: str,
    available_externs: Optional[Set[str]] = None,
    *,
    raw_code: Optional[str] = None,
) -> bool:
    """Return True if `text` references a crate root not compilable against `available_externs`."""
    root_crates = _extract_crate_root_refs(
        raw_code if raw_code is not None else text, text
    )
    for crate in root_crates:
        if crate in HOST_IMPOSSIBLE_EXTERNAL_CRATES:
            if (
                available_externs is not None
                and crate in LEVEL10_HOST_EXTERNAL_CRATES
                and crate in available_externs
            ):
                continue
            return True
        if crate in _OPTIONAL_NON_WORKSPACE_CRATES:
            if available_externs is not None and crate in available_externs:
                continue
            return True
        if (
            available_externs is not None
            and crate in LEVEL10_HOST_EXTERNAL_CRATES
            and crate not in available_externs
        ):
            return True
    return False


def _collect_declared_examples_deps(repo_root: pathlib.Path) -> Set[str]:
    """Return normalized crate names declared directly in `examples/Cargo.toml` or member manifests."""
    declared: Set[str] = set()
    examples_dir = repo_root / "examples"
    root_manifest = examples_dir / "Cargo.toml"
    if not root_manifest.is_file():
        return declared
    manifests = [root_manifest]
    for member in _parse_workspace_members(root_manifest):
        m_path = examples_dir / member / "Cargo.toml"
        if m_path.is_file():
            manifests.append(m_path)
    for manifest in manifests:
        try:
            data = tomllib.loads(snapshot_read_text(manifest))
        except (OSError, tomllib.TOMLDecodeError):
            continue
        for section in (
            data.get("workspace", {}).get("dependencies", {}),
            data.get("dependencies", {}),
            data.get("dev-dependencies", {}),
            data.get("build-dependencies", {}),
        ):
            if isinstance(section, dict):
                for dep_name in section:
                    declared.add(str(dep_name).replace("-", "_"))
    return declared
