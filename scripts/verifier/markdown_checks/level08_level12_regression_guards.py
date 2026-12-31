"""Permanent Level 8 & Level 12 anti-regression guards.

Enforces three accuracy & security invariants from external review findings:
1. Level 8 `normalize_path("//")` guard: rejects the buggy `split('/').filter(|s| !s.is_empty())`
   pattern inside `fn normalize_path` across lessons and `examples/level-08-performance/src/**`
   (which collapses `"//"` to `""` instead of `"/"`).
2. Level 8 `vfmadd231ps` accuracy guard: ensures
   `level-08-performance-profiling-simd/04-simd-vectorization-and-intrinsics.md` never claims
   plain `acc[i] += x[i] * y[i]` auto-emits `vfmadd231ps` without `mul_add` + `+fma`.
3. Level 12 Logical Blindness & Sealed Handshake guard:
   - Rejects any non-vulnerable auth verifier function in Level 12 lessons,
     `examples/level-12-verification/src/**`, or `exercises/ex-12-invariants/src/**` that accepts
     BOTH a caller-supplied `tag` and caller-supplied `expected_tag` (expected secret/key must
     live internally on a server-owned struct).
   - Ensures `examples/level-12-verification/src/handshake.rs` and
     `level-12-formal-verification-and-capstone/04-proof-oriented-invariant-design.md` retain
     the `Authenticated` state and `try_authenticate` transition.
"""

from __future__ import annotations

import pathlib
import re
from typing import List, Tuple, Optional

from verifier.core import (
    find_matching_paren_end,
    split_top_level_commas,
    MOD_SEALED_RE,
)
from verifier.core.shared_patterns import PROPOSED_SOLUTION_DETAILS_RE
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import (
    classify_block,
    extract_brace_body,
    extract_fn_body,
    lex_rust2024_via_audit,
    strip_line_comments,
    symbol_index_via_audit,
)
from verifier.security_checks import is_vulnerable_demo_block
from verifier.snapshot import ParsedMarkdownDoc, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_read_text, get_active_snapshot, snapshot_rel_posix, get_parsed_markdown_doc

_L08_04_REL = "level-08-performance-profiling-simd/04-simd-vectorization-and-intrinsics.md"
_L12_DIR = "level-12-formal-verification-and-capstone"
_L12_04_REL = f"{_L12_DIR}/04-proof-oriented-invariant-design.md"
_L12_05_REL = f"{_L12_DIR}/05-capstone-principal-systems-architecture.md"
_L12_HANDSHAKE_RS_REL = "examples/level-12-verification/src/handshake.rs"

_CAPSTONE_SOLUTION_DETAILS_RE = PROPOSED_SOLUTION_DETAILS_RE
_CAPSTONE_MOD_GATE_RE = re.compile(r"\bmod\s+capstone_gate\b")
_CAPSTONE_SETTLE_AUTH_RE = re.compile(
    r"\bfn\s+settle\s*\([^)]*Order\s*<\s*Authorized\s*>",
    re.DOTALL,
)
_L12_05_CALLER_KEY_PARAM_RE = re.compile(
    r"\bfn\s+(?:verify\w*|check\w*|auth\w*)\s*(?:<[^>]*>)?\s*\([^)]*\b(?:key|secret)\s*:\s*(?:&\s*)?\[\s*u8",
    re.DOTALL,
)
_L12_05_XOR_TOY_MAC_RE = re.compile(
    r"(?:\[\s*key\s*\[\s*0\s*\]\s*\^|\bkey\s*\[\s*0\s*\]\s*\^\s*\w+\s+as\s+u8)",
    re.DOTALL,
)
_L12_05_SERVER_GATE_STRUCT_RE = re.compile(
    r"(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+ServerGate\b"
)
_L12_05_ZEROIZE_DERIVE_RE = re.compile(
    r"#\[\s*derive\s*\([^)]*\bZeroizeOnDrop\b[^)]*\)\s*\]",
    re.DOTALL,
)
_L12_05_VERIFY_INVARIANTS_FN_RE = re.compile(r"\bfn\s+verify_capstone_invariants\s*\(")
_L12_05_ORDER_STRUCT_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+Order\s*<([^>]+)>([^{;(]*)([({])"
)
_L12_05_PUB_FIELD_RE = re.compile(r"\bpub(?:\s*\([^)]*\))?\s+(?:[A-Za-z_]\w*\s*:|[A-Za-z_(])")

_BUGGY_NORMALIZE_SPLIT_FILTER_RE = re.compile(
    r"\.\s*split\s*\(\s*(?:'/'|\"/\")\s*\)\s*\.\s*filter\s*\([^)]*is_empty\s*\(\s*\)",
    re.DOTALL,
)

_VFMADD_RE = re.compile(r"\bvfmadd231ps\b", re.IGNORECASE)
_PLAIN_ACC_MUL_RE = re.compile(r"acc\s*\[\s*\w+\s*\]\s*\+=\s*\w+\s*\[\s*\w+\s*\]\s*\*\s*\w+\s*\[\s*\w+\s*\]")
_VFMADD_AUTO_EMIT_CLAIM_RE = re.compile(
    r"(?:auto[- ]?emit|يول[ّ]?د\s+تلقائي|يدمج\s+تلقائي|تلقائيًا\s+في\s+`?vfmadd231ps`?)",
    re.IGNORECASE,
)
_VFMADD_NEGATION_RE = re.compile(
    r"(?:لا\s+يدمج|لا\s+يول[ّ]?د|لا\s+تول[ّ]?د|\bdoes\s+not\b|\bdoesn't\b|\bnever\b|\bwon't\b|\bcannot\b|\bnot\s+auto)",
    re.IGNORECASE,
)

_CALLER_TAG_PARAM_NAMES = frozenset(
    {
        "tag",
        "mac",
        "sig",
        "signature",
        "client_tag",
        "provided_tag",
        "token_tag",
        "received_tag",
        "input_tag",
        "user_tag",
        "candidate_tag",
    }
)
_EXPECTED_TAG_PARAM_NAMES = frozenset(
    {
        "expected_tag",
        "expected_mac",
        "expected_sig",
        "expected_signature",
        "server_tag",
        "expected",
    }
)
_FN_HEADER_RE = re.compile(r"\bfn\s+([A-Za-z_]\w*)")
_PARAM_IDENT_RE = re.compile(r"(?:mut\s+|ref\s+)*([A-Za-z_]\w*)\s*:")


def _extract_fn_param_names(masked_lines: List[str], start_line: int, fn_name: str) -> Tuple[str, ...]:
    """Extract parameter identifier names for `fn_name` starting near 1-based `start_line`."""
    window = "\n".join(masked_lines[max(0, start_line - 1) : min(len(masked_lines), start_line + 12)])
    fn_match = None
    for m in _FN_HEADER_RE.finditer(window):
        if m.group(1) == fn_name:
            fn_match = m
            break
    if fn_match is None:
        return ()

    pos = fn_match.end()
    n = len(window)
    while pos < n and window[pos].isspace():
        pos += 1
    if pos < n and window[pos] == "<":
        angle_depth = 0
        while pos < n:
            if window[pos] == "<":
                angle_depth += 1
            elif window[pos] == ">":
                angle_depth -= 1
                if angle_depth == 0:
                    pos += 1
                    break
            pos += 1
    while pos < n and window[pos].isspace():
        pos += 1
    if pos >= n or window[pos] != "(":
        return ()

    close_idx = find_matching_paren_end(window, pos)
    if close_idx is None or close_idx <= pos + 1:
        return ()
    params_raw = window[pos + 1 : close_idx - 1]
    names: List[str] = []
    for part in split_top_level_commas(params_raw):
        stripped = part.strip()
        if not stripped or stripped in ("self", "&self", "&mut self", "mut self"):
            continue
        m_ident = _PARAM_IDENT_RE.match(stripped)
        if m_ident:
            names.append(m_ident.group(1))
    return tuple(names)


def verify_normalize_path_code_guard(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = True,
) -> None:
    """Reject the buggy `split('/').filter(|s| !s.is_empty())` pattern in `normalize_path`
    (which collapses `\"//\"` to `\"\"` instead of `\"/\"`)."""
    if "normalize_path" not in raw_code or "split" not in raw_code:
        return
    sym_idx = symbol_index_via_audit(raw_code)
    if not sym_idx.parse_ok:
        return
    raw_lines = raw_code.splitlines()
    for fn in sym_idx.functions:
        if fn.name != "normalize_path" or fn.is_test or (skip_cfg_test and fn.in_cfg_test):
            continue
        if not fn.has_body:
            continue
        fn_raw = "\n".join(raw_lines[max(0, fn.start_line - 1) : min(len(raw_lines), fn.end_line)])
        fn_no_comments = strip_line_comments(fn_raw)
        if _BUGGY_NORMALIZE_SPLIT_FILTER_RE.search(fn_no_comments):
            errors.append(
                f"{loc}: level08-normalize-path lint: `normalize_path` uses buggy "
                "`split('/').filter(|s| !s.is_empty())` which collapses `\"//\"` to `\"\"`; "
                "collapse consecutive slashes while preserving root `\"/\"`"
            )


def verify_vfmadd231ps_accuracy_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Ensure Level 8.4 never claims plain `acc[i] += x[i] * y[i]` auto-emits `vfmadd231ps`
    without `mul_add` + `+fma`."""
    rel_posix = (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))
    if rel_posix != _L08_04_REL:
        return
    if not _VFMADD_RE.search(text):
        return

    if "mul_add" not in text or "+fma" not in text:
        errors.append(
            f"{rel_posix}: level08-vfmadd231ps lint: lesson references `vfmadd231ps` without "
            "explaining that both `mul_add` and `+fma` are required (plain `acc[i] += x[i] * y[i]` "
            "emits `vmulps`+`vaddps`, not `vfmadd231ps`)"
        )

    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for line_no, line in parsed.non_fenced_lines:
        if not _VFMADD_RE.search(line):
            continue
        if _VFMADD_NEGATION_RE.search(line):
            continue
        has_plain_acc = bool(_PLAIN_ACC_MUL_RE.search(line))
        has_auto_claim = bool(_VFMADD_AUTO_EMIT_CLAIM_RE.search(line))
        if (has_plain_acc or has_auto_claim) and ("mul_add" not in line or "+fma" not in line):
            errors.append(
                f"{rel_posix}:{line_no}: level08-vfmadd231ps lint: line inaccurately claims "
                "plain `acc[i] += x[i] * y[i]` auto-emits `vfmadd231ps`; state explicitly that "
                "`mul_add` + `+fma` are required for `vfmadd231ps`"
            )


def verify_logical_blindness_code_guard(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = True,
) -> None:
    """Reject any non-test auth verifier function accepting BOTH a caller-supplied `tag` and
    caller-supplied `expected_tag` (Logical Blindness)."""
    if not raw_code or "expected" not in raw_code:
        return
    sym_idx = symbol_index_via_audit(raw_code)
    if not sym_idx.parse_ok:
        return
    masked_lines = lex_rust2024_via_audit(raw_code).masked_code.splitlines()
    for fn in sym_idx.functions:
        if fn.is_test or (skip_cfg_test and fn.in_cfg_test):
            continue
        param_names = _extract_fn_param_names(masked_lines, fn.start_line, fn.name)
        lowered = {p.lower() for p in param_names}
        if (lowered & _CALLER_TAG_PARAM_NAMES) and (lowered & _EXPECTED_TAG_PARAM_NAMES):
            errors.append(
                f"{loc}: level12-logical-blindness lint: `fn {fn.name}` accepts both a "
                "caller-supplied tag and caller-supplied `expected_tag` (Logical Blindness); "
                "store the expected secret/key internally on a server-owned verifier struct "
                "(e.g., `ServerGate::verify(&self, tag)` or `HandshakeVerifier`)"
            )


def verify_level12_sealed_handshake_markdown_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure Lesson 12.4 retains the `Authenticated` state and `try_authenticate` transition."""
    rel_posix = (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))
    if rel_posix != _L12_04_REL:
        return
    if "Authenticated" not in text:
        errors.append(
            f"{rel_posix}: level12-handshake-regression lint: missing `Authenticated` state "
            "in Lesson 12.4 proof-oriented invariant design"
        )
    if "try_authenticate" not in text:
        errors.append(
            f"{rel_posix}: level12-handshake-regression lint: missing `try_authenticate` "
            "transition in Lesson 12.4 proof-oriented invariant design"
        )


def verify_level12_capstone_solution_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Ensure Lesson 12.5 `<details>` capstone solution enforces sealed typestate invariants."""
    rel_posix = (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))
    if rel_posix != _L12_05_REL:
        return
    match = _CAPSTONE_SOLUTION_DETAILS_RE.search(text)
    if match is None:
        errors.append(
            f"{rel_posix}: level12-capstone-solution lint: missing `<details>` capstone "
            "solution (`الحل المقترح`) in Lesson 12.5"
        )
        return
    details_start_line = text[: match.start(1)].count("\n") + 1
    details_end_line = text[: match.end(1)].count("\n") + 1
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    rust_blocks = [
        b.body
        for b in parsed.rust_blocks
        if details_start_line <= b.line_no <= details_end_line
    ]
    solution_rust = "\n".join(rust_blocks)
    if not _CAPSTONE_MOD_GATE_RE.search(solution_rust):
        errors.append(
            f"{rel_posix}: level12-capstone-solution lint: `<details>` solution must define "
            "`mod capstone_gate`"
        )
    if "#![forbid(unsafe_code)]" not in solution_rust:
        errors.append(
            f"{rel_posix}: level12-capstone-solution lint: `<details>` solution must include "
            "`#![forbid(unsafe_code)]`"
        )
    if not MOD_SEALED_RE.search(solution_rust):
        errors.append(
            f"{rel_posix}: level12-capstone-solution lint: `<details>` solution must define "
            "`mod sealed` for its typestate trait"
        )
    if "PhantomData" not in solution_rust:
        errors.append(
            f"{rel_posix}: level12-capstone-solution lint: `<details>` solution must use "
            "`PhantomData` in `Order<S>`"
        )
    if "SettlementCore" not in solution_rust or not _CAPSTONE_SETTLE_AUTH_RE.search(solution_rust):
        errors.append(
            f"{rel_posix}: level12-capstone-solution lint: `SettlementCore::settle` in "
            "`<details>` solution must require an `Order<Authorized>` parameter"
        )


def _check_level12_05_capstone_block(
    masked_l12: str,
    loc: str,
    errors: List[str],
) -> None:
    """Enforce Lesson 12.5 sealed `Order`, `#[derive(ZeroizeOnDrop)]` on `ServerGate`,
    and non-tautological `verify_capstone_invariants` test."""
    has_mod_sealed = MOD_SEALED_RE.search(masked_l12) is not None
    for ord_m in _L12_05_ORDER_STRUCT_RE.finditer(masked_l12):
        generics_inner, where_tail, delim = ord_m.group(1), ord_m.group(2), ord_m.group(3)
        type_params = [
            p.strip()
            for p in split_top_level_commas(generics_inner)
            if p.strip() and not p.strip().startswith("'") and not p.strip().startswith("const ")
        ]
        has_bound = bool(type_params) and all(
            ":" in p or bool(re.search(rf"\bwhere\b[^;{{(]*\b{re.escape(p.split('=')[0].strip())}\s*:", where_tail))
            for p in type_params
        )
        if delim == "(":
            close_idx = find_matching_paren_end(masked_l12, ord_m.end() - 1)
            body = (
                masked_l12[ord_m.end() : close_idx - 1]
                if close_idx is not None and close_idx > ord_m.end()
                else ""
            )
        else:
            body = extract_brace_body(masked_l12, ord_m.end() - 1) or ""
        if "PhantomData" not in body or _L12_05_PUB_FIELD_RE.search(body) or not has_bound or not has_mod_sealed:
            errors.append(
                f"{loc}: level12-capstone-typestate lint: Lesson 12.5 `struct Order<...>` must "
                "remain sealed with `mod sealed`, a sealed trait bound (e.g., `S: State`), private "
                "fields, and `PhantomData` (never an unsealed struct or public fields)"
            )

    for sg_m in _L12_05_SERVER_GATE_STRUCT_RE.finditer(masked_l12):
        prefix_window = masked_l12[max(0, sg_m.start() - 180) : sg_m.start()]
        if not _L12_05_ZEROIZE_DERIVE_RE.search(prefix_window):
            errors.append(
                f"{loc}: level12-capstone-zeroize lint: `struct ServerGate` in Lesson 12.5 must "
                "derive `#[derive(ZeroizeOnDrop)]` to zeroize its secret key on drop"
            )

    for inv_m in _L12_05_VERIFY_INVARIANTS_FN_RE.finditer(masked_l12):
        inv_body = extract_fn_body(masked_l12, inv_m.end(), already_masked=True)
        if not inv_body:
            continue
        has_order = "Order::" in inv_body
        has_gate = "ServerGate::" in inv_body and ".verify(" in inv_body
        has_core = "SettlementCore::" in inv_body and ".settle(" in inv_body
        if not (has_order and has_gate and has_core):
            errors.append(
                f"{loc}: level12-capstone-invariants lint: `verify_capstone_invariants` must "
                "exercise real `Order::new`, `ServerGate::verify`, and `SettlementCore::settle` "
                "instead of a tautological closure"
            )


def verify_level12_slabstorage_unsafe_prose_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject any prose line in Lesson 12.5 pairing `SlabStorage` with `#![forbid(unsafe_code)]`."""
    rel = rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))
    if rel != _L12_05_REL:
        return
    if "SlabStorage" not in text or "#![forbid(unsafe_code)]" not in text:
        return
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for line_no, line in parsed.non_fenced_lines:
        if "SlabStorage" in line and "#![forbid(unsafe_code)]" in line:
            errors.append(
                f"{rel}:{line_no}: level12-slabstorage-unsafe-prose lint: Lesson 12.5 prose "
                "must not claim `SlabStorage` runs under `#![forbid(unsafe_code)]`; state that "
                "the crate root uses `#![deny(unsafe_code)]`, other modules use "
                "`#[forbid(unsafe_code)]`, and `slot_pool` isolates `SlabStorage` under Miri"
            )


def verify_level08_level12_markdown_regression_guards(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Run all Level 8 & Level 12 Markdown anti-regression guards on a single lesson file."""
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    rel_posix = rel.as_posix()
    verify_vfmadd231ps_accuracy_guard(file_path, text, repo_root, errors, doc=doc)
    verify_level12_sealed_handshake_markdown_guard(file_path, text, repo_root, errors)
    verify_level12_capstone_solution_guard(file_path, text, repo_root, errors, doc=doc)
    verify_level12_slabstorage_unsafe_prose_guard(file_path, text, repo_root, errors, rel_posix=rel_posix, doc=doc)

    is_l12 = bool(rel.parts) and rel.parts[0] == _L12_DIR
    is_l12_05 = rel_posix == _L12_05_REL
    need_norm = "normalize_path" in text
    need_lb = is_l12 and ("expected" in text)
    if not need_norm and not need_lb and not is_l12_05:
        return

    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for block in parsed.rust_blocks:
        expectation, _ = classify_block(block)
        if expectation != "positive" or is_vulnerable_demo_block(block):
            continue
        loc = f"{rel_posix}:{block.line_no}"
        if need_norm:
            verify_normalize_path_code_guard(block.body, loc, errors, skip_cfg_test=True)
        if need_lb:
            verify_logical_blindness_code_guard(block.body, loc, errors, skip_cfg_test=True)
        if is_l12_05:
            masked_l12 = lex_rust2024_via_audit(block.body).masked_code
            _check_level12_05_capstone_block(masked_l12, loc, errors)
            if _L12_05_CALLER_KEY_PARAM_RE.search(masked_l12):
                errors.append(
                    f"{loc}: level12-capstone-crypto lint: Lesson 12.5 verifier must not "
                    "accept a caller-supplied `key`/`secret` parameter; store the key inside "
                    "a server-owned verifier struct"
                )
            if _L12_05_XOR_TOY_MAC_RE.search(masked_l12):
                errors.append(
                    f"{loc}: level12-capstone-crypto lint: Lesson 12.5 must not use a toy "
                    "XOR MAC (`key[0] ^ seq as u8`); use `hmac` / `secret-primitives` keyed MAC"
                )


def verify_level08_level12_repo_regression_guards(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Run repo-wide Level 8 & Level 12 anti-regression guards on companion crates."""
    l08_src = repo_root / "examples" / "level-08-performance" / "src"
    if snapshot_is_dir(l08_src):
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(l08_src, repo_root):
            if rs_file.name.endswith(("_tests.rs", "_test.rs")):
                continue
            rel_posix = _rel_rs_file
            verify_normalize_path_code_guard(
                snapshot_read_text(rs_file), rel_posix, errors, skip_cfg_test=True
            )

    for src_rel in (
        "examples/level-12-verification/src",
        "exercises/ex-12-invariants/src",
    ):
        src_dir = repo_root / src_rel
        if not snapshot_is_dir(src_dir):
            continue
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(src_dir, repo_root):
            if rs_file.name.endswith(("_tests.rs", "_test.rs")):
                continue
            rel_posix = _rel_rs_file
            verify_logical_blindness_code_guard(
                snapshot_read_text(rs_file), rel_posix, errors, skip_cfg_test=True
            )

    l12_crate_dir = repo_root / "examples" / "level-12-verification"
    if not snapshot_is_dir(l12_crate_dir):
        return
    handshake_rs = repo_root / _L12_HANDSHAKE_RS_REL
    if not snapshot_is_file(handshake_rs):
        errors.append(
            f"{_L12_HANDSHAKE_RS_REL}: level12-handshake-regression lint: required sealed "
            "handshake reference file is missing"
        )
        return
    hs_idx = symbol_index_via_audit(snapshot_read_text(handshake_rs))
    has_auth_struct = any(
        s.name == "Authenticated" and not s.in_cfg_test for s in hs_idx.structs
    )
    has_try_auth_fn = any(
        fn.name == "try_authenticate" and not fn.in_cfg_test and not fn.is_test
        for fn in hs_idx.functions
    )
    if not has_auth_struct:
        errors.append(
            f"{_L12_HANDSHAKE_RS_REL}: level12-handshake-regression lint: missing "
            "`pub struct Authenticated` state in sealed handshake reference"
        )
    if not has_try_auth_fn:
        errors.append(
            f"{_L12_HANDSHAKE_RS_REL}: level12-handshake-regression lint: missing "
            "`try_authenticate` transition in sealed handshake reference"
        )
