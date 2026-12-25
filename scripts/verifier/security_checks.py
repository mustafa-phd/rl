"""Security, typestate, unsafe governance, and ex-guard-audit checks."""

from __future__ import annotations

import argparse
import ast
import bisect
import concurrent.futures
import dataclasses
import difflib
import functools
import hashlib
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unicodedata
import urllib.parse
import weakref
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.parsers import (  # noqa: E402
    CargoWorkspaceResolver,
    FeatureActivation,
    YamlParseError,
    collect_all_declared_dep_extra_features,
    expand_feature_activations,
    extract_markdown_http_link_urls,
    is_rust_fence_info,
    parse_fence_info_tokens,
    parse_yaml_workflow,
)
from verifier.rust_audit import (  # noqa: E402
    RustSymbolIndex,
    audit_ast_checks_via_audit,
    crate_id_for_rs_path,
    get_cfg_test_spans_via_audit,
    get_rust_crate_attrs,
    get_rust_symbol_index,
    lex_rust2024_via_audit,
    resolve_ex_guard_audit_bin,
    run_ex_guard_audit_files,
    strip_cfg_test_via_audit,
    symbol_index_via_audit,
)
from verifier.snapshot import (  # noqa: E402
    RepoSnapshot,
    get_active_snapshot,
    snapshot_iter_manifests,
    snapshot_iter_rs_files,
    snapshot_iter_sh_files,
    snapshot_read_text,
    snapshot_rel_posix,
    use_snapshot,
)
from verifier.core import (  # noqa: E402
    ALLOWED_UNSAFE_CRATES,
    CANONICAL_PORT_REJECTION_VECTORS,
    CHECKED_ARITH_OPTION_ORD_RE,
    CT_EQ_HELPER_NAME_RE,
    CodeBlock,
    EX05_ALG_NONE_WHITESPACE_VECTORS,
    EX05_JWKS_COOLDOWN_VECTORS,
    EX05_OIDC_AZP_TEMPORAL_VECTORS,
    EX09_TOKEN_LIFETIME_VECTORS,
    EX10_NOSTD_PARITY_VECTORS,
    EX11_HARDENING_PARITY_VECTORS,
    EXTERNAL_HEADER_SERDE_RE,
    FORBID_UNSAFE_CODE_RE,
    GRAPHQL_RECURSIVE_DFS_RE,
    GRAPHQL_VALIDATE_FRAGMENT_GRAPH_RE,
    JWT_CASE_SENSITIVE_TYP_RE,
    JWT_LEEWAY_ASSIGN_RE,
    RUST2024_LEGACY_ADDR_OF_MACRO_RE,
    JWT_LIFETIME_BOUND_GUARD_RE,
    JWT_NBF_EXP_WINDOW_GUARD_RE,
    JWT_VALIDATE_NBF_RE,
    JWT_VALIDATION_NEW_RE,
    MAX_JWT_LEEWAY_SECS,
    PASETORS_IMPLICIT_ASSERTION_RE,
    RETENTION_LEEWAY_FN_RE,
    REVOCATION_STORE_TRAIT_RE,
    SECURITY_DRIFT_LINT_ALLOW_FILE_RE,
    SECURITY_DRIFT_LINT_ALLOW_RE,
    SERDE_DERIVE_RE,
    TYPESTATE_LINT_ALLOW_FILE_RE,
    TYPESTATE_LINT_ALLOW_RE,
    WEBHOOK_MAC_CALL_RE,
    WEBHOOK_MAC_UPDATE_CALL_RE,
    WEBHOOK_NONCE_IDENT_RE,
    WEBHOOK_NONCE_PARAM_RE,
    _WAVE2_STATE_BOUND_RE,
    _collect_rust_literal_ranges,
    _enclosing_non_sealed_mod,
    _extract_brace_body,
    _extract_brace_span,
    _extract_fn_body_spans,
    _extract_fn_decl_and_body_spans,
    _extract_phantom_data_inners,
    _find_matching_angle,
    _find_matching_brace,
    _find_matching_paren_end,
    _find_mod_spans,
    _has_test_attribute,
    _is_fence_close,
    _mask_rust_literals,
    _mask_rust_strings_and_comments,
    _mask_spans,
    _parse_fence_open,
    _parse_workspace_members,
    _skip_balanced_delims,
    _split_top_level_commas,
    classify_block,
    collect_markdown_files,
    extract_fenced_blocks,
    should_skip_block,
    strip_line_comments,
)



def _verify_typestate_code(
    code: str,
    loc: str,
    errors: List[str],
    *,
    require_inline_mod: bool = True,
    check_sealed_unit_markers: bool = False,
    crate_id: Optional[str] = None,
    crate_siblings: Optional[Sequence[Tuple[str, str]]] = None,
    repo_root: Optional[pathlib.Path] = None,
) -> None:
    """Shared typestate hardening checks for lesson Rust blocks and workspace `.rs` files."""
    findings = audit_ast_checks_via_audit(
        code,
        ["typestate"],
        require_inline_mod=require_inline_mod,
        check_sealed_unit_markers=check_sealed_unit_markers,
        repo_root=repo_root,
        crate_id=crate_id,
        crate_siblings=crate_siblings,
    )
    for finding in findings:
        detail = str(finding.get("detail", ""))
        if detail:
            errors.append(f"{loc}: {detail}")



def verify_typestate_compliance(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce typestate hardening rules on non-skipped lesson Rust blocks.

    Checks generic PhantomData typestate structs and non-generic affine
    struct-to-struct typestate transitions for:
      - Encapsulation inside a `mod` boundary (no top-level state structs).
      - Private struct fields (no `pub` fields on typestate structs).
      - `PhantomData<fn() -> ...>` (or `fn(...) -> ...`) instead of bare `PhantomData<S>`.
      - `mod sealed` and a trait-bounded state parameter for generic typestates.
      - Private-field zero-byte tuple markers (`pub struct Name(());`) instead of
        publicly constructible marker structs (`pub struct Name;`, `pub struct Name {}`,
        `pub struct Name();`, `pub struct Name(pub ());`) for `sealed::Sealed` /
        `private::Sealed` typestate markers.

    Intentional vulnerability or variance anti-pattern demos can opt out with
    `// typestate-lint: allow`. Blocks tagged with `compile_fail` (which
    intentionally demonstrate invalid typestate usage rejected by `rustc`) are
    skipped automatically.
    """
    if TYPESTATE_LINT_ALLOW_RE.search(block.body):
        return
    if "compile_fail" in {tok.lower() for tok in block.info_tokens}:
        return

    rel = block.file_path.relative_to(repo_root)
    loc = f"{rel}:{block.line_no}"
    _verify_typestate_code(
        block.body,
        loc,
        errors,
        require_inline_mod=True,
        check_sealed_unit_markers=True,
    )



_SNAPSHOT_CRATE_TYPESTATE_SOURCES_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[str, Tuple[Tuple[str, str], ...]]]" = (
    weakref.WeakKeyDictionary()
)


def _collect_crate_typestate_siblings(
    rs_file: pathlib.Path,
    crate_id: str,
    repo_root: pathlib.Path,
) -> List[Tuple[str, str]]:
    """Collect sibling `.rs` sources in the same crate for standalone/filtered typestate audits."""
    snap = get_active_snapshot(repo_root)
    if snap is not None:
        crate_cache = _SNAPSHOT_CRATE_TYPESTATE_SOURCES_CACHE.setdefault(snap, {})
        crate_entries = crate_cache.get(crate_id)
        if crate_entries is None:
            crate_src = snap.resolved_root / crate_id / "src"
            if not crate_src.is_dir():
                crate_entries = ()
            else:
                built: List[Tuple[str, str]] = []
                for sib in snap.rs_files_under(crate_src):
                    rel_sib = snap._rel_posix(sib) or sib.name
                    built.append((rel_sib, snapshot_read_text(sib)))
                crate_entries = tuple(built)
            crate_cache[crate_id] = crate_entries
        if not crate_entries:
            return []
        target_rel = snap._rel_posix(rs_file)
        return [
            (rel_sib, text)
            for rel_sib, text in crate_entries
            if rel_sib != target_rel
        ]

    crate_src = repo_root / crate_id / "src"
    if not crate_src.is_dir():
        return []
    resolved_target = rs_file.resolve()
    siblings: List[Tuple[str, str]] = []
    for sib in snapshot_iter_rs_files(crate_src):
        if sib.resolve() == resolved_target:
            continue
        try:
            rel_sib = sib.relative_to(repo_root).as_posix()
        except ValueError:
            rel_sib = sib.name
        siblings.append((rel_sib, snapshot_read_text(sib)))
    return siblings


def verify_rust_file_typestate_compliance(
    rs_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce typestate hardening rules on workspace `.rs` files in `examples/` and `exercises/`.

    Treats each crate `.rs` file as an existing module boundary while enforcing
    private fields, `PhantomData<fn() -> ...>`, `mod sealed` state trait
    bounds, and private-field zero-byte tuple markers (`pub struct Name(());`)
    for sealed typestate markers. Preserves exemptions for `tests/ui/`
    fixtures, `compile_fail` doctests, `// typestate-lint: allow`, and
    `// typestate-lint: allow-file`.
    """
    rel_posix = snapshot_rel_posix(rs_file, repo_root)
    rel_parts = rel_posix.split("/")
    if "tests" in rel_parts and "ui" in rel_parts:
        return
    if TYPESTATE_LINT_ALLOW_FILE_RE.search(text):
        return
    filtered_raw = _strip_rust_file_exemptions(text, allow_re=TYPESTATE_LINT_ALLOW_RE)
    cid = crate_id_for_rs_path(rs_file, repo_root)
    siblings: Optional[List[Tuple[str, str]]] = None
    if cid is not None and (get_active_snapshot(repo_root) is None or filtered_raw != text):
        siblings = _collect_crate_typestate_siblings(rs_file, cid, repo_root)
    _verify_typestate_code(
        filtered_raw,
        rel_posix,
        errors,
        require_inline_mod=False,
        check_sealed_unit_markers=True,
        crate_id=cid,
        crate_siblings=siblings,
        repo_root=repo_root,
    )



def _check_jwt_validation_scope(
    scope_code: str,
    loc: str,
    errors: List[str],
    fn_name: Optional[str] = None,
) -> None:
    """Validate JWT `Validation::new` guardrails within a single function or top-level scope."""
    scope_suffix = f" (in `fn {fn_name}`)" if fn_name else ""
    leeway_matches = list(JWT_LEEWAY_ASSIGN_RE.finditer(scope_code))
    if not leeway_matches:
        errors.append(
            f"{loc}: security-drift lint{scope_suffix}: Validation::new(...) must explicitly set "
            f"`.leeway = <secs>` capped at <= {MAX_JWT_LEEWAY_SECS}s "
            "(jsonwebtoken defaults to 60s)"
        )
    else:
        for lm in leeway_matches:
            leeway_val = int(lm.group(1).replace("_", ""))
            if leeway_val > MAX_JWT_LEEWAY_SECS:
                errors.append(
                    f"{loc}: security-drift lint{scope_suffix}: Validation::new(...) sets "
                    f"`.leeway = {leeway_val}` which exceeds the {MAX_JWT_LEEWAY_SECS}s cap"
                )
    if not JWT_VALIDATE_NBF_RE.search(scope_code):
        errors.append(
            f"{loc}: security-drift lint{scope_suffix}: Validation::new(...) must enable "
            "`.validate_nbf = true`"
        )
    if not JWT_NBF_EXP_WINDOW_GUARD_RE.search(scope_code):
        errors.append(
            f"{loc}: security-drift lint{scope_suffix}: Validation::new(...) must reject inverted or empty "
            "`nbf >= exp` windows (e.g., `if data.claims.nbf >= data.claims.exp`, "
            "`exp <= nbf`, or `validate_jwt_temporal_claims`)"
        )
    if not JWT_LIFETIME_BOUND_GUARD_RE.search(scope_code):
        errors.append(
            f"{loc}: security-drift lint{scope_suffix}: Validation::new(...) must enforce a bounded token "
            "lifetime check (e.g., `exp.saturating_sub(iat) > ...`, `exp.saturating_sub(now) > ...`, "
            "`exp - iat > ...`, or `validate_jwt_temporal_claims`)"
        )



def _extract_paren_args(code: str, open_paren_idx: int) -> Optional[str]:
    """Return the substring inside balanced parentheses starting at `open_paren_idx`."""
    if open_paren_idx >= len(code) or code[open_paren_idx] != "(":
        return None
    depth = 0
    for idx in range(open_paren_idx, len(code)):
        ch = code[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return code[open_paren_idx + 1 : idx]
    return None



def _find_fn_params_open_paren(sig: str) -> int:
    """Locate the `(` starting a function's parameter list, skipping balanced `<...>` generics."""
    masked = lex_rust2024_via_audit(sig).masked_code
    n = len(masked)
    scan = 0
    angle_depth = 0
    paren_depth = 0
    bracket_depth = 0
    while scan < n:
        ch = masked[scan]
        if ch == "(":
            if angle_depth == 0 and paren_depth == 0 and bracket_depth == 0:
                return scan
            paren_depth += 1
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]" and bracket_depth > 0:
            bracket_depth -= 1
        elif ch == "<" and paren_depth == 0 and bracket_depth == 0:
            angle_depth += 1
        elif ch == ">" and paren_depth == 0 and bracket_depth == 0:
            if scan > 0 and sig[scan - 1] == "-":
                pass
            elif angle_depth > 0:
                angle_depth -= 1
        scan += 1
    return -1



def _verify_webhook_nonce_mac_binding(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject positive `fn verify_webhook` accepting `nonce` when its MAC call omits `nonce`."""
    if "verify_webhook" not in code:
        return
    for fn_name, decl_start, body_start, body_end in _extract_fn_decl_and_body_spans(code):
        if fn_name != "verify_webhook":
            continue
        sig = code[decl_start:body_start]
        open_paren = _find_fn_params_open_paren(sig)
        if open_paren == -1:
            continue
        params = _extract_paren_args(sig, open_paren)
        if not params or not WEBHOOK_NONCE_PARAM_RE.search(params):
            continue

        fn_body = _mask_rust_literals(code[body_start:body_end])
        mac_calls = list(WEBHOOK_MAC_CALL_RE.finditer(fn_body))
        if mac_calls:
            for cm in mac_calls:
                args = _extract_paren_args(fn_body, cm.end() - 1)
                if args is not None and not WEBHOOK_NONCE_IDENT_RE.search(args):
                    errors.append(
                        f"{loc}: security-drift lint: `verify_webhook` accepts `nonce` but "
                        f"MAC call `{cm.group(1)}(...)` omits `nonce`; bind length-prefixed "
                        "`nonce` into the authenticated MAC input"
                    )
                    break
            continue

        update_calls = list(WEBHOOK_MAC_UPDATE_CALL_RE.finditer(fn_body))
        if update_calls:
            passed_nonce = False
            for um in update_calls:
                args = _extract_paren_args(fn_body, um.end() - 1)
                if args is not None and WEBHOOK_NONCE_IDENT_RE.search(args):
                    passed_nonce = True
                    break
            if not passed_nonce:
                errors.append(
                    f"{loc}: security-drift lint: `verify_webhook` accepts `nonce` but "
                    "its MAC `.update(...)` calls omit `nonce`; bind length-prefixed "
                    "`nonce` into the authenticated MAC input"
                )



def _verify_security_drift_code(
    raw_text: str,
    code: str,
    loc: str,
    errors: List[str],
    *,
    check_external_serde: bool = False,
) -> None:
    """Shared security-drift guardrail checks for Markdown Rust blocks and `.rs` files."""
    val_matches = list(JWT_VALIDATION_NEW_RE.finditer(code))
    if val_matches:
        fn_spans = _extract_fn_body_spans(code)
        checked_fn_spans: Set[Tuple[int, int]] = set()
        has_top_level_validation = False
        for vm in val_matches:
            enclosing = [
                span for span in fn_spans if span[1] <= vm.start() < span[2]
            ]
            if enclosing:
                innermost = min(enclosing, key=lambda s: s[2] - s[1])
                f_name, f_start, f_end = innermost
                span_key = (f_start, f_end)
                if span_key not in checked_fn_spans:
                    checked_fn_spans.add(span_key)
                    child_spans = [
                        (c_start - f_start, c_end - f_start)
                        for _, c_start, c_end in fn_spans
                        if f_start < c_start and c_end <= f_end
                    ]
                    scope_code = _mask_spans(code[f_start:f_end], child_spans)
                    _check_jwt_validation_scope(
                        scope_code,
                        loc,
                        errors,
                        fn_name=f_name,
                    )
            else:
                has_top_level_validation = True

        if has_top_level_validation:
            # Mask out function bodies so compliant functions cannot satisfy bare top-level snippets.
            top_level_code = _mask_spans(
                code, [(start, end) for _, start, end in fn_spans]
            )
            _check_jwt_validation_scope(top_level_code, loc, errors, fn_name=None)

    if JWT_CASE_SENSITIVE_TYP_RE.search(strip_line_comments(raw_text)):
        errors.append(
            f'{loc}: security-drift lint: header.typ must not be compared case-sensitively '
            'against "at+jwt"; normalize optional "application/" prefix and compare with '
            "`eq_ignore_ascii_case`"
        )

    if GRAPHQL_VALIDATE_FRAGMENT_GRAPH_RE.search(code) and GRAPHQL_RECURSIVE_DFS_RE.search(code):
        errors.append(
            f"{loc}: security-drift lint: `validate_fragment_graph` must not define recursive "
            "`fn dfs(...)`; use an explicit heap `Vec` stack with Enter/Exit frames"
        )

    if CHECKED_ARITH_OPTION_ORD_RE.search(raw_text):
        errors.append(
            f"{loc}: security-drift lint: checked arithmetic (`checked_mul`/`checked_add`/"
            "`checked_sub`) must not be compared with `<` or `<=` against `Some(...)` "
            "(`None < Some(_)` passes on overflow); use `.is_some_and(|v| v <= ...)` instead"
        )

    if PASETORS_IMPLICIT_ASSERTION_RE.search(code):
        errors.append(
            f"{loc}: security-drift lint: `pasetors::ImplicitAssertion` does not exist in "
            "`pasetors` 0.7; pass `Option<&[u8]>` (e.g., `Some(tenant_id.as_bytes())`) directly"
        )

    if check_external_serde:
        first_nonempty = next((line.strip() for line in raw_text.splitlines() if line.strip()), "")
        if (
            first_nonempty.startswith("// [خارجي:")
            and SERDE_DERIVE_RE.search(code)
            and not EXTERNAL_HEADER_SERDE_RE.search(first_nonempty)
        ):
            errors.append(
                f"{loc}: security-drift lint: skipped external block derives `serde::Deserialize`/"
                "`serde::Serialize` but omits `serde` from its `// [خارجي: ...]` crate header"
            )

    for tm in REVOCATION_STORE_TRAIT_RE.finditer(code):
        body = _extract_brace_body(code, tm.end() - 1)
        if body is not None and not RETENTION_LEEWAY_FN_RE.search(body):
            errors.append(
                f"{loc}: security-drift lint: `trait RevocationStore` must declare "
                "`fn retention_leeway_secs(&self) -> u64` to enforce fail-closed leeway checks"
            )

    verify_jwt_claims_guardrails(raw_text, loc, errors)
    _verify_webhook_nonce_mac_binding(code, loc, errors)



_CT_HELPER_SUBSTRINGS: Tuple[str, ...] = (
    "ct_eq",
    "constant_time_eq",
    "verify_pinned_fingerprint",
    "ct_select",
    "ct_swap",
    "ct_lookup",
    "array_index_mask_nospec",
)

_CT_EQ_HELPER_SUBSTRINGS: Tuple[str, ...] = (
    "ct_eq",
    "constant_time_eq",
    "verify_pinned_fingerprint",
)


def verify_constant_time_helper_guardrails(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject positive Rust code defining `ct_eq*`/`constant_time_eq` or `ct_select*`/`ct_swap*` without `black_box` or `subtle`."""
    if not any(tok in code for tok in _CT_HELPER_SUBSTRINGS):
        return
    for finding in audit_ast_checks_via_audit(code, ["ct_helpers"]):
        detail = str(finding.get("detail", ""))
        if detail:
            errors.append(f"{loc}: {detail}")



def verify_duplicate_ct_eq_definitions(
    file_path: pathlib.Path,
    rust_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject Markdown lessons defining `ct_eq*`/`constant_time_eq` more than once across positive Rust blocks."""
    definitions: List[Tuple[str, int]] = []
    for block in rust_blocks:
        if ("// ❌" in block.body) or ("compile_fail" in block.info_tokens):
            continue
        code = strip_line_comments(block.body)
        if not any(tok in code for tok in _CT_EQ_HELPER_SUBSTRINGS):
            continue
        literal_ranges = _collect_rust_literal_ranges(code)
        for fn_name, decl_start, _start, _end in _extract_fn_decl_and_body_spans(code):
            if _has_test_attribute(code, decl_start, literal_ranges):
                continue
            if CT_EQ_HELPER_NAME_RE.match(fn_name):
                definitions.append((fn_name, block.line_no))
    if len(definitions) > 1:
        rel = file_path.relative_to(repo_root)
        locs = ", ".join(f"`fn {name}` (line {line_no})" for name, line_no in definitions)
        errors.append(
            f"{rel}: security-drift lint: Markdown lesson defines constant-time equality helper "
            f"{len(definitions)} times across positive Rust blocks ({locs}); keep at most one "
            "definition per lesson and cross-reference Lesson 9.2"
        )



def _find_async_fn_body_open_brace(masked: str, start_idx: int) -> Optional[int]:
    """Scan past an `async fn` signature in masked Rust source and return its `{` index."""
    n = len(masked)
    pos = start_idx
    paren_depth = 0
    bracket_depth = 0
    angle_depth = 0
    while pos < n:
        ch = masked[pos]
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif ch == "<" and paren_depth == 0 and bracket_depth == 0:
            angle_depth += 1
        elif ch == ">" and paren_depth == 0 and bracket_depth == 0:
            if pos > 0 and masked[pos - 1] == "-":
                # `->` return type arrow, not closing generic angle bracket.
                pass
            else:
                angle_depth = max(0, angle_depth - 1)
        elif paren_depth == 0 and bracket_depth == 0 and angle_depth == 0:
            if ch == "{":
                return pos
            if ch == ";":
                return None
        pos += 1
    return None



def _mask_cfg_test_using_audit(raw: str, masked: str) -> str:
    """Mask `#[cfg(test)]` item spans (computed from `raw` via `ex-guard-audit`) onto `masked`."""
    spans = get_cfg_test_spans_via_audit(raw)
    if not spans:
        return masked
    return _mask_spans(masked, spans)


def verify_blocking_in_async_guardrails(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Reject blocking `std::fs::*`, `std::thread::sleep`, and `std::net::Tcp*` calls inside positive `async fn` bodies."""
    if "async" not in raw_code:
        return
    for finding in audit_ast_checks_via_audit(
        raw_code,
        ["blocking_in_async"],
        skip_cfg_test=skip_cfg_test,
    ):
        detail = str(finding.get("detail", ""))
        if detail:
            errors.append(f"{loc}: {detail}")



_DRIFTED_L6_AUTH_ISSUER_NEW_RE = re.compile(r"\bAuthIssuer\s*::\s*new\s*\(")
_DRIFTED_L6_STORED_PASSKEY_LITERAL_RE = re.compile(r"\bStoredPasskey\s*\{")
_VULNERABLE_DEMO_MARKER_RE = re.compile(
    r"//\s*(?:\[(?:vulnerable|before-fix)\]|vulnerable-demo\b)",
    re.IGNORECASE,
)

_SSRF_FETCH_WEBHOOK_FN_RE = re.compile(r"\bfn\s+fetch_webhook_safely\b")
_SSRF_VALIDATE_PINNED_FN_RE = re.compile(r"\bfn\s+validate_pinned_webhook_target\b")
_SSRF_RESOLVE_CALL_RE = re.compile(r"\.\s*resolve\s*\(")
_SSRF_HTTP_CLIENT_CTX_RE = re.compile(
    r"\b(?:reqwest|Client\s*::\s*builder|ClientBuilder|SocketAddr|pinned)\b"
)
_SSRF_NUMERIC_IP_GUARD_RE = re.compile(
    r"(?:\bparse\s*::\s*<\s*(?:(?:std|core)::net::)?(?:IpAddr|Ipv4Addr|Ipv6Addr)\s*>"
    r"|\b(?:IpAddr|Ipv4Addr|Ipv6Addr)\s*::\s*from_str\b"
    r"|\bHost\s*::\s*Ipv[46]\b"
    r"|\breject_ip_literal\b)"
)
_SSRF_LEGACY_IPV4_GUARD_RE = re.compile(r"\blooks_like_legacy_numeric_ipv4\b")
_SSRF_TODO_STUB_RE = re.compile(r"\btodo\s*!")

_CVE_2026_28363_RE = re.compile(r"\bCVE-2026-28363\b")
_CLAWJACKED_RE = re.compile(r"\bClawJacked\b", re.IGNORECASE)
_CVE_2026_55075_RE = re.compile(r"\bCVE-2026-55075\b")
_CVE_55075_FALSE_DESC_RE = re.compile(
    r"(?:permissive\s+type\s+conversion|\btruthy\b|متساهل|type\s+coercion)",
    re.IGNORECASE,
)


def _is_vulnerable_demo_block(block: CodeBlock) -> bool:
    """Return True for Near-Miss (`// ❌` / `compile_fail`) or explicitly marked vulnerable demos."""
    return (
        ("// ❌" in block.body)
        or ("compile_fail" in {tok.lower() for tok in block.info_tokens})
        or bool(_VULNERABLE_DEMO_MARKER_RE.search(block.body))
        or bool(SECURITY_DRIFT_LINT_ALLOW_RE.search(block.body))
    )


def verify_ssrf_numeric_ip_pinning_guardrails(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Require explicit numeric-IP literal and legacy IPv4 validation in SSRF pinning helpers."""
    effective = strip_cfg_test_via_audit(raw_code) if skip_cfg_test else raw_code
    masked = lex_rust2024_via_audit(effective).masked_code
    has_fetch_webhook = bool(_SSRF_FETCH_WEBHOOK_FN_RE.search(masked))
    has_ssrf_resolve = bool(
        _SSRF_RESOLVE_CALL_RE.search(masked) and _SSRF_HTTP_CLIENT_CTX_RE.search(masked)
    )
    has_validate_pinned = bool(_SSRF_VALIDATE_PINNED_FN_RE.search(masked)) and not (
        loc.startswith("exercises/") and bool(_SSRF_TODO_STUB_RE.search(masked))
    )
    if not (has_fetch_webhook or has_ssrf_resolve or has_validate_pinned):
        return
    if not _SSRF_NUMERIC_IP_GUARD_RE.search(masked):
        errors.append(
            f"{loc}: security-drift lint: SSRF pinning (`fetch_webhook_safely` / "
            "`validate_pinned_webhook_target` / `.resolve(...)`) must explicitly reject or "
            "validate numeric IP literal hosts (e.g., `host.parse::<IpAddr>()` + "
            "`is_public_ip` / `validate_ip`) because numeric IP literals bypass DNS `.resolve()` pinning"
        )
    if has_validate_pinned and not _SSRF_LEGACY_IPV4_GUARD_RE.search(masked):
        errors.append(
            f"{loc}: security-drift lint: host-level SSRF pinning (`validate_pinned_webhook_target`) "
            "must also reject legacy numeric IPv4 encodings (`looks_like_legacy_numeric_ipv4`, "
            "e.g. hex `0x7f000001`, octal `0177.0.0.1`, or integer `2130706433`)"
        )


def verify_cve_factual_guardrails(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject known factual CVE misattributions across all course Markdown files."""
    rel = file_path.relative_to(repo_root).as_posix()

    m_28363 = _CVE_2026_28363_RE.search(text)
    if m_28363 and _CLAWJACKED_RE.search(text):
        line_no = text.count("\n", 0, m_28363.start()) + 1
        errors.append(
            f"{rel}:{line_no}: cve-factual lint: known CVE misattribution — do not pair "
            "`CVE-2026-28363` with `ClawJacked`"
        )

    if _CVE_2026_55075_RE.search(text):
        lines = text.splitlines()
        for idx, line in enumerate(lines):
            if not _CVE_2026_55075_RE.search(line):
                continue
            window = "\n".join(lines[max(0, idx - 1) : min(len(lines), idx + 2)])
            if _CVE_55075_FALSE_DESC_RE.search(window):
                errors.append(
                    f"{rel}:{idx + 1}: cve-factual lint: known CVE misattribution — "
                    "`CVE-2026-55075` is missing/non-boolean `email_verified` + email-based "
                    "account linking, not permissive type conversion / `truthy` string coercion"
                )
                break


def verify_security_drift_guardrails(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject known auth/JWT, GraphQL, SSRF, async blocking-I/O, and constant-time regressions in positive lesson blocks.

    Intentional negative demos tagged as near-miss blocks (`// ❌` or `compile_fail`)
    or vulnerable demos (`// [vulnerable]`) are exempt.
    """
    if _is_vulnerable_demo_block(block):
        return

    rel_posix = snapshot_rel_posix(block.file_path, repo_root)
    loc = f"{rel_posix}:{block.line_no}"
    code = strip_line_comments(block.body)
    _verify_security_drift_code(block.body, code, loc, errors, check_external_serde=True)
    verify_blocking_in_async_guardrails(block.body, loc, errors)
    verify_constant_time_helper_guardrails(block.body, loc, errors)
    verify_auth_extractor_encapsulation_guardrails(block.body, loc, errors)
    verify_session_auth_security_drift_guardrails(block.body, loc, errors)
    verify_ssrf_numeric_ip_pinning_guardrails(block.body, loc, errors)
    verify_level09_security_parity(block, repo_root, errors)
    if rel_posix.startswith("level-06-web-and-application-security/"):
        masked_l6 = _mask_rust_strings_and_comments(block.body)
        if _DRIFTED_L6_AUTH_ISSUER_NEW_RE.search(masked_l6):
            errors.append(
                f"{loc}: security-drift lint: Level 6 lesson calls drifted `AuthIssuer::new()`; "
                "use fallible `AuthIssuer::try_new()` instead"
            )
        if _DRIFTED_L6_STORED_PASSKEY_LITERAL_RE.search(masked_l6):
            errors.append(
                f"{loc}: security-drift lint: Level 6 lesson constructs `StoredPasskey {{ ... }}` "
                "via public struct literal; use `StoredPasskey::try_new(...)` instead"
            )



def _strip_rust_file_exemptions(
    text: str,
    *,
    allow_re: re.Pattern[str] = SECURITY_DRIFT_LINT_ALLOW_RE,
) -> str:
    """Remove intentional negative-test exemptions from a `.rs` file before lint scanning.

    Strips:
    - Fenced `compile_fail` doctest blocks inside `///` or `//!` doc comments.
    - Individual lines tagged with `// ❌` or matching `allow_re`.
    """
    if (
        "compile_fail" not in text
        and "// ❌" not in text
        and not allow_re.search(text)
    ):
        return text

    raw_lines = text.splitlines()
    masked_lines = lex_rust2024_via_audit(text).masked_code.splitlines()
    out_lines: List[str] = []
    stripped_any = False
    in_compile_fail_doc = False
    doc_fence_char = ""
    doc_fence_len = 0
    skip_brace_depth = 0

    for idx, line in enumerate(raw_lines):
        masked_line = masked_lines[idx] if idx < len(masked_lines) else line
        if skip_brace_depth > 0:
            stripped_any = True
            skip_brace_depth += masked_line.count("{") - masked_line.count("}")
            if skip_brace_depth < 0:
                skip_brace_depth = 0
            out_lines.append("")
            continue

        stripped = line.lstrip()
        doc_match = re.match(r"^(///|//!)(.*)$", stripped)
        if in_compile_fail_doc:
            stripped_any = True
            if doc_match:
                doc_body = doc_match.group(2)
                if _is_fence_close(doc_body, doc_fence_char, doc_fence_len):
                    in_compile_fail_doc = False
                out_lines.append("")
                continue
            in_compile_fail_doc = False

        if doc_match:
            doc_body = doc_match.group(2)
            opened = _parse_fence_open(doc_body)
            if opened is not None:
                f_char, f_len, f_info = opened
                tokens = [
                    tok.strip().lower()
                    for tok in re.split(r"[,\s]+", f_info)
                    if tok.strip()
                ]
                if "compile_fail" in tokens:
                    in_compile_fail_doc = True
                    doc_fence_char = f_char
                    doc_fence_len = f_len
                    stripped_any = True
                    out_lines.append("")
                    continue

        if "// ❌" in line or allow_re.search(line):
            stripped_any = True
            brace_delta = masked_line.count("{") - masked_line.count("}")
            if brace_delta > 0:
                skip_brace_depth = brace_delta
            out_lines.append("")
            continue

        out_lines.append(line)

    if not stripped_any:
        return text
    return "\n".join(out_lines)



_EXTRA_SECURITY_STRUCT_NAMES: frozenset[str] = frozenset(
    {
        "AuthSession",
        "PinnedWebhookTarget",
        "ScopedToken",
        "StoredPasskey",
        "TenantScoped",
    }
)

_EXTRA_AUTH_BOOL_BYPASS_FNS: frozenset[str] = frozenset(
    {
        "verify_password",
        "verify_credentials",
        "verify_totp",
        "verify_passkey",
    }
)


def verify_auth_extractor_encapsulation_guardrails(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject `pub` fields on `FromRequestParts` extractors and all public security-prefixed structs
    (`Authenticated*`, `Verified*`, `Validated*`, `Authorized*`) plus security-critical domain structs."""
    already_reported: Set[str] = set()
    for finding in audit_ast_checks_via_audit(code, ["auth_extractor"]):
        detail = str(finding.get("detail", ""))
        item_name = str(finding.get("item_name", ""))
        if detail:
            errors.append(f"{loc}: {detail}")
            if item_name:
                already_reported.add(item_name)

    sym_idx = symbol_index_via_audit(code)
    if sym_idx.parse_ok:
        for st in sym_idx.structs:
            if (
                st.in_cfg_test
                or st.name in already_reported
                or st.name not in _EXTRA_SECURITY_STRUCT_NAMES
            ):
                continue
            if any(f.visibility != "private" for f in st.fields):
                errors.append(
                    f"{loc}: security-drift lint: public security struct `{st.name}` must not "
                    "expose `pub` fields; keep inner fields private to prevent external forgery"
                )


def verify_session_auth_security_drift_guardrails(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Detect raw-bool auth/MFA/password transitions, caller-supplied expected secrets, unauthenticated caller-supplied Role arguments
    on Session constructors, and ephemeral `RefCell<Vec<String>>` audit log fields inside Session."""
    already_reported_bool_fns: Set[str] = set()
    for finding in audit_ast_checks_via_audit(code, ["session_auth"]):
        detail = str(finding.get("detail", ""))
        if detail:
            errors.append(f"{loc}: {detail}")
            if finding.get("kind") == "auth_raw_bool_transition":
                already_reported_bool_fns.add(str(finding.get("item_name", "")))

    sym_idx = symbol_index_via_audit(code)
    if sym_idx.parse_ok:
        targets = [
            fn
            for fn in sym_idx.functions
            if not fn.in_cfg_test
            and fn.name not in already_reported_bool_fns
            and (
                fn.name in _EXTRA_AUTH_BOOL_BYPASS_FNS
                or fn.name.startswith("verify_password_")
            )
        ]
        if targets:
            lex = lex_rust2024_via_audit(code)
            masked = lex.masked_code
            line_ranges = lex.line_ranges
            for fn in targets:
                start_off = (
                    line_ranges[fn.start_line - 1][0]
                    if 1 <= fn.start_line <= len(line_ranges)
                    else 0
                )
                fn_match = re.search(rf"\bfn\s+{re.escape(fn.name)}\b", masked[start_off:])
                if fn_match is None:
                    continue
                open_paren = _find_masked_params_open_paren(
                    masked, start_off + fn_match.end()
                )
                if open_paren is None:
                    continue
                params = _extract_paren_args(masked, open_paren)
                if params is not None and _PRIMITIVE_RAW_BOOL_RE.search(params):
                    errors.append(
                        f"{loc}: security-drift lint: auth/MFA transition `{fn.name}` must not "
                        "accept raw `bool` parameter; require a sealed cryptographic verifier "
                        "or capability token instead"
                    )


def verify_no_self_attesting_provenance_structs(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject `#[derive(..., Deserialize, ...)]` structs in `examples/` defining `trusted_builder`.

    Embedding the expected trusted builder identity inside an attacker-deserializable
    provenance struct allows self-attesting forgery; trusted roots must live on a
    server-pinned, non-`Deserialize` policy type (e.g., `TrustedRootPolicy`).
    """
    for finding in audit_ast_checks_via_audit(code, ["provenance"]):
        detail = str(finding.get("detail", ""))
        if detail:
            errors.append(f"{loc}: {detail}")


_APP_STATE_STRUCT_RE = re.compile(r"\bstruct\s+AppState\b")
_PUB_AUTH_KEY_FIELD_RE = re.compile(r"\bpub(?:\s*\([^)]*\))?\s+auth_key\s*:")
_FORMAT_ORDER_BY_RE = re.compile(
    r'\bformat!\s*\(\s*(?:r#*)?"\s*ORDER\s+BY\b',
    re.IGNORECASE,
)


def verify_app_state_and_order_by_guardrails(
    filtered_raw: str,
    masked_code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject `pub auth_key` fields on `AppState` structs and `format!(\"ORDER BY ...\")`
    allocations in security modules outside `#[cfg(test)]`."""
    masked_no_test = _mask_cfg_test_using_audit(filtered_raw, masked_code)

    for struct_match in _APP_STATE_STRUCT_RE.finditer(masked_no_test):
        open_brace = _find_async_fn_body_open_brace(masked_no_test, struct_match.end())
        if open_brace is None:
            continue
        body = _extract_brace_body(masked_no_test, open_brace)
        if body is None:
            continue
        if _PUB_AUTH_KEY_FIELD_RE.search(body):
            errors.append(
                f"{loc}: security-drift lint: `struct AppState` exposes `pub auth_key` directly; "
                "keep signing keys private on `AppState` and expose only non-secret read-only accessors"
            )

    is_security_module = (
        loc.startswith(
            (
                "examples/level-06-web-security/src/",
                "exercises/ex-06-web-security/src/",
            )
        )
        or "injection" in loc
        or "OrderByClause" in masked_no_test
    )
    if is_security_module:
        for fmt_match in _FORMAT_ORDER_BY_RE.finditer(filtered_raw):
            start = fmt_match.start()
            if masked_no_test[start : start + 7] == "format!":
                errors.append(
                    f"{loc}: security-drift lint: avoid heap-allocating `format!(\"ORDER BY ...\")` "
                    "in security modules; return `&'static str` from a `const fn` allowlist match instead"
                )
                break


_PRIMITIVE_RAW_BOOL_RE = re.compile(r":\s*bool\b")
_TOKEN_POLICY_STRUCT_RE = re.compile(r"\bstruct\s+JwtHeaderPolicy\b")
_TOKEN_SPLIT_FN_RE = re.compile(r"\bfn\s+split_jwt_parts\b")
_CORS_CRED_FN_RE = re.compile(
    r"\bfn\s+(validate_with_credentials|parse_with_credentials)\b"
)
_HTTPS_ISSUER_IMPL_RE = re.compile(
    r"\bimpl(?:\s*<[^>]*>)?\s+(?:[A-Za-z_]\w*::)*HttpsIssuer\b"
)
_EXPECT_CALL_RE = re.compile(r"\.\s*expect\s*\(")
_GRAPHQL_POLICY_STRUCT_RE = re.compile(r"\bstruct\s+GraphQlGuardPolicy\b")
_GRAPHQL_SANITIZE_FN_RE = re.compile(r"\bfn\s+sanitize_graphql_error\b")


def _find_masked_params_open_paren(masked: str, start_idx: int) -> Optional[int]:
    """Scan past optional `<...>` generics in masked Rust source and return the `(` index."""
    n = len(masked)
    pos = start_idx
    angle_depth = 0
    while pos < n:
        ch = masked[pos]
        if ch == "<":
            angle_depth += 1
        elif ch == ">" and angle_depth > 0:
            angle_depth -= 1
        elif angle_depth == 0:
            if ch == "(":
                return pos
            if ch in "{;":
                return None
        pos += 1
    return None


_CACHE_KEY_POLICY_STRUCT_RE = re.compile(r"\bstruct\s+CacheKeyPolicy\b")


def verify_primitive_security_policy_enums_and_issuer_guardrails(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject raw `bool` policy fields/params on the targeted primitive and Level 6 policy APIs and `.expect(` in `HttpsIssuer`."""
    is_token_src = loc.startswith("examples/token-primitives/src/")
    is_authority_src = loc.startswith("examples/authority-primitives/src/")
    is_graphql_src = loc.startswith("examples/graphql-guard-primitives/src/")
    is_level06_src = loc.startswith("examples/level-06-web-security/src/")
    if not (is_token_src or is_authority_src or is_graphql_src or is_level06_src):
        return

    non_test = strip_cfg_test_via_audit(code)

    if is_level06_src:
        for m in _CACHE_KEY_POLICY_STRUCT_RE.finditer(non_test):
            open_brace = _find_async_fn_body_open_brace(non_test, m.end())
            if open_brace is None:
                continue
            body = _extract_brace_body(non_test, open_brace)
            if body is not None and _PRIMITIVE_RAW_BOOL_RE.search(body):
                errors.append(
                    f"{loc}: security-drift lint: `struct CacheKeyPolicy` must not declare raw "
                    "`bool` policy fields; use explicit `ProxyTrust` enum instead"
                )

    if is_token_src:
        for m in _TOKEN_POLICY_STRUCT_RE.finditer(non_test):
            open_brace = _find_async_fn_body_open_brace(non_test, m.end())
            if open_brace is None:
                continue
            body = _extract_brace_body(non_test, open_brace)
            if body is not None and _PRIMITIVE_RAW_BOOL_RE.search(body):
                errors.append(
                    f"{loc}: security-drift lint: `struct JwtHeaderPolicy` must not declare raw "
                    "`bool` policy fields; use explicit `KidValidationMode` enum instead"
                )
        for m in _TOKEN_SPLIT_FN_RE.finditer(non_test):
            open_paren = _find_masked_params_open_paren(non_test, m.end())
            if open_paren is None:
                continue
            params = _extract_paren_args(non_test, open_paren)
            if params is not None and _PRIMITIVE_RAW_BOOL_RE.search(params):
                errors.append(
                    f"{loc}: security-drift lint: `fn split_jwt_parts` must not accept raw `bool` "
                    "parameters; use explicit `SignatureRequirement` enum instead"
                )

    if is_authority_src:
        for m in _CORS_CRED_FN_RE.finditer(non_test):
            fn_name = m.group(1)
            open_paren = _find_masked_params_open_paren(non_test, m.end())
            if open_paren is None:
                continue
            params = _extract_paren_args(non_test, open_paren)
            if params is not None and _PRIMITIVE_RAW_BOOL_RE.search(params):
                errors.append(
                    f"{loc}: security-drift lint: `CorsAllowOrigin::{fn_name}` must not accept "
                    "raw `bool` parameters; use explicit `CorsCredentialsMode` enum instead"
                )
        for m in _HTTPS_ISSUER_IMPL_RE.finditer(non_test):
            open_brace = _find_async_fn_body_open_brace(non_test, m.end())
            if open_brace is None:
                continue
            body = _extract_brace_body(non_test, open_brace)
            if body is not None and _EXPECT_CALL_RE.search(body):
                errors.append(
                    f"{loc}: security-drift lint: `impl HttpsIssuer` must not call `.expect(` "
                    "inside accessors; slice pre-validated cached offsets instead"
                )

    if is_graphql_src:
        for m in _GRAPHQL_POLICY_STRUCT_RE.finditer(non_test):
            open_brace = _find_async_fn_body_open_brace(non_test, m.end())
            if open_brace is None:
                continue
            body = _extract_brace_body(non_test, open_brace)
            if body is not None and _PRIMITIVE_RAW_BOOL_RE.search(body):
                errors.append(
                    f"{loc}: security-drift lint: `struct GraphQlGuardPolicy` must not declare "
                    "raw `bool` policy fields; use explicit `IntrospectionPolicy` and "
                    "`FieldSuggestionPolicy` enums instead"
                )
        for m in _GRAPHQL_SANITIZE_FN_RE.finditer(non_test):
            open_paren = _find_masked_params_open_paren(non_test, m.end())
            if open_paren is None:
                continue
            params = _extract_paren_args(non_test, open_paren)
            if params is not None and _PRIMITIVE_RAW_BOOL_RE.search(params):
                errors.append(
                    f"{loc}: security-drift lint: `fn sanitize_graphql_error` must not accept raw "
                    "`bool` parameters; use explicit `FieldSuggestionPolicy` enum instead"
                )


_PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES: Tuple[str, ...] = (
    "examples/token-primitives/src/",
    "examples/graphql-guard-primitives/src/",
    "examples/level-05-web-db/src/",
    "examples/level-06-web-security/src/",
    "examples/authority-primitives/src/",
    "examples/ttl-store/src/",
    "examples/secret-primitives/src/",
)

_PREAUTH_ERROR_ENUM_SUFFIXES: Tuple[str, ...] = ("Error", "Rejection", "Violation")


def _match_generic_arg(enum_code: str, start_idx: int, expected_arg: str) -> bool:
    """Return True if `enum_code[start_idx:]` begins with `< expected_arg >` (ignoring whitespace)."""
    n = len(enum_code)
    k = start_idx
    while k < n and enum_code[k].isspace():
        k += 1
    if k >= n or enum_code[k] != "<":
        return False
    k += 1
    while k < n and enum_code[k].isspace():
        k += 1
    if not enum_code.startswith(expected_arg, k):
        return False
    k += len(expected_arg)
    if k < n and (enum_code[k].isalnum() or enum_code[k] == "_"):
        return False
    while k < n and enum_code[k].isspace():
        k += 1
    return k < n and enum_code[k] == ">"


def _find_heap_payload_offset_in_enum(enum_code: str) -> Optional[Tuple[int, str]]:
    """Return `(offset, type_label)` of the first heap-allocated payload (`String`, `Box<str>`,
    `Cow`, `Vec<u8>`) inside an enum's variant payloads."""
    n = len(enum_code)
    idx = 0
    angle_depth = 0
    paren_depth = 0
    bracket_depth = 0
    body_open = -1
    while idx < n:
        ch = enum_code[idx]
        if ch == "(":
            paren_depth += 1
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]" and bracket_depth > 0:
            bracket_depth -= 1
        elif ch == "<" and paren_depth == 0 and bracket_depth == 0:
            angle_depth += 1
        elif ch == ">" and paren_depth == 0 and bracket_depth == 0:
            if not (idx > 0 and enum_code[idx - 1] == "-") and angle_depth > 0:
                angle_depth -= 1
        elif ch == "{" and paren_depth == 0 and bracket_depth == 0 and angle_depth == 0:
            body_open = idx
            break
        idx += 1
    if body_open == -1:
        return None

    brace_depth = 1
    paren_depth = 0
    idx = body_open + 1
    while idx < n and brace_depth > 0:
        ch = enum_code[idx]
        if ch == "{":
            brace_depth += 1
            idx += 1
        elif ch == "}":
            brace_depth -= 1
            idx += 1
        elif ch == "(":
            paren_depth += 1
            idx += 1
        elif ch == ")":
            if paren_depth > 0:
                paren_depth -= 1
            idx += 1
        elif ch.isalpha() or ch == "_":
            ident_start = idx
            idx += 1
            while idx < n and (enum_code[idx].isalnum() or enum_code[idx] == "_"):
                idx += 1
            in_variant_payload = paren_depth >= 1 or brace_depth >= 2
            if in_variant_payload:
                ident = enum_code[ident_start:idx]
                look = idx
                while look < n and enum_code[look].isspace():
                    look += 1
                is_struct_field_name = (
                    brace_depth >= 2
                    and paren_depth == 0
                    and look < n
                    and enum_code[look] == ":"
                    and not (look + 1 < n and enum_code[look + 1] == ":")
                )
                if not is_struct_field_name:
                    if ident == "String":
                        return (ident_start, "String")
                    if ident == "Cow":
                        return (ident_start, "Cow")
                    if ident == "Box" and _match_generic_arg(enum_code, idx, "str"):
                        return (ident_start, "Box<str>")
                    if ident == "Vec" and _match_generic_arg(enum_code, idx, "u8"):
                        return (ident_start, "Vec<u8>")
        else:
            idx += 1
    return None


def verify_preauth_error_zero_alloc_guardrails(
    filtered_raw: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject heap-allocated payloads (`String`, `Box<str>`, `Cow`, `Vec<u8>`) in pre-auth/untrusted-input
    `*Error`, `*Rejection`, and `*Violation` enums.

    Uses `ex-guard-audit` (`symbol_index_via_audit` + `lex_rust2024_via_audit`) so
    `#[cfg(test)]` enums, comments, string literals, and `#[error(...)]` attributes
    never produce false positives.
    """
    if not rel_posix.startswith(_PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES):
        return
    if "enum" not in filtered_raw or not any(
        tok in filtered_raw for tok in ("String", "Box", "Cow", "Vec")
    ):
        return

    sym_idx = symbol_index_via_audit(filtered_raw)
    candidate_enums = [
        en
        for en in sym_idx.enums
        if not en.in_cfg_test
        and not en.in_fn_body
        and en.name.endswith(_PREAUTH_ERROR_ENUM_SUFFIXES)
    ]
    if not candidate_enums:
        return

    lex = lex_rust2024_via_audit(filtered_raw)
    code_no_attrs = _mask_spans(lex.masked_code, lex.attr_spans)
    line_ranges = lex.line_ranges
    num_lines = len(line_ranges)

    for en in candidate_enums:
        if en.start_line < 1 or en.end_line > num_lines or en.start_line > en.end_line:
            continue
        enum_start_off = line_ranges[en.start_line - 1][0]
        enum_end_off = line_ranges[en.end_line - 1][1]
        enum_slice = code_no_attrs[enum_start_off:enum_end_off]
        hit = _find_heap_payload_offset_in_enum(enum_slice)
        if hit is not None:
            rel_hit, payload_ty = hit
            line_no = filtered_raw.count("\n", 0, enum_start_off + rel_hit) + 1
            errors.append(
                f"{rel_posix}:{line_no}: preauth-error-zero-alloc lint: pre-auth/untrusted-input "
                f"error enum `{en.name}` must not carry heap-allocated `{payload_ty}` payloads in "
                "variants; use fixed-capacity `stack_buf_primitives::InlineLabel` instead"
            )


def verify_rust_file_security_drift_guardrails(
    rs_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Run security-drift guardrails on `.rs` files under `examples/` and `exercises/`.

    Preserves deliberate negative-test exemptions: `tests/ui/` trybuild compile-fail
    fixtures, `// security-drift-lint: allow-file`, `///`/`//!` `compile_fail` doctests,
    and lines tagged with `// ❌` or `// security-drift-lint: allow`.
    """
    rel = rs_file.relative_to(repo_root)
    if "tests" in rel.parts and "ui" in rel.parts:
        return
    if SECURITY_DRIFT_LINT_ALLOW_FILE_RE.search(text):
        return
    filtered_raw = _strip_rust_file_exemptions(text)
    code = _mask_rust_strings_and_comments(filtered_raw)
    if rel.parts and rel.parts[0] in ("examples", "exercises"):
        for match in RUST2024_LEGACY_ADDR_OF_MACRO_RE.finditer(code):
            line_no = code.count("\n", 0, match.start()) + 1
            macro_name = re.sub(r"\s+", "", match.group(0))
            errors.append(
                f"{rel.as_posix()}:{line_no}: rust2024-raw-borrow lint: legacy Rust 2021 macro "
                f"`{macro_name}` is forbidden in Rust 2024 code; use `&raw const` / `&raw mut` instead"
            )
    _verify_security_drift_code(
        filtered_raw, code, rel.as_posix(), errors, check_external_serde=False
    )
    verify_constant_time_helper_guardrails(filtered_raw, rel.as_posix(), errors)
    verify_auth_extractor_encapsulation_guardrails(filtered_raw, rel.as_posix(), errors)
    verify_session_auth_security_drift_guardrails(filtered_raw, rel.as_posix(), errors)
    verify_app_state_and_order_by_guardrails(filtered_raw, code, rel.as_posix(), errors)
    if rel.parts and rel.parts[0] == "examples":
        verify_from_request_parts_raw_header_guardrails(
            filtered_raw, code, rel.as_posix(), errors
        )
        verify_no_self_attesting_provenance_structs(filtered_raw, rel.as_posix(), errors)
        verify_blocking_in_async_guardrails(
            filtered_raw, rel.as_posix(), errors, skip_cfg_test=True
        )
        verify_ssrf_numeric_ip_pinning_guardrails(
            filtered_raw, rel.as_posix(), errors, skip_cfg_test=True
        )
        if rel.as_posix().startswith("examples/level-04-tokio/src/"):
            verify_level04_tokio_no_production_panics(
                filtered_raw, code, rel.as_posix(), errors
            )
        if rel.as_posix().startswith("examples/level-12-verification/src/"):
            verify_level12_verification_no_production_expect(
                filtered_raw, code, rel.as_posix(), errors
            )
        verify_shared_primitive_deduplication(
            filtered_raw, code, rel.as_posix(), errors
        )
        verify_primitive_security_policy_enums_and_issuer_guardrails(
            code, rel.as_posix(), errors
        )
        verify_preauth_error_zero_alloc_guardrails(
            filtered_raw, rel.as_posix(), errors
        )


def verify_jwt_claims_guardrails(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject single-string `aud` (`String`, `&str`, `&'a str`, or qualified `std::string::String`) and `usize` timestamps on JWT Claims structs."""
    for finding in audit_ast_checks_via_audit(code, ["jwt"]):
        detail = str(finding.get("detail", ""))
        if detail:
            errors.append(f"{loc}: {detail}")



def _read_rs_tree_text(src_dir: pathlib.Path) -> Optional[str]:
    """Read and concatenate all `*.rs` files recursively under `src_dir`, or return None if missing/empty."""
    if not src_dir.is_dir():
        return None
    rs_files = [
        p
        for p in snapshot_iter_rs_files(src_dir)
        if p.is_file() and not any(part in ("target", ".git") for part in p.parts)
    ]
    if not rs_files:
        return None
    return "\n".join(snapshot_read_text(p) for p in rs_files)



_EX10_HARDENED_XDP_PARITY_VECTORS: Tuple[str, ...] = (
    "ETH_P_QINQ1",
    "0x9100",
    "ETH_P_ARP",
    "0x8847",
    "0x8864",
    "TCP_MIN_HLEN",
    "UDP_MIN_HLEN",
    "ICMP_MIN_HLEN",
    "ARP_MIN_HLEN",
    "PathError::ControlChar",
)


_EX10_FN_CALL_VECTORS: frozenset[str] = frozenset({"try_as_str"})

_EX10_MMIO_REQUIRED_GUARD_CALLS: Tuple[str, ...] = (
    "verify_volatile_read_write_guard",
    "verify_volatile_wait_ready_guard",
)


def _has_rust_fn_call_site(masked_code: str, fn_name: str) -> bool:
    """Return True if `masked_code` invokes `fn_name(...)` outside a `fn <fn_name>(` declaration."""
    return bool(re.search(rf"(?<!\bfn\s)\b{re.escape(fn_name)}\s*\(", masked_code))


def verify_exercise_security_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify starter exercises keep parity with hardened companion-crate security vectors.

    Scans `exercises/ex-06-web-security/src`, `exercises/ex-05-web-db/src`,
    `exercises/ex-09-constant-time/src`, and `exercises/ex-11-hardening/src` recursively
    and fails closed if any source directory is missing or contains no `.rs` files.
    """
    ex06_src = repo_root / "exercises" / "ex-06-web-security" / "src"
    ex06_rel = ex06_src.relative_to(repo_root).as_posix()
    ex06_text = _read_rs_tree_text(ex06_src)
    if ex06_text is None:
        errors.append(
            f"{ex06_rel}: security-parity lint: required exercise source directory is missing "
            "or contains no `.rs` files"
        )
    else:
        missing = [vec for vec in CANONICAL_PORT_REJECTION_VECTORS if vec not in ex06_text]
        if missing:
            joined = ", ".join(missing)
            errors.append(
                f"{ex06_rel}: security-parity lint: missing canonical decimal port rejection test "
                f"vector(s): {joined}"
            )

    ex05_src = repo_root / "exercises" / "ex-05-web-db" / "src"
    ex05_rel = ex05_src.relative_to(repo_root).as_posix()
    ex05_text = _read_rs_tree_text(ex05_src)
    if ex05_text is None:
        errors.append(
            f"{ex05_rel}: security-parity lint: required exercise source directory is missing "
            "or contains no `.rs` files"
        )
    else:
        missing_cooldown = [vec for vec in EX05_JWKS_COOLDOWN_VECTORS if vec not in ex05_text]
        if missing_cooldown:
            joined = ", ".join(missing_cooldown)
            errors.append(
                f"{ex05_rel}: security-parity lint: missing JWKS unsupported-alg cooldown-burn "
                f"protection vector(s): {joined}"
            )
        missing_alg_none = [vec for vec in EX05_ALG_NONE_WHITESPACE_VECTORS if vec not in ex05_text]
        if missing_alg_none:
            joined = ", ".join(missing_alg_none)
            errors.append(
                f"{ex05_rel}: security-parity lint: missing whitespace `alg: none` rejection test "
                f"vector(s): {joined}"
            )
        missing_oidc = [vec for vec in EX05_OIDC_AZP_TEMPORAL_VECTORS if vec not in ex05_text]
        if missing_oidc:
            joined = ", ".join(missing_oidc)
            errors.append(
                f"{ex05_rel}: security-parity lint: missing OIDC `azp` / temporal bound parity "
                f"vector(s): {joined}"
            )

    ex09_src = repo_root / "exercises" / "ex-09-constant-time" / "src"
    ex09_rel = ex09_src.relative_to(repo_root).as_posix()
    ex09_text = _read_rs_tree_text(ex09_src)
    if ex09_text is None:
        errors.append(
            f"{ex09_rel}: security-parity lint: required exercise source directory is missing "
            "or contains no `.rs` files"
        )
    else:
        missing_lifetime = [vec for vec in EX09_TOKEN_LIFETIME_VECTORS if vec not in ex09_text]
        if missing_lifetime:
            joined = ", ".join(missing_lifetime)
            errors.append(
                f"{ex09_rel}: security-parity lint: missing JWT token lifetime bound parity "
                f"vector(s): {joined}"
            )

    ex10_src = repo_root / "exercises" / "ex-10-nostd-mmio" / "src"
    ex10_rel = ex10_src.relative_to(repo_root).as_posix()
    ex10_text = _read_rs_tree_text(ex10_src)
    if ex10_text is None:
        errors.append(
            f"{ex10_rel}: security-parity lint: required exercise source directory is missing "
            "or contains no `.rs` files"
        )
    else:
        ex10_code = _mask_rust_strings_and_comments(ex10_text)
        ex10_lex = lex_rust2024_via_audit(ex10_text)
        ex10_literals = {ex10_text[s:e] for s, e in ex10_lex.literal_spans}
        required_ex10 = EX10_NOSTD_PARITY_VECTORS + _EX10_HARDENED_XDP_PARITY_VECTORS
        missing_ex10: List[str] = []
        for vec in required_ex10:
            if vec.startswith("'") and vec.endswith("'"):
                if vec not in ex10_literals:
                    missing_ex10.append(vec)
            elif vec in _EX10_FN_CALL_VECTORS:
                if not re.search(rf"\b{re.escape(vec)}\s*\(", ex10_code):
                    missing_ex10.append(vec)
            elif vec not in ex10_code:
                missing_ex10.append(vec)
        if missing_ex10:
            joined = ", ".join(missing_ex10)
            errors.append(
                f"{ex10_rel}: security-parity lint: missing Level 10 no_std/MMIO/XDP parity "
                f"vector(s): {joined}"
            )
        ex10_mmio = ex10_src / "mmio.rs"
        if ex10_mmio.is_file():
            mmio_code = _mask_rust_strings_and_comments(snapshot_read_text(ex10_mmio))
            missing_guards = [
                guard
                for guard in _EX10_MMIO_REQUIRED_GUARD_CALLS
                if not _has_rust_fn_call_site(mmio_code, guard)
            ]
            if missing_guards:
                joined = ", ".join(f"{g}(...)" for g in missing_guards)
                errors.append(
                    f"{ex10_rel}/mmio.rs: security-parity lint: missing invoked MMIO guard "
                    f"call(s): {joined}"
                )

    ex11_src = repo_root / "exercises" / "ex-11-hardening" / "src"
    ex11_rel = ex11_src.relative_to(repo_root).as_posix()
    ex11_text = _read_rs_tree_text(ex11_src)
    if ex11_text is None:
        errors.append(
            f"{ex11_rel}: security-parity lint: required exercise source directory is missing "
            "or contains no `.rs` files"
        )
    else:
        missing_ex11 = [vec for vec in EX11_HARDENING_PARITY_VECTORS if vec not in ex11_text]
        if missing_ex11:
            joined = ", ".join(missing_ex11)
            errors.append(
                f"{ex11_rel}: security-parity lint: missing Level 11 hardening parity "
                f"vector(s): {joined}"
            )



_DEFINED_AT_LINE_RE = re.compile(r"\(defined at line (\d+)\)")


def _check_typestate_builder_option_antipattern(
    code: str,
    loc_path: str,
    errors: List[str],
    line_offset: int = 0,
) -> None:
    """Detect generic `*Builder<...>` structs using `Option<...>` + `fn build` `.unwrap_or_default()`."""
    if TYPESTATE_LINT_ALLOW_RE.search(code) or TYPESTATE_LINT_ALLOW_FILE_RE.search(code):
        return
    if "Builder" not in code or "unwrap_or_default" not in code:
        return
    for finding in audit_ast_checks_via_audit(code, ["typestate_builder_option"]):
        detail = str(finding.get("detail", ""))
        if not detail:
            continue
        uod_line = line_offset + int(finding.get("line", 1))
        if line_offset > 0:
            detail = _DEFINED_AT_LINE_RE.sub(
                lambda m: f"(defined at line {int(m.group(1)) + line_offset})",
                detail,
            )
        errors.append(f"{loc_path}:{uod_line}: {detail}")



def verify_no_option_unwrap_or_default_in_typestate_builders(
    repo_root: pathlib.Path,
    errors: List[str],
    lesson_files: Optional[Sequence[pathlib.Path]] = None,
) -> None:
    """Reject `Option<...>` + `fn build` `.unwrap_or_default()` in generic Typestate Builders.

    Scans all `examples/**/*.rs`, `exercises/**/*.rs`, and compiled Rust code blocks in
    `level-*/**/*.md`.
    """
    for root_name in ("examples", "exercises"):
        code_root = repo_root / root_name
        if not code_root.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(code_root):
            if not rs_file.is_file():
                continue
            rel = rs_file.relative_to(repo_root)
            if any(part in ("target", ".git") for part in rel.parts):
                continue
            if "tests" in rel.parts and "ui" in rel.parts:
                continue
            text = snapshot_read_text(rs_file)
            _check_typestate_builder_option_antipattern(text, rel.as_posix(), errors)

    if lesson_files is None:
        md_files = sorted(
            path
            for path in repo_root.glob("level-*/**/*.md")
            if path.is_file()
        )
    else:
        md_files = list(lesson_files)

    for md_file in md_files:
        if not md_file.is_file():
            continue
        rel = md_file.relative_to(repo_root).as_posix()
        text = snapshot_read_text(md_file)
        for block in extract_fenced_blocks(md_file, text):
            tokens = block.info_tokens
            if not tokens or tokens[0] != "rust":
                continue
            if should_skip_block(block) is not None:
                continue
            expectation, _ = classify_block(block)
            if expectation in ("compile_fail", "runtime_fail"):
                continue
            _check_typestate_builder_option_antipattern(
                block.body,
                rel,
                errors,
                line_offset=block.line_no,
            )



def verify_examples_target_feature_safety(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject `#[target_feature(...)]` combined with `unsafe fn` across `examples/` under Rust 2024."""
    examples_dir = repo_root / "examples"
    if not examples_dir.is_dir():
        return
    for rs_file in snapshot_iter_rs_files(examples_dir):
        rel_path = rs_file.relative_to(repo_root)
        if any(part in (".git", "target") for part in rel_path.parts):
            continue
        sym_idx = get_rust_symbol_index(rs_file)
        for fn in sym_idx.functions:
            if fn.has_target_feature and fn.is_unsafe:
                errors.append(
                    f"{rel_path.as_posix()}:{fn.start_line}: target-feature-safety lint: "
                    f"`#[target_feature(...)]` function `{fn.name}` must be a safe `fn` under "
                    "Rust 2024 (use capability tokens and scoped `unsafe` blocks with `// SAFETY:` "
                    "instead of `unsafe fn`)"
                )



ALLOWED_GLOBAL_ALLOC_FILE = "examples/rl-alloc-counter/src/lib.rs"

_RL_ALLOC_COUNTER_PATH_RE = re.compile(r"rl[-_]alloc[-_]counter")



def verify_single_global_alloc_harness(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce single `GlobalAlloc` implementation and single-test dev-dependency harness hygiene in `examples/`."""
    examples_dir = repo_root / "examples"
    if not examples_dir.is_dir():
        return
    for rs_file in snapshot_iter_rs_files(examples_dir):
        rel_path = rs_file.relative_to(repo_root)
        if any(part in (".git", "target") for part in rel_path.parts):
            continue
        rel_posix = rel_path.as_posix()
        if rel_posix == ALLOWED_GLOBAL_ALLOC_FILE:
            continue
        sym_idx = get_rust_symbol_index(rs_file)
        for imp in sym_idx.impls:
            if imp.is_unsafe and imp.trait_name == "GlobalAlloc":
                errors.append(
                    f"{rel_posix}:{imp.start_line}: global-alloc-harness lint: "
                    f"duplicate `unsafe impl GlobalAlloc` is forbidden outside "
                    f"`{ALLOWED_GLOBAL_ALLOC_FILE}` (reuse `rl_alloc_counter::CountingAllocator` instead)"
                )

        is_example_integration_test = (
            len(rel_path.parts) >= 4
            and rel_path.parts[0] == "examples"
            and rel_path.parts[2] == "tests"
        )
        has_global_alloc = any(c.has_global_allocator for c in sym_idx.consts)
        if is_example_integration_test and has_global_alloc:
            if rel_path.parts[1] != "rl-alloc-counter":
                test_fns = [fn for fn in sym_idx.functions if fn.is_test]
                if len(test_fns) > 1:
                    errors.append(
                        f"{rel_posix}:{test_fns[1].start_line}: global-alloc-harness lint: "
                        f"`#[global_allocator]` integration test binary defines {len(test_fns)} "
                        "`#[test]` functions; combine all allocation-budget checks into a single "
                        "sequential `#[test]` function so lock-free `CountingAllocator` counters "
                        "cannot race under parallel `cargo test`"
                    )
            for mod in sym_idx.mods:
                if mod.path_attr and _RL_ALLOC_COUNTER_PATH_RE.search(mod.path_attr):
                    errors.append(
                        f"{rel_posix}:{mod.start_line}: global-alloc-harness lint: "
                        "`#[global_allocator]` integration test must import `rl-alloc-counter` "
                        "via `[dev-dependencies]` in `Cargo.toml` instead of `#[path = ...]`"
                    )



_PUB_FN_START_RE = re.compile(
    r"\bpub\s+(?:async\s+)?(?:const\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)

def verify_token_issuer_secret_string_returns(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject public token, cookie, and CSRF issuer signatures in `examples/*/src/**/*.rs`
    that return raw `String` instead of `SecretString` (or an explicit `SecretString` newtype)."""
    examples_dir = repo_root / "examples"
    if not examples_dir.is_dir():
        return
    for crate_dir in sorted(p for p in examples_dir.iterdir() if p.is_dir()):
        src_dir = crate_dir / "src"
        if not src_dir.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(src_dir):
            rel_path = rs_file.relative_to(repo_root)
            if any(part in (".git", "target") for part in rel_path.parts):
                continue
            rel_posix = rel_path.as_posix()
            raw = snapshot_read_text(rs_file)
            if "String" not in raw or "pub" not in raw:
                continue
            for finding in audit_ast_checks_via_audit(
                raw,
                ["token_issuer_secret"],
                skip_cfg_test=True,
            ):
                detail = str(finding.get("detail", ""))
                if detail:
                    line_no = int(finding.get("line", 1))
                    errors.append(f"{rel_posix}:{line_no}: {detail}")



_TTL_STORE_TRY_NEW_CALL_RE = re.compile(
    r"\b(KeyedTtlStore|KeyBlinder)(?:::<[^>]*>)?::try_new\s*\("
)

_TTL_STORE_PANIC_CHAIN_RE = re.compile(r"^\s*\.(expect|unwrap)\s*\(")

_TTL_STORE_CONSUMER_MARKER_RE = re.compile(
    r"\b(?:KeyedTtlStore|KeyBlinder)\b|ttl_store::keyed\b"
)

_MANUAL_EMPTY_ZEROIZE_ON_DROP_RE = re.compile(
    r"\bimpl\b[^{};]*\bZeroizeOnDrop\s+for\s+([A-Za-z_][A-Za-z0-9_]*)[^{};]*\{\s*\}"
)

_MANUAL_DROP_IMPL_RE = re.compile(
    r"\bimpl\b[^{};]*\bDrop\s+for\s+([A-Za-z_][A-Za-z0-9_]*)"
)

_HASHED_KEY_INTO_STRING_PARAM_RE = re.compile(
    r"\b(key|state|selector|cred_id|credential_id|challenge|jti|nonce|idempotency_key|"
    r"client_ip|account|token_id|raw_token)\s*:\s*impl\s+"
    r"(?:[A-Za-z0-9_]+::)*Into\s*<\s*(?:[A-Za-z0-9_]+::)*String\s*>"
)



def verify_ttl_store_consumer_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce anti-regression invariants on `ttl-store` keyed consumers under `examples/`:
    1. Non-test code must not call `.expect(...)` / `.unwrap()` on `KeyedTtlStore::try_new`
       or `KeyBlinder::try_new` (propagate `RngUnavailable` instead).
    2. Consumer modules using `KeyedTtlStore` / `KeyBlinder` must not add empty manual
       `impl ZeroizeOnDrop for <Type> {}` without a matching `impl Drop for <Type>`
       (use `#[derive(ZeroizeOnDrop)]` instead).
    3. Public methods in `KeyedTtlStore` / `KeyBlinder` consumer modules must not accept
       `impl Into<String>` for hashed key parameters (borrow `&str` / `impl AsRef<str>` instead).
    """
    examples_dir = repo_root / "examples"
    if not examples_dir.is_dir():
        return
    for crate_dir in sorted(p for p in examples_dir.iterdir() if p.is_dir()):
        if crate_dir.name == "ttl-store":
            continue
        scan_dirs = [d for d in (crate_dir / "src", crate_dir / "examples") if d.is_dir()]
        for scan_dir in scan_dirs:
            for rs_file in snapshot_iter_rs_files(scan_dir):
                rel_path = rs_file.relative_to(repo_root)
                if any(part in (".git", "target") for part in rel_path.parts):
                    continue
                rel_posix = rel_path.as_posix()
                raw = snapshot_read_text(rs_file)
                masked = _mask_rust_strings_and_comments(raw)
                cfg_test_spans = list(get_cfg_test_spans_via_audit(raw))

                def _in_cfg_test(pos: int) -> bool:
                    return any(start <= pos < end for start, end in cfg_test_spans)

                # 1. Reject `.expect(...)` / `.unwrap()` on KeyedTtlStore::try_new / KeyBlinder::try_new
                for match in _TTL_STORE_TRY_NEW_CALL_RE.finditer(masked):
                    pos = match.start()
                    if _in_cfg_test(pos):
                        continue
                    close_end = _find_matching_paren_end(masked, match.end() - 1)
                    if close_end is None:
                        continue
                    chain = _TTL_STORE_PANIC_CHAIN_RE.match(masked[close_end:])
                    if chain:
                        line_no = raw.count("\n", 0, pos) + 1
                        errors.append(
                            f"{rel_posix}:{line_no}: ttl-store-hygiene lint: "
                            f"non-test code calls `.{chain.group(1)}(...)` on "
                            f"`{match.group(1)}::try_new(...)`; propagate `RngUnavailable` "
                            "via a fallible constructor instead"
                        )

                if not _TTL_STORE_CONSUMER_MARKER_RE.search(masked):
                    continue

                # 2. Reject empty manual `impl ZeroizeOnDrop for <Type> {}` without `impl Drop`
                manual_drop_types = {
                    m.group(1)
                    for m in _MANUAL_DROP_IMPL_RE.finditer(masked)
                    if not _in_cfg_test(m.start())
                }
                for match in _MANUAL_EMPTY_ZEROIZE_ON_DROP_RE.finditer(masked):
                    pos = match.start()
                    if _in_cfg_test(pos):
                        continue
                    type_name = match.group(1)
                    if type_name not in manual_drop_types:
                        line_no = raw.count("\n", 0, pos) + 1
                        errors.append(
                            f"{rel_posix}:{line_no}: ttl-store-hygiene lint: "
                            f"empty manual `impl ZeroizeOnDrop for {type_name} {{}}` without "
                            f"`impl Drop for {type_name}`; use `#[derive(ZeroizeOnDrop)]` instead"
                        )

                # 3. Reject `impl Into<String>` for hashed key parameters on public methods
                for match in _PUB_FN_START_RE.finditer(masked):
                    pos = match.start()
                    if _in_cfg_test(pos):
                        continue
                    fn_name = match.group(1)
                    # Skip optional generic parameter list `<...>` before `(`
                    i = match.end()
                    n = len(masked)
                    while i < n and masked[i].isspace():
                        i += 1
                    if i < n and masked[i] == "<":
                        angle = 0
                        while i < n:
                            if masked[i] == "<":
                                angle += 1
                            elif masked[i] == ">":
                                angle -= 1
                                if angle == 0:
                                    i += 1
                                    break
                            i += 1
                        while i < n and masked[i].isspace():
                            i += 1
                    if i >= n or masked[i] != "(":
                        continue
                    params_end = _find_matching_paren_end(masked, i)
                    if params_end is None:
                        continue
                    params_text = masked[i + 1 : params_end - 1]
                    for param_match in _HASHED_KEY_INTO_STRING_PARAM_RE.finditer(params_text):
                        param_pos = i + 1 + param_match.start()
                        line_no = raw.count("\n", 0, param_pos) + 1
                        errors.append(
                            f"{rel_posix}:{line_no}: ttl-store-hygiene lint: "
                            f"public function `{fn_name}` takes hashed key parameter "
                            f"`{param_match.group(1)}: impl Into<String>`; accept `&str` "
                            "(or `impl AsRef<str>`) to avoid unnecessary key heap allocations"
                        )



def verify_invariant_secret_zeroize_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce that invariant-bearing secret/nonce/verifier types under `examples/` and positive
    fenced Rust blocks across `level-*/*.md` lessons do not expose live-mutation `Zeroize`
    (`impl Zeroize` or `#[derive(Zeroize)]`), which would allow callers to zeroize a live value
    and violate construction invariants (such as nonce uniqueness, minimum secret length, CSPRNG
    blinder keys, or non-empty verifier/token material).
    Protected types must scrub memory via `Drop` and `ZeroizeOnDrop` instead.
    """
    scan_roots = [
        (repo_root / "examples", ("src", "examples")),
        (repo_root / "exercises", ("src",)),
    ]
    for workspace_dir, subdirs in scan_roots:
        if not workspace_dir.is_dir():
            continue
        for crate_dir in sorted(p for p in workspace_dir.iterdir() if p.is_dir()):
            scan_dirs = [d for d in (crate_dir / s for s in subdirs) if d.is_dir()]
            for scan_dir in scan_dirs:
                for rs_file in snapshot_iter_rs_files(scan_dir):
                    rel_path = rs_file.relative_to(repo_root)
                    if any(part in (".git", "target") for part in rel_path.parts):
                        continue
                    rel_posix = rel_path.as_posix()
                    raw = snapshot_read_text(rs_file)
                    if "Zeroize" not in raw:
                        continue
                    for finding in audit_ast_checks_via_audit(
                        raw,
                        ["invariant_zeroize_guard"],
                        skip_cfg_test=True,
                    ):
                        detail = str(finding.get("detail", ""))
                        if detail:
                            line_no = int(finding.get("line", 1))
                            errors.append(f"{rel_posix}:{line_no}: {detail}")

    _, lesson_files = collect_markdown_files(repo_root)
    for md_file in lesson_files:
        if not md_file.is_file():
            continue
        rel_posix = md_file.relative_to(repo_root).as_posix()
        text = snapshot_read_text(md_file)
        for block in extract_fenced_blocks(md_file, text):
            tokens = block.info_tokens
            if not tokens or tokens[0] != "rust":
                continue
            if (
                ("// ❌" in block.body)
                or ("compile_fail" in tokens)
                or (classify_block(block)[0] == "compile_fail")
            ):
                continue
            if "Zeroize" not in block.body:
                continue
            for finding in audit_ast_checks_via_audit(
                block.body,
                ["invariant_zeroize_guard"],
                skip_cfg_test=False,
            ):
                detail = str(finding.get("detail", ""))
                if detail:
                    line_no = block.line_no + int(finding.get("line", 1))
                    errors.append(f"{rel_posix}:{line_no}: {detail}")



_UNQUOTED_JSON_REDACTED_RE = re.compile(r'(?:\\"|")\s*:\s*\[REDACTED\]')

_UNREDACTED_SENSITIVE_OBJ_DESCENT_RE = re.compile(
    r"bytes\s*\[\s*val_start\s*\]\s*==\s*b'\{'[\s\S]{0,120}?idx\s*=\s*val_start\s*\+\s*1\s*;"
)

_AUTH_SCHEME_QUOTE_REJECT_RE = re.compile(
    r"fn\s+match_auth_scheme\b[\s\S]{0,700}?matches!\s*\(\s*next_ch\s*,[^)]*(?:'\"'|'\\'')",
)

_DUPLICATED_REDACT_HELPER_RE = re.compile(r"\bfn\s+(?:is_sensitive_key|match_auth_scheme)\s*\(")



def verify_json_redaction_validity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    exempt_files: Optional[frozenset[str]] = None,
) -> None:
    """Scan Rust sources in `examples/` and `exercises/` to ensure JSON format strings never emit
    unquoted `[REDACTED]` as a JSON value (e.g., `":[REDACTED]"` instead of `":"[REDACTED]"`)."""
    rel = file_path.relative_to(repo_root).as_posix()
    if not (rel.startswith("examples/") or rel.startswith("exercises/")):
        return
    if file_path.suffix != ".rs":
        return
    if exempt_files and rel in exempt_files:
        return

    lex = lex_rust2024_via_audit(text)
    for start, end in lex.literal_spans:
        literal = text[start:end]
        for match in _UNQUOTED_JSON_REDACTED_RE.finditer(literal):
            abs_pos = start + match.start()
            line_no = text.count("\n", 0, abs_pos) + 1
            errors.append(
                f"{rel}:{line_no}: json-redaction-validity lint: unquoted `[REDACTED]` JSON "
                'value in format string/literal; quote it as `"[REDACTED]"` for valid JSON'
            )



def verify_level1_redaction_hardening(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Anti-regression guardrail ensuring Level 1 redaction lives in `examples/redact-primitives`
    with balanced JSON container scanning, multiline JSON whitespace, quoted auth-scheme support,
    and no unredacted descent into sensitive JSON `{` objects."""
    examples_dir = repo_root / "examples"
    if not examples_dir.is_dir():
        return

    l1_crates = [
        examples_dir / "level-01-log-scanner",
        examples_dir / "level-01-borrow-lab",
    ]
    if not any(d.is_dir() for d in l1_crates):
        return

    prim_lib = examples_dir / "redact-primitives" / "src" / "lib.rs"
    if not prim_lib.is_file():
        errors.append(
            "examples/redact-primitives/src/lib.rs: level1-redaction-hardening lint: "
            "missing shared `redact-primitives` crate"
        )
        return

    prim_text = snapshot_read_text(prim_lib)
    if _UNREDACTED_SENSITIVE_OBJ_DESCENT_RE.search(prim_text):
        errors.append(
            "examples/redact-primitives/src/lib.rs: level1-redaction-hardening lint: "
            "must not descend unredacted into sensitive `{` JSON objects"
        )
    if "fn scan_json_value_end(" not in prim_text or "b'['" not in prim_text:
        errors.append(
            "examples/redact-primitives/src/lib.rs: level1-redaction-hardening lint: "
            "missing iterative balanced JSON container scanner `scan_json_value_end` covering `[`"
        )
    if "fn skip_json_ws(" not in prim_text:
        errors.append(
            "examples/redact-primitives/src/lib.rs: level1-redaction-hardening lint: "
            "missing RFC 8259 multiline JSON whitespace helper `skip_json_ws`"
        )
    if "fn match_auth_scheme(" not in prim_text or _AUTH_SCHEME_QUOTE_REJECT_RE.search(prim_text):
        errors.append(
            "examples/redact-primitives/src/lib.rs: level1-redaction-hardening lint: "
            "`match_auth_scheme` must support quoted credentials without rejecting quotes"
        )

    for crate_dir in l1_crates:
        src_dir = crate_dir / "src"
        if not src_dir.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(src_dir):
            rel = rs_file.relative_to(repo_root).as_posix()
            text = snapshot_read_text(rs_file)
            if _UNREDACTED_SENSITIVE_OBJ_DESCENT_RE.search(text):
                errors.append(
                    f"{rel}: level1-redaction-hardening lint: "
                    "must not descend unredacted into sensitive `{` JSON objects"
                )
            if _DUPLICATED_REDACT_HELPER_RE.search(text):
                errors.append(
                    f"{rel}: level1-redaction-hardening lint: "
                    "duplicated redaction helper; delegate to `redact-primitives`"
                )


def run_ex_guard_audit(
    repo_root: pathlib.Path,
    files: Sequence[pathlib.Path],
    *,
    mode: str = "all",
) -> Dict[str, object]:
    """Invoke `ex-guard-audit` over `files` via the unified `rust_audit` bridge."""
    return run_ex_guard_audit_files(repo_root, files, mode=mode)


def audit_rust_snippet_safety(
    repo_root: pathlib.Path,
    snippet: str,
) -> List[Dict[str, object]]:
    """Audit a Rust code snippet for undocumented `unsafe { ... }` blocks via `ex-guard-audit`."""
    return audit_ast_checks_via_audit(snippet, ["safety"], repo_root=repo_root)


def audit_rust_snippet_verifier(
    repo_root: pathlib.Path,
    snippet: str,
) -> List[Dict[str, object]]:
    """Audit a Rust code snippet for unsealed verifier traits / secret derives via `ex-guard-audit`."""
    return audit_ast_checks_via_audit(snippet, ["verifier"], repo_root=repo_root)


def _collect_safety_audit_files(repo_root: pathlib.Path) -> List[pathlib.Path]:
    """Collect `.rs` files under `examples/` and `exercises/` eligible for unsafe-governance audit."""
    audit_files: List[pathlib.Path] = []
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if not ws_dir.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(ws_dir):
            rel_posix = snapshot_rel_posix(rs_file, repo_root)
            if any(part in (".git", "target", "drills") for part in rel_posix.split("/")):
                continue
            raw = snapshot_read_text(rs_file)
            if "unsafe" not in raw:
                continue
            audit_files.append(rs_file)
    return audit_files


def _collect_verifier_audit_files(repo_root: pathlib.Path) -> List[pathlib.Path]:
    """Collect `.rs` files under `examples/` and `exercises/` eligible for verifier-sealing/secret-derive audit."""
    audit_files: List[pathlib.Path] = []
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if not ws_dir.is_dir():
            continue
        ws_prefix = f"{ws_name}/"
        for rs_file in snapshot_iter_rs_files(ws_dir):
            rel_posix = snapshot_rel_posix(rs_file, repo_root)
            rel_in_ws = rel_posix[len(ws_prefix) :] if rel_posix.startswith(ws_prefix) else rel_posix
            if any(
                part in ("target", ".git", "drills", "tests", "benches", "examples")
                for part in rel_in_ws.split("/")
            ):
                continue
            audit_files.append(rs_file)
    return audit_files


def verify_unsafe_code_governance(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Cfg-agnostic static unsafe-code governance audit across `examples/` and `exercises/`."""
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if not ws_dir.is_dir():
            continue

        members = _parse_workspace_members(ws_dir / "Cargo.toml")
        if members:
            crate_dirs = [ws_dir / m for m in members if (ws_dir / m).is_dir()]
        else:
            crate_dirs = [
                d
                for d in sorted(ws_dir.iterdir())
                if d.is_dir()
                and d.name not in ("target", ".git")
                and (d / "Cargo.toml").is_file()
            ]

        for crate_dir in crate_dirs:
            crate_rel = crate_dir.relative_to(repo_root).as_posix()
            if crate_rel in ALLOWED_UNSAFE_CRATES:
                continue
            src_dir = crate_dir / "src"
            root_files: List[pathlib.Path] = []
            for candidate in (src_dir / "lib.rs", src_dir / "main.rs"):
                if candidate.is_file():
                    root_files.append(candidate)
            bin_dir = src_dir / "bin"
            if bin_dir.is_dir():
                root_files.extend(sorted(bin_dir.glob("*.rs")))

            for root_file in root_files:
                sym_idx = get_rust_symbol_index(root_file)
                has_forbid = (
                    sym_idx.crate_attrs.forbid_unsafe_code
                    if sym_idx.parse_ok
                    else bool(FORBID_UNSAFE_CODE_RE.search(snapshot_read_text(root_file)))
                )
                if not has_forbid:
                    root_rel = root_file.relative_to(repo_root).as_posix()
                    errors.append(
                        f"{root_rel}: unsafe-governance lint: pure-safe crate root must declare "
                        "'#![forbid(unsafe_code)]'"
                    )

    audit_files = _collect_safety_audit_files(repo_root)
    if not audit_files:
        return
    payload = run_ex_guard_audit(repo_root, audit_files, mode="safety")
    findings = payload.get("findings", [])

    for finding in findings:
        file_rel = finding.get("file", "<unknown>")
        line_no = finding.get("line", 1)
        kind = finding.get("kind", "")
        if kind == "missing_safety_comment":
            errors.append(
                f"{file_rel}:{line_no}: unsafe-governance lint: "
                "unsafe block is missing a preceding '// SAFETY:' comment"
            )
        else:
            detail = finding.get("detail", "audit error")
            errors.append(
                f"{file_rel}:{line_no}: unsafe-governance lint: {detail}"
            )


def verify_verifier_sealing_and_secret_derives(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Cross-level verifier sealing and secret-derive hygiene audit across `examples/` and `exercises/`."""
    audit_files = _collect_verifier_audit_files(repo_root)
    if not audit_files:
        return
    payload = run_ex_guard_audit(repo_root, audit_files, mode="verifier")
    findings = payload.get("findings", [])

    for finding in findings:
        file_rel = finding.get("file", "<unknown>")
        line_no = finding.get("line", 1)
        kind = finding.get("kind", "")
        item_name = finding.get("item_name", "")
        derives = finding.get("forbidden_derives") or []
        if kind == "unsealed_verifier_trait":
            errors.append(
                f"{file_rel}:{line_no}: verifier-sealing lint: public trait "
                f"`pub trait {item_name}` must be sealed via a private `Sealed` supertrait"
            )
        elif kind == "forbidden_secret_derive":
            derives_str = ", ".join(derives) if derives else "forbidden traits"
            errors.append(
                f"{file_rel}:{line_no}: secret-derive lint: secret/verifier struct "
                f"`{item_name}` must not derive {derives_str}"
            )
        elif kind == "forbidden_secret_trait_impl":
            detail = finding.get("detail", "")
            if derives:
                traits_str = ", ".join(derives)
                errors.append(
                    f"{file_rel}:{line_no}: secret-derive lint: secret/verifier struct "
                    f"`{item_name}` must not manually implement {traits_str}"
                )
            elif detail:
                errors.append(
                    f"{file_rel}:{line_no}: secret-derive lint: {detail}"
                )
            else:
                errors.append(
                    f"{file_rel}:{line_no}: secret-derive lint: secret/verifier struct "
                    f"`{item_name}` must not manually implement forbidden secret traits"
                )
        else:
            detail = finding.get("detail", "audit error")
            errors.append(
                f"{file_rel}:{line_no}: verifier-sealing lint: {detail}"
            )


def verify_from_request_parts_raw_header_guardrails(
    raw_text: str,
    masked_code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject `impl FromRequestParts` blocks in `examples/` that trust raw `x-user-id` /
    `x-tenant-id` / `x-role` headers without calling `Actor::authenticate` / `AuthIssuer`
    verification. Negative tests outside `impl FromRequestParts` (e.g. asserting 401 on raw
    headers) remain permitted."""
    if "FromRequestParts" not in masked_code:
        return
    for finding in audit_ast_checks_via_audit(raw_text, ["from_request_parts"]):
        line_no = finding.get("line", 1)
        detail = str(finding.get("detail", ""))
        if detail:
            errors.append(f"{loc}:{line_no}: {detail}")


def verify_no_verifier_wildcard_imports(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Fail if any Python module under `scripts/verifier/` uses a wildcard `import *` statement."""
    verifier_dir = repo_root / "scripts" / "verifier"
    if not verifier_dir.is_dir():
        return
    py_files: List[pathlib.Path] = []
    for dirpath, dirnames, filenames in os.walk(verifier_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in ("__pycache__", ".pytest_cache"))
        for fname in sorted(filenames):
            if fname.endswith(".py"):
                py_files.append(pathlib.Path(dirpath) / fname)
    for py_file in sorted(py_files):
        if not py_file.is_file():
            continue
        rel_posix = py_file.relative_to(repo_root).as_posix()
        try:
            source = snapshot_read_text(py_file)
            tree = ast.parse(source, filename=rel_posix)
        except (OSError, SyntaxError) as exc:
            errors.append(
                f"{rel_posix}: wildcard-import lint: failed to parse verifier module ({exc})"
            )
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and any(
                alias.name == "*" for alias in node.names
            ):
                module_prefix = "." * node.level + (node.module or "")
                errors.append(
                    f"{rel_posix}:{node.lineno}: wildcard-import lint: forbidden wildcard import "
                    f"`from {module_prefix} import *` in `scripts/verifier/`; use explicit named "
                    "imports instead"
                )


_NON_VOLATILE_ZERO_FILL_RE = re.compile(r"\.\s*fill\s*\(\s*0(?:_?u8)?\s*\)")

_FROM_UTF8_CALL_RE = re.compile(r"\bfrom_utf8(?:_mut)?\s*\(")

_PANIC_CHAIN_CALL_RE = re.compile(r"^\s*\.\s*(expect|unwrap)\s*\(")

_UTF8_NO_PANIC_CRATES: Tuple[str, ...] = (
    "level-10-nostd",
    "level-11-security",
    "stack-buf-primitives",
)

def _exercise_module_forbids_unsafe(
    crate_dir: pathlib.Path,
    rs_file: pathlib.Path,
    file_sym_idx: RustSymbolIndex,
    lib_sym_cache: Dict[pathlib.Path, Optional[RustSymbolIndex]],
) -> bool:
    """Return True if an `exercises/` Rust file is protected by `forbid(unsafe_code)`
    either via `#![forbid(unsafe_code)]` in the file or crate root, or via
    `#[forbid(unsafe_code)]` attached to its `mod <stem>;` declaration in `src/lib.rs`."""
    if file_sym_idx.crate_attrs.forbid_unsafe_code:
        return True
    if crate_dir not in lib_sym_cache:
        lib_rs = crate_dir / "src" / "lib.rs"
        lib_sym_cache[crate_dir] = get_rust_symbol_index(lib_rs) if lib_rs.is_file() else None
    lib_idx = lib_sym_cache[crate_dir]
    if lib_idx is None:
        return False
    if lib_idx.crate_attrs.forbid_unsafe_code:
        return True
    try:
        rel_src = rs_file.relative_to(crate_dir / "src")
    except ValueError:
        return False
    if not rel_src.parts:
        return False
    mod_stem = rel_src.parts[0].removesuffix(".rs")
    if mod_stem == "lib":
        return False
    return any(
        mod.name == mod_stem and mod.forbids_unsafe and not mod.is_inline and not mod.in_cfg_test
        for mod in lib_idx.mods
    )


def verify_stack_buf_and_zeroization_guardrails(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce stack-buffer and zeroization anti-regression invariants in `examples/` and `exercises/`:
    1. Production `*zeroize*` functions (outside `#[cfg(test)]` / `tests/`) must not use
       non-volatile `.fill(0)` which LLVM can remove via Dead Store Elimination (DSE).
    2. Non-test code in `examples/level-10-nostd/src/**` and `examples/level-11-security/src/**`
       must not call `from_utf8(...).expect(...)` or `from_utf8(...).unwrap()`.
    3. Non-test code outside `stack-buf-primitives` must not define duplicate `struct StackBuf`;
       reuse `stack_buf_primitives::FixedBuf` instead.
    """
    lib_sym_cache: Dict[pathlib.Path, Optional[RustSymbolIndex]] = {}
    for workspace_name in ("examples", "exercises"):
        workspace_dir = repo_root / workspace_name
        if not workspace_dir.is_dir():
            continue

        for crate_dir in sorted(p for p in workspace_dir.iterdir() if p.is_dir()):
            scan_dirs = [d for d in (crate_dir / "src", crate_dir / "examples") if d.is_dir()]
            for scan_dir in scan_dirs:
                for rs_file in snapshot_iter_rs_files(scan_dir):
                    rel_path = rs_file.relative_to(repo_root)
                    if any(part in (".git", "target", "tests") for part in rel_path.parts):
                        continue
                    rel_posix = rel_path.as_posix()
                    raw = snapshot_read_text(rs_file)
                    if SECURITY_DRIFT_LINT_ALLOW_FILE_RE.search(raw):
                        continue
                    filtered = _strip_rust_file_exemptions(raw)
                    sym_idx = symbol_index_via_audit(filtered)
                    masked = _mask_rust_strings_and_comments(filtered)
                    prod_masked = _mask_cfg_test_using_audit(filtered, masked)

                    if crate_dir.name != "stack-buf-primitives":
                        for st in sym_idx.structs:
                            if st.name == "StackBuf" and not st.in_cfg_test:
                                errors.append(
                                    f"{rel_posix}:{st.start_line}: stack-buf-duplication lint: duplicate "
                                    "`struct StackBuf` definition outside `examples/stack-buf-primitives`; "
                                    "reuse `stack_buf_primitives::FixedBuf` instead"
                                )

                    if workspace_name == "exercises" and _exercise_module_forbids_unsafe(
                        crate_dir, rs_file, sym_idx, lib_sym_cache
                    ):
                        continue

                    if "zeroize" in prod_masked.lower() and "fill" in prod_masked:
                        literal_ranges = _collect_rust_literal_ranges(prod_masked)
                        for fn_name, decl_start, body_start, body_end in _extract_fn_decl_and_body_spans(
                            prod_masked
                        ):
                            if "zeroize" not in fn_name.lower():
                                continue
                            if _has_test_attribute(prod_masked, decl_start, literal_ranges):
                                continue
                            fn_body = prod_masked[body_start:body_end]
                            for fm in _NON_VOLATILE_ZERO_FILL_RE.finditer(fn_body):
                                abs_pos = body_start + fm.start()
                                line_no = filtered.count("\n", 0, abs_pos) + 1
                                errors.append(
                                    f"{rel_posix}:{line_no}: stack-buf-zeroize lint: production "
                                    f"zeroization function `fn {fn_name}` uses non-volatile `.fill(0)` "
                                    "(vulnerable to Dead Store Elimination); use `volatile_zeroize` / "
                                    "`core::ptr::write_volatile` or `zeroize::Zeroize` instead"
                                )

                    if (
                        workspace_name == "examples"
                        and crate_dir.name in _UTF8_NO_PANIC_CRATES
                        and scan_dir.name == "src"
                        and "from_utf8" in prod_masked
                    ):
                        for um in _FROM_UTF8_CALL_RE.finditer(prod_masked):
                            close_end = _find_matching_paren_end(prod_masked, um.end() - 1)
                            if close_end is None:
                                continue
                            chain = _PANIC_CHAIN_CALL_RE.match(prod_masked[close_end:])
                            if chain:
                                line_no = filtered.count("\n", 0, um.start()) + 1
                                errors.append(
                                    f"{rel_posix}:{line_no}: nostd-utf8-panic lint: non-test code "
                                    f"calls `from_utf8(...).{chain.group(1)}(...)` in "
                                    f"`examples/{crate_dir.name}/src/`; propagate UTF-8 errors via "
                                    "`Result` / `try_as_str` instead of panicking"
                                )


_CANONICAL_ENCODER_FILES: Tuple[str, ...] = (
    "examples/level-11-security/src/policy/provenance.rs",
    "examples/level-09-crypto-pqc/src/framing.rs",
    "examples/level-09-crypto-pqc/src/tokens.rs",
    "examples/level-09-crypto-pqc/src/aead/envelope.rs",
    "examples/level-09-crypto-pqc/src/pqc/kem_hybrid.rs",
)

def verify_level04_tokio_no_production_panics(
    filtered_raw: str,
    masked_code: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject production `.expect()` and `assert_eq!` panics in `examples/level-04-tokio/src/`
    outside `#[cfg(test)]` items via `ex-guard-audit`."""
    del masked_code
    base_name = rel_posix.rsplit("/", 1)[-1]
    if base_name == "tests.rs" or base_name.endswith("_tests.rs") or base_name.startswith("tests_"):
        return
    for finding in audit_ast_checks_via_audit(
        filtered_raw, ["prod_panics"], skip_cfg_test=True
    ):
        kind = str(finding.get("kind", ""))
        item_name = str(finding.get("item_name", ""))
        if kind == "prod_expect":
            token = ".expect(...)"
        elif kind == "prod_panic_macro" and item_name == "assert_eq!":
            token = "assert_eq!(...)"
        else:
            continue
        line_no = int(finding.get("line", 1))
        errors.append(
            f"{rel_posix}:{line_no}: level04-tokio-no-panic lint: production code in "
            f"`examples/level-04-tokio/src/` calls `{token}` outside `#[cfg(test)]`; "
            "return a typed `Result` error instead of panicking"
        )


def verify_level12_verification_no_production_expect(
    filtered_raw: str,
    masked_code: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject production `.expect()` calls in `examples/level-12-verification/src/`
    outside `#[cfg(test)]` items via `ex-guard-audit`."""
    del masked_code
    base_name = rel_posix.rsplit("/", 1)[-1]
    if base_name == "tests.rs" or base_name.endswith("_tests.rs") or base_name.startswith("tests_"):
        return
    for finding in audit_ast_checks_via_audit(
        filtered_raw, ["prod_panics"], skip_cfg_test=True
    ):
        if str(finding.get("kind", "")) != "prod_expect":
            continue
        line_no = int(finding.get("line", 1))
        errors.append(
            f"{rel_posix}:{line_no}: level12-verification-no-expect lint: production code in "
            "`examples/level-12-verification/src/` calls `.expect(...)` outside `#[cfg(test)]`; "
            "return a typed `Result` error instead of panicking"
        )


_TTL_STORE_DUP_HMAC_FNS: frozenset[str] = frozenset(
    {
        "init_hmac_sha256",
        "finalize_hmac_digest",
        "compute_hs256_mac_length_prefixed",
        "compute_hs256_mac_framed",
    }
)


def verify_shared_primitive_deduplication(
    filtered_raw: str,
    masked_code: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject local re-definitions of shared bounded-I/O, HMAC framing, and Ed25519 primitives:
    1. `examples/level-03-cli/src/main.rs` must delegate to `level_03_core_lib::filter_lines_bounded`
       rather than defining a local `fn filter_lines_bounded`.
    2. `examples/ttl-store/src/**` must delegate to `secret_primitives::hmac_framing`
       rather than duplicating `init_hmac_sha256`, `finalize_hmac_digest`,
       `compute_hs256_mac_length_prefixed`, or `compute_hs256_mac_framed`.
    3. Workspace files outside `examples/token-primitives/` must reuse
       `token_primitives::CanonicalEd25519Key` rather than duplicating `fn is_canonical_ed25519_y`.
    """
    del masked_code
    sym_idx = symbol_index_via_audit(filtered_raw)
    prod_fns = [fn for fn in sym_idx.functions if not fn.in_cfg_test]
    if rel_posix == "examples/level-03-cli/src/main.rs":
        for fn in prod_fns:
            if fn.name == "filter_lines_bounded":
                errors.append(
                    f"{rel_posix}:{fn.start_line}: shared-primitive-dedup lint: "
                    "`examples/level-03-cli/src/main.rs` must not define a local "
                    "`fn filter_lines_bounded`; delegate to `level_03_core_lib::filter_lines_bounded`"
                )
    elif rel_posix.startswith("examples/ttl-store/src/"):
        for fn in prod_fns:
            if fn.name in _TTL_STORE_DUP_HMAC_FNS:
                errors.append(
                    f"{rel_posix}:{fn.start_line}: shared-primitive-dedup lint: "
                    f"`examples/ttl-store` must not duplicate `fn {fn.name}`; "
                    "delegate to `secret_primitives::hmac_framing` instead"
                )

    if not rel_posix.startswith("examples/token-primitives/"):
        for fn in prod_fns:
            if fn.name == "is_canonical_ed25519_y":
                errors.append(
                    f"{rel_posix}:{fn.start_line}: shared-primitive-dedup lint: "
                    "duplicated `fn is_canonical_ed25519_y` outside `examples/token-primitives/`; "
                    "reuse `token_primitives::CanonicalEd25519Key` instead"
                )


def verify_canonical_encoder_no_panics(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify L9/L11 canonical encoder modules contain zero `.expect()`/`.unwrap()` panic paths
    outside `#[cfg(test)]`."""
    for rel_posix in _CANONICAL_ENCODER_FILES:
        rs_file = repo_root / rel_posix
        if not rs_file.is_file():
            continue
        raw = snapshot_read_text(rs_file)
        if SECURITY_DRIFT_LINT_ALLOW_FILE_RE.search(raw):
            continue
        filtered = _strip_rust_file_exemptions(raw)
        for finding in audit_ast_checks_via_audit(
            filtered, ["prod_panics"], skip_cfg_test=True
        ):
            kind = str(finding.get("kind", ""))
            if kind not in ("prod_expect", "prod_unwrap"):
                continue
            method = str(finding.get("item_name", "expect" if kind == "prod_expect" else "unwrap"))
            line_no = int(finding.get("line", 1))
            errors.append(
                f"{rel_posix}:{line_no}: canonical-encoder-no-panic lint: production canonical "
                f"encoder calls `.{method}(...)` outside `#[cfg(test)]`; propagate errors "
                "via `Result` instead of panicking"
            )


_DURABLE_DTO_NAME_RE = re.compile(
    r"(?:State|Record|Snapshot|Entry|Header|Config|Metadata|Dto|Schema|Message|Payload|Event|Frame|Manifest|Spec)$"
)

_DURABLE_OPT_IN_RE = re.compile(
    r"//\s*verify:\s*(?:durable-dto|in-memory-test-double)\b",
    re.IGNORECASE,
)

_DISK_PERSISTENCE_PRIMITIVE_RE = re.compile(
    r"\b(?:"
    r"sync_all|sync_data|fsync|fdatasync|OpenOptions|"
    r"std::fs|tokio::fs|libsql|sqlx|redb|sled|"
    r"File::create|File::open|File::options|std::fs::File"
    r")\b"
)


def verify_durable_persistent_honesty(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify every `struct Durable*` / `struct Persistent*` in `examples/` uses real disk persistence.

    Exempts explicit serializable state/record DTOs (e.g. `PersistentState`, `DurableRecord`)
    and structs explicitly annotated with `// verify: durable-dto` or
    `// verify: in-memory-test-double` on the line above or in the file header.
    """
    examples_dir = repo_root / "examples"
    if not examples_dir.is_dir():
        return

    crate_disk_cache: Dict[pathlib.Path, bool] = {}

    def _crate_has_disk_persistence(rs_file: pathlib.Path) -> bool:
        cur = rs_file.parent
        crate_dir = rs_file.parent
        while cur != repo_root and cur.parent != cur:
            if (cur / "Cargo.toml").is_file():
                crate_dir = cur
                break
            cur = cur.parent
        cached = crate_disk_cache.get(crate_dir)
        if cached is not None:
            return cached
        src_dir = crate_dir / "src"
        search_root = src_dir if src_dir.is_dir() else crate_dir
        found = False
        for sibling in snapshot_iter_rs_files(search_root):
            if not sibling.is_file():
                continue
            sib_raw = snapshot_read_text(sibling)
            sib_masked = lex_rust2024_via_audit(sib_raw).masked_code
            sib_prod = _mask_cfg_test_using_audit(sib_raw, sib_masked)
            if _DISK_PERSISTENCE_PRIMITIVE_RE.search(sib_prod):
                found = True
                break
        crate_disk_cache[crate_dir] = found
        return found

    for rs_file in snapshot_iter_rs_files(examples_dir):
        if not rs_file.is_file():
            continue
        rel = rs_file.relative_to(repo_root)
        if any(part in ("target", ".git", "tests") for part in rel.parts):
            continue
        raw = snapshot_read_text(rs_file)
        if _DURABLE_OPT_IN_RE.search(raw):
            continue
        sym_idx = symbol_index_via_audit(raw)
        durable_structs = [
            st
            for st in sym_idx.structs
            if not st.in_cfg_test and st.name.startswith(("Durable", "Persistent"))
        ]
        if not durable_structs:
            continue
        masked = lex_rust2024_via_audit(raw).masked_code
        prod_masked = _mask_cfg_test_using_audit(raw, masked)
        has_disk = bool(_DISK_PERSISTENCE_PRIMITIVE_RE.search(prod_masked)) or _crate_has_disk_persistence(rs_file)
        if has_disk:
            continue
        rel_posix = rel.as_posix()
        for st in durable_structs:
            if _DURABLE_DTO_NAME_RE.search(st.name):
                continue
            errors.append(
                f"{rel_posix}:{st.start_line}: durable-naming-honesty lint: `struct {st.name}` "
                "claims durability/persistence without real disk persistence primitives "
                "(`sync_all`, `fsync`, `OpenOptions`, `std::fs`, `tokio::fs`, `libsql`, `sqlx`, `redb`); "
                "implement real disk persistence, rename as an in-memory store, or annotate as a DTO "
                "(`// verify: durable-dto`)"
            )


_L09_VM_LESSON_REL = "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md"
_L09_AEAD_LESSON_REL = "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md"
_L09_VM_FN_RE = re.compile(r"\bfn\s+(?P<name>run_arith|host_emit|run_sandbox)\b")
_L09_VM_UNCHECKED_INDEX_RE = re.compile(r"\b(?P<buf>st|stack|slots|out|mem|code)\s*\[")
_L09_IMPL_AEAD_OPENER_RE = re.compile(r"\bimpl\b[^{;]*\bAeadOpener\b[^{;]*\{")
_L09_IMPL_SEALED_ENVELOPE_RE = re.compile(r"\bimpl\b[^{;]*\bSealedEnvelope\b[^{;]*\{")
_L09_FN_OPEN_IN_PLACE_RE = re.compile(r"\bfn\s+open_in_place\b")
_L09_FN_OPEN_RECORD_RE = re.compile(r"\bfn\s+open_record\b")
_L09_INBOUND_NONCE_ZEROIZE_RE = re.compile(
    r"\b(?:Zeroizing|AesGcmInboundNonce|derive_inbound_nonce)\b"
)
_L09_ENVELOPE_AAD_LEN_CALL_RE = re.compile(r"\benvelope_aad_len\s*\(")
_L09_UNWRAP_DEK_CALL_RE = re.compile(r"\bunwrap_dek\s*\(")


def _extract_named_fn_body(masked_code: str, fn_match: re.Match[str]) -> Optional[str]:
    """Extract the `{ ... }` body of a Rust function starting from its `fn <name>` match."""
    paren_open = masked_code.find("(", fn_match.end())
    if paren_open == -1:
        return None
    paren_close = _skip_balanced_delims(masked_code, paren_open, "(", ")")
    if paren_close is None:
        return None
    brace_open = masked_code.find("{", paren_close)
    semi_pos = masked_code.find(";", paren_close)
    if brace_open == -1 or (semi_pos != -1 and semi_pos < brace_open):
        return None
    return _extract_brace_body(masked_code, brace_open)


def verify_level09_security_parity(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Level 9 fail-closed VM indexing and AEAD hygiene invariants in positive lesson blocks.

    Skips intentional near-miss blocks (`compile_fail`, `runtime_fail`, or `// ❌`).
    """
    if (
        "// ❌" in block.body
        or "compile_fail" in block.info_tokens
        or "runtime_fail" in block.info_tokens
    ):
        return

    rel_posix = snapshot_rel_posix(block.file_path, repo_root)
    if rel_posix not in (_L09_VM_LESSON_REL, _L09_AEAD_LESSON_REL):
        return

    loc = f"{rel_posix}:{block.line_no}"
    masked = _mask_rust_strings_and_comments(block.body)

    if rel_posix == _L09_VM_LESSON_REL:
        for fn_match in _L09_VM_FN_RE.finditer(masked):
            fn_name = fn_match.group("name")
            fn_body = _extract_named_fn_body(masked, fn_match)
            if fn_body is None:
                continue
            bad_bufs = sorted(
                {m.group("buf") for m in _L09_VM_UNCHECKED_INDEX_RE.finditer(fn_body)}
            )
            if bad_bufs:
                buf_list = ", ".join(f"`{b}[...]`" for b in bad_bufs)
                errors.append(
                    f"{loc}: level09-vm-indexing-parity lint: fail-closed VM function "
                    f"`{fn_name}` uses unchecked direct indexing ({buf_list}); "
                    "use `.get(...)` / `.get_mut(...)` with explicit error variants instead"
                )
        return

    # Level 9.2 AEAD & SealedEnvelope hygiene parity checks.
    for impl_match in _L09_IMPL_AEAD_OPENER_RE.finditer(masked):
        impl_body = _extract_brace_body(masked, impl_match.end() - 1)
        if impl_body is None:
            continue
        for fn_match in _L09_FN_OPEN_IN_PLACE_RE.finditer(impl_body):
            fn_body = _extract_named_fn_body(impl_body, fn_match)
            if fn_body is None:
                continue
            if not _L09_INBOUND_NONCE_ZEROIZE_RE.search(fn_body):
                errors.append(
                    f"{loc}: level09-aead-hygiene-parity lint: `AeadOpener::open_in_place` "
                    "must wrap the derived inbound nonce in `Zeroizing` (or `AesGcmInboundNonce`) "
                    "so the `static_iv` copy is zeroized on return"
                )

    for impl_match in _L09_IMPL_SEALED_ENVELOPE_RE.finditer(masked):
        impl_body = _extract_brace_body(masked, impl_match.end() - 1)
        if impl_body is None:
            continue
        for fn_match in _L09_FN_OPEN_RECORD_RE.finditer(impl_body):
            fn_body = _extract_named_fn_body(impl_body, fn_match)
            if fn_body is None:
                continue
            aad_match = _L09_ENVELOPE_AAD_LEN_CALL_RE.search(fn_body)
            unwrap_match = _L09_UNWRAP_DEK_CALL_RE.search(fn_body)
            if aad_match is None:
                errors.append(
                    f"{loc}: level09-aead-hygiene-parity lint: `SealedEnvelope::open_record` "
                    "must validate `envelope_aad_len(...)` before calling KMS `unwrap_dek(...)`"
                )
            elif unwrap_match is not None and aad_match.start() > unwrap_match.start():
                errors.append(
                    f"{loc}: level09-aead-hygiene-parity lint: `SealedEnvelope::open_record` "
                    "calls `envelope_aad_len(...)` after `unwrap_dek(...)`; validate AAD length "
                    "before invoking KMS `unwrap_dek(...)`"
                )


_HARDCODED_2023_TIMESTAMP_RE = re.compile(r"\b1_?700_?000(?:_?\d{3})?\b")
_AUTH_TOKEN_CONTEXT_RE = re.compile(
    r"\b(?:auth|token|jwt|paseto|oauth|oidc|claims|exp|iat|nbf|now_unix|bearer|session)\b",
    re.I,
)
_UNIT_TEST_ATTR_RE = re.compile(r"#\[\s*(?:[A-Za-z_]\w*::)*test\b")
_DETERMINISTIC_CLOCK_ALLOW_RE = re.compile(r"//\s*deterministic-clock-test\b")


def verify_no_hardcoded_past_clock_timestamps(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Flag hardcoded 2023/past-clock Unix timestamps (`1_700_000_...` / `1700000...`)
    as current time in `level-*/*.md` auth/token code blocks outside deterministic tests.
    """
    rel_posix = snapshot_rel_posix(block.file_path, repo_root)
    rel_parts = rel_posix.split("/")
    rel_name = rel_parts[-1]
    if not rel_parts or not rel_parts[0].startswith("level-") or rel_name == "README.md":
        return

    tokens = block.info_tokens
    if "compile_fail" in tokens or "// ❌" in block.body:
        return
    if _DETERMINISTIC_CLOCK_ALLOW_RE.search(block.body):
        return

    code_no_comments = strip_line_comments(block.body)
    if not code_no_comments.strip():
        return
    if _UNIT_TEST_ATTR_RE.search(code_no_comments) or "#[cfg(test)]" in code_no_comments:
        return

    is_auth_file = any(
        kw in rel_name.lower() for kw in ("auth", "token", "jwt", "paseto", "oauth", "api-key")
    )
    if not is_auth_file and not _AUTH_TOKEN_CONTEXT_RE.search(code_no_comments):
        return

    match = _HARDCODED_2023_TIMESTAMP_RE.search(code_no_comments)
    if match is not None:
        loc = f"{rel_posix}:{block.line_no}"
        errors.append(
            f"{loc}: hardcoded-past-clock lint: hardcoded 2023 Unix timestamp "
            f"`{match.group(0)}` found in auth/token lesson block; use "
            "`SystemTime::now()` for runtime clocks (or isolate fixed clocks inside "
            "`#[test]` / `// deterministic-clock-test`)"
        )


_CONCURRENCY_LIMIT_LAYER_RE = re.compile(r"\bConcurrencyLimitLayer\b")
_ROUTER_NEW_RE = re.compile(r"\bRouter::new\s*\(")
_ROUTER_ROUTE_CALL_RE = re.compile(r"\.\s*route\s*\(")
_ROUTER_LAYER_CONCURRENCY_RE = re.compile(
    r"\.\s*layer\s*\([^;]*\bConcurrencyLimitLayer\b", re.S
)
_SERVER_WIDE_SERVICE_BUILDER_RE = re.compile(
    r"\bServiceBuilder::new\s*\([^;]*\bConcurrencyLimitLayer\b[^;]*\.\s*service\s*\(",
    re.S,
)
_PER_ROUTE_CONTRAST_COMMENT_RE = re.compile(
    r"(?:per-route|لكل\s+مسار|anti-pattern|خادع|server-wide|على\s+مستوى\s+الخادم)",
    re.I,
)


def verify_concurrency_limit_per_route_guardrail(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Flag multi-route `Router::new().route(...).route(...).layer(...ConcurrencyLimitLayer...)`
    in non-near-miss lesson blocks unless explicitly contrasting per-route vs server-wide behavior.
    """
    rel_posix = snapshot_rel_posix(block.file_path, repo_root)
    rel_parts = rel_posix.split("/")
    if not rel_parts or not rel_parts[0].startswith("level-") or rel_parts[-1] == "README.md":
        return

    tokens = block.info_tokens
    if "compile_fail" in tokens or "ignore" in tokens or "// ❌" in block.body:
        return
    if _PER_ROUTE_CONTRAST_COMMENT_RE.search(block.body):
        return

    code_no_comments = strip_line_comments(block.body)
    if not _CONCURRENCY_LIMIT_LAYER_RE.search(code_no_comments):
        return
    if _SERVER_WIDE_SERVICE_BUILDER_RE.search(code_no_comments):
        return

    for stmt in code_no_comments.split(";"):
        if not _ROUTER_NEW_RE.search(stmt):
            continue
        if len(_ROUTER_ROUTE_CALL_RE.findall(stmt)) < 2:
            continue
        if _ROUTER_LAYER_CONCURRENCY_RE.search(stmt):
            loc = f"{rel_posix}:{block.line_no}"
            errors.append(
                f"{loc}: concurrency-limit-per-route lint: multi-route `Router::new().route(...).route(...).layer(...ConcurrencyLimitLayer...)` "
                "applies concurrency limits per-route rather than server-wide in Axum; wrap the entire `Router` "
                "externally with `ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(...)).service(router)`"
            )
            return


_L05_FN_MAIN_RE = re.compile(r"\bfn\s+main\s*\(")
_L05_AXUM_RE = re.compile(r"\baxum::")
_L05_REQWEST_RE = re.compile(r"\breqwest::")
_L05_PROTO3_RE = re.compile(r'syntax\s*=\s*"proto3"')
_L05_TOWER_LAYER_RE = re.compile(r"\btower::Layer\b")
_L05_PREFIX_LAYER_RE = re.compile(r"\bPrefixLayer\b")
_L05_GRAPHQL_FRAGMENT_RE = re.compile(r"\bfragment\s+[A-Za-z_]\w*\s+on\s+[A-Za-z_]\w*")
_L05_GRAPHQL_CIRCULAR_RE = re.compile(r"(?:Circular\s+Fragments|المقاطع\s+الدائرية)", re.I)
_L05_SQL_JOIN_RE = re.compile(r"\bJOIN\b")
_L05_EXPLAIN_QUERY_PLAN_RE = re.compile(r"\bEXPLAIN\s+QUERY\s+PLAN\b")
_L05_READ_COMMITTED_RE = re.compile(r"\bRead\s+Committed\b")
_L05_SERIALIZABLE_RE = re.compile(r"\bSerializable\b")
_L05_SYSTEM_TIME_NOW_RE = re.compile(r"\bSystemTime::now\s*\(")
_L05_TYPESTATE_SEALED_RE = re.compile(r"\bmod\s+sealed\b")
_L05_TYPESTATE_ENVELOPE_RE = re.compile(r"\b(?:TokenEnvelope|SignedAuthToken|Envelope)\b")
_L05_TYPESTATE_VERIFY_RE = re.compile(r"\bfn\s+verify\b")


def verify_level05_pedagogical_security_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify Level 5 lessons maintain their rebuilt pedagogical and security foundations."""
    l5_dir = repo_root / "level-05-web-and-databases"
    if not l5_dir.is_dir():
        return

    # 5.1: complete fn main Axum server AND reqwest HTTP client call
    p51 = l5_dir / "01-web-apis-axum-hyper-reqwest.md"
    if p51.is_file():
        text = snapshot_read_text(p51)
        rel = p51.relative_to(repo_root)
        rust_blocks = [
            b
            for b in extract_fenced_blocks(p51, text)
            if b.info_tokens and b.info_tokens[0] == "rust"
        ]
        has_axum_main = any(
            _L05_FN_MAIN_RE.search(b.body) and _L05_AXUM_RE.search(b.body)
            for b in rust_blocks
        )
        if not has_axum_main:
            errors.append(
                f"{rel}: level05-parity lint: must contain a complete `fn main` Axum server block"
            )
        if not _L05_REQWEST_RE.search(text):
            errors.append(
                f"{rel}: level05-parity lint: must contain a `reqwest` HTTP client call"
            )

    # 5.1b: proto3 definition, real tower::Layer / PrefixLayer, and server-wide ConcurrencyLimitLayer
    p51b = l5_dir / "01b-grpc-tonic-and-tower-middleware.md"
    if p51b.is_file():
        text = snapshot_read_text(p51b)
        rel = p51b.relative_to(repo_root)
        if not _L05_PROTO3_RE.search(text):
            errors.append(
                f'{rel}: level05-parity lint: must contain a `syntax = "proto3"` .proto definition'
            )
        if not (_L05_TOWER_LAYER_RE.search(text) and _L05_PREFIX_LAYER_RE.search(text)):
            errors.append(
                f"{rel}: level05-parity lint: must teach real `tower::Layer` / `PrefixLayer`"
            )
        if not _SERVER_WIDE_SERVICE_BUILDER_RE.search(text):
            errors.append(
                f"{rel}: level05-parity lint: must include server-wide `ServiceBuilder::new()...ConcurrencyLimitLayer...service(...)` guidance"
            )

    # 5.1c: GraphQL fragment syntax including circular fragments
    p51c = l5_dir / "01c-graphql-in-rust-and-security.md"
    if p51c.is_file():
        text = snapshot_read_text(p51c)
        rel = p51c.relative_to(repo_root)
        if not _L05_GRAPHQL_FRAGMENT_RE.search(text):
            errors.append(
                f"{rel}: level05-parity lint: must teach GraphQL `fragment <Name> on <Type>` syntax"
            )
        if not _L05_GRAPHQL_CIRCULAR_RE.search(text):
            errors.append(
                f"{rel}: level05-parity lint: must teach circular GraphQL fragments (`Circular Fragments`)"
            )

    # 5.2: JOIN, EXPLAIN QUERY PLAN, and SQL isolation levels (Read Committed, Serializable)
    p52 = l5_dir / "02-databases-sqlx-libsql-diesel.md"
    if p52.is_file():
        text = snapshot_read_text(p52)
        rel = p52.relative_to(repo_root)
        if not _L05_SQL_JOIN_RE.search(text):
            errors.append(f"{rel}: level05-parity lint: must teach SQL `JOIN`")
        if not _L05_EXPLAIN_QUERY_PLAN_RE.search(text):
            errors.append(
                f"{rel}: level05-parity lint: must teach `EXPLAIN QUERY PLAN`"
            )
        if not (_L05_READ_COMMITTED_RE.search(text) and _L05_SERIALIZABLE_RE.search(text)):
            errors.append(
                f"{rel}: level05-parity lint: must teach SQL isolation levels (`Read Committed` and `Serializable`)"
            )

    # 5.3: SystemTime::now() (zero hardcoded 2023 clock) and bound full-claim typestate verification
    p53 = l5_dir / "03-auth-oauth2-oidc-jwt-paseto.md"
    if p53.is_file():
        text = snapshot_read_text(p53)
        rel = p53.relative_to(repo_root)
        if not _L05_SYSTEM_TIME_NOW_RE.search(text):
            errors.append(
                f"{rel}: level05-parity lint: must use `SystemTime::now()` for live clock verification"
            )
        if _HARDCODED_2023_TIMESTAMP_RE.search(text):
            errors.append(
                f"{rel}: level05-parity lint: must have zero hardcoded 2023 (`1_700_000_...`) timestamps"
            )
        if not (
            _L05_TYPESTATE_SEALED_RE.search(text)
            and _L05_TYPESTATE_ENVELOPE_RE.search(text)
            and _L05_TYPESTATE_VERIFY_RE.search(text)
        ):
            errors.append(
                f"{rel}: level05-parity lint: must teach bound full-claim typestate verification (`mod sealed`, `TokenEnvelope`, `fn verify`)"
            )


_BFT_HARDCODED_SAFETY_FIELD_RE = re.compile(r"\bsafety_preserved\s*:\s*true\b")
_BFT_HARDCODED_SAFETY_LET_RE = re.compile(
    r"\blet\s+safety_preserved(?:\s*:\s*bool)?\s*=\s*true\s*;"
)


def verify_bft_no_hardcoded_safety_preserved(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject hardcoded literal `safety_preserved: true` in non-test Rust production code.

    Scans `examples/` and `exercises/` (excluding `tests/`, `*_tests.rs`, `*_test.rs`,
    `exercises/ex-guard-audit/`, and inline `#[cfg(test)]` items via `ex-guard-audit`)
    so BFT/consensus simulators always compute safety via a real invariant check.
    """
    for subdir in ("examples", "exercises"):
        root_sub = repo_root / subdir
        if not root_sub.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(root_sub):
            rel = rs_file.relative_to(repo_root)
            rel_posix = rel.as_posix()
            if (
                "tests" in rel.parts
                or rel.name.endswith(("_tests.rs", "_test.rs"))
                or rel_posix.startswith("exercises/ex-guard-audit/")
            ):
                continue
            raw_text = snapshot_read_text(rs_file)
            if "safety_preserved" not in raw_text:
                continue
            non_test = strip_cfg_test_via_audit(raw_text)
            masked = lex_rust2024_via_audit(non_test).masked_code
            for pat in (_BFT_HARDCODED_SAFETY_FIELD_RE, _BFT_HARDCODED_SAFETY_LET_RE):
                for m in pat.finditer(masked):
                    line_no = masked.count("\n", 0, m.start()) + 1
                    errors.append(
                        f"{rel_posix}:{line_no}: bft-safety-honesty lint: hardcoded literal "
                        f"`safety_preserved: true` in non-test production code; compute safety "
                        f"via a real invariant check (e.g. `self.check_safety(...)`) instead"
                    )




