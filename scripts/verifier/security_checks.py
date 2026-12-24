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
    audit_ast_checks_via_audit,
    lex_rust2024_via_audit,
)
from verifier.snapshot import (  # noqa: E402
    RepoSnapshot,
    get_active_snapshot,
    snapshot_iter_manifests,
    snapshot_iter_rs_files,
    snapshot_iter_sh_files,
    snapshot_read_text,
    use_snapshot,
)
from verifier.core import (  # noqa: E402
    ALLOWED_UNSAFE_CRATES,
    BARE_BLACK_BOX_CALL_RE,
    CANONICAL_PORT_REJECTION_VECTORS,
    CHECKED_ARITH_OPTION_ORD_RE,
    CONDITIONAL_SELECT_CALL_RE,
    CT_EQ_HELPER_NAME_RE,
    CT_SELECT_SWAP_HELPER_NAME_RE,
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
    HINT_BLACK_BOX_CALL_RE,
    IMPORTED_BLACK_BOX_RE,
    IMPORTED_HINT_MOD_RE,
    IMPORTED_SUBTLE_CT_EQ_RE,
    IMPORTED_SUBTLE_SELECT_RE,
    IN_FILE_CT_DELEGATION_RE,
    JWT_AUD_STRING_RE,
    JWT_CASE_SENSITIVE_TYP_RE,
    JWT_CLAIMS_FIELD_RE,
    JWT_CLAIMS_STRUCT_RE,
    JWT_LEEWAY_ASSIGN_RE,
    JWT_LIFETIME_BOUND_GUARD_RE,
    JWT_NBF_EXP_WINDOW_GUARD_RE,
    JWT_TIMESTAMP_USIZE_RE,
    JWT_VALIDATE_NBF_RE,
    JWT_VALIDATION_NEW_RE,
    MAX_JWT_LEEWAY_SECS,
    METHOD_CT_EQ_CALL_RE,
    PASETORS_IMPLICIT_ASSERTION_RE,
    PUB_FIELD_RE,
    PUB_UNIT_STRUCT_DECL_RE,
    RETENTION_LEEWAY_FN_RE,
    REVOCATION_STORE_TRAIT_RE,
    SEALED_IMPL_FOR_RE,
    SEALED_MOD_TRAIT_DECL_RE,
    SECURITY_DRIFT_LINT_ALLOW_FILE_RE,
    SECURITY_DRIFT_LINT_ALLOW_RE,
    SERDE_DERIVE_RE,
    SIMPLE_STRUCT_DECL_RE,
    STD_HINT_BLACK_BOX_CALL_RE,
    SUBTLE_CONDITIONAL_SELECT_RE,
    SUBTLE_CT_EQ_RE,
    TYPESTATE_LINT_ALLOW_FILE_RE,
    TYPESTATE_LINT_ALLOW_RE,
    UNIMPLEMENTED_STUB_RE,
    UNQUALIFIED_SEALED_IMPL_FOR_RE,
    WEBHOOK_MAC_CALL_RE,
    WEBHOOK_MAC_UPDATE_CALL_RE,
    WEBHOOK_NONCE_IDENT_RE,
    WEBHOOK_NONCE_PARAM_RE,
    ZST_STRUCT_DECL_RE,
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
) -> None:
    """Shared typestate hardening checks for lesson Rust blocks and workspace `.rs` files."""
    findings = audit_ast_checks_via_audit(
        code,
        ["typestate"],
        require_inline_mod=require_inline_mod,
        check_sealed_unit_markers=check_sealed_unit_markers,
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
    `// typestate-lint: allow`.
    """
    if TYPESTATE_LINT_ALLOW_RE.search(block.body):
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
    rel = rs_file.relative_to(repo_root)
    if "tests" in rel.parts and "ui" in rel.parts:
        return
    if TYPESTATE_LINT_ALLOW_FILE_RE.search(text):
        return
    filtered_raw = _strip_rust_file_exemptions(text, allow_re=TYPESTATE_LINT_ALLOW_RE)
    _verify_typestate_code(
        filtered_raw,
        rel.as_posix(),
        errors,
        require_inline_mod=False,
        check_sealed_unit_markers=True,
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



_ASYNC_FN_DECL_RE = re.compile(
    r"\basync\s+(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)

_SPAWN_BLOCKING_CALL_RE = re.compile(r"\bspawn_blocking\s*\(")

_BLOCKING_IN_ASYNC_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bstd\s*::\s*fs\s*::"), "std::fs::*"),
    (re.compile(r"\bstd\s*::\s*thread\s*::\s*sleep\b"), "std::thread::sleep"),
    (re.compile(r"\bstd\s*::\s*net\s*::\s*Tcp\w*\b"), "std::net::Tcp*"),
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



def _mask_spawn_blocking_calls(body: str) -> str:
    """Replace argument spans of `spawn_blocking(...)` calls with spaces."""
    spans: List[Tuple[int, int]] = []
    for m in _SPAWN_BLOCKING_CALL_RE.finditer(body):
        open_paren = m.end() - 1
        close_end = _skip_balanced(body, open_paren, "(", ")")
        if close_end > open_paren:
            spans.append((open_paren, close_end))
    if not spans:
        return body
    return _mask_spans(body, spans)



_STD_FS_USE_RE = re.compile(r"\buse\s+std\s*::\s*(?:fs\b|\{[^}]*\bfs\b)")
_TOKIO_FS_USE_RE = re.compile(r"\buse\s+tokio\s*::\s*(?:fs\b|\{[^}]*\bfs\b)")
_STD_THREAD_USE_RE = re.compile(r"\buse\s+std\s*::\s*(?:thread\b|\{[^}]*\bthread\b)")
_IMPORTED_FS_CALL_RE = re.compile(r"(?<![:\w])fs\s*::\s*[a-z_]\w*\s*\(")
_IMPORTED_THREAD_SLEEP_RE = re.compile(r"(?<![:\w])thread\s*::\s*sleep\s*\(")
_CFG_TEST_ITEM_RE = re.compile(
    r"#\[\s*cfg\s*\(\s*(?:test|all\s*\([^)]*\btest\b[^)]*\))\s*\)\s*\]"
    r"(?:\s*#\[[^\]]*\])*\s*"
    r"(?:pub(?:\s*\([^)]*\))?\s+)?"
    r"(?:(?:async|unsafe|const)\s+)*(?:mod|fn)\b"
)


def _strip_cfg_test_items(masked: str) -> str:
    """Mask `#[cfg(test)]`-annotated `mod` and `fn` bodies with spaces."""
    spans: List[Tuple[int, int]] = []
    for m in _CFG_TEST_ITEM_RE.finditer(masked):
        open_brace = _find_async_fn_body_open_brace(masked, m.end())
        if open_brace is None:
            continue
        close_end = _skip_balanced(masked, open_brace, "{", "}")
        if close_end > open_brace:
            spans.append((m.start(), close_end))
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
    masked = _mask_rust_strings_and_comments(raw_code)
    if skip_cfg_test:
        masked = _strip_cfg_test_items(masked)
    uses_std_fs = bool(_STD_FS_USE_RE.search(masked)) and not bool(_TOKIO_FS_USE_RE.search(masked))
    uses_std_thread = bool(_STD_THREAD_USE_RE.search(masked))
    for fn_match in _ASYNC_FN_DECL_RE.finditer(masked):
        fn_name = fn_match.group(1)
        open_brace = _find_async_fn_body_open_brace(masked, fn_match.end())
        if open_brace is None:
            continue
        body = _extract_brace_body(masked, open_brace)
        if body is None:
            continue
        sanitized_body = _mask_spawn_blocking_calls(body)
        reported: Set[str] = set()
        for pattern, label in _BLOCKING_IN_ASYNC_PATTERNS:
            if pattern.search(sanitized_body):
                reported.add(label)
                errors.append(
                    f"{loc}: security-drift lint: positive `async fn {fn_name}` calls blocking "
                    f"`{label}` directly on the async runtime; use async Tokio I/O (`tokio::fs` / "
                    "`tokio::time::sleep` / `tokio::net`) or offload via `tokio::task::spawn_blocking`"
                )
        if uses_std_fs and "std::fs::*" not in reported and _IMPORTED_FS_CALL_RE.search(sanitized_body):
            errors.append(
                f"{loc}: security-drift lint: positive `async fn {fn_name}` calls blocking "
                "`std::fs::*` (via imported `fs::*`) directly on the async runtime; use "
                "`tokio::fs` or offload via `tokio::task::spawn_blocking`"
            )
        if (
            uses_std_thread
            and "std::thread::sleep" not in reported
            and _IMPORTED_THREAD_SLEEP_RE.search(sanitized_body)
        ):
            errors.append(
                f"{loc}: security-drift lint: positive `async fn {fn_name}` calls blocking "
                "`std::thread::sleep` (via imported `thread::sleep`) directly on the async runtime; "
                "use `tokio::time::sleep` or offload via `tokio::task::spawn_blocking`"
            )



_DRIFTED_L6_AUTH_ISSUER_NEW_RE = re.compile(r"\bAuthIssuer\s*::\s*new\s*\(")
_DRIFTED_L6_STORED_PASSKEY_LITERAL_RE = re.compile(r"\bStoredPasskey\s*\{")


def verify_security_drift_guardrails(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject known auth/JWT, GraphQL, async blocking-I/O, and constant-time regressions in positive lesson blocks.

    Intentional negative demos tagged as near-miss blocks (`// ❌` or `compile_fail`)
    are exempt.
    """
    if ("// ❌" in block.body) or ("compile_fail" in block.info_tokens):
        return

    rel = block.file_path.relative_to(repo_root)
    loc = f"{rel}:{block.line_no}"
    code = strip_line_comments(block.body)
    _verify_security_drift_code(block.body, code, loc, errors, check_external_serde=True)
    verify_blocking_in_async_guardrails(block.body, loc, errors)
    verify_constant_time_helper_guardrails(block.body, loc, errors)
    verify_auth_extractor_encapsulation_guardrails(block.body, loc, errors)
    verify_session_auth_security_drift_guardrails(block.body, loc, errors)
    if rel.parts and rel.parts[0] == "level-06-web-and-application-security":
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
    out_lines: List[str] = []
    in_compile_fail_doc = False
    doc_fence_char = ""
    doc_fence_len = 0

    for line in text.splitlines():
        stripped = line.lstrip()
        doc_match = re.match(r"^(///|//!)(.*)$", stripped)
        if in_compile_fail_doc:
            if doc_match:
                doc_body = doc_match.group(2)
                if _is_fence_close(doc_body, doc_fence_char, doc_fence_len):
                    in_compile_fail_doc = False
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
                    continue

        if "// ❌" in line or allow_re.search(line):
            continue

        out_lines.append(line)

    return "\n".join(out_lines)



FROM_REQUEST_PARTS_IMPL_RE = re.compile(
    r"\bimpl\b[^{};]*?\bFromRequestParts\b[^{};]*?\bfor\s+"
    r"(?:[A-Za-z_][A-Za-z0-9_]*::)*([A-Za-z_][A-Za-z0-9_]*)\b"
)

RUST_STRUCT_DECL_RE = re.compile(
    r"(?P<vis>\bpub(?:\s*\([^)]*\))?\s+)?\bstruct\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\b"
)

SECURITY_STRUCT_PREFIX_RE = re.compile(
    r"^(?:Authenticated|Verified|Validated|Authorized)"
)

ACTOR_SECURITY_STRUCT_RE = re.compile(r"^(?:Actor|ActorContext)$")

SECURITY_TUPLE_STRUCT_PREFIX_RE = SECURITY_STRUCT_PREFIX_RE

PUB_FIELD_VIS_RE = re.compile(r"^\s*(?:#\[[^\]]*\]\s*)*pub(?:\s*\([^)]*\))?\b")

_AUTH_FN_SIG_RE = re.compile(
    r"\bfn\s+(?P<name>(?:authenticate|verify(?:_[a-z0-9_]+)?|login|sign_in|authorize(?:_[a-z0-9_]+)?))\s*(?:<[^>]*>)?\s*\("
)

_CALLER_EXPECTED_SECRET_PARAM_RE = re.compile(
    r"\b(_?expected_(?:token|secret|password|passphrase|credential|key|api_key|mac|hmac|signature))\s*:"
)

_SESSION_IMPL_HEADER_RE = re.compile(
    r"\bimpl(?:\s*<[^>]*>)?\s+(?:[A-Za-z_]\w*::)*Session(?:\s*<\s*(?P<state>[^>]+?)\s*>)?\s*(?:where\b[^{]*)?\{"
)

_SESSION_CTOR_FN_RE = re.compile(r"\bfn\s+(?P<name>new|new_unauthenticated|unauthenticated)\s*(?:<[^>]*>)?\s*\(")

_ROLE_PARAM_RE = re.compile(r"\b[A-Za-z_]\w*\s*:\s*(?:[A-Za-z_]\w*::)*(?:Role|ActorRole)\b")

_ACTOR_IMPL_HEADER_RE = re.compile(
    r"\bimpl(?:\s*<[^>]*>)?\s+(?:[A-Za-z_]\w*::)*(?P<type>ActorContext|Actor)\b(?:\s*<[^>]*>)?\s*(?:where\b[^{]*)?\{"
)

_ACTOR_PUB_FN_RE = re.compile(
    r"\bpub(?!\s*\()\s+(?:(?:const|async|unsafe)\s+)*fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\("
)

_ACTOR_PRIVILEGED_CTOR_NAME_RE = re.compile(
    r"^(?:admin|member|moderator|superuser|staff|operator|as_admin|as_member|with_role|from_role|for_role)$"
)

_VERIFIER_PARAM_RE = re.compile(
    r"\b(?:SessionVerifier|AuthIssuer|CredentialVerifier|TokenVerifier|AuthVerifier)\b"
)

_SESSION_STRUCT_HEADER_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+(?P<name>(?:[A-Za-z0-9_]*Session))\b(?:\s*<[^>]*>)?\s*(?:where\b[^{;]*)?\{"
)

_REFCELL_VEC_STRING_RE = re.compile(
    r"\b(?:(?:std|core)::cell::)?RefCell\s*<\s*Vec\s*<\s*String\s*>\s*>"
)

_SCOPE_AUTHZ_FN_SIG_RE = re.compile(
    r"\bfn\s+(?P<name>(?:authorize(?:_[a-z0-9_]+)?|require_[a-z0-9_]*scopes?))\s*(?:<[^>]*>)?\s*\("
)

_CALLER_SCOPE_SLICE_PARAM_RE = re.compile(
    r"\b(?P<param>_?(?:caller_scopes|user_scopes|scopes|permissions|grants))\s*:\s*"
    r"(?P<ty>&\s*(?:'[a-zA-Z_][a-zA-Z0-9_]*\s+)?\[\s*(?:&\s*(?:'[a-zA-Z_][a-zA-Z0-9_]*\s+)?str|String)\s*\]"
    r"|Vec\s*<\s*String\s*>)"
)



def _struct_body_has_pub_field(body: str) -> bool:
    """Return True if any top-level field in a tuple or named struct body has `pub` visibility."""
    for raw_field in _split_top_level_commas(body):
        field = raw_field.strip()
        if not field:
            continue
        if PUB_FIELD_VIS_RE.match(field):
            return True
    return False



def verify_auth_extractor_encapsulation_guardrails(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject `pub` fields on `FromRequestParts` extractors and all public security-prefixed structs
    (`Authenticated*`, `Verified*`, `Validated*`, `Authorized*`), both tuple and named-field."""
    for finding in audit_ast_checks_via_audit(code, ["auth_extractor"]):
        detail = str(finding.get("detail", ""))
        if detail:
            errors.append(f"{loc}: {detail}")


def verify_session_auth_security_drift_guardrails(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Detect caller-supplied expected secrets, unauthenticated caller-supplied Role arguments
    on Session constructors, and ephemeral `RefCell<Vec<String>>` audit log fields inside Session."""
    for finding in audit_ast_checks_via_audit(code, ["session_auth"]):
        detail = str(finding.get("detail", ""))
        if detail:
            errors.append(f"{loc}: {detail}")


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
    masked_no_test = _strip_cfg_test_items(masked_code)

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


def verify_primitive_security_policy_enums_and_issuer_guardrails(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject raw `bool` policy fields/params on the 5 targeted primitive APIs and `.expect(` in `HttpsIssuer`."""
    is_token_src = loc.startswith("examples/token-primitives/src/")
    is_authority_src = loc.startswith("examples/authority-primitives/src/")
    is_graphql_src = loc.startswith("examples/graphql-guard-primitives/src/")
    if not (is_token_src or is_authority_src or is_graphql_src):
        return

    non_test = _strip_cfg_test_items(code)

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
        missing_ex10 = [vec for vec in EX10_NOSTD_PARITY_VECTORS if vec not in ex10_text]
        if missing_ex10:
            joined = ", ".join(missing_ex10)
            errors.append(
                f"{ex10_rel}: security-parity lint: missing Level 10 no_std/MMIO/XDP parity "
                f"vector(s): {joined}"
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



_WAVE2_BUILDER_STRUCT_HEAD_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*Builder)\s*<"
)

_WAVE2_OPTION_FIELD_RE = re.compile(
    r":\s*(?:(?:std|core)::option::)?Option\s*<"
)

_WAVE2_PHANTOM_DATA_RE = re.compile(r"\bPhantomData\b")

_WAVE2_FN_BUILD_RE = re.compile(r"\bfn\s+build\s*(?:<[^>]*>)?\s*\(")

_WAVE2_UNWRAP_OR_DEFAULT_RE = re.compile(r"\.\s*unwrap_or_default\s*\(")



def _generics_has_type_param(generic_params: str) -> bool:
    """Return True if a Rust generic parameter list contains at least one type parameter."""
    depth = 0
    parts: List[str] = []
    start = 0
    for idx, ch in enumerate(generic_params):
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(generic_params[start:idx].strip())
            start = idx + 1
    tail = generic_params[start:].strip()
    if tail:
        parts.append(tail)

    for param in parts:
        if not param or param.startswith("'") or param.startswith("const "):
            continue
        return True
    return False



def _line_no_at_offset(code: str, offset: int) -> int:
    return code.count("\n", 0, offset) + 1



def _check_typestate_builder_option_antipattern(
    code: str,
    loc_path: str,
    errors: List[str],
    line_offset: int = 0,
) -> None:
    """Detect generic `*Builder<...>` structs using `Option<...>` + `fn build` `.unwrap_or_default()`."""
    if TYPESTATE_LINT_ALLOW_RE.search(code) or TYPESTATE_LINT_ALLOW_FILE_RE.search(code):
        return

    masked = lex_rust2024_via_audit(code).masked_code
    option_builders: Dict[str, int] = {}

    for m in _WAVE2_BUILDER_STRUCT_HEAD_RE.finditer(masked):
        builder_name = m.group(1)
        lt_idx = m.end() - 1
        gt_idx = _find_matching_angle(masked, lt_idx)
        if gt_idx is None:
            continue
        generic_params = masked[lt_idx + 1 : gt_idx]
        if not _generics_has_type_param(generic_params):
            continue

        # Locate the struct `{ ... }` body (skipping tuple/unit structs).
        semi_idx = masked.find(";", gt_idx + 1)
        brace_idx = masked.find("{", gt_idx + 1)
        if brace_idx == -1 or (semi_idx != -1 and semi_idx < brace_idx):
            continue
        close_brace = _find_matching_brace(masked, brace_idx)
        if close_brace is None:
            continue

        where_tail = masked[gt_idx + 1 : brace_idx]
        struct_body = masked[brace_idx + 1 : close_brace]
        has_state_signal = bool(
            _WAVE2_PHANTOM_DATA_RE.search(struct_body)
            or _WAVE2_STATE_BOUND_RE.search(generic_params)
            or _WAVE2_STATE_BOUND_RE.search(where_tail)
            or _generics_has_type_param(generic_params)
        )
        if has_state_signal and _WAVE2_OPTION_FIELD_RE.search(struct_body):
            option_builders[builder_name] = line_offset + _line_no_at_offset(masked, m.start())

    if not option_builders:
        return

    for builder_name, struct_line in sorted(option_builders.items()):
        impl_re = re.compile(
            r"\bimpl\b(?:\s*<)?[^{;]*\b" + re.escape(builder_name) + r"\b"
        )
        reported = False
        for impl_m in impl_re.finditer(masked):
            if reported:
                break
            search_pos = impl_m.end()
            # Skip optional `<...>` generic arguments right after the builder name.
            ws_pos = search_pos
            while ws_pos < len(masked) and masked[ws_pos].isspace():
                ws_pos += 1
            if ws_pos < len(masked) and masked[ws_pos] == "<":
                gt_idx = _find_matching_angle(masked, ws_pos)
                if gt_idx is not None:
                    search_pos = gt_idx + 1

            brace_idx = masked.find("{", search_pos)
            semi_idx = masked.find(";", search_pos)
            if brace_idx == -1 or (semi_idx != -1 and semi_idx < brace_idx):
                continue
            close_brace = _find_matching_brace(masked, brace_idx)
            if close_brace is None:
                continue

            impl_body = masked[brace_idx + 1 : close_brace]
            for fn_m in _WAVE2_FN_BUILD_RE.finditer(impl_body):
                fn_brace = impl_body.find("{", fn_m.end())
                fn_semi = impl_body.find(";", fn_m.end())
                if fn_brace == -1 or (fn_semi != -1 and fn_semi < fn_brace):
                    continue
                fn_close = _find_matching_brace(impl_body, fn_brace)
                if fn_close is None:
                    continue
                fn_body = impl_body[fn_brace + 1 : fn_close]
                uod_m = _WAVE2_UNWRAP_OR_DEFAULT_RE.search(fn_body)
                if uod_m is not None:
                    abs_offset = brace_idx + 1 + fn_brace + 1 + uod_m.start()
                    uod_line = line_offset + _line_no_at_offset(masked, abs_offset)
                    errors.append(
                        f"{loc_path}:{uod_line}: typestate-builder-option lint: generic typestate "
                        f"builder `{builder_name}` (defined at line {struct_line}) stores fields "
                        "in `Option<...>` and calls `.unwrap_or_default()` inside `fn build`; "
                        "carry field values directly in sealed `Set<T>(T)` state types instead "
                        "of `Option<T>` + `unwrap_or_default()`"
                    )
                    reported = True
                    break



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



_TARGET_FEATURE_UNSAFE_FN_RE = re.compile(
    r"#\[\s*target_feature\s*\([^\]]*\)\s*\]"
    r"(?:\s*#\[[^\]]*\])*"
    r"\s*(?:pub(?:\s*\([^)]*\))?\s+)?"
    r"(?:const\s+)?(?:async\s+)?"
    r"\bunsafe\s+(?:extern\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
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
        raw = snapshot_read_text(rs_file)
        masked = _mask_rust_strings_and_comments(raw)
        if "target_feature" not in masked or "unsafe" not in masked:
            continue
        for match in _TARGET_FEATURE_UNSAFE_FN_RE.finditer(masked):
            line_no = raw.count("\n", 0, match.start()) + 1
            fn_name = match.group(1)
            errors.append(
                f"{rel_path.as_posix()}:{line_no}: target-feature-safety lint: "
                f"`#[target_feature(...)]` function `{fn_name}` must be a safe `fn` under "
                "Rust 2024 (use capability tokens and scoped `unsafe` blocks with `// SAFETY:` "
                "instead of `unsafe fn`)"
            )



ALLOWED_GLOBAL_ALLOC_FILE = "examples/rl-alloc-counter/src/lib.rs"

_UNSAFE_IMPL_GLOBAL_ALLOC_RE = re.compile(
    r"\bunsafe\s+impl\b"
    r"(?:\s*<[^;{]*>)?"
    r"\s*(?:(?:::)?(?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)*)\bGlobalAlloc\b"
    r"\s+for\b"
)



_GLOBAL_ALLOCATOR_ATTR_RE = re.compile(r"#\s*\[\s*global_allocator\s*\]")

_INTEGRATION_TEST_ATTR_RE = re.compile(
    r"#\s*\[\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)*test\s*(?:\([^)]*\))?\s*\]"
)

_PATH_ATTR_RE = re.compile(r"#\s*\[\s*path\s*=\s*[^\]]+\]")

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
        raw = snapshot_read_text(rs_file)
        masked = _mask_rust_strings_and_comments(raw)
        if "GlobalAlloc" in masked and "unsafe" in masked:
            for match in _UNSAFE_IMPL_GLOBAL_ALLOC_RE.finditer(masked):
                line_no = raw.count("\n", 0, match.start()) + 1
                errors.append(
                    f"{rel_posix}:{line_no}: global-alloc-harness lint: "
                    f"duplicate `unsafe impl GlobalAlloc` is forbidden outside "
                    f"`{ALLOWED_GLOBAL_ALLOC_FILE}` (reuse `rl_alloc_counter::CountingAllocator` instead)"
                )

        is_example_integration_test = (
            len(rel_path.parts) >= 4
            and rel_path.parts[0] == "examples"
            and rel_path.parts[2] == "tests"
        )
        if is_example_integration_test and _GLOBAL_ALLOCATOR_ATTR_RE.search(masked):
            if rel_path.parts[1] != "rl-alloc-counter":
                test_matches = list(_INTEGRATION_TEST_ATTR_RE.finditer(masked))
                if len(test_matches) > 1:
                    second_line = raw.count("\n", 0, test_matches[1].start()) + 1
                    errors.append(
                        f"{rel_posix}:{second_line}: global-alloc-harness lint: "
                        f"`#[global_allocator]` integration test binary defines {len(test_matches)} "
                        "`#[test]` functions; combine all allocation-budget checks into a single "
                        "sequential `#[test]` function so lock-free `CountingAllocator` counters "
                        "cannot race under parallel `cargo test`"
                    )
            for path_match in _PATH_ATTR_RE.finditer(masked):
                raw_attr = raw[path_match.start() : path_match.end()]
                if _RL_ALLOC_COUNTER_PATH_RE.search(raw_attr):
                    line_no = raw.count("\n", 0, path_match.start()) + 1
                    errors.append(
                        f"{rel_posix}:{line_no}: global-alloc-harness lint: "
                        "`#[global_allocator]` integration test must import `rl-alloc-counter` "
                        "via `[dev-dependencies]` in `Cargo.toml` instead of `#[path = ...]`"
                    )



_PUB_FN_START_RE = re.compile(
    r"\bpub\s+(?:async\s+)?(?:const\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)

_IMPL_BLOCK_START_RE = re.compile(r"\bimpl\b")

_CFG_TEST_MOD_START_RE = re.compile(
    r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{"
)

_TOKEN_ISSUER_FN_NAME_RE = re.compile(
    r"^(?:"
    r"sign_(?:jws|jwt|paseto|token|cookie|csrf|session)(?:_[a-z0-9_]+)?"
    r"|seal_(?:paseto|token|cookie|session)(?:_[a-z0-9_]+)?"
    r"|(?:issue|mint|create|generate|rotate|verify_and_rotate)_(?:[a-z0-9_]*(?:token|jwt|jws|paseto|cookie|csrf|api_key|remember_me|session_id|recovery|bearer)[a-z0-9_]*)"
    r")$"
)

_TOKEN_ISSUER_IMPL_TYPE_RE = re.compile(
    r"(?:Token|Cookie|Csrf|RememberMe|ApiKey|Session|Recovery|Jwt|Jws|Paseto)",
    re.I,
)

_TOKEN_ISSUER_METHOD_NAME_RE = re.compile(
    r"^(?:issue|mint|generate|rotate|verify_and_rotate|sign|seal)(?:_[a-z0-9_]+)?$"
)

_RESULT_PREFIX_RE = re.compile(r"^(?:(?:std|core)\s*::\s*result\s*::\s*)?Result\s*<")

_RAW_STRING_TYPE_RE = re.compile(r"\bString\b")



def _skip_balanced(text: str, pos: int, open_ch: str, close_ch: str) -> int:
    """Return index immediately after matching `close_ch`, or -1 if unbalanced."""
    if pos >= len(text) or text[pos] != open_ch:
        return -1
    depth = 0
    i = pos
    while i < len(text):
        ch = text[i]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1



def _collect_cfg_test_spans(masked: str) -> List[Tuple[int, int]]:
    spans: List[Tuple[int, int]] = []
    for match in _CFG_TEST_MOD_START_RE.finditer(masked):
        brace_idx = match.end() - 1
        end_idx = _skip_balanced(masked, brace_idx, "{", "}")
        if end_idx != -1:
            spans.append((brace_idx, end_idx))
    return spans



def _collect_impl_spans(masked: str) -> List[Tuple[int, int, str]]:
    spans: List[Tuple[int, int, str]] = []
    n = len(masked)
    for match in _IMPL_BLOCK_START_RE.finditer(masked):
        i = match.end()
        while i < n and masked[i].isspace():
            i += 1
        # Skip optional generic parameter list `impl<...>`
        if i < n and masked[i] == "<":
            next_i = _skip_balanced(masked, i, "<", ">")
            if next_i == -1:
                continue
            i = next_i
        # Scan header up to opening `{` (abort on `;`)
        header_start = i
        depth_angle = 0
        depth_paren = 0
        depth_bracket = 0
        brace_idx = -1
        while i < n:
            ch = masked[i]
            if ch == "<":
                depth_angle += 1
            elif ch == ">" and depth_angle > 0:
                depth_angle -= 1
            elif ch == "(":
                depth_paren += 1
            elif ch == ")" and depth_paren > 0:
                depth_paren -= 1
            elif ch == "[":
                depth_bracket += 1
            elif ch == "]" and depth_bracket > 0:
                depth_bracket -= 1
            elif depth_angle == 0 and depth_paren == 0 and depth_bracket == 0:
                if ch == "{":
                    brace_idx = i
                    break
                if ch == ";":
                    break
            i += 1
        if brace_idx == -1:
            continue
        end_idx = _skip_balanced(masked, brace_idx, "{", "}")
        if end_idx == -1:
            continue
        header = masked[header_start:brace_idx]
        # Strip `where ...` clause and trait prefix `Trait for Type`
        header = re.split(r"\bwhere\b", header, maxsplit=1)[0]
        for_parts = re.split(r"\bfor\b", header)
        target = for_parts[-1].strip()
        # Extract base type identifier before `<`
        base_type = re.split(r"[<\s]", target, maxsplit=1)[0].split("::")[-1]
        if base_type:
            spans.append((brace_idx, end_idx, base_type))
    return spans



def _extract_result_ok_type(return_type: str) -> str:
    """For `Result<OkTy, ErrTy>` return `OkTy` (recursively); otherwise return `return_type`."""
    stripped = return_type.strip()
    match = _RESULT_PREFIX_RE.match(stripped)
    if not match:
        return stripped
    i = match.end()
    depth_angle = 1
    depth_paren = 0
    depth_bracket = 0
    ok_start = i
    ok_end = -1
    while i < len(stripped):
        ch = stripped[i]
        if ch == "<":
            depth_angle += 1
        elif ch == ">":
            depth_angle -= 1
            if depth_angle == 0:
                ok_end = i
                break
        elif ch == "(":
            depth_paren += 1
        elif ch == ")" and depth_paren > 0:
            depth_paren -= 1
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]" and depth_bracket > 0:
            depth_bracket -= 1
        elif ch == "," and depth_angle == 1 and depth_paren == 0 and depth_bracket == 0:
            ok_end = i
            break
        i += 1
    if ok_end == -1:
        return stripped
    return _extract_result_ok_type(stripped[ok_start:ok_end])



def _extract_pub_fn_return_type(masked: str, name_end: int) -> Optional[str]:
    """Parse optional generics, params, and `-> ReturnType` starting after fn name."""
    n = len(masked)
    i = name_end
    while i < n and masked[i].isspace():
        i += 1
    if i < n and masked[i] == "<":
        i = _skip_balanced(masked, i, "<", ">")
        if i == -1:
            return None
        while i < n and masked[i].isspace():
            i += 1
    if i >= n or masked[i] != "(":
        return None
    i = _skip_balanced(masked, i, "(", ")")
    if i == -1:
        return None
    while i < n and masked[i].isspace():
        i += 1
    if not masked.startswith("->", i):
        return None
    i += 2
    ret_start = i
    depth_angle = 0
    depth_paren = 0
    depth_bracket = 0
    while i < n:
        ch = masked[i]
        if ch == "<":
            depth_angle += 1
        elif ch == ">" and depth_angle > 0:
            depth_angle -= 1
        elif ch == "(":
            depth_paren += 1
        elif ch == ")" and depth_paren > 0:
            depth_paren -= 1
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]" and depth_bracket > 0:
            depth_bracket -= 1
        elif depth_angle == 0 and depth_paren == 0 and depth_bracket == 0:
            if ch in "{;":
                return masked[ret_start:i].strip()
            if masked.startswith("where", i) and (
                i == ret_start or not (masked[i - 1].isalnum() or masked[i - 1] == "_")
            ):
                after_where = i + 5
                if after_where >= n or not (
                    masked[after_where].isalnum() or masked[after_where] == "_"
                ):
                    return masked[ret_start:i].strip()
        i += 1
    return None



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
            masked = _mask_rust_strings_and_comments(raw)
            if "String" not in masked or "pub " not in masked:
                continue

            cfg_test_spans = _collect_cfg_test_spans(masked)
            impl_spans = _collect_impl_spans(masked)

            for match in _PUB_FN_START_RE.finditer(masked):
                pos = match.start()
                if any(start <= pos < end for start, end in cfg_test_spans):
                    continue
                fn_name = match.group(1)
                enclosing_impl = None
                for start, end, impl_type in impl_spans:
                    if start < pos < end:
                        enclosing_impl = impl_type
                        break

                is_issuer = bool(_TOKEN_ISSUER_FN_NAME_RE.match(fn_name))
                if not is_issuer and enclosing_impl is not None:
                    is_issuer = bool(
                        _TOKEN_ISSUER_IMPL_TYPE_RE.search(enclosing_impl)
                        and _TOKEN_ISSUER_METHOD_NAME_RE.match(fn_name)
                    )
                if not is_issuer:
                    continue

                ret_type = _extract_pub_fn_return_type(masked, match.end())
                if not ret_type:
                    continue
                success_type = _extract_result_ok_type(ret_type)
                if _RAW_STRING_TYPE_RE.search(success_type):
                    line_no = raw.count("\n", 0, pos) + 1
                    qual_name = f"{enclosing_impl}::{fn_name}" if enclosing_impl else fn_name
                    ret_compact = re.sub(r"\s+", " ", ret_type)
                    errors.append(
                        f"{rel_posix}:{line_no}: token-issuer-secret-string lint: "
                        f"public issuer `{qual_name}` returns raw `String` (`{ret_compact}`); "
                        "wrap issued credentials in `SecretString` (or an explicit `SecretString` "
                        "newtype such as `IssuedApiKey`)"
                    )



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
                cfg_test_spans = _collect_cfg_test_spans(masked)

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



_PROTECTED_INVARIANT_SECRET_TYPES: frozenset[str] = frozenset(
    {
        "OutboundNonce",
        "MinLenSecret",
        "AesGcmNonceCounter",
        "KeyBlinder",
        "ScopedToken",
        "ConstantTimePasswordVerifier",
        "ConstantTimeOtpVerifier",
    }
)

_IMPL_ZEROIZE_FOR_RE = re.compile(
    r"\bimpl\b[^{};]*?(?:\bzeroize\s*::\s*)?\bZeroize\s+for\s+"
    r"(?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)*([A-Za-z_][A-Za-z0-9_]*)\b"
)

_TYPE_DECL_WITH_ATTRS_RE = re.compile(
    r"((?:#\[[^\]]*\]\s*)+)(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum)\s+([A-Z][A-Za-z0-9_]*)\b"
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
    examples_dir = repo_root / "examples"
    if examples_dir.is_dir():
        for crate_dir in sorted(p for p in examples_dir.iterdir() if p.is_dir()):
            scan_dirs = [d for d in (crate_dir / "src", crate_dir / "examples") if d.is_dir()]
            for scan_dir in scan_dirs:
                for rs_file in snapshot_iter_rs_files(scan_dir):
                    rel_path = rs_file.relative_to(repo_root)
                    if any(part in (".git", "target") for part in rel_path.parts):
                        continue
                    rel_posix = rel_path.as_posix()
                    raw = snapshot_read_text(rs_file)
                    masked = _mask_rust_strings_and_comments(raw)
                    cfg_test_spans = _collect_cfg_test_spans(masked)

                    def _in_cfg_test(pos: int) -> bool:
                        return any(start <= pos < end for start, end in cfg_test_spans)

                    for match in _IMPL_ZEROIZE_FOR_RE.finditer(masked):
                        pos = match.start()
                        if _in_cfg_test(pos):
                            continue
                        type_name = match.group(1)
                        if type_name in _PROTECTED_INVARIANT_SECRET_TYPES:
                            line_no = raw.count("\n", 0, pos) + 1
                            errors.append(
                                f"{rel_posix}:{line_no}: invariant-zeroize-guard lint: "
                                f"protected invariant-bearing type `{type_name}` must not implement "
                                "`Zeroize` (live-mutation zeroing breaks construction invariants); "
                                "use `Drop` and `ZeroizeOnDrop` instead"
                            )

                    for match in _TYPE_DECL_WITH_ATTRS_RE.finditer(masked):
                        pos = match.start(2)
                        if _in_cfg_test(pos):
                            continue
                        type_name = match.group(2)
                        if type_name not in _PROTECTED_INVARIANT_SECRET_TYPES:
                            continue
                        derived = _extract_derive_traits(match.group(1))
                        if "Zeroize" in derived:
                            line_no = raw.count("\n", 0, pos) + 1
                            errors.append(
                                f"{rel_posix}:{line_no}: invariant-zeroize-guard lint: "
                                f"protected invariant-bearing type `{type_name}` must not derive "
                                "`Zeroize` (live-mutation zeroing breaks construction invariants); "
                                "use `Drop` and `ZeroizeOnDrop` instead"
                            )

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
            masked = _mask_rust_strings_and_comments(block.body)
            for match in _IMPL_ZEROIZE_FOR_RE.finditer(masked):
                pos = match.start()
                type_name = match.group(1)
                if type_name in _PROTECTED_INVARIANT_SECRET_TYPES:
                    line_no = block.line_no + block.body.count("\n", 0, pos) + 1
                    errors.append(
                        f"{rel_posix}:{line_no}: invariant-zeroize-guard lint: "
                        f"protected invariant-bearing type `{type_name}` must not implement "
                        "`Zeroize` (live-mutation zeroing breaks construction invariants); "
                        "use `Drop` and `ZeroizeOnDrop` instead"
                    )
            for match in _TYPE_DECL_WITH_ATTRS_RE.finditer(masked):
                pos = match.start(2)
                type_name = match.group(2)
                if type_name not in _PROTECTED_INVARIANT_SECRET_TYPES:
                    continue
                derived = _extract_derive_traits(match.group(1))
                if "Zeroize" in derived:
                    line_no = block.line_no + block.body.count("\n", 0, pos) + 1
                    errors.append(
                        f"{rel_posix}:{line_no}: invariant-zeroize-guard lint: "
                        f"protected invariant-bearing type `{type_name}` must not derive "
                        "`Zeroize` (live-mutation zeroing breaks construction invariants); "
                        "use `Drop` and `ZeroizeOnDrop` instead"
                    )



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


_DERIVE_CALL_RE = re.compile(r"\bderive\s*\(([^)]*)\)")


def _extract_derive_traits(attrs_text: str) -> Set[str]:
    """Extract unqualified trait names from `#[derive(...)]` and `#[cfg_attr(..., derive(...))]`."""
    traits: Set[str] = set()
    for m in _DERIVE_CALL_RE.finditer(attrs_text):
        for tok in m.group(1).split(","):
            name = tok.strip().split("::")[-1]
            if name:
                traits.add(name)
    return traits


_EX_GUARD_AUDIT_BIN_CACHE: Dict[pathlib.Path, pathlib.Path] = {}
_SNAPSHOT_EX_GUARD_AUDIT_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Tuple[Set[str], Set[str], Dict[str, object]]]" = (
    weakref.WeakKeyDictionary()
)
_EX_GUARD_AUDIT_BIN_ENV = "RL_EX_GUARD_AUDIT_BIN"


def _find_exercises_workspace_for_audit(repo_root: pathlib.Path) -> pathlib.Path:
    """Locate the `exercises/` workspace containing `ex-guard-kit`."""
    candidate = repo_root / "exercises"
    if (candidate / "ex-guard-kit" / "Cargo.toml").is_file():
        return candidate
    fallback = pathlib.Path(__file__).resolve().parents[2] / "exercises"
    if (fallback / "ex-guard-kit" / "Cargo.toml").is_file():
        return fallback
    raise RuntimeError(
        f"ex-guard-kit crate not found under {candidate} or {fallback}; "
        "cannot run ex-guard-audit"
    )


def _is_ex_guard_audit_fresh(bin_path: pathlib.Path, exercises_dir: pathlib.Path) -> bool:
    if not bin_path.is_file():
        return False
    try:
        bin_mtime = bin_path.stat().st_mtime
    except OSError:
        return False
    kit_dir = exercises_dir / "ex-guard-kit"
    tracked = [kit_dir / "Cargo.toml", exercises_dir / "Cargo.toml"]
    src_dir = kit_dir / "src"
    if src_dir.is_dir():
        for dp, _, fnames in os.walk(src_dir):
            for fn in fnames:
                if fn.endswith(".rs"):
                    tracked.append(pathlib.Path(dp) / fn)
    for src_file in tracked:
        try:
            if src_file.is_file() and src_file.stat().st_mtime > bin_mtime:
                return False
        except OSError:
            continue
    return True


def resolve_ex_guard_audit_bin(repo_root: pathlib.Path) -> pathlib.Path:
    """Return path to an up-to-date `ex-guard-audit` binary, building it if missing or stale.

    Supports an optional `RL_EX_GUARD_AUDIT_BIN` environment variable for prebuilt binaries
    while preserving source freshness checks. Builds in `--release` profile so repeated AST
    audits run at native speed, and always ensures the binary is ready even when
    `--skip-compile` is passed so Rust AST security audits never silently skip.
    """
    exercises_dir = _find_exercises_workspace_for_audit(repo_root).resolve()

    env_override = os.environ.get(_EX_GUARD_AUDIT_BIN_ENV, "").strip()
    if env_override:
        override_path = pathlib.Path(env_override).expanduser()
        if _is_ex_guard_audit_fresh(override_path, exercises_dir):
            return override_path

    cached = _EX_GUARD_AUDIT_BIN_CACHE.get(exercises_dir)
    if cached is not None and _is_ex_guard_audit_fresh(cached, exercises_dir):
        return cached

    exe_name = "ex-guard-audit.exe" if os.name == "nt" else "ex-guard-audit"
    bin_path = exercises_dir / "target" / "release" / exe_name
    if not _is_ex_guard_audit_fresh(bin_path, exercises_dir):
        manifest = exercises_dir / "Cargo.toml"
        proc = subprocess.run(
            [
                "cargo",
                "build",
                "--release",
                "--locked",
                "--manifest-path",
                str(manifest),
                "-p",
                "ex-guard-kit",
                "--bin",
                "ex-guard-audit",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0 or not bin_path.is_file():
            detail = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(
                f"failed to build ex-guard-audit binary (exit {proc.returncode}): {detail}"
            )

    _EX_GUARD_AUDIT_BIN_CACHE[exercises_dir] = bin_path
    return bin_path


def run_ex_guard_audit(
    repo_root: pathlib.Path,
    files: Sequence[pathlib.Path],
    *,
    mode: str = "all",
) -> Dict[str, object]:
    """Invoke `ex-guard-audit` over `files` and return the parsed JSON payload."""
    if not files:
        return {"schema_version": 1, "files_audited": 0, "findings": []}
    bin_path = resolve_ex_guard_audit_bin(repo_root)
    stdin_payload = "\n".join(str(p) for p in files) + "\n"
    proc = subprocess.run(
        [
            str(bin_path),
            "--mode",
            mode,
            "--root",
            str(repo_root),
            "--files-from-stdin",
        ],
        input=stdin_payload,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode not in (0, 1):
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(
            f"ex-guard-audit failed (exit {proc.returncode}): {detail}"
        )
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"ex-guard-audit emitted invalid JSON: {exc}: {proc.stdout!r}"
        ) from exc
    if not isinstance(payload, dict) or "findings" not in payload:
        raise RuntimeError(f"ex-guard-audit emitted unexpected payload: {payload!r}")
    return payload


def audit_rust_snippet_safety(
    repo_root: pathlib.Path,
    snippet: str,
) -> List[Dict[str, object]]:
    """Audit a Rust code snippet for undocumented `unsafe { ... }` blocks via `ex-guard-audit`."""
    bin_path = resolve_ex_guard_audit_bin(repo_root)
    proc = subprocess.run(
        [str(bin_path), "--stdin-safety"],
        input=snippet,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode not in (0, 1):
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(
            f"ex-guard-audit --stdin-safety failed (exit {proc.returncode}): {detail}"
        )
    payload = json.loads(proc.stdout)
    findings = payload.get("findings", [])
    return [f for f in findings if isinstance(f, dict)]


def audit_rust_snippet_verifier(
    repo_root: pathlib.Path,
    snippet: str,
) -> List[Dict[str, object]]:
    """Audit a Rust code snippet for unsealed verifier traits / secret derives via `ex-guard-audit`."""
    bin_path = resolve_ex_guard_audit_bin(repo_root)
    proc = subprocess.run(
        [str(bin_path), "--stdin-verifier"],
        input=snippet,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode not in (0, 1):
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(
            f"ex-guard-audit --stdin-verifier failed (exit {proc.returncode}): {detail}"
        )
    payload = json.loads(proc.stdout)
    findings = payload.get("findings", [])
    return [f for f in findings if isinstance(f, dict)]


def _collect_safety_audit_files(repo_root: pathlib.Path) -> List[pathlib.Path]:
    """Collect `.rs` files under `examples/` and `exercises/` eligible for unsafe-governance audit."""
    audit_files: List[pathlib.Path] = []
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if not ws_dir.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(ws_dir):
            rel_path = rs_file.relative_to(repo_root)
            if any(part in (".git", "target", "drills") for part in rel_path.parts):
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
        for rs_file in snapshot_iter_rs_files(ws_dir):
            rel_in_ws = rs_file.relative_to(ws_dir)
            if any(
                part in ("target", ".git", "drills", "tests", "benches", "examples")
                for part in rel_in_ws.parts
            ):
                continue
            audit_files.append(rs_file)
    return audit_files


def _get_or_run_combined_ex_guard_audit(
    repo_root: pathlib.Path,
) -> Optional[Tuple[Set[str], Set[str], Dict[str, object]]]:
    """When an active `RepoSnapshot` exists, run `ex-guard-audit --mode all` once on the
    union of safety and verifier audit files and cache the result for the snapshot's lifetime."""
    snap = get_active_snapshot(repo_root)
    if snap is None:
        return None
    cached = _SNAPSHOT_EX_GUARD_AUDIT_CACHE.get(snap)
    if cached is not None:
        return cached

    base_root = snap.resolved_root
    safety_files = _collect_safety_audit_files(base_root)
    verifier_files = _collect_verifier_audit_files(base_root)
    safety_rels = {p.relative_to(base_root).as_posix() for p in safety_files}
    verifier_rels = {p.relative_to(base_root).as_posix() for p in verifier_files}
    union_files = sorted(set(safety_files) | set(verifier_files))
    payload = run_ex_guard_audit(base_root, union_files, mode="all")
    entry = (safety_rels, verifier_rels, payload)
    _SNAPSHOT_EX_GUARD_AUDIT_CACHE[snap] = entry
    return entry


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
                raw_root = snapshot_read_text(root_file)
                masked_root = _mask_rust_strings_and_comments(raw_root)
                if not FORBID_UNSAFE_CODE_RE.search(masked_root):
                    root_rel = root_file.relative_to(repo_root).as_posix()
                    errors.append(
                        f"{root_rel}: unsafe-governance lint: pure-safe crate root must declare "
                        "'#![forbid(unsafe_code)]'"
                    )

    combined = _get_or_run_combined_ex_guard_audit(repo_root)
    if combined is not None:
        safety_rels, _verifier_rels, payload = combined
        if not safety_rels:
            return
        findings = [
            f
            for f in payload.get("findings", [])
            if f.get("file") in safety_rels and f.get("audit") in ("safety", "io")
        ]
    else:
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
    combined = _get_or_run_combined_ex_guard_audit(repo_root)
    if combined is not None:
        _safety_rels, verifier_rels, payload = combined
        if not verifier_rels:
            return
        findings = [
            f
            for f in payload.get("findings", [])
            if f.get("file") in verifier_rels and f.get("audit") in ("verifier", "io")
        ]
    else:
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


_RAW_IDENTITY_HEADER_RE = re.compile(r"\b(x-(?:user-id|tenant-id|role))\b", re.I)

_AUTH_VERIFICATION_CALL_RE = re.compile(
    r"\bActor\s*::\s*authenticate\b|\bAuthIssuer\s*::|\.\s*authenticate\s*\("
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

_DUPLICATE_STACK_BUF_RE = re.compile(r"\bstruct\s+StackBuf\b")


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
                    masked = _mask_rust_strings_and_comments(filtered)
                    prod_masked = _strip_cfg_test_items(masked)

                    if crate_dir.name != "stack-buf-primitives" and "StackBuf" in prod_masked:
                        for sm in _DUPLICATE_STACK_BUF_RE.finditer(prod_masked):
                            line_no = filtered.count("\n", 0, sm.start()) + 1
                            errors.append(
                                f"{rel_posix}:{line_no}: stack-buf-duplication lint: duplicate "
                                "`struct StackBuf` definition outside `examples/stack-buf-primitives`; "
                                "reuse `stack_buf_primitives::FixedBuf` instead"
                            )

                    if workspace_name != "examples":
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
                        crate_dir.name in _UTF8_NO_PANIC_CRATES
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

_PROD_PANIC_METHOD_RE = re.compile(r"\.\s*(expect|unwrap)\s*\(")


_LEVEL04_TOKIO_PROD_PANIC_RE = re.compile(
    r"\.\s*(expect)\s*\(|\b(assert_eq!)\s*[\(\[\{]"
)


def verify_level04_tokio_no_production_panics(
    filtered_raw: str,
    masked_code: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject production `.expect()` and `assert_eq!` panics in `examples/level-04-tokio/src/`
    outside `#[cfg(test)]` items."""
    prod_masked = _strip_cfg_test_items(masked_code)
    for m in _LEVEL04_TOKIO_PROD_PANIC_RE.finditer(prod_masked):
        line_no = filtered_raw.count("\n", 0, m.start()) + 1
        token = f".{m.group(1)}(...)" if m.group(1) else f"{m.group(2)}(...)"
        errors.append(
            f"{rel_posix}:{line_no}: level04-tokio-no-panic lint: production code in "
            f"`examples/level-04-tokio/src/` calls `{token}` outside `#[cfg(test)]`; "
            "return a typed `Result` error instead of panicking"
        )


_LEVEL12_VERIFICATION_PROD_EXPECT_RE = re.compile(r"\.\s*(expect)\s*\(")


def verify_level12_verification_no_production_expect(
    filtered_raw: str,
    masked_code: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject production `.expect()` calls in `examples/level-12-verification/src/`
    outside `#[cfg(test)]` items."""
    prod_masked = _strip_cfg_test_items(masked_code)
    for m in _LEVEL12_VERIFICATION_PROD_EXPECT_RE.finditer(prod_masked):
        line_no = filtered_raw.count("\n", 0, m.start()) + 1
        errors.append(
            f"{rel_posix}:{line_no}: level12-verification-no-expect lint: production code in "
            "`examples/level-12-verification/src/` calls `.expect(...)` outside `#[cfg(test)]`; "
            "return a typed `Result` error instead of panicking"
        )


_LEVEL03_CLI_DUP_FILTER_FN_RE = re.compile(
    r"\bfn\s+filter_lines_bounded\b"
)
_TTL_STORE_DUP_HMAC_FN_RE = re.compile(
    r"\bfn\s+(init_hmac_sha256|finalize_hmac_digest|compute_hs256_mac_length_prefixed|compute_hs256_mac_framed)\b"
)
_DUP_ED25519_CANONICAL_FN_RE = re.compile(r"\bfn\s+is_canonical_ed25519_y\b")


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
    prod_masked = _strip_cfg_test_items(masked_code)
    if rel_posix == "examples/level-03-cli/src/main.rs":
        for m in _LEVEL03_CLI_DUP_FILTER_FN_RE.finditer(prod_masked):
            line_no = filtered_raw.count("\n", 0, m.start()) + 1
            errors.append(
                f"{rel_posix}:{line_no}: shared-primitive-dedup lint: "
                "`examples/level-03-cli/src/main.rs` must not define a local "
                "`fn filter_lines_bounded`; delegate to `level_03_core_lib::filter_lines_bounded`"
            )
    elif rel_posix.startswith("examples/ttl-store/src/"):
        for m in _TTL_STORE_DUP_HMAC_FN_RE.finditer(prod_masked):
            line_no = filtered_raw.count("\n", 0, m.start()) + 1
            fn_name = m.group(1)
            errors.append(
                f"{rel_posix}:{line_no}: shared-primitive-dedup lint: "
                f"`examples/ttl-store` must not duplicate `fn {fn_name}`; "
                "delegate to `secret_primitives::hmac_framing` instead"
            )

    if not rel_posix.startswith("examples/token-primitives/"):
        for m in _DUP_ED25519_CANONICAL_FN_RE.finditer(prod_masked):
            line_no = filtered_raw.count("\n", 0, m.start()) + 1
            errors.append(
                f"{rel_posix}:{line_no}: shared-primitive-dedup lint: "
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
        masked = _mask_rust_strings_and_comments(filtered)
        prod_masked = _strip_cfg_test_items(masked)
        for m in _PROD_PANIC_METHOD_RE.finditer(prod_masked):
            line_no = filtered.count("\n", 0, m.start()) + 1
            errors.append(
                f"{rel_posix}:{line_no}: canonical-encoder-no-panic lint: production canonical "
                f"encoder calls `.{m.group(1)}(...)` outside `#[cfg(test)]`; propagate errors "
                "via `Result` instead of panicking"
            )
