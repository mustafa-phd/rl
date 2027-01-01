"""Submodule `typestate_security_drift` for `verifier.security_checks`.

Houses shared security-drift checks (JWT validation scope, webhook nonce MAC
binding, GraphQL recursion, PASETO/checked-arithmetic/RevocationStore guards)
and parenthesized-argument helpers extracted from `typestate_compliance.py`.
"""

from __future__ import annotations

import re
import sys
from typing import List, Optional, Set, Tuple

from verifier.core import (
    CHECKED_ARITH_OPTION_ORD_RE,
    EXTERNAL_HEADER_SERDE_RE,
    GRAPHQL_RECURSIVE_DFS_RE,
    GRAPHQL_VALIDATE_FRAGMENT_GRAPH_RE,
    JWT_CASE_SENSITIVE_TYP_RE,
    JWT_LEEWAY_ASSIGN_RE,
    JWT_LIFETIME_BOUND_GUARD_RE,
    JWT_NBF_EXP_WINDOW_GUARD_RE,
    JWT_VALIDATE_NBF_RE,
    JWT_VALIDATION_NEW_RE,
    MAX_JWT_LEEWAY_SECS,
    PASETORS_IMPLICIT_ASSERTION_RE,
    RETENTION_LEEWAY_FN_RE,
    REVOCATION_STORE_TRAIT_RE,
    SERDE_DERIVE_RE,
    WEBHOOK_MAC_CALL_RE,
    WEBHOOK_MAC_UPDATE_CALL_RE,
    WEBHOOK_NONCE_IDENT_RE,
    WEBHOOK_NONCE_PARAM_RE,
    mask_spans,
)
from verifier.rust_audit import (
    extract_brace_body,
    extract_fn_body_spans,
    extract_fn_decl_and_body_spans,
    lex_rust2024_via_audit,
    strip_line_comments,
)


def _check_jwt_validation_scope(
    scope_code: str,
    loc: str,
    errors: List[str],
    fn_name: Optional[str] = None,
    *,
    masked_scope: Optional[str] = None,
) -> None:
    """Validate JWT `Validation::new` guardrails within a single function or top-level scope."""
    scope_suffix = f" (in `fn {fn_name}`)" if fn_name else ""
    leeway_matches = list(JWT_LEEWAY_ASSIGN_RE.finditer(scope_code))
    if not leeway_matches:
        errors.append(
            f"{loc}: security-drift lint{scope_suffix}: Validation::new(...) must explicitly set "
            f"`.leeway = <secs>` capped at <= {MAX_JWT_LEEWAY_SECS}s (jsonwebtoken defaults to 60s)"
        )
    else:
        for lm in leeway_matches:
            leeway_val = int(lm.group(1).replace("_", ""))
            if leeway_val > MAX_JWT_LEEWAY_SECS:
                errors.append(
                    f"{loc}: security-drift lint{scope_suffix}: Validation::new(...) sets "
                    f"`.leeway = {leeway_val}` which exceeds the {MAX_JWT_LEEWAY_SECS}s cap"
                )
    if masked_scope is None:
        masked_scope = lex_rust2024_via_audit(scope_code).masked_code
    has_deterministic_clock_checks = (
        re.search(r"\.\s*validate_exp\s*=\s*false\b", masked_scope) is not None
        and re.search(r"\.\s*validate_nbf\s*=\s*false\b", masked_scope) is not None
        and re.search(r"\bnow_unix\b", masked_scope) is not None
        and re.search(r"\.\s*exp\b", masked_scope) is not None
        and re.search(r"\.\s*nbf\b", masked_scope) is not None
    )
    if not JWT_VALIDATE_NBF_RE.search(scope_code) and not has_deterministic_clock_checks:
        errors.append(
            f"{loc}: security-drift lint{scope_suffix}: Validation::new(...) must enable `.validate_nbf = true`"
        )
    if not JWT_NBF_EXP_WINDOW_GUARD_RE.search(scope_code):
        errors.append(
            f"{loc}: security-drift lint{scope_suffix}: Validation::new(...) must reject inverted or empty "
            "`nbf >= exp` windows (e.g., `if data.claims.nbf >= data.claims.exp`, `exp <= nbf`, or `validate_jwt_temporal_claims`)"
        )
    if not JWT_LIFETIME_BOUND_GUARD_RE.search(scope_code):
        errors.append(
            f"{loc}: security-drift lint{scope_suffix}: Validation::new(...) must enforce a bounded token "
            "lifetime check (e.g., `exp.saturating_sub(iat) > ...`, `exp.saturating_sub(now) > ...`, `exp - iat > ...`, or `validate_jwt_temporal_claims`)"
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


def _find_fn_params_open_paren(sig: str, *, already_masked: bool = False) -> int:
    """Locate the `(` starting a function's parameter list, skipping balanced `<...>` generics."""
    masked = sig if already_masked else lex_rust2024_via_audit(sig).masked_code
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


_WEBHOOK_GUARD_STRUCT_RE = re.compile(r"\bstruct\s+WebhookGuard\b[^{;]*\{")
_UNBOUNDED_SEEN_NONCES_HASHSET_RE = re.compile(
    r"\bseen_nonces\s*:\s*(?:(?:std|core)::collections::)?HashSet\s*<\s*String\s*>"
)


def _verify_webhook_nonce_mac_binding(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject positive `fn verify_webhook` accepting `nonce` when its MAC call omits `nonce`,
    and reject unbounded `seen_nonces: HashSet<String>` in `struct WebhookGuard`."""
    if "WebhookGuard" in code:
        for sm in _WEBHOOK_GUARD_STRUCT_RE.finditer(code):
            body = extract_brace_body(code, sm.end() - 1)
            if body is not None and _UNBOUNDED_SEEN_NONCES_HASHSET_RE.search(body):
                errors.append(
                    f"{loc}: security-drift lint: `struct WebhookGuard` stores `seen_nonces` "
                    "in an unbounded `HashSet<String>`; use a bounded capacity / TTL replay "
                    "cache (e.g., `HashMap<String, i64>` with `max_nonces` and expiry eviction "
                    "or `BoundedTtlStore`)"
                )
    if "verify_webhook" not in code:
        return
    masked_code = lex_rust2024_via_audit(code).masked_code
    for fn_name, decl_start, body_start, body_end in extract_fn_decl_and_body_spans(
        masked_code, already_masked=True
    ):
        if fn_name != "verify_webhook":
            continue
        sig = masked_code[decl_start:body_start]
        open_paren = _find_fn_params_open_paren(sig, already_masked=True)
        if open_paren == -1:
            continue
        params = _extract_paren_args(sig, open_paren)
        if not params or not WEBHOOK_NONCE_PARAM_RE.search(params):
            continue

        fn_body = masked_code[body_start:body_end]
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
    raw_text: str, code: str, loc: str, errors: List[str], *,
    check_external_serde: bool = False, ast_raw: Optional[str] = None, crate_id: Optional[str] = None,
    skip_cfg_test: bool = False,
) -> None:
    """Shared security-drift guardrail checks for Markdown Rust blocks and `.rs` files."""
    val_matches = list(JWT_VALIDATION_NEW_RE.finditer(code)) if "Validation" in code else []
    if val_matches:
        masked_parent = lex_rust2024_via_audit(code).masked_code
        fn_spans = extract_fn_body_spans(code)
        checked_fn_spans: Set[Tuple[int, int]] = set()
        has_top_level_validation = False
        for vm in val_matches:
            enclosing = [span for span in fn_spans if span[1] <= vm.start() < span[2]]
            if enclosing:
                f_name, f_start, f_end = min(enclosing, key=lambda s: s[2] - s[1])
                span_key = (f_start, f_end)
                if span_key not in checked_fn_spans:
                    checked_fn_spans.add(span_key)
                    child_spans = [
                        (c_start - f_start, c_end - f_start)
                        for _, c_start, c_end in fn_spans
                        if f_start < c_start and c_end <= f_end
                    ]
                    _check_jwt_validation_scope(
                        mask_spans(code[f_start:f_end], child_spans),
                        loc,
                        errors,
                        fn_name=f_name,
                        masked_scope=mask_spans(masked_parent[f_start:f_end], child_spans),
                    )
            else:
                has_top_level_validation = True

        if has_top_level_validation:
            fn_only_spans = [(start, end) for _, start, end in fn_spans]
            top_level_code = mask_spans(code, fn_only_spans)
            _check_jwt_validation_scope(
                top_level_code,
                loc,
                errors,
                fn_name=None,
                masked_scope=mask_spans(masked_parent, fn_only_spans),
            )

    if ("jwt" in raw_text or "JWT" in raw_text or "Jwt" in raw_text) and '"at+jwt"' in raw_text.lower() and JWT_CASE_SENSITIVE_TYP_RE.search(strip_line_comments(raw_text)):
        errors.append(
            f'{loc}: security-drift lint: header.typ must not be compared case-sensitively '
            'against "at+jwt"; normalize optional "application/" prefix and compare with `eq_ignore_ascii_case`'
        )
    if "validate_fragment_graph" in code and GRAPHQL_VALIDATE_FRAGMENT_GRAPH_RE.search(code) and GRAPHQL_RECURSIVE_DFS_RE.search(code):
        errors.append(
            f"{loc}: security-drift lint: `validate_fragment_graph` must not define recursive "
            "`fn dfs(...)`; use an explicit heap `Vec` stack with Enter/Exit frames"
        )
    if "checked_" in raw_text and CHECKED_ARITH_OPTION_ORD_RE.search(raw_text):
        errors.append(
            f"{loc}: security-drift lint: checked arithmetic (`checked_mul`/`checked_add`/`checked_sub`) must not be "
            "compared with `<` or `<=` against `Some(...)` (`None < Some(_)` passes on overflow); use `.is_some_and(|v| v <= ...)` instead"
        )
    if "ImplicitAssertion" in code and PASETORS_IMPLICIT_ASSERTION_RE.search(code):
        errors.append(
            f"{loc}: security-drift lint: `pasetors::ImplicitAssertion` does not exist in "
            "`pasetors` 0.7; pass `Option<&[u8]>` (e.g., `Some(tenant_id.as_bytes())`) directly"
        )
    if check_external_serde:
        first_nonempty = next((line.strip() for line in raw_text.splitlines() if line.strip()), "")
        if first_nonempty.startswith("// [خارجي:") and SERDE_DERIVE_RE.search(code) and not EXTERNAL_HEADER_SERDE_RE.search(first_nonempty):
            errors.append(
                f"{loc}: security-drift lint: skipped external block derives `serde::Deserialize`/"
                "`serde::Serialize` but omits `serde` from its `// [خارجي: ...]` crate header"
            )
    if "RevocationStore" in code:
        for tm in REVOCATION_STORE_TRAIT_RE.finditer(code):
            body = extract_brace_body(code, tm.end() - 1)
            if body is not None and not RETENTION_LEEWAY_FN_RE.search(body):
                errors.append(
                    f"{loc}: security-drift lint: `trait RevocationStore` must declare "
                    "`fn retention_leeway_secs(&self) -> u64` to enforce fail-closed leeway checks"
                )
    sys.modules["verifier.security_checks"].verify_jwt_claims_guardrails(
        raw_text if ast_raw is None else ast_raw,
        loc,
        errors,
        crate_id=crate_id,
        skip_cfg_test=skip_cfg_test,
    )
    _verify_webhook_nonce_mac_binding(code, loc, errors)


_CT_HELPER_SUBSTRINGS: Tuple[str, ...] = (
    "ct_eq", "constant_time_eq", "verify_pinned_fingerprint",
    "ct_select", "ct_swap", "ct_lookup", "array_index_mask_nospec",
)
_CT_EQ_HELPER_SUBSTRINGS: Tuple[str, ...] = ("ct_eq", "constant_time_eq", "verify_pinned_fingerprint")
