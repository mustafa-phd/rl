"""Submodule `typestate_security_drift` for `verifier.security_checks` (AST-backed)."""

from __future__ import annotations

import sys
from typing import FrozenSet, List, Optional, Tuple

from verifier.rust_audit import audit_ast_checks_via_audit, lex_rust2024_via_audit, symbol_index_via_audit

_JWT_SCOPE_KINDS: FrozenSet[str] = frozenset(
    {
        "jwt_missing_leeway",
        "jwt_excessive_leeway",
        "jwt_missing_validate_nbf",
        "jwt_missing_nbf_exp_guard",
        "jwt_missing_lifetime_bound",
    }
)

_WEBHOOK_KINDS: FrozenSet[str] = frozenset(
    {
        "webhook_guard_unbounded_nonces",
        "webhook_mac_omits_nonce",
        "webhook_update_omits_nonce",
    }
)


def _check_jwt_validation_scope(
    scope_code: str,
    loc: str,
    errors: List[str],
    fn_name: Optional[str] = None,
    *,
    masked_scope: Optional[str] = None,
) -> None:
    """Validate JWT `Validation::new` guardrails within a single function or top-level scope via `ex-guard-audit` AST."""
    del masked_scope
    src = f"fn {fn_name}() {{ {scope_code} }}" if fn_name else scope_code
    for finding in audit_ast_checks_via_audit(src, ["security_drift"]):
        if finding.get("kind") in _JWT_SCOPE_KINDS:
            if detail := str(finding.get("detail", "")):
                errors.append(f"{loc}: {detail}")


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


def _verify_webhook_nonce_mac_binding(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject positive `fn verify_webhook` omitting `nonce` in MAC calls and unbounded `WebhookGuard.seen_nonces` via AST."""
    if "WebhookGuard" not in code and "verify_webhook" not in code:
        return
    for finding in audit_ast_checks_via_audit(code, ["security_drift"]):
        if finding.get("kind") in _WEBHOOK_KINDS:
            if detail := str(finding.get("detail", "")):
                errors.append(f"{loc}: {detail}")


def _verify_security_drift_code(
    raw_text: str, code: str, loc: str, errors: List[str], *,
    check_external_serde: bool = False, ast_raw: Optional[str] = None, crate_id: Optional[str] = None,
    skip_cfg_test: bool = False,
) -> None:
    """Shared security-drift guardrail checks for Markdown Rust blocks and `.rs` files via `ex-guard-audit` AST."""
    src_for_ast = raw_text if ast_raw is None else ast_raw
    for finding in audit_ast_checks_via_audit(
        src_for_ast, ["security_drift"], skip_cfg_test=skip_cfg_test
    ):
        if finding.get("kind") == "parse_error":
            continue
        if detail := str(finding.get("detail", "")):
            errors.append(f"{loc}: {detail}")

    if check_external_serde:
        first_nonempty = next((line.strip() for line in raw_text.splitlines() if line.strip()), "")
        if first_nonempty.startswith("// [خارجي:") and "serde" not in first_nonempty.lower():
            sym_idx = symbol_index_via_audit(src_for_ast)
            has_serde_derive = any(
                d.rsplit("::", 1)[-1] in ("Serialize", "Deserialize")
                for st in sym_idx.structs
                for d in st.derives
            ) or (
                "#[derive(" in src_for_ast
                and ("Serialize" in src_for_ast or "Deserialize" in src_for_ast)
            )
            if has_serde_derive:
                errors.append(
                    f"{loc}: security-drift lint: skipped external block derives `serde::Deserialize`/"
                    "`serde::Serialize` but omits `serde` from its `// [خارجي: ...]` crate header"
                )

    sys.modules["verifier.security_checks"].verify_jwt_claims_guardrails(
        src_for_ast,
        loc,
        errors,
        crate_id=crate_id,
        skip_cfg_test=skip_cfg_test,
    )


_CT_HELPER_SUBSTRINGS: Tuple[str, ...] = (
    "ct_eq", "constant_time_eq", "verify_pinned_fingerprint",
    "ct_select", "ct_swap", "ct_lookup", "array_index_mask_nospec",
)
_CT_EQ_HELPER_SUBSTRINGS: Tuple[str, ...] = ("ct_eq", "constant_time_eq", "verify_pinned_fingerprint")
