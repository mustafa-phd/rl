"""Submodule `constant_time_helper` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
import sys
from typing import Dict, List, Optional, Tuple
from verifier.core import (
    CT_EQ_HELPER_NAME_RE,
    CodeBlock,
    SECURITY_DRIFT_LINT_ALLOW_RE,
    has_leading_vulnerable_marker,
)
from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    lex_rust2024_via_audit,
    strip_line_comments,
    strip_rust_exemptions,
    symbol_index_via_audit,
)
from verifier.snapshot import snapshot_rel_posix

from .typestate_compliance import (
    _CT_EQ_HELPER_SUBSTRINGS, _CT_HELPER_SUBSTRINGS, _verify_security_drift_code,
)


_MAC_VERIFIER_SUBSTRINGS: Tuple[str, ...] = (
    "verify_hmac",
    "verify_signature",
    "verify_mac",
    "verify_tag",
)

_L05_3B_MAC_FIRST_PEDAGOGICAL_PREFIX = (
    "level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md:"
)


def verify_constant_time_helper_guardrails(
    code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Reject positive Rust code defining `ct_eq*`/`constant_time_eq*`/`ct_select*`/`ct_swap*`
    without `black_box` or `subtle`, and short-circuiting MAC verifiers via `ex-guard-audit`."""
    if any(tok in code for tok in _CT_HELPER_SUBSTRINGS):
        ct_code = (
            _strip_rust_file_exemptions(code, rule="ct_helpers")
            if "security-drift-lint:" in code
            else code
        )
        for finding in audit_ast_checks_via_audit(
            ct_code, ["ct_helpers"], skip_cfg_test=skip_cfg_test
        ):
            detail = str(finding.get("detail", ""))
            if detail:
                errors.append(f"{loc}: {detail}")

    if any(tok in code for tok in _MAC_VERIFIER_SUBSTRINGS):
        mac_code = (
            _strip_rust_file_exemptions(code, rule="mac_verifier_ct")
            if "security-drift-lint:" in code
            else code
        )
        for finding in audit_ast_checks_via_audit(
            mac_code, ["mac_verifier_ct"], skip_cfg_test=skip_cfg_test
        ):
            if (
                loc.startswith(_L05_3B_MAC_FIRST_PEDAGOGICAL_PREFIX)
                and finding.get("item_name") == "verify_mac"
                and finding.get("kind") != "mac_verifier_short_circuit_ct"
                and "KeyStore" in code
            ):
                continue
            detail = str(finding.get("detail", ""))
            if detail:
                errors.append(f"{loc}: {detail}")


def _is_ct_eq_helper_name(fn_name: str) -> bool:
    return bool(CT_EQ_HELPER_NAME_RE.match(fn_name))


def verify_duplicate_ct_eq_definitions(
    file_path: pathlib.Path,
    rust_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Reject Markdown lessons defining `ct_eq*`/`constant_time_eq` more than once across positive Rust blocks."""
    definitions: List[Tuple[str, int]] = []
    for block in rust_blocks:
        if has_leading_vulnerable_marker(block.body) or ("compile_fail" in block.info_tokens):
            continue
        code = block.body
        if not any(tok in code for tok in _CT_EQ_HELPER_SUBSTRINGS):
            continue
        sym_idx = symbol_index_via_audit(code)
        for fn in sym_idx.functions:
            if fn.is_test or fn.in_cfg_test:
                continue
            if _is_ct_eq_helper_name(fn.name):
                definitions.append((fn.name, block.line_no))
    if len(definitions) > 1:
        rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
        locs = ", ".join(f"`fn {name}` (line {line_no})" for name, line_no in definitions)
        errors.append(
            f"{rel}: security-drift lint: Markdown lesson defines constant-time equality helper "
            f"{len(definitions)} times across positive Rust blocks ({locs}); keep at most one "
            "definition per lesson and cross-reference Lesson 9.2"
        )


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


def is_vulnerable_demo_block(block: CodeBlock) -> bool:
    """Return True for Near-Miss (`// ❌` / `compile_fail`) or explicitly marked vulnerable demos."""
    return (
        has_leading_vulnerable_marker(block.body, include_allow_comment=True)
        or ("compile_fail" in {tok.lower() for tok in block.info_tokens})
    )


def _parse_ssrf_summary(detail: str) -> Dict[str, bool]:
    out: Dict[str, bool] = {}
    for part in detail.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k] = v == "1"
    return out


def verify_ssrf_numeric_ip_pinning_guardrails(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Require numeric-IP literal, `*.localhost`, legacy IPv4, and port-pin parity validation in SSRF pinning helpers."""
    if not any(
        tok in raw_code
        for tok in ("fetch_webhook", "validate_pinned_webhook_target", "validate_webhook_target", "verify_pinned_url", "resolve")
    ):
        return
    findings = audit_ast_checks_via_audit(raw_code, ("plaintext_and_ssrf",), skip_cfg_test=skip_cfg_test)
    summary_raw = next((str(f.get("detail", "")) for f in findings if f.get("kind") == "ssrf_summary"), None)
    if not summary_raw:
        return
    s = _parse_ssrf_summary(summary_raw)
    is_exercise_stub = loc.startswith("exercises/") and s.get("todo", False)
    has_fetch_webhook = s.get("fetch", False)
    has_ssrf_resolve = s.get("res", False) and s.get("http", False)
    has_validate_pinned = s.get("vpin", False) and not is_exercise_stub
    has_validate_webhook = s.get("vweb", False) and not is_exercise_stub
    has_verify_pinned_url = s.get("vurl", False) and not is_exercise_stub
    if not (
        has_fetch_webhook
        or has_ssrf_resolve
        or has_validate_pinned
        or has_validate_webhook
        or has_verify_pinned_url
    ):
        return
    if not s.get("numip", False):
        errors.append(
            f"{loc}: security-drift lint: SSRF pinning (`fetch_webhook_safely` / "
            "`validate_pinned_webhook_target` / `validate_webhook_target` / `verify_pinned_url` / "
            "`.resolve(...)`) must explicitly reject or validate numeric IP literal hosts "
            "(e.g., `host.parse::<IpAddr>()` + `is_public_ip` / `Host::Ipv4` / `Host::Ipv6`) "
            "because numeric IP literals bypass DNS `.resolve()` pinning"
        )
    if has_validate_pinned and not s.get("leg4", False):
        errors.append(
            f"{loc}: security-drift lint: host-level SSRF pinning (`validate_pinned_webhook_target`) "
            "must also reject legacy numeric IPv4 encodings (`looks_like_legacy_numeric_ipv4`, "
            "e.g. hex `0x7f000001`, octal `0177.0.0.1`, or integer `2130706433`)"
        )
    if (has_validate_pinned or has_validate_webhook) and not s.get("loc", False):
        errors.append(
            f"{loc}: security-drift lint: host-level SSRF validator must reject `*.localhost` "
            'subdomains (e.g., `ends_with(".localhost")`), not only exact `"localhost"`'
        )
    if (
        has_validate_pinned or has_validate_webhook or has_verify_pinned_url
    ) and not s.get("port", False):
        errors.append(
            f"{loc}: security-drift lint: pinned SSRF helper must verify port parity against "
            "`pin.port()` / `port_or_known_default()`"
        )


def verify_h2_downgrade_guardrails(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Require full `validate_h2*` downgrade validators handling `:method` and `:authority`
    to validate `:method` as an RFC 9110 `tchar` token and parse `:authority`/`host` structurally."""
    if "validate_h2" not in raw_code:
        return
    for finding in audit_ast_checks_via_audit(
        raw_code, ("plaintext_and_ssrf",), skip_cfg_test=skip_cfg_test
    ):
        kind = str(finding.get("kind", ""))
        fn_name = str(finding.get("item_name", ""))
        if kind == "h2_downgrade_missing_tchar":
            errors.append(
                f"{loc}: security-drift lint: HTTP/2 downgrade validator `{fn_name}` handles "
                "`:method` without RFC 9110 `tchar` token validation"
            )
        elif kind == "h2_downgrade_missing_authority_parse":
            errors.append(
                f"{loc}: security-drift lint: HTTP/2 downgrade validator `{fn_name}` handles "
                "`:authority` without structural authority/host parsing (`parse_auth` / "
                "`parse_authority` / `ValidatedAuthority`)"
            )


def _find_word_pos(text: str, word: str, *, case_insensitive: bool = False) -> int:
    hay = text.lower() if case_insensitive else text
    needle = word.lower() if case_insensitive else word
    n = len(hay)
    wlen = len(needle)
    idx = 0
    while idx < n:
        pos = hay.find(needle, idx)
        if pos == -1:
            return -1
        before_ok = pos == 0 or not (hay[pos - 1].isalnum() or hay[pos - 1] == "_")
        after_ok = pos + wlen >= n or not (hay[pos + wlen].isalnum() or hay[pos + wlen] == "_")
        if before_ok and after_ok:
            return pos
        idx = pos + wlen
    return -1


def _has_cve_55075_false_desc(window: str) -> bool:
    norm = " ".join(window.lower().split())
    if "permissive type conversion" in norm or "type coercion" in norm or "متساهل" in norm:
        return True
    return _find_word_pos(norm, "truthy") != -1


def verify_cve_factual_guardrails(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Reject known factual CVE misattributions across all course Markdown files."""
    rel = rel_posix or snapshot_rel_posix(file_path, repo_root)

    pos_28363 = _find_word_pos(text, "CVE-2026-28363")
    if pos_28363 != -1 and _find_word_pos(text, "ClawJacked", case_insensitive=True) != -1:
        line_no = text.count("\n", 0, pos_28363) + 1
        errors.append(
            f"{rel}:{line_no}: cve-factual lint: known CVE misattribution — do not pair "
            "`CVE-2026-28363` with `ClawJacked`"
        )

    if _find_word_pos(text, "CVE-2026-55075") != -1:
        lines = text.splitlines()
        for idx, line in enumerate(lines):
            if _find_word_pos(line, "CVE-2026-55075") == -1:
                continue
            window = "\n".join(lines[max(0, idx - 1) : min(len(lines), idx + 2)])
            if _has_cve_55075_false_desc(window):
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
    """Reject known auth/JWT, GraphQL, SSRF, async blocking-I/O, and constant-time regressions in positive lesson blocks."""
    if is_vulnerable_demo_block(block):
        return

    rel_posix = block.rel_posix or snapshot_rel_posix(block.file_path, repo_root)
    loc = f"{rel_posix}:{block.line_no}"
    code = strip_line_comments(block.body)
    _verify_security_drift_code(block.body, code, loc, errors, check_external_serde=True)
    verify_blocking_in_async_guardrails(block.body, loc, errors)
    verify_constant_time_helper_guardrails(block.body, loc, errors)
    sys.modules["verifier.security_checks"].verify_plaintext_secret_and_forgeable_fingerprint_guardrails(
        block.body, loc, errors
    )
    sys.modules["verifier.security_checks"].verify_empty_rustls_signer_stub_guard(
        block.body, loc, errors
    )
    sys.modules["verifier.security_checks"].verify_reversible_vault_xor_and_slsa_gate_guard(
        block.body, loc, errors
    )
    sys.modules["verifier.security_checks"].verify_ffi_foreign_mod_guardrails(
        block.body, loc, errors, allow_bare_metal_linker_statics=True
    )
    sys.modules["verifier.security_checks"].verify_auth_extractor_encapsulation_guardrails(block.body, loc, errors)
    sys.modules["verifier.security_checks"].verify_session_auth_security_drift_guardrails(block.body, loc, errors)
    verify_ssrf_numeric_ip_pinning_guardrails(block.body, loc, errors)
    verify_h2_downgrade_guardrails(block.body, loc, errors)
    sys.modules["verifier.security_checks"].verify_level09_security_parity(block, repo_root, errors)
    if rel_posix.startswith("level-06-web-and-application-security/") and (
        "AuthIssuer" in block.body or "StoredPasskey" in block.body
    ):
        kinds = {
            str(f.get("kind", ""))
            for f in audit_ast_checks_via_audit(block.body, ("plaintext_and_ssrf",), skip_cfg_test=False)
        }
        if "l6_drifted_auth_issuer_new" in kinds:
            errors.append(
                f"{loc}: security-drift lint: Level 6 lesson calls drifted `AuthIssuer::new()`; "
                "use fallible `AuthIssuer::try_new()` instead"
            )
        if "l6_drifted_stored_passkey_lit" in kinds:
            errors.append(
                f"{loc}: security-drift lint: Level 6 lesson constructs `StoredPasskey {{ ... }}` "
                "via public struct literal; use `StoredPasskey::try_new(...)` instead"
            )


def _strip_rust_file_exemptions(
    text: str,
    *,
    allow_re: object = SECURITY_DRIFT_LINT_ALLOW_RE,
    rule: Optional[str] = None,
) -> str:
    """Remove intentional negative-test and scoped exemptions from a `.rs` file before lint scanning."""
    if (
        "compile_fail" not in text
        and "// ❌" not in text
        and "security-drift-lint" not in text
        and not allow_re.search(text)
    ):
        return text
    return strip_rust_exemptions(text, lex_rust2024_via_audit(text), allow_re=allow_re, rule=rule)


_EXTRA_SECURITY_STRUCT_NAMES: frozenset[str] = frozenset(
    {
        "ActionTicket",
        "AuthSession",
        "CsrfTokenManager",
        "OAuthMixUpGuard",
        "PaidOrder",
        "PendingOrder",
        "PinnedWebhookTarget",
        "RememberMeStore",
        "ScopedToken",
        "ShippedOrder",
        "SplitJwtParts",
        "StaticIssuer",
        "StoredPasskey",
        "TenantScoped",
        "TotpReplayGuard",
        "WebhookVerifier",
    }
)
