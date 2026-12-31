"""Submodule `constant_time_helper` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
import re
import sys
from typing import List, Optional, Tuple
from verifier.core import (
    CT_EQ_HELPER_NAME_RE,
    CodeBlock,
    SECURITY_DRIFT_LINT_ALLOW_RE,
    has_leading_vulnerable_marker,
    has_test_attribute,
    mask_spans,
)
from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    collect_rust_literal_ranges,
    extract_fn_decl_and_body_spans,
    get_cfg_test_spans_via_audit,
    lex_rust2024_via_audit,
    strip_cfg_test_via_audit,
    strip_line_comments,
    strip_rust_exemptions,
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
    """Reject positive Rust code defining `ct_eq*`/`constant_time_eq`/`constant_time_eq_choice`
    or `ct_select*`/`ct_swap*` without `black_box` or `subtle`, reject short-circuiting `==`/`!=`
    in positive `verify_hmac*`/`verify_signature*`/`verify_mac*`/`verify_tag*` bodies via
    `ex-guard-audit`, and reject boolean short-circuiting (`&&`/`||`) between two constant-time
    equality calls while allowing MAC-first expiry checks (`constant_time_eq(...) && now_unix < expires_at`)."""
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


def verify_duplicate_ct_eq_definitions(
    file_path: pathlib.Path,
    rust_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str], *, rel_posix: Optional[str] = None) -> None:
    """Reject Markdown lessons defining `ct_eq*`/`constant_time_eq` more than once across positive Rust blocks."""
    definitions: List[Tuple[str, int]] = []
    for block in rust_blocks:
        if has_leading_vulnerable_marker(block.body) or ("compile_fail" in block.info_tokens):
            continue
        code = block.body
        if not any(tok in code for tok in _CT_EQ_HELPER_SUBSTRINGS):
            continue
        literal_ranges = collect_rust_literal_ranges(code)
        for fn_name, decl_start, _start, _end in extract_fn_decl_and_body_spans(code):
            if has_test_attribute(code, decl_start, literal_ranges):
                continue
            if CT_EQ_HELPER_NAME_RE.match(fn_name):
                definitions.append((fn_name, block.line_no))
    if len(definitions) > 1:
        rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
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
    return mask_spans(masked, spans)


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


_SSRF_FETCH_WEBHOOK_FN_RE = re.compile(r"\bfn\s+fetch_webhook_safely\b")


_SSRF_VALIDATE_PINNED_FN_RE = re.compile(r"\bfn\s+validate_pinned_webhook_target\b")


_SSRF_VALIDATE_WEBHOOK_FN_RE = re.compile(r"\bfn\s+validate_webhook_target\b")


_SSRF_VERIFY_PINNED_URL_FN_RE = re.compile(r"\bfn\s+verify_pinned_url\b")


_SSRF_LOCALHOST_SUBDOMAIN_RE = re.compile(r"""b?["']\.localhost["']""")


_SSRF_PORT_PIN_PARITY_RE = re.compile(r"(?:\bport_or_known_default\s*\(|\.\s*port\s*\(\s*\))")


_H2_METHOD_TCHAR_RE = re.compile(
    r"\b(?:is_tchar|tchar|is_http_token|is_valid_h2_method|is_ascii_alphanumeric)\b"
)


_H2_AUTHORITY_PARSE_RE = re.compile(
    r"(?:\bparse_auth\b|\bparse_authority\b|\bValidatedAuthority\b|\bAuthorityHost\b|\bsplit_once\s*\(\s*':'\s*\))"
)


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


def is_vulnerable_demo_block(block: CodeBlock) -> bool:
    """Return True for Near-Miss (`// ❌` / `compile_fail`) or explicitly marked vulnerable demos."""
    return (
        has_leading_vulnerable_marker(block.body, include_allow_comment=True)
        or ("compile_fail" in {tok.lower() for tok in block.info_tokens})
    )


def verify_ssrf_numeric_ip_pinning_guardrails(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Require numeric-IP literal, `*.localhost`, legacy IPv4, and port-pin parity validation in SSRF pinning helpers."""
    if not any(tok in raw_code for tok in ("fetch_webhook", "validate_pinned_webhook_target", "validate_webhook_target", "verify_pinned_url", "resolve")):
        return
    effective = strip_cfg_test_via_audit(raw_code) if skip_cfg_test else raw_code
    masked = lex_rust2024_via_audit(effective).masked_code
    is_exercise_stub = loc.startswith("exercises/") and bool(_SSRF_TODO_STUB_RE.search(masked))
    has_fetch_webhook = bool(_SSRF_FETCH_WEBHOOK_FN_RE.search(masked))
    has_ssrf_resolve = bool(
        _SSRF_RESOLVE_CALL_RE.search(masked) and _SSRF_HTTP_CLIENT_CTX_RE.search(masked)
    )
    has_validate_pinned = bool(_SSRF_VALIDATE_PINNED_FN_RE.search(masked)) and not is_exercise_stub
    has_validate_webhook = bool(_SSRF_VALIDATE_WEBHOOK_FN_RE.search(masked)) and not is_exercise_stub
    has_verify_pinned_url = bool(_SSRF_VERIFY_PINNED_URL_FN_RE.search(masked)) and not is_exercise_stub
    if not (
        has_fetch_webhook
        or has_ssrf_resolve
        or has_validate_pinned
        or has_validate_webhook
        or has_verify_pinned_url
    ):
        return
    if not _SSRF_NUMERIC_IP_GUARD_RE.search(masked):
        errors.append(
            f"{loc}: security-drift lint: SSRF pinning (`fetch_webhook_safely` / "
            "`validate_pinned_webhook_target` / `validate_webhook_target` / `verify_pinned_url` / "
            "`.resolve(...)`) must explicitly reject or validate numeric IP literal hosts "
            "(e.g., `host.parse::<IpAddr>()` + `is_public_ip` / `Host::Ipv4` / `Host::Ipv6`) "
            "because numeric IP literals bypass DNS `.resolve()` pinning"
        )
    if has_validate_pinned and not _SSRF_LEGACY_IPV4_GUARD_RE.search(masked):
        errors.append(
            f"{loc}: security-drift lint: host-level SSRF pinning (`validate_pinned_webhook_target`) "
            "must also reject legacy numeric IPv4 encodings (`looks_like_legacy_numeric_ipv4`, "
            "e.g. hex `0x7f000001`, octal `0177.0.0.1`, or integer `2130706433`)"
        )
    if (has_validate_pinned or has_validate_webhook) and not _SSRF_LOCALHOST_SUBDOMAIN_RE.search(
        effective
    ):
        errors.append(
            f"{loc}: security-drift lint: host-level SSRF validator must reject `*.localhost` "
            'subdomains (e.g., `ends_with(".localhost")`), not only exact `"localhost"`'
        )
    if (
        has_validate_pinned or has_validate_webhook or has_verify_pinned_url
    ) and not _SSRF_PORT_PIN_PARITY_RE.search(masked):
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
    effective = strip_cfg_test_via_audit(raw_code) if skip_cfg_test else raw_code
    masked = lex_rust2024_via_audit(effective).masked_code
    for fn_name, _decl_start, body_start, body_end in extract_fn_decl_and_body_spans(masked):
        if not fn_name.startswith("validate_h2"):
            continue
        raw_body = effective[body_start:body_end]
        if '":method"' not in raw_body or '":authority"' not in raw_body:
            continue
        if not _H2_METHOD_TCHAR_RE.search(raw_body):
            errors.append(
                f"{loc}: security-drift lint: HTTP/2 downgrade validator `{fn_name}` handles "
                "`:method` without RFC 9110 `tchar` token validation"
            )
        if not _H2_AUTHORITY_PARSE_RE.search(raw_body):
            errors.append(
                f"{loc}: security-drift lint: HTTP/2 downgrade validator `{fn_name}` handles "
                "`:authority` without structural authority/host parsing (`parse_auth` / "
                "`parse_authority` / `ValidatedAuthority`)"
            )


def verify_cve_factual_guardrails(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str], *, rel_posix: Optional[str] = None) -> None:
    """Reject known factual CVE misattributions across all course Markdown files."""
    rel = (rel_posix or snapshot_rel_posix(file_path, repo_root))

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
    if rel_posix.startswith("level-06-web-and-application-security/"):
        masked_l6 = lex_rust2024_via_audit(block.body).masked_code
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


_EXTRA_AUTH_BOOL_BYPASS_FNS: frozenset[str] = frozenset(
    {
        "login",
        "step_up",
        "verify_password",
        "verify_credentials",
        "verify_totp",
        "verify_passkey",
    }
)
