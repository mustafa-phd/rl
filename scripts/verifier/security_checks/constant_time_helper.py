"""Submodule `constant_time_helper` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
import re
import sys
from typing import List, Optional, Tuple
from verifier.core import (
    CT_EQ_HELPER_NAME_RE, CodeBlock, SECURITY_DRIFT_LINT_ALLOW_RE,
    _collect_rust_literal_ranges, _extract_fn_decl_and_body_spans, _has_test_attribute,
    _is_fence_close, _mask_rust_strings_and_comments, _mask_spans, _parse_fence_open,
    strip_line_comments,
)
from verifier.rust_audit import (
    audit_ast_checks_via_audit, get_cfg_test_spans_via_audit, lex_rust2024_via_audit,
    strip_cfg_test_via_audit,
)
from verifier.snapshot import snapshot_rel_posix

from .typestate_compliance import (
    _CT_EQ_HELPER_SUBSTRINGS, _CT_HELPER_SUBSTRINGS, _verify_security_drift_code,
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
    sys.modules["verifier.security_checks"].verify_auth_extractor_encapsulation_guardrails(block.body, loc, errors)
    sys.modules["verifier.security_checks"].verify_session_auth_security_drift_guardrails(block.body, loc, errors)
    verify_ssrf_numeric_ip_pinning_guardrails(block.body, loc, errors)
    sys.modules["verifier.security_checks"].verify_level09_security_parity(block, repo_root, errors)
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
