"""Permanent anti-regression security guards for hardened Level 6 lesson Rust snippets."""

from __future__ import annotations

import pathlib
import re
from typing import List, Sequence

from verifier.core import CodeBlock, classify_block, extract_fenced_blocks, strip_line_comments
from verifier.parsers import is_rust_fence_info

_LEVEL_06_DIR = "level-06-web-and-application-security"
_L06_02_NAME = "02-authorization-idor-and-data-exposure.md"
_L06_05_NAME = "05-protocol-ssrf-and-request-smuggling.md"
_L06_05C_NAME = "05c-routing-webhooks-and-graphql-security.md"

_VULNERABLE_MARKER_RE = re.compile(
    r"//\s*(?:\[(?:vulnerable|before-fix)\]|vulnerable-demo\b|❌)",
    re.IGNORECASE,
)
_VERIFY_FAIL_CLOSED_SIG_RE = re.compile(
    r"\bfn\s+verify\s*\([^)]*\)\s*->\s*(?:Result|Option)\s*<"
)
_DEFAULT_MEMBER_FALLBACK_RE = re.compile(r"_\s*=>\s*(?:Role::Member\b|Ok\s*\([^)]*Role::Member\b)")
_TCHAR_CHECK_RE = re.compile(r"\b(?:is_tchar|tchar)\b")
_CGNAT_PATTERN_RE = re.compile(r"100\s*,\s*64\s*\.\.=\s*127")
_IPV6_SPECIAL_USE_RE = re.compile(r"0x2002|0x3fff", re.IGNORECASE)


def _positive_rust_blocks(file_path: pathlib.Path, text: str) -> List[CodeBlock]:
    blocks: List[CodeBlock] = []
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        if _VULNERABLE_MARKER_RE.search(block.body):
            continue
        expectation, _ = classify_block(block)
        if expectation in ("compile_fail", "runtime_fail"):
            continue
        blocks.append(block)
    return blocks


def _verify_l06_02_actor_verify(
    rel_posix: str,
    rust_blocks: Sequence[CodeBlock],
    errors: List[str],
) -> None:
    """Ensure `Actor::verify` / `AuthIssuer::verify` fail closed (`Result`/`Option`) and never default to `Role::Member`."""
    found_actor = False
    found_issuer = False
    for block in rust_blocks:
        code = strip_line_comments(block.body)
        is_actor = "impl Actor" in code and "fn verify(" in code
        is_issuer = "impl AuthIssuer" in code and "fn verify(" in code
        if not (is_actor or is_issuer):
            continue
        if is_actor:
            found_actor = True
        if is_issuer:
            found_issuer = True
        if not _VERIFY_FAIL_CLOSED_SIG_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`Actor::verify` / `AuthIssuer::verify` must fail closed returning `Result` or `Option`"
            )
        if _DEFAULT_MEMBER_FALLBACK_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`Actor::verify` / `AuthIssuer::verify` must not default unknown tokens to `Role::Member`"
            )
    if not found_actor:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing fail-closed `Actor::verify` snippet"
        )
    if not found_issuer:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing fail-closed `AuthIssuer::verify` snippet"
        )


def _verify_l06_05_ssrf_and_h2(
    rel_posix: str,
    rust_blocks: Sequence[CodeBlock],
    errors: List[str],
) -> None:
    """Enforce Level 6.5 `is_pub_ip`/`is_public_ip`, `is_safe_h2_pair`, and `parse_auth`/`validate_h2_final` invariants."""
    found_ip_guard = False
    found_h2_pair = False
    found_h2_final = False
    for block in rust_blocks:
        code = strip_line_comments(block.body)
        if "fn is_pub_ip(" in code or "fn is_public_ip(" in code:
            found_ip_guard = True
            for req, desc in (
                ("is_multicast()", "`is_multicast()`"),
                ("is_documentation()", "`is_documentation()`"),
            ):
                if req not in code:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                        f"SSRF IP filter (`is_pub_ip`/`is_public_ip`) is missing {desc} special-use check"
                    )
            if not _CGNAT_PATTERN_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "SSRF IP filter (`is_pub_ip`/`is_public_ip`) is missing CGNAT (`100.64.0.0/10`) rejection"
                )
            if not _IPV6_SPECIAL_USE_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "SSRF IP filter (`is_pub_ip`/`is_public_ip`) is missing IPv6 special-use (`0x2002`/`0x3fff`) rejection"
                )

        if "fn is_safe_h2_pair(" in code:
            found_h2_pair = True
            if not _TCHAR_CHECK_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`is_safe_h2_pair` must validate header names with RFC 9110 `tchar` rules"
                )
            for hop_hdr in ('"keep-alive"', '"proxy-connection"'):
                if hop_hdr not in code:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                        f"`is_safe_h2_pair` must block hop-by-hop header `{hop_hdr}`"
                    )

        if "fn validate_h2_final(" in code:
            found_h2_final = True
            if '"proxy-connection"' not in code:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`validate_h2_final` must block `\"proxy-connection\"`"
                )
            if "parse_auth(" not in code or '":authority"' not in code:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`validate_h2_final` must validate `:authority` structurally via `parse_auth`"
                )

    if not found_ip_guard:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `is_pub_ip`/`is_public_ip` snippet"
        )
    if not found_h2_pair:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `is_safe_h2_pair` snippet"
        )
    if not found_h2_final:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing appendix `validate_h2_final` snippet"
        )


def _verify_l06_05c_redirect_graphql_webhook(
    rel_posix: str,
    rust_blocks: Sequence[CodeBlock],
    errors: List[str],
) -> None:
    """Enforce Level 6.5c `safe_redirect_path`, `preflight_depth`, and `WebhookGuard::verify_webhook` invariants."""
    found_redirect = False
    found_preflight = False
    found_webhook = False
    for block in rust_blocks:
        code = strip_line_comments(block.body)
        if "fn safe_redirect_path(" in code:
            found_redirect = True
            for enc in ('"%0a"', '"%0d"'):
                if enc not in code.lower():
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                        f"`safe_redirect_path` must reject encoded CRLF `{enc}`"
                    )

        if "fn preflight_depth(" in code:
            found_preflight = True
            if "b'#'" not in code and "'#'" not in code:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`preflight_depth` must handle GraphQL `#` line comments"
                )
            if "b'\\\\'" not in code and "'\\\\'" not in code:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`preflight_depth` must handle `\\\"`/`\\\\` string escape sequences"
                )

        if "struct WebhookGuard" in code or "fn verify_webhook(" in code:
            found_webhook = True
            if "saturating_add" not in code:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`WebhookGuard::verify_webhook` must anchor nonce expiry with `saturating_add`"
                )
            if not re.search(r"\*exp\s*>=\s*now_unix", code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`WebhookGuard::verify_webhook` must evict expired nonces with `*exp >= now_unix`"
                )

    if not found_redirect:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `safe_redirect_path` snippet"
        )
    if not found_preflight:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `preflight_depth` snippet"
        )
    if not found_webhook:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `WebhookGuard::verify_webhook` snippet"
        )


def verify_level06_snippet_security_guards(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce permanent anti-regression checks for the 6 hardened Level 6 lesson snippet invariants."""
    rel = file_path.relative_to(repo_root)
    if len(rel.parts) != 2 or rel.parts[0] != _LEVEL_06_DIR or rel.suffix != ".md":
        return
    if rel.name not in (_L06_02_NAME, _L06_05_NAME, _L06_05C_NAME):
        return

    rel_posix = rel.as_posix()
    rust_blocks = _positive_rust_blocks(file_path, text)
    if rel.name == _L06_02_NAME:
        _verify_l06_02_actor_verify(rel_posix, rust_blocks, errors)
    elif rel.name == _L06_05_NAME:
        _verify_l06_05_ssrf_and_h2(rel_posix, rust_blocks, errors)
    elif rel.name == _L06_05C_NAME:
        _verify_l06_05c_redirect_graphql_webhook(rel_posix, rust_blocks, errors)
