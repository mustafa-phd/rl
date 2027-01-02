"""Permanent anti-regression security guards for hardened Level 6 lesson Rust snippets."""

from __future__ import annotations

import pathlib
import re
from typing import List, Sequence, Optional

from verifier.core import CodeBlock, find_struct_pub_fields, mask_spans
from verifier.core.shared_patterns import VULNERABLE_DEMO_MARKER_RE
from verifier.rust_audit import (
    find_ast_fns, find_ast_structs, has_ast_fn, is_forgeable_pub_struct,
    lex_rust2024_via_audit, normalize_rust_type, symbol_index_via_audit,
)
from verifier.security_checks import is_unvalidated_pending_order_input
from .level06_appendix_guards import (
    validate_upload_uses_sof_result, verify_l06_01_auth_machine, verify_l06_01b_passkey_status,
    verify_l06_01c_cookie_octet, verify_l06_01c_rotate_ok_part, verify_l06_02_actor_no_raw_admin,
    verify_l06_02_tsv_breakout, verify_l06_04_upload_anti_regressions,
    verify_l06_06_classify_route_decode, verify_l06_07_owasp_proofs,
)
from .security_markdown_rules import (
    is_l05_black_box_target, verify_l05_black_box_disclaimer,
    verify_l06_02b_policy_and_rebac, verify_l06_wave10a_guards, verify_l06_wave36_guards,
)
from .short_fn_main import _compute_details_line_flags
from verifier.snapshot import ParsedMarkdownDoc, get_parsed_markdown_doc, snapshot_rel_posix

_LEVEL_06_DIR = "level-06-web-and-application-security"
_L06_01_NAME, _L06_01B_NAME, _L06_01C_NAME = "01-authentication-identity-and-ato.md", "01b-passkeys-argon2id-and-mfa-hardening.md", "01c-account-recovery-and-enterprise-identity.md"
_L06_02_NAME, _L06_02B_NAME, _L06_03_NAME = "02-authorization-idor-and-data-exposure.md", "02b-rbac-abac-rebac-and-policy-engines.md", "03-csrf-clickjacking-cors-and-cswsh.md"
_L06_04_NAME, _L06_05_NAME, _L06_05B_NAME = "04-injection-xss-file-upload-and-parsing.md", "05-protocol-ssrf-and-request-smuggling.md", "05b-cache-poisoning-and-race-conditions.md"
_L06_05C_NAME, _L06_06_NAME, _L06_07_NAME = "05c-routing-webhooks-and-graphql-security.md", "06-infrastructure-dos-and-patch-bypass.md", "07-owasp-2020-2026-matrix-and-rust-defenses.md"

_VULNERABLE_MARKER_RE = VULNERABLE_DEMO_MARKER_RE
_DEFAULT_MEMBER_FALLBACK_RE = re.compile(
    r"_\s*=>\s*(?:Role::Member\b|(?:Ok|Some)\s*\([^)]*Role::Member\b)"
)
_TCHAR_CHECK_RE = re.compile(r"\b(?:is_tchar|tchar)\b")
_CGNAT_PATTERN_RE = re.compile(r"100\s*,\s*64\s*\.\.=\s*127")
_IPV6_6TO4_RE = re.compile(r"\b0x2002\b", re.IGNORECASE)
_IPV6_3FFF_RE = re.compile(r"\b0x3fff\b", re.IGNORECASE)
_EMPTY_SESSION_CHECK_RE = re.compile(r"\b(?:s|sid|session_id)(?:\.trim\(\))?\.is_empty\(\)")
_JPEG_BAD_MARKER_RE = re.compile(r"matches!\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*,\s*0x00\s*\|\s*0x[Dd]8\s*\)")
_JPEG_ZERO_LEN_BYPASS_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*==\s*0\s*\|\|\s*\1\s*>=\s*2\b|\b([A-Za-z_]\w*)\s*>=\s*2\s*\|\|\s*\2\s*==\s*0\b"
    r"|\b([A-Za-z_]\w*)\s*==\s*1\b|\b([A-Za-z_]\w*)\s*<\s*2\s*&&\s*\4\s*!=\s*0\b|\b([A-Za-z_]\w*)\s*!=\s*0\s*&&\s*\5\s*<\s*2\b"
)
_ORDER_PROOF_STRUCTS = frozenset({"PendingOrder", "PaidOrder", "ShippedOrder"})
_CR_CHAR_RE = re.compile(r"b?'\\r'")
_LF_CHAR_RE = re.compile(r"b?'\\n'")
_HEADING_RE = re.compile(r"^#+\s+", re.M)
_JPEG_SOF_SKIP_TRUNCATED_RE = re.compile(r"\bif\s+sof\s*&&\s*[A-Za-z_]\w*\s*>=\s*[78]\b")
_JPEG_SOF_LEN_CHECK_RE = re.compile(r"\b[A-Za-z_]\w*\s*(?:<\s*8|>=\s*8)\b")
_STR_TRIM_RE = re.compile(r"\.trim(?:_start|_end)?\s*\(\s*\)")
_H1_OWS_TRIM_RE = re.compile(r"trim_matches\s*\([^)]*['\"]\\t['\"][^)]*\)|matches!\s*\([^)]*b' '\s*\|\s*b'\\t'")
_H1_CTRL_LOW_RE = re.compile(r"<\s*(?:0x20|32)\b")
_H1_CTRL_DEL_RE = re.compile(r"(?:==|>=|\|)\s*(?:0x7[Ff]|127)\b")
_H1_IS_CTRL_RE = re.compile(r"\bis_(?:ascii_)?control\b")
_H2_CONNECT_PORT_RE = re.compile(r"(?:!\s*ap\b|\b(?:explicit_)?port\b)")
_H2_CTRL_LOW_RE = re.compile(r"(?:<=?\s*(?:0x20|32)\b|0\.\.=(?:0x1[Ff]|31)\b)")


def _has_block_level_vulnerable_marker(body: str) -> bool:
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        return bool(_VULNERABLE_MARKER_RE.match(stripped))
    return False


def _positive_rust_blocks(
    file_path: pathlib.Path, text: str, *, include_details: bool = False, doc: Optional[ParsedMarkdownDoc] = None,
) -> List[CodeBlock]:
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    in_details = {} if include_details else _compute_details_line_flags(parsed.lines)
    return [
        block for block in parsed.rust_blocks
        if not in_details.get(block.line_no, False)
        and not _has_block_level_vulnerable_marker(block.body)
        and not any(tok in ("compile_fail", "runtime_fail") for tok in block.info_tokens)
    ]


def _lex_masked_and_raw(body: str) -> tuple[str, str]:
    lex = lex_rust2024_via_audit(body)
    return lex.masked_code, mask_spans(body, ((s.start, s.end) for s in lex.comment_spans))


def _verify_l06_02_actor_verify(
    rel_posix: str, rust_blocks: Sequence[CodeBlock], errors: List[str],
) -> None:
    """Ensure `Actor::verify` / `AuthIssuer::verify` fail closed (`Result`/`Option`) and never default to `Role::Member`."""
    found_actor = False
    found_issuer = False
    for block in rust_blocks:
        code = lex_rust2024_via_audit(block.body).masked_code
        sym = symbol_index_via_audit(block.body)
        if any(
            is_forgeable_pub_struct(st)
            for st in find_ast_structs(block.body, idx=sym, names=("AuthIssuer", "StaticIssuer"), public_only=True)
        ):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`AuthIssuer` / `StaticIssuer` must not be a forgeable unit struct; "
                "seal with a private field `(())`"
            )
        verify_fns = find_ast_fns(block.body, idx=sym, name="verify")
        is_actor = any(fn.owner == "Actor" for fn in verify_fns) or ("impl Actor" in code and "fn verify(" in code)
        is_issuer = any(fn.owner == "AuthIssuer" for fn in verify_fns) or ("impl AuthIssuer" in code and "fn verify(" in code)
        if not (is_actor or is_issuer):
            continue
        if is_actor:
            found_actor = True
        if is_issuer:
            found_issuer = True
        has_fail_closed = any(
            normalize_rust_type(fn.return_type).startswith(("Result<", "Option<"))
            for fn in verify_fns
        )
        if not has_fail_closed:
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
    has_headings: bool,
    errors: List[str],
) -> None:
    """Enforce Level 6.5 SSRF pin, `ChunkedBodyIter` hex, `is_safe_h2_pair`, and `validate_h2_final` invariants."""
    found_ip_guard = False
    found_h2_pair = False
    found_h2_final = False
    found_webhook_target = False
    found_chunked_iter = False
    for block in rust_blocks:
        code, raw = _lex_masked_and_raw(block.body)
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
            if not (_IPV6_6TO4_RE.search(code) and _IPV6_3FFF_RE.search(code)):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "SSRF IP filter (`is_pub_ip`/`is_public_ip`) is missing IPv6 special-use (`0x2002` and `0x3fff`) rejection"
                )

        if "fn validate_webhook_target(" in code:
            found_webhook_target = True
            if "is_public_pin(" not in code and "is_pub_ip(" not in code:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`validate_webhook_target` must validate `pin.ip()` via `is_public_pin` or `is_pub_ip`"
                )
        elif "level_06_web_security::protocol" in code and "validate_pinned_webhook_target" in code:
            found_webhook_target = True

        if "struct ChunkedBodyIter" in code:
            found_chunked_iter = True
            if "is_ascii_hexdigit" not in code:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`ChunkedBodyIter` must enforce `is_ascii_hexdigit` before `from_str_radix`"
                )

        if "fn is_safe_h2_pair(" in code:
            found_h2_pair = True
            if not _TCHAR_CHECK_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`is_safe_h2_pair` must validate header names with RFC 9110 `tchar` rules"
                )
            for hop_hdr in ('"keep-alive"', '"proxy-connection"'):
                if hop_hdr not in raw:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                        f"`is_safe_h2_pair` must block hop-by-hop header `{hop_hdr}`"
                    )

        if has_ast_fn(block.body, name="validate_h2_final"):
            found_h2_final = True
            if '"proxy-connection"' not in raw:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`validate_h2_final` must block `\"proxy-connection\"`"
                )
            if "parse_auth(" not in code or '":authority"' not in raw:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`validate_h2_final` must validate `:authority` structurally via `parse_auth`"
                )
            if '"CONNECT"' not in raw or not _H2_CONNECT_PORT_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`validate_h2_final` must enforce explicit `:port` on `CONNECT` requests"
                )
            has_h2_ctrl = bool(
                _H1_IS_CTRL_RE.search(code)
                or (_H2_CTRL_LOW_RE.search(code) and _H1_CTRL_DEL_RE.search(code))
            )
            if not has_h2_ctrl:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`validate_h2_final` must reject header control bytes (`< 32` / `127`)"
                )
        elif "level_06_web_security::protocol" in code and "validate_h2_downgrade_headers" in code:
            found_h2_final = True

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
    if has_headings and not found_webhook_target:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `validate_webhook_target` snippet"
        )
    if has_headings and not found_chunked_iter:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `ChunkedBodyIter` snippet"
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
    lexed_blocks = [(b, *_lex_masked_and_raw(b.body)) for b in rust_blocks]
    has_protocol_verifier = any("level_06_web_security::protocol" in c and "WebhookVerifier" in c for _, c, _ in lexed_blocks)
    for block, code, raw in lexed_blocks:
        if "fn safe_redirect_path(" in code:
            found_redirect = True
            if not ("is_ascii_hexdigit()" in code and "is_control()" in code and "is_whitespace()" in code):
                for enc in ('"%0a"', '"%0d"'):
                    if enc not in raw.lower():
                        errors.append(
                            f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                            f"`safe_redirect_path` must reject encoded CRLF `{enc}` or use iterative percent decoding"
                        )
        if "fn preflight_depth(" in code:
            found_preflight = True
            if "b'#'" not in raw and "'#'" not in raw:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`preflight_depth` must handle GraphQL `#` line comments"
                )
            if "b'\\\\'" not in raw and "'\\\\'" not in raw:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`preflight_depth` must handle `\\\"`/`\\\\` string escape sequences"
                )
            if '"""' not in raw and r'\"\"\"' not in raw:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    '`preflight_depth` must lex GraphQL triple-quoted block strings (`"""..."""`)'
                )
        if "level_06_web_security::protocol" in code and "WebhookVerifier" in code:
            found_webhook = True
        elif "struct WebhookGuard" in code or "fn verify_webhook(" in code:
            found_webhook = True
            if not has_protocol_verifier and ("saturating_add" in code or ("checked_add" not in code and "FutureDeadline::after" not in code)):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`WebhookGuard::verify_webhook` must use checked deadline arithmetic (`checked_add` or `FutureDeadline::after`), not `saturating_add`"
                )
            if not re.search(r"\*exp\s*>=\s*now_unix", code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`WebhookGuard::verify_webhook` must evict expired nonces with `*exp >= now_unix`"
                )
            if "body: &[u8]" not in code or (
                "MacVerifier" not in code and "WebhookVerifier" not in code
            ):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`WebhookGuard::verify_webhook` must bind `body: &[u8]` through `MacVerifier` or `WebhookVerifier`"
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


def _verify_l06_03_csrf_empty_sid(
    rel_posix: str,
    rust_blocks: Sequence[CodeBlock],
    has_headings: bool,
    errors: List[str],
) -> None:
    """Enforce empty `session_id` rejection in Lesson 6.3 `CsrfGuard::issue` and `verify_csrf`."""
    found_issue = False
    found_verify = False
    for block in rust_blocks:
        code = lex_rust2024_via_audit(block.body).masked_code
        if "struct CsrfGuard" in code and "fn issue(" in code:
            found_issue = True
            if not _EMPTY_SESSION_CHECK_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`CsrfGuard::issue` must fail closed on empty `session_id`"
                )
        if "fn verify_csrf(" in code:
            found_verify = True
    if has_headings and not found_issue:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `CsrfGuard::issue` snippet"
        )
    if has_headings and not found_verify:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `verify_csrf` snippet"
        )


def _verify_l06_04_jpeg_sof_markers(
    rel_posix: str,
    rust_blocks: Sequence[CodeBlock],
    has_headings: bool,
    errors: List[str],
) -> None:
    """Enforce invalid JPEG marker (`0x00 | 0xD8`), `>= 2` segment length, and real SOF call in `validate_upload`."""
    found_jpeg = False
    found_validate_upload = False
    for block in rust_blocks:
        code, raw = _lex_masked_and_raw(block.body)
        if any(fn in code for fn in ("fn jpeg_sof_dims(", "fn scan_jpeg_sof(", "fn parse_jpeg_sof(")):
            found_jpeg = True
            if not _JPEG_BAD_MARKER_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "JPEG SOF scanner must explicitly reject invalid markers `0x00 | 0xD8`"
                )
            if _JPEG_ZERO_LEN_BYPASS_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "JPEG SOF scanner must not allow `l == 0` on variable-length segments; require length `>= 2`"
                )
            if _JPEG_SOF_SKIP_TRUNCATED_RE.search(code) or not _JPEG_SOF_LEN_CHECK_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "JPEG SOF scanner must fail closed (`Err`) on truncated SOF segments (`l < 8` / `len < 8`)"
                )
        if "fn validate_upload(" in code:
            found_validate_upload = True
            verify_l06_04_upload_anti_regressions(rel_posix, block.line_no, raw, errors, masked_code=code)
            if not validate_upload_uses_sof_result(block.body):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`validate_upload` must call and use `parse_jpeg_sof`, `scan_jpeg_sof`, or `jpeg_sof_dims` instead of hardcoded/discarded dims"
                )
        elif "level_06_web_security::injection" in code and "validate_image_upload(" in code:
            found_validate_upload = True
    if has_headings and not found_jpeg:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened JPEG SOF scanner snippet"
        )
    if has_headings and not found_validate_upload:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `validate_upload` snippet"
        )


def _verify_l06_05_h1_tchar(
    rel_posix: str, rust_blocks: Sequence[CodeBlock], has_headings: bool, errors: List[str],
) -> None:
    """Enforce RFC 9110 `tchar` header name validation in Lesson 6.5 `check_h1_framing` & `check_smuggling_headers`."""
    found_h1 = False
    for block in rust_blocks:
        code, raw = _lex_masked_and_raw(block.body)
        if has_ast_fn(block.body, names=("check_h1_framing", "check_smuggling_headers")):
            found_h1 = True
            pfx = f"{rel_posix}:{block.line_no}: level06-snippet-security lint:"
            if not _TCHAR_CHECK_RE.search(code):
                errors.append(f"{pfx} HTTP/1.1 framing guard must validate header names with RFC 9110 `tchar` rules")
            if _STR_TRIM_RE.search(code):
                errors.append(f"{pfx} HTTP/1.1 framing guard must not call `.trim()`; trim only RFC 9110 OWS (`[' ', '\\t']`)")
            if not _H1_OWS_TRIM_RE.search(raw):
                errors.append(f"{pfx} HTTP/1.1 framing guard must trim only RFC 9110 OWS (`[' ', '\\t']`)")
            has_h1_ctrl = bool(
                _H1_IS_CTRL_RE.search(code)
                or (_H1_CTRL_LOW_RE.search(code) and _H1_CTRL_DEL_RE.search(code))
            )
            if not has_h1_ctrl:
                errors.append(f"{pfx} HTTP/1.1 framing guard must reject control bytes (`< 0x20` / `0x7f`) in header values")
    if has_headings and not found_h1:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `check_h1_framing`/`check_smuggling_headers` snippet"
        )


def _verify_l06_05b_shipped_order_and_query(
    rel_posix: str,
    rust_blocks: Sequence[CodeBlock],
    has_headings: bool,
    errors: List[str],
) -> None:
    """Enforce private `ShippedOrder`, `percent_decode_once` in `check_cache_deception`, and `decode_strict` in `canonicalize_query_full`."""
    found_shipped = False
    found_query = False
    found_cache = False
    for block in rust_blocks:
        code = lex_rust2024_via_audit(block.body).masked_code
        if "struct ShippedOrder" in code:
            found_shipped = True
        if "fn check_cache_deception(" in code:
            found_cache = True
            if "percent_decode_once(" not in code:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`check_cache_deception` must call `percent_decode_once(...)` to reject encoded traversal and double encoding"
                )
        elif "level_06_web_security::protocol" in code and "canonicalize_cache_key(" in code:
            found_cache = True
        if "fn canonicalize_query_full(" in code:
            found_query = True
            if "decode_strict(" not in code:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`canonicalize_query_full` must reject double-encoded inputs via `decode_strict`"
                )
    if has_headings and not found_shipped:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing encapsulated `ShippedOrder` snippet"
        )
    if has_headings and not found_cache:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `check_cache_deception` snippet"
        )
    if has_headings and not found_query:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `canonicalize_query_full` snippet"
        )


def _verify_l06_05c_graphql_cr_comments(
    rel_posix: str,
    rust_blocks: Sequence[CodeBlock],
    has_headings: bool,
    errors: List[str],
) -> None:
    """Enforce GraphQL `#` comment termination on both `\\n` and `\\r` and string-literal lexing."""
    found_scanner = False
    for block in rust_blocks:
        code, raw = _lex_masked_and_raw(block.body)
        if "fn preflight_depth(" in code and _LF_CHAR_RE.search(raw) and not _CR_CHAR_RE.search(raw):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`preflight_depth` must terminate GraphQL `#` comments on both `\\n` and `\\r`"
            )
        if "fn scan_graphql_budget(" in code:
            found_scanner = True
            if not _CR_CHAR_RE.search(raw):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`scan_graphql_budget` must terminate GraphQL `#` comments on both `\\n` and `\\r`"
                )
            if not (any(tok in raw for tok in ("b'\"'", "'\"'")) or "skip_graphql_trivia(" in code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`scan_graphql_budget` must lex GraphQL string literals (`\"...\"`/`\"\"\"...\"\"\"`)"
                )
        elif "level_06_web_security::protocol" in code and "check_graphql_budget(" in code:
            found_scanner = True
    if has_headings and not found_scanner:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `scan_graphql_budget` snippet"
        )


def _verify_l06_common_cross_lesson_guards(
    rel_posix: str, file_path: pathlib.Path, text: str, rust_blocks: Sequence[CodeBlock], errors: List[str],
) -> None:
    """Enforce cross-lesson security invariants across all 11 Level 6 lessons."""
    for block in rust_blocks:
        code = lex_rust2024_via_audit(block.body).masked_code
        if re.search(r"\bstruct\s+", code) and any(s in code for s in _ORDER_PROOF_STRUCTS):
            for sname, _kind, _body in find_struct_pub_fields(code, set(_ORDER_PROOF_STRUCTS)):
                if sname == "PendingOrder" and is_unvalidated_pending_order_input(code):
                    continue
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`PaidOrder` / `ShippedOrder` must not expose `pub` tuple or struct fields"
                )
                break
        if "fn verify_csrf(" in code and not _EMPTY_SESSION_CHECK_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`verify_csrf` must reject empty `session_id`"
            )
    verify_l06_wave10a_guards(rel_posix, file_path, text, rust_blocks, errors)


def verify_level06_snippet_security_guards(
    file_path: pathlib.Path, text: str, repo_root: pathlib.Path,
    errors: List[str], *, rel_posix: Optional[str] = None, doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce permanent anti-regression checks for all hardened Level 6 lesson snippet invariants."""
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    if is_l05_black_box_target(rel):
        verify_l05_black_box_disclaimer(rel.as_posix(), text, _positive_rust_blocks(file_path, text, doc=doc), errors)
        return
    if len(rel.parts) != 2 or rel.parts[0] != _LEVEL_06_DIR or rel.suffix != ".md":
        return
    rel_posix = rel.as_posix()
    if rel.name == "README.md":
        verify_l06_wave36_guards(rel.name, rel_posix, text, (), errors)
        return
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    has_headings = bool(parsed.headings) or bool(_HEADING_RE.search(text))
    rust_blocks = _positive_rust_blocks(file_path, text, doc=parsed)
    all_blocks = _positive_rust_blocks(file_path, text, include_details=True, doc=parsed)

    if rel.name == _L06_01_NAME:
        verify_l06_01_auth_machine(rel_posix, rust_blocks, has_headings, errors)
    elif rel.name == _L06_01B_NAME:
        verify_l06_01b_passkey_status(rel_posix, rust_blocks, has_headings, errors)
    elif rel.name == _L06_01C_NAME:
        verify_l06_01c_cookie_octet(rel_posix, all_blocks, has_headings, errors)
        verify_l06_01c_rotate_ok_part(rel_posix, all_blocks, has_headings, errors)
    elif rel.name == _L06_02_NAME:
        _verify_l06_02_actor_verify(rel_posix, rust_blocks, errors)
        verify_l06_02_tsv_breakout(rel_posix, rust_blocks, has_headings, errors)
        verify_l06_02_actor_no_raw_admin(rel_posix, rust_blocks, has_headings, errors)
    elif rel.name == _L06_02B_NAME:
        verify_l06_02b_policy_and_rebac(rel_posix, all_blocks, has_headings, errors)
    elif rel.name == _L06_03_NAME:
        _verify_l06_03_csrf_empty_sid(rel_posix, rust_blocks, has_headings, errors)
    elif rel.name == _L06_04_NAME:
        _verify_l06_04_jpeg_sof_markers(rel_posix, all_blocks, has_headings, errors)
    elif rel.name == _L06_05_NAME:
        _verify_l06_05_ssrf_and_h2(rel_posix, rust_blocks, has_headings, errors)
        _verify_l06_05_h1_tchar(rel_posix, rust_blocks, has_headings, errors)
    elif rel.name == _L06_05B_NAME:
        _verify_l06_05b_shipped_order_and_query(rel_posix, rust_blocks, has_headings, errors)
    elif rel.name == _L06_05C_NAME:
        _verify_l06_05c_redirect_graphql_webhook(rel_posix, rust_blocks, errors)
        _verify_l06_05c_graphql_cr_comments(rel_posix, rust_blocks, has_headings, errors)
    elif rel.name == _L06_06_NAME:
        verify_l06_06_classify_route_decode(rel_posix, rust_blocks, has_headings, errors)
    elif rel.name == _L06_07_NAME:
        verify_l06_07_owasp_proofs(rel_posix, rust_blocks, has_headings, errors)

    _verify_l06_common_cross_lesson_guards(rel_posix, file_path, text, rust_blocks, errors)
    verify_l06_wave36_guards(rel.name, rel_posix, text, rust_blocks, errors)
