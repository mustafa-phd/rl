"""Appendix anti-regression security guards for Level 6 lessons 01, 01b, 01c, 02, and 06."""

from __future__ import annotations

import re
from typing import List, Sequence

from verifier.core import CodeBlock, strip_line_comments

_BOOL_LOGIN_RE = re.compile(r"\bfn\s+login\s*\([^)]*:\s*bool\b")
_BOOL_STEP_UP_RE = re.compile(r"\bfn\s+step_up\s*\([^)]*:\s*bool\b")
_RAW_FROZEN_BOOL_RE = re.compile(r"\bfrozen\s*:\s*bool\b")
_RAW_ACTOR_ADMIN_BOOL_RE = re.compile(r"\bstruct\s+Actor\s*\{[^}]*\badmin\s*:\s*bool\b")
_COOKIE_OCTET_GUARD_RE = re.compile(
    r"0x21\s*\|\s*0x23\.\.=0x2[Bb]\s*\|\s*0x2[Dd]\.\.=0x39\s*\|\s*0x3[Cc]\.\.=0x5[Bb]\s*\|\s*0x5[Dd]\.\.=0x7[Ee]"
)
_COOKIE_OCTET_BROAD_RANGE_RE = re.compile(r"0x21\s*\.\.=\s*0x7[Ee]")
_TSV_FULL_SCAN_RE = re.compile(r"\.chars\(\)\.find\s*\(")
_RFC6265_FORBIDDEN_OCTET_LITERALS = (":", '"', ",", ";", "\\")


def verify_l06_01c_cookie_octet(
    rel_posix: str,
    rust_blocks: Sequence[CodeBlock],
    has_headings: bool,
    errors: List[str],
) -> None:
    """Enforce RFC 6265 `cookie-octet` allowlist (excluding `:`) in Lesson 6.1c `rot`."""
    found_rot = False
    for block in rust_blocks:
        code = strip_line_comments(block.body)
        if "fn rot(" not in code:
            continue
        found_rot = True
        if not _COOKIE_OCTET_BROAD_RANGE_RE.search(code) or ":" not in code:
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`rot` must validate RFC 6265 `cookie-octet` bytes (`0x21..=0x7E`, excluding `:`)"
            )
    if has_headings and not found_rot:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `fn rot(` snippet"
        )


def verify_l06_02_tsv_breakout(
    rel_posix: str,
    rust_blocks: Sequence[CodeBlock],
    has_headings: bool,
    errors: List[str],
) -> None:
    """Enforce full-string mid-cell `\\t`/`\\r`/`\\n` breakout scan in Lesson 6.2 `classify_tsv_cell`."""
    found_tsv = False
    for block in rust_blocks:
        code = strip_line_comments(block.body)
        if "fn classify_tsv_cell(" not in code:
            continue
        found_tsv = True
        if not _TSV_FULL_SCAN_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`classify_tsv_cell` must scan the entire cell via `.chars().find(...)` for mid-cell `\\t`/`\\r`/`\\n` breakout"
            )
    if has_headings and not found_tsv:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `classify_tsv_cell` snippet"
        )


def _has_strict_cookie_octet_guard(code: str) -> bool:
    """Return True if `code` enforces RFC 6265 cookie-octet allowlist (excluding `:`, `"`, `,`, `;`, `\\`)."""
    if _COOKIE_OCTET_GUARD_RE.search(code):
        return True
    if not _COOKIE_OCTET_BROAD_RANGE_RE.search(code):
        return False
    # Require explicit exclusion of all 5 RFC 6265 forbidden octets when using 0x21..=0x7E.
    return all(tok in code for tok in _RFC6265_FORBIDDEN_OCTET_LITERALS) and (
        "!b\"" in code or "!= b'" in code or "!matches!" in code
    )


def verify_l06_01_auth_machine(
    rel_posix: str,
    rust_blocks: Sequence[CodeBlock],
    has_headings: bool,
    errors: List[str],
) -> None:
    """Reject `bool`-gated `login`/`step_up` and require sealed verifiers in Lesson 6.1."""
    found_auth_machine = False
    for block in rust_blocks:
        code = strip_line_comments(block.body)
        if _BOOL_LOGIN_RE.search(code) or _BOOL_STEP_UP_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "Lesson 6.1 `login`/`step_up` must not accept raw `bool` gates; "
                "use sealed `PrimaryVerifier`/`StepUpVerifier` or `level_06_web_security::auth`"
            )
        if "mod auth_machine" in code or ("fn login(" in code and "fn step_up(" in code):
            found_auth_machine = True
            has_sealed = "PrimaryVerifier" in code and "StepUpVerifier" in code
            has_crate = "level_06_web_security::auth" in code
            if not (has_sealed or has_crate):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`auth_machine` must enforce `PrimaryVerifier` and `StepUpVerifier` "
                    "or delegate to `level_06_web_security::auth`"
                )
    if has_headings and not found_auth_machine:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `auth_machine` snippet"
        )


def verify_l06_01b_passkey_status(
    rel_posix: str,
    rust_blocks: Sequence[CodeBlock],
    has_headings: bool,
    errors: List[str],
) -> None:
    """Reject raw `frozen: bool` and require typed `PasskeyStatus` in Lesson 6.1b."""
    found_counter = False
    for block in rust_blocks:
        code = strip_line_comments(block.body)
        if _RAW_FROZEN_BOOL_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "Lesson 6.1b must use typed `PasskeyStatus` instead of raw `frozen: bool`"
            )
        if "fn check_counter(" in code:
            found_counter = True
            if "PasskeyStatus" not in code:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`check_counter` must transition typed `PasskeyStatus` (`Active`/`Frozen`)"
                )
    if has_headings and not found_counter:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `check_counter` snippet"
        )


def verify_l06_01c_rotate_ok_part(
    rel_posix: str,
    rust_blocks: Sequence[CodeBlock],
    has_headings: bool,
    errors: List[str],
) -> None:
    """Require `rotate_or_revoke` to validate RFC 6265 cookie-octets via `ok_part` and hash validators, or delegate to `RememberMeStore`."""
    found_rotate = False
    for block in rust_blocks:
        code = strip_line_comments(block.body)
        if "level_06_web_security::modern_auth" in code and "RememberMeStore" in code:
            found_rotate = True
            continue
        if "fn rotate_or_revoke(" not in code:
            continue
        found_rotate = True
        if "ok_part(" not in code or not _has_strict_cookie_octet_guard(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`rotate_or_revoke` must validate inputs with RFC 6265 `ok_part` cookie-octet allowlist "
                "(excluding `:`, `\"`, `,`, `;`, `\\`)"
            )
        if "digest(" not in code:
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`rotate_or_revoke` must compare and rotate hashed validators via `digest(...)`"
            )
    if has_headings and not found_rotate:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `rotate_or_revoke` or `RememberMeStore` snippet"
        )


def verify_l06_02_actor_no_raw_admin(
    rel_posix: str,
    rust_blocks: Sequence[CodeBlock],
    has_headings: bool,
    errors: List[str],
) -> None:
    """Reject forgeable `Actor { admin: bool }` and require `is_admin()`/`Role::Admin` in Lesson 6.2."""
    found_fetch = False
    for block in rust_blocks:
        code = strip_line_comments(block.body)
        if _RAW_ACTOR_ADMIN_BOOL_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "Lesson 6.2 `Actor` must not expose a raw `admin: bool` field; use `Role::Admin` and `is_admin()`"
            )
        if re.search(r"\bfn\s+fetch_invoice\s*(?:<[^>]*>)?\s*\(", code):
            found_fetch = True
            if "is_admin()" not in code and "Role::Admin" not in code:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "`fetch_invoice` must check `is_admin()` or `Role::Admin` instead of raw `admin: bool`"
                )
    if has_headings and not found_fetch:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `fetch_invoice` snippet"
        )


def verify_l06_06_classify_route_decode(
    rel_posix: str,
    rust_blocks: Sequence[CodeBlock],
    has_headings: bool,
    errors: List[str],
) -> None:
    """Require `classify_route` in Lesson 6.6 to normalize paths via `decode_ascii_path`."""
    found_classify = False
    for block in rust_blocks:
        code = strip_line_comments(block.body)
        if "fn classify_route(" not in code:
            continue
        found_classify = True
        if "decode_ascii_path(" not in code:
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`classify_route` must call `decode_ascii_path(...)` so `/%6detrics` never resolves to `Public`"
            )
    if has_headings and not found_classify:
        errors.append(
            f"{rel_posix}:1: level06-snippet-security lint: missing hardened `classify_route` snippet"
        )
