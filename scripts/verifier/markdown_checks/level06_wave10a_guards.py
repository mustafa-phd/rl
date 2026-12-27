"""Permanent Wave 10A anti-regression guards for Level 6 and Level 5 auth/security snippets."""

from __future__ import annotations

import pathlib
import re
from typing import List, Sequence

from verifier.core import CodeBlock, extract_fenced_blocks, strip_line_comments

_LEVEL_05_DIR = "level-05-web-and-databases"
_L05_BLACK_BOX_FILES = frozenset(
    {
        "advanced-hardening.md",
        "03-auth-oauth2-oidc-jwt-paseto.md",
    }
)

_PLAINTEXT_SHA256_FORMAT_RE = re.compile(r'format!\s*\(\s*"sha256:[^"]*"')
_UNAUTH_PRIMARY_CTOR_RE = re.compile(
    r"\bpub\s+fn\s+primary\s*\([^)]*\)\s*->\s*(?:Option\s*<\s*)?Session\s*<\s*Primary\s*>"
)
_BASH_LOANWORD_RE = re.compile(r"(?:كوكي|بكوكي|الكاش)")
_CALLER_SUPPLIED_EXPECTED_RE = re.compile(
    r"\bfn\s+(?:verify_and_rotate|verify_otp|verify_token)\s*\([^)]*\bexpected\s*:"
)
_STRING_LITERAL_RE = re.compile(r'r#*"[^"]*"#*|"(?:\\.|[^"\\])*"')


def is_l05_black_box_target(rel: pathlib.PurePath) -> bool:
    """Return True if `rel` is one of the Level 5 files requiring `black_box` disclaimers."""
    return len(rel.parts) == 2 and rel.parts[0] == _LEVEL_05_DIR and rel.name in _L05_BLACK_BOX_FILES


def verify_l05_black_box_disclaimer(
    rel_posix: str,
    text: str,
    rust_blocks: Sequence[CodeBlock],
    errors: List[str],
) -> None:
    """Ensure Level 5 `black_box` comparisons include a `subtle::ConstantTimeEq` disclaimer."""
    if any("black_box(" in strip_line_comments(b.body) for b in rust_blocks):
        if "subtle::ConstantTimeEq" not in text:
            errors.append(
                f"{rel_posix}:1: level06-snippet-security lint: "
                "`std::hint::black_box` comparison requires an explicit non-cryptographic "
                "disclaimer pointing to `subtle::ConstantTimeEq`"
            )


def _has_crammed_multi_close_braces(code: str) -> bool:
    """Detect lines closing two or more outer scopes together (e.g. `} }` or `} } }`)."""
    for line in code.splitlines():
        stripped = _STRING_LITERAL_RE.sub('""', line)
        if "} }" in stripped and stripped.count("}") > stripped.count("{"):
            return True
    return False


def verify_l06_wave10a_guards(
    rel_posix: str,
    file_path: pathlib.Path,
    text: str,
    rust_blocks: Sequence[CodeBlock],
    errors: List[str],
) -> None:
    """Enforce Wave 10A permanent anti-regression guards across Level 6 lessons."""
    has_black_box_disclaimer = "subtle::ConstantTimeEq" in text
    has_siphash_disclaimer = "SipHash" in text and ("SHA-256" in text or "HMAC-SHA256" in text)

    for block in extract_fenced_blocks(file_path, text):
        if block.info.strip().lower() in ("bash", "sh", "shell") and _BASH_LOANWORD_RE.search(block.body):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "bash snippet contains Arabic loanword (`كوكي`/`بكوكي`/`الكاش`); "
                "use `ملف تعريف الارتباط` or `الذاكرة المخبأة`"
            )

    for block in rust_blocks:
        code = strip_line_comments(block.body)
        if _PLAINTEXT_SHA256_FORMAT_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "must not simulate cryptographic hashing with plaintext `format!(\"sha256:...\")`"
            )
        if _UNAUTH_PRIMARY_CTOR_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`Session<Primary>` must not expose an unauthenticated `pub fn primary(...)` constructor"
            )
        if _CALLER_SUPPLIED_EXPECTED_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "auth verification function must not accept caller-supplied `expected` secret parameter"
            )
        if "black_box(" in code and not has_black_box_disclaimer:
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`std::hint::black_box` comparison requires an explicit non-cryptographic "
                "disclaimer pointing to `subtle::ConstantTimeEq`"
            )
        if ".hash_one(" in code and not has_siphash_disclaimer:
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "`.hash_one(...)` token hashing requires an explicit SipHash non-cryptographic "
                "disclaimer pointing to `SHA-256`/`HMAC-SHA256`"
            )
        if _has_crammed_multi_close_braces(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                "positive Rust snippet must not cram multiple closing braces (`} }`) onto one line"
            )
