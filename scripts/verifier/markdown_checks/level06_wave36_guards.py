"""Wave 36 anti-regression guards for Level 6 lessons and README."""

from __future__ import annotations

import re
from typing import List, Sequence

from verifier.core import CodeBlock, extract_all_fn_bodies
from verifier.rust_audit import strip_line_comments

_EMPTY_H2_RE = re.compile(r"^##\s*$")
_STALE_CONCURRENCY_LIMIT_RE = re.compile(r"(?<!Global)\bConcurrencyLimitLayer\b")
_STALE_27_EXERCISES_RE = re.compile(
    r"(?:\b27\b[^\n]{0,30}(?:تمرين|تمارين|\bexercises?\b)|(?:تمرين|تمارين|\bexercises?\b)[^\n]{0,30}\b27\b)",
    re.IGNORECASE,
)
_PEPPER_MIN_LEN_RE = re.compile(r"\bpepper_key\s*\.\s*len\s*\(\s*\)\s*(?:<\s*32|>=\s*32)")
_USER_ID_ZERO_RE = re.compile(r"\buser_id\s*==\s*0\b|\b0\s*==\s*user_id\b|\bNonZeroU64\b")


def verify_l06_wave36_guards(
    rel_name: str,
    rel_posix: str,
    text: str,
    rust_blocks: Sequence[CodeBlock],
    errors: List[str],
) -> None:
    """Enforce Wave 36 anti-regression invariants across Level 6 lessons and README."""
    in_fence = False
    for line_no, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if rel_name != "README.md" and _EMPTY_H2_RE.match(stripped):
            errors.append(
                f"{rel_posix}:{line_no}: level06-snippet-security lint: "
                "empty `##` heading is forbidden in Level 6 lessons"
            )
        if rel_name in ("README.md", "07-owasp-2020-2026-matrix-and-rust-defenses.md") and _STALE_27_EXERCISES_RE.search(line):
            errors.append(
                f"{rel_posix}:{line_no}: level06-snippet-security lint: "
                "stale `27` exercise count; `ex-06-web-security` defines 30 exercises"
            )
        if rel_name in (
            "06-infrastructure-dos-and-patch-bypass.md",
            "07-owasp-2020-2026-matrix-and-rust-defenses.md",
        ):
            if _STALE_CONCURRENCY_LIMIT_RE.search(line) and "GlobalConcurrencyLimitLayer" not in line:
                errors.append(
                    f"{rel_posix}:{line_no}: level06-snippet-security lint: "
                    "use `GlobalConcurrencyLimitLayer` instead of per-service `ConcurrencyLimitLayer`"
                )

    if rel_name == "README.md":
        return

    for block in rust_blocks:
        code = strip_line_comments(block.body)
        if rel_name == "05c-routing-webhooks-and-graphql-security.md":
            for body in extract_all_fn_bodies(code, "decode_percent_once"):
                if "u8::from_str_radix" in body and "is_ascii_hexdigit()" not in body:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                        "`decode_percent_once` must validate hex digits with `is_ascii_hexdigit()` before `u8::from_str_radix`"
                    )
        elif rel_name == "01b-passkeys-argon2id-and-mfa-hardening.md":
            for body in extract_all_fn_bodies(code, "hash_password_argon2id"):
                if ".expect(" in body:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                        "`hash_password_argon2id` must return `Result` instead of panicking with `.expect(...)`"
                    )
                if not _PEPPER_MIN_LEN_RE.search(body):
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                        "`hash_password_argon2id` must reject `pepper_key.len() < 32`"
                    )
        elif rel_name == "02b-rbac-abac-rebac-and-policy-engines.md":
            if "FromRequestParts" in code:
                for body in extract_all_fn_bodies(code, "from_request_parts"):
                    if "user_id" in body and not _USER_ID_ZERO_RE.search(body):
                        errors.append(
                            f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                            "`FromRequestParts` for `VerifiedPrincipal` must reject `user_id == 0`"
                        )
        elif rel_name in (
            "06-infrastructure-dos-and-patch-bypass.md",
            "07-owasp-2020-2026-matrix-and-rust-defenses.md",
        ):
            if _STALE_CONCURRENCY_LIMIT_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                    "use `GlobalConcurrencyLimitLayer` instead of per-service `ConcurrencyLimitLayer`"
                )
