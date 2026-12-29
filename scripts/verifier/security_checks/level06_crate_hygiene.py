"""Anti-regression guards for Level 6 crate hygiene:
1. Reject plain `KeyedTtlStore` in TTL-expiring `examples/level-06-web-security/src/modern_auth/`
   stores (require `MonotonicKeyedTtlStore` to prevent NTP clock-rollback revival).
2. Flag calls to removed `JwtValidationPolicy::strict(` in doctests across `examples/`.
"""

from __future__ import annotations

import pathlib
import re
from typing import List

from verifier.rust_audit import strip_cfg_test_via_audit
from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

_MODERN_AUTH_REL_DIR = "examples/level-06-web-security/src/modern_auth"
_PLAIN_KEYED_TTL_STORE_GENERIC_RE = re.compile(r"\bKeyedTtlStore\s*<")
_PERMANENT_WEBAUTHN_CREDS_FIELD_RE = re.compile(
    r"\bcredentials\s*:\s*KeyedTtlStore\s*<\s*WebAuthnCredentialDomain\s*,\s*StoredPasskey\s*>"
)
_REMOVED_JWT_POLICY_STRICT_RE = re.compile(r"\bJwtValidationPolicy::strict\s*\(")
_DOC_COMMENT_LINE_RE = re.compile(r"^\s*//[/!]")


def _strip_line_comments_and_cfg_test(text: str) -> str:
    prod_text = strip_cfg_test_via_audit(text)
    return "\n".join(line.split("//", 1)[0] for line in prod_text.splitlines())


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _check_modern_auth_monotonic_stores(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    modern_auth_dir = repo_root / _MODERN_AUTH_REL_DIR
    if not snapshot_is_dir(modern_auth_dir):
        return

    for rs_file in snapshot_iter_rs_files(modern_auth_dir):
        rel_posix = snapshot_rel_posix(rs_file, repo_root)
        raw = snapshot_read_text(rs_file)
        prod_code = _strip_line_comments_and_cfg_test(raw)

        for match in _PLAIN_KEYED_TTL_STORE_GENERIC_RE.finditer(prod_code):
            line_start = prod_code.rfind("\n", 0, match.start()) + 1
            line_end = prod_code.find("\n", match.end())
            line_text = prod_code[line_start : len(prod_code) if line_end == -1 else line_end]
            # Permanent WebAuthn passkey credentials do not expire on a TTL clock.
            if rel_posix.endswith("/webauthn.rs") and _PERMANENT_WEBAUTHN_CREDS_FIELD_RE.search(
                line_text
            ):
                continue
            line_no = _line_number_at(prod_code, match.start())
            errors.append(
                f"{rel_posix}:{line_no}: level06-crate-hygiene lint: "
                "TTL-expiring `modern_auth` stores must use `MonotonicKeyedTtlStore` instead of "
                "plain `KeyedTtlStore` to prevent expired entries from reviving on NTP clock rollback"
            )


def _check_removed_jwt_policy_strict_in_doctests(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    examples_dir = repo_root / "examples"
    if not snapshot_is_dir(examples_dir):
        return

    for rs_file in snapshot_iter_rs_files(examples_dir):
        rel_posix = snapshot_rel_posix(rs_file, repo_root)
        raw = snapshot_read_text(rs_file)
        if "JwtValidationPolicy::strict" not in raw:
            continue
        for line_no, line in enumerate(raw.splitlines(), start=1):
            if not _DOC_COMMENT_LINE_RE.match(line):
                continue
            if _REMOVED_JWT_POLICY_STRICT_RE.search(line):
                errors.append(
                    f"{rel_posix}:{line_no}: level06-crate-hygiene lint: "
                    "doctest calls removed `JwtValidationPolicy::strict(...)`; migrate to "
                    "`JwtValidationPolicy::try_strict(...)` so `compile_fail` doctests do not mask E0599"
                )


def verify_level06_crate_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce monotonic TTL stores in `modern_auth` and forbid removed `JwtValidationPolicy::strict` in doctests."""
    _check_modern_auth_monotonic_stores(repo_root, errors)
    _check_removed_jwt_policy_strict_in_doctests(repo_root, errors)
