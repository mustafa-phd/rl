"""Anti-regression guards for Level 6 crate hygiene:
1. Reject plain `KeyedTtlStore` in TTL-expiring `examples/level-06-web-security/src/modern_auth/`
   stores (require `MonotonicKeyedTtlStore` to prevent NTP clock-rollback revival).
2. Flag calls to removed `JwtValidationPolicy::strict(` in doctests across `examples/`.
"""

from __future__ import annotations

import pathlib
import re
from typing import List

from verifier.rust_audit import lex_rust2024_via_audit, strip_cfg_test_via_audit
from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

_MODERN_AUTH_REL_DIR = "examples/level-06-web-security/src/modern_auth"
_PLAIN_KEYED_TTL_STORE_GENERIC_RE = re.compile(r"\bKeyedTtlStore\s*<")
_PLAIN_KEYED_TTL_STORE_ALIAS_RE = re.compile(r"\bKeyedTtlStore\s+as\s+[A-Za-z_]\w*")
_PLAIN_KEYED_TTL_STORE_CTOR_RE = re.compile(r"\bKeyedTtlStore\s*::\s*(?:try_)?new\b")
_PERMANENT_WEBAUTHN_CREDS_FIELD_RE = re.compile(
    r"\bcredentials\s*:\s*KeyedTtlStore\s*<\s*WebAuthnCredentialDomain\s*,\s*StoredPasskey\s*>"
)
_PERMANENT_WEBAUTHN_CREDS_CTOR_RE = re.compile(
    r"\bcredentials\s*:\s*KeyedTtlStore\s*::\s*try_new\b"
)
_REMOVED_JWT_POLICY_STRICT_RE = re.compile(r"\bJwtValidationPolicy::strict\s*\(")
_DOC_ATTR_RE = re.compile(r"^#!?\[\s*doc\s*=")
_GENERIC_STORE_ZOD_IMPL_RE = re.compile(
    r"\bimpl\s*<([^>]+)>\s*(?:[A-Za-z_]\w*::)*ZeroizeOnDrop\s+for\s+"
    r"([A-Za-z_]\w*Store)\s*<([^>]+)>\s*(where\b[^{]*)?\{\s*\}"
)
_MARKER_TRAIT_NAMES = frozenset(
    {"ZeroizeOnDrop", "KeyDomain", "NonceDomain", "NonEmptySecretDomain", "SessionState", "SessionAdapter"}
)


def _strip_comments_and_cfg_test(text: str) -> str:
    return lex_rust2024_via_audit(strip_cfg_test_via_audit(text)).masked_code


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _span_within_any(start: int, end: int, exempt_spans: List[tuple[int, int]]) -> bool:
    return any(ex_start <= start and end <= ex_end for ex_start, ex_end in exempt_spans)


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
        prod_code = _strip_comments_and_cfg_test(raw)
        is_webauthn = rel_posix.endswith("/webauthn.rs")
        exempt_generic_spans = (
            [(m.start(), m.end()) for m in _PERMANENT_WEBAUTHN_CREDS_FIELD_RE.finditer(prod_code)]
            if is_webauthn
            else []
        )
        exempt_ctor_spans = (
            [(m.start(), m.end()) for m in _PERMANENT_WEBAUTHN_CREDS_CTOR_RE.finditer(prod_code)]
            if is_webauthn
            else []
        )

        for pattern, exempt_spans in (
            (_PLAIN_KEYED_TTL_STORE_GENERIC_RE, exempt_generic_spans),
            (_PLAIN_KEYED_TTL_STORE_ALIAS_RE, []),
            (_PLAIN_KEYED_TTL_STORE_CTOR_RE, exempt_ctor_spans),
        ):
            for match in pattern.finditer(prod_code):
                if _span_within_any(match.start(), match.end(), exempt_spans):
                    continue
                line_no = _line_number_at(prod_code, match.start())
                errors.append(
                    f"{rel_posix}:{line_no}: level06-crate-hygiene lint: "
                    "TTL-expiring `modern_auth` stores must use `MonotonicKeyedTtlStore` instead of "
                    "plain `KeyedTtlStore` to prevent expired entries from reviving on NTP clock rollback"
                )


def _is_doc_comment(comment_text: str) -> bool:
    if comment_text.startswith(("///", "//!")):
        return not comment_text.startswith("////")
    if comment_text.startswith(("/**", "/*!")) and comment_text != "/**/":
        return not comment_text.startswith("/***")
    return False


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
        lex = lex_rust2024_via_audit(raw)
        reported_lines: set[int] = set()
        for cspan in lex.comment_spans:
            if not _is_doc_comment(cspan.text):
                continue
            for m in _REMOVED_JWT_POLICY_STRICT_RE.finditer(cspan.text):
                line_no = cspan.line_no + cspan.text.count("\n", 0, m.start())
                if line_no not in reported_lines:
                    reported_lines.add(line_no)
                    errors.append(
                        f"{rel_posix}:{line_no}: level06-crate-hygiene lint: "
                        "doctest calls removed `JwtValidationPolicy::strict(...)`; migrate to "
                        "`JwtValidationPolicy::try_strict(...)` so `compile_fail` doctests do not mask E0599"
                    )
        for attr_start, attr_end in lex.attr_spans:
            attr_text = raw[attr_start:attr_end]
            if not _DOC_ATTR_RE.match(attr_text):
                continue
            for m in _REMOVED_JWT_POLICY_STRICT_RE.finditer(attr_text):
                line_no = _line_number_at(raw, attr_start + m.start())
                if line_no not in reported_lines:
                    reported_lines.add(line_no)
                    errors.append(
                        f"{rel_posix}:{line_no}: level06-crate-hygiene lint: "
                        "doctest calls removed `JwtValidationPolicy::strict(...)`; migrate to "
                        "`JwtValidationPolicy::try_strict(...)` so `compile_fail` doctests do not mask E0599"
                    )


def _check_unconditional_generic_store_zeroize_on_drop(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject unconditional `impl<..., V> ZeroizeOnDrop for *Store<..., V> {}` without `V: ZeroizeOnDrop`."""
    examples_dir = repo_root / "examples"
    if not snapshot_is_dir(examples_dir):
        return

    for rs_file in snapshot_iter_rs_files(examples_dir):
        rel_posix = snapshot_rel_posix(rs_file, repo_root)
        raw = snapshot_read_text(rs_file)
        if "ZeroizeOnDrop" not in raw:
            continue
        prod_code = _strip_comments_and_cfg_test(raw)
        for match in _GENERIC_STORE_ZOD_IMPL_RE.finditer(prod_code):
            generics_raw, store_name, _ty_args, where_raw = (
                match.group(1),
                match.group(2),
                match.group(3),
                match.group(4) or "",
            )
            for param in generics_raw.split(","):
                param = param.strip()
                if not param or param.startswith("'") or param.startswith("const "):
                    continue
                if ":" in param:
                    pname, bounds = (part.strip() for part in param.split(":", 1))
                else:
                    pname, bounds = param, ""
                if any(re.search(rf"\b{trait}\b", bounds) for trait in _MARKER_TRAIT_NAMES):
                    continue
                if where_raw and re.search(
                    rf"\b{re.escape(pname)}(?:::[A-Za-z_]\w*)*\s*:[^,{{]*\bZeroizeOnDrop\b",
                    where_raw,
                ):
                    continue
                line_no = _line_number_at(prod_code, match.start())
                errors.append(
                    f"{rel_posix}:{line_no}: level06-crate-hygiene lint: "
                    f"generic `impl ZeroizeOnDrop for {store_name}` must bound `{pname}: ZeroizeOnDrop`"
                )


def verify_level06_crate_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce monotonic TTL stores in `modern_auth`, bounded generic `ZeroizeOnDrop` stores, and forbid removed `JwtValidationPolicy::strict` in doctests."""
    _check_modern_auth_monotonic_stores(repo_root, errors)
    _check_removed_jwt_policy_strict_in_doctests(repo_root, errors)
    _check_unconditional_generic_store_zeroize_on_drop(repo_root, errors)
