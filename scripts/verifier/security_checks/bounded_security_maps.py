"""Anti-regression verifier guard for fail-closed bounded security maps across Levels 2 and 5:
1. `examples/level-05-web-db/src/auth/jwks.rs` (and `auth/`): require `MAX_JWKS_KEYS`,
   `JwksError::TooManyKeys`, and a preceding length ceiling check before `HashMap::with_capacity(<ident>.len())`.
2. `exercises/ex-05-web-db/src/auth_tokens_jwks.rs` (+ tests): require `max_keys: usize` on `JwksCache`,
   `CapacityExceeded`/`TooManyKeys` on `JwksResolveError`, and unit tests covering both cooldown throttling
   and `max_keys` enforcement.
3. `examples/level-02-auth-fsm/src/{auth.rs,domain.rs,incident.rs}`: require `max_identities: usize` +
   `AuthError::CapacityExceeded` checked before insert in `AuthStore::register`, and `max_incidents: usize` +
   `IncidentError::CapacityExceeded` checked before insert in `IncidentStore::insert`.
"""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional, Set

from verifier.rust_audit import extract_fn_body
from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .rust_scan_utils import line_number_at, strip_comments_and_cfg_test

__all__ = ("verify_bounded_security_maps_guard",)

_L5_JWKS_REL = "examples/level-05-web-db/src/auth/jwks.rs"
_L5_AUTH_DIR_REL = "examples/level-05-web-db/src/auth"
_EX05_JWKS_REL = "exercises/ex-05-web-db/src/auth_tokens_jwks.rs"
_EX05_JWKS_TESTS_REL = "exercises/ex-05-web-db/src/auth_tokens_jwks_tests.rs"
_L2_AUTH_REL = "examples/level-02-auth-fsm/src/auth.rs"
_L2_DOMAIN_REL = "examples/level-02-auth-fsm/src/domain.rs"
_L2_INCIDENT_REL = "examples/level-02-auth-fsm/src/incident.rs"

_UNTRUSTED_WITH_CAPACITY_RE = re.compile(
    r"\bHashMap::with_capacity\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\.len\s*\(\s*\)\s*\)"
)
_MAX_KEYS_FIELD_RE = re.compile(r"\bmax_keys\s*:\s*usize\b")
_MAX_IDENTITIES_FIELD_RE = re.compile(r"\bmax_identities\s*:\s*usize\b")
_MAX_INCIDENTS_FIELD_RE = re.compile(r"\bmax_incidents\s*:\s*usize\b")
_CAPACITY_VARIANT_RE = re.compile(r"\b(?:CapacityExceeded|TooManyKeys)\b")
_JWKS_CEILING_CHECK_RE = re.compile(r"\bentries\.len\s*\(\s*\)\s*>\s*(?:max_keys|MAX_JWKS_KEYS)\b")
_AUTH_CEILING_CHECK_RE = re.compile(
    r"\bself\.identities\.len\s*\(\s*\)\s*>=\s*self\.max_identities\b"
)
_INCIDENT_CEILING_CHECK_RE = re.compile(
    r"\bself\.rows\.len\s*\(\s*\)\s*>=\s*self\.max_incidents\b"
)


def _is_test_file_name(name: str) -> bool:
    return name == "tests.rs" or name.endswith("_tests.rs") or name.startswith("tests_")


def _has_preceding_len_ceiling(prod_code: str, ident: str, call_offset: int) -> bool:
    window_start = max(0, call_offset - 600)
    prefix = prod_code[window_start:call_offset]
    ceiling_pat = re.compile(
        rf"\b{re.escape(ident)}\.len\s*\(\s*\)\s*(?:>|>=|<=)\s*[A-Za-z_][A-Za-z0-9_]*\b"
    )
    return ceiling_pat.search(prefix) is not None


def _check_level05_jwks_bounds(repo_root: pathlib.Path, errors: List[str]) -> None:
    jwks_path = repo_root / _L5_JWKS_REL
    if snapshot_is_file(jwks_path):
        prod_code = strip_comments_and_cfg_test(snapshot_read_text(jwks_path))
        if "MAX_JWKS_KEYS" not in prod_code:
            errors.append(
                f"{_L5_JWKS_REL}:1: bounded-security-maps lint: missing `MAX_JWKS_KEYS` default ceiling constant"
            )
        if "TooManyKeys" not in prod_code:
            errors.append(
                f"{_L5_JWKS_REL}:1: bounded-security-maps lint: missing `JwksError::TooManyKeys` fail-closed variant"
            )
        fn_body = extract_fn_body(prod_code, "build_validated_jwks_map", already_masked=True)
        if fn_body is None:
            errors.append(
                f"{_L5_JWKS_REL}:1: bounded-security-maps lint: missing `build_validated_jwks_map` helper"
            )
        else:
            cap_match = _UNTRUSTED_WITH_CAPACITY_RE.search(fn_body)
            ceil_match = _JWKS_CEILING_CHECK_RE.search(fn_body)
            if ceil_match is None or (cap_match is not None and ceil_match.start() > cap_match.start()):
                errors.append(
                    f"{_L5_JWKS_REL}:1: bounded-security-maps lint: `build_validated_jwks_map` must check "
                    "`entries.len() > max_keys` before calling `HashMap::with_capacity(entries.len())`"
                )

    auth_dir = repo_root / _L5_AUTH_DIR_REL
    if not snapshot_is_dir(auth_dir):
        return
    for rs_path in snapshot_iter_rs_files(auth_dir):
        if _is_test_file_name(rs_path.name):
            continue
        prod_code = strip_comments_and_cfg_test(snapshot_read_text(rs_path))
        rel_posix = snapshot_rel_posix(rs_path, repo_root)
        for match in _UNTRUSTED_WITH_CAPACITY_RE.finditer(prod_code):
            ident = match.group(1)
            if not _has_preceding_len_ceiling(prod_code, ident, match.start()):
                line_no = line_number_at(prod_code, match.start())
                errors.append(
                    f"{rel_posix}:{line_no}: bounded-security-maps lint: untrusted "
                    f"`HashMap::with_capacity({ident}.len())` must be preceded by an upper ceiling check"
                )


def _check_ex05_jwks_cache_bounds(repo_root: pathlib.Path, errors: List[str]) -> None:
    jwks_path = repo_root / _EX05_JWKS_REL
    if snapshot_is_file(jwks_path):
        prod_code = strip_comments_and_cfg_test(snapshot_read_text(jwks_path))
        if _MAX_KEYS_FIELD_RE.search(prod_code) is None:
            errors.append(
                f"{_EX05_JWKS_REL}:1: bounded-security-maps lint: `JwksCache` must define `max_keys: usize` ceiling field"
            )
        if _CAPACITY_VARIANT_RE.search(prod_code) is None:
            errors.append(
                f"{_EX05_JWKS_REL}:1: bounded-security-maps lint: `JwksResolveError` must define "
                "`CapacityExceeded` or `TooManyKeys` fail-closed variant"
            )

    tests_path = repo_root / _EX05_JWKS_TESTS_REL
    if snapshot_is_file(tests_path):
        tests_text = snapshot_read_text(tests_path)
        has_cap_test = (
            "try_with_max_keys" in tests_text
            and _CAPACITY_VARIANT_RE.search(tests_text) is not None
        )
        has_cooldown_test = "refresh_calls" in tests_text and "UnknownKeyId" in tests_text
        if not has_cap_test:
            errors.append(
                f"{_EX05_JWKS_TESTS_REL}:1: bounded-security-maps lint: `JwksCache` tests must verify "
                "`max_keys` enforcement via `try_with_max_keys` and `CapacityExceeded`/`TooManyKeys`"
            )
        if not has_cooldown_test:
            errors.append(
                f"{_EX05_JWKS_TESTS_REL}:1: bounded-security-maps lint: `JwksCache` tests must verify "
                "cooldown throttling (`refresh_calls` / `UnknownKeyId`)"
            )


def _check_level02_auth_and_incident_bounds(repo_root: pathlib.Path, errors: List[str]) -> None:
    auth_path = repo_root / _L2_AUTH_REL
    domain_path = repo_root / _L2_DOMAIN_REL
    if snapshot_is_file(auth_path):
        auth_code = strip_comments_and_cfg_test(snapshot_read_text(auth_path))
        if _MAX_IDENTITIES_FIELD_RE.search(auth_code) is None:
            errors.append(
                f"{_L2_AUTH_REL}:1: bounded-security-maps lint: `AuthStore` must define `max_identities: usize`"
            )
        reg_body = extract_fn_body(auth_code, "register", already_masked=True)
        if reg_body is not None:
            ceil_m = _AUTH_CEILING_CHECK_RE.search(reg_body)
            ins_idx = reg_body.find(".insert(")
            if ceil_m is None or (ins_idx != -1 and ceil_m.start() > ins_idx):
                errors.append(
                    f"{_L2_AUTH_REL}:1: bounded-security-maps lint: `AuthStore::register` must check "
                    "`self.identities.len() >= self.max_identities` before inserting"
                )
    if snapshot_is_file(domain_path):
        domain_code = strip_comments_and_cfg_test(snapshot_read_text(domain_path))
        if "CapacityExceeded" not in domain_code:
            errors.append(
                f"{_L2_DOMAIN_REL}:1: bounded-security-maps lint: `AuthError` must define `CapacityExceeded`"
            )

    incident_path = repo_root / _L2_INCIDENT_REL
    if snapshot_is_file(incident_path):
        inc_code = strip_comments_and_cfg_test(snapshot_read_text(incident_path))
        if _MAX_INCIDENTS_FIELD_RE.search(inc_code) is None:
            errors.append(
                f"{_L2_INCIDENT_REL}:1: bounded-security-maps lint: `IncidentStore` must define `max_incidents: usize`"
            )
        if "CapacityExceeded" not in inc_code:
            errors.append(
                f"{_L2_INCIDENT_REL}:1: bounded-security-maps lint: `IncidentError` must define `CapacityExceeded`"
            )
        ins_body = extract_fn_body(inc_code, "insert", already_masked=True)
        if ins_body is not None:
            ceil_m = _INCIDENT_CEILING_CHECK_RE.search(ins_body)
            ins_idx = ins_body.find(".insert(")
            if ceil_m is None or (ins_idx != -1 and ceil_m.start() > ins_idx):
                errors.append(
                    f"{_L2_INCIDENT_REL}:1: bounded-security-maps lint: `IncidentStore::insert` must check "
                    "`self.rows.len() >= self.max_incidents` before inserting into `rows`/`active_ids`"
                )


def verify_bounded_security_maps_guard(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    scoped_crates: Optional[Set[str]] = None,
) -> None:
    """Enforce fail-closed capacity bounds across Level 2 and Level 5 security maps."""
    if scoped_crates is None or "level-05-web-db" in scoped_crates:
        _check_level05_jwks_bounds(repo_root, errors)
    if scoped_crates is None or "ex-05-web-db" in scoped_crates:
        _check_ex05_jwks_cache_bounds(repo_root, errors)
    if scoped_crates is None or "level-02-auth-fsm" in scoped_crates:
        _check_level02_auth_and_incident_bounds(repo_root, errors)
