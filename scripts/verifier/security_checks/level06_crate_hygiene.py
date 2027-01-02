"""Anti-regression guards for Level 6 crate hygiene (AST-backed via `ex-guard-audit`):
1. Reject plain `KeyedTtlStore` in TTL-expiring `examples/level-06-web-security/src/modern_auth/`
   stores (require `MonotonicKeyedTtlStore` to prevent NTP clock-rollback revival).
2. Flag calls to removed `JwtValidationPolicy::strict(` in doctests across `examples/`.
3. Reject `[u8; 8]` auth digests, unbounded `HashMap`/`HashSet` auth stores, and ad-hoc
   `fn zeroize` helpers in `exercises/ex-06-web-security/src/modern_auth/`.
"""

from __future__ import annotations

import pathlib
from typing import List, Set

from verifier.rust_audit import audit_ast_checks_via_audit
from verifier.snapshot import (
    get_parsed_markdown_doc,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .auth_extractor_encapsulation import verify_starter_policy_struct_allowlist_paths

_MODERN_AUTH_REL_DIR = "examples/level-06-web-security/src/modern_auth"
_EX06_MODERN_AUTH_REL_DIR = "exercises/ex-06-web-security/src/modern_auth"
_EX06_MODERN_AUTH_ROOT_REL = "exercises/ex-06-web-security/src/modern_auth.rs"
_EX06_HARDENED_AUTH_FILES = ("session_oauth.rs", "scoped_token.rs", "webauthn_totp.rs")
_L06_LESSON_DIR = "level-06-web-and-application-security"
_L06_STALE_PATH_NORM_TOKENS = (
    "تطبيع المقاطع",
    "طبّع المقاطع",
    "وتطبيع `..`",
    "وتطبيع ..",
    "يطبّع مقاطع المسار",
    "وطبّع مقاطع",
    "تطبيع المسار",
)
_L06_HOST_BLOCKLIST_MARKERS = (
    'b"@/\\\\?#:[]".contains',
    'b"@/?#\\\\".contains',
)


def _check_modern_auth_monotonic_stores(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    modern_auth_dir = repo_root / _MODERN_AUTH_REL_DIR
    if not snapshot_is_dir(modern_auth_dir):
        if snapshot_is_file(repo_root / "examples" / "Cargo.toml") or snapshot_is_file(
            repo_root / "examples" / "level-06-web-security" / "Cargo.toml"
        ):
            errors.append(
                f"{_MODERN_AUTH_REL_DIR}:1: level06-crate-hygiene lint: "
                f"required directory `{_MODERN_AUTH_REL_DIR}` is missing or renamed"
            )
        return

    for rs_file in snapshot_iter_rs_files(modern_auth_dir):
        rel_posix = snapshot_rel_posix(rs_file, repo_root)
        raw = snapshot_read_text(rs_file)
        if "KeyedTtlStore" not in raw:
            continue
        is_webauthn = rel_posix.endswith("/webauthn.rs")
        findings = audit_ast_checks_via_audit(raw, ("level_hygiene",), skip_cfg_test=True)
        if any(f.get("kind") == "parse_error" for f in findings):
            for idx, line in enumerate(raw.splitlines(), start=1):
                if "KeyedTtlStore" not in line or line.lstrip().startswith("//"):
                    continue
                compact = "".join(line.split())
                if is_webauthn and (
                    "credentials:KeyedTtlStore<WebAuthnCredentialDomain,StoredPasskey>" in compact
                    or "credentials:KeyedTtlStore::try_new" in compact
                    or "credentials:KeyedTtlStore::<WebAuthnCredentialDomain,StoredPasskey>::try_new" in compact
                ):
                    continue
                errors.append(
                    f"{rel_posix}:{idx}: level06-crate-hygiene lint: "
                    "TTL-expiring `modern_auth` stores must use `MonotonicKeyedTtlStore` instead of "
                    "plain `KeyedTtlStore` to prevent expired entries from reviving on NTP clock rollback"
                )
            continue
        reported_lines: Set[int] = set()
        for finding in findings:
            if finding.get("kind") != "plain_keyed_ttl_store":
                continue
            if is_webauthn and finding.get("detail") == "webauthn_creds_exempt":
                continue
            line_no = int(finding.get("line", 1) or 1)
            if line_no in reported_lines:
                continue
            reported_lines.add(line_no)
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
        reported_lines: Set[int] = set()
        for finding in audit_ast_checks_via_audit(raw, ("level_hygiene",), skip_cfg_test=False):
            kind = finding.get("kind")
            line_no = int(finding.get("line", 1) or 1)
            if kind == "parse_error":
                detail = str(finding.get("detail", "")).strip() or "failed to parse Rust source"
                errors.append(
                    f"{rel_posix}:{line_no}: level06-crate-hygiene lint (parse_error): {detail}"
                )
                continue
            if kind != "removed_jwt_policy_strict_doc":
                continue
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
    """Reject unconditional `impl<..., V> ZeroizeOnDrop for AnyType<..., V> {}` without `V: ZeroizeOnDrop`."""
    examples_dir = repo_root / "examples"
    if not snapshot_is_dir(examples_dir):
        return

    for rs_file in snapshot_iter_rs_files(examples_dir):
        rel_posix = snapshot_rel_posix(rs_file, repo_root)
        raw = snapshot_read_text(rs_file)
        if "ZeroizeOnDrop" not in raw:
            continue
        findings = audit_ast_checks_via_audit(
            raw,
            ("generic_zeroize_on_drop",),
            skip_cfg_test=True,
        )
        for finding in findings:
            kind = finding.get("kind")
            if kind == "parse_error":
                line_no = int(finding.get("line", 1))
                detail = str(finding.get("detail", "")).strip() or "failed to parse Rust source"
                errors.append(
                    f"{rel_posix}:{line_no}: level06-crate-hygiene lint (parse_error): {detail}"
                )
            elif kind == "unbounded_generic_zeroize_on_drop":
                line_no = int(finding.get("line", 1))
                detail = str(finding.get("detail", ""))
                errors.append(f"{rel_posix}:{line_no}: {detail}")


def _check_ex06_auth_secret_and_ttl_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject `[u8; 8]` auth digests, unbounded `HashMap`/`HashSet` stores, and ad-hoc `fn zeroize` in Level 6 auth exercises."""
    ex06_modern_dir = repo_root / _EX06_MODERN_AUTH_REL_DIR
    ex06_modern_root = repo_root / _EX06_MODERN_AUTH_ROOT_REL
    full_exercises = snapshot_is_file(repo_root / "exercises" / "Cargo.toml") or snapshot_is_file(
        repo_root / "exercises" / "ex-06-web-security" / "Cargo.toml"
    )
    if not snapshot_is_dir(ex06_modern_dir):
        if full_exercises:
            errors.append(
                f"{_EX06_MODERN_AUTH_REL_DIR}:1: level06-crate-hygiene lint: "
                f"required directory `{_EX06_MODERN_AUTH_REL_DIR}` is missing or renamed"
            )
        if not snapshot_is_file(ex06_modern_root):
            return

    files_to_scan: List[pathlib.Path] = []
    if snapshot_is_file(ex06_modern_root):
        files_to_scan.append(ex06_modern_root)
    if snapshot_is_dir(ex06_modern_dir):
        for rs_file in snapshot_iter_rs_files(ex06_modern_dir):
            if rs_file.name.startswith("tests_"):
                continue
            files_to_scan.append(rs_file)
        if full_exercises:
            for req_name in _EX06_HARDENED_AUTH_FILES:
                req_path = ex06_modern_dir / req_name
                if not snapshot_is_file(req_path):
                    errors.append(
                        f"{_EX06_MODERN_AUTH_REL_DIR}/{req_name}:1: level06-crate-hygiene lint: "
                        f"required Level 6 auth exercise file `{req_name}` is missing or renamed"
                    )

    for rs_file in files_to_scan:
        rel_posix = snapshot_rel_posix(rs_file, repo_root)
        raw = snapshot_read_text(rs_file)
        findings = audit_ast_checks_via_audit(raw, ("level_hygiene",), skip_cfg_test=True)
        has_parse_error = False
        for finding in findings:
            kind = finding.get("kind")
            line_no = int(finding.get("line", 1) or 1)
            if kind == "parse_error":
                has_parse_error = True
                detail = str(finding.get("detail", "")).strip() or "failed to parse Rust source"
                errors.append(
                    f"{rel_posix}:{line_no}: level06-crate-hygiene lint (parse_error): {detail}"
                )
            elif kind == "u8_array_len_8":
                errors.append(
                    f"{rel_posix}:{line_no}: level06-crate-hygiene lint: "
                    "Level 6 authentication exercises must not use 64-bit `[u8; 8]` digests; "
                    "use 256-bit `CtDigest32` with `sha2::Sha256`"
                )
        if has_parse_error:
            continue

        if rs_file.name not in (*_EX06_HARDENED_AUTH_FILES, "modern_auth.rs"):
            continue
        reported_map_lines: Set[int] = set()
        for finding in findings:
            kind = finding.get("kind")
            line_no = int(finding.get("line", 1) or 1)
            if kind == "unbounded_auth_collection":
                if line_no in reported_map_lines:
                    continue
                reported_map_lines.add(line_no)
                suffix = " (including aliases)" if finding.get("detail") == "alias" else ""
                errors.append(
                    f"{rel_posix}:{line_no}: level06-crate-hygiene lint: "
                    f"Level 6 authentication stores in `{rs_file.name}` must use bounded "
                    f"`MonotonicKeyedTtlStore` instead of unbounded `HashMap`/`HashSet`/`BTreeMap`/`BTreeSet`{suffix}"
                )
            elif kind == "adhoc_zeroize_fn":
                errors.append(
                    f"{rel_posix}:{line_no}: level06-crate-hygiene lint: "
                    "Level 6 authentication exercises must not define ad-hoc `fn zeroize(...)`; "
                    "use `SecretString` and `#[derive(ZeroizeOnDrop)]`"
                )


def _preceding_heading_text(
    headings: tuple[tuple[int, int, str], ...],
    line_no: int,
) -> str:
    last_heading = ""
    for heading_line, _level, text in headings:
        if heading_line > line_no:
            break
        last_heading = text
    return last_heading


def _is_negative_demo_block(info: str, body: str, preceding_heading: str) -> bool:
    info_lower = info.lower()
    heading_lower = preceding_heading.lower()
    if "compile_fail" in info_lower or "near-miss" in heading_lower or "vulnerable" in heading_lower:
        return True
    if "خطأ قريب" in preceding_heading or "المصاب" in preceding_heading:
        return True
    return "// ❌" in body or "// [vulnerable]" in body


def _has_bare_route_class_internal(body: str) -> bool:
    marker = "RouteClass::Internal"
    start = 0
    while True:
        idx = body.find(marker, start)
        if idx < 0:
            return False
        after = idx + len(marker)
        if after >= len(body) or not (body[after].isalnum() or body[after] == "_"):
            return True
        start = after


def _check_l06_lesson05_host_allowlist(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    lesson = repo_root / _L06_LESSON_DIR / "05-protocol-ssrf-and-request-smuggling.md"
    if not snapshot_is_file(lesson):
        return
    rel_posix = snapshot_rel_posix(lesson, repo_root)
    doc = get_parsed_markdown_doc(lesson)
    for block in doc.rust_blocks:
        heading = _preceding_heading_text(doc.headings, block.line_no)
        if _is_negative_demo_block(block.info, block.body, heading):
            continue
        is_host_guard = (
            "fn is_valid_host_for_ip(" in block.body
            or "let is_valid_authority =" in block.body
        )
        if not is_host_guard:
            continue
        if any(marker in block.body for marker in _L06_HOST_BLOCKLIST_MARKERS):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-lesson-parity lint: "
                "Lesson 6.5 host/authority guard must use a strict RFC 1035 DNS-label allowlist "
                "instead of a narrow character blocklist"
            )
        elif "is_ascii_alphanumeric" not in block.body:
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-lesson-parity lint: "
                "Lesson 6.5 `is_valid_host_for_ip`/`is_valid_authority` must enforce an ASCII "
                "DNS-label allowlist (`is_ascii_alphanumeric`)"
            )


def _check_l06_lesson01b_totp_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    lesson = repo_root / _L06_LESSON_DIR / "01b-passkeys-argon2id-and-mfa-hardening.md"
    if not snapshot_is_file(lesson):
        return
    rel_posix = snapshot_rel_posix(lesson, repo_root)
    doc = get_parsed_markdown_doc(lesson)
    for block in doc.rust_blocks:
        heading = _preceding_heading_text(doc.headings, block.line_no)
        if _is_negative_demo_block(block.info, block.body, heading):
            continue
        if "struct TotpWindowGuard" not in block.body and "fn record_step(" not in block.body:
            continue
        if "clock_skew: u64" in block.body or "max_skew: u64" in block.body:
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-lesson-parity lint: "
                "Lesson 6.1b `TotpWindowGuard::record_step` must accept `TotpMaxSkew` capped at "
                "`MAX_TOTP_SKEW_STEPS` (10) instead of raw unbounded `u64` clock skew"
            )
        if "let _ = self.blinding_key[0]" in block.body:
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-lesson-parity lint: "
                "Lesson 6.1b `TotpWindowGuard` must use `blinding_key` to derive the lookup key "
                "instead of discarding `self.blinding_key[0]`"
            )
        if "TotpMaxSkew" not in block.body or "MAX_TOTP_SKEW_STEPS" not in block.body:
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-lesson-parity lint: "
                "Lesson 6.1b `TotpWindowGuard` must define `TotpMaxSkew` and `MAX_TOTP_SKEW_STEPS`"
            )


def _check_l06_lesson05b_prose_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    lesson = repo_root / _L06_LESSON_DIR / "05b-cache-poisoning-and-race-conditions.md"
    if not snapshot_is_file(lesson):
        return
    rel_posix = snapshot_rel_posix(lesson, repo_root)
    doc = get_parsed_markdown_doc(lesson)
    for line_no, line in doc.non_fenced_lines:
        for token in _L06_STALE_PATH_NORM_TOKENS:
            if token in line:
                errors.append(
                    f"{rel_posix}:{line_no}: level06-lesson-parity lint: "
                    f"Lesson 6.5b prose claims path normalization (`{token}`); "
                    "`check_cache_deception` and `protocol/cache/path.rs` reject empty (`//`) and "
                    "dot (`.`/`..`) segments fail-closed"
                )
                break
        if "HashSet::insert" in line and "قبل خصم" in line:
            errors.append(
                f"{rel_posix}:{line_no}: level06-lesson-parity lint: "
                "Lesson 6.5b prose reverses `CouponLedger::redeem` order; code runs "
                "`contains -> checked_sub(1) -> insert`"
            )


def _check_l06_lesson06_route_class(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    lesson = repo_root / _L06_LESSON_DIR / "06-infrastructure-dos-and-patch-bypass.md"
    if not snapshot_is_file(lesson):
        return
    rel_posix = snapshot_rel_posix(lesson, repo_root)
    doc = get_parsed_markdown_doc(lesson)
    for block in doc.rust_blocks:
        heading = _preceding_heading_text(doc.headings, block.line_no)
        if _is_negative_demo_block(block.info, block.body, heading):
            continue
        if _has_bare_route_class_internal(block.body):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-lesson-parity lint: "
                "Lesson 6.6 `classify_route` must use `RouteClass::InternalOnly` to match "
                "`examples/level-06-web-security/src/protocol/route.rs` instead of `RouteClass::Internal`"
            )


def _check_level06_lesson_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    _check_l06_lesson05_host_allowlist(repo_root, errors)
    _check_l06_lesson01b_totp_guard(repo_root, errors)
    _check_l06_lesson05b_prose_parity(repo_root, errors)
    _check_l06_lesson06_route_class(repo_root, errors)


def verify_level06_crate_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce monotonic TTL stores in `modern_auth`, bounded generic `ZeroizeOnDrop` stores, Level 6 exercise auth hygiene, Level 6 lesson parity, and forbid removed `JwtValidationPolicy::strict` in doctests."""
    _check_modern_auth_monotonic_stores(repo_root, errors)
    _check_removed_jwt_policy_strict_in_doctests(repo_root, errors)
    _check_unconditional_generic_store_zeroize_on_drop(repo_root, errors)
    _check_ex06_auth_secret_and_ttl_hygiene(repo_root, errors)
    _check_level06_lesson_parity(repo_root, errors)
    if snapshot_is_file(repo_root / "examples" / "Cargo.toml") and snapshot_is_file(
        repo_root / "exercises" / "Cargo.toml"
    ):
        verify_starter_policy_struct_allowlist_paths(repo_root, errors)
