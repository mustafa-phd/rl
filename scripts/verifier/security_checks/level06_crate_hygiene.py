"""Anti-regression guards for Level 6 crate hygiene:
1. Reject plain `KeyedTtlStore` in TTL-expiring `examples/level-06-web-security/src/modern_auth/`
   stores (require `MonotonicKeyedTtlStore` to prevent NTP clock-rollback revival).
2. Flag calls to removed `JwtValidationPolicy::strict(` in doctests across `examples/`.
3. Reject `[u8; 8]` auth digests, unbounded `HashMap`/`HashSet` auth stores, and ad-hoc
   `fn zeroize` helpers in `exercises/ex-06-web-security/src/modern_auth/`.
"""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional, Tuple

from verifier.core import split_top_level_commas
from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    lex_rust2024_via_audit,
)
from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .auth_extractor_encapsulation import verify_starter_policy_struct_allowlist_paths
from .policy_alias_helpers import collect_preauth_heap_aliases
from .rust_scan_utils import is_doc_comment, line_number_at, strip_comments_and_cfg_test

_MODERN_AUTH_REL_DIR = "examples/level-06-web-security/src/modern_auth"
_PLAIN_KEYED_TTL_STORE_GENERIC_RE = re.compile(r"\bKeyedTtlStore\s*<")
_PLAIN_KEYED_TTL_STORE_ALIAS_RE = re.compile(r"\bKeyedTtlStore\s+as\s+[A-Za-z_]\w*")
_PLAIN_KEYED_TTL_STORE_CTOR_RE = re.compile(
    r"\bKeyedTtlStore\s*::\s*(?:try_new|new|with_capacity|default)\b"
)
_PLAIN_KEYED_TTL_STORE_TURBOFISH_START_RE = re.compile(r"\bKeyedTtlStore\s*::\s*<")
_TURBOFISH_CTOR_SUFFIX_RE = re.compile(r"\s*::\s*(try_new|new|with_capacity|default)\b")
_WEBAUTHN_CREDS_PREFIX_RE = re.compile(r"\bcredentials\s*:\s*$")
_PERMANENT_WEBAUTHN_CREDS_FIELD_RE = re.compile(
    r"\bcredentials\s*:\s*KeyedTtlStore\s*<\s*WebAuthnCredentialDomain\s*,\s*StoredPasskey\s*>"
)
_PERMANENT_WEBAUTHN_CREDS_CTOR_RE = re.compile(
    r"\bcredentials\s*:\s*KeyedTtlStore\s*::\s*try_new\b"
)
_REMOVED_JWT_POLICY_STRICT_RE = re.compile(r"\bJwtValidationPolicy::strict\s*\(")
_DOC_ATTR_RE = re.compile(r"^#!?\[\s*doc\s*=")
_EX06_MODERN_AUTH_REL_DIR = "exercises/ex-06-web-security/src/modern_auth"
_EX06_MODERN_AUTH_ROOT_REL = "exercises/ex-06-web-security/src/modern_auth.rs"
_EX06_HARDENED_AUTH_FILES = ("session_oauth.rs", "scoped_token.rs")
_U8_ARRAY_LEN_RE = re.compile(r"\[\s*u8\s*;\s*([A-Za-z0-9_]+)\s*\]")
_LOCAL_USIZE_CONST_RE = re.compile(
    r"\bconst\s+([A-Za-z_]\w*)\s*:\s*usize\s*=\s*([^;]+);"
)
_UNBOUNDED_STD_COLLECTIONS = frozenset({"HashMap", "HashSet", "BTreeMap", "BTreeSet"})
_UNBOUNDED_AUTH_MAP_RE = re.compile(r"\b(?:HashMap|HashSet|BTreeMap|BTreeSet)\s*(?:<|::)")
_ADHOC_ZEROIZE_FN_RE = re.compile(r"\bfn\s+zeroize\s*(?:<[^(){};]*>)?\s*\(")


def _parse_rust_usize_literal(tok: str) -> Optional[int]:
    """Parse a Rust integer literal (decimal, 0x, 0o, 0b, underscores, optional `usize` suffix)."""
    s = tok.strip()
    if s.endswith("usize"):
        s = s[:-5]
    s = s.replace("_", "")
    if not s:
        return None
    try:
        if s.startswith(("0x", "0X")):
            return int(s, 16)
        if s.startswith(("0o", "0O")):
            return int(s, 8)
        if s.startswith(("0b", "0B")):
            return int(s, 2)
        return int(s, 10)
    except ValueError:
        return None


def _collect_local_usize_consts(prod_code: str) -> dict[str, int]:
    """Resolve local `const NAME: usize = <expr>;` integer values (including simple aliases/+/*)."""
    raw_defs = _LOCAL_USIZE_CONST_RE.findall(prod_code)
    resolved: dict[str, int] = {}
    changed = True
    while changed:
        changed = False
        for name, expr in raw_defs:
            if name in resolved:
                continue
            expr_s = expr.strip()
            val = _parse_rust_usize_literal(expr_s)
            if val is None and expr_s in resolved:
                val = resolved[expr_s]
            elif val is None:
                m_bin = re.match(r"^([A-Za-z0-9_]+)\s*([+*])\s*([A-Za-z0-9_]+)$", expr_s)
                if m_bin is not None:
                    lhs = _parse_rust_usize_literal(m_bin.group(1))
                    if lhs is None:
                        lhs = resolved.get(m_bin.group(1))
                    rhs = _parse_rust_usize_literal(m_bin.group(3))
                    if rhs is None:
                        rhs = resolved.get(m_bin.group(3))
                    if lhs is not None and rhs is not None:
                        val = (lhs + rhs) if m_bin.group(2) == "+" else (lhs * rhs)
            if val is not None:
                resolved[name] = val
                changed = True
    return resolved


def _collect_unbounded_collection_aliases(prod_code: str) -> set[str]:
    """Resolve file-level `use ... as Alias` and `type Alias = ...` bindings for unbounded std collections."""
    return set(collect_preauth_heap_aliases(prod_code, _UNBOUNDED_STD_COLLECTIONS))


def _span_within_any(start: int, end: int, exempt_spans: List[Tuple[int, int]]) -> bool:
    return any(ex_start <= start and end <= ex_end for ex_start, ex_end in exempt_spans)


def _find_matching_angle(text: str, open_idx: int) -> Optional[int]:
    """Return index of the matching `>` for `text[open_idx] == '<'`, tracking nested delimiters."""
    n = len(text)
    if open_idx < 0 or open_idx >= n or text[open_idx] != "<":
        return None
    angle = 0
    paren = 0
    bracket = 0
    brace = 0
    for idx in range(open_idx, n):
        ch = text[idx]
        if ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}" and brace > 0:
            brace -= 1
        elif paren == 0 and bracket == 0 and brace == 0:
            if ch == "<":
                angle += 1
            elif ch == ">":
                if idx > 0 and text[idx - 1] == "-":
                    continue
                angle -= 1
                if angle == 0:
                    return idx
    return None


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
        prod_code = strip_comments_and_cfg_test(raw)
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
                line_no = line_number_at(prod_code, match.start())
                errors.append(
                    f"{rel_posix}:{line_no}: level06-crate-hygiene lint: "
                    "TTL-expiring `modern_auth` stores must use `MonotonicKeyedTtlStore` instead of "
                    "plain `KeyedTtlStore` to prevent expired entries from reviving on NTP clock rollback"
                )

        # Catch turbofish constructors: KeyedTtlStore::<D, V>::try_new / new / with_capacity / default.
        for match in _PLAIN_KEYED_TTL_STORE_TURBOFISH_START_RE.finditer(prod_code):
            close_angle = _find_matching_angle(prod_code, match.end() - 1)
            if close_angle is None:
                continue
            suffix_m = _TURBOFISH_CTOR_SUFFIX_RE.match(prod_code, close_angle + 1)
            if suffix_m is None:
                continue
            ctor_name = suffix_m.group(1)
            if is_webauthn and ctor_name == "try_new":
                args_inner = prod_code[match.end() : close_angle]
                norm_args = [a.strip() for a in split_top_level_commas(args_inner) if a.strip()]
                if (
                    norm_args == ["WebAuthnCredentialDomain", "StoredPasskey"]
                    and _WEBAUTHN_CREDS_PREFIX_RE.search(prod_code[max(0, match.start() - 64) : match.start()])
                ):
                    continue
            line_no = line_number_at(prod_code, match.start())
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
        lex = lex_rust2024_via_audit(raw)
        reported_lines: set[int] = set()
        for cspan in lex.comment_spans:
            if not is_doc_comment(cspan.text):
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
                line_no = line_number_at(raw, attr_start + m.start())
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
        prod_code = strip_comments_and_cfg_test(raw)
        local_consts = _collect_local_usize_consts(prod_code)
        for match in _U8_ARRAY_LEN_RE.finditer(prod_code):
            len_tok = match.group(1)
            arr_len = _parse_rust_usize_literal(len_tok)
            if arr_len is None:
                arr_len = local_consts.get(len_tok)
            if arr_len != 8:
                continue
            line_no = line_number_at(prod_code, match.start())
            errors.append(
                f"{rel_posix}:{line_no}: level06-crate-hygiene lint: "
                "Level 6 authentication exercises must not use 64-bit `[u8; 8]` digests; "
                "use 256-bit `CtDigest32` with `sha2::Sha256`"
            )

        if rs_file.name not in (*_EX06_HARDENED_AUTH_FILES, "modern_auth.rs"):
            continue
        reported_map_lines: set[int] = set()
        for match in _UNBOUNDED_AUTH_MAP_RE.finditer(prod_code):
            line_no = line_number_at(prod_code, match.start())
            reported_map_lines.add(line_no)
            errors.append(
                f"{rel_posix}:{line_no}: level06-crate-hygiene lint: "
                f"Level 6 authentication stores in `{rs_file.name}` must use bounded "
                "`MonotonicKeyedTtlStore` instead of unbounded `HashMap`/`HashSet`/`BTreeMap`/`BTreeSet`"
            )
        unbounded_aliases = _collect_unbounded_collection_aliases(prod_code)
        if unbounded_aliases:
            alias_re = re.compile(
                rf"\b(?:{'|'.join(re.escape(a) for a in sorted(unbounded_aliases))})\s*(?:<|::|[;,}})])"
            )
            for match in alias_re.finditer(prod_code):
                line_no = line_number_at(prod_code, match.start())
                if line_no in reported_map_lines:
                    continue
                reported_map_lines.add(line_no)
                errors.append(
                    f"{rel_posix}:{line_no}: level06-crate-hygiene lint: "
                    f"Level 6 authentication stores in `{rs_file.name}` must use bounded "
                    "`MonotonicKeyedTtlStore` instead of unbounded `HashMap`/`HashSet`/`BTreeMap`/`BTreeSet` (including aliases)"
                )
        for match in _ADHOC_ZEROIZE_FN_RE.finditer(prod_code):
            line_no = line_number_at(prod_code, match.start())
            errors.append(
                f"{rel_posix}:{line_no}: level06-crate-hygiene lint: "
                "Level 6 authentication exercises must not define ad-hoc `fn zeroize(...)`; "
                "use `SecretString` and `#[derive(ZeroizeOnDrop)]`"
            )


def verify_level06_crate_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce monotonic TTL stores in `modern_auth`, bounded generic `ZeroizeOnDrop` stores, Level 6 exercise auth hygiene, and forbid removed `JwtValidationPolicy::strict` in doctests."""
    _check_modern_auth_monotonic_stores(repo_root, errors)
    _check_removed_jwt_policy_strict_in_doctests(repo_root, errors)
    _check_unconditional_generic_store_zeroize_on_drop(repo_root, errors)
    _check_ex06_auth_secret_and_ttl_hygiene(repo_root, errors)
    if snapshot_is_file(repo_root / "examples" / "Cargo.toml") and snapshot_is_file(
        repo_root / "exercises" / "Cargo.toml"
    ):
        verify_starter_policy_struct_allowlist_paths(repo_root, errors)
