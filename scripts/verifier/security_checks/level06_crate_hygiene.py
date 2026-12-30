"""Anti-regression guards for Level 6 crate hygiene:
1. Reject plain `KeyedTtlStore` in TTL-expiring `examples/level-06-web-security/src/modern_auth/`
   stores (require `MonotonicKeyedTtlStore` to prevent NTP clock-rollback revival).
2. Flag calls to removed `JwtValidationPolicy::strict(` in doctests across `examples/`.
"""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional, Tuple

from verifier.rust_audit import (
    get_rust_symbol_index,
    lex_rust2024_via_audit,
    strip_cfg_test_via_audit,
)
from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .auth_extractor_encapsulation import verify_starter_policy_struct_allowlist_paths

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
_IMPL_GENERIC_START_RE = re.compile(r"\bimpl\s*<")
_ZOD_FOR_RE = re.compile(r"^\s*(?:[A-Za-z_]\w*::)*ZeroizeOnDrop\s+for\s+([A-Za-z_]\w*)")
_MARKER_TRAIT_NAMES = frozenset(
    {"ZeroizeOnDrop", "KeyDomain", "NonceDomain", "NonEmptySecretDomain", "SessionState", "SessionAdapter"}
)


def _strip_comments_and_cfg_test(text: str) -> str:
    return lex_rust2024_via_audit(strip_cfg_test_via_audit(text)).masked_code


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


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


def _split_top_level_commas(text: str) -> List[str]:
    """Split `text` on commas at delimiter depth 0 (`<>`, `()`, `[]`, `{}`)."""
    parts: List[str] = []
    start = 0
    angle = paren = bracket = brace = 0
    for idx, ch in enumerate(text):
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
        elif ch == "<":
            angle += 1
        elif ch == ">":
            if idx > 0 and text[idx - 1] == "-":
                continue
            if angle > 0:
                angle -= 1
        elif ch == "," and angle == 0 and paren == 0 and bracket == 0 and brace == 0:
            parts.append(text[start:idx])
            start = idx + 1
    parts.append(text[start:])
    return parts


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
                norm_args = [a.strip() for a in _split_top_level_commas(args_inner) if a.strip()]
                if (
                    norm_args == ["WebAuthnCredentialDomain", "StoredPasskey"]
                    and _WEBAUTHN_CREDS_PREFIX_RE.search(prod_code[max(0, match.start() - 64) : match.start()])
                ):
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


def _where_clause_bounds_param(where_raw: str, pname: str) -> bool:
    """Return True if `where_raw` directly bounds `pname` (not `pname::Assoc`) with a marker/ZeroizeOnDrop trait."""
    body = re.sub(r"^\s*where\b", "", where_raw, count=1).strip()
    if not body:
        return False
    exact_param_re = re.compile(rf"^(?:r#)?{re.escape(pname)}$")
    for pred in _split_top_level_commas(body):
        pred = pred.strip()
        if not pred:
            continue
        m_colon = re.search(r"(?<!:):(?!:)", pred)
        if m_colon is None:
            continue
        lhs = pred[: m_colon.start()].strip()
        rhs = pred[m_colon.end() :]
        if exact_param_re.match(lhs) and any(
            re.search(rf"\b{trait}\b", rhs) for trait in _MARKER_TRAIT_NAMES
        ):
            return True
    return False


def _scan_generic_zod_impl_slice(
    code_slice: str,
    rel_posix: str,
    base_line: int,
    errors: List[str],
) -> None:
    """Inspect balanced `impl<...> ZeroizeOnDrop for Type<...> [where ...] {}` blocks in `code_slice`."""
    for match in _IMPL_GENERIC_START_RE.finditer(code_slice):
        close_angle = _find_matching_angle(code_slice, match.end() - 1)
        if close_angle is None:
            continue
        generics_raw = code_slice[match.end() : close_angle]
        after_generics = code_slice[close_angle + 1 :]
        zod_m = _ZOD_FOR_RE.match(after_generics)
        if zod_m is None:
            continue
        type_name = zod_m.group(1)
        rest = after_generics[zod_m.end() :]
        rest_pos = 0
        while rest_pos < len(rest) and rest[rest_pos].isspace():
            rest_pos += 1
        if rest_pos < len(rest) and rest[rest_pos] == "<":
            ty_close = _find_matching_angle(rest, rest_pos)
            if ty_close is None:
                continue
            rest = rest[ty_close + 1 :]
        brace_open = rest.find("{")
        if brace_open == -1:
            continue
        where_raw = rest[:brace_open].strip()
        # Only inspect empty marker impls `{}`.
        brace_close = rest.find("}", brace_open + 1)
        if brace_close == -1 or rest[brace_open + 1 : brace_close].strip():
            continue

        line_no = base_line + code_slice.count("\n", 0, match.start())
        for raw_param in _split_top_level_commas(generics_raw):
            param = raw_param.strip()
            if not param or param.startswith("'") or param.startswith("const "):
                continue
            if ":" in param:
                pname_raw, bounds = (part.strip() for part in param.split(":", 1))
            else:
                pname_raw, bounds = param, ""
            # Strip default type arg `T = Foo` if present.
            if "=" in pname_raw:
                pname_raw = pname_raw.split("=", 1)[0].strip()
            pname = pname_raw[2:] if pname_raw.startswith("r#") else pname_raw
            if not pname:
                continue
            if any(re.search(rf"\b{trait}\b", bounds) for trait in _MARKER_TRAIT_NAMES):
                continue
            if where_raw and _where_clause_bounds_param(where_raw, pname):
                continue
            errors.append(
                f"{rel_posix}:{line_no}: level06-crate-hygiene lint: "
                f"generic `impl ZeroizeOnDrop for {type_name}` must bound `{pname}: ZeroizeOnDrop`"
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
        sym_idx = get_rust_symbol_index(raw)
        if sym_idx.parse_ok:
            zod_impls = [
                imp
                for imp in sym_idx.impls
                if not imp.in_cfg_test
                and imp.trait_name is not None
                and imp.trait_name.split("::")[-1] == "ZeroizeOnDrop"
            ]
            if not zod_impls:
                continue
            prod_lines = lex_rust2024_via_audit(raw).masked_code.splitlines(keepends=True)
            for imp in zod_impls:
                start_idx = max(0, imp.start_line - 1)
                end_idx = min(len(prod_lines), imp.end_line)
                impl_slice = "".join(prod_lines[start_idx:end_idx])
                _scan_generic_zod_impl_slice(impl_slice, rel_posix, imp.start_line, errors)
        else:
            prod_code = _strip_comments_and_cfg_test(raw)
            _scan_generic_zod_impl_slice(prod_code, rel_posix, 1, errors)


def verify_level06_crate_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce monotonic TTL stores in `modern_auth`, bounded generic `ZeroizeOnDrop` stores, and forbid removed `JwtValidationPolicy::strict` in doctests."""
    _check_modern_auth_monotonic_stores(repo_root, errors)
    _check_removed_jwt_policy_strict_in_doctests(repo_root, errors)
    _check_unconditional_generic_store_zeroize_on_drop(repo_root, errors)
    if snapshot_is_file(repo_root / "examples" / "Cargo.toml") and snapshot_is_file(
        repo_root / "exercises" / "Cargo.toml"
    ):
        verify_starter_policy_struct_allowlist_paths(repo_root, errors)
