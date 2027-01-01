"""Anti-regression guardrail against plaintext secret storage and forgeable API key fingerprints."""

from __future__ import annotations

import pathlib
from typing import Dict, List, Optional, Set

from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    lex_rust2024_via_audit,
    symbol_index_via_audit,
)
from verifier.snapshot import (
    get_active_snapshot,
    snapshot_is_file,
    snapshot_read_text,
    snapshot_rel_posix,
)


def _normalize_rust_leaf_name(raw_name: str) -> str:
    """Return the unqualified base identifier from a Rust path or generic type/trait name."""
    return raw_name.split("<", 1)[0].split("::")[-1].strip()


def _extract_derives_from_masked_attr(attr_masked: str) -> Set[str]:
    """Extract derived trait leaf names from a masked `#[derive(...)]` or `#[cfg_attr(..., derive(...))]` span."""
    traits: Set[str] = set()
    idx = 0
    length = len(attr_masked)
    while idx < length:
        pos = attr_masked.find("derive", idx)
        if pos == -1:
            break
        if pos > 0 and (attr_masked[pos - 1].isalnum() or attr_masked[pos - 1] == "_"):
            idx = pos + 6
            continue
        cursor = pos + 6
        while cursor < length and attr_masked[cursor].isspace():
            cursor += 1
        if cursor >= length or attr_masked[cursor] != "(":
            idx = pos + 6
            continue
        depth = 1
        body_start = cursor + 1
        cursor = body_start
        while cursor < length and depth > 0:
            ch = attr_masked[cursor]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            cursor += 1
        if depth == 0:
            for raw_item in attr_masked[body_start : cursor - 1].split(","):
                leaf = _normalize_rust_leaf_name(raw_item)
                if leaf:
                    traits.add(leaf)
        idx = cursor
    return traits


def _find_keyword_name_offset(slice_text: str, keyword: str, name: str) -> Optional[int]:
    """Find `<keyword> <name>` with identifier boundaries in masked Rust code (no regex)."""
    idx = 0
    kw_len = len(keyword)
    n = len(slice_text)
    while idx < n:
        pos = slice_text.find(keyword, idx)
        if pos == -1:
            return None
        if pos > 0 and (slice_text[pos - 1].isalnum() or slice_text[pos - 1] == "_"):
            idx = pos + kw_len
            continue
        after = pos + kw_len
        if after >= n or not slice_text[after].isspace():
            idx = pos + kw_len
            continue
        cursor = after
        while cursor < n and slice_text[cursor].isspace():
            cursor += 1
        if slice_text.startswith(name, cursor):
            end = cursor + len(name)
            if end >= n or not (slice_text[end].isalnum() or slice_text[end] == "_"):
                return pos
        idx = pos + kw_len
    return None


def _collect_item_outer_attr_derives(
    lex_masked: str,
    attr_spans: tuple[tuple[int, int], ...],
    line_ranges: tuple[tuple[int, int], ...],
    start_line: int,
    end_line: int,
    keyword: str,
    name: str,
) -> Set[str]:
    """Extract derives from outer attributes (`#[derive(...)]`, `#[cfg_attr(..., derive(...))]`) on a struct/enum."""
    if not attr_spans or start_line < 1 or start_line > len(line_ranges):
        return set()
    item_start = line_ranges[start_line - 1][0]
    clamped_end_line = min(max(end_line, start_line), len(line_ranges))
    item_end = line_ranges[clamped_end_line - 1][1]
    kw_off = _find_keyword_name_offset(lex_masked[item_start:item_end], keyword, name)
    attr_limit = (item_start + kw_off) if kw_off is not None else item_end
    derives: Set[str] = set()
    for span_start, span_end in attr_spans:
        if span_start < item_start:
            continue
        if span_start >= attr_limit:
            break
        derives.update(_extract_derives_from_masked_attr(lex_masked[span_start:span_end]))
    return derives


_SCALAR_NON_SECRET_TYPES: frozenset[str] = frozenset({
    "bool", "u8", "u16", "u32", "u64", "u128", "usize",
    "i8", "i16", "i32", "i64", "i128", "isize",
})
_AUDITED_BLINDED_DIGEST_CLONE_TYPES: frozenset[str] = frozenset({"BlindedKey"})
_NON_CLONE_DROP_SCRUB_TOKENS: tuple[str, ...] = ("zeroize", "write_volatile")


def _is_arc_or_scalar_field_type(ty: str) -> bool:
    """Return True if a normalized Rust field type is an `Arc<...>`, `PhantomData<...>`, or scalar primitive."""
    compact = "".join(ty.split())
    return (
        compact in _SCALAR_NON_SECRET_TYPES
        or compact.startswith(("Arc<", "std::sync::Arc<", "alloc::sync::Arc<", "PhantomData<", "std::marker::PhantomData<"))
    )


def _is_explicit_arc_clone_impl(
    lex_masked: str,
    line_ranges: tuple[tuple[int, int], ...],
    start_line: int,
    end_line: int,
    struct_fields: Optional[tuple[object, ...]],
) -> bool:
    """Return True when a manual `impl Clone` only shares `Arc<...>` handles via `Arc::clone`."""
    if start_line < 1 or start_line > len(line_ranges):
        return False
    clamped_end = min(max(end_line, start_line), len(line_ranges))
    impl_body = lex_masked[line_ranges[start_line - 1][0] : line_ranges[clamped_end - 1][1]]
    if "Arc::clone" not in impl_body:
        return False
    if struct_fields is None:
        return False
    return bool(struct_fields) and all(
        _is_arc_or_scalar_field_type(getattr(f, "ty", "")) for f in struct_fields
    )


def _collect_item_traits_via_ast(code: str, *, skip_cfg_test: bool) -> Dict[str, Set[str]]:
    """Collect derived, `cfg_attr`-derived, and manually implemented traits per type via `ex-guard-audit`."""
    sym_idx = symbol_index_via_audit(code)
    lex = lex_rust2024_via_audit(code)
    traits_by_type: Dict[str, Set[str]] = {}
    struct_fields_by_name: Dict[str, tuple[object, ...]] = {}

    for struct_sym in sym_idx.structs:
        if skip_cfg_test and struct_sym.in_cfg_test:
            continue
        struct_fields_by_name[struct_sym.name] = struct_sym.fields
        bucket = traits_by_type.setdefault(struct_sym.name, set())
        for trait_name in struct_sym.derives:
            leaf = _normalize_rust_leaf_name(trait_name)
            if leaf:
                bucket.add(leaf)
        bucket.update(
            _collect_item_outer_attr_derives(
                lex.masked_code,
                lex.attr_spans,
                lex.line_ranges,
                struct_sym.start_line,
                struct_sym.end_line,
                "struct",
                struct_sym.name,
            )
        )

    for enum_sym in sym_idx.enums:
        if skip_cfg_test and enum_sym.in_cfg_test:
            continue
        bucket = traits_by_type.setdefault(enum_sym.name, set())
        bucket.update(
            _collect_item_outer_attr_derives(
                lex.masked_code,
                lex.attr_spans,
                lex.line_ranges,
                enum_sym.start_line,
                enum_sym.end_line,
                "enum",
                enum_sym.name,
            )
        )

    for impl_sym in sym_idx.impls:
        if (skip_cfg_test and impl_sym.in_cfg_test) or not impl_sym.trait_name:
            continue
        self_ty = _normalize_rust_leaf_name(impl_sym.self_ty)
        trait_leaf = _normalize_rust_leaf_name(impl_sym.trait_name)
        if not self_ty or not trait_leaf:
            continue
        if trait_leaf == "Clone" and (
            self_ty in _AUDITED_BLINDED_DIGEST_CLONE_TYPES
            or _is_explicit_arc_clone_impl(
                lex.masked_code,
                lex.line_ranges,
                impl_sym.start_line,
                impl_sym.end_line,
                struct_fields_by_name.get(self_ty),
            )
        ):
            continue
        traits_by_type.setdefault(self_ty, set()).add(trait_leaf)

    return traits_by_type


def verify_plaintext_secret_and_forgeable_fingerprint_guardrails(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Reject stored API key/token fingerprint formats that leak raw secrets in plaintext
    or use key-length-only forgeable signatures via `ex-guard-audit` AST rules."""
    has_secret_key_tok = "sk_live" in raw_code or "sk_test" in raw_code
    has_digest_tok = (
        "digest" in raw_code
        or "fingerprint" in raw_code
        or "secret_hash" in raw_code
        or "token_hash" in raw_code
    )
    has_format_braces = "format!" in raw_code and "{}" in raw_code
    has_len_bytes = ".len()" in raw_code and ("_bytes" in raw_code or "fn " in raw_code or has_format_braces)
    has_format_set_cookie = "format_set_cookie" in raw_code
    has_zeroize_clone = "Clone" in raw_code and (
        "ZeroizeOnDrop" in raw_code
        or ("Drop" in raw_code and any(tok in raw_code for tok in _NON_CLONE_DROP_SCRUB_TOKENS))
    )
    has_try_new_fallback = "try_new" in raw_code and "unwrap_or_default" in raw_code
    if not (
        has_secret_key_tok
        or has_digest_tok
        or has_format_braces
        or has_len_bytes
        or has_format_set_cookie
        or has_zeroize_clone
        or has_try_new_fallback
    ):
        return

    findings = (
        audit_ast_checks_via_audit(raw_code, ["plaintext_and_ssrf", "non_clone_secret"], skip_cfg_test=skip_cfg_test)
        if has_zeroize_clone
        else audit_ast_checks_via_audit(raw_code, ["plaintext_and_ssrf"], skip_cfg_test=skip_cfg_test)
    )
    emitted_len_prefixed = False
    emitted_digest_lit = False
    emitted_secret_cmp = False
    emitted_forgeable = False

    for finding in findings:
        kind = str(finding.get("kind", ""))
        item_name = str(finding.get("item_name", ""))
        detail = str(finding.get("detail", ""))
        if kind == "non_clone_secret":
            errors.append(f"{loc}: {detail}")
        elif kind == "try_new_unwrap_or_default" and has_try_new_fallback:
            errors.append(
                f"{loc}: fail-closed-config lint: `{item_name}::try_new(...).unwrap_or_default()` "
                "silently masks invalid configuration; propagate `Result` fail-closed instead"
            )
        elif kind == "format_set_cookie_bad_ret" and has_format_set_cookie:
            shown = " ".join(detail.split()) or "()"
            errors.append(
                f"{loc}: plaintext-secret-cookie lint: `fn format_set_cookie` must validate "
                f"RFC 6265 cookie values and return `Result<SecretString, ...>` (found `{shown}`); "
                "returning plain `String` or an infallible header allows CR/LF/semicolon "
                "injection and leaves session credentials unzeroized on drop"
            )
        elif kind == "plaintext_len_prefixed_key" and not emitted_len_prefixed:
            emitted_len_prefixed = True
            errors.append(
                f"{loc}: plaintext-secret-fingerprint lint: stored API key/token fingerprint "
                "embeds raw secret bytes in plaintext (e.g. `7:sk_live:3:k01:6:sec_v1`); "
                "store a keyed cryptographic MAC such as `HMAC-SHA256(pepper, PAE(...))` instead"
            )
        elif kind == "plaintext_digest_field_literal" and not emitted_digest_lit:
            emitted_digest_lit = True
            errors.append(
                f"{loc}: plaintext-secret-fingerprint lint: `digest`/`fingerprint` field stores a "
                'raw plaintext secret literal (e.g. `digest: "sec_v1"`); store a cryptographic '
                "HMAC-SHA256/PAE digest instead"
            )
        elif kind == "plaintext_secret_digest_cmp" and not emitted_secret_cmp:
            emitted_secret_cmp = True
            errors.append(
                f"{loc}: plaintext-secret-fingerprint lint: direct plaintext comparison between "
                "`secret` and stored `digest`/`fingerprint`; hash/MAC the candidate secret with a "
                "server pepper and compare digests in constant time (`subtle::ConstantTimeEq`)"
            )
        elif kind == "forgeable_len_only_fingerprint" and not emitted_forgeable:
            emitted_forgeable = True
            errors.append(
                f"{loc}: forgeable-fingerprint lint: key-length-only signature/MAC/digest is "
                "trivially forgeable by any input of equal length; compute a keyed cryptographic "
                "MAC (`HMAC-SHA256`) over canonical PAE-framed inputs instead"
            )


_EX05_COOKIE_INJECTION_TEST_VECTORS: tuple[str, ...] = (r"\r", r"\n", r"\0", ";")


def _verify_ex05_session_cookie_parity(
    ex05_src: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Assert `ex-05-web-db/src/web_forms.rs` defines `format_set_cookie` returning `Result<SecretString, ...>`
    and `web_forms_tests.rs` tests CR, LF, NUL, and semicolon injection rejection."""
    snap = get_active_snapshot(repo_root)
    web_forms = ex05_src / "web_forms.rs"
    if not snapshot_is_file(web_forms):
        return
    rel_posix = (
        snap.rel_posix(web_forms)
        if snap is not None
        else snapshot_rel_posix(web_forms, repo_root)
    )
    raw_text = snapshot_read_text(web_forms)
    sym_idx = symbol_index_via_audit(raw_text)
    has_fn = any(fn.name == "format_set_cookie" for fn in sym_idx.functions)
    if not has_fn:
        errors.append(
            f"{rel_posix}: security-parity lint: missing `fn format_set_cookie` returning "
            "`Result<SecretString, SessionStoreError>` in `ex-05-web-db`"
        )
    else:
        for finding in audit_ast_checks_via_audit(raw_text, ("plaintext_and_ssrf",), skip_cfg_test=False):
            if finding.get("kind") == "format_set_cookie_bad_ret":
                shown = " ".join(str(finding.get("detail", "")).split()) or "()"
                errors.append(
                    f"{rel_posix}: security-parity lint: `fn format_set_cookie` in `ex-05-web-db` "
                    f"must return `Result<SecretString, ...>` (found `{shown}`)"
                )

    web_forms_tests = ex05_src / "web_forms_tests.rs"
    if snapshot_is_file(web_forms_tests):
        tests_rel = (
            snap.rel_posix(web_forms_tests)
            if snap is not None
            else snapshot_rel_posix(web_forms_tests, repo_root)
        )
        tests_text = snapshot_read_text(web_forms_tests)
        missing_vecs = [v for v in _EX05_COOKIE_INJECTION_TEST_VECTORS if v not in tests_text]
        if missing_vecs:
            errors.append(
                f"{tests_rel}: security-parity lint: missing `format_set_cookie` injection "
                f"rejection vector(s): {', '.join(missing_vecs)}"
            )


def _verify_ex05_api_keys_parity(
    ex05_src: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Assert `ex-05-web-db/src/api_keys.rs` enforces `Drop` + `ZeroizeOnDrop` on non-`Clone`
    `ApiKeyRecord` and zero-copy borrowed non-`Clone` `VerifiedApiKey<'a>`."""
    snap = get_active_snapshot(repo_root)
    api_keys = ex05_src / "api_keys.rs"
    if not snapshot_is_file(api_keys):
        return
    rel_posix = (
        snap.rel_posix(api_keys)
        if snap is not None
        else snapshot_rel_posix(api_keys, repo_root)
    )
    raw_text = snapshot_read_text(api_keys)
    sym_idx = symbol_index_via_audit(raw_text)

    has_drop = any(
        _normalize_rust_leaf_name(imp.trait_name or "") == "Drop"
        and _normalize_rust_leaf_name(imp.self_ty) == "ApiKeyRecord"
        for imp in sym_idx.impls
    )
    has_zod = any(
        _normalize_rust_leaf_name(imp.trait_name or "") == "ZeroizeOnDrop"
        and _normalize_rust_leaf_name(imp.self_ty) == "ApiKeyRecord"
        for imp in sym_idx.impls
    )
    if not has_drop:
        errors.append(
            f"{rel_posix}: security-parity lint: `ApiKeyRecord` in `ex-05-web-db` must "
            "implement `Drop` to zeroize `digest` and `owner_id`"
        )
    if not has_zod:
        errors.append(
            f"{rel_posix}: security-parity lint: `ApiKeyRecord` in `ex-05-web-db` must "
            "implement `ZeroizeOnDrop`"
        )

    traits_by_type = _collect_item_traits_via_ast(raw_text, skip_cfg_test=False)
    for item_name in ("ApiKeyRecord", "VerifiedApiKey"):
        if "Clone" in traits_by_type.get(item_name, ()):
            errors.append(
                f"{rel_posix}: security-parity lint: `{item_name}` in `ex-05-web-db` must not derive `Clone`"
            )

    findings = audit_ast_checks_via_audit(raw_text, ("plaintext_and_ssrf",), skip_cfg_test=False)
    kinds = {str(f.get("kind", "")) for f in findings}
    has_verified_struct = any(
        st.name == "VerifiedApiKey" and st.visibility == "pub" for st in sym_idx.structs
    )
    if not has_verified_struct:
        errors.append(
            f"{rel_posix}: security-parity lint: missing `pub struct VerifiedApiKey<'a>` in `ex-05-web-db`"
        )
    elif "ex05_verified_api_key_ok" not in kinds:
        errors.append(
            f"{rel_posix}: security-parity lint: `VerifiedApiKey` in `ex-05-web-db` must "
            "borrow zero-copy references (`VerifiedApiKey<'a>` with `&'a str` and `&'a HashSet<ApiKeyScope>`) "
            "instead of allocating owned `String` fields"
        )

    if "ex05_verify_sig_ok" not in kinds:
        errors.append(
            f"{rel_posix}: security-parity lint: `ApiKeyStore::verify` in `ex-05-web-db` must "
            "return `Result<VerifiedApiKey<'_>, ApiKeyError>`"
        )
