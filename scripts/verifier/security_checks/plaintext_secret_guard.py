"""Anti-regression guardrail against plaintext secret storage and forgeable API key fingerprints."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Set

from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    lex_rust2024_via_audit,
    strip_cfg_test_via_audit,
    strip_line_comments,
    symbol_index_via_audit,
)
from verifier.snapshot import (
    get_active_snapshot,
    snapshot_is_file,
    snapshot_read_text,
    snapshot_rel_posix,
)

# Length-prefixed plaintext API key / secret fingerprint format (e.g. `7:sk_live:3:k01:6:sec_v1`).
_PLAINTEXT_LEN_PREFIXED_KEY_RE = re.compile(
    r"\b\d+:sk_(?:live|test):\d+:[A-Za-z0-9_-]+:\d+:[A-Za-z0-9_.-]+"
)

# `format!` building a 6-part length-prefixed plaintext secret string as a stored fingerprint/digest.
_FORMAT_LEN_PREFIXED_SECRET_RE = re.compile(
    r'format!\s*\(\s*"[^"]*\{\}\s*:\s*\{\}\s*:\s*\{\}\s*:\s*\{\}\s*:\s*\{\}\s*:\s*\{\}[^"]*"'
    r"[^;]*\b(?:secret|raw_secret|api_key)\b"
)

# Raw secret literal stored directly in a `digest` / `fingerprint` / `mac_digest` / `secret_hash` field.
_PLAINTEXT_DIGEST_FIELD_LITERAL_RE = re.compile(
    r'\b(?:digest|stored_digest|fingerprint|mac_digest|secret_hash|token_hash)\s*:\s*'
    r'"(?:sec_v\d+|sk_(?:live|test)_[A-Za-z0-9_-]+|secret[A-Za-z0-9_-]*)"'
)

# Direct plaintext equality comparison between a raw secret and a stored digest/fingerprint field.
_PLAINTEXT_SECRET_DIGEST_CMP_RE = re.compile(
    r"\b(?:"
    r"(?:secret|raw_secret)\s*(?:==|!=)\s*(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:digest|stored_digest|fingerprint|mac_digest|secret_hash)"
    r"|(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:digest|stored_digest|fingerprint|mac_digest|secret_hash)\s*(?:==|!=)\s*(?:secret|raw_secret)"
    r")\b"
)

# Key-length-only forgeable signature / MAC / fingerprint formatting (e.g. `format!("sig:{}", key.len())`).
_FORGEABLE_LEN_ONLY_SIG_FORMAT_RE = re.compile(
    r'format!\s*\(\s*"(?:sig|mac|tag|hmac|digest|fp|fingerprint)\s*[:=_-]\s*\{\}"\s*,'
    r"\s*[A-Za-z0-9_.]+\.len\(\)\s*\)",
    re.IGNORECASE,
)

# Key-length-only byte array signature/digest (e.g. `let sig = key.len().to_le_bytes()`).
_FORGEABLE_LEN_ONLY_BYTES_RE = re.compile(
    r"\b(?:sig|signature|mac|tag|hmac|digest|fingerprint)\b[^\n;]{0,60}"
    r"\b(?:key|secret|token|raw|api_key)\s*\.\s*len\(\)\s*\.\s*to_(?:le|be|ne)_bytes\s*\(\s*\)"
)

# One-liner signing/fingerprint function whose entire body only hashes/formats `.len()`.
_FORGEABLE_LEN_ONLY_FN_BODY_RE = re.compile(
    r"\bfn\s+(?:compute_)?(?:api_key_)?(?:mac|hmac|sig|signature|digest|fingerprint)\s*"
    r"\([^)]*\)\s*->\s*[^{]+\{\s*"
    r"(?:format!\s*\([^;]*\.len\(\)\s*\)|[A-Za-z0-9_.]+\.len\(\)\s*\.\s*to_(?:le|be|ne)_bytes\(\)(?:\.to_vec\(\))?)"
    r"\s*\}"
)

# `fn format_set_cookie(...)` definition (captures return type up to `{` or `;`).
_FORMAT_SET_COOKIE_FN_RE = re.compile(
    r"\bfn\s+format_set_cookie\s*\([^)]*\)\s*(?:->\s*([^{;]+))?(?:\{|;)",
    re.DOTALL,
)
_VALID_SET_COOKIE_RET_RE = re.compile(
    r"^(?:(?:std|core)::result::)?Result\s*<\s*(?:[A-Za-z0-9_]+::)*SecretString\b"
)

# Silent fallback via `::try_new(...).unwrap_or_default()` defeating fail-closed config validation.
_TRY_NEW_UNWRAP_OR_DEFAULT_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*::\s*try_new\s*\([^;{}]*\)\s*\.\s*unwrap_or_default\s*\(\s*\)",
    re.DOTALL,
)

_EX05_VERIFIED_API_KEY_STRUCT_RE = re.compile(
    r"(?:(?:#\s*\[[^\]]*\]\s*)*)pub\s+struct\s+VerifiedApiKey\s*(<[^>]*>)?\s*\{([^}]*)\}",
    re.DOTALL,
)
_EX05_API_KEY_RECORD_DROP_RE = re.compile(r"\bimpl\s+Drop\s+for\s+ApiKeyRecord\b")
_EX05_API_KEY_RECORD_ZOD_RE = re.compile(
    r"\bimpl\s+(?:[A-Za-z0-9_]+::)*ZeroizeOnDrop\s+for\s+ApiKeyRecord\b"
)
_EX05_VERIFY_SIG_RE = re.compile(
    r"\bpub\s+fn\s+verify\s*\([^)]*\)\s*->\s*Result\s*<\s*VerifiedApiKey\s*<\s*'[A-Za-z0-9_]+\s*>\s*,\s*ApiKeyError\s*>",
    re.DOTALL,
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
    kw_match = re.search(rf"\b{keyword}\s+{re.escape(name)}\b", lex_masked[item_start:item_end])
    attr_limit = (item_start + kw_match.start()) if kw_match is not None else item_end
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
    or use key-length-only forgeable signatures across non-vulnerable lesson snippets and
    non-test Rust source files."""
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
    effective = strip_cfg_test_via_audit(raw_code) if skip_cfg_test else raw_code
    code = strip_line_comments(effective)

    if has_zeroize_clone:
        findings = audit_ast_checks_via_audit(
            raw_code,
            ("non_clone_secret",),
            skip_cfg_test=skip_cfg_test,
        )
        for finding in findings:
            if finding.get("kind") == "non_clone_secret":
                detail = str(finding.get("detail", ""))
                errors.append(f"{loc}: {detail}")

    if has_try_new_fallback:
        for m in _TRY_NEW_UNWRAP_OR_DEFAULT_RE.finditer(code):
            ty_name = m.group(1)
            errors.append(
                f"{loc}: fail-closed-config lint: `{ty_name}::try_new(...).unwrap_or_default()` "
                "silently masks invalid configuration; propagate `Result` fail-closed instead"
            )

    if has_format_set_cookie:
        for match in _FORMAT_SET_COOKIE_FN_RE.finditer(code):
            ret_ty = " ".join((match.group(1) or "").split())
            if not _VALID_SET_COOKIE_RET_RE.match(ret_ty):
                shown = ret_ty or "()"
                errors.append(
                    f"{loc}: plaintext-secret-cookie lint: `fn format_set_cookie` must validate "
                    f"RFC 6265 cookie values and return `Result<SecretString, ...>` (found `{shown}`); "
                    "returning plain `String` or an infallible header allows CR/LF/semicolon "
                    "injection and leaves session credentials unzeroized on drop"
                )

    if (has_secret_key_tok and _PLAINTEXT_LEN_PREFIXED_KEY_RE.search(code)) or (
        has_format_braces and _FORMAT_LEN_PREFIXED_SECRET_RE.search(code)
    ):
        errors.append(
            f"{loc}: plaintext-secret-fingerprint lint: stored API key/token fingerprint "
            "embeds raw secret bytes in plaintext (e.g. `7:sk_live:3:k01:6:sec_v1`); "
            "store a keyed cryptographic MAC such as `HMAC-SHA256(pepper, PAE(...))` instead"
        )

    if has_digest_tok and _PLAINTEXT_DIGEST_FIELD_LITERAL_RE.search(code):
        errors.append(
            f"{loc}: plaintext-secret-fingerprint lint: `digest`/`fingerprint` field stores a "
            'raw plaintext secret literal (e.g. `digest: "sec_v1"`); store a cryptographic '
            "HMAC-SHA256/PAE digest instead"
        )

    if has_digest_tok and "secret" in code and _PLAINTEXT_SECRET_DIGEST_CMP_RE.search(code):
        errors.append(
            f"{loc}: plaintext-secret-fingerprint lint: direct plaintext comparison between "
            "`secret` and stored `digest`/`fingerprint`; hash/MAC the candidate secret with a "
            "server pepper and compare digests in constant time (`subtle::ConstantTimeEq`)"
        )

    if has_len_bytes and (
        (has_format_braces and _FORGEABLE_LEN_ONLY_SIG_FORMAT_RE.search(code))
        or ("_bytes" in code and _FORGEABLE_LEN_ONLY_BYTES_RE.search(code))
        or ("fn " in code and _FORGEABLE_LEN_ONLY_FN_BODY_RE.search(code))
    ):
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
    code = strip_line_comments(snapshot_read_text(web_forms))
    matches = list(_FORMAT_SET_COOKIE_FN_RE.finditer(code))
    if not matches:
        errors.append(
            f"{rel_posix}: security-parity lint: missing `fn format_set_cookie` returning "
            "`Result<SecretString, SessionStoreError>` in `ex-05-web-db`"
        )
    else:
        for m in matches:
            ret_ty = " ".join((m.group(1) or "").split())
            if not _VALID_SET_COOKIE_RET_RE.match(ret_ty):
                errors.append(
                    f"{rel_posix}: security-parity lint: `fn format_set_cookie` in `ex-05-web-db` "
                    f"must return `Result<SecretString, ...>` (found `{ret_ty or '()'}`)"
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
    code = strip_line_comments(raw_text)

    if not _EX05_API_KEY_RECORD_DROP_RE.search(code):
        errors.append(
            f"{rel_posix}: security-parity lint: `ApiKeyRecord` in `ex-05-web-db` must "
            "implement `Drop` to zeroize `digest` and `owner_id`"
        )
    if not _EX05_API_KEY_RECORD_ZOD_RE.search(code):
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

    vm = _EX05_VERIFIED_API_KEY_STRUCT_RE.search(code)
    if vm is None:
        errors.append(
            f"{rel_posix}: security-parity lint: missing `pub struct VerifiedApiKey<'a>` in `ex-05-web-db`"
        )
    else:
        generics = (vm.group(1) or "").strip()
        body = vm.group(2)
        if "'" not in generics or "&'" not in body or re.search(r":\s*String\b", body):
            errors.append(
                f"{rel_posix}: security-parity lint: `VerifiedApiKey` in `ex-05-web-db` must "
                "borrow zero-copy references (`VerifiedApiKey<'a>` with `&'a str` and `&'a HashSet<ApiKeyScope>`) "
                "instead of allocating owned `String` fields"
            )

    if not _EX05_VERIFY_SIG_RE.search(code):
        errors.append(
            f"{rel_posix}: security-parity lint: `ApiKeyStore::verify` in `ex-05-web-db` must "
            "return `Result<VerifiedApiKey<'_>, ApiKeyError>`"
        )
