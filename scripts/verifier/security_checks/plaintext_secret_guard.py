"""Anti-regression guardrail against plaintext secret storage and forgeable API key fingerprints."""

from __future__ import annotations

import pathlib
import re
from typing import List

from verifier.rust_audit import strip_cfg_test_via_audit, strip_line_comments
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

# `#[derive(...)]` blocks preceding a `struct` or `enum` declaration.
_ATTR_ITEM_RE = re.compile(
    r"((?:#\s*\[[^\]]*\]\s*)+)(?:pub(?:\s*\([^)]*\))?\s+)?(?:struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)\b",
    re.DOTALL,
)
_DERIVE_ATTR_RE = re.compile(r"#\s*\[\s*derive\s*\(([^)]*)\)\s*\]", re.DOTALL)
_MANUAL_ZEROIZE_ON_DROP_RE = re.compile(
    r"\bimpl(?:\s*<[^>]*>)?\s+(?:[A-Za-z0-9_]+::)*ZeroizeOnDrop\s+for\s+([A-Za-z_][A-Za-z0-9_]*)\b"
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


def _derived_traits(attr_block: str) -> set[str]:
    traits: set[str] = set()
    for m in _DERIVE_ATTR_RE.finditer(attr_block):
        for raw_item in m.group(1).split(","):
            tok = raw_item.strip()
            if tok:
                traits.add(tok.split("::")[-1].strip())
    return traits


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
    has_zeroize_clone = "ZeroizeOnDrop" in raw_code and "Clone" in raw_code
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
        manual_zod = {m.group(1) for m in _MANUAL_ZEROIZE_ON_DROP_RE.finditer(code)}
        for m in _ATTR_ITEM_RE.finditer(code):
            traits = _derived_traits(m.group(1))
            item_name = m.group(2)
            if "Clone" in traits and ("ZeroizeOnDrop" in traits or item_name in manual_zod):
                errors.append(
                    f"{loc}: non-clone-secret lint: `{item_name}` derives `Clone` while "
                    "implementing `ZeroizeOnDrop`; duplicating secret-bearing types leaks "
                    "unzeroized copies — use single ownership, borrowing, or explicit `Arc` sharing"
                )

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
    code = strip_line_comments(snapshot_read_text(api_keys))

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

    for m in _ATTR_ITEM_RE.finditer(code):
        item_name = m.group(2)
        if item_name in ("ApiKeyRecord", "VerifiedApiKey") and "Clone" in _derived_traits(m.group(1)):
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
