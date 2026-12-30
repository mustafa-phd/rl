"""Anti-regression guard banning primitive wrapper facades and typed-error erasure.

Enforces three architectural invariants across `examples/` and `capstones/`:
1. No mirrored `AllowedMime` / `AllowedImageMime` enums outside `examples/media-primitives/`.
2. No bespoke `BoundedTtlStore` session maps outside `examples/session-primitives/`.
3. No `CmsError::Internal(Cow::Owned(format!(...)))` erasure of media, idempotency, or
   session primitive errors in `capstones/`, and `CmsError` must keep typed `#[from]`
   variants for `MediaValidationError`, `IdempotencyError`, and `SessionRegistryError`.
"""

from __future__ import annotations

import pathlib
import re
from typing import List, Set

from verifier.core import mask_spans, skip_balanced_delims
from verifier.rust_audit import get_rust_symbol_index, lex_rust2024_via_audit
from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .rust_scan_utils import line_number_at

_FORBIDDEN_MIME_ENUM_NAMES = frozenset({"AllowedMime", "AllowedImageMime"})
_MIRRORED_MIME_ENUM_RE = re.compile(r"\benum\s+(AllowedMime|AllowedImageMime)\b")
_BESPOKE_SESSION_TTL_FIELD_RE = re.compile(
    r"\bsessions\s*:[^,;\n]*\bBoundedTtlStore\b"
)
_BESPOKE_SESSION_TTL_TYPE_RE = re.compile(
    r"\bBoundedTtlStore\s*<[^;\n]*\b[A-Za-z0-9_]*Session[A-Za-z0-9_]*\b"
)
_SESSION_TYPE_NAME_RE = re.compile(r"\b[A-Za-z0-9_]*Session[A-Za-z0-9_]*\b")
_PRIMITIVE_ERROR_ERASURE_START_RE = re.compile(
    r"\bCmsError\s*::\s*Internal\s*\(\s*Cow\s*::\s*Owned\s*\(\s*format!\s*\("
)
_PRIMITIVE_ERROR_KEYWORD_RE = re.compile(
    r"(?:media|idempotency|session|MediaValidationError|IdempotencyError|SessionRegistryError)",
    re.IGNORECASE,
)

_REQUIRED_CMS_TYPED_FROM_VARIANTS = (
    ("MediaValidationError", re.compile(r"#\[from\]\s*MediaValidationError\b")),
    ("IdempotencyError", re.compile(r"#\[from\]\s*IdempotencyError\b")),
    ("SessionRegistryError", re.compile(r"#\[from\]\s*SessionRegistryError\b")),
)
_CMS_ERROR_CORE_REEXPORT_RE = re.compile(
    r"\bpub\s+use\s+mini_cms_core\s*::\s*error\s*::\s*(?:CmsError|\*|\{[^}]*\bCmsError\b[^}]*\})\s*;"
)

_FORBIDDEN_TOKEN_FACADE_FN_RE = re.compile(
    r"\bpub\s+fn\s+(sign_jws_hs256(?:_with_typ)?|verify_jws_hs256(?:_with_typ)?)\b"
)
_FORBIDDEN_TOKEN_ERROR_WRAPPER_RE = re.compile(r"\bpub\s+enum\s+TokenError\b")
_REQUIRED_LEVEL09_TOKEN_REEXPORTS = (
    "sign_jwt_eddsa",
    "sign_jwt_eddsa_with_kid",
    "sign_jwt_eddsa_with_header",
    "verify_jwt_eddsa",
    "verify_eddsa_signature_and_claims",
    "verify_eddsa_signature_and_claims_with_hook",
    "verify_jwt_hs256_with_claims_hook",
    "ValidatedJwtHeader",
    "JwtHeaderRef",
    "JwtClaimsRef",
    "JwtAudienceRef",
    "ValidatedAuthority",
    "HttpsUrl",
    "sign_paseto_v4_public",
    "sign_paseto_v4_public_into",
    "verify_paseto_v4_public",
    "verify_paseto_v4_public_into",
)
_PUB_USE_TOKEN_PRIMITIVES_RE = re.compile(r"\bpub\s+use\s+token_primitives\s*::")
_USE_ALIAS_RE = re.compile(r"\bas\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_VERIFY_JWT_EDDSA_FN_RE = re.compile(r"\bpub\s+fn\s+verify_jwt_eddsa\b")
_EDDSA_SIG_FIRST_CALL_RE = re.compile(r"\bverify_eddsa_signature_only\s*\(")
_EDDSA_HEADER_VALIDATE_RE = re.compile(r"\bValidatedJwtHeader\s*::\s*validate_eddsa\s*\(")


def _split_top_level_commas(text: str) -> List[str]:
    """Split `text` on commas outside nested `{...}` groups."""
    parts: List[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(text):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(text[start:idx])
            start = idx + 1
    parts.append(text[start:])
    return parts


def _extract_use_tree_symbols(tree: str, out: Set[str]) -> None:
    """Recursively collect exported symbol names from a Rust `use` tree suffix."""
    for item in _split_top_level_commas(tree):
        cleaned = item.strip()
        if not cleaned or cleaned in ("self", "*"):
            continue
        brace_pos = cleaned.find("{")
        if brace_pos != -1:
            close_pos = cleaned.rfind("}")
            if close_pos > brace_pos:
                _extract_use_tree_symbols(cleaned[brace_pos + 1 : close_pos], out)
            continue
        alias_match = _USE_ALIAS_RE.search(cleaned)
        if alias_match:
            out.add(alias_match.group(1))
            continue
        leaf = cleaned.split("::")[-1].strip()
        if leaf.isidentifier() and leaf not in ("self", "_"):
            out.add(leaf)


def _collect_pub_use_token_primitives_symbols(masked: str) -> Set[str]:
    """Collect symbols canonically re-exported via `pub use token_primitives::...;`."""
    exported: Set[str] = set()
    n = len(masked)
    for match in _PUB_USE_TOKEN_PRIMITIVES_RE.finditer(masked):
        pos = match.end()
        depth = 0
        semi_pos = -1
        while pos < n:
            ch = masked[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
            elif ch == ";" and depth == 0:
                semi_pos = pos
                break
            pos += 1
        if semi_pos != -1:
            _extract_use_tree_symbols(masked[match.end() : semi_pos], exported)
    return exported


def _verify_eddsa_signature_first(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure `verify_jwt_eddsa` verifies the Ed25519 signature before parsing/validating headers."""
    eddsa_rel = "examples/token-primitives/src/jwt/eddsa.rs"
    eddsa_path = repo_root / eddsa_rel
    if not snapshot_is_file(eddsa_path):
        return
    eddsa_code = lex_rust2024_via_audit(snapshot_read_text(eddsa_path)).masked_code
    fn_match = _VERIFY_JWT_EDDSA_FN_RE.search(eddsa_code)
    if fn_match is None:
        errors.append(
            f"{eddsa_rel}:1: primitive-facade-guard lint: "
            f"`{eddsa_rel}` must define `pub fn verify_jwt_eddsa`"
        )
        return
    brace_pos = eddsa_code.find("{", fn_match.end())
    if brace_pos == -1:
        return
    body_end = skip_balanced_delims(eddsa_code, brace_pos, "{", "}")
    body = eddsa_code[brace_pos:body_end] if body_end is not None else eddsa_code[brace_pos:]
    sig_match = _EDDSA_SIG_FIRST_CALL_RE.search(body)
    hdr_match = _EDDSA_HEADER_VALIDATE_RE.search(body)
    fn_line = line_number_at(eddsa_code, fn_match.start())
    if sig_match is None or hdr_match is None:
        errors.append(
            f"{eddsa_rel}:{fn_line}: primitive-facade-guard lint: "
            "`verify_jwt_eddsa` must call `verify_eddsa_signature_only` before "
            "`ValidatedJwtHeader::validate_eddsa` (signature-first defense in depth)"
        )
    elif hdr_match.start() < sig_match.start():
        errors.append(
            f"{eddsa_rel}:{fn_line}: primitive-facade-guard lint: "
            "`verify_jwt_eddsa` parses/validates the untrusted header before verifying the "
            "Ed25519 signature; call `verify_eddsa_signature_only` before "
            "`ValidatedJwtHeader::validate_eddsa`"
        )


def _is_test_only_path(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    if "tests" in parts or "mini-cms-tests" in parts:
        return True
    name = parts[-1] if parts else ""
    return name.endswith("_tests.rs") or name == "tests.rs"


def _find_multiline_primitive_error_erasures(raw: str, masked: str, comment_spans: object) -> List[int]:
    """Return 1-based line numbers of `CmsError::Internal(Cow::Owned(format!(...)))` erasing primitive errors."""
    no_comments = mask_spans(raw, ((s.start, s.end) for s in comment_spans))  # type: ignore[attr-defined]
    lines: List[int] = []
    for match in _PRIMITIVE_ERROR_ERASURE_START_RE.finditer(masked):
        open_paren = match.end() - 1
        close_after = skip_balanced_delims(masked, open_paren, "(", ")")
        call_slice = no_comments[open_paren:close_after] if close_after is not None else no_comments[open_paren:]
        if _PRIMITIVE_ERROR_KEYWORD_RE.search(call_slice):
            lines.append(line_number_at(masked, match.start()))
    return lines


def _verify_cms_error_typed_from_variants(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify `CmsError` retains typed `#[from]` variants across core/starter/reference."""
    full_workspace = snapshot_is_file(repo_root / "capstones" / "Cargo.toml") or snapshot_is_file(
        repo_root / "examples" / "Cargo.toml"
    )
    core_err_rel = "capstones/mini-cms-core/src/error.rs"
    core_err_path = repo_root / core_err_rel
    core_crate_present = (
        snapshot_is_file(repo_root / "capstones" / "mini-cms-core" / "Cargo.toml")
        or snapshot_is_file(core_err_path)
        or snapshot_is_file(repo_root / "capstones" / "Cargo.toml")
    )
    core_err_exists = snapshot_is_file(core_err_path)
    if core_crate_present:
        if not core_err_exists:
            errors.append(
                f"{core_err_rel}:1: primitive-facade-guard lint: "
                f"required capstone core error file `{core_err_rel}` is missing or renamed"
            )
        else:
            core_err_code = lex_rust2024_via_audit(snapshot_read_text(core_err_path)).masked_code
            for err_type, variant_re in _REQUIRED_CMS_TYPED_FROM_VARIANTS:
                if not variant_re.search(core_err_code):
                    errors.append(
                        f"{core_err_rel}:1: primitive-facade-guard lint: "
                        f"`CmsError` must retain a typed `#[from] {err_type}` variant "
                        "instead of erasing primitive errors into `CmsError::Internal`"
                    )

    for rel_err in (
        "capstones/mini-cms/src/error.rs",
        "capstones/mini-cms-reference/src/error.rs",
    ):
        err_path = repo_root / rel_err
        crate_dir = repo_root / pathlib.Path(rel_err).parts[0] / pathlib.Path(rel_err).parts[1]
        if not snapshot_is_file(err_path):
            if full_workspace or snapshot_is_file(crate_dir / "Cargo.toml"):
                errors.append(
                    f"{rel_err}:1: primitive-facade-guard lint: "
                    f"required capstone error file `{rel_err}` is missing or renamed"
                )
            continue
        err_code = lex_rust2024_via_audit(snapshot_read_text(err_path)).masked_code
        if _CMS_ERROR_CORE_REEXPORT_RE.search(err_code):
            if not core_err_exists:
                errors.append(
                    f"{rel_err}:1: primitive-facade-guard lint: "
                    f"re-exports `mini_cms_core::error::CmsError` but `{core_err_rel}` is missing"
                )
            continue
        for err_type, variant_re in _REQUIRED_CMS_TYPED_FROM_VARIANTS:
            if not variant_re.search(err_code):
                errors.append(
                    f"{rel_err}:1: primitive-facade-guard lint: "
                    f"`CmsError` must retain a typed `#[from] {err_type}` variant "
                    "instead of erasing primitive errors into `CmsError::Internal`"
                )


def verify_primitive_facade_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Scan `examples/` and `capstones/` to prevent re-introducing primitive wrapper facades."""
    scan_roots = (repo_root / "examples", repo_root / "capstones")
    for root in scan_roots:
        if not snapshot_is_dir(root):
            continue
        for rs_file in snapshot_iter_rs_files(root):
            rel_posix = snapshot_rel_posix(rs_file, repo_root)
            if _is_test_only_path(rel_posix):
                continue
            raw = snapshot_read_text(rs_file)
            lex = lex_rust2024_via_audit(raw)
            masked = lex.masked_code
            sym_idx = get_rust_symbol_index(raw)

            # 1) Ban mirrored AllowedMime / AllowedImageMime enums outside media-primitives.
            if not rel_posix.startswith("examples/media-primitives/"):
                if sym_idx.parse_ok:
                    for enum_sym in sym_idx.enums:
                        if not enum_sym.in_cfg_test and enum_sym.name in _FORBIDDEN_MIME_ENUM_NAMES:
                            errors.append(
                                f"{rel_posix}:{enum_sym.start_line}: primitive-facade-guard lint: "
                                f"mirrored `enum {enum_sym.name}` is forbidden outside "
                                "`examples/media-primitives/`; re-export `media_primitives::MediaFormat` "
                                "and `MediaPolicy` directly instead"
                            )
                else:
                    for match in _MIRRORED_MIME_ENUM_RE.finditer(masked):
                        line = line_number_at(masked, match.start())
                        errors.append(
                            f"{rel_posix}:{line}: primitive-facade-guard lint: "
                            f"mirrored `enum {match.group(1)}` is forbidden outside "
                            "`examples/media-primitives/`; re-export `media_primitives::MediaFormat` "
                            "and `MediaPolicy` directly instead"
                        )

            # 2) Ban bespoke BoundedTtlStore session maps outside session-primitives.
            if not rel_posix.startswith("examples/session-primitives/"):
                if sym_idx.parse_ok:
                    for st in sym_idx.structs:
                        if st.in_cfg_test:
                            continue
                        for field in st.fields:
                            if "BoundedTtlStore" not in field.ty:
                                continue
                            if field.name == "sessions" or _SESSION_TYPE_NAME_RE.search(field.ty):
                                errors.append(
                                    f"{rel_posix}:{st.start_line}: primitive-facade-guard lint: "
                                    "bespoke `BoundedTtlStore` session map is forbidden outside "
                                    "`examples/session-primitives/`; use "
                                    "`session_primitives::BlindedSessionRegistry` instead"
                                )
                else:
                    for pattern in (_BESPOKE_SESSION_TTL_FIELD_RE, _BESPOKE_SESSION_TTL_TYPE_RE):
                        for match in pattern.finditer(masked):
                            line = line_number_at(masked, match.start())
                            errors.append(
                                f"{rel_posix}:{line}: primitive-facade-guard lint: "
                                "bespoke `BoundedTtlStore` session map is forbidden outside "
                                "`examples/session-primitives/`; use "
                                "`session_primitives::BlindedSessionRegistry` instead"
                            )

            # 3) Ban CmsError::Internal(Cow::Owned(format!(...))) erasure of primitive errors.
            if rel_posix.startswith("capstones/") and "CmsError" in masked:
                for line in _find_multiline_primitive_error_erasures(raw, masked, lex.comment_spans):
                    errors.append(
                        f"{rel_posix}:{line}: primitive-facade-guard lint: "
                        "`CmsError::Internal(Cow::Owned(format!(...)))` must not erase "
                        "media/idempotency/session primitive errors; propagate via typed "
                        "`#[from]` variants on `CmsError` instead"
                    )

    _verify_cms_error_typed_from_variants(repo_root, errors)

    # 4) Ban thin HS256 wrapper facades and enforce canonical EdDSA + PASETO v4.public re-exports
    #    in `examples/level-09-crypto-pqc/src/tokens.rs`.
    tokens_rel = "examples/level-09-crypto-pqc/src/tokens.rs"
    tokens_path = repo_root / tokens_rel
    if snapshot_is_file(tokens_path):
        tokens_code = lex_rust2024_via_audit(snapshot_read_text(tokens_path)).masked_code
        for match in _FORBIDDEN_TOKEN_FACADE_FN_RE.finditer(tokens_code):
            line = line_number_at(tokens_code, match.start())
            errors.append(
                f"{tokens_rel}:{line}: primitive-facade-guard lint: "
                f"thin HS256 wrapper `pub fn {match.group(1)}` is forbidden in "
                f"`{tokens_rel}`; re-export `token_primitives::sign_jwt_hs256` / "
                "`verify_jwt_hs256` directly instead"
            )
        for match in _FORBIDDEN_TOKEN_ERROR_WRAPPER_RE.finditer(tokens_code):
            line = line_number_at(tokens_code, match.start())
            errors.append(
                f"{tokens_rel}:{line}: primitive-facade-guard lint: "
                "`pub enum TokenError` wrapper is forbidden in "
                f"`{tokens_rel}`; expose `JwtError` and `PrimitiveError` directly"
            )
        exported_syms = _collect_pub_use_token_primitives_symbols(tokens_code)
        missing_reexports = [
            sym
            for sym in _REQUIRED_LEVEL09_TOKEN_REEXPORTS
            if sym not in exported_syms
        ]
        if missing_reexports:
            errors.append(
                f"{tokens_rel}:1: primitive-facade-guard lint: "
                f"`{tokens_rel}` must canonically re-export EdDSA, HS256 hook, JWT ref/URL, "
                f"and PASETO v4.public APIs via `pub use token_primitives::...` "
                f"(missing: {', '.join(missing_reexports)})"
            )

    _verify_eddsa_signature_first(repo_root, errors)
