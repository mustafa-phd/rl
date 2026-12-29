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
from typing import List

from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

_MIRRORED_MIME_ENUM_RE = re.compile(r"\benum\s+(AllowedMime|AllowedImageMime)\b")
_BESPOKE_SESSION_TTL_FIELD_RE = re.compile(
    r"\bsessions\s*:[^,;\n]*\bBoundedTtlStore\b"
)
_BESPOKE_SESSION_TTL_TYPE_RE = re.compile(
    r"\bBoundedTtlStore\s*<[^;\n]*\b[A-Za-z0-9_]*Session[A-Za-z0-9_]*\b"
)
_PRIMITIVE_ERROR_ERASURE_RE = re.compile(
    r"CmsError::Internal\s*\(\s*Cow::Owned\s*\(\s*format!\s*\([^;\n]*"
    r"(?:media|idempotency|session|MediaValidationError|IdempotencyError|SessionRegistryError)",
    re.IGNORECASE,
)

_REQUIRED_CMS_TYPED_FROM_VARIANTS = (
    ("MediaValidationError", re.compile(r"#\[from\]\s*MediaValidationError\b")),
    ("IdempotencyError", re.compile(r"#\[from\]\s*IdempotencyError\b")),
    ("SessionRegistryError", re.compile(r"#\[from\]\s*SessionRegistryError\b")),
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
    "ValidatedJwtHeader",
    "sign_paseto_v4_public",
    "sign_paseto_v4_public_into",
    "verify_paseto_v4_public",
    "verify_paseto_v4_public_into",
)


def _strip_line_comments(text: str) -> str:
    return "\n".join(line.split("//", 1)[0] for line in text.splitlines())


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _is_test_only_path(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    if "tests" in parts or "mini-cms-tests" in parts:
        return True
    name = parts[-1] if parts else ""
    return name.endswith("_tests.rs") or name == "tests.rs"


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
            code = _strip_line_comments(raw)

            # 1) Ban mirrored AllowedMime / AllowedImageMime enums outside media-primitives.
            if not rel_posix.startswith("examples/media-primitives/"):
                for match in _MIRRORED_MIME_ENUM_RE.finditer(code):
                    line = _line_number_at(code, match.start())
                    errors.append(
                        f"{rel_posix}:{line}: primitive-facade-guard lint: "
                        f"mirrored `enum {match.group(1)}` is forbidden outside "
                        "`examples/media-primitives/`; re-export `media_primitives::MediaFormat` "
                        "and `MediaPolicy` directly instead"
                    )

            # 2) Ban bespoke BoundedTtlStore session maps outside session-primitives.
            if not rel_posix.startswith("examples/session-primitives/"):
                for pattern in (_BESPOKE_SESSION_TTL_FIELD_RE, _BESPOKE_SESSION_TTL_TYPE_RE):
                    for match in pattern.finditer(code):
                        line = _line_number_at(code, match.start())
                        errors.append(
                            f"{rel_posix}:{line}: primitive-facade-guard lint: "
                            "bespoke `BoundedTtlStore` session map is forbidden outside "
                            "`examples/session-primitives/`; use "
                            "`session_primitives::BlindedSessionRegistry` instead"
                        )

            # 3) Ban CmsError::Internal(Cow::Owned(format!(...))) erasure of primitive errors.
            if rel_posix.startswith("capstones/"):
                for match in _PRIMITIVE_ERROR_ERASURE_RE.finditer(code):
                    line = _line_number_at(code, match.start())
                    errors.append(
                        f"{rel_posix}:{line}: primitive-facade-guard lint: "
                        "`CmsError::Internal(Cow::Owned(format!(...)))` must not erase "
                        "media/idempotency/session primitive errors; propagate via typed "
                        "`#[from]` variants on `CmsError` instead"
                    )

    # Verify both mini-cms starter and reference retain typed #[from] variants on CmsError.
    for rel_err in (
        "capstones/mini-cms/src/error.rs",
        "capstones/mini-cms-reference/src/error.rs",
    ):
        err_path = repo_root / rel_err
        if not snapshot_is_file(err_path):
            continue
        err_code = _strip_line_comments(snapshot_read_text(err_path))
        for err_type, variant_re in _REQUIRED_CMS_TYPED_FROM_VARIANTS:
            if not variant_re.search(err_code):
                errors.append(
                    f"{rel_err}:1: primitive-facade-guard lint: "
                    f"`CmsError` must retain a typed `#[from] {err_type}` variant "
                    "instead of erasing primitive errors into `CmsError::Internal`"
                )

    # 4) Ban thin HS256 wrapper facades and enforce canonical EdDSA + PASETO v4.public re-exports
    #    in `examples/level-09-crypto-pqc/src/tokens.rs`.
    tokens_rel = "examples/level-09-crypto-pqc/src/tokens.rs"
    tokens_path = repo_root / tokens_rel
    if snapshot_is_file(tokens_path):
        tokens_code = _strip_line_comments(snapshot_read_text(tokens_path))
        for match in _FORBIDDEN_TOKEN_FACADE_FN_RE.finditer(tokens_code):
            line = _line_number_at(tokens_code, match.start())
            errors.append(
                f"{tokens_rel}:{line}: primitive-facade-guard lint: "
                f"thin HS256 wrapper `pub fn {match.group(1)}` is forbidden in "
                f"`{tokens_rel}`; re-export `token_primitives::sign_jwt_hs256` / "
                "`verify_jwt_hs256` directly instead"
            )
        for match in _FORBIDDEN_TOKEN_ERROR_WRAPPER_RE.finditer(tokens_code):
            line = _line_number_at(tokens_code, match.start())
            errors.append(
                f"{tokens_rel}:{line}: primitive-facade-guard lint: "
                "`pub enum TokenError` wrapper is forbidden in "
                f"`{tokens_rel}`; expose `JwtError` and `PrimitiveError` directly"
            )
        missing_reexports = [
            sym
            for sym in _REQUIRED_LEVEL09_TOKEN_REEXPORTS
            if not re.search(rf"\b{re.escape(sym)}\b", tokens_code)
        ]
        if missing_reexports:
            errors.append(
                f"{tokens_rel}:1: primitive-facade-guard lint: "
                f"`{tokens_rel}` must canonically re-export EdDSA and PASETO v4.public "
                f"APIs from `token_primitives` (missing: {', '.join(missing_reexports)})"
            )
