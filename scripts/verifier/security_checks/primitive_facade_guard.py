"""Anti-regression guard banning primitive wrapper facades and typed-error erasure (AST-backed).

Enforces three architectural invariants across `examples/` and `capstones/`:
1. No mirrored `AllowedMime` / `AllowedImageMime` enums outside `examples/media-primitives/`.
2. No bespoke `BoundedTtlStore` session maps outside `examples/session-primitives/`.
3. No `CmsError::Internal(Cow::Owned(format!(...)))` erasure of media, idempotency, or
   session primitive errors in `capstones/`, and `CmsError` must keep typed `#[from]`
   variants for `MediaValidationError`, `IdempotencyError`, and `SessionRegistryError`.
"""

from __future__ import annotations

import pathlib
from typing import List, Set

from verifier.rust_audit import audit_ast_checks_via_audit
from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

_REQUIRED_CMS_TYPED_FROM_ERRORS = (
    "MediaValidationError",
    "IdempotencyError",
    "SessionRegistryError",
)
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


def _is_test_only_path(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    if "tests" in parts or "mini-cms-tests" in parts:
        return True
    name = parts[-1] if parts else ""
    return name.endswith("_tests.rs") or name == "tests.rs"


def _verify_eddsa_signature_first(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure `verify_jwt_eddsa` verifies the Ed25519 signature before parsing/validating headers."""
    eddsa_rel = "examples/token-primitives/src/jwt/eddsa.rs"
    eddsa_path = repo_root / eddsa_rel
    if not snapshot_is_file(eddsa_path):
        return
    raw = snapshot_read_text(eddsa_path)
    states = [
        f
        for f in audit_ast_checks_via_audit(raw, ("primitive_facade",), skip_cfg_test=True)
        if f.get("kind") == "eddsa_verify_fn_state"
    ]
    if not states:
        errors.append(
            f"{eddsa_rel}:1: primitive-facade-guard lint: "
            f"`{eddsa_rel}` must define `pub fn verify_jwt_eddsa`"
        )
        return
    first = states[0]
    fn_line = int(first.get("line", 1) or 1)
    detail = str(first.get("detail", ""))
    if detail == "missing_calls":
        errors.append(
            f"{eddsa_rel}:{fn_line}: primitive-facade-guard lint: "
            "`verify_jwt_eddsa` must call `verify_eddsa_signature_only` before "
            "`ValidatedJwtHeader::validate_eddsa` (signature-first defense in depth)"
        )
    elif detail == "header_before_sig":
        errors.append(
            f"{eddsa_rel}:{fn_line}: primitive-facade-guard lint: "
            "`verify_jwt_eddsa` parses/validates the untrusted header before verifying the "
            "Ed25519 signature; call `verify_eddsa_signature_only` before "
            "`ValidatedJwtHeader::validate_eddsa`"
        )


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
            findings = audit_ast_checks_via_audit(
                snapshot_read_text(core_err_path), ("primitive_facade",), skip_cfg_test=True
            )
            present_from = {
                str(f.get("item_name", ""))
                for f in findings
                if f.get("kind") == "cms_typed_from_variant"
            }
            for err_type in _REQUIRED_CMS_TYPED_FROM_ERRORS:
                if err_type not in present_from:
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
        findings = audit_ast_checks_via_audit(
            snapshot_read_text(err_path), ("primitive_facade",), skip_cfg_test=True
        )
        if any(f.get("kind") == "cms_error_core_reexport" for f in findings):
            if not core_err_exists:
                errors.append(
                    f"{rel_err}:1: primitive-facade-guard lint: "
                    f"re-exports `mini_cms_core::error::CmsError` but `{core_err_rel}` is missing"
                )
            continue
        present_from = {
            str(f.get("item_name", ""))
            for f in findings
            if f.get("kind") == "cms_typed_from_variant"
        }
        for err_type in _REQUIRED_CMS_TYPED_FROM_ERRORS:
            if err_type not in present_from:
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
            if not any(
                tok in raw
                for tok in ("AllowedMime", "AllowedImageMime", "BoundedTtlStore", "CmsError")
            ):
                continue
            findings = audit_ast_checks_via_audit(raw, ("primitive_facade",), skip_cfg_test=True)
            for finding in findings:
                kind = finding.get("kind")
                line = int(finding.get("line", 1) or 1)
                item_name = str(finding.get("item_name", ""))
                if kind == "mirrored_mime_enum" and not rel_posix.startswith("examples/media-primitives/"):
                    errors.append(
                        f"{rel_posix}:{line}: primitive-facade-guard lint: "
                        f"mirrored `enum {item_name}` is forbidden outside "
                        "`examples/media-primitives/`; re-export `media_primitives::MediaFormat` "
                        "and `MediaPolicy` directly instead"
                    )
                elif kind == "bespoke_session_ttl" and not rel_posix.startswith("examples/session-primitives/"):
                    errors.append(
                        f"{rel_posix}:{line}: primitive-facade-guard lint: "
                        "bespoke `BoundedTtlStore` session map is forbidden outside "
                        "`examples/session-primitives/`; use "
                        "`session_primitives::BlindedSessionRegistry` instead"
                    )
                elif kind == "cms_error_erasure" and rel_posix.startswith("capstones/"):
                    errors.append(
                        f"{rel_posix}:{line}: primitive-facade-guard lint: "
                        "`CmsError::Internal(Cow::Owned(format!(...)))` must not erase "
                        "media/idempotency/session primitive errors; propagate via typed "
                        "`#[from]` variants on `CmsError` instead"
                    )

    _verify_cms_error_typed_from_variants(repo_root, errors)

    tokens_rel = "examples/level-09-crypto-pqc/src/tokens.rs"
    tokens_path = repo_root / tokens_rel
    if snapshot_is_file(tokens_path):
        findings = audit_ast_checks_via_audit(
            snapshot_read_text(tokens_path), ("primitive_facade",), skip_cfg_test=True
        )
        exported_syms: Set[str] = set()
        for finding in findings:
            kind = finding.get("kind")
            line = int(finding.get("line", 1) or 1)
            item_name = str(finding.get("item_name", ""))
            if kind == "forbidden_token_facade_fn":
                errors.append(
                    f"{tokens_rel}:{line}: primitive-facade-guard lint: "
                    f"thin HS256 wrapper `pub fn {item_name}` is forbidden in "
                    f"`{tokens_rel}`; re-export `token_primitives::sign_jwt_hs256` / "
                    "`verify_jwt_hs256` directly instead"
                )
            elif kind == "forbidden_token_error_wrapper":
                errors.append(
                    f"{tokens_rel}:{line}: primitive-facade-guard lint: "
                    "`pub enum TokenError` wrapper is forbidden in "
                    f"`{tokens_rel}`; expose `JwtError` and `PrimitiveError` directly"
                )
            elif kind == "pub_use_token_primitives_sym" and item_name:
                exported_syms.add(item_name)

        missing_reexports = [
            sym for sym in _REQUIRED_LEVEL09_TOKEN_REEXPORTS if sym not in exported_syms
        ]
        if missing_reexports:
            errors.append(
                f"{tokens_rel}:1: primitive-facade-guard lint: "
                f"`{tokens_rel}` must canonically re-export EdDSA, HS256 hook, JWT ref/URL, "
                f"and PASETO v4.public APIs via `pub use token_primitives::...` "
                f"(missing: {', '.join(missing_reexports)})"
            )

    _verify_eddsa_signature_first(repo_root, errors)
