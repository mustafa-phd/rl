"""Anti-regression guards for Level 11 unforgeable vault handles and uniform zeroization.

Enforces:
1. `VaultKeyRef` (`examples/level-11-security/src/vault.rs`) and `HsmKeyHandle`
   (`exercises/ex-11-hardening/src/hsm_transport.rs`) must NOT expose any public
   constructor (`pub fn new`, `pub const fn new`, or `pub(...) fn new`) or any
   public struct fields.
2. `HmacVault` and `HsmQuotaVault` must expose `pub fn provision` (or `pub const fn provision`)
   to mint `(Vault, Handle)` pairs exclusively inside their modules.
3. `RateLimitedVault` (`vault.rs`) and `HsmQuotaVault` (`hsm_transport.rs`) must derive
   `ZeroizeOnDrop`.
4. `HsmQuotaVault` must store `SecretKeyBytes<32>` (rejecting raw `secret: [u8; 32]`
   and manual `impl Drop for HsmQuotaVault`).
"""

from __future__ import annotations

import pathlib
import re
from typing import List, Tuple

from verifier.rust_audit import extract_brace_body
from verifier.snapshot import snapshot_is_file, snapshot_read_text

from .rust_scan_utils import line_number_at, strip_comments_and_cfg_test

_VAULT_RS_REL = "examples/level-11-security/src/vault.rs"
_HSM_TRANSPORT_RS_REL = "exercises/ex-11-hardening/src/hsm_transport.rs"

_PUB_NEW_FN_RE = re.compile(
    r"\bpub(?:\s*\([^)]*\))?\s+(?:const\s+)?fn\s+new\b"
)
_PUB_FIELD_RE = re.compile(r"\bpub(?:\s*\([^)]*\))?\s+[A-Za-z_][A-Za-z0-9_]*\s*:")
_PUB_PROVISION_FN_RE = re.compile(r"\bpub\s+(?:const\s+)?fn\s+provision\b")
_RAW_SECRET_32_FIELD_RE = re.compile(r"\bsecret\s*:\s*\[\s*u8\s*;\s*32\s*\]")
_SECRET_KEY_BYTES_32_RE = re.compile(r"\bSecretKeyBytes\s*<\s*32\s*>")
_MANUAL_DROP_HSM_VAULT_RE = re.compile(
    r"\bimpl\b[^{]*\bDrop\s+for\s+HsmQuotaVault\b[^{]*\{"
)
_DERIVE_ZEROIZE_ON_DROP_RE = re.compile(
    r"#\s*\[\s*derive\s*\([^)]*\bZeroizeOnDrop\b[^)]*\)\s*\]"
)


def _iter_impl_bodies(prod_code: str, type_name: str) -> List[Tuple[int, str]]:
    pattern = re.compile(rf"\bimpl\b[^{{]*\b{re.escape(type_name)}\b\s*\{{")
    results: List[Tuple[int, str]] = []
    for match in pattern.finditer(prod_code):
        brace_pos = match.end() - 1
        body = extract_brace_body(prod_code, brace_pos)
        if body is not None:
            results.append((brace_pos, body))
    return results


def _find_struct_match(prod_code: str, struct_name: str) -> re.Match[str] | None:
    pattern = re.compile(rf"\bpub\s+struct\s+{re.escape(struct_name)}\b\s*\{{")
    return pattern.search(prod_code)


def _preceding_attr_block(prod_code: str, item_start: int) -> str:
    """Return contiguous `#[...]` attribute text immediately preceding `item_start`."""
    prefix = prod_code[:item_start]
    lines = prefix.splitlines()
    attr_lines: List[str] = []
    in_attr = False
    for raw_line in reversed(lines):
        stripped = raw_line.strip()
        if not stripped:
            if attr_lines:
                continue
            continue
        if stripped.startswith("#[") or in_attr:
            attr_lines.append(stripped)
            if stripped.startswith("#["):
                in_attr = False
            else:
                in_attr = True
            continue
        if stripped.endswith("]") and "#[" in stripped:
            attr_lines.append(stripped)
            continue
        break
    attr_lines.reverse()
    return "\n".join(attr_lines)


def _check_unforgeable_handle(
    prod_code: str,
    rel_path: str,
    handle_name: str,
    vault_name: str,
    errors: List[str],
) -> None:
    struct_match = _find_struct_match(prod_code, handle_name)
    if struct_match is not None:
        brace_pos = struct_match.end() - 1
        body = extract_brace_body(prod_code, brace_pos) or ""
        pub_field = _PUB_FIELD_RE.search(body)
        if pub_field is not None:
            line_no = line_number_at(prod_code, brace_pos + pub_field.start())
            errors.append(
                f"{rel_path}:{line_no}: level11-vault-guard lint: "
                f"`{handle_name}` must not expose public fields (keeps handle unforgeable)"
            )

    for brace_pos, impl_body in _iter_impl_bodies(prod_code, handle_name):
        pub_new = _PUB_NEW_FN_RE.search(impl_body)
        if pub_new is not None:
            line_no = line_number_at(prod_code, brace_pos + pub_new.start())
            errors.append(
                f"{rel_path}:{line_no}: level11-vault-guard lint: "
                f"`{handle_name}::new` must be module-private (rejects `pub fn new` / `pub const fn new`)"
            )

    vault_impls = _iter_impl_bodies(prod_code, vault_name)
    if vault_impls and not any(_PUB_PROVISION_FN_RE.search(body) for _, body in vault_impls):
        line_no = line_number_at(prod_code, vault_impls[0][0])
        errors.append(
            f"{rel_path}:{line_no}: level11-vault-guard lint: "
            f"`{vault_name}` must expose `pub fn provision` to mint `{handle_name}` exclusively"
        )


def _check_derives_zeroize_on_drop(
    prod_code: str,
    rel_path: str,
    struct_name: str,
    errors: List[str],
) -> re.Match[str] | None:
    struct_match = _find_struct_match(prod_code, struct_name)
    if struct_match is None:
        return None
    attrs = _preceding_attr_block(prod_code, struct_match.start())
    if not _DERIVE_ZEROIZE_ON_DROP_RE.search(attrs):
        line_no = line_number_at(prod_code, struct_match.start())
        errors.append(
            f"{rel_path}:{line_no}: level11-vault-guard lint: "
            f"`{struct_name}` must derive `ZeroizeOnDrop`"
        )
    return struct_match


def _check_example_vault_rs(repo_root: pathlib.Path, errors: List[str]) -> None:
    vault_rs = repo_root / _VAULT_RS_REL
    if not snapshot_is_file(vault_rs):
        if snapshot_is_file(repo_root / "examples" / "Cargo.toml"):
            errors.append(
                f"{_VAULT_RS_REL}:1: level11-vault-guard lint: missing `{_VAULT_RS_REL}`"
            )
        return
    prod_code = strip_comments_and_cfg_test(snapshot_read_text(vault_rs))
    _check_unforgeable_handle(prod_code, _VAULT_RS_REL, "VaultKeyRef", "HmacVault", errors)
    _check_derives_zeroize_on_drop(prod_code, _VAULT_RS_REL, "RateLimitedVault", errors)


def _check_exercise_hsm_transport_rs(repo_root: pathlib.Path, errors: List[str]) -> None:
    hsm_rs = repo_root / _HSM_TRANSPORT_RS_REL
    if not snapshot_is_file(hsm_rs):
        if snapshot_is_file(repo_root / "exercises" / "Cargo.toml"):
            errors.append(
                f"{_HSM_TRANSPORT_RS_REL}:1: level11-vault-guard lint: "
                f"missing `{_HSM_TRANSPORT_RS_REL}`"
            )
        return
    prod_code = strip_comments_and_cfg_test(snapshot_read_text(hsm_rs))
    _check_unforgeable_handle(
        prod_code, _HSM_TRANSPORT_RS_REL, "HsmKeyHandle", "HsmQuotaVault", errors
    )
    struct_match = _check_derives_zeroize_on_drop(
        prod_code, _HSM_TRANSPORT_RS_REL, "HsmQuotaVault", errors
    )
    if struct_match is not None:
        brace_pos = struct_match.end() - 1
        body = extract_brace_body(prod_code, brace_pos) or ""
        raw_match = _RAW_SECRET_32_FIELD_RE.search(body)
        if raw_match is not None:
            line_no = line_number_at(prod_code, brace_pos + raw_match.start())
            errors.append(
                f"{_HSM_TRANSPORT_RS_REL}:{line_no}: level11-vault-guard lint: "
                "`HsmQuotaVault` must not store raw `secret: [u8; 32]`; use `SecretKeyBytes<32>`"
            )
        if not _SECRET_KEY_BYTES_32_RE.search(body):
            line_no = line_number_at(prod_code, struct_match.start())
            errors.append(
                f"{_HSM_TRANSPORT_RS_REL}:{line_no}: level11-vault-guard lint: "
                "`HsmQuotaVault` must store its secret inside `SecretKeyBytes<32>`"
            )

    manual_drop = _MANUAL_DROP_HSM_VAULT_RE.search(prod_code)
    if manual_drop is not None:
        line_no = line_number_at(prod_code, manual_drop.start())
        errors.append(
            f"{_HSM_TRANSPORT_RS_REL}:{line_no}: level11-vault-guard lint: "
            "`HsmQuotaVault` must rely on `#[derive(ZeroizeOnDrop)]` with `SecretKeyBytes<32>` "
            "instead of a manual `impl Drop`"
        )


def verify_level11_vault_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Level 11 unforgeable vault handles and uniform `ZeroizeOnDrop` hygiene."""
    _check_example_vault_rs(repo_root, errors)
    _check_exercise_hsm_transport_rs(repo_root, errors)
