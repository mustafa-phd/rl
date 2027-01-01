"""Anti-regression guards for Level 11 unforgeable vault handles and uniform zeroization (AST-backed)."""

from __future__ import annotations

import pathlib
from typing import List

from verifier.rust_audit import audit_ast_checks_via_audit
from verifier.snapshot import snapshot_is_file, snapshot_read_text

_VAULT_RS_REL = "examples/level-11-security/src/vault.rs"
_HSM_TRANSPORT_RS_REL = "exercises/ex-11-hardening/src/hsm_transport.rs"


def _emit_handle_and_vault_errors(
    findings: List[dict],
    rel_path: str,
    handle_name: str,
    vault_name: str,
    zeroize_struct_name: str,
    errors: List[str],
) -> None:
    has_provision = False
    first_no_provision_line: int | None = None
    for f in findings:
        kind = f.get("kind")
        line_no = int(f.get("line", 1) or 1)
        item_name = str(f.get("item_name", ""))
        if kind == "level11_handle_pub_field" and item_name == handle_name:
            errors.append(
                f"{rel_path}:{line_no}: level11-vault-guard lint: "
                f"`{handle_name}` must not expose public fields (keeps handle unforgeable)"
            )
        elif kind == "level11_handle_pub_new" and item_name == handle_name:
            errors.append(
                f"{rel_path}:{line_no}: level11-vault-guard lint: "
                f"`{handle_name}::new` must be module-private (rejects `pub fn new` / `pub const fn new`)"
            )
        elif kind == "level11_vault_has_provision" and item_name == vault_name:
            has_provision = True
        elif kind == "level11_vault_impl_no_provision" and item_name == vault_name:
            if first_no_provision_line is None:
                first_no_provision_line = line_no
        elif kind == "level11_missing_zeroize_on_drop" and item_name == zeroize_struct_name:
            errors.append(
                f"{rel_path}:{line_no}: level11-vault-guard lint: "
                f"`{zeroize_struct_name}` must derive `ZeroizeOnDrop`"
            )

    if first_no_provision_line is not None and not has_provision:
        errors.append(
            f"{rel_path}:{first_no_provision_line}: level11-vault-guard lint: "
            f"`{vault_name}` must expose `pub fn provision` to mint `{handle_name}` exclusively"
        )


def _check_example_vault_rs(repo_root: pathlib.Path, errors: List[str]) -> None:
    vault_rs = repo_root / _VAULT_RS_REL
    if not snapshot_is_file(vault_rs):
        if snapshot_is_file(repo_root / "examples" / "Cargo.toml"):
            errors.append(
                f"{_VAULT_RS_REL}:1: level11-vault-guard lint: missing `{_VAULT_RS_REL}`"
            )
        return
    findings = audit_ast_checks_via_audit(
        snapshot_read_text(vault_rs), ("level_hygiene",), skip_cfg_test=True
    )
    _emit_handle_and_vault_errors(
        findings, _VAULT_RS_REL, "VaultKeyRef", "HmacVault", "RateLimitedVault", errors
    )


def _check_exercise_hsm_transport_rs(repo_root: pathlib.Path, errors: List[str]) -> None:
    hsm_rs = repo_root / _HSM_TRANSPORT_RS_REL
    if not snapshot_is_file(hsm_rs):
        if snapshot_is_file(repo_root / "exercises" / "Cargo.toml"):
            errors.append(
                f"{_HSM_TRANSPORT_RS_REL}:1: level11-vault-guard lint: "
                f"missing `{_HSM_TRANSPORT_RS_REL}`"
            )
        return
    findings = audit_ast_checks_via_audit(
        snapshot_read_text(hsm_rs), ("level_hygiene",), skip_cfg_test=True
    )
    _emit_handle_and_vault_errors(
        findings, _HSM_TRANSPORT_RS_REL, "HsmKeyHandle", "HsmQuotaVault", "HsmQuotaVault", errors
    )
    for f in findings:
        kind = f.get("kind")
        line_no = int(f.get("line", 1) or 1)
        if kind == "level11_raw_secret_32":
            errors.append(
                f"{_HSM_TRANSPORT_RS_REL}:{line_no}: level11-vault-guard lint: "
                "`HsmQuotaVault` must not store raw `secret: [u8; 32]`; use `SecretKeyBytes<32>`"
            )
        elif kind == "level11_missing_secret_key_bytes_32":
            errors.append(
                f"{_HSM_TRANSPORT_RS_REL}:{line_no}: level11-vault-guard lint: "
                "`HsmQuotaVault` must store its secret inside `SecretKeyBytes<32>`"
            )
        elif kind == "level11_manual_drop_hsm_vault":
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
