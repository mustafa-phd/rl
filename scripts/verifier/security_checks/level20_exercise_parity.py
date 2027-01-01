"""AST-backed anti-regression security parity guards for `exercises/ex-20-network-edge`:
1. `zero_trust_security.rs`: forbid any raw `bool` field in `EgressRule` and raw `bool`
   parameters/return types on `evaluate_stateful_egress`; require `FirewallAction`,
   `ConntrackPresence`, and `TcpHandshakeFlags`.
2. `tls_pqc_tunnels.rs`: forbid raw `bool` parameters on `check_tls13_downgrade_sentinel`;
   require `TlsVersion`, `constant_time_eq`, sealed `TlsHandshakeState: sealed::Sealed`,
   and private `!Copy`/`!Clone` `TlsHandshakeWitness`.
3. `cloud_primitives.rs`: forbid unauthenticated `Result<(), CloudDrillError>` on
   `check_s3_presigned_scope`; require `const MAX_SIGV4_EXPIRES_SECS`, `content_sha256`
   struct field, `S3PresignSigner` wrapping `DomainHmacVerifier`, sealed
   `S3PresignedState: sealed::Sealed`, and private `!Copy`/`!Clone` `S3PresignedWitness`.
4. `milestone.rs`: require typed `TlsVersion` on `EdgeIngressRequest` and forbid raw `bool`
   fields outside the explicit non-TLS flags (`peer_address_validated`, `is_private`).
"""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional, Set

from verifier.core.rust_text_helpers import has_copy_or_clone, has_public_fields
from verifier.rust_audit import (
    get_rust_symbol_index,
    lex_rust2024_via_audit,
    strip_cfg_test_via_audit,
)
from verifier.snapshot import get_active_snapshot, snapshot_is_file, snapshot_read_text, snapshot_rel_posix

__all__ = ["verify_level20_exercise_security_parity"]

_BOOL_TYPE_RE = re.compile(r"(?:^|[^A-Za-z0-9_])bool(?:$|[^A-Za-z0-9_])")
_SEALED_SUPERTRAIT_RE = re.compile(
    r"(?::|where\s+Self\s*:)[^{;]*\bsealed\s*::\s*Sealed\b",
    re.S,
)
_CONST_TIME_EQ_IDENT_RE = re.compile(r"\bconstant_time_eq\b")
_DOMAIN_HMAC_VERIFIER_RE = re.compile(r"\bDomainHmacVerifier\b")
_TLS_VERSION_RE = re.compile(r"\bTlsVersion\b")
_UNIT_RESULT_RE = re.compile(r"Result\s*<\s*\(\s*\)")
_ALLOWED_MILESTONE_BOOL_FIELDS: frozenset[str] = frozenset(
    {"peer_address_validated", "is_private"}
)


def _find_struct(sym_idx: object, name: str) -> Optional[object]:
    for s in sym_idx.structs:  # type: ignore[attr-defined]
        if s.name == name and not s.in_cfg_test:
            return s
    return None


def _find_fn(sym_idx: object, name: str) -> Optional[object]:
    for fn in sym_idx.functions:  # type: ignore[attr-defined]
        if fn.name == name and not fn.in_cfg_test:
            return fn
    return None


def _has_pub_enum(sym_idx: object, name: str) -> bool:
    return any(
        e.name == name and e.visibility == "pub" and not e.in_cfg_test
        for e in sym_idx.enums  # type: ignore[attr-defined]
    )


def _has_sealed_trait(sym_idx: object, masked_raw: str, trait_name: str) -> bool:
    has_private_sealed_mod = any(
        m.name == "sealed" and m.visibility == "private" and not m.in_cfg_test
        for m in sym_idx.mods  # type: ignore[attr-defined]
    )
    has_sealed_super = any(
        t.name == "Sealed" and t.visibility == "pub" and not t.in_cfg_test
        for t in sym_idx.traits  # type: ignore[attr-defined]
    )
    if not (has_private_sealed_mod and has_sealed_super):
        return False
    masked_lines = masked_raw.splitlines(keepends=True)
    for tr in sym_idx.traits:  # type: ignore[attr-defined]
        if tr.name != trait_name or tr.visibility != "pub" or tr.in_cfg_test:
            continue
        trait_slice = "".join(
            masked_lines[max(0, tr.start_line - 1) : min(len(masked_lines), tr.end_line)]
        )
        header = trait_slice.split("{", 1)[0].split(";", 1)[0]
        if _SEALED_SUPERTRAIT_RE.search(header):
            return True
    return False


def _check_zero_trust_drill(ex20_src: pathlib.Path, repo_root: pathlib.Path, errors: List[str]) -> None:
    target = ex20_src / "zero_trust_security.rs"
    if not snapshot_is_file(target):
        return
    snap = get_active_snapshot(repo_root)
    rel = snap.rel_posix(target) if snap is not None else snapshot_rel_posix(target, repo_root)
    sym_idx = get_rust_symbol_index(target)

    egress_struct = _find_struct(sym_idx, "EgressRule")
    if egress_struct is None:
        errors.append(
            f"{rel}: level20-security-parity lint: missing required struct `EgressRule`"
        )
    else:
        for field in egress_struct.fields:  # type: ignore[attr-defined]
            if _BOOL_TYPE_RE.search(field.ty):
                fname = field.name or "_"
                errors.append(
                    f"{rel}: level20-security-parity lint: `EgressRule` must not expose raw "
                    f"`{fname}: {field.ty}`; use typed `FirewallAction`"
                )
    for req_enum in ("FirewallAction", "ConntrackPresence", "TcpHandshakeFlags"):
        if not _has_pub_enum(sym_idx, req_enum):
            errors.append(
                f"{rel}: level20-security-parity lint: missing required typed firewall enum `{req_enum}`"
            )

    fn_sym = _find_fn(sym_idx, "evaluate_stateful_egress")
    if fn_sym is None:
        errors.append(
            f"{rel}: level20-security-parity lint: missing required function `evaluate_stateful_egress`"
        )
    else:
        param_types = fn_sym.param_types  # type: ignore[attr-defined]
        ret_ty = fn_sym.return_type or ""  # type: ignore[attr-defined]
        if any(_BOOL_TYPE_RE.search(pt) for pt in param_types) or _BOOL_TYPE_RE.search(ret_ty):
            errors.append(
                f"{rel}: level20-security-parity lint: `evaluate_stateful_egress` must not accept or "
                "return raw `bool`; use `ConntrackPresence`, `TcpHandshakeFlags`, and `FirewallAction`"
            )
        joined_params = " ".join(param_types)
        if (
            "ConntrackPresence" not in joined_params
            or "TcpHandshakeFlags" not in joined_params
            or "FirewallAction" not in ret_ty
        ):
            errors.append(
                f"{rel}: level20-security-parity lint: `evaluate_stateful_egress` must use "
                "`ConntrackPresence`, `TcpHandshakeFlags`, and return `FirewallAction`"
            )


def _check_tls_drill(ex20_src: pathlib.Path, repo_root: pathlib.Path, errors: List[str]) -> None:
    target = ex20_src / "tls_pqc_tunnels.rs"
    if not snapshot_is_file(target):
        return
    snap = get_active_snapshot(repo_root)
    rel = snap.rel_posix(target) if snap is not None else snapshot_rel_posix(target, repo_root)
    raw = snapshot_read_text(target)
    masked_raw = lex_rust2024_via_audit(raw).masked_code
    masked_prod = lex_rust2024_via_audit(strip_cfg_test_via_audit(raw)).masked_code
    sym_idx = get_rust_symbol_index(target)

    if not _has_pub_enum(sym_idx, "TlsVersion"):
        errors.append(
            f"{rel}: level20-security-parity lint: missing required typed `TlsVersion` enum"
        )
    if not _has_sealed_trait(sym_idx, masked_raw, "TlsHandshakeState"):
        errors.append(
            f"{rel}: level20-security-parity lint: missing sealed `TlsHandshakeState: sealed::Sealed` trait (`mod sealed`)"
        )
    if not _CONST_TIME_EQ_IDENT_RE.search(masked_prod):
        errors.append(
            f"{rel}: level20-security-parity lint: `tls_pqc_tunnels.rs` must reference "
            "`secret_primitives::constant_time_eq` for downgrade sentinel comparison"
        )
    if _find_struct(sym_idx, "TlsHandshakeWitness") is None:
        errors.append(
            f"{rel}: level20-security-parity lint: missing required witness struct `TlsHandshakeWitness`"
        )
    if has_public_fields(sym_idx, "TlsHandshakeWitness"):
        errors.append(
            f"{rel}: level20-security-parity lint: `TlsHandshakeWitness` must keep all fields private"
        )
    if has_copy_or_clone(masked_prod, sym_idx, "TlsHandshakeWitness"):
        errors.append(
            f"{rel}: level20-security-parity lint: affine `TlsHandshakeWitness` must not derive/impl `Copy` or `Clone`"
        )

    fn_sym = _find_fn(sym_idx, "check_tls13_downgrade_sentinel")
    if fn_sym is None:
        errors.append(
            f"{rel}: level20-security-parity lint: missing required function `check_tls13_downgrade_sentinel`"
        )
    else:
        param_types = fn_sym.param_types  # type: ignore[attr-defined]
        ret_ty = fn_sym.return_type or ""  # type: ignore[attr-defined]
        if any(_BOOL_TYPE_RE.search(pt) for pt in param_types):
            errors.append(
                f"{rel}: level20-security-parity lint: `check_tls13_downgrade_sentinel` must not take "
                "raw `bool`; use `TlsVersion`"
            )
        if "TlsVersion" not in " ".join(param_types) or "TlsHandshakeWitness" not in ret_ty:
            errors.append(
                f"{rel}: level20-security-parity lint: `check_tls13_downgrade_sentinel` must take "
                "`TlsVersion` and return `Result<TlsHandshakeWitness<DowngradeCheckedHandshake>, TlsTunnelDrillError>`"
            )


def _check_cloud_s3_drill(ex20_src: pathlib.Path, repo_root: pathlib.Path, errors: List[str]) -> None:
    target = ex20_src / "cloud_primitives.rs"
    if not snapshot_is_file(target):
        return
    snap = get_active_snapshot(repo_root)
    rel = snap.rel_posix(target) if snap is not None else snapshot_rel_posix(target, repo_root)
    raw = snapshot_read_text(target)
    masked_raw = lex_rust2024_via_audit(raw).masked_code
    masked_prod = lex_rust2024_via_audit(strip_cfg_test_via_audit(raw)).masked_code
    sym_idx = get_rust_symbol_index(target)

    if not any(
        c.name == "MAX_SIGV4_EXPIRES_SECS" and c.kind == "const" and not c.in_cfg_test
        for c in sym_idx.consts
    ):
        errors.append(
            f"{rel}: level20-security-parity lint: missing 7-day `MAX_SIGV4_EXPIRES_SECS` cap constant"
        )
    signer_struct = _find_struct(sym_idx, "S3PresignSigner")
    if signer_struct is None or not any(
        _DOMAIN_HMAC_VERIFIER_RE.search(f.ty) for f in signer_struct.fields  # type: ignore[attr-defined]
    ):
        errors.append(
            f"{rel}: level20-security-parity lint: `cloud_primitives.rs` must verify SigV4 HMAC tags "
            "via `S3PresignSigner` / `secret_primitives::hmac_framing::DomainHmacVerifier`"
        )
    if not any(
        f.name == "content_sha256"
        for s in sym_idx.structs
        if not s.in_cfg_test
        for f in s.fields
    ):
        errors.append(
            f"{rel}: level20-security-parity lint: `cloud_primitives.rs` must bind `content_sha256`"
        )
    if not _has_sealed_trait(sym_idx, masked_raw, "S3PresignedState"):
        errors.append(
            f"{rel}: level20-security-parity lint: missing sealed `S3PresignedState: sealed::Sealed` trait (`mod sealed`)"
        )
    if _find_struct(sym_idx, "S3PresignedWitness") is None:
        errors.append(
            f"{rel}: level20-security-parity lint: missing required witness struct `S3PresignedWitness`"
        )
    if has_public_fields(sym_idx, "S3PresignedWitness"):
        errors.append(
            f"{rel}: level20-security-parity lint: `S3PresignedWitness` must keep all fields private"
        )
    if has_copy_or_clone(masked_prod, sym_idx, "S3PresignedWitness"):
        errors.append(
            f"{rel}: level20-security-parity lint: affine `S3PresignedWitness` must not derive/impl `Copy` or `Clone`"
        )

    fn_sym = _find_fn(sym_idx, "check_s3_presigned_scope")
    if fn_sym is None:
        errors.append(
            f"{rel}: level20-security-parity lint: missing required function `check_s3_presigned_scope`"
        )
    else:
        param_types = fn_sym.param_types  # type: ignore[attr-defined]
        ret_ty = fn_sym.return_type or ""  # type: ignore[attr-defined]
        if _UNIT_RESULT_RE.search(ret_ty):
            errors.append(
                f"{rel}: level20-security-parity lint: `check_s3_presigned_scope` must not return "
                "unauthenticated `Result<(), ...>`; return `Result<S3PresignedWitness<..., VerifiedS3Scope>, CloudDrillError>`"
            )
        if "S3PresignSigner" not in " ".join(param_types) or "S3PresignedWitness" not in ret_ty:
            errors.append(
                f"{rel}: level20-security-parity lint: `check_s3_presigned_scope` must verify via "
                "`S3PresignSigner` and return `S3PresignedWitness`"
            )


def _check_milestone_hardening(ex20_src: pathlib.Path, repo_root: pathlib.Path, errors: List[str]) -> None:
    target = ex20_src / "milestone.rs"
    if not snapshot_is_file(target):
        return
    snap = get_active_snapshot(repo_root)
    rel = snap.rel_posix(target) if snap is not None else snapshot_rel_posix(target, repo_root)
    sym_idx = get_rust_symbol_index(target)
    req_struct = _find_struct(sym_idx, "EdgeIngressRequest")
    if req_struct is None:
        errors.append(
            f"{rel}: level20-security-parity lint: missing required struct `EdgeIngressRequest`"
        )
        return
    for field in req_struct.fields:  # type: ignore[attr-defined]
        if _BOOL_TYPE_RE.search(field.ty) and field.name not in _ALLOWED_MILESTONE_BOOL_FIELDS:
            fname = field.name or "_"
            errors.append(
                f"{rel}: level20-security-parity lint: `EdgeIngressRequest` must use `TlsVersion`, "
                f"not raw `{fname}: {field.ty}`"
            )
    if not any(_TLS_VERSION_RE.search(f.ty) for f in req_struct.fields):  # type: ignore[attr-defined]
        errors.append(
            f"{rel}: level20-security-parity lint: `EdgeIngressRequest` must expose a typed `TlsVersion` field"
        )


def verify_level20_exercise_security_parity(
    repo_root: pathlib.Path,
    errors: List[str],
    scoped_crates: Optional[Set[str]] = None,
) -> None:
    """Enforce Level 20 exercise security parity across firewall, TLS 1.3, S3 SigV4, and milestone drills."""
    if scoped_crates is not None and "ex-20-network-edge" not in scoped_crates:
        return
    ex20_src = repo_root / "exercises" / "ex-20-network-edge" / "src"
    _check_zero_trust_drill(ex20_src, repo_root, errors)
    _check_tls_drill(ex20_src, repo_root, errors)
    _check_cloud_s3_drill(ex20_src, repo_root, errors)
    _check_milestone_hardening(ex20_src, repo_root, errors)
