"""Anti-regression security parity guards for `exercises/ex-20-network-edge`:
1. `zero_trust_security.rs`: forbid raw `bool` fields in `EgressRule` and raw `bool`
   parameters/return types on `evaluate_stateful_egress`; require `FirewallAction`,
   `ConntrackPresence`, and `TcpHandshakeFlags`.
2. `tls_pqc_tunnels.rs`: forbid raw `bool` parameters on `check_tls13_downgrade_sentinel`;
   require `TlsVersion`, `constant_time_eq`, sealed `TlsHandshakeState` (`mod sealed`),
   and private `!Copy`/`!Clone` `TlsHandshakeWitness`.
3. `cloud_primitives.rs`: forbid unauthenticated `Result<(), CloudDrillError>` on
   `check_s3_presigned_scope`; require `MAX_SIGV4_EXPIRES_SECS`, `content_sha256`,
   `S3PresignSigner`/`DomainHmacVerifier`, sealed `S3PresignedState` (`mod sealed`),
   and private `!Copy`/`!Clone` `S3PresignedWitness`.
4. `milestone.rs`: forbid raw `negotiated_tls13: bool` in `EdgeIngressRequest`.
"""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional, Set

from verifier.core import split_top_level_commas
from verifier.core.shared_patterns import MOD_SEALED_RE
from verifier.rust_audit import get_rust_symbol_index, lex_rust2024_via_audit
from verifier.snapshot import get_active_snapshot, snapshot_is_file, snapshot_read_text, snapshot_rel_posix

from .rust_scan_utils import strip_comments_and_cfg_test

__all__ = ["verify_level20_exercise_security_parity"]

_FN_SIG_RE_CACHE: dict[str, re.Pattern[str]] = {}
_COPY_CLONE_DERIVE_RE = re.compile(
    r"(?:#\s*\[\s*|,\s*)derive\s*\([^)]*\b(?:Copy|Clone)\b[^)]*\)",
    re.S,
)
_BOOL_TYPE_RE = re.compile(r"(?:^|[^A-Za-z0-9_])bool(?:$|[^A-Za-z0-9_])")
_MILESTONE_BOOL_TLS_RE = re.compile(r"\bnegotiated_tls13\s*:\s*bool\b")


def _extract_fn_signature(code: str, fn_name: str) -> Optional[tuple[str, str]]:
    """Return `(params_text, return_type_text)` for `fn <fn_name>(...) -> ... {`."""
    pat = _FN_SIG_RE_CACHE.get(fn_name)
    if pat is None:
        pat = re.compile(
            rf"\bfn\s+{re.escape(fn_name)}\b(?:<[^>]*>)?\s*\(([^)]*)\)\s*(?:->\s*([^{{;]+))?\s*\{{",
            re.S,
        )
        _FN_SIG_RE_CACHE[fn_name] = pat
    match = pat.search(code)
    if match is None:
        return None
    return match.group(1), (match.group(2) or "").strip()


def _has_bool_param(params: str) -> bool:
    for param in split_top_level_commas(params):
        if ":" not in param:
            continue
        ty = param.split(":", 1)[1]
        if _BOOL_TYPE_RE.search(ty):
            return True
    return False


def _has_copy_or_clone(masked: str, sym_idx: object, type_name: str) -> bool:
    if any(
        not imp.in_cfg_test
        and imp.trait_name in ("Copy", "Clone")
        and imp.self_ty.split("<", 1)[0].rsplit("::", 1)[-1].strip() == type_name
        for imp in sym_idx.impls
    ):
        return True
    attr_pat = re.compile(
        rf"((?:#\s*\[[^\]]*\]\s*)+)(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+{re.escape(type_name)}\b",
        re.S,
    )
    return any(_COPY_CLONE_DERIVE_RE.search(m.group(1)) for m in attr_pat.finditer(masked))


def _has_public_fields(sym_idx: object, type_name: str) -> bool:
    return any(
        f.visibility != "private"
        for st in sym_idx.structs
        if not st.in_cfg_test and st.name == type_name
        for f in st.fields
    )


def _check_zero_trust_drill(ex20_src: pathlib.Path, repo_root: pathlib.Path, errors: List[str]) -> None:
    target = ex20_src / "zero_trust_security.rs"
    if not snapshot_is_file(target):
        return
    snap = get_active_snapshot(repo_root)
    rel = snap.rel_posix(target) if snap is not None else snapshot_rel_posix(target, repo_root)
    prod = strip_comments_and_cfg_test(snapshot_read_text(target))

    if re.search(r"\bstruct\s+EgressRule\b[^{]*\{[^}]*\ballow\s*:\s*bool\b", prod, re.S):
        errors.append(
            f"{rel}: level20-security-parity lint: `EgressRule` must not expose raw `allow: bool`; "
            "use typed `FirewallAction`"
        )
    for req_enum in ("FirewallAction", "ConntrackPresence", "TcpHandshakeFlags"):
        if not re.search(rf"\bpub\s+enum\s+{req_enum}\b", prod):
            errors.append(
                f"{rel}: level20-security-parity lint: missing required typed firewall enum `{req_enum}`"
            )

    sig = _extract_fn_signature(prod, "evaluate_stateful_egress")
    if sig is not None:
        params, ret_ty = sig
        if _has_bool_param(params) or _BOOL_TYPE_RE.search(ret_ty):
            errors.append(
                f"{rel}: level20-security-parity lint: `evaluate_stateful_egress` must not accept or "
                "return raw `bool`; use `ConntrackPresence`, `TcpHandshakeFlags`, and `FirewallAction`"
            )
        if "ConntrackPresence" not in params or "TcpHandshakeFlags" not in params or "FirewallAction" not in ret_ty:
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
    prod = strip_comments_and_cfg_test(raw)
    sym_idx = get_rust_symbol_index(target)

    if not re.search(r"\bpub\s+enum\s+TlsVersion\b", prod):
        errors.append(
            f"{rel}: level20-security-parity lint: missing required typed `TlsVersion` enum"
        )
    if not MOD_SEALED_RE.search(prod) or not re.search(r"\bpub\s+trait\s+TlsHandshakeState\b", prod):
        errors.append(
            f"{rel}: level20-security-parity lint: missing sealed `TlsHandshakeState` trait (`mod sealed`)"
        )
    if "constant_time_eq" not in prod:
        errors.append(
            f"{rel}: level20-security-parity lint: `tls_pqc_tunnels.rs` must reference "
            "`secret_primitives::constant_time_eq` for downgrade sentinel comparison"
        )
    if _has_public_fields(sym_idx, "TlsHandshakeWitness"):
        errors.append(
            f"{rel}: level20-security-parity lint: `TlsHandshakeWitness` must keep all fields private"
        )
    if _has_copy_or_clone(prod, sym_idx, "TlsHandshakeWitness"):
        errors.append(
            f"{rel}: level20-security-parity lint: affine `TlsHandshakeWitness` must not derive/impl `Copy` or `Clone`"
        )

    sig = _extract_fn_signature(prod, "check_tls13_downgrade_sentinel")
    if sig is not None:
        params, ret_ty = sig
        if _has_bool_param(params):
            errors.append(
                f"{rel}: level20-security-parity lint: `check_tls13_downgrade_sentinel` must not take "
                "raw `bool`; use `TlsVersion`"
            )
        if "TlsVersion" not in params or "TlsHandshakeWitness" not in ret_ty:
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
    prod = strip_comments_and_cfg_test(snapshot_read_text(target))
    sym_idx = get_rust_symbol_index(target)

    if "MAX_SIGV4_EXPIRES_SECS" not in prod:
        errors.append(
            f"{rel}: level20-security-parity lint: missing 7-day `MAX_SIGV4_EXPIRES_SECS` cap constant"
        )
    if "DomainHmacVerifier" not in prod or "S3PresignSigner" not in prod:
        errors.append(
            f"{rel}: level20-security-parity lint: `cloud_primitives.rs` must verify SigV4 HMAC tags "
            "via `S3PresignSigner` / `secret_primitives::hmac_framing::DomainHmacVerifier`"
        )
    if "content_sha256" not in prod:
        errors.append(
            f"{rel}: level20-security-parity lint: `cloud_primitives.rs` must bind `content_sha256`"
        )
    if not MOD_SEALED_RE.search(prod) or not re.search(r"\bpub\s+trait\s+S3PresignedState\b", prod):
        errors.append(
            f"{rel}: level20-security-parity lint: missing sealed `S3PresignedState` trait (`mod sealed`)"
        )
    if _has_public_fields(sym_idx, "S3PresignedWitness"):
        errors.append(
            f"{rel}: level20-security-parity lint: `S3PresignedWitness` must keep all fields private"
        )
    if _has_copy_or_clone(prod, sym_idx, "S3PresignedWitness"):
        errors.append(
            f"{rel}: level20-security-parity lint: affine `S3PresignedWitness` must not derive/impl `Copy` or `Clone`"
        )

    sig = _extract_fn_signature(prod, "check_s3_presigned_scope")
    if sig is not None:
        params, ret_ty = sig
        if re.search(r"Result\s*<\s*\(\s*\)", ret_ty):
            errors.append(
                f"{rel}: level20-security-parity lint: `check_s3_presigned_scope` must not return "
                "unauthenticated `Result<(), ...>`; return `Result<S3PresignedWitness<..., VerifiedS3Scope>, CloudDrillError>`"
            )
        if "S3PresignSigner" not in params or "S3PresignedWitness" not in ret_ty:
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
    prod = lex_rust2024_via_audit(snapshot_read_text(target)).masked_code
    if _MILESTONE_BOOL_TLS_RE.search(prod):
        errors.append(
            f"{rel}: level20-security-parity lint: `EdgeIngressRequest` must use `TlsVersion`, "
            "not raw `negotiated_tls13: bool`"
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
