"""Submodule `exercise_security_parity` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
from typing import List, Optional, Sequence, Set
from verifier.core import (
    CANONICAL_PORT_REJECTION_VECTORS, EX05_ALG_NONE_WHITESPACE_VECTORS, EX05_JWKS_COOLDOWN_VECTORS,
    EX05_OIDC_AZP_TEMPORAL_VECTORS, EX09_TOKEN_LIFETIME_VECTORS, EX10_NOSTD_PARITY_VECTORS,
    EX11_HARDENING_PARITY_VECTORS,
    extract_fenced_blocks,
)
from verifier.core.rust_text_helpers import has_copy_or_clone, has_public_fields
from verifier.core.shared_patterns import TYPESTATE_LINT_ALLOW_RE
from verifier.rust_audit import (
    audit_ast_checks_via_audit, classify_block, compute_rust_exempted_lines, crate_id_for_rs_path,
    get_rust_symbol_index, is_structural_only_rs_file, lex_rust2024_via_audit, should_skip_block,
)
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS, get_active_snapshot, is_course_track_dir, snapshot_glob_files,
    snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_iter_rs_files,
    snapshot_iterdir, snapshot_read_text, snapshot_rel_posix, snapshot_resolve,
)

from .bounded_security_maps import verify_bounded_security_maps_guard
from .exercise_parity_hygiene import (
    ALLOWED_GLOBAL_ALLOC_FILE, REQUIRED_ALLOC_BUDGET_EXERCISES,
    verify_examples_target_feature_safety, verify_no_contains_key_before_insert,
    verify_single_global_alloc_harness,
)
from .level20_exercise_parity import verify_level20_exercise_security_parity
from .plaintext_secret_guard import _verify_ex05_api_keys_parity, _verify_ex05_session_cookie_parity
from .preauth_error_zero import (
    _EX10_FN_CALL_VECTORS, _EX10_HARDENED_XDP_PARITY_VECTORS, _EX10_MMIO_REQUIRED_GUARD_CALLS,
    _has_rust_fn_call_site, _read_rs_tree_text,
)


def _read_ex10_mmio_masked_code(ex10_mmio: pathlib.Path) -> str:
    """Return Rust-lexed masked code for `mmio.rs` plus any `#[path = "..."]` / `mmio_tests.rs` companion."""
    mmio_text = snapshot_read_text(ex10_mmio)
    mmio_masked = lex_rust2024_via_audit(mmio_text).masked_code
    parts: List[str] = [mmio_masked]
    base_dir = snapshot_resolve(ex10_mmio.parent)
    seen: set[pathlib.Path] = {snapshot_resolve(ex10_mmio)}
    candidates: List[pathlib.Path] = []
    sym_idx = get_rust_symbol_index(ex10_mmio)
    for mod in sym_idx.mods:
        if mod.path_attr:
            candidates.append(ex10_mmio.parent / mod.path_attr)
    candidates.append(ex10_mmio.with_name("mmio_tests.rs"))
    for candidate in candidates:
        if not snapshot_is_file(candidate):
            continue
        resolved = snapshot_resolve(candidate)
        if resolved in seen or not resolved.is_relative_to(base_dir):
            continue
        seen.add(resolved)
        parts.append(lex_rust2024_via_audit(snapshot_read_text(candidate)).masked_code)
    return "\n".join(parts)


def _lex_rs_tree_parts(dir_path: pathlib.Path, *, suffix: str = ".rs") -> Optional[tuple[str, List[str]]]:
    """Lex each matching `.rs` file under `dir_path` individually to reuse the snapshot lex cache."""
    if not snapshot_is_dir(dir_path):
        return None
    rs_files = [p for p in snapshot_iter_rs_files(dir_path) if p.name.endswith(suffix)]
    if not rs_files:
        return None
    masked_parts: List[str] = []
    literals: List[str] = []
    for rs_file in rs_files:
        text = snapshot_read_text(rs_file)
        lx = lex_rust2024_via_audit(text)
        masked_parts.append(lx.masked_code)
        literals.extend(text[s:e] for s, e in lx.literal_spans)
    return "\n".join(masked_parts), literals


_EX05_RAII_DROP_GUARD_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("rest_patterns/idempotency.rs", "IdempotencyLease", "IdempotencyStore", "abort"),
    ("sql_pool.rs", "PoolGuard", "Pool", "release"),
    ("db_tx.rs", "LockGuard", "LockCoordinator", "release"),
)


def _verify_ex05_raii_drop_guards(ex05_src: pathlib.Path, repo_root: pathlib.Path, errors: List[str]) -> None:
    """Assert `IdempotencyLease`, `PoolGuard`, and `LockGuard` implement `Drop` and forbid manual release/abort."""
    snap = get_active_snapshot(repo_root)
    for rel_sub, guard_ty, owner_ty, forbidden_fn in _EX05_RAII_DROP_GUARD_SPECS:
        target = ex05_src / rel_sub
        if not snapshot_is_file(target):
            continue
        rel_posix = snap.rel_posix(target) if snap is not None else snapshot_rel_posix(target, repo_root)
        sym_idx = get_rust_symbol_index(target)
        has_drop = any(
            not imp.in_cfg_test and not imp.in_fn_body and imp.trait_name == "Drop"
            and imp.self_ty.split("<", 1)[0].rsplit("::", 1)[-1].strip() == guard_ty
            for imp in sym_idx.impls
        ) or (
            guard_ty == "IdempotencyLease" and "idempotency_primitives::IdempotencyLease" in snapshot_read_text(target)
            and not any(not st.in_cfg_test and st.name == "IdempotencyLease" for st in sym_idx.structs)
        )
        if not has_drop:
            errors.append(
                f"{rel_posix}: security-parity lint: `{guard_ty}` in `ex-05-web-db` must implement `Drop` "
                "for automatic RAII cleanup on `?` returns and panics"
            )
        for fn in sym_idx.functions:
            owner_base = (fn.owner or "").split("<", 1)[0].rsplit("::", 1)[-1].strip()
            if not fn.in_trait_impl and owner_base == owner_ty and fn.name == forbidden_fn:
                errors.append(
                    f"{rel_posix}:{fn.start_line}: security-parity lint: manual `{owner_ty}::{forbidden_fn}` "
                    f"is forbidden in `ex-05-web-db`; rely on `{guard_ty}` `Drop` cleanup instead"
                )


def _verify_ex09_token_lifetime_parity(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Verify `exercises/ex-09-constant-time/{src,tests}` retain JWT lifetime bound vectors."""
    snap = get_active_snapshot(repo_root)
    for subdir, suffix in (("src", ""), ("tests", " in tests/")):
        ex09_dir = repo_root / "exercises" / "ex-09-constant-time" / subdir
        ex09_rel = snap.rel_posix(ex09_dir) if snap is not None else snapshot_rel_posix(ex09_dir, repo_root)
        ex09_lexed = _lex_rs_tree_parts(ex09_dir)
        if ex09_lexed is None:
            errors.append(f"{ex09_rel}: security-parity lint: required exercise {subdir} directory is missing or contains no `.rs` files")
            continue
        missing = [vec for vec in EX09_TOKEN_LIFETIME_VECTORS if vec not in ex09_lexed[0]]
        if missing:
            errors.append(f"{ex09_rel}: security-parity lint: missing JWT token lifetime bound parity vector(s){suffix}: {', '.join(missing)}")


def _has_non_test_drop_impl(sym_idx: object, type_name: str) -> bool:
    return any(
        not imp.in_cfg_test and not imp.in_fn_body and imp.trait_name == "Drop"
        and imp.self_ty.split("<", 1)[0].rsplit("::", 1)[-1].strip() == type_name
        for imp in sym_idx.impls
    )


def _verify_wave42_raii_and_affine_leases(
    repo_root: pathlib.Path,
    errors: List[str],
    scoped_crates: Optional[set[str]] = None,
) -> None:
    """Enforce RAII/affine/private-field guards in Level 20 and `ex-04-atomics`."""
    snap = get_active_snapshot(repo_root)
    rel_of = lambda p: snap.rel_posix(p) if snap is not None else snapshot_rel_posix(p, repo_root)

    if scoped_crates is None or "level-20-network-edge" in scoped_crates:
        l20_src = repo_root / "examples" / "level-20-network-edge" / "src"
        mp_file = l20_src / "cloud_primitives" / "multipart.rs"
        if snapshot_is_file(mp_file):
            mp_rel, mp_idx = rel_of(mp_file), get_rust_symbol_index(mp_file)
            mp_raw = snapshot_read_text(mp_file)
            mp_code = lex_rust2024_via_audit(mp_raw).masked_code
            mp_kinds = {
                str(f.get("kind", ""))
                for f in audit_ast_checks_via_audit(mp_raw, ("parity_and_bounds",), skip_cfg_test=False)
            }
            if not _has_non_test_drop_impl(mp_idx, "MultipartUploadGuard"):
                errors.append(f"{mp_rel}: security-parity lint: `MultipartUploadGuard` must implement `Drop` for RAII multipart cleanup")
            if has_copy_or_clone(mp_code, mp_idx, "MultipartUploadGuard"):
                errors.append(f"{mp_rel}: security-parity lint: affine `MultipartUploadGuard` must not derive or implement `Copy`/`Clone`")
            if has_public_fields(mp_idx, "MultipartUploadGuard"):
                errors.append(f"{mp_rel}: security-parity lint: `MultipartUploadGuard` must keep all fields private to protect RAII upload state")
            if "begin_multipart_raw_u64" in mp_kinds:
                errors.append(f"{mp_rel}: security-parity lint: `begin_multipart` must return `MultipartUploadGuard`, not raw `u64`")
            if "upload_part_bad_sig" in mp_kinds or not any(fn.name == "upload_part" for fn in mp_idx.functions):
                errors.append(f"{mp_rel}: security-parity lint: `upload_part` must take `NonZeroU16`, not raw `u16`")
            for fn in mp_idx.functions:
                owner = (fn.owner or "").split("<", 1)[0].rsplit("::", 1)[-1].strip()
                if not fn.in_trait_impl and owner == "S3BucketStore" and fn.name in ("upload_part", "complete_multipart"):
                    errors.append(f"{mp_rel}:{fn.start_line}: security-parity lint: manual `S3BucketStore::{fn.name}` is forbidden; use `MultipartUploadGuard`")

        quic_file = l20_src / "transport" / "quic.rs"
        if snapshot_is_file(quic_file):
            q_rel, q_idx = rel_of(quic_file), get_rust_symbol_index(quic_file)
            q_code = lex_rust2024_via_audit(snapshot_read_text(quic_file)).masked_code
            if has_copy_or_clone(q_code, q_idx, "QuicPathMigration"):
                errors.append(f"{q_rel}: security-parity lint: affine `QuicPathMigration` must not derive or implement `Copy`/`Clone`")

        cp_file = l20_src / "cloud_primitives.rs"
        if snapshot_is_file(cp_file):
            cp_rel, cp_idx = rel_of(cp_file), get_rust_symbol_index(cp_file)
            cp_raw = snapshot_read_text(cp_file)
            cp_code = lex_rust2024_via_audit(cp_raw).masked_code
            has_pub_lease_token = any(
                f.name == "lease_token" and f.visibility == "pub" and "".join(f.ty.split()) == "u64"
                for st in cp_idx.structs
                for f in st.fields
            )
            if has_pub_lease_token:
                errors.append(f"{cp_rel}: security-parity lint: `QueueMessage` must not expose `pub lease_token: u64`; use affine `QueueLease`")
            if has_copy_or_clone(cp_code, cp_idx, "QueueLease"):
                errors.append(f"{cp_rel}: security-parity lint: affine `QueueLease` must not derive or implement `Copy`/`Clone`")
            if has_public_fields(cp_idx, "QueueLease"):
                errors.append(f"{cp_rel}: security-parity lint: `QueueLease` must keep all fields private to prevent lease forgery")
            for f in audit_ast_checks_via_audit(cp_raw, ("parity_and_bounds",), skip_cfg_test=False):
                if f.get("kind") == "queue_ack_nack_bad_sig":
                    fn_name = str(f.get("item_name", "ack"))
                    errors.append(f"{cp_rel}: security-parity lint: `EdgeQueue::{fn_name}` must consume `QueueLease` by value, not borrowed `&QueueLease` or raw `u64` lease tokens")

        h2_file = l20_src / "http_edge" / "h2_reset.rs"
        if snapshot_is_file(h2_file):
            h2_rel, h2_idx = rel_of(h2_file), get_rust_symbol_index(h2_file)
            h2_code = lex_rust2024_via_audit(snapshot_read_text(h2_file)).masked_code
            if not _has_non_test_drop_impl(h2_idx, "Http2StreamGuard"):
                errors.append(f"{h2_rel}: security-parity lint: `Http2StreamGuard` must implement `Drop` for RAII stream release")
            for ty in ("Http2StreamGuard", "Http2ResetGuard"):
                if has_copy_or_clone(h2_code, h2_idx, ty):
                    errors.append(f"{h2_rel}: security-parity lint: affine `{ty}` must not derive or implement `Copy`/`Clone`")
                if has_public_fields(h2_idx, ty):
                    errors.append(f"{h2_rel}: security-parity lint: `{ty}` must keep all fields private to protect HTTP/2 stream accounting")

        ip_file = l20_src / "ip_link.rs"
        if snapshot_is_file(ip_file):
            ip_rel, ip_idx = rel_of(ip_file), get_rust_symbol_index(ip_file)
            ip_code = lex_rust2024_via_audit(snapshot_read_text(ip_file)).masked_code
            if has_copy_or_clone(ip_code, ip_idx, "DhcpLease"):
                errors.append(f"{ip_rel}: security-parity lint: affine `DhcpLease` must not derive or implement `Copy`/`Clone`")
            if has_public_fields(ip_idx, "DhcpLease"):
                errors.append(f"{ip_rel}: security-parity lint: `DhcpLease` must keep all fields private to prevent lease forgery")

        for rel_sub, ty, reason in (
            ("http_edge.rs", "BackendNode", "protect hash-ring invariants"),
            ("zero_trust_security/gateway.rs", "ZeroTrustAccessToken", "prevent capability forgery"),
            ("cloud_primitives/sigv4.rs", "S3PresignedEnvelope", "prevent capability forgery"),
        ):
            target = l20_src / rel_sub
            if snapshot_is_file(target) and has_public_fields(get_rust_symbol_index(target), ty):
                errors.append(f"{rel_of(target)}: security-parity lint: `{ty}` must keep all fields private to {reason}")

    if scoped_crates is None or "ex-04-atomics" in scoped_crates:
        dq_file = repo_root / "exercises" / "ex-04-atomics" / "src" / "durable_queue.rs"
        if snapshot_is_file(dq_file):
            dq_rel, dq_idx = rel_of(dq_file), get_rust_symbol_index(dq_file)
            dq_raw = snapshot_read_text(dq_file)
            dq_code = lex_rust2024_via_audit(dq_raw).masked_code
            dq_kinds = {
                str(f.get("kind", ""))
                for f in audit_ast_checks_via_audit(dq_raw, ("parity_and_bounds",), skip_cfg_test=False)
            }
            if has_copy_or_clone(dq_code, dq_idx, "FencedLease"):
                errors.append(f"{dq_rel}: security-parity lint: affine `FencedLease` must not derive or implement `Copy`/`Clone`")
            if "claim_lease_bad_sig" in dq_kinds or not any(fn.name == "claim_lease" for fn in dq_idx.functions):
                errors.append(f"{dq_rel}: security-parity lint: `FencedLeaseTracker::claim_lease` must return `Option<FencedLease>` or `Result<FencedLease, ...>`, not `Option<u64>`")
            if "ack_lease_bad_sig" in dq_kinds:
                errors.append(f"{dq_rel}: security-parity lint: `FencedLeaseTracker::ack_lease` must consume `FencedLease`, not raw `u64`")


def _struct_has_field_prefix(sym_idx: object, field_name: str, ty_prefix: str) -> bool:
    for st in getattr(sym_idx, "structs", ()):
        if st.in_cfg_test:
            continue
        for f in st.fields:
            if f.name == field_name and "".join(f.ty.split()).startswith(ty_prefix):
                return True
    return False


def _verify_l5_l6_hardening_parity(repo_root: pathlib.Path, errors: List[str], scoped_crates: Optional[set[str]]) -> None:
    """Enforce Zeroize/ZeroizeOnDrop, MonotonicKeyedTtlStore, and checked ClockOverflow in L5/L6 exercises."""
    snap = get_active_snapshot(repo_root)
    rel_of = lambda p: snap.rel_posix(p) if snap is not None else snapshot_rel_posix(p, repo_root)
    if scoped_crates is None or "ex-06-web-security" in scoped_crates:
        auth_rs = repo_root / "exercises" / "ex-06-web-security" / "src" / "auth_access.rs"
        if snapshot_is_file(auth_rs):
            rel, idx = rel_of(auth_rs), get_rust_symbol_index(auth_rs)
            raw = snapshot_read_text(auth_rs)
            code = lex_rust2024_via_audit(raw).masked_code
            if "struct Secret" in code:
                kinds = {
                    str(f.get("kind", ""))
                    for f in audit_ast_checks_via_audit(raw, ("parity_and_bounds",), skip_cfg_test=False)
                }
                if not _has_non_test_drop_impl(idx, "Secret") or "ZeroizeOnDrop" not in code or "secret_struct_valid" not in kinds:
                    errors.append(f"{rel}: security-parity lint: `Secret<T: Zeroize>` must implement `Drop` (`zeroize()`) and `ZeroizeOnDrop`")
        totp_rs = repo_root / "exercises" / "ex-06-web-security" / "src" / "modern_auth" / "webauthn_totp.rs"
        if snapshot_is_file(totp_rs):
            rel, idx = rel_of(totp_rs), get_rust_symbol_index(totp_rs)
            code = lex_rust2024_via_audit(snapshot_read_text(totp_rs)).masked_code
            if "struct TotpReplayGuard" in code and (
                "MonotonicKeyedTtlStore" not in code
                or "ZeroizeOnDrop" not in code
                or _struct_has_field_prefix(idx, "high_water", "HashMap<")
            ):
                errors.append(f"{rel}: security-parity lint: `TotpReplayGuard` must use `MonotonicKeyedTtlStore` and `ZeroizeOnDrop` (not unbounded `HashMap`)")
    if scoped_crates is None or "ex-05-web-db" in scoped_crates:
        web_forms = repo_root / "exercises" / "ex-05-web-db" / "src" / "web_forms.rs"
        if snapshot_is_file(web_forms):
            rel, idx = rel_of(web_forms), get_rust_symbol_index(web_forms)
            raw = snapshot_read_text(web_forms)
            code = lex_rust2024_via_audit(raw).masked_code
            if "ServerSessionStore" in code:
                kinds = {
                    str(f.get("kind", ""))
                    for f in audit_ast_checks_via_audit(raw, ("parity_and_bounds",), skip_cfg_test=False)
                }
                if (
                    any(tok not in code for tok in ("MonotonicKeyedTtlStore", "ZeroizeOnDrop", "ClockOverflow"))
                    or _struct_has_field_prefix(idx, "sessions", "HashMap<")
                    or "saturating_add_ttl_secs" in kinds
                ):
                    errors.append(f"{rel}: security-parity lint: `ServerSessionStore` must use `MonotonicKeyedTtlStore`, `ZeroizeOnDrop`, and checked `ClockOverflow`")
        auth_tokens = repo_root / "exercises" / "ex-05-web-db" / "src" / "auth_tokens.rs"
        if snapshot_is_file(auth_tokens):
            rel, idx = rel_of(auth_tokens), get_rust_symbol_index(auth_tokens)
            code = lex_rust2024_via_audit(snapshot_read_text(auth_tokens)).masked_code
            if "RefreshTokenStore" in code and (
                any(tok not in code for tok in ("MonotonicKeyedTtlStore", "ZeroizeOnDrop", "ClockOverflow"))
                or _struct_has_field_prefix(idx, "records", "HashMap<String,RefreshRecord")
                or _struct_has_field_prefix(idx, "revoked", "HashMap<String,u64")
            ):
                errors.append(f"{rel}: security-parity lint: `RefreshTokenStore/JtiRevocationStore` must use `MonotonicKeyedTtlStore`, `ZeroizeOnDrop`, and checked `ClockOverflow`")


def _has_pub_inherent_method(sym_idx: object, owner_ty: str, method_name: str) -> bool:
    return any(
        not fn.in_cfg_test and not fn.in_trait_impl and fn.visibility == "pub"
        and (fn.owner or "").split("<", 1)[0].rsplit("::", 1)[-1].strip() == owner_ty and fn.name == method_name
        for fn in getattr(sym_idx, "functions", ())
    )


def _verify_l5_l6_shared_primitives_parity(
    repo_root: pathlib.Path,
    errors: List[str],
    scoped_crates: Optional[set[str]] = None,
) -> None:
    """Enforce shared `ttl-store` primitives and fallible CSPRNG constructors in L5/L6 starter labs."""
    snap = get_active_snapshot(repo_root)
    rel_of = lambda p: snap.rel_posix(p) if snap is not None else snapshot_rel_posix(p, repo_root)
    if scoped_crates is None or "ex-06-web-security" in scoped_crates:
        ssrf_rs = repo_root / "exercises" / "ex-06-web-security" / "src" / "protocol_dos" / "ssrf_graphql.rs"
        if snapshot_is_file(ssrf_rs):
            rel, idx = rel_of(ssrf_rs), get_rust_symbol_index(ssrf_rs)
            code = lex_rust2024_via_audit(snapshot_read_text(ssrf_rs)).masked_code
            if any(not st.in_cfg_test and st.name == "IdempotentReservationGuard" for st in idx.structs):
                ref_rs = repo_root / "examples" / "level-06-web-security" / "src" / "protocol" / "concurrency.rs"
                ref_code = lex_rust2024_via_audit(snapshot_read_text(ref_rs)).masked_code if snapshot_is_file(ref_rs) else "KeyBlinder BoundedTtlStore"
                req_prims = [p for p in ("KeyBlinder", "BoundedTtlStore") if p in ref_code]
                if any(p not in code for p in req_prims) or _struct_has_field_prefix(idx, "seen_keys", "HashMap<") or _struct_has_field_prefix(idx, "key_order", "VecDeque<") or not _has_non_test_drop_impl(idx, "IdempotentReservationGuard") or "ZeroizeOnDrop" not in code:
                    errors.append(f"{rel}: security-parity lint: `IdempotentReservationGuard` must use `KeyBlinder`, `BoundedTtlStore`, `Drop`, and `ZeroizeOnDrop` (not raw `HashMap`/`VecDeque`)")
                if "RngUnavailable" in code and not (_has_pub_inherent_method(idx, "IdempotentReservationGuard", "try_new") and _has_pub_inherent_method(idx, "IdempotentReservationGuard", "try_with_max_keys")):
                    errors.append(f"{rel}: security-parity lint: `IdempotentReservationGuard` defines `RngUnavailable` and must expose fallible `try_new` and `try_with_max_keys` constructors")
    if scoped_crates is None or "ex-05-web-db" in scoped_crates:
        api_rs = repo_root / "exercises" / "ex-05-web-db" / "src" / "api_keys.rs"
        if snapshot_is_file(api_rs):
            rel, idx = rel_of(api_rs), get_rust_symbol_index(api_rs)
            code = lex_rust2024_via_audit(snapshot_read_text(api_rs)).masked_code
            if any(not st.in_cfg_test and st.name == "ApiKeyStore" for st in idx.structs):
                ref_api = repo_root / "examples" / "level-05-web-db" / "src" / "api_keys.rs"
                if ((not snapshot_is_file(ref_api)) or "KeyedTtlStore" in lex_rust2024_via_audit(snapshot_read_text(ref_api)).masked_code) and ("KeyedTtlStore" not in code or _struct_has_field_prefix(idx, "records", "HashMap<")):
                    errors.append(f"{rel}: security-parity lint: `ApiKeyStore` must use `KeyedTtlStore` instead of raw `HashMap`")
                if "RngUnavailable" not in code or not (_has_pub_inherent_method(idx, "ApiKeyStore", "try_new") and _has_pub_inherent_method(idx, "ApiKeyStore", "try_with_capacity")):
                    errors.append(f"{rel}: security-parity lint: `ApiKeyStore` must define `RngUnavailable` and expose fallible `try_new` and `try_with_capacity` constructors")
        jwks_rs = repo_root / "exercises" / "ex-05-web-db" / "src" / "auth_tokens_jwks.rs"
        if snapshot_is_file(jwks_rs):
            rel, idx = rel_of(jwks_rs), get_rust_symbol_index(jwks_rs)
            code = lex_rust2024_via_audit(snapshot_read_text(jwks_rs)).masked_code
            if any(not st.in_cfg_test and st.name == "JwksCache" for st in idx.structs) and ("MonotonicWatermark" not in code or _struct_has_field_prefix(idx, "last_refresh_unix", "Option<u64>")):
                errors.append(f"{rel}: security-parity lint: `JwksCache` must track cooldown with `MonotonicWatermark` (not plain `last_refresh_unix: Option<u64>`)")


def verify_exercise_security_parity(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    scoped_crates: Optional[Set[str]] = None,
) -> None:
    """Verify starter exercises keep parity with hardened companion-crate security vectors."""
    if scoped_crates is None or "ex-06-web-security" in scoped_crates:
        ex06_src = repo_root / "exercises" / "ex-06-web-security" / "src"
        ex06_rel = (_s.rel_posix(ex06_src) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(ex06_src, repo_root))
        ex06_lexed = _lex_rs_tree_parts(ex06_src)
        if ex06_lexed is None:
            errors.append(f"{ex06_rel}: security-parity lint: required exercise source directory is missing or contains no `.rs` files")
        else:
            missing = [vec for vec in CANONICAL_PORT_REJECTION_VECTORS if not any(vec in lit for lit in ex06_lexed[1])]
            if missing:
                errors.append(f"{ex06_rel}: security-parity lint: missing canonical decimal port rejection test vector(s): {', '.join(missing)}")

    if scoped_crates is None or "ex-05-web-db" in scoped_crates:
        ex05_src = repo_root / "exercises" / "ex-05-web-db" / "src"
        ex05_rel = (_s.rel_posix(ex05_src) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(ex05_src, repo_root))
        ex05_text = _read_rs_tree_text(ex05_src)
        if ex05_text is None:
            errors.append(f"{ex05_rel}: security-parity lint: required exercise source directory is missing or contains no `.rs` files")
        else:
            for vecs, label in (
                (EX05_JWKS_COOLDOWN_VECTORS, "JWKS unsupported-alg cooldown-burn protection"),
                (EX05_ALG_NONE_WHITESPACE_VECTORS, "whitespace `alg: none` rejection test"),
                (EX05_OIDC_AZP_TEMPORAL_VECTORS, "OIDC `azp` / temporal bound parity"),
            ):
                missing_v = [vec for vec in vecs if vec not in ex05_text]
                if missing_v:
                    errors.append(f"{ex05_rel}: security-parity lint: missing {label} vector(s): {', '.join(missing_v)}")
            _verify_ex05_raii_drop_guards(ex05_src, repo_root, errors)
            _verify_ex05_session_cookie_parity(ex05_src, repo_root, errors)
            _verify_ex05_api_keys_parity(ex05_src, repo_root, errors)

    _verify_l5_l6_hardening_parity(repo_root, errors, scoped_crates)
    _verify_l5_l6_shared_primitives_parity(repo_root, errors, scoped_crates)

    if scoped_crates is None or "ex-09-constant-time" in scoped_crates:
        _verify_ex09_token_lifetime_parity(repo_root, errors)

    if scoped_crates is None or "ex-10-nostd-mmio" in scoped_crates:
        ex10_src = repo_root / "exercises" / "ex-10-nostd-mmio" / "src"
        ex10_rel = (_s.rel_posix(ex10_src) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(ex10_src, repo_root))
        ex10_lexed = _lex_rs_tree_parts(ex10_src)
        if ex10_lexed is None:
            errors.append(f"{ex10_rel}: security-parity lint: required exercise source directory is missing or contains no `.rs` files")
        else:
            ex10_code, ex10_lits_list = ex10_lexed
            ex10_literals = set(ex10_lits_list)
            missing_ex10: List[str] = []
            for vec in EX10_NOSTD_PARITY_VECTORS + _EX10_HARDENED_XDP_PARITY_VECTORS:
                if vec.startswith("'") and vec.endswith("'"):
                    if vec not in ex10_literals:
                        missing_ex10.append(vec)
                elif vec in _EX10_FN_CALL_VECTORS:
                    if not _has_rust_fn_call_site(ex10_code, vec, allow_fn_decl=True):
                        missing_ex10.append(vec)
                elif vec not in ex10_code:
                    missing_ex10.append(vec)
            if missing_ex10:
                errors.append(f"{ex10_rel}: security-parity lint: missing Level 10 no_std/MMIO/XDP parity vector(s): {', '.join(missing_ex10)}")
            ex10_mmio = ex10_src / "mmio.rs"
            if snapshot_is_file(ex10_mmio):
                mmio_code = _read_ex10_mmio_masked_code(ex10_mmio)
                missing_guards = [g for g in _EX10_MMIO_REQUIRED_GUARD_CALLS if not _has_rust_fn_call_site(mmio_code, g)]
                if missing_guards:
                    errors.append(f"{ex10_rel}/mmio.rs: security-parity lint: missing invoked MMIO guard call(s): {', '.join(f'{g}(...)' for g in missing_guards)}")

    _ex20_vectors = (
        "is_rfc6598_cgnat", "ipv4_prefix_contains", "parse_icmp_frag_needed_mtu", "parse_icmpv6_packet_too_big_mtu", "allocate_cgnat_port",
        "select_bgp_best_route", "decode_dns_name_bounded", "evaluate_cdn_cache_action", "parse_quic_varint", "check_udp_amplification",
        "admit_quic_zero_rtt", "validate_http1_framing", "sanitize_forwarded_for", "select_p2c_backend", "check_tls13_downgrade_sentinel",
        "lookup_wireguard_peer", "compute_tunnel_inner_mtu", "evaluate_stateful_egress", "score_waf_anomaly", "allow_gateway_egress",
        "validate_xmlrpc_no_xxe", "decode_proto_varint", "mqtt_topic_matches", "decide_queue_disposition", "build_saga_compensation_plan",
        "check_s3_presigned_scope", "evaluate_edge_ingress", "CompressionLoop", "NameTooLong", "AmplificationBlocked", "ConflictingFraming",
        "DowngradeDetected", "PayloadTooLarge", "XxeForbidden", "PresignedExpired", "WafBlocked", "EgressDenied",
    )
    for crate_name, label, vectors, test_suffix in (
        ("ex-11-hardening", "Level 11 hardening", EX11_HARDENING_PARITY_VECTORS, None),
        ("ex-20-network-edge", "Level 20 network-edge", _ex20_vectors, "_tests.rs"),
    ):
        if scoped_crates is not None and crate_name not in scoped_crates:
            continue
        ex_src = repo_root / "exercises" / crate_name / "src"
        ex_rel = (_s.rel_posix(ex_src) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(ex_src, repo_root))
        lexed = _lex_rs_tree_parts(ex_src, suffix=test_suffix) if test_suffix else None
        ex_text = (lexed[0] if lexed is not None else None) if test_suffix else _read_rs_tree_text(ex_src)
        if ex_text is None:
            errors.append(f"{ex_rel}: security-parity lint: required exercise source directory is missing or contains no `*{test_suffix or '.rs'}` files")
            continue
        missing = [vec for vec in vectors if vec not in ex_text]
        if missing:
            errors.append(f"{ex_rel}: security-parity lint: missing {label} parity vector(s): {', '.join(missing)}")

    _verify_wave42_raii_and_affine_leases(repo_root, errors, scoped_crates)
    verify_level20_exercise_security_parity(repo_root, errors, scoped_crates)
    verify_bounded_security_maps_guard(repo_root, errors, scoped_crates=scoped_crates)


def _offset_defined_at_line(detail: str, line_offset: int) -> str:
    marker = "(defined at line "
    idx = detail.find(marker)
    if idx == -1:
        return detail
    start = idx + len(marker)
    end = detail.find(")", start)
    if end == -1 or not detail[start:end].isdigit():
        return detail
    shifted = int(detail[start:end]) + line_offset
    return f"{detail[:start]}{shifted}{detail[end:]}"


def _typestate_allow_directives(code: str) -> tuple[List[int], Set[int]]:
    allow_file_lines: List[int] = []
    allow_lines: Set[int] = set()
    if "typestate-lint" not in code.lower():
        return allow_file_lines, allow_lines
    lex = lex_rust2024_via_audit(code)
    for span in lex.comment_spans:
        for offset, seg in enumerate(span.text.splitlines()):
            cleaned = seg.strip()
            if cleaned.startswith("//") or cleaned.startswith("/*"):
                cleaned = cleaned[2:]
            if cleaned.endswith("*/"):
                cleaned = cleaned[:-2]
            comment = " ".join(cleaned.split()).lower()
            if "typestate-lint: allow-file" in comment or "typestate-lint:allow-file" in comment:
                allow_file_lines.append(span.line_no + offset)
            elif "typestate-lint: allow" in comment or "typestate-lint:allow" in comment:
                allow_lines.add(span.line_no + offset)
    if allow_lines:
        sanitized = list(code)
        for s, e in lex.literal_spans:
            for idx in range(s, e):
                if sanitized[idx] != "\n":
                    sanitized[idx] = " "
        exempt_lines, _ = compute_rust_exempted_lines(
            "".join(sanitized), lex, allow_re=TYPESTATE_LINT_ALLOW_RE
        )
        allow_lines |= exempt_lines - set(allow_file_lines)
    return allow_file_lines, allow_lines


def _check_typestate_builder_option_antipattern(
    code: str,
    loc_path: str,
    errors: List[str],
    line_offset: int = 0,
    *,
    require_inline_mod: bool = True,
    skip_cfg_test: bool = False,
    repo_root: pathlib.Path | None = None,
    crate_id: str | None = None,
) -> None:
    """Detect generic `*Builder<...>` structs using `Option<...>` + `fn build` `.unwrap_or_default()`."""
    allow_file_lines, allow_lines = _typestate_allow_directives(code)
    for ln in allow_file_lines:
        errors.append(
            f"{loc_path}:{line_offset + ln}: typestate lint: blanket `// typestate-lint: allow-file` "
            "directive is forbidden; use a narrow line-scoped `// typestate-lint: allow`"
        )
    if "Builder" not in code or "unwrap_or_default" not in code:
        return
    for finding in audit_ast_checks_via_audit(
        code, ["typestate_builder_option"],
        require_inline_mod=require_inline_mod, skip_cfg_test=skip_cfg_test,
        repo_root=repo_root, crate_id=crate_id,
    ):
        detail = str(finding.get("detail", ""))
        if not detail:
            continue
        finding_line = int(finding.get("line", 1))
        if finding_line in allow_lines or (finding_line - 1) in allow_lines:
            continue
        uod_line = line_offset + finding_line
        if line_offset > 0:
            detail = _offset_defined_at_line(detail, line_offset)
        errors.append(f"{loc_path}:{uod_line}: {detail}")


def verify_no_option_unwrap_or_default_in_typestate_builders(
    repo_root: pathlib.Path,
    errors: List[str],
    lesson_files: Optional[Sequence[pathlib.Path]] = None,
    *,
    scoped_crates: Optional[Set[str]] = None,
) -> None:
    """Reject `Option<...>` + `fn build` `.unwrap_or_default()` in generic Typestate Builders."""
    for root_name in RUST_WORKSPACE_ROOTS:
        code_root = repo_root / root_name
        if not snapshot_is_dir(code_root):
            continue
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(code_root, repo_root):
            if not snapshot_is_file(rs_file):
                continue
            rel = pathlib.PurePosixPath(_rel_rs_file)
            rel_posix = rel.as_posix()
            if scoped_crates is not None and (len(rel.parts) < 2 or rel.parts[1] not in scoped_crates):
                continue
            cid = crate_id_for_rs_path(rs_file, repo_root)
            if any(part in ("target", ".git") for part in rel.parts) or is_structural_only_rs_file(rel_posix, cid):
                continue
            _check_typestate_builder_option_antipattern(
                snapshot_read_text(rs_file), rel_posix, errors,
                require_inline_mod=False, skip_cfg_test=True, repo_root=repo_root, crate_id=cid,
            )

    if lesson_files is None:
        md_files: List[pathlib.Path] = []
        for track_dir in sorted(snapshot_iterdir(repo_root)):
            if not snapshot_is_dir(track_dir) or not is_course_track_dir(track_dir.name):
                continue
            md_files.extend(snapshot_glob_files(track_dir, "*.md"))
            for sub_dir in sorted(snapshot_iterdir(track_dir)):
                if snapshot_is_dir(sub_dir):
                    md_files.extend(snapshot_glob_files(sub_dir, "*.md"))
    else:
        md_files = list(lesson_files)

    for md_file in md_files:
        if not snapshot_is_file(md_file):
            continue
        rel = (_s.rel_posix(md_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(md_file, repo_root))
        for block in extract_fenced_blocks(md_file, snapshot_read_text(md_file)):
            if not block.info_tokens or block.info_tokens[0] != "rust" or should_skip_block(block) is not None:
                continue
            if classify_block(block)[0] in ("compile_fail", "runtime_fail"):
                continue
            _check_typestate_builder_option_antipattern(block.body, rel, errors, line_offset=block.line_no)

