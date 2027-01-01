"""Submodule `exercise_security_parity` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional, Sequence
from verifier.core import (
    CANONICAL_PORT_REJECTION_VECTORS, EX05_ALG_NONE_WHITESPACE_VECTORS, EX05_JWKS_COOLDOWN_VECTORS,
    EX05_OIDC_AZP_TEMPORAL_VECTORS, EX09_TOKEN_LIFETIME_VECTORS, EX10_NOSTD_PARITY_VECTORS,
    EX11_HARDENING_PARITY_VECTORS, TYPESTATE_LINT_ALLOW_FILE_RE, TYPESTATE_LINT_ALLOW_RE,
    extract_fenced_blocks, parse_workspace_members, split_top_level_commas,
)
from verifier.core.rust_text_helpers import has_copy_or_clone, has_public_fields
from verifier.rust_audit import (
    audit_ast_checks_via_audit, classify_block, crate_id_for_rs_path, get_rust_symbol_index,
    is_structural_only_rs_file, lex_rust2024_via_audit, run_ex_guard_audit_batch,
    should_skip_block, strip_line_comments,
)
from verifier.snapshot import RUST_WORKSPACE_ROOTS, get_active_snapshot, is_course_track_dir, snapshot_glob_files, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_iter_rs_files, snapshot_iterdir, snapshot_read_text, snapshot_rel_posix, snapshot_resolve

from .bounded_security_maps import verify_bounded_security_maps_guard
from .level20_exercise_parity import verify_level20_exercise_security_parity
from .plaintext_secret_guard import _verify_ex05_api_keys_parity, _verify_ex05_session_cookie_parity
from .preauth_error_zero import (
    _EX10_FN_CALL_VECTORS, _EX10_HARDENED_XDP_PARITY_VECTORS, _EX10_MMIO_REQUIRED_GUARD_CALLS,
    _has_rust_fn_call_site, _read_rs_tree_text,
)

_RUST_PATH_ATTR_PREFIX_RE = re.compile(r"#\s*\[\s*path\s*=\s*")
_RUST_QUOTED_PATH_RE = re.compile(r'"([^"]+)"')

def _read_ex10_mmio_masked_code(ex10_mmio: pathlib.Path) -> str:
    """Return Rust-lexed masked code for `mmio.rs` plus any `#[path = "..."]` / `mmio_tests.rs` companion."""
    mmio_text = snapshot_read_text(ex10_mmio)
    mmio_masked = lex_rust2024_via_audit(mmio_text).masked_code
    parts: List[str] = [mmio_masked]
    base_dir = snapshot_resolve(ex10_mmio.parent)
    seen: set[pathlib.Path] = {snapshot_resolve(ex10_mmio)}
    candidates: List[pathlib.Path] = []
    for match in _RUST_PATH_ATTR_PREFIX_RE.finditer(mmio_masked):
        quoted = _RUST_QUOTED_PATH_RE.match(mmio_text[match.end() :])
        if quoted is not None:
            candidates.append(ex10_mmio.parent / quoted.group(1))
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


def _has_owned_param_type(params: str, ty_name: str) -> bool:
    pat = re.compile(rf"(?:[A-Za-z_]\w*::)*{re.escape(ty_name)}")
    return any(pat.fullmatch(re.sub(r"\s+", "", p.split(":", 1)[1])) for p in split_top_level_commas(params) if ":" in p)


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
            mp_code = lex_rust2024_via_audit(snapshot_read_text(mp_file)).masked_code
            if not _has_non_test_drop_impl(mp_idx, "MultipartUploadGuard"):
                errors.append(f"{mp_rel}: security-parity lint: `MultipartUploadGuard` must implement `Drop` for RAII multipart cleanup")
            if has_copy_or_clone(mp_code, mp_idx, "MultipartUploadGuard"):
                errors.append(f"{mp_rel}: security-parity lint: affine `MultipartUploadGuard` must not derive or implement `Copy`/`Clone`")
            if has_public_fields(mp_idx, "MultipartUploadGuard"):
                errors.append(f"{mp_rel}: security-parity lint: `MultipartUploadGuard` must keep all fields private to protect RAII upload state")
            if re.search(r"\bfn\s+begin_multipart\b[^{]*->\s*Result\s*<\s*u64\b", mp_code, re.S):
                errors.append(f"{mp_rel}: security-parity lint: `begin_multipart` must return `MultipartUploadGuard`, not raw `u64`")
            if re.search(r"\bfn\s+upload_part\s*\([^)]*:\s*u16\b", mp_code, re.S) or not re.search(r"\bfn\s+upload_part\s*\([^)]*\bNonZeroU16\b", mp_code, re.S):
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
            cp_code = lex_rust2024_via_audit(snapshot_read_text(cp_file)).masked_code
            if re.search(r"\bpub\s+lease_token\s*:\s*u64\b", cp_code):
                errors.append(f"{cp_rel}: security-parity lint: `QueueMessage` must not expose `pub lease_token: u64`; use affine `QueueLease`")
            if has_copy_or_clone(cp_code, cp_idx, "QueueLease"):
                errors.append(f"{cp_rel}: security-parity lint: affine `QueueLease` must not derive or implement `Copy`/`Clone`")
            if has_public_fields(cp_idx, "QueueLease"):
                errors.append(f"{cp_rel}: security-parity lint: `QueueLease` must keep all fields private to prevent lease forgery")
            for fn_name in ("ack", "nack"):
                m = re.search(rf"\bpub\s+fn\s+{fn_name}\s*\(([^)]*)\)", cp_code, re.S)
                if m and (not _has_owned_param_type(m.group(1), "QueueLease") or len(re.findall(r":\s*u64\b", m.group(1))) >= 2):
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
            dq_code = lex_rust2024_via_audit(snapshot_read_text(dq_file)).masked_code
            if has_copy_or_clone(dq_code, dq_idx, "FencedLease"):
                errors.append(f"{dq_rel}: security-parity lint: affine `FencedLease` must not derive or implement `Copy`/`Clone`")
            if re.search(r"\bfn\s+claim_lease\b[^{]*->\s*Option\s*<\s*u64\b", dq_code, re.S) or not re.search(r"\bfn\s+claim_lease\b[^{]*->\s*(?:Option\s*<\s*FencedLease\s*>|Result\s*<\s*FencedLease\s*,)", dq_code, re.S):
                errors.append(f"{dq_rel}: security-parity lint: `FencedLeaseTracker::claim_lease` must return `Option<FencedLease>` or `Result<FencedLease, ...>`, not `Option<u64>`")
            m_ack = re.search(r"\bpub\s+fn\s+ack_lease\s*\(([^)]*)\)", dq_code, re.S)
            if m_ack and ("FencedLease" not in m_ack.group(1) or re.search(r":\s*u64\b", m_ack.group(1))):
                errors.append(f"{dq_rel}: security-parity lint: `FencedLeaseTracker::ack_lease` must consume `FencedLease`, not raw `u64`")


def _verify_l5_l6_hardening_parity(repo_root: pathlib.Path, errors: List[str], scoped_crates: Optional[set[str]]) -> None:
    """Enforce Zeroize/ZeroizeOnDrop, MonotonicKeyedTtlStore, and checked ClockOverflow in L5/L6 exercises."""
    snap = get_active_snapshot(repo_root)
    rel_of = lambda p: snap.rel_posix(p) if snap is not None else snapshot_rel_posix(p, repo_root)
    if scoped_crates is None or "ex-06-web-security" in scoped_crates:
        auth_rs = repo_root / "exercises" / "ex-06-web-security" / "src" / "auth_access.rs"
        if snapshot_is_file(auth_rs):
            rel, idx, code = rel_of(auth_rs), get_rust_symbol_index(auth_rs), lex_rust2024_via_audit(snapshot_read_text(auth_rs)).masked_code
            if "struct Secret" in code and (not _has_non_test_drop_impl(idx, "Secret") or "ZeroizeOnDrop" not in code or not re.search(r"\bpub\s+struct\s+Secret\s*<\s*T\s*:\s*Zeroize\b", code)):
                errors.append(f"{rel}: security-parity lint: `Secret<T: Zeroize>` must implement `Drop` (`zeroize()`) and `ZeroizeOnDrop`")
        totp_rs = repo_root / "exercises" / "ex-06-web-security" / "src" / "modern_auth" / "webauthn_totp.rs"
        if snapshot_is_file(totp_rs):
            rel, code = rel_of(totp_rs), lex_rust2024_via_audit(snapshot_read_text(totp_rs)).masked_code
            if "struct TotpReplayGuard" in code and ("MonotonicKeyedTtlStore" not in code or "ZeroizeOnDrop" not in code or re.search(r"\bhigh_water\s*:\s*HashMap\s*<", code)):
                errors.append(f"{rel}: security-parity lint: `TotpReplayGuard` must use `MonotonicKeyedTtlStore` and `ZeroizeOnDrop` (not unbounded `HashMap`)")
    if scoped_crates is None or "ex-05-web-db" in scoped_crates:
        for rel_sub, guard_sym, names, bad_pat in (("web_forms.rs", "ServerSessionStore", "ServerSessionStore", r"\bsessions\s*:\s*HashMap\s*<|now_unix\.saturating_add\s*\(\s*ttl_secs\s*\)"), ("auth_tokens.rs", "RefreshTokenStore", "RefreshTokenStore/JtiRevocationStore", r"\b(?:records\s*:\s*HashMap\s*<\s*String\s*,\s*RefreshRecord|revoked\s*:\s*HashMap\s*<\s*String\s*,\s*u64)")):
            target = repo_root / "exercises" / "ex-05-web-db" / "src" / rel_sub
            if snapshot_is_file(target):
                rel, code = rel_of(target), lex_rust2024_via_audit(snapshot_read_text(target)).masked_code
                if guard_sym in code and (any(tok not in code for tok in ("MonotonicKeyedTtlStore", "ZeroizeOnDrop", "ClockOverflow")) or re.search(bad_pat, code)):
                    errors.append(f"{rel}: security-parity lint: `{names}` must use `MonotonicKeyedTtlStore`, `ZeroizeOnDrop`, and checked `ClockOverflow`")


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
                    if not re.search(rf"\b{re.escape(vec)}\s*\(", ex10_code):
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


_DEFINED_AT_LINE_RE = re.compile(r"\(defined at line (\d+)\)")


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
    for allow_m in TYPESTATE_LINT_ALLOW_FILE_RE.finditer(code):
        ln = line_offset + code.count("\n", 0, allow_m.start()) + 1
        errors.append(f"{loc_path}:{ln}: typestate lint: blanket `// typestate-lint: allow-file` directive is forbidden; use a narrow line-scoped `// typestate-lint: allow`")
    if TYPESTATE_LINT_ALLOW_RE.search(code) or "Builder" not in code or "unwrap_or_default" not in code:
        return
    for finding in audit_ast_checks_via_audit(
        code, ["typestate_builder_option"],
        require_inline_mod=require_inline_mod, skip_cfg_test=skip_cfg_test,
        repo_root=repo_root, crate_id=crate_id,
    ):
        detail = str(finding.get("detail", ""))
        if not detail:
            continue
        uod_line = line_offset + int(finding.get("line", 1))
        if line_offset > 0:
            detail = _DEFINED_AT_LINE_RE.sub(lambda m: f"(defined at line {int(m.group(1)) + line_offset})", detail)
        errors.append(f"{loc_path}:{uod_line}: {detail}")


def verify_no_option_unwrap_or_default_in_typestate_builders(
    repo_root: pathlib.Path,
    errors: List[str],
    lesson_files: Optional[Sequence[pathlib.Path]] = None,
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


def verify_examples_target_feature_safety(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Reject `#[target_feature(...)]` combined with `unsafe fn` and safe `unsafe fn` trampolines across `examples/`."""
    examples_dir = repo_root / "examples"
    if not snapshot_is_dir(examples_dir):
        return
    trampoline_reqs: List[dict[str, object]] = []
    for _rel_rs_file, rs_file in snapshot_iter_rs_entries(examples_dir, repo_root):
        rel_path = pathlib.PurePosixPath(_rel_rs_file)
        if any(part in (".git", "target") for part in rel_path.parts):
            continue
        rel_posix = rel_path.as_posix()
        for fn in get_rust_symbol_index(rs_file).functions:
            if fn.has_target_feature and fn.is_unsafe:
                errors.append(
                    f"{rel_posix}:{fn.start_line}: target-feature-safety lint: "
                    f"`#[target_feature(...)]` function `{fn.name}` must be a safe `fn` under "
                    "Rust 2024 (use capability tokens and scoped `unsafe` blocks with `// SAFETY:` instead of `unsafe fn`)"
                )
        text = snapshot_read_text(rs_file)
        if "unsafe" in text and "fn" in text and not is_structural_only_rs_file(rel_posix, crate_id_for_rs_path(rs_file, repo_root)):
            trampoline_reqs.append({"id": rel_posix, "source": text, "checks": ["safe_unsafe_fn_trampoline"]})
    if trampoline_reqs:
        if get_active_snapshot(repo_root) is not None:
            for req in trampoline_reqs:
                rel_posix = str(req["id"])
                for finding in audit_ast_checks_via_audit(str(req["source"]), ("safe_unsafe_fn_trampoline",), require_inline_mod=False, skip_cfg_test=True, repo_root=repo_root):
                    errors.append(f"{rel_posix}:{int(finding.get('line', 1))}: target-feature-safety lint: {finding.get('detail', '')}")
        else:
            batch_out = run_ex_guard_audit_batch(trampoline_reqs, repo_root=repo_root)
            for req in trampoline_reqs:
                rel_posix = str(req["id"])
                for finding in (batch_out.get(rel_posix) or {}).get("findings") or ():
                    if finding.get("audit") == "safe_unsafe_fn_trampoline":
                        errors.append(f"{rel_posix}:{int(finding.get('line', 1))}: target-feature-safety lint: {finding.get('detail', '')}")


ALLOWED_GLOBAL_ALLOC_FILE = "examples/rl-alloc-counter/src/lib.rs"

REQUIRED_ALLOC_BUDGET_EXERCISES = (
    "ex-01-ownership", "ex-02-typestate", "ex-03-errors-and-macros", "ex-04-atomics",
    "ex-05-web-db", "ex-06-web-security", "ex-07-unsafe-ffi", "ex-08-perf-swar",
    "ex-09-constant-time", "ex-10-nostd-mmio", "ex-11-hardening", "ex-12-invariants",
    "ex-20-network-edge",
)


_RL_ALLOC_COUNTER_PATH_RE = re.compile(r"rl[-_]alloc[-_]counter")
_COUNTING_ALLOCATOR_REF_RE = re.compile(r"\b(?:CountingAllocator|rl_alloc_counter)\b")


def verify_no_contains_key_before_insert(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Flag `<map>.contains_key(<k>)` followed by `<map>.insert(<k>, ...)` on the same map/key in `src/`."""
    reqs: List[dict[str, object]] = []
    for root_name in RUST_WORKSPACE_ROOTS:
        workspace_dir = repo_root / root_name
        if not snapshot_is_dir(workspace_dir):
            continue
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(workspace_dir, repo_root):
            rel_path = pathlib.PurePosixPath(_rel_rs_file)
            if any(part in (".git", "target", "tests", "drills") for part in rel_path.parts):
                continue
            rel_posix = rel_path.as_posix()
            if "src" not in rel_path.parts or rs_file.name.endswith("_tests.rs"):
                continue
            if is_structural_only_rs_file(rel_posix, crate_id_for_rs_path(rs_file, repo_root)):
                continue
            text = snapshot_read_text(rs_file)
            has_probe = "contains_key" in text and any(m in text for m in (".insert(", ".get(", ".get_ref(", ".get_mut(", ".get_key_value(", "::insert(", "::get(", "::get_mut("))
            if not has_probe and not ("split_whitespace" in text and ".join(" in text):
                continue
            reqs.append({"id": rel_posix, "source": text, "checks": ["contains_key_before_insert"]})
    if not reqs:
        return
    if get_active_snapshot(repo_root) is not None:
        for req in reqs:
            rel_posix = str(req["id"])
            for finding in audit_ast_checks_via_audit(str(req["source"]), ("contains_key_before_insert",), require_inline_mod=False, skip_cfg_test=True, repo_root=repo_root):
                errors.append(f"{rel_posix}:{int(finding.get('line', 1))}: {finding.get('detail', '')}")
        return
    batch_out = run_ex_guard_audit_batch(reqs, repo_root=repo_root)
    for req in reqs:
        rel_posix = str(req["id"])
        for finding in (batch_out.get(rel_posix) or {}).get("findings") or ():
            if finding.get("audit") == "contains_key_before_insert":
                errors.append(f"{rel_posix}:{int(finding.get('line', 1))}: {finding.get('detail', '')}")


def verify_single_global_alloc_harness(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce single `GlobalAlloc` implementation, single-test dev-dependency harness hygiene,
    allocation-budget integration test coverage across `examples/` and all 12 learner `exercises/`,
    and single-probe `HashMap::entry` lookups."""
    crates_with_alloc_budget_test: set[tuple[str, str]] = set()

    for root_name in RUST_WORKSPACE_ROOTS:
        workspace_dir = repo_root / root_name
        if not snapshot_is_dir(workspace_dir):
            continue
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(workspace_dir, repo_root):
            rel_path = pathlib.PurePosixPath(_rel_rs_file)
            if any(part in (".git", "target") for part in rel_path.parts):
                continue
            rel_posix = rel_path.as_posix()
            if rel_posix == ALLOWED_GLOBAL_ALLOC_FILE:
                continue
            sym_idx = get_rust_symbol_index(rs_file)
            for imp in sym_idx.impls:
                if imp.is_unsafe and imp.trait_name == "GlobalAlloc":
                    errors.append(
                        f"{rel_posix}:{imp.start_line}: global-alloc-harness lint: "
                        f"duplicate `unsafe impl GlobalAlloc` is forbidden outside "
                        f"`{ALLOWED_GLOBAL_ALLOC_FILE}` (reuse `rl_alloc_counter::CountingAllocator` instead)"
                    )

            is_integration_test = (
                len(rel_path.parts) >= 4
                and rel_path.parts[0] == root_name
                and rel_path.parts[2] == "tests"
            )
            has_global_alloc = any(c.has_global_allocator for c in sym_idx.consts)
            code_text = strip_line_comments(snapshot_read_text(rs_file)) if is_integration_test else ""
            has_alloc_suite = is_integration_test and "allocation_budget_suite!" in code_text
            if is_integration_test and (has_global_alloc or has_alloc_suite):
                crate_name = rel_path.parts[1]
                test_fns = [fn for fn in sym_idx.functions if fn.is_test]
                if not (root_name == "examples" and crate_name == "rl-alloc-counter"):
                    if len(test_fns) > 1 or (has_alloc_suite and test_fns):
                        bad_fn = test_fns[0] if has_alloc_suite else test_fns[1]
                        total_tests = len(test_fns) + (1 if has_alloc_suite else 0)
                        errors.append(f"{rel_posix}:{bad_fn.start_line}: global-alloc-harness lint: `#[global_allocator]` integration test binary defines {total_tests} `#[test]` functions; combine all allocation-budget checks into a single sequential `#[test]` function so lock-free `CountingAllocator` counters cannot race under parallel `cargo test`")
                for mod in sym_idx.mods:
                    if mod.path_attr and _RL_ALLOC_COUNTER_PATH_RE.search(mod.path_attr):
                        errors.append(f"{rel_posix}:{mod.start_line}: global-alloc-harness lint: `#[global_allocator]` integration test must import `rl-alloc-counter` via `[dev-dependencies]` in `Cargo.toml` instead of `#[path = ...]`")
                if len(rel_path.parts) == 4 and (has_alloc_suite or (test_fns and _COUNTING_ALLOCATOR_REF_RE.search(code_text))):
                    crates_with_alloc_budget_test.add((root_name, crate_name))

    examples_manifest = repo_root / "examples" / "Cargo.toml"
    if snapshot_is_file(examples_manifest):
        for member in parse_workspace_members(examples_manifest):
            if "/" not in member and member not in ("rl-alloc-counter", "rl-snippet-harness") and ("examples", member) not in crates_with_alloc_budget_test:
                errors.append(f"examples/{member}: global-alloc-harness lint: missing `rl-alloc-counter` `#[global_allocator]` allocation-budget integration test under `tests/*.rs`")

    exercises_manifest = repo_root / "exercises" / "Cargo.toml"
    if snapshot_is_file(exercises_manifest):
        exercise_members = set(parse_workspace_members(exercises_manifest))
        for member in REQUIRED_ALLOC_BUDGET_EXERCISES:
            if member in exercise_members and ("exercises", member) not in crates_with_alloc_budget_test:
                errors.append(f"exercises/{member}: global-alloc-harness lint: missing `rl-alloc-counter` `#[global_allocator]` allocation-budget integration test under `tests/*.rs`")

    verify_no_contains_key_before_insert(repo_root, errors)


_PUB_FN_START_RE = re.compile(r"\bpub\s+(?:async\s+)?(?:const\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b")
