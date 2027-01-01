"""Anti-regression guard enforcing `MonotonicWatermark` and `MonotonicReplayStore` usage."""

from __future__ import annotations

import pathlib
from typing import List, Tuple

from verifier.rust_audit import audit_ast_checks_via_audit, get_rust_symbol_index
from verifier.snapshot import snapshot_is_dir, snapshot_is_file, snapshot_read_text
from .horizon_prune_guard import verify_horizon_guarded_pruning_and_mqtt_ack_commits

_TTL_STORE_CLOCK_REL = "examples/ttl-store/src/clock.rs"
_TTL_STORE_REPLAY_REL = "examples/ttl-store/src/replay.rs"
_TTL_STORE_LIB_REL = "examples/ttl-store/src/lib.rs"
_LEVEL05_API_KEYS_REL = "examples/level-05-web-db/src/api_keys.rs"
_LEVEL05_REVOCATION_REL = "examples/level-05-web-db/src/auth/revocation.rs"
_LEVEL05_SESSIONS_REL = "examples/level-05-web-db/src/sessions.rs"
_SESSION_REGISTRY_REL = "examples/session-primitives/src/registry.rs"
_SESSION_COOKIE_REL = "examples/session-primitives/src/cookie.rs"

_REQUIRED_MONOTONIC_CONSUMERS: Tuple[Tuple[str, str], ...] = (
    ("examples/level-05-web-db/src/sessions.rs", "BlindedSessionRegistry"),
    ("examples/session-primitives/src/registry.rs", "MonotonicKeyedTtlStore"),
    ("examples/level-05-web-db/src/api_keys.rs", "AtomicMonotonicWatermark"),
    ("examples/level-06-web-security/src/protocol/webhook.rs", "MonotonicReplayStore"),
    ("examples/level-20-network-edge/src/transport/quic.rs", "MonotonicReplayStore"),
    ("examples/level-20-network-edge/src/routing_dns_edge/edge_cache.rs", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/zero_trust_security.rs", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/zero_trust_security/gateway.rs", "MonotonicReplayStore"),
    ("examples/level-20-network-edge/src/rpc_mqtt.rs", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/ip_link.rs", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/ip_link/nat.rs", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/http_edge/h2_reset.rs", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/cloud_primitives.rs", "MonotonicWatermark"),
    ("examples/idempotency-primitives/src/lib.rs", "MonotonicWatermark"),
    ("exercises/ex-20-network-edge/src/transport.rs", "MonotonicReplayStore"),
)

_REQUIRED_MONOTONIC_STRUCTS: Tuple[Tuple[str, str, str], ...] = (
    ("examples/session-primitives/src/registry.rs", "BlindedSessionRegistry", "MonotonicKeyedTtlStore"),
    ("examples/level-05-web-db/src/api_keys.rs", "ApiKeyStore", "AtomicMonotonicWatermark"),
    ("examples/ttl-store/src/keyed/store.rs", "MonotonicKeyedTtlStore", "AtomicMonotonicWatermark"),
    ("examples/level-06-web-security/src/protocol/webhook.rs", "WebhookNonceState", "MonotonicReplayStore"),
    ("examples/idempotency-primitives/src/lib.rs", "IdempotencyTables", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/transport/quic.rs", "QuicConnection", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/transport/quic.rs", "QuicConnection", "MonotonicReplayStore"),
    ("examples/level-20-network-edge/src/routing_dns_edge/edge_cache.rs", "EdgeCache", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/zero_trust_security.rs", "StatefulFirewall", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/zero_trust_security/gateway.rs", "ZeroTrustVerifier", "MonotonicReplayStore"),
    ("examples/level-20-network-edge/src/rpc_mqtt.rs", "MqttQosTracker", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/ip_link.rs", "NeighborCache", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/ip_link.rs", "DhcpLeaseTable", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/ip_link/nat.rs", "NatTable", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/http_edge/h2_reset.rs", "Http2ResetGuard", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/cloud_primitives.rs", "EdgeQueue", "MonotonicWatermark"),
)


def _audit_mono(raw: str) -> List[dict]:
    return audit_ast_checks_via_audit(raw, ["monotonic_replay"], skip_cfg_test=True)


def _append_mono_parse_errors(
    findings: List[dict],
    rel_path: str,
    errors: List[str],
    lint_name: str = "monotonic-replay-guard",
) -> bool:
    found = False
    for f in findings:
        if f.get("kind") == "parse_error":
            found = True
            line_no = int(f.get("line", 1) or 1)
            detail = str(f.get("detail", "")).strip() or "failed to parse Rust source"
            errors.append(f"{rel_path}:{line_no}: {lint_name} lint (parse_error): {detail}")
    return found


def _verify_atomic_self_verification_watermark_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject security stores that check `&self` verification against non-atomic watermarks
    or fail to advance `ApiKeyStore::clock_watermark` in `verify` / `rotate_with_grace`."""
    full_workspace = snapshot_is_file(repo_root / "examples" / "Cargo.toml") or snapshot_is_file(
        repo_root / _TTL_STORE_LIB_REL
    )
    l5_crate_dir = repo_root / "examples" / "level-05-web-db"

    for rel_path, _ in _REQUIRED_MONOTONIC_CONSUMERS:
        target = repo_root / rel_path
        if not snapshot_is_file(target):
            continue
        findings = _audit_mono(snapshot_read_text(target))
        if _append_mono_parse_errors(findings, rel_path, errors):
            continue
        for f in findings:
            kind = f.get("kind")
            if kind == "non_atomic_self_verify":
                errors.append(
                    f"{rel_path}:1: monotonic-replay-guard lint: security store with `&self` "
                    "verification path must use `AtomicMonotonicWatermark` instead of non-atomic "
                    "`MonotonicWatermark` so read-only verification advances the watermark"
                )
            elif kind == "readonly_self_verify":
                errors.append(
                    f"{rel_path}:1: monotonic-replay-guard lint: `&self` verification method "
                    "must advance `AtomicMonotonicWatermark` via `.observe(...)` instead of "
                    "read-only `.current()` / `.effective_now(...)`"
                )

    api_keys_path = repo_root / _LEVEL05_API_KEYS_REL
    if not snapshot_is_file(api_keys_path):
        if full_workspace or snapshot_is_file(l5_crate_dir / "Cargo.toml"):
            errors.append(
                f"{_LEVEL05_API_KEYS_REL}:1: monotonic-replay-guard lint: "
                "required API key store file is missing or renamed"
            )
        return

    api_findings = _audit_mono(snapshot_read_text(api_keys_path))
    _append_mono_parse_errors(api_findings, _LEVEL05_API_KEYS_REL, errors)
    kinds = {f.get("kind") for f in api_findings}
    if "l5_verify_bad" in kinds:
        errors.append(
            f"{_LEVEL05_API_KEYS_REL}:1: monotonic-replay-guard lint: `ApiKeyStore::verify` "
            "must advance `self.clock_watermark.observe(now_unix)` rather than reading `.current()`"
        )
    if "l5_rotate_bad" in kinds:
        errors.append(
            f"{_LEVEL05_API_KEYS_REL}:1: monotonic-replay-guard lint: "
            "`ApiKeyStore::rotate_with_grace` must stage `clock_watermark.stage(...)` "
            "(or `clock_watermark.effective_now(...)`), validate `checked_add(...)` "
            "before committing or calling `clock_watermark.observe(...)`, and never read `.current()`"
        )


def verify_revocation_tombstone_and_denylist_clock_guard(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Anti-regression guard for Level 5 fail-closed revocation invariants."""
    full_workspace = snapshot_is_file(repo_root / "examples" / "Cargo.toml") or snapshot_is_file(
        repo_root / _TTL_STORE_LIB_REL
    )
    l5_crate_dir = repo_root / "examples" / "level-05-web-db"

    api_keys_path = repo_root / _LEVEL05_API_KEYS_REL
    if snapshot_is_file(api_keys_path):
        api_findings = _audit_mono(snapshot_read_text(api_keys_path))
        _append_mono_parse_errors(api_findings, _LEVEL05_API_KEYS_REL, errors, "revocation-tombstone-guard")
        kinds = {f.get("kind") for f in api_findings}
        if "l5_revoke_ok" not in kinds:
            errors.append(
                f"{_LEVEL05_API_KEYS_REL}:1: revocation-tombstone-guard lint: "
                "`ApiKeyStore::revoke` must acquire the record via `occupied_entry(...)`, set "
                "`ApiKeyStatus::Revoked`, and call `update_expiry(None)` so revoked keys remain "
                "permanent tombstones that `prune_expired` never evicts"
            )
    elif full_workspace or snapshot_is_file(l5_crate_dir / "Cargo.toml"):
        errors.append(
            f"{_LEVEL05_API_KEYS_REL}:1: revocation-tombstone-guard lint: "
            "required API key store file is missing or renamed"
        )

    revocation_path = repo_root / _LEVEL05_REVOCATION_REL
    if not snapshot_is_file(revocation_path):
        if full_workspace or snapshot_is_dir(l5_crate_dir):
            errors.append(
                f"{_LEVEL05_REVOCATION_REL}:1: revocation-denylist-clock-guard lint: "
                "required JWT revocation denylist file is missing or renamed"
            )
        return

    rev_findings = _audit_mono(snapshot_read_text(revocation_path))
    _append_mono_parse_errors(rev_findings, _LEVEL05_REVOCATION_REL, errors, "revocation-denylist-clock-guard")
    kinds = {f.get("kind") for f in rev_findings}
    if "l5_revocation_clamping" in kinds:
        errors.append(
            f"{_LEVEL05_REVOCATION_REL}:1: revocation-denylist-clock-guard lint: "
            "`RevocationList` is a denylist and must NOT clamp wall-clock timestamps upward "
            "with `MonotonicWatermark`/`observe_now`/`effective_now` (upward clamping causes "
            "fail-open revocation bypasses on clock rollback)"
        )
    if "l5_is_revoked_ok" not in kinds:
        errors.append(
            f"{_LEVEL05_REVOCATION_REL}:1: revocation-denylist-clock-guard lint: "
            "`RevocationList::is_revoked_at` must evaluate denylist liveness via `get_live` "
            "against unclamped `now_unix`"
        )


def verify_level05_session_watermark_and_cookie_prefix_guard(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Anti-regression guard for Level 5 session verification and RFC 6265bis cookie prefixes."""
    full_workspace = snapshot_is_file(repo_root / "examples" / "Cargo.toml") or snapshot_is_file(
        repo_root / _TTL_STORE_LIB_REL
    )

    registry_path = repo_root / _SESSION_REGISTRY_REL
    if snapshot_is_file(registry_path):
        reg_findings = _audit_mono(snapshot_read_text(registry_path))
        _append_mono_parse_errors(reg_findings, _SESSION_REGISTRY_REL, errors, "session-watermark-lookup-guard")
        kinds = {f.get("kind") for f in reg_findings}
        if "l5_verify_status_blinded_ok" not in kinds and "l5_verify_status_blinded_bad" not in kinds:
            errors.append(
                f"{_SESSION_REGISTRY_REL}:1: session-watermark-lookup-guard lint: "
                "`BlindedSessionRegistry::verify_status_blinded` is missing"
            )
        elif "l5_verify_status_blinded_ok" not in kinds:
            errors.append(
                f"{_SESSION_REGISTRY_REL}:1: session-watermark-lookup-guard lint: "
                "`BlindedSessionRegistry::verify_status_blinded` must call "
                "`self.store.get(key)` BEFORE evaluating monotonic time via "
                "`self.store.effective_now(now_unix)` (or post-lookup `.observe_time(...)`) "
                "so unknown tokens cannot poison the monotonic watermark"
            )
    elif full_workspace:
        errors.append(
            f"{_SESSION_REGISTRY_REL}:1: session-watermark-lookup-guard lint: "
            "required session registry file is missing or renamed"
        )

    cookie_path = repo_root / _SESSION_COOKIE_REL
    if snapshot_is_file(cookie_path):
        cookie_findings = _audit_mono(snapshot_read_text(cookie_path))
        _append_mono_parse_errors(cookie_findings, _SESSION_COOKIE_REL, errors, "cookie-prefix-guard")
        kinds = {f.get("kind") for f in cookie_findings}
        if "l5_has_validate_cookie_fn" not in kinds or "l5_cookie_prefix_impl_ok" not in kinds:
            errors.append(
                f"{_SESSION_COOKIE_REL}:1: cookie-prefix-guard lint: "
                "`cookie.rs` must define `validate_cookie_name_and_prefix` using ASCII "
                "case-insensitive matching for both `__Host-` and `__Secure-` prefixes "
                "(no case-sensitive `.starts_with(\"__Host-\")`)"
            )
        if "l5_format_cookie_bad" in kinds:
            errors.append(
                f"{_SESSION_COOKIE_REL}:1: cookie-prefix-guard lint: "
                "`format_set_cookie_header` must delegate name/prefix validation to "
                "`validate_cookie_name_and_prefix`"
            )
    elif full_workspace:
        errors.append(
            f"{_SESSION_COOKIE_REL}:1: cookie-prefix-guard lint: "
            "required session cookie module is missing or renamed"
        )

    sessions_path = repo_root / _LEVEL05_SESSIONS_REL
    if snapshot_is_file(sessions_path):
        sess_findings = _audit_mono(snapshot_read_text(sessions_path))
        _append_mono_parse_errors(sess_findings, _LEVEL05_SESSIONS_REL, errors, "cookie-prefix-guard")
        kinds = {f.get("kind") for f in sess_findings}
        if "l5_cookie_case_sensitive_starts_with" in kinds:
            errors.append(
                f"{_LEVEL05_SESSIONS_REL}:1: cookie-prefix-guard lint: "
                "`sessions.rs` must not use case-sensitive `.starts_with(\"__Host-\")` / "
                "`.starts_with(\"__Secure-\")`; delegate to "
                "`session_primitives::validate_cookie_name_and_prefix`"
            )
        if "l5_has_session_cookie_config" in kinds and "l5_try_new_validates_cookie" not in kinds:
            errors.append(
                f"{_LEVEL05_SESSIONS_REL}:1: cookie-prefix-guard lint: "
                "`SessionCookieConfig::try_new` must call "
                "`session_primitives::validate_cookie_name_and_prefix`"
            )


def _sanitize_production_rust(raw_code: str) -> str:
    """Return `raw_code` unchanged; AST rules filter `#[cfg(test)]` and comments natively."""
    return raw_code


def _file_uses_required_type(raw_code: str, _prod_code: str, type_name: str) -> bool:
    """Return True iff `raw_code` references `type_name` as a real (non-PhantomData) type via AST."""
    return any(
        f.get("kind") == "uses_monotonic_type" and f.get("item_name") == type_name
        for f in _audit_mono(raw_code)
    )


def _struct_embeds_field_type(
    raw_code: str, _prod_code: str, struct_name: str, type_name: str
) -> bool:
    """Return True iff `struct_name` embeds a real (non-PhantomData) field of `type_name` via AST."""
    return any(
        f.get("kind") == "struct_embeds_monotonic"
        and f.get("item_name") == f"{struct_name}::{type_name}"
        for f in _audit_mono(raw_code)
    )


def _has_saturating_deadline(raw_code: str) -> bool:
    """Return True iff `raw_code` contains a saturating deadline addition via AST."""
    src = raw_code if "fn " in raw_code else f"fn _probe(now_unix: u64, ttl_secs: u64) {{ {raw_code} }}"
    return any(
        f.get("kind") == "saturating_deadline_arith"
        for f in _audit_mono(src)
    )


def _extract_struct_body(code: str, struct_name: str) -> Optional[str]:
    """Return the AST-extracted field signature text for `struct_name` (or None for unit/missing structs)."""
    idx = get_rust_symbol_index(code)
    for st in idx.structs:
        if st.name == struct_name:
            if not st.fields:
                return None
            return ", ".join(f"{f.name}: {f.ty}" for f in st.fields)
    return None


def _check_ttl_store_exports(repo_root: pathlib.Path, require_ttl_store_files: bool, errors: List[str]) -> None:
    clock_path = repo_root / _TTL_STORE_CLOCK_REL
    if snapshot_is_file(clock_path):
        idx = get_rust_symbol_index(snapshot_read_text(clock_path))
        pub_structs = {s.name for s in idx.structs if not s.in_cfg_test and s.visibility == "pub"}
        for name in ("MonotonicWatermark", "AtomicMonotonicWatermark"):
            if name not in pub_structs:
                errors.append(
                    f"{_TTL_STORE_CLOCK_REL}:1: monotonic-replay-guard lint: "
                    f"`ttl-store` must define `pub struct {name}`"
                )
    elif require_ttl_store_files:
        errors.append(
            f"{_TTL_STORE_CLOCK_REL}:1: monotonic-replay-guard lint: "
            "required `ttl-store` clock module is missing or renamed"
        )

    replay_path = repo_root / _TTL_STORE_REPLAY_REL
    if snapshot_is_file(replay_path):
        raw = snapshot_read_text(replay_path)
        idx = get_rust_symbol_index(raw)
        has_struct = any(not s.in_cfg_test and s.visibility == "pub" and s.name == "MonotonicReplayStore" for s in idx.structs)
        if not has_struct or not _file_uses_required_type(raw, _sanitize_production_rust(raw), "MonotonicWatermark"):
            errors.append(
                f"{_TTL_STORE_REPLAY_REL}:1: monotonic-replay-guard lint: "
                "`ttl-store` must define `pub struct MonotonicReplayStore` backed by `MonotonicWatermark`"
            )
    elif require_ttl_store_files:
        errors.append(
            f"{_TTL_STORE_REPLAY_REL}:1: monotonic-replay-guard lint: "
            "required `ttl-store` replay module is missing or renamed"
        )

    lib_path = repo_root / _TTL_STORE_LIB_REL
    if snapshot_is_file(lib_path):
        idx = get_rust_symbol_index(snapshot_read_text(lib_path))
        pub_use_text = " ".join(u.tree for u in idx.uses if not u.in_cfg_test and u.visibility.startswith("pub"))
        pub_structs = {s.name for s in idx.structs if not s.in_cfg_test and s.visibility == "pub"}
        for name in ("MonotonicWatermark", "AtomicMonotonicWatermark", "MonotonicReplayStore"):
            if name not in pub_use_text and name not in pub_structs:
                errors.append(
                    f"{_TTL_STORE_LIB_REL}:1: monotonic-replay-guard lint: "
                    f"`ttl-store` root must re-export `{name}`"
                )
    elif require_ttl_store_files:
        errors.append(
            f"{_TTL_STORE_LIB_REL}:1: monotonic-replay-guard lint: "
            "required `ttl-store` root lib file is missing or renamed"
        )


def _verify_checked_clock_deadlines_guard(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Forbid saturating clock helpers and saturating deadline arithmetic in monotonic consumers."""
    clock_path = repo_root / _TTL_STORE_CLOCK_REL
    if snapshot_is_file(clock_path):
        clock_findings = _audit_mono(snapshot_read_text(clock_path))
        _append_mono_parse_errors(clock_findings, _TTL_STORE_CLOCK_REL, errors, "clock-overflow-guard")
        if any(
            f.get("kind") == "forbidden_saturating_clock_fn"
            for f in clock_findings
        ):
            errors.append(
                f"{_TTL_STORE_CLOCK_REL}:1: clock-overflow-guard lint: saturating "
                "`MonotonicWatermark::observe_with_ttl` / `expires_at_unix` helpers are forbidden; "
                "use checked `try_observe_with_ttl` / `try_expires_at_unix`"
            )
    for rel_path, _ in _REQUIRED_MONOTONIC_CONSUMERS:
        target = repo_root / rel_path
        if not snapshot_is_file(target):
            continue
        raw = snapshot_read_text(target)
        consumer_findings = _audit_mono(raw)
        if _append_mono_parse_errors(consumer_findings, rel_path, errors, "clock-overflow-guard"):
            continue
        kinds = {f.get("kind") for f in consumer_findings}
        if "forbidden_observe_with_ttl_call" in kinds:
            errors.append(
                f"{rel_path}:1: clock-overflow-guard lint: saturating `.observe_with_ttl(...)` "
                "is forbidden in production code; use checked `FutureDeadline::after` or "
                "`.try_observe_with_ttl(...)`"
            )
        if _has_saturating_deadline(raw):
            errors.append(
                f"{rel_path}:1: clock-overflow-guard lint: saturating deadline arithmetic "
                "(`saturating_add`) is forbidden in monotonic clock consumers; validate "
                "`FutureDeadline::after` or `checked_add` before observing"
            )


def verify_monotonic_replay_watermark_guard(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Verify `ttl-store` provides `MonotonicWatermark`/`MonotonicReplayStore` and critical
    auth/replay/protocol consumers enforce monotonic watermark protection against clock rollback."""
    ttl_store_dir = repo_root / "examples" / "ttl-store"
    lib_path = repo_root / _TTL_STORE_LIB_REL
    full_workspace = snapshot_is_file(repo_root / "examples" / "Cargo.toml") or snapshot_is_file(lib_path)
    require_ttl_store_files = full_workspace or snapshot_is_file(ttl_store_dir / "Cargo.toml")

    _check_ttl_store_exports(repo_root, require_ttl_store_files, errors)

    for rel_path, required_type in _REQUIRED_MONOTONIC_CONSUMERS:
        target = repo_root / rel_path
        crate_dir = repo_root / pathlib.Path(rel_path).parts[0] / pathlib.Path(rel_path).parts[1]
        if not snapshot_is_file(target):
            if full_workspace or snapshot_is_dir(crate_dir):
                errors.append(
                    f"{rel_path}:1: monotonic-replay-guard lint: required monotonic consumer file "
                    f"is missing or renamed (expected `{required_type}`)"
                )
            continue
        raw = snapshot_read_text(target)
        if not _file_uses_required_type(raw, _sanitize_production_rust(raw), required_type):
            errors.append(
                f"{rel_path}:1: monotonic-replay-guard lint: must enforce monotonic clock protection "
                f"via `{required_type}` instead of wall-clock-only or raw replay maps"
            )

    for rel_path, struct_name, required_field_type in _REQUIRED_MONOTONIC_STRUCTS:
        target = repo_root / rel_path
        crate_dir = repo_root / pathlib.Path(rel_path).parts[0] / pathlib.Path(rel_path).parts[1]
        if not snapshot_is_file(target):
            if full_workspace or snapshot_is_dir(crate_dir):
                errors.append(
                    f"{rel_path}:1: monotonic-replay-guard lint: required struct file for "
                    f"`{struct_name}` is missing or renamed"
                )
            continue
        raw = snapshot_read_text(target)
        if _extract_struct_body(raw, struct_name) is None or not _struct_embeds_field_type(
            raw, _sanitize_production_rust(raw), struct_name, required_field_type
        ):
            errors.append(
                f"{rel_path}:1: monotonic-replay-guard lint: `pub struct {struct_name}` must embed "
                f"a `{required_field_type}` field to prevent clock-rollback resurrection"
            )

    _verify_atomic_self_verification_watermark_guard(repo_root, errors)
    _verify_checked_clock_deadlines_guard(repo_root, errors)
    verify_horizon_guarded_pruning_and_mqtt_ack_commits(repo_root, _REQUIRED_MONOTONIC_CONSUMERS, errors)
    verify_revocation_tombstone_and_denylist_clock_guard(repo_root, errors)
    verify_level05_session_watermark_and_cookie_prefix_guard(repo_root, errors)
