"""Anti-regression guard enforcing `MonotonicWatermark` and `MonotonicReplayStore` usage."""

from __future__ import annotations

import pathlib
import re
from typing import List, Tuple

from verifier.rust_audit import lex_rust2024_via_audit, strip_cfg_test_via_audit
from verifier.snapshot import snapshot_is_dir, snapshot_is_file, snapshot_read_text

_TTL_STORE_CLOCK_REL = "examples/ttl-store/src/clock.rs"
_TTL_STORE_REPLAY_REL = "examples/ttl-store/src/replay.rs"
_TTL_STORE_LIB_REL = "examples/ttl-store/src/lib.rs"
_LEVEL05_API_KEYS_REL = "examples/level-05-web-db/src/api_keys.rs"
_LEVEL05_REVOCATION_REL = "examples/level-05-web-db/src/auth/revocation.rs"

# Allowlist / active-TTL / replay-protection consumers MUST clamp clocks upward via
# MonotonicWatermark or MonotonicReplayStore so clock rollbacks cannot extend validity
# or resurrect expired nonces/sessions/keys.
# Denylist stores (such as JWT `RevocationList`) are intentionally excluded here and
# verified by `verify_revocation_tombstone_and_denylist_clock_guard` instead, because
# clamping a denylist clock upward causes fail-open revocation bypasses on rollback.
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
    ("examples/level-20-network-edge/src/cloud_primitives.rs", "MonotonicWatermark"),
    ("examples/idempotency-primitives/src/lib.rs", "MonotonicWatermark"),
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
    ("examples/level-20-network-edge/src/cloud_primitives.rs", "EdgeQueue", "MonotonicWatermark"),
)


def _sanitize_production_rust(text: str) -> str:
    """Strip `#[cfg(test)]` items, comments, and literals from Rust source."""
    return lex_rust2024_via_audit(strip_cfg_test_via_audit(text)).masked_code


def _extract_brace_block_from(text: str, start_idx: int) -> str | None:
    """Return the `{ ... }` body starting at or after `start_idx`, or None if absent."""
    brace_open = text.find("{", start_idx)
    if brace_open == -1:
        return None
    depth = 0
    for idx in range(brace_open, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[brace_open : idx + 1]
    return None


def _extract_brace_block(text: str, marker: str) -> str | None:
    """Return the `{ ... }` body following `marker`, or None if absent."""
    start = text.find(marker)
    if start == -1:
        return None
    return _extract_brace_block_from(text, start + len(marker))


def _verify_atomic_self_verification_watermark_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject security stores that check `&self` verification against non-atomic watermarks
    or fail to advance `ApiKeyStore::clock_watermark` in `verify` / `rotate_with_grace`."""
    for rel_path, _ in _REQUIRED_MONOTONIC_CONSUMERS:
        target = repo_root / rel_path
        if not snapshot_is_file(target):
            continue
        code = _sanitize_production_rust(snapshot_read_text(target))
        self_verify_matches = list(
            re.finditer(r"\bfn\s+verify\w*\s*(?:<[^>]*>)?\s*\(\s*&self\b", code)
        )
        if not self_verify_matches:
            continue
        if re.search(r":\s*MonotonicWatermark\b", code):
            errors.append(
                f"{rel_path}:1: monotonic-replay-guard lint: security store with `&self` "
                "verification path must use `AtomicMonotonicWatermark` instead of non-atomic "
                "`MonotonicWatermark` so read-only verification advances the watermark"
            )
        for match in self_verify_matches:
            body = _extract_brace_block_from(code, match.end())
            if body is not None and re.search(
                r"(?:watermark|clock\w*)\s*\.\s*(?:current|effective_now)\s*\(", body
            ):
                errors.append(
                    f"{rel_path}:1: monotonic-replay-guard lint: `&self` verification method "
                    "must advance `AtomicMonotonicWatermark` via `.observe(...)` instead of "
                    "read-only `.current()` / `.effective_now(...)`"
                )

    api_keys_path = repo_root / _LEVEL05_API_KEYS_REL
    if snapshot_is_file(api_keys_path):
        api_keys_code = _sanitize_production_rust(snapshot_read_text(api_keys_path))
        for fn_marker in ("pub fn verify(", "pub fn rotate_with_grace("):
            fn_body = _extract_brace_block(api_keys_code, fn_marker)
            if fn_body is None:
                continue
            if "clock_watermark.observe(" not in fn_body or ".current(" in fn_body:
                errors.append(
                    f"{_LEVEL05_API_KEYS_REL}:1: monotonic-replay-guard lint: "
                    f"`ApiKeyStore::{fn_marker.split()[2].rstrip('(')}` must advance "
                    "`self.clock_watermark.observe(now_unix)` rather than reading `.current()`"
                )


def _extract_struct_body(text: str, struct_name: str) -> str | None:
    """Return the `{ ... }` field body of `[pub[(...)]] struct <struct_name>`, or None if absent."""
    match = re.search(rf"\b(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+{re.escape(struct_name)}\b", text)
    if match is None:
        return None
    brace_open = text.find("{", match.end())
    if brace_open == -1:
        return None
    depth = 0
    for idx in range(brace_open, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[brace_open : idx + 1]
    return None


def verify_revocation_tombstone_and_denylist_clock_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Anti-regression guard for Level 5 fail-closed revocation invariants:
    1. `ApiKeyStore::revoke` must detach TTL expiry via `occupied_entry` + `update_expiry(None)`
       so revoked keys become permanent tombstones never evicted by `prune_expired`.
    2. `RevocationList` (JWT denylist) must NOT clamp timestamps upward with `MonotonicWatermark`,
       and must evaluate `is_revoked_at` / `revoke_until_inner` against unclamped `now_unix`."""
    full_workspace = snapshot_is_file(repo_root / _TTL_STORE_LIB_REL)
    l5_crate_dir = repo_root / "examples" / "level-05-web-db"

    # 1) ApiKeyStore::revoke tombstone detachment guard.
    api_keys_path = repo_root / _LEVEL05_API_KEYS_REL
    if snapshot_is_file(api_keys_path):
        api_keys_code = _sanitize_production_rust(snapshot_read_text(api_keys_path))
        revoke_body = _extract_brace_block(api_keys_code, "pub fn revoke(")
        if (
            revoke_body is None
            or "occupied_entry(" not in revoke_body
            or "ApiKeyStatus::Revoked" not in revoke_body
            or "update_expiry(None)" not in revoke_body
        ):
            errors.append(
                f"{_LEVEL05_API_KEYS_REL}:1: revocation-tombstone-guard lint: "
                "`ApiKeyStore::revoke` must acquire the record via `occupied_entry(...)`, set "
                "`ApiKeyStatus::Revoked`, and call `update_expiry(None)` so revoked keys remain "
                "permanent tombstones that `prune_expired` never evicts"
            )

    # 2) RevocationList denylist non-clamping clock guard.
    revocation_path = repo_root / _LEVEL05_REVOCATION_REL
    if not snapshot_is_file(revocation_path):
        if full_workspace or snapshot_is_dir(l5_crate_dir):
            errors.append(
                f"{_LEVEL05_REVOCATION_REL}:1: revocation-denylist-clock-guard lint: "
                "required JWT revocation denylist file is missing or renamed"
            )
        return

    rev_code = _sanitize_production_rust(snapshot_read_text(revocation_path))
    if (
        "MonotonicWatermark" in rev_code
        or "observe_now(" in rev_code
        or "effective_now(" in rev_code
    ):
        errors.append(
            f"{_LEVEL05_REVOCATION_REL}:1: revocation-denylist-clock-guard lint: "
            "`RevocationList` is a denylist and must NOT clamp wall-clock timestamps upward "
            "with `MonotonicWatermark`/`observe_now`/`effective_now` (upward clamping causes "
            "fail-open revocation bypasses on clock rollback)"
        )

    is_revoked_body = _extract_brace_block(rev_code, "pub fn is_revoked_at(")
    if (
        is_revoked_body is None
        or "get_live(" not in is_revoked_body
        or "now_unix" not in is_revoked_body
    ):
        errors.append(
            f"{_LEVEL05_REVOCATION_REL}:1: revocation-denylist-clock-guard lint: "
            "`RevocationList::is_revoked_at` must evaluate denylist liveness via `get_live` "
            "against unclamped `now_unix`"
        )


def verify_monotonic_replay_watermark_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify `ttl-store` provides `MonotonicWatermark`/`MonotonicReplayStore` and critical
    auth/replay/protocol consumers enforce monotonic watermark protection against clock rollback."""
    clock_path = repo_root / _TTL_STORE_CLOCK_REL
    if snapshot_is_file(clock_path):
        clock_text = _sanitize_production_rust(snapshot_read_text(clock_path))
        for struct_name in ("MonotonicWatermark", "AtomicMonotonicWatermark"):
            if f"pub struct {struct_name}" not in clock_text:
                errors.append(
                    f"{_TTL_STORE_CLOCK_REL}:1: monotonic-replay-guard lint: "
                    f"`ttl-store` must define `pub struct {struct_name}`"
                )

    replay_path = repo_root / _TTL_STORE_REPLAY_REL
    if snapshot_is_file(replay_path):
        replay_text = _sanitize_production_rust(snapshot_read_text(replay_path))
        if (
            "pub struct MonotonicReplayStore" not in replay_text
            or "MonotonicWatermark" not in replay_text
        ):
            errors.append(
                f"{_TTL_STORE_REPLAY_REL}:1: monotonic-replay-guard lint: "
                "`ttl-store` must define `pub struct MonotonicReplayStore` backed by `MonotonicWatermark`"
            )

    lib_path = repo_root / _TTL_STORE_LIB_REL
    if snapshot_is_file(lib_path):
        lib_text = _sanitize_production_rust(snapshot_read_text(lib_path))
        for symbol in ("MonotonicWatermark", "AtomicMonotonicWatermark", "MonotonicReplayStore"):
            if symbol not in lib_text:
                errors.append(
                    f"{_TTL_STORE_LIB_REL}:1: monotonic-replay-guard lint: "
                    f"`ttl-store` root must re-export `{symbol}`"
                )

    full_workspace = snapshot_is_file(lib_path)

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
        text = _sanitize_production_rust(snapshot_read_text(target))
        if required_type not in text:
            errors.append(
                f"{rel_path}:1: monotonic-replay-guard lint: must enforce monotonic clock "
                f"protection via `{required_type}` instead of wall-clock-only or raw replay maps"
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
        body = _extract_struct_body(_sanitize_production_rust(snapshot_read_text(target)), struct_name)
        if body is None or required_field_type not in body:
            errors.append(
                f"{rel_path}:1: monotonic-replay-guard lint: `pub struct {struct_name}` must "
                f"embed a `{required_field_type}` field to prevent clock-rollback resurrection"
            )

    _verify_atomic_self_verification_watermark_guard(repo_root, errors)
    verify_revocation_tombstone_and_denylist_clock_guard(repo_root, errors)
