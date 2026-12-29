"""Anti-regression guard enforcing `MonotonicWatermark` and `MonotonicReplayStore` usage."""

from __future__ import annotations

import pathlib
from typing import List, Tuple

from verifier.snapshot import snapshot_is_dir, snapshot_is_file, snapshot_read_text

_TTL_STORE_CLOCK_REL = "examples/ttl-store/src/clock.rs"
_TTL_STORE_REPLAY_REL = "examples/ttl-store/src/replay.rs"
_TTL_STORE_LIB_REL = "examples/ttl-store/src/lib.rs"

_REQUIRED_MONOTONIC_CONSUMERS: Tuple[Tuple[str, str], ...] = (
    ("examples/level-05-web-db/src/auth/revocation.rs", "MonotonicWatermark"),
    ("examples/level-05-web-db/src/sessions.rs", "MonotonicWatermark"),
    ("examples/level-05-web-db/src/api_keys.rs", "MonotonicWatermark"),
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
    ("examples/level-20-network-edge/src/transport/quic.rs", "QuicConnection", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/routing_dns_edge/edge_cache.rs", "EdgeCache", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/zero_trust_security.rs", "StatefulFirewall", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/ip_link.rs", "NeighborCache", "MonotonicWatermark"),
)


def _extract_struct_body(text: str, struct_name: str) -> str | None:
    """Return the `{ ... }` field body of `pub struct <struct_name>`, or None if absent."""
    marker = f"pub struct {struct_name}"
    start = text.find(marker)
    if start == -1:
        return None
    brace_open = text.find("{", start + len(marker))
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


def verify_monotonic_replay_watermark_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify `ttl-store` provides `MonotonicWatermark`/`MonotonicReplayStore` and critical
    auth/replay/protocol consumers enforce monotonic watermark protection against clock rollback."""
    clock_path = repo_root / _TTL_STORE_CLOCK_REL
    if snapshot_is_file(clock_path):
        clock_text = snapshot_read_text(clock_path)
        if "pub struct MonotonicWatermark" not in clock_text:
            errors.append(
                f"{_TTL_STORE_CLOCK_REL}:1: monotonic-replay-guard lint: "
                "`ttl-store` must define `pub struct MonotonicWatermark`"
            )

    replay_path = repo_root / _TTL_STORE_REPLAY_REL
    if snapshot_is_file(replay_path):
        replay_text = snapshot_read_text(replay_path)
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
        lib_text = snapshot_read_text(lib_path)
        for symbol in ("MonotonicWatermark", "MonotonicReplayStore"):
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
        text = snapshot_read_text(target)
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
        body = _extract_struct_body(snapshot_read_text(target), struct_name)
        if body is None or required_field_type not in body:
            errors.append(
                f"{rel_path}:1: monotonic-replay-guard lint: `pub struct {struct_name}` must "
                f"embed a `{required_field_type}` field to prevent clock-rollback resurrection"
            )
