"""Anti-regression guard enforcing `MonotonicWatermark` and `MonotonicReplayStore` usage."""

from __future__ import annotations

import pathlib
from typing import List, Tuple

from verifier.snapshot import snapshot_is_file, snapshot_read_text

_TTL_STORE_CLOCK_REL = "examples/ttl-store/src/clock.rs"
_TTL_STORE_REPLAY_REL = "examples/ttl-store/src/replay.rs"
_TTL_STORE_LIB_REL = "examples/ttl-store/src/lib.rs"

_REQUIRED_MONOTONIC_CONSUMERS: Tuple[Tuple[str, str], ...] = (
    ("examples/level-05-web-db/src/auth/revocation.rs", "MonotonicWatermark"),
    ("examples/level-05-web-db/src/sessions.rs", "MonotonicWatermark"),
    ("examples/level-05-web-db/src/api_keys.rs", "MonotonicWatermark"),
    ("examples/level-06-web-security/src/protocol/webhook.rs", "MonotonicReplayStore"),
    ("examples/level-20-network-edge/src/transport/quic.rs", "MonotonicReplayStore"),
    ("examples/level-20-network-edge/src/zero_trust_security/gateway.rs", "MonotonicReplayStore"),
    ("examples/level-20-network-edge/src/rpc_mqtt.rs", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/ip_link.rs", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/ip_link/nat.rs", "MonotonicWatermark"),
    ("examples/level-20-network-edge/src/cloud_primitives.rs", "MonotonicWatermark"),
    ("examples/idempotency-primitives/src/lib.rs", "MonotonicWatermark"),
)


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

    for rel_path, required_type in _REQUIRED_MONOTONIC_CONSUMERS:
        target = repo_root / rel_path
        if not snapshot_is_file(target):
            continue
        text = snapshot_read_text(target)
        if required_type not in text:
            errors.append(
                f"{rel_path}:1: monotonic-replay-guard lint: must enforce monotonic clock "
                f"protection via `{required_type}` instead of wall-clock-only or raw replay maps"
            )
