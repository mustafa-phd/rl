"""AST-backed anti-regression guard for horizon-guarded pruning and MQTT ACK clock commits."""

from __future__ import annotations

import pathlib
from typing import Iterable, List, Tuple

from verifier.rust_audit import audit_ast_checks_via_audit
from verifier.snapshot import snapshot_is_file, snapshot_read_text

from .policy_runner import append_rust_parse_errors

_TTL_STORE_REPLAY_REL = "examples/ttl-store/src/replay.rs"
_LEVEL20_RPC_MQTT_REL = "examples/level-20-network-edge/src/rpc_mqtt.rs"
_MQTT_ACK_HANDLERS: Tuple[str, ...] = ("on_puback", "on_pubrec", "on_pubcomp")


def _check_replay_store_horizon_pruning(repo_root: pathlib.Path, errors: List[str]) -> None:
    replay_path = repo_root / _TTL_STORE_REPLAY_REL
    if not snapshot_is_file(replay_path):
        return
    raw = snapshot_read_text(replay_path)
    findings = audit_ast_checks_via_audit(raw, ["monotonic_replay"], skip_cfg_test=True)
    if append_rust_parse_errors(
        findings, _TTL_STORE_REPLAY_REL, errors, prefix="horizon-prune-guard lint (parse_error): "
    ):
        return

    has_horizon_ok = any(f.get("kind") == "prune_expired_with_horizon_ok" for f in findings)
    if not has_horizon_ok:
        errors.append(
            f"{_TTL_STORE_REPLAY_REL}:1: horizon-prune-guard lint: "
            "`MonotonicReplayStore::prune_expired_with_horizon` must guard clock updates via "
            "`.try_observe_with_horizon(...)` and never call direct `.observe(...)`"
        )

    prune_ok = [f for f in findings if f.get("kind") == "prune_expired_ok"]
    prune_bad = [f for f in findings if f.get("kind") == "prune_expired_bad"]
    if not prune_ok or prune_bad:
        errors.append(
            f"{_TTL_STORE_REPLAY_REL}:1: horizon-prune-guard lint: "
            "`MonotonicReplayStore::prune_expired` must delegate to "
            "`prune_expired_with_horizon(..., 1)` (or `.try_observe_with_horizon(...)`) "
            "instead of direct `.observe(...)`"
        )


def _check_monotonic_consumer_prune_methods(
    repo_root: pathlib.Path,
    required_consumers: Iterable[Tuple[str, str]],
    errors: List[str],
) -> None:
    for rel_path, required_type in required_consumers:
        if required_type == "AtomicMonotonicWatermark":
            continue
        target = repo_root / rel_path
        if not snapshot_is_file(target):
            continue
        raw = snapshot_read_text(target)
        findings = audit_ast_checks_via_audit(raw, ["monotonic_replay"], skip_cfg_test=True)
        if append_rust_parse_errors(
            findings, rel_path, errors, prefix="horizon-prune-guard lint (parse_error): "
        ):
            continue
        for f in findings:
            if f.get("kind") == "prune_expired_direct_observe":
                fn_name = str(f.get("item_name", "prune_expired"))
                errors.append(
                    f"{rel_path}:1: horizon-prune-guard lint: `{fn_name}` must not call "
                    "unguarded `.observe(...)`; use `.try_observe_with_horizon(...)` or "
                    "delegate to a horizon-guarded `prune_expired` helper"
                )


def _check_mqtt_qos_tracker_horizon_and_acks(repo_root: pathlib.Path, errors: List[str]) -> None:
    mqtt_path = repo_root / _LEVEL20_RPC_MQTT_REL
    if not snapshot_is_file(mqtt_path):
        return
    raw = snapshot_read_text(mqtt_path)
    findings = audit_ast_checks_via_audit(raw, ["monotonic_replay"], skip_cfg_test=True)
    if append_rust_parse_errors(
        findings, _LEVEL20_RPC_MQTT_REL, errors, prefix="horizon-prune-guard lint (parse_error): "
    ):
        return

    prune_ok = [
        f for f in findings if f.get("kind") == "prune_expired_ok" and f.get("item_name") == "try_observe"
    ]
    prune_bad = [
        f
        for f in findings
        if f.get("kind") == "prune_expired_bad"
        or (f.get("kind") == "prune_expired_ok" and f.get("item_name") != "try_observe")
    ]
    if not prune_ok or prune_bad:
        errors.append(
            f"{_LEVEL20_RPC_MQTT_REL}:1: horizon-prune-guard lint: "
            "`MqttQosTracker::prune_expired` must call `.try_observe_with_horizon(...)` "
            "instead of unguarded `.observe(...)`"
        )

    ok_handlers = {str(f.get("item_name", "")) for f in findings if f.get("kind") == "mqtt_ack_handler_ok"}
    bad_handlers = {str(f.get("item_name", "")) for f in findings if f.get("kind") == "mqtt_ack_handler_bad"}
    for handler_name in _MQTT_ACK_HANDLERS:
        if handler_name not in ok_handlers and handler_name not in bad_handlers:
            errors.append(
                f"{_LEVEL20_RPC_MQTT_REL}:1: horizon-prune-guard lint: "
                f"`MqttQosTracker::{handler_name}` is missing"
            )
        elif handler_name in bad_handlers:
            errors.append(
                f"{_LEVEL20_RPC_MQTT_REL}:1: horizon-prune-guard lint: "
                f"`MqttQosTracker::{handler_name}` must check `packet_id == 0` and "
                "`.get_live(...)`, then validate `.try_deadline(...)` BEFORE `.commit()`"
            )


def verify_horizon_guarded_pruning_and_mqtt_ack_commits(
    repo_root: pathlib.Path,
    required_consumers: Iterable[Tuple[str, str]],
    errors: List[str],
) -> None:
    """Enforce horizon-guarded pruning across `MonotonicReplayStore`/monotonic consumers
    and horizon validation before clock commits in `MqttQosTracker` ACK handlers."""
    _check_replay_store_horizon_pruning(repo_root, errors)
    _check_monotonic_consumer_prune_methods(repo_root, required_consumers, errors)
    _check_mqtt_qos_tracker_horizon_and_acks(repo_root, errors)
