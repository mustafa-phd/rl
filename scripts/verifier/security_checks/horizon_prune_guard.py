"""AST-backed anti-regression guard for horizon-guarded pruning and MQTT ACK clock commits."""

from __future__ import annotations

import pathlib
import re
from typing import Iterable, List, Tuple

from verifier.core import skip_balanced_delims
from verifier.rust_audit import (
    extract_fn_body,
    get_rust_symbol_index,
    lex_rust2024_via_audit,
    strip_cfg_test_via_audit,
)
from verifier.snapshot import snapshot_is_file, snapshot_read_text

_TTL_STORE_REPLAY_REL = "examples/ttl-store/src/replay.rs"
_LEVEL20_RPC_MQTT_REL = "examples/level-20-network-edge/src/rpc_mqtt.rs"
_MQTT_ACK_HANDLERS: Tuple[str, ...] = ("on_puback", "on_pubrec", "on_pubcomp")

_DIRECT_OBSERVE_CALL_RE = re.compile(r"\.\s*observe\s*\(")
_TRY_OBSERVE_HORIZON_RE = re.compile(r"\.\s*try_observe_with_horizon\s*\(")
_DELEGATE_PRUNE_HORIZON_RE = re.compile(r"\.\s*prune_expired_with_horizon\s*\(")
_STAGE_CALL_RE = re.compile(r"\.\s*stage\s*\(")
_GET_LIVE_CALL_RE = re.compile(r"\.\s*get_live\s*\(")
_TRY_DEADLINE_CALL_RE = re.compile(r"\.\s*try_deadline\s*\(")
_COMMIT_CALL_RE = re.compile(r"\.\s*commit\s*\(")
_PACKET_ID_ZERO_RE = re.compile(r"\bpacket_id\s*==\s*0\b")


def _sanitize_prod(raw: str) -> str:
    return lex_rust2024_via_audit(strip_cfg_test_via_audit(raw)).masked_code


def _extract_brace_body(text: str) -> str | None:
    open_idx = text.find("{")
    if open_idx == -1:
        return None
    end_idx = skip_balanced_delims(text, open_idx, "{", "}")
    return text[open_idx:end_idx] if end_idx is not None else None


def _collect_fn_bodies(
    raw: str,
    prod_code: str,
    *,
    exact_name: str | None = None,
    name_prefix: str | None = None,
) -> List[Tuple[str, str]]:
    """Collect `(fn_name, body)` pairs for non-`#[cfg(test)]` functions via AST spans."""
    sym_idx = get_rust_symbol_index(raw)
    bodies: List[Tuple[str, str]] = []
    if sym_idx.parse_ok:
        lines = prod_code.splitlines(keepends=True)
        for fn in sym_idx.functions:
            if fn.in_cfg_test or not fn.has_body:
                continue
            if exact_name is not None and fn.name != exact_name:
                continue
            if name_prefix is not None and not fn.name.startswith(name_prefix):
                continue
            fn_slice = "".join(lines[max(0, fn.start_line - 1) : min(len(lines), fn.end_line)])
            body = _extract_brace_body(fn_slice)
            if body is not None:
                bodies.append((fn.name, body))
        return bodies
    fallback_name = exact_name or name_prefix
    if fallback_name is not None:
        body = extract_fn_body(prod_code, fallback_name, already_masked=True)
        if body is not None:
            bodies.append((fallback_name, body))
    return bodies


def _check_replay_store_horizon_pruning(repo_root: pathlib.Path, errors: List[str]) -> None:
    replay_path = repo_root / _TTL_STORE_REPLAY_REL
    if not snapshot_is_file(replay_path):
        return
    raw = snapshot_read_text(replay_path)
    prod = _sanitize_prod(raw)

    horizon_bodies = _collect_fn_bodies(raw, prod, exact_name="prune_expired_with_horizon")
    if not horizon_bodies or not any(
        _TRY_OBSERVE_HORIZON_RE.search(body) and not _DIRECT_OBSERVE_CALL_RE.search(body)
        for _, body in horizon_bodies
    ):
        errors.append(
            f"{_TTL_STORE_REPLAY_REL}:1: horizon-prune-guard lint: "
            "`MonotonicReplayStore::prune_expired_with_horizon` must guard clock updates via "
            "`.try_observe_with_horizon(...)` and never call direct `.observe(...)`"
        )

    prune_bodies = _collect_fn_bodies(raw, prod, exact_name="prune_expired")
    if not prune_bodies or any(
        _DIRECT_OBSERVE_CALL_RE.search(body)
        or not (
            _DELEGATE_PRUNE_HORIZON_RE.search(body) or _TRY_OBSERVE_HORIZON_RE.search(body)
        )
        for _, body in prune_bodies
    ):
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
        prod = _sanitize_prod(raw)
        for fn_name, body in _collect_fn_bodies(raw, prod, name_prefix="prune_expired"):
            if _DIRECT_OBSERVE_CALL_RE.search(body):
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
    prod = _sanitize_prod(raw)

    prune_bodies = _collect_fn_bodies(raw, prod, exact_name="prune_expired")
    if not prune_bodies or any(
        _DIRECT_OBSERVE_CALL_RE.search(body) or not _TRY_OBSERVE_HORIZON_RE.search(body)
        for _, body in prune_bodies
    ):
        errors.append(
            f"{_LEVEL20_RPC_MQTT_REL}:1: horizon-prune-guard lint: "
            "`MqttQosTracker::prune_expired` must call `.try_observe_with_horizon(...)` "
            "instead of unguarded `.observe(...)`"
        )

    for handler_name in _MQTT_ACK_HANDLERS:
        bodies = _collect_fn_bodies(raw, prod, exact_name=handler_name)
        if not bodies:
            errors.append(
                f"{_LEVEL20_RPC_MQTT_REL}:1: horizon-prune-guard lint: "
                f"`MqttQosTracker::{handler_name}` is missing"
            )
            continue
        for _, body in bodies:
            pkt_zero_m = _PACKET_ID_ZERO_RE.search(body)
            stage_m = _STAGE_CALL_RE.search(body)
            live_m = _GET_LIVE_CALL_RE.search(body)
            deadline_m = _TRY_DEADLINE_CALL_RE.search(body)
            commit_m = _COMMIT_CALL_RE.search(body)
            valid_order = (
                pkt_zero_m is not None
                and stage_m is not None
                and live_m is not None
                and deadline_m is not None
                and commit_m is not None
                and pkt_zero_m.start() < live_m.start() < deadline_m.start() < commit_m.start()
                and stage_m.start() < deadline_m.start()
            )
            if not valid_order:
                errors.append(
                    f"{_LEVEL20_RPC_MQTT_REL}:1: horizon-prune-guard lint: "
                    f"`MqttQosTracker::{handler_name}` must check `packet_id == 0` and "
                    "`.get_live(...)`, then validate `.try_deadline(...)` BEFORE `.commit()`"
                )
                break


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
