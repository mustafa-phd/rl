"""Isolated fast-tier unit tests for horizon-guarded pruning and MQTT ACK commit verifier checks."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks.horizon_prune_guard import (  # noqa: E402
    verify_horizon_guarded_pruning_and_mqtt_ack_commits,
)
from verifier.security_checks.monotonic_replay_guard import (  # noqa: E402
    _REQUIRED_MONOTONIC_CONSUMERS,
)

_VALID_REPLAY_RS = """
pub struct MonotonicReplayStore<K> {
    store: BoundedTtlStore<K, ()>,
    watermark: MonotonicWatermark,
}
impl<K> MonotonicReplayStore<K> {
    pub fn prune_expired_with_horizon(&mut self, raw_now_unix: u64, min_ttl_horizon: u64) -> usize {
        let Ok(watermark) = self.watermark.try_observe_with_horizon(raw_now_unix, min_ttl_horizon) else {
            return 0;
        };
        self.store.prune_expired(watermark)
    }
    pub fn prune_expired(&mut self, raw_now_unix: u64) -> usize {
        self.prune_expired_with_horizon(raw_now_unix, 1)
    }
}
"""

_VALID_RPC_MQTT_RS = """
pub struct MqttQosTracker {
    inflight: BoundedTtlStore<u16, MqttQosStage>,
    clock: MonotonicWatermark,
}
impl MqttQosTracker {
    pub fn prune_expired(&mut self, now_secs: u64) -> usize {
        let Ok(watermark) = self.clock.try_observe_with_horizon(now_secs, 1) else {
            return 0;
        };
        self.inflight.prune_expired(watermark)
    }
    pub fn on_puback(&mut self, packet_id: u16, now_secs: u64) -> Result<(), ()> {
        if packet_id == 0 { return Err(()); }
        let staged = self.clock.stage(now_secs);
        if self.inflight.get_live(&packet_id, staged.effective_now()).is_none() { return Err(()); }
        staged.try_deadline(1).map_err(|_| ())?;
        let _ = staged.commit();
        Ok(())
    }
    pub fn on_pubrec(&mut self, packet_id: u16, now_secs: u64) -> Result<(), ()> {
        if packet_id == 0 { return Err(()); }
        let staged = self.clock.stage(now_secs);
        if self.inflight.get_live(&packet_id, staged.effective_now()).is_none() { return Err(()); }
        staged.try_deadline(1).map_err(|_| ())?;
        let _ = staged.commit();
        Ok(())
    }
    pub fn on_pubcomp(&mut self, packet_id: u16, now_secs: u64) -> Result<(), ()> {
        if packet_id == 0 { return Err(()); }
        let staged = self.clock.stage(now_secs);
        if self.inflight.get_live(&packet_id, staged.effective_now()).is_none() { return Err(()); }
        staged.try_deadline(1).map_err(|_| ())?;
        let _ = staged.commit();
        Ok(())
    }
}
"""


def _write_file(root: pathlib.Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


class HorizonPruneGuardTests(unittest.TestCase):
    def test_valid_replay_and_mqtt_implementations_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_file(root, "examples/ttl-store/src/replay.rs", _VALID_REPLAY_RS)
            _write_file(root, "examples/level-20-network-edge/src/rpc_mqtt.rs", _VALID_RPC_MQTT_RS)
            errors: list[str] = []
            verify_horizon_guarded_pruning_and_mqtt_ack_commits(
                root, _REQUIRED_MONOTONIC_CONSUMERS, errors
            )
            self.assertEqual(errors, [])

    def test_rejects_unguarded_observe_in_replay_store_prune_expired(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            regressed = _VALID_REPLAY_RS.replace(
                "self.prune_expired_with_horizon(raw_now_unix, 1)",
                "let wm = self.watermark.observe(raw_now_unix); self.store.prune_expired(wm)",
            )
            _write_file(root, "examples/ttl-store/src/replay.rs", regressed)
            errors: list[str] = []
            verify_horizon_guarded_pruning_and_mqtt_ack_commits(
                root, _REQUIRED_MONOTONIC_CONSUMERS, errors
            )
            self.assertTrue(
                any("MonotonicReplayStore::prune_expired" in e for e in errors),
                errors,
            )

    def test_rejects_unguarded_observe_in_monotonic_consumer_prune_expired(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_file(
                root,
                "examples/level-20-network-edge/src/ip_link.rs",
                """
                pub struct NeighborCache { clock: MonotonicWatermark }
                impl NeighborCache {
                    pub fn prune_expired(&mut self, now_secs: u64) -> usize {
                        let now = self.clock.observe(now_secs);
                        self.entries.prune_expired(now)
                    }
                }
                """,
            )
            errors: list[str] = []
            verify_horizon_guarded_pruning_and_mqtt_ack_commits(
                root, _REQUIRED_MONOTONIC_CONSUMERS, errors
            )
            self.assertTrue(
                any("ip_link.rs" in e and "prune_expired" in e for e in errors),
                errors,
            )

    def test_rejects_missing_try_deadline_and_wrong_order_in_mqtt_ack_handlers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Missing try_deadline in on_puback, wrong order (try_deadline before get_live) in on_pubrec.
            regressed = _VALID_RPC_MQTT_RS.replace(
                """    pub fn on_puback(&mut self, packet_id: u16, now_secs: u64) -> Result<(), ()> {
        if packet_id == 0 { return Err(()); }
        let staged = self.clock.stage(now_secs);
        if self.inflight.get_live(&packet_id, staged.effective_now()).is_none() { return Err(()); }
        staged.try_deadline(1).map_err(|_| ())?;
        let _ = staged.commit();
        Ok(())
    }""",
                """    pub fn on_puback(&mut self, packet_id: u16, now_secs: u64) -> Result<(), ()> {
        if packet_id == 0 { return Err(()); }
        let staged = self.clock.stage(now_secs);
        if self.inflight.get_live(&packet_id, staged.effective_now()).is_none() { return Err(()); }
        let _ = staged.commit();
        Ok(())
    }""",
            ).replace(
                """    pub fn on_pubrec(&mut self, packet_id: u16, now_secs: u64) -> Result<(), ()> {
        if packet_id == 0 { return Err(()); }
        let staged = self.clock.stage(now_secs);
        if self.inflight.get_live(&packet_id, staged.effective_now()).is_none() { return Err(()); }
        staged.try_deadline(1).map_err(|_| ())?;
        let _ = staged.commit();
        Ok(())
    }""",
                """    pub fn on_pubrec(&mut self, packet_id: u16, now_secs: u64) -> Result<(), ()> {
        if packet_id == 0 { return Err(()); }
        let staged = self.clock.stage(now_secs);
        staged.try_deadline(1).map_err(|_| ())?;
        if self.inflight.get_live(&packet_id, staged.effective_now()).is_none() { return Err(()); }
        let _ = staged.commit();
        Ok(())
    }""",
            )
            _write_file(root, "examples/level-20-network-edge/src/rpc_mqtt.rs", regressed)
            errors: list[str] = []
            verify_horizon_guarded_pruning_and_mqtt_ack_commits(
                root, _REQUIRED_MONOTONIC_CONSUMERS, errors
            )
            self.assertTrue(any("on_puback" in e for e in errors), errors)
            self.assertTrue(any("on_pubrec" in e for e in errors), errors)
            self.assertFalse(any("on_pubcomp" in e for e in errors), errors)

    def test_rejects_second_mqtt_ack_handler_body_violating_commit_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            duplicate_bad = (
                _VALID_RPC_MQTT_RS
                + """
pub struct SecondMqttTracker {
    inflight: BoundedTtlStore<u16, MqttQosStage>,
    clock: MonotonicWatermark,
}
impl SecondMqttTracker {
    pub fn on_puback(&mut self, packet_id: u16, now_secs: u64) -> Result<(), ()> {
        if packet_id == 0 { return Err(()); }
        let staged = self.clock.stage(now_secs);
        if self.inflight.get_live(&packet_id, staged.effective_now()).is_none() { return Err(()); }
        let _ = staged.commit();
        Ok(())
    }
    pub fn on_pubrec(&mut self, packet_id: u16, now_secs: u64) -> Result<(), ()> {
        if packet_id == 0 { return Err(()); }
        let staged = self.clock.stage(now_secs);
        staged.try_deadline(1).map_err(|_| ())?;
        if self.inflight.get_live(&packet_id, staged.effective_now()).is_none() { return Err(()); }
        let _ = staged.commit();
        Ok(())
    }
    pub fn on_pubcomp(&mut self, packet_id: u16, now_secs: u64) -> Result<(), ()> {
        if packet_id == 0 { return Err(()); }
        let staged = self.clock.stage(now_secs);
        if self.inflight.get_live(&packet_id, staged.effective_now()).is_none() { return Err(()); }
        let _ = staged.commit();
        staged.try_deadline(1).map_err(|_| ())?;
        Ok(())
    }
}
"""
            )
            _write_file(root, "examples/level-20-network-edge/src/rpc_mqtt.rs", duplicate_bad)
            errors: list[str] = []
            verify_horizon_guarded_pruning_and_mqtt_ack_commits(
                root, _REQUIRED_MONOTONIC_CONSUMERS, errors
            )
            self.assertTrue(any("on_puback" in e for e in errors), errors)
            self.assertTrue(any("on_pubrec" in e for e in errors), errors)
            self.assertTrue(any("on_pubcomp" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
