"""Isolated unit tests for Wave 48 checked-clock and ClockOverflow verifier guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks import verify_monotonic_replay_watermark_guard


class Wave48ClockOverflowGuardTests(unittest.TestCase):
    def test_flags_saturating_clock_helpers_in_ttl_store_clock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            clock = root / "examples" / "ttl-store" / "src" / "clock.rs"
            clock.parent.mkdir(parents=True)
            clock.write_text(
                "pub struct MonotonicWatermark;\n"
                "pub struct AtomicMonotonicWatermark;\n"
                "impl MonotonicWatermark {\n"
                "    pub fn observe_with_ttl(&mut self, now: u64, ttl: u64) -> (u64, u64) {\n"
                "        (now, now.saturating_add(ttl))\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, errors)
            self.assertTrue(
                any("clock-overflow-guard" in e and "observe_with_ttl" in e for e in errors),
                f"expected clock-overflow-guard error for clock.rs, got: {errors}",
            )

    def test_flags_observe_with_ttl_call_in_monotonic_consumer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            mqtt = root / "examples" / "level-20-network-edge" / "src" / "rpc_mqtt.rs"
            mqtt.parent.mkdir(parents=True)
            mqtt.write_text(
                "pub struct MqttQosTracker { clock: MonotonicWatermark }\n"
                "impl MqttQosTracker {\n"
                "    pub fn publish_with_ttl(&mut self, now: u64, ttl: u64) {\n"
                "        let _ = self.clock.observe_with_ttl(now, ttl);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, errors)
            self.assertTrue(
                any("rpc_mqtt.rs" in e and "clock-overflow-guard" in e and "observe_with_ttl" in e for e in errors),
                f"expected observe_with_ttl error for rpc_mqtt.rs, got: {errors}",
            )

    def test_flags_saturating_deadline_arithmetic_in_monotonic_consumers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ip_link = root / "examples" / "level-20-network-edge" / "src" / "ip_link.rs"
            ip_link.parent.mkdir(parents=True)
            ip_link.write_text(
                "pub struct NeighborCache { clock: MonotonicWatermark }\n"
                "pub struct DhcpLeaseTable { clock: MonotonicWatermark }\n"
                "impl DhcpLeaseTable {\n"
                "    pub fn allocate(&mut self, now_secs: u64, lease_secs: u64) -> u64 {\n"
                "        let now = self.clock.observe(now_secs);\n"
                "        let expires_at = now.saturating_add(lease_secs);\n"
                "        expires_at\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            cloud = root / "examples" / "level-20-network-edge" / "src" / "cloud_primitives.rs"
            cloud.write_text(
                "pub struct EdgeQueue { clock: MonotonicWatermark, visibility_timeout: u64 }\n"
                "impl EdgeQueue {\n"
                "    pub fn lease_next(&mut self, now: u64) -> u64 {\n"
                "        let visible_at = now.saturating_add(self.visibility_timeout);\n"
                "        visible_at\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, errors)
            self.assertTrue(
                any("ip_link.rs" in e and "clock-overflow-guard" in e and "saturating_add" in e for e in errors),
                f"expected saturating_add deadline error for ip_link.rs, got: {errors}",
            )
            self.assertTrue(
                any("cloud_primitives.rs" in e and "clock-overflow-guard" in e and "saturating_add" in e for e in errors),
                f"expected saturating_add deadline error for cloud_primitives.rs, got: {errors}",
            )

    def test_flags_rotate_with_grace_observing_before_checked_add(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            api_keys = root / "examples" / "level-05-web-db" / "src" / "api_keys.rs"
            api_keys.parent.mkdir(parents=True)
            api_keys.write_text(
                "pub struct ApiKeyStore { clock_watermark: AtomicMonotonicWatermark }\n"
                "impl ApiKeyStore {\n"
                "    pub fn rotate_with_grace(&mut self, now_unix: u64, grace: u64) -> Option<u64> {\n"
                "        let now = self.clock_watermark.observe(now_unix);\n"
                "        now.checked_add(grace)\n"
                "    }\n"
                "    pub fn revoke(&mut self) {\n"
                "        let _ = self.occupied_entry();\n"
                "        let _ = ApiKeyStatus::Revoked;\n"
                "        self.update_expiry(None);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, errors)
            self.assertTrue(
                any("api_keys.rs" in e and "rotate_with_grace" in e and "checked_add" in e for e in errors),
                f"expected validate-before-observe error for rotate_with_grace, got: {errors}",
            )

    def test_passes_clean_checked_deadline_fixtures_and_non_deadline_saturating_add(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            clock = root / "examples" / "ttl-store" / "src" / "clock.rs"
            clock.parent.mkdir(parents=True)
            clock.write_text(
                "pub struct MonotonicWatermark;\n"
                "pub struct AtomicMonotonicWatermark;\n"
                "impl MonotonicWatermark {\n"
                "    pub fn try_expires_at_unix(&self, ttl: u64) -> Option<u64> { Some(ttl) }\n"
                "    pub fn try_observe_with_ttl(&mut self, now: u64, ttl: u64) -> Option<u64> {\n"
                "        now.checked_add(ttl)\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            ip_link = root / "examples" / "level-20-network-edge" / "src" / "ip_link.rs"
            ip_link.parent.mkdir(parents=True)
            ip_link.write_text(
                "pub struct NeighborCache { clock: MonotonicWatermark }\n"
                "pub struct DhcpLeaseTable { clock: MonotonicWatermark }\n"
                "impl DhcpLeaseTable {\n"
                "    pub fn allocate(&mut self, now_secs: u64, lease_secs: u64) -> Option<u64> {\n"
                "        let eff = self.clock.effective_now(now_secs);\n"
                "        let deadline = FutureDeadline::after(eff, lease_secs)?;\n"
                "        let _ = self.clock.observe(now_secs);\n"
                "        let _bound = 1usize.saturating_add(4);\n"
                "        Some(deadline.as_unix())\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            api_keys = root / "examples" / "level-05-web-db" / "src" / "api_keys.rs"
            api_keys.parent.mkdir(parents=True)
            api_keys.write_text(
                "pub struct ApiKeyStore { clock_watermark: AtomicMonotonicWatermark }\n"
                "impl ApiKeyStore {\n"
                "    pub fn rotate_with_grace(&mut self, now_unix: u64, grace: u64) -> Option<u64> {\n"
                "        let candidate = self.clock_watermark.effective_now(now_unix);\n"
                "        let grace_exp = candidate.checked_add(grace)?;\n"
                "        let _ = self.clock_watermark.observe(now_unix);\n"
                "        Some(grace_exp)\n"
                "    }\n"
                "    pub fn revoke(&mut self) {\n"
                "        let _ = self.occupied_entry();\n"
                "        let _ = ApiKeyStatus::Revoked;\n"
                "        self.update_expiry(None);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, errors)
            relevant = [
                e
                for e in errors
                if "clock-overflow-guard" in e
                or "clock.rs" in e
                or "ip_link.rs" in e
                or "api_keys.rs" in e
            ]
            self.assertEqual(relevant, [])


if __name__ == "__main__":
    unittest.main()
