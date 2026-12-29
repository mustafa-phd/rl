#!/usr/bin/env python3
"""Unit tests for Wave 41 Level 20 verifier guards:
- `_ex20_vectors` scanning `*_tests.rs` (not `src/*.rs` declarations)
- `_REQUIRED_MONOTONIC_STRUCTS` coverage for all Level 20 monotonic structs
- `_UTF8_NO_PANIC_CRATES` enforcement for `level-20-network-edge`.
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402
from verifier.security_checks.exercise_security_parity import (  # noqa: E402
    verify_exercise_security_parity,
)
from verifier.security_checks.from_request_parts import (  # noqa: E402
    _UTF8_NO_PANIC_CRATES,
)
from verifier.security_checks.monotonic_replay_guard import (  # noqa: E402
    _REQUIRED_MONOTONIC_STRUCTS,
    verify_monotonic_replay_watermark_guard,
)

REPO_ROOT = SCRIPTS_DIR.parent

_ALL_EX20_FN_DECLS = (
    "pub fn is_rfc6598_cgnat() {} pub fn ipv4_prefix_contains() {}\n"
    "pub fn parse_icmp_frag_needed_mtu() {} pub fn parse_icmpv6_packet_too_big_mtu() {}\n"
    "pub fn allocate_cgnat_port() {} pub fn select_bgp_best_route() {}\n"
    "pub fn decode_dns_name_bounded() {} pub fn evaluate_cdn_cache_action() {}\n"
    "pub fn parse_quic_varint() {} pub fn check_udp_amplification() {}\n"
    "pub fn admit_quic_zero_rtt() {} pub fn validate_http1_framing() {}\n"
    "pub fn sanitize_forwarded_for() {} pub fn select_p2c_backend() {}\n"
    "pub fn check_tls13_downgrade_sentinel() {} pub fn lookup_wireguard_peer() {}\n"
    "pub fn compute_tunnel_inner_mtu() {} pub fn evaluate_stateful_egress() {}\n"
    "pub fn score_waf_anomaly() {} pub fn allow_gateway_egress() {}\n"
    "pub fn validate_xmlrpc_no_xxe() {} pub fn decode_proto_varint() {}\n"
    "pub fn mqtt_topic_matches() {} pub fn decide_queue_disposition() {}\n"
    "pub fn build_saga_compensation_plan() {} pub fn check_s3_presigned_scope() {}\n"
    "pub fn evaluate_edge_ingress() {}\n"
)

_ALL_EX20_TEST_VECTORS = (
    "fn t() {\n"
    "    is_rfc6598_cgnat(); ipv4_prefix_contains(); parse_icmp_frag_needed_mtu();\n"
    "    parse_icmpv6_packet_too_big_mtu(); allocate_cgnat_port(); select_bgp_best_route();\n"
    "    decode_dns_name_bounded(); evaluate_cdn_cache_action(); parse_quic_varint();\n"
    "    check_udp_amplification(); admit_quic_zero_rtt(); validate_http1_framing();\n"
    "    sanitize_forwarded_for(); select_p2c_backend(); check_tls13_downgrade_sentinel();\n"
    "    lookup_wireguard_peer(); compute_tunnel_inner_mtu(); evaluate_stateful_egress();\n"
    "    score_waf_anomaly(); allow_gateway_egress(); validate_xmlrpc_no_xxe();\n"
    "    decode_proto_varint(); mqtt_topic_matches(); decide_queue_disposition();\n"
    "    build_saga_compensation_plan(); check_s3_presigned_scope(); evaluate_edge_ingress();\n"
    "    let _ = (CompressionLoop, NameTooLong, AmplificationBlocked, ConflictingFraming,\n"
    "        DowngradeDetected, PayloadTooLarge, XxeForbidden, PresignedExpired, WafBlocked, EgressDenied);\n"
    "}\n"
)


class TestWave41Level20VerifierGuards(unittest.TestCase):
    def test_ex20_parity_rejects_emptied_tests_even_when_src_declares_all_fns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex20_src = root / "exercises" / "ex-20-network-edge" / "src"
            ex20_src.mkdir(parents=True, exist_ok=True)
            (ex20_src / "lib.rs").write_text(_ALL_EX20_FN_DECLS, encoding="utf-8")

            # Missing *_tests.rs must fail closed even though lib.rs declares all 27 fns
            missing_errs: list[str] = []
            verify_exercise_security_parity(root, missing_errs, scoped_crates={"ex-20-network-edge"})
            self.assertEqual(len(missing_errs), 1, missing_errs)
            self.assertIn("ex-20-network-edge/src", missing_errs[0])
            self.assertIn("_tests.rs", missing_errs[0])

            # Emptied *_tests.rs must fail with missing parity vectors
            tests_file = ex20_src / "milestone_tests.rs"
            tests_file.write_text("", encoding="utf-8")
            empty_errs: list[str] = []
            verify_exercise_security_parity(root, empty_errs, scoped_crates={"ex-20-network-edge"})
            self.assertEqual(len(empty_errs), 1, empty_errs)
            self.assertIn("CompressionLoop", empty_errs[0])
            self.assertIn("evaluate_edge_ingress", empty_errs[0])

            # Full *_tests.rs passes
            tests_file.write_text(_ALL_EX20_TEST_VECTORS, encoding="utf-8")
            ok_errs: list[str] = []
            verify_exercise_security_parity(root, ok_errs, scoped_crates={"ex-20-network-edge"})
            self.assertEqual(ok_errs, [])

    def test_live_repo_passes_ex20_parity_monotonic_and_utf8_guards(self) -> None:
        parity_errs: list[str] = []
        verify_exercise_security_parity(REPO_ROOT, parity_errs, scoped_crates={"ex-20-network-edge"})
        self.assertEqual(parity_errs, [])

        mono_errs: list[str] = []
        verify_monotonic_replay_watermark_guard(REPO_ROOT, mono_errs)
        self.assertEqual(mono_errs, [])

        utf8_errs: list[str] = []
        verify_course.verify_stack_buf_and_zeroization_guardrails(REPO_ROOT, utf8_errs)
        l20_utf8 = [e for e in utf8_errs if "level-20-network-edge" in e]
        self.assertEqual(l20_utf8, [])

    def test_level20_monotonic_structs_are_all_enforced(self) -> None:
        expected_l20 = (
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
        for entry in expected_l20:
            self.assertIn(entry, _REQUIRED_MONOTONIC_STRUCTS)
            rel_path, struct_name, expected_type = entry
            with self.subTest(struct=struct_name, field_type=expected_type), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                target = root / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(
                    f"pub struct {struct_name} {{ raw_clock: u64 }}\n",
                    encoding="utf-8",
                )
                errs: list[str] = []
                verify_monotonic_replay_watermark_guard(root, errs)
                self.assertTrue(
                    any(
                        rel_path in e and struct_name in e and expected_type in e
                        for e in errs
                    ),
                    f"expected missing {expected_type} on {struct_name}, got: {errs}",
                )

    def test_level20_is_in_utf8_no_panic_crates_and_rejects_unwrap_expect(self) -> None:
        self.assertIn("level-20-network-edge", _UTF8_NO_PANIC_CRATES)
        for method in ("unwrap()", 'expect("utf8")'):
            with self.subTest(method=method), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                target = root / "examples" / "level-20-network-edge" / "src" / "parser.rs"
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(
                    f"pub fn bad(b: &[u8]) -> &str {{ std::str::from_utf8(b).{method} }}\n",
                    encoding="utf-8",
                )
                errs: list[str] = []
                verify_course.verify_stack_buf_and_zeroization_guardrails(root, errs)
                self.assertTrue(
                    any("nostd-utf8-panic lint" in e and "level-20-network-edge" in e for e in errs),
                    f"expected nostd-utf8-panic lint error for {method}, got: {errs}",
                )


if __name__ == "__main__":
    unittest.main()
