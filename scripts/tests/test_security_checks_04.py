#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 04)."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.parse

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402


class TestSecurityDriftGuardrailsPart2(unittest.TestCase):
    def _make_block(
        self,
        root: pathlib.Path,
        body: str,
        info: str = "rust,ignore",
        rel_path: str = "level-06-web-and-application-security/01-auth.md",
        start_line: int = 20,
    ) -> verify_course.CodeBlock:
        lesson = root / rel_path
        lesson.parent.mkdir(parents=True, exist_ok=True)
        return verify_course.CodeBlock(
            file_path=lesson,
            line_no=start_line,
            fence_len=3,
            info=info,
            body=body,
        )

    def test_exercise_cors_canonical_port_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            ex05_file.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                'let _ = JwksResolveError::UnsupportedAlgorithm;\n'
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n'
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
                "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )
            ex09_file = root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs"
            ex09_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_text = (
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, TokenValidationError::TokenLifetimeExceeded);\n"
            )
            ex09_file.write_text(ex09_text, encoding="utf-8")
            ex09_tests = root / "exercises" / "ex-09-constant-time" / "tests" / "tokens.rs"
            ex09_tests.parent.mkdir(parents=True, exist_ok=True)
            ex09_tests.write_text(ex09_text, encoding="utf-8")
            ex10_file = root / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs"
            ex10_file.parent.mkdir(parents=True, exist_ok=True)
            ex10_file.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n"
                "pub const IPPROTO_AH: u8 = 51;\n"
                "pub const ETH_P_8021AD: u16 = 0x88A8;\n"
                "pub const ETH_P_QINQ1: u16 = 0x9100;\n"
                "pub const ETH_P_ARP: u16 = 0x0806;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n"
                "pub const ICMP_MIN_HLEN: usize = 4;\n"
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "fn _t() { let _ = (FixedStr::<3>::new(), '🦀', 0x8847u16, 0x8864u16, PathError::ControlChar); }\n",
                encoding="utf-8",
            )
            ex11_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex11_file.parent.mkdir(parents=True, exist_ok=True)
            ex11_file.write_text(
                "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
                "pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!() }\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const REDACTED: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )
            ex20_file = root / "exercises" / "ex-20-network-edge" / "src" / "lib.rs"
            ex20_file.parent.mkdir(parents=True, exist_ok=True)
            ex20_file.write_text(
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
                "pub fn evaluate_edge_ingress() {}\n",
                encoding="utf-8",
            )

            csrf_file.write_text(
                'let bad = [":0443", ":00080", ":+443"];\n',
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            csrf_file.write_text(
                'let bad = [":0443"];\n',
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn(":00080", bad_errors[0])
            self.assertIn(":+443", bad_errors[0])

    def test_pasetors_implicit_assertion_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_block = self._make_block(
                root,
                """
// [خارجي: يتطلب pasetors = "0.7"]
use pasetors::{claims::ClaimsValidationRules, keys::SymmetricKey, local, version4::V4};
fn decrypt(key: &SymmetricKey<V4>, tenant_id: &str) {
    let _ = (key, Some(tenant_id.as_bytes()));
}
""",
                rel_path="level-05-web-and-databases/03-auth.md",
            )
            grouped_bad = self._make_block(
                root,
                """
// [خارجي: يتطلب pasetors = "0.7"]
use pasetors::{claims::ClaimsValidationRules, local, version4::V4, ImplicitAssertion};
let _ = ImplicitAssertion::from(b"tenant");
""",
                rel_path="level-05-web-and-databases/03-auth.md",
            )
            direct_bad = self._make_block(
                root,
                """
// [خارجي: يتطلب pasetors = "0.7"]
let _ = pasetors::ImplicitAssertion::from(b"tenant");
""",
                rel_path="level-05-web-and-databases/03-auth.md",
            )
            ok_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(good_block, root, ok_errors)
            self.assertEqual(ok_errors, [])

            grouped_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(grouped_bad, root, grouped_errors)
            self.assertEqual(len(grouped_errors), 1)
            self.assertIn("pasetors::ImplicitAssertion", grouped_errors[0])

            direct_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(direct_bad, root, direct_errors)
            self.assertEqual(len(direct_errors), 1)
            self.assertIn("pasetors::ImplicitAssertion", direct_errors[0])

    def test_external_header_requires_serde_when_deriving_serde_traits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_block = self._make_block(
                root,
                """
// [خارجي: يتطلب jsonwebtoken و subtle و serde (ميزة derive)]
#[derive(serde::Deserialize, serde::Serialize)]
struct Payload { id: u64 }
""",
                info="rust,ignore",
            )
            bad_qualified = self._make_block(
                root,
                """
// [خارجي: يتطلب jsonwebtoken و subtle]
#[derive(serde::Deserialize)]
struct Payload { id: u64 }
""",
                info="rust,ignore",
            )
            bad_unqualified = self._make_block(
                root,
                """
// [خارجي: يتطلب axum = "0.8"]
#[derive(Debug, Serialize)]
struct Payload { id: u64 }
""",
            )
            ok_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(good_block, root, ok_errors)
            self.assertEqual(ok_errors, [])

            for bad in (bad_qualified, bad_unqualified):
                bad_errors: list[str] = []
                verify_course.verify_security_drift_guardrails(bad, root, bad_errors)
                self.assertEqual(len(bad_errors), 1)
                self.assertIn("serde", bad_errors[0])

    def _assert_webhook_nonce_cases(
        self, root: pathlib.Path, good_blocks: list, bad_blocks: list
    ) -> None:
        for good in good_blocks:
            ok_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(good, root, ok_errors)
            self.assertEqual(ok_errors, [], f"Unexpected errors: {ok_errors}")
        for bad in bad_blocks:
            bad_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(bad, root, bad_errors)
            self.assertEqual(len(bad_errors), 1, f"Expected 1 error, got: {bad_errors}")
            self.assertIn("verify_webhook", bad_errors[0])
            self.assertIn("nonce", bad_errors[0])

    def test_verify_webhook_requires_nonce_in_mac_call(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_blocks = [
                self._make_block(
                    root,
                    """
fn webhook_tag(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> u64 {
    let _ = (secret, ts, nonce, raw_body);
    0
}
fn verify_webhook(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _expected = webhook_tag(secret, ts, nonce, raw_body);
    Ok(())
}
""",
                ),
                self._make_block(
                    root,
                    """
fn webhook_mac(secret: &[u8], timestamp: i64, nonce: &str, raw_body: &[u8]) -> u64 {
    let _ = (secret, timestamp, nonce, raw_body);
    0
}
fn verify_webhook(secret: &[u8], timestamp: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _expected = webhook_mac(secret, timestamp, nonce, raw_body);
    Ok(())
}
""",
                ),
                self._make_block(
                    root,
                    """
// ❌ near-miss: omits nonce from MAC
fn verify_webhook(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_tag(secret, ts, raw_body);
    Ok(())
}
""",
                ),
                self._make_block(
                    root,
                    """
fn verify_webhook(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_mac(secret, ts, raw_body);
    Ok(())
}
""",
                    info="rust,compile_fail",
                ),
            ]
            bad_blocks = [
                self._make_block(
                    root,
                    """
fn webhook_tag(secret: &[u8], ts: i64, raw_body: &[u8]) -> u64 {
    let _ = (secret, ts, raw_body);
    0
}
fn verify_webhook(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_tag(secret, ts, raw_body);
    Ok(())
}
""",
                ),
                self._make_block(
                    root,
                    """
fn webhook_mac(secret: &[u8], timestamp: i64, raw_body: &[u8]) -> u64 {
    let _ = (secret, timestamp, raw_body);
    0
}
fn verify_webhook(secret: &[u8], timestamp: i64, nonce: &str, raw_body: &[u8]) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_mac(secret, timestamp, raw_body);
    Ok(())
}
""",
                ),
            ]
            self._assert_webhook_nonce_cases(root, good_blocks, bad_blocks)

    def test_verify_webhook_requires_nonce_in_generic_mac_call(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_blocks = [
                self._make_block(
                    root,
                    """
fn webhook_mac(secret: &[u8], timestamp: i64, nonce: &str, raw_body: &[u8]) -> u64 {
    let _ = (secret, timestamp, nonce, raw_body);
    0
}
fn verify_webhook<F: Fn(&[u8]) -> u64>(
    _hash: F,
    secret: &[u8],
    timestamp: i64,
    nonce: &str,
    raw_body: &[u8],
) -> Result<(), &'static str> {
    let _expected = webhook_mac(secret, timestamp, nonce, raw_body);
    Ok(())
}
""",
                ),
                self._make_block(
                    root,
                    """
fn webhook_tag(secret: &[u8], ts: i64, nonce: &str, raw_body: &[u8]) -> u64 {
    let _ = (secret, ts, nonce, raw_body);
    0
}
fn verify_webhook<'a, F: Fn(&'a [u8]) -> Result<u64, ()>>(
    _hash: F,
    secret: &'a [u8],
    ts: i64,
    nonce: &'a str,
    raw_body: &'a [u8],
) -> Result<(), &'static str> {
    let _expected = webhook_tag(secret, ts, nonce, raw_body);
    Ok(())
}
""",
                ),
                self._make_block(
                    root,
                    """
fn verify_webhook<'a, F: Fn(&'a [u8]) -> Result<u64, ()>>(
    _hash: F,
    mut mac: HmacSha256,
    nonce: &'a str,
    raw_body: &'a [u8],
) -> Result<(), &'static str> {
    mac.update(nonce.as_bytes());
    mac.update(raw_body);
    Ok(())
}
""",
                ),
            ]
            bad_blocks = [
                self._make_block(
                    root,
                    """
fn webhook_mac(secret: &[u8], timestamp: i64, raw_body: &[u8]) -> u64 {
    let _ = (secret, timestamp, raw_body);
    0
}
fn verify_webhook<F: Fn(&[u8]) -> u64>(
    _hash: F,
    secret: &[u8],
    timestamp: i64,
    nonce: &str,
    raw_body: &[u8],
) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_mac(secret, timestamp, raw_body);
    Ok(())
}
""",
                ),
                self._make_block(
                    root,
                    """
fn webhook_tag(secret: &[u8], ts: i64, raw_body: &[u8]) -> u64 {
    let _ = (secret, ts, raw_body);
    0
}
fn verify_webhook<'a, F: Fn(&'a [u8]) -> Result<u64, ()>>(
    _hash: F,
    secret: &'a [u8],
    ts: i64,
    nonce: &'a str,
    raw_body: &'a [u8],
) -> Result<(), &'static str> {
    let _ = nonce;
    let _expected = webhook_tag(secret, ts, raw_body);
    Ok(())
}
""",
                ),
                self._make_block(
                    root,
                    """
fn verify_webhook<'a, F: Fn(&'a [u8]) -> u64>(
    _hash: F,
    mut mac: HmacSha256,
    nonce: &'a str,
    raw_body: &'a [u8],
) -> Result<(), &'static str> {
    let _ = nonce;
    mac.update(raw_body);
    Ok(())
}
""",
                ),
            ]
            self.assertEqual(
                verify_course._security_checks._find_fn_params_open_paren(
                    "fn verify_webhook<F: Fn(&[u8]) -> u64(secret: &[u8], nonce: &str)"
                ),
                -1,
            )
            self._assert_webhook_nonce_cases(root, good_blocks, bad_blocks)

    def test_exercise_ex05_jwks_and_alg_none_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            csrf_file.write_text(
                'let bad = [":0443", ":00080", ":+443"];\n',
                encoding="utf-8",
            )
            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_file = root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs"
            ex09_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_text = (
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = (policy.max_token_age_secs, TokenValidationError::TokenLifetimeExceeded);\n"
            )
            ex09_file.write_text(ex09_text, encoding="utf-8")
            ex09_tests = root / "exercises" / "ex-09-constant-time" / "tests" / "tokens.rs"
            ex09_tests.parent.mkdir(parents=True, exist_ok=True)
            ex09_tests.write_text(ex09_text, encoding="utf-8")
            ex10_file = root / "exercises" / "ex-10-nostd-mmio" / "src" / "lib.rs"
            ex10_file.parent.mkdir(parents=True, exist_ok=True)
            ex10_file.write_text(
                "pub struct FixedStr<const N: usize>;\n"
                "pub fn try_as_str() {}\n"
                "pub trait AccessMode {}\n"
                "pub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "pub struct LandlockRelPath<'a>(&'a str);\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n"
                "pub const IPPROTO_FRAGMENT: u8 = 44;\n"
                "pub const IPPROTO_ESP: u8 = 50;\n"
                "pub const IPPROTO_AH: u8 = 51;\n"
                "pub const ETH_P_8021AD: u16 = 0x88A8;\n"
                "pub const ETH_P_QINQ1: u16 = 0x9100;\n"
                "pub const ETH_P_ARP: u16 = 0x0806;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n"
                "pub const ICMP_MIN_HLEN: usize = 4;\n"
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "fn _t() { let _ = (FixedStr::<3>::new(), '🦀', 0x8847u16, 0x8864u16, PathError::ControlChar); }\n",
                encoding="utf-8",
            )
            ex11_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex11_file.parent.mkdir(parents=True, exist_ok=True)
            ex11_file.write_text(
                "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
                "pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!() }\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const REDACTED: &str = "SecretBuf([REDACTED])";\n'
                "impl Drop for SecretBuf<'_> { fn drop(&mut self) {} }\n",
                encoding="utf-8",
            )
            ex20_file = root / "exercises" / "ex-20-network-edge" / "src" / "lib.rs"
            ex20_file.parent.mkdir(parents=True, exist_ok=True)
            ex20_file.write_text(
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
                "pub fn evaluate_edge_ingress() {}\n",
                encoding="utf-8",
            )

            ex05_file.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                'let _ = JwksResolveError::UnsupportedAlgorithm;\n'
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n'
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
                "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            ex05_file.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n',
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 3)
            self.assertTrue(any("cooldown-burn" in e for e in bad_errors))
            self.assertTrue(any("alg: none" in e for e in bad_errors))
            self.assertTrue(any("OIDC `azp` / temporal bound" in e for e in bad_errors))

if __name__ == "__main__":
    unittest.main()
