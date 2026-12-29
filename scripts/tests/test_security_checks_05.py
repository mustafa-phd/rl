#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 05)."""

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


class TestSecurityDriftGuardrailsPart3(unittest.TestCase):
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

    def test_exercise_ex05_oidc_azp_temporal_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            csrf_file.write_text('let bad = [":0443", ":00080", ":+443"];\n', encoding="utf-8")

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

            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            base_ex05 = (
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                'let _ = JwksResolveError::UnsupportedAlgorithm;\n'
                'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n'
                'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
            )
            ex05_file.write_text(
                base_ex05
                + "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                + "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
                + "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
                + "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
                + "OidcError::TokenLifetimeExceeded, iat: None);\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            ex05_file.write_text(base_ex05, encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            for vec in verify_course.EX05_OIDC_AZP_TEMPORAL_VECTORS:
                self.assertIn(vec, bad_errors[0])

    def test_ex05_module_readme_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex05_lib = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_lib.parent.mkdir(parents=True, exist_ok=True)
            ex05_lib.write_text(
                "pub mod api_keys;\n"
                "pub mod db_tx;\n"
                "// pub mod commented_out;\n",
                encoding="utf-8",
            )
            lvl5_readme = root / "level-05-web-and-databases" / "README.md"
            lvl5_readme.parent.mkdir(parents=True, exist_ok=True)
            lvl5_readme.write_text(
                "# Level 5\n"
                "- `api_keys`\n"
                "- `db_tx`\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ex05_module_readme_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            lvl5_readme.write_text("# Level 5\n- `api_keys`\n", encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_ex05_module_readme_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("db_tx", bad_errors[0])
            self.assertIn("level-05-web-and-databases/README.md", bad_errors[0])

    def test_exercise_ex09_token_lifetime_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            csrf_file.write_text('let bad = [":0443", ":00080", ":+443"];\n', encoding="utf-8")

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
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            ex09_file.write_text("pub const MAX_LEEWAY_SECS: u64 = 30;\n", encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("DEFAULT_MAX_TOKEN_AGE_SECS", bad_errors[0])
            self.assertIn("max_token_age_secs", bad_errors[0])
            self.assertIn("TokenLifetimeExceeded", bad_errors[0])

    def test_exercise_ex11_hardening_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            csrf_file.write_text('let bad = [":0443", ":00080", ":+443"];\n', encoding="utf-8")

            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            ex05_file.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = JwksResolveError::UnsupportedAlgorithm;\n"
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
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            ex11_file.write_text("pub fn rotl32(x: u32, n: u32) -> u32 { x.rotate_left(n) }\n", encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            for vec in verify_course.EX11_HARDENING_PARITY_VECTORS:
                self.assertIn(vec, bad_errors[0])

    def test_exercise_ex10_nostd_parity_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrf_file = root / "exercises" / "ex-06-web-security" / "src" / "injection_csrf.rs"
            csrf_file.parent.mkdir(parents=True, exist_ok=True)
            csrf_file.write_text('let bad = [":0443", ":00080", ":+443"];\n', encoding="utf-8")

            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            ex05_file.write_text(
                'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
                "let _ = JwksResolveError::UnsupportedAlgorithm;\n"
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
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Comment-only mentions of hardened XDP vectors must NOT satisfy parity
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
                "// ETH_P_QINQ1 0x9100 ETH_P_ARP 0x8847 0x8864 TCP_MIN_HLEN UDP_MIN_HLEN ICMP_MIN_HLEN ARP_MIN_HLEN PathError::ControlChar\n"
                "/* ETH_P_QINQ1 0x9100 /* nested 0x8847 TCP_MIN_HLEN UDP_MIN_HLEN ARP_MIN_HLEN */ ICMP_MIN_HLEN PathError::ControlChar */\n"
                "fn _t() { let _ = (FixedStr::<3>::new(), '🦀'); }\n",
                encoding="utf-8",
            )
            comment_only_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, comment_only_errors)
            self.assertEqual(len(comment_only_errors), 1, comment_only_errors)
            for vec in (
                "ETH_P_QINQ1",
                "0x9100",
                "ETH_P_ARP",
                "0x8847",
                "0x8864",
                "TCP_MIN_HLEN",
                "UDP_MIN_HLEN",
                "ICMP_MIN_HLEN",
                "ARP_MIN_HLEN",
                "PathError::ControlChar",
            ):
                self.assertIn(vec, comment_only_errors[0])

            ex10_file.write_text("pub struct FixedBuf<const N: usize>;\n", encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            for pinned in ("IPPROTO_AH", "ETH_P_8021AD", "'🦀'", "FixedStr::<3>"):
                self.assertIn(pinned, verify_course.EX10_NOSTD_PARITY_VECTORS)
            for vec in verify_course.EX10_NOSTD_PARITY_VECTORS:
                self.assertIn(vec, bad_errors[0])

    def test_nearmiss_blocks_are_exempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cross_mark_block = self._make_block(
                root,
                """
// [خارجي: يتطلب pasetors = "0.7"]
// ❌ intentionally weak demo
use pasetors::ImplicitAssertion;
#[derive(serde::Deserialize)]
struct BadPayload { id: u64 }
if header.typ.as_deref() != Some("at+jwt") {}
let _v = Validation::new(Algorithm::RS256);
fn validate_fragment_graph() { fn dfs() {} }
/// `len.checked_mul(size_of::<T>()) <= Some(isize::MAX as usize)`
let _bad = len.checked_add(1) < Some(limit);
trait RevocationStore { fn is_revoked_at(&self, jti: &str, now: u64) -> bool; }
struct Claims { sub: String, aud: String, exp: usize, nbf: usize }
""",
            )
            compile_fail_block = self._make_block(
                root,
                """
// [خارجي: يتطلب pasetors = "0.7"]
use pasetors::{local, ImplicitAssertion};
#[derive(Serialize)]
struct BadPayload { id: u64 }
if header.typ.as_deref() != Some("at+jwt") {}
let _v = Validation::new(Algorithm::RS256);
fn validate_fragment_graph() { fn dfs() {} }
/// `len.checked_mul(size_of::<T>()) <= Some(isize::MAX as usize)`
let _bad = len.checked_sub(1) <= Some(limit);
trait RevocationStore { fn is_revoked_at(&self, jti: &str, now: u64) -> bool; }
struct Claims { sub: String, aud: String, exp: usize, nbf: usize }
""",
                info="rust,compile_fail",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(cross_mark_block, root, errors)
            verify_course.verify_security_drift_guardrails(compile_fail_block, root, errors)
            self.assertEqual(errors, [])

    def test_constant_time_helper_with_black_box_or_subtle_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            canonical_black_box = self._make_block(
                root,
                """
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}
""",
            )
            imported_black_box = self._make_block(
                root,
                """
use std::hint::black_box;
fn ct_eq_u64(a: u64, b: u64) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.to_le_bytes().iter().zip(b.to_le_bytes().iter()) {
        diff |= black_box(x ^ y);
    }
    black_box(diff) == 0
}
""",
            )
            subtle_helper = self._make_block(
                root,
                """
// [خارجي: يتطلب subtle]
use subtle::ConstantTimeEq;
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
""",
            )
            errors: list[str] = []
            for blk in (canonical_black_box, imported_black_box, subtle_helper):
                verify_course.verify_security_drift_guardrails(blk, root, errors)
            self.assertEqual(errors, [])

if __name__ == "__main__":
    unittest.main()
