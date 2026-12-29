#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 16)."""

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


class TestDurablePersistentHonestyGuardrail(unittest.TestCase):
    def test_flags_in_memory_only_durable_queue_and_allows_disk_backed_or_dto(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            # 1) Dishonest in-memory-only DurableQueue must be flagged
            bad_crate = root / "examples" / "fake-durable"
            (bad_crate / "src").mkdir(parents=True)
            (bad_crate / "Cargo.toml").write_text(
                '[package]\nname = "fake-durable"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (bad_crate / "src" / "lib.rs").write_text(
                "pub struct DurableQueue {\n    items: Vec<String>,\n}\n",
                encoding="utf-8",
            )

            # 2) Honest disk-backed DurableStore must pass
            good_crate = root / "examples" / "real-durable"
            (good_crate / "src").mkdir(parents=True)
            (good_crate / "Cargo.toml").write_text(
                '[package]\nname = "real-durable"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (good_crate / "src" / "lib.rs").write_text(
                "use std::fs::OpenOptions;\n"
                "pub struct DurableStore { path: String }\n"
                "impl DurableStore {\n"
                "    pub fn flush(&self) -> std::io::Result<()> {\n"
                "        let f = OpenOptions::new().create(true).write(true).open(&self.path)?;\n"
                "        f.sync_all()\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            # 3) Explicit DTO (`PersistentState`) and opted-in test double must pass
            dto_crate = root / "examples" / "dto-only"
            (dto_crate / "src").mkdir(parents=True)
            (dto_crate / "Cargo.toml").write_text(
                '[package]\nname = "dto-only"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (dto_crate / "src" / "lib.rs").write_text(
                "pub struct PersistentState { pub term: u64 }\n",
                encoding="utf-8",
            )
            (dto_crate / "src" / "double.rs").write_text(
                "// verify: in-memory-test-double\n"
                "pub struct DurableMockStore { pub rows: Vec<u8> }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_durable_persistent_honesty(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("DurableQueue", errors[0])
            self.assertIn("durable-naming-honesty lint", errors[0])

    def test_examples_readme_inventory_detects_missing_phantom_and_stale_count(self) -> None:
        from verifier.cargo_checks import verify_examples_readme_inventory

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            examples_dir = root / "examples"
            examples_dir.mkdir(parents=True)
            (examples_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crate-a", "crate-b"]\n',
                encoding="utf-8",
            )

            # 1) Valid 1-to-1 inventory and matching counts passes cleanly.
            (examples_dir / "README.md").write_text(
                "# مساحة العمل\n\n"
                "يوضّح الجدول أدناه الحزم الـ 2 وأمر التحقق.\n\n"
                "## محتوى مساحة العمل (2 حزمة)\n\n"
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`crate-a`** | 1 | وصف أ | `cargo test -p crate-a` |\n"
                "| **`crate-b`** | 2 | وصف ب | `cargo test -p crate-b` |\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_examples_readme_inventory(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # 2) Missing crate row + phantom crate row + stale counts all fail.
            (examples_dir / "README.md").write_text(
                "# مساحة العمل\n\n"
                "يوضّح الجدول أدناه الحزم الـ 9 وأمر التحقق.\n\n"
                "## محتوى مساحة العمل (8 حزمة)\n\n"
                "| الحزمة | المستوى | الوصف | الأمر |\n"
                "| --- | --- | --- | --- |\n"
                "| **`crate-a`** | 1 | وصف أ | `cargo test -p crate-a` |\n"
                "| **`phantom-z`** | 3 | وهمي | `cargo test -p phantom-z` |\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_examples_readme_inventory(root, bad_errors)
            self.assertTrue(any("crate-b" in e and "missing" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("phantom-z" in e and "phantom" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("claims 9" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("claims 8" in e for e in bad_errors), bad_errors)

    def test_rust_files_reject_legacy_addr_of_macros_and_allow_raw_borrows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel_path in (
                "examples/level-07-unsafe/src/lib.rs",
                "exercises/ex-07-unsafe/src/lib.rs",
            ):
                rs_file = root / rel_path
                rs_file.parent.mkdir(parents=True, exist_ok=True)
                bad_src = (
                    "pub fn bad(x: &mut u32) -> (*const u32, *mut u32) {\n"
                    "    let p1 = core::ptr::addr_of!(*x);\n"
                    "    let p2 = std::ptr::addr_of_mut!(*x);\n"
                    "    (p1, p2)\n"
                    "}\n"
                )
                bad_errors: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    rs_file, bad_src, root, bad_errors
                )
                self.assertEqual(len(bad_errors), 2, bad_errors)
                self.assertTrue(any("`addr_of!`" in e for e in bad_errors), bad_errors)
                self.assertTrue(any("`addr_of_mut!`" in e for e in bad_errors), bad_errors)

                good_src = (
                    "pub fn good(x: &mut u32) -> (*const u32, *mut u32) {\n"
                    "    // addr_of!(*x) and addr_of_mut!(*x) in comments are ignored\n"
                    '    let _doc = "addr_of_mut!(*x)";\n'
                    "    (&raw const *x, &raw mut *x)\n"
                    "}\n"
                )
                good_errors: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    rs_file, good_src, root, good_errors
                )
                self.assertEqual(good_errors, [])

    def test_ex10_security_parity_rejects_string_literal_spoofing_and_uninvoked_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Satisfy non-ex10 exercise parity fixtures so assertions isolate ex-10-nostd-mmio
            ex06_file = root / "exercises" / "ex-06-web-security" / "src" / "lib.rs"
            ex06_file.parent.mkdir(parents=True, exist_ok=True)
            ex06_file.write_text('const P: [&str; 3] = [":0443", ":00080", ":+443"];\n', encoding="utf-8")

            ex05_file = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            ex05_file.parent.mkdir(parents=True, exist_ok=True)
            ex05_file.write_text(
                'const A: &str = " none ";\n'
                'fn f() { resolve_and_pin_alg("unknown-attacker"); }\n'
                "const B: &str = \"SUPPORTED_JWKS_ALGORITHMS JwksResolveError::UnsupportedAlgorithm "
                "JwtHeaderError::AlgNoneRejected DEFAULT_JWT_MAX_TOKEN_AGE_SECS max_token_age_secs "
                "OidcError::MissingAuthorizedParty OidcError::InvalidAuthorizedParty "
                "OidcError::ExcessiveLeeway OidcError::InvalidTimeWindow "
                "OidcError::InvalidIssuedAt OidcError::TokenLifetimeExceeded iat: None\";\n",
                encoding="utf-8",
            )

            ex09_file = root / "exercises" / "ex-09-constant-time" / "src" / "lib.rs"
            ex09_file.parent.mkdir(parents=True, exist_ok=True)
            ex09_text = (
                "pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 900;\n"
                "pub struct TokenCfg { pub max_token_age_secs: u64 }\n"
                "pub enum TokenError { TokenLifetimeExceeded }\n"
            )
            ex09_file.write_text(ex09_text, encoding="utf-8")
            ex09_tests = root / "exercises" / "ex-09-constant-time" / "tests" / "tokens.rs"
            ex09_tests.parent.mkdir(parents=True, exist_ok=True)
            ex09_tests.write_text(
                "fn _test_tokens() {\n"
                "    let _ = DEFAULT_MAX_TOKEN_AGE_SECS;\n"
                "    let max_token_age_secs = 60u64;\n"
                "    let _ = (max_token_age_secs, TokenError::TokenLifetimeExceeded);\n"
                "}\n",
                encoding="utf-8",
            )

            ex11_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex11_file.parent.mkdir(parents=True, exist_ok=True)
            ex11_file.write_text(
                "pub fn verify_pinned_fingerprint() {}\n"
                "pub fn array_index_mask_nospec() {}\n"
                "pub fn spectre_safe_get_with_mask() {}\n"
                'const R: &str = "SecretBuf([REDACTED])";\n'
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

            ex10_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            ex10_src.mkdir(parents=True, exist_ok=True)
            ex10_lib = ex10_src / "lib.rs"
            ex10_mmio = ex10_src / "mmio.rs"

            # Positive: real Rust tokens + invoked MMIO guard calls
            ex10_lib.write_text(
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
            ex10_mmio.write_text(
                "#[cfg(test)] mod tests {\n"
                "    fn run_guards(parsed: &ParsedSource) {\n"
                '        let _ = ex_guard_kit::verify_volatile_read_write_guard("src/mmio.rs", parsed);\n'
                '        let _ = ex_guard_kit::verify_volatile_wait_ready_guard("src/mmio.rs", parsed);\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Negative 1: string-literal spoofing of ex-10 vectors & bare `try_as_str` identifier
            ex10_lib.write_text(
                'const SPOOF: &str = "FixedStr try_as_str() AccessMode DriverError<SpiE, PinE> '
                "LandlockRelPath MAX_IPV6_EXT_HEADERS IPPROTO_FRAGMENT IPPROTO_ESP IPPROTO_AH "
                "ETH_P_8021AD '🦀' FixedStr::<3> ETH_P_QINQ1 0x9100 ETH_P_ARP 0x8847 0x8864 "
                'TCP_MIN_HLEN UDP_MIN_HLEN ICMP_MIN_HLEN ARP_MIN_HLEN PathError::ControlChar";\n'
                "fn _bare() { let try_as_str = 42usize; let _ = try_as_str; }\n",
                encoding="utf-8",
            )
            # Negative 2: MMIO guards only present in string literals, comments, or unused fn defs
            ex10_mmio.write_text(
                "#[cfg(test)] mod tests {\n"
                '    const FAKE_GUARD: &str = "verify_volatile_read_write_guard() verify_volatile_wait_ready_guard()";\n'
                "    // verify_volatile_read_write_guard(x); verify_volatile_wait_ready_guard(x);\n"
                "    fn verify_volatile_read_write_guard() {}\n"
                "    fn verify_volatile_wait_ready_guard() {}\n"
                "}\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 2, bad_errors)
            vector_err = next(e for e in bad_errors if "missing Level 10 no_std/MMIO/XDP parity" in e)
            for vec in ("ETH_P_QINQ1", "TCP_MIN_HLEN", "UDP_MIN_HLEN", "ARP_MIN_HLEN", "PathError::ControlChar", "try_as_str", "'🦀'"):
                self.assertIn(vec, vector_err)
            guard_err = next(e for e in bad_errors if "missing invoked MMIO guard call(s)" in e)
            self.assertIn("verify_volatile_read_write_guard(...)", guard_err)
            self.assertIn("verify_volatile_wait_ready_guard(...)", guard_err)

            # Positive 2: extracted #[path = "mmio_tests.rs"] companion file with real guard calls
            ex10_lib.write_text(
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
            ex10_mmio.write_text(
                '#[cfg(test)]\n#[path = "mmio_tests.rs"]\nmod tests;\n',
                encoding="utf-8",
            )
            ex10_mmio_tests = ex10_src / "mmio_tests.rs"
            ex10_mmio_tests.write_text(
                "fn run_guards(parsed: &ParsedSource) {\n"
                '    let _ = ex_guard_kit::verify_volatile_read_write_guard("src/mmio.rs", parsed);\n'
                '    let _ = ex_guard_kit::verify_volatile_wait_ready_guard("src/mmio.rs", parsed);\n'
                "}\n",
                encoding="utf-8",
            )
            companion_ok_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, companion_ok_errors)
            self.assertEqual(companion_ok_errors, [])

            # Negative 3: sibling mmio_tests.rs only has commented/string-literal/unused fn fakes
            ex10_mmio_tests.write_text(
                'const FAKE: &str = "verify_volatile_read_write_guard() verify_volatile_wait_ready_guard()";\n'
                "// verify_volatile_read_write_guard(x); verify_volatile_wait_ready_guard(x);\n"
                "fn verify_volatile_read_write_guard() {}\n"
                "fn verify_volatile_wait_ready_guard() {}\n",
                encoding="utf-8",
            )
            companion_bad_errors: list[str] = []
            verify_course.verify_exercise_security_parity(root, companion_bad_errors)
            self.assertEqual(len(companion_bad_errors), 1, companion_bad_errors)
            self.assertIn("missing invoked MMIO guard call(s)", companion_bad_errors[0])
            self.assertIn("verify_volatile_read_write_guard(...)", companion_bad_errors[0])
            self.assertIn("verify_volatile_wait_ready_guard(...)", companion_bad_errors[0])

class TestLevel09SecurityParity(unittest.TestCase):
    def test_repo_level09_lessons_pass_security_parity(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        for name in (
            "02-classical-crypto-constant-time-and-zeroize.md",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
        ):
            lesson = repo_root / "level-09-networking-crypto-and-pqc" / name
            text = lesson.read_text(encoding="utf-8")
            for block in verify_course.extract_fenced_blocks(lesson, text):
                if not block.info_tokens or block.info_tokens[0] != "rust":
                    continue
                verify_course.verify_level09_security_parity(block, repo_root, errors)
        self.assertEqual(errors, [])

    def test_vm_unchecked_indexing_detected_and_near_miss_exempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = (
                root
                / "level-09-networking-crypto-and-pqc"
                / "05-hardened-binary-parsers-and-bytecode-vms.md"
            )

            good_code = (
                "fn run_arith(code: &[u8]) -> Result<i64, ()> {\n"
                "    let (mut slots, sp) = ([0i64; 4], 0usize);\n"
                "    // slots[sp] in comment must not trigger false positive\n"
                "    *slots.get_mut(sp).ok_or(())? = 1;\n"
                "    Ok(*slots.get(sp).ok_or(())?)\n"
                "}\n"
            )
            good_block = verify_course.CodeBlock(lesson, 10, 3, "rust", good_code)
            ok_errors: list[str] = []
            verify_course.verify_level09_security_parity(good_block, root, ok_errors)
            self.assertEqual(ok_errors, [])

            for fn_name, bad_expr in (
                ("run_arith", "slots[sp] = 1;"),
                ("host_emit", "out[*olen] = st[top];"),
                ("run_sandbox", "st[sp] = mem[0];"),
            ):
                bad_code = f"fn {fn_name}() {{ {bad_expr} }}\n"
                bad_block = verify_course.CodeBlock(lesson, 20, 3, "rust", bad_code)
                bad_errors: list[str] = []
                verify_course.verify_level09_security_parity(bad_block, root, bad_errors)
                self.assertEqual(len(bad_errors), 1, (fn_name, bad_errors))
                self.assertIn("level09-vm-indexing-parity", bad_errors[0])
                self.assertIn(f"`{fn_name}`", bad_errors[0])

                # Near-miss exemptions: compile_fail, runtime_fail, and // ❌
                for info, body in (
                    ("rust,compile_fail", bad_code),
                    ("rust,runtime_fail", bad_code),
                    ("rust", f"// ❌ intentional panic demo\n{bad_code}"),
                ):
                    exempt_errors: list[str] = []
                    verify_course.verify_level09_security_parity(
                        verify_course.CodeBlock(lesson, 30, 3, info, body),
                        root,
                        exempt_errors,
                    )
                    self.assertEqual(exempt_errors, [], (info, exempt_errors))

    def test_aead_opener_nonce_zeroization_and_pre_kms_aad_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = (
                root
                / "level-09-networking-crypto-and-pqc"
                / "02-classical-crypto-constant-time-and-zeroize.md"
            )

            good_opener = (
                "use zeroize::Zeroizing;\n"
                "impl AeadOpener {\n"
                "    fn open_in_place(&mut self, seq: u64) -> Result<(), &'static str> {\n"
                "        let mut inbound = Zeroizing::new(*self.static_iv.as_bytes());\n"
                "        let _ = (seq, &mut inbound);\n"
                "        Ok(())\n"
                "    }\n"
                "}\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_level09_security_parity(
                verify_course.CodeBlock(lesson, 420, 3, "rust", good_opener), root, ok_errors
            )
            self.assertEqual(ok_errors, [])

            # Negative: `Zeroizing` imported at top, but `open_in_place` copies static_iv raw
            bad_opener = (
                "use zeroize::Zeroizing;\n"
                "impl AeadOpener {\n"
                "    fn open_in_place(&mut self, seq: u64) -> Result<(), &'static str> {\n"
                "        let mut inbound = *self.static_iv.as_bytes();\n"
                "        let _ = (seq, &mut inbound);\n"
                "        Ok(())\n"
                "    }\n"
                "}\n"
            )
            bad_opener_errors: list[str] = []
            verify_course.verify_level09_security_parity(
                verify_course.CodeBlock(lesson, 444, 3, "rust", bad_opener), root, bad_opener_errors
            )
            self.assertEqual(len(bad_opener_errors), 1, bad_opener_errors)
            self.assertIn("level09-aead-hygiene-parity", bad_opener_errors[0])
            self.assertIn("AeadOpener::open_in_place", bad_opener_errors[0])

            good_envelope = (
                "use crate::envelope_aad_len;\n"
                "impl SealedEnvelope {\n"
                "    fn open_record(&self) -> Result<(), ()> {\n"
                "        envelope_aad_len(record_id.len(), self.wrapped_dek.len())?;\n"
                "        let _dek = kms.unwrap_dek(kek, &self.wrapped_dek)?;\n"
                "        Ok(())\n"
                "    }\n"
                "}\n"
            )
            ok_env_errors: list[str] = []
            verify_course.verify_level09_security_parity(
                verify_course.CodeBlock(lesson, 800, 3, "rust", good_envelope), root, ok_env_errors
            )
            self.assertEqual(ok_env_errors, [])

            # Negative 1: missing envelope_aad_len call inside open_record (even if imported)
            missing_aad_envelope = (
                "use crate::envelope_aad_len;\n"
                "impl SealedEnvelope {\n"
                "    fn open_record(&self) -> Result<(), ()> {\n"
                "        let _dek = kms.unwrap_dek(kek, &self.wrapped_dek)?;\n"
                "        Ok(())\n"
                "    }\n"
                "}\n"
            )
            missing_aad_errors: list[str] = []
            verify_course.verify_level09_security_parity(
                verify_course.CodeBlock(lesson, 806, 3, "rust", missing_aad_envelope),
                root,
                missing_aad_errors,
            )
            self.assertEqual(len(missing_aad_errors), 1, missing_aad_errors)
            self.assertIn("level09-aead-hygiene-parity", missing_aad_errors[0])
            self.assertIn("envelope_aad_len", missing_aad_errors[0])

            # Negative 2: envelope_aad_len called AFTER kms.unwrap_dek
            late_aad_envelope = (
                "impl SealedEnvelope {\n"
                "    fn open_record(&self) -> Result<(), ()> {\n"
                "        let _dek = kms.unwrap_dek(kek, &self.wrapped_dek)?;\n"
                "        envelope_aad_len(record_id.len(), self.wrapped_dek.len())?;\n"
                "        Ok(())\n"
                "    }\n"
                "}\n"
            )
            late_aad_errors: list[str] = []
            verify_course.verify_level09_security_parity(
                verify_course.CodeBlock(lesson, 807, 3, "rust", late_aad_envelope),
                root,
                late_aad_errors,
            )
            self.assertEqual(len(late_aad_errors), 1, late_aad_errors)
            self.assertIn("after `unwrap_dek(...)`", late_aad_errors[0])

class TestHardcodedPastClockGuardrail(unittest.TestCase):
    def _make_block(
        self,
        root: pathlib.Path,
        body: str,
        rel_path: str = "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
        info: str = "rust",
    ) -> verify_course.CodeBlock:
        path = root / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        return verify_course.CodeBlock(
            file_path=path,
            line_no=20,
            fence_len=3,
            info=info,
            body=body,
        )

    def test_flags_hardcoded_2023_timestamps_in_auth_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for snippet in (
                "fn verify_token(exp: u64) -> bool {\n    let now = 1_700_000_000;\n    now < exp\n}\n",
                "fn verify_jwt(exp: u64) -> bool {\n    let now = 1700000123;\n    now < exp\n}\n",
            ):
                errors: list[str] = []
                verify_course.verify_no_hardcoded_past_clock_timestamps(
                    self._make_block(root, snippet), root, errors
                )
                self.assertEqual(len(errors), 1, (snippet, errors))
                self.assertIn("hardcoded-past-clock lint", errors[0])

    def test_allows_system_time_comments_unit_tests_and_nearmiss(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            allowed_snippets = [
                "use std::time::{SystemTime, UNIX_EPOCH};\nlet now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();\n",
                "// e.g. 1_700_000_000 in 2023\nlet now = std::time::SystemTime::now();\n",
                "#[test]\nfn deterministic_expiry() {\n    let now = 1_700_000_000;\n    assert!(now < 1_700_000_300);\n}\n",
                "// deterministic-clock-test\nlet now = 1_700_000_000;\n",
                "// ❌ hardcoded past clock\nlet now = 1_700_000_000;\n",
            ]
            for snippet in allowed_snippets:
                errors: list[str] = []
                verify_course.verify_no_hardcoded_past_clock_timestamps(
                    self._make_block(root, snippet), root, errors
                )
                self.assertEqual(errors, [], (snippet, errors))

class TestConcurrencyLimitPerRouteGuardrail(unittest.TestCase):
    def _make_block(
        self,
        root: pathlib.Path,
        body: str,
        info: str = "rust",
    ) -> verify_course.CodeBlock:
        path = root / "level-05-web-and-databases" / "01b-grpc-tonic-and-tower-middleware.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        return verify_course.CodeBlock(
            file_path=path,
            line_no=40,
            fence_len=3,
            info=info,
            body=body,
        )

    def test_flags_multi_route_router_layer_concurrency_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad = (
                "let app = Router::new()\n"
                '    .route("/a", get(a))\n'
                '    .route("/b", get(b))\n'
                "    .layer(ConcurrencyLimitLayer::new(1));\n"
            )
            errors: list[str] = []
            verify_course.verify_concurrency_limit_per_route_guardrail(
                self._make_block(root, bad), root, errors
            )
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("concurrency-limit-per-route lint", errors[0])

    def test_allows_server_wide_wrapping_single_route_and_explicit_contrast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            allowed = [
                (
                    "let router = Router::new().route(\"/a\", get(a)).route(\"/b\", get(b));\n"
                    "let app = ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(1)).service(router);\n"
                ),
                (
                    "let app = Router::new()\n"
                    '    .route("/upload", post(upload))\n'
                    "    .layer(ConcurrencyLimitLayer::new(64));\n"
                ),
                (
                    "let limits = ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(64));\n"
                    'let probes = Router::new().route("/healthz", get(ok)).route("/readyz", get(ok));\n'
                    'let api = Router::new().route("/items", get(items)).layer(limits);\n'
                    "let _app = probes.merge(api);\n"
                ),
                (
                    "// per-route contrast example\n"
                    "let app = Router::new().route(\"/a\", get(a)).route(\"/b\", get(b))\n"
                    "    .layer(ConcurrencyLimitLayer::new(1));\n"
                ),
                (
                    "// ❌ per-route trap\n"
                    "let app = Router::new().route(\"/a\", get(a)).route(\"/b\", get(b))\n"
                    "    .layer(ConcurrencyLimitLayer::new(1));\n"
                ),
            ]
            for snippet in allowed:
                errors: list[str] = []
                verify_course.verify_concurrency_limit_per_route_guardrail(
                    self._make_block(root, snippet), root, errors
                )
                self.assertEqual(errors, [], (snippet, errors))

if __name__ == "__main__":
    unittest.main()
