#!/usr/bin/env python3
"""Focused unit tests split from `test_exercise_checks.py` (part 13)."""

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


class TestWave3ExerciseStructuralAndLevel3ParityPart1(unittest.TestCase):
    def test_real_repo_passes_structural_and_level3_parity(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_exercise_structural_and_level3_parity(repo_root, errors)
        self.assertEqual(errors, [])

    def test_ex01_level1_syntax_gate_rejects_synthetic_injections(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        verify_course.verify_ex01_level1_syntax_only(repo_root, real_errors)
        self.assertEqual(real_errors, [])

        # Valid Level 1 syntax (lifetimes, HRTB fn pointers, logical OR, comments, #[cfg(test)])
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "exercises" / "ex-01-ownership" / "src"
            drills_dir = root / "exercises" / "ex-01-ownership" / "drills"
            src_dir.mkdir(parents=True)
            drills_dir.mkdir(parents=True)
            (src_dir / "lib.rs").write_text(
                "// struct Foo {} enum Bar {} RefCell Cell\n"
                "pub fn longest<'a>(a: &'a str, b: &'a str) -> &'a str {\n"
                "    if a.is_empty() || b.is_empty() || matches!(a, \"x\" | \"y\" | \"z\") { a } else { b }\n"
                "}\n"
                "pub fn apply(f: for<'a> fn(&'a str) -> &'a str) -> usize { f(\"ok\").len() }\n"
                "#[cfg(test)]\n"
                "mod tests { #[test] fn t() { let _ = \"struct enum impl trait\"; } }\n",
                encoding="utf-8",
            )
            (drills_dir / "01.rs").write_text(
                "pub fn pick<'a>(a: &'a str, b: &'a str) -> &'a str { if a.len() >= b.len() { a } else { b } }\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ex01_level1_syntax_only(root, ok_errors)
            self.assertEqual(ok_errors, [])

        # Synthetic injections into src/ and drills/ must each be rejected
        injections = [
            ("src/lib.rs", "pub struct Leaked { pub x: usize }\n", "struct"),
            ("src/milestone.rs", "pub enum LeakedErr { Bad }\n", "enum"),
            ("src/lib.rs", "impl Foo { pub fn bar() {} }\n", "impl"),
            ("src/lib.rs", "pub trait LeakedTrait { fn f(&self); }\n", "trait"),
            ("src/lib.rs", "pub fn generic_fn<T>(x: T) -> T { x }\n", "generic type/const"),
            ("drills/04.rs", "pub fn with_closure() { let f = |x: i32| x + 1; let _ = f(1); }\n", "closure"),
            ("src/lib.rs", "use std::cell::RefCell;\npub fn f() { let _ = RefCell::new(0usize); }\n", "RefCell"),
            ("drills/05.rs", "use std::cell::Cell;\npub fn f() { let _ = Cell::new(0usize); }\n", "Cell"),
        ]
        for rel_file, snippet, expected_substr in injections:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                target = root / "exercises" / "ex-01-ownership" / rel_file
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(snippet, encoding="utf-8")
                inj_errors: list[str] = []
                verify_course.verify_ex01_level1_syntax_only(root, inj_errors)
                self.assertTrue(
                    any(expected_substr in e for e in inj_errors),
                    f"Expected {expected_substr!r} rejection for {rel_file}, got: {inj_errors}",
                )

    def test_detects_missing_level3_parity_and_cross_level_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Complete ex-03 + ex-10 should pass
            ex03 = root / "exercises" / "ex-03-errors-and-macros"
            (ex03 / "src").mkdir(parents=True)
            (ex03 / "ex-03-proc-macro" / "src").mkdir(parents=True)
            (ex03 / "build.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex03 / "ex-03-proc-macro" / "Cargo.toml").write_text(
                '[package]\nname = "ex-03-proc-macro"\n', encoding="utf-8"
            )
            (ex03 / "ex-03-proc-macro" / "src" / "lib.rs").write_text("", encoding="utf-8")
            (ex03 / "src" / "mutation_lab.rs").write_text(
                "pub const MUTANT_PARSERS: &[usize] = &[];\n"
                "pub fn assert_fault_catching_suite_kills_all_mutants() {}\n",
                encoding="utf-8",
            )
            (ex03 / "src" / "lib.rs").write_text(
                "fn t() {\n"
                "    ast.assert_non_exhaustive(\"src/lib.rs\", &[\"E\"]);\n"
                "    ast.assert_newtype_private(\"src/lib.rs\", \"T\");\n"
                "    let _ = StreamingBudgetReader::new();\n"
                "    mutation_lab::assert_fault_catching_suite_kills_all_mutants();\n"
                "}\n",
                encoding="utf-8",
            )
            ex10 = root / "exercises" / "ex-10-nostd-mmio" / "src"
            ex10.mkdir(parents=True)
            (ex10 / "sandbox.rs").write_text(
                "fn t() {\n"
                "    ast.assert_non_exhaustive(\"src/sandbox.rs\", &[\"PathError\"]);\n"
                "    ast.assert_newtype_private(\"src/sandbox.rs\", \"LandlockRelPath\");\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_structural_and_level3_parity(root, errors)
            self.assertEqual(errors, [])

            # Remove build.rs, StreamingBudgetReader, and ex-10 assert_newtype_private
            (ex03 / "build.rs").unlink()
            (ex03 / "src" / "lib.rs").write_text(
                "fn t() {\n"
                "    ast.assert_non_exhaustive(\"src/lib.rs\", &[\"E\"]);\n"
                "    ast.assert_newtype_private(\"src/lib.rs\", \"T\");\n"
                "}\n",
                encoding="utf-8",
            )
            (ex10 / "sandbox.rs").write_text(
                "fn t() { ast.assert_non_exhaustive(\"src/sandbox.rs\", &[\"PathError\"]); }\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_exercise_structural_and_level3_parity(root, errors)
            self.assertTrue(any("build.rs" in e for e in errors), errors)
            self.assertTrue(any("StreamingBudgetReader" in e for e in errors), errors)
            self.assertTrue(
                any("assert_fault_catching_suite_kills_all_mutants" in e for e in errors), errors
            )
            self.assertTrue(
                any("ex-10-nostd-mmio" in e and "assert_newtype_private" in e for e in errors),
                errors,
            )

    def test_ex10_nostd_mmio_non_exhaustive_and_clear_zeroize_parity(self) -> None:
        # Positive: real repo passes
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        verify_course.verify_ex10_nostd_mmio_parity(real_root, real_errors)
        self.assertEqual(real_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex10_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            ex10_src.mkdir(parents=True)

            # Positive synthetic ex-10-nostd-mmio
            (ex10_src / "sandbox.rs").write_text(
                "#[non_exhaustive]\n#[derive(Debug)]\npub enum PathError { Empty, ControlChar }\n"
                "impl core::fmt::Display for PathError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl core::error::Error for PathError {}\n"
                "#[cfg(test)]\nmod tests { #[test] fn t() { let _ = PathError::ControlChar; } }\n",
                encoding="utf-8",
            )
            (ex10_src / "milestone.rs").write_text(
                "#[non_exhaustive]\n#[derive(Debug)]\npub enum GateError { Denied }\n"
                "impl core::fmt::Display for GateError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl core::error::Error for GateError {}\n"
                "#[cfg(test)]\nmod tests { #[test] fn t() { let _ = PathError::ControlChar; } }\n",
                encoding="utf-8",
            )
            (ex10_src / "lib.rs").write_text(
                "pub mod xdp;\n"
                "pub use xdp::{ARP_MIN_HLEN, TCP_MIN_HLEN, UDP_MIN_HLEN};\n",
                encoding="utf-8",
            )
            (ex10_src / "milestone.rs").write_text(
                "#[non_exhaustive]\npub enum GateError { Denied }\n"
                "impl core::fmt::Display for GateError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl core::error::Error for GateError {}\n"
                "#[cfg(test)]\nmod tests {\n"
                "    #[test] fn ctrl() { let _ = PathError::ControlChar; }\n"
                "    fn build_ipv4_udp() -> [u8; 42] {\n"
                "        let mut pkt = [0u8; 42];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&28u16.to_be_bytes());\n"
                "        pkt[23] = IPPROTO_UDP;\n"
                "        pkt\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (ex10_src / "xdp.rs").write_text(
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n"
                "#[cfg(test)]\nmod tests {\n"
                "    #[test] fn t() {\n"
                "        let _ = (ARP_MIN_HLEN - 1, TCP_MIN_HLEN - 1, UDP_MIN_HLEN - 1);\n"
                "        assert_eq!(xdp_filter_packet(&[]), XdpAction::Drop);\n"
                "        let (mut p, l) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);\n"
                "        p[20..22].copy_from_slice(&0x2000u16.to_be_bytes());\n"
                "        assert_eq!(xdp_filter_packet(&p[..l]), XdpAction::Drop);\n"
                "        p[ETH_HLEN + IPV4_MIN_HLEN + 12] = 4u8 << 4;\n"
                "        assert_eq!(xdp_filter_packet(&p[..l]), XdpAction::Drop);\n"
                "        let (mut u4, lu4) = build_ipv4_packet(&[], 5, IPPROTO_UDP, 50000, 443);\n"
                "        u4[ETH_HLEN + IPV4_MIN_HLEN + 4..ETH_HLEN + IPV4_MIN_HLEN + 6].copy_from_slice(&7u16.to_be_bytes());\n"
                "        assert_eq!(xdp_filter_packet(&u4[..lu4]), XdpAction::Drop);\n"
                "        let chain = [(IPPROTO_FRAGMENT, &f)];\n"
                "        let (u, lu) = build_ipv6_with_exts(&chain, IPPROTO_TCP, 50000, 443);\n"
                "        assert_eq!(xdp_filter_packet(&u[..lu]), XdpAction::Drop);\n"
                "        let rh0 = [0u8, 0, 0, 1, 0, 0, 0, 0];\n"
                "        let _ = (IPPROTO_ROUTING, rh0);\n"
                "        assert_eq!(xdp_filter_packet(&[]), XdpAction::Drop);\n"
                "        let rh2_active = [0u8, 0, 2, 1, 0, 0, 0, 0];\n"
                "        let (p2, l2) = build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh2_active)], IPPROTO_TCP, 50000, 443);\n"
                "        assert_eq!(xdp_filter_packet(&p2[..l2]), XdpAction::Drop);\n"
                "        let rh2_done = [0u8, 0, 2, 0, 0, 0, 0, 0];\n"
                "        let (p2d, l2d) = build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh2_done)], IPPROTO_TCP, 50000, 443);\n"
                "        assert_eq!(xdp_filter_packet(&p2d[..l2d]), XdpAction::Pass);\n"
                "        let _ = [(IPPROTO_DSTOPTS, &ext8), (IPPROTO_HOPOPTS, &ext8)];\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (ex10_src / "hal.rs").write_text(
                "#[non_exhaustive]\n#[derive(Debug)]\npub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "impl<SpiE, PinE> core::fmt::Display for DriverError<SpiE, PinE> { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl<SpiE: core::fmt::Debug, PinE: core::fmt::Debug> core::error::Error for DriverError<SpiE, PinE> {}\n",
                encoding="utf-8",
            )
            (ex10_src / "fixed_buf.rs").write_text(
                "impl FixedBuf {\n"
                "    pub fn clear_zeroize(&mut self) { todo!() }\n"
                "}\n"
                "impl FixedStr {\n"
                "    pub fn clear_zeroize(&mut self) { todo!() }\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn clears() { buf.clear_zeroize(); }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_ex10_nostd_mmio_parity(root, errors)
            self.assertEqual(errors, [])

            # Negative: drop #[non_exhaustive] & ControlChar on PathError, drop clear_zeroize from FixedStr,
            # and drop ARP_MIN_HLEN / RH0 / Hop-by-Hop coverage from xdp.rs
            (ex10_src / "sandbox.rs").write_text(
                "#[derive(Debug)]\npub enum PathError { Empty }\n"
                "#[cfg(test)]\nmod tests { #[test] fn t() {} }\n",
                encoding="utf-8",
            )
            (ex10_src / "xdp.rs").write_text(
                "#[cfg(test)]\nmod tests { #[test] fn t() {} }\n",
                encoding="utf-8",
            )
            (ex10_src / "fixed_buf.rs").write_text(
                "impl FixedBuf {\n"
                "    pub fn clear_zeroize(&mut self) { todo!() }\n"
                "}\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_ex10_nostd_mmio_parity(root, errors)
            self.assertTrue(
                any("PathError" in e and "#[non_exhaustive]" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("sandbox.rs" in e and "ControlChar" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("xdp.rs" in e and "ARP_MIN_HLEN" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("xdp.rs" in e and "RFC 5095" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("xdp.rs" in e and "RFC 8200" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("fixed_buf.rs" in e and "clear_zeroize" in e for e in errors),
                errors,
            )

    def test_ex10_nostd_mmio_packet_builder_lengths_and_no_inline_guard_selftests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex10_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            ex10_src.mkdir(parents=True)
            ex_lib = root / "examples" / "level-10-nostd" / "src" / "lib.rs"
            ex_lib.parent.mkdir(parents=True)

            (ex10_src / "sandbox.rs").write_text(
                "#[non_exhaustive]\npub enum PathError { Empty, ControlChar }\n"
                "impl core::fmt::Display for PathError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl core::error::Error for PathError {}\n"
                "#[cfg(test)] mod tests { #[test] fn t() { let _ = PathError::ControlChar; } }\n",
                encoding="utf-8",
            )
            (ex10_src / "hal.rs").write_text(
                "#[non_exhaustive]\npub enum DriverError<SpiE, PinE> { Spi(SpiE), Pin(PinE) }\n"
                "impl<SpiE, PinE> core::fmt::Display for DriverError<SpiE, PinE> { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl<SpiE: core::fmt::Debug, PinE: core::fmt::Debug> core::error::Error for DriverError<SpiE, PinE> {}\n",
                encoding="utf-8",
            )
            (ex10_src / "lib.rs").write_text(
                "pub mod xdp;\n"
                "pub use xdp::{ARP_MIN_HLEN, TCP_MIN_HLEN, UDP_MIN_HLEN};\n",
                encoding="utf-8",
            )
            (ex10_src / "xdp.rs").write_text(
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n"
                "#[cfg(test)]\nmod tests {\n"
                "    #[test] fn t() {\n"
                "        let _ = (ARP_MIN_HLEN - 1, TCP_MIN_HLEN - 1, UDP_MIN_HLEN - 1);\n"
                "        assert_eq!(xdp_filter_packet(&[]), XdpAction::Drop);\n"
                "        let (mut p, l) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);\n"
                "        p[20..22].copy_from_slice(&0x2000u16.to_be_bytes());\n"
                "        assert_eq!(xdp_filter_packet(&p[..l]), XdpAction::Drop);\n"
                "        p[ETH_HLEN + IPV4_MIN_HLEN + 12] = 4u8 << 4;\n"
                "        assert_eq!(xdp_filter_packet(&p[..l]), XdpAction::Drop);\n"
                "        let (mut u4, lu4) = build_ipv4_packet(&[], 5, IPPROTO_UDP, 50000, 443);\n"
                "        u4[ETH_HLEN + IPV4_MIN_HLEN + 4..ETH_HLEN + IPV4_MIN_HLEN + 6].copy_from_slice(&7u16.to_be_bytes());\n"
                "        assert_eq!(xdp_filter_packet(&u4[..lu4]), XdpAction::Drop);\n"
                "        let chain = [(IPPROTO_FRAGMENT, &f)];\n"
                "        let (u, lu) = build_ipv6_with_exts(&chain, IPPROTO_TCP, 50000, 443);\n"
                "        assert_eq!(xdp_filter_packet(&u[..lu]), XdpAction::Drop);\n"
                "        let rh0 = [0u8, 0, 0, 1, 0, 0, 0, 0];\n"
                "        let _ = (IPPROTO_ROUTING, rh0);\n"
                "        assert_eq!(xdp_filter_packet(&[]), XdpAction::Drop);\n"
                "        let rh2_active = [0u8, 0, 2, 1, 0, 0, 0, 0];\n"
                "        let (p2, l2) = build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh2_active)], IPPROTO_TCP, 50000, 443);\n"
                "        assert_eq!(xdp_filter_packet(&p2[..l2]), XdpAction::Drop);\n"
                "        let rh2_done = [0u8, 0, 2, 0, 0, 0, 0, 0];\n"
                "        let (p2d, l2d) = build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh2_done)], IPPROTO_TCP, 50000, 443);\n"
                "        assert_eq!(xdp_filter_packet(&p2d[..l2d]), XdpAction::Pass);\n"
                "        let _ = [(IPPROTO_DSTOPTS, &ext8), (IPPROTO_HOPOPTS, &ext8)];\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (ex10_src / "fixed_buf.rs").write_text(
                "impl FixedBuf { pub fn clear_zeroize(&mut self) { todo!() } }\n"
                "impl FixedStr { pub fn clear_zeroize(&mut self) { todo!() } }\n"
                "#[cfg(test)] mod tests { #[test] fn t() { b.clear_zeroize(); } }\n",
                encoding="utf-8",
            )

            # Positive: valid non-zero L3 lengths in milestone.rs & level-10-nostd/src/lib.rs, no inline guard self-tests
            (ex10_src / "milestone.rs").write_text(
                "#[non_exhaustive]\npub enum GateError { Denied }\n"
                "impl core::fmt::Display for GateError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl core::error::Error for GateError {}\n"
                "#[cfg(test)] mod tests {\n"
                "    #[test] fn _ctrl() { let _ = PathError::ControlChar; }\n"
                "    fn build_vlan_ipv4_tcp() -> [u8; 42] {\n"
                "        let mut pkt = [0u8; 42];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "        pkt[20..22].copy_from_slice(&24u16.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "    fn build_ipv4_udp() -> [u8; 38] {\n"
                "        let mut pkt = [0u8; 38];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&24u16.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "    fn build_ipv6_tcp() -> [u8; 58] {\n"
                "        let mut pkt = [0u8; 58];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());\n"
                "        pkt[18..20].copy_from_slice(&4u16.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            ex_lib.write_text(
                "//! ```\n"
                "//! let mut v6_telnet = [0u8; 58];\n"
                "//! v6_telnet[18..20].copy_from_slice(&4u16.to_be_bytes());\n"
                "//! ```\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ex10_nostd_mmio_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Negative: zero L3 lengths + inline guard self-test in mmio.rs + missing v6_telnet length
            (ex10_src / "milestone.rs").write_text(
                "#[non_exhaustive]\npub enum GateError { Denied }\n"
                "#[cfg(test)] mod tests {\n"
                "    fn build_vlan_ipv4_tcp() -> [u8; 42] {\n"
                "        let mut pkt = [0u8; 42];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "    fn build_ipv6_tcp() -> [u8; 58] {\n"
                "        let mut pkt = [0u8; 58];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (ex10_src / "mmio.rs").write_text(
                "#[cfg(test)] mod tests {\n"
                "    #[test] fn self_test() {\n"
                '        let _p = ParsedSource::parse_or_panic("fn f() {}");\n'
                "        assert_guard_rejects_bypasses(f, &[]);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            ex_lib.write_text(
                "//! ```\n"
                "//! let mut v6_telnet = [0u8; 58];\n"
                "//! v6_telnet[14] = 6 << 4;\n"
                "//! ```\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_ex10_nostd_mmio_parity(root, bad_errors)
            self.assertTrue(
                any("build_vlan_ipv4_tcp" in e and "[20..22]" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("build_ipv6_tcp" in e and "[18..20]" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("v6_telnet" in e and "[18..20]" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("assert_guard_rejects_bypasses" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ParsedSource::parse*" in e for e in bad_errors),
                bad_errors,
            )

            # Negative (Wave 11): out-of-line #[path = "milestone_tests.rs"] with bad builder & missing files fail closed
            (ex10_src / "milestone.rs").write_text(
                "#[non_exhaustive]\npub enum GateError { Denied }\n"
                "impl core::fmt::Display for GateError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl core::error::Error for GateError {}\n"
                '#[cfg(test)]\n#[path = "milestone_tests.rs"]\nmod tests;\n',
                encoding="utf-8",
            )
            (ex10_src / "milestone_tests.rs").write_text(
                "#[test] fn ctrl() { let _ = PathError::ControlChar; }\n"
                "fn build_vlan_ipv4_tcp() -> [u8; 42] {\n"
                "    let mut pkt = [0u8; 42];\n"
                "    pkt[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());\n"
                "    pkt[16..18].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "    pkt\n"
                "}\n",
                encoding="utf-8",
            )
            (ex10_src / "lib.rs").unlink()
            (ex10_src / "xdp.rs").unlink()
            (ex10_src / "fixed_buf.rs").write_text(
                "impl FixedBuf { pub fn clear_zeroize(&mut self) { todo!() } }\n"
                "impl FixedStr { pub fn clear_zeroize(&mut self) { todo!() } }\n"
                "#[cfg(test)] mod tests { fn helper_not_test() { b.clear_zeroize(); } }\n",
                encoding="utf-8",
            )
            w11_errors: list[str] = []
            verify_course.verify_ex10_nostd_mmio_parity(root, w11_errors)
            self.assertTrue(any("milestone_tests.rs" in e and "build_vlan_ipv4_tcp" in e for e in w11_errors), w11_errors)
            self.assertTrue(any("lib.rs" in e and "missing required" in e for e in w11_errors), w11_errors)
            self.assertTrue(any("xdp.rs" in e and "missing required" in e for e in w11_errors), w11_errors)
            self.assertTrue(any("fixed_buf.rs" in e and "zero `#[test]`" in e for e in w11_errors), w11_errors)

    def test_api_key_struct_encapsulation_anti_regression(self) -> None:
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        verify_course.verify_exercise_guard_anti_regression(real_root, real_errors)
        self.assertEqual(real_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_api = root / "exercises" / "ex-05-web-db" / "src" / "api_keys.rs"
            ref_api = root / "examples" / "level-05-web-db" / "src" / "api_keys.rs"
            ex_api.parent.mkdir(parents=True)
            ref_api.parent.mkdir(parents=True)

            # Positive synthetic repo: all fields private, KeyedTtlStore in example, bounded exercise store
            ref_api.write_text(
                "pub struct ParsedApiKey<'a> { env_prefix: EnvPrefix, key_id: &'a str, secret: &'a str }\n"
                "pub struct ApiKeyRecord { key_id: Arc<str>, digest: CtDigest32, status: ApiKeyStatus }\n"
                "pub struct VerifiedApiKey<'a> { key_id: &'a str, owner_id: &'a str }\n"
                "pub struct ApiKeyStore { pepper: ApiKeyPepper, records: KeyedTtlStore<ApiKeyDomain, ApiKeyRecord> }\n",
                encoding="utf-8",
            )
            ex_api.write_text(
                "pub struct ParsedApiKey<'a> { env_prefix: EnvPrefix, key_id: &'a str, secret: &'a str }\n"
                "pub struct ApiKeyRecord { key_id: String, digest: [u8; 32], status: ApiKeyStatus }\n"
                "pub struct VerifiedApiKey { key_id: String, owner_id: String }\n"
                "pub struct ApiKeyStore { pepper: [u8; 32], records: HashMap<String, ApiKeyRecord>, max_entries: usize }\n"
                "impl ApiKeyStore { pub fn prune_expired(&mut self, _now: u64) -> usize { 0 } }\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Negative synthetic repo: public secret/digest/revoked fields + unbounded HashMap in example
            ref_api.write_text(
                "pub struct ParsedApiKey<'a> { env_prefix: EnvPrefix, key_id: &'a str, pub secret: &'a str }\n"
                "pub struct ApiKeyRecord { key_id: Arc<str>, pub digest: CtDigest32, pub status: ApiKeyStatus }\n"
                "pub struct ApiKeyStore { pepper: ApiKeyPepper, records: HashMap<Arc<str>, ApiKeyRecord> }\n",
                encoding="utf-8",
            )
            ex_api.write_text(
                "pub struct ParsedApiKey<'a> { env_prefix: EnvPrefix, key_id: &'a str, pub(crate) secret: &'a str }\n"
                "pub struct ApiKeyRecord { key_id: String, pub digest: [u8; 32], pub revoked: bool }\n"
                "pub struct ApiKeyStore { pepper: [u8; 32], records: HashMap<String, ApiKeyRecord> }\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, bad_errors)
            self.assertTrue(
                any("examples/level-05-web-db/src/api_keys.rs" in e and "`secret`" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("examples/level-05-web-db/src/api_keys.rs" in e and "`digest`" in e and "`status`" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("examples/level-05-web-db/src/api_keys.rs" in e and "KeyedTtlStore" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("exercises/ex-05-web-db/src/api_keys.rs" in e and "`secret`" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("exercises/ex-05-web-db/src/api_keys.rs" in e and "`digest`" in e and "`revoked`" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("exercises/ex-05-web-db/src/api_keys.rs" in e and "max_entries" in e for e in bad_errors),
                bad_errors,
            )

class TestWave3ExerciseStructuralAndLevel3ParityPart2(unittest.TestCase):
    def test_sloc_and_inline_cfg_test_guardrails(self) -> None:
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        verify_course.verify_sloc_and_inline_test_guardrails(real_root, real_errors)
        self.assertEqual(real_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            # 1. Passing synthetic repo: <15% inline #[cfg(test)], sibling *_tests.rs ignored,
            #    comments/strings ignored, and <= 600 SLOC in all guarded dirs including token-primitives.
            ex08_src = root / "examples" / "level-08-performance" / "src"
            ex08_src.mkdir(parents=True)
            prod_lines = ["pub fn work() -> usize { 1 }" for _ in range(90)]
            prod_lines.append('// #[cfg(test)] mod comment_decoy { fn f() {} }')
            prod_lines.append('pub const DECOY: &str = "#[cfg(test)] mod s { fn a() {} }";')
            prod_lines.append("#[cfg(test)]")
            prod_lines.append('#[path = "lib_tests.rs"]')
            prod_lines.append("mod tests;")
            (ex08_src / "lib.rs").write_text("\n".join(prod_lines) + "\n", encoding="utf-8")
            (ex08_src / "lib_tests.rs").write_text(
                "\n".join(["#[test] fn t() {}" for _ in range(500)]) + "\n",
                encoding="utf-8",
            )

            for guarded_rel in (
                "exercises/ex-05-web-db/src",
                "exercises/ex-06-web-security/src",
                "examples/authority-primitives/src",
                "examples/token-primitives/src",
                "examples/ttl-store/src",
            ):
                gdir = root / guarded_rel
                gdir.mkdir(parents=True)
                (gdir / "lib.rs").write_text(
                    "\n".join(["pub fn ok() {}" for _ in range(600)]) + "\n",
                    encoding="utf-8",
                )

            ok_errors: list[str] = []
            verify_course.verify_sloc_and_inline_test_guardrails(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # 2. Failing synthetic repo: >= 15% inline #[cfg(test)] in level-10-nostd
            #    and > 600 SLOC in ex-05-web-db, authority-primitives, and token-primitives.
            ex10_src = root / "examples" / "level-10-nostd" / "src"
            ex10_src.mkdir(parents=True)
            bloated_lines = ["pub fn prod() -> u32 { 1 }" for _ in range(80)]
            bloated_lines.append("#[cfg(test)]")
            bloated_lines.append("mod tests {")
            bloated_lines.extend(["    #[test] fn t() { assert_eq!(1, 1); }" for _ in range(18)])
            bloated_lines.append("}")
            (ex10_src / "lib.rs").write_text("\n".join(bloated_lines) + "\n", encoding="utf-8")

            (root / "exercises" / "ex-05-web-db" / "src" / "oversized.rs").write_text(
                "\n".join(["pub fn extra() {}" for _ in range(601)]) + "\n",
                encoding="utf-8",
            )
            (root / "examples" / "authority-primitives" / "src" / "oversized.rs").write_text(
                "\n".join(["pub fn extra() {}" for _ in range(605)]) + "\n",
                encoding="utf-8",
            )
            (root / "examples" / "token-primitives" / "src" / "oversized.rs").write_text(
                "\n".join(["pub fn extra() {}" for _ in range(602)]) + "\n",
                encoding="utf-8",
            )

            bad_errors: list[str] = []
            verify_course.verify_sloc_and_inline_test_guardrails(root, bad_errors)
            self.assertEqual(len(bad_errors), 4, bad_errors)
            self.assertTrue(
                any(
                    "examples/level-10-nostd/src" in e and "inline-cfg-test-budget lint" in e
                    for e in bad_errors
                ),
                bad_errors,
            )
            self.assertTrue(
                any(
                    "exercises/ex-05-web-db/src/oversized.rs" in e and "601 SLOC" in e
                    for e in bad_errors
                ),
                bad_errors,
            )
            self.assertTrue(
                any(
                    "examples/authority-primitives/src/oversized.rs" in e and "605 SLOC" in e
                    for e in bad_errors
                ),
                bad_errors,
            )
            self.assertTrue(
                any(
                    "examples/token-primitives/src/oversized.rs" in e and "602 SLOC" in e
                    for e in bad_errors
                ),
                bad_errors,
            )

if __name__ == "__main__":
    unittest.main()
