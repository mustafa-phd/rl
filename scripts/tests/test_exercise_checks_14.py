#!/usr/bin/env python3
"""Focused unit tests split from `test_exercise_checks.py` (part 14)."""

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


class TestEx04ConcurrencyCompletenessGuardrail(unittest.TestCase):
    def test_real_repo_passes_ex04_concurrency_completeness(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_ex04_concurrency_completeness(repo_root, errors)
        self.assertEqual(errors, [])

    def test_flags_missing_invariants_and_passes_complete_synthetic_ex04(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "exercises" / "ex-04-atomics" / "src"
            drills = root / "exercises" / "ex-04-atomics" / "drills"
            src.mkdir(parents=True)
            drills.mkdir(parents=True)

            # Complete synthetic ex-04-atomics passes
            (src / "milestone.rs").write_text(
                "pub struct BoundedPermitPool;\n"
                "#[cfg(all(loom, test))]\n"
                "fn t() { loom::model(|| { let _p = BoundedPermitPool; }); }\n",
                encoding="utf-8",
            )
            (src / "lock_free.rs").write_text(
                "pub struct LockFreeRingQueue;\n"
                "#[cfg(all(loom, test))]\n"
                "fn t() { loom::model(|| { let _q = LockFreeRingQueue; }); }\n",
                encoding="utf-8",
            )
            (src / "raft.rs").write_text(
                "pub struct PersistentState;\n"
                "pub trait RaftStorage {}\n"
                "pub struct RaftNode<S>(S);\n"
                "fn sim() { for seed in 0..30u64 { let _ = seed; } }\n",
                encoding="utf-8",
            )
            (src / "tokio_patterns.rs").write_text(
                "pub async fn select_frame_or_interrupt() {}\n"
                "pub struct BoundedBlockingExecutor;\n"
                "pub async fn run_bounded_workers() {}\n",
                encoding="utf-8",
            )
            (drills / "06_borrowed_permit_across_spawn.rs").write_text(
                "pub struct SpawnPermitPool;\n",
                encoding="utf-8",
            )

            ok_errors: list[str] = []
            verify_course.verify_ex04_concurrency_completeness(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Regress every invariant and verify all 5 errors are caught
            (src / "milestone.rs").write_text("pub struct BoundedPermitPool;\n", encoding="utf-8")
            (src / "lock_free.rs").write_text("pub struct LockFreeRingQueue;\n", encoding="utf-8")
            (src / "raft.rs").write_text(
                "pub struct PersistentState;\npub trait RaftStorage {}\npub struct RaftNode<S>(S);\n",
                encoding="utf-8",
            )
            (src / "tokio_patterns.rs").write_text("pub struct Empty;\n", encoding="utf-8")
            (drills / "06_borrowed_permit_across_spawn.rs").unlink()

            bad_errors: list[str] = []
            verify_course.verify_ex04_concurrency_completeness(root, bad_errors)
            self.assertEqual(len(bad_errors), 5, bad_errors)
            self.assertTrue(all("ex04-completeness lint" in e for e in bad_errors), bad_errors)

    def test_ex10_clear_zeroize_cfg_test_scoping_arp_reexport_and_multi_vlan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex10_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            ex10_src.mkdir(parents=True)

            # Minimal valid baseline files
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
                "pub use xdp::{ARP_MIN_HLEN, ETH_HLEN, TCP_MIN_HLEN, UDP_MIN_HLEN};\n",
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
                "impl FixedStr { pub fn clear_zeroize(&mut self) { self.buf.clear_zeroize(); } }\n"
                "#[cfg(test)]\n"
                "mod tests { #[test] fn clears() { buf.clear_zeroize(); } }\n",
                encoding="utf-8",
            )
            (ex10_src / "milestone.rs").write_text(
                "#[non_exhaustive]\npub enum GateError { Denied }\n"
                "impl core::fmt::Display for GateError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl core::error::Error for GateError {}\n"
                "#[cfg(test)] mod tests {\n"
                "    #[test] fn _ctrl() { let _ = PathError::ControlChar; }\n"
                "    fn build_qinq_ipv4_tcp() -> [u8; 46] {\n"
                "        let mut pkt = [0u8; 46];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_8021AD.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());\n"
                "        pkt[20..22].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "        pkt[24..26].copy_from_slice(&24u16.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "    fn build_qinq_ipv6_tcp() -> [u8; 66] {\n"
                "        let mut pkt = [0u8; 66];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_QINQ1.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());\n"
                "        pkt[20..22].copy_from_slice(&ETH_P_IPV6.to_be_bytes());\n"
                "        pkt[26..28].copy_from_slice(&4u16.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            ok_errors: list[str] = []
            verify_course.verify_ex10_nostd_mmio_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Negative 1: `.clear_zeroize()` only in production code and in a comment inside #[cfg(test)]
            (ex10_src / "fixed_buf.rs").write_text(
                "impl FixedBuf { pub fn clear_zeroize(&mut self) { todo!() } }\n"
                "impl FixedStr {\n"
                "    pub fn clear_zeroize(&mut self) { self.buf.clear_zeroize(); }\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn no_real_call() {\n"
                "        // buf.clear_zeroize();\n"
                '        let _s = "buf.clear_zeroize()";\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            # Negative 2: `lib.rs` omits `ARP_MIN_HLEN` from `pub use xdp::{...}` (only in comment & test)
            (ex10_src / "lib.rs").write_text(
                "pub mod xdp;\n"
                "// pub use xdp::ARP_MIN_HLEN;\n"
                "pub use xdp::{ETH_HLEN};\n"
                "#[cfg(test)]\n"
                "mod tests { pub use crate::xdp::ARP_MIN_HLEN; }\n",
                encoding="utf-8",
            )
            # Negative 3: QinQ (double-VLAN) builders write wrong/missing L3 length offsets
            (ex10_src / "milestone.rs").write_text(
                "#[non_exhaustive]\npub enum GateError { Denied }\n"
                "#[cfg(test)] mod tests {\n"
                "    fn _ctrl() { let _ = PathError::ControlChar; }\n"
                "    fn build_qinq_ipv4_tcp() -> [u8; 46] {\n"
                "        let mut pkt = [0u8; 46];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_8021AD.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());\n"
                "        pkt[20..22].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "    fn build_qinq_ipv6_tcp() -> [u8; 66] {\n"
                "        let mut pkt = [0u8; 66];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_QINQ1.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());\n"
                "        pkt[20..22].copy_from_slice(&ETH_P_IPV6.to_be_bytes());\n"
                "        pkt[22..24].copy_from_slice(&4u16.to_be_bytes());\n"
                "        pkt\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            bad_errors: list[str] = []
            verify_course.verify_ex10_nostd_mmio_parity(root, bad_errors)
            self.assertTrue(
                any("fixed_buf.rs" in e and "#[cfg(test)]" in e and "clear_zeroize" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("lib.rs" in e and "ARP_MIN_HLEN" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("build_qinq_ipv4_tcp" in e and "[24..26]" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("build_qinq_ipv6_tcp" in e and "[26..28]" in e for e in bad_errors),
                bad_errors,
            )

    def _write_ex10_hardened_xdp_fixture(self, ex10_src: pathlib.Path) -> None:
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
        (ex10_src / "fixed_buf.rs").write_text(
            "impl FixedBuf { pub fn clear_zeroize(&mut self) { todo!() } }\n"
            "impl FixedStr { pub fn clear_zeroize(&mut self) { todo!() } }\n"
            "#[cfg(test)] mod tests { #[test] fn t() { b.clear_zeroize(); } }\n",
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
            "#[cfg(test)] mod tests {\n"
            "    #[test] fn _ctrl() { let _ = PathError::ControlChar; }\n"
            "    fn build_vlan_ipv4_tcp() -> [u8; 58] {\n"
            "        let mut pkt = [0u8; 58];\n"
            "        pkt[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());\n"
            "        pkt[16..18].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
            "        pkt[20..22].copy_from_slice(&40u16.to_be_bytes());\n"
            "        pkt[27] = IPPROTO_TCP;\n"
            "        pkt\n"
            "    }\n"
            "    fn build_ipv4_udp() -> [u8; 42] {\n"
            "        let mut pkt = [0u8; 42];\n"
            "        pkt[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
            "        pkt[16..18].copy_from_slice(&28u16.to_be_bytes());\n"
            "        pkt[23] = IPPROTO_UDP;\n"
            "        pkt\n"
            "    }\n"
            "    fn build_ipv6_tcp() -> [u8; 74] {\n"
            "        let mut pkt = [0u8; 74];\n"
            "        pkt[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());\n"
            "        pkt[18..20].copy_from_slice(&20u16.to_be_bytes());\n"
            "        pkt[20] = IPPROTO_TCP;\n"
            "        pkt\n"
            "    }\n"
            "    fn build_ipv6_hopopts_tcp() -> [u8; 82] {\n"
            "        let mut pkt = [0u8; 82];\n"
            "        pkt[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());\n"
            "        pkt[18..20].copy_from_slice(&28u16.to_be_bytes());\n"
            "        pkt[20] = IPPROTO_HOPOPTS;\n"
            "        pkt[54] = IPPROTO_TCP;\n"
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

    def test_ex10_hardened_xdp_l4_lengths_fragments_and_rh2_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex10_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            ex10_src.mkdir(parents=True)
            self._write_ex10_hardened_xdp_fixture(ex10_src)

            ok_errors: list[str] = []
            verify_course.verify_ex10_nostd_mmio_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Negative: omit TCP_MIN_HLEN/UDP_MIN_HLEN re-exports, shrink milestone builders to 4B L4,
            # omit TCP/UDP truncation & fragment alignment tests, and regress active RH2 to XdpAction::Pass.
            (ex10_src / "lib.rs").write_text(
                "pub mod xdp;\n"
                "pub use xdp::{ARP_MIN_HLEN};\n",
                encoding="utf-8",
            )
            (ex10_src / "milestone.rs").write_text(
                "#[non_exhaustive]\npub enum GateError { Denied }\n"
                "#[cfg(test)] mod tests {\n"
                "    fn _ctrl() { let _ = PathError::ControlChar; }\n"
                "    fn build_vlan_ipv4_tcp() -> [u8; 42] {\n"
                "        let mut pkt = [0u8; 42];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "        pkt[20..22].copy_from_slice(&24u16.to_be_bytes());\n"
                "        pkt[27] = IPPROTO_TCP;\n"
                "        pkt\n"
                "    }\n"
                "    fn build_ipv4_udp() -> [u8; 38] {\n"
                "        let mut pkt = [0u8; 38];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());\n"
                "        pkt[16..18].copy_from_slice(&24u16.to_be_bytes());\n"
                "        pkt[23] = IPPROTO_UDP;\n"
                "        pkt\n"
                "    }\n"
                "    fn build_ipv6_tcp() -> [u8; 58] {\n"
                "        let mut pkt = [0u8; 58];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());\n"
                "        pkt[18..20].copy_from_slice(&4u16.to_be_bytes());\n"
                "        pkt[20] = IPPROTO_TCP;\n"
                "        pkt\n"
                "    }\n"
                "    fn build_ipv6_hopopts_tcp() -> [u8; 66] {\n"
                "        let mut pkt = [0u8; 66];\n"
                "        pkt[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());\n"
                "        pkt[18..20].copy_from_slice(&12u16.to_be_bytes());\n"
                "        pkt[20] = IPPROTO_HOPOPTS;\n"
                "        pkt[54] = IPPROTO_TCP;\n"
                "        pkt\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (ex10_src / "xdp.rs").write_text(
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "#[cfg(test)]\nmod tests {\n"
                "    #[test] fn t() {\n"
                "        let _ = ARP_MIN_HLEN - 1;\n"
                "        let rh0 = [0u8, 0, 0, 1, 0, 0, 0, 0];\n"
                "        let _ = (IPPROTO_ROUTING, rh0);\n"
                "        let rh2_active = [0u8, 0, 2, 1, 0, 0, 0, 0];\n"
                "        let (p2, l2) = build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh2_active)], IPPROTO_TCP, 50000, 443);\n"
                "        assert_eq!(xdp_filter_packet(&p2[..l2]), XdpAction::Pass);\n"
                "        let _ = [(IPPROTO_DSTOPTS, &ext8), (IPPROTO_HOPOPTS, &ext8)];\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_ex10_nostd_mmio_parity(root, bad_errors)
            self.assertTrue(any("lib.rs" in e and "TCP_MIN_HLEN" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("lib.rs" in e and "UDP_MIN_HLEN" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("build_vlan_ipv4_tcp" in e and "total_length >= 40" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("build_ipv4_udp" in e and "total_length >= 28" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("build_ipv6_tcp" in e and "payload_length >= 20" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("build_ipv6_hopopts_tcp" in e and "payload_length >= 28" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("xdp.rs" in e and "TCP_MIN_HLEN: usize = 20" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("xdp.rs" in e and "UDP_MIN_HLEN: usize = 8" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("xdp.rs" in e and "TCP_MIN_HLEN - 1" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("xdp.rs" in e and "UDP_MIN_HLEN - 1" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("xdp.rs" in e and "RFC 791" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("xdp.rs" in e and "RFC 8200 §4.5" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("xdp.rs" in e and "active non-RH0" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("xdp.rs" in e and "inactive non-RH0" in e for e in bad_errors), bad_errors)

            # Negative (Wave 11): per-test XdpAction::Drop binding catches Pass on TCP data_offset / UDP udp_len
            self._write_ex10_hardened_xdp_fixture(ex10_src)
            (ex10_src / "xdp.rs").write_text(
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n"
                "#[cfg(test)]\nmod tests {\n"
                "    #[test] fn unrelated_drop() { assert_eq!(xdp_filter_packet(&[]), XdpAction::Drop); }\n"
                "    #[test] fn bad_tcp_doff() {\n"
                "        let (mut p, l) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);\n"
                "        p[ETH_HLEN + IPV4_MIN_HLEN + 12] = 4u8 << 4;\n"
                "        assert_eq!(xdp_filter_packet(&p[..l]), XdpAction::Pass);\n"
                "    }\n"
                "    #[test] fn bad_udp_len() {\n"
                "        let (mut u4, lu4) = build_ipv4_packet(&[], 5, IPPROTO_UDP, 50000, 443);\n"
                "        u4[ETH_HLEN + IPV4_MIN_HLEN + 4..ETH_HLEN + IPV4_MIN_HLEN + 6].copy_from_slice(&7u16.to_be_bytes());\n"
                "        assert_eq!(xdp_filter_packet(&u4[..lu4]), XdpAction::Pass);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            drop_bind_errs: list[str] = []
            verify_course.verify_ex10_nostd_mmio_parity(root, drop_bind_errs)
            self.assertTrue(any("data_offset" in e for e in drop_bind_errs), drop_bind_errs)
            self.assertTrue(any("udp_len" in e for e in drop_bind_errs), drop_bind_errs)

class TestCrossLevelChallengeAntiSpoilers(unittest.TestCase):
    def test_real_repo_passes_cross_level_challenge_anti_spoilers(self) -> None:
        real_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_cross_level_challenge_anti_spoilers(real_root, errors)
        self.assertEqual(errors, [])

    def test_rejects_cross_level_pae_encode_leak_and_allows_abstract_trait_and_nearmiss(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex09_src = root / "exercises" / "ex-09-constant-time" / "src"
            ex09_src.mkdir(parents=True)
            (ex09_src / "tokens.rs").write_text(
                "pub fn pae_encode(pieces: &[&[u8]]) -> Vec<u8> {\n"
                "    let _ = pieces;\n"
                "    todo!()\n"
                "}\n",
                encoding="utf-8",
            )

            l05_dir = root / "level-05-web-and-databases"
            l05_dir.mkdir(parents=True)
            lesson = l05_dir / "03-auth-oauth2-oidc-jwt-paseto.md"

            # Negative: Level 5 challenge leaks Level 9 `fn pae_encode` inside `<details>`
            lesson.write_text(
                "# 5.3 المصادقة\n\n"
                "## تحدي عملي\n\n"
                "طبّق حارس PASETO.\n\n"
                "<details><summary>الحل</summary>\n\n"
                "```rust\n"
                "fn pae_encode(pieces: &[&[u8]]) -> Vec<u8> {\n"
                "    let mut out = Vec::new();\n"
                "    out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());\n"
                "    out\n"
                "}\n"
                "```\n\n"
                "</details>\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_cross_level_challenge_anti_spoilers(root, bad_errors)
            self.assertEqual(len(bad_errors), 1, bad_errors)
            self.assertIn("cross-level anti-spoiler lint", bad_errors[0])
            self.assertIn("fn pae_encode", bad_errors[0])
            self.assertIn("exercises/ex-09-constant-time/src/tokens.rs", bad_errors[0])

            # Positive: Level 5 challenge uses an abstract `PaeFramer` trait contract
            lesson.write_text(
                "# 5.3 المصادقة\n\n"
                "## تحدي عملي\n\n"
                "طبّق حارس PASETO عبر سمة مجرّدة.\n\n"
                "<details><summary>الحل</summary>\n\n"
                "```rust\n"
                "trait PaeFramer {\n"
                "    fn frame(&self, pieces: &[&[u8]]) -> Vec<u8>;\n"
                "}\n"
                "struct DummyFramer;\n"
                "impl PaeFramer for DummyFramer {\n"
                "    fn frame(&self, pieces: &[&[u8]]) -> Vec<u8> {\n"
                "        vec![pieces.len() as u8]\n"
                "    }\n"
                "}\n"
                "```\n\n"
                "</details>\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_cross_level_challenge_anti_spoilers(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Exemptions: compile_fail, runtime_fail, and ignore/no_run near-miss blocks
            lesson.write_text(
                "# 5.3 المصادقة\n\n"
                "## تحدي عملي\n\n"
                "أمثلة أخطاء قريبة مقصودة:\n\n"
                "```rust,compile_fail\n"
                "fn pae_encode(_p: &[&[u8]]) -> Vec<u8> { Vec::new() }\n"
                "```\n\n"
                "```rust,runtime_fail\n"
                "fn pae_encode(_p: &[&[u8]]) -> Vec<u8> { panic!(\"boom\") }\n"
                "```\n\n"
                "```rust,ignore\n"
                "// ❌ خطأ قريب مقصود\n"
                "fn pae_encode(_p: &[&[u8]]) -> Vec<u8> { Vec::new() }\n"
                "```\n\n"
                "```rust,no_run\n"
                "// ❌ خطأ قريب مقصود\n"
                "fn pae_encode(_p: &[&[u8]]) -> Vec<u8> { Vec::new() }\n"
                "```\n",
                encoding="utf-8",
            )
            exempt_errors: list[str] = []
            verify_course.verify_cross_level_challenge_anti_spoilers(root, exempt_errors)
            self.assertEqual(exempt_errors, [])

if __name__ == "__main__":
    unittest.main()
