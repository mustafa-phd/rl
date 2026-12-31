"""Fast-tier unit tests for upper-lesson intra-lesson anti-duplication and QUIC/SPI guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks.lesson_readme_backlink import (  # noqa: E402
    verify_upper_lesson_intra_duplication_and_guards,
)


def _run_gate(rel_posix: str, md_text: str) -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        target = root / rel_posix
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(md_text, encoding="utf-8")
        errors: list[str] = []
        verify_upper_lesson_intra_duplication_and_guards(
            target, md_text, root, errors, rel_posix=rel_posix,
        )
        return errors


class UpperLessonIntraGatesTests(unittest.TestCase):

    def test_rejects_intra_lesson_collapsible_duplicate_block(self) -> None:
        md = (
            "# 20.3\n\n## 4. TCP\n\n"
            "```rust\n"
            "pub struct Listen(());\n"
            "pub struct SynReceived(u32);\n"
            "pub struct TcpConnection<S>(u32, S);\n"
            "impl TcpConnection<Listen> {\n"
            "    pub const fn listen(server_isn: u32) -> Self { Self(server_isn, Listen(())) }\n"
            "    pub const fn on_syn(self, client_isn: u32) -> (TcpConnection<SynReceived>, (u32, u32)) {\n"
            "        let ack = client_isn.wrapping_add(1);\n"
            "        (TcpConnection(self.0, SynReceived(ack)), (self.0, ack))\n"
            "    }\n"
            "}\n"
            "```\n\n"
            "<details><summary>dump</summary>\n\n"
            "```rust\n"
            "mod tcp_fsm {\n"
            "    pub struct Listen(());\n"
            "    pub struct SynReceived(u32);\n"
            "    pub struct TcpConnection<S>(u32, S);\n"
            "    impl TcpConnection<Listen> {\n"
            "        pub const fn listen(server_isn: u32) -> Self { Self(server_isn, Listen(())) }\n"
            "        pub const fn on_syn(self, client_isn: u32) -> (TcpConnection<SynReceived>, (u32, u32)) {\n"
            "            let ack = client_isn.wrapping_add(1);\n"
            "            (TcpConnection(self.0, SynReceived(ack)), (self.0, ack))\n"
            "        }\n"
            "    }\n"
            "}\n"
            "```\n\n</details>\n"
        )
        errors = _run_gate("level-20-network-edge-and-protocols/03-transport-tcp-udp-and-quic.md", md)
        self.assertTrue(any("intra-lesson-duplicate-rust" in e for e in errors), errors)
        self.assertTrue(any("intra-lesson-redefinition" in e for e in errors), errors)

    def test_rejects_consecutive_redefinition_in_same_section(self) -> None:
        md = (
            "# 10.4\n\n## 5. XDP\n\n"
            "```rust\n"
            "// [خارجي: aya]\n"
            "pub enum XdpParseError { OutOfBounds }\n"
            "pub fn ptr_at(off: usize) -> usize { off }\n"
            "```\n\n"
            "```rust\n"
            "// [خارجي: aya]\n"
            "pub enum XdpParseError { OutOfBounds }\n"
            "pub fn ptr_at(off: usize) -> usize { off }\n"
            "```\n"
        )
        errors = _run_gate("level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md", md)
        self.assertTrue(any("intra-lesson-redefinition" in e for e in errors), errors)

    def test_allows_distinct_canonical_blocks_without_duplication(self) -> None:
        md = (
            "# 12.5\n\n## 5. Capstone\n\n"
            "<details><summary>الحل المقترح</summary>\n\n"
            "```rust\n"
            "pub mod capstone_gate {\n"
            "    mod sealed { pub trait Sealed {} }\n"
            "    pub trait State: sealed::Sealed {}\n"
            "    pub struct Pending(());\n"
            "    pub struct Authorized(());\n"
            "    pub struct Order<S: State>(u64, u32, core::marker::PhantomData<fn() -> S>);\n"
            "}\n"
            "```\n\n</details>\n"
        )
        errors = _run_gate("level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md", md)
        self.assertEqual(errors, [])

    def test_rejects_quic_unconditional_promote_bypass_and_accepts_verified_migration(self) -> None:
        bad_md = (
            "# 20.3\n\n## 6. QUIC\n\n"
            "```rust\n"
            "impl QuicPathMigration<PathChallenged> {\n"
            "    pub const fn promote(self) -> QuicPathMigration<PathValidated> {\n"
            "        QuicPathMigration(self.0, self.1, PhantomData)\n"
            "    }\n"
            "}\n"
            "```\n"
        )
        bad_errors = _run_gate("level-20-network-edge-and-protocols/03-transport-tcp-udp-and-quic.md", bad_md)
        self.assertTrue(any("quic-path-migration-bypass" in e for e in bad_errors), bad_errors)

        good_md = (
            "# 20.3\n\n## 6. QUIC\n\n"
            "```rust\n"
            "impl QuicEdgeConn {\n"
            "    pub fn complete_path_migration(&mut self, m: QuicPathMigration<PathChallenged>, cid: [u8; 8], tok: [u8; 8]) -> Result<QuicPathMigration<PathValidated>, ()> {\n"
            "        if !(ct_eq_8(&cid, &self.0) & ct_eq_8(&tok, &self.1)) { return Err(()); }\n"
            "        Ok(QuicPathMigration(m.0, [0u8; 8], PhantomData))\n"
            "    }\n"
            "}\n"
            "```\n"
        )
        good_errors = _run_gate("level-20-network-edge-and-protocols/03-transport-tcp-udp-and-quic.md", good_md)
        self.assertEqual(good_errors, [])

    def test_rejects_spi_read_sensor_reg_stub_and_accepts_real_operation_driver(self) -> None:
        bad_md = (
            "# 10.2b\n\n## 5. SPI\n\n"
            "```rust\n"
            "fn read_sensor_reg<S: SpiDeviceTx>(spi: &mut S, _reg: u8) -> &mut S {\n"
            "    spi.transaction(&mut [Op(\"w\")]);\n"
            "    spi\n"
            "}\n"
            "```\n"
        )
        bad_errors = _run_gate("level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md", bad_md)
        self.assertTrue(any("spi-read-sensor-reg-stub" in e for e in bad_errors), bad_errors)

        good_md = (
            "# 10.2b\n\n## 5. SPI\n\n"
            "```rust\n"
            "fn read_sensor_reg<S: SpiDeviceTx>(spi: &mut S, reg: u8) -> Result<[u8; 2], S::Error> {\n"
            "    let mut rx = [0u8; 2];\n"
            "    let mut ops = [Operation::Write(&[reg]), Operation::DelayNs(500), Operation::Read(&mut rx)];\n"
            "    spi.transaction(&mut ops).map(|_| rx)\n"
            "}\n"
            "```\n"
        )
        good_errors = _run_gate("level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md", good_md)
        self.assertEqual(good_errors, [])


if __name__ == "__main__":
    unittest.main()
