#!/usr/bin/env python3
"""Unit tests for Lesson 10.4 duplicate #[map] static guard, RingBuf::reserve::<u32> guard,
and multi-module external crate staging."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks.external_rust_blocks import (  # noqa: E402
    _build_external_crate_modules,
    _stage_external_block_source,
)
from verifier.core import CodeBlock  # noqa: E402
from verifier.markdown_checks.level10_xdp_mmio_guardrails import (  # noqa: E402
    verify_level10_04_xdp_operational_safety,
)


def _run_l10_04_safety(content: str) -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        md = root / "level-10-os-nostd-and-ebpf" / "04-ebpf-kernel-observability-aya.md"
        md.parent.mkdir(parents=True, exist_ok=True)
        md.write_text(content, encoding="utf-8")
        errors: list[str] = []
        verify_level10_04_xdp_operational_safety(
            md, content, "level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md", errors
        )
        return errors


class TestLevel10XdpMapAndRingbufGuards(unittest.TestCase):
    def test_rejects_duplicate_map_static_across_blocks(self) -> None:
        md = (
            "# 10.4\n\n"
            "```rust\n"
            "#[repr(C)]\n"
            "pub struct DropEvent { pub dst_port: u16, pub proto: u8, pub _pad: u8 }\n"
            "#[map]\n"
            "pub static BLOCKED_PORTS: HashMap<u16, u8> = HashMap::with_max_entries(64, 0);\n"
            "#[map]\n"
            "pub static DROP_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);\n"
            "```\n\n"
            "```rust\n"
            "#[map]\n"
            "pub static BLOCKED_PORTS: HashMap<u16, u8> = HashMap::with_max_entries(64, 0);\n"
            "#[map]\n"
            "pub static DROP_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);\n"
            "```\n"
        )
        errs = _run_l10_04_safety(md)
        self.assertTrue(any("duplicate `#[map]` static `BLOCKED_PORTS`" in e for e in errs), errs)
        self.assertTrue(any("duplicate `#[map]` static `DROP_EVENTS`" in e for e in errs), errs)

    def test_rejects_primitive_ringbuf_reserve_when_drop_event_defined(self) -> None:
        md = (
            "# 10.4\n\n"
            "```rust\n"
            "#[repr(C)]\n"
            "pub struct DropEvent { pub dst_port: u16, pub proto: u8, pub _pad: u8 }\n"
            "#[map]\n"
            "pub static DROP_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);\n"
            "```\n\n"
            "```rust\n"
            "pub fn log_if_blocked(dst_port: u16, proto: u8) -> u32 {\n"
            "    if let Some(mut entry) = DROP_EVENTS.reserve::<u32>(0) {\n"
            "        entry.write(u32::from(dst_port) | (u32::from(proto) << 16));\n"
            "        entry.submit(0);\n"
            "    }\n"
            "    1\n"
            "}\n"
            "```\n"
        )
        errs = _run_l10_04_safety(md)
        self.assertTrue(any("RingBuf::reserve::<u32>" in e and "DropEvent" in e for e in errs), errs)

    def test_accepts_single_map_declaration_and_drop_event_reserve(self) -> None:
        md = (
            "# 10.4\n\n"
            "```rust\n"
            "#[repr(C)]\n"
            "pub struct DropEvent { pub dst_port: u16, pub proto: u8, pub _pad: u8 }\n"
            "#[map]\n"
            "pub static BLOCKED_PORTS: HashMap<u16, u8> = HashMap::with_max_entries(64, 0);\n"
            "#[map]\n"
            "pub static DROP_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);\n"
            "```\n\n"
            "```rust\n"
            "pub fn log_if_blocked(dst_port: u16, proto: u8) -> u32 {\n"
            "    if let Some(mut entry) = DROP_EVENTS.reserve::<DropEvent>(0) {\n"
            "        entry.write(DropEvent { dst_port, proto, _pad: 0 });\n"
            "        entry.submit(0);\n"
            "    }\n"
            "    1\n"
            "}\n"
            "```\n\n"
            "```rust\n"
            "#[map]\n"
            "static EXEC_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);\n"
            "```\n"
        )
        errs = _run_l10_04_safety(md)
        self.assertEqual(errs, [])

    def test_ignores_compile_fail_blocks_for_map_and_reserve_guards(self) -> None:
        md = (
            "# 10.4\n\n"
            "```rust\n"
            "#[repr(C)]\n"
            "pub struct DropEvent { pub dst_port: u16, pub proto: u8, pub _pad: u8 }\n"
            "#[map]\n"
            "pub static DROP_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);\n"
            "```\n\n"
            "```rust,compile_fail\n"
            "#[map]\n"
            "pub static DROP_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);\n"
            "fn bad() { let _ = DROP_EVENTS.reserve::<u32>(0); }\n"
            "```\n"
        )
        errs = _run_l10_04_safety(md)
        self.assertEqual(errs, [])

    def test_multi_module_external_crate_staging_for_main_and_submodules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_path = root / "04-ebpf.md"
            core_body = "// [خارجي: xdp-fw-ebpf/src/packet_core.rs]\npub enum XdpParseError { OutOfBounds }\n"
            main_body = "// [خارجي: xdp-fw-ebpf/src/main.rs]\nmod packet_core;\nuse packet_core::XdpParseError;\n"
            l2_body = "// [خارجي: تنفيذ parse_l2_l3 في xdp-fw-ebpf/src/l2_l3.rs]\nuse crate::packet_core::XdpParseError;\n"
            blocks = [
                CodeBlock(file_path=md_path, line_no=10, fence_len=3, info="rust", body=core_body),
                CodeBlock(file_path=md_path, line_no=20, fence_len=3, info="rust", body=main_body),
                CodeBlock(file_path=md_path, line_no=30, fence_len=3, info="rust", body=l2_body),
            ]
            grouped = _build_external_crate_modules(blocks)
            sibs = grouped[(md_path, "xdp-fw-ebpf")]
            self.assertEqual(set(sibs.keys()), {"packet_core", "main", "l2_l3"})

            main_dir = root / "main_stage"
            main_src, main_extra = _stage_external_block_source(main_dir, main_body, main_body, ("main", sibs))
            self.assertTrue((main_dir / "packet_core.rs").is_file())
            self.assertIn("mod packet_core;", main_src.read_text(encoding="utf-8"))
            self.assertIn("XdpParseError", main_extra)

            l2_dir = root / "l2_stage"
            l2_src, _ = _stage_external_block_source(l2_dir, l2_body, l2_body, ("l2_l3", sibs))
            self.assertTrue((l2_dir / "packet_core.rs").is_file())
            self.assertTrue((l2_dir / "l2_l3.rs").is_file())
            root_txt = l2_src.read_text(encoding="utf-8")
            self.assertIn("mod packet_core;", root_txt)
            self.assertIn("pub mod l2_l3;", root_txt)


if __name__ == "__main__":
    unittest.main()
