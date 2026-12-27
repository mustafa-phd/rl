#!/usr/bin/env python3
"""Wave 11 anti-regression unit tests for Level 10 lesson & aya-ebpf shim guardrails."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[2]
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks.level10_parity_guardrails import (  # noqa: E402
    verify_level10_parity_guardrails,
)


class TestLevel10GuardrailsWave11(unittest.TestCase):
    def _run_l10_04(
        self, content: str, extra_files: dict[str, str] | None = None
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-10-os-nostd-and-ebpf" / "04-ebpf-kernel-observability-aya.md"
            md.parent.mkdir(parents=True, exist_ok=True)
            md.write_text(content, encoding="utf-8")
            for rel, body in (extra_files or {}).items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(body, encoding="utf-8")
            errors: list[str] = []
            verify_level10_parity_guardrails(md, content, root, errors)
            return errors

    def test_real_repo_level10_lessons_pass_wave11_guardrails(self) -> None:
        l10_dir = REPO_ROOT / "level-10-os-nostd-and-ebpf"
        for md in sorted(l10_dir.glob("*.md")):
            errors: list[str] = []
            verify_level10_parity_guardrails(
                md, md.read_text(encoding="utf-8"), REPO_ROOT, errors
            )
            self.assertEqual(errors, [], f"{md.name}: {errors}")

    def test_rejects_broken_xdp_firewall_without_delegation_and_unsafe_get_ptr(self) -> None:
        bad = (
            "```rust\n"
            "const ICMP_MIN_HLEN: usize = 8;\n"
            "let _ = (seen_fragment, is_more_fragments);\n"
            "#[xdp]\n"
            "pub fn xdp_firewall(ctx: XdpContext) -> u32 {\n"
            "    if unsafe { BLOCKED_PORTS.get_ptr(&23) }.is_some() { xdp_action::XDP_DROP } else { xdp_action::XDP_PASS }\n"
            "}\n"
            "```\n"
        )
        errs = self._run_l10_04(bad)
        self.assertTrue(any("try_xdp_firewall" in e for e in errs), errs)
        self.assertTrue(any("get_ptr" in e and "unsafe" in e for e in errs), errs)

    def test_rejects_stale_validate_l4_ports_and_missing_parse_ipv6_post_loop_guard(self) -> None:
        bad = (
            "```rust\n"
            "const ICMP_MIN_HLEN: usize = 8;\n"
            "let _ = is_more_fragments;\n"
            "fn parse_ipv6(pkt: &[u8]) -> Option<(u8, usize, bool)> {\n"
            "    let (mut cursor, mut next_hdr, mut seen_fragment) = (40, 44, None);\n"
            "    for _ in 0..4 {\n"
            "        (cursor, next_hdr) = parse_ipv6_frag(pkt, cursor, &mut seen_fragment)?;\n"
            "    }\n"
            "    Some((next_hdr, cursor, false))\n"
            "}\n"
            "fn validate_l4(proto: u8, dst: u16) -> u32 {\n"
            "    const AMP_PORTS: [u16; 2] = [19, 11211];\n"
            "    if proto == 17 && AMP_PORTS.contains(&dst) { 1 } else { 2 }\n"
            "}\n"
            "```\n"
        )
        errs = self._run_l10_04(bad)
        self.assertTrue(any("trailing IPv6 extension headers" in e for e in errs), errs)
        self.assertTrue(any("[19, 11211]" in e for e in errs), errs)
        self.assertTrue(any("BLOCKED_PORTS = [23, 2323]" in e for e in errs), errs)

    def test_rejects_unsafe_fn_get_ptr_in_aya_ebpf_host_shim(self) -> None:
        minimal_md = (
            "```rust\n"
            "const ICMP_MIN_HLEN: usize = 8;\n"
            "let _ = (seen_fragment, is_more_fragments);\n"
            "```\n"
        )
        errs = self._run_l10_04(
            minimal_md,
            extra_files={
                "tools/rl-snippet-externs/aya-ebpf/src/lib.rs": (
                    "pub struct HashMap<K, V>(K, V);\n"
                    "impl<K, V> HashMap<K, V> {\n"
                    "    pub unsafe fn get_ptr(&self, _k: &K) -> Option<*const V> { None }\n"
                    "}\n"
                )
            },
        )
        self.assertTrue(
            any("aya-ebpf" in e and "safe `pub fn`" in e for e in errs), errs
        )


if __name__ == "__main__":
    unittest.main()
