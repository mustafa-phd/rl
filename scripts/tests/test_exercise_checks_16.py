#!/usr/bin/env python3
"""Wave 9D regression tests for Level 10 Aya host compilation, L4 test scoping,
fail-closed Level 10 guardrails, IPv6 fragment parity, identifier hygiene,
and `<details open>` visibility."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402
from verifier.cargo_checks import (  # noqa: E402
    HOST_IMPOSSIBLE_EXTERNAL_CRATES,
    LEVEL10_HOST_EXTERNAL_CRATES,
    classify_external_rust_block,
    verify_external_rust_blocks,
)
from verifier.exercise_checks.ex10_nostd_mmio import (  # noqa: E402
    _verify_ex10_xdp_module,
    verify_ex10_nostd_mmio_parity,
)
from verifier.markdown_checks.core_snippet_line import verify_core_snippet_line_cap  # noqa: E402
from verifier.markdown_checks.level10_parity_guardrails import (  # noqa: E402
    verify_level10_parity_guardrails,
)
from verifier.markdown_checks.short_fn_main import _compute_details_line_flags  # noqa: E402
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402


REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


class TestWave9DAyaHostCompilationAndRuntimeMarker(unittest.TestCase):
    def test_aya_ebpf_is_in_level10_host_crates_and_all_lesson10_04_blocks_compile(self) -> None:
        self.assertIn("aya_ebpf", LEVEL10_HOST_EXTERNAL_CRATES)
        self.assertNotIn("aya_ebpf", HOST_IMPOSSIBLE_EXTERNAL_CRATES)

        lesson_path = REPO_ROOT / "level-10-os-nostd-and-ebpf" / "04-ebpf-kernel-observability-aya.md"
        text = lesson_path.read_text(encoding="utf-8")
        all_rust_blocks = [
            b
            for b in verify_course.extract_fenced_blocks(lesson_path, text)
            if b.info_tokens and b.info_tokens[0] == "rust"
        ]
        aya_referenced = [
            b for b in all_rust_blocks if "aya_ebpf" in b.body or "aya-ebpf" in b.body
        ]
        aya_ebpf_blocks = [
            b
            for b in aya_referenced
            if classify_external_rust_block(b, available_externs={"aya_ebpf"}) is not None
        ]
        skipped_aya = [
            b.line_no
            for b in aya_referenced
            if classify_external_rust_block(b, available_externs={"aya_ebpf"}) is None
        ]
        self.assertEqual(
            skipped_aya,
            [],
            f"Expected 0 skipped aya-ebpf blocks in Lesson 10.4, got skipped lines: {skipped_aya}",
        )
        self.assertGreaterEqual(
            len(aya_ebpf_blocks),
            4,
            "Expected all 4 consolidated Lesson 10.4 aya-ebpf lib blocks",
        )
        for blk in aya_ebpf_blocks:
            self.assertEqual(
                classify_external_rust_block(blk, available_externs={"aya_ebpf"}),
                "lib",
                f"Block at {lesson_path.name}:{blk.line_no} should classify as 'lib'",
            )

        stats = verify_course.Stats()
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_external_rust_blocks(
                aya_ebpf_blocks, REPO_ROOT, pathlib.Path(tmp), stats, errors
            )
        self.assertEqual(errors, [])
        self.assertEqual(stats.external_ok, len(aya_ebpf_blocks))

    def test_stripped_aya_imports_caught_by_external_compile(self) -> None:
        md = REPO_ROOT / "level-10-os-nostd-and-ebpf" / "04-ebpf-kernel-observability-aya.md"
        stripped_blk = verify_course.CodeBlock(
            file_path=md,
            line_no=150,
            end_line=155,
            fence_len=3,
            info="rust",
            body=(
                "// [خارجي: تابع xdp-fw-ebpf/src/main.rs — هدف bpfel-unknown-none + aya-ebpf]\n"
                "pub fn broken(ctx: &XdpContext) -> Result<u32, ()> { let _ = ctx; Ok(0) }\n"
            ),
        )
        self.assertEqual(
            classify_external_rust_block(stripped_blk, available_externs={"aya_ebpf"}),
            "lib",
        )
        stats = verify_course.Stats()
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            verify_external_rust_blocks([stripped_blk], REPO_ROOT, pathlib.Path(tmp), stats, errors)
        self.assertTrue(any("E0425" in e or "XdpContext" in e for e in errors), errors)

    def test_classify_external_runtime_marker_vs_genuine_compile_fail(self) -> None:
        md = REPO_ROOT / "level-10-os-nostd-and-ebpf" / "04-ebpf-kernel-observability-aya.md"
        runtime_blk = verify_course.CodeBlock(
            file_path=md,
            line_no=240,
            end_line=252,
            fence_len=3,
            info="rust",
            body=(
                "// [خارجي: يتطلب aya-ebpf]\n"
                "// ❌ [runtime] يترجم بنجاح على LLVM لكن مدقّق eBPF يرفضه\n"
                "use aya_ebpf::programs::XdpContext;\n"
                "fn broken_ptr_at(_ctx: &XdpContext) -> Result<(), ()> { Ok(()) }\n"
            ),
        )
        self.assertEqual(
            classify_external_rust_block(runtime_blk, available_externs={"aya_ebpf"}),
            "lib",
        )

        genuine_cf_blk = verify_course.CodeBlock(
            file_path=md,
            line_no=260,
            end_line=268,
            fence_len=3,
            info="rust",
            body=(
                "// [خارجي: يتطلب aya-ebpf]\n"
                "// ❌ E0308 خطأ ترجمة حقيقي\n"
                "use aya_ebpf::programs::XdpContext;\n"
                "fn bad(_ctx: &XdpContext) -> u32 { \"nope\" }\n"
            ),
        )
        self.assertEqual(
            classify_external_rust_block(genuine_cf_blk, available_externs={"aya_ebpf"}),
            "compile_fail",
        )

        explicit_cf_blk = verify_course.CodeBlock(
            file_path=md,
            line_no=270,
            end_line=278,
            fence_len=3,
            info="rust,compile_fail",
            body=(
                "// [خارجي: يتطلب aya-ebpf]\n"
                "// ❌ [runtime] explicit compile_fail fence wins\n"
                "use aya_ebpf::programs::XdpContext;\n"
                "fn bad(_ctx: &XdpContext) -> u32 { \"nope\" }\n"
            ),
        )
        self.assertEqual(
            classify_external_rust_block(explicit_cf_blk, available_externs={"aya_ebpf"}),
            "compile_fail",
        )


class TestWave9DEx10XdpL4TestScoping(unittest.TestCase):
    def test_deleting_l4_negative_tests_from_xdp_cases_fails_even_with_builders_in_xdp_tests(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises" / "ex-10-nostd-mmio"
            src_dir = ex_dir / "src"
            tests_dir = ex_dir / "tests"
            cases_dir = tests_dir / "xdp_cases"
            src_dir.mkdir(parents=True)
            cases_dir.mkdir(parents=True)

            xdp_rs = src_dir / "xdp.rs"
            xdp_rs.write_text(
                "pub const MAX_VLAN_TAGS: usize = 2;\n"
                "pub const ARP_MIN_HLEN: usize = 28;\n"
                "pub const TCP_MIN_HLEN: usize = 20;\n"
                "pub const UDP_MIN_HLEN: usize = 8;\n"
                "pub const ICMP_MIN_HLEN: usize = 8;\n"
                "pub const MAX_IPV6_EXT_HEADERS: usize = 4;\n",
                encoding="utf-8",
            )
            # Helper packet builders in tests/xdp_tests.rs contain valid data_offset & udp_len writes
            (tests_dir / "xdp_tests.rs").write_text(
                "pub fn build_pkt(pkt: &mut [u8], l4: usize) {\n"
                "    pkt[l4 + 12] = 5 << 4;\n"
                "    pkt[l4 + 4..l4 + 6].copy_from_slice(&8u16.to_be_bytes());\n"
                "}\n",
                encoding="utf-8",
            )
            # Case file has other tests, but NO TCP data_offset or UDP udp_len negative tests
            (cases_dir / "ipv4_and_vlan.rs").write_text(
                "#[test]\n"
                "fn other_checks() {\n"
                "    let _ = (ARP_MIN_HLEN - 1, TCP_MIN_HLEN - 1, UDP_MIN_HLEN - 1);\n"
                "    let p = 443; let f = 0x2000u16; assert_eq!(act, XdpAction::Drop);\n"
                "    let _ = IPPROTO_FRAGMENT; let p2 = 443; assert_eq!(act, XdpAction::Drop);\n"
                "    let _ = (IPPROTO_ROUTING, [0u8, 0, 0, 1]);\n"
                "    let r1 = [0u8, 0, 2, 1]; let _ = IPPROTO_ROUTING; assert_eq!(act, XdpAction::Drop);\n"
                "    let r2 = [0u8, 0, 2, 0]; let _ = IPPROTO_ROUTING; assert_eq!(act, XdpAction::Pass);\n"
                "    let _ = [(IPPROTO_DSTOPTS, &[]), (IPPROTO_HOPOPTS, &[])];\n"
                "    let _ = IPPROTO_UDP;\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            with use_snapshot(RepoSnapshot.build(root)):
                _verify_ex10_xdp_module(xdp_rs, errors)

            self.assertTrue(
                any("tests/xdp_cases/" in e and "TCP `data_offset`" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("tests/xdp_cases/" in e and "UDP `udp_len`" in e for e in errors),
                errors,
            )


class TestWave9DLevel10GuardrailsAndDetailsOpen(unittest.TestCase):
    def test_missing_anchors_fail_closed_across_level10_lessons(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l10 = root / "level-10-os-nostd-and-ebpf"
            l10.mkdir(parents=True)

            # 10.1 missing stack-buf-primitives in full lesson (with ## heading) fails closed
            p1 = l10 / "01-no-std-and-alloc.md"
            e1: list[str] = []
            verify_level10_parity_guardrails(
                p1,
                "# 10.1\n\n## 1. القسم الأول\n\nنص بدون ذكر الحزمة.\n\n## ملحق: التحصين\n",
                root,
                e1,
            )
            self.assertTrue(any("level10-01-unsafe-count" in e for e in e1), e1)

            # 10.2 missing HwReg update, ## 7., and ## ملحق: fails closed
            p2 = l10 / "02-mmio-volatile-and-interrupts.md"
            e2: list[str] = []
            verify_level10_parity_guardrails(p2, "# 10.2\n\n## 1. مقدمة\n\nنص.\n", root, e2)
            self.assertTrue(any("level10-hwreg-parity" in e for e in e2), e2)
            self.assertTrue(any("level10-sec7-structure" in e for e in e2), e2)
            self.assertTrue(any("level10-appendix-numbering" in e for e in e2), e2)

            # 10.2b: Section 3.ج bounded by ### د) avoids false positives; missing Sec 5 tx fails
            p2b = l10 / "02b-embedded-hal-drivers.md"
            md2b = (
                "# 10.2b\n\n## 3. مشغّل\n\n### ب) محاكاة\n\n```rust\n"
                "struct PressureGauge; enum GaugeError { Spi, Pin } fn sample_and_flag() {}\n"
                "struct MockSpi; struct MockValve;\n"
                "impl SpiDevice for MockSpi { fn transfer() {} }\n"
                "impl OutputPin for MockValve {}\n```\n\n"
                "### ج) حقن الأعطال\n\n```rust\n"
                "impl SpiDevice for MockSpi {} impl OutputPin for MockValve {}\n"
                "let _ = (GaugeError::Spi, GaugeError::Pin);\n```\n\n"
                "### د) قسم إضافي\n\n```rust\nfn extra_helper() {}\n```\n\n"
                "## 5. سمة `SpiDevice`\n\nنص بدون دالة معاملة.\n"
            )
            e2b: list[str] = []
            verify_level10_parity_guardrails(p2b, md2b, root, e2b)
            self.assertFalse(any("level10-hal-mock-trait" in e for e in e2b), e2b)
            self.assertTrue(any("level10-hal-run-tx" in e for e in e2b), e2b)

            # 10.3 missing BootstrapPolicy/WorkerPolicy fails closed
            p3 = l10 / "03-syscalls-and-sandboxing.md"
            e3: list[str] = []
            verify_level10_parity_guardrails(p3, "# 10.3\n\n## 1. مقدمة\n\nنص.\n", root, e3)
            self.assertTrue(any("level10-sandbox-typestate" in e for e in e3), e3)

            # 10.4 missing parse_l2_l3 and parse_ipv6 fails closed
            p4 = l10 / "04-ebpf-kernel-observability-aya.md"
            e4: list[str] = []
            verify_level10_parity_guardrails(
                p4,
                "# 10.4\n\n## 1. مقدمة\n\nICMP_MIN_HLEN = 8 seen_fragment is_more_fragments\n\n## ملحق: التحصين\n",
                root,
                e4,
            )
            self.assertTrue(any("fn parse_l2_l3(" in e for e in e4), e4)
            self.assertTrue(any("fn parse_ipv6(" in e for e in e4), e4)

    def test_parse_ipv6_parity_and_identifier_hygiene_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l10 = root / "level-10-os-nostd-and-ebpf"
            l10.mkdir(parents=True)

            p4 = l10 / "04-ebpf-kernel-observability-aya.md"
            bad_ipv6 = (
                "ICMP_MIN_HLEN = 8 seen_fragment is_more_fragments\n\n"
                "```rust\n"
                "fn ptr_at() { let (s, e, l) = (0, 1, 1); }\n"
                "fn parse_ipv6(pkt: &[u8]) -> Option<()> {\n"
                "    let (mut cursor, mut next_hdr, seen_fragment) = (40, 44, None::<bool>);\n"
                "    let _ = (!matches!(next_hdr, 44), cursor, seen_fragment);\n"
                "    None\n"
                "}\n"
                "```\n"
            )
            e_bad: list[str] = []
            verify_level10_parity_guardrails(p4, bad_ipv6, root, e_bad)
            self.assertTrue(any("mut seen_fragment" in e for e in e_bad), e_bad)
            self.assertTrue(any("parse_ipv6_frag(" in e for e in e_bad), e_bad)
            self.assertTrue(any("unconditionally drop `next_hdr == 44`" in e for e in e_bad), e_bad)
            from verifier.markdown_checks.parity_rules import verify_global_binding_clarity
            e_bind: list[str] = []
            verify_global_binding_clarity(p4, bad_ipv6, root, e_bind)
            self.assertTrue(any("binding-clarity" in e and "`s`" in e and "`e`" in e and "`l`" in e for e in e_bind), e_bind)

            good_ipv6 = (
                "```rust\n"
                "const ICMP_MIN_HLEN: usize = 8;\n"
                "fn ptr_at() { let (start, end, len) = (0, 1, 1); let _ = is_more_fragments; }\n"
                "fn parse_ipv6(ip_slice: &[u8]) -> Option<()> {\n"
                "    let (mut cursor, mut next_hdr, mut seen_fragment) = (40, 44, None);\n"
                "    (cursor, next_hdr) = parse_ipv6_frag(ip_slice, cursor, &mut seen_fragment)?;\n"
                "    let _ = (cursor, next_hdr);\n"
                "    Some(())\n"
                "}\n"
                "```\n"
            )
            e_good: list[str] = []
            verify_level10_parity_guardrails(p4, good_ipv6, root, e_good)
            self.assertEqual(e_good, [])

            # Wave 11 negative: Section 3.ج comment-only GaugeError and braced pub field in mod sandbox
            p2b = l10 / "02b-embedded-hal-drivers.md"
            md2b_comment = (
                "# 10.2b\n\n## 3. مشغّل\n\n### ج) حقن الأعطال\n\n```rust\n"
                "impl SpiDevice for MockSpi {}\nimpl OutputPin for MockValve {}\n"
                "// GaugeError::Spi(1) GaugeError::Pin(2)\n```\n"
            )
            e2b_c: list[str] = []
            verify_level10_parity_guardrails(p2b, md2b_comment, root, e2b_c)
            self.assertTrue(
                any("level10-hal-mock-parity" in e and "GaugeError::Spi" in e for e in e2b_c),
                e2b_c,
            )

            p3 = l10 / "03-syscalls-and-sandboxing.md"
            md3_pub_braced = (
                "# 10.3\n\n## 1. عزل\n\n```rust\n"
                "mod sandbox {\n"
                "    pub struct BootstrapPolicy { pub secret: u8 }\n"
                "    pub struct WorkerPolicy(());\n"
                "}\n```\n"
            )
            e3_pb: list[str] = []
            verify_level10_parity_guardrails(p3, md3_pub_braced, root, e3_pb)
            self.assertTrue(any("level10-sandbox-typestate" in e and "private" in e for e in e3_pb), e3_pb)

            p2 = l10 / "02-mmio-volatile-and-interrupts.md"
            bad_golf = (
                "```rust\n"
                "fn f(&self) {\n"
                "    let t = self.tail.load(Relaxed);\n"
                "    let (h, t) = (0, t);\n"
                "}\n"
                "```\n"
            )
            e_golf: list[str] = []
            verify_global_binding_clarity(p2, bad_golf, root, e_golf)
            self.assertTrue(any("binding-clarity" in e and "`t`" in e and "`h`" in e for e in e_golf), e_golf)

    def test_details_open_visibility_and_nested_details_stack(self) -> None:
        lines = [
            "top",
            "<details open>",
            "visible_open_1",
            "<details>",
            "collapsed_nested",
            "</details>",
            "visible_open_2",
            "</details>",
            '<details OPEN="open">',
            "visible_upper",
            "</details>",
            '<details open="">',
            "visible_empty_attr",
            "</details>",
            "<details>",
            "collapsed_outer",
            "<details open>",
            "still_collapsed_inside_outer",
            "</details>",
            "</details>",
            "bottom",
        ]
        flags = _compute_details_line_flags(lines)
        self.assertFalse(flags[1])   # top
        self.assertFalse(flags[3])   # visible_open_1
        self.assertTrue(flags[5])    # collapsed_nested
        self.assertFalse(flags[7])   # visible_open_2
        self.assertFalse(flags[10])  # visible_upper
        self.assertFalse(flags[13])  # visible_empty_attr
        self.assertTrue(flags[16])   # collapsed_outer
        self.assertTrue(flags[18])   # still_collapsed_inside_outer
        self.assertFalse(flags[21])  # bottom

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-10-os-nostd-and-ebpf" / "02-demo.md"
            md.parent.mkdir(parents=True)
            long_body = "\n".join(f"let v{i} = {i};" for i in range(18))
            doc = (
                "# Demo\n\n"
                "```rust\nlet a = 1;\n```\n\n"
                "<details open>\n<summary>Open</summary>\n\n"
                f"```rust\n{long_body}\n```\n\n</details>\n\n"
                "<details>\n<summary>Collapsed</summary>\n\n"
                f"```rust\n{long_body}\n```\n\n</details>\n"
            )
            default_errs: list[str] = []
            verify_core_snippet_line_cap(md, doc, root, default_errs)
            self.assertEqual(default_errs, [], default_errs)

            errs: list[str] = []
            verify_core_snippet_line_cap(md, doc, root, errs, max_non_empty_lines=15)
            self.assertEqual(len(errs), 2, errs)
            self.assertTrue(all("core-snippet-cap lint" in e for e in errs), errs)

    def test_wave10a_fail_closed_xdp_02b_and_ex10_scoping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l10 = root / "level-10-os-nostd-and-ebpf"
            l10.mkdir(parents=True)

            # 1) Lesson 10.4: magic `1`, missing IPv4 checks, weakened TCP bounds, missing parse_l4_port
            p4 = l10 / "04-ebpf-kernel-observability-aya.md"
            bad_xdp = (
                "# 10.4\n\nICMP_MIN_HLEN = 8 seen_fragment is_more_fragments\n\n"
                "## 5. XDP\n\n```rust\n"
                "fn try_xdp_firewall(ctx: &XdpContext) -> Result<u32, ()> {\n"
                "    if et != 0x0800 { return Ok(XDP_PASS); }\n"
                "    let hl = match ip[9] { 6 | 17 => 20, _ => return Ok(XDP_PASS) };\n"
                "    Ok(if blocked { 1 } else { XDP_PASS })\n"
                "}\n"
                "fn parse_l4_port(c: &XdpContext, p: u8) -> Result<Option<u16>, ()> {\n"
                "    match p { 6 => Ok(Some(80)), _ => Ok(None) }\n"
                "}\n```\n"
            )
            e4: list[str] = []
            verify_level10_parity_guardrails(p4, bad_xdp, root, e4)
            self.assertTrue(any("magic numeric literal `1`" in e for e in e4), e4)
            self.assertTrue(any("IPv4 version" in e for e in e4), e4)
            self.assertTrue(any("hl < 20" in e for e in e4), e4)
            self.assertTrue(any("ptr_at::<[u8; 20]>" in e for e in e4), e4)

            missing_l4 = "# 10.4\n\n## 5. XDP\n\nICMP_MIN_HLEN = 8 seen_fragment is_more_fragments\n"
            e4_miss: list[str] = []
            verify_level10_parity_guardrails(p4, missing_l4, root, e4_miss)
            self.assertTrue(any("parse_l4_port" in e for e in e4_miss), e4_miss)

            # 2) Lesson 10.2b: deleting 5.ب, 6.ب, or embedded_hal_mock fails closed when appendix present
            p2b = l10 / "02b-embedded-hal-drivers.md"
            missing_mocks = "# 10.2b\n\n## 5. SPI\n\n## 6. I2C\n\n## ملحق: التحصين\n"
            e2b: list[str] = []
            verify_level10_parity_guardrails(p2b, missing_mocks, root, e2b)
            self.assertTrue(any("Section 5.ب" in e for e in e2b), e2b)
            self.assertTrue(any("Section 6.ب" in e for e in e2b), e2b)
            self.assertTrue(any("embedded_hal_mock" in e for e in e2b), e2b)

            # 3) ex10 sandbox.rs: PathError::ControlChar only in prod code (missing from #[cfg(test)]) fails
            sb_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            sb_src.mkdir(parents=True)
            (sb_src / "sandbox.rs").write_text(
                "#[non_exhaustive] pub enum PathError { ControlChar }\n"
                "impl core::fmt::Display for PathError { fn fmt(&self, _: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl core::error::Error for PathError {}\n"
                "pub fn f() -> PathError { PathError::ControlChar }\n"
                "#[cfg(test)] mod tests { #[test] fn ok() {} }\n",
                encoding="utf-8",
            )
            e_sb: list[str] = []
            with use_snapshot(RepoSnapshot.build(root)):
                verify_ex10_nostd_mmio_parity(root, e_sb)
            self.assertTrue(
                any("PathError::ControlChar" in e and "#[cfg(test)]" in e for e in e_sb),
                e_sb,
            )

    def test_all_level10_standard_rust_blocks_compile_and_obey_style_caps(self) -> None:
        from verifier.cargo_checks.rust_block import verify_rust_block
        from verifier.markdown_checks.level10_extra_guardrails import _JAMMED_CLOSING_BRACES_RE
        from verifier.markdown_checks.rust_block_length import (
            DEFAULT_MAX_RUST_BLOCK_LINES,
            STRICT_MAX_RUST_LINE_CHARS,
        )

        lesson_dir = REPO_ROOT / "level-10-os-nostd-and-ebpf"
        stats = verify_course.Stats()
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            for md in sorted(lesson_dir.glob("0*.md")):
                text = md.read_text(encoding="utf-8")
                for blk in verify_course.extract_fenced_blocks(md, text):
                    if not blk.info_tokens or blk.info_tokens[0] != "rust":
                        continue
                    lines = blk.body.splitlines()
                    if DEFAULT_MAX_RUST_BLOCK_LINES > 0:
                        non_blank = [ln for ln in lines if ln.strip()]
                        self.assertLessEqual(
                            len(non_blank),
                            DEFAULT_MAX_RUST_BLOCK_LINES,
                            f"{md.name}:{blk.line_no} has {len(non_blank)} non-blank lines",
                        )
                    for idx, ln in enumerate(lines, start=blk.line_no + 1):
                        self.assertLessEqual(
                            len(ln),
                            STRICT_MAX_RUST_LINE_CHARS,
                            f"{md.name}:{idx} exceeds {STRICT_MAX_RUST_LINE_CHARS} chars: {ln}",
                        )
                    self.assertIsNone(
                        _JAMMED_CLOSING_BRACES_RE.search(blk.body),
                        f"Jammed closing braces in {md.name}:{blk.line_no}",
                    )
                    verify_rust_block(blk, REPO_ROOT, tmp_dir, stats, errors, verbose=False)
        self.assertEqual(errors, [])
        self.assertGreaterEqual(stats.positive_ok + stats.nostd_lib_ok, 46)

    def test_glossing_target_ignores_cargo_target_doc_markdown_files(self) -> None:
        from verifier.markdown_checks.arabic_prose_coverage import (
            _is_glossing_target,
            verify_prose_acronym_coverage,
        )
        from verifier.markdown_checks.arabic_term_glossing import verify_first_use_term_glossing

        self.assertFalse(
            _is_glossing_target(
                pathlib.PurePosixPath("exercises/target/doc/static.files/SourceSerif4-LICENSE.md")
            )
        )
        self.assertFalse(
            _is_glossing_target(pathlib.PurePosixPath("examples/target/doc/README.md"))
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = pathlib.Path(tmp)
            doc_md = tmp_root / "exercises" / "target" / "doc" / "static.files" / "LICENSE.md"
            doc_md.parent.mkdir(parents=True, exist_ok=True)
            doc_md.write_text("UNGLOSSED OWS NTFS CSRF LICENSE TEXT\n", encoding="utf-8")
            errors: list[str] = []
            verify_prose_acronym_coverage(tmp_root, [doc_md], errors)
            verify_first_use_term_glossing(doc_md, doc_md.read_text(encoding="utf-8"), tmp_root, errors)
            self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
