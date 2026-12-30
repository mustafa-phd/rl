#!/usr/bin/env python3
"""Unit tests for the 10-insight verifier guardrails."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks.ci_example_parity import verify_ci_capstone_parity  # noqa: E402
from verifier.cargo_checks.classify_external_rust import classify_external_rust_block  # noqa: E402
from verifier.cargo_checks.toml_block_split import verify_capstone_manifest_hygiene  # noqa: E402
from verifier.core import CodeBlock, extract_fenced_blocks  # noqa: E402
from verifier.exercise_checks.sloc_and_inline import verify_sloc_and_inline_test_guardrails  # noqa: E402
from verifier.exercise_checks.test_count_helpers import (  # noqa: E402
    _check_level_readme_compile_fail_counts,
    _count_crate_compile_fail_doctests,
)
from verifier.markdown_checks.cross_level_topic import verify_scientific_claims  # noqa: E402
from verifier.markdown_checks.security_markdown_rules import (  # noqa: E402
    has_local_black_box_disclaimer,
    verify_l06_wave10a_guards,
)
from verifier.markdown_checks.level08_level12_regression_guards import (  # noqa: E402
    verify_level08_level12_markdown_regression_guards,
)
from verifier.markdown_checks.level10_extra_guardrails import (  # noqa: E402
    verify_level10_02b_mock_driver_invocations,
    verify_level10_02b_real_hal_mocks,
)
from verifier.markdown_checks.level10_xdp_mmio_guardrails import (  # noqa: E402
    verify_level10_04_xdp_operational_safety,
    verify_level10_mmio_bitmask_add_guard,
    verify_level10_parity_extensions,
    verify_level10_repr_align_layout_guard,
)
from verifier.markdown_checks.walkthrough_extra_checks import (  # noqa: E402
    verify_no_lines_map_while_result_ok,
)
from verifier.markdown_checks.walkthrough_identifiers import (  # noqa: E402
    verify_walkthrough_identifier_parity,
)
from verifier.rust_audit.crate_id_for import crate_id_for_rs_path  # noqa: E402
from verifier.security_checks.no_hardcoded_past import (  # noqa: E402
    verify_rust_file_concurrency_limit_per_route,
)
from verifier.security_checks.typestate_sealed_rules import (  # noqa: E402
    verify_sealed_typestate_extra_rules,
)
from verifier.snapshot import iter_rust_workspace_roots  # noqa: E402


class TestCapstoneCoverageGuardrails(unittest.TestCase):
    def test_capstone_root_discovery_and_crate_id(self) -> None:
        roots = dict(iter_rust_workspace_roots(REPO_ROOT))
        self.assertIn("capstones", roots)
        self.assertEqual(
            crate_id_for_rs_path(REPO_ROOT / "capstones" / "mini-cms" / "src" / "lib.rs", REPO_ROOT),
            "capstones/mini-cms",
        )

    def test_capstone_sloc_and_manifest_hygiene(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate = root / "capstones" / "demo-cap"
            (crate / "src").mkdir(parents=True)
            (crate / "Cargo.toml").write_text(
                '[package]\nname = "demo-cap"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (crate / "src" / "lib.rs").write_text(
                "\n".join(f"pub fn f{i}() {{}}" for i in range(605)) + "\n",
                encoding="utf-8",
            )
            sloc_errs: list[str] = []
            verify_sloc_and_inline_test_guardrails(root, sloc_errs)
            self.assertTrue(any("src-sloc-budget" in e and "capstones/demo-cap" in e for e in sloc_errs), sloc_errs)

            hyg_errs: list[str] = []
            verify_capstone_manifest_hygiene(root, hyg_errs)
            self.assertTrue(any("edition must be '2024'" in e for e in hyg_errs), hyg_errs)
            self.assertTrue(any("rust-version" in e for e in hyg_errs), hyg_errs)

    def test_capstone_ci_parity_and_per_route_concurrency_limit(self) -> None:
        real_errs: list[str] = []
        verify_ci_capstone_parity(REPO_ROOT, real_errs)
        self.assertEqual(real_errs, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "capstones" / "mini-cms" / "src").mkdir(parents=True)
            (root / "capstones" / "mini-cms" / "Cargo.toml").write_text('[package]\nname = "mini-cms"\n', encoding="utf-8")
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "verify-lessons.yml").write_text("jobs: {}\n", encoding="utf-8")
            (root / "scripts").mkdir(parents=True)
            (root / "scripts" / "verify_local_gate.py").write_text("pass\n", encoding="utf-8")

            ci_errs: list[str] = []
            verify_ci_capstone_parity(root, ci_errs)
            self.assertTrue(any("capstones/mini-cms" in e for e in ci_errs), ci_errs)

            bad_rs = root / "capstones" / "mini-cms" / "src" / "routes.rs"
            bad_rs_src = (
                'fn app() { Router::new().route("/a", get(h)).route("/b", get(h)).layer(ConcurrencyLimitLayer::new(8)); }\n'
            )
            bad_rs.write_text(bad_rs_src, encoding="utf-8")
            cl_errs: list[str] = []
            verify_rust_file_concurrency_limit_per_route(bad_rs, bad_rs_src, root, cl_errs)
            self.assertTrue(any("concurrency-limit" in e.lower() for e in cl_errs), cl_errs)

            good_rs_src = (
                'fn app() { Router::new().route("/a", get(h)).route("/b", get(h)).layer(tower::ServiceBuilder::new().layer(tower::limit::GlobalConcurrencyLimitLayer::new(8))); }\n'
            )
            bad_rs.write_text(good_rs_src, encoding="utf-8")
            ok_errs: list[str] = []
            verify_rust_file_concurrency_limit_per_route(bad_rs, good_rs_src, root, ok_errs)
            self.assertEqual(ok_errs, [])


class TestLevel10XdpMmioAndLayoutGuardrails(unittest.TestCase):
    def test_classify_external_rust_fail_closed_on_tool_aya_ebpf(self) -> None:
        block = CodeBlock(
            file_path=REPO_ROOT / "level-10-os-nostd-and-ebpf" / "04-ebpf-kernel-observability-aya.md",
            line_no=10,
            fence_len=3,
            info="rust",
            body="// [أداة: aya-ebpf]\nuse aya_ebpf::programs::XdpContext;\npub fn f(_: &XdpContext) {}\n",
        )
        kind = classify_external_rust_block(block, available_externs={"aya_ebpf"})
        self.assertEqual(kind, "lib")
        other_tool = CodeBlock(
            file_path=REPO_ROOT / "level-10-os-nostd-and-ebpf" / "04-ebpf-kernel-observability-aya.md",
            line_no=20,
            fence_len=3,
            info="rust",
            body="// [أداة: cargo-expand]\nfn demo() {}\n",
        )
        self.assertIsNone(classify_external_rust_block(other_tool, available_externs={"aya_ebpf"}))

    def test_xdp_fragment_protocol_order_and_drop_event_pad(self) -> None:
        bad_md = (
            "## 1. XDP\n\n"
            "```rust\n"
            "#[repr(C)] pub struct DropEvent { pub dst_port: u16, pub proto: u8 }\n"
            "pub fn try_xdp_firewall(ctx: &XdpContext) -> Result<u32, ()> {\n"
            "    if u16::from_be_bytes(rd(ctx, 12, 2)?.try_into().unwrap()) != 0x0800 { return Ok(XDP_PASS); }\n"
            "    let ip = rd(ctx, 14, 20)?;\n"
            "    let (hl, tot) = (usize::from(ip[0] & 15) * 4, 40usize);\n"
            "    if ip[0] >> 4 != 4 || hl < 20 || tot < hl || ctx.data() + 14 + tot > ctx.data_end() { return Err(()); }\n"
            "    let _l4 = rd(ctx, 16 + hl, 2)?;\n"
            "    match ip[9] { 6 | 17 => Ok(XDP_DROP), _ => Ok(XDP_PASS) }\n"
            "}\n"
            "```\n"
        )
        errs: list[str] = []
        md_path = REPO_ROOT / "level-10-os-nostd-and-ebpf" / "04-ebpf-kernel-observability-aya.md"
        verify_level10_04_xdp_operational_safety(
            md_path, bad_md, "level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md", errs
        )
        self.assertTrue(any("_pad" in e for e in errs), errs)
        self.assertTrue(any("fragments" in e for e in errs), errs)
        self.assertTrue(any("before reading L4" in e for e in errs), errs)
        self.assertTrue(any("parse_l2_l3" in e for e in errs), errs)

    def test_mmio_bitmask_add_guard(self) -> None:
        md_path = REPO_ROOT / "level-10-os-nostd-and-ebpf" / "02-mmio-volatile-and-interrupts.md"
        bad_md = (
            "```rust\n"
            "unsafe { core::ptr::write_volatile(reg, cur + ENABLE_IRQ); }\n"
            "```\n"
        )
        errs: list[str] = []
        verify_level10_mmio_bitmask_add_guard(md_path, bad_md, REPO_ROOT, errs)
        self.assertTrue(any("level10-mmio-bitmask-add" in e for e in errs), errs)

        good_md = (
            "```rust\n"
            "unsafe {\n"
            "    core::ptr::write_volatile(base.add(1), val);\n"
            "    core::ptr::write_volatile(reg, count + 1);\n"
            "    core::ptr::write_volatile(reg, cur | ENABLE_IRQ);\n"
            "}\n"
            "```\n"
        )
        ok_errs: list[str] = []
        verify_level10_mmio_bitmask_add_guard(md_path, good_md, REPO_ROOT, ok_errs)
        self.assertEqual(ok_errs, [])

    def test_repr_align_layout_and_parity_extensions(self) -> None:
        md_path = REPO_ROOT / "level-10-os-nostd-and-ebpf" / "01-no-std-and-alloc.md"
        bad_layout = (
            "```rust\n"
            "#[repr(align(16))]\n"
            "struct BadHeader { tag: u8, len: u32 }\n"
            "```\n"
        )
        errs: list[str] = []
        verify_level10_repr_align_layout_guard(md_path, bad_layout, "level-10/01.md", errs)
        self.assertTrue(any("level10-repr-align-layout" in e for e in errs), errs)

        good_layout = (
            "```rust\n"
            "#[repr(C, align(16))]\n"
            "struct GoodHeader { tag: u8, len: u32 }\n"
            "#[repr(align(64))]\n"
            "struct CachePadded(u64);\n"
            "```\n"
        )
        ok_errs: list[str] = []
        verify_level10_repr_align_layout_guard(md_path, good_layout, "level-10/01.md", ok_errs)
        self.assertEqual(ok_errs, [])

        bad_bump = "```rust\nstruct BumpSlab { off: usize }\nimpl BumpSlab { fn alloc(&mut self, n: usize) { self.off += n; } }\n```\n"
        bump_errs: list[str] = []
        verify_level10_parity_extensions(md_path, bad_bump, "level-10/01.md", "01-no-std-and-alloc.md", bump_errs)
        self.assertTrue(any("is_power_of_two" in e for e in bump_errs), bump_errs)
        self.assertTrue(any("checked_add" in e for e in bump_errs), bump_errs)

        bad_drain = "## 1. Ring\n\n```rust\nfn drain_to(&self) { self.head.store(1, Ordering::Relaxed); }\n```\n"
        drain_errs: list[str] = []
        verify_level10_parity_extensions(md_path, bad_drain, "level-10/02.md", "02-mmio-volatile-and-interrupts.md", drain_errs)
        self.assertTrue(any("Ordering::Release" in e for e in drain_errs), drain_errs)

        bad_sb = "## 1. Sandbox\n\n```rust\nfn demo() {}\n```\n"
        sb_errs: list[str] = []
        verify_level10_parity_extensions(md_path, bad_sb, "level-10/03.md", "03-syscalls-and-sandboxing.md", sb_errs)
        self.assertTrue(any("WORKER_STRICT" in e for e in sb_errs), sb_errs)

    def test_l10_02b_fnmut_and_mock_spi_assertions(self) -> None:
        md_path = REPO_ROOT / "level-10-os-nostd-and-ebpf" / "02b-embedded-hal-drivers.md"
        bad_02b = (
            "## 3. GPIO\n\n"
            "### ج) اختبار الماكينة\n\n"
            "```rust\n"
            "fn step(mut pin: impl FnMut(bool)) { pin(true); }\n"
            "```\n\n"
            "## 5. SPI\n\n"
            "### ب) اختبار المشغّل\n\n"
            "```rust\n"
            "fn read_sensor_reg<S: SpiDeviceTx>(s: &mut S) { let _ = s; }\n"
            "impl SpiDeviceTx for Vec<&'static str> { fn transaction(&mut self, ops: &mut [Operation<'_>]) { for op in ops {} } }\n"
            "let _ = read_sensor_reg(&mut spi);\n"
            "```\n"
        )
        errs: list[str] = []
        verify_level10_02b_real_hal_mocks(
            md_path, bad_02b, "level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md", errs
        )
        verify_level10_02b_mock_driver_invocations(
            md_path, bad_02b, "level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md", errs
        )
        self.assertTrue(any("FnMut" in e for e in errs), errs)
        self.assertTrue(any("MockSpiTx" in e for e in errs), errs)
        self.assertTrue(any("assertions" in e for e in errs), errs)


class TestSecurityBlackBoxGuardrails(unittest.TestCase):
    def test_details_aware_black_box_guard_l6_l9_and_no_fp_l8(self) -> None:
        md_l9 = REPO_ROOT / "level-09-security-cryptography-and-sandboxing" / "01-crypto.md"
        bad_details = (
            "## 1. Constant time\n\n"
            "تنبيه: `black_box` لا يضمن زمنًا ثابتًا؛ استخدم `subtle::ConstantTimeEq` في الإنتاج.\n\n"
            "<details>\n<summary>مثال</summary>\n\n"
            "```rust\n"
            "let x = std::hint::black_box(42u8);\n"
            "```\n\n"
            "</details>\n"
        )
        errs: list[str] = []
        verify_scientific_claims(md_l9, bad_details, REPO_ROOT, errs)
        self.assertTrue(any("black_box(" in e for e in errs), errs)

        good_details = (
            "## 1. Constant time\n\n"
            "<details>\n<summary>مثال</summary>\n\n"
            "ملاحظة: `black_box` للتوضيح التعليمي فقط بلا ضمان تشفيري؛ استخدم `subtle::ConstantTimeEq` في الإنتاج.\n\n"
            "```rust\n"
            "let x = std::hint::black_box(42u8);\n"
            "```\n\n"
            "</details>\n"
        )
        ok_errs: list[str] = []
        verify_scientific_claims(md_l9, good_details, REPO_ROOT, ok_errs)
        self.assertEqual(ok_errs, [])

        md_l6 = REPO_ROOT / "level-06-web-security-and-auth" / "03-session-auth.md"
        l6_errs: list[str] = []
        verify_l06_wave10a_guards(
            "level-06-web-security-and-auth/03-session-auth.md",
            md_l6,
            bad_details,
            extract_fenced_blocks(md_l6, bad_details),
            l6_errs,
        )
        self.assertTrue(any("black_box" in e for e in l6_errs), l6_errs)

        md_l8 = REPO_ROOT / "level-08-performance-profiling-and-simd" / "01-benchmarking.md"
        l8_errs: list[str] = []
        verify_scientific_claims(md_l8, bad_details, REPO_ROOT, l8_errs)
        self.assertEqual(l8_errs, [])

        blk = CodeBlock(
            file_path=md_l9,
            line_no=7,
            fence_len=3,
            info="rust",
            body="let x = std::hint::black_box(1);\n",
        )
        self.assertFalse(has_local_black_box_disclaimer(bad_details, blk))


class TestWalkthroughLinesAndCompileFailGuardrails(unittest.TestCase):
    def test_walkthrough_hardening_and_duplicate_heading(self) -> None:
        md = (
            "## 1. Demo\n\n"
            "```rust\n"
            "struct Pair(u32);\n"
            "fn demo(p: Pair) -> u32 { p.0 }\n"
            "```\n\n"
            "**ما يحدث خطوة خطوة:**\n"
            "1. نمرّر `AllowAll` ونقرأ `self.1` والحدّ `MAX_CUSTOM_CAP` ونضبط `let stale_var = 1` وتؤكّد `assert_eq!` النتيجة.\n\n"
            "**ما يحدث خطوة خطوة:**\n"
            "1. خطوة مكررة.\n"
        )
        errs: list[str] = []
        p = REPO_ROOT / "level-02-generics-traits-and-iterators" / "01-demo.md"
        verify_walkthrough_identifier_parity(p, md, REPO_ROOT, errs)
        self.assertTrue(any("AllowAll" in e for e in errs), errs)
        self.assertTrue(any("self.1" in e for e in errs), errs)
        self.assertTrue(any("MAX_CUSTOM_CAP" in e for e in errs), errs)
        self.assertTrue(any("stale_var" in e for e in errs), errs)
        self.assertTrue(any("assert` check ran" in e for e in errs), errs)
        self.assertTrue(any("duplicate-walkthrough-heading" in e for e in errs), errs)

    def test_lines_map_while_result_ok_lint(self) -> None:
        p = REPO_ROOT / "level-01-foundations-and-ownership" / "01-io.md"
        bad = "```rust\nfor l in reader.lines().map_while(Result::ok) { println!(\"{l}\"); }\n```\n"
        errs: list[str] = []
        verify_no_lines_map_while_result_ok(p, bad, REPO_ROOT, errs)
        self.assertTrue(any("lines-map-while-ok" in e for e in errs), errs)

        ignored = "```rust,compile_fail\nfor l in reader.lines().map_while(Result::ok) {}\n```\n"
        ok_errs: list[str] = []
        verify_no_lines_map_while_result_ok(p, ignored, REPO_ROOT, ok_errs)
        self.assertEqual(ok_errs, [])

    def test_compile_fail_doc_fences_and_readme_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate = root / "exercises" / "ex-01-demo"
            (crate / "src").mkdir(parents=True)
            (crate / "src" / "lib.rs").write_text(
                "//! ```compile_fail\n//! let x: u8 = \"a\";\n//! ```\n"
                "/// ```rust,compile_fail\n/// let y: u8 = \"b\";\n/// ```\n"
                "pub fn f() {}\n",
                encoding="utf-8",
            )
            self.assertEqual(_count_crate_compile_fail_doctests(crate), 2)

            errs: list[str] = []
            _check_level_readme_compile_fail_counts(
                "ex-01-demo",
                2,
                "level-01-demo/README.md",
                "يحتوي `ex-01-demo` على `5` اختبارات `compile_fail`.\n",
                errs,
            )
            self.assertTrue(any("compile-fail" in e.lower() for e in errs), errs)

            # Prose without an explicit numeric count must be ignored.
            ok_errs: list[str] = []
            _check_level_readme_compile_fail_counts(
                "ex-01-demo",
                2,
                "level-01-demo/README.md",
                "يحتوي `ex-01-demo` على اختبارات `compile_fail` متعددة.\n",
                ok_errs,
            )
            self.assertEqual(ok_errs, [])


class TestSealedTypestateAndLevel12Guardrails(unittest.TestCase):
    def test_sealed_typestate_extra_rules(self) -> None:
        bad = (
            "mod auth {\n"
            "    pub struct Signed(pub u32);\n"
            "    pub struct PendingOrder(pub u64, pub u32);\n"
            "}\n"
            "pub trait CanRead {}\n"
            "pub trait CanWrite {}\n"
            "pub struct Order<S>(S);\n"
        )
        errs: list[str] = []
        verify_sealed_typestate_extra_rules(bad, bad, "level-09/01.md:10", errs)
        self.assertTrue(any("Signed" in e for e in errs), errs)
        self.assertFalse(any("PendingOrder" in e for e in errs), errs)
        self.assertTrue(any("CanRead" in e for e in errs), errs)
        self.assertTrue(any("CanWrite" in e for e in errs), errs)
        self.assertTrue(any("Order<S>" in e for e in errs), errs)

        good = (
            "mod sealed { pub trait Sealed {} }\n"
            "pub trait CanRead: sealed::Sealed {}\n"
            "pub trait CanWrite: sealed::Sealed {}\n"
            "pub struct Order<S: sealed::Sealed>(core::marker::PhantomData<S>);\n"
        )
        ok_errs: list[str] = []
        verify_sealed_typestate_extra_rules(good, good, "level-09/01.md:10", ok_errs)
        self.assertEqual(ok_errs, [])

    def test_level12_05_caller_key_and_xor_toy_mac_guard(self) -> None:
        p = REPO_ROOT / "level-12-formal-verification-and-capstone" / "05-capstone-principal-systems-architecture.md"
        bad = (
            "```rust\n"
            "pub fn verify_frame(key: [u8; 32], seq: u64, tag: u8) -> bool {\n"
            "    let expected = key[0] ^ seq as u8;\n"
            "    expected == tag\n"
            "}\n"
            "```\n"
        )
        errs: list[str] = []
        verify_level08_level12_markdown_regression_guards(p, bad, REPO_ROOT, errs)
        self.assertTrue(any("caller-supplied `key`/`secret`" in e for e in errs), errs)
        self.assertTrue(any("toy XOR MAC" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
