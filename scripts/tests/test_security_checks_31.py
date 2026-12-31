"""Consolidated security_checks verifier tests (test_security_checks_31.py).

Consolidated from: test_wave8c_seat3b_ratchet.py, test_wave29b_parity_and_security_guards.py
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.exercise_checks.ex10_nostd_mmio import verify_ex10_nostd_mmio_parity  # noqa: E402
from verifier.exercise_checks.sloc_and_inline import (  # noqa: E402
    check_sloc_ceilings_zero_slack,
    verify_sloc_and_inline_test_guardrails,
)
from verifier.exercise_checks.sloc_ceilings import (  # noqa: E402
    EXAMPLE_TEST_HELPER_FN_CEILINGS,
    TEST_FN_SLOC_CEILINGS,
)
from verifier.markdown_checks.core_snippet_line import (  # noqa: E402
    verify_appendix_snippet_guardrails,
)
from verifier.markdown_checks.let_underscore_drop import (  # noqa: E402
    verify_arabic_terminology_hygiene,
)
from verifier.markdown_checks.level06_snippet_security import (  # noqa: E402
    verify_level06_snippet_security_guards,
)
from verifier.security_checks.from_request_parts import (  # noqa: E402
    verify_stack_buf_and_zeroization_guardrails,
)
from verifier.security_checks.ffi_and_ed25519_guards import (  # noqa: E402
    verify_ffi_foreign_mod_guardrails,
)
from verifier.rust_audit.crate_id_for import (  # noqa: E402
    _SNAPSHOT_RS_BATCH_DONE,
    prewarm_snapshot_snippets,
)
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402
from verifier.core import CodeBlock  # noqa: E402
from verifier.markdown_checks import (  # noqa: E402
    verify_level05_03_refresh_token_rotation_guard,
)
from verifier.markdown_checks.level08_level12_regression_guards import (  # noqa: E402
    verify_level08_level12_markdown_regression_guards,
)
from verifier.markdown_checks.level10_extra_guardrails import (  # noqa: E402
    verify_level10_02b_real_hal_mocks,
)
from verifier.markdown_checks.level10_xdp_mmio_guardrails import (  # noqa: E402
    verify_level10_04_xdp_operational_safety,
)
from verifier.security_checks.typestate_compliance import (  # noqa: E402
    verify_typestate_compliance,
)


_SHARED_REPO_SNAP: RepoSnapshot | None = None

def _get_shared_repo_snap() -> RepoSnapshot:
    global _SHARED_REPO_SNAP
    if _SHARED_REPO_SNAP is None:
        snap = RepoSnapshot.build(REPO_ROOT)
        target_rels = {rel for rel, _fn in TEST_FN_SLOC_CEILINGS}
        target_sources = [
            snap.read_text(REPO_ROOT / rel)
            for rel in sorted(target_rels)
            if (REPO_ROOT / rel).is_file()
        ]
        ex10_dir = REPO_ROOT / "exercises" / "ex-10-nostd-mmio"
        if ex10_dir.is_dir():
            for rs_file in sorted(ex10_dir.rglob("*.rs")):
                target_sources.append(snap.read_text(rs_file))
        prewarm_snapshot_snippets(
            snap,
            target_sources,
            include_security_checks=False,
            include_rs_files=False,
        )
        _SNAPSHOT_RS_BATCH_DONE.add(snap)
        _SHARED_REPO_SNAP = snap
    return _SHARED_REPO_SNAP

class TestWave8CSeat3BSlocRatchet(unittest.TestCase):
    """Zero-slack SLOC ratchet and `#[test]` / `exercises/*/tests/**` <= 150L enforcement."""

    def test_sloc_ceilings_have_zero_unnecessary_slack_on_head(self) -> None:
        self.assertEqual(EXAMPLE_TEST_HELPER_FN_CEILINGS, {})
        for rel_posix, _fn_name in TEST_FN_SLOC_CEILINGS:
            self.assertFalse(
                rel_posix.startswith("exercises/ex-")
                and "/tests/" in rel_posix
                and not rel_posix.startswith(("exercises/ex-guard-kit/", "exercises/ex-guard-audit/")),
                f"student exercise test suite should have 0 ceiling entries: {rel_posix}",
            )

    def test_enforces_150_line_budget_on_test_fns_and_exercise_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "exercises" / "ex-99-demo" / "src"
            tests_dir = root / "exercises" / "ex-99-demo" / "tests"
            src_dir.mkdir(parents=True)
            tests_dir.mkdir(parents=True)
            (src_dir / "lib.rs").write_text("pub fn ok() -> u32 { 1 }\n", encoding="utf-8")

            # Positive: <= 150 lines in #[test] and exercises/*/tests/*.rs
            short_body = "\n".join(f"    let _v{i} = {i};" for i in range(20))
            (tests_dir / "drills.rs").write_text(
                f"#[test]\nfn short_test() {{\n{short_body}\n}}\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_sloc_and_inline_test_guardrails(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Negative: > 150 lines in exercises/*/tests/drills.rs #[test] function
            long_body = "\n".join(f"    let _v{i} = {i};" for i in range(155))
            (tests_dir / "drills.rs").write_text(
                f"#[test]\nfn bloated_test() {{\n{long_body}\n}}\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_sloc_and_inline_test_guardrails(root, bad_errors)
            self.assertTrue(
                any("fn-sloc-budget" in e and "bloated_test" in e for e in bad_errors),
                bad_errors,
            )

class TestWave8CSeat3BEx10AndZeroize(unittest.TestCase):
    """External `tests/xdp_tests.rs` parity and `stack-buf-primitives` zeroize enforcement."""

    def test_ex10_recognizes_external_xdp_tests_and_fails_closed_when_missing(self) -> None:
        from tests._fixtures import seed_ex10_nostd_mmio_crate

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _ex10_src, ex10_tests = seed_ex10_nostd_mmio_crate(root, include_xdp_cases=False)
            # Negative: neither src/xdp.rs #[cfg(test)] nor tests/xdp_tests.rs / tests/xdp_cases/ exists
            missing_errs: list[str] = []
            verify_ex10_nostd_mmio_parity(root, missing_errs)
            self.assertTrue(
                any("xdp.rs" in e and "#[cfg(test)]" in e for e in missing_errs),
                missing_errs,
            )

            # Negative: external tests/xdp_cases/ exists but omits RFC edge-case tests
            xdp_cases = ex10_tests / "xdp_cases"
            xdp_cases.mkdir(parents=True, exist_ok=True)
            (xdp_cases / "basic.rs").write_text(
                "#[test]\nfn minimal_xdp() { assert_eq!(1, 1); }\n",
                encoding="utf-8",
            )
            incomplete_errs: list[str] = []
            verify_ex10_nostd_mmio_parity(root, incomplete_errs)
            self.assertTrue(
                any("ARP_MIN_HLEN - 1" in e for e in incomplete_errs),
                incomplete_errs,
            )

    def test_stack_buf_primitives_zeroize_enforced_not_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            sb_src = root / "examples" / "stack-buf-primitives" / "src"
            sb_src.mkdir(parents=True)
            (sb_src / "lib.rs").write_text(
                "pub fn wipe_secret_buf(buf: &mut [u8; 32]) {\n"
                "    for b in buf.iter_mut() { *b = 0; }\n"
                "}\n",
                encoding="utf-8",
            )
            bad_errs: list[str] = []
            verify_stack_buf_and_zeroization_guardrails(root, bad_errs)
            self.assertTrue(
                any("stack-buf-zeroize" in e and "wipe_secret_buf" in e for e in bad_errs),
                bad_errs,
            )

class TestWave8CSeat3BMarkdownAndFfiGuards(unittest.TestCase):
    """Appendix snippet cap/de-golf, Arabic calque lexicon, L6.5b split, and bare-metal FFI."""

    def test_appendix_snippet_cap_and_degolf_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lvl = root / "level-05-web-and-databases"
            lvl.mkdir(parents=True)
            md = lvl / "01-demo.md"

            good_lines = "\n".join(f"let x{i} = {i};" for i in range(15))
            good_md = (
                "## ملحق: التحصين الإنتاجي\n\n"
                f"```rust\n{good_lines}\n```\n\n"
                "شرح خطوة بخطوة.\n"
            )
            ok_errs: list[str] = []
            verify_appendix_snippet_guardrails(md, good_md, root, ok_errs)
            self.assertEqual(ok_errs, [])

            over_cap_lines = "\n".join(f"let x{i} = {i};" for i in range(20))
            long_appendix_md = f"## ملحق: التحصين الإنتاجي\n\n```rust\n{over_cap_lines}\n```\n"
            default_errs: list[str] = []
            verify_appendix_snippet_guardrails(md, long_appendix_md, root, default_errs)
            self.assertEqual(default_errs, [])

            explicit_cap_errs: list[str] = []
            verify_appendix_snippet_guardrails(
                md, long_appendix_md, root, explicit_cap_errs, max_lines=15
            )
            self.assertTrue(any("appendix-snippet-cap" in e for e in explicit_cap_errs), explicit_cap_errs)

            bad_golf_md = (
                "## ملحق: التحصين الإنتاجي\n\n"
                "```rust\nlet a = 1; let b = 2;\n```\n"
            )
            golf_errs: list[str] = []
            verify_appendix_snippet_guardrails(md, bad_golf_md, root, golf_errs)
            self.assertTrue(any("appendix-degolf" in e for e in golf_errs), golf_errs)

    def test_arabic_calque_lexicon_bans_all_eight_eliminated_calques(self) -> None:
        banned_terms = [
            "سكر نحوي",
            "مسموم",
            "عناوين سحرية",
            "تسميم BTB",
            "استبدال نصوص أعمى",
            "على السلك",
            "بالوقت الحقيقي",
            "بشكل أعمى",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-01-foundations" / "01-demo.md"
            md.parent.mkdir(parents=True)
            for term in banned_terms:
                errs: list[str] = []
                verify_arabic_terminology_hygiene(md, f"هذا نص يحتوي على {term} هنا.\n", root, errs)
                self.assertTrue(
                    any("arabic-terminology lint" in e for e in errs),
                    f"expected calque {term!r} to be flagged, got {errs}",
                )
            clean_errs: list[str] = []
            verify_arabic_terminology_hygiene(
                md,
                "نستخدم اختصارًا نحويًا عبر الشبكة مع فحص صريح فوريًا.\n",
                root,
                clean_errs,
            )
            self.assertEqual(clean_errs, [])

    def test_level06_05b_split_decode_strict_and_nostd_bare_metal_ffi(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            p5b = root / "level-06-web-and-application-security" / "05b-cache-poisoning-and-race-conditions.md"
            p5b.parent.mkdir(parents=True)
            split_stub = (
                "## ملحق\n\n"
                "```rust\npub struct ShippedOrder(u64);\n```\n\n"
                "```rust\nfn decode_strict(s: &str) -> Result<String, &'static str> { Ok(s.into()) }\n```\n\n"
                "```rust\nfn canonicalize_query_full(q: &str) -> Result<String, &'static str> { Ok(q.into()) }\n```\n"
            )
            errs_stub: list[str] = []
            verify_level06_snippet_security_guards(p5b, split_stub, root, errs_stub)
            self.assertTrue(any("decode_strict" in e for e in errs_stub), errs_stub)

            wired_ok = (
                "## ملحق\n\n"
                "```rust\npub struct ShippedOrder(u64);\n```\n\n"
                "```rust\nfn percent_decode_once(s: &str) -> Result<(String, bool), &'static str> { Ok((s.into(), false)) }\n"
                "fn check_cache_deception(p: &str) -> Result<String, &'static str> { Ok(percent_decode_once(p)?.0) }\n```\n\n"
                "```rust\nfn decode_strict(s: &str) -> Result<String, &'static str> { Ok(s.into()) }\n"
                "fn canonicalize_query_full(q: &str) -> Result<String, &'static str> { decode_strict(q) }\n```\n"
            )
            errs_ok: list[str] = []
            verify_level06_snippet_security_guards(p5b, wired_ok, root, errs_ok)
            self.assertEqual(errs_ok, [])

        bare_metal_nostd = (
            "#![no_std]\n"
            "unsafe extern \"C\" {\n"
            "    static mut _sdata: u8;\n"
            "    static mut _edata: u8;\n"
            "}\n"
        )
        ok_ffi: list[str] = []
        verify_ffi_foreign_mod_guardrails(
            bare_metal_nostd,
            "level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md:436",
            ok_ffi,
            allow_bare_metal_linker_statics=True,
        )
        self.assertEqual(ok_ffi, [])

        bad_ffi: list[str] = []
        verify_ffi_foreign_mod_guardrails(
            "unsafe extern \"C\" { static mut global_counter: u32; }\n",
            "level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md:10",
            bad_ffi,
            allow_bare_metal_linker_statics=True,
        )
        self.assertTrue(any("global_counter" in e for e in bad_ffi), bad_ffi)

class Wave29bSecurityAntiRegressionTests(unittest.TestCase):
    def _run_md_guard(self, rel_path: str, content: str, fn) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            errors: list[str] = []
            fn(target, content, root, errors)
            return errors

    def test_l05_03_refresh_token_rotation_rejects_missing_forged_token_check(self) -> None:
        bad = (
            "```rust\n"
            "let mut cur = \"rt_1\";\n"
            "let mut used = std::collections::HashSet::new();\n"
            "let mut revoked = false;\n"
            "let mut rotate = |p, next| if revoked {\n"
            "    \"family_revoked\"\n"
            "} else if used.contains(p) {\n"
            "    revoked = true;\n"
            "    \"reuse_detected_revoked_all\"\n"
            "} else {\n"
            "    used.insert(std::mem::replace(&mut cur, next));\n"
            "    \"rotated\"\n"
            "};\n"
            "```\n"
        )
        errors = self._run_md_guard(
            "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
            bad,
            verify_level05_03_refresh_token_rotation_guard,
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("level05-refresh-rotation lint", errors[0])

        good = bad.replace(
            "} else {",
            "} else if p != cur {\n    \"invalid_token\"\n} else {",
        )
        self.assertEqual(
            self._run_md_guard(
                "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
                good,
                verify_level05_03_refresh_token_rotation_guard,
            ),
            [],
        )

    def test_l12_05_rejects_unsealed_order_missing_zeroize_and_tautological_invariants(self) -> None:
        rel = "level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md"
        valid_details = (
            "<details><summary>الحل المقترح</summary>\n\n"
            "```rust\n"
            "#![forbid(unsafe_code)]\n"
            "mod capstone_gate {\n"
            "    mod sealed { pub trait Sealed {} }\n"
            "    pub trait State: sealed::Sealed {}\n"
            "    pub struct Order<S: State> { seq: u64, _s: core::marker::PhantomData<fn() -> S> }\n"
            "    pub struct SettlementCore;\n"
            "    impl SettlementCore { pub fn settle(&mut self, _o: Order<Authorized>) {} }\n"
            "}\n"
            "```\n</details>\n"
        )
        bad = (
            valid_details
            + "```rust\n"
            "pub struct Order<S>(pub S);\n"
            "pub struct ServerGate([u8; 32]);\n"
            "#[test]\n"
            "fn verify_capstone_invariants() {\n"
            "    let s = |x: u32| x + 1;\n"
            "    assert_eq!(s(1), 2);\n"
            "}\n"
            "```\n"
        )
        errors = self._run_md_guard(rel, bad, verify_level08_level12_markdown_regression_guards)
        joined = "\n".join(errors)
        self.assertIn("level12-capstone-typestate lint", joined)
        self.assertIn("level12-capstone-zeroize lint", joined)
        self.assertIn("level12-capstone-invariants lint", joined)

        unsealed_private = (
            valid_details
            + "```rust\n"
            "pub struct Order<S> { seq: u64, amt: u32, _s: core::marker::PhantomData<fn() -> S> }\n"
            "#[derive(ZeroizeOnDrop)]\n"
            "pub struct ServerGate { key: [u8; 32] }\n"
            "#[test]\n"
            "fn verify_capstone_invariants() {\n"
            "    let gate = ServerGate::new([7u8; 32]);\n"
            "    let auth = gate.verify(Order::new(1, 60), &[0u8; 32]).unwrap();\n"
            "    let mut core = SettlementCore::new(100, 1);\n"
            "    assert_eq!(core.settle(auth), Ok(60));\n"
            "}\n"
            "```\n"
        )
        unsealed_errors = self._run_md_guard(
            rel, unsealed_private, verify_level08_level12_markdown_regression_guards
        )
        self.assertTrue(
            any("level12-capstone-typestate lint" in e for e in unsealed_errors),
            unsealed_errors,
        )

        good = (
            valid_details
            + "```rust\n"
            "mod sealed { pub trait Sealed {} }\n"
            "pub trait State: sealed::Sealed {}\n"
            "pub struct Order<S: State> { seq: u64, amt: u32, _s: core::marker::PhantomData<fn() -> S> }\n"
            "#[derive(ZeroizeOnDrop)]\n"
            "pub struct ServerGate { key: [u8; 32] }\n"
            "#[test]\n"
            "fn verify_capstone_invariants() {\n"
            "    let gate = ServerGate::new([7u8; 32]);\n"
            "    let auth = gate.verify(Order::new(1, 60), &[0u8; 32]).unwrap();\n"
            "    let mut core = SettlementCore::new(100, 1);\n"
            "    assert_eq!(core.settle(auth), Ok(60));\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(
            self._run_md_guard(rel, good, verify_level08_level12_markdown_regression_guards),
            [],
        )

    def test_typestate_compliance_rejects_public_field_order_struct(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_path = root / "level-12-formal-verification-and-capstone" / "05-demo.md"
            md_path.parent.mkdir(parents=True)
            body = "pub struct Order<S> { pub seq: u64, _s: core::marker::PhantomData<S> }\n"
            block = CodeBlock(
                file_path=md_path, line_no=1, end_line=3, info="rust", body=body, fence_len=3,
            )
            errors: list[str] = []
            verify_typestate_compliance(block, root, errors)
            self.assertTrue(any("sealed-typestate lint" in e for e in errors), errors)

    def test_l10_04_rejects_ringbuf_tuple_and_shadowing_xdp_closure(self) -> None:
        rel = "level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md"
        bad = (
            "```rust\n"
            "pub fn log_if_blocked(dst_port: u16, proto: u8) -> u32 {\n"
            "    if let Some(mut entry) = DROP_EVENTS.reserve::<(u16, u8, u8)>(0) {\n"
            "        entry.write((dst_port, proto, 0));\n"
            "        entry.submit(0);\n"
            "    }\n"
            "    XDP_DROP\n"
            "}\n"
            "#[xdp]\n"
            "pub fn xdp_firewall(ctx: XdpContext) -> u32 {\n"
            "    let try_xdp_firewall = |_c: &XdpContext| Ok::<u32, ()>(log_if_blocked(23, 6));\n"
            "    try_xdp_firewall(&ctx).unwrap_or(XDP_DROP)\n"
            "}\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel
            target.parent.mkdir(parents=True)
            target.write_text(bad, encoding="utf-8")
            errors: list[str] = []
            verify_level10_04_xdp_operational_safety(target, bad, rel, errors, repo_root=root)
        joined = "\n".join(errors)
        self.assertIn("RingBuf::reserve", joined)
        self.assertIn("shadow `try_xdp_firewall`", joined)

        good = (
            "```rust\n"
            "pub fn log_if_blocked(dst_port: u16, proto: u8) -> u32 {\n"
            "    if let Some(mut entry) = DROP_EVENTS.reserve::<DropEvent>(0) {\n"
            "        entry.write(DropEvent { dst_port, proto, _pad: 0 });\n"
            "        entry.submit(0);\n"
            "    }\n"
            "    XDP_DROP\n"
            "}\n"
            "#[xdp]\n"
            "pub fn xdp_firewall(ctx: XdpContext) -> u32 {\n"
            "    try_xdp_firewall(&ctx, read_be_u16, read_at, log_if_blocked).unwrap_or(XDP_DROP)\n"
            "}\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel
            target.parent.mkdir(parents=True)
            target.write_text(good, encoding="utf-8")
            errors_good: list[str] = []
            verify_level10_04_xdp_operational_safety(target, good, rel, errors_good, repo_root=root)
        self.assertEqual(errors_good, [])

    def test_l10_02b_rejects_concrete_pressure_gauge_and_hardcoded_mock(self) -> None:
        rel = "level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md"
        bad = (
            "```rust\n"
            "struct PressureGauge(MockSpi, MockValve);\n"
            "impl PressureGauge {\n"
            "    fn sample_and_flag(&mut self, _limit: u8) -> Result<u8, GaugeError<u8, u8>> {\n"
            "        Err(GaugeError::Pin(2))\n"
            "    }\n"
            "}\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel
            target.parent.mkdir(parents=True)
            target.write_text(bad, encoding="utf-8")
            errors: list[str] = []
            verify_level10_02b_real_hal_mocks(target, bad, rel, errors)
        joined = "\n".join(errors)
        self.assertIn("must remain generic `PressureGauge<S: SpiDevice, P: OutputPin>`", joined)
        self.assertIn("instead of returning a hardcoded `GaugeError`", joined)

        good = (
            "```rust\n"
            "pub struct PressureGauge<S, P>(pub S, pub P);\n"
            "impl<S: SpiDevice, P: OutputPin> PressureGauge<S, P> {\n"
            "    fn sample_and_flag(&mut self, limit: u8) -> Result<u8, GaugeError<S::Error, P::Error>> {\n"
            "        let mut rx = [0u8; 2];\n"
            "        self.0.transfer(&mut rx, &[0x01, 0]).map_err(GaugeError::Spi)?;\n"
            "        if rx[1] > limit { self.1.set_high().map_err(GaugeError::Pin)?; }\n"
            "        Ok(rx[1])\n"
            "    }\n"
            "}\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / rel
            target.parent.mkdir(parents=True)
            target.write_text(good, encoding="utf-8")
            errors_good: list[str] = []
            verify_level10_02b_real_hal_mocks(target, good, rel, errors_good)
        self.assertEqual(errors_good, [])


if __name__ == "__main__":
    unittest.main()
