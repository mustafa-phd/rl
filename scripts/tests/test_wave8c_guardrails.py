#!/usr/bin/env python3
"""Unit tests for Wave 8C Seat 3A permanent verifier guardrails."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.core import extract_fenced_blocks  # noqa: E402
from verifier.exercise_checks.starter_tests_fail import (  # noqa: E402
    _REQUIRED_COMPILE_FAIL_PROBE_CRATES,
    verify_exercise_compile_fail_probe_parity,
)
from verifier.markdown_checks.concept_first_opening import (  # noqa: E402
    _STEP1_PROBLEM_LEVELS,
    verify_concept_first_opening,
)
from verifier.markdown_checks.wave8c_pedagogy_guards import (  # noqa: E402
    SHARED_PRIMITIVE_CRATES,
    verify_l5_l6_l11_analogy_and_walkthrough_guards,
    verify_no_uncompiled_ignore_or_no_run_regressions,
    verify_shared_primitive_crates_parity,
)
from verifier.meta_lint import verify_verifier_meta_lint  # noqa: E402
from verifier.rust_audit.crate_id_for import (  # noqa: E402
    _RS_BATCH_CHECKS,
    _SNIPPET_SECURITY_CHECKS,
)
from verifier.security_checks.constant_time_helper import (  # noqa: E402
    verify_constant_time_helper_guardrails,
)
from verifier.security_checks.token_issuer_secret import (  # noqa: E402
    verify_token_issuer_secret_string_returns,
)
from verifier.security_checks.wave8c_guardrails import (  # noqa: E402
    verify_canonical_ed25519_key_guardrails,
    verify_ffi_foreign_mod_guardrails,
)


REPO_ROOT = SCRIPTS_DIR.parent


class TestWave8CObjective1Ex10ProbeParity(unittest.TestCase):
    """Objective 1: Level 10 Drill 04 probe parity (`ex-10-nostd-mmio`, 4 external probes)."""

    def test_required_compile_fail_probe_crates_includes_ex10(self) -> None:
        self.assertIn(("ex-10-nostd-mmio", 4, 0), _REQUIRED_COMPILE_FAIL_PROBE_CRATES)

    def test_live_repo_passes_and_synthetic_shortfall_fails(self) -> None:
        live_errors: list[str] = []
        verify_exercise_compile_fail_probe_parity(REPO_ROOT, live_errors)
        self.assertEqual(live_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for crate, ext_cnt, forbid_cnt in _REQUIRED_COMPILE_FAIL_PROBE_CRATES:
                tdir = root / "exercises" / crate / "tests"
                tdir.mkdir(parents=True)
                actual_ext = 2 if crate == "ex-10-nostd-mmio" else ext_cnt
                body = (
                    "fn check(h: &Harness) {\n"
                    + "".join(f'    h.expect_external_compile_fail("p{i}");\n' for i in range(actual_ext))
                    + "".join(f'    h.forbid_trait_compile_fail("f{i}");\n' for i in range(forbid_cnt))
                    + "}\n"
                )
                (tdir / "drills.rs").write_text(body, encoding="utf-8")

            errs: list[str] = []
            verify_exercise_compile_fail_probe_parity(root, errs)
            self.assertTrue(
                any("ex-10-nostd-mmio" in e and "expected at least 4" in e for e in errs),
                errs,
            )


class TestWave8CObjective2ExGuardAuditModes(unittest.TestCase):
    """Objective 2: Wire `mac_verifier_ct`, `ffi_audit`, and cross-module `CrateStringAliasContext`."""

    def test_new_modes_registered_in_batch_checks(self) -> None:
        for mode in ("mac_verifier_ct", "ffi_audit"):
            self.assertIn(mode, _RS_BATCH_CHECKS)
            self.assertIn(mode, _SNIPPET_SECURITY_CHECKS)

    def test_mac_verifier_ct_catches_verify_tag_and_accepts_ct_eq(self) -> None:
        bad_code = (
            "pub fn verify_tag_header(expected: &[u8], provided: &[u8]) -> bool {\n"
            "    expected == provided\n"
            "}\n"
        )
        bad_errs: list[str] = []
        verify_constant_time_helper_guardrails(bad_code, "examples/demo/src/lib.rs", bad_errs)
        self.assertTrue(
            any("mac-verifier-ct" in e and "verify_tag_header" in e for e in bad_errs),
            bad_errs,
        )

        good_code = (
            "use subtle::ConstantTimeEq;\n"
            "pub fn verify_tag_header(expected: &[u8], provided: &[u8]) -> bool {\n"
            "    expected.len() == provided.len() && bool::from(expected.ct_eq(provided))\n"
            "}\n"
        )
        good_errs: list[str] = []
        verify_constant_time_helper_guardrails(good_code, "examples/demo/src/lib.rs", good_errs)
        self.assertEqual(good_errs, [])

    def test_mac_verifier_ct_catches_method_trait_alias_and_decoy_bypasses(self) -> None:
        bypass_cases = [
            (
                "method_eq",
                "pub fn verify_mac(a: &[u8], b: &[u8]) -> bool { a.eq(b) }\n",
            ),
            (
                "partial_eq_trait",
                "pub fn verify_mac(a: &[u8], b: &[u8]) -> bool { PartialEq::eq(a, b) }\n",
            ),
            (
                "aliased_partial_eq",
                "use core::cmp::PartialEq as Peq;\n"
                "pub fn verify_mac(a: &[u8], b: &[u8]) -> bool { Peq::eq(a, b) }\n",
            ),
            (
                "unrelated_black_box",
                "use core::hint::black_box;\n"
                "pub fn verify_mac(a: &[u8], b: &[u8]) -> bool {\n"
                "    let _ = black_box(0u8);\n"
                "    a == b\n"
                "}\n",
            ),
            (
                "unrelated_subtle_choice",
                "pub fn verify_mac(a: &[u8], b: &[u8]) -> bool {\n"
                "    let _ = subtle::Choice::from(1);\n"
                "    a == b\n"
                "}\n",
            ),
        ]
        for label, code in bypass_cases:
            errs: list[str] = []
            verify_constant_time_helper_guardrails(code, "examples/demo/src/lib.rs", errs)
            self.assertTrue(
                any("mac-verifier-ct" in e and "verify_mac" in e for e in errs),
                f"{label}: expected mac-verifier-ct finding, got {errs}",
            )

        compliant_cases = [
            (
                "verify_tag_constant_time_eq",
                "pub fn verify_tag(&self, fields: &[&[u8]], tag: &[u8]) -> bool {\n"
                "    if tag.len() != 32 { return false; }\n"
                "    let expected = self.compute_tag(fields);\n"
                "    constant_time_eq(expected.as_slice(), tag)\n"
                "}\n",
            ),
            (
                "verify_tag_nostd_xor_black_box",
                "use core::hint::black_box;\n"
                "pub fn verify_tag(self, expected_xor: u8) -> bool {\n"
                "    let actual = compute_xor_tag(self.payload);\n"
                "    black_box(actual ^ expected_xor) == 0\n"
                "}\n",
            ),
            (
                "verify_hmac_ct",
                "use subtle::ConstantTimeEq;\n"
                "pub fn verify_hmac_ct(expected: &[u8], provided: &[u8]) -> bool {\n"
                "    expected.len() == provided.len() && bool::from(expected.ct_eq(provided))\n"
                "}\n",
            ),
        ]
        for label, code in compliant_cases:
            errs = []
            verify_constant_time_helper_guardrails(code, "examples/demo/src/lib.rs", errs)
            self.assertEqual(errs, [], f"{label}: unexpected findings {errs}")

    def test_ffi_audit_catches_bare_extern_variadic_mut_static_and_accepts_safe_extern(self) -> None:
        bad_code = (
            'extern "C" {\n'
            "    fn legacy_printf(fmt: *const i8, ...) -> i32;\n"
            "    static mut GLOBAL_ERRNO: i32;\n"
            "}\n"
        )
        bad_errs: list[str] = []
        verify_ffi_foreign_mod_guardrails(bad_code, "examples/demo-ffi/src/lib.rs", bad_errs)
        self.assertTrue(any("unsafe extern" in e for e in bad_errs), bad_errs)
        self.assertTrue(any("variadic" in e for e in bad_errs), bad_errs)
        self.assertTrue(any("static mut GLOBAL_ERRNO" in e for e in bad_errs), bad_errs)

        good_code = (
            'unsafe extern "C" {\n'
            "    safe fn rl_c_add(a: i32, b: i32) -> i32;\n"
            "}\n"
        )
        good_errs: list[str] = []
        verify_ffi_foreign_mod_guardrails(good_code, "examples/demo-ffi/src/lib.rs", good_errs)
        self.assertEqual(good_errs, [])

    def test_token_issuer_secret_catches_cross_module_pub_type_string_alias(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "examples" / "demo-tokens" / "src"
            src.mkdir(parents=True)
            (root / "examples" / "demo-tokens" / "Cargo.toml").write_text(
                '[package]\nname = "demo-tokens"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (src / "types.rs").write_text("pub type RawTokenAlias = String;\n", encoding="utf-8")
            # Intentionally omits the literal substring "String" in this file to test alias resolution.
            (src / "issuer.rs").write_text(
                "use crate::types::RawTokenAlias;\n"
                "pub fn issue_session_token() -> RawTokenAlias {\n"
                '    "tok".into()\n'
                "}\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_token_issuer_secret_string_returns(root, errs)
            self.assertTrue(
                any("issue_session_token" in e and "RawTokenAlias" in e for e in errs),
                errs,
            )

    def test_meta_lint_passes_with_full_ex_guard_consumer_parity(self) -> None:
        errors: list[str] = []
        verify_verifier_meta_lint(REPO_ROOT, errors)
        self.assertEqual(errors, [])


class TestWave8CObjective3CanonicalEd25519Key(unittest.TestCase):
    """Objective 3: `CanonicalEd25519Key` verifier lint across EdDSA crates."""

    def test_live_repo_passes_canonical_ed25519_key_lint(self) -> None:
        errors: list[str] = []
        verify_canonical_ed25519_key_guardrails(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_rejects_raw_verifying_key_and_raw_bytes32(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "examples" / "token-primitives" / "src"
            src.mkdir(parents=True)
            (src / "eddsa.rs").write_text(
                "pub fn verify_jwt_eddsa(tok: &str, key: &ed25519_dalek::VerifyingKey) -> bool {\n"
                "    !tok.is_empty() && key.as_bytes().len() == 32\n"
                "}\n"
                "pub fn verify_eddsa_raw(tok: &str, key_bytes: &[u8; 32]) -> bool {\n"
                "    !tok.is_empty() && key_bytes[0] != 0\n"
                "}\n"
                "pub fn verify_eddsa_canonical(tok: &str, key: &CanonicalEd25519Key) -> bool {\n"
                "    !tok.is_empty() && key.as_bytes().len() == 32\n"
                "}\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_canonical_ed25519_key_guardrails(root, errs)
            self.assertEqual(len(errs), 2, errs)
            self.assertTrue(any("verify_jwt_eddsa" in e and "VerifyingKey" in e for e in errs), errs)
            self.assertTrue(any("verify_eddsa_raw" in e and "[u8; 32]" in e for e in errs), errs)


class TestWave8CObjective4PedagogyAnalogyAndWalkthroughs(unittest.TestCase):
    """Objective 4: Course-wide 12-level grounded analogies and multi-step walkthroughs."""

    _ALL_12_LEVELS = (
        "level-01-foundations",
        "level-02-domain-and-abstractions",
        "level-03-tooling-errors-testing-macros",
        "level-04-concurrency-and-tokio",
        "level-05-web-and-databases",
        "level-06-web-and-application-security",
        "level-07-unsafe-ffi-and-miri",
        "level-08-performance-profiling-simd",
        "level-09-networking-crypto-and-pqc",
        "level-10-os-nostd-and-ebpf",
        "level-11-reverse-engineering-and-hardening",
        "level-12-formal-verification-and-capstone",
    )

    def _valid_lesson(self) -> str:
        return (
            "# درس اختباري\n\n"
            "## الافتتاحية\n\n"
            "**المشكلة:** كيف نحمي التحقق؟\n\n"
            "**التشبيه:** التحقق يشبه بوابة أمنية تتحقق من الختم والتوقيع قبل السماح بالدخول، ويتوقف التشبيه عند المقارنة التوقيتية.\n\n"
            "```rust\n"
            "let ok = true;\n"
            'println!("ok={ok}");\n'
            "// ok=true\n"
            "```\n\n"
            "**ما يحدث خطوة خطوة:**\n"
            "1. نهيّئ القيمة `ok` بـ `true`.\n"
            "2. نطبع النتيجة `ok=true` مباشرة.\n\n"
            "## 1. القسم الأساسي\n\n"
            "**التشبيه:** فكّر في العملية الحسابية كآلة جمع ميكانيكية ثابتة الخطوات، ويتوقف التشبيه عند حدود الفيضان الرقمي.\n\n"
            "```rust\n"
            "let x = 2 + 2;\n"
            'println!("{x}");\n'
            "// 4\n"
            "```\n\n"
            "**شرح خطوةً بخطوة:**\n"
            "1. نجمع `2 + 2` ونخزّن الناتج في `x`.\n"
            "2. نطبع القيمة `4` للتحقق.\n"
        )

    def test_valid_lesson_passes_across_all_12_levels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for lvl in self._ALL_12_LEVELS:
                p = root / lvl / "01-demo.md"
                p.parent.mkdir(parents=True)
                text = self._valid_lesson()
                p.write_text(text, encoding="utf-8")
                errs: list[str] = []
                verify_l5_l6_l11_analogy_and_walkthrough_guards(p, text, root, errs)
                self.assertEqual(errs, [], f"{lvl}: {errs}")

    def test_catches_missing_analogy_and_single_line_stub_walkthrough_across_levels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for lvl in (
                "level-01-foundations",
                "level-07-unsafe-ffi-and-miri",
                "level-08-performance-profiling-simd",
                "level-11-reverse-engineering-and-hardening",
                "level-12-formal-verification-and-capstone",
            ):
                p = root / lvl / "01-demo.md"
                p.parent.mkdir(parents=True)
                bad_text = (
                    "# درس ناقص\n\n"
                    "## الافتتاحية\n\n"
                    "مقدمة بلا تشبيه.\n\n"
                    "```rust\n"
                    "let x = 1;\n"
                    'println!("{x}");\n'
                    "```\n\n"
                    "**شرح خطوةً بخطوة:**\n"
                    "1. خطوة وحيدة فقط.\n"
                )
                p.write_text(bad_text, encoding="utf-8")
                errs: list[str] = []
                verify_l5_l6_l11_analogy_and_walkthrough_guards(p, bad_text, root, errs)
                self.assertTrue(any("**التشبيه:**" in e for e in errs), f"{lvl}: {errs}")
                self.assertTrue(any("single-line stub" in e for e in errs), f"{lvl}: {errs}")

    def test_catches_inline_prose_stub_walkthrough_even_before_unrelated_bullets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            p = root / "level-08-performance-profiling-simd" / "05-demo.md"
            p.parent.mkdir(parents=True)
            bad_text = (
                "# درس اختباري\n\n"
                "## الافتتاحية\n\n"
                "**المشكلة:** اختبار كشف الشرح السطري.\n\n"
                "**التشبيه:** فكّر في القناع كصف مصابيح يضيء عند التطابق فقط، ويتوقف التشبيه عند الذيل.\n\n"
                "```rust\n"
                "let x = 1;\n"
                'println!("{x}");\n'
                "```\n\n"
                "**شرح خطوةً بخطوة:** جملة واحدة مختصرة على السطر نفسه.\n\n"
                "- نقطة منفصلة أولى ليست ضمن الشرح.\n"
                "- نقطة منفصلة ثانية ليست ضمن الشرح.\n"
            )
            p.write_text(bad_text, encoding="utf-8")
            errs: list[str] = []
            verify_l5_l6_l11_analogy_and_walkthrough_guards(p, bad_text, root, errs)
            self.assertTrue(any("single-line stub" in e for e in errs), errs)

    def test_catches_missing_core_section_walkthrough_in_l7_l8_l12(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for lvl in (
                "level-07-unsafe-ffi-and-miri",
                "level-08-performance-profiling-simd",
                "level-12-formal-verification-and-capstone",
            ):
                p = root / lvl / "02-demo.md"
                p.parent.mkdir(parents=True)
                bad_text = (
                    "# درس اختباري\n\n"
                    "## الافتتاحية\n\n"
                    "**المشكلة:** مشكلة قصيرة.\n\n"
                    "**التشبيه:** تشبيه ملموس واضح يكفي لتجاوز الحد الأدنى لطول التشبيه، ويتوقف عند الحد.\n\n"
                    "```rust\n"
                    "let a = 1;\n"
                    'println!("{a}");\n'
                    "```\n\n"
                    "**شرح خطوةً بخطوة:**\n"
                    "1. نعرّف `a` بالقيمة `1`.\n"
                    "2. نطبع القيمة على الشاشة.\n\n"
                    "## 1. قسم أساسي بلا شرح\n\n"
                    "نص تمهيدي قبل الكود.\n\n"
                    "```rust\n"
                    "let b = 2;\n"
                    'println!("{b}");\n'
                    "```\n\n"
                    "خاتمة عامة بلا خطوات مرقّمة.\n"
                )
                p.write_text(bad_text, encoding="utf-8")
                errs: list[str] = []
                verify_l5_l6_l11_analogy_and_walkthrough_guards(p, bad_text, root, errs)
                self.assertTrue(
                    any("core teaching section" in e for e in errs), f"{lvl}: {errs}"
                )

    def test_catches_missing_per_section_analogy_and_missing_per_block_walkthrough(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            p = root / "level-05-web-and-databases" / "01-demo.md"
            p.parent.mkdir(parents=True)
            bad_text = (
                "# درس اختباري\n\n"
                "## الافتتاحية\n\n"
                "**التشبيه:** تشبيه ملموس واضح يكفي لتجاوز الحد الأدنى لطول التشبيه، ويتوقف عند الحد.\n\n"
                "```rust\n"
                "let a = 1;\n"
                'println!("{a}");\n'
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. نعرّف `a` بالقيمة `1`.\n"
                "2. نطبع القيمة على الشاشة.\n\n"
                "## 1. قسم بلا تشبيه وبكتلتين\n\n"
                "نص تمهيدي دون تشبيه.\n\n"
                "```rust\n"
                "let b = 2;\n"
                'println!("{b}");\n'
                "```\n\n"
                "انتقال مباشر إلى الكتلة الثانية بلا شرح للكتلة الأولى.\n\n"
                "```rust\n"
                "let c = 3;\n"
                'println!("{c}");\n'
                "```\n\n"
                "**ما يحدث خطوة خطوة:**\n"
                "1. نعرّف `c` بالقيمة `3`.\n"
                "2. نطبع `c` فقط.\n"
            )
            p.write_text(bad_text, encoding="utf-8")
            errs: list[str] = []
            verify_l5_l6_l11_analogy_and_walkthrough_guards(p, bad_text, root, errs)
            self.assertTrue(
                any("missing a grounded '**التشبيه:**' analogy" in e for e in errs),
                errs,
            )
            self.assertTrue(
                any("before the next positive block or heading" in e for e in errs),
                errs,
            )

    def test_live_repo_all_12_levels_pass_global_pedagogy_guards(self) -> None:
        errs: list[str] = []
        for level_dir in sorted(REPO_ROOT.glob("level-*")):
            if not level_dir.is_dir():
                continue
            for md_file in sorted(level_dir.glob("*.md")):
                if md_file.name == "README.md":
                    continue
                verify_l5_l6_l11_analogy_and_walkthrough_guards(
                    md_file, md_file.read_text(encoding="utf-8"), REPO_ROOT, errs
                )
        self.assertEqual(errs, [])

    def test_step1_problem_enforcement_covers_all_12_levels_and_principal_judgment(self) -> None:
        for lvl in self._ALL_12_LEVELS:
            self.assertIn(lvl, _STEP1_PROBLEM_LEVELS)
        self.assertIn("principal-judgment", _STEP1_PROBLEM_LEVELS)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel in (
                "level-05-web-and-databases/01-demo.md",
                "level-09-networking-crypto-and-pqc/01-demo.md",
                "level-12-formal-verification-and-capstone/01-demo.md",
                "principal-judgment/01-demo.md",
            ):
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                missing_problem = (
                    "# درس اختباري\n\n"
                    "## القسم الأول\n\n"
                    "سرد عام عن الأداة دون طرح سؤال أو مشكلة ملموسة أولًا.\n\n"
                    "```rust\nlet x = 1;\n```\n"
                )
                p.write_text(missing_problem, encoding="utf-8")
                errs: list[str] = []
                verify_concept_first_opening(p, missing_problem, root, errs)
                self.assertTrue(
                    any("Step 1" in e for e in errs),
                    f"{rel}: expected Step-1 problem error, got {errs}",
                )

                with_problem = (
                    "# درس اختباري\n\n"
                    "## القسم الأول\n\n"
                    "**المشكلة:** كيف نمنع تكرار القيمة في المسار الساخن؟\n\n"
                    "**التشبيه:** مثل دفتر تسجيل يرفض الرقم المكرر فورًا.\n\n"
                    "```rust\nlet x = 1;\n```\n"
                )
                p.write_text(with_problem, encoding="utf-8")
                ok_errs: list[str] = []
                verify_concept_first_opening(p, with_problem, root, ok_errs)
                self.assertFalse(
                    any("Step 1" in e for e in ok_errs),
                    f"{rel}: unexpected Step-1 error: {ok_errs}",
                )

    def test_appendix_positive_rust_blocks_require_walkthrough_while_exempting_challenges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            p = root / "level-09-networking-crypto-and-pqc" / "02-appendix-demo.md"
            p.parent.mkdir(parents=True)

            base = self._valid_lesson()
            appendix_missing = (
                base
                + "\n## ملحق التحصين الإنتاجي: تفاصيل متقدمة\n\n"
                + "```rust\n"
                + "let key_id = 7u32;\n"
                + 'println!("{key_id}");\n'
                + "```\n\n"
                + "## توقّع النتيجة\n\n"
                + "```rust\n"
                + "let q = 9;\n"
                + 'println!("{q}");\n'
                + "```\n\n"
                + "<details>\n<summary>الحل</summary>\n\n"
                + "```rust\n"
                + "let ans = 9;\n"
                + 'println!("{ans}");\n'
                + "```\n\n"
                + "</details>\n\n"
                + "## تحدي\n\n"
                + "```rust\n"
                + "let c = 1;\n"
                + 'println!("{c}");\n'
                + "```\n"
            )
            p.write_text(appendix_missing, encoding="utf-8")
            errs: list[str] = []
            verify_l5_l6_l11_analogy_and_walkthrough_guards(p, appendix_missing, root, errs)
            self.assertEqual(len(errs), 1, errs)
            self.assertIn("appendix", errs[0].lower())

            appendix_fixed = appendix_missing.replace(
                'println!("{key_id}");\n```',
                'println!("{key_id}");\n```\n\n'
                "**شرح خطوةً بخطوة:**\n"
                "1. نعرّف المعرّف `key_id` بالقيمة `7u32`.\n"
                "2. نطبع `key_id` للتحقق من القيمة.",
            )
            p.write_text(appendix_fixed, encoding="utf-8")
            ok_errs: list[str] = []
            verify_l5_l6_l11_analogy_and_walkthrough_guards(p, appendix_fixed, root, ok_errs)
            self.assertEqual(ok_errs, [])


class TestWave8CObjective5UncompiledSnippetsAndSharedPrimitives(unittest.TestCase):
    """Objective 5: `rust,ignore`/`rust,no_run` regression guard and 11 shared primitive crates parity."""

    def test_rejects_ignore_and_no_run_regressions_on_host_compilable_snippets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l10 = root / "level-10-os-nostd-and-ebpf" / "04-ebpf-kernel-observability-aya.md"
            l10.parent.mkdir(parents=True)
            bad_aya = "```rust,ignore\nuse aya_ebpf::programs::XdpContext;\n```\n"
            blocks_aya = extract_fenced_blocks(l10, bad_aya)
            errs_aya: list[str] = []
            verify_no_uncompiled_ignore_or_no_run_regressions(l10, blocks_aya, root, errs_aya)
            self.assertTrue(any("ignore" in e for e in errs_aya), errs_aya)

            l3 = root / "level-03-tooling-errors-testing-macros" / "01-cargo-and-workspaces.md"
            l3.parent.mkdir(parents=True)
            bad_build_rs = '```rust,no_run\nprintln!("cargo::rerun-if-changed=build.rs");\n```\n'
            blocks_l3 = extract_fenced_blocks(l3, bad_build_rs)
            errs_l3: list[str] = []
            verify_no_uncompiled_ignore_or_no_run_regressions(l3, blocks_l3, root, errs_l3)
            self.assertTrue(any("no_run" in e for e in errs_l3), errs_l3)

            good_build_rs = '```rust\nprintln!("cargo::rerun-if-changed=build.rs");\n```\n'
            errs_ok: list[str] = []
            verify_no_uncompiled_ignore_or_no_run_regressions(
                l3, extract_fenced_blocks(l3, good_build_rs), root, errs_ok
            )
            self.assertEqual(errs_ok, [])

    def test_shared_primitive_crates_parity_passes_live_and_catches_missing_crate(self) -> None:
        self.assertEqual(len(SHARED_PRIMITIVE_CRATES), 11)
        live_errs: list[str] = []
        verify_shared_primitive_crates_parity(REPO_ROOT, live_errs)
        self.assertEqual(live_errs, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex = root / "examples"
            ex.mkdir()
            present = SHARED_PRIMITIVE_CRATES[:-1]
            for crate in present:
                cdir = ex / crate
                cdir.mkdir()
                (cdir / "Cargo.toml").write_text(f'[package]\nname = "{crate}"\n', encoding="utf-8")
            members_toml = ", ".join(f'"{c}"' for c in present)
            (ex / "Cargo.toml").write_text(f"[workspace]\nmembers = [{members_toml}]\n", encoding="utf-8")
            readme_lines = [
                "توفّر مساحة عمل `examples/` **11 حزمة بدائيات مشتركة**:",
                *[f"- [`{c}`](examples/{c}/)" for c in SHARED_PRIMITIVE_CRATES],
            ]
            (root / "README.md").write_text("\n".join(readme_lines) + "\n", encoding="utf-8")

            errs: list[str] = []
            verify_shared_primitive_crates_parity(root, errs)
            self.assertTrue(any("ttl-store" in e and "missing" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
