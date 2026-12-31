"""Consolidated security_checks verifier tests (test_security_checks_23.py).

Consolidated from: test_wave8c_guardrails.py, test_wave10a_level06.py
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.core import extract_fenced_blocks  # noqa: E402
from verifier.exercise_checks.starter_tests_fail import (  # noqa: E402
    _REQUIRED_COMPILE_FAIL_PROBE_CRATES,
    verify_exercise_compile_fail_probe_parity,
)
from verifier.markdown_checks.concept_first_opening import (  # noqa: E402
    verify_concept_first_opening,
)
from verifier.markdown_checks import (  # noqa: E402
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
from verifier.security_checks.ffi_and_ed25519_guards import (  # noqa: E402
    verify_canonical_ed25519_key_guardrails,
    verify_ffi_foreign_mod_guardrails,
)
from verifier.markdown_checks.level06_snippet_security import (  # noqa: E402
    verify_level06_snippet_security_guards,
)


class TestWave8CObjective1Ex10ProbeParity(unittest.TestCase):
    """Objective 1: Level 10 Drill 04 probe parity (`ex-10-nostd-mmio`, 4 external probes)."""

    def test_required_compile_fail_probe_crates_includes_ex10(self) -> None:
        self.assertIn(("ex-10-nostd-mmio", 4, 0), _REQUIRED_COMPILE_FAIL_PROBE_CRATES)

    def test_synthetic_shortfall_fails(self) -> None:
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

class TestWave8CObjective3CanonicalEd25519Key(unittest.TestCase):
    """Objective 3: `CanonicalEd25519Key` verifier lint across EdDSA crates."""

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

    def test_relaxed_pedagogy_guards_allow_natural_prose_without_rigid_templates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for lvl in (
                "level-01-foundations",
                "level-05-web-and-databases",
                "level-07-unsafe-ffi-and-miri",
                "level-08-performance-profiling-simd",
                "level-09-networking-crypto-and-pqc",
                "level-11-reverse-engineering-and-hardening",
                "level-12-formal-verification-and-capstone",
            ):
                p = root / lvl / "01-demo.md"
                p.parent.mkdir(parents=True)
                natural_text = (
                    "# درس طبيعي\n\n"
                    "## الافتتاحية\n\n"
                    "يشرح هذا المثال الثابت الهندسي بلغة واضحة دون الحاجة إلى عناوين قوالب جامدة.\n\n"
                    "```rust\n"
                    "let x = 1;\n"
                    'println!("{x}");\n'
                    "```\n\n"
                    "نطبع قيمة `x` هنا للتحقق من سلوك التشغيل.\n\n"
                    "## ملحق التحصين الإنتاجي: تفاصيل متقدمة\n\n"
                    "يوضح المثال التالي كيفية تمرير معرّف المفتاح بوضوح في الملحق:\n\n"
                    "```rust\n"
                    "let key_id = 7u32;\n"
                    'println!("{key_id}");\n'
                    "```\n\n"
                    "يوضح الملحق استخدام معرّف المفتاح في الإنتاج.\n"
                )
                p.write_text(natural_text, encoding="utf-8")
                errs: list[str] = []
                verify_l5_l6_l11_analogy_and_walkthrough_guards(p, natural_text, root, errs)
                self.assertEqual(errs, [], f"{lvl}: {errs}")

                cf_errs: list[str] = []
                verify_concept_first_opening(p, natural_text, root, cf_errs)
                self.assertEqual(cf_errs, [], f"{lvl}: {cf_errs}")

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

    def test_shared_primitive_crates_parity_catches_missing_and_undocumented_crates(self) -> None:
        self.assertEqual(len(SHARED_PRIMITIVE_CRATES), 16)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex = root / "examples"
            ex.mkdir()
            present = SHARED_PRIMITIVE_CRATES[:-1]
            for crate in present:
                cdir = ex / crate
                cdir.mkdir()
                (cdir / "Cargo.toml").write_text(f'[package]\nname = "{crate}"\n', encoding="utf-8")
            members_toml = ", ".join(f'"{c}"' for c in SHARED_PRIMITIVE_CRATES)
            (ex / "Cargo.toml").write_text(f"[workspace]\nmembers = [{members_toml}]\n", encoding="utf-8")
            readme_lines = [
                f"توفّر مساحة عمل `examples/` **{len(SHARED_PRIMITIVE_CRATES)} حزمة بدائيات مشتركة**:",
                *[f"- [`{c}`](examples/{c}/)" for c in SHARED_PRIMITIVE_CRATES],
            ]
            (root / "README.md").write_text("\n".join(readme_lines) + "\n", encoding="utf-8")

            errs: list[str] = []
            verify_shared_primitive_crates_parity(root, errs)
            self.assertTrue(any("ttl-store" in e and "missing" in e for e in errs), errs)

        # Dynamic workspace discovery: an undocumented non-level crate in examples/Cargo.toml fails.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex = root / "examples"
            ex.mkdir()
            crates = (*SHARED_PRIMITIVE_CRATES, "custom-audit-primitives")
            for crate in crates:
                cdir = ex / crate
                cdir.mkdir()
                (cdir / "Cargo.toml").write_text(f'[package]\nname = "{crate}"\n', encoding="utf-8")
            members_toml = ", ".join(f'"{c}"' for c in crates)
            (ex / "Cargo.toml").write_text(f"[workspace]\nmembers = [{members_toml}]\n", encoding="utf-8")
            readme_lines = [
                f"توفّر مساحة عمل `examples/` **{len(SHARED_PRIMITIVE_CRATES)} حزمة بدائيات مشتركة**:",
                *[f"- [`{c}`](examples/{c}/)" for c in SHARED_PRIMITIVE_CRATES],
            ]
            (root / "README.md").write_text("\n".join(readme_lines) + "\n", encoding="utf-8")

            errs_undoc: list[str] = []
            verify_shared_primitive_crates_parity(root, errs_undoc)
            self.assertTrue(
                any("custom-audit-primitives" in e and "not referenced in root" in e for e in errs_undoc),
                errs_undoc,
            )
            self.assertTrue(
                any("declared shared primitive crate count" in e for e in errs_undoc),
                errs_undoc,
            )

def _check(rel: str, md: str) -> list[str]:
    errors: list[str] = []
    verify_level06_snippet_security_guards(REPO_ROOT / rel, md, REPO_ROOT, errors)
    return errors

class TestWave10ALevel06Guards(unittest.TestCase):
    def test_rejects_plaintext_sha256_format(self) -> None:
        md = '```rust\nfn digest(v: &str) -> String { format!("sha256:{v}") }\n```\n'
        errs = _check("level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md", md)
        self.assertTrue(any('format!("sha256:...")' in e for e in errs), errs)

    def test_rejects_unauthenticated_primary_constructor(self) -> None:
        md = "```rust\nmod sess { pub fn primary(id: String) -> Option<Session<Primary>> { None } }\n```\n"
        errs = _check("level-06-web-and-application-security/01-authentication-identity-and-ato.md", md)
        self.assertTrue(any("pub fn primary" in e for e in errs), errs)

    def test_rejects_bash_loanwords(self) -> None:
        md = "```bash\n# طلب مع كوكي الضحية\ncurl http://127.0.0.1:3000\n```\n"
        errs = _check("level-06-web-and-application-security/03-csrf-clickjacking-cors-and-cswsh.md", md)
        self.assertTrue(any("loanword" in e for e in errs), errs)

    def test_rejects_caller_supplied_expected_secret(self) -> None:
        md = "```rust\nfn verify_and_rotate(old: &str, code: &[u8], expected: &[u8], next: &str) -> Option<String> { None }\n```\n"
        errs = _check("level-06-web-and-application-security/01-authentication-identity-and-ato.md", md)
        self.assertTrue(any("caller-supplied `expected`" in e for e in errs), errs)

    def test_rejects_unwarned_black_box_in_level6_and_level5(self) -> None:
        md = "```rust\nfn ct(a: u8, b: u8) -> bool { std::hint::black_box(a ^ b) == 0 }\n```\n"
        errs6 = _check("level-06-web-and-application-security/01-authentication-identity-and-ato.md", md)
        self.assertTrue(any("subtle::ConstantTimeEq" in e for e in errs6), errs6)
        errs5 = _check("level-05-web-and-databases/advanced-hardening.md", md)
        self.assertTrue(any("subtle::ConstantTimeEq" in e for e in errs5), errs5)

    def test_rejects_unwarned_hash_one_in_level6(self) -> None:
        md = "```rust\nfn h(m: &std::collections::HashMap<&str, u64>, v: &str) -> u64 { m.hasher().hash_one(v) }\n```\n"
        errs = _check("level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md", md)
        self.assertTrue(any("SipHash" in e for e in errs), errs)

    def test_rejects_crammed_braces(self) -> None:
        md = "```rust\nmod m {\n    fn f() {\n        if true {\n            let _ = 1;\n        } }\n}\n```\n"
        errs = _check("level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md", md)
        self.assertTrue(any("} }" in e for e in errs), errs)

    def test_rejects_raw_role_can_read_bypass(self) -> None:
        md = "```rust\nfn can_read(id: u64, role: Role, p: Option<FieldAuthzPolicy>, own: u64) -> bool { false }\n```\n"
        errs = _check("level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md", md)
        self.assertTrue(any("`can_read` must accept sealed" in e for e in errs), errs)

    def test_rejects_raw_uid_hardened_release_bypass(self) -> None:
        md = "```rust\nstruct HardenedRelease { uid: u32 }\nimpl HardenedRelease {\n    fn approve(tid: u64, s: &str, uid: u32) -> Option<Self> { None }\n}\n```\n"
        errs = _check("level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md", md)
        self.assertTrue(any("`HardenedRelease::approve` must require sealed" in e for e in errs), errs)

    def test_rejects_parse_authority_without_ascii_digit_check_before_parse(self) -> None:
        md = (
            "```rust\n"
            "fn parse_authority(val: &str) -> Option<u16> {\n"
            "    let (_, q) = val.split_once(':')?;\n"
            "    let p = q.parse().ok()?;\n"
            "    let _ = val.bytes().all(|b| b.is_ascii_digit());\n"
            "    Some(p)\n"
            "}\n"
            "```\n"
        )
        errs = _check("level-06-web-and-application-security/05-protocol-ssrf-and-request-smuggling.md", md)
        self.assertTrue(any("is_ascii_digit()" in e for e in errs), errs)

    def test_rejects_plain_ne_token_check_in_rot(self) -> None:
        md = (
            "```rust\n"
            "fn rot(stored: u64, ch: u64) -> Result<(), u8> {\n"
            "    if stored != ch { return Err(2); }\n"
            "    Ok(())\n"
            "}\n"
            "```\n"
        )
        errs = _check("level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md", md)
        self.assertTrue(any("`rot` must compare token digests" in e for e in errs), errs)

    def test_rejects_dummy_black_box_with_expected_ne_actual_in_rot(self) -> None:
        md = (
            "subtle::ConstantTimeEq\n\n"
            "```rust\n"
            "fn rot(expected: u64, actual: u64) -> Result<(), u8> {\n"
            "    let _ = std::hint::black_box(0u8);\n"
            "    if expected != actual { return Err(2); }\n"
            "    Ok(())\n"
            "}\n"
            "```\n"
        )
        errs = _check("level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md", md)
        self.assertTrue(any("`rot` must compare token digests" in e for e in errs), errs)

    def test_rejects_inline_cross_mark_bypass_in_is_vulnerable_demo_block(self) -> None:
        from verifier.core import CodeBlock
        from verifier.security_checks.constant_time_helper import is_vulnerable_demo_block

        inline_block = CodeBlock(
            file_path=REPO_ROOT / "level-06-web-and-application-security" / "01-authentication-identity-and-ato.md",
            line_no=10,
            info="rust",
            body="pub struct PendingOrder(pub u64);\n// ❌ inline note\n",
            fence_len=3,
            end_line=13,
        )
        self.assertFalse(is_vulnerable_demo_block(inline_block))

        top_block = CodeBlock(
            file_path=inline_block.file_path,
            line_no=20,
            info="rust",
            body="\n// ❌ vulnerable demo\npub struct PendingOrder(pub u64);\n",
            fence_len=3,
            end_line=24,
        )
        self.assertTrue(is_vulnerable_demo_block(top_block))


if __name__ == "__main__":
    unittest.main()
