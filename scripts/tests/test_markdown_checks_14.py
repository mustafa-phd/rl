#!/usr/bin/env python3
"""Focused unit tests split from `test_markdown_checks.py` (part 14)."""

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


class TestPhase1VerifierHardening(unittest.TestCase):
    def test_allowed_bridge_files_honored_in_cross_level_topic_ownership(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bridge = root / "level-05-web-and-databases" / "03-bridge.md"
            non_bridge = root / "level-05-web-and-databases" / "04-other.md"
            bridge.parent.mkdir(parents=True)
            content = "## مقدمة عن TopicX\n\nشرح TopicX هنا.\n"
            bridge.write_text(content, encoding="utf-8")
            non_bridge.write_text(content, encoding="utf-8")

            rule = verify_course.CrossLevelTopicOwnershipRule(
                topic_id="demo-bridge-topic",
                domain="auth",
                display_name="TopicX",
                canonical_owners=("level-06-web-and-application-security/01-auth.md",),
                owner_labels=("Level 6.1",),
                heading_pattern=verify_course.re.compile(r"\bTopicX\b"),
                prose_signal_pattern=verify_course.re.compile(r"\bTopicX\b"),
                allowed_bridge_files=("level-05-web-and-databases/03-bridge.md",),
            )
            with mock.patch.object(
                verify_course._markdown_checks,
                "CROSS_LEVEL_TOPIC_OWNERS",
                (rule,),
            ):
                bridge_errors: list[str] = []
                verify_course.verify_cross_level_topic_ownership(
                    root, bridge_errors, lesson_files=[bridge]
                )
                self.assertEqual(bridge_errors, [])

                non_bridge_errors: list[str] = []
                verify_course.verify_cross_level_topic_ownership(
                    root, non_bridge_errors, lesson_files=[non_bridge]
                )
                self.assertEqual(len(non_bridge_errors), 1, non_bridge_errors)
                self.assertIn("TopicX", non_bridge_errors[0])

    def test_excluded_platform_domains_scans_sources_readme_and_wordpress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            # 1. مصادر.txt with excluded PE/COFF reference is flagged.
            sources = root / "مصادر.txt"
            sources.write_text("- Microsoft PE/COFF Format — https://example.com\n", encoding="utf-8")
            src_errors: list[str] = []
            verify_course.verify_excluded_platform_domains(
                sources, sources.read_text(encoding="utf-8"), root, src_errors
            )
            self.assertEqual(len(src_errors), 1, src_errors)
            self.assertIn("مصادر.txt:1", src_errors[0])

            # 2. Root README.md allows explicit out-of-scope disclaimer line, flags leaks elsewhere.
            readme = root / "README.md"
            readme_text = (
                "- **خارج النطاق (مستبعَد صراحةً):** داخليات أنظمة `Windows Internals` و`macOS XNU`.\n"
                "- شرح `WordPress` و `wp-admin` هنا.\n"
            )
            readme.write_text(readme_text, encoding="utf-8")
            readme_errors: list[str] = []
            verify_course.verify_excluded_platform_domains(
                readme, readme_text, root, readme_errors
            )
            self.assertEqual(len(readme_errors), 2, readme_errors)
            self.assertTrue(all("README.md:2" in e for e in readme_errors), readme_errors)
            self.assertTrue(any("WordPress" in e for e in readme_errors), readme_errors)
            self.assertTrue(any("wp-admin" in e for e in readme_errors), readme_errors)

            # 3. Level README with excluded Windows/WordPress term is flagged.
            lvl_readme = root / "level-06-web-and-application-security" / "README.md"
            lvl_readme.parent.mkdir(parents=True)
            lvl_text = "# Level 6\n\nفحص `wp-login.php` على خادم ويب.\n"
            lvl_readme.write_text(lvl_text, encoding="utf-8")
            lvl_errors: list[str] = []
            verify_course.verify_excluded_platform_domains(
                lvl_readme, lvl_text, root, lvl_errors
            )
            self.assertEqual(len(lvl_errors), 1, lvl_errors)
            self.assertIn("wp-login", lvl_errors[0])

    def test_short_fn_main_wrapper_detected_with_three_plus_doc_or_attr_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            md = (
                "# Demo\n\n"
                "```rust\n"
                "let opening = 1;\n"
                "assert_eq!(opening, 1);\n"
                "```\n\n"
                "## Mid-lesson\n\n"
                "```rust\n"
                "/// Doc line 1\n"
                "/// Doc line 2\n"
                "/// Doc line 3\n"
                "#[allow(unused)]\n"
                "fn main() {\n"
                "    let x = 1;\n"
                "    assert_eq!(x, 1);\n"
                "}\n"
                "```\n"
            )
            lesson.write_text(md, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_short_fn_main_wrappers(lesson, md, root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("short-fn-main lint", errors[0])

    def test_skipped_positive_external_blocks_audited_for_syntax_and_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-07-unsafe-ffi-and-miri" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            # Broken syntax in skipped `// [خارجي:` block is rejected.
            bad_syntax = (
                "# Demo\n\n"
                "```rust\n"
                "// [خارجي: يتطلب aya-ebpf]\n"
                "pub fn broken( {\n"
                "}\n"
                "```\n"
            )
            blocks = verify_course.extract_fenced_blocks(lesson, bad_syntax)
            err_syntax: list[str] = []
            verify_course.verify_lesson_code_block_governance(
                lesson, bad_syntax, blocks, root, err_syntax
            )
            self.assertTrue(
                any("failed `syn` 2 Rust syntax audit" in e for e in err_syntax),
                err_syntax,
            )

            # Undocumented `unsafe {` in skipped `// [خارجي:` block is rejected.
            bad_unsafe = (
                "# Demo\n\n"
                "```rust\n"
                "// [خارجي: يتطلب aya-ebpf]\n"
                "pub fn read_ptr(p: *const u32) -> u32 {\n"
                "    unsafe { core::ptr::read_volatile(p) }\n"
                "}\n"
                "```\n"
            )
            blocks_u = verify_course.extract_fenced_blocks(lesson, bad_unsafe)
            err_unsafe: list[str] = []
            verify_course.verify_lesson_code_block_governance(
                lesson, bad_unsafe, blocks_u, root, err_unsafe
            )
            self.assertTrue(
                any("without a preceding '// SAFETY:' comment" in e for e in err_unsafe),
                err_unsafe,
            )

            # Verus DSL `// [أداة: يتطلب Verus` is exempted from `syn` 2 Rust parsing.
            verus_md = (
                "# Demo\n\n"
                "```rust\n"
                "// [أداة: يتطلب Verus]\n"
                "verus! {\n"
                "    spec fn ok(x: int) -> bool { x >= 0 }\n"
                "}\n"
                "```\n"
            )
            blocks_v = verify_course.extract_fenced_blocks(lesson, verus_md)
            err_verus: list[str] = []
            verify_course.verify_lesson_code_block_governance(
                lesson, verus_md, blocks_v, root, err_verus
            )
            self.assertEqual(err_verus, [])

class TestWave2B1MarkdownGuardrails(unittest.TestCase):
    def test_rebuilt_opening_15_line_cap_and_4_step_structure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-07-unsafe-ffi-and-miri" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            # Negative 1: > 15 non-empty lines in opening block
            lines_16 = "\n".join(f"let v{i} = {i};" for i in range(16))
            md_long = (
                "# 7.1 عنوان\n\n"
                "مقدمة عربية واضحة قبل الشفرة الافتتاحية.\n\n"
                f"```rust\n{lines_16}\n```\n"
            )
            errors: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(lesson, md_long, root, errors)
            self.assertTrue(any("limit of 15 lines" in e for e in errors), errors)

            # Negative 2: missing pre-opening Arabic prose and appendix before first block
            md_bad_struct = (
                "# 7.1 عنوان\n\n"
                "## ملحق: تفاصيل\n\n"
                "```rust\nlet x = 1;\n```\n"
            )
            errors2: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(
                lesson, md_bad_struct, root, errors2
            )
            self.assertTrue(any("Arabic prose" in e for e in errors2), errors2)
            self.assertTrue(any("`## ملحق:`" in e for e in errors2), errors2)

    def test_external_snippet_hygiene_rejects_unlabeled_sibling_call_and_arbitrary_glob(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling-errors-testing-macros" / "02-demo.md"
            lesson.parent.mkdir(parents=True)

            # Standalone chunks without `الجزء N/M` cannot call helpers from another block
            md_unlabeled = (
                "# Demo\n\n"
                "```rust\n"
                "// [خارجي: يتطلب serde]\n"
                "fn parse_helper(raw: &str) -> usize { raw.len() }\n"
                "```\n\n"
                "```rust\n"
                "// [خارجي: يتطلب serde]\n"
                "pub fn run(input: &str) -> usize {\n"
                "    parse_helper(input)\n"
                "}\n"
                "```\n"
            )
            blocks = verify_course.extract_fenced_blocks(lesson, md_unlabeled)
            errors: list[str] = []
            verify_course.verify_external_snippet_hygiene(lesson, blocks, root, errors)
            self.assertTrue(any("parse_helper" in e for e in errors), errors)

            # Arbitrary glob `use foo::*;` no longer suppresses undefined helper check
            md_bad_glob = (
                "```rust\n"
                "// [خارجي: يتطلب serde]\n"
                "use custom_crate::*;\n"
                "pub fn run() { ghost_helper(); }\n"
                "```\n"
            )
            blocks_glob = verify_course.extract_fenced_blocks(lesson, md_bad_glob)
            err_glob: list[str] = []
            verify_course.verify_external_snippet_hygiene(lesson, blocks_glob, root, err_glob)
            self.assertTrue(any("ghost_helper" in e for e in err_glob), err_glob)

            # Prelude glob `use custom_crate::prelude::*;` no longer suppresses unknown local helpers;
            # only explicitly allowlisted prelude helpers (e.g. `proptest::prelude::*` -> `any`) pass.
            md_prelude_bad = (
                "```rust\n"
                "// [خارجي: يتطلب serde]\n"
                "use custom_crate::prelude::*;\n"
                "pub fn run() { prelude_helper(); }\n"
                "```\n"
            )
            blocks_pre_bad = verify_course.extract_fenced_blocks(lesson, md_prelude_bad)
            err_pre_bad: list[str] = []
            verify_course.verify_external_snippet_hygiene(lesson, blocks_pre_bad, root, err_pre_bad)
            self.assertTrue(any("prelude_helper" in e for e in err_pre_bad), err_pre_bad)

            md_prelude_ok = (
                "```rust\n"
                "// [خارجي: يتطلب proptest]\n"
                "use proptest::prelude::*;\n"
                "pub fn strat() -> impl Strategy<Value = u32> { any::<u32>() }\n"
                "```\n"
            )
            blocks_pre_ok = verify_course.extract_fenced_blocks(lesson, md_prelude_ok)
            err_pre_ok: list[str] = []
            verify_course.verify_external_snippet_hygiene(lesson, blocks_pre_ok, root, err_pre_ok)
            self.assertEqual(err_pre_ok, [])

    def test_glued_closing_bold_delimiter_and_governance_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-07-unsafe-ffi-and-miri" / "02-demo.md"
            lesson.parent.mkdir(parents=True)

            # Glued closing `**` after punctuation followed by a word character
            bold_errors: list[str] = []
            verify_course.verify_markdown_bold_delimiters(
                lesson, "نص **مهم.**تابع\n", root, bold_errors
            )
            self.assertTrue(any("cannot close strong emphasis" in e for e in bold_errors), bold_errors)

            # `rust,ignore` + `// ❌` with syntax error caught by `syn` 2
            bad_neg = (
                "# Demo\n\n"
                "```rust,ignore\n"
                "// ❌ خطأ\n"
                "fn broken( {\n"
                "}\n"
                "```\n"
            )
            blocks_neg = verify_course.extract_fenced_blocks(lesson, bad_neg)
            err_neg: list[str] = []
            verify_course.verify_lesson_code_block_governance(
                lesson, bad_neg, blocks_neg, root, err_neg
            )
            self.assertTrue(any("syn" in e for e in err_neg), err_neg)

            # Compiled positive `unsafe fn` without `/// # Safety` or `// SAFETY:` rejected
            bad_unsafe_fn = (
                "# Demo\n\n"
                "```rust\n"
                "unsafe fn raw_read(p: *const u8) -> u8 {\n"
                "    // SAFETY: caller guarantees valid pointer.\n"
                "    unsafe { *p }\n"
                "}\n"
                "```\n"
            )
            blocks_ufn = verify_course.extract_fenced_blocks(lesson, bad_unsafe_fn)
            err_ufn: list[str] = []
            verify_course.verify_lesson_code_block_governance(
                lesson, bad_unsafe_fn, blocks_ufn, root, err_ufn
            )
            self.assertTrue(any("`unsafe fn raw_read`" in e for e in err_ufn), err_ufn)

    def test_excluded_platform_domains_scanned_in_code_and_workflows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "demo" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)
            rs_file.write_text("// Target: x86_64-apple-darwin Mach-O\n", encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_excluded_platform_domains(
                rs_file, rs_file.read_text(encoding="utf-8"), root, errors
            )
            self.assertGreaterEqual(len(errors), 1, errors)
            self.assertTrue(any("apple-darwin" in e or "Mach-O" in e for e in errors), errors)

class TestWave2DPermanentRatchets(unittest.TestCase):
    REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

    def test_level09_no_single_line_guard_covers_all_six_lessons(self) -> None:
        from verifier.markdown_checks import LEVEL_09_NO_SINGLE_LINE_GUARD_FILES

        expected = {
            "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
            "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md",
            "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
            "level-09-networking-crypto-and-pqc/03-quantum-threats-and-post-quantum-crypto.md",
            "level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md",
            "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
        }
        self.assertTrue(expected.issubset(LEVEL_09_NO_SINGLE_LINE_GUARD_FILES))

    def test_level09_crate_ref_re_covers_secret_primitives_and_level09_fuzz(self) -> None:
        from verifier.markdown_checks import _LEVEL_09_CRATE_REF_RE

        for crate in ("level-09-crypto-pqc", "token-primitives", "secret-primitives", "level-09-fuzz"):
            self.assertIsNotNone(_LEVEL_09_CRATE_REF_RE.search(f"examples/{crate}"))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for crate in ("secret-primitives", "level-09-fuzz"):
                src = root / "examples" / crate / "src"
                src.mkdir(parents=True)
                (src / "lib.rs").write_text("pub fn real_api() {}\n", encoding="utf-8")
            lesson = root / "level-09-networking-crypto-and-pqc" / "04-demo.md"
            lesson.parent.mkdir(parents=True)
            bad_md = (
                "راجع `NonExistentSecretType` في `examples/secret-primitives`.\n"
                "راجع `NonExistentFuzzHarness` في `examples/level-09-fuzz`.\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            errs: list[str] = []
            verify_course.verify_level09_crate_symbol_parity(lesson, bad_md, root, errs)
            self.assertTrue(any("NonExistentSecretType" in e for e in errs), errs)
            self.assertTrue(any("NonExistentFuzzHarness" in e for e in errs), errs)

    def test_level06_core_rust_block_15_line_budget_ratchet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            lines_16 = "\n".join(f"let x{i} = {i};" for i in range(16))
            lines_15 = "\n".join(f"let x{i} = {i};" for i in range(15))
            bad_md = (
                "# 6.1 Demo\n\nشرح.\n\n"
                "```rust\nlet ok = 1;\n```\n\n"
                "## 1. مثال\n\nشرح.\n\n"
                f"```rust\n{lines_16}\n```\n\n"
                "## ملحق: تحصين\n\nتفاصيل.\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            bad_errs: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(lesson, bad_md, root, bad_errs)
            self.assertTrue(any("level06-core-budget lint" in e for e in bad_errs), bad_errs)

            good_md = (
                "# 6.1 Demo\n\nشرح.\n\n"
                f"```rust\n{lines_15}\n```\n\n"
                "## ملحق: تحصين\n\n"
                f"```rust\n{lines_16}\n```\n"
            )
            lesson.write_text(good_md, encoding="utf-8")
            good_errs: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(lesson, good_md, root, good_errs)
            self.assertFalse(any("level06-core-budget lint" in e for e in good_errs), good_errs)

    def test_level09_structure_sequential_headings_and_anti_stub_ratchet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-09-networking-crypto-and-pqc" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            bad_md = (
                "# 9.1 Demo\n\n"
                "## 1. أول\n\n"
                "```rust\nfn demo() { todo!() }\n```\n\n"
                "## 3. ثالث مفقود الثاني\n\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            errs: list[str] = []
            verify_course.verify_level09_structure_and_anti_stub_guardrails(
                lesson, bad_md, root, errs
            )
            self.assertTrue(any("level09-heading-sequence lint" in e for e in errs), errs)
            self.assertTrue(any("level09-4step-structure lint" in e for e in errs), errs)
            self.assertTrue(any("level09-anti-stub lint" in e for e in errs), errs)

            good_md = (
                "# 9.1 Demo\n\n"
                "## 1. أول\n\n"
                "```rust\nlet x = 1;\n```\n\n"
                "## 2. ثانٍ\n\n"
                "## مثال عملي: تجربة\n\n"
                "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
                "## خطأ شائع\n\n"
                "## توقّع النتيجة\n\n"
                "## تحدي\n\n"
                "## ملحق: تحصين\n"
            )
            lesson.write_text(good_md, encoding="utf-8")
            ok_errs: list[str] = []
            verify_course.verify_level09_structure_and_anti_stub_guardrails(
                lesson, good_md, root, ok_errs
            )
            self.assertEqual(ok_errs, [])

    def test_level10_bidi_xdp_readme_doctest_and_rust2024_safety_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l10_dir = root / "level-10-os-nostd-and-ebpf"
            l10_dir.mkdir(parents=True)

            # 1) Bidi parity
            l10_01 = l10_dir / "01-no-std-and-alloc.md"
            bad_bidi = "تهريب Bidi: `U+202A..=U+202E` و`U+2066..=U+2069` فقط.\n"
            l10_01.write_text(bad_bidi, encoding="utf-8")
            bidi_errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(l10_01, bad_bidi, root, bidi_errs)
            self.assertTrue(any("level10-bidi-parity lint" in e and "U+061C" in e for e in bidi_errs), bidi_errs)

            good_bidi = "تهريب Bidi: `U+061C` و`U+200E`/`U+200F` و`U+202A..=U+202E` و`U+2066..=U+2069`.\n"
            ok_bidi_errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(l10_01, good_bidi, root, ok_bidi_errs)
            self.assertEqual(ok_bidi_errs, [])

            # 2) XDP parity
            l10_04 = l10_dir / "04-ebpf-kernel-observability-aya.md"
            bad_xdp = "ICMP_MIN_HLEN = 4 و (8B/20B/4B) و l4.len() >= 4\n"
            xdp_errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(l10_04, bad_xdp, root, xdp_errs)
            self.assertTrue(any("ICMP_MIN_HLEN = 8" in e for e in xdp_errs), xdp_errs)
            self.assertTrue(any("seen_fragment" in e for e in xdp_errs), xdp_errs)
            self.assertTrue(any("ICMP_MIN_HLEN = 4" in e for e in xdp_errs), xdp_errs)

            from tests._fixtures import build_l10_04_xdp_good_md

            good_xdp = build_l10_04_xdp_good_md(include_parse_l2_l3=False)
            ok_xdp_errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(l10_04, good_xdp, root, ok_xdp_errs)
            self.assertEqual(ok_xdp_errs, [])

            # 3) README compile_fail doctest count parity
            ex10_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            ex10_src.mkdir(parents=True)
            (ex10_src / "lib.rs").write_text(
                "/// ```compile_fail,E0451\n/// let _ = 1;\n/// ```\n"
                "/// ```rust,compile_fail\n/// let _ = 2;\n/// ```\n",
                encoding="utf-8",
            )
            readme = l10_dir / "README.md"
            bad_readme = "- **16 اختبار توثيق `compile_fail`**.\n"
            readme_errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(readme, bad_readme, root, readme_errs)
            self.assertTrue(any("level10-readme-doctest-parity lint" in e for e in readme_errs), readme_errs)

            good_readme = "- **2 اختبار توثيق `compile_fail`**.\n"
            ok_readme_errs: list[str] = []
            verify_course.verify_level10_parity_guardrails(readme, good_readme, root, ok_readme_errs)
            self.assertEqual(ok_readme_errs, [])

            # 4) Accurate Rust 2024 #[unsafe(no_mangle)] and unsafe extern "C" SAFETY diagnostics
            r24_md = (
                "# Demo\n\n"
                "```rust\n"
                "#[unsafe(no_mangle)]\n"
                'pub extern "C" fn exported() {}\n'
                'unsafe extern "C" { fn ext_fn(); }\n'
                "```\n"
            )
            l10_02 = l10_dir / "02-mmio-volatile-and-interrupts.md"
            blocks = verify_course.extract_fenced_blocks(l10_02, r24_md)
            gov_errs: list[str] = []
            verify_course.verify_lesson_code_block_governance(l10_02, r24_md, blocks, root, gov_errs)
            self.assertTrue(any("`#[unsafe(...)]` attribute" in e for e in gov_errs), gov_errs)
            self.assertTrue(any("`unsafe extern` block" in e for e in gov_errs), gov_errs)
            self.assertFalse(any("`unsafe {`" in e for e in gov_errs), gov_errs)

if __name__ == "__main__":
    unittest.main()
