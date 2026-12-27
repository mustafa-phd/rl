#!/usr/bin/env python3
"""Focused unit tests split from `test_markdown_checks.py` (part 11)."""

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


class TestStarterLabNoFacadeLinksAndZeroExemptions(unittest.TestCase):
    def test_rejects_zero_todo_facade_and_comment_only_todo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            facade = root / "exercises" / "ex-06-web-security" / "src" / "facade.rs"
            facade.parent.mkdir(parents=True)
            facade.write_text(
                "// Re-export facade; implement todo!() inside concrete submodules.\n"
                "pub mod submod;\n"
                "pub use submod::*;\n",
                encoding="utf-8",
            )
            lesson = root / "level-06-web-and-application-security" / "01b-demo.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "# 6.1b\n\n"
                "- **مختبر البداية (`Starter Lab`):** طبّق التمرين في "
                "[`src/facade.rs`](../exercises/ex-06-web-security/src/facade.rs).\n"
            )
            lesson.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_starter_lab_no_facade_links(lesson, text, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("starter-lab-facade lint", errors[0])
            self.assertIn("exercises/ex-06-web-security/src/facade.rs", errors[0])

    def test_rejects_multiline_starter_lab_facade_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            facade = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            facade.parent.mkdir(parents=True)
            facade.write_text("pub mod retry;\n", encoding="utf-8")
            lesson = root / "level-05-web-and-databases" / "02-demo.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "# 5.2\n\n"
                "- **مختبر بداية عملي (`Starter Lab`):**\n"
                "  - طبّق التمرين في [`lib.rs`](../exercises/ex-05-web-db/src/lib.rs).\n"
            )
            lesson.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_starter_lab_no_facade_links(lesson, text, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("exercises/ex-05-web-db/src/lib.rs", errors[0])

    def test_allows_submod_with_todo_and_drills_and_non_starter_prose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            submod = root / "exercises" / "ex-06-web-security" / "src" / "submod.rs"
            submod.parent.mkdir(parents=True)
            submod.write_text("pub fn solve() { todo!() }\n", encoding="utf-8")

            drill = root / "exercises" / "ex-06-web-security" / "drills" / "drill_01.rs"
            drill.parent.mkdir(parents=True)
            drill.write_text("fn main() {}\n", encoding="utf-8")

            lib_rs = root / "exercises" / "ex-06-web-security" / "src" / "lib.rs"
            lib_rs.write_text("#![cfg_attr(not(test), no_std)]\npub mod submod;\n", encoding="utf-8")

            lesson = root / "level-06-web-and-application-security" / "01b-demo.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "# 6.1b\n\n"
                "- **مختبر البداية (`Starter Lab`):** طبّق `solve` في "
                "[`src/submod.rs`](../exercises/ex-06-web-security/src/submod.rs) "
                "والتدريب في [`drill_01.rs`](../exercises/ex-06-web-security/drills/drill_01.rs).\n\n"
                "- **ملاحظة بنية:** تستخدم [`lib.rs`](../exercises/ex-06-web-security/src/lib.rs) "
                "تنظيم الوحدات القياسي.\n"
            )
            lesson.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_starter_lab_no_facade_links(lesson, text, root, errors)
            self.assertEqual(errors, [])

    def test_universal_45_line_limit_and_zero_legacy_exemptions(self) -> None:
        self.assertFalse(hasattr(verify_course, "_LEGACY_RUST_BLOCK_MAX_LINES"))
        self.assertFalse(hasattr(verify_course, "_PARALLEL_LOCKED_PEDAGOGY_EXEMPT"))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel in (
                "level-06-web-and-application-security/02-authorization-idor-and-data-exposure.md",
                "level-06-web-and-application-security/05b-cache-poisoning-and-race-conditions.md",
            ):
                lesson = root / rel
                lesson.parent.mkdir(parents=True, exist_ok=True)
                ok_block = verify_course.CodeBlock(
                    file_path=lesson,
                    line_no=10,
                    fence_len=3,
                    info="rust",
                    body="\n".join(f"let v_{i} = {i};" for i in range(15)),
                )
                ok_errors: list[str] = []
                verify_course.verify_rust_block_length(ok_block, root, ok_errors)
                self.assertEqual(ok_errors, [], rel)

                bad_block = verify_course.CodeBlock(
                    file_path=lesson,
                    line_no=10,
                    fence_len=3,
                    info="rust",
                    body="\n".join(f"let v_{i} = {i};" for i in range(16)),
                )
                bad_errors: list[str] = []
                verify_course.verify_rust_block_length(bad_block, root, bad_errors)
                self.assertEqual(len(bad_errors), 1, rel)
                self.assertIn("16 lines", bad_errors[0])
                self.assertIn("15 lines", bad_errors[0])

            # Former _PARALLEL_LOCKED_PEDAGOGY_EXEMPT lesson is now strictly enforced.
            l5_1b = root / "level-05-web-and-databases" / "01b-grpc-tonic-and-tower-middleware.md"
            l5_1b.parent.mkdir(parents=True, exist_ok=True)
            jammed_text = (
                "# 5.1b\n\n"
                "## قسم\n\n"
                "شرح تمهيدي كافٍ قبل الكود.\n\n"
                "```rust\n"
                "let a = 1; let b = 2;\n"
                "```\n"
            )
            l5_1b.write_text(jammed_text, encoding="utf-8")
            q_errors: list[str] = []
            verify_course.verify_level_quality_guardrails(l5_1b, jammed_text, root, q_errors)
            self.assertTrue(any("jammed-line lint" in e for e in q_errors), q_errors)

    def test_level10_concept_first_headings_for_all_fenced_blocks_and_readme(self) -> None:
        # Positive: all 6 real Level 10 Markdown files (including README.md) pass
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        for md_file in sorted((real_root / "level-10-os-nostd-and-ebpf").glob("*.md")):
            verify_course.verify_concept_first_opening(
                md_file, md_file.read_text(encoding="utf-8"), real_root, real_errors
            )
        self.assertEqual(real_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l10_dir = root / "level-10-os-nostd-and-ebpf"
            l10_dir.mkdir(parents=True)

            # Positive synthetic Level 10 README.md with Arabic prose before fenced blocks
            readme = l10_dir / "README.md"
            good_readme = (
                "# المستوى 10\n\n"
                "مقدمة عربية واضحة للمستوى العاشر.\n\n"
                "## أوامر التحقق\n\n"
                "شغّل الأمر التالي للتحقق من نقاء البناء بدون مكتبة قياسية:\n\n"
                "```bash\n"
                "cargo check -p ex-10-nostd-mmio\n"
                "```\n"
            )
            readme.write_text(good_readme, encoding="utf-8")
            ok_readme_errors: list[str] = []
            verify_course.verify_concept_first_opening(readme, good_readme, root, ok_readme_errors)
            self.assertEqual(ok_readme_errors, [])

            # Negative: Level 10 README.md heading opens directly with a ```text diagram or ```bash block
            bad_readme = (
                "# المستوى 10\n\n"
                "## مخطط معماري\n\n"
                "```text\n"
                "[Ethernet] -> [IPv4] -> [UDP]\n"
                "```\n\n"
                "## أوامر التشغيل\n\n"
                "Run this command:\n\n"
                "```bash\n"
                "cargo test -p ex-10-nostd-mmio\n"
                "```\n"
            )
            readme.write_text(bad_readme, encoding="utf-8")
            bad_readme_errors: list[str] = []
            verify_course.verify_concept_first_opening(readme, bad_readme, root, bad_readme_errors)
            self.assertEqual(len(bad_readme_errors), 2, bad_readme_errors)
            self.assertTrue(any("fenced `text` block" in e for e in bad_readme_errors), bad_readme_errors)
            self.assertTrue(any("fenced `bash` block" in e for e in bad_readme_errors), bad_readme_errors)

            # Negative: Level 10 lesson heading opens directly with ASCII diagram (plain ``` and ```text)
            lesson = l10_dir / "04-ebpf-kernel-observability-aya.md"
            bad_lesson = (
                "# 10.4 eBPF\n\n"
                "## مسار الحزمة\n\n"
                "```\n"
                "NIC -> XDP -> PASS/DROP\n"
                "```\n\n"
                "### خطأ قريب (Near-Miss)\n\n"
                "```rust\n"
                "let x = 1;\n"
                "```\n"
            )
            lesson.write_text(bad_lesson, encoding="utf-8")
            bad_lesson_errors: list[str] = []
            verify_course.verify_concept_first_opening(lesson, bad_lesson, root, bad_lesson_errors)
            self.assertEqual(len(bad_lesson_errors), 5, bad_lesson_errors)
            self.assertTrue(any("working-opening lint" in e for e in bad_lesson_errors), bad_lesson_errors)
            self.assertTrue(any("concept-first lint" in e and "fenced `diagram/code` block" in e for e in bad_lesson_errors), bad_lesson_errors)
            self.assertTrue(any("first Rust code block" in e for e in bad_lesson_errors), bad_lesson_errors)
            self.assertTrue(any("missing Step 1 problem line" in e for e in bad_lesson_errors), bad_lesson_errors)
            self.assertTrue(any("missing Step 1 analogy line" in e for e in bad_lesson_errors), bad_lesson_errors)

            # All 12 levels' README.md files AND lessons enforce heading-to-fence Arabic prose,
            # even when separated by blank lines or HTML comments like `<!-- verify: ... -->`
            l04_readme = root / "level-04-concurrency-and-tokio" / "README.md"
            l04_readme.parent.mkdir(parents=True)
            l04_text = "## أوامر Miri\n\n```bash\ncargo +nightly miri test\n```\n"
            l04_readme.write_text(l04_text, encoding="utf-8")
            l04_errors: list[str] = []
            verify_course.verify_concept_first_opening(l04_readme, l04_text, root, l04_errors)
            self.assertEqual(len(l04_errors), 1, l04_errors)
            self.assertIn("fenced `bash` block", l04_errors[0])

            # Negative: HTML comment (even with Arabic text) does NOT satisfy heading prose guardrail
            l07_dir = root / "level-07-unsafe-ffi-and-miri"
            l07_dir.mkdir(parents=True)
            l07_lesson = l07_dir / "01-raw-pointers-and-soundness.md"
            l07_bad = (
                "# 7.1 المؤشرات الخام\n\n"
                "### خطأ قريب (Near-Miss): تقليص العمر\n\n"
                "<!-- verify: uncoded-compile-fail -->\n"
                "<!-- تعليق مخفي لا يُحتسَب شرحًا -->\n"
                "```rust\n"
                "let x = 1;\n"
                "```\n"
            )
            l07_lesson.write_text(l07_bad, encoding="utf-8")
            l07_bad_errors: list[str] = []
            verify_course.verify_concept_first_opening(l07_lesson, l07_bad, root, l07_bad_errors)
            self.assertEqual(len(l07_bad_errors), 3, l07_bad_errors)
            self.assertTrue(any("zero preceding explanation" in e for e in l07_bad_errors), l07_bad_errors)
            self.assertTrue(any("missing Step 1 problem line" in e for e in l07_bad_errors), l07_bad_errors)
            self.assertTrue(any("missing Step 1 analogy line" in e for e in l07_bad_errors), l07_bad_errors)

            # Positive: visible Arabic prose before HTML comment passes cleanly
            l07_good = (
                "# 7.1 المؤشرات الخام\n\n"
                "## 1. المؤشرات والأعمار\n\n"
                "**المشكلة:** كيف يمنع المترجم تقليص العمر؟\n\n"
                "**التشبيه:** مثل تذكرة مؤقتة لا يمكن تمديد صلاحيتها قسرًا.\n\n"
                "### خطأ قريب (Near-Miss): تقليص العمر\n\n"
                "يشرح هذا المثال سبب رفض المترجم لتقليص العمر:\n\n"
                "<!-- verify: uncoded-compile-fail -->\n"
                "```rust\n"
                "let x = 1;\n"
                "```\n"
            )
            l07_lesson.write_text(l07_good, encoding="utf-8")
            l07_good_errors: list[str] = []
            verify_course.verify_concept_first_opening(l07_lesson, l07_good, root, l07_good_errors)
            self.assertEqual(l07_good_errors, [])

            # Positive: all real Markdown files across all 12 levels (lessons + README.md) pass
            all_levels_errors: list[str] = []
            for md_file in sorted(real_root.glob("level-*/*.md")):
                verify_course.verify_concept_first_opening(
                    md_file, md_file.read_text(encoding="utf-8"), real_root, all_levels_errors
                )
            self.assertEqual(all_levels_errors, [])

    def test_level10_prose_function_symbol_parity(self) -> None:
        # Positive: all 5 real Level 10 lesson files pass
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        for md_file in sorted((real_root / "level-10-os-nostd-and-ebpf").glob("0*.md")):
            verify_course.verify_level10_prose_function_parity(
                md_file, md_file.read_text(encoding="utf-8"), real_root, real_errors
            )
        self.assertEqual(real_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l10_dir = root / "level-10-os-nostd-and-ebpf"
            l10_dir.mkdir(parents=True)
            crate_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            crate_src.mkdir(parents=True)
            (crate_src / "xdp.rs").write_text(
                "pub fn xdp_filter_packet(_pkt: &[u8]) -> u8 { 0 }\n",
                encoding="utf-8",
            )

            lesson = l10_dir / "04-ebpf-kernel-observability-aya.md"
            good_md = (
                "# 10.4 eBPF\n\n"
                "تجمع الدالة `xdp_guard_udp_amp` بين `strip_vlan_tags()` و `xdp_filter_packet`، "
                "كما تتعامل النواة مع `sk_buff` و `bpf_loop` و `write_volatile`.\n\n"
                "```rust\n"
                "fn strip_vlan_tags(pkt: &[u8]) -> Option<usize> { Some(pkt.len()) }\n"
                "fn xdp_guard_udp_amp(pkt: &[u8]) -> bool { strip_vlan_tags(pkt).is_some() }\n"
                "```\n"
            )
            lesson.write_text(good_md, encoding="utf-8")
            ok_errors: list[str] = []
            verify_course.verify_level10_prose_function_parity(lesson, good_md, root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Negative: prose promises `xdp_guard_udp_amp` and `missing_helper()`, while
            # `xdp_guard_udp_amp` only appears in a Rust comment inside the code block
            bad_md = (
                "# 10.4 eBPF\n\n"
                "تنفّذ الدالة `xdp_guard_udp_amp` الفحص الكامل وتستدعي `missing_helper()`.\n\n"
                "```rust\n"
                "// xdp_guard_udp_amp is only mentioned in a comment!\n"
                "fn xdp_guard_eth(pkt: &[u8]) -> bool { !pkt.is_empty() }\n"
                "```\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_level10_prose_function_parity(lesson, bad_md, root, bad_errors)
            self.assertEqual(len(bad_errors), 2, bad_errors)
            self.assertTrue(any("`xdp_guard_udp_amp`" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("`missing_helper`" in e for e in bad_errors), bad_errors)

class TestLevel09CrateSymbolParity(unittest.TestCase):
    def test_repo_level09_lessons_pass_crate_symbol_parity(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        l9_dir = repo_root / "level-09-networking-crypto-and-pqc"
        errors: list[str] = []
        cache: dict[str, object] = {}
        for lesson in sorted(l9_dir.glob("0*.md")):
            verify_course.verify_level09_crate_symbol_parity(
                lesson,
                lesson.read_text(encoding="utf-8"),
                repo_root,
                errors,
                example_symbols_cache=cache,
            )
        self.assertEqual(errors, [])

    def test_synthetic_level09_crate_symbol_parity_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            tok_src = root / "examples" / "token-primitives" / "src"
            tok_src.mkdir(parents=True)
            (tok_src / "lib.rs").write_text(
                "pub struct CanonicalEd25519Key;\n"
                "pub struct Hs256Key;\n"
                "pub struct PasetoLocalKey;\n"
                "pub struct SecretBuffer;\n",
                encoding="utf-8",
            )
            pqc_src = root / "examples" / "level-09-crypto-pqc" / "src"
            pqc_src.mkdir(parents=True)
            (pqc_src / "lib.rs").write_text(
                "pub struct AeadOpener;\n"
                "pub struct SealedEnvelope;\n"
                "pub fn envelope_aad_len(_a: usize, _b: usize) -> usize { 0 }\n"
                "fn internal_only_helper() {}\n",
                encoding="utf-8",
            )

            l9_dir = root / "level-09-networking-crypto-and-pqc"
            l9_dir.mkdir(parents=True)
            lesson = l9_dir / "02b-cryptographic-token-security-jwt-paseto-oauth.md"

            good_md = (
                "### 4. كيف تجمع `token-primitives` هذه الثوابت في الإنتاج؟\n\n"
                "- تستخدم `Hs256Key` و `PasetoLocalKey` و `CanonicalEd25519Key` و `SecretBuffer`.\n"
                "- وتوفّر `examples/level-09-crypto-pqc/src/lib.rs` كلًا من `AeadOpener` و `SealedEnvelope` و `envelope_aad_len`.\n"
            )
            lesson.write_text(good_md, encoding="utf-8")
            ok_errors: list[str] = []
            verify_course.verify_level09_crate_symbol_parity(lesson, good_md, root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Negative 1: false VerifyingKey::verify_strict claim under token-primitives heading
            # even when an external inline snippet mentions VerifyingKey::verify_strict!
            bad_md = (
                "```rust\n"
                "// [خارجي: يتطلب ed25519-dalek]\n"
                "fn demo(k: VerifyingKey) { let _ = k.verify_strict(); }\n"
                "```\n\n"
                "### 4. كيف تجمع `token-primitives` هذه الثوابت في الإنتاج؟\n\n"
                "- تستخدم `Ed25519` دالة `VerifyingKey::verify_strict` وتخزن `MissingCrateType`.\n"
                "- وفي `examples/level-09-crypto-pqc/src/lib.rs` توجد `internal_only_helper` و `GhostEnvelope`.\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_level09_crate_symbol_parity(lesson, bad_md, root, bad_errors)
            self.assertTrue(
                any("VerifyingKey::verify_strict" in e and "level09-crate-symbol-parity" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("MissingCrateType" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("internal_only_helper" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("GhostEnvelope" in e for e in bad_errors),
                bad_errors,
            )

if __name__ == "__main__":
    unittest.main()
