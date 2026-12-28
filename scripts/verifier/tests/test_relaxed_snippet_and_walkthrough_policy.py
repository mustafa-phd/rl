#!/usr/bin/env python3
"""Regression tests confirming readable >15-line Rust snippets and natural prose pass.

Also verifies that anti-golfing, concept-first prose, post-code prose, walkthrough
identifier parity (when walkthroughs are present), and security guardrails remain
strictly enforced.
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[2]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.core import DEFAULT_MAX_RUST_BLOCK_LINES, extract_fenced_blocks  # noqa: E402
from verifier.markdown_checks import (  # noqa: E402
    verify_appendix_snippet_guardrails,
    verify_concept_first_opening,
    verify_core_snippet_line_cap,
    verify_l5_l6_l11_analogy_and_walkthrough_guards,
    verify_lesson_rust_line_lengths,
    verify_level09_pedagogy_and_parity_guards,
    verify_opening_fn_main_guard,
    verify_per_section_four_step_flow,
    verify_post_code_walkthroughs,
    verify_rebuilt_level_guardrails,
    verify_rust_block_length,
    verify_short_fn_main_wrappers,
    verify_walkthrough_identifier_parity,
)


class TestRelaxedSnippetAndWalkthroughPolicy(unittest.TestCase):
    """Verify relaxed >15-line snippet and natural prose policy plus preserved guardrails."""

    def test_readable_over_15_line_main_lesson_and_opening_snippets_pass_all_checks(self) -> None:
        self.assertEqual(DEFAULT_MAX_RUST_BLOCK_LINES, 0)

        # Readable 28-line opening runnable fn main() with descriptive identifiers and clear errors
        opening_rust = "\n".join(
            [
                "#[derive(Debug, PartialEq, Eq)]",
                "enum SessionError {",
                "    EmptyToken,",
                "    ExpiredTimestamp,",
                "}",
                "",
                "struct SessionRecord {",
                "    user_id: u64,",
                "    expires_at_epoch: u64,",
                "}",
                "",
                "fn validate_session(",
                "    raw_token: &str,",
                "    record: &SessionRecord,",
                "    current_epoch: u64,",
                ") -> Result<u64, SessionError> {",
                "    if raw_token.trim().is_empty() {",
                "        return Err(SessionError::EmptyToken);",
                "    }",
                "    if current_epoch >= record.expires_at_epoch {",
                "        return Err(SessionError::ExpiredTimestamp);",
                "    }",
                "    Ok(record.user_id)",
                "}",
                "",
                "fn main() {",
                "    let record = SessionRecord {",
                "        user_id: 42,",
                "        expires_at_epoch: 2_000,",
                "    };",
                '    let verified = validate_session("tok-valid", &record, 1_500);',
                '    println!("verified={verified:?}");',
                "    // verified=Ok(42)",
                "}",
            ]
        )
        self.assertGreater(len([ln for ln in opening_rust.splitlines() if ln.strip()]), 25)

        # Readable 22-line body Rust snippet without rigid 4-step headers
        body_rust = "\n".join(
            [
                "#[derive(Debug, PartialEq, Eq)]",
                "enum RateLimitDecision {",
                "    Allowed { remaining_tokens: u32 },",
                "    Rejected { retry_after_secs: u64 },",
                "}",
                "",
                "fn evaluate_request_budget(",
                "    available_tokens: u32,",
                "    request_cost: u32,",
                "    refill_window_secs: u64,",
                ") -> RateLimitDecision {",
                "    match available_tokens.checked_sub(request_cost) {",
                "        Some(remaining_tokens) => RateLimitDecision::Allowed {",
                "            remaining_tokens,",
                "        },",
                "        None => RateLimitDecision::Rejected {",
                "            retry_after_secs: refill_window_secs,",
                "        },",
                "    }",
                "}",
                "",
                "let decision = evaluate_request_budget(5, 2, 30);",
                "assert_eq!(decision, RateLimitDecision::Allowed { remaining_tokens: 3 });",
            ]
        )
        self.assertGreater(len([ln for ln in body_rust.splitlines() if ln.strip()]), 18)

        lesson_md = (
            "# 6.1 مصادقة الجلسات وحدود المعدل\n\n"
            "## 1. التحقق الصريح من الجلسة قبل منح الصلاحية\n\n"
            "يجب أن يرفض مسار المصادقة الرموز الفارغة والجلسات المنتهية بوضوح قبل إرجاع معرّف المستخدم "
            "حتى لا يتسرب أي قرار ضمني غير آمن عند فشل التحقق.\n\n"
            f"```rust\n{opening_rust}\n```\n\n"
            "يضمن هذا التصميم فشلًا مغلقًا عبر أخطاء صريحة وواضحة بدلًا من اختصار الأسماء أو دمج الأسطر.\n\n"
            "## 2. تقييم ميزانية الطلبات بأمان ضد الفيضان\n\n"
            "عند تطبيق حد المعدل نستخدم الطرح الآمن لمنع الالتفاف الرقمي وإرجاع قرار صريح يشرح سبب الرفض.\n\n"
            f"```rust\n{body_rust}\n```\n\n"
            "يفصل التعداد بين القبول والرفض بوضوح ويجعل الثابت الأمني قابلًا للقراءة والمراجعة.\n\n"
            "## ملحق: التحصين الإنتاجي\n\n"
            "يعيد الملحق استخدام النموذج نفسه لقياس أثر الحد الأقصى في بيئة الإنتاج:\n\n"
            f"```rust\n{body_rust}\n```\n\n"
            "تظل الشيفرة واضحة ومكتفية بذاتها دون الحاجة إلى ضغطها في 15 سطرًا.\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = (
                root
                / "level-06-web-and-application-security"
                / "01-authentication-identity-and-ato.md"
            )
            lesson.parent.mkdir(parents=True)
            lesson.write_text(lesson_md, encoding="utf-8")

            blocks = extract_fenced_blocks(lesson, lesson_md)
            rust_blocks = [b for b in blocks if b.info_tokens and b.info_tokens[0] == "rust"]
            self.assertEqual(len(rust_blocks), 3)

            errors: list[str] = []
            for blk in rust_blocks:
                verify_rust_block_length(blk, root, errors)
            verify_lesson_rust_line_lengths(lesson, rust_blocks, root, errors)
            verify_core_snippet_line_cap(lesson, lesson_md, root, errors)
            verify_rebuilt_level_guardrails(lesson, lesson_md, root, errors)
            verify_opening_fn_main_guard(lesson, lesson_md, root, errors)
            verify_short_fn_main_wrappers(lesson, lesson_md, root, errors)
            verify_concept_first_opening(lesson, lesson_md, root, errors)
            verify_appendix_snippet_guardrails(lesson, lesson_md, root, errors)
            verify_l5_l6_l11_analogy_and_walkthrough_guards(lesson, lesson_md, root, errors)
            verify_walkthrough_identifier_parity(lesson, lesson_md, root, errors)
            verify_per_section_four_step_flow(lesson, lesson_md, root, errors)
            verify_post_code_walkthroughs(lesson, lesson_md, root, errors)
            self.assertEqual(errors, [])

    def test_level09_readable_over_15_line_snippet_without_rigid_walkthrough_passes_and_security_stays(
        self,
    ) -> None:
        long_snippet = "\n".join(
            [
                "pub fn open_record(record_id: &[u8]) -> Result<usize, &'static str> {",
                "    if record_id.is_empty() {",
                '        return Err("empty record id");',
                "    }",
                "    if record_id.len() > 64 {",
                '        return Err("RecordIdTooLarge");',
                "    }",
                "    let mut checksum: usize = 0;",
                "    for byte in record_id {",
                "        checksum = checksum.wrapping_add(*byte as usize);",
                "    }",
                "    Ok(checksum)",
                "}",
                "",
                "fn main() {",
                '    let res = open_record(b"session-01");',
                '    println!("{res:?}");',
                "    // Ok(963)",
                "}",
            ]
        )
        md = (
            "# 9.2 التشفير الكلاسيكي\n\n"
            "## 1. التحقق من طول معرّف السجل قبل المعالجة\n\n"
            "نرفض أي معرّف سجل يتجاوز الحد الأقصى لحماية المحلل من استهلاك الذاكرة غير المنضبط.\n\n"
            f"```rust\n{long_snippet}\n```\n\n"
            "يضمن هذا الفحص وجود سقف ثابت لطول المعرّف دون الحاجة إلى عنوان خطوة بخطوة جامد.\n\n"
            "## ملحق: تحصين الإنتاج\n\n"
            "يعرض الملحق تنفيذ `open_record` الإنتاجي مع فحص الطول الصريح:\n\n"
            f"```rust\n{long_snippet}\n```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = (
                root
                / "level-09-networking-crypto-and-pqc"
                / "02-classical-crypto-constant-time-and-zeroize.md"
            )
            lesson.parent.mkdir(parents=True)
            lesson.write_text(md, encoding="utf-8")

            ok_errs: list[str] = []
            verify_level09_pedagogy_and_parity_guards(lesson, md, root, ok_errs)
            self.assertEqual(ok_errs, [])

            # Security invariant (RecordIdTooLarge check on open_record) remains enforced
            insecure_md = md.replace(
                '    if record_id.len() > 64 {\n        return Err("RecordIdTooLarge");\n    }\n',
                "",
            )
            sec_errs: list[str] = []
            verify_level09_pedagogy_and_parity_guards(lesson, insecure_md, root, sec_errs)
            self.assertTrue(any("level09-open-record-parity lint" in e for e in sec_errs), sec_errs)

    def test_anti_golfing_and_prose_presence_guardrails_remain_strictly_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            # Jammed multi-statement line still rejected
            golfed_md = (
                "# 5.1 درس\n\n"
                "## 1. مثال مضغوط\n\n"
                "شرح قبل الكود.\n\n"
                "```rust\n"
                "let a = 1; let b = 2;\n"
                "```\n\n"
                "شرح بعد الكود.\n"
            )
            blocks = [
                b
                for b in extract_fenced_blocks(lesson, golfed_md)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            golf_errs: list[str] = []
            verify_lesson_rust_line_lengths(lesson, blocks, root, golf_errs)
            self.assertTrue(any("jammed-rust-line lint" in e for e in golf_errs), golf_errs)

            # Missing prose before code and missing prose after code are still rejected
            no_prose_md = (
                "# 5.1 درس\n\n"
                "## 1. قسم بلا شرح\n\n"
                "```rust\n"
                "let value = 42;\n"
                "```\n\n"
                "## 2. قسم تالٍ\n"
            )
            cf_errs: list[str] = []
            verify_concept_first_opening(lesson, no_prose_md, root, cf_errs)
            self.assertTrue(any("zero preceding explanation" in e for e in cf_errs), cf_errs)

            post_errs: list[str] = []
            verify_post_code_walkthroughs(lesson, no_prose_md, root, post_errs)
            self.assertTrue(any("post-code-walkthrough lint" in e for e in post_errs), post_errs)

    def test_mechanical_walkthrough_headings_banned_and_4step_names_retired(self) -> None:
        from verifier.markdown_checks.core_snippet_line import (
            verify_no_mechanical_walkthrough_headings,
        )

        self.assertEqual(DEFAULT_MAX_RUST_BLOCK_LINES, 0)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            bad_md = (
                "# 5.1 درس\n\n"
                "## 1. القسم الأول\n\n"
                "مقدمة واضحة للمفهوم قبل الشيفرة.\n\n"
                "```rust\n"
                "let x = 1;\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. نُهيّئ `x`.\n\n"
                "### الخطوة 1: التهيئة\n"
                "شرح ميكانيكي.\n"
            )
            errs: list[str] = []
            verify_no_mechanical_walkthrough_headings(lesson, bad_md, root, errs)
            self.assertEqual(len(errs), 2, errs)
            self.assertTrue(all("mechanical-walkthrough-heading lint" in e for e in errs))

            # Natural prose and em-dash debugging headings (`### الخطوة 1 — ...`) pass
            good_md = (
                "# 5.1 درس\n\n"
                "## 1. القسم الأول\n\n"
                "مقدمة واضحة للمفهوم قبل الشيفرة.\n\n"
                "```rust\n"
                "let x = 1;\n"
                "```\n\n"
                "نُهيّئ المتغير `x` بالقيمة 1 في سياق طبيعي.\n\n"
                "### الخطوة 1 — كود معطوب\n"
                "تحليل تقرير Miri.\n"
            )
            good_errs: list[str] = []
            verify_no_mechanical_walkthrough_headings(lesson, good_md, root, good_errs)
            self.assertEqual(good_errs, [])


if __name__ == "__main__":
    unittest.main()
