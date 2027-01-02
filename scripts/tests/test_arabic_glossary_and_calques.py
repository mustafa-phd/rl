"""Regression tests for Arabic glossary hygiene, cache/cookie loanwords, calques, and first-use glossing."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks.arabic_glossary_registry import (
    BANNED_GENERIC_GLOSS_STEMS,
    CACHE_LOANWORD_RE,
    COOKIE_CALQUE_RE,
    COOKIE_LOANWORD_RE,
    PROSE_ACRONYM_EXEMPTIONS,
    TRACKED_GLOSSARY_TERMS,
    load_glossary_manifest,
    normalize_arabic_diacritics,
    render_glossary_markdown,
)
from verifier.markdown_checks.arabic_term_glossing import (
    verify_first_use_term_glossing,
    verify_glossary_registry_parity,
    verify_prose_acronym_coverage,
)
from verifier.markdown_checks.let_underscore_drop import verify_arabic_terminology_hygiene
from verifier.markdown_checks import web_and_level09_guards


class TestArabicGlossaryAndCalques(unittest.TestCase):
    """Covers GLOSSARY.md hygiene, word-bounded loanwords, context-aware calques, and first-use glossing."""

    def test_glossary_rejects_banned_arabizations_and_loanwords(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            glossary = root / "GLOSSARY.md"
            text = (
                "# قاموس المصطلحات\n\n"
                "| المصطلح | الشرح |\n"
                "| --- | --- |\n"
                "| Reactor | مفاعل الأحداث في Tokio |\n"
                "| Cache | الكاش المحلي للمعالج |\n"
                "| Cookie | كوكيز الجلسة |\n"
            )
            glossary.write_text(text, encoding="utf-8")
            errors: list[str] = []
            verify_arabic_terminology_hygiene(glossary, text, root, errors)
            joined = "\n".join(errors)
            self.assertIn("مفاعل", joined)
            self.assertIn("cache-loanword", joined)
            self.assertIn("cookie-loanword", joined)

    def test_cache_and_cookie_loanwords_respect_word_boundaries_and_allow_valid_roots(self) -> None:
        for bad in ("كاش", "الكاش", "للكاش", "وكاش", "كاشات", "بالكاش"):
            self.assertIsNotNone(CACHE_LOANWORD_RE.search(f"نستخدم {bad} هنا"), bad)
        for bad in ("كوكي", "كوكيز", "الكوكي", "بالكوكيز", "لكوكي"):
            self.assertIsNotNone(COOKIE_LOANWORD_RE.search(f"نخزّن {bad} هنا"), bad)

        for valid_root in ("كاشف الأخطاء", "الأداة الكاشفة", "وكاشف التسريب", "كاشفات الثغرات", "مكاشفة"):
            self.assertIsNone(CACHE_LOANWORD_RE.search(valid_root), valid_root)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lesson = root / "level-05-web-and-databases" / "01-sample.md"
            lesson.parent.mkdir(parents=True)
            safe_text = (
                "# 5.1 اختبار الحدود اللغوية\n\n"
                "يعمل كاشف الأخطاء مع الأداة الكاشفة بدقة عالية.\n"
                "لا تقل كاش في النصوص العربية، واستخدم الذاكرة المخبأة بدلًا من الكوكيز.\n"
                "المعرّف البرمجي `cache_key` داخل كود مضمّن لا يُحسب نصًا عربيًا.\n"
            )
            lesson.write_text(safe_text, encoding="utf-8")
            errors: list[str] = []
            verify_arabic_terminology_hygiene(lesson, safe_text, root, errors)
            self.assertEqual(errors, [])

    def test_context_aware_calque_rules_catch_calques_and_allow_legitimate_contexts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lesson = root / "level-04-concurrency-and-tokio" / "01-sample.md"
            lesson.parent.mkdir(parents=True)

            bad_text = (
                "# 4.1 اختبار الترجمات الحرفية\n\n"
                "يؤدي تسميم القفل إلى توقف البرنامج.\n"
                "يعمل سلك التنفيذ الرئيسي بالتوازي مع أسلاك العمل.\n"
                "أنشأنا غلاف برمجي حول الدالة الآمنة.\n"
                "يتحقق المصرف من قواعد الملكية قبل التشغيل.\n"
            )
            lesson.write_text(bad_text, encoding="utf-8")
            bad_errors: list[str] = []
            verify_arabic_terminology_hygiene(lesson, bad_text, root, bad_errors)
            joined = "\n".join(bad_errors)
            self.assertIn("poisoning-calque", joined)
            self.assertIn("thread-wire-calque", joined)
            self.assertIn("wrapper-calque", joined)
            self.assertIn("compiler-calque", joined)

            safe_text = (
                "# 4.1 سياقات عربية صحيحة\n\n"
                "نصدّ هجوم تسميم الذاكرة المخبأة (`Cache Poisoning`) وتسميم ترويسة `Host`.\n"
                "يتصل الحساس عبر سلك `SPI` وأسلاك `I2C` على دبوس `GPIO` مفتوح المصرف (`Open-Drain`).\n"
                "يعمل الغلاف التنفيذي (`Imperative Shell`) مع التشفير المغلّف وحساب مصرفي محمي.\n"
            )
            lesson.write_text(safe_text, encoding="utf-8")
            safe_errors: list[str] = []
            verify_arabic_terminology_hygiene(lesson, safe_text, root, safe_errors)
            self.assertEqual(safe_errors, [])

    def test_first_use_term_glossing_detects_bare_acronyms_and_accepts_glossed_prose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lesson = root / "level-09-networking-crypto-and-pqc" / "01-sample.md"
            lesson.parent.mkdir(parents=True)

            bare_text = (
                "# 9.1 درس تجريبي مع LLVM و Miri في العنوان\n\n"
                "يولّد LLVM شيفرة سريعة ويفحصها Miri.\n"
                "نستخدم gRPC مع Ed25519 ومولّد CSPRNG وHMAC.\n"
                "يدعم الخادم OAuth وWebAuthn وJWT وArgon2id ويمنع SSRF عبر FFI.\n"
            )
            lesson.write_text(bare_text, encoding="utf-8")
            errors: list[str] = []
            verify_first_use_term_glossing(lesson, bare_text, root, errors)
            joined = "\n".join(errors)
            for term in (
                "LLVM",
                "Miri",
                "gRPC",
                "Ed25519",
                "CSPRNG",
                "HMAC",
                "OAuth",
                "WebAuthn",
                "JWT",
                "Argon2id",
                "SSRF",
                "FFI",
            ):
                self.assertIn(f"`{term}`", joined)

            glossed_text = (
                "# 9.1 درس مشروح\n\n"
                "يولّد محرّك التحسين (`LLVM`) شيفرة سريعة ويفحصها مُفسّر Rust الرسمي (`Miri`).\n"
                "نستخدم بروتوكول استدعاء الإجراء البعيد (`gRPC`) مع توقيع (`Ed25519`) ومولّد أرقام عشوائية (`CSPRNG`) ورمز مصادقة الرسالة (`HMAC`).\n"
                "يدعم الخادم بروتوكول التفويض (`OAuth 2.0`) ومعيار مصادقة الويب (`WebAuthn`) ورموز الويب (`JWT`) وخوارزمية تجزئة كلمات المرور (`Argon2id`) ويمنع تزوير الطلبات (`SSRF`) عبر واجهة الدوال الأجنبية (`FFI`).\n\n"
                "في الفقرات اللاحقة يمكن ذكر LLVM وMiri وgRPC وJWT وFFI دون تكرار الشرح.\n\n"
                "```rust\n"
                "// Miri / LLVM / HKDF / ML-DSA inside fenced code are ignored\n"
                "let _ = 1;\n"
                "```\n\n"
                "المرجع في `examples/ml-dsa/HMAC_test` و[الرابط](https://example.com/HKDF/JWT).\n\n"
                "**المصادر:** [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)\n"
            )
            lesson.write_text(glossed_text, encoding="utf-8")
            glossed_errors: list[str] = []
            verify_first_use_term_glossing(lesson, glossed_text, root, glossed_errors)
            self.assertEqual(glossed_errors, [])

    def test_first_use_glossing_skips_glossary_and_enforces_root_and_level_readmes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            glossary = root / "GLOSSARY.md"
            glossary_text = "# قاموس المصطلحات\n\nنذكر LLVM و Miri و gRPC هنا.\n"
            glossary.write_text(glossary_text, encoding="utf-8")
            glossary_errors: list[str] = []
            verify_first_use_term_glossing(glossary, glossary_text, root, glossary_errors)
            self.assertEqual(glossary_errors, [], "GLOSSARY.md should be skipped")

            for rel in ("README.md", "level-01-foundations/README.md"):
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                text = "# العنوان\n\nنذكر LLVM و Miri و gRPC هنا.\n"
                path.write_text(text, encoding="utf-8")
                errors: list[str] = []
                verify_first_use_term_glossing(path, text, root, errors)
                joined = "\n".join(errors)
                for term in ("LLVM", "Miri", "gRPC"):
                    self.assertIn(f"`{term}`", joined, f"{rel} should enforce `{term}`")

    def test_glossary_registry_parity_passes_on_repo_and_flags_missing_acronym(self) -> None:
        self.assertGreaterEqual(len(TRACKED_GLOSSARY_TERMS), 80)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            glossary = root / "GLOSSARY.md"
            glossary.write_text(
                "# قاموس المصطلحات\n\n"
                "| المصطلح | الشرح |\n"
                "| --- | --- |\n"
                "| **LLVM** | محرّك تحسين |\n"
                "| **XYZZY** | مصطلح جديد غير مسجّل |\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_glossary_registry_parity(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("XYZZY", errors[0])

    def test_first_use_glossing_honors_exclude_context_for_redis_nx(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            redis_lesson = root / "level-05-web-and-databases" / "05-redis.md"
            redis_lesson.parent.mkdir(parents=True)
            redis_text = "# 5.5 Redis\n\nنستخدم أمر `Redis SET key val NX EX 30` لمنع التكرار.\n"
            redis_lesson.write_text(redis_text, encoding="utf-8")
            redis_errors: list[str] = []
            verify_first_use_term_glossing(redis_lesson, redis_text, root, redis_errors)
            self.assertEqual(redis_errors, [])

            elf_lesson = root / "level-11-offensive-defensive-and-binary-security" / "01-elf.md"
            elf_lesson.parent.mkdir(parents=True)
            elf_text = "# 11.1 ELF\n\nيفحص النظام حماية NX قبل التنفيذ.\n"
            elf_lesson.write_text(elf_text, encoding="utf-8")
            elf_errors: list[str] = []
            verify_first_use_term_glossing(elf_lesson, elf_text, root, elf_errors)
            self.assertEqual(len(elf_errors), 1)
            self.assertIn("`NX`", elf_errors[0])

    def test_token_loanword_legacy_ceilings_are_ratcheted_to_zero(self) -> None:
        self.assertFalse(hasattr(web_and_level09_guards, "_TOKEN_LOANWORD_LEGACY_CEILINGS"))
        self.assertGreaterEqual(len(TRACKED_GLOSSARY_TERMS), 25)

    def test_cookie_calque_detects_variants_and_allows_culinary_analogies_and_quotes(self) -> None:
        for bad in ("كعكة", "الكعكة", "كعكات", "الكعكات", "بالكعكات", "وكعكة", "لكعكة"):
            self.assertIsNotNone(COOKIE_CALQUE_RE.search(f"نحفظ الرمز في {bad} آمنة"), bad)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lesson = root / "level-05-web-and-databases" / "04-sample.md"
            lesson.parent.mkdir(parents=True)

            bad_text = (
                "# 5.4 اختبار ترجمة Cookie\n\n"
                "احفظ قيمة الجلسة في كعكة HttpOnly واحمِ المستخدم من سرقة الكعكات.\n"
            )
            lesson.write_text(bad_text, encoding="utf-8")
            bad_errors: list[str] = []
            verify_arabic_terminology_hygiene(lesson, bad_text, root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("cookie-calque", bad_errors[0])

            safe_text = (
                "# 2.2 تشبيه حسي مقبول\n\n"
                "**تشبيه حسي واضح:** مثل قوالب الكعك المرقّمة حسب المقاس.\n"
                "لا تقل كعكة في النصوص العربية، واستخدم ملف تعريف الارتباط بدلًا من الكعكات.\n"
                "المعرّف `cookie_jar` داخل كود مضمّن لا يُعدّ نصًا عربيًا.\n"
            )
            lesson.write_text(safe_text, encoding="utf-8")
            safe_errors: list[str] = []
            verify_arabic_terminology_hygiene(lesson, safe_text, root, safe_errors)
            self.assertEqual(safe_errors, [])

    def test_context_aware_rules_enforce_top_level_readme_and_capstone_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cases = (
                ("README.md", "هرمية الكاش والذاكرة الرئيسية.\n", "cache-loanword"),
                ("capstones/mini-cms/README.md", "نطاق لا يشارك كوكيز الجلسة.\n", "cookie-loanword"),
                ("principal-judgment/01-adr-writing.md", "قاعدة بيانات مع طبقة كاش Redis.\n", "cache-loanword"),
            )
            for rel, content, expected_rule in cases:
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
                errors: list[str] = []
                verify_arabic_terminology_hygiene(path, content, root, errors)
                joined = "\n".join(errors)
                self.assertIn(expected_rule, joined, rel)

    def test_compiler_calque_rejects_sink_terms_in_examples_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            readme = root / "examples" / "README.md"
            readme.parent.mkdir(parents=True)
            mixed_text = (
                "مصرف `SpanSink` صفري الكلفة ومصرف `AuditSink` للتدقيق.\n"
                "يتحقق المصرف من الأنواع قبل التشغيل.\n"
            )
            readme.write_text(mixed_text, encoding="utf-8")
            mixed_errors: list[str] = []
            verify_arabic_terminology_hygiene(readme, mixed_text, root, mixed_errors)
            self.assertEqual(len(mixed_errors), 2)
            for err in mixed_errors:
                self.assertIn("compiler-calque", err)

            safe_text = "وجهة تدقيق (`AuditSink`) ومصبّ امتدادات (`SpanSink`) صفري الكلفة.\n"
            readme.write_text(safe_text, encoding="utf-8")
            safe_errors: list[str] = []
            verify_arabic_terminology_hygiene(readme, safe_text, root, safe_errors)
            self.assertEqual(safe_errors, [])

    def test_terminology_rules_enforced_in_rust_comments_without_flagging_markdown_only_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rs_file = root / "examples" / "level-06-web-security" / "src" / "csrf.rs"
            rs_file.parent.mkdir(parents=True)
            rs_text = (
                "/// يتحقق من تطابق رمز الكعكة مع رمز الترويسة.\n"
                "// ❌ تحميل البايتكود عبر البروكسي من الكاش.\n"
                "// يعمل الكريت مع التوكن في صدفة النظام بقفل مسممة.\n"
                "// ملاحظة: المصرف يتحقق من أسلاك التنفيذ.\n"
                "pub fn verify() {}\n"
            )
            rs_file.write_text(rs_text, encoding="utf-8")
            errors: list[str] = []
            verify_arabic_terminology_hygiene(rs_file, rs_text, root, errors)
            joined = "\n".join(errors)
            for rule in (
                "cookie-calque",
                "bytecode-loanword",
                "proxy-loanword",
                "cache-loanword",
                "crate-loanword",
                "token-loanword",
                "shell-calque",
                "poisoned-adj-calque",
            ):
                self.assertIn(rule, joined, f"Expected `{rule}` in .rs comment")
            self.assertIn("(in Rust comment)", joined)
            self.assertNotIn("compiler-calque", joined)
            self.assertNotIn("thread-wire-calque", joined)

    def test_diacritic_normalization_fenced_blocks_and_wave13b_allowlists(self) -> None:
        self.assertEqual(normalize_arabic_diacritics("المُفاعِل"), "المفاعل")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lesson = root / "level-04-concurrency-and-tokio" / "09-sample.md"
            lesson.parent.mkdir(parents=True)
            bad_text = (
                "# 4.9 اختبار التشكيل والأسوار\n\n"
                "يدير المُفاعِل الأحداث في الخلفية.\n\n"
                "```console\n"
                "# ❌ تشغيل البايتكود خلف البروكسي داخل قشرة أوامر\n"
                "$ cargo run\n"
                "```\n\n"
                "```\n"
                "مخطط: الكريت يرسل التوكن إلى حالة مسممة\n"
                "```\n"
            )
            lesson.write_text(bad_text, encoding="utf-8")
            errors: list[str] = []
            verify_arabic_terminology_hygiene(lesson, bad_text, root, errors)
            joined = "\n".join(errors)
            for marker in (
                "مفاعل",
                "bytecode-loanword",
                "proxy-loanword",
                "shell-calque",
                "crate-loanword",
                "token-loanword",
                "poisoned-adj-calque",
            ):
                self.assertIn(marker, joined, f"Expected `{marker}` in errors:\n{joined}")

            safe_text = (
                "# 4.9 اختبار السياقات المسموحة\n\n"
                "يعمل كاشف الأخطاء مع الأداة الكاشفة حتى بلوغ الحد الأقصى.\n"
                "نصدّ هجوم بيانات مسممة وتسميم الذاكرة المخبأة، وتعلّم ASan المنطقة الحمراء (redzone) بأنها مسممة.\n"
                "لا تقل كاش ولا بايتكود ولا بروكسي في الشرح العربي.\n"
            )
            lesson.write_text(safe_text, encoding="utf-8")
            safe_errors: list[str] = []
            verify_arabic_terminology_hygiene(lesson, safe_text, root, safe_errors)
            self.assertEqual(safe_errors, [])

    def test_first_use_glossing_heading_followed_by_blank_line_vs_barriers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lesson = root / "level-09-networking-crypto-and-pqc" / "02-heading-gloss.md"
            lesson.parent.mkdir(parents=True)

            # Heading + blank line + glossed paragraph -> must pass
            good_text = (
                "# 9.2 درس تجريبي\n\n"
                "## محرّك LLVM\n\n"
                "يولّد محرّك التحسين `LLVM` شيفرة سريعة.\n"
            )
            lesson.write_text(good_text, encoding="utf-8")
            good_errors: list[str] = []
            verify_first_use_term_glossing(lesson, good_text, root, good_errors)
            self.assertEqual(good_errors, [])

            # Heading + blank line + subheading + glossed paragraph -> must fail
            subheading_text = (
                "# 9.2 درس تجريبي\n\n"
                "## قسم LLVM\n\n"
                "### نظرة عامة\n\n"
                "يولّد محرّك التحسين `LLVM` شيفرة سريعة.\n"
            )
            lesson.write_text(subheading_text, encoding="utf-8")
            sub_errors: list[str] = []
            verify_first_use_term_glossing(lesson, subheading_text, root, sub_errors)
            self.assertEqual(len(sub_errors), 1, sub_errors)
            self.assertIn("`LLVM`", sub_errors[0])

            # Heading + fenced code block + glossed paragraph -> must fail
            fenced_text = (
                "# 9.2 درس تجريبي\n\n"
                "## قسم LLVM\n\n"
                "```rust\n"
                "let _ = 1;\n"
                "```\n\n"
                "يولّد محرّك التحسين `LLVM` شيفرة سريعة.\n"
            )
            lesson.write_text(fenced_text, encoding="utf-8")
            fenced_errors: list[str] = []
            verify_first_use_term_glossing(lesson, fenced_text, root, fenced_errors)
            self.assertEqual(len(fenced_errors), 1, fenced_errors)
            self.assertIn("`LLVM`", fenced_errors[0])

            # Heading + blank line + unglossed paragraph -> must fail
            unglossed_text = (
                "# 9.2 درس تجريبي\n\n"
                "## قسم LLVM\n\n"
                "نستخدم LLVM مباشرة في هذا القسم.\n"
            )
            lesson.write_text(unglossed_text, encoding="utf-8")
            unglossed_errors: list[str] = []
            verify_first_use_term_glossing(lesson, unglossed_text, root, unglossed_errors)
            self.assertEqual(len(unglossed_errors), 1, unglossed_errors)
            self.assertIn("`LLVM`", unglossed_errors[0])

    def test_glossary_manifest_sync_and_26_new_acronyms(self) -> None:
        manifest = load_glossary_manifest(REPO_ROOT / "glossary.json")
        rendered = render_glossary_markdown(manifest)
        actual = (REPO_ROOT / "GLOSSARY.md").read_text(encoding="utf-8")
        self.assertEqual(actual, rendered, "GLOSSARY.md must match scripts/generate_glossary.py output")

        tracked = {entry.term for entry in TRACKED_GLOSSARY_TERMS}
        required_26 = (
            "AEAD", "TLB", "DSE", "UAF", "PAE", "ELF", "DTO", "DMA", "OOM",
            "TTL", "SSE", "HMAC-SHA256", "CRLF", "SIGSEGV", "AST", "TLS",
            "TCP", "UDP", "MAC", "CVE", "OTP", "TLV", "RTT", "NPO", "MSRV", "RAG",
        )
        for term in required_26:
            self.assertIn(term, tracked, f"Missing required acronym `{term}` in TRACKED_GLOSSARY_TERMS")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "glossary.json").write_text(
                (REPO_ROOT / "glossary.json").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (root / "GLOSSARY.md").write_text(rendered + "\n<!-- drift -->\n", encoding="utf-8")
            drift_errors: list[str] = []
            verify_glossary_registry_parity(root, drift_errors)
            self.assertTrue(
                any("out of sync" in err for err in drift_errors),
                f"Expected manifest drift error, got: {drift_errors}",
            )

    def test_prose_acronym_coverage_scanner_and_exemptions(self) -> None:
        self.assertIn("API", PROSE_ACRONYM_EXEMPTIONS)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files: list[Path] = []
            for idx in range(3):
                p = root / "level-05-web-and-databases" / f"0{idx + 1}-demo.md"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(
                    "# عنوان XQZV\n\n"
                    "نستخدم واجهة API مع بروتوكول FOOBAR في الشرح العربي.\n\n"
                    "```rust\nlet _ = \"ZQXW\";\n```\n\n"
                    "المعرّف `YTRW` ورابط https://example.com/VBNM لا يُعدّان نثرًا.\n\n"
                    "**المصادر:** مرجع KJHGF القياسي.\n",
                    encoding="utf-8",
                )
                files.append(p)
            errs: list[str] = []
            verify_prose_acronym_coverage(root, files, errs)
            joined = "\n".join(errs)
            self.assertIn("`FOOBAR`", joined)
            for ignored in ("API", "XQZV", "ZQXW", "YTRW", "VBNM", "KJHGF"):
                self.assertNotIn(f"`{ignored}`", joined)

    def test_first_use_glossing_covers_companion_readmes_and_principal_judgment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            targets = (
                "capstones/mini-cms/README.md",
                "examples/README.md",
                "exercises/README.md",
                "principal-judgment/01-demo.md",
            )
            for rel in targets:
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                text = "# عنوان\n\nنعتمد AEAD و TLB مباشرة في التصميم.\n"
                p.write_text(text, encoding="utf-8")
                errs: list[str] = []
                verify_first_use_term_glossing(p, text, root, errs)
                joined = "\n".join(errs)
                self.assertIn("`AEAD`", joined, rel)
                self.assertIn("`TLB`", joined, rel)

    def test_first_use_glossing_skips_html_comments_between_heading_and_prose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p = root / "level-10-os-nostd-and-ebpf" / "01-demo.md"
            p.parent.mkdir(parents=True, exist_ok=True)
            text = (
                "# درس تجريبي\n\n"
                "## 1. ذاكرة MMIO\n"
                "<!-- تعليق سطري واحد -->\n"
                "<!--\n"
                "تعليق متعدد الأسطر\n"
                "-->\n\n"
                "يصل المعالج إلى العتاد عبر الإدخال والإخراج المعنون بالذاكرة مباشرةً.\n"
            )
            p.write_text(text, encoding="utf-8")
            errs: list[str] = []
            verify_first_use_term_glossing(p, text, root, errs)
            self.assertEqual(errs, [])

    def test_glossary_registry_parity_detects_missing_rows_duplicates_and_broken_links(self) -> None:
        import json

        def _make_manifest(
            *,
            rows: list[dict[str, str]],
            tracked_terms: list[dict[str, str]],
        ) -> dict[str, object]:
            return {
                "title": "# قاموس المصطلحات",
                "subtitle": "مرجع المصطلحات التقنية.",
                "usage_note": "استخدم هذا القاموس للمرجعية.",
                "sections": [
                    {
                        "heading": "## القسم الأول",
                        "rows": rows,
                    }
                ],
                "footer_links": ["- [الصفحة الرئيسية](README.md)"],
                "tracked_terms": tracked_terms,
                "prose_acronym_exemptions": [],
            }

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            level_readme = root / "level-01-foundations" / "README.md"
            level_readme.parent.mkdir(parents=True, exist_ok=True)
            level_readme.write_text("# Level 1\n", encoding="utf-8")

            # 1) tracked_terms entry missing from sections[*].rows + duplicate tracked_terms
            manifest = _make_manifest(
                rows=[
                    {
                        "display": "**LLVM**",
                        "definition_ar": "محرّك تحسين",
                        "level_link": "[المستوى 1](level-01-foundations/README.md)",
                    },
                ],
                tracked_terms=[
                    {
                        "term": "LLVM",
                        "level_link": "[المستوى 1](level-01-foundations/README.md)",
                    },
                    {
                        "term": "LLVM",
                        "level_link": "[المستوى 1](level-01-foundations/README.md)",
                    },
                    {
                        "term": "Miri",
                        "level_link": "[المستوى 1](level-01-foundations/README.md)",
                    },
                ],
            )
            (root / "glossary.json").write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")
            (root / "GLOSSARY.md").write_text(render_glossary_markdown(manifest), encoding="utf-8")
            errors: list[str] = []
            verify_glossary_registry_parity(root, errors)
            joined = "\n".join(errors)
            self.assertIn("duplicate tracked_terms entry `LLVM`", joined)
            self.assertIn("tracked term `Miri` is missing from sections[*].rows", joined)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            level_readme = root / "level-01-foundations" / "README.md"
            level_readme.parent.mkdir(parents=True, exist_ok=True)
            level_readme.write_text("# Level 1\n", encoding="utf-8")

            # 2) duplicate rows in sections[*].rows and GLOSSARY.md
            manifest = _make_manifest(
                rows=[
                    {
                        "display": "**LLVM**",
                        "definition_ar": "محرّك تحسين",
                        "level_link": "[المستوى 1](level-01-foundations/README.md)",
                    },
                    {
                        "display": "**LLVM**",
                        "definition_ar": "محرّك تحسين مكرر",
                        "level_link": "[المستوى 1](level-01-foundations/README.md)",
                    },
                ],
                tracked_terms=[
                    {
                        "term": "LLVM",
                        "level_link": "[المستوى 1](level-01-foundations/README.md)",
                    },
                ],
            )
            (root / "glossary.json").write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")
            (root / "GLOSSARY.md").write_text(render_glossary_markdown(manifest), encoding="utf-8")
            errors = []
            verify_glossary_registry_parity(root, errors)
            joined = "\n".join(errors)
            self.assertIn("duplicate row `**LLVM**` in sections[*].rows", joined)
            self.assertIn("duplicate glossary row `**LLVM**`", joined)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            level1 = root / "level-01-foundations" / "README.md"
            level2 = root / "level-02-ownership-and-borrowing" / "README.md"
            level1.parent.mkdir(parents=True, exist_ok=True)
            level2.parent.mkdir(parents=True, exist_ok=True)
            level1.write_text("# Level 1\n", encoding="utf-8")
            level2.write_text("# Level 2\n", encoding="utf-8")

            # 3) broken level_link target + mismatched level_link between tracked_terms and sections[*].rows
            manifest = _make_manifest(
                rows=[
                    {
                        "display": "**LLVM**",
                        "definition_ar": "محرّك تحسين",
                        "level_link": "[المستوى 1](level-01-foundations/README.md)",
                    },
                    {
                        "display": "**Miri**",
                        "definition_ar": "مفسّر",
                        "level_link": "[المستوى 99](level-99-missing/README.md)",
                    },
                ],
                tracked_terms=[
                    {
                        "term": "LLVM",
                        "level_link": "[المستوى 2](level-02-ownership-and-borrowing/README.md)",
                    },
                    {
                        "term": "Miri",
                        "level_link": "[المستوى 99](level-99-missing/README.md)",
                    },
                ],
            )
            (root / "glossary.json").write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")
            (root / "GLOSSARY.md").write_text(render_glossary_markdown(manifest), encoding="utf-8")
            errors = []
            verify_glossary_registry_parity(root, errors)
            joined = "\n".join(errors)
            self.assertIn("level-99-missing/README.md", joined)
            self.assertIn("tracked term `LLVM` level_link", joined)
            self.assertIn("does not match sections[*].rows", joined)

    def test_glossary_registry_parity_rejects_banned_generic_gloss_stems(self) -> None:
        import json

        expected_banned = {"ذاكر", "بايت", "واجه", "نظام", "مسار", "ملف"}
        self.assertTrue(expected_banned.issubset(BANNED_GENERIC_GLOSS_STEMS))

        # Live glossary manifest must not contain any banned generic stem.
        for spec in TRACKED_GLOSSARY_TERMS:
            for stem in spec.gloss_stems:
                self.assertNotIn(
                    normalize_arabic_diacritics(stem).strip(),
                    BANNED_GENERIC_GLOSS_STEMS,
                    f"Live glossary term `{spec.term}` uses banned generic stem `{stem}`",
                )

        # Synthetic glossary with banned stems must be rejected by parity check.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            level1 = root / "level-01-foundations" / "README.md"
            level1.parent.mkdir(parents=True, exist_ok=True)
            level1.write_text("# Level 1\n", encoding="utf-8")
            manifest = {
                "title": "# قاموس المصطلحات",
                "subtitle": "مرجع المصطلحات التقنية.",
                "usage_note": "استخدم هذا القاموس للمرجعية.",
                "sections": [
                    {
                        "heading": "## القسم الأول",
                        "rows": [
                            {
                                "display": "**DRAM**",
                                "definition_ar": "ذاكرة الوصول العشوائي الديناميكية",
                                "level_link": "[المستوى 1](level-01-foundations/README.md)",
                            },
                            {
                                "display": "**BPE**",
                                "definition_ar": "ترميز أزواج البايتات",
                                "level_link": "[المستوى 1](level-01-foundations/README.md)",
                            },
                        ],
                    }
                ],
                "footer_links": ["- [الصفحة الرئيسية](README.md)"],
                "tracked_terms": [
                    {
                        "term": "DRAM",
                        "gloss_stems": ["ذاكر"],
                        "level_link": "[المستوى 1](level-01-foundations/README.md)",
                    },
                    {
                        "term": "BPE",
                        "gloss_stems": ["بايت"],
                        "level_link": "[المستوى 1](level-01-foundations/README.md)",
                    },
                ],
                "prose_acronym_exemptions": [],
            }
            (root / "glossary.json").write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")
            (root / "GLOSSARY.md").write_text(render_glossary_markdown(manifest), encoding="utf-8")
            errors: list[str] = []
            verify_glossary_registry_parity(root, errors)
            joined = "\n".join(errors)
            self.assertIn("`DRAM`", joined)
            self.assertIn("`ذاكر`", joined)
            self.assertIn("`BPE`", joined)
            self.assertIn("`بايت`", joined)
            self.assertIn("banned generic gloss_stem", joined)

    def test_local_arabic_gloss_tautology_repo_bound_glossary_longest_first_and_slash_acronyms(self) -> None:
        from verifier.markdown_checks.arabic_prose_coverage import (
            _has_local_arabic_gloss,
            verify_prose_acronym_coverage,
        )
        from verifier.markdown_checks.arabic_prose_coverage import _build_combined_glossary_regex

        # 1. Tautology fix: cue alone ("وهو") with only 1 non-cue Arabic word is NOT a gloss
        tautology_line = "وهو `Foo` في."
        self.assertFalse(
            _has_local_arabic_gloss(tautology_line, tautology_line.index("Foo"), tautology_line.index("Foo") + 3)
        )
        glossed_line = "`Foo` وهو أداة تحليل سريعة."
        self.assertTrue(
            _has_local_arabic_gloss(glossed_line, glossed_line.index("Foo"), glossed_line.index("Foo") + 3)
        )

        # 2. Longest-first glossary regex matches HMAC-SHA256 before HMAC
        import json
        import re
        from verifier.markdown_checks.arabic_glossary_registry import GlossaryTermSpec

        specs = (
            GlossaryTermSpec("HMAC", re.compile(r"(?<![A-Za-z0-9_])HMAC(?![A-Za-z0-9_])"), ("توقيع",), ""),
            GlossaryTermSpec("HMAC-SHA256", re.compile(r"(?<![A-Za-z0-9_])HMAC-SHA256(?![A-Za-z0-9_])"), ("توقيع",), ""),
        )
        combo_re = _build_combined_glossary_regex(specs)
        m = combo_re.search("توقيع HMAC-SHA256 محمي.")
        self.assertIsNotNone(m)
        self.assertEqual(m.group(0), "HMAC-SHA256")

        # 3. Repo-bound glossary.json & slash-joined uppercase acronyms (FOO/BAR)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = {
                "tracked_terms": [
                    {
                        "term": "CUSTOMTERM",
                        "gloss_stems": ["مخصص"],
                        "level_link": "[المستوى 1](level-01-foundations/README.md)",
                    }
                ],
                "prose_acronym_exemptions": [],
            }
            (root / "glossary.json").write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            md_text = (
                "# 1.1 اختبار\n\n"
                "يستخدم النظام CUSTOMTERM ويدعم FOO/BAR في التوجيه.\n"
            )
            lesson.write_text(md_text, encoding="utf-8")

            gloss_errs: list[str] = []
            verify_first_use_term_glossing(lesson, md_text, root, gloss_errs)
            self.assertTrue(any("`CUSTOMTERM`" in e for e in gloss_errs), gloss_errs)

            cov_errs: list[str] = []
            verify_prose_acronym_coverage(root, [lesson], cov_errs)
            joined_cov = "\n".join(cov_errs)
            self.assertIn("`FOO`", joined_cov)
            self.assertIn("`BAR`", joined_cov)

    def test_code_aware_backtick_classifier_and_mutex_calque_ban(self) -> None:
        from verifier.markdown_checks.arabic_prose_coverage import (
            is_code_backtick_span,
            verify_prose_acronym_coverage,
        )
        from verifier.markdown_checks.let_underscore_drop import (
            verify_arabic_terminology_hygiene,
        )

        # Code-aware backtick classifier distinguishes code tokens from prose acronyms
        self.assertTrue(is_code_backtick_span("FOO_BAR"))
        self.assertTrue(is_code_backtick_span("std::io::Error"))
        self.assertTrue(is_code_backtick_span("TCP::bind"))
        self.assertTrue(is_code_backtick_span("cargo test"))
        self.assertTrue(is_code_backtick_span("0xFF"))
        self.assertFalse(is_code_backtick_span("HTTP"))
        self.assertFalse(is_code_backtick_span("TLS"))
        self.assertFalse(is_code_backtick_span("JSON"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            # 1) Backticked code identifiers are ignored; unbackticked unregistered prose acronym is flagged
            md_prose = (
                "# 1.1 اختبار\n\n"
                "نستخدم الثابت (`FOO_BAR`) والدالة (`std::sync::Mutex`) في هذا المثال، "
                "لكن نكتب اختصار بروتوكول غير مسجّل مثل ZXQ.\n"
            )
            lesson.write_text(md_prose, encoding="utf-8")
            cov_errs: list[str] = []
            verify_prose_acronym_coverage(root, [lesson], cov_errs)
            self.assertTrue(any("ZXQ" in e for e in cov_errs), cov_errs)
            self.assertFalse(any("FOO_BAR" in e for e in cov_errs), cov_errs)
            self.assertFalse(any("std::sync::Mutex" in e for e in cov_errs), cov_errs)

            # 2) Ban `قفل متبادل` in favor of `قفل استبعاد متبادل`
            bad_calque = "# 1.1 اختبار\n\nنحمي الحالة المشتركة باستخدام قفل متبادل.\n"
            calque_errs: list[str] = []
            verify_arabic_terminology_hygiene(lesson, bad_calque, root, calque_errs)
            self.assertTrue(
                any("قفل استبعاد متبادل" in e for e in calque_errs),
                calque_errs,
            )

            good_calque = "# 1.1 اختبار\n\nنحمي الحالة المشتركة باستخدام قفل استبعاد متبادل.\n"
            good_errs: list[str] = []
            verify_arabic_terminology_hygiene(lesson, good_calque, root, good_errs)
            self.assertEqual(good_errs, [])

    def test_level06_seven_acronyms_tracked_and_ihdr_not_exempted(self) -> None:
        self.assertNotIn("IHDR", PROSE_ACRONYM_EXEMPTIONS)
        self.assertIn("EOI", PROSE_ACRONYM_EXEMPTIONS)
        self.assertIn("SOS", PROSE_ACRONYM_EXEMPTIONS)

        tracked = {entry.term for entry in TRACKED_GLOSSARY_TERMS}
        for term in ("PHC", "BOM", "ZWSP", "IHDR", "IIS", "CNAME", "IMDS", "I2C", "GPIO"):
            self.assertIn(
                term,
                tracked,
                f"Missing required tracked acronym `{term}` in TRACKED_GLOSSARY_TERMS",
            )

    def test_structural_first_use_glossing_rejects_coincidental_stem_without_local_gloss(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lesson = root / "level-07-unsafe-ffi-and-miri" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            # Contains a valid gloss_stem ("محرّك التحسين") on the same line,
            # but NOT structurally bound to `LLVM` via parentheses/dash gloss syntax.
            coincidental_text = (
                "# 7.1 اختبار الشرح البنيوي\n\n"
                "يعمل محرّك التحسين على تسريع الحلقات، وقد يحذف `LLVM` هذه القراءة.\n"
            )
            lesson.write_text(coincidental_text, encoding="utf-8")
            bad_errors: list[str] = []
            verify_first_use_term_glossing(lesson, coincidental_text, root, bad_errors)
            self.assertEqual(len(bad_errors), 1, bad_errors)
            self.assertIn("`LLVM`", bad_errors[0])

            # Structurally bound gloss must pass cleanly.
            structural_text = (
                "# 7.1 اختبار الشرح البنيوي\n\n"
                "قد يحذف محرّك التحسين (`LLVM`) هذه القراءة أثناء البناء.\n"
            )
            lesson.write_text(structural_text, encoding="utf-8")
            good_errors: list[str] = []
            verify_first_use_term_glossing(lesson, structural_text, root, good_errors)
            self.assertEqual(good_errors, [])

    def test_glossary_parity_rejects_tautological_gloss_stems(self) -> None:
        import copy
        import json

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = copy.deepcopy(load_glossary_manifest(REPO_ROOT / "glossary.json"))
            manifest["tracked_terms"][0]["gloss_stems"].append(
                f"بروتوكول {manifest['tracked_terms'][0]['term']}"
            )
            bad_term = manifest["tracked_terms"][0]["term"]
            (root / "glossary.json").write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")
            (root / "GLOSSARY.md").write_text(render_glossary_markdown(manifest), encoding="utf-8")

            errors: list[str] = []
            verify_glossary_registry_parity(root, errors)
            self.assertTrue(
                any("tautological gloss_stem" in err and f"`{bad_term}`" in err for err in errors),
                f"Expected tautological gloss_stem error for {bad_term}, got: {errors}",
            )

    def test_syn_cookie_file_calque_rejects_file_wording_and_allows_tokens_and_quotes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lesson = root / "level-20-network-edge-and-protocols" / "03-sample.md"
            lesson.parent.mkdir(parents=True)

            bad_md = (
                "## 3. دورة حياة `TCP`: حالة `TIME_WAIT` وملفات `SYN Cookies`\n\n"
                "تولّد الخوادم ملفات SYN Cookie بلا حالة لمقاومة الفيضان.\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            md_errors: list[str] = []
            verify_arabic_terminology_hygiene(lesson, bad_md, root, md_errors)
            self.assertEqual(len(md_errors), 2, md_errors)
            for err in md_errors:
                self.assertIn("syn-cookie-file-calque", err)

            safe_md = (
                "## 3. دورة حياة `TCP`: حالة `TIME_WAIT` ورموز `SYN Cookies`\n\n"
                "تولّد الخوادم رموز `SYN Cookie` بلا حالة داخل `server_isn`.\n"
                "لا تقل ملفات `SYN Cookies` بل استخدم رموز `SYN Cookies`.\n"
            )
            lesson.write_text(safe_md, encoding="utf-8")
            safe_md_errors: list[str] = []
            verify_arabic_terminology_hygiene(lesson, safe_md, root, safe_md_errors)
            self.assertEqual(safe_md_errors, [])

            rs_file = root / "examples" / "level-20-network-edge" / "src" / "transport.rs"
            rs_file.parent.mkdir(parents=True)
            bad_rs = (
                "/// مولّد ومدقّق ملفات `SYN Cookie` بلا حالة.\n"
                "pub struct SynCookieEngine;\n"
                "/// يُصدر رقم تتابع ابتدائي مشفَّر كملف `SYN Cookie`.\n"
                "pub fn issue() {}\n"
            )
            rs_file.write_text(bad_rs, encoding="utf-8")
            rs_errors: list[str] = []
            verify_arabic_terminology_hygiene(rs_file, bad_rs, root, rs_errors)
            self.assertEqual(len(rs_errors), 2, rs_errors)
            for err in rs_errors:
                self.assertIn("syn-cookie-file-calque", err)
                self.assertIn("(in Rust comment)", err)

            safe_rs = (
                "/// مولّد ومدقّق رموز `SYN Cookie` بلا حالة.\n"
                "/// يُصدر رقم تتابع ابتدائي مشفَّر كرمز `SYN Cookie`.\n"
                "pub struct SynCookieEngine;\n"
            )
            rs_file.write_text(safe_rs, encoding="utf-8")
            safe_rs_errors: list[str] = []
            verify_arabic_terminology_hygiene(rs_file, safe_rs, root, safe_rs_errors)
            self.assertEqual(safe_rs_errors, [])


if __name__ == "__main__":
    unittest.main()
