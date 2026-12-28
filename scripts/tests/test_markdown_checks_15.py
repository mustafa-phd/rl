#!/usr/bin/env python3
"""Focused unit tests split from `test_markdown_checks.py` (part 15)."""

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


class TestWave3BSeat2PedagogyAndHygieneHardening(unittest.TestCase):
    def test_wave2c_opening_bypass_helpers_deleted(self) -> None:
        from verifier import markdown_checks

        self.assertFalse(hasattr(markdown_checks, "_DEFERRED_WAVE2C_OPENING_CRATES_RE"))
        self.assertFalse(hasattr(markdown_checks, "is_deferred_l05_extern"))

    def test_tightened_has_pre_opening_prose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-05-web-and-databases" / "01-demo.md"
            md.parent.mkdir(parents=True)
            # Only heading + HTML comment + horizontal rule before first Rust block -> fails
            weak = (
                "# 5.1\n\n"
                "<!-- comment -->\n"
                "---\n\n"
                "```rust\nlet x = 1;\n```\n\n"
                "## ملحق: تحصين\n\n"
                "تفاصيل.\n"
            )
            weak_errs: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(md, weak, root, weak_errs)
            self.assertTrue(
                any("opening-prose" in e or "Arabic prose" in e for e in weak_errs),
                weak_errs,
            )

            # Genuine Arabic prose sentence before first Rust block -> passes
            good = (
                "# 5.1\n\n"
                "يشرح هذا المثال كيف تحجز Rust الذاكرة بأمان قبل تشغيل البرنامج.\n\n"
                "```rust\nlet x = 1;\n```\n\n"
                "## ملحق: تحصين\n\n"
                "تفاصيل.\n"
            )
            good_errs: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(md, good, root, good_errs)
            self.assertEqual(good_errs, [])

    def test_core_snippet_line_cap_disabled_by_default_and_enforced_when_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-02-ownership-and-borrowing" / "01-demo.md"
            md.parent.mkdir(parents=True)
            long_snippet = "\n".join(f"let v{i} = {i};" for i in range(18))
            text = (
                "# 2.1\n\n"
                "## افتتاح\n\n"
                "شرح تمهيدي قبل الكود الأول.\n\n"
                "```rust\nlet a = 1;\n```\n\n"
                "شرح بعد الكود الأول.\n\n"
                "## قسم أساسي\n\n"
                "شرح تمهيدي قبل الكود الثاني.\n\n"
                f"```rust\n{long_snippet}\n```\n\n"
                "شرح بعد الكود الثاني.\n\n"
                "## ملحق: تفاصيل متقدمة\n\n"
                "شرح في الملحق.\n\n"
                f"```rust\n{long_snippet}\n```\n"
            )
            md.write_text(text, encoding="utf-8")
            default_errs: list[str] = []
            verify_course.verify_core_snippet_line_cap(md, text, root, default_errs)
            self.assertEqual(default_errs, [])

            explicit_errs: list[str] = []
            verify_course.verify_core_snippet_line_cap(
                md, text, root, explicit_errs, max_non_empty_lines=15
            )
            self.assertEqual(len(explicit_errs), 1, explicit_errs)
            self.assertIn("core-snippet-cap lint", explicit_errs[0])

    def test_post_code_walkthroughs_and_main_body_table_lead_ins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-03-types-and-traits" / "01-demo.md"
            md.parent.mkdir(parents=True)
            bad_text = (
                "# 3.1\n\n"
                "## القسم الأول\n\n"
                "شرح تمهيدي قبل الكود.\n\n"
                "```rust\nlet x = 1;\n```\n\n"
                "## جدول المقارنة\n\n"
                "| أ | ب |\n"
                "|---|---|\n"
                "| 1 | 2 |\n"
            )
            md.write_text(bad_text, encoding="utf-8")
            walk_errs: list[str] = []
            verify_course.verify_post_code_walkthroughs(md, bad_text, root, walk_errs)
            self.assertEqual(len(walk_errs), 1, walk_errs)
            self.assertIn("post-code-walkthrough lint", walk_errs[0])

            table_errs: list[str] = []
            verify_course.verify_main_body_table_lead_ins(md, bad_text, root, table_errs)
            self.assertEqual(len(table_errs), 1, table_errs)
            self.assertIn("table-lead-in lint", table_errs[0])

            good_text = (
                "# 3.1\n\n"
                "## القسم الأول\n\n"
                "شرح تمهيدي قبل الكود.\n\n"
                "```rust\nlet x = 1;\n```\n\n"
                "يوضّح هذا الكود تعريف المتغير `x`.\n\n"
                "## جدول المقارنة\n\n"
                "يُلخّص الجدول التالي الفروقات الأساسية:\n\n"
                "| أ | ب |\n"
                "|---|---|\n"
                "| 1 | 2 |\n"
            )
            ok_walk: list[str] = []
            ok_table: list[str] = []
            verify_course.verify_post_code_walkthroughs(md, good_text, root, ok_walk)
            verify_course.verify_main_body_table_lead_ins(md, good_text, root, ok_table)
            self.assertEqual(ok_walk, [])
            self.assertEqual(ok_table, [])

    def test_arabic_calque_lexicon_scans_prose_and_rust_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-09-networking-crypto-and-pqc" / "01-demo.md"
            md.parent.mkdir(parents=True)
            text = (
                "# 9.1\n\n"
                "نرسل البيانات على السلك دون تشفير.\n\n"
                "```rust\n"
                "// نرسل الإطار على السلك هنا\n"
                "let _ = 1;\n"
                "```\n"
            )
            md.write_text(text, encoding="utf-8")
            errs: list[str] = []
            verify_course.verify_arabic_terminology_hygiene(md, text, root, errs)
            self.assertEqual(len(errs), 2, errs)
            self.assertTrue(any("(in Rust comment)" in e for e in errs), errs)

    def test_core_snippet_line_cap_allows_readable_external_blocks_by_default_and_enforces_explicit_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-05-web-and-databases" / "01b-demo.md"
            md.parent.mkdir(parents=True)
            ext_16_lines = "\n".join(
                ["// [خارجي: يتطلب tonic = \"0.12\"]"]
                + [f"let v{i} = {i};" for i in range(15)]
            )
            text = (
                "# 5.1b\n\n"
                "## برنامجك الأول\n\n"
                "شرح تمهيدي.\n\n"
                "```rust\nlet x = 1;\n```\n\n"
                "## القسم الثاني\n\n"
                "شرح قبل الكود الخارجي.\n\n"
                f"```rust\n{ext_16_lines}\n```\n\n"
                "<details><summary>الحل</summary>\n\n"
                f"```rust\n{ext_16_lines}\n```\n\n"
                "</details>\n\n"
                "## ملحق: تفاصيل متقدمة\n\n"
                f"```rust\n{ext_16_lines}\n```\n"
            )
            md.write_text(text, encoding="utf-8")
            default_errs: list[str] = []
            verify_course.verify_core_snippet_line_cap(md, text, root, default_errs)
            self.assertEqual(default_errs, [])

            explicit_errs: list[str] = []
            verify_course.verify_core_snippet_line_cap(
                md, text, root, explicit_errs, max_non_empty_lines=15
            )
            self.assertEqual(len(explicit_errs), 2, explicit_errs)
            self.assertTrue(all("core-snippet-cap lint" in e for e in explicit_errs), explicit_errs)

            # Appendix block is allowed over 15 lines by default, while explicit cap still fires.
            app_default_errs: list[str] = []
            verify_course.verify_appendix_snippet_guardrails(md, text, root, app_default_errs)
            self.assertEqual(app_default_errs, [])

            app_explicit_errs: list[str] = []
            verify_course.verify_appendix_snippet_guardrails(
                md, text, root, app_explicit_errs, max_lines=15
            )
            self.assertEqual(len(app_explicit_errs), 1, app_explicit_errs)
            self.assertIn("appendix-snippet-cap lint", app_explicit_errs[0])
            self.assertIn("<= 15", app_explicit_errs[0])

    def test_wave9j_paired_inline_match_arms_and_appendix_walkthroughs(self) -> None:
        from verifier.markdown_checks.short_fn_main import _is_jammed_multi_statement_line

        self.assertTrue(
            _is_jammed_multi_statement_line("match res { Ok(x) => x, Err(_) => 0 }")
        )
        self.assertTrue(
            _is_jammed_multi_statement_line("Ok(x) => println!(\"{x}\"), Err(e) => eprintln!(\"{e}\"),")
        )
        # Macro rules / invocations with `=>` inside parens, brackets, or `ident! { ... }` are allowed.
        self.assertFalse(
            _is_jammed_multi_statement_line('let m = str_map! { "a" => 1, "b" => 2 };')
        )
        self.assertFalse(
            _is_jammed_multi_statement_line("let s = prop_oneof![1 => Just(1), 2 => Just(2)];")
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-03-types-and-traits" / "02-demo.md"
            md.parent.mkdir(parents=True)
            bad_appendix = (
                "# 3.2\n\n"
                "## القسم الأول\n\n"
                "شرح تمهيدي.\n\n"
                "```rust\nlet x = 1;\n```\n\n"
                "يوضّح هذا الكود المتغير `x`.\n\n"
                "## ملحق: تفاصيل متقدمة\n\n"
                "شرح قبل كود الملحق.\n\n"
                "```rust\nlet a = 1;\n```\n\n"
                "```rust\nlet b = 2;\n```\n\n"
                "### عنوان تالٍ في الملحق\n"
            )
            md.write_text(bad_appendix, encoding="utf-8")
            walk_errs: list[str] = []
            verify_course.verify_post_code_walkthroughs(md, bad_appendix, root, walk_errs)
            # Both appendix blocks lack an immediate walkthrough (first jumps to next code fence,
            # second jumps to next heading).
            self.assertEqual(len(walk_errs), 2, walk_errs)
            self.assertTrue(all("post-code-walkthrough lint" in e for e in walk_errs), walk_errs)

    def test_bincode_ban_covers_repo_wide_readmes_sources_scripts_and_workflows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            targets = [
                ("examples/README.md", "استخدم bincode للترميز السريع.\n"),
                ("exercises/README.md", "نعتمد bincode في التمرين.\n"),
                ("examples/demo/README.md", "Add bincode to Cargo.toml.\n"),
                ("مصادر.txt", "bincode documentation https://example.com\n"),
                ("scripts/demo.sh", "#!/usr/bin/env bash\necho bincode\n"),
                (".github/workflows/ci.yml", "name: ci\nrun: cargo test -p bincode\n"),
            ]
            for rel_str, content in targets:
                p = root / rel_str
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")
                errs: list[str] = []
                verify_course.verify_bincode_ban_markdown(p, content, root, errs)
                self.assertEqual(len(errs), 1, f"{rel_str}: {errs}")
                self.assertIn("sunset-crate lint", errs[0])

            # Advisory/warning and anti-pattern framing remain allowed.
            allowed_cases = [
                ("examples/README.md", "تجنّب bincode (RUSTSEC-2025-0141) واستخدم postcard.\n"),
                ("scripts/demo.sh", "# ❌ bincode\n"),
                (
                    "exercises/README.md",
                    "```toml\n# ❌ لا تستخدم\nbincode = \"1\"\n```\n",
                ),
            ]
            for rel_str, content in allowed_cases:
                p = root / rel_str
                errs_ok: list[str] = []
                verify_course.verify_bincode_ban_markdown(p, content, root, errs_ok)
                self.assertEqual(errs_ok, [], f"{rel_str}: {errs_ok}")

    def test_external_snippet_hygiene_scopes_multipart_chunks_and_prelude_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-10-os-nostd-and-ebpf" / "04-demo.md"
            md.parent.mkdir(parents=True)

            # Unrelated block defines `unrelated_helper`; `الجزء 1/2` must NOT inherit it.
            unrelated = verify_course.CodeBlock(
                file_path=md, line_no=5, end_line=9, fence_len=3, info="rust",
                body="fn unrelated_helper() -> u32 { 1 }\n",
            )
            chunk1_bad = verify_course.CodeBlock(
                file_path=md, line_no=12, end_line=18, fence_len=3, info="rust,ignore",
                body=(
                    "// [خارجي: الجزء 1/2 من foo/src/main.rs]\n"
                    "fn part_one() -> u32 { unrelated_helper() }\n"
                ),
            )
            chunk2_ok = verify_course.CodeBlock(
                file_path=md, line_no=22, end_line=28, fence_len=3, info="rust,ignore",
                body=(
                    "// [خارجي: الجزء 2/2 من foo/src/main.rs]\n"
                    "fn part_two() -> u32 { part_one() }\n"
                ),
            )
            errs: list[str] = []
            verify_course.verify_external_snippet_hygiene(
                md, [unrelated, chunk1_bad, chunk2_ok], root, errs
            )
            self.assertEqual(len(errs), 1, errs)
            self.assertIn("unrelated_helper", errs[0])

            # `::prelude::*` allows known prelude helpers (e.g. `any`) but flags unknown local helpers.
            prelude_ok = verify_course.CodeBlock(
                file_path=md, line_no=32, end_line=38, fence_len=3, info="rust",
                body=(
                    "// [خارجي: يتطلب proptest]\n"
                    "use proptest::prelude::*;\n"
                    "fn strat() -> impl Strategy<Value = u32> { any::<u32>() }\n"
                ),
            )
            prelude_bad = verify_course.CodeBlock(
                file_path=md, line_no=42, end_line=48, fence_len=3, info="rust",
                body=(
                    "// [خارجي: يتطلب proptest]\n"
                    "use proptest::prelude::*;\n"
                    "fn run() -> u32 { mystery_local_helper() }\n"
                ),
            )
            errs_prelude: list[str] = []
            verify_course.verify_external_snippet_hygiene(
                md, [prelude_ok, prelude_bad], root, errs_prelude
            )
            self.assertEqual(len(errs_prelude), 1, errs_prelude)
            self.assertIn("mystery_local_helper", errs_prelude[0])

    def test_arabic_terminology_hygiene_scans_rs_comments_under_examples_and_exercises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_ex = root / "examples" / "demo" / "src" / "lib.rs"
            bad_ex.parent.mkdir(parents=True)
            bad_ex_src = (
                "/// يشغّل المفاعل ويعشوائي اختيار المنفذ على السلك.\n"
                "pub fn demo() {}\n"
            )
            bad_ex.write_text(bad_ex_src, encoding="utf-8")
            errs: list[str] = []
            verify_course.verify_arabic_terminology_hygiene(bad_ex, bad_ex_src, root, errs)
            self.assertGreaterEqual(len(errs), 3, errs)
            self.assertTrue(all("(in Rust comment)" in e for e in errs), errs)

            clean_ex = root / "exercises" / "ex-demo" / "src" / "lib.rs"
            clean_ex.parent.mkdir(parents=True)
            clean_src = (
                "/// يشغّل Reactor ويختار عشوائيًا المنفذ عبر الشبكة.\n"
                "pub fn ok() {}\n"
            )
            clean_ex.write_text(clean_src, encoding="utf-8")
            ok_errs: list[str] = []
            verify_course.verify_arabic_terminology_hygiene(clean_ex, clean_src, root, ok_errs)
            self.assertEqual(ok_errs, [])

        from verifier.markdown_checks import let_underscore_drop

        self.assertFalse(
            hasattr(let_underscore_drop, "_PREEXISTING_RS_ARABIC_TERMINOLOGY_SITES"),
            "temporary .rs Arabic terminology allowlist must remain removed",
        )
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        real_errs: list[str] = []
        for sub in ("examples", "exercises"):
            for rs_file in sorted((repo_root / sub).rglob("*.rs")):
                if "target" in rs_file.parts:
                    continue
                verify_course.verify_arabic_terminology_hygiene(
                    rs_file, rs_file.read_text(encoding="utf-8"), repo_root, real_errs
                )
        self.assertEqual(real_errs, [])

    def test_l5_l6_opening_walkthrough_and_axum_curl_parity_guards(self) -> None:
        from verifier.markdown_checks import (
            verify_axum_curl_response_parity,
            verify_opening_walkthrough_symbol_parity,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-05-web-and-databases" / "01b-demo.md"
            md.parent.mkdir(parents=True)
            bad_wt = (
                "# 5.1b\n\n"
                "## برنامجك الأول\n\n"
                "شرح.\n\n"
                "```rust\n"
                "async fn call() { let _ = Endpoint::from_static(\"http://127.0.0.1\"); }\n"
                "```\n\n"
                "**ما يحدث خطوة خطوة:**\n"
                "1. يتصل `GreeterClient::connect` بالخادم.\n\n"
                "## 1. القسم الأول\n"
            )
            errs_wt: list[str] = []
            verify_opening_walkthrough_symbol_parity(md, bad_wt, root, errs_wt)
            self.assertGreaterEqual(len(errs_wt), 1, errs_wt)
            self.assertIn("opening-walkthrough-parity lint", errs_wt[0])

            good_wt = bad_wt.replace("GreeterClient::connect", "Endpoint::from_static")
            ok_wt: list[str] = []
            verify_opening_walkthrough_symbol_parity(md, good_wt, root, ok_wt)
            self.assertEqual(ok_wt, [])

            md6 = root / "level-06-web-and-application-security" / "04-demo.md"
            md6.parent.mkdir(parents=True)
            bad_axum = (
                "# 6.4\n\n"
                "```rust\n"
                "use axum::{Router, http::StatusCode, routing::get};\n"
                "async fn safe_webhook() -> StatusCode { StatusCode::OK }\n"
                "fn app() -> Router { Router::new().route(\"/w\", get(safe_webhook)) }\n"
                "```\n\n"
                "```bash\n"
                "curl -i http://127.0.0.1:3000/w\n"
                "# HTTP/1.1 200 OK\n"
                "# public target allowed\n"
                "```\n"
            )
            errs_axum: list[str] = []
            verify_axum_curl_response_parity(md6, bad_axum, root, errs_axum)
            self.assertEqual(len(errs_axum), 1, errs_axum)
            self.assertIn("axum-curl-parity lint", errs_axum[0])

            good_axum = bad_axum.replace(
                "-> StatusCode { StatusCode::OK }",
                "-> Result<&'static str, StatusCode> { Ok(\"public target allowed\") }",
            )
            ok_axum: list[str] = []
            verify_axum_curl_response_parity(md6, good_axum, root, ok_axum)
            self.assertEqual(ok_axum, [])

    def test_level09_pedagogy_terminology_and_open_record_guards(self) -> None:
        from verifier.markdown_checks import verify_level09_pedagogy_and_parity_guards

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = (
                root
                / "level-09-networking-crypto-and-pqc"
                / "02-classical-crypto-constant-time-and-zeroize.md"
            )
            md.parent.mkdir(parents=True)
            bad_l9 = (
                "# 9.2\n\n"
                "## 1. القسم الأول\n\n"
                "نرسل توكن للمصادقة دون مثال عملي أو شرح خطوة بخطوة.\n\n"
                "## ملحق: تحصين الإنتاج\n\n"
                "```rust\n"
                "pub fn open_record(id: &[u8]) -> Result<(), ()> { let _ = id; Ok(()) }\n"
                "```\n"
            )
            errs: list[str] = []
            verify_level09_pedagogy_and_parity_guards(md, bad_l9, root, errs)
            self.assertTrue(any("level09-terminology lint" in e for e in errs), errs)
            self.assertTrue(any("level09-section-snippet lint" in e for e in errs), errs)
            self.assertFalse(any("level09-section-walkthrough lint" in e for e in errs), errs)
            self.assertTrue(any("level09-open-record-parity lint" in e for e in errs), errs)

            good_l9 = (
                "# 9.2\n\n"
                "## 1. القسم الأول\n\n"
                "نستخدم رمز المصادقة (`Token`) بدلًا من توكن.\n\n"
                "```rust\n"
                "fn main() { println!(\"ok\"); }\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. يطبع البرنامج `ok`.\n\n"
                "## ملحق: تحصين الإنتاج\n\n"
                "```rust\n"
                "pub fn open_record(id: &[u8]) -> Result<(), &'static str> {\n"
                "    if id.len() > 64 { return Err(\"RecordIdTooLarge\"); }\n"
                "    Ok(())\n"
                "}\n"
                "```\n"
            )
            ok_errs: list[str] = []
            verify_level09_pedagogy_and_parity_guards(md, good_l9, root, ok_errs)
            self.assertEqual(ok_errs, [])

if __name__ == "__main__":
    unittest.main()
