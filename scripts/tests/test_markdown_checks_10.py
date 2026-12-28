#!/usr/bin/env python3
"""Focused unit tests split from `test_markdown_checks.py` (part 10)."""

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


class TestLetUnderscoreDropMythGuardrail(unittest.TestCase):
    def test_flags_arabic_and_english_drop_myth_claims_in_md_and_rs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-04-concurrency-and-tokio" / "demo.md"
            md.parent.mkdir(parents=True)
            md_text = (
                "# Demo\n\n"
                "احذر من خطأ `let _ = permit;` (الذي يُسقط التصريح فورًا قبل تشغيل `work`).\n"
                "Writing `let _ = guard;` drops the mutex guard immediately.\n\n"
                "```rust\n"
                "let _ = lock; // releases the lock immediately\n"
                "```\n"
            )
            md.write_text(md_text, encoding="utf-8")
            md_errors: list[str] = []
            verify_course.verify_let_underscore_drop_myth(md, md_text, root, md_errors)
            self.assertEqual(len(md_errors), 3, md_errors)
            self.assertTrue(all("let-underscore-drop-myth lint" in e for e in md_errors), md_errors)

            rs = root / "exercises" / "ex-04-atomics" / "src" / "demo.rs"
            rs.parent.mkdir(parents=True)
            rs_text = (
                "//! أو إسقاطه مبكرًا بـ `let _ = permit;`، حتى لا يتحرّر التصريح أثناء العمل\n"
                "/// `let _ = guard;` unlocks the mutex immediately.\n"
            )
            rs.write_text(rs_text, encoding="utf-8")
            rs_errors: list[str] = []
            verify_course.verify_let_underscore_drop_myth(rs, rs_text, root, rs_errors)
            self.assertEqual(len(rs_errors), 2, rs_errors)

    def test_allows_accurate_negations_and_temporary_expressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-04-concurrency-and-tokio" / "clean.md"
            md.parent.mkdir(parents=True)
            md_text = (
                "# Clean\n\n"
                "النمط `_` في `let _ = permit;` **لا ينقل ولا يُسقط** المتغير المحلي `permit` فورًا!\n"
                "بينما يُخطئ كثيرون في فهم سلوك `let _ = permit;` ويظنّون أنه يُسقط التصريح فورًا.\n"
                "`let _ = permit;` does NOT drop the permit immediately; use `drop(permit)` instead.\n"
                "`let _ = acquire_temp();` drops the temporary immediately at the semicolon.\n"
            )
            md.write_text(md_text, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_let_underscore_drop_myth(md, md_text, root, errors)
            self.assertEqual(errors, [])

            rs = root / "examples" / "demo" / "src" / "lib.rs"
            rs.parent.mkdir(parents=True)
            rs_text = (
                "// `let _ = permit;` لا تُسقط `permit` فورًا؛ لتحرير فوري استدعِ `drop(permit)`\n"
                "// `let _ = permit;` must NOT release the semaphore permit immediately\n"
                "let _ = std::fs::remove_file(\"tmp\"); // drops result immediately\n"
            )
            rs.write_text(rs_text, encoding="utf-8")
            rs_errors: list[str] = []
            verify_course.verify_let_underscore_drop_myth(rs, rs_text, root, rs_errors)
            self.assertEqual(rs_errors, [])

    def test_catches_previously_missed_level4_phrasings_and_multiline_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-04-concurrency-and-tokio" / "missed.md"
            md.parent.mkdir(parents=True)
            md_text = (
                "# Missed Phrasings\n\n"
                "- **الفارق القاتل بين `let _permit = permit;` و `let _ = permit;`:** "
                "الربط باسمٍ (`_permit`) يبقي القيمة حيةً حتى نهاية النطاق، "
                "أمّا النمط المهمل `_` فيُسقط التصريح **فورًا عند الفاصلة المنقوطة** قبل بدء العمل الحاجب أصلًا!\n"
                "### خطأ قريب (Near-Miss): إسقاط التصريح (`let _ = permit;`) قبل بدء العمل الحاجب يكسر سقف التزامن\n"
                "**لماذا يفشل وقت التشغيل؟** النمط `let _ = permit;` لا ينشئ متغيرًا حيًا؛ "
                "بل ينقل `permit` ويُسقطه فورًا في نفس السطر قبل بدء العمل الحاجب.\n"
                "`let _ = permit;` تُسقط التصريح فورًا قبل تشغيل العمل.\n"
                "`let _ = tx;` releases the sender on the same line at the semicolon.\n\n"
                "```rust\n"
                "let _ = permit; // ❌ سقط التصريح هنا فورًا قبل الدخول إلى العمل الحاجب!\n"
                "// تجنّب كتابة `let _ = guard;` لأنه\n"
                "// يُسقط الحارس فورًا قبل بدء العمل\n"
                "```\n"
            )
            md.write_text(md_text, encoding="utf-8")
            md_errors: list[str] = []
            verify_course.verify_let_underscore_drop_myth(md, md_text, root, md_errors)
            self.assertEqual(len(md_errors), 7, md_errors)
            self.assertTrue(all("let-underscore-drop-myth lint" in e for e in md_errors), md_errors)

            rs = root / "examples" / "level-04-tokio" / "src" / "missed.rs"
            rs.parent.mkdir(parents=True)
            rs_text = (
                "// إبقاء التصريح حيًا طوال مدة التنفيذ الحاجب (وليس `let _ = permit;` الذي يُسقطه فورًا!)\n"
                "/// احذر من `let _ = permit;` لأنه\n"
                "/// يُسقط التصريح فورًا قبل تشغيل `work`.\n"
                "/* Writing `let _ = lock;`\n"
                " * unlocks the mutex immediately at the semicolon. */\n"
            )
            rs.write_text(rs_text, encoding="utf-8")
            rs_errors: list[str] = []
            verify_course.verify_let_underscore_drop_myth(rs, rs_text, root, rs_errors)
            self.assertEqual(len(rs_errors), 3, rs_errors)
            self.assertTrue(all("let-underscore-drop-myth lint" in e for e in rs_errors), rs_errors)

    def test_allows_accurate_three_way_contrast_prose_and_multiline_docs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-04-concurrency-and-tokio" / "contrast.md"
            md.parent.mkdir(parents=True)
            md_text = (
                "# Contrast\n\n"
                "> **التصحيح:** احفظ تصريح `Semaphore` في متغير مسمّى (`let _permit = permit;`) "
                "لأن `let _ = expr;` يُسقط القيمة المؤقتة فورًا عند `;` "
                "بينما `let _ = permit;` لا يُسقط المتغير المحلي أصلًا!\n"
                "- ميّز بدقة بين `let _permit = permit;` (نقل وبقاء حتى نهاية المهمة) "
                "و `let _ = permit;` (لا يُسقط فورًا) "
                "و `let _ = sem.acquire().await;` (إسقاط فوري للمؤقت) "
                "و `drop(permit);` (إسقاط صريح فوري).\n"
                "1. وتذكّر أن `let _ = permit;` لا يُسقطه فورًا ولا ينقله للداخل، "
                "بينما `let _ = sem.acquire().await;` يُسقط المؤقت فورًا، و `drop(permit);` يحرّره صراحةً.\n"
                "Note: `let _ = permit;` does NOT drop immediately, whereas `let _ = sem.acquire().await;` "
                "drops the unnamed temporary immediately and `drop(permit);` drops immediately.\n"
            )
            md.write_text(md_text, encoding="utf-8")
            md_errors: list[str] = []
            verify_course.verify_let_underscore_drop_myth(md, md_text, root, md_errors)
            self.assertEqual(md_errors, [])

            rs = root / "exercises" / "ex-04-atomics" / "src" / "contrast.rs"
            rs.parent.mkdir(parents=True)
            rs_text = (
                "/// - انتبه للتمييز الدقيق بين ثلاث صور:\n"
                "///   1. `let _ = permit;` في النطاق الخارجي **لا** تُسقط `permit` فورًا (بل تُبقيه حيًا حتى خروج\n"
                "///      النطاق الخارجي).\n"
                "///   2. `let _ = semaphore.acquire().await;` تُسقط القيمة المؤقتة غير المسمّاة فورًا عند الفاصلة المنقوطة.\n"
                "///   3. `drop(permit);` تُحرّره صراحةً وفورًا قبل تشغيل `work`.\n"
            )
            rs.write_text(rs_text, encoding="utf-8")
            rs_errors: list[str] = []
            verify_course.verify_let_underscore_drop_myth(rs, rs_text, root, rs_errors)
            self.assertEqual(rs_errors, [])

class TestArabicTerminologyHygieneGuardrail(unittest.TestCase):
    def test_flags_garbled_randomize_and_arabic_reactor_in_level_md(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-04-concurrency-and-tokio" / "05-demo.md"
            md.parent.mkdir(parents=True)
            md_text = (
                "# Demo\n\n"
                "افتراضيًا يُعشوائي `select!` ترتيب استطلاع الفروع.\n"
                "كما قد يعشوائي المجدول الاختيار.\n"
                "يشغّل وقت التشغيل مفاعل أحداث فوق epoll.\n"
                "لا تحجب المفاعل أثناء الإغلاق.\n"
                "كل وقت تشغيل يربط مهامه بمفاعله الخاص.\n"
            )
            md.write_text(md_text, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_arabic_terminology_hygiene(md, md_text, root, errors)
            self.assertEqual(len(errors), 5, errors)
            self.assertTrue(all("arabic-terminology lint" in e for e in errors), errors)

    def test_allows_reactor_english_term_and_ignores_non_level_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-04-concurrency-and-tokio" / "05-clean.md"
            md.parent.mkdir(parents=True)
            md_text = (
                "# Clean\n\n"
                "افتراضيًا يختار `select!` ترتيب استطلاع الفروع عشوائيًا.\n"
                "يتعاون `Executor` و `Reactor` عبر `Waker` دون حجب الـ `Reactor`.\n"
            )
            md.write_text(md_text, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_arabic_terminology_hygiene(md, md_text, root, errors)
            self.assertEqual(errors, [])

            non_level = root / "README.md"
            non_level_text = (
                "مفاعل ومُعشوائي خارج مجلدات المستويات.\n\n"
                "```rust\n"
                "// مفاعل ومُعشوائي داخل كتلة كود لا تُحتسب\n"
                "let _ = 1;\n"
                "```\n"
            )
            non_level.write_text(non_level_text, encoding="utf-8")
            non_level_errors: list[str] = []
            verify_course.verify_arabic_terminology_hygiene(
                non_level, non_level_text, root, non_level_errors
            )
            self.assertEqual(len(non_level_errors), 4, non_level_errors)
            self.assertTrue(any("معشوائي" in e for e in non_level_errors), non_level_errors)
            self.assertTrue(any("مفاعل" in e for e in non_level_errors), non_level_errors)
            self.assertTrue(
                any("(in Rust comment)" in e for e in non_level_errors), non_level_errors
            )

    def test_real_repo_levels_pass_arabic_terminology_hygiene(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        for level_dir in sorted(repo_root.glob("level-*")):
            if not level_dir.is_dir():
                continue
            for md_file in sorted(level_dir.rglob("*.md")):
                verify_course.verify_arabic_terminology_hygiene(
                    md_file, md_file.read_text(encoding="utf-8"), repo_root, errors
                )
        self.assertEqual(errors, [])

class TestLevel02PedagogyTable(unittest.TestCase):
    def _run(self, rel_path: str, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_pedagogical_ordering(md_file, md_body, root, errors)
            return errors

    def test_l2_01_rejects_premature_constructs_and_allows_structs_enums(self) -> None:
        rel = "level-02-domain-and-abstractions/01-structs-enums-and-adts.md"
        good_md = (
            "# 2.1 الهياكل والتعدادات\n\n"
            "```rust\n"
            "struct Port(u16);\n"
            "enum Mode { Read, Write }\n"
            "let p = Port(443);\n"
            "let m = Mode::Read;\n"
            "```\n"
        )
        self.assertEqual(self._run(rel, good_md), [])

        for bad_snippet, expected in (
            ("trait Greeter { fn hi(&self); }\n", "`trait`"),
            ("#[derive(Debug)]\nstruct S;\n", "`#[derive`"),
            ("impl From<u8> for u16 { fn from(x: u8) -> Self { x as u16 } }\n", "`impl From`"),
            ("let b = Box::new(1u8);\n", "`Box`"),
            ("let r: &dyn std::fmt::Display = &1;\n", "`dyn`"),
            ("struct Tag<T>(std::marker::PhantomData<T>);\n", "`PhantomData`"),
        ):
            errs = self._run(rel, f"# 2.1\n\n```rust\n{bad_snippet}```\n")
            self.assertTrue(errs, f"Expected error for {bad_snippet!r}")
            self.assertTrue(
                any("pedagogical-ordering lint" in e and expected in e for e in errs),
                errs,
            )

    def test_l2_02_and_03_enforce_progressive_gating(self) -> None:
        rel_02 = "level-02-domain-and-abstractions/02-generics-and-trait-bounds.md"
        good_02 = (
            "# 2.2\n\n```rust\n"
            "#[derive(Debug)]\nstruct Meter(u32);\n"
            "trait Measure { fn val(&self) -> u32; }\n"
            "impl Measure for Meter { fn val(&self) -> u32 { self.0 } }\n"
            "```\n"
        )
        self.assertEqual(self._run(rel_02, good_02), [])

        for bad_02 in (
            "let d: &dyn std::fmt::Debug = &1;\n",
            "impl TryFrom<u8> for S { type Error = &'static str; }\n",
            "let b = Box::new(1);\n",
            "struct P<T>(PhantomData<T>);\n",
        ):
            self.assertTrue(
                self._run(rel_02, f"# 2.2\n\n```rust\n{bad_02}```\n"),
                f"Lesson 2.2 should reject {bad_02!r}",
            )

        rel_03 = "level-02-domain-and-abstractions/03-associated-types-and-trait-objects.md"
        good_03 = (
            "# 2.3\n\n```rust\n"
            "trait Codec { type Error; }\n"
            "fn show(x: &dyn std::fmt::Debug) { let _ = x; }\n"
            "```\n"
        )
        self.assertEqual(self._run(rel_03, good_03), [])
        for bad_03 in ("let b = Box::new(1);\n", "struct P<T>(PhantomData<T>);\n"):
            self.assertTrue(
                self._run(rel_03, f"# 2.3\n\n```rust\n{bad_03}```\n"),
                f"Lesson 2.3 should reject {bad_03!r}",
            )

    def test_l2_04_05_reject_phantomdata_and_all_l2_reject_short_fn_main(self) -> None:
        for rel in (
            "level-02-domain-and-abstractions/04-smart-pointers-and-interior-mutability.md",
            "level-02-domain-and-abstractions/05-iterators-and-closures.md",
        ):
            errs = self._run(rel, "# L2\n\n```rust\nstruct S<T>(PhantomData<T>);\n```\n")
            self.assertTrue(any("PhantomData" in e for e in errs), errs)

        for rel in (
            "level-02-domain-and-abstractions/01-structs-enums-and-adts.md",
            "level-02-domain-and-abstractions/06-typestate-and-invariants.md",
            "level-02-domain-and-abstractions/07-collections-complexity-and-hashing.md",
        ):
            opening_bad = (
                "# L2\n\n```rust\nfn main() {\n    let a = 1;\n    let b = 2;\n"
                "    let c = a + b;\n    println!(\"{c}\");\n}\n```\n"
            )
            opening_errs = self._run(rel, opening_bad)
            self.assertTrue(any("wraps code in `fn main()`" in e for e in opening_errs), opening_errs)
            mid_bad = (
                "# L2\n\n```rust\nlet a = 1;\nprintln!(\"{a}\");\n```\n"
                + "\n## مفهوم\n\n```rust\nfn main() {\n    let x = 1;\n"
                + "    let y = x + 1;\n    println!(\"{y}\");\n}\n```\n"
            )
            errs = self._run(rel, mid_bad)
            self.assertTrue(any("wraps code in `fn main()`" in e for e in errs), errs)

    def test_real_repo_level_02_passes_pedagogy_table(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        l2_dir = repo_root / "level-02-domain-and-abstractions"
        errors: list[str] = []
        for md_file in sorted(l2_dir.glob("*.md")):
            if md_file.name == "README.md":
                continue
            verify_course.verify_pedagogical_ordering(
                md_file, md_file.read_text(encoding="utf-8"), repo_root, errors
            )
        self.assertEqual(errors, [])

class TestCrossLevelConceptManifestAndFnv1aBan(unittest.TestCase):
    def _run_pedagogy(self, rel_path: str, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_pedagogical_ordering(md_file, md_body, root, errors)
            return errors

    def _run_concept_first(self, rel_path: str, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_concept_first_opening(md_file, md_body, root, errors)
            return errors

    def test_concept_manifest_rejects_premature_concepts_and_allows_at_introducing_level(
        self,
    ) -> None:
        # Level 2 rejects serde (L3), std::sync/Send/Sync/tokio (L4), and unsafe (L7)
        l2 = "level-02-domain-and-abstractions/06-typestate-and-invariants.md"
        for snippet, expected_lvl in (
            ("use serde::Deserialize;\n", "Level 3"),
            ("use std::sync::LazyLock;\n", "Level 4"),
            ("fn check<T: Send + Sync>() {}\n", "Level 4"),
            ("unsafe { let _ = 1; }\n", "Level 7"),
        ):
            errs = self._run_pedagogy(l2, f"# L2\n\n```rust\n{snippet}```\n")
            self.assertTrue(
                any("pedagogical-ordering lint" in e and expected_lvl in e for e in errs),
                (snippet, errs),
            )

        # Level 3 accepts serde, rejects Level 4 concurrency & Level 7 unsafe
        l3 = "level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md"
        self.assertEqual(
            self._run_pedagogy(l3, "# L3\n\n```rust\nuse serde::Serialize;\n```\n"),
            [],
        )
        for snippet, expected_lvl in (
            ("use std::sync::Arc;\n", "Level 4"),
            ("async fn fetch() { tokio::task::yield_now().await; }\n", "Level 4"),
            ("let p: *const u8 = std::ptr::null();\n", "Level 7"),
        ):
            errs = self._run_pedagogy(l3, f"# L3\n\n```rust\n{snippet}```\n")
            self.assertTrue(
                any("pedagogical-ordering lint" in e and expected_lvl in e for e in errs),
                (snippet, errs),
            )

        # Comments and string literals are masked so "unsafe path" does not trigger false positives
        l5 = "level-05-web-and-databases/01-web-apis-axum-hyper-reqwest.md"
        self.assertEqual(
            self._run_pedagogy(
                l5,
                '# L5\n\n```rust\n// unsafe comment\nlet msg = "unsafe path";\n```\n',
            ),
            [],
        )
        # Level 7 accepts unsafe and raw pointers
        l7 = "level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md"
        self.assertEqual(
            self._run_pedagogy(
                l7,
                "# L7\n\n```rust\nlet x = 1u8;\nlet p: *const u8 = &x;\nunsafe { let _ = *p; }\n```\n",
            ),
            [],
        )

    def test_concept_rule_introducing_lesson_file_gates_level3_assertions_and_stdio(self) -> None:
        from verifier.markdown_checks.level01_02_pedagogy_tables import LEVEL_01_PEDAGOGY_TABLE

        # Level 3.1, 3.2, 3.2b reject assert!/assert_eq!/assert_ne! before Lesson 3.3
        for rel in (
            "level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md",
            "level-03-tooling-errors-testing-macros/02-error-engineering.md",
            "level-03-tooling-errors-testing-macros/02b-panic-containment-and-diagnostics.md",
        ):
            errs = self._run_pedagogy(rel, "# L3\n\n```rust\nassert_eq!(1 + 1, 2);\n```\n")
            self.assertTrue(
                any("03-testing-and-documentation.md" in e for e in errs),
                (rel, errs),
            )
        # Lesson 3.3+ permits assertions
        self.assertEqual(
            self._run_pedagogy(
                "level-03-tooling-errors-testing-macros/03-testing-and-documentation.md",
                "# L3.3\n\n```rust\nassert_eq!(1 + 1, 2);\n```\n",
            ),
            [],
        )

        # Lessons 3.1 through 3.4b reject std::io:: / std::fs:: / std::process:: before Lesson 3.5
        for rel, snippet in (
            ("level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md", "std::process::exit(1);\n"),
            ("level-03-tooling-errors-testing-macros/02-error-engineering.md", "let _: Result<(), std::io::Error> = Ok(());\n"),
            ("level-03-tooling-errors-testing-macros/04b-procedural-macros.md", "let _ = std::fs::read_to_string(\"x\");\n"),
        ):
            errs = self._run_pedagogy(rel, f"# L3\n\n```rust\n{snippet}```\n")
            self.assertTrue(
                any("05-cli-streams-files-and-processes.md" in e for e in errs),
                (rel, errs),
            )
        # Lesson 3.5+ permits std::io:: / std::fs:: / std::process::
        self.assertEqual(
            self._run_pedagogy(
                "level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md",
                "# L3.5\n\n```rust\nlet _ = std::io::Result::Ok(());\n```\n",
            ),
            [],
        )

        # Level 1.1 assertion diagnostic points to Level 3 Lesson 3.3 (not Level 2)
        l1_spec = LEVEL_01_PEDAGOGY_TABLE["level-01-foundations/01-cargo-variables-and-types.md"]
        assert_msgs = [r.message_template for r in l1_spec.forbidden_code if "assertions are introduced" in r.message_template]
        self.assertEqual(len(assert_msgs), 1)
        self.assertIn("Level 3 Lesson 3.3", assert_msgs[0])
        self.assertNotIn("Level 2", assert_msgs[0])

    def test_12_level_fnv1a_ban_catches_64bit_and_32bit_and_allows_l2_7_and_prose(self) -> None:
        intro = (
            "# عنوان\n\n## القسم\n\n"
            "**المشكلة:** كيف نختار دالة التجزئة المناسبة؟\n\n"
            "**التشبيه:** مثل اختيار قفل مناسب لقيمة الخزنة.\n\n"
            "شرح تمهيدي كافٍ قبل الكود.\n\n"
        )
        for rel, snippet in (
            (
                "level-05-web-and-databases/01-web-apis-axum-hyper-reqwest.md",
                "fn fnv64(b: &[u8]) -> u64 { b.len() as u64 }\n",
            ),
            (
                "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
                "let h = 0xcbf29ce484222325u64.wrapping_mul(0x100000001b3);\n",
            ),
            (
                "level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
                "let h32 = 0x811c9dc5u32.wrapping_mul(0x01000193);\n",
            ),
            (
                "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
                "fn fnv1a_tag(x: &[u8]) -> u32 { x.len() as u32 }\n",
            ),
        ):
            errs = self._run_concept_first(rel, f"{intro}```rust\n{snippet}```\n")
            self.assertTrue(
                any("non-cryptographic FNV-1a" in e for e in errs),
                (rel, errs),
            )

        # Level 2.7 no longer carries a stale _FNV1A_BENIGN_ALLOWLIST exemption
        l2_7 = "level-02-domain-and-abstractions/07-collections-complexity-and-hashing.md"
        l2_7_errs = self._run_concept_first(
            l2_7,
            f"{intro}```rust\nlet h = 0xcbf29ce484222325u64.wrapping_mul(0x100000001b3);\n```\n",
        )
        self.assertTrue(
            any("non-cryptographic FNV-1a" in e for e in l2_7_errs),
            l2_7_errs,
        )

        # Prose warnings about FNV-1a remain allowed
        l6_5c = "level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md"
        self.assertEqual(
            self._run_concept_first(
                l6_5c,
                "# عنوان\n\n## تحذير\n\n**المشكلة:** كيف نحمي التوقيع من التزوير؟\n\n**التشبيه:** مثل ختم لا يقبل التقليد السريع.\n\nلا تستخدم fnv1a أو 0xcbf29ce484222325 في الأمن.\n\n```rust\nlet ok = true;\n```\n",
            ),
            [],
        )

if __name__ == "__main__":
    unittest.main()
