#!/usr/bin/env python3
"""Focused unit tests split from `test_exercise_checks.py` (part 04)."""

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


class TestExerciseLoomCiAndInventoryParityPart2(unittest.TestCase):
    def test_exercise_test_counts_rejects_additive_phrasing_and_allows_inclusive_wording(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate_dir = ex_dir / "ex-09-demo"
            (crate_dir / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-09-demo"]\n',
                encoding="utf-8",
            )
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-09-demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "lib.rs").write_text(
                "#[test]\nfn t1() {}\n#[test]\nfn t2() {}\n#[test]\nfn t3() {}\n",
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n"
                "| **`ex-09-demo`** | تمارين (3 تمرينًا + 1 `drills/` + `milestone`) |\n",
                encoding="utf-8",
            )
            lvl_dir = root / "level-09-demo"
            lvl_dir.mkdir(parents=True)
            (lvl_dir / "README.md").write_text(
                "# Level 9\n\n"
                "### مختبر البداية العملي (`exercises` — 3 تمارين فاشلة عمدًا)\n\n"
                "- الحزمة `ex-09-demo` وتضم **3 اختبارًا فاشلًا عمدًا**، إضافةً إلى مشروع المرحلة `src/milestone.rs`.\n"
                "- [ ] تجتاز جميع الاختبارات الـ 3 واختبارات مشروع المرحلة (`milestone.rs`) في `ex-09-demo`.\n",
                encoding="utf-8",
            )

            bad_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, bad_errors)
            self.assertEqual(len(bad_errors), 3)
            self.assertTrue(
                any("exercises/README.md" in e and "additive test-count" in e for e in bad_errors)
            )
            self.assertTrue(
                any("level-09-demo/README.md:5:" in e and "additive test-count" in e for e in bad_errors)
            )
            self.assertTrue(
                any("level-09-demo/README.md:6:" in e and "additive test-count" in e for e in bad_errors)
            )

            # Inclusive wording passes
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n"
                "| **`ex-09-demo`** | تمارين (3 اختبارًا: تشمل 1 `drills/` و`milestone`) |\n",
                encoding="utf-8",
            )
            (lvl_dir / "README.md").write_text(
                "# Level 9\n\n"
                "### مختبر البداية العملي (`exercises` — 3 تمارين فاشلة عمدًا)\n\n"
                "- الحزمة `ex-09-demo` وتضم **3 اختبارًا فاشلًا عمدًا** (تشمل اختبارات `src/milestone.rs` و`drills/`).\n"
                "- [ ] تجتاز جميع الاختبارات الـ 3 في `ex-09-demo` (بما فيها اختبارات `milestone.rs`).\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_verify_exercise_test_counts_rejects_checklist_and_parenthetical_subcount_drift(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ex_dir = root / "exercises"
            crate_src = ex_dir / "ex-07-demo" / "src"
            crate_src.mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-07-demo"]\n',
                encoding="utf-8",
            )
            (ex_dir / "ex-07-demo" / "Cargo.toml").write_text(
                '[package]\nname = "ex-07-demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_src / "lib.rs").write_text(
                "#[test]\nfn core_1() {}\n"
                "#[test]\nfn core_2() {}\n"
                "#[test]\nfn drills_compile_and_pass() {}\n"
                "#[test]\nfn milestone_1() {}\n"
                "#[test]\nfn milestone_2() {}\n",
                encoding="utf-8",
            )
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n"
                "| **`ex-07-demo`** | تمارين (5 اختبارًا: التمارين + 5 `drills/` + `milestone`) |\n",
                encoding="utf-8",
            )
            lvl_dir = root / "level-07-demo"
            lvl_dir.mkdir(parents=True)
            lvl_readme = lvl_dir / "README.md"
            lvl_readme.write_text(
                "# Level 7\n\n"
                "### مختبر البداية العملي (`exercises` — 5 اختبارًا)\n\n"
                "- الحزمة `ex-07-demo` وتضم **7 اختبارًا** (4 اختبارًا للتمارين الأساسية + اختبار `drills_compile_and_pass` لـ **5 تدريبات تشخيص** في `drills/` + 2 اختبارات لمشروع المرحلة).\n"
                "- [ ] تجتاز جميع الاختبارات الـ 7 في `ex-07-demo`.\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, bad_errors)
            self.assertTrue(any("declared body total" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("parenthetical sub-count sum" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("checklist total" in e for e in bad_errors), bad_errors)

            lvl_readme.write_text(
                "# Level 7\n\n"
                "### مختبر البداية العملي (`exercises` — 5 اختبارًا)\n\n"
                "- الحزمة `ex-07-demo` وتضم **5 اختبارًا** (2 اختبارًا للتمارين الأساسية + اختبار `drills_compile_and_pass` لـ **5 تدريبات تشخيص** في `drills/` + 2 اختبارات لمشروع المرحلة).\n"
                "- [ ] تجتاز جميع الاختبارات الـ 5 في `ex-07-demo`.\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_verify_exercise_test_counts_rejects_per_file_drift_and_validates_both_readmes(
        self,
    ) -> None:
        from verifier import exercise_checks

        self.assertEqual(
            exercise_checks._parse_plus_subcount_terms(
                "بمجموع 34 اختبار وحدة + اختبار `drills_compile_and_pass` لـ **6 تدريبات** + 7 اختبارات `loom`"
            ),
            [34, 1, 7],
        )
        self.assertEqual(
            exercise_checks._parse_plus_subcount_terms(
                "39 اختبارًا: 34 وحدة + 6 `drills/` + 7 `loom`"
            ),
            [34, 6, 7],
        )
        self.assertEqual(
            exercise_checks._parse_plus_subcount_terms(
                "35 قياسيًا تشمل `drills_compile_and_pass` + 7 فحص `loom`"
            ),
            [35, 7],
        )

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ex_dir = root / "exercises"
            crate_dir = ex_dir / "ex-04-demo"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "tests").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-04-demo"]\n',
                encoding="utf-8",
            )
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-04-demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "lib.rs").write_text(
                "#[test]\nfn u1() {}\n#[test]\nfn u2() {}\n",
                encoding="utf-8",
            )
            (crate_dir / "src" / "tokio_patterns.rs").write_text(
                "#[tokio::test]\nasync fn t1() {}\n"
                '#[tokio::test(flavor = "multi_thread", worker_threads = 2)]\nasync fn t2() {}\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "milestone.rs").write_text(
                '#[cfg(test)]\n#[path = "milestone_tests.rs"]\nmod tests;\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "milestone_tests.rs").write_text(
                "#[test]\nfn m1() {}\n#[test]\nfn m2() {}\n",
                encoding="utf-8",
            )
            (crate_dir / "tests" / "drills.rs").write_text(
                "#[test]\nfn drills_compile_and_pass() {}\n",
                encoding="utf-8",
            )
            (crate_dir / "tests" / "structural.rs").write_text(
                "#[test]\nfn s1() {}\n#[test]\nfn s2() {}\n",
                encoding="utf-8",
            )
            # Total = 2 + 2 + 2 + 1 + 2 = 9 tests.

            # 1. Stale parenthetical sum in exercises/README.md + stale per-file counts in level README
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n"
                "| **`ex-04-demo`** | تمارين (9 اختبارًا: 5 وحدة + 6 `drills/` + 1 `loom`) |\n",
                encoding="utf-8",
            )
            lvl_dir = root / "level-04-demo"
            lvl_dir.mkdir(parents=True)
            lvl_readme = lvl_dir / "README.md"
            lvl_readme.write_text(
                "# Level 4\n\n"
                "### مختبر البداية العملي (`exercises` — 9 اختبارًا: 6 قياسيًا + 1 `loom`)\n\n"
                "- الحزمة `ex-04-demo` وتضم **9 اختبارًا** (بمجموع 5 اختبار وحدة + اختبار `drills_compile_and_pass` لـ **6 تدريبات** + 1 اختبارات `loom`):\n"
                "  - **3 اختبارات** في `src/lib.rs` و**2 اختبارات لمشروع المرحلة** في `src/milestone.rs`.\n"
                "  - **3 اختبارات تكامل** في [`exercises/ex-04-demo/tests/structural.rs`](../exercises/ex-04-demo/tests/structural.rs).\n"
                "- [ ] تجتاز جميع الاختبارات الـ 9 في `ex-04-demo` (3 في `src/lib.rs`، و2 في `src/milestone.rs`).\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, bad_errors)
            self.assertTrue(
                any("exercises/README.md" in e and "parenthetical sub-count sum" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("level-04-demo/README.md:3:" in e and "parenthetical sub-count sum" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("level-04-demo/README.md:5:" in e and "parenthetical sub-count sum" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ex-04-demo/tests/structural.rs" in e and "(3)" in e and "(2)" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ex-04-demo/src/lib.rs" in e and "(3)" in e and "(2)" in e for e in bad_errors),
                bad_errors,
            )
            # Delegated `src/milestone.rs` (2 in `src/milestone_tests.rs`) must NOT raise a false positive.
            self.assertFalse(
                any("src/milestone.rs" in e for e in bad_errors),
                bad_errors,
            )

            # 2. Accurate totals, per-file counts, and parenthetical sums in both READMEs pass cleanly.
            (ex_dir / "README.md").write_text(
                "| الحزمة | المفهوم |\n| --- | --- |\n"
                "| **`ex-04-demo`** | تمارين (9 اختبارًا: 6 وحدة + 1 `drills/` (6 ملفات) + 2 تكامل) |\n",
                encoding="utf-8",
            )
            lvl_readme.write_text(
                "# Level 4\n\n"
                "### مختبر البداية العملي (`exercises` — 9 اختبارًا: 7 قياسيًا + 2 تكامل)\n\n"
                "- الحزمة `ex-04-demo` وتضم **9 اختبارًا** (بمجموع 6 اختبار وحدة + اختبار `drills_compile_and_pass` لـ **6 تدريبات** + 2 اختبارات تكامل):\n"
                "  - **2 اختبارات** في `src/lib.rs` و**2 اختبارات لمشروع المرحلة** في `src/milestone.rs`.\n"
                "  - **2 اختبارات تكامل** في [`exercises/ex-04-demo/tests/structural.rs`](../exercises/ex-04-demo/tests/structural.rs).\n"
                "- [ ] تجتاز جميع الاختبارات الـ 9 في `ex-04-demo` (2 في `src/lib.rs`، و2 في `src/milestone.rs`).\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_verify_exercise_test_counts_skips_nested_proc_macro_subcrate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            ex03 = ex_dir / "ex-03-errors-and-macros"
            proc_macro = ex03 / "ex-03-proc-macro"
            (ex03 / "src").mkdir(parents=True)
            (proc_macro / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-03-errors-and-macros", "ex-03-errors-and-macros/ex-03-proc-macro"]\n',
                encoding="utf-8",
            )
            (ex03 / "Cargo.toml").write_text(
                '[package]\nname = "ex-03-errors-and-macros"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (ex03 / "src" / "lib.rs").write_text(
                "#[test]\nfn t1() {}\n#[test]\nfn t2() {}\n",
                encoding="utf-8",
            )
            (proc_macro / "Cargo.toml").write_text(
                '[package]\nname = "ex-03-proc-macro"\nversion = "0.1.0"\nedition = "2024"\n[lib]\nproc-macro = true\n',
                encoding="utf-8",
            )
            (proc_macro / "src" / "lib.rs").write_text("", encoding="utf-8")
            (ex_dir / "README.md").write_text(
                "| `ex-03-errors-and-macros` | 2 اختبارًا |\n",
                encoding="utf-8",
            )
            lvl_readme = root / "level-03-tooling-errors-testing-macros" / "README.md"
            lvl_readme.parent.mkdir(parents=True)
            lvl_readme.write_text(
                "# Level 3\n\n"
                "### مختبر البداية العملي (`exercises` — 2 اختبارًا)\n\n"
                "- [ ] تجتاز جميع الاختبارات الـ 2 في `ex-03-errors-and-macros`.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_test_counts(root, errors)
            self.assertEqual(errors, [])

if __name__ == "__main__":
    unittest.main()
