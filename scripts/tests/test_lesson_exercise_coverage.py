#!/usr/bin/env python3
"""Unit tests for `scripts/verifier/exercise_checks/lesson_exercise_coverage.py`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402


class TestLessonExerciseCoverage(unittest.TestCase):
    def test_real_repo_achieves_100_percent_non_appendix_lesson_coverage(self) -> None:
        lessons = verify_course.discover_non_appendix_lessons(REPO_ROOT)
        self.assertGreaterEqual(len(lessons), 80)
        self.assertNotIn("level-05-web-and-databases/advanced-hardening.md", lessons)

        errors: list[str] = []
        verify_course.verify_lesson_exercise_coverage(REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_fails_when_non_appendix_lesson_has_no_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lvl = root / "level-03-demo"
            lvl.mkdir(parents=True)
            (lvl / "01-intro.md").write_text("# Intro\n", encoding="utf-8")
            (lvl / "02b-uncovered.md").write_text("# Uncovered\n", encoding="utf-8")
            (lvl / "advanced-hardening.md").write_text("# Appendix\n", encoding="utf-8")

            ex_src = root / "exercises" / "ex-03-demo" / "src"
            ex_src.mkdir(parents=True)
            (ex_src / "lib.rs").write_text("#[test]\nfn t1() { todo!() }\n", encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_lesson_exercise_coverage(
                root,
                errors,
                coverage_map={"level-03-demo/01-intro.md": ("exercises/ex-03-demo/src/lib.rs",)},
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("level-03-demo/02b-uncovered.md", errors[0])
            self.assertIn("no mapped starter exercise module", errors[0])

    def test_fails_when_mapped_module_is_missing_or_has_zero_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lvl = root / "level-05-demo"
            lvl.mkdir(parents=True)
            (lvl / "01-missing-file.md").write_text("# Missing\n", encoding="utf-8")
            (lvl / "02-zero-tests.md").write_text("# Zero\n", encoding="utf-8")

            ex_src = root / "exercises" / "ex-05-demo" / "src"
            ex_src.mkdir(parents=True)
            (ex_src / "empty_mod.rs").write_text("pub fn stub() { todo!() }\n", encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_lesson_exercise_coverage(
                root,
                errors,
                coverage_map={
                    "level-05-demo/01-missing-file.md": ("exercises/ex-05-demo/src/missing.rs",),
                    "level-05-demo/02-zero-tests.md": ("exercises/ex-05-demo/src/empty_mod.rs",),
                },
            )
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("does not exist on disk" in e for e in errors))
            self.assertTrue(any("define 0 unit/integration tests" in e for e in errors))

    def test_verify_lesson_exercise_coverage_wired_in_repo_phase_and_detects_unmapped(self) -> None:
        repo_phase_src = (SCRIPTS_DIR / "verifier" / "cli" / "repo_phase.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("verify_lesson_exercise_coverage(repo_root, errors)", repo_phase_src)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate_dir = ex_dir / "ex-11-demo"
            (crate_dir / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-11-demo"]\n', encoding="utf-8"
            )
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-11-demo"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "lib.rs").write_text(
                "#[test]\nfn t1() { todo!() }\n", encoding="utf-8"
            )
            lvl = root / "level-11-demo"
            lvl.mkdir(parents=True)
            (lvl / "03-unmapped.md").write_text("# Unmapped\n", encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_lesson_exercise_coverage(root, errors)
            self.assertTrue(
                any("lesson-exercise-coverage lint" in e and "03-unmapped.md" in e for e in errors)
            )

    def test_synthetic_markdown_fixture_without_exercises_dir_skips_default_coverage(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lvl = root / "level-01-foundations"
            lvl.mkdir(parents=True)
            (lvl / "99-demo.md").write_text("# Demo\n", encoding="utf-8")

            errors_without_exercises: list[str] = []
            verify_course.verify_lesson_exercise_coverage(root, errors_without_exercises)
            self.assertEqual(errors_without_exercises, [])

            (root / "exercises").mkdir(parents=True)
            errors_with_exercises: list[str] = []
            verify_course.verify_lesson_exercise_coverage(root, errors_with_exercises)
            self.assertTrue(
                any(
                    "lesson-exercise-coverage lint" in e and "99-demo.md" in e
                    for e in errors_with_exercises
                )
            )


if __name__ == "__main__":
    unittest.main()
