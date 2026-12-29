"""Tests for the curriculum-wide `rl-snippet-harness` behavioral coverage gate."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks import verify_curriculum_snippet_harness_coverage

_REPO_ROOT = _SCRIPTS_DIR.parent


class CurriculumSnippetHarnessCoverageTests(unittest.TestCase):
    def test_real_repository_passes_curriculum_snippet_harness_coverage(self) -> None:
        errors: list[str] = []
        verify_curriculum_snippet_harness_coverage(_REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_missing_lesson_in_track_fails_coverage_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            track = root / "level-01-foundations"
            track.mkdir(parents=True)
            (track / "README.md").write_text("# Level 1\n", encoding="utf-8")
            (track / "01-intro.md").write_text("# Lesson 1\n", encoding="utf-8")
            (track / "02-missing.md").write_text("# Lesson 2\n", encoding="utf-8")

            ex = root / "examples" / "level-01-basics"
            (ex / "tests").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (ex / "build.rs").write_text(
                'fn main() { let _ = ("01-intro.md", "l11_intro.rs"); }\n',
                encoding="utf-8",
            )
            (ex / "tests" / "lesson_snippets.rs").write_text(
                'const S: &str = include_str!(concat!(env!("OUT_DIR"), "/l11_intro.rs"));\n'
                "#[test]\nfn l11_ok() {\n"
                '    rl_snippet_harness::compile_and_run_std_snippet("l11", S, "");\n'
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("02-missing.md" in e and "snippet-harness-coverage" in e for e in errors),
                f"expected missing lesson error, got: {errors}",
            )

    def test_untested_build_rs_extracted_snippet_fails_coverage_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            track = root / "principal-judgment"
            track.mkdir(parents=True)
            (track / "01-rfc.md").write_text("# PJ 1\n", encoding="utf-8")

            ex = root / "examples" / "level-03-core-lib"
            (ex / "tests").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (ex / "build.rs").write_text(
                'fn main() { let _ = ("01-rfc.md", "pj01_rfc.rs"); }\n',
                encoding="utf-8",
            )
            (ex / "tests" / "lesson_snippets.rs").write_text(
                "#[test]\nfn other() {\n"
                '    rl_snippet_harness::compile_and_run_std_snippet("x", "", "");\n'
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_curriculum_snippet_harness_coverage(root, errors)
            self.assertTrue(
                any("pj01_rfc.rs" in e and "snippet-harness-coverage" in e for e in errors),
                f"expected unused extracted snippet error, got: {errors}",
            )


if __name__ == "__main__":
    unittest.main()
