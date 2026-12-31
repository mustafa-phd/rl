"""Regression tests for RepoSnapshot helpers, meta-lint walk/regex gates, and README week-sum parity."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks.index_and_manifest import (
    _verify_readme_study_week_sum,
    verify_index_and_manifest_parity,
)
from verifier.markdown_checks.parity_rules import verify_global_binding_clarity
from verifier.meta_lint import verify_verifier_meta_lint
from verifier.snapshot import (
    RepoSnapshot,
    snapshot_glob_dirs,
    snapshot_glob_files,
    snapshot_iter_files,
    use_snapshot,
)


class TestSnapshotWalkHelpers(unittest.TestCase):
    """Covers RepoSnapshot.glob_files, glob_dirs, iter_files in snapshot and fallback modes."""

    def test_snapshot_and_fallback_helpers_match_on_temp_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "level-01-foundations").mkdir(parents=True)
            (root / "level-02-ownership").mkdir(parents=True)
            (root / "level-01-foundations" / "01-intro.md").write_text("# Intro\n", encoding="utf-8")
            (root / "level-01-foundations" / "README.md").write_text("# L1\n", encoding="utf-8")
            (root / "level-02-ownership" / "01-move.md").write_text("# Move\n", encoding="utf-8")
            (root / "target" / "debug").mkdir(parents=True)
            (root / "target" / "debug" / "ignored.md").write_text("# Ignored\n", encoding="utf-8")
            (root / "exercises" / "ex01" / "src").mkdir(parents=True)
            (root / "exercises" / "ex01" / "Cargo.toml").write_text("[package]\nname='ex01'\n", encoding="utf-8")
            (root / "exercises" / "ex01" / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")

            # Temp-dir fallback (outside active RepoSnapshot)
            fallback_dirs = snapshot_glob_dirs(root, "level-*")
            fallback_mds = snapshot_glob_files(root, "level-*/*.md")
            fallback_rs = snapshot_iter_files(root / "exercises", suffix=".rs")

            self.assertEqual([p.name for p in fallback_dirs], ["level-01-foundations", "level-02-ownership"])
            self.assertEqual(
                [p.relative_to(root).as_posix() for p in fallback_mds],
                [
                    "level-01-foundations/01-intro.md",
                    "level-01-foundations/README.md",
                    "level-02-ownership/01-move.md",
                ],
            )
            self.assertEqual(
                [p.relative_to(root).as_posix() for p in fallback_rs],
                ["exercises/ex01/src/main.rs"],
            )

            # Inside active RepoSnapshot
            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                snap_dirs = snapshot_glob_dirs(root, "level-*")
                snap_mds = snapshot_glob_files(root, "level-*/*.md")
                snap_rs = snapshot_iter_files(root / "exercises", suffix=".rs")
                self.assertEqual(snap_dirs, fallback_dirs)
                self.assertEqual(snap_mds, fallback_mds)
                self.assertEqual(snap_rs, fallback_rs)
                # target/ should never appear
                all_mds = snapshot_iter_files(root, suffix=".md")
                self.assertFalse(any("target" in p.parts for p in all_mds))


class TestMetaLintWalkAndRegexGates(unittest.TestCase):
    """Covers AST gates forbidding direct walks outside snapshot.py and cross-module duplicate regexes."""

    def test_meta_lint_flags_direct_walks_and_duplicate_regexes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            vdir = root / "scripts" / "verifier"
            vdir.mkdir(parents=True)
            (vdir / "__init__.py").write_text('"""pkg"""\n', encoding="utf-8")
            (vdir / "snapshot.py").write_text(
                '"""snapshot"""\n'
                "import os\n"
                "def walk_ok(root):\n"
                "    return list(os.walk(root))\n",
                encoding="utf-8",
            )
            (vdir / "core").mkdir()
            (vdir / "core" / "__init__.py").write_text('"""core"""\n', encoding="utf-8")
            (vdir / "core" / "mod_a.py").write_text(
                '"""mod_a"""\n'
                "import os\n"
                "import pathlib\n"
                "import re\n\n"
                'DUP_RE = re.compile(r"foo-[0-9]+")\n\n'
                "def bad_walks(root: pathlib.Path):\n"
                '    a = list(root.glob("*.md"))\n'
                '    b = list(root.rglob("*.rs"))\n'
                "    c = list(os.walk(root))\n"
                "    return (DUP_RE, a, b, c)\n",
                encoding="utf-8",
            )
            (vdir / "core" / "mod_b.py").write_text(
                '"""mod_b"""\n'
                "import re\n\n"
                'OTHER_DUP_RE = re.compile(r"foo-[0-9]+")\n\n'
                "def use_it():\n"
                "    return OTHER_DUP_RE\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            joined = "\n".join(errors)
            self.assertIn("direct `.glob(...)` call outside `scripts/verifier/snapshot.py`", joined)
            self.assertIn("direct `.rglob(...)` call outside `scripts/verifier/snapshot.py`", joined)
            self.assertIn("direct `os.walk(...)` call outside `scripts/verifier/snapshot.py`", joined)
            self.assertIn("cross-module duplicate `re.compile` pattern", joined)
            # snapshot.py itself must NOT be flagged for os.walk
            self.assertNotIn("direct `os.walk(...)` call outside `scripts/verifier/snapshot.py`", "\n".join(e for e in errors if e.startswith("scripts/verifier/snapshot.py:")))


class TestReadmeStudyWeekSumParity(unittest.TestCase):
    """Covers README.md total study-week summary arithmetic parity against per-level rows."""

    def test_readme_week_sum_detects_mismatched_total_and_accepts_exact_sum(self) -> None:
        valid_readme = (
            "# مسار تعلم Rust\n\n"
            "| المستوى | الموضوع | عدد الدروس | المدة المقترحة |\n"
            "| --- | --- | --- | --- |\n"
            "| **1. الأساسيات** | [level-01-foundations](level-01-foundations/README.md) | 6 دروس | 2.5–3 أسابيع |\n"
            "| **2. الملكية** | [level-02-ownership](level-02-ownership/README.md) | 6 دروس | 3–4 أسابيع |\n"
            "| **المجموع التقديري** | جميع المستويات | **12 درسًا** | **~5.5–7 أسبوعًا** |\n"
        )
        ok_errors: list[str] = []
        _verify_readme_study_week_sum(valid_readme, ok_errors)
        self.assertEqual(ok_errors, [])

        bad_readme = valid_readme.replace("~5.5–7 أسبوعًا", "~6–8 أسبوعًا")
        bad_errors: list[str] = []
        _verify_readme_study_week_sum(bad_readme, bad_errors)
        self.assertEqual(len(bad_errors), 1)
        self.assertIn("5.5–7", bad_errors[0])
        self.assertIn("6–8", bad_errors[0])


class TestBindingClarityGuard(unittest.TestCase):
    """Covers verify_global_binding_clarity enforcement on Near-Miss and compile_fail blocks."""

    def test_rejects_single_letter_bindings_in_near_miss_and_compile_fail_blocks(self) -> None:
        lesson_text = (
            "# Sample Lesson\n\n"
            "```rust\n"
            "// ❌ Near-Miss block with single-letter binding\n"
            "let mut v = vec![1usize, 2];\n"
            "v.push(v.remove(0));\n"
            "```\n\n"
            "```rust,compile_fail,E0038\n"
            "trait RawInspect {\n"
            "    fn decode<T>(&self, x: T);\n"
            "}\n"
            "fn inspect(v: &dyn RawInspect) {\n"
            "    let _ = v;\n"
            "}\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-sample.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(lesson_text, encoding="utf-8")

            errors: list[str] = []
            verify_global_binding_clarity(
                lesson,
                lesson_text,
                root,
                errors,
                rel_posix="level-01-foundations/01-sample.md",
            )
            self.assertEqual(len(errors), 2)
            self.assertIn("`v`", errors[0])
            self.assertIn("`v`", errors[1])
            self.assertIn("`x`", errors[1])

    def test_allows_loop_indices_and_descriptive_names_in_near_miss_and_compile_fail(self) -> None:
        lesson_text = (
            "# Sample Lesson\n\n"
            "```rust\n"
            "// ❌ Near-Miss block using descriptive names and loop indices i, j, k\n"
            "let mut nums = vec![1usize, 2];\n"
            "for i in 0..2 {\n"
            "    for j in 0..2 {\n"
            "        for k in 0..2 {\n"
            "            let _ = (i, j, k);\n"
            "        }\n"
            "    }\n"
            "}\n"
            "nums.push(nums.remove(0));\n"
            "```\n\n"
            "```rust,compile_fail,E0038\n"
            "trait RawInspect {\n"
            "    fn decode<T>(&self, input: T);\n"
            "}\n"
            "fn inspect(inspector: &dyn RawInspect) {\n"
            "    let _ = inspector;\n"
            "}\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-sample.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(lesson_text, encoding="utf-8")

            errors: list[str] = []
            verify_global_binding_clarity(
                lesson,
                lesson_text,
                root,
                errors,
                rel_posix="level-01-foundations/01-sample.md",
            )
            self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
