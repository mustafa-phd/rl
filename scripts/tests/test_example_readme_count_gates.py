"""Isolated unit tests for example `.rs` file-count and test-count README sync gates."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from verifier.cargo_checks.examples_readme_inventory import (  # noqa: E402
    count_example_crate_rs_files,
    verify_level_readme_example_test_counts,
)
from verifier.exercise_checks.sloc_and_inline import (  # noqa: E402
    verify_level04_readme_parity,
)


def _create_example_crate(root: pathlib.Path, crate_name: str) -> pathlib.Path:
    """Create a minimal example workspace member with 3 `.rs` files, 4 tests, and 1 doctest."""
    examples_dir = root / "examples"
    examples_dir.mkdir(parents=True, exist_ok=True)
    (examples_dir / "Cargo.toml").write_text(
        f'[workspace]\nmembers = ["{crate_name}"]\n',
        encoding="utf-8",
    )
    crate_dir = examples_dir / crate_name
    (crate_dir / "src").mkdir(parents=True)
    (crate_dir / "tests").mkdir(parents=True)
    (crate_dir / "target" / "debug").mkdir(parents=True)
    (crate_dir / "src" / "lib.rs").write_text(
        "/// Example doctest:\n"
        "/// ```rust\n"
        "/// assert_eq!(1 + 1, 2);\n"
        "/// ```\n"
        "pub fn ok() -> bool { true }\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    #[test]\n"
        "    fn unit_one() {}\n"
        "    #[tokio::test]\n"
        "    async fn unit_two() {}\n"
        "}\n",
        encoding="utf-8",
    )
    (crate_dir / "tests" / "integration.rs").write_text(
        "#[test]\nfn int_one() {}\n",
        encoding="utf-8",
    )
    (crate_dir / "tests" / "allocation_budgets.rs").write_text(
        "allocation_budget_suite!(foo);\n",
        encoding="utf-8",
    )
    # Must be excluded from `.rs` file counts.
    (crate_dir / "target" / "debug" / "generated.rs").write_text(
        "pub fn ignored() {}\n",
        encoding="utf-8",
    )
    return crate_dir


class ExampleReadmeCountGatesTests(unittest.TestCase):
    def test_level_readme_example_counts_both_clause_orders_and_mismatch_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = _create_example_crate(root, "level-04-tokio")
            self.assertEqual(count_example_crate_rs_files(crate_dir), 3)

            lvl_dir = root / "level-04-concurrency-and-tokio"
            lvl_dir.mkdir()
            readme = lvl_dir / "README.md"

            # Clause order 1: files then tests + doctests + combined total -> passes
            readme.write_text(
                "- مرجع (**3 ملف Rust، وتضم 4 اختبارًا و 1 اختبار توثيق بإجمالي 5 اختبارًا**): "
                "[`../examples/level-04-tokio/`](../examples/level-04-tokio/)\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level_readme_example_test_counts(root, errs)
            self.assertEqual(errs, [])

            # Clause order 2: tests then files -> passes
            readme.write_text(
                "- مرجع (**4 اختبارًا في 3 ملفات Rust**): "
                "[`../examples/level-04-tokio/`](../examples/level-04-tokio/)\n",
                encoding="utf-8",
            )
            errs_order2: list[str] = []
            verify_level_readme_example_test_counts(root, errs_order2)
            self.assertEqual(errs_order2, [])

            # 1-file mismatch in clause order 1 -> fails
            readme.write_text(
                "- مرجع (**4 ملف Rust، وتضم 4 اختبارًا و 1 اختبار توثيق بإجمالي 5 اختبارًا**): "
                "[`../examples/level-04-tokio/`](../examples/level-04-tokio/)\n",
                encoding="utf-8",
            )
            errs_file: list[str] = []
            verify_level_readme_example_test_counts(root, errs_file)
            self.assertEqual(len(errs_file), 1, errs_file)
            self.assertIn("example-file-count lint", errs_file[0])

            # 1-test mismatch in clause order 2 -> fails
            readme.write_text(
                "- مرجع (**5 اختبارًا ضمن 3 ملف Rust**): "
                "[`../examples/level-04-tokio/`](../examples/level-04-tokio/)\n",
                encoding="utf-8",
            )
            errs_test: list[str] = []
            verify_level_readme_example_test_counts(root, errs_test)
            self.assertEqual(len(errs_test), 1, errs_test)
            self.assertIn("example-test-count lint", errs_test[0])

    def test_level04_readme_parity_supports_both_clause_orders_and_snippets_toml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = _create_example_crate(root, "level-04-tokio")
            lvl_dir = root / "level-04-concurrency-and-tokio"
            lvl_dir.mkdir()
            # Add a snippet test pulled via snippets.toml -> total tests becomes 4 + 1 = 5.
            (lvl_dir / "01-lesson.md").write_text(
                "# Lesson\n\n```rust\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn snippet_test() {}\n}\n```\n",
                encoding="utf-8",
            )
            (crate_dir / "snippets.toml").write_text(
                'lessons_dir = "../../level-04-concurrency-and-tokio"\n'
                "[[snippet]]\n"
                'lesson = "01-lesson.md"\n'
                'needles = ["snippet_test"]\n',
                encoding="utf-8",
            )
            readme = lvl_dir / "README.md"

            # Clause order 1 (files -> tests): 3 files, 5 tests -> passes
            readme.write_text(
                "- مرجع (**3 ملف Rust وتضم 5 اختبارًا و 1 اختبار توثيق بإجمالي 6 اختبارًا**): "
                "[`../examples/level-04-tokio/`](../examples/level-04-tokio/)\n",
                encoding="utf-8",
            )
            ok1: list[str] = []
            verify_level04_readme_parity(root, ok1)
            self.assertEqual(ok1, [])

            # Clause order 2 (tests -> files): 5 tests in 3 files -> passes
            readme.write_text(
                "- مرجع (5 اختبارًا ضمن 3 ملف Rust): "
                "[`../examples/level-04-tokio/`](../examples/level-04-tokio/)\n",
                encoding="utf-8",
            )
            ok2: list[str] = []
            verify_level04_readme_parity(root, ok2)
            self.assertEqual(ok2, [])

            # 1-file mismatch -> fails
            readme.write_text(
                "- مرجع (**4 ملف Rust وتضم 5 اختبارًا**): "
                "[`../examples/level-04-tokio/`](../examples/level-04-tokio/)\n",
                encoding="utf-8",
            )
            bad_file: list[str] = []
            verify_level04_readme_parity(root, bad_file)
            self.assertEqual(len(bad_file), 1, bad_file)
            self.assertIn("level04-readme-parity lint", bad_file[0])

            # 1-test mismatch -> fails
            readme.write_text(
                "- مرجع (4 اختبارًا في 3 ملف Rust): "
                "[`../examples/level-04-tokio/`](../examples/level-04-tokio/)\n",
                encoding="utf-8",
            )
            bad_test: list[str] = []
            verify_level04_readme_parity(root, bad_test)
            self.assertEqual(len(bad_test), 1, bad_test)
            self.assertIn("level04-readme-parity lint", bad_test[0])


if __name__ == "__main__":
    unittest.main()
