"""Unit tests for crate-level exercises/<crate>/README.md heading and body test-count parity."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.exercise_checks import verify_exercise_test_counts  # noqa: E402


def _make_exercise_crate_fixture(
    root: pathlib.Path,
    *,
    test_count: int = 3,
    doctest_count: int = 2,
    crate_readme: str,
) -> None:
    """Create an isolated temp repo with a single exercise crate and crate-level README."""
    ex_dir = root / "exercises"
    crate_dir = ex_dir / "ex-01-sample"
    src_dir = crate_dir / "src"
    src_dir.mkdir(parents=True)

    (ex_dir / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["ex-01-sample"]\n',
        encoding="utf-8",
    )
    (crate_dir / "Cargo.toml").write_text(
        '[package]\nname = "ex-01-sample"\nversion = "0.1.0"\nedition = "2024"\n',
        encoding="utf-8",
    )

    doc_blocks = "\n".join(
        f"/// ```compile_fail\n/// let x_{i}: u8 = \"bad\";\n/// ```"
        for i in range(doctest_count)
    )
    test_fns = "\n".join(
        f"#[test]\nfn case_{i}() {{ assert_eq!(1, 1); }}"
        for i in range(test_count)
    )
    (src_dir / "lib.rs").write_text(
        f"{doc_blocks}\npub fn ok() {{}}\n\n#[cfg(test)]\nmod tests {{\n{test_fns}\n}}\n",
        encoding="utf-8",
    )
    (crate_dir / "README.md").write_text(crate_readme, encoding="utf-8")


class CrateReadmeTestCountParityTests(unittest.TestCase):
    def test_accepts_accurate_crate_readme_heading_and_body_totals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _make_exercise_crate_fixture(
                root,
                test_count=3,
                doctest_count=2,
                crate_readme=(
                    "# مختبر المستوى 1 (`ex-01-sample`)\n\n"
                    "## خريطة المسار التدرّجي (3 اختبار بداية + 2 اختبار توثيق `compile_fail` — الإجمالي 5 اختبارًا)\n\n"
                    "يضمّ المختبر **3 اختبار بداية فاشلًا عمدًا** و**2 اختبار توثيق `compile_fail`** "
                    "بإجمالي **5 اختبارًا** عبر `cargo test`.\n"
                ),
            )
            errors: list[str] = []
            verify_exercise_test_counts(root, errors)
            self.assertEqual(errors, [], errors)

    def test_rejects_drifted_heading_total_in_crate_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _make_exercise_crate_fixture(
                root,
                test_count=3,
                doctest_count=2,
                crate_readme=(
                    "# مختبر المستوى 1 (`ex-01-sample`)\n\n"
                    "## خريطة المسار التدرّجي (4 اختبار بداية + 2 اختبار توثيق `compile_fail` — الإجمالي 5 اختبارًا)\n\n"
                    "يضمّ المختبر **3 اختبار بداية فاشلًا عمدًا** و**2 اختبار توثيق `compile_fail`**.\n"
                ),
            )
            errors: list[str] = []
            verify_exercise_test_counts(root, errors)
            self.assertTrue(
                any("heading total for 'ex-01-sample' (4)" in e for e in errors),
                errors,
            )

    def test_rejects_drifted_narrative_body_total_in_crate_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _make_exercise_crate_fixture(
                root,
                test_count=3,
                doctest_count=2,
                crate_readme=(
                    "# مختبر المستوى 1 (`ex-01-sample`)\n\n"
                    "## خريطة المسار التدرّجي (3 اختبار بداية + 2 اختبار توثيق `compile_fail` — الإجمالي 5 اختبارًا)\n\n"
                    "يضمّ المختبر **4 اختبار بداية فاشلًا عمدًا** و**2 اختبار توثيق `compile_fail`** "
                    "بإجمالي **5 اختبارًا** عبر `cargo test`.\n"
                ),
            )
            errors: list[str] = []
            verify_exercise_test_counts(root, errors)
            self.assertTrue(
                any(
                    "exercises/ex-01-sample/README.md:5: exercise-count lint: declared body total "
                    "for 'ex-01-sample' (4) does not match #[test] count on disk (3)" in e
                    for e in errors
                ),
                errors,
            )

    def test_rejects_drifted_combined_total_in_crate_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _make_exercise_crate_fixture(
                root,
                test_count=3,
                doctest_count=2,
                crate_readme=(
                    "# مختبر المستوى 1 (`ex-01-sample`)\n\n"
                    "## خريطة المسار التدرّجي (3 اختبار بداية + 2 اختبار توثيق `compile_fail` — الإجمالي 6 اختبارًا)\n\n"
                    "يضمّ المختبر **3 اختبار بداية فاشلًا عمدًا** و**2 اختبار توثيق `compile_fail`** "
                    "بإجمالي **6 اختبارًا** عبر `cargo test`.\n"
                ),
            )
            errors: list[str] = []
            verify_exercise_test_counts(root, errors)
            combined_errs = [e for e in errors if "exercise-combined-total lint" in e]
            self.assertEqual(len(combined_errs), 2, errors)


if __name__ == "__main__":
    unittest.main()
