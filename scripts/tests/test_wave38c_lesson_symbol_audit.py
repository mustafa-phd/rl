"""Wave 38c unit tests for curriculum-wide lesson-body AST symbol auditing and
workspace `examples/*-primitives` lesson documentation coverage."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from verifier.markdown_checks.readme_symbol_location import (  # noqa: E402
    verify_level_readme_symbol_locations,
    verify_primitives_lesson_coverage,
)


def _seed_synthetic_workspace(root: pathlib.Path) -> pathlib.Path:
    """Create a synthetic workspace with an extracted `*-primitives` crate and a level lesson."""
    prim_src = root / "examples" / "demo-primitives" / "src"
    prim_src.mkdir(parents=True)
    (root / "examples" / "demo-primitives" / "Cargo.toml").write_text(
        '[package]\nname = "demo-primitives"\nversion = "0.1.0"\nedition = "2024"\n',
        encoding="utf-8",
    )
    (prim_src / "lib.rs").write_text(
        "mod lease;\n"
        "pub use self::lease::DemoLease;\n"
        "pub struct DemoStore;\n"
        "impl DemoStore {\n"
        "    pub fn reserve_at(&self) -> DemoLease { DemoLease }\n"
        "}\n",
        encoding="utf-8",
    )
    (prim_src / "lease.rs").write_text(
        "pub struct DemoLease;\n"
        "impl DemoLease {\n"
        "    pub fn complete_at(self) {}\n"
        "}\n",
        encoding="utf-8",
    )

    lvl_dir = root / "level-05-web-and-databases"
    lvl_dir.mkdir(parents=True)
    (lvl_dir / "README.md").write_text("# المستوى 5\n", encoding="utf-8")
    return lvl_dir / "01-demo-lesson.md"


class Wave38cLessonSymbolAuditTests(unittest.TestCase):
    def test_lesson_body_stale_parenthesized_reexport_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = _seed_synthetic_workspace(root)
            lesson.write_text(
                "# 5.1 درس تجريبي\n"
                "راجع [`demo-primitives/src/lib.rs`](../examples/demo-primitives/src/lib.rs) "
                "(`DemoStore` و`DemoLease`).\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level_readme_symbol_locations(root, errs)
            self.assertEqual(len(errs), 1, errs)
            self.assertIn("01-demo-lesson.md:2", errs[0])
            self.assertIn("`DemoLease`", errs[0])
            self.assertIn("examples/demo-primitives/src/lease.rs", errs[0])

    def test_lesson_body_stale_backticked_symbol_link_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = _seed_synthetic_workspace(root)
            lesson.write_text(
                "# 5.1 درس تجريبي\n"
                "استخدم [`DemoLease`](../examples/demo-primitives/src/lib.rs) "
                "مع [`DemoStore`](../examples/demo-primitives/src/lib.rs).\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level_readme_symbol_locations(root, errs)
            self.assertEqual(len(errs), 1, errs)
            self.assertIn("01-demo-lesson.md:2", errs[0])
            self.assertIn("`DemoLease`", errs[0])
            self.assertIn("examples/demo-primitives/src/lease.rs", errs[0])

    def test_lesson_body_accurate_symbol_attributions_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = _seed_synthetic_workspace(root)
            lesson.write_text(
                "# 5.1 درس تجريبي\n"
                "راجع [`DemoStore`](../examples/demo-primitives/src/lib.rs) "
                "([`lib.rs`](../examples/demo-primitives/src/lib.rs) (`DemoStore::reserve_at`)) "
                "وتذكرة [`DemoLease`](../examples/demo-primitives/src/lease.rs) "
                "([`lease.rs`](../examples/demo-primitives/src/lease.rs) (`DemoLease::complete_at`)).\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level_readme_symbol_locations(root, errs)
            self.assertEqual(errs, [])

    def test_undocumented_primitives_crate_fails_even_if_in_readme_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = _seed_synthetic_workspace(root)
            (root / "level-05-web-and-databases" / "README.md").write_text(
                "# المستوى 5\n- حزمة `demo-primitives`\n",
                encoding="utf-8",
            )
            lesson.write_text(
                "# 5.1 درس تجريبي\nلا يذكر الحزمة المشتركة إطلاقًا.\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_level_readme_symbol_locations(root, errs)
            self.assertEqual(len(errs), 1, errs)
            self.assertIn("primitives-lesson-coverage lint", errs[0])
            self.assertIn("examples/demo-primitives", errs[0])

    def test_documented_primitives_crate_in_primary_lesson_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = _seed_synthetic_workspace(root)
            lesson.write_text(
                "# 5.1 درس تجريبي\nتشرح هذه الفقرة حزمة `demo-primitives`.\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_primitives_lesson_coverage(root, errs)
            self.assertEqual(errs, [])

    def test_real_repo_all_lessons_and_primitives_pass(self) -> None:
        from verifier.markdown_checks import readme_symbol_location

        self.assertFalse(hasattr(readme_symbol_location, "_LEGACY_UNLOCKED_REEXPORT_ALLOWLIST"))
        errs: list[str] = []
        verify_level_readme_symbol_locations(REPO_ROOT, errs)
        self.assertEqual(errs, [])


if __name__ == "__main__":
    unittest.main()
