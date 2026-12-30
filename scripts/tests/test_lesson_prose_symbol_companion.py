"""Unit tests for unified companion crate discovery (`exercises/`, `examples/`, `capstones/`)
and bidirectional domain-type checks in `lesson_prose_symbol.py`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from verifier.exercise_checks.lesson_prose_symbol import (  # noqa: E402
    COMPANION_INTERNAL_HELPER_OPT_OUT,
    discover_companion_crate_mappings,
    verify_lesson_prose_symbol_drift,
)


def _seed_companion_workspace(root: pathlib.Path, lesson_text: str) -> None:
    (root / "level-05-web-and-databases").mkdir(parents=True, exist_ok=True)
    (root / "level-05-web-and-databases" / "01-demo.md").write_text(
        lesson_text, encoding="utf-8"
    )
    (root / "exercises" / "ex-05-demo" / "src").mkdir(parents=True, exist_ok=True)
    (root / "exercises" / "ex-05-demo" / "src" / "lib.rs").write_text(
        "pub struct LocalStub;\n", encoding="utf-8"
    )
    (root / "examples" / "level-05-demo" / "src").mkdir(parents=True, exist_ok=True)
    (root / "examples" / "level-05-demo" / "src" / "lib.rs").write_text(
        "pub struct DemoDomainType;\n"
        "pub struct InternalScratch;\n",
        encoding="utf-8",
    )
    (root / "capstones" / "mini-cms-core" / "src").mkdir(parents=True, exist_ok=True)
    (root / "capstones" / "mini-cms-core" / "src" / "models.rs").write_text(
        "pub struct PublicPostView;\n"
        "pub struct UserAuthRecord;\n"
        "pub struct EditScope;\n"
        "pub struct ContentRecordParts;\n",
        encoding="utf-8",
    )
    (root / "capstones" / "mini-cms" / "src").mkdir(parents=True, exist_ok=True)
    (root / "capstones" / "mini-cms" / "src" / "blocking.rs").write_text(
        "pub struct BoundedBlockingExecutor;\n",
        encoding="utf-8",
    )


class CompanionCrateProseSymbolTests(unittest.TestCase):
    def test_discovers_exercises_examples_and_capstones_together(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_companion_workspace(root, "# Demo\n")
            mappings = discover_companion_crate_mappings(root, [])
            self.assertEqual(len(mappings), 1)
            lvl, ex_src, eg_srcs, cap_srcs = mappings[0]
            self.assertEqual(lvl, "level-05-web-and-databases")
            self.assertEqual(ex_src, "exercises/ex-05-demo/src")
            self.assertEqual(eg_srcs, ("examples/level-05-demo/src",))
            self.assertEqual(
                cap_srcs,
                ("capstones/mini-cms-core/src", "capstones/mini-cms/src"),
            )

    def test_flags_missing_companion_domain_types_and_ignores_opted_out_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_companion_workspace(
                root,
                "# Demo\n\n"
                "```rust\n"
                "struct PublicPostView;\n"
                "```\n",
            )
            errors: list[str] = []
            verify_lesson_prose_symbol_drift(root, errors)
            self.assertTrue(
                any("companion-symbol-coverage lint" in e and "`DemoDomainType`" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("companion-symbol-coverage lint" in e and "`UserAuthRecord`" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("companion-symbol-coverage lint" in e and "`BoundedBlockingExecutor`" in e for e in errors),
                errors,
            )
            # Internal helper structs in opt-out list must never be flagged.
            self.assertIn("InternalScratch", COMPANION_INTERNAL_HELPER_OPT_OUT)
            self.assertIn("ContentRecordParts", COMPANION_INTERNAL_HELPER_OPT_OUT)
            self.assertFalse(any("InternalScratch" in e for e in errors), errors)
            self.assertFalse(any("ContentRecordParts" in e for e in errors), errors)

    def test_flags_prose_reference_to_companion_type_absent_from_rust_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_companion_workspace(
                root,
                "# Demo\n\n"
                "Prose discusses `DemoDomainType`, `PublicPostView`, `UserAuthRecord`, `EditScope`, and `BoundedBlockingExecutor`.\n",
            )
            errors: list[str] = []
            verify_lesson_prose_symbol_drift(root, errors)
            self.assertTrue(
                any("prose-symbol-drift lint" in e and "`DemoDomainType`" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("prose-symbol-drift lint" in e and "`BoundedBlockingExecutor`" in e for e in errors),
                errors,
            )

    def test_passes_when_all_tracked_companion_types_are_taught_in_rust_and_prose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_companion_workspace(
                root,
                "# Demo\n\n"
                "We teach `DemoDomainType`, `PublicPostView`, `UserAuthRecord`, `EditScope`, and `BoundedBlockingExecutor`.\n\n"
                "```rust\n"
                "struct DemoDomainType;\n"
                "struct PublicPostView;\n"
                "struct UserAuthRecord;\n"
                "enum EditScope { Any }\n"
                "struct BoundedBlockingExecutor;\n"
                "```\n",
            )
            errors: list[str] = []
            verify_lesson_prose_symbol_drift(root, errors)
            self.assertEqual(errors, [])

    def test_real_repo_passes_bidirectional_companion_checks(self) -> None:
        errors: list[str] = []
        verify_lesson_prose_symbol_drift(REPO_ROOT, errors)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
