"""Unit tests for Level 5 GraphQL companion parity and anti-staleness snippet-root caps."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.exercise_checks.companion_api_parity import (
    STARTER_REFERENCE_LEGACY_SIG_ALLOWLIST,
    check_companion_public_api_coverage,
    check_starter_to_reference_api_parity,
)
from verifier.exercise_checks.lesson_prose_symbol import discover_companion_crate_mappings
from verifier.meta_lint_hygiene import (
    MAX_LESSON_SNIPPETS_ROOT_LINES,
    _LEGACY_UNSPLIT_SNIPPET_ROOT_CAPS,
    check_lesson_snippets_root_caps,
)


class TestLevel05GraphQlCompanionParity(unittest.TestCase):
    """Covers `graphql-guard-primitives` discovery and Level 5 starter/reference parity."""

    def test_discover_companion_crate_mappings_includes_graphql_guard_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "level-05-web-and-databases").mkdir(parents=True)
            (root / "exercises" / "ex-05-web-db" / "src").mkdir(parents=True)
            (root / "examples" / "level-05-web-db" / "src").mkdir(parents=True)
            (root / "examples" / "graphql-guard-primitives" / "src").mkdir(parents=True)

            mappings = discover_companion_crate_mappings(root, [])
            self.assertEqual(len(mappings), 1)
            level_dir, ex_src, example_srcs, _cap_srcs = mappings[0]
            self.assertEqual(level_dir, "level-05-web-and-databases")
            self.assertEqual(ex_src, "exercises/ex-05-web-db/src")
            self.assertEqual(
                example_srcs,
                (
                    "examples/level-05-web-db/src",
                    "examples/graphql-guard-primitives/src",
                ),
            )

    def test_level05_graphql_parity_tracks_unallowlisted_drift_and_accounts_for_four_fns(self) -> None:
        for fn_name in (
            "validate_selection_tree",
            "validate_fragment_graph",
            "detect_cyclic_fragments",
            "require_field_scope",
        ):
            self.assertIn(("level-05", "", fn_name), STARTER_REFERENCE_LEGACY_SIG_ALLOWLIST)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "level-05-web-and-databases").mkdir(parents=True)
            (root / "exercises" / "ex-05-web-db" / "src").mkdir(parents=True)
            (root / "examples" / "graphql-guard-primitives" / "src").mkdir(parents=True)

            (root / "examples" / "graphql-guard-primitives" / "src" / "lib.rs").write_text(
                "pub struct GraphQlGuardPolicy { max_depth: usize }\n"
                "pub fn validate_selection_tree(roots: &[u8], policy: &GraphQlGuardPolicy) -> Result<usize, ()> { Ok(0) }\n"
                "pub fn check_graphql_budget(depth: usize, max_depth: usize) -> Result<(), ()> { Ok(()) }\n",
                encoding="utf-8",
            )
            (root / "exercises" / "ex-05-web-db" / "src" / "graphql_guard.rs").write_text(
                "pub struct QueryGuardConfig;\n"
                "pub fn validate_selection_tree(_roots: &[u8], _cfg: &QueryGuardConfig) -> Result<usize, ()> { todo!() }\n"
                "pub fn check_graphql_budget(_depth: u32) -> bool { todo!() }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            check_starter_to_reference_api_parity(
                "level-05-web-and-databases",
                "exercises/ex-05-web-db/src",
                ["examples/graphql-guard-primitives/src"],
                root,
                errors,
            )
            # `validate_selection_tree` is explicitly allowlisted; `check_graphql_budget` is not.
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("check_graphql_budget", errors[0])
            self.assertNotIn("validate_selection_tree", errors[0])

    def test_primitives_crate_skips_prose_symbol_coverage_while_enforcing_starter_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "level-05-web-and-databases").mkdir(parents=True)
            (root / "exercises" / "ex-05-web-db" / "src").mkdir(parents=True)
            (root / "examples" / "graphql-guard-primitives" / "src").mkdir(parents=True)

            (root / "examples" / "graphql-guard-primitives" / "src" / "lib.rs").write_text(
                "pub const MAX_ALLOWED_DEPTH: usize = 8;\n"
                "pub struct InternalPolicyType { depth: usize }\n"
                "pub fn unallowlisted_guard(x: usize) -> usize { x }\n",
                encoding="utf-8",
            )
            (root / "exercises" / "ex-05-web-db" / "src" / "graphql_guard.rs").write_text(
                "pub fn unallowlisted_guard(_x: u32) -> bool { todo!() }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            check_companion_public_api_coverage(
                "level-05-web-and-databases",
                ("examples/graphql-guard-primitives/src",),
                ["# Lesson\n"],
                root,
                set(),
                errors,
            )
            self.assertFalse(
                any("companion-symbol-coverage lint" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("starter-reference-signature-parity lint" in e and "unallowlisted_guard" in e for e in errors),
                errors,
            )


class TestSnippetRootCapsAntiStaleness(unittest.TestCase):
    """Covers pruning of refactored snippet-root caps and stale-entry rejection."""

    def test_legacy_caps_retain_only_levels_01_to_04(self) -> None:
        expected = {
            "examples/level-01-basics/tests/lesson_snippets.rs",
            "examples/level-02-auth-fsm/tests/lesson_snippets.rs",
            "examples/level-03-core-lib/tests/lesson_snippets.rs",
            "examples/level-04-tokio/tests/lesson_snippets.rs",
        }
        self.assertEqual(set(_LEGACY_UNSPLIT_SNIPPET_ROOT_CAPS.keys()), expected)

    def test_check_lesson_snippets_root_caps_rejects_stale_legacy_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy_file = root / "examples" / "level-01-basics" / "tests" / "lesson_snippets.rs"
            legacy_file.parent.mkdir(parents=True)

            # A file still above MAX_LESSON_SNIPPETS_ROOT_LINES and <= cap passes.
            legacy_file.write_text(
                "\n".join("// line" for _ in range(MAX_LESSON_SNIPPETS_ROOT_LINES + 10)) + "\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            check_lesson_snippets_root_caps(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Once refactored to <= MAX_LESSON_SNIPPETS_ROOT_LINES, the legacy cap is stale and must fail.
            legacy_file.write_text("mod sub;\n", encoding="utf-8")
            stale_errors: list[str] = []
            check_lesson_snippets_root_caps(root, stale_errors)
            self.assertEqual(len(stale_errors), 1, stale_errors)
            self.assertIn("stale `_LEGACY_UNSPLIT_SNIPPET_ROOT_CAPS` entry", stale_errors[0])


if __name__ == "__main__":
    unittest.main()
