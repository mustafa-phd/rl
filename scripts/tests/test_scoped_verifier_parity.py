"""Parity tests for shared Rust static guards and scoped Markdown repo rule dispatch."""

from __future__ import annotations

import pathlib
import tempfile
import unittest
from unittest import mock

from verifier.cli import repo_phase, scoped_level_phase
from verifier.markdown_checks.rule_registry import (
    MARKDOWN_REPO_RULE_REGISTRY,
    RepoMarkdownRule,
)


class ScopedVerifierParityTests(unittest.TestCase):
    def test_scoped_exercise_static_guards_runs_binding_clarity_and_matches_repo_phase(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-06-web-security"
            src_dir = crate_dir / "src"
            src_dir.mkdir(parents=True)
            rs_file = src_dir / "lib.rs"
            rs_file.write_text("pub fn demo() { let x = 1; let _ = x; }\n", encoding="utf-8")

            scoped_errors: list[str] = []
            with mock.patch.object(
                scoped_level_phase, "verify_rust_file_binding_clarity"
            ) as mock_binding:
                scoped_level_phase._run_scoped_exercise_static_guards(
                    root, [crate_dir], scoped_errors
                )
            mock_binding.assert_called_once()

            self.assertIs(
                repo_phase.run_rust_file_static_guards,
                scoped_level_phase.run_rust_file_static_guards,
            )
            with mock.patch.object(
                repo_phase, "run_rust_file_static_guards"
            ) as mock_shared:
                repo_errors = repo_phase._check_single_policy_extra_file(rs_file, root, None)
            mock_shared.assert_called_once()
            self.assertEqual(mock_shared.call_args.kwargs["include_common_policy"], False)
            self.assertEqual(repo_errors, [])

    def test_scoped_markdown_repo_rules_dispatches_all_11_registry_rules_with_scope_filter(self) -> None:
        self.assertEqual(len(MARKDOWN_REPO_RULE_REGISTRY), 11)
        expected_ids = [r.rule_id for r in MARKDOWN_REPO_RULE_REGISTRY]
        dispatched: list[str] = []

        def fake_dispatch(
            _repo_root: pathlib.Path,
            raw_errors: list[str],
            *,
            all_files: object = None,
            lesson_files: object = None,
            rule_id: str | None = None,
        ) -> None:
            assert rule_id is not None
            dispatched.append(rule_id)
            if rule_id == "lesson_nav_chain":
                raw_errors.append("level-06-web-security/01-intro.md: broken nav")
                raw_errors.append("level-02-ownership/01-intro.md: unrelated level nav")

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            errors: list[str] = []
            with mock.patch.object(
                scoped_level_phase, "dispatch_repo_markdown_rules", side_effect=fake_dispatch
            ):
                scoped_level_phase._run_scoped_markdown_repo_rules(
                    root, [], {"level-06"}, {"ex-06-web-security"}, errors
                )

        self.assertEqual(dispatched, expected_ids)
        self.assertEqual(errors, ["level-06-web-security/01-intro.md: broken nav"])

    def test_new_markdown_repo_rule_auto_applies_to_scoped_runs(self) -> None:
        extra_rule = RepoMarkdownRule("synthetic_future_rule", lambda _r, _e, _f: None)
        extended_registry = (*MARKDOWN_REPO_RULE_REGISTRY, extra_rule)
        dispatched: list[str] = []

        def fake_dispatch(
            _repo_root: pathlib.Path,
            _raw_errors: list[str],
            *,
            all_files: object = None,
            lesson_files: object = None,
            rule_id: str | None = None,
        ) -> None:
            assert rule_id is not None
            dispatched.append(rule_id)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            errors: list[str] = []
            with (
                mock.patch.object(
                    scoped_level_phase, "MARKDOWN_REPO_RULE_REGISTRY", extended_registry
                ),
                mock.patch.object(
                    scoped_level_phase, "dispatch_repo_markdown_rules", side_effect=fake_dispatch
                ),
            ):
                scoped_level_phase._run_scoped_markdown_repo_rules(
                    root, [], {"level-01"}, {"ex-01-ownership"}, errors
                )

        self.assertIn("synthetic_future_rule", dispatched)


if __name__ == "__main__":
    unittest.main()
