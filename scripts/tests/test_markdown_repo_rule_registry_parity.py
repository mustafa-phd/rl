"""Unit tests for MARKDOWN_REPO_RULE_REGISTRY deduplication and snapshot prose caching."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks import structure_rules  # noqa: E402
from verifier.markdown_checks.rule_registry import (  # noqa: E402
    MARKDOWN_REPO_RULE_REGISTRY,
    dispatch_repo_markdown_rules,
)
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402


def _build_minimal_parity_repo(root: pathlib.Path) -> None:
    """Create an isolated temp repo with an unreferenced exercise module and a valid level lesson."""
    (root / "README.md").write_text("# Rust Course\n", encoding="utf-8")
    (root / "examples").mkdir()
    (root / "examples" / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["level-02-demo"]\n',
        encoding="utf-8",
    )
    ex_demo_src = root / "examples" / "level-02-demo" / "src"
    ex_demo_src.mkdir(parents=True)
    (root / "examples" / "level-02-demo" / "Cargo.toml").write_text(
        '[package]\nname = "level-02-demo"\nversion = "0.1.0"\nedition = "2024"\n',
        encoding="utf-8",
    )
    (ex_demo_src / "lib.rs").write_text("pub fn demo() {}\n", encoding="utf-8")

    ex_src = root / "exercises" / "ex-02-typestate" / "src"
    ex_src.mkdir(parents=True)
    (root / "exercises" / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["ex-02-typestate"]\n',
        encoding="utf-8",
    )
    (root / "exercises" / "ex-02-typestate" / "Cargo.toml").write_text(
        '[package]\nname = "ex-02-typestate"\nversion = "0.1.0"\nedition = "2024"\n',
        encoding="utf-8",
    )
    (ex_src / "lib.rs").write_text("pub mod unreferenced_mod;\n", encoding="utf-8")
    (ex_src / "unreferenced_mod.rs").write_text("pub fn helper() {}\n", encoding="utf-8")

    lvl02 = root / "level-02-domain-and-abstractions"
    lvl02.mkdir()
    (lvl02 / "README.md").write_text(
        "# المستوى 2\nراجع [`exercises/ex-02-typestate/src/lib.rs`](../exercises/ex-02-typestate/src/lib.rs).\n",
        encoding="utf-8",
    )
    (lvl02 / "01-intro.md").write_text(
        "# 2.1 مقدمة\nراجع [`examples/level-02-demo/src/lib.rs`](../examples/level-02-demo/src/lib.rs).\n",
        encoding="utf-8",
    )


class MarkdownRepoRuleRegistryParityTests(unittest.TestCase):
    def test_registry_has_unique_rule_ids(self) -> None:
        rule_ids = [rule.rule_id for rule in MARKDOWN_REPO_RULE_REGISTRY]
        self.assertEqual(
            len(rule_ids),
            len(set(rule_ids)),
            f"Duplicate rule_id(s) in MARKDOWN_REPO_RULE_REGISTRY: {rule_ids}",
        )

    def test_dispatch_repo_markdown_rules_emits_no_duplicate_diagnostics_or_executions(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _build_minimal_parity_repo(root)

            call_counts = {"shared": 0, "workspace": 0}
            orig_shared = structure_rules.verify_shared_primitive_crates_parity
            orig_workspace = structure_rules.verify_workspace_production_module_parity

            def wrapped_shared(*args, **kwargs):
                call_counts["shared"] += 1
                return orig_shared(*args, **kwargs)

            def wrapped_workspace(*args, **kwargs):
                call_counts["workspace"] += 1
                return orig_workspace(*args, **kwargs)

            errors: list[str] = []
            with (
                mock.patch(
                    "verifier.markdown_checks.rule_registry.verify_shared_primitive_crates_parity",
                    side_effect=wrapped_shared,
                ),
                mock.patch(
                    "verifier.markdown_checks.rule_registry.verify_workspace_production_module_parity",
                    side_effect=wrapped_workspace,
                ),
                use_snapshot(RepoSnapshot.build(root)),
            ):
                dispatch_repo_markdown_rules(root, errors, all_files=[], lesson_files=[])

            self.assertEqual(call_counts["shared"], 1, call_counts)
            self.assertEqual(call_counts["workspace"], 1, call_counts)
            self.assertEqual(
                len(errors),
                len(set(errors)),
                f"Duplicate diagnostic lines emitted by MARKDOWN_REPO_RULE_REGISTRY: {errors}",
            )
            module_errs = [
                e
                for e in errors
                if "exercises/ex-02-typestate/src/unreferenced_mod.rs" in e
            ]
            self.assertEqual(len(module_errs), 1, errors)

    def test_collect_level_lesson_prose_caches_per_repo_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _build_minimal_parity_repo(root)

            orig_parse = structure_rules.get_parsed_markdown_doc
            lesson_parse_calls = 0

            def counting_parse(path: pathlib.Path):
                nonlocal lesson_parse_calls
                if path.name == "01-intro.md":
                    lesson_parse_calls += 1
                return orig_parse(path)

            errors: list[str] = []
            snap = RepoSnapshot.build(root)
            with (
                use_snapshot(snap),
                mock.patch.object(
                    structure_rules,
                    "get_parsed_markdown_doc",
                    side_effect=counting_parse,
                ),
            ):
                structure_rules.verify_shared_primitive_crates_parity(root, errors)
                calls_after_shared = lesson_parse_calls
                cached_prose = structure_rules._collect_level_lesson_prose(root)
                structure_rules.verify_workspace_production_module_parity(root, errors)
                calls_after_workspace = lesson_parse_calls
                cached_prose_again = structure_rules._collect_level_lesson_prose(root)

            self.assertIs(cached_prose, cached_prose_again)
            self.assertEqual(
                calls_after_workspace,
                calls_after_shared,
                "Expected workspace_production_module_parity to reuse cached level lesson prose "
                f"without rescanning lessons (before={calls_after_shared}, after={calls_after_workspace})",
            )


if __name__ == "__main__":
    unittest.main()
