"""Isolated fast-tier unit tests for Markdown rule registry completeness and dispatch."""

from __future__ import annotations

import argparse
import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.core import Stats
from verifier.markdown_checks.rule_registry import (
    MARKDOWN_HELPER_MODULES,
    MARKDOWN_REPO_RULE_REGISTRY,
    MARKDOWN_RULE_REGISTRY,
    MarkdownRuleContext,
    dispatch_markdown_rules,
)
from verifier.meta_lint_cache import check_markdown_rule_registry_completeness
from verifier.snapshot import get_parsed_markdown_doc


class TestMarkdownRuleRegistryCompleteness(unittest.TestCase):
    """Isolated temp-dir tests for `check_markdown_rule_registry_completeness`."""

    def _make_synthetic_verifier(
        self,
        root: pathlib.Path,
        *,
        registry_src: str,
        modules: dict[str, str],
    ) -> pathlib.Path:
        verifier_dir = root / "scripts" / "verifier"
        md_dir = verifier_dir / "markdown_checks"
        md_dir.mkdir(parents=True, exist_ok=True)
        (md_dir / "__init__.py").write_text("", encoding="utf-8")
        (md_dir / "rule_registry.py").write_text(registry_src, encoding="utf-8")
        for mod_name, src in modules.items():
            (md_dir / f"{mod_name}.py").write_text(src, encoding="utf-8")
        return verifier_dir

    def test_accepts_fully_registered_and_helper_modules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            verifier_dir = self._make_synthetic_verifier(
                root,
                registry_src=(
                    "from .alpha_check import verify_alpha\n"
                    "MARKDOWN_HELPER_MODULES = {'shared_tables': 'alpha_check'}\n"
                ),
                modules={
                    "alpha_check": "def verify_alpha(): pass\n",
                    "shared_tables": "ITEMS = ('a',)\n",
                },
            )
            errors: list[str] = []
            check_markdown_rule_registry_completeness(verifier_dir, root, errors)
            self.assertEqual(errors, [])

    def test_rejects_unregistered_markdown_check_module(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            verifier_dir = self._make_synthetic_verifier(
                root,
                registry_src=(
                    "from .alpha_check import verify_alpha\n"
                    "MARKDOWN_HELPER_MODULES = {}\n"
                ),
                modules={
                    "alpha_check": "def verify_alpha(): pass\n",
                    "orphan_check": "def verify_orphan(): pass\n",
                },
            )
            errors: list[str] = []
            check_markdown_rule_registry_completeness(verifier_dir, root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("unregistered Markdown check module `orphan_check`", errors[0])

    def test_rejects_stale_helper_module_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            verifier_dir = self._make_synthetic_verifier(
                root,
                registry_src=(
                    "from .alpha_check import verify_alpha\n"
                    "MARKDOWN_HELPER_MODULES = {'deleted_helper': 'alpha_check'}\n"
                ),
                modules={"alpha_check": "def verify_alpha(): pass\n"},
            )
            errors: list[str] = []
            check_markdown_rule_registry_completeness(verifier_dir, root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("stale `MARKDOWN_HELPER_MODULES` entry `deleted_helper`", errors[0])

    def test_registry_has_unique_rule_ids_and_block_dispatch(self) -> None:
        rule_ids = [r.rule_id for r in MARKDOWN_RULE_REGISTRY]
        self.assertEqual(len(rule_ids), len(set(rule_ids)))
        repo_ids = [r.rule_id for r in MARKDOWN_REPO_RULE_REGISTRY]
        self.assertEqual(len(repo_ids), len(set(repo_ids)))
        self.assertGreaterEqual(len(MARKDOWN_HELPER_MODULES), 1)
        self.assertIn("rust_block_length", rule_ids)
        self.assertIn("external_snippet_hygiene", rule_ids)
        self.assertIn("commonmark_spacing", rule_ids)
        self.assertIn("level08_regression_guards", rule_ids)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_path = root / "README.md"
            text = "# Demo\n\n```rust\nlet x = 1;\n```\n"
            md_path.write_text(text, encoding="utf-8")
            doc = get_parsed_markdown_doc(md_path, text)
            args = argparse.Namespace(
                max_lesson_bullet_chars=500,
                max_list_block_chars=2200,
                max_list_block_items=20,
                max_lesson_prose_chars=450,
                max_blockquote_line_chars=400,
                max_blockquote_block_chars=800,
                strict_pedagogy_all=False,
                strict_source_urls=False,
                max_lesson_table_row_chars=600,
                max_closing_takeaway_chars=400,
                check_post_table_duplication=False,
                max_rust_block_lines=0,
                max_readme_table_row_chars=600,
                max_consecutive_rust_lines=100,
                min_interleaved_prose_lines=3,
                max_rust_line_chars=100,
            )
            errors: list[str] = []
            ctx = MarkdownRuleContext(
                doc=doc,
                md_file=md_path,
                text=text,
                rel_md_posix="README.md",
                is_lesson=False,
                is_extended_teaching=False,
                repo_root=root,
                args=args,
                source_url_levels=set(),
                stats=Stats(),
                errors=errors,
                heading_cache={},
                ws_cargo_catalog=None,  # type: ignore[arg-type]
                crate_features_map={},
                exercise_symbol_cache={},
                example_symbol_cache={},
            )
            # Only verify block-scoped rule invocation works without raising on synthetic context
            block_rules = [r for r in MARKDOWN_RULE_REGISTRY if r.scope == "block_common"]
            self.assertTrue(block_rules)
            for rule in block_rules:
                rule.runner(ctx)
            self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
