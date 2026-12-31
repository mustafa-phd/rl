"""Isolated fast-tier unit & regression tests for Wave 51 verifier gates and 13-level parity."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import verify_course
from verifier.cargo_checks.externs_features import (
    RL_SNIPPET_EXTERNS_LEVEL_FEATURES,
    resolve_harness_features_for_levels,
)
from verifier import cli as verifier_cli
from verifier.cli import entrypoint, repo_phase
from verifier.exercise_checks import (
    companion_api_parity,
    verify_lesson_prose_symbol_drift,
)
from verifier.markdown_checks import rule_registry, snippet_assertion_gate
from verifier.meta_lint import verify_verifier_meta_lint
from verifier.security_checks import verify_level11_vault_guard


class RepoMarkdownDispatcherAndMetaLintTests(unittest.TestCase):
    def test_dispatch_repo_markdown_rules_routes_all_10_rules_correctly(self) -> None:
        rule_ids = [rule.rule_id for rule in rule_registry.MARKDOWN_REPO_RULE_REGISTRY]
        self.assertGreaterEqual(len(rule_ids), 10)
        self.assertIn("lesson_nav_chain", rule_ids)
        self.assertIn("curriculum_snippet_harness_coverage", rule_ids)
        self.assertIn("shared_primitive_crates_parity", rule_ids)
        self.assertIn("workspace_production_module_parity", rule_ids)

        called: list[tuple[str, object]] = []
        fake_rules = tuple(
            rule_registry.RepoMarkdownRule(
                rid,
                lambda _root, _errs, files, _rid=rid: called.append((_rid, files)),
            )
            for rid in rule_ids
        )
        all_files = [pathlib.Path("README.md"), pathlib.Path("level-01/01-intro.md")]
        lesson_files = [pathlib.Path("level-01/01-intro.md")]

        with mock.patch.object(rule_registry, "MARKDOWN_REPO_RULE_REGISTRY", fake_rules):
            rule_registry.dispatch_repo_markdown_rules(
                pathlib.Path("/tmp/fake"),
                [],
                all_files=all_files,
                lesson_files=lesson_files,
            )

        self.assertEqual([rid for rid, _ in called], rule_ids)
        by_id = dict(called)
        self.assertEqual(by_id["lesson_nav_chain"], lesson_files)
        for rid, files_arg in called:
            if rid != "lesson_nav_chain":
                self.assertEqual(files_arg, all_files)

    def test_meta_lint_flags_missing_repo_markdown_dispatcher_call_in_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cli_dir = root / "scripts" / "verifier" / "cli"
            cli_dir.mkdir(parents=True)
            (cli_dir / "__init__.py").write_text("", encoding="utf-8")
            repo_phase_file = cli_dir / "repo_phase.py"
            repo_phase_file.write_text(
                "def run_repo_wide_phase():\n    return None\n",
                encoding="utf-8",
            )
            md_dir = root / "scripts" / "verifier" / "markdown_checks"
            md_dir.mkdir(parents=True)
            (md_dir / "__init__.py").write_text("", encoding="utf-8")
            (md_dir / "rule_registry.py").write_text(
                "MARKDOWN_REPO_RULE_REGISTRY = ('dummy',)\n"
                "def dispatch_repo_markdown_rules(root, errors):\n"
                "    return None\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_verifier_meta_lint(root, errors)
            self.assertTrue(
                any("dispatch_repo_markdown_rules" in err for err in errors),
                f"Expected dispatcher meta-lint error, got: {errors}",
            )

            repo_phase_file.write_text(
                "from verifier.markdown_checks import dispatch_repo_markdown_rules\n\n"
                "def run_repo_wide_phase(root, errors):\n"
                "    dispatch_repo_markdown_rules(root, errors)\n",
                encoding="utf-8",
            )
            errors_after: list[str] = []
            verify_verifier_meta_lint(root, errors_after)
            self.assertFalse(
                any("dispatch_repo_markdown_rules" in err for err in errors_after),
                f"Unexpected dispatcher meta-lint error after wiring: {errors_after}",
            )


class Level11VaultGuardWiringTests(unittest.TestCase):
    def test_verify_level11_vault_guard_lazy_facade_and_no_monkey_patching(self) -> None:
        self.assertIs(verify_course.verify_level11_vault_guard, verify_level11_vault_guard)
        src = pathlib.Path(verify_course.__file__).read_text(encoding="utf-8")
        self.assertNotIn("repo_phase.run_repo_wide_phase =", src)
        self.assertNotIn("repo_phase.run_scoped_level_phase =", src)

    def test_programmatic_cli_main_invokes_level11_vault_guard_repo_wide_and_scoped(self) -> None:
        sentinel = "SENTINEL_LEVEL11_VAULT_GUARD_INVOKED"

        def _fake_vault_guard(_root: pathlib.Path, errs: list[str]) -> None:
            errs.append(sentinel)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "README.md").write_text("# Course\n", encoding="utf-8")
            l11_dir = root / "level-11-reverse-engineering-and-hardening"
            l11_dir.mkdir(parents=True)
            (l11_dir / "README.md").write_text("# Level 11\n", encoding="utf-8")
            l01_dir = root / "level-01-foundations"
            l01_dir.mkdir(parents=True)
            (l01_dir / "README.md").write_text("# Level 01\n", encoding="utf-8")

            captured: list[list[str]] = []

            def _capture_summary(*summary_args, **summary_kwargs) -> int:
                errs_arg = summary_kwargs.get("errors", summary_args[6])
                captured.append(list(errs_arg))
                return 0

            with mock.patch.object(
                repo_phase, "verify_level11_vault_guard", side_effect=_fake_vault_guard
            ), mock.patch.object(
                verifier_cli, "print_summary_and_exit", side_effect=_capture_summary
            ), mock.patch.object(
                entrypoint, "_prewarm_standard_audit_cache"
            ):
                entrypoint.main(["--skip-compile", "--root", str(root)])
                self.assertIn(sentinel, captured[-1])

                entrypoint.main(
                    ["--skip-compile", "--only-level", "level-11", "--root", str(root)]
                )
                self.assertIn(sentinel, captured[-1])

                entrypoint.main(
                    ["--skip-compile", "--only-level", "level-01", "--root", str(root)]
                )
                self.assertNotIn(sentinel, captured[-1])


class Universal13LevelApiParityTests(unittest.TestCase):
    def test_allowlist_removed_and_all_13_levels_strictly_enforced(self) -> None:
        self.assertFalse(hasattr(companion_api_parity, "STRICT_PUBLIC_API_PARITY_LEVELS"))
        all_levels = [
            "level-01-foundations",
            "level-02-domain-and-abstractions",
            "level-03-tooling-errors-testing-macros",
            "level-04-concurrency-and-tokio",
            "level-05-web-and-databases",
            "level-06-web-and-application-security",
            "level-07-unsafe-ffi-and-miri",
            "level-08-performance-profiling-simd",
            "level-09-networking-crypto-and-pqc",
            "level-10-systems-nostd-embedded",
            "level-11-reverse-engineering-and-hardening",
            "level-12-formal-verification-and-capstone",
            "level-20-network-edge-and-protocols",
        ]
        for level_dir in all_levels:
            self.assertTrue(
                companion_api_parity.should_enforce_strict_public_api_parity(
                    level_dir, pathlib.Path(level_dir)
                ),
                f"Expected strict parity for {level_dir}",
            )

    def test_free_pub_fn_and_return_type_drift_caught_on_level01(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_src = root / "exercises" / "ex-01-basics" / "src"
            ex_src.mkdir(parents=True)
            (ex_src / "lib.rs").write_text("", encoding="utf-8")

            crate_src = root / "examples" / "level-01-basics" / "src"
            crate_src.mkdir(parents=True)
            (crate_src / "lib.rs").write_text(
                "pub struct ParseError;\n"
                "pub fn parse_header(raw: &[u8]) -> Result<u32, ParseError> {\n"
                "    let _ = raw;\n"
                "    Ok(1)\n"
                "}\n",
                encoding="utf-8",
            )
            lesson_dir = root / "level-01-foundations"
            lesson_dir.mkdir(parents=True)
            lesson = lesson_dir / "01-intro.md"
            lesson.write_text(
                "# Intro\n\n"
                "نستخدم `parse_header` و `ParseError` هنا.\n\n"
                "```rust\n"
                "fn parse_header(raw: &[u8]) -> Option<u32> {\n"
                "    let _ = raw;\n"
                "    Some(1)\n"
                "}\n"
                "```\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_lesson_prose_symbol_drift(root, errors)
            self.assertTrue(
                any(
                    "companion-signature-parity" in err
                    and "parse_header(&[u8]) -> Option<u32>" in err
                    and "parse_header(&[u8]) -> Result<u32, ParseError>" in err
                    for err in errors
                ),
                f"Expected return-type drift error for free pub fn parse_header, got: {errors}",
            )

            lesson.write_text(
                "# Intro\n\n"
                "نستخدم `parse_header` و `ParseError` هنا.\n\n"
                "```rust\n"
                "struct ParseError;\n"
                "fn parse_header(raw: &[u8]) -> Result<u32, ParseError> {\n"
                "    let _ = raw;\n"
                "    Ok(1)\n"
                "}\n"
                "```\n",
                encoding="utf-8",
            )
            errors_fixed: list[str] = []
            verify_lesson_prose_symbol_drift(root, errors_fixed)
            self.assertEqual(errors_fixed, [])


class SnippetAssertionGateHardeningTests(unittest.TestCase):
    def test_glob_import_with_unrelated_assertion_is_rejected(self) -> None:
        body = (
            "use l99_demo::*;\n"
            "let unrelated = 2 + 2;\n"
            "assert_eq!(unrelated, 4);\n"
        )
        assertions = snippet_assertion_gate._extract_assertions(body, body)
        non_trivial = [a for a in assertions if not a.is_tautology]
        _is_invoked, has_tied = snippet_assertion_gate._body_asserts_snippet(
            "l99_demo",
            body,
            non_trivial,
            file_imports={},
            local_imports={"l99_demo": {"*"}},
        )
        self.assertFalse(has_tied)

    def test_raw_true_spec_requires_uncommented_include_and_reachable_assertion(self) -> None:
        # Case 1: commented-out include_str! must fail
        commented_test = (
            '// const RAW: &str = include_str!(concat!(env!("OUT_DIR"), "/l11_raw_demo.rs"));\n'
            '#[test]\n'
            'fn check_raw() {\n'
            '    let x = 2 + 2;\n'
            '    assert_eq!(x, 4);\n'
            '}\n'
        )
        errors_commented: list[str] = []
        snippet_assertion_gate.verify_snippet_assertions(
            "examples/level-01-basics",
            "examples/level-01-basics/tests/lesson_snippets.rs",
            [commented_test],
            [],
            ["l11_raw_demo"],
            errors_commented,
        )
        self.assertTrue(
            any("l11_raw_demo" in err for err in errors_commented),
            f"Expected commented-out raw spec to fail, got: {errors_commented}",
        )

        # Case 2: live include_str! with no assertion referencing binding must fail
        unasserted_test = (
            'const RAW: &str = include_str!(concat!(env!("OUT_DIR"), "/l11_raw_demo.rs"));\n'
            '#[test]\n'
            'fn check_raw() {\n'
            '    let _ = RAW;\n'
            '    let x = 2 + 2;\n'
            '    assert_eq!(x, 4);\n'
            '}\n'
        )
        errors_unasserted: list[str] = []
        snippet_assertion_gate.verify_snippet_assertions(
            "examples/level-01-basics",
            "examples/level-01-basics/tests/lesson_snippets.rs",
            [unasserted_test],
            [],
            ["l11_raw_demo"],
            errors_unasserted,
        )
        self.assertTrue(
            any("l11_raw_demo" in err for err in errors_unasserted),
            f"Expected unasserted raw spec to fail, got: {errors_unasserted}",
        )

        # Case 3: live include_str! paired with reachable assertion on RAW must pass
        valid_test = (
            'const RAW: &str = include_str!(concat!(env!("OUT_DIR"), "/l11_raw_demo.rs"));\n'
            '#[test]\n'
            'fn check_raw() {\n'
            '    assert!(RAW.contains("fn demo"));\n'
            '}\n'
        )
        errors_valid: list[str] = []
        snippet_assertion_gate.verify_snippet_assertions(
            "examples/level-01-basics",
            "examples/level-01-basics/tests/lesson_snippets.rs",
            [valid_test],
            [],
            ["l11_raw_demo"],
            errors_valid,
        )
        self.assertEqual(errors_valid, [])

    def test_discarded_inline_include_str_and_noop_assert_helper_are_rejected(self) -> None:
        # Case 1: discarded inline include_str! expression statement + unrelated assertion
        discarded_expr = (
            '#[test]\n'
            'fn check_raw() {\n'
            '    include_str!(concat!(env!("OUT_DIR"), "/l11_raw_demo.rs"));\n'
            '    let x = 2 + 2;\n'
            '    assert_eq!(x, 4);\n'
            '}\n'
        )
        errs_expr: list[str] = []
        snippet_assertion_gate.verify_snippet_assertions(
            "examples/level-01-basics",
            "examples/level-01-basics/tests/lesson_snippets.rs",
            [discarded_expr],
            [],
            ["l11_raw_demo"],
            errs_expr,
        )
        self.assertTrue(any("l11_raw_demo" in e for e in errs_expr), errs_expr)

        # Case 2: let _ = include_str!(...); + unrelated assertion
        discarded_let = (
            '#[test]\n'
            'fn check_raw() {\n'
            '    let _ = include_str!(concat!(env!("OUT_DIR"), "/l11_raw_demo.rs"));\n'
            '    let x = 2 + 2;\n'
            '    assert_eq!(x, 4);\n'
            '}\n'
        )
        errs_let: list[str] = []
        snippet_assertion_gate.verify_snippet_assertions(
            "examples/level-01-basics",
            "examples/level-01-basics/tests/lesson_snippets.rs",
            [discarded_let],
            [],
            ["l11_raw_demo"],
            errs_let,
        )
        self.assertTrue(any("l11_raw_demo" in e for e in errs_let), errs_let)

        # Case 3: no-op local assert_* helper
        noop_helper = (
            'const RAW: &str = include_str!(concat!(env!("OUT_DIR"), "/l11_raw_demo.rs"));\n'
            'fn assert_noop(_s: &str) {}\n'
            '#[test]\n'
            'fn check_raw() {\n'
            '    assert_noop(RAW);\n'
            '}\n'
        )
        errs_noop: list[str] = []
        snippet_assertion_gate.verify_snippet_assertions(
            "examples/level-01-basics",
            "examples/level-01-basics/tests/lesson_snippets.rs",
            [noop_helper],
            [],
            ["l11_raw_demo"],
            errs_noop,
        )
        self.assertTrue(any("l11_raw_demo" in e for e in errs_noop), errs_noop)

        # Case 4: verified local asserting helper and harness compile-fail helper pass
        valid_helper = (
            'const RAW: &str = include_str!(concat!(env!("OUT_DIR"), "/l11_raw_demo.rs"));\n'
            'fn assert_contains_demo(s: &str) {\n'
            '    assert!(s.contains("fn demo"));\n'
            '}\n'
            '#[test]\n'
            'fn check_raw() {\n'
            '    assert_contains_demo(RAW);\n'
            '}\n'
        )
        errs_valid: list[str] = []
        snippet_assertion_gate.verify_snippet_assertions(
            "examples/level-01-basics",
            "examples/level-01-basics/tests/lesson_snippets.rs",
            [valid_helper],
            [],
            ["l11_raw_demo"],
            errs_valid,
        )
        self.assertEqual(errs_valid, [])


class ExternsLevel12And20FeatureTests(unittest.TestCase):
    def test_level12_and_level20_registered_in_externs_features(self) -> None:
        self.assertIn("level-12", RL_SNIPPET_EXTERNS_LEVEL_FEATURES)
        self.assertIn("level-20", RL_SNIPPET_EXTERNS_LEVEL_FEATURES)
        self.assertEqual(resolve_harness_features_for_levels({"level-12"}), ("level-12",))
        self.assertEqual(resolve_harness_features_for_levels({"level-20"}), ("level-20",))


if __name__ == "__main__":
    unittest.main()
