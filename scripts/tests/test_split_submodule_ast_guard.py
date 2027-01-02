"""Unit tests for the split-submodule AST-scan verifier gate."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from verifier.exercise_checks.harness_and_api_key_guards import (
    _SPLIT_SUBMODULE_AST_ALLOWLIST,
    _check_split_submodule_ast_coverage,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


def _write(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class SplitSubmoduleAstGuardTests(unittest.TestCase):
    def test_flags_uncovered_child_submodule_of_ast_guarded_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate = ex_dir / "ex-99-demo"
            _write(
                crate / "src" / "parent.rs",
                "mod child;\n\n#[cfg(test)]\n#[path = \"parent_tests.rs\"]\nmod tests;\n",
            )
            _write(
                crate / "src" / "parent" / "child.rs",
                "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a == b }\n",
            )
            _write(
                crate / "src" / "parent_tests.rs",
                (
                    "#[test]\n"
                    "fn checks_parent_only() {\n"
                    "    let _ast = ex_guard_kit::ParsedSource::parse(include_str!(\"parent.rs\")).unwrap();\n"
                    "}\n"
                ),
            )

            errors: list[str] = []
            _check_split_submodule_ast_coverage(ex_dir, root, errors)
            self.assertEqual(len(errors), 1, f"expected 1 error, got: {errors}")
            self.assertIn("split-submodule-ast-coverage lint", errors[0])
            self.assertIn("exercises/ex-99-demo/src/parent/child.rs", errors[0])

    def test_passes_when_child_submodule_is_included_in_ast_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate = ex_dir / "ex-99-demo"
            _write(
                crate / "src" / "parent.rs",
                "mod child;\n\n#[cfg(test)]\n#[path = \"parent_tests.rs\"]\nmod tests;\n",
            )
            _write(
                crate / "src" / "parent" / "child.rs",
                "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a == b }\n",
            )
            _write(
                crate / "src" / "parent_tests.rs",
                (
                    "#[test]\n"
                    "fn checks_parent_and_child() {\n"
                    "    let _p = ex_guard_kit::ParsedSource::parse(include_str!(\"parent.rs\")).unwrap();\n"
                    "    let _c = ex_guard_kit::ParsedSource::parse(include_str!(\"parent/child.rs\")).unwrap();\n"
                    "}\n"
                ),
            )

            errors: list[str] = []
            _check_split_submodule_ast_coverage(ex_dir, root, errors)
            self.assertEqual(errors, [])

    def test_ignores_cfg_test_child_submodules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            crate = ex_dir / "ex-99-demo"
            _write(
                crate / "src" / "parent.rs",
                "#[cfg(test)]\nmod tests;\n",
            )
            _write(
                crate / "src" / "parent" / "tests.rs",
                (
                    "#[test]\n"
                    "fn checks_parent() {\n"
                    "    let _p = ex_guard_kit::ParsedSource::parse(include_str!(\"../parent.rs\")).unwrap();\n"
                    "}\n"
                ),
            )

            errors: list[str] = []
            _check_split_submodule_ast_coverage(ex_dir, root, errors)
            self.assertEqual(errors, [])

    def test_real_repo_passes_and_crypto_submodule_is_not_allowlisted(self) -> None:
        self.assertNotIn(
            "exercises/ex-05-web-db/src/api_keys/crypto.rs",
            _SPLIT_SUBMODULE_AST_ALLOWLIST,
        )
        errors: list[str] = []
        _check_split_submodule_ast_coverage(REPO_ROOT / "exercises", REPO_ROOT, errors)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
