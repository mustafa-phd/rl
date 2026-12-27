#!/usr/bin/env python3
"""Unit tests for starter guard default feature and `#[non_exhaustive]` enum guard checks."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.exercise_checks.exercise_guard_anti import (  # noqa: E402
    _check_non_exhaustive_enum_guards,
    _check_starter_guard_default_features,
)

REPO_ROOT = SCRIPTS_DIR.parent


class TestStarterGuardDefaultsAndNonExhaustiveGuards(unittest.TestCase):
    """Ensure starter crates enable `ex-guard-kit` by default and guard `#[non_exhaustive]` enums."""

    def test_rejects_optional_ex_guard_kit_disabled_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-99-demo"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-99-demo"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[features]\ndefault = []\nstrict-guards = [\"dep:ex-guard-kit\"]\n\n"
                "[dependencies]\nex-guard-kit = { workspace = true, optional = true }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            _check_starter_guard_default_features(root / "exercises", root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("starter-guard-defaults lint", errors[0])

    def test_accepts_optional_ex_guard_kit_enabled_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-99-demo"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-99-demo"\nversion = "0.1.0"\nedition = "2024"\n\n'
                '[features]\ndefault = ["strict-guards"]\nstrict-guards = ["dep:ex-guard-kit"]\n\n'
                "[dependencies]\nex-guard-kit = { workspace = true, optional = true }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            _check_starter_guard_default_features(root / "exercises", root, errors)
            self.assertEqual(errors, [])

    def test_accepts_unconditional_dev_dependency_ex_guard_kit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-99-demo"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-99-demo"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dev-dependencies]\nex-guard-kit.workspace = true\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            _check_starter_guard_default_features(root / "exercises", root, errors)
            self.assertEqual(errors, [])

    def test_rejects_unguarded_non_exhaustive_enum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "exercises" / "ex-99-demo" / "src"
            src_dir.mkdir(parents=True)
            (src_dir / "lib.rs").write_text(
                "#[non_exhaustive]\npub enum UnguardedError {\n    Failed,\n}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            _check_non_exhaustive_enum_guards(root / "exercises", root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("non-exhaustive-guard lint", errors[0])
            self.assertIn("UnguardedError", errors[0])

    def test_accepts_guarded_non_exhaustive_enum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-99-demo"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "tests").mkdir(parents=True)
            (crate_dir / "src" / "lib.rs").write_text(
                "#[non_exhaustive]\npub enum GuardedError {\n    Failed,\n}\n",
                encoding="utf-8",
            )
            (crate_dir / "tests" / "guards.rs").write_text(
                '#[test]\nfn guards() {\n'
                '    let ast = ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("../src/lib.rs"));\n'
                '    ast.assert_non_exhaustive("src/lib.rs", &["GuardedError"]).unwrap();\n'
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            _check_non_exhaustive_enum_guards(root / "exercises", root, errors)
            self.assertEqual(errors, [])

    def test_repo_exercises_pass_starter_guard_defaults_and_non_exhaustive_checks(self) -> None:
        errors: list[str] = []
        _check_starter_guard_default_features(REPO_ROOT / "exercises", REPO_ROOT, errors)
        _check_non_exhaustive_enum_guards(REPO_ROOT / "exercises", REPO_ROOT, errors)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
