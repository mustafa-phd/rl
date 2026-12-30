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
            self.assertGreaterEqual(len(errors), 1, errors)
            self.assertTrue(any("starter-guard-defaults lint" in e for e in errors), errors)

    def test_rejects_optional_runtime_ex_guard_kit_even_when_enabled_by_default(self) -> None:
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
            self.assertGreaterEqual(len(errors), 2, errors)
            self.assertTrue(
                any("not a runtime `[dependencies]` entry" in e for e in errors), errors
            )
            self.assertTrue(
                any("feature-gated AST guard" in e for e in errors), errors
            )

    def test_rejects_unconditional_runtime_ex_guard_kit_in_dependencies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-99-demo"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-99-demo"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dependencies]\nex-guard-kit.workspace = true\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            _check_starter_guard_default_features(root / "exercises", root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("starter-guard-defaults lint", errors[0])

    def test_rejects_feature_gated_ast_guards_in_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-99-demo"
            (crate_dir / "tests").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-99-demo"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dev-dependencies]\nex-guard-kit = { workspace = true, features = [\"taint\"] }\n",
                encoding="utf-8",
            )
            (crate_dir / "tests" / "drills.rs").write_text(
                '#[cfg(feature = "extra-checks")]\n'
                "fn run_ast_guards() {\n"
                '    let _ = ex_guard_kit::ParsedSource::parse("fn a() {}");\n'
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            _check_starter_guard_default_features(root / "exercises", root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("starter-guard-defaults lint", errors[0])
            self.assertIn("tests/drills.rs", errors[0])

    def test_accepts_unconditional_dev_dependency_ex_guard_kit_and_non_guard_feature_test(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-99-demo"
            (crate_dir / "tests").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-99-demo"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[features]\ndefault = []\naudit-tags = []\n\n"
                "[dev-dependencies]\nex-guard-kit = { workspace = true, features = [\"taint\"] }\n",
                encoding="utf-8",
            )
            (crate_dir / "tests" / "semver_boundary.rs").write_text(
                "#[test]\n"
                "fn unconditional_ast_guard() {\n"
                '    let _ = ex_guard_kit::ParsedSource::parse("fn a() {}");\n'
                "}\n\n"
                '#[cfg(feature = "audit-tags")]\n'
                "#[test]\n"
                "fn additive_feature_works() {}\n",
                encoding="utf-8",
            )
            (crate_dir / "tests" / "drills.rs").write_text(
                "#[test]\n"
                "fn drills_run_unconditionally() {\n"
                '    let _ = ex_guard_kit::ParsedSource::parse("fn a() {}");\n'
                "}\n",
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

    def test_rejects_ex_guard_kit_missing_default_features(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            gk_dir = root / "exercises" / "ex-guard-kit"
            gk_dir.mkdir(parents=True)
            (gk_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-guard-kit"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[features]\ndefault = []\ntaint = []\nverifier-audit = []\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            _check_starter_guard_default_features(root / "exercises", root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("`taint`" in e for e in errors), errors)
            self.assertTrue(any("`verifier-audit`" in e for e in errors), errors)

    def test_rejects_default_features_false_on_ex_guard_kit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-99-demo"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-99-demo"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[dev-dependencies]\n"
                'ex-guard-kit = { workspace = true, default-features = false, features = ["taint"] }\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            _check_starter_guard_default_features(root / "exercises", root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("default-features = false", errors[0])

    def test_rejects_commented_out_and_canary_only_non_exhaustive_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-99-demo"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "tests").mkdir(parents=True)
            (crate_dir / "src" / "lib.rs").write_text(
                "#[non_exhaustive]\npub enum CommentedError { A }\n"
                "#[non_exhaustive]\npub enum CanaryOnlyError { B }\n"
                "#[non_exhaustive]\npub enum NegTypeHasError { C }\n",
                encoding="utf-8",
            )
            (crate_dir / "tests" / "guards.rs").write_text(
                "#[test]\nfn guards(bad: &ex_guard_kit::ParsedSource) {\n"
                '    // ast.assert_non_exhaustive("src/lib.rs", &["CommentedError"]).unwrap();\n'
                '    /* if !ast.type_has_non_exhaustive("CommentedError") { return; } */\n'
                '    assert!(bad.assert_non_exhaustive("canary", &["CanaryOnlyError"]).is_err());\n'
                '    assert!(!bad.type_has_non_exhaustive("NegTypeHasError"));\n'
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            _check_non_exhaustive_enum_guards(root / "exercises", root, errors)
            self.assertEqual(len(errors), 3, errors)
            for name in ("CommentedError", "CanaryOnlyError", "NegTypeHasError"):
                self.assertTrue(any(name in e for e in errors), (name, errors))

    def test_accepts_slice_variable_and_positive_type_has_non_exhaustive_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-99-demo"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "tests").mkdir(parents=True)
            (crate_dir / "src" / "lib.rs").write_text(
                "#[non_exhaustive]\npub enum SliceErrOne { A }\n"
                "#[non_exhaustive]\npub enum SliceErrTwo { B }\n"
                "#[non_exhaustive]\npub enum PortError { C }\n"
                "#[non_exhaustive]\npub enum DirectTypeHasErr { D }\n",
                encoding="utf-8",
            )
            (crate_dir / "tests" / "guards.rs").write_text(
                "fn check_port(parsed: &ex_guard_kit::ParsedSource) -> Result<(), String> {\n"
                '    if !parsed.type_has_non_exhaustive("PortError") {\n'
                '        return Err("missing".to_string());\n'
                "    }\n"
                "    Ok(())\n"
                "}\n"
                "#[test]\nfn guards(parsed: &ex_guard_kit::ParsedSource) {\n"
                '    let tys = ["SliceErrOne", "SliceErrTwo"];\n'
                '    parsed.assert_non_exhaustive("src/lib.rs", &tys).unwrap();\n'
                '    assert!(parsed.type_has_non_exhaustive("DirectTypeHasErr"));\n'
                "    let _ = check_port(parsed);\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            _check_non_exhaustive_enum_guards(root / "exercises", root, errors)
            self.assertEqual(errors, [])

    def test_details_disclosure_nested_fenced_and_impl_method_starter_leaks(self) -> None:
        from verifier.cargo_checks.starter_lab_symbol import (
            _details_disclosure_lines,
            verify_challenge_details_starter_fn_leaks,
        )

        md_nested = (
            "```html\n<details>\n```\n"
            "outside\n"
            "<details>\n"
            "<details>\ninner\n</details>\n"
            "still_inside\n"
            "</details>\n"
            "after\n"
        )
        lines = _details_disclosure_lines(md_nested)
        self.assertNotIn(4, lines)  # "outside" is not inside details (fenced <details> ignored)
        self.assertIn(9, lines)  # "still_inside" remains inside outer <details>
        self.assertNotIn(11, lines)  # "after" is outside

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_src = root / "exercises" / "ex-10-demo" / "src"
            ex_src.mkdir(parents=True)
            (ex_src / "lib.rs").write_text(
                "pub struct FixedBuf<const N: usize>;\n"
                "impl<const N: usize> FixedBuf<N> {\n"
                "    pub fn push(&mut self, _v: u8) -> Result<(), ()> { todo!() }\n"
                "}\n",
                encoding="utf-8",
            )
            lesson = root / "level-10-os-nostd-and-ebpf" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            leaking_md = (
                "# Demo\n\n<details>\n<summary>Sol</summary>\n\n"
                "```rust\n"
                "struct FixedBuf<const N: usize>;\n"
                "impl<const N: usize> FixedBuf<N> {\n"
                "    fn push(&mut self, _v: u8) -> Result<(), ()> { Ok(()) }\n"
                "}\n"
                "```\n</details>\n"
            )
            lesson.write_text(leaking_md, encoding="utf-8")
            errs: list[str] = []
            verify_challenge_details_starter_fn_leaks(lesson, leaking_md, root, errs)
            self.assertEqual(len(errs), 1, errs)
            self.assertIn("FixedBuf::push", errs[0])


if __name__ == "__main__":
    unittest.main()
