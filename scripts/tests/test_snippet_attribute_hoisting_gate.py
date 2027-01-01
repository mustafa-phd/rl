"""Fast unit tests for anti-regression attribute-hoisting rules in `snippet_replacement_gate`."""

from __future__ import annotations

import pathlib
import unittest

from verifier.markdown_checks.snippet_replacement_gate import (
    classify_replacement_violation,
    parse_snippets_toml,
    verify_manifest_replacements,
    verify_snippet_replacements,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


class TestSnippetAttributeHoistingGate(unittest.TestCase):
    """Ensure manifest/build gates reject stripping safety, `no_std`, and `no_mangle` attributes."""

    def test_rejects_stripping_safety_nostd_and_no_mangle_attributes(self) -> None:
        forbidden_cases = [
            ("#![forbid(unsafe_code)]", ""),
            ("#![forbid(unsafe_code)]\n", ""),
            ("#![ forbid( unsafe_code ) ]", ""),
            ("#![no_std]", ""),
            ("#![no_std]\n#![forbid(unsafe_code)]\n", ""),
            ("#![cfg_attr(not(test), no_std)]", ""),
            ('#![cfg_attr(not(feature = "std"), no_std)]', ""),
            ("#[unsafe(no_mangle)]", ""),
            ('#[unsafe(no_mangle)]\npub extern "C" fn f() {}', 'pub extern "C" fn f() {}'),
            ("#[ unsafe( no_mangle ) ]", ""),
        ]
        for from_str, to_str in forbidden_cases:
            with self.subTest(from_str=from_str, to_str=to_str):
                violation = classify_replacement_violation(from_str, to_str)
                self.assertIsNotNone(violation)
                assert violation is not None
                self.assertIn("no_std", violation)
                self.assertIn("no_mangle", violation)

    def test_verify_manifest_replacements_flags_forbidden_attribute_strips(self) -> None:
        toml_text = """
lessons_dir = "../../lessons/10-nostd"

[[snippet]]
module = "s_demo"
lesson = "01.md"
needles = ["fn demo()"]
replacements = [
    ["#![forbid(unsafe_code)]", ""],
    ["#![no_std]", ""],
    ["#![cfg_attr(not(test), no_std)]", ""],
    ["#[unsafe(no_mangle)]", ""],
]
"""
        _, specs = parse_snippets_toml(toml_text)
        errors: list[str] = []
        verify_manifest_replacements(
            "examples/level-10-nostd",
            "examples/level-10-nostd/tests/lesson_snippets.rs",
            specs,
            errors,
        )
        self.assertEqual(len(errors), 4, f"expected 4 violations, got: {errors}")

    def test_verify_snippet_replacements_flags_build_rs_attribute_strips(self) -> None:
        build_rs = """
fn main() {
    let _ = SnippetSpec::new("s", "01.md", &["fn f()"])
        .with_replacements(&[
            ("#![forbid(unsafe_code)]", ""),
            ("#![cfg_attr(not(test), no_std)]", ""),
            ("#[unsafe(no_mangle)]", ""),
        ]);
}
"""
        errors: list[str] = []
        verify_snippet_replacements(
            "examples/level-10-nostd",
            "examples/level-10-nostd/tests/lesson_snippets.rs",
            build_rs,
            errors,
        )
        self.assertEqual(len(errors), 3, f"expected 3 violations, got: {errors}")

    def test_all_workspace_snippets_toml_have_zero_replacements(self) -> None:
        manifests = sorted((REPO_ROOT / "examples").glob("*/snippets.toml"))
        self.assertGreaterEqual(len(manifests), 13)
        for manifest_path in manifests:
            crate_rel = manifest_path.parent.relative_to(REPO_ROOT).as_posix()
            test_rel = f"{crate_rel}/tests/lesson_snippets.rs"
            _, specs = parse_snippets_toml(manifest_path.read_text(encoding="utf-8"))
            errors: list[str] = []
            verify_manifest_replacements(crate_rel, test_rel, specs, errors)
            self.assertEqual(errors, [], f"manifest gate errors in {crate_rel}: {errors}")
            remaining = [
                (sp.name, sp.replacements) for sp in specs if sp.replacements
            ]
            self.assertEqual(
                remaining,
                [],
                f"expected 0 legacy replacements in {crate_rel}/snippets.toml, found: {remaining}",
            )

    def test_preserves_legitimate_alloc_strip_and_f6_hardening(self) -> None:
        self.assertIsNone(classify_replacement_violation('#[cfg(feature = "alloc")]', ""))
        self.assertIsNone(classify_replacement_violation("extern crate alloc;", ""))
        self.assertIsNotNone(
            classify_replacement_violation("assert!(ok);", "if false { assert!(ok); }\ntrue")
        )


if __name__ == "__main__":
    unittest.main()
