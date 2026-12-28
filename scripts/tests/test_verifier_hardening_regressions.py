"""Regression tests for verifier hardening across Workstreams 2, 3, and 5."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cargo_checks.toml_block_split import _collect_formatting_manifests  # noqa: E402
from verifier.markdown_checks.predict_spoiler_guard import (  # noqa: E402
    verify_predict_section_no_comment_spoilers,
)
from verifier.markdown_checks.rust_line_delims import _detect_chained_assert_conditions  # noqa: E402
from verifier.markdown_checks.short_fn_main import verify_short_fn_main_wrappers  # noqa: E402
from verifier.markdown_checks.walkthrough_identifiers import verify_walkthrough_identifier_parity  # noqa: E402
from verifier.rust_audit.crate_id_for import crate_id_for_rs_path  # noqa: E402
from verifier.snapshot import RUST_POLICY_WORKSPACE_ROOTS, RepoSnapshot  # noqa: E402


class TestVerifierHardeningRegressions(unittest.TestCase):
    def test_chained_assert_detects_bracket_and_brace_delimiters(self) -> None:
        for line in (
            "assert![a && b && c];",
            "assert!{a && b && c};",
            "debug_assert![a && b && c];",
            "debug_assert!{a && b && c};",
        ):
            msg = _detect_chained_assert_conditions(line)
            self.assertIsNotNone(msg, f"Expected chained assert rejection for: {line}")
        self.assertIsNone(_detect_chained_assert_conditions("assert![a && b];"))
        self.assertIsNone(_detect_chained_assert_conditions("assert!{a && b};"))

    def test_policy_workspace_roots_and_formatting_manifests_include_tools(self) -> None:
        self.assertIn("tools", RUST_POLICY_WORKSPACE_ROOTS)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            externs_toml = root / "tools" / "rl-snippet-externs" / "Cargo.toml"
            externs_rs = root / "tools" / "rl-snippet-externs" / "src" / "lib.rs"
            externs_rs.parent.mkdir(parents=True)
            externs_toml.write_text('[package]\nname = "rl-snippet-externs"\n', encoding="utf-8")
            externs_rs.write_text("pub fn ok() {}\n", encoding="utf-8")

            self.assertEqual(crate_id_for_rs_path(externs_rs, root), "tools/rl-snippet-externs")
            manifests = _collect_formatting_manifests(root)
            self.assertIn(("tools/rl-snippet-externs/Cargo.toml", externs_toml), manifests)
            snap = RepoSnapshot.build(root)
            self.assertIn(externs_toml.resolve(), [p.resolve() for p in snap.policy_extra_files])

    def test_extended_teaching_markdown_coverage_for_capstones_and_principal_judgment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel in (
                "capstones/capstone-01-kv-store/README.md",
                "principal-judgment/exercises/01-cache-invalidation.md",
            ):
                md_path = root / rel
                md_path.parent.mkdir(parents=True, exist_ok=True)
                md_text = (
                    "# تمرين تطبيقي\n\n"
                    "## توقّع النتيجة\n\n"
                    "```rust\n"
                    "fn main() {\n"
                    "    let x = 42;\n"
                    '    println!("{x}"); // 42\n'
                    "}\n"
                    "```\n\n"
                    "## مثال تطبيقي\n\n"
                    "```rust\n"
                    "fn compute_total(v: u32) -> u32 {\n"
                    "    v + 1\n"
                    "}\n"
                    "```\n\n"
                    "**شرح الكود خطوة بخطوة:**\n\n"
                    "1. تستدعي الدالة `nonexistent_symbol_xyz` لحساب النتيجة.\n"
                )
                md_path.write_text(md_text, encoding="utf-8")

                spoiler_errs: list[str] = []
                verify_predict_section_no_comment_spoilers(md_path, md_text, root, spoiler_errs)
                self.assertTrue(spoiler_errs, f"Expected predict-spoiler error for {rel}")

                wt_errs: list[str] = []
                verify_walkthrough_identifier_parity(md_path, md_text, root, wt_errs)
                self.assertTrue(
                    any("nonexistent_symbol_xyz" in e for e in wt_errs),
                    f"Expected walkthrough identifier error for {rel}: {wt_errs}",
                )

                main_errs: list[str] = []
                verify_short_fn_main_wrappers(md_path, md_text, root, main_errs)
                self.assertIsInstance(main_errs, list)


if __name__ == "__main__":
    unittest.main()
