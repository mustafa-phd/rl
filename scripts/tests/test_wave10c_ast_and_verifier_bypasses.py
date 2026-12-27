#!/usr/bin/env python3
"""Regression tests for Wave 10C AST, audit, and verifier bypass fixes."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks.rust_block import extract_expected_stdout_lines  # noqa: E402
from verifier.exercise_checks.challenge_solution_parity import (  # noqa: E402
    verify_lesson_challenge_solution_parity,
)
from verifier.rust_audit import audit_ast_checks_via_audit  # noqa: E402
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402


class TestWave10CStdoutDelimiterScanner(unittest.TestCase):
    """Requirement 7: Rust-string-aware delimiter scanner in `extract_expected_stdout_lines`."""

    def test_inline_block_println_extracts_comment(self) -> None:
        body = (
            'if true { println!("first");\n'
            "    // first\n"
            "}\n"
        )
        self.assertEqual(extract_expected_stdout_lines(body), ["first"])

    def test_multiline_println_with_unbalanced_delimiters_in_literals(self) -> None:
        body = (
            "println!(\n"
            '    "open ( [ { {} {} {}",\n'
            '    r#"raw ( [ {"#,\n'
            '    b"bytes ( [ {".len(),\n'
            "    '(',\n"
            ");\n"
            "// open ( [ { raw ( [ { 11 (\n"
        )
        self.assertEqual(
            extract_expected_stdout_lines(body),
            ["open ( [ { raw ( [ { 11 ("],
        )

    def test_char_escape_and_byte_char_delimiters_do_not_break_scanner(self) -> None:
        body = (
            "println!(\n"
            "    \"{} {} {}\",\n"
            "    b'(',\n"
            "    '\\'',\n"
            "    ')',\n"
            ");\n"
            "// 40 ' )\n"
        )
        self.assertEqual(extract_expected_stdout_lines(body), ["40 ' )"])


class TestWave10CChallengeSolutionParity(unittest.TestCase):
    """Requirement 8: Remove `delegated_symbols` fallback exemption in `challenge_solution_parity.py`."""

    def _run_parity(self, md_text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            level_dir = root / "level-01-foundations"
            level_dir.mkdir(parents=True)
            (level_dir / "01-demo.md").write_text(md_text, encoding="utf-8")
            errors: list[str] = []
            with use_snapshot(RepoSnapshot.build(root)):
                verify_lesson_challenge_solution_parity(root, errors)
            return errors

    def test_fails_when_appendix_lacks_delegated_function(self) -> None:
        md = (
            "# 1.1 Demo\n\n"
            "## تحدي\n\n"
            "اكتب الدالة `fn compute_checksum(data: &[u8]) -> u32`.\n\n"
            "<details>\n"
            "<summary>الحل</summary>\n\n"
            "انظر الملحق لتنفيذ `compute_checksum`.\n\n"
            "</details>\n\n"
            "## ملحق: كود إضافي\n\n"
            "```rust\n"
            "fn unrelated_helper() -> u32 { 0 }\n"
            "```\n"
        )
        errors = self._run_parity(md)
        self.assertTrue(
            any("compute_checksum" in e and "challenge-solution-parity lint" in e for e in errors),
            f"expected missing compute_checksum error, got: {errors!r}",
        )

    def test_passes_when_appendix_defines_delegated_function(self) -> None:
        md = (
            "# 1.1 Demo\n\n"
            "## تحدي\n\n"
            "اكتب الدالة `fn compute_checksum(data: &[u8]) -> u32`.\n\n"
            "<details>\n"
            "<summary>الحل</summary>\n\n"
            "انظر الملحق لتنفيذ `compute_checksum`.\n\n"
            "</details>\n\n"
            "## ملحق: كود إضافي\n\n"
            "```rust\n"
            "fn compute_checksum(data: &[u8]) -> u32 { data.len() as u32 }\n"
            "```\n"
        )
        self.assertEqual(self._run_parity(md), [])


class TestWave10CAuditBatchBypasses(unittest.TestCase):
    """Requirements 4, 5, 6: `ex-guard-audit --batch-stdin` rejects FFI, panic, and ZeroizeOnDrop bypasses."""

    def test_ffi_audit_flags_dead_branch_and_shadowed_catch_unwind(self) -> None:
        dead_src = (
            'pub extern "C" fn dead_guard() -> i32 {\n'
            "    if false { let _ = std::panic::catch_unwind(|| 1); }\n"
            '    panic!("boom");\n'
            "}\n"
        )
        shadow_src = (
            'pub extern "C" fn shadow_guard() -> i32 {\n'
            "    fn catch_unwind<F: FnOnce() -> R, R>(f: F) -> Result<R, ()> { Ok(f()) }\n"
            '    catch_unwind(|| panic!("boom")).unwrap_or(-1)\n'
            "}\n"
        )
        dead_findings = audit_ast_checks_via_audit(dead_src, ("ffi_audit",))
        shadow_findings = audit_ast_checks_via_audit(shadow_src, ("ffi_audit",))
        self.assertTrue(
            any(f.get("kind") == "ffi_missing_catch_unwind" for f in dead_findings),
            dead_findings,
        )
        self.assertTrue(
            any(f.get("kind") == "ffi_missing_catch_unwind" for f in shadow_findings),
            shadow_findings,
        )

    def test_prod_panics_and_zeroize_on_drop_batch_audit(self) -> None:
        panic_src = (
            "pub fn f(r: Result<i32, i32>, o: Option<i32>) {\n"
            "    let _ = r.unwrap_err();\n"
            '    let _ = r.expect_err("x");\n'
            "    let _ = unsafe { o.unwrap_unchecked() };\n"
            '    std::panic::panic_any("x");\n'
            "}\n"
        )
        zeroize_src = (
            "pub struct SecretKey([u8; 32]);\n"
            "impl zeroize::ZeroizeOnDrop for SecretKey {}\n"
        )
        panic_findings = audit_ast_checks_via_audit(panic_src, ("prod_panics",))
        zeroize_findings = audit_ast_checks_via_audit(zeroize_src, ("ttl_store_hygiene",))
        panic_names = {f.get("item_name") for f in panic_findings}
        self.assertTrue(
            {"unwrap_err", "expect_err", "unwrap_unchecked", "panic_any"}.issubset(panic_names),
            panic_findings,
        )
        self.assertTrue(
            any(
                f.get("kind") == "ttl_empty_zeroize_on_drop_without_drop"
                for f in zeroize_findings
            ),
            zeroize_findings,
        )


if __name__ == "__main__":
    unittest.main()
