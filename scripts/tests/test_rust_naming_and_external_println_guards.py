"""Unit tests for Rust-file binding clarity and external-crate println! output-comment lints."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cli.repo_phase import _check_single_policy_extra_file
from verifier.markdown_checks.parity_rules import verify_rust_file_binding_clarity
from verifier.markdown_checks.short_fn_main import verify_level_quality_guardrails


class RustBindingClarityAndExternalPrintlnGuardTests(unittest.TestCase):
    """Verify Rust-file naming guardrails and external-crate println! output-comment checks."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = pathlib.Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_rejects_single_letter_bindings_in_level09_fuzz_and_capstone(self) -> None:
        for rel in (
            "examples/level-09-fuzz/src/sample.rs",
            "capstones/mini-cms-core/src/sample.rs",
        ):
            code = "pub fn process(s: &str) -> usize {\n    let mut u = s.len();\n    u\n}\n"
            errors: list[str] = []
            verify_rust_file_binding_clarity(
                self.tmp_root / rel,
                code,
                self.tmp_root,
                errors,
                rel_posix=rel,
            )
            self.assertEqual(len(errors), 1, f"expected 1 error for {rel}, got {errors}")
            self.assertIn("rust-binding-clarity lint", errors[0])
            self.assertIn("`s`", errors[0])
            self.assertIn("`u`", errors[0])

    def test_accepts_descriptive_bindings_fmt_and_generic_closure_f_param(self) -> None:
        rel = "capstones/mini-cms-core/src/clean.rs"
        code = (
            "use std::fmt;\n"
            "pub struct Item;\n"
            "impl fmt::Display for Item {\n"
            "    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {\n"
            "        f.write_str(\"ok\")\n"
            "    }\n"
            "}\n"
            "pub fn run_blocking<F, R>(f: F) -> R where F: FnOnce() -> R { f() }\n"
            "pub fn sum_indices(values: &[u8]) -> usize {\n"
            "    let mut total = 0;\n"
            "    for i in 0..values.len() { total += usize::from(values[i]); }\n"
            "    total\n"
            "}\n"
        )
        errors: list[str] = []
        verify_rust_file_binding_clarity(
            self.tmp_root / rel,
            code,
            self.tmp_root,
            errors,
            rel_posix=rel,
        )
        self.assertEqual(errors, [])

    def test_checks_rust_doctests_including_compile_fail(self) -> None:
        rel = "examples/level-09-crypto-pqc/src/aead/oneshot.rs"
        code = (
            "/// Example compile-fail doc-test.\n"
            "/// ```compile_fail,E0382\n"
            "/// let a = String::from(\"hello\");\n"
            "/// let b = a;\n"
            "/// println!(\"{a} {b}\");\n"
            "/// ```\n"
            "pub fn clean_api(input: &[u8]) -> usize { input.len() }\n"
        )
        errors: list[str] = []
        verify_rust_file_binding_clarity(
            self.tmp_root / rel,
            code,
            self.tmp_root,
            errors,
            rel_posix=rel,
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("doc-test binding(s)", errors[0])
        self.assertIn("`a`", errors[0])
        self.assertIn("`b`", errors[0])

    def test_skips_cfg_test_modules_and_test_files(self) -> None:
        rel_src = "examples/level-09-fuzz/src/sample.rs"
        code = (
            "pub fn clean(input: &[u8]) -> usize { input.len() }\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn allows_short_names_in_tests() {\n"
            "        let a = 1;\n"
            "        let b = 2;\n"
            "        assert_eq!(a + b, 3);\n"
            "    }\n"
            "}\n"
        )
        errors: list[str] = []
        verify_rust_file_binding_clarity(
            self.tmp_root / rel_src,
            code,
            self.tmp_root,
            errors,
            rel_posix=rel_src,
        )
        self.assertEqual(errors, [])

        rel_test = "examples/level-09-fuzz/src/tokens_tests.rs"
        verify_rust_file_binding_clarity(
            self.tmp_root / rel_test,
            "fn helper() { let a = 1; let _ = a; }\n",
            self.tmp_root,
            errors,
            rel_posix=rel_test,
        )
        self.assertEqual(errors, [])

    def test_wired_into_policy_extra_file_check(self) -> None:
        rel = "examples/level-09-fuzz/src/sample.rs"
        sample_path = self.tmp_root / rel
        sample_path.parent.mkdir(parents=True, exist_ok=True)
        sample_path.write_text(
            "pub fn fuzz_entry(data: &[u8]) { let mut u = data.len(); let _ = u; }\n",
            encoding="utf-8",
        )
        errors = _check_single_policy_extra_file(sample_path, self.tmp_root, None)
        self.assertTrue(any("rust-binding-clarity lint" in err for err in errors))

    def test_external_println_requires_output_comment_outside_predict_and_build_rs(self) -> None:
        rel = "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md"
        missing_comment_md = (
            "# Demo\n\n"
            "```rust\n"
            "// [خارجي: يتطلب token-primitives]\n"
            "fn demo() {\n"
            "    println!(\"{} | {}\", true, false);\n"
            "}\n"
            "```\n"
        )
        errors: list[str] = []
        verify_level_quality_guardrails(self.tmp_root / rel, missing_comment_md, self.tmp_root, errors)
        self.assertEqual(len(errors), 1)
        self.assertIn("println-output-comment lint", errors[0])

        with_comment_md = (
            "# Demo\n\n"
            "```rust\n"
            "// [خارجي: يتطلب token-primitives]\n"
            "fn demo() {\n"
            "    println!(\"{} | {}\", true, false);\n"
            "    // true | false\n"
            "}\n"
            "```\n"
        )
        errors_ok: list[str] = []
        verify_level_quality_guardrails(self.tmp_root / rel, with_comment_md, self.tmp_root, errors_ok)
        self.assertEqual(errors_ok, [])

        predict_and_build_md = (
            "# Demo\n\n"
            "```rust\n"
            "// [خارجي: يتطلب bindgen — يُستدعى من build.rs]\n"
            "fn main() {\n"
            "    println!(\"cargo::rerun-if-changed=wrapper.h\");\n"
            "}\n"
            "```\n\n"
            "## توقّع النتيجة\n\n"
            "```rust\n"
            "// [خارجي: يتطلب token-primitives]\n"
            "fn main() {\n"
            "    println!(\"hi\");\n"
            "}\n"
            "```\n"
        )
        errors_exempt: list[str] = []
        verify_level_quality_guardrails(self.tmp_root / rel, predict_and_build_md, self.tmp_root, errors_exempt)
        self.assertEqual(errors_exempt, [])


if __name__ == "__main__":
    unittest.main()
