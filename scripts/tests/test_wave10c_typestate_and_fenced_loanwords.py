"""Regression tests for Wave 10C typestate hardening guards and fenced-block Arabic loanwords."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.core import CodeBlock, extract_fenced_blocks
from verifier.markdown_checks.let_underscore_drop import verify_arabic_terminology_hygiene
from verifier.parsers import is_rust_fence_info
from verifier.security_checks.typestate_compliance import verify_typestate_compliance


def _make_block(
    body: str,
    *,
    info: str = "rust",
    rel_path: str = "level-02-domain-and-abstractions/06b-sample.md",
) -> tuple[CodeBlock, Path]:
    root = Path("/tmp/wave10c-unit-test-root")
    md_text = f"```{info}\n{body.rstrip()}\n```\n"
    blocks = extract_fenced_blocks(root / rel_path, md_text)
    return blocks[0], root


class TestWave10CTypestateGuards(unittest.TestCase):
    """Covers Wave 10C checks for unsealed Builders, private_bounds, and derive(Default)."""

    def test_rejects_unsealed_generic_builder_and_public_unset(self) -> None:
        code = (
            "pub struct Unset;\n"
            "pub struct Set<T>(T);\n"
            "pub struct Builder<H, P>(H, P);\n"
            "impl Builder<Unset, Unset> { pub fn new() -> Self { Self(Unset, Unset) } }\n"
        )
        block, root = _make_block(code)
        errors: list[str] = []
        verify_typestate_compliance(block, root, errors)
        joined = "\n".join(errors)
        self.assertIn("typestate builder 'Builder'", joined)
        self.assertIn("mod sealed", joined)
        self.assertIn("Unset", joined)

    def test_rejects_mod_wrapped_builder_missing_sealed_bounds(self) -> None:
        code = (
            "mod tls {\n"
            "    pub struct Unset(());\n"
            "    pub struct Set<T>(T);\n"
            "    pub struct Builder<H, P>(H, P);\n"
            "}\n"
        )
        block, root = _make_block(code)
        errors: list[str] = []
        verify_typestate_compliance(block, root, errors)
        joined = "\n".join(errors)
        self.assertIn("mod sealed", joined)

    def test_accepts_sealed_generic_builder_with_private_unset(self) -> None:
        code = (
            "mod tls {\n"
            "    mod sealed { pub trait Sealed {} }\n"
            "    pub trait FieldState: sealed::Sealed {}\n"
            "    impl<T: sealed::Sealed> FieldState for T {}\n"
            "    pub struct Unset(());\n"
            "    pub struct Set<T>(T);\n"
            "    impl sealed::Sealed for Unset {}\n"
            "    impl<T> sealed::Sealed for Set<T> {}\n"
            "    pub struct Builder<H: FieldState, P: FieldState>(H, P);\n"
            "}\n"
        )
        block, root = _make_block(code)
        errors: list[str] = []
        verify_typestate_compliance(block, root, errors)
        self.assertEqual(errors, [])

    def test_rejects_pub_struct_private_bounds_on_sealed_trait(self) -> None:
        code = (
            "mod auth {\n"
            "    mod sealed { pub trait Stage {} }\n"
            "    pub struct Raw(());\n"
            "    impl sealed::Stage for Raw {}\n"
            "    pub struct TokenEnvelope<S: sealed::Stage>(std::marker::PhantomData<fn() -> S>);\n"
            "}\n"
        )
        block, root = _make_block(code)
        errors: list[str] = []
        verify_typestate_compliance(block, root, errors)
        joined = "\n".join(errors)
        self.assertIn("private_bounds", joined)
        self.assertIn("TokenEnvelope", joined)

    def test_accepts_pub_struct_bounded_on_public_sealed_supertrait(self) -> None:
        code = (
            "mod auth {\n"
            "    mod sealed { pub trait Sealed {} }\n"
            "    pub trait Stage: sealed::Sealed {}\n"
            "    impl<T: sealed::Sealed> Stage for T {}\n"
            "    pub struct Raw(());\n"
            "    impl sealed::Sealed for Raw {}\n"
            "    pub struct TokenEnvelope<S: Stage>(std::marker::PhantomData<fn() -> S>);\n"
            "}\n"
        )
        block, root = _make_block(code)
        errors: list[str] = []
        verify_typestate_compliance(block, root, errors)
        self.assertEqual(errors, [])

    def test_rejects_derive_default_on_affine_typestate_handle(self) -> None:
        code = (
            "mod fs {\n"
            "    mod sealed { pub trait Sealed {} }\n"
            "    pub trait State: sealed::Sealed {}\n"
            "    impl<T: sealed::Sealed> State for T {}\n"
            "    pub struct Closed(());\n"
            "    impl sealed::Sealed for Closed {}\n"
            "    #[derive(Default)]\n"
            "    pub struct FileHandle<S: State>(String, std::marker::PhantomData<fn() -> S>);\n"
            "}\n"
        )
        block, root = _make_block(code)
        errors: list[str] = []
        verify_typestate_compliance(block, root, errors)
        joined = "\n".join(errors)
        self.assertIn("must not derive `Default`", joined)
        self.assertIn("FileHandle", joined)

    def test_respects_compile_fail_and_typestate_lint_allow_opt_outs(self) -> None:
        unsealed = (
            "pub struct Unset;\n"
            "pub struct Builder<H>(H);\n"
        )
        cf_block, root = _make_block(unsealed, info="rust,compile_fail")
        cf_errors: list[str] = []
        verify_typestate_compliance(cf_block, root, cf_errors)
        self.assertEqual(cf_errors, [])

        allow_block, _ = _make_block("// typestate-lint: allow\n" + unsealed)
        allow_errors: list[str] = []
        verify_typestate_compliance(allow_block, root, allow_errors)
        self.assertEqual(allow_errors, [])


class TestWave10CFencedLoanwords(unittest.TestCase):
    """Covers `cache-loanword` (`كاش`) scanning in fenced Rust, text, and bash blocks."""

    def test_rejects_cache_loanword_in_fenced_rust_text_and_bash_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lesson = root / "level-08-performance-profiling-simd" / "01-sample.md"
            lesson.parent.mkdir(parents=True)
            md_text = (
                "# 8.1 اختبار\n\n"
                "```rust\n"
                "// ❌ [runtime] مشاركة كاش DataLoader تسرب البيانات\n"
                "let x = 1;\n"
                "```\n\n"
                "```text\n"
                "| ctr_0 | ... بقية سطر الكاش ... |\n"
                "```\n\n"
                "```bash\n"
                "# قياس إخفاقات الكاش و dTLB\n"
                "perf stat ./app\n"
                "```\n"
            )
            lesson.write_text(md_text, encoding="utf-8")
            errors: list[str] = []
            verify_arabic_terminology_hygiene(lesson, md_text, root, errors)
            joined = "\n".join(errors)
            self.assertEqual(len(errors), 3, joined)
            self.assertIn("(in Rust comment) (cache-loanword)", joined)
            self.assertIn("(in fenced text block) (cache-loanword)", joined)
            self.assertIn("(in fenced bash comment) (cache-loanword)", joined)

    def test_allows_clean_arabic_and_valid_roots_in_fenced_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lesson = root / "level-08-performance-profiling-simd" / "01-clean.md"
            lesson.parent.mkdir(parents=True)
            md_text = (
                "# 8.1 اختبار سليم\n\n"
                "```rust\n"
                "// مشاركة ذاكرة التخزين المؤقت وكاشف الأخطاء\n"
                "let x = 1;\n"
                "```\n\n"
                "```text\n"
                "| ctr_0 | ... بقية سطر الذاكرة المخبأة ... |\n"
                "```\n\n"
                "```bash\n"
                "# قياس إخفاقات الذاكرة المخبأة (لا تقل كاش هنا)\n"
                "perf stat ./app\n"
                "```\n"
            )
            lesson.write_text(md_text, encoding="utf-8")
            errors: list[str] = []
            verify_arabic_terminology_hygiene(lesson, md_text, root, errors)
            self.assertEqual(errors, [])

    def test_all_12_wave10c_lessons_pass_typestate_and_terminology_hygiene(self) -> None:
        lessons = (
            "level-02-domain-and-abstractions/06-typestate-and-invariants.md",
            "level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md",
            "level-04-concurrency-and-tokio/02-atomics-and-memory-ordering.md",
            "level-04-concurrency-and-tokio/03-lock-free-patterns.md",
            "level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md",
            "level-05-web-and-databases/01c-graphql-in-rust-and-security.md",
            "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
            "level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md",
            "level-08-performance-profiling-simd/01-memory-layout-and-cache-locality.md",
            "level-08-performance-profiling-simd/02-profiling-and-benchmarking.md",
            "level-12-formal-verification-and-capstone/03-deductive-verification-verus-creusot-prusti.md",
            "level-12-formal-verification-and-capstone/04-proof-oriented-invariant-design.md",
        )
        for rel in lessons:
            path = REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")
            term_errors: list[str] = []
            verify_arabic_terminology_hygiene(path, text, REPO_ROOT, term_errors)
            self.assertEqual(term_errors, [], f"Terminology errors in {rel}: {term_errors}")

            ts_errors: list[str] = []
            for block in extract_fenced_blocks(path, text):
                if is_rust_fence_info(block.info):
                    verify_typestate_compliance(block, REPO_ROOT, ts_errors)
            self.assertEqual(ts_errors, [], f"Typestate errors in {rel}: {ts_errors}")


if __name__ == "__main__":
    unittest.main()
