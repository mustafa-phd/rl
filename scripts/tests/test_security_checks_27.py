"""Consolidated security_checks verifier tests (test_security_checks_27.py).

Consolidated from: test_wave6b_guardrails.py, test_wave10c_typestate_and_fenced_loanwords.py
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402
from verifier.cargo_checks import (  # noqa: E402
    OPTIONAL_NON_WORKSPACE_CRATES,
    _has_unavailable_external_crate,
    _should_execute_external_bin,
    classify_external_rust_block,
    verify_fenced_c_blocks,
    verify_ffi_c_interop_crates,
)
from verifier.core import CodeBlock  # noqa: E402
from verifier.rust_audit import classify_block, is_miri_compile_only_tool_block  # noqa: E402
from verifier.exercise_checks import verify_sloc_and_inline_test_guardrails  # noqa: E402
from verifier.markdown_checks import (  # noqa: E402
    verify_excluded_platform_domains,
    verify_level09_pedagogy_and_parity_guards,
    verify_opening_walkthrough_symbol_parity,
)
from verifier.security_checks import (  # noqa: E402
    verify_constant_time_helper_guardrails,
    verify_h2_downgrade_guardrails,
    verify_security_drift_guardrails,
    verify_ssrf_numeric_ip_pinning_guardrails,
)
from verifier.core import CodeBlock, extract_fenced_blocks
from verifier.markdown_checks.let_underscore_drop import verify_arabic_terminology_hygiene
from verifier.parsers import is_rust_fence_info
from verifier.security_checks.typestate_compliance import verify_typestate_compliance


def _block(
    root: pathlib.Path,
    body: str,
    *,
    rel: str = "level-06-web-and-application-security/01-demo.md",
    info: str = "rust",
    line_no: int = 10,
) -> CodeBlock:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    return CodeBlock(file_path=path, line_no=line_no, info=info, body=body, fence_len=3)

class TestWave6BReadmeAndLevel7Compilation(unittest.TestCase):
    def test_excluded_platform_domains_rejects_elf_pe_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "examples" / "README.md"
            md.parent.mkdir(parents=True)
            errors: list[str] = []
            verify_excluded_platform_domains(
                md,
                "Inspects `ELF64/PE` binary headers.\n",
                root,
                errors,
            )
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("Windows PE/COFF", errors[0])

            ok_errors: list[str] = []
            verify_excluded_platform_domains(
                md,
                "Inspects `ELF64` binary headers.\n",
                root,
                ok_errors,
            )
            self.assertEqual(ok_errors, [])

    def test_miri_asan_tsan_ub_tool_blocks_classify_as_positive_norun(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for tag in ("miri", "ASan", "TSan", "UB"):
                blk = _block(
                    root,
                    f"// [أداة: demo {tag}]\nfn main() {{}}\n",
                    rel="level-07-unsafe-ffi-and-miri/05-sanitizers.md",
                    info="rust,no_run",
                )
                self.assertTrue(is_miri_compile_only_tool_block(blk), tag)
                self.assertEqual(classify_block(blk)[0], "positive_norun", tag)

            build_rs_blk = _block(
                root,
                "// [أداة: examples/level-07-unsafe-miri/build.rs]\nfn main() { cc::Build::new(); }\n",
                rel="level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md",
                info="rust",
            )
            self.assertFalse(is_miri_compile_only_tool_block(build_rs_blk))
            self.assertEqual(classify_external_rust_block(build_rs_blk), "bin")
            self.assertFalse(
                _should_execute_external_bin(
                    build_rs_blk,
                    "level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md",
                    build_rs_blk.body,
                    {"cc"},
                )
            )

    def test_fenced_c_snippet_syntax_and_warning_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            csrc = root / "examples" / "level-07-unsafe-miri" / "csrc"
            csrc.mkdir(parents=True)
            (csrc / "demo.h").write_text("#include <stdint.h>\nint32_t add_one(int32_t x);\n", encoding="utf-8")
            md = root / "level-07-unsafe-ffi-and-miri" / "03-c-ffi-and-abi.md"
            md.parent.mkdir(parents=True)
            md_text = "See [demo.h](../examples/level-07-unsafe-miri/csrc/demo.h).\n"

            good_blk = _block(
                root,
                '#include "demo.h"\nint32_t add_one(int32_t x) { return x + 1; }\n',
                rel="level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md",
                info="c",
            )
            errors: list[str] = []
            passed = verify_fenced_c_blocks(md, md_text, [good_blk], root, errors)
            self.assertEqual(passed, 1)
            self.assertEqual(errors, [])

            warn_blk = _block(
                root,
                "int32_t bad(int32_t x) { int unused_var = 0; return x; }\n",
                rel="level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md",
                info="c",
            )
            warn_errors: list[str] = []
            verify_fenced_c_blocks(md, md_text, [warn_blk], root, warn_errors)
            self.assertEqual(len(warn_errors), 1, warn_errors)
            self.assertIn("c-snippet lint", warn_errors[0])

    def test_ffi_c_interop_checks_cc_build_warnings_and_extern_symbols(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate = root / "examples" / "level-07-unsafe-miri"
            (crate / "csrc").mkdir(parents=True)
            (crate / "src").mkdir(parents=True)
            (crate / "examples").mkdir(parents=True)
            (crate / "examples" / "c_ffi_boundary.rs").write_text("fn main() {}\n", encoding="utf-8")
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["level-07-unsafe-miri"]\n',
                encoding="utf-8",
            )
            (crate / "Cargo.toml").write_text(
                '[package]\nname = "level-07-unsafe-miri"\nversion = "0.1.0"\n'
                '[build-dependencies]\ncc = "1"\n',
                encoding="utf-8",
            )
            (crate / "csrc" / "math.c").write_text(
                "static int helper(int x) { return x; }\n"
                "int c_add(int a, int b) { return helper(a) + b; }\n",
                encoding="utf-8",
            )
            (crate / "build.rs").write_text(
                'fn main() { cc::Build::new().file("csrc/math.c").warnings_into_errors(true).compile("math"); }\n',
                encoding="utf-8",
            )
            (crate / "src" / "lib.rs").write_text(
                'unsafe extern "C" { fn c_add(a: i32, b: i32) -> i32; }\n',
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_ffi_c_interop_crates(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Missing warnings_into_errors(true) and missing extern "C" declaration for c_add
            (crate / "build.rs").write_text(
                'fn main() { cc::Build::new().file("csrc/math.c").compile("math"); }\n',
                encoding="utf-8",
            )
            (crate / "src" / "lib.rs").write_text("pub fn noop() {}\n", encoding="utf-8")
            bad_errors: list[str] = []
            verify_ffi_c_interop_crates(root, bad_errors)
            self.assertTrue(any("warnings_into_errors" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("c_add" in e for e in bad_errors), bad_errors)

class TestWave6BSecurityGuardrails(unittest.TestCase):
    def test_verify_hmac_rejects_short_circuit_eq_and_exempts_trait_and_ct_eq(self) -> None:
        bad_code = (
            "fn verify_hmac(expected: &[u8], provided: &[u8]) -> bool {\n"
            "    expected == provided\n"
            "}\n"
        )
        bad_errors: list[str] = []
        verify_constant_time_helper_guardrails(bad_code, "demo.md:10", bad_errors)
        self.assertEqual(len(bad_errors), 1, bad_errors)
        self.assertIn("short-circuiting", bad_errors[0])

        good_code = (
            "trait MacVerifier { fn verify_signature(&self, sig: &[u8]) -> bool; }\n"
            "fn verify_hmac(expected: &[u8], provided: &[u8]) -> bool {\n"
            "    if expected.len() != provided.len() { return false; }\n"
            "    ct_eq(expected, provided)\n"
            "}\n"
        )
        ok_errors: list[str] = []
        verify_constant_time_helper_guardrails(good_code, "demo.md:10", ok_errors)
        self.assertEqual(ok_errors, [])

    def test_ssrf_guardrail_checks_localhost_subdomain_and_port_pin_parity(self) -> None:
        bad_code = (
            "fn validate_webhook_target(url: &str) -> bool {\n"
            "    let _ = url.parse::<IpAddr>();\n"
            "    true\n"
            "}\n"
            "fn verify_pinned_url(url: &Url, pinned: SocketAddr) -> bool {\n"
            "    let _ = url.host_str().unwrap().parse::<IpAddr>();\n"
            "    pinned.ip().is_ipv4()\n"
            "}\n"
        )
        bad_errors: list[str] = []
        verify_ssrf_numeric_ip_pinning_guardrails(bad_code, "demo.md:10", bad_errors)
        self.assertTrue(any(".localhost" in e for e in bad_errors), bad_errors)
        self.assertTrue(any("port_or_known_default" in e for e in bad_errors), bad_errors)

        good_code = (
            "fn validate_webhook_target(url: &str) -> bool {\n"
            '    if url.ends_with(".localhost") { return false; }\n'
            "    let _ = url.parse::<IpAddr>();\n"
            "    true\n"
            "}\n"
            "fn verify_pinned_url(url: &Url, pinned: SocketAddr) -> bool {\n"
            "    let _ = url.host_str().unwrap().parse::<IpAddr>();\n"
            "    url.port_or_known_default() == Some(pinned.port())\n"
            "}\n"
        )
        ok_errors: list[str] = []
        verify_ssrf_numeric_ip_pinning_guardrails(good_code, "demo.md:10", ok_errors)
        self.assertEqual(ok_errors, [])

    def test_webhook_guard_rejects_unbounded_hashset_seen_nonces(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_blk = _block(
                root,
                "struct WebhookGuard {\n    seen_nonces: HashSet<String>,\n}\n",
            )
            bad_errors: list[str] = []
            verify_security_drift_guardrails(bad_blk, root, bad_errors)
            self.assertEqual(len(bad_errors), 1, bad_errors)
            self.assertIn("WebhookGuard", bad_errors[0])

            good_blk = _block(
                root,
                "struct WebhookGuard {\n    seen_nonces: BoundedTtlStore<String>,\n}\n",
            )
            ok_errors: list[str] = []
            verify_security_drift_guardrails(good_blk, root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_h2_downgrade_guardrail_enforces_tchar_and_authority_parsing(self) -> None:
        bad_code = (
            "fn validate_h2_request(headers: &[(&str, &str)]) -> Result<(), ()> {\n"
            '    for (k, _v) in headers { let _ = (*k == ":method", *k == ":authority"); }\n'
            "    Ok(())\n"
            "}\n"
        )
        bad_errors: list[str] = []
        verify_h2_downgrade_guardrails(bad_code, "demo.md:10", bad_errors)
        self.assertEqual(len(bad_errors), 2, bad_errors)
        self.assertTrue(any(":method" in e for e in bad_errors), bad_errors)
        self.assertTrue(any(":authority" in e for e in bad_errors), bad_errors)

        narrow_helper = (
            "fn validate_h2_pseudo_headers(headers: &[(&str, &str)]) -> Result<(), ()> {\n"
            '    let _ = headers.iter().any(|(k, _)| *k == ":path");\n'
            "    Ok(())\n"
            "}\n"
        )
        narrow_errors: list[str] = []
        verify_h2_downgrade_guardrails(narrow_helper, "demo.md:10", narrow_errors)
        self.assertEqual(narrow_errors, [])

        good_code = (
            "fn validate_h2_request(headers: &[(&str, &str)]) -> Result<(), ()> {\n"
            '    let _ = (":method", ":authority", is_tchar(b\'G\'), parse_authority("example.com:443"));\n'
            "    Ok(())\n"
            "}\n"
        )
        ok_errors: list[str] = []
        verify_h2_downgrade_guardrails(good_code, "demo.md:10", ok_errors)
        self.assertEqual(ok_errors, [])

class TestWave6BAllowlistPedagogyAndRatchets(unittest.TestCase):
    def test_optional_non_workspace_crates_pruned_to_tokio_uring_only(self) -> None:
        self.assertEqual(OPTIONAL_NON_WORKSPACE_CRATES, frozenset({"tokio_uring"}))
        self.assertTrue(_has_unavailable_external_crate("use tokio_uring::fs;"))
        self.assertFalse(_has_unavailable_external_crate("use cookie::Cookie;"))
        self.assertFalse(_has_unavailable_external_crate("use quinn::Endpoint;"))

    def test_arabic_token_loanword_ban_applies_across_all_12_levels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-02-ownership-and-borrowing" / "01-demo.md"
            md.parent.mkdir(parents=True)
            errors: list[str] = []
            verify_level09_pedagogy_and_parity_guards(md, "هذا توكن تجريبي.\n", root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level09-terminology lint", errors[0])

    def test_opening_walkthrough_symbol_parity_applies_across_all_12_levels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-03-traits-generics-and-lifetimes" / "01-demo.md"
            md.parent.mkdir(parents=True)
            bad_md = (
                "# Demo\n\n"
                "```rust\nfn main() {}\n```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. الدالة `MissingCustomSymbol` لا توجد في الكود أعلاه.\n"
            )
            errors: list[str] = []
            verify_opening_walkthrough_symbol_parity(md, bad_md, root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("MissingCustomSymbol", errors[0])

            good_md = (
                "# Demo\n\n"
                "```rust\nstruct ActualSymbol;\nfn main() { let _ = ActualSymbol; }\n```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. النوع `ActualSymbol` معرّف في الكود أعلاه.\n"
            )
            ok_errors: list[str] = []
            verify_opening_walkthrough_symbol_parity(md, good_md, root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_sloc_and_example_test_helper_budget_enforced_across_all_crates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate = root / "examples" / "level-01-demo"
            (crate / "src").mkdir(parents=True)
            (crate / "tests").mkdir(parents=True)
            (crate / "src" / "lib.rs").write_text(
                "\n".join(["pub fn ok() {}"] * 601) + "\n",
                encoding="utf-8",
            )
            long_helper_body = "\n".join(["    let _x = 1;"] * 155)
            (crate / "tests" / "suite.rs").write_text(
                f"fn giant_helper() {{\n{long_helper_body}\n}}\n"
                "#[test]\nfn ok_test() { giant_helper(); }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_sloc_and_inline_test_guardrails(root, errors)
            self.assertTrue(any("src-sloc-budget lint" in e for e in errors), errors)
            self.assertTrue(any("fn-sloc-budget lint" in e and "giant_helper" in e for e in errors), errors)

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


if __name__ == "__main__":
    unittest.main()
