"""Unit tests for Level 9 anti-regression gates (HybridPolicy, VerifiedProgram bypass, local-closure assertions)."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.exercise_checks.level09_structural_anti import (  # noqa: E402
    verify_level09_structural_anti_spoilers,
)
from verifier.markdown_checks.level09_and_toolchain_guards import (  # noqa: E402
    verify_level09_security_helper_and_vm_invariants,
)
from verifier.markdown_checks.snippet_assertion_gate import (  # noqa: E402
    verify_snippet_assertions,
)


class TestLevel09AntiRegressionGates(unittest.TestCase):
    def _run_l09_anti_spoiler(self, filename: str, md_text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l09 = root / "level-09-networking-crypto-and-pqc"
            l09.mkdir(parents=True)
            (l09 / filename).write_text(md_text, encoding="utf-8")
            errors: list[str] = []
            verify_level09_structural_anti_spoilers(root, errors)
            return errors

    def test_rejects_renamed_method_hybrid_policy_spoiler(self) -> None:
        spoiler_md = (
            "# Lesson 9.3\n\n"
            "```rust,lib\n"
            "pub enum HybridPolicyError {\n"
            "    PqcDowngradeRejected,\n"
            "    IncompleteHybridHandshake,\n"
            "}\n"
            "pub struct HybridPolicy {\n"
            "    pub suite_id: u16,\n"
            "    pub x25519_ok: bool,\n"
            "    pub mlkem_ok: bool,\n"
            "    pub require_pqc: bool,\n"
            "}\n"
            "impl HybridPolicy {\n"
            "    pub fn accept(&self) -> Result<(), HybridPolicyError> {\n"
            "        Ok(())\n"
            "    }\n"
            "}\n"
            "```\n"
        )
        errors = self._run_l09_anti_spoiler(
            "03-quantum-threats-and-post-quantum-crypto.md", spoiler_md
        )
        self.assertTrue(
            any("pqc.rs" in err and "anti-spoiler" in err for err in errors),
            f"expected HybridPolicy anti-spoiler error, got: {errors}",
        )

    def test_rejects_fully_renamed_hybrid_policy_field_quartet(self) -> None:
        renamed_md = (
            "# Lesson 9.3\n\n"
            "```rust,lib\n"
            "pub struct HandshakeGate {\n"
            "    pub suite_id: u16,\n"
            "    pub x25519_ok: bool,\n"
            "    pub mlkem_ok: bool,\n"
            "    pub require_pqc: bool,\n"
            "}\n"
            "impl HandshakeGate {\n"
            "    pub fn check_now(&self) -> bool {\n"
            "        self.x25519_ok && (!self.require_pqc || (self.mlkem_ok && self.suite_id == 0x11EC))\n"
            "    }\n"
            "}\n"
            "```\n"
        )
        errors = self._run_l09_anti_spoiler(
            "03-quantum-threats-and-post-quantum-crypto.md", renamed_md
        )
        self.assertTrue(
            any("HybridPolicy" in err and "pqc.rs" in err for err in errors),
            f"expected field-quartet anti-spoiler error, got: {errors}",
        )

    def test_allows_orthogonal_pqc_chain_budget_challenge(self) -> None:
        clean_md = (
            "# Lesson 9.3\n\n"
            "```rust,lib\n"
            "pub enum CertSigKind { Ed25519, MlDsa65 }\n"
            "pub enum ChainBudgetError { EmptyChain, NoPostQuantumAnchor }\n"
            "pub fn validate_pqc_chain_budget(chain: &[CertSigKind]) -> Result<usize, ChainBudgetError> {\n"
            "    if chain.is_empty() { return Err(ChainBudgetError::EmptyChain); }\n"
            "    Ok(chain.len())\n"
            "}\n"
            "```\n"
        )
        errors = self._run_l09_anti_spoiler(
            "03-quantum-threats-and-post-quantum-crypto.md", clean_md
        )
        self.assertEqual(errors, [])

    def _run_l09_guard(self, filename: str, md_text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l09 = root / "level-09-networking-crypto-and-pqc"
            l09.mkdir(parents=True)
            md_path = l09 / filename
            md_path.write_text(md_text, encoding="utf-8")
            errors: list[str] = []
            verify_level09_security_helper_and_vm_invariants(md_path, md_text, root, errors)
            return errors

    def test_rejects_verified_program_bypass_constructors(self) -> None:
        for ctor in (
            "pub fn from_checked_bytecode(code: &'a [u8]) -> Result<Self, ()> { Ok(Self(code)) }",
            "pub(crate) fn from_verified(code: &'a [u8]) -> Self { Self(code) }",
            "pub fn new_unchecked(code: &'a [u8]) -> Self { Self(code) }",
            "pub fn new(code: &'a [u8]) -> Self { Self(code) }",
            "pub fn wrap(code: &'a [u8]) -> VerifiedProgram<'a> { Self(code) }",
            "pub fn verify(code: &'a [u8]) -> Self { Self(code) }",
            "pub fn verify(code: &'a [u8]) -> Option<Self> { Some(Self(code)) }",
        ):
            bad_md = (
                "# Lesson 9.5\n\n"
                "```rust,lib\n"
                "pub struct VerifiedProgram<'a>(&'a [u8]);\n"
                "impl<'a> VerifiedProgram<'a> {\n"
                f"    {ctor}\n"
                "}\n"
                "```\n"
            )
            errors = self._run_l09_anti_spoiler(
                "05-hardened-binary-parsers-and-bytecode-vms.md", bad_md
            )
            self.assertTrue(
                any("typestate-bypass lint" in err for err in errors),
                f"expected typestate-bypass error for `{ctor}`, got: {errors}",
            )

    def test_allows_single_checked_verified_program_verify_constructor(self) -> None:
        good_md = (
            "# Lesson 9.5\n\n"
            "```rust,lib\n"
            "pub enum VmError { CodeTooLarge }\n"
            "pub struct VerifiedProgram<'a>(&'a [u8]);\n"
            "impl<'a> VerifiedProgram<'a> {\n"
            "    pub fn verify(code: &'a [u8]) -> Result<Self, VmError> {\n"
            "        if code.len() > 256 { return Err(VmError::CodeTooLarge); }\n"
            "        Ok(Self(code))\n"
            "    }\n"
            "    pub const fn as_bytes(&self) -> &'a [u8] { self.0 }\n"
            "}\n"
            "```\n"
        )
        errors = self._run_l09_anti_spoiler(
            "05-hardened-binary-parsers-and-bytecode-vms.md", good_md
        )
        self.assertEqual(errors, [])

    def test_snippet_gate_rejects_local_closure_only_assertion(self) -> None:
        bad_test = (
            "#[test]\n"
            "fn checks_local_closure_only() {\n"
            "    assert_eq!(l91_demo::parse(&[1]), Some(1));\n"
            "    let bad_kid = \"../etc/passwd\";\n"
            "    let kid_valid = |kid: &str| !kid.contains(\"..\") && kid != \".\";\n"
            "    assert!(!kid_valid(bad_kid));\n"
            "    assert!(kid_valid(\"ok-key\"));\n"
            "}\n"
        )
        errors: list[str] = []
        verify_snippet_assertions(
            "examples/level-09-crypto-pqc",
            "examples/level-09-crypto-pqc/tests/lesson_snippets.rs",
            [bad_test],
            ["l91_demo"],
            [],
            errors,
        )
        self.assertTrue(
            any("test-local closure `kid_valid`" in err for err in errors),
            f"expected local-closure rejection error, got: {errors}",
        )

    def test_snippet_gate_allows_legitimate_wrapper_predicate_and_oracle_closures(self) -> None:
        good_test = (
            "#[test]\n"
            "fn checks_real_code_with_helper_closures() {\n"
            "    let check_kid = |k: &str| token_primitives::validate_safe_kid(k).is_ok();\n"
            "    assert!(!check_kid(\"../etc/passwd\"));\n"
            "    let out = l91_demo::parse(&[1, 2]);\n"
            "    let is_some_pos = |v: Option<u8>| matches!(v, Some(x) if x > 0);\n"
            "    assert!(is_some_pos(out));\n"
            "    let oracle = |x: u8| Some(x + 1);\n"
            "    assert_eq!(l91_demo::inc(4), oracle(4));\n"
            "}\n"
        )
        errors: list[str] = []
        verify_snippet_assertions(
            "examples/level-09-crypto-pqc",
            "examples/level-09-crypto-pqc/tests/lesson_snippets.rs",
            [good_test],
            ["l91_demo"],
            [],
            errors,
        )
        self.assertEqual(errors, [])

    def test_snippet_gate_rejects_vacuous_assert_run_unit_patterns(self) -> None:
        for body in (
            "assert!(l91_demo::run() == ());",
            "assert!(() == l91_demo::run());",
            "assert!(matches!(l91_demo::run(), ()));",
            "let r = l91_demo::run();\n    assert!(r == ());",
            "let r = l91_demo::run();\n    assert!(matches!(r, ()));",
        ):
            bad_test = f"#[test]\nfn checks_vacuous_run() {{\n    {body}\n}}\n"
            errors: list[str] = []
            verify_snippet_assertions(
                "examples/level-09-crypto-pqc",
                "examples/level-09-crypto-pqc/tests/lesson_snippets.rs",
                [bad_test],
                ["l91_demo"],
                [],
                errors,
            )
            self.assertTrue(
                any("vacuous `::run()`" in err for err in errors),
                f"expected vacuous ::run() rejection for `{body}`, got: {errors}",
            )

    def test_compiled_rust_fence_with_leading_cross_comment_is_not_exempt(self) -> None:
        bad_md = (
            "```rust\n"
            "// ❌ leading comment must not exempt compiled rust block\n"
            "let _ = Some(1).unwrap();\n"
            "```\n"
        )
        errors = self._run_l09_guard(
            "05-hardened-binary-parsers-and-bytecode-vms.md", bad_md
        )
        self.assertTrue(any("level09-no-unwrap lint" in e for e in errors), errors)

        for tag in ("compile_fail", "runtime_fail", "ignore", "no_run"):
            exempt_md = f"```rust,{tag}\nlet _ = Some(1).unwrap();\n```\n"
            self.assertEqual(
                self._run_l09_guard(
                    "05-hardened-binary-parsers-and-bytecode-vms.md", exempt_md
                ),
                [],
            )

    def test_level09_no_unwrap_rejects_expect_and_allows_checked_propagation(self) -> None:
        bad_md = (
            "```rust\n"
            "pub fn parse(v: Option<u8>) -> u8 {\n"
            '    v.expect("must exist")\n'
            "}\n"
            "```\n"
        )
        errors = self._run_l09_guard(
            "03-quantum-threats-and-post-quantum-crypto.md", bad_md
        )
        self.assertTrue(any("level09-no-unwrap lint" in e for e in errors), errors)

        good_md = (
            "```rust\n"
            "pub fn parse(v: Option<u8>) -> Result<u8, ()> {\n"
            "    v.ok_or(())\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(
            self._run_l09_guard(
                "03-quantum-threats-and-post-quantum-crypto.md", good_md
            ),
            [],
        )

    def test_typ_case_insensitive_catches_multiline_and_ignores_comments(self) -> None:
        bad_multiline = (
            "```rust\n"
            "fn normalize_typ(raw: &str) -> &str {\n"
            "    raw\n"
            "        .strip_prefix(\n"
            '            "application/",\n'
            "        )\n"
            "        .unwrap_or(raw)\n"
            "}\n"
            "```\n"
        )
        errors = self._run_l09_guard(
            "02b-cryptographic-token-security-jwt-paseto-oauth.md", bad_multiline
        )
        self.assertTrue(
            any("level09-typ-case-insensitive lint" in e for e in errors), errors
        )

        good_commented = (
            "```rust\n"
            "fn normalize_typ(raw: &str) -> &str {\n"
            '    /* avoid raw.strip_prefix("application/") */\n'
            '    // raw.strip_prefix("application/")\n'
            "    let Some((p, r)) = raw.split_once('/') else { return raw };\n"
            '    if p.eq_ignore_ascii_case("application") { r } else { raw }\n'
            "}\n"
            "```\n"
        )
        self.assertEqual(
            self._run_l09_guard(
                "02b-cryptographic-token-security-jwt-paseto-oauth.md", good_commented
            ),
            [],
        )

    def test_verify_program_rejects_trivial_len_and_get0_stub(self) -> None:
        stub_md = (
            "```rust\n"
            "struct VerifiedProgram<'a>(&'a [u8]);\n"
            "fn verify_program(code: &[u8]) -> Result<VerifiedProgram<'_>, ()> {\n"
            "    let _ = code.len();\n"
            "    let _ = code.get(0);\n"
            "    Ok(VerifiedProgram(code))\n"
            "}\n"
            "```\n"
        )
        errors = self._run_l09_guard(
            "05-hardened-binary-parsers-and-bytecode-vms.md", stub_md
        )
        self.assertTrue(any("level09-vm-typestate lint" in e for e in errors), errors)

        good_md = (
            "```rust\n"
            "struct VerifiedProgram<'a>(&'a [u8]);\n"
            "fn verify_program(code: &[u8]) -> Result<VerifiedProgram<'_>, ()> {\n"
            "    if code.len() > 256 { return Err(()); }\n"
            "    for &op in code { if op > 11 { return Err(()); } }\n"
            "    Ok(VerifiedProgram(code))\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(
            self._run_l09_guard(
                "05-hardened-binary-parsers-and-bytecode-vms.md", good_md
            ),
            [],
        )

    def test_rejects_generic_noop_verify_and_trait_impl_bypasses(self) -> None:
        noop_generic_md = (
            "# Lesson 9.5\n\n"
            "```rust,lib\n"
            "pub struct VerifiedProgram<'a>(&'a [u8]);\n"
            "impl<'a> VerifiedProgram<'a> {\n"
            "    pub fn verify<'b>(code: &'a [u8], _tag: &'b str) -> Result<Self, ()> {\n"
            "        Ok(Self(code))\n"
            "    }\n"
            "}\n"
            "```\n"
        )
        anti_errs = self._run_l09_anti_spoiler(
            "05-hardened-binary-parsers-and-bytecode-vms.md", noop_generic_md
        )
        self.assertTrue(any("typestate-bypass lint" in e for e in anti_errs), anti_errs)
        guard_errs = self._run_l09_guard(
            "05-hardened-binary-parsers-and-bytecode-vms.md", noop_generic_md
        )
        self.assertTrue(any("level09-vm-typestate lint" in e for e in guard_errs), guard_errs)

        for trait_impl in (
            "impl<'a> From<&'a [u8]> for VerifiedProgram<'a> {\n"
            "    fn from(code: &'a [u8]) -> Self { Self(code) }\n"
            "}",
            "impl<'a> core::convert::TryFrom<&'a [u8]> for VerifiedProgram<'a> {\n"
            "    type Error = ();\n"
            "    fn try_from(code: &'a [u8]) -> Result<Self, ()> { Ok(Self(code)) }\n"
            "}",
            "impl<'a> VerifiedProgram<'a> {\n"
            "    pub fn make(code: &'a [u8]) -> Self { Self { 0: code } }\n"
            "}",
        ):
            bad_md = (
                "# Lesson 9.5\n\n"
                "```rust,lib\n"
                "pub struct VerifiedProgram<'a>(&'a [u8]);\n"
                f"{trait_impl}\n"
                "```\n"
            )
            e_anti = self._run_l09_anti_spoiler(
                "05-hardened-binary-parsers-and-bytecode-vms.md", bad_md
            )
            self.assertTrue(any("typestate-bypass lint" in e for e in e_anti), (trait_impl, e_anti))
            e_guard = self._run_l09_guard(
                "05-hardened-binary-parsers-and-bytecode-vms.md", bad_md
            )
            self.assertTrue(any("level09-vm-typestate lint" in e for e in e_guard), (trait_impl, e_guard))

    def test_snippet_gate_rejects_indirect_let_chains_and_nested_fn_helpers(self) -> None:
        cases = (
            (
                "indirect closure let",
                "#[test]\nfn t() {\n"
                "    assert_eq!(l91_demo::parse(&[1]), Some(1));\n"
                "    let kid_valid = |k: &str| !k.contains(\"..\");\n"
                "    let ok = kid_valid(\"../etc/passwd\");\n"
                "    assert!(!ok);\n}\n",
                "test-local closure `kid_valid`",
            ),
            (
                "multi-hop let chain",
                "#[test]\nfn t() {\n"
                "    assert_eq!(l91_demo::parse(&[1]), Some(1));\n"
                "    let kid_valid = |k: &str| !k.contains(\"..\");\n"
                "    let step1 = kid_valid(\"../etc/passwd\");\n"
                "    let step2 = !step1;\n"
                "    let step3 = step2;\n"
                "    assert!(step3);\n}\n",
                "test-local closure `kid_valid`",
            ),
            (
                "nested fn direct without pipe",
                "#[test]\nfn t() {\n"
                "    assert_eq!(l91_demo::parse(&[1]), Some(1));\n"
                "    fn kid_ok(k: &str) -> bool { !k.contains(\"..\") }\n"
                "    assert!(!kid_ok(\"../etc/passwd\"));\n}\n",
                "test-local helper `kid_ok`",
            ),
            (
                "nested fn indirect multi-hop",
                "#[test]\nfn t() {\n"
                "    assert_eq!(l91_demo::parse(&[1]), Some(1));\n"
                "    fn is_safe<T: AsRef<str>>(k: T) -> bool { !k.as_ref().contains(\"..\") }\n"
                "    let raw_ok = is_safe::<&str>(\"../etc/passwd\");\n"
                "    let final_flag = !raw_ok;\n"
                "    assert!(final_flag);\n}\n",
                "test-local helper `is_safe`",
            ),
        )
        for label, src, expected in cases:
            errors: list[str] = []
            verify_snippet_assertions(
                "examples/level-09-crypto-pqc",
                "examples/level-09-crypto-pqc/tests/lesson_snippets.rs",
                [src],
                ["l91_demo"],
                [],
                errors,
            )
            self.assertTrue(
                any(expected in e for e in errors),
                f"{label}: expected `{expected}`, got: {errors}",
            )

    def test_snippet_gate_allows_indirect_oracle_and_nested_fn_calling_real_code(self) -> None:
        good_test = (
            "#[test]\n"
            "fn checks_indirect_real_code_wrappers() {\n"
            "    fn wrap_kid(k: &str) -> bool { token_primitives::validate_safe_kid(k).is_ok() }\n"
            "    let bad_ok = wrap_kid(\"../etc/passwd\");\n"
            "    assert!(!bad_ok);\n"
            "    fn check_pos(v: Option<u8>) -> bool { matches!(v, Some(x) if x > 0) }\n"
            "    let out = l91_demo::parse(&[1, 2]);\n"
            "    let ok = check_pos(out);\n"
            "    assert!(ok);\n"
            "    let oracle = |x: u8| Some(x + 1);\n"
            "    let expected = oracle(4);\n"
            "    assert_eq!(l91_demo::inc(4), expected);\n"
            "}\n"
        )
        errors: list[str] = []
        verify_snippet_assertions(
            "examples/level-09-crypto-pqc",
            "examples/level-09-crypto-pqc/tests/lesson_snippets.rs",
            [good_test],
            ["l91_demo"],
            [],
            errors,
        )
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
