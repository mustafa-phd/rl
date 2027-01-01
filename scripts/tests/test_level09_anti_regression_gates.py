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

    def test_rejects_verified_program_bypass_constructors(self) -> None:
        for ctor in (
            "pub fn from_checked_bytecode(code: &'a [u8]) -> Result<Self, ()> { Ok(Self(code)) }",
            "pub(crate) fn from_verified(code: &'a [u8]) -> Self { Self(code) }",
            "pub fn new_unchecked(code: &'a [u8]) -> Self { Self(code) }",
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
            "pub struct VerifiedProgram<'a>(&'a [u8]);\n"
            "impl<'a> VerifiedProgram<'a> {\n"
            "    pub fn verify(code: &'a [u8]) -> Option<Self> {\n"
            "        (code.len() <= 256).then_some(Self(code))\n"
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


if __name__ == "__main__":
    unittest.main()
