#!/usr/bin/env python3
"""Negative regression tests for Wave 9D AST guard bypass fixes."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.rust_audit import lex_rust2024_via_audit  # noqa: E402
from verifier.security_checks.ffi_and_ed25519_guards import (  # noqa: E402
    verify_canonical_ed25519_key_guardrails,
)
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402

REPO_ROOT = SCRIPTS_DIR.parent


class TestWave9DInnerAttributeFastPath(unittest.TestCase):
    """Requirement 1: `lex_rust2024_via_audit` must not fast-path past `#![...]` inner attributes."""

    def test_inner_attribute_produces_non_empty_attr_spans(self) -> None:
        code = "#![allow(/* inner */ dead_code)]\nfn f() {}\n"
        lex = lex_rust2024_via_audit(code)
        self.assertEqual(lex.attr_spans, ())
        self.assertEqual(len(lex.comment_spans), 1)
        self.assertTrue(
            lex.comment_spans[0].in_attr,
            f"expected inner attribute comment to have in_attr=True, got: {lex.comment_spans!r}",
        )


class TestWave9DCanonicalEd25519AstAudit(unittest.TestCase):
    """Requirement 5: `verify_canonical_ed25519_key_guardrails` catches all raw key wrappers via AST."""

    def _run_guard(self, rust_src: str, *, with_snapshot: bool = False) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target_dir = root / "examples" / "token-primitives" / "src"
            target_dir.mkdir(parents=True)
            (target_dir / "lib.rs").write_text(rust_src, encoding="utf-8")
            errors: list[str] = []
            if with_snapshot:
                with use_snapshot(RepoSnapshot.build(root)):
                    verify_canonical_ed25519_key_guardrails(root, errors)
            else:
                verify_canonical_ed25519_key_guardrails(root, errors)
            return errors

    def test_flags_lifetime_mut_option_and_raw_bytes32(self) -> None:
        cases = [
            ("lifetime &'a VerifyingKey", "pub fn verify_eddsa_a<'a>(vk: &'a VerifyingKey) -> bool { true }"),
            ("mutable &mut VerifyingKey", "pub fn verify_eddsa_mut(vk: &mut VerifyingKey) -> bool { true }"),
            ("Option<&VerifyingKey>", "pub fn verify_ed25519_opt(vk: Option<&VerifyingKey>) -> bool { true }"),
            ("raw &[u8; 32]", "pub fn fuzz_eddsa_raw(pk: &[u8; 32]) {}"),
        ]
        for label, src in cases:
            for with_snapshot in (False, True):
                errs = self._run_guard(src, with_snapshot=with_snapshot)
                self.assertTrue(
                    any("canonical-ed25519-key lint" in e for e in errs),
                    f"expected finding for {label} (snapshot={with_snapshot}), got: {errs!r}",
                )

    def test_accepts_canonical_ed25519_key(self) -> None:
        safe_src = (
            "pub fn verify_eddsa_sig(vk: &CanonicalEd25519Key, msg: &[u8]) -> bool { true }\n"
        )
        self.assertEqual(self._run_guard(safe_src, with_snapshot=False), [])
        self.assertEqual(self._run_guard(safe_src, with_snapshot=True), [])

    def test_wave8c_guardrails_has_no_regex_type_checks(self) -> None:
        src = (
            REPO_ROOT / "scripts" / "verifier" / "security_checks" / "ffi_and_ed25519_guards.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn("re.compile", src)
        self.assertNotIn("import re", src)


class TestLevel06GuardHardeningBypasses(unittest.TestCase):
    """Regression tests for PolicyAuthority, preauth_error_zero aliases, and constant arithmetic tautologies."""

    def test_policy_authority_rejects_manual_copy_clone_and_dead_or_recursive_evaluate_abac(self) -> None:
        from verifier.security_checks.auth_extractor_encapsulation import (
            verify_auth_extractor_encapsulation_guardrails,
        )

        bad_src = (
            "pub struct PolicyAuthority { key: [u8; 32] }\n"
            "impl Copy for PolicyAuthority {}\n"
            "impl Clone for PolicyAuthority { fn clone(&self) -> Self { *self } }\n"
            "impl PolicyAuthority {\n"
            "    pub fn evaluate_abac(&self) -> bool {\n"
            "        if false { let _ = self.key.ct_eq(&self.key); let _ = UntrustedAuthority; }\n"
            "        self.evaluate_abac()\n"
            "    }\n"
            "}\n"
        )
        errs: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(bad_src, "demo.rs:1", errs)
        self.assertTrue(any("implement `Copy`" in e for e in errs), errs)
        self.assertTrue(any("implement `Clone`" in e for e in errs), errs)
        self.assertTrue(any("UntrustedAuthority" in e for e in errs), errs)

        good_src = (
            "pub struct PolicyAuthority { key: [u8; 32] }\n"
            "impl PolicyAuthority {\n"
            "    pub fn evaluate_abac(&self) -> bool { evaluate_abac(self) }\n"
            "}\n"
            "pub fn evaluate_abac(a: &PolicyAuthority) -> bool {\n"
            "    if !bool::from(a.key.ct_eq(&a.key)) { let _ = UntrustedAuthority; return false; }\n"
            "    true\n"
            "}\n"
        )
        good_errs: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(good_src, "demo.rs:1", good_errs)
        self.assertEqual(good_errs, [])

    def test_preauth_error_zero_rejects_transitive_use_and_type_aliases(self) -> None:
        from verifier.security_checks.preauth_error_zero import (
            verify_preauth_error_zero_alloc_guardrails,
        )

        bad_src = (
            "use std::string::String as HeapStr;\n"
            "type ErrMsg = HeapStr;\n"
            "pub enum ParseError { Bad(ErrMsg) }\n"
            "pub struct InputRejection { reason: ErrMsg }\n"
        )
        errs: list[str] = []
        verify_preauth_error_zero_alloc_guardrails(
            bad_src, "examples/level-06-web-security/src/demo.rs", errs
        )
        self.assertTrue(any("ParseError" in e and "String" in e for e in errs), errs)
        self.assertTrue(any("InputRejection" in e and "String" in e for e in errs), errs)

        good_src = (
            "pub enum ParseError { Bad(InlineLabel) }\n"
            "pub struct InputRejection { reason: InlineLabel }\n"
        )
        good_errs: list[str] = []
        verify_preauth_error_zero_alloc_guardrails(
            good_src, "examples/level-06-web-security/src/demo.rs", good_errs
        )
        self.assertEqual(good_errs, [])

    def test_snippet_assertion_gate_rejects_constant_arithmetic_tautologies(self) -> None:
        from verifier.markdown_checks.snippet_assertion_gate import _check_tautology

        for macro, args in (
            ("assert", ("1 + 1 == 2",)),
            ("assert", ("(2 * 3) + 1 == 7",)),
            ("assert", ("1 + 1 != 3",)),
            ("assert", ("(0x10 >> 1) == 8",)),
            ("assert_eq", ("1 + 1", "2")),
            ("assert_eq", ("-1 + 3", "2")),
        ):
            is_taut, reason = _check_tautology(macro, args, args)
            self.assertTrue(is_taut, f"expected tautology for {macro}!{args}, got {reason!r}")

        for macro, args in (
            ("assert", ("x + 1 == 2",)),
            ("assert_eq", ("compute(1) + 1", "2")),
        ):
            is_taut, reason = _check_tautology(macro, args, args)
            self.assertFalse(is_taut, f"unexpected tautology for {macro}!{args}: {reason!r}")


if __name__ == "__main__":
    unittest.main()
