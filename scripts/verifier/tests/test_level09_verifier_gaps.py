"""Unit tests for Wave 9A Seat 1 Level 9 verifier gap closures.

Covers:
1. `verifier.exercise_checks.exercise_guard_anti` (`ex-09-constant-time` requires
   `assert_newtype_private`).
2. `verifier.security_checks.exercise_security_parity` (`ex-09-constant-time/tests`
   scanned for `EX09_TOKEN_LIFETIME_VECTORS` and fails closed when empty/missing).
3. `verifier.security_checks.ffi_and_ed25519_guards` (`examples/level-09-crypto-pqc/src`
   included in `_CANONICAL_ED25519_TARGET_DIRS`).
4. `verifier.exercise_checks.level09_structural_anti` (structural anti-spoiler
   coverage for `framing.rs`, `pqc.rs`, `fuzzing.rs`, `milestone.rs`,
   `drills/01_oneshot_nonce_move.rs`, and `drills/02_sealed_key_typestate.rs`).
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[2]
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.core import EX09_TOKEN_LIFETIME_VECTORS  # noqa: E402
from verifier.exercise_checks.exercise_guard_anti import (  # noqa: E402
    _EXERCISE_STRUCTURAL_GUARD_EXPECTATIONS,
)
from verifier.exercise_checks.exercise_structural_and import (  # noqa: E402
    verify_exercise_structural_and_level3_parity,
)
from verifier.exercise_checks.level09_structural_anti import (  # noqa: E402
    verify_level09_structural_anti_spoilers,
)
from verifier.markdown_checks.level09_and_toolchain_guards import (  # noqa: E402
    verify_level09_quic_varint_and_vm_guards,
    verify_level09_security_helper_and_vm_invariants,
)
from verifier.markdown_checks.snippet_assertion_gate import (  # noqa: E402
    verify_snippet_assertions,
)
from verifier.markdown_checks.web_and_level09_guards import (  # noqa: E402
    verify_level09_pedagogy_and_parity_guards,
)
from verifier.security_checks.exercise_security_parity import (  # noqa: E402
    verify_exercise_security_parity,
)
from verifier.security_checks.ffi_and_ed25519_guards import (  # noqa: E402
    verify_canonical_ed25519_key_guardrails,
)


def _write(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class TestEx09GuardExpectations(unittest.TestCase):
    """Tests for `exercise_guard_anti._EXERCISE_STRUCTURAL_GUARD_EXPECTATIONS`."""

    def test_ex09_requires_assert_newtype_private_in_table(self) -> None:
        table = dict(_EXERCISE_STRUCTURAL_GUARD_EXPECTATIONS)
        self.assertIn("ex-09-constant-time", table)
        self.assertIn("assert_non_exhaustive", table["ex-09-constant-time"])
        self.assertIn("assert_newtype_private", table["ex-09-constant-time"])

    def test_synthetic_ex09_missing_assert_newtype_private_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _write(
                root / "exercises" / "ex-09-constant-time" / "tests" / "tlv_differential.rs",
                "fn check() { assert_non_exhaustive(); }\n",
            )
            errors: list[str] = []
            verify_exercise_structural_and_level3_parity(root, errors)
            self.assertTrue(
                any(
                    "ex-09-constant-time" in e and "assert_newtype_private" in e
                    for e in errors
                ),
                f"expected missing assert_newtype_private error, got: {errors}",
            )


class TestEx09SecurityParityTestsTree(unittest.TestCase):
    """Tests for `exercise_security_parity.verify_exercise_security_parity` on ex-09 tests/."""

    @staticmethod
    def _rust_fixture_with_vectors(vectors: tuple[str, ...]) -> str:
        body = "\n".join(f"    let _ = {v};" for v in vectors)
        return f"pub fn check_vectors() {{\n{body}\n}}\n"

    def test_ex09_tests_dir_passes_when_all_vectors_present(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            all_vecs = self._rust_fixture_with_vectors(EX09_TOKEN_LIFETIME_VECTORS)
            _write(
                root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs",
                all_vecs,
            )
            _write(
                root / "exercises" / "ex-09-constant-time" / "tests" / "tokens_cases" / "lifetime.rs",
                all_vecs,
            )
            errors: list[str] = []
            verify_exercise_security_parity(root, errors)
            ex09_errors = [e for e in errors if "ex-09-constant-time" in e]
            self.assertEqual(ex09_errors, [])

    def test_ex09_empty_tests_dir_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            all_vecs = self._rust_fixture_with_vectors(EX09_TOKEN_LIFETIME_VECTORS)
            _write(
                root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs",
                all_vecs,
            )
            (root / "exercises" / "ex-09-constant-time" / "tests").mkdir(parents=True)
            errors: list[str] = []
            verify_exercise_security_parity(root, errors)
            self.assertTrue(
                any(
                    "ex-09-constant-time/tests" in e and "contains no `.rs` files" in e
                    for e in errors
                ),
                f"expected empty tests/ failure, got: {errors}",
            )

    def test_ex09_tests_dir_missing_vector_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            all_vecs = self._rust_fixture_with_vectors(EX09_TOKEN_LIFETIME_VECTORS)
            partial_vecs = self._rust_fixture_with_vectors(
                tuple(v for v in EX09_TOKEN_LIFETIME_VECTORS if v != "TokenLifetimeExceeded")
            )
            _write(
                root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs",
                all_vecs,
            )
            _write(
                root / "exercises" / "ex-09-constant-time" / "tests" / "tokens_cases" / "lifetime.rs",
                partial_vecs,
            )
            errors: list[str] = []
            verify_exercise_security_parity(root, errors)
            self.assertTrue(
                any(
                    "ex-09-constant-time/tests" in e and "TokenLifetimeExceeded" in e
                    for e in errors
                ),
                f"expected missing TokenLifetimeExceeded in tests/, got: {errors}",
            )

    def test_ex09_commented_out_vectors_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            commented = "\n".join(f"// {v}" for v in EX09_TOKEN_LIFETIME_VECTORS) + "\n"
            _write(
                root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs",
                commented,
            )
            _write(
                root / "exercises" / "ex-09-constant-time" / "tests" / "tokens_cases" / "lifetime.rs",
                commented,
            )
            errors: list[str] = []
            verify_exercise_security_parity(root, errors)
            self.assertTrue(
                any(
                    "ex-09-constant-time/src" in e and "TokenLifetimeExceeded" in e
                    for e in errors
                ),
                f"expected commented-out src/ vectors to be rejected, got: {errors}",
            )
            self.assertTrue(
                any(
                    "ex-09-constant-time/tests" in e and "TokenLifetimeExceeded" in e
                    for e in errors
                ),
                f"expected commented-out tests/ vectors to be rejected, got: {errors}",
            )


class TestWave8cCanonicalEd25519CryptoPqc(unittest.TestCase):
    """Tests for `wave8c_guardrails.verify_canonical_ed25519_key_guardrails` on level-09-crypto-pqc."""

    def test_synthetic_raw_verifying_key_and_bytes32_in_crypto_pqc_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _write(
                root / "examples" / "level-09-crypto-pqc" / "src" / "eddsa_bad.rs",
                (
                    "pub fn verify_eddsa_token(key: &VerifyingKey, msg: &[u8]) -> bool {\n"
                    "    let _ = (key, msg);\n"
                    "    false\n"
                    "}\n"
                    "pub fn verify_ed25519_raw(key: &[u8; 32], msg: &[u8]) -> bool {\n"
                    "    let _ = (key, msg);\n"
                    "    false\n"
                    "}\n"
                ),
            )
            errors: list[str] = []
            verify_canonical_ed25519_key_guardrails(root, errors)
            self.assertTrue(
                any("verify_eddsa_token" in e for e in errors),
                f"expected verify_eddsa_token rejection, got: {errors}",
            )
            self.assertTrue(
                any("verify_ed25519_raw" in e for e in errors),
                f"expected verify_ed25519_raw rejection, got: {errors}",
            )

    def test_synthetic_canonical_key_in_crypto_pqc_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _write(
                root / "examples" / "level-09-crypto-pqc" / "src" / "eddsa_ok.rs",
                (
                    "pub fn verify_eddsa_token(key: &CanonicalEd25519Key, msg: &[u8]) -> bool {\n"
                    "    let _ = (key, msg);\n"
                    "    true\n"
                    "}\n"
                ),
            )
            errors: list[str] = []
            verify_canonical_ed25519_key_guardrails(root, errors)
            self.assertEqual(errors, [])


class TestLevel09StructuralAntiSpoilers(unittest.TestCase):
    """Tests for `level09_structural_anti.verify_level09_structural_anti_spoilers`."""

    def _run_on_lesson_block(self, rust_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            md = f"# Lesson\n\n```rust\n{rust_body}\n```\n"
            _write(root / "level-09-networking-crypto-and-pqc" / "99-test.md", md)
            errors: list[str] = []
            verify_level09_structural_anti_spoilers(root, errors)
            return errors

    def test_benign_orthogonal_block_passes(self) -> None:
        errors = self._run_on_lesson_block(
            "pub struct PacketCounter { total: u64 }\n"
            "pub fn increment(c: &mut PacketCounter) { c.total = c.total.saturating_add(1); }\n"
        )
        self.assertEqual(errors, [])

    def test_framing_exact_and_renamed_spoilers_rejected(self) -> None:
        exact = self._run_on_lesson_block(
            "pub fn parse_bounded_frame(input: &[u8]) -> Result<(), ()> { let _ = input; Ok(()) }"
        )
        self.assertTrue(any("framing.rs" in e for e in exact), exact)

        renamed = self._run_on_lesson_block(
            "enum MyWireErr { Truncated, UnsupportedVersion, PayloadTooLarge }"
        )
        self.assertTrue(any("framing.rs" in e for e in renamed), renamed)

    def test_pqc_exact_and_renamed_spoilers_rejected(self) -> None:
        exact = self._run_on_lesson_block(
            "pub fn build_hybrid_kdf_input() -> Vec<u8> { Vec::new() }"
        )
        self.assertTrue(any("pqc.rs" in e for e in exact), exact)

        renamed_err = self._run_on_lesson_block(
            "enum KemErr { EmptySuiteLabel, LabelTooLong, ZeroSharedSecret }"
        )
        self.assertTrue(any("pqc.rs" in e for e in renamed_err), renamed_err)

        renamed_fields = self._run_on_lesson_block(
            "fn combine(suite_label: &[u8], classical_ss: &[u8], pqc_ss: &[u8], pqc_ciphertext: &[u8]) {}"
        )
        self.assertTrue(any("pqc.rs" in e for e in renamed_fields), renamed_fields)

    def test_fuzzing_exact_and_renamed_spoilers_rejected(self) -> None:
        exact = self._run_on_lesson_block(
            "pub fn fuzz_parse_tlv(buf: &[u8]) { let _ = buf; }"
        )
        self.assertTrue(any("fuzzing.rs" in e for e in exact), exact)

        renamed = self._run_on_lesson_block(
            "enum MyErr { Truncated, TooManyRecords }\n"
            "fn dec(b: [u8; 2]) -> u16 { u16::from_be_bytes(b) }"
        )
        self.assertTrue(any("fuzzing.rs" in e for e in renamed), renamed)

    def test_milestone_exact_and_renamed_spoilers_rejected(self) -> None:
        exact = self._run_on_lesson_block(
            "pub fn verify_gateway_packet(raw: &[u8]) { let _ = raw; }"
        )
        self.assertTrue(any("milestone.rs" in e for e in exact), exact)

        renamed_tags = self._run_on_lesson_block(
            "const TAG_MAC: u8 = 1; const TAG_JWT_ALG: u8 = 2; const TAG_PKCE_DIGEST: u8 = 3;"
        )
        self.assertTrue(any("milestone.rs" in e for e in renamed_tags), renamed_tags)

        renamed_errs = self._run_on_lesson_block(
            "enum GwErr { AuthenticationFailed, PkceMismatch, TrailingBytes }"
        )
        self.assertTrue(any("milestone.rs" in e for e in renamed_errs), renamed_errs)

    def test_drill01_oneshot_nonce_exact_and_renamed_spoilers_rejected(self) -> None:
        exact = self._run_on_lesson_block(
            "pub struct OneShotNonce([u8; 12]);"
        )
        self.assertTrue(any("01_oneshot_nonce_move.rs" in e for e in exact), exact)

        renamed = self._run_on_lesson_block(
            "struct EphemeralIv([u8; 12]);\n"
            "struct SeqGen { static_iv: [u8; 12], next_seq: u64 }\n"
            "impl SeqGen { fn next_nonce(&mut self) -> EphemeralIv { EphemeralIv(self.static_iv) } }"
        )
        self.assertTrue(any("01_oneshot_nonce_move.rs" in e for e in renamed), renamed)

    def test_drill02_sealed_key_typestate_exact_and_renamed_spoilers_rejected(self) -> None:
        exact = self._run_on_lesson_block(
            "pub struct KeyEnvelope<S>(core::marker::PhantomData<S>);"
        )
        self.assertTrue(any("02_sealed_key_typestate.rs" in e for e in exact), exact)

        renamed = self._run_on_lesson_block(
            "struct Unverified; struct Verified;\n"
            "struct BoxedKey<S> { binding_tag: [u8; 32], _s: core::marker::PhantomData<S> }\n"
            "impl BoxedKey<Unverified> { fn verify_binding(self) -> BoxedKey<Verified> { todo!() } }"
        )
        self.assertTrue(any("02_sealed_key_typestate.rs" in e for e in renamed), renamed)


class TestLevel09LexerGuardRegressions(unittest.TestCase):
    """Regression tests for lexer-based Level 9 guard scans and narrowed `// ❌` exemptions."""

    def _run_l9_guard(self, rel_path: str, md_content: str) -> list[str]:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            md_path = root / rel_path
            _write(md_path, md_content)
            errors: list[str] = []
            verify_level09_security_helper_and_vm_invariants(md_path, md_content, root, errors)
            return errors

    def test_url_literal_does_not_hide_trailing_unwrap_or_saturating_sub(self) -> None:
        md = (
            "```rust\n"
            'let iss = "https://auth.example.com"; let _ = Some(iss).unwrap();\n'
            'fn bad(exp: u64, iat: u64) -> bool { let _ = "https://a"; exp.saturating_sub(iat) <= 60 }\n'
            "```\n"
        )
        errors = self._run_l9_guard(
            "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
            md,
        )
        self.assertTrue(any("level09-no-unwrap lint" in e for e in errors), errors)
        self.assertTrue(any("level09-jwt-temporal lint" in e for e in errors), errors)

    def test_positive_block_with_inline_cross_comment_is_not_exempt(self) -> None:
        md_inline = (
            "```rust\n"
            "let x = Some(1).unwrap(); // ❌ inline comment must not exempt positive block\n"
            "```\n"
        )
        errors_inline = self._run_l9_guard(
            "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
            md_inline,
        )
        self.assertTrue(any("level09-no-unwrap lint" in e for e in errors_inline), errors_inline)

        md_body_comment = (
            "```rust\n"
            "fn demo() {\n"
            "    // ❌ mid-block comment must not exempt positive block\n"
            "    let _ = Some(1).unwrap();\n"
            "}\n"
            "```\n"
        )
        errors_body = self._run_l9_guard(
            "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
            md_body_comment,
        )
        self.assertTrue(any("level09-no-unwrap lint" in e for e in errors_body), errors_body)

        md_nearmiss = (
            "```rust,compile_fail\n"
            "// ❌ documented Near-Miss block marked with explicit compile_fail fence token\n"
            "let _ = Some(1).unwrap();\n"
            "```\n"
        )
        self.assertEqual(
            self._run_l9_guard(
                "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
                md_nearmiss,
            ),
            [],
        )

    def test_braces_in_string_literals_do_not_corrupt_fn_body_extraction(self) -> None:
        md = (
            "```rust\n"
            "fn validate_envelope_pre_kms() -> Result<(), ()> { Ok(()) }\n"
            "fn open_record() -> Result<(), ()> {\n"
            '    let _brace = "}";\n'
            "    unwrap_dek()?;\n"
            "    validate_envelope_pre_kms()?;\n"
            "    Ok(())\n"
            "}\n"
            "```\n"
        )
        errors = self._run_l9_guard(
            "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md",
            md,
        )
        self.assertTrue(any("before `unwrap_dek`" in e for e in errors), errors)


class TestLevel09SplitSnippetAndSecurityRegressions(unittest.TestCase):
    """Regression tests for Level 9 split-snippet security invariants and prose accuracy."""

    def _run_l9_guard(self, rel_path: str, md_content: str) -> list[str]:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            md_path = root / rel_path
            _write(md_path, md_content)
            errors: list[str] = []
            verify_level09_security_helper_and_vm_invariants(md_path, md_content, root, errors)
            return errors

    def test_validate_lease_missing_gates_is_rejected_and_full_five_gates_pass(self) -> None:
        rel = "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md"
        bad = (
            "```rust\n"
            "fn validate_lease(iat: u64, exp: u64) -> Result<(), LeaseErr> {\n"
            "    let _ = (iat < exp, exp.saturating_sub(iat));\n"
            "    Err(LeaseErr::Inactive).or(Err(LeaseErr::TtlCap))\n"
            "}\n"
            "```\n"
        )
        errors = self._run_l9_guard(rel, bad)
        self.assertTrue(any("level09-lease-gates lint" in e for e in errors), errors)
        self.assertTrue(any("Inverted" in e and "Future" in e and "Expired" in e for e in errors), errors)

        good = (
            "```rust\n"
            "fn validate_lease(p: &str, iat: u64, nbf: Option<u64>, exp: u64, t: u64) -> Result<&str, LeaseErr> {\n"
            "    let cut = t.saturating_add(15);\n"
            "    (iat < exp && nbf.is_none_or(|n| n < exp)).then_some(()).ok_or(LeaseErr::Inverted)?;\n"
            "    (iat <= cut).then_some(()).ok_or(LeaseErr::Future)?;\n"
            "    (t < exp.saturating_add(15)).then_some(()).ok_or(LeaseErr::Expired)?;\n"
            "    (nbf.is_none_or(|n| cut >= n)).then_some(()).ok_or(LeaseErr::Inactive)?;\n"
            "    (exp.saturating_sub(iat) <= 900).then_some(p).ok_or(LeaseErr::TtlCap)\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(self._run_l9_guard(rel, good), [])

    def test_public_kek_handle_fields_rejected_and_private_fields_pass(self) -> None:
        rel = "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md"
        bad = (
            "```rust\n"
            "pub struct KekHandle {\n"
            "    pub slot_id: u32,\n"
            "    pub key_version: u32,\n"
            "}\n"
            "```\n"
        )
        errors = self._run_l9_guard(rel, bad)
        self.assertTrue(any("level09-kek-handle-privacy lint" in e for e in errors), errors)

        good = (
            "```rust\n"
            "pub struct KekHandle {\n"
            "    slot_id: u32,\n"
            "    key_version: u32,\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(self._run_l9_guard(rel, good), [])

    def test_false_zeroize_on_drop_wiping_claim_rejected_and_marker_trait_prose_passes(self) -> None:
        rel = "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md"
        bad = "2. يضمن `impl ZeroizeOnDrop for AeadOpener` مسح مادة التشفير من الذاكرة تلقائيًا.\n"
        errors = self._run_l9_guard(rel, bad)
        self.assertTrue(any("level09-zeroize-on-drop-prose lint" in e for e in errors), errors)

        good = (
            "2. السمة `ZeroizeOnDrop` هي سمة علامية فارغة (`marker trait`) لا تولّد أي شيفرة `Drop` "
            "عند كتابة `impl ZeroizeOnDrop for AeadOpener {}`، وإنما يحدث المسح عبر حقولها.\n"
        )
        self.assertEqual(self._run_l9_guard(rel, good), [])

    def test_case_sensitive_application_prefix_rejected_and_case_insensitive_passes(self) -> None:
        rel = "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md"
        bad = (
            "```rust\n"
            "fn normalize_typ(raw: &str) -> &str {\n"
            '    raw.strip_prefix("application/").unwrap_or(raw)\n'
            "}\n"
            "```\n"
        )
        errors = self._run_l9_guard(rel, bad)
        self.assertTrue(any("level09-typ-case-insensitive lint" in e for e in errors), errors)

        good = (
            "```rust\n"
            "fn normalize_typ(raw: &str) -> &str {\n"
            "    let Some((p, r)) = raw.split_once('/') else { return raw };\n"
            '    if p.eq_ignore_ascii_case("application") { r } else { raw }\n'
            "}\n"
            "```\n"
        )
        self.assertEqual(self._run_l9_guard(rel, good), [])

    def test_nested_generic_verified_program_noop_and_self_ctor_outside_verify(self) -> None:
        rel = "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md"
        nested_noop = (
            "```rust\n"
            "pub struct VerifiedProgram<'a>(&'a [u8]);\n"
            "impl<'a> VerifiedProgram<'a> {\n"
            "    pub fn verify<'b, T: AsRef<[u8]>>(code: &'a [u8], _m: &'b T) -> Result<Self, ()>\n"
            "    where T: Send {\n"
            "        Ok(Self(code))\n"
            "    }\n"
            "}\n"
            "```\n"
        )
        errs_noop = self._run_l9_guard(rel, nested_noop)
        self.assertTrue(any("level09-vm-typestate lint" in e for e in errs_noop), errs_noop)

        self_outside = (
            "```rust\n"
            "pub struct VerifiedProgram<'a>(&'a [u8]);\n"
            "impl<'a> VerifiedProgram<'a> {\n"
            "    pub fn verify(code: &'a [u8]) -> Result<Self, ()> {\n"
            "        if code.len() > 256 { return Err(()); }\n"
            "        for &op in code { if op > 9 { return Err(()); } }\n"
            "        Ok(Self(code))\n"
            "    }\n"
            "    fn backdoor(code: &'a [u8]) -> Self { Self(code) }\n"
            "}\n"
            "```\n"
        )
        errs_backdoor = self._run_l9_guard(rel, self_outside)
        self.assertTrue(any("level09-vm-typestate lint" in e for e in errs_backdoor), errs_backdoor)


class TestLevel09AstConsolidationBypasses(unittest.TestCase):
    """Negative regression tests for the 10 Level 9 verifier bypasses closed via AST passes."""

    def _run_md_guard(self, rel_path: str, md_content: str, guard_fn) -> list[str]:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            md_path = root / rel_path
            _write(md_path, md_content)
            errors: list[str] = []
            guard_fn(md_path, md_content, root, errors)
            return errors

    def test_bypass_1_to_3_snippet_gate_externs_spoof_mut_assign_and_mut_method(self) -> None:
        cases = (
            (
                "rl-snippet-externs comment spoof",
                "#[test]\nfn spoofed_externs() {\n"
                "    // rl-snippet-externs\n"
                "    assert_eq!(l91_demo::parse(&[1]), Some(1));\n"
                "    let f = |x: u32| x + 1;\n"
                "    assert_eq!(f(41), 42);\n}\n",
            ),
            (
                "mutable reassignment",
                "#[test]\nfn mut_assign_taint() {\n"
                "    assert_eq!(l91_demo::parse(&[1]), Some(1));\n"
                "    let f = |x: u32| x + 1;\n"
                "    let mut y = 0;\n"
                "    y = f(41);\n"
                "    assert_eq!(y, 42);\n}\n",
            ),
            (
                "compound assignment",
                "#[test]\nfn compound_assign_taint() {\n"
                "    assert_eq!(l91_demo::parse(&[1]), Some(1));\n"
                "    let f = |x: u32| x + 1;\n"
                "    let mut y = 0;\n"
                "    y += f(41);\n"
                "    assert_eq!(y, 42);\n}\n",
            ),
            (
                "mutating method call",
                "#[test]\nfn mut_method_taint() {\n"
                "    assert_eq!(l91_demo::parse(&[1]), Some(1));\n"
                "    let f = |x: u32| x + 1;\n"
                "    let mut out = Vec::new();\n"
                "    out.push(f(41));\n"
                "    assert_eq!(out[0], 42);\n}\n",
            ),
        )
        for label, src in cases:
            errors: list[str] = []
            verify_snippet_assertions(
                "examples/level-09-crypto-pqc",
                "examples/level-09-crypto-pqc/tests/lesson_snippets.rs",
                [src], ["l91_demo"], [], errors,
            )
            self.assertTrue(
                any("test-local closure `f`" in e for e in errors),
                f"{label}: expected local closure rejection, got: {errors}",
            )

    def test_bypass_4_hybrid_ikm_comment_spoof_and_separate_if(self) -> None:
        rel = "level-09-networking-crypto-and-pqc/03-quantum-threats-and-post-quantum-crypto.md"
        for label, body in (
            (
                "comment spoof",
                "fn assemble_hybrid_ikm(a: &[u8], b: &[u8]) -> Option<()> {\n"
                "    // is_all_zero(a) | is_all_zero(b)\n"
                "    if bool::from(is_all_zero(a)) || bool::from(is_all_zero(b)) { return None; }\n"
                "    Some(())\n}\n",
            ),
            (
                "separate if",
                "fn assemble_hybrid_ikm(a: &[u8], b: &[u8]) -> Option<()> {\n"
                "    if bool::from(is_all_zero(a)) { return None; }\n"
                "    if bool::from(is_all_zero(b)) { return None; }\n"
                "    Some(())\n}\n",
            ),
        ):
            errs = self._run_md_guard(rel, f"# 9.3\n\n```rust\n{body}```\n", verify_level09_pedagogy_and_parity_guards)
            self.assertTrue(any("assemble_hybrid_ikm" in e for e in errs), f"{label}: {errs}")

        good = (
            "# 9.3\n\n```rust\n"
            "fn assemble_hybrid_ikm(a: &[u8], b: &[u8]) -> Option<()> {\n"
            "    if bool::from(is_all_zero(a) | is_all_zero(b)) { return None; }\n"
            "    Some(())\n}\n```\n"
        )
        errs_ok = self._run_md_guard(rel, good, verify_level09_pedagogy_and_parity_guards)
        self.assertFalse(any("assemble_hybrid_ikm" in e for e in errs_ok), errs_ok)

    def test_bypass_5_open_record_comment_and_dead_branch_record_id_too_large(self) -> None:
        rel = "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md"
        for label, body in (
            ("comment only", "pub fn open_record(id: &[u8]) -> Result<(), ()> { // RecordIdTooLarge\n Ok(()) }\n"),
            ("dead branch", "pub fn open_record(id: &[u8]) -> Result<(), EnvelopeError> {\n    if false { return Err(EnvelopeError::RecordIdTooLarge); }\n    unwrap_dek()?;\n    Ok(())\n}\n"),
        ):
            md = f"# 9.2\n\n## ملحق: تحصين الإنتاج\n\n```rust\n{body}```\n"
            errs = self._run_md_guard(rel, md, verify_level09_pedagogy_and_parity_guards)
            self.assertTrue(any("level09-open-record-parity lint" in e for e in errs), f"{label}: {errs}")

    def test_bypass_6_unwrap_variants_and_ufcs_in_level09(self) -> None:
        rel = "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md"
        for snippet in (
            "fn f(r: Result<u8, u8>) -> u8 { r.unwrap_err() }",
            'fn f(r: Result<u8, u8>) -> u8 { r.expect_err("boom") }',
            "fn f(o: Option<u8>) -> u8 { unsafe { o.unwrap_unchecked() } }",
            "fn f(o: Option<u8>) -> u8 { o.r#unwrap() }",
            "fn f(o: Option<u8>) -> u8 { Option::unwrap(o) }",
        ):
            errs = self._run_md_guard(rel, f"```rust\n{snippet}\n```\n", verify_level09_security_helper_and_vm_invariants)
            self.assertTrue(any("level09-no-unwrap lint" in e for e in errs), f"{snippet}: {errs}")

    def test_bypass_7_and_8_run_sandbox_spoof_and_kek_handle_tuple_or_renamed_pub(self) -> None:
        rel_05 = "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md"
        for sig in (
            "fn run_sandbox(raw: &[u8], _tag: NotVerifiedProgram) -> Result<(), ()> { Ok(()) }",
            "fn run_sandbox(raw: &[u8], _opt: Option<VerifiedProgram>) -> Result<(), ()> { Ok(()) }",
        ):
            errs = self._run_md_guard(rel_05, f"```rust\n{sig}\n```\n", verify_level09_quic_varint_and_vm_guards)
            self.assertTrue(any("level09-vm-typestate lint" in e for e in errs), f"{sig}: {errs}")

        rel_02 = "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md"
        for decl in ("pub struct KekHandle(pub u32, pub u32);", "pub struct KekHandle { pub id: u32 }"):
            errs = self._run_md_guard(rel_02, f"```rust\n{decl}\n```\n", verify_level09_security_helper_and_vm_invariants)
            self.assertTrue(any("level09-kek-handle-privacy lint" in e for e in errs), f"{decl}: {errs}")
        self.assertEqual(
            self._run_md_guard(rel_02, "```rust\npub struct KekHandle(u32, u32);\n```\n", verify_level09_security_helper_and_vm_invariants),
            [],
        )

    def test_bypass_9_and_10_vp_dead_branch_empty_range_and_free_fn_ctor(self) -> None:
        rel = "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md"
        cases = (
            (
                "dead branch decoy",
                "pub struct VerifiedProgram<'a>(&'a [u8]);\n"
                "impl<'a> VerifiedProgram<'a> {\n"
                "    pub fn verify(code: &'a [u8]) -> Result<Self, ()> {\n"
                "        if false { if code.len() > 1 { while false {} return Err(()); } }\n"
                "        Ok(Self(code))\n    }\n}\n",
            ),
            (
                "empty range decoy",
                "pub struct VerifiedProgram<'a>(&'a [u8]);\n"
                "impl<'a> VerifiedProgram<'a> {\n"
                "    pub fn verify(code: &'a [u8]) -> Result<Self, ()> {\n"
                "        for _ in 0..0 {}\n"
                "        Ok(Self(code))\n    }\n}\n",
            ),
            (
                "free-fn pub ctor",
                "pub struct VerifiedProgram<'a>(&'a [u8]);\n"
                "pub fn make_vp<'a>(raw: &'a [u8]) -> VerifiedProgram<'a> { VerifiedProgram(raw) }\n",
            ),
        )
        for label, body in cases:
            md = f"# Lesson 9.5\n\n```rust\n{body}```\n"
            errs_md = self._run_md_guard(rel, md, verify_level09_security_helper_and_vm_invariants)
            self.assertTrue(any("level09-vm-typestate lint" in e for e in errs_md), f"{label} md: {errs_md}")
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                _write(root / rel, md)
                errs_anti: list[str] = []
                verify_level09_structural_anti_spoilers(root, errs_anti)
                self.assertTrue(any("level-09 typestate-bypass lint" in e for e in errs_anti), f"{label} anti: {errs_anti}")


if __name__ == "__main__":
    unittest.main()
