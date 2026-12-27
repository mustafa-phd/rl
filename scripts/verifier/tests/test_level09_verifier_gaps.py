"""Unit tests for Wave 9A Seat 1 Level 9 verifier gap closures.

Covers:
1. `verifier.exercise_checks.exercise_guard_anti` (`ex-09-constant-time` requires
   `assert_newtype_private`).
2. `verifier.security_checks.exercise_security_parity` (`ex-09-constant-time/tests`
   scanned for `EX09_TOKEN_LIFETIME_VECTORS` and fails closed when empty/missing).
3. `verifier.security_checks.wave8c_guardrails` (`examples/level-09-crypto-pqc/src`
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
    verify_level09_security_helper_and_vm_invariants,
)
from verifier.security_checks.exercise_security_parity import (  # noqa: E402
    verify_exercise_security_parity,
)
from verifier.security_checks.wave8c_guardrails import (  # noqa: E402
    _CANONICAL_ED25519_TARGET_DIRS,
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

    def test_real_repo_ex09_passes_structural_guard_parity(self) -> None:
        errors: list[str] = []
        verify_exercise_structural_and_level3_parity(REPO_ROOT, errors)
        ex09_errors = [e for e in errors if "ex-09-constant-time" in e]
        self.assertEqual(ex09_errors, [])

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

    def test_real_repo_passes_ex09_security_parity(self) -> None:
        errors: list[str] = []
        verify_exercise_security_parity(REPO_ROOT, errors)
        ex09_errors = [e for e in errors if "ex-09-constant-time" in e]
        self.assertEqual(ex09_errors, [])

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

    def test_level09_crypto_pqc_in_target_dirs(self) -> None:
        self.assertIn("examples/level-09-crypto-pqc/src", _CANONICAL_ED25519_TARGET_DIRS)

    def test_real_repo_passes_canonical_ed25519_guardrails(self) -> None:
        errors: list[str] = []
        verify_canonical_ed25519_key_guardrails(REPO_ROOT, errors)
        self.assertEqual(errors, [])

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

    def test_real_repo_has_zero_false_positives(self) -> None:
        errors: list[str] = []
        verify_level09_structural_anti_spoilers(REPO_ROOT, errors)
        self.assertEqual(errors, [])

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
            "```rust\n"
            "// ❌ documented Near-Miss block starts with marker on first line\n"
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

    def test_real_repo_level09_lessons_pass_all_semantic_guards(self) -> None:
        l9_dir = REPO_ROOT / "level-09-networking-crypto-and-pqc"
        errors: list[str] = []
        for md_path in sorted(l9_dir.glob("*.md")):
            verify_level09_security_helper_and_vm_invariants(
                md_path, md_path.read_text(encoding="utf-8"), REPO_ROOT, errors
            )
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
