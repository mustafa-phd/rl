"""Consolidated security_checks verifier tests (test_security_checks_38.py).

Consolidated from: test_wave48_external_security_snippets.py, test_wave38b_ex05_drop_parity.py, test_wave42_raii_affine_parity.py, test_wave46_level09_guards.py
"""

from __future__ import annotations

import pathlib
import tempfile
import unittest
import sys

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
_REPO_ROOT = REPO_ROOT
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks.level11_regression_guards import (
    verify_level11_05_slsa_ed25519_dsse_pae_guard,
)
from verifier.security_checks.level11_security_guards import (
    verify_reversible_vault_xor_and_slsa_gate_guard,
)
from verifier.security_checks.exercise_security_parity import verify_exercise_security_parity
from verifier.markdown_checks import commonmark_spacing, snippet_harness_coverage
from verifier.security_checks import primitive_facade_guard


class Wave48ExternalSecuritySnippetsTests(unittest.TestCase):
    def test_ast_guard_rejects_unlinked_payload_pae(self) -> None:
        bad = """
fn verify_and_decode<'a>(
    verifying_key: &VerifyingKey,
    payload: &'a [u8],
    pae: &[u8],
    signature: &Signature,
) -> Result<&'a str, ProvenanceError> {
    verifying_key.verify_strict(pae, signature).map_err(|_| ProvenanceError::InvalidSignature)?;
    std::str::from_utf8(payload).map_err(|_| ProvenanceError::InvalidUtf8)
}
"""
        errors: list[str] = []
        verify_reversible_vault_xor_and_slsa_gate_guard(bad, "synthetic.md:1", errors)
        self.assertTrue(
            any("slsa-unlinked-pae" in e for e in errors),
            f"expected slsa-unlinked-pae error, got {errors}",
        )

    def test_ast_guard_rejects_le_unframed_dsse_encoder(self) -> None:
        bad = """
fn encode_canonical_fields(fields: &[&str]) -> Vec<u8> {
    let mut out = (fields.len() as u64).to_le_bytes().to_vec();
    for field in fields {
        out.extend_from_slice(&(field.len() as u64).to_le_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out
}
"""
        errors: list[str] = []
        verify_reversible_vault_xor_and_slsa_gate_guard(bad, "synthetic.md:1", errors)
        self.assertTrue(
            any("dsse-encoder-framing" in e for e in errors),
            f"expected dsse-encoder-framing error, got {errors}",
        )

    def test_ast_guard_rejects_generic_signing_key_hardcoded_alg(self) -> None:
        bad = """
struct HsmSigningKey<S>(S);
impl<S: Signer + Clone + 'static> SigningKey for HsmSigningKey<S> {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&self.0.scheme()).then(|| Box::new(self.0.clone()) as Box<dyn Signer>)
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}
"""
        errors: list[str] = []
        verify_reversible_vault_xor_and_slsa_gate_guard(bad, "synthetic.md:1", errors)
        self.assertTrue(
            any("generic-signing-key-alg" in e for e in errors),
            f"expected generic-signing-key-alg error, got {errors}",
        )

    def test_ast_guard_rejects_split_clock_jsonwebtoken(self) -> None:
        bad = """
pub fn verify_eddsa_jwt(token: &str, ed_der_key: &[u8], now_unix: u64) -> Result<Claims, Error> {
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.validate_nbf = true;
    let token_data = jsonwebtoken::decode::<Claims>(token, &DecodingKey::from_ed_der(ed_der_key), &validation)?;
    if token_data.claims.iat > now_unix {
        return Err(Error::from(ErrorKind::InvalidToken));
    }
    Ok(token_data.claims)
}
"""
        errors: list[str] = []
        verify_reversible_vault_xor_and_slsa_gate_guard(bad, "synthetic.md:1", errors)
        self.assertTrue(
            any("jwt-split-clock" in e for e in errors),
            f"expected jwt-split-clock error, got {errors}",
        )

    def test_markdown_guard_rejects_per_block_le_and_jwt_crit_prose_in_tempdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_path = root / "level-09-networking-crypto-and-pqc" / "sample.md"
            md_path.parent.mkdir(parents=True, exist_ok=True)
            content = (
                "تتحقّق `verify_eddsa_jwt` من التوقيع أولًا ثم ترفض أي ترويسة `crit` غير مدعومة.\n\n"
                "```rust\n"
                "fn encode_canonical_fields(fields: &[&str]) -> Vec<u8> {\n"
                "    (fields.len() as u64).to_le_bytes().to_vec()\n"
                "}\n"
                "```\n"
            )
            md_path.write_text(content, encoding="utf-8")
            errors: list[str] = []
            verify_level11_05_slsa_ed25519_dsse_pae_guard(
                md_path,
                content,
                root,
                errors,
                rel_posix="level-09-networking-crypto-and-pqc/sample.md",
            )
            self.assertTrue(
                any("to_le_bytes()" in e for e in errors),
                f"expected per-block to_le_bytes error, got {errors}",
            )
            self.assertTrue(
                any('DSSEv1' in e for e in errors),
                f"expected per-block DSSEv1 error, got {errors}",
            )
            self.assertTrue(
                any("jwt-crit-prose" in e for e in errors),
                f"expected jwt-crit-prose error, got {errors}",
            )

    def test_markdown_guard_accepts_clean_fixed_snippets_in_tempdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_path = root / "level-09-networking-crypto-and-pqc" / "clean.md"
            md_path.parent.mkdir(parents=True, exist_ok=True)
            content = (
                "تقيّم `verify_eddsa_jwt` بوابات الزمن مقابل `now_unix`، بينما يفرض `token-primitives` رفض `crit`.\n\n"
                "```rust\n"
                "fn encode_canonical_fields(fields: &[&str]) -> Vec<u8> {\n"
                "    let mut pae = b\"DSSEv1 \".to_vec();\n"
                "    pae.extend_from_slice(&(fields.len() as u64).to_be_bytes());\n"
                "    pae\n"
                "}\n"
                "```\n"
            )
            md_path.write_text(content, encoding="utf-8")
            errors: list[str] = []
            verify_level11_05_slsa_ed25519_dsse_pae_guard(
                md_path,
                content,
                root,
                errors,
                rel_posix="level-09-networking-crypto-and-pqc/clean.md",
            )
            self.assertEqual(errors, [])

_BASE_EX05_LIB = (
    'pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];\n'
    "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n"
    "let _ = JwksResolveError::UnsupportedAlgorithm;\n"
    'let _ = cache.resolve_and_pin_alg("unknown-attacker", "HS256", 0, || None);\n'
    'let _ = (" none ", JwtHeaderError::AlgNoneRejected);\n'
    "let _ = (policy.max_token_age_secs, OidcError::MissingAuthorizedParty, "
    "OidcError::InvalidAuthorizedParty, OidcError::ExcessiveLeeway, "
    "OidcError::InvalidTimeWindow, OidcError::InvalidIssuedAt, "
    "OidcError::TokenLifetimeExceeded, iat: None);\n"
)

_VALID_IDEMPOTENCY = (
    "pub struct IdempotencyStore;\n"
    "pub struct IdempotencyLease<'a>(&'a IdempotencyStore);\n"
    "impl IdempotencyLease<'_> {\n"
    "    pub fn complete(self) {}\n"
    "    pub fn abort(self) {}\n"
    "}\n"
    "impl Drop for IdempotencyLease<'_> { fn drop(&mut self) {} }\n"
)

_VALID_SQL_POOL = (
    "pub struct Pool;\n"
    "pub struct PoolGuard<'a>(&'a Pool);\n"
    "impl Pool { pub fn acquire(&self) -> PoolGuard<'_> { PoolGuard(self) } }\n"
    "impl Drop for PoolGuard<'_> { fn drop(&mut self) {} }\n"
)

_VALID_DB_TX = (
    "pub struct LockCoordinator;\n"
    "pub struct LockGuard<'a>(&'a LockCoordinator);\n"
    "impl LockCoordinator { pub fn begin(&self) -> LockGuard<'_> { LockGuard(self) } }\n"
    "impl Drop for LockGuard<'_> { fn drop(&mut self) {} }\n"
)

def _write_synthetic_ex05(
    root: pathlib.Path,
    *,
    idempotency: str = _VALID_IDEMPOTENCY,
    sql_pool: str = _VALID_SQL_POOL,
    db_tx: str = _VALID_DB_TX,
) -> None:
    ex05_src = root / "exercises" / "ex-05-web-db" / "src"
    (ex05_src / "rest_patterns").mkdir(parents=True, exist_ok=True)
    (ex05_src / "lib.rs").write_text(_BASE_EX05_LIB, encoding="utf-8")
    (ex05_src / "rest_patterns" / "idempotency.rs").write_text(idempotency, encoding="utf-8")
    (ex05_src / "sql_pool.rs").write_text(sql_pool, encoding="utf-8")
    (ex05_src / "db_tx.rs").write_text(db_tx, encoding="utf-8")

class Wave38BEx05DropParityTests(unittest.TestCase):

    def test_synthetic_valid_drop_guards_and_lease_abort_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_synthetic_ex05(root)
            errors: list[str] = []
            verify_exercise_security_parity(root, errors, scoped_crates={"ex-05-web-db"})
            self.assertEqual(errors, [])

    def test_missing_or_commented_drop_impls_are_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_synthetic_ex05(
                root,
                idempotency="pub struct IdempotencyStore;\npub struct IdempotencyLease<'a>(&'a IdempotencyStore);\n",
                sql_pool="pub struct Pool;\npub struct PoolGuard<'a>(&'a Pool);\n// impl Drop for PoolGuard<'_> {}\n",
                db_tx="pub struct LockCoordinator;\npub struct LockGuard<'a>(&'a LockCoordinator);\n",
            )
            errors: list[str] = []
            verify_exercise_security_parity(root, errors, scoped_crates={"ex-05-web-db"})
            self.assertTrue(any("IdempotencyLease" in e and "Drop" in e for e in errors), errors)
            self.assertTrue(any("PoolGuard" in e and "Drop" in e for e in errors), errors)
            self.assertTrue(any("LockGuard" in e and "Drop" in e for e in errors), errors)

    def test_reintroduced_manual_release_and_store_abort_are_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_synthetic_ex05(
                root,
                idempotency=_VALID_IDEMPOTENCY + "impl IdempotencyStore { pub fn abort(&mut self) {} }\n",
                sql_pool=_VALID_SQL_POOL + "impl Pool { pub fn release(&mut self) {} }\n",
                db_tx=_VALID_DB_TX + "impl LockCoordinator { pub fn release(&mut self, _id: u64) {} }\n",
            )
            errors: list[str] = []
            verify_exercise_security_parity(root, errors, scoped_crates={"ex-05-web-db"})
            self.assertTrue(any("IdempotencyStore::abort" in e for e in errors), errors)
            self.assertTrue(any("Pool::release" in e for e in errors), errors)
            self.assertTrue(any("LockCoordinator::release" in e for e in errors), errors)

    def test_ex05_web_forms_format_set_cookie_parity_rejects_plain_string(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_synthetic_ex05(root)
            ex05_src = root / "exercises" / "ex-05-web-db" / "src"
            (ex05_src / "web_forms.rs").write_text(
                "pub struct SessionCookiePolicy;\n"
                "impl SessionCookiePolicy {\n"
                "    pub fn format_set_cookie(&self, _id: &str) -> String { todo!() }\n"
                "}\n",
                encoding="utf-8",
            )
            (ex05_src / "web_forms_tests.rs").write_text(
                "#[test] fn t() { let _ = \"ok\"; }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_exercise_security_parity(root, errors, scoped_crates={"ex-05-web-db"})
            self.assertTrue(
                any("format_set_cookie" in e and "Result<SecretString" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("injection rejection vector" in e for e in errors),
                errors,
            )

            # Valid signature + injection test vectors pass cleanly.
            (ex05_src / "web_forms.rs").write_text(
                "pub struct SessionCookiePolicy;\n"
                "impl SessionCookiePolicy {\n"
                "    pub fn format_set_cookie(&self, _id: &str) -> Result<SecretString, SessionStoreError> { todo!() }\n"
                "}\n",
                encoding="utf-8",
            )
            (ex05_src / "web_forms_tests.rs").write_text(
                "#[test] fn t() { let _ = [\"a\\r\\nb\", \"a\\0b\", \"a;b\"]; }\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_exercise_security_parity(root, ok_errors, scoped_crates={"ex-05-web-db"})
            self.assertEqual(ok_errors, [])

_VALID_MULTIPART = (
    "use std::num::NonZeroU16;\n"
    "pub struct S3BucketStore;\n"
    "pub struct MultipartUploadGuard<'a>(&'a mut S3BucketStore);\n"
    "impl S3BucketStore {\n"
    "    pub fn begin_multipart(&mut self, _key: &str) -> Result<MultipartUploadGuard<'_>, ()> { Ok(MultipartUploadGuard(self)) }\n"
    "}\n"
    "impl MultipartUploadGuard<'_> {\n"
    "    pub fn upload_part(&mut self, _part_number: NonZeroU16, _bytes: Vec<u8>) -> Result<(), ()> { Ok(()) }\n"
    "    pub fn complete(self) -> Result<(), ()> { Ok(()) }\n"
    "}\n"
    "impl Drop for MultipartUploadGuard<'_> { fn drop(&mut self) {} }\n"
)

_VALID_CLOUD_PRIMITIVES = (
    "pub struct QueueMessage { pub id: u64 }\n"
    "#[derive(Debug, PartialEq, Eq)]\n"
    "pub struct QueueLease { msg_id: u64, lease_token: u64 }\n"
    "pub struct EdgeQueue;\n"
    "impl EdgeQueue {\n"
    "    pub fn ack(&mut self, _lease: QueueLease, _now: u64) -> Result<(), ()> { Ok(()) }\n"
    "    pub fn nack(&mut self, _lease: QueueLease, _now: u64) -> Result<bool, ()> { Ok(false) }\n"
    "}\n"
)

_VALID_DURABLE_QUEUE = (
    "#[derive(Debug, PartialEq, Eq)]\n"
    "pub struct FencedLease { job_id: u64, token: u64 }\n"
    "pub struct FencedLeaseTracker;\n"
    "impl FencedLeaseTracker {\n"
    "    pub fn claim_lease(&mut self, _job_id: u64) -> Option<FencedLease> { None }\n"
    "    pub fn ack_lease(&mut self, _lease: FencedLease) -> Result<(), ()> { Ok(()) }\n"
    "}\n"
)

def _write_synthetic(
    root: pathlib.Path,
    *,
    multipart: str = _VALID_MULTIPART,
    cloud_primitives: str = _VALID_CLOUD_PRIMITIVES,
    durable_queue: str = _VALID_DURABLE_QUEUE,
) -> None:
    l20_src = root / "examples" / "level-20-network-edge" / "src"
    (l20_src / "cloud_primitives").mkdir(parents=True, exist_ok=True)
    (l20_src / "cloud_primitives" / "multipart.rs").write_text(multipart, encoding="utf-8")
    (l20_src / "cloud_primitives.rs").write_text(cloud_primitives, encoding="utf-8")
    ex04_src = root / "exercises" / "ex-04-atomics" / "src"
    ex04_src.mkdir(parents=True, exist_ok=True)
    (ex04_src / "durable_queue.rs").write_text(durable_queue, encoding="utf-8")

class Wave42RaiiAffineParityTests(unittest.TestCase):

    def test_synthetic_valid_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_synthetic(root)
            errors: list[str] = []
            verify_exercise_security_parity(
                root,
                errors,
                scoped_crates={"level-20-network-edge", "ex-04-atomics"},
            )
            self.assertEqual(errors, [])

    def test_multipart_regressions_are_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_synthetic(
                root,
                multipart=(
                    "pub struct S3BucketStore;\n"
                    "pub struct MultipartUploadGuard<'a>(&'a mut S3BucketStore);\n"
                    "impl S3BucketStore {\n"
                    "    pub fn begin_multipart(&mut self, _key: &str) -> Result<u64, ()> { Ok(1) }\n"
                    "    pub fn upload_part(&mut self, _id: u64, _part: u16, _b: Vec<u8>) -> Result<(), ()> { Ok(()) }\n"
                    "    pub fn complete_multipart(&mut self, _id: u64) -> Result<(), ()> { Ok(()) }\n"
                    "}\n"
                ),
            )
            errors: list[str] = []
            verify_exercise_security_parity(root, errors, scoped_crates={"level-20-network-edge"})
            self.assertTrue(any("Drop" in e for e in errors), errors)
            self.assertTrue(any("begin_multipart" in e for e in errors), errors)
            self.assertTrue(any("NonZeroU16" in e for e in errors), errors)
            self.assertTrue(any("S3BucketStore::complete_multipart" in e for e in errors), errors)

    def test_affine_queue_and_fenced_lease_regressions_are_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_synthetic(
                root,
                cloud_primitives=(
                    "pub struct QueueMessage { pub id: u64, pub lease_token: u64 }\n"
                    "#[derive(Copy, Clone)]\n"
                    "pub struct QueueLease { msg_id: u64, lease_token: u64 }\n"
                    "pub struct EdgeQueue;\n"
                    "impl EdgeQueue {\n"
                    "    pub fn ack(&mut self, _id: u64, _tok: u64, _now: u64) -> Result<(), ()> { Ok(()) }\n"
                    "    pub fn nack(&mut self, _id: u64, _tok: u64, _now: u64) -> Result<bool, ()> { Ok(false) }\n"
                    "}\n"
                ),
                durable_queue=(
                    "#[derive(Clone)]\n"
                    "pub struct FencedLease { job_id: u64, token: u64 }\n"
                    "pub struct FencedLeaseTracker;\n"
                    "impl FencedLeaseTracker {\n"
                    "    pub fn claim_lease(&mut self, _job_id: u64) -> Option<u64> { None }\n"
                    "    pub fn ack_lease(&mut self, _job_id: u64, _tok: u64) -> Result<(), ()> { Ok(()) }\n"
                    "}\n"
                ),
            )
            errors: list[str] = []
            verify_exercise_security_parity(
                root,
                errors,
                scoped_crates={"level-20-network-edge", "ex-04-atomics"},
            )
            self.assertTrue(any("pub lease_token" in e for e in errors), errors)
            self.assertTrue(any("QueueLease" in e and "Copy" in e for e in errors), errors)
            self.assertTrue(any("EdgeQueue::ack" in e for e in errors), errors)
            self.assertTrue(any("FencedLease" in e and "Copy" in e for e in errors), errors)
            self.assertTrue(any("claim_lease" in e for e in errors), errors)
            self.assertTrue(any("ack_lease" in e for e in errors), errors)

def _all_required_reexports_block(prefix: str = "pub use") -> str:
    syms = ",\n    ".join(primitive_facade_guard._REQUIRED_LEVEL09_TOKEN_REEXPORTS)
    return f"{prefix} token_primitives::{{\n    {syms},\n}};\n"

def _write_file(root: pathlib.Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")

class TestWave46Level09Guards(unittest.TestCase):
    def test_primitive_facade_guard_requires_actual_pub_use_declarations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # 1) Valid pub use token_primitives::{...} passes.
            _write_file(
                root,
                "examples/level-09-crypto-pqc/src/tokens.rs",
                _all_required_reexports_block("pub use"),
            )
            errors: list[str] = []
            primitive_facade_guard.verify_primitive_facade_guard(root, errors)
            self.assertEqual(errors, [])

            # 2) Private `use token_primitives::{...}` must be rejected.
            _write_file(
                root,
                "examples/level-09-crypto-pqc/src/tokens.rs",
                _all_required_reexports_block("use"),
            )
            errors = []
            primitive_facade_guard.verify_primitive_facade_guard(root, errors)
            self.assertTrue(
                any("pub use token_primitives::" in e for e in errors),
                f"expected private `use` rejection, got: {errors}",
            )

            # 3) Comment-only mentions must be rejected.
            comment_only = "\n".join(
                f"// {sym}" for sym in primitive_facade_guard._REQUIRED_LEVEL09_TOKEN_REEXPORTS
            )
            _write_file(root, "examples/level-09-crypto-pqc/src/tokens.rs", comment_only + "\n")
            errors = []
            primitive_facade_guard.verify_primitive_facade_guard(root, errors)
            self.assertTrue(
                any("JwtHeaderRef" in e and "HttpsUrl" in e for e in errors),
                f"expected comment-only rejection, got: {errors}",
            )

            # 4) Missing one of the 6 newly required symbols must fail.
            without_https_url = [
                s
                for s in primitive_facade_guard._REQUIRED_LEVEL09_TOKEN_REEXPORTS
                if s != "HttpsUrl"
            ]
            _write_file(
                root,
                "examples/level-09-crypto-pqc/src/tokens.rs",
                "pub use token_primitives::{" + ", ".join(without_https_url) + "};\n",
            )
            errors = []
            primitive_facade_guard.verify_primitive_facade_guard(root, errors)
            self.assertTrue(
                any("HttpsUrl" in e for e in errors),
                f"expected missing HttpsUrl error, got: {errors}",
            )

    def test_eddsa_signature_first_anti_regression_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # Signature-first ordering passes.
            _write_file(
                root,
                "examples/token-primitives/src/jwt/eddsa.rs",
                """
pub fn verify_jwt_eddsa() {
    let parts = split_jwt_parts()?;
    verify_eddsa_signature_only(parts, key)?;
    let _header = ValidatedJwtHeader::validate_eddsa(parts.header_b64, policy)?;
}
""",
            )
            errors: list[str] = []
            primitive_facade_guard.verify_primitive_facade_guard(root, errors)
            self.assertEqual(errors, [])

            # Header-before-signature ordering fails.
            _write_file(
                root,
                "examples/token-primitives/src/jwt/eddsa.rs",
                """
pub fn verify_jwt_eddsa() {
    let parts = split_jwt_parts()?;
    let _header = ValidatedJwtHeader::validate_eddsa(parts.header_b64, policy)?;
    verify_eddsa_signature_only(parts, key)?;
}
""",
            )
            errors = []
            primitive_facade_guard.verify_primitive_facade_guard(root, errors)
            self.assertTrue(
                any("verify_eddsa_signature_only" in e for e in errors),
                f"expected signature-first error, got: {errors}",
            )

    def test_commonmark_spacing_removed_lesson_9_2_legacy_budget(self) -> None:
        lesson_9_2 = "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md"
        self.assertNotIn(lesson_9_2, commonmark_spacing._LEGACY_MD022_MD031_BUDGET)

    def test_level09_snippet_coverage_floors_raised(self) -> None:
        self.assertGreaterEqual(
            snippet_harness_coverage.MIN_TRACK_BLOCK_COVERAGE_RATIO["level-09"], 0.70
        )
        self.assertGreaterEqual(
            snippet_harness_coverage.MIN_LESSON_BLOCK_COVERAGE_RATIO["level-09"], 0.40
        )


if __name__ == "__main__":
    unittest.main()
