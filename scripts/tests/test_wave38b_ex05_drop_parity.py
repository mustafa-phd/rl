"""Unit tests for Wave 38B `ex-05-web-db` RAII `Drop` guard parity checks."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks.exercise_security_parity import verify_exercise_security_parity

_REPO_ROOT = _SCRIPTS_DIR.parent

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
    def test_real_repo_passes_ex05_raii_drop_parity(self) -> None:
        errors: list[str] = []
        verify_exercise_security_parity(_REPO_ROOT, errors, scoped_crates={"ex-05-web-db"})
        self.assertEqual(errors, [])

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


if __name__ == "__main__":
    unittest.main()
