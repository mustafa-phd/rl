"""Unit tests for `verify_level06_crate_hygiene` (Wave 38c)."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks import verify_level06_crate_hygiene


class Level06CrateHygieneTests(unittest.TestCase):

    def test_rejects_plain_keyed_ttl_store_in_modern_auth_ttl_stores(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            modern_auth = root / "examples" / "level-06-web-security" / "src" / "modern_auth"
            modern_auth.mkdir(parents=True)

            (modern_auth / "recovery.rs").write_text(
                "pub struct RecoveryService {\n"
                "    used_tokens: KeyedTtlStore<RecoveryUsedTokenDomain, Zeroizing<()>>,\n"
                "}\n",
                encoding="utf-8",
            )
            (modern_auth / "webauthn.rs").write_text(
                "pub struct WebAuthnVerifier {\n"
                "    pending_challenges: KeyedTtlStore<WebAuthnChallengeDomain, PendingChallenge>,\n"
                "    credentials: KeyedTtlStore<WebAuthnCredentialDomain, StoredPasskey>,\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("recovery.rs:2" in e and "MonotonicKeyedTtlStore" in e for e in errors))
            self.assertTrue(any("webauthn.rs:2" in e and "MonotonicKeyedTtlStore" in e for e in errors))

    def test_allows_monotonic_stores_and_permanent_webauthn_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            modern_auth = root / "examples" / "level-06-web-security" / "src" / "modern_auth"
            modern_auth.mkdir(parents=True)

            (modern_auth / "remember_me.rs").write_text(
                "pub struct RememberMeStore {\n"
                "    records: MonotonicKeyedTtlStore<RememberMeSelectorDomain, RememberMeRecord>,\n"
                "}\n",
                encoding="utf-8",
            )
            (modern_auth / "webauthn.rs").write_text(
                "pub struct WebAuthnVerifier {\n"
                "    pending_challenges: MonotonicKeyedTtlStore<WebAuthnChallengeDomain, PendingChallenge>,\n"
                "    credentials: KeyedTtlStore<WebAuthnCredentialDomain, StoredPasskey>,\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_removed_jwt_validation_policy_strict_in_doctests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            eddsa = root / "examples" / "token-primitives" / "src" / "jwt" / "eddsa.rs"
            eddsa.parent.mkdir(parents=True)
            eddsa.write_text(
                "/// ```compile_fail,E0308\n"
                "/// let policy = JwtValidationPolicy::strict(\n"
                '///     "https://auth.example.internal",\n'
                '///     "billing-api",\n'
                "///     None, 1_750_000_100, 0, Some(300),\n"
                "/// );\n"
                "/// ```\n"
                "pub fn verify_jwt_eddsa() {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("eddsa.rs:2", errors[0])
            self.assertIn("JwtValidationPolicy::try_strict", errors[0])

    def test_allows_jwt_validation_policy_try_strict_in_doctests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            eddsa = root / "examples" / "token-primitives" / "src" / "jwt" / "eddsa.rs"
            eddsa.parent.mkdir(parents=True)
            eddsa.write_text(
                "/// ```compile_fail,E0308\n"
                "/// let policy = JwtValidationPolicy::try_strict(\n"
                '///     "https://auth.example.internal",\n'
                '///     "billing-api",\n'
                "///     None, 1_750_000_100, 0, 300,\n"
                "/// ).unwrap();\n"
                "/// ```\n"
                "pub fn verify_jwt_eddsa() {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_alias_ctor_same_line_webauthn_block_doc_attr_and_unconditional_zod(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            modern_auth = root / "examples" / "level-06-web-security" / "src" / "modern_auth"
            modern_auth.mkdir(parents=True)
            (modern_auth / "recovery.rs").write_text(
                "use ttl_store::keyed::KeyedTtlStore as PlainStore;\n"
                "pub fn mk() { let _ = KeyedTtlStore::new(10); }\n",
                encoding="utf-8",
            )
            (modern_auth / "webauthn.rs").write_text(
                "pub struct WebAuthnVerifier {\n"
                "    credentials: KeyedTtlStore<WebAuthnCredentialDomain, StoredPasskey>, pending: KeyedTtlStore<WebAuthnChallengeDomain, PendingChallenge>,\n"
                "}\n",
                encoding="utf-8",
            )
            eddsa = root / "examples" / "token-primitives" / "src" / "jwt" / "eddsa.rs"
            eddsa.parent.mkdir(parents=True)
            eddsa.write_text(
                "/*!\n"
                "let _ = JwtValidationPolicy::strict();\n"
                "*/\n"
                "/**\n"
                "let _ = JwtValidationPolicy::strict();\n"
                "*/\n"
                '#[doc = "let _ = JwtValidationPolicy::strict();"]\n'
                "pub fn verify_jwt_eddsa() {}\n",
                encoding="utf-8",
            )
            fp = root / "examples" / "idempotency-primitives" / "src" / "fingerprinted.rs"
            fp.parent.mkdir(parents=True)
            fp.write_text(
                "impl<D: KeyDomain, V> ZeroizeOnDrop for FingerprintedIdempotencyStore<D, V> {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertTrue(any("recovery.rs:1" in e for e in errors), errors)
            self.assertTrue(any("recovery.rs:2" in e for e in errors), errors)
            self.assertTrue(any("webauthn.rs:2" in e for e in errors), errors)
            self.assertTrue(any("eddsa.rs:2" in e for e in errors), errors)
            self.assertTrue(any("eddsa.rs:5" in e for e in errors), errors)
            self.assertTrue(any("eddsa.rs:7" in e for e in errors), errors)
            self.assertTrue(
                any("fingerprinted.rs:1" in e and "V: ZeroizeOnDrop" in e for e in errors),
                errors,
            )

    def test_rejects_nested_generic_bounds_non_store_assoc_where_and_alt_ctors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            modern_auth = root / "examples" / "level-06-web-security" / "src" / "modern_auth"
            modern_auth.mkdir(parents=True)
            (modern_auth / "oauth.rs").write_text(
                "pub fn mk() {\n"
                "    let _a = KeyedTtlStore::<OAuthDomain, String>::try_new(16, 60);\n"
                "    let _b = KeyedTtlStore::with_capacity(16);\n"
                "    let _c = KeyedTtlStore::default();\n"
                "}\n",
                encoding="utf-8",
            )
            (modern_auth / "webauthn.rs").write_text(
                "pub struct WebAuthnVerifier {\n"
                "    credentials: KeyedTtlStore<WebAuthnCredentialDomain, StoredPasskey>,\n"
                "}\n"
                "pub fn ok() {\n"
                "    let credentials: KeyedTtlStore::<WebAuthnCredentialDomain, StoredPasskey>::try_new(8, 60);\n"
                "    let bad = KeyedTtlStore::<OAuthDomain, String>::try_new(8, 60);\n"
                "}\n",
                encoding="utf-8",
            )
            cache = root / "examples" / "ttl-store" / "src" / "replay_cache.rs"
            cache.parent.mkdir(parents=True)
            cache.write_text(
                "struct ReplayCache<D, V>(std::marker::PhantomData<D>, V);\n"
                "impl<D: KeyDomain + std::borrow::Borrow<[u8]>, V> ZeroizeOnDrop for ReplayCache<D, V> {}\n"
                "struct AssocCache<D, V>(std::marker::PhantomData<D>, V);\n"
                "impl<D: KeyDomain, V: Holder> ZeroizeOnDrop for AssocCache<D, V> where V::Assoc: ZeroizeOnDrop {}\n"
                "struct GoodCache<D, V>(std::marker::PhantomData<D>, V);\n"
                "impl<D: KeyDomain + std::borrow::Borrow<[u8]>, V> ZeroizeOnDrop for GoodCache<D, V> where V: ZeroizeOnDrop {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertTrue(any("oauth.rs:2" in e for e in errors), errors)
            self.assertTrue(any("oauth.rs:3" in e for e in errors), errors)
            self.assertTrue(any("oauth.rs:4" in e for e in errors), errors)
            self.assertFalse(any("webauthn.rs:5" in e for e in errors), errors)
            self.assertTrue(any("webauthn.rs:6" in e for e in errors), errors)
            self.assertTrue(
                any("replay_cache.rs:2" in e and "ReplayCache" in e and "V: ZeroizeOnDrop" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("replay_cache.rs:4" in e and "AssocCache" in e and "V: ZeroizeOnDrop" in e for e in errors),
                errors,
            )
            self.assertFalse(any("GoodCache" in e for e in errors), errors)

    def test_fails_closed_when_modern_auth_dir_missing_in_full_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text('[workspace]\nmembers = []\n', encoding="utf-8")
            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertTrue(
                any("modern_auth" in e and "missing" in e for e in errors),
                errors,
            )

    def test_rejects_btreemap_btreeset_aliased_maps_and_non_decimal_u8_8_digests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex06_dir = root / "exercises" / "ex-06-web-security" / "src" / "modern_auth"
            ex06_dir.mkdir(parents=True)
            (ex06_dir / "session_oauth.rs").write_text(
                "use std::collections::{BTreeMap, HashMap as RawMap};\n"
                "type SessionStore<K, V> = RawMap<K, V>;\n"
                "pub struct S {\n"
                "    ordered: BTreeMap<String, u64>,\n"
                "    aliased: SessionStore<String, u64>,\n"
                "    digest_hex: [u8; 0x8],\n"
                "    digest_suffix: [u8; 8usize],\n"
                "    digest_bin: [u8; 0b1000],\n"
                "    digest_oct: [u8; 0o10],\n"
                "    digest_ok: [u8; 0x20],\n"
                "}\n",
                encoding="utf-8",
            )
            (ex06_dir / "scoped_token.rs").write_text(
                "use std::collections::BTreeSet;\n"
                "pub struct T { revoked: BTreeSet<String> }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertTrue(any("session_oauth.rs:4" in e and "BTreeMap" in e for e in errors), errors)
            self.assertTrue(any("session_oauth.rs:5" in e and "aliases" in e for e in errors), errors)
            for line_no in (6, 7, 8, 9):
                self.assertTrue(
                    any(f"session_oauth.rs:{line_no}" in e and "[u8; 8]" in e for e in errors),
                    f"missed weak digest at line {line_no}: {errors}",
                )
            self.assertFalse(any("session_oauth.rs:10" in e for e in errors), errors)
            self.assertTrue(any("scoped_token.rs:2" in e and "BTreeSet" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
