"""Unit tests for Wave 46 Level 6 exercise auth hygiene guards in `verify_level06_crate_hygiene`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks import verify_level06_crate_hygiene


class Wave46Level06ExerciseGuardsTests(unittest.TestCase):
    def test_current_repo_passes_level06_exercise_hygiene(self) -> None:
        repo_root = _SCRIPTS_DIR.parent
        errors: list[str] = []
        verify_level06_crate_hygiene(repo_root, errors)
        self.assertEqual(errors, [])

    def test_rejects_64bit_auth_digest_in_ex06_modern_auth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            modern_auth = root / "exercises" / "ex-06-web-security" / "src" / "modern_auth"
            modern_auth.mkdir(parents=True)
            (modern_auth / "session_oauth.rs").write_text(
                "pub(super) struct RememberMeRecord {\n"
                "    pub(super) user_id: u64,\n"
                "    pub(super) validator_hash: [u8; 8],\n"
                "}\n",
                encoding="utf-8",
            )
            (modern_auth.parent / "modern_auth.rs").write_text(
                "pub(super) fn lab_hash_validator(_v: &str) -> [u8; 8] { [0; 8] }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("session_oauth.rs:3" in e and "[u8; 8]" in e for e in errors), errors)
            self.assertTrue(any("modern_auth.rs:1" in e and "[u8; 8]" in e for e in errors), errors)

    def test_rejects_unbounded_hashmap_hashset_and_adhoc_zeroize_in_ex06(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            modern_auth = root / "exercises" / "ex-06-web-security" / "src" / "modern_auth"
            modern_auth.mkdir(parents=True)
            (modern_auth / "session_oauth.rs").write_text(
                "fn zeroize(_s: &mut String) {}\n"
                "pub struct RememberMeStore {\n"
                "    records: HashMap<String, RememberMeRecord>,\n"
                "}\n",
                encoding="utf-8",
            )
            (modern_auth / "scoped_token.rs").write_text(
                "pub struct RecoveryService {\n"
                "    used_tokens: HashSet<String>,\n"
                "    active_email_verifies: HashMap<u64, String>,\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertTrue(any("session_oauth.rs:1" in e and "fn zeroize" in e for e in errors), errors)
            self.assertTrue(any("session_oauth.rs:3" in e and "MonotonicKeyedTtlStore" in e for e in errors), errors)
            self.assertTrue(any("scoped_token.rs:2" in e and "MonotonicKeyedTtlStore" in e for e in errors), errors)
            self.assertTrue(any("scoped_token.rs:3" in e and "MonotonicKeyedTtlStore" in e for e in errors), errors)

    def test_allows_hardened_primitives_and_ignores_cfg_test_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            modern_auth = root / "exercises" / "ex-06-web-security" / "src" / "modern_auth"
            modern_auth.mkdir(parents=True)
            (modern_auth / "session_oauth.rs").write_text(
                "// Previously used [u8; 8] and HashMap<String, RememberMeRecord>\n"
                "pub struct RememberMeRecord {\n"
                "    pub(super) validator_hash: CtDigest32,\n"
                "}\n"
                "pub struct RememberMeStore {\n"
                "    records: MonotonicKeyedTtlStore<RememberMeSelectorDomain, RememberMeRecord>,\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn _helper() { let _m: HashMap<String, [u8; 8]> = HashMap::new(); }\n"
                "}\n",
                encoding="utf-8",
            )
            (modern_auth / "scoped_token.rs").write_text(
                "pub struct ScopedToken<S> { token_id: SecretString, _s: PhantomData<S> }\n"
                "pub struct RecoveryService {\n"
                "    used_tokens: MonotonicKeyedTtlStore<RecoveryUsedTokenDomain, Zeroizing<()>>,\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertEqual(errors, [])

    def test_fails_closed_when_ex06_hardened_files_missing_in_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "exercises").mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text('[workspace]\nmembers = []\n', encoding="utf-8")
            (root / "exercises" / "ex-06-web-security" / "src" / "modern_auth").mkdir(parents=True)

            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertTrue(any("session_oauth.rs" in e and "missing" in e for e in errors), errors)
            self.assertTrue(any("scoped_token.rs" in e and "missing" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
