#!/usr/bin/env python3
"""Fast-tier unit tests for L5/L6 exercise hardening parity and starter Arabic `todo!()` parity."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.exercise_checks import verify_starter_arabic_parity  # noqa: E402
from verifier.security_checks.exercise_security_parity import (  # noqa: E402
    _verify_l5_l6_hardening_parity,
)


def _write(root: pathlib.Path, rel: str, content: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class TestL5L6ExerciseHardeningParity(unittest.TestCase):
    """Verify `_verify_l5_l6_hardening_parity` catches regressions and accepts hardened stores."""

    def _seed_compliant_tree(self, root: pathlib.Path) -> None:
        _write(
            root,
            "exercises/ex-06-web-security/src/auth_access.rs",
            (
                "use zeroize::{Zeroize, ZeroizeOnDrop};\n"
                "pub struct Secret<T: Zeroize>(T);\n"
                "impl<T: Zeroize> Drop for Secret<T> { fn drop(&mut self) { self.0.zeroize(); } }\n"
                "impl<T: Zeroize> ZeroizeOnDrop for Secret<T> {}\n"
            ),
        )
        _write(
            root,
            "exercises/ex-06-web-security/src/modern_auth/webauthn_totp.rs",
            (
                "use ttl_store::MonotonicKeyedTtlStore;\n"
                "use zeroize::ZeroizeOnDrop;\n"
                "#[derive(ZeroizeOnDrop)]\n"
                "pub struct TotpReplayGuard { store: MonotonicKeyedTtlStore<D, u64> }\n"
            ),
        )
        _write(
            root,
            "exercises/ex-05-web-db/src/web_forms.rs",
            (
                "use ttl_store::MonotonicKeyedTtlStore;\n"
                "use zeroize::ZeroizeOnDrop;\n"
                "pub enum SessionStoreError { ClockOverflow }\n"
                "#[derive(ZeroizeOnDrop)]\n"
                "pub struct ServerSessionStore { sessions: MonotonicKeyedTtlStore<D, u64> }\n"
            ),
        )
        _write(
            root,
            "exercises/ex-05-web-db/src/auth_tokens.rs",
            (
                "use ttl_store::MonotonicKeyedTtlStore;\n"
                "use zeroize::ZeroizeOnDrop;\n"
                "pub enum RotationError { ClockOverflow }\n"
                "#[derive(ZeroizeOnDrop)]\n"
                "pub struct RefreshTokenStore { records: MonotonicKeyedTtlStore<D, u64> }\n"
                "#[derive(ZeroizeOnDrop)]\n"
                "pub struct JtiRevocationStore { revoked: MonotonicKeyedTtlStore<D, ()> }\n"
            ),
        )

    def test_compliant_l5_l6_exercises_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._seed_compliant_tree(root)
            errors: list[str] = []
            _verify_l5_l6_hardening_parity(root, errors, None)
            self.assertEqual(errors, [])

    def test_rejects_unhardened_secret_totp_and_l5_stores(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "exercises/ex-06-web-security/src/auth_access.rs",
                "pub struct Secret<T>(T);\n",
            )
            _write(
                root,
                "exercises/ex-06-web-security/src/modern_auth/webauthn_totp.rs",
                "pub struct TotpReplayGuard { high_water: HashMap<u64, u64> }\n",
            )
            _write(
                root,
                "exercises/ex-05-web-db/src/web_forms.rs",
                (
                    "pub struct ServerSessionStore { sessions: HashMap<String, u64> }\n"
                    "fn f(now_unix: u64, ttl_secs: u64) -> u64 { now_unix.saturating_add(ttl_secs) }\n"
                ),
            )
            _write(
                root,
                "exercises/ex-05-web-db/src/auth_tokens.rs",
                (
                    "pub struct RefreshTokenStore { records: HashMap<String, RefreshRecord> }\n"
                    "pub struct JtiRevocationStore { revoked: HashMap<String, u64> }\n"
                ),
            )
            errors: list[str] = []
            _verify_l5_l6_hardening_parity(root, errors, None)
            joined = "\n".join(errors)
            self.assertEqual(len(errors), 4, f"expected 4 hardening errors, got: {errors}")
            self.assertIn("Secret<T: Zeroize>", joined)
            self.assertIn("TotpReplayGuard", joined)
            self.assertIn("ServerSessionStore", joined)
            self.assertIn("RefreshTokenStore/JtiRevocationStore", joined)


class TestStarterArabicParity(unittest.TestCase):
    """Verify `verify_starter_arabic_parity` enforces Arabic `todo!()` messages in starters."""

    def test_accepts_arabic_stubs_and_ignores_tests_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "exercises/ex-05-web-db/src/demo.rs",
                (
                    "// todo!(\"english comment is ignored\")\n"
                    "pub fn work() {\n"
                    "    todo!(\"نفّذ الدالة المطلوبة هنا\")\n"
                    "}\n"
                    "#[cfg(test)]\n"
                    "mod tests {\n"
                    "    fn helper() { todo!(\"english test helper\") }\n"
                    "}\n"
                ),
            )
            _write(
                root,
                "exercises/ex-05-web-db/src/demo_tests.rs",
                "fn helper() { todo!(\"english in dedicated test file\") }\n",
            )
            _write(
                root,
                "capstones/mini-cms/src/demo.rs",
                "pub fn stage() { todo!(\"المرحلة 1: أكمل التنفيذ\") }\n",
            )
            errors: list[str] = []
            verify_starter_arabic_parity(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_english_only_and_empty_todo_stubs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "exercises/ex-05-web-db/src/demo.rs",
                "pub fn a() { todo!(\"implement parse_foo\") }\n"
                "pub fn b() { todo!() }\n",
            )
            _write(
                root,
                "capstones/mini-cms/src/stage.rs",
                "pub fn c() { todo!(\"Stage 2: verify session\") }\n",
            )
            errors: list[str] = []
            verify_starter_arabic_parity(root, errors)
            self.assertEqual(len(errors), 3, f"expected 3 arabic parity errors, got: {errors}")
            joined = "\n".join(errors)
            self.assertIn("exercises/ex-05-web-db/src/demo.rs:1:", joined)
            self.assertIn("exercises/ex-05-web-db/src/demo.rs:2:", joined)
            self.assertIn("capstones/mini-cms/src/stage.rs:1:", joined)


if __name__ == "__main__":
    unittest.main()
