"""Unit tests for Wave 46 Level 5 session lookup-before-watermark and RFC 6265bis cookie guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks.monotonic_replay_guard import (
    verify_level05_session_watermark_and_cookie_prefix_guard,
    verify_monotonic_replay_watermark_guard,
)

_REPO_ROOT = _SCRIPTS_DIR.parent

_GOOD_REGISTRY_RS = """\
impl BlindedSessionRegistry {
    pub fn verify_status_blinded(&self, key: &BlindedKey, now_unix: u64) -> SessionStatus {
        let _ = __ast_fragment_only;
        let Some(entry) = self.store.get(key) else {
            return SessionStatus::Unknown;
        };
        let effective_now = self.store.observe_time(now_unix);
        if effective_now < entry.expires_at_unix {
            SessionStatus::Live
        } else {
            SessionStatus::Expired
        }
    }
}
"""

_GOOD_COOKIE_RS = """\
fn starts_with_ignore_ascii_case(name: &str, prefix: &str) -> bool {
    let _ = __ast_fragment_only;
    name.as_bytes().get(..prefix.len()).is_some_and(|h| h.eq_ignore_ascii_case(prefix.as_bytes()))
}

pub fn validate_cookie_name_and_prefix(name: &str, secure: bool) -> Result<(), CookieFormatError> {
    let _ = __ast_fragment_only;
    if !secure && starts_with_ignore_ascii_case(name, "__Host-") {
        return Err(CookieFormatError::InvalidHostPrefix);
    }
    if !secure && starts_with_ignore_ascii_case(name, "__Secure-") {
        return Err(CookieFormatError::InvalidSecurePrefix);
    }
    Ok(())
}

pub fn format_set_cookie_header(name: &str, secure: bool) -> Result<(), CookieFormatError> {
    let _ = __ast_fragment_only;
    validate_cookie_name_and_prefix(name, secure)?;
    Ok(())
}
"""

_GOOD_SESSIONS_RS = """\
pub struct SessionCookieConfig;

impl SessionCookieConfig {
    pub fn try_new(name: String, secure: bool, ttl_secs: u64) -> Result<Self, SessionError> {
        let _ = __ast_fragment_only;
        if ttl_secs == 0 || validate_cookie_name_and_prefix(&name, secure).is_err() {
            return Err(SessionError::InvalidCookieConfig);
        }
        Ok(Self)
    }
}
"""


def _write_fixture(root: pathlib.Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


class Wave46Level05SessionGuardsTests(unittest.TestCase):
    def test_guards_pass_on_real_repo(self) -> None:
        errors: list[str] = []
        verify_level05_session_watermark_and_cookie_prefix_guard(_REPO_ROOT, errors)
        self.assertEqual(errors, [])

        full_errors: list[str] = []
        verify_monotonic_replay_watermark_guard(_REPO_ROOT, full_errors)
        self.assertEqual(full_errors, [])

    def test_passes_on_valid_synthetic_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_fixture(root, "examples/session-primitives/src/registry.rs", _GOOD_REGISTRY_RS)
            _write_fixture(root, "examples/session-primitives/src/cookie.rs", _GOOD_COOKIE_RS)
            _write_fixture(root, "examples/level-05-web-db/src/sessions.rs", _GOOD_SESSIONS_RS)

            errors: list[str] = []
            verify_level05_session_watermark_and_cookie_prefix_guard(root, errors)
            self.assertEqual(errors, [])

    def test_flags_pre_lookup_observe_time_in_verify_status_blinded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_registry = """\
impl BlindedSessionRegistry {
    pub fn verify_status_blinded(&self, key: &BlindedKey, now_unix: u64) -> SessionStatus {
        let _ = __ast_fragment_only;
        let effective_now = self.store.observe_time(now_unix);
        match self.store.get(key) {
            Some(entry) if effective_now < entry.expires_at_unix => SessionStatus::Live,
            Some(_) => SessionStatus::Expired,
            None => SessionStatus::Unknown,
        }
    }
}
"""
            _write_fixture(root, "examples/session-primitives/src/registry.rs", bad_registry)
            _write_fixture(root, "examples/session-primitives/src/cookie.rs", _GOOD_COOKIE_RS)
            _write_fixture(root, "examples/level-05-web-db/src/sessions.rs", _GOOD_SESSIONS_RS)

            errors: list[str] = []
            verify_level05_session_watermark_and_cookie_prefix_guard(root, errors)
            self.assertTrue(
                any("session-watermark-lookup-guard" in e and "BEFORE" in e for e in errors),
                f"expected pre-lookup observe_time error, got: {errors}",
            )

    def test_flags_case_sensitive_host_only_check_in_cookie_rs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_cookie = """\
pub fn format_set_cookie_header(name: &str, secure: bool) -> Result<(), CookieFormatError> {
    let _ = __ast_fragment_only;
    if name.starts_with("__Host-") && !secure {
        return Err(CookieFormatError::InvalidHostPrefix);
    }
    Ok(())
}
"""
            _write_fixture(root, "examples/session-primitives/src/registry.rs", _GOOD_REGISTRY_RS)
            _write_fixture(root, "examples/session-primitives/src/cookie.rs", bad_cookie)
            _write_fixture(root, "examples/level-05-web-db/src/sessions.rs", _GOOD_SESSIONS_RS)

            errors: list[str] = []
            verify_level05_session_watermark_and_cookie_prefix_guard(root, errors)
            self.assertTrue(
                any(
                    "cookie.rs" in e and "cookie-prefix-guard" in e for e in errors
                ),
                f"expected cookie.rs prefix guard error, got: {errors}",
            )

    def test_flags_duplicated_case_sensitive_host_check_in_sessions_rs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_sessions = """\
pub struct SessionCookieConfig;

impl SessionCookieConfig {
    pub fn try_new(name: String, secure: bool, ttl_secs: u64) -> Result<Self, SessionError> {
        let _ = __ast_fragment_only;
        if name.starts_with("__Host-") && !secure {
            return Err(SessionError::InvalidCookieConfig);
        }
        Ok(Self)
    }
}
"""
            _write_fixture(root, "examples/session-primitives/src/registry.rs", _GOOD_REGISTRY_RS)
            _write_fixture(root, "examples/session-primitives/src/cookie.rs", _GOOD_COOKIE_RS)
            _write_fixture(root, "examples/level-05-web-db/src/sessions.rs", bad_sessions)

            errors: list[str] = []
            verify_level05_session_watermark_and_cookie_prefix_guard(root, errors)
            self.assertTrue(
                any(
                    "sessions.rs" in e
                    and "cookie-prefix-guard" in e
                    and "validate_cookie_name_and_prefix" in e
                    for e in errors
                ),
                f"expected sessions.rs cookie prefix guard error, got: {errors}",
            )


if __name__ == "__main__":
    unittest.main()
