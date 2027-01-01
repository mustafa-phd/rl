"""Consolidated security_checks verifier tests (test_security_checks_37.py).

Consolidated from: test_wave38c_affine_typestate.py, test_wave46_level05_session_guards.py, test_wave10a_level09_fuzz_and_security.py
"""

from __future__ import annotations

import pathlib
import sys
import unittest
import tempfile

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
_REPO_ROOT = REPO_ROOT
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.security_checks.auth_extractor_encapsulation import (  # noqa: E402
    verify_auth_extractor_encapsulation_guardrails,
)
from verifier.security_checks.typestate_compliance import (  # noqa: E402
    verify_rust_file_typestate_compliance,
)
from verifier.security_checks.monotonic_replay_guard import (
    verify_level05_session_watermark_and_cookie_prefix_guard,
    verify_monotonic_replay_watermark_guard,
)
import verify_course  # noqa: E402
from verifier.core import EX09_TOKEN_LIFETIME_VECTORS  # noqa: E402
from verifier.security_checks import (  # noqa: E402
    _CANONICAL_ENCODER_FILES,
    _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES,
    verify_canonical_encoder_no_panics,
    verify_exercise_security_parity,
)


_VIRTUAL_ROOT = pathlib.Path("/virtual-repo")

class TestWave38cAffineTypestateGuards(unittest.TestCase):
    def test_leased_job_rejects_derive_clone(self) -> None:
        code = """
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct LeasedJob {
            id: u64,
            lease_token: u64,
        }
        """
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _VIRTUAL_ROOT / "examples/level-04-tokio/src/durable_queue/types.rs",
            code,
            _VIRTUAL_ROOT,
            errors,
            rel_posix="examples/level-04-tokio/src/durable_queue/types.rs",
        )
        self.assertTrue(
            any("LeasedJob" in e and "Clone" in e for e in errors),
            f"expected Clone violation on LeasedJob, got: {errors}",
        )

    def test_leased_job_rejects_manual_clone_impl(self) -> None:
        code = """
        #[derive(Debug)]
        pub struct LeasedJob {
            id: u64,
        }
        impl Clone for LeasedJob {
            fn clone(&self) -> Self { Self { id: self.id } }
        }
        """
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _VIRTUAL_ROOT / "examples/level-04-tokio/src/durable_queue/types.rs",
            code,
            _VIRTUAL_ROOT,
            errors,
            rel_posix="examples/level-04-tokio/src/durable_queue/types.rs",
        )
        self.assertTrue(
            any("LeasedJob" in e and "Clone" in e for e in errors),
            f"expected manual Clone impl violation on LeasedJob, got: {errors}",
        )

    def test_leased_job_rejects_pub_fields(self) -> None:
        code = """
        #[derive(Debug)]
        pub struct LeasedJob {
            pub id: u64,
            pub lease_token: u64,
        }
        """
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _VIRTUAL_ROOT / "examples/level-04-tokio/src/durable_queue/types.rs",
            code,
            _VIRTUAL_ROOT,
            errors,
            rel_posix="examples/level-04-tokio/src/durable_queue/types.rs",
        )
        self.assertTrue(
            any("LeasedJob" in e and "private" in e for e in errors),
            f"expected private-fields violation on LeasedJob, got: {errors}",
        )

    def test_leased_job_accepts_move_only_private_struct(self) -> None:
        code = """
        #[derive(Debug, PartialEq, Eq)]
        pub struct LeasedJob {
            id: u64,
            lease_token: u64,
        }
        """
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _VIRTUAL_ROOT / "examples/level-04-tokio/src/durable_queue/types.rs",
            code,
            _VIRTUAL_ROOT,
            errors,
            rel_posix="examples/level-04-tokio/src/durable_queue/types.rs",
        )
        self.assertEqual(errors, [])

    def test_can_edit_post_handler_rejects_role_viewer_fallback(self) -> None:
        code = """
        pub(super) async fn admin_update_content(
            actor: CsrfAuthorizedActor<CanEditPost>,
        ) -> Result<(), CmsError> {
            let require_author = match actor.actor().role() {
                Role::Admin | Role::Editor => None,
                Role::Author => Some(actor.actor().user_id()),
                Role::Viewer => return Err(CmsError::Forbidden),
            };
            let _ = require_author;
            Ok(())
        }
        """
        errors: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(code, "admin.rs", errors)
        self.assertTrue(
            any("CanEditPost" in e and "Role::Viewer" in e for e in errors),
            f"expected Role::Viewer fallback violation, got: {errors}",
        )

    def test_can_edit_post_handler_accepts_edit_scope_projection(self) -> None:
        code = """
        pub(super) async fn admin_update_content(
            actor: CsrfAuthorizedActor<CanEditPost>,
        ) -> Result<(), CmsError> {
            let require_author = match actor.projection() {
                EditScope::Any => None,
                EditScope::OwnOnly { author_id } => Some(author_id.as_str()),
            };
            let _ = require_author;
            Ok(())
        }
        """
        errors: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(code, "admin.rs", errors)
        self.assertEqual(errors, [])

    def test_slug_dtos_reject_raw_string_fields(self) -> None:
        code = """
        #[derive(Debug, Deserialize)]
        pub struct CreateContentRequest {
            pub slug: String,
            pub title: String,
        }
        #[derive(Debug, Deserialize)]
        pub struct RenameSlugRequest {
            pub new_slug: String,
        }
        """
        errors: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(code, "routes/mod.rs", errors)
        self.assertTrue(
            any("CreateContentRequest.slug" in e for e in errors),
            f"expected CreateContentRequest.slug violation, got: {errors}",
        )
        self.assertTrue(
            any("RenameSlugRequest.new_slug" in e for e in errors),
            f"expected RenameSlugRequest.new_slug violation, got: {errors}",
        )

    def test_slug_dtos_accept_validated_slug_type(self) -> None:
        code = """
        #[derive(Debug, Deserialize)]
        pub struct CreateContentRequest {
            pub slug: Slug,
            pub title: String,
        }
        #[derive(Debug, Deserialize)]
        pub struct RenameSlugRequest {
            pub new_slug: Slug,
        }
        """
        errors: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(code, "routes/mod.rs", errors)
        self.assertEqual(errors, [])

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

    def test_accepts_post_lookup_effective_now_and_flags_raw_now_unix_in_verify_status_blinded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            staged_registry = """\
impl BlindedSessionRegistry {
    pub fn verify_status_blinded(&self, key: &BlindedKey, now_unix: u64) -> SessionStatus {
        let _ = __ast_fragment_only;
        let Some(entry) = self.store.get(key) else {
            return SessionStatus::Unknown;
        };
        if self.store.effective_now(now_unix) < entry.expires_at_unix {
            SessionStatus::Live
        } else {
            SessionStatus::Expired
        }
    }
}
"""
            _write_fixture(root, "examples/session-primitives/src/registry.rs", staged_registry)
            _write_fixture(root, "examples/session-primitives/src/cookie.rs", _GOOD_COOKIE_RS)
            _write_fixture(root, "examples/level-05-web-db/src/sessions.rs", _GOOD_SESSIONS_RS)

            ok_errors: list[str] = []
            verify_level05_session_watermark_and_cookie_prefix_guard(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Regression: bypassing monotonic clock entirely with raw now_unix must fail.
            raw_clock_registry = """\
impl BlindedSessionRegistry {
    pub fn verify_status_blinded(&self, key: &BlindedKey, now_unix: u64) -> SessionStatus {
        let _ = __ast_fragment_only;
        let Some(entry) = self.store.get(key) else {
            return SessionStatus::Unknown;
        };
        if now_unix < entry.expires_at_unix {
            SessionStatus::Live
        } else {
            SessionStatus::Expired
        }
    }
}
"""
            _write_fixture(root, "examples/session-primitives/src/registry.rs", raw_clock_registry)
            bad_errors: list[str] = []
            verify_level05_session_watermark_and_cookie_prefix_guard(root, bad_errors)
            self.assertTrue(
                any("session-watermark-lookup-guard" in e for e in bad_errors),
                f"expected missing monotonic clock check error, got: {bad_errors}",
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

def _write_rs(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")

def _seed_all_canonical_encoder_files(root: pathlib.Path, content: str = "pub fn ok() {}\n") -> None:
    for rel_posix in _CANONICAL_ENCODER_FILES:
        _write_rs(root / rel_posix, content)
    _write_rs(root / "examples/secret-primitives/src/lib.rs", content)
    _write_rs(root / "examples/level-20-network-edge/src/lib.rs", content)
    _write_rs(root / "exercises/ex-20-network-edge/src/lib.rs", content)

class TestWave10ALevel09ZeroAllocPreauthErrors(unittest.TestCase):
    """Verify Level 9 crates are guarded by `_PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES`."""

    def test_level09_prefixes_are_registered(self) -> None:
        self.assertIn("examples/level-09-crypto-pqc/src/", _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES)
        self.assertIn("exercises/ex-09-constant-time/src/", _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES)

    def test_heap_payload_error_in_level09_and_ex09_is_rejected(self) -> None:
        targets = (
            ("examples/level-09-crypto-pqc/src/framing/quic_varint.rs", "VarintError", "String"),
            ("examples/level-09-crypto-pqc/src/aead/envelope.rs", "EnvelopeError", "Box<str>"),
            ("exercises/ex-09-constant-time/src/tokens.rs", "JwtError", "Vec<u8>"),
        )
        for rel_posix, enum_name, heap_ty in targets:
            with self.subTest(rel_posix=rel_posix, heap_ty=heap_ty):
                code = f"pub enum {enum_name} {{\n    Bad({heap_ty}),\n}}\n"
                errors: list[str] = []
                verify_course.verify_preauth_error_zero_alloc_guardrails(code, rel_posix, errors)
                self.assertTrue(
                    any(enum_name in err for err in errors),
                    f"Expected zero-alloc pre-auth error for {rel_posix} ({heap_ty}), got {errors}",
                )

    def test_zero_alloc_error_enum_in_level09_passes(self) -> None:
        code = "pub enum FramingError {\n    Truncated,\n    TooLarge { len: usize },\n}\n"
        errors: list[str] = []
        verify_course.verify_preauth_error_zero_alloc_guardrails(
            code, "examples/level-09-crypto-pqc/src/framing.rs", errors
        )
        self.assertEqual(errors, [])

class TestWave10ACanonicalEncoderNoPanicsFailClosed(unittest.TestCase):
    """Verify `verify_canonical_encoder_no_panics` fails closed and covers split Level 9 modules."""

    def test_missing_tracked_level09_module_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_all_canonical_encoder_files(root)
            removed = "examples/quic-varint-primitives/src/lib.rs"
            (root / removed).unlink()

            errors: list[str] = []
            verify_canonical_encoder_no_panics(root, errors)
            self.assertTrue(
                any(removed in err and "missing" in err for err in errors),
                f"Expected missing tracked module error for {removed}, got {errors}",
            )

    def test_prod_unwrap_and_expect_in_split_modules_are_rejected(self) -> None:
        split_targets = (
            "examples/quic-varint-primitives/src/lib.rs",
            "examples/level-09-crypto-pqc/src/aead/session/opener.rs",
            "examples/level-09-crypto-pqc/src/binary_vm/bounds.rs",
            "examples/token-primitives/src/jwt/claims_ref.rs",
            "examples/secret-primitives/src/ct.rs",
            "examples/level-09-crypto-pqc/src/future_split_module.rs",
        )
        for rel_posix in split_targets:
            with self.subTest(rel_posix=rel_posix), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                _seed_all_canonical_encoder_files(root)
                _write_rs(
                    root / rel_posix,
                    "use std::num::NonZeroU64;\n"
                    "pub(super) const SAFE_LIMIT: NonZeroU64 =\n"
                    "    NonZeroU64::new(1 << 23).unwrap();\n"
                    "pub fn bad_prod(x: Option<u8>) -> u8 {\n"
                    "    let _ = x.expect(\"boom\");\n"
                    "    x.unwrap()\n"
                    "}\n",
                )
                errors: list[str] = []
                verify_canonical_encoder_no_panics(root, errors)
                self.assertEqual(len(errors), 2, errors)
                self.assertTrue(all(rel_posix in err for err in errors), errors)

    def test_const_unwrap_alone_does_not_trigger_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_all_canonical_encoder_files(root)
            _write_rs(
                root / "examples/level-09-crypto-pqc/src/aead/primitives.rs",
                "use std::num::NonZeroU64;\n"
                "pub const DEFAULT_MAX_MESSAGES: u64 = 1 << 23;\n"
                "pub(super) const DEFAULT_MAX_MESSAGES_NONZERO: NonZeroU64 =\n"
                "    NonZeroU64::new(DEFAULT_MAX_MESSAGES).unwrap();\n",
            )
            errors: list[str] = []
            verify_canonical_encoder_no_panics(root, errors)
            self.assertEqual(errors, [])

    def test_secret_primitives_prod_unwrap_and_expect_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _seed_all_canonical_encoder_files(root)
            target = "examples/secret-primitives/src/wrappers.rs"
            _write_rs(
                root / target,
                "pub fn bad_secret_unwrap(v: Option<u8>) -> u8 {\n"
                "    let _ = v.expect(\"boom\");\n"
                "    v.unwrap()\n"
                "}\n",
            )
            errors: list[str] = []
            verify_canonical_encoder_no_panics(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(all(target in err for err in errors), errors)

class TestWave10AExerciseSecurityParityFailClosed(unittest.TestCase):
    """Verify `verify_exercise_security_parity` fails closed when `ex-09-constant-time/tests` is missing."""

    def test_missing_ex09_tests_dir_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            all_vecs = "\n".join(f"// {v}" for v in EX09_TOKEN_LIFETIME_VECTORS)
            _write_rs(
                root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs",
                all_vecs + "\n",
            )
            errors: list[str] = []
            verify_exercise_security_parity(root, errors)
            self.assertTrue(
                any(
                    "exercises/ex-09-constant-time/tests" in err and "missing" in err
                    for err in errors
                ),
                f"Expected missing ex-09-constant-time/tests error, got {errors}",
            )


if __name__ == "__main__":
    unittest.main()
