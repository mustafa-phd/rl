#!/usr/bin/env python3
"""Maintainer-only regression test verifying Level 6 (`ex-06-web-security`) reference solutions
and strict Rustdoc builds without leaking solutions into starter files."""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
EXERCISES_DIR = REPO_ROOT / "exercises"
EX06_DIR = EXERCISES_DIR / "ex-06-web-security"

_CT_EQ_IMPL = """pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}"""

_WEBAUTHN_TOTP_REF_TEMPLATE = """use super::{{MAX_TOTP_SKEW_STEPS, TotpError, TotpMaxSkew, WebAuthnError}};
{ct_import}
use std::collections::HashMap;
use std::fmt;
use ttl_store::OverflowPolicy;
use ttl_store::keyed::MonotonicKeyedTtlStore;
use zeroize::{{ZeroizeOnDrop, Zeroizing}};

ttl_store::define_key_domains! {{
    pub(crate) TotpReplayDomain => b"ex06.modern_auth.totp_replay",
}}

pub const DEFAULT_MAX_TOTP_REPLAY_ENTRIES: usize = 10_000;
pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeySyncMode {{
    DeviceBound,
    Synced,
}}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyStatus {{
    Active,
    Frozen,
}}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserVerificationRequirement {{
    Optional,
    Required,
}}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPasskey {{
    owner_user_id: u64,
    last_sign_count: u32,
    sync_mode: PasskeySyncMode,
    status: PasskeyStatus,
}}

impl StoredPasskey {{
    pub const fn new(owner_user_id: u64, last_sign_count: u32, sync_mode: PasskeySyncMode) -> Self {{
        Self {{ owner_user_id, last_sign_count, sync_mode, status: PasskeyStatus::Active }}
    }}
    pub const fn owner_user_id(&self) -> u64 {{ self.owner_user_id }}
    pub const fn last_sign_count(&self) -> u32 {{ self.last_sign_count }}
    pub const fn sync_mode(&self) -> PasskeySyncMode {{ self.sync_mode }}
    pub const fn is_synced_passkey(&self) -> bool {{ matches!(self.sync_mode, PasskeySyncMode::Synced) }}
    pub const fn status(&self) -> PasskeyStatus {{ self.status }}
    pub const fn is_frozen(&self) -> bool {{ matches!(self.status, PasskeyStatus::Frozen) }}
}}

#[derive(Clone, PartialEq, Eq)]
pub struct AssertionInput<'a> {{
    pub claimed_user_id: u64,
    pub credential_id: &'a str,
    pub origin: &'a str,
    pub rp_id_hash: [u8; 32],
    pub challenge: &'a str,
    pub flags: u8,
    pub sign_count: u32,
}}

impl fmt::Debug for AssertionInput<'_> {{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {{
        f.debug_struct("AssertionInput")
            .field("claimed_user_id", &self.claimed_user_id)
            .field("credential_id", &self.credential_id)
            .field("origin", &self.origin)
            .field("rp_id_hash", &"[REDACTED]")
            .field("challenge", &"[REDACTED]")
            .field("flags", &self.flags)
            .field("sign_count", &self.sign_count)
            .finish()
    }}
}}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingChallenge {{
    expected_user_id: u64,
    uv_requirement: UserVerificationRequirement,
}}

pub struct WebAuthnVerifier {{
    expected_origin: String,
    expected_rp_id_hash: [u8; 32],
    pending_challenges: HashMap<String, PendingChallenge>,
    credentials: HashMap<String, StoredPasskey>,
}}

impl fmt::Debug for WebAuthnVerifier {{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {{
        f.debug_struct("WebAuthnVerifier")
            .field("expected_origin", &self.expected_origin)
            .field("expected_rp_id_hash", &"[REDACTED]")
            .field("pending_challenges", &"[REDACTED]")
            .field("pending_challenges_count", &self.pending_challenges.len())
            .field("credentials_count", &self.credentials.len())
            .finish()
    }}
}}

impl WebAuthnVerifier {{
    pub fn new(expected_origin: impl Into<String>, expected_rp_id_hash: [u8; 32]) -> Self {{
        Self {{
            expected_origin: expected_origin.into(),
            expected_rp_id_hash,
            pending_challenges: HashMap::new(),
            credentials: HashMap::new(),
        }}
    }}

    pub fn register_credential(&mut self, cred_id: &str, key: StoredPasskey) -> Result<(), WebAuthnError> {{
        let trimmed = cred_id.trim();
        if trimmed.is_empty() {{
            return Err(WebAuthnError::EmptyTokenOrParameter);
        }}
        if self.credentials.contains_key(trimmed) {{
            return Err(WebAuthnError::DuplicateCredential);
        }}
        self.credentials.insert(trimmed.to_owned(), key);
        Ok(())
    }}

    pub fn issue_challenge(
        &mut self,
        challenge: &str,
        expected_user_id: u64,
        uv_requirement: UserVerificationRequirement,
    ) -> Result<(), WebAuthnError> {{
        let trimmed = challenge.trim();
        if trimmed.is_empty() {{
            return Err(WebAuthnError::EmptyTokenOrParameter);
        }}
        if self.pending_challenges.contains_key(trimmed) {{
            return Err(WebAuthnError::DuplicateChallenge);
        }}
        self.pending_challenges.insert(
            trimmed.to_owned(),
            PendingChallenge {{ expected_user_id, uv_requirement }},
        );
        Ok(())
    }}

    pub fn stored_sign_count(&self, cred_id: &str) -> Option<u32> {{
        self.credentials.get(cred_id).map(|k| k.last_sign_count)
    }}

    pub fn credential_status(&self, cred_id: &str) -> Option<PasskeyStatus> {{
        self.credentials.get(cred_id).map(|k| k.status)
    }}

    pub fn is_credential_frozen(&self, cred_id: &str) -> Option<bool> {{
        self.credentials.get(cred_id).map(StoredPasskey::is_frozen)
    }}

    pub fn verify_assertion(&mut self, input: &AssertionInput<'_>) -> Result<(), WebAuthnError> {{
        let pending = self
            .pending_challenges
            .remove(input.challenge)
            .ok_or(WebAuthnError::UnknownOrReplayedChallenge)?;
        if input.origin != self.expected_origin {{
            return Err(WebAuthnError::OriginMismatch);
        }}
        if !{ct_call}(&input.rp_id_hash, &self.expected_rp_id_hash) {{
            return Err(WebAuthnError::RpIdHashMismatch);
        }}
        if (input.flags & FLAG_UP) == 0 {{
            return Err(WebAuthnError::UserPresenceMissing);
        }}
        if matches!(pending.uv_requirement, UserVerificationRequirement::Required)
            && (input.flags & FLAG_UV) == 0
        {{
            return Err(WebAuthnError::UserVerificationRequired);
        }}
        if input.claimed_user_id != pending.expected_user_id {{
            return Err(WebAuthnError::CredentialOwnerMismatch);
        }}
        let cred = self
            .credentials
            .get_mut(input.credential_id)
            .ok_or(WebAuthnError::UnknownCredential)?;
        if cred.is_frozen() {{
            return Err(WebAuthnError::CredentialFrozen);
        }}
        if cred.owner_user_id != input.claimed_user_id {{
            return Err(WebAuthnError::CredentialOwnerMismatch);
        }}
        if cred.last_sign_count > 0 && input.sign_count <= cred.last_sign_count {{
            cred.status = PasskeyStatus::Frozen;
            return Err(WebAuthnError::ClonedAuthenticatorSuspected {{
                stored_count: cred.last_sign_count,
                received_count: input.sign_count,
            }});
        }}
        cred.last_sign_count = input.sign_count;
        Ok(())
    }}
}}

#[derive(ZeroizeOnDrop)]
pub struct TotpReplayGuard {{
    last_accepted_step: MonotonicKeyedTtlStore<TotpReplayDomain, Zeroizing<u64>>,
}}

impl fmt::Debug for TotpReplayGuard {{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {{
        f.debug_struct("TotpReplayGuard")
            .field("last_accepted_step", &self.last_accepted_step)
            .finish()
    }}
}}

impl Default for TotpReplayGuard {{
    fn default() -> Self {{
        Self::new()
    }}
}}

impl TotpReplayGuard {{
    pub fn try_new() -> Result<Self, TotpError> {{
        Self::try_with_capacity(DEFAULT_MAX_TOTP_REPLAY_ENTRIES)
    }}

    pub fn try_with_capacity(max_entries: usize) -> Result<Self, TotpError> {{
        Ok(Self {{
            last_accepted_step: MonotonicKeyedTtlStore::try_new(
                max_entries,
                OverflowPolicy::RejectOnFull,
            )
            .map_err(|_| TotpError::RngUnavailable)?,
        }})
    }}

    pub fn new() -> Self {{
        Self::try_new().expect("OS CSPRNG unavailable while initializing TotpReplayGuard")
    }}

    pub fn last_accepted_step(&self, user_id: u64) -> Option<u64> {{
        let user_key = user_id.to_be_bytes();
        self.last_accepted_step.get(&user_key[..]).map(|v| **v)
    }}

    pub fn prune_expired(&mut self, current_step: u64) -> usize {{
        self.last_accepted_step.prune_expired(current_step)
    }}

    pub fn len(&self) -> usize {{
        self.last_accepted_step.len()
    }}

    pub fn is_empty(&self) -> bool {{
        self.last_accepted_step.is_empty()
    }}

    pub fn accept_step(
        &mut self,
        user_id: u64,
        time_step: u64,
        current_step: u64,
        max_skew: TotpMaxSkew,
    ) -> Result<(), TotpError> {{
        let staged = self.last_accepted_step.stage(current_step);
        let effective_step = staged.effective_now();
        let skew = max_skew.steps();
        let min_step = effective_step.saturating_sub(skew);
        let max_step = effective_step.saturating_add(skew);
        if time_step < min_step || time_step > max_step {{
            return Err(TotpError::StepOutOfWindow {{
                current_step: effective_step,
                max_skew: skew,
                received_step: time_step,
            }});
        }}
        let user_key = user_id.to_be_bytes();
        let expires_at = time_step
            .checked_add(MAX_TOTP_SKEW_STEPS)
            .and_then(|s| s.checked_add(1));
        if let Some(prev) = staged.get_live(&user_key[..]) {{
            let prev_step = **prev;
            if time_step <= prev_step {{
                return Err(TotpError::ReplayDetected {{
                    last_accepted_step: prev_step,
                    received_step: time_step,
                }});
            }}
            let _ = staged.commit_update_with_expiry(&user_key[..], expires_at, |val| {{
                *val = Zeroizing::new(time_step);
            }});
            return Ok(());
        }}
        staged
            .commit_insert_optional_expiry(&user_key[..], Zeroizing::new(time_step), expires_at)
            .map_err(|_| TotpError::CapacityExceeded)?;
        Ok(())
    }}
}}
"""

_SCOPED_TOKEN_REF = r"""use super::{
    RecoveryEmailVerifyDomain, RecoveryError, RecoveryPasswordResetDomain,
    RecoverySessionVersionDomain, RecoveryUsedTokenDomain, hash_sha256_digest,
};
use secret_primitives::{CtDigest32, SecretString};
use std::fmt;
use std::marker::PhantomData;
use subtle::ConstantTimeEq;
use ttl_store::OverflowPolicy;
use ttl_store::keyed::{KeyDomain, MonotonicKeyedTtlStore};
use zeroize::{ZeroizeOnDrop, Zeroizing};

pub const DEFAULT_MAX_RECOVERY_ENTRIES: usize = 10_000;
pub const DEFAULT_RECOVERY_TOKEN_TTL_SECS: u64 = 15 * 60;
pub const DEFAULT_USED_TOKEN_TTL_SECS: u64 = 24 * 60 * 60;

mod sealed {
    pub trait Sealed {}
}

pub trait TokenScope: sealed::Sealed {}

#[derive(Debug)]
pub struct EmailVerifyScope(());

#[derive(Debug)]
pub struct PasswordResetScope(());

impl sealed::Sealed for EmailVerifyScope {}
impl sealed::Sealed for PasswordResetScope {}
impl TokenScope for EmailVerifyScope {}
impl TokenScope for PasswordResetScope {}

#[derive(ZeroizeOnDrop)]
pub struct ScopedToken<S: TokenScope> {
    #[zeroize(skip)]
    user_id: u64,
    token_id: SecretString,
    #[zeroize(skip)]
    _scope: PhantomData<fn() -> S>,
}

impl<S: TokenScope> fmt::Debug for ScopedToken<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedToken")
            .field("user_id", &self.user_id)
            .field("token_id", &self.token_id)
            .finish()
    }
}

impl<S: TokenScope> ScopedToken<S> {
    pub fn user_id(&self) -> u64 {
        self.user_id
    }
    pub fn token_id(&self) -> &str {
        self.token_id.as_str()
    }
}

#[derive(ZeroizeOnDrop)]
pub struct RecoveryService {
    used_tokens: MonotonicKeyedTtlStore<RecoveryUsedTokenDomain, Zeroizing<()>>,
    active_email_verifies: MonotonicKeyedTtlStore<RecoveryEmailVerifyDomain, CtDigest32>,
    active_password_resets: MonotonicKeyedTtlStore<RecoveryPasswordResetDomain, CtDigest32>,
    session_versions: MonotonicKeyedTtlStore<RecoverySessionVersionDomain, Zeroizing<u64>>,
}

impl fmt::Debug for RecoveryService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryService")
            .field("used_tokens", &self.used_tokens)
            .field("active_email_verifies", &self.active_email_verifies)
            .field("active_password_resets", &self.active_password_resets)
            .field("session_versions", &self.session_versions)
            .finish()
    }
}

impl RecoveryService {
    pub fn try_new() -> Result<Self, RecoveryError> {
        Self::try_with_capacity(DEFAULT_MAX_RECOVERY_ENTRIES)
    }

    pub fn try_with_capacity(max_entries: usize) -> Result<Self, RecoveryError> {
        Ok(Self {
            used_tokens: MonotonicKeyedTtlStore::try_new(max_entries, OverflowPolicy::RejectOnFull)
                .map_err(|_| RecoveryError::RngUnavailable)?,
            active_email_verifies: MonotonicKeyedTtlStore::try_new(
                max_entries,
                OverflowPolicy::RejectOnFull,
            )
            .map_err(|_| RecoveryError::RngUnavailable)?,
            active_password_resets: MonotonicKeyedTtlStore::try_new(
                max_entries,
                OverflowPolicy::RejectOnFull,
            )
            .map_err(|_| RecoveryError::RngUnavailable)?,
            session_versions: MonotonicKeyedTtlStore::try_new(
                max_entries,
                OverflowPolicy::RejectOnFull,
            )
            .map_err(|_| RecoveryError::RngUnavailable)?,
        })
    }

    pub fn session_version(&self, user_id: u64) -> u64 {
        let user_key = user_id.to_be_bytes();
        self.session_versions.get(&user_key).map_or(1, |v| **v)
    }

    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        self.used_tokens.prune_expired(now_unix)
            + self.active_email_verifies.prune_expired(now_unix)
            + self.active_password_resets.prune_expired(now_unix)
    }

    pub fn used_tokens_len(&self) -> usize { self.used_tokens.len() }
    pub fn active_email_verifies_len(&self) -> usize { self.active_email_verifies.len() }
    pub fn active_password_resets_len(&self) -> usize { self.active_password_resets.len() }
    pub fn session_versions_len(&self) -> usize { self.session_versions.len() }

    fn issue_scoped_at<S: TokenScope, D: KeyDomain>(
        used_tokens: &mut MonotonicKeyedTtlStore<RecoveryUsedTokenDomain, Zeroizing<()>>,
        active_tokens: &mut MonotonicKeyedTtlStore<D, CtDigest32>,
        prefix: &str,
        user_id: u64,
        id: &str,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<ScopedToken<S>, RecoveryError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(RecoveryError::EmptyTokenOrParameter);
        }
        let active_staged = active_tokens.stage(now_unix);
        let deadline = active_staged
            .try_deadline(ttl_secs)
            .map_err(|_| RecoveryError::InvalidTtl)?;
        let effective_now = active_staged.effective_now();
        let token_id = SecretString::new(format!("{prefix}:{user_id}:{trimmed}"));
        let token_digest = hash_sha256_digest(token_id.as_str());
        let user_key = user_id.to_be_bytes();

        let used_staged = used_tokens.stage(effective_now);
        if used_staged.contains_live(token_digest.as_slice()) {
            return Err(RecoveryError::TokenAlreadyConsumed);
        }
        if let Some(existing) = active_staged.get_live(&user_key) {
            if bool::from(existing.ct_eq(&token_digest)) {
                return Err(RecoveryError::DuplicateRecoveryToken);
            }
            let used_deadline = used_staged
                .try_deadline(DEFAULT_USED_TOKEN_TTL_SECS.max(ttl_secs))
                .map_err(|_| RecoveryError::InvalidTtl)?;
            let old_digest = existing.clone();
            used_staged
                .commit_insert_deadline(old_digest.as_slice(), Zeroizing::new(()), used_deadline)
                .map_err(|_| RecoveryError::CapacityExceeded)?;
            let _ = active_staged.commit_update_with_expiry(
                &user_key,
                Some(deadline.as_unix()),
                |d| *d = token_digest,
            );
        } else {
            drop(used_staged);
            active_staged
                .commit_insert_deadline(&user_key, token_digest, deadline)
                .map_err(|_| RecoveryError::CapacityExceeded)?;
        }
        Ok(ScopedToken { user_id, token_id, _scope: PhantomData })
    }

    pub fn issue_email_verify(&mut self, user_id: u64, id: &str) -> Result<ScopedToken<EmailVerifyScope>, RecoveryError> {
        self.issue_email_verify_at(user_id, id, 1_000, DEFAULT_RECOVERY_TOKEN_TTL_SECS)
    }

    pub fn issue_email_verify_at(
        &mut self,
        user_id: u64,
        id: &str,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<ScopedToken<EmailVerifyScope>, RecoveryError> {
        Self::issue_scoped_at(
            &mut self.used_tokens,
            &mut self.active_email_verifies,
            "ev",
            user_id,
            id,
            now_unix,
            ttl_secs,
        )
    }

    pub fn issue_password_reset(&mut self, user_id: u64, id: &str) -> Result<ScopedToken<PasswordResetScope>, RecoveryError> {
        self.issue_password_reset_at(user_id, id, 1_000, DEFAULT_RECOVERY_TOKEN_TTL_SECS)
    }

    pub fn issue_password_reset_at(
        &mut self,
        user_id: u64,
        id: &str,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<ScopedToken<PasswordResetScope>, RecoveryError> {
        Self::issue_scoped_at(
            &mut self.used_tokens,
            &mut self.active_password_resets,
            "pr",
            user_id,
            id,
            now_unix,
            ttl_secs,
        )
    }

    pub fn complete_email_verify(&mut self, token: ScopedToken<EmailVerifyScope>) -> Result<u64, RecoveryError> {
        self.complete_email_verify_at(token, 1_000)
    }

    pub fn complete_email_verify_at(
        &mut self,
        token: ScopedToken<EmailVerifyScope>,
        now_unix: u64,
    ) -> Result<u64, RecoveryError> {
        let token_digest = hash_sha256_digest(token.token_id());
        let user_key = token.user_id.to_be_bytes();
        let active_staged = self.active_email_verifies.stage(now_unix);
        let effective_now = active_staged.effective_now();
        let used_staged = self.used_tokens.stage(effective_now);
        let used_deadline = used_staged
            .try_deadline(DEFAULT_USED_TOKEN_TTL_SECS)
            .map_err(|_| RecoveryError::InvalidTtl)?;
        let Some(active_digest) = active_staged.get_live(&user_key) else {
            return Err(RecoveryError::TokenRevokedOrUnknown);
        };
        if !bool::from(active_digest.ct_eq(&token_digest)) {
            return Err(RecoveryError::TokenRevokedOrUnknown);
        }
        if used_staged.contains_live(token_digest.as_slice()) {
            return Err(RecoveryError::TokenAlreadyConsumed);
        }
        used_staged
            .commit_insert_deadline(token_digest.as_slice(), Zeroizing::new(()), used_deadline)
            .map_err(|_| RecoveryError::CapacityExceeded)?;
        let _ = active_staged.commit_remove(&user_key);
        Ok(token.user_id)
    }

    pub fn complete_password_reset(&mut self, token: ScopedToken<PasswordResetScope>) -> Result<u64, RecoveryError> {
        self.complete_password_reset_at(token, 1_000)
    }

    pub fn complete_password_reset_at(
        &mut self,
        token: ScopedToken<PasswordResetScope>,
        now_unix: u64,
    ) -> Result<u64, RecoveryError> {
        let token_digest = hash_sha256_digest(token.token_id());
        let user_key = token.user_id.to_be_bytes();
        let active_staged = self.active_password_resets.stage(now_unix);
        let effective_now = active_staged.effective_now();
        let used_staged = self.used_tokens.stage(effective_now);
        let used_deadline = used_staged
            .try_deadline(DEFAULT_USED_TOKEN_TTL_SECS)
            .map_err(|_| RecoveryError::InvalidTtl)?;
        let Some(active_digest) = active_staged.get_live(&user_key) else {
            return Err(RecoveryError::TokenRevokedOrUnknown);
        };
        if !bool::from(active_digest.ct_eq(&token_digest)) {
            return Err(RecoveryError::TokenRevokedOrUnknown);
        }
        if used_staged.contains_live(token_digest.as_slice()) {
            return Err(RecoveryError::TokenAlreadyConsumed);
        }
        let ver_staged = self.session_versions.stage(effective_now);
        let next_ver = ver_staged
            .get_live(&user_key)
            .map_or(1u64, |v| **v)
            .saturating_add(1);
        if ver_staged.get_live(&user_key).is_some() {
            let _ = ver_staged.commit_update_with_expiry(&user_key, None, |v| {
                *v = Zeroizing::new(next_ver);
            });
        } else {
            ver_staged
                .commit_insert_optional_expiry(&user_key, Zeroizing::new(next_ver), None)
                .map_err(|_| RecoveryError::CapacityExceeded)?;
        }
        used_staged
            .commit_insert_deadline(token_digest.as_slice(), Zeroizing::new(()), used_deadline)
            .map_err(|_| RecoveryError::CapacityExceeded)?;
        let _ = active_staged.commit_remove(&user_key);
        Ok(next_ver)
    }
}
"""


def _write_standalone_manifest(dest_dir: pathlib.Path) -> None:
    manifest = f"""[package]
name = "ex-06-web-security"
version = "0.1.0"
edition = "2024"
rust-version = "1.100.1"
publish = false

[dependencies]
secret-primitives = {{ path = "{(REPO_ROOT / "examples/secret-primitives").as_posix()}", features = ["hmac-framing"] }}
sha2 = {{ version = "0.11", features = ["zeroize"] }}
subtle = "2.6"
ttl-store = {{ path = "{(REPO_ROOT / "examples/ttl-store").as_posix()}", features = ["keyed"] }}
zeroize = {{ version = "1.9", features = ["derive"] }}

[dev-dependencies]
ex-guard-kit = {{ path = "{(EXERCISES_DIR / "ex-guard-kit").as_posix()}", features = ["taint"] }}
rl-alloc-counter = {{ path = "{(REPO_ROOT / "examples/rl-alloc-counter").as_posix()}" }}
"""
    (dest_dir / "Cargo.toml").write_text(manifest, encoding="utf-8")
    shutil.copy2(EXERCISES_DIR / "Cargo.lock", dest_dir / "Cargo.lock")


class Ex06ReferenceSolutionRegressionTests(unittest.TestCase):
    """Verify valid Level 6 reference solutions pass `tests_tokens`, starter inventory stays at 36,
    and strict Rustdoc passes with `-D warnings`."""

    def test_strict_rustdoc_passes(self) -> None:
        env = os.environ.copy()
        env["RUSTDOCFLAGS"] = "-D warnings"
        proc = subprocess.run(
            [
                "cargo",
                "doc",
                "--locked",
                "--manifest-path",
                str(EXERCISES_DIR / "Cargo.toml"),
                "-p",
                "ex-06-web-security",
                "--no-deps",
            ],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"strict cargo doc failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )

    def test_starter_inventory_has_36_tests(self) -> None:
        proc = subprocess.run(
            [
                "cargo",
                "test",
                "--locked",
                "--manifest-path",
                str(EXERCISES_DIR / "Cargo.toml"),
                "-p",
                "ex-06-web-security",
                "--lib",
                "--tests",
                "--",
                "--list",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        counts = [int(m) for m in re.findall(r"^(\d+) tests?, 0 benchmarks$", proc.stdout, re.MULTILINE)]
        self.assertEqual(
            sum(counts),
            36,
            f"expected 36 starter tests (34 lib + 1 allocation_budgets + 1 drills), got {counts}",
        )

    def test_reference_modern_auth_passes_with_super_and_auth_access_imports(self) -> None:
        for label, ct_import, ct_call in (
            ("use super::lab_ct_eq", "use super::lab_ct_eq;", "lab_ct_eq"),
            (
                "use crate::auth_access::constant_time_eq",
                "use crate::auth_access::constant_time_eq;",
                "constant_time_eq",
            ),
        ):
            with self.subTest(variant=label), tempfile.TemporaryDirectory(prefix="ex06_ref_") as tmp:
                dest = pathlib.Path(tmp) / "ex-06-web-security"
                shutil.copytree(EX06_DIR, dest)
                _write_standalone_manifest(dest)
                (dest / "src/modern_auth/webauthn_totp.rs").write_text(
                    _WEBAUTHN_TOTP_REF_TEMPLATE.format(ct_import=ct_import, ct_call=ct_call),
                    encoding="utf-8",
                )
                (dest / "src/modern_auth/scoped_token.rs").write_text(
                    _SCOPED_TOKEN_REF,
                    encoding="utf-8",
                )
                auth_path = dest / "src/auth_access.rs"
                auth_src = auth_path.read_text(encoding="utf-8")
                patched_auth = re.sub(
                    r"pub fn constant_time_eq\(_a: &\[u8\], _b: &\[u8\]\) -> bool \{[^}]+\}",
                    _CT_EQ_IMPL,
                    auth_src,
                    count=1,
                )
                self.assertNotEqual(patched_auth, auth_src, "constant_time_eq stub must match")
                auth_path.write_text(patched_auth, encoding="utf-8")

                env = os.environ.copy()
                env["CARGO_TARGET_DIR"] = str(EXERCISES_DIR / "target")
                proc = subprocess.run(
                    [
                        "cargo",
                        "test",
                        "--offline",
                        "--manifest-path",
                        str(dest / "Cargo.toml"),
                        "--lib",
                        "modern_auth::tests_tokens",
                    ],
                    cwd=dest,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"variant `{label}` failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
                )
                self.assertIn("3 passed; 0 failed", proc.stdout)


if __name__ == "__main__":
    unittest.main()
