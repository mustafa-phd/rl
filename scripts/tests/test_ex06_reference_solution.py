#!/usr/bin/env python3
"""Maintainer-only regression test verifying Level 6 (`ex-06-web-security`) reference solutions
and strict Rustdoc builds without leaking solutions into starter files."""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import tomllib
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
use authority_primitives::{{
    AuthorityHost, AuthorityScheme, HttpOrigin, OwnedAuthority, ValidatedAuthority,
}};
use secret_primitives::CtDigest32;
use std::fmt;
use token_primitives::CanonicalEd25519Key;
use ttl_store::OverflowPolicy;
use ttl_store::keyed::{{KeyedTtlStore, MonotonicKeyedTtlStore}};
use zeroize::{{Zeroize, ZeroizeOnDrop, Zeroizing}};

ttl_store::define_key_domains! {{
    pub(crate) TotpReplayDomain => b"ex06.modern_auth.totp_replay",
    pub(crate) WebAuthnChallengeDomain => b"ex06.modern_auth.webauthn_challenge",
    pub(crate) WebAuthnCredentialDomain => b"ex06.modern_auth.webauthn_credential",
}}

pub const DEFAULT_MAX_TOTP_REPLAY_ENTRIES: usize = 10_000;
pub const DEFAULT_MAX_PENDING_CHALLENGES: usize = 10_000;
pub const DEFAULT_MAX_CREDENTIALS: usize = 10_000;
pub const DEFAULT_CHALLENGE_TTL_SECS: u64 = 300;
pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeySyncState {{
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

#[derive(Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct StoredPasskey {{
    owner_user_id: u64,
    #[zeroize(skip)]
    public_key: CanonicalEd25519Key,
    last_sign_count: u32,
    #[zeroize(skip)]
    sync_state: PasskeySyncState,
    #[zeroize(skip)]
    status: PasskeyStatus,
}}

impl StoredPasskey {{
    pub fn try_new(
        owner_user_id: u64,
        public_key: [u8; 32],
        last_sign_count: u32,
        sync_state: PasskeySyncState,
    ) -> Result<Self, WebAuthnError> {{
        let public_key = CanonicalEd25519Key::try_from_bytes(&public_key)
            .map_err(|_| WebAuthnError::InvalidPublicKey)?;
        Ok(Self {{
            owner_user_id,
            public_key,
            last_sign_count,
            sync_state,
            status: PasskeyStatus::Active,
        }})
    }}
    pub const fn owner_user_id(&self) -> u64 {{ self.owner_user_id }}
    pub const fn public_key(&self) -> &[u8; 32] {{ self.public_key.as_bytes() }}
    pub const fn last_sign_count(&self) -> u32 {{ self.last_sign_count }}
    pub const fn sync_state(&self) -> PasskeySyncState {{ self.sync_state }}
    pub const fn is_synced_passkey(&self) -> bool {{ matches!(self.sync_state, PasskeySyncState::Synced) }}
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

fn is_secure_webauthn_origin(origin: ValidatedAuthority<'_, HttpOrigin>) -> bool {{
    match origin.origin_scheme() {{
        AuthorityScheme::Https => true,
        AuthorityScheme::Http => match origin.host() {{
            AuthorityHost::DnsName(host) => {{
                host.eq_ignore_ascii_case("localhost")
                    || (host.len() > ".localhost".len()
                        && host[host.len() - ".localhost".len()..]
                            .eq_ignore_ascii_case(".localhost"))
            }}
            AuthorityHost::Ipv4(addr) => addr.is_loopback(),
            AuthorityHost::Ipv6(addr) => addr.is_loopback(),
        }},
    }}
}}

#[derive(Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
struct PendingChallenge {{
    expected_user_id: u64,
    #[zeroize(skip)]
    uv_requirement: UserVerificationRequirement,
}}

#[derive(ZeroizeOnDrop)]
pub struct WebAuthnVerifier {{
    #[zeroize(skip)]
    expected_origin: OwnedAuthority<HttpOrigin>,
    expected_rp_id_hash: CtDigest32,
    pending_challenges: MonotonicKeyedTtlStore<WebAuthnChallengeDomain, PendingChallenge>,
    credentials: KeyedTtlStore<WebAuthnCredentialDomain, StoredPasskey>,
}}

impl fmt::Debug for WebAuthnVerifier {{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {{
        f.debug_struct("WebAuthnVerifier")
            .field("expected_origin", &self.expected_origin)
            .field("expected_rp_id_hash", &self.expected_rp_id_hash)
            .field("pending_challenges", &self.pending_challenges)
            .field("credentials", &self.credentials)
            .finish()
    }}
}}

impl WebAuthnVerifier {{
    pub fn try_new(
        expected_origin: impl AsRef<str>,
        expected_rp_id_hash: [u8; 32],
    ) -> Result<Self, WebAuthnError> {{
        Self::try_with_capacity(
            expected_origin,
            expected_rp_id_hash,
            DEFAULT_MAX_PENDING_CHALLENGES,
            DEFAULT_MAX_CREDENTIALS,
        )
    }}

    pub fn try_with_capacity(
        expected_origin: impl AsRef<str>,
        expected_rp_id_hash: [u8; 32],
        max_pending_challenges: usize,
        max_credentials: usize,
    ) -> Result<Self, WebAuthnError> {{
        let expected_origin = OwnedAuthority::<HttpOrigin>::parse_origin(expected_origin.as_ref())
            .map_err(|_| WebAuthnError::InvalidOrigin)?;
        if !is_secure_webauthn_origin(expected_origin.as_validated()) {{
            return Err(WebAuthnError::InvalidOrigin);
        }}
        Ok(Self {{
            expected_origin,
            expected_rp_id_hash: CtDigest32::new(expected_rp_id_hash),
            pending_challenges: MonotonicKeyedTtlStore::try_new(
                max_pending_challenges,
                OverflowPolicy::RejectOnFull,
            )
            .map_err(|_| WebAuthnError::RngUnavailable)?,
            credentials: KeyedTtlStore::try_new(max_credentials, OverflowPolicy::RejectOnFull)
                .map_err(|_| WebAuthnError::RngUnavailable)?,
        }})
    }}

    pub fn expected_origin(&self) -> ValidatedAuthority<'_, HttpOrigin> {{
        self.expected_origin.as_validated()
    }}

    ttl_store::delegate_monotonic_ttl_store! {{
        watermark(self.pending_challenges);
        prune_expired(
            self.pending_challenges as prune_expired_challenges,
            horizon: DEFAULT_CHALLENGE_TTL_SECS
        );
        len(self.pending_challenges as pending_challenges_len);
    }}

    pub fn credentials_len(&self) -> usize {{
        self.credentials.len()
    }}

    pub fn register_credential(&mut self, cred_id: &str, key: StoredPasskey) -> Result<(), WebAuthnError> {{
        let trimmed = cred_id.trim();
        if trimmed.is_empty() {{
            return Err(WebAuthnError::EmptyTokenOrParameter);
        }}
        if self.credentials.contains_key(trimmed) {{
            return Err(WebAuthnError::DuplicateCredential);
        }}
        self.credentials
            .insert_permanent(trimmed, key)
            .map_err(|_| WebAuthnError::CapacityExceeded)?;
        Ok(())
    }}

    pub fn issue_challenge(
        &mut self,
        challenge: &str,
        expected_user_id: u64,
        uv_requirement: UserVerificationRequirement,
    ) -> Result<(), WebAuthnError> {{
        self.issue_challenge_at(
            challenge,
            expected_user_id,
            uv_requirement,
            1_000,
            DEFAULT_CHALLENGE_TTL_SECS,
        )
    }}

    pub fn issue_challenge_at(
        &mut self,
        challenge: &str,
        expected_user_id: u64,
        uv_requirement: UserVerificationRequirement,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(), WebAuthnError> {{
        let trimmed = challenge.trim();
        if trimmed.is_empty() {{
            return Err(WebAuthnError::EmptyTokenOrParameter);
        }}
        let staged = self.pending_challenges.stage(now_unix);
        let deadline = staged
            .try_deadline(ttl_secs)
            .map_err(|_| WebAuthnError::InvalidTtl)?;
        if staged.contains_live(trimmed) {{
            return Err(WebAuthnError::DuplicateChallenge);
        }}
        staged
            .commit_insert_deadline(
                trimmed,
                PendingChallenge {{ expected_user_id, uv_requirement }},
                deadline,
            )
            .map_err(|_| WebAuthnError::CapacityExceeded)?;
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
        self.verify_assertion_at(input, 1_000)
    }}

    pub fn verify_assertion_at(
        &mut self,
        input: &AssertionInput<'_>,
        now_unix: u64,
    ) -> Result<(), WebAuthnError> {{
        let staged = self.pending_challenges.stage(now_unix);
        let pending = if staged.contains_live(input.challenge) {{
            staged.commit_remove(input.challenge)
        }} else {{
            None
        }}
        .ok_or(WebAuthnError::UnknownOrReplayedChallenge)?;
        let parsed_origin = ValidatedAuthority::<HttpOrigin>::parse_origin(input.origin)
            .map_err(|_| WebAuthnError::OriginMismatch)?;
        if parsed_origin != self.expected_origin.as_validated() {{
            return Err(WebAuthnError::OriginMismatch);
        }}
        if !{ct_call}(&input.rp_id_hash, self.expected_rp_id_hash.as_bytes()) {{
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

    pub fn last_accepted_step(&self, user_id: u64) -> Option<u64> {{
        let user_key = user_id.to_be_bytes();
        self.last_accepted_step.get(&user_key[..]).map(|v| **v)
    }}

    pub fn prune_expired(&mut self, current_step: u64) -> usize {{
        self.last_accepted_step
            .prune_expired_with_horizon(current_step, MAX_TOTP_SKEW_STEPS + 1)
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
use ttl_store::keyed::{KeyDomain, MonotonicKeyedTtlStore};
use ttl_store::{OverflowPolicy, TtlEntry};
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
        let session_store_full = self.session_versions.len() >= self.session_versions.max_entries();
        let session_entry = self.session_versions.entry(&user_key);
        let new_version = match &session_entry {
            TtlEntry::Occupied(occ) => occ
                .get()
                .checked_add(1)
                .ok_or(RecoveryError::SessionVersionExhausted)?,
            TtlEntry::Vacant(_) => {
                if session_store_full {
                    return Err(RecoveryError::CapacityExceeded);
                }
                2u64
            }
        };

        used_staged
            .commit_insert_deadline(token_digest.as_slice(), Zeroizing::new(()), used_deadline)
            .map_err(|_| RecoveryError::CapacityExceeded)?;
        let _ = active_staged.commit_remove(&user_key);

        match session_entry {
            TtlEntry::Occupied(mut occ) => **occ.get_mut() = new_version,
            TtlEntry::Vacant(vac) => {
                vac.insert_permanent(Zeroizing::new(new_version))
                    .map_err(|_| RecoveryError::CapacityExceeded)?;
            }
        }

        Ok(new_version)
    }
}
"""

_RECOVERY_PARITY_TESTS = r"""
#[cfg(test)]
mod parity_regression_tests {
    use super::*;

    #[test]
    fn recovery_rejects_session_version_u64_max_without_consuming_token() {
        let mut svc = RecoveryService::try_with_capacity(4).unwrap();
        let user_key = 7u64.to_be_bytes();
        svc.session_versions
            .insert_permanent(&user_key, Zeroizing::new(u64::MAX))
            .unwrap();
        let tok = svc.issue_password_reset_at(7, "pr-max", 1_000, 60).unwrap();
        assert_eq!(
            svc.complete_password_reset_at(tok, 1_001),
            Err(RecoveryError::SessionVersionExhausted)
        );
        assert_eq!(svc.session_version(7), u64::MAX);
        assert_eq!(svc.used_tokens_len(), 0);
        assert_eq!(svc.active_password_resets_len(), 1);
    }

    #[test]
    fn recovery_does_not_mutate_session_version_when_used_tokens_is_full() {
        let mut svc = RecoveryService::try_with_capacity(1).unwrap();
        let ev = svc.issue_email_verify_at(1, "ev-fill", 1_000, 60).unwrap();
        assert_eq!(svc.complete_email_verify_at(ev, 1_001), Ok(1));
        assert_eq!(svc.used_tokens_len(), 1);

        let pr = svc.issue_password_reset_at(2, "pr-full", 1_002, 60).unwrap();
        assert_eq!(
            svc.complete_password_reset_at(pr, 1_003),
            Err(RecoveryError::CapacityExceeded)
        );
        assert_eq!(svc.session_version(2), 1);
        assert_eq!(svc.session_versions_len(), 0);
        assert_eq!(svc.active_password_resets_len(), 1);
    }
}
"""

_RESERVATION_GUARD_REF = r"""impl IdempotentReservationGuard {
    pub fn try_new(initial_balance: u64) -> Result<Self, ReservationError> {
        Self::try_with_max_keys(initial_balance, DEFAULT_MAX_SEEN_KEYS)
    }

    pub fn try_with_max_keys(
        initial_balance: u64,
        max_keys: usize,
    ) -> Result<Self, ReservationError> {
        let blinder = KeyBlinder::try_new().map_err(|_| ReservationError::RngUnavailable)?;
        let seen_keys = BoundedTtlStore::new(max_keys.max(1), OverflowPolicy::EvictSoonest);
        Ok(Self {
            blinder,
            state: Mutex::new(GuardState {
                remaining: initial_balance,
                next_seq: CheckedMonotonicCounter::new(1),
                seen_keys,
            }),
        })
    }

    pub fn reserve(
        &self,
        idempotency_key: &str,
        amount: u64,
    ) -> Result<ReservationOutcome, ReservationError> {
        if idempotency_key.is_empty() || amount == 0 {
            return Err(ReservationError::InvalidReservation);
        }
        let blinded = self.blinder.blind(idempotency_key);
        let mut guard = self.state.lock().map_err(|_| ReservationError::StatePoisoned)?;
        let state = &mut *guard;
        match state.seen_keys.entry(blinded) {
            ttl_store::TtlEntry::Occupied(occ) => {
                if *occ.get() != amount {
                    return Err(ReservationError::IdempotencyConflict);
                }
                Ok(ReservationOutcome::Replayed { remaining: state.remaining })
            }
            ttl_store::TtlEntry::Vacant(vac) => {
                if amount > state.remaining {
                    return Err(ReservationError::LimitOverrun);
                }
                let seq = state
                    .next_seq
                    .try_next()
                    .map_err(|_| ReservationError::SequenceExhausted)?;
                state.remaining -= amount;
                let _ = vac.insert(amount, seq);
                Ok(ReservationOutcome::Reserved { remaining: state.remaining })
            }
        }
    }

    pub fn remaining(&self) -> Result<u64, ReservationError> {
        let guard = self.state.lock().map_err(|_| ReservationError::StatePoisoned)?;
        Ok(guard.remaining)
    }
}"""


def _format_toml_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, list):
        return "[" + ", ".join(_format_toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        items = ", ".join(f"{k} = {_format_toml_value(v)}" for k, v in value.items())
        return f"{{ {items} }}"
    raise TypeError(f"unsupported TOML value: {value!r}")


def _resolve_dependency_spec(
    name: str,
    spec: object,
    ws_deps: dict[str, object],
) -> object:
    if isinstance(spec, dict) and spec.get("workspace") is True:
        if name not in ws_deps:
            raise KeyError(f"workspace dependency `{name}` not found in exercises/Cargo.toml")
        ws_spec = ws_deps[name]
        resolved: dict[str, object] = (
            {"version": ws_spec} if isinstance(ws_spec, str) else dict(ws_spec)
        )
        if "path" in resolved:
            resolved["path"] = (EXERCISES_DIR / str(resolved["path"])).resolve().as_posix()
        for key, value in spec.items():
            if key == "workspace":
                continue
            if key == "features" and "features" in resolved:
                merged = list(dict.fromkeys([*resolved["features"], *value]))
                resolved["features"] = merged
            else:
                resolved[key] = value
        if list(resolved.keys()) == ["version"]:
            return resolved["version"]
        return resolved

    if isinstance(spec, dict) and "path" in spec:
        resolved = dict(spec)
        resolved["path"] = (EX06_DIR / str(resolved["path"])).resolve().as_posix()
        return resolved

    return spec


def _write_standalone_manifest(dest_dir: pathlib.Path) -> None:
    with (EXERCISES_DIR / "Cargo.toml").open("rb") as ws_file:
        ws_toml = tomllib.load(ws_file)
    with (EX06_DIR / "Cargo.toml").open("rb") as crate_file:
        crate_toml = tomllib.load(crate_file)

    ws_pkg = ws_toml.get("workspace", {}).get("package", {})
    ws_deps = ws_toml.get("workspace", {}).get("dependencies", {})

    lines: list[str] = ["[package]"]
    for key, value in crate_toml["package"].items():
        if isinstance(value, dict) and value.get("workspace") is True:
            if key not in ws_pkg:
                raise KeyError(f"workspace.package.{key} not found in exercises/Cargo.toml")
            value = ws_pkg[key]
        lines.append(f"{key} = {_format_toml_value(value)}")

    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        deps = crate_toml.get(section)
        if not deps:
            continue
        lines.append("")
        lines.append(f"[{section}]")
        for dep_name, dep_spec in deps.items():
            resolved = _resolve_dependency_spec(dep_name, dep_spec, ws_deps)
            lines.append(f"{dep_name} = {_format_toml_value(resolved)}")

    lines.append("")
    (dest_dir / "Cargo.toml").write_text("\n".join(lines), encoding="utf-8")
    shutil.copy2(EXERCISES_DIR / "Cargo.lock", dest_dir / "Cargo.lock")


class Ex06ReferenceSolutionRegressionTests(unittest.TestCase):
    """Verify valid Level 6 reference solutions pass `tests_tokens`, starter inventory stays at 39,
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

    def test_starter_inventory_has_39_tests(self) -> None:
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
            39,
            f"expected 39 starter tests (37 lib + 1 allocation_budgets + 1 drills), got {counts}",
        )

    def test_new_starter_tests_fail_on_todo_stubs(self) -> None:
        for test_name in (
            "protocol_dos::ssrf_graphql::tests::test_reservation_sequence_exhausted_fail_closed",
            "protocol_dos::parsing_cache::tests::test_cache_key_request_debug_redacts_headers",
            "milestone::debug_redaction_tests::test_gateway_request_debug_redacts_headers",
        ):
            with self.subTest(test=test_name):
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
                        "--",
                        "--exact",
                        test_name,
                    ],
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"{test_name} must fail on starter stub")
                self.assertIn("0 passed; 1 failed", proc.stdout)
                self.assertIn("not yet implemented", proc.stdout)

    def test_reference_recovery_overflow_and_atomic_commit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ex06_recovery_parity_") as tmp:
            dest = pathlib.Path(tmp) / "ex-06-web-security"
            shutil.copytree(EX06_DIR, dest)
            _write_standalone_manifest(dest)
            (dest / "src/modern_auth/scoped_token.rs").write_text(
                _SCOPED_TOKEN_REF + _RECOVERY_PARITY_TESTS,
                encoding="utf-8",
            )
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
                    "--",
                    "modern_auth::scoped_token::parity_regression_tests",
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
                f"recovery parity tests failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )
            self.assertIn("2 passed; 0 failed", proc.stdout)

    def test_reference_reservation_sequence_exhausted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ex06_res_seq_") as tmp:
            dest = pathlib.Path(tmp) / "ex-06-web-security"
            shutil.copytree(EX06_DIR, dest)
            _write_standalone_manifest(dest)
            ssrf_path = dest / "src/protocol_dos/ssrf_graphql.rs"
            ssrf_src = ssrf_path.read_text(encoding="utf-8")
            patched_ssrf = re.sub(
                r"impl IdempotentReservationGuard \{.*?\n\}(?=\n\nimpl ZeroizeOnDrop for IdempotentReservationGuard)",
                _RESERVATION_GUARD_REF,
                ssrf_src,
                count=1,
                flags=re.DOTALL,
            )
            self.assertNotEqual(
                patched_ssrf, ssrf_src, "IdempotentReservationGuard impl block must match"
            )
            ssrf_path.write_text(patched_ssrf, encoding="utf-8")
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
                    "--",
                    "protocol_dos::ssrf_graphql::tests::test_reservation_sequence_exhausted_fail_closed",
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
                f"reservation sequence test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )
            self.assertIn("1 passed; 0 failed", proc.stdout)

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
                        "--",
                        "modern_auth::tests_tokens",
                        "modern_auth::tests_webauthn",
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
