//! حارس هجوم خلط مزوّدي `OAuth` (`RFC 9207`) و`Login CSRF` ([`OAuthMixUpGuard`]).

use secret_primitives::SecretString;
use std::collections::HashMap;
use std::fmt;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// أخطاء حارس تدفق `OAuth` والتحقق من `iss` (`RFC 9207`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OAuthMixUpError {
    /// معرّف `state` أو الجلسة أو المصدِر فارغ أو غير صالح.
    #[error("token or parameter must not be empty")]
    EmptyTokenOrParameter,
    /// حالة تدفق `OAuth` (`state`) غير معروفة أو تم استهلاكها سابقًا.
    #[error("OAuth state is unknown or already consumed")]
    UnknownState,
    /// محاولة بدء تدفق `OAuth` بحالة `state` نشطة مسبقًا.
    #[error("OAuth state is already pending")]
    DuplicateState,
    /// الجلسة المرسلة في استدعاء `OAuth` لا تطابق الجلسة التي بدأت التدفق (`Login CSRF`).
    #[error("OAuth callback session does not match the session that initiated the flow")]
    SessionMismatch,
    /// معرّف المصدِر `iss` (`RFC 9207`) مفقود أو فارغ في استجابة التفويض.
    #[error("missing RFC 9207 issuer (iss) parameter in OAuth callback")]
    MissingIssuer,
    /// عدم تطابق معرّف المصدِر `iss` مع المصدِر المتوقَّع (`OAuth Mix-Up Attack`).
    #[error("OAuth issuer mismatch (expected '{expected}', received '{received}')")]
    IssuerMismatch { expected: String, received: String },
}

struct PendingOAuthState {
    session_id: SecretString,
    expected_issuer: String,
}

impl ZeroizeOnDrop for PendingOAuthState {}

impl fmt::Debug for PendingOAuthState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingOAuthState")
            .field("session_id", &self.session_id)
            .field("expected_issuer", &self.expected_issuer)
            .finish()
    }
}

/// حارس ضد هجوم `OAuth Mix-Up` و`Login CSRF` عبر ربط `state` بمعرّف الجلسة
/// والتحقق الحرفي من معرّف المصدِر `iss` وفق `RFC 9207`.
#[derive(Default)]
pub struct OAuthMixUpGuard {
    pending_states: HashMap<String, PendingOAuthState>,
}

impl Drop for OAuthMixUpGuard {
    fn drop(&mut self) {
        for (mut state, _pending) in self.pending_states.drain() {
            state.zeroize();
        }
    }
}

impl ZeroizeOnDrop for OAuthMixUpGuard {}

impl fmt::Debug for OAuthMixUpGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthMixUpGuard")
            .field("pending_states", &"[REDACTED]")
            .field("pending_states_count", &self.pending_states.len())
            .finish()
    }
}

impl OAuthMixUpGuard {
    /// ينشئ حارسًا جديدًا فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// دالة نقية للتحقق الحرفي الصارم من `iss` (`RFC 9207`) مقابل المصدِر المتوقَّع.
    pub fn verify_issuer(
        expected_issuer: &str,
        received_iss: Option<&str>,
    ) -> Result<(), OAuthMixUpError> {
        if expected_issuer.trim().is_empty() {
            return Err(OAuthMixUpError::EmptyTokenOrParameter);
        }
        let received = received_iss
            .filter(|s| !s.trim().is_empty())
            .ok_or(OAuthMixUpError::MissingIssuer)?;
        if received != expected_issuer {
            return Err(OAuthMixUpError::IssuerMismatch {
                expected: expected_issuer.to_string(),
                received: received.to_string(),
            });
        }
        Ok(())
    }

    /// يسجّل بداية تدفق `OAuth` بربط `state` الفريد بمعرّف الجلسة `session_id`
    /// وبالمصدِر المتوقَّع (`expected_issuer`).
    pub fn start_flow(
        &mut self,
        state: impl Into<String>,
        session_id: impl Into<String>,
        expected_issuer: impl Into<String>,
    ) -> Result<(), OAuthMixUpError> {
        let state = state.into();
        let session_id = SecretString::new(session_id);
        let expected_issuer = expected_issuer.into();
        if state.trim().is_empty()
            || session_id.as_str().trim().is_empty()
            || expected_issuer.trim().is_empty()
        {
            return Err(OAuthMixUpError::EmptyTokenOrParameter);
        }
        if self.pending_states.contains_key(&state) {
            return Err(OAuthMixUpError::DuplicateState);
        }
        self.pending_states.insert(
            state,
            PendingOAuthState {
                session_id,
                expected_issuer,
            },
        );
        Ok(())
    }

    /// يستهلك `state` لمرة واحدة (حتى عند الفشل)، ويتحقق من تطابق `session_id` بزمن ثابت (`Login CSRF`)،
    /// ثم يتحقق حرفيًا من معرّف المصدِر `iss` (`RFC 9207`).
    pub fn verify_callback(
        &mut self,
        state: &str,
        session_id: &str,
        received_iss: Option<&str>,
    ) -> Result<String, OAuthMixUpError> {
        let pending = self
            .pending_states
            .remove(state)
            .ok_or(OAuthMixUpError::UnknownState)?;
        if !bool::from(pending.session_id.as_bytes().ct_eq(session_id.as_bytes())) {
            return Err(OAuthMixUpError::SessionMismatch);
        }
        Self::verify_issuer(&pending.expected_issuer, received_iss)?;
        Ok(pending.expected_issuer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_oauth_state_implements_zeroize_on_drop() {
        rl_test_utils::assert_zeroize_on_drop::<PendingOAuthState>();
    }
}
