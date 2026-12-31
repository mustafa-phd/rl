//! حارس هجوم خلط مزوّدي `OAuth` (`RFC 9207`) و`Login CSRF` ([`OAuthMixUpGuard`]).

use crate::key_domains::OAuthStateDomain;
use authority_primitives::HttpsIssuer;
use secret_primitives::SecretString;
use std::fmt;
use subtle::ConstantTimeEq;
use thiserror::Error;
use token_primitives::InlineLabel;
use ttl_store::OverflowPolicy;
use ttl_store::keyed::MonotonicKeyedTtlStore;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// السقف الافتراضي لعدد حالات `OAuth` المعلّقة في الذاكرة.
pub const DEFAULT_MAX_PENDING_OAUTH_STATES: usize = 10_000;

/// المهلة الافتراضية لصلاحية حالة تدفق `OAuth` بالثواني (`10` دقائق).
pub const DEFAULT_OAUTH_STATE_TTL_SECS: u64 = 600;

/// أخطاء حارس تدفق `OAuth` والتحقق من `iss` (`RFC 9207`).
#[non_exhaustive]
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
    /// معرّف المصدِر مخالف لقواعد `RFC 8414` / `RFC 9207` (يجب أن يكون `https://` دون `userinfo` أو استعلام أو جزء).
    #[error("invalid RFC 8414/9207 HTTPS issuer identifier")]
    InvalidIssuer,
    /// امتلاء سعة مخزن حالات `OAuth` المعلّقة (فشل مغلق).
    #[error("OAuth pending state store capacity exceeded")]
    CapacityExceeded,
    /// عدم تطابق معرّف المصدِر `iss` مع المصدِر المتوقَّع (`OAuth Mix-Up Attack`).
    #[error("OAuth issuer mismatch (expected '{expected}', received '{received}')")]
    IssuerMismatch {
        expected: InlineLabel,
        received: InlineLabel,
    },
    /// مهلة الصلاحية (`ttl_secs`) صفرية غير صالحة (فشل مغلق).
    #[error("OAuth state TTL must be greater than zero")]
    InvalidTtl,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل عند التهيئة.
    #[error("OS CSPRNG unavailable while initializing OAuth mix-up guard")]
    RngUnavailable,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct PendingOAuthState {
    session_id: SecretString,
    #[zeroize(skip)]
    expected_issuer: Option<HttpsIssuer>,
}

impl fmt::Debug for PendingOAuthState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingOAuthState")
            .field("session_id", &self.session_id)
            .field("expected_issuer", &self.expected_issuer)
            .finish()
    }
}

/// حارس ضد هجوم `OAuth Mix-Up` و`Login CSRF` عبر ربط `state` بمعرّف الجلسة
/// والتحقق الحرفي من معرّف المصدِر `iss` وفق `RFC 9207` داخل مخزن محدود السعة وواعٍ بالـ `TTL`.
#[derive(ZeroizeOnDrop)]
pub struct OAuthMixUpGuard {
    pending_states: MonotonicKeyedTtlStore<OAuthStateDomain, PendingOAuthState>,
}

impl fmt::Debug for OAuthMixUpGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthMixUpGuard")
            .field("pending_states", &self.pending_states)
            .finish()
    }
}

impl OAuthMixUpGuard {
    /// ينشئ حارسًا جديدًا فارغًا بالسعة الافتراضية دون `panic!`.
    pub fn try_new() -> Result<Self, OAuthMixUpError> {
        Self::try_with_capacity(DEFAULT_MAX_PENDING_OAUTH_STATES)
    }

    /// ينشئ حارسًا جديدًا فارغًا بسقف سعة صريح (فشل مغلق عند الامتلاء) دون `panic!`.
    pub fn try_with_capacity(max_states: usize) -> Result<Self, OAuthMixUpError> {
        Ok(Self {
            pending_states: MonotonicKeyedTtlStore::try_new(
                max_states,
                OverflowPolicy::RejectOnFull,
            )
            .map_err(|_| OAuthMixUpError::RngUnavailable)?,
        })
    }

    /// دالة نقية للتحقق الصارم من `iss` (`RFC 8414` و `RFC 9207`) مقابل المصدِر المتوقَّع.
    pub fn verify_issuer(
        expected_issuer: &str,
        received_iss: Option<&str>,
    ) -> Result<(), OAuthMixUpError> {
        if expected_issuer.trim().is_empty() {
            return Err(OAuthMixUpError::EmptyTokenOrParameter);
        }
        HttpsIssuer::validate_str(expected_issuer).map_err(|_| OAuthMixUpError::InvalidIssuer)?;
        let received = received_iss
            .filter(|s| !s.trim().is_empty())
            .ok_or(OAuthMixUpError::MissingIssuer)?;
        HttpsIssuer::validate_str(received).map_err(|_| OAuthMixUpError::InvalidIssuer)?;
        if received != expected_issuer {
            return Err(OAuthMixUpError::IssuerMismatch {
                expected: InlineLabel::from_str_trunc(expected_issuer),
                received: InlineLabel::from_str_trunc(received),
            });
        }
        Ok(())
    }

    /// يسجّل بداية تدفق `OAuth` بمهلة الصلاحية الافتراضية بربط `state` الفريد بمعرّف الجلسة
    /// `session_id` وبالمصدِر المتوقَّع (`expected_issuer`).
    pub fn start_flow(
        &mut self,
        state: &str,
        session_id: impl Into<String>,
        expected_issuer: impl Into<String>,
    ) -> Result<(), OAuthMixUpError> {
        let now_unix =
            crate::modern_auth::current_unix_secs().ok_or(OAuthMixUpError::InvalidTtl)?;
        self.start_flow_at(
            state,
            session_id,
            expected_issuer,
            now_unix,
            DEFAULT_OAUTH_STATE_TTL_SECS,
        )
    }

    /// يسجّل بداية تدفق `OAuth` بمهلة صلاحية صريحة (`ttl_secs`) عند اللحظة `now_unix`.
    pub fn start_flow_at(
        &mut self,
        state: &str,
        session_id: impl Into<String>,
        expected_issuer: impl Into<String>,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(), OAuthMixUpError> {
        let session_id = SecretString::new(session_id);
        let expected_issuer_raw = expected_issuer.into();
        if state.trim().is_empty()
            || session_id.as_str().trim().is_empty()
            || expected_issuer_raw.trim().is_empty()
        {
            return Err(OAuthMixUpError::EmptyTokenOrParameter);
        }
        let expected_issuer = HttpsIssuer::from_string(expected_issuer_raw)
            .map_err(|_| OAuthMixUpError::InvalidIssuer)?;
        let staged = self.pending_states.stage(now_unix);
        let deadline = staged
            .try_deadline(ttl_secs)
            .map_err(|_| OAuthMixUpError::InvalidTtl)?;
        if staged.contains_live(state) {
            return Err(OAuthMixUpError::DuplicateState);
        }
        staged
            .commit_insert_deadline(
                state,
                PendingOAuthState {
                    session_id,
                    expected_issuer: Some(expected_issuer),
                },
                deadline,
            )
            .map_err(|_| OAuthMixUpError::CapacityExceeded)?;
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
        let now_unix =
            crate::modern_auth::current_unix_secs().ok_or(OAuthMixUpError::UnknownState)?;
        self.verify_callback_at(state, session_id, received_iss, now_unix)
    }

    /// يستهلك `state` لمرة واحدة عند اللحظة `now_unix` مع رفض الحالات المنتهية صلاحيتها.
    pub fn verify_callback_at(
        &mut self,
        state: &str,
        session_id: &str,
        received_iss: Option<&str>,
        now_unix: u64,
    ) -> Result<String, OAuthMixUpError> {
        let staged = self.pending_states.stage(now_unix);
        if !staged.contains_live(state) {
            return Err(OAuthMixUpError::UnknownState);
        }
        let effective_now = staged.effective_now();
        drop(staged);
        let mut pending = self
            .pending_states
            .remove(state)
            .ok_or(OAuthMixUpError::UnknownState)?;
        if !bool::from(pending.session_id.as_bytes().ct_eq(session_id.as_bytes())) {
            return Err(OAuthMixUpError::SessionMismatch);
        }
        let expected_issuer = pending
            .expected_issuer
            .take()
            .ok_or(OAuthMixUpError::UnknownState)?;
        Self::verify_issuer(expected_issuer.as_str(), received_iss)?;
        let _ = self.pending_states.stage(effective_now).commit_watermark();
        Ok(expected_issuer.into_string())
    }

    /// يعيد آخر علامة مائية رتيبة مرصودة، أو `None` إذا لم يُرصد أي طابع زمني بعد.
    #[inline]
    pub fn watermark(&self) -> Option<u64> {
        self.pending_states.watermark()
    }

    /// يقلّم حالات `OAuth` المنتهية صلاحيتها عند اللحظة `now_unix` ويعيد عدد السجلات المُزالة
    /// (أو `0` عند فيضان أفق الصلاحية دون تعديل العلامة المائية).
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        self.pending_states
            .prune_expired_with_horizon(now_unix, DEFAULT_OAUTH_STATE_TTL_SECS)
    }

    /// يعيد عدد حالات `OAuth` المعلّقة المخزّنة حاليًا.
    pub fn pending_states_len(&self) -> usize {
        self.pending_states.len()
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
