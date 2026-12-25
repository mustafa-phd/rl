//! التحقق من مطالبات `OIDC` (`state` / `nonce` / `iss` / `aud` / `azp` / `exp` / `nbf`).

use serde::{Deserialize, Serialize};
use thiserror::Error;
use token_primitives::InlineLabel;
use token_primitives::{JwtAudience as Audience, JwtError, constant_time_eq};

use super::jwt::validate_temporal_and_max_ttl;

/// أخطاء التحقق من استجابة ومطالبات `OIDC`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OidcError {
    #[error(transparent)]
    Jwt(#[from] JwtError),
    #[error("OIDC state must not be empty")]
    EmptyState,
    #[error("OIDC state mismatch")]
    StateMismatch,
    #[error("OIDC nonce must not be empty")]
    EmptyNonce,
    #[error("OIDC nonce mismatch")]
    NonceMismatch,
    #[error("OIDC ID token with multiple audiences is missing required 'azp' claim")]
    MissingAuthorizedParty,
    #[error("authorized party (azp) mismatch: expected '{expected}', got '{actual}'")]
    InvalidAuthorizedParty {
        expected: InlineLabel,
        actual: InlineLabel,
    },
}

/// مطالبات رمز الهوية `OIDC ID Token` الأساسية (مع دعم `aud` المتعدد ومطالبة `azp` وفق OIDC Core §3.1.3.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcIdClaims {
    pub sub: String,
    pub iss: String,
    pub aud: Audience,
    #[serde(
        default,
        deserialize_with = "token_primitives::deserialize_non_null_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub azp: Option<String>,
    pub nonce: String,
    pub iat: u64,
    pub exp: u64,
    #[serde(
        default,
        deserialize_with = "token_primitives::deserialize_non_null_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub nbf: Option<u64>,
}

/// سياسة التحقق الحتمية المستعارة لمطالبات رد نداء `OIDC` دون تخصيصات كومة في المسار الساخن.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OidcValidationPolicy<'a> {
    pub expected_state: &'a str,
    pub expected_nonce: &'a str,
    pub expected_iss: &'a str,
    pub expected_aud: &'a str,
    /// الطرف المفوَّض المتوقّع (`azp`) عند تعدد الجماهير؛ إن كان `None` يُفترض أنه `expected_aud`.
    pub expected_azp: Option<&'a str>,
    pub now_unix: u64,
    pub leeway_secs: u64,
    pub max_ttl_secs: u64,
}

impl<'a> OidcValidationPolicy<'a> {
    /// ينشئ سياسة تحقق `OIDC` صارمة بالقيم الافتراضية الآمنة (`expected_azp: None`).
    pub const fn strict(
        expected_state: &'a str,
        expected_nonce: &'a str,
        expected_iss: &'a str,
        expected_aud: &'a str,
        now_unix: u64,
        leeway_secs: u64,
        max_ttl_secs: u64,
    ) -> Self {
        Self {
            expected_state,
            expected_nonce,
            expected_iss,
            expected_aud,
            expected_azp: None,
            now_unix,
            leeway_secs,
            max_ttl_secs,
        }
    }

    /// يثبّت الطرف المفوَّض المتوقّع (`azp`) على سياسة التحقق.
    pub const fn with_expected_azp(mut self, expected_azp: &'a str) -> Self {
        self.expected_azp = Some(expected_azp);
        self
    }
}

/// يتحقق من مطابقة قيمة `state` في رد نداء OAuth/OIDC بزمن ثابت لمنع هجمات Login CSRF.
pub fn verify_oidc_state(expected_state: &str, received_state: &str) -> Result<(), OidcError> {
    if expected_state.is_empty() || received_state.is_empty() {
        return Err(OidcError::EmptyState);
    }

    if constant_time_eq(expected_state.as_bytes(), received_state.as_bytes()) {
        Ok(())
    } else {
        Err(OidcError::StateMismatch)
    }
}

/// يتحقق من جميع ثوابت `OIDC`: `state` و `nonce` (بزمن ثابت) و `iss` و `aud` و `exp` و `nbf`.
pub fn validate_oidc_claims(
    received_state: &str,
    claims: &OidcIdClaims,
    policy: &OidcValidationPolicy<'_>,
) -> Result<(), OidcError> {
    verify_oidc_state(policy.expected_state, received_state)?;

    if policy.expected_nonce.is_empty() || claims.nonce.is_empty() {
        return Err(OidcError::EmptyNonce);
    }
    if !constant_time_eq(policy.expected_nonce.as_bytes(), claims.nonce.as_bytes()) {
        return Err(OidcError::NonceMismatch);
    }

    if claims.iss != policy.expected_iss {
        return Err(OidcError::Jwt(JwtError::InvalidIssuer {
            expected: InlineLabel::from_str_trunc(policy.expected_iss),
            actual: InlineLabel::from_str_trunc(&claims.iss),
        }));
    }

    if !claims.aud.contains(policy.expected_aud) {
        return Err(OidcError::Jwt(JwtError::InvalidAudience {
            expected: InlineLabel::from_str_trunc(policy.expected_aud),
            actual: claims.aud.to_inline_label(),
        }));
    }

    let expected_azp = policy.expected_azp.unwrap_or(policy.expected_aud);
    if claims.aud.len() > 1 {
        let Some(ref azp) = claims.azp else {
            return Err(OidcError::MissingAuthorizedParty);
        };
        if azp != expected_azp {
            return Err(OidcError::InvalidAuthorizedParty {
                expected: InlineLabel::from_str_trunc(expected_azp),
                actual: InlineLabel::from_str_trunc(azp),
            });
        }
    } else if let Some(ref azp) = claims.azp
        && azp != expected_azp
    {
        return Err(OidcError::InvalidAuthorizedParty {
            expected: InlineLabel::from_str_trunc(expected_azp),
            actual: InlineLabel::from_str_trunc(azp),
        });
    }

    validate_temporal_and_max_ttl(
        claims.iat,
        claims.nbf,
        claims.exp,
        policy.now_unix,
        policy.leeway_secs,
        policy.max_ttl_secs,
    )?;

    Ok(())
}
