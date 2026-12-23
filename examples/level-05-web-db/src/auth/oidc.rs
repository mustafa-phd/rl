//! التحقق من مطالبات `OIDC` (`state` / `nonce` / `iss` / `aud` / `azp` / `exp` / `nbf`).

use serde::{Deserialize, Serialize};
use thiserror::Error;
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
    InvalidAuthorizedParty { expected: String, actual: String },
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

/// سياسة التحقق الحتمية لمطالبات رد نداء `OIDC`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcValidationPolicy {
    pub expected_state: String,
    pub expected_nonce: String,
    pub expected_iss: String,
    pub expected_aud: String,
    /// الطرف المفوَّض المتوقّع (`azp`) عند تعدد الجماهير؛ إن كان `None` يُفترض أنه `expected_aud`.
    pub expected_azp: Option<String>,
    pub now_unix: u64,
    pub leeway_secs: u64,
    pub max_ttl_secs: u64,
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
    policy: &OidcValidationPolicy,
) -> Result<(), OidcError> {
    verify_oidc_state(&policy.expected_state, received_state)?;

    if policy.expected_nonce.is_empty() || claims.nonce.is_empty() {
        return Err(OidcError::EmptyNonce);
    }
    if !constant_time_eq(policy.expected_nonce.as_bytes(), claims.nonce.as_bytes()) {
        return Err(OidcError::NonceMismatch);
    }

    if claims.iss != policy.expected_iss {
        return Err(OidcError::Jwt(JwtError::InvalidIssuer {
            expected: policy.expected_iss.clone(),
            actual: claims.iss.clone(),
        }));
    }

    if !claims.aud.contains(&policy.expected_aud) {
        return Err(OidcError::Jwt(JwtError::InvalidAudience {
            expected: policy.expected_aud.clone(),
            actual: claims.aud.as_display_string(),
        }));
    }

    let expected_azp = policy
        .expected_azp
        .as_deref()
        .unwrap_or(&policy.expected_aud);
    if claims.aud.len() > 1 {
        let Some(ref azp) = claims.azp else {
            return Err(OidcError::MissingAuthorizedParty);
        };
        if azp != expected_azp {
            return Err(OidcError::InvalidAuthorizedParty {
                expected: expected_azp.to_string(),
                actual: azp.clone(),
            });
        }
    } else if let Some(ref azp) = claims.azp
        && azp != expected_azp
    {
        return Err(OidcError::InvalidAuthorizedParty {
            expected: expected_azp.to_string(),
            actual: azp.clone(),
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
