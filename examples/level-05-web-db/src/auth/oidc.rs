//! التحقق من مطالبات `OIDC` (`state` / `nonce` / `sub` / `iss` / `aud` / `azp` / `exp` / `nbf`).

use serde::{Deserialize, Serialize};
use thiserror::Error;
use token_primitives::InlineLabel;
use token_primitives::{
    DEFAULT_JWT_MAX_LEEWAY_SECS, JwtAudience as Audience, JwtError, MAX_ALLOWED_JWT_TOKEN_AGE_SECS,
    constant_time_eq,
};

use super::jwt::validate_temporal_and_max_ttl;

/// أخطاء التحقق من استجابة ومطالبات `OIDC`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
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
    #[error("OIDC expected issuer (iss) must not be empty")]
    EmptyIssuer,
    #[error("OIDC expected audience (aud) must not be empty")]
    EmptyAudience,
    #[error("OIDC expected authorized party (azp) must not be empty")]
    EmptyAuthorizedParty,
    #[error("OIDC clock leeway {leeway_secs}s exceeds maximum allowed {max_leeway_secs}s")]
    ExcessiveLeeway {
        leeway_secs: u64,
        max_leeway_secs: u64,
    },
    #[error("OIDC max_ttl_secs must be greater than zero")]
    ZeroMaxTtl,
    #[error("OIDC max_ttl_secs {max_ttl_secs}s exceeds maximum allowed {max_allowed_secs}s")]
    ExcessiveMaxTtl {
        max_ttl_secs: u64,
        max_allowed_secs: u64,
    },
    #[error("OIDC subject (sub) must not be empty")]
    EmptySubject,
    #[error("OIDC subject (sub) must be at most 255 ASCII characters")]
    InvalidSubject,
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
///
/// جميع الحقول خاصة ومحقَّقة عند البناء عبر [`OidcValidationPolicy::strict`] لمنع تمرير
/// قيم فارغة أو هوامش ساعة مفرطة عبر قوالب الهياكل المباشرة:
///
/// ```compile_fail,E0451
/// use level_05_web_db::auth::OidcValidationPolicy;
///
/// // ❌ خطأ ترجمة E0451: حقول OidcValidationPolicy خاصة ولا يمكن بناؤها مباشرة دون المرور عبر strict
/// let _forged = OidcValidationPolicy {
///     expected_state: "",
///     expected_nonce: "",
///     expected_iss: "",
///     expected_aud: "",
///     expected_azp: None,
///     now_unix: 0,
///     leeway_secs: u64::MAX,
///     max_ttl_secs: 0,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OidcValidationPolicy<'a> {
    expected_state: &'a str,
    expected_nonce: &'a str,
    expected_iss: &'a str,
    expected_aud: &'a str,
    /// الطرف المفوَّض المتوقّع (`azp`) عند تعدد الجماهير؛ إن كان `None` يُفترض أنه `expected_aud`.
    expected_azp: Option<&'a str>,
    now_unix: u64,
    leeway_secs: u64,
    max_ttl_secs: u64,
}

impl<'a> OidcValidationPolicy<'a> {
    /// ينشئ سياسة تحقق `OIDC` صارمة ومحقَّقة بالقيم الافتراضية الآمنة (`expected_azp: None`).
    ///
    /// يرفض السلاسل الفارغة أو المكوَّنة من مسافات لـ `state`/`nonce`/`iss`/`aud`، كما يرفض
    /// `leeway_secs > DEFAULT_JWT_MAX_LEEWAY_SECS` و`max_ttl_secs == 0`
    /// و`max_ttl_secs > MAX_ALLOWED_JWT_TOKEN_AGE_SECS`.
    #[allow(clippy::too_many_arguments)]
    pub fn strict(
        expected_state: &'a str,
        expected_nonce: &'a str,
        expected_iss: &'a str,
        expected_aud: &'a str,
        now_unix: u64,
        leeway_secs: u64,
        max_ttl_secs: u64,
    ) -> Result<Self, OidcError> {
        if expected_state.trim().is_empty() {
            return Err(OidcError::EmptyState);
        }
        if expected_nonce.trim().is_empty() {
            return Err(OidcError::EmptyNonce);
        }
        if expected_iss.trim().is_empty() {
            return Err(OidcError::EmptyIssuer);
        }
        if expected_aud.trim().is_empty() {
            return Err(OidcError::EmptyAudience);
        }
        if leeway_secs > DEFAULT_JWT_MAX_LEEWAY_SECS {
            return Err(OidcError::ExcessiveLeeway {
                leeway_secs,
                max_leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS,
            });
        }
        if max_ttl_secs == 0 {
            return Err(OidcError::ZeroMaxTtl);
        }
        if max_ttl_secs > MAX_ALLOWED_JWT_TOKEN_AGE_SECS {
            return Err(OidcError::ExcessiveMaxTtl {
                max_ttl_secs,
                max_allowed_secs: MAX_ALLOWED_JWT_TOKEN_AGE_SECS,
            });
        }
        Ok(Self {
            expected_state,
            expected_nonce,
            expected_iss,
            expected_aud,
            expected_azp: None,
            now_unix,
            leeway_secs,
            max_ttl_secs,
        })
    }

    /// يثبّت الطرف المفوَّض المتوقّع (`azp`) على سياسة التحقق بعد التأكد من عدم فراغه.
    pub fn with_expected_azp(mut self, expected_azp: &'a str) -> Result<Self, OidcError> {
        if expected_azp.trim().is_empty() {
            return Err(OidcError::EmptyAuthorizedParty);
        }
        self.expected_azp = Some(expected_azp);
        Ok(self)
    }

    pub const fn expected_state(&self) -> &'a str {
        self.expected_state
    }

    pub const fn expected_nonce(&self) -> &'a str {
        self.expected_nonce
    }

    pub const fn expected_iss(&self) -> &'a str {
        self.expected_iss
    }

    pub const fn expected_aud(&self) -> &'a str {
        self.expected_aud
    }

    pub const fn expected_azp(&self) -> Option<&'a str> {
        self.expected_azp
    }

    pub const fn now_unix(&self) -> u64 {
        self.now_unix
    }

    pub const fn leeway_secs(&self) -> u64 {
        self.leeway_secs
    }

    pub const fn max_ttl_secs(&self) -> u64 {
        self.max_ttl_secs
    }
}

/// يتحقق من مطابقة قيمة `state` في رد نداء OAuth/OIDC بزمن ثابت لمنع هجمات Login CSRF.
pub fn verify_oidc_state(expected_state: &str, received_state: &str) -> Result<(), OidcError> {
    if expected_state.trim().is_empty() || received_state.trim().is_empty() {
        return Err(OidcError::EmptyState);
    }

    if constant_time_eq(expected_state.as_bytes(), received_state.as_bytes()) {
        Ok(())
    } else {
        Err(OidcError::StateMismatch)
    }
}

/// يتحقق من جميع ثوابت `OIDC`: `state` و `nonce` (بزمن ثابت) و `sub` و `iss` و `aud` و `azp` و `exp` و `nbf`.
pub fn validate_oidc_claims(
    received_state: &str,
    claims: &OidcIdClaims,
    policy: &OidcValidationPolicy<'_>,
) -> Result<(), OidcError> {
    verify_oidc_state(policy.expected_state, received_state)?;

    if policy.expected_nonce.trim().is_empty() || claims.nonce.trim().is_empty() {
        return Err(OidcError::EmptyNonce);
    }
    if !constant_time_eq(policy.expected_nonce.as_bytes(), claims.nonce.as_bytes()) {
        return Err(OidcError::NonceMismatch);
    }

    if claims.sub.trim().is_empty() {
        return Err(OidcError::EmptySubject);
    }
    if claims.sub.len() > 255
        || !claims.sub.is_ascii()
        || claims.sub.bytes().any(|b| b.is_ascii_control())
        || claims.sub.trim() != claims.sub
    {
        return Err(OidcError::InvalidSubject);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn base_claims() -> OidcIdClaims {
        let now = 1_750_000_000;
        OidcIdClaims {
            sub: "user-sub-123".to_string(),
            iss: "https://idp.example.test".to_string(),
            aud: Audience::Single("client-web".to_string()),
            azp: None,
            nonce: "nonce-xyz".to_string(),
            iat: now,
            exp: now + 300,
            nbf: None,
        }
    }

    fn valid_policy() -> OidcValidationPolicy<'static> {
        let now = 1_750_000_000;
        OidcValidationPolicy::strict(
            "state-xyz",
            "nonce-xyz",
            "https://idp.example.test",
            "client-web",
            now,
            30,
            3_600,
        )
        .expect("valid strict OIDC policy")
    }

    #[test]
    fn validate_oidc_claims_rejects_control_chars_and_padded_whitespace_in_sub() {
        let policy = valid_policy();
        assert_eq!(
            validate_oidc_claims("state-xyz", &base_claims(), &policy),
            Ok(())
        );

        for invalid_sub in [
            "user\0id",
            "user\rid",
            "user\nid",
            "user\r\nid",
            "user\x1bid",
            "user\x7fid",
            "user\tid",
            "\0",
            "\x1b",
            " user-sub-123",
            "user-sub-123 ",
            " user-sub-123 ",
            "\tuser-sub-123",
            "user-sub-123\n",
        ] {
            let claims = OidcIdClaims {
                sub: invalid_sub.to_string(),
                ..base_claims()
            };
            assert_eq!(
                validate_oidc_claims("state-xyz", &claims, &policy),
                Err(OidcError::InvalidSubject),
                "sub {invalid_sub:?} must be rejected with InvalidSubject"
            );
        }
    }

    #[test]
    fn strict_policy_enforces_max_ttl_ceiling_boundary() {
        let now = 1_750_000_000;
        let max_valid = OidcValidationPolicy::strict(
            "state-xyz",
            "nonce-xyz",
            "https://idp.example.test",
            "client-web",
            now,
            30,
            MAX_ALLOWED_JWT_TOKEN_AGE_SECS,
        )
        .expect("exact MAX_ALLOWED_JWT_TOKEN_AGE_SECS boundary must be accepted");
        assert_eq!(max_valid.max_ttl_secs(), 86_400);
        assert_eq!(
            validate_oidc_claims("state-xyz", &base_claims(), &max_valid),
            Ok(())
        );

        assert_eq!(
            OidcValidationPolicy::strict(
                "state-xyz",
                "nonce-xyz",
                "https://idp.example.test",
                "client-web",
                now,
                30,
                0,
            ),
            Err(OidcError::ZeroMaxTtl)
        );
        assert_eq!(
            OidcValidationPolicy::strict(
                "state-xyz",
                "nonce-xyz",
                "https://idp.example.test",
                "client-web",
                now,
                30,
                MAX_ALLOWED_JWT_TOKEN_AGE_SECS + 1,
            ),
            Err(OidcError::ExcessiveMaxTtl {
                max_ttl_secs: 86_401,
                max_allowed_secs: 86_400,
            })
        );
    }

    #[test]
    fn verify_oidc_state_and_nonce_reject_whitespace_and_padded_mismatch() {
        for blank in ["", "   ", "\t\n"] {
            assert_eq!(
                verify_oidc_state(blank, blank),
                Err(OidcError::EmptyState),
                "matching blank state {blank:?} must be rejected"
            );
            assert_eq!(
                verify_oidc_state("state-xyz", blank),
                Err(OidcError::EmptyState)
            );
            assert_eq!(
                verify_oidc_state(blank, "state-xyz"),
                Err(OidcError::EmptyState)
            );
        }

        assert_eq!(
            verify_oidc_state("state-xyz", " state-xyz "),
            Err(OidcError::StateMismatch)
        );
        assert_eq!(
            verify_oidc_state(" state-xyz ", "state-xyz"),
            Err(OidcError::StateMismatch)
        );

        let policy = valid_policy();
        for blank_nonce in ["", "   ", "\t\n"] {
            let claims = OidcIdClaims {
                nonce: blank_nonce.to_string(),
                ..base_claims()
            };
            assert_eq!(
                validate_oidc_claims("state-xyz", &claims, &policy),
                Err(OidcError::EmptyNonce),
                "blank nonce {blank_nonce:?} must be rejected"
            );
        }

        let padded_nonce_claims = OidcIdClaims {
            nonce: " nonce-xyz ".to_string(),
            ..base_claims()
        };
        assert_eq!(
            validate_oidc_claims("state-xyz", &padded_nonce_claims, &policy),
            Err(OidcError::NonceMismatch)
        );
    }
}
