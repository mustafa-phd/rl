//! مطالبات `JWT` المستعارة (`JwtClaimsRef`، `JwtAudienceRef`) وفك الترميز الصفري التخصيص مع خطّاف التحقق.

use super::header::{deserialize_borrowed_str, deserialize_non_null_borrowed_str};
use super::{
    DEFAULT_MAX_JWT_CLAIMS_BYTES, InlineLabel, JwtAudience, JwtClaims, JwtError, JwtTemporalClaims,
    JwtTemporalPolicy, JwtValidationPolicy, MAX_DECODED_JWT_CLAIMS_BYTES, deserialize_non_null_u64,
    validate_jwt_temporal_claims,
};
use crate::encoding::{base64url_decode_into, base64url_decoded_len_exact};
use serde::Deserialize;
use stack_buf_primitives::StackScratch;
use std::borrow::Cow;
use std::fmt;

pub(super) fn validate_expected_iss_aud(
    expected_iss: &str,
    expected_aud: &str,
) -> Result<(), JwtError> {
    if expected_iss.is_empty() {
        return Err(JwtError::InvalidIssuer {
            expected: InlineLabel::from_str_trunc("non-empty issuer"),
            actual: InlineLabel::from_str_trunc(expected_iss),
        });
    }
    if expected_aud.is_empty() {
        return Err(JwtError::InvalidAudience {
            expected: InlineLabel::from_str_trunc("non-empty audience"),
            actual: InlineLabel::from_str_trunc(expected_aud),
        });
    }
    Ok(())
}

/// مطالبة الجمهور المستعارة (`aud`) وفق RFC 7519 §4.1.3 دون أي تخصيص كومة للجمهور المفرد غير المهروب.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtAudienceRef<'a> {
    Single(Cow<'a, str>),
    Multiple(Vec<Cow<'a, str>>),
}

impl<'a> JwtAudienceRef<'a> {
    /// يعيد `true` إذا كان `expected` مطابقًا للجمهور المفرد أو أحد عناصر مصفوفة الجمهور.
    pub fn contains(&self, expected: &str) -> bool {
        match self {
            Self::Single(aud) => aud.as_ref() == expected,
            Self::Multiple(auds) => auds.iter().any(|aud| aud.as_ref() == expected),
        }
    }

    /// يبني ملصقًا مضمَّنًا على المكدّس ([`InlineLabel`]) بصفر تخصيصات كومة لرسائل الخطأ.
    pub fn to_inline_label(&self) -> InlineLabel {
        match self {
            Self::Single(aud) => InlineLabel::from_str_trunc(aud.as_ref()),
            Self::Multiple(auds) => InlineLabel::from_joined(auds, ","),
        }
    }

    /// يحوّل مطالبة الجمهور المستعارة إلى [`JwtAudience`] مملوكة بعد اجتياز جميع الفحوص.
    pub fn into_owned(self) -> JwtAudience {
        match self {
            Self::Single(aud) => JwtAudience::Single(aud.into_owned()),
            Self::Multiple(auds) => {
                JwtAudience::Multiple(auds.into_iter().map(Cow::into_owned).collect())
            }
        }
    }
}

struct BorrowedAudienceVisitor;

impl<'de> serde::de::Visitor<'de> for BorrowedAudienceVisitor {
    type Value = JwtAudienceRef<'de>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON string or array of strings for JWT aud")
    }

    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(JwtAudienceRef::Single(Cow::Borrowed(v)))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(JwtAudienceRef::Single(Cow::Owned(v.to_owned())))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(JwtAudienceRef::Single(Cow::Owned(v)))
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        #[derive(Deserialize)]
        #[serde(transparent)]
        struct BorrowedElem<'a>(
            #[serde(borrow, deserialize_with = "deserialize_borrowed_str")] Cow<'a, str>,
        );

        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(16));
        while let Some(elem) = seq.next_element::<BorrowedElem<'de>>()? {
            out.push(elem.0);
        }
        Ok(JwtAudienceRef::Multiple(out))
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for JwtAudienceRef<'a> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(BorrowedAudienceVisitor)
    }
}

/// مطالبات `JWT` المستعارة المفكوكة على المكدس دون تخصيص سلاسل كومة قبل فحص السياسة وإلغاء `jti`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct JwtClaimsRef<'a> {
    #[serde(borrow, deserialize_with = "deserialize_borrowed_str")]
    pub sub: Cow<'a, str>,
    #[serde(borrow, deserialize_with = "deserialize_borrowed_str")]
    pub iss: Cow<'a, str>,
    #[serde(borrow)]
    pub aud: JwtAudienceRef<'a>,
    #[serde(
        default,
        borrow,
        deserialize_with = "deserialize_non_null_borrowed_str",
        skip_serializing_if = "Option::is_none"
    )]
    pub jti: Option<Cow<'a, str>>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub iat: Option<u64>,
    pub exp: u64,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub nbf: Option<u64>,
}

impl<'a> JwtClaimsRef<'a> {
    /// يعير مطالبة صاحب الرمز (`sub`).
    pub fn sub(&self) -> &str {
        self.sub.as_ref()
    }

    /// يعير مطالبة المصدِر (`iss`).
    pub fn iss(&self) -> &str {
        self.iss.as_ref()
    }

    /// يعير مطالبة الجمهور (`aud`).
    pub fn aud(&self) -> &JwtAudienceRef<'a> {
        &self.aud
    }

    /// يعير معرّف الرمز (`jti`) إن وُجد.
    pub fn jti(&self) -> Option<&str> {
        self.jti.as_deref()
    }

    /// يعيد وقت الإصدار (`iat`) إن وُجد.
    pub const fn iat(&self) -> Option<u64> {
        self.iat
    }

    /// يعيد وقت الانتهاء (`exp`).
    pub const fn exp(&self) -> u64 {
        self.exp
    }

    /// يعيد وقت بدء الصلاحية (`nbf`) إن وُجد.
    pub const fn nbf(&self) -> Option<u64> {
        self.nbf
    }

    /// يحوّل المطالبات المستعارة إلى [`JwtClaims`] مملوكة بعد اجتياز التحقق وخطّاف الإلغاء.
    pub fn into_owned(self) -> JwtClaims {
        JwtClaims {
            sub: self.sub.into_owned(),
            iss: self.iss.into_owned(),
            aud: self.aud.into_owned(),
            jti: self.jti.map(Cow::into_owned),
            iat: self.iat,
            exp: self.exp,
            nbf: self.nbf,
        }
    }
}

/// يفك ترميز مطالبات `JWT` كشرائح مستعارة ([`JwtClaimsRef`]) على مخزن مكدسي ثابت دون تخصيص سلاسل
/// كومة، ويتحقق من `iss` و`aud` والثوابت الزمنية، ثم يستدعي خطّاف التحقق الإضافي `on_validated_claims`
/// (مثل فحص إلغاء `jti` بفشل مغلق) **قبل** تخصيص [`JwtClaims`] المملوكة.
pub fn decode_and_validate_jwt_claims_with_hook<E, F>(
    claims_b64: &str,
    policy: &JwtValidationPolicy<'_>,
    on_validated_claims: F,
) -> Result<JwtClaims, E>
where
    E: From<JwtError>,
    F: FnOnce(&JwtClaimsRef<'_>) -> Result<(), E>,
{
    validate_expected_iss_aud(policy.expected_iss(), policy.expected_aud())?;
    if claims_b64.len() > DEFAULT_MAX_JWT_CLAIMS_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: claims_b64.len(),
            max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
        }
        .into());
    }
    let decoded_len =
        base64url_decoded_len_exact(claims_b64.len()).ok_or(JwtError::InvalidBase64Url)?;
    let mut claims_scratch = StackScratch::<MAX_DECODED_JWT_CLAIMS_BYTES>::new();
    let claims_buf = claims_scratch
        .init_prefix_zeroed(decoded_len)
        .map_err(|_| JwtError::InvalidBase64Url)?;
    let claims_bytes =
        base64url_decode_into(claims_b64, claims_buf).map_err(|_| JwtError::InvalidBase64Url)?;
    let claims_ref: JwtClaimsRef<'_> =
        serde_json::from_slice(claims_bytes).map_err(|_| JwtError::InvalidJson)?;

    if claims_ref.iss() != policy.expected_iss() {
        return Err(JwtError::InvalidIssuer {
            expected: InlineLabel::from_str_trunc(policy.expected_iss()),
            actual: InlineLabel::from_str_trunc(claims_ref.iss()),
        }
        .into());
    }

    if !claims_ref.aud().contains(policy.expected_aud()) {
        return Err(JwtError::InvalidAudience {
            expected: InlineLabel::from_str_trunc(policy.expected_aud()),
            actual: claims_ref.aud().to_inline_label(),
        }
        .into());
    }

    let temporal_policy = JwtTemporalPolicy::new(
        policy.now_unix(),
        policy.exp_nbf_leeway_secs(),
        policy.iat_leeway_secs(),
        policy.max_token_age_secs(),
    )?;
    validate_jwt_temporal_claims(
        &JwtTemporalClaims {
            iat: claims_ref.iat(),
            nbf: claims_ref.nbf(),
            exp: claims_ref.exp(),
        },
        &temporal_policy,
    )?;

    on_validated_claims(&claims_ref)?;

    Ok(claims_ref.into_owned())
}
