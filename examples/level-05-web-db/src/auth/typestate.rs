//! غلاف `Typestate` مختوم (`AuthToken<State>`) يفرض التحقق من الرمز وقت الترجمة.

use std::fmt;
use std::marker::PhantomData;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use token_primitives::{
    CtDigest32, DEFAULT_JWT_MAX_TOKEN_AGE_SECS, DEFAULT_MAX_JWT_CLAIMS_BYTES, Hs256Key,
    JwtAudience, JwtClaims, JwtError, JwtValidationPolicy, PrimitiveError, SecretString,
    StackScratch, base64url_decode_fixed, base64url_decode_into, base64url_encode_into,
    base64url_encoded_len, compute_hs256_mac_pae,
};
use zeroize::{Zeroize as _, Zeroizing};

use super::AuthError;
use super::jwks::{JwksProvider, JwksVerifier, MonotonicClock};
use super::jwt::validate_temporal_and_max_ttl;
use super::revocation::RevocationStore;

const TYPESTATE_TOKEN_DOMAIN: &[u8] = b"level-05:typestate-token:v1";

mod sealed {
    /// سمة داخلية خاصة تمنع أي وحدة خارجية من تنفيذ `TokenState` لحالة مزوّرة.
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر حالات `AuthToken<State>` في الحالات الشرعية داخل هذه الوحدة
/// وتربط كل حالة بحمولتها الخاصة وقت الترجمة دون أي `enum` تشغيلي أو `unreachable!()`.
pub trait TokenState: sealed::Sealed {
    /// نوع الحمولة المملوكة حصريًا لهذه الحالة.
    type Payload;
}

/// علامة حالة الرمز الخام غير المُتحقَّق منه (0 بايت، غير قابلة للإنشاء خارج الوحدة).
#[derive(Debug, PartialEq, Eq)]
pub struct Unverified(());

/// علامة حالة الرمز المُتحقَّق منه تشفيريًا وسياسيًا (0 بايت، غير قابلة للإنشاء خارج الوحدة).
#[derive(Debug, PartialEq, Eq)]
pub struct Verified(());

impl sealed::Sealed for Unverified {}
impl sealed::Sealed for Verified {}
impl TokenState for Unverified {
    type Payload = Zeroizing<String>;
}
impl TokenState for Verified {
    type Payload = JwtClaims;
}

/// غلاف `Typestate` محصّن للرمز يخزّن حمولة الحالة مباشرةً عبر `State::Payload`
/// ويستخدم `PhantomData<fn() -> State>` غير المالِكة حتى لا يسرّب `!Send`/`!Sync`.
///
/// يمنع استنساخ `AuthToken<Unverified>` للحفاظ على الاستهلاك الأفيني أحادي الاستخدام:
///
/// ```compile_fail,E0599
/// use level_05_web_db::auth::AuthToken;
///
/// let raw = AuthToken::from_raw("eyJ.eyJ.sig");
/// // ❌ لا يُترجم: AuthToken<Unverified> لا ينفّذ Clone للحفاظ على الاستهلاك الأفيني
/// let _dup = raw.clone();
/// ```
pub struct AuthToken<State: TokenState> {
    payload: State::Payload,
    _state: PhantomData<fn() -> State>,
}

impl fmt::Debug for AuthToken<Unverified> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthToken<Unverified>([REDACTED])")
    }
}

impl fmt::Debug for AuthToken<Verified> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AuthToken<Verified>")
            .field(&self.payload)
            .finish()
    }
}

impl Clone for AuthToken<Verified> {
    fn clone(&self) -> Self {
        Self {
            payload: self.payload.clone(),
            _state: PhantomData,
        }
    }
}

impl PartialEq for AuthToken<Verified> {
    fn eq(&self, other: &Self) -> bool {
        self.payload == other.payload
    }
}

impl Eq for AuthToken<Verified> {}

impl AuthToken<Unverified> {
    /// بوابة الدخول الوحيدة: تغليف رمز خام قادم من ترويسة `Authorization` داخل `Zeroizing<String>`.
    pub fn from_raw(raw: impl Into<String>) -> Self {
        Self {
            payload: Zeroizing::new(raw.into()),
            _state: PhantomData,
        }
    }

    /// انتقال أفيني (`Affine Transition`) يستهلك `AuthToken<Unverified>` بالملكية
    /// ولا ينتج `AuthToken<Verified>` إلا بعد نجاح التحقق الكامل عبر `JwksVerifier`.
    pub async fn verify_with_jwks<P: JwksProvider, C: MonotonicClock>(
        self,
        verifier: &JwksVerifier<P, C>,
        policy: &JwtValidationPolicy<'_>,
        revocations: Option<&dyn RevocationStore>,
    ) -> Result<AuthToken<Verified>, AuthError> {
        let claims = verifier
            .verify_jwt(&self.payload, policy, revocations)
            .await?;
        Ok(AuthToken {
            payload: claims,
            _state: PhantomData,
        })
    }
}

impl AuthToken<Verified> {
    /// يعيد المطالبات الموثَّقة للرمز (متاحة فقط على `AuthToken<Verified>` وقت الترجمة).
    pub fn claims(&self) -> &JwtClaims {
        &self.payload
    }
}

/// مطالبات رمز المصادقة الكاملة التي يغطّيها وسم `HMAC-SHA256` فوق ترميز `PAE` القياسي
/// (`sub`، `roles`، `permissions`، `iss`، `aud`، `iat`، `exp`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenClaims {
    pub sub: String,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
    pub iss: String,
    pub aud: JwtAudience,
    pub iat: u64,
    pub exp: u64,
}

/// يوقّع جميع مطالبات [`TokenClaims`] بوسم `HMAC-SHA256` فوق ترميز ما قبل المصادقة (`PAE`)
/// بفاصل نطاق صريح (`level-05:typestate-token:v1`) ويعيد رمزًا بصيغة `<payload_b64>.<mac_b64>`.
pub fn sign_typestate_token(
    key: &Hs256Key,
    claims: &TokenClaims,
) -> Result<SecretString, AuthError> {
    let mut payload_bytes = Zeroizing::new(Vec::with_capacity(256));
    serde_json::to_writer(&mut *payload_bytes, claims).map_err(|_| JwtError::InvalidJson)?;
    if payload_bytes.len() > DEFAULT_MAX_JWT_CLAIMS_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: payload_bytes.len(),
            max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
        }
        .into());
    }
    let mac = compute_hs256_mac_pae(key, &[TYPESTATE_TOKEN_DOMAIN, &payload_bytes]);
    let payload_b64_len =
        base64url_encoded_len(payload_bytes.len()).ok_or(JwtError::MalformedToken)?;
    let mac_b64_len =
        base64url_encoded_len(mac.as_slice().len()).ok_or(JwtError::MalformedToken)?;
    let total_len = payload_b64_len
        .checked_add(1)
        .and_then(|n| n.checked_add(mac_b64_len))
        .ok_or(JwtError::MalformedToken)?;

    let mut out = Zeroizing::new(vec![0u8; total_len]);
    let (payload_dst, rest) = out
        .split_at_mut_checked(payload_b64_len)
        .ok_or(JwtError::MalformedToken)?;
    let (dot_slot, mac_dst) = rest.split_first_mut().ok_or(JwtError::MalformedToken)?;
    base64url_encode_into(&payload_bytes, payload_dst).map_err(|_| JwtError::InvalidBase64Url)?;
    *dot_slot = b'.';
    base64url_encode_into(mac.as_slice(), mac_dst).map_err(|_| JwtError::InvalidBase64Url)?;

    String::from_utf8(std::mem::take(&mut *out))
        .map(SecretString::new)
        .map_err(|err| {
            let mut bytes = err.into_bytes();
            bytes.zeroize();
            JwtError::InvalidBase64Url.into()
        })
}

/// غلاف رمز خام غير موثَّق لا يكشف أي دوال لاستخراج الهوية أو الأدوار أو الصلاحيات،
/// ولا ينفّذ `Clone`؛ الطريق الوحيد للحصول على [`VerifiedToken`] هو استهلاكه عبر
/// [`Self::verify`] أو [`Self::verify_at`] بعد التحقق التشفيري الكامل من وسم `PAE`.
///
/// ```compile_fail,E0599
/// use level_05_web_db::auth::UnverifiedToken;
///
/// let raw = UnverifiedToken::from_raw("payload.mac");
/// // ❌ لا يُترجم: UnverifiedToken لا يكشف الهوية أو الأدوار قبل التحقق التشفيري
/// let _ = raw.roles();
/// ```
pub struct UnverifiedToken {
    raw: Zeroizing<String>,
}

impl fmt::Debug for UnverifiedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnverifiedToken([REDACTED])")
    }
}

/// رمز موثَّق تشفيريًا مربوط حصريًا بالحمولة التي اجتازت التحقق الثابت الزمن لوسم `HMAC-SHA256`
/// فوق `PAE` وفحص المُصدِر والجمهور وانتهاء الصلاحية.
///
/// الحقل الداخلي خاص فلا يمكن إنشاؤه مباشرةً من خارج هذه الوحدة:
///
/// ```compile_fail,E0451
/// use level_05_web_db::auth::{Audience, TokenClaims, VerifiedToken};
///
/// let forged = TokenClaims {
///     sub: "admin".to_string(),
///     roles: vec!["admin".to_string()],
///     permissions: vec!["*".to_string()],
///     iss: "https://auth.example.test".to_string(),
///     aud: Audience::Single("level-05-api".to_string()),
///     iat: 1_700_000_000,
///     exp: 1_700_000_600,
/// };
/// // ❌ خطأ ترجمة E0451: الحقل `claims` خاص فلا يمكن تزوير VerifiedToken مباشرةً
/// let _ = VerifiedToken { claims: forged };
/// ```
///
/// كما لا ينفّذ `Clone` للحفاظ على دلالة القدرة الأفينية (استعِر `&VerifiedToken` أو غلّفه بـ `Arc` عند الحاجة):
///
/// ```compile_fail,E0599
/// use level_05_web_db::auth::VerifiedToken;
///
/// fn forbid_clone(token: VerifiedToken) {
///     // ❌ خطأ ترجمة E0599: VerifiedToken لا ينفّذ Clone للحفاظ على دلالة القدرة الأفينية
///     let _dup = token.clone();
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedToken {
    claims: TokenClaims,
}

impl UnverifiedToken {
    /// بوابة الدخول الوحيدة لتغليف رمز خام غير موثَّق داخل ذاكرة تُصفَّر عند الإسقاط.
    pub fn from_raw(raw: impl Into<String>) -> Self {
        Self {
            raw: Zeroizing::new(raw.into()),
        }
    }

    /// يتحقق من التوقيع التشفيري (`PAE` + `HMAC-SHA256` بزمن ثابت) وجميع المطالبات
    /// اعتمادًا على ساعة النظام الحقيقية (`SystemTime::now()`).
    pub fn verify(
        self,
        key: &Hs256Key,
        expected_iss: &str,
        expected_aud: &str,
    ) -> Result<VerifiedToken, AuthError> {
        self.verify_at(
            key,
            expected_iss,
            expected_aud,
            super::current_unix_timestamp(),
        )
    }

    /// يتحقق من التوقيع التشفيري وجميع المطالبات عند طابع زمني حتمي `now_unix`
    /// لاختبار حدود انتهاء الصلاحية بدقة.
    pub fn verify_at(
        self,
        key: &Hs256Key,
        expected_iss: &str,
        expected_aud: &str,
        now_unix: u64,
    ) -> Result<VerifiedToken, AuthError> {
        let mut segments = self.raw.split('.');
        let payload_b64 = segments.next().ok_or(JwtError::MalformedToken)?;
        let mac_b64 = segments.next().ok_or(JwtError::MalformedToken)?;
        if segments.next().is_some() || payload_b64.is_empty() || mac_b64.is_empty() {
            return Err(JwtError::MalformedToken.into());
        }

        let rem = payload_b64.len() % 4;
        if rem == 1 {
            return Err(JwtError::InvalidBase64Url.into());
        }
        let decoded_len = (payload_b64.len() / 4) * 3
            + match rem {
                0 => 0,
                2 => 1,
                _ => 2,
            };
        if decoded_len > DEFAULT_MAX_JWT_CLAIMS_BYTES {
            return Err(JwtError::TokenTooLarge {
                actual: decoded_len,
                max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
            }
            .into());
        }

        let provided_mac_bytes = match base64url_decode_fixed::<32>(mac_b64) {
            Ok(bytes) => bytes,
            Err(PrimitiveError::InvalidBase64Url) => return Err(JwtError::InvalidBase64Url.into()),
            Err(_) => return Err(JwtError::InvalidSignature.into()),
        };
        let provided_mac = CtDigest32::new(provided_mac_bytes);

        let mut payload_scratch = StackScratch::<DEFAULT_MAX_JWT_CLAIMS_BYTES>::new();
        let payload_buf = payload_scratch
            .init_prefix_zeroed(decoded_len)
            .map_err(|_| JwtError::InvalidBase64Url)?;
        let payload_bytes = base64url_decode_into(payload_b64, payload_buf)
            .map_err(|_| JwtError::InvalidBase64Url)?;

        // التحقق الثابت الزمن من وسم HMAC-SHA256 فوق ترميز PAE قبل تحليل أي JSON أو تخصيص كومة.
        let expected_mac = compute_hs256_mac_pae(key, &[TYPESTATE_TOKEN_DOMAIN, payload_bytes]);
        if !bool::from(provided_mac.ct_eq(&expected_mac)) {
            return Err(JwtError::InvalidSignature.into());
        }

        // فك ترميز المطالبات حصريًا من البايتات التي اجتازت التحقق التشفيري.
        let claims: TokenClaims =
            serde_json::from_slice(payload_bytes).map_err(|_| JwtError::InvalidJson)?;

        if claims.sub.trim().is_empty() {
            return Err(JwtError::MalformedToken.into());
        }
        if claims.iss != expected_iss {
            return Err(JwtError::InvalidIssuer {
                expected: token_primitives::InlineLabel::from_str_trunc(expected_iss),
                actual: token_primitives::InlineLabel::from_str_trunc(&claims.iss),
            }
            .into());
        }
        if !claims.aud.contains(expected_aud) {
            return Err(JwtError::InvalidAudience {
                expected: token_primitives::InlineLabel::from_str_trunc(expected_aud),
                actual: claims.aud.to_inline_label(),
            }
            .into());
        }
        validate_temporal_and_max_ttl(
            claims.iat,
            None,
            claims.exp,
            now_unix,
            0,
            DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        )?;

        Ok(VerifiedToken { claims })
    }
}

impl VerifiedToken {
    /// يعيد جميع المطالبات الموثَّقة للرمز.
    pub fn claims(&self) -> &TokenClaims {
        &self.claims
    }

    /// يعيد معرّف الهوية (`sub`) الموثَّق.
    pub fn subject(&self) -> &str {
        &self.claims.sub
    }

    /// يعيد قائمة الأدوار (`roles`) الموثَّقة.
    pub fn roles(&self) -> &[String] {
        &self.claims.roles
    }

    /// يعيد قائمة الصلاحيات (`permissions`) الموثَّقة.
    pub fn permissions(&self) -> &[String] {
        &self.claims.permissions
    }

    /// يتحقق مما إذا كانت الأدوار الموثَّقة تحتوي على `role`.
    pub fn has_role(&self, role: &str) -> bool {
        self.claims.roles.iter().any(|r| r == role)
    }

    /// يتحقق مما إذا كانت الصلاحيات الموثَّقة تحتوي على `permission`.
    pub fn has_permission(&self, permission: &str) -> bool {
        self.claims.permissions.iter().any(|p| p == permission)
    }

    /// يعيد طابع انتهاء الصلاحية (`exp`) الموثَّق.
    pub fn expires_at(&self) -> u64 {
        self.claims.exp
    }
}

#[cfg(test)]
#[path = "typestate_tests.rs"]
mod tests;
