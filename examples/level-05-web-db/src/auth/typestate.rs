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
    base64url_encode_into(&payload_bytes, &mut out[..payload_b64_len])
        .map_err(|_| JwtError::InvalidBase64Url)?;
    out[payload_b64_len] = b'.';
    base64url_encode_into(mac.as_slice(), &mut out[payload_b64_len + 1..])
        .map_err(|_| JwtError::InvalidBase64Url)?;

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
#[derive(Debug, Clone, PartialEq, Eq)]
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
mod tests {
    use super::*;
    use rl_alloc_counter::{AllocDelta, CountingAllocator};
    use token_primitives::base64url_encode;

    #[global_allocator]
    static ALLOC: CountingAllocator = CountingAllocator::new();

    const TEST_ISS: &str = "https://auth.example.test";
    const TEST_AUD: &str = "level-05-api";

    fn sample_claims(now: u64) -> TokenClaims {
        TokenClaims {
            sub: "alice".to_string(),
            roles: vec!["viewer".to_string()],
            permissions: vec!["items:read".to_string()],
            iss: TEST_ISS.to_string(),
            aud: JwtAudience::Single(TEST_AUD.to_string()),
            iat: now.saturating_sub(10),
            exp: now.saturating_add(300),
        }
    }

    #[test]
    fn typestate_token_roundtrip_uses_real_system_clock_by_default() {
        let key = Hs256Key::new([0x2A; 32]);
        let now = crate::auth::current_unix_timestamp();
        let claims = sample_claims(now);

        let signed = sign_typestate_token(&key, &claims).unwrap();
        let unverified = UnverifiedToken::from_raw(signed.as_str());
        assert_eq!(format!("{unverified:?}"), "UnverifiedToken([REDACTED])");

        let verified = unverified.verify(&key, TEST_ISS, TEST_AUD).unwrap();
        assert_eq!(verified.subject(), "alice");
        assert!(verified.has_role("viewer"));
        assert!(!verified.has_role("admin"));
        assert!(verified.has_permission("items:read"));
        assert!(!verified.has_permission("items:delete"));
        assert_eq!(verified.expires_at(), claims.exp);
        assert_eq!(verified.claims(), &claims);
    }

    #[test]
    fn tampering_with_roles_permissions_or_exp_invalidates_token() {
        let key = Hs256Key::new([0x3B; 32]);
        let now = crate::auth::current_unix_timestamp();
        let signed = sign_typestate_token(&key, &sample_claims(now)).unwrap();
        let (_orig_payload_b64, orig_mac_b64) = signed.as_str().split_once('.').unwrap();

        let assert_tampered = |mutate: &dyn Fn(&mut TokenClaims)| {
            let mut claims = sample_claims(now);
            mutate(&mut claims);
            let tok = format!(
                "{}.{orig_mac_b64}",
                base64url_encode(&serde_json::to_vec(&claims).unwrap())
            );
            assert_eq!(
                UnverifiedToken::from_raw(tok)
                    .verify_at(&key, TEST_ISS, TEST_AUD, now)
                    .unwrap_err(),
                AuthError::Jwt(JwtError::InvalidSignature)
            );
        };

        // 1. التلاعب بحقل roles (ترقية الصلاحية إلى admin)
        assert_tampered(&|c| c.roles.push("admin".to_string()));
        // 2. التلاعب بحقل permissions
        assert_tampered(&|c| c.permissions.push("admin:write".to_string()));
        // 3. التلاعب بحقل exp (تمديد عمر الرمز)
        assert_tampered(&|c| c.exp = now.saturating_add(86_400));
    }

    #[test]
    fn swapping_unsigned_admin_payload_with_valid_signature_fails() {
        let key = Hs256Key::new([0x4C; 32]);
        let now = crate::auth::current_unix_timestamp();

        // الرمز A: مستخدم عادي موقّع بتوقيع سليم
        let token_a = sign_typestate_token(&key, &sample_claims(now)).unwrap();
        let (_payload_a_b64, valid_mac_a) = token_a.as_str().split_once('.').unwrap();

        // الرمز B: حمولة admin غير موقّعة
        let unsigned_admin_claims = TokenClaims {
            sub: "admin".to_string(),
            roles: vec!["admin".to_string(), "superadmin".to_string()],
            permissions: vec!["*".to_string()],
            iss: TEST_ISS.to_string(),
            aud: JwtAudience::Single(TEST_AUD.to_string()),
            iat: now.saturating_sub(10),
            exp: now.saturating_add(300),
        };
        let payload_b_b64 = base64url_encode(&serde_json::to_vec(&unsigned_admin_claims).unwrap());

        // محاولة دمج حمولة admin من B مع التوقيع الصالح من A -> يجب أن تفشل بـ InvalidSignature
        let mixed_token = format!("{payload_b_b64}.{valid_mac_a}");
        assert_eq!(
            UnverifiedToken::from_raw(mixed_token)
                .verify_at(&key, TEST_ISS, TEST_AUD, now)
                .unwrap_err(),
            AuthError::Jwt(JwtError::InvalidSignature)
        );
    }

    #[test]
    fn typestate_token_enforces_deterministic_expiration_boundary() {
        let key = Hs256Key::new([0x5D; 32]);
        let base_now = 1_800_000_000;
        let claims = sample_claims(base_now);
        let signed = sign_typestate_token(&key, &claims).unwrap();

        // صالح قبل حدّ الانتهاء بثانية واحدة
        let verified = UnverifiedToken::from_raw(signed.as_str())
            .verify_at(&key, TEST_ISS, TEST_AUD, claims.exp - 1)
            .unwrap();
        assert_eq!(verified.subject(), "alice");

        // منتهي الصلاحية عند الحدّ الدقيق now == exp
        assert_eq!(
            UnverifiedToken::from_raw(signed.as_str())
                .verify_at(&key, TEST_ISS, TEST_AUD, claims.exp)
                .unwrap_err(),
            AuthError::Jwt(JwtError::TokenExpired {
                exp: claims.exp,
                now: claims.exp,
            })
        );
    }

    #[test]
    fn typestate_token_rejects_future_dated_iat() {
        let key = Hs256Key::new([0x6E; 32]);
        let now = 1_800_000_000;
        let mut claims = sample_claims(now);
        claims.iat = now + 60;
        claims.exp = now + 600;
        let signed = sign_typestate_token(&key, &claims).unwrap();

        assert_eq!(
            UnverifiedToken::from_raw(signed.as_str())
                .verify_at(&key, TEST_ISS, TEST_AUD, now)
                .unwrap_err(),
            AuthError::Jwt(JwtError::InvalidIssuedAt {
                iat: claims.iat,
                exp: claims.exp,
                now,
            })
        );
    }

    #[test]
    fn typestate_token_rejects_inverted_iat_ge_exp() {
        let key = Hs256Key::new([0x7F; 32]);
        let now = 1_800_000_000;

        for (iat, exp) in [(now - 10, now - 10), (now - 5, now - 10)] {
            let mut claims = sample_claims(now);
            claims.iat = iat;
            claims.exp = exp;
            let signed = sign_typestate_token(&key, &claims).unwrap();

            assert_eq!(
                UnverifiedToken::from_raw(signed.as_str())
                    .verify_at(&key, TEST_ISS, TEST_AUD, now)
                    .unwrap_err(),
                AuthError::Jwt(JwtError::InvalidIssuedAt { iat, exp, now })
            );
        }
    }

    #[test]
    fn typestate_token_rejects_excessive_ttl() {
        let key = Hs256Key::new([0x81; 32]);
        let now = 1_800_000_000;
        let mut claims = sample_claims(now);
        claims.iat = now - 10;
        claims.exp = claims.iat + DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 1;
        let signed = sign_typestate_token(&key, &claims).unwrap();

        assert_eq!(
            UnverifiedToken::from_raw(signed.as_str())
                .verify_at(&key, TEST_ISS, TEST_AUD, now)
                .unwrap_err(),
            AuthError::Jwt(JwtError::TokenLifetimeExceeded {
                lifetime_secs: DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 1,
                max_token_age_secs: DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
            })
        );
    }

    #[test]
    fn forged_typestate_token_rejection_performs_zero_heap_allocations() {
        let key = Hs256Key::new([0x92; 32]);
        let now = 1_800_000_000;
        let claims = sample_claims(now);
        let signed = sign_typestate_token(&key, &claims).unwrap();
        let (payload_b64, _valid_mac_b64) = signed.as_str().split_once('.').unwrap();
        let forged_mac_b64 = base64url_encode(&[0xAA; 32]);
        let forged_token = UnverifiedToken::from_raw(format!("{payload_b64}.{forged_mac_b64}"));

        let (res, delta) =
            ALLOC.measure_allocs(|| forged_token.verify_at(&key, TEST_ISS, TEST_AUD, now));
        assert_eq!(res.unwrap_err(), AuthError::Jwt(JwtError::InvalidSignature));
        assert_eq!(
            delta,
            AllocDelta::ZERO,
            "UnverifiedToken::verify_at must perform zero heap allocations on forged-token rejection: {delta:?}"
        );
    }
}
