//! غلاف `Typestate` مختوم (`AuthToken<State>`) يفرض التحقق من الرمز وقت الترجمة.

use std::fmt;
use std::marker::PhantomData;

use token_primitives::{JwtClaims, JwtValidationPolicy};
use zeroize::Zeroizing;

use super::AuthError;
use super::jwks::{JwksProvider, JwksVerifier, MonotonicClock};
use super::revocation::RevocationStore;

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
