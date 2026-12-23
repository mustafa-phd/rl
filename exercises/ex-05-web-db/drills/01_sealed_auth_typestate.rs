//! تدريب 1 (درس 5.3 — `Sealed Typestate` للمصادقة):
//!
//! الخطأ المقصود (`E0308` / ختم السمة):
//! تمرير `AuthToken<Unverified>` مباشرةً إلى معالج محمي يشترط `&AuthToken<Verified>`
//! دون المرور عبر بوابة التحقق الأفينية `verify(...)`.
//!
//! المطلوب إصلاحه:
//! - لا تعدّل وحدة `auth_gate` ولا توقيع `protected_billing_handler`.
//! - أصلح `main` بحيث يتحوّل الرمز عبر `verify(...)` قبل تمريره للمعالج المحمي،
//!   وتأكّد من رفض الرمز المُلغى.
//!
//! للتحقق يدويًا:
//! `rustc --edition 2024 -D warnings exercises/ex-05-web-db/drills/01_sealed_auth_typestate.rs -o /tmp/drill01 && /tmp/drill01`

mod auth_gate {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait TokenState: sealed::Sealed {}

    pub struct Unverified(());
    pub struct Verified(());

    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Verified {}
    impl TokenState for Unverified {}
    impl TokenState for Verified {}

    pub struct AuthToken<S: TokenState> {
        subject: String,
        jti: String,
        _state: PhantomData<fn() -> S>,
    }

    impl AuthToken<Unverified> {
        pub fn from_raw(subject: &str, jti: &str) -> Self {
            Self {
                subject: subject.to_string(),
                jti: jti.to_string(),
                _state: PhantomData,
            }
        }

        pub fn verify(self, revoked: &[&str]) -> Result<AuthToken<Verified>, &'static str> {
            if self.jti.trim().is_empty() || revoked.contains(&self.jti.as_str()) {
                return Err("token revoked");
            }
            Ok(AuthToken {
                subject: self.subject,
                jti: self.jti,
                _state: PhantomData,
            })
        }
    }

    impl AuthToken<Verified> {
        pub fn subject(&self) -> &str {
            &self.subject
        }
    }
}

fn protected_billing_handler(token: &auth_gate::AuthToken<auth_gate::Verified>) -> String {
    format!("billing:{}", token.subject())
}

fn main() {
    let revoked = ["jti-stolen-99"];
    let raw = auth_gate::AuthToken::from_raw("svc-payments", "jti-live-01");

    // TODO: أصلح خطأ المترجم (E0308) عبر تحويل `raw` إلى `AuthToken<Verified>` بـ `verify(&revoked)`.
    let out = protected_billing_handler(&raw);
    assert_eq!(out, "billing:svc-payments");

    let stolen = auth_gate::AuthToken::from_raw("attacker", "jti-stolen-99");
    assert_eq!(stolen.verify(&revoked).err(), Some("token revoked"));
}
