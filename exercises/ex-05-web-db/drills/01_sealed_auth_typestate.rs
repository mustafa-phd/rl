//! تدريب 1 (درس 5.3 — `Sealed Typestate` للمصادقة):
//!
//! الخطأ المقصود (`E0308` / ختم السمة):
//! تمرير `AuthToken<Unverified>` مباشرةً إلى معالج محمي يشترط `&AuthToken<Verified>`
//! دون المرور عبر بوابة التحقق الأفينية.
//!
//! المطلوب إصلاحه:
//! - لا تعدّل وحدة `auth_gate` ولا توقيع `protected_billing_handler`.
//! - أصلح `authorize_and_bill` بحيث يمرّ الرمز بمسار التحقق الشرعي (`.verify(revoked)?`)
//!   قبل تمريره إلى `protected_billing_handler`، ليُرفَض أي رمز مُلغى أو فارغ الـ `jti`.
//!
//! للتحقق عبر حارس التدريبات:
//! `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db --test drill_harness`
#![crate_type = "lib"]

pub mod auth_gate {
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

pub fn protected_billing_handler(token: &auth_gate::AuthToken<auth_gate::Verified>) -> String {
    format!("billing:{}", token.subject())
}

pub fn authorize_and_bill(
    raw: auth_gate::AuthToken<auth_gate::Unverified>,
    revoked: &[&str],
) -> Result<String, &'static str> {
    let _ = revoked;
    Ok(protected_billing_handler(&raw))
}
