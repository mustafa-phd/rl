//! تدريب 01 — تزوير علامة `Typestate` المغلقة وتجاوز `MFA` عبر حدود الوحدة (`E0423` / `E0308`).
//!
//! المهمة: أصلح دالة `main` فقط بحيث تمرّ الجلسة بمسار المصادقة القانوني (`verify_password` ثم
//! `verify_mfa`) للحصول على `AuthSession<MfaVerified>` وتنفيذ العملية الحساسة،
//! **دون تعديل وحدة `auth` أو كسر إغلاق `MfaVerified(())`**.

mod auth {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait SessionState: sealed::Sealed {}

    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(());

    impl sealed::Sealed for Unauthenticated {}
    impl sealed::Sealed for PasswordVerified {}
    impl sealed::Sealed for MfaVerified {}

    impl SessionState for Unauthenticated {}
    impl SessionState for PasswordVerified {}
    impl SessionState for MfaVerified {}

    pub struct AuthSession<State: SessionState> {
        session_id: String,
        _state: PhantomData<fn() -> State>,
    }

    impl AuthSession<Unauthenticated> {
        pub fn new(session_id: impl Into<String>) -> Self {
            Self {
                session_id: session_id.into(),
                _state: PhantomData,
            }
        }

        pub fn verify_password(self, ok: bool) -> Result<AuthSession<PasswordVerified>, &'static str> {
            if ok {
                Ok(AuthSession {
                    session_id: self.session_id,
                    _state: PhantomData,
                })
            } else {
                Err("invalid password")
            }
        }
    }

    impl AuthSession<PasswordVerified> {
        pub fn verify_mfa(self, ok: bool) -> Result<AuthSession<MfaVerified>, &'static str> {
            if ok {
                Ok(AuthSession {
                    session_id: format!("rot-{}", self.session_id),
                    _state: PhantomData,
                })
            } else {
                Err("invalid mfa")
            }
        }
    }

    impl AuthSession<MfaVerified> {
        pub fn rotate_signing_keys(&self) -> String {
            format!("rotated:{}", self.session_id)
        }
    }
}

use auth::{AuthSession, MfaVerified};

fn execute_privileged(session: &AuthSession<MfaVerified>) -> String {
    session.rotate_signing_keys()
}

fn main() {
    // خطأ مقصود 1 (E0423): محاولة إنشاء علامة الحالة المغلقة `MfaVerified(())` خارج وحدة `auth`.
    let _forged_marker = MfaVerified(());

    let pwd_only = AuthSession::new("sess-42")
        .verify_password(true)
        .expect("password ok");

    // خطأ مقصود 2 (E0308): محاولة استدعاء العملية الحساسة قبل اجتياز `MFA`.
    let audit = execute_privileged(&pwd_only);
    assert_eq!(audit, "rotated:rot-sess-42");
}
