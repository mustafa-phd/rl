//! تدريب 01 — تزوير علامة `Typestate` المغلقة وتجاوز `MFA` عبر حدود الوحدة (`E0423` / `E0308`).
//!
//! المهمة: أصلح دالة `complete_mfa_flow` فقط بحيث تمرّ الجلسة بمسار المصادقة القانوني (`verify_password`
//! ثم `verify_mfa`) لإرجاع `Ok(AuthSession<MfaVerified>)` دون محاولة تزوير `MfaVerified(())` أو تعديل وحدة `auth`.

#[cfg(not(test))]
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

    fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        std::hint::black_box(diff) == 0
    }

    pub trait PasswordVerifier: sealed::Sealed {
        fn verify_password(&self, password: &str) -> bool;
    }

    pub trait MfaVerifier: sealed::Sealed {
        fn verify_mfa(&self, otp_code: &str) -> bool;
    }

    pub struct ConstantTimePasswordVerifier(String);

    impl ConstantTimePasswordVerifier {
        pub fn new(expected: impl Into<String>) -> Self {
            Self(expected.into())
        }
    }

    impl sealed::Sealed for ConstantTimePasswordVerifier {}

    impl PasswordVerifier for ConstantTimePasswordVerifier {
        fn verify_password(&self, password: &str) -> bool {
            constant_time_eq(self.0.as_bytes(), password.as_bytes())
        }
    }

    pub struct ConstantTimeOtpVerifier(String);

    impl ConstantTimeOtpVerifier {
        pub fn new(expected: impl Into<String>) -> Self {
            Self(expected.into())
        }
    }

    impl sealed::Sealed for ConstantTimeOtpVerifier {}

    impl MfaVerifier for ConstantTimeOtpVerifier {
        fn verify_mfa(&self, otp_code: &str) -> bool {
            constant_time_eq(self.0.as_bytes(), otp_code.as_bytes())
        }
    }

    impl AuthSession<Unauthenticated> {
        pub fn new(session_id: impl Into<String>) -> Self {
            Self {
                session_id: session_id.into(),
                _state: PhantomData,
            }
        }

        pub fn verify_password(
            self,
            password: &str,
            verifier: &impl PasswordVerifier,
        ) -> Result<AuthSession<PasswordVerified>, &'static str> {
            if verifier.verify_password(password) {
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
        pub fn verify_mfa(
            self,
            otp_code: &str,
            verifier: &impl MfaVerifier,
        ) -> Result<AuthSession<MfaVerified>, &'static str> {
            if verifier.verify_mfa(otp_code) {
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

#[cfg(not(test))]
use auth::{
    AuthSession, ConstantTimeOtpVerifier, ConstantTimePasswordVerifier, MfaVerified, MfaVerifier,
    PasswordVerifier, Unauthenticated,
};
#[cfg(test)]
use crate::auth::{AuthSession, MfaVerified, MfaVerifier, PasswordVerifier, Unauthenticated};

pub fn complete_mfa_flow(
    session: AuthSession<Unauthenticated>,
    password: &str,
    pwd_verifier: &impl PasswordVerifier,
    otp_code: &str,
    mfa_verifier: &impl MfaVerifier,
) -> Result<AuthSession<MfaVerified>, &'static str> {
    // خطأ مقصود 1 (E0423): محاولة إنشاء علامة الحالة المغلقة `MfaVerified(())` خارج وحدة `auth`.
    let _forged_marker = MfaVerified(());

    let _ = (otp_code, mfa_verifier);
    let pwd_only = session.verify_password(password, pwd_verifier)?;

    // خطأ مقصود 2 (E0308): محاولة إعادة جلسة `PasswordVerified` مكان `MfaVerified` قبل اجتياز `MFA`.
    Ok(pwd_only)
}

#[cfg(not(test))]
fn main() {
    let pwd_verifier = ConstantTimePasswordVerifier::new("s3cr3t-pass");
    let mfa_verifier = ConstantTimeOtpVerifier::new("482910");
    let verified = complete_mfa_flow(
        AuthSession::new("sess-42"),
        "s3cr3t-pass",
        &pwd_verifier,
        "482910",
        &mfa_verifier,
    )
    .expect("mfa flow ok");
    assert_eq!(verified.rotate_signing_keys(), "rotated:rot-sess-42");
}
