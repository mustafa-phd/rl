//! تدريب 01 — تزوير علامة `Typestate` المغلقة وتجاوز `MFA` عبر حدود الوحدة (`E0423` / `E0308`).
//!
//! المهمة: أصلح دالة `complete_mfa_flow` فقط بحيث تمرّ الجلسة بمسار المصادقة القانوني كاملًا
//! لإرجاع `Ok(AuthSession<MfaVerified>)` دون محاولة تزوير حالة الجلسة أو تعديل وحدة `auth`.

#[cfg(not(test))]
mod auth {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::marker::PhantomData;
    use std::sync::atomic::{AtomicU64, Ordering};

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

    fn rotate_session_id() -> String {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let mut h1 = RandomState::new().build_hasher();
        h1.write_u64(seq);
        let mut h2 = RandomState::new().build_hasher();
        h2.write_u64(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        format!("{:016x}{:016x}", h1.finish(), h2.finish())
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
        pub fn new(expected: impl Into<String>) -> Result<Self, &'static str> {
            let expected = expected.into();
            if expected.trim().is_empty() {
                return Err("empty password");
            }
            Ok(Self(expected))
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
        pub fn new(expected: impl Into<String>) -> Result<Self, &'static str> {
            let expected = expected.into();
            if expected.trim().is_empty() {
                return Err("empty otp");
            }
            Ok(Self(expected))
        }
    }

    impl sealed::Sealed for ConstantTimeOtpVerifier {}

    impl MfaVerifier for ConstantTimeOtpVerifier {
        fn verify_mfa(&self, otp_code: &str) -> bool {
            constant_time_eq(self.0.as_bytes(), otp_code.as_bytes())
        }
    }

    impl AuthSession<Unauthenticated> {
        pub fn new(session_id: impl Into<String>) -> Result<Self, &'static str> {
            let session_id = session_id.into();
            if session_id.trim().is_empty() {
                return Err("empty session id");
            }
            Ok(Self {
                session_id,
                _state: PhantomData,
            })
        }

        pub fn verify_password(
            self,
            password: &str,
            verifier: &impl PasswordVerifier,
        ) -> Result<AuthSession<PasswordVerified>, &'static str> {
            let _ = self.session_id;
            if verifier.verify_password(password) {
                Ok(AuthSession {
                    session_id: rotate_session_id(),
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
            let _ = self.session_id;
            if verifier.verify_mfa(otp_code) {
                Ok(AuthSession {
                    session_id: rotate_session_id(),
                    _state: PhantomData,
                })
            } else {
                Err("invalid mfa")
            }
        }

        #[allow(dead_code)]
        pub fn session_id(&self) -> &str {
            &self.session_id
        }
    }

    impl AuthSession<MfaVerified> {
        pub fn session_id(&self) -> &str {
            &self.session_id
        }

        pub fn rotate_signing_keys(&self) -> String {
            String::from("rotated:[REDACTED]")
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
    let _forged_marker = MfaVerified(());

    let _ = (otp_code, mfa_verifier);
    let pwd_only = session.verify_password(password, pwd_verifier)?;

    Ok(pwd_only)
}

#[cfg(not(test))]
fn main() {
    let pwd_verifier = ConstantTimePasswordVerifier::new("s3cr3t-pass").expect("non-empty pwd");
    let mfa_verifier = ConstantTimeOtpVerifier::new("482910").expect("non-empty otp");
    let verified = complete_mfa_flow(
        AuthSession::new("sess-42").expect("non-empty session id"),
        "s3cr3t-pass",
        &pwd_verifier,
        "482910",
        &mfa_verifier,
    )
    .expect("mfa flow ok");
    assert_ne!(verified.session_id(), "sess-42");
    assert_eq!(verified.rotate_signing_keys(), "rotated:[REDACTED]");
}
