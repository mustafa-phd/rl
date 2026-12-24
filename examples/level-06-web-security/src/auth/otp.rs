//! بدائيات التحقق ثابت الزمن لرموز `OTP` والعمل الوهمي الموحِّد للزمن ضد تعداد المستخدمين.

use token_primitives::{constant_time_dummy_work, constant_time_eq};

/// التحقق من رمز OTP بزمن ثابت.
pub fn verify_otp_constant_time(expected: &str, provided: &str) -> bool {
    constant_time_eq(expected.as_bytes(), provided.as_bytes())
}

/// عمل وهمي ثابت الزمن للحسابات غير الموجودة لتوحيد زمن الاستجابة ومنع تعداد المستخدمين
/// (User Enumeration Timing Oracle).
///
/// في الإنتاج يجب استبداله بتحقق `Argon2id` حقيقي مقابل تجزئة وهمية ثابتة بنفس معاملات
/// الذاكرة والزمن المستخدَمة للحسابات الحقيقية.
pub fn dummy_credential_work(password_attempt: &[u8]) -> bool {
    constant_time_dummy_work(password_attempt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_otp_constant_time_accepts_exact_match_and_rejects_mismatch() {
        assert!(verify_otp_constant_time("123456", "123456"));
        assert!(!verify_otp_constant_time("123456", "123457"));
        assert!(!verify_otp_constant_time("123456", "12345"));
    }

    #[test]
    fn dummy_credential_work_delegates_and_always_returns_false() {
        assert!(!dummy_credential_work(b""));
        assert!(!dummy_credential_work(b"wrong-password"));
        assert!(!dummy_credential_work(b"dummy-user-enum-timing-pad-32b!!"));
    }
}
