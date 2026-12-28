//! أخطاء التحقق من تأكيدات `WebAuthn` / `Passkeys`.

use thiserror::Error;

/// أخطاء التحقق من تأكيدات `WebAuthn` / `Passkeys`.
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WebAuthnError {
    /// معرّف المفتاح أو التحدّي فارغ أو غير صالح.
    #[error("token or parameter must not be empty")]
    EmptyTokenOrParameter,
    /// الأصل (`origin`) الممرَّر عند التهيئة غير صالح (ليس أصل `http://` أو `https://` مجردًا).
    #[error("WebAuthn expected origin is malformed or invalid")]
    InvalidOrigin,
    /// الأصل (`origin`) في تأكيد WebAuthn لا يطابق الأصل المتوقَّع قياسيًا.
    #[error("WebAuthn origin mismatch")]
    OriginMismatch,
    /// تم إرسال التأكيد من سياق عابر للأصول (`crossOrigin: true`) وهو غير مسموح.
    #[error("WebAuthn cross-origin assertion is not allowed")]
    CrossOriginNotAllowed,
    /// تجزئة معرّف الطرف المعتمِد (`rpIdHash`) لا تطابق القيمة المتوقَّعة.
    #[error("WebAuthn rpIdHash mismatch")]
    RpIdHashMismatch,
    /// التحدّي (`challenge`) غير معروف أو تم استهلاكه سابقًا (`Assertion Replay`).
    #[error("WebAuthn challenge is unknown or already consumed")]
    UnknownOrReplayedChallenge,
    /// محاولة تسجيل معرّف مفتاح `WebAuthn` مسجَّل مسبقًا.
    #[error("WebAuthn credential id is already registered")]
    DuplicateCredential,
    /// محاولة إصدار تحدّي `WebAuthn` نشط مسبقًا.
    #[error("WebAuthn challenge is already pending")]
    DuplicateChallenge,
    /// علم وجود المستخدم (`UP = 0x01`) غير مفعَّل في التأكيد.
    #[error("WebAuthn user presence (UP) flag missing")]
    UserPresenceMissing,
    /// علم التحقق من المستخدم (`UV = 0x04`) مطلوب ولكنه غير مفعَّل.
    #[error("WebAuthn user verification (UV) flag required")]
    UserVerificationRequired,
    /// معرّف المفتاح (`credential_id`) غير مسجّل لدى الطرف المعتمِد.
    #[error("unknown WebAuthn credential")]
    UnknownCredential,
    /// تم تجميد المفتاح مسبقًا بسبب اشتباه في استنساخه (`signCount` anomaly).
    #[error("WebAuthn credential is frozen due to suspected cloning")]
    CredentialFrozen,
    /// المفتاح لا ينتمي إلى الحساب المطالَب به (`Cross-Account Credential Binding`).
    #[error("WebAuthn credential does not belong to claimed user")]
    CredentialOwnerMismatch,
    /// امتلاء سعة مخزن التحدّيات المعلّقة أو المفاتيح المسجّلة (فشل مغلق).
    #[error("WebAuthn store capacity exceeded")]
    CapacityExceeded,
    /// اشتباه في استنساخ مفتاح عتادي بسبب عدم تقدّم `signCount`.
    #[error(
        "cloned authenticator suspected (stored signCount={stored_count}, received={received_count})"
    )]
    ClonedAuthenticatorSuspected {
        stored_count: u32,
        received_count: u32,
    },
    /// مهلة الصلاحية (`ttl_secs`) صفرية غير صالحة (فشل مغلق).
    #[error("WebAuthn challenge TTL must be greater than zero")]
    InvalidTtl,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل عند التهيئة.
    #[error("OS CSPRNG unavailable while initializing WebAuthn verifier")]
    RngUnavailable,
    /// المفتاح العام المسجَّل ليس مفتاح تحقق `Ed25519` صالحًا (أو نقطة ضعيفة الرتبة).
    #[error("WebAuthn credential public key is not a valid Ed25519 verifying key")]
    InvalidPublicKey,
    /// بيانات `authenticatorData` ناقصة (أقل من 37 بايت) أو غير متسقة مع الحقول المعلنة.
    #[error("WebAuthn authenticatorData is malformed or inconsistent")]
    MalformedAuthenticatorData,
    /// بيانات `clientDataJSON` غير صالحة أو لا تحمل نوع `webauthn.get`.
    #[error("WebAuthn clientDataJSON is malformed or invalid")]
    MalformedClientData,
    /// فشل التحقق الصارم من توقيع `Ed25519` على `authenticatorData || SHA-256(clientDataJSON)`.
    #[error("WebAuthn Ed25519 assertion signature verification failed")]
    InvalidSignature,
}
