//! الركيزة 4 (درس 11.5): جذر الثقة المثبَّت (`TrustedRootPolicy`) وإثبات مصدر البناء الموقَّع
//! (`SignedSlsaProvenance`) وتوقيع `HMAC-SHA256` المؤطَّر (`sign_slsa_attestation`).

/// بادئة فصل النطاق لتوقيع إثبات مصدر `SLSA` بـ `HMAC-SHA256`.
pub const SLSA_HMAC_DOMAIN: &[u8] = b"ex-11-hardening/slsa-attestation/v1";

/// مفتاح تحقق تشفيري بطول 32 بايت مثبَّت في [`TrustedRootPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyingKey([u8; 32]);

impl VerifyingKey {
    /// ينشئ مفتاح تحقق من مصفوفة ثابتة الطول (32 بايت).
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// يعيد البايتات الخام للمفتاح (32 بايت).
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// سياسة جذر الثقة المثبَّتة على الخادم (تفصل معرّف الباني المعتمد ومفتاح التحقق عن الإثبات الخارجي).
///
/// ```compile_fail,E0451
/// use ex_11_hardening::{TrustedRootPolicy, VerifyingKey};
///
/// let _forged = TrustedRootPolicy {
///     trusted_builder: String::from("evil"),
///     verifying_key: VerifyingKey::from_bytes([0u8; 32]),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedRootPolicy {
    trusted_builder: String,
    verifying_key: VerifyingKey,
}

impl TrustedRootPolicy {
    /// ينشئ جذر ثقة مثبّتًا يجمع معرّف الباني الموثوق ومفتاح التحقق المعتمد على الخادم.
    pub fn new(trusted_builder: impl Into<String>, verifying_key: VerifyingKey) -> Self {
        Self {
            trusted_builder: trusted_builder.into(),
            verifying_key,
        }
    }

    /// معرّف الباني الموثوق المثبَّت في سياسة الخادم.
    #[inline]
    pub fn trusted_builder(&self) -> &str {
        &self.trusted_builder
    }

    /// مفتاح التحقق المثبَّت في سياسة الخادم.
    #[inline]
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }
}

/// إثبات مصدر بناء موقَّع تشفيريًا (`SignedSlsaProvenance`) عبر `HMAC-SHA256` بحقول خاصة.
///
/// ```compile_fail,E0451
/// use ex_11_hardening::SignedSlsaProvenance;
///
/// let _forged = SignedSlsaProvenance {
///     artifact_name: String::from("edge-gw"),
///     expected_sha256: [0u8; 32],
///     builder_id: String::from("evil"),
///     signature_mac: [0u8; 32],
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSlsaProvenance {
    artifact_name: String,
    expected_sha256: [u8; 32],
    builder_id: String,
    signature_mac: [u8; 32],
}

impl SignedSlsaProvenance {
    /// ينشئ ظرف إثبات مصدر موقّع (`SignedSlsaProvenance`) من الحقول والتوقيع المحسوب.
    pub fn new(
        artifact_name: impl Into<String>,
        expected_sha256: [u8; 32],
        builder_id: impl Into<String>,
        signature_mac: [u8; 32],
    ) -> Self {
        Self {
            artifact_name: artifact_name.into(),
            expected_sha256,
            builder_id: builder_id.into(),
            signature_mac,
        }
    }

    /// يعيد اسم الثنائي المطالَب به داخل الظرف.
    #[inline]
    pub fn artifact_name(&self) -> &str {
        &self.artifact_name
    }

    /// يعيد بصمة `SHA-256` المتوقَّعة (32 بايت).
    #[inline]
    pub const fn expected_sha256(&self) -> &[u8; 32] {
        &self.expected_sha256
    }

    /// يعيد معرّف الباني داخل الظرف.
    #[inline]
    pub fn builder_id(&self) -> &str {
        &self.builder_id
    }

    /// يعيد توقيع `HMAC-SHA256` الخام (32 بايت).
    #[inline]
    pub const fn signature_mac(&self) -> &[u8; 32] {
        &self.signature_mac
    }
}

/// يحسب توقيع `HMAC-SHA256` القانوني لإثبات مصدر `SLSA` فوق الحقول المؤطَّرة بالطول.
pub fn sign_slsa_attestation(
    key: &[u8; 32],
    artifact_name: &str,
    builder_id: &str,
    expected_sha256: &[u8; 32],
) -> [u8; 32] {
    let framed_fields = [
        artifact_name.as_bytes(),
        builder_id.as_bytes(),
        expected_sha256.as_slice(),
    ];
    *secret_primitives::hmac_framing::compute_hs256_mac_framed(
        key,
        SLSA_HMAC_DOMAIN,
        &framed_fields,
    )
    .as_bytes()
}
