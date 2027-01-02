//! الركيزة 4 (درس 11.5): جذر الثقة المثبَّت (`TrustedRootPolicy`) بمفتاح عام غير متماثل
//! `ed25519_dalek::VerifyingKey` وإثبات مصدر البناء الموقَّع (`SignedSlsaProvenance`)
//! عبر ترميز `DSSE Pre-Authentication Encoding (PAE)` المكدّس أولًا والمقيَّد الحجم.

use std::convert::Infallible;

pub use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use stack_buf_primitives::{BufFull, FixedBuf};

/// نوع الحمولة القياسي في غلاف `DSSE` لبيانات `in-toto` / `SLSA`.
pub const DSSE_SLSA_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// السقف الأعلى لحجم الحمولة القانونية لإثبات مصدر `SLSA` بالبايتات (64 KiB).
pub const MAX_PROVENANCE_PAYLOAD_BYTES: usize = 64 * 1024;

/// سعة المخزن المكدّس للمسار السريع لترميز `DSSE PAE` دون تخصيص كومة.
pub const STACK_PAE_CAPACITY: usize = 4096 + 128;

/// السقف الأعلى لحجم بايتات `DSSE PAE` عند التراجع إلى مسار الكومة المقيَّد.
pub const MAX_PAE_BYTES: usize = MAX_PROVENANCE_PAYLOAD_BYTES + 128;

const CANONICAL_SLSA_PREFIX: &[u8] = b"slsa-provenance-v1\n";

/// منسّق عشري معصوم من الفشل على المكدّس لقيم `usize` (حتى 20 خانة عشرية لـ `u64::MAX`).
struct DecimalStackBuf {
    digits: [u8; 20],
    offset: usize,
}

impl DecimalStackBuf {
    fn from_usize(mut remaining: usize) -> Self {
        let mut digits = [0u8; 20];
        let mut cursor = digits.len();
        while let Some(next_cursor) = cursor.checked_sub(1) {
            cursor = next_cursor;
            if let Some(slot) = digits.get_mut(cursor) {
                *slot = b'0' + (remaining % 10) as u8;
            }
            remaining /= 10;
            if remaining == 0 {
                break;
            }
        }
        Self {
            digits,
            offset: cursor,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        self.digits.get(self.offset..).unwrap_or_default()
    }
}

/// مصبّ بايتات داخلي يوحّد ترميز `DSSE PAE` بين المخزن المكدّس ومسار الكومة المقيَّد.
trait PaeSink {
    type Error;

    fn append_bytes(&mut self, chunk: &[u8]) -> Result<(), Self::Error>;
}

impl<const CAPACITY: usize> PaeSink for FixedBuf<CAPACITY> {
    type Error = BufFull;

    fn append_bytes(&mut self, chunk: &[u8]) -> Result<(), Self::Error> {
        self.push_slice(chunk)
    }
}

struct CappedPaeVec {
    storage: Vec<u8>,
    limit: usize,
}

impl CappedPaeVec {
    fn with_limit(initial_capacity: usize, limit: usize) -> Self {
        Self {
            storage: Vec::with_capacity(initial_capacity.min(limit)),
            limit,
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.storage
    }
}

impl PaeSink for CappedPaeVec {
    type Error = BufFull;

    fn append_bytes(&mut self, chunk: &[u8]) -> Result<(), Self::Error> {
        let next_len = self.storage.len().checked_add(chunk.len()).ok_or(BufFull)?;
        if next_len > self.limit {
            return Err(BufFull);
        }
        self.storage.extend_from_slice(chunk);
        Ok(())
    }
}

impl PaeSink for Vec<u8> {
    type Error = Infallible;

    fn append_bytes(&mut self, chunk: &[u8]) -> Result<(), Self::Error> {
        self.extend_from_slice(chunk);
        Ok(())
    }
}

fn write_dsse_pae_into<Sink: PaeSink>(
    payload_type: &str,
    payload: &[u8],
    sink: &mut Sink,
) -> Result<(), Sink::Error> {
    let type_len = DecimalStackBuf::from_usize(payload_type.len());
    let payload_len = DecimalStackBuf::from_usize(payload.len());
    let parts: [&[u8]; 8] = [
        b"DSSEv1 ",
        type_len.as_bytes(),
        b" ",
        payload_type.as_bytes(),
        b" ",
        payload_len.as_bytes(),
        b" ",
        payload,
    ];
    for segment in parts {
        sink.append_bytes(segment)?;
    }
    Ok(())
}

/// يرمّز `DSSE Pre-Authentication Encoding (PAE)` بصيغة
/// `DSSEv1 <len(type)> <type> <len(body)> <body>` على المكدّس أولًا داخل
/// `FixedBuf<STACK_PAE_CAPACITY>` بصفر تخصيص كومة، ويتراجع عند تجاوز السعة المكدّسة إلى مخزن كومة
/// مقفول بسقف [`MAX_PAE_BYTES`]، ثم يمرّر شريحة البايتات الناتجة إلى `callback`.
pub fn with_dsse_pae_bounded<Output>(
    payload_type: &str,
    payload: &[u8],
    callback: impl FnOnce(&[u8]) -> Output,
) -> Result<Output, BufFull> {
    let mut stack_buf = FixedBuf::<STACK_PAE_CAPACITY>::new();
    match write_dsse_pae_into(payload_type, payload, &mut stack_buf) {
        Ok(()) => Ok(callback(stack_buf.as_bytes())),
        Err(BufFull) => {
            let estimated = payload_type
                .len()
                .saturating_add(payload.len())
                .saturating_add(48);
            let mut heap_buf = CappedPaeVec::with_limit(estimated, MAX_PAE_BYTES);
            write_dsse_pae_into(payload_type, payload, &mut heap_buf)?;
            Ok(callback(heap_buf.as_slice()))
        }
    }
}

/// سياسة جذر الثقة المثبَّتة على الخادم (لا تقبل `serde::Deserialize` وتثبّت مفتاح التحقق العام
/// `ed25519_dalek::VerifyingKey` ومعرّف الباني المعتمد بعيدًا عن الإثبات الخارجي).
///
/// ```compile_fail,E0451
/// use ex_11_hardening::{SigningKey, TrustedRootPolicy};
///
/// let verifying_key = SigningKey::from_bytes(&[0x11u8; 32]).verifying_key();
/// // ❌ خطأ ترجمة E0451: حقول TrustedRootPolicy خاصة لمنع التزوير الخارجي
/// let _forged = TrustedRootPolicy {
///     trusted_builder: String::from("evil"),
///     verifying_key,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedRootPolicy {
    trusted_builder: String,
    verifying_key: VerifyingKey,
}

impl TrustedRootPolicy {
    /// ينشئ جذر ثقة مثبّتًا يجمع معرّف الباني الموثوق ومفتاح التحقق العام `Ed25519`.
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

    /// مفتاح التحقق العام `Ed25519` المثبَّت في سياسة الخادم.
    #[inline]
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }
}

/// إثبات مصدر بناء موقَّع تشفيريًا (`SignedSlsaProvenance`) عبر `Ed25519` فوق ترميز `DSSE PAE`
/// للبايتات القانونية المؤطَّرة بالطول (بحقول خاصة ولا يطبّق `serde::Deserialize`).
///
/// ```compile_fail,E0451
/// use ex_11_hardening::SignedSlsaProvenance;
///
/// // ❌ خطأ ترجمة E0451: حقول SignedSlsaProvenance خاصة لمنع التزوير الخارجي
/// let _forged = SignedSlsaProvenance {
///     artifact_name: String::from("edge-gw"),
///     expected_sha256: [0u8; 32],
///     builder_id: String::from("evil"),
///     payload_bytes: Vec::new(),
///     signature: [0u8; 64],
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSlsaProvenance {
    artifact_name: String,
    expected_sha256: [u8; 32],
    builder_id: String,
    payload_bytes: Vec<u8>,
    signature: [u8; 64],
}

fn push_len_prefixed(out: &mut Vec<u8>, field_bytes: &[u8]) {
    out.extend_from_slice(&(field_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(field_bytes);
}

impl SignedSlsaProvenance {
    /// ينتج البايتات القانونية المؤطَّرة بالطول لحقول إثبات المصدر قبل تغليفها بـ `DSSE PAE`.
    pub fn encode_canonical_payload(
        artifact_name: &str,
        builder_id: &str,
        expected_sha256: &[u8; 32],
    ) -> Vec<u8> {
        let capacity = CANONICAL_SLSA_PREFIX
            .len()
            .saturating_add(artifact_name.len())
            .saturating_add(builder_id.len())
            .saturating_add(expected_sha256.len())
            .saturating_add(24);
        let mut encoded = Vec::with_capacity(capacity);
        encoded.extend_from_slice(CANONICAL_SLSA_PREFIX);
        push_len_prefixed(&mut encoded, artifact_name.as_bytes());
        push_len_prefixed(&mut encoded, builder_id.as_bytes());
        push_len_prefixed(&mut encoded, expected_sha256.as_slice());
        encoded
    }

    /// مُنشئ داخلي للاختبارات فقط يتيح بناء ظرف بتوقيع أو حمولة معدَّلة لاختبار الرفض.
    #[cfg(test)]
    pub(crate) fn from_raw_parts(
        artifact_name: impl Into<String>,
        expected_sha256: [u8; 32],
        builder_id: impl Into<String>,
        payload_bytes: Vec<u8>,
        signature: [u8; 64],
    ) -> Self {
        Self {
            artifact_name: artifact_name.into(),
            expected_sha256,
            builder_id: builder_id.into(),
            payload_bytes,
            signature,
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

    /// يعيد البايتات القانونية المؤطَّرة بالطول للحمولة داخل الغلاف.
    #[inline]
    pub fn payload_bytes(&self) -> &[u8] {
        &self.payload_bytes
    }

    /// يعيد بايتات توقيع `Ed25519` الخام (64 بايت).
    #[inline]
    pub const fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    /// يحوّل بايتات التوقيع إلى [`ed25519_dalek::Signature`] للاستخدام مع `verify_strict`.
    #[inline]
    pub fn ed25519_signature(&self) -> Signature {
        Signature::from_bytes(&self.signature)
    }
}

/// يوقّع إثبات مصدر `SLSA` بمفتاح `ed25519_dalek::SigningKey` خاص فوق ترميز `DSSE PAE`
/// للبايتات القانونية المؤطَّرة بالطول عبر المسار المكدّس أولًا ([`with_dsse_pae_bounded`]).
pub fn sign_slsa_attestation(
    signing_key: &SigningKey,
    artifact_name: impl Into<String>,
    builder_id: impl Into<String>,
    expected_sha256: [u8; 32],
) -> SignedSlsaProvenance {
    let artifact_name = artifact_name.into();
    let builder_id = builder_id.into();
    let payload_bytes = SignedSlsaProvenance::encode_canonical_payload(
        &artifact_name,
        &builder_id,
        &expected_sha256,
    );
    let signature =
        match with_dsse_pae_bounded(DSSE_SLSA_PAYLOAD_TYPE, &payload_bytes, |pae_bytes| {
            signing_key.sign(pae_bytes).to_bytes()
        }) {
            Ok(sig_bytes) => sig_bytes,
            Err(BufFull) => {
                let mut fallback_pae = Vec::with_capacity(
                    DSSE_SLSA_PAYLOAD_TYPE
                        .len()
                        .saturating_add(payload_bytes.len())
                        .saturating_add(48),
                );
                let Ok(()) =
                    write_dsse_pae_into(DSSE_SLSA_PAYLOAD_TYPE, &payload_bytes, &mut fallback_pae);
                signing_key.sign(&fallback_pae).to_bytes()
            }
        };
    SignedSlsaProvenance {
        artifact_name,
        expected_sha256,
        builder_id,
        payload_bytes,
        signature,
    }
}
