//! هياكل إثبات مصدر البناء (`SLSA Provenance`) وجذر الثقة (`TrustedRootPolicy`)
//! والظرف التدفّقي الموقّع (`SignedSlsaProvenance`).

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, de};
use stack_buf_primitives::BufFull;

use super::super::isolation::{MAX_PROVENANCE_PAYLOAD_BYTES, PolicyViolation};
use super::codec::{BorrowedSlsaProvenance, encode_canonical_provenance};
use super::pae::{encode_dsse_pae, with_dsse_pae_bounded};
use super::verify::verify_provenance_signature;

/// مكوّن برمجي داخل قائمة المكونات (`SBOM`).
///
/// لا يطبّق [`serde::Deserialize`] مباشرةً لمنع فك تسلسل مدخلات غير موثوقة خارج غلاف
/// [`SignedSlsaProvenance`] المحروس بـ `Verify-Before-Parse`:
///
/// ```compile_fail,E0277
/// use level_11_security::policy::SbomComponent;
///
/// fn assert_deserialize<'de, T: serde::Deserialize<'de>>() {}
/// // ❌ خطأ ترجمة E0277: لا يُسمح بفك تسلسل SbomComponent مباشرةً خارج SignedSlsaProvenance
/// assert_deserialize::<SbomComponent>();
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SbomComponent {
    pub name: String,
    pub version: String,
    pub sha256_hex: String,
}

/// نوع الحمولة القياسي في غلاف `DSSE` لبيانات `in-toto` / `SLSA`.
pub const DSSE_SLSA_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// السقف الأعلى لعدد مكونات `SBOM` المسموح بفك ترميزها داخل إثبات مصدر `SLSA` واحد.
pub const MAX_SBOM_COMPONENTS: usize = 256;

/// السقف الأعلى لطول أي حقل نصي واحد داخل إثبات مصدر `SLSA` أو مكوّن `SBOM` بالبايت.
pub const MAX_PROVENANCE_FIELD_LEN: usize = 256;

/// سياسة جذر الثقة المثبَّتة على الخادم (لا تقبل `Deserialize` من المدخلات غير الموثوقة).
///
/// تفصل هذه البنية قرار الثقة (معرّف الباني المعتمد ومفتاح التحقق `Ed25519`) عن
/// إثبات المصدر القادم من الخارج لمنع تزوير الثقة الذاتية.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedRootPolicy {
    trusted_builder: String,
    verifying_key: VerifyingKey,
}

impl TrustedRootPolicy {
    /// ينشئ جذر ثقة مثبّتًا يجمع معرّف الباني الموثوق ومفتاح التحقق `Ed25519` المعتمد على الخادم.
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

/// إثبات مصدر بناء مبسّط (`SLSA Provenance`) مرتبط بقائمة `SBOM` (مدخل غير موثوق قبل التحقق التشفيري).
///
/// لا يطبّق [`serde::Deserialize`] مباشرةً حتى تمرّ كل حمولة خارجية إجباريًا عبر غلاف
/// [`SignedSlsaProvenance`] والتحقق من توقيع `Ed25519` (`Verify-Before-Parse`) قبل أي فك ترميز:
///
/// ```compile_fail,E0277
/// use level_11_security::policy::SlsaProvenance;
///
/// fn assert_deserialize<'de, T: serde::Deserialize<'de>>() {}
/// // ❌ خطأ ترجمة E0277: لا يُسمح بفك تسلسل SlsaProvenance مباشرةً من مدخلات غير موثوقة
/// assert_deserialize::<SlsaProvenance>();
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SlsaProvenance {
    pub artifact_name: String,
    pub expected_sha256_hex: String,
    pub builder_id: String,
    pub sbom: Vec<SbomComponent>,
}

mod serde_signature64 {
    use serde::{Deserializer, Serializer, de};
    use stack_buf_primitives::FixedAscii;
    use token_primitives::hex_decode_fixed;

    pub fn serialize<S: Serializer>(sig: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
        let hex = FixedAscii::<128>::from_lower_hex(sig);
        serializer.serialize_str(hex.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        struct SigVisitor;

        impl<'de> de::Visitor<'de> for SigVisitor {
            type Value = [u8; 64];

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a 128-character hex-encoded 64-byte Ed25519 signature")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v.len() != 128 {
                    return Err(E::invalid_length(v.len(), &self));
                }
                hex_decode_fixed::<64>(v)
                    .ok_or_else(|| E::custom("invalid hex digit in Ed25519 signature"))
            }
        }

        deserializer.deserialize_str(SigVisitor)
    }

    pub(super) struct Signature64([u8; 64]);

    impl Signature64 {
        pub(super) fn into_bytes(self) -> [u8; 64] {
            self.0
        }
    }

    impl<'de> serde::Deserialize<'de> for Signature64 {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserialize(deserializer).map(Self)
        }
    }
}

/// غلاف داخلي يفرض سقف [`MAX_PROVENANCE_PAYLOAD_BYTES`] تدفّقيًا أثناء `Deserialize`
/// قبل تخصيص أي بايت إضافي فوق الحد الأقصى.
struct BoundedPayloadBytes(Vec<u8>);

impl<'de> Deserialize<'de> for BoundedPayloadBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BoundedBytesVisitor;

        impl<'de> de::Visitor<'de> for BoundedBytesVisitor {
            type Value = BoundedPayloadBytes;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(
                    f,
                    "a byte sequence of at most {MAX_PROVENANCE_PAYLOAD_BYTES} bytes"
                )
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                if v.len() > MAX_PROVENANCE_PAYLOAD_BYTES {
                    return Err(E::custom(format_args!(
                        "SLSA provenance payload too large: {} bytes exceeds max {} bytes",
                        v.len(),
                        MAX_PROVENANCE_PAYLOAD_BYTES
                    )));
                }
                Ok(BoundedPayloadBytes(v.to_vec()))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let initial_cap = seq.size_hint().unwrap_or(0).min(4096);
                let mut out = Vec::with_capacity(initial_cap);
                while let Some(byte) = seq.next_element::<u8>()? {
                    if out.len() >= MAX_PROVENANCE_PAYLOAD_BYTES {
                        return Err(de::Error::custom(format_args!(
                            "SLSA provenance payload exceeds max {MAX_PROVENANCE_PAYLOAD_BYTES} bytes"
                        )));
                    }
                    out.push(byte);
                }
                Ok(BoundedPayloadBytes(out))
            }
        }

        deserializer.deserialize_bytes(BoundedBytesVisitor)
    }
}

/// غلاف `DSSE` معتم لإثبات مصدر `SLSA` موقَّع بـ `Ed25519` فوق ترميز `DSSE PAE` للبايتات القانونية للحمولة.
///
/// يحمل هذا الغلاف البايتات الخام المقيَّدة (`payload_bytes`) والتوقيع (`signature`) فقط دون فك
/// شجرة [`SlsaProvenance`] مسبقًا، فيفرض سقف [`MAX_PROVENANCE_PAYLOAD_BYTES`] تدفّقيًا أثناء
/// `Deserialize` ثم يتحقق من توقيع `Ed25519` فوق `DSSE PAE` **قبل** فك ترميز أي حقل (`Verify-Before-Parse`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignedSlsaProvenance {
    pub(super) payload_bytes: Vec<u8>,
    #[serde(with = "serde_signature64")]
    pub(super) signature: [u8; 64],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedSlsaProvenanceWire {
    payload_bytes: BoundedPayloadBytes,
    signature: serde_signature64::Signature64,
}

impl<'de> Deserialize<'de> for SignedSlsaProvenance {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = SignedSlsaProvenanceWire::deserialize(deserializer)?;
        Ok(Self {
            payload_bytes: wire.payload_bytes.0,
            signature: wire.signature.into_bytes(),
        })
    }
}

impl SignedSlsaProvenance {
    /// ينتج البايتات القانونية الحتمية لإثبات المصدر قبل تغليفها بـ `DSSE PAE`.
    pub fn canonical_payload_bytes(provenance: &SlsaProvenance) -> Vec<u8> {
        let mut out = Vec::new();
        let Ok(()) = encode_canonical_provenance(provenance, &mut out);
        out
    }

    /// يوقّع إثبات مصدر `SLSA` بمفتاح `Ed25519` خاص عبر ترميز `DSSE PAE`
    /// باستخدام المسار المكدّس أولًا (`FixedBuf<STACK_PAE_CAPACITY>`) مع مسار كومة احتياطي.
    pub fn sign(provenance: &SlsaProvenance, signing_key: &SigningKey) -> Self {
        let payload_bytes = Self::canonical_payload_bytes(provenance);
        let signature =
            match with_dsse_pae_bounded(DSSE_SLSA_PAYLOAD_TYPE, &payload_bytes, |pae_bytes| {
                signing_key.sign(pae_bytes).to_bytes()
            }) {
                Ok(sig) => sig,
                Err(BufFull) => {
                    let mut pae = Vec::with_capacity(
                        DSSE_SLSA_PAYLOAD_TYPE
                            .len()
                            .saturating_add(payload_bytes.len())
                            .saturating_add(48),
                    );
                    let Ok(()) = encode_dsse_pae(DSSE_SLSA_PAYLOAD_TYPE, &payload_bytes, &mut pae);
                    signing_key.sign(&pae).to_bytes()
                }
            };
        Self {
            payload_bytes,
            signature,
        }
    }

    /// يعيد شريحة البايتات الخام للحمولة داخل الغلاف المعتم.
    #[inline]
    pub fn payload_bytes(&self) -> &[u8] {
        &self.payload_bytes
    }

    /// يعيد بايتات توقيع `Ed25519` (64 بايت).
    #[inline]
    pub fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    /// يتحقق أولًا من توقيع `Ed25519` فوق `DSSE PAE` أمام [`TrustedRootPolicy`]،
    /// ولا يفكّ شجرة [`SlsaProvenance`] إلا بعد نجاح التحقق التشفيري (`Verify-Before-Parse`).
    pub fn verify_and_decode(
        &self,
        policy: &TrustedRootPolicy,
    ) -> Result<SlsaProvenance, PolicyViolation<'static>> {
        verify_provenance_signature(self, policy)?;
        let borrowed = BorrowedSlsaProvenance::decode(&self.payload_bytes)?;
        Ok(borrowed.to_owned())
    }
}
