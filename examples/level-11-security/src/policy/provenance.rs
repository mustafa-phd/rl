//! الدرس 11.5: التحقق التشفيري من إثبات مصدر البناء (`SLSA Provenance`) وقائمة `SBOM`
//! فوق توقيعات `Ed25519` وترميز `DSSE PAE` الموحّد عبر سمة `ByteSink` المحلية.

use std::borrow::Cow;
use std::convert::Infallible;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, de};
use sha2::{Digest, Sha256};
use stack_buf_primitives::{BufFull, FixedAscii, FixedBuf};
use subtle::ConstantTimeEq;

use super::isolation::{MAX_PROVENANCE_PAYLOAD_BYTES, PolicyViolation};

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

const STACK_PAE_CAPACITY: usize = 4096 + 128;
const MAX_PAE_BYTES: usize = MAX_PROVENANCE_PAYLOAD_BYTES + 128;
const CANONICAL_PROVENANCE_PREFIX: &[u8] = b"slsa-provenance-v1\n";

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
    use super::decode_hex_nibble;
    use serde::{Deserializer, Serializer, de};
    use stack_buf_primitives::FixedAscii;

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
                let bytes = v.as_bytes();
                if bytes.len() != 128 {
                    return Err(E::invalid_length(bytes.len(), &self));
                }
                let mut out = [0u8; 64];
                for (i, slot) in out.iter_mut().enumerate() {
                    let hi = decode_hex_nibble(bytes[2 * i])
                        .ok_or_else(|| E::custom("invalid hex digit in Ed25519 signature"))?;
                    let lo = decode_hex_nibble(bytes[2 * i + 1])
                        .ok_or_else(|| E::custom("invalid hex digit in Ed25519 signature"))?;
                    *slot = (hi << 4) | lo;
                }
                Ok(out)
            }
        }

        deserializer.deserialize_str(SigVisitor)
    }

    pub struct Signature64(pub [u8; 64]);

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
    payload_bytes: Vec<u8>,
    #[serde(with = "serde_signature64")]
    signature: [u8; 64],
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
            signature: wire.signature.0,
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

    /// يوقّع إثبات مصدر `SLSA` بمفتاح `Ed25519` خاص عبر ترميز `DSSE PAE`.
    pub fn sign(provenance: &SlsaProvenance, signing_key: &SigningKey) -> Self {
        let payload_bytes = Self::canonical_payload_bytes(provenance);
        let mut pae = Vec::with_capacity(DSSE_SLSA_PAYLOAD_TYPE.len() + payload_bytes.len() + 48);
        let Ok(()) = encode_dsse_pae(DSSE_SLSA_PAYLOAD_TYPE, &payload_bytes, &mut pae);
        let signature = signing_key.sign(&pae).to_bytes();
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

/// مصبّ بايتات داخلي يوحّد الترميز القانوني وترميز `DSSE PAE` بين المسار المكدّس صفري التخصيص
/// والمسار الاحتياطي على الكومة (`Vec<u8>`) لمنع أي تباين بينهما.
trait ByteSink {
    type Error;

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), Self::Error>;
}

impl<const N: usize> ByteSink for FixedBuf<N> {
    type Error = BufFull;

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        self.push_slice(bytes)
    }
}

/// مصبّ كومة مقفول بسقف صارم (`max_len`) للمسار الاحتياطي لترميز `DSSE PAE`.
struct BoundedVecSink {
    buf: Vec<u8>,
    max_len: usize,
}

impl BoundedVecSink {
    fn with_cap(initial_cap: usize, max_len: usize) -> Self {
        Self {
            buf: Vec::with_capacity(initial_cap.min(max_len)),
            max_len,
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

impl ByteSink for BoundedVecSink {
    type Error = BufFull;

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        let Some(end) = self.buf.len().checked_add(bytes.len()) else {
            return Err(BufFull);
        };
        if end > self.max_len {
            return Err(BufFull);
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }
}

impl ByteSink for Vec<u8> {
    type Error = Infallible;

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        self.extend_from_slice(bytes);
        Ok(())
    }
}

/// منسّق عشري معصوم من الفشل على المكدّس لقيم `usize` (حتى 20 خانة عشرية لـ `u64::MAX`).
struct UsizeDecimal {
    buf: [u8; 20],
    start: usize,
}

impl UsizeDecimal {
    fn new(mut value: usize) -> Self {
        let mut buf = [0u8; 20];
        let mut pos = buf.len();
        if value == 0 {
            pos -= 1;
            buf[pos] = b'0';
        } else {
            while value > 0 {
                pos -= 1;
                buf[pos] = b'0' + (value % 10) as u8;
                value /= 10;
            }
        }
        Self { buf, start: pos }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[self.start..]
    }
}

fn write_len_prefixed<S: ByteSink>(sink: &mut S, bytes: &[u8]) -> Result<(), S::Error> {
    sink.write_bytes(&(bytes.len() as u64).to_le_bytes())?;
    sink.write_bytes(bytes)
}

fn encode_canonical_provenance<S: ByteSink>(
    provenance: &SlsaProvenance,
    sink: &mut S,
) -> Result<(), S::Error> {
    sink.write_bytes(CANONICAL_PROVENANCE_PREFIX)?;
    write_len_prefixed(sink, provenance.artifact_name.as_bytes())?;
    write_len_prefixed(sink, provenance.expected_sha256_hex.as_bytes())?;
    write_len_prefixed(sink, provenance.builder_id.as_bytes())?;
    sink.write_bytes(&(provenance.sbom.len() as u64).to_le_bytes())?;
    for component in &provenance.sbom {
        write_len_prefixed(sink, component.name.as_bytes())?;
        write_len_prefixed(sink, component.version.as_bytes())?;
        write_len_prefixed(sink, component.sha256_hex.as_bytes())?;
    }
    Ok(())
}

fn read_u64_le(input: &mut &[u8]) -> Option<u64> {
    let (head, tail) = input.split_at_checked(8)?;
    let bytes: [u8; 8] = head.try_into().ok()?;
    *input = tail;
    Some(u64::from_le_bytes(bytes))
}

fn read_len_prefixed_str_bounded<'a>(
    input: &mut &'a [u8],
    field: &'static str,
    max_len: usize,
) -> Result<&'a str, PolicyViolation<'static>> {
    let len = read_u64_le(input)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(PolicyViolation::InvalidSignature)?;
    if len > max_len {
        return Err(PolicyViolation::ProvenanceFieldTooLarge {
            field,
            actual: len,
            max: max_len,
        });
    }
    let (head, tail) = input
        .split_at_checked(len)
        .ok_or(PolicyViolation::InvalidSignature)?;
    let s = std::str::from_utf8(head).map_err(|_| PolicyViolation::InvalidSignature)?;
    *input = tail;
    Ok(s)
}

fn read_len_prefixed_str<'a>(input: &mut &'a [u8]) -> Option<&'a str> {
    let len = usize::try_from(read_u64_le(input)?).ok()?;
    let (head, tail) = input.split_at_checked(len)?;
    let s = std::str::from_utf8(head).ok()?;
    *input = tail;
    Some(s)
}

/// عرض مستعار صفري التخصيص لحمولة [`SlsaProvenance`] القانونية بعد التحقق التشفيري من التوقيع.
struct BorrowedSlsaProvenance<'a> {
    artifact_name: &'a str,
    expected_sha256_hex: &'a str,
    builder_id: &'a str,
    sbom_count: usize,
    sbom_bytes: &'a [u8],
}

struct BorrowedSbomComponent<'a> {
    name: &'a str,
    version: &'a str,
    sha256_hex: &'a str,
}

struct BorrowedSbomIter<'a> {
    remaining_count: usize,
    bytes: &'a [u8],
}

impl<'a> Iterator for BorrowedSbomIter<'a> {
    type Item = BorrowedSbomComponent<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining_count == 0 {
            return None;
        }
        let name = read_len_prefixed_str(&mut self.bytes)?;
        let version = read_len_prefixed_str(&mut self.bytes)?;
        let sha256_hex = read_len_prefixed_str(&mut self.bytes)?;
        self.remaining_count -= 1;
        Some(BorrowedSbomComponent {
            name,
            version,
            sha256_hex,
        })
    }
}

impl<'a> BorrowedSlsaProvenance<'a> {
    /// يفك ترميز البايتات القانونية الموثَّقة مباشرةً بالاستعارة بصفر تخصيص، ويفرض سقوف
    /// [`MAX_SBOM_COMPONENTS`] و [`MAX_PROVENANCE_FIELD_LEN`] ويرفض أي بتر أو بايتات زائدة.
    fn decode(payload: &'a [u8]) -> Result<Self, PolicyViolation<'static>> {
        let mut cursor = payload
            .strip_prefix(CANONICAL_PROVENANCE_PREFIX)
            .ok_or(PolicyViolation::InvalidSignature)?;
        let artifact_name =
            read_len_prefixed_str_bounded(&mut cursor, "artifact_name", MAX_PROVENANCE_FIELD_LEN)?;
        let expected_sha256_hex = read_len_prefixed_str_bounded(
            &mut cursor,
            "expected_sha256_hex",
            MAX_PROVENANCE_FIELD_LEN,
        )?;
        let builder_id =
            read_len_prefixed_str_bounded(&mut cursor, "builder_id", MAX_PROVENANCE_FIELD_LEN)?;
        let sbom_count = read_u64_le(&mut cursor)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(PolicyViolation::InvalidSignature)?;
        if sbom_count > MAX_SBOM_COMPONENTS {
            return Err(PolicyViolation::SbomTooLarge {
                actual: sbom_count,
                max: MAX_SBOM_COMPONENTS,
            });
        }
        let sbom_bytes = cursor;

        // التحقق المسبق من سلامة بنية كل مكوّنات SBOM وسقوف حقولها وعدم وجود بايتات زائدة بصفر تخصيص
        let mut verify_cursor = sbom_bytes;
        for _ in 0..sbom_count {
            let _ = read_len_prefixed_str_bounded(
                &mut verify_cursor,
                "sbom.name",
                MAX_PROVENANCE_FIELD_LEN,
            )?;
            let _ = read_len_prefixed_str_bounded(
                &mut verify_cursor,
                "sbom.version",
                MAX_PROVENANCE_FIELD_LEN,
            )?;
            let _ = read_len_prefixed_str_bounded(
                &mut verify_cursor,
                "sbom.sha256_hex",
                MAX_PROVENANCE_FIELD_LEN,
            )?;
        }
        if !verify_cursor.is_empty() {
            return Err(PolicyViolation::InvalidSignature);
        }

        Ok(Self {
            artifact_name,
            expected_sha256_hex,
            builder_id,
            sbom_count,
            sbom_bytes,
        })
    }

    fn sbom_iter(&self) -> BorrowedSbomIter<'a> {
        BorrowedSbomIter {
            remaining_count: self.sbom_count,
            bytes: self.sbom_bytes,
        }
    }

    fn to_owned(&self) -> SlsaProvenance {
        let mut sbom = Vec::with_capacity(self.sbom_count);
        for component in self.sbom_iter() {
            sbom.push(SbomComponent {
                name: component.name.to_owned(),
                version: component.version.to_owned(),
                sha256_hex: component.sha256_hex.to_owned(),
            });
        }
        SlsaProvenance {
            artifact_name: self.artifact_name.to_owned(),
            expected_sha256_hex: self.expected_sha256_hex.to_owned(),
            builder_id: self.builder_id.to_owned(),
            sbom,
        }
    }
}

/// يكتب ترميز DSSE Pre-Authentication Encoding (`PAE`) في أي [`ByteSink`]:
/// `DSSEv1 <len(type)> <type> <len(body)> <body>`.
fn encode_dsse_pae<S: ByteSink>(
    payload_type: &str,
    payload: &[u8],
    sink: &mut S,
) -> Result<(), S::Error> {
    let type_len = UsizeDecimal::new(payload_type.len());
    let payload_len = UsizeDecimal::new(payload.len());
    sink.write_bytes(b"DSSEv1 ")?;
    sink.write_bytes(type_len.as_bytes())?;
    sink.write_bytes(b" ")?;
    sink.write_bytes(payload_type.as_bytes())?;
    sink.write_bytes(b" ")?;
    sink.write_bytes(payload_len.as_bytes())?;
    sink.write_bytes(b" ")?;
    sink.write_bytes(payload)
}

fn verify_provenance_signature(
    signed: &SignedSlsaProvenance,
    policy: &TrustedRootPolicy,
) -> Result<(), PolicyViolation<'static>> {
    // 1. فرض سقف حجم الحمولة قبل أي تخصيص على الكومة أو تحقق تشفيري (`Fail-Closed`)
    if signed.payload_bytes.len() > MAX_PROVENANCE_PAYLOAD_BYTES {
        return Err(PolicyViolation::ProvenanceTooLarge {
            actual: signed.payload_bytes.len(),
            max: MAX_PROVENANCE_PAYLOAD_BYTES,
        });
    }

    // 2. التحقق الصارم من توقيع Ed25519 على بايتات DSSE PAE قبل أي فك ترميز (`Verify-Before-Parse`)
    //    عبر FixedBuf واحد على المكدّس، مع مسار كومة احتياطي مقفول بسقف `MAX_PROVENANCE_PAYLOAD_BYTES + 128`
    let signature = Signature::from_bytes(&signed.signature);
    let mut pae_buf = FixedBuf::<STACK_PAE_CAPACITY>::new();
    let verify_result =
        match encode_dsse_pae(DSSE_SLSA_PAYLOAD_TYPE, &signed.payload_bytes, &mut pae_buf) {
            Ok(()) => policy
                .verifying_key()
                .verify_strict(pae_buf.as_bytes(), &signature),
            Err(BufFull) => {
                let initial_cap = DSSE_SLSA_PAYLOAD_TYPE
                    .len()
                    .saturating_add(signed.payload_bytes.len())
                    .saturating_add(48);
                let mut pae_vec = BoundedVecSink::with_cap(initial_cap, MAX_PAE_BYTES);
                encode_dsse_pae(DSSE_SLSA_PAYLOAD_TYPE, &signed.payload_bytes, &mut pae_vec)
                    .map_err(|BufFull| PolicyViolation::ProvenanceTooLarge {
                        actual: signed.payload_bytes.len(),
                        max: MAX_PROVENANCE_PAYLOAD_BYTES,
                    })?;
                policy
                    .verifying_key()
                    .verify_strict(pae_vec.as_slice(), &signature)
            }
        };
    verify_result.map_err(|_| PolicyViolation::InvalidSignature)
}

#[inline]
fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[2 * i])?;
        let lo = decode_hex_nibble(bytes[2 * i + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

/// حساب بصمة SHA-256 بصيغة ستّ عشرية صغيرة (lowercase hex) عبر [`FixedAscii`].
pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    FixedAscii::<64>::from_lower_hex(&digest)
        .as_str()
        .to_owned()
}

/// التحقق التشفيري الكامل من إثبات مصدر `SLSA` وإرجاع بصمة `SHA-256` المعتمدة (`[u8; 32]`)
/// مع استعارة نصوص الأخطاء عبر `Cow<'a, str>` بصفر تخصيص على مسارات الرفض.
pub fn verify_artifact_provenance_digest<'a>(
    artifact_bytes: &[u8],
    expected_artifact_name: Option<&'a str>,
    signed: &'a SignedSlsaProvenance,
    policy: &'a TrustedRootPolicy,
) -> Result<[u8; 32], PolicyViolation<'a>> {
    // 1. التحقق من سقف الحمولة والتوقيع التشفيري Ed25519 على DSSE PAE قبل فك ترميز أي حقل (`Verify-Before-Parse`)
    verify_provenance_signature(signed, policy)?;

    // 2. فك ترميز البايتات القانونية الموثَّقة بالاستعارة وبصفر تخصيص مع فرض سقوف SBOM والحقول
    let provenance = BorrowedSlsaProvenance::decode(&signed.payload_bytes)?;

    // 3. التحقق من هوية الباني الموقَّع ضد سياسة جذر الثقة المثبَّتة على الخادم بصفر تخصيص
    if policy.trusted_builder().is_empty() || provenance.builder_id != policy.trusted_builder() {
        return Err(PolicyViolation::UntrustedBuilder {
            expected: Cow::Borrowed(policy.trusted_builder()),
            actual: Cow::Borrowed(provenance.builder_id),
        });
    }

    // 4. التحقق من مطابقة اسم الثنائي (عند الاستدعاء عبر Artifact::verify) لمنع استبدال الإثبات بصفر تخصيص
    if let Some(expected_name) = expected_artifact_name
        && expected_name != provenance.artifact_name
    {
        return Err(PolicyViolation::ArtifactNameMismatch {
            expected: Cow::Borrowed(expected_name),
            actual: Cow::Borrowed(provenance.artifact_name),
        });
    }

    // 5. التحقق من وجود قائمة SBOM غير فارغة وصلاحية كل مكوّن فيها
    if provenance.sbom_count == 0 {
        return Err(PolicyViolation::EmptySbom);
    }
    for (index, component) in provenance.sbom_iter().enumerate() {
        if component.name.trim().is_empty()
            || component.version.trim().is_empty()
            || decode_sha256_hex(component.sha256_hex).is_none()
        {
            return Err(PolicyViolation::InvalidSbomComponent { index });
        }
    }

    // 6. مقارنة بصمة SHA-256 بزمن ثابت على 32 بايت بصفر تخصيص
    let actual: [u8; 32] = Sha256::digest(artifact_bytes).into();
    let Some(expected) = decode_sha256_hex(provenance.expected_sha256_hex) else {
        return Err(PolicyViolation::DigestMismatch);
    };
    if !bool::from(actual.ct_eq(&expected)) {
        return Err(PolicyViolation::DigestMismatch);
    }
    Ok(actual)
}

/// التحقق من توقيع إثبات مصدر الثنائي (`Ed25519` على `DSSE PAE`) أمام جذر الثقة المثبَّت على الخادم،
/// ثم فحص الباني الموثوق وقائمة `SBOM` وبصمة `SHA-256` بمقارنة ثابتة الزمن بصفر تخصيص.
pub fn verify_artifact_provenance<'a>(
    artifact_bytes: &[u8],
    signed: &'a SignedSlsaProvenance,
    policy: &'a TrustedRootPolicy,
) -> Result<(), PolicyViolation<'a>> {
    verify_artifact_provenance_digest(artifact_bytes, None, signed, policy).map(|_| ())
}

#[cfg(test)]
pub(super) mod test_helpers {
    use super::*;

    pub(in crate::policy) const SAMPLE_BINARY: &[u8] = b"\x7fELF-mock-release-binary-v1";
    pub(in crate::policy) const TRUSTED_BUILDER: &str = "https://github.com/actions/runner";

    pub(in crate::policy) fn sample_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x42u8; 32])
    }

    pub(in crate::policy) fn other_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x99u8; 32])
    }

    pub(in crate::policy) fn sample_policy(signing_key: &SigningKey) -> TrustedRootPolicy {
        TrustedRootPolicy::new(TRUSTED_BUILDER, signing_key.verifying_key())
    }

    pub(in crate::policy) fn sample_provenance(binary: &[u8]) -> SlsaProvenance {
        SlsaProvenance {
            artifact_name: "edge-gateway".into(),
            expected_sha256_hex: compute_sha256_hex(binary),
            builder_id: TRUSTED_BUILDER.into(),
            sbom: vec![SbomComponent {
                name: "snow".into(),
                version: "0.9".into(),
                sha256_hex: compute_sha256_hex(binary),
            }],
        }
    }

    pub(in crate::policy) fn sample_signed_with(
        binary: &[u8],
        signing_key: &SigningKey,
        mutate: impl FnOnce(&mut SlsaProvenance),
    ) -> SignedSlsaProvenance {
        let mut prov = sample_provenance(binary);
        mutate(&mut prov);
        SignedSlsaProvenance::sign(&prov, signing_key)
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::*;
    use super::*;
    use crate::policy::artifact::Artifact;

    #[test]
    fn slsa_provenance_verifies_ed25519_signature_digest_builder_and_sbom() {
        let key = sample_signing_key();
        let policy = sample_policy(&key);
        let signed = SignedSlsaProvenance::sign(&sample_provenance(SAMPLE_BINARY), &key);

        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &signed, &policy),
            Ok(())
        );

        let uppercase_digest = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.expected_sha256_hex = p.expected_sha256_hex.to_ascii_uppercase();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &uppercase_digest, &policy),
            Ok(())
        );

        let malformed_hex = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.expected_sha256_hex = "not-valid-hex".into();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &malformed_hex, &policy),
            Err(PolicyViolation::DigestMismatch)
        );

        assert_eq!(
            verify_artifact_provenance(b"tampered-binary", &signed, &policy),
            Err(PolicyViolation::DigestMismatch)
        );

        let evil_builder = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.builder_id = "https://evil.example/ci".into();
        });
        assert!(matches!(
            verify_artifact_provenance(SAMPLE_BINARY, &evil_builder, &policy),
            Err(PolicyViolation::UntrustedBuilder { .. })
        ));

        let empty_policy = TrustedRootPolicy::new("", key.verifying_key());
        let empty_builder = sample_signed_with(SAMPLE_BINARY, &key, |p| p.builder_id.clear());
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &empty_builder, &empty_policy),
            Err(PolicyViolation::UntrustedBuilder {
                expected: Cow::Borrowed(""),
                actual: Cow::Borrowed(""),
            })
        );

        let empty_sbom = sample_signed_with(SAMPLE_BINARY, &key, |p| p.sbom.clear());
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &empty_sbom, &policy),
            Err(PolicyViolation::EmptySbom)
        );
    }

    #[test]
    fn slsa_provenance_rejects_forged_signature_swapped_key_and_tampered_payload() {
        let key = sample_signing_key();
        let policy = sample_policy(&key);
        let signed = SignedSlsaProvenance::sign(&sample_provenance(SAMPLE_BINARY), &key);
        let sign_tampered = |mutate: fn(&mut SignedSlsaProvenance)| {
            let mut tampered = SignedSlsaProvenance::sign(&sample_provenance(SAMPLE_BINARY), &key);
            mutate(&mut tampered);
            tampered
        };

        // 1. توقيع مزوّر (قلب بت واحد في التوقيع)
        let forged_sig = sign_tampered(|s| s.signature[0] ^= 0x01);
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &forged_sig, &policy),
            Err(PolicyViolation::InvalidSignature)
        );
        assert_eq!(
            Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec()).verify(&forged_sig, &policy),
            Err(PolicyViolation::InvalidSignature)
        );

        // 2. مفتاح تحقق مختلف في سياسة جذر الثقة (Swapped VerifyingKey)
        let wrong_key_policy = sample_policy(&other_signing_key());
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &signed, &wrong_key_policy),
            Err(PolicyViolation::InvalidSignature)
        );
        assert_eq!(
            Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec())
                .verify(&signed, &wrong_key_policy),
            Err(PolicyViolation::InvalidSignature)
        );

        // 3. تلاعب ببايتات الحمولة الخام (payload_bytes)
        let tampered_payload = sign_tampered(|s| s.payload_bytes[0] ^= 0xFF);
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &tampered_payload, &policy),
            Err(PolicyViolation::InvalidSignature)
        );

        // 4. استبدال payload_bytes بحمولة معدَّلة مع إبقاء التوقيع القديم يفشل في verify_strict
        let mut attacker_prov = sample_provenance(b"attacker-binary");
        attacker_prov.expected_sha256_hex = compute_sha256_hex(b"attacker-binary");
        let swapped_payload = SignedSlsaProvenance {
            payload_bytes: SignedSlsaProvenance::canonical_payload_bytes(&attacker_prov),
            signature: signed.signature,
        };
        assert_eq!(
            verify_artifact_provenance(b"attacker-binary", &swapped_payload, &policy),
            Err(PolicyViolation::InvalidSignature)
        );

        // 5. فحص التوقيع يُنفَّذ قبل فك ترميز أي حقل (حتى مع بايتات مشوَّهة غير قابلة للفك)
        let mut forged_garbage = signed;
        forged_garbage.payload_bytes = b"not-a-valid-canonical-provenance".to_vec();
        assert_eq!(
            Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec()).verify(&forged_garbage, &policy),
            Err(PolicyViolation::InvalidSignature)
        );
        assert_eq!(
            forged_garbage.verify_and_decode(&policy),
            Err(PolicyViolation::InvalidSignature)
        );
    }

    #[test]
    fn signed_slsa_provenance_serde_roundtrip_and_streaming_size_cap() {
        use rl_test_utils::assert_send_sync;
        assert_send_sync::<SignedSlsaProvenance>();

        let key = sample_signing_key();
        let policy = sample_policy(&key);
        let original = sample_provenance(SAMPLE_BINARY);
        let signed = SignedSlsaProvenance::sign(&original, &key);
        let json = serde_json::to_string(&signed).expect("serialize signed provenance");
        let parsed: SignedSlsaProvenance =
            serde_json::from_str(&json).expect("deserialize signed provenance");
        assert_eq!(parsed, signed);
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &parsed, &policy),
            Ok(())
        );
        assert_eq!(parsed.verify_and_decode(&policy), Ok(original));

        // رفض أي حمولة تتجاوز MAX_PROVENANCE_PAYLOAD_BYTES تدفّقيًا أثناء serde::Deserialize
        let oversized_json = format!(
            r#"{{"payload_bytes":[{}],"signature":"{}"}}"#,
            std::iter::repeat_n("1", MAX_PROVENANCE_PAYLOAD_BYTES + 1)
                .collect::<Vec<_>>()
                .join(","),
            "00".repeat(64)
        );
        let err = serde_json::from_str::<SignedSlsaProvenance>(&oversized_json)
            .expect_err("oversized payload_bytes must fail inside serde::Deserialize");
        assert!(
            err.to_string().contains("exceeds max"),
            "unexpected serde error: {err}"
        );

        // رفض الحقول غير المعروفة (مثل حقول provenance المكرّرة القديمة)
        let legacy_dual_field_json = format!(
            r#"{{"provenance":{{"artifact_name":"a","expected_sha256_hex":"b","builder_id":"c","sbom":[]}},"payload_bytes":[1,2,3],"signature":"{}"}}"#,
            "00".repeat(64)
        );
        assert!(
            serde_json::from_str::<SignedSlsaProvenance>(&legacy_dual_field_json).is_err(),
            "legacy dual-field provenance JSON must be rejected"
        );
    }

    #[test]
    fn slsa_provenance_rejects_malformed_sbom_components() {
        let key = sample_signing_key();
        let policy = sample_policy(&key);

        let empty_name = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.sbom[0].name.clear();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &empty_name, &policy),
            Err(PolicyViolation::InvalidSbomComponent { index: 0 })
        );

        let whitespace_name = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.sbom[0].name = " \t\n ".into();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &whitespace_name, &policy),
            Err(PolicyViolation::InvalidSbomComponent { index: 0 })
        );

        let empty_version = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.sbom[0].version.clear();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &empty_version, &policy),
            Err(PolicyViolation::InvalidSbomComponent { index: 0 })
        );

        let whitespace_version = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.sbom[0].version = "   ".into();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &whitespace_version, &policy),
            Err(PolicyViolation::InvalidSbomComponent { index: 0 })
        );

        let bad_sha = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.sbom.push(SbomComponent {
                name: "sha2".into(),
                version: "0.10".into(),
                sha256_hex: "not-valid-sha256-hex".into(),
            });
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &bad_sha, &policy),
            Err(PolicyViolation::InvalidSbomComponent { index: 1 })
        );
    }

    #[test]
    fn usize_decimal_formats_boundary_values_without_panicking() {
        for value in [0usize, 1, 9, 10, 42, 4096, 1_000_000, usize::MAX] {
            let formatted = UsizeDecimal::new(value);
            assert_eq!(formatted.as_bytes(), value.to_string().as_bytes());
        }
    }

    fn push_sbom_components(
        sbom: &mut Vec<SbomComponent>,
        count: usize,
        name_prefix: &str,
        version: &str,
        digest: &str,
    ) {
        for i in 0..count {
            sbom.push(SbomComponent {
                name: format!("{name_prefix}{i:03}"),
                version: version.into(),
                sha256_hex: digest.into(),
            });
        }
    }

    #[test]
    fn bytesink_verifies_oversized_sbom_via_bounded_heap_fallback_and_rejects_above_max() {
        let key = sample_signing_key();
        let policy = sample_policy(&key);
        let digest = compute_sha256_hex(SAMPLE_BINARY);
        let oversized = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            push_sbom_components(&mut p.sbom, 80, "crate-", "1.0.0", &digest);
        });
        assert!(
            oversized.payload_bytes.len() > STACK_PAE_CAPACITY,
            "oversized SBOM must exceed STACK_PAE_CAPACITY to exercise bounded heap fallback"
        );
        assert!(oversized.payload_bytes.len() <= MAX_PROVENANCE_PAYLOAD_BYTES);
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &oversized, &policy),
            Ok(())
        );

        // حمولة تتجاوز MAX_PROVENANCE_PAYLOAD_BYTES تُرفض قبل التحقق من التوقيع حتى لو كان التوقيع مزورًا
        let mut too_large = oversized;
        too_large.payload_bytes = vec![0xAA; MAX_PROVENANCE_PAYLOAD_BYTES + 1];
        too_large.signature[0] ^= 0xFF;
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &too_large, &policy),
            Err(PolicyViolation::ProvenanceTooLarge {
                actual: MAX_PROVENANCE_PAYLOAD_BYTES + 1,
                max: MAX_PROVENANCE_PAYLOAD_BYTES,
            })
        );
    }

    #[test]
    fn canonical_decoder_rejects_trailing_and_truncated_bytes_even_when_signed() {
        let key = sample_signing_key();
        let policy = sample_policy(&key);
        let mut with_trailing = SignedSlsaProvenance::sign(&sample_provenance(SAMPLE_BINARY), &key);
        with_trailing.payload_bytes.push(0x00);
        // عبث بدون إعادة توقيع -> فشل التوقيع قبل فك الترميز
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &with_trailing, &policy),
            Err(PolicyViolation::InvalidSignature)
        );
        // إعادة توقيع بايتات بها بايتات زائدة -> يجتاز التوقيع ثم يرفضه فاكّ الترميز القانوني
        let mut pae = Vec::new();
        let Ok(()) = encode_dsse_pae(
            DSSE_SLSA_PAYLOAD_TYPE,
            &with_trailing.payload_bytes,
            &mut pae,
        );
        with_trailing.signature = key.sign(&pae).to_bytes();
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &with_trailing, &policy),
            Err(PolicyViolation::InvalidSignature)
        );

        let mut truncated = SignedSlsaProvenance::sign(&sample_provenance(SAMPLE_BINARY), &key);
        truncated.payload_bytes.pop();
        let mut trunc_pae = Vec::new();
        let Ok(()) = encode_dsse_pae(
            DSSE_SLSA_PAYLOAD_TYPE,
            &truncated.payload_bytes,
            &mut trunc_pae,
        );
        truncated.signature = key.sign(&trunc_pae).to_bytes();
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &truncated, &policy),
            Err(PolicyViolation::InvalidSignature)
        );
    }

    #[test]
    fn canonical_decoder_enforces_sbom_component_and_field_length_caps() {
        let key = sample_signing_key();
        let policy = sample_policy(&key);
        let digest = compute_sha256_hex(SAMPLE_BINARY);

        // تجاوز MAX_SBOM_COMPONENTS ضمن حمولة أقل من 64 KiB يُرفض بـ SbomTooLarge
        let too_many_sbom = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.sbom.clear();
            push_sbom_components(&mut p.sbom, MAX_SBOM_COMPONENTS + 1, "c", "1", &digest);
        });
        assert!(too_many_sbom.payload_bytes.len() <= MAX_PROVENANCE_PAYLOAD_BYTES);
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &too_many_sbom, &policy),
            Err(PolicyViolation::SbomTooLarge {
                actual: MAX_SBOM_COMPONENTS + 1,
                max: MAX_SBOM_COMPONENTS,
            })
        );
        assert_eq!(
            too_many_sbom.verify_and_decode(&policy),
            Err(PolicyViolation::SbomTooLarge {
                actual: MAX_SBOM_COMPONENTS + 1,
                max: MAX_SBOM_COMPONENTS,
            })
        );

        // تجاوز MAX_PROVENANCE_FIELD_LEN في اسم الثنائي أو حقل SBOM يُرفض بـ ProvenanceFieldTooLarge
        let long_artifact = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.artifact_name = "a".repeat(MAX_PROVENANCE_FIELD_LEN + 1);
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &long_artifact, &policy),
            Err(PolicyViolation::ProvenanceFieldTooLarge {
                field: "artifact_name",
                actual: MAX_PROVENANCE_FIELD_LEN + 1,
                max: MAX_PROVENANCE_FIELD_LEN,
            })
        );

        let long_sbom_name = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.sbom[0].name = "k".repeat(MAX_PROVENANCE_FIELD_LEN + 1);
        });
        assert_eq!(
            long_sbom_name.verify_and_decode(&policy),
            Err(PolicyViolation::ProvenanceFieldTooLarge {
                field: "sbom.name",
                actual: MAX_PROVENANCE_FIELD_LEN + 1,
                max: MAX_PROVENANCE_FIELD_LEN,
            })
        );
    }
}
