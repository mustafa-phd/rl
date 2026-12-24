//! الدرس 9.2: التشفير المغلَّف (`Envelope Encryption`: `DEK` + `KEK` + `AES-256-GCM`)
//! مع ربط البيانات الوصفية (`Wrap-Before-Encrypt`) والالتزام بالمفتاح (`HKDF-SHA256 CMT-4`).

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use stack_buf_primitives::FixedBuf;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::hkdf::Prk;

use super::primitives::{
    AES_GCM_TAG_LEN, AeadError, AesGcmInboundNonce, AesGcmOutboundNonce, CtDigest32, SecretBuffer,
    SecretKey,
};

/// السقف الأقصى الافتراضي لطول `wrapped_dek` المقبول قبل استدعاء `KMS::unwrap_dek` (1024 بايت).
pub const DEFAULT_MAX_WRAPPED_DEK_LEN: usize = 1024;

/// أخطاء مهيكلة لمزوّد تغليف المفاتيح (`HSM`/`TPM`/`KMS`) قابلة للمطابقة البرمجية.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KmsError {
    #[error("KEK handle (slot {slot_id}, version {key_version}) is unavailable")]
    KeyUnavailable { slot_id: u32, key_version: u32 },
    #[error("wrapped DEK is malformed or failed KMS integrity verification")]
    InvalidWrappedDek,
    #[error("wrapped DEK output buffer capacity ({capacity} bytes) is insufficient")]
    BufferTooSmall { capacity: usize },
    #[error("KMS backend is unavailable or timed out")]
    BackendUnavailable,
}

/// أخطاء التشفير المغلَّف (`Envelope Encryption`: `DEK` + `KEK` + `AES-256-GCM`).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    #[error("OS CSPRNG failed while generating DEK or nonce")]
    RngFailed,
    #[error("KEK provider failed to wrap or unwrap DEK: {0}")]
    KmsFailed(#[from] KmsError),
    #[error("envelope slot_id ({envelope_slot}) does not match KEK handle slot ({kek_slot})")]
    SlotIdMismatch { kek_slot: u32, envelope_slot: u32 },
    #[error(
        "envelope key_version ({envelope_version}) does not match KEK handle version ({kek_version})"
    )]
    KeyVersionMismatch {
        kek_version: u32,
        envelope_version: u32,
    },
    #[error(
        "ciphertext length ({ciphertext_len}) is shorter than minimum AES-GCM tag length ({min_ciphertext_len})"
    )]
    CiphertextTooShort {
        ciphertext_len: usize,
        min_ciphertext_len: usize,
    },
    #[error("ciphertext length ({ciphertext_len}) exceeds maximum allowed ({max_ciphertext_len})")]
    CiphertextTooLarge {
        ciphertext_len: usize,
        max_ciphertext_len: usize,
    },
    #[error("envelope wrapped_dek must not be empty")]
    EmptyWrappedDek,
    #[error(
        "wrapped_dek length ({wrapped_dek_len}) exceeds maximum allowed ({max_wrapped_dek_len})"
    )]
    WrappedDekTooLarge {
        wrapped_dek_len: usize,
        max_wrapped_dek_len: usize,
    },
    #[error("envelope AAD total length overflows usize")]
    AadLengthOverflow,
    #[error("envelope AES-256-GCM encryption failed")]
    EncryptionFailed,
    #[error("envelope AES-256-GCM authentication failed (tampered ciphertext, AAD, or wrong DEK)")]
    AuthenticationFailed,
}

/// مقبض معتم لمفتاح `KEK` داخل `HSM` (`cryptoki::ObjectHandle`) أو `TPM 2.0` (`tss_esapi::KeyHandle`).
///
/// لا يحتوي على أي بايتات سرية ولا يطبّق `Clone`/`Copy` عمدًا لفرض ملكية واضحة للمقبض.
#[derive(Debug, PartialEq, Eq)]
pub struct KekHandle {
    pub slot_id: u32,
    pub key_version: u32,
}

impl KekHandle {
    /// ينشئ مقبضًا معتمًا لمفتاح `KEK` مرتبطًا برقم الفتحة (`slot_id`) وإصدار المفتاح (`key_version`).
    pub const fn new(slot_id: u32, key_version: u32) -> Self {
        Self {
            slot_id,
            key_version,
        }
    }
}

/// واجهة مزوّد تغليف المفاتيح (`HSM`/`TPM`/`KMS`) التي تغلّف `DEK` مباشرةً داخل مخزن مكدّس
/// ثابت السعة [`FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>`] بصفر تخصيص على الكومة، وتفكّ تغليفه
/// إلى [`SecretKey`] مع أخطاء مهيكلة [`KmsError`] دون تصدير `KEK` أو تمرير مصفوفات بايتات خام.
pub trait KekProvider {
    fn wrap_dek_into(
        &self,
        kek: &KekHandle,
        dek: &SecretKey,
        out: &mut FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>,
    ) -> Result<(), KmsError>;

    fn unwrap_dek(&self, kek: &KekHandle, wrapped: &[u8]) -> Result<SecretKey, KmsError>;
}

/// مظروف مشفَّر يحتوي على معرّف فتحة `KMS` (`slot_id`) وإصدار `KEK` والـ `Nonce`
/// ووسم الالتزام بالمفتاح `key_commitment` (CMT-4 بطول 32 بايت عبر `HKDF-SHA256`)
/// والـ `DEK` المغلَّف والنص المشفّر المصادَق.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEnvelope {
    pub slot_id: u32,
    pub key_version: u32,
    pub nonce: [u8; 12],
    pub key_commitment: [u8; 32],
    pub wrapped_dek: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

const ENVELOPE_HKDF_SALT_V2: &[u8] = b"rl-envelope-cmt4-v2";
const ENVELOPE_ENC_KEY_LABEL_V2: &[u8] = b"rl-envelope-enc-key-v2";
const ENVELOPE_COMMIT_LABEL_V2: &[u8] = b"rl-envelope-commit-v2";
const ENVELOPE_AAD_DOMAIN_V2: &[u8] = b"rl-envelope-aead-v2";
const ENVELOPE_AAD_STACK_CAP: usize = 256;

/// يشتق مفتاح التشفير الفرعي `enc_key` ([`SecretKey`]) ووسم الالتزام الكامل `key_commitment`
/// ([`CtDigest32`] بطول 32 بايت — **CMT-4 حقيقي** وفق Bellare & Hoang, EUROCRYPT 2022)
/// عبر `HKDF-SHA256` فوق `(dek, nonce)` مع تدفّق مباشر للبيانات الوصفية مسبوقة الطول
/// `(slot_id, key_version, record_id, wrapped_dek)` داخل `Hmac<Sha256>` بصفر تخصيص على الكومة
/// وتصفير تلقائي لكل المواد الوسيطة (`Prk` و`commitment_bytes`) عند الخروج.
fn derive_envelope_keys(
    dek: &SecretKey,
    nonce: &[u8; 12],
    slot_id: u32,
    key_version: u32,
    record_id: &[u8],
    wrapped_dek: &[u8],
) -> Result<(SecretKey, CtDigest32), AeadError> {
    let prk = Prk::extract(ENVELOPE_HKDF_SALT_V2, &[dek.as_bytes(), nonce])
        .map_err(|_| AeadError::KeyDerivationFailed)?;

    let enc_key = SecretKey::try_from_writer(|out| {
        prk.expand_into(&[ENVELOPE_ENC_KEY_LABEL_V2], out)
            .map_err(|_| AeadError::KeyDerivationFailed)
    })?;

    let slot_be = slot_id.to_be_bytes();
    let ver_be = key_version.to_be_bytes();
    let rec_len_be = (record_id.len() as u64).to_be_bytes();
    let wrapped_len_be = (wrapped_dek.len() as u64).to_be_bytes();

    let mut commitment_bytes = Zeroizing::new([0u8; 32]);
    prk.expand_into(
        &[
            ENVELOPE_COMMIT_LABEL_V2,
            &slot_be,
            &ver_be,
            &rec_len_be,
            record_id,
            &wrapped_len_be,
            wrapped_dek,
        ],
        &mut commitment_bytes,
    )
    .map_err(|_| AeadError::KeyDerivationFailed)?;
    Ok((enc_key, CtDigest32::new(*commitment_bytes)))
}

fn write_envelope_aad(
    dst: &mut [u8],
    slot_id: u32,
    key_version: u32,
    key_commitment: &[u8; 32],
    record_id: &[u8],
    wrapped_dek: &[u8],
) {
    let mut pos = 0usize;
    let mut push = |bytes: &[u8]| {
        dst[pos..pos + bytes.len()].copy_from_slice(bytes);
        pos += bytes.len();
    };
    push(ENVELOPE_AAD_DOMAIN_V2);
    push(&slot_id.to_be_bytes());
    push(&key_version.to_be_bytes());
    push(key_commitment);
    push(&(record_id.len() as u64).to_be_bytes());
    push(record_id);
    push(&(wrapped_dek.len() as u64).to_be_bytes());
    push(wrapped_dek);
    debug_assert_eq!(pos, dst.len());
}

fn envelope_aad_len(record_id_len: usize, wrapped_dek_len: usize) -> Result<usize, EnvelopeError> {
    const FIXED_LEN: usize = ENVELOPE_AAD_DOMAIN_V2.len() + 4 + 4 + 32 + 8 + 8;
    FIXED_LEN
        .checked_add(record_id_len)
        .and_then(|n| n.checked_add(wrapped_dek_len))
        .ok_or(EnvelopeError::AadLengthOverflow)
}

/// يبني الـ `AAD` لربط بيانات المظروف (`Wrap-Before-Encrypt`) مع وسم الالتزام `key_commitment`
/// على المكدّس داخل مخزن `[u8; 256]` دون أي تخصيص على الكومة للحالات المعتادة، ولا يلجأ إلى `Vec<u8>`
/// إلا عندما يتجاوز الطول الفعلي للـ `AAD` سقف 256 بايت، مع تمرير كلا المسارين عبر [`write_envelope_aad`]
/// والرفض الآمن (`Fail-Closed`) فور فيضان طول الـ `AAD` (`EnvelopeError::AadLengthOverflow`).
fn with_envelope_aad<R>(
    slot_id: u32,
    key_version: u32,
    key_commitment: &[u8; 32],
    record_id: &[u8],
    wrapped_dek: &[u8],
    f: impl FnOnce(&[u8]) -> R,
) -> Result<R, EnvelopeError> {
    let total_len = envelope_aad_len(record_id.len(), wrapped_dek.len())?;
    if total_len <= ENVELOPE_AAD_STACK_CAP {
        let mut stack_buf = [0u8; ENVELOPE_AAD_STACK_CAP];
        write_envelope_aad(
            &mut stack_buf[..total_len],
            slot_id,
            key_version,
            key_commitment,
            record_id,
            wrapped_dek,
        );
        Ok(f(&stack_buf[..total_len]))
    } else {
        let mut heap_buf = vec![0u8; total_len];
        write_envelope_aad(
            &mut heap_buf,
            slot_id,
            key_version,
            key_commitment,
            record_id,
            wrapped_dek,
        );
        Ok(f(&heap_buf))
    }
}

/// يشفّر سجلًا بنمط التشفير المغلَّف مع ربط البيانات الوصفية (**Wrap-Before-Encrypt**)
/// والالتزام بالمفتاح (**HKDF-SHA256 CMT-4**):
/// 1. يولّد `DEK` عشوائيًا داخل [`SecretKey`] عبر [`SecretKey::try_from_writer`] و[`AesGcmOutboundNonce`] عشوائيًا عبر `getrandom::fill`.
/// 2. يغلّف `DEK` **أولًا** عبر [`KekProvider::wrap_dek_into`] داخل مخزن مكدّس ثابت السعة لإنتاج `wrapped_dek`.
/// 3. يشتق عبر `HKDF-SHA256` فوق `(dek, nonce, domain)` مفتاح تشفير فرعي `enc_key` ووسم التزام بالمفتاح
///    `key_commitment` بطول 32 بايت (`CMT-4`) لمنع هجمات تزوير المفاتيح المتعددة (*Invisible Salamanders*).
/// 4. يبني `AAD` مفصول النطاق (`ENVELOPE_AAD_DOMAIN_V2`) ومسبوق الطول على المكدّس (`[u8; 256]` مع احتياطي `Vec<u8>`)
///    يربط `key_commitment` و`slot_id` و`key_version` و`record_id` و`wrapped_dek`.
/// 5. يستهلك الـ `OutboundNonce` ويشفّر الحمولة محليًا بـ `AES-256-GCM` باستخدام `enc_key` فوق هذا الـ `AAD`.
///    يُصفَّر `DEK` و`prk` و`enc_key` تلقائيًا عند كل مسار خروج أو خطأ.
pub fn seal_record(
    kms: &impl KekProvider,
    kek: &KekHandle,
    record_id: &[u8],
    plaintext: &[u8],
) -> Result<SealedEnvelope, EnvelopeError> {
    let dek = SecretKey::try_from_writer(|out| {
        getrandom::fill(out).map_err(|_| EnvelopeError::RngFailed)
    })?;
    let nonce = AesGcmOutboundNonce::generate().map_err(|_| EnvelopeError::RngFailed)?;

    // تغليف DEK أولًا داخل مخزن مكدّس ثابت السعة (Wrap-Before-Encrypt) لربط wrapped_dek داخل وسم مصادقة AEAD
    let mut wrapped_buf = FixedBuf::<DEFAULT_MAX_WRAPPED_DEK_LEN>::new();
    kms.wrap_dek_into(kek, &dek, &mut wrapped_buf)
        .map_err(EnvelopeError::KmsFailed)?;
    if wrapped_buf.is_empty() {
        return Err(EnvelopeError::EmptyWrappedDek);
    }
    let wrapped_dek = wrapped_buf.as_bytes().to_vec();

    nonce.consume_with(|nonce_bytes| {
        let (enc_key, key_commitment) = derive_envelope_keys(
            &dek,
            nonce_bytes,
            kek.slot_id,
            kek.key_version,
            record_id,
            &wrapped_dek,
        )
        .map_err(|_| EnvelopeError::EncryptionFailed)?;
        let commitment_bytes = *key_commitment.as_bytes();
        let cipher = Aes256Gcm::new(enc_key.as_bytes().into());
        let ciphertext = with_envelope_aad(
            kek.slot_id,
            kek.key_version,
            &commitment_bytes,
            record_id,
            &wrapped_dek,
            |aad| {
                cipher
                    .encrypt(
                        &Nonce::from(*nonce_bytes),
                        Payload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|_| EnvelopeError::EncryptionFailed)
            },
        )??;

        Ok(SealedEnvelope {
            slot_id: kek.slot_id,
            key_version: kek.key_version,
            nonce: *nonce_bytes,
            key_commitment: commitment_bytes,
            wrapped_dek,
            ciphertext,
        })
    })
}

/// يفك تشفير [`SealedEnvelope`] ويعيد النص الواضح داخل [`SecretBuffer`] (`ZeroizeOnDrop` وحجب `Debug`).
///
/// **ضوابط دفاعية قبل استدعاء `KMS` أو فك التشفير:**
/// 1. التحقق من تطابق `kek.slot_id == env.slot_id` لمنع تبديل المظاريف عبر فتحات `KMS`.
/// 2. التحقق من تطابق `kek.key_version == env.key_version` لتجنّب استدعاءات `KMS` مهدورة.
/// 3. التحقق من أن `env.wrapped_dek` غير فارغ ولا يتجاوز [`DEFAULT_MAX_WRAPPED_DEK_LEN`].
/// 4. التحقق من أن `AES_GCM_TAG_LEN <= env.ciphertext.len() <= max_plaintext.saturating_add(16)`
///    لرفض النصوص المبتورة ومنع تخصيص ذاكرة غير محدود (`OOM DoS`) قبل أي نداء `KMS`.
/// 5. اشتقاق `(enc_key, expected_commitment)` عبر `HKDF-SHA256` فوق `(dek, env.nonce, domain)`
///    والتحقق ثابت الزمن من [`CtDigest32`] ضد `env.key_commitment` **قبل** استدعاء `Aes256Gcm::decrypt`.
/// 6. المصادقة على `key_commitment` و`slot_id` و`key_version` و`record_id` و`wrapped_dek` داخل `AAD` مع [`AesGcmInboundNonce`].
pub fn open_record(
    kms: &impl KekProvider,
    kek: &KekHandle,
    record_id: &[u8],
    env: &SealedEnvelope,
    max_plaintext: usize,
) -> Result<SecretBuffer, EnvelopeError> {
    if kek.slot_id != env.slot_id {
        return Err(EnvelopeError::SlotIdMismatch {
            kek_slot: kek.slot_id,
            envelope_slot: env.slot_id,
        });
    }
    if kek.key_version != env.key_version {
        return Err(EnvelopeError::KeyVersionMismatch {
            kek_version: kek.key_version,
            envelope_version: env.key_version,
        });
    }
    if env.wrapped_dek.is_empty() {
        return Err(EnvelopeError::EmptyWrappedDek);
    }
    if env.wrapped_dek.len() > DEFAULT_MAX_WRAPPED_DEK_LEN {
        return Err(EnvelopeError::WrappedDekTooLarge {
            wrapped_dek_len: env.wrapped_dek.len(),
            max_wrapped_dek_len: DEFAULT_MAX_WRAPPED_DEK_LEN,
        });
    }
    if env.ciphertext.len() < AES_GCM_TAG_LEN {
        return Err(EnvelopeError::CiphertextTooShort {
            ciphertext_len: env.ciphertext.len(),
            min_ciphertext_len: AES_GCM_TAG_LEN,
        });
    }
    let max_ciphertext_len = max_plaintext.saturating_add(AES_GCM_TAG_LEN);
    if env.ciphertext.len() > max_ciphertext_len {
        return Err(EnvelopeError::CiphertextTooLarge {
            ciphertext_len: env.ciphertext.len(),
            max_ciphertext_len,
        });
    }

    let dek = kms
        .unwrap_dek(kek, &env.wrapped_dek)
        .map_err(EnvelopeError::KmsFailed)?;
    let inbound_nonce = AesGcmInboundNonce::from_bytes(env.nonce);
    let (enc_key, expected_commitment) = derive_envelope_keys(
        &dek,
        inbound_nonce.as_bytes(),
        env.slot_id,
        env.key_version,
        record_id,
        &env.wrapped_dek,
    )
    .map_err(|_| EnvelopeError::AuthenticationFailed)?;
    let provided_commitment = CtDigest32::new(env.key_commitment);
    if !bool::from(expected_commitment.ct_eq(&provided_commitment)) {
        return Err(EnvelopeError::AuthenticationFailed);
    }

    let cipher = Aes256Gcm::new(enc_key.as_bytes().into());
    let plaintext = with_envelope_aad(
        env.slot_id,
        env.key_version,
        &env.key_commitment,
        record_id,
        &env.wrapped_dek,
        |aad| {
            cipher
                .decrypt(
                    &Nonce::from(*inbound_nonce.as_bytes()),
                    Payload {
                        msg: &env.ciphertext,
                        aad,
                    },
                )
                .map_err(|_| EnvelopeError::AuthenticationFailed)
        },
    )??;
    Ok(SecretBuffer::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockKms {
        wrap_calls: std::cell::Cell<usize>,
        unwrap_calls: std::cell::Cell<usize>,
    }

    impl MockKms {
        fn new() -> Self {
            Self {
                wrap_calls: std::cell::Cell::new(0),
                unwrap_calls: std::cell::Cell::new(0),
            }
        }

        fn mask_byte(kek: &KekHandle, idx: usize) -> u8 {
            ((kek.slot_id as u8).wrapping_mul(31))
                ^ ((kek.key_version as u8).wrapping_mul(17))
                ^ (idx as u8)
        }
    }

    impl KekProvider for MockKms {
        fn wrap_dek_into(
            &self,
            kek: &KekHandle,
            dek: &SecretKey,
            out: &mut FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>,
        ) -> Result<(), KmsError> {
            self.wrap_calls.set(self.wrap_calls.get() + 1);
            out.clear();
            for (i, &b) in dek.as_bytes().iter().enumerate() {
                out.push_byte(b ^ Self::mask_byte(kek, i)).map_err(|_| {
                    KmsError::BufferTooSmall {
                        capacity: out.capacity(),
                    }
                })?;
            }
            Ok(())
        }

        fn unwrap_dek(&self, kek: &KekHandle, wrapped: &[u8]) -> Result<SecretKey, KmsError> {
            self.unwrap_calls.set(self.unwrap_calls.get() + 1);
            if wrapped.len() != 32 {
                return Err(KmsError::InvalidWrappedDek);
            }
            Ok(SecretKey::from_writer(|dek| {
                for (i, dst) in dek.iter_mut().enumerate() {
                    *dst = wrapped[i] ^ Self::mask_byte(kek, i);
                }
            }))
        }
    }

    #[test]
    fn envelope_seal_and_open_roundtrip_succeeds() {
        let kms = MockKms::new();
        let kek = KekHandle::new(1, 7);
        let record_id = b"tenant-9/invoice-42";
        let plaintext = b"envelope-protected billing secret";

        let env = seal_record(&kms, &kek, record_id, plaintext).unwrap();
        assert_eq!(env.slot_id, 1);
        assert_eq!(env.key_version, 7);
        assert_eq!(env.ciphertext.len(), plaintext.len() + 16);
        assert_ne!(env.ciphertext.as_slice(), plaintext);
        assert_eq!(kms.wrap_calls.get(), 1);
        assert_eq!(kms.unwrap_calls.get(), 0);

        let opened = open_record(&kms, &kek, record_id, &env, plaintext.len()).unwrap();
        assert_eq!(opened.as_slice(), plaintext);
        assert_eq!(format!("{opened:?}"), "SecretBuffer([REDACTED])");
        assert_eq!(kms.unwrap_calls.get(), 1);

        // ختم نفس السجل مرتين يولّد Nonce ونصًا مشفّرًا مختلفين
        let env2 = seal_record(&kms, &kek, record_id, plaintext).unwrap();
        assert_ne!(env.nonce, env2.nonce);
        assert_ne!(env.ciphertext, env2.ciphertext);
    }

    #[test]
    fn envelope_open_rejects_key_version_mismatch_without_calling_kms() {
        let kms = MockKms::new();
        let kek_v1 = KekHandle::new(1, 1);
        let kek_v2 = KekHandle::new(1, 2);

        let env = seal_record(&kms, &kek_v1, b"rec-1", b"payload").unwrap();
        let err = open_record(&kms, &kek_v2, b"rec-1", &env, 64).unwrap_err();
        assert_eq!(
            err,
            EnvelopeError::KeyVersionMismatch {
                kek_version: 2,
                envelope_version: 1,
            }
        );
        assert_eq!(kms.unwrap_calls.get(), 0);
    }

    #[test]
    fn envelope_open_rejects_ciphertext_over_max_plaintext_without_calling_kms() {
        let kms = MockKms::new();
        let kek = KekHandle::new(2, 3);
        let plaintext = [0xABu8; 32];

        let env = seal_record(&kms, &kek, b"rec-size", &plaintext).unwrap();
        assert_eq!(env.ciphertext.len(), 48);

        let err = open_record(&kms, &kek, b"rec-size", &env, 31).unwrap_err();
        assert_eq!(
            err,
            EnvelopeError::CiphertextTooLarge {
                ciphertext_len: 48,
                max_ciphertext_len: 47,
            }
        );
        assert_eq!(kms.unwrap_calls.get(), 0);

        // max_plaintext = usize::MAX لا يسبب فيضانًا حسابيًا بفضل saturating_add(16)
        let opened = open_record(&kms, &kek, b"rec-size", &env, usize::MAX).unwrap();
        assert_eq!(opened.as_slice(), &plaintext);
        assert_eq!(kms.unwrap_calls.get(), 1);
    }

    #[test]
    fn envelope_open_rejects_truncated_ciphertext_and_invalid_wrapped_dek_without_calling_kms() {
        let kms = MockKms::new();
        let kek = KekHandle::new(2, 4);
        let check = |mutate: &dyn Fn(&mut SealedEnvelope), expected: EnvelopeError| {
            let mut env = seal_record(&kms, &kek, b"rec-bounds", b"hello").unwrap();
            mutate(&mut env);
            assert_eq!(
                open_record(&kms, &kek, b"rec-bounds", &env, 64).unwrap_err(),
                expected
            );
            assert_eq!(kms.unwrap_calls.get(), 0);
        };

        // 1) نص مشفّر مبتور أقصر من وسم GCM (0 و 15 بايت) -> 0 نداءات KMS
        for bad_len in [0usize, 15] {
            check(
                &|env| env.ciphertext.truncate(bad_len),
                EnvelopeError::CiphertextTooShort {
                    ciphertext_len: bad_len,
                    min_ciphertext_len: AES_GCM_TAG_LEN,
                },
            );
        }

        // 2) wrapped_dek فارغ -> 0 نداءات KMS
        check(
            &|env| env.wrapped_dek.clear(),
            EnvelopeError::EmptyWrappedDek,
        );

        // 3) wrapped_dek يتجاوز DEFAULT_MAX_WRAPPED_DEK_LEN -> 0 نداءات KMS
        check(
            &|env| env.wrapped_dek = vec![0xAAu8; DEFAULT_MAX_WRAPPED_DEK_LEN + 1],
            EnvelopeError::WrappedDekTooLarge {
                wrapped_dek_len: DEFAULT_MAX_WRAPPED_DEK_LEN + 1,
                max_wrapped_dek_len: DEFAULT_MAX_WRAPPED_DEK_LEN,
            },
        );
    }

    #[test]
    fn envelope_open_rejects_tampered_aad_ciphertext_nonce_and_wrapped_dek() {
        let kms = MockKms::new();
        let kek = KekHandle::new(3, 5);
        let record_id = b"acct-100";
        let plaintext = b"wire-transfer-order";

        // 1) تغيير record_id (AAD) يبطل المصادقة
        let env = seal_record(&kms, &kek, record_id, plaintext).unwrap();
        assert_eq!(
            open_record(&kms, &kek, b"acct-999", &env, 128).unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );

        // 2-4) العبث بالنص المشفّر أو الـ Nonce أو الـ wrapped_dek يبطل المصادقة
        let mutators: [fn(&mut SealedEnvelope); 3] = [
            |e| e.ciphertext[0] ^= 0x01,
            |e| e.nonce[0] ^= 0x80,
            |e| e.wrapped_dek[0] ^= 0x01,
        ];
        for mutate in mutators {
            let mut tampered = seal_record(&kms, &kek, record_id, plaintext).unwrap();
            mutate(&mut tampered);
            assert_eq!(
                open_record(&kms, &kek, record_id, &tampered, 128).unwrap_err(),
                EnvelopeError::AuthenticationFailed
            );
        }
    }

    #[test]
    fn envelope_open_rejects_cross_slot_swap_without_calling_kms() {
        let kms = MockKms::new();
        let kek_slot_1 = KekHandle::new(1, 7);
        let kek_slot_2 = KekHandle::new(2, 7);

        let env = seal_record(&kms, &kek_slot_1, b"rec-slot", b"tenant-secret").unwrap();
        let err = open_record(&kms, &kek_slot_2, b"rec-slot", &env, 64).unwrap_err();
        assert_eq!(
            err,
            EnvelopeError::SlotIdMismatch {
                kek_slot: 2,
                envelope_slot: 1,
            }
        );
        assert_eq!(kms.unwrap_calls.get(), 0);
    }

    #[test]
    fn envelope_aad_authenticates_slot_id_key_version_and_wrapped_dek_even_with_permissive_kms() {
        /// مزوّد KMS متساهل يُعيد نفس DEK بغض النظر عن slot_id أو key_version أو البايتات الزائدة
        /// في wrapped_dek، لإثبات أن AAD (Wrap-Before-Encrypt) يرفض العبث مستقلًا عن KMS.
        struct PermissiveKms;

        impl KekProvider for PermissiveKms {
            fn wrap_dek_into(
                &self,
                _kek: &KekHandle,
                dek: &SecretKey,
                out: &mut FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>,
            ) -> Result<(), KmsError> {
                out.clear();
                out.push_slice(dek.as_bytes())
                    .map_err(|_| KmsError::BufferTooSmall {
                        capacity: out.capacity(),
                    })
            }

            fn unwrap_dek(&self, _kek: &KekHandle, wrapped: &[u8]) -> Result<SecretKey, KmsError> {
                if wrapped.len() < 32 {
                    return Err(KmsError::InvalidWrappedDek);
                }
                Ok(SecretKey::from_writer(|dek| {
                    dek.copy_from_slice(&wrapped[..32]);
                }))
            }
        }

        let kms = PermissiveKms;
        let kek_slot_1 = KekHandle::new(1, 5);
        let kek_slot_2 = KekHandle::new(2, 5);
        let kek_ver_6 = KekHandle::new(1, 6);
        let record_id = b"tenant-a/doc-1";

        // 1-3) تزوير slot_id أو key_version أو إلحاق بايتات بـ wrapped_dek يفشل في مصادقة AAD
        type EnvelopeMutator = fn(&mut SealedEnvelope);
        let cases: [(&KekHandle, EnvelopeMutator); 3] = [
            (&kek_slot_2, |e| e.slot_id = 2),
            (&kek_ver_6, |e| e.key_version = 6),
            (&kek_slot_1, |e| e.wrapped_dek.push(0x99)),
        ];
        for (open_kek, mutate) in cases {
            let mut env = seal_record(&kms, &kek_slot_1, record_id, b"sensitive-doc").unwrap();
            mutate(&mut env);
            assert_eq!(
                open_record(&kms, open_kek, record_id, &env, 64).unwrap_err(),
                EnvelopeError::AuthenticationFailed
            );
        }
    }

    #[test]
    fn envelope_aad_stack_boundary_and_oversized_record_id_fallback_match_wire_format() {
        let kms = MockKms::new();
        let kek = KekHandle::new(4, 9);
        let plaintext = b"oversized-aad-fallback-payload";

        // 75 ثابتة (domain 19 + slot 4 + ver 4 + key_commitment 32 + rec_len 8 + wrapped_len 8) + wrapped_dek 32 = 107
        // => record_id بطول 149 يملأ 256 بايت على المكدّس بالضبط، و150 و512 يعبران إلى مسار Vec<u8>.
        for record_len in [0usize, 32, 149, 150, 512] {
            let mut record_id: Vec<u8> = (0..record_len).map(|i| (i % 251) as u8).collect();
            let env = seal_record(&kms, &kek, &record_id, plaintext).unwrap();

            // التحقق من تطابق بايتات with_envelope_aad مع الصيغة السلكية القياسية v2 (CMT-4)
            let mut expected_aad = Vec::new();
            expected_aad.extend_from_slice(ENVELOPE_AAD_DOMAIN_V2);
            expected_aad.extend_from_slice(&env.slot_id.to_be_bytes());
            expected_aad.extend_from_slice(&env.key_version.to_be_bytes());
            expected_aad.extend_from_slice(&env.key_commitment);
            expected_aad.extend_from_slice(&(record_id.len() as u64).to_be_bytes());
            expected_aad.extend_from_slice(&record_id);
            expected_aad.extend_from_slice(&(env.wrapped_dek.len() as u64).to_be_bytes());
            expected_aad.extend_from_slice(&env.wrapped_dek);

            let actual_aad = with_envelope_aad(
                env.slot_id,
                env.key_version,
                &env.key_commitment,
                &record_id,
                &env.wrapped_dek,
                |aad| aad.to_vec(),
            )
            .unwrap();
            assert_eq!(actual_aad, expected_aad);

            let opened = open_record(&kms, &kek, &record_id, &env, plaintext.len()).unwrap();
            assert_eq!(opened.as_slice(), plaintext);

            // تعديل بايت واحد في record_id الطويل (بعد الحد 256) يجب أن يُفشل المصادقة
            if let Some(last) = record_id.last_mut() {
                *last ^= 0x01;
            } else {
                record_id.push(0x01);
            }
            assert_eq!(
                open_record(&kms, &kek, &record_id, &env, plaintext.len()).unwrap_err(),
                EnvelopeError::AuthenticationFailed
            );
        }
    }

    #[test]
    fn envelope_open_rejects_tampered_key_commitment() {
        let kms = MockKms::new();
        let kek = KekHandle::new(5, 2);
        let record_id = b"tenant-cmt4/rec-1";
        let plaintext = b"cmt4-commitment-tamper-payload";

        let mut env = seal_record(&kms, &kek, record_id, plaintext).unwrap();

        for byte_idx in [0usize, 15, 31] {
            env.key_commitment[byte_idx] ^= 0x01;
            assert_eq!(
                open_record(&kms, &kek, record_id, &env, plaintext.len()).unwrap_err(),
                EnvelopeError::AuthenticationFailed
            );
            env.key_commitment[byte_idx] ^= 0x01;
        }
    }

    #[test]
    fn envelope_cmt4_rejects_multi_key_swap_under_permissive_kms() {
        /// مزوّد KMS متساهل يسمح بتبديل الـ DEK المُعاد عند `unwrap_dek` إلى مفتاح مختلف
        /// (يحاكي محاولة فك نفس المظروف تحت مفتاح ثانٍ كما في هجمات Invisible Salamanders).
        struct SwappingKms {
            override_dek: std::cell::Cell<Option<[u8; 32]>>,
        }

        impl KekProvider for SwappingKms {
            fn wrap_dek_into(
                &self,
                _kek: &KekHandle,
                dek: &SecretKey,
                out: &mut FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>,
            ) -> Result<(), KmsError> {
                out.clear();
                out.push_slice(dek.as_bytes())
                    .map_err(|_| KmsError::BufferTooSmall {
                        capacity: out.capacity(),
                    })
            }

            fn unwrap_dek(&self, _kek: &KekHandle, wrapped: &[u8]) -> Result<SecretKey, KmsError> {
                if let Some(other) = self.override_dek.get() {
                    return Ok(SecretKey::new(other));
                }
                if wrapped.len() != 32 {
                    return Err(KmsError::InvalidWrappedDek);
                }
                Ok(SecretKey::from_writer(|dek| dek.copy_from_slice(wrapped)))
            }
        }

        let kms = SwappingKms {
            override_dek: std::cell::Cell::new(None),
        };
        let kek = KekHandle::new(6, 1);
        let record_id = b"tenant-multi-key/doc-7";
        let plaintext = b"must-commit-to-single-dek";

        let env = seal_record(&kms, &kek, record_id, plaintext).unwrap();
        assert_eq!(
            open_record(&kms, &kek, record_id, &env, plaintext.len())
                .unwrap()
                .as_slice(),
            plaintext
        );

        // تبديل DEK بمفتاح مختلف يُرفض فورًا عند مقارنة key_commitment بزمن ثابت قبل فك التشفير
        let mut alternate_dek: [u8; 32] = env.wrapped_dek.as_slice().try_into().unwrap();
        alternate_dek[0] ^= 0xFF;
        kms.override_dek.set(Some(alternate_dek));
        assert_eq!(
            open_record(&kms, &kek, record_id, &env, plaintext.len()).unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );
    }

    #[test]
    fn envelope_hkdf_cmt4_domain_separates_encryption_key_and_commits_all_aad_fields() {
        let dek = SecretKey::new([0x3Au8; 32]);
        let nonce_a = [0x11u8; 12];
        let nonce_b = [0x12u8; 12];
        let dek_other = SecretKey::new([0x3Bu8; 32]);
        let record_id = b"tenant-a/rec-1";
        let wrapped_dek = [0x7Cu8; 32];

        let (enc_a, commit_a) =
            derive_envelope_keys(&dek, &nonce_a, 1, 1, record_id, &wrapped_dek).unwrap();
        let (enc_a_repeat, commit_a_repeat) =
            derive_envelope_keys(&dek, &nonce_a, 1, 1, record_id, &wrapped_dek).unwrap();
        let (enc_b, commit_b) =
            derive_envelope_keys(&dek, &nonce_b, 1, 1, record_id, &wrapped_dek).unwrap();
        let (enc_other, commit_other) =
            derive_envelope_keys(&dek_other, &nonce_a, 1, 1, record_id, &wrapped_dek).unwrap();

        // الاشتقاق حتمي لنفس (dek, nonce, slot_id, key_version, record_id, wrapped_dek)
        assert!(bool::from(enc_a.ct_eq(&enc_a_repeat)));
        assert_eq!(commit_a, commit_a_repeat);

        // فصل النطاق: enc_key يختلف عن raw dek وعن key_commitment
        assert!(!bool::from(enc_a.ct_eq(&dek)));
        assert_ne!(enc_a.as_bytes(), commit_a.as_bytes());
        assert_ne!(dek.as_bytes(), commit_a.as_bytes());

        // تغيير الـ nonce أو الـ dek يغيّر كلا المشتقين (enc_key و key_commitment)
        assert!(!bool::from(enc_a.ct_eq(&enc_b)));
        assert_ne!(commit_a, commit_b);
        assert!(!bool::from(enc_a.ct_eq(&enc_other)));
        assert_ne!(commit_a, commit_other);

        // CMT-4: تغيير بت واحد في أي من slot_id أو key_version أو record_id أو wrapped_dek
        // يغيّر key_commitment حتميًا (بينما يبقى enc_key مشتقًا من (dek, nonce) فقط).
        let (enc_diff_slot, commit_diff_slot) =
            derive_envelope_keys(&dek, &nonce_a, 2, 1, record_id, &wrapped_dek).unwrap();
        let (enc_diff_ver, commit_diff_ver) =
            derive_envelope_keys(&dek, &nonce_a, 1, 2, record_id, &wrapped_dek).unwrap();
        let (enc_diff_rec, commit_diff_rec) =
            derive_envelope_keys(&dek, &nonce_a, 1, 1, b"tenant-a/rec-2", &wrapped_dek).unwrap();
        let mut alt_wrapped = wrapped_dek;
        alt_wrapped[31] ^= 0x01;
        let (enc_diff_wrapped, commit_diff_wrapped) =
            derive_envelope_keys(&dek, &nonce_a, 1, 1, record_id, &alt_wrapped).unwrap();

        assert!(bool::from(enc_a.ct_eq(&enc_diff_slot)));
        assert!(bool::from(enc_a.ct_eq(&enc_diff_ver)));
        assert!(bool::from(enc_a.ct_eq(&enc_diff_rec)));
        assert!(bool::from(enc_a.ct_eq(&enc_diff_wrapped)));
        assert_ne!(commit_a, commit_diff_slot);
        assert_ne!(commit_a, commit_diff_ver);
        assert_ne!(commit_a, commit_diff_rec);
        assert_ne!(commit_a, commit_diff_wrapped);
    }

    /// ضرب في الحقل المنتهي `GF(2^128)` وفق خوارزمية NIST SP 800-38D Algorithm 1
    /// (`x^128 + x^7 + x^2 + x + 1`، القيمة العكسية `R = 0xE1 << 120`).
    fn gf128_mul(x: u128, y: u128) -> u128 {
        const R: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000;
        let mut z = 0u128;
        let mut v = y;
        for i in 0..128 {
            if ((x >> (127 - i)) & 1) == 1 {
                z ^= v;
            }
            let lsb = v & 1;
            v >>= 1;
            if lsb == 1 {
                v ^= R;
            }
        }
        z
    }

    /// اختبار تراجع حتمي لهجوم تصادم `GHASH` فوق `GF(2^128)` (CMT-1 مقابل CMT-4):
    /// 1. يشتق `enc_key` ويحسب مفتاح `GHASH` الفرعي الحقيقي `H = AES-256(enc_key, 0^128)`.
    /// 2. يبني معرّفَي سجل متساويَي الطول `record_id_1` و`record_id_2` يختلفان في كتلتَي `GHASH`
    ///    متتاليتين بمقدار `Delta_1` و`Delta_2 = Delta_1 * H` فوق `GF(2^128)`.
    /// 3. يُثبت أن `Aes256Gcm` الخام (وكذلك أي التزام CMT-1 يقتصر على `(dek, nonce)`) يقبل
    ///    كلا المعرّفين تحت نفس وسم المصادقة تمامًا.
    /// 4. يُثبت أن `open_record` يرفض `record_id_2` فورًا عند فحص `key_commitment` ثابت الزمن
    ///    بفضل التزام `CMT-4` الحقيقي الذي يبثّ البيانات الوصفية داخل `Hmac<Sha256>`.
    #[test]
    fn envelope_cmt4_rejects_gf128_ghash_record_id_collision_that_raw_aes_gcm_accepts() {
        use aes_gcm::aes::{Aes256, cipher::BlockCipherEncrypt};

        let kms = MockKms::new();
        let kek = KekHandle::new(9, 4);
        let plaintext = b"cmt4-blocks-linear-ghash-aad-collision";

        // يبدأ حقل `record_id` في `with_envelope_aad` عند الإزاحة 67 بايت:
        // domain(19) + slot(4) + ver(4) + key_commitment(32) + record_id_len(8) = 67.
        // 67 + 13 = 80 (= 5 * 16)، لذا تشغل البايتات [13..29] و[29..45] كتلتَي GHASH متتاليتين تمامًا!
        let record_id_1 = [0x41u8; 45];
        let env = seal_record(&kms, &kek, &record_id_1, plaintext).unwrap();

        // استرجاع DEK واشتقاق enc_key لحساب مفتاح GHASH الحقيقي H = AES-256(enc_key, 0^128).
        let dek = kms.unwrap_dek(&kek, &env.wrapped_dek).unwrap();
        let (enc_key, commit_1) = derive_envelope_keys(
            &dek,
            &env.nonce,
            env.slot_id,
            env.key_version,
            &record_id_1,
            &env.wrapped_dek,
        )
        .unwrap();
        assert_eq!(commit_1.as_bytes(), &env.key_commitment);

        let aes = Aes256::new(enc_key.as_bytes().into());
        let mut h_block = [0u8; 16].into();
        aes.encrypt_block(&mut h_block);
        let h = u128::from_be_bytes(h_block.into());

        // بناء تصادم GHASH: (Delta_1 * H) XOR Delta_2 = 0 في GF(2^128) => نفس وسم GCM بالضبط!
        let delta_1: u128 = 0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210;
        let delta_2: u128 = gf128_mul(delta_1, h);
        let d1_bytes = delta_1.to_be_bytes();
        let d2_bytes = delta_2.to_be_bytes();

        let mut record_id_2 = record_id_1;
        for i in 0..16 {
            record_id_2[13 + i] ^= d1_bytes[i];
            record_id_2[29 + i] ^= d2_bytes[i];
        }
        assert_ne!(record_id_1, record_id_2);

        // 1) إثبات أن Aes256Gcm الخام يقبل record_id_2 المزوّر تحت نفس النص المشفّر والوسم تمامًا!
        let raw_cipher = Aes256Gcm::new(enc_key.as_bytes().into());
        let raw_pt_1 = with_envelope_aad(
            env.slot_id,
            env.key_version,
            &env.key_commitment,
            &record_id_1,
            &env.wrapped_dek,
            |aad| {
                raw_cipher
                    .decrypt(
                        &Nonce::from(env.nonce),
                        Payload {
                            msg: &env.ciphertext,
                            aad,
                        },
                    )
                    .expect("raw Aes256Gcm must accept original record_id_1")
            },
        )
        .unwrap();
        let raw_pt_2 = with_envelope_aad(
            env.slot_id,
            env.key_version,
            &env.key_commitment,
            &record_id_2,
            &env.wrapped_dek,
            |aad| {
                raw_cipher
                    .decrypt(
                        &Nonce::from(env.nonce),
                        Payload {
                            msg: &env.ciphertext,
                            aad,
                        },
                    )
                    .expect("raw Aes256Gcm MUST collide and accept forged GF(2^128) record_id_2")
            },
        )
        .unwrap();
        assert_eq!(raw_pt_1.as_slice(), plaintext);
        assert_eq!(raw_pt_2.as_slice(), plaintext);

        // 2) إثبات أن التزام CMT-4 الحقيقي يختلف لـ record_id_2 وأن open_record يرفضه فورًا
        //    عند مقارنة key_commitment ثابتة الزمن قبل الوصول إلى Aes256Gcm::decrypt.
        let (_enc_key_2, commit_2) = derive_envelope_keys(
            &dek,
            &env.nonce,
            env.slot_id,
            env.key_version,
            &record_id_2,
            &env.wrapped_dek,
        )
        .unwrap();
        assert_ne!(commit_1, commit_2);
        assert_eq!(
            open_record(&kms, &kek, &record_id_2, &env, plaintext.len()).unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );
    }

    #[test]
    fn envelope_aad_len_fails_closed_on_usize_overflow() {
        const FIXED_LEN: usize = ENVELOPE_AAD_DOMAIN_V2.len() + 4 + 4 + 32 + 8 + 8;
        assert_eq!(envelope_aad_len(0, 0), Ok(FIXED_LEN));
        assert_eq!(envelope_aad_len(usize::MAX - FIXED_LEN, 0), Ok(usize::MAX));
        assert_eq!(
            envelope_aad_len(usize::MAX - FIXED_LEN + 1, 0),
            Err(EnvelopeError::AadLengthOverflow)
        );
        assert_eq!(
            envelope_aad_len(usize::MAX - FIXED_LEN, 1),
            Err(EnvelopeError::AadLengthOverflow)
        );
        assert_eq!(
            envelope_aad_len(usize::MAX, 0),
            Err(EnvelopeError::AadLengthOverflow)
        );
        assert_eq!(
            envelope_aad_len(0, usize::MAX),
            Err(EnvelopeError::AadLengthOverflow)
        );
    }

    #[test]
    fn envelope_propagates_structured_kms_errors_for_matching() {
        struct FailingKms;

        impl KekProvider for FailingKms {
            fn wrap_dek_into(
                &self,
                kek: &KekHandle,
                _dek: &SecretKey,
                _out: &mut FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>,
            ) -> Result<(), KmsError> {
                Err(KmsError::KeyUnavailable {
                    slot_id: kek.slot_id,
                    key_version: kek.key_version,
                })
            }

            fn unwrap_dek(&self, _kek: &KekHandle, _wrapped: &[u8]) -> Result<SecretKey, KmsError> {
                Err(KmsError::BackendUnavailable)
            }
        }

        let kek = KekHandle::new(8, 2);
        let seal_err = seal_record(&FailingKms, &kek, b"rec-kms", b"secret").unwrap_err();
        assert_eq!(
            seal_err,
            EnvelopeError::KmsFailed(KmsError::KeyUnavailable {
                slot_id: 8,
                key_version: 2,
            })
        );

        let mock = MockKms::new();
        let mut env = seal_record(&mock, &kek, b"rec-kms", b"secret").unwrap();
        let open_err = open_record(&FailingKms, &kek, b"rec-kms", &env, 64).unwrap_err();
        assert_eq!(
            open_err,
            EnvelopeError::KmsFailed(KmsError::BackendUnavailable)
        );

        // Truncated wrapped_dek triggers structured KmsError::InvalidWrappedDek from MockKms
        env.wrapped_dek.truncate(16);
        let invalid_err = open_record(&mock, &kek, b"rec-kms", &env, 64).unwrap_err();
        assert_eq!(
            invalid_err,
            EnvelopeError::KmsFailed(KmsError::InvalidWrappedDek)
        );
    }
}
