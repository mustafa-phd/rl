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

/// السقف الأقصى الافتراضي لطول `record_id` المقبول قبل استدعاء `KMS` أو بناء `AAD` (1024 بايت).
pub const DEFAULT_MAX_RECORD_ID_LEN: usize = 1024;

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
#[non_exhaustive]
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
    #[error("record_id length ({record_id_len}) exceeds maximum allowed ({max_record_id_len})")]
    RecordIdTooLarge {
        record_id_len: usize,
        max_record_id_len: usize,
    },
    #[error("envelope AAD total length overflows usize")]
    AadLengthOverflow,
    #[error("envelope AES-256-GCM encryption failed")]
    EncryptionFailed,
    #[error("envelope AES-256-GCM authentication failed (tampered ciphertext, AAD, or wrong DEK)")]
    AuthenticationFailed,
}

/// أخطاء التحقق عند بناء [`KekHandle`] معتم صالح.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KekHandleError {
    #[error("KEK handle slot_id must be greater than zero")]
    ZeroSlotId,
    #[error("KEK handle key_version must be greater than zero")]
    ZeroKeyVersion,
}

/// مقبض معتم لمفتاح `KEK` داخل `HSM` (`cryptoki::ObjectHandle`) أو `TPM 2.0` (`tss_esapi::KeyHandle`).
///
/// لا يحتوي على أي بايتات سرية ولا يطبّق `Clone`/`Copy` عمدًا لفرض ملكية واضحة للمقبض،
/// وحقوله خاصة فلا يمكن بناؤه إلا عبر [`KekHandle::new`] بعد التحقق من أن الفتحة والإصدار غير صفريين:
///
/// ```compile_fail,E0451
/// use level_09_crypto_pqc::aead::KekHandle;
///
/// // ❌ خطأ ترجمة E0451: حقول KekHandle خاصة ولا يمكن بناؤها مباشرة دون المرور عبر new
/// let _forged = KekHandle {
///     slot_id: 0,
///     key_version: 0,
/// };
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct KekHandle {
    slot_id: u32,
    key_version: u32,
}

impl KekHandle {
    /// ينشئ مقبضًا معتمًا لمفتاح `KEK` مرتبطًا برقم الفتحة (`slot_id`) وإصدار المفتاح (`key_version`)
    /// بعد التحقق من أن كلتا القيمتين غير صفريتين.
    pub const fn new(slot_id: u32, key_version: u32) -> Result<Self, KekHandleError> {
        if slot_id == 0 {
            return Err(KekHandleError::ZeroSlotId);
        }
        if key_version == 0 {
            return Err(KekHandleError::ZeroKeyVersion);
        }
        Ok(Self {
            slot_id,
            key_version,
        })
    }

    /// يعيد رقم الفتحة العتادية (`slot_id`) المرتبط بهذا المقبض.
    pub const fn slot_id(&self) -> u32 {
        self.slot_id
    }

    /// يعيد إصدار مفتاح التغليف (`key_version`) المرتبط بهذا المقبض.
    pub const fn key_version(&self) -> u32 {
        self.key_version
    }
}

/// واجهة مزوّد تغليف المفاتيح (`HSM`/`TPM`/`KMS`) التي تغلّف `DEK` مباشرةً داخل مخزن مكدّس
/// ثابت السعة [`FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>`] بصفر تخصيص على الكومة، وتفكّ تغليفه
/// إلى [`SecretKey`] مع أخطاء مهيكلة [`KmsError`] دون تصدير `KEK` أو تمرير مصفوفات بايتات خام.
pub trait KekProvider: Send + Sync {
    fn wrap_dek_into(
        &self,
        kek: &KekHandle,
        dek: &SecretKey,
        out: &mut FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>,
    ) -> Result<(), KmsError>;

    fn unwrap_dek(&self, kek: &KekHandle, wrapped: &[u8]) -> Result<SecretKey, KmsError>;
}

/// مظروف مشفَّر يحتوي على معرّف فتحة `KMS` (`slot_id`) وإصدار `KEK` وقيمة `Nonce`
/// ووسم الالتزام بالمفتاح `key_commitment` (CMT-4 بطول 32 بايت عبر `HKDF-SHA256`)
/// ومفتاح `DEK` المغلَّف والنص المشفّر المصادَق.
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
        if let Some(slot) = dst.get_mut(pos..pos + bytes.len()) {
            slot.copy_from_slice(bytes);
        }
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

/// يبني البيانات المرتبطة (`AAD`) لربط بيانات المظروف (`Wrap-Before-Encrypt`) مع وسم الالتزام `key_commitment`
/// على المكدّس داخل مخزن `[u8; 256]` دون أي تخصيص على الكومة للحالات المعتادة، ولا يلجأ إلى `Vec<u8>`
/// إلا عندما يتجاوز الطول الفعلي للبيانات المرتبطة (`AAD`) سقف 256 بايت، مع تمرير كلا المسارين عبر [`write_envelope_aad`]
/// والرفض الآمن (`Fail-Closed`) فور فيضان طول البيانات المرتبطة (`AAD`) (`EnvelopeError::AadLengthOverflow`).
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
        if let Some(aad_buf) = stack_buf.get_mut(..total_len) {
            write_envelope_aad(
                aad_buf,
                slot_id,
                key_version,
                key_commitment,
                record_id,
                wrapped_dek,
            );
            return Ok(f(aad_buf));
        }
    }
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

/// يشفّر سجلًا بنمط التشفير المغلَّف مع ربط البيانات الوصفية (**Wrap-Before-Encrypt**)
/// والالتزام بالمفتاح (**HKDF-SHA256 CMT-4**):
/// 1. يولّد `DEK` عشوائيًا داخل [`SecretKey`] عبر [`SecretKey::try_from_writer`] و[`AesGcmOutboundNonce`] عشوائيًا عبر `getrandom::fill`.
/// 2. يغلّف `DEK` **أولًا** عبر [`KekProvider::wrap_dek_into`] داخل مخزن مكدّس ثابت السعة لإنتاج `wrapped_dek`.
/// 3. يشتق عبر `HKDF-SHA256` فوق `(dek, nonce, domain)` مفتاح تشفير فرعي `enc_key` ووسم التزام بالمفتاح
///    `key_commitment` بطول 32 بايت (`CMT-4`) لمنع هجمات تزوير المفاتيح المتعددة (*Invisible Salamanders*).
/// 4. يبني `AAD` مفصول النطاق (`ENVELOPE_AAD_DOMAIN_V2`) ومسبوق الطول على المكدّس (`[u8; 256]` مع احتياطي `Vec<u8>`)
///    يربط `key_commitment` و`slot_id` و`key_version` و`record_id` و`wrapped_dek`.
/// 5. يستهلك قيمة `OutboundNonce` ويشفّر الحمولة محليًا بـ `AES-256-GCM` باستخدام `enc_key` فوق بيانات `AAD` هذه.
///    يُصفَّر `DEK` و`prk` و`enc_key` تلقائيًا عند كل مسار خروج أو خطأ.
pub fn seal_record(
    kms: &impl KekProvider,
    kek: &KekHandle,
    record_id: &[u8],
    plaintext: &[u8],
) -> Result<SealedEnvelope, EnvelopeError> {
    if record_id.len() > DEFAULT_MAX_RECORD_ID_LEN {
        return Err(EnvelopeError::RecordIdTooLarge {
            record_id_len: record_id.len(),
            max_record_id_len: DEFAULT_MAX_RECORD_ID_LEN,
        });
    }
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
/// 5. التحقق من عدم فيضان طول البيانات المرتبطة (`AAD`) عبر `envelope_aad_len` (`EnvelopeError::AadLengthOverflow`)
///    **قبل** استدعاء `KMS` لتفادي فك تغليف `DEK` مهدور.
/// 6. اشتقاق `(enc_key, expected_commitment)` عبر `HKDF-SHA256` فوق `(dek, env.nonce, domain)`
///    والتحقق ثابت الزمن من [`CtDigest32`] ضد `env.key_commitment` **قبل** استدعاء `Aes256Gcm::decrypt`.
/// 7. المصادقة على `key_commitment` و`slot_id` و`key_version` و`record_id` و`wrapped_dek` داخل `AAD` مع [`AesGcmInboundNonce`].
pub fn open_record(
    kms: &impl KekProvider,
    kek: &KekHandle,
    record_id: &[u8],
    env: &SealedEnvelope,
    max_plaintext: usize,
) -> Result<SecretBuffer, EnvelopeError> {
    if record_id.len() > DEFAULT_MAX_RECORD_ID_LEN {
        return Err(EnvelopeError::RecordIdTooLarge {
            record_id_len: record_id.len(),
            max_record_id_len: DEFAULT_MAX_RECORD_ID_LEN,
        });
    }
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
    envelope_aad_len(record_id.len(), env.wrapped_dek.len())?;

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
#[path = "envelope_tests.rs"]
mod tests;
