//! مخازن مؤقتة قابلة لإعادة الاستخدام (`AeadFuzzScratch`) ومزوّد [`FuzzKms`] الحتمي على المكدس
//! لأهداف الاختبار العشوائي في `aead.rs`.

use level_09_crypto_pqc::aead;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) struct AeadFuzzScratch {
    pub(crate) reseal_buf: Vec<u8>,
    pub(crate) alt_record_id: Vec<u8>,
    pub(crate) raw_wrapped_dek: Vec<u8>,
    pub(crate) raw_ct: Vec<u8>,
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) opened_buf: Vec<u8>,
    pub(crate) mutated_aad: Vec<u8>,
    pub(crate) epoch_ct: Vec<u8>,
    pub(crate) epoch_open: Vec<u8>,
    pub(crate) pre_rekey_ct: Vec<u8>,
    pub(crate) epoch2_ct: Vec<u8>,
    pub(crate) bounded_ct: Vec<u8>,
    pub(crate) reusable_vec: Vec<u8>,
}

impl AeadFuzzScratch {
    pub(crate) const fn new() -> Self {
        Self {
            reseal_buf: Vec::new(),
            alt_record_id: Vec::new(),
            raw_wrapped_dek: Vec::new(),
            raw_ct: Vec::new(),
            ciphertext: Vec::new(),
            opened_buf: Vec::new(),
            mutated_aad: Vec::new(),
            epoch_ct: Vec::new(),
            epoch_open: Vec::new(),
            pre_rekey_ct: Vec::new(),
            epoch2_ct: Vec::new(),
            bounded_ct: Vec::new(),
            reusable_vec: Vec::new(),
        }
    }
}

thread_local! {
    pub(crate) static AEAD_FUZZ_SCRATCH: RefCell<AeadFuzzScratch> =
        const { RefCell::new(AeadFuzzScratch::new()) };
}

/// طول `DEK` المغلَّف بصيغة `nonce (12B) || ciphertext (32B) || tag (16B)` في [`FuzzKms`].
const FUZZ_KMS_WRAPPED_LEN: usize = 12 + 32 + aead::AES_GCM_TAG_LEN;

/// مزوّد `KekProvider` حتمي داخل الذاكرة لأهداف الاختبار العشوائي لتشفير المظاريف.
///
/// يستخدم تغليف `AES-256-GCM` موضعيًا على المكدس عبر [`aead::SecretStackBuf`] و[`aead::seal_aes_256_gcm_in_place`]
/// و[`aead::open_aes_256_gcm_in_place`] بصفر تخصيص على الكومة (`AllocDelta::ZERO`)، مع `Nonce` فريد لكل تغليف
/// (`AtomicU64` ممزوج بـ `iv_seed` مشتق حتميًا من `master_secret` للحفاظ على قابلية إعادة إنتاج أعطال `libFuzzer`)
/// وربط `(slot_id, key_version)` داخل البيانات المرتبطة (`AAD`).
pub struct FuzzKms {
    pub(crate) master_secret: [u8; 32],
    iv_seed: [u8; 12],
    wrap_counter: AtomicU64,
    fail_wrap: bool,
    fail_unwrap: bool,
}

impl FuzzKms {
    pub fn new(master_secret: [u8; 32], fail_wrap: bool, fail_unwrap: bool) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"fuzz-kms-iv-v2");
        hasher.update(master_secret);
        let digest = hasher.finalize();
        let mut iv_seed = [0u8; 12];
        iv_seed.copy_from_slice(&digest[..12]);
        Self {
            master_secret,
            iv_seed,
            wrap_counter: AtomicU64::new(0),
            fail_wrap,
            fail_unwrap,
        }
    }

    fn wrap_aad(kek: &aead::KekHandle) -> [u8; 24] {
        let mut aad = [0u8; 24];
        aad[..16].copy_from_slice(b"fuzz-kms-wrap-v2");
        aad[16..20].copy_from_slice(&kek.slot_id().to_be_bytes());
        aad[20..24].copy_from_slice(&kek.key_version().to_be_bytes());
        aad
    }
}

impl aead::KekProvider for FuzzKms {
    fn wrap_dek_into(
        &self,
        kek: &aead::KekHandle,
        dek: &aead::SecretKey,
        out: &mut aead::FixedBuf<{ aead::DEFAULT_MAX_WRAPPED_DEK_LEN }>,
    ) -> Result<(), aead::KmsError> {
        if self.fail_wrap {
            return Err(aead::KmsError::BackendUnavailable);
        }
        let seq = self
            .wrap_counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                count.checked_add(1)
            })
            .map_err(|_| aead::KmsError::BackendUnavailable)?;
        let nonce_bytes = aead::derive_nonce(&self.iv_seed, seq);
        let aad = Self::wrap_aad(kek);

        let key = aead::SecretKey::new(self.master_secret);
        let outbound = aead::AesGcmOutboundNonce::from_bytes(nonce_bytes);
        let mut ct_and_tag = aead::SecretStackBuf::<{ 32 + aead::AES_GCM_TAG_LEN }>::new();
        ct_and_tag
            .try_extend_from_slice(dek.as_bytes())
            .map_err(|_| aead::KmsError::BackendUnavailable)?;
        aead::seal_aes_256_gcm_in_place(&key, outbound, &aad, &mut ct_and_tag)
            .map_err(|_| aead::KmsError::BackendUnavailable)?;

        out.clear();
        for slice in [nonce_bytes.as_slice(), ct_and_tag.as_bytes()] {
            out.push_slice(slice)
                .map_err(|_| aead::KmsError::BufferTooSmall {
                    capacity: aead::DEFAULT_MAX_WRAPPED_DEK_LEN,
                })?;
        }
        Ok(())
    }

    fn unwrap_dek(
        &self,
        kek: &aead::KekHandle,
        wrapped: &[u8],
    ) -> Result<aead::SecretKey, aead::KmsError> {
        if self.fail_unwrap {
            return Err(aead::KmsError::BackendUnavailable);
        }
        if wrapped.len() != FUZZ_KMS_WRAPPED_LEN {
            return Err(aead::KmsError::InvalidWrappedDek);
        }
        let nonce_bytes: [u8; 12] = wrapped[..12]
            .try_into()
            .map_err(|_| aead::KmsError::InvalidWrappedDek)?;
        let ct_and_tag = &wrapped[12..];
        let aad = Self::wrap_aad(kek);
        let key = aead::SecretKey::new(self.master_secret);
        let inbound = aead::AesGcmInboundNonce::from_bytes(nonce_bytes);
        let mut pt_buf = aead::SecretStackBuf::<{ 32 + aead::AES_GCM_TAG_LEN }>::new();
        pt_buf
            .try_extend_from_slice(ct_and_tag)
            .map_err(|_| aead::KmsError::InvalidWrappedDek)?;
        aead::open_aes_256_gcm_in_place(&key, &inbound, &aad, &mut pt_buf)
            .map_err(|_| aead::KmsError::InvalidWrappedDek)?;
        if pt_buf.len() != 32 {
            return Err(aead::KmsError::InvalidWrappedDek);
        }
        Ok(aead::SecretKey::from_writer(|dek| {
            dek.copy_from_slice(pt_buf.as_bytes());
        }))
    }
}

impl Drop for FuzzKms {
    fn drop(&mut self) {
        use sha2::digest::zeroize::Zeroize as _;
        self.master_secret.zeroize();
        self.iv_seed.zeroize();
    }
}
