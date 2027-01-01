//! قناة الفتح الاتجاهية (`AeadOpener`) ونافذة منع إعادة التشغيل المنزلقة (64 بت).

use std::fmt;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{AeadInOut, Buffer, KeyInit},
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::super::primitives::{
    AES_GCM_TAG_LEN, AeadError, SecretBuffer, SecretKey, SecretKeyBytes, derive_inbound_nonce,
};
use super::DEFAULT_MAX_PLAINTEXT_LEN;

/// الحالة الداخلية لنافذة منع إعادة التشغيل المنزلقة (خاصة بالكامل لمنع تزوير الحالة).
#[derive(Debug, Default)]
enum ReplayWindowState {
    #[default]
    Empty,
    Active {
        highest_seq: u64,
        bitmap: u64,
    },
}

/// نافذة منزلقة مضادة لإعادة التشغيل (64-bit bitmap فوق `highest_seq`) لا تتقدّم إلا بعد نجاح مصادقة AEAD.
///
/// تغلّف الحالة الداخلية بشكل معتم (`Opaque`) ولا تشتق `Clone` أو `Copy` لمنع ازدواج حالة النافذة
/// أو تزوير `highest_seq` و`bitmap` من خارج الوحدة.
///
/// ```compile_fail,E0599
/// use level_09_crypto_pqc::aead::ReplayWindow;
///
/// let win = ReplayWindow::default();
/// let _dup = win.clone();
/// ```
#[derive(Debug, Default)]
pub struct ReplayWindow {
    state: ReplayWindowState,
}

impl ReplayWindow {
    /// يعيد أعلى رقم تسلسل مُصادَق استُلم حتى الآن، أو `None` قبل استلام أي إطار صالح.
    pub fn highest_seq(&self) -> Option<u64> {
        match self.state {
            ReplayWindowState::Empty => None,
            ReplayWindowState::Active { highest_seq, .. } => Some(highest_seq),
        }
    }

    /// يتحقّق مما إذا كان رقم التسلسل `seq` مقبولًا ضمن النافذة المنزلقة (64 إطارًا)
    /// ويرفض أي رقم مكرر أو أقدم من النافذة بـ [`AeadError::ReplayDetected`].
    pub fn check(&self, seq: u64) -> Result<(), AeadError> {
        let ReplayWindowState::Active {
            highest_seq,
            bitmap,
        } = self.state
        else {
            return Ok(());
        };
        if seq > highest_seq {
            return Ok(());
        }
        let delta = highest_seq - seq;
        if delta >= 64 || (bitmap & (1u64 << delta)) != 0 {
            return Err(AeadError::ReplayDetected);
        }
        Ok(())
    }

    /// يُسجّل رقم التسلسل `seq` في النافذة المنزلقة بعد نجاح مصادقة `AEAD` فقط.
    pub fn accept(&mut self, seq: u64) {
        match &mut self.state {
            ReplayWindowState::Empty => {
                self.state = ReplayWindowState::Active {
                    highest_seq: seq,
                    bitmap: 1u64,
                };
            }
            ReplayWindowState::Active {
                highest_seq,
                bitmap,
            } => {
                if seq > *highest_seq {
                    let shift = seq - *highest_seq;
                    if shift >= 64 {
                        *bitmap = 1u64;
                    } else {
                        *bitmap = (*bitmap << shift) | 1u64;
                    }
                    *highest_seq = seq;
                } else {
                    let delta = *highest_seq - seq;
                    if delta < 64 {
                        *bitmap |= 1u64 << delta;
                    }
                }
            }
        }
    }
}

/// قناة فتح اتجاهية (`AES-256-GCM`) تمتلك مفتاح الاستقبال و`static_iv` ونافذة منزلقة (64 بت)
/// مضادة لإعادة التشغيل، وتكشف فقط `open_in_place` و`open_bounded` و`open` و`rekey`.
///
/// تفرض القناة ضبطًا دفاعيًا مغلقًا على الفشل (`Fail-Closed`) **قبل** أي تخصيص على الكومة:
/// - تتحقق `open_in_place` من نافذة منع إعادة التشغيل ومن أن `buffer.len() >= AES_GCM_TAG_LEN`
///   قبل اشتقاق قيمة `Nonce` وفك التشفير.
/// - تتحقق `open_bounded` من نافذة منع إعادة التشغيل ومن أن
///   `AES_GCM_TAG_LEN <= ciphertext.len() <= max_plaintext.saturating_add(AES_GCM_TAG_LEN)`
///   قبل حجز مخزن فك التشفير، بينما تفوّض `open` إليها بسقف افتراضي [`DEFAULT_MAX_PLAINTEXT_LEN`].
/// - لا تتقدّم نافذة منع إعادة التشغيل إلا **بعد** نجاح التحقق من وسم `AES-256-GCM`، لمنع المهاجم
///   غير المصادَق من إزاحة النافذة وإسقاط الإطارات الصالحة اللاحقة.
///
/// # منع استدعاء `seal` على قناة الفتح `AeadOpener` وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use level_09_crypto_pqc::aead::{AeadOpener, SecretKey, SecretKeyBytes};
///
/// let mut opener = AeadOpener::new(SecretKey::new([0x42u8; 32]), SecretKeyBytes::new([0x01u8; 12]));
/// // ❌ خطأ ترجمة E0599: AeadOpener مخصّص للفتح فقط ولا يكشف seal()
/// let _ = opener.seal(b"aad", b"plaintext");
/// ```
///
/// # منع استنساخ `AeadOpener` وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use level_09_crypto_pqc::aead::{AeadOpener, SecretKey, SecretKeyBytes};
///
/// let opener = AeadOpener::new(SecretKey::new([0x42u8; 32]), SecretKeyBytes::new([0x01u8; 12]));
/// // ❌ خطأ ترجمة E0599: AeadOpener لا يطبّق Clone لمنع ازدواج حالة نافذة منع إعادة التشغيل
/// let _dup = opener.clone();
/// ```
pub struct AeadOpener {
    cipher: Aes256Gcm,
    static_iv: SecretKeyBytes<12>,
    replay_window: ReplayWindow,
}

impl ZeroizeOnDrop for AeadOpener {}

impl fmt::Debug for AeadOpener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AeadOpener")
            .field("cipher", &"[REDACTED]")
            .field("static_iv", &"[REDACTED]")
            .field("highest_seq", &self.highest_seq())
            .finish()
    }
}

impl AeadOpener {
    /// ينشئ قناة فتح `AES-256-GCM` بامتلاك [`SecretKey`] و[`SecretKeyBytes<12>`] ونافذة منع إعادة تشغيل فارغة.
    pub fn new(key: SecretKey, static_iv: SecretKeyBytes<12>) -> Self {
        let cipher = Aes256Gcm::new(key.as_bytes().into());
        Self {
            cipher,
            static_iv,
            replay_window: ReplayWindow::default(),
        }
    }

    /// يعيد أعلى رقم تسلسل مُصادَق استُلم حتى الآن، أو `None` قبل استلام أي إطار صالح.
    pub fn highest_seq(&self) -> Option<u64> {
        self.replay_window.highest_seq()
    }

    /// يفك التشفير ويصادق على `AAD` في الموضع (`In-Place`) داخل مخزن يملكه المستدعي بصفر تخصيص على الكومة؛
    /// يتحقق أولًا من نافذة منع إعادة التشغيل ومن أن `buffer.len() >= AES_GCM_TAG_LEN`
    /// (`AeadError::CiphertextTooShort`) قبل اشتقاق قيمة `Nonce` وفك التشفير،
    /// ويزيل وسم المصادقة (`16` بايت) من ذيل المخزن عند النجاح، ولا تتقدّم النافذة إلا بعد نجاح المصادقة.
    pub fn open_in_place(
        &mut self,
        seq: u64,
        aad: &[u8],
        buffer: &mut impl Buffer,
    ) -> Result<(), AeadError> {
        self.replay_window.check(seq)?;
        if buffer.len() < AES_GCM_TAG_LEN {
            return Err(AeadError::CiphertextTooShort {
                ciphertext_len: buffer.len(),
                min_ciphertext_len: AES_GCM_TAG_LEN,
            });
        }
        let inbound = derive_inbound_nonce(self.static_iv.as_bytes(), seq);
        self.cipher
            .decrypt_in_place(&Nonce::from(*inbound.as_bytes()), aad, buffer)
            .map_err(|_| AeadError::AuthenticationFailed)?;
        self.replay_window.accept(seq);
        Ok(())
    }

    /// يفك التشفير ويصادق على `AAD` بسقف صريح لطول النص الواضح (`max_plaintext`) ويعيد الناتج داخل [`SecretBuffer`].
    ///
    /// **ضبط دفاعي مغلق على الفشل (`Fail-Closed`) قبل تخصيص الذاكرة:**
    /// يتحقق بالترتيب من نافذة منع إعادة التشغيل، ثم من أن
    /// `AES_GCM_TAG_LEN <= ciphertext.len() <= max_plaintext.saturating_add(AES_GCM_TAG_LEN)`
    /// بإرجاع [`AeadError::CiphertextTooShort`] أو [`AeadError::CiphertextTooLarge`]
    /// **قبل** أي حجز عبر `Vec::with_capacity`، ولا تتقدّم نافذة منع إعادة التشغيل إلا بعد نجاح المصادقة.
    pub fn open_bounded(
        &mut self,
        seq: u64,
        aad: &[u8],
        ciphertext: &[u8],
        max_plaintext: usize,
    ) -> Result<SecretBuffer, AeadError> {
        self.replay_window.check(seq)?;
        if ciphertext.len() < AES_GCM_TAG_LEN {
            return Err(AeadError::CiphertextTooShort {
                ciphertext_len: ciphertext.len(),
                min_ciphertext_len: AES_GCM_TAG_LEN,
            });
        }
        let max_ciphertext_len = max_plaintext.saturating_add(AES_GCM_TAG_LEN);
        if ciphertext.len() > max_ciphertext_len {
            return Err(AeadError::CiphertextTooLarge {
                ciphertext_len: ciphertext.len(),
                max_ciphertext_len,
            });
        }
        let mut buf = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
        buf.extend_from_slice(ciphertext);
        self.open_in_place(seq, aad, &mut *buf)?;
        Ok(SecretBuffer::new(std::mem::take(&mut *buf)))
    }

    /// غلاف مريح مغلق على الفشل يفوّض إلى [`Self::open_bounded`] بسقف افتراضي [`DEFAULT_MAX_PLAINTEXT_LEN`]
    /// (`64 KiB`) ويعيد النص الواضح داخل [`SecretBuffer`].
    pub fn open(
        &mut self,
        seq: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretBuffer, AeadError> {
        self.open_bounded(seq, aad, ciphertext, DEFAULT_MAX_PLAINTEXT_LEN)
    }

    /// يدوّر مفتاح الاستقبال و`static_iv` المحمي بـ [`SecretKeyBytes<12>`] مع تصفير القناة القديمة
    /// وإعادة تهيئة نافذة منع إعادة التشغيل.
    pub fn rekey(self, new_key: SecretKey, new_static_iv: SecretKeyBytes<12>) -> Self {
        drop(self);
        Self::new(new_key, new_static_iv)
    }
}
