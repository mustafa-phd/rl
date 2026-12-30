//! الدرس 11.3: محاكاة وحدة أمن العتاد (`HSM`) عبر `HMAC-SHA256` ومقبض مفتاح معتم (`VaultKeyRef`).
//!
//! **القاعدة الجوهرية:**
//! - لا يغادر المفتاح السري (`SecretKeyBytes<32>`) بنية [`HmacVault`] أبدًا (لا توجد دالة تصدير،
//!   ويُحجب في `Debug` ويُصفَّر تلقائيًا عند `Drop` عبر `ZeroizeOnDrop`).
//! - بخلاف عمليات `XOR`/التدوير القابلة للعكس التي تُسرّب المفتاح من توقيع واحد، ينتج `HMAC-SHA256`
//!   وسم مصادقة بطول 32 بايت أحادي الاتجاه لا يمكن عكسه لاستعادة المفتاح السري.

use core::fmt;

use secret_primitives::hmac_framing::compute_hs256_mac_framed;
use secret_primitives::{CtDigest32, SecretKeyBytes, constant_time_eq};
use thiserror::Error;
use zeroize::ZeroizeOnDrop;

const VAULT_HMAC_DOMAIN: &[u8] = b"level-11-security/hmac-vault/v1";

/// أخطاء عمليات وحدة التوقيع المعتمة [`HmacVault`] و[`RateLimitedVault`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum VaultError {
    /// رقم الفتحة أو التسمية غير معرَّف داخل الخزنة.
    #[error("unknown vault slot or empty key label")]
    UnknownSlot,
    /// تجاوز السقف الأقصى للتوقيعات (الحماية ضد `Signing Oracle`).
    #[error("vault signing rate limit exceeded")]
    RateLimitExceeded,
}

/// مقبض مفتاح عتادي معتم لا يحمل أي بايتات سرّية ولا يطبّق `Copy` أو `Clone`،
/// ولا يُنشأ من خارج الوحدة إلا عبر [`HmacVault::provision`].
///
/// محاولة نقل المقبض مرتين تفشل وقت الترجمة (`E0382`):
/// ```compile_fail,E0382
/// use level_11_security::vault::{HmacVault, VaultKeyRef};
///
/// fn consume(_h: VaultKeyRef) {}
/// let (_vault, handle) = HmacVault::provision(1, "tls-hmac-root", [0x42; 32]).unwrap();
/// consume(handle);
/// consume(handle);
/// ```
///
/// محاولة تزوير المقبض عبر دالة البناء الخاصة تفشل وقت الترجمة (`E0624`):
/// ```compile_fail,E0624
/// use level_11_security::vault::VaultKeyRef;
///
/// let _forged = VaultKeyRef::new(1, "tls-hmac-root");
/// ```
///
/// محاولة تزوير المقبض عبر بنية حرفية (`struct literal`) تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use level_11_security::vault::VaultKeyRef;
///
/// let _forged = VaultKeyRef {
///     slot_id: 1,
///     label: "tls-hmac-root",
/// };
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct VaultKeyRef {
    slot_id: u32,
    label: &'static str,
}

impl VaultKeyRef {
    /// ينشئ مقبضًا معتمًا يشير إلى فتحة وتسمية داخل الخزنة (خاص بالوحدة لمنع التزوير).
    const fn new(slot_id: u32, label: &'static str) -> Self {
        Self { slot_id, label }
    }

    /// رقم الفتحة داخل الخزنة.
    #[inline]
    pub const fn slot_id(&self) -> u32 {
        self.slot_id
    }

    /// تسمية المفتاح داخل الخزنة.
    #[inline]
    pub const fn label(&self) -> &'static str {
        self.label
    }
}

/// خزنة توقيع معتمة تحفظ مفتاح `HMAC-SHA256` بطول 32 بايت وتصفّره تلقائيًا عند `Drop`.
#[derive(ZeroizeOnDrop)]
pub struct HmacVault {
    #[zeroize(skip)]
    slot_id: u32,
    #[zeroize(skip)]
    label: &'static str,
    secret: SecretKeyBytes<32>,
}

impl fmt::Debug for HmacVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacVault")
            .field("slot_id", &self.slot_id)
            .field("label", &self.label)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl HmacVault {
    /// ينشئ خزنة جديدة مرتبطةً بفتحة وتسمية محددتَين ومفتاح سرّي بطول 32 بايت.
    pub const fn new(slot_id: u32, label: &'static str, secret: [u8; 32]) -> Self {
        Self {
            slot_id,
            label,
            secret: SecretKeyBytes::new(secret),
        }
    }

    /// يهيّئ خزنة جديدة ويصكّ مقبضها المعتم الوحيد غير القابل للتزوير، مع رفض التسمية الفارغة.
    pub fn provision(
        slot_id: u32,
        label: &'static str,
        secret: [u8; 32],
    ) -> Result<(Self, VaultKeyRef), VaultError> {
        if label.is_empty() {
            return Err(VaultError::UnknownSlot);
        }
        Ok((
            Self::new(slot_id, label, secret),
            VaultKeyRef::new(slot_id, label),
        ))
    }

    /// يوقّع الرسالة داخل الخزنة عبر `HMAC-SHA256` مفصول النطاق دون كشف المفتاح أبدًا.
    pub fn sign(&self, handle: &VaultKeyRef, message: &[u8]) -> Result<CtDigest32, VaultError> {
        if handle.slot_id != self.slot_id || handle.label.is_empty() || handle.label != self.label {
            return Err(VaultError::UnknownSlot);
        }
        Ok(compute_hs256_mac_framed(
            self.secret.as_slice(),
            VAULT_HMAC_DOMAIN,
            &[
                &handle.slot_id.to_be_bytes(),
                handle.label.as_bytes(),
                message,
            ],
        ))
    }

    /// يتحقق بزمن ثابت من صحة وسم `HMAC-SHA256` لرسالة ومقبض محددَين.
    pub fn verify(
        &self,
        handle: &VaultKeyRef,
        message: &[u8],
        tag: &[u8; 32],
    ) -> Result<bool, VaultError> {
        let expected = self.sign(handle, message)?;
        Ok(constant_time_eq(expected.as_bytes(), tag))
    }
}

/// غلاف خزنة يفرض سقفًا أقصى لعمليات التوقيع للحد من هجوم `Signing Oracle` ويصفّر الخزنة تلقائيًا عند `Drop`.
#[derive(Debug, ZeroizeOnDrop)]
pub struct RateLimitedVault {
    inner: HmacVault,
    #[zeroize(skip)]
    ops: u32,
    #[zeroize(skip)]
    max_ops: u32,
}

impl RateLimitedVault {
    /// ينشئ خزنة مقيدة بسقف `max_ops` عملية توقيع.
    pub const fn new(inner: HmacVault, max_ops: u32) -> Self {
        Self {
            inner,
            ops: 0,
            max_ops,
        }
    }

    /// عدد عمليات التوقيع المنفَّذة حتى الآن.
    #[inline]
    pub const fn ops(&self) -> u32 {
        self.ops
    }

    /// يوقّع الرسالة بـ `HMAC-SHA256` إذا لم يُبلَغ السقف الأقصى `max_ops`.
    pub fn sign(&mut self, handle: &VaultKeyRef, message: &[u8]) -> Result<CtDigest32, VaultError> {
        if self.ops >= self.max_ops {
            return Err(VaultError::RateLimitExceeded);
        }
        let tag = self.inner.sign(handle, message)?;
        self.ops += 1;
        Ok(tag)
    }

    /// يتحقق بزمن ثابت من وسم `HMAC-SHA256` دون استهلاك حصة التوقيع.
    pub fn verify(
        &self,
        handle: &VaultKeyRef,
        message: &[u8],
        tag: &[u8; 32],
    ) -> Result<bool, VaultError> {
        self.inner.verify(handle, message, tag)
    }
}
