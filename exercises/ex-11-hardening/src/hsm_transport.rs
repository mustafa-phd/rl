//! # التمرين الإضافي (درس 11.3): النقل الآمن (`TLS 1.3`/`Noise`) ومقابض مفاتيح العتاد (`HSM`)
//!
//! الهدف: تطبيق ثلاثة ثوابت أمنية من الدرس 11.3 دون تبعيات خارجية إضافية وتحت `#![forbid(unsafe_code)]`:
//! 1. **مقبض مفتاح عتادي معتم غير قابل للاستنساخ أو التزوير (`HsmKeyHandle`):** يحمل رقم الفتحة والتسمية فقط،
//!    ولا يشتق `Copy` ولا `Clone`، ولا يُصكّ من خارج الوحدة إلا عبر [`HsmQuotaVault::provision`].
//! 2. **خزنة توقيع محكومة بحصة (`HsmQuotaVault`):** تمنع استغلال العتاد كـ `Signing Oracle`
//!    عبر سقف `max_ops`، تحجب المفتاح في `Debug`، وتحتفظ به داخل `SecretKeyBytes<32>` مع تصفير تلقائي عبر `ZeroizeOnDrop`.
//! 3. **سياسة مصافحة النقل الآمن (`TransportHandshakePolicy` و`verify_noise_peer_pin`):** ترفض
//!    تفعيل `0-RTT` لطلبات التعديل وتُلزم بتثبيت المفتاح الثابت للطرف المقابل في `Noise_XX`/`Noise_IK`.

use std::fmt;

use secret_primitives::SecretKeyBytes;
use zeroize::ZeroizeOnDrop;

/// بادئة فصل النطاق لتوقيع خزنة الـ HSM عبر `HMAC-SHA256`.
pub const HSM_ORACLE_DOMAIN: &[u8] = b"ex-11-hardening/hsm-quota-vault/v1";

/// الحد الأقصى القياسي لطول رسالة بروتوكول Noise بالبايتات (65,535 بايت).
pub const MAX_NOISE_WIRE_BYTES: usize = 65_535;

/// مقبض مفتاح عتادي معتم لا يحمل أي بايتات سرّية ولا يطبّق `Copy` أو `Clone`،
/// ولا يُصكّ من خارج الوحدة إلا عبر [`HsmQuotaVault::provision`].
///
/// محاولة نقل المقبض مرتين تفشل وقت الترجمة (`E0382`):
/// ```compile_fail,E0382
/// use ex_11_hardening::hsm_transport::{HsmKeyHandle, HsmQuotaVault};
///
/// fn consume(_h: HsmKeyHandle) {}
/// let (_vault, handle) = HsmQuotaVault::provision(1, "tls-edge-key", [0x11; 32], 2).unwrap();
/// consume(handle);
/// consume(handle);
/// ```
///
/// محاولة تزوير المقبض عبر دالة البناء الخاصة تفشل وقت الترجمة (`E0624`):
/// ```compile_fail,E0624
/// use ex_11_hardening::hsm_transport::HsmKeyHandle;
///
/// let _forged = HsmKeyHandle::new(1, "tls-edge-key");
/// ```
///
/// محاولة تزوير المقبض عبر بنية حرفية (`struct literal`) تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_11_hardening::hsm_transport::HsmKeyHandle;
///
/// let _forged = HsmKeyHandle {
///     slot_id: 1,
///     label: "tls-edge-key",
/// };
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct HsmKeyHandle {
    slot_id: u32,
    label: &'static str,
}

impl HsmKeyHandle {
    /// ينشئ مقبضًا معتمًا يشير إلى فتحة وتسمية داخل وحدة الـ HSM (خاص بالوحدة لمنع التزوير).
    const fn new(slot_id: u32, label: &'static str) -> Self {
        Self { slot_id, label }
    }

    /// رقم الفتحة داخل الخزنة العتادية.
    #[inline]
    pub const fn slot_id(&self) -> u32 {
        self.slot_id
    }

    /// تسمية المفتاح داخل الخزنة العتادية.
    #[inline]
    pub const fn label(&self) -> &'static str {
        self.label
    }
}

/// أخطاء عمليات التوقيع والتحقق داخل [`HsmQuotaVault`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HsmOracleError {
    /// رقم الفتحة أو التسمية لا يطابق المفتاح المحمَّل أو أن التسمية فارغة.
    UnknownSlot,
    /// تم بلوغ السقف الأقصى لعمليات التوقيع (`max_ops`) لمنع هجوم `Signing Oracle`.
    QuotaExceeded,
}

/// خزنة توقيع معتمة تحفظ مفتاح `HMAC-SHA256` بطول 32 بايت داخل [`SecretKeyBytes<32>`]،
/// تفرض سقفًا أقصى للتوقيعات، تحجب المفتاح في `Debug`، وتصفّره تلقائيًا عند `Drop` عبر `ZeroizeOnDrop`.
#[derive(ZeroizeOnDrop)]
pub struct HsmQuotaVault {
    #[zeroize(skip)]
    slot_id: u32,
    #[zeroize(skip)]
    label: &'static str,
    secret: SecretKeyBytes<32>,
    #[zeroize(skip)]
    ops: u32,
    #[zeroize(skip)]
    max_ops: u32,
}

impl HsmQuotaVault {
    /// ينشئ خزنة توقيع جديدة مرتبطة بفتحة وتسمية ومفتاح سرّي وسقف عمليات `max_ops`.
    pub const fn new(slot_id: u32, label: &'static str, secret: [u8; 32], max_ops: u32) -> Self {
        Self {
            slot_id,
            label,
            secret: SecretKeyBytes::new(secret),
            ops: 0,
            max_ops,
        }
    }

    /// يهيّئ خزنة توقيع جديدة ويصكّ مقبضها المعتم الوحيد غير القابل للتزوير، مع رفض التسمية الفارغة.
    pub fn provision(
        slot_id: u32,
        label: &'static str,
        secret: [u8; 32],
        max_ops: u32,
    ) -> Result<(Self, HsmKeyHandle), HsmOracleError> {
        if label.is_empty() {
            return Err(HsmOracleError::UnknownSlot);
        }
        Ok((
            Self::new(slot_id, label, secret, max_ops),
            HsmKeyHandle::new(slot_id, label),
        ))
    }

    /// يعيد عدد عمليات التوقيع المنفَّذة حتى الآن.
    #[inline]
    pub const fn ops(&self) -> u32 {
        self.ops
    }

    /// يعيد السقف الأقصى المسموح به لعمليات التوقيع.
    #[inline]
    pub const fn max_ops(&self) -> u32 {
        self.max_ops
    }

    /// يوقّع الرسالة داخل الخزنة عبر `secret_primitives::hmac_framing::compute_hs256_mac_framed`
    /// باستخدام [`HSM_ORACLE_DOMAIN`] مع التحقق من المقبض وفرض سقف الحصة.
    ///
    /// المواصفة السلوكية:
    /// - افحص الحصة أولًا: إذا كان `self.ops >= self.max_ops` أعد `Err(HsmOracleError::QuotaExceeded)`.
    /// - افحص المقبض: إذا اختلف `slot_id` أو كانت التسمية فارغة أو مختلفة، أعد `Err(HsmOracleError::UnknownSlot)` دون استهلاك الحصة.
    /// - وقّع الحقول `[&handle.slot_id().to_be_bytes(), handle.label().as_bytes(), message]` ثم زد `self.ops` بمقدار `1`.
    pub fn sign(
        &mut self,
        _handle: &HsmKeyHandle,
        _message: &[u8],
    ) -> Result<[u8; 32], HsmOracleError> {
        let _ = (
            self.slot_id,
            self.label,
            &self.secret,
            self.ops,
            self.max_ops,
        );
        todo!("تحقق من سقف الحصة والمقبض ثم احسب توقيع HMAC-SHA256 المفصول النطاق")
    }

    /// يتحقق بزمن ثابت (عبر [`crate::verify_pinned_fingerprint`]) من صحة التوقيع **دون استهلاك حصة التوقيع**.
    pub fn verify(
        &self,
        _handle: &HsmKeyHandle,
        _message: &[u8],
        _tag: &[u8; 32],
    ) -> Result<bool, HsmOracleError> {
        let _ = (self.slot_id, self.label, &self.secret);
        todo!("تحقق من صحة التوقيع بزمن ثابت دون زيادة عداد ops")
    }
}

impl fmt::Debug for HsmQuotaVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HsmQuotaVault")
            .field("slot_id", &self.slot_id)
            .field("label", &self.label)
            .field("ops", &self.ops)
            .field("max_ops", &self.max_ops)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// بروتوكول النقل الآمن المدعوم في سياسة المصافحة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeProtocol {
    Tls13,
    NoiseXx,
    NoiseIk,
}

/// مخالفات سياسة مصافحة النقل الآمن (`TLS 1.3` / `Noise`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportPolicyError {
    /// تفعيل `0-RTT` لعمليات تعديل غير متكافئة التكرار يعرّضها لهجوم إعادة الإرسال (`Replay`).
    UnsafeZeroRttWrites,
    /// مصافحة `Noise` بدون تثبيت المفتاح الثابت للطرف المقابل تفتح ثغرة `MITM`.
    MissingNoiseKeyPinning,
    /// الحد الأقصى لطول الرسالة غير صالح (`0` أو يتجاوز `MAX_NOISE_WIRE_BYTES` لبروتوكول Noise).
    InvalidMessageLimit,
    /// المفتاح العام الثابت المستقبَل من النظير لا يطابق المفتاح المثبَّت.
    PeerPinMismatch,
}

/// سياسة مصافحة نقل آمن (`TLS 1.3` / `Noise`) بحقول خاصة لحماية الثوابت.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportHandshakePolicy {
    protocol: HandshakeProtocol,
    require_remote_pinning: bool,
    allow_zero_rtt_writes: bool,
    max_message_bytes: usize,
}

impl TransportHandshakePolicy {
    /// ينشئ سياسة مصافحة نقل آمن للتحقق منها عبر [`Self::validate`].
    pub const fn new(
        protocol: HandshakeProtocol,
        require_remote_pinning: bool,
        allow_zero_rtt_writes: bool,
        max_message_bytes: usize,
    ) -> Self {
        Self {
            protocol,
            require_remote_pinning,
            allow_zero_rtt_writes,
            max_message_bytes,
        }
    }

    /// البروتوكول المختار في السياسة.
    pub const fn protocol(&self) -> HandshakeProtocol {
        self.protocol
    }

    /// يتحقق من سلامة سياسة المصافحة بالترتيب الإلزامي:
    /// 1. رفض `allow_zero_rtt_writes == true` -> `UnsafeZeroRttWrites`.
    /// 2. لبروتوكولي `NoiseXx` و`NoiseIk`: إلزام `require_remote_pinning == true` -> `MissingNoiseKeyPinning`.
    /// 3. رفض `max_message_bytes == 0`، ولبروتوكولي `NoiseXx`/`NoiseIk` رفض تجاوز `MAX_NOISE_WIRE_BYTES` -> `InvalidMessageLimit`.
    pub fn validate(&self) -> Result<(), TransportPolicyError> {
        let _ = (
            self.protocol,
            self.require_remote_pinning,
            self.allow_zero_rtt_writes,
            self.max_message_bytes,
        );
        todo!("تحقق من قواعد سياسة مصافحة TLS 1.3 وNoise بالترتيب الإلزامي")
    }
}

/// يثبّت المفتاح العام الثابت للنظير (`32` بايت) بمقارنة ثابتة الزمن عبر [`crate::verify_pinned_fingerprint`].
pub fn verify_noise_peer_pin(
    _expected: &[u8; 32],
    _received: &[u8],
) -> Result<(), TransportPolicyError> {
    todo!("قارن المفتاح العام للنظير بزمن ثابت وأعد PeerPinMismatch عند الاختلاف")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hsm_quota_vault_signs_verifies_and_enforces_oracle_quota() {
        let (mut vault, handle) =
            HsmQuotaVault::provision(7, "tls-edge-ed25519", [0x42; 32], 2).unwrap();

        let sig1 = vault.sign(&handle, b"handshake-transcript-1").unwrap();
        assert_ne!(sig1, [0u8; 32], "التوقيع الفعلي يجب ألا يكون مصفوفة أصفار");
        assert_eq!(vault.ops(), 1);
        assert_eq!(
            vault.verify(&handle, b"handshake-transcript-1", &sig1),
            Ok(true)
        );
        assert_eq!(vault.ops(), 1);

        // تعديل بت واحد في الوسم أو تمرير رسالة مختلفة يجب أن يفشل التحقق
        let mut tampered_tag = sig1;
        tampered_tag[0] ^= 0x01;
        assert_eq!(
            vault.verify(&handle, b"handshake-transcript-1", &tampered_tag),
            Ok(false)
        );
        assert_eq!(
            vault.verify(&handle, b"handshake-transcript-1-tampered", &sig1),
            Ok(false)
        );
        assert_eq!(
            vault.verify(&handle, b"handshake-transcript-1", &[0u8; 32]),
            Ok(false)
        );
        assert_eq!(vault.ops(), 1);

        let sig2 = vault.sign(&handle, b"handshake-transcript-2").unwrap();
        assert_ne!(sig1, sig2, "رسالتان مختلفتان يجب أن تنتجا توقيعين مختلفين");
        assert_eq!(vault.ops(), 2);
        assert_eq!(
            vault.sign(&handle, b"handshake-transcript-3"),
            Err(HsmOracleError::QuotaExceeded)
        );
        // التحقق لا يستهلك الحصة حتى بعد بلوغ سقف التوقيع
        assert_eq!(
            vault.verify(&handle, b"handshake-transcript-2", &sig2),
            Ok(true)
        );
    }

    #[test]
    fn hsm_quota_vault_depends_on_secret_and_rejects_unknown_slot_on_verify() {
        assert_eq!(
            HsmQuotaVault::provision(7, "", [0xAB; 32], 3).unwrap_err(),
            HsmOracleError::UnknownSlot
        );

        let (mut vault_a, handle_a) =
            HsmQuotaVault::provision(7, "tls-edge-ed25519", [0xAB; 32], 3).unwrap();
        let (mut vault_b, handle_b) =
            HsmQuotaVault::provision(7, "tls-edge-ed25519", [0xCD; 32], 3).unwrap();

        // مقابض مصكوكة من خزائن أخرى بفتحة أو تسمية مختلفة يجب أن تُرفض
        let (_other_slot_vault, wrong_slot) =
            HsmQuotaVault::provision(99, "tls-edge-ed25519", [0x11; 32], 1).unwrap();
        let (_other_label_vault, wrong_label) =
            HsmQuotaVault::provision(7, "other-key", [0x22; 32], 1).unwrap();

        assert_eq!(
            vault_a.sign(&wrong_slot, b"msg"),
            Err(HsmOracleError::UnknownSlot)
        );
        assert_eq!(
            vault_a.sign(&wrong_label, b"msg"),
            Err(HsmOracleError::UnknownSlot)
        );
        assert_eq!(vault_a.ops(), 0);

        let tag_a = vault_a.sign(&handle_a, b"shared-msg").unwrap();
        let tag_b = vault_b.sign(&handle_b, b"shared-msg").unwrap();
        assert_ne!(
            tag_a, tag_b,
            "توقيعان بمفتاحين سريين مختلفين يجب أن يختلفا (اعتماد حقيقي على secret)"
        );
        assert_eq!(vault_a.verify(&handle_a, b"shared-msg", &tag_b), Ok(false));
        assert_eq!(vault_b.verify(&handle_b, b"shared-msg", &tag_a), Ok(false));

        assert_eq!(
            vault_a.verify(&wrong_slot, b"shared-msg", &tag_a),
            Err(HsmOracleError::UnknownSlot)
        );
        assert_eq!(
            vault_a.verify(&wrong_label, b"shared-msg", &tag_a),
            Err(HsmOracleError::UnknownSlot)
        );

        let dbg = format!("{vault_a:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("171"));
    }

    #[test]
    fn transport_handshake_policy_rejects_unsafe_zero_rtt_and_unpinned_noise() {
        let bad_0rtt = TransportHandshakePolicy::new(HandshakeProtocol::Tls13, false, true, 16_384);
        assert_eq!(
            bad_0rtt.validate(),
            Err(TransportPolicyError::UnsafeZeroRttWrites)
        );

        let unpinned_xx =
            TransportHandshakePolicy::new(HandshakeProtocol::NoiseXx, false, false, 4096);
        assert_eq!(
            unpinned_xx.validate(),
            Err(TransportPolicyError::MissingNoiseKeyPinning)
        );

        let unpinned_ik =
            TransportHandshakePolicy::new(HandshakeProtocol::NoiseIk, false, false, 4096);
        assert_eq!(
            unpinned_ik.validate(),
            Err(TransportPolicyError::MissingNoiseKeyPinning)
        );

        let zero_limit = TransportHandshakePolicy::new(HandshakeProtocol::Tls13, false, false, 0);
        assert_eq!(
            zero_limit.validate(),
            Err(TransportPolicyError::InvalidMessageLimit)
        );

        let too_big = TransportHandshakePolicy::new(
            HandshakeProtocol::NoiseIk,
            true,
            false,
            MAX_NOISE_WIRE_BYTES + 1,
        );
        assert_eq!(
            too_big.validate(),
            Err(TransportPolicyError::InvalidMessageLimit)
        );

        let ok_tls = TransportHandshakePolicy::new(
            HandshakeProtocol::Tls13,
            false,
            false,
            MAX_NOISE_WIRE_BYTES + 1,
        );
        assert_eq!(ok_tls.validate(), Ok(()));

        let ok_noise = TransportHandshakePolicy::new(
            HandshakeProtocol::NoiseXx,
            true,
            false,
            MAX_NOISE_WIRE_BYTES,
        );
        assert_eq!(ok_noise.validate(), Ok(()));

        let pinned = [0x33; 32];
        assert_eq!(verify_noise_peer_pin(&pinned, &pinned), Ok(()));

        let mut single_bit_diff = pinned;
        single_bit_diff[31] ^= 0x01;
        assert_eq!(
            verify_noise_peer_pin(&pinned, &single_bit_diff),
            Err(TransportPolicyError::PeerPinMismatch)
        );
        assert_eq!(
            verify_noise_peer_pin(&pinned, &[]),
            Err(TransportPolicyError::PeerPinMismatch)
        );
        assert_eq!(
            verify_noise_peer_pin(&pinned, &[0x33; 31]),
            Err(TransportPolicyError::PeerPinMismatch)
        );
        assert_eq!(
            verify_noise_peer_pin(&pinned, &[0x33; 33]),
            Err(TransportPolicyError::PeerPinMismatch)
        );
    }
}
