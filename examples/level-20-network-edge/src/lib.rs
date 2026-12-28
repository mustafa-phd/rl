//! المرجع العملي للمستوى 20: الشبكات، البنية الطرفية، والبروتوكولات (المستوى الكامل: الدروس 20.1–20.8).
//!
//! يضمّ هذا المشروع ثماني وحدات عملية تحت `#![forbid(unsafe_code)]`:
//! - `ip_link`: عنونة `IPv4`/`IPv6` وتطابق `CIDR`، جدول جيران `ARP`/`NDP` مقاوم للانتحال،
//!   محلّل رسائل `ICMP`/`ICMPv6` و`PMTUD`، جدول عقود `DHCP`/`DHCPv6`، ومحرّك ترجمة `NAT`/`PAT`/`CGNAT`.
//! - `routing_dns_edge`: اختيار أفضل مسار `BGP` مع كشف الحلقات وتحقق `RPKI`/`ROA`،
//!   اختيار نقطة حضور `Anycast` متّسق التجزئة، فكّ ترميز `DNS QNAME` محمي من حلقات مؤشّر الضغط،
//!   سلسلة ثقة `DNSSEC` تشفيرية، وذاكرة تخزين مؤقت طرفية `CDN` مع `Cache-Control` و`Vary` ودرع الأصل.
//! - `transport`: آلة حالة مصافحة `TCP` و`SYN Cookie`، وحارس تضخيم `UDP`، و`QUIC` (`VarInt`، تعدد التدفقات، الهجرة، `0-RTT`).
//! - `http_edge`: مدقّق تأطير `HTTP/1.1`، حارس `HTTP/2 Rapid Reset`، مطهّر الوسيط العكسي، وموازن أحمال `L7` (`P2C` + التجزئة المتسقة).
//! - `tls_pqc_tunnels`: حارس خفض `TLS 1.3`، دامج `X25519+ML-KEM-768`، موجّه `WireGuard`، وحاسبة `MTU` وسياسة `WARP/MASQUE`.
//! - `zero_trust_security`: جدار ناري ذو حالة (`Conntrack`)، محرّك تطبيع وشذوذ `WAF`، مقيّم وصول `Zero-Trust` موقّع بـ `HMAC-SHA256`، وبوابة خروج آمنة.
//! - `rpc_mqtt`: محلّل `XML-RPC` محصّن ضد `XXE`/`Billion Laughs`، تأطير `Protobuf`/`gRPC` مع المواعيد النهائية، ومطابق موضوعات `MQTT` و`QoS 0/1/2` و`ACL`.
//! - `cloud_primitives`: طابور دائم مع مهلة ظهور و`DLQ`، محرّك سير عمل دائم (`Replay` + `Saga`)، ومخزن كائنات `S3` مع توقيع `SigV4` المسبق.

#![forbid(unsafe_code)]

pub mod cloud_primitives;
pub mod http_edge;
pub mod ip_link;
pub mod routing_dns_edge;
pub mod rpc_mqtt;
pub mod tls_pqc_tunnels;
pub mod transport;
pub mod zero_trust_security;

pub(crate) mod ed25519 {
    //! غلاف `Ed25519` القياسي فوق `ed25519-dalek` (`RFC 8032`) مع التحقق الصارم `verify_strict`،
    //! ورفض النقاط الضعيفة والتمثيلات غير القياسية، ومسار مكدس صفري التخصيص حتى 1024 بايت.

    use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
    use secret_primitives::SecretKeyBytes;
    use std::fmt;

    const STACK_MSG_CAPACITY: usize = 1_024;

    fn is_canonical_ed25519_y(bytes: &[u8; 32]) -> bool {
        // في Ed25519 (RFC 8032)، الإحداثي y بترميز little-endian (مع تجاهل بت الإشارة 255)
        // يجب أن يكون أصغر تمامًا من p = 2^255 - 19 (= [0xed, 0xff, ..., 0xff, 0x7f]).
        let top = bytes[31] & 0x7f;
        if top < 0x7f {
            return true;
        }
        if bytes[1..31].iter().any(|&b| b != 0xff) {
            return true;
        }
        bytes[0] < 0xed
    }

    /// مفتاح توقيع `Ed25519` سري محمي بالتصفير التلقائي (`ZeroizeOnDrop`) وحجب `Debug`.
    pub struct Ed25519SigningKey {
        inner: SigningKey,
        public_bytes: [u8; 32],
    }

    impl fmt::Debug for Ed25519SigningKey {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("Ed25519SigningKey([REDACTED])")
        }
    }

    impl Ed25519SigningKey {
        pub fn from_bytes(seed: [u8; 32]) -> Self {
            let seed_buf = SecretKeyBytes::new(seed);
            let inner = SigningKey::from_bytes(seed_buf.as_bytes());
            let public_bytes = inner.verifying_key().to_bytes();
            Self {
                inner,
                public_bytes,
            }
        }

        pub const fn verifying_key_bytes(&self) -> [u8; 32] {
            self.public_bytes
        }

        pub fn verifying_key(&self) -> Ed25519VerifyingKey {
            Ed25519VerifyingKey {
                inner: self.inner.verifying_key(),
                bytes: self.public_bytes,
            }
        }

        pub fn sign(&self, message: &[u8]) -> [u8; 64] {
            self.inner.sign(message).to_bytes()
        }

        /// يوقّع رسالة مجزّأة إلى شرائح متعددة بمسار مكدس صفري التخصيص حتى 1024 بايت،
        /// مع تراجع آمن إلى الكومة للحمولات الأكبر.
        pub fn sign_parts(&self, parts: &[&[u8]]) -> [u8; 64] {
            if parts.len() == 1 {
                return self.inner.sign(parts[0]).to_bytes();
            }
            let total_len = parts
                .iter()
                .try_fold(0usize, |acc, part| acc.checked_add(part.len()))
                .expect("Ed25519 message parts length overflow");
            if total_len <= STACK_MSG_CAPACITY {
                let mut stack_buf = [0u8; STACK_MSG_CAPACITY];
                let mut offset = 0usize;
                for part in parts {
                    let end = offset + part.len();
                    stack_buf[offset..end].copy_from_slice(part);
                    offset = end;
                }
                self.inner.sign(&stack_buf[..total_len]).to_bytes()
            } else {
                let mut heap_buf = Vec::with_capacity(total_len);
                for part in parts {
                    heap_buf.extend_from_slice(part);
                }
                self.inner.sign(&heap_buf).to_bytes()
            }
        }
    }

    /// مفتاح تحقق عام `Ed25519` (32 بايت قياسية غير ضعيفة على المنحنى).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Ed25519VerifyingKey {
        inner: VerifyingKey,
        bytes: [u8; 32],
    }

    impl Ed25519VerifyingKey {
        pub fn from_bytes(bytes: [u8; 32]) -> Option<Self> {
            if !is_canonical_ed25519_y(&bytes) {
                return None;
            }
            let inner = VerifyingKey::from_bytes(&bytes).ok()?;
            if inner.is_weak() {
                return None;
            }
            Some(Self { inner, bytes })
        }

        pub const fn as_bytes(&self) -> &[u8; 32] {
            &self.bytes
        }

        pub fn verify(&self, message: &[u8], signature: &[u8; 64]) -> bool {
            let sig = Signature::from_bytes(signature);
            self.inner.verify_strict(message, &sig).is_ok()
        }

        /// يتحقق بصرامة (`verify_strict`) من توقيع `Ed25519` فوق شرائح متعددة بمسار مكدس
        /// صفري التخصيص حتى 1024 بايت، مع تراجع آمن إلى الكومة للحمولات الأكبر.
        pub fn verify_parts(&self, parts: &[&[u8]], signature: &[u8; 64]) -> bool {
            let Some(total_len) = parts
                .iter()
                .try_fold(0usize, |acc, part| acc.checked_add(part.len()))
            else {
                return false;
            };
            let sig = Signature::from_bytes(signature);
            if parts.len() == 1 {
                return self.inner.verify_strict(parts[0], &sig).is_ok();
            }
            if total_len <= STACK_MSG_CAPACITY {
                let mut stack_buf = [0u8; STACK_MSG_CAPACITY];
                let mut offset = 0usize;
                for part in parts {
                    let end = offset + part.len();
                    stack_buf[offset..end].copy_from_slice(part);
                    offset = end;
                }
                self.inner
                    .verify_strict(&stack_buf[..total_len], &sig)
                    .is_ok()
            } else {
                let mut heap_buf = Vec::with_capacity(total_len);
                for part in parts {
                    heap_buf.extend_from_slice(part);
                }
                self.inner.verify_strict(&heap_buf, &sig).is_ok()
            }
        }
    }
}
