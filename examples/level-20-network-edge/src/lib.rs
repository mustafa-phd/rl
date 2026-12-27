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
    //! تنفيذ `Ed25519` القياسي وفق `RFC 8032` بلغة Rust خالصة (`#![forbid(unsafe_code)]`)
    //! وبصفر تخصيص على الكومة باستخدام `sha2::Sha512` وأغلفة التصفير `SecretKeyBytes`.

    use secret_primitives::{SecretKeyBytes, constant_time_eq};
    use sha2::{Digest, Sha512};
    use std::fmt;

    /// عنصر في الحقل المنتهي `GF(2^255 - 19)` بتمثيل 5 أطراف × 51 بت (`[u64; 5]`).
    #[derive(Clone, Copy)]
    struct Fe([u64; 5]);

    const MASK51: u64 = (1u64 << 51) - 1;

    impl Fe {
        const ZERO: Self = Self([0, 0, 0, 0, 0]);
        const ONE: Self = Self([1, 0, 0, 0, 0]);
        // d = -121665 / 121666 mod (2^255 - 19)
        const D: Self = Self([
            0x0003_4DCA_1359_78A3,
            0x0001_A828_3B15_6EBD,
            0x0005_E7A2_6001_C029,
            0x0007_39C6_63A0_3CBB,
            0x0005_2036_CEE2_B6FF,
        ]);
        // 2 * d mod p
        const D2: Self = Self([
            0x0006_9B94_26B2_F159,
            0x0003_5050_762A_DD7A,
            0x0003_CF44_C003_8052,
            0x0006_738C_C740_7977,
            0x0002_406D_9DC5_6DFF,
        ]);
        // sqrt(-1) = 2^((p-1)/4) mod p
        const SQRT_M1: Self = Self([
            0x0006_1B27_4A0E_A0B0,
            0x0000_D5A5_FC8F_189D,
            0x0007_EF5E_9CBD_0C60,
            0x0007_8595_A680_4C9E,
            0x0002_B832_4804_FC1D,
        ]);

        fn from_bytes(bytes: &[u8; 32]) -> Self {
            let load8 = |off: usize| -> u64 {
                u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap_or([0; 8]))
            };
            Self([
                load8(0) & MASK51,
                (load8(6) >> 3) & MASK51,
                (load8(12) >> 6) & MASK51,
                (load8(19) >> 1) & MASK51,
                (load8(24) >> 12) & MASK51,
            ])
        }

        fn to_bytes(self) -> [u8; 32] {
            let mut h = self.0;
            let mut carry = h[0] >> 51;
            h[0] &= MASK51;
            for limb in h.iter_mut().skip(1) {
                *limb += carry;
                carry = *limb >> 51;
                *limb &= MASK51;
            }
            h[0] += carry * 19;
            carry = h[0] >> 51;
            h[0] &= MASK51;
            h[1] += carry;

            let mut q = (h[0] + 19) >> 51;
            for &limb in &h[1..] {
                q = (limb + q) >> 51;
            }
            h[0] += 19 * q;
            for i in 0..4 {
                let c = h[i] >> 51;
                h[i] &= MASK51;
                h[i + 1] += c;
            }
            h[4] &= MASK51;

            let mut out = [0u8; 32];
            let words = [
                h[0] | (h[1] << 51),
                (h[1] >> 13) | (h[2] << 38),
                (h[2] >> 26) | (h[3] << 25),
                (h[3] >> 39) | (h[4] << 12),
            ];
            for (i, w) in words.iter().enumerate() {
                out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
            }
            out
        }

        fn add(self, rhs: Self) -> Self {
            Self([
                self.0[0] + rhs.0[0],
                self.0[1] + rhs.0[1],
                self.0[2] + rhs.0[2],
                self.0[3] + rhs.0[3],
                self.0[4] + rhs.0[4],
            ])
        }

        fn sub(self, rhs: Self) -> Self {
            const P0: u64 = 0x000F_FFFF_FFFF_FFDA * 2;
            const P1: u64 = 0x000F_FFFF_FFFF_FFFE * 2;
            let mut r = [
                (self.0[0] + P0) - rhs.0[0],
                (self.0[1] + P1) - rhs.0[1],
                (self.0[2] + P1) - rhs.0[2],
                (self.0[3] + P1) - rhs.0[3],
                (self.0[4] + P1) - rhs.0[4],
            ];
            Self::reduce_limbs(&mut r);
            Self(r)
        }

        fn neg(self) -> Self {
            Self::ZERO.sub(self)
        }

        fn reduce_limbs(h: &mut [u64; 5]) {
            for _ in 0..2 {
                let mut c = h[0] >> 51;
                h[0] &= MASK51;
                for limb in h.iter_mut().skip(1) {
                    *limb += c;
                    c = *limb >> 51;
                    *limb &= MASK51;
                }
                h[0] += c * 19;
            }
        }

        fn mul(self, rhs: Self) -> Self {
            let a = self.0;
            let b = rhs.0;
            let b1_19 = u128::from(b[1]) * 19;
            let b2_19 = u128::from(b[2]) * 19;
            let b3_19 = u128::from(b[3]) * 19;
            let b4_19 = u128::from(b[4]) * 19;

            let t = [
                u128::from(a[0]) * u128::from(b[0])
                    + u128::from(a[1]) * b4_19
                    + u128::from(a[2]) * b3_19
                    + u128::from(a[3]) * b2_19
                    + u128::from(a[4]) * b1_19,
                u128::from(a[0]) * u128::from(b[1])
                    + u128::from(a[1]) * u128::from(b[0])
                    + u128::from(a[2]) * b4_19
                    + u128::from(a[3]) * b3_19
                    + u128::from(a[4]) * b2_19,
                u128::from(a[0]) * u128::from(b[2])
                    + u128::from(a[1]) * u128::from(b[1])
                    + u128::from(a[2]) * u128::from(b[0])
                    + u128::from(a[3]) * b4_19
                    + u128::from(a[4]) * b3_19,
                u128::from(a[0]) * u128::from(b[3])
                    + u128::from(a[1]) * u128::from(b[2])
                    + u128::from(a[2]) * u128::from(b[1])
                    + u128::from(a[3]) * u128::from(b[0])
                    + u128::from(a[4]) * b4_19,
                u128::from(a[0]) * u128::from(b[4])
                    + u128::from(a[1]) * u128::from(b[3])
                    + u128::from(a[2]) * u128::from(b[2])
                    + u128::from(a[3]) * u128::from(b[1])
                    + u128::from(a[4]) * u128::from(b[0]),
            ];

            let m = u128::from(MASK51);
            let mut r = [0u64; 5];
            let mut carry = 0u128;
            for i in 0..5 {
                let sum = t[i] + carry;
                r[i] = (sum & m) as u64;
                carry = sum >> 51;
            }
            r[0] += (carry as u64) * 19;
            let c0 = r[0] >> 51;
            r[0] &= MASK51;
            r[1] += c0;
            Self(r)
        }

        fn sq(self) -> Self {
            self.mul(self)
        }

        fn pow_exp(self, exp: &[u8; 32]) -> Self {
            let mut res = Self::ONE;
            let mut base = self;
            for &byte in exp {
                for bit in 0..8 {
                    if (byte >> bit) & 1 == 1 {
                        res = res.mul(base);
                    }
                    base = base.sq();
                }
            }
            res
        }

        fn pow_p_minus_2(self) -> Self {
            let mut exp = [0xFFu8; 32];
            exp[0] = 0xEB;
            exp[31] = 0x7F;
            self.pow_exp(&exp)
        }

        fn pow_p_minus_5_div_8(self) -> Self {
            let mut exp = [0xFFu8; 32];
            exp[0] = 0xFD;
            exp[31] = 0x0F;
            self.pow_exp(&exp)
        }
    }

    /// نقطة على منحنى `Ed25519` بالإحداثيات الممتدة `(X, Y, Z, T)`.
    #[derive(Clone, Copy)]
    struct Point {
        x: Fe,
        y: Fe,
        z: Fe,
        t: Fe,
    }

    impl Point {
        const IDENTITY: Self = Self {
            x: Fe::ZERO,
            y: Fe::ONE,
            z: Fe::ONE,
            t: Fe::ZERO,
        };

        fn basepoint() -> Self {
            let mut y_bytes = [0u8; 32];
            y_bytes[0] = 0x58;
            y_bytes[1..32].fill(0x66);
            Self::decompress(&y_bytes).unwrap_or(Self::IDENTITY)
        }

        fn add(self, rhs: Self) -> Self {
            let a = self.y.sub(self.x).mul(rhs.y.sub(rhs.x));
            let b = self.y.add(self.x).mul(rhs.y.add(rhs.x));
            let c = self.t.mul(Fe::D2).mul(rhs.t);
            let d = self.z.add(self.z).mul(rhs.z);
            let e = b.sub(a);
            let f = d.sub(c);
            let g = d.add(c);
            let h = b.add(a);
            Self {
                x: e.mul(f),
                y: g.mul(h),
                z: f.mul(g),
                t: e.mul(h),
            }
        }

        fn double(self) -> Self {
            let a = self.x.sq();
            let b = self.y.sq();
            let c = self.z.sq();
            let c = c.add(c);
            let h = a.add(b);
            let e = h.sub(self.x.add(self.y).sq());
            let g = a.sub(b);
            let f = c.add(g);
            Self {
                x: e.mul(f),
                y: g.mul(h),
                z: f.mul(g),
                t: e.mul(h),
            }
        }

        fn scalar_mul(self, scalar: &[u8; 32]) -> Self {
            let mut acc = Self::IDENTITY;
            let mut addend = self;
            for &byte in scalar {
                for bit in 0..8 {
                    if (byte >> bit) & 1 == 1 {
                        acc = acc.add(addend);
                    }
                    addend = addend.double();
                }
            }
            acc
        }

        fn compress(self) -> [u8; 32] {
            let z_inv = self.z.pow_p_minus_2();
            let x = self.x.mul(z_inv).to_bytes();
            let mut y = self.y.mul(z_inv).to_bytes();
            y[31] |= (x[0] & 1) << 7;
            y
        }

        fn decompress(bytes: &[u8; 32]) -> Option<Self> {
            let sign = (bytes[31] >> 7) & 1;
            let mut y_bytes = *bytes;
            y_bytes[31] &= 0x7F;
            let y = Fe::from_bytes(&y_bytes);
            if !constant_time_eq(&y.to_bytes(), &y_bytes) {
                return None;
            }
            let y2 = y.sq();
            let u = y2.sub(Fe::ONE);
            let v = Fe::D.mul(y2).add(Fe::ONE);
            let v3 = v.sq().mul(v);
            let v7 = v3.sq().mul(v);
            let mut x = u.mul(v3).mul(u.mul(v7).pow_p_minus_5_div_8());

            let vx2 = v.mul(x.sq());
            if !constant_time_eq(&vx2.to_bytes(), &u.to_bytes()) {
                if constant_time_eq(&vx2.to_bytes(), &u.neg().to_bytes()) {
                    x = x.mul(Fe::SQRT_M1);
                } else {
                    return None;
                }
            }
            let x_bytes = x.to_bytes();
            if constant_time_eq(&x_bytes, &[0u8; 32]) && sign == 1 {
                return None;
            }
            if (x_bytes[0] & 1) != sign {
                x = x.neg();
            }
            Some(Self {
                x,
                y,
                z: Fe::ONE,
                t: x.mul(y),
            })
        }
    }

    const L_BYTES: [u8; 32] = [
        0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];

    fn is_canonical_scalar(s: &[u8; 32]) -> bool {
        for i in (0..32).rev() {
            if s[i] < L_BYTES[i] {
                return true;
            }
            if s[i] > L_BYTES[i] {
                return false;
            }
        }
        false
    }

    fn reduce_scalar_64(wide: &[u8; 64]) -> [u8; 32] {
        let mut rem = [0u8; 33];
        for bit_idx in (0..512).rev() {
            let mut carry = (wide[bit_idx / 8] >> (bit_idx % 8)) & 1;
            for byte in &mut rem {
                let next_carry = *byte >> 7;
                *byte = (*byte << 1) | carry;
                carry = next_carry;
            }
            if ge_l(&rem) {
                sub_l(&mut rem);
            }
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&rem[..32]);
        out
    }

    fn ge_l(rem: &[u8; 33]) -> bool {
        if rem[32] != 0 {
            return true;
        }
        for i in (0..32).rev() {
            if rem[i] > L_BYTES[i] {
                return true;
            }
            if rem[i] < L_BYTES[i] {
                return false;
            }
        }
        true
    }

    fn sub_l(rem: &mut [u8; 33]) {
        let mut borrow = 0u16;
        for i in 0..32 {
            let diff = (u16::from(rem[i]) + 256) - u16::from(L_BYTES[i]) - borrow;
            rem[i] = (diff & 0xFF) as u8;
            borrow = 1 - (diff >> 8);
        }
        rem[32] = rem[32].wrapping_sub(borrow as u8);
    }

    fn scalar_mul_add_mod_l(k: &[u8; 32], a: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
        let mut prod = [0u8; 64];
        for i in 0..32 {
            let mut carry = 0u16;
            for j in 0..32 {
                let v = u16::from(prod[i + j]) + u16::from(k[i]) * u16::from(a[j]) + carry;
                prod[i + j] = (v & 0xFF) as u8;
                carry = v >> 8;
            }
            prod[i + 32] = prod[i + 32].wrapping_add(carry as u8);
        }
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(prod[i]) + u16::from(r[i]) + carry;
            prod[i] = (v & 0xFF) as u8;
            carry = v >> 8;
        }
        let mut idx = 32;
        while carry != 0 && idx < 64 {
            let v = u16::from(prod[idx]) + carry;
            prod[idx] = (v & 0xFF) as u8;
            carry = v >> 8;
            idx += 1;
        }
        reduce_scalar_64(&prod)
    }

    fn expand_seed(seed: &SecretKeyBytes<32>) -> (SecretKeyBytes<64>, SecretKeyBytes<32>) {
        let expanded = SecretKeyBytes::<64>::from_writer(|out| {
            out.copy_from_slice(&Sha512::digest(seed.as_slice()));
        });
        let scalar = SecretKeyBytes::<32>::from_writer(|out| {
            out.copy_from_slice(&expanded.as_slice()[..32]);
            out[0] &= 248;
            out[31] &= 127;
            out[31] |= 64;
        });
        (expanded, scalar)
    }

    /// مفتاح توقيع `Ed25519` سري محمي بالتصفير التلقائي (`SecretKeyBytes<32>`) وحجب `Debug`.
    pub struct Ed25519SigningKey {
        seed: SecretKeyBytes<32>,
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
            let (_, scalar) = expand_seed(&seed_buf);
            let public_bytes = Point::basepoint().scalar_mul(scalar.as_bytes()).compress();
            Self {
                seed: seed_buf,
                public_bytes,
            }
        }

        pub const fn verifying_key_bytes(&self) -> [u8; 32] {
            self.public_bytes
        }

        pub fn verifying_key(&self) -> Ed25519VerifyingKey {
            Ed25519VerifyingKey {
                bytes: self.public_bytes,
            }
        }

        pub fn sign(&self, message: &[u8]) -> [u8; 64] {
            self.sign_parts(&[message])
        }

        /// يوقّع رسالة مجزّأة إلى شرائح متعددة بالتدفق المباشر دون أي تخصيص على الكومة.
        pub fn sign_parts(&self, parts: &[&[u8]]) -> [u8; 64] {
            let (expanded, a) = expand_seed(&self.seed);
            let r_hash = SecretKeyBytes::<64>::from_writer(|out| {
                let mut h = Sha512::new();
                h.update(&expanded.as_slice()[32..64]);
                for part in parts {
                    h.update(part);
                }
                out.copy_from_slice(&h.finalize());
            });
            let r = SecretKeyBytes::<32>::new(reduce_scalar_64(r_hash.as_bytes()));
            let r_point = Point::basepoint().scalar_mul(r.as_bytes()).compress();

            let mut k_hash = Sha512::new();
            k_hash.update(r_point);
            k_hash.update(self.public_bytes);
            for part in parts {
                k_hash.update(part);
            }
            let k_wide: [u8; 64] = k_hash.finalize().into();
            let k = reduce_scalar_64(&k_wide);
            let s = scalar_mul_add_mod_l(&k, a.as_bytes(), r.as_bytes());

            let mut sig = [0u8; 64];
            sig[..32].copy_from_slice(&r_point);
            sig[32..].copy_from_slice(&s);
            sig
        }
    }

    /// مفتاح تحقق عام `Ed25519` (32 بايت مضغوطة على المنحنى).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Ed25519VerifyingKey {
        bytes: [u8; 32],
    }

    impl Ed25519VerifyingKey {
        pub fn from_bytes(bytes: [u8; 32]) -> Option<Self> {
            Point::decompress(&bytes)?;
            Some(Self { bytes })
        }

        pub const fn as_bytes(&self) -> &[u8; 32] {
            &self.bytes
        }

        pub fn verify(&self, message: &[u8], signature: &[u8; 64]) -> bool {
            self.verify_parts(&[message], signature)
        }

        /// يتحقق من توقيع `Ed25519` فوق شرائح متعددة بصفر تخصيص على الكومة مع فحص قانونية `s < L`.
        pub fn verify_parts(&self, parts: &[&[u8]], signature: &[u8; 64]) -> bool {
            let mut r_bytes = [0u8; 32];
            let mut s_bytes = [0u8; 32];
            r_bytes.copy_from_slice(&signature[..32]);
            s_bytes.copy_from_slice(&signature[32..]);

            if !is_canonical_scalar(&s_bytes) {
                return false;
            }
            let Some(a_point) = Point::decompress(&self.bytes) else {
                return false;
            };
            let Some(r_point) = Point::decompress(&r_bytes) else {
                return false;
            };

            let mut k_hash = Sha512::new();
            k_hash.update(r_bytes);
            k_hash.update(self.bytes);
            for part in parts {
                k_hash.update(part);
            }
            let k_wide: [u8; 64] = k_hash.finalize().into();
            let k = reduce_scalar_64(&k_wide);

            let lhs = Point::basepoint().scalar_mul(&s_bytes).compress();
            let rhs = r_point.add(a_point.scalar_mul(&k)).compress();
            constant_time_eq(&lhs, &rhs)
        }
    }
}
