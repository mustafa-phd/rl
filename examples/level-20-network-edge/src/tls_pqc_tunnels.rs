//! وحدة الدرس 20.5: أمان طبقة النقل (`TLS 1.3`)، التشفير ما بعد الكمّي الهجين (`PQC`)،
//! والأنفاق المشفّرة (`WireGuard`، `OpenVPN`، `IPsec`، و`Cloudflare WARP/MASQUE`).
//!
//! تتضمن:
//! - كاشف حارس خفض الإصدار في `TLS 1.3` (`RFC 8446` §4.1.3) بزمن ثابت وصفر تخصيص.
//! - دامج المفاتيح الهجين (`X25519 + ML-KEM-768`) عبر `HMAC-SHA256` مفصول النطاق (بدون أي وهم `bool`).
//! - موجّه المفاتيح التشفيرية لـ `WireGuard` (`Cryptokey Routing` — أطول بادئة `AllowedIPs`)
//!   مع إسقاط صامت للحزم غير المصادَقة وملف `Cookie Reply` بلا حالة.
//! - حاسبة `MTU`/`MSS` للأنفاق (`IPsec ESP` بوضع النفق/النقل مع `NAT-T UDP 4500`، و`WireGuard`، و`WARP/MASQUE`)
//!   وسياسة التوجيه لمنع حلقات النفق (`Split-Tunnel` مقابل `Full-Tunnel`).

use crate::ip_link::Ipv4Cidr;
use secret_primitives::hmac_framing::{DomainHmacVerifier, compute_hs256_mac_length_prefixed};
use secret_primitives::{CtDigest32, SecretKeyBytes, constant_time_eq, constant_time_eq_choice};
use std::collections::HashSet;
use std::net::Ipv4Addr;
use thiserror::Error;

/// حارس خفض الإصدار إلى `TLS 1.2` في آخر 8 بايتات من `ServerHello.random` (RFC 8446 §4.1.3).
pub const TLS13_DOWNGRADE_TLS12_SENTINEL: [u8; 8] = *b"DOWNGRD\x01";

/// حارس خفض الإصدار إلى `TLS 1.1` أو أقدم في آخر 8 بايتات من `ServerHello.random` (RFC 8446 §4.1.3).
pub const TLS13_DOWNGRADE_TLS11_SENTINEL: [u8; 8] = *b"DOWNGRD\x00";

/// أخطاء `TLS 1.3` والتشفير الهجين والأنفاق.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TlsTunnelError {
    #[error("TLS 1.3 downgrade attack detected (sentinel for {target})")]
    TlsDowngradeDetected { target: &'static str },
    #[error("hybrid PQC combiner rejected all-zero or invalid shared secret")]
    WeakHybridSharedSecret,
    #[error("tunnel outer MTU ({outer_mtu}) too small for overhead ({overhead})")]
    MtuTooSmall { outer_mtu: u16, overhead: u16 },
    #[error("WireGuard stateless cookie verification failed")]
    InvalidWireGuardCookie,
}

/// إصدار `TLS` المتفاوض عليه أثناء المصافحة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersion {
    Tls11OrOlder,
    Tls12,
    Tls13,
}

/// يتحقق من آخر 8 بايتات من `ServerHello.random` لكشف هجمات خفض إصدار `TLS 1.3` (RFC 8446 §4.1.3).
/// يعمل بزمن ثابت وبصفر تخصيص.
pub fn verify_tls13_downgrade_sentinel(
    negotiated: TlsVersion,
    server_random: &[u8; 32],
) -> Result<(), TlsTunnelError> {
    if negotiated == TlsVersion::Tls13 {
        return Ok(());
    }
    let tail = &server_random[24..32];
    if constant_time_eq(tail, &TLS13_DOWNGRADE_TLS12_SENTINEL) {
        return Err(TlsTunnelError::TlsDowngradeDetected { target: "TLS 1.2" });
    }
    if constant_time_eq(tail, &TLS13_DOWNGRADE_TLS11_SENTINEL) {
        return Err(TlsTunnelError::TlsDowngradeDetected {
            target: "TLS 1.1 or older",
        });
    }
    Ok(())
}

/// يدمج السر المشترك الكلاسيكي (`X25519` — 32 بايت) والسر ما بعد الكمّي (`ML-KEM-768` — 32 بايت)
/// مع بصمة محضر المصافحة (`transcript_hash`) عبر `secret-primitives` مع تصفير `prk` و`okm` تلقائيًا.
pub fn combine_hybrid_pqc_secrets(
    x25519_shared: &[u8; 32],
    mlkem768_shared: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> Result<CtDigest32, TlsTunnelError> {
    const ZERO: [u8; 32] = [0u8; 32];
    let any_zero = constant_time_eq_choice(x25519_shared, &ZERO)
        | constant_time_eq_choice(mlkem768_shared, &ZERO);
    if bool::from(any_zero) {
        return Err(TlsTunnelError::WeakHybridSharedSecret);
    }

    // مرحلة Extract: تأطير 64-بت مسبوق بالطول وتصفير تلقائي لمادة prk عند التحرير.
    let extract_digest = compute_hs256_mac_length_prefixed(
        transcript_hash,
        &[
            b"level20-hybrid-x25519-mlkem768-v1",
            x25519_shared,
            mlkem768_shared,
        ],
    );
    let prk = SecretKeyBytes::new(*extract_digest.as_bytes());

    // مرحلة Expand: اشتقاق مفتاح الجلسة النهائي (32 بايت) مع تصفير تلقائي لـ okm.
    let expand_digest = compute_hs256_mac_length_prefixed(
        prk.as_slice(),
        &[b"tls13-hybrid-handshake-secret", &[0x01]],
    );
    let okm = SecretKeyBytes::new(*expand_digest.as_bytes());
    Ok(CtDigest32::new(*okm.as_bytes()))
}

/// مدخل نظير في جدول التوجيه التشفيري لـ `WireGuard` (`Cryptokey Routing`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireGuardPeer {
    pub public_key: [u8; 32],
    pub allowed_ips: Vec<Ipv4Cidr>,
}

/// موجّه المفاتيح التشفيرية لـ `WireGuard` مفهرس حسب طول بادئة `IPv4` (`0..=32`)
/// للبحث بأطول بادئة بزمن `O(32 * log R)` وبصفر تخصيص، مع `DomainHmacVerifier` للتصفير وحجب `Debug` تلقائيًا.
#[derive(Debug)]
pub struct WireGuardCryptokeyRouter {
    by_prefix_len: [Vec<(u32, [u8; 32])>; 33],
    cookie_verifier: DomainHmacVerifier,
}

impl WireGuardCryptokeyRouter {
    pub fn new(peers: Vec<WireGuardPeer>, cookie_secret: [u8; 32]) -> Self {
        let mut by_prefix_len: [Vec<(u32, [u8; 32])>; 33] = std::array::from_fn(|_| Vec::new());
        for peer in peers {
            for cidr in peer.allowed_ips {
                let plen = usize::from(cidr.prefix_len());
                if plen < by_prefix_len.len() {
                    by_prefix_len[plen].push((u32::from(cidr.network()), peer.public_key));
                }
            }
        }
        for bucket in &mut by_prefix_len {
            // الترتيب المستقر ثم إزالة التكرار يحفظ أول نظير مسجَّل عند تطابق البادئة والطول.
            bucket.sort_by_key(|&(net, _)| net);
            bucket.dedup_by_key(|&mut (net, _)| net);
        }
        Self {
            by_prefix_len,
            cookie_verifier: DomainHmacVerifier::new(
                b"level20-wg-cookie-v1",
                "WireGuardCookieVerifier",
                cookie_secret,
            ),
        }
    }

    /// توجيه صادر: يبحث تنازليًا من `/32` إلى `/0` عن النظير صاحب أطول بادئة `AllowedIPs`
    /// مطابقة لوجهة الحزمة بزمن `O(32 * log R)` وبصفر تخصيص على الكومة.
    pub fn route_outbound(&self, dst_ip: Ipv4Addr) -> Option<[u8; 32]> {
        let target = u32::from(dst_ip);
        for plen in (0u8..=32).rev() {
            let bucket = &self.by_prefix_len[usize::from(plen)];
            if bucket.is_empty() {
                continue;
            }
            let mask = (!0u32).checked_shl(32 - u32::from(plen)).unwrap_or(0);
            let masked_net = target & mask;
            if let Ok(idx) = bucket.binary_search_by_key(&masked_net, |&(net, _)| net) {
                return Some(bucket[idx].1);
            }
        }
        None
    }

    /// فحص وارد (`Cryptokey Reverse-Path Check`): يتحقق أن `src_ip` مسموح للنظير صاحب `peer_key`.
    pub fn verify_inbound_source(&self, peer_key: &[u8; 32], src_ip: Ipv4Addr) -> bool {
        let Some(matched_key) = self.route_outbound(src_ip) else {
            return false;
        };
        constant_time_eq(&matched_key, peer_key)
    }

    /// يصدر ملف `Cookie Reply` (16 بايت) بلا حالة عبر `DomainHmacVerifier` دون أي بديل صفري.
    pub fn issue_stateless_cookie(&self, peer_ip: Ipv4Addr, epoch_bucket: u64) -> [u8; 16] {
        let ip = peer_ip.octets();
        let epoch = epoch_bucket.to_be_bytes();
        let digest = self.cookie_verifier.compute_tag(&[&ip, &epoch]);
        let mut cookie = [0u8; 16];
        cookie.copy_from_slice(&digest.as_bytes()[..16]);
        cookie
    }

    /// يتحقق من ملف `Cookie Reply` بزمن ثابت.
    pub fn verify_stateless_cookie(
        &self,
        peer_ip: Ipv4Addr,
        offered: &[u8; 16],
        epoch_bucket: u64,
    ) -> Result<(), TlsTunnelError> {
        let cur = self.issue_stateless_cookie(peer_ip, epoch_bucket);
        let prev = self.issue_stateless_cookie(peer_ip, epoch_bucket.saturating_sub(1));
        if bool::from(
            constant_time_eq_choice(offered, &cur) | constant_time_eq_choice(offered, &prev),
        ) {
            Ok(())
        } else {
            Err(TlsTunnelError::InvalidWireGuardCookie)
        }
    }
}

/// نوع تغليف النفق لحساب `MTU` الداخلي و`MSS` الآمنين.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelEncapsulation {
    /// `WireGuard` فوق `IPv4/UDP` (~60 بايت عبء تغليف).
    WireGuardIpv4,
    /// `IPsec ESP` بوضع النفق فوق `IPv4` مع `NAT-T` على منفذ `UDP 4500` (~78 بايت عبء تغليف).
    IpsecEspTunnelNatT,
    /// `IPsec ESP` بوضع النقل فوق `IPv4` بدون `NAT-T` (~50 بايت عبء تغليف).
    IpsecEspTransport,
    /// `Cloudflare WARP / MASQUE` فوق `HTTP/3 + QUIC` (~84 بايت عبء تغليف).
    WarpMasqueHttp3,
}

/// نتيجة حساب وحدة النقل القصوى (`MTU`) وحجم مقطع `TCP` الأقصى (`MSS`) داخل النفق.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelMtuBudget {
    pub inner_mtu: u16,
    pub tcp_mss: u16,
    pub overhead_bytes: u16,
}

/// يحسب `MTU` الداخلي و`MSS` لـ `TCP` (بافتراض ترويسة `IPv4+TCP` = 40 بايت) بصفر تخصيص.
pub const fn calculate_tunnel_mtu(
    outer_mtu: u16,
    encap: TunnelEncapsulation,
) -> Result<TunnelMtuBudget, TlsTunnelError> {
    let overhead = match encap {
        TunnelEncapsulation::WireGuardIpv4 => 60,
        TunnelEncapsulation::IpsecEspTunnelNatT => 78,
        TunnelEncapsulation::IpsecEspTransport => 50,
        TunnelEncapsulation::WarpMasqueHttp3 => 84,
    };
    let min_required = overhead + 68;
    if outer_mtu < min_required {
        return Err(TlsTunnelError::MtuTooSmall {
            outer_mtu,
            overhead,
        });
    }
    let inner_mtu = outer_mtu - overhead;
    let tcp_mss = inner_mtu - 40;
    Ok(TunnelMtuBudget {
        inner_mtu,
        tcp_mss,
        overhead_bytes: overhead,
    })
}

/// قرار التوجيه لنفق حافة (`WARP / Split-Tunnel / Full-Tunnel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelRouteDecision {
    /// يُمرَّر مباشرةً عبر البوابة الفيزيائية لتجنّب حلقة تغليف النفق أو لاستثناء النفق المقسّم.
    BypassDirect,
    /// يُغلَّف داخل النفق المشفّر نحو نقطة الحضور (`Anycast PoP`).
    EncapsulateInTunnel,
}

/// فهرس بادئات `IPv4 CIDR` حسب طول البادئة (`0..=32`) بقناع `u64` للفحص بزمن `O(1)` وصفر تخصيص.
#[derive(Debug, Clone)]
struct Ipv4CidrSet {
    active_prefix_mask: u64,
    by_prefix_len: [HashSet<u32>; 33],
}

impl Ipv4CidrSet {
    fn from_cidrs(cidrs: Vec<Ipv4Cidr>) -> Self {
        let mut set = Self {
            active_prefix_mask: 0,
            by_prefix_len: std::array::from_fn(|_| HashSet::new()),
        };
        for cidr in cidrs {
            let plen = cidr.prefix_len();
            if plen <= 32 {
                set.active_prefix_mask |= 1u64 << plen;
                set.by_prefix_len[usize::from(plen)].insert(u32::from(cidr.network()));
            }
        }
        set
    }

    fn contains(&self, ip: Ipv4Addr) -> bool {
        let (ip_bits, mut rem) = (u32::from(ip), self.active_prefix_mask);
        while rem != 0 {
            let plen = rem.trailing_zeros();
            rem &= rem - 1;
            let mask = (!0u32).checked_shl(32 - plen).unwrap_or(0);
            if self.by_prefix_len[plen as usize].contains(&(ip_bits & mask)) {
                return true;
            }
        }
        false
    }
}

/// سياسة توجيه نفق `WARP/MASQUE` تمنع حلقة النفق وتدعم النفق الكامل أو المقسّم بزمن `O(1)`.
#[derive(Debug, Clone)]
pub struct WarpEncapsulationPolicy {
    edge_pop_ip: Ipv4Addr,
    full_tunnel: bool,
    split_exclusions: Ipv4CidrSet,
    split_inclusions: Ipv4CidrSet,
}

impl WarpEncapsulationPolicy {
    pub fn new(
        edge_pop_ip: Ipv4Addr,
        full_tunnel: bool,
        split_exclusions: Vec<Ipv4Cidr>,
        split_inclusions: Vec<Ipv4Cidr>,
    ) -> Self {
        Self {
            edge_pop_ip,
            full_tunnel,
            split_exclusions: Ipv4CidrSet::from_cidrs(split_exclusions),
            split_inclusions: Ipv4CidrSet::from_cidrs(split_inclusions),
        }
    }

    /// يقرّر هل تُغلَّف الحزمة داخل النفق أم تخرج مباشرةً؛ عنوان نقطة الحافة (`edge_pop_ip`) يُستثنى دائمًا لمنع حلقة التوجيه.
    pub fn decide(&self, dst_ip: Ipv4Addr) -> TunnelRouteDecision {
        if dst_ip == self.edge_pop_ip {
            return TunnelRouteDecision::BypassDirect;
        }
        let encapsulate = if self.full_tunnel {
            !self.split_exclusions.contains(dst_ip)
        } else {
            self.split_inclusions.contains(dst_ip)
        };
        if encapsulate {
            TunnelRouteDecision::EncapsulateInTunnel
        } else {
            TunnelRouteDecision::BypassDirect
        }
    }
}

pub(crate) mod dnssec {
    //! سلسلة ثقة `DNSSEC` بتوقيع غير متماثل `Ed25519` وتأطير مسبوق بالطول وحالات نوعية مختومة (`Sealed Typestates`).

    use crate::ed25519::{Ed25519SigningKey, Ed25519VerifyingKey};
    use crate::routing_dns_edge::RoutingEdgeError;
    use secret_primitives::constant_time_eq;
    use sha2::{Digest, Sha256};
    use std::marker::PhantomData;

    const DNSSEC_DS_DOMAIN: &[u8] = b"level20-dnssec-ds-v1";
    const DNSSEC_RRSIG_DOMAIN: &[u8] = b"level20-dnssec-rrsig-v1";
    const MAX_DNS_NAME_LEN: usize = 255;
    const MAX_DNSSEC_RDATA_LEN: usize = 65_535;

    mod sealed {
        pub trait Sealed {}
    }

    /// سمة حالة مختومة (`Sealed Trait`) لسجل `DNSSEC` تمنع التطبيق الخارجي أو تجاوز التحقق.
    ///
    /// ```compile_fail,E0277
    /// use level_20_network_edge::routing_dns_edge::DnssecState;
    ///
    /// struct ForgedState;
    /// // ❌ لا يُترجم: السمة DnssecState مختومة عبر وحدة خاصة ولا يمكن تطبيقها خارج الحزمة
    /// impl DnssecState for ForgedState {}
    /// ```
    pub trait DnssecState: sealed::Sealed {}

    /// حالة سجل `DNSSEC` قبل التحقق التشفيري من `DS` و`RRSIG`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct UnverifiedDnssec(());

    /// حالة سجل `DNSSEC` بعد التحقق التشفيري الكامل من سلسلة الثقة.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct VerifiedDnssec(());

    impl sealed::Sealed for UnverifiedDnssec {}
    impl sealed::Sealed for VerifiedDnssec {}
    impl DnssecState for UnverifiedDnssec {}
    impl DnssecState for VerifiedDnssec {}

    /// مفتاح توقيع منطقة `DNSSEC` (`Ed25519`) يصفّر بذرته تلقائيًا ويحجبها في `Debug`.
    #[derive(Debug)]
    pub struct DnssecSigningKey {
        inner: Ed25519SigningKey,
    }

    impl DnssecSigningKey {
        pub fn from_seed(seed: [u8; 32]) -> Self {
            Self {
                inner: Ed25519SigningKey::from_bytes(seed),
            }
        }

        pub const fn verifying_key_bytes(&self) -> [u8; 32] {
            self.inner.verifying_key_bytes()
        }

        pub fn verifying_key(&self) -> Ed25519VerifyingKey {
            self.inner.verifying_key()
        }

        /// يوقّع مجموعة سجلات `RRset` بتوقيع `Ed25519` فوق خلاصة `SHA-256` المتدفّقة بصفر تخصيص.
        pub fn sign_rrset(
            &self,
            zone_name: &str,
            rrtype: u16,
            inception: u64,
            expiration: u64,
            canonical_rdata: &[u8],
        ) -> [u8; 64] {
            let digest = compute_rrsig_transcript_digest(
                zone_name,
                rrtype,
                inception,
                expiration,
                canonical_rdata,
            );
            self.inner.sign(&digest)
        }
    }

    fn compute_rrsig_transcript_digest(
        zone_name: &str,
        rrtype: u16,
        inception: u64,
        expiration: u64,
        canonical_rdata: &[u8],
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update((DNSSEC_RRSIG_DOMAIN.len() as u64).to_be_bytes());
        hasher.update(DNSSEC_RRSIG_DOMAIN);
        hasher.update((zone_name.len() as u64).to_be_bytes());
        stream_ascii_lowercase(|b| hasher.update(b), zone_name);
        hasher.update(rrtype.to_be_bytes());
        hasher.update(inception.to_be_bytes());
        hasher.update(expiration.to_be_bytes());
        hasher.update((canonical_rdata.len() as u64).to_be_bytes());
        hasher.update(canonical_rdata);
        hasher.finalize().into()
    }

    fn stream_ascii_lowercase(mut feed: impl FnMut(&[u8]), input: &str) {
        let mut chunk = [0u8; 64];
        for slice in input.as_bytes().chunks(chunk.len()) {
            for (dst, &src) in chunk.iter_mut().zip(slice.iter()) {
                *dst = src.to_ascii_lowercase();
            }
            feed(&chunk[..slice.len()]);
        }
    }

    /// يحسب خلاصة سجل `DS` (`SHA-256`) المرتبطة بمفتاح `Ed25519` العام مع فاصل نطاق وتأطير مسبوق بالطول.
    pub fn compute_ds_digest(zone_name: &str, dnskey_bytes: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update((DNSSEC_DS_DOMAIN.len() as u64).to_be_bytes());
        hasher.update(DNSSEC_DS_DOMAIN);
        hasher.update((zone_name.len() as u64).to_be_bytes());
        stream_ascii_lowercase(|b| hasher.update(b), zone_name);
        hasher.update((dnskey_bytes.len() as u64).to_be_bytes());
        hasher.update(dnskey_bytes);
        hasher.finalize().into()
    }

    /// يتحقق من سلسلة ثقة `DNSSEC`: خلاصة `DS` المرتبطة بالمفتاح العام، نافذة الزمن الصالحة،
    /// وتوقيع `Ed25519` فوق السجل المؤطّر بالطول وبصفر تخصيص.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_dnssec_chain(
        zone_name: &str,
        parent_ds_digest: &[u8; 32],
        child_verifying_key: &[u8; 32],
        rrtype: u16,
        inception: u64,
        expiration: u64,
        now_secs: u64,
        canonical_rdata: &[u8],
        rrsig_ed25519: &[u8; 64],
    ) -> Result<(), RoutingEdgeError> {
        if zone_name.len() > MAX_DNS_NAME_LEN {
            return Err(RoutingEdgeError::DnsNameTooLong);
        }
        if canonical_rdata.len() > MAX_DNSSEC_RDATA_LEN {
            return Err(RoutingEdgeError::DnssecRdataTooLong);
        }
        let actual_ds = compute_ds_digest(zone_name, child_verifying_key);
        if !constant_time_eq(&actual_ds, parent_ds_digest) {
            return Err(RoutingEdgeError::DnssecDsMismatch);
        }
        if inception > expiration || now_secs < inception || now_secs > expiration {
            return Err(RoutingEdgeError::DnssecSignatureExpired);
        }
        let Some(vk) = Ed25519VerifyingKey::from_bytes(*child_verifying_key) else {
            return Err(RoutingEdgeError::DnssecSignatureInvalid);
        };
        let digest = compute_rrsig_transcript_digest(
            zone_name,
            rrtype,
            inception,
            expiration,
            canonical_rdata,
        );
        if vk.verify(&digest, rrsig_ed25519) {
            Ok(())
        } else {
            Err(RoutingEdgeError::DnssecSignatureInvalid)
        }
    }

    /// مجموعة سجلات `DNSSEC RRset` محمية بحالة نوعية مختومة (`UnverifiedDnssec` -> `VerifiedDnssec`).
    ///
    /// ```compile_fail,E0599
    /// use level_20_network_edge::routing_dns_edge::{DnssecRrset, DnssecSigningKey};
    ///
    /// let sk = DnssecSigningKey::from_seed([0x11u8; 32]);
    /// let sig = sk.sign_rrset("example.com", 1, 100, 200, &[93, 184, 216, 34]);
    /// let unverified = DnssecRrset::new_unverified(
    ///     "example.com",
    ///     sk.verifying_key_bytes(),
    ///     1,
    ///     100,
    ///     200,
    ///     vec![93, 184, 216, 34],
    ///     sig,
    /// );
    /// // ❌ لا يُترجم: لا يمكن قراءة بيانات rdata قبل استدعاء verify()
    /// let _ = unverified.rdata();
    /// ```
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DnssecRrset<S: DnssecState> {
        zone_name: String,
        child_verifying_key: [u8; 32],
        rrtype: u16,
        inception: u64,
        expiration: u64,
        canonical_rdata: Vec<u8>,
        rrsig_ed25519: [u8; 64],
        _state: PhantomData<fn() -> S>,
    }

    impl DnssecRrset<UnverifiedDnssec> {
        #[allow(clippy::too_many_arguments)]
        pub fn new_unverified(
            zone_name: impl Into<String>,
            child_verifying_key: [u8; 32],
            rrtype: u16,
            inception: u64,
            expiration: u64,
            canonical_rdata: Vec<u8>,
            rrsig_ed25519: [u8; 64],
        ) -> Self {
            Self {
                zone_name: zone_name.into(),
                child_verifying_key,
                rrtype,
                inception,
                expiration,
                canonical_rdata,
                rrsig_ed25519,
                _state: PhantomData,
            }
        }

        /// يتحقق تشفيريًا من سلسلة `DS` و`Ed25519` ويرقّي النوع إلى [`DnssecRrset<VerifiedDnssec>`].
        pub fn verify(
            self,
            parent_ds_digest: &[u8; 32],
            now_secs: u64,
        ) -> Result<DnssecRrset<VerifiedDnssec>, RoutingEdgeError> {
            verify_dnssec_chain(
                &self.zone_name,
                parent_ds_digest,
                &self.child_verifying_key,
                self.rrtype,
                self.inception,
                self.expiration,
                now_secs,
                &self.canonical_rdata,
                &self.rrsig_ed25519,
            )?;
            Ok(DnssecRrset {
                zone_name: self.zone_name,
                child_verifying_key: self.child_verifying_key,
                rrtype: self.rrtype,
                inception: self.inception,
                expiration: self.expiration,
                canonical_rdata: self.canonical_rdata,
                rrsig_ed25519: self.rrsig_ed25519,
                _state: PhantomData,
            })
        }
    }

    impl DnssecRrset<VerifiedDnssec> {
        pub fn zone_name(&self) -> &str {
            &self.zone_name
        }

        pub const fn rrtype(&self) -> u16 {
            self.rrtype
        }

        pub fn rdata(&self) -> &[u8] {
            &self.canonical_rdata
        }
    }
}
