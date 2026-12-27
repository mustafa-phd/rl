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
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::fmt;
use std::net::Ipv4Addr;
use subtle::ConstantTimeEq;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// حارس خفض الإصدار إلى `TLS 1.2` في آخر 8 بايتات من `ServerHello.random` (RFC 8446 §4.1.3).
pub const TLS13_DOWNGRADE_TLS12_SENTINEL: [u8; 8] = *b"DOWNGRD\x01";

/// حارس خفض الإصدار إلى `TLS 1.1` أو أقدم في آخر 8 بايتات من `ServerHello.random` (RFC 8446 §4.1.3).
pub const TLS13_DOWNGRADE_TLS11_SENTINEL: [u8; 8] = *b"DOWNGRD\x00";

/// أخطاء `TLS 1.3` والتشفير الهجين والأنفاق.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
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
    if bool::from(tail.ct_eq(&TLS13_DOWNGRADE_TLS12_SENTINEL)) {
        return Err(TlsTunnelError::TlsDowngradeDetected { target: "TLS 1.2" });
    }
    if bool::from(tail.ct_eq(&TLS13_DOWNGRADE_TLS11_SENTINEL)) {
        return Err(TlsTunnelError::TlsDowngradeDetected {
            target: "TLS 1.1 or older",
        });
    }
    Ok(())
}

/// يدمج السر المشترك الكلاسيكي (`X25519` — 32 بايت) والسر ما بعد الكمّي (`ML-KEM-768` — 32 بايت)
/// مع بصمة محضر المصافحة (`transcript_hash`) عبر `HMAC-SHA256` مفصول النطاق (نموذج `X25519MLKEM768`).
///
/// يرفض أي سر صفري بالكامل بزمن ثابت لمنع إسهام ضعيف في الاشتقاق الهجين.
pub fn combine_hybrid_pqc_secrets(
    x25519_shared: &[u8; 32],
    mlkem768_shared: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> Result<[u8; 32], TlsTunnelError> {
    const ZERO: [u8; 32] = [0u8; 32];
    let any_zero = x25519_shared.ct_eq(&ZERO) | mlkem768_shared.ct_eq(&ZERO);
    if bool::from(any_zero) {
        return Err(TlsTunnelError::WeakHybridSharedSecret);
    }

    // مرحلة Extract: مفتاح من transcript_hash والمدخلات هي السران مع فصل نطاق صريح.
    let Ok(mut extract) = HmacSha256::new_from_slice(transcript_hash) else {
        return Err(TlsTunnelError::WeakHybridSharedSecret);
    };
    extract.update(b"level20-hybrid-x25519-mlkem768-v1");
    extract.update(&(x25519_shared.len() as u16).to_be_bytes());
    extract.update(x25519_shared);
    extract.update(&(mlkem768_shared.len() as u16).to_be_bytes());
    extract.update(mlkem768_shared);
    let prk = extract.finalize().into_bytes();

    // مرحلة Expand: اشتقاق مفتاح الجلسة النهائي (32 بايت).
    let Ok(mut expand) = HmacSha256::new_from_slice(&prk) else {
        return Err(TlsTunnelError::WeakHybridSharedSecret);
    };
    expand.update(b"tls13-hybrid-handshake-secret");
    expand.update(&[0x01]);
    let okm = expand.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&okm);
    Ok(out)
}

/// مدخل نظير في جدول التوجيه التشفيري لـ `WireGuard` (`Cryptokey Routing`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireGuardPeer {
    pub public_key: [u8; 32],
    pub allowed_ips: Vec<Ipv4Cidr>,
}

/// موجّه المفاتيح التشفيرية لـ `WireGuard`: يربط المفتاح العام بالبادئات المسموحة (`AllowedIPs`)
/// ويسقط أي حزمة غير مصادَقة بصمت (`None`)، مع مولّد ملفات `Cookie Reply` بلا حالة.
pub struct WireGuardCryptokeyRouter {
    peers: Vec<WireGuardPeer>,
    cookie_secret: [u8; 32],
}

impl Drop for WireGuardCryptokeyRouter {
    fn drop(&mut self) {
        use sha2::digest::zeroize::Zeroize as _;
        self.cookie_secret.zeroize();
    }
}

impl fmt::Debug for WireGuardCryptokeyRouter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardCryptokeyRouter")
            .field("peers", &self.peers)
            .field("cookie_secret", &"[REDACTED]")
            .finish()
    }
}

impl WireGuardCryptokeyRouter {
    pub fn new(peers: Vec<WireGuardPeer>, cookie_secret: [u8; 32]) -> Self {
        Self {
            peers,
            cookie_secret,
        }
    }

    /// توجيه صادر: يبحث عن النظير صاحب أطول بادئة `AllowedIPs` مطابقة لوجهة الحزمة.
    pub fn route_outbound(&self, dst_ip: Ipv4Addr) -> Option<[u8; 32]> {
        let mut best: Option<(u8, [u8; 32])> = None;
        for peer in &self.peers {
            for cidr in &peer.allowed_ips {
                if cidr.contains(dst_ip)
                    && best.is_none_or(|(best_len, _)| cidr.prefix_len() > best_len)
                {
                    best = Some((cidr.prefix_len(), peer.public_key));
                }
            }
        }
        best.map(|(_, key)| key)
    }

    /// فحص وارد (`Cryptokey Reverse-Path Check`): يتحقق أن `src_ip` مسموح للنظير صاحب `peer_key`.
    /// عند الفشل يسقط الحزمة بصمت بإعادة `false`.
    pub fn verify_inbound_source(&self, peer_key: &[u8; 32], src_ip: Ipv4Addr) -> bool {
        let Some(matched_key) = self.route_outbound(src_ip) else {
            return false;
        };
        bool::from(matched_key.ct_eq(peer_key))
    }

    /// يصدر ملف `Cookie Reply` (16 بايت) بلا حالة لصد فيضان مصافحات `Noise_IKpsk2`.
    pub fn issue_stateless_cookie(&self, peer_ip: Ipv4Addr, epoch_bucket: u64) -> [u8; 16] {
        let Ok(mut mac) = HmacSha256::new_from_slice(&self.cookie_secret) else {
            return [0u8; 16];
        };
        mac.update(b"level20-wg-cookie-v1");
        mac.update(&peer_ip.octets());
        mac.update(&epoch_bucket.to_be_bytes());
        let bytes = mac.finalize().into_bytes();
        let mut cookie = [0u8; 16];
        cookie.copy_from_slice(&bytes[..16]);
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
        if bool::from(offered.ct_eq(&cur) | offered.ct_eq(&prev)) {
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

/// سياسة توجيه نفق `WARP/MASQUE` تمنع حلقة النفق وتدعم النفق الكامل أو المقسّم.
#[derive(Debug, Clone)]
pub struct WarpEncapsulationPolicy {
    edge_pop_ip: Ipv4Addr,
    full_tunnel: bool,
    split_exclusions: Vec<Ipv4Cidr>,
    split_inclusions: Vec<Ipv4Cidr>,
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
            split_exclusions,
            split_inclusions,
        }
    }

    /// يقرّر هل تُغلَّف الحزمة داخل النفق أم تخرج مباشرةً؛ عنوان نقطة الحافة (`edge_pop_ip`)
    /// يُستثنى دائمًا لمنع حلقة التوجيه اللانهائية (`Routing Loop`).
    pub fn decide(&self, dst_ip: Ipv4Addr) -> TunnelRouteDecision {
        if dst_ip == self.edge_pop_ip {
            return TunnelRouteDecision::BypassDirect;
        }
        if self.full_tunnel {
            if self.split_exclusions.iter().any(|c| c.contains(dst_ip)) {
                TunnelRouteDecision::BypassDirect
            } else {
                TunnelRouteDecision::EncapsulateInTunnel
            }
        } else if self.split_inclusions.iter().any(|c| c.contains(dst_ip)) {
            TunnelRouteDecision::EncapsulateInTunnel
        } else {
            TunnelRouteDecision::BypassDirect
        }
    }
}
