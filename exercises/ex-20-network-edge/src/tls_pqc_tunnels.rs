//! تمارين الدرس 20.5: حارس خفض `TLS 1.3`، توجيه `WireGuard Cryptokey`، وحاسبة `MTU` للأنفاق.

use crate::ip_link::{PrefixLenV4, ipv4_prefix_contains};
use core::net::Ipv4Addr;

/// أخطاء `TLS 1.3` والأنفاق المغلقة على الفشل.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsTunnelDrillError {
    /// تم اكتشاف هجوم خفض إصدار `TLS 1.3` عبر الحارس في `ServerHello.random`.
    DowngradeDetected,
    /// `MTU` الخارجي أصغر من عبء التغليف + الحد الأدنى للبايتات اللازمة.
    MtuTooSmall,
}

impl core::fmt::Display for TlsTunnelDrillError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::DowngradeDetected => f.write_str("TLS 1.3 downgrade sentinel detected"),
            Self::MtuTooSmall => f.write_str("outer MTU too small for tunnel encapsulation"),
        }
    }
}

impl core::error::Error for TlsTunnelDrillError {}

/// حارسا خفض الإصدار في `TLS 1.3` (`RFC 8446` §4.1.3).
pub const TLS12_SENTINEL: [u8; 8] = *b"DOWNGRD\x01";
pub const TLS11_SENTINEL: [u8; 8] = *b"DOWNGRD\x00";

/// التمرين 15 (درس 20.5): افحص آخر 8 بايتات من `server_random` عند التفاوض على إصدار أقدم من `TLS 1.3`:
/// - إذا كان `negotiated_tls13 == true` أعد `Ok(())`.
/// - إذا تطابقت البايتات `server_random[24..32]` مع `TLS12_SENTINEL` أو `TLS11_SENTINEL`
///   أعد `Err(TlsTunnelDrillError::DowngradeDetected)`؛ وإلا أعد `Ok(())`.
pub fn check_tls13_downgrade_sentinel(
    _negotiated_tls13: bool,
    _server_random: &[u8; 32],
) -> Result<(), TlsTunnelDrillError> {
    todo!("افحص حارس خفض إصدار TLS 1.3 في آخر 8 بايتات من ServerHello.random")
}

/// مدخل في جدول `WireGuard AllowedIPs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WgAllowedRoute {
    pub peer_id: u32,
    pub network: Ipv4Addr,
    pub prefix: PrefixLenV4,
}

/// التمرين 16 (درس 20.5): ابحث في جدول `WireGuard AllowedIPs` عن `peer_id` صاحب أطول بادئة
/// (`Longest-Prefix Match`) تحتوي `dst_ip` باستخدام [`ipv4_prefix_contains`].
/// عند عدم وجود مطابقة أعد `None` (إسقاط صامت).
pub fn lookup_wireguard_peer(_routes: &[WgAllowedRoute], _dst_ip: Ipv4Addr) -> Option<u32> {
    let _ = ipv4_prefix_contains;
    todo!("نفّذ مطابقة أطول بادئة لجدول WireGuard AllowedIPs")
}

/// نوع النفق لحساب `MTU` الداخلي.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelKind {
    WireGuard,
    IpsecEspNatT,
    WarpMasque,
}

/// التمرين 17 (درس 20.5): احسب `MTU` الداخلي للنفق بصفر تخصيص:
/// - عبء التغليف: `WireGuard = 60`، `IpsecEspNatT = 78`، `WarpMasque = 84` بايتًا.
/// - إذا كان `outer_mtu < overhead + 68` أعد `Err(TlsTunnelDrillError::MtuTooSmall)`.
/// - وإلا أعد `Ok(outer_mtu - overhead)`.
pub fn compute_tunnel_inner_mtu(
    _outer_mtu: u16,
    _kind: TunnelKind,
) -> Result<u16, TlsTunnelDrillError> {
    todo!("احسب MTU الداخلي لنفق WireGuard أو IPsec NAT-T أو WARP/MASQUE")
}

#[cfg(test)]
#[path = "tls_pqc_tunnels_tests.rs"]
mod tests;
