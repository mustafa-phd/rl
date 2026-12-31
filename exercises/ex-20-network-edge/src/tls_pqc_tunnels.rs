//! تمارين الدرس 20.5: حارس خفض `TLS 1.3`، توجيه `WireGuard Cryptokey`، وحاسبة `MTU` للأنفاق.

use crate::ip_link::{PrefixLenV4, ipv4_prefix_contains};
use core::marker::PhantomData;
use core::net::Ipv4Addr;
use secret_primitives::constant_time_eq;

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

/// إصدار `TLS` المتفاوض عليه أثناء المصافحة (يمنع خلط الإصدارات عبر `bool` خام).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersion {
    /// `TLS 1.1` أو أقدم.
    Tls11OrOlder,
    /// `TLS 1.2`.
    Tls12,
    /// `TLS 1.3`.
    Tls13,
}

mod sealed {
    pub trait Sealed {}
}

/// سمة حالة مختومة (`Sealed Trait`) لمصافحة `TLS` تمنع تزوير شاهد فحص خفض الإصدار وقت الترجمة.
///
/// ```compile_fail,E0277
/// use ex_20_network_edge::tls_pqc_tunnels::TlsHandshakeState;
///
/// struct ForgedTlsState;
/// // ❌ لا يُترجم: السمة TlsHandshakeState مختومة ولا يمكن تطبيقها خارج الحزمة
/// impl TlsHandshakeState for ForgedTlsState {}
/// ```
pub trait TlsHandshakeState: sealed::Sealed {}

/// حالة مصافحة `TLS` قبل فحص حراس خفض الإصدار في `ServerHello.random`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnverifiedHandshake(());

/// حالة مصافحة `TLS` بعد إثبات خلوّها من حراس خفض الإصدار بزمن ثابت.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DowngradeCheckedHandshake(());

impl sealed::Sealed for UnverifiedHandshake {}
impl sealed::Sealed for DowngradeCheckedHandshake {}
impl TlsHandshakeState for UnverifiedHandshake {}
impl TlsHandshakeState for DowngradeCheckedHandshake {}

/// شاهد مصافحة `TLS` محمي بحالة نوعية مختومة (`!Copy` و`!Clone` وحقول خاصة).
///
/// ```compile_fail,E0451
/// use core::marker::PhantomData;
/// use ex_20_network_edge::tls_pqc_tunnels::{
///     DowngradeCheckedHandshake, TlsHandshakeWitness, TlsVersion,
/// };
///
/// // ❌ لا يُترجم: حقول TlsHandshakeWitness خاصة ولا يمكن تزوير شاهد مصافحة موثّق
/// let _forged: TlsHandshakeWitness<DowngradeCheckedHandshake> = TlsHandshakeWitness {
///     negotiated: TlsVersion::Tls13,
///     _state: PhantomData,
/// };
/// ```
///
/// ```compile_fail,E0599
/// use ex_20_network_edge::tls_pqc_tunnels::{TlsHandshakeWitness, TlsVersion};
///
/// let unverified = TlsHandshakeWitness::from_unverified(TlsVersion::Tls12);
/// // ❌ لا يُترجم: لا يمكن استدعاء negotiated_version قبل اجتياز check_tls13_downgrade_sentinel
/// let _ = unverified.negotiated_version();
/// ```
///
/// ```compile_fail,E0382
/// use ex_20_network_edge::tls_pqc_tunnels::{TlsVersion, check_tls13_downgrade_sentinel};
///
/// let witness = check_tls13_downgrade_sentinel(TlsVersion::Tls13, &[0x11u8; 32]).unwrap();
/// let _first = witness.establish_once(|ver| ver);
/// // ❌ لا يُترجم (E0382): شاهد المصافحة أُحادي الاستهلاك وقد نُقلت ملكيته بالفعل
/// let _second = witness.establish_once(|ver| ver);
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct TlsHandshakeWitness<S: TlsHandshakeState> {
    negotiated: TlsVersion,
    _state: PhantomData<fn() -> S>,
}

impl TlsHandshakeWitness<UnverifiedHandshake> {
    /// يُنشئ شاهدًا غير مفحوص قبل التحقق من حراس خفض الإصدار.
    pub const fn from_unverified(negotiated: TlsVersion) -> Self {
        Self {
            negotiated,
            _state: PhantomData,
        }
    }
}

impl TlsHandshakeWitness<DowngradeCheckedHandshake> {
    /// يعيد إصدار `TLS` المتفاوض عليه بعد إثبات خلوّ المصافحة من خفض الإصدار.
    pub const fn negotiated_version(&self) -> TlsVersion {
        self.negotiated
    }

    /// يستهلك شاهد المصافحة بالقيمة لتثبيت الجلسة مرة واحدة فقط (`!Copy` و`!Clone`).
    pub fn establish_once<T>(self, action: impl FnOnce(TlsVersion) -> T) -> T {
        action(self.negotiated)
    }
}

/// التمرين 15 (درس 20.5): افحص آخر 8 بايتات من `server_random` بزمن ثابت عند التفاوض على إصدار أقدم من `TLS 1.3`:
/// - إذا كان `negotiated == TlsVersion::Tls13` أعد شاهدًا مختومًا
///   `Ok(TlsHandshakeWitness<DowngradeCheckedHandshake>)`.
/// - وإلا قارن `server_random[24..32]` مع `TLS12_SENTINEL` ومع `TLS11_SENTINEL` باستخدام
///   [`secret_primitives::constant_time_eq`] (وليس `==` قصير الدائرة).
/// - إذا تطابق أي حارس أعد `Err(TlsTunnelDrillError::DowngradeDetected)`؛ وإلا أعد الشاهد المختوم.
///
/// ```compile_fail,E0308
/// use ex_20_network_edge::tls_pqc_tunnels::check_tls13_downgrade_sentinel;
///
/// // ❌ لا يُترجم (E0308): تمرير bool خام بدل TlsVersion محظور وقت التصريف
/// let _ = check_tls13_downgrade_sentinel(false, &[0x11u8; 32]);
/// ```
pub fn check_tls13_downgrade_sentinel(
    _negotiated: TlsVersion,
    _server_random: &[u8; 32],
) -> Result<TlsHandshakeWitness<DowngradeCheckedHandshake>, TlsTunnelDrillError> {
    let _ = constant_time_eq;
    todo!("افحص حارس خفض إصدار TLS 1.3 بزمن ثابت عبر constant_time_eq وأعد شاهدًا مختومًا")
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
