//! تمارين الدرس 20.3: بروتوكولات النقل (`TCP` و`UDP` و`QUIC` — RFC 9000).

use ttl_store::MonotonicReplayStore;

/// أخطاء طبقة النقل المغلقة على الفشل.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportDrillError {
    /// عدد صحيح متغير الطول (`QUIC VarInt`) مقطوع أو غير صالح.
    InvalidVarInt,
    /// تجاوز رد `UDP` حد التضخيم المسموح قبل التحقق من عنوان النظير.
    AmplificationBlocked,
    /// تجاوز رد `UDP` الحد الآمن لـ `MTU` دون تجزئة.
    MtuExceeded,
    /// رُفض طلب `0-RTT` لكونه غير متكافئ (`!is_idempotent`) أو معاد تشغيله.
    ZeroRttRejected,
}

impl core::fmt::Display for TransportDrillError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidVarInt => f.write_str("invalid or truncated QUIC VarInt"),
            Self::AmplificationBlocked => f.write_str("UDP amplification limit exceeded"),
            Self::MtuExceeded => f.write_str("UDP payload exceeds safe non-fragmenting MTU"),
            Self::ZeroRttRejected => f.write_str("QUIC 0-RTT request rejected"),
        }
    }
}

impl core::error::Error for TransportDrillError {}

/// التمرين 9 (درس 20.3): فك ترميز عدد صحيح متغير الطول وفق `QUIC` (`RFC 9000` §16) بدون تخصيص:
/// - البتّان العلويان في البايت الأول يحدّدان الطول: `00 => 1`، `01 => 2`، `10 => 4`، `11 => 8` بايتات.
/// - إذا كانت `buf` فارغة أو أقصر من الطول المطلوب أعد `Err(TransportDrillError::InvalidVarInt)`.
/// - أعد `Ok((القيمة, الطول_بالبايتات))`.
pub fn parse_quic_varint(_buf: &[u8]) -> Result<(u64, usize), TransportDrillError> {
    todo!("فك ترميز QUIC VarInt من 1 أو 2 أو 4 أو 8 بايتات بدون تخصيص")
}

/// التمرين 10 (درس 20.3): افحص رد `UDP` ضد التجزئة وتضخيم حجب الخدمة (`RFC 9000` §8.1):
/// - إذا كان `response_bytes > max_mtu_payload` أعد `Err(TransportDrillError::MtuExceeded)`.
/// - إذا لم يُتحقق من عنوان النظير (`!address_validated`) وكان
///   `response_bytes > request_bytes.saturating_mul(max_factor)` أعد `Err(TransportDrillError::AmplificationBlocked)`.
/// - وإلا أعد `Ok(())`.
pub fn check_udp_amplification(
    _request_bytes: usize,
    _response_bytes: usize,
    _max_mtu_payload: usize,
    _max_factor: usize,
    _address_validated: bool,
) -> Result<(), TransportDrillError> {
    todo!("تحقق من سقف MTU وسقف تضخيم UDP قبل التحقق من عنوان النظير")
}

/// التمرين 11 (درس 20.3): قرّر قبول طلب `QUIC 0-RTT` عبر مخزن منع إعادة التشغيل محدود السعة:
/// - ارفض فورًا بـ `Err(TransportDrillError::ZeroRttRejected)` إذا كان `!is_idempotent`
///   أو إذا كان `nonce` مسجّلًا مسبقًا أو امتلأت سعة `seen_nonces`.
/// - إذا قُبل، سجّل `nonce` عبر `seen_nonces.check_and_record_permanent(&nonce)` وأعد `Ok(())`.
pub fn admit_quic_zero_rtt(
    _is_idempotent: bool,
    _nonce: u64,
    _seen_nonces: &mut MonotonicReplayStore<u64>,
) -> Result<(), TransportDrillError> {
    todo!("احرس طلبات QUIC 0-RTT برفض غير المتكافئ والمعاد تشغيله وامتلاء السعة")
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
