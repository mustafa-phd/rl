//! تمارين الدرس 20.7: صدّ `XXE` في `XML-RPC`، فكّ `Protobuf VarInt`، ومطابقة موضوعات `MQTT`.

/// أخطاء تمارين `XML-RPC` و`gRPC`/`Protobuf` و`MQTT`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcMqttDrillError {
    /// تم اكتشاف `<!DOCTYPE` أو `<!ENTITY` (تهديد `XXE` أو `Billion Laughs`).
    XxeForbidden,
    /// تجاوزت حمولة `XML` الحدّ الأقصى المسموح.
    PayloadTooLarge,
    /// ترميز `Protobuf VarInt` مبتور أو يتجاوز 10 بايتات.
    InvalidVarint,
    /// موضوع `MQTT` أو مرشّح الاشتراك غير صالح.
    InvalidMqttTopic,
}

impl core::fmt::Display for RpcMqttDrillError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::XxeForbidden => f.write_str("XML DTD or entity declaration is forbidden"),
            Self::PayloadTooLarge => f.write_str("XML-RPC payload exceeds size limit"),
            Self::InvalidVarint => f.write_str("invalid protobuf base-128 varint"),
            Self::InvalidMqttTopic => f.write_str("invalid MQTT topic or wildcard filter"),
        }
    }
}

impl core::error::Error for RpcMqttDrillError {}

/// التمرين 21 (درس 20.7): افحص حمولة `XML-RPC` قبل التحليل:
/// - إذا كان `xml.len() > max_bytes` أعد `Err(RpcMqttDrillError::PayloadTooLarge)`.
/// - إذا احتوت على `<!DOCTYPE` أو `<!ENTITY` (بأي حالة أحرف) أعد `Err(RpcMqttDrillError::XxeForbidden)`.
/// - وإلا أعد `Ok(())`.
pub fn validate_xmlrpc_no_xxe(_xml: &str, _max_bytes: usize) -> Result<(), RpcMqttDrillError> {
    todo!("ارفض <!DOCTYPE و<!ENTITY والرسائل الضخمة لحماية XML-RPC من XXE")
}

/// التمرين 22 (درس 20.7): فكّ ترميز `Protobuf Base-128 VarInt` بصفر تخصيص:
/// - يقرأ حتى 10 بايتات كحد أقصى؛ البت الأعلى `0x80` يعني استمرار البايتات، والـ 7 بتات الدنيا هي البيانات.
/// - يُعيد `Ok((value, bytes_consumed))` أو `Err(RpcMqttDrillError::InvalidVarint)`.
pub fn decode_proto_varint(_bytes: &[u8]) -> Result<(u64, usize), RpcMqttDrillError> {
    todo!("فكّ ترميز Protobuf Base-128 VarInt بصفر تخصيص")
}

/// التمرين 23 (درس 20.7): طابق موضوع `MQTT` مع مرشّح اشتراك (`+` و`#`) بصفر تخصيص:
/// - ارفض بـ `InvalidMqttTopic` إذا كان `filter` أو `topic` فارغًا، أو احتوى `topic` على `+` أو `#`،
///   أو لم يأتِ `#` في آخر مستوى من `filter`.
/// - لا تسمح لمرشّح يبدأ بـ `+` أو `#` بمطابقة موضوع يبدأ بـ `$` (مثل `$SYS/...`).
pub fn mqtt_topic_matches(_filter: &str, _topic: &str) -> Result<bool, RpcMqttDrillError> {
    todo!("نفّذ مطابقة موضوعات MQTT مع حماية $SYS وفق MQTT 5.0")
}

#[cfg(test)]
#[path = "rpc_mqtt_tests.rs"]
mod tests;
