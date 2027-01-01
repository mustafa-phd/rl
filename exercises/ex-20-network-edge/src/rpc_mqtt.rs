//! تمارين الدرس 20.7: صدّ `XXE` في `XML-RPC`، فكّ `Protobuf VarInt`، ومطابقة موضوعات `MQTT`.

/// أخطاء تمارين `XML-RPC` و`gRPC`/`Protobuf` و`MQTT`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcMqttError {
    /// تم اكتشاف `<!DOCTYPE` أو `<!ENTITY` أو تعليق أو تعليمة معالجة أو مرجع كيان أو بايت صفري.
    XxeForbidden,
    /// تجاوزت حمولة `XML` الحدّ الأقصى المسموح.
    PayloadTooLarge,
    /// ترميز `Protobuf VarInt` مبتور أو يتجاوز 10 بايتات.
    InvalidVarint,
    /// موضوع `MQTT` أو مرشّح الاشتراك غير صالح.
    InvalidMqttTopic,
}

impl core::fmt::Display for RpcMqttError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::XxeForbidden => f.write_str("XML DTD or entity declaration is forbidden"),
            Self::PayloadTooLarge => f.write_str("XML-RPC payload exceeds size limit"),
            Self::InvalidVarint => f.write_str("invalid protobuf base-128 varint"),
            Self::InvalidMqttTopic => f.write_str("invalid MQTT topic or wildcard filter"),
        }
    }
}

impl core::error::Error for RpcMqttError {}

/// التمرين 21 (درس 20.7): افحص حمولة `XML-RPC` قبل التحليل:
/// - افحص الحجم أولًا: إذا كان `xml.len() > max_bytes`
///   أعد `Err(RpcMqttError::PayloadTooLarge)` حتى لو احتوت الحمولة على `<!DOCTYPE`.
/// - إذا احتوت على `<!DOCTYPE` أو `<!ENTITY` (بأي حالة أحرف، مثل `<!DoCtYpE`) أو تعليقات `<!--`
///   أو تعليمات معالجة `<?` أو مراجع كيانات مخصّصة `&...;` أو بايت صفري `\0`
///   أعد `Err(RpcMqttError::XxeForbidden)`.
/// - وإلا أعد `Ok(())`.
pub fn validate_xmlrpc_no_xxe(_xml: &str, _max_bytes: usize) -> Result<(), RpcMqttError> {
    todo!(
        "ارفض <!DOCTYPE و<!ENTITY والتعليقات وتعليمات المعالجة والكيانات والبايت الصفري والرسائل الضخمة"
    )
}

/// التمرين 22 (درس 20.7): فكّ ترميز `Protobuf Base-128 VarInt` بصفر تخصيص:
/// - يقرأ حتى 10 بايتات كحد أقصى؛ البت الأعلى `0x80` يعني استمرار البايتات،
///   والـ 7 بتات الدنيا هي البيانات.
/// - يتوقف عند أول بايت بلا بت الاستمرار ويعيد `Ok((value, bytes_consumed))`
///   (متجاهلًا البايتات اللاحقة) أو `Err(RpcMqttError::InvalidVarint)`.
pub fn decode_proto_varint(_bytes: &[u8]) -> Result<(u64, usize), RpcMqttError> {
    todo!("فكّ ترميز Protobuf Base-128 VarInt بصفر تخصيص")
}

/// التمرين 23 (درس 20.7): طابق موضوع `MQTT` مع مرشّح اشتراك (`+` و`#`) وفق `MQTT 5.0`:
/// - ارفض بـ `InvalidMqttTopic` إذا كان `filter` أو `topic` فارغًا أو احتوى `\0`،
///   أو احتوى `topic` على `+` أو `#`، أو خلط مستوى في `filter` بين `+`/`#` ومحارف أخرى
///   (مثل `a+b` أو `a#`)، أو لم يأتِ `#` في آخر مستوى من `filter`.
/// - يطابق `#` مستوى الأب نفسه أيضًا (مثل `sensors/#` مع `sensors`)،
///   ويطابق `#` المنفرد أي موضوع لا يبدأ بـ `$`.
/// - لا تسمح لمرشّح يبدأ بـ `+` أو `#` بمطابقة موضوع يبدأ بـ `$` (مثل `$SYS/...`).
pub fn mqtt_topic_matches(_filter: &str, _topic: &str) -> Result<bool, RpcMqttError> {
    todo!("نفّذ مطابقة موضوعات MQTT مع حماية $SYS وفق MQTT 5.0")
}

#[cfg(test)]
#[path = "rpc_mqtt_tests.rs"]
mod tests;
