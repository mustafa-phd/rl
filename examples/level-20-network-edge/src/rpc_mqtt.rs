//! وحدة الدرس 20.7: استدعاء الإجراء البعيد (`RPC`)، `XML-RPC` المحصّن، `gRPC`/`Protobuf`،
//! وبروتوكول النشر والاشتراك الخفيف (`MQTT`).
//!
//! تتضمن:
//! - محلّل `XML-RPC` مقيّد يرفض صراحةً `<!DOCTYPE` و`<!ENTITY` لصدّ هجمات `XXE` وتوسّع الكيانات (`Billion Laughs`).
//! - مُرمِّز ومفكّك `Protobuf` الثنائي (`VarInt` + `Tag` + `WireType`) ومظروف `gRPC` مع الموعد النهائي (`grpc-timeout`).
//! - مطابق موضوعات `MQTT` (`+` و`#`) مع حماية صارمة لفضاء `$SYS/`، ومتتبّع مستويات الضمان `QoS 0/1/2`،
//!   وفحص صلاحيات الموضوعات (`Topic ACL`).

use thiserror::Error;
use ttl_store::{BoundedTtlStore, OverflowPolicy};

const DEFAULT_MQTT_INFLIGHT_LIMIT: usize = 1_024;

/// أخطاء بروتوكولات `XML-RPC` و`gRPC`/`Protobuf` و`MQTT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RpcMqttError {
    #[error("XML-RPC payload exceeds maximum size ({max_bytes} bytes)")]
    XmlTooLarge { max_bytes: usize },
    #[error("XML-RPC rejected DTD or external entity declaration (XXE/Billion Laughs defense)")]
    XxeOrDtdForbidden,
    #[error("malformed XML-RPC document: {detail}")]
    MalformedXmlRpc { detail: &'static str },
    #[error("protobuf varint truncated or exceeds 10 bytes")]
    InvalidVarint,
    #[error("protobuf field truncated or unsupported wire type {wire_type}")]
    InvalidProtobufField { wire_type: u8 },
    #[error("gRPC deadline exceeded (deadline={deadline_ms}ms, now={now_ms}ms)")]
    GrpcDeadlineExceeded { deadline_ms: u64, now_ms: u64 },
    #[error("invalid MQTT topic or wildcard filter")]
    InvalidMqttTopic,
    #[error("MQTT QoS state transition invalid for packet {packet_id}")]
    InvalidQosTransition { packet_id: u16 },
    #[error("MQTT QoS inflight capacity ({max_inflight}) exceeded")]
    InflightLimitExceeded { max_inflight: usize },
}

/// قيمة معامل مدعومة في `XML-RPC`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlRpcValue {
    Int(i64),
    Bool(bool),
    String(String),
}

/// طلب `XML-RPC` محلَّل ومقيّد.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlRpcCall {
    pub method_name: String,
    pub params: Vec<XmlRpcValue>,
}

fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(n.len())
        .any(|w| w.eq_ignore_ascii_case(n))
}

/// يحلّل طلب `XML-RPC` ضمن حدّ حجم صارم ويرفض أي `<!DOCTYPE` أو `<!ENTITY` لمنع `XXE` و`Billion Laughs`.
pub fn parse_xmlrpc_bounded(xml: &str, max_bytes: usize) -> Result<XmlRpcCall, RpcMqttError> {
    if xml.len() > max_bytes {
        return Err(RpcMqttError::XmlTooLarge { max_bytes });
    }
    if contains_ascii_ignore_case(xml, "<!DOCTYPE")
        || contains_ascii_ignore_case(xml, "<!ENTITY")
        || contains_ascii_ignore_case(xml, "SYSTEM ")
    {
        return Err(RpcMqttError::XxeOrDtdForbidden);
    }

    let method_name = extract_tag_inner(xml, "methodName")
        .ok_or(RpcMqttError::MalformedXmlRpc {
            detail: "missing <methodName>",
        })?
        .trim()
        .to_string();
    if method_name.is_empty() {
        return Err(RpcMqttError::MalformedXmlRpc {
            detail: "empty <methodName>",
        });
    }

    let mut params = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<value>") {
        let after_start = &rest[start + "<value>".len()..];
        let Some(end) = after_start.find("</value>") else {
            return Err(RpcMqttError::MalformedXmlRpc {
                detail: "unclosed <value>",
            });
        };
        let chunk = &after_start[..end];
        params.push(parse_xmlrpc_value(chunk)?);
        rest = &after_start[end + "</value>".len()..];
    }

    Ok(XmlRpcCall {
        method_name,
        params,
    })
}

/// يستخرج المحتوى الداخلي بين وسمي `<tag>` و`</tag>` بصفر تخصيص على الكومة.
pub fn extract_tag_inner<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let mut search = 0usize;
    let start = loop {
        let lt = xml[search..].find('<')? + search;
        let after_lt = &xml[lt + 1..];
        if let Some(rest) = after_lt.strip_prefix(tag)
            && rest.starts_with('>')
        {
            break lt + 1 + tag.len() + 1;
        }
        search = lt + 1;
    };
    let mut close_search = start;
    let end = loop {
        let lt = xml[close_search..].find("</")? + close_search;
        let after_slash = &xml[lt + 2..];
        if let Some(rest) = after_slash.strip_prefix(tag)
            && rest.starts_with('>')
        {
            break lt;
        }
        close_search = lt + 2;
    };
    Some(&xml[start..end])
}

fn parse_xmlrpc_value(chunk: &str) -> Result<XmlRpcValue, RpcMqttError> {
    if let Some(raw) = extract_tag_inner(chunk, "int").or_else(|| extract_tag_inner(chunk, "i4")) {
        let parsed = raw
            .trim()
            .parse::<i64>()
            .map_err(|_| RpcMqttError::MalformedXmlRpc {
                detail: "invalid <int>",
            })?;
        return Ok(XmlRpcValue::Int(parsed));
    }
    if let Some(raw) = extract_tag_inner(chunk, "boolean") {
        return match raw.trim() {
            "1" => Ok(XmlRpcValue::Bool(true)),
            "0" => Ok(XmlRpcValue::Bool(false)),
            _ => Err(RpcMqttError::MalformedXmlRpc {
                detail: "invalid <boolean>",
            }),
        };
    }
    if let Some(raw) = extract_tag_inner(chunk, "string") {
        return Ok(XmlRpcValue::String(raw.to_string()));
    }
    Err(RpcMqttError::MalformedXmlRpc {
        detail: "unsupported value type",
    })
}

/// نوع السلك (`Wire Type`) في تنسيق `Protobuf` الثنائي.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoWireType {
    Varint = 0,
    LengthDelimited = 2,
}

/// حقل `Protobuf` محلَّل بصفر نسخ للشرائح الثنائية.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoField<'a> {
    Varint { field_number: u32, value: u64 },
    Bytes { field_number: u32, data: &'a [u8] },
}

/// يُرمِّز عددًا صحيحًا بتشفير `Protobuf Base-128 Varint`.
pub fn encode_proto_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// يفكّ ترميز `Protobuf Base-128 Varint` بصفر تخصيص مع حد أقصى 10 بايتات.
pub fn decode_proto_varint(bytes: &[u8]) -> Result<(u64, usize), RpcMqttError> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for (idx, &byte) in bytes.iter().take(10).enumerate() {
        let low = u64::from(byte & 0x7F);
        if shift == 63 && low > 1 {
            return Err(RpcMqttError::InvalidVarint);
        }
        value |= low << shift;
        if (byte & 0x80) == 0 {
            return Ok((value, idx + 1));
        }
        shift += 7;
    }
    Err(RpcMqttError::InvalidVarint)
}

/// يُرمِّز حقل `Protobuf` (رقم الحقل + نوع السلك + الحمولة).
pub fn encode_proto_field(field: ProtoField<'_>, out: &mut Vec<u8>) {
    match field {
        ProtoField::Varint {
            field_number,
            value,
        } => {
            let tag = (u64::from(field_number) << 3) | ProtoWireType::Varint as u64;
            encode_proto_varint(tag, out);
            encode_proto_varint(value, out);
        }
        ProtoField::Bytes { field_number, data } => {
            let tag = (u64::from(field_number) << 3) | ProtoWireType::LengthDelimited as u64;
            encode_proto_varint(tag, out);
            encode_proto_varint(data.len() as u64, out);
            out.extend_from_slice(data);
        }
    }
}

/// يفكّ ترميز حقل `Protobuf` واحد بصفر تخصيص ويُعيد الحقل وعدد البايتات المستهلَكة.
pub fn decode_proto_field(bytes: &[u8]) -> Result<(ProtoField<'_>, usize), RpcMqttError> {
    let (tag, tag_len) = decode_proto_varint(bytes)?;
    let wire_type = (tag & 0x07) as u8;
    let field_number = u32::try_from(tag >> 3).map_err(|_| RpcMqttError::InvalidVarint)?;
    if field_number == 0 {
        return Err(RpcMqttError::InvalidProtobufField { wire_type });
    }
    let rest = &bytes[tag_len..];
    match wire_type {
        0 => {
            let (value, val_len) = decode_proto_varint(rest)?;
            Ok((
                ProtoField::Varint {
                    field_number,
                    value,
                },
                tag_len + val_len,
            ))
        }
        2 => {
            let (len, len_bytes) = decode_proto_varint(rest)?;
            let len_usize = usize::try_from(len)
                .map_err(|_| RpcMqttError::InvalidProtobufField { wire_type })?;
            let data_start = tag_len + len_bytes;
            let data_end = data_start
                .checked_add(len_usize)
                .ok_or(RpcMqttError::InvalidProtobufField { wire_type })?;
            if data_end > bytes.len() {
                return Err(RpcMqttError::InvalidProtobufField { wire_type });
            }
            Ok((
                ProtoField::Bytes {
                    field_number,
                    data: &bytes[data_start..data_end],
                },
                data_end,
            ))
        }
        other => Err(RpcMqttError::InvalidProtobufField { wire_type: other }),
    }
}

/// رموز حالة `gRPC` القياسية.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcStatus {
    Ok = 0,
    InvalidArgument = 3,
    DeadlineExceeded = 4,
    PermissionDenied = 7,
    Unavailable = 14,
}

/// مظروف طلب `gRPC` مع نشر الموعد النهائي (`grpc-timeout`) ومفتاح عدم التكرار.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcEnvelope {
    pub service_method: String,
    pub deadline_ms: u64,
    pub idempotency_key: Option<String>,
    pub payload: Vec<u8>,
}

impl GrpcEnvelope {
    /// يتحقق من الموعد النهائي ويحسب الميزانية المتبقية لنشرها للخدمات الخلفية.
    pub fn remaining_budget_ms(&self, now_ms: u64) -> Result<u64, RpcMqttError> {
        if now_ms >= self.deadline_ms {
            return Err(RpcMqttError::GrpcDeadlineExceeded {
                deadline_ms: self.deadline_ms,
                now_ms,
            });
        }
        Ok(self.deadline_ms - now_ms)
    }

    /// هل يجوز إعادة المحاولة تلقائيًا عند خطأ عابر (`Unavailable`)؟ فقط إذا كان الطلب غير مُغيِّر للحالة أو يملك مفتاح عدم تكرار.
    pub fn is_safe_to_retry(&self, status: GrpcStatus, now_ms: u64) -> bool {
        status == GrpcStatus::Unavailable
            && self.idempotency_key.is_some()
            && self.remaining_budget_ms(now_ms).is_ok()
    }
}

/// يتحقق من تطابق موضوع `MQTT` مع مرشّح اشتراك (`+` لمستوى واحد، `#` لعدة مستويات) بصفر تخصيص،
/// مع منع تطابق البادئة `$SYS/` مع مرشّح يبدأ بـ `+` أو `#` وفق مواصفة `MQTT 5.0` §4.7.2.
pub fn mqtt_topic_matches(filter: &str, topic: &str) -> Result<bool, RpcMqttError> {
    if filter.is_empty() || topic.is_empty() || topic.contains('+') || topic.contains('#') {
        return Err(RpcMqttError::InvalidMqttTopic);
    }
    if topic.starts_with('$') && (filter.starts_with('+') || filter.starts_with('#')) {
        return Ok(false);
    }

    let mut f_iter = filter.split('/');
    let mut t_iter = topic.split('/');

    loop {
        match (f_iter.next(), t_iter.next()) {
            (Some("#"), _) => {
                if f_iter.next().is_some() {
                    return Err(RpcMqttError::InvalidMqttTopic);
                }
                return Ok(true);
            }
            (Some("+"), Some(_)) => continue,
            (Some(f), Some(t)) => {
                if f.contains('#') || f.contains('+') {
                    return Err(RpcMqttError::InvalidMqttTopic);
                }
                if f != t {
                    return Ok(false);
                }
            }
            (None, None) => return Ok(true),
            (Some(_), None) | (None, Some(_)) => return Ok(false),
        }
    }
}

/// مستويات ضمان التسليم في `MQTT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MqttQos {
    AtMostOnce0,
    AtLeastOnce1,
    ExactlyOnce2,
}

/// مرحلة مصافحة `MQTT QoS` لرسالة قيد العبور.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MqttQosStage {
    Delivered,
    AwaitingPubAck,
    AwaitingPubRec,
    AwaitingPubComp,
}

/// متتبّع حالات `MQTT QoS 0/1/2` محدود السعة عبر `BoundedTtlStore` على جانب الناشر.
#[derive(Debug, Clone)]
pub struct MqttQosTracker {
    inflight: BoundedTtlStore<u16, MqttQosStage>,
}

impl Default for MqttQosTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl MqttQosTracker {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MQTT_INFLIGHT_LIMIT)
    }

    pub fn with_capacity(max_inflight: usize) -> Self {
        Self {
            inflight: BoundedTtlStore::new(max_inflight, OverflowPolicy::RejectOnFull),
        }
    }

    pub fn max_inflight(&self) -> usize {
        self.inflight.max_entries()
    }

    pub fn publish(&mut self, packet_id: u16, qos: MqttQos) -> Result<MqttQosStage, RpcMqttError> {
        let stage = match qos {
            MqttQos::AtMostOnce0 => return Ok(MqttQosStage::Delivered),
            MqttQos::AtLeastOnce1 => MqttQosStage::AwaitingPubAck,
            MqttQos::ExactlyOnce2 => MqttQosStage::AwaitingPubRec,
        };
        self.inflight
            .insert_permanent(packet_id, stage)
            .map(|_| stage)
            .map_err(|_| RpcMqttError::InflightLimitExceeded {
                max_inflight: self.inflight.max_entries(),
            })
    }

    pub fn publish_with_ttl(
        &mut self,
        packet_id: u16,
        qos: MqttQos,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<MqttQosStage, RpcMqttError> {
        let stage = match qos {
            MqttQos::AtMostOnce0 => return Ok(MqttQosStage::Delivered),
            MqttQos::AtLeastOnce1 => MqttQosStage::AwaitingPubAck,
            MqttQos::ExactlyOnce2 => MqttQosStage::AwaitingPubRec,
        };
        self.inflight
            .insert(
                packet_id,
                stage,
                now_secs.saturating_add(ttl_secs.max(1)),
                now_secs,
            )
            .map(|_| stage)
            .map_err(|_| RpcMqttError::InflightLimitExceeded {
                max_inflight: self.inflight.max_entries(),
            })
    }

    pub fn prune_expired(&mut self, now_secs: u64) -> usize {
        self.inflight.prune_expired(now_secs)
    }

    pub fn on_puback(&mut self, packet_id: u16) -> Result<MqttQosStage, RpcMqttError> {
        if self.inflight.get(&packet_id) == Some(&MqttQosStage::AwaitingPubAck) {
            self.inflight.remove(&packet_id);
            Ok(MqttQosStage::Delivered)
        } else {
            Err(RpcMqttError::InvalidQosTransition { packet_id })
        }
    }

    pub fn on_pubrec(&mut self, packet_id: u16) -> Result<MqttQosStage, RpcMqttError> {
        if let Some(stage) = self.inflight.get_mut(&packet_id)
            && *stage == MqttQosStage::AwaitingPubRec
        {
            *stage = MqttQosStage::AwaitingPubComp;
            Ok(MqttQosStage::AwaitingPubComp)
        } else {
            Err(RpcMqttError::InvalidQosTransition { packet_id })
        }
    }

    pub fn on_pubcomp(&mut self, packet_id: u16) -> Result<MqttQosStage, RpcMqttError> {
        if self.inflight.get(&packet_id) == Some(&MqttQosStage::AwaitingPubComp) {
            self.inflight.remove(&packet_id);
            Ok(MqttQosStage::Delivered)
        } else {
            Err(RpcMqttError::InvalidQosTransition { packet_id })
        }
    }

    pub fn inflight_count(&self) -> usize {
        self.inflight.len()
    }
}

/// صلاحية وصول لموضوع `MQTT` (`ACL`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttAclRule {
    pub client_id: String,
    pub topic_filter: String,
    pub can_publish: bool,
    pub can_subscribe: bool,
}

/// يفحص صلاحية عميل `MQTT` للنشر أو الاشتراك على موضوع معيّن (رفض افتراضي).
pub fn authorize_mqtt_topic(
    rules: &[MqttAclRule],
    client_id: &str,
    topic: &str,
    is_publish: bool,
) -> Result<bool, RpcMqttError> {
    for rule in rules {
        if rule.client_id != client_id {
            continue;
        }
        let permitted = if is_publish {
            rule.can_publish
        } else {
            rule.can_subscribe
        };
        if permitted && mqtt_topic_matches(&rule.topic_filter, topic)? {
            return Ok(true);
        }
    }
    Ok(false)
}
