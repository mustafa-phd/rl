//! وحدة الدرس 20.7: استدعاء الإجراء البعيد (`RPC`)، `XML-RPC` المحصّن، `gRPC`/`Protobuf`،
//! وبروتوكول النشر والاشتراك الخفيف (`MQTT`).

use thiserror::Error;
use ttl_store::{BoundedTtlStore, MonotonicWatermark, OverflowPolicy, TtlEntry};

const DEFAULT_MQTT_INFLIGHT_LIMIT: usize = 1_024;

pub mod xmlrpc;
pub use xmlrpc::{XmlRpcCall, XmlRpcValue, extract_tag_inner, parse_xmlrpc_bounded};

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
    #[error("clock timestamp or deadline overflowed u64::MAX")]
    ClockOverflow,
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

    /// هل يجوز إعادة المحاولة تلقائيًا عند خطأ عابر (`Unavailable`)؟
    pub fn is_safe_to_retry(&self, status: GrpcStatus, now_ms: u64) -> bool {
        status == GrpcStatus::Unavailable
            && self.idempotency_key.is_some()
            && self.remaining_budget_ms(now_ms).is_ok()
    }
}

/// يتحقق بصرامة من بنية مرشّح اشتراك `MQTT` بالكامل قبل أي مطابقة (يرفض بايت الصفر والبدلات المشوّهة).
fn validate_mqtt_filter(filter: &str) -> Result<(), RpcMqttError> {
    if filter.is_empty() || filter.as_bytes().contains(&0) {
        return Err(RpcMqttError::InvalidMqttTopic);
    }
    let mut iter = filter.split('/').peekable();
    while let Some(level) = iter.next() {
        if level == "#" {
            if iter.peek().is_some() {
                return Err(RpcMqttError::InvalidMqttTopic);
            }
        } else if level != "+" && (level.contains('#') || level.contains('+')) {
            return Err(RpcMqttError::InvalidMqttTopic);
        }
    }
    Ok(())
}

/// يتحقق من تطابق موضوع `MQTT` مع مرشّح اشتراك (`+` لمستوى واحد، `#` لعدة مستويات) بصفر تخصيص،
/// مع التحقق الكامل من صيغة المرشّح ورفض البايت الصفري وحماية `$SYS/` وفق `MQTT 5.0` §4.7.
pub fn mqtt_topic_matches(filter: &str, topic: &str) -> Result<bool, RpcMqttError> {
    validate_mqtt_filter(filter)?;
    if topic.is_empty()
        || topic.as_bytes().contains(&0)
        || topic.contains('+')
        || topic.contains('#')
    {
        return Err(RpcMqttError::InvalidMqttTopic);
    }
    if topic.starts_with('$') && (filter.starts_with('+') || filter.starts_with('#')) {
        return Ok(false);
    }

    let mut f_iter = filter.split('/');
    let mut t_iter = topic.split('/');

    loop {
        match (f_iter.next(), t_iter.next()) {
            (Some("#"), _) => return Ok(true),
            (Some("+"), Some(_)) => continue,
            (Some(f), Some(t)) => {
                if f != t {
                    return Ok(false);
                }
            }
            (None, None) => return Ok(true),
            (Some(_), None) | (None, Some(_)) => return Ok(false),
        }
    }
}

/// يتحقق ما إذا كان مرشّح الاشتراك `sub_filter` مجموعةً جزئيةً من مرشّح السياسة `acl_filter`.
fn mqtt_filter_is_subset(acl_filter: &str, sub_filter: &str) -> Result<bool, RpcMqttError> {
    validate_mqtt_filter(acl_filter)?;
    validate_mqtt_filter(sub_filter)?;
    if sub_filter.starts_with('$') && (acl_filter.starts_with('+') || acl_filter.starts_with('#')) {
        return Ok(false);
    }
    let mut a_iter = acl_filter.split('/');
    let mut s_iter = sub_filter.split('/');
    loop {
        match (a_iter.next(), s_iter.next()) {
            (Some("#"), _) => return Ok(true),
            (_, Some("#")) => return Ok(false),
            (Some("+"), Some(_)) => continue,
            (Some(a), Some(s)) => {
                if a != s {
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

/// متتبّع حالات `MQTT QoS 0/1/2` محدود السعة عبر `BoundedTtlStore` يرفض `packet_id == 0`
/// والتكرار قيد العبور ويفرض انتهاء `TTL` عبر `entry_live`.
#[derive(Debug, Clone)]
pub struct MqttQosTracker {
    inflight: BoundedTtlStore<u16, MqttQosStage>,
    clock: MonotonicWatermark,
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
            clock: MonotonicWatermark::new(),
        }
    }

    pub fn max_inflight(&self) -> usize {
        self.inflight.max_entries()
    }

    pub fn watermark(&self) -> Option<u64> {
        self.clock.current()
    }

    pub fn publish(&mut self, packet_id: u16, qos: MqttQos) -> Result<MqttQosStage, RpcMqttError> {
        let stage = match qos {
            MqttQos::AtMostOnce0 if packet_id != 0 => {
                return Err(RpcMqttError::InvalidQosTransition { packet_id });
            }
            MqttQos::AtMostOnce0 => return Ok(MqttQosStage::Delivered),
            MqttQos::AtLeastOnce1 => MqttQosStage::AwaitingPubAck,
            MqttQos::ExactlyOnce2 => MqttQosStage::AwaitingPubRec,
        };
        let watermark = self.clock.current().unwrap_or(0);
        self.inflight.prune_expired(watermark);
        if packet_id == 0 || self.inflight.get_live(&packet_id, watermark).is_some() {
            return Err(RpcMqttError::InvalidQosTransition { packet_id });
        }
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
        let staged = self.clock.stage(now_secs);
        let effective_now = staged.effective_now();
        let deadline = staged
            .try_deadline(ttl_secs)
            .map_err(|_| RpcMqttError::ClockOverflow)?;
        let stage = match qos {
            MqttQos::AtMostOnce0 if packet_id != 0 => {
                return Err(RpcMqttError::InvalidQosTransition { packet_id });
            }
            MqttQos::AtMostOnce0 => return Ok(MqttQosStage::Delivered),
            MqttQos::AtLeastOnce1 => MqttQosStage::AwaitingPubAck,
            MqttQos::ExactlyOnce2 => MqttQosStage::AwaitingPubRec,
        };
        if packet_id == 0 || self.inflight.get_live(&packet_id, effective_now).is_some() {
            return Err(RpcMqttError::InvalidQosTransition { packet_id });
        }
        let max_inflight = self.inflight.max_entries();
        let has_slot = max_inflight > 0
            && (self.inflight.len() < max_inflight
                || self
                    .inflight
                    .earliest_live_expiry()
                    .is_some_and(|exp| exp <= effective_now));
        if !has_slot {
            return Err(RpcMqttError::InflightLimitExceeded { max_inflight });
        }
        self.inflight
            .insert(packet_id, stage, deadline.as_unix(), effective_now)
            .map_err(|_| RpcMqttError::InflightLimitExceeded { max_inflight })?;
        let _ = staged.commit();
        Ok(stage)
    }

    pub fn prune_expired(&mut self, now_secs: u64) -> usize {
        let Ok(watermark) = self.clock.try_observe_with_horizon(now_secs, 1) else {
            return 0;
        };
        self.inflight.prune_expired(watermark)
    }

    fn prune_if_already_expired(&mut self, packet_id: u16) {
        if let Some(current_wm) = self.clock.current()
            && self.inflight.get_live(&packet_id, current_wm).is_none()
        {
            let _ = self.inflight.entry_live(packet_id, current_wm);
        }
    }

    pub fn on_puback(
        &mut self,
        packet_id: u16,
        now_secs: u64,
    ) -> Result<MqttQosStage, RpcMqttError> {
        if packet_id == 0 {
            return Err(RpcMqttError::InvalidQosTransition { packet_id });
        }
        let staged = self.clock.stage(now_secs);
        let effective_now = staged.effective_now();
        if self.inflight.get_live(&packet_id, effective_now) != Some(&MqttQosStage::AwaitingPubAck)
        {
            drop(staged);
            self.prune_if_already_expired(packet_id);
            return Err(RpcMqttError::InvalidQosTransition { packet_id });
        }
        staged
            .try_deadline(1)
            .map_err(|_| RpcMqttError::ClockOverflow)?;
        let watermark = staged.commit();
        if let TtlEntry::Occupied(entry) = self.inflight.entry_live(packet_id, watermark)
            && *entry.get() == MqttQosStage::AwaitingPubAck
        {
            let _ = entry.remove();
            return Ok(MqttQosStage::Delivered);
        }
        Err(RpcMqttError::InvalidQosTransition { packet_id })
    }

    pub fn on_pubrec(
        &mut self,
        packet_id: u16,
        now_secs: u64,
    ) -> Result<MqttQosStage, RpcMqttError> {
        if packet_id == 0 {
            return Err(RpcMqttError::InvalidQosTransition { packet_id });
        }
        let staged = self.clock.stage(now_secs);
        let effective_now = staged.effective_now();
        if self.inflight.get_live(&packet_id, effective_now) != Some(&MqttQosStage::AwaitingPubRec)
        {
            drop(staged);
            self.prune_if_already_expired(packet_id);
            return Err(RpcMqttError::InvalidQosTransition { packet_id });
        }
        staged
            .try_deadline(1)
            .map_err(|_| RpcMqttError::ClockOverflow)?;
        let watermark = staged.commit();
        if let TtlEntry::Occupied(mut entry) = self.inflight.entry_live(packet_id, watermark)
            && *entry.get() == MqttQosStage::AwaitingPubRec
        {
            *entry.get_mut() = MqttQosStage::AwaitingPubComp;
            return Ok(MqttQosStage::AwaitingPubComp);
        }
        Err(RpcMqttError::InvalidQosTransition { packet_id })
    }

    pub fn on_pubcomp(
        &mut self,
        packet_id: u16,
        now_secs: u64,
    ) -> Result<MqttQosStage, RpcMqttError> {
        if packet_id == 0 {
            return Err(RpcMqttError::InvalidQosTransition { packet_id });
        }
        let staged = self.clock.stage(now_secs);
        let effective_now = staged.effective_now();
        if self.inflight.get_live(&packet_id, effective_now) != Some(&MqttQosStage::AwaitingPubComp)
        {
            drop(staged);
            self.prune_if_already_expired(packet_id);
            return Err(RpcMqttError::InvalidQosTransition { packet_id });
        }
        staged
            .try_deadline(1)
            .map_err(|_| RpcMqttError::ClockOverflow)?;
        let watermark = staged.commit();
        if let TtlEntry::Occupied(entry) = self.inflight.entry_live(packet_id, watermark)
            && *entry.get() == MqttQosStage::AwaitingPubComp
        {
            let _ = entry.remove();
            return Ok(MqttQosStage::Delivered);
        }
        Err(RpcMqttError::InvalidQosTransition { packet_id })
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

/// يفحص صلاحية عميل `MQTT` للنشر أو الاشتراك على موضوع/مرشّح معيّن (رفض افتراضي)،
/// مع دعم احتواء مرشّحات الاشتراك (`Filter-Subset Containment`) عند `is_publish == false`.
pub fn authorize_mqtt_topic(
    rules: &[MqttAclRule],
    client_id: &str,
    topic: &str,
    is_publish: bool,
) -> Result<bool, RpcMqttError> {
    if is_publish {
        if topic.is_empty()
            || topic.as_bytes().contains(&0)
            || topic.contains('+')
            || topic.contains('#')
        {
            return Err(RpcMqttError::InvalidMqttTopic);
        }
    } else {
        validate_mqtt_filter(topic)?;
    }

    for rule in rules {
        if rule.client_id != client_id {
            continue;
        }
        let permitted = if is_publish {
            rule.can_publish
        } else {
            rule.can_subscribe
        };
        if !permitted {
            continue;
        }
        let allowed = if is_publish {
            mqtt_topic_matches(&rule.topic_filter, topic)?
        } else {
            mqtt_filter_is_subset(&rule.topic_filter, topic)?
        };
        if allowed {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mqtt_qos_tracker_never_resurrects_expired_packets_and_preserves_valid_transitions_on_rollback()
     {
        let mut tracker = MqttQosTracker::with_capacity(4);
        assert_eq!(
            tracker.publish_with_ttl(1, MqttQos::AtLeastOnce1, 100, 10),
            Ok(MqttQosStage::AwaitingPubAck)
        );
        // Invalid unknown packet_id must NOT advance watermark or expire packet 1.
        assert_eq!(
            tracker.on_puback(99, 115),
            Err(RpcMqttError::InvalidQosTransition { packet_id: 99 })
        );
        // QoS 0 with non-zero packet_id must be rejected without advancing watermark.
        assert_eq!(
            tracker.publish(7, MqttQos::AtMostOnce0),
            Err(RpcMqttError::InvalidQosTransition { packet_id: 7 })
        );
        assert_eq!(
            tracker.publish_with_ttl(7, MqttQos::AtMostOnce0, 120, 10),
            Err(RpcMqttError::InvalidQosTransition { packet_id: 7 })
        );
        // QoS 0 fire-and-forget at u64::MAX - 1 must NOT advance watermark or expire live packets.
        assert_eq!(
            tracker.publish_with_ttl(0, MqttQos::AtMostOnce0, u64::MAX - 1, 1),
            Ok(MqttQosStage::Delivered)
        );
        assert_eq!(tracker.watermark(), Some(100));
        assert_eq!(tracker.inflight_count(), 1);
        // Advance watermark legitimately to 115 via prune_expired.
        assert_eq!(tracker.prune_expired(115), 1);
        // Roll clock back to 105: packet 1 expired at 110 <= watermark 115 and must NOT resurrect.
        assert_eq!(
            tracker.on_puback(1, 105),
            Err(RpcMqttError::InvalidQosTransition { packet_id: 1 })
        );
        assert_eq!(tracker.inflight_count(), 0);

        // Publish QoS 2 packet under rolled-back clock 105 with ttl=10 -> deadline is 115 + 10 = 125.
        assert_eq!(
            tracker.publish_with_ttl(2, MqttQos::ExactlyOnce2, 105, 10),
            Ok(MqttQosStage::AwaitingPubRec)
        );
        assert_eq!(tracker.inflight_count(), 1);
        // Valid QoS 2 transitions succeed under rolled-back clock.
        assert_eq!(tracker.on_pubrec(2, 105), Ok(MqttQosStage::AwaitingPubComp));
        assert_eq!(tracker.on_pubcomp(2, 105), Ok(MqttQosStage::Delivered));
        assert_eq!(tracker.inflight_count(), 0);

        // Publish under rollback, verify deadline is watermark-based (125), not raw (115).
        assert_eq!(
            tracker.publish_with_ttl(3, MqttQos::AtLeastOnce1, 105, 10),
            Ok(MqttQosStage::AwaitingPubAck)
        );
        assert_eq!(tracker.prune_expired(120), 0);
        assert_eq!(tracker.inflight_count(), 1);
        assert_eq!(tracker.prune_expired(125), 1);
        assert_eq!(tracker.inflight_count(), 0);
    }
}
