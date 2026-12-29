//! وحدة الدرس 20.6: الجدار الناري ذو الحالة (`Stateful Firewall`)، جدار تطبيقات الويب (`WAF`)،
//! وبوابة الثقة الصفرية (`Zero-Trust Access` و`Secure Web Gateway`).

use crate::ip_link::{FiveTuple, Ipv4Cidr, TransportProto};
use thiserror::Error;
use token_primitives::hex_digit_value;
use ttl_store::{BoundedTtlStore, FutureDeadline, MonotonicWatermark, OverflowPolicy, TtlEntry};

const DEFAULT_CONNTRACK_CAPACITY: usize = 4_096;
const DEFAULT_CLOSING_LINGER_SECS: u64 = 5;

/// سبب رفض تفويض الثقة الصفرية (نسخي بصفر تخصيص).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessDenyReason {
    AudienceMismatch,
    RoleNotAllowed,
}

/// أخطاء الجدار الناري وجدار تطبيقات الويب وبوابة الثقة الصفرية (صفرية التخصيص قبل المصادقة).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ZeroTrustError {
    #[error("WAF payload exceeds maximum inspection budget ({max_bytes} bytes)")]
    PayloadTooLarge { max_bytes: usize },
    #[error("WAF rejected malformed or null-byte percent encoding")]
    MalformedEncoding,
    #[error("access assertion not yet valid until {nbf} (now={now})")]
    AssertionNotYetValid { nbf: u64, now: u64 },
    #[error("access assertion expired at {expires_at} (now={now})")]
    AssertionExpired { expires_at: u64, now: u64 },
    #[error("access assertion jti replay detected or replay cache full")]
    AssertionReplayed,
    #[error("access assertion HMAC verification failed")]
    InvalidAssertionSignature,
    #[error("device posture check failed: {reason}")]
    UnhealthyDevice { reason: &'static str },
    #[error("access denied ({reason:?})")]
    AccessDenied { reason: AccessDenyReason },
}

/// اتجاه حركة الشبكة عبر الجدار الناري.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficDirection {
    Ingress,
    Egress,
}

/// إجراء قاعدة الجدار الناري.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallAction {
    Allow,
    Deny,
}

/// قاعدة جدار ناري مقيّدة بالاتجاه والبادئة والمنفذ والبروتوكول.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirewallRule {
    pub direction: TrafficDirection,
    pub proto: TransportProto,
    pub dst_cidr: Ipv4Cidr,
    pub dst_port: u16,
    pub action: FirewallAction,
}

/// حالة الاتصال في جدول `Conntrack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConntrackState {
    SynSent,
    SynReceived,
    Established,
    Closing,
    Closed,
}

mod tcp_fsm;
use tcp_fsm::{FlowDirection, TcpFlags, TtlUpdate, transition_tcp_state};

/// مدخل اتصال متتبَّع في جدول `Conntrack` يتتبع الحالة واتجاه المبادر.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConntrackEntry {
    pub state: ConntrackState,
    pub initiator_direction: TrafficDirection,
}

/// حزمة مبسّطة لتقييم الجدار الناري ذي الحالة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketMeta {
    pub direction: TrafficDirection,
    pub tuple: FiveTuple,
    pub tcp_syn: bool,
    pub tcp_ack: bool,
    pub tcp_fin_or_rst: bool,
}

/// جدار ناري ذو حالة مع رفض افتراضي وجدول `Conntrack` محدود السعة بفحص أحادي (`entry_live`).
#[derive(Debug, Clone)]
pub struct StatefulFirewall {
    rules: Vec<FirewallRule>,
    conntrack: BoundedTtlStore<FiveTuple, ConntrackEntry>,
    idle_ttl_secs: u64,
    linger_ttl_secs: u64,
    clock: MonotonicWatermark,
}

impl StatefulFirewall {
    pub fn new(rules: Vec<FirewallRule>, idle_ttl_secs: u64) -> Self {
        Self::with_capacity(
            rules,
            idle_ttl_secs,
            DEFAULT_CONNTRACK_CAPACITY,
            OverflowPolicy::RejectOnFull,
        )
    }

    pub fn with_capacity(
        rules: Vec<FirewallRule>,
        idle_ttl_secs: u64,
        max_connections: usize,
        policy: OverflowPolicy,
    ) -> Self {
        let idle = idle_ttl_secs.max(1);
        Self {
            rules,
            conntrack: BoundedTtlStore::new(max_connections, policy),
            idle_ttl_secs: idle,
            linger_ttl_secs: DEFAULT_CLOSING_LINGER_SECS.min(idle),
            clock: MonotonicWatermark::new(),
        }
    }

    fn apply_existing_flow(
        idle_ttl_secs: u64,
        linger_ttl_secs: u64,
        entry_meta: &mut ConntrackEntry,
        pkt: PacketMeta,
        dir: FlowDirection,
        now: u64,
    ) -> Option<Option<u64>> {
        let expected_match = match dir {
            FlowDirection::InitiatorToResponder => pkt.direction == entry_meta.initiator_direction,
            FlowDirection::ResponderToInitiator => pkt.direction != entry_meta.initiator_direction,
        };
        if !expected_match {
            return None;
        }
        if pkt.tuple.proto == TransportProto::Tcp {
            let flags = TcpFlags::classify(pkt)?;
            let tr = transition_tcp_state(entry_meta.state, dir, flags)?;
            entry_meta.state = tr.next_state;
            let next_expiry = match tr.ttl {
                TtlUpdate::Idle => Some(FutureDeadline::after(now, idle_ttl_secs)?.as_unix()),
                TtlUpdate::Linger => Some(FutureDeadline::after(now, linger_ttl_secs)?.as_unix()),
                TtlUpdate::Keep => None,
            };
            return Some(next_expiry);
        }
        Some(Some(FutureDeadline::after(now, idle_ttl_secs)?.as_unix()))
    }

    /// يقيّم حزمة وفق جدول `Conntrack` بفحص أحادي (`entry_live`) وصفر تخصيص على المسار الساخن،
    /// مع فرض مصافحة `TCP` الثلاثية الصارمة (`SynSent -> SynReceived -> Established`)
    /// وعدم تمديد مهلة `Closing` والانتقال إلى `Closed` المغلقة على الفشل.
    pub fn evaluate(&mut self, pkt: PacketMeta, now: u64) -> FirewallAction {
        let effective_now = self.clock.effective_now(now);
        let Some(idle_deadline) = FutureDeadline::after(effective_now, self.idle_ttl_secs) else {
            return FirewallAction::Deny;
        };
        if FutureDeadline::after(effective_now, self.linger_ttl_secs).is_none() {
            return FirewallAction::Deny;
        }
        let now = self.clock.observe(effective_now);
        if pkt.tuple.proto == TransportProto::Tcp && TcpFlags::classify(pkt).is_none() {
            return FirewallAction::Deny;
        }

        let idle_ttl = self.idle_ttl_secs;
        let linger_ttl = self.linger_ttl_secs;
        let rev = reverse_tuple(pkt.tuple);
        if let TtlEntry::Occupied(mut entry) = self.conntrack.entry_live(rev, now) {
            let mut meta = *entry.get();
            let Some(next_expiry) = Self::apply_existing_flow(
                idle_ttl,
                linger_ttl,
                &mut meta,
                pkt,
                FlowDirection::ResponderToInitiator,
                now,
            ) else {
                return FirewallAction::Deny;
            };
            *entry.get_mut() = meta;
            if let Some(exp) = next_expiry {
                let _ = entry.update_expiry(Some(exp));
            }
            return FirewallAction::Allow;
        }

        if let TtlEntry::Occupied(mut entry) = self.conntrack.entry_live(pkt.tuple, now) {
            let mut meta = *entry.get();
            let Some(next_expiry) = Self::apply_existing_flow(
                idle_ttl,
                linger_ttl,
                &mut meta,
                pkt,
                FlowDirection::InitiatorToResponder,
                now,
            ) else {
                return FirewallAction::Deny;
            };
            *entry.get_mut() = meta;
            if let Some(exp) = next_expiry {
                let _ = entry.update_expiry(Some(exp));
            }
            return FirewallAction::Allow;
        }

        // في TCP: أي حزمة جديدة بدون SYN خالص تُرفض فورًا لمنع حقن الجلسات.
        if pkt.tuple.proto == TransportProto::Tcp
            && TcpFlags::classify(pkt) != Some(TcpFlags::BareSyn)
        {
            return FirewallAction::Deny;
        }

        let decision = match_firewall_rule(&self.rules, pkt.direction, pkt.tuple);
        if decision == FirewallAction::Allow {
            let state = if pkt.tuple.proto == TransportProto::Tcp {
                ConntrackState::SynSent
            } else {
                ConntrackState::Established
            };
                if self.conntrack.insert(
                    pkt.tuple,
                    ConntrackEntry { state, initiator_direction: pkt.direction },
                    idle_deadline.as_unix(),
                    now,
                ).is_err() {
                    return FirewallAction::Deny;
                }
        }
        decision
    }

    pub fn prune_expired(&mut self, now: u64) -> usize {
        let now = self.clock.observe(now);
        self.conntrack.prune_expired(now)
    }

    pub fn active_connections(&self) -> usize {
        self.conntrack.len()
    }

    pub fn max_connections(&self) -> usize {
        self.conntrack.max_entries()
    }
}

/// فحص قاعدة جدار ناري بلا تخصيص وفق سياسة الرفض الافتراضي (`Default-Deny`).
pub fn match_firewall_rule(
    rules: &[FirewallRule],
    direction: TrafficDirection,
    tuple: FiveTuple,
) -> FirewallAction {
    for rule in rules {
        if rule.direction == direction
            && rule.proto == tuple.proto
            && rule.dst_port == tuple.dst_port
            && rule.dst_cidr.contains(tuple.dst_ip)
        {
            return rule.action;
        }
    }
    FirewallAction::Deny
}

fn reverse_tuple(t: FiveTuple) -> FiveTuple {
    FiveTuple { src_ip: t.dst_ip, src_port: t.dst_port, dst_ip: t.src_ip, dst_port: t.src_port, proto: t.proto }
}

/// نتيجة فحص جدار تطبيقات الويب (`WAF`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WafVerdict {
    pub canonical_input: String,
    pub anomaly_score: u16,
    pub matched_rules: Vec<&'static str>,
    pub blocked: bool,
}

const MAX_WAF_DECODE_ROUNDS: usize = 4;
const WAF_STACK_SCRATCH_BYTES: usize = 4_096;

fn canonicalize_waf_slice(
    buf: &mut [u8],
    len: &mut usize,
    reject_residual: bool,
) -> Result<(usize, bool), ZeroTrustError> {
    let mut decode_rounds = 0usize;
    for round in 0..MAX_WAF_DECODE_ROUNDS {
        let (new_len, changed) = percent_decode_in_place(&mut buf[..*len], round == 0)?;
        *len = new_len;
        if !changed {
            break;
        }
        decode_rounds += 1;
    }
    let residual_encoding = contains_percent_encoding(&buf[..*len]);
    if reject_residual && residual_encoding {
        return Err(ZeroTrustError::MalformedEncoding);
    }

    // تحويل '+' إلى مسافة داخل سياق الاستعلام (بعد '?' أو عند تمرير استعلام خام) وتوحيد '\' والأحرف الصغيرة
    let mut in_query = !buf[..*len].starts_with(b"/");
    for byte in &mut buf[..*len] {
        if *byte == b'?' {
            in_query = true;
        } else if in_query && *byte == b'+' {
            *byte = b' ';
        } else if *byte == b'\\' {
            *byte = b'/';
        } else {
            byte.make_ascii_lowercase();
        }
    }

    // إزالة تعليقات SQL المضمنة (/*...*/) واستبدالها بمسافة ثم ضغط المسافات المتتالية موضعيًا
    *len = normalize_sql_comments_and_whitespace(&mut buf[..*len]);
    let _ = std::str::from_utf8(&buf[..*len]).map_err(|_| ZeroTrustError::MalformedEncoding)?;
    Ok((decode_rounds, residual_encoding))
}

fn canonicalize_waf_internal(
    raw: &str,
    max_bytes: usize,
    reject_residual: bool,
) -> Result<(String, usize, bool), ZeroTrustError> {
    if raw.len() > max_bytes {
        return Err(ZeroTrustError::PayloadTooLarge { max_bytes });
    }
    validate_percent_bytes(raw.as_bytes())?;
    if raw.len() <= WAF_STACK_SCRATCH_BYTES {
        let mut scratch = [0u8; WAF_STACK_SCRATCH_BYTES];
        let mut len = raw.len();
        scratch[..len].copy_from_slice(raw.as_bytes());
        let (decode_rounds, residual_encoding) =
            canonicalize_waf_slice(&mut scratch, &mut len, reject_residual)?;
        let canonical = std::str::from_utf8(&scratch[..len])
            .map_err(|_| ZeroTrustError::MalformedEncoding)?
            .to_owned();
        return Ok((canonical, decode_rounds, residual_encoding));
    }

    let mut buf = raw.as_bytes().to_vec();
    let mut len = buf.len();
    let (decode_rounds, residual_encoding) =
        canonicalize_waf_slice(&mut buf, &mut len, reject_residual)?;
    buf.truncate(len);
    let canonical = String::from_utf8(buf).map_err(|_| ZeroTrustError::MalformedEncoding)?;
    Ok((canonical, decode_rounds, residual_encoding))
}

/// يفكّ ترميز النسبة المئوية (`%XX`) حتى 4 جولات مع تطبيع `+` وتعليقات `SQL` والمسافات موضعيًا.
pub fn canonicalize_waf_input(raw: &str, max_bytes: usize) -> Result<String, ZeroTrustError> {
    let (canonical, _, _) = canonicalize_waf_internal(raw, max_bytes, true)?;
    Ok(canonical)
}

fn contains_percent_encoding(bytes: &[u8]) -> bool {
    let mut idx = 0;
    while idx + 2 < bytes.len() {
        if bytes[idx] == b'%'
            && hex_digit_value(bytes[idx + 1]).is_some()
            && hex_digit_value(bytes[idx + 2]).is_some()
        {
            return true;
        }
        idx += 1;
    }
    false
}

fn normalize_sql_comments_and_whitespace(buf: &mut [u8]) -> usize {
    let len = buf.len();
    let mut read = 0usize;
    let mut write = 0usize;
    let mut prev_space = false;
    let mut no_more_close_comment = false;

    while read < len {
        if !no_more_close_comment && read + 1 < len && buf[read] == b'/' && buf[read + 1] == b'*' {
            let mut close = read + 2;
            while close + 1 < len && !(buf[close] == b'*' && buf[close + 1] == b'/') {
                close += 1;
            }
            if close + 1 < len {
                let is_mysql_exec = read + 2 < close && buf[read + 2] == b'!';
                if is_mysql_exec {
                    let mut inner = read + 3;
                    while inner < close && buf[inner].is_ascii_digit() {
                        inner += 1;
                    }
                    if write > 0 && !prev_space {
                        buf[write] = b' ';
                        write += 1;
                        prev_space = true;
                    }
                    while inner < close {
                        let b = buf[inner];
                        inner += 1;
                        if b.is_ascii_whitespace() {
                            if !prev_space {
                                buf[write] = b' ';
                                write += 1;
                                prev_space = true;
                            }
                        } else {
                            buf[write] = b;
                            write += 1;
                            prev_space = false;
                        }
                    }
                    if !prev_space {
                        buf[write] = b' ';
                        write += 1;
                        prev_space = true;
                    }
                } else if !prev_space {
                    buf[write] = b' ';
                    write += 1;
                    prev_space = true;
                }
                read = close + 2;
                continue;
            }
            no_more_close_comment = true;
        }
        let b = buf[read];
        read += 1;
        if b.is_ascii_whitespace() {
            if !prev_space {
                buf[write] = b' ';
                write += 1;
                prev_space = true;
            }
        } else {
            buf[write] = b;
            write += 1;
            prev_space = false;
        }
    }
    write
}

fn validate_percent_bytes(bytes: &[u8]) -> Result<(), ZeroTrustError> {
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == 0 {
            return Err(ZeroTrustError::MalformedEncoding);
        }
        if bytes[idx] == b'%' {
            if idx + 2 >= bytes.len() {
                return Err(ZeroTrustError::MalformedEncoding);
            }
            let hi = hex_digit_value(bytes[idx + 1]).ok_or(ZeroTrustError::MalformedEncoding)?;
            let lo = hex_digit_value(bytes[idx + 2]).ok_or(ZeroTrustError::MalformedEncoding)?;
            if ((hi << 4) | lo) == 0 {
                return Err(ZeroTrustError::MalformedEncoding);
            }
            idx += 3;
        } else {
            idx += 1;
        }
    }
    Ok(())
}

fn percent_decode_in_place(buf: &mut [u8], strict: bool) -> Result<(usize, bool), ZeroTrustError> {
    let mut read = 0;
    let mut write = 0;
    let mut changed = false;
    while read < buf.len() {
        if buf[read] == b'%' {
            let decoded = if read + 2 < buf.len() {
                hex_digit_value(buf[read + 1])
                    .zip(hex_digit_value(buf[read + 2]))
                    .map(|(hi, lo)| (hi << 4) | lo)
            } else {
                None
            };
            if let Some(val) = decoded {
                if val == 0 {
                    return Err(ZeroTrustError::MalformedEncoding);
                }
                buf[write] = val;
                write += 1;
                read += 3;
                changed = true;
            } else if strict {
                return Err(ZeroTrustError::MalformedEncoding);
            } else {
                buf[write] = b'%';
                write += 1;
                read += 1;
            }
        } else {
            if buf[read] == 0 {
                return Err(ZeroTrustError::MalformedEncoding);
            }
            buf[write] = buf[read];
            write += 1;
            read += 1;
        }
    }
    Ok((write, changed))
}

/// يقيّم مدخلات الطلب (المسار والاستعلام) بنظام درجات الشذوذ (`Anomaly Scoring`) بزمن خطي.
pub fn inspect_waf_request(
    raw_target: &str,
    block_threshold: u16,
    max_bytes: usize,
) -> Result<WafVerdict, ZeroTrustError> {
    let (canonical, decode_rounds, residual_encoding) =
        canonicalize_waf_internal(raw_target, max_bytes, false)?;
    let mut score = 0u16;
    let mut matched = Vec::new();

    if canonical.contains("../") || canonical.ends_with("/..") || canonical == ".." {
        score = score.saturating_add(5);
        matched.push("PATH_TRAVERSAL");
    }
    if canonical.contains("union select")
        || canonical.contains("' or 1=1")
        || canonical.contains("' or '1'='1")
        || canonical.contains("; drop table")
    {
        score = score.saturating_add(5);
        matched.push("SQLI_SIGNATURE");
    }
    if canonical.contains("<script")
        || canonical.contains("javascript:")
        || canonical.contains("onerror=")
    {
        score = score.saturating_add(5);
        matched.push("XSS_SIGNATURE");
    }
    if decode_rounds > 1 {
        score = score.saturating_add(3);
        matched.push("DOUBLE_ENCODING");
    }
    if residual_encoding {
        score = score.saturating_add(5);
        matched.push("EXCESSIVE_ENCODING");
    }

    Ok(WafVerdict {
        canonical_input: canonical,
        anomaly_score: score,
        matched_rules: matched,
        blocked: score >= block_threshold,
    })
}

mod gateway;
pub use gateway::access::{
    AccessAuthState, DevicePosture, SignedAccessRequest, UnauthenticatedAccess, VerifiedAccess,
    ZeroTrustAccessToken, ZeroTrustVerifier, evaluate_zero_trust_access, issue_access_assertion,
};
pub use gateway::{
    AuditSink, BoundedRingAuditSink, DomainCategory, GatewayAuditRecord, OutboundGateway,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn stateful_firewall_fails_closed_on_clock_overflow_without_poisoning_clock() {
        let rule = FirewallRule {
            direction: TrafficDirection::Egress, proto: TransportProto::Udp,
            dst_cidr: Ipv4Cidr::new(Ipv4Addr::new(93, 184, 216, 0), 24).unwrap(),
            dst_port: 53, action: FirewallAction::Allow,
        };
        let mut fw = StatefulFirewall::new(vec![rule], 60);
        let pkt = PacketMeta {
            direction: TrafficDirection::Egress,
            tuple: FiveTuple {
                src_ip: Ipv4Addr::new(10, 0, 0, 2), src_port: 40_000,
                dst_ip: Ipv4Addr::new(93, 184, 216, 34), dst_port: 53, proto: TransportProto::Udp,
            },
            tcp_syn: false, tcp_ack: false, tcp_fin_or_rst: false,
        };
        assert_eq!(fw.evaluate(pkt, 1_000), FirewallAction::Allow);
        assert_eq!(fw.evaluate(pkt, u64::MAX), FirewallAction::Deny);
        assert_eq!(fw.active_connections(), 1);
        assert_eq!(fw.evaluate(pkt, 1_010), FirewallAction::Allow);
    }
}
