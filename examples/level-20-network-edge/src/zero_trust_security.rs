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
        if pkt.tuple.proto == TransportProto::Tcp && TcpFlags::classify(pkt).is_none() {
            return FirewallAction::Deny;
        }

        let idle_ttl = self.idle_ttl_secs;
        let linger_ttl = self.linger_ttl_secs;
        let rev = reverse_tuple(pkt.tuple);
        if let Some(existing) = self.conntrack.get_live(&rev, effective_now) {
            let mut meta = *existing;
            let flow_dir = if rev == pkt.tuple && pkt.direction == existing.initiator_direction {
                FlowDirection::InitiatorToResponder
            } else {
                FlowDirection::ResponderToInitiator
            };
            let Some(next_expiry) = Self::apply_existing_flow(
                idle_ttl,
                linger_ttl,
                &mut meta,
                pkt,
                flow_dir,
                effective_now,
            ) else {
                return FirewallAction::Deny;
            };
            let observed = self.clock.observe(effective_now);
            if let TtlEntry::Occupied(mut entry) = self.conntrack.entry_live(rev, observed) {
                *entry.get_mut() = meta;
                if let Some(exp) = next_expiry {
                    let _ = entry.update_expiry(Some(exp));
                }
            }
            return FirewallAction::Allow;
        }

        if let Some(existing) = self.conntrack.get_live(&pkt.tuple, effective_now) {
            let mut meta = *existing;
            let Some(next_expiry) = Self::apply_existing_flow(
                idle_ttl,
                linger_ttl,
                &mut meta,
                pkt,
                FlowDirection::InitiatorToResponder,
                effective_now,
            ) else {
                return FirewallAction::Deny;
            };
            let observed = self.clock.observe(effective_now);
            if let TtlEntry::Occupied(mut entry) = self.conntrack.entry_live(pkt.tuple, observed) {
                *entry.get_mut() = meta;
                if let Some(exp) = next_expiry {
                    let _ = entry.update_expiry(Some(exp));
                }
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
            if self
                .conntrack
                .insert(
                    pkt.tuple,
                    ConntrackEntry {
                        state,
                        initiator_direction: pkt.direction,
                    },
                    idle_deadline.as_unix(),
                    effective_now,
                )
                .is_err()
            {
                return FirewallAction::Deny;
            }
            let _ = self.clock.observe(effective_now);
        }
        decision
    }

    pub fn prune_expired(&mut self, now: u64) -> usize {
        let horizon = self.idle_ttl_secs.max(self.linger_ttl_secs);
        let Ok(now) = self.clock.try_observe_with_horizon(now, horizon) else {
            return 0;
        };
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

fn reverse_tuple(tuple: FiveTuple) -> FiveTuple {
    FiveTuple {
        src_ip: tuple.dst_ip,
        src_port: tuple.dst_port,
        dst_ip: tuple.src_ip,
        dst_port: tuple.src_port,
        proto: tuple.proto,
    }
}

mod waf;
pub use waf::{WafMatchedRules, WafVerdict, canonicalize_waf_input, inspect_waf_request};

mod gateway;
pub use gateway::access::{
    AccessAssertionInput, AccessAuthState, DevicePosture, SignedAccessRequest,
    SignedAccessWireParts, UnauthenticatedAccess, VerifiedAccess, ZeroTrustAccessToken,
    ZeroTrustVerifier, evaluate_zero_trust_access, issue_access_assertion,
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
            direction: TrafficDirection::Egress,
            proto: TransportProto::Udp,
            dst_cidr: Ipv4Cidr::new(Ipv4Addr::new(93, 184, 216, 0), 24).unwrap(),
            dst_port: 53,
            action: FirewallAction::Allow,
        };
        let mut fw = StatefulFirewall::new(vec![rule], 60);
        let pkt = PacketMeta {
            direction: TrafficDirection::Egress,
            tuple: FiveTuple {
                src_ip: Ipv4Addr::new(10, 0, 0, 2),
                src_port: 40_000,
                dst_ip: Ipv4Addr::new(93, 184, 216, 34),
                dst_port: 53,
                proto: TransportProto::Udp,
            },
            tcp_syn: false,
            tcp_ack: false,
            tcp_fin_or_rst: false,
        };
        assert_eq!(fw.evaluate(pkt, 1_000), FirewallAction::Allow);
        assert_eq!(fw.evaluate(pkt, u64::MAX), FirewallAction::Deny);
        assert_eq!(fw.active_connections(), 1);
        assert_eq!(fw.evaluate(pkt, 1_010), FirewallAction::Allow);
    }

    #[test]
    fn stateful_firewall_allows_symmetric_five_tuple_initiator_and_responder() {
        let loopback = Ipv4Addr::LOCALHOST;
        let rule = FirewallRule {
            direction: TrafficDirection::Egress,
            proto: TransportProto::Tcp,
            dst_cidr: Ipv4Cidr::new(loopback, 32).unwrap(),
            dst_port: 8_080,
            action: FirewallAction::Allow,
        };
        let mut fw = StatefulFirewall::new(vec![rule], 60);
        let sym_tuple = FiveTuple {
            src_ip: loopback,
            src_port: 8_080,
            dst_ip: loopback,
            dst_port: 8_080,
            proto: TransportProto::Tcp,
        };
        let syn = PacketMeta {
            direction: TrafficDirection::Egress,
            tuple: sym_tuple,
            tcp_syn: true,
            tcp_ack: false,
            tcp_fin_or_rst: false,
        };
        assert_eq!(fw.evaluate(syn, 100), FirewallAction::Allow);
        // Initiator SYN retransmit on symmetric 5-tuple must be allowed.
        assert_eq!(fw.evaluate(syn, 101), FirewallAction::Allow);
        // Responder SYN-ACK in opposite direction must be allowed.
        let syn_ack = PacketMeta {
            direction: TrafficDirection::Ingress,
            tuple: sym_tuple,
            tcp_syn: true,
            tcp_ack: true,
            tcp_fin_or_rst: false,
        };
        assert_eq!(fw.evaluate(syn_ack, 102), FirewallAction::Allow);
        // Initiator ACK completes handshake; responder ACK before Established was rejected if wrong direction.
        let ack = PacketMeta {
            direction: TrafficDirection::Egress,
            tuple: sym_tuple,
            tcp_syn: false,
            tcp_ack: true,
            tcp_fin_or_rst: false,
        };
        assert_eq!(fw.evaluate(ack, 103), FirewallAction::Allow);
        // Initiator data ACK continues to be allowed.
        assert_eq!(fw.evaluate(ack, 104), FirewallAction::Allow);
    }
}
