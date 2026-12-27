//! وحدة الدرس 20.6: الجدار الناري ذو الحالة (`Stateful Firewall`)، جدار تطبيقات الويب (`WAF`)،
//! وبوابة الثقة الصفرية (`Zero-Trust Access` و`Secure Web Gateway`).
//!
//! تتضمن:
//! - جدول تتبّع الاتصالات (`Conntrack`) مع سياسة الرفض الافتراضي (`Default-Deny`) والترشيح الصادر (`Egress`).
//! - محرّك التطبيع (`Canonicalizer`) وتقييم الشذوذ في `WAF` لكشف التهريب المضاعف واجتياز المسار و`SQLi`/`XSS`
//!   بزمن خطي خالٍ من تراجع التعابير النمطية (`ReDoS`).
//! - مقيّم وصول الثقة الصفرية (`Zero-Trust Access`) بالتحقق من هوية الطلب وحالة الجهاز وتأكيد تشفيري
//!   قصير العمر موقّع بـ `HMAC-SHA256` ومقارن بزمن ثابت (دون أي بديل `auth_ok: bool`).
//! - بوابة خروج آمنة (`Outbound Gateway`) لتصنيف النطاقات وتطبيق سياسات الخروج وسجل التدقيق.

use crate::ip_link::{FiveTuple, Ipv4Cidr, TransportProto};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use subtle::ConstantTimeEq;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// أخطاء الجدار الناري وجدار تطبيقات الويب وبوابة الثقة الصفرية.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ZeroTrustError {
    #[error("WAF payload exceeds maximum inspection budget ({max_bytes} bytes)")]
    PayloadTooLarge { max_bytes: usize },
    #[error("WAF rejected malformed or null-byte percent encoding")]
    MalformedEncoding,
    #[error("access assertion expired at {expires_at} (now={now})")]
    AssertionExpired { expires_at: u64, now: u64 },
    #[error("access assertion HMAC verification failed")]
    InvalidAssertionSignature,
    #[error("device posture check failed: {reason}")]
    UnhealthyDevice { reason: &'static str },
    #[error("principal '{principal}' is not authorized for resource '{resource}'")]
    AccessDenied { principal: String, resource: String },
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
    Established,
    Closed,
}

/// مدخل اتصال متتبَّع في جدول `Conntrack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConntrackEntry {
    pub state: ConntrackState,
    pub expires_at: u64,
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

/// جدار ناري ذو حالة مع سياسة رفض افتراضي (`Default-Deny`) وجدول `Conntrack` محدود العمر.
#[derive(Debug, Clone)]
pub struct StatefulFirewall {
    rules: Vec<FirewallRule>,
    conntrack: HashMap<FiveTuple, ConntrackEntry>,
    idle_ttl_secs: u64,
}

impl StatefulFirewall {
    pub fn new(rules: Vec<FirewallRule>, idle_ttl_secs: u64) -> Self {
        Self {
            rules,
            conntrack: HashMap::new(),
            idle_ttl_secs: idle_ttl_secs.max(1),
        }
    }

    /// يقيّم حزمة وفق جدول `Conntrack` أولًا (للمسار العائد أو القائم) ثم قواعد السياسة مع رفض افتراضي.
    pub fn evaluate(&mut self, pkt: PacketMeta, now: u64) -> FirewallAction {
        let rev = reverse_tuple(pkt.tuple);
        if let Some(entry) = self.conntrack.get_mut(&rev)
            && entry.expires_at > now
        {
            if pkt.tcp_fin_or_rst {
                entry.state = ConntrackState::Closed;
                entry.expires_at = now;
            } else if pkt.tcp_ack {
                entry.state = ConntrackState::Established;
                entry.expires_at = now.saturating_add(self.idle_ttl_secs);
            }
            return FirewallAction::Allow;
        }
        if let Some(entry) = self.conntrack.get_mut(&pkt.tuple)
            && entry.expires_at > now
        {
            if pkt.tcp_fin_or_rst {
                entry.state = ConntrackState::Closed;
                entry.expires_at = now;
            } else {
                entry.expires_at = now.saturating_add(self.idle_ttl_secs);
            }
            return FirewallAction::Allow;
        }

        // في TCP: أي حزمة جديدة بدون SYN (أو مع ACK) تُرفض فورًا لمنع حقن الجلسات.
        if pkt.tuple.proto == TransportProto::Tcp && (!pkt.tcp_syn || pkt.tcp_ack) {
            return FirewallAction::Deny;
        }

        let decision = match_firewall_rule(&self.rules, pkt.direction, pkt.tuple);
        if decision == FirewallAction::Allow {
            let state = if pkt.tuple.proto == TransportProto::Tcp {
                ConntrackState::SynSent
            } else {
                ConntrackState::Established
            };
            self.conntrack.insert(
                pkt.tuple,
                ConntrackEntry {
                    state,
                    expires_at: now.saturating_add(self.idle_ttl_secs),
                },
            );
        }
        decision
    }

    pub fn prune_expired(&mut self, now: u64) -> usize {
        let before = self.conntrack.len();
        self.conntrack.retain(|_, entry| entry.expires_at > now);
        before - self.conntrack.len()
    }

    pub fn active_connections(&self) -> usize {
        self.conntrack.len()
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
    FiveTuple {
        src_ip: t.dst_ip,
        src_port: t.dst_port,
        dst_ip: t.src_ip,
        dst_port: t.src_port,
        proto: t.proto,
    }
}

/// نتيجة فحص جدار تطبيقات الويب (`WAF`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WafVerdict {
    pub canonical_input: String,
    pub anomaly_score: u16,
    pub matched_rules: Vec<&'static str>,
    pub blocked: bool,
}

/// يفكّ ترميز النسبة المئوية (`%XX`) تكراريًا حتى حدّ أقصى (لكشف الترميز المضاعف) ويرفض بايت الصفر.
pub fn canonicalize_waf_input(raw: &str, max_bytes: usize) -> Result<String, ZeroTrustError> {
    if raw.len() > max_bytes {
        return Err(ZeroTrustError::PayloadTooLarge { max_bytes });
    }
    let mut current = raw.to_string();
    for _ in 0..3 {
        let decoded = percent_decode_once(&current)?;
        if decoded == current {
            break;
        }
        current = decoded;
    }
    Ok(current.replace('\\', "/").to_ascii_lowercase())
}

fn percent_decode_once(input: &str) -> Result<String, ZeroTrustError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            if idx + 2 >= bytes.len() {
                return Err(ZeroTrustError::MalformedEncoding);
            }
            let hi = hex_nibble(bytes[idx + 1]).ok_or(ZeroTrustError::MalformedEncoding)?;
            let lo = hex_nibble(bytes[idx + 2]).ok_or(ZeroTrustError::MalformedEncoding)?;
            let val = (hi << 4) | lo;
            if val == 0 {
                return Err(ZeroTrustError::MalformedEncoding);
            }
            out.push(val);
            idx += 3;
        } else {
            if bytes[idx] == 0 {
                return Err(ZeroTrustError::MalformedEncoding);
            }
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ZeroTrustError::MalformedEncoding)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// يقيّم مدخلات الطلب (المسار والاستعلام) بنظام درجات الشذوذ (`Anomaly Scoring`) بزمن خطي.
pub fn inspect_waf_request(
    raw_target: &str,
    block_threshold: u16,
    max_bytes: usize,
) -> Result<WafVerdict, ZeroTrustError> {
    let canonical = canonicalize_waf_input(raw_target, max_bytes)?;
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
    if raw_target.contains("%25") {
        score = score.saturating_add(3);
        matched.push("DOUBLE_ENCODING");
    }

    Ok(WafVerdict {
        canonical_input: canonical,
        anomaly_score: score,
        matched_rules: matched,
        blocked: score >= block_threshold,
    })
}

/// حالة سلامة الجهاز في نموذج الثقة الصفرية (`Device Posture`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevicePosture {
    pub disk_encrypted: bool,
    pub os_patch_current: bool,
    pub mtls_cert_valid: bool,
}

/// طلب وصول قصير العمر موقّع بـ `HMAC-SHA256` (بدل حقل `auth_ok: bool` غير الآمن).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAccessRequest {
    pub principal: String,
    pub role: String,
    pub audience: String,
    pub expires_at: u64,
    pub signature: [u8; 32],
}

/// يُصدر تأكيد وصول قصير العمر موقّعًا بـ `HMAC-SHA256` بمفتاح التوقيع المشترك.
pub fn issue_access_assertion(
    signing_key: &[u8; 32],
    principal: &str,
    role: &str,
    audience: &str,
    expires_at: u64,
) -> SignedAccessRequest {
    let signature = compute_assertion_mac(signing_key, principal, role, audience, expires_at);
    SignedAccessRequest {
        principal: principal.to_string(),
        role: role.to_string(),
        audience: audience.to_string(),
        expires_at,
        signature,
    }
}

fn compute_assertion_mac(
    signing_key: &[u8; 32],
    principal: &str,
    role: &str,
    audience: &str,
    expires_at: u64,
) -> [u8; 32] {
    let Ok(mut mac) = HmacSha256::new_from_slice(signing_key) else {
        return [0u8; 32];
    };
    mac.update(b"level20-zero-trust-access-v1\0");
    mac.update(&(principal.len() as u16).to_be_bytes());
    mac.update(principal.as_bytes());
    mac.update(&(role.len() as u16).to_be_bytes());
    mac.update(role.as_bytes());
    mac.update(&(audience.len() as u16).to_be_bytes());
    mac.update(audience.as_bytes());
    mac.update(&expires_at.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// يتحقق في كل طلب من: (1) التوقيع التشفيري بزمن ثابت، (2) الصلاحية الزمنية،
/// (3) حالة الجهاز، و(4) مطابقة الدور والمورد وفق أقل امتياز.
pub fn evaluate_zero_trust_access(
    signing_key: &[u8; 32],
    assertion: &SignedAccessRequest,
    posture: DevicePosture,
    required_audience: &str,
    allowed_roles: &[&str],
    now: u64,
) -> Result<(), ZeroTrustError> {
    let expected = compute_assertion_mac(
        signing_key,
        &assertion.principal,
        &assertion.role,
        &assertion.audience,
        assertion.expires_at,
    );
    if !bool::from(assertion.signature.ct_eq(&expected)) {
        return Err(ZeroTrustError::InvalidAssertionSignature);
    }
    if assertion.expires_at <= now {
        return Err(ZeroTrustError::AssertionExpired {
            expires_at: assertion.expires_at,
            now,
        });
    }
    if !posture.disk_encrypted || !posture.os_patch_current || !posture.mtls_cert_valid {
        return Err(ZeroTrustError::UnhealthyDevice {
            reason: "disk encryption, OS patch, and mTLS cert are all required",
        });
    }
    if assertion.audience != required_audience || !allowed_roles.contains(&assertion.role.as_str())
    {
        return Err(ZeroTrustError::AccessDenied {
            principal: assertion.principal.clone(),
            resource: required_audience.to_string(),
        });
    }
    Ok(())
}

/// تصنيف النطاقات في بوابة الخروج الآمنة (`Secure Web / DNS Gateway`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainCategory {
    CorporateAllowed,
    MalwareC2,
    UnverifiedExfiltration,
}

/// سجل تدقيق لكل قرار خروج عبر البوابة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayAuditRecord {
    pub timestamp: u64,
    pub src_ip: Ipv4Addr,
    pub domain: String,
    pub dst_port: u16,
    pub allowed: bool,
    pub reason: &'static str,
}

/// بوابة خروج آمنة تطبّق سياسة النطاقات والمنافذ المسموحة وتُسجّل كل قرار للتدقيق.
#[derive(Debug, Clone)]
pub struct OutboundGateway {
    blocked_suffixes: Vec<String>,
    allowed_ports: Vec<u16>,
    audit_log: Vec<GatewayAuditRecord>,
}

impl OutboundGateway {
    pub fn new(blocked_suffixes: Vec<String>, allowed_ports: Vec<u16>) -> Self {
        Self {
            blocked_suffixes: blocked_suffixes
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            allowed_ports,
            audit_log: Vec::new(),
        }
    }

    pub fn evaluate_egress(
        &mut self,
        timestamp: u64,
        src_ip: Ipv4Addr,
        domain: &str,
        dst_port: u16,
        category: DomainCategory,
    ) -> bool {
        let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
        let (allowed, reason) = if !self.allowed_ports.contains(&dst_port) {
            (false, "disallowed_egress_port")
        } else if category != DomainCategory::CorporateAllowed {
            (false, "blocked_domain_category")
        } else if self.is_blocked_suffix(&normalized) {
            (false, "blocked_domain_suffix")
        } else {
            (true, "allowed_corporate_egress")
        };

        self.audit_log.push(GatewayAuditRecord {
            timestamp,
            src_ip,
            domain: normalized,
            dst_port,
            allowed,
            reason,
        });
        allowed
    }

    fn is_blocked_suffix(&self, normalized_domain: &str) -> bool {
        self.blocked_suffixes.iter().any(|suffix| {
            normalized_domain == suffix
                || normalized_domain
                    .strip_suffix(suffix.as_str())
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
    }

    pub fn audit_log(&self) -> &[GatewayAuditRecord] {
        &self.audit_log
    }
}
