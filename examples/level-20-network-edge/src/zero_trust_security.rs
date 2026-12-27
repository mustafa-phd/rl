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
use secret_primitives::CtDigest32;
use secret_primitives::hmac_framing::DomainHmacVerifier;
use std::collections::VecDeque;
use std::net::Ipv4Addr;
use thiserror::Error;
use ttl_store::{BoundedTtlStore, OverflowPolicy};

const DEFAULT_CONNTRACK_CAPACITY: usize = 4_096;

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
    #[error("access assertion expired at {expires_at} (now={now})")]
    AssertionExpired { expires_at: u64, now: u64 },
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

/// جدار ناري ذو حالة مع رفض افتراضي وجدول `Conntrack` محدود السعة عبر `BoundedTtlStore`.
#[derive(Debug, Clone)]
pub struct StatefulFirewall {
    rules: Vec<FirewallRule>,
    conntrack: BoundedTtlStore<FiveTuple, ConntrackState>,
    idle_ttl_secs: u64,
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
        Self {
            rules,
            conntrack: BoundedTtlStore::new(max_connections, policy),
            idle_ttl_secs: idle_ttl_secs.max(1),
        }
    }

    /// يقيّم حزمة وفق جدول `Conntrack` المحدود أولًا ثم قواعد السياسة مع رفض افتراضي.
    pub fn evaluate(&mut self, pkt: PacketMeta, now: u64) -> FirewallAction {
        let rev = reverse_tuple(pkt.tuple);
        if self.conntrack.get_live(&rev, now).is_some() {
            if pkt.tcp_fin_or_rst {
                let _ = self.conntrack.remove(&rev);
            } else if pkt.tcp_ack {
                if let Some(state) = self.conntrack.get_mut(&rev) {
                    *state = ConntrackState::Established;
                }
                let _ = self
                    .conntrack
                    .update_expiry(&rev, Some(now.saturating_add(self.idle_ttl_secs)));
            }
            return FirewallAction::Allow;
        }
        if self.conntrack.get_live(&pkt.tuple, now).is_some() {
            if pkt.tcp_fin_or_rst {
                let _ = self.conntrack.remove(&pkt.tuple);
            } else {
                let _ = self
                    .conntrack
                    .update_expiry(&pkt.tuple, Some(now.saturating_add(self.idle_ttl_secs)));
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
            if self
                .conntrack
                .insert(
                    pkt.tuple,
                    state,
                    now.saturating_add(self.idle_ttl_secs),
                    now,
                )
                .is_err()
            {
                return FirewallAction::Deny;
            }
        }
        decision
    }

    pub fn prune_expired(&mut self, now: u64) -> usize {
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

/// يفكّ ترميز النسبة المئوية (`%XX`) موضعيًا بتخصيص واحد كحد أقصى ويرفض بايت الصفر قبل التخصيص.
pub fn canonicalize_waf_input(raw: &str, max_bytes: usize) -> Result<String, ZeroTrustError> {
    if raw.len() > max_bytes {
        return Err(ZeroTrustError::PayloadTooLarge { max_bytes });
    }
    validate_percent_bytes(raw.as_bytes())?;
    let mut buf = raw.as_bytes().to_vec();
    for _ in 0..3 {
        if !percent_decode_in_place(&mut buf)? {
            break;
        }
    }
    for byte in &mut buf {
        if *byte == b'\\' {
            *byte = b'/';
        } else {
            byte.make_ascii_lowercase();
        }
    }
    String::from_utf8(buf).map_err(|_| ZeroTrustError::MalformedEncoding)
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
            let hi = hex_nibble(bytes[idx + 1]).ok_or(ZeroTrustError::MalformedEncoding)?;
            let lo = hex_nibble(bytes[idx + 2]).ok_or(ZeroTrustError::MalformedEncoding)?;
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

fn percent_decode_in_place(buf: &mut Vec<u8>) -> Result<bool, ZeroTrustError> {
    let mut read = 0;
    let mut write = 0;
    let mut changed = false;
    while read < buf.len() {
        if buf[read] == b'%' {
            if read + 2 >= buf.len() {
                return Err(ZeroTrustError::MalformedEncoding);
            }
            let hi = hex_nibble(buf[read + 1]).ok_or(ZeroTrustError::MalformedEncoding)?;
            let lo = hex_nibble(buf[read + 2]).ok_or(ZeroTrustError::MalformedEncoding)?;
            let val = (hi << 4) | lo;
            if val == 0 {
                return Err(ZeroTrustError::MalformedEncoding);
            }
            buf[write] = val;
            write += 1;
            read += 3;
            changed = true;
        } else {
            if buf[read] == 0 {
                return Err(ZeroTrustError::MalformedEncoding);
            }
            buf[write] = buf[read];
            write += 1;
            read += 1;
        }
    }
    buf.truncate(write);
    Ok(changed)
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

/// مدقّق ومُصدِر تأكيدات وصول الثقة الصفرية عبر `DomainHmacVerifier` (تأطير 64-بت مسبوق بالطول).
#[derive(Debug)]
pub struct ZeroTrustVerifier {
    verifier: DomainHmacVerifier,
}

impl ZeroTrustVerifier {
    pub const fn new(signing_key: [u8; 32]) -> Self {
        Self {
            verifier: DomainHmacVerifier::new(
                b"level20-zero-trust-access-v1",
                "ZeroTrustVerifier",
                signing_key,
            ),
        }
    }

    pub fn issue(
        &self,
        principal: &str,
        role: &str,
        audience: &str,
        expires_at: u64,
    ) -> SignedAccessRequest {
        let exp = expires_at.to_be_bytes();
        let signature = self.verifier.compute_tag(&[
            principal.as_bytes(),
            role.as_bytes(),
            audience.as_bytes(),
            &exp,
        ]);
        SignedAccessRequest {
            principal: principal.to_string(),
            role: role.to_string(),
            audience: audience.to_string(),
            expires_at,
            signature,
        }
    }

    fn verify_request(&self, assertion: &SignedAccessRequest) -> bool {
        let exp = assertion.expires_at.to_be_bytes();
        self.verifier.verify_tag(
            &[
                assertion.principal.as_bytes(),
                assertion.role.as_bytes(),
                assertion.audience.as_bytes(),
                &exp,
            ],
            assertion.signature.as_slice(),
        )
    }
}

/// طلب وصول قصير العمر موقّع بـ `HMAC-SHA256` بحقول خاصة وتوقيع محجوب في `Debug`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAccessRequest {
    principal: String,
    role: String,
    audience: String,
    expires_at: u64,
    signature: CtDigest32,
}

impl SignedAccessRequest {
    pub fn from_wire_parts(
        principal: impl Into<String>,
        role: impl Into<String>,
        audience: impl Into<String>,
        expires_at: u64,
        signature: [u8; 32],
    ) -> Self {
        Self {
            principal: principal.into(),
            role: role.into(),
            audience: audience.into(),
            expires_at,
            signature: CtDigest32::new(signature),
        }
    }

    pub fn principal(&self) -> &str {
        &self.principal
    }

    pub fn role(&self) -> &str {
        &self.role
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn signature_bytes(&self) -> &[u8; 32] {
        self.signature.as_bytes()
    }
}

/// يُصدر تأكيد وصول قصير العمر موقّعًا بـ `HMAC-SHA256` عبر [`ZeroTrustVerifier`].
pub fn issue_access_assertion(
    verifier: &ZeroTrustVerifier,
    principal: &str,
    role: &str,
    audience: &str,
    expires_at: u64,
) -> SignedAccessRequest {
    verifier.issue(principal, role, audience, expires_at)
}

/// يتحقق في كل طلب بصفر تخصيص من: التوقيع التشفيري أولًا، ثم الصلاحية، ثم حالة الجهاز، ثم الدور والمورد.
pub fn evaluate_zero_trust_access(
    verifier: &ZeroTrustVerifier,
    assertion: &SignedAccessRequest,
    posture: DevicePosture,
    required_audience: &str,
    allowed_roles: &[&str],
    now: u64,
) -> Result<(), ZeroTrustError> {
    if !verifier.verify_request(assertion) {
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
    if assertion.audience != required_audience {
        return Err(ZeroTrustError::AccessDenied {
            reason: AccessDenyReason::AudienceMismatch,
        });
    }
    if !allowed_roles.contains(&assertion.role.as_str()) {
        return Err(ZeroTrustError::AccessDenied {
            reason: AccessDenyReason::RoleNotAllowed,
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

/// واجهة مصرف تدقيق (`AuditSink`) لبث قرارات البوابة إلى تخزين دائم دون `Vec` غير محدود.
pub trait AuditSink {
    fn record(&mut self, entry: GatewayAuditRecord);
}

/// مصرف تدقيق حلقي محدود السعة للاختبارات والمراقبة المحلية.
#[derive(Debug, Clone)]
pub struct BoundedRingAuditSink {
    capacity: usize,
    entries: VecDeque<GatewayAuditRecord>,
}

impl BoundedRingAuditSink {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn iter(&self) -> impl Iterator<Item = &GatewayAuditRecord> {
        self.entries.iter()
    }
}

impl AuditSink for BoundedRingAuditSink {
    fn record(&mut self, entry: GatewayAuditRecord) {
        if self.entries.len() >= self.capacity {
            let _ = self.entries.pop_front();
        }
        self.entries.push_back(entry);
    }
}

/// بوابة خروج آمنة تطبّق سياسة النطاقات والمنافذ وتبث كل قرار إلى [`AuditSink`].
#[derive(Debug, Clone)]
pub struct OutboundGateway<S: AuditSink> {
    blocked_suffixes: Vec<String>,
    allowed_ports: Vec<u16>,
    audit_sink: S,
}

impl<S: AuditSink> OutboundGateway<S> {
    pub fn new(blocked_suffixes: Vec<String>, allowed_ports: Vec<u16>, audit_sink: S) -> Self {
        Self {
            blocked_suffixes: blocked_suffixes
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            allowed_ports,
            audit_sink,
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

        self.audit_sink.record(GatewayAuditRecord {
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

    pub fn audit_sink(&self) -> &S {
        &self.audit_sink
    }
}
