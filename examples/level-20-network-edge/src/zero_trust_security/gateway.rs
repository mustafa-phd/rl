//! بوابة الخروج الآمنة (`Secure Web / DNS Gateway`) ومصرف التدقيق الحلقي محدود السعة.

use std::collections::VecDeque;
use std::net::Ipv4Addr;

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
                .map(|s| s.trim_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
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
        let stripped = domain.strip_suffix('.').unwrap_or(domain);
        let valid_dns = authority_primitives::is_valid_dns_name(stripped);
        let normalized = stripped.to_ascii_lowercase();
        let (allowed, reason) = if !valid_dns {
            (false, "invalid_dns_name")
        } else if !self.allowed_ports.contains(&dst_port) {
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
