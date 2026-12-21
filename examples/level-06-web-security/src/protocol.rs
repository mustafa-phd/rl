//! دفاعات البروتوكولات: SSRF، Open Redirect، ميزانية GraphQL، والتكافؤ ضد سباقات التزامن (الدرسان 6.5 و 6.6).
//!
//! يضمّ هذا النموذج:
//! - [`is_safe_ssrf_ip`] و [`validate_ssrf_socket_addr`]: منع SSRF عبر رفض الشبكات الخاصة،
//!   العنوان الحلقي، بيانات السحابة (`169.254.169.254`)، نطاقات IPv6 المحلية، وعناوين IPv4-mapped IPv6.
//! - [`validate_safe_redirect`]: منع Open Redirect بما فيها `//evil.com` و `/\evil.com` و `javascript:`.
//! - [`check_graphql_budget`]: فرض سقف لعمق التداخل وعدد الأسماء المستعارة ضد GraphQL DoS.
//! - [`IdempotentReservationGuard`]: حارس ذرّي بمفتاح تكافؤ (`Idempotency Key`) يمنع تجاوز الحد في سباقات التزامن.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use thiserror::Error;

/// أخطاء أمن البروتوكولات و GraphQL والتزامن.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("SSRF target IP address is blocked (private, loopback, link-local, or reserved)")]
    SsrfBlockedIp,
    #[error("unsafe redirect target rejected")]
    UnsafeRedirect,
    #[error("GraphQL query exceeds maximum nesting depth ({max_depth})")]
    GraphQlDepthExceeded { max_depth: usize },
    #[error("GraphQL query exceeds maximum alias count ({max_aliases})")]
    GraphQlAliasLimitExceeded { max_aliases: usize },
    #[error("GraphQL query has unbalanced braces")]
    GraphQlMalformed,
    #[error("insufficient balance or quota for reservation")]
    LimitOverrun,
    #[error("idempotency key reused with a different amount")]
    IdempotencyConflict,
    #[error("reservation state lock poisoned")]
    StatePoisoned,
}

/// يعيد `true` فقط إذا كان عنوان IP عامًا وآمنًا لطلبات الخادم الصادرة (حماية ضد SSRF).
///
/// يرفض:
/// - IPv4: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16` (IMDS),
///   `0.0.0.0/8`, `100.64.0.0/10` (CGNAT), multicast, broadcast, documentation, والمدى المحجوز.
/// - IPv6: `::1`, `::`, `fc00::/7` (ULA), `fe80::/10` (link-local), `ff00::/8` (multicast),
///   `2001:db8::/32` (documentation)، و **IPv4-mapped IPv6** مثل `::ffff:169.254.169.254`.
pub fn is_safe_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_safe_ipv4(v4),
        IpAddr::V6(v6) => is_safe_ipv6(v6),
    }
}

fn is_safe_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    let is_this_network = a == 0;
    let is_benchmark = a == 198 && (b == 18 || b == 19);
    let is_ietf_protocol = a == 192 && b == 0 && c == 0;
    let is_reserved = a >= 240;

    !(v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_multicast()
        || v4.is_unspecified()
        || is_cgnat
        || is_this_network
        || is_benchmark
        || is_ietf_protocol
        || is_reserved)
}

fn is_safe_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_safe_ipv4(mapped_v4);
    }

    let segs = v6.segments();
    let is_ula = (segs[0] & 0xfe00) == 0xfc00;
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
    let is_documentation = segs[0] == 0x2001 && segs[1] == 0x0db8;

    !(v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || is_ula
        || is_link_local
        || is_documentation)
}

/// يتحقق من أن `SocketAddr` المثبَّت بعد حل DNS يشير إلى عنوان عام آمن.
pub fn validate_ssrf_socket_addr(addr: SocketAddr) -> Result<SocketAddr, ProtocolError> {
    if is_safe_ssrf_ip(addr.ip()) {
        Ok(addr)
    } else {
        Err(ProtocolError::SsrfBlockedIp)
    }
}

/// يتحقق من أن هدف إعادة التوجيه مسار نسبي آمن أو مضيف `https://` ضمن قائمة السماح.
///
/// يرفض `//evil.com` و `/\evil.com` و `javascript:` و `data:` وخدع `https://allowed.com@evil.com`.
pub fn validate_safe_redirect<'a>(
    target: &'a str,
    allowed_hosts: &[&str],
) -> Result<&'a str, ProtocolError> {
    if target.is_empty()
        || target.chars().any(|c| c.is_control() || c.is_whitespace())
        || target.contains('\\')
    {
        return Err(ProtocolError::UnsafeRedirect);
    }

    if target.starts_with('/') {
        if target.starts_with("//") {
            return Err(ProtocolError::UnsafeRedirect);
        }
        return Ok(target);
    }

    let Some(rest) = target.strip_prefix("https://") else {
        return Err(ProtocolError::UnsafeRedirect);
    };
    if rest.is_empty() || rest.contains('@') {
        return Err(ProtocolError::UnsafeRedirect);
    }
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority.split(':').next().unwrap_or("");
    if !host.is_empty()
        && allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
    {
        Ok(target)
    } else {
        Err(ProtocolError::UnsafeRedirect)
    }
}

/// حدود ميزانية استعلامات GraphQL ضد هجمات التداخل العميق و Alias Batching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlLimits {
    pub max_depth: usize,
    pub max_aliases: usize,
}

/// ملخص قياسات استعلام GraphQL بعد الفحص.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlStats {
    pub max_depth_seen: usize,
    pub aliases_seen: usize,
}

/// يفحص استعلام GraphQL للتحقق من عدم تجاوز عمق التداخل أو عدد الأسماء المستعارة (`alias: field`).
pub fn check_graphql_budget(
    query: &str,
    limits: GraphQlLimits,
) -> Result<GraphQlStats, ProtocolError> {
    let mut depth: usize = 0;
    let mut max_depth_seen: usize = 0;
    let mut aliases_seen: usize = 0;
    let mut paren_depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    let mut in_comment = false;

    for ch in query.chars() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
            }
            continue;
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }

        match ch {
            '#' => in_comment = true,
            '"' => in_string = true,
            '(' => paren_depth = paren_depth.saturating_add(1),
            ')' => paren_depth = paren_depth.saturating_sub(1),
            '{' => {
                depth = depth.saturating_add(1);
                if depth > max_depth_seen {
                    max_depth_seen = depth;
                }
                if depth > limits.max_depth {
                    return Err(ProtocolError::GraphQlDepthExceeded {
                        max_depth: limits.max_depth,
                    });
                }
            }
            '}' => {
                if depth == 0 {
                    return Err(ProtocolError::GraphQlMalformed);
                }
                depth -= 1;
            }
            ':' if depth > 0 && paren_depth == 0 => {
                aliases_seen = aliases_seen.saturating_add(1);
                if aliases_seen > limits.max_aliases {
                    return Err(ProtocolError::GraphQlAliasLimitExceeded {
                        max_aliases: limits.max_aliases,
                    });
                }
            }
            _ => {}
        }
    }

    if depth != 0 || in_string {
        return Err(ProtocolError::GraphQlMalformed);
    }

    Ok(GraphQlStats {
        max_depth_seen,
        aliases_seen,
    })
}

/// نتيجة حجز رصيد متكافئ (`Idempotent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationOutcome {
    /// تم تنفيذ الحجز لأول مرة، مع الرصيد المتبقي الجديد.
    Reserved { remaining: u64 },
    /// تم إعادة طلب بنفس مفتاح التكافؤ؛ أُعيدت النتيجة دون خصم مزدوج.
    Replayed { remaining: u64 },
}

#[derive(Debug)]
struct GuardState {
    remaining: u64,
    seen_keys: HashMap<String, u64>,
}

/// حارس حجز ذرّي بمفتاح تكافؤ يمنع تجاوز الحد (Limit Overrun) وسباقات التزامن (Single-Packet Race).
#[derive(Debug)]
pub struct IdempotentReservationGuard {
    state: Mutex<GuardState>,
}

impl IdempotentReservationGuard {
    /// ينشئ حارسًا برصيد أولي محدد.
    pub fn new(initial_balance: u64) -> Self {
        Self {
            state: Mutex::new(GuardState {
                remaining: initial_balance,
                seen_keys: HashMap::new(),
            }),
        }
    }

    /// يحجز مبلغًا بشكل ذرّي؛ إذا تكرّر `idempotency_key` بنفس المبلغ لا يُخصم مجددًا.
    pub fn reserve(
        &self,
        idempotency_key: &str,
        amount: u64,
    ) -> Result<ReservationOutcome, ProtocolError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ProtocolError::StatePoisoned)?;
        if let Some(&prev_amount) = guard.seen_keys.get(idempotency_key) {
            if prev_amount != amount {
                return Err(ProtocolError::IdempotencyConflict);
            }
            return Ok(ReservationOutcome::Replayed {
                remaining: guard.remaining,
            });
        }

        if amount > guard.remaining {
            return Err(ProtocolError::LimitOverrun);
        }

        guard.remaining -= amount;
        guard.seen_keys.insert(idempotency_key.to_string(), amount);
        Ok(ReservationOutcome::Reserved {
            remaining: guard.remaining,
        })
    }

    /// يعيد الرصيد المتبقي الحالي.
    pub fn remaining(&self) -> Result<u64, ProtocolError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| ProtocolError::StatePoisoned)?;
        Ok(guard.remaining)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn ssrf_guard_blocks_private_imds_and_ipv4_mapped_ipv6() {
        let blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
        ];
        for raw in blocked {
            let ip = IpAddr::from_str(raw).unwrap();
            assert!(!is_safe_ssrf_ip(ip), "expected SSRF guard to block {raw}");
        }

        let allowed = [
            "93.184.216.34",
            "1.1.1.1",
            "2606:2800:220:1:248:1893:25c8:1946",
        ];
        for raw in allowed {
            let ip = IpAddr::from_str(raw).unwrap();
            assert!(is_safe_ssrf_ip(ip), "expected SSRF guard to allow {raw}");
        }
    }

    #[test]
    fn open_redirect_validator_blocks_bypasses() {
        let allowed = ["app.example.com", "docs.example.com"];
        assert_eq!(
            validate_safe_redirect("/dashboard?tab=security", &allowed).unwrap(),
            "/dashboard?tab=security"
        );
        assert_eq!(
            validate_safe_redirect("https://docs.example.com/guide", &allowed).unwrap(),
            "https://docs.example.com/guide"
        );

        for bad in [
            "//evil.com",
            "/\\evil.com",
            "javascript:alert(1)",
            "https://evil.com/phish",
            "https://app.example.com@evil.com",
            "http://app.example.com/downgrade",
        ] {
            assert_eq!(
                validate_safe_redirect(bad, &allowed),
                Err(ProtocolError::UnsafeRedirect),
                "expected redirect to reject {bad}"
            );
        }
    }

    #[test]
    fn graphql_budget_blocks_deep_nesting_and_alias_batching() {
        let limits = GraphQlLimits {
            max_depth: 3,
            max_aliases: 2,
        };
        let ok = "query { user(id: 1) { name email } }";
        let stats = check_graphql_budget(ok, limits).unwrap();
        assert_eq!(stats.max_depth_seen, 2);
        assert_eq!(stats.aliases_seen, 0);

        let too_deep = "query { a { b { c { d } } } }";
        assert_eq!(
            check_graphql_budget(too_deep, limits),
            Err(ProtocolError::GraphQlDepthExceeded { max_depth: 3 })
        );

        let alias_dos = "mutation { a1: login a2: login a3: login }";
        assert_eq!(
            check_graphql_budget(alias_dos, limits),
            Err(ProtocolError::GraphQlAliasLimitExceeded { max_aliases: 2 })
        );
    }

    #[test]
    fn idempotent_reservation_prevents_concurrent_limit_overrun() {
        let guard = Arc::new(IdempotentReservationGuard::new(100));
        let mut handles = Vec::new();
        for i in 0..8 {
            let g = Arc::clone(&guard);
            handles.push(thread::spawn(move || g.reserve(&format!("req-{i}"), 30)));
        }

        let mut reserved_count = 0usize;
        let mut overrun_count = 0usize;
        for h in handles {
            match h.join().unwrap() {
                Ok(ReservationOutcome::Reserved { .. }) => reserved_count += 1,
                Err(ProtocolError::LimitOverrun) => overrun_count += 1,
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
        // Only 3 * 30 = 90 fits in 100
        assert_eq!(reserved_count, 3);
        assert_eq!(overrun_count, 5);
        assert_eq!(guard.remaining().unwrap(), 10);

        // Replaying an existing key does not double-charge
        let replay = guard.reserve("req-0", 30);
        if let Ok(outcome) = replay {
            assert_eq!(outcome, ReservationOutcome::Replayed { remaining: 10 });
        }
    }
}
