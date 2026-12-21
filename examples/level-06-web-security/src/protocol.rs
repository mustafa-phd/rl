//! دفاعات البروتوكولات: SSRF، Open Redirect، ميزانية GraphQL، والتكافؤ ضد سباقات التزامن (الدرسان 6.5 و 6.6).
//!
//! يضمّ هذا النموذج:
//! - [`is_safe_ssrf_ip`] و [`validate_ssrf_socket_addr`]: منع SSRF عبر رفض الشبكات الخاصة،
//!   العنوان الحلقي، بيانات السحابة (`169.254.169.254`)، نطاقات IPv6 المحلية، وعناوين IPv4-mapped IPv6.
//! - [`validate_safe_redirect`]: منع Open Redirect بما فيها `//evil.com` و `/\evil.com` و `javascript:`.
//! - [`check_graphql_budget`]: فرض سقف لعمق التداخل وعدد الأسماء المستعارة ضد GraphQL DoS.
//! - [`IdempotentReservationGuard`]: حارس ذرّي بمفتاح تكافؤ (`Idempotency Key`) يمنع تجاوز الحد في سباقات التزامن.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use thiserror::Error;

const DEFAULT_MAX_SEEN_KEYS: usize = 10_000;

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
    #[error("reservation requires a non-empty idempotency key and amount > 0")]
    InvalidReservation,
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
    // Global Unicast allowlist: require 2000::/3 so non-global space (loopback, unspecified,
    // ULA, link-local, site-local, multicast, NAT64, discard, IPv4-compatible, and SIIT
    // ::ffff:0:0/96) fails closed.
    if (segs[0] & 0xe000) != 0x2000 {
        return false;
    }

    // Exclude reserved/special-purpose sub-ranges inside 2000::/3:
    // - 2001::/32 (Teredo)
    // - 2001:2::/48 (benchmarking)
    // - 2001:10::/28 & 2001:20::/28 (ORCHID / ORCHIDv2)
    // - 2001:db8::/32 & 3fff::/20 (documentation)
    // - 2002::/16 (6to4)
    let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
    let is_benchmarking = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000;
    let is_orchid =
        segs[0] == 0x2001 && ((segs[1] & 0xfff0) == 0x0010 || (segs[1] & 0xfff0) == 0x0020);
    let is_documentation = (segs[0] == 0x2001 && segs[1] == 0x0db8)
        || (segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000);
    let is_6to4 = segs[0] == 0x2002;

    !(is_teredo || is_benchmarking || is_orchid || is_documentation || is_6to4)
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
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let Some(host) = parse_authority_host(authority) else {
        return Err(ProtocolError::UnsafeRedirect);
    };
    if allowed_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(host))
    {
        Ok(target)
    } else {
        Err(ProtocolError::UnsafeRedirect)
    }
}

fn parse_authority_host(authority: &str) -> Option<&str> {
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() || port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        Some(host)
    } else {
        Some(authority)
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
///
/// ملاحظة معمارية: يعمل هذا الحارس كمرشّح معجمي قبل المحلّل (pre-parser lexical guard) ويفرض
/// سقف `limits.max_depth` على كلٍّ من عمق التحديدات (`selection sets`) وعمق كائنات الإدخال
/// (`input objects`) داخل الوسائط؛ وفي الإنتاج يجب إقرانه بالتحقق على مستوى شجرة AST بعد توسعة
/// المقاطع (`fragment expansion`) لمنع التفافات التداخل عبر المقاطع الدائرية أو المتداخلة.
pub fn check_graphql_budget(
    query: &str,
    limits: GraphQlLimits,
) -> Result<GraphQlStats, ProtocolError> {
    let mut depth: usize = 0;
    let mut max_depth_seen: usize = 0;
    let mut aliases_seen: usize = 0;
    let mut paren_depth: usize = 0;
    let mut input_obj_depth: usize = 0;
    let mut in_string = false;
    let mut in_block_string = false;
    let mut escaped = false;
    let mut in_comment = false;

    let bytes = query.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];

        if in_comment {
            if b == b'\n' || b == b'\r' {
                in_comment = false;
            }
            i += 1;
            continue;
        }

        if in_block_string {
            if bytes[i..].starts_with(b"\\\"\"\"") {
                i += 4;
                continue;
            }
            if bytes[i..].starts_with(b"\"\"\"") {
                in_block_string = false;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }

        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if bytes[i..].starts_with(b"\"\"\"") {
            in_block_string = true;
            i += 3;
            continue;
        }

        match b {
            b'#' => in_comment = true,
            b'"' => in_string = true,
            b'(' => paren_depth = paren_depth.saturating_add(1),
            b')' => {
                if paren_depth == 0 || input_obj_depth != 0 {
                    return Err(ProtocolError::GraphQlMalformed);
                }
                paren_depth -= 1;
            }
            b'{' => {
                if paren_depth > 0 {
                    input_obj_depth = input_obj_depth.saturating_add(1);
                    if input_obj_depth > limits.max_depth {
                        return Err(ProtocolError::GraphQlDepthExceeded {
                            max_depth: limits.max_depth,
                        });
                    }
                } else {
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
            }
            b'}' => {
                if paren_depth > 0 {
                    if input_obj_depth == 0 {
                        return Err(ProtocolError::GraphQlMalformed);
                    }
                    input_obj_depth -= 1;
                } else {
                    if depth == 0 {
                        return Err(ProtocolError::GraphQlMalformed);
                    }
                    depth -= 1;
                }
            }
            b':' if depth > 0 && paren_depth == 0 => {
                aliases_seen = aliases_seen.saturating_add(1);
                if aliases_seen > limits.max_aliases {
                    return Err(ProtocolError::GraphQlAliasLimitExceeded {
                        max_aliases: limits.max_aliases,
                    });
                }
            }
            _ => {}
        }

        i += 1;
    }

    if depth != 0 || paren_depth != 0 || input_obj_depth != 0 || in_string || in_block_string {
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
    max_keys: usize,
    seen_keys: HashMap<String, u64>,
    key_order: VecDeque<String>,
}

/// حارس حجز ذرّي بمفتاح تكافؤ يمنع تجاوز الحد (Limit Overrun) وسباقات التزامن (Single-Packet Race).
#[derive(Debug)]
pub struct IdempotentReservationGuard {
    state: Mutex<GuardState>,
}

impl IdempotentReservationGuard {
    /// ينشئ حارسًا برصيد أولي محدد وسقف افتراضي لعدد المفاتيح المخزَّنة.
    pub fn new(initial_balance: u64) -> Self {
        Self::with_max_keys(initial_balance, DEFAULT_MAX_SEEN_KEYS)
    }

    /// ينشئ حارسًا برصيد أولي محدد وسقف صريح لعدد مفاتيح التكافؤ المخزَّنة لمنع نمو الذاكرة بلا حد.
    pub fn with_max_keys(initial_balance: u64, max_keys: usize) -> Self {
        Self {
            state: Mutex::new(GuardState {
                remaining: initial_balance,
                max_keys: max_keys.max(1),
                seen_keys: HashMap::new(),
                key_order: VecDeque::new(),
            }),
        }
    }

    /// يحجز مبلغًا بشكل ذرّي؛ إذا تكرّر `idempotency_key` بنفس المبلغ لا يُخصم مجددًا.
    pub fn reserve(
        &self,
        idempotency_key: &str,
        amount: u64,
    ) -> Result<ReservationOutcome, ProtocolError> {
        if idempotency_key.is_empty() || amount == 0 {
            return Err(ProtocolError::InvalidReservation);
        }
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

        while guard.seen_keys.len() >= guard.max_keys {
            if let Some(oldest) = guard.key_order.pop_front() {
                guard.seen_keys.remove(&oldest);
            } else {
                break;
            }
        }

        guard.remaining -= amount;
        let key_owned = idempotency_key.to_string();
        guard.seen_keys.insert(key_owned.clone(), amount);
        guard.key_order.push_back(key_owned);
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

    /// يعيد عدد مفاتيح التكافؤ المخزَّنة حاليًا.
    pub fn tracked_keys_len(&self) -> Result<usize, ProtocolError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| ProtocolError::StatePoisoned)?;
        Ok(guard.seen_keys.len())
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
            "0.1.2.3",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "100::1",
            "::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::127.0.0.1",
            "2002:7f00:0001::1",
            "2001:0000::1",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
            "::ffff:0:169.254.169.254",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "3fff::1",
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
        assert_eq!(
            validate_safe_redirect("https://docs.example.com:443/guide?v=1#top", &allowed).unwrap(),
            "https://docs.example.com:443/guide?v=1#top"
        );
        assert_eq!(
            validate_safe_redirect("https://docs.example.com?next=1", &allowed).unwrap(),
            "https://docs.example.com?next=1"
        );

        for bad in [
            "//evil.com",
            "/\\evil.com",
            "javascript:alert(1)",
            "https://evil.com/phish",
            "https://app.example.com@evil.com",
            "https://app.example.com?@evil.com",
            "https://evil.com?app.example.com",
            "https://evil.com#app.example.com",
            "https://app.example.com:notaport/guide",
            "https://app.example.com:99999/guide",
            "https://app.example.com:0/guide",
            "https://app.example.com:/guide",
            "https://app.example.com:443:80/guide",
            "https://app.example.com\r\n/guide",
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

        // Valid triple-quoted block string with escaped \""" and braces inside
        let block_str_ok =
            r#"query { user(bio: """hello \""" { { { a1: x a2: y a3: z""") { id } }"#;
        let block_stats = check_graphql_budget(block_str_ok, limits).unwrap();
        assert_eq!(block_stats.max_depth_seen, 2);
        assert_eq!(block_stats.aliases_seen, 0);

        // Bounded input object within limits.max_depth does not inflate selection depth
        let input_obj_ok = "query { user(filter: { a: { b: { c: 1 } } }) { name } }";
        let input_stats = check_graphql_budget(input_obj_ok, limits).unwrap();
        assert_eq!(input_stats.max_depth_seen, 2);
        assert_eq!(input_stats.aliases_seen, 0);

        // Over-deep input object exceeding limits.max_depth is rejected
        let input_obj_too_deep = "query { user(filter: { a: { b: { c: { d: 1 } } } }) { name } }";
        assert_eq!(
            check_graphql_budget(input_obj_too_deep, limits),
            Err(ProtocolError::GraphQlDepthExceeded { max_depth: 3 })
        );

        // Unclosed block string rejected
        let unclosed_block = r#"query { user(bio: """unclosed) { id } }"#;
        assert_eq!(
            check_graphql_budget(unclosed_block, limits),
            Err(ProtocolError::GraphQlMalformed)
        );

        // Unclosed '(' attempting to hide alias batching rejected
        let unclosed_paren = "query { user(id: 1 { a1: x a2: x a3: x } }";
        assert_eq!(
            check_graphql_budget(unclosed_paren, limits),
            Err(ProtocolError::GraphQlMalformed)
        );

        // Extra closing ')' rejected
        let extra_paren = "query { user(id: 1)) { id } }";
        assert_eq!(
            check_graphql_budget(extra_paren, limits),
            Err(ProtocolError::GraphQlMalformed)
        );
    }

    #[test]
    fn idempotent_reservation_prevents_concurrent_limit_overrun() {
        let guard = Arc::new(IdempotentReservationGuard::new(100));
        let mut handles = Vec::new();
        for i in 0..8 {
            let g = Arc::clone(&guard);
            let key = format!("req-{i}");
            handles.push(thread::spawn(move || {
                let res = g.reserve(&key, 30);
                (key, res)
            }));
        }

        let mut reserved_count = 0usize;
        let mut overrun_count = 0usize;
        let mut winning_key: Option<String> = None;
        for h in handles {
            let (key, outcome) = h.join().unwrap();
            match outcome {
                Ok(ReservationOutcome::Reserved { .. }) => {
                    reserved_count += 1;
                    if winning_key.is_none() {
                        winning_key = Some(key);
                    }
                }
                Err(ProtocolError::LimitOverrun) => overrun_count += 1,
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
        // Only 3 * 30 = 90 fits in 100
        assert_eq!(reserved_count, 3);
        assert_eq!(overrun_count, 5);
        assert_eq!(guard.remaining().unwrap(), 10);

        // Replaying a captured winning key deterministically returns Replayed
        let winner = winning_key.expect("at least one thread must reserve");
        assert_eq!(
            guard.reserve(&winner, 30).unwrap(),
            ReservationOutcome::Replayed { remaining: 10 }
        );
    }

    #[test]
    fn idempotent_reservation_guard_bounds_tracked_keys() {
        let guard = IdempotentReservationGuard::with_max_keys(100, 3);
        for i in 0..5 {
            assert!(guard.reserve(&format!("k-{i}"), 10).is_ok());
        }
        assert_eq!(guard.tracked_keys_len().unwrap(), 3);
        assert_eq!(guard.remaining().unwrap(), 50);
        // Most recent key is still tracked for replay
        assert_eq!(
            guard.reserve("k-4", 10).unwrap(),
            ReservationOutcome::Replayed { remaining: 50 }
        );
    }

    #[test]
    fn idempotent_reservation_rejects_zero_amount_and_empty_key_without_eviction() {
        let guard = IdempotentReservationGuard::with_max_keys(100, 2);
        assert_eq!(
            guard.reserve("k-1", 40).unwrap(),
            ReservationOutcome::Reserved { remaining: 60 }
        );
        assert_eq!(
            guard.reserve("k-2", 60).unwrap(),
            ReservationOutcome::Reserved { remaining: 0 }
        );

        // Zero-amount and empty-key attempts fail without mutating seen_keys/key_order
        assert_eq!(
            guard.reserve("zero-1", 0),
            Err(ProtocolError::InvalidReservation)
        );
        assert_eq!(
            guard.reserve("zero-2", 0),
            Err(ProtocolError::InvalidReservation)
        );
        assert_eq!(
            guard.reserve("", 10),
            Err(ProtocolError::InvalidReservation)
        );
        assert_eq!(guard.reserve("", 0), Err(ProtocolError::InvalidReservation));

        // Earlier keys remain intact and still replay cleanly
        assert_eq!(guard.tracked_keys_len().unwrap(), 2);
        assert_eq!(guard.remaining().unwrap(), 0);
        assert_eq!(
            guard.reserve("k-1", 40).unwrap(),
            ReservationOutcome::Replayed { remaining: 0 }
        );
        assert_eq!(
            guard.reserve("k-2", 60).unwrap(),
            ReservationOutcome::Replayed { remaining: 0 }
        );
    }
}
