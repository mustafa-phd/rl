//! مثال المستوى 1 (درسا 1.1 و1.2): المتغيرات، الثبات، الأنواع الأساسية، الدوال، والتحكم في المسار.
//!
//! شغّله عبر:
//! `cargo run --manifest-path examples/Cargo.toml -p level-01-basics`

#![forbid(unsafe_code)]

const MAX_RETRIES: u8 = 3;

fn classify_status(code: u16) -> &'static str {
    match code {
        200..=299 => "ok",
        400..=499 => "client_error",
        500..=599 => "server_error",
        _ => "other",
    }
}

fn parse_port(raw: &str) -> (bool, u16) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (false, 0);
    }
    let mut acc: u32 = 0;
    for &b in trimmed.as_bytes() {
        if !b.is_ascii_digit() {
            return (false, 0);
        }
        acc = acc * 10 + (b - b'0') as u32;
        if acc > u16::MAX as u32 {
            return (false, 0);
        }
    }
    if acc == 0 {
        return (false, 0);
    }
    (true, acc as u16)
}

fn count_even_and_sum(nums: &[i32]) -> (usize, i32) {
    let mut even_count = 0usize;
    let mut total = 0i32;
    for &n in nums {
        if n % 2 == 0 {
            even_count += 1;
        }
        total += n;
    }
    (even_count, total)
}

fn main() {
    // 1. المتغيرات، الثبات، التظليل (Shadowing)، والأنواع الأساسية
    let service_name: &str = "auth-gateway";
    let mut attempts: u8 = 0;
    attempts += 1;

    let raw_limit = "4096";
    let (limit_ok, raw_limit_u16) = parse_port(raw_limit);
    let raw_limit: usize = raw_limit_u16 as usize;

    // 2. المصفوفات والصفوف (Arrays & Tuples)
    let latency_ms: [i32; 4] = [15, 22, 18, 30];
    let endpoint: (&str, u16) = (service_name, 8_443);
    let (host, port) = endpoint;

    // 3. الدوال والتعبيرات و match
    let status_label = classify_status(201);
    let (port_ok, parsed_port) = parse_port("8443");
    let (even_count, total_ms) = count_even_and_sum(&latency_ms);

    // 4. حلقة بحدّ واضح باستخدام الثابت MAX_RETRIES
    let mut remaining = MAX_RETRIES - attempts;
    while remaining > 0 {
        remaining -= 1;
    }

    println!("service={host} port={port} limit={raw_limit} status={status_label}");
    // service=auth-gateway port=8443 limit=4096 status=ok
    println!("parsed_port=({port_ok}, {parsed_port}) even_count={even_count} total_ms={total_ms}");
    // parsed_port=(true, 8443) even_count=3 total_ms=85

    assert!(limit_ok);
    assert_eq!(raw_limit, 4_096);
    assert_eq!(status_label, "ok");
    assert_eq!((port_ok, parsed_port), (true, 8_443));
    assert_eq!((even_count, total_ms), (3, 85));
    assert_eq!(remaining, 0);
    println!("level-01-basics (main): all checks passed.");
}
