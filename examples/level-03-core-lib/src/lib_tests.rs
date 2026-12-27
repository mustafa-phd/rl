use super::*;
use std::error::Error;
use std::io::{BufReader, BufWriter};
use ttl_store::FailingClock;

#[test]
fn normalizes_private_user_name() {
    assert_eq!(normalize_user("  RuStAcEaN \n"), "rustacean");
}

#[test]
fn parse_port_variants_and_error_source() {
    assert_eq!(parse_port("8443").unwrap(), 8443);
    assert!(matches!(parse_port("   "), Err(ConfigError::EmptyInput)));
    assert!(matches!(
        parse_port("443"),
        Err(ConfigError::OutOfRange(443))
    ));

    let err = parse_port("abc").unwrap_err();
    assert!(matches!(err, ConfigError::InvalidPort(_)));
    assert_eq!(err.to_string(), "منفذ غير رقمي");
    assert!(
        err.source().is_some(),
        "يجب أن يحافظ #[from] على Error::source()"
    );
}

#[test]
fn clock_expiration_boundary() {
    assert!(!is_expired(100, &FixedClock::new(99)));
    assert!(is_expired(100, &FixedClock::new(100)));
    assert!(is_expired(100, &FixedClock::new(500)));
}

#[test]
fn is_expired_fails_closed_when_clock_errors() {
    assert!(is_expired(u64::MAX, &FailingClock::before_unix_epoch()));
    assert!(is_expired(u64::MAX, &FailingClock::unavailable()));
}

#[test]
fn percent_handles_zero_and_normal_values() {
    assert_eq!(percent(1, 0), None);
    assert_eq!(percent(0, 0), None);
    assert_eq!(percent(0, u64::MAX), Some(0));
    assert_eq!(percent(3, 4), Some(75));
    assert_eq!(percent(u64::MAX, u64::MAX), Some(100));
    assert_eq!(percent(u64::MAX, 1), None);
}

#[test]
fn filter_lines_in_memory() {
    let data = b"INFO started\r\nWARN slow\nERROR crashed\r\nERROR timeout";
    let mut out = Vec::new();
    let n = filter_lines(BufReader::new(&data[..]), BufWriter::new(&mut out), "ERROR").unwrap();
    assert_eq!(n, 2);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "ERROR crashed\nERROR timeout\n"
    );
}

#[test]
fn filter_lines_bounded_handles_non_utf8_and_enforces_line_limit() {
    let raw = b"INFO \xff\xfe ok\nERROR bad\xffbyte\n";
    let mut out = Vec::new();
    let n = filter_lines_bounded(
        BufReader::new(&raw[..]),
        BufWriter::new(&mut out),
        "ERROR",
        64,
    )
    .unwrap();
    assert_eq!(n, 1);
    assert_eq!(String::from_utf8(out).unwrap(), "ERROR bad\u{FFFD}byte\n");

    let exact = b"ERROR 1234\n";
    let mut out_exact = Vec::new();
    assert_eq!(
        filter_lines_bounded(
            BufReader::new(&exact[..]),
            BufWriter::new(&mut out_exact),
            "ERROR",
            10,
        )
        .unwrap(),
        1
    );

    let too_long = b"ERROR 12345\n";
    let err = filter_lines_bounded(
        BufReader::new(&too_long[..]),
        BufWriter::new(Vec::new()),
        "ERROR",
        10,
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    let unbounded = b"ERROR 1234567890";
    let err = filter_lines_bounded(
        BufReader::new(&unbounded[..]),
        BufWriter::new(Vec::new()),
        "ERROR",
        10,
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    let err_zero = filter_lines_bounded(
        BufReader::new(&exact[..]),
        BufWriter::new(Vec::new()),
        "ERROR",
        0,
    )
    .unwrap_err();
    assert_eq!(err_zero.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn filter_lines_bounded_handles_exact_limit_crlf_lf_eof_bare_cr_and_over_limit() {
    // Exact-limit LF (10 bytes payload + \n)
    let mut out = Vec::new();
    assert_eq!(
        filter_lines_bounded(
            BufReader::new(&b"ERROR 1234\n"[..]),
            BufWriter::new(&mut out),
            "ERROR",
            10,
        )
        .unwrap(),
        1
    );
    assert_eq!(out, b"ERROR 1234\n");

    // Exact-limit CRLF (10 bytes payload + \r\n)
    out.clear();
    assert_eq!(
        filter_lines_bounded(
            BufReader::new(&b"ERROR 1234\r\n"[..]),
            BufWriter::new(&mut out),
            "ERROR",
            10,
        )
        .unwrap(),
        1
    );
    assert_eq!(out, b"ERROR 1234\n");

    // Exact-limit EOF (10 bytes payload, no terminator)
    out.clear();
    assert_eq!(
        filter_lines_bounded(
            BufReader::new(&b"ERROR 1234"[..]),
            BufWriter::new(&mut out),
            "ERROR",
            10,
        )
        .unwrap(),
        1
    );
    assert_eq!(out, b"ERROR 1234\n");

    // Bare CR at EOF is preserved as part of payload (never stripped without \n)
    out.clear();
    assert_eq!(
        filter_lines_bounded(
            BufReader::new(&b"ERROR 123\r"[..]),
            BufWriter::new(&mut out),
            "ERROR",
            10,
        )
        .unwrap(),
        1
    );
    assert_eq!(out, b"ERROR 123\r\n");

    // max_line_bytes + 1 rejected for LF, CRLF, EOF, and bare CR at EOF
    for oversized in [
        b"ERROR 12345\n".as_slice(),
        b"ERROR 12345\r\n".as_slice(),
        b"ERROR 12345".as_slice(),
        b"ERROR 1234\r".as_slice(),
    ] {
        let err = filter_lines_bounded(
            BufReader::new(oversized),
            BufWriter::new(Vec::new()),
            "ERROR",
            10,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}

#[test]
fn service_config_new_rejects_empty_host() {
    assert!(matches!(
        ServiceConfig::new("", "8080"),
        Err(ConfigError::EmptyInput)
    ));
    assert!(matches!(
        ServiceConfig::new("   ", "8080"),
        Err(ConfigError::EmptyInput)
    ));
}

#[cfg(feature = "serde")]
#[test]
fn service_config_deserialize_enforces_validation() {
    let valid: ServiceConfig =
        serde_json::from_str(r#"{"host": "127.0.0.1", "port": 8080}"#).unwrap();
    assert_eq!(valid.host(), "127.0.0.1");
    assert_eq!(valid.port(), 8080);
    let roundtrip: ServiceConfig =
        serde_json::from_str(&serde_json::to_string(&valid).unwrap()).unwrap();
    assert_eq!(roundtrip, valid);

    assert!(serde_json::from_str::<ServiceConfig>(r#"{"host": "", "port": 22}"#).is_err());
    assert!(serde_json::from_str::<ServiceConfig>(r#"{"host": "   ", "port": 8080}"#).is_err());
    assert!(serde_json::from_str::<ServiceConfig>(r#"{"host": "127.0.0.1", "port": 22}"#).is_err());
}
