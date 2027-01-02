//! اختبارات تكامل تختبر الواجهة العامة (`pub`) لـ `level-03-core-lib` كمستهلك خارجي.

#![cfg(test)]
mod common;

use std::io::{BufReader, BufWriter};

use level_03_core_lib::{
    ConfigError, ServiceConfig, build_token, filter_lines, is_expired, parse_port, percent,
};

#[test]
fn builds_service_config_and_rejects_privileged_port() {
    let cfg = ServiceConfig::new("0.0.0.0", "9090").expect("منفذ صالح");
    assert_eq!(cfg.host(), "0.0.0.0");
    assert_eq!(cfg.port(), 9090);

    let err = parse_port("22").unwrap_err();
    assert!(matches!(err, ConfigError::OutOfRange(22)));
}

#[test]
fn public_token_and_percent_api() {
    assert_eq!(build_token("  Ops "), "tok:ops");
    assert_eq!(percent(50, 200), Some(25));
    assert_eq!(percent(10, 0), None);
}

#[test]
fn trait_based_clock_and_stream_filtering() {
    assert!(!is_expired(200, &common::FixedClock::new(199)));
    assert!(is_expired(200, &common::FixedClock::new(200)));

    let mut out = Vec::new();
    let matched = filter_lines(
        BufReader::new(common::sample_log()),
        BufWriter::new(&mut out),
        "ERROR",
    )
    .expect("تصفية التدفق");

    assert_eq!(matched, 2);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "ERROR connection reset\nERROR timeout\n"
    );
}

#[cfg(feature = "serde")]
#[test]
fn service_config_implements_serde_when_feature_enabled() {
    fn assert_serde<T: serde::Serialize + for<'de> serde::Deserialize<'de>>() {}
    assert_serde::<ServiceConfig>();
}
