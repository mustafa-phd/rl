use super::*;

#[test]
fn redacted_preview_from_raw_redacts_secrets_in_malformed_lines() {
    let cases = [
        (
            "Authorization: Bearer eyJhbGci.super_secret_jwt.999",
            "eyJhbGci.super_secret_jwt.999",
        ),
        (
            "malformed api_key=sk_live_9876543210 ok=1",
            "sk_live_9876543210",
        ),
        (
            "corrupted password=hunter2_secret_pass",
            "hunter2_secret_pass",
        ),
        (
            r#"{"secret":"json_malformed_secret_42","x":1"#,
            "json_malformed_secret_42",
        ),
    ];

    for (raw, secret) in cases {
        let preview = RedactedPreview::from_raw(raw, 128);
        assert!(
            !preview.as_str().contains(secret),
            "raw secret `{secret}` leaked in preview: {}",
            preview.as_str()
        );
        assert!(
            preview.as_str().contains("[REDACTED]"),
            "expected [REDACTED] marker in preview: {}",
            preview.as_str()
        );
        assert_eq!(preview.to_string(), preview.as_str());
    }
}

#[test]
fn redacted_preview_respects_multibyte_utf8_boundaries_without_panicking() {
    let malformed_utf8 = "ع🦀 secret=top_secret_value سلام";
    for max_bytes in 0..=malformed_utf8.len() + 4 {
        let preview = RedactedPreview::from_raw(malformed_utf8, max_bytes);
        assert!(preview.as_str().len() <= max_bytes);
        assert!(!preview.as_str().contains("top_secret_value"));
    }

    let clean_utf8 = "ع🦀!";
    assert_eq!(RedactedPreview::from_raw(clean_utf8, 0).as_str(), "");
    assert_eq!(RedactedPreview::from_raw(clean_utf8, 1).as_str(), "");
    assert_eq!(RedactedPreview::from_raw(clean_utf8, 2).as_str(), "ع");
    assert_eq!(RedactedPreview::from_raw(clean_utf8, 5).as_str(), "ع");
    assert_eq!(RedactedPreview::from_raw(clean_utf8, 6).as_str(), "ع🦀");
    assert_eq!(RedactedPreview::from_raw(clean_utf8, 7).as_str(), "ع🦀!");
}

#[test]
fn redacted_preview_from_redacted_truncates_borrowed_and_owned() {
    let borrowed = RedactedPreview::from_redacted(Cow::Borrowed("سلام 🦀"), 5);
    assert_eq!(borrowed.as_str(), "سل");

    let owned =
        RedactedPreview::from_redacted(Cow::Owned(String::from("token=[REDACTED] سلام")), 16);
    assert_eq!(owned.as_str(), "token=[REDACTED]");
}

#[test]
fn format_line_report_never_leaks_secrets_in_malformed_or_valid_branches() {
    let mut summary = ScanSummary::default();

    let malformed_bearer = "NOT_A_PIPE_LINE Authorization: Bearer tok_secret_abc123";
    let malformed_report = summary.format_line_report(0, malformed_bearer, 96);
    assert!(malformed_report.contains("line[0] malformed"));
    assert!(!malformed_report.contains("tok_secret_abc123"));
    assert!(malformed_report.contains("[REDACTED]"));

    let malformed_bad_level = "BOGUS|auth-svc|api_key=k_secret_999 password=pw_secret_888";
    let bad_level_report = summary.format_line_report(1, malformed_bad_level, 96);
    assert!(bad_level_report.contains("line[1] malformed"));
    assert!(!bad_level_report.contains("k_secret_999"));
    assert!(!bad_level_report.contains("pw_secret_888"));
    assert!(bad_level_report.contains("[REDACTED]"));

    let valid_secret = "AUDIT|auth-svc|password=valid_secret_777";
    let valid_report = summary.format_line_report(2, valid_secret, 96);
    assert!(valid_report.contains("line[2] level=AUDIT service=auth-svc redacted=true"));
    assert!(!valid_report.contains("valid_secret_777"));
    assert!(valid_report.contains("[REDACTED]"));

    assert_eq!(summary.line_count, 3);
    assert_eq!(summary.valid_lines, 1);
    assert_eq!(summary.malformed_lines, 2);
    assert_eq!(summary.redacted_lines, 1);
}

#[test]
fn scan_reader_bounded_handles_non_utf8_and_enforces_line_limit() {
    let raw = b"INFO|auth-svc|ok \xff\xfe\r\nWARN|api|slow\n";
    let summary = scan_reader_bounded(io::BufReader::new(&raw[..]), 64, 64).unwrap();
    assert_eq!(summary.line_count, 2);
    assert_eq!(summary.valid_lines, 2);
    assert_eq!(summary.malformed_lines, 0);

    let oversized = b"INFO|auth-svc|0123456789abcdef\n";
    let err = scan_reader_bounded(io::BufReader::new(&oversized[..]), 64, 16).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    let unbounded = b"INFO|auth-svc|0123456789abcdef";
    let err = scan_reader_bounded(io::BufReader::new(&unbounded[..]), 64, 16).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    let err_zero = scan_reader_bounded(io::BufReader::new(&raw[..]), 64, 0).unwrap_err();
    assert_eq!(err_zero.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn scan_reader_bounded_handles_exact_limit_lf_crlf_eof_bare_cr_and_over_limit() {
    // Payload length = 12 bytes ("INFO|api|123")
    for input in [
        b"INFO|api|123\n".as_slice(),
        b"INFO|api|123\r\n".as_slice(),
        b"INFO|api|123".as_slice(),
        b"INFO|api|12\r".as_slice(),
    ] {
        let summary = scan_reader_bounded(io::BufReader::new(input), 64, 12).unwrap();
        assert_eq!(summary.line_count, 1);
        assert_eq!(summary.valid_lines, 1);
    }

    // max_line_bytes + 1 rejected for LF, CRLF, EOF, and bare CR at EOF
    for oversized in [
        b"INFO|api|1234\n".as_slice(),
        b"INFO|api|1234\r\n".as_slice(),
        b"INFO|api|1234".as_slice(),
        b"INFO|api|123\r".as_slice(),
    ] {
        let err = scan_reader_bounded(io::BufReader::new(oversized), 64, 12).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}

#[test]
fn service_field_secrets_are_redacted_in_record_report_and_summary() {
    let line = "INFO|token=super_secret_123|ok";
    let record = LogRecord::parse_and_redact(line).expect("valid record");
    assert_eq!(record.level(), LogLevel::Info);
    assert_eq!(record.service(), "token=[REDACTED]");
    assert_eq!(record.message(), "ok");
    assert!(record.is_redacted());
    assert_eq!(record.preview(16).as_str(), "ok");
    assert_eq!(RedactedPreview::from_record(&record, 16).as_str(), "ok");

    let mut summary = ScanSummary::default();
    let report = summary.format_line_report(0, line, 64);
    assert!(!report.contains("super_secret_123"));
    assert!(report.contains("service=token=[REDACTED]"));
    assert!(report.contains("redacted=true"));
    assert_eq!(summary.redacted_lines, 1);
    assert_eq!(summary.counts_by_service.get("token=[REDACTED]"), Some(&1));
    assert!(
        summary
            .counts_by_service
            .keys()
            .all(|k| !k.contains("super_secret_123"))
    );
}

#[test]
fn scan_summary_caps_tracked_services_and_counts_overflow_hits() {
    let mut summary = ScanSummary::with_max_services(2);
    assert_eq!(summary.max_tracked_services(), 2);

    summary.record_line_silent("INFO|svc-a|hello");
    summary.record_line_silent("INFO|svc-b|hello");
    summary.record_line_silent("INFO|svc-a|again");
    summary.record_line_silent("WARN|svc-c|overflow-1");
    summary.record_line_silent("ERROR|svc-d|overflow-2");

    assert_eq!(summary.valid_lines, 5);
    assert_eq!(summary.counts_by_service.len(), 2);
    assert_eq!(summary.counts_by_service.get("svc-a"), Some(&2));
    assert_eq!(summary.counts_by_service.get("svc-b"), Some(&1));
    assert!(!summary.counts_by_service.contains_key("svc-c"));
    assert!(!summary.counts_by_service.contains_key("svc-d"));
    assert_eq!(summary.overflow_service_hits, 2);
}
