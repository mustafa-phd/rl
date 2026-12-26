use super::*;

#[test]
fn report_derives_type_name() {
    assert_eq!(Report::type_name(), "Report");
}

#[test]
fn parses_cli_arguments() {
    let cli = Cli::try_parse_from([
        "level-03-cli",
        "--pattern",
        "WARN",
        "--port",
        "9000",
        "--json",
    ])
    .expect("تحليل وسيطات CLI");

    assert!(cli.input.is_none());
    assert_eq!(cli.pattern, "WARN");
    assert_eq!(cli.port, "9000");
    assert!(cli.json);
    assert_eq!(cli.max_line_bytes, DEFAULT_MAX_LINE_BYTES);
}

#[test]
fn filters_stream_and_serializes_json_report() {
    let sample = b"INFO ok\nERROR disk full\nERROR timeout\n";
    let mut filtered = Vec::new();
    let report = build_report(
        BufReader::new(&sample[..]),
        BufWriter::new(&mut filtered),
        "ERROR",
        "8080",
        DEFAULT_MAX_LINE_BYTES,
    )
    .expect("بناء التقرير");

    assert_eq!(report.report_type, "Report");
    assert_eq!(report.matched, 2);
    assert_eq!(report.status, "matched");
    assert_eq!(
        String::from_utf8(filtered).unwrap(),
        "ERROR disk full\nERROR timeout\n"
    );

    let serialized = serde_json::to_string(&report).expect("تسلسل JSON");
    let roundtrip: Report = serde_json::from_str(&serialized).expect("فك تسلسل JSON");
    assert_eq!(roundtrip, report);
}

#[test]
fn preserves_anyhow_context_chain_for_invalid_port() {
    let sample = b"INFO ok\n";
    let mut filtered = Vec::new();
    let err = build_report(
        BufReader::new(&sample[..]),
        BufWriter::new(&mut filtered),
        "INFO",
        "80",
        DEFAULT_MAX_LINE_BYTES,
    )
    .unwrap_err();

    let full_chain = format!("{err:#}");
    assert!(full_chain.contains("فشل التحقق من المنفذ '80'"));
    assert!(full_chain.contains("خارج النطاق المسموح"));
}

struct BrokenPipeWriter;

impl Write for BrokenPipeWriter {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
    }
}

#[test]
fn run_stream_discards_matched_lines_in_json_mode_and_streams_plain_text() {
    let sample = b"INFO ok\nERROR disk full\nERROR timeout\n";

    let mut json_out = Vec::new();
    run_stream(
        BufReader::new(&sample[..]),
        BufWriter::new(&mut json_out),
        "ERROR",
        "8080",
        true,
        DEFAULT_MAX_LINE_BYTES,
    )
    .expect("تشغيل وضع JSON");
    let parsed: Report = serde_json::from_slice(&json_out).expect("إخراج JSON صالح بدون أسطر خام");
    assert_eq!(parsed.matched, 2);
    assert_eq!(parsed.status, "matched");

    let mut text_out = Vec::new();
    run_stream(
        BufReader::new(&sample[..]),
        BufWriter::new(&mut text_out),
        "ERROR",
        "8080",
        false,
        DEFAULT_MAX_LINE_BYTES,
    )
    .expect("تشغيل الوضع النصي");
    let text = String::from_utf8(text_out).unwrap();
    assert!(text.starts_with("ERROR disk full\nERROR timeout\n"));
    assert!(text.contains("[Report] port=8080 pattern='ERROR' matched=2 status=matched"));
}

#[test]
fn run_stream_exits_cleanly_on_broken_pipe() {
    let sample = b"ERROR one\nERROR two\n";
    run_stream(
        BufReader::new(&sample[..]),
        BufWriter::new(BrokenPipeWriter),
        "ERROR",
        "8080",
        false,
        DEFAULT_MAX_LINE_BYTES,
    )
    .expect("يجب التعامل مع BrokenPipe كخروج نظيف في الوضع النصي");

    run_stream(
        BufReader::new(&sample[..]),
        BufWriter::new(BrokenPipeWriter),
        "ERROR",
        "8080",
        true,
        DEFAULT_MAX_LINE_BYTES,
    )
    .expect("يجب التعامل مع BrokenPipe كخروج نظيف في وضع JSON");
}

#[test]
fn handles_non_utf8_bytes_without_error_or_panic() {
    let sample = b"INFO \xff\xfe binary noise\nERROR bad \xff\xfe payload\r\nOK tail\n";
    let mut out = Vec::new();
    let report = build_report(
        BufReader::new(&sample[..]),
        BufWriter::new(&mut out),
        "ERROR",
        "8080",
        DEFAULT_MAX_LINE_BYTES,
    )
    .expect("يجب معالجة البايتات غير الصالحة كـ UTF-8 بأمان");

    assert_eq!(report.matched, 1);
    assert_eq!(report.status, "matched");
    let rendered = String::from_utf8(out).expect("المخرج UTF-8 صالح عبر from_utf8_lossy");
    assert_eq!(rendered, "ERROR bad \u{FFFD}\u{FFFD} payload\n");
}

#[test]
fn enforces_max_line_bytes_upper_bound() {
    let exact_limit = b"12345\n";
    let mut out = Vec::new();
    let report = build_report(
        BufReader::new(&exact_limit[..]),
        BufWriter::new(&mut out),
        "123",
        "8080",
        5,
    )
    .expect("السطر عند الحد بالضبط يجب أن يُقبل");
    assert_eq!(report.matched, 1);

    let too_long = b"123456\n";
    let mut out_err = Vec::new();
    let err = build_report(
        BufReader::new(&too_long[..]),
        BufWriter::new(&mut out_err),
        "123",
        "8080",
        5,
    )
    .expect_err("السطر المتجاوز للحد يجب أن يُرفض");
    assert!(format!("{err:#}").contains("تجاوز السطر الحد الأقصى"));

    let unbounded_no_newline = vec![b'A'; 4096];
    let mut out_oom = Vec::new();
    let err = build_report(
        BufReader::new(&unbounded_no_newline[..]),
        BufWriter::new(&mut out_oom),
        "A",
        "8080",
        64,
    )
    .expect_err("التدفق الطويل بلا سطر جديد يجب أن يُرفض فور تجاوز الحد");
    let io_err = err
        .chain()
        .find_map(|cause| cause.downcast_ref::<io::Error>())
        .expect("يجب وجود io::Error في سلسلة الأسباب");
    assert_eq!(io_err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn build_report_accepts_exact_limit_lf_crlf_eof_bare_cr_and_rejects_over_limit() {
    // Exact-limit LF, CRLF, EOF, and bare CR at EOF
    for (input, expected_out) in [
        (b"12345\n".as_slice(), b"12345\n".as_slice()),
        (b"12345\r\n".as_slice(), b"12345\n".as_slice()),
        (b"12345".as_slice(), b"12345\n".as_slice()),
        (b"1234\r".as_slice(), b"1234\r\n".as_slice()),
    ] {
        let mut out = Vec::new();
        let report = build_report(
            BufReader::new(input),
            BufWriter::new(&mut out),
            "123",
            "8080",
            5,
        )
        .expect("السطر ضمن الحد المسموح يجب أن يُقبل");
        assert_eq!(report.matched, 1);
        assert_eq!(out.as_slice(), expected_out);
    }

    // max_line_bytes + 1 rejected for LF, CRLF, EOF, and bare CR at EOF
    for oversized in [
        b"123456\n".as_slice(),
        b"123456\r\n".as_slice(),
        b"123456".as_slice(),
        b"12345\r".as_slice(),
    ] {
        let err = build_report(
            BufReader::new(oversized),
            BufWriter::new(Vec::new()),
            "123",
            "8080",
            5,
        )
        .expect_err("السطر المتجاوز للحد يجب أن يُرفض");
        let io_err = err
            .chain()
            .find_map(|cause| cause.downcast_ref::<io::Error>())
            .expect("يجب وجود io::Error في سلسلة الأسباب");
        assert_eq!(io_err.kind(), io::ErrorKind::InvalidData);
    }
}
