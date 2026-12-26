use super::*;
use std::fs;
use std::io;
use std::path::Path;

#[test]
fn text_stats_counts_bytes_and_chars_for_empty_and_ascii() {
    assert_eq!(text_stats(""), (0, 0));
    assert_eq!(text_stats("INFO ok"), (7, 7));
    assert_eq!(text_stats("a"), (1, 1));
}

#[test]
fn text_stats_counts_arabic_combining_diacritics_and_emoji() {
    assert_eq!(text_stats("سلام"), (8, 4));
    assert_eq!(text_stats("مَ"), (4, 2));
    assert_eq!(text_stats("مَرحبا"), (12, 6));
    assert_eq!(text_stats("🦀"), (4, 1));
    assert_eq!(text_stats("ع🦀"), (6, 2));
}

#[test]
fn safe_prefix_handles_ascii_arabic_and_emoji_boundaries() {
    assert_eq!(safe_prefix("", 0), "");
    assert_eq!(safe_prefix("INFO ok", 4), "INFO");
    assert_eq!(safe_prefix("INFO ok", usize::MAX), "INFO ok");

    assert_eq!(safe_prefix("سلام", 1), "");
    assert_eq!(safe_prefix("سلام", 2), "س");
    assert_eq!(safe_prefix("سلام", 3), "س");
    assert_eq!(safe_prefix("سلام", 4), "سل");

    let mixed = "ع🦀!";
    assert_eq!(safe_prefix(mixed, 1), "");
    assert_eq!(safe_prefix(mixed, 2), "ع");
    assert_eq!(safe_prefix(mixed, 5), "ع");
    assert_eq!(safe_prefix(mixed, 6), "ع🦀");
    assert_eq!(safe_prefix(mixed, 7), "ع🦀!");
}

#[test]
fn redact_secrets_blocks_audit_bypasses_and_preserves_valid_json() {
    // 1) جميع حالات التسريب المكشوفة في التدقيق الخارجي
    let aws = redact_secrets("AWS_SECRET_ACCESS_KEY=abc123 region=us-east-1");
    assert!(matches!(aws, Cow::Owned(_)));
    assert!(!aws.contains("abc123"));
    assert_eq!(aws, "AWS_SECRET_ACCESS_KEY=[REDACTED] region=us-east-1");

    let secret_key = redact_secrets("SECRET_KEY=hunter2 env=prod");
    assert!(!secret_key.contains("hunter2"));
    assert_eq!(secret_key, "SECRET_KEY=[REDACTED] env=prod");

    let plural = redact_secrets("secrets=abc123 ok=1");
    assert!(!plural.contains("abc123"));
    assert_eq!(plural, "secrets=[REDACTED] ok=1");

    // الفاصلة داخل القيمة غير المقتبسة لا يجوز أن تسرّب الجزء `cd`
    let comma_val = redact_secrets("secret=ab,cd next=ok");
    assert!(!comma_val.contains("ab"));
    assert!(!comma_val.contains("cd"));
    assert_eq!(comma_val, "secret=[REDACTED] next=ok");

    // 2) الحفاظ التام على صلاحية JSON مع علامات الاقتباس والهروب والتداخل
    let json_compact = redact_secrets(r#"{"secret":"abc"}"#);
    assert_eq!(json_compact, r#"{"secret":"[REDACTED]"}"#);

    let json_nested = redact_secrets(
        r#"{"outer":{"AWS_SECRET_ACCESS_KEY":"a\"b\\c","api_key":"k_99","user":"alice"}}"#,
    );
    assert!(!json_nested.contains(r#"a\"b\\c"#));
    assert!(!json_nested.contains("k_99"));
    assert_eq!(
        json_nested,
        r#"{"outer":{"AWS_SECRET_ACCESS_KEY":"[REDACTED]","api_key":"[REDACTED]","user":"alice"}}"#
    );

    let json_num = redact_secrets(r#"{"secret": 12345, "ok": true}"#);
    assert_eq!(json_num, r#"{"secret": "[REDACTED]", "ok": true}"#);

    // 3) القيم المقتبسة وترويسات Authorization / Bearer
    let dq = redact_secrets("secret=\"a b\" next=ok");
    assert_eq!(dq, "secret=\"[REDACTED]\" next=ok");

    let sq = redact_secrets("secret='a,b' next=ok");
    assert_eq!(sq, "secret='[REDACTED]' next=ok");

    let auth_hdr = redact_secrets("Authorization: Bearer eyJhbGci.sig.123 status=200");
    assert!(!auth_hdr.contains("eyJhbGci"));
    assert_eq!(auth_hdr, "Authorization: Bearer [REDACTED] status=200");

    let standalone_bearer = redact_secrets("req failed Bearer tok_9988 retry=1");
    assert!(!standalone_bearer.contains("tok_9988"));
    assert_eq!(standalone_bearer, "req failed Bearer [REDACTED] retry=1");

    // 4) المسار السريع صفري التخصيص للسطور النظيفة
    let clean = "user=alice notasecret=public key=plain_id action=login";
    let res = redact_secrets(clean);
    assert!(matches!(res, Cow::Borrowed(_)));
    assert!(std::ptr::eq(res.as_ptr(), clean.as_ptr()));
}

#[test]
fn build_log_path_joins_valid_and_rejects_traversal_segments() {
    let base = Path::new("/var/log");
    assert_eq!(
        build_log_path(base, "auth-svc", "app.log"),
        Some(PathBuf::from("/var/log").join("auth-svc").join("app.log"))
    );
    assert_eq!(
        build_log_path(base, "خدمة-الأمن", "سجل-2026-🦀.log"),
        Some(
            PathBuf::from("/var/log")
                .join("خدمة-الأمن")
                .join("سجل-2026-🦀.log")
        )
    );
    for (svc, file) in [
        ("", "app.log"),
        ("auth-svc", ""),
        ("..", "app.log"),
        ("../etc", "passwd"),
        ("/etc", "passwd"),
        (".", "app.log"),
        ("nested/svc", "app.log"),
        (r"C:\Windows", "app.log"),
    ] {
        assert_eq!(build_log_path(base, svc, file), None);
    }
}

#[test]
fn scan_lines_parses_records_redacts_secrets_and_tracks_summary_stats() {
    let lines = [
        "INFO|auth-svc|سلام 🦀 Rust",
        "AUDIT|auth-svc|SECRET_KEY=hunter2",
        "WARN|gateway|{\"api_key\":\"k123\",\"ok\":1}",
        "corrupted_no_pipes",
        "BOGUS|auth-svc|unknown level",
        "ERROR| |empty service",
    ];

    let summary = scan_lines(&lines, 16);
    assert_eq!(summary.line_count, 6);
    assert_eq!(summary.valid_lines, 3);
    assert_eq!(summary.malformed_lines, 3);
    assert_eq!(summary.redacted_lines, 2);
    assert_eq!(summary.counts_by_level.get(&LogLevel::Info), Some(&1));
    assert_eq!(summary.counts_by_level.get(&LogLevel::Audit), Some(&1));
    assert_eq!(summary.counts_by_level.get(&LogLevel::Warn), Some(&1));
    assert_eq!(summary.counts_by_service.get("auth-svc"), Some(&2));
    assert_eq!(summary.counts_by_service.get("gateway"), Some(&1));
}

#[test]
fn scan_file_reads_real_temp_file_and_cleans_up() {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let unique = format!("level_01_log_scanner_test_{}_{seq}.log", std::process::id(),);
    let path = std::env::temp_dir().join(unique);
    let payload = "INFO|auth|سلام 🦀\nAUDIT|auth|secret=ab,cd\nbad_line\n";
    fs::write(&path, payload).expect("كتابة ملف الاختبار المؤقت");

    let result = scan_file(&path, 16);
    let _ = fs::remove_file(&path);

    let summary = result.expect("يجب أن ينجح فحص الملف المؤقت");
    assert_eq!(summary.line_count, 3);
    assert_eq!(summary.valid_lines, 2);
    assert_eq!(summary.malformed_lines, 1);
    assert_eq!(summary.redacted_lines, 1);
    assert_eq!(summary.counts_by_service.get("auth"), Some(&2));
}

#[test]
fn scan_file_returns_not_found_for_missing_file() {
    let missing = std::env::temp_dir().join(format!(
        "level_01_log_scanner_missing_{}.log",
        std::process::id()
    ));
    let _ = fs::remove_file(&missing);

    let err = scan_file(&missing, 16).expect_err("الملف غير موجود ويجب إرجاع خطأ I/O");
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
}

#[test]
fn parse_cli_args_supports_demo_positional_safe_flags_and_rejects_traversal() {
    assert_eq!(parse_cli_args(Vec::<OsString>::new()), Ok(CliCommand::Demo));
    assert_eq!(
        parse_cli_args([OsString::from("/tmp/app.log")]),
        Ok(CliCommand::ScanFile {
            path: PathBuf::from("/tmp/app.log"),
            max_preview_bytes: DEFAULT_PREVIEW_BYTES,
        })
    );

    let safe_args = [
        "--base",
        "/var/log",
        "--service",
        "auth-svc",
        "--file",
        "audit.log",
        "--max-preview",
        "12",
    ]
    .into_iter()
    .map(OsString::from);
    assert_eq!(
        parse_cli_args(safe_args),
        Ok(CliCommand::ScanFile {
            path: PathBuf::from("/var/log").join("auth-svc").join("audit.log"),
            max_preview_bytes: 12,
        })
    );

    let traversal_args = [
        "--base",
        "/var/log",
        "--service",
        "../etc",
        "--file",
        "passwd",
    ]
    .into_iter()
    .map(OsString::from);
    assert_eq!(
        parse_cli_args(traversal_args),
        Err(CliError::UnsafePath {
            service: String::from("../etc"),
            file: String::from("passwd"),
        })
    );

    assert_eq!(
        parse_cli_args([OsString::from("--bogus")]),
        Err(CliError::UnknownFlag(String::from("--bogus")))
    );
    assert_eq!(
        parse_cli_args(["--max-preview", "3"].into_iter().map(OsString::from)),
        Err(CliError::MaxPreviewRequiresTarget)
    );
}

#[test]
fn parse_cli_args_returns_typed_cli_error_for_every_failure_mode() {
    let to_os = |items: &[&str]| items.iter().map(OsString::from).collect::<Vec<_>>();

    // 1) MissingOptionValue
    for flag in ["--base", "--service", "--file", "--max-preview"] {
        let err = parse_cli_args(to_os(&[flag])).unwrap_err();
        assert_eq!(err, CliError::MissingOptionValue(flag));
        assert!(err.to_string().contains(flag));
        assert!(err.source().is_none());
    }

    // 2) InvalidPreviewBytes (with std::error::Error::source)
    let err = parse_cli_args(to_os(&["/tmp/a.log", "--max-preview", "abc"])).unwrap_err();
    assert!(matches!(
        err,
        CliError::InvalidPreviewBytes { ref value, .. } if value == "abc"
    ));
    assert!(err.to_string().contains("abc"));
    assert!(err.source().is_some());

    // 3) UnknownFlag
    let err = parse_cli_args(to_os(&["--unknown-flag"])).unwrap_err();
    assert_eq!(err, CliError::UnknownFlag(String::from("--unknown-flag")));
    assert!(err.to_string().contains("--unknown-flag"));

    // 4) UnexpectedPositional
    let err = parse_cli_args(to_os(&["/tmp/first.log", "/tmp/second.log"])).unwrap_err();
    assert_eq!(
        err,
        CliError::UnexpectedPositional(PathBuf::from("/tmp/second.log"))
    );
    assert!(err.to_string().contains("/tmp/second.log"));

    // 5) ConflictingModes
    let err = parse_cli_args(to_os(&["/tmp/first.log", "--base", "/var/log"])).unwrap_err();
    assert_eq!(err, CliError::ConflictingModes);
    assert!(!err.to_string().is_empty());

    // 6) MissingRequiredOption
    assert_eq!(
        parse_cli_args(to_os(&["--service", "auth", "--file", "a.log"])),
        Err(CliError::MissingRequiredOption("--base"))
    );
    assert_eq!(
        parse_cli_args(to_os(&["--base", "/var/log", "--file", "a.log"])),
        Err(CliError::MissingRequiredOption("--service"))
    );
    assert_eq!(
        parse_cli_args(to_os(&["--base", "/var/log", "--service", "auth"])),
        Err(CliError::MissingRequiredOption("--file"))
    );

    // 7) MaxPreviewRequiresTarget
    let err = parse_cli_args(to_os(&["--max-preview", "16"])).unwrap_err();
    assert_eq!(err, CliError::MaxPreviewRequiresTarget);
    assert!(err.to_string().contains("--max-preview"));

    // 8) UnsafePath
    let err = parse_cli_args(to_os(&[
        "--base",
        "/var/log",
        "--service",
        "auth",
        "--file",
        "../shadow",
    ]))
    .unwrap_err();
    assert_eq!(
        err,
        CliError::UnsafePath {
            service: String::from("auth"),
            file: String::from("../shadow"),
        }
    );
    assert!(err.to_string().contains("../shadow"));

    // 9) Help flag short-circuits cleanly
    assert_eq!(parse_cli_args(to_os(&["--help"])), Ok(CliCommand::Help));
    assert_eq!(
        parse_cli_args(to_os(&["/tmp/a.log", "-h"])),
        Ok(CliCommand::Help)
    );
}

#[cfg(unix)]
#[test]
fn parse_cli_args_rejects_non_utf8_option_values_and_extra_positionals() {
    use std::os::unix::ffi::OsStringExt;

    let bad_utf8 = || OsString::from_vec(vec![0xFF, 0xFE]);

    for flag in ["--service", "--file", "--max-preview"] {
        let err = parse_cli_args([OsString::from(flag), bad_utf8()]).unwrap_err();
        assert_eq!(err, CliError::InvalidUtf8(flag));
        assert!(err.to_string().contains(flag));
    }

    let err = parse_cli_args([OsString::from("/tmp/first.log"), bad_utf8()]).unwrap_err();
    assert_eq!(
        err,
        CliError::UnexpectedPositional(PathBuf::from(bad_utf8()))
    );
}

#[test]
fn run_demo_succeeds_without_panicking() {
    assert_eq!(run_demo(), Ok(()));
}

#[test]
fn redact_secrets_handles_json_arrays_nested_objects_multiline_and_quoted_auth() {
    // 1) مصفوفات JSON وكائنات متداخلة تحت مفاتيح حساسة
    let arr = redact_secrets(r#"{"secrets": ["s1", "s2"], "public": "ok"}"#);
    assert!(!arr.contains("s1"));
    assert!(!arr.contains("s2"));
    assert_eq!(arr, r#"{"secrets": "[REDACTED]", "public": "ok"}"#);

    let nested = redact_secrets(r#"{"secret": {"value": "top_secret"}, "ok": true}"#);
    assert!(!nested.contains("top_secret"));
    assert_eq!(nested, r#"{"secret": "[REDACTED]", "ok": true}"#);

    // كائن خارجي غير حساس يواصل النزول لحجب المفاتيح الحساسة الداخلية فقط
    let outer = redact_secrets(r#"{"outer": {"api_key": "k_99", "user": "alice"}}"#);
    assert_eq!(
        outer,
        r#"{"outer": {"api_key": "[REDACTED]", "user": "alice"}}"#
    );

    // 2) JSON متعدد الأسطر وهروب الفواصل داخل السلاسل
    let multiline = redact_secrets("{\"secret\":\n  \"top_secret\"}");
    assert!(!multiline.contains("top_secret"));
    assert_eq!(multiline, "{\"secret\":\n  \"[REDACTED]\"}");

    let escaped =
        redact_secrets(r#"{"secrets": ["a]b", "{\"x\": \"y\\\"z\\\\\"}"], "public": "ok"}"#);
    assert!(!escaped.contains("a]b"));
    assert_eq!(escaped, r#"{"secrets": "[REDACTED]", "public": "ok"}"#);

    // 3) حاويات غير مغلقة أو تالفة تفشل بأمان دون panic أو تسريب
    let unclosed = redact_secrets(r#"{"secrets": ["s1", "s2""#);
    assert!(!unclosed.contains("s1"));
    assert!(!unclosed.contains("s2"));
    assert_eq!(unclosed, r#"{"secrets": "[REDACTED]""#);

    // 4) مخططات المصادقة المقتبسة في الترويسات والمواضع المستقلة
    assert_eq!(
        redact_secrets(r#"Authorization: Bearer "my_secret_token" status=200"#),
        r#"Authorization: Bearer "[REDACTED]" status=200"#
    );
    assert_eq!(
        redact_secrets(r#"Authorization: Basic "dXNlcjpwYXNz" ok=1"#),
        r#"Authorization: Basic "[REDACTED]" ok=1"#
    );
    assert_eq!(
        redact_secrets("Authorization: Token 'tok_123' ok=1"),
        "Authorization: Token '[REDACTED]' ok=1"
    );
    assert_eq!(
        redact_secrets(r#"Authorization: Digest "resp=\"abc\"" ok=1"#),
        r#"Authorization: Digest "[REDACTED]" ok=1"#
    );
    assert_eq!(
        redact_secrets(r#"Basic "dXNlcjpwYXNz" retry=1"#),
        r#"Basic "[REDACTED]" retry=1"#
    );
    assert_eq!(
        redact_secrets(r#"Bearer "my_secret_token" retry=1"#),
        r#"Bearer "[REDACTED]" retry=1"#
    );
}
