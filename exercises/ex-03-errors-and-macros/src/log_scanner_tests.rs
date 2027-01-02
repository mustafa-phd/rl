use super::{DEFAULT_MAX_LINE_BYTES, scan_log_file, scan_log_reader};
use std::fs;
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_nanos(),
        Err(_) => 0,
    };
    std::env::temp_dir().join(format!(
        "ex_03_log_scanner_{tag}_{}_{}",
        std::process::id(),
        nanos
    ))
}

fn assert_log_scanner_ast_guards() {
    let log_scanner_src = include_str!("log_scanner.rs");
    let log_scanner_ast = ex_guard_kit::ParsedSource::parse(log_scanner_src)
        .expect("log_scanner.rs must parse cleanly");
    let streaming_contract = ex_guard_kit::DrillContract::new("src/log_scanner.rs")
        .forbid_call("read_to_string")
        .forbid_call("read_to_end")
        .forbid_path(&["fs", "read"])
        .forbid_path(&["std", "fs", "read"])
        .forbid_use_or_path_prefix(&["std", "fs", "read"]);
    streaming_contract
        .verify_parsed(log_scanner_src, &log_scanner_ast)
        .expect("حارس القراءة التدفقية في src/log_scanner.rs: يُمنع read_to_string أو read_to_end أو fs::read");
    streaming_contract.assert_rejects_bypasses(&[
        (
            "تحميل كامل الملف عبر std::fs::read_to_string",
            "pub fn scan_log_file() { let _ = std::fs::read_to_string(\"a.log\"); }",
        ),
        (
            "تحميل كامل التدفق عبر read_to_end",
            "pub fn scan_log_reader<R: std::io::Read>(mut r: R) { let mut v = Vec::new(); let _ = r.read_to_end(&mut v); }",
        ),
        (
            "تحميل كامل الملف عبر std::fs::read",
            "pub fn scan_log_file() { let _ = std::fs::read(\"a.log\"); }",
        ),
        (
            "استيراد fs::read مباشرةً",
            "use std::fs::read; pub fn scan_log_file() { let _ = read(\"a.log\"); }",
        ),
    ]);
}

pub(crate) fn assert_log_scanner_cases() {
    assert_log_scanner_ast_guards();

    let base = Path::new("/var/log");
    for (svc, file) in [
        ("", "app.log"),
        ("auth", ""),
        ("..", "app.log"),
        ("auth", ".."),
        ("../etc", "passwd"),
        ("auth", "sub/app.log"),
        ("auth", r"sub\app.log"),
        ("/etc", "passwd"),
        (".", "app.log"),
    ] {
        let err = scan_log_file(base, svc, file, 32)
            .expect_err("يجب رفض مقاطع المسار غير الآمنة قبل أي وصول للقرص");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!err.to_string().is_empty());
    }

    let missing_base = unique_temp_dir("missing");
    let err = scan_log_file(&missing_base, "auth-svc", "does-not-exist.log", 32)
        .expect_err("يجب إرجاع خطأ I/O عند غياب الملف");
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert!(!err.to_string().is_empty());

    let base = unique_temp_dir("scan");
    let svc_dir = base.join("auth-svc");
    fs::create_dir_all(&svc_dir).expect("إنشاء مجلد الاختبار المؤقت");
    let log_path = svc_dir.join("audit.log");
    let empty_path = svc_dir.join("empty.log");
    fs::write(&empty_path, "").expect("كتابة ملف سجل فارغ");

    let content = "\
INFO|auth-svc|مرحبا🦀 تسجيل سليم
corrupted_line_without_pipes
AUDIT|auth-svc|AWS_SECRET_ACCESS_KEY=abc123 secret=ab,cd
WARN|gw-svc|Authorization: Bearer eyJ_tok_99 user=alice
   
ERROR| |خدمة فارغة
INFO|auth-svc|ok|pipe|msg
WARN|gw-svc|{\"secret\":\"json_tok_77\"}
ERROR|auth-svc|   ";
    fs::write(&log_path, content).expect("كتابة ملف السجل المؤقت");

    let empty_result = scan_log_file(&base, "auth-svc", "empty.log", 12);
    let result = scan_log_file(&base, "auth-svc", "audit.log", 33);
    let _ = fs::remove_dir_all(&base);

    let (
        empty_out_path,
        empty_valid,
        empty_rejected,
        empty_redacted,
        empty_levels,
        empty_services,
        empty_previews,
    ) = empty_result.expect("فحص ملف سجل فارغ يجب أن ينجح");
    assert_eq!(empty_out_path, empty_path);
    assert_eq!(empty_valid, 0);
    assert!(empty_rejected.is_empty());
    assert_eq!(empty_redacted, 0);
    assert!(empty_levels.is_empty());
    assert!(empty_services.is_empty());
    assert!(empty_previews.is_empty());

    let (
        path,
        valid_lines,
        rejected_lines,
        redacted_lines,
        counts_by_level,
        counts_by_service,
        previews,
    ) = result.expect("يجب أن ينجح فحص الملف المؤقت");
    assert_eq!(path, log_path);
    assert_eq!(valid_lines, 5);
    assert_eq!(rejected_lines, vec![2, 5, 6, 9]);
    assert_eq!(redacted_lines, 3);
    assert_eq!(counts_by_level.get("INFO"), Some(&2));
    assert_eq!(counts_by_level.get("AUDIT"), Some(&1));
    assert_eq!(counts_by_level.get("WARN"), Some(&2));
    assert_eq!(counts_by_service.get("auth-svc"), Some(&3));
    assert_eq!(counts_by_service.get("gw-svc"), Some(&2));

    assert_eq!(previews.len(), 5);
    assert_eq!(previews[0], "مرحبا🦀 تسجيل سلي");
    assert!(!previews[1].contains("abc123"));
    assert!(!previews[1].contains("cd"));
    assert!(previews[1].starts_with("AWS_SECRET_ACCESS_KEY=[REDACTED]"));
    assert!(!previews[2].contains("eyJ_tok_99"));
    assert!(previews[2].starts_with("Authorization: Bearer [REDACTED]"));
    assert_eq!(previews[3], "ok|pipe|msg");
    assert!(!previews[4].contains("json_tok_77"));
    assert_eq!(previews[4], r#"{"secret":"[REDACTED]"}"#);

    assert_log_scanner_streaming_cases();
}

fn assert_log_scanner_streaming_cases() {
    // حارس البث محدود الذاكرة O(1): يمنع read_to_string/read_to_end على scan_log_reader
    let mut spy_reader =
        ex_guard_kit::StreamingBudgetReader::from_record_generator(256, 256, |idx| {
            format!("INFO|svc-{}|event #{idx}\n", idx % 4)
        });
    let (
        stream_path,
        stream_valid,
        stream_rejected,
        stream_redacted,
        stream_levels,
        stream_services,
        stream_previews,
    ) = scan_log_reader(
        &mut spy_reader,
        PathBuf::from("stream.log"),
        32,
        DEFAULT_MAX_LINE_BYTES,
    )
    .expect("المعالجة التدفقية في scan_log_reader يجب أن تنجح");
    assert_eq!(stream_path, PathBuf::from("stream.log"));
    assert_eq!(stream_valid, 256);
    assert!(stream_rejected.is_empty());
    assert_eq!(stream_redacted, 0);
    assert_eq!(stream_levels.get("INFO"), Some(&256));
    assert_eq!(stream_services.len(), 4);
    assert_eq!(stream_previews.len(), 256);
    spy_reader
        .check_streaming_compliant()
        .expect("يجب أن تعالج scan_log_reader التدفق دون read_to_string أو read_to_end");

    // حارس سقف طول السطر: رفض السطر المتجاوز لـ max_line_bytes بـ InvalidData دون استنزاف الذاكرة
    let oversized_line = format!("INFO|auth-svc|{}\n", "A".repeat(128));
    let oversized_err = scan_log_reader(
        BufReader::new(oversized_line.as_bytes()),
        PathBuf::from("oversized.log"),
        32,
        64,
    )
    .expect_err("يجب رفض السطر الذي يتجاوز سقف max_line_bytes بخطأ InvalidData");
    assert_eq!(oversized_err.kind(), io::ErrorKind::InvalidData);
    assert!(!oversized_err.to_string().is_empty());
}
