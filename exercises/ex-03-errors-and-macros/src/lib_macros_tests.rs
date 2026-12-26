use super::*;
use rl_test_utils::assert_send_sync_static;
use std::io::BufReader;

// ------------------------------------------------------------------------
// اختبارات التمرين 3: التدفقات و flush() ونظافة العمليات (stdout/stderr/ExitCode)
// ------------------------------------------------------------------------

struct FlushTrackingWriter {
    buf: Vec<u8>,
    flushed: bool,
}

impl FlushTrackingWriter {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            flushed: false,
        }
    }
}

impl Write for FlushTrackingWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.flushed = false;
        self.buf.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushed = true;
        Ok(())
    }
}

struct FailingWriter;

impl Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FlushFailingWriter;

impl Write for FlushFailingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::WriteZero, "flush failed"))
    }
}

#[test]
fn extract_tagged_records_strips_tag_and_flushes() {
    let input = b"INFO started\r\nALERT:   disk full  \r\nWARN retry\nALERT:timeout\n";
    let mut writer = FlushTrackingWriter::new();

    let extracted = extract_tagged_records(BufReader::new(&input[..]), &mut writer, "ALERT:")
        .expect("يجب أن تنجح عملية استخراج السجلات");

    assert_eq!(extracted, 2);
    assert!(
        writer.flushed,
        "يجب استدعاء writer.flush()? صراحةً قبل إرجاع النتيجة"
    );
    let output = String::from_utf8(writer.buf).expect("UTF-8 صالح");
    assert_eq!(output, "disk full\ntimeout\n");

    // حارس بث O(1): يفشل إذا استخدم المتعلّم read_to_string / read_to_end أو lines().collect()
    let progress = ex_guard_kit::StreamingProgress::new();
    let mut spy_reader =
        ex_guard_kit::StreamingBudgetReader::from_record_generator(512, 256, |idx| {
            if idx % 2 == 0 {
                format!("ALERT:   event-{idx:04}-payload-0123456789abcdef  \n")
            } else {
                format!("INFO noise-{idx:04}-0123456789abcdef\n")
            }
        })
        .with_max_lead_bytes(2048, progress.clone());
    let mut spy_writer = ex_guard_kit::ProgressTrackingWriter::new(Vec::<u8>::new(), progress);

    let streamed = extract_tagged_records(&mut spy_reader, &mut spy_writer, "ALERT:")
        .expect("المعالجة التدفقية O(1) يجب أن تنجح ضمن الميزانية");
    assert_eq!(streamed, 256);
    assert!(spy_writer.is_flushed(), "يجب تفريغ الكاتب صراحةً بعد البث");
    spy_reader
        .check_streaming_compliant()
        .expect("يجب معالجة التدفق بذاكرة O(1) دون read_to_string/read_to_end");
}

#[test]
fn extract_tagged_records_propagates_flush_errors_and_handles_empty_input() {
    let mut empty_writer = FlushTrackingWriter::new();
    let extracted = extract_tagged_records(BufReader::new(&b""[..]), &mut empty_writer, "ALERT:")
        .expect("التدفق الفارغ صالح");
    assert_eq!(extracted, 0);
    assert!(
        empty_writer.flushed,
        "يجب استدعاء flush() حتى للتدفق الفارغ"
    );

    let err = extract_tagged_records(
        BufReader::new(&b"ALERT: cpu spike\n"[..]),
        FlushFailingWriter,
        "ALERT:",
    )
    .expect_err("يجب تمرير خطأ flush() دون تجاهله");
    assert_eq!(err.kind(), io::ErrorKind::WriteZero);

    // تمرين التأطير الثنائي المحدود بطول بادئ (درس 3.5)
    let encoded = cli_framing::encode_length_prefixed(b"hello", 16).expect("ترميز إطار صالح");
    assert_eq!(encoded, b"\x00\x00\x00\x05hello");
    assert_eq!(
        cli_framing::decode_length_prefixed(&encoded, 16),
        Ok(&b"hello"[..])
    );
    assert_eq!(
        cli_framing::encode_length_prefixed(b"0123456789", 4),
        Err(cli_framing::FrameError::PayloadTooLarge {
            len: 10,
            max_payload: 4,
        })
    );
    for (raw, expected) in [
        (&b"\x00\x00"[..], cli_framing::FrameError::Truncated),
        (b"\x00\x00\x00\x05hi", cli_framing::FrameError::Truncated),
        (
            b"\x00\x00\x00\x02ok!",
            cli_framing::FrameError::TrailingBytes { extra: 1 },
        ),
    ] {
        assert_eq!(cli_framing::decode_length_prefixed(raw, 16), Err(expected));
    }
}

#[test]
fn write_pipeline_summary_separates_stdout_json_from_stderr_diagnostics() {
    let mut out = FlushTrackingWriter::new();
    let mut err = FlushTrackingWriter::new();
    let code = write_pipeline_summary(&mut out, &mut err, 4, 2);

    assert_eq!(code, ExitCode::SUCCESS);
    assert!(out.flushed, "يجب تفريغ stdout صراحةً");
    assert!(err.flushed, "يجب تفريغ stderr صراحةً");

    let stdout_str = String::from_utf8(out.buf).unwrap();
    let stderr_str = String::from_utf8(err.buf).unwrap();

    assert_eq!(stdout_str.trim(), r#"{"accepted":4,"rejected":2}"#);
    assert!(!stdout_str.contains("DROP"), "لا تلوّث stdout بالتشخيصات!");
    assert!(stderr_str.contains("DROP") && stderr_str.contains('2'));

    let mut out_clean = FlushTrackingWriter::new();
    let mut err_clean = FlushTrackingWriter::new();
    let code_clean = write_pipeline_summary(&mut out_clean, &mut err_clean, 7, 0);
    assert_eq!(code_clean, ExitCode::SUCCESS);
    assert!(out_clean.flushed, "يجب تفريغ stdout صراحةً");
    assert!(err_clean.flushed, "يجب تفريغ stderr صراحةً حتى عند خلوّه");
    assert_eq!(
        String::from_utf8(out_clean.buf).unwrap().trim(),
        r#"{"accepted":7,"rejected":0}"#
    );
    assert!(err_clean.buf.is_empty());

    // تمرين تحليل رايات CLI المحدود (درس 3.5)
    let parsed =
        cli_framing::parse_cli_args(&["--pattern", "ERROR", "--max-records", "250", "--json"])
            .expect("رايات CLI صالحة");
    assert_eq!(
        parsed,
        cli_framing::CliOptions {
            pattern: String::from("ERROR"),
            max_records: 250,
            json: true,
        }
    );
    let defaults =
        cli_framing::parse_cli_args(&["--pattern", "WARN"]).expect("القيم الافتراضية لـ CLI");
    assert_eq!(defaults.max_records, 1000);
    assert!(!defaults.json);
    let too_many = ["--json"; 17];
    for (args, expected) in [
        (&["--json"][..], cli_framing::CliParseError::MissingPattern),
        (
            &["--pattern", "ERR", "--bogus"],
            cli_framing::CliParseError::UnknownFlag(String::from("--bogus")),
        ),
        (
            &["--pattern"],
            cli_framing::CliParseError::MissingValue("--pattern"),
        ),
        (
            &["--pattern", "ERR", "--max-records", "0"],
            cli_framing::CliParseError::InvalidMaxRecords(String::from("0")),
        ),
        (
            &too_many,
            cli_framing::CliParseError::TooManyArgs {
                count: 17,
                limit: 16,
            },
        ),
    ] {
        assert_eq!(cli_framing::parse_cli_args(args), Err(expected));
    }
}

#[test]
fn write_pipeline_summary_returns_failure_on_write_or_flush_error() {
    let mut err = Vec::new();
    assert_eq!(
        write_pipeline_summary(FailingWriter, &mut err, 3, 0),
        ExitCode::FAILURE
    );

    let mut out = Vec::new();
    assert_eq!(
        write_pipeline_summary(&mut out, FailingWriter, 3, 2),
        ExitCode::FAILURE
    );

    let mut err_for_flush = Vec::new();
    assert_eq!(
        write_pipeline_summary(FlushFailingWriter, &mut err_for_flush, 3, 0),
        ExitCode::FAILURE,
        "فشل flush() على stdout يجب أن يعيد ExitCode::FAILURE"
    );

    let mut out_for_flush = Vec::new();
    assert_eq!(
        write_pipeline_summary(&mut out_for_flush, FlushFailingWriter, 3, 2),
        ExitCode::FAILURE,
        "فشل flush() على stderr يجب أن يعيد ExitCode::FAILURE"
    );

    let mut out_clean_flush = Vec::new();
    assert_eq!(
        write_pipeline_summary(&mut out_clean_flush, FlushFailingWriter, 3, 0),
        ExitCode::FAILURE,
        "فشل flush() على stderr الفارغ يجب أن يعيد ExitCode::FAILURE"
    );
}

// ------------------------------------------------------------------------
// اختبارات التمرين 4: الماكرو التصريحي (التكرار، النظافة، ومنع التقييم المزدوج)
// ------------------------------------------------------------------------

#[test]
fn sum_squared_handles_empty_variadic_and_trailing_comma() {
    assert_eq!(sum_squared!(), 0u64);
    assert_eq!(sum_squared!(3), 9u64);
    assert_eq!(sum_squared!(1, 2, 3), 14u64);
    assert_eq!(sum_squared!(2, 4, 5,), 45u64);
    // التحقق من أولوية العمليات في التعبيرات المركّبة: (1+2)^2 + (2+2)^2 = 9 + 16 = 25
    assert_eq!(
        sum_squared!(1 + 2, {
            let x = 2;
            x + 2
        }),
        25u64
    );
}

#[test]
fn sum_squared_is_hygienic_and_avoids_double_evaluation() {
    let total = 999u64;
    let val = 777u64;

    let mut calls = 0u64;
    let mut next = || {
        calls += 1;
        calls
    };

    let result = sum_squared!(next(), next(), next());
    assert_eq!(result, 14);
    assert_eq!(calls, 3, "لا يجوز تقييم التعبير أكثر من مرة");
    assert_eq!(total, 999);
    assert_eq!(val, 777);
}

mod nested_macro_caller {
    #[allow(unused_mut, unused_variables)]
    pub fn run_headers() -> (Vec<(&'static str, String)>, u16) {
        let rules = "caller_rules";
        let out = "caller_out";
        let mut evals = 0u16;
        let mut next_max_age = |base: u16| {
            evals += 1;
            base + evals
        };
        let built = crate::header_rules! {
            drop x_powered_by;
            append max_age : next_max_age(3599);
            drop server;
            append cache_control : "no-store";
            append retry_after : 15 + 30;
        };
        assert_eq!(rules, "caller_rules");
        assert_eq!(out, "caller_out");
        (built, evals)
    }
}

#[derive(AuditFields)]
#[allow(dead_code)]
struct ProcMacroAuditEvent {
    tenant: String,
    r#type: u8,
    bytes: usize,
}

#[derive(AuditFields)]
struct EmptyAuditRecord {}

#[derive(AuditFields)]
#[allow(dead_code)]
struct RawIdentAuditRecord {
    pub r#match: u16,
    pub(crate) r#async: bool,
    #[allow(dead_code)]
    payload_len: usize,
}

#[trace_tag("level3.audit.emit")]
fn sample_traced_handler(x: u32) -> u32 {
    x + 1
}

#[trace_tag("level3.auth.verify")]
fn verify_auth_handler(valid: bool) -> &'static str {
    if valid { "allow" } else { "deny" }
}

#[trace_tag("level3.billing.charge")]
fn billing_charge_handler(cents: u64) -> u64 {
    cents * 2
}

#[test]
fn header_rules_tt_muncher_parses_mixed_drop_and_append_directives() {
    let (built, evals) = nested_macro_caller::run_headers();
    assert_eq!(evals, 1, "يجب تقييم تعبير append مرةً واحدةً فقط");
    assert_eq!(
        built,
        vec![
            ("x_powered_by", "DROP".to_string()),
            ("max_age", "3600".to_string()),
            ("server", "DROP".to_string()),
            ("cache_control", "no-store".to_string()),
            ("retry_after", "45".to_string()),
        ]
    );

    let empty = header_rules! {};
    assert!(empty.is_empty());

    // حارس بنيوي على ex-03-proc-macro/src/lib.rs لمنع القيم الثابتة المرمّزة وتجاهل المدخلات
    super::tests::assert_proc_macro_ast_guards();

    // تمرين الماكرو الإجرائي (درس 3.4): #[derive(AuditFields)] على عدة بنى متمايزة و #[trace_tag("...")] على عدة دوال
    assert_eq!(
        ProcMacroAuditEvent::field_names(),
        &["tenant", "type", "bytes"]
    );
    assert_eq!(ProcMacroAuditEvent::field_count(), 3);

    assert_eq!(EmptyAuditRecord::field_names(), &[] as &[&str]);
    assert_eq!(EmptyAuditRecord::field_count(), 0);

    assert_eq!(
        RawIdentAuditRecord::field_names(),
        &["match", "async", "payload_len"]
    );
    assert_eq!(RawIdentAuditRecord::field_count(), 3);

    assert_eq!(sample_traced_handler(41), 42);
    assert_eq!(sample_traced_handler_tag(), "level3.audit.emit");

    assert_eq!(verify_auth_handler(true), "allow");
    assert_eq!(verify_auth_handler(false), "deny");
    assert_eq!(verify_auth_handler_tag(), "level3.auth.verify");

    assert_eq!(billing_charge_handler(25), 50);
    assert_eq!(billing_charge_handler_tag(), "level3.billing.charge");
}

// ------------------------------------------------------------------------
// اختبارات التمرين 5 (درس 3.1): حدود الرؤية والميزات الإضافية
// ------------------------------------------------------------------------

#[test]
fn tenant_registry_encapsulates_visibility_and_registers_ids() {
    assert_send_sync_static::<tenant_registry::TenantId>();

    // حارس بنيوي: تغيير struct TenantId(String) إلى struct TenantId(pub String) يجب أن يفشل الاختبار
    let lib_ast = super::tests::parsed_lib_source();
    lib_ast
        .assert_newtype_private("src/lib.rs", "TenantId")
        .expect("حارس خصوصية الحقل الداخلي في TenantId");

    assert_eq!(
        tenant_registry::format_namespace("eu", "acme-corp"),
        "eu/acme-corp"
    );

    let tenant = tenant_registry::register_tenant("  EU  ", "  Acme Corp  ")
        .expect("يجب تسجيل معرّف مستأجر صالح بعد التطبيع");
    assert_eq!(tenant.as_str(), "eu/acme-corp");
    assert_eq!(tenant_registry::register_tenant("   ", "acme"), None);
    assert_eq!(tenant_registry::register_tenant("eu", "   \t  "), None);
}

#[test]
fn resolve_additive_features_deduplicates_sorts_and_rejects_unknown() {
    let allowed = ["audit-tags", "json", "metrics"];

    let resolved = resolve_additive_features(&["json", "audit-tags", "json"], &allowed)
        .expect("الميزات الصالحة يجب أن تُوحَّد دون تكرار");
    assert_eq!(resolved, vec!["audit-tags", "json"]);

    let empty =
        resolve_additive_features(&[], &allowed).expect("القائمة الفارغة صالحة تحت default = []");
    assert!(empty.is_empty());

    assert_eq!(
        resolve_additive_features(&["json", "sync-only"], &allowed),
        Err("sync-only")
    );
    assert_eq!(resolve_additive_features(&[""], &allowed), Err(""));
    assert_eq!(
        resolve_additive_features(&["json", "json", "unknown-feat", "also-unknown"], &allowed),
        Err("unknown-feat")
    );

    // حارس بنيوي: يجب أن تقرأ build_metadata_summary متغيرات build.rs وقت الترجمة عبر env! أو option_env!
    let lib_ast = super::tests::parsed_lib_source();
    let build_meta_body = lib_ast
        .fn_body("build_metadata_summary")
        .expect("يجب أن تبقى دالة build_metadata_summary معرّفة في src/lib.rs");
    assert!(
        build_meta_body.contains_macro_call("env")
            || build_meta_body.contains_macro_call("option_env"),
        "يجب أن تقرأ build_metadata_summary متغيرات build.rs وقت الترجمة عبر env! أو option_env! بدل إرجاع سلاسل ثابتة"
    );

    // تمرين build.rs (درس 3.1): التحقق من متغيرات cargo::rustc-env المحقونة وقت الترجمة
    let (schema_ver, build_profile, build_target) = build_metadata_summary();
    assert_eq!(Some(schema_ver), option_env!("EX03_SCHEMA_VERSION"));
    assert_eq!(schema_ver, "3.1.0");
    assert_eq!(Some(build_profile), option_env!("EX03_BUILD_PROFILE"));
    assert!(!build_profile.is_empty() && build_profile != "unknown");
    assert_eq!(Some(build_target), option_env!("EX03_BUILD_TARGET"));
    assert!(!build_target.is_empty() && build_target != "unknown");
}

#[cfg(feature = "audit-tags")]
#[test]
fn additive_audit_tags_feature_formats_tenant_id_without_breaking_default() {
    let cases = [
        ("US", "Core Ops", "tag:us/core-ops"),
        ("  EU  ", "  Acme Corp  ", "tag:eu/acme-corp"),
        ("AP", "Edge Gateway", "tag:ap/edge-gateway"),
    ];
    for (region, raw_name, expected) in cases {
        let tenant = tenant_registry::register_tenant(region, raw_name)
            .expect("يجب تسجيل معرّف مستأجر صالح بعد التطبيع");
        assert_eq!(format_audit_tag(&tenant), expected);
    }
}

// ------------------------------------------------------------------------
// اختبارات التمرين 6 (درس 3.6): تقييم ترقيات SemVer و #[non_exhaustive]
// ------------------------------------------------------------------------

#[test]
fn release_ver_evaluates_upgrade_impact_for_1x_0x_and_00x() {
    let cases = [
        ((1, 2, 0), (1, 2, 0), UpgradeImpact::Compatible),
        ((1, 2, 0), (1, 2, 5), UpgradeImpact::Compatible),
        ((1, 2, 0), (1, 3, 0), UpgradeImpact::Compatible),
        ((1, 2, 0), (1, 1, 9), UpgradeImpact::Downgrade),
        ((1, 2, 0), (2, 0, 0), UpgradeImpact::Breaking),
        ((0, 2, 1), (0, 2, 1), UpgradeImpact::Compatible),
        ((0, 2, 1), (0, 2, 5), UpgradeImpact::Compatible),
        ((0, 2, 1), (0, 2, 0), UpgradeImpact::Downgrade),
        ((0, 2, 1), (0, 3, 0), UpgradeImpact::Breaking),
        ((0, 2, 1), (1, 0, 0), UpgradeImpact::Breaking),
        ((0, 0, 2), (0, 0, 2), UpgradeImpact::Compatible),
        ((0, 0, 2), (0, 0, 3), UpgradeImpact::Breaking),
        ((0, 0, 2), (0, 0, 1), UpgradeImpact::Downgrade),
        ((0, 0, 2), (0, 1, 0), UpgradeImpact::Breaking),
        ((0, 0, 0), (0, 0, 0), UpgradeImpact::Compatible),
        ((0, 0, 0), (0, 0, 1), UpgradeImpact::Breaking),
    ];
    for ((a, b, c), (x, y, z), expected) in cases {
        assert_eq!(
            ReleaseVer::new(a, b, c).evaluate_upgrade(ReleaseVer::new(x, y, z)),
            expected
        );
    }
}

#[test]
fn probe_severity_handles_known_and_fallback_variants() {
    let lib_ast = super::tests::parsed_lib_source();
    lib_ast
        .assert_non_exhaustive("src/lib.rs", &["HealthProbe", "RetryBudgetError"])
        .expect("حارس #[non_exhaustive] على HealthProbe و RetryBudgetError");

    assert_eq!(probe_severity(HealthProbe::Healthy), 0);
    assert_eq!(probe_severity(HealthProbe::Degraded), 1);
    assert_eq!(probe_severity(HealthProbe::Overloaded), 2);
    assert_eq!(probe_severity(HealthProbe::Draining), 3);
}
