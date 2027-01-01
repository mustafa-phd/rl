use super::*;
use std::error::Error as _;

use rl_test_utils::assert_send_sync_static;

pub(super) fn parsed_lib_source() -> ex_guard_kit::ParsedSource {
    ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("lib.rs"))
}

fn parsed_mutation_lab_source() -> ex_guard_kit::ParsedSource {
    ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("mutation_lab.rs"))
}

fn parsed_proc_macro_source() -> ex_guard_kit::ParsedSource {
    ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!(
        "../ex-03-proc-macro/src/lib.rs"
    ))
}

pub(super) fn assert_proc_macro_ast_guards() {
    let proc_macro_ast = parsed_proc_macro_source();
    assert!(
        proc_macro_ast.has_inner_attr("#![forbid(unsafe_code)]"),
        "يجب أن تحتفظ ex-03-proc-macro بسمة #![forbid(unsafe_code)]"
    );

    let derive_body = proc_macro_ast
        .fn_body("derive_audit_fields")
        .expect("يجب أن تبقى دالة derive_audit_fields معرّفة في ex-03-proc-macro/src/lib.rs");
    assert!(
        derive_body.contains_call("parse_named_struct"),
        "يجب أن تستدعي derive_audit_fields دالة parse_named_struct للتحقق من البنية المسمّاة"
    );
    assert!(
        derive_body.contains_ident("fields_stream"),
        "يجب أن تستهلك derive_audit_fields تدفق الحقول `fields_stream` فعليًا بدل تجاهله"
    );

    let trace_body = proc_macro_ast
        .fn_body("trace_tag")
        .expect("يجب أن تبقى دالة trace_tag معرّفة في ex-03-proc-macro/src/lib.rs");
    assert!(
        trace_body.contains_call("parse_non_empty_tag")
            && trace_body.contains_call("parse_fn_name"),
        "يجب أن تتحقق trace_tag من الوسم واسم الدالة عبر parse_non_empty_tag و parse_fn_name"
    );
    assert!(
        trace_body.contains_ident("validated_tag"),
        "يجب أن تستخدم trace_tag الوسم المُحقَّق منه `validated_tag` فعليًا في الكود المولَّد"
    );

    for forbidden_lit in [
        "ProcMacroAuditEvent",
        "EmptyAuditRecord",
        "RawIdentAuditRecord",
        "tenant",
        "bytes",
        "payload_len",
        "sample_traced_handler",
        "verify_auth_handler",
        "billing_charge_handler",
        "level3.audit.emit",
        "level3.auth.verify",
        "level3.billing.charge",
    ] {
        assert!(
            !proc_macro_ast.has_string_literal(forbidden_lit),
            "يُحظر ترميز القيمة الاختبارية `{forbidden_lit}` بشكل ثابت داخل ex-03-proc-macro/src/lib.rs"
        );
    }
}

// ------------------------------------------------------------------------
// اختبارات التمرين 1: هندسة الأخطاء
// ------------------------------------------------------------------------

#[test]
fn parse_retry_delay_accepts_valid_and_trimmed_bounds() {
    assert_eq!(parse_retry_delay_ms("50"), Ok(50));
    assert_eq!(parse_retry_delay_ms("  250  "), Ok(250));
    assert_eq!(parse_retry_delay_ms("30000"), Ok(30_000));
}

#[test]
fn parse_retry_delay_rejects_missing_malformed_and_out_of_bounds() {
    assert_eq!(
        parse_retry_delay_ms(""),
        Err(RetryBudgetError::MissingDuration)
    );
    assert_eq!(
        parse_retry_delay_ms("   \t "),
        Err(RetryBudgetError::MissingDuration)
    );
    assert_eq!(
        parse_retry_delay_ms("0"),
        Err(RetryBudgetError::OutOfBounds {
            actual_ms: 0,
            min_ms: 50,
            max_ms: 30_000,
        })
    );
    assert_eq!(
        parse_retry_delay_ms("49"),
        Err(RetryBudgetError::OutOfBounds {
            actual_ms: 49,
            min_ms: 50,
            max_ms: 30_000,
        })
    );
    assert_eq!(
        parse_retry_delay_ms("30001"),
        Err(RetryBudgetError::OutOfBounds {
            actual_ms: 30_001,
            min_ms: 50,
            max_ms: 30_000,
        })
    );
    assert!(matches!(
        parse_retry_delay_ms("fast"),
        Err(RetryBudgetError::MalformedMillis(_))
    ));
    assert!(matches!(
        parse_retry_delay_ms("-10"),
        Err(RetryBudgetError::MalformedMillis(_))
    ));
    assert!(matches!(
        parse_retry_delay_ms("999999999999"),
        Err(RetryBudgetError::MalformedMillis(_))
    ));
}

#[test]
fn retry_budget_error_display_from_and_source_chain() {
    assert_send_sync_static::<RetryBudgetError>();
    assert_send_sync_static::<cli_framing::ConfigLoadError>();

    // حارس بنيوي: التحقق من بقاء #[non_exhaustive] على تعدادات الأخطاء والتكوين
    let lib_ast = parsed_lib_source();
    lib_ast
        .assert_non_exhaustive("src/lib.rs", &["RetryBudgetError", "HealthProbe"])
        .expect("حارس #[non_exhaustive] في src/lib.rs");
    let cli_ast = ex_guard_kit::ParsedSource::parse(include_str!("cli_framing.rs"))
        .expect("cli_framing.rs must parse cleanly");
    cli_ast
        .assert_non_exhaustive(
            "src/cli_framing.rs",
            &["ConfigLoadError", "CliParseError", "FrameError"],
        )
        .expect("حارس #[non_exhaustive] في src/cli_framing.rs");
    let mut_ast = parsed_mutation_lab_source();
    mut_ast
        .assert_non_exhaustive("src/mutation_lab.rs", &["RecordParseError"])
        .expect("حارس #[non_exhaustive] في src/mutation_lab.rs");

    let missing = RetryBudgetError::MissingDuration;
    assert!(!missing.to_string().is_empty());
    assert!(missing.source().is_none());

    let out_of_bounds = RetryBudgetError::OutOfBounds {
        actual_ms: 25,
        min_ms: 50,
        max_ms: 30_000,
    };
    assert!(out_of_bounds.to_string().contains("25"));
    assert!(out_of_bounds.source().is_none());

    let raw_err = "fast".parse::<u32>().unwrap_err();
    let raw_err_msg = raw_err.to_string();
    let converted = RetryBudgetError::from(raw_err);
    assert_eq!(
        converted,
        RetryBudgetError::MalformedMillis("fast".parse::<u32>().unwrap_err())
    );
    let display = converted.to_string();
    assert!(!display.is_empty());
    assert!(
        !display.contains(&raw_err_msg),
        "لا تكرّر نص ParseIntError في Display لأن Error::source() يعرّضه بالفعل"
    );
    assert!(
        converted
            .source()
            .and_then(|s| s.downcast_ref::<ParseIntError>())
            .is_some(),
        "يجب أن يعيد Error::source() السبب الأصلي ParseIntError القابل لـ downcast_ref"
    );

    // سلسلة أخطاء من 3 مستويات: ConfigLoadError -> RetryBudgetError -> ParseIntError
    let pairs = [("RETRY_MS", "not_a_number"), ("TIMEOUT_MS", "250")];
    assert_eq!(
        cli_framing::load_retry_delay_from_pairs(&pairs, "TIMEOUT_MS"),
        Ok(250)
    );
    assert_eq!(
        cli_framing::load_retry_delay_from_pairs(&pairs, "MISSING_KEY"),
        Err(cli_framing::ConfigLoadError::MissingKey {
            key: String::from("MISSING_KEY"),
        })
    );
    let chained = cli_framing::load_retry_delay_from_pairs(&pairs, "RETRY_MS")
        .expect_err("القيمة غير الرقمية يجب أن تعيد ConfigLoadError::InvalidRetryBudget");
    assert!(chained.to_string().contains("RETRY_MS"));
    let level1 = chained
        .source()
        .and_then(|s| s.downcast_ref::<RetryBudgetError>())
        .expect("يجب أن تشير source() الأولى إلى RetryBudgetError");
    assert!(
        level1
            .source()
            .and_then(|s| s.downcast_ref::<ParseIntError>())
            .is_some(),
        "يجب أن تشير source() الثانية إلى ParseIntError"
    );
}

// ------------------------------------------------------------------------
// اختبارات التمرين 2: المحاكاة الحتمية عبر QuotaMeter / StubMeter
// ------------------------------------------------------------------------

struct StubMeter(u64);

impl QuotaMeter for StubMeter {
    fn consumed_units(&self) -> u64 {
        self.0
    }
}

#[test]
fn quota_admission_respects_exact_boundary_and_overflow() {
    assert!(can_admit_request(100, 10, &StubMeter(90)));
    assert!(!can_admit_request(100, 11, &StubMeter(90)));
    assert!(can_admit_request(100, 0, &StubMeter(100)));
    assert!(!can_admit_request(u64::MAX, 1, &StubMeter(u64::MAX)));
}

#[test]
fn quota_admission_is_monotonic_in_consumption() {
    for consumed in [0, 1, 50, 95] {
        assert!(can_admit_request(100, 5, &StubMeter(consumed)));
    }
    for consumed in [96, 100, 500, u64::MAX] {
        assert!(!can_admit_request(100, 5, &StubMeter(consumed)));
    }

    // حارس بنيوي: يجب أن تستدعي verify_record_parser الدالة المُمرّرة `parser` دون الإشارة إلى المرجع أو مقارنة مؤشرات الدوال
    let mut_ast = parsed_mutation_lab_source();
    let verify_body = mut_ast
        .fn_body("verify_record_parser")
        .expect("يجب أن تبقى دالة verify_record_parser معرّفة في src/mutation_lab.rs");
    assert!(
        verify_body.contains_call("parser"),
        "يجب أن تستدعي verify_record_parser الدالة المُمرّرة `parser` فعليًا للتحقق من سلوكها"
    );
    assert!(
        !verify_body.contains_ident("reference_parse_kv_record")
            && !verify_body.contains_ident("equivalent_forwarding_parser"),
        "يُحظر الإشارة إلى `reference_parse_kv_record` أو `equivalent_forwarding_parser` داخل verify_record_parser"
    );
    assert!(
        !verify_body.has_as_cast_to_in_source(&mut_ast, "usize")
            && !verify_body.has_as_cast_to_in_source(&mut_ast, "isize")
            && !verify_body.has_as_cast_to_in_source(&mut_ast, "*const")
            && !verify_body.has_as_cast_to_in_source(&mut_ast, "*mut")
            && !verify_body.contains_ident("fn_addr_eq"),
        "يُحظر تحويل أو مقارنة عناوين مؤشرات الدوال داخل verify_record_parser"
    );

    // تمرين اختبار الطفرات (درس 3.3): يجب أن تنجح verify_record_parser على المرجع والغلاف المكافئ وتقتل جميع الطفرات
    crate::run_mutation_lab_suite();
}

#[test]
fn mutation_lab_cast_guard_rejects_type_and_use_aliases() {
    let cases = [
        (
            "type alias to usize",
            "usize",
            "type Addr = usize; pub fn verify_record_parser(p: fn(&str)) -> usize { p as Addr }",
        ),
        (
            "use alias to usize",
            "usize",
            "use core::primitive::usize as U; pub fn verify_record_parser(p: fn(&str)) -> usize { p as U }",
        ),
        (
            "type alias to *const",
            "*const",
            "type FnPtr = *const (); pub fn verify_record_parser(p: fn(&str)) -> FnPtr { p as FnPtr }",
        ),
    ];
    for (label, target, src) in cases {
        let parsed = ex_guard_kit::ParsedSource::parse(src).expect("parse alias cast bypass");
        let body = parsed
            .fn_body("verify_record_parser")
            .expect("verify_record_parser body");
        assert!(
            body.has_as_cast_to_in_source(&parsed, target),
            "alias-aware cast guard must catch {label}"
        );
    }
    let mut_ast = parsed_mutation_lab_source();
    let verify_body = mut_ast
        .fn_body("verify_record_parser")
        .expect("يجب أن تبقى دالة verify_record_parser معرّفة في src/mutation_lab.rs");
    assert!(
        !verify_body.has_as_cast_to_in_source(&mut_ast, "usize")
            && !verify_body.has_as_cast_to_in_source(&mut_ast, "isize")
            && !verify_body.has_as_cast_to_in_source(&mut_ast, "*const")
            && !verify_body.has_as_cast_to_in_source(&mut_ast, "*mut"),
        "يُحظر تحويل عناوين مؤشرات الدوال داخل verify_record_parser"
    );
    crate::run_mutation_lab_suite();
}
