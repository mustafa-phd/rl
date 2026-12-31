use super::*;
use std::error::Error as _;
use std::io::BufReader;

use rl_test_utils::assert_send_sync_static;

struct TrackingWriter {
    buf: Vec<u8>,
    flushed: bool,
}

impl TrackingWriter {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            flushed: false,
        }
    }
}

impl Write for TrackingWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.flushed = false;
        self.buf.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushed = true;
        Ok(())
    }
}

struct FlushErrorWriter;

impl Write for FlushErrorWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::WriteZero, "flush failed"))
    }
}

#[test]
fn milestone_error_hierarchy_implements_display_source_from_and_send_sync() {
    assert_send_sync_static::<PolicyError>();
    let milestone_ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
        .expect("milestone.rs must parse cleanly");
    milestone_ast
        .assert_non_exhaustive("src/milestone.rs", &["PolicyError"])
        .expect("حارس #[non_exhaustive] على PolicyError");
    assert!(
        milestone_ast.struct_all_fields_private("PolicyRule", &["action", "service", "port"]),
        "حارس التغليف في src/milestone.rs: يجب أن تبقى حقول PolicyRule (`action`, `service`, `port`) خاصة"
    );

    let raw_parse = "xyz".parse::<u16>().unwrap_err();
    let raw_parse_msg = raw_parse.to_string();
    let parse_err = PolicyError::InvalidPort {
        line: 4,
        source: raw_parse,
    };
    let display = parse_err.to_string();
    assert!(!display.is_empty());
    assert!(
        !display.contains(&raw_parse_msg),
        "يجب ألا يكرّر Display نص ParseIntError لأن source() يعرّضه بالفعل"
    );
    assert!(
        parse_err
            .source()
            .and_then(|s| s.downcast_ref::<ParseIntError>())
            .is_some()
    );

    let io_raw = io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed");
    let io_err = PolicyError::from(io_raw);
    assert!(matches!(io_err, PolicyError::Io(_)));
    assert!(!io_err.to_string().is_empty());
    assert!(!io_err.to_string().contains("pipe closed"));
    assert!(
        io_err
            .source()
            .and_then(|s| s.downcast_ref::<io::Error>())
            .is_some()
    );

    let range_err = PolicyError::OutOfRangePort { line: 2, port: 80 };
    assert!(range_err.to_string().contains("80"));
    assert!(range_err.source().is_none());
}

mod isolated_caller {
    #[allow(unused_mut, unused_variables)]
    pub fn build_rules() -> (Vec<super::PolicyRule>, u16) {
        // اختبار النظافة النطاقية ضد أسماء متغيرات شائعة داخل الماكرو
        let rules = "caller_rules";
        let out = "caller_out";
        let mut evals = 0u16;
        let mut next_port = |base: u16| {
            evals += 1;
            base + evals
        };

        let built = crate::policy_rules! {
            allow api port next_port(8000);
            deny admin port next_port(9000);
        };
        assert_eq!(rules, "caller_rules");
        assert_eq!(out, "caller_out");
        (built, evals)
    }
}

#[test]
fn milestone_policy_rules_macro_is_hygienic_and_single_eval() {
    let valid_rule = PolicyRule::new(PolicyAction::Allow, "  Auth-API ", 8443)
        .expect("يجب أن ينجح PolicyRule::new للخدمة الصالحة والمنفذ غير المحجوز");
    assert_eq!(valid_rule.action(), PolicyAction::Allow);
    assert_eq!(valid_rule.service(), "auth-api");
    assert_eq!(valid_rule.port(), 8443);
    assert!(matches!(
        PolicyRule::new(PolicyAction::Deny, "   ", 8080),
        Err(PolicyError::InvalidFormat { .. })
    ));
    assert!(matches!(
        PolicyRule::new(PolicyAction::Deny, "ssh", 22),
        Err(PolicyError::OutOfRangePort { port: 22, .. })
    ));

    let (built, evals) = isolated_caller::build_rules();
    assert_eq!(evals, 2, "يجب تقييم تعبير المنفذ مرةً واحدةً فقط لكل قاعدة");
    assert_eq!(built.len(), 2);
    assert_eq!(built[0].action(), PolicyAction::Allow);
    assert_eq!(built[0].service(), "api");
    assert_eq!(built[0].port(), 8001);
    assert_eq!(built[1].action(), PolicyAction::Deny);
    assert_eq!(built[1].service(), "admin");
    assert_eq!(built[1].port(), 9002);

    let empty = crate::policy_rules! {};
    assert!(empty.is_empty());
}

#[test]
fn milestone_validates_stream_separates_stdout_stderr_and_flushes() {
    let input = b"# header comment\n\nALLOW|Auth-API|8443\r\ndeny|Metrics|9090\n   # indented\n";
    let mut out = TrackingWriter::new();
    let mut err = TrackingWriter::new();

    let report = validate_policy_stream(BufReader::new(&input[..]), &mut out, &mut err)
        .expect("التدفق الصالح يجب أن ينجح");

    assert_eq!(report.exit_code, ExitCode::SUCCESS);
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.rules.len(), 2);
    assert_eq!(report.rules[0].action(), PolicyAction::Allow);
    assert_eq!(report.rules[0].service(), "auth-api");
    assert_eq!(report.rules[0].port(), 8443);
    assert_eq!(report.rules[1].action(), PolicyAction::Deny);
    assert_eq!(report.rules[1].service(), "metrics");
    assert_eq!(report.rules[1].port(), 9090);
    assert!(out.flushed, "يجب تفريغ stdout صراحةً");
    assert!(err.flushed, "يجب تفريغ stderr صراحةً");
    assert!(
        err.buf.is_empty(),
        "يجب أن يبقى stderr فارغًا عند غياب الأخطاء"
    );
    assert_eq!(
        String::from_utf8(out.buf).unwrap().trim(),
        r#"{"valid":2,"invalid":0,"allowed":1,"denied":1}"#
    );

    // حارس بث O(1): يمنع استدعاء read_to_string/read_to_end في validate_policy_stream
    let mut spy_reader =
        ex_guard_kit::StreamingBudgetReader::from_record_generator(256, 256, |idx| {
            if idx % 2 == 0 {
                format!("allow|svc-{idx}|{}\n", 2000 + idx)
            } else {
                format!("deny|svc-{idx}|{}\n", 3000 + idx)
            }
        });
    let mut stream_out = TrackingWriter::new();
    let mut stream_err = TrackingWriter::new();
    let stream_report = validate_policy_stream(&mut spy_reader, &mut stream_out, &mut stream_err)
        .expect("المعالجة التدفقية في validate_policy_stream يجب أن تنجح");
    assert_eq!(stream_report.rules.len(), 256);
    assert!(stream_report.diagnostics.is_empty());
    assert_eq!(stream_report.exit_code, ExitCode::SUCCESS);
    spy_reader
        .check_streaming_compliant()
        .expect("يجب أن تعالج validate_policy_stream التدفق دون read_to_string/read_to_end");

    crate::log_scanner::tests::assert_log_scanner_cases();
}

#[test]
fn milestone_rejects_invalid_rules_with_deterministic_diagnostics_and_exit_code() {
    let input = b"\
allow|web|8080
drop|web|8080
allow||8080
deny|ssh|22
allow|db|not_num
allow|extra|8080|junk
";
    let mut out = TrackingWriter::new();
    let mut err = TrackingWriter::new();

    let report = validate_policy_stream(BufReader::new(&input[..]), &mut out, &mut err)
        .expect("الأخطاء المنطقية تُجمع في diagnostics لا عبر Err(Io)");

    assert_eq!(report.exit_code, ExitCode::FAILURE);
    assert_eq!(report.rules.len(), 1);
    assert_eq!(report.diagnostics.len(), 5);
    let bad_lines: Vec<usize> = report.diagnostics.iter().map(|d| d.line).collect();
    assert_eq!(bad_lines, vec![2, 3, 4, 5, 6]);

    assert_eq!(
        String::from_utf8(out.buf).unwrap().trim(),
        r#"{"valid":1,"invalid":5,"allowed":1,"denied":0}"#
    );

    let stderr_str = String::from_utf8(err.buf).unwrap();
    let stderr_lines: Vec<&str> = stderr_str.lines().collect();
    assert_eq!(stderr_lines.len(), 5);
    assert!(stderr_lines[0].starts_with("line 2:"));
    assert!(stderr_lines[2].starts_with("line 4:") && stderr_lines[2].contains("22"));
    let expected_parse_source = "not_num".parse::<u16>().unwrap_err().to_string();
    assert!(
        stderr_lines[3].starts_with("line 5:") && stderr_lines[3].contains(&expected_parse_source),
        "يجب أن يتضمن سطر التشخيص 5 نص سبب ParseIntError الأصلي"
    );

    // فشل flush() على stdout يجب أن يُعيد Err(PolicyError::Io(_))
    let mut dummy_err = Vec::new();
    let flush_res = validate_policy_stream(
        BufReader::new(&b"allow|web|8080\n"[..]),
        FlushErrorWriter,
        &mut dummy_err,
    );
    assert!(matches!(flush_res, Err(PolicyError::Io(_))));

    // فشل flush() على stderr يجب أن يُعيد Err(PolicyError::Io(_))
    let mut dummy_out = Vec::new();
    let stderr_flush_res = validate_policy_stream(
        BufReader::new(&b"allow|web|8080\n"[..]),
        &mut dummy_out,
        FlushErrorWriter,
    );
    assert!(matches!(stderr_flush_res, Err(PolicyError::Io(_))));
}
