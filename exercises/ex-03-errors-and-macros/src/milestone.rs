//! # تحدي الإنجاز للمستوى 3 (`Milestone`): خط أنابيب التحقق والتشخيص الحتمي للسياسات
//!
//! يجمع هذا التحدي مهارات المستوى الثالث كاملةً بصفر تبعيات خارجية:
//! - هرمية أخطاء مكتبة مُنمَّطة (`PolicyError`) تطبّق `Display` و `Error::source()` و `From<io::Error>` مع `Send + Sync + 'static`.
//! - ماكرو تصريحي نظيف النطاق (`policy_rules!`) يبني قواعد السياسة دون تقييم مزدوج أو تسريب مسارات نسبية.
//! - معالجة تدفقات `BufRead`/`Write` حتمية تفصل JSON الصافي على `stdout` عن التشخيصات على `stderr` مع تفريغ صريح ورمز خروج `ExitCode`.

use std::fmt;
use std::io::{self, BufRead, Write};
use std::num::ParseIntError;
use std::process::ExitCode;

/// نوع الإجراء المسموح به في قاعدة السياسة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyAction {
    /// السماح بالوصول إلى الخدمة والمنفذ المحدَّدَين.
    Allow,
    /// رفض الوصول إلى الخدمة والمنفذ المحدَّدَين.
    Deny,
}

/// قاعدة سياسة مُتحقَّق منها.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    pub action: PolicyAction,
    pub service: String,
    pub port: u16,
}

/// هرمية أخطاء خط أنابيب التحقق من السياسات.
///
/// المتطلبات:
/// - `Display`: رسالة غير فارغة لكل حالة؛ في الحالات التي تحفظ سببًا داخليًا (`InvalidPort` و `Io`)
///   يجب ألا تُكرّر نص الخطأ الداخلي لأن `Error::source()` يعرّضه بالفعل.
/// - `Error::source()`: يعيد السبب الأصلي لـ `InvalidPort` و `Io`، و `None` لبقية الحالات.
/// - `From<io::Error>`: يغلّف أخطاء I/O داخل `PolicyError::Io`.
#[non_exhaustive]
#[derive(Debug)]
pub enum PolicyError {
    /// صيغة السطر لا تطابق `ACTION|SERVICE|PORT` أو الإجراء غير معروف أو اسم الخدمة فارغ.
    InvalidFormat { line: usize, reason: String },
    /// تعذّر تحليل المنفذ كرقم `u16` (يحفظ `ParseIntError` كسبب داخلي).
    InvalidPort { line: usize, source: ParseIntError },
    /// المنفذ خارج النطاق غير المحجوز `1024..=65535`.
    OutOfRangePort { line: usize, port: u16 },
    /// فشل القراءة أو الكتابة على التدفقات.
    Io(io::Error),
}

impl fmt::Display for PolicyError {
    #[expect(unused_variables, reason = "تحدي بداية غير محلول حتى يكمله المتعلّم")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("نفّذ Display لـ PolicyError وفق المتطلبات دون تكرار نص source()")
    }
}

impl std::error::Error for PolicyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        todo!("نفّذ Error::source() لـ PolicyError")
    }
}

impl From<io::Error> for PolicyError {
    #[expect(unused_variables, reason = "تحدي بداية غير محلول حتى يكمله المتعلّم")]
    fn from(err: io::Error) -> Self {
        todo!("حوّل io::Error إلى PolicyError")
    }
}

/// سجل تشخيصي لسطر غير صالح داخل تدفق السياسة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineDiagnostic {
    pub line: usize,
    pub message: String,
}

/// التقرير النهائي لخط أنابيب التحقق من تدفق السياسات.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidationReport {
    pub rules: Vec<PolicyRule>,
    pub diagnostics: Vec<LineDiagnostic>,
    pub exit_code: ExitCode,
}

/// دالة مساعدة داخلية لقالب البداية فقط.
#[doc(hidden)]
pub fn __policy_rules_todo() -> Vec<PolicyRule> {
    todo!("نفّذ الماكرو policy_rules! وفق المواصفة")
}

/// ماكرو تصريحي لبناء `Vec<PolicyRule>` بصيغة DSL نظيفة:
///
/// الصيغ المدعومة (بأي ترتيب، وبعدد صفر أو أكثر):
/// - `allow <service:ident> port <port:expr>;`
/// - `deny <service:ident> port <port:expr>;`
///
/// الثوابت المطلوبة:
/// - يعمل من أي وحدة فرعية دون استيراد أنواع هذه الحزمة.
/// - يقيّم كل تعبير `<port:expr>` مرةً واحدةً فقط (بلا تقييم مزدوج).
/// - يحافظ على النظافة النطاقية ضد تصادم أسماء المتغيرات المحلية لدى المستدعي.
/// - يخزّن اسم الخدمة كسلسلة نصية من المعرّف (`<service>`).
#[macro_export]
macro_rules! policy_rules {
    ( $($tokens:tt)* ) => {{ $crate::milestone::__policy_rules_todo() }};
}

/// يتحقق من تدفق قواعد سياسة سطرًا بسطر ويصدر تقريرًا حتميًا وفق المواصفة التالية:
///
/// 1. **القراءة ومعالجة الأسطر (ترقيم يبدأ من `1`):**
///    - اقرأ من `reader` سطرًا بسطر مع تجريد نهاية السطر `LF`/`CRLF`، وتجاهل الأسطر الفارغة
///      والأسطر التي يبدأ نصها (بعد `trim()`) بـ `'#'` دون عدّها أخطاءً.
/// 2. **تحليل كل قاعدة صالحة (`ACTION|SERVICE|PORT`):**
///    - يجب أن يتكوّن السطر من 3 حقول مفصولة بـ `'|'` بالضبط.
///    - `ACTION` (غير حسّاس لحالة الأحرف بعد `trim()`) إما `"allow"` أو `"deny"`.
///    - `SERVICE` غير فارغ بعد `trim()` ويُطبَّع لأحرف ASCII صغيرة.
///    - `PORT` عدد `u16` ضمن النطاق `1024..=65535`.
/// 3. **التعافي والتشخيص:**
///    - القواعد الصالحة تُضاف إلى `report.rules` بالترتيب.
///    - الأسطر غير الصالحة لا تسبب `panic!`؛ تُسجَّل في `report.diagnostics` برقم السطر ورسالة `PolicyError`
///      (مقترنةً بنص السبب الداخلي عند وجود `Error::source()`).
/// 4. **فصل التدفقات والتفريغ ورمز الخروج:**
///    - لكل تشخيص في `diagnostics`، اكتب سطرًا على `stderr` بالصيغة: `line <N>: <message>`.
///    - إن لم توجد أخطاء، اترك `stderr` فارغًا تمامًا.
///    - اكتب سطر JSON صافٍ واحد على `stdout` بالصيغة:
///      `{"valid":<V>,"invalid":<I>,"allowed":<A>,"denied":<D>}`
///    - استدعِ `flush()` صراحةً على كلٍّ من `stdout` و `stderr`، ومرّر أي خطأ I/O كـ `Err(PolicyError::Io(_))`.
///    - `exit_code` يساوي `ExitCode::SUCCESS` إذا كانت `diagnostics.is_empty()`، وإلا `ExitCode::FAILURE`.
#[expect(unused_variables, reason = "تحدي بداية غير محلول حتى يكمله المتعلّم")]
pub fn validate_policy_stream<R: BufRead, W1: Write, W2: Write>(
    reader: R,
    stdout: W1,
    stderr: W2,
) -> Result<ValidationReport, PolicyError> {
    todo!("نفّذ خط أنابيب التحقق والتشخيص الحتمي للسياسات وفق المواصفة")
}

#[cfg(test)]
mod tests {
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
        let (built, evals) = isolated_caller::build_rules();
        assert_eq!(evals, 2, "يجب تقييم تعبير المنفذ مرةً واحدةً فقط لكل قاعدة");
        assert_eq!(
            built,
            vec![
                PolicyRule {
                    action: PolicyAction::Allow,
                    service: String::from("api"),
                    port: 8001,
                },
                PolicyRule {
                    action: PolicyAction::Deny,
                    service: String::from("admin"),
                    port: 9002,
                },
            ]
        );

        let empty = crate::policy_rules! {};
        assert!(empty.is_empty());
    }

    #[test]
    fn milestone_validates_stream_separates_stdout_stderr_and_flushes() {
        let input =
            b"# header comment\n\nALLOW|Auth-API|8443\r\ndeny|Metrics|9090\n   # indented\n";
        let mut out = TrackingWriter::new();
        let mut err = TrackingWriter::new();

        let report = validate_policy_stream(BufReader::new(&input[..]), &mut out, &mut err)
            .expect("التدفق الصالح يجب أن ينجح");

        assert_eq!(report.exit_code, ExitCode::SUCCESS);
        assert!(report.diagnostics.is_empty());
        assert_eq!(
            report.rules,
            vec![
                PolicyRule {
                    action: PolicyAction::Allow,
                    service: String::from("auth-api"),
                    port: 8443,
                },
                PolicyRule {
                    action: PolicyAction::Deny,
                    service: String::from("metrics"),
                    port: 9090,
                },
            ]
        );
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
        let stream_report =
            validate_policy_stream(&mut spy_reader, &mut stream_out, &mut stream_err)
                .expect("المعالجة التدفقية في validate_policy_stream يجب أن تنجح");
        assert_eq!(stream_report.rules.len(), 256);
        assert!(stream_report.diagnostics.is_empty());
        assert_eq!(stream_report.exit_code, ExitCode::SUCCESS);
        spy_reader
            .check_streaming_compliant()
            .expect("يجب أن تعالج validate_policy_stream التدفق دون read_to_string/read_to_end");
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
            stderr_lines[3].starts_with("line 5:")
                && stderr_lines[3].contains(&expected_parse_source),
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
}
