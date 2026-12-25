//! # تمرين اختبار الطفرات وحقن الأعطال (`Mutation / Fault-Injection Testing` — درس 3.3)
//!
//! في هذا التمرين لديك تنفيذ مرجعي سليم (`reference_parse_kv_record`) و4 طفرات معيبة عمدًا
//! (`MUTANT_PARSERS`) تغطي أعطالًا شائعة في المحلّلات الإنتاجية:
//! 1. خطأ حدّي بمقدار واحد (`off-by-one`) عند `max_len`.
//! 2. قبول بايتات غير صالحة لـ UTF-8 أو مفتاح فارغ.
//! 3. ابتلاع خطأ التنسيق عند غياب الفاصل `'='` بدل إرجاع `Err`.
//! 4. تشويه القيمة بحذف بايتاتها الأخيرة أو تجاهل الفواصل المتكررة بشكل خاطئ.
//!
//! **المطلوب من المتعلّم:** اكتب دالة [`verify_record_parser`] بحيث:
//! - تنجح (تعود دون `panic!`) عند تمرير [`reference_parse_kv_record`].
//! - تذعر (`panic!`) على **كل** طفرة في [`MUTANT_PARSERS`] دون استثناء!

use std::fmt;

/// خطأ تحليل سجل ثنائي `key=value` محدود الطول.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordParseError {
    /// تجاوز المدخل الحد الأقصى المسموح به `max_len`.
    TooLong { actual: usize, max_len: usize },
    /// البايتات ليست نص UTF-8 صالحًا.
    InvalidUtf8,
    /// السجل لا يحتوي الفاصل `'='`.
    MissingSeparator,
    /// المفتاح فارغ بعد التقليم.
    EmptyKey,
}

impl fmt::Display for RecordParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { actual, max_len } => {
                write!(f, "record length {actual} exceeds max {max_len}")
            }
            Self::InvalidUtf8 => write!(f, "record is not valid UTF-8"),
            Self::MissingSeparator => write!(f, "record missing '=' separator"),
            Self::EmptyKey => write!(f, "record key must not be empty"),
        }
    }
}

impl std::error::Error for RecordParseError {}

/// توقيع دالة تحليل سجل `key=value` بحدّ أقصى للطول بالبايتات.
pub type RecordParserFn = fn(&[u8], usize) -> Result<(String, String), RecordParseError>;

/// التنفيذ المرجعي الصحيح:
/// - يرفض أي مدخل يتجاوز طوله `max_len` (التساوي التام مسموح).
/// - يرفض البايتات غير الصالحة لـ UTF-8.
/// - يقسم عند أول `'='` فقط (أي `'='` إضافية تبقى ضمن القيمة).
/// - يرفض المفتاح الفارغ بعد `trim()`.
pub fn reference_parse_kv_record(
    input: &[u8],
    max_len: usize,
) -> Result<(String, String), RecordParseError> {
    if input.len() > max_len {
        return Err(RecordParseError::TooLong {
            actual: input.len(),
            max_len,
        });
    }
    let text = std::str::from_utf8(input).map_err(|_| RecordParseError::InvalidUtf8)?;
    let (raw_key, raw_val) = text
        .split_once('=')
        .ok_or(RecordParseError::MissingSeparator)?;
    let key = raw_key.trim();
    if key.is_empty() {
        return Err(RecordParseError::EmptyKey);
    }
    Ok((key.to_string(), raw_val.trim().to_string()))
}

/// طفرة 1: خطأ حدّي (`>=` بدل `>` يرفض المدخلات المساوية تمامًا لـ `max_len`).
fn mutant_off_by_one_max_len(
    input: &[u8],
    max_len: usize,
) -> Result<(String, String), RecordParseError> {
    if input.len() >= max_len {
        return Err(RecordParseError::TooLong {
            actual: input.len(),
            max_len,
        });
    }
    reference_parse_kv_record(input, max_len)
}

/// طفرة 2: تقبل بايتات غير صالحة لـ UTF-8 عبر `from_utf8_lossy` بدل إرجاع `InvalidUtf8`.
fn mutant_lossy_utf8(input: &[u8], max_len: usize) -> Result<(String, String), RecordParseError> {
    if input.len() > max_len {
        return Err(RecordParseError::TooLong {
            actual: input.len(),
            max_len,
        });
    }
    let text = String::from_utf8_lossy(input);
    let (raw_key, raw_val) = text
        .split_once('=')
        .ok_or(RecordParseError::MissingSeparator)?;
    let key = raw_key.trim();
    if key.is_empty() {
        return Err(RecordParseError::EmptyKey);
    }
    Ok((key.to_string(), raw_val.trim().to_string()))
}

/// طفرة 3: تبتلع خطأ غياب الفاصل `'='` وتعيد قيمة فارغة بدل `Err(MissingSeparator)`.
fn mutant_swallow_missing_separator(
    input: &[u8],
    max_len: usize,
) -> Result<(String, String), RecordParseError> {
    if input.len() > max_len {
        return Err(RecordParseError::TooLong {
            actual: input.len(),
            max_len,
        });
    }
    let text = std::str::from_utf8(input).map_err(|_| RecordParseError::InvalidUtf8)?;
    let (raw_key, raw_val) = text.split_once('=').unwrap_or((text, ""));
    let key = raw_key.trim();
    if key.is_empty() {
        return Err(RecordParseError::EmptyKey);
    }
    Ok((key.to_string(), raw_val.trim().to_string()))
}

/// طفرة 4: تقسم عند آخر `'='` (`rsplit_once`) بدل أول `'='` فتفسد القيم المحتوية على `'='`.
fn mutant_rsplit_corrupts_value(
    input: &[u8],
    max_len: usize,
) -> Result<(String, String), RecordParseError> {
    if input.len() > max_len {
        return Err(RecordParseError::TooLong {
            actual: input.len(),
            max_len,
        });
    }
    let text = std::str::from_utf8(input).map_err(|_| RecordParseError::InvalidUtf8)?;
    let (raw_key, raw_val) = text
        .rsplit_once('=')
        .ok_or(RecordParseError::MissingSeparator)?;
    let key = raw_key.trim();
    if key.is_empty() {
        return Err(RecordParseError::EmptyKey);
    }
    Ok((key.to_string(), raw_val.trim().to_string()))
}

/// قائمة الطفرات المعيبة التي يجب أن تكشفها دالة المتعلّم [`verify_record_parser`].
pub const MUTANT_PARSERS: &[(&str, RecordParserFn)] = &[
    ("off_by_one_max_len", mutant_off_by_one_max_len),
    ("lossy_utf8", mutant_lossy_utf8),
    (
        "swallow_missing_separator",
        mutant_swallow_missing_separator,
    ),
    ("rsplit_corrupts_value", mutant_rsplit_corrupts_value),
];

/// دالة اختبارات يكتبها المتعلّم للتحقق من أي تنفيذ لـ `RecordParserFn`.
///
/// يجب أن تنجح هذه الدالة على [`reference_parse_kv_record`] وتذعر (`assert!`/`assert_eq!`)
/// على كل طفرة في [`MUTANT_PARSERS`].
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn verify_record_parser(parser: RecordParserFn) {
    todo!("اكتب تأكيدات اختبارية تنجح على reference_parse_kv_record وتكشف جميع الطفرات المعيبة")
}

/// غلاف تمرير مكافئ سلوكيًا لـ `reference_parse_kv_record` بعنوان دالة مختلف
/// لمنع التحايل بمقارنة مؤشرات الدوال بدل اختبار سلوك `parser`.
fn equivalent_forwarding_parser(
    input: &[u8],
    max_len: usize,
) -> Result<(String, String), RecordParseError> {
    reference_parse_kv_record(input, max_len)
}

/// يشغّل [`verify_record_parser`] على التنفيذ المرجعي وغلافه المكافئ سلوكيًا،
/// ثم يتحقق من أنها تقتل كل طفرة في [`MUTANT_PARSERS`].
pub fn assert_fault_catching_suite_kills_all_mutants() {
    verify_record_parser(reference_parse_kv_record);
    verify_record_parser(equivalent_forwarding_parser);

    for &(name, mutant) in MUTANT_PARSERS {
        let survived = std::panic::catch_unwind(|| verify_record_parser(mutant)).is_ok();
        assert!(
            !survived,
            "مجموعة اختباراتك في verify_record_parser فشلت في كشف الطفرة المعيبة `{name}`!"
        );
    }
}
