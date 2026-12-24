//! مكتبة نواة للمستوى 3 (دروس 3.1–3.3):
//! - حدود الرؤية (`pub` / `pub(crate)`) وميزة `serde` الإضافية (`Additive Feature`).
//! - هرمية أخطاء مُنمَّطة عبر `thiserror::Error`.
//! - اختبارات الوحدة (`#[cfg(test)]`)، التكامل (`tests/`)، والتوثيق (`rustdoc`).

#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};
use std::num::ParseIntError;

pub use bounded_io_primitives::DEFAULT_MAX_LINE_BYTES;

/// أخطاء تهيئة الخدمة المُنمَّطة للمكتبة (قابلة للمطابقة عبر `match`).
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// النص المُدخل فارغ أو يحتوي مسافات فقط.
    #[error("الإعداد فارغ")]
    EmptyInput,

    /// فشل تحويل النص إلى رقم منفذ صحيح مع الحفاظ على سلسلة الأسباب (`Error::source`).
    #[error("منفذ غير رقمي")]
    InvalidPort(#[from] ParseIntError),

    /// رقم المنفذ يقع خارج النطاق غير المحجوز المسموح به.
    #[error("المنفذ {0} خارج النطاق المسموح (1024..=65535)")]
    OutOfRange(u16),
}

/// إعداد خدمة بسيط يدعم التسلسل اختياريًا عند تفعيل ميزة `serde` مع فرض التحقق أثناء فك التسلسل.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(try_from = "RawServiceConfig"))]
pub struct ServiceConfig {
    host: String,
    port: u16,
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
struct RawServiceConfig {
    host: String,
    port: u16,
}

#[cfg(feature = "serde")]
impl TryFrom<RawServiceConfig> for ServiceConfig {
    type Error = ConfigError;

    fn try_from(raw: RawServiceConfig) -> Result<Self, Self::Error> {
        if raw.host.trim().is_empty() {
            return Err(ConfigError::EmptyInput);
        }
        if raw.port < 1024 {
            return Err(ConfigError::OutOfRange(raw.port));
        }
        Ok(Self {
            host: raw.host,
            port: raw.port,
        })
    }
}

impl ServiceConfig {
    /// ينشئ إعداد خدمة جديدًا بعد التحقق من اسم المضيف ورقم المنفذ.
    ///
    /// # أمثلة
    /// ```
    /// use level_03_core_lib::ServiceConfig;
    ///
    /// let cfg = ServiceConfig::new("127.0.0.1", "8080").unwrap();
    /// assert_eq!(cfg.host(), "127.0.0.1");
    /// assert_eq!(cfg.port(), 8080);
    /// ```
    pub fn new(host: impl Into<String>, raw_port: &str) -> Result<Self, ConfigError> {
        let host = host.into();
        if host.trim().is_empty() {
            return Err(ConfigError::EmptyInput);
        }
        let port = parse_port(raw_port)?;
        Ok(Self { host, port })
    }

    /// يعيد اسم المضيف المُتحقَّق منه.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// يعيد رقم المنفذ المُتحقَّق منه.
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// يحلّل نص المنفذ ويتحقق من وقوعه ضمن النطاق `1024..=65535`.
///
/// # أمثلة
/// ```
/// use level_03_core_lib::{parse_port, ConfigError};
///
/// assert_eq!(parse_port(" 8080 ").unwrap(), 8080);
/// assert!(matches!(parse_port(""), Err(ConfigError::EmptyInput)));
/// assert!(matches!(parse_port("80"), Err(ConfigError::OutOfRange(80))));
/// ```
pub fn parse_port(raw: &str) -> Result<u16, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::EmptyInput);
    }
    let port: u16 = trimmed.parse()?;
    if port < 1024 {
        return Err(ConfigError::OutOfRange(port));
    }
    Ok(port)
}

/// دالة داخلية مرئية داخل الحزمة فقط (لا تُكشف في الواجهة العامة).
pub(crate) fn normalize_user(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

/// يبني رمز مستخدم موحّدًا اعتمادًا على التطبيع الداخلي.
///
/// # أمثلة
/// ```
/// use level_03_core_lib::build_token;
///
/// assert_eq!(build_token("  Admin "), "tok:admin");
/// ```
pub fn build_token(user: &str) -> String {
    format!("tok:{}", normalize_user(user))
}

/// يحسب النسبة المئوية الصحيحة دون قسمة على صفر ودون فيضان وسيط عبر التوسيع إلى `u128`.
///
/// # أمثلة
/// ```
/// use level_03_core_lib::percent;
///
/// assert_eq!(percent(25, 100), Some(25));
/// assert_eq!(percent(u64::MAX, u64::MAX), Some(100));
/// assert_eq!(percent(1, 0), None);
/// ```
pub fn percent(part: u64, total: u64) -> Option<u64> {
    let p = u128::from(part) * 100;
    let t = u128::from(total);
    u64::try_from(p.checked_div(t)?).ok()
}

/// سمة لعزل مصدر الوقت في الاختبارات (Trait-based Mocking).
pub trait Clock {
    fn now_secs(&self) -> u64;
}

/// يتحقق من انتهاء صلاحية الرمز مقارنةً بالوقت الحالي من `Clock`.
pub fn is_expired(expires_at: u64, clock: &dyn Clock) -> bool {
    clock.now_secs() >= expires_at
}

/// يصفّي الأسطر التي تحتوي `needle` من أي تدفق `BufRead` إلى أي `Write` بحدّ أقصى صارم لطول السطر
/// (`bounded_io_primitives::for_each_bounded_line`) وتحويل `UTF-8` آمن عبر `String::from_utf8_lossy`.
pub fn filter_lines_bounded<R: BufRead, W: Write>(
    reader: R,
    mut writer: W,
    needle: &str,
    max_line_bytes: usize,
) -> io::Result<usize> {
    let mut count = 0;
    bounded_io_primitives::for_each_bounded_line(reader, max_line_bytes, |line_bytes| {
        let line = String::from_utf8_lossy(line_bytes);
        if line.contains(needle) {
            writeln!(writer, "{line}")?;
            count += 1;
        }
        Ok(())
    })?;
    writer.flush()?;
    Ok(count)
}

/// يصفّي الأسطر التي تحتوي `needle` من أي تدفق `BufRead` إلى أي `Write` ويُفرغ المخزن
/// باستخدام الحد الافتراضي [`DEFAULT_MAX_LINE_BYTES`].
///
/// # أمثلة
/// ```
/// use std::io::{BufReader, BufWriter};
/// use level_03_core_lib::filter_lines;
///
/// let input = b"INFO ok\nERROR disk full\nERROR timeout\n";
/// let mut out = Vec::new();
/// let matched = filter_lines(BufReader::new(&input[..]), BufWriter::new(&mut out), "ERROR").unwrap();
/// assert_eq!(matched, 2);
/// assert_eq!(String::from_utf8(out).unwrap(), "ERROR disk full\nERROR timeout\n");
/// ```
pub fn filter_lines<R: BufRead, W: Write>(reader: R, writer: W, needle: &str) -> io::Result<usize> {
    filter_lines_bounded(reader, writer, needle, DEFAULT_MAX_LINE_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;
    use std::io::{BufReader, BufWriter};

    struct FakeClock(u64);

    impl Clock for FakeClock {
        fn now_secs(&self) -> u64 {
            self.0
        }
    }

    #[test]
    fn normalizes_private_user_name() {
        assert_eq!(normalize_user("  RuStAcEaN \n"), "rustacean");
    }

    #[test]
    fn parse_port_variants_and_error_source() {
        assert_eq!(parse_port("8443").unwrap(), 8443);
        assert!(matches!(parse_port("   "), Err(ConfigError::EmptyInput)));
        assert!(matches!(
            parse_port("443"),
            Err(ConfigError::OutOfRange(443))
        ));

        let err = parse_port("abc").unwrap_err();
        assert!(matches!(err, ConfigError::InvalidPort(_)));
        assert_eq!(err.to_string(), "منفذ غير رقمي");
        assert!(
            err.source().is_some(),
            "يجب أن يحافظ #[from] على Error::source()"
        );
    }

    #[test]
    fn clock_expiration_boundary() {
        assert!(!is_expired(100, &FakeClock(99)));
        assert!(is_expired(100, &FakeClock(100)));
        assert!(is_expired(100, &FakeClock(500)));
    }

    #[test]
    fn percent_handles_zero_and_normal_values() {
        assert_eq!(percent(1, 0), None);
        assert_eq!(percent(0, 0), None);
        assert_eq!(percent(0, u64::MAX), Some(0));
        assert_eq!(percent(3, 4), Some(75));
        assert_eq!(percent(u64::MAX, u64::MAX), Some(100));
        assert_eq!(percent(u64::MAX, 1), None);
    }

    #[test]
    fn filter_lines_in_memory() {
        let data = b"INFO started\r\nWARN slow\nERROR crashed\r\nERROR timeout";
        let mut out = Vec::new();
        let n = filter_lines(BufReader::new(&data[..]), BufWriter::new(&mut out), "ERROR").unwrap();
        assert_eq!(n, 2);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "ERROR crashed\nERROR timeout\n"
        );
    }

    #[test]
    fn filter_lines_bounded_handles_non_utf8_and_enforces_line_limit() {
        let raw = b"INFO \xff\xfe ok\nERROR bad\xffbyte\n";
        let mut out = Vec::new();
        let n = filter_lines_bounded(
            BufReader::new(&raw[..]),
            BufWriter::new(&mut out),
            "ERROR",
            64,
        )
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(String::from_utf8(out).unwrap(), "ERROR bad\u{FFFD}byte\n");

        let exact = b"ERROR 1234\n";
        let mut out_exact = Vec::new();
        assert_eq!(
            filter_lines_bounded(
                BufReader::new(&exact[..]),
                BufWriter::new(&mut out_exact),
                "ERROR",
                10,
            )
            .unwrap(),
            1
        );

        let too_long = b"ERROR 12345\n";
        let err = filter_lines_bounded(
            BufReader::new(&too_long[..]),
            BufWriter::new(Vec::new()),
            "ERROR",
            10,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let unbounded = b"ERROR 1234567890";
        let err = filter_lines_bounded(
            BufReader::new(&unbounded[..]),
            BufWriter::new(Vec::new()),
            "ERROR",
            10,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let err_zero = filter_lines_bounded(
            BufReader::new(&exact[..]),
            BufWriter::new(Vec::new()),
            "ERROR",
            0,
        )
        .unwrap_err();
        assert_eq!(err_zero.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn filter_lines_bounded_handles_exact_limit_crlf_lf_eof_bare_cr_and_over_limit() {
        // Exact-limit LF (10 bytes payload + \n)
        let mut out = Vec::new();
        assert_eq!(
            filter_lines_bounded(
                BufReader::new(&b"ERROR 1234\n"[..]),
                BufWriter::new(&mut out),
                "ERROR",
                10,
            )
            .unwrap(),
            1
        );
        assert_eq!(out, b"ERROR 1234\n");

        // Exact-limit CRLF (10 bytes payload + \r\n)
        out.clear();
        assert_eq!(
            filter_lines_bounded(
                BufReader::new(&b"ERROR 1234\r\n"[..]),
                BufWriter::new(&mut out),
                "ERROR",
                10,
            )
            .unwrap(),
            1
        );
        assert_eq!(out, b"ERROR 1234\n");

        // Exact-limit EOF (10 bytes payload, no terminator)
        out.clear();
        assert_eq!(
            filter_lines_bounded(
                BufReader::new(&b"ERROR 1234"[..]),
                BufWriter::new(&mut out),
                "ERROR",
                10,
            )
            .unwrap(),
            1
        );
        assert_eq!(out, b"ERROR 1234\n");

        // Bare CR at EOF is preserved as part of payload (never stripped without \n)
        out.clear();
        assert_eq!(
            filter_lines_bounded(
                BufReader::new(&b"ERROR 123\r"[..]),
                BufWriter::new(&mut out),
                "ERROR",
                10,
            )
            .unwrap(),
            1
        );
        assert_eq!(out, b"ERROR 123\r\n");

        // max_line_bytes + 1 rejected for LF, CRLF, EOF, and bare CR at EOF
        for oversized in [
            b"ERROR 12345\n".as_slice(),
            b"ERROR 12345\r\n".as_slice(),
            b"ERROR 12345".as_slice(),
            b"ERROR 1234\r".as_slice(),
        ] {
            let err = filter_lines_bounded(
                BufReader::new(oversized),
                BufWriter::new(Vec::new()),
                "ERROR",
                10,
            )
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn service_config_new_rejects_empty_host() {
        assert!(matches!(
            ServiceConfig::new("", "8080"),
            Err(ConfigError::EmptyInput)
        ));
        assert!(matches!(
            ServiceConfig::new("   ", "8080"),
            Err(ConfigError::EmptyInput)
        ));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn service_config_deserialize_enforces_validation() {
        let valid: ServiceConfig =
            serde_json::from_str(r#"{"host": "127.0.0.1", "port": 8080}"#).unwrap();
        assert_eq!(valid.host(), "127.0.0.1");
        assert_eq!(valid.port(), 8080);
        let roundtrip: ServiceConfig =
            serde_json::from_str(&serde_json::to_string(&valid).unwrap()).unwrap();
        assert_eq!(roundtrip, valid);

        assert!(serde_json::from_str::<ServiceConfig>(r#"{"host": "", "port": 22}"#).is_err());
        assert!(serde_json::from_str::<ServiceConfig>(r#"{"host": "   ", "port": 8080}"#).is_err());
        assert!(
            serde_json::from_str::<ServiceConfig>(r#"{"host": "127.0.0.1", "port": 22}"#).is_err()
        );
    }
}
