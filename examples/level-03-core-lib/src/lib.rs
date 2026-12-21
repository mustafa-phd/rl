//! مكتبة نواة للمستوى 3 (دروس 3.1–3.3):
//! - حدود الرؤية (`pub` / `pub(crate)`) وميزة `serde` الإضافية (`Additive Feature`).
//! - هرمية أخطاء مُنمَّطة عبر `thiserror::Error`.
//! - اختبارات الوحدة (`#[cfg(test)]`)، التكامل (`tests/`)، والتوثيق (`rustdoc`).

use std::io::{self, BufRead, Write};
use std::num::ParseIntError;

/// أخطاء تهيئة الخدمة المُنمَّطة للمكتبة (قابلة للمطابقة عبر `match`).
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// النص المُدخل فارغ أو يحتوي مسافات فقط.
    #[error("الإعداد فارغ")]
    EmptyInput,

    /// فشل تحويل النص إلى رقم منفذ صحيح مع الحفاظ على سلسلة الأسباب (`Error::source`).
    #[error("منفذ غير رقمي: {0}")]
    InvalidPort(#[from] ParseIntError),

    /// رقم المنفذ يقع خارج النطاق غير المحجوز المسموح به.
    #[error("المنفذ {0} خارج النطاق المسموح (1024..=65535)")]
    OutOfRange(u16),
}

/// إعداد خدمة بسيط يدعم التسلسل اختياريًا عند تفعيل ميزة `serde`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ServiceConfig {
    pub host: String,
    pub port: u16,
}

impl ServiceConfig {
    /// ينشئ إعداد خدمة جديدًا بعد التحقق من صحة رقم المنفذ.
    ///
    /// # أمثلة
    /// ```
    /// use level_03_core_lib::ServiceConfig;
    ///
    /// let cfg = ServiceConfig::new("127.0.0.1", "8080").unwrap();
    /// assert_eq!(cfg.host, "127.0.0.1");
    /// assert_eq!(cfg.port, 8080);
    /// ```
    pub fn new(host: impl Into<String>, raw_port: &str) -> Result<Self, ConfigError> {
        let port = parse_port(raw_port)?;
        Ok(Self {
            host: host.into(),
            port,
        })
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

/// يحسب النسبة المئوية الصحيحة بين `0` و `100` دون قسمة على صفر.
///
/// # أمثلة
/// ```
/// use level_03_core_lib::percent;
///
/// assert_eq!(percent(25, 100), Some(25));
/// assert_eq!(percent(1, 0), None);
/// ```
pub fn percent(part: u64, total: u64) -> Option<u64> {
    part.saturating_mul(100).checked_div(total)
}

/// سمة لعزل مصدر الوقت في الاختبارات (Trait-based Mocking).
pub trait Clock {
    fn now_secs(&self) -> u64;
}

/// يتحقق من انتهاء صلاحية الرمز مقارنةً بالوقت الحالي من `Clock`.
pub fn is_expired(expires_at: u64, clock: &dyn Clock) -> bool {
    clock.now_secs() >= expires_at
}

/// يصفّي الأسطر التي تحتوي `needle` من أي تدفق `BufRead` إلى أي `Write` ويُفرغ المخزن.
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
pub fn filter_lines<R: BufRead, W: Write>(
    reader: R,
    mut writer: W,
    needle: &str,
) -> io::Result<usize> {
    let mut count = 0;
    for line in reader.lines() {
        let line = line?;
        if line.contains(needle) {
            writeln!(writer, "{line}")?;
            count += 1;
        }
    }
    writer.flush()?;
    Ok(count)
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
        assert_eq!(percent(3, 4), Some(75));
    }

    #[test]
    fn filter_lines_in_memory() {
        let data = b"INFO started\nWARN slow\nERROR crashed\n";
        let mut out = Vec::new();
        let n = filter_lines(BufReader::new(&data[..]), BufWriter::new(&mut out), "ERROR").unwrap();
        assert_eq!(n, 1);
        assert_eq!(String::from_utf8(out).unwrap(), "ERROR crashed\n");
    }
}
