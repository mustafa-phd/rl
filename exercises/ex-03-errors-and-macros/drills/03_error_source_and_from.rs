//! تدريب 03 — سلسلة الأخطاء `Error::source()` والتحويل التلقائي `From` مع عامل `?` (`E0271`).
//!
//! المهمة: أصلح `PortError` بحيث:
//! 1. يقبل عامل `?` داخل `load_port` تحويل `ParseIntError` تلقائيًا إلى `PortError::Parse`.
//! 2. يعرّض `Error::source()` السبب الأصلي لـ `PortError::Parse` بحيث ينجح `downcast_ref::<ParseIntError>()`.
//! 3. يبقى `PortError` مالكًا لبياناته ومحققًا لقيد `Send + Sync + 'static`.

use std::error::Error;
use std::fmt;
use std::num::ParseIntError;

#[derive(Debug)]
enum PortError<'a> {
    Empty(&'a str),
    Parse(ParseIntError),
}

impl fmt::Display for PortError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty(field) => write!(f, "الحقل {field} فارغ"),
            Self::Parse(_) => write!(f, "فشل تحليل المنفذ"),
        }
    }
}

impl Error for PortError<'_> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Empty(_) => None,
            Self::Parse(e) => Some(e),
        }
    }
}

fn load_port<'a>(field: &'a str, raw: &str) -> Result<u16, PortError<'a>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PortError::Empty(field));
    }
    // خطأ مقصود (E0271): ينقص تحويل From<ParseIntError> للنوع PortError!
    let port: u16 = trimmed.parse()?;
    Ok(port)
}

fn assert_error_contract<E: Error + Send + Sync + 'static>(_: &E) {}

fn main() {
    assert_eq!(load_port("PORT", "8080").unwrap(), 8080);

    let (empty_err, parse_err) = {
        let field = String::from("APP_PORT");
        let empty = load_port(&field, "   ").unwrap_err();
        let parse = load_port(&field, "bad").unwrap_err();
        (empty, parse)
    };

    assert_error_contract(&empty_err);
    assert_error_contract(&parse_err);

    assert!(empty_err.source().is_none());
    assert!(empty_err.to_string().contains("APP_PORT"));

    let cause = parse_err.source().expect("يجب إرجاع السبب الأصلي");
    assert!(cause.downcast_ref::<ParseIntError>().is_some());
}
