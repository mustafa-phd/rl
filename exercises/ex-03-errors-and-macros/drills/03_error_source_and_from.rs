//! تدريب 03 — سلسلة الأخطاء `Error::source()` والتحويل التلقائي `From` مع عامل `?`.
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
    // خطأ مقصود (E0277): ينقص تحويل From<ParseIntError> للنوع PortError!
    let port: u16 = trimmed.parse()?;
    Ok(port)
}

fn assert_error_contract<E: Error + Send + Sync + 'static>() {}

fn main() {
    assert_error_contract::<PortError>();
    assert_eq!(load_port("PORT", "8080").unwrap(), 8080);

    let err = load_port("PORT", "bad").unwrap_err();
    let cause = err.source().expect("يجب إرجاع السبب الأصلي");
    assert!(cause.downcast_ref::<ParseIntError>().is_some());
}
