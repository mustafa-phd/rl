//! تدريب 03 — سلسلة الأخطاء والتحويل التلقائي مع عامل `?` (`E0271`).
//!
//! المهمة: أصلح `PortError` بحيث:
//! 1. يقبل عامل `?` داخل `load_port` تحويل `ParseIntError` تلقائيًا إلى `PortError::Parse`.
//! 2. يعرّض `Error::source()` السبب الأصلي لـ `PortError::Parse` بحيث ينجح `downcast_ref::<ParseIntError>()`.
//! 3. يبقى `PortError` مالكًا لبياناته ومحققًا لقيد `Send + Sync + 'static` مع الإبقاء على `#[non_exhaustive]`.
#![crate_type = "lib"]

use std::error::Error;
use std::fmt;
use std::num::ParseIntError;

#[derive(Debug)]
#[non_exhaustive]
pub enum PortError<'a> {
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

pub fn load_port<'a>(field: &'a str, raw: &str) -> Result<u16, PortError<'a>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PortError::Empty(field));
    }
    let port: u16 = trimmed.parse()?;
    Ok(port)
}
