//! تدريب 4 (درس 5.2 — مدة صلاحية الصف المحلي مع القيود عالية الرتبة `HRTB` في `sqlx`):
//!
//! الخطأ المقصود (`E0597`):
//! التوقيع الحالي يربط قيد `FromRow` بمدة صلاحية يختارها المتصل الخارجي،
//! بينما يعيش المخزن `local_row` داخل الدالة فقط ويُحرَّر قبل العودة؛ فيرفض المترجم استعارته.
//!
//! المطلوب إصلاحه:
//! - لا تعدّل سمة `FromRow<'r>` ولا هيكل `UserRow`.
//! - أصلح توقيع `fetch_one` بحيث يقبل أي مدة صلاحية محلية يختارها جسم الدالة
//!   لا مدة صلاحية يفرضها المتصل الخارجي.
//!
//! للتحقق عبر حارس التدريبات:
//! `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db --test drill_harness`
#![crate_type = "lib"]

pub trait FromRow<'r>: Sized {
    fn from_row(raw: &'r str) -> Option<Self>;
}

#[derive(Debug, PartialEq, Eq)]
pub struct UserRow {
    pub name: String,
}

impl<'r> FromRow<'r> for UserRow {
    fn from_row(raw: &'r str) -> Option<Self> {
        raw.strip_prefix("user:").map(|name| Self {
            name: name.to_string(),
        })
    }
}

pub fn fetch_one<'a, T: FromRow<'a>>(wire_bytes: &[u8]) -> Option<T> {
    let local_row = String::from_utf8(wire_bytes.to_vec()).ok()?;
    T::from_row(&local_row)
}
