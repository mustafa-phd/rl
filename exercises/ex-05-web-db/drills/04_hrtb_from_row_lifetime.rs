//! تدريب 4 (درس 5.2 — مدة صلاحية الصف المحلي مع القيود عالية الرتبة `HRTB`، رمز خطأ المترجم `E0597`):
//!
//! **العقد وثوابت الاستعارة:**
//! - لا يجوز تعديل سمة `FromRow` ولا هيكل `UserRow`.
//! - يجب أن تفكّ `fetch_one` ترميز `wire_bytes` إلى نص `UTF-8` محلي وتُمرّر مرجعًا له إلى `T::from_row`
//!   بحيث تعمل مع أي نوع يطبّق `FromRow` لأي مدة صلاحية محلية يختارها جسم الدالة، وتعيد `None` للبايتات غير الصالحة.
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
