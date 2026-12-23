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
//! للتحقق يدويًا:
//! `rustc --edition 2024 -D warnings exercises/ex-05-web-db/drills/04_hrtb_from_row_lifetime.rs -o /tmp/drill04 && /tmp/drill04`

trait FromRow<'r>: Sized {
    fn from_row(raw: &'r str) -> Option<Self>;
}

#[derive(Debug, PartialEq, Eq)]
struct UserRow {
    name: String,
}

impl<'r> FromRow<'r> for UserRow {
    fn from_row(raw: &'r str) -> Option<Self> {
        raw.strip_prefix("user:").map(|name| Self {
            name: name.to_string(),
        })
    }
}

// TODO: أصلح خطأ E0597 هنا — يجب أن يقبل قيد `T` استعارة صف محلي قصير العمر داخل `fetch_one`.
fn fetch_one<'a, T: FromRow<'a>>(wire_bytes: &[u8]) -> Option<T> {
    let local_row = String::from_utf8(wire_bytes.to_vec()).ok()?;
    T::from_row(&local_row)
}

fn main() {
    let user: Option<UserRow> = fetch_one(b"user:salma");
    assert_eq!(
        user,
        Some(UserRow {
            name: "salma".to_string()
        })
    );
    assert_eq!(fetch_one::<UserRow>(b"invalid"), None);
}
