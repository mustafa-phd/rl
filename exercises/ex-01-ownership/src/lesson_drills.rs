//! # تمارين سريعة لكل درس (دروس 1.1 – 1.4)
//!
//! أربعة تمارين صغيرة ومباشرة لتطبيق مفاهيم كل درس فور إنهائه قبل الانتقال إلى
//! التمارين المركّبة في `src/lib.rs` ومشروع المرحلة في `src/milestone.rs`:
//! - **الدرس 1.1:** [`kilobytes_to_bytes`] — الأنواع العددية الصحيحة والتوسيع الآمن (`u32` -> `u64`).
//! - **الدرس 1.2:** [`classify_http_status`] — التعبيرات و`match` مع نطاقات شاملة (`..=`).
//! - **الدرس 1.3:** [`take_and_count_bytes`] — الملكية ونقل القيم (`Move`) دون `.clone()`.
//! - **الدرس 1.4:** [`sum_and_double_in_place`] — الاستعارة المتغيرة للشرائح (`&mut [i32]`) وفكّ المرجع (`*x`).
//!
//! شغّل تمرين درس واحد مباشرةً، مثلًا:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership lesson_1_1
//! ```

/// **تمرين الدرس 1.1 (المتغيرات والأنواع الأساسية):**
/// حوّل عدد الكيلوبايت `kb: u32` إلى بايتات من النوع `u64` (حيث `1` كيلوبايت = `1_024` بايت).
///
/// - وسّع القيمة إلى `u64` قبل الضرب حتى لا يحدث فيضان عند `u32::MAX`.
#[allow(unused_variables)]
pub fn kilobytes_to_bytes(kb: u32) -> u64 {
    todo!("أكمل تمرين الدرس 1.1: kilobytes_to_bytes")
}

/// **تمرين الدرس 1.2 (الدوال، التعبيرات، و`match`):**
/// صنّف رمز حالة HTTP `code` إلى إحدى السلاسل الثابتة التالية:
/// - `200..=299` -> `"ok"`
/// - `400..=499` -> `"client_error"`
/// - `500..=599` -> `"server_error"`
/// - غير ذلك -> `"other"`
#[allow(unused_variables)]
pub fn classify_http_status(code: u16) -> &'static str {
    todo!("أكمل تمرين الدرس 1.2: classify_http_status")
}

/// **تمرين الدرس 1.3 (نموذج الذاكرة والملكية):**
/// استلم سلسلة مملوكة `payload: String`، احسب طولها بالبايتات، ثم أعد الملكية مع الطول
/// في صف `(payload, byte_len)` دون أي استنساخ (`.clone()`).
#[allow(unused_variables)]
pub fn take_and_count_bytes(payload: String) -> (String, usize) {
    todo!("أكمل تمرين الدرس 1.3: take_and_count_bytes")
}

/// **تمرين الدرس 1.4 (الاستعارة والشرائح):**
/// ضاعِف كل عنصر في الشريحة المتغيرة `nums: &mut [i32]` في مكانه،
/// ثم أعد مجموع العناصر بعد المضاعفة.
#[allow(unused_variables)]
pub fn sum_and_double_in_place(nums: &mut [i32]) -> i32 {
    todo!("أكمل تمرين الدرس 1.4: sum_and_double_in_place")
}

#[cfg(test)]
#[path = "lesson_drills_tests.rs"]
mod tests;
