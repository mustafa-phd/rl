//! الدرس 11.2: دفاعات القنوات الجانبية على مستوى المعالج، البحث ثابت الزمن في الجداول،
//! قناع حدود Spectre v1، التحقق من البصمات المثبّتة، وحاوية الأسرار المبنية مباشرةً على `zeroize::Zeroizing`.
//!
//! > **مرجعية البدائيات التشفيرية:** تعيش بدائيات التشفير الأساسية (`SecretKey` ثابت الطول 32 بايت
//! > و `constant_time_eq` العامة) في الحزمة المرجعية `examples/level-09-crypto-pqc` (`aead.rs`)،
//! > بينما تستخدم هذه الوحدة `subtle` و `zeroize::Zeroizing` مباشرةً لطبقة تحصين المستوى 11.

pub use secret_primitives::SecretBuffer;
use std::hint::black_box;
use subtle::{ConditionallySelectable, ConstantTimeEq};

/// حاوية سرّية متغيرة الطول لبيانات الجلسات وسجلات المراقبة في المستوى 11:
/// اسم مستعار مباشر لـ [`SecretBuffer`] (`ZeroizeOnDrop` + حجب `Debug` + `ConstantTimeEq`).
pub type SecretMaterial = SecretBuffer;

/// التحقق من بصمة مفتاح عام مثبّتة (`Noise_IK` / TLS Pinning، بطول 32 بايت)
/// بزمن ثابت عبر `subtle::ConstantTimeEq` مباشرةً.
pub fn verify_pinned_fingerprint(expected: &[u8; 32], candidate: &[u8; 32]) -> bool {
    bool::from(expected.ct_eq(candidate))
}

/// بحث ثابت الزمن والتخزين المؤقت في جدول S-Box عبر `subtle::ConditionallySelectable`؛
/// يزور جميع الخانات دون فهرسة تعتمد على `secret_idx` (الدرس 11.2).
pub fn ct_lookup<const N: usize>(table: &[u8; N], secret_idx: usize) -> u8 {
    let target = secret_idx as u64;
    let mut out = 0u8;
    for (i, &val) in table.iter().enumerate() {
        let is_match = (i as u64).ct_eq(&target);
        out = u8::conditional_select(&out, &val, is_match);
    }
    out
}

/// يحسب قناع حدود خاليًا من الفروع وفق خوارزمية نواة Linux (`array_index_mask_nospec` في `include/linux/nospec.h`).
///
/// - يعيد `usize::MAX` (`!0usize` — جميع البتات `1`) عندما يكون `index < size` (مع شرط `size <= isize::MAX as usize`
///   المضمون تلقائيًا لكل شريحة `&[u8]` في Rust).
/// - يعيد `0` عندما يكون `size == 0` أو `index >= size` (بما يشمل `index == size`، و `index == (isize::MAX as usize) + 1`،
///   و `index == usize::MAX`).
///
/// ## إثبات بتّ الإشارة بالمتمّم الثنائي:
/// - إذا كان `size == 0`: فإن `size.wrapping_sub(1) == usize::MAX` (البتّ الأعلى `1`)، وعند أي `index <= isize::MAX`
///   تبقى نتيجة الطرح سالبة، وعند `index > isize::MAX` يكون البتّ الأعلى في `index` نفسه `1`؛ لذا البتّ الأعلى في ناتج `|`
///   يساوي `1` دائمًا -> الإزاحة الحسابية `>> (BITS - 1)` تعطي `-1isize` -> النفي `!` يعطي `0`.
/// - إذا كان `index < size <= isize::MAX`: كلّ من `index` و `size - 1 - index` غير سالب (البتّ الأعلى `0`) ->
///   البتّ الأعلى في ناتج `|` يساوي `0` -> الإزاحة الحسابية تعطي `0isize` -> النفي `!` يعطي `!0usize`.
/// - إذا كان `index >= size`: إما أن يلتف `size - 1 - index` إلى قيمة سالبة (عند `size <= index <= isize::MAX`)،
///   أو يكون البتّ الأعلى في `index` نفسه `1` (عند `index > isize::MAX` بما فيها `usize::MAX` حيث يلتف الطرح لموجب!)،
///   ولذلك فإن عملية `index | ...` حاسمة لمنع عودة البتّ الأعلى إلى `0` -> النفي يعطي `0`.
///
/// > **حاجز اعتمادية البيانات:** تمرير `index` و `size` عبر `core::hint::black_box` يؤدي دور
/// > `OPTIMIZER_HIDE_VAR` في نواة Linux لمنع LLVM من اختزال القناع إلى `!0usize` بعد فحص الحدود؛
/// > وفي أنوية الإنتاج (`unsafe`) يُدعَّم بتعليمات عتادية (`cmp`/`sbb` أو `cmov` على `x86_64`، و `csdb` على `AArch64`).
#[inline]
pub fn array_index_mask_nospec(index: usize, size: usize) -> usize {
    let index = black_box(index);
    let size = black_box(size);
    !((index | size.wrapping_sub(1).wrapping_sub(index)) as isize >> (usize::BITS - 1)) as usize
}

/// قراءة محمية ضد التنفيذ التخميني **Spectre v1** من أي شريحة `&[u8]` مهما كان طولها (الدرس 11.2).
///
/// - تفحص `buf.is_empty()` أولًا لحماية الشريحة الفارغة (حيث حتى الفهرس المقنَّع `0` خارج الحدود).
/// - تفحص `idx >= buf.len()` معماريًا ثم تُقيّد الفهرس عبر [`array_index_mask_nospec`]
///   كي يبقى الفهرس في المسار التخميني ضمن `0..buf.len()` (إما `idx` الصالح أو `0`).
pub fn spectre_safe_get(buf: &[u8], idx: usize) -> Option<u8> {
    if buf.is_empty() || idx >= buf.len() {
        return None;
    }
    let mask = array_index_mask_nospec(idx, buf.len());
    buf.get(idx & mask).copied()
}
