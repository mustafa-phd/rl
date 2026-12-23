//! الدرس 11.2: دفاعات القنوات الجانبية على مستوى المعالج، البحث ثابت الزمن في الجداول،
//! قناع حدود Spectre v1، التحقق من البصمات المثبّتة، وحاوية الأسرار المبنية مباشرةً على `zeroize::Zeroizing`.
//!
//! > **مرجعية البدائيات التشفيرية:** تعيش بدائيات التشفير الأساسية (`SecretKey` ثابت الطول 32 بايت
//! > و `constant_time_eq` العامة) في الحزمة المرجعية `examples/level-09-crypto-pqc` (`aead.rs`)،
//! > بينما تستخدم هذه الوحدة `subtle` و `zeroize::Zeroizing` مباشرةً لطبقة تحصين المستوى 11.

pub use secret_primitives::SecretBuffer;
use std::fmt;
use std::hint::black_box;
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// حاوية سرّية متغيرة الطول لبيانات الجلسات وسجلات المراقبة في المستوى 11،
/// مبنية على [`SecretBuffer`] لتصفير الذاكرة والسعة الاحتياطية عند `Drop` (`ZeroizeOnDrop`)
/// مع حجب محتواها بالكامل في `Debug` (بخلاف `SecretKey([u8; 32])` التشفيري في `level-09-crypto-pqc`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretMaterial {
    bytes: SecretBuffer,
}

impl SecretMaterial {
    /// إنشاء حاوية سرّية من بايتات خام مغلّفة بـ [`SecretBuffer`].
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: SecretBuffer::from_bytes(bytes),
        }
    }

    /// قراءة البايتات الخام عند الحاجة التشفيرية المباشرة فقط.
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_bytes()
    }

    /// طول السر بالبايتات.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// هل المخزن فارغ؟
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// مقارنة ثابتة الزمن مع سرّ آخر عبر `subtle::ConstantTimeEq` مباشرةً.
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.bytes.ct_eq(&other.bytes))
    }
}

impl fmt::Debug for SecretMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretMaterial([REDACTED])")
    }
}

/// التحقق من بصمة مفتاح عام مثبّتة (`Noise_IK` / TLS Pinning، بطول 32 بايت)
/// بزمن ثابت عبر `subtle::ConstantTimeEq` مباشرةً.
pub fn verify_pinned_fingerprint(expected: &[u8; 32], candidate: &[u8; 32]) -> bool {
    bool::from(expected.ct_eq(candidate))
}

/// بحث ثابت الزمن والكاش في جدول S-Box عبر `subtle::ConditionallySelectable`؛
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
    Some(buf[idx & mask])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn array_index_mask_nospec_handles_all_boundary_and_sign_bit_cases() {
        let sign_bit = (isize::MAX as usize) + 1;

        // 1) size == 0: القناع يساوي 0 دائمًا لكل فهرس ممكن
        for idx in [0, 1, isize::MAX as usize, sign_bit, usize::MAX] {
            assert_eq!(
                array_index_mask_nospec(idx, 0),
                0,
                "size=0 must always produce zero mask for idx={idx:#x}"
            );
        }

        // 2) أحجام مختلفة: 1، غير قوة للعدد 2 (5)، وقوة للعدد 2 (8)
        for size in [1usize, 5, 8] {
            // داخل الحدود: 0 و size - 1 -> القناع كله واحدات
            assert_eq!(array_index_mask_nospec(0, size), usize::MAX);
            assert_eq!(array_index_mask_nospec(size - 1, size), usize::MAX);

            // على الحدّ وخارجه: size، size + 1، isize::MAX، (isize::MAX + 1)، و usize::MAX -> 0
            assert_eq!(array_index_mask_nospec(size, size), 0);
            assert_eq!(array_index_mask_nospec(size + 1, size), 0);
            assert_eq!(array_index_mask_nospec(isize::MAX as usize, size), 0);
            assert_eq!(array_index_mask_nospec(sign_bit, size), 0);
            assert_eq!(array_index_mask_nospec(usize::MAX, size), 0);
        }
    }

    #[test]
    fn ct_lookup_and_spectre_safe_get_enforce_constant_access_and_bounds() {
        let sbox = [0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5];
        assert_eq!(ct_lookup(&sbox, 0), 0x63);
        assert_eq!(ct_lookup(&sbox, 3), 0x7B);
        assert_eq!(ct_lookup(&sbox, 7), 0xC5);
        assert_eq!(ct_lookup(&sbox, 99), 0);

        let sign_bit = (isize::MAX as usize) + 1;

        // شريحة فارغة (size == 0)
        let empty: &[u8] = &[];
        assert_eq!(spectre_safe_get(empty, 0), None);
        assert_eq!(spectre_safe_get(empty, sign_bit), None);
        assert_eq!(spectre_safe_get(empty, usize::MAX), None);

        // مصفوفة بطول قوة للعدد 2 (8)
        assert_eq!(spectre_safe_get(&sbox, 0), Some(0x63));
        assert_eq!(spectre_safe_get(&sbox, 7), Some(0xC5));
        assert_eq!(spectre_safe_get(&sbox, 8), None);
        assert_eq!(spectre_safe_get(&sbox, sign_bit), None);
        assert_eq!(spectre_safe_get(&sbox, usize::MAX), None);

        // شريحة بطول ليس قوة للعدد 2 (5) — تثبت تفوّق array_index_mask_nospec على قناع `len - 1`
        let odd_buf = [0x10, 0x20, 0x30, 0x40, 0x50];
        assert_eq!(spectre_safe_get(&odd_buf, 0), Some(0x10));
        assert_eq!(spectre_safe_get(&odd_buf, 4), Some(0x50));
        assert_eq!(spectre_safe_get(&odd_buf, 5), None);
        assert_eq!(spectre_safe_get(&odd_buf, sign_bit), None);
        assert_eq!(spectre_safe_get(&odd_buf, usize::MAX), None);
    }

    #[test]
    fn pinned_fingerprint_verification_is_exact() {
        let expected = [0xABu8; 32];
        let mut tampered = expected;
        tampered[31] ^= 0x01;

        assert!(verify_pinned_fingerprint(&expected, &expected));
        assert!(!verify_pinned_fingerprint(&expected, &tampered));
    }

    #[test]
    fn secret_material_redacts_debug_and_zeroizes() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

        assert_zeroize_on_drop::<SecretBuffer>();
        assert_zeroize_on_drop::<SecretMaterial>();

        let mut secret = SecretMaterial::from_bytes(b"top-secret-session-key".to_vec());
        let same = SecretMaterial::from_bytes(b"top-secret-session-key".to_vec());
        let diff = SecretMaterial::from_bytes(b"other-session-key-0000".to_vec());

        assert!(secret.ct_eq(&same));
        assert!(!secret.ct_eq(&diff));
        assert!(!secret.is_empty());
        assert_eq!(secret.len(), 22);

        let rendered = format!("{secret:?}");
        assert_eq!(rendered, "SecretMaterial([REDACTED])");
        assert!(!rendered.contains("top-secret"));

        secret.zeroize();
        // `Vec::zeroize` wipes the buffer and spare capacity, then calls `Vec::clear()`,
        // leaving `as_bytes()` empty (so `iter().all(...)` would be vacuously true).
        assert!(secret.is_empty());
        assert_eq!(secret.len(), 0);

        let mut fixed = [0xAAu8, 0xBB, 0xCC, 0xDD];
        Zeroize::zeroize(&mut fixed);
        assert_eq!(fixed.len(), 4);
        assert_eq!(fixed, [0u8; 4]);
    }
}
