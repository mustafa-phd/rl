//! مواصفة وبرهان استنتاجي مستقل بأداة **Creusot** (فوق محرك Why3 و Pearlite)
//! لعدّاد حصة/تسلسل محدود (`BoundedCounter`) مع عمليات تعديل موضعي عبر `&mut`
//! باستخدام **منطق النبوءة (`Prophecy Logic`: `*x` مقابل `^x`)** وعامل الرؤية `@`.
//!
//! يُفحص هذا الملف عبر أداة `cargo creusot` داخل مشروع يفعّل تبعية `creusot-contracts`
//! (عُزل داخل `formal/` حتى يبقى بناء `examples/` بلا تبعيات إضافية تحت `--locked`).
//! راجع `examples/level-12-verification/README.md` و `./verify_formal.sh` لأوامر التشغيل.

use creusot_contracts::*;

/// عدّاد حصة محدود يضمن دائمًا الثابت التمثيلي `used <= limit` بلا أي فيضان.
pub struct BoundedCounter {
    used: u64,
    limit: u64,
}

impl BoundedCounter {
    /// القيمة المستخدمة رياضيًا (دالة منطقية مغلقة `#[open(self)]` تخفي الحقل الخاص `used`).
    #[open(self)]
    #[logic]
    pub fn used_spec(self) -> Int {
        pearlite! { self.used@ }
    }

    /// الحد الأقصى رياضيًا (دالة منطقية مغلقة `#[open(self)]` تخفي الحقل الخاص `limit`).
    #[open(self)]
    #[logic]
    pub fn limit_spec(self) -> Int {
        pearlite! { self.limit@ }
    }

    /// الثابت التمثيلي (`Invariant`) بلغة Pearlite على الأعداد الصحيحة الرياضية `Int`.
    #[open]
    #[predicate]
    pub fn invariant(self) -> bool {
        pearlite! { self.used_spec() <= self.limit_spec() }
    }

    /// السعة المتبقية رياضيًا (دالة منطقية `#[logic]` تُمحى وقت التشغيل).
    #[open]
    #[logic]
    pub fn remaining_spec(self) -> Int {
        pearlite! { self.limit_spec() - self.used_spec() }
    }

    /// إنشاء عدّاد جديد بحد أقصى `limit` وقيمة ابتدائية `0`.
    #[ensures(result.invariant())]
    #[ensures(result.used_spec() == 0)]
    #[ensures(result.limit_spec() == limit@)]
    pub fn new(limit: u64) -> Self {
        Self { used: 0, limit }
    }

    /// قراءة القيمة المستخدمة حاليًا.
    #[requires(self.invariant())]
    #[ensures(result@ == self.used_spec())]
    #[ensures(result@ <= self.limit_spec())]
    pub fn used(&self) -> u64 {
        self.used
    }

    /// استهلاك حصة بمقدار `cost` مع الحفاظ على الثابت `used <= limit` دون فيضان.
    ///
    /// لاحظ استخدام النبوءة (`^self`) لوصف الحالة النهائية للمرجع الحصري `&mut self`:
    /// - عند النجاح (`true`): `(^self).used@ == (*self).used@ + cost@` والحد لا يتغير.
    /// - عند الرفض (`false`): تبقى الحالة مطابقة تمامًا (`^self == *self`).
    #[requires((*self).invariant())]
    #[ensures((^self).invariant())]
    #[ensures((^self).limit_spec() == (*self).limit_spec())]
    #[ensures(result ==> (*self).used_spec() + cost@ <= (*self).limit_spec() && (^self).used_spec() == (*self).used_spec() + cost@)]
    #[ensures(!result ==> (*self).used_spec() + cost@ > (*self).limit_spec() && (^self).used_spec() == (*self).used_spec())]
    pub fn try_consume(&mut self, cost: u64) -> bool {
        let remaining = self.limit - self.used;
        if cost <= remaining {
            self.used += cost;
            true
        } else {
            false
        }
    }

    /// إعادة تصفير العدّاد مع إبقاء السقف `limit` ثابتًا.
    #[requires((*self).invariant())]
    #[ensures((^self).invariant())]
    #[ensures((^self).used_spec() == 0)]
    #[ensures((^self).limit_spec() == (*self).limit_spec())]
    pub fn reset(&mut self) {
        self.used = 0;
    }
}

/// تحويل رصيد حصة بين عدّادين عبر مرجعين حصريين (`&mut`) مع إثبات **حفظ المجموع الكلي**:
/// `(^src).used@ + (^dst).used@ == (*src).used@ + (*dst).used@` دون أي فيضان أو ترادف (`Aliasing`).
///
/// لأن نظام ملكية Rust يضمن أن `src` و `dst` لا يترادفان أبدًا، يبرهن Creusot العقد
/// مباشرةً عبر النبوءات `^src` و `^dst` دون منطق فصل ذاكرة معقّد.
#[requires((*src).invariant() && (*dst).invariant())]
#[ensures((^src).invariant() && (^dst).invariant())]
#[ensures(result ==> (^src).used_spec() == (*src).used_spec() - amount@ && (^dst).used_spec() == (*dst).used_spec() + amount@)]
#[ensures(result ==> (^src).used_spec() + (^dst).used_spec() == (*src).used_spec() + (*dst).used_spec())]
#[ensures(!result ==> (^src).used_spec() == (*src).used_spec() && (^dst).used_spec() == (*dst).used_spec())]
pub fn transfer_usage(src: &mut BoundedCounter, dst: &mut BoundedCounter, amount: u64) -> bool {
    if amount > src.used {
        return false;
    }
    let dst_remaining = dst.limit - dst.used;
    if amount > dst_remaining {
        return false;
    }
    src.used -= amount;
    dst.used += amount;
    true
}

/// جمع عناصر شريحة محدودة مع إثبات التوقف (`#[variant]`) وعدم الفيضان عبر `#[invariant]`.
#[requires(s@.len() <= 1024)]
#[requires(forall<i: Int> 0 <= i && i < s@.len() ==> s@[i]@ <= 1000)]
#[ensures(result@ <= s@.len() * 1000)]
pub fn bounded_slice_sum(s: &[u64]) -> u64 {
    let mut acc: u64 = 0;
    let mut i: usize = 0;
    #[invariant(i@ <= s@.len())]
    #[invariant(acc@ <= i@ * 1000)]
    #[variant(s@.len() - i@)]
    while i < s.len() {
        acc += s[i];
        i += 1;
    }
    acc
}
