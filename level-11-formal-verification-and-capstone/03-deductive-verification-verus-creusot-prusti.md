# 11.3 التحقق الاستنتاجي والعقود الصورية (`Verus` / `Creusot` / `Prusti`)

فحص النماذج المحدود (**Kani**) يقف عند حدّ معين للفّات الحلقات (`unwind(N)`)؛ أما **التحقق الاستنتاجي (Deductive Verification)** عبر **Verus** و **Creusot** و **Prusti** فيُبرهن صحة الدالة **لكل الأحجام والمدخلات إلى ما لا نهاية** عبر كتابة **عقود رياضية** (`requires` / `ensures` / `invariant`) يُثبتها محرك SMT (**Z3** / **Alt-Ergo**) بالاستقراء الرياضي (Induction)!

## مثال عملي: محاكاة عقود `requires` / `ensures` / `invariant` في Rust القياسي

```rust
// البحث الثنائي: مثال كلاسيكي تُثبَت صحته استنتاجيًا في Verus/Creusot لكل طول شريحة n (حتى لو مليون!)
fn binary_search(slice: &[u32], target: u32) -> Option<usize> {
    // Precondition (requires): يجب أن تكون الشريحة مرتّبة تصاعديًا
    debug_assert!(slice.windows(2).all(|w| w[0] <= w[1]));

    let (mut lo, mut hi) = (0usize, slice.len());
    while lo < hi {
        // Loop Invariant: إذا كان target موجودًا، فهو حتمًا داخل النطاق slice[lo..hi]
        let mid = lo + (hi - lo) / 2; // بلا فيضان + ينقص (hi - lo) في كل دورة (Termination!)
        if slice[mid] < target {
            lo = mid + 1;
        } else if slice[mid] > target {
            hi = mid;
        } else {
            return Some(mid); // Postcondition (ensures): slice[idx] == target
        }
    }
    None
}

fn main() {
    let xs = [2, 5, 9, 14, 21];
    assert_eq!(binary_search(&xs, 14), Some(3));
    assert_eq!(binary_search(&xs, 7), None);
    println!("binary search contract verified");
}
```

### عقود رياضية حقيقية في **Verus** (مع `requires` / `ensures` / `invariant` / `decreases`)

```rust
// [أداة: يتطلب مدقّق Verus (verus-lang) فوق محرك Z3]
// verus! {
//     fn max_slice(s: &[u64]) -> (res: u64)
//         requires s.len() > 0,                                    // شرط مسبق: ليست فارغة
//         ensures forall|i: int| 0 <= i < s.len() ==> res >= s[i], // شرط لاحق: res >= كل عنصر
//     {
//         let mut best = s[0];
//         let mut idx = 1;
//         while idx < s.len()
//             invariant
//                 1 <= idx <= s.len(),
//                 forall|j: int| 0 <= j < idx ==> best >= s[j],    // ثابت الحلقة (Induction)
//             decreases s.len() - idx,                             // برهان التوقف (Termination)
//         {
//             if s[idx] > best { best = s[idx]; }
//             idx += 1;
//         }
//         best
//     }
// }
```

> **حزمة مرافقة في المستودع:** توفر حزمة [`level-11-verification`](../examples/level-11-verification/) ([`src/lib.rs`](../examples/level-11-verification/src/lib.rs)) أساسًا عمليًا قابلًا للتشغيل بأداتي `proptest` و **Kani** (`RingBuffer`، `safe_midpoint`، `clamp_u32`، `rle_encode`) وليس كود **Verus** أو **Creusot**، ويمكنك تشغيل اختباراتها عبر `cargo test --manifest-path examples/Cargo.toml -p level-11-verification`.

### خطأ قريب (Near-Miss)

```rust
// ❌ [runtime] كسر ثابت الحلقة (invariant) بتقليص الحد الأعلى hi إلى slice.len() - 1 في نطاق نصف مفتوح
fn binary_search_buggy(slice: &[u32], target: u32) -> Option<usize> {
    let (mut lo, mut hi) = (0usize, slice.len() - 1); // خطأ: يستثني العنصر الأخير من slice[lo..hi]!
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if slice[mid] < target {
            lo = mid + 1;
        } else if slice[mid] > target {
            hi = mid;
        } else {
            return Some(mid);
        }
    }
    None
}

fn main() {
    let xs = [2, 5, 9, 14, 21];
    assert_eq!(binary_search_buggy(&xs, 14), Some(3)); // ينجح على عنصر داخلي
    assert_eq!(binary_search_buggy(&xs, 21), Some(4)); // يفشل وقت التشغيل: يعيد None للعنصر الحدّي!
}
```

**لماذا يفشل؟** الحلقة تعتمد النطاق نصف المفتوح `slice[lo..hi]` (`while lo < hi`)، لكن تهيئة `hi = slice.len() - 1` تكسر **ثابت الحلقة (`invariant`)** منذ اللحظة الأولى لأن العنصر الأخير (`21`) يقع خارج النطاق. ينجح البحث على عنصر داخلي (`14`) ويفشل على الحافة (`21`) فينكسر **الشرط اللاحق (`ensures`)**؛ وفي **Verus/Creusot/Prusti** يرفض المحرك البرهان فورًا عند فحص تهيئة `invariant` قبل تشغيل البرنامج أصلًا.

## مقارنة أدوات التحقق الاستنتاجي الثلاث في Rust

| الأداة | المحرك والمنطق الأساسي | نقاط القوة الأبرز | الاستخدام الأشهر |
| --- | --- | --- | --- |
| **Verus** | **Z3** + كود شبح (**Ghost / `spec fn`**) بـ Rust نفسه | برهنة **أنظمة متزامنة ونوى أنظمة تشغيل** (مثل Asterinas و IronKV) دون كلفة وقت تشغيل | أنظمة تشغيل، أنظمة موزعة، وبنى منخفضة المستوى |
| **Creusot** | **Why3** (Z3 / CVC5 / Alt-Ergo) + **Prophecy Logic** | معالجة أنيقة للمراجع الحصرية (`&mut T`) عبر "القيمة النهائية" `^x` | خوارزميات، هياكل بيانات، ومكتبات `std` |
| **Prusti** | **Viper** (ETH Zürich) | عقود مباشرة (`#[requires]` / `#[ensures]`) على كود Rust آمن | تعليم وتطبيق العقود الرياضية في المكتبات الآمنة |

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما هو الكود الشبح (`Ghost` / `spec fn`) في Verus؟** هو دوال ومتغيرات رياضية تُكتب فقط لإثبات البرهان وقت التحقق، ثم **يُحذف بالكامل قبل توليد كود الآلة** — صفر بايت وصفر دورة معالج في الإنتاج!
- **لماذا يتطلب التحقق الاستنتاجي جهدًا بشريًا أكبر من Kani؟** لأن محرك Z3 لا يستنتج وحده **ثابت الحلقة (`invariant`)** و **برهان التوقف (`decreases`)**؛ المهندس يكتب العقد وثابت الحلقة، والمحرك يتحقق من البرهان آليًا **لكل الأحجام غير المحدودة**.

## خطأ شائع

> **الخطأ:** الاعتقاد بأن `debug_assert!` أو الاختبارات العادية تكافئ العقود الصورية (`requires`/`ensures`).
> **التصحيح:** `debug_assert!` يُفحص فقط على المدخلات التي شغّلتها في وضع `debug` ويُحذف في `release`؛ أما عقد Verus/Creusot/Prusti فيُبرهَن استاتيكيًا على **كل المدخلات الممكنة إلى ما لا نهاية** قبل أن يُشغَّل البرنامج ولو مرة واحدة!

## توقّع النتيجة

ما الشرط الذي يضمن **توقف (Termination)** حلقة `while lo < hi` في البحث الثنائي أعلاه؟

```rust
fn main() {
    let (lo, mut hi) = (0usize, 10usize);
    let mut steps = 0;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        hi = mid; // أصعب حالة: النطاق ينكمش دائمًا لأن mid < hi ما دام lo < hi
        steps += 1;
    }
    println!("terminated in {steps} steps");
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`terminated in 4 steps`**؛ لأن التعبير **`hi - lo`** (متغير `decreases`) يتناقص بصرامة في كل دورة: ففي الفرع الأول `lo` يصبح `mid + 1 > lo`، وفي الفرع الثاني `hi` يصبح `mid < hi` (لأن القسمة الصحيحة تُقرّب لأسفل)، لذا يستحيل وقوع حلقة لا نهائية!

</details>

## تحدي

اكتب دالة `linear_max(s: &[u64]) -> Option<u64>` مع تعليقات واضحة تحدد: الشرط المسبق (`requires`)، ثابت الحلقة (`invariant`)، والشرط اللاحق (`ensures`)، وتحقق في `main` أن النتيجة `>=` كل عنصر وتنتمي فعلًا للشريحة.

<details>
<summary>الحل المقترح</summary>

```rust
// requires: لا شروط مسبقة (تقبل شريحة فارغة بأمان)
// ensures: None iff s.is_empty(); Some(m) ==> m موجودة في s و m >= كل عنصر فيها
fn linear_max(s: &[u64]) -> Option<u64> {
    let (&first, rest) = s.split_first()?;
    let mut best = first;
    // invariant: best >= كل عنصر مررنا عليه سابقًا، و best ينتمي للشريحة
    for &x in rest {
        if x > best { best = x; }
    }
    Some(best)
}

fn main() {
    assert_eq!(linear_max(&[]), None);
    let data = [4, 99, 12, 99, 3];
    let m = linear_max(&data).unwrap();
    assert!(data.contains(&m) && data.iter().all(|&x| m >= x));
    println!("max={m} contract verified");
}
```

</details>

---

- **Verus** و **Creusot** و **Prusti** تُبرهن صحة الكود لكل الأحجام (بلا حدّ `unwind`) عبر عقود `requires`/`ensures` وثوابت الحلقات `invariant` وبراهين التوقف `decreases`.
- كود الإثبات الشبح (`Ghost` / `spec fn`) يُحذف كليًا وقت الترجمة فلا يضيف أي كلفة أداء في الإنتاج.
- اختر **Kani** للإثبات الآلي السريع للمحلّلات والوحدات المحدودة، واختر **Verus/Creusot/Prusti** للبراهين الرياضية غير المحدودة على النوى الحرجة.

**المصادر:** Verus Guide (`verus-lang.github.io`)، Creusot Documentation، Prusti User Guide (ETH Zürich) | **التالي:** [11.4 تصميم الثوابت الموجَّه بالبرهان (`Proof-Oriented Invariant Design`)](04-proof-oriented-invariant-design.md)
