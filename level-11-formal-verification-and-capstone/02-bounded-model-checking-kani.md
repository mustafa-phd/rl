# 11.2 فحص النماذج المحدود بـ **Kani** (`Bounded Model Checking`)

**Kani** (من AWS) هو مدقّق صوري لـ Rust يترجم دالتك إلى معادلات منطقية يحلّها **محرك SAT/SMT (CBMC)** ليُبرهن رياضيًا على **جميع المدخلات الممكنة** (مثل كل قيم `u64` البالغة $2^{64}$) أن الكود خالٍ من **`panic!` والفيضان الحسابي والقسمة على صفر ومؤشرات الذاكرة غير الصالحة (`null`/المتدلّية/خارج الحدود)** ويحقق شروط `assert!` — أو يعطيك **مثالًا مضادًا ملموسًا (Counterexample)** خلال ثوانٍ!

## مثال عملي: مقارنة الصيغة الساذجة بالصيغة المثبَتة رياضيًا (وقابليتها لـ Kani)

```rust
// دالة نقية خالية من الفيضان: لو استبدلتها بـ `(a + b) / 2` لاكتشف Kani فورًا المثال المضاد
// a = 2_147_483_648, b = 2_147_483_648 (فيضان u32!)
fn safe_midpoint(a: u32, b: u32) -> u32 {
    if a <= b {
        a + (b - a) / 2
    } else {
        b + (a - b) / 2
    }
}

fn main() {
    assert_eq!(safe_midpoint(u32::MAX - 2, u32::MAX), u32::MAX - 1);
    assert_eq!(safe_midpoint(u32::MAX, 0), u32::MAX / 2);
    println!("midpoint verified on boundary values");
}
```

### برهان صوري حقيقي بأداة **Kani** (`#[kani::proof]`, `kani::any()`, `kani::assume`, `#[kani::unwind]`)

```rust
// [أداة: يتطلب cargo-kani — شغّله عبر `cargo kani`]
#[kani::proof]
fn prove_safe_midpoint_all_u32() {
    let a: u32 = kani::any(); // يمثّل رمزيًا كل قيم u32 (أكثر من 4 مليارات × 4 مليارات زوج!)
    let b: u32 = kani::any();
    let m = safe_midpoint(a, b);
    let lo = a.min(b);
    let hi = a.max(b);
    assert!(m >= lo && m <= hi); // يُبرهن Kani هذا لكل الأزواج + خلوّه من أي overflow/panic!
}

// مثال مع حلقة محدودة: #[kani::unwind(N)] يحدد أقصى عدد لفات للحلقة في الفحص المحدود
#[kani::proof]
#[kani::unwind(9)]
fn prove_bounded_sum() {
    let arr: [u8; 8] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= arr.len()); // تقييد المدخل الرمزي بالشرط المسبق (Precondition)
    let mut sum: u16 = 0;
    for i in 0..n { sum += arr[i] as u16; }
    assert!(sum <= (n as u16) * 255);
}
```

> **تطبيق عملي قابل للتشغيل:** حزم البرهان الصوري `#[kani::proof]` لدوال `safe_midpoint` و `clamp_u32` و `RingBuffer` جاهزة في [`src/lib.rs`](../examples/level-11-verification/src/lib.rs) ضمن حزمة [`level-11-verification`](../examples/level-11-verification/)؛ شغّل اختبارات `proptest` عبر `cargo test --manifest-path examples/Cargo.toml -p level-11-verification`، أو نفّذ `cargo kani` من داخل مجلد الحزمة عند تثبيت `cargo-kani`.

### خطأ قريب (Near-Miss)

```rust
// ❌ [runtime] جمع غير محمي في (a + b) / 2 ينجح على القيم الصغيرة ويفيض عند مثال Kani المضاد
fn naive_midpoint(a: u32, b: u32) -> u32 {
    (a + b) / 2 // فيضان u32 عندما يكون a + b > u32::MAX!
}

fn main() {
    assert_eq!(naive_midpoint(10, 20), 15); // ينجح في اختبار وحدة بسيط
    let _ = naive_midpoint(2_147_483_648, 2_147_483_648); // يفيض ويطلق panic! وقت التشغيل
}
```

**لماذا يفشل؟** الصيغة `(a + b) / 2` تبدو سليمة على أرقام صغيرة مثل `(10, 20)`، لكن عند **`(2_147_483_648, 2_147_483_648)`** يتجاوز مجموعهما `u32::MAX` فيحدث فيضان عددي (**integer overflow**) يُسقط البرنامج بـ `panic!` في وضع التطوير (أو يلتف صامتًا إلى `0` في `release`). **Kani** يفحص جميع أزواج `u32` رمزيًا ويُخرج هذا المثال المضاد فورًا، على خلاف `a + (b - a) / 2` الآمنة.

## مقارنة: `cargo test` مقابل `proptest` مقابل **Kani**

| المعيار | `cargo test` | `proptest` / `cargo-fuzz` | **Kani (Bounded Model Checking)** |
| --- | --- | --- | --- |
| التغطية | بضع حالات يدوية فقط | آلاف/ملايين عينات عشوائية | **100% من كل القيم الممكنة** ضمن حدود الـ `unwind` |
| كيف يعمل؟ | تنفيذ فعلي | تنفيذ عشوائي متكرر | **تنفيذ رمزي + SAT/SMT Solver** |
| ماذا يفحص تلقائيًا؟ | ما تكتبه في `assert!` فقط | `assert!` + `panic!` | `assert!` و `panic!` + **الفيضان الحسابي، القسمة على صفر، وسلامة المؤشرات (`null`/المتدلّية/خارج الحدود)** |
| الحد الرئيسي | يغفل الحالات الحدية | قد يفوّت قيمة نادرة جدًا | **انفجار الحالات** في الحلقات غير المحدودة أو الكود الضخم |

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما معنى "محدود" (Bounded) في Bounded Model Checking؟** Kani يفكّ الحلقات حتى عدد لفات محدد (`#[kani::unwind(N)]`)؛ إذا انتهت الحلقة ضمن `N` لفة فالبرهان كامل 100%، وإذا لم تنتهِ يُحذّرك Kani (`unwinding assertion failed`) كي لا تُخدع ببرهان ناقص!
- **حذارِ من الإفراط في `kani::assume(...)`:** إذا كتبت `kani::assume(false)` أو شروطًا متناقضة مثل `kani::assume(x > 10 && x < 5)`، فسيصبح البرهان **فراغيًا (Vacuously True)** وينجح دائمًا دون فحص أي حالة! (تُظهر تقارير Kani تنبيه `UNREACHABLE` لكشف هذا الفخ).
- **ما الذي لا يفحصه Kani في كود `unsafe`؟** لا يتحقق Kani افتراضيًا من **قواعد الاستعارة المتداخلة في Rust (`Stacked Borrows` / `Tree Borrows`)** ولا من **سباقات البيانات متعددة الخيوط (`Data Races`)**؛ لذلك يقرن المهندسون **Kani** (للبرهان الشامل على القيم وسلامة المؤشرات) بـ **Miri** (لفحص قواعد الـ Aliasing والسلوك غير المعرَّف) عند التحقق من كود `unsafe`.

## خطأ شائع

> **الخطأ:** كتابة `kani::assume(result_is_ok)` بدل `assert!(result_is_ok)` عند التحقق من النتيجة.
> **التصحيح:** **`kani::assume`** يُقيّد **المدخلات المسموحة فقط** (الشروط المسبقة Preconditions)، بينما **`assert!`** هو **الخاصية التي تريد برهنتها** (Postconditions)؛ وضع `assume` على المخرج يُخفي الأخطاء بدل كشفها!

## توقّع النتيجة

لماذا تكتشف Kani علة في الدالة `is_power_of_two_buggy(x)` وتُنتج مثالًا مضادًا فوريًا؟

```rust
fn is_power_of_two_buggy(x: u32) -> bool {
    (x & (x.wrapping_sub(1))) == 0 // نسيان شرط x != 0!
}

fn main() {
    println!("buggy(0)={}, std(0)={}", is_power_of_two_buggy(0), 0u32.is_power_of_two());
}
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`buggy(0)=true, std(0)=false`**؛ لأن `0 & u32::MAX == 0`! لو كتبت `assert_eq!(is_power_of_two_buggy(x), x.is_power_of_two())` مع `let x: u32 = kani::any();` سيجد Kani المثال المضاد **`x = 0`** خلال أجزاء من الثانية.

</details>

## تحدي

اكتب دالة `clamp_u32(val: u32, lo: u32, hi: u32) -> u32` تفترض الشرط المسبق `lo <= hi` (وإذا اختلّ تُصحّحه أو تتحقق منه بـ `assert!(lo <= hi)`) وتضمن ثلاث خصائص: `res >= lo`، `res <= hi`، وإذا كان `val` داخل `[lo, hi]` فإن `res == val`، ثم اختبرها على الحالات الحدية (`0`, `u32::MAX`).

<details>
<summary>الحل المقترح</summary>

```rust
fn clamp_u32(val: u32, lo: u32, hi: u32) -> u32 {
    assert!(lo <= hi); // شرط مسبق واضح (في Kani يُقابله kani::assume(lo <= hi))
    if val < lo { lo } else if val > hi { hi } else { val }
}

fn main() {
    for (v, lo, hi, exp) in [
        (0, 10, 20, 10),
        (15, 10, 20, 15),
        (u32::MAX, 10, 20, 20),
        (u32::MAX, u32::MAX, u32::MAX, u32::MAX),
    ] {
        let r = clamp_u32(v, lo, hi);
        assert!(r >= lo && r <= hi && r == exp);
    }
    println!("clamp properties verified");
}
```

</details>

---

- **Kani** يستخدم فحص النماذج الرمزي (SAT/SMT) لإثبات تحقق `assert!` وخلوّ الدوال من `panic!` والفيضان الحسابي والقسمة على صفر وأخطاء المؤشرات (`null`/المتدلّية/خارج الحدود) على **كل** قيم المدخلات الممكنة — مع إقرانه بـ **Miri** عند فحص `unsafe` لتغطية قواعد الـ Aliasing وسباقات البيانات.
- استخدم `kani::any()` للمدخل الرمزي، و `kani::assume(...)` للشروط المسبقة فقط، و `assert!` للخصائص المُثبَتة، و `#[kani::unwind(N)]` للحلقات المحدودة.
- انتبه لفخ `UNREACHABLE` الناتج عن `kani::assume` المتناقض، واحصر فحص Kani في الوحدات الحرجة أمنيًا لتجنب انفجار الحالات.

**المصادر:** Kani Rust Verifier Book (AWS)، High Assurance Rust | **التالي:** [11.3 التحقق الاستنتاجي والعقود الصورية (`Verus` / `Creusot` / `Prusti`)](03-deductive-verification-verus-creusot-prusti.md)
