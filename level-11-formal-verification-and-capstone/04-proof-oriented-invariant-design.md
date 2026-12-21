# 11.4 تصميم الثوابت الموجَّه بالبرهان (`Proof-Oriented Invariant Design`)

التحقق الصوري لا يُضاف في آخر يوم قبل الإطلاق؛ بل يُبنى بـ **تصميم معماري موجَّه بالبرهان**: اعزل **نواة التحقق الحرجة (Verification / Security Kernel)** في دوال صغيرة نقية خالية من I/O، اجعل الثوابت جزءًا من **الأنواع (`Newtype` / `Typestate`)** لئلا يُضطر المدقّق لإعادة إثباتها في كل دالة، وطبّق **هرم الثقة المتدرج** من الأنواع حتى البرهان الرياضي.

## مثال عملي: عزل نواة نقية + ثابت محروس بالنوع (`BoundedIndex<N>`) يلغي فحص الحدود

```rust
// ثابت رياضي محروس بالنوع: أي قيمة من BoundedIndex<N> مضمونة دائمًا أن تكون < N
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct BoundedIndex<const N: usize>(usize);

impl<const N: usize> BoundedIndex<N> {
    // بوابة الإنشاء الوحيدة (Constructor Invariant): تُفحص مرة واحدة فقط!
    fn new(idx: usize) -> Option<Self> {
        if idx < N { Some(Self(idx)) } else { None }
    }
    fn get(self) -> usize { self.0 }
}

// نواة نقية سهلة البرهنة (بلا I/O ولا Heap ولا panic!)
fn read_slot<T: Copy, const N: usize>(table: &[T; N], idx: BoundedIndex<N>) -> T {
    table[idx.get()] // يستحيل أن يتجاوز الحدود لأن الثابت idx < N مثبَت في النوع نفسه!
}

fn main() {
    let table = [10u32, 20, 30, 40];
    let idx = BoundedIndex::<4>::new(2).unwrap();
    assert_eq!(read_slot(&table, idx), 30);
    assert!(BoundedIndex::<4>::new(4).is_none());
    println!("proof-oriented BoundedIndex verified");
}
```

### خطأ قريب (Near-Miss)

```rust
mod kernel {
    pub struct NonEmptyVec<T>(Vec<T>); // الحقل خاص لحماية الثابت: !self.0.is_empty()
    impl<T> NonEmptyVec<T> {
        pub fn new(first: T) -> Self { Self(vec![first]) }
    }
}

fn main() {
    // ❌ محاولة تجاوز بوابة الإنشاء وبناء النوع مباشرةً بقائمة فارغة!
    let _bad = kernel::NonEmptyVec(Vec::<u32>::new()); // خطأ ترجمة E0603: tuple struct constructor `NonEmptyVec` is private
}
```

**لماذا يفشل؟** إخفاء الحقل الداخلي داخل وحدة (`mod kernel`) يجعل **دوال البناء (`new`) هي الحارس الوحيد للثابت (Representation Invariant)**؛ لو كان الحقل `pub` لاُخترق الثابت من أي مكان وانهار البرهان!

> **حزمة مرافقة في المستودع:** لتطبيق مبادئ الثوابت المحروسة عمليًا، توفر حزمة [`level-11-verification`](../examples/level-11-verification/) ([`src/lib.rs`](../examples/level-11-verification/src/lib.rs)) أساسًا قابلًا للتشغيل بأداتي `proptest` و **Kani** (`RingBuffer`، `safe_midpoint`، `clamp_u32`، `rle_encode`) وليس كود **Verus** أو **Creusot**؛ شغّلها عبر `cargo test --manifest-path examples/Cargo.toml -p level-11-verification`.
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق `safe_midpoint` و `BoundedIndex<N>`/`read_slot` و `PositiveBalance::sub` و `ValidRange` من اختبارات فاشلة دون تبعيات خارجية في [`ex-11-invariants`](../exercises/ex-11-invariants/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-11-invariants`.

## هرم الثقة الهندسي (Assurance Pyramid): أي أداة تختار لأي طبقة؟

| الطبقة في النظام | الأداة المناسبة في Rust | نوع الضمان | التكلفة الهندسية |
| --- | --- | --- | --- |
| **1. كل الكود** | نظام الأنواع (`Newtype`, `Typestate`, `#![forbid(unsafe_code)]`) | منع فئات أخطاء كاملة وقت الترجمة | منخفضة جدًا |
| **2. المنطق والواجهات** | `cargo test` + `proptest` + `cargo-audit` / `cargo-deny` | خصائص سلوكية + أمن التبعيات | منخفضة |
| **3. محلّلات الشبكة والملفات** | `cargo-fuzz` (libFuzzer) | صمود أمام ملايين المدخلات الخبيثة | متوسطة |
| **4. كتل `unsafe` و FFI** | **Miri** (`cargo +nightly miri test`) | كشف UB وترادف Stacked/Tree Borrows | متوسطة |
| **5. النواة الحرجة (Crypto / Kernel / State Machine)** | **Kani** (محدود آلي) → **Verus / Creusot / Prusti** (استنتاجي كامل) | **برهان رياضي شامل** على كل المدخلات | عالية (لذا تُحصر في النواة!) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **قاعدة "فصل النواة عن الغلاف" (Functional Core, Imperative Shell):** لا تحاول تمرير خادم Tokio كامل داخل Kani أو Verus؛ افصل **آلة الحالات وقرارات التفويض والتحليل (Functional Core)** في حزمة `no_std` صغيرة نقية يسهل إثباتها رياضيًا، واترك الشبكة والملفات في غلاف رقيق (`Imperative Shell`) يختبر بـ `cargo test` و `cargo-fuzz`.
- **تجنّب انفجار الحالات (State Explosion):**
  - استبدل الثوابت الضمنية المنتشرة في التعليقات بـ **أنواع صريحة** (`NonZeroUsize`, `BoundedIndex<N>`, `Typestate`).
  - قسّم الدالة الضخمة إلى دوال فرعية صغيرة لكل منها عقد مستقل (**Modular Verification**)؛ في التحقق الصوري، إثبات 5 دوال صغيرة أسرع بمئات المرات من إثبات دالة واحدة ضخمة!

## خطأ شائع

> **الخطأ:** جعل حقول الهيكل `pub` مع افتراض أن المستخدمين سيلتزمون بالتعليق `// يجب أن يكون head < capacity`.
> **التصحيح:** أي ثابت لا تحرسه **الخصوصية (`private` fields + وحدة مستقلة)** ليس ثابتًا حقيقيًا، بل أمنية! احرس كل ثابت بوحدة مغلقة لا تسمح بتعديل الحقول إلا عبر دوال تحافظ على الثابت.

## توقّع النتيجة

لماذا تضمن دالة `PositiveBalance::sub` أن الرصيد لن ينزل أبدًا إلى `0` أو يفيض؟

```rust
mod ledger {
    #[derive(Debug, PartialEq)]
    pub struct PositiveBalance(u64); // الثابت المحروس: القيمة دائمًا > 0

    impl PositiveBalance {
        pub fn new(v: u64) -> Option<Self> { (v > 0).then_some(Self(v)) }
        pub fn sub(self, amount: u64) -> Option<Self> {
            self.0.checked_sub(amount).and_then(Self::new)
        }
        pub fn get(&self) -> u64 { self.0 }
    }
}

fn main() {
    let b = ledger::PositiveBalance::new(100).unwrap();
    println!("sub 100 -> {:?}, sub 40 -> {:?}",
        ledger::PositiveBalance::new(100).unwrap().sub(100),
        b.sub(40).map(|x| x.get()));
}
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`sub 100 -> None, sub 40 -> Some(60)`**؛ لأن `checked_sub` يمنع الفيضان السالب، ثم تمرّ النتيجة عبر `Self::new` التي ترفض `0`، فلا يمكن أبدًا بناء `PositiveBalance(0)` في أي مكان بالبرنامج!

</details>

## تحدي

صمّم وحدة `mod range` فيها هيكل `ValidRange { start: u32, end: u32 }` بحقول خاصة يحرس الثابت `start <= end`، مع دالتي `ValidRange::new(start, end) -> Option<Self>` و `len(&self) -> u32` (مضمونة بلا فيضان!)، واختبره على نطاق صالح وآخر مقلوب.

<details>
<summary>الحل المقترح</summary>

```rust
mod range {
    #[derive(Debug, PartialEq)]
    pub struct ValidRange {
        start: u32,
        end: u32,
    }

    impl ValidRange {
        pub fn new(start: u32, end: u32) -> Option<Self> {
            (start <= end).then_some(Self { start, end })
        }
        // يستحيل حدوث underflow لأن الثابت start <= end محروس في النوع!
        pub fn len(&self) -> u32 {
            self.end - self.start
        }
    }
}

fn main() {
    assert!(range::ValidRange::new(10, 5).is_none());
    let r = range::ValidRange::new(10, 25).unwrap();
    assert_eq!(r.len(), 15);
    println!("ValidRange len={} invariant preserved", r.len());
}
```

</details>

---

- احرس كل ثابت رياضي بـ **حقول خاصة داخل وحدة (`mod`)** وبوابات إنشاء صريحة (`Newtype` / `Typestate`).
- افصل **نواة التحقق النقية (Functional Core)** عن I/O وقسّمها لدوال صغيرة لتجنب State Explosion في Kani و Verus.
- طبّق **هرم الثقة** بذكاء: الأنواع والاختبارات لكل الكود، `cargo-fuzz` للمحلّلات، `Miri` لـ `unsafe`، و **Kani/Verus** للنواة الحرجة أمنيًا.

**المصادر:** High Assurance Rust، Kani & Verus Best Practices، Rust API Guidelines | **التالي:** [11.5 مشروع التخرج المعماري (Capstone)](05-capstone-principal-systems-architecture.md)
