# 7.4 التحقق الصوري (Kani/Prusti) ومشروع التخرج المعماري (Capstone)

الاختبارات العشوائية (Fuzzing) تفحص ملايين القيم لكنها لا تغطي كل الاحتمالات؛ أما **التحقق الصوري (Formal Verification)** عبر **Kani** (فحص النماذج الرمزي) و **Prusti** (إثبات العقود الرياضية) فيُبرهن رياضيًا على **كل المدخلات الممكنة** (مثل كل قيم `u64` الـ $2^{64}$) أن الدالة خالية من `panic!` والفيضان و UB وتحقق مواصفاتها.

## مثال عملي: دمج كل المستويات السبعة في وحدة بروتوكول عالية الموثوقية

```rust
#![forbid(unsafe_code)]

use core::marker::PhantomData;

// نموذج مصغّر يجمع: Zero-Copy (L6) + Typestate (L2) + Checked Math (L1/L6) + core-only (L7)
struct Unverified;
struct Verified;

struct SecurePacket<'a, State> {
    seq: u32,
    payload: &'a [u8],
    _state: PhantomData<State>,
}

#[derive(Debug, PartialEq)]
enum SecErr { Truncated, BadTag }

impl<'a> SecurePacket<'a, Unverified> {
    // تحليل صفري النسخ (بدون Heap وبدون panic!)
    fn parse(raw: &'a [u8]) -> Result<Self, SecErr> {
        let (hdr, rest) = raw.split_at_checked(4).ok_or(SecErr::Truncated)?;
        let seq = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        if rest.is_empty() { return Err(SecErr::Truncated); }
        Ok(Self { seq, payload: rest, _state: PhantomData })
    }

    // التحقق ثابت الزمن من الوسم ثم الترقية لحالة Verified (استهلاك Unverified)
    fn verify_tag(self, expected_xor: u8) -> Result<SecurePacket<'a, Verified>, SecErr> {
        let actual = self.payload.iter().fold(0u8, |acc, &b| acc ^ b);
        if std::hint::black_box(actual ^ expected_xor) == 0 {
            Ok(SecurePacket { seq: self.seq, payload: self.payload, _state: PhantomData })
        } else {
            Err(SecErr::BadTag)
        }
    }
}

impl<'a> SecurePacket<'a, Verified> {
    // يستحيل استدعاء هذه الدالة على حزمة لم تُفحص!
    fn payload(&self) -> &'a [u8] { self.payload }
    fn seq(&self) -> u32 { self.seq }
}

fn main() {
    let wire = [0x00, 0x00, 0x00, 0x07, 0x10, 0x20]; // seq=7, xor=0x30
    let pkt = SecurePacket::parse(&wire).unwrap().verify_tag(0x30).unwrap();
    assert_eq!((pkt.seq(), pkt.payload()), (7, &[0x10, 0x20][..]));
    println!("verified seq={} len={}", pkt.seq(), pkt.payload().len());
}
```

### إثبات صوري حقيقي بأداة **Kani** (Symbolic Model Checking)

```rust
// [أداة: يتطلب cargo-kani] يثبت رياضيًا على كل قيم u32 الممكنة عدم حدوث فيضان أو panic
// #[kani::proof]
// fn verify_midpoint_no_overflow() {
//     let a: u32 = kani::any();
//     let b: u32 = kani::any();
//     kani::assume(a <= b);
//     let mid = a + (b - a) / 2; // لو كتبت `(a + b) / 2` لاكتشف Kani مثالًا مضادًا فوريًا!
//     assert!(mid >= a && mid <= b);
// }
```

### خطأ قريب (Near-Miss)

```rust
use core::marker::PhantomData;
struct Unverified;
struct Verified;
struct SecurePacket<'a, S> { payload: &'a [u8], _s: PhantomData<S> }
impl<'a> SecurePacket<'a, Verified> { fn payload(&self) -> &'a [u8] { self.payload } }

// ❌ محاولة قراءة payload من حزمة غير موثّقة (Unverified)
fn main() {
    let raw = SecurePacket::<Unverified> { payload: b"evil", _s: PhantomData };
    println!("{:?}", raw.payload()); // خطأ ترجمة E0599: الدالة متاحة لـ Verified فقط!
}
```

**لماذا يفشل؟** نظام الأنواع (`Typestate`) يمنع قراءة أي بيانات شبكة قبل اجتياز `verify_tag` — حتى لو تغيّر الكود مستقبلًا بواسطة مطوّر آخر.

## مقارنة هرم الثقة في هندسة النظم والأمن (Assurance Pyramid)

| المستوى | الأداة في Rust | نوع الضمان |
| --- | --- | --- |
| **1. نظام الأنواع والملكية** | `rustc` (`Typestate`, `Send`/`Sync`, `#![forbid(unsafe_code)]`) | منع فئات كاملة من الأخطاء وقت الترجمة |
| **2. الاختبار والتدقيق** | `cargo test` + `proptest` + `cargo-fuzz` + `cargo-audit` | كشف الحالات الحدية والانهيارات وثغرات التبعيات |
| **3. كشف UB في `unsafe`** | **Miri** (`cargo +nightly miri test`) | كشف الترادف غير الصالح و UB على المدخلات المختبرة |
| **4. البرهان الرياضي** | **Kani** (Bounded Model Checking) / **Prusti** (Deductive) | إثبات شامل على **كل** المدخلات الممكنة ضمن حدود النموذج |

## لماذا يعمل هكذا ومتى يتوقف؟

- **متى تستخدم Kani ومتى Prusti؟** **Kani** (من AWS) ممتاز لإثبات خلوّ محلّلات البروتوكولات ووظائف `unsafe` والمشفّرات من `panic!`/UB عبر استكشاف رمزي تلقائي (`kani::any()`) دون جهد إثبات يدوي كبير؛ أما **Prusti** فيناسب إثبات العقود الرياضية العميقة (`#[requires]` / `#[ensures]`) عبر محرك Viper.
- **حدود التحقق الصوري:** الحلقات غير المحدودة والمؤشرات المعقدة تسبّب "انفجار الحالات" (State Explosion)؛ لذا اعزل **النواة الحرجة أمنيًا (Security Kernel)** في دوال صغيرة نقية قابلة للإثبات بـ Kani، واختبر بقية النظام بـ `cargo-fuzz` و `Miri`.

## خطأ شائع

> **الخطأ:** كتابة `(a + b) / 2` لحساب منتصف نطاقين `u32` والظن أن الاختبارات اليدوية الصغيرة كافية.
> **التصحيح:** عند `a = 3_000_000_000, b = 3_000_000_000` يفيض `a + b`! أداة Kani تكشف هذا المثال المضاد خلال أجزاء من الثانية؛ والصيغة الصحيحة هي `a + (b - a) / 2` (أو `a.midpoint(b)`).

## توقّع النتيجة

ماذا تُرجع دالة `midpoint_safe(u32::MAX - 2, u32::MAX)`؟

```rust
fn midpoint_safe(a: u32, b: u32) -> u32 {
    a + (b - a) / 2
}

fn main() {
    let m = midpoint_safe(u32::MAX - 2, u32::MAX);
    assert_eq!(m, u32::MAX - 1);
    println!("midpoint = {m}");
}
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`4294967294`** (`u32::MAX - 1`) بلا أي فيضان!
لأن `b - a = 2` لا يفيض أبدًا عندما `a <= b`، وإضافة `1` إلى `a` تبقى ضمن `u32::MAX`.

</details>

## تحدي التخرج المعماري (Principal Systems Capstone)

صمّم ونفّذ نواة خدمة بروتوكول مصغّرة تجمع دروس المستويات السبعة:
1. `#![forbid(unsafe_code)]` مع هيكل `RingQueue<T, const N: usize>` ثابت السعة (بلا تخصيص Heap متكرر — روح `no_std`).
2. `try_push(&mut self, item: T) -> Result<(), T>` تفرض **الضغط العكسي (Backpressure)** عند الامتلاء دون `panic!`.
3. `try_pop(&mut self) -> Option<T>` تحافظ على ترتيب FIFO بدقة (اختبرها على 100 عنصر بخاصية الترتيب FIFO وعدم الانهيار).

<details>
<summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]

struct RingQueue<T, const N: usize> {
    buf: [Option<T>; N],
    head: usize,
    tail: usize,
    len: usize,
}

impl<T, const N: usize> RingQueue<T, N> {
    fn new() -> Self {
        Self { buf: core::array::from_fn(|_| None), head: 0, tail: 0, len: 0 }
    }
    fn try_push(&mut self, item: T) -> Result<(), T> {
        if self.len == N { return Err(item); } // ضغط عكسي صريح عند الامتلاء
        self.buf[self.tail] = Some(item);
        self.tail = (self.tail + 1) % N;
        self.len += 1;
        Ok(())
    }
    fn try_pop(&mut self) -> Option<T> {
        if self.len == 0 { return None; }
        let item = self.buf[self.head].take();
        self.head = (self.head + 1) % N;
        self.len -= 1;
        item
    }
}

fn main() {
    let mut q: RingQueue<u32, 4> = RingQueue::new();
    for i in 0..4 { assert!(q.try_push(i).is_ok()); }
    assert_eq!(q.try_push(99), Err(99)); // التحقق من الضغط العكسي

    // اختبار خاصية FIFO عبر عدة دورات التفاف (Wrap-around)
    for step in 0..100u32 {
        assert_eq!(q.try_pop(), Some(step));
        assert!(q.try_push(step + 4).is_ok());
    }
    println!("capstone ring queue verified");
}
```

</details>

---

- التحقق الصوري (**Kani** / **Prusti**) يكمّل الاختبارات والـ Fuzzing ببرهان رياضي شامل على النواة الحرجة أمنيًا.
- الهندسة عالية الموثوقية تجمع الطبقات كلها معًا: `Typestate` + تحليل صفري النسخ + عمليات ثابتة الزمن + ضغط عكسي + عزل نظامي + `Miri`/`Kani`.
- ابدأ دائمًا بنواة `core`-only خالية من `unsafe`، واعزل أي `unsafe` أو FFI في أصغر وحدة ممكنة محاطة باختبارات Miri و Fuzzing.

**المصادر:** Kani Rust Verifier (AWS)، Prusti، High Assurance Rust، The Rust Fuzz Book | **العودة إلى:** [خريطة الدورة الكاملة](../README.md)
