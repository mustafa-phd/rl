# 3.4 تخطيط الذاكرة والأداء (`size_of`, Alignment, Niche, Profiling)

أداء أنظمة Rust الحقيقي يُكسب من **تخطيط الذاكرة وكفاءة الكاش (Cache Locality)** قبل الخوارزميات؛ المترجم يعيد ترتيب حقول `struct` تلقائيًا لتقليل الحشو (Padding) ويطبّق **تحسين الفراغات (Niche Optimization)** لجعل `Option<&T>` بنفس حجم `&T` تمامًا.

## مثال عملي

```rust
use std::mem::{align_of, size_of};
use std::num::NonZeroU64;
use std::time::Instant;

// 1) تخطيط Rust الافتراضي (repr(Rust)): يعيد ترتيب الحقول تلقائيًا لتقليل الحجم
struct RustLayout {
    a: u8,
    b: u64,
    c: u8,
}

// 2) #[repr(C)]: يحافظ على ترتيب الحقول كما كُتبت (ضروري لـ FFI لكنه قد يزيد الحشو!)
#[repr(C)]
struct CLayout {
    a: u8,  // + 7 بايت حشو لمحاذاة b
    b: u64,
    c: u8,  // + 7 بايت حشو لمحاذاة حجم الهيكل الكلي لمضاعفات 8
}

fn main() {
    println!("RustLayout: size={}, align={}", size_of::<RustLayout>(), align_of::<RustLayout>());
    println!("CLayout:    size={}, align={}", size_of::<CLayout>(), align_of::<CLayout>());

    // 3) Niche Optimization: القيمة 0 مستحيلة في NonZeroU64 فيستغلها المترجم لتمثيل None!
    println!(
        "Option<u64>={} vs Option<NonZeroU64>={}",
        size_of::<Option<u64>>(),
        size_of::<Option<NonZeroU64>>()
    );

    // 4) قياس سريع مع black_box لمنع المترجم من حذف الحساب الميت (Dead Code Elimination)
    let start = Instant::now();
    let mut acc = 0u64;
    for i in 0..100_000u64 {
        acc = acc.wrapping_add(std::hint::black_box(i));
    }
    std::hint::black_box(acc);
    println!("elapsed_us={}", start.elapsed().as_micros());
}
```

### خطأ قريب (Near-Miss)

```rust
#[repr(packed)]
struct Unaligned {
    tag: u8,
    val: u64, // غير محاذى على مضاعفات 8 بايت!
}

// ❌ أخذ مرجع عادي (&u64) لحقل داخل هيكل #[repr(packed)]
fn main() {
    let u = Unaligned { tag: 1, val: 99 };
    let r: &u64 = &u.val; // خطأ ترجمة E0793: reference to packed field is unaligned!
    println!("{r}");
}
```

**لماذا يفشل؟** المراجع في Rust (`&T`) تشترط **المحاذاة الصحيحة (Proper Alignment)**؛ أخذ مرجع غير محاذى يسبّب سلوكًا غير معرّف (UB) أو تعطل المعالج. الحل الصحيح هو نسخ القيمة مباشرةً (`let v = u.val;`).

## مقارنة سمات التخطيط (`#[repr(...)]`)

| السمة | السلوك | متى تستخدمها؟ |
| --- | --- | --- |
| افتراضي (`#[repr(Rust)]`) | يعيد المترجم ترتيب الحقول لتقليل الحجم | **الافتراضي** لكل كود Rust النقي |
| **`#[repr(C)]`** | ترتيب مطابق لـ C مع حشو قياسي | التكامل مع C (FFI) أو تخطيطات نواة/عتاد ثابتة |
| **`#[repr(transparent)]`** | نفس تخطيط الحقل الوحيد تمامًا | هياكل `Newtype` العابرة لحدود FFI |
| **`#[repr(align(64))]`** | محاذاة على خط كاش (Cache Line) | منع **False Sharing** بين عدّادات ذرّية على خيوط مختلفة |

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما هو Niche Optimization؟** المراجع `&T` و `NonNull<T>` و `NonZeroU*` و `bool` لا تستخدم كل أنماط البتات الممكنة (مثل `0` للمؤشر)؛ يستغل المترجم هذه الأنماط المستحيلة لتخزين وسم `None` فتنعدم تكلفة `Option`.
- **منهجية التنميط الصحيحة (Measure, Don't Guess):**
  1. ابنِ دائمًا بـ `--release` مع `debug = true` في `[profile.release]` لقراءة أسماء الدوال.
  2. استخدم **`criterion`** للـ Microbenchmarks الإحصائية، و **`cargo flamegraph`** أو **`perf`** لتحديد عنق الزجاجة الحقيقي.
  3. استبدل `Vec` داخل `Vec` بمصفوفة مسطّحة، وخصّص السعة مسبقًا بـ `Vec::with_capacity(n)`.

## خطأ شائع

> **الخطأ:** قياس سرعة دالة في حلقة بسيطة دون `std::hint::black_box` ثم الاحتفال بزمن "0 نانوثانية".
> **التصحيح:** LLVM يكتشف أن الناتج غير مستخدم فيحذف الحلقة بالكامل وقت الترجمة! مرّر المدخلات والمخرجات عبر `std::hint::black_box` (أو استخدم `criterion`).

## توقّع النتيجة

ما حجم `RustLayout` مقابل `CLayout` في المثال أعلاه (على معمارية 64 بت)؟

```rust
use std::mem::size_of;
struct RustLayout { a: u8, b: u64, c: u8 }
#[repr(C)]
struct CLayout { a: u8, b: u64, c: u8 }

fn main() {
    println!("Rust={} | C={}", size_of::<RustLayout>(), size_of::<CLayout>());
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`Rust=16 | C=24`**.
في `RustLayout` يجمع المترجم `a` و `c` معًا بجانب بعضهما (2 بايت + 6 حشو + 8 لـ `b` = 16 بايت)، بينما في `CLayout` يُجبر على إبقاء الترتيب فيضيع 14 بايت حشوًا!

</details>

## تحدي

اكتب برنامجًا يقارن `size_of` لكل من `Option<Box<u64>>` و `Box<u64>` و `Option<bool>` و `bool`، وتحقّق بـ `assert_eq!` أن Niche Optimization جعل كل زوج متساوي الحجم تمامًا.

<details>
<summary>الحل المقترح</summary>

```rust
use std::mem::size_of;

fn main() {
    assert_eq!(size_of::<Option<Box<u64>>>(), size_of::<Box<u64>>());
    assert_eq!(size_of::<Option<bool>>(), size_of::<bool>());
    println!("Box={} | bool={}", size_of::<Option<Box<u64>>>(), size_of::<Option<bool>>());
}
```

</details>

---

- `#[repr(Rust)]` يعيد ترتيب الحقول تلقائيًا لتقليل الحجم؛ لا تضف `#[repr(C)]` إلا عند حدود FFI أو تخطيطات العتاد.
- استغل Niche Optimization (`NonZero*`, `&T`, `Box<T>`) لإزالة بايتات الوسم في `Option`.
- قِس دائمًا على `--release` مع `std::hint::black_box` و `criterion`/`flamegraph` — ولا تُحسّن بالتخمين.

**المصادر:** The Rust Performance Book، The Rust Reference (Type Layout)، Rust for Rustaceans | **التالي:** [4.1 الخيوط، القنوات، وسمتا Send/Sync](../level-04-concurrency-and-async/01-threads-channels-and-sync.md)
