# 6.1 تخطيط الذاكرة، محلية الكاش، التشارك الزائف، و `SoA` مقابل `AoS`

سرعة المعالج الحديث أسرع بـ **100 مرة** من الوصول للذاكرة الرئيسية (RAM)؛ لذلك فإن تنظيم البايتات داخل الهيكل (`Alignment`, `#[repr(C)]`, `Niche Optimization`) ومنع **التشارك الزائف (False Sharing)** واختيار **`SoA` مقابل `AoS`** يصنع فارقًا يصل إلى **5×–20×** في الأداء الحقيقي قبل أي تحسين خوارزمي آخر.

## مثال عملي: ترتيب الحقول، `#[repr(C)]`، وتجنب False Sharing بمحاذاة سطر الكاش (64 بايت)

```rust
use std::mem::{align_of, size_of};
use std::sync::atomic::AtomicU64;

// بـ #[repr(C)] يحتفظ المترجم بترتيب الحقول تمامًا كما كتبته -> حشو (Padding) مهدر!
#[repr(C)]
struct PaddedC { a: u8, b: u64, c: u8 } // 1 + (7 pad) + 8 + 1 + (7 pad) = 24 بايت

// Rust الافتراضي (#[repr(Rust)]) يعيد ترتيب الحقول تلقائيًا لتقليل الحشو
#[allow(dead_code)]
struct AutoRust { a: u8, b: u64, c: u8 } // 8 + 1 + 1 + (6 pad) = 16 بايت

// منع التشارك الزائف (False Sharing): كل عدّاد في سطر كاش مستقل (64 بايت)
#[allow(dead_code)]
#[repr(align(64))]
struct CachePaddedCounter {
    val: AtomicU64,
}

fn main() {
    assert_eq!(size_of::<PaddedC>(), 24);
    assert_eq!(size_of::<AutoRust>(), 16);
    assert_eq!(align_of::<CachePaddedCounter>(), 64);
    assert_eq!(size_of::<CachePaddedCounter>(), 64);

    // Niche Optimization: Option<&T> حجمه نفس &T بالضبط لأن المرجع لا يكون null أبدًا
    assert_eq!(size_of::<Option<&u64>>(), size_of::<&u64>());
    println!("PaddedC=24B, AutoRust=16B, CachePadded=64B");
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة وضع محاذاة ليست من قوى العدد 2 في #[repr(align(N))]
#[repr(align(48))] // خطأ ترجمة E0589: invalid `repr(align)` attribute: not a power of two
struct BadAlign {
    x: u64,
}

fn main() {
    let _ = std::mem::size_of::<BadAlign>();
}
```

**لماذا يفشل؟** معمارية المعالجات والذاكرة تتطلب أن تكون المحاذاة (`Alignment`) دائمًا من **قوى العدد 2** (`1, 2, 4, 8, 16, 32, 64, ...`)؛ لمحاذاة سطر الكاش استخدم `#[repr(align(64))]` (أو `128` على بعض معالجات Apple Silicon/ARM).

## مقارنة: `AoS` مقابل `SoA`، والتشارك الزائف (False Sharing)

| النمط / المفهوم | كيف يُرتَّب في الذاكرة؟ | متى يتفوق؟ |
| --- | --- | --- |
| **AoS** (Array of Structures: `Vec<Particle>`) | `[x0,y0,mass0, x1,y1,mass1, ...]` | عند قراءة كل حقول الكائن الواحد معًا (وصول عشوائي لكائن فردي) |
| **SoA** (Structure of Arrays: `struct Particles { xs: Vec<f32>, ys: Vec<f32> }`) | `[x0,x1,x2,...]` ثم `[y0,y1,y2,...]` | عند معالجة حقل واحد عبر ملايين العناصر — **كثافة كاش قصوى + تمهيد مثالي لـ SIMD!** |
| **False Sharing** | عدّادان لخيطين مختلفين يقعان في نفس سطر الكاش (64 بايت) | يتسبب في ارتداد سطر الكاش بين الأنوية (**Cache Line Bouncing**) وإبطاء التوازي بشدة — يُحل بـ `#[repr(align(64))]` |

> **تطبيق عملي قابل للتشغيل:** جرّب مقارنة `ParticleAos` مقابل `ParticlesSoa` في [`lib.rs`](../examples/level-06-performance/src/lib.rs) وقياسات `criterion` في [`layout_and_hot_path.rs`](../examples/level-06-performance/benches/layout_and_hot_path.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-06-performance
> cargo bench --manifest-path examples/Cargo.toml -p level-06-performance --bench layout_and_hot_path
> ```
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق إعادة ترتيب `CompactRecord` ومحاذاة `CachePaddedSlot` في [`ex-06-perf-swar`](../exercises/ex-06-perf-swar/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-perf-swar`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتدمر الأداء مع False Sharing رغم عدم وجود تشارك منطقي؟** بروتوكول تماسك الكاش (MESI) في المعالج يعمل على وحدة **سطر الكاش (64 بايت)** وليس على البايت الفردي؛ فإذا عدّل الخيط A متغيره بجانب متغير الخيط B في نفس الـ 64 بايت، يُبطِل المعالج سطر الكاش كاملًا لدى النواة الأخرى في كل كتابة!
- **متى لا تبالغ في `#[repr(align(64))]`؟** فقط على البيانات المتنازَع على كتابتها بين خيوط متعددة (مثل عدّادات المقاييس أو مؤشرات `head`/`tail` في طابور Lock-Free)؛ وضعها على هياكل صغيرة في مصفوفة ضخمة يهدر الذاكرة والكاش.

## خطأ شائع

> **الخطأ:** افتراض أن `#[repr(C)]` يسرّع الكود تلقائيًا في Rust.
> **التصحيح:** `#[repr(C)]` يمنع المترجم من إعادة ترتيب الحقول لتقليص الحشو، فغالبًا **يكبّر** حجم الهيكل ويقلّل عدد العناصر التي تتسع في الكاش! استخدم `#[repr(C)]` فقط عند الحاجة لـ FFI أو تخطيط ثنائي ثابت، ورتّب حقوله يدويًا من الأكبر محاذاة للأصغر.

## توقّع النتيجة

ما حجم `Option<std::num::NonZeroU32>` بالبايت مقارنةً بـ `Option<u32>`؟

```rust
use std::mem::size_of;
use std::num::NonZeroU32;

fn main() {
    println!("Option<u32>={}, Option<NonZeroU32>={}",
        size_of::<Option<u32>>(),
        size_of::<Option<NonZeroU32>>());
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`Option<u32>=8, Option<NonZeroU32>=4`**؛ لأن `NonZeroU32` يستحيل أن يساوي `0`، فيستغل المترجم القيمة `0` لتمثيل `None` مجانًا (**Niche Optimization**) دون أي بايت إضافي!

</details>

## تحدي

قارن في `main` حجم هيكل `#[repr(C)] struct BadC { a: u8, b: u32, c: u8 }` مقابل `#[repr(C)] struct GoodC { b: u32, a: u8, c: u8 }` وأثبت بـ `assert_eq!` أن إعادة ترتيب الحقول وفّرت ثلث الحجم (12 بايت → 8 بايت).

<details>
<summary>الحل المقترح</summary>

```rust
use std::mem::size_of;

#[repr(C)]
struct BadC { a: u8, b: u32, c: u8 }

#[repr(C)]
struct GoodC { b: u32, a: u8, c: u8 }

fn main() {
    assert_eq!(size_of::<BadC>(), 12);
    assert_eq!(size_of::<GoodC>(), 8);
    println!("BadC=12B -> GoodC=8B (33% saved)");
}
```

</details>

---

- ترتيب الحقول و `Niche Optimization` يقلّلان بصمة الذاكرة ويرفعان نسبة الإصابة في الكاش (Cache Hit Rate).
- استخدم **`#[repr(align(64))]`** لعزل المتغيرات الذرّية المكتوبة من عدة خيوط ومنع **False Sharing**.
- حوّل المصفوفات الساخنة من **AoS** إلى **SoA** لتحقيق أقصى محلية للكاش وتهيئة الكود لـ SIMD.

**المصادر:** The Rust Performance Book، The Rust Reference (Type Layout)، Rust Atomics and Locks (Ch. 7 — Cache Coherence) | **السابق:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](../level-05-web-and-databases/02-databases-sqlx-libsql-diesel.md) | **التالي:** [6.2 التحليل (Profiling) والقياس الدقيق (`perf`, Flamegraphs, `criterion`)](02-profiling-and-benchmarking.md)
