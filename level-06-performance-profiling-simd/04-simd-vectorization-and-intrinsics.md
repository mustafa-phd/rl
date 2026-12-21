# 6.4 المعالجة المتجهية (`SIMD`): Auto-Vectorization و `std::simd` و `std::arch`

تعليمات **SIMD** (Single Instruction, Multiple Data) تجعل المعالج يُجري نفس العملية على **4 أو 8 أو 16 عنصرًا في دورة ساعة واحدة** عبر سجلات عريضة (`SSE`/`AVX2`/`AVX-512`/`NEON`)؛ وفي Rust لديك ثلاث طبقات متدرجة: **التحويل التلقائي (Auto-Vectorization)** بـ `chunks_exact`، ثم **SIMD المحمول (`std::simd`)**، ثم **تعليمات العتاد المباشرة (`std::arch`)** المحمية بشروط الأمان والمحاذاة.

## مثال عملي: كتابة كود صديق لـ Auto-Vectorization + فحص ميزات العتاد بأمان

```rust
// 1) نمط Auto-Vectorization مثالي: شرائح متساوية الطول + chunks_exact(8) بلا فحص حدود متكرر
fn dot_product_auto_simd(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let (a, b) = (&a[..n], &b[..n]);

    let mut acc = [0.0f32; 8]; // 8 مجمّعات مستقلة تكسر تبعية الجمع وتسمح بـ AVX2/NEON
    let mut a_chunks = a.chunks_exact(8);
    let mut b_chunks = b.chunks_exact(8);

    for (ac, bc) in a_chunks.by_ref().zip(b_chunks.by_ref()) {
        for i in 0..8 {
            acc[i] += ac[i] * bc[i];
        }
    }
    let tail: f32 = a_chunks.remainder().iter().zip(b_chunks.remainder()).map(|(x, y)| x * y).sum();
    acc.into_iter().sum::<f32>() + tail
}

fn main() {
    let a = [1.0f32; 10];
    let b = [2.0f32; 10];
    assert_eq!(dot_product_auto_simd(&a, &b), 20.0);
    println!("dot={}", dot_product_auto_simd(&a, &b));
}
```

### الطبقة الثانية والثالثة: `std::simd` (Portable SIMD) و `std::arch` (Platform Intrinsics)

```rust
// [ليلي: std::simd يتطلب #![feature(portable_simd)] على nightly أو حزمة wide على stable]
#![feature(portable_simd)]
use std::simd::f32x8;
fn add_lanes(a: [f32; 8], b: [f32; 8]) -> [f32; 8] {
    (f32x8::from_array(a) + f32x8::from_array(b)).to_array()
}
```

> **تطبيق عملي قابل للتشغيل على Rust المستقر:** قارن بين Scalar و **`as_chunks::<8>()`** (البديل الحديث لـ `chunks_exact(8)` بإرجاع مصفوفات `&[[f32; 8]]` ثابتة الطول) و **`wide::f32x8`** في [`lib.rs`](../examples/level-06-performance/src/lib.rs) وقياسات [`simd_benchmarks.rs`](../examples/level-06-performance/benches/simd_benchmarks.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-06-performance
> cargo bench --manifest-path examples/Cargo.toml -p level-06-performance --bench simd_benchmarks
> ```

```rust
// استدعاء تعليمات AVX2 بأمان عبر فحص العتاد وقت التشغيل (Runtime Feature Detection)
// ملاحظة: فحص الميزة لمتجه واحد هنا مثال نحوي مبسّط؛ في الإنتاج ارفع الفحص خارج حلقة الشريحة الكاملة.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn add_i32x8_avx2(a: [i32; 8], b: [i32; 8]) -> [i32; 8] {
    use std::arch::x86_64::*;
    // _mm256_loadu_si256 يدعم التحميل غير المحاذى (Unaligned)؛ نغلّف عمليات المؤشرات الخام بـ unsafe داخلية (Edition 2024)
    // SAFETY: `a` و `b` مصفوفتان صالحتان بحجم 32 بايت، و loadu لا يشترط محاذاة 32B.
    let va = unsafe { _mm256_loadu_si256(a.as_ptr() as *const __m256i) };
    let vb = unsafe { _mm256_loadu_si256(b.as_ptr() as *const __m256i) };
    // منذ Rust 1.87: تعليمات القيم (مثل _mm256_add_epi32) آمنة داخل دالة #[target_feature(enable = "avx2")]
    let sum = _mm256_add_epi32(va, vb);
    let mut out = [0i32; 8];
    // SAFETY: `out` صالح للكتابة بحجم 32 بايت، و storeu لا يشترط محاذاة 32B.
    unsafe { _mm256_storeu_si256(out.as_mut_ptr() as *mut __m256i, sum) };
    out
}

fn add_i32x8(a: [i32; 8], b: [i32; 8]) -> [i32; 8] {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: تحققنا للتو أن المعالج يدعم AVX2، واستخدمنا loadu/storeu غير المشروطين بمحاذاة 32B
        return unsafe { add_i32x8_avx2(a, b) };
    }
    core::array::from_fn(|i| a[i].wrapping_add(b[i])) // مسار احتياطي آمن لأي معمارية
}

fn main() {
    let res = add_i32x8([1; 8], [2; 8]);
    assert_eq!(res, [3; 8]);
    println!("simd_add={res:?}");
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ استدعاء دالة #[target_feature] / intrinsic دون كتلة unsafe (قد تسبب SIGILL على معالج أقدم!)
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn fast_op() {}

fn main() {
    #[cfg(target_arch = "x86_64")]
    fast_op(); // خطأ ترجمة E0133: call to unsafe function `fast_op` is unsafe
}
```

**لماذا يفشل؟** تنفيذ تعليمة `AVX2` على معالج لا يدعمها هو **سلوك غير معرّف (UB / SIGILL)**؛ لذا يفرض Rust `unsafe` لتُثبت التحقق أولًا بـ `is_x86_feature_detected!("avx2")` أو البناء بـ `-C target-cpu=native`.

## مقارنة طبقات SIMD الثلاث في Rust

| الطبقة | الأمان (`safe` vs `unsafe`) | قابلية النقل (Portability) | متى تختارها؟ |
| --- | --- | --- | --- |
| **1. Auto-Vectorization** (`chunks_exact`, `as_chunks::<N>()`, `zip`) | آمنة 100% (`Safe Rust`) | تعمل على كل المعماريات | **الخيار الأول دائمًا** — تحقّق من التجميع بـ `cargo-show-asm` |
| **2. Portable SIMD** (`std::simd` / حزمة `wide`) | آمنة 100% (`Safe Rust`) | محمولة عبر x86_64 و aarch64 (ARM) | عندما يفشل التحويل التلقائي وتريد كودًا متجهيًا واضحًا ومضمونًا |
| **3. Platform Intrinsics** (`std::arch::*`) | تتطلب `unsafe` وفحص ميزة العتاد | خاصة بكل معمارية (x86_64 / aarch64) | خوارزميات التشفير/الضغط/البحث القصوى (مثل `AES-NI`, `AVX-512`, `NEON`) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما الذي يُفسِد Auto-Vectorization في LLVM؟**
  1. التفرعات المعقدة أو إمكانية `panic!` (مثل الفهرسة العشوائية `a[i]` داخل حلقة دون `zip` أو `chunks_exact` أو `as_chunks::<8>()`).
  2. تبعية البيانات المتسلسلة في أعداد الفاصلة العائمة (`f32` ليس تجميعيًا رياضيًا بدقة IEEE-754، لذا كسرناها بـ 8 مجمّعات `acc[0..8]`!).
- **حاجز الـ Inlining في `#[target_feature]` ورفع الفحص خارج الحلقة (Dispatch Hoisting):** لا يستطيع LLVM دمج (Inline) دالة موسومة بـ `#[target_feature(enable = "avx2")]` داخل مستدعٍ غير مُفعَّل فيه `avx2`؛ لذا استدعاء `is_x86_feature_detected!("avx2")` لكل متجه من 8 عناصر يدفع ثمن استدعاء دالة وتفرّع في كل دورة! في الإنتاج **ارفع الفحص مرة واحدة خارج الحلقة** ومرّر الشريحة الكاملة (`&[i32]`) إلى الدالة الموسومة بـ `#[target_feature]`.
- **دعم `aarch64` و `NEON`:** على معمارية `aarch64` (ARM64 و Apple Silicon) تُعدّ تعليمات **`neon`** أساسية ومضمونة دائمًا عبر `std::arch::aarch64` دون حاجة لفحصها وقت التشغيل؛ أما ميزات ARM الاختيارية (مثل `dotprod` أو `sve` أو `aes`/`sha2`) فتُفحص وقت التشغيل عبر **`std::arch::is_aarch64_feature_detected!`** تمامًا كما نفعل مع `is_x86_feature_detected!`.
- **ثوابت المحاذاة والسلامة (Alignment & Safety Invariants):** في `std::arch` استخدام `_mm256_load_si256` (المحاذي) على مؤشر غير محاذٍ لـ **32 بايت** يسبّب UB أو عطلًا فوريًا! استخدم `loadu`/`storeu` داخل كتل `unsafe` داخلية صريحة (لتفادي تحذير `unsafe_op_in_unsafe_fn` في Edition 2024) ما لم تضمن المحاذاة عبر `#[repr(align(32))]`.

## خطأ شائع

> **الخطأ:** كتابة `for i in 0..a.len() { sum += a[i]; }` على `f32` والافتراض أن LLVM سيُحوّلها تلقائيًا إلى SIMD.
> **التصحيح:** لأن جمع `f32` ليس تجميعيًا بدقة IEEE-754 (`(a+b)+c != a+(b+c)`), يرفض LLVM إعادة ترتيب الجمع إلى SIMD ما لم تفصل المجمّعات يدويًا (مثل `[0.0f32; 8]` مع `chunks_exact(8)`).

## توقّع النتيجة

لماذا أضفنا `a_chunks.remainder()` في المثال العملي لدالة `dot_product_auto_simd`؟

```rust
fn main() {
    let data = [1u32, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    let chunks = data.chunks_exact(4);
    println!("chunks={}, remainder={:?}", chunks.len(), chunks.remainder());
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`chunks=2, remainder=[9, 10]`**؛ لأن `chunks_exact(4)` يقتطع كتلًا مكتملة من 4 عناصر فقط (فيحذف المترجم فحوصات الحدود داخل الحلقة)، ويضع العناصر المتبقية في `.remainder()` لمعالجتها بذيل قصير.

</details>

## تحدي

اكتب دالة `xor_slices_fast(dst: &mut [u8], mask: &[u8])` تجري عملية `dst[i] ^= mask[i]` باستخدام `chunks_exact_mut(16)` و `chunks_exact(16)` (نمط Auto-Vectorization للـ SIMD) مع معالجة الباقي `remainder()`، وتحقّق منها على مصفوفة طولها 19 بايت.

<details>
<summary>الحل المقترح</summary>

```rust
fn xor_slices_fast(dst: &mut [u8], mask: &[u8]) {
    let n = dst.len().min(mask.len());
    let mut d_chunks = dst[..n].chunks_exact_mut(16);
    let mut m_chunks = mask[..n].chunks_exact(16);

    for (dc, mc) in d_chunks.by_ref().zip(m_chunks.by_ref()) {
        for i in 0..16 {
            dc[i] ^= mc[i];
        }
    }
    for (d, m) in d_chunks.into_remainder().iter_mut().zip(m_chunks.remainder()) {
        *d ^= *m;
    }
}

fn main() {
    let mut buf = [0xAAu8; 19];
    let mask = [0xFFu8; 19];
    xor_slices_fast(&mut buf, &mask);
    assert_eq!(buf, [0x55u8; 19]);
    println!("xor 19 bytes ok");
}
```

</details>

---

- ابدأ دائمًا بكتابة كود آمن صديق لـ **Auto-Vectorization** (`chunks_exact` + مجمّعات متعددة) قبل اللجوء لـ `unsafe`.
- استخدم **`std::simd`** (أو `wide`) للـ SIMD المحمول، و **`std::arch`** مع `is_x86_feature_detected!` + `#[target_feature]` + مسار احتياطي عند الحاجة القصوى.
- احترم ثوابت المحاذاة: استخدم `loadu`/`storeu` ما لم تضمن المحاذاة صراحةً بـ `#[repr(align(32))]`.

**المصادر:** The Rust Performance Book (SIMD)، توثيق `std::arch` و `std::simd`، Intel Intrinsics Guide | **التالي:** [6.5 محلّلات SIMD والأقنعة البتّية والماسحات بلا تفرّع](05-simd-parsers-bitmasks-and-branchless-scanners.md)
