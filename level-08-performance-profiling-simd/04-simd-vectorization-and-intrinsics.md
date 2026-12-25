# 8.4 المعالجة المتجهية (`SIMD`): Auto-Vectorization و `std::simd` و `std::arch`

تعليمات **SIMD** (`Single Instruction, Multiple Data`) تجعل المعالج يُجري نفس العملية على **4 أو 8 أو 16 عنصرًا في دورة ساعة واحدة** عبر سجلات عريضة (`SSE`/`AVX2`/`AVX-512`/`NEON`).

في Rust لديك ثلاث طبقات متدرجة: **التحويل التلقائي (`Auto-Vectorization`)** بـ **`as_chunks::<8>()`**، ثم **SIMD المحمول (`std::simd` / `wide`)**، ثم **تعليمات العتاد المباشرة (`std::arch`)** عبر حلقة شريحة كاملة مرفوعة الفحص (**Dispatch Hoisting**) على `x86_64` (`AVX2`) و `aarch64` (`NEON`).

**خريطة الدرس:** نبدأ ببناء مبادئ `Auto-Vectorization` خطوة بخطوة (`as_chunks::<N>()` وحذف فحوصات الحدود، ثم التجميع العمودي بـ 8 مجمّعات)، ثم نطبّقها في المثال العملي، ثم ننتقل إلى `std::simd`، وبعدها نفكّك قواعد `#[target_feature]` و `loadu` ورموز القدرات (`Avx2Token`/`NeonToken`) قبل كتابة نواة `std::arch` الكاملة، ونختم بمقارنة الطبقات الثلاث.

## البناء المتدرّج: كيف تجعل الكود صديقًا لـ `Auto-Vectorization`؟

قبل كتابة أي تعليمات عتاد مباشرة، يمكن لمحسّن LLVM تحويل حلقات Rust الآمنة تلقائيًا إلى تعليمات `AVX2`/`NEON` إذا أزلت عنه عائقين بسيطين.

### الخطوة 1: التقطيع الثابت الطول `as_chunks::<N>()` لحذف فحوصات الحدود

تُعيد `chunks_exact(8)` شرائح ديناميكية `&[f32]` قد تُعيق إثبات الطول في LLVM، أما **`a.as_chunks::<8>()`** (المستقرة منذ Rust 1.88) فتُعيد زوجًا `(&[[f32; 8]], &[f32])` حيث يثبت النوع نفسه وجود `8` عناصر بالضبط في كل كتلة فيُحذف فحص الحدود تمامًا:

```rust
let data = [1.0f32, 2.0, 3.0, 4.0, 5.0];
let (chunks, rem) = data.as_chunks::<4>();
assert_eq!(chunks, &[[1.0, 2.0, 3.0, 4.0]]);
assert_eq!(rem, &[5.0]);
```

بهذا الفصل الصريح بين الكتل الثابتة (`chunks`) والذيل (`rem`)، يرى المترجم طولًا مضمونًا لكل دورة.

### الخطوة 2: التجميع العمودي (`acc[0..8]`) بدل الاختزال الأفقي

جمع الأعداد العشرية ليس تجميعيًا رياضيًا (`(a + b) + c != a + (b + c)` بسبب التقريب)؛ لذلك لا يستطيع المترجم إعادة ترتيب مجمّع واحد `sum += x` إلى 8 مسارات بالتوازي. باستخدام مصفوفة **8 مجمّعات مستقلة `acc = [0.0f32; 8]`**، نجمع 8 مسارات عموديًا (`vfmadd231ps`) ثم نجري اختزالًا أفقيًا واحدًا فقط بعد نهاية الحلقة:

```text
  التجميع العمودي داخل سجل 256-بت (8 مسارات f32 متوازية):
  lane:   [  0  |  1  |  2  |  3  |  4  |  5  |  6  |  7  ]
  ac  :   [ a0  | a1  | a2  | a3  | a4  | a5  | a6  | a7  ]
  bc  : * [ b0  | b1  | b2  | b3  | b4  | b5  | b6  | b7  ]
  acc : + [ c0  | c1  | c2  | c3  | c4  | c5  | c6  | c7  ]  ==> اختزال أفقي واحد فقط بعد الحلقة!
```

الآن نجمع `as_chunks::<8>()` و8 مجمّعات عمودية في المثال العملي الكامل لحساب الضرب النقطي.

## مثال عملي: كود صديق لـ Auto-Vectorization بـ `as_chunks::<8>()` و 8 مجمّعات

يقسّم `as_chunks::<8>()` الشريحة إلى كتل ثابتة الطول يسهل على `LLVM` تحويلها إلى تعليمات SIMD متجهة بلا فحوص حدود متكررة داخل الحلقة:

```rust
// نمط Auto-Vectorization حديث: as_chunks::<8>() يرجع مصفوفات ثابتة الطول &[[f32; 8]] بلا فحص حدود
fn dot_product_auto_simd(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let (a, b) = (&a[..n], &b[..n]);

    let mut acc = [0.0f32; 8]; // 8 مجمّعات مستقلة تكسر تبعية الجمع العشري وتسمح بـ AVX2/NEON
    let (a_chunks, a_rem) = a.as_chunks::<8>();
    let (b_chunks, b_rem) = b.as_chunks::<8>();

    for (ac, bc) in a_chunks.iter().zip(b_chunks) {
        for i in 0..8 {
            acc[i] += ac[i] * bc[i];
        }
    }
    let tail: f32 = a_rem.iter().zip(b_rem).map(|(x, y)| x * y).sum();
    acc.into_iter().sum::<f32>() + tail
}

let a = [1.0f32; 10];
let b = [2.0f32; 10];
assert_eq!(dot_product_auto_simd(&a, &b), 20.0);
println!("dot={}", dot_product_auto_simd(&a, &b));
// dot=20
```

### الطبقة الثانية: `std::simd` المحمول

عندما يعجز التحويل التلقائي عن متجهة حلقة معقّدة وتريد تجنّب تكرار كود `AVX2` و `NEON` يدويًا، توفّر **`std::simd`** (على `nightly`، أو حزمة **`wide`** على `stable`) أنواع متجهات محمولة مثل `f32x8` تُترجَم تلقائيًا إلى السجل العريض المناسب لكل معمارية بكود آمن 100%:

```rust
// [ليلي: std::simd يتطلب #![feature(portable_simd)] على nightly أو حزمة wide على stable]
#![feature(portable_simd)]
use std::simd::f32x8;
fn add_lanes(a: [f32; 8], b: [f32; 8]) -> [f32; 8] {
    (f32x8::from_array(a) + f32x8::from_array(b)).to_array()
}
```

### الطبقة الثالثة: `std::arch` بـ `#[target_feature]` الآمن ورموز القدرات (`Capability Tokens`)

قبل كتابة نواة `AVX2` و`NEON`، تحكّم ثلاث قواعد لغوية ومعمارية سلامة الكود المتجهي المباشر في Rust 2024:

| المفهوم / الصياغة | الضمان أو السلوك الدقيق | أين يقع الفخّ أو `UB`؟ |
| --- | --- | --- |
| **التحويل `as *const __m256i` + `loadu`** | تحويل المؤشر الخام لا يشترط محاذاة 32B، و `_mm256_loadu_si256` (`vmovdqu`) يقرأ بأمان. | تمريره إلى `_mm256_load_si256` (`vmovdqa`) أو `&*ptr` يسبّب `UB` / `SIGSEGV` فورًا. |
| **`#[target_feature]` + Dispatch Hoisting** | يمنع LLVM تضمين الدالة داخل مستدعٍ عام حتى لا تُنفَّذ `AVX2` قبل فحص العتاد. | استدعاؤها لكل متجه منفرد يدفع ثمن نداء دالة؛ ارفع الفحص خارج الحلقة للشريحة كلها. |
| **Rust 2024 (`target_feature_11`) + رموز القدرات** | ضع `#[target_feature]` على **`fn` آمنة** (لا `unsafe fn`): استدعاء دوال قيم نقية (`_mm256_add_epi32`/`vaddq_s32`) وبدائيات تحميل مصفوفات `&[i32; 8]` يتم **بصفر `unsafe`** داخل النواة، بينما يفرض رمز القدرة الصفري الحجم (`Avx2Token`) الفحص وقت التشغيل مرة واحدة عند الحد الآمن. | تعليم `#[target_feature]` بـ `unsafe fn` يجبر المستدعين الداخليين على كتل `unsafe` زائدة؛ واستدعاء دالة `#[target_feature]` من مستدعٍ عادي دون فحص يظل `E0133` (`UB` / `SIGILL`). |

#### مخطط معماري: رفع فحص الميزة (`Dispatch Hoisting`) عبر `AVX2` و `NEON`

يُظهر المخطط التالي كيف يرفع نمط `Dispatch Hoisting` فحص قدرات المعالج مرةً واحدة خارج الحلقة، فيوجّه الشريحة كلها نحو نواة `AVX2` أو `NEON` أو المسار القياسي الاحتياطي دون كلفة لكل متجه:

```text
  add_slices_i32_simd(a, b, out)  [فحص واحد خارج الحلقة — صفر تكلفة لكل متجه]
         |
         +--> [x86_64 && is_x86_feature_detected!("avx2")]
         |       ==> add_slices_i32_avx2()  : 8x i32 (256-bit ymm) عبر _mm256_loadu/add/storeu + ذيل قياسي
         |
         +--> [aarch64 (NEON إلزامي)]
         |       ==> add_slices_i32_neon()  : 4x i32 (128-bit v0..v31) عبر vld1q/vaddq/vst1q + ذيل قياسي
         |
         +--> [مسار احتياطي آمن]
                 ==> add_slices_i32_scalar(): wrapping_add قياسي مطابق في حالات الفيضان
```

في Rust 2024، كل دالة `#[target_feature]` تُكتَب بوصفها **`fn` آمنة**، بينما يبقى استدعاؤها من دالة عادية داخل كتلة `unsafe` واحدة فقط عند **حدّ التوجيه المرفوع (Dispatch Hoisting)** خارج الحلقة.
لعزل `unsafe` المتعلق بالذاكرة، نضع بدائيات التحميل والتخزين بمراجع مصفوفات ثابتة الطول (`&[i32; 8]` و `&mut [i32; 8]`) داخل وحدة داخلية صغيرة، ونقرنها بـ **رمز قدرة صفري الحجم** (`Avx2Token` / `NeonToken`) لا يُنشأ إلا عبر فحص العتاد:
- تبقى أجسام نوى **`AVX2`** و **`NEON`** خاليةً تمامًا من `unsafe`؛ فالمترجم يتحقق من الحدود عبر `as_chunks::<N>()` ويسمح باستدعاء تعليمات القيم مثل `_mm256_add_epi32` مباشرةً.
- يُحذَف رمز القدرة (`0` بايت) تمامًا عند التوليد، فلا يضيف أي كلفة زمنية مع توثيق شرط العتاد في توقيع النواة.

نبدأ أولًا ببناء وحدة `avx2_ops` المعزولة على `x86_64`: تُنشئ رمز القدرة الصفري الحجم `Avx2Token` عبر فحص العتاد، وتُخفي `unsafe` التحميل غير المحاذي داخل دالة `load`، بينما تعالج `add_avx2` الكتل الثمانية عبر `as_chunks::<8>()` والذيل قياسيًا:

```rust
#[cfg(target_arch = "x86_64")]
mod avx2_ops {
    use std::arch::x86_64::{__m256i, _mm256_add_epi32, _mm256_loadu_si256, _mm256_storeu_si256};

    #[derive(Clone, Copy)]
    pub struct Avx2Token(()); // ZST: لا يُنشأ إلا عبر `summon()`

    impl Avx2Token {
        pub fn summon() -> Option<Self> {
            std::arch::is_x86_feature_detected!("avx2").then_some(Self(()))
        }
    }

    #[target_feature(enable = "avx2")]
    fn load(s: &[i32; 8]) -> __m256i {
        // SAFETY: `s` مصفوفة صالحة (32B) و `loadu` لا يشترط محاذاة 32B.
        unsafe { _mm256_loadu_si256(s.as_ptr().cast()) }
    }

    #[target_feature(enable = "avx2")]
    pub fn add_avx2(_tok: Avx2Token, a: &[i32], b: &[i32], out: &mut [i32]) {
        let ((ac, ar), (bc, br), (oc, or)) =
            (a.as_chunks::<8>(), b.as_chunks::<8>(), out.as_chunks_mut::<8>());

        for ((x, y), dst) in ac.iter().zip(bc).zip(oc) {
            // SAFETY: `dst` مرجع حصري صالح (32B) و `storeu` لا يشترط محاذاة 32B.
            unsafe { _mm256_storeu_si256(dst.as_mut_ptr().cast(), _mm256_add_epi32(load(x), load(y))) };
        }
        for ((&x, &y), dst) in ar.iter().zip(br).zip(or) {
            *dst = x.wrapping_add(y);
        }
    }
}

#[cfg(target_arch = "x86_64")]
if let Some(tok) = avx2_ops::Avx2Token::summon() {
    let mut out = [0i32; 8];
    // SAFETY: `tok: Avx2Token` يثبت دعم `avx2` وقت التشغيل.
    unsafe { avx2_ops::add_avx2(tok, &[1; 8], &[2; 8], &mut out) };
    assert_eq!(out, [3; 8]);
}
```

الآن نربط هذه النواة بالمسار القياسي الاحتياطي داخل بوابة التوجيه المرفوع `add_slices_i32_simd`.
تفحص البوابة العتاد مرةً واحدة قبل معالجة الشريحة، ثم تستدعي المسار المتجهي أو القياسي على الشريحة نفسها مع ضمان تطابق سلوك الفيضان عبر `wrapping_add`.

ونختبرها على شرائح فرعية غير محاذية (`&a[1..]`) للتحقق من سلامة التحميل والتخزين غير المحاذيَين، بينما تجد التوأم الكامل لمعمارية `aarch64` (`NeonToken` + `add_slices_i32_neon`) في [`examples/level-08-performance/src/simd_ops.rs`](../examples/level-08-performance/src/simd_ops.rs):

```rust
fn add_slices_i32_scalar(a: &[i32], b: &[i32], out: &mut [i32]) {
    let n = a.len().min(b.len()).min(out.len());
    for ((&x, &y), dst) in a[..n].iter().zip(&b[..n]).zip(&mut out[..n]) {
        *dst = x.wrapping_add(y);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn add_slices_i32_avx2(a: &[i32], b: &[i32], out: &mut [i32]) {
    use std::arch::x86_64::{_mm256_add_epi32, _mm256_loadu_si256, _mm256_storeu_si256};

    let ((ac, ar), (bc, br), (oc, or)) =
        (a.as_chunks::<8>(), b.as_chunks::<8>(), out.as_chunks_mut::<8>());
    for ((x, y), dst) in ac.iter().zip(bc).zip(oc) {
        // SAFETY: كل مصفوفة بطول 32B صالحة و `loadu`/`storeu` لا تشترطان محاذاة 32B.
        unsafe {
            let sum = _mm256_add_epi32(_mm256_loadu_si256(x.as_ptr().cast()), _mm256_loadu_si256(y.as_ptr().cast()));
            _mm256_storeu_si256(dst.as_mut_ptr().cast(), sum);
        }
    }
    add_slices_i32_scalar(ar, br, or);
}

fn add_slices_i32_simd(a: &[i32], b: &[i32], out: &mut [i32]) {
    let n = a.len().min(b.len()).min(out.len());
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: تحقّقنا وقت التشغيل من دعم `avx2` قبل دخول النواة.
        return unsafe { add_slices_i32_avx2(&a[..n], &b[..n], &mut out[..n]) };
    }
    add_slices_i32_scalar(&a[..n], &b[..n], &mut out[..n]);
}

let (a, b) = ([i32::MAX, i32::MIN, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, -1, 10, 20, 30, 40, 50, 60, 70, 80, 90]);
let (mut out_simd, mut out_scalar) = ([0i32; 11], [0i32; 11]);
add_slices_i32_simd(&a[1..], &b[1..], &mut out_simd[1..]); // شريحة غير محاذية!
add_slices_i32_scalar(&a[1..], &b[1..], &mut out_scalar[1..]);
assert_eq!(out_simd, out_scalar);
println!("hoisted_simd_ok={:?}", &out_simd[1..5]);
// hoisted_simd_ok=[2147483647, 11, 22, 33]
```

> **تطبيق عملي قابل للتشغيل على Rust المستقر:** قارن بين Scalar و `as_chunks::<8>()` و `wide::f32x8` ونواة الشريحة مرفوعة الفحص **`add_slices_i32_simd`** (مع بدائيات التحميل الآمنة ورموز القدرات في [`simd_ops.rs`](../examples/level-08-performance/src/simd_ops.rs)) في [`lib.rs`](../examples/level-08-performance/src/lib.rs) وقياسات [`simd_benchmarks.rs`](../examples/level-08-performance/benches/simd_benchmarks.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-08-performance
> cargo bench --manifest-path examples/Cargo.toml -p level-08-performance --bench simd_benchmarks
> ```

- **مختبر بداية عملي (`Starter Lab`):** طبّق مربع المسافة الإقليدية `squared_l2_distance_auto_simd` والحد الأقصى الموقَّع للشرائح `max_slices_i32_simd` (`AVX2`/`NEON`/المسار القياسي) في [`ex-08-perf-swar` (`simd.rs`)](../exercises/ex-08-perf-swar/src/simd.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-08-perf-swar`.

### خطأ قريب (Near-Miss)

بما أن Rust 2024 تسمح بتعريف دالة `#[target_feature]` بوصفها `fn` آمنة دون كلمة `unsafe`، قد يتصور المبرمج إمكانية استدعائها مباشرةً من أي دالة عادية دون فحص العتاد:

```rust
// ❌ استدعاء دالة #[target_feature] الآمنة من مستدعٍ عادي دون كتلة unsafe (قد تسبب SIGILL!)
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn fast_op() {}

#[cfg(target_arch = "x86_64")]
fast_op(); // خطأ ترجمة E0133: call to function `fast_op` with `#[target_feature]` is unsafe
```

**لماذا يفشل رغم أنها `fn` آمنة؟** تعلن `#[target_feature]` أن الدالة آمنة *داخل* بيئة `AVX2`، لكن تنفيذها على معالج أقدم هو **سلوك غير معرّف (`UB` / `SIGILL`)**؛ لذا يظل استدعاؤها من مستدعٍ عادي يتطلب `unsafe` بعد فحص العتاد (أو تمرير رمز قدرة `Avx2Token` يفرض الفحص في نظام الأنواع).

---

## مقارنة طبقات SIMD الثلاث في Rust

| الطبقة | الأمان (`safe` vs `unsafe`) | قابلية النقل (`Portability`) | متى تختارها؟ |
| --- | --- | --- | --- |
| **1. Auto-Vectorization** (`as_chunks::<N>()`, `zip`, مجمّعات متعددة) | آمنة 100% (`Safe Rust`) | تعمل على كل المعماريات | **الخيار الأول دائمًا** — تحقّق من التجميع بـ `cargo-show-asm` |
| **2. Portable SIMD** (`std::simd` / حزمة `wide`) | آمنة 100% (`Safe Rust`) | محمولة عبر `x86_64` و `aarch64` | عندما يفشل التحويل التلقائي وتريد كودًا متجهيًا واضحًا ومضمونًا |
| **3. Platform Intrinsics** (`std::arch::*` + Dispatch Hoisting) | تتطلب `unsafe` وفحص ميزة العتاد | خاصة بكل معمارية (`x86_64` / `aarch64`) | خوارزميات التشفير/الضغط/المحلّلات القصوى (`AVX2`, `AVX-512`, `NEON`, `PMULL`, `AES-NI`) |

### مقارنة معمارية شاملة: `AVX2` مقابل `AVX-512` مقابل `NEON` مقابل `SVE/SVE2`

| البُعد المعماري | `x86_64` **AVX2** | `x86_64` **AVX-512** | `aarch64` **NEON** | `aarch64` **SVE / SVE2** |
| --- | --- | --- | --- | --- |
| **عرض وعدد السجلات** | `16` سجلًا × **256-بت** (`ymm0..15`) | `32` سجلًا × **512-بت** (`zmm0..31`) | `32` سجلًا × **128-بت** (`v0..v31`) | `32` سجلًا × **متغيّر الطول VLA** (`128..=2048`-بت، `z0..z31`) |
| **الأقنعة والشرطية (`Predication`)** | أقنعة متجهية كاملة (`0xFF`/`0x00`) | **8 سجلات أقنعة مخصّصة `k0..k7`** (64 بتًا للبايتات) | أقنعة متجهية عبر `vbslq_*` | **16 سجل شرطية `p0..p15`** تلغي ذيول الحلقات (`whilelt`) |
| **الخلط والضغط (`Shuffle`/`Compress`)** | `vpshufb` مقسوم على **مسارَي 128-بت منفصلين** (لا يعبر الحد 16B) | خلط كامل عبر 512-بت (`vpermb`) وضغط فوري **`vpcompressb`** | `vqtbl1q_u8` (16B) / `vqtbl4q_u8` (64B) | `tbl` / `compact` عبر كامل عرض السجل |
| **استخراج قناع بتّي (`movemask`)** | تعليمة واحدة: `_mm256_movemask_epi8` (32 بتًا) | مباشر إلى سجل `k` عبر `_mm512_cmp*_mask` (64 بتًا) | لا توجد `movemask` مباشرة (`vandq` + `vpaddq` × 3) | عمليات عدّ وأقنعة على `p0..p15` (`cntp`, `brkb`) |
| **الضرب بلا حمل (`GF(2)`)** | `PCLMULQDQ` (`_mm_clmulepi64_si128`) | `VPCLMULQDQ` (متجهي على `ymm`/`zmm`) | `PMULL` (`vmull_p64` مع `neon,aes`) | `pmullb`/`pmullt` في SVE2 |

### خنق التردد التوربيني (`AVX2`/`AVX-512 Turbo License Throttling`) وفخاخ المعمارية الدقيقة (`AVX-SSE` و `tzcnt`/`popcnt`)

تفعيل أعرض متجه ليس دائمًا الأسرع على مستوى النظام كله، كما تخفي المعمارية الدقيقة ثلاث عقوبات صامتة:

- **رُخص الطاقة في Intel (`L0` / `L1` / `L2`):** على Skylake-SP و Ice Lake، يخفض المعالج التردد من `L0` إلى `L1` مع `AVX2` الثقيلة وإلى `L2` مع `AVX-512` مع عقوبة انتقال `~10–20 µs`. إن شغّلت الخدمة 5% فقط بـ `AVX-512` قد يُبطّئ هبوط التردد أداءها الكلي!
- **معالجات AMD Zen 4 و Zen 5:** عالجت AMD هذه المشكلة معماريًا: **Zen 4** تنفّذ تعليمات `AVX-512` بضخّ مزدوج (`Double-Pumped`) عبر وحدات 256-بت فتتجنب هبوط التردد الحاد، بينما **Zen 5** توفّر مسار بيانات `512-bit` كامل العرض بلا عقوبة `L2` تقليدية. **القاعدة العملية:** قِس دائمًا على حمل الإنتاج المختلط (`Mixed Workload`) لا على Microbenchmark معزول وحده.
- **عقوبة الانتقال `AVX-SSE` و `_mm256_zeroupper()`:** خلط تعليمات `AVX2` (VEX 256-بت) مع `SSE` القديمة دون تصفير النصف العلوي بـ `vzeroupper` يفرض عقوبة **~50–70+ دورة** على Haswell/Skylake. يُصدر LLVM تعليمة `vzeroupper` تلقائيًا عند خروج دوال `avx2`، فانتبه لها عند استدعاء FFI مجمّع بـ SSE قديم.
- **التبعية الزائفة (`False Dependency`) على `tzcnt`/`popcnt`:** على **Haswell/Skylake** حملت `popcnt` و `tzcnt` تبعية مخرج زائفة على سجل الوجهة `dst` تعيق التوازي ما لم تُكسر بـ `xor dst, dst` (يُدرجها LLVM الحديث تلقائيًا وتكشفها `llvm-mca`).

### البرمجة بلا تفرّع (`Branchless`): متى ينتصر `CMOV` وجداول البحث ومتى يُبطّئ الكود؟

استبدال فرع `if/else` بتعليمة نقل شرطي **`CMOV`** (أو أقنعة بتّية أو **جدول بحث صغير `Lookup Table`** / `vpshufb`) **ليس تسريعًا مطلقًا**؛ الحكم يعتمد كليًا على قابلية التنبؤ بالفرع:

| الحالة | السلوك داخل خط الأنابيب | الفائز الأسرع |
| --- | --- | --- |
| **فرع غير متوقَّع (~50/50، مثل بيانات عشوائية أو بحث ثنائي)** | يُخطئ المتنبّئ في نصف المرات ويمسح خط الأنابيب (**~15–20 دورة** `Bad Speculation`) | **`CMOV` / قناع بتّي / `LUT`** (كمون ثابت ~1–2 دورة بلا أي مسح لخط الأنابيب) |
| **فرع شديد القابلية للتنبؤ (>95%، مثل فحص خطأ نادر أو بيانات مفروزة)** | يتنبأ المعالج بالمسار الصحيح ويبدأ **التنفيذ التخميني (`Speculative Execution`)** للدورات التالية بتكلفة تقارب **0 دورة** | **الفرع العادي (`if`)** — بينما **`CMOV` يُبطّئ الكود فعليًا!** |

- **حُجّة لينوس تورفالدز (`Linus Torvalds`) ضد الإفراط في `CMOV`:** لأن `CMOV` تحوّل «تبعية تحكم» (يستطيع المعالج تخمينها وتجاوزها) إلى **«سلسلة تبعية بيانات حقيقية» (`Data Dependency Chain`)** تُجبر المعالج على حساب **كلا الطرفَين** والانتظار حتى يكتمل الشرط والقيَم معًا قبل إصدار التعليمات اللاحقة؛ فتضيع مكاسب التنفيذ خارج الترتيب (`Out-of-Order Speculation`) على الفروع المتوقَّعة.

### التعددية الإنتاجية للمعماريات (`Multi-Versioning`): حزمتا `multiversion` و `pulp`

كتابة `#[cfg(target_arch = ...)]` و `is_x86_feature_detected!` و `is_aarch64_feature_detected!` يدويًا لكل نواة تصبح عبء صيانة ثقيلًا في قواعد الكود الإنتاجية. البديلان النظيفان في Rust الإنتاجي هما:

- **`multiversion`:** ماكرو إجرائي (`#[multiversion(targets("x86_64+avx2+fma", "x86_64+sse4.2", "aarch64+neon"))]`) يُولّد تلقائيًا نسخًا متعددة من نفس الدالة الآمنة ويحقن **رفع فحص الميزة (`Dispatch Hoisting`)** وقت التشغيل عبر مؤشر دالة مهيّأ مرة واحدة.
- **`pulp`:** تجريد آمن صفري العبء لاختيار المعمارية (`pulp::Arch::new()`) يمرّر رمز إثبات للعتاد (`Simd` trait) داخل إغلاق مُضمَّن (`dispatch`)؛ معتمد في مكتبات الجبر الخطي عالية الأداء مثل `faer` لتجنب تكرار `unsafe` مع ضمان أقصى سرعة على `AVX-512` و `AVX2` و `NEON`.

### قبل أن تكتب سطر `unsafe` SIMD واحدًا: حزم إنتاجية مُجرَّبة في الميدان

في معظم الأنظمة الإنتاجية، أسرع وأسلم نواة SIMD هي التي كتبها واختبرها خبراء العتاد بالفعل عبر جميع المعماريات:

- **`memchr` (`memchr`, `memrchr`, `memmem`):** بحث بايتات وسلاسل فرعية مكتوب يدويًا بـ `AVX2` و `SSE2` و `NEON`؛ أسرع بمرات عديدة من الحلقات اليدوية وآمن تمامًا.
- **`aho-corasick`:** بحث متعدد الأنماط مسرّع متجهيًا عبر خوارزمية **Teddy** (تعتمد على `vpshufb` / `vqtbl1q_u8`) — الأساس الذي تقف عليه سرعة `ripgrep`.
- **`memmap2`:** ربط الملفات الضخمة مباشرةً بمساحة العناوين (`mmap`) لقراءتها صفريًا عبر شريحة `&[u8]` بلا نسخ عبر مخازن نواة.
  - **تحذير سلامة صارم لـ `memmap2` (`SIGBUS` و `UB`):** يتطلب `Mmap` كتلة `unsafe` لأن تعديل الملف أو تقليصه (`truncate`) من عملية خارجية أثناء القراءة يُطلق **`SIGBUS`** أو ينتهك ثبات `&[u8]` فيُحدث **`UB`**! استخدمه فقط على ملفات ثابتة تحت سيطرتك الحصرية.

### الأمن والتوقيت الثابت في SIMD: `vpshufb` مقابل `vpgather*` وثغرة `Downfall`

- **`vpshufb` (`_mm256_shuffle_epi8`) آمن زمنيًا داخل السجل:** يبحث `vpshufb` في جدول 16 بايت **مُحمّل بالكامل داخل سجل `ymm`** بزمن ثابت (`1` دورة) دون أي وصول للذاكرة أو الكاش؛ لذا يُعدّ مثاليًا لجدولة S-Box أو تصنيف البايتات في الشيفرات المقاومة لقنوات توقيت الكاش (`Constant-Time`).
- **`vpgather*` (`_mm256_i32gather_epi32`) غير ثابت الزمن وخطر أمنيًا:**
  - **تسريب الكاش وثغرة `Downfall` (`CVE-2022-40982`):** تجلب تعليمات Gather عناصر متفرقة من `L1d` فتُسرّب الفهارس السرية عبر قنوات التوقيت (انظر [8.1](01-memory-layout-and-cache-locality.md))، كما كشفت **`Downfall`** تسريب سجلات المتجهات عبر التنفيذ العابر ما أدى لترقيع Microcode يُبطّئ `vpgather*`.
  - **القاعدة:** تجنّب `vpgather*` تمامًا مع أي بيانات حساسة، وفضّل `vpshufb` أو الحسابات المنطقية الصرفة داخل السجلات.

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما الذي يُفسِد Auto-Vectorization في LLVM؟**
  1. التفرعات المعقدة أو إمكانية `panic!` (مثل الفهرسة العشوائية `a[i]` داخل حلقة دون `as_chunks::<N>()` أو `zip`).
  2. تبعية البيانات المتسلسلة في الفاصلة العائمة (`f32` ليس تجميعيًا رياضيًا بدقة IEEE-754، لذا كسرناها بـ 8 مجمّعات `acc[0..8]`).
  3. تداخل المؤشرات (`Aliasing`) في C/C++ — وهنا تتفوق Rust لأن `&mut [T]` تضمن لـ LLVM عدم التداخل (`noalias`) مجانًا.
- **ميزات `aarch64` الأساسية مقابل الاختيارية:** على `aarch64` (ARM64 و Apple Silicon) تُعدّ تعليمات **`neon`** أساسية ومضمونة دائمًا عبر `std::arch::aarch64`؛ أما الميزات الاختيارية (مثل `dotprod` أو `sve` أو `aes`/`sha2`) فتُفحص وقت التشغيل عبر **`std::arch::is_aarch64_feature_detected!`** مع رفع الفحص خارج الحلقة تمامًا كـ `x86_64`.
- **ثوابت المحاذاة والسلامة (`Alignment & Safety Invariants`):** استخدام `_mm256_load_si256` (المحاذي) على مؤشر غير محاذٍ لـ **32 بايت** يسبّب UB أو عطلًا فوريًا! استخدم `loadu`/`storeu` داخل كتل `unsafe` داخلية صريحة (بلا أي عقوبة أداء على معالجات x86 الحديثة عندما تكون البيانات داخل نفس سطر الكاش) ما لم تضمن المحاذاة صراحةً بـ `#[repr(align(32))]`.

## خطأ شائع

> **الخطأ:** كتابة `for i in 0..a.len() { sum += a[i]; }` على `f32` والافتراض أن LLVM سيُحوّلها تلقائيًا إلى SIMD.
> **التصحيح:** لأن جمع `f32` ليس تجميعيًا بدقة IEEE-754 (`(a+b)+c != a+(b+c)`), يرفض LLVM إعادة ترتيب الجمع إلى SIMD ما لم تفصل المجمّعات يدويًا (مثل `[0.0f32; 8]` مع `as_chunks::<8>()`).

## توقّع النتيجة

ماذا ترجع `data.as_chunks::<4>()` عند استدعائها على مصفوفة بطول 10 عناصر؟

```rust
let data = [1u32, 2, 3, 4, 5, 6, 7, 8, 9, 10];
let (chunks, remainder) = data.as_chunks::<4>();
println!("chunks={}, remainder={remainder:?}", chunks.len());
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`chunks=2, remainder=[9, 10]`**؛ لأن `as_chunks::<4>()` تقتطع مصفوفات مكتملة من النوع `[u32; 4]` (فيحذف المترجم فحوصات الحدود داخل الحلقة)، وتُرجع العناصر المتبقية في `remainder` لمعالجتها بذيل قصير.

</details>

## تحدي

اكتب دالة `xor_slices_fast(dst: &mut [u8], mask: &[u8])` تجري عملية `dst[i] ^= mask[i]` باستخدام **`as_chunks_mut::<16>()`** و **`as_chunks::<16>()`** (نمط Auto-Vectorization للـ SIMD) مع معالجة الذيل، وتحقّق منها على مصفوفة طولها 19 بايت.

<details>
<summary>الحل المقترح</summary>

```rust
fn xor_slices_fast(dst: &mut [u8], mask: &[u8]) {
    let n = dst.len().min(mask.len());
    let (d_chunks, d_rem) = dst[..n].as_chunks_mut::<16>();
    let (m_chunks, m_rem) = mask[..n].as_chunks::<16>();

    for (dc, mc) in d_chunks.iter_mut().zip(m_chunks) {
        for i in 0..16 {
            dc[i] ^= mc[i];
        }
    }
    for (d, m) in d_rem.iter_mut().zip(m_rem) {
        *d ^= *m;
    }
}

let mut buf = [0xAAu8; 19];
let mask = [0xFFu8; 19];
xor_slices_fast(&mut buf, &mask);
assert_eq!(buf, [0x55u8; 19]);
println!("xor 19 bytes ok");
// xor 19 bytes ok
```

</details>

---

- ابدأ دائمًا بكتابة كود آمن صديق لـ **Auto-Vectorization** (`as_chunks::<N>()` + مجمّعات متعددة) قبل اللجوء لـ `unsafe`.
- عند استخدام `std::arch` (`AVX2` / `NEON`)، **ارفع فحص الميزة مرة واحدة خارج الحلقة (`Dispatch Hoisting`)** لتفادي حاجز التضمين في `#[target_feature]`.
- التزم بقواعد **Rust 2024 (`target_feature_11`)**: اكتب نوى `#[target_feature]` كدوال **`fn` آمنة** (لا `unsafe fn`)، واعزل `loadu`/`storeu` خلف بدائيات مراجع مصفوفات (`&[i32; 8]`) مع رموز قدرات صفرية الحجم (`Avx2Token` / `NeonToken`) تفرض فحص العتاد مرة واحدة عند الحد الآمن.

**المصادر:** [*The Rust Performance Book (SIMD)*](https://nnethercote.github.io/perf-book/)، [*Intel 64 and IA-32 Architectures Optimization Reference Manual*](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html)، [*ARM Cortex-A Series Programmer's Guide for ARMv8-A*](https://developer.arm.com/documentation/den0024/latest/)، توثيق [`core::arch` / `std::arch`](https://doc.rust-lang.org/core/arch/) و [`std::simd`](https://doc.rust-lang.org/std/simd/) | **السابق:** [8.3 التحسين الصفري التخصيص والمسارات الساخنة](03-zero-allocation-and-hot-paths.md) | **التالي:** [8.5 محلّلات SIMD والأقنعة البتّية والماسحات بلا تفرّع](05-simd-parsers-bitmasks-and-branchless-scanners.md) | **الدليل:** [دليل المستوى](./README.md)
