# 8.4 المعالجة المتجهية (`SIMD`): Auto-Vectorization و `std::simd` و `std::arch`

تعليمات **SIMD** (`Single Instruction, Multiple Data`) تجعل المعالج يُجري نفس العملية على **4 أو 8 أو 16 عنصرًا في دورة ساعة واحدة** عبر سجلات عريضة (`SSE`/`AVX2`/`AVX-512`/`NEON`).

في Rust لديك ثلاث طبقات متدرجة: **التحويل التلقائي (`Auto-Vectorization`)** بـ **`as_chunks::<8>()`**، ثم **SIMD المحمول (`std::simd` / `wide`)**، ثم **تعليمات العتاد المباشرة (`std::arch`)** عبر حلقة شريحة كاملة مرفوعة الفحص (**Dispatch Hoisting**) على `x86_64` (`AVX2`) و `aarch64` (`NEON`).

**خريطة الدرس:** نبدأ بمثال عملي صديق للتحويل التلقائي باستخدام `as_chunks::<8>()`، ثم نفكّك صياغة Rust من المبادئ الأولى (`as_chunks::<8>()`، `#[target_feature]`، وتعليمات القيم الآمنة في Rust 1.87 تحت قواعد `unsafe_op_in_unsafe_fn` في Edition 2024)، ثم نكتب نواة SIMD كاملة قابلة للتشغيل مع رفع الفحص (`AVX2` + `NEON` + مسار قياسي)، ونختم بمقارنة الطبقات الثلاث وثوابت المحاذاة.

## مثال عملي: كود صديق لـ Auto-Vectorization بـ `as_chunks::<8>()` و 8 مجمّعات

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

fn main() {
    let a = [1.0f32; 10];
    let b = [2.0f32; 10];
    assert_eq!(dot_product_auto_simd(&a, &b), 20.0);
    println!("dot={}", dot_product_auto_simd(&a, &b));
}
```

### تفكيك صياغة Rust من المبادئ الأولى (`as_chunks::<8>()`، `#[target_feature]`، وقواعد Edition 2024)

ثلاثة تراكيب لغوية تحكم جودة الكود المتجهي وسلامته في Rust الحديث:

- **`a.as_chunks::<8>()` (تعميم الثوابت `Const Generics` وحذف فحص الحدود — مستقرة منذ Rust 1.88):**
  - استقرت **`slice::as_chunks`** و **`slice::as_chunks_mut`** في المكتبة القياسية منذ **Rust 1.88** (بدون أي `#![feature(...)]`).
  - المعامل `::<8>` (Turbofish لثابت عام `<const N: usize>`) يثبّت حجم الكتلة `8` **في النوع نفسه**، فتُرجع الدالة زوجًا **`(&[[f32; 8]], &[f32])`**: شريحة من مصفوفات ثابتة `[f32; 8]` زائد ذيل الباقي.
  - الفرق الجوهري عن `chunks_exact(8)` أن الأخيرة ترجع شرائح ديناميكية `&[f32]` قد يحتاج LLVM لإثبات طولها، بينما `[f32; 8]` يضمن للمترجم وقت الترجمة أن `ac[0..8]` خالٍ تمامًا من أي فحص حدود (`Bounds Check`) وجاهز للتحميل المتجهي الفوري.
- **سلامة تحويل المؤشر `ac.as_ptr() as *const __m256i` (لماذا `loadu` سليم بينما `load` أو `&*ptr` سلوك غير معرّف `UB`؟):**
  - يحمل النوع **`__m256i`** محاذاة **32 بايت** (`align_of::<__m256i>() == 32`)، بينما شريحة `&[i32]` أو `&[u8]` محاذاتها `4` أو `1` بايت فقط!
  - **لماذا التحويل `ac.as_ptr() as *const __m256i` آمن؟** لأن تحويل مؤشر خام (`*const i32 as *const __m256i`) في Rust لا يُنشئ مرجعًا ولا يقرأ الذاكرة ولا يشترط المحاذاة؛ ثم تأتي تعليمة **`_mm256_loadu_si256`** (`vmovdqu`) التي تُصرّح صراحةً بعدم اشتراط محاذاة 32 بايت وتقرأ 32 بايتًا متتالية بأمان.
  - **أين يقع `UB` فورًا؟** عند تمرير نفس المؤشر غير المحاذي إلى **`_mm256_load_si256`** (`vmovdqa` — يُطلق `#GP` / `SIGSEGV` + UB) أو إنشاء مرجع Rust منه عبر **`&*(ac.as_ptr() as *const __m256i)`** (لأن مراجع Rust تشترط محاذاة كاملة حتى دون قراءة!).
- **قاعدة التجميع العمودي مقابل الاختزال الأفقي (`Vertical Accumulation` vs `Horizontal Reduction`):**
  - في `dot_product_auto_simd` نجمع **عموديًا** داخل `acc[0..8]` طوال الحلقة (تعليمة `vfmadd231ps` واحدة متوازية لكل 8 عناصر) ثم نجري **اختزالًا أفقيًا واحدًا فقط في النهاية** (`acc.into_iter().sum()`).
  - لماذا لا نختزل المسارات أفقيًا داخل كل دورة؟ لأن التعليمات الأفقية (`vhaddps` + `vextractf128` + `vaddps`) تكلّف **6–10 دورات كمون** وتخلق **سلسلة تبعية بيانات عبر الدورات (`Loop-Carried Dependency`)** تقتل التوازي وتلغي مكسب SIMD!
- **`#[target_feature(enable = "avx2")]` وحاجز التضمين (`Inlining Barrier`):**
  - تُخبر هذه السمة LLVM بتوليد تعليمات `AVX2` (سجلات `ymm` بعرض 256 بت) داخل هذه الدالة فقط. بدءًا من **Rust 1.86** يجوز وضع `#[target_feature]` على دالة آمنة (`fn` دون `unsafe`)، لكن استدعاءها من مستدعٍ لا يفعّل تلك الميزة يظل يتطلب `unsafe { ... }` بعد فحص العتاد لأن تنفيذها على معالج لا يدعم `AVX2` يسبّب **`SIGILL` / UB**.
  - **لماذا يمنع المترجم تضمينها (`Inlining`) داخل مستدعٍ عادي؟** لأن تضمين تعليمات `AVX2` داخل دالة عامة قد ينقل تلك التعليمات قبل شرط `if is_x86_feature_detected!("avx2")` فيُعطّل المعالجات الأقدم! لذلك فإن استدعاءها لكل متجه منفرد يدفع ثمن استدعاء دالة في كل دورة؛ والقاعدة الهندسية هي **رفع الفحص مرة واحدة خارج الحلقة (`Dispatch Hoisting`)** وتمرير الشريحة الكاملة للدالة المتجهية.
- **تعليمات القيم الآمنة في Rust 1.87 وقواعد `unsafe_op_in_unsafe_fn` في Edition 2024:**
  - بدءًا من **Rust 1.87** أصبحت تعليمات القيم النقية (مثل `_mm256_add_epi32` على `x86_64` و `vaddq_s32` على `aarch64`) **دوالًا آمنةً** داخل دالة تحمل `#[target_feature]` المطابق لأنها تعمل على قيم السجلات دون لمس الذاكرة.
  - أما تعليمات التحميل والتخزين عبر مؤشرات خام (`_mm256_loadu_si256`، `_mm256_storeu_si256`، `vld1q_s32`، `vst1q_s32`) فتظل `unsafe`، وفي **Rust Edition 2024** (حيث يُفعّل `unsafe_op_in_unsafe_fn` افتراضيًا) يجب تغليف كل عملية مؤشر خام بكتلة **`unsafe { ... }`** داخلية صريحة مسبوقة بتعليق `// SAFETY:` حتى داخل `unsafe fn`.

### الطبقة الثانية والثالثة: `std::simd` المحمول ونواة شريحة كاملة مرفوعة الفحص (`AVX2` + `NEON`)

```rust
// [ليلي: std::simd يتطلب #![feature(portable_simd)] على nightly أو حزمة wide على stable]
#![feature(portable_simd)]
use std::simd::f32x8;
fn add_lanes(a: [f32; 8], b: [f32; 8]) -> [f32; 8] {
    (f32x8::from_array(a) + f32x8::from_array(b)).to_array()
}
```

الآن نطبّق النمط الإنتاجي الصحيح للطبقة الثالثة (`std::arch`): فحص واحد خارج الحلقة (**Dispatch Hoisting**) يوجّه الشريحة الكاملة إلى نواة **`AVX2`** (8 عناصر `i32` في الدورة على `x86_64`) أو نواة **`NEON`** (4 عناصر `i32` في الدورة على `aarch64`) أو مسار قياسي مطابق في حالات الفيضان (`wrapping_add`):

```rust
fn add_slices_i32_scalar(a: &[i32], b: &[i32], out: &mut [i32]) {
    let n = a.len().min(b.len()).min(out.len());
    for ((&x, &y), dst) in a[..n].iter().zip(&b[..n]).zip(&mut out[..n]) {
        *dst = x.wrapping_add(y);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn add_slices_i32_avx2(a: &[i32], b: &[i32], out: &mut [i32]) {
    use std::arch::x86_64::*;

    let (a_chunks, a_rem) = a.as_chunks::<8>();
    let (b_chunks, b_rem) = b.as_chunks::<8>();
    let (out_chunks, out_rem) = out.as_chunks_mut::<8>();

    for ((ac, bc), oc) in a_chunks.iter().zip(b_chunks).zip(out_chunks) {
        // SAFETY: `ac` و `bc` مصفوفتان صالحتان بحجم 32 بايت، و loadu لا يشترط محاذاة 32B.
        let va = unsafe { _mm256_loadu_si256(ac.as_ptr() as *const __m256i) };
        let vb = unsafe { _mm256_loadu_si256(bc.as_ptr() as *const __m256i) };
        // Rust 1.87+: تعليمات القيم آمنة داخل #[target_feature(enable = "avx2")]
        let sum = _mm256_add_epi32(va, vb);
        // SAFETY: `oc` صالح وحصري للكتابة بحجم 32 بايت، و storeu لا يشترط محاذاة 32B.
        unsafe { _mm256_storeu_si256(oc.as_mut_ptr() as *mut __m256i, sum) };
    }
    for ((&x, &y), dst) in a_rem.iter().zip(b_rem).zip(out_rem) {
        *dst = x.wrapping_add(y);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn add_slices_i32_neon(a: &[i32], b: &[i32], out: &mut [i32]) {
    use std::arch::aarch64::*;

    let (a_chunks, a_rem) = a.as_chunks::<4>();
    let (b_chunks, b_rem) = b.as_chunks::<4>();
    let (out_chunks, out_rem) = out.as_chunks_mut::<4>();

    for ((ac, bc), oc) in a_chunks.iter().zip(b_chunks).zip(out_chunks) {
        // SAFETY: `ac` و `bc` مصفوفتان صالحتان بطول `[i32; 4]` (16 بايت).
        let va = unsafe { vld1q_s32(ac.as_ptr()) };
        let vb = unsafe { vld1q_s32(bc.as_ptr()) };
        // Rust 1.87+: vaddq_s32 آمنة داخل #[target_feature(enable = "neon")]
        let sum = vaddq_s32(va, vb);
        // SAFETY: `oc` صالح وحصري للكتابة بطول `[i32; 4]` (16 بايت).
        unsafe { vst1q_s32(oc.as_mut_ptr(), sum) };
    }
    for ((&x, &y), dst) in a_rem.iter().zip(b_rem).zip(out_rem) {
        *dst = x.wrapping_add(y);
    }
}

fn add_slices_i32_simd(a: &[i32], b: &[i32], out: &mut [i32]) {
    let n = a.len().min(b.len()).min(out.len());
    let (a, b, out) = (&a[..n], &b[..n], &mut out[..n]);

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: تحقّقنا مرة واحدة وقت التشغيل أن المعالج يدعم AVX2 قبل دخول الحلقة.
            unsafe { add_slices_i32_avx2(a, b, out) };
            return;
        }
        add_slices_i32_scalar(a, b, out);
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: تعليمات NEON إلزامية دائمًا في معمارية AArch64.
        unsafe { add_slices_i32_neon(a, b, out) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        add_slices_i32_scalar(a, b, out);
    }
}

fn main() {
    let a = [i32::MAX, i32::MIN, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    let b = [1, -1, 10, 20, 30, 40, 50, 60, 70, 80, 90];
    let mut out_simd = [0i32; 11];
    let mut out_scalar = [0i32; 11];

    add_slices_i32_simd(&a[1..], &b[1..], &mut out_simd[1..]); // شريحة غير محاذية!
    add_slices_i32_scalar(&a[1..], &b[1..], &mut out_scalar[1..]);
    assert_eq!(out_simd, out_scalar);

    add_slices_i32_simd(&a, &b, &mut out_simd);
    add_slices_i32_scalar(&a, &b, &mut out_scalar);
    assert_eq!(out_simd, out_scalar);
    println!("hoisted_simd_ok={:?}", &out_simd[..4]);
}
```

> **تطبيق عملي قابل للتشغيل على Rust المستقر:** قارن بين Scalar و `as_chunks::<8>()` و `wide::f32x8` ونواة الشريحة مرفوعة الفحص **`add_slices_i32_simd`** (`AVX2` + `NEON` + `scalar`) في [`lib.rs`](../examples/level-08-performance/src/lib.rs) وقياسات [`simd_benchmarks.rs`](../examples/level-08-performance/benches/simd_benchmarks.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-08-performance
> cargo bench --manifest-path examples/Cargo.toml -p level-08-performance --bench simd_benchmarks
> ```
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق الضرب النقطي `dot_product_auto_simd` وجمع الشرائح الموجَّه وقت التشغيل `add_slices_i32_simd` (`AVX2`/`NEON`/المسار القياسي) في [`ex-08-perf-swar` (`simd.rs`)](../exercises/ex-08-perf-swar/src/simd.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-08-perf-swar`.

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

**لماذا يفشل؟** تنفيذ تعليمة `AVX2` على معالج لا يدعمها هو **سلوك غير معرّف (`UB` / `SIGILL`)**؛ لذا يفرض Rust `unsafe` لتُثبت التحقق أولًا بـ `is_x86_feature_detected!("avx2")` أو البناء بـ `-C target-cpu=native`.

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

- **رُخص الطاقة في Intel (`L0` / `L1` / `L2 Power Licenses`):** على أجيال Intel (مثل Skylake-SP و Ice Lake)، يُشغّل المعالج النواة في مستوى تردد **`L0`** للكود القياسي، ثم يخفض التردد إلى **`L1`** عند تنفيذ تعليمات `AVX2` الثقيلة (FMA/FP)، وإلى **`L2`** عند تنفيذ تعليمات `AVX-512` الثقيلة مع **عقوبة انتقال ساعة (`~10–20 µs`)** أثناء تغيير الجهد/التردد. إذا كانت خدمتك تُشغّل 5% فقط من وقتها بـ `AVX-512` و 95% بكود قياسي، فقد يؤدي هبوط التردد إلى **إبطاء الخدمة الكلي**!
- **معالجات AMD Zen 4 و Zen 5:** عالجت AMD هذه المشكلة معماريًا: **Zen 4** تنفّذ تعليمات `AVX-512` بضخّ مزدوج (`Double-Pumped`) عبر وحدات 256-بت فتتجنب هبوط التردد الحاد، بينما **Zen 5** توفّر مسار بيانات `512-bit` كامل العرض بلا عقوبة `L2` تقليدية. **القاعدة العملية:** قِس دائمًا على حمل الإنتاج المختلط (`Mixed Workload`) لا على Microbenchmark معزول وحده.
- **عقوبة الانتقال بين `AVX` و `SSE` (`AVX-SSE Transition Penalty`) و `_mm256_zeroupper()`:** على معالجات `x86_64`، خلط تعليمات `AVX`/`AVX2` (256-بت بترميز VEX) مع تعليمات `SSE` القديمة (128-بت غير VEX) عبر حدود الدوال أو FFI دون تصفير النصف العلوي لسجلات `ymm` بتعليمة **`vzeroupper`** (**`_mm256_zeroupper()`**) يفرض حفظًا واسترجاعًا مكلفًا لحالة السجلات (**~50–70+ دورة** على أجيال Intel مثل Haswell/Skylake). يُصدر LLVM تعليمة `vzeroupper` تلقائيًا عند خروج دوال `#[target_feature(enable = "avx2")]`، لكن عليك الانتباه لها عند كتابة تجميع مضمّن أو استدعاء مكتبات C/FFI مجمّعة بـ SSE قديم.
- **التبعية الزائفة (`False Dependency`) على `tzcnt`/`popcnt`:** على معماريات Intel الأقدم (**`Haswell`/`Skylake`**)، كانت تعليمات `popcnt` و `tzcnt` (`lzcnt`) تحمل **تبعية مخرج زائفة** على سجل الوجهة (`dst`) — أي ينتظر المعالج اكتمال الكتابة السابقة في `dst` رغم أن التعليمة تستبدله بالكامل! في حلقات الأقنعة البتّية الضيقة يُعطّل هذا التوازي ما لم تُكسر التبعية بـ `xor dst, dst` (وهو ما يُدرجه LLVM الحديث تلقائيًا عند استهداف تلك المعالجات، وتكشفه أداة `llvm-mca` فورًا).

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
  - **تحذير سلامة صارم لـ `memmap2` (`SIGBUS` و `UB`):** إنشاء `Mmap` في Rust يتطلب `unsafe` لسبب جوهري لا يستطيع المترجم منعه: إذا قامت **أي عملية خارجية بتعديل الملف المربوط أو تقليصه (`truncate`) على القرص أثناء القراءة**، فإن الوصول للشريحة يُطلق إشارة **`SIGBUS`** قاتلة (عند التقليص) أو ينتهك ضمان عدم تغيّر `&[u8]` في Rust فيُحدث **سلوكًا غير معرّف (`Undefined Behavior — UB`)**! لا تستخدم `memmap2` إلا على ملفات ثابتة غير قابلة للتعديل تحت سيطرتك الحصرية (أو بعد ختمها/نسخها).

### الأمن والتوقيت الثابت في SIMD: `vpshufb` مقابل `vpgather*` وثغرة `Downfall`

- **`vpshufb` (`_mm256_shuffle_epi8`) آمن زمنيًا داخل السجل:** يبحث `vpshufb` في جدول 16 بايت **مُحمّل بالكامل داخل سجل `ymm`** بزمن ثابت (`1` دورة) دون أي وصول للذاكرة أو الكاش؛ لذا يُعدّ مثاليًا لجدولة S-Box أو تصنيف البايتات في الشيفرات المقاومة لقنوات توقيت الكاش (`Constant-Time`).
- **`vpgather*` (`_mm256_i32gather_epi32`) غير ثابت الزمن وخطر أمنيًا:**
  - **تسريب الكاش وثغرة `Downfall` (`CVE-2022-40982`):** تجلب تعليمات Gather عناصر متفرقة من الذاكرة (`L1d`/الكاش) بناءً على فهارس داخل السجل، ما **يُسرّب الفهارس السرية عبر قنوات توقيت L1d** (انظر [8.1](01-memory-layout-and-cache-locality.md)). علاوةً على ذلك، كشفت ثغرة **`Downfall`** أن مخزن إعادة ترتيب البيانات الداخلي لتعليمات Gather على معالجات Intel المتأثرة يُسرّب بيانات سجلات المتجهات من سياقات أخرى عبر التنفيذ العابر (`Transient Execution`)، ما دفع Intel لإصدار ترقيع Microcode يُبطّئ `vpgather*` بشكل ملحوظ.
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
fn main() {
    let data = [1u32, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    let (chunks, remainder) = data.as_chunks::<4>();
    println!("chunks={}, remainder={remainder:?}", chunks.len());
}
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

- ابدأ دائمًا بكتابة كود آمن صديق لـ **Auto-Vectorization** (`as_chunks::<N>()` + مجمّعات متعددة) قبل اللجوء لـ `unsafe`.
- عند استخدام `std::arch` (`AVX2` / `NEON`)، **ارفع فحص الميزة مرة واحدة خارج الحلقة (`Dispatch Hoisting`)** لتفادي حاجز التضمين في `#[target_feature]`.
- التزم بقواعد **Rust 1.87+ و Edition 2024**: اترك تعليمات القيم (`_mm256_add_epi32` / `vaddq_s32`) آمنة داخل `#[target_feature]`، وغلّف `loadu`/`storeu` بكتل `unsafe` داخلية موثّقة بـ `// SAFETY:`.

**المصادر:** [*The Rust Performance Book (SIMD)*](https://nnethercote.github.io/perf-book/)، *Intel 64 and IA-32 Architectures Optimization Reference Manual*، *ARM Cortex-A Series Programmer's Guide for ARMv8-A*، توثيق [`core::arch` / `std::arch`](https://doc.rust-lang.org/core/arch/) و [`std::simd`](https://doc.rust-lang.org/std/simd/) | **السابق:** [8.3 التحسين الصفري التخصيص والمسارات الساخنة](03-zero-allocation-and-hot-paths.md) | **التالي:** [8.5 محلّلات SIMD والأقنعة البتّية والماسحات بلا تفرّع](05-simd-parsers-bitmasks-and-branchless-scanners.md) | **الدليل:** [دليل المستوى](./README.md)
