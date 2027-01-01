# 8.4 المعالجة المتجهية (`SIMD`): Auto-Vectorization و `std::simd` و `std::arch`

تعليمات **SIMD** (`Single Instruction, Multiple Data` — تعليمة واحدة على بيانات متعددة) تجعل المعالج يُجري نفس العملية على **4 أو 8 أو 16 عنصرًا في دورة ساعة واحدة** عبر سجلات تعليمات المتجهات العريضة (`SSE`/`AVX2`/`AVX-512` على `x86_64` و `NEON`/`SVE` على `aarch64`).

في Rust لديك ثلاث طبقات متدرّجة: **التحويل التلقائي الآمن (`Auto-Vectorization`)** عبر `as_chunks::<8>()`، ثم **SIMD المحمول (`std::simd` / `wide`)**، ثم **تعليمات العتاد المباشرة (`std::arch`)** عبر رفع فحص ميزة العتاد مرة واحدة خارج الحلقة (**Dispatch Hoisting**).

**خريطة الدرس:** نبدأ ببرنامج عملي قصير يجمع 10 أعداد بنمط `as_chunks::<8>()` ويطبع النتيجة، ثم نوضّح كيف يزيل `as_chunks::<N>()` فحوصات الحدود، ثم التجميع العمودي للأعداد العشرية في المثال العملي، فطبقة `std::simd`، ثم نواة `std::arch` الآمنة مع رموز القدرات وبدائيات `load`/`store` وتقليم الشرائح، ونختم بملحق التحصين الإنتاجي والمعمارية الدقيقة لـ SIMD.

## نظرة أولى عملية: جمع 8 عناصر دفعةً واحدة بنمط SIMD الآمن

**المشكلة:** الحلقات العادية تفحص حدود المصفوفة في كل عنصر واحد تلو الآخر، ما يعرقل تحويلها التلقائي إلى تعليمات متجهية (`SIMD`).

**التشبيه:** فكّر في `as_chunks::<8>()` كـ **تعبئة 8 طرود في صندوق قياسي واحد يتحرك على سير آلي سريع، ثم معالجة الطردين المتبقيين يدويًا في النهاية**: يحذف الطول الثابت فحوصات الحدود داخل الحلقة الساخنة، ويتوقف التشبيه عند الشرائح القصيرة جدًا حيث لا يغطي عائد SIMD كلفة التجهيز.

```rust
#![forbid(unsafe_code)]

fn main() {
    let lhs = [10i32, 20, 30, 40, 50, 60, 70, 80, 90, 100];
    let rhs = [1i32; 10];
    let mut out = [0i32; 10];
    let (lhs_chunks, lhs_tail) = lhs.as_chunks::<8>();
    let (rhs_chunks, rhs_tail) = rhs.as_chunks::<8>();
    let (out_chunks, out_tail) = out.as_chunks_mut::<8>();
    for ((left_block, right_block), dst_block) in
        lhs_chunks.iter().zip(rhs_chunks).zip(out_chunks)
    {
        for i in 0..8 {
            dst_block[i] = left_block[i] + right_block[i];
        }
    }
    for ((dst, &left_val), &right_val) in out_tail.iter_mut().zip(lhs_tail).zip(rhs_tail) {
        *dst = left_val + right_val;
    }
    println!("first4={:?}, tail={:?}", &out[..4], &out[8..]);
    // first4=[11, 21, 31, 41], tail=[91, 101]
}
```

يُثبت نوع الكتلة الثابت `&[[i32; 8]]` الناتج عن `as_chunks::<8>()` وجود 8 عناصر بالضبط في كل دورة، فيحذف محرّك التحسين (`LLVM`) فحوصات الحدود داخل الحلقة الساخنة ويولّد تعليمة جمع متجهية واحدة تحت `#![forbid(unsafe_code)]` قبل معالجة الذيل القصير (`91` و`101`). الآن نفهم السبب الدقيق وراء تفوّق `as_chunks::<N>()` ثم نضيف مجمّعات عمودية للأعداد العشرية.

## 1. كيف تجعل الكود صديقًا لـ `Auto-Vectorization`؟

**المشكلة:** لماذا يعجز محسّن LLVM غالبًا عن تحويل حلقة بسيطة إلى تعليمات متجهية تلقائيًا بسبب فحوصات الحدود وتبعية الفاصلة العائمة؟

**التشبيه:** فكّر في التحويل التلقائي كـ **قطار سريع يحتاج سكة مستقيمة بلا إشارات توقف**: التقطيع الثابت الطول يزيل فحوصات الحدود (الإشارات)، والمجمّعات الثمانية المستقلة تفتح 8 مسارات متوازية بدل مسار واحد؛ ويتوقف التشبيه عند الحلقات ذات التفرعات المعقّدة حيث ننتقل إلى `std::simd` أو `std::arch`.

### أ. التقطيع الثابت الطول `as_chunks::<N>()` وحذف فحوصات الحدود

تُعيد `chunks_exact(8)` شرائح ديناميكية الطول `&[f32]` قد تُعيق إثبات الطول في LLVM عند تعقّد الحلقة، بينما تُعيد **`as_chunks::<8>()`** زوجًا `(&[[f32; 8]], &[f32])` حيث يثبت النوع نفسه وجود `8` عناصر بالضبط في كل كتلة، فيحذف المترجم فحوصات الحدود (`Bounds Checks`) بالكامل ويفتح الباب أمام التحويل التلقائي.

**مهم جدًا — ماذا يولّد البناء الافتراضي على `x86_64`؟** أمر `cargo build --release` الافتراضي **لا يولّد تعليمات `AVX2` تلقائيًا**؛ بل يستهدف واجهة **`SSE2`** الأساسية (سجلات `xmm` بعرض 128-بت، أي 4 قيم `f32` في السجل) لضمان عمل الثنائي على كل معالج دون تعطّل `SIGILL`، بينما `NEON` بعرض 128-بت إلزامي افتراضيًا على `aarch64`.

وللحصول فعليًا على **`AVX2`** (سجلات `ymm` بعرض 256-بت، أي 8 قيم `f32` في تعليمة واحدة) لديك مساران واضحان:

| المسار | كيف تفعّله؟ | متى تختاره وما حدوده؟ |
| --- | --- | --- |
| **1. استهداف وقت الترجمة** | `RUSTFLAGS="-C target-cpu=native"` أو `-C target-feature=+avx2` | عند معرفة عتاد الخوادم مسبقًا (أسطول متجانس)؛ لكن الثنائي سيتعطل بـ `SIGILL` على أي معالج أقدم بلا `AVX2`. |
| **2. توجيه محمول وقت التشغيل** | `is_x86_feature_detected!("avx2")` + دالة `#[target_feature(enable = "avx2")]` تُستدعى داخل `unsafe` مع مسار احتياطي آمن (`SSE2`/قياسي) | للثنائيات القابلة للتوزيع على أي خادم `x86_64`: يفحص العتاد مرة واحدة خارج الحلقة ويعمل بأمان في كل مكان. |

### ب. التجميع العمودي (`acc[0..8]`) والفرق الدقيق بين `vmulps+vaddps` و `vfmadd231ps`

جمع الأعداد العشرية وفق معيار `IEEE-754` ليس تجميعيًا رياضيًا (`(a + b) + c != a + (b + c)` بسبب التقريب). لذلك يرفض المترجم إعادة ترتيب مجمّع وحيد `sum += x` إلى 8 مسارات متوازية. الحل هو تعريف مصفوفة **8 مجمّعات مستقلة `acc = [0.0f32; 8]`** تجمع عموديًا عبر 8 مسارات متوازية، ثم نجري اختزالًا أفقيًا واحدًا فقط بعد نهاية الحلقة:

```text
  التجميع العمودي عبر 8 مسارات f32 متوازية (سجلّا xmm 128-بت افتراضيًا في SSE2، أو سجل ymm 256-بت مع +avx2):
  lane:   [  0  |  1  |  2  |  3  |  4  |  5  |  6  |  7  ]
  ac  :   [ a0  | a1  | a2  | a3  | a4  | a5  | a6  | a7  ]
  bc  : * [ b0  | b1  | b2  | b3  | b4  | b5  | b6  | b7  ]
  acc : + [ c0  | c1  | c2  | c3  | c4  | c5  | c6  | c7  ]  ==> اختزال أفقي واحد فقط بعد الحلقة!
```

**تحقق التجميع الفعلي (`rustc 1.100.1 -C opt-level=3 --emit=asm`):** لا يدمج Rust العملية `acc[i] += x[i] * y[i]` في تعليمة `vfmadd231ps` حتى مع `-C target-feature=+avx2,+fma`، لأن معيار `IEEE-754` يميّز بين تقريبين منفصلين وتقريب واحد (`FMA`). لتوليد `vfmadd231ps` فعليًا تحتاج الجمع بين `x[i].mul_add(y[i], acc[i])` وعلم `+fma` معًا:

| التعبير في Rust | رايات الترجمة (`x86_64`) | التجميع المُولَّد فعليًا (`rustc 1.100.1`) |
| --- | --- | --- |
| `acc[i] += x[i] * y[i]` | افتراضي (`-C opt-level=3`) | `mulps` ثم `addps` (سجلات `xmm` بعرض 128-بت) |
| `acc[i] += x[i] * y[i]` | `-C target-feature=+avx2` أو `+avx2,+fma` | `vmulps` ثم `vaddps` (سجلات `ymm` بعرض 256-بت) |
| `acc[i] = x[i].mul_add(y[i], acc[i])` | `-C target-feature=+avx2,+fma` | **`vfmadd231ps`** (بتقريب واحد؛ بدون `+fma` يهبط لنداء `fmaf`!) |

الآن نجمع تقليم الشرائح و `as_chunks::<8>()` والمجمّعات الثمانية في مثال عملي لحساب الضرب النقطي (`Dot Product`).

## مثال عملي: كود صديق لـ Auto-Vectorization بـ `as_chunks::<8>()` و 8 مجمّعات

**المشكلة:** كيف نحسب الضرب النقطي (`Dot Product`) لشريحتين عشريتين `&[f32]` بأقصى سرعة SIMD دون كتابة سطر `unsafe` واحد ودون كسر دقة `IEEE-754`؟

**التشبيه:** تخيّل **8 صناديق محاسبة متوازية** بدل صندوق واحد: تضع كل 8 أزواج متجاورة في الصناديق الثمانية معًا (`acc[0..8]`) دون انتظار بعضها، ثم تجمع حصيلة الصناديق الثمانية مرةً واحدة فقط في النهاية؛ ويتوقف التشبيه عند اختلاف طول الشريحتين، لذا نُقلّمهما أولًا إلى `common_len = lhs.len().min(rhs.len())` حتى تتطابق الكتل والذيل.

```rust
#![forbid(unsafe_code)]

fn dot_product_auto_simd(lhs: &[f32], rhs: &[f32]) -> f32 {
    let common_len = lhs.len().min(rhs.len());
    let mut acc = [0.0f32; 8];
    let (lhs_chunks, lhs_tail) = lhs[..common_len].as_chunks::<8>();
    let (rhs_chunks, rhs_tail) = rhs[..common_len].as_chunks::<8>();
    for (left_block, right_block) in lhs_chunks.iter().zip(rhs_chunks) {
        for i in 0..8 {
            acc[i] += left_block[i] * right_block[i];
        }
    }
    let tail_sum: f32 = lhs_tail
        .iter()
        .zip(rhs_tail)
        .map(|(left_val, right_val)| left_val * right_val)
        .sum();
    acc.into_iter().sum::<f32>() + tail_sum
}

let dot = dot_product_auto_simd(&[1.0f32; 10], &[2.0f32; 10]);
println!("dot={dot}");
// dot=20
```

يضمن التقليم إلى `common_len = lhs.len().min(rhs.len())` تطابق الكتل والذيل، وتكسر المجمّعات الثمانية `acc = [0.0f32; 8]` التبعية المتسلسلة للفاصلة العائمة ليولّد `LLVM` تعليمات `mulps`/`addps` افتراضيًا أو `vmulps`/`vaddps` مع `+avx2` (ولـ `vfmadd231ps` استبدلها بـ `left_block[i].mul_add(right_block[i], acc[i])` مع `+avx2,+fma`) قبل اختزال أفقي واحد في النهاية.

## 2. الطبقة الثانية: `std::simd` المحمول

**المشكلة:** كيف نضمن توليد تعليمات متجهية على كلٍّ من `x86_64` و`aarch64` دون كتابة نوى `unsafe` منفصلة لكل معمارية؟

**التشبيه:** تعمل أنواع `std::simd` (أو حزمة `wide` على `stable`) كـ **مقبس كهربائي عالمي** تكتب فوقه المعادلة المتجهية مرة واحدة، ويتكفّل المترجم بترجمتها إلى تعليمات المتجهات المفعَّلة للهدف (`SSE2` افتراضيًا على `x86_64` أو `AVX2` عند تفعيله، و`NEON` على `aarch64`)؛ ويتوقف التشبيه عند التعليمات المتخصصة جدًا (مثل `PCLMULQDQ` أو `AES-NI`) التي لا تزال تتطلب الطبقة الثالثة `std::arch`.

عندما يعجز التحويل التلقائي وتريد تجنّب تكرار كود `x86_64` و`aarch64` يدويًا، توفّر **`std::simd`** (على `nightly`، أو حزمة **`wide`** على `stable`) متجهات محمولة مثل `f32x8` بكود آمن 100%.

تُقسَّم `f32x8` افتراضيًا على `x86_64` إلى سجلَّي `SSE2` (`128-bit`)، ولا تندمج في سجل `AVX2` واحد (`256-bit`) إلا مع `-C target-cpu=native`/`-C target-feature=+avx2` أو داخل دالة `#[target_feature(enable = "avx2")]`:

```rust
// [ليلي: std::simd يتطلب #![feature(portable_simd)] على nightly أو حزمة wide على stable]
#![feature(portable_simd)]
use std::simd::f32x8;

fn add_lanes(lhs: [f32; 8], rhs: [f32; 8]) -> [f32; 8] {
    (f32x8::from_array(lhs) + f32x8::from_array(rhs)).to_array()
}
```

يُترجَم جمع `f32x8` بلا أي `unsafe` إلى سجلَّي `xmm` بـ `SSE2` افتراضيًا على `x86_64` (`addps` × 2)، أو إلى سجل `ymm` واحد (`vaddps`) عند تفعيل `AVX2`، ثم يُعيد `to_array()` مصفوفة قياسية دون تغيير الشيفرة لكل معمارية.

## 3. الطبقة الثالثة: `std::arch` بـ `#[target_feature]` الآمن ورموز القدرات

قبل كتابة نواة `AVX2` و `NEON` المباشرة، تحكم ثلاث قواعد لغوية ومعمارية سلامة الكود المتجهي في Rust 2024:

| المفهوم / الصياغة | الضمان أو السلوك الدقيق | أين يقع الفخّ أو السلوك غير المعرَّف (`UB`)؟ |
| --- | --- | --- |
| **التحميل والتخزين غير المحاذي (`loadu` / `storeu`)** | `_mm256_loadu_si256` و `_mm256_storeu_si256` يقرآن ويكتبان بأمان دون اشتراط محاذاة 32 بايت. | تمرير مؤشر غير محاذٍ إلى `_mm256_load_si256` (`vmovdqa`) أو `&*ptr` يسبّب `UB` أو **خطأ تجزئة (`SIGSEGV`)**. |
| **`#[target_feature]` + رفع الفحص (`Dispatch Hoisting`)** | يمنع LLVM تضمين الدالة داخل مستدعٍ عام حتى لا تُنفَّذ `AVX2` قبل فحص العتاد. | استدعاؤها لكل متجه منفرد يدفع ثمن نداء دالة؛ ارفع الفحص مرة واحدة خارج الحلقة للشريحة كلها. |
| **Rust 2024 (`target_feature_11`) + عزل `simd_ops`** | تُكتَب نوى `#[target_feature]` بوصفها **`fn` آمنة**، وتربط `simd_ops` كل نواة بواجهة تغليف آمنة تقبل رمز القدرة المطابق فقط (`Avx2Token` / `NeonToken`) دون أي مؤشر `unsafe fn`، فتعمل الوحدات المستدعية تحت **`#[forbid(unsafe_code)]`**. | أي دالة آمنة تقبل مؤشر `unsafe fn` عشوائيًا تكسر عزل `#[forbid(unsafe_code)]`؛ واستدعاء `#[target_feature]` بلا فحص يظل `E0133`. |

يوضّح المخطط التالي كيف يرفع نمط **Dispatch Hoisting** فحص قدرات المعالج مرةً واحدة خارج الحلقة، فيوجّه الشريحة كلها نحو نواة `AVX2` أو `NEON` أو المسار القياسي الاحتياطي:

```text
  add_slices_i32_simd(a, b, out)  [فحص واحد خارج الحلقة — صفر تكلفة لكل متجه]
         |
         +--> [x86_64 && is_x86_feature_detected!("avx2")]
         |       ==> add_slices_i32_avx2()  : 8x i32 (256-bit ymm) عبر load/add/store + ذيل قياسي
         |
         +--> [aarch64 (NEON إلزامي)]
         |       ==> add_slices_i32_neon()  : 4x i32 (128-bit v0..v31) عبر vld1q/vaddq/vst1q + ذيل قياسي
         |
         +--> [مسار احتياطي آمن]
                 ==> add_slices_i32_scalar(): wrapping_add قياسي مطابق في حالات الفيضان
```

### أ. رمز القدرة `Avx2Token` وواجهة تغليف النواة المربوطة بالميزة لعزل `unsafe` تحت `#[forbid(unsafe_code)]`

**المشكلة:** كيف نعزل استدعاء نواة `AVX2` داخل `simd_ops` لتعمل الوحدات المستدعية بـ **`#[forbid(unsafe_code)]`** دون فتح ثغرة تمرير مؤشّر `unsafe fn` عشوائي؟

**التشبيه:** **`#[target_feature(enable = "avx2")]`** تعلن في Rust 2024 أن النواة آمنة *داخل* معالج يدعم `AVX2`، و **`Avx2Token(())`** رمز صفري الحجم (`ZST` — `0` بايت) لا يُصدَر إلا عبر `summon()`. بدل بوابة عامة تقبل أي مؤشر `unsafe fn`، تُنشئ `simd_ops` **واجهة تغليف مربوطة بنواة واحدة بالاسم** (`define_avx2_kernel!`) تشبه **مفتاح قفل مخصّص لباب واحد**؛ ويتوقف التشبيه عند وجوب مراجعة تطابق سمة النواة مع الماكرو المولِّد.

```rust,lib
#[cfg(target_arch = "x86_64")]
pub mod avx2_guard {
    pub struct Avx2Token(());

    pub fn summon() -> Option<Avx2Token> {
        std::arch::is_x86_feature_detected!("avx2").then_some(Avx2Token(()))
    }

    #[target_feature(enable = "avx2")]
    fn sum4_inner(_token: Avx2Token, values: [i32; 4]) -> i32 {
        values.into_iter().sum()
    }

    #[inline(always)]
    pub fn sum4(token: Avx2Token, values: [i32; 4]) -> i32 {
        // SAFETY: `token: Avx2Token` يثبت دعم `avx2` وواجهة التغليف مربوطة بـ `sum4_inner`.
        unsafe { sum4_inner(token, values) }
    }
}
```

يمنع الحقل الخاص `()` في `Avx2Token(())` إنشاء الرمز إلا عبر `summon()` بعد فحص العتاد، ولا تقبل `sum4` أي مؤشر `unsafe fn` عشوائي بل تربط نفسها بـ `sum4_inner` مباشرةً بصفر عبء (`#[inline(always)]`).

في الإنتاج، تربط ماكروز `define_avx2_kernel!` و`define_avx2_pclmul_kernel!` و`define_neon_kernel!` و`define_neon_pmull_kernel!` في [`simd_ops.rs`](../examples/level-08-performance/src/simd_ops.rs) كل نواة بمغلّفها داخل [`simd_ops_kernels.rs`](../examples/level-08-performance/src/simd_ops_kernels.rs)، فتعمل وحدات `gigatoken` و`scanner` و`simdxml` و`utf8` تحت `#[forbid(unsafe_code)]` في [`lib.rs`](../examples/level-08-performance/src/lib.rs).

### ب. رفع الفحص (`Dispatch Hoisting`) وتقليم الشرائح قبل `as_chunks::<8>()`

**المشكلة:** لماذا يسقط الذيل بصمت عند اختلاف أطوال الشرائح أمام `as_chunks::<8>()`، وكيف نتجنب دفع كلفة فحص العتاد داخل كل دورة؟

**التشبيه:** رفع الفحص يشبه **بوابة تفتيش واحدة عند مدخل القاعة** تفحص دعم `AVX2` مرة واحدة للشريحة كلها بدل فحصه لكل 8 عناصر.

أما تقليم الشرائح إلى `common_len = lhs.len().min(rhs.len()).min(out.len())` فيشبه **قصّ ثلاثة أشرطة إلى أقصر طول مشترك** قبل التقطيع؛ فلو كانت `lhs.len() == 10` و`rhs.len() == 16` بلا تقليم، لكان ذيل `rhs` فارغًا وأُسقط العنصران الأخيران من `lhs` بصمت، ويتوقف التشبيه عند مسار `aarch64` حيث `NEON` إلزامي.

```rust
fn add_scalar(lhs: &[i32], rhs: &[i32], out: &mut [i32]) {
    for ((&left_val, &right_val), dst) in lhs.iter().zip(rhs).zip(out) {
        *dst = left_val.wrapping_add(right_val);
    }
}

fn add_slices_hoisted(lhs: &[i32], rhs: &[i32], out: &mut [i32]) {
    let common_len = lhs.len().min(rhs.len()).min(out.len());
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        // بوابة نواة AVX2 الكاملة في الملحق
        return add_scalar(&lhs[..common_len], &rhs[..common_len], &mut out[..common_len]);
    }
    add_scalar(&lhs[..common_len], &rhs[..common_len], &mut out[..common_len]);
}

let mut out = [-1i32; 5];
add_slices_hoisted(&[i32::MAX, 1, 2], &[1, 10, 20, 30], &mut out);
println!("trimmed={:?}, untouched={:?}", &out[..3], &out[3..]);
// trimmed=[-2147483648, 11, 22], untouched=[-1, -1]
```

يُوحّد التقليم `common_len = lhs.len().min(rhs.len()).min(out.len())` أطوال الشرائح الثلاث قبل أي تقطيع فلا يُسقط الذيل ولا يُمسّ ما بعد `common_len`، بينما يرفع `is_x86_feature_detected!("avx2")` فحص العتاد مرةً واحدة خارج الحلقة مع تطابق `wrapping_add` عند الفيضان (`i32::MAX + 1`).

*(النواة الكاملة بـ `Avx2Token` في الملحق، وتوأم `aarch64` في [`simd_ops.rs`](../examples/level-08-performance/src/simd_ops.rs) و[`lib.rs`](../examples/level-08-performance/src/lib.rs)).*

> **تطبيق عملي قابل للتشغيل:** قارن بين التنفيذ القياسي المفرد (Scalar) و `as_chunks::<8>()` و `wide::f32x8` ونواة `add_slices_i32_simd` (مع بدائيات التحميل والتخزين الآمنة ورموز القدرات في [`simd_ops.rs`](../examples/level-08-performance/src/simd_ops.rs)) في [`lib.rs`](../examples/level-08-performance/src/lib.rs) وقياسات [`simd_benchmarks.rs`](../examples/level-08-performance/benches/simd_benchmarks.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-08-performance
> cargo bench --manifest-path examples/Cargo.toml -p level-08-performance --bench simd_benchmarks
> ```

- **مختبر بداية عملي (`Starter Lab`):** طبّق `squared_l2_distance_auto_simd` و `max_slices_i32_simd` (`AVX2`/`NEON`/المسار القياسي) في [`ex-08-perf-swar` (`simd.rs`)](../exercises/ex-08-perf-swar/src/simd.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-08-perf-swar`.

### خطأ قريب (Near-Miss)

بما أن Rust 2024 تسمح بتعريف دالة `#[target_feature]` بوصفها `fn` آمنة دون كلمة `unsafe`، قد يتصور المبرمج إمكانية استدعائها مباشرةً من أي دالة عادية دون فحص العتاد:

```rust
// ❌ استدعاء دالة #[target_feature] الآمنة من مستدعٍ عادي دون كتلة unsafe (قد تسبب SIGILL!)
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn fast_op() {
}

#[cfg(target_arch = "x86_64")]
fast_op(); // خطأ ترجمة E0133: call to function `fast_op` with `#[target_feature]` is unsafe
```

**لماذا يفشل رغم أنها `fn` آمنة؟** تعلن `#[target_feature]` أن الدالة آمنة *داخل* بيئة `AVX2`، لكن تنفيذها على معالج أقدم هو **سلوك غير معرّف (`UB` / `SIGILL`)**؛ لذا يظل استدعاؤها من مستدعٍ عادي يتطلب `unsafe` بعد فحص العتاد (أو تمرير رمز قدرة `Avx2Token` يفرض الفحص في نظام الأنواع).

---

## مقارنة طبقات SIMD الثلاث في Rust

يلخّص الجدول التالي الفوارق العملية بين طبقات المعالجة المتجهية الثلاث من حيث الأمان وقابلية النقل وموضع اختيار كل طبقة:

| الطبقة | الأمان (`safe` vs `unsafe`) | قابلية النقل (`Portability`) | متى تختارها؟ |
| --- | --- | --- | --- |
| **1. Auto-Vectorization** (`as_chunks::<N>()`, `zip`, مجمّعات متعددة) | آمنة 100% (`Safe Rust`) | تعمل على كل المعماريات | **الخيار الأول دائمًا** — تحقّق من التجميع بـ `cargo-show-asm` |
| **2. Portable SIMD** (`std::simd` / حزمة `wide`) | آمنة 100% (`Safe Rust`) | محمولة عبر `x86_64` و `aarch64` | عندما يفشل التحويل التلقائي وتريد كودًا متجهيًا واضحًا ومضمونًا |
| **3. Platform Intrinsics** (`std::arch::*` + Dispatch Hoisting) | تتطلب `unsafe` وفحص ميزة العتاد | خاصة بكل معمارية (`x86_64` / `aarch64`) | خوارزميات التشفير/الضغط/المحلّلات القصوى (`AVX2`, `AVX-512`, `NEON`, الضرب متعدد الحدود `PMULL`, `AES-NI`) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما الذي يُفسِد Auto-Vectorization في LLVM؟**
  1. التفرعات المعقدة أو إمكانية `panic!` (مثل الفهرسة العشوائية `a[i]` داخل حلقة دون `as_chunks::<N>()` أو `zip`).
  2. تبعية البيانات المتسلسلة في الفاصلة العائمة (`f32` ليس تجميعيًا رياضيًا بدقة `IEEE-754`، لذا كسرناها بـ 8 مجمّعات `acc[0..8]`).
  3. تداخل المؤشرات (`Aliasing`) في C/C++ — وهنا تتفوق Rust لأن `&mut [T]` تضمن لـ LLVM عدم التداخل (`noalias`) مجانًا.
- **ميزات `aarch64` الأساسية مقابل الاختيارية:** على خوادم `aarch64` (`ARM64` Linux) تُعدّ تعليمات **`neon`** أساسية ومضمونة دائمًا عبر `std::arch::aarch64`؛ أما الميزات الاختيارية (مثل `dotprod` أو `sve` أو `aes`/`sha2`) فتُفحص وقت التشغيل عبر **`std::arch::is_aarch64_feature_detected!`** مع رفع الفحص خارج الحلقة تمامًا كـ `x86_64`.
- **ثوابت المحاذاة والسلامة (`Alignment & Safety Invariants`):** استخدام `_mm256_load_si256` (المحاذي) على مؤشر غير محاذٍ لـ **32 بايت** يسبّب `UB` أو عطلًا فوريًا! استخدم `loadu`/`storeu` داخل بدائيات معزولة (بلا أي عقوبة أداء على معالجات `x86_64` الحديثة عندما تكون البيانات داخل نفس سطر الذاكرة المخبأة) ما لم تضمن المحاذاة صراحةً بـ `#[repr(align(32))]`.

## خطأ شائع

> **الخطأ:** كتابة `for i in 0..a.len() { sum += a[i]; }` على `f32` والافتراض أن LLVM سيُحوّلها تلقائيًا إلى SIMD.
> **التصحيح:** لأن جمع `f32` ليس تجميعيًا بدقة `IEEE-754` (`(a+b)+c != a+(b+c)`), يرفض LLVM إعادة ترتيب الجمع إلى SIMD ما لم تفصل المجمّعات يدويًا (مثل `[0.0f32; 8]` مع `as_chunks::<8>()`).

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

اكتب دالة `xor_slices_fast(dst: &mut [u8], mask: &[u8])` تجري عملية `dst[i] ^= mask[i]` باستخدام **`as_chunks_mut::<16>()`** و **`as_chunks::<16>()`** مع تقليم الشرائح إلى الطول المشترك ومعالجة الذيل، وتحقّق منها على مصفوفة طولها 19 بايت.

<details>
<summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]

fn xor_slices_fast(dst: &mut [u8], mask: &[u8]) {
    let common_len = dst.len().min(mask.len());
    let (dst_chunks, dst_tail) = dst[..common_len].as_chunks_mut::<16>();
    let (mask_chunks, mask_tail) = mask[..common_len].as_chunks::<16>();
    for (dst_block, mask_block) in dst_chunks.iter_mut().zip(mask_chunks) {
        for i in 0..16 {
            dst_block[i] ^= mask_block[i];
        }
    }
    for (dst_byte, mask_byte) in dst_tail.iter_mut().zip(mask_tail) {
        *dst_byte ^= *mask_byte;
    }
}

let mut buf = [0xAAu8; 19];
xor_slices_fast(&mut buf, &[0xFFu8; 19]);
assert_eq!(buf, [0x55u8; 19]);
```

يزيل التقطيع الثابت `as_chunks::<16>()` بعد التقليم إلى `common_len` فحوصات الحدود داخل الحلقة ليولّد المحسّن تعليمات `SIMD` بعرض 16 بايت، بينما تعالج الحلقة الثانية البايتات الثلاثة المتبقية في الذيل فتُقلب جميع البايتات التسعة عشر (`19` بايتًا) إلى `0x55`.

</details>

## ملحق التحصين الإنتاجي: النواة الكاملة بـ `Avx2Token`، المعمارية الدقيقة، و`CMOV`

بعد إتقان كتابة نوى SIMD الآمنة والمرفوعة الفحص، يجمع هذا الملحق النواة الكاملة بـ `Avx2Token` وتفاصيل المعمارية الدقيقة وحزم الإنتاج والتحصين الأمني ضد قنوات التوقيت الجانبية.

### 0. النواة الإنتاجية الكاملة بـ `Avx2Token` ومغلّفات النوى المربوطة بالميزة

نبدأ بعزل `Avx2Token` وبدائيتَي التحميل والتخزين غير المحاذي ومغلّفات `simd_ops::kernels` المولَّدة بماكرو `define_avx2_kernel!` داخل وحدة واحدة (التنفيذ المرجعي الكامل في [`simd_ops.rs`](../examples/level-08-performance/src/simd_ops.rs) و [`lib.rs`](../examples/level-08-performance/src/lib.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-08-performance`):

```rust
#[cfg(target_arch = "x86_64")]
mod io {
    use std::arch::x86_64::{__m256i, _mm256_loadu_si256};
    pub struct Avx2Token(());
    pub fn summon() -> Option<Avx2Token> {
        std::arch::is_x86_feature_detected!("avx2").then_some(Avx2Token(()))
    }
    #[target_feature(enable = "avx2")]
    pub fn load(src: &[i32; 8]) -> __m256i {
        // SAFETY: `src` مصفوفة صالحة (32B) و`loadu` لا يشترط محاذاة 32B.
        unsafe { _mm256_loadu_si256(src.as_ptr().cast()) }
    }
}
#[cfg(target_arch = "x86_64")]
let _ = (io::summon(), io::load as unsafe fn(&[i32; 8]) -> _);
```

تُصدر `io::summon()` الرمز `Avx2Token` مرةً واحدة قبل دخول الحلقة، وتحصر وحدة `io` كتلة `unsafe` داخل `load` وحدها (بينما يضيف التنفيذ المرجعي في `simd_ops.rs` بدائية التخزين ومغلّفات `simd_ops::kernels` المربوطة برمز القدرة دون أي بوابة `unsafe fn`).

ثم تعمل وحدة النواة بالكامل تحت `#[forbid(unsafe_code)]` فتقطع الشرائح بـ `as_chunks::<8>()` وتجمع الذيل بـ `wrapping_add`:

```rust
#![forbid(unsafe_code)]

fn add_chunks8(lhs: &[i32], rhs: &[i32], out: &mut [i32]) {
    let common_len = lhs.len().min(rhs.len()).min(out.len());
    let (lhs_chunks, lhs_tail) = lhs[..common_len].as_chunks::<8>();
    let (rhs_chunks, rhs_tail) = rhs[..common_len].as_chunks::<8>();
    let (out_chunks, out_tail) = out[..common_len].as_chunks_mut::<8>();
    for ((left_block, right_block), dst_block) in
        lhs_chunks.iter().zip(rhs_chunks).zip(out_chunks)
    {
        for i in 0..8 {
            dst_block[i] = left_block[i].wrapping_add(right_block[i]);
        }
    }
    for ((&left_val, &right_val), dst) in lhs_tail.iter().zip(rhs_tail).zip(out_tail) {
        *dst = left_val.wrapping_add(right_val);
    }
}

let mut out = [-1i32; 16];
add_chunks8(&[1; 10], &[2; 16], &mut out);
assert_eq!(&out[..10], &[3; 10][..]);
assert_eq!(&out[10..], &[-1; 6][..]);
```

تعمل `add_chunks8` بالكامل تحت `#![forbid(unsafe_code)]` فتحدّث أول `10` عناصر فقط دون المساس بما بعد `common_len`، وفي النسخة المتجهة يُستبدل جسم الحلقة الداخلية بعمليات `AVX2` كما في [`simd_ops.rs`](../examples/level-08-performance/src/simd_ops.rs).

### 1. مقارنة معمارية شاملة: `AVX2` مقابل `AVX-512` مقابل `NEON` مقابل `SVE/SVE2`

يقارن الجدول التالي امتدادات المتجهات المتقدمة على `x86_64` (**AVX2** و**AVX-512** — *Advanced Vector Extensions*) بامتدادات معمارية `aarch64` (**NEON** وامتدادات المتجهات القابلة للتوسع **SVE / SVE2** — *Scalable Vector Extension*):

| البُعد المعماري | `x86_64` **AVX2** | `x86_64` **AVX-512** | `aarch64` **NEON** | `aarch64` **SVE / SVE2** |
| --- | --- | --- | --- | --- |
| **عرض وعدد السجلات** | `16` سجلًا × **256-بت** (`ymm0..15`) | `32` سجلًا × **512-بت** (`zmm0..31`) | `32` سجلًا × **128-بت** (`v0..v31`) | `32` سجلًا × **طول متغيّر (`VLA` — Vector Length Agnostic)** (`128..=2048`-بت، `z0..z31`) |
| **الأقنعة والشرطية (`Predication`)** | أقنعة متجهية كاملة (`0xFF`/`0x00`) | **8 سجلات أقنعة مخصّصة `k0..k7`** (64 بتًا للبايتات) | أقنعة متجهية عبر `vbslq_*` | **16 سجل شرطية `p0..p15`** تلغي ذيول الحلقات (`whilelt`) |
| **الخلط والضغط (`Shuffle`/`Compress`)** | `vpshufb` مقسوم على **مسارَي 128-بت منفصلين** (لا يعبر الحد 16B) | خلط كامل عبر 512-بت (`vpermb`) وضغط فوري **`vpcompressb`** | `vqtbl1q_u8` (16B) / `vqtbl4q_u8` (64B) | `tbl` / `compact` عبر كامل عرض السجل |
| **استخراج قناع بتّي (`movemask`)** | تعليمة واحدة: `_mm256_movemask_epi8` (32 بتًا) | مباشر إلى سجل `k` عبر `_mm512_cmp*_mask` (64 بتًا) | لا توجد `movemask` مباشرة (`vandq` + `vpaddq` × 3) | عمليات عدّ وأقنعة على `p0..p15` (`cntp`, `brkb`) |
| **الضرب بلا حمل (`GF(2)`)** | `PCLMULQDQ` (`_mm_clmulepi64_si128`) | `VPCLMULQDQ` (متجهي على `ymm`/`zmm`) | `PMULL` (`vmull_p64` مع `neon,aes`) | `pmullb`/`pmullt` في SVE2 |

### 2. خنق التردد التوربيني (`Turbo License Throttling`) وفخاخ المعمارية الدقيقة

- **رُخص الطاقة في Intel (`L0` / `L1` / `L2`):** على Skylake-SP و Ice Lake، يخفض المعالج التردد من `L0` إلى `L1` مع `AVX2` الثقيلة وإلى `L2` مع `AVX-512` مع عقوبة انتقال `~10–20 µs`. إن شغّلت الخدمة 5% فقط بـ `AVX-512` قد يُبطّئ هبوط التردد أداءها الكلي!
- **معالجات AMD Zen 4 و Zen 5:** تنفّذ **Zen 4** تعليمات `AVX-512` بضخّ مزدوج (`Double-Pumped`) عبر وحدات 256-بت فتتجنب هبوط التردد الحاد، بينما توفّر **Zen 5** مسار بيانات `512-bit` كامل العرض بلا عقوبة `L2` تقليدية. قِس دائمًا على حمل الإنتاج المختلط (`Mixed Workload`).
- **عقوبة الانتقال `AVX-SSE` و `_mm256_zeroupper()`:** خلط تعليمات `AVX2` (ترميز `VEX` بعرض 256-بت) مع `SSE` القديمة دون تصفير النصف العلوي بـ `vzeroupper` يفرض عقوبة **~50–70+ دورة** على Haswell/Skylake. يُصدر LLVM تعليمة `vzeroupper` تلقائيًا عند خروج دوال `avx2`، فانتبه لها عند استدعاء **واجهة دوال أجنبية (`FFI`)** مجمّعة بـ SSE قديم.
- **التبعية الزائفة (`False Dependency`) على `tzcnt`/`popcnt`:** على Haswell/Skylake حملت `popcnt` و `tzcnt` تبعية مخرج زائفة على سجل الوجهة `dst` تعيق التوازي ما لم تُكسر بـ `xor dst, dst` (يُدرجها LLVM الحديث تلقائيًا وتكشفها `llvm-mca`).

### 3. البرمجة بلا تفرّع (`Branchless`): متى ينتصر `CMOV` ومتى يُبطّئ الكود؟

استبدال فرع `if/else` بتعليمة نقل شرطي **`CMOV`** أو جدول بحث (`LUT`) ليس تسريعًا مطلقًا؛ الحكم يعتمد على قابلية التنبؤ بالفرع:

| الحالة | السلوك داخل خط الأنابيب | الفائز الأسرع |
| --- | --- | --- |
| **فرع غير متوقَّع (~50/50، مثل بيانات عشوائية أو بحث ثنائي)** | يُخطئ المتنبّئ في نصف المرات ويمسح خط الأنابيب (**~15–20 دورة** `Bad Speculation`) | **`CMOV` / قناع بتّي / `LUT`** (كمون ثابت ~1–2 دورة بلا أي مسح لخط الأنابيب) |
| **فرع شديد القابلية للتنبؤ (>95%، مثل فحص خطأ نادر أو بيانات مفروزة)** | يتنبأ المعالج بالمسار الصحيح ويبدأ **التنفيذ التخميني (`Speculative Execution`)** للدورات التالية بتكلفة تقارب **0 دورة** | **الفرع العادي (`if`)** — بينما **`CMOV` يُبطّئ الكود فعليًا!** |

- **حُجّة لينوس تورفالدز (`Linus Torvalds`) ضد الإفراط في `CMOV`:** تحوّل `CMOV` «تبعية تحكم» (يمكن تخمينها وتجاوزها) إلى **«سلسلة تبعية بيانات حقيقية» (`Data Dependency Chain`)** تُجبر المعالج على حساب كلا الطرفَين والانتظار حتى يكتمل الشرط والقيَم معًا قبل إصدار التعليمات اللاحقة.

### 4. التعددية الإنتاجية (`multiversion` / `pulp`) وحزم الميدان (`memchr` / `aho-corasick` / `memmap2`)

- **`multiversion`:** ماكرو إجرائي (`#[multiversion(targets("x86_64+avx2+fma", "x86_64+sse4.2", "aarch64+neon"))]`) يولّد تلقائيًا نسخًا متعددة من نفس الدالة الآمنة ويحقن رفع فحص الميزة مرة واحدة.
- **`pulp`:** تجريد آمن صفري العبء لاختيار المعمارية (`pulp::Arch::new()`) يمرّر رمز إثبات للعتاد (`Simd` trait) داخل دالة مغلقة مُضمَّنة (`dispatch`)؛ معتمد في مكتبات الجبر الخطي عالية الأداء مثل `faer`.
- **`memchr` و `aho-corasick`:** بحث بايتات وسلاسل فرعية ومتعدد الأنماط (خوارزمية **Teddy** فوق `vpshufb` / `vqtbl1q_u8`) مكتوبة ومُختبرة يدويًا عبر جميع المعماريات وآمنة تمامًا.
- **`memmap2` وتحذير إشارة خطأ الناقل (`SIGBUS`) و`UB`:** ربط الملفات الضخمة مباشرةً عبر `mmap` يتطلب `unsafe` لأن تعديل الملف أو تقليصه (`truncate`) من عملية خارجية أثناء القراءة يُطلق **`SIGBUS`** أو ينتهك ثبات `&[u8]` فيُحدث **`UB`**؛ استخدمه فقط على ملفات ثابتة تحت سيطرتك الحصرية.

### 5. الأمن والتوقيت الثابت في SIMD: `vpshufb` مقابل `vpgather*` وثغرة `Downfall`

- **`vpshufb` (`_mm256_shuffle_epi8`) آمن زمنيًا داخل السجل:** يبحث `vpshufb` في جدول 16 بايت مُحمّل بالكامل داخل سجل `ymm` بزمن ثابت (`1` دورة) دون أي وصول للذاكرة أو الذاكرة المخبأة؛ مثالي لجدولة S-Box أو تصنيف البايتات في الشيفرات المقاومة لقنوات توقيت الذاكرة المخبأة (`Constant-Time`).
- **`vpgather*` (`_mm256_i32gather_epi32`) غير ثابت الزمن وخطر أمنيًا:** تجلب تعليمات التجميع المبعثر (`Gather`) عناصر متفرقة من `L1d` فتُسرّب الفهارس السرية عبر قنوات التوقيت (انظر [8.1](01-memory-layout-and-cache-locality.md))، كما كشفت ثغرة **`Downfall`** (معرّف الثغرات الشائعة **`CVE-2022-40982`**) تسريب سجلات المتجهات عبر التنفيذ العابر ما أدى لترقيع الشيفرة الدقيقة للمعالج (`Microcode`) يُبطّئ `vpgather*`. تجنّبها تمامًا مع أي بيانات حساسة.

### 6. خريطة وحدات النوى المتجهية وشريط الإزاحات في `level-08-performance`

لفصل عتاد كل معمارية عن منطق التحليل المحمي بـ `#[forbid(unsafe_code)]`، توزّع حزمة المستوى 8 النوى المتجهية وهياكل الشريط على الوحدات التالية:

- **رموز عتاد `ARM64 NEON/PMULL` وشريط الإزاحات:** يعزل [`examples/level-08-performance/src/simd_ops_aarch64.rs`](../examples/level-08-performance/src/simd_ops_aarch64.rs) رموز إثبات العتاد `NeonToken` و`NeonPmullToken` ودالة الضرب بلا حمل `prefix_xor_u64` و`load_u8x64`، بينما يوفّر [`examples/level-08-performance/src/span_tape.rs`](../examples/level-08-performance/src/span_tape.rs) شريط الإزاحات المسطّح الخالي من مدد الصلاحية (`SpanEntry` و`SpanTape` و`SpanSink`).
- **أنوية المرحلة 1 لماسح JSON:** تضم [`examples/level-08-performance/src/scanner/kernels.rs`](../examples/level-08-performance/src/scanner/kernels.rs) أنوية مسح JSON المحمولة وأنوية `AVX2/PCLMULQDQ` و`NEON/PMULL`.
- **أنواع وأنوية ماسح XML:** يفصل الماسح أنواعه وأخطاءه في [`examples/level-08-performance/src/simdxml/types.rs`](../examples/level-08-performance/src/simdxml/types.rs) (`XmlScanError` و`XmlTokenKind` و`XmlToken` و`XmlSpanTape`) وأنويته المتجهية في [`examples/level-08-performance/src/simdxml/kernels.rs`](../examples/level-08-performance/src/simdxml/kernels.rs).

---

- ابدأ دائمًا بكتابة كود آمن صديق لـ **Auto-Vectorization** (`as_chunks::<N>()` + مجمّعات متعددة) قبل اللجوء لـ `unsafe`.
- عند استخدام `std::arch` (`AVX2` / `NEON`)، **ارفع فحص الميزة مرة واحدة خارج الحلقة (`Dispatch Hoisting`)** وقلّم الشرائح الثلاث إلى `min` قبل `as_chunks::<N>()` حتى لا تُسقط عناصر الذيل بصمت.
- التزم بقواعد **Rust 2024 (`target_feature_11`)**: اكتب نوى `#[target_feature]` كدوال **`fn` آمنة**، واعزل `load`/`store` ومغلّفات النوى المربوطة بالرموز (`define_avx2_kernel!` و `simd_ops::kernels`) داخل `simd_ops.rs` دون قبول أي مؤشر `unsafe fn`، لتعمل الوحدات المستدعية (`gigatoken`، `scanner`، `simdxml`، `utf8`) تحت **`#[forbid(unsafe_code)]`**.

**المصادر:** [*The Rust Performance Book (SIMD)*](https://nnethercote.github.io/perf-book/)، [*Intel 64 and IA-32 Architectures Optimization Reference Manual*](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html)، [*ARM Cortex-A Series Programmer's Guide for ARMv8-A*](https://developer.arm.com/documentation/den0024/latest/)، توثيق [`core::arch` / `std::arch`](https://doc.rust-lang.org/core/arch/) و [`std::simd`](https://doc.rust-lang.org/std/simd/) | **السابق:** [8.3 التحسين الصفري التخصيص والمسارات الساخنة](03-zero-allocation-and-hot-paths.md) | **التالي:** [8.5 محلّلات SIMD والأقنعة البتّية والماسحات بلا تفرّع](05-simd-parsers-bitmasks-and-branchless-scanners.md) | **الدليل:** [دليل المستوى](./README.md)
