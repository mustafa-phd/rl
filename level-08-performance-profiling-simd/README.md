# المستوى 8: الأداء، التحليل (`Profiling`)، و `SIMD` (كورس مستقل بذاته)

**يدرّبك هذا الكورس على هندسة الأداء الحتمي المبني على القياس في Rust: تخطيط الذاكرة ومحلية المخبأة (مصفوفة الهياكل `AoS` مقابل هيكل المصفوفات `SoA` ومنع التشارك الزائف `False Sharing`)، القياس الإحصائي بـ `criterion` ومخطّطات اللهب (`perf`/Flamegraphs)، المسارات الساخنة صفرية التخصيص، المعالجة المتجهية (`SIMD` و `AVX2`/`NEON`)، وبناء ماسحات الأقنعة البتّية بلا تفرّع (التوازي داخل سجل واحد `SWAR` و `simdjson`/`gigatoken`/`simdxml`).**

> **كورس مستقل بذاته:** يمكنك البدء مباشرةً من هذا المستوى كدورة متخصصة في تحسين الأداء النظمي وهندسة المحلّلات عالية الإنتاجية، مع قياسات `criterion` قابلة للتشغيل ومختبر بداية عملي وتدريبات تشخيص ومشروع مرحلة غير محلول.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- تحسين تخطيط الذاكرة بتقليل الحشو (`Padding`)، استغلال `Niche Optimization`، تحويل `AoS` إلى `SoA`، وعزل المتغيرات المتنافسة على حدود سطر الذاكرة المخبأة (`64B`/`128B`) لمنع `False Sharing`.
- تنفيذ قياس أداء علمي باستخدام `perf` و Flamegraphs و `criterion` و `std::hint::black_box` مع ملف تعريف `--profile profiling` بلا انحياز قياس.
- إزالة التخصيصات من المسارات الساخنة بإعادة استخدام المخازن (`clear()`/`reserve()`)، و `Cow<'a, T>`، ومخازن المكدّس والساحة (`BumpArena`)، وتوجيه المترجم عبر `#[inline]` و `#[cold]`.
- كتابة شيفرة متجهية عبر `Auto-Vectorization` (`as_chunks::<N>()`) و `std::simd`/`wide` وتعليمات العتاد `std::arch` مع رفع فحص الميزات وقت التشغيل (`is_x86_feature_detected!`) وعزل النوى خلف واجهات تغليف مربوطة برموز القدرات (`Avx2Token`/`NeonToken`) تحت `#[forbid(unsafe_code)]`.
- بناء ماسحات نصوص وبروتوكولات بلا تفرّع تعالج 64 بايت في الدفعة عبر `AVX2`/`NEON` و `SWAR (u64)` وقناع التهريب و `prefix_xor` ودوران `trailing_zeros()` ومُحقِّق `UTF-8` بـ 3 جداول بحث وشريط `Flat Tape` صفري النسخ.

---

## الدخول المستقل والمتطلبات المسبقة

- **لمن هذا الكورس؟** لمهندسي الأداء، مطوّري المحلّلات ومحركات البيانات، ومهندسي الأنظمة الذين يحتاجون استخراج أقصى إنتاجية من المعالج والذاكرة المخبأة.
- **المتطلبات المسبقة:** إتقان أساسيات Rust والشرائح، وإلمام بمبادئ `unsafe` عند استخدام `std::arch` (مراجعة اختيارية: [المستوى 1](../level-01-foundations/README.md) و [المستوى 7](../level-07-unsafe-ffi-and-miri/README.md)).

### كيف تدرس هذا المستوى

1. ادرس الدروس الخمسة (5 دروس) بالتسلسل مع تتبّع المخططات المعمارية (`False Sharing`/`SoA`، شجرة `Top-Down TMA`، مسار `Cow`/`BumpArena`، رفع فحص `SIMD`، وخط أنابيب `SWAR`/`Flat Tape`).
2. طبّق التمارين الأساسية في [`../exercises/ex-08-perf-swar/`](../exercises/ex-08-perf-swar/) (الوحدات `layout` و `zero_copy` و `simd` و `swar_parsers`)، ثم أصلح **5 تدريبات تشخيص** في `drills/`، ثم أكمل مشروع المرحلة غير المحلول في `src/milestone.rs`.
3. تحقّق من حلّك عبر `cargo test` و `cargo clippy --all-targets -- -D warnings` قبل مراجعة الحزمة المرجعية في `examples/level-08-performance/` وتشغيل قياسات `criterion`.

---

## المنهج المرتّب (5 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 8.1 | [تخطيط الذاكرة، محلية الذاكرة المخبأة، التشارك الزائف، و `SoA` مقابل `AoS`](./01-memory-layout-and-cache-locality.md) | `#[repr(C)]`، ترتيب الحقول، `Niche Optimization`، تحويل `AoS → SoA`، وعزل سطر الذاكرة المخبأة ضد `False Sharing`. |
| 8.2 | [التحليل (`Profiling`) والقياس الدقيق](./02-profiling-and-benchmarking.md) | منهجية القياس بـ `perf` و Flamegraphs و `criterion` ومنع حذف الشيفرة الميتة بـ `std::hint::black_box`. |
| 8.3 | [التحسين الصفري التخصيص والمسارات الساخنة](./03-zero-allocation-and-hot-paths.md) | إعادة استخدام المخازن (`clear()`)، تجنّب النسخ بـ `Cow`، مخازن المكدّس و `BumpArena`، وفصل المسار البارد بـ `#[cold]`. |
| 8.4 | [المعالجة المتجهية (`SIMD`)](./04-simd-vectorization-and-intrinsics.md) | كتابة حلقات صديقة لـ `Auto-Vectorization`، `std::simd`/`wide`، وتعليمات `std::arch` مع رفع فحص الميزة (`Dispatch Hoisting`) وواجهات تغليف النوى المربوطة برموز القدرات. |
| 8.5 | [محلّلات `SIMD` والأقنعة البتّية والماسحات بلا تفرّع (`simdjson`/`gigatoken`/`simdxml`)](./05-simd-parsers-bitmasks-and-branchless-scanners.md) | تصنيف 64 بايت بـ `AVX2`/`SWAR`، قناع التهريب و `prefix_xor`، `trailing_zeros()`، تحقق `UTF-8` بـ 3-LUT، وشريط `Flat Tape`. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزمة المرجعية القابلة للتشغيل (`examples` — للمقارنة بعد الحل فقط)

> **تنبيه منهجي:** الحزمة التالية **مرجعية للمقارنة بعد الحل فقط، لا بديلًا عن التنفيذ**؛ ابدأ دائمًا بتنفيذ مختبر البداية `ex-08-perf-swar` وتدريبات `drills/` ومشروع المرحلة (`src/milestone.rs`) بنفسك قبل مراجعتها.

- حزمة الأداء و `SIMD` وساحة `BumpArena` (`arena`) وماسحات `SWAR`/`AVX2` (`scanner`، `gigatoken`، `simdxml`) ومُحقِّق `UTF-8` المتجهي (`utf8`) (مرجع مقارنة): [`../examples/level-08-performance/`](../examples/level-08-performance/)

```bash
cargo test --manifest-path examples/Cargo.toml -p level-08-performance
cargo test --locked --manifest-path examples/Cargo.toml -p level-08-performance --benches
cargo run --locked --manifest-path examples/Cargo.toml \
  -p level-08-performance --profile profiling --example profiling_workload
# تشغيل القياسات الكاملة (layout_and_hot_path / simd_benchmarks / scanner_benchmarks):
cargo bench --manifest-path examples/Cargo.toml -p level-08-performance
```

### مختبر البداية العملي ومشروع المرحلة (`exercises` — 31 اختبارًا)

- الحزمة: [`../exercises/ex-08-perf-swar/`](../exercises/ex-08-perf-swar/) وتضم **31 اختبارًا** بصفر تبعيات خارجية (`[dependencies]` فارغ، مع `ex-guard-kit` في `[dev-dependencies]`) ومتوافقة مع `Rust 2024`:
  - **جذر الحزمة والتمارين الأساسية (24 اختبارًا):** يجمع [`src/lib.rs`](../exercises/ex-08-perf-swar/src/lib.rs) الوحدات الأربع المفصولة حسب مستوى التحسين (`layout` لتخطيط الذاكرة، `zero_copy` للتحليل بلا نسخ، `simd` للتوجيه المتجهي، و`swar_parsers` للمعالجة داخل المسجل).
  - **التدريبات ومشروع المرحلة والميزانية (7 اختبارات):** `drills_compile_and_pass` لـ **5 تدريبات** في `drills/`، و**5 اختبارات** في [`src/milestone.rs`](../exercises/ex-08-perf-swar/src/milestone.rs)، و**1 اختبار** في `tests/allocation_budgets.rs`.

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-08-perf-swar
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** نفّذ محرّك القياسات في [`../exercises/ex-08-perf-swar/src/milestone.rs`](../exercises/ex-08-perf-swar/src/milestone.rs) (`ShardMetrics` `64B`، `SampleBatchSoa`، و `inspect_telemetry_frame`) مع **5 تدريبات** في `drills/`، ثم قارن حلّك بـ [`../examples/level-08-performance/`](../examples/level-08-performance/).
- **أمر معيار الإنجاز (يفشل على المستودع النظيف حتى تُكمل الحل بالكامل):**

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-08-perf-swar \
  && cargo clippy --manifest-path exercises/Cargo.toml -p ex-08-perf-swar --all-targets -- -D warnings \
  && cargo test --manifest-path examples/Cargo.toml -p level-08-performance
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع الاختبارات (31 اختبارًا) في `ex-08-perf-swar` (التمارين الأساسية، `drills_compile_and_pass`، `allocation_budgets`، و `milestone::tests::*`) بلا تعديل على تأكيدات الاختبار وبصفر تحذيرات `clippy`.
- [ ] تصلح جميع ملفات تشخيص الأخطاء الخمسة (5 ملفات) في `exercises/ex-08-perf-swar/drills/` (`E0589` للمحاذاة، `E0133` لحدود `#[target_feature]`، `E0308` لذيل الشرائح، `E0507` لالتقاط `FnMut` مع `black_box`، و `E0793` لقراءة `#[repr(C, packed)]`).
- [ ] تقرأ مخرجات `criterion` و `cargo asm --manifest-path examples/Cargo.toml` وتميّز التحسين الإحصائي الحقيقي عن ضوضاء القياس.
- [ ] تفهم كيف يحسب `SWAR` و `AVX2`/`NEON` أقنعة البايتات البنيوية وأقنعة التهريب وتحقق `UTF-8` بـ 3-LUT بلا تفرّعات شرطية.

---

## التنقّل

- **المستوى السابق:** [المستوى 7: البرمجة منخفضة المستوى، `unsafe`، واجهة الدوال الأجنبية (`FFI`)، ومفسّر `Miri` وفاحصات الذاكرة والخيوط](../level-07-unsafe-ffi-and-miri/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 9: الشبكات عالية الموثوقية، التشفير، والأمن ما بعد الكمّي](../level-09-networking-crypto-and-pqc/README.md)
