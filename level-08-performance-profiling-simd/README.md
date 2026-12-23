# المستوى 8: الأداء، التحليل (`Profiling`)، و `SIMD` (كورس مستقل بذاته)

**يدرّبك هذا الكورس المستقل على هندسة الأداء الحتمي المبني على القياس في Rust: تخطيط الذاكرة ومحلية الكاش (`AoS` مقابل `SoA` ومنع التشارك الزائف `False Sharing`)، القياس الإحصائي بـ `criterion` و `perf`/Flamegraphs، المسارات الساخنة صفرية التخصيص، المعالجة المتجهية (`SIMD` و `AVX2`)، وبناء ماسحات الأقنعة البتّية بلا تفرّع (`SWAR` و `simdjson`/`gigatoken`/`simdxml`).**

> **كورس مستقل بذاته:** يمكنك البدء مباشرةً من هذا المستوى كدورة متخصصة في تحسين الأداء النظمي وهندسة المحلّلات عالية الإنتاجية، مع قياسات `criterion` قابلة للتشغيل والتحقق الآلي.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- تحسين تخطيط الذاكرة بتقليل الحشو (`Padding`)، استغلال `Niche Optimization`، تحويل `AoS` إلى `SoA`، وعزل المتغيرات المتنافسة على حدود سطر الكاش (`128B`) لمنع `False Sharing`.
- تنفيذ قياس أداء علمي باستخدام `perf` و Flamegraphs و `criterion` و `std::hint::black_box` مع ملف تعريف `--profile profiling` بلا انحياز قياس.
- إزالة التخصيصات من المسارات الساخنة بإعادة استخدام المخازن (`clear()`/`reserve()`)، و `Cow<'a, T>`، وتوجيه المترجم عبر `#[inline]` و `#[cold]`.
- كتابة شيفرة متجهية عبر `Auto-Vectorization` و `std::simd`/`wide` وتعليمات العتاد `std::arch` مع فحص الميزات وقت التشغيل (`is_x86_feature_detected!`).
- بناء ماسحات نصوص وبروتوكولات بلا تفرّع تعالج 64 بايت في الدفعة عبر `AVX2` (`_mm256_shuffle_epi8`) و `SWAR (u64)` وقناع التهريب و `prefix_xor` ودوران `trailing_zeros()` وشريط `Flat Tape` صفري النسخ.

---

## الدخول المستقل والمتطلبات المسبقة

- **لمن هذا الكورس؟** لمهندسي الأداء، مطوّري المحلّلات ومحركات البيانات، ومهندسي الأنظمة الذين يحتاجون استخراج أقصى إنتاجية من المعالج والكاش.
- **المتطلبات المسبقة:** إتقان أساسيات Rust والشرائح، وإلمام بمبادئ `unsafe` عند استخدام `std::arch` (مراجعة اختيارية: [المستوى 1](../level-01-foundations/README.md) و [المستوى 7](../level-07-unsafe-ffi-and-miri/README.md)).
- **كيف تدرسه مستقلًا؟** ادرس الدروس الـ 5 بالترتيب (الذاكرة → القياس → المسار الصفري التخصيص → SIMD → الماسحات البتّية)، ثم حلّ `ex-08-perf-swar` وشغّل قياسات `level-08-performance`.

---

## المنهج المرتّب (5 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 8.1 | [تخطيط الذاكرة، محلية الكاش، التشارك الزائف، و `SoA` مقابل `AoS`](./01-memory-layout-and-cache-locality.md) | `#[repr(C)]`، ترتيب الحقول، `Niche Optimization`، تحويل `AoS → SoA`، وعزل سطر الكاش ضد `False Sharing`. |
| 8.2 | [التحليل (`Profiling`) والقياس الدقيق](./02-profiling-and-benchmarking.md) | منهجية القياس بـ `perf` و Flamegraphs و `criterion` ومنع حذف الشيفرة الميتة بـ `std::hint::black_box`. |
| 8.3 | [التحسين الصفري التخصيص والمسارات الساخنة](./03-zero-allocation-and-hot-paths.md) | إعادة استخدام المخازن (`clear()`), تجنّب النسخ بـ `Cow`، وفصل المسار البارد بـ `#[cold]`/`#[inline]`. |
| 8.4 | [المعالجة المتجهية (`SIMD`)](./04-simd-vectorization-and-intrinsics.md) | كتابة حلقات صديقة لـ `Auto-Vectorization`، `std::simd`/`wide`، وتعليمات `std::arch` وشروط السلامة والمحاذاة. |
| 8.5 | [محلّلات `SIMD` والأقنعة البتّية والماسحات بلا تفرّع (`simdjson`/`gigatoken`/`simdxml`)](./05-simd-parsers-bitmasks-and-branchless-scanners.md) | تصنيف 64 بايت بـ `AVX2`/`SWAR`، قناع التهريب و `prefix_xor`، `trailing_zeros()`، وشريط `Flat Tape` صفري النسخ. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزمة المرجعية القابلة للتشغيل (`examples`)

- حزمة الأداء و `SIMD` وماسحات `SWAR`/`AVX2` ومُحقِّق `UTF-8` المتجهي: [`../examples/level-08-performance/`](../examples/level-08-performance/)

```bash
cargo test --manifest-path examples/Cargo.toml -p level-08-performance
cargo test --locked --manifest-path examples/Cargo.toml -p level-08-performance --benches
cargo run --locked --manifest-path examples/Cargo.toml -p level-08-performance --profile profiling --example profiling_workload
# تشغيل القياسات الكاملة (layout_and_hot_path / simd_benchmarks / scanner_benchmarks):
cargo bench --manifest-path examples/Cargo.toml -p level-08-performance
```

### مختبر البداية العملي (`exercises` — 24 تمرينًا فاشلًا عمدًا)

- الحزمة: [`../exercises/ex-08-perf-swar/`](../exercises/ex-08-perf-swar/) عبر 4 وحدات:
  - `layout`: `CompactRecord`، `CachePaddedSlot`، `ParticleAos`/`ParticleSoa`، و `update_positions_soa`.
  - `zero_copy`: `measure_ns_per_iter`، `append_csv_reuse`، `sanitize_tabs`، و `scan_flat_tape` (`TokenKind`/`Token`).
  - `simd`: `dot_product_auto_simd`، و `add_slices_i32_simd` (`AVX2`/`NEON`/المسار القياسي).
  - `swar_parsers`: `eq_mask_u64`، `prefix_xor`، `count_structural_commas`، `compute_escaped_mask_u64`، و `validate_utf8_3lut`.

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-08-perf-swar
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** وسّع [`../examples/level-08-performance/`](../examples/level-08-performance/) بمسار ساخن صفري التخصيص (`SoA` أو ماسح `SWAR`/`SIMD` بلا تفرّع) وقارن تسريعه إحصائيًا مقابل النسخة التقليدية عبر `criterion`.
- **أمر معيار الإنجاز:**

```bash
cargo test --manifest-path examples/Cargo.toml -p level-08-performance \
  && cargo bench --manifest-path examples/Cargo.toml -p level-08-performance -- --test \
  && cargo clippy --manifest-path examples/Cargo.toml -p level-08-performance --all-targets -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع اختبارات `ex-08-perf-swar` وتتحقق من تقلّص `size_of` وعزل `CachePaddedSlot`.
- [ ] تقرأ مخرجات `criterion` وتميّز التحسين الإحصائي الحقيقي عن ضجيج القياس.
- [ ] تفهم كيف يحسب `SWAR` و `AVX2` أقنعة البايتات البنيوية وأقنعة التهريب بلا تفرّعات شرطية.
- [ ] تشغّل `profiling_workload` بملف `--profile profiling` لتحليل المسارات الساخنة دون فقدان رموز التنقيح.

---

## التنقّل

- **المستوى السابق:** [المستوى 7: البرمجة منخفضة المستوى، unsafe، FFI، Miri، والمعقّمات](../level-07-unsafe-ffi-and-miri/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 9: الشبكات عالية الموثوقية، التشفير، والأمن ما بعد الكمّي](../level-09-networking-crypto-and-pqc/README.md)
