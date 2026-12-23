# المستوى 7: البرمجة منخفضة المستوى، `unsafe`، FFI، Miri، والمعقّمات (كورس مستقل بذاته)

**يمنحك هذا الكورس المستقل إتقانًا صارمًا للحدّ الفاصل بين سلامة Rust والبرمجة منخفضة المستوى: المؤشرات الخام (`*const T`/`*mut T`، `NonNull<T>`، `MaybeUninit<T>`) وثوابت السلامة (`Soundness`)، نموذج الترادف (`Stacked`/`Tree Borrows` و `Strict Provenance`)، حدود `C FFI` و `ABI`، المخصصات المخصصة و `Miri`، معقّمات LLVM، وقواعد `unsafe` و FFI في `Rust 2024`.**

> **كورس مستقل بذاته:** يمكنك البدء مباشرةً من هذا المستوى كدورة متخصصة في كتابة ومراجعة أغلفة `unsafe` سليمة رياضيًا وتكامل `C FFI` محصَّن والتحقق الآلي عبر `Miri`.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- التفريق الصارم بين ثوابت الصلاحية (`Validity Invariants`) وثوابت السلامة (`Safety Invariants`)، وتوثيق كل كتلة `unsafe` بعقد `// SAFETY:` قابل للتدقيق.
- كتابة شيفرة مؤشرات خام متوافقة مع `Stacked Borrows` و `Tree Borrows` وواجهات `Strict Provenance` (`addr`/`with_addr`/`map_addr`/`without_provenance`) و `addr_of_mut!` و `UnsafeCell<T>`.
- بناء حدود `C FFI` آمنة: `unsafe extern "C"`، `#[repr(C)]`، `CStr`/`CString`، المقابض المعتمة (`OpaqueHandle`)، فك ترميز التعداد بـ `TryFrom`، ردود النداء الاختيارية، ومنع عبر الـ `panic!` بـ `catch_unwind`.
- تنفيذ مخصصات `GlobalAlloc` وتهيئة الذاكرة غير المهيَّأة بـ `MaybeUninit` بصورة آمنة ضد الـ `panic!` والتحقق منها بـ `cargo +nightly miri`.
- تشغيل معقّمات `ASan`/`TSan`/`MSan` عبر حدود FFI، وبناء تتبّع مهيكَل بـ `tracing` يحجب الأسرار، وتطبيق قواعد `unsafe` و FFI في `Rust 2024` (`unsafe extern`، `#[unsafe(...)]`، `unsafe_op_in_unsafe_fn`، `static_mut_refs`/`&raw`، `std::env::set_var`، وارتداد `!`).

---

## الدخول المستقل والمتطلبات المسبقة

- **لمن هذا الكورس؟** لمهندسي النظم ومراجعي أمن الذاكرة ومطوّري المكتبات التي تتعامل مع C أو العتاد أو هياكل البيانات منخفضة المستوى.
- **المتطلبات المسبقة:** إتقان الملكية، مدد الصلاحية، التباين، و `UnsafeCell` (مراجعة اختيارية: [المستوى 1](../level-01-foundations/README.md) و [المستوى 2](../level-02-domain-and-abstractions/README.md)).
- **كيف تدرسه مستقلًا؟** ادرس الدروس الـ 6 بالتسلسل، ثم حلّ تمارين `ex-07-unsafe-ffi` واختبرها تحت `cargo test` ثم تحت `cargo +nightly miri test` للتحقق من انعدام أي سلوك غير معرَّف (`UB`).

---

## المنهج المرتّب (6 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 7.1 | [المؤشرات الخام وثوابت السلامة (`*const T`/`*mut T`، `NonNull<T>`، `MaybeUninit<T>`)](./01-raw-pointers-and-soundness.md) | قدرات `unsafe` الخمس، حدّ `one-past-the-end`، `NonNull<T>` (NPO والتغاير و`dangling`)، `MaybeUninit<T>` (`undef`/`poison`)، والفرق بين `Validity` و `Safety`. |
| 7.2 | [الترادف ونموذج `Stacked`/`Tree Borrows`](./02-aliasing-and-stacked-borrows.md) | `noalias`، حفظ مصدر المؤشر بـ `Strict Provenance`، `addr_of_mut!`، والتعديل الداخلي عبر `UnsafeCell<T>`. |
| 7.3 | [التكامل مع C و `ABI`](./03-c-ffi-and-abi.md) | `unsafe extern "C"`، `#[repr(C)]`، `CStr`/`CString`، `OpaqueHandle`، `TryFrom`، ومنع عبور `panic!` بـ `catch_unwind`. |
| 7.4 | [المخصصات المخصصة والتحقق بـ `Miri`](./04-custom-allocators-and-miri.md) | `GlobalAlloc`، `Layout`، التهيئة الآمنة بـ `MaybeUninit` ضد الـ `panic!`، وكشف `UB` بـ `cargo miri`. |
| 7.5 | [المعقّمات (`ASan`/`TSan`/`MSan`)، التتبع المهيكَل (`tracing`)، وتفريغ النواة](./05-sanitizers-tracing-and-core-dumps.md) | استخدام معقّمات LLVM لاختبار حدود FFI، التتبع المهيكَل `tracing`، وتشخيص `Core Dumps`. |
| 7.6 | [قواعد `unsafe` و FFI والمتانة في إصدار `Rust 2024`](./06-rust-2024-edition-features.md) | `unsafe extern "C"`، سمات `#[unsafe(...)]`، `unsafe_op_in_unsafe_fn`، `static_mut_refs` و `&raw`، `std::env::set_var`، وارتداد النوع `!`. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزمة المرجعية القابلة للتشغيل (`examples`)

- مختبر `unsafe` و `C FFI` و `Miri` و `GlobalAlloc` و `tracing`: [`../examples/level-07-unsafe-miri/`](../examples/level-07-unsafe-miri/)

```bash
cargo test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri
cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example c_ffi_boundary
cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example counting_allocator
cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example tracing_spans
```

### التحقق الصارم عبر `Miri` (يتطلب `nightly` + مكونَي `miri` و `rust-src`)

```bash
cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p level-07-unsafe-miri
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" \
  cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p level-07-unsafe-miri
```

### مختبر البداية العملي (`exercises` — 23 تمرينًا فاشلًا عمدًا)

- الحزمة: [`../exercises/ex-07-unsafe-ffi/`](../exercises/ex-07-unsafe-ffi/) (متوافقة مع `Rust 2024` و `Miri` بصفر تبعيات خارجية).

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi
cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** أضف بنية منخفضة المستوى آمنة الغلاف (`MaybeUninit` مقاوم للـ `panic!` أو حدّ `C FFI` مفحوص الطول مع `OpaqueHandle`) داخل [`../examples/level-07-unsafe-miri/`](../examples/level-07-unsafe-miri/) مرفقة بتعليق `// SAFETY:` وتتبّع `tracing` يحجب الأسرار.
- **أمر معيار الإنجاز:**

```bash
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" \
  cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --lib \
  && cargo clippy --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --all-targets -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع اختبارات `ex-07-unsafe-ffi` و `level-07-unsafe-miri` تحت `Miri` بنمطي `Stacked Borrows` و `Tree Borrows + Strict Provenance`.
- [ ] تبرّر كل كتلة `unsafe` بتعليق `// SAFETY:` يربط الشروط المسبقة بالثوابت المفروضة في النوع.
- [ ] تمنع عبور أي `panic!` لحدود `extern "C"` وتفحص كل مؤشر وطول قادم من C قبل بناء أي شريحة.
- [ ] تستخدم `&raw const`/`&raw mut` و `unsafe_op_in_unsafe_fn` وفق قواعد `Rust 2024`.

---

## التنقّل

- **المستوى السابق:** [المستوى 6: أمن الويب وثغرات التطبيقات و OWASP بلغة Rust](../level-06-web-and-application-security/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 8: الأداء، التحليل (Profiling)، و SIMD](../level-08-performance-profiling-simd/README.md)
