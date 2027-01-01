# المستوى 7: البرمجة منخفضة المستوى، `unsafe`، FFI، Miri، وفاحصات الذاكرة والخيوط (كورس مستقل بذاته)

**يمنحك هذا الكورس المستقل إتقانًا صارمًا للحدّ الفاصل بين سلامة Rust والبرمجة منخفضة المستوى: المؤشرات الخام (`*const T`/`*mut T`، `NonNull<T>`، `MaybeUninit<T>`) وثوابت السلامة (`Soundness`)، ونموذج الترادف (`Stacked`/`Tree Borrows` و `Strict Provenance`).**

كما تتقن حدود واجهة الدوال الأجنبية (`C FFI`) والواجهة الثنائية للتطبيق (`ABI`)، المخصصات المخصصة ومفسّر Rust الرسمي `Miri`، فاحصات الذاكرة والخيوط في بنية التحسين وتوليد الشيفرة (`LLVM`)، وقواعد `unsafe` و FFI في `Rust 2024`.

> **كورس مستقل بذاته:** يمكنك البدء مباشرةً من هذا المستوى كدورة متخصصة في كتابة ومراجعة أغلفة `unsafe` سليمة رياضيًا وتكامل `C FFI` محصَّن والتحقق الآلي عبر `Miri`.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- التفريق الصارم بين ثوابت الصلاحية (`Validity Invariants`) وثوابت السلامة (`Safety Invariants`)، وتوثيق كل كتلة `unsafe` بعقد `// SAFETY:` قابل للتدقيق.
- كتابة شيفرة مؤشرات خام متوافقة مع `Stacked Borrows` و `Tree Borrows` وواجهات `Strict Provenance` (`addr`/`with_addr`/`map_addr`/`without_provenance`) و `&raw mut` و `UnsafeCell<T>`.
- بناء حدود `C FFI` آمنة: `unsafe extern "C"`، `#[repr(C)]`، `CStr`/`CString`، المقابض المعتمة (`OpaqueHandle`)، فك ترميز التعداد بـ `TryFrom`، ردود النداء الاختيارية (`extern "C-unwind"`)، ومنع عبور الذعر (`panic!`) بـ `catch_unwind`.
- تنفيذ مخصصات `GlobalAlloc` وتهيئة الذاكرة غير المهيَّأة بـ `MaybeUninit` بصورة آمنة ضد الذعر (`panic!`) والتحقق منها بـ `cargo +nightly miri`.
- تشغيل فاحصات العناوين والخيوط والذاكرة (`ASan`/`TSan`/`MSan`) عبر حدود FFI، وبناء تتبّع مهيكَل بـ `tracing` يحجب الأسرار، وتطبيق قواعد `unsafe` و FFI في `Rust 2024` (`unsafe extern`، `#[unsafe(...)]`، `unsafe_op_in_unsafe_fn`، `static_mut_refs`/`&raw`، `std::env::set_var`، وارتداد `!`).

---

## الدخول المستقل والمتطلبات المسبقة

- **لمن هذا الكورس؟** لمهندسي النظم ومراجعي أمن الذاكرة ومطوّري المكتبات التي تتعامل مع C أو العتاد أو هياكل البيانات منخفضة المستوى.
- **المتطلبات المسبقة:** إتقان الملكية، مدد الصلاحية، التباين، و `UnsafeCell` (مراجعة اختيارية: [المستوى 1](../level-01-foundations/README.md) و [المستوى 2](../level-02-domain-and-abstractions/README.md)).

### كيف تدرس هذا المستوى

1. ادرس الدروس الستة (6 دروس) بالتسلسل مع تتبّع المخططات الذاكرية (`Stacked`/`Tree Borrows`، `Pin<Rc<Self>>`، `MaybeUninit`، وحدود `extern "C"`).
2. طبّق التمارين الأساسية في [`../exercises/ex-07-unsafe-ffi/`](../exercises/ex-07-unsafe-ffi/) ثم أصلح **5 تدريبات تشخيص** في `drills/` وأكمل مشروع المرحلة غير المحلول في `src/milestone.rs`.
3. تحقّق من حلّك عبر `cargo test` ثم `cargo clippy --all-targets -- -D warnings` ثم `cargo +nightly miri test` بنمطي `Stacked Borrows` و `Tree Borrows + Strict Provenance` قبل مراجعة الحزمة المرجعية.

---

## المنهج المرتّب (6 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 7.1 | [المؤشرات الخام وثوابت السلامة (`*const T`/`*mut T`، `NonNull<T>`، `MaybeUninit<T>`)](./01-raw-pointers-and-soundness.md) | قدرات `unsafe` الخمس، حدّ `one-past-the-end`، `NonNull<T>` (تحسين الفجوة الصفرية `NPO` والتغاير و`dangling`)، `MaybeUninit<T>` (`undef`/`poison`)، والفرق بين `Validity` و `Safety`. |
| 7.2 | [الترادف ونموذج `Stacked`/`Tree Borrows`](./02-aliasing-and-stacked-borrows.md) | `noalias`، حفظ مصدر المؤشر بـ `Strict Provenance`، `&raw mut`، والتعديل الداخلي عبر `UnsafeCell<T>`. |
| 7.3 | [التكامل مع C و `ABI`](./03-c-ffi-and-abi.md) | `unsafe extern "C"`، `#[repr(C)]`، `CStr`/`CString`، `OpaqueHandle`، `TryFrom`، واحتواء `panic!` بـ `extern "C-unwind"` و`catch_unwind`. |
| 7.4 | [المخصصات المخصصة والتحقق بـ `Miri`](./04-custom-allocators-and-miri.md) | `GlobalAlloc`، `Layout`، التهيئة الآمنة بـ `MaybeUninit` ضد الذعر (`panic!`)، وكشف السلوك غير المعرّف (`UB`) بـ `cargo miri`. |
| 7.5 | [فاحصات الذاكرة والخيوط (`ASan`/`TSan`/`MSan`)، التتبع المهيكَل (`tracing`)، وتفريغ الذاكرة (`Core Dumps`)](./05-sanitizers-tracing-and-core-dumps.md) | استخدام فاحصات LLVM للذاكرة والخيوط لاختبار حدود FFI، التتبع المهيكَل `tracing`، وتشخيص ملفات تفريغ الذاكرة (`Core Dumps`). |
| 7.6 | [قواعد `unsafe` و FFI والمتانة في إصدار `Rust 2024`](./06-rust-2024-edition-features.md) | `unsafe extern "C"`، سمات `#[unsafe(...)]`، `unsafe_op_in_unsafe_fn`، `static_mut_refs` و `&raw`، `std::env::set_var`، وارتداد النوع `!`. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزمة المرجعية القابلة للتشغيل (`examples` — للمقارنة بعد الحل فقط)

> **تنبيه منهجي:** الحزمة التالية **مرجعية للمقارنة بعد الحل فقط، لا بديلًا عن التنفيذ**؛ ابدأ دائمًا بتنفيذ مختبر البداية `ex-07-unsafe-ffi` وتدريبات `drills/` ومشروع المرحلة (`src/milestone.rs`) بنفسك قبل مراجعتها.

- مختبر `unsafe` و`C FFI` (بملف C حقيقي `csrc/ffi_demo.c` + `build.rs` و`c_bridge.rs`) و`Miri` و`GlobalAlloc` و`tracing` (مقسّم إلى `c_bridge.rs` و`cell.rs` و`ffi.rs` و`pinned.rs` و`raw_box.rs` و`tagged_ptr.rs` و`uninit.rs`؛ يستخدم [`rl-alloc-counter`](../examples/rl-alloc-counter/) لمثال `counting_allocator`): [`../examples/level-07-unsafe-miri/`](../examples/level-07-unsafe-miri/)

```bash
cargo test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri
cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example c_ffi_boundary
cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example counting_allocator
cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example tracing_spans
```

### التحقق الصارم عبر `Miri` (يتطلب `nightly` + مكونَي `miri` و `rust-src`)

لتدقيق جميع أمثلة المؤشرات الخام والتخصيص اليدوي تحت نموذج الترادف الافتراضي وكذلك تحت `Tree Borrows` و`Strict Provenance`، نفّذ الأمرين التاليين من جذر المستودع:

```bash
cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p level-07-unsafe-miri
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" \
  cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p level-07-unsafe-miri
```

### مختبر البداية العملي ومشروع المرحلة (`exercises` — 36 اختبارًا + 6 اختبارات توثيق `compile_fail`)

- **الحزمة:** [`../exercises/ex-07-unsafe-ffi/`](../exercises/ex-07-unsafe-ffi/) بصفر تبعيات وقت التشغيل (`[dependencies]` فارغ، مع `ex-guard-kit` في `[dev-dependencies]`) ومتوافقة مع `Rust 2024` و `Miri`:
  - **25 اختبارًا للتمارين الأساسية:** يجمع جذر الحزمة [`src/lib.rs`](../exercises/ex-07-unsafe-ffi/src/lib.rs) الوحدات المفصولة حسب حدّ الأمان، بما فيها [`src/ffi.rs`](../exercises/ex-07-unsafe-ffi/src/ffi.rs) (`with_ffi_bytes`) و[`src/pointers.rs`](../exercises/ex-07-unsafe-ffi/src/pointers.rs) (`TaggedPtr::with_ref`)، مع `drills_compile_and_pass` لـ **5 تدريبات تشخيص** في `drills/` واختبار `tests/allocation_budgets.rs`.
  - **9 اختبارات لمشروع المرحلة** غير المحلول في `src/milestone.rs` + **6 اختبارات توثيق `compile_fail`** لمنع تهريب المراجع (`E0521`) ومحاذاة البوابة (`E0080`) وخصوصية المقابض (`E0451`).

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" \
  cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** نفّذ بوابة إطارات FFI المحصّنة في [`../exercises/ex-07-unsafe-ffi/src/milestone.rs`](../exercises/ex-07-unsafe-ffi/src/milestone.rs):
  - **المكوّنات:** `ChannelHandle`، وإعادة استخدام `TaggedPtr<T>` عبر `tag_gateway_meta` بشرط محاذاة وقت الترجمة `const { assert!(align_of::<T>() >= 4) }` وقراءة `TaggedPtr::with_ref`، و`build_frame_batch`، و`rl_l7_milestone_gateway_decode`.
  - **التمارين والمقارنة:** أكمل التمارين الأساسية (`with_ffi_bytes` و`TaggedPtr::with_ref`) وأصلح **5 ملفات تشخيص** في `drills/`، ثم قارن حلّك بـ [`../examples/level-07-unsafe-miri/`](../examples/level-07-unsafe-miri/).
- **أمر معيار الإنجاز (يفشل على المستودع النظيف حتى تُكمل الحل بالكامل):**

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi \
  && cargo clippy --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi --all-targets -- -D warnings \
  && MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" \
    cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع الاختبارات (36 اختبارًا) واختبارات التوثيق (`--doc`) في `ex-07-unsafe-ffi` (التمارين الأساسية، `drills_compile_and_pass`، `allocation_budgets`، و `milestone::tests::*`) بلا تعديل على تأكيدات الاختبار، وتجتاز `Miri` بنمطي `Stacked Borrows` و `Tree Borrows + Strict Provenance`.
- [ ] تصلح جميع ملفات تشخيص الأخطاء الخمسة (5 ملفات) في `exercises/ex-07-unsafe-ffi/drills/` وتشرح سبب كل خطأ (`unsafe_op_in_unsafe_fn`، `unsafe extern`/`#[unsafe(no_mangle)]`، `Pin`/`!Unpin`، التغاير في `PhantomData`، و `OpaqueHandle` المغلق `E0451`).
- [ ] تبرّر كل كتلة `unsafe` بتعليق `// SAFETY:` يربط الشروط المسبقة بالثوابت المفروضة في النوع.
- [ ] تمنع عبور أي `panic!` لحدود `extern "C"` وتفحص كل مؤشر وطول قادم من C قبل بناء أي شريحة.
- [ ] تستخدم `&raw const`/`&raw mut` و `unsafe_op_in_unsafe_fn` وفق قواعد `Rust 2024`.

---

## التنقّل

- **المستوى السابق:** [المستوى 6: أمن الويب وثغرات التطبيقات ومعايير أمان تطبيقات الويب (`OWASP`) بلغة Rust](../level-06-web-and-application-security/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 8: الأداء، التحليل (Profiling)، والمعالجة المتجهية (`SIMD`)](../level-08-performance-profiling-simd/README.md)
