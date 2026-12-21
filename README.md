# دورة هندسة الأنظمة والأمن بلغة Rust (7 مستويات)

مسار هندسي متكامل بالعربية يأخذك من الصفر حتى مستوى **مهندس نظم وأمن رئيسي (Principal / Chief Systems & Security Engineer)** في **29 درسًا مختصرًا جدًا وواضحًا جدًا ("مفهوم جدا وقليل جدا")** — بلا حشو، كل درس يبدأ بالقاعدة المباشرة، ويقرن مثالًا صحيحًا بخطأ قريب (`// ❌`)، ويكشف خطأً شائعًا، ويختبر فهمك بسؤال توقّع وتحدٍ عملي مع حله.

## كيف تستخدم الدورة؟

1. **اقرأ الدرس في 4–6 دقائق** — ابدأ بالسطر الأول (القاعدة الجوهرية)، ثم التعليقات الملاصقة للكود وجدول المقارنة.
2. **توقّع قبل فتح الإجابة** — قف عند قسم **توقّع النتيجة** وجرّب استنتاج المخرج بنفسك.
3. **طبّق التحدي عمليًا** عبر `cargo run` أو [Rust Playground](https://play.rust-lang.org/) قبل فتح الحل.

---

## خريطة المستويات (7 مستويات — 29 درسًا)

### المستوى 1: الأساسيات الموحّدة ونموذج الذاكرة (`level-01-foundations/`)
1. [1.1 Cargo، المتغيرات، الثبات، والأنواع الأساسية](level-01-foundations/01-cargo-variables-and-types.md) — `let`/`mut`/Shadowing/`const`، الأنواع، وفيضان الأعداد
2. [1.2 الدوال، التعبيرات، والتحكم في المسار](level-01-foundations/02-functions-and-control-flow.md) — Expressions مقابل Statements، و `if`/`loop`/`while`/`for`
3. [1.3 نموذج الذاكرة والملكية](level-01-foundations/03-memory-model-and-ownership.md) — Stack مقابل Heap، و `Move`/`Copy`/`Clone` و `Drop` (RAII)
4. [1.4 الاستعارة والشرائح والسلاسل](level-01-foundations/04-borrowing-and-slices.md) — `&T`/`&mut T`، NLL، و `String`/`&str`/`&[u8]`
5. [1.5 مدد الصلاحية (Lifetimes)](level-01-foundations/05-lifetimes.md) — `'a`، قواعد Elision، ومعنى `T: 'static` الدقيق

### المستوى 2: نمذجة النطاق، أنماط الحالة، والموثوقية (`level-02-domain-and-reliability/`)
1. [2.1 الهياكل، التعدادات، والأنواع الجبرية (ADTs)](level-02-domain-and-reliability/01-structs-enums-and-adts.md) — `struct`، `enum`، `match` الشامل، `if let`، `let...else`
2. [2.2 نمط الحالة بالأنواع (`Typestate`) و `Newtype`](level-02-domain-and-reliability/02-typestate-and-invariants.md) — جعل الحالات غير الصالحة مستحيلة وقت الترجمة بـ `PhantomData`
3. [2.3 هندسة الأخطاء](level-02-domain-and-reliability/03-error-architecture.md) — `Option`، `Result`، `?`، سمة `std::error::Error` و `From`، وحدود `panic!`
4. [2.4 الوحدات، الخصوصية، والاختبارات](level-02-domain-and-reliability/04-modules-and-testing.md) — `mod`/`pub`/`pub(crate)`، `#[test]`، اختبارات التكامل و `rustdoc`

### المستوى 3: التجريد الصفري التكلفة والأداء (`level-03-zero-cost-performance/`)
1. [3.1 التعميم والسمات](level-03-zero-cost-performance/01-generics-and-traits.md) — `Monomorphization` (Static) مقابل `dyn Trait` و `vtable`، وقاعدة اليتيم
2. [3.2 المكررات والدوال المغلقة](level-03-zero-cost-performance/02-iterators-and-closures.md) — `Iterator` الكسول، وسمات `Fn`/`FnMut`/`FnOnce`
3. [3.3 المؤشرات الذكية والتعديل الداخلي](level-03-zero-cost-performance/03-smart-pointers-and-interior-mutability.md) — `Box`، `Rc`/`Weak`، `RefCell`، و `Cow<'a, T>`
4. [3.4 تخطيط الذاكرة والأداء](level-03-zero-cost-performance/04-memory-layout-and-profiling.md) — `size_of`، Alignment، Niche Optimization، `#[repr]`، و `black_box`/Profiling

### المستوى 4: التزامن النظمي وداخليات Async (`level-04-concurrency-and-async/`)
1. [4.1 الخيوط، القنوات، وسمتا `Send`/`Sync`](level-04-concurrency-and-async/01-threads-channels-and-sync.md) — `thread::scope`، `sync_channel`، `Arc<Mutex/RwLock>`، وتجنّب Deadlocks
2. [4.2 الذرّيات وترتيب الذاكرة](level-04-concurrency-and-async/02-atomics-and-memory-ordering.md) — `Atomic*`، و `Relaxed` / `Acquire` / `Release` / `SeqCst`
3. [4.3 الأنماط الخالية من الأقفال (Lock-Free)](level-04-concurrency-and-async/03-lock-free-patterns.md) — `compare_exchange_weak`، `fetch_update`، Spinlock، ومشكلة ABA
4. [4.4 داخليات `async`/`Future`، `Pin`، والضغط العكسي](level-04-concurrency-and-async/04-async-internals-and-backpressure.md) — `Poll`، `Waker`، `Pin`، Tokio، و Backpressure بـ `Semaphore` و `timeout`

### المستوى 5: البرمجة منخفضة المستوى، `unsafe`، و FFI (`level-05-unsafe-ffi-and-miri/`)
1. [5.1 المؤشرات الخام وثوابت السلامة](level-05-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md) — `*const T`/`*mut T`، قدرات `unsafe` الخمس، و Validity مقابل Safety
2. [5.2 الترادف ونموذج Stacked/Tree Borrows](level-05-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md) — `noalias`، Provenance، `addr_of_mut!`، و `UnsafeCell<T>`
3. [5.3 التكامل مع C و ABI](level-05-unsafe-ffi-and-miri/03-c-ffi-and-abi.md) — `extern "C"`، `#[repr(C)]`، `CStr`/`CString`، و `catch_unwind`
4. [5.4 المخصصات المخصصة والتحقق بـ Miri](level-05-unsafe-ffi-and-miri/04-custom-allocators-and-miri.md) — `GlobalAlloc`، `Layout`، `MaybeUninit`، وكشف UB بـ `cargo miri`

### المستوى 6: الشبكات عالية الموثوقية وهندسة الأمن (`level-06-networking-and-security/`)
1. [6.1 البروتوكولات الثنائية والتحليل الصفري النسخ](level-06-networking-and-security/01-binary-protocols-and-zero-copy.md) — `&'a [u8]`، `split_at_checked`، Endianness، وسقوف الذاكرة ضد DoS
2. [6.2 بدائيات التشفير، العمليات ثابتة الزمن، وتصفير الأسرار](level-06-networking-and-security/02-crypto-and-constant-time.md) — AEAD/Hashing، `subtle` Constant-Time، و `write_volatile` / `zeroize`
3. [6.3 أمن سلسلة التوريد وتحصين البناء](level-06-networking-and-security/03-supply-chain-and-hardening.md) — `Cargo.lock`، RustSec/`cargo-audit`/`cargo-deny`، و `#![forbid(unsafe_code)]`
4. [6.4 الاختبار العشوائي والخصائصي](level-06-networking-and-security/04-fuzzing-and-property-testing.md) — `cargo-fuzz` (libFuzzer) و Property-Based Testing (`proptest`)

### المستوى 7: أنظمة التشغيل، `no_std`، والتحقق الصوري (`level-07-os-nostd-and-verification/`)
1. [7.1 البرمجة بدون مكتبة قياسية (`#![no_std]`)](level-07-os-nostd-and-verification/01-no-std-and-core.md) — `core` مقابل `alloc` مقابل `std`، `#[panic_handler]`، و `FixedBuf`
2. [7.2 العتاد، MMIO، والمقاطعات](level-07-os-nostd-and-verification/02-mmio-volatile-and-interrupts.md) — `read_volatile`/`write_volatile`، DMA Fences، والأقسام الحرجة للمقاطعات
3. [7.3 استدعاءات النظام والعزل الأمني](level-07-os-nostd-and-verification/03-syscalls-and-sandboxing.md) — Syscalls، `OwnedFd` (I/O Safety)، و `seccomp-bpf`/Landlock/`cap-std`
4. [7.4 التحقق الصوري ومشروع التخرج المعماري](level-07-os-nostd-and-verification/04-formal-verification-and-capstone.md) — **Kani** / **Prusti**، هرم الثقة، ومشروع نواة بروتوكول متكامل

---

## المصادر المعتمدة

اعتمدت هذه الدورة على قائمة المصادر المنسّقة في ملف [`مصادر.txt`](مصادر.txt) مع مراجع هندسة النظم والأمن الرسمية:

| المستوى | أبرز المصادر للتوسع والتطبيق |
| --- | --- |
| **المستوى 1** | The Rust Programming Language، Brown University Rust Book، Rust by Example، The Cargo Book، Common Rust Lifetime Misconceptions، Rustlings |
| **المستوى 2** | Effective Rust، Rust Design Patterns، Rust API Guidelines، The rustdoc Book، Rust by Practice، Exercism (مسار Rust بالعربية) |
| **المستوى 3** | Rust for Rustaceans، The Rust Performance Book، Too Many Linked Lists، The Rust Reference (Type Layout) |
| **المستوى 4** | Rust Atomics and Locks (Mara Bos)، The Asynchronous Programming in Rust Book، Tokio Tutorial |
| **المستوى 5** | The Rustonomicon، The Rust Reference (ABI/Unsafe)، Miri Documentation، Stacked/Tree Borrows |
| **المستوى 6** | High Assurance Rust، The Rust Fuzz Book، RustSec Advisory Database، Serde، RustCrypto (`subtle`/`zeroize`) |
| **المستوى 7** | Writing an OS in Rust (OSDev)، The Embedded Rust Book، Kani Rust Verifier (AWS)، Prusti، Linux Seccomp & Landlock Docs |
