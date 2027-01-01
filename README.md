# المرجع الهندسي الشامل في هندسة الأنظمة والأمن بلغة Rust (13 مستوى)

**مرجع هندسي مستقل بالعربية + مختبرات عملية ومشاريع إنتاجية (`Workspace Crates` & `Starter Labs`)** في **91 درسًا** عبر 13 مستوى (المستويات 1–12 + المسار التخصّصي المستوى 20) على **إصدار Rust 2024 (`rustc 1.100.1+`)** وفق تصميم الشرح الصافي (`len`). يغطي المبادئ الأولى، وآليات المترجم والنواة والعتاد، وأنماط التحصين الأمني، مع شيفرات قابلة للتشغيل والتحقق الآلي (`rustc` و`clippy` ومفسّر `Miri`).

تُدرَج المراجع الأولية الرسمية (*The Rust Reference*، *The Rustonomicon*، *Rust Atomics and Locks*، *TLPI*، ومواصفات `RFC`/`NIST`) في ذيل كل درس كمراسي توثيق وتحقق معيارية.

## ابدأ من هنا (`Start Here`)

إذا كانت هذه زيارتك الأولى للمستودع، استخدم خريطة التنقّل التالية لتحديد نقطة البداية خلال دقيقة واحدة:

| هدفك الحالي | من أين تبدأ مباشرة؟ | كيف تدمج الدروس بالمختبرات؟ |
| --- | --- | --- |
| **مبتدئ في Rust أو تبني من الصفر** | [المستوى 1: الأساسيات (`1.1 ← 1.8`)](level-01-foundations/README.md) | اقرأ الدرس ← حلّ مختبر البداية في [`exercises/`](exercises/README.md) ← قارن مع [`examples/`](examples/README.md) |
| **تطوير خلفي وأمن ويب (`Web & AppSec`)** | [المستوى 5](level-05-web-and-databases/README.md) ← [المستوى 6](level-06-web-and-application-security/README.md) ← [مشروع `mini-cms`](capstones/mini-cms/README.md) | أتمم `ex-05-web-db` و`ex-06-web-security` ثم طبّق مخطط جسر `mini-cms` |
| **دخول مباشر لمستوى متقدّم** | افتح دليل المستوى المطلوب من [خريطة المستويات](#خريطة-المستويات-13-مستوى--91-درسًا) | كل `level-XX/README.md` يوضح شروط الدخول وأوامر المختبر ومشروع المرحلة |
| **مرجع سريع للمصطلحات** | [المسرد الهندسي الثنائي اللغة (`GLOSSARY.md`)](GLOSSARY.md) | تعريفات عربية موجزة + المصطلح الإنجليزي والمستوى الذي يقدّمه |
| **تصميم الأنظمة والحكم الهندسي (`Principal`)** | [مسار تصميم الأنظمة والحكم (`principal-judgment/`)](principal-judgment/README.md) | دروس `SLOs` والموازنة وتخطيط السعة ومقياس `CMS` + تمارين `ADR` والدفاع المفتوح |

- **ترابط المستويات الأربع الكبرى:** التأسيس ونمذجة النطاق والأدوات (**1–3**) ← التزامن والويب وأمن التطبيقات (**4–6** + جسر [`mini-cms`](capstones/mini-cms/README.md)) ← البرمجة منخفضة المستوى والأداء (**7–8**) ← التشفير والأنظمة والتحصين والتحقق الصوري (**9–12**).

## التأطير الصادق: ماذا يقدّم هذا المرجع، وما الذي لا يغني عنه؟

- **ما يقدّمه بصدق:** خريطة نظرية هندسية صارمة + مختبر عملي للأنظمة والأمن بلغة Rust 2024 (`rustc 1.100.1+`) يبني أساسًا تقنيًا متينًا في الذاكرة، التزامن، الويب، أمن التطبيقات، `unsafe` وواجهة الدوال الأجنبية (`FFI`)، الأداء، التشفير، والتحقق الصوري.
- **ما لا يضمنه وحده:** إتمام هذا المستودع **لا «يضمن» وحده** لقب `Principal Engineer` أو القبول في جهات أمنية/استخباراتية، كما أن إنهاء المستويين 5 و 6 **لا يعني أنك ستعيد بناء منظومة إدارة محتوى ضخمة عمرها عقود بسهولة** من الصفر.
- **الفجوة التي تحتاج خبرة حقيقية:** كفاءة مستوى `Principal` تتطلب أيضًا سنوات من التعامل مع حوادث الإنتاج الحقيقية، واتخاذ قرارات معمارية تحت قيود غامضة، وقيادة تقنية عبر الفرق — ولذلك أضفنا [مختبر الحكم الهندسي (`principal-judgment/`)](principal-judgment/README.md) و[مشروع الجسر `mini-cms`](capstones/mini-cms/README.md) بحدود نطاق واقعية.

## التقدير الزمني الواقعي للمسار (13 مستوى)

التقديرات التالية تفترض وتيرة دراسة واقعية قدرها **10–12 ساعة أسبوعيًا** تشمل قراءة الدروس، وحل مختبرات البداية الفاشلة عمدًا (`exercises/`)، وتنفيذ مشروع المرحلة ومراجعته:

| المستوى | الدروس | الساعات التقديرية | الأسابيع (10–12 س/أسبوع) |
| --- | --- | --- | --- |
| **1. الأساسيات ونموذج الذاكرة** | 8 | 28–36 ساعة | 3 أسابيع |
| **2. نمذجة النطاق والتجريد** | 8 | 30–38 ساعة | 3 أسابيع |
| **3. الأدوات والأخطاء والاختبارات والماكروز** | 8 | 28–36 ساعة | 3 أسابيع |
| **4. التزامن، الذرّيات، Tokio، والإجماع** | 7 | 36–46 ساعة | 3.5–4 أسابيع |
| **5. واجهات الويب، الاستدعاء البعيد `gRPC`، وقواعد البيانات** | 8 | 34–46 ساعة | 3.5–4 أسابيع |
| **6. أمن الويب والتطبيقات ومصفوفة OWASP** | 12 | 48–60 ساعة | 4–5 أسابيع |
| **7. `unsafe`، FFI، Miri، وفاحصات الذاكرة والخيوط** | 6 | 28–36 ساعة | 3 أسابيع |
| **8. الأداء، التحليل (`Profiling`)، والمعالجة المتجهية `SIMD`** | 5 | 24–32 ساعة | 2.5–3 أسابيع |
| **9. الشبكات الثنائية، والتشفير المقاوم للكم `PQC`** | 6 | 26–34 ساعة | 2.5–3 أسابيع |
| **10. أنظمة التشغيل، `no_std`، وبرامج النواة `eBPF`** | 5 | 24–32 ساعة | 2.5–3 أسابيع |
| **11. الهندسة العكسية، التحصين، وداخليات Linux** | 5 | 24–32 ساعة | 2.5–3 أسابيع |
| **12. التحقق الصوري ومشروع التخرج** | 5 | 26–36 ساعة | 2.5–3 أسابيع |
| **20. شبكات الحافة وبروتوكولات الإنترنت (مسار تخصّصي)** | 8 | 32–44 ساعة | 3–4 أسابيع |
| **المجموع التقديري (المسار الكامل 1 ← 12 + التخصّصي 20)** | **91** | **~388–508 ساعات** | **~38.5–44 أسبوعًا (9.5–11 شهرًا)** |

> يُضاف **25–40 ساعة** اختيارية لتنفيذ [مشروع الجسر `mini-cms`](capstones/mini-cms/README.md) بعد المستويين 5 و 6، و**20–30 ساعة** لمسار [تصميم الأنظمة والحكم الهندسي (`principal-judgment/`)](principal-judgment/README.md).

## النطاق الهندسي وما هو خارج النطاق

- **الأنظمة والتزامن والويب والأداء:** نموذج الذاكرة والملكية و`unsafe`/FFI/Miri، التزامن النظمي و`Tokio` والإجماع الموزَّع، واجهات الويب و`gRPC` وقواعد البيانات (`libsql`/Turso و`redb`)، والأداء و`SIMD`.
- **الأمن والهندسة العكسية والتشفير:** **أمن الويب ومصفوفة `OWASP`**، **الهندسة العكسية (`x86_64`/`ARM64`)**، **دفاعات الذاكرة والقنوات الجانبية**، و**التشفير ما بعد الكمّي (`PQC`) والمفاتيح (وحدة الأمان العتادية `HSM` ووحدة المنصة الموثوقة `TPM`/`PKCS#11`)**.
- **النواة والتحقق الصوري وسلسلة التوريد:** **Linux و`eBPF` وعزل العمليات (تقييد استدعاءات النظام عبر `seccomp` وتقييد المسارات عبر `Landlock` مع `Namespaces` و`Cgroups v2`)**، **الاختبار العشوائي (`Fuzzing`)**، **التحقق الصوري (`Kani`/`Verus`/`Creusot`)**، و**سلسلة التوريد (قائمة مكونات البرمجيات `SBOM` وإثبات مصدر البناء `SLSA`)**.
- **خارج النطاق (مستبعَد صراحةً):** تطوير الويب عبر `WebAssembly`، تطوير الألعاب (`Game Dev`)، تطبيقات سطح المكتب الرسومية (`Desktop GUI`)، وداخليات أنظمة `Windows Internals` و`macOS XNU` — حفاظًا على تركيز المسار الكامل على هندسة الأنظمة والأمن.

## كيف تستخدم هذا المرجع؟

> **معمارية «كل مستوى هو كورس بذاته» (`Standalone Course Per Level`):** يعمل المستودع بوضعَين متكاملين:
> - **المسار المتسلسل الكامل (13 مستوى: 1 ← 12 + المسار التخصّصي 20):** دراسة المستويات الثلاثة عشر (91 درسًا) بالتتابع لبناء كفاءة شاملة في الأنظمة والأمن وشبكات الحافة.
> - **الدخول المباشر المستقل:** لكل مستوى دليل `README.md` يحدّد الكفاءات وشروط الدخول وجدول الدروس وأوامر المختبرات (`examples/` و`exercises/` و`Miri`/`Kani`/`Verus`/`Creusot`) ومشروع المرحلة.

1. **اقرأ الدرس بتركيز عالي الإشارة** — ابدأ بالسطر الأول (القاعدة الجوهرية والآلية الداخلية)، ثم قارن المثال الصحيح بالخطأ القريب (`// ❌`) وراجع الخطأ الشائع.
2. **توقّع قبل فتح الإجابة** — قف عند قسم **توقّع النتيجة** وجرّب استنتاج المخرج بنفسك.
3. **طبّق التحدي عمليًا** عبر `cargo run` أو [Rust Playground](https://play.rust-lang.org/) قبل فتح الحل.
4. **حلّ المختبرات الفاشلة عمدًا** في [`exercises/README.md`](exercises/README.md) (بدءًا من [`exercises/ex-01-ownership/`](exercises/ex-01-ownership/) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership`)، ثم **افحص ووسّع المشاريع المرجعية الكاملة (Cargo Workspace)** في [`examples/README.md`](examples/README.md) عبر `cargo test --manifest-path examples/Cargo.toml`، وارجع إلى جدول [المصادر المعتمدة](#المصادر-المعتمدة) بوصفه مراسي توثيق وتحقق معيارية.

### الركائز الهندسية والتعليمية لتصميم المرجع

تدمج بنية هذا المرجع أربعة معايير هندسية وتعليمية عالمية داخل مسار متكامل واحد:

| الركيزة المرجعية | كيف تتجسّد عمليًا داخل هذا المرجع؟ |
| --- | --- |
| **CS50** | بناء النماذج الذهنية من المبادئ الأولى (الذاكرة، البايتات، المكدّس/الكومة، الشبكة)، أمثلة مقارنة (`// ❌`)، وأسئلة **توقّع النتيجة** قبل الكشف عن الحل. |
| **The Odin Project** | التعلّم القائم على البناء عبر **مشاريع مراحل عملية متكاملة (Milestone Projects)** قابلة للبناء والتشغيل والاختبار الآلي (`examples/level-*`) بمعيار تحقق قابل للقياس. |
| **CompTIA A+** | الربط المباشر بين البرمجيات والعتاد ونظام التشغيل والشبكات واستكشاف الأعطال: هرمية ذاكرة التخزين المؤقت والذاكرة الرئيسية، أنظمة ملفات Linux، `stdin`/`stdout`/`stderr` ورموز الخروج، ومكدّس الشبكة. |
| **AWS Certified Cloud Practitioner** | جاهزية وأمن السحابة الإنتاجية: `/healthz`/`/readyz`، خدمات Stateless، **IAM وأقل صلاحية**، قواعد بيانات مُدارة وطرفية (`libsql`/Turso)، **المسؤولية المشتركة**، وركائز المراقبة الثلاث (`OTLP`). |

---

## خريطة المستويات (13 مستوى — 91 درسًا)

### المستوى 1: الأساسيات الموحّدة ونموذج الذاكرة ([`level-01-foundations/`](level-01-foundations/README.md))

> **تسلسل مستقل ومكتفٍ بذاته (`1.1 ← 1.8`):** صُمِّم المستوى 1 ليكون كورسًا متكاملًا يُدرَس بالتتابع المباشر من **1.1** إلى **1.8** دون أي تأجيل لمستويات لاحقة: تأسيس المتغيرات والذاكرة والملكية والاستعارة (**1.1–1.4**)، ثم مدد الصلاحية مكتفية بذاتها (**1.5**)، ثم نصوص `UTF-8` والمسارات وأدوات التنقيح (**1.6–1.7**)، وختامًا التباين وفحص الإسقاط (**1.8**).

1. [1.1 المتغيرات، الثبات، والأنواع الأساسية](level-01-foundations/01-cargo-variables-and-types.md) — `let`/`mut`/Shadowing/`const`، الأنواع، وفيضان الأعداد
2. [1.2 الدوال، التعبيرات، والتحكم في المسار](level-01-foundations/02-functions-and-control-flow.md) — Expressions مقابل Statements، و `if`/`loop`/`while`/`for`
3. [1.3 نموذج الذاكرة والملكية](level-01-foundations/03-memory-model-and-ownership.md) — Stack مقابل Heap، و `Move`/`Copy`/`Clone` وتحرير الموارد التلقائي عبر `Drop` (`RAII`)
4. [1.4 الاستعارة والشرائح والسلاسل](level-01-foundations/04-borrowing-and-slices.md) — `&T`/`&mut T`، NLL، و `String`/`&str`/`&[u8]`
5. [1.5 مدد الصلاحية (Lifetimes)](level-01-foundations/05-lifetimes.md) — `'a`، قواعد Elision، ومعنى `T: 'static` الدقيق
6. [1.6 السلاسل النصية (`UTF-8`) ومسارات نظام التشغيل (`OsStr`, `Path`)](level-01-foundations/06-utf8-strings-and-os-paths.md) — `bytes()` مقابل `chars()` مقابل Graphemes، و `OsStr`/`PathBuf` بلا انهيارات
7. [1.7 أدوات اليوم الأول والتنقيح (`clippy`, `rustfmt`, `dbg!`, `lldb`/`gdb`)](level-01-foundations/07-day-one-tooling-and-debugging.md) — قراءة أخطاء `rustc`، `clippy`، `rustfmt`، `dbg!`، `RUST_BACKTRACE`، و `lldb`/`gdb`
8. [1.8 التباين والتوريث الفرعي لمدد الصلاحية (`Lifetime Subtyping & Variance`)](level-01-foundations/08-lifetime-variance.md) — `Covariant` و `Contravariant` و `Invariant` ولماذا `&'a mut T` ثابت في `T`

> **الدليل والتطبيق العملي:** [دليل المستوى 1](level-01-foundations/README.md) · المشاريع المرجعية: [`examples/level-01-basics/`](examples/level-01-basics/) و[`examples/level-01-log-scanner/`](examples/level-01-log-scanner/) و[`examples/level-01-borrow-lab/`](examples/level-01-borrow-lab/) · مختبر البداية: [`exercises/ex-01-ownership/`](exercises/ex-01-ownership/)

### المستوى 2: نمذجة النطاق والتجريد الصفري التكلفة ([`level-02-domain-and-abstractions/`](level-02-domain-and-abstractions/README.md))
1. [2.1 الهياكل، التعدادات، والأنواع الجبرية (ADTs)](level-02-domain-and-abstractions/01-structs-enums-and-adts.md) — `struct`، `enum`، `match` الشامل، `if let`، `let...else`، وتمرير `Result`/`?` الملموس
2. [2.2 التعميم، قيود السمات، والعموميات الثابتة](level-02-domain-and-abstractions/02-generics-and-trait-bounds.md) — `trait`، `#[derive(...)]`، الدوال العامة، `where`، `const generics`، `impl Trait`، `From`/`Into`، Turbofish `::<T>`، التطبيقات الشاملة (`Blanket Impls`)، وقاعدة اليتيم
3. [2.3 الأنواع المرتبطة وكائنات السمات](level-02-domain-and-abstractions/03-associated-types-and-trait-objects.md) — `type Item`/`type Error` (`TryFrom`) مقابل `Trait<T>`، و `&dyn Trait` و `vtable`
4. [2.4 المؤشرات الذكية والتعديل الداخلي](level-02-domain-and-abstractions/04-smart-pointers-and-interior-mutability.md) — `Deref`، `Box` (والأنواع العودية و `Box<dyn Trait>`)، `Rc`/`Weak`، `Cell`/`RefCell`، `UnsafeCell`، و `Cow<'a, T>`
5. [2.5 المكررات والدوال المغلقة](level-02-domain-and-abstractions/05-iterators-and-closures.md) — `Iterator` الكسول، وسمات `Fn`/`FnMut`/`FnOnce`
6. [2.6 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة](level-02-domain-and-abstractions/06-typestate-and-invariants.md) — `Parse, don't validate`، `PhantomData<fn() -> S>` ومنع تسرّب `!Send`، `#[repr(transparent)]`، والانتقالات الأفينية
7. [2.6ب تحصين `Typestate` بالسمات المختومة والباني المؤمَّن بالأنواع](level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md) — حدود الرؤية و `mod sealed`، `Typestate Builder`، وتحذيرات الإنتاج (`constant_time_eq`، منع `Clone`/`Deserialize` غير المحروس)
8. [2.7 هياكل البيانات، التعقيد الخوارزمي (`Big-O`)، والتجزئة الآمنة (`SipHash`)](level-02-domain-and-abstractions/07-collections-complexity-and-hashing.md) — `Vec`/`VecDeque`/`HashMap`/`HashSet`/`BTreeMap`/`BTreeSet`/`BinaryHeap`، `Entry API`، ومقاومة HashDoS

> **الدليل والتطبيق العملي:** [دليل المستوى 2](level-02-domain-and-abstractions/README.md) · المشروع المرجعي: [`examples/level-02-auth-fsm/`](examples/level-02-auth-fsm/) · مختبر البداية: [`exercises/ex-02-typestate/`](exercises/ex-02-typestate/)

### المستوى 3: أدوات الهندسة، معمارية الأخطاء، الاختبارات، والماكروز ([`level-03-tooling-errors-testing-macros/`](level-03-tooling-errors-testing-macros/README.md))
1. [3.1 Cargo ومساحات العمل (`Workspaces`)](level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md) — Feature Flags، توحيد التبعيات، Profiles، `Cargo.lock`، ووراثة Workspace
2. [3.2 هندسة الأخطاء ومعماريتها](level-03-tooling-errors-testing-macros/02-error-engineering.md) — `Result`، `?`، هرمية الأخطاء، و `thiserror` (للمكتبات) مقابل `anyhow` (للتطبيقات)
3. [3.2ب احتواء الذعر وأدوات التشخيص](level-03-tooling-errors-testing-macros/02b-panic-containment-and-diagnostics.md) — `catch_unwind`، `UnwindSafe`/`AssertUnwindSafe`، `resume_unwind`، `Backtrace`، `set_hook`، و `miette`/`ariadne`/`color-eyre`
4. [3.3 الاختبارات، المحاكاة (Mocking)، والتوثيق](level-03-tooling-errors-testing-macros/03-testing-and-documentation.md) — اختبارات الوحدة والتكامل و `rustdoc`، وتجهيزات الاختبار (Fixtures)، وتمهيد الاختبار الخصائصي
5. [3.4 الماكروز التصريحية (`macro_rules!` وبناء لغات `DSLs`)](level-03-tooling-errors-testing-macros/04-declarative-macros.md) — نحو التكرار، `Hygiene`، `$crate::`، قواعد التصدير، و `TT-Muncher`
6. [3.4ب الماكروز الإجرائية (`Procedural Macros`)](level-03-tooling-errors-testing-macros/04b-procedural-macros.md) — `Derive` (`split_for_impl`)، `Attribute` (`ItemFn`)، `Function-Like` (`syn::parse::Parse`)، و `syn::Error::new_spanned`
7. [3.5 سطر الأوامر، التدفقات، الملفات، العمليات، و `Serde`](level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md) — `BufReader`/`BufWriter`، `std::env`/`fs`، `Command` والأنابيب، `clap`، و `serde` (JSON/TOML/`postcard`)
8. [3.6 النشر على `Crates.io` والإصدارات الدلالية (`SemVer`)](level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md) — بيانات `Cargo.toml`، `cargo publish --dry-run`، قواعد `SemVer` و `#[non_exhaustive]`، و `docs.rs`

> **الدليل والتطبيق العملي:** [دليل المستوى 3](level-03-tooling-errors-testing-macros/README.md) · المشاريع المرجعية: [`examples/level-03-core-lib/`](examples/level-03-core-lib/) و[`examples/level-03-derive/`](examples/level-03-derive/) و[`examples/level-03-cli/`](examples/level-03-cli/) · مختبر البداية: [`exercises/ex-03-errors-and-macros/`](exercises/ex-03-errors-and-macros/)

### المستوى 4: التزامن النظمي، الذرّيات، Async مع **Tokio**، والإجماع الموزَّع ([`level-04-concurrency-and-tokio/`](level-04-concurrency-and-tokio/README.md))
1. [4.1 الخيوط، القنوات، وسمتا `Send`/`Sync`](level-04-concurrency-and-tokio/01-threads-channels-and-sync.md) — `thread::scope`، `sync_channel`، `Arc<Mutex/RwLock>`، وتجنّب Deadlocks
2. [4.2 الذرّيات وترتيب الذاكرة](level-04-concurrency-and-tokio/02-atomics-and-memory-ordering.md) — `Atomic*`، و `Relaxed` / `Acquire` / `Release` / `SeqCst`
3. [4.3 الأنماط الخالية من الأقفال (`CAS`, ABA, و `SpinLock`)](level-04-concurrency-and-tokio/03-lock-free-patterns.md) — المقارنة والتبديل (`compare_exchange_weak`)، `try_update`، Spinlock، ومشكلة تغيّر القيمة (`ABA`)
4. [4.4 داخليات `async`/`Future`، `Pin`، والمنفّذات (`Executor` و `Reactor`)](level-04-concurrency-and-tokio/04-async-internals-pin-and-executors.md) — `Poll`، `Waker`، `Pin`، وآلية عمل المنفّذات (Executors)
5. [4.5 وقت تشغيل `Tokio`: الأنماط، القنوات، والمزالق](level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md) — جدولة Work-Stealing و`LocalSet`، قنوات `mpsc`/`oneshot`/`broadcast`/`watch`، `select!`، الضغط العكسي (Backpressure)، وعزل المهام الحاجبة عبر `spawn_blocking`/`rayon`
6. [4.5ب طوابير المهام الدائمة وعمّال الإغلاق الآمن (`Transactional Outbox` و `WAL`)](level-04-concurrency-and-tokio/05b-durable-queues-and-graceful-workers.md) — `Transactional Outbox` (`PostgreSQL SKIP LOCKED` و`libsql`/`SQLite`)، عقود الإيجار والتسييج وطابور الرسائل الميتة (`DLQ`)، مجمّع `JoinSet`، وسجلّ الكتابة المسبقة `WAL` في `DurableJobStore`
7. [4.6 الإجماع الموزَّع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)](level-04-concurrency-and-tokio/06-distributed-consensus-and-dst.md) — انتخاب متعدد الدورات، نسخ السجلات (`AppendEntries`)، تسييج القراءة، والساعات والشبكات المُحاكاة ببذرة حتمية

> **الدليل والتطبيق العملي:** [دليل المستوى 4](level-04-concurrency-and-tokio/README.md) · المشاريع المرجعية: [`examples/level-04-loom/`](examples/level-04-loom/) و[`examples/level-04-tokio/`](examples/level-04-tokio/) · مختبر البداية: [`exercises/ex-04-atomics/`](exercises/ex-04-atomics/)

### المستوى 5: واجهات الويب، `gRPC`، `GraphQL`، وقواعد البيانات ([`level-05-web-and-databases/`](level-05-web-and-databases/README.md))

#### واجهات الويب، `gRPC`، `GraphQL`، وقواعد البيانات (5.1 – 5.2)

1. [5.1 واجهات الويب و `HTTP`: `Axum`, `hyper`, `reqwest`](level-05-web-and-databases/01-web-apis-axum-hyper-reqwest.md) — التوجيه غير المتزامن، المستخرجات والحالة المشتركة (`Arc`)، هندسة REST الإنتاجية (`Idempotency-Key`، `ETag`/`If-Match`، ترقيم المؤشر `Keyset`، `OpenAPI`/`utoipa`، `RFC 9457`)، و Timeouts/Backpressure
2. [5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower::Service` و `Layer`)](level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md) — الصيغة السلكية لـ Protobuf وتطور المخطط، أنماط gRPC الأربعة فوق HTTP/2 بـ `tonic`، بروتوكول **`gRPC-Web`** وتأطير `0x00`/`0x80` ومشاركة الموارد عبر الأصول `CORS`، وتكوين طبقات `tower`
3. [5.1ج `GraphQL` في Rust وتحصينه (`async-graphql`, `DataLoader`, وحدود الاستعلام)](level-05-web-and-databases/01c-graphql-in-rust-and-security.md) — النموذج الذهني لـ GraphQL مقابل REST وgRPC، `async-graphql` (Code-First)، حل مشكلة `N+1` بـ `DataLoader` على نطاق الطلب، وتحصين الإنتاج (العمق، التعقيد، الأسماء المستعارة، المقاطع الدائرية، `Persisted Queries`، تفويض الحقول، وتعطيل `Introspection`)
4. [5.2 قواعد البيانات والتخزين الموثوق: `sqlx`, `libsql` (Turso), `Diesel`, `redb`](level-05-web-and-databases/02-databases-sqlx-libsql-diesel.md) — SQL المفحوص وقت الترجمة مقابل ORM مقابل `libsql`/Turso (SQLite مدمج غير متزامن مع النسخ المضمَّنة والمزامنة) مقابل `redb` (Rust نقي وضمانات المعاملات `ACID`)، مجمّع الاتصالات، Migrations، ومنع SQL Injection

#### المصادقة، مفاتيح API، القوالب والجلسات، والتحصين الإنتاجي (5.3 – 5.5)

5. [5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و `PKCE` و `OIDC` و `JWT` و `PASETO`](level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) — `OAuth 2.0` مع إثبات تبادل الرمز `PKCE (S256)` (`RFC 6749`/`7636`/`9700`)، و`OIDC` (`ID Token` ومجموعة المفاتيح العامة `JWKS` مع `kid` و`state`/`nonce`)، ورموز الويب `JWT` مقابل الرموز الأمنية `PASETO v4`، ومستخرجات `Axum`/`Tower` بـ `Typestate` المختوم
6. [5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md) — البنية الثلاثية ووسم مصادقة الرسالة `HMAC-SHA256(pepper, PAE)`، التحقق `MAC-First` ثابت الزمن، التدوير بلا توقف، والمصفوفة المقارنة لأساليب الوصول السبعة (`HMAC`، إثبات الحيازة `DPoP`، التوثيق المتبادل `mTLS`، مصادقة الويب `WebAuthn`، و`Webhooks`)
7. [5.4 القوالب ورفع الملفات والجلسات في الويب](level-05-web-and-databases/04-templates-uploads-and-sessions.md) — القوالب والترميز التلقائي و`ammonia`، رفع الملفات الآمن بالبايتات السحرية، والجلسات الخادمية وتدويرها عند الدخول
8. [5.5 دليل التحصين المتقدّم للإنتاج في المستوى 5](level-05-web-and-databases/advanced-hardening.md) — `Double-Boxing`، ترتيب طبقات `tower`، `gRPC-Web`/`GraphQL`، `redb` وقيود السمات العليا `HRTB` وترحيلات `Expand-and-Contract`، وترميز ما قبل المصادقة `PAE`/`JWKS`/`KeyedTtlStore`

> **الدليل والتطبيق العملي:** [دليل المستوى 5](level-05-web-and-databases/README.md) · المشروع المرجعي: [`examples/level-05-web-db/`](examples/level-05-web-db/) · مختبر البداية: [`exercises/ex-05-web-db/`](exercises/ex-05-web-db/) · جسر ما بعد 5 و 6: [`capstones/mini-cms/`](capstones/mini-cms/README.md)

### المستوى 6: أمن الويب وثغرات التطبيقات و `OWASP` بلغة Rust ([`level-06-web-and-application-security/`](level-06-web-and-application-security/README.md))

#### الهوية والمصادقة (6.1 – 6.1ج)

1. [6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)](level-06-web-and-application-security/01-authentication-identity-and-ato.md) — تجاوز التسجيل والتلاعب بالاستجابة، ثغرات `JWT` وتأكيدات `SAML`/Okta متعدد المستأجرين، الاستيلاء الاستباقي (`Pre-Hijacking`)، تسريب `OAuth/OIDC`، التخمين، تثبيت الجلسة، وتجاوز المصادقة متعددة العوامل `MFA` مع `Typestate`
2. [6.1ب المصادقة الحديثة والتحصين ضد استهداف كلمات المرور و`MFA` (`WebAuthn`, `Argon2id` & `MFA Pitfalls`)](level-06-web-and-application-security/01b-passkeys-argon2id-and-mfa-hardening.md) — `WebAuthn`/`FIDO2`/`Passkeys` (`webauthn-rs`)، خوارزمية تجزئة كلمات المرور `Argon2id`+`Pepper`+`HIBP k-Anonymity`، كشف تعداد المستخدمين و`Password Spraying`، ومزالق `MFA` و`RFC 8628`
3. [6.1ج استرداد الحسابات والهوية المؤسسية (`Account Recovery`, `ActionTicket<K>` & `Enterprise M2M`)](level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md) — استرداد الحساب وفصل نطاق الرموز (`ActionTicket<K>`)، الروابط السحرية (`POST`) و`CVE-2026-55075`، `Remember-Me`، وهوية `M2M`/المؤسسات (`API Keys`، `mTLS`/`DPoP`، `RFC 9207`، إدارة الهويات `SCIM`، `Login-As`، المصادقة بالتذاكر `Kerberos`/`LDAP` ومصادقة التحدّي `NTLM`، و`(iss, sub)`)

#### التفويض والدفاع عبر المتصفح (6.2 – 6.3)

4. [6.2 التفويض والتحكم بالوصول وتسريب البيانات (`BAC`, `IDOR`, `BOLA` & Data Exposure)](level-06-web-and-application-security/02-authorization-idor-and-data-exposure.md) — `IDOR` وكسر التفويض على مستوى الكائن (`BOLA`) وكسر تفويض الوظيفة `BFLA`، لوحات الإدارة، عزل `tenant_id`، `Mass Assignment` (`#[serde(deny_unknown_fields)]`)، تصدير `CSV`، تسريب الأسرار (`Secret<T>`)، `.env`/`.git`، وتجريد البيانات الوصفية `EXIF`
5. [6.2ب نماذج التفويض المتقدّمة ومحرّكات السياسات (`RBAC`، `ABAC`، `ReBAC` & `Policy Engines`)](level-06-web-and-application-security/02b-rbac-abac-rebac-and-policy-engines.md) — إغلاق `BFLA` بالرفض الافتراضي، نماذج التحكم بالوصول المبني على الأدوار (`RBAC`) والسمات (`ABAC`) والعلاقات (`ReBAC`)، محرّكات السياسات (`Cedar`/`OPA`)، ومحاذاة الأمان على مستوى الصف (`PostgreSQL RLS`)
6. [6.3 تزوير الطلبات عبر المواقع والدفاع متعدد الطبقات (`Deep CSRF`, `Clickjacking`, `CORS` & `CSWSH`)](level-06-web-and-application-security/03-csrf-clickjacking-cors-and-cswsh.md) — `Form`/`JSON`/`Login` CSRF، `CSRF → ATO`، `CSWSH`، رمز `HMAC-Signed Session-Bound Double-Submit`، `SameSite`، `Fetch Metadata`، `CORS` الصارم، و`frame-ancestors 'none'`

#### الحقن، هجمات البروتوكولات، البنية التحتية، ومصفوفة `OWASP` (6.4 – 6.7)

7. [6.4 الحقن وتنفيذ الشيفرات ورفع الملفات (`SQLi`, `SSTI`, `XSS`, `XXE`, `Deserialization` & `ReDoS`)](level-06-web-and-application-security/04-injection-xss-file-upload-and-parsing.md) — `Blind SQLi`، `NoSQL`/`LDAP`، حقن القوالب `SSTI` (`Askama`)، `Command Injection`، `XXE`، `Path Traversal`/`Zip Slip`، البرمجة النصية عبر المواقع `XSS` (`SVG`/سياسة أمان المحتوى `CSP`/جدار الويب `WAF`)، `Magic Bytes`، و`regex` الخطي ضد `ReDoS`
8. [6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)](level-06-web-and-application-security/05-protocol-ssrf-and-request-smuggling.md) — تزوير الطلبات من جهة الخادم `SSRF` (`IMDSv2` و`DNS Rebinding` بـ `SocketAddr` مثبَّت وحظر `IPv4-mapped IPv6`)، و`HTTP Request Smuggling` (`CL.TE`/`TE.CL`/`H2.CL`/`HTTP/3` وصرامة `RFC 9112/9113`)
9. [6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ ومنطق الأعمال (`Web Cache Poisoning`, `Race Conditions` & `Business Logic`)](level-06-web-and-application-security/05b-cache-poisoning-and-race-conditions.md) — `Cache Poisoning`/`Deception` وتدافع الذاكرة المخبأة (`Singleflight`)، وسباقات الحزمة الواحدة وفجوة زمن الفحص والاستخدام `TOCTOU` بـ `AtomicU64` CAS و`Idempotency`
10. [6.5ج هجمات التوجيه وإشعارات الويب وأمن `GraphQL` (`Host Injection`, `Open Redirect`, `Webhooks` & `GraphQL`)](level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md) — `Host Injection`، `Open Redirect` (`/%5cevil.com`)، `CSPT`، تلوّث المعاملات (`HPP`/`SSPP`)، `Webhooks` (`HMAC`+`nonce`)، وأمن `GraphQL`
11. [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)](level-06-web-and-application-security/06-infrastructure-dos-and-patch-bypass.md) — `Subdomain Takeover`، `IIS Tilde (~1)`، منع `panic!`/`HashDoS` (`SipHash`)/`Zip Bombs`/`Slowloris` (`tower_http`)، وهندسة منع `Patch Bypass`
12. [6.7 مصفوفة `OWASP` الشاملة (2020–2026) — 70 ثغرة وربطها بالدفاع المعماري في Rust](level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md) — 70 ثغرة عبر 7 إصدارات (`Web 2021`، التكامل المستمر `CI/CD`، `Kubernetes`، `API 2023`، `LLM/GenAI`، `OWASP Top 10:2025`، و`Agentic 2026 ASI01–ASI10`) مربوطة بدفاعات Rust المعمارية

> **الدليل والتطبيق العملي:** [دليل المستوى 6](level-06-web-and-application-security/README.md) · المشروع المرجعي: [`examples/level-06-web-security/`](examples/level-06-web-security/) (بما فيها `modern_auth` للدرسين 6.1ب–6.1ج) · مختبر البداية: [`exercises/ex-06-web-security/`](exercises/ex-06-web-security/) (بما فيها `modern_auth`) · جسر ما بعد 5 و 6: [`capstones/mini-cms/`](capstones/mini-cms/README.md)

### المستوى 7: البرمجة منخفضة المستوى، `unsafe`، FFI، Miri، وفاحصات الذاكرة والخيوط ([`level-07-unsafe-ffi-and-miri/`](level-07-unsafe-ffi-and-miri/README.md))
1. [7.1 المؤشرات الخام وثوابت السلامة](level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md) — `*const T`/`*mut T` وحدّ `one-past-the-end`، `NonNull<T>` (تحسين المؤشر الصفري `NPO` والتغاير)، `MaybeUninit<T>` (`undef`/`poison`)، قدرات `unsafe` الخمس، و Validity مقابل Safety
2. [7.2 الترادف ونموذج Stacked/Tree Borrows](level-07-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md) — `noalias`، Provenance وواجهات **Strict Provenance** (`addr`/`with_addr`/`map_addr`/`without_provenance`)، `&raw mut`، و `UnsafeCell<T>`
3. [7.3 التكامل مع C و ABI](level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md) — الواجهة الثنائية للتطبيق (`unsafe extern "C"` و`#[repr(C)]`)، `CStr`/`CString`، المقابض المعتمة (`OpaqueHandle`)، فك ترميز التعداد بـ `TryFrom`، ردود النداء (`Option<extern "C" fn>`)، و`catch_unwind`
4. [7.4 المخصصات المخصصة والتحقق بـ Miri](level-07-unsafe-ffi-and-miri/04-custom-allocators-and-miri.md) — `GlobalAlloc`، `Layout`، `MaybeUninit`، وكشف السلوك غير المعرّف (`UB`) بـ `cargo miri`
5. [7.5 فاحصات الذاكرة والخيوط (`ASan`/`TSan`/`MSan`)، التتبع المهيكَل (`tracing`)، وتفريغ الذاكرة (`Core Dumps`)](level-07-unsafe-ffi-and-miri/05-sanitizers-tracing-and-core-dumps.md) — فاحصات الذاكرة والخيوط في بنية التحسين الخلفية (`LLVM`) عبر FFI، `tracing`/`tracing-subscriber`، و Core Dumps
6. [7.6 قواعد `unsafe` و FFI والمتانة في إصدار Rust 2024](level-07-unsafe-ffi-and-miri/06-rust-2024-edition-features.md) — `unsafe extern "C"` (`safe fn`/`unsafe fn`)، سمات `#[unsafe(no_mangle|export_name|link_section)]`، `unsafe_op_in_unsafe_fn`، `static_mut_refs` و `&raw`، `std::env::set_var`/`remove_var`، وارتداد النوع `!`

> **الدليل والتطبيق العملي:** [دليل المستوى 7](level-07-unsafe-ffi-and-miri/README.md) · المشروع المرجعي: [`examples/level-07-unsafe-miri/`](examples/level-07-unsafe-miri/) · مختبر البداية: [`exercises/ex-07-unsafe-ffi/`](exercises/ex-07-unsafe-ffi/)

### المستوى 8: الأداء، التحليل (`Profiling`)، و **SIMD** ([`level-08-performance-profiling-simd/`](level-08-performance-profiling-simd/README.md))
1. [8.1 تخطيط الذاكرة، محلية الذاكرة المخبأة، التشارك الزائف، و `SoA` مقابل `AoS`](level-08-performance-profiling-simd/01-memory-layout-and-cache-locality.md) — هيكل المصفوفات مقابل مصفوفة الهياكل، `#[repr(C)]`، المحاذاة، Niche Optimization، و False Sharing
2. [8.2 التحليل (Profiling) والقياس الدقيق](level-08-performance-profiling-simd/02-profiling-and-benchmarking.md) — `perf`، Flamegraphs، `criterion`، و `std::hint::black_box`
3. [8.3 التحسين الصفري التخصيص والمسارات الساخنة](level-08-performance-profiling-simd/03-zero-allocation-and-hot-paths.md) — إعادة استخدام المخازن (`clear()`), `Cow`، و `#[inline]`/`#[cold]`
4. [8.4 المعالجة المتجهية (`SIMD`)](level-08-performance-profiling-simd/04-simd-vectorization-and-intrinsics.md) — Auto-Vectorization، `std::simd` المحمول، وتعليمات العتاد `std::arch` وشروط المحاذاة والسلامة
5. [8.5 محلّلات `SIMD` والأقنعة البتّية والماسحات بلا تفرّع (`simdjson` / `gigatoken` / `simdxml`)](level-08-performance-profiling-simd/05-simd-parsers-bitmasks-and-branchless-scanners.md) — تصنيف 64 بايت بـ **AVX2** (جداول Nibble عبر `_mm256_shuffle_epi8`) والتوازي داخل سجل واحد `SWAR` (`u64`)، قناع التهريب بلا تفرّع (`compute_escaped_mask_u64`)، `PCLMULQDQ` مقابل `prefix_xor_u64`، دوران `trailing_zeros()`/`blsr`، وشريط `Flat Tape` صفري النسخ (`&[u8]`)

> **الدليل والتطبيق العملي:** [دليل المستوى 8](level-08-performance-profiling-simd/README.md) · المشروع المرجعي: [`examples/level-08-performance/`](examples/level-08-performance/) · مختبر البداية: [`exercises/ex-08-perf-swar/`](exercises/ex-08-perf-swar/)

### المستوى 9: الشبكات عالية الموثوقية، التشفير، والأمن ما بعد الكمّي ([`level-09-networking-crypto-and-pqc/`](level-09-networking-crypto-and-pqc/README.md))
1. [9.1 البروتوكولات الثنائية والتحليل الصفري النسخ](level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md) — `&'a [u8]`، `split_at_checked`، Endianness، وسقوف الذاكرة ضد DoS
2. [9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار](level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md) — التشفير المصادَق مع بيانات مرتبطة `AEAD`/Hashing، `subtle` Constant-Time، و `write_volatile` / `zeroize`
3. [9.2ب أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و`PKCE S256`)](level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md) — الصيغ السلكية لـ `JOSE` والتوقيع الرقمي، تثبيت الخوارزمية و`kid`/تدوير `JWKS`، تأطير `PAE` و`PASETO v4.local`/`v4.public`، و`PKCE S256` بزمن ثابت
4. [9.3 التهديدات الكمّية والتشفير ما بعد الكمّي (`PQC`)](level-09-networking-crypto-and-pqc/03-quantum-threats-and-post-quantum-crypto.md) — خوارزميتا **Shor** و **Grover**، **HNDL**، معايير NIST (تغليف المفاتيح **ML-KEM** / التوقيع الرقمي الشبكي **ML-DSA** / التوقيع بالتجزئة **SLH-DSA**)، والهجين **X25519 + ML-KEM-768**
5. [9.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد](level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md) — libFuzzer، `Cargo.lock`، RustSec/`cargo-audit`/`cargo-deny`/`cargo-vet`، Reproducible Builds، و `#![forbid(unsafe_code)]`
6. [9.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF64`) وآلات الشيفرة الوسيطة الآمنة](level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md) — تحليل صفري النسخ لـ `ELF64` وآلات شيفرة وسيطة محمية بسقوف الوقود والمكدس والفيضان

> **الدليل والتطبيق العملي:** [دليل المستوى 9](level-09-networking-crypto-and-pqc/README.md) · المشروعان المرجعيان: [`examples/level-09-crypto-pqc/`](examples/level-09-crypto-pqc/) و[`examples/level-09-fuzz/`](examples/level-09-fuzz/) · مختبر البداية: [`exercises/ex-09-constant-time/`](exercises/ex-09-constant-time/)

### المستوى 10: أنظمة التشغيل، `no_std`، و **eBPF** ([`level-10-os-nostd-and-ebpf/`](level-10-os-nostd-and-ebpf/README.md))
1. [10.1 البرمجة بدون مكتبة قياسية (`#![no_std]` و `alloc`)](level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md) — `core` مقابل `alloc` مقابل `std`، `#[panic_handler]`، و `FixedBuf`
2. [10.2 العتاد، `MMIO`، والمقاطعات](level-10-os-nostd-and-ebpf/02-mmio-volatile-and-interrupts.md) — سجلات العتاد المربوطة بالذاكرة (`read_volatile`/`write_volatile`)، حواجز الوصول المباشر للذاكرة `DMA Fences`، والأقسام الحرجة للمقاطعات
3. [10.2ب طبقة تجريد العتاد المحمولة (`embedded-hal`)](level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md) — سمات `OutputPin`/`SpiDevice` لمشغّلات محمولة عبر `nrf-hal` و `rppal` واختبارها بـ Mock
4. [10.3 استدعاءات النظام (`Syscalls`) وعزل العمليات (`Sandboxing`)](level-10-os-nostd-and-ebpf/03-syscalls-and-sandboxing.md) — Syscalls، `OwnedFd` (I/O Safety)، و `seccomp-bpf`/Landlock/`cap-std`
5. [10.4 تقنية **eBPF** ومراقبة النواة والشبكة بلغة Rust (`aya`)](level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md) — فحص الحزم عبر مسار البيانات السريع (`XDP`/`TC`)، تتبع استدعاءات النظام (Syscalls) وكشف الاختراق بـ `aya` وقيود مدقّق eBPF

> **الدليل والتطبيق العملي:** [دليل المستوى 10](level-10-os-nostd-and-ebpf/README.md) · المشروع المرجعي: [`examples/level-10-nostd/`](examples/level-10-nostd/) · مختبر البداية: [`exercises/ex-10-nostd-mmio/`](exercises/ex-10-nostd-mmio/)

### المستوى 11: الهندسة العكسية، التحصين العتادي، داخليات Linux، وسلسلة التوريد ([`level-11-reverse-engineering-and-hardening/`](level-11-reverse-engineering-and-hardening/README.md))
1. [11.1 الهندسة العكسية ولغة التجميع (`x86_64` / `ARM64`)](level-11-reverse-engineering-and-hardening/01-reverse-engineering-and-assembly.md) — `objdump`/`cargo-show-asm`/Ghidra، اتفاقيات الاستدعاء (`System V AMD64`/`AAPCS64`)، إطارات المكدس، وتحليل ثنائيات Rust المجرَّدة
2. [11.2 دفاعات استغلال الذاكرة والقنوات الجانبية (`ASLR`, `PIE`, `CFI`, `Spectre`)](level-11-reverse-engineering-and-hardening/02-memory-mitigations-and-side-channels.md) — `ASLR` والتنفيذ المستقل عن الموضع `PIE` ومنع التنفيذ `NX` و`Stack Canaries` وسلامة تدفّق التحكّم `CFI` و`Shadow Stack`، ومقاومة القنوات الجانبية وتوقيت ذاكرة التخزين المؤقت
3. [11.3 النقل الآمن (`TLS 1.3`, `QUIC`, `Noise`) وإدارة المفاتيح العتادية (`HSM` / `TPM` / `PKCS#11`)](level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md) — `rustls`، `quinn`، `snow`، وإبقاء المفاتيح الخاصة داخل العتاد عبر مقابض توقيع معتمة
4. [11.4 داخليات Linux المتقدمة (`io_uring`, `Namespaces`, `Cgroups v2`)](level-11-reverse-engineering-and-hardening/04-advanced-linux-internals-io-uring-and-isolation.md) — حلقات الإدخال/الإخراج `SQ`/`CQ` فائقة الإنتاجية، وعزل الحاويات بـ `Namespaces` و `Cgroups v2` مع `seccomp`/Landlock
5. [11.5 أمن سلسلة التوريد المتقدم (`SBOM`, `SLSA`) والمراقبة الموزَّعة (`OpenTelemetry`)](level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md) — `cargo-auditable`، قوائم CycloneDX/SPDX، إثبات مصدر `SLSA`/Sigstore، وتصدير `tracing` عبر `OTLP`

> **الدليل والتطبيق العملي:** [دليل المستوى 11](level-11-reverse-engineering-and-hardening/README.md) · المشروع المرجعي: [`examples/level-11-security/`](examples/level-11-security/) · مختبر البداية: [`exercises/ex-11-hardening/`](exercises/ex-11-hardening/)

### المستوى 12: التحقق الصوري، البرهان الرياضي، ومشروع التخرج المعماري ([`level-12-formal-verification-and-capstone/`](level-12-formal-verification-and-capstone/README.md))
1. [12.1 الاختبار الخصائصي (`proptest`)](level-12-formal-verification-and-capstone/01-property-based-testing-proptest.md) — الاستراتيجيات، Shrinking، وخصائص Roundtrip و Idempotence و Oracle
2. [12.2 فحص النماذج المحدود بـ **Kani**](level-12-formal-verification-and-capstone/02-bounded-model-checking-kani.md) — `#[kani::proof]`، `kani::any()`، `kani::assume`/`assert!`، و `#[kani::unwind]`
3. [12.3 التحقق الاستنتاجي والعقود الصورية (**Verus** / **Creusot** / **Prusti**)](level-12-formal-verification-and-capstone/03-deductive-verification-verus-creusot-prusti.md) — `requires`/`ensures`/`invariant`/`decreases`، وكود Ghost/`spec fn`
4. [12.4 تصميم الثوابت الموجَّه بالبرهان](level-12-formal-verification-and-capstone/04-proof-oriented-invariant-design.md) — عزل النواة النقية، الثوابت المحروسة بالنوع، وهرم الثقة (Assurance Pyramid)
5. [12.5 مشروع التخرج المعماري (`Principal Systems & Security Capstone`)](level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md) — دمج المستويات الاثني عشر في نواة بروتوكول وطابور حلقي عالي الموثوقية

> **الدليل والتطبيق العملي:** [دليل المستوى 12](level-12-formal-verification-and-capstone/README.md) · المشروع المرجعي: [`examples/level-12-verification/`](examples/level-12-verification/) (وسكربت [`verify_formal.sh`](examples/level-12-verification/verify_formal.sh)) · مختبر البداية: [`exercises/ex-12-invariants/`](exercises/ex-12-invariants/)

### المستوى 20: شبكات الحافة وبروتوكولات الإنترنت ([`level-20-network-edge-and-protocols/`](level-20-network-edge-and-protocols/README.md))
1. [20.1 العنونة وطبقة الربط وترجمة العناوين](level-20-network-edge-and-protocols/01-ip-link-and-addressing.md) — `IPv4`/`IPv6`، `CIDR`، `ARP`/`NDP`، `ICMP`/`PMTUD`، `DHCP`، و`NAT`/`CGNAT`
2. [20.2 التوجيه العالمي، أسماء النطاقات، وحافة الشبكة](level-20-network-edge-and-protocols/02-routing-dns-and-edge.md) — `BGP`/`RPKI`، `Anycast`، محلّل `DNS`/`DNSSEC`، وهندسة `CDN`
3. [20.3 بروتوكولات النقل الحديثة](level-20-network-edge-and-protocols/03-transport-tcp-udp-and-quic.md) — بروتوكول التحكم في النقل (`TCP`) و`SYN Cookies`، وبروتوكول حزم البيانات الخفيف (`UDP`)، و`QUIC` (`RFC 9000` و`0-RTT`)
4. [20.4 بروتوكولات الويب والوسيط العكسي وموازن الأحمال](level-20-network-edge-and-protocols/04-http-proxies-and-load-balancing.md) — `HTTP/1.1` (`CL.TE`/`TE.CL`)، `HTTP/2` (`Rapid Reset`)، `HTTP/3`، الوسيط العكسي، وموازن `P2C`
5. [20.5 أمان طبقة النقل، التشفير ما بعد الكمّي، والأنفاق المشفّرة](level-20-network-edge-and-protocols/05-tls-pqc-and-tunnels.md) — `TLS 1.3`، `X25519MLKEM768`، `WireGuard`، `OpenVPN`، `IPsec`، و`WARP`/تغليف الأنفاق `MASQUE`
6. [20.6 الجدار الناري، جدار تطبيقات الويب، والثقة الصفرية](level-20-network-edge-and-protocols/06-zero-trust-firewall-waf-and-gateway.md) — `Stateful Firewall` (`Conntrack`)، `WAF`، `Zero-Trust Access`، و`Outbound Gateway`
7. [20.7 استدعاء الإجراء البعيد وبروتوكول النشر الخفيف](level-20-network-edge-and-protocols/07-rpc-grpc-xmlrpc-and-mqtt.md) — `RPC`، `XML-RPC`/`XXE`، `gRPC`/`Protobuf`، و`MQTT` (`QoS 0/1/2` و`ACL`)
8. [20.8 بدائيات السحابة والحافة: الطوابير وسير العمل وتخزين `S3`](level-20-network-edge-and-protocols/08-cloud-edge-queues-workflows-and-s3.md) — الطوابير و`DLQ`، سير العمل الدائم و`Saga`، وتخزين الكائنات `S3` وتوقيع `SigV4`

> **الدليل والتطبيق العملي:** [دليل المستوى 20](level-20-network-edge-and-protocols/README.md) · المشروع المرجعي: [`examples/level-20-network-edge/`](examples/level-20-network-edge/) · مختبر البداية: [`exercises/ex-20-network-edge/`](exercises/ex-20-network-edge/)

### حزم البدائيات المشتركة في مساحة العمل (16 حزمة مشتركة)

توفّر مساحة عمل [`examples/`](examples/README.md) **16 حزمة بدائيات مشتركة** تُعيد استخدامها المستويات والمختبرات لمنع التكرار وتوحيد ضمانات الأمان (`#![forbid(unsafe_code)]` على جميع جذور الحزم الآمنة بما فيها `examples/*.rs` و `benches/*.rs` و `build.rs` والوحدات الفرعية، أو حدود `unsafe` معزولة ومُدقّقة بـ `Miri` و `ex-guard-audit` بلا بوابات `unsafe fn` آمنة):

| الحزمة المشتركة | النطاق والوظيفة الأساسية |
| --- | --- |
| [`authority-primitives`](examples/authority-primitives/) | تحليل والتحقق صفري النسخ من المضيفين والسلطات (`AuthorityHost`، `AuthorityPolicy` المختومة، `ValidatedAuthority`، و`HttpsIssuer`) |
| [`bounded-io-primitives`](examples/bounded-io-primitives/) | قراءة الأسطر المقيَّدة الحجم عبر `BufRead` (`for_each_bounded_line` و`DEFAULT_MAX_LINE_BYTES`) لمنع نفاد الذاكرة `OOM DoS` |
| [`checksum-primitives`](examples/checksum-primitives/) | مجاميع تدقيق `CRC-32` (`IEEE 802.3`) تحت `#![no_std]` بصفر تبعيات (`crc32_ieee` و`Crc32Ieee`) |
| [`graphql-guard-primitives`](examples/graphql-guard-primitives/) | حارس أمان `GraphQL` (`validate_selection_tree`، `validate_fragment_graph`، `ActorContext` المختوم، و`FieldAuthzPolicy`) |
| [`idempotency-primitives`](examples/idempotency-primitives/) | بدائيات مخزن التكافؤ فوق `ttl-store` (`IdempotencyStore`، `FingerprintedIdempotencyStore`، `IdempotencyConfig`، `IdempotencyLease`، `IdempotencyDecision`، `LeaseSettlementError`، و`IdempotencyError`) |
| [`media-primitives`](examples/media-primitives/) | التحقق صفري التخصيص من الوسائط وتجريد بياناتها الوصفية (`MediaFormat`، `SafeFilename`، `MediaLimits`، `ValidatedMedia`، و`strip_image_metadata`) |
| [`quic-varint-primitives`](examples/quic-varint-primitives/) | ترميز وفك ترميز أعداد `QUIC Varint` (`RFC 9000 §16`) دون تخصيص كومة (`QUIC_VARINT_MAX`، `encode_quic_varint`، و`decode_quic_varint`) |
| [`redact-primitives`](examples/redact-primitives/) | حجب الأسرار وتحليل السجلات صفري النسخ بـ `Cow<'a, str>` (`redact_secrets` و`safe_utf8_prefix` و`LogLevel`) |
| [`rl-alloc-counter`](examples/rl-alloc-counter/) | تنفيذ `GlobalAlloc` المعزول لاختبارات التخصيص الصفري (`CountingAllocator` و`assert_zero_allocs`) |
| [`rl-snippet-harness`](examples/rl-snippet-harness/) | أداة استخراج وتشغيل مقتطفات الدروس المشتركة بصفر تبعيات خارجية لتوحيد `build.rs` و`tests/lesson_snippets.rs` |
| [`rl-test-utils`](examples/rl-test-utils/) | مساعدات الاختبار في `#![no_std]` (`assert_send_sync`، `assert_copy`، `assert_zeroize_on_drop`، ومولّد `SplitMix64`) |
| [`secret-primitives`](examples/secret-primitives/) | نظافة الأسرار وتصفير الذاكرة والمقارنة ثابتة الزمن (`Secret<T>`، `SecretKeyBytes<N>`، `CtDigest32`، و`AesGcmNonceCounter`) |
| [`session-primitives`](examples/session-primitives/) | سجل الجلسات المعتمة ومحوّل القدرات المختوم فوق `ttl-store` (`BlindedSessionRegistry`، `AuthIssuer`، `SessionVerifier`، و`CapabilityVerifier`) |
| [`stack-buf-primitives`](examples/stack-buf-primitives/) | مخازن المكدّس في `#![no_std]` (`FixedBuf`، `FixedStr`، `FixedAscii`، و`volatile_zeroize` المقاوم لحذف الكتابات الميتة `DSE` والمدقّق بـ Miri) |
| [`token-primitives`](examples/token-primitives/) | بدائيات الرموز التشفيرية (`Base64url`، `CanonicalEd25519Key`، `SecretKey32<Domain>`، `PASETO v4.local`، `PKCE S256`، و`jwt`) |
| [`ttl-store`](examples/ttl-store/) | مخزن مدة البقاء `TTL` محصور السعة (`BoundedTtlStore`، `KeyedTtlStore`، `MonotonicKeyedTtlStore`، `MonotonicReplayStore`، `PendingWatermarkGuard`، `CheckedMonotonicCounter`، `FixedWindowLimiter`، و`SplitLockoutStore` مع `KeyBlinder` وسياسات `OverflowPolicy`) |

---

## المصادر المعتمدة

اعتمدت هذه الدورة على قائمة المصادر المنسّقة في ملف [`مصادر.txt`](مصادر.txt) مع مراجع هندسة النظم والأمن والتحقق الصوري الرسمية:

- **خارطة طريق مطوّر Rust البصرية (دون إنترنت):** ملف [`rust.pdf`](rust.pdf) يقدّم خارطة طريق بصرية متكاملة لمطوّر Rust تعمل دون اتصال بالإنترنت وتُكمِّل جميع الدروس العربية (91 درسًا) في هذا المستودع.

| المستوى | أبرز المصادر للتوسع والتطبيق |
| --- | --- |
| **المستوى 1** | [The Rust Book](https://doc.rust-lang.org/book/)، [Brown Rust Book](https://rust-book.cs.brown.edu/)، [Rust by Example](https://doc.rust-lang.org/rust-by-example/)، [Lifetime Misconceptions](https://github.com/pretzelhammer/rust-blog/blob/master/posts/common-rust-lifetime-misconceptions.md)، [Clippy](https://doc.rust-lang.org/clippy/)، [Rustlings](https://rustlings.rust-lang.org/)، [The Rust Reference](https://doc.rust-lang.org/reference/) |
| **المستوى 2** | [Effective Rust](https://effective-rust.com/)، [Rust Design Patterns](https://rust-unofficial.github.io/patterns/)، Rust for Rustaceans، [`std::collections` Guide](https://doc.rust-lang.org/std/collections/index.html)، [`LazyLock`](https://doc.rust-lang.org/std/sync/struct.LazyLock.html)/[`OnceLock`](https://doc.rust-lang.org/std/sync/struct.OnceLock.html)، [Too Many Linked Lists](https://rust-unofficial.github.io/too-many-lists/index.html)، [Exercism (مسار Rust بالعربية)](https://exercism.org/ar/tracks/rust/exercises) |
| **المستوى 3** | [The Cargo Book](https://doc.rust-lang.org/cargo/)، [The rustdoc Book](https://doc.rust-lang.org/rustdoc/)، [The Little Book of Rust Macros (`tlborm`)](https://lukaswirth.dev/tlborm/)، توثيق [`thiserror`](https://docs.rs/thiserror/) / [`anyhow`](https://docs.rs/anyhow/) / [`clap`](https://docs.rs/clap/) / [`serde`](https://serde.rs/)، [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/about.html) |
| **المستوى 4** | [Rust Atomics and Locks (Mara Bos)](https://mara.nl/atomics/foreword.html)، [The Asynchronous Programming in Rust Book](https://rust-lang.github.io/async-book/)، [Tokio Tutorial (`tokio.rs`)](https://tokio.rs/tokio/tutorial)، [Raft Paper](https://raft.github.io/raft.pdf)، [`turmoil`](https://docs.rs/turmoil) (DST) |
| **المستوى 5** | [`axum`](https://docs.rs/axum/) / [`hyper`](https://hyper.rs/) / [`tonic`](https://docs.rs/tonic/) / [`tower`](https://docs.rs/tower/)، [GraphQL](https://spec.graphql.org/) / [`async-graphql`](https://docs.rs/async-graphql/)، [`sqlx`](https://github.com/launchbadge/sqlx) / [`libsql`](https://docs.rs/libsql) / [`redb`](https://docs.rs/redb/)، [RFC 6749](https://datatracker.ietf.org/doc/html/rfc6749)/[9700](https://datatracker.ietf.org/doc/html/rfc9700)، [OIDC](https://openid.net/specs/openid-connect-core-1_0.html)، [PASETO](https://paseto.io/) |
| **المستوى 6** | [OWASP Top 10:2025](https://owasp.org/Top10/2025/) / [API 2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) / [ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)، [Cheat Sheets](https://cheatsheetseries.owasp.org/)، [PortSwigger](https://portswigger.net/web-security)، [WebAuthn](https://www.w3.org/TR/webauthn-2/)، [RFC 9112](https://datatracker.ietf.org/doc/html/rfc9112)/[9449](https://datatracker.ietf.org/doc/html/rfc9449)، [`argon2`](https://docs.rs/argon2/)/[`webauthn-rs`](https://docs.rs/webauthn-rs/) |
| **المستوى 7** | [The Rustonomicon](https://doc.rust-lang.org/nomicon/)، [The Rust Reference (ABI/Unsafe)](https://doc.rust-lang.org/reference/)، [The Rust 2024 Edition Guide](https://doc.rust-lang.org/edition-guide/rust-2024/)، [Miri Documentation](https://github.com/rust-lang/miri)، [Stacked Borrows](https://plv.mpi-sws.org/rustbelt/stacked-borrows/) / [Tree Borrows](https://perso.crans.org/vanille/treebor/)، [Rust Sanitizers](https://doc.rust-lang.org/beta/unstable-book/compiler-flags/sanitizer.html) & [`tracing`](https://docs.rs/tracing/) |
| **المستوى 8** | [The Rust Performance Book (`nnethercote`)](https://nnethercote.github.io/perf-book/)، [`criterion`](https://bheisler.github.io/criterion.rs/book/) & [`cargo-flamegraph`](https://github.com/flamegraph-rs/flamegraph)، [`std::simd`](https://doc.rust-lang.org/std/simd/) & [`core::arch`](https://doc.rust-lang.org/core/arch/)، [Intel Intrinsics Guide](https://www.intel.com/content/www/us/en/docs/intrinsics-guide/index.html)، [`simdjson`](https://github.com/simdjson/simdjson) (64-Byte AVX2 SIMD & [SWAR Bitmask Scanners](https://graphics.stanford.edu/~seander/bithacks.html)) |
| **المستوى 9** | [High Assurance Rust](https://highassurance.rs/)، معايير NIST PQC ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)/[204](https://csrc.nist.gov/pubs/fips/204/final)/[205](https://csrc.nist.gov/pubs/fips/205/final))، [RFC 7519](https://datatracker.ietf.org/doc/html/rfc7519)/[8725](https://datatracker.ietf.org/doc/html/rfc8725)، [PASETO v4](https://paseto.io/)، [RustCrypto](https://github.com/RustCrypto) ([`subtle`](https://docs.rs/subtle/)/[`zeroize`](https://docs.rs/zeroize/))، [Rust Fuzz Book](https://rust-fuzz.github.io/book/)، [`object`](https://docs.rs/object/) |
| **المستوى 10** | [Writing an OS in Rust](https://os.phil-opp.com/)، [Embedded Rust Book](https://docs.rust-embedded.org/book/)، [`embedded-hal`](https://docs.rs/embedded-hal/)، [Seccomp](https://docs.kernel.org/userspace-api/seccomp_filter.html) & [Landlock](https://docs.kernel.org/userspace-api/landlock.html)، [`rustix`](https://docs.rs/rustix/) / [`cap-std`](https://docs.rs/cap-std/)، [Aya Book](https://aya-rs.dev/book/) & [Linux eBPF/XDP](https://docs.kernel.org/bpf/index.html) |
| **المستوى 11** | [Inline Assembly](https://doc.rust-lang.org/reference/inline-assembly.html)، [Ghidra](https://ghidra-sre.org/)، [Exploit Mitigations](https://doc.rust-lang.org/rustc/exploit-mitigations.html)، [LLVM CFI](https://clang.llvm.org/docs/ControlFlowIntegrity.html)، [`rustls`](https://github.com/rustls/rustls)/[`quinn`](https://github.com/quinn-rs/quinn)/[Noise](https://noiseprotocol.org/)، [`io_uring`](https://kernel.dk/io_uring.pdf)/[cgroup-v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)، [SLSA](https://slsa.dev/)/[OTLP](https://opentelemetry.io/docs/languages/rust/) |
| **المستوى 12** | [High Assurance Rust](https://highassurance.rs/)، [Proptest Book](https://proptest-rs.github.io/proptest/intro.html)، [Kani Rust Verifier (AWS)](https://model-checking.github.io/kani/)، [Verus Guide](https://verus-lang.github.io/verus/guide/)، [Creusot](https://github.com/creusot-rs/creusot) & [Prusti User Guide](https://viperproject.github.io/prusti-dev/user-guide/) |
| **المستوى 20** | [RFC 4271](https://datatracker.ietf.org/doc/html/rfc4271) (`BGP`/`RPKI`/`DNSSEC`/`CGNAT`)، [RFC 9000](https://datatracker.ietf.org/doc/html/rfc9000) (`QUIC`/`HTTP/3`)، [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446) (`TLS 1.3`/`WireGuard`/`MASQUE`)، [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) (`Zero Trust`/`WAF`)، [MQTT v5.0](https://docs.oasis-open.org/mqtt/mqtt/v5.0/mqtt-v5.0.html) (`gRPC`/`MQTT`)، [AWS `SigV4`](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv4.html) (`S3`/`DLQ`) |

---

## الترخيص

هذا المستودع مرخّص بموجب **رخصة MIT** — راجع ملف [`LICENSE`](LICENSE) للتفاصيل الكاملة.
