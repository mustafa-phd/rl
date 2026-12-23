# المستوى 1: الأساسيات الموحّدة ونموذج الذاكرة في Rust (كورس مستقل بذاته)

**يبني هذا الكورس المستقل النموذج الذهني الدقيق لإدارة الذاكرة بلا جامع قمامة (GC) في Rust: الملكية (`Ownership`)، الاستعارة (`Borrowing`)، مدد الصلاحية (`Lifetimes`)، التباين (`Variance`)، نصوص `UTF-8` ومسارات نظام التشغيل، وأدوات التنقيح اليومية.**

> **كورس مستقل بذاته:** يمكنك إتمام هذا المستوى بالكامل من الصفر كدورة مكتفية بذاتها تقودك من أوامر `cargo` الأولى إلى فهم قواعد مدقّق الاستعارة (`Borrow Checker`) والتعايش العملي معه بمعيار **مهندس نظم وأمن رئيسي (Chief / Principal Systems & Security Engineer)**.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- التمييز الحتمي بين المكدّس (`Stack`) والكومة (`Heap`)، ونقل الملكية (`Move`) مقابل النسخ (`Copy`/`Clone`) والتدمير الحتمي (`Drop`/RAII).
- صياغة استعارات آمنة (`&T` و `&mut T`) دون تعارضات ترادف (`Aliasing`)، وفهم الاستعارات غير المعجمية (`NLL`) وتقسيم الشرائح (`split_at_mut`).
- قراءة وكتابة مدد الصلاحية (`'a`)، قواعد الإخفاء (`Lifetime Elision`)، المعنى الدقيق لـ `T: 'static`، وقواعد التباين (`Covariant`/`Contravariant`/`Invariant`) ولماذا `&'a mut T` ثابت في `T`.
- معالجة السلاسل النصية (`UTF-8`) دون انهيار عند حدود المحارف متعددة البايتات، والتحقق من مسارات نظام التشغيل (`OsStr`/`Path`/`Path::components()`) لمنع اجتياز المسار (`Path Traversal`).
- تشخيص الأخطاء بفعالية عبر رسائل `rustc`، و `clippy -D warnings`، و `rustfmt`، و `dbg!`، و `RUST_BACKTRACE`، و `lldb`/`gdb`.

---

## الدخول المستقل والمتطلبات المسبقة

- **لمن هذا الكورس؟** لمهندسي البرمجيات أو النظم أو الأمن (بأي خلفية لغة برمجة سابقة مثل C/C++/Python/Go) الراغبين في تأسيس صلب في نموذج ذاكرة Rust دون حشو.
- **المتطلبات المسبقة:** صفر معرفة مسبقة بلغة Rust؛ يكفي تثبيت `rustc` و `cargo` (إصدار مستقر حديث).
- **تثبيت بيئة Rust (`rustup`):** على Linux/macOS نفّذ أمر التثبيت الرسمي، ثم حدّث سلسلة الأدوات وتحقّق من الإصدارات:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup update
rustc --version
cargo --version
```
- **كيف تدرسه مستقلًا؟**
  - **خريطة التدرّج المتسلسل داخل الكورس (`1.1 ← 1.8` بلا تأجيل):** ادرس الدروس الثمانية بالترتيب المباشر دون الحاجة للانتقال إلى أي مستوى لاحق؛ إذ يبني كل درس على ما قبله مع تمهيدات ذاتية مدمجة عند أول استخدام: **الأساسيات والتحكم في المسار (`1.1–1.2`)** ← **الملكية والاستعارة (`1.3–1.4`)** ← **مدد الصلاحية (`1.5` مع تمهيد ذاتي لـ `struct`/`impl` والأنواع العامة والسمات والإغلاقات)** ← **نصوص `UTF-8` والمسارات وأدوات التنقيح (`1.6–1.7`)** ← **التباين وفحص الإسقاط (`1.8` مع تمهيد ذاتي لمؤشرات الدوال و`UnsafeCell` و`PhantomData`)**.
  - في كل درس: اقرأ القاعدة الجوهرية، قارن المثال الصحيح بالخطأ القريب (`// ❌`)، أجب عن **توقّع النتيجة** قبل فتحه، ثم حلّ التحدي.

---

## المنهج المرتّب (8 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 1.1 | [Cargo، المتغيرات، الثبات، والأنواع الأساسية](./01-cargo-variables-and-types.md) | الثبات الافتراضي (`let`/`mut`/Shadowing/`const`)، الأعداد الصحيحة والعشرية، وسلوك الفيضان في Debug مقابل Release. |
| 1.2 | [الدوال، التعبيرات، والتحكم في المسار](./02-functions-and-control-flow.md) | الفرق البنيوي بين Expressions و Statements، وتدفق التحكم عبر `if`/`loop`/`while`/`for` وقيم الإرجاع. |
| 1.3 | [نموذج الذاكرة والملكية](./03-memory-model-and-ownership.md) | تخطيط `Stack` مقابل `Heap`، دلالات `Move`/`Copy`/`Clone`، وتحرير الموارد الحتمي عبر `Drop` (RAII). |
| 1.4 | [الاستعارة والشرائح والسلاسل](./04-borrowing-and-slices.md) | قاعدة «مراجع مشتركة متعددة أو مرجع متغيّر واحد»، الاستعارات غير المعجمية (`NLL`)، والشرائح `&str`/`&[u8]`. |
| 1.5 | [مدد الصلاحية (`Lifetimes`)](./05-lifetimes.md) | ربط عمر المراجع عبر `'a`، قواعد `Elision` الثلاث، وتصحيح اللبس الشائع حول `T: 'static`. |
| 1.6 | [السلاسل النصية (`UTF-8`) ومسارات نظام التشغيل (`OsStr`, `Path`)](./06-utf8-strings-and-os-paths.md) | `bytes()` مقابل `chars()`، حدود المحارف (`is_char_boundary`)، وبناء مسارات محمية بـ `Path::components()`. |
| 1.7 | [أدوات اليوم الأول والتنقيح (`clippy`, `rustfmt`, `dbg!`, `lldb`/`gdb`)](./07-day-one-tooling-and-debugging.md) | قراءة تشخيصات `rustc`، فرض النظافة بـ `clippy`/`rustfmt`، وتتبع التنفيذ بـ `dbg!` و `lldb`/`gdb`. |
| 1.8 | [التباين والتوريث الفرعي لمدد الصلاحية (`Lifetime Subtyping & Variance`)](./08-lifetime-variance.md) | قواعد `Covariant` و `Contravariant` و `Invariant`، ولماذا يمنع `&'a mut T` التباين في `T` لحفظ السلامة. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزم المرجعية القابلة للتشغيل (`examples` — للمقارنة بعد الحل فقط)

> **تنبيه منهجي:** الحزم التالية **حزم مرجعية للمقارنة بعد الحل، لا بديلًا عن التنفيذ**؛ ابدأ دائمًا بتنفيذ مختبر البداية `ex-01-ownership` ومشروع المرحلة بنفسك قبل مراجعتها.

- ماسح السجلات الصفري التبعيات (مرجع مقارنة): [`../examples/level-01-log-scanner/`](../examples/level-01-log-scanner/)
- مختبر مدقّق الاستعارة المتعدد الوحدات (`Cow`، `RefCell`، تقسيم الشرائح، ومدد الصلاحية — مرجع مقارنة): [`../examples/level-01-borrow-lab/`](../examples/level-01-borrow-lab/)

```bash
cargo run --manifest-path examples/Cargo.toml -p level-01-log-scanner
cargo test --manifest-path examples/Cargo.toml -p level-01-log-scanner
cargo run --manifest-path examples/Cargo.toml -p level-01-borrow-lab
cargo test --manifest-path examples/Cargo.toml -p level-01-borrow-lab
```

### مختبر البداية العملي ومشروع المرحلة (`exercises` — 14 تمرينًا فاشلًا عمدًا)

- الحزمة: [`../exercises/ex-01-ownership/`](../exercises/ex-01-ownership/) وتضم **14 تمرينًا فاشلًا عمدًا** (الملكية، الاستعارة، قصّ `UTF-8`، `safe_join` بـ `Path::components()`، `take_field`، `Cow`، `RefCell`، `for<'a>`، و `IndexArena`)، إضافةً إلى ملف مشروع المرحلة `exercises/ex-01-ownership/src/milestone.rs` و**5 تمارين تشخيص أخطاء المترجم** في `exercises/ex-01-ownership/drills/`.

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** نفّذ ماسح السجلات غير المحلول في `exercises/ex-01-ownership/src/milestone.rs` (فحص نصوص عربية وإيموجي بـ `UTF-8` عبر `len()` و `chars().count()` و `char_indices()` و `is_char_boundary()` وبناء مسارات آمنة عبر `Path::components()` دون `unwrap()` على مدخلات خارجية)، وأكمل التمارين الـ 14، وأصلح **5 ملفات تشخيص لأخطاء المترجم** في `exercises/ex-01-ownership/drills/` — ثم قارن حلّك بالحزمتين المرجعيتين [`../examples/level-01-log-scanner/`](../examples/level-01-log-scanner/) و [`../examples/level-01-borrow-lab/`](../examples/level-01-borrow-lab/).
- **أمر معيار الإنجاز (يفشل على المستودع النظيف حتى تُكمل الحل بالكامل):**

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership \
  && cargo clippy --manifest-path exercises/Cargo.toml -p ex-01-ownership --all-targets -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع الاختبارات الـ 14 واختبارات مشروع المرحلة (`milestone.rs`) في `ex-01-ownership` بلا تعديل على تأكيدات الاختبار.
- [ ] تصلح جميع ملفات تشخيص أخطاء المترجم الـ 5 في `exercises/ex-01-ownership/drills/` وتفهم سبب كل خطأ (`E0382`/`E0502`/`E0597`).
- [ ] تستطيع شرح لماذا يرفض المترجم `&mut` مزدوجًا، ولماذا `&'a mut T` ثابت (`Invariant`) في `T`.
- [ ] تكتب شيفرة تقصّ نصوص `UTF-8` وتفحص مسارات الملفات دون أي `panic!` أو ثغرة `Path Traversal`.
- [ ] يمر مشروعك بـ `cargo clippy --manifest-path exercises/Cargo.toml -p ex-01-ownership --all-targets -- -D warnings` بصفر تحذيرات.

---

## التنقّل

- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 2: نمذجة النطاق والتجريد الصفري التكلفة](../level-02-domain-and-abstractions/README.md)
