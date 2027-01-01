# المستوى 1: الأساسيات ونموذج الذاكرة في Rust (كورس مستقل بذاته)

**يبني هذا المستوى النموذج الذهني الدقيق للغة Rust وإدارة الذاكرة بلا جامع قمامة (`GC`): من أول برنامج قابل للتشغيل والمتغيرات والدوال، مرورًا بالملكية (`Ownership`) والاستعارة (`Borrowing`) ومدد الصلاحية (`Lifetimes`)، وصولًا إلى نصوص `UTF-8` ومسارات نظام التشغيل وأدوات التنقيح والتباين (`Variance`).**

> **كورس مستقل بذاته:** يمكنك إتمام هذا المستوى بالكامل من الصفر كدورة مكتفية بذاتها تقودك خطوةً بخطوة من تشغيل أول `cargo run` حتى فهم قواعد مدقّق الاستعارة (`Borrow Checker`) والتعامل الواثق معها في البرامج الحقيقية.

## ما الذي ستتقنه بعد إتمام هذا المستوى؟

- كتابة برامج Rust واضحة باستخدام المتغيرات، الأنواع البدائية والمركّبة، الدوال، مطابقة الأنماط (`match` و`matches!`)، الحلقات والكتل المُسمّاة، والنوع المتباعد `!`.
- التمييز الدقيق بين المكدّس (`Stack`) والكومة (`Heap`) — بما في ذلك فصل ترويسة `String`/`Vec` على المكدّس عن مخزنها المملوك على الكومة — ونقل الملكية (`Move`) مقابل النسخ (`Copy`/`Clone`) والتحرير التلقائي (`Drop`).
- كتابة استعارات آمنة (`&T` و `&mut T`) دون تعارضات، وفهم انتهاء عمر الاستعارة (`NLL`) وتقسيم الشرائح (`split_at_mut`).
- قراءة وكتابة مدد الصلاحية (`'a`)، قواعد الإخفاء (`Lifetime Elision`)، المعنى الدقيق لـ `T: 'static`، وقواعد التباين (`Covariant`/`Contravariant`/`Invariant`).
- معالجة نصوص `UTF-8` بأمان عند حدود الحروف، وفحص مسارات نظام التشغيل بـ `Path::components()` لمنع اجتياز المسار (`Path Traversal`)، وتشخيص الأخطاء بـ `rustc` و`clippy` و`rustfmt` و`dbg!`.

---

## لمن هذا المستوى وما متطلباته؟

- **لمن هذا المستوى؟** لأي مبرمج يبدأ مع Rust من الصفر (سواء كانت خلفيتك C/C++ أو Python/Go/JavaScript أو برمجة عامة) ويريد تأسيسًا عمليًا صلبًا دون قفزات.
- **المتطلبات المسبقة:** صفر معرفة مسبقة بلغة Rust؛ يكفي تثبيت `rustc` و `cargo` (إصدار `1.100.1+`).
- **تثبيت بيئة Rust (`rustup`):** على Linux نفّذ أمر التثبيت الرسمي، ثم حدّث سلسلة الأدوات وتحقّق من الإصدارات:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup update
rustc --version
cargo --version
```

## كيف تدرس هذا المستوى (خريطة التعلّم)

ابدأ بالدروس بالترتيب، ثم تدرّب عمليًا في مختبر البداية [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/) (بدءًا من التدريبات القصيرة في `drills/` ثم الدوال في `src/lib.rs`)، ولا تفتح الحزم المرجعية في `examples/` إلا بعد المحاولة بنفسك للمقارنة:

| خلفيتك البرمجية | أين تضع تركيزك الأكبر؟ | المسار الموصى به |
| --- | --- | --- |
| **مطوّرو C / C++** | استبدال الإدارة اليدوية للذاكرة بـ `Move`/`Drop` (`1.3`)، قواعد الاستعارة (`1.4`)، والتباين (`1.8`) | مرور سريع على `1.1–1.2`، ثم تعمّق كامل في **`1.3 ← 1.8`** مع تدريبات `drills/` |
| **مطوّرو Python / Go / لغات GC** | الفارق بين `Stack` و`Heap` والملكية (`1.3`)، الاستعارة (`1.4`)، وبايتات `UTF-8` ومسارات النظام (`1.6`) | التتابع الكامل **`1.1 ← 1.8`** دون تخطّي؛ وتجنّب `.clone()` كحل تلقائي |
| **الداخلون الجدد إلى Rust** | بناء الفهم تدريجيًا من أول `cargo run` حتى الاستعارة ومدد الصلاحية دون قفز مفاهيمي | التتابع الخطّي **`1.1 ← 1.8`**؛ جرّب المقاطع، حلّ **توقّع النتيجة** و**التحدي**، ثم انتقل إلى `drills/` |

### ربط الدروس بمختبر البداية والتطبيقات المرجعية

| الدروس | التدريب التدريجي (`exercises/ex-01-ownership/`) | أمثلة البداية والمراجع (`examples/`) |
| --- | --- | --- |
| **`1.1 – 1.3`** | `src/lesson_drills.rs` + `drills/01_move_and_borrow.rs` (14 سطرًا) + `append_without_cloning` | `examples/level-01-basics/` (`main.rs`) ثم `examples/level-01-log-scanner/` (مرجع موسّع) |
| **`1.4`** | `src/lesson_drills.rs` + `drills/02_split_borrow.rs` (19 سطرًا) + `split_key_value`, `parse_kv_records`, `split_borrow_add` | `examples/level-01-basics/` (`ownership_and_slices`) ثم `examples/level-01-borrow-lab/` (`parser.rs` — مرجع موسّع) |
| **`1.5`** | `drills/03_write_lifetimes.rs` (21 سطرًا) + `longest_slice`, `take_field`, `measure_transformed_local` | `examples/level-01-basics/` (`lifetimes_and_utf8`) ثم `examples/level-01-borrow-lab/` (`session.rs` — مرجع موسّع) |
| **`1.6 – 1.7`** | `src/redaction.rs` (4 مراحل) + `safe_utf8_prefix`, `safe_join`, `redact_secret_into`, `parse_and_redact_record` + `src/milestone.rs` | `examples/level-01-basics/` (`lifetimes_and_utf8`) ثم `examples/level-01-log-scanner/` + `normalize.rs` (مرجع موسّع) |
| **`1.8`** | `drills/04_reborrow_and_nll.rs` و`05_variance_and_hrtb.rs` + `push_ref`, `reborrow_and_append` | `examples/level-01-borrow-lab/` (`session.rs` — مرجع موسّع) |

---

## المنهج المرتّب (8 دروس)

| # | الدرس | الخلاصة |
| --- | --- | --- |
| 1.1 | [المتغيرات، الثبات، والأنواع الأساسية](./01-cargo-variables-and-types.md) | أول برنامج قابل للتشغيل بـ `cargo run`، الثبات الافتراضي (`let`/`mut`/التظليل/`const`/`static`)، الأنواع البدائية، المصفوفات والصفوف، خريطة `Stack`/`Heap`، والتحويل بـ `as`. |
| 1.2 | [الدوال، التعبيرات، والتحكم في المسار](./02-functions-and-control-flow.md) | التعبيرات مقابل العبارات، العوامل القياسية، `if`/`match`/`matches!`، الحلقات والكتل المُسمّاة، والنوع المتباعد `!`. |
| 1.3 | [نموذج الذاكرة والملكية](./03-memory-model-and-ownership.md) | تخطيط `Stack` مقابل `Heap`، دلالات `Move`/`Copy`/`Clone`، المجموعات المملوكة على الكومة (`Vec`/`String`)، وتحرير الموارد التلقائي عبر `Drop` (`RAII`). |
| 1.4 | [الاستعارة والشرائح والسلاسل](./04-borrowing-and-slices.md) | قاعدة «مراجع مشتركة متعددة أو مرجع متغيّر واحد»، التكرار بـ `&`/`&mut` وفكّ المرجع `*p`، الاستعارات غير المعجمية (`NLL`)، `split_at_mut`، والشرائح `&str`/`&[u8]`. |
| 1.5 | [مدد الصلاحية (`Lifetimes`)](./05-lifetimes.md) | ربط عمر المراجع عبر `'a`، قواعد `Elision` الثلاث، وتصحيح اللبس الشائع حول `T: 'static`. |
| 1.6 | [السلاسل النصية (`UTF-8`) ومسارات نظام التشغيل (`OsStr`, `Path`)](./06-utf8-strings-and-os-paths.md) | `bytes()` مقابل `chars()`، حدود `is_char_boundary` و`floor_char_boundary`، سلاسل `CStr`، وحماية المسارات بـ `Path::components()`. |
| 1.7 | [أدوات اليوم الأول والتنقيح (`clippy`, `rustfmt`, `dbg!`, `lldb`/`gdb`)](./07-day-one-tooling-and-debugging.md) | قراءة تشخيصات `rustc`، التنسيق والفحص الساكن بـ `rustfmt` و`clippy`، كتم التحذيرات بـ `#[expect]`، وتتبع التنفيذ بـ `dbg!` و`eprintln!` و`lldb`/`gdb`. |
| 1.8 | [التباين والتوريث الفرعي لمدد الصلاحية (`Lifetime Subtyping & Variance`)](./08-lifetime-variance.md) | قواعد `Covariant` و `Contravariant` و `Invariant`، ولماذا يمنع `&'a mut T` التباين في `T` لحفظ السلامة. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### مختبر البداية العملي والتدريبات المتدرّجة (`exercises/ex-01-ownership` — 23 اختبارًا فاشلًا عمدًا + 2 اختبار توثيق `compile_fail`، الإجمالي 25 اختبارًا — ابدأ من هنا)

- **الحزمة ودليل التمارين:** [`../exercises/ex-01-ownership/`](../exercises/ex-01-ownership/) — اقرأ أولًا [`../exercises/ex-01-ownership/README.md`](../exercises/ex-01-ownership/README.md) (جدول المواصفات والتلميحات). فُصلت الحزمة إلى وحدات متدرّجة الصعوبة حتى تتقن كل قاعدة ذاكرة على حدة قبل دمجها في ماسح سجلات كامل (**23 اختبار بداية فاشلًا عمدًا** + **2 اختبار توثيق `compile_fail`** تنجح وقت الترجمة، بإجمالي **25 اختبارًا** عبر `cargo test`):
  1. **تثبيت الأساسيات لكل درس (`1.1–1.4` — 4 تدريبات):** عُزلت التمارين التمهيدية المبكرة في [`src/lesson_drills.rs`](../exercises/ex-01-ownership/src/lesson_drills.rs) حتى تتدرّب على التمرير والملكية دون تعقيد الماسح النهائي.
  2. **تشخيص أخطاء المترجم (5 تدريبات):** ملفات قصيرة في [`drills/`](../exercises/ex-01-ownership/drills/) (14–23 سطرًا لكل ملف — مثالية بعد الدروس `1.3`–`1.8`، يختبرها `drills_compile_and_pass` في `tests/drills.rs`).
  3. **سلم حجب الأسرار المتدرّج (4 مراحل):** فُصلت خطوات الحجب في [`src/redaction.rs`](../exercises/ex-01-ownership/src/redaction.rs) لتمهّد تدريجيًا لكتابة `redact_secret_into` بإعادة استخدام مخزن `String` مستعار دون أي صياغة من المستويات اللاحقة (وتنتقل نسخة `Cow<'a, str>` إلى [`exercises/ex-02-typestate/src/redaction.rs`](../exercises/ex-02-typestate/src/redaction.rs) بعد دراسة الدرس 2.4).
  4. **التمارين الأساسية (11 اختبارًا):** تجمع [`src/lib.rs`](../exercises/ex-01-ownership/src/lib.rs) 16 دالة تمرين بصياغة المستوى 1 الخالصة في الملكية والاستعارة ومدد الصلاحية وقصّ `UTF-8` و`safe_join` وحجب الأسرار في مخزن `&mut String`.
  5. **مشروع نهاية المستوى وميزانية التخصيص (3 اختبارات):** يجمع [`src/milestone.rs`](../exercises/ex-01-ownership/src/milestone.rs) مهارتَي الماسح على دفعة سجلّات في الذاكرة ضمن اختبارين (وتنتقل نسخة القراءة من القرص إلى [`exercises/ex-03-errors-and-macros/src/log_scanner.rs`](../exercises/ex-03-errors-and-macros/src/log_scanner.rs))، ويتحقّق [`tests/allocation_budgets.rs`](../exercises/ex-01-ownership/tests/allocation_budgets.rs) من التخصيص الصفري.

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership
```

### أمثلة البداية القصيرة بصياغة المستوى 1 فقط (`examples/level-01-basics`)

- **الحزمة:** [`../examples/level-01-basics/`](../examples/level-01-basics/) — حزمة صغيرة بصفر تبعيات وبدون أي صياغة من المستويات اللاحقة، تضم 3 برامج قصيرة قابلة للتشغيل مباشرةً أثناء دراسة الدروس (`1.1–1.6`):

```bash
cargo run --manifest-path examples/Cargo.toml -p level-01-basics
cargo run --manifest-path examples/Cargo.toml -p level-01-basics --bin ownership_and_slices
cargo run --manifest-path examples/Cargo.toml -p level-01-basics --bin lifetimes_and_utf8
cargo test --manifest-path examples/Cargo.toml -p level-01-basics
```

### الحزم المرجعية الموسّعة (`examples` — للمقارنة بعد الحل، لا ككود بداية للمبتدئ)

> **توضيح صادق للنطاق:** الحزم التالية **مشاريع مرجعية متعددة الملفات ومئات الأسطر** تُظهر كيف تتوسّع قواعد ذاكرة المستوى 1 داخل بنية حزم حقيقية (وتستخدم أيضًا `struct` و`enum` و`impl` و`Option` و`Result` و`?` و`Cow` و`HashMap` وتقسيم الحزم التي ندرسها بعمق في المستويَين 2 و3). لا تبدأ بقراءتها في اليوم الأول؛ ارجع إليها بعد إتمام `ex-01-ownership` للمقارنة فقط.

- بدائيات القراءة المقيَّدة الحجم (`bounded-io-primitives`): [`../examples/bounded-io-primitives/`](../examples/bounded-io-primitives/)
- بدائيات حجب الأسرار وتحليل السجلات (`redact-primitives`): [`../examples/redact-primitives/`](../examples/redact-primitives/)
- ماسح السجلات المرجعي (`level-01-log-scanner`): [`../examples/level-01-log-scanner/`](../examples/level-01-log-scanner/)
- مختبر الاستعارة ومدد الصلاحية متعدد الوحدات (`level-01-borrow-lab`): [`../examples/level-01-borrow-lab/`](../examples/level-01-borrow-lab/)

```bash
cargo test --manifest-path examples/Cargo.toml -p bounded-io-primitives
cargo test --manifest-path examples/Cargo.toml -p redact-primitives
cargo run --manifest-path examples/Cargo.toml -p level-01-log-scanner
cargo test --manifest-path examples/Cargo.toml -p level-01-log-scanner
cargo run --manifest-path examples/Cargo.toml -p level-01-borrow-lab
cargo test --manifest-path examples/Cargo.toml -p level-01-borrow-lab
```

---

## معيار الإنجاز وقائمة التحقق قبل الانتقال للمستوى 2

عندما تُكمل تدريبات `src/lesson_drills.rs` و`drills/` و`src/redaction.rs` وتمارين `src/lib.rs` ومشروع `src/milestone.rs` داخل `exercises/ex-01-ownership/`، يجب أن يمرّ الأمر التالي بالكامل دون أي تحذيرات (يفشل على المستودع النظيف حتى تُكمل الحل):

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership \
  && cargo clippy --manifest-path exercises/Cargo.toml -p ex-01-ownership --all-targets -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع الاختبارات (25 اختبارًا) في `ex-01-ownership` (23 اختبار بداية: 11 في `src/lib.rs`، و4 في `src/lesson_drills.rs`، و4 في `src/redaction.rs`، و2 في `src/milestone.rs`، واختبار التكامل `drills_compile_and_pass` في `tests/drills.rs`، واختبار ميزانية التخصيص في `tests/allocation_budgets.rs`؛ مع 2 اختبار توثيق `compile_fail`) بلا تعديل على تأكيدات الاختبار.
- [ ] تصلح جميع ملفات تشخيص أخطاء المترجم الخمسة (5 ملفات) في `exercises/ex-01-ownership/drills/` وتفهم سبب كل خطأ (`E0382`/`E0499`/`E0502`/`E0597`).
- [ ] تستطيع التمييز بوضوح بين ترويسة `String`/`Vec` على المكدّس ومخزنها على الكومة، وشرح سبب منع `&mut` المزدوج وسبب ثبات `&'a mut T` في `T`.
- [ ] تكتب دوال قصّ `UTF-8` وفحص مسارات بـ `Path::components()` دون `panic!` أو `Path Traversal`.
- [ ] يمر مشروعك بـ `cargo clippy --manifest-path exercises/Cargo.toml -p ex-01-ownership --all-targets -- -D warnings` بصفر تحذيرات.

---

## التنقّل

- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 2: نمذجة النطاق والتجريد الصفري التكلفة](../level-02-domain-and-abstractions/README.md)
