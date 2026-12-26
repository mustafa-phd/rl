# المستوى 1: الأساسيات الموحّدة ونموذج الذاكرة في Rust (كورس مستقل بذاته)

**يبني هذا الكورس المستقل النموذج الذهني الدقيق لإدارة الذاكرة بلا جامع قمامة (GC) في Rust: الملكية (`Ownership`)، الاستعارة (`Borrowing`)، مدد الصلاحية (`Lifetimes`)، التباين (`Variance`)، نصوص `UTF-8` ومسارات نظام التشغيل، وأدوات التنقيح اليومية.**

> **كورس مستقل بذاته:** يمكنك إتمام هذا المستوى بالكامل من الصفر كدورة مكتفية بذاتها تقودك من المتغيرات والأنواع الأساسية خطوةً بخطوة إلى فهم قواعد مدقّق الاستعارة (`Borrow Checker`) والتعايش العملي معه بمعيار **مهندس نظم وأمن رئيسي (Chief / Principal Systems & Security Engineer)**.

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
- **تثبيت بيئة Rust (`rustup`):** على Linux نفّذ أمر التثبيت الرسمي، ثم حدّث سلسلة الأدوات وتحقّق من الإصدارات:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup update
rustc --version
cargo --version
```

## كيف تدرس هذا المستوى (خريطة التعلّم ومسارات الدخول)

اختر نقطة التركيز المناسبة لخلفيتك، ثم طبّق القاعدة الذهنية لكل درس عمليًا عبر `exercises/` أولًا قبل مراجعة `examples/`:

| خلفيتك البرمجية | أين تضع تركيزك الأكبر؟ | الترتيب الموصى به |
| --- | --- | --- |
| **مطوّرو C / C++** | استبدال `malloc`/`free` و`restrict` اليدوي بـ `Move`/`Drop` (`1.3`)، و`Aliasing XOR Mutability` و`noalias` (`1.4`)، و`Variance`/`dropck` (`1.8`) | مسح سريع لـ `1.1–1.2`، ثم تعمّق كامل في **`1.3 ← 1.8`** مع التركيز على `drills/` |
| **مطوّرو Python / Go / لغات GC** | الانتقال من GC إلى `Stack` مقابل `Heap` والملكية (`1.3`)، الاستعارة (`1.4`)، `Result`+`?` (`1.2` و`1.6`)، وفصل بايتات `UTF-8` عن الحروف (`1.6`) | التتابع الكامل **`1.1 ← 1.8`** دون قفز؛ لا تستخدم `.clone()` لإسكات المترجم |
| **الداخلون الجدد إلى Rust** | بناء النموذج الذهني من الصفر بلا أي صياغة غير مشروحة، مع التدرّج من المتغيرات والدوال إلى الملكية والاستعارة ومدد الصلاحية والتباين | التتابع الخطّي **`1.1 ← 1.8`**؛ اقرأ القاعدة، قارن `// ❌`، أجب عن **توقّع النتيجة** و**التحقق الذاتي**، ثم حلّ التحدي |

### ربط الدروس بالتطبيق العملي (`exercises/` ← `examples/`)

| الدروس | مختبر البداية (`exercises/ex-01-ownership/`) | المرجع للمقارنة بعد الحل (`examples/`) |
| --- | --- | --- |
| **`1.1 – 1.3`** | `append_without_cloning` + `drills/01_move_and_borrow.rs` | `examples/level-01-log-scanner/` |
| **`1.4`** | `split_key_value`, `parse_kv_records`, `split_borrow_add` + `drills/02_split_borrow.rs` | `examples/level-01-borrow-lab/` (`parser.rs`) |
| **`1.5`** | `longest_slice`, `take_field`, `measure_transformed_local`, `push_indexed_node`, `collect_index_chain` + `drills/03_write_lifetimes.rs` | `examples/level-01-borrow-lab/` (`session.rs`) |
| **`1.6 – 1.7`** | `safe_utf8_prefix`, `safe_join`, `redact_secret_cow`, `parse_and_redact_record`, `redact_lines_into` + مشروع المرحلة `src/milestone.rs` | `examples/level-01-log-scanner/` + `normalize.rs` |
| **`1.8`** | `push_ref`, `reborrow_and_append` + `drills/04_reborrow_and_nll.rs` و`05_variance_and_hrtb.rs` | `examples/level-01-borrow-lab/` (`session.rs`) |

---

## المنهج المرتّب (8 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 1.1 | [المتغيرات، الثبات، والأنواع الأساسية](./01-cargo-variables-and-types.md) | الثبات الافتراضي (`let`/`mut`/Shadowing/`const`/`static`)، الأعداد الصحيحة والعشرية، المصفوفات والصفوف، التحويل الصريح بـ `as`، والحجم والمحاذاة. |
| 1.2 | [الدوال، التعبيرات، والتحكم في المسار](./02-functions-and-control-flow.md) | الفرق البنيوي بين Expressions و Statements، تدفق التحكم بـ `if`/`match`/`Option`/`Result`/`?`، الحلقات والكتل المُسمّاة، والنوع المتباعد `!`. |
| 1.3 | [نموذج الذاكرة والملكية](./03-memory-model-and-ownership.md) | تخطيط `Stack` مقابل `Heap`، دلالات `Move`/`Copy`/`Clone`، المجموعات الأساسية (`Vec`/`String`/`HashMap`)، وتحرير الموارد الحتمي عبر `Drop` (RAII). |
| 1.4 | [الاستعارة والشرائح والسلاسل](./04-borrowing-and-slices.md) | قاعدة «مراجع مشتركة متعددة أو مرجع متغيّر واحد»، التكرار بـ `&`/`&mut` وفكّ المرجع `*p`، الاستعارات غير المعجمية (`NLL`)، `split_at_mut`، والشرائح `&str`/`&[u8]`. |
| 1.5 | [مدد الصلاحية (`Lifetimes`)](./05-lifetimes.md) | ربط عمر المراجع عبر `'a`، قواعد `Elision` الثلاث، وتصحيح اللبس الشائع حول `T: 'static`. |
| 1.6 | [السلاسل النصية (`UTF-8`) ومسارات نظام التشغيل (`OsStr`, `Path`)](./06-utf8-strings-and-os-paths.md) | `bytes()` مقابل `chars()`، حدود `is_char_boundary`، `Cow<'a, str>`، حماية المسارات بـ `Path::components()`، وتمرير أخطاء القراءة بـ `Result` و`?`. |
| 1.7 | [أدوات اليوم الأول والتنقيح (`clippy`, `rustfmt`, `dbg!`, `lldb`/`gdb`)](./07-day-one-tooling-and-debugging.md) | تنظيم الوحدات والاختبارات (`mod`/`pub`/`#[cfg(test)]`/`#[test]`)، قراءة تشخيصات `rustc`، فرض النظافة بـ `clippy`/`rustfmt`، وتتبع التنفيذ بـ `dbg!` و`lldb`/`gdb`. |
| 1.8 | [التباين والتوريث الفرعي لمدد الصلاحية (`Lifetime Subtyping & Variance`)](./08-lifetime-variance.md) | قواعد `Covariant` و `Contravariant` و `Invariant`، ولماذا يمنع `&'a mut T` التباين في `T` لحفظ السلامة. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزم المرجعية القابلة للتشغيل (`examples` — للمقارنة بعد الحل فقط)

> **تنبيه منهجي:** الحزم التالية **حزم مرجعية للمقارنة بعد الحل، لا بديلًا عن التنفيذ**؛ ابدأ دائمًا بتنفيذ مختبر البداية `ex-01-ownership` ومشروع المرحلة بنفسك قبل مراجعتها.

- بدائية قراءة الأسطر المقيَّدة الحجم والآمنة لـ `CRLF` بصفر تبعيات (`bounded-io-primitives` — مرجع مقارنة): [`../examples/bounded-io-primitives/`](../examples/bounded-io-primitives/)
- بدائيات حجب الأسرار وتحليل السجلات المشتركة بصفر تبعيات (`redact-primitives` — مرجع مقارنة): [`../examples/redact-primitives/`](../examples/redact-primitives/)
- ماسح السجلات الصفري التبعيات (مرجع مقارنة): [`../examples/level-01-log-scanner/`](../examples/level-01-log-scanner/)
- مختبر مدقّق الاستعارة المتعدد الوحدات (`Cow` لحجب الأسرار، تقسيم الشرائح المتغيرة، السلاسل الفهرسية، ومدد الصلاحية — مرجع مقارنة): [`../examples/level-01-borrow-lab/`](../examples/level-01-borrow-lab/)

```bash
cargo test --manifest-path examples/Cargo.toml -p bounded-io-primitives
cargo test --manifest-path examples/Cargo.toml -p redact-primitives
cargo run --manifest-path examples/Cargo.toml -p level-01-log-scanner
cargo test --manifest-path examples/Cargo.toml -p level-01-log-scanner
cargo run --manifest-path examples/Cargo.toml -p level-01-borrow-lab
cargo test --manifest-path examples/Cargo.toml -p level-01-borrow-lab
```

### مختبر البداية العملي ومشروع المرحلة (`exercises` — 22 اختبارًا فاشلًا عمدًا)

- **الحزمة:** [`../exercises/ex-01-ownership/`](../exercises/ex-01-ownership/) وتضم **22 اختبارًا فاشلًا عمدًا بالإجمال** (11 في `src/lib.rs`، و4 في `src/lesson_drills.rs`، و4 في `src/redaction.rs`، و2 في `src/milestone.rs`، واختبار التكامل `drills_compile_and_pass` في `tests/drills.rs` لـ **5 تمارين تشخيص أخطاء المترجم** في `drills/`).
- **التغطية (16 تمرينًا أساسيًا بصياغة المستوى الأول فقط):** الملكية، الاستعارة، قصّ `UTF-8`، `safe_join`، `take_field`، `redact_secret_cow`، `parse_and_redact_record`، `redact_lines_into`، `reborrow_and_append`، `for<'a> fn(...)`، و`push_indexed_node`/`collect_index_chain`.

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):**
  - نفّذ ماسح السجلات غير المحلول في `exercises/ex-01-ownership/src/milestone.rs`: تحليل `LEVEL|SERVICE|MESSAGE` مع التعافي من السطور التالفة، حجب معجمي صفري النسخ للأسرار (يدعم `AWS_SECRET_ACCESS_KEY`/`SECRET_KEY`/`secrets`/`secret=ab,cd`/`Authorization: Bearer` ويحفظ صلاحية JSON)، تجميع إحصاءات `counts_by_level` و`counts_by_service` بـ `HashMap`، معاينات `UTF-8` آمنة بـ `is_char_boundary()`، وبناء مسارات آمنة بـ `Path::components()`.
  - أكمل التمارين الـ 16 وأصلح **5 ملفات تشخيص لأخطاء المترجم** في `exercises/ex-01-ownership/drills/`، ثم قارن حلّك بـ [`../examples/level-01-log-scanner/`](../examples/level-01-log-scanner/) و [`../examples/level-01-borrow-lab/`](../examples/level-01-borrow-lab/).
- **أمر معيار الإنجاز (يفشل على المستودع النظيف حتى تُكمل الحل بالكامل):**

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership \
  && cargo clippy --manifest-path exercises/Cargo.toml -p ex-01-ownership --all-targets -- -D warnings
```

### تحدي التصميم المعماري والمفاضلات (Principal Design Challenge — مفتوح النهاية)

قبل الانتقال إلى المستوى 2، صمّم من الصفر — **دون أي تواقيع دوال جاهزة وببدائيات المستوى الأول فقط** — وحدة مكتبة مستقلة لمعالجة وحجب سجلات متعددة الصيغ (`LEVEL|SERVICE|MESSAGE`، وأزواج `key=value`، وكائنات JSON، وترويسات `Authorization: Bearer`) تحت `#![forbid(unsafe_code)]` وبصفر تبعيات خارجية:

- **تصميم العقود وحدود الملكية:** حدّد بنفسك تواقيع الدوال والصفوف (`tuples`) ومدد الصلاحية (`'a`)، وأين تستعير `&'a str` مقابل امتلاك `String` أو استخدام `Cow<'a, str>`؛ واختر نموذج معالجة الأخطاء عبر `Option` و`Result<..., std::io::Error>` (هل يتعافى المحلّل من السطور التالفة ويُسجّل أرقامها أم يفشل فورًا؟).
- **الدفاع عن المفاضلات المعمارية:** وثّق في تعليق أعلى الوحدة متى تتفوّق `Cow<'a, str>` على `String` المملوك، ومتى يُفضَّل إعادة استخدام مخزن نصي `&mut String` عبر الكتابة الموضعية على تخصيص سلسلة جديدة لكل سطر، وما كلفة التجزئة والتخصيص في `HashMap` مقارنةً بفرز شرائح مستعارة.
- **التحقق السلوكي والخصائصي:** اكتب اختبارات `#[test]` تُثبت: صفر تخصيص على الأسطر النظيفة (`Cow::Borrowed`)، إخراج JSON صالح بعد الحجب حتى مع `\"` و`\\`، عدم تسريب أي جزء بعد الفواصل (`secret=ab,cd`) أو مفاتيح مركّبة (`AWS_SECRET_ACCESS_KEY`)، سلامة الاقتطاع عند حدود `UTF-8`، ورفض أي مسار يحاول `Path Traversal`.

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع الاختبارات الـ 22 في `ex-01-ownership` (11 في `src/lib.rs`، و4 في `src/lesson_drills.rs`، و4 في `src/redaction.rs`، و2 في `src/milestone.rs`، واختبار التكامل `drills_compile_and_pass` في `tests/drills.rs`) بلا تعديل على تأكيدات الاختبار.
- [ ] تصلح جميع ملفات تشخيص أخطاء المترجم الـ 5 في `exercises/ex-01-ownership/drills/` وتفهم سبب كل خطأ (`E0382`/`E0499`/`E0502`/`E0597`).
- [ ] تستطيع شرح لماذا يرفض المترجم `&mut` مزدوجًا، ولماذا `&'a mut T` ثابت (`Invariant`) في `T`.
- [ ] تكتب ماسحًا معجميًا يحجب الأسرار دون إفساد JSON أو تسريب القيم، ويقصّ `UTF-8` ويفحص المسارات دون `panic!` أو `Path Traversal`.
- [ ] يمر مشروعك بـ `cargo clippy --manifest-path exercises/Cargo.toml -p ex-01-ownership --all-targets -- -D warnings` بصفر تحذيرات.

---

## التنقّل

- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 2: نمذجة النطاق والتجريد الصفري التكلفة](../level-02-domain-and-abstractions/README.md)
