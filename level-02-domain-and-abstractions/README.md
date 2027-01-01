# المستوى 2: نمذجة النطاق والتجريد الصفري التكلفة (كورس مستقل بذاته)

**يعلّمك هذا الكورس المستقل تحويل قواعد العمل وثوابت الأمن إلى أنواع يفرضها المترجم وقت الترجمة بلا كلفة تشغيلية: الأنواع الجبرية (`ADTs`)، السمات (`Traits`) وجداول التوجيه (`vtable`)، المؤشرات الذكية، المكررات الكسولة، نمط `Typestate` و `Newtype`، وهياكل البيانات المقاومة لـ `HashDoS`.**

> **كورس مستقل بذاته:** يمكنك البدء مباشرةً من هذا المستوى إذا كنت تتقن أساسيات الملكية والاستعارة في Rust، لتنتقل إلى تصميم واجهات برمجية (`APIs`) تجعل الحالات غير الصالحة غير قابلة للتمثيل برمجيًا.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- تصميم نماذج نطاق صارمة بـ `struct` و `enum` ومطابقة شاملة (`match`/`if let`/`let...else`) تقضي على القيم السحرية والحالات المستحيلة.
- فرض انتقالات الحالة بالأنواع (`Typestate`) عبر `mod sealed` وحقول خاصة و `PhantomData<fn() -> State>` و `const generics` مع إثبات رفض الحالات غير الصالحة بـ `compile_fail`.
- المفاضلة الدقيقة بين التوزيع الساكن (`Monomorphization` / `impl Trait`) والتوزيع الديناميكي (`dyn Trait` / `vtable`)، وبين الأنواع المرتبطة (`type Item`) والسمات العامة (`Trait<T>`).
- كتابة سلاسل معالجة صفرية التخصيص باستخدام `Iterator` الكسول وسمات الدوال المغلقة (`Fn`/`FnMut`/`FnOnce`).
- اختيار المؤشر الذكي الصحيح (`Box`، `Rc`/`Weak`، `Cell`/`RefCell`، `Cow<'a, T>`) وهياكل البيانات (`Vec`، `VecDeque`، `HashMap`/`BTreeMap`، `BinaryHeap`) بناءً على التعقيد الخوارزمي ومقاومة `HashDoS` عبر `SipHash`.

---

## الدخول المستقل والمتطلبات المسبقة

- **لمن هذا الكورس؟** لمطوّري Rust الذين يعرفون الأساسيات ويريدون إتقان نظام الأنواع والتجريد الصفري التكلفة وهندسة الهياكل الآمنة.
- **المتطلبات المسبقة:** إلمام بـ `Ownership` و `Borrowing` والشرائح (مراجعة اختيارية عند الحاجة: [المستوى 1: الأساسيات ونموذج الذاكرة](../level-01-foundations/README.md)).

### كيف تدرس هذا المستوى

1. **ادرس الدروس الثمانية (8 دروس) بالترتيب** (`2.1` حتى `2.7`) وتوقّف عند كل قسم «خطأ قريب» و«توقّع النتيجة» قبل متابعة الشرح.
2. **نفّذ مختبر البداية غير المحلول** في [`../exercises/ex-02-typestate/`](../exercises/ex-02-typestate/) (25 اختبار بداية فاشلًا عمدًا + 12 اختبار توثيق `compile_fail` تنجح وقت الترجمة، الإجمالي 37 اختبارًا): ابدأ بتمارين `src/lib.rs`، ثم أصلح **5 تدريبات تشخيص أخطاء مترجم** في `drills/`، ثم أنجز مشروع المرحلة في `src/milestone.rs` وتحقق من ميزانية التخصيص في `tests/allocation_budgets.rs`.
3. **قارن حلّك بالمرجع بعد الإتمام فقط:** راجع [`../examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) واختبارات `compile_fail` فيه للمقارنة المعمارية بعد نجاح جميع اختباراتك.

---

## المنهج المرتّب (8 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 2.1 | [الهياكل، التعدادات، والأنواع الجبرية (`ADTs`)](./01-structs-enums-and-adts.md) | نمذجة البيانات بـ `struct`/`enum` وفرض الشمولية بـ `match` و `if let` و `let...else` وتمرير أخطاء `Result`/`?` الملموسة. |
| 2.2 | [التعميم، قيود السمات، والعموميات الثابتة](./02-generics-and-trait-bounds.md) | تعريف السمات (`trait`) و `#[derive(...)]` والدوال العامة و `where` و `const generics` و `impl Trait` و `From`/`Into` والتطبيقات الشاملة وقاعدة اليتيم. |
| 2.3 | [الأنواع المرتبطة وكائنات السمات](./03-associated-types-and-trait-objects.md) | متى تختار `type Item`/`type Error` (`TryFrom`) مقابل `Trait<T>`، وكيف يعمل `&dyn Trait` و `vtable` وشروط `Dyn-Compatibility`. |
| 2.4 | [المؤشرات الذكية والتعديل الداخلي](./04-smart-pointers-and-interior-mutability.md) | `Deref`، `Box` (بما فيها الأنواع العودية و `Box<dyn Trait>`)، `Rc`/`Weak` لمنع دورات التسريب، `Cell`/`RefCell`/`UnsafeCell`، وتجنّب النسخ بـ `Cow<'a, T>`. |
| 2.5 | [المكررات والدوال المغلقة](./05-iterators-and-closures.md) | خطوط المعالجة الكسولة عبر `Iterator` بلا تخصيصات وسيطة، وفروق الالتقاط في `Fn`/`FnMut`/`FnOnce` و `Box<dyn Fn>`. |
| 2.6 | [نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة](./06-typestate-and-invariants.md) | قاعدة `Parse, don't validate`، تفكيك `PhantomData<fn() -> S>` ومنع تسرّب `!Send`، ضمان `#[repr(transparent)]`، والانتقالات الاستهلاكية لمرة واحدة (`Affine`). |
| 2.6ب | [تحصين `Typestate` بالسمات المختومة والباني المؤمَّن بالأنواع](./06b-typestate-hardening-and-type-level-programming.md) | إغلاق حدود الرؤية بـ `mod sealed`، `Typestate Builder`، وتحذيرات الإنتاج (`constant_time_eq`، منع `Clone`/`Deserialize` غير المحروس). |
| 2.7 | [هياكل البيانات، التعقيد الخوارزمي (`Big-O`)، والتجزئة الآمنة (`SipHash`)](./07-collections-complexity-and-hashing.md) | اختيار المجموعة المثلى (`Vec`/`HashMap`/`BTreeMap`/`BinaryHeap`)، استخدام `Entry API`، ومقاومة هجمات `HashDoS`. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزمة المرجعية القابلة للتشغيل (`examples` — للمقارنة بعد الحل فقط)

> **تنبيه منهجي:** الحزمة التالية **حزمة مرجعية للمقارنة بعد الحل فقط، لا بديلًا عن التنفيذ**؛ ابدأ دائمًا بتنفيذ مختبر البداية `ex-02-typestate` وتدريبات `drills/` ومشروع المرحلة (`src/milestone.rs`) بنفسك قبل مراجعتها.

- مكتبة آلة حالة المصادقة المحصَّنة (`Typestate` بـ `AuthStore` و`SessionState::Claims` + سجل تدقيق خارجي `AuditSink`/`AuditLog` + `incident::IncidentStore` لآلة حالة حوادث أمنية بـ `enum` وقت التشغيل للمقارنة المعمارية — مرجع مقارنة)، وتعتمد على `examples/secret-primitives` لاستدعاء `constant_time_eq_choice` (المعيدة لـ `Choice`) في `AuthStore::verify`: [`../examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/)
- حزمة بدائيات نظافة الأسرار المشتركة تحت `#![forbid(unsafe_code)]` (توفّر `constant_time_eq` فوق `subtle::ConstantTimeEq`، وغلاف `Secret<T>` بـ `ZeroizeOnDrop` وحجب `[REDACTED]` في `Debug`/`Display` ومنع `PartialEq`، إلى جانب `SecretKeyBytes` و `SecretBuffer` و `SecretString` و `CtDigest32`): [`../examples/secret-primitives/`](../examples/secret-primitives/)

```bash
cargo test --manifest-path examples/Cargo.toml -p level-02-auth-fsm
cargo test --manifest-path examples/Cargo.toml -p secret-primitives
```

### مختبر البداية العملي ومشروع المرحلة (`exercises` — 25 اختبارًا فاشلًا عمدًا + 12 اختبار توثيق `compile_fail`، الإجمالي 37 اختبارًا)

- الحزمة: [`../exercises/ex-02-typestate/`](../exercises/ex-02-typestate/) وتضم **25 اختبار بداية فاشلًا عمدًا** + **12 اختبار توثيق `compile_fail`** تنجح وقت الترجمة (بإجمالي **37 اختبارًا** عبر `cargo test`) مقسّمةً إلى مسارات واضحة حتى تختبر كل نمط نوعي بمعزل قبل بناء خط النشر الكامل:
  - **التمارين الأساسية (18 اختبارًا للدروس `2.1`–`2.7`):** في [`src/lib.rs`](../exercises/ex-02-typestate/src/lib.rs) للتدرّب على `Newtype` وآلات الحالة المختومة وتصميم السمات والمكرّرات الكسولة، مع جسر حجب الأسرار الصفري النسخ عبر `Cow<'a, str>` في [`src/redaction.rs`](../exercises/ex-02-typestate/src/redaction.rs) (`redact_secret_cow` و`parse_and_redact_record` عبر المراحل الأربع لحجب `key=value` وJSON ومخططات المصادقة).
  - **تدريبات تشخيص المترجم (5 ملفات):** في [`drills/`](../exercises/ex-02-typestate/drills/) يفحصها `drills_compile_and_pass` عبر سائق خارجي مملوك للاختبار لمنع التحايل.
  - **مشروع المرحلة وميزانية التخصيص (6 اختبارات):** 5 اختبارات في [`src/milestone.rs`](../exercises/ex-02-typestate/src/milestone.rs) لتوحيد الأنماط كلها في خط نشر وتدقيق متكامل، واختبار تكامل في [`tests/allocation_budgets.rs`](../exercises/ex-02-typestate/tests/allocation_budgets.rs) للتحقّق من التخصيص الصفري على المسارات الساخنة.

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-02-typestate
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** نفّذ خط أنابيب النشر والتدقيق المؤمَّن بـ `Typestate` غير المحلول في `exercises/ex-02-typestate/src/milestone.rs` (`ReleaseId` بـ `NonZeroU64`، و`DeployTicket<State>` بسمة مختومة، و`AuditSink` متوافق مع `dyn` مع `MemoryAuditSink` عبر `RefCell`، و`Cow` للتطبيع، و`ReleaseLedger` بخط مكررات كسول)، وأكمل تمارين `src/lib.rs` و**5 تدريبات تشخيص** في `drills/` — ثم قارن حلّك بـ `examples/level-02-auth-fsm/`.
- **أمر معيار الإنجاز (يفشل على المستودع النظيف حتى تُكمل الحل بالكامل):**

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-02-typestate \
  && cargo clippy --manifest-path exercises/Cargo.toml -p ex-02-typestate --all-targets -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع الاختبارات (37 اختبارًا) في `ex-02-typestate` (25 اختبار بداية + 12 اختبار توثيق `compile_fail`؛ وتشمل التمارين الأساسية، `drills_compile_and_pass`، `milestone::tests::*`، و`tests/allocation_budgets.rs`) دون تعديل أي تأكيد اختبار.
- [ ] تصلح ملفات تشخيص أخطاء المترجم الخمسة (5 ملفات) في `exercises/ex-02-typestate/drills/` وتشرح سبب كل خطأ (`E0451`/`E0038`/`E0392`/`E0507`/`E0597`).
- [ ] تصمّم آلة حالة `Typestate` داخل `mod` مع `mod sealed` وحقول خاصة و`PhantomData<fn() -> S>` دون تسريب `!Send` أو قيد `State: Debug` الزائف.
- [ ] تختار بين `impl Trait` و`dyn Trait` (مع `where Self: Sized`)، وبين `HashMap` و`BTreeMap` و`BinaryHeap` بمبرر قياسي للأداء والذاكرة والأمن.

---

## التنقّل

- **المستوى السابق:** [المستوى 1: الأساسيات الموحّدة ونموذج الذاكرة](../level-01-foundations/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 3: أدوات الهندسة، معمارية الأخطاء، الاختبارات، والماكروز](../level-03-tooling-errors-testing-macros/README.md)
