# المستوى 2: نمذجة النطاق والتجريد الصفري التكلفة (كورس مستقل بذاته)

**يعلّمك هذا الكورس المستقل تحويل قواعد العمل وثوابت الأمن إلى أنواع يفرضها المترجم وقت الترجمة بلا كلفة تشغيلية: الأنواع الجبرية (`ADTs`)، نمط `Typestate` و `Newtype`، السمات (`Traits`) والـ `vtable`، المكررات الكسولة، المؤشرات الذكية، وهياكل البيانات المقاومة لـ `HashDoS`.**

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
- **كيف تدرسه مستقلًا؟** ادرس الدروس الـ 8 بالترتيب، ثم نفّذ اختبارات `ex-02-typestate` الفاشلة عمدًا، وافحص اختبارات `compile_fail` داخل `level-02-auth-fsm`.

---

## المنهج المرتّب (8 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 2.1 | [الهياكل، التعدادات، والأنواع الجبرية (`ADTs`)](./01-structs-enums-and-adts.md) | نمذجة البيانات بـ `struct`/`enum` وفرض الشمولية بـ `match` و `if let` و `let...else`. |
| 2.2 | [نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة](./02-typestate-and-invariants.md) | قاعدة `Parse, don't validate`، تفكيك `PhantomData<fn() -> S>` ومنع تسرّب `!Send`، ضمان `#[repr(transparent)]`، والانتقالات الأفينية. |
| 2.2ب | [تحصين `Typestate` بالسمات المختومة، الباني المؤمَّن، والبرمجة على مستوى الأنواع](./02b-typestate-hardening-and-type-level-programming.md) | إغلاق حدود الرؤية بـ `mod sealed`، `Typestate Builder`، `const generics`، وتحذيرات الإنتاج (`constant_time_eq`، منع `Clone`/`Deserialize` غير المحروس). |
| 2.3أ | [التعميم وقيود السمات](./03a-generics-and-trait-bounds.md) | الدوال العامة، `where`، `impl Trait`، صيغة `::<T>`، التطبيقات الشاملة (`Blanket Impls`)، وقاعدة اليتيم. |
| 2.3ب | [الأنواع المرتبطة وكائنات السمات](./03b-associated-types-and-trait-objects.md) | متى تختار `type Item` مقابل `Trait<T>`، وكيف يعمل `dyn Trait` و `vtable` وشروط `Dyn-Compatibility`. |
| 2.4 | [المكررات والدوال المغلقة](./04-iterators-and-closures.md) | خطوط المعالجة الكسولة عبر `Iterator` بلا تخصيصات وسيطة، وفروق الالتقاط في `Fn`/`FnMut`/`FnOnce`. |
| 2.5 | [المؤشرات الذكية والتعديل الداخلي](./05-smart-pointers-and-interior-mutability.md) | `Deref`، `Box`، `Rc`/`Weak` لمنع دورات التسريب، `Cell`/`RefCell`/`UnsafeCell`، وتجنّب النسخ بـ `Cow<'a, T>`. |
| 2.6 | [هياكل البيانات، التعقيد الخوارزمي (`Big-O`)، والتجزئة الآمنة (`SipHash`)](./06-collections-complexity-and-hashing.md) | اختيار المجموعة المثلى (`Vec`/`HashMap`/`BTreeMap`/`BinaryHeap`)، استخدام `Entry API`، ومقاومة هجمات `HashDoS`. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزمة المرجعية القابلة للتشغيل (`examples`)

- مكتبة آلة حالة المصادقة الصفرية التبعيات (`Typestate` + `Newtype` + `HashMap`/`BTreeMap`/`BTreeSet` + `Cow` + `RefCell`): [`../examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/)

```bash
cargo test --manifest-path examples/Cargo.toml -p level-02-auth-fsm
```

### مختبر البداية العملي (`exercises` — 17 تمرينًا فاشلًا عمدًا)

- الحزمة: [`../exercises/ex-02-typestate/`](../exercises/ex-02-typestate/) (تمارين الدروس 2.1–2.6 بصفر تبعيات خارجية).

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-02-typestate
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** وسّع [`../examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) بإضافة انتقال حالة جديد محمي بـ `Typestate` واستعلام مكرّر كسول فوق فهرس المهام، مع اختبار `compile_fail` في `rustdoc` يثبت استحالة استدعاء عملية من حالة غير مصرَّح بها.
- **أمر معيار الإنجاز:**

```bash
cargo test --manifest-path examples/Cargo.toml -p level-02-auth-fsm \
  && cargo clippy --manifest-path examples/Cargo.toml -p level-02-auth-fsm --all-targets -- -D warnings \
  && cargo fmt --manifest-path examples/Cargo.toml --all -- --check
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع اختبارات `ex-02-typestate` دون إضعاف أي قيد نوعي.
- [ ] تصمّم آلة حالة `Typestate` داخل `mod` مع `mod sealed` وحقول خاصة و `PhantomData<fn() -> S>` دون تسريب `Send`/`Sync`.
- [ ] تختار بين `impl Trait` و `dyn Trait` و `HashMap` و `BTreeMap` بمبرر قياسي للأداء والذاكرة والأمن.
- [ ] تكتب اختبارات `rustdoc` من نوع `compile_fail` للتحقق الآلي من استحالة إساءة استخدام الواجهة.

---

## التنقّل

- **المستوى السابق:** [المستوى 1: الأساسيات الموحّدة ونموذج الذاكرة](../level-01-foundations/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 3: أدوات الهندسة، معمارية الأخطاء، الاختبارات، والماكروز](../level-03-tooling-errors-testing-macros/README.md)
