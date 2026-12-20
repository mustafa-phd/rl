# دورة تعلم Rust في 5 مستويات

تعلّم لغة **Rust** من الصفر حتى الأنماط المتقدمة في **20 درسًا مختصرًا جدًا وواضحًا جدًا** — كل درس يبدأ بالقاعدة المباشرة، ويعرض مثالًا صحيحًا بجانب خطأ قريب، ويكشف خطأً شائعًا، وينتهي بتحدٍ عملي مع حله.

## كيف تستخدم الدورة؟

1. **اقرأ الدرس في 3–5 دقائق** — ركّز على التعليقات بجانب الكود وجدول المقارنة.
2. **توقّع قبل أن تفتح الإجابة** — لا تتجاوز سؤال التوقّع.
3. **جرّب التحدي بنفسك** باستخدام `cargo run` أو [Rust Playground](https://play.rust-lang.org/) قبل فتح الحل.

---

## خريطة المستويات (5 مستويات × 4 دروس)

### المستوى 1: الأساسيات وبناء اللغة
1. [تشغيل أول برنامج وفهم Cargo](level-01-foundations/01-cargo-and-hello.md) — `cargo new` و `cargo check` مقابل `cargo build` و `println!`
2. [المتغيرات، الثبات، والتظليل](level-01-foundations/02-variables-and-mutability.md) — `let` و `mut` و Shadowing و `const`
3. [الأنواع الأساسية، الدوال، والتعبيرات](level-01-foundations/03-types-and-functions.md) — الفرق بين Statement و Expression والأنواع العددية
4. [التحكم في المسار](level-01-foundations/04-control-flow.md) — `if` كتعبير، و `loop` مع قيمة إرجاع، و `while` و `for`

### المستوى 2: الملكية والاستعارة ومدد الصلاحية
1. [الملكية والنقل](level-02-ownership/01-ownership-and-move.md) — Stack مقابل Heap، و `Move` مقابل `Copy` و `Clone`
2. [الاستعارة والمراجع](level-02-ownership/02-borrowing-and-references.md) — `&T` و `&mut T` وقاعدة تعدد القراء أو كاتب واحد
3. [الشرائح والسلاسل النصية](level-02-ownership/03-slices-and-strings.md) — `String` مقابل `&str` والشرائح `&[T]`
4. [مدد الصلاحية (Lifetimes)](level-02-ownership/04-lifetimes.md) — `'a` وقواعد الاستنتاج التلقائي و `'static`

### المستوى 3: الهياكل، التعدادات، ومعالجة الأخطاء
1. [الهياكل والدوال المرتبطة](level-03-types-and-errors/01-structs-and-methods.md) — `struct` و `impl` والفرق بين `&self` و `&mut self` و `self`
2. [التعدادات ومطابقة الأنماط](level-03-types-and-errors/02-enums-and-pattern-matching.md) — `enum` و `match` الشامل و `if let` و `let...else`
3. [بديل `null`: النوع `Option<T>`](level-03-types-and-errors/03-option-and-no-null.md) — التعامل الآمن مع القيم الغائبة دون أخطاء `NullPointerException`
4. [معالجة الأخطاء بـ `Result<T, E>` ومعامل `?`](level-03-types-and-errors/04-result-and-error-handling.md) — الأخطاء القابلة للتعافي مقابل `panic!` وانتشار الأخطاء

### المستوى 4: التعميم، السمات، المجموعات، والاختبارات
1. [الأنواع العامة والسمات](level-04-abstractions-and-testing/01-generics-and-traits.md) — `Generics` و `Traits` و `Trait Bounds` دون تكلفة زمنية
2. [المجموعات والمكررات](level-04-abstractions-and-testing/02-collections-and-iterators.md) — `Vec` و `HashMap` و `Iterator` و `Closures`
3. [تنظيم المشروع: الوحدات والحزم](level-04-abstractions-and-testing/03-modules-and-crates.md) — `mod` و `pub` و `use` والخصوصية الافتراضية
4. [الاختبارات وتوثيق الكود](level-04-abstractions-and-testing/04-testing-and-docs.md) — `#[test]` و `cargo test` واختبارات التوثيق بـ `rustdoc`

### المستوى 5: المؤشرات الذكية، التزامن، والأنماط المتقدمة
1. [المؤشرات الذكية](level-05-advanced-idiomatic/01-smart-pointers.md) — `Box<T>` و `Rc<T>` و `RefCell<T>` ومتى تختار كل واحد
2. [التزامن الآمن](level-05-advanced-idiomatic/02-concurrency-and-atomics.md) — `thread::spawn` و `mpsc` و `Arc<Mutex<T>>` وسمتا `Send`/`Sync`
3. [البرمجة غير المتزامنة](level-05-advanced-idiomatic/03-async-and-futures.md) — `async`/`await` وطبيعة `Future` الكسولة ودور الـ Runtime مثل Tokio
4. [الماكرو، `unsafe`، وأنماط Rust الاصطلاحية](level-05-advanced-idiomatic/04-macros-unsafe-and-patterns.md) — `macro_rules!` وحدود `unsafe` وأنماط `Newtype` و `Typestate`

---

## المصادر المعتمدة

اعتمدت هذه الدورة على قائمة المصادر المنسّقة في ملف [`مصادر.txt`](مصادر.txt)، وربطت كل مستوى بالمراجع الأنسب للتوسع:

| المستوى | أبرز المصادر للتوسع والتطبيق |
| --- | --- |
| **المستوى 1** | The Rust Programming Language، Rust by Example، The Cargo Book، Easy Rust، Tour of Rust، A half-hour to learn Rust |
| **المستوى 2** | Brown University Rust Book (نماذج الصلاحيات)، Common Rust Lifetime Misconceptions، Rustlings |
| **المستوى 3** | The Rust Programming Language (الفصول 5، 6، 9)، Effective Rust، Rust by Practice |
| **المستوى 4** | Comprehensive Rust، Rust API Guidelines، The rustdoc Book، Exercism (مسار Rust بالعربية) |
| **المستوى 5** | Too Many Linked Lists، Rust Atomics and Locks، Async Book، Tokio Tutorial، The Little Book of Rust Macros، Rust Design Patterns، The Rustonomicon، The Rust Performance Book |
