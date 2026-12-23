# المستوى 3: أدوات الهندسة، معمارية الأخطاء، الاختبارات، والماكروز (كورس مستقل بذاته)

**يؤهّلك هذا الكورس المستقل لبناء مساحات عمل (`Cargo Workspaces`) ومكتبات وأدوات سطر أوامر إنتاجية بلغة Rust: هندسة الأخطاء (`thiserror`/`anyhow`)، استراتيجيات الاختبار والمحاكاة، الماكروز التصريحية والإجرائية (`Proc Macros`)، التعامل مع التدفقات و `Serde`، والنشر الآمن وفق `SemVer`.**

> **كورس مستقل بذاته:** صُمِّم هذا المستوى كدورة هندسة برمجيات متكاملة بلغة Rust يمكنك دخولها مباشرةً لإتقان هيكلة المشاريع متعددة الحزم وبناء المكتبات القابلة للصيانة والنشر.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- هيكلة `Cargo Workspaces` بوراثة التبعيات، وضبط `Feature Flags` الإضافية (`Additive`) و `Profiles` و `Cargo.lock`.
- تصميم هرمية أخطاء نظيفة: أخطاء مهيكلة بـ `thiserror` عند حدود المكتبات مقابل سياق غني بـ `anyhow` عند حدود التطبيقات.
- بناء هرم اختبارات شامل (وحدة، تكامل، `rustdoc`، محاكاة عبر السمات، واختبارات واجهة المترجم `trybuild`).
- كتابة ماكروز تصريحية (`macro_rules!` مع `TT-muncher` و `Hygiene`) وماكروز إجرائية (`Derive`، `Attribute`، `Function-Like`) بتشخيصات دقيقة عبر `syn::Error::new_spanned`.
- بناء أدوات `CLI` احترافية (`clap`، `BufReader`/`BufWriter`، `Command`، `serde`) تفصل `stdout` النقي عن تشخيصات `stderr` وتلتزم بقواعد `SemVer` و `#[non_exhaustive]`.

---

## الدخول المستقل والمتطلبات المسبقة

- **لمن هذا الكورس؟** لمهندسي Rust القادرين على كتابة هياكل وسمات ومكررات ويريدون بناء مشاريع إنتاجية متعددة الحزم وماكروز ومكتبات قابلة للنشر.
- **المتطلبات المسبقة:** إتقان الهياكل والتعدادات والسمات الأساسية (مراجعة اختيارية: [المستوى 2: نمذجة النطاق والتجريد](../level-02-domain-and-abstractions/README.md)).
- **كيف تدرسه مستقلًا؟** اقرأ الدروس الـ 6 بالترتيب، نفّذ مختبر `ex-03-errors-and-macros` (بالميزات الافتراضية وبـ `--all-features`)، ثم افحص الترابط بين حزم مساحة العمل الثلاث في `examples/level-03-*`.

---

## المنهج المرتّب (6 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 3.1 | [Cargo ومساحات العمل (`Workspaces`)](./01-cargo-and-workspaces.md) | توحيد التبعيات، `Feature Flags` الإضافية، `Profiles`، `Cargo.lock`، ووراثة إعدادات Workspace. |
| 3.2 | [هندسة الأخطاء ومعماريتها](./02-error-engineering.md) | عامل `?`، سمة `Error`، والفصل المعماري بين `thiserror` للمكتبات و `anyhow` للتطبيقات. |
| 3.3 | [الاختبارات، المحاكاة (`Mocking`)، والتوثيق](./03-testing-and-documentation.md) | اختبارات الوحدة والتكامل و `rustdoc`، حقن الاعتماديات عبر السمات (`Clock` وغيرها)، وبناء `Fixtures`. |
| 3.4 | [الماكروز التصريحية والإجرائية (`DSLs` & Proc Macros)](./04-macros-declarative-and-procedural.md) | `macro_rules!` و `Hygiene`، وبناء `Derive`/`Attribute`/`Function-Like` عبر `syn`/`quote`/`proc_macro2`. |
| 3.5 | [سطر الأوامر، التدفقات، الملفات، العمليات، و `Serde`](./05-cli-streams-files-and-processes.md) | `BufReader`/`BufWriter`، `std::fs`/`Command` والأنابيب، `clap`، والتسلسل الآمن عبر `serde`. |
| 3.6 | [النشر على `Crates.io` والإصدارات الدلالية (`SemVer`)](./06-publishing-crates-and-semver.md) | تجهيز `Cargo.toml`، التحقق بـ `cargo publish --dry-run`، حماية التوافق بـ `#[non_exhaustive]`، و `docs.rs`. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزم المرجعية القابلة للتشغيل (`examples`)

- المكتبة الأساسية (`thiserror` و `serde` وميزات اختيارية): [`../examples/level-03-core-lib/`](../examples/level-03-core-lib/)
- حزمة الماكروز الإجرائية (`#[derive(TypeName)]`، `#[audit_call]`، `route_table!`، واختبارات `trybuild`): [`../examples/level-03-derive/`](../examples/level-03-derive/)
- أداة سطر الأوامر (`clap` و `anyhow` وإخراج JSON): [`../examples/level-03-cli/`](../examples/level-03-cli/)

```bash
cargo test --manifest-path examples/Cargo.toml -p level-03-core-lib --all-features
cargo test --manifest-path examples/Cargo.toml -p level-03-core-lib --no-default-features
cargo test --manifest-path examples/Cargo.toml -p level-03-derive -p level-03-cli
cargo run --manifest-path examples/Cargo.toml -p level-03-cli -- --help
printf 'INFO ok\nERROR disk full\n' | cargo run --manifest-path examples/Cargo.toml -p level-03-cli -- --pattern ERROR --json
```

### مختبر البداية العملي (`exercises` — 19 تمرينًا فاشلًا عمدًا)

- الحزمة: [`../exercises/ex-03-errors-and-macros/`](../exercises/ex-03-errors-and-macros/) (حدود الرؤية والميزات الإضافية، `ConfigError`، المحاكاة عبر `Clock`، التدفقات، ماكروز `sum_squared!`/`kv_pairs!`، وتوافق `SemVer`).

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros
cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros --all-features
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** وسّع ثلاثية الحزم [`../examples/level-03-core-lib/`](../examples/level-03-core-lib/) و [`../examples/level-03-derive/`](../examples/level-03-derive/) و [`../examples/level-03-cli/`](../examples/level-03-cli/) بإضافة خيار تصفية جديد عبر `clap` مع إخراج JSON نقي على `stdout`، وتشخيصات واضحة على `stderr`، ورمز خروج صريح.
- **أمر معيار الإنجاز:**

```bash
cargo test --manifest-path examples/Cargo.toml -p level-03-core-lib -p level-03-derive -p level-03-cli --all-features \
  && cargo clippy --manifest-path examples/Cargo.toml -p level-03-core-lib -p level-03-derive -p level-03-cli --all-targets --all-features -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع اختبارات `ex-03-errors-and-macros` بالوضعين الافتراضي و `--all-features`.
- [ ] تميّز بوضوح بين أخطاء المكتبات المهيكلة (`thiserror`) وأخطاء التطبيقات (`anyhow`) دون تسريب تفاصيل داخلية.
- [ ] تكتب ماكرو إجرائيًا يُصدر رسائل خطأ دقيقة عند الموضع الصحيح عبر `syn::Error::new_spanned` وتتحقق منها بـ `trybuild`.
- [ ] تفهم قواعد التغييرات الكاسرة في `SemVer` ومتى تضع `#[non_exhaustive]` على الهياكل والتعدادات العامة.

---

## التنقّل

- **المستوى السابق:** [المستوى 2: نمذجة النطاق والتجريد الصفري التكلفة](../level-02-domain-and-abstractions/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 4: التزامن النظمي، الذرّيات، Async مع Tokio، والإجماع الموزَّع](../level-04-concurrency-and-tokio/README.md)
