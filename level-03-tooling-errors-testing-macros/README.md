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
- **كيف تدرسه مستقلًا؟** اقرأ الدروس الثمانية (8 دروس) بالترتيب، نفّذ مختبر `ex-03-errors-and-macros` (بالميزات الافتراضية وبـ `--all-features`)، ثم افحص الترابط بين حزم مساحة العمل الثلاث في `examples/level-03-*`.

---

## المنهج المرتّب (8 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 3.1 | [Cargo ومساحات العمل (`Workspaces`)](./01-cargo-and-workspaces.md) | توحيد التبعيات، `Feature Flags` الإضافية، `Profiles`، `Cargo.lock`، ووراثة إعدادات Workspace. |
| 3.2 | [هندسة الأخطاء ومعماريتها](./02-error-engineering.md) | عامل `?`، سمة `Error`، والفصل المعماري بين `thiserror` للمكتبات و `anyhow` للتطبيقات. |
| 3.2ب | [احتواء الذعر وأدوات التشخيص](./02b-panic-containment-and-diagnostics.md) | `catch_unwind`، `UnwindSafe`/`AssertUnwindSafe`، `resume_unwind`، `Backtrace`، `set_hook`، و `miette`/`ariadne`/`color-eyre`. |
| 3.3 | [الاختبارات، المحاكاة (`Mocking`)، والتوثيق](./03-testing-and-documentation.md) | اختبارات الوحدة والتكامل و `rustdoc`، حقن الاعتماديات عبر السمات (`Clock` وغيرها)، اختبار الطفرات (`mutation_lab.rs`)، وبناء `Fixtures`. |
| 3.4 | [الماكروز التصريحية (`macro_rules!` وبناء لغات `DSLs`)](./04-declarative-macros.md) | نحو التكرار، النظافة النطاقية (`Hygiene`)، `$crate::`، قواعد التصدير، و `TT-Muncher`. |
| 3.4ب | [الماكروز الإجرائية (`Procedural Macros`)](./04b-procedural-macros.md) | `Derive` (`split_for_impl`)، `Attribute` (`ItemFn`)، `Function-Like` (`syn::parse::Parse`)، تشخيصات `syn::Error::new_spanned`، و `trybuild`. |
| 3.5 | [سطر الأوامر، التدفقات، الملفات، العمليات، و `Serde`](./05-cli-streams-files-and-processes.md) | `BufReader`/`BufWriter`، `std::fs`/`Command` والأنابيب، `clap`، والتسلسل الآمن عبر `serde`. |
| 3.6 | [النشر على `Crates.io` والإصدارات الدلالية (`SemVer`)](./06-publishing-crates-and-semver.md) | تجهيز `Cargo.toml`، التحقق بـ `cargo publish --dry-run`، حماية التوافق بـ `#[non_exhaustive]`، و `docs.rs`. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزم المرجعية القابلة للتشغيل (`examples` — للمقارنة بعد الحل فقط)

> **تنبيه منهجي:** الحزم التالية **حزم مرجعية للمقارنة بعد الحل، لا بديلًا عن التنفيذ**؛ ابدأ دائمًا بتنفيذ مختبر البداية `ex-03-errors-and-macros` وتدريبات `drills/` ومشروع المرحلة (`src/milestone.rs`) بنفسك قبل مراجعتها.

- المكتبة الأساسية (`thiserror` و `serde` وميزات اختيارية، مع الاعتماد على بدائية القراءة المقيَّدة [`bounded-io-primitives`](../examples/bounded-io-primitives/) وبدائية الساعة الحتمية ذات الفشل المغلق [`ttl-store`](../examples/ttl-store/) — مرجع مقارنة): [`../examples/level-03-core-lib/`](../examples/level-03-core-lib/)
- حزمة الماكروز الإجرائية (`#[derive(TypeName)]`، `#[audit_call]`، `route_table!`، واختبارات `trybuild` — مرجع مقارنة): [`../examples/level-03-derive/`](../examples/level-03-derive/)
- أداة سطر الأوامر (`clap` و `anyhow` وإخراج JSON — مرجع مقارنة): [`../examples/level-03-cli/`](../examples/level-03-cli/)

```bash
cargo test --manifest-path examples/Cargo.toml -p bounded-io-primitives -p ttl-store
cargo test --manifest-path examples/Cargo.toml -p level-03-core-lib --all-features
cargo test --manifest-path examples/Cargo.toml -p level-03-core-lib --no-default-features
cargo test --manifest-path examples/Cargo.toml -p level-03-derive -p level-03-cli
cargo run --manifest-path examples/Cargo.toml -p level-03-cli -- --help
printf 'INFO ok\nERROR disk full\n' \
  | cargo run --manifest-path examples/Cargo.toml -p level-03-cli -- --pattern ERROR --json
```

### مختبر البداية العملي ومشروع المرحلة (`exercises` — 29 اختبارًا افتراضيًا / 31 تحت `--all-features` + 6 اختبارات توثيق، الإجمالي 35 افتراضيًا و37 تحت `--all-features`)

- الحزمة: [`../exercises/ex-03-errors-and-macros/`](../exercises/ex-03-errors-and-macros/) وتضم **29 اختبار بداية فاشلًا عمدًا افتراضيًا** (**31 تحت `--all-features`**) + **6 اختبارات توثيق** (منها 4 اختبارات `compile_fail`) بإجمالي **35 اختبارًا افتراضيًا** (**37 اختبارًا تحت `--all-features`**) مقسّمةً حسب المسؤولية الهندسية حتى تختبر كل مهارة من مهارات البناء والأخطاء والماكروز بمعزل:
  - **التمارين الأساسية والتدفقات:** في [`src/lib.rs`](../exercises/ex-03-errors-and-macros/src/lib.rs) (`tenant_registry`، `RetryBudgetError`، المحاكاة عبر `QuotaMeter`، `sum_squared!`/`header_rules!`، وتقييم ترقيات `ReleaseVer` و `HealthProbe`).
  - **تسلسل الأخطاء ورايات CLI والتأطير الثنائي (درسا 3.2 و3.5):** فُصلت هذه التمارين في [`src/cli_framing.rs`](../exercises/ex-03-errors-and-macros/src/cli_framing.rs) (`ConfigLoadError`، `load_retry_delay_from_pairs`، `parse_cli_args`، و`encode_length_prefixed`/`decode_length_prefixed`) لتعزل تحليل الإعدادات والمدخلات الثنائية المقيَّدة السقف عن بقية المختبر.
  - **ماسح ملفات السجلات الآمن من القرص (درسا 3.2 و3.5):** في [`src/log_scanner.rs`](../exercises/ex-03-errors-and-macros/src/log_scanner.rs) (`scan_log_file` للتحقق من مقاطع المسار عبر `Path::components()` وقراءة الملفات والتعافي من السطور التالفة مع معاينات `UTF-8` آمنة).
  - **احتواء الذعر وعزل الحالة (درس 3.2ب):** [`src/panic_containment.rs`](../exercises/ex-03-errors-and-macros/src/panic_containment.rs) (`contain_panic_boundary`، `extract_panic_payload`، و`IsolatedLedger`).
  - **مختبر اختبار الطفرات والماكروز الإجرائية:** [`src/mutation_lab.rs`](../exercises/ex-03-errors-and-macros/src/mutation_lab.rs) (`verify_record_parser` و `MUTANT_PARSERS`)، وحزمة [`ex-03-proc-macro/`](../exercises/ex-03-errors-and-macros/ex-03-proc-macro/src/lib.rs) (`#[derive(AuditFields)]` و `#[trace_tag]`).
  - **التدريبات ومشروع المرحلة وميزانية التخصيص:** **5 تدريبات تشخيص أخطاء مترجم** في `drills/`، وتحدي مشروع المرحلة غير المحلول في [`src/milestone.rs`](../exercises/ex-03-errors-and-macros/src/milestone.rs)، واختبار ميزانية التخصيص في [`tests/allocation_budgets.rs`](../exercises/ex-03-errors-and-macros/tests/allocation_budgets.rs).

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros
cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros --all-features
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** نفّذ مسار التحقق والتشخيص الحتمي للسياسات غير المحلول في `exercises/ex-03-errors-and-macros/src/milestone.rs` (هرمية `PolicyError`، وماكرو `policy_rules!` نظيف النطاق، وتدفق `validate_policy_stream` بفصل `stdout`/`stderr` وتفريغ صريح)، وأكمل التمارين الأساسية وأصلح **5 ملفات تشخيص** في `exercises/ex-03-errors-and-macros/drills/` — ثم قارن حلّك بالحزم المرجعية الثلاث في `examples/level-03-*`.
- **أمر معيار الإنجاز (يفشل على المستودع النظيف حتى تُكمل الحل بالكامل):**

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros --all-features \
  && cargo clippy --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros \
       --all-targets --all-features -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع الاختبارات (37 اختبارًا) تحت `--all-features` في `ex-03-errors-and-macros` (29 اختبار بداية افتراضيًا و31 تحت `--all-features` + 6 اختبارات توثيق، بإجمالي 35 افتراضيًا و37 تحت `--all-features`، وتشمل التمارين الأساسية و`panic_containment` و`drills_compile_and_pass` و`milestone::tests::*` و`semver_boundary` و`ui_diagnostics` و`tests/allocation_budgets.rs`) بلا تعديل على تأكيدات الاختبار.
- [ ] تصلح جميع ملفات تشخيص أخطاء المترجم الخمسة (5 ملفات) في `exercises/ex-03-errors-and-macros/drills/` وتشرح سبب كل خطأ (`E0425`/`E0271`/`E0597`/`E0117`/`private_interfaces`).
- [ ] تميّز بوضوح بين أخطاء المكتبات المهيكلة (`thiserror` مع `Error::source()`) وأخطاء التطبيقات (`anyhow`) دون تكرار نص السبب أو تسريب تفاصيل داخلية.
- [ ] تكتب مجموعة اختبارات تقتل جميع الطفرات المعيبة في `exercises/ex-03-errors-and-macros/src/mutation_lab.rs` (`verify_record_parser` و `MUTANT_PARSERS`).
- [ ] تكتب ماكرو تصريحيًا نظيف المسارات (`$crate::`) وبلا تقييم مزدوج، وتُكمل الماكروز الإجرائية في `ex-03-proc-macro` (`#[derive(AuditFields)]` و `#[trace_tag]`) مع تشخيصات دقيقة واختبارات `compile_fail`/`trybuild`.
- [ ] تفهم قواعد التغييرات الكاسرة في `SemVer`، و `#[non_exhaustive]`، وقاعدة اليتيم (`Orphan Rule`)، وحارس عقود السمات (`Copy + Clone`).

---

## التنقّل

- **المستوى السابق:** [المستوى 2: نمذجة النطاق والتجريد الصفري التكلفة](../level-02-domain-and-abstractions/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 4: التزامن النظمي، الذرّيات، Async مع Tokio، والإجماع الموزَّع](../level-04-concurrency-and-tokio/README.md)
