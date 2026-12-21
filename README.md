# دورة هندسة الأنظمة والأمن بلغة Rust (12 مستوى)

**خارطة طريق هندسية سريعة وعالية الإشارة بالعربية + مختبرات عملية تمهيدية (`Starter Labs`)** في **70 درسًا مختصرًا وواضحًا ("مفهوم جدا وقليل جدا")**، صُمِّمت لتوجيهك نحو معايير **مهندس نظم وأمن رئيسي (Principal / Chief Systems & Security Engineer)** في وكالات الأمن السيبراني والدفاع الإلكتروني وشركات التقنية الكبرى.

> **توضيح منهجي صريح:** هذه الدورة **ليست بديلًا** عن الكتب المرجعية المعمّقة أو الخبرة العملية الميدانية؛ بل هي **خارطة طريق منظّمة ونقطة انطلاق مركّزة** تختصر عليك التشتت وتبني النماذج الذهنية الصحيحة بسرعة. لتحقيق إتقان حقيقي، اقرن كل مستوى بالمراجع الأساسية المعمّقة — مثل *Rust Atomics and Locks* و *The Rustonomicon* و *The Linux Programming Interface* و *Programming Rust* — وبمشاريع هندسية واقعية.

## النطاق الهندسي وما هو خارج النطاق

- **المجالات الأساسية المستهدَفة:** نموذج الذاكرة والملكية و`unsafe`/FFI/Miri، التزامن النظمي و`Tokio` والإجماع الموزَّع، واجهات الويب و`gRPC` وقواعد البيانات (`libsql`/Turso و`redb`)، الأداء و`SIMD`، **الهندسة العكسية ولغة التجميع (`x86_64`/`ARM64`)**، **دفاعات استغلال الذاكرة ومقاومة القنوات الجانبية**، **التشفير ما بعد الكمّي (`PQC`) وإدارة المفاتيح العتادية (`HSM`/`TPM`/`PKCS#11`)**، **داخليات Linux و`eBPF` والعزل الأمني (`seccomp`/`Landlock`/`Namespaces`/`Cgroups v2`)**، **الاختبار العشوائي (`Fuzzing`)**، **التحقق الصوري (`proptest`/`Kani`/`Verus`/`Creusot`)**، و**تحصين سلسلة التوريد (`SBOM`/`SLSA`)**.
- **خارج النطاق (مستبعَد صراحةً):** تطوير الويب عبر `WebAssembly`، تطوير الألعاب (`Game Dev`)، وتطبيقات سطح المكتب الرسومية (`Desktop GUI`) — حفاظًا على تركيز المسار الكامل على هندسة الأنظمة والأمن.

## كيف تستخدم هذه الخارطة؟

1. **اقرأ الدرس بتركيز (قراءة سريعة عالية الإشارة)** — ابدأ بالسطر الأول (القاعدة الجوهرية)، ثم قارن المثال الصحيح بالخطأ القريب (`// ❌`) وراجع الخطأ الشائع.
2. **توقّع قبل فتح الإجابة** — قف عند قسم **توقّع النتيجة** وجرّب استنتاج المخرج بنفسك.
3. **طبّق التحدي عمليًا** عبر `cargo run` أو [Rust Playground](https://play.rust-lang.org/) قبل فتح الحل.
4. **حلّ مختبرات البداية الفاشلة عمدًا** في [`exercises/README.md`](exercises/README.md) (بدءًا من [`exercises/ex-01-ownership/`](exercises/ex-01-ownership/) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership`)، ثم **وسّع المختبرات العملية التمهيدية المحلولة (Cargo Workspace)** في [`examples/README.md`](examples/README.md) عبر `cargo test --manifest-path examples/Cargo.toml`، وانتقل منها إلى المراجع الأساسية في جدول [المصادر المعتمدة](#المصادر-المعتمدة) وبناء مشاريعك الواقعية.

### بوصلة التصميم المرجعية (إلهام هندسي، لا بديل عن الشهادات الكاملة)

تستلهم بنية هذه الخارطة مبادئ تعليمية وهندسية من أربعة مراجع عالمية بوصفها **بوصلة تصميم** وليست معادِلًا 1:1 أو بديلًا عن إتمام تلك الدورات أو الشهادات الكاملة:

| المرجع العالمي | ما استُلهم منه في تصميم هذه الخارطة؟ |
| --- | --- |
| **CS50** | الإلهام ببناء نماذج ذهنية من المبادئ الأولى (الذاكرة، البايتات، المكدّس/الكومة، الشبكة)، أمثلة مقارنة (`// ❌`)، وأسئلة **توقّع النتيجة** قبل الكشف عن الحل. |
| **The Odin Project** | الإلهام بالتعلّم القائم على البناء عبر **12 مشروع مرحلة تمهيديًا (Milestone Starter Labs)** قابلة للبناء والتشغيل (`examples/level-*`) بمعيار تحقق عملي قابل للقياس. |
| **CompTIA A+** | الإلهام بالربط العملي بين البرمجيات والعتاد ونظام التشغيل والشبكات واستكشاف الأعطال: هرمية الكاش/الذاكرة، أنظمة ملفات Linux/Windows، `stdin`/`stdout`/`stderr` ورموز الخروج، ومكدّس الشبكة. |
| **AWS Certified Cloud Practitioner** | الإلهام بمفاهيم جاهزية وأمن السحابة الإنتاجية: `/healthz`/`/readyz`، خدمات Stateless، **IAM وأقل صلاحية**، قواعد بيانات مُدارة وطرفية (`libsql`/Turso)، **المسؤولية المشتركة**، وركائز المراقبة الثلاث (`OTLP`). |

---

## خريطة المستويات (12 مستوى — 70 درسًا)

### المستوى 1: الأساسيات الموحّدة ونموذج الذاكرة (`level-01-foundations/`)
1. [1.1 Cargo، المتغيرات، الثبات، والأنواع الأساسية](level-01-foundations/01-cargo-variables-and-types.md) — `let`/`mut`/Shadowing/`const`، الأنواع، وفيضان الأعداد
2. [1.2 الدوال، التعبيرات، والتحكم في المسار](level-01-foundations/02-functions-and-control-flow.md) — Expressions مقابل Statements، و `if`/`loop`/`while`/`for`
3. [1.3 نموذج الذاكرة والملكية](level-01-foundations/03-memory-model-and-ownership.md) — Stack مقابل Heap، و `Move`/`Copy`/`Clone` و `Drop` (RAII)
4. [1.4 الاستعارة والشرائح والسلاسل](level-01-foundations/04-borrowing-and-slices.md) — `&T`/`&mut T`، NLL، و `String`/`&str`/`&[u8]`
5. [1.5 مدد الصلاحية (Lifetimes)](level-01-foundations/05-lifetimes.md) — `'a`، قواعد Elision، ومعنى `T: 'static` الدقيق
6. [1.6 السلاسل النصية (`UTF-8`) ومسارات نظام التشغيل (`OsStr`, `Path`)](level-01-foundations/06-utf8-strings-and-os-paths.md) — `bytes()` مقابل `chars()` مقابل Graphemes، و `OsStr`/`PathBuf` بلا انهيارات
7. [1.7 أدوات اليوم الأول والتنقيح (`clippy`, `rustfmt`, `dbg!`, `lldb`/`gdb`)](level-01-foundations/07-day-one-tooling-and-debugging.md) — قراءة أخطاء `rustc`، `clippy`، `rustfmt`، `dbg!`، `RUST_BACKTRACE`، و `lldb`/`gdb`
8. [1.8 التباين والتوريث الفرعي لمدد الصلاحية (`Lifetime Subtyping & Variance`)](level-01-foundations/08-lifetime-variance.md) — `Covariant` و `Contravariant` و `Invariant` ولماذا `&'a mut T` ثابت في `T`

> **حزمة عملية قابلة للتشغيل:** شغّل ماسح السجلات الصفري التبعيات في [`examples/level-01-log-scanner/`](examples/level-01-log-scanner/) (راجع [`examples/README.md`](examples/README.md)) عبر: `cargo run --manifest-path examples/Cargo.toml -p level-01-log-scanner`.
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق دوال الملكية والاستعارة ومدد الصلاحية وقصّ `UTF-8` والمسارات الآمنة (`longest_slice` و `safe_utf8_prefix` و `split_key_value` و `append_without_cloning` و `push_ref` و `safe_join`) من اختبارات فاشلة عمدًا في [`exercises/ex-01-ownership/`](exercises/ex-01-ownership/) (راجع [`exercises/README.md`](exercises/README.md)) عبر: `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership`.
>
> **مشروع المرحلة 1 (Milestone Project):** وسّع [`examples/level-01-log-scanner/`](examples/level-01-log-scanner/) (أو أنشئ حزمة مستقلة عبر `cargo new log-scanner`) لفحص شرائح نصوص عربية وإيموجي بـ `UTF-8` (`len()` و `chars().count()` و `char_indices()` و `is_char_boundary()`) وبناء مسارات آمنة عبر `PathBuf::join` و `Path::display()` مع التحقق بـ `assert_eq!` داخل `main()` دون أي `unwrap()`.
> **معيار الإنجاز:** `cargo run --manifest-path examples/Cargo.toml -p level-01-log-scanner && cargo clippy --manifest-path examples/Cargo.toml -p level-01-log-scanner --all-targets -- -D warnings && cargo fmt --manifest-path examples/Cargo.toml -p level-01-log-scanner -- --check` (صفر تحذيرات وصفر `panic!` على نصوص عربية وإيموجي ومسارات مختلطة).

### المستوى 2: نمذجة النطاق والتجريد الصفري التكلفة (`level-02-domain-and-abstractions/`)
1. [2.1 الهياكل، التعدادات، والأنواع الجبرية (ADTs)](level-02-domain-and-abstractions/01-structs-enums-and-adts.md) — `struct`، `enum`، `match` الشامل، `if let`، `let...else`
2. [2.2 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، والبرمجة على مستوى الأنواع](level-02-domain-and-abstractions/02-typestate-and-invariants.md) — جعل الحالات غير الصالحة مستحيلة وقت الترجمة بـ `PhantomData` و `const generics`
3. [2.3أ التعميم وقيود السمات](level-02-domain-and-abstractions/03a-generics-and-trait-bounds.md) — الدوال العامة، `where`، `impl Trait`، Turbofish `::<T>`، الدوال الافتراضية، التطبيقات الشاملة (`Blanket Impls`)، وقاعدة اليتيم
4. [2.3ب الأنواع المرتبطة وكائنات السمات](level-02-domain-and-abstractions/03b-associated-types-and-trait-objects.md) — `type Item` مقابل `Trait<T>`، و `dyn Trait` و `vtable`
5. [2.4 المكررات والدوال المغلقة](level-02-domain-and-abstractions/04-iterators-and-closures.md) — `Iterator` الكسول، وسمات `Fn`/`FnMut`/`FnOnce`
6. [2.5 المؤشرات الذكية والتعديل الداخلي](level-02-domain-and-abstractions/05-smart-pointers-and-interior-mutability.md) — `Deref`، `Box`، `Rc`/`Weak`، `Cell`/`RefCell`، `UnsafeCell`، و `Cow<'a, T>`
7. [2.6 هياكل البيانات، التعقيد الخوارزمي (`Big-O`)، والتجزئة الآمنة (`SipHash`)](level-02-domain-and-abstractions/06-collections-complexity-and-hashing.md) — `Vec`/`VecDeque`/`HashMap`/`HashSet`/`BTreeMap`/`BTreeSet`/`BinaryHeap`، `Entry API`، ومقاومة HashDoS

> **حزمة عملية قابلة للتشغيل:** جرّب مكتبة آلة حالة المصادقة الصفرية التبعيات في [`examples/level-02-auth-fsm/`](examples/level-02-auth-fsm/) (راجع [`examples/README.md`](examples/README.md)) عبر: `cargo test --manifest-path examples/Cargo.toml -p level-02-auth-fsm`.
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق تمارين الدروس 2.1–2.6 بصفر تبعيات خارجية: الأنواع الجبرية (`AccessEvent`/`format_access_event`/`extract_admin_id`/`parse_endpoint`)، `Typestate`/`Newtype` (`Port::new` وانتقالات `Connection<State>`)، التعميم والأنواع المرتبطة و `dyn Trait` (`max_metric_value`/`ByteLenDecoder`/`run_decoder`/`sum_dynamic_metrics`)، المكررات الكسولة و `Fn`/`FnMut`/`FnOnce` (`sum_err_payload_lens`/`parse_all_ports`/`call_twice_fn`/`apply_threshold_counter`/`run_once_with_prefix`)، المؤشرات الذكية (`normalize_slashes`/`AuditBuffer`/`TreeNode`)، وهياكل البيانات (`count_frequencies`/`ports_in_range`/`top_k_priorities`) من اختبارات فاشلة عمدًا في [`exercises/ex-02-typestate/`](exercises/ex-02-typestate/) (راجع [`exercises/README.md`](exercises/README.md)) عبر: `cargo test --manifest-path exercises/Cargo.toml -p ex-02-typestate`.
>
> **مشروع المرحلة 2 (Milestone Project):** وسّع [`examples/level-02-auth-fsm/`](examples/level-02-auth-fsm/) (التي تنمذج آلة حالة جلسة بنمط `Typestate` + `Newtype` مع فهرس مهام `HashMap`/`BTreeMap`/`BTreeSet` و `Entry API` و `Cow<'a, str>` و `RefCell`) بإضافة انتقال حالة جديد أو استعلام مكرر مخصّص.
> **معيار الإنجاز:** `cargo test --manifest-path examples/Cargo.toml -p level-02-auth-fsm && cargo clippy --manifest-path examples/Cargo.toml -p level-02-auth-fsm --all-targets -- -D warnings && cargo fmt --manifest-path examples/Cargo.toml -p level-02-auth-fsm -- --check` (مع اختبارات `compile_fail` في `rustdoc` تثبت استحالة الانتقال لحالة غير صالحة).

### المستوى 3: أدوات الهندسة، معمارية الأخطاء، الاختبارات، والماكروز (`level-03-tooling-errors-testing-macros/`)
1. [3.1 Cargo ومساحات العمل (`Workspaces`)](level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md) — Feature Flags، توحيد التبعيات، Profiles، `Cargo.lock`، ووراثة Workspace
2. [3.2 هندسة الأخطاء ومعماريتها](level-03-tooling-errors-testing-macros/02-error-engineering.md) — `Result`، `?`، هرمية الأخطاء، و `thiserror` (للمكتبات) مقابل `anyhow` (للتطبيقات)
3. [3.3 الاختبارات، المحاكاة (Mocking)، والتوثيق](level-03-tooling-errors-testing-macros/03-testing-and-documentation.md) — اختبارات الوحدة والتكامل و `rustdoc`، الـ Fixtures، وتمهيد الاختبار الخصائصي
4. [3.4 الماكروز التصريحية والإجرائية (`DSLs` & Proc Macros)](level-03-tooling-errors-testing-macros/04-macros-declarative-and-procedural.md) — `macro_rules!` (Hygiene وبناء `DSLs`) و Proc Macros (`Derive`, Attribute, Function-Like)
5. [3.5 سطر الأوامر، التدفقات، الملفات، العمليات، و `Serde`](level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md) — `BufReader`/`BufWriter`، `std::env`/`fs`، `Command` والأنابيب، `clap`، و `serde` (JSON/TOML/Bincode)
6. [3.6 النشر على `Crates.io` والإصدارات الدلالية (`SemVer`)](level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md) — بيانات `Cargo.toml`، `cargo publish --dry-run`، قواعد `SemVer` و `#[non_exhaustive]`، و `docs.rs`

> **حزمة عملية قابلة للتشغيل:** شغّل اختبارات المكتبة (`thiserror` و `serde`) والماكرو الإجرائي (`#[derive(TypeName)]`) وأداة سطر الأوامر (`clap` و `anyhow`) في [`examples/level-03-core-lib/`](examples/level-03-core-lib/) و [`examples/level-03-derive/`](examples/level-03-derive/) و [`examples/level-03-cli/`](examples/level-03-cli/) (راجع [`examples/README.md`](examples/README.md)) عبر: `cargo test --manifest-path examples/Cargo.toml -p level-03-core-lib --all-features` و `cargo test --manifest-path examples/Cargo.toml -p level-03-derive -p level-03-cli`، وتجربة الأداة عبر `cargo run --manifest-path examples/Cargo.toml -p level-03-cli -- --help`.
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق تمارين الدروس 3.1–3.6 بصفر تبعيات خارجية: حدود الرؤية والميزات الإضافية (`workspace_auth` و `resolve_additive_features` و `format_audit_tag`)، وهندسة الأخطاء (`ConfigError`/`parse_port`)، والمحاكاة (`Clock`/`is_expired`)، والتدفقات (`filter_lines`/`emit_report`)، والماكرو التصريحي (`sum_squared!`)، وتوافق `SemVer` و `#[non_exhaustive]` (`SemVer::is_cargo_compatible` و `ApiStatus`/`classify_api_status`) من اختبارات فاشلة عمدًا في [`exercises/ex-03-errors-and-macros/`](exercises/ex-03-errors-and-macros/) (راجع [`exercises/README.md`](exercises/README.md)) عبر: `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros` و `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros --all-features`.
>
> **مشروع المرحلة 3 (Milestone Project):** وسّع حزم مساحة العمل [`examples/level-03-core-lib/`](examples/level-03-core-lib/) و [`examples/level-03-derive/`](examples/level-03-derive/) و [`examples/level-03-cli/`](examples/level-03-cli/) بإضافة خيار تصفية جديد (`clap`) مع إخراج JSON نقي على `stdout` وتشخيصات على `stderr` ورمز خروج صريح.
> **معيار الإنجاز:** `cargo test --manifest-path examples/Cargo.toml -p level-03-core-lib -p level-03-derive -p level-03-cli --all-features && cargo clippy --manifest-path examples/Cargo.toml -p level-03-core-lib -p level-03-derive -p level-03-cli --all-targets --all-features -- -D warnings`

### المستوى 4: التزامن النظمي، الذرّيات، Async مع **Tokio**، والإجماع الموزَّع (`level-04-concurrency-and-tokio/`)
1. [4.1 الخيوط، القنوات، وسمتا `Send`/`Sync`](level-04-concurrency-and-tokio/01-threads-channels-and-sync.md) — `thread::scope`، `sync_channel`، `Arc<Mutex/RwLock>`، وتجنّب Deadlocks
2. [4.2 الذرّيات وترتيب الذاكرة](level-04-concurrency-and-tokio/02-atomics-and-memory-ordering.md) — `Atomic*`، و `Relaxed` / `Acquire` / `Release` / `SeqCst`
3. [4.3 الأنماط الخالية من الأقفال (Lock-Free)](level-04-concurrency-and-tokio/03-lock-free-patterns.md) — `compare_exchange_weak`، `try_update`، Spinlock، ومشكلة ABA
4. [4.4 داخليات `async`/`Future`، `Pin`، والمنفّذات](level-04-concurrency-and-tokio/04-async-internals-pin-and-executors.md) — `Poll`، `Waker`، `Pin`، وآلية عمل الـ Executors
5. [4.5 أوقات التشغيل غير المتزامنة (`Tokio`، `smol`، `async-std`)](level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md) — `Tokio` vs `smol` vs `async-std`، Work-Stealing، قنوات `mpsc`/`oneshot`/`broadcast`/`watch`، `select!`، Backpressure، ومزالق Async
6. [4.6 الإجماع الموزَّع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)](level-04-concurrency-and-tokio/06-distributed-consensus-and-dst.md) — انتخاب متعدد الدورات، نسخ السجلات (`AppendEntries`)، تسييج القراءة، والساعات والشبكات المُحاكاة ببذرة حتمية

> **حزمة عملية قابلة للتشغيل:** شغّل اختبارات وأمثلة **Tokio** ومحاكاة **Raft/DST** الحتمية (بما فيها `broadcast` و `Semaphore` و `select!` والإيقاف الآمن ووحدة `raft_dst` بصفر تبعيات إضافية) في [`examples/level-04-tokio/`](examples/level-04-tokio/) (راجع [`examples/README.md`](examples/README.md)) عبر: `cargo test --manifest-path examples/Cargo.toml -p level-04-tokio`، وأمثلة `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example tasks_and_channels` و `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example select_and_shutdown` و `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example raft_dst_sim`.
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق تمارين الخيوط النطاقية والضغط العكسي والذرّيات وحلقة CAS و `Future`/`Pin` وانضباط أقفال Async ونصاب Raft/BFT والمحاكاة الحتمية (`scoped_parallel_max` و `bounded_try_send_and_drain` و `BoundedCounter` و `OnceSignal` و `DropBarrier` و `SumFuture`/`poll_to_ready` و `push_and_len_send` و `raft_quorum`/`bft_quorum`/`ElectionSafetyTracker`/`seeded_dst_election_trace`) من اختبارات فاشلة عمدًا في [`exercises/ex-04-atomics/`](exercises/ex-04-atomics/) (راجع [`exercises/README.md`](exercises/README.md)) عبر: `cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics`.
>
> **مشروع المرحلة 4 (Milestone Project):** ابنِ فوق [`examples/level-04-tokio/`](examples/level-04-tokio/) مجمّع عمّال غير متزامن (Bounded Worker Pool) بضغط عكسي (`Semaphore`) ومهلة لكل مهمة وإيقاف آمن (`CancellationToken`/`watch`).
> **معيار الإنجاز:** `cargo test --manifest-path examples/Cargo.toml -p level-04-tokio && cargo clippy --manifest-path examples/Cargo.toml -p level-04-tokio --all-targets -- -D warnings`

### المستوى 5: واجهات الويب، `gRPC`، وقواعد البيانات (`level-05-web-and-databases/`)
1. [5.1 واجهات الويب و `HTTP`: `Axum`, `hyper`, `reqwest`](level-05-web-and-databases/01-web-apis-axum-hyper-reqwest.md) — التوجيه غير المتزامن، المستخرجات والحالة المشتركة (`Arc`)، أنماط الخادم/العميل، و Timeouts/Backpressure
2. [5.1ب خدمات `gRPC` (`tonic`) وطبقات الوسيط (`tower::Service` و `Layer`)](level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md) — Protobuf فوق HTTP/2 بـ `tonic`، وتكوين طبقات Rate Limiting و Timeout و Retry و Tracing عبر `tower`
3. [5.2 قواعد البيانات و `ORM` والتخزين المدمج: `sqlx`, `libsql`, `Diesel`, `redb`](level-05-web-and-databases/02-databases-sqlx-libsql-diesel.md) — SQL المفحوص وقت الترجمة مقابل ORM مقابل `libsql`/Turso (SQLite مدمج غير متزامن مع النسخ المضمَّنة والمزامنة) مقابل `redb`/`sled` (Rust نقي و ACID)، مجمّع الاتصالات، Migrations، ومنع SQL Injection
4. [5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و`PKCE` و`OIDC` و`JWT` مقابل `PASETO` في `Axum`](level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) — `OAuth 2.0` + `PKCE (S256)` (`RFC 6749`/`7636`/`9700`)، `OIDC` (`ID Token` و`JWKS` مع `kid` و`state`/`nonce`)، `JWT` مثبَّت الخوارزمية وتدوير `Refresh Token` مقابل `PASETO v4` (`ImplicitAssertion`)، و`FromRequestParts`/`Tower` بـ `PhantomData` و`BoxFuture`

> **حزمة عملية قابلة للتشغيل:** جرّب موجّه `Axum` + طبقات `tower` (`oneshot` مع مسار `/me` المحمي بمستخرج `FromRequestParts` للرمز الحامل `Bearer`) ووحدة المصادقة `auth` (`PKCE S256` و `OIDC` و `JWT HS256` و `PASETO v4.local` وقائمة إلغاء `jti`) واستعلامات `libsql` غير المتزامنة المعلَّمة ومعاملات `redb` ACID في [`examples/level-05-web-db/`](examples/level-05-web-db/) عبر: `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db`.
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق مستخرجات الويب والضغط العكسي وفحوصات السحابة وإعادة المحاولة المتكافئة واستعلامات SQL المعلَّمة ومجمّع الاتصالات ومصادقة الويب (`parse_user_id` و `admit_request` و `probe_status` و `EnvSecret::from_non_empty` و `backoff_ms` و `retry_idempotent` و `PreparedQuery` و `build_where_filter` و `Pool` و `validate_pkce_verifier`/`verify_pkce_challenge_ct` و `validate_oidc_callback` و `guard_jwt_header` و `RefreshTokenStore`) من اختبارات فاشلة عمدًا في [`exercises/ex-05-web-db/`](exercises/ex-05-web-db/) (راجع [`exercises/README.md`](exercises/README.md)) عبر: `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db`.
>
> **مشروع المرحلة 5 (Milestone Project):** وسّع [`examples/level-05-web-db/`](examples/level-05-web-db/) بنقطتَي `/healthz` و `/readyz` ومسار `/me` المحمي بمستخرج `Bearer` (`FromRequestParts`) ووحدة `auth` (`PKCE`/`OIDC`/`JWT`/`PASETO`/إلغاء `jti`) وطبقات `tower` (Timeout + ConcurrencyLimit + LoadShed) مع مسار CRUD معلَّم عبر `libsql`/Turso وتخزين `redb`.
> **معيار الإنجاز:** `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db && cargo clippy --manifest-path examples/Cargo.toml -p level-05-web-db --all-targets -- -D warnings`

### المستوى 6: أمن الويب وثغرات التطبيقات و `OWASP` بلغة Rust (`level-06-web-and-application-security/`)
1. [6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)](level-06-web-and-application-security/01-authentication-identity-and-ato.md) — تجاوز التسجيل والتلاعب بالاستجابة، ثغرات `JWT`/`SAML`/Okta متعدد المستأجرين، `Pre-Hijacking`، تسريب `OAuth/OIDC`، التخمين، تثبيت الجلسة، وتجاوز `MFA` مع `Typestate`
2. [6.2 التفويض والتحكم بالوصول وتسريب البيانات (`BAC`, `IDOR`, `BOLA` & Data Exposure)](level-06-web-and-application-security/02-authorization-idor-and-data-exposure.md) — `IDOR`/`BOLA`/`BFLA`، لوحات الإدارة، عزل `tenant_id`، `Mass Assignment` (`#[serde(deny_unknown_fields)]`)، تصدير `CSV`، تسريب الأسرار (`Secret<T>`)، `.env`/`.git`، وتجريد `EXIF`
3. [6.3 تزوير الطلبات عبر المواقع والدفاع متعدد الطبقات (`Deep CSRF`, `Clickjacking`, `CORS` & `CSWSH`)](level-06-web-and-application-security/03-csrf-clickjacking-cors-and-cswsh.md) — `Form`/`JSON`/`Login` CSRF، `CSRF → ATO`، `CSWSH`، رمز `HMAC-Signed Session-Bound Double-Submit`، `SameSite`، `Fetch Metadata`، `CORS` الصارم، و`frame-ancestors 'none'`
4. [6.4 الحقن وتنفيذ الشيفرات ورفع الملفات (`SQLi`, `SSTI`, `XSS`, `XXE`, `Deserialization` & `ReDoS`)](level-06-web-and-application-security/04-injection-xss-file-upload-and-parsing.md) — `Blind SQLi`، `NoSQL`/`LDAP`/`XPath`، `SSTI` (`Askama`)، `Command Injection`، `XXE`، `Path Traversal`/`Zip Slip`، كل أنواع `XSS` (`SVG`/`.docx`/CSP/WAF)، `Magic Bytes`، و`regex` الخطي ضد `ReDoS`
5. [6.5 هجمات البروتوكولات والذاكرة المخبأة والتزامن و`GraphQL`](level-06-web-and-application-security/05-protocol-ssrf-cache-race-and-graphql.md) — `SSRF` (`IMDSv2` و`DNS Rebinding` مع `SocketAddr` مثبَّت)، `HTTP Request Smuggling` (`hyper`)، `Cache Poisoning/Deception`، `Single-Packet Race Conditions`، `Host Header Injection`، وأمن `GraphQL`
6. [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات (`Infrastructure`, `DoS` & `Patch Bypass`)](level-06-web-and-application-security/06-infrastructure-dos-and-patch-bypass.md) — `Subdomain Takeover`، `IIS Tilde (~1)`، منع `panic!`/`HashDoS` (`SipHash`)/`Zip Bombs`/`Slowloris` (`tower_http`)، وهندسة منع `Patch Bypass`
7. [6.7 مصفوفة `OWASP` الشاملة (2020–2026) — 60 ثغرة وربطها بالدفاع المعماري في Rust](level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md) — 60 ثغرة عبر 6 إصدارات (`Web 2021`، `CI/CD`، `Kubernetes`، `API 2023`، `LLM/GenAI`، و`OWASP Top 10:2025`) مربوطة بدفاعات Rust المعمارية

> **حزمة عملية قابلة للتشغيل:** شغّل اختبارات ومثال دفاعات أمن الويب و `OWASP` المحصَّنة بـ `#![forbid(unsafe_code)]` (`auth` و `access` و `csrf` و `injection` و `protocol`) في [`examples/level-06-web-security/`](examples/level-06-web-security/) (راجع [`examples/README.md`](examples/README.md)) عبر: `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security` وتشغيل المثال الشامل عبر: `cargo run --locked --manifest-path examples/Cargo.toml -p level-06-web-security --example web_security_demo`.
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق 6 ثوابت أمنية جوهرية بصفر تبعيات خارجية (`verify_fetch_metadata` و `constant_time_eq` و `is_safe_ssrf_ip` و `safe_join_relative_path` و `validate_safe_redirect` و `authorize_tenant_resource`) من اختبارات فاشلة عمدًا في [`exercises/ex-06-web-security/`](exercises/ex-06-web-security/) (راجع [`exercises/README.md`](exercises/README.md)) عبر: `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`.
>
> **مشروع المرحلة 6 (Milestone Project):** وسّع [`examples/level-06-web-security/`](examples/level-06-web-security/) بإضافة قاعدة فحص جديدة لبوابة أمن الويب (آلة حالة مصادقة و`MFA` بـ `Typestate`، عزل مستأجرين `TenantScoped<T>`، حارس `HMAC-Signed Session-Bound Double-Submit CSRF` مع `Fetch Metadata`، مُحقِّق رفع ملفات بـ `Magic Bytes` و`Zip Slip`، وحارس `SSRF` وميزانية `GraphQL` وحجز ذرّي متكافئ) بلا أي `unwrap()` على مدخلات غير موثوقة.
> **معيار الإنجاز:** `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security && cargo clippy --manifest-path examples/Cargo.toml -p level-06-web-security --all-targets -- -D warnings && cargo run --locked --manifest-path examples/Cargo.toml -p level-06-web-security --example web_security_demo`

### المستوى 7: الأداء، التحليل (`Profiling`)، و **SIMD** (`level-07-performance-profiling-simd/`)
1. [7.1 تخطيط الذاكرة، محلية الكاش، التشارك الزائف، و `SoA` مقابل `AoS`](level-07-performance-profiling-simd/01-memory-layout-and-cache-locality.md) — `#[repr(C)]`، المحاذاة، Niche Optimization، و False Sharing
2. [7.2 التحليل (Profiling) والقياس الدقيق](level-07-performance-profiling-simd/02-profiling-and-benchmarking.md) — `perf`، Flamegraphs، `criterion`، و `std::hint::black_box`
3. [7.3 التحسين الصفري التخصيص والمسارات الساخنة](level-07-performance-profiling-simd/03-zero-allocation-and-hot-paths.md) — إعادة استخدام المخازن (`clear()`), `Cow`، و `#[inline]`/`#[cold]`
4. [7.4 المعالجة المتجهية (`SIMD`)](level-07-performance-profiling-simd/04-simd-vectorization-and-intrinsics.md) — Auto-Vectorization، `std::simd` المحمول، وتعليمات العتاد `std::arch` وشروط المحاذاة والسلامة
5. [7.5 محلّلات `SIMD` والأقنعة البتّية والماسحات بلا تفرّع (`simdjson` / `gigatoken` / `simdxml`)](level-07-performance-profiling-simd/05-simd-parsers-bitmasks-and-branchless-scanners.md) — تصنيف 64 بايت بـ **AVX2** (جداول Nibble عبر `_mm256_shuffle_epi8`) و SWAR (`u64`)، قناع التهريب بلا تفرّع (`compute_escaped_mask_u64`)، `PCLMULQDQ` مقابل `prefix_xor_u64`، دوران `trailing_zeros()`/`blsr`، وشريط `Flat Tape` صفري النسخ (`&[u8]`)

> **حزمة عملية قابلة للتشغيل:** جرّب اختبارات وقياسات `AoS`/`SoA`، إعادة استخدام المخازن، `wide::f32x8`، وماسحات الأقنعة البتّية بنمط SWAR و **AVX2 بكتل 64 بايت**: `scanner` (`scan_simd`) مع قناع التهريب بلا تفرّع والشريط المسطّح، ومقطّع النصوص `gigatoken`، ومحلّل `simdxml` في [`examples/level-07-performance/`](examples/level-07-performance/) عبر: `cargo test --manifest-path examples/Cargo.toml -p level-07-performance` و `cargo bench --manifest-path examples/Cargo.toml -p level-07-performance`.
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق تمارين الدروس 7.1–7.5 بصفر تبعيات خارجية: تخطيط الذاكرة وعزل سطر الكاش 128B (`CompactRecord` و `CachePaddedSlot`)، والقياس الدقيق بـ `black_box` (`measure_ns_per_iter`)، والمسار الصفري التخصيص (`append_csv_reuse` و `sanitize_tabs`)، والضرب النقطي الصديق لـ Auto-Vectorization (`dot_product_auto_simd`)، وأقنعة `SWAR` البتّية (`eq_mask_u64` و `prefix_xor` و `count_structural_commas`) من اختبارات فاشلة عمدًا في [`exercises/ex-07-perf-swar/`](exercises/ex-07-perf-swar/) (راجع [`exercises/README.md`](exercises/README.md)) عبر: `cargo test --manifest-path exercises/Cargo.toml -p ex-07-perf-swar`.
>
> **مشروع المرحلة 7 (Milestone Project):** وسّع [`examples/level-07-performance/`](examples/level-07-performance/) بمسار ساخن صفري التخصيص (SoA أو ماسح SWAR/SIMD) وقارن تسريعه إحصائيًا ضد النسخة التقليدية بـ `criterion`.
> **معيار الإنجاز:** `cargo test --manifest-path examples/Cargo.toml -p level-07-performance && cargo bench --manifest-path examples/Cargo.toml -p level-07-performance -- --test && cargo clippy --manifest-path examples/Cargo.toml -p level-07-performance --all-targets -- -D warnings`

### المستوى 8: البرمجة منخفضة المستوى، `unsafe`، FFI، Miri، والمعقّمات (`level-08-unsafe-ffi-and-miri/`)
1. [8.1 المؤشرات الخام وثوابت السلامة](level-08-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md) — `*const T`/`*mut T`، قدرات `unsafe` الخمس، و Validity مقابل Safety
2. [8.2 الترادف ونموذج Stacked/Tree Borrows](level-08-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md) — `noalias`، Provenance وواجهات **Strict Provenance** (`addr`/`with_addr`/`map_addr`/`without_provenance`)، `addr_of_mut!`، و `UnsafeCell<T>`
3. [8.3 التكامل مع C و ABI](level-08-unsafe-ffi-and-miri/03-c-ffi-and-abi.md) — `unsafe extern "C"`، `#[repr(C)]`، `CStr`/`CString`، المقابض المعتمة (`OpaqueHandle`)، فك ترميز التعداد بـ `TryFrom`، ردود النداء القابلة للفراغ (`Option<extern "C" fn>`)، و `catch_unwind`
4. [8.4 المخصصات المخصصة والتحقق بـ Miri](level-08-unsafe-ffi-and-miri/04-custom-allocators-and-miri.md) — `GlobalAlloc`، `Layout`، `MaybeUninit`، وكشف UB بـ `cargo miri`
5. [8.5 المعقّمات (`ASan`/`TSan`/`MSan`)، التتبع المهيكَل (`tracing`)، وتفريغ النواة](level-08-unsafe-ffi-and-miri/05-sanitizers-tracing-and-core-dumps.md) — معقّمات LLVM عبر FFI، `tracing`/`tracing-subscriber`، و Core Dumps
6. [8.6 ميزات إصدار Rust 2024 الحديثة (`async || {}`, `use<..>`, `unsafe extern`, `LazyLock`)](level-08-unsafe-ffi-and-miri/06-rust-2024-edition-features.md) — الدوال المغلقة غير المتزامنة، الالتقاط الدقيق بـ `use<..>`، حدود `unsafe extern`/`#[unsafe(no_mangle)]`، إضافات `unsafe` في 2024 (`std::env::set_var`، `unsafe_op_in_unsafe_fn`، `static_mut_refs`، و `&raw`)، و `LazyLock`/`OnceLock`

> **حزمة عملية قابلة للتشغيل:** شغّل اختبارات وأمثلة `unsafe` و C FFI و **Miri** و `GlobalAlloc` و `tracing` في [`examples/level-08-unsafe-miri/`](examples/level-08-unsafe-miri/) (راجع [`examples/README.md`](examples/README.md)) عبر: `cargo test --manifest-path examples/Cargo.toml -p level-08-unsafe-miri`، وفحص **Miri** عبر `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-08-unsafe-miri --lib`، وأمثلة `cargo run --manifest-path examples/Cargo.toml -p level-08-unsafe-miri --example c_ffi_boundary` و `cargo run --manifest-path examples/Cargo.toml -p level-08-unsafe-miri --example counting_allocator` و `cargo run --manifest-path examples/Cargo.toml -p level-08-unsafe-miri --example tracing_spans`.
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق تمارين الدروس 8.1–8.6 بصفر تبعيات وتوافق كامل مع **Miri** و **Rust 2024** (`split_at_mut_raw` و `SharedCounter` و `PackedHeader` و `safe_slice_from_ffi` و `ffi_inspect_cstr` و `ffi_guarded_div` و `init_array` و `try_init_array_panic_safe` و `OwnedBox<T>` و `checked_ffi_slice` و `AuditSpan` و `swap_with_raw_ptrs`/`increment_via_raw_mut`/`default_runtime_tag`/`init_once_port`/`take_first_n`) من اختبارات فاشلة عمدًا في [`exercises/ex-08-unsafe-ffi/`](exercises/ex-08-unsafe-ffi/) (راجع [`exercises/README.md`](exercises/README.md)) عبر: `cargo test --manifest-path exercises/Cargo.toml -p ex-08-unsafe-ffi` ثم تحقّق من انعدام UB عبر `cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-08-unsafe-ffi`.
>
> **مشروع المرحلة 8 (Milestone Project):** أضف بنية منخفضة المستوى آمنة الغلاف (`MaybeUninit` أو حدّ FFI مفحوص الطول) داخل [`examples/level-08-unsafe-miri/`](examples/level-08-unsafe-miri/) مع تعليق `// SAFETY:` وتتبّع `tracing` يحجب الأسرار.
> **معيار الإنجاز:** `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-08-unsafe-miri --lib && cargo clippy --manifest-path examples/Cargo.toml -p level-08-unsafe-miri --all-targets -- -D warnings`

### المستوى 9: الشبكات عالية الموثوقية، التشفير، والأمن ما بعد الكمّي (`level-09-networking-crypto-and-pqc/`)
1. [9.1 البروتوكولات الثنائية والتحليل الصفري النسخ](level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md) — `&'a [u8]`، `split_at_checked`، Endianness، وسقوف الذاكرة ضد DoS
2. [9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار](level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md) — AEAD/Hashing، `subtle` Constant-Time، و `write_volatile` / `zeroize`
3. [9.2ب أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و`PKCE S256`)](level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md) — الصيغ السلكية لـ `JOSE`، تثبيت الخوارزمية و`kid`/تدوير `JWKS`، تأطير `PAE` و`PASETO v4.local`/`v4.public`، و`PKCE S256` بزمن ثابت
4. [9.3 التهديدات الكمّية والتشفير ما بعد الكمّي (`PQC`)](level-09-networking-crypto-and-pqc/03-quantum-threats-and-post-quantum-crypto.md) — خوارزميتا **Shor** و **Grover**، **HNDL**، معايير NIST (**ML-KEM** / **ML-DSA** / **SLH-DSA**)، والهجين **X25519 + ML-KEM-768**
5. [9.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد](level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md) — libFuzzer، `Cargo.lock`، RustSec/`cargo-audit`/`cargo-deny`/`cargo-vet`، Reproducible Builds، و `#![forbid(unsafe_code)]`
6. [9.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF`/`PE`) وآلات البايت كود الآمنة](level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md) — تحليل صفري النسخ لـ ELF/PE وآلات بايت كود محمية بسقوف الوقود والمكدس والفيضان

> **حزمة عملية قابلة للتشغيل:** شغّل اختبارات ومثال التأطير الثنائي و `AES-256-GCM` و `subtle`/`zeroize` و **PQC** (`ML-KEM-768`/`ML-DSA-65`/`HKDF`) وأهداف `Arbitrary` ومحلّلات `ELF64`/`PE` وآلة البايت كود المحصَّنة (`binary_vm`) في [`examples/level-09-crypto-pqc/`](examples/level-09-crypto-pqc/) (راجع [`examples/README.md`](examples/README.md)) عبر: `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc` ومثال الجلسة الهجينة `cargo run --manifest-path examples/Cargo.toml -p level-09-crypto-pqc --example secure_session`.
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق تمارين الدروس 9.1–9.5 بصفر تبعيات خارجية عبر التأطير الثنائي الصفري النسخ والعمليات ثابتة الزمن وتصفير الأسرار ومُجمِّع PQC الهجين وأهداف الاختبار العشوائي ومحلّل `ELF64` وآلة البايت كود (`parse_bounded_frame` و `ct_eq` و `ct_select` و `zeroize_bytes` و `SecretBuf<N>` و `build_hybrid_kdf_input` و `fips_param_sizes` و `hybrid_x25519_mlkem768_fits_mtu` و `fuzz_parse_tlv` و `parse_elf64_magic_and_class` و `Vm::exec_bounded`) من اختبارات فاشلة عمدًا في [`exercises/ex-09-constant-time/`](exercises/ex-09-constant-time/) (راجع [`exercises/README.md`](exercises/README.md)) عبر: `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.
>
> **مشروع المرحلة 9 (Milestone Project):** وسّع [`examples/level-09-crypto-pqc/`](examples/level-09-crypto-pqc/) بنوع إطار ثنائي جديد (Big-Endian + سقف `MAX_PAYLOAD`) محمي بـ `AES-256-GCM` ومفتاح مشتق من `ML-KEM-768` مع هدف تراجع `Arbitrary` تحت `#![forbid(unsafe_code)]`.
> **معيار الإنجاز:** `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc && cargo clippy --manifest-path examples/Cargo.toml -p level-09-crypto-pqc --all-targets -- -D warnings`

### المستوى 10: أنظمة التشغيل، `no_std`، و **eBPF** (`level-10-os-nostd-and-ebpf/`)
1. [10.1 البرمجة بدون مكتبة قياسية (`#![no_std]` و `alloc`)](level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md) — `core` مقابل `alloc` مقابل `std`، `#[panic_handler]`، و `FixedBuf`
2. [10.2 العتاد، MMIO، والمقاطعات](level-10-os-nostd-and-ebpf/02-mmio-volatile-and-interrupts.md) — `read_volatile`/`write_volatile`، DMA Fences، والأقسام الحرجة للمقاطعات
3. [10.2ب طبقة تجريد العتاد المحمولة (`embedded-hal`)](level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md) — سمات `OutputPin`/`SpiDevice` لمشغّلات محمولة عبر `nrf-hal` و `rppal` واختبارها بـ Mock
4. [10.3 استدعاءات النظام والعزل الأمني](level-10-os-nostd-and-ebpf/03-syscalls-and-sandboxing.md) — Syscalls، `OwnedFd` (I/O Safety)، و `seccomp-bpf`/Landlock/`cap-std`
5. [10.4 تقنية **eBPF** ومراقبة النواة والشبكة بلغة Rust (`aya`)](level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md) — فحص الحزم (XDP/TC)، تتبع الـ Syscalls وكشف الاختراق بـ `aya` وقيود مدقّق eBPF

> **حزمة عملية قابلة للتشغيل:** جرّب مكتبة `#![no_std]` بصفر تبعيات خارجية (`FixedBuf` و `VolatileReg` و `SecureFrame`) في [`examples/level-10-nostd/`](examples/level-10-nostd/) عبر: `cargo check --manifest-path examples/Cargo.toml -p level-10-nostd` و `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق تمارين الدروس 10.1–10.4 بصفر تبعيات خارجية وببناء `#![no_std]` نقي: مخزن المكدس الثابت (`FixedBuf<N>`)، سجل العتاد المحاكى (`VolatileReg<u32>`)، مشغّل `embedded-hal` المحمول (`TempSensor`/`pulse_reset`)، مرشّح حزم `XDP` (`xdp_filter_packet`)، وعزل `seccomp-bpf`/`Landlock` (`eval_seccomp_filter`/`validate_landlock_rel_path`) من اختبارات فاشلة عمدًا في [`exercises/ex-10-nostd-mmio/`](exercises/ex-10-nostd-mmio/) (راجع [`exercises/README.md`](exercises/README.md)) عبر: `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.
>
> **مشروع المرحلة 10 (Milestone Project):** وسّع [`examples/level-10-nostd/`](examples/level-10-nostd/) بمشغّل سجل عتادي أو محلّل إطارات `#![no_std]` ثابت السعة (`FixedBuf` + `VolatileReg`) بلا أي تخصيص Heap أو تبعيات خارجية.
> **معيار الإنجاز:** `cargo check --manifest-path examples/Cargo.toml -p level-10-nostd && cargo test --manifest-path examples/Cargo.toml -p level-10-nostd && cargo clippy --manifest-path examples/Cargo.toml -p level-10-nostd --all-targets -- -D warnings`

### المستوى 11: الهندسة العكسية، التحصين العتادي، داخليات Linux، وسلسلة التوريد (`level-11-reverse-engineering-and-hardening/`)
1. [11.1 الهندسة العكسية ولغة التجميع (`x86_64` / `ARM64`)](level-11-reverse-engineering-and-hardening/01-reverse-engineering-and-assembly.md) — `objdump`/`cargo-show-asm`/Ghidra، اتفاقيات الاستدعاء (`System V AMD64`/`AAPCS64`)، إطارات المكدس، وتحليل ثنائيات Rust المجرَّدة
2. [11.2 دفاعات استغلال الذاكرة والقنوات الجانبية (`ASLR`, `PIE`, `CFI`, `Spectre`)](level-11-reverse-engineering-and-hardening/02-memory-mitigations-and-side-channels.md) — `ASLR`/`PIE`/`NX`/`Stack Canaries`/`CFI`/`Shadow Stack`، ومقاومة القنوات الجانبية وتوقيت الكاش
3. [11.3 النقل الآمن (`TLS 1.3`, `QUIC`, `Noise`) وإدارة المفاتيح العتادية (`HSM` / `TPM` / `PKCS#11`)](level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md) — `rustls`، `quinn`، `snow`، وإبقاء المفاتيح الخاصة داخل العتاد عبر مقابض توقيع معتمة
4. [11.4 داخليات Linux المتقدمة (`io_uring`, `Namespaces`, `Cgroups v2`)](level-11-reverse-engineering-and-hardening/04-advanced-linux-internals-io-uring-and-isolation.md) — حلقات الإدخال/الإخراج `SQ`/`CQ` فائقة الإنتاجية، وعزل الحاويات بـ `Namespaces` و `Cgroups v2` مع `seccomp`/Landlock
5. [11.5 أمن سلسلة التوريد المتقدم (`SBOM`, `SLSA`) والمراقبة الموزَّعة (`OpenTelemetry`)](level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md) — `cargo-auditable`، قوائم CycloneDX/SPDX، إثبات مصدر `SLSA`/Sigstore، وتصدير `tracing` عبر `OTLP`

> **حزمة عملية قابلة للتشغيل:** جرّب التحصين ومقارنة `subtle`/تصفير `zeroize` ومصافحة `Noise_XX` (`snow`) ومدقّق سياسات العزل و`SLSA`/`SBOM` في [`examples/level-11-security/`](examples/level-11-security/) عبر: `cargo test --manifest-path examples/Cargo.toml -p level-11-security`.
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق بدائيات الهندسة العكسية وبصمات ABI وتحصين الذاكرة ونظافة المفاتيح وعزل Linux (`Cgroups v2`/`seccomp`) وبوابة `SLSA` ومحلّل `traceparent` (`rotl32` و `classify_rust_symbol` و `parse_vtable_header` و `verify_pinned_fingerprint` و `spectre_safe_get` و `SecretBuf` و `CgroupV2::try_admit` و `IsolationPolicy` و `Artifact::verify` و `parse_traceparent`/`child_traceparent`) من اختبارات فاشلة عمدًا في [`exercises/ex-11-hardening/`](exercises/ex-11-hardening/) (راجع [`exercises/README.md`](exercises/README.md)) عبر: `cargo test --manifest-path exercises/Cargo.toml -p ex-11-hardening`.
>
> **مشروع المرحلة 11 (Milestone Project):** وسّع [`examples/level-11-security/`](examples/level-11-security/) بمدقّق سياسة نشر سحابي يتحقق من عدم التشغيل كـ `root` وتطابق بصمة `SLSA`/`SBOM` قبل قبول جلسة `Noise_XX` مشفّرة.
> **معيار الإنجاز:** `cargo test --manifest-path examples/Cargo.toml -p level-11-security && cargo clippy --manifest-path examples/Cargo.toml -p level-11-security --all-targets -- -D warnings`

### المستوى 12: التحقق الصوري، البرهان الرياضي، ومشروع التخرج المعماري (`level-12-formal-verification-and-capstone/`)
1. [12.1 الاختبار الخصائصي (`proptest`)](level-12-formal-verification-and-capstone/01-property-based-testing-proptest.md) — الاستراتيجيات، Shrinking، وخصائص Roundtrip و Idempotence و Oracle
2. [12.2 فحص النماذج المحدود بـ **Kani**](level-12-formal-verification-and-capstone/02-bounded-model-checking-kani.md) — `#[kani::proof]`، `kani::any()`، `kani::assume`/`assert!`، و `#[kani::unwind]`
3. [12.3 التحقق الاستنتاجي والعقود الصورية (**Verus** / **Creusot** / **Prusti**)](level-12-formal-verification-and-capstone/03-deductive-verification-verus-creusot-prusti.md) — `requires`/`ensures`/`invariant`/`decreases`، وكود Ghost/`spec fn`
4. [12.4 تصميم الثوابت الموجَّه بالبرهان](level-12-formal-verification-and-capstone/04-proof-oriented-invariant-design.md) — عزل النواة النقية، الثوابت المحروسة بالنوع، وهرم الثقة (Assurance Pyramid)
5. [12.5 مشروع التخرج المعماري (`Principal Systems & Security Capstone`)](level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md) — دمج المستويات الاثني عشر في نواة بروتوكول وطابور حلقي عالي الموثوقية

> **حزمة عملية قابلة للتشغيل:** جرّب اختبارات `proptest` وحزم برهان **Kani** المتوافقة (`#[cfg(kani)]`) ونظام التخرج رباعي الوحدات (`protocol` و `queue` (`RingQueue`) و `service` و `fuzz`) مباشرةً في [`examples/level-12-verification/`](examples/level-12-verification/) عبر: `cargo test --manifest-path examples/Cargo.toml -p level-12-verification` وتشغيل المثال المتكامل عبر: `cargo run --locked --manifest-path examples/Cargo.toml -p level-12-verification --example capstone_system` (أو `cargo kani` من داخل مجلد الحزمة).
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق تمارين الدروس 12.1–12.5 بصفر تبعيات خارجية: خصائص `Roundtrip`/`Idempotence` (`rle_encode`/`rle_decode` و `normalize_spaces`)، والحساب المحدود دون فيضان (`safe_midpoint` و `clamp_u32`)، وعقود البحث الثنائي (`binary_search_sorted`)، والثوابت المحروسة بالنوع (`BoundedIndex<N>`/`read_slot` و `PositiveBalance::sub` و `ValidRange`)، ونواة التخرج (`RingQueue` و `parse_frame_header`) من اختبارات فاشلة عمدًا في [`exercises/ex-12-invariants/`](exercises/ex-12-invariants/) (راجع [`exercises/README.md`](exercises/README.md)) عبر: `cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants`.
>
> **ملاحظة حول أدوات التحقق الاستنتاجي:** مقاطع **`Verus`** و**`Creusot`** في درس 12.3 هي **مقاطع مرجعية لأدوات خارجية** (تتطلب سلاسل أدوات مستقلة ولا تُنفَّذ عبر `cargo test` القياسي)، بينما تعمل اختبارات `proptest` وحزم برهان **Kani** مباشرةً داخل [`examples/level-12-verification/`](examples/level-12-verification/).
>
> **مشروع المرحلة 12 — مشروع التخرج (Milestone Project):** وسّع [`examples/level-12-verification/`](examples/level-12-verification/) بخاصية `proptest` جديدة وحزمة برهان `#[kani::proof]` تثبت انعدام الفيضان والـ `panic!` على نواة `RingQueue`/البروتوكول.
> **معيار الإنجاز:** `cargo test --manifest-path examples/Cargo.toml -p level-12-verification && cargo clippy --manifest-path examples/Cargo.toml -p level-12-verification --all-targets -- -D warnings && cargo run --locked --manifest-path examples/Cargo.toml -p level-12-verification --example capstone_system` (ومع Kani: `cargo kani` داخل الحزمة).

---

## المصادر المعتمدة

اعتمدت هذه الدورة على قائمة المصادر المنسّقة في ملف [`مصادر.txt`](مصادر.txt) مع مراجع هندسة النظم والأمن والتحقق الصوري الرسمية:

| المستوى | أبرز المصادر للتوسع والتطبيق |
| --- | --- |
| **المستوى 1** | [The Rust Programming Language](https://doc.rust-lang.org/book/)، [Brown University Rust Book](https://rust-book.cs.brown.edu/)، [Rust by Example](https://doc.rust-lang.org/rust-by-example/)، [Common Rust Lifetime Misconceptions](https://github.com/pretzelhammer/rust-blog/blob/master/posts/common-rust-lifetime-misconceptions.md)، [Clippy](https://doc.rust-lang.org/clippy/) & [Rustc Diagnostics Docs](https://doc.rust-lang.org/rustc/)، [Rustlings](https://rustlings.rust-lang.org/)، [The Rustonomicon](https://doc.rust-lang.org/nomicon/)، [The Rust Reference](https://doc.rust-lang.org/reference/) |
| **المستوى 2** | [Effective Rust](https://effective-rust.com/)، [Rust Design Patterns](https://rust-unofficial.github.io/patterns/)، Rust for Rustaceans، [`std::collections` Guide](https://doc.rust-lang.org/std/collections/index.html)، [Too Many Linked Lists](https://rust-unofficial.github.io/too-many-lists/index.html)، [Exercism (مسار Rust بالعربية)](https://exercism.org/ar/tracks/rust/exercises) |
| **المستوى 3** | The Cargo Book، The rustdoc Book، The Little Book of Rust Macros (`tlborm`)، `thiserror`/`anyhow`/`clap`/`serde` Docs، Rust API Guidelines |
| **المستوى 4** | Rust Atomics and Locks (Mara Bos)، The Asynchronous Programming in Rust Book، Tokio Tutorial (`tokio.rs`)، Raft Paper، `turmoil` / `madsim` (DST) |
| **المستوى 5** | `docs.rs/axum` / `docs.rs/axum-extra` / `hyper.rs` / `docs.rs/reqwest` / `docs.rs/tonic` / `docs.rs/tower`، `sqlx` / `docs.rs/libsql` / Turso (`github.com/tursodatabase/turso`) / `diesel.rs` / `docs.rs/redb`، RFC 6749 / 7636 / 9700 / 7519، OpenID Connect Core، PASETO (`paseto.io`)، `jsonwebtoken` / `pasetors` / `oauth2` / `openidconnect` |
| **المستوى 6** | OWASP Top 10 (2021 & 2025) / API 2023 / CI/CD / Kubernetes / LLM، OWASP Cheat Sheet Series، PortSwigger Web Security Academy، RFC 8725 / 7636 / 9112، W3C Fetch Metadata & CSP3، `jsonwebtoken` / `subtle` / `hmac` / `secrecy` / `ammonia` / `askama` / `regex` / `tower-http` / `async-graphql` |
| **المستوى 7** | The Rust Performance Book (`nnethercote`)، `criterion` & `cargo-flamegraph` Docs، `std::simd` & `std::arch` Reference، Intel Intrinsics Guide، `simdjson` (64-Byte AVX2 SIMD & SWAR Bitmask Scanners) |
| **المستوى 8** | The Rustonomicon، The Rust Reference (ABI/Unsafe)، The Rust 2024 Edition Guide، `LazyLock`/`OnceLock` Docs، Miri Documentation، Stacked/Tree Borrows، Rust Sanitizers & `tracing` Docs |
| **المستوى 9** | High Assurance Rust، NIST PQC Standards (FIPS 203/204/205)، RFC 7515 / 7516 / 7517 / 7518 / 7519 / 8725 (JOSE/JWS/JWE/JWK/JWT)، PASETO v4 Spec (`PAE`)، RFC 6749 / 7636 (OAuth 2.0/PKCE)، RustCrypto (`ml-kem`/`ml-dsa`/`subtle`/`zeroize`/`ed25519-dalek`/`chacha20poly1305`/`blake2`/`base64ct`)، The Rust Fuzz Book، RustSec / `cargo-vet` / Reproducible Builds، ELF64 & PE/COFF Specs |
| **المستوى 10** | Writing an OS in Rust (OSDev)، The Embedded Rust Book، `embedded-hal` / `nrf-hal` / `rppal`، Linux Seccomp & Landlock Docs، `rustix` / `cap-std`، Aya Book (`aya-rs.dev`) & Linux eBPF/XDP Docs |
| **المستوى 11** | Rust Inline Assembly & `cargo-show-asm` & Ghidra (System V AMD64 / ARM64 AAPCS64)، rustc Exploit Mitigations (`cfi`/`stack-protector`) & LLVM CFI، `rustls` (RFC 8446) / `quinn` (RFC 9000) / Noise (`snow`) / TPM 2.0 & PKCS#11 (`cryptoki`)، Linux `io_uring` / `namespaces(7)` / `cgroups(7)` v2، `cargo-auditable` / CycloneDX & SPDX / SLSA / Sigstore / OpenTelemetry Rust (`OTLP`) |
| **المستوى 12** | High Assurance Rust، Proptest Book، Kani Rust Verifier (AWS)، Verus Guide، Creusot & Prusti Documentation |

---

## الترخيص

هذا المستودع مرخّص بموجب **رخصة MIT** — راجع ملف [`LICENSE`](LICENSE) للتفاصيل الكاملة.
