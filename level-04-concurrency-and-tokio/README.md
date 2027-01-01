# المستوى 4: التزامن النظمي، الذرّيات، Async مع Tokio، والإجماع الموزَّع (كورس مستقل بذاته)

**يمنحك هذا الكورس المستقل السيطرة الكاملة على التزامن والأنظمة الموزَّعة في Rust: الخيوط و `Send`/`Sync`، الذرّيات وترتيب الذاكرة (`Acquire`/`Release`/`SeqCst`)، الخوارزميات الخالية من الأقفال (المقارنة والتبديل الذرّي `CAS` ومشكلة تغيّر القيمة وعودتها `ABA`)، داخليات `Future`/`Pin`/`Waker`، أنماط `Tokio` الإنتاجية، والإجماع الموزَّع (`Raft`/`BFT`) باختبار المحاكاة الحتمية (`DST`).**

> **كورس مستقل بذاته:** يمكنك الالتحاق مباشرةً بهذا المستوى كدورة متخصصة في التزامن النظمي والبرمجة غير المتزامنة والأنظمة الموزَّعة، مع اختبار التداخلات المحدودة عبر `loom` ومحاكاة حتمية لـ `Raft`/`BFT`.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- القضاء على سباقات البيانات وقت الترجمة عبر `Send`/`Sync`، وتجنّب الجمود (`Deadlocks`) بترتيب الأقفال واستخدام `thread::scope` والقنوات المحدودة (`sync_channel`).
- اختيار ترتيب الذاكرة الأدق (`Relaxed`، `Acquire`/`Release`، `AcqRel`، `SeqCst`) وكتابة بدائيات `Lock-Free` آمنة عبر `compare_exchange_weak` و `try_update` مع حل مشكلة `ABA` وفحص التداخلات المحدودة بـ `loom` مع إدراك حدوده في نمذجة `SeqCst`.
- فهم الآلة الحقيقية وراء `async`/`await`: سمة `Future`، `Poll`، `Waker`، `Pin` للحقول ذاتية المرجع، وعمل المنفّذات (`Work-Stealing`).
- هندسة خدمات `Tokio` متينة بالضغط العكسي (`Semaphore`/قنوات محدودة)، وتجنّب حجب خيوط المنفّذ وحمل `std::sync::MutexGuard` عبر `.await`، والإيقاف الآمن (`CancellationToken`/`watch`).
- تصميم واختبار بروتوكولات الإجماع الموزَّع (`Raft`/`BFT`) باستخدام ساعات وشبكات مُحاكاة ببذرة حتمية (`Deterministic Simulation Testing — DST`).

---

## الدخول المستقل والمتطلبات المسبقة

- **لمن هذا الكورس؟** لمهندسي الأنظمة والخوادم والبنية التحتية السحابية الذين يتقنون أساسيات Rust ويريدون إتقان التزامن منخفض المستوى و `Tokio` والأنظمة الموزَّعة.
- **المتطلبات المسبقة:** إتقان الملكية، المؤشرات الذكية (`Arc`/`Box`)، السمات، وإدارة الأخطاء (مراجعة اختيارية: [المستوى 1](../level-01-foundations/README.md) و [المستوى 2](../level-02-domain-and-abstractions/README.md)).
- **كيف تدرسه مستقلًا؟** ادرس الدروس 4.1–4.3 لإتقان التزامن المتوازي والذرّيات، ثم 4.4–4.5ب لـ `Async`/`Tokio` وطوابير المهام الدائمة، ثم 4.6 لـ `Raft`/`BFT` و `DST`، مع تشغيل `level-04-loom` و `level-04-tokio` وحلّ `ex-04-atomics`.

---

## المنهج المرتّب (7 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 4.1 | [الخيوط، القنوات، وسمتا `Send`/`Sync`](./01-threads-channels-and-sync.md) | `thread::scope`، القنوات المحدودة `sync_channel`، `Arc<Mutex/RwLock>`، وضبط التزامن بلا سباقات بيانات أو جمود. |
| 4.2 | [الذرّيات وترتيب الذاكرة](./02-atomics-and-memory-ordering.md) | `Atomic*`، علاقات `Happens-Before`، والفروق الحرجة بين `Relaxed` و `Acquire`/`Release` و `SeqCst`. |
| 4.3 | [الأنماط الخالية من الأقفال (`CAS`, ABA, و `SpinLock`)](./03-lock-free-patterns.md) | حلقات `compare_exchange_weak` و `try_update`، بناء `Spinlock` والطابور الحلقي MPMC (Vyukov)، ومشكلة `ABA` والتحقق بـ `loom`. |
| 4.4 | [داخليات `async`/`Future`، `Pin`، والمنفّذات](./04-async-internals-pin-and-executors.md) | تفكيك `rustc` لآلات الحالات الكسولة، تشريح `Future::poll`، المراجع الذاتية و `Pin`/`!Unpin`، ودورة **المنفّذ (`Executor`) ↔ مراقب الأحداث (`Reactor`)** (`Waker`/`epoll`) بلا دوران نشط. |
| 4.5 | [وقت تشغيل `Tokio`: الأنماط، القنوات، والمزالق](./05-tokio-runtime-patterns-and-pitfalls.md) | جدولة `Work-Stealing` و`LocalSet`، القنوات الأربع، قيود `Send` عبر `.await`، سلامة الإلغاء في `select!`، ونقل `OwnedSemaphorePermit` إلى `spawn_blocking` وعزل `rayon`. |
| 4.5ب | [طوابير المهام الدائمة وعمّال الإغلاق الآمن (`Transactional Outbox` و`WAL`)](./05b-durable-queues-and-graceful-workers.md) | نمط `Transactional Outbox` (`PostgreSQL SKIP LOCKED` وسجل الكتابة المسبقة `SQLite WAL`)، عقود الإيجار والتسييج والتراجع الأُسّي وطابور الرسائل الميتة `DLQ`، ومجمّع `JoinSet` في `DurableJobStore`. |
| 4.6 | [الإجماع الموزَّع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)](./06-distributed-consensus-and-dst.md) | انتخاب القائد، ديمومة الحالة الدائمة والتعافي بعد الانهيار، تسييج القراءة، وبناء محاكاة حتمية متعددة البذور لحقن الأعطال. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزم المرجعية القابلة للتشغيل (`examples` — للمقارنة بعد الحل فقط)

> **تنبيه منهجي:** الحزم التالية **حزم مرجعية للمقارنة بعد الحل، لا بديلًا عن التنفيذ**؛ ابدأ دائمًا بتنفيذ مختبر البداية `ex-04-atomics` وتدريبات `drills/` ومشروع المرحلة (`src/milestone.rs`) بنفسك قبل مراجعتها.

- فحص التداخلات المحدودة للذرّيات عبر `loom` (مرجع مقارنة): [`../examples/level-04-loom/`](../examples/level-04-loom/)
- تطبيقات `Tokio` ومحاكاة `Raft`/`BFT DST` (مرجع مقارنة — **55 ملف Rust منها 5 أمثلة قابلة للتشغيل، وتضم 164 اختبارًا و 4 اختبارات توثيق بإجمالي 168 اختبارًا** تشمل `DurableJobStore::open` غير الحاجب عبر `spawn_blocking` بلقطة `DJOB0003` وسجلّ `WAL` محميّ بـ CRC32 وفصل `StoreError` عن `JobError`): [`../examples/level-04-tokio/`](../examples/level-04-tokio/)
  - **الوحدات المصدَّرة في `level-04-tokio`:** `async_internals` (داخليات `Future`/`Pin` و`Waker` وسلامة الإلغاء)، و`blocking_isolation` (عزل الأعمال الحاجبة عبر `spawn_blocking` وحماية خيوط المنفّذ)، و`dst_primitives` (أوليّات المحاكاة الحتمية المشتركة `SplitMix64` و`NodeSet`)، و`durable_queue` (طابور مهام دائم بضغط عكسي وإغلاق نظيف)، و`raft_dst` (محاكاة حتمية لبروتوكول الإجماع `Raft`)، و`bft_dst` (محاكاة حتمية لبروتوكول الإجماع البيزنطي `BFT` مع `HotStuff` و`QuorumCertificate`).
  - **حزم مساحة العمل المشتركة:**
    - [`checksum-primitives`](../examples/checksum-primitives/) (`Crc32Ieee` و`crc32_ieee` لتأطير سجلّ `WAL` ونقاط التحقّق `DJOB0003`) و[`bounded-io-primitives`](../examples/bounded-io-primitives/) (`for_each_bounded_line` لقراءة الأسطر المقيّدة الحجم في `durable_queue`).
    - [`ttl-store`](../examples/ttl-store/) (سمة نبضات الزمن الرتيبة `TickClock` المعاد تصديرها في `raft_dst::sim_kernel` وتنفّذها `SimClock`) و[`rl-test-utils`](../examples/rl-test-utils/) (`SplitMix64` الحتمي المعاد تصديره من `dst_primitives`).

```bash
cargo test --locked --manifest-path examples/Cargo.toml -p level-04-loom
RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom
cargo test --manifest-path examples/Cargo.toml -p level-04-tokio
cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example async_internals_and_cancel_safety
cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example tasks_and_channels
cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example select_and_shutdown
cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example durable_queue_and_blocking
cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example raft_dst_sim
```

### التحقق من خلوّ الذرّيات من السلوك غير المعرّف (`UB`) عبر مفسّر `Miri` (يتطلب `nightly` + `miri`)

لفحص شيفرة الذرّيات والهياكل الخالية من الأقفال تحت نموذج **Tree Borrows** وصرامة أصل المؤشرات (**Strict Provenance**)، شغّل اختبارات `level-04-loom` داخل مفسّر **Miri** بالأمر التالي:

```bash
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" \
  cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p level-04-loom
```

### مختبر البداية العملي ومشروع المرحلة (`exercises` — 54 اختبارًا: 46 قياسيًا و`Tokio` + 1 اختبار توثيق `compile_fail` + 7 `loom`)

- الحزمة: [`../exercises/ex-04-atomics/`](../exercises/ex-04-atomics/) وتضم **54 اختبارًا** (بمجموع 44 اختبار وحدة تشمل **4 اختبارات `#[tokio::test]`** + اختبار `drills_compile_and_pass` في `tests/drills.rs` لـ **6 تدريبات** + 1 اختبار تخصيص في [`tests/allocation_budgets.rs`](../exercises/ex-04-atomics/tests/allocation_budgets.rs) + 1 اختبار توثيق `compile_fail` + 7 اختبارات `loom`)؛ وفُصلت وحداتها حسب نموذج التزامن:
  - **الخيوط النطاقية والطابور الخالي من الأقفال:** تجمع [`src/lib.rs`](../exercises/ex-04-atomics/src/lib.rs) الذريات و`OnceSignal` و`Future`/`Pin`، بينما تفصل [`src/lock_free.rs`](../exercises/ex-04-atomics/src/lock_free.rs) (`LockFreeRingQueue`) الطابور الحلقي `MPMC` لتدقيق ترتيبات ذاكرته عبر `loom`.
  - **أنماط `Tokio` والطابور الدائم (4 `#[tokio::test]`):** تفصل [`src/tokio_patterns.rs`](../exercises/ex-04-atomics/src/tokio_patterns.rs) تدريبات التزامن غير المتزامن، وتفصل [`src/durable_queue.rs`](../exercises/ex-04-atomics/src/durable_queue.rs) (`FencedLeaseTracker`، `encode_wal_frame`، `replay_wal_and_truncate`، `drain_bounded_jobs`) سجل `WAL` وعقود الإيجار المسوَّرة.
  - **الإجماع ومشروع المرحلة:** تفصل [`src/raft.rs`](../exercises/ex-04-atomics/src/raft.rs) عقدة `RaftNode<S>` و`SimCluster` (30 بذرة) قبل تحدي [`src/milestone.rs`](../exercises/ex-04-atomics/src/milestone.rs).
  - **7 اختبارات فحص نماذج بـ `loom`:** تشمل الذرّيات و`OnceSignal` و`DropBarrier`، والطابور الحلقي `MPMC` في [`src/lock_free.rs`](../exercises/ex-04-atomics/src/lock_free.rs)، واختبار سباق check-then-act في `BoundedPermitPool` ضمن [`src/milestone.rs`](../exercises/ex-04-atomics/src/milestone.rs):

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics
RUSTFLAGS="--cfg loom" cargo test --release --manifest-path exercises/Cargo.toml -p ex-04-atomics
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** نفّذ منسّق المهام في `exercises/ex-04-atomics/src/milestone.rs` (`BoundedPermitPool`، `MilestoneFrameBuffer`/`MilestoneFrameFuture`، `FencedTaskCoordinator`، `submit_fenced_async`)، وأكمل التمارين (`lock_free.rs`، `tokio_patterns.rs`، `durable_queue.rs`، `raft.rs`) و **6 ملفات تشخيص** في `drills/`، ثم قارن حلّك بـ `examples/level-04-loom/` و `examples/level-04-tokio/`.
- **أمر معيار الإنجاز (يفشل على المستودع النظيف حتى تُكمل الحل بالكامل):**

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics \
  && RUSTFLAGS="--cfg loom" cargo test --release --manifest-path exercises/Cargo.toml -p ex-04-atomics \
  && cargo clippy --manifest-path exercises/Cargo.toml -p ex-04-atomics --all-targets -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع الاختبارات (54 اختبارًا) في `ex-04-atomics` (46 قياسيًا تشمل اختبارات `#[tokio::test]` الأربعة في `tokio_patterns::*` و `durable_queue::*` و `drills_compile_and_pass` و `tests/allocation_budgets.rs` و `raft::tests::*` و `milestone::tests::*` + 1 اختبار توثيق `compile_fail` + 7 فحص `loom` عبر `RUSTFLAGS="--cfg loom" cargo test --release --manifest-path exercises/Cargo.toml -p ex-04-atomics`) بلا تعديل على تأكيدات الاختبار.
- [ ] تصلح جميع ملفات تشخيص أخطاء التزامن الستة (6 ملفات) في `exercises/ex-04-atomics/drills/` وتشرح سبب كل خطأ (`Send`/`Sync`/`'static`/`Pin`/`MutexGuard` عبر `.await`، وتمرير تصريح مملوك عبر `spawn`).
- [ ] تبرّر اختيار `Acquire`/`Release` مقابل `Relaxed` أو `SeqCst` دون إفراط أو تساهل مخلّ بالسلامة.
- [ ] تشرح تفكيك `async fn` إلى `enum` آلة حالات، ودور `Pin`/`!Unpin` مع المراجع الذاتية، ودورة `Executor ↔ Reactor` عبر `Waker`.
- [ ] تشرح لماذا يكسر `std::sync::MutexGuard` عبر `.await` سمة `Send` أو يسبب جمودًا في `Tokio`، وتصمّم فروع `tokio::select!` آمنةً للإلغاء (`read_buf`/`BytesMut`/`tokio::pin!`).
- [ ] تُعيد إنتاج سيناريو انقسام شبكة في `raft_dst_sim` حتميًا بنفس البذرة.

---

## التنقّل

- **المستوى السابق:** [المستوى 3: أدوات الهندسة، معمارية الأخطاء، الاختبارات، والماكروز](../level-03-tooling-errors-testing-macros/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 5: واجهات الويب، بروتوكول الاستدعاء البعيد `gRPC`، `GraphQL`، وقواعد البيانات](../level-05-web-and-databases/README.md)
