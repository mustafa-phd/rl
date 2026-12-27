# المسرد الهندسي المختصر (`GLOSSARY`)

**مرجع سريع ثنائي اللغة (العربية + المصطلح الإنجليزي) لأهم مصطلحات لغة Rust، وهندسة الأنظمة، والتزامن، والويب، والأمن السيبراني، مع تحديد المستوى الذي يُقدَّم فيه كل مفهوم لأول مرة.**

> **كيف تستخدم هذا المسرد؟** عند مصادفة مصطلح تقني في أي درس أو مختبر، ابحث عنه في القسم المناسب أدناه لقراءة المعنى العملي في سطر واحد، ثم انتقل إلى المستوى المقابل عند الحاجة للتعمّق والتطبيق.

---

## 1. أساسيات Rust ونموذج الذاكرة والأنواع

| المصطلح الإنجليزي | المعنى العملي بالعربية | المستوى |
| --- | --- | --- |
| **Ownership** (الملكية) | كل قيمة في الذاكرة لها مالك واحد فقط؛ عند خروج المالك من النطاق تُحرَّر الذاكرة تلقائيًا. | [المستوى 1](level-01-foundations/README.md) |
| **Borrowing** (الاستعارة) | الإشارة إلى قيمة دون نقل ملكيتها: إما عدة مراجع قراءة (`&T`) أو مرجع تعديل حصري واحد (`&mut T`). | [المستوى 1](level-01-foundations/README.md) |
| **Lifetime (`'a`)** (مدة الصلاحية) | النطاق الزمني الذي يضمن فيه المترجم أن المرجع لا يعيش أطول من البيانات التي يشير إليها. | [المستوى 1](level-01-foundations/README.md) |
| **Variance** (التباين) | قواعد تحدّد متى يقبل النوع مدة صلاحية أطول أو أقصر (`Covariant` / `Contravariant` / `Invariant`). | [المستوى 1](level-01-foundations/README.md) |
| **RAII / `Drop`** | ربط تحرير الموارد (ذاكرة، ملفات، أقفال) بنهاية عمر الكائن تلقائيًا عبر سمة `Drop`. | [المستوى 1](level-01-foundations/README.md) |
| **ADT (`struct` / `enum`)** | الأنواع الجبرية لتمثيل بيانات النطاق بدقة وجعل الحالات غير الصالحة مستحيلة التمثيل. | [المستوى 2](level-02-domain-and-abstractions/README.md) |
| **Trait** (السمة) | عقد سلوكي مشترك يمكن تطبيقه على عدة أنواع لتحقيق تعدد الأشكال الساكن أو الديناميكي. | [المستوى 2](level-02-domain-and-abstractions/README.md) |
| **`HRTB` (`for<'a>`)** | قيود سمات عليا تضمن صلاحية الدالة أو الإغلاق لأي مدة صلاحية `'a` عند الاستدعاء. | [المستوى 2](level-02-domain-and-abstractions/README.md) |
| **`PhantomData<T>`** | علامة صفرية الحجم (`ZST`) تُعلم المترجم بملكية أو تباين أو مدة صلاحية `T` دون تخزينه فعليًا. | [المستوى 2](level-02-domain-and-abstractions/README.md) |
| **`Cow<'a, B>`** | مؤشّر ذكي (النسخ عند الكتابة) يحتفظ بمرجع مستعار دون نسخ، ولا يُخصّص نسخة مملوكة إلا عند التعديل. | [المستوى 2](level-02-domain-and-abstractions/README.md) |
| **`dyn Trait` / `vtable`** | استدعاء ديناميكي وقت التشغيل عبر جدول دوال (`vtable`) بدل توليد نسخة لكل نوع وقت الترجمة. | [المستوى 2](level-02-domain-and-abstractions/README.md) |
| **Newtype Pattern** | تغليف نوع بدائي داخل `struct Id(u64)` لمنع الخلط العرضي بين قيم متشابهة التمثيل. | [المستوى 2](level-02-domain-and-abstractions/README.md) |
| **Typestate Pattern** | ترميز حالة الكائن داخل نوعه (مثل `Token<Verified>`) بحيث يرفض المترجم الانتقالات غير المشروعة. | [المستوى 2](level-02-domain-and-abstractions/README.md) |
| **Interior Mutability** | تعديل قيمة عبر مرجع مشترك (`&T`) بضوابط وقت التشغيل (`Cell`/`RefCell`/`Mutex`) فوق `UnsafeCell`. | [المستوى 2](level-02-domain-and-abstractions/README.md) |
| **Workspace** (مساحة العمل) | مجموعة حزم (`crates`) مترابطة تشترك في ملف `Cargo.lock` واحد ودليل بناء `target/` موحّد. | [المستوى 3](level-03-tooling-errors-testing-macros/README.md) |
| **SemVer** | الإصدارات الدلالية (`MAJOR.MINOR.PATCH`) التي توثّق التوافق العكسي للتغييرات البرمجية. | [المستوى 3](level-03-tooling-errors-testing-macros/README.md) |
| **Soundness** (السلامة المنطقية) | ضمان أن أي كود آمن (`safe`) يستدعي واجهتك لا يمكنه أبدًا إحداث سلوك غير معرَّف (`UB`). | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |
| **Undefined Behavior (`UB`)** | انتهاك لافتراضات المترجم (مثل مرجع متدلٍ أو سباق بيانات) يجعل سلوك البرنامج غير قابل للتنبؤ. | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |
| **Provenance** (أصل المؤشر) | الصلاحية المنطقية للمؤشر في الوصول إلى نطاق ذاكرة معيّن، وليس مجرد عنوانه الرقمي. | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |
| **Strict Provenance** | واجهة قياسية في Rust 2024 تفصل عمليات العناوين عن أصل المؤشر (`addr`/`with_addr`) لمنع `UB`. | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |
| **Tree Borrows** | نموذج الترادف الحديث في `Miri` لضبط صلاحيات القراءة والكتابة للمؤشرات المتفرّعة كبديل أدق لـ `Stacked Borrows`. | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |
| **Miri** | مفسّر رسمي لكود Rust يكشف السلوك غير المعرَّف وانتهاكات الترادف (`Stacked`/`Tree Borrows`). | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |
| **`#![no_std]`** | البرمجة بالاكتفاء بالمكتبة الأساسية `core` دون نظام تشغيل، للأنظمة المدمجة والنواة. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **AST** | شجرة البنية النحوية المجردة (`Abstract Syntax Tree`) التي يمثّل بها المترجم والماكروهات الإجرائية شيفرة البرنامج. | [المستوى 3](level-03-tooling-errors-testing-macros/README.md) |
| **MSRV** | أدنى إصدار مدعوم من Rust (`Minimum Supported Rust Version`) تضمن الحزمة البناء عليه. | [المستوى 3](level-03-tooling-errors-testing-macros/README.md) |
| **UAF** | الاستخدام بعد التحرير (`Use-After-Free`): الوصول إلى ذاكرة حُرّرت بالفعل، وهو مصدر رئيسي للثغرات والسلوك غير المعرَّف. | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |
| **NPO** | تحسين المؤشر الصفري (`Null Pointer Optimization`): استغلال القيمة الصفرية لتمثيل `None` في `Option<NonNull<T>>` دون بايتات إضافية. | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |

---

## 2. الأنظمة والذاكرة والأداء وعتاد التشغيل

| المصطلح الإنجليزي | المعنى العملي بالعربية | المستوى |
| --- | --- | --- |
| **Stack vs Heap** | المكدّس سريع ومحدود الحجم ومرتبط بعمر الدالة؛ الكومة مرنة الحجم وتتطلب تخصيصًا ديناميكيًا. | [المستوى 1](level-01-foundations/README.md) |
| **FFI & ABI** | واجهة الاستدعاء الثنائية (`extern "C"`) لربط Rust بمكتبات C وضبط تخطيط الذاكرة (`#[repr(C)]`). | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |
| **Cache Locality** | ترتيب البيانات المتجاورة في الذاكرة لتقليل إخفاقات ذاكرة التخزين المؤقت (`Cache Misses`) وتسريع المعالجة. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **False Sharing** | تباطؤ حاد عندما يعدّل خيطان متغيرين مستقلين يقعان بالصدفة داخل نفس سطر التخزين المؤقت (`64B`). | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **SoA vs AoS** | تخزين الحقول في مصفوفات منفصلة (`SoA`) بدل مصفوفة هياكل (`AoS`) لتحسين ذاكرة التخزين المؤقت والمتجهات. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **SIMD / SWAR** | تنفيذ العملية نفسها على عدة بيانات معًا في تعليمة عتاد واحدة (`AVX2`/`NEON`) أو داخل `u64`. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **Zero-Copy Parsing** | تحليل البيانات بالإشارة إلى شرائح `&[u8]` من المخزن الأصلي دون نسخها إلى كائنات جديدة. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **MMIO** | التخاطب مع أجهزة العتاد بقراءة وكتابة عناوين ذاكرة خاصة عبر `read_volatile`/`write_volatile`. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **Syscall** (استدعاء النظام) | بوابة الانتقال المنضبط من مساحة المستخدم (`User Space`) إلى نواة نظام التشغيل (`Kernel`). | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **eBPF** | برامج محقَّقة أمنيًا تعمل داخل نواة Linux لمراقبة الشبكة والنظام دون تعديل شيفرة النواة. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`io_uring`** | واجهة إدخال/إخراج غير متزامنة عالية الإنتاجية في Linux عبر طوابير حلقية مشتركة مع النواة. | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **Namespaces & Cgroups v2** | آليتا Linux لعزل رؤية الموارد (`Namespaces`) وتقييد استهلاك CPU والذاكرة (`Cgroups`). | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **`CET` / `PAC`** | حمايات عتادية لسلامة تدفّق التحكّم (`Intel CET` بالمكدّس الظلي، و`ARM PAC` بتوقيع المؤشرات تشفيريًا). | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **`Noise` / `XDP`** | بروتوكول تشفير نقل خفيف (`Noise`) ومعالجة حزم فائقة السرعة عند بطاقة الشبكة (`XDP`) قبل النواة. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) / [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **`OTLP`** | بروتوكول القياس المفتوح (`OpenTelemetry`) لتصدير التتبّعات والمقاييس والسجلات المنظّمة لمنصات المراقبة. | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **OOM** | نفاد الذاكرة (`Out Of Memory`): استنفاد الذاكرة المتاحة مما يؤدي إلى إنهاء العملية فجأةً أو فشل التخصيص. | [المستوى 3](level-03-tooling-errors-testing-macros/README.md) |
| **TCP** | بروتوكول التحكم في النقل (`Transmission Control Protocol`): نقل موثوق ومرتّب لتيار البايتات عبر الشبكة. | [المستوى 5](level-05-web-and-databases/README.md) |
| **DSE** | حذف الكتابات الميتة (`Dead Store Elimination`): تحسين يزيل به المترجم كتابات ذاكرة غير مقروءة لاحقًا، ما قد يلغي تصفير الأسرار دون `zeroize`. | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |
| **SIGSEGV** | إشارة خطأ التجزئة (`Segmentation Fault`) التي يرسلها نظام التشغيل لإنهاء العملية عند الوصول لعنوان ذاكرة غير مشروع. | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |
| **TLB** | مخزن ترجمة العناوين السريع (`Translation Lookaside Buffer`) الذي يسرّع تحويل العناوين الافتراضية إلى فيزيائية. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **UDP** | بروتوكول مخطط بيانات المستخدم (`User Datagram Protocol`): إرسال حزم خفيفة بلا اتصال مسبق أو ضمان ترتيب. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **TLV** | ترميز النوع والطول والقيمة (`Type-Length-Value`): صيغة ثنائية منظّمة لتأطير الحقول في البروتوكولات والشبكات. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **RTT** | زمن الذهاب والإياب (`Round-Trip Time`): المدة التي تستغرقها الحزمة للوصول إلى الطرف الآخر وعودة الرد. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **DMA** | الوصول المباشر للذاكرة (`Direct Memory Access`): نقل البيانات بين الأجهزة والذاكرة دون إشغال المعالج في كل بايت. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **ELF** | صيغة الملفات التنفيذية والمكتبات المشتركة القياسية في أنظمة Linux (`Executable and Linkable Format`). | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |

---

## 3. التزامن والأنظمة غير المتزامنة والموزَّعة

| المصطلح الإنجليزي | المعنى العملي بالعربية | المستوى |
| --- | --- | --- |
| **`Send` / `Sync`** | سمتان يفرض بهما المترجم أمان نقل القيمة بين الخيوط (`Send`) أو مشاركة مرجعها (`Sync`). | [المستوى 4](level-04-concurrency-and-tokio/README.md) |
| **Atomics & Memory Ordering** | عمليات لا تقبل التجزئة على العتاد مع قواعد ترتيب الرؤية بين الأنوية (`Relaxed`/`Acquire`/`Release`). | [المستوى 4](level-04-concurrency-and-tokio/README.md) |
| **CAS (`compare_exchange`)** | تحديث ذرّي مشروط: بدّل القيمة فقط إذا كانت لا تزال تساوي القيمة المتوقعة. | [المستوى 4](level-04-concurrency-and-tokio/README.md) |
| **ABA Problem** | خداع عملية `CAS` عندما تتغير قيمة من `A` إلى `B` ثم تعود إلى `A` دون أن يلاحظ الخيط. | [المستوى 4](level-04-concurrency-and-tokio/README.md) |
| **`Future` & `Pin`** | حوسبة غير متزامنة تُستطلع تدريجيًا (`Poll`)، ويضمن `Pin` عدم نقلها في الذاكرة إن كانت ذاتية الإشارة. | [المستوى 4](level-04-concurrency-and-tokio/README.md) |
| **Executor & Reactor** | المنفّذ (`Executor`) يجدول المهام الجاهزة، و`Reactor` يوقظها عند جهوزية الإدخال/الإخراج. | [المستوى 4](level-04-concurrency-and-tokio/README.md) |
| **Cancel Safety** (أمان الإلغاء) | ضمان ألا يفقد `Future` بيانات أو يترك حالة فاسدة إذا أُلغي أثناء انتظاره داخل `tokio::select!`. | [المستوى 4](level-04-concurrency-and-tokio/README.md) |
| **Backpressure** (الضغط العكسي) | إبطاء المُنتِج أو رفض الطلبات الزائدة عندما يمتلئ طابور المستهلك لمنع استنزاف الذاكرة. | [المستوى 4](level-04-concurrency-and-tokio/README.md) |
| **Transactional Outbox** | كتابة الحدث في جدول محلي ضمن نفس معاملة قاعدة البيانات ثم إرساله لاحقًا لضمان عدم ضياعه. | [المستوى 4](level-04-concurrency-and-tokio/README.md) |
| **WAL (Write-Ahead Log)** | كتابة التعديلات في سجل متسلسل قبل تطبيقها على الصفحات لضمان المتانة والتعافي بعد الانقطاع. | [المستوى 4](level-04-concurrency-and-tokio/README.md) |
| **Raft & DST** | خوارزمية إجماع موزَّع لانتخاب قائد ونسخ السجل، و`DST` لاختبارها بمحاكاة حتمية قابلة للإعادة. | [المستوى 4](level-04-concurrency-and-tokio/README.md) |

---

## 4. الويب وواجهات البرمجة وقواعد البيانات

| المصطلح الإنجليزي | المعنى العملي بالعربية | المستوى |
| --- | --- | --- |
| **Idempotency** (التكافؤ) | خاصية تجعل تكرار الطلب نفسه بنفس المفتاح (`Idempotency-Key`) يُنتج نفس الأثر دون ازدواجية. | [المستوى 5](level-05-web-and-databases/README.md) |
| **ETag / Optimistic Locking** | بصمة إصدار للمورد تُفحص عبر `If-Match` لمنع الكتابة فوق تعديلات متزامنة أخرى. | [المستوى 5](level-05-web-and-databases/README.md) |
| **Keyset Pagination** | ترقيم صفحات يعتمد على مؤشر آخر سجل (`cursor`) بدل `OFFSET` البطيء وغير المستقر. | [المستوى 5](level-05-web-and-databases/README.md) |
| **gRPC & Protobuf** | بروتوكول RPC ثنائي سريع فوق `HTTP/2` يعتمد على مخططات `.proto` صارمة الأنواع. | [المستوى 5](level-05-web-and-databases/README.md) |
| **GraphQL & DataLoader** | لغة استعلام للعميل مع تجميع طلبات (`DataLoader`) لمنع تضخم استعلامات `N+1`. | [المستوى 5](level-05-web-and-databases/README.md) |
| **ACID & MVCC** | ضمانات المعاملات (الذرّية، الاتساق، العزل، المتانة) وعزل القراءات والكتابات بتعدد النسخ. | [المستوى 5](level-05-web-and-databases/README.md) |
| **`libsql`** | محرك قواعد بيانات متوافق مع `SQLite` بواجهة Rust غير متزامنة ونسخ مدمج وتوسّع سحابي. | [المستوى 5](level-05-web-and-databases/README.md) |
| **OAuth 2.0 + PKCE (`S256`)** | بروتوكول تفويض يربط رمز التصريح بمُتحقِّق سري لمنع سرقة الرمز في التطبيقات العامة. | [المستوى 5](level-05-web-and-databases/README.md) |
| **`DPoP` (`RFC 9449`)** | إثبات حيازة المفتاح لربط رمز الوصول بمفتاح خاص لدى العميل ومنع إعادة استخدامه عند السرقة. | [المستوى 5](level-05-web-and-databases/README.md) |
| **OIDC & JWKS** | طبقة هوية فوق `OAuth 2.0` تصدر `ID Token` يُتحقق من توقيعه عبر مفاتيح `JWKS` العامة. | [المستوى 5](level-05-web-and-databases/README.md) |
| **JWT vs PASETO** | صيغتان للرموز الموقّعة/المشفّرة؛ يفرض `PASETO` خوارزميات آمنة افتراضيًا بدل مرونة `JWT` الخطرة. | [المستوى 5](level-05-web-and-databases/README.md) |
| **DTO** | كائن نقل البيانات (`Data Transfer Object`): هيكل صريح يفصل صيغة الطلب أو الاستجابة عن نماذج النطاق الداخلية. | [المستوى 5](level-05-web-and-databases/README.md) |
| **TTL** | مدة البقاء (`Time To Live`): العمر الأقصى الذي تبقى فيه القيمة أو الجلسة أو السجل صالحة قبل انتهائها تلقائيًا. | [المستوى 5](level-05-web-and-databases/README.md) |
| **SSE** | الأحداث المرسلة من الخادم (`Server-Sent Events`) للبث أحادي الاتجاه فوق HTTP، وتُستخدم عتاديًا أيضًا لتعليمات متجهات `x86`. | [المستوى 5](level-05-web-and-databases/README.md) |
| **CRLF** | محرفا إرجاع الحامل والسطر الجديد (`\r\n`) اللذان يفصلان ترويسات HTTP وقد يُستغلان في حقن الترويسات والسجلات. | [المستوى 6](level-06-web-and-application-security/README.md) |

---

## 5. الأمن السيبراني والتشفير والتحقق الصوري

| المصطلح الإنجليزي | المعنى العملي بالعربية | المستوى |
| --- | --- | --- |
| **RBAC / ABAC** | التحكم بالوصول حسب الدور (`RBAC`) أو حسب سمات المورد والمستخدم مثل المالك والمستأجر (`ABAC`). | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`WebAuthn` / `Passkeys`** | معيار مصادقة ويب مقاوم للتصيّد يعتمد على مفاتيح تشفير عتادية مربوطة بنطاق الموقع. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`Argon2id`** | خوارزمية تجزئة كلمات مرور مكثّفة الذاكرة مقاومة لهجمات بطاقات الرسوميات (`GPU`) والقنوات الجانبية. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **IDOR / BOLA** | ثغرة تفويض تسمح للمستخدم بالوصول لمورد غيره بمجرد تغيير المعرّف (`id`) في الطلب. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **CSRF & CSWSH** | استغلال متصفح الضحية لإرسال طلب مصادَق عليه دون علمه عبر HTTP (`CSRF`) أو WebSocket (`CSWSH`). | [المستوى 6](level-06-web-and-application-security/README.md) |
| **XSS & SSTI** | حقن شيفرة خبيثة في المتصفح (`XSS`) أو داخل محرك قوالب الخادم (`SSTI`). | [المستوى 6](level-06-web-and-application-security/README.md) |
| **SSRF & DNS Rebinding** | إجبار الخادم على الاتصال بشبكة داخلية، أو خداعه بتغيير عنوان IP بين الفحص والاتصال. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **HTTP Request Smuggling** | استغلال اختلاف تفسير طول الطلب بين الوكيل العكسي والخادم لتهريب طلب خفي. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **Constant-Time & Zeroize** | مقارنة الأسرار بزمن ثابت لمنع هجمات التوقيت، ومسحها من الذاكرة (`zeroize`) فور انتهاء الحاجة. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **PQC (`ML-KEM` / `ML-DSA`)** | خوارزميات تشفير وتوقيع معيارية من NIST مقاومة لهجمات الحواسيب الكمّية المستقبلية. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **Fuzzing (`cargo-fuzz`)** | تغذية الدالة بملايين المدخلات العشوائية الموجَّهة بالتغطية لاكتشاف الانهيارات والذعر. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **Sandboxing (`seccomp`/`Landlock`)** | تقييد استدعاءات النظام ومسارات الملفات المسموحة للعملية لتقليص أثر أي اختراق. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **SBOM & SLSA** | قائمة مكونات البرمجيات (`SBOM`) وإثبات مصدر البناء (`SLSA`) لتحصين سلسلة التوريد. | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **`HSM` / `TPM`** | وحدات أمن عتادية معزولة (`HSM` للخوادم، `TPM` للأجهزة) تحبس المفاتيح وتوقّع دون تصديرها للذاكرة. | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **Property-Based Testing** | التحقق من خصائص عامة على آلاف الحالات المولَّدة آليًا (`proptest`) بدل حالات يدوية محدودة. | [المستوى 12](level-12-formal-verification-and-capstone/README.md) |
| **Bounded Model Checking (Kani)** | فحص رياضي شامل لكل المسارات الممكنة ضمن حدود معيّنة لإثبات غياب الذعر والفيضان والـ `UB`. | [المستوى 12](level-12-formal-verification-and-capstone/README.md) |
| **Deductive Verification** | إثبات عقود رياضية (`requires`/`ensures`) على كل المدخلات عبر `Verus` أو `Creusot`. | [المستوى 12](level-12-formal-verification-and-capstone/README.md) |
| **CVE** | معرّف الثغرات الأمنية القياسي (`Common Vulnerabilities and Exposures`) لتتبع الثغرات المعروفة عالميًا. | [المستوى 3](level-03-tooling-errors-testing-macros/README.md) |
| **TLS** | أمان طبقة النقل (`Transport Layer Security`): البروتوكول القياسي لتشفير الاتصالات ومصادقة الخوادم عبر الشبكة. | [المستوى 5](level-05-web-and-databases/README.md) |
| **MAC** | رمز مصادقة الرسالة (`Message Authentication Code`): وسم تشفيري بمفتاح مشترك يثبت سلامة الرسالة ومصدرها. | [المستوى 5](level-05-web-and-databases/README.md) |
| **HMAC-SHA256** | رمز مصادقة الرسالة المعتمد على دالة التجزئة `SHA-256` والمفتاح السري للتحقق من سلامة الرسالة ومصدرها. | [المستوى 5](level-05-web-and-databases/README.md) |
| **PAE** | ترميز ما قبل المصادقة (`Pre-Authentication Encoding`): تأطير طول كل حقل قبل التوقيع لمنع التباس حدود الحقول. | [المستوى 5](level-05-web-and-databases/README.md) |
| **OTP** | كلمة المرور لمرة واحدة (`One-Time Password`): رمز تحقق قصير العمر يُستخدم لمصادقة عملية واحدة فقط. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **RAG** | التوليد المعزَّز بالاسترجاع (`Retrieval-Augmented Generation`): ربط النموذج اللغوي بمستندات مسترجعة بضوابط صلاحيات وعزل للسياق. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **AEAD** | التشفير المصادَق مع بيانات مرتبطة (`AES-GCM`/`ChaCha20-Poly1305`) لضمان السرية والسلامة في عملية واحدة. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |

---

## التنقّل

- **الصفحة الرئيسية للمرجع:** [دليل المستودع الرئيسي](README.md)
- **تمارين الحكم الهندسي:** [مختبر حكم Principal (`principal-judgment/`)](principal-judgment/README.md)
- **مشروع الجسر التطبيقي:** [مشروع `mini-cms` بعد المستويين 5 و 6](capstones/mini-cms/README.md)
