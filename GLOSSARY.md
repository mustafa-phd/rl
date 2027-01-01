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
| **`HRTB` (`for<'a>`)** | قيود سمات عليا تضمن صلاحية الدالة أو الدالة المغلقة لأي مدة صلاحية `'a` عند الاستدعاء. | [المستوى 2](level-02-domain-and-abstractions/README.md) |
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
| **UAF / Use-After-Free** (الاستخدام بعد التحرير) | الوصول إلى موقع ذاكرة سبق تحريره وإعادته للمُخصِّص، وهو مصدر رئيسي لثغرات الذاكرة والسلوك غير المعرَّف (تمنعه قواعد الملكية ويُفحص في الشيفرة غير الآمنة). | [المستوى 1](level-01-foundations/README.md) |
| **NPO** | تحسين المؤشر الصفري (`Null Pointer Optimization`): استغلال القيمة الصفرية لتمثيل `None` في `Option<NonNull<T>>` دون بايتات إضافية. | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |
| **`ASCII`** | معيار ترميز المحارف اللاتينية والأرقام والرموز الأساسية في `7` بتات (`0..=127`). | [المستوى 1](level-01-foundations/README.md) |
| **`IEEE-754`** | المعيار القياسي لتمثيل الأعداد العشرية ذات الفاصلة العائمة (`f32`/`f64`) وحالات `NaN` و`Infinity`. | [المستوى 1](level-01-foundations/README.md) |
| **`GC`** (جامع القمامة) | آلية إدارة ذاكرة تلقائية وقت التشغيل تبحث عن الكائنات غير المستخدمة وتحررها؛ لا تحتاجها Rust بفضل الملكية. | [المستوى 1](level-01-foundations/README.md) |
| **`NLL`** (الاستعارات غير المعجمية) | قاعدة في فاحص الاستعارة تُنهي عمر المرجع عند آخر استخدام فعلي له لا عند نهاية الكتلة `{}`. | [المستوى 1](level-01-foundations/README.md) |
| **`LIFO`** (آخر داخل أول خارج) | ترتيب إخراج العناصر من المكدس حيث يخرج العنصر الأخير المضاف أولًا. | [المستوى 1](level-01-foundations/README.md) |
| **`FIFO`** (أول داخل أول خارج) | ترتيب إخراج العناصر من الطابور حيث يخرج العنصر الأول المضاف أولًا. | [المستوى 1](level-01-foundations/README.md) |
| **`KV`** (مفتاح-قيمة) | نموذج تخزين أو تنسيق يربط كل مفتاح فريد بقيمة مقابلة (`Key-Value`). | [المستوى 1](level-01-foundations/README.md) |
| **`FSM`** (آلة الحالات المحدودة) | نموذج حسابي يتنقل بين عدد محدد من الحالات الصالحة وفق انتقالات مضبوطة. | [المستوى 2](level-02-domain-and-abstractions/README.md) |
| **HashDoS** (هجوم تصادم التجزئة) | هجوم حجب خدمة يرسل مفاتيح مصمَّمة للتصادم في جدول التجزئة لتحويل البحث من `O(1)` إلى `O(n)`. | [المستوى 2](level-02-domain-and-abstractions/README.md) |
| **`DFS`** (البحث بالعمق أولًا) | خوارزمية اجتياز للأشجار والرسوم البيانية تتعمّق في كل فرع قبل التراجع للفرع التالي. | [المستوى 5](level-05-web-and-databases/README.md) |
| **`RLE`** (ترميز طول التكرار) | خوارزمية ضغط بسيطة تستبدل القيم المتكررة المتتالية بزوج `(القيمة، عدد التكرار)`. | [المستوى 12](level-12-formal-verification-and-capstone/README.md) |
| **`GAT`** (الأنواع المرتبطة العامة) | أنواع مرتبطة داخل السمات تقبل معاملات مدد صلاحية أو أنواع مثل `type Item<'a>`. | [المستوى 2](level-02-domain-and-abstractions/README.md) |
| **`MIR`** (التمثيل الوسيط الأوسط) | تمثيل داخلي مبسّط في `rustc` يُجري عليه فاحص الاستعارة (`Borrow Checker`) و`Miri` التحقق من الملكية والسلامة. | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |
| **`ZST`** (النوع صفري الحجم) | نوع لا يشغل أي بايت في الذاكرة (`size_of::<T>() == 0`) مثل `()` أو `PhantomData<T>` ويُستخدم لحمل ضمانات وقت الترجمة دون كلفة تشغيلية. | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |
| **`WTF-8`** (الترميز الداخلي لـ `OsStr`) | ترميز داخلي مشتق من `UTF-8` (*Wobbly Transformation Format — 8-bit*) تستخدمه مكتبة Rust القياسية داخل `OsStr` لتمثيل سلاسل نظام التشغيل غير الصالحة كـ `UTF-8` دون فقدان بيانات. | [المستوى 1](level-01-foundations/README.md) |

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
| **`POSIX`** | مجموعة معايير واجهات أنظمة التشغيل الشبيهة بـ Unix للملفات والعمليات والإشارات والمسارات. | [المستوى 1](level-01-foundations/README.md) |
| **`IR`** (التمثيل الوسيط) | تمثيل داخلي للشيفرة يولّده المترجم بين التحليل النحوي وتوليد لغة الآلة لتطبيق التحسينات. | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |
| **`CHERI`** | معمارية عتادية تُضيف قدرات وحدودًا مشفّرة للمؤشرات لمنع تجاوز الذاكرة على مستوى العتاد. | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |
| **AddressSanitizer** (فاحص العناوين والذاكرة) | أداة فحص وقت تشغيل تكشف تجاوز المخازن المؤقتة والاستخدام بعد التحرير عبر خريطة ظل (`Shadow Memory`). | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |
| **`DRAM`** (الذاكرة العشوائية الديناميكية) | الذاكرة الرئيسية للجهاز، أبطأ بعشرات المرات من الذاكرة المخبئية (`L1`/`L2`/`L3`). | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **`MESI`** | بروتوكول اتساق الذاكرة المخبئية بين أنوية المعالج عبر أربع حالات (`Modified`/`Exclusive`/`Shared`/`Invalid`). | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **`TMA`** (تحليل الأداء من الأعلى للأسفل) | منهجية لتصنيف اختناقات المعالج إلى أربع فئات: الجلب، التخمين الخاطئ، الواجهة الخلفية، والتنفيذ. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **`LBR`** (سجل الفروع الأخيرة) | ميزة عتادية تسجّل أحدث القفزات البرمجية لتحديد مسار الاستدعاء بدقة دون تكلفة كبيرة. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **`DWARF`** | تنسيق قياسي لمعلومات التصحيح (`Debug Info`) يربط عناوين لغة الآلة بأسطر الشيفرة ومكدس الاستدعاء. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **`PEBS`** | آلية أخذ عينات عتادية دقيقة في معالجات Intel تقلّل انزياح مؤشر التعليمات عند التنميط. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **`LUT`** (جدول بحث مسبق) | جدول صغير في الذاكرة أو السجلات يبدّل الحسابات المتكررة أو التفرّعات بقراءة فورية بفهرس. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **`NEON`** | مجموعة تعليمات المتجهات (`SIMD`) بعرض `128` بت في معالجات `ARM64`. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **`AVX-512`** | توسعة تعليمات متجهية بعرض `512` بت على معالجات `x86_64` لمعالجة `64` بايتًا في تعليمة واحدة. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **`SVE`** (توسعة المتجهات القابلة للتمدد) | معمارية متجهات مرنة الطول في معالجات `ARM` تتكيّف تلقائيًا مع عرض السجل في العتاد. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **`PCLMULQDQ`** | تعليمة عتادية في `x86_64` لتنفيذ الضرب بلا حمل (`Carry-Less Multiplication`) في حقل غالوا. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **`PMULL`** | تعليمة عتادية في `ARM64` لتنفيذ الضرب متعدد الحدود بلا حمل لتسريع `AES-GCM` وماسحات `SIMD`. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **`BPE`** (ترميز أزواج البايتات) | خوارزمية تجزئة نصية شائعة في النماذج اللغوية تدمج أكثر أزواج البايتات تكرارًا في رموز. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **`UTF-16`** | ترميز نصي يمثّل المحارف بوحدات `16` بت (`2` أو `4` بايتات)، يُستخدم داخليًا في Windows وJavaScript. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **Auto-Vectorization** (التوجيه المتجهي التلقائي) | تحويل المترجم لحلقات قياسية متتالية إلى تعليمات متجهية (`SIMD`) تلقائيًا دون كتابة `unsafe`. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **Inlining** (التضمين المباشر) | تحسين يُدرج جسم الدالة الصغيرة مباشرةً في موضع استدعائها لإلغاء كلفة القفز وفتح تحسينات إضافية. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **Flamegraph** (مخطّط اللهب) | تصوّر رسومي لعينات مكدس الاستدعاء يكشف بصريًا الدوال الأكثر استهلاكًا لوقت المعالج. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **Cache Miss** (إخفاق الذاكرة المخبئية) | فشل العثور على البيانات المطلوبة في الذاكرة المخبئية القريبة، مما يضطر المعالج للانتظار وجلبها من مستوى أبطأ. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **Nibble** (نصف بايت) | مجموعة من `4` بتات (نصف بايت)، تكفي لتمثيل رقم ستّ عشري واحد (`0..=F`) أو فهرس جدول من `16` عنصرًا. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **Bad Speculation** (التخمين الخاطئ) | هدر دورات المعالج بسبب توقّع تفرّع شرطي خاطئ يضطر خط الأنابيب لتفريغ التعليمات وإعادة الجلب. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **Big-Endian** (ترتيب البايت الأكبر أولًا) | تخزين البايت الأعلى قيمةً في العنوان الأدنى (ترتيب الشبكة القياسي `Network Byte Order`). | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`MTU`** (أقصى وحدة نقل) | أكبر حجم حزمة يمكن إرسالها عبر رابط شبكة واحد دون تجزئة (عادةً `1500` بايت في Ethernet). | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`BPF`** (مرشّح حزم بيركلي) | آلة افتراضية خفيفة داخل النواة لتصفية حزم الشبكة وتنفيذ قواعد أمان عالية السرعة. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`HAL`** (طبقة تجريد العتاد) | مجموعة سمات (`embedded-hal`) تفصل شيفرة مشغّل الطرفية عن تفاصيل الشريحة الفعلية لتعمل على أي متحكّم. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`ISR`** (روتين خدمة المقاطعة) | دالة قصيرة تستدعيها النواة أو المتحكّم فورًا عند وصول إشارة مقاطعة عتادية. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`RMW`** (قراءة-تعديل-كتابة) | عملية تقرأ سجلًا أو عنوانًا ثم تعدّله وتعيد كتابته؛ قد تتسابق مع المقاطعات إن لم تكن ذرّية. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`UART`** (المستقبل والمرسل التسلسلي) | واجهة اتصال تسلسلية غير متزامنة شائعة في الأنظمة المدمجة لإرسال السجلات والبيانات بايتًا ببايت. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`TX`** (خط الإرسال) | دبوس أو سجل إرسال البيانات الصادرة في واجهات العتاد التسلسلية مثل `UART` و`SPI`. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`RX`** (خط الاستقبال) | دبوس أو سجل استقبال البيانات الواردة في واجهات العتاد التسلسلية مثل `UART` و`SPI`. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`MPU`** (وحدة حماية الذاكرة) | وحدة عتادية في المتحكّمات الدقيقة تفرض صلاحيات القراءة/الكتابة/التنفيذ على مناطق الذاكرة. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`SBC`** (حاسوب اللوحة الواحدة) | حاسوب متكامل على لوحة واحدة (مثل Raspberry Pi) يعمل بنظام Linux ويوفر دبابيس `GPIO`/`SPI`/`I2C`. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`SPI`** (واجهة الطرفيات التسلسلية) | ناقل عتادي متزامن سريع بأربعة خطوط (`SCK`/`MOSI`/`MISO`/`CS`) للتخاطب مع الحساسات والذواكر. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`OBD-II`** | معيار التشخيص القياسي في المركبات لقراءة رموز الأعطال وقيم الحساسات عبر ناقل `CAN`. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`IPC`** (التواصل بين العمليات) | آليات تبادل البيانات بين عمليتين منفصلتين في نظام التشغيل (مثل الأنابيب والمقابس والذاكرة المشتركة). | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`VFS`** (نظام الملفات الافتراضي) | طبقة موحّدة في نواة Linux تجعل التعامل مع أنظمة الملفات المختلفة يتم بواجهة استدعاءات واحدة. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`LSM`** (وحدات أمن Linux) | إطار خطّافات داخل نواة Linux تفرض عبره سياسات التحكم بالوصول مثل `AppArmor` و`SELinux` و`Landlock`. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`NIC`** (بطاقة واجهة الشبكة) | العتاد المسؤول عن إرسال واستقبال إطارات الشبكة؛ يعمل `XDP` في مشغّلها قبل بناء `sk_buff`. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`SKB`** (مخزن المقبس المؤقت) | بنية البيانات `sk_buff` التي تخصّصها نواة Linux لتمثيل كل حزمة شبكة بعد طبقة `XDP`. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`PID`** (معرّف العملية) | رقم فريد تمنحه النواة لكل عملية قيد التشغيل لتحديدها وإدارتها. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`TID`** (معرّف الخيط) | رقم فريد تمنحه النواة لكل خيط تنفيذ داخل العملية. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **Bare-Metal** (العمل مباشرةً على العتاد) | تشغيل البرنامج في بيئة `#![no_std]` دون نظام تشغيل وسيط فوق المعالج والطرفيات مباشرةً. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`LTO`** (التحسين وقت الربط) | مرحلة تحسين شاملة يدمج فيها المترجم الوحدات البرمجية وقت الربط لتقليص الحجم وتسريع التنفيذ. | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **`CQE`** (إدخال طابور الإتمام في `io_uring`) | سجل نتيجة تكتبه النواة داخل حلقة الإتمام (`CQ`) بعد إنجاز عملية إدخال/إخراج غير متزامنة، ويحمل المعرّف `user_data` ونتيجة العملية `res`. | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **`LLVM`** (بنية التحسين وتوليد الشيفرة الخلفية) | محرّك التحسين وتوليد شيفرة الآلة الخلفي الذي يعتمد عليه `rustc` لتحويل التمثيل الوسيط إلى شيفرة ثنائية محسَّنة. | [المستوى 7](level-07-unsafe-ffi-and-miri/README.md) |
| **`ELF64`** (صيغة الملفات التنفيذية والربط 64-بت) | الصيغة الثنائية القياسية للملفات التنفيذية والمكتبات المشتركة وتفريغات النواة على أنظمة Linux وUnix بمعمارية 64-بت. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **NTFS** | نظام الملفات القياسي في أنظمة `Windows` (*New Technology File System*)، ويدعم تدفقات البيانات البديلة (`ADS`) التي تُستغل في هجمات أسماء الملفات المرفوعة عبر المحرف `:`. | [المستوى 6](level-06-web-and-application-security/README.md) |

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
| **`MPMC`** (متعدد المنتجين ومتعدد المستهلكين) | قناة تزامن تسمح لعدة خيوط بالإرسال وعدة خيوط بالاستقبال بالتوازي وبأمان. | [المستوى 4](level-04-concurrency-and-tokio/README.md) |
| **`BFT`** (التحمّل البيزنطي للأعطال) | قدرة نظام موزّع على بلوغ الإجماع حتى عند وجود عقد خبيثة أو متناقضة السلوك. | [المستوى 4](level-04-concurrency-and-tokio/README.md) |
| **`PBFT`** (التسامح العملي مع الأعطال البيزنطية) | بروتوكول إجماع عملي مقاوم للأعطال البيزنطية (*Practical Byzantine Fault Tolerance*) يتحمّل حتى `f` عقدة خبيثة ضمن `3f + 1` عقدة عبر جولات تصويت موقَّعة. | [المستوى 4](level-04-concurrency-and-tokio/README.md) |
| **`VOPR`** (محاكي اختبار حتمي — TigerBeetle) | محاكي اختبار حتمي (`DST`) من `TigerBeetle` يحقن أعطال الشبكة والقرص والساعة ببذرة واحدة لاكتشاف أخطاء الإجماع والتخزين وإعادة إنتاجها بدقة. | [المستوى 4](level-04-concurrency-and-tokio/README.md) |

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
| **`ORM`** (ربط الكائنات بالعلاقات) | طبقة تربط جداول قاعدة البيانات بهياكل برمجية؛ قد تُخفي استعلامات `N+1` إن لم تُضبط بحذر. | [المستوى 5](level-05-web-and-databases/README.md) |
| **`NFS`** (نظام الملفات الشبكي) | بروتوكول مشاركة ملفات عبر الشبكة لا يضمن أقفالًا ذرّية موثوقة لملفات `SQLite`. | [المستوى 5](level-05-web-and-databases/README.md) |
| **GraphQL** | لغة استعلام وواجهة برمجية تتيح للعميل طلب الحقول المحددة التي يحتاجها فقط، وتتطلب سقوف عمق وتعقيد. | [المستوى 5](level-05-web-and-databases/README.md) |
| **`CRUD`** (الإنشاء والقراءة والتحديث والحذف) | العمليات الأربع الأساسية لإدارة البيانات في قواعد البيانات وتطبيقات الويب. | [المستوى 5](level-05-web-and-databases/README.md) |
| **`CMS`** (نظام إدارة المحتوى) | تطبيق ويب لإدارة الصفحات والمقالات والمستخدمين بصلاحيات أدوار وقدرات مضبوطة. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`JOSE`** (تشفير وتوقيع الكائنات) | مجموعة معايير `IETF` (`JWS`/`JWE`/`JWK`/`JWT`) لتوقيع وتشفير الرموز بصيغة `JSON`. | [المستوى 5](level-05-web-and-databases/README.md) |
| **`REST`** (نقل الحالة التمثيلية) | نمط معماري لبناء واجهات برمجة الويب فوق `HTTP` يعتمد على الموارد وأفعال البروتوكول القياسية والعمليات عديمة الحالة. | [المستوى 5](level-05-web-and-databases/README.md) |
| **`RLS`** (الأمان على مستوى الصف) | سياسة عزل داخل قاعدة البيانات (مثل PostgreSQL) تقيّد الصفوف التي يمكن لكل مستأجر أو جلسة قراءتها أو تعديلها تلقائيًا. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`HTTP`** (بروتوكول نقل النص الفائق) | البروتوكول الأساسي لطلبات واستجابات الويب بين العميل والخادم (`HTTP/1.1` و`HTTP/2` و`HTTP/3`). | [المستوى 5](level-05-web-and-databases/README.md) |
| **OWS** | المسافات الاختيارية في ترويسات `HTTP` (*Optional Whitespace* — `RFC 9110` §5.6.3)، وتنحصر في المسافة العادية (`SP`) وعلامة الجدولة (`HTAB`) فقط دون غيرهما. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`BOM`** (علامة ترتيب البايتات) | محرف Unicode خفي (`U+FEFF` — *Byte Order Mark*) في بداية النص يحدّد ترتيب البايتات وقد يُستغل لتجاوز فحوصات بادئات الصيغ. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`ZWSP`** (مسافة صفرية العرض) | محرف Unicode غير مرئي (`U+200B` — *Zero-Width Space*) يُستخدم لإخفاء بادئات صيغ الجداول أو تمويه النصوص أمام الفحوصات السطحية. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`IHDR`** (مقطع ترويسة الصورة) | أول مقطع إلزامي في ملف `PNG` (*Image Header*) يحمل أبعاد الصورة وعمق اللون قبل فك الضغط ويُفحص لمنع فيضان البكسلات. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`IIS`** (خادم الويب `Internet Information Services`) | خادم الويب من Microsoft؛ تفعيل أسماء `8.3` القصيرة فيه يعرّض أسماء الملفات المخفية لهجمات تعداد `IIS Tilde (~1)`. | [المستوى 6](level-06-web-and-application-security/README.md) |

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
| **Bounded Model Checking (Kani)** | فحص رياضي شامل لكل المسارات الممكنة ضمن حدود معيّنة لإثبات غياب الذعر والفيضان والسلوك غير المعرّف (`UB`). | [المستوى 12](level-12-formal-verification-and-capstone/README.md) |
| **Deductive Verification** | إثبات عقود رياضية (`requires`/`ensures`) على كل المدخلات عبر `Verus` أو `Creusot`. | [المستوى 12](level-12-formal-verification-and-capstone/README.md) |
| **CVE** | معرّف الثغرات الأمنية القياسي (`Common Vulnerabilities and Exposures`) لتتبع الثغرات المعروفة عالميًا. | [المستوى 3](level-03-tooling-errors-testing-macros/README.md) |
| **TLS** | أمان طبقة النقل (`Transport Layer Security`): البروتوكول القياسي لتشفير الاتصالات ومصادقة الخوادم عبر الشبكة. | [المستوى 5](level-05-web-and-databases/README.md) |
| **MAC** | رمز مصادقة الرسالة (`Message Authentication Code`): وسم تشفيري بمفتاح مشترك يثبت سلامة الرسالة ومصدرها. | [المستوى 5](level-05-web-and-databases/README.md) |
| **HMAC / HMAC-SHA256** | رمز مصادقة الرسالة المعتمد على دالة التجزئة `SHA-256` والمفتاح السري للتحقق من سلامة الرسالة ومصدرها. | [المستوى 5](level-05-web-and-databases/README.md) |
| **PAE** | ترميز ما قبل المصادقة (`Pre-Authentication Encoding`): تأطير طول كل حقل قبل التوقيع لمنع التباس حدود الحقول. | [المستوى 5](level-05-web-and-databases/README.md) |
| **OTP** | كلمة المرور لمرة واحدة (`One-Time Password`): رمز تحقق قصير العمر يُستخدم لمصادقة عملية واحدة فقط. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **RAG** | التوليد المعزَّز بالاسترجاع (`Retrieval-Augmented Generation`): ربط النموذج اللغوي بمستندات مسترجعة بضوابط صلاحيات وعزل للسياق. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **AEAD** | التشفير المصادَق مع بيانات مرتبطة (`AES-GCM`/`ChaCha20-Poly1305`) لضمان السرية والسلامة في عملية واحدة. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`ASVS`** (معيار التحقق من أمن التطبيقات) | قائمة فحص معيارية من `OWASP` تقيس نضج ضوابط أمن تطبيقات الويب عبر ثلاثة مستويات. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`IAM`** (إدارة الهويات والصلاحيات) | منظومة ضبط من يدخل النظام وما الموارد التي يحق له الوصول إليها وفق مبدأ أقل صلاحية. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`SIEM`** (إدارة معلومات وأحداث الأمن) | منصة مركزية تجمع سجلات التدقيق وتُحلّلها لاكتشاف محاولات الاختراق والتنبيه عليها فوريًا. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`PBAC`** (التحكم بالوصول المبني على السياسات) | نموذج تفويض يقيّم قواعد وسياسات صريحة (هوية + مورد + سياق) بدل الاعتماد على أسماء الأدوار فقط. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`PII`** (البيانات الشخصية المعرِّفة) | أي معلومة يمكن أن تحدّد هوية فرد بعينه (كالبريد أو الهاتف أو الرقم الوطني) ويجب تنقيحها من السجلات. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`LLM`** (النموذج اللغوي الكبير) | نموذج ذكاء اصطناعي توليدي يتطلب عزل المدخلات وتحصين الأدوات ضد حقن الأوامر (`Prompt Injection`). | [المستوى 6](level-06-web-and-application-security/README.md) |
| **DoS** (حجب الخدمة) | هجوم يُنهك الذاكرة أو المعالج أو الاتصالات لإخراج الخدمة عن العمل أمام المستخدمين الشرعيين. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **Fail-Closed** (الفشل المغلق) | مبدأ تصميم أمني يرفض الطلب أو يُسقط الحزمة تلقائيًا عند أي خطأ أو غموض بدل تمريرها. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`DTD`** (تعريف نوع المستند) | إعلان بنية في ملفات `XML` يُعطَّل أمنيًا لمنع هجمات الكيانات الخارجية (`XXE`) وقنبلة `Billion Laughs`. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **`XXE`** (حقن الكيانات الخارجية) | ثغرة تتيح لمحلّل `XML` قراءة ملفات محلية أو تنفيذ `SSRF` عبر كيانات خارجية غير معطّلة. | [المستوى 8](level-08-performance-profiling-simd/README.md) |
| **`XOR`** (عملية أو الحصرية) | عملية بتّية تُعيد `1` فقط عند اختلاف البتَّين؛ أساسية في التشفير والمقارنة ثابتة الزمن. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`SHA`** (عائلة خوارزميات التجزئة الآمنة) | عائلة دوال تجزئة تشفيرية قياسية لحساب البصمات الرقمية والتحقق من سلامة البيانات. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`SHA-256`** | دالة تجزئة تشفيرية قياسية تُنتج بصمة بطول `256` بت (`32` بايتًا) للتحقق من السلامة والتوقيع. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`AES-256`** | معيار التشفير المتناظر القياسي بمفتاح طوله `256` بت لتأمين سرية البيانات. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`GCM`** (وضع عدّاد غالوا) | وضع تشفير موثَّق يجمع السرية وسلامة البيانات معًا كما في `AES-256-GCM`. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`GHASH`** | دالة المصادقة الجبرية في `AES-GCM` القائمة على الضرب بلا حمل في حقل غالوا. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **Constant-Time** (التنفيذ ثابت الزمن) | كتابة عمليات التشفير والمقارنة بزمن تنفيذ مستقل عن البيانات السرية لمنع هجمات التوقيت. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`KEM`** (آلية تغليف المفتاح) | بدائية تشفيرية (مثل `ML-KEM`) تُنشئ مفتاحًا مشتركًا وتُغلّفه بالمفتاح العام للطرف الآخر بأمان كمّي. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`HNDL`** (احصد الآن وفُكّ لاحقًا) | تهديد تخزين حركة الشبكة المشفّرة اليوم بهدف فكّ تشفيرها مستقبلًا بحاسوب كمّي. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`LWE`** (التعلّم مع الخطأ الشبكي) | مسألة رياضية صعبة على الشبكات الهندسية تُبنى عليها خوارزميات ما بعد الكم مثل `ML-KEM`. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`SPDX`** | معيار قياسي لتوثيق قائمة مكونات البرمجيات (`SBOM`) وتراخيص التبعيات بشكل مقروء آليًا. | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **`SAT`** (إشباع الصيغ المنطقية) | محلّل منطقي يبحث عن إسناد قيم يُثبت خاصية برمجية أو يعثر على مثال مضاد يخرقها. | [المستوى 12](level-12-formal-verification-and-capstone/README.md) |
| **`TLA`** (المنطق الزمني للأفعال) | لغة مواصفات رياضية (`TLA+`) للتحقق الشكلي من البروتوكولات الموزّعة وثوابت الإجماع قبل التنفيذ. | [المستوى 12](level-12-formal-verification-and-capstone/README.md) |
| **`ASLR`** (توزيع فضاء العناوين عشوائيًا) | آلية تحصين تُغيّر عناوين المكدس والكومة والمكتبات عشوائيًا عند كل تشغيل لتصعيب استغلال الذاكرة. | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **`KASLR`** (توزيع عناوين النواة عشوائيًا) | تطبيق `ASLR` على شيفرة وبيانات نواة نظام التشغيل عند الإقلاع لتصعيب استغلال ثغرات النواة. | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **`SRE`** (هندسة موثوقية الأنظمة) | انضباط هندسي يربط تطوير البرمجيات بالتشغيل عبر أهداف التوافر (`SLO`) وميزانيات الأخطاء (`Error Budget`). | [مسار القرارات المعمارية](principal-judgment/README.md) |
| **`SOF`** (علامة بداية الإطار في الصور) | ترويسة إطار الصورة داخل ملفات `JPEG` (`Start of Frame`) التي تحدد الأبعاد والدقة؛ يُشترط فحص طولها الفعلي لمنع القنابل البكسلية والتجاوزات. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`HPP`** (تلوّث معاملات `HTTP`) | هجوم إرسال معاملات استعلام مكررة بالاسم نفسه لتضليل الوسطاء عن الخادم الخلفي؛ يُصدّ برفض المفاتيح المكررة وتطبيع الاستعلام. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`CMT-4`** (الالتزام الرباعي في `AEAD`) | خاصية التزام تشفيري تضمن أن وسم المصادقة يربط المفتاح والرقم غير المتكرر (`Nonce`) والبيانات المرتبطة والنص الصريح معًا لمنع هجمات تعدد المفاتيح. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`OWASP`** (مشروع أمان تطبيقات الويب المفتوح) | مؤسسة ومعيار مفتوح يوثّق أخطر ثغرات تطبيقات الويب وواجهات البرمجة وضوابط التحقّق الأمني (`Top 10` و`ASVS`). | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`CSPRNG`** (مولّد أرقام عشوائية آمن تشفيريًا) | مولّد أرقام شبه عشوائية يستحيل التنبؤ بمخرجاته عمليًا ويُستخدم لتوليد المفاتيح والرموز ومعرّفات الجلسات والأرقام الوحيدة. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`CORS`** (مشاركة الموارد عبر الأصول) | آلية ترويسات `HTTP` تحدّد أي أصول خارجية يُسمح للمتصفح بقراءة استجابات الخادم منها لمنع تسريب البيانات عبر المواقع. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`CSP`** (سياسة أمان المحتوى) | ترويسة أمنية تحدّد المصادر الموثوقة للسكربتات والأنماط والإطارات لتقليص أثر حقن `XSS` ومنع التضمين غير المصرَّح به. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`SQLi`** (حقن استعلامات قواعد البيانات) | ثغرة حقن تسمح بدمج مدخلات غير موثوقة داخل بنية استعلام قاعدة البيانات وتُمنع بنيويًا بالاستعلامات المعلَّمة. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`SAML`** (لغة ترميز تأكيد الأمان) | بروتوكول مؤسسي مبني على `XML` لتبادل تأكيدات المصادقة والتفويض وتوحيد تسجيل الدخول (`SSO`) بين مزوّد الهوية والتطبيق. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`TOTP`** (كلمة المرور المؤقتة المستندة للوقت) | خوارزمية توليد رموز تحقق قصيرة العمر تعتمد على مفتاح مشترك والوقت الحالي (`RFC 6238`) كعامل ثانٍ للمصادقة. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`MFA`** (المصادقة متعددة العوامل) | التحقق من هوية المستخدم عبر عاملَين مستقلَّين أو أكثر (كلمة مرور + مفتاح عتادي أو `TOTP`) لصدّ الاستيلاء على الحسابات. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`ATO`** (الاستيلاء على الحسابات) | سيطرة المهاجم على حساب مستخدم شرعي عبر تسريب بيانات الدخول أو خطف الجلسات أو ثغرات استرداد الحساب. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`mTLS`** (أمان طبقة النقل المتبادل) | مصافحة `TLS` يثبت فيها كلٌّ من العميل والخادم هويته بشهادة رقمية للتحقق المتبادل بين الخدمات (`Zero Trust`). | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`M2M`** (التكامل الآلي بين الآلات) | اتصال ومصادقة مباشرة بين خدمتين أو نظامين دون تدخّل بشري باستخدام مفاتيح محدودة الصلاحية أو `mTLS`. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`BFLA`** (كسر التفويض على مستوى الوظيفة) | ثغرة تسمح لمستخدم عادي باستدعاء نقاط نهاية أو عمليات إدارية محظورة عليه لغياب فحص الدور على مستوى الوظيفة. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`EXIF`** (البيانات الوصفية المضمَّنة في الصور) | بيانات وصفية مخزَّنة داخل ملفات الصور (مثل الموقع الجغرافي ونوع الكاميرا) يجب تجريدها عند الرفع لحماية الخصوصية. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`Ed25519`** (التوقيع الرقمي بالمنحنى الإهليلجي) | خوارزمية توقيع رقمي سريعة وحتمية ومقاومة لهجمات التوقيت مبنية على منحنى `Curve25519`. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`X25519`** (تبادل المفاتيح بالمنحنى الإهليلجي) | خوارزمية تبادل مفاتيح ديفي-هيلمان فوق منحنى `Curve25519` لتأسيس أسرار جلسة مشتركة بسرعة وثبات زمني. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`ECDSA`** (التوقيع الرقمي بالمنحنى الإهليلجي) | خوارزمية توقيع رقمي قياسية بالمنحنيات الإهليلجية (مثل `P-256`) تتطلب رقمًا عشوائيًا وحيدًا صارمًا لتفادي كشف المفتاح الخاص. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`JWS`** (توقيع حمولات الويب الرقمي) | صيغة معيارية (`RFC 7515`) لتوقيع حمولات البيانات رقميًا أو بـ `HMAC` لضمان سلامتها ومصدرها دون تشفيرها. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`JWE`** (تشفير حمولات الويب المصادَق) | صيغة معيارية (`RFC 7516`) لتشفير حمولات البيانات تشفيرًا مصادَقًا لضمان سريتها وسلامتها أثناء النقل. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`HKDF`** (دالة اشتقاق المفاتيح المعتمدة على `HMAC`) | دالة اشتقاق مفاتيح قياسية (`RFC 5869`) تستخلص وتوسّع مفاتيح فرعية مستقلة ومفصولة النطاق من سرّ أولي مشترك. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`AAD`** (البيانات المرتبطة المصادَقة دون تشفير) | بيانات سياقية (مثل الترويسات أو رقم الحزمة) تُربط بوسم المصادقة في `AEAD` لمنع التلاعب بها رغم بقائها غير مشفَّرة. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`DEK`** (مفتاح تشفير البيانات) | مفتاح متماثل يُولَّد لتشفير سجلّ أو كائن بيانات محدد، ثم يُغلَّف نفسه بمفتاح رئيسي (`KEK`) في التشفير المغلَّف. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`KMS`** (نظام إدارة المفاتيح) | خدمة مركزية آمنة لتوليد المفاتيح الرئيسية وتدويرها وتغليف مفاتيح البيانات (`DEK`) وتدقيق استخدامها. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`SLH-DSA`** (التوقيع بالتجزئة عديم الحالة) | معيار توقيع رقمي مقاوم للكم (`NIST FIPS 205`) يعتمد حصريًا على أمن دوال التجزئة دون افتراضات شبكية. | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`FIPS`** (معايير معالجة المعلومات الفيدرالية) | مجموعة المعايير التشفيرية الصادرة عن `NIST` مثل `FIPS 203` (`ML-KEM`) و`FIPS 204` (`ML-DSA`) و`FIPS 205` (`SLH-DSA`). | [المستوى 9](level-09-networking-crypto-and-pqc/README.md) |
| **`TOCTOU`** (فجوة زمن الفحص مقابل زمن الاستخدام) | ثغرة سباق زمني تتغير فيها حالة مورد (ملف أو قفل أو رصيد) بين لحظة التحقق من صلاحيته ولحظة استخدامه الفعلي. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **`CFI`** (سلامة تدفّق التحكّم) | آلية تحصين تقيّد أهداف القفزات والنداءات غير المباشرة بمجموعة أهداف مشروعة وقت الترجمة لمنع اختطاف مسار التنفيذ. | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **`ROP`** (البرمجة الموجَّهة بالعودة) | تقنية استغلال تَسلسِل شذرات تعليمات موجودة أصلًا في الذاكرة تنتهي بـ `ret` لتنفيذ منطق خبيث دون حقن شيفرة جديدة. | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **`PIE`** (التنفيذ المستقل عن الموضع) | ترجمة الملف التنفيذي بشيفرة مستقلة عن العنوان الثابت لتمكين `ASLR` من تحميل شيفرة البرنامج في عناوين عشوائية. | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **`NX`** (منع تنفيذ الذاكرة القابلة للكتابة) | وسم عتادي لصفحات الذاكرة يمنع المعالج من تنفيذ التعليمات من مناطق البيانات كالمكدّس والكومة (`W^X`). | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **`RELRO`** (حماية جداول إعادة التموضع للقراءة فقط) | آلية تحصين في رابط `ELF` تجعل جدول `GOT` للقراءة فقط بعد التهيئة لمنع تعديل مؤشرات الدوال وقت التشغيل. | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **`BIND_NOW`** (الربط الفوري للرموز عند بدء التشغيل) | خيار ربط يحلّ جميع رموز المكتبات المشتركة فور تشغيل البرنامج لتمكين `Full RELRO` وإغلاق الكتابة على `GOT` بالكامل. | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **`SMT`** (محلّلات المنطق والنظريات القابلة للإشباع) | محرّكات استدلال آلي تتحقق رياضيًا من صحة القيود والنظريات المنطقية والحسابية وتُشغّل أدوات التحقق الصوري مثل `Kani` و`Verus`. | [المستوى 12](level-12-formal-verification-and-capstone/README.md) |
| **Fuzzing** | الاختبار العشوائي التلقائي بمدخلات مشوَّشة ومولَّدة آليًا لكشف الانهيارات وثغرات التحليل والذاكرة. | [المستوى 9](level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md) |
| **`ReBAC`** (التحكم بالوصول المبني على العلاقات) | نموذج تفويض يحدّد الصلاحيات عبر ثلاثيات العلاقات (`subject#relation@object`) واجتياز الرسم البياني المقيَّد بعمق وسقف عقد (مثل Google Zanzibar). | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`HIBP`** (فحص كلمات المرور المسرَّبة — *Have I Been Pwned*) | خدمة فحص كلمات المرور المسرَّبة (*Have I Been Pwned*) عبر نموذج إخفاء الهوية `k-Anonymity` بإرسال أول 5 محارف فقط من تجزئة `SHA-1` للتحقق محليًا دون كشف كلمة المرور. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`CICD-SEC`** (أمن خطوط التكامل والنشر المستمر) | تصنيف `OWASP` لأبرز عشر مخاطر أمنية في خطوط التكامل والنشر المستمر (`CI/CD`) مثل تسميم التبعيات وخطوط البناء وسرقة أسرار النشر. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`COP`** (البرمجة الموجّهة بالاستدعاء) | هجوم لإعادة استخدام الشيفرة (*Call-Oriented Programming*) عبر تسلسل استدعاءات دوال غير مباشرة بدل تعليمات العودة (`ROP`)، وتصدّه آليات `CFI`/`IBT`/`BTI`. | [المستوى 11](level-11-reverse-engineering-and-hardening/README.md) |
| **`SCIM`** (بروتوكول إدارة الهويات عبر النطاقات) | بروتوكول قياسي (*System for Cross-domain Identity Management*) لأتمتة إنشاء الحسابات وتعطيلها ومزامنة صلاحياتها بين موفّر الهوية وتطبيقات المؤسسة. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`NTLM`** (مصادقة التحدّي والاستجابة القديمة) | بروتوكول مصادقة قديم في بيئات Windows (*NT LAN Manager*) يعتمد على تحدٍّ واستجابة بتجزئة ضعيفة عرضة لهجمات الترحيل، ويُعطَّل لصالح `Kerberos`. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`Kerberos`** (بروتوكول المصادقة بالتذاكر) | بروتوكول مصادقة شبكي يعتمد على تذاكر مشفَّرة زمنية لإثبات الهوية داخل أدلّة المؤسسة دون إرسال كلمات المرور عبر الشبكة. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`gMSA`** (حسابات الخدمة المُدارة جماعيًا) | حسابات خدمة مُدارة جماعيًا (*Group Managed Service Accounts*) تتولى إدارة كلمات مرورها وتدويرها تلقائيًا داخل دليل المؤسسة لمنع الأسرار الثابتة. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`LDAPS`** (بروتوكول الوصول الخفيف للأدلة المشفّر) | بروتوكول الوصول الخفيف للأدلة (*LDAP*) مغلَّفًا داخل قناة `TLS` مشفّرة لحماية بيانات الاعتماد والاستعلامات من التنصّت والتعديل. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`LFI`** (تضمين الملفات المحلية) | ثغرة تضمين الملفات المحلية (*Local File Inclusion*) تسمح للمهاجم بقراءة ملفات حساسة من الخادم أو تنفيذها عبر مسار غير موثوق. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`RCE`** (تنفيذ الشيفرة عن بُعد) | ثغرة تنفيذ الشيفرة عن بُعد (*Remote Code Execution*) تُمكّن المهاجم من تشغيل أوامر أو شيفرة اختيارية على الخادم المستهدَف. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`CAA`** (سجل تفويض سلطة الشهادات) | سجل `DNS` (*Certification Authority Authorization* — `RFC 8659`) يحدّد سلطات الشهادات المصرَّح لها بإصدار شهادات `TLS` للنطاق لمنع الإصدار غير المصرَّح به. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`MCP`** (بروتوكول سياق النموذج) | بروتوكول قياسي (*Model Context Protocol*) يربط وكلاء النماذج اللغوية بخوادم الأدوات ومصادر البيانات، ويتطلب تثبيت بصمات `SHA-256` وقائمة بيضاء مغلقة. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`Pre-Hijacking`** (الاستيلاء الاستباقي على الحساب) | هجوم يسجّل فيه المهاجم حسابًا ببريد الضحية مسبقًا قبل أن تنشئ الضحية حسابها عبر مزوّد `OAuth`/`OIDC`، فيرث المهاجم الجلسة عند الدمج غير المتحقق منه. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **seccomp** (`seccomp-bpf`) | مرشّح نواة Linux يقيّد استدعاءات النظام المسموحة للعملية عبر قائمة بيضاء صارمة. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **Landlock** | آلية عزل داخل نواة Linux تقيّد المسارات والصلاحيات المتاحة للعملية على نظام الملفات دون صلاحيات الجذر. | [المستوى 10](level-10-os-nostd-and-ebpf/README.md) |
| **Kani** | أداة فحص نماذج محدود (`Bounded Model Checking`) من AWS تُثبت رياضيًا خلوّ دوال Rust من الذعر والفيضان على جميع المدخلات الممكنة. | [المستوى 12](level-12-formal-verification-and-capstone/README.md) |
| **`PHC`** (تنسيق سلسلة تجزئة كلمات المرور) | تنسيق نصي قياسي لتخزين تجزئات كلمات المرور (*Password Hashing Competition*) يضم الخوارزمية والإصدار والمعاملات والملح والتجزئة في سلسلة واحدة. | [المستوى 6](level-06-web-and-application-security/README.md) |
| **`IMDS`** (خدمة البيانات الوصفية للمثيل السحابي) | خدمة البيانات الوصفية للمثيل السحابي (*Instance Metadata Service*) على العنوان المحلي `169.254.169.254` التي تُعد هدفًا رئيسيًا لهجمات `SSRF`. | [المستوى 6](level-06-web-and-application-security/README.md) |

---

## 6. شبكات الحافة وبروتوكولات الإنترنت

| المصطلح الإنجليزي | المعنى العملي بالعربية | المستوى |
| --- | --- | --- |
| **`CIDR`** (التوجيه بين النطاقات بلا فئات) | تقسيم عناوين `IPv4`/`IPv6` بأقنعة بادئة متغيّرة الطول (`/0`..`/32` أو `/128`) بدل الفئات الثابتة. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`NDP`** (بروتوكول اكتشاف الجيران) | ربط عنوان `IPv6` بالعنوان الفيزيائي للقفزة التالية على الرابط المحلي فوق `ICMPv6` (`RFC 4861`). | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`PMTUD`** (اكتشاف وحدة النقل القصوى للمسار) | آلية اكتشاف أكبر حجم حزمة يمرّ عبر المسار كاملًا دون تقطيع عبر رسائل تجاوز الحجم. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`DHCP` / `SLAAC`** (التهيئة التلقائية للعناوين) | تخصيص عناوين الشبكة تلقائيًا عبر خادم عقود إيجار (`DHCP`/`DHCPv6`) أو ذاتيًا بلا حالة (`SLAAC`). | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`NAT` / `CGNAT`** (ترجمة العناوين) | مشاركة عنوان `IPv4` عام بين عدة أجهزة (`RFC 4787`) أو على مستوى المزوّد (`RFC 6598` بنطاق `100.64.0.0/10`). | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`IANA`** (هيئة تخصيص أرقام الإنترنت) | الهيئة المرجعية التي تخصّص نطاقات عناوين `IP` المحجوزة ومعرّفات البروتوكولات. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`BGP` / `BGP-4`** (بروتوكول البوابة الحدودية) | بروتوكول التوجيه العالمي بين الأنظمة المستقلة (`AS`) وفق `LocalPref` و`AS-PATH` و`MED` (`RFC 4271`). | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`RPKI` / `ROA` / `ROV`** (التحقق من أصل المسارات) | بنية مفتاح عام تشفيرية (`RPKI`) تصدر تفويضات أصل المسار (`ROA`) لرفض المسارات المختطفة (`ROV` وفق `RFC 6811`). | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`Anycast` / `ECMP`** (البث للأقرب وتعدد المسارات) | إعلان بادئة `IP` واحدة من عدة نقاط حضور لتوجيه كل مستخدم لأقرب عقدة مع موازنة المسارات متساوية الكلفة (`ECMP`). | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`DNSSEC`** (ملحقات أمان نظام أسماء النطاقات) | توقيع سجلات `DNS` تشفيريًا عبر سلسلة ثقة (`DS` و`DNSKEY` و`RRSIG` و`NSEC`/`NSEC3`) لمنع تزوير الإجابات (`RFC 4033`). | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`CDN`** (شبكة توصيل المحتوى) | شبكة خوادم حافة موزّعة جغرافيًا لتقليل زمن الاستجابة وتخفيف الحمل عن الأصل عبر سياسات التخزين المؤقت (`RFC 9111`). | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`QUIC`** (بروتوكول النقل السريع المشفّر فوق UDP) | بروتوكول نقل حديث فوق `UDP` يدمج `TLS 1.3` وتعدد التدفقات المستقلة وهجرة الاتصال بمعرّف ثابت (`RFC 9000`). | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`0-RTT`** (استئناف بصفر دورة ذهاب وإياب) | إرسال بيانات تطبيق مبكّرة مع أول حزمة استئناف في `TLS 1.3`/`QUIC`؛ يُقصَر على العمليات المتكافئة المحمية من إعادة التشغيل (`RFC 8470`). | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`HTTP/3`** (الإصدار الثالث من HTTP) | نقل إطارات `HTTP` فوق `QUIC` مع ضغط ترويسات `QPACK` لإزالة حجب رأس الطابور من طبقتَي التطبيق والنقل (`RFC 9114`). | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`Reverse Proxy`** (الوسيط العكسي) | بوابة حافة تنهي `TLS` وتجرّد ترويسات القفزة الواحدة وتضبط حدود `Forwarded`/`X-Forwarded-For` قبل تمرير الطلبات للخلفية. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`WireGuard`** (نفق الشبكة المشفّر الخفيف) | بروتوكول نفق حديث يعتمد مصافحة `Noise_IKpsk2` وتوجيه المفاتيح التشفيرية (`Cryptokey Routing`) وإسقاط الحزم غير المصادَقة بصمت. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`IPsec`** (أمان طبقة الإنترنت) | حزمة معايير لتشفير ومصادقة حزم `IP` عبر تبادل المفاتيح `IKEv2` وحمولة `ESP` مع اجتياز `NAT-T` على منفذ `UDP 4500` (`RFC 4303`). | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`MASQUE`** (تغليف UDP وIP فوق HTTP/3) | معيار لتمرير حركة `UDP` و`IP` داخل أنفاق مشفّرة فوق `HTTP/3 + QUIC` لعبور الشبكات المقيدة بسلاسة (`RFC 9298`). | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`WAF`** (جدار تطبيقات الويب) | طبقة دفاع بالعمق على الطبقة السابعة تطبّع المدخلات وتقيّم درجات الشذوذ لكشف `SQLi` و`XSS` واجتياز المسار دون إغناء عن أمان التطبيق. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`Zero Trust`** (معمارية الثقة الصفرية) | نموذج أمني يرفض الثقة الضمنية بالموقع الشبكي ويتحقق في كل طلب من الهوية التشفيرية وحالة الجهاز وأقل امتياز (`NIST SP 800-207`). | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`XML-RPC`** (استدعاء الإجراء البعيد النصي) | بروتوكول استدعاء بعيد تاريخي يغلّف الطلبات داخل `XML` فوق `HTTP`؛ يتطلب تعطيل `DTD` والكيانات كليًا لصدّ `XXE` و`Billion Laughs`. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`MQTT`** (بروتوكول النشر والاشتراك الخفيف) | بروتوكول نشر واشتراك هرمي للحافة وإنترنت الأشياء يدعم بدائل `+`/`#` وحماية `$SYS` ومستويات ضمان التسليم `QoS 0/1/2`. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`SigV4`** (توقيع الإصدار الرابع السحابي) | آلية توقيع طلبات `AWS` السحابية عبر اشتقاق متسلسل بـ `HMAC-SHA256` مقيّد بالتاريخ والمنطقة والخدمة والمقارنة ثابتة الزمن. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`Presigned URL`** (الرابط مسبق التوقيع) | رابط مؤقت موقّع بـ `SigV4` يمنح صلاحية محددة بعملية واحدة وكائن واحد ومدة قصيرة دون كشف مفاتيح الوصول الثابتة. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`Visibility Timeout`** (مهلة الظهور) | مدة إخفاء رسالة الطابور عن بقية العمال أثناء معالجتها، فتعود تلقائيًا لإعادة التسليم إذا تعطّل العامل قبل الإقرار. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`Dead-Letter Queue` / `DLQ`** (طابور الرسائل الميتة) | طابور عزل تُنقل إليه الرسائل السامة التي استنفدت الحد الأقصى للمحاولات لحماية بقية المعالجة وتمكين التحليل لاحقًا. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`Durable Workflow`** (سير العمل الدائم) | محرّك تنفيذ طويل الأمد يسجّل نواتج الخطوات لإعادة التشغيل الحتمية بعد الأعطال ويطبّق نمط `Saga` للتعويض العكسي عند الفشل. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`Multipart Upload`** (الرفع متعدد الأجزاء) | تقسيم الكائنات الكبيرة في `S3` إلى أجزاء مستقلة تُرفع بالتوازي وتُجمَّع نهائيًا مع التحقق من سلامة `SHA-256`. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`MSS`** (الحد الأقصى لحجم المقطع في `TCP`) | أكبر حمولة بيانات داخل مقطع `TCP` واحد دون ترويسات `IP`/`TCP`؛ يُضبط لتجنّب التجزئة داخل الأنفاق وتحت قيود `MTU`. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`ESP`** (حمولة الأمان المغلَّفة في `IPsec`) | بروتوكول ضمن `IPsec` يوفّر سرية وسلامة ومصادقة حمولة حزم `IP` عبر التشفير الموثّق ومكافحة الإعادة. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **NAT-T** (*NAT Traversal*) | آلية تغليف حزم `IPsec ESP` داخل `UDP 4500` لتجاوز ترجمة عناوين الشبكة (`NAT`). | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`ARP`** (بروتوكول تحليل العناوين) | بروتوكول في طبقة الربط يربط عنوان `IPv4` بعنوان الشبكة الفيزيائي (`MAC`) لاكتشاف الجيران داخل الشبكة المحلية. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`ICMP`** (بروتوكول رسائل التحكم في الإنترنت) | بروتوكول تشخيص وإبلاغ أخطاء في طبقة الشبكة يُستخدم لرسائل عدم الوصول واكتشاف وحدة النقل القصوى (`PMTUD`). | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`PMTU`** (أقصى وحدة نقل للمسار) | أكبر حجم حزمة يمكن عبوره عبر كامل المسار الشبكي بين الطرفين دون تجزئة، ويُكتشف تلقائيًا عبر `PMTUD`. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`GREASE`** (منع تحجّر البروتوكول) | آلية معيارية (`RFC 8701`) تحقن قيمًا محجوزة غير معرّفة في `TLS` و`QUIC` لضمان تجاهل الوسطاء والمحلّلات للقيم المستقبلية دون تعطل. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`1-RTT`** (مصافحة بدورة ذهاب وإياب واحدة) | وضع المصافحة القياسي في `TLS 1.3` و`QUIC` الذي يكتمل في رحلة ذهاب وإياب واحدة مع ضمان السرية الأمامية الكاملة ومقاومة الإعادة. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`SNI`** (مؤشّر اسم الخادم) | امتداد في رسالة `TLS ClientHello` يحدّد اسم النطاق المطلوب لاختيار الشهادة المناسبة على خادم يستضيف عدة نطاقات (ويُخفى عبر `ECH`). | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`SAN`** (الاسم البديل للموضوع في الشهادة) | حقل قياسي في شهادات `X.509` يسرد أسماء النطاقات وعناوين `IP` المصرَّح للشهادة بتمثيلها بدل الاعتماد على `CN` القديم. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`ALPN`** (تفاوض بروتوكول طبقة التطبيق) | امتداد `TLS` يتيح للعميل والخادم الاتفاق على البروتوكول الأعلى (`h2` أو `http/1.1` أو `h3`) أثناء المصافحة دون دورة إضافية. | [المستوى 20](level-20-network-edge-and-protocols/README.md) |
| **`CNAME`** (سجل الاسم المستعار في `DNS`) | سجل `DNS` (*Canonical Name*) يُحيل اسم نطاق فرعي إلى اسم نطاق آخر؛ تركه مشيرًا إلى مورد سحابي محذوف يفتح ثغرة الاستيلاء على النطاق الفرعي. | [المستوى 6](level-06-web-and-application-security/README.md) |

---

## 7. تصميم الأنظمة والحكم الهندسي وموثوقية المواقع

| المصطلح الإنجليزي | المعنى العملي بالعربية | المستوى |
| --- | --- | --- |
| **`RFC`** (طلب التعليقات المعماري) | وثيقة تصميم استشرافية تُطرح للمراجعة المفتوحة قبل البناء لمناقشة المشكلة والبدائل والمخاطر وخطة الهجرة والتراجع. | [تصميم الأنظمة 8](principal-judgment/08-principal-design-reviews-and-rfc-defense.md) |
| **`ADR`** (سجل القرار المعماري) | سجل موجز ودائم يوثّق قرارًا معماريًا مُتَّخذًا مع سياقه والبدائل المرفوضة وتبعاته وشروط إعادة النظر فيه. | [الحكم الهندسي 1](principal-judgment/01-adr-writing.md) |
| **Blameless Postmortem** (تحليل ما بعد الحادث بلا لوم) | مراجعة منهجية بعد الحوادث تبحث في الأسباب البنيوية ونقاط الضعف في الأنظمة والعمليات بدل إلقاء اللوم على الأفراد. | [الحكم الهندسي 4](principal-judgment/04-incident-postmortem.md) |
| **Correlated Failure** (الفشل المترابط) | تعطّل متزامن لعدة مكوّنات يُفترض أنها مستقلة بسبب اعتماد مخفي مشترك كالطاقة أو الشبكة أو نظام أسماء النطاقات أو شهادة موحّدة. | [تصميم الأنظمة 8](principal-judgment/08-principal-design-reviews-and-rfc-defense.md) |
| **`SLI`** (مؤشر مستوى الخدمة) | قياس كمّي مباشر لسلوك الخدمة من منظور المستخدم مثل نسبة الطلبات الناجحة أو زمن الاستجابة عند المئيني `p99`. | [تصميم الأنظمة 5](principal-judgment/05-slos-slis-and-error-budgets.md) |
| **`SLO`** (هدف مستوى الخدمة) | عتبة رقمية داخلية محدَّدة لمؤشر مستوى الخدمة خلال نافذة زمنية (مثل `99.9%` خلال 30 يومًا) توازن بين الموثوقية وسرعة الإطلاق. | [تصميم الأنظمة 5](principal-judgment/05-slos-slis-and-error-budgets.md) |
| **`SLA`** (اتفاقية مستوى الخدمة) | التزام تعاقدي خارجي مع العملاء يحدّد الحد الأدنى المضمون لتوافر الخدمة والعواقب أو التعويضات عند الإخلال به. | [تصميم الأنظمة 5](principal-judgment/05-slos-slis-and-error-budgets.md) |
| **Error Budget** (ميزانية الأخطاء) | القدر المسموح به من الفشل أو التعطّل ضمن هدف مستوى الخدمة (`1 - SLO`)، ويُوجّه قرار الموازنة بين إطلاق الميزات وتثبيت الموثوقية. | [تصميم الأنظمة 5](principal-judgment/05-slos-slis-and-error-budgets.md) |
| **Burn Rate** (معدل استهلاك ميزانية الأخطاء) | سرعة استنزاف ميزانية الأخطاء نسبةً إلى معدلها الطبيعي؛ يُراقَب عبر نوافذ متعددة لإطلاق تنبيهات مبكرة ودقيقة. | [تصميم الأنظمة 5](principal-judgment/05-slos-slis-and-error-budgets.md) |
| **`MTTR`** (متوسط زمن الاستعادة) | متوسط المدة الزمنية اللازمة لاكتشاف الحادث والتعافي منه وإعادة الخدمة إلى وضعها الطبيعي بعد التعطّل. | [الحكم الهندسي 4](principal-judgment/04-incident-postmortem.md) |
| **`MTBF`** (متوسط الزمن بين الأعطال) | متوسط المدة التشغيلية المتوقعة بين عطلين متتاليين في نظام قابل للإصلاح، ويُستخدم مع `MTTR` لحساب التوافر الكلي. | [تصميم الأنظمة 5](principal-judgment/05-slos-slis-and-error-budgets.md) |
| **`RTO`** (هدف زمن الاستعادة) | الحد الأقصى المقبول للوقت بين وقوع عطل جسيم واستئناف الخدمة عملها بعد التعافي من الكارثة. | [تصميم الأنظمة 8](principal-judgment/08-principal-design-reviews-and-rfc-defense.md) |
| **`RPO`** (هدف نقطة الاستعادة) | أقصى فترة زمنية لفقدان البيانات يمكن للعمل تحمّلها عند التعطّل، وتحدّد وتيرة النسخ الاحتياطي والنسخ المتماثل. | [تصميم الأنظمة 8](principal-judgment/08-principal-design-reviews-and-rfc-defense.md) |
| **Toil** (العمل التشغيلي المتكرر) | أعمال تشغيلية يدوية متكررة وقابلة للأتمتة تنمو خطيًا مع حجم الخدمة دون أن تضيف قيمة هندسية دائمة. | [الحكم الهندسي 4](principal-judgment/04-incident-postmortem.md) |
| **Tail Latency** (زمن الاستجابة الذنبي) | الجزء الأبطأ من توزيع أزمنة الاستجابة (مثل `p99` و`p999`)، والذي يتضخّم بشدة عند تفرّع الطلب عبر عدة خدمات موزَّعة. | [تصميم الأنظمة 5](principal-judgment/05-slos-slis-and-error-budgets.md) |
| **Hedged Requests** (الطلبات المُتحوَّطة) | إرسال نسخة ثانية من طلب قراءة متكافئ إلى خادم آخر بعد تأخير قصير واعتماد أول استجابة تصل لتقليص زمن الاستجابة الذنبي. | [تصميم الأنظمة 5](principal-judgment/05-slos-slis-and-error-budgets.md) |
| **`P2C`** (خوارزمية الخيارين العشوائيين) | استراتيجية موازنة أحمال تختار عقدتين عشوائيًا ثم توجّه الطلب إلى الأقل حملًا بينهما لتحقيق توزيع متوازن بتكلفة `O(1)`. | [تصميم الأنظمة 6](principal-judgment/06-load-balancing-and-traffic-management.md) |
| **Peak-EWMA** (المتوسط المرجّح أسيًا للذروة) | مقياس ذكي لحمل الخوادم يجمع بين المتوسط المرجّح أسيًا لزمن الاستجابة وعدد الطلبات الجارية لتفادي العقد المتباطئة بسرعة. | [تصميم الأنظمة 6](principal-judgment/06-load-balancing-and-traffic-management.md) |
| **Circuit Breaker** (قاطع الدائرة) | آلية حماية تُوقف إرسال الطلبات مؤقتًا نحو خدمة متعثرة عند تجاوز عتبة الفشل لمنع الانهيار المتسلسل وإتاحة التعافي. | [تصميم الأنظمة 6](principal-judgment/06-load-balancing-and-traffic-management.md) |
| **Load Shedding** (تخفيف الحمل) | رفض الطلبات الزائدة أو منخفضة الأولوية مبكرًا عند التشبّع لحماية استقرار النظام وضمان خدمة حركة المرور الحرجة. | [تصميم الأنظمة 6](principal-judgment/06-load-balancing-and-traffic-management.md) |
| **Singleflight** (توحيد الطلبات المتزامنة) | دمج الطلبات المتطابقة المتزامنة لنفس المفتاح في استعلام خلفي واحد ومشاركة نتيجته بين جميع المنتظرين. | [تصميم الأنظمة 6](principal-judgment/06-load-balancing-and-traffic-management.md) |
| **Cache Stampede** (تدافع الذاكرة المخبئية) | اندفاع متزامن لمئات الطلبات نحو قاعدة البيانات فور انتهاء صلاحية مفتاح ساخن في الذاكرة المخبئية، ويُكبح عبر `Singleflight`. | [تصميم الأنظمة 6](principal-judgment/06-load-balancing-and-traffic-management.md) |
| **Thundering Herd** (تزاحم القطيع) | استيقاظ أو إعادة محاولة عدد هائل من العملاء أو العمليات في اللحظة نفسها بعد عطل أو حدث مشترك، مما يُغرق الخادم مجددًا. | [تصميم الأنظمة 6](principal-judgment/06-load-balancing-and-traffic-management.md) |
| **Bulkhead** (العزل بالحواجز المانعة للتسرّب) | تقسيم الموارد ومجمّعات الاتصالات والخيوط إلى قطاعات معزولة بحيث لا يؤدي تشبّع مسار أو عميل واحد إلى إسقاط بقية الخدمة. | [تصميم الأنظمة 8](principal-judgment/08-principal-design-reviews-and-rfc-defense.md) |
| **Cell-Based** (المعمارية القائمة على الخلايا) | تقسيم النظام والعملاء إلى وحدات تشغيل مستقلة ومكتفية ذاتيًا (خلايا) لحصر نطاق الانفجار داخل خلية واحدة عند الأعطال. | [تصميم الأنظمة 8](principal-judgment/08-principal-design-reviews-and-rfc-defense.md) |
| **Little's Law** (قانون ليتل) | علاقة أساسية في نظرية الطوابير (`L = λ × W`) تربط متوسط التزامن داخل النظام بمعدل وصول الطلبات ومتوسط زمن بقائها. | [تصميم الأنظمة 7](principal-judgment/07-capacity-planning-and-cms-scale-architecture.md) |
| **`M/M/1`** (نموذج طابور الخادم الواحد) | نموذج رياضي لطابور بوصول عشوائي وخادم واحد يُبيّن أن زمن الانتظار ينفجر لاخطيًا كلما اقترب الاستغلال `ρ` من `100%`. | [تصميم الأنظمة 7](principal-judgment/07-capacity-planning-and-cms-scale-architecture.md) |
| **Capacity Planning** (تخطيط السعة) | التنبؤ المنهجي باحتياجات الموارد (المعالج والذاكرة والتخزين والشبكة) استنادًا إلى النمو والذروات وهامش الفشل قبل وقوع الاختناق. | [تصميم الأنظمة 7](principal-judgment/07-capacity-planning-and-cms-scale-architecture.md) |
| **Headroom** (هامش الأمان الاستيعابي) | الفارق المتعمد بين الحمل التشغيلي المعتاد والحد الأقصى للسعة لاستيعاب الذروات المفاجئة وفقدان عقد أو مناطق توافر بأمان. | [تصميم الأنظمة 7](principal-judgment/07-capacity-planning-and-cms-scale-architecture.md) |
| **Overprovisioning** (التخصيص الاستباقي الفائض للسعة) | حجز موارد تفوق متوسط الحمل اليومي عمدًا للحفاظ على استقرار زمن الاستجابة أثناء الذروات الحادة أو عند تعذّر التوسّع الفوري. | [تصميم الأنظمة 7](principal-judgment/07-capacity-planning-and-cms-scale-architecture.md) |
| **Canary** (الإطلاق الكناري التدريجي) | توجيه نسبة صغيرة من حركة الإنتاج إلى الإصدار الجديد ومراقبة مؤشراته قبل تعميمه تدريجيًا على كامل الأسطول. | [تصميم الأنظمة 8](principal-judgment/08-principal-design-reviews-and-rfc-defense.md) |
| **Blue-Green** (النشر الأزرق-الأخضر) | تشغيل بيئتي إنتاج متماثلتين بالتوازي وتحويل حركة المرور دفعة واحدة من البيئة القديمة إلى الجديدة مع إمكانية التراجع الفوري. | [تصميم الأنظمة 8](principal-judgment/08-principal-design-reviews-and-rfc-defense.md) |
| **Dark Launch** (الإطلاق الصامت الخفي) | تشغيل ميزة أو خدمة جديدة خلف الكواليس على حركة مرور حقيقية أو منسوخة دون إظهار نتائجها للمستخدم للتحقق من سلوكها تحت الحمل. | [تصميم الأنظمة 8](principal-judgment/08-principal-design-reviews-and-rfc-defense.md) |
| **DBA** (*Database Administrator*) | مدير قواعد البيانات المسؤول عن التخطيط للسعة والنسخ الاحتياطي والترحيلات الآمنة. | [الحكم الهندسي](principal-judgment/README.md) |
| **`PR`** (طلب الدمج / المراجعة) | آلية اقتراح ومراجعة تغييرات الشيفرة (`Pull Request`) قبل دمجها في الفرع الرئيسي عبر اختبارات تلقائية ومراجعة الأقران. | [المستوى 3](level-03-tooling-errors-testing-macros/README.md) |
| **`CI`** (التكامل المستمر) | تشغيل آلي لبوابات البناء والتنسيق (`rustfmt`) والتدقيق (`clippy`) والاختبارات عند كل تغيير لمنع تسلّل التراجعات إلى الفرع الرئيسي. | [المستوى 3](level-03-tooling-errors-testing-macros/README.md) |

---

## التنقّل

- **الصفحة الرئيسية للمرجع:** [دليل المستودع الرئيسي](README.md)
- **تمارين الحكم الهندسي:** [مختبر حكم Principal (`principal-judgment/`)](principal-judgment/README.md)
- **مشروع الجسر التطبيقي:** [مشروع `mini-cms` بعد المستويين 5 و 6](capstones/mini-cms/README.md)
