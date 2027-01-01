# المستوى 10: أنظمة التشغيل، `no_std`، و `eBPF` (كورس مستقل بذاته)

**يدرّبك هذا الكورس المستقل على البرمجة القريبة من العتاد ونواة Linux بلغة Rust:** البرمجة بدون مكتبة قياسية (`#![no_std]` و `core`/`alloc`)، وسجلات العتاد (`MMIO` و `read_volatile`/`write_volatile` وحواجز الوصول المباشر للذاكرة `DMA Fences`)، ومشغّلات العتاد المحمولة (`embedded-hal`).

كما يغطّي استدعاءات النظام والعزل الأمني (`OwnedFd` ومرشّح `seccomp-bpf` وآلية تقييد نظام الملفات `Landlock`)، ومراقبة النواة وتصفية الحزم ببرامج النواة `eBPF` ومسار البيانات السريع `XDP` عبر `aya`.

> **كورس مستقل بذاته:** يمكنك الالتحاق مباشرةً بهذا المستوى كدورة مستقلة في برمجة الأنظمة المدمجة (`#![no_std]`)، عزل عمليات Linux، ومرشّحات الشبكة والنواة بـ `eBPF`/`XDP`.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- بناء مكتبات `#![no_std]` نقية بلا تخصيص `Heap` وبصفر تبعيات خارجية باستخدام `core` ومخازن المكدس ثابتة السعة (`StackLog<N>`)، وفهم دور `#[panic_handler]` و `alloc`.
- التعامل السليم مع سجلات العتاد المربوطة بالذاكرة (`MMIO`) عبر `read_volatile`/`write_volatile` وحواجز `DMA` والأقسام الحرجة للمقاطعات دون حذف تحسينات المترجم.
- كتابة مشغّلات أجهزة محمولة عبر سمات `embedded-hal` (`OutputPin`/`SpiDevice`) قابلة للاختبار الكامل على المضيف باستخدام `Mock` دون عتاد فعلي.
- فرض سلامة الإدخال/الإخراج (`OwnedFd`/`BorrowedFd`) وتقييد سطح هجوم العملية عبر `seccomp-bpf` و `Landlock` و `cap-std`.
- تصميم مرشّحات `eBPF`/`XDP` بلغة Rust (`aya`) لفحص حزم الشبكة (`802.1Q`/`QinQ` و `IPv4`/`IPv6`) مع احترام قيود مدقّق النواة (`eBPF Verifier`) في التحقق الصريح من حدود الحزمة.

---

## الدخول المستقل والمتطلبات المسبقة

- **لمن هذا الكورس؟** لمهندسي الأنظمة المدمجة ونواة Linux ومهندسي أمن الشبكة والبنية التحتية الذين يريدون كتابة شيفرة `#![no_std]` ومشغّلات عتاد ومرشّحات عزل و `eBPF`.
- **المتطلبات المسبقة:** إتقان أساسيات Rust، الشرائح، ومفاهيم `unsafe` و `volatile` (مراجعة اختيارية: [المستوى 7: `unsafe` وواجهة الدوال الأجنبية `FFI` ومفسّر `Miri`](../level-07-unsafe-ffi-and-miri/README.md)).
- **كيف تدرسه مستقلًا؟** ادرس الدروس الخمسة (5 دروس) بالترتيب، ثم طبّق تمارين `ex-10-nostd-mmio`، وتحقق من بناء `#![no_std]` الصافي ومن `Miri` على `level-10-nostd`.

---

## المنهج المرتّب (5 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 10.1 | [البرمجة بدون مكتبة قياسية (`#![no_std]` و `alloc`)](./01-no-std-and-alloc.md) | يبدأ ببرنامج تنسيق نص بلا `Heap`، ثم يفصل `core`/`alloc`/`std` و`StackLog<N>` وتشغيل ثنائي مجرد على محاكي `QEMU` و`heapless`، مع ملحق تحصين للإقلاع (`memory.x`) ومخصّص `BumpAlloc` و`SecureFrame`. |
| 10.2 | [العتاد، `MMIO`، والمقاطعات](./02-mmio-volatile-and-interrupts.md) | يبدأ ببرنامج قراءة وكتابة عتادية لسجل `UART`، ثم يشرح `HwReg<T>` وحزمة وصول المحيطيات `PAC` (`svd2rust`) والأقسام الحرجة وطابور `SPSC`، مع ملحق تحصين لـ `MmioReg`/`HwCell<T, M>` وتماسك `DMA`. |
| 10.2ب | [طبقة تجريد العتاد المحمولة (`embedded-hal`)](./02b-embedded-hal-drivers.md) | يبدأ بمشغّل دبوس محمول، ثم يشرح الطبقات الأربع و`PressureGauge` بـ `Mock` و`SpiDevice`/`I2c`/`DelayNs` (بحلقة تجزئة آمنة)، مع ملحق تحصين لـ `ErrorType` وتعافي الناقل ثنائي السلك (`I2C`) و`embassy` و`embedded-hal-mock`. |
| 10.3 | [استدعاءات النظام (`Syscalls`) وعزل العمليات (`Sandboxing`)](./03-syscalls-and-sandboxing.md) | يبدأ بقائمة بيضاء `Default-Deny`، ثم يبني `OwnedFd` و`seccomp-bpf` و`Landlock`/`openat2` وفصل الامتيازات، مع ملحق تحصين لعبور `MSR_LSTAR`/`KPTI` وسباقات زمن الفحص والاستخدام `TOCTOU`. |
| 10.4 | [تقنية `eBPF` ومراقبة النواة والشبكة بلغة Rust (`aya`)](./04-ebpf-kernel-observability-aya.md) | يبدأ بقراءة حزمة بلا `panic!`، ثم يشرح مدقّق النواة وبرنامج `XDP` موحّد يمرّر `ARP`/`IPv6`/`ICMP` بأمان وبناء `bpf-linker` واختبار `veth`/`ip netns`، مع ملحق تحصين لمعايير RFC و`IPv6`. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزمة المرجعية القابلة للتشغيل (`examples` — للمقارنة بعد الحل فقط)

> **تنبيه منهجي:** الحزمة التالية **مرجع مقارنة بعد الحل، لا بديلًا عن التنفيذ**؛ ابدأ دائمًا بتنفيذ مختبر البداية `ex-10-nostd-mmio` وتدريبات `drills/` ومشروع المرحلة `milestone.rs` بنفسك قبل مراجعتها.

- مكتبة `#![no_std]` بصفر تبعيات خارجية (تعتمد داخليًا على حزمة مساحة العمل `stack-buf-primitives` فقط؛ وتضم `FixedBuf` في `fixed_buf`، `VolatileReg` في `mmio`، `hal`، `sandbox`، `SecureFrame` في `frame`، ومرشّح `xdp` لـ `802.1Q`/`QinQ`/`IPv4`/`IPv6` — مرجع مقارنة): [`../examples/level-10-nostd/`](../examples/level-10-nostd/)

```bash
cargo check --locked --manifest-path examples/Cargo.toml -p level-10-nostd
cargo test --manifest-path examples/Cargo.toml -p level-10-nostd
```

### التحقق من خلوّ شيفرة `no_std` من السلوك غير المعرّف (`UB`) عبر `Miri` (يتطلب `nightly` + `miri`)

تُشغّل الأوامر التالية مفسّر `Miri` على الحزمة المرجعية `level-10-nostd` للتحقّق من سلامة مؤشّرات الوصول العتادي الصريح (`volatile`) في `VolatileReg` وأصل المؤشّر (`Strict Provenance`) تحت نموذجَي `Stacked Borrows` و `Tree Borrows`:

```bash
cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p level-10-nostd
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" \
  cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p level-10-nostd
```

### مختبر البداية العملي ومشروع المرحلة (`exercises` — 23 اختبارًا فاشلًا عمدًا)

- الحزمة: [`../exercises/ex-10-nostd-mmio/`](../exercises/ex-10-nostd-mmio/) وتضم **23 اختبارًا فاشلًا عمدًا** (**11 اختبار وحدة** و**12 اختبار تكامل**: 6 في `tests/xdp_tests.rs` و4 في `tests/hal_tests.rs` و1 `drills_compile_and_pass` و1 في `tests/allocation_budgets.rs`) في بناء `#![no_std]` نقي بصفر تبعيات خارجية وقت التشغيل (`[dependencies]` فارغ، مع `ex-guard-kit` و`rl-test-utils` في `[dev-dependencies]`):
  - **مواصفة توافق موحّدة عبر `rl-test-utils`:** تشترك الحزمة المرجعية `level-10-nostd` وتمرين البداية `ex-10-nostd-mmio` في حزمة اختبارات التوافق المعيارية نفسها لطبقة تجريد العتاد (`HAL`) وعزل `Seccomp`/`Landlock` داخل `examples/rl-test-utils/src/level10_conformance.rs` تحت `#![no_std]` و`#![forbid(unsafe_code)]`، بحيث تتحقق اختبارات التمرين من الشروط نفسها تمامًا دون تكرار ملفات متضاربة.
  - **17 تمرينًا أساسيًا** عبر 5 وحدات: [`fixed_buf`](../exercises/ex-10-nostd-mmio/src/fixed_buf.rs)، [`mmio`](../exercises/ex-10-nostd-mmio/src/mmio.rs) (الوحدة الوحيدة المسموح لها بـ `unsafe`)، [`hal`](../exercises/ex-10-nostd-mmio/src/hal.rs)، [`sandbox`](../exercises/ex-10-nostd-mmio/src/sandbox.rs)، و [`xdp`](../exercises/ex-10-nostd-mmio/src/xdp.rs).
  - **4 اختبارات لمشروع المرحلة غير المحلول** في [`exercises/ex-10-nostd-mmio/src/milestone.rs`](../exercises/ex-10-nostd-mmio/src/milestone.rs) (`TelemetryGate`).
  - **5 تدريبات تشخيص أخطاء المترجم** في [`exercises/ex-10-nostd-mmio/drills/`](../exercises/ex-10-nostd-mmio/drills/) (يختبرها `drills_compile_and_pass`).
  - **18 اختبار توثيق `compile_fail`** تتحقّق وقت الترجمة من إغلاق `Typestate` والسمات المختومة ومنع تزوير الحالات.

```bash
cargo check --locked --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio
cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** نفّذ بوابة استيعاب الحزم وتفويض المسارات غير المحلولة في [`exercises/ex-10-nostd-mmio/src/milestone.rs`](../exercises/ex-10-nostd-mmio/src/milestone.rs) (`TelemetryGate` بآلة حالة مختومة `Unrestricted -> Confined` + `FixedStr` + `seccomp` + `LandlockRelPath` + `XDP` تحت `#![no_std]` و`#[forbid(unsafe_code)]`).
- **التمارين والتشخيص والمقارنة:** أكمل التمارين السبعة عشر (17 تمرينًا)، وأصلح **5 ملفات تشخيص أخطاء المترجم** في `exercises/ex-10-nostd-mmio/drills/` — ثم قارن حلّك بالمرجع [`../examples/level-10-nostd/`](../examples/level-10-nostd/).
- **أمر معيار الإنجاز (يفشل على المستودع النظيف حتى تُكمل الحل بالكامل):**

```bash
cargo check --locked --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio \
  && cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio \
  && cargo clippy --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio --all-targets -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] ينجح بناء `#![no_std]` الصافي (`cargo check`) وتجتاز جميع الاختبارات (23 اختبارًا: التمارين 17 + اختبارات `milestone.rs` الأربعة + `drills_compile_and_pass` + اختبار `allocation_budgets`) مع اختبارات التوثيق الثمانية عشر (18 اختبار `compile_fail`) في `ex-10-nostd-mmio`.
- [ ] تصلح جميع ملفات تشخيص أخطاء المترجم الخمسة (5 ملفات) في `exercises/ex-10-nostd-mmio/drills/` (`#![no_std]`، سمات Rust 2024، `unsafe_op_in_unsafe_fn`، Typestate، و`E0515`).
- [ ] تجتاز الحزمة المرجعية `level-10-nostd` فحص `Miri` بنمطي `Stacked Borrows` و `Tree Borrows + Strict Provenance`.
- [ ] تفسّر لماذا لا تكفي القراءة العادية مع `MMIO` ولماذا لا يغني `volatile` وحده عن الذرّيات بين النوى.
- [ ] تكتب فحوصات حدود صريحة لحزم `XDP` وسياسات `seccomp-bpf`/`Landlock` ترفض الافتراضي غير المصرَّح به (`Default-Deny`).

---

## التنقّل

- **المستوى السابق:** [المستوى 9: الشبكات عالية الموثوقية، التشفير، والأمن ما بعد الكمّي](../level-09-networking-crypto-and-pqc/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 11: الهندسة العكسية، التحصين العتادي، داخليات Linux، وسلسلة التوريد](../level-11-reverse-engineering-and-hardening/README.md)
