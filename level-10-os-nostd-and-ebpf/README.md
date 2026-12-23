# المستوى 10: أنظمة التشغيل، `no_std`، و `eBPF` (كورس مستقل بذاته)

**يدرّبك هذا الكورس المستقل على البرمجة القريبة من العتاد ونواة Linux بلغة Rust: البرمجة بدون مكتبة قياسية (`#![no_std]` و `core`/`alloc`)، سجلات العتاد (`MMIO` و `read_volatile`/`write_volatile` و `DMA Fences`)، مشغّلات العتاد المحمولة (`embedded-hal`)، استدعاءات النظام والعزل الأمني (`OwnedFd` و `seccomp-bpf` و `Landlock`)، ومراقبة النواة وتصفية الحزم بـ `eBPF`/`XDP` عبر `aya`.**

> **كورس مستقل بذاته:** يمكنك الالتحاق مباشرةً بهذا المستوى كدورة مستقلة في برمجة الأنظمة المدمجة (`#![no_std]`)، عزل عمليات Linux، ومرشّحات الشبكة والنواة بـ `eBPF`/`XDP`.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- بناء مكتبات `#![no_std]` نقية بلا تخصيص `Heap` وبصفر تبعيات خارجية باستخدام `core` ومخازن المكدس ثابتة السعة (`FixedBuf<N>`)، وفهم دور `#[panic_handler]` و `alloc`.
- التعامل السليم مع سجلات العتاد المربوطة بالذاكرة (`MMIO`) عبر `read_volatile`/`write_volatile` وحواجز `DMA` والأقسام الحرجة للمقاطعات دون حذف تحسينات المترجم.
- كتابة مشغّلات أجهزة محمولة عبر سمات `embedded-hal` (`OutputPin`/`SpiDevice`) قابلة للاختبار الكامل على المضيف باستخدام `Mock` دون عتاد فعلي.
- فرض سلامة الإدخال/الإخراج (`OwnedFd`/`BorrowedFd`) وتقييد سطح هجوم العملية عبر `seccomp-bpf` و `Landlock` و `cap-std`.
- تصميم مرشّحات `eBPF`/`XDP` بلغة Rust (`aya`) لفحص حزم الشبكة (`802.1Q`/`QinQ` و `IPv4`/`IPv6`) مع احترام قيود مدقّق النواة (`eBPF Verifier`) في التحقق الصريح من حدود الحزمة.

---

## الدخول المستقل والمتطلبات المسبقة

- **لمن هذا الكورس؟** لمهندسي الأنظمة المدمجة ونواة Linux ومهندسي أمن الشبكة والبنية التحتية الذين يريدون كتابة شيفرة `#![no_std]` ومشغّلات عتاد ومرشّحات عزل و `eBPF`.
- **المتطلبات المسبقة:** إتقان أساسيات Rust، الشرائح، ومفاهيم `unsafe` و `volatile` (مراجعة اختيارية: [المستوى 7: unsafe و FFI و Miri](../level-07-unsafe-ffi-and-miri/README.md)).
- **كيف تدرسه مستقلًا؟** ادرس الدروس الـ 5 بالترتيب، ثم طبّق تمارين `ex-10-nostd-mmio`، وتحقق من بناء `#![no_std]` الصافي ومن `Miri` على `level-10-nostd`.

---

## المنهج المرتّب (5 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 10.1 | [البرمجة بدون مكتبة قياسية (`#![no_std]` و `alloc`)](./01-no-std-and-alloc.md) | الفصل بين `core` و `alloc` و `std`، `#[panic_handler]`، وبناء مخازن ثابتة السعة `FixedBuf<N>` على المكدس. |
| 10.2 | [العتاد، `MMIO`، والمقاطعات](./02-mmio-volatile-and-interrupts.md) | `read_volatile`/`write_volatile`، تماسك `DMA` (`D-Cache Clean`/`Invalidate` وحواجز العتاد `dsb`/`dmb`)، وتأمين الأقسام الحرجة للمقاطعات. |
| 10.2ب | [طبقة تجريد العتاد المحمولة (`embedded-hal`)](./02b-embedded-hal-drivers.md) | فصل منطق المشغّل عن الشريحة عبر `OutputPin`/`SpiDevice` واختباره حتميًا بـ `Mock`. |
| 10.3 | [استدعاءات النظام والعزل الأمني](./03-syscalls-and-sandboxing.md) | استدعاءات النظام المباشرة، سلامة الواصفات (`OwnedFd`)، وعزل العمليات بـ `seccomp-bpf` و `Landlock` و `cap-std`. |
| 10.4 | [تقنية `eBPF` ومراقبة النواة والشبكة بلغة Rust (`aya`)](./04-ebpf-kernel-observability-aya.md) | تصفية الحزم في `XDP`/`TC`، تتبع استدعاءات النظام، واجتياز قيود مدقّق `eBPF` في فحص حدود المؤشرات. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزمة المرجعية القابلة للتشغيل (`examples`)

- مكتبة `#![no_std]` صفرية التبعيات (`FixedBuf`، `VolatileReg`، `hal`، `sandbox`، `SecureFrame`، ومرشّح `xdp` لـ `802.1Q`/`QinQ`/`IPv4`/`IPv6`): [`../examples/level-10-nostd/`](../examples/level-10-nostd/)

```bash
cargo check --locked --manifest-path examples/Cargo.toml -p level-10-nostd
cargo test --manifest-path examples/Cargo.toml -p level-10-nostd
```

### التحقق من خلوّ شيفرة `no_std` من `UB` عبر `Miri` (يتطلب `nightly` + `miri`)

```bash
cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p level-10-nostd
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" \
  cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p level-10-nostd
```

### مختبر البداية العملي (`exercises` — 11 تمرينًا فاشلًا عمدًا)

- الحزمة: [`../exercises/ex-10-nostd-mmio/`](../exercises/ex-10-nostd-mmio/) (بناء `#![no_std]` نقي بصفر تبعيات خارجية عبر 5 وحدات مرتّبة وفق الدروس):
  - [`fixed_buf`](../exercises/ex-10-nostd-mmio/src/fixed_buf.rs): `FixedBuf<N>` مع `core::fmt::Write` وحماية الفيضان بلا Heap (`#[forbid(unsafe_code)]`).
  - [`mmio`](../exercises/ex-10-nostd-mmio/src/mmio.rs): `VolatileReg<u32>` (`set_bits`، `clear_bits`، `wait_ready`) — الوحدة الوحيدة المسموح لها بـ `unsafe`.
  - [`hal`](../exercises/ex-10-nostd-mmio/src/hal.rs): `OutputPin`، `SpiDevice`، `TempSensor`، و `pulse_reset` (`#[forbid(unsafe_code)]`).
  - [`sandbox`](../exercises/ex-10-nostd-mmio/src/sandbox.rs): `eval_seccomp_filter` و `validate_landlock_rel_path` (`#[forbid(unsafe_code)]`).
  - [`xdp`](../exercises/ex-10-nostd-mmio/src/xdp.rs): `xdp_filter_packet` لـ `802.1Q`/`QinQ` و `IPv4`/`IPv6` بسياسة Fail-Closed (`#[forbid(unsafe_code)]`).

```bash
cargo check --locked --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio
cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** وسّع [`../examples/level-10-nostd/`](../examples/level-10-nostd/) بمشغّل سجل عتادي أو مرشّح حزم `#![no_std]` ثابت السعة (`FixedBuf` + `VolatileReg` أو قاعدة تصفية `XDP`/`seccomp`) بلا أي تخصيص `Heap` أو تبعيات خارجية.
- **أمر معيار الإنجاز:**

```bash
cargo check --locked --manifest-path examples/Cargo.toml -p level-10-nostd \
  && cargo test --manifest-path examples/Cargo.toml -p level-10-nostd \
  && cargo clippy --manifest-path examples/Cargo.toml -p level-10-nostd --all-targets -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] ينجح بناء `#![no_std]` الصافي (`cargo check`) وتجتاز جميع اختبارات `ex-10-nostd-mmio`.
- [ ] تجتاز حزمة `level-10-nostd` فحص `Miri` بنمطي `Stacked Borrows` و `Tree Borrows + Strict Provenance`.
- [ ] تفسّر لماذا لا تكفي القراءة العادية مع `MMIO` ولماذا لا يغني `volatile` وحده عن الذرّيات بين النوى.
- [ ] تكتب فحوصات حدود صريحة لحزم `XDP` وسياسات `seccomp-bpf`/`Landlock` ترفض الافتراضي غير المصرَّح به (`Default-Deny`).

---

## التنقّل

- **المستوى السابق:** [المستوى 9: الشبكات عالية الموثوقية، التشفير، والأمن ما بعد الكمّي](../level-09-networking-crypto-and-pqc/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 11: الهندسة العكسية، التحصين العتادي، داخليات Linux، وسلسلة التوريد](../level-11-reverse-engineering-and-hardening/README.md)
