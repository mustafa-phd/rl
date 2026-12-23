# المستوى 12: التحقق الصوري، البرهان الرياضي، ومشروع التخرج المعماري (كورس مستقل بذاته)

**يرفعك هذا الكورس المستقل من الاختبارات التقليدية إلى البرهان الرياضي الصوري للأنظمة الحرجة بلغة Rust: الاختبار الخصائصي (`proptest`)، فحص النماذج المحدود (`Kani`)، التحقق الاستنتاجي بالعقود الصورية (`Verus` / `Creusot` / `Prusti`)، هندسة الثوابت الموجَّهة بالبرهان (`Proof-Oriented Invariant Design`)، ومشروع التخرج المعماري الجامع.**

> **كورس مستقل بذاته:** يمكنك دخول هذا المستوى مباشرةً كدورة متخصصة في التحقق الصوري والضمان العالي (`High-Assurance Rust`)، أو اتخاذه تتويجًا معماريًا يجمع كفاءات المستويات الاثني عشر في نظام واحد مبرهَن.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- صياغة خصائص جبرية قابلة للاختبار (`Roundtrip`، `Idempotence`، `Oracle`، حفظ الثوابت) مع استراتيجيات توليد وتقليص تلقائي (`Shrinking`) عبر `proptest`.
- كتابة حزم برهان `#[kani::proof]` باستخدام `kani::any()` و `kani::assume` و `#[kani::unwind]` لإثبات انعدام الفيضان والـ `panic!` وأخطاء الفهرسة على جميع المدخلات ضمن الحد.
- التعبير عن المواصفات والعقود الاستنتاجية (`requires`/`ensures`/`invariant`/`decreases` وكود `Ghost`/`spec fn`) عبر **Verus** و **Creusot** (و **Prusti**) للبرهان غير المحدود على جميع القيم.
- فصل النواة المنطقية النقية القابلة للبرهان عن طبقة الإدخال/الإخراج (`Functional Core / Imperative Shell`) وتطبيق **هرم الثقة (`Assurance Pyramid`)** من الأنواع حتى البرهان الاستنتاجي.
- دمج التحليل الصفري النسخ، الطابور الحلقي المحروس بالثوابت (`RingQueue`)، طبقة الخدمة، والاختبار العشوائي والبرهان الصوري في مشروع تخرج إنتاجي متكامل.

---

## الدخول المستقل والمتطلبات المسبقة

- **لمن هذا الكورس؟** لمهندسي الأنظمة الحرجة، مهندسي أمن البروتوكولات، ومطوّري Rust المتقدمين الراغبين في إتقان البرهان الصوري وتصميم الأنظمة عالية الموثوقية.
- **المتطلبات المسبقة:** إتقان نظام أنواع Rust (`Typestate`/`Newtype`) والاختبارات وأساسيات التزامن والبروتوكولات الثنائية (مراجعة اختيارية: [المستوى 2](../level-02-domain-and-abstractions/README.md) و [المستوى 9](../level-09-networking-crypto-and-pqc/README.md)).
- **كيف تدرسه مستقلًا؟** ادرس الدروس 12.1–12.4 لتصعد هرم الثقة تدريجيًا (`proptest` → `Kani` → `Verus`/`Creusot` → تصميم الثوابت)، ثم طبّق `ex-12-invariants` وأكمل مشروع التخرج في الدرس 12.5 و `level-12-verification`.

---

## المنهج المرتّب (5 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 12.1 | [الاختبار الخصائصي (`proptest`)](./01-property-based-testing-proptest.md) | كتابة استراتيجيات التوليد و `Shrinking` وخصائص `Roundtrip` و `Idempotence` و `Oracle`. |
| 12.2 | [فحص النماذج المحدود بـ `Kani`](./02-bounded-model-checking-kani.md) | `#[kani::proof]`، `kani::any()`، `kani::assume`/`assert!`، وضبط `#[kani::unwind]` لإثبات خلوّ النواة من `panic!`. |
| 12.3 | [التحقق الاستنتاجي والعقود الصورية (`Verus` / `Creusot` / `Prusti`)](./03-deductive-verification-verus-creusot-prusti.md) | عقود `requires`/`ensures`/`invariant`/`decreases`، كود `Ghost`/`spec fn`، ومقارنة أدوات البرهان الاستنتاجي. |
| 12.4 | [تصميم الثوابت الموجَّه بالبرهان](./04-proof-oriented-invariant-design.md) | عزل النواة النقية القابلة للبرهان، الثوابت المحروسة بالنوع، وتطبيق هرم الثقة (`Assurance Pyramid`). |
| 12.5 | [مشروع التخرج المعماري (`Principal Systems & Security Capstone`)](./05-capstone-principal-systems-architecture.md) | توحيد المستويات الـ 12 في نواة بروتوكول وطابور حلقي (`RingQueue`) وخدمة عالية الموثوقية مبرهَنة صوريًا. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزمة المرجعية القابلة للتشغيل (`examples`)

- نظام التحقق والتخرج رباعي الوحدات (`protocol`، `queue` (`RingQueue`)، `service`، `fuzz`) مع حزم برهان `Kani` وملفات `Verus` (`formal/verus_ring_buffer.rs`) و `Creusot` (`formal/creusot_bounded_counter.rs`): [`../examples/level-12-verification/`](../examples/level-12-verification/)

```bash
cargo test --locked --manifest-path examples/Cargo.toml -p level-12-verification
cargo run --locked --manifest-path examples/Cargo.toml -p level-12-verification --example capstone_system
```

### سكربت التحقق الصوري الموحّد (`proptest` + `Kani` + `Verus` + `Creusot`)

- يشغّل السكربت [`examples/level-12-verification/verify_formal.sh`](../examples/level-12-verification/verify_formal.sh) اختبارات Rust و `proptest` و `capstone_system` دائمًا، ثم يكتشف `Kani` و `Verus` و `Creusot` تلقائيًا (ويتجاوز غير المثبّت منها بأمان ما لم يُمرَّر `--strict`):

```bash
./examples/level-12-verification/verify_formal.sh
# مع فرض تثبيت ونجاح جميع أدوات البرهان (Kani / Verus / Creusot):
./examples/level-12-verification/verify_formal.sh --strict
# أو تشغيل أداة برهان محددة:
./examples/level-12-verification/verify_formal.sh --only kani --strict
./examples/level-12-verification/verify_formal.sh --only verus --strict
./examples/level-12-verification/verify_formal.sh --only creusot --strict
```

### مختبر البداية العملي (`exercises` — 12 تمرينًا فاشلًا عمدًا)

- الحزمة: [`../exercises/ex-12-invariants/`](../exercises/ex-12-invariants/) (`rle_encode`/`rle_decode`، `normalize_spaces`، `safe_midpoint`، `clamp_u32`، `binary_search_sorted`، `BoundedIndex<N>`، `PositiveBalance`، `ValidRange`، `SealedTx<S>`، و `RingQueue`/`parse_frame_header`).

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants
```

---

## مشروع التخرج وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Capstone Deliverable):** وسّع [`../examples/level-12-verification/`](../examples/level-12-verification/) بخاصية `proptest` جديدة وحزمة برهان `#[kani::proof]` (وعقد `Verus`/`Creusot` عند تثبيتهما) تثبت انعدام الفيضان والـ `panic!` وحفظ ثوابت السعة والطول على نواة `RingQueue`/البروتوكول.
- **أمر معيار الإنجاز:**

```bash
./examples/level-12-verification/verify_formal.sh \
  && cargo clippy --manifest-path examples/Cargo.toml -p level-12-verification --all-targets -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع اختبارات `ex-12-invariants` و `level-12-verification` ومثال `capstone_system`.
- [ ] تكتب خاصية `proptest` تكشف ثغرات الحدود تلقائيًا عبر `Shrinking` دون الاعتماد على أمثلة يدوية فقط.
- [ ] تميّز بدقة بين ضمانات `proptest` (عشوائي)، `Kani` (محدود)، و `Verus`/`Creusot` (استنتاجي غير محدود).
- [ ] تفصل النواة المنطقية النقية عن طبقة I/O لتصغير مساحة البرهان وفرض الثوابت في نظام الأنواع.

---

## التنقّل

- **المستوى السابق:** [المستوى 11: الهندسة العكسية، التحصين العتادي، داخليات Linux، وسلسلة التوريد](../level-11-reverse-engineering-and-hardening/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
