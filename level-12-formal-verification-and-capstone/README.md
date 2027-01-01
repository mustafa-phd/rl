# المستوى 12: التحقق الصوري، البرهان الرياضي، ومشروع التخرج المعماري (كورس مستقل بذاته)

**يرفعك هذا الكورس المستقل من الاختبارات التقليدية إلى البرهان الرياضي الصوري للأنظمة الحرجة بلغة Rust: الاختبار الخصائصي (`proptest`)، فحص النماذج المحدود (`Kani`)، التحقق الاستنتاجي بالعقود الصورية (`Verus` / `Creusot` / `Prusti`)، هندسة الثوابت الموجَّهة بالبرهان (`Proof-Oriented Invariant Design`)، ومشروع التخرج المعماري الجامع.**

> **كورس مستقل بذاته:** يمكنك دخول هذا المستوى مباشرةً كدورة متخصصة في التحقق الصوري والضمان العالي (`High-Assurance Rust`)، أو اتخاذه تتويجًا معماريًا يجمع كفاءات المستويات الاثني عشر في نظام واحد مبرهَن.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- صياغة خصائص جبرية قابلة للاختبار (`Roundtrip`، `Idempotence`، `Oracle`، حفظ الثوابت) مع استراتيجيات توليد وتقليص تلقائي (`Shrinking`) عبر `proptest`.
- كتابة حزم برهان `#[kani::proof]` باستخدام `kani::any()` و `kani::assume` و `#[kani::unwind]` لإثبات انعدام الفيضان والتوقّف الطارئ (`panic!`) وأخطاء الفهرسة على جميع المدخلات ضمن الحد.
- التعبير عن المواصفات والعقود الاستنتاجية (`requires`/`ensures`/`invariant`/`decreases` وكود `Ghost`/`spec fn`) عبر **Verus** و **Creusot** (و **Prusti**) للبرهان غير المحدود على جميع القيم.
- فصل النواة المنطقية النقية القابلة للبرهان عن طبقة الإدخال/الإخراج (`Functional Core / Imperative Shell`) وتطبيق **هرم الثقة (`Assurance Pyramid`)** من الأنواع حتى البرهان الاستنتاجي.
- دمج التحليل الصفري النسخ، الطابور الحلقي المحروس بالثوابت (`RingQueue`)، طبقة الخدمة، والاختبار العشوائي والبرهان الصوري في مشروع تخرج إنتاجي متكامل.

---

## الدخول المستقل ومنهجية الدراسة

- **لمن هذا الكورس؟** لمهندسي الأنظمة الحرجة، مهندسي أمن البروتوكولات، ومطوّري Rust المتقدمين الراغبين في إتقان البرهان الصوري وتصميم الأنظمة عالية الموثوقية.
- **المتطلبات المسبقة:** إتقان نظام أنواع Rust (`Typestate`/`Newtype`) والاختبارات وأساسيات التزامن والبروتوكولات الثنائية (مراجعة اختيارية: [المستوى 2](../level-02-domain-and-abstractions/README.md) و [المستوى 9](../level-09-networking-crypto-and-pqc/README.md)).
- **بنية كل درس (`Working-Program-First + Hardening Appendix`):** يبدأ كل درس ببرنامج Rust 2024 عملي قصير وواضح القراءة بمدخلات ومخرجات أو أمثلة مضادة حقيقية، ثم يتدرج بمفهوم واحد في كل قسم مع تعريف كل مصطلح قبل استخدامه، ويجمع التحصينات المتقدمة ومصفوفات الإنتاج في **`## ملحق: التحصين المتقدّم للإنتاج`** في نهاية الدرس.
- **مسار التنفيذ:** ادرس الدروس 12.1–12.4 لتصعد هرم الثقة تدريجيًا (`proptest` → `Kani` → `Verus`/`Creusot` → تصميم الثوابت)، ثم نفّذ مختبر البداية `ex-12-invariants` (التمارين + `drills/` + تحدي الإنجاز `src/milestone.rs`)، وأخيرًا قارن حلّك بالحزمة المرجعية `level-12-verification` في الدرس 12.5.

---

## المنهج المرتّب (5 دروس)

| # | الدرس | البرنامج الافتتاحي ومسار الدرس | ملحق التحصين المتقدّم للإنتاج |
| --- | --- | --- | --- |
| 12.1 | [الاختبار الخصائصي (`proptest`)](./01-property-based-testing-proptest.md) | اكتشاف مثال مضاد وتقليصه ← `proptest!` وتوزين الحدود ← مُركِّبات الاستراتيجيات ← الاختبار ذو الحالة (`RingBuffer`). | داخليات `ValueTree`، `BoxedStrategy`/`SBoxedStrategy`، `proptest-regressions/`، وفك RLE المغلق على الفشل. |
| 12.2 | [فحص النماذج المحدود بـ `Kani`](./02-bounded-model-checking-kani.md) | مثال مضاد للفيضان في `ceil_div_u32` ← التنفيذ الرمزي ← `#[kani::proof]` و `unwind` ← `kani::cover!` و `Arbitrary`. | خط أنابيب `MIR -> GotoC -> CBMC`، محركات SAT، `#[kani::stub]` وعقود الدوال، و `--concrete-playback`. |
| 12.3 | [التحقق الاستنتاجي والعقود الصورية (`Verus` / `Creusot` / `Prusti`)](./03-deductive-verification-verus-creusot-prusti.md) | عقود البحث الثنائي الأربع ← الاستقراء الرياضي ← أوضاع Verus وبرهان `max_slice` ← ثلاثيات هور و `wp`. | `Ghost`/`Tracked` والطابور الحلقي، `Prophecy Logic` في Creusot، `#[trigger]` ومهلة Z3، و `Prusti`. |
| 12.4 | [تصميم الثوابت الموجَّه بالبرهان](./04-proof-oriented-invariant-design.md) | `RegisterId<BANKS>` بلا `panic!` ← `Const Generics` ← `Parse, Don't Validate` ← `Sealed Typestate` ← النواة الوظيفية. | ثوابت الصلاحية والسلامة، `cargo asm`، `DomainHmacVerifier`، التزامات `TLA+`/`Refinement`، وهرم الثقة. |
| 12.5 | [مشروع التخرج المعماري (`Capstone`)](./05-capstone-principal-systems-architecture.md) | خط أنابيب فك إطار + ضغط عكسي ← `Frame<'a>` صفري النسخ ← `BoundedStack` ← الإغلاق المنظّم (`Graceful Shutdown`). | مخطط النظام وخريطة L1–L12، عقود `CapstoneService` (`Pin`/`Send`/`Kani`)، وقوائم النشر واعتماد الفريق الأحمر. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزمة المرجعية القابلة للتشغيل (`examples` — للمقارنة بعد الحل فقط)

> **تنبيه منهجي:** الحزمة التالية **مرجع للمقارنة بعد الحل، لا بديلًا عن التنفيذ**؛ ابدأ دائمًا بتنفيذ مختبر البداية `ex-12-invariants` (التمارين وملفات `drills/` وتحدي الإنجاز `src/milestone.rs`) بنفسك قبل مراجعتها.

- نظام التحقق والتخرج بسبع وحدات عامة (`math_rle`، `tx`، `handshake`، و`protocol` بـ `Fletcher-16`، و`queue` لـ `RingQueue`، و`service` بـ `FrameLease`، و`fuzz` صفري التخصيص) مع حزم `Kani` و`stack-buf-primitives` و`secret-primitives` و`SplitMix64` من `rl-test-utils`، وملفات `Verus` (`formal/verus_ring_buffer.rs`) و`Creusot` (`formal/creusot_bounded_counter.rs`): [`../examples/level-12-verification/`](../examples/level-12-verification/)

```bash
cargo test --locked --manifest-path examples/Cargo.toml -p level-12-verification
cargo run --locked --manifest-path examples/Cargo.toml -p level-12-verification \
  --example capstone_system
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

### مختبر البداية العملي ومشروع التخرج غير المحلول (`exercises` — 17 اختبارًا فاشلًا عمدًا + 20 اختبار توثيق: 17 `compile_fail` و3 قابلة للتشغيل، الإجمالي 37 اختبارًا)

- **الحزمة والنواة (`ex-12-invariants` — 17 اختبار بداية + 20 اختبار توثيق: 17 `compile_fail` و3 قابلة للتشغيل = 37 اختبارًا):** [`../exercises/ex-12-invariants/`](../exercises/ex-12-invariants/) وتضم تمارين النواة (`rle_encode`/`rle_decode` عبر `RleDecodeError`، `normalize_spaces`، `safe_midpoint`، `clamp_u32`، `binary_search_sorted_with_trace`/`binary_search_sorted`، `BoundedIndex<N>`، `PositiveBalance`، `ValidRange`، `SealedTx<S>`، و`RingQueue`/`parse_frame_header`).
- **التشخيص ومشروع التخرج وميزانية التخصيص:** تضم أيضًا **4 تدريبات تشخيص أخطاء المترجم** في `exercises/ex-12-invariants/drills/`، وتحدي الإنجاز المعماري في `exercises/ex-12-invariants/src/milestone.rs`، واختبار ميزانية التخصيص في [`exercises/ex-12-invariants/tests/allocation_budgets.rs`](../exercises/ex-12-invariants/tests/allocation_budgets.rs).

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants
```

---

## مشروع التخرج وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Capstone Milestone):** أكمل مشروع التخرج غير المحلول في `exercises/ex-12-invariants/src/milestone.rs` (دفتر الثوابت `Ledger` مع آلة الحالة المختومة `TransferRequest<S>` لحفظ الكتلة النقدية والرتابة التسلسلية، وطابور الإغلاق المنظّم `DrainQueue`، وحزمة الخصائص الحتمية).
- **التمارين والتشخيص والمقارنة:** أكمل التمارين الأساسية و **4 ملفات تشخيص لأخطاء المترجم** في `exercises/ex-12-invariants/drills/` — ثم قارن حلّك بالحزمة المرجعية [`../examples/level-12-verification/`](../examples/level-12-verification/) وشغّل `verify_formal.sh`.
- **أمر معيار الإنجاز (يفشل على المستودع النظيف حتى تُكمل الحل بالكامل):**

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants \
  && cargo clippy --manifest-path exercises/Cargo.toml -p ex-12-invariants \
    --all-targets -- -D warnings \
  && ./examples/level-12-verification/verify_formal.sh
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع الاختبارات (37 اختبارًا) في `ex-12-invariants` (17 اختبار بداية: التمارين الأساسية + `drills_compile_and_pass` + `milestone::tests::*` + `tests/allocation_budgets.rs`، مع 20 اختبار توثيق منها 17 `compile_fail` و3 قابلة للتشغيل) بلا تعديل على تأكيدات الاختبار.
- [ ] تصلح جميع ملفات تشخيص أخطاء المترجم الأربعة (4 ملفات) في `exercises/ex-12-invariants/drills/` وتفهم سبب كل خطأ (`E0603`/`E0599`/`E0308`/`E0382`).
- [ ] تميّز بدقة بين ضمانات `proptest` (عشوائي)، `Kani` (محدود)، و `Verus`/`Creusot` (استنتاجي غير محدود).
- [ ] تفصل النواة المنطقية النقية عن طبقة I/O وتفرض الثوابت عبر `Sealed Typestate` و `DrainQueue` بصفر تحذيرات `clippy -D warnings`.

---

## التنقّل

- **المستوى السابق:** [المستوى 11: الهندسة العكسية، التحصين العتادي، داخليات Linux، وسلسلة التوريد](../level-11-reverse-engineering-and-hardening/README.md)
- **المستوى التالي:** [المستوى 20: شبكات الحافة وبروتوكولات الإنترنت (`Network Edge & Protocols`)](../level-20-network-edge-and-protocols/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
