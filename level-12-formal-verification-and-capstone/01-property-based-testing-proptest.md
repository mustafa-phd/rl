# 12.1 الاختبار الخصائصي (`Property-Based Testing` مع `proptest`)

الاختبار التقليدي يتحقق من مثال واحد اخترته بيدك (`encode(0) == ...`)؛ فإن اختبأت العلة في قيمة أخرى أفلتت إلى الإنتاج. **الاختبار الخصائصي (`Property-Based Testing`)** عبر **`proptest`** يقلب المعادلة: تكتب **قاعدة عامة (`Property` / `Invariant`)** يجب أن تصحّ لكل المدخلات، فيولّد المحرّك مئات الحالات العشوائية، وعند أول فشل يُقلّصه تلقائيًا (**`Shrinking`**) إلى **أصغر مثال مضاد** يكشف العلة في ثوانٍ.

**خريطة الدرس:** برنامج عملي قصير يكشف خطأ ترميز ويقلّصه إلى أصغر مثال مضاد ← بناء أول اختبار خصائصي وتوزين القيم الحدية ← مُركِّبات الاستراتيجيات الإنشائية ← الاختبار المبني على نموذج لحالة داخلية ← أشهر 4 خصائص رياضية ← ملحق التحصين المتقدّم للإنتاج.

## مثال عملي: اكتشاف مثال مضاد وتقليصه تلقائيًا

**المشكلة:** اختبار وحدة واحد على قيمة متماثلة مثل الصفر (`0`) قد ينجح تمامًا ويخفي علةً قاتلةً في ترتيب البايتات (`Endianness`) تفجر الإنتاج عند أول قيمة أخرى.

**التشبيه:** فكّر في **الاختبار الخصائصي والتقليص (`Shrinking`)** كـ **مفتّش جودة يجرّب مئات القيم عشوائيًا، وعند أول قطعة معيبة يقصّ منها الزوائد بالبحث الثنائي حتى يسلّمك أصغر قطعة تفضح العيب (`1`)**: ويتوقف التشبيه هنا لأن البحث الإحصائي لا يبرهن استحالة وجود علة نادرة جدًا، وهنا ننتقل لاحقًا إلى `Kani`.

```rust
fn main() -> Result<(), &'static str> {
    let enc = |v: u32| v.to_be_bytes();
    let dec = |b: [u8; 4]| u32::from_le_bytes(b); // خطأ: Little-Endian!
    let mut lo = 0u32;
    let mut hi = 1000u32;
    (dec(enc(lo)) == lo).then_some(()).ok_or("expected 0 to pass")?;
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        if dec(enc(mid)) == mid { lo = mid; } else { hi = mid; }
    }
    println!("pass=0, fail=1000 -> shrunk minimal counterexample={hi}");
    // pass=0, fail=1000 -> shrunk minimal counterexample=1
    (hi == 1).then_some(()).ok_or("unexpected shrunk value")
}
```

**شرح خطوةً بخطوة:**
1. ينجح `dec(enc(0))` لأن بايتات الصفر `[0, 0, 0, 0]` متماثلة، بينما تفشل القيمة `1000` بسبب خلط `to_be_bytes` مع `from_le_bytes`.
2. يضيّق البحث الثنائي الفجوة بين `lo` الناجحة و`hi` الفاشلة حتى يقلّص المثال المضاد من `1000` إلى أبسط قيمة فاشلة وهي `1`.
3. تُطبع النتيجة `shrunk minimal counterexample=1`، والآن نبني هذه الأفكار عمليًا عبر `proptest` خطوةً بخطوة.

**حدود الملكية والترابط المنهجي:**

- **نطاق هذا الدرس (`12.1`):** يبني فوق اختبارات الوحدة والتكامل و `rustdoc` في [3.3 الاختبارات، المحاكاة، والتوثيق](../level-03-tooling-errors-testing-macros/03-testing-and-documentation.md) ليتخصص في **الاختبار الخصائصي (`proptest`)**.
- **الاختبار العشوائي بالتغطية (`Fuzzing`):** مرجع `cargo-fuzz`/`AFL++` ودمجه مع المعقّمات في [9.4 الاختبار العشوائي وتحصين سلسلة التوريد](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md).

```text
  طيف الضمان الرياضي في المستوى 12 (Verification Spectrum):

  [Unit Tests] ──► [proptest / Fuzz] ──► [Kani (BMC)] ──► [Verus / Creusot]
  أمثلة يدوية      آلاف العينات +        100% ضمن حد      برهان استنتاجي
  (تغطية ضيقة)     Shrinking حتمي        unwind(N)        لكل N إلى ما لا نهاية
                   (نبدأ هنا: 12.1)      (درس 12.2)       (درس 12.3)
```

---

## 1. من الأمثلة اليدوية إلى `proptest!` وتوزين القيم الحدية

**المشكلة:** اختبار الوحدة اليدوي يختبر 3 أو 4 قيم اخترتها بيدك فقط، بينما فضاء `u32` يضم أكثر من 4 مليارات قيمة فتفلت القيم الحدية والنصوص المشوّهة إلى الإنتاج.

**التشبيه:** تخيّل فاحص جودة آليًا يختبر قفل حقيبة بآلاف الأرقام بدل 3 أرقام مكتوبة على ورقة، وعند أول رقم يفتح القفل خطأً يعود للخلف للعثور على أصغر رقم يفسده. **حدود التشبيه:** `proptest` اختبار عشوائي إحصائي (عادة 256 حالة) لا يفحص كل $2^{32}$ قيمة، لذا نوزّن القيم الحدية صراحةً ولا نعدّه برهانًا شاملًا.

بدل التفكير في كل حالة يدويًا، نُعرّف **خاصيتين جبريتين**: **الرحلة الكاملة (`Roundtrip`)** حيث `decode(encode(x)) == x`، و**عدم التغيّر بالتكرار (`Idempotence`)** حيث `f(f(x)) == f(x)` *(تذكير سريع: صياغة `::<T>` مثل `.collect::<Vec<_>>()` تمرّر النوع العام صراحةً؛ راجع [1.1](../level-01-foundations/01-cargo-variables-and-types.md) و[2.2](../level-02-domain-and-abstractions/02-generics-and-trait-bounds.md))*:

```rust
let enc = |v: u32| v.to_be_bytes();
let dec = |b: [u8; 4]| u32::from_be_bytes(b);
fn canonicalize_slug(s: &str) -> String {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|p| !p.is_empty()).map(str::to_ascii_lowercase)
        .collect::<Vec<_>>().join("-")
}
[0u32, 1, 0xDEAD_BEEF, u32::MAX].into_iter().for_each(|x| assert_eq!(dec(enc(x)), x));
for s in ["  Rust__2024!! ", "---Hello   World---", ""] {
    let once = canonicalize_slug(s);
    assert_eq!(canonicalize_slug(&once), once);
}
println!("roundtrip & idempotence properties verified");
// roundtrip & idempotence properties verified
```

**شرح خطوةً بخطوة:**
1. تفحص الحلقة الأولى خاصية **الرحلة الكاملة** على الإغلاقَين `enc`/`dec` ببايتات `Big-Endian` عند القيم الحدية `0` و `u32::MAX`.
2. تفحص الحلقة الثانية خاصية **عدم التغيّر بالتكرار** على `canonicalize_slug`: تطبيع النص مرة ثانية يعيد الناتج نفسه `once` حتى مع الرموز المتكررة أو النص الفارغ.
3. للانتقال من 4 عينات ثابتة إلى مئات العينات مع تقليص تلقائي، نستخدم ثلاث لبنات في `proptest`: **الاستراتيجية (`Strategy`)** لوصف التوليد والتقليص، وماكرو **`proptest!`** لتوليد 256 حالة افتراضيًا، و **`prop_assert_eq!`** لتسليم الفشل لمحرك التقليص بدل `panic!` فجائي.

**انتبه لخرافة شائعة:** عند سحب 256 عينة عشوائية منتظمة بـ `any::<u32>()` من $2^{32}$ قيمة، احتمال ظهور `0` أو `u32::MAX` هو عمليًا **صفر** ($6 \times 10^{-8}$)! لذا نوزّن القيم الحدية صراحةً عبر **`prop_oneof!`**:

```rust
// [خارجي: يتطلب حزمة proptest في dev-dependencies]
use level_12_verification::{decode_u32, encode_u32, normalize_spaces};
use proptest::prelude::*;
fn boundary_u32() -> impl Strategy<Value = u32> {
    prop_oneof![1 => Just(0u32), 1 => Just(1u32), 1 => Just(u32::MAX), 8 => any::<u32>()]
}
proptest! {
    #[test]
    fn roundtrip_and_slug(x in boundary_u32(), s in "[a-zA-Z0-9_ \\t-]{0,32}") {
        prop_assert_eq!(decode_u32(encode_u32(x)), x);
        let once = normalize_spaces(&s);
        prop_assert_eq!(normalize_spaces(&once), once);
    }
}
```

**شرح خطوةً بخطوة:**
1. تعطي `boundary_u32()` وزنًا صريحًا (`1`) لكل من `0` و `1` و `u32::MAX` مقابل وزن `8` لـ `any::<u32>()` فتضمن اختبار الحدود في كل تشغيل.
2. يولّد ماكرو `proptest!` مئات القيم لـ `x` و `s` وفق الاستراتيجية المعلنة، وإذا فشل `prop_assert_eq!` يقلّص المدخل إلى أصغر مثال مضاد.
3. توضع القيم الأبسط (`Just(0u32)`) في أول فروع `prop_oneof!` لأن محرك التقليص يميل نحو الفروع الأسبق.

- **حزمة مرجعية للمقارنة بعد الحل:** اختبارات `proptest!` الحقيقية (`encode_u32`/`decode_u32`، `normalize_spaces`، و `rle_encode`/`rle_decode` مع `RleDecodeError` في [`src/lib.rs`](../examples/level-12-verification/src/lib.rs)، و `RingQueue` في [`src/queue.rs`](../examples/level-12-verification/src/queue.rs)) ضمن [`level-12-verification`](../examples/level-12-verification/).
- **مختبر البداية العملي (`Starter Lab` — ابدأ هنا):** طبّق `rle_encode`/`rle_decode`/`RleDecodeError` و `normalize_spaces` في [`ex-12-invariants`](../exercises/ex-12-invariants/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants`.

---

## 2. مُركِّبات الاستراتيجيات (`Strategy Combinators`): توليد مدخلات صالحة بنيويًا

**المشكلة:** توليد بيانات عشوائية خام ثم رمي الحالات المخالفة لشروط المجال يهدر 99% من وقت الاختبار ويُسقط `proptest` بخطأ `Too many rejects`.

**التشبيه:** بدل قصّ آلاف المفاتيح عشوائيًا ثم رمي ما لا يدخل القفل، يقصّ النجّار المفتاح مباشرةً وفق قالب القفل (**التوليد الإنشائي — `Constructive Generation`**). **حدود التشبيه:** في الحالات النادرة جدًا ذات نسبة قبول عالية (مثل `a != b`) يظل `prop_filter` مقبولًا وبسيطًا.

| المُركِّب | الوظيفة | متى تستخدمه؟ | سلوكه عند التقليص (`Shrinking`) |
| --- | --- | --- | --- |
| **`prop_map`** | تحويل حتمي `T -> U` بلا عشوائية إضافية | بناء هيكل أو زوج مرتّب `(a, b)` من حقول مستقلة | يُقلّص `T` ثم يعيد تطبيق الدالة؛ يحفظ الثابت دائمًا |
| **`prop_flat_map`** | توليد تابع: الاستراتيجية الثانية تعتمد على قيمة الأولى | توليد `Vec` ثم فهرس صالح `0..vec.len()` داخله | يُقلّص المولّدين معًا مع بقاء الفهرس داخل الحدود |
| **`prop_oneof!`** | اختيار موزون أو متساوٍ بين عدة استراتيجيات | بناء `enum` أو توزين القيم الحدية مع العشوائي | يُقلّص باتجاه الفرع الأسبق (ضع الأبسط أولًا!) |
| **`prop_filter`** | رفض القيم التي تخالف شرطًا (`Rejection Sampling`) | شروط نادرة جدًا بقبول `> 50%` (مثل `a != b`) | بطيء؛ كثرة الرفض تُسقط الاختبار بـ `Too many rejects` |

```rust
// [خارجي: يتطلب حزمة proptest في dev-dependencies]
use proptest::prelude::*;

fn vec_and_valid_index() -> impl Strategy<Value = (Vec<u32>, usize)> {
    prop::collection::vec(any::<u32>(), 1..=32).prop_flat_map(|v| {
        let len = v.len();
        (Just(v), 0..len) // Just(v) يُبقي المتجه، والنطاق 0..len يعتمد على طوله
    })
}

fn distinct_sorted_pair() -> impl Strategy<Value = (u16, u16)> {
    (any::<u16>(), any::<u16>())
        .prop_filter("values must differ", |(a, b)| a != b)
        .prop_map(|(a, b)| if a < b { (a, b) } else { (b, a) })
}
```

**شرح خطوةً بخطوة:**
1. يولّد `vec_and_valid_index` متجهًا غير فارغ (`1..=32`) ثم يمرّره إلى `prop_flat_map` لبناء فهرس مضمون داخل `0..len` بصفر حالات مرفوضة.
2. يُبقي `Just(v)` المتجه كما هو ضمن الزوج الناتج، ومع ذلك يُقلّص `proptest` طول المتجه والفهرس معًا دون كسر شرط `idx < v.len()`.
3. في `distinct_sorted_pair` نرفض `a == b` فقط (احتمال نادر جدًا) ثم نرتّب الزوج بـ `prop_map` بدل رفض نصف الحالات بـ `prop_filter`.

> **قاعدة ذهبية:** لتوليد `(a, b)` حيث `a <= b`، لا تستخدم `prop_filter` لرفض نصف الحالات؛ ولّد `(a, b)` ثم رتّبهما بـ `prop_map` — صفر حالات مرفوضة وتقليص أسرع بعشرات المرات.

---

## 3. الاختبار الخصائصي ذو الحالة (`Stateful / Model-Based Testing`)

**المشكلة:** هياكل البيانات ذات الحالة الداخلية (كالطابور الحلقي `RingBuffer`) لا تظهر أخطاؤها في استدعاء واحد، بل بعد سلسلة عمليات متعاقبة تسبب التفاف المؤشر (`Push -> Push -> Pop -> Push`).

**التشبيه:** لمراجعة صرّاف سريع يعمل بحسابات ذهنية معقّدة، تضع بجانبه محاسبًا يدوّن كل إيداع وسحب في دفتر ورقي بسيط (**النموذج المرجعي — `Oracle / Model`**) وتقارن الرصيد بعد كل حركة. **حدود التشبيه:** النموذج المرجعي (`VecDeque`) بطيء ويخصّص على الكومة فلا يُستخدم بديلًا إنتاجيًا لـ `RingBuffer`، لكنه مرجع ذهبي يكشف أي خلل في سرعة التنفيذ.

نبدأ ببناء الطابور الحلقي `RingBuffer<const N: usize>` على المكدس مع حراسة `const { assert!(N > 0); }` لأن باقي القسمة `% N` يطلق `panic!` عند `N == 0` *(ولنمط الالتفاف بلا قسمة الذي يدعم حتى `N == 0` راجع `RingQueue` في [`examples/level-12-verification/src/queue.rs`](../examples/level-12-verification/src/queue.rs) والدرس [12.5](05-capstone-principal-systems-architecture.md))*:

```rust
struct RingBuffer<const N: usize> {
    buf: [u8; N],
    head: usize,
    len: usize,
}
fn push<const N: usize>(rb: &mut RingBuffer<N>, v: u8) -> bool {
    const { assert!(N > 0); }
    let true = rb.len < N else { return false; };
    rb.buf[(rb.head + rb.len) % N] = v;
    rb.len += 1;
    true
}
let mut rb = RingBuffer { buf: [0; 2], head: 0, len: 0 };
assert!(push(&mut rb, 7) && rb.buf[0] == 7);
```

**شرح خطوةً بخطوة:**
1. يحجز `RingBuffer<N>` مصفوفة ثابتة `[u8; N]` ويتتبّع بداية البيانات بـ `head` وعدد العناصر بـ `len`، بينما تمنع `const { assert!(N > 0); }` بناء طابور صفري السعة وقت الترجمة.
2. تحسب `push` موقع الإدراج الدائري عبر `(head + len) % N` وترفض الإدراج بـ `false` عند الامتلاء.
3. الآن نطبّق **اختبار النموذج المرجعي (`Oracle`)** بتشغيل تسلسل عمليات مُرمَّز بقيم `Option<u8>` (`Some(v)` للإدراج و `None` للسحب) على المصفوفة الدائرية وعلى `VecDeque` ومقارنة الناتج والطول بعد كل خطوة:

```rust
let mut buf = [0u8; 2];
let mut head = 0usize;
let mut len = 0usize;
let mut model = std::collections::VecDeque::new();
for op in [Some(1u8), Some(2), Some(3), None, Some(4), None] {
    if let Some(v) = op && len < 2 {
        buf[(head + len) % 2] = v;
        len += 1;
        model.push_back(v);
    } else if op.is_none() && len > 0 {
        assert_eq!(Some(buf[head]), model.pop_front());
        head = (head + 1) % 2;
        len -= 1;
    }
}
```

**شرح خطوةً بخطوة:**
1. يمثّل كل عنصر في التسلسل عمليةً عبر `Option<u8>`: يدرج الفرع الأول `Some(v)` القيمة `v` في المخزن الحلقي `buf` وفي `model` بالتوازي عند توفر سعة (`len < 2`).
2. يسحب الفرع الثاني أقدم عنصر عند `None` مع `len > 0` ويتحقق عبر `assert_eq!` من تطابق `Some(buf[head])` مع `model.pop_front()` ثم يحدّث `head` و`len`.
3. وعند نمذجة العمليات بتعداد مخصّص (`enum Op`) وربط دالة `verify_trace` (المذكورة بالكامل في الملحق) بـ `proptest!`، يولّد المحرك تسلسلات عشوائية بطول حتى 128 عملية ويقلّص أي فشل إلى أقصر تسلسل (3–5 عمليات فقط):

```rust
// [خارجي: يتطلب حزمة proptest في dev-dependencies]
use proptest::prelude::*;
#[derive(Debug, Clone, Copy)]
enum Op {
    Push(u8),
    Pop,
}
fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![3 => any::<u8>().prop_map(Op::Push), 2 => Just(Op::Pop)]
}
```

**شرح خطوةً بخطوة:**
1. يمثّل التعداد `Op` عمليتَي الإدراج (`Push(u8)`) والسحب (`Pop`) لاختبار سلوك الطابور الحلقي عبر تسلسل حركات.
2. يوزّن `op_strategy` عمليات `Push` بنسبة 3 إلى 2 مقابل `Pop` كي يصل الطابور سريعًا إلى حالة الامتلاء والالتفاف.

ثم نربط `op_strategy` بماكرو `proptest!` لتوليد تسلسلات حتى 128 عملية وتشغيلها على `verify_trace::<4>`:

```rust
// [خارجي: يتطلب proptest و op_strategy و verify_trace في الملحق]
use proptest::prelude::*;
proptest! {
    #[test]
    fn ring_buffer_matches_model(ops in prop::collection::vec(op_strategy(), 0..128)) {
        verify_trace::<4>(&ops);
    }
}
```

**شرح خطوةً بخطوة:**
1. يُنشئ `prop::collection::vec(op_strategy(), 0..128)` تسلسلات عمليات مختلفة الأطوال ويُشغّلها على `verify_trace::<4>`.
2. إذا اكتشف `proptest` علة بعد 50 عملية، يحذف العمليات غير المؤثرة تلقائيًا ويطبع أصغر تسلسل يكسر التطابق.

---

## 4. أشهر 4 خصائص رياضية تصمّم بها اختبارات `proptest`

**المشكلة:** كيف تصوغ خاصية رياضية مستقلة تتحقق من صحة دالتك بدل إعادة كتابة منطق التنفيذ نفسه داخل الاختبار؟

**التشبيه:** صياغة الخاصية الجبرية تشبه **فحص ميزان بوضع كيسين متساويين وتبديلهما** بدل إعادة تصنيع الميزان؛ فإذا انكسر التماثل (`decode(encode(x)) == x`) انكشف الخلل فورًا. **حدود التشبيه:** لا تكشف الخاصية علة مشتركة بين الدالتين إذا أخطأ كلاهما بالطريقة نفسها.

عندما تحوّل دالةً إنتاجيةً إلى اختبار خصائصي، ستعود مرارًا إلى أربع خصائص جبرية أساسية يلخّصها الجدول التالي مع أمثلة عملية لكل منها:

| اسم الخاصية | الصيغة الرياضية | مثال عملي حقيقي |
| --- | --- | --- |
| **Roundtrip (الرحلة الكاملة)** | `decode(encode(x)) == x` | المحلّلات، التشفير، الضغط، التسلسل (`serde`) |
| **Idempotence (عدم التغيّر بالتكرار)** | `f(f(x)) == f(x)` | التطبيع، الترتيب (`sort`)، تنسيق النصوص |
| **Oracle / Model (المرجع القياسي)** | `fast_impl(x) == naive_model(x)` | مقارنة `RingBuffer` أو **المعالجة المتجهية (`SIMD`)** بنسخة بسيطة (`VecDeque`) |
| **Invariant Preservation (حفظ الثوابت)** | `len(sorted(v)) == len(v)` و `is_sorted` | الأشجار، الطوابير الحلقية، المخصّصات |

### خطأ قريب (Near-Miss)

قد تنجح اختبارات الوحدة اليدوية على قيمة متماثلة مثل الصفر وتُخفي خطأً فادحًا في ترتيب البايتات (`Endianness`)، لكن اختبار الخصائص يكشفه فورًا بأصغر مثال مضاد:

```rust
// ❌ [runtime] خلط ترتيب البايتات يكسر Roundtrip؛ ينجح الصفر ويفشل أصغر مثال مضاد (1)
fn encode_u32(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}
fn decode_u32_buggy(b: [u8; 4]) -> u32 {
    u32::from_le_bytes(b) // خطأ: Little-Endian!
}

assert_eq!(decode_u32_buggy(encode_u32(0)), 0); // ينجح لأن [0, 0, 0, 0] متماثل!
assert_eq!(decode_u32_buggy(encode_u32(1)), 1); // يفشل وقت التشغيل: يعيد 16_777_216 بدل 1
```

**شرح خطوةً بخطوة:**
1. ترمّز `encode_u32` العدد بترتيب `to_be_bytes` بينما تفكّ `decode_u32_buggy` الترتيب خطأً بـ `from_le_bytes`؛ فينجح الاختبار عند `0` لأن `[0, 0, 0, 0]` متماثل.
2. عند `1` تنكسر خاصية `decode(encode(x)) == x` وتعيد الدالة `16_777_216` (`0x0100_0000`) بدل `1`، فيكتشف `proptest` الكسر فورًا ويُقلّصه إلى أصغر مثال مضاد (`1`).

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما قوة التقليص التلقائي؟** بدل تضييع ساعة في تشخيص متجه فاشل من 80 عملية، يُقلّصه `proptest` تلقائيًا إلى 3–4 عمليات مع احترام شروط الاستراتيجية.
- **أين يتوقف `proptest`؟** هو اختبار عشوائي إحصائي (عادة 256–10,000 حالة)؛ لا **يُبرهن** استحالة وجود علة عند قيمة نادرة جدًا مثل `x == 0x1234_5678`. للبرهان الرياضي الشامل على **كل** القيم الممكنة ننتقل إلى **Kani** في الدرس التالي!

## خطأ شائع

> **الخطأ:** إعادة كتابة نفس منطق الدالة داخل الاختبار (`assert_eq!(add(a, b), a + b)`), أو الاعتماد على `any::<u32>()` وحده لاختبار `0` و `u32::MAX`.
> **التصحيح:** اختبر **خصائص مستقلة** (Roundtrip، Idempotence، نموذج مرجعي Oracle)، ووزّن القيم الحدية صراحةً بـ `prop_oneof!`.

## توقّع النتيجة

ما الخاصية التي تتحقق منها هذه الدالة على خوارزمية ترتيب `sort`، وما الثغرة التي قد تفلت منها؟

```rust
fn check_sort_properties(orig: &[i32], sorted: &[i32]) -> bool {
    let same_len = orig.len() == sorted.len();
    let ordered = sorted.windows(2).all(|w| w[0] <= w[1]);
    same_len && ordered
}

let orig = [3, 1, 2];
let mut s = orig;
s.sort();
println!("valid={}", check_sort_properties(&orig, &s));
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`valid=true`** — وتختبر حفظ الطول والترتيب التصاعدي؛ لكنها وحدها لا تكفي لأن دالة معطوبة تُعيد `[0, 0, 0]` لأي شريحة طولها 3 تمرّ منها! لذا نضيف خاصية ثالثة: أن `sorted` هي **تبديلة (`Permutation`)** لنفس عناصر `orig` (تطابق تعدد كل عنصر).

</details>

## تحدي

اكتب دالة `delta_encode(vals: &[u16]) -> Vec<u16>` (الفروق الدائرية بـ `wrapping_sub`) ودالة `delta_decode(deltas: &[u16]) -> Vec<u16>` (إعادة البناء بـ `wrapping_add`)، ثم اختبر **Roundtrip** وحفظ الطول على 5 عينات تشمل الشريحة الفارغة وعنصرًا واحدًا وتسلسلًا يلتف عبر `u16::MAX` و `0`.

<details>
<summary>الحل المقترح</summary>

```rust
fn delta_encode(v: &[u16]) -> Vec<u16> {
    let mut p = 0u16;
    v.iter().map(|&x| x.wrapping_sub(std::mem::replace(&mut p, x))).collect()
}
fn delta_decode(d: &[u16]) -> Vec<u16> {
    d.iter().scan(0u16, |a, &x| {
        *a = a.wrapping_add(x);
        Some(*a)
    }).collect()
}
for s in [&[][..], &[42], &[10, 15, 20], &[u16::MAX, 0, 1], &[500, 60_000]] {
    assert!(delta_encode(s).len() == s.len() && delta_decode(&delta_encode(s)) == s);
}
println!("delta roundtrip & length invariants ok");
// delta roundtrip & length invariants ok
```

**شرح خطوةً بخطوة:**
1. تحفظ `delta_encode` الفروق عبر `wrapping_sub` وتعيد `delta_decode` القيم الأصلية عبر `scan` مع `wrapping_add`.
2. تثبت الحالات الحدية (بما فيها `u16::MAX` والمصفوفة الفارغة) تطابق الطول والارتداد الكامل.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

بعد إتقان كتابة الخصائص والاستراتيجيات، يغطّي هذا الملحق أربع آليات متقدّمة لتشغيل `proptest` في مشاريع الأنظمة الحرجة وخطوط التكامل المستمر (**CI** — *Continuous Integration*).

### 1. داخليات التقليص عبر شجرة القيم (`ValueTree`)

يمتاز `proptest` عن `quickcheck` بأن التقليص يرتبط بـ **الاستراتيجية (`Strategy`)** لا بالنوع فقط: كل استدعاء لـ `Strategy::new_tree(&mut runner)` يُنتج شجرة كسولة (**`ValueTree`**) بثلاث عمليات:
1. **`current()`:** تُعيد القيمة الحالية لتمريرها للاختبار.
2. **`simplify()`:** تُجرّب خطوة تبسيط أصغر (مثل تصغير عدد بالبحث الثنائي نحو `0` أو حذف عنصر من `Vec`) وتُعيد `true` إن أمكن.
3. **`complicate()`:** إذا نجح الاختبار بعد التبسيط (أي اختفت العلة)، تتراجع خطوة واحدة لتضييق الحد الفاصل بين النجاح والفشل.

```text
القيمة الفاشلة الأولية: x = 1000  (يفشل الاختبار، النطاق [0..=1000])
  ├── simplify()   -> 500  (يفشل)  -> نثبّت hi = 500 ونواصل التبسيط
  ├── simplify()   -> 250  (يفشل)  -> نثبّت hi = 250 ونواصل التبسيط
  ├── simplify()   -> 125  (ينجح!) -> complicate() يرفع lo = 126
  ├── complicate() -> 188  (يفشل)  -> نضيّق النطاق [126..=188]
  ...
  └── أصغر مثال مضاد: x = 128  (127 ينجح، 128 يفشل!)
```

لذلك إذا أنشأت استراتيجية `prop_map(|n| n * 2)` للأعداد الزوجية، يُقلّص `ValueTree` القيمة `n` ثم يضربها في `2` — فيستحيل أن يُجرّب التقليص عددًا فرديًا يكسر شرطك!

### 2. `impl Strategy<Value = T>` مقابل `BoxedStrategy<T>` و `SBoxedStrategy<T>`

| التوقيع | آلية التوجيه والتكلفة | متى تستخدمه؟ |
| --- | --- | --- |
| **`impl Strategy<Value = T>`** | توجيه ساكن (`Static Dispatch`) بلا `Heap` وقابل للتضمين | الخيار الافتراضي عندما ترجع جميع الفروع نفس النوع الملموس |
| **`BoxedStrategy<T>`** (`.boxed()`) | محو نوع (`Arc<dyn Strategy<...>>`) بلا `Send + Sync` | عند تفرّع `if`/`match` بأنواع مختلفة أو **الاستراتيجيات العودية** (شجرة النحو المجردة `AST` / `JSON`) |
| **`SBoxedStrategy<T>`** (`.sboxed()`) | مثل `BoxedStrategy<T>` مع قيد `Send + Sync` | عندما تحتاج تمرير الاستراتيجية عبر الخيوط |

```rust
// [خارجي: يتطلب حزمة proptest في dev-dependencies]
use proptest::prelude::*;

fn valid_port() -> impl Strategy<Value = u16> {
    prop_oneof![Just(80u16), Just(443u16), 1024u16..=65535u16]
}
```

**شرح خطوةً بخطوة:**
1. تجمع `prop_oneof!` المنافذ القياسية (`80` و `443`) مع نطاق المنافذ غير المميّزة (`1024..=65535`) في استراتيجية واحدة.
2. إرجاع `impl Strategy<Value = u16>` يبقي التوجيه ساكنًا بلا تخصيص `Heap` لأن نوع المخرَج موحّد.

### 3. ملفات التراجع (`proptest-regressions/`) وتكوين CI

عند فشل اختبار `proptest!`، يطبع أصغر مدخل فاشل (`minimal failing input: x = 128`) ويحفظ بذرته في ملف داخل **`proptest-regressions/`** بجانب ملف المصدر (`cc 4a9f1c2e... # shrinks to x = 128`).

- في كل `cargo test` لاحق، يقرأ `proptest` ملف البذور أولًا ويُعيد اختبارها قبل توليد حالات جديدة — فيتحول الاكتشاف العشوائي إلى **اختبار تراجع حتمي دائم**.
- أدخل ملفات `proptest-regressions/` في Git، وارفَع عدد الحالات في CI الليلي عبر `PROPTEST_CASES=4096 cargo test` أو `ProptestConfig::with_cases(4096)`.

### 4. حدود فك الترميز المغلق على الفشل (`Fail-Closed RLE Decoding`)

في ترميز طول التكرار (`RLE`) يمكن لمدخل صغير من أزواج `(byte, 255)` أن يتضخّم لمئات أضعاف حجمه (قنبلة فك ضغط). لذلك احسب الطول الناتج أولًا بـ `checked_add` وارفض تجاوز `max_output` أو فيضان `usize` عبر `RleDecodeError` **قبل** أي تخصيص `Vec::with_capacity`:

```rust
#[derive(Debug, PartialEq, Eq)]
enum RleDecodeError {
    OutputTooLarge { max_output: usize },
    LengthOverflow,
}
fn checked_decoded_len(runs: &[(u8, u8)], max_output: usize) -> Result<usize, RleDecodeError> {
    runs.iter().try_fold(0usize, |acc, &(_, cnt)| {
        let next = acc.checked_add(usize::from(cnt)).ok_or(RleDecodeError::LengthOverflow)?;
        (next <= max_output).then_some(next).ok_or(RleDecodeError::OutputTooLarge { max_output })
    })
}
let err = Err(RleDecodeError::OutputTooLarge { max_output: 256 });
assert_eq!(checked_decoded_len(&[(0xFF, 200), (0xEE, 200)], 256), err);
```

**شرح خطوةً بخطوة:**
1. تجمع `try_fold` أطوال المقاطع عبر `checked_add` لتكتشف أي فيضان حسابي (`LengthOverflow`) قبل وقوعه.
2. إذا تجاوز المجموع التراكمي `next` الحد `max_output` (`256`)، تعيد الدالة `Err(RleDecodeError::OutputTooLarge)` فورًا قبل أي تخصيص ذاكرة.

### 5. تطبيق `verify_trace` المرجعي الكامل على `RingBuffer<N>`

للدمج المباشر داخل وحدات الاختبار في مشروعك، تجمع دالة `verify_trace` التالية بين `RingBuffer<N>` والنموذج المرجعي `VecDeque` مع التحقق من تطابق كل `Push` و `Pop` والطول بعد كل عملية:

نبدأ بتنفيذ الطابور الحلقي الثابت السعة `RingBuffer<N>` مع حراسة `const { assert!(N > 0); }` والتحقّق من الالتفاف الأساسي:

```rust
struct RingBuffer<const N: usize> {
    buf: [u8; N],
    head: usize,
    len: usize,
}
fn push<const N: usize>(rb: &mut RingBuffer<N>, val: u8) -> bool {
    const { assert!(N > 0, "N must be > 0"); }
    let true = rb.len < N else { return false; };
    rb.buf[(rb.head + rb.len) % N] = val;
    rb.len += 1;
    true
}
let mut rb = RingBuffer { buf: [0; 2], head: 0, len: 0 };
assert!(push(&mut rb, 9) && rb.buf[0] == 9);
```

**شرح خطوةً بخطوة:**
1. تفرض `const { assert!(N > 0); }` وقت الترجمة ألا تكون السعة صفرًا فتمنع القسمة على صفر في `% N`.
2. تدفع `push` العناصر حلقيًا وتُعيد `false` عند الامتلاء دون أي تخصيص على الكومة.

ثم نربط سلسلة العمليات (`Some(v)` للدفع و`None` للسحب) بنموذج مرجعي (`VecDeque`) داخل `verify_trace` للتحقق من التطابق بعد كل عملية (والتنفيذ الكامل في [`examples/level-12-verification/src/queue.rs`](../examples/level-12-verification/src/queue.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-12-verification`):

```rust
use std::collections::VecDeque;
fn verify_trace<const N: usize>(ops: &[Option<u8>]) {
    let (mut buf, mut head, mut len, mut model) = ([0u8; N], 0, 0, VecDeque::with_capacity(N));
    for &op in ops {
        if let Some(v) = op && len < N {
            buf[(head + len) % N] = v;
            (len, _) = (len + 1, model.push_back(v));
        } else if op.is_none() && len > 0 {
            assert_eq!(Some(buf[head]), model.pop_front());
            (head, len) = ((head + 1) % N, len - 1);
        }
        assert_eq!(len, model.len());
    }
}
verify_trace::<3>(&[Some(10), Some(20), Some(30), None, Some(50), None]);
```

**شرح خطوةً بخطوة:**
1. تطبق `verify_trace::<N>` كل عملية من `ops: &[Option<u8>]` (`Some(v)` للدفع و`None` للسحب) بالتوازي على المخزن الحلقي `(buf, head, len)` وعلى النموذج المرجعي `VecDeque` بالسعة نفسها.
2. تتحقّق بعد كل عملية من تطابق القيم المسحوبة (`Some(buf[head]) == model.pop_front()`) وبقاء `len == model.len()`، فتكشف أي خلل التفاف في الفهارس فورًا.

---

- الاختبار الخصائصي (`proptest`) يختبر **قواعد رياضية عامة** (Roundtrip، Idempotence، Oracle/Model، Stateful Traces) ويجب توزين القيم الحدية فيه بـ `prop_oneof!` لأن `any::<T>()` سحب عشوائي منتظم.
- فضّل التوليد الإنشائي (`prop_map`/`prop_flat_map`) على `prop_filter`، واستخدم `impl Strategy` افتراضيًا ولا تلجأ إلى `BoxedStrategy` إلا للفروع غير المتجانسة أو الاستراتيجيات العودية.
- تقليص **`ValueTree`** يحفظ ثوابت الاستراتيجية ويحفظ البذور في **`proptest-regressions/`** لتحويل الاكتشاف العشوائي إلى اختبار تراجع حتمي دائم في CI.

**المصادر:** [توثيق `proptest` (Proptest Book)](https://proptest-rs.github.io/proptest/intro.html)، [High Assurance Rust](https://highassurance.rs/)، [Effective Rust](https://effective-rust.com/) | **السابق:** [11.5 أمن سلسلة التوريد المتقدم والمراقبة الموزَّعة](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md) | **التالي:** [12.2 فحص النماذج المحدود بـ **Kani** (`Bounded Model Checking`)](02-bounded-model-checking-kani.md) | **الدليل:** [دليل المستوى](./README.md)
