# 12.1 الاختبار الخصائصي (`Property-Based Testing` مع `proptest`)

الاختبار التقليدي يتحقق من مثال واحد اخترته بيدك (`encode(0) == ...`)؛ فإن اختبأت العلة في قيمة أخرى أفلتت إلى الإنتاج. **الاختبار الخصائصي (`Property-Based Testing`)** عبر **`proptest`** يقلب المعادلة: تكتب **قاعدة عامة (`Property` / `Invariant`)** يجب أن تصحّ لكل المدخلات، فيولّد المحرّك مئات الحالات العشوائية، وعند أول فشل يُقلّصه تلقائيًا (**`Shrinking`**) إلى **أصغر مثال مضاد** يكشف العلة في ثوانٍ.

**خريطة الدرس:** برنامج عملي قصير يكشف خطأ ترميز ويقلّصه إلى أصغر مثال مضاد ← بناء أول اختبار `proptest!` وتوزين القيم الحدية ← مُركِّبات الاستراتيجيات الإنشائية (`prop_map` و `prop_flat_map` و `prop_oneof!`) ← الاختبار المبني على نموذج لحالة داخلية (`RingBuffer` مقابل `VecDeque`) ← أشهر 4 خصائص رياضية ← ملحق التحصين المتقدّم للإنتاج (`ValueTree`، `BoxedStrategy`، `proptest-regressions/`، وفك ترميز RLE المغلق على الفشل).

## مثال عملي: اكتشاف مثال مضاد وتقليصه تلقائيًا

قبل أي مصطلحات متقدمة، لنشغّل برنامجًا قصيرًا يختبر **خاصية الرحلة الكاملة (`Roundtrip`)** — أي أن فكّ الترميز يعيد القيمة الأصلية (`decode(encode(x)) == x`). ينجح الاختبار الساذج عند `0` لأن بايتاته متماثلة، لكنه يفشل عند `1000`، فيُقلّصه البحث الثنائي تلقائيًا إلى أصغر مثال مضاد (`1`):

```rust
fn encode_u32(v: u32) -> [u8; 4] { v.to_be_bytes() }
fn decode_buggy(b: [u8; 4]) -> u32 { u32::from_le_bytes(b) } // خطأ: Little-Endian!

let mut hi = 1000u32; // قيمة عشوائية كسرت الخاصية
let mut lo = 0u32;    // قيمة تمرّ بالخاصية (0 متماثل!)
assert_eq!(decode_buggy(encode_u32(lo)), lo);
assert_ne!(decode_buggy(encode_u32(hi)), hi);
while lo + 1 < hi {
    let mid = lo + (hi - lo) / 2;
    if decode_buggy(encode_u32(mid)) == mid { lo = mid; } else { hi = mid; }
}
println!("pass=0, fail=1000 -> shrunk minimal counterexample={hi}");
// pass=0, fail=1000 -> shrunk minimal counterexample=1
```

تأمّل الفكرة البسيطة وراء هذا السحر: لو اكتفيت باختبار وحدة على `0` لنجح البرنامج رغم أن ترتيب البايتات مقلوب؛ أما حين تختبر **خاصية عامة** وتقلّص أول فشل، يعطيك المحرّك فورًا الرقم **`1`** — أبسط مدخل يفضح العلة. الآن نبني كل فكرة من هذه الأفكار خطوةً بخطوة.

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

تخيّل أنك تكتب دالتين: واحدة للترميز الثنائي (`encode_u32`/`decode_u32`) وأخرى لتطبيع النصوص إلى معرّف رابط (`canonicalize_slug`). بدل التفكير في كل حالة يدويًا، نُعرّف **خاصيتين جبرتين**:

- **الرحلة الكاملة (`Roundtrip`):** ترميز أي قيمة ثم فكّها يعيد القيمة نفسها: `decode(encode(x)) == x`.
- **عدم التغيّر بالتكرار (`Idempotence`):** تطبيق التطبيع مرتين يطابق تطبيقه مرة واحدة: `f(f(x)) == f(x)`.

لنختبر الخاصيتين أولًا في Rust القياسي على عينات حدية ونصوص مشوّهة *(تذكير سريع: صياغة `::<T>` مثل `.collect::<Vec<_>>()` و`any::<u32>()` تمرّر النوع العام صراحةً؛ راجع [الدرس 1.1](../level-01-foundations/01-cargo-variables-and-types.md) و[الدرس 2.2](../level-02-domain-and-abstractions/02-generics-and-trait-bounds.md))*:

```rust
fn encode_u32(v: u32) -> [u8; 4] { v.to_be_bytes() }
fn decode_u32(b: [u8; 4]) -> u32 { u32::from_be_bytes(b) }

fn canonicalize_slug(s: &str) -> String {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join("-")
}

for x in [0u32, 1, 42, 0xDEAD_BEEF, u32::MAX] {
    assert_eq!(decode_u32(encode_u32(x)), x);
}
for sample in ["  Rust__2024!! ", "---Hello   World---", ""] {
    let once = canonicalize_slug(sample);
    assert_eq!(canonicalize_slug(&once), once); // Idempotence
}
println!("roundtrip & idempotence properties verified");
// roundtrip & idempotence properties verified
```

الآن نُسلّم توليد المدخلات لمكتبة **`proptest`**. قبل قراءة الكود، تعرّف على ثلاث لبنات أساسية:

- **الاستراتيجية (`Strategy`):** وصفٌ لكيفية توليد قيم عشوائية من نوع `T` وكيفية تقليصها عند الفشل؛ مثل `any::<u32>()` أو تعبير نمطي `"[a-z]{0,16}"`.
- **ماكرو `proptest!`:** يحوّل دالة الاختبار `(x in strategy)` إلى محرّك يولّد 256 حالة افتراضيًا ويُقلّص أي فشل تلقائيًا.
- **ماكرو `prop_assert_eq!`:** يُستخدم بدل `assert_eq!` لأنه يُرجع خطأ اختبار قابلًا للتقليص بدل إطلاق `panic!` غير مضبوط يقطع عملية التقليص.

**انتبه لخرافة شائعة:** فضاء `u32` يضم $2^{32} \approx 4.29 \times 10^9$ قيمة. عند سحب 256 عينة عشوائية منتظمة بـ `any::<u32>()`، احتمال ظهور `0` أو `u32::MAX` هو عمليًا **صفر** ($6 \times 10^{-8}$)! الحل هو توزين القيم الحدية صراحةً عبر **`prop_oneof!`**:

```rust
// [خارجي: يتطلب حزمة proptest في dev-dependencies]
use proptest::prelude::*;

fn encode_u32(v: u32) -> [u8; 4] { v.to_be_bytes() }
fn decode_u32(b: [u8; 4]) -> u32 { u32::from_be_bytes(b) }
fn canonicalize_slug(s: &str) -> String {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join("-")
}

fn boundary_weighted_u32() -> impl Strategy<Value = u32> {
    prop_oneof![
        1 => Just(0u32),
        1 => Just(1u32),
        1 => Just(u32::MAX - 1),
        1 => Just(u32::MAX),
        8 => any::<u32>(),
    ]
}

proptest! {
    #[test]
    fn roundtrip_any_u32(x in boundary_weighted_u32()) {
        prop_assert_eq!(decode_u32(encode_u32(x)), x);
    }

    #[test]
    fn canonicalize_slug_is_idempotent(s in "[a-zA-Z0-9_ \\t-]{0,32}") {
        let once = canonicalize_slug(&s);
        prop_assert_eq!(canonicalize_slug(&once), once);
    }
}
```

- **حزمة مرجعية للمقارنة بعد الحل:** اختبارات `proptest!` الحقيقية (`encode_u32`/`decode_u32`، `normalize_spaces`، و `rle_encode`/`rle_decode` مع `RleDecodeError` في [`src/lib.rs`](../examples/level-12-verification/src/lib.rs)، و `RingQueue` في [`src/queue.rs`](../examples/level-12-verification/src/queue.rs)) ضمن [`level-12-verification`](../examples/level-12-verification/).
- **مختبر البداية العملي (`Starter Lab` — ابدأ هنا):** طبّق `rle_encode`/`rle_decode`/`RleDecodeError` و `normalize_spaces` في [`ex-12-invariants`](../exercises/ex-12-invariants/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants`.

---

## 2. مُركِّبات الاستراتيجيات (`Strategy Combinators`): توليد مدخلات صالحة بنيويًا

قوة `proptest` ليست في توليد أرقام عشوائية خام، بل في **تركيب استراتيجيات تحترم شروط المجال (`Domain Invariants`)** كي لا تُهدر 99% من حالات الاختبار على مدخلات مرفوضة. الفكرة الذهبية هنا تُسمّى **التوليد الإنشائي (`Constructive Generation`)**: ابنِ المدخل الصالح بالتركيب بدل توليد عشوائي ثم رميه.

| المُركِّب | الوظيفة | متى تستخدمه؟ | سلوكه عند التقليص (`Shrinking`) |
| --- | --- | --- | --- |
| **`prop_map`** | تحويل حتمي `T -> U` بلا عشوائية إضافية | بناء هيكل أو زوج مرتّب `(a, b)` من حقول مستقلة | يُقلّص `T` ثم يعيد تطبيق الدالة؛ يحفظ الثابت دائمًا |
| **`prop_flat_map`** | توليد تابع: الاستراتيجية الثانية تعتمد على قيمة الأولى | توليد `Vec` ثم فهرس صالح `0..vec.len()` داخله | يُقلّص المولّدين معًا مع بقاء الفهرس داخل الحدود |
| **`prop_oneof!`** | اختيار موزون أو متساوٍ بين عدة استراتيجيات | بناء `enum` أو توزين القيم الحدية مع العشوائي | يُقلّص باتجاه الفرع الأسبق (ضع الأبسط أولًا!) |
| **`prop_filter`** | رفض القيم التي تخالف شرطًا (`Rejection Sampling`) | شروط نادرة جدًا بقبول `> 50%` (مثل `a != b`) | بطيء؛ كثرة الرفض تُسقط الاختبار بـ `Too many rejects` |

شاهد كيف يبني `prop_flat_map` متجهًا مع فهرس صالح داخله دون أي رفض، وكيف يرتّب `prop_map` زوجًا مختلفًا:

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

> **قاعدة ذهبية:** لتوليد `(a, b)` حيث `a <= b`، لا تستخدم `prop_filter` لرفض نصف الحالات؛ ولّد `(a, b)` ثم رتّبهما بـ `prop_map` — صفر حالات مرفوضة وتقليص أسرع بعشرات المرات.

---

## 3. الاختبار الخصائصي ذو الحالة (`Stateful / Model-Based Testing`)

الدوال النقية يسهل اختبارها بـ `Roundtrip`؛ لكن هياكل البيانات والأنظمة الحقيقية (طابور حلقي `RingBuffer`، مخزن `KV`، آلة بروتوكول) لها **حالة داخلية متغيرة** لا تظهر أخطاؤها إلا بعد **سلسلة عمليات متعاقبة** (مثل `Push -> Push -> Pop -> Push` عند التفاف المؤشر).

الحل هو **اختبار النموذج المرجعي (`Oracle / Model-Based Testing`)**:
1. عرّف تعدادًا للعمليات المسموحة: `enum Op { Push(u8), Pop }`.
2. شغّل نفس تسلسل العمليات خطوةً بخطوة على **النظام تحت الاختبار (`SUT` — طابورك السريع)** وعلى **نموذج مرجعي بسيط (`Model` — `VecDeque`)**.
3. تحقّق بعد **كل خطوة** من تطابق النتيجة والطول.

لنبنِ أولًا الطابور الحلقي `RingBuffer<const N: usize>` على مصفوفة مكدس ثابتة السعة، مع حراسة السعة الصفرية وقت الترجمة عبر `const { assert!(N > 0, ...); }` لأن باقي القسمة `% N` يطلق `panic!` عند `N == 0`.

ولنمط الالتفاف بلا قسمة الذي يدعم حتى `N == 0`، راجع `RingQueue` في [`examples/level-12-verification/src/queue.rs`](../examples/level-12-verification/src/queue.rs) ومختبر [`exercises/ex-12-invariants/src/lib.rs`](../exercises/ex-12-invariants/src/lib.rs) والدرس [12.5](05-capstone-principal-systems-architecture.md):

```rust
struct RingBuffer<const N: usize> {
    buf: [u8; N],
    head: usize,
    len: usize,
}

impl<const N: usize> RingBuffer<N> {
    fn new() -> Self {
        const { assert!(N > 0, "RingBuffer capacity N must be > 0"); }
        Self { buf: [0; N], head: 0, len: 0 }
    }

    fn push(&mut self, val: u8) -> bool {
        if self.len == N {
            return false;
        }
        self.buf[(self.head + self.len) % N] = val;
        self.len += 1;
        true
    }

    fn pop(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let val = self.buf[self.head];
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Some(val)
    }
}

let mut rb = RingBuffer::<2>::new();
assert!(rb.push(10) && rb.push(20) && !rb.push(30));
assert_eq!((rb.pop(), rb.push(30), rb.pop(), rb.pop()), (Some(10), true, Some(20), Some(30)));
```

الآن نطبّق دالة `verify_trace` التي تقارن `RingBuffer<N>` بالنموذج المرجعي `VecDeque` بعد كل عملية في التسلسل:

```rust
use std::collections::VecDeque;
struct RingBuffer<const N: usize> { buf: [u8; N], head: usize, len: usize }
impl<const N: usize> RingBuffer<N> {
    fn new() -> Self {
        const { assert!(N > 0, "N must be > 0"); }
        Self { buf: [0; N], head: 0, len: 0 }
    }
    fn push(&mut self, val: u8) -> bool {
        if self.len == N {
            return false;
        }
        self.buf[(self.head + self.len) % N] = val;
        self.len += 1;
        true
    }
    fn pop(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let val = self.buf[self.head];
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Some(val)
    }
}
#[derive(Debug, Clone, Copy)]
enum Op { Push(u8), Pop }

fn verify_trace<const N: usize>(ops: &[Op]) {
    let (mut sut, mut model) = (RingBuffer::<N>::new(), VecDeque::with_capacity(N));
    for &op in ops {
        match op {
            Op::Push(v) => {
                let ok = model.len() < N;
                if ok { model.push_back(v); }
                assert_eq!(sut.push(v), ok, "push mismatch on {v}");
            }
            Op::Pop => assert_eq!(sut.pop(), model.pop_front(), "pop mismatch"),
        }
        assert_eq!(sut.len, model.len(), "len invariant broken");
    }
}
let trace = [Op::Push(10), Op::Push(20), Op::Push(30), Op::Pop, Op::Push(50), Op::Pop];
verify_trace::<3>(&trace);
```

وعند ربط `verify_trace` بـ `proptest!` عبر `prop::collection::vec(op_strategy(), 0..128)`، إذا ظهر خطأ التفاف بعد 47 عملية عشوائية، يُقلّصه المحرّك تلقائيًا إلى أقصر تسلسل فاشل (3–5 عمليات فقط):

```rust
// [خارجي: يتطلب حزمة proptest في dev-dependencies]
#[cfg(test)]
mod tests {
    use super::{Op, verify_trace};
    use proptest::prelude::*;

    fn op_strategy() -> impl Strategy<Value = Op> {
        prop_oneof![
            3 => any::<u8>().prop_map(Op::Push),
            2 => Just(Op::Pop),
        ]
    }

    proptest! {
        #[test]
        fn ring_buffer_matches_model(ops in prop::collection::vec(op_strategy(), 0..128)) {
            verify_trace::<4>(&ops);
        }
    }
}
```

---

## 4. أشهر 4 خصائص رياضية تصمّم بها اختبارات `proptest`

| اسم الخاصية | الصيغة الرياضية | مثال عملي حقيقي |
| --- | --- | --- |
| **Roundtrip (الرحلة الكاملة)** | `decode(encode(x)) == x` | المحلّلات، التشفير، الضغط، التسلسل (`serde`) |
| **Idempotence (عدم التغيّر بالتكرار)** | `f(f(x)) == f(x)` | التطبيع، الترتيب (`sort`)، تنسيق النصوص |
| **Oracle / Model (المرجع القياسي)** | `fast_impl(x) == naive_model(x)` | مقارنة `RingBuffer` أو SIMD بنسخة بسيطة (`VecDeque`) |
| **Invariant Preservation (حفظ الثوابت)** | `len(sorted(v)) == len(v)` و `is_sorted` | الأشجار، الطوابير الحلقية، المخصّصات |

### خطأ قريب (Near-Miss)

قد تنجح اختبارات الوحدة اليدوية على قيمة متماثلة مثل الصفر وتُخفي خطأً فادحًا في ترتيب البايتات (`Endianness`)، لكن اختبار الخصائص يكشفه فورًا بأصغر مثال مضاد:

```rust
// ❌ [runtime] خلط ترتيب البايتات يكسر Roundtrip؛ ينجح الصفر ويفشل أصغر مثال مضاد (1)
fn encode_u32(v: u32) -> [u8; 4] { v.to_be_bytes() }
fn decode_u32_buggy(b: [u8; 4]) -> u32 { u32::from_le_bytes(b) } // خطأ: Little-Endian!

assert_eq!(decode_u32_buggy(encode_u32(0)), 0); // ينجح لأن [0, 0, 0, 0] متماثل!
assert_eq!(decode_u32_buggy(encode_u32(1)), 1); // يفشل وقت التشغيل: يعيد 16_777_216 بدل 1
```

**لماذا يفشل؟** المزج بين `to_be_bytes` و `from_le_bytes` يكسر `decode(encode(x)) == x`. الاختبار الساذج عند `0` ينجح لأن بايتاته متماثلة، لكن `proptest` يكتشف الكسر فورًا ويُقلّصه إلى **`1`** (الذي يُفكّ إلى `0x0100_0000`).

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
fn delta_encode(vals: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(vals.len());
    let mut prev = 0u16;
    for &v in vals {
        out.push(v.wrapping_sub(prev));
        prev = v;
    }
    out
}

fn delta_decode(deltas: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(deltas.len());
    let mut acc = 0u16;
    for &d in deltas {
        acc = acc.wrapping_add(d);
        out.push(acc);
    }
    out
}

let samples: [&[u16]; 5] = [
    &[],
    &[42],
    &[10, 12, 15, 15, 20],
    &[u16::MAX - 1, u16::MAX, 0, 1],
    &[500, 100, 60_000, 0],
];
for sample in samples {
    let enc = delta_encode(sample);
    assert_eq!(enc.len(), sample.len());
    assert_eq!(delta_decode(&enc), sample);
}
println!("delta roundtrip & length invariants ok");
// delta roundtrip & length invariants ok
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

بعد إتقان كتابة الخصائص والاستراتيجيات، يغطّي هذا الملحق أربع آليات متقدّمة لتشغيل `proptest` في مشاريع الأنظمة الحرجة وخطوط CI.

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
| **`BoxedStrategy<T>`** (`.boxed()`) | محو نوع (`Arc<dyn Strategy<...>>`) بلا `Send + Sync` | عند تفرّع `if`/`match` بأنواع مختلفة أو **الاستراتيجيات العودية** (AST/JSON) |
| **`SBoxedStrategy<T>`** (`.sboxed()`) | مثل `BoxedStrategy<T>` مع قيد `Send + Sync` | عندما تحتاج تمرير الاستراتيجية عبر الخيوط |

```rust
// [خارجي: يتطلب حزمة proptest في dev-dependencies]
use proptest::prelude::*;

fn valid_port() -> impl Strategy<Value = u16> {
    prop_oneof![Just(80u16), Just(443u16), 1024u16..=65535u16]
}
```

### 3. ملفات التراجع (`proptest-regressions/`) وتكوين CI

عند فشل اختبار `proptest!`، يطبع أصغر مدخل فاشل (`minimal failing input: x = 128`) ويحفظ بذرته في ملف داخل **`proptest-regressions/`** بجانب ملف المصدر (`cc 4a9f1c2e... # shrinks to x = 128`).

- في كل `cargo test` لاحق، يقرأ `proptest` ملف البذور أولًا ويُعيد اختبارها قبل توليد حالات جديدة — فيتحول الاكتشاف العشوائي إلى **اختبار تراجع حتمي دائم**.
- أدخل ملفات `proptest-regressions/` في Git، وارفَع عدد الحالات في CI الليلي عبر `PROPTEST_CASES=4096 cargo test` أو `ProptestConfig::with_cases(4096)`.

### 4. حدود فك الترميز المغلق على الفشل (`Fail-Closed RLE Decoding`)

في ترميز طول التكرار (`RLE`) يمكن لمدخل صغير من أزواج `(byte, 255)` أن يتضخّم لمئات أضعاف حجمه (قنبلة فك ضغط). لذلك احسب الطول الناتج أولًا بـ `checked_add` وارفض تجاوز `max_output` أو فيضان `usize` عبر `RleDecodeError` **قبل** أي تخصيص `Vec::with_capacity`:

```rust
#[derive(Debug, PartialEq, Eq)]
enum RleDecodeError { OutputTooLarge { max_output: usize }, LengthOverflow }

fn checked_decoded_len(runs: &[(u8, u8)], max_output: usize) -> Result<usize, RleDecodeError> {
    runs.iter().try_fold(0usize, |acc, &(_, cnt)| {
        let next = acc.checked_add(usize::from(cnt)).ok_or(RleDecodeError::LengthOverflow)?;
        if next > max_output {
            Err(RleDecodeError::OutputTooLarge { max_output })
        } else {
            Ok(next)
        }
    })
}

assert_eq!(
    checked_decoded_len(&[(0xFF, 200), (0xEE, 200)], 256),
    Err(RleDecodeError::OutputTooLarge { max_output: 256 }),
);
```

---

- الاختبار الخصائصي (`proptest`) يختبر **قواعد رياضية عامة** (Roundtrip، Idempotence، Oracle/Model، Stateful Traces) ويجب توزين القيم الحدية فيه بـ `prop_oneof!` لأن `any::<T>()` سحب عشوائي منتظم.
- فضّل التوليد الإنشائي (`prop_map`/`prop_flat_map`) على `prop_filter`، واستخدم `impl Strategy` افتراضيًا ولا تلجأ إلى `BoxedStrategy` إلا للفروع غير المتجانسة أو الاستراتيجيات العودية.
- تقليص **`ValueTree`** يحفظ ثوابت الاستراتيجية ويحفظ البذور في **`proptest-regressions/`** لتحويل الاكتشاف العشوائي إلى اختبار تراجع حتمي دائم في CI.

**المصادر:** [توثيق `proptest` (Proptest Book)](https://proptest-rs.github.io/proptest/intro.html)، [High Assurance Rust](https://highassurance.rs/)، [Effective Rust](https://effective-rust.com/) | **السابق:** [11.5 أمن سلسلة التوريد المتقدم والمراقبة الموزَّعة](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md) | **التالي:** [12.2 فحص النماذج المحدود بـ **Kani** (`Bounded Model Checking`)](02-bounded-model-checking-kani.md) | **الدليل:** [دليل المستوى](./README.md)
