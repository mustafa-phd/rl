# 12.1 الاختبار الخصائصي (`Property-Based Testing` مع `proptest`)

الاختبار التقليدي يتحقق من مثال واحد اخترته أنت (`encode(5) == ...`)؛ أما **الاختبار الخصائصي (`Property-Based Testing`)** عبر **`proptest`** فيتحقق من **قاعدة رياضية عامة (`Invariant` / `Property`)** عبر مئات أو آلاف المدخلات العشوائية المولَّدة باستراتيجيات مُركَّبة (`Strategies`)، وعند اكتشاف فشل يُقلّصه تلقائيًا (**Shrinking**) عبر شجرة قيم (`ValueTree`) إلى **أصغر مثال مضاد** ويحفظ بذرته لإعادة التشغيل الحتمي في CI.

**خريطة الدرس:** سنبدأ بتفكيك عامل Turbofish (`::<T>`) ثم نطبّق خاصيتي `Roundtrip` و `Idempotence` في مثال قابل للتشغيل، وبعدها نؤسّس لاستراتيجيات `proptest` (`impl Strategy<Value = T>`، `BoxedStrategy<T>`، و `proptest!`) ونصحّح الخرافة الشائعة حول تغطية `any::<u32>()` للقيم الحدية.

بعدها نغوص في مُركِّبات الاستراتيجيات (`prop_map`, `prop_flat_map`, `prop_filter`, `prop_oneof!`)، وبنية التقليص الداخلية `ValueTree`، وبذور التراجع `proptest-regressions/`، وأخيرًا **الاختبار الخصائصي ذو الحالة (`Stateful / Model-Based Testing`)**.

**حدود الملكية والترابط المنهجي:**

- **نطاق هذا الدرس (`12.1`):** يبني فوق اختبارات الوحدة والتكامل و`rustdoc` في [3.3 الاختبارات، المحاكاة، والتوثيق](../level-03-tooling-errors-testing-macros/03-testing-and-documentation.md) ليتخصص في **الاختبار الخصائصي (`proptest`)** وتوليد المدخلات وتقليص الأمثلة المضادة (`Shrinking`).
- **الاختبار العشوائي بالتغطية:** مرجع `cargo-fuzz`/`AFL++` ودمجه مع المعقّمات في [9.4 الاختبار العشوائي وتحصين سلسلة التوريد](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md).

```text
  طيف الضمان الرياضي في المستوى 12 (Verification Spectrum):

  [Unit Tests] ──► [proptest / Fuzz] ──► [Kani (BMC)] ──► [Verus / Creusot]
  أمثلة يدوية      آلاف العينات +        100% ضمن حد      برهان استنتاجي
  (تغطية ضيقة)     Shrinking حتمي        unwind(N)        لكل N إلى ما لا نهاية
                   (نبدأ هنا: 12.1)      (درس 12.2)       (درس 12.3)
```

## التأسيس التدريجي: التحويل الثنائي وعامل Turbofish قبل بناء الخاصية

قبل دمج خاصيتي `Roundtrip` و `Idempotence` في مثال واحد، لنبنِ كل لبنة وحدها في أبسط صورة:

### اللبنة 1: التحويل الثنائي القياسي (`to_be_bytes` / `from_be_bytes`) وخاصية `Roundtrip`

تُحوّل `to_be_bytes` العدد `u32` إلى مصفوفة ثابتة `[u8; 4]` بترتيب Big-Endian وتعيده `from_be_bytes` بلا أي `unsafe` ولا تخصيص كومة. وبذلك تصبح خاصية الرحلة الكاملة (`Roundtrip`) علاقة رياضية بسيطة: `decode(encode(x)) == x`:

```rust
let original: u32 = 0xDEAD_BEEF;
let bytes: [u8; 4] = original.to_be_bytes();
assert_eq!(u32::from_be_bytes(bytes), original);
```

### اللبنة 2: عامل Turbofish (`::<Vec<_>>`) وخاصية التكرار المتكافئ (`Idempotence`)

في `.collect::<Vec<_>>()` و `any::<u32>()` تُرجع الدالة نوعًا عامًا لا يظهر في معاملاتها؛ لذا نمرّر معامل النوع صراحةً بـ `::<T>`، وتطلب الشرطة السفلية `_` استنتاج نوع العنصر تلقائيًا.

أما خاصية **`Idempotence`** فتعني أن تطبيق التطبيع مرتين يطابق تطبيقه مرة واحدة (`f(f(x)) == f(x)`):

```rust
let parts = "Rust  2024".split_whitespace().collect::<Vec<_>>();
let joined = parts.join("-").to_ascii_lowercase();
assert_eq!(joined, "rust-2024");
assert_eq!(joined.to_ascii_lowercase(), joined); // Idempotence
```

الآن نجمع الخاصيتين في مثال عملي يتحقق من `Roundtrip` و `Idempotence` على قيم حدية ونصوص مشوّهة:

## مثال عملي: التحقق من خاصية الرحلة الكاملة (`Roundtrip`) والاتساق (`Idempotence`)

نختبر في النموذج التالي خاصيتين أساسيتين للترميز الثنائي: عودة القيمة الأصلية بعد `encode -> decode` (`Roundtrip`)، وثبات النتيجة عند تكرار التطبيع (`Idempotence`):

```rust
// ترميز وفك ترميز بسيط لرقم u32 إلى 4 بايتات Big-Endian
fn encode_u32(v: u32) -> [u8; 4] { v.to_be_bytes() }
fn decode_u32(b: [u8; 4]) -> u32 { u32::from_be_bytes(b) }

// دالة تطبيع (Idempotent): تحوّل أي نص إلى معرّف URL قياسي (slug)، وتطبيقها مرتين يطابق تطبيقها مرة واحدة
fn canonicalize_slug(s: &str) -> String {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .map(|part| part.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join("-")
}

// 1) خاصية Roundtrip: decode(encode(x)) == x لكل القيم المختبرة
for x in [0u32, 1, 42, 0xDEAD_BEEF, u32::MAX] {
    assert_eq!(decode_u32(encode_u32(x)), x);
}

// 2) خاصية Idempotence: f(f(x)) == f(x)
for sample in ["  Rust__2024!! ", "---Hello   World---", ""] {
    let once = canonicalize_slug(sample);
    let twice = canonicalize_slug(&once);
    assert_eq!(once, twice);
}
println!("roundtrip & idempotence properties verified");
// roundtrip & idempotence properties verified
```

### بناء استراتيجيات `proptest`: `impl Strategy` و `BoxedStrategy` و `proptest!`

قبل كتابة أول اختبار `proptest!`، اربط تراكيب الاستراتيجيات التالية بما يفعله المترجم فعليًا:

- **ماكرو `proptest!` و `prop_assert_eq!`:** يُحوّل `proptest!` كل دالة اختبار ذات معاملات `(x in strategy)` إلى محرّك تشغيل يولّد مئات الحالات العشوائية (256 افتراضيًا) ويُقلّص أي فشل تلقائيًا. ونستخدم `prop_assert_eq!` بدل `assert_eq!` لأنها تُرجع خطأ اختبار قابلًا للتقليص بدل إطلاق `panic!` غير مضبوط يقطع تتبّع `ValueTree`.
- **`impl Strategy<Value = T>` (إرجاع نوع معتم بتوجيه ساكن — `RPIT`):** عندما تكتب دالة مساعدة تُركّب استراتيجيات:
  ```rust
  // [خارجي: يتطلب حزمة proptest في dev-dependencies]
  use proptest::prelude::*;

  fn valid_port() -> impl Strategy<Value = u16> {
      prop_oneof![Just(80u16), Just(443u16), 1024u16..=65535u16]
  }
  ```
  النوع الفعلي الناتج من `prop_oneof!` متداخل وطويل (مثل `TupleUnion<...>`). بكتابة `impl Strategy<Value = u16>` تُخفي هذا النوع المعقّد مع الاحتفاظ بـ **التوجيه الساكن (`Static Dispatch`)**: صفر تخصيص على الكومة (`Heap`)، وقابلية كاملة للتضمين (`Inlining`). لكن بشرط صارم: يجب أن ترجع **جميع فروع الدالة نفس النوع الملموس الواحد**.
- **`BoxedStrategy<T>` و `SBoxedStrategy<T>` (نوعان ممحوّان بتوجيه ديناميكي — `Type Erasure`):** `BoxedStrategy<T>` هو غلاف حول `Arc<dyn Strategy<Value = T, Tree = BoxedVT<T>>>` (تحصل عليه عبر `.boxed()`) ولا يشترط `Send + Sync`؛ وإذا احتجت إرسال الاستراتيجية عبر الخيوط فاستخدم `.sboxed()` للحصول على `SBoxedStrategy<T>` الذي يغلّف `Arc<dyn Strategy<Value = T, Tree = BoxedVT<T>> + Send + Sync>`. تلجأ إلى محو النوع في حالتين فقط:
  1. عندما تتفرّع الدالة (`if` / `match`) لإرجاع استراتيجيات من أنواع مختلفة (مثل `Just(...)` في فرع و `0..100` في فرع آخر).
  2. عندما تبني **استراتيجية عودية (`Recursive Strategy`)** لشجرة AST أو JSON؛ لأن النوع الساكن العودي سيكون حجمه لا نهائيًا وقت الترجمة.

### اختبار خصائصي حقيقي بـ `proptest!` وتصحيح تغطية القيم الحدية

توزّن استراتيجية `prop_oneof!` القيم الحدية الصعبة (`0`، `u32::MAX`، والقيم المتطرفة) جنبًا إلى جنب مع التوزيع العشوائي المنتظم داخل ماكرو `proptest!`:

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

// استراتيجية موزونة تضمن زيارة الحواف الحرجة (0، 1، u32::MAX) مع تغطية عشوائية شاملة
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
    // تنبيه دقيق: any::<u32>() يستخدم سحبًا عشوائيًا منتظمًا (Uniform Random Sampling) على 0..=u32::MAX؛
    // لذلك لا يضمن أبدًا توليد 0 أو u32::MAX ضمن 256 حالة افتراضية دون توزين صريح عبر prop_oneof!
    #[test]
    fn roundtrip_any_u32(x in boundary_weighted_u32()) {
        prop_assert_eq!(decode_u32(encode_u32(x)), x);
    }

    // استراتيجية تعبير نمطي (Regex Strategy) لتوليد نصوص متنوعة واختبار Idempotence
    #[test]
    fn canonicalize_slug_is_idempotent(s in "[a-zA-Z0-9_ \\t-]{0,32}") {
        let once = canonicalize_slug(&s);
        prop_assert_eq!(canonicalize_slug(&once), once);
    }
}
```

> **لماذا لا يكفي `any::<u32>()` وحده للقيم الحدية؟** فضاء `u32` يحوي $2^{32} = 4{,}294{,}967{,}296$ قيمة. عند سحب 256 عينة عشوائية منتظمة (`Uniform Sampling`)، احتمال ظهور `0` أو `u32::MAX` هو تقريبًا $256 / 2^{32} \approx 6 \times 10^{-8}$ — عمليًا **صفر**! لذلك يقرن المهندسون `any::<T>()` بـ `prop_oneof!` لتوزين القيم الحدية صراحةً عند اختبار المحلّلات والعمليات الحسابية.

### حدود فك الترميز المغلق على الفشل (`Fail-Closed RLE Decoding`)

في ترميز طول التكرار (`RLE`) يمكن لمدخل صغير من أزواج `(byte, 255)` أن يتضخّم إلى مئات أضعاف حجمه (قنبلة فك ضغط). لذلك يجب حساب الطول الناتج أولًا بـ `checked_add` ورفض تجاوز السقف `max_output` أو فيضان `usize` عبر `RleDecodeError` **قبل** أي تخصيص على الكومة (`Vec::with_capacity`) ودون `.expect()`:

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

- **حزمة مرجعية للمقارنة بعد الحل:** اختبارات `proptest!` الحقيقية (`encode_u32`/`decode_u32`، `normalize_spaces`، و `rle_encode`/`rle_decode` مع `RleDecodeError` في [`src/lib.rs`](../examples/level-12-verification/src/lib.rs)، و `RingQueue` في [`src/queue.rs`](../examples/level-12-verification/src/queue.rs)) ضمن [`level-12-verification`](../examples/level-12-verification/) عبر `cargo test --manifest-path examples/Cargo.toml -p level-12-verification`.
- **مختبر البداية العملي (`Starter Lab` — ابدأ هنا):** طبّق خصائص الرحلة الكاملة وفك الترميز المحدود وعدم التغيّر بالتكرار (`rle_encode`/`rle_decode`/`RleDecodeError` و`normalize_spaces`) في [`ex-12-invariants`](../exercises/ex-12-invariants/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants`.

### خطأ قريب (Near-Miss)

قد تنجح اختبارات الوحدة اليدوية على قيمة واحدة متماثلة مثل الصفر وتُخفي خطأً فادحًا في ترتيب البايتات (`Endianness`)، لكن اختبار الخصائص يكشفه فورًا بأصغر مثال مضاد:

```rust
// ❌ [runtime] خلط ترتيب البايتات يكسر خاصية Roundtrip؛ ينجح الصفر ويفشل أصغر مثال مضاد (1)
fn encode_u32(v: u32) -> [u8; 4] { v.to_be_bytes() }
// خطأ: Little-Endian بدل Big-Endian!
fn decode_u32_buggy(b: [u8; 4]) -> u32 {
    u32::from_le_bytes(b)
}

assert_eq!(decode_u32_buggy(encode_u32(0)), 0); // مثال ساذج ينجح لأن [0, 0, 0, 0] متماثل!
assert_eq!(decode_u32_buggy(encode_u32(1)), 1); // يفشل وقت التشغيل: يعيد 16_777_216 بدل 1
```

**لماذا يفشل؟** المزج بين `to_be_bytes` و `from_le_bytes` يكسر خاصية الرحلة الكاملة (`decode(encode(x)) == x`). الاختبار الساذج عند `0` ينجح لأن بايتاته متماثلة، لكن `proptest` يكتشف الكسر فورًا ويُقلّص أي مدخل فاشل إلى أصغر مثال مضاد **`1`** (الذي يُفك ترميزه إلى `0x0100_0000`).

---

## مُركِّبات الاستراتيجيات (`Strategy Combinators`): كيف تبني مدخلات صالحة بنيويًا؟

قوة `proptest` ليست في توليد أرقام عشوائية، بل في **تركيب استراتيجيات تحترم ثوابت المجال (`Domain Invariants`)** كي لا تُهدر 99% من حالات الاختبار على مدخلات مرفوضة:

| المُركِّب | الوظيفة والتكلفة | متى تستخدمه؟ | كيف يتصرف عند التقليص (`Shrinking`)؟ |
| --- | --- | --- | --- |
| **`prop_map`** | تحويل حتمي `T -> U` بلا عشوائية إضافية | بناء هيكل أو `Newtype` من حقول مستقلة (`(a, b).prop_map(...)`) | يُقلّص المدخل الأصلي `T` ثم يعيد تطبيق الدالة؛ يحافظ تلقائيًا على الثابت |
| **`prop_flat_map`** | توليد متسلسل تابع: الاستراتيجية الثانية تعتمد على قيمة الأولى | حقل يعتمد على حقل آخر (مثل توليد `vec` ثم توليد فهرس صالح `0..vec.len()`) | يُقلّص المولّد الأول والثاني معًا مع بقاء الفهرس داخل الحدود دائمًا |
| **`prop_oneof!`** | اختيار عشوائي (موزون أو متساوٍ) بين عدة استراتيجيات | بناء `enum`، أو توزين الحواف الحرجة (`0`, `MAX`) مع العشوائي | يُقلّص باتجاه الفرع الأسبق في القائمة (ضع الحالات الأبسط أولًا!) |
| **`prop_filter`** | رفض القيم التي لا تحقق شرطًا معينًا (`Rejection Sampling`) | شروط نادرة جدًا يسهل تحققها (> 50% قبول)، مثل `a != b` | **مكلف وخطر:** يبطئ التقليص؛ وإذا تجاوزت الرفضات الحد المسموح يُسقط `TestRunner` الاختبار بـ `TestError::Abort("Too many local rejects")` أو `TestError::Abort("Too many global rejects")`! |

```rust
// [خارجي: يتطلب حزمة proptest في dev-dependencies]
use proptest::prelude::*;

// مثال مُركَّب: توليد شريحة غير فارغة + فهرس مضمون أنه داخل حدودها عبر prop_flat_map
fn vec_and_valid_index() -> impl Strategy<Value = (Vec<u32>, usize)> {
    prop::collection::vec(any::<u32>(), 1..=32)
        .prop_flat_map(|v| {
            let len = v.len();
            // Just(v) يُبقي المتجه، والنطاق 0..len يعتمد ديناميكيًا على طوله
            (Just(v), 0..len)
        })
}

// مثال prop_map + prop_filter الآمن (احتمال القبول شبه 100%): زوج مرتّب مختلف (lo < hi)
fn distinct_sorted_pair() -> impl Strategy<Value = (u16, u16)> {
    (any::<u16>(), any::<u16>())
        .prop_filter("values must differ", |(a, b)| a != b)
        .prop_map(|(a, b)| if a < b { (a, b) } else { (b, a) })
}
```

> **قاعدة هندسية ذهبية:** كلما أمكنك بناء الشرط **إنشائيًا (`Constructive Generation`)** عبر `prop_map` أو `prop_flat_map`، افعل ذلك وتجنّب `prop_filter`. مثلًا لتوليد زوج `(a, b)` حيث `a <= b`، لا تكتب `(any::<u32>(), any::<u32>()).prop_filter(..., |(a, b)| a <= b)` بل ولّد `(a, b)` ثم رتبّهما بـ `prop_map` — صفر حالات مرفوضة وتقليص أسرع بعشرات المرات!

---

## كيف يعمل التقليص (`ValueTree` Shrinking) من الداخل؟

يمتاز `proptest` عن `quickcheck` بمعمارية جوهرية تُسمّى **`ValueTree`**:
- في `quickcheck` التقليدي، يرتبط التقليص بـ **النوع** (`impl Arbitrary for T`)؛ لذا إذا ولّدت عددًا زوجيًا مخصّصًا، قد يكسر التقليص شرط الزوجية ويجرّب أعدادًا فردية غير صالحة!
- في `proptest`، يرتبط التقليص بـ **الاستراتيجية (`Strategy`)**: كل استدعاء لـ `Strategy::new_tree(&mut runner)` يُنتج شجرة كسولة (`ValueTree`) تحمل القيمة الحالية وطريقة تبسيطها عبر ثلاث عمليات:
  1. **`current()`**: تُعيد القيمة المولَّدة حاليًا لتمريرها للاختبار.
  2. **`simplify()`**: تحاول خطوة تبسيط أصغر (مثل تصغير عدد عبر بحث ثنائي باتجاه `0`، أو حذف عنصر من `Vec`) وتُعيد `true` إن أمكن التبسيط.
  3. **`complicate()`**: إذا نجح الاختبار بعد التبسيط (أي أن القيمة الأبسط لم تعد تُظهر العلة!)، تتراجع خطوة واحدة وتضيّق مجال البحث الثنائي نحو الحد الفاصل بين الفشل والنجاح.

```text
القيمة الفاشلة الأولية: x = 1000  (يفشل الاختبار، النطاق [0..=1000])
  ├── simplify()   -> 500  (يفشل الاختبار)  -> نثبّت hi = 500 ونواصل التبسيط
  ├── simplify()   -> 250  (يفشل الاختبار)  -> نثبّت hi = 250 ونواصل التبسيط
  ├── simplify()   -> 125  (ينجح الاختبار!) -> complicate() يرفع lo = 126 ويعيد التموضع
  ├── complicate() -> 188  (يفشل الاختبار)  -> نضيّق النطاق [126..=188] عبر simplify()
  ...
  └── أصغر مثال مضاد: x = 128  (127 ينجح، 128 يفشل!)
```

بسبب هذا التصميم، إذا أنشأت استراتيجية `prop_map(|n| n * 2)` للأعداد الزوجية، فإن `ValueTree` تُقلّص `n` ثم تعيد ضربه في `2` — فيستحيل أن يولّد التقليص عددًا فرديًا أبدًا!

### ملفات التراجع (`proptest-regressions/`) وإعادة التشغيل الحتمي في CI

عندما يفشل اختبار `proptest!`، يطبع السطر:
`minimal failing input: x = 128`
ويُنشئ تلقائيًا ملف بذور داخل مجلد **`proptest-regressions/`** بجانب ملف المصدر (مثل `proptest-regressions/codec.txt`) يحوي سطرًا مثل:
`cc 4a9f1c2e... # shrinks to x = 128`

- **في كل تشغيل لاحق (`cargo test`):** يقرأ `proptest` ملف `proptest-regressions/` أولًا ويُعيد اختبار كل البذور الفاشلة السابقة قبل توليد حالات عشوائية جديدة — فيتحول الاكتشاف العشوائي إلى **اختبار تراجع حتمي دائم (`Deterministic Regression Test`)**!
- **أفضل ممارسة في فرق الأنظمة:** أدخل ملفات `proptest-regressions/` في Git، وخصّص عدد الحالات في CI المتعمق عبر `ProptestConfig::with_cases(4096)` أو المتغير البيئي `PROPTEST_CASES=4096 cargo test`.

---

## الاختبار الخصائصي ذو الحالة (`Stateful / Model-Based Testing`)

الدوال النقية يسهل اختبارها بـ `Roundtrip`؛ لكن الأنظمة الحقيقية (طابور حلقي `RingBuffer`، ذاكرة تخزين مؤقت `LRU Cache`، مخزن `KV Store`، آلة حالات بروتوكول) لها **حالة داخلية متغيرة** وأخطاؤها لا تظهر إلا بعد **سلسلة عمليات محددة** (مثل `Push -> Push -> Pop -> Push` عند التفاف المؤشر!).

**الفكرة المعمارية (Reference Model Testing):**
1. عرّف تعدادًا للعمليات المسموحة: `enum Op { Push(u8), Pop, Clear }`.
2. ولّد متجهًا عشوائيًا من العمليات `Vec<Op>` (عبر `proptest` في الاختبارات الكاملة).
3. نفّذ نفس التسلسل خطوة بخطوة على **النظام تحت الاختبار (`SUT`: تنفيذك السريع)** وعلى **نموذج مرجعي بسيط (`Model`: مثل `VecDeque`)**، وتأكد بعد **كل خطوة** من تطابق المخرجات والطول والثوابت الداخلية!

**حراسة السعة الصفرية (`N == 0`) وقت الترجمة قبل بناء `RingBuffer<const N: usize>`:**

- **لماذا `const { assert!(N > 0, ...); }` داخل `RingBuffer::new()`؟** الكتلة الثابتة المضمّنة (`Inline const block`) تُقيَّم وقت الترجمة وترفض أي محاولة لبناء `RingBuffer::<0>::new()` قبل التشغيل لأن العملية `% N` في `push` و`pop` تطلق `panic!` فوريًا (باقي القسمة على صفر) عند `N == 0`؛ وحتى لو أرجعت الشروط مبكرًا، فالاعتماد على ذلك ضمنيًا يترك الثابت هشًّا أمام أي دالة مساعدة تستخدم `% N`.
- **النمط المكمّل بلا قسمة:** في [`examples/level-12-verification/src/queue.rs`](../examples/level-12-verification/src/queue.rs) ومختبر [`exercises/ex-12-invariants/src/lib.rs`](../exercises/ex-12-invariants/src/lib.rs) (المرتبط بـ [الدرس 12.5](05-capstone-principal-systems-architecture.md)) يُلغي `RingQueue` العملية `% N` تمامًا عبر الالتفاف بالمقارنة `if next == N { 0 } else { next }` لدعم حتى `N == 0` بلا مسار قسمة.

نبدأ أولًا ببناء الطابور الحلقي `RingBuffer<const N: usize>` على مصفوفة مكدس ثابتة السعة مع حراسة `const { assert!(N > 0, ...); }` وقت الترجمة، ونتحقّق من الالتفاف الصحيح عند الامتلاء:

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

الآن نطبّق الاختبار التفاضلي المبني على النموذج (`Model-Based Testing`) عبر نوع الأوامر `Op` ودالة `verify_trace`.
في كل خطوة من تسلسل العمليات، نُنفّذ الأمر نفسه على الطابور الحلقي وعلى النموذج المرجعي `VecDeque` معًا.
ثم نتحقّق بعد كل عملية من تطابق القيمة المُرجَعة وطول الطابور مع النموذج، بحيث يلتقط الاختبار أي خطأ التفاف في اللحظة التي يقع فيها:

```rust
use std::collections::VecDeque;

struct RingBuffer<const N: usize> { buf: [u8; N], head: usize, len: usize }

impl<const N: usize> RingBuffer<N> {
    fn new() -> Self {
        const { assert!(N > 0, "N must be > 0"); }
        Self { buf: [0; N], head: 0, len: 0 }
    }
    fn push(&mut self, val: u8) -> bool {
        if self.len == N { return false; }
        self.buf[(self.head + self.len) % N] = val;
        self.len += 1;
        true
    }
    fn pop(&mut self) -> Option<u8> {
        if self.len == 0 { return None; }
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

let trace = [Op::Push(10), Op::Push(20), Op::Push(30), Op::Push(40), Op::Pop, Op::Push(50), Op::Pop, Op::Pop, Op::Pop, Op::Pop];
verify_trace::<3>(&trace);
```

وعند ربطه بـ `proptest!`، يتحول السطر الأخير إلى استراتيجية `vec(op_strategy(), 0..100)`؛ وإذا وُجدت علة التفاف بعد 47 عملية، يُقلّصها `proptest` تلقائيًا إلى أقصر تسلسل فاشل (مثل `[Push(0), Push(0), Pop, Push(1), Pop]`)!

```rust
// [خارجي: يتطلب حزمة proptest في dev-dependencies]
#[cfg(test)]
mod tests {
    use super::{verify_trace, Op}; // مُعرَّفان في مثال آلة الحالات أعلاه داخل نفس الوحدة
    use proptest::prelude::*;

    fn op_strategy() -> impl Strategy<Value = Op> {
        prop_oneof![
            3 => any::<u8>().prop_map(Op::Push),
            2 => Just(Op::Pop),
        ]
    }

    proptest! {
        #[test]
        fn ring_buffer_matches_vecdeque_model(ops in prop::collection::vec(op_strategy(), 0..128)) {
            verify_trace::<4>(&ops);
        }
    }
}
```

---

## أشهر 4 خصائص رياضية تصمّم بها اختبارات `proptest`

| اسم الخاصية | الصيغة الرياضية | مثال عملي حقيقي |
| --- | --- | --- |
| **Roundtrip (الرحلة الكاملة)** | `decode(encode(x)) == x` | المحلّلات، التشفير/فك التشفير، الضغط، التسلسل (`serde`) |
| **Idempotence (عدم التغير بالتكرار)** | `f(f(x)) == f(x)` | التطبيع، الترتيب (`sort`)، تنسيق النصوص، إزالة التكرار |
| **Oracle / Model (المرجع القياسي)** | `fast_impl(x) == naive_model(x)` | مقارنة خوارزمية سريعة (SIMD / RingBuffer) بنسخة بسيطة (`VecDeque`) |
| **Invariant Preservation (حفظ الثوابت)** | `len(sorted(v)) == len(v)` و `is_sorted` | هياكل البيانات (الأشجار، الطوابير الحلقية، المخصّصات) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما قوة التقليص عبر `ValueTree`؟** بدل أن تضيع ساعة في تشخيص متجه فاشل من 80 عملية، يُقلّصه `proptest` تلقائيًا إلى 3–4 عمليات مع احترام ثوابت الاستراتيجية، ويحفظ البذرة في `proptest-regressions/` لإعادة التحقق الدائم.
- **أين يتوقف `proptest`؟** هو اختبار عشوائي إحصائي (عادة 256–10,000 حالة)؛ لا **يُبرهن** استحالة وجود علة عند قيمة نادرة جدًا مثل `x == 0x1234_5678` أو تصادم محدد في `u64`. للبرهان الرياضي الشامل على **كل** القيم الممكنة ننتقل إلى **Kani** في الدرس التالي!

## خطأ شائع

> **الخطأ:** كتابة خاصية تُعيد تنفيذ نفس كود الدالة داخل الاختبار (`assert_eq!(add(a, b), a + b)`), أو الاعتماد على `any::<u32>()` وحده لضمان اختبار `0` و `u32::MAX`.
> **التصحيح:** إعادة كتابة نفس المنطق لا تكتشف أخطاء التصميم؛ اختبر **خصائص مستقلة** (Roundtrip، Idempotence، نموذج مرجعي Oracle)، ووزّن القيم الحدية صراحةً بـ `prop_oneof!` بدل افتراض أن السحب العشوائي المنتظم سيصيبها.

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

ستطبع **`valid=true`** — وتختبر خاصيتي حفظ الطول والترتيب التصاعدي؛ لكنها وحدها لا تكفي كليًا (لأن دالة معطوبة تُعيد `[0, 0, 0]` لأي شريحة طولها 3 تمرّ منها!)، لذا نضيف خاصية ثالثة: أن `sorted` هي **تبديلة (`Permutation`)** لنفس عناصر `orig` (تطابق تعدد كل عنصر)!

</details>

## تحدي

اكتب دالة `delta_encode(vals: &[u16]) -> Vec<u16>` (ترميز الفروق الدائرية عبر `wrapping_sub`) ودالة `delta_decode(deltas: &[u16]) -> Vec<u16>` (إعادة البناء عبر `wrapping_add`)، ثم اختبر خاصية **Roundtrip** (`delta_decode(&delta_encode(x)) == x`) وخاصية **حفظ الطول** (`enc.len() == x.len()`) على 5 عينات تشمل الشريحة الفارغة وعنصرًا واحدًا وتسلسلًا يلتف عبر `u16::MAX` و`0`.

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

- الاختبار الخصائصي (`proptest`) يختبر **قواعد رياضية عامة** (Roundtrip، Idempotence، Oracle/Model، Stateful Traces) ويجب توزين القيم الحدية فيه بـ `prop_oneof!` لأن `any::<T>()` سحب عشوائي منتظم.
- افهم `impl Strategy<Value = T>` (توجيه ساكن بلا كومة) مقابل `BoxedStrategy<T>` (توجيه ديناميكي للفروع غير المتجانسة والاستراتيجيات العودية)، وفضّل التوليد الإنشائي (`prop_map`/`prop_flat_map`) على `prop_filter`.
- تقليص **`ValueTree`** يحفظ ثوابت الاستراتيجية ويولّد ملفات **`proptest-regressions/`** لتحويل الاكتشاف العشوائي إلى اختبار تراجع حتمي دائم في CI.

**المصادر:** [توثيق `proptest` (Proptest Book)](https://proptest-rs.github.io/proptest/intro.html)، [High Assurance Rust](https://highassurance.rs/)، [Effective Rust](https://effective-rust.com/) | **السابق:** [11.5 أمن سلسلة التوريد المتقدم والمراقبة الموزَّعة](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md) | **التالي:** [12.2 فحص النماذج المحدود بـ **Kani** (`Bounded Model Checking`)](02-bounded-model-checking-kani.md) | **الدليل:** [دليل المستوى](./README.md)
