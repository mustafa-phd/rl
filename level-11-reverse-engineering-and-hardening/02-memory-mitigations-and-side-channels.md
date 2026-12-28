# 11.2 دفاعات استغلال الذاكرة والقنوات الجانبية (`ASLR`, `PIE`, `CFI`, `CET`, `PAC/BTI`, `Spectre`)

أمان الذاكرة في Rust يغلق معظم ثغرات تجاوز المخازن، لكن عند الربط مع شيفرات C أو كتابة `unsafe` أو مواجهة **القنوات الجانبية للمعالج (`Side Channels`)** — وهي تسريبات غير مباشرة عبر زمن التنفيذ أو الذاكرة المخبأة — تظل دفاعات المترجم والعتاد والأكواد الخالية من التفرّع ضرورة حتمية.

**خريطة الدرس:** برنامج عملي لقناع فهرس بلا تفرّع ضد التنفيذ التخميني ← رياضيات بتّ الإشارة وحاجز المترجم ← البحث ثابت الزمن ← نظافة الأسرار ومنع حذف الكتابة الميتة ← بدائية نظافة الأسرار المشتركة (`secret-primitives`) ← مثال عملي وخطأ الاستعارة ← ملحق التحصين المتقدّم للإنتاج.

## برنامجك الأول: قناع فهرس بلا تفرّع ضد التنفيذ التخميني (`Spectre v1`)

**المشكلة:** عند فهرسة مصفوفة قد ينفّذ المعالج القراءة **تخمينيًا (`Speculatively`)** قبل التحقق من الحدود، فيسرّب بيانات خارجة عن النطاق عبر الذاكرة المخبأة (ثغرة **`Spectre v1`**).

**التشبيه:** قناع الفهرس الخالي من `if` يشبه **حاجزًا ميكانيكيًا يوجّه أي تذكرة برقم خارج السعة فورًا إلى المقعد `0` دون انتظار حارس يسأل «هل الرقم صالح؟»**؛ ويتوقف التشبيه عند التنفيذ الإنتاجي لأن المترجم قد يختزل القناع ما لم تُقترن القراءة بـ `black_box` أو حاجز عتادي.

```rust
fn index_mask(idx: usize, len: usize) -> usize {
    let diff = len.wrapping_sub(1).wrapping_sub(idx);
    !((idx | diff) as isize >> (usize::BITS - 1)) as usize
}

fn main() {
    let ok_mask = index_mask(2, 5);
    let bad_mask = index_mask(5, 5);
    println!("ok_mask=0x{ok_mask:x} | bad_mask=0x{bad_mask:x} | safe_idx={}", 5 & bad_mask);
    // ok_mask=0xffffffffffffffff | bad_mask=0x0 | safe_idx=0
}
```

**شرح خطوةً بخطوة:**
1. يحسب `index_mask(2, 5)` القناع الكامل (`0xffffffffffffffff`) لأن الفهرس داخل الحدود، فيُبقي `idx & mask` الفهرس كما هو.
2. عند تجاوز الحدود (`idx = 5`, `len = 5`) ينتج `bad_mask = 0x0` فتُقيّد العملية `5 & bad_mask` الفهرس إلى `0` بلا أي فرع شرطي يمكن للمعالج أن يتنبّأ به خطأً. يبني هذا الدرس فوق بدائيات `subtle` و`zeroize` في [الدرس 9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md).

---

## 1. رياضيات بتّ الإشارة: `wrapping_sub` و`black_box` ولماذا `idx |` حاسمة؟

**المشكلة:** كيف نبني قناع فهرسة يعمل على **أي طول شريحة** دون `if` ودون أن ينكسر عند `idx == usize::MAX` أو يحذفه مُحسِّن LLVM؟

**التشبيه:** فكّر في القناع كـ **مفتاح قاطع ميكانيكي** يُحوّل أي رقم خارج النطاق إلى `0` قبل لمس الذاكرة، وحاجز `black_box` كـ **ختم رصاصي** يمنع المفتش (LLVM) من إزالة القاطع ظنًا أنه غير لازم؛ ويتوقف التشبيه لأن `black_box` تلميح للمترجم وليس تعليمة عتادية مانعة للتخمين.

يوضّح المخطط التالي تدفّق البيانات الخالي من الفروع:

```text
  idx, size ──▶ black_box() ──▶ diff = size.wrapping_sub(1).wrapping_sub(idx)
                                      │
  idx ────────────────────────▶ (idx | diff) as isize >> (W - 1)
                                      │
                                  ! (bitwise NOT)
                                      │
              ┌───────────────────────┴───────────────────────┐
              ▼ (idx < size)                                  ▼ (idx >= size أو size == 0)
        mask = usize::MAX                               mask = 0x0000_0000
        idx & mask == idx ──▶ buf[idx] (آمن)            idx & mask == 0 ──▶ buf[0] (مقيّد)
```

لماذا نستخدم **`wrapping_sub`** بدل `-`؟ لأننا نحتاج التفاف **المتمّم الثنائي (`Two's Complement`)** عمدًا دون `panic!` في وضع Debug. ولماذا يعمل القناع على **أي شريحة `&[u8]`** بدل الاقتصار على أطوال قوى العدد 2 (`idx & (len - 1)`)؟ لأن كل شريحة في Rust تحقق دائمًا `size <= isize::MAX as usize` (**البتّ الأكثر أهمية `MSB`** — *Most Significant Bit* في `size` يساوي `0`).

عند تنفيذ الإزاحة الحسابية اليمنى `as isize >> (W - 1)`، ينسخ المعالج بتّ الإشارة `MSB` إلى كل البتات: فإن كان `0` نحصل على `0` وينقلب بـ `!` إلى **`usize::MAX`**، وإن كان `1` نحصل على `-1` وينقلب بـ `!` إلى **`0`**. يفحص الجدول التالي الحالات الحدية الخمس لـ `X = idx | (size - 1 - idx)`:

| الحالة | `MSB(idx)` | `size.wrapping_sub(1).wrapping_sub(idx)` | `MSB(X)` | القناع | الفهرس التخميني |
| --- | --- | --- | --- | --- | --- |
| **`size == 0`** | `0` أو `1` | `usize::MAX - idx` (سالبة عند `idx <= isize::MAX`) | **`1`** | **`0`** | `0` (ومحمي بـ `is_empty()`) |
| **`0 <= idx < size`** | **`0`** | في `[0, size - 1]` — لا التفاف، `MSB == 0` | **`0`** | **`usize::MAX`** | **`idx`** (صالح) |
| **`idx == size`** (`size > 0`) | **`0`** | `usize::MAX` (`-1`)، `MSB == 1` | **`1`** | **`0`** | **`0`** (مقيّد) |
| **`size < idx <= isize::MAX`** | **`0`** | يلتف إلى النصف السالب، `MSB == 1` | **`1`** | **`0`** | **`0`** (مقيّد) |
| **`idx >= isize::MAX + 1`** | **`1`** | عند `usize::MAX` يلتف إلى **`size` (`MSB == 0`!)** | **`1`** بفضل `idx \|` | **`0`** | **`0`** (مقيّد) |

**شرح خطوةً بخطوة:**
1. نستخدم `wrapping_sub` بدل `-` لنستفيد من التفاف المتمّم الثنائي (`Two's Complement`) بلا `panic!`، ولأن طول أي شريحة في Rust يحقق `size <= isize::MAX` فيكون البتّ الأعلى (`MSB`) في `size` دائمًا `0`.
2. تُبقي العملية `idx |` بتّ الإشارة `1` عند `idx == usize::MAX`؛ لو حذفتها لالتفّ الطرح إلى `size` (`MSB == 0`) وانهارت الحماية!
3. افحص `buf.is_empty()` أولًا، لأن `buf[0]` على شريحة فارغة `&[]` يظل خارج الحدود حتى مع قناع `0`.

---

## 2. البحث ثابت الزمن (`Constant-Time Lookup`)

**المشكلة:** قراءة عنصر من جدول بحث (`S-Box`) بفهرس سرّي `table[secret_idx]` تُحمّل سطر ذاكرة مخبأة معيّنًا (`64` بايت)، فتفضح قيمة السر عبر زمن الوصول.

**التشبيه:** الأمر يشبه **أمين مكتبة يسحب كتابًا سرّيًا من صفّ واحد فيراقب الجاسوس أي رفّ تحرّك**؛ الحل أن يلمس الأمين كل الرفوف بالترتيب نفسه ويختار الكتاب المطلوب بيد مغلقة؛ ويتوقف التشبيه لأن مُحسِّن LLVM قد يعيد تحويل `bool` اليدوي إلى فرع شرطي، لذا نعتمد حزمة **`subtle`** في الإنتاج.

```rust
// [خارجي: يتطلب حزمة subtle = "2"]
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

// مقارنة وسم مصادقة (MAC) بزمن ثابت بلا تفرّع مبكر يسرّب عدد البايتات المتطابقة
fn verify_tag_and_select(
    expected: &[u8; 32],
    actual: &[u8; 32],
    secret: u32,
    fallback: u32,
) -> (Choice, u32) {
    let is_valid: Choice = expected.ct_eq(actual);
    let out = u32::conditional_select(&fallback, &secret, is_valid);
    (is_valid, out)
}
```

**شرح خطوةً بخطوة:**
1. تقارن `expected.ct_eq(actual)` جميع البايتات الـ `32` دون توقف مبكر وتعيد قيمة `Choice` محصّنة ضد التفرّع.
2. تختار `u32::conditional_select` بين `fallback` و`secret` عبر قناع بتّي خفي بدل `if`.
3. يتطابق مسار التنفيذ ونمط الوصول للذاكرة تمامًا سواء تطابق الوسم أم فشل.

---

## 3. نظافة الأسرار في الذاكرة ومنع حذف الكتابة الميتة (`DSE`)

**المشكلة:** إذا صفّرت مفتاحًا سرّيًا بـ `buf.fill(0)` داخل `Drop`، يحذف مُحسِّن LLVM التصفير عبر **حذف الكتابة الميتة (`Dead-Store Elimination — DSE`)** لأن الذاكرة لن تُقرأ بعدها.

**التشبيه:** كأنك تطلب من موظف **تمزيق مستند قبل إغلاق المكتب فيتجاهله ظنًا أن أحدًا لن يعود لقراءته**؛ الكتابة المتطايرة `write_volatile` تجبره على التنفيذ الفعلي، بينما يتوقف التشبيه لأن السجلات المؤقتة داخل المعالج قد تحتاج عناية إضافية خارج `Drop`.

نعزل `write_volatile` + `compiler_fence(Ordering::SeqCst)` داخل حزمة مدقَّقة بمُفسّر Rust الرسمي `Miri` (`stack-buf-primitives`) لنبقي التطبيق تحت `#![forbid(unsafe_code)]`:

```rust
// [خارجي: يتطلب stack-buf-primitives]
struct ZeroizingLease<'a> {
    bytes: &'a mut [u8],
}

impl Drop for ZeroizingLease<'_> {
    fn drop(&mut self) {
        stack_buf_primitives::volatile_zeroize(self.bytes);
    }
}
```

**شرح خطوةً بخطوة:**
1. يمنع `&'a mut [u8]` أي قراءة متوازية ويضمن استدعاء `Drop` حتميًا حتى عند العودة بـ `?` أو فك المكدس.
2. تستدعي `volatile_zeroize` كتابة متطايرة وحاجز مترجم لا يستطيع LLVM حذفهما، كما يغيب `#[derive(Debug)]` لمنع تسريب السر في السجلات.
3. لا يكفي `black_box` وحده لأنه تلميح تحسين بأفضل جهد وليس عقدًا رسميًا ضد `DSE`، كما يوضّح الجدول التالي:

| الأسلوب | الآلية ضد `DSE` | حدود الضمان ومتى تستخدمه؟ |
| --- | --- | --- |
| `buf.fill(0)` وحده في `Drop` | **لا يوجد** | **غير آمن:** قد يحذف LLVM التصفير كاملًا |
| `fill(0)` + `black_box` + `compiler_fence` | تلميح تحسين فقط | **غير مضمون رسميًا** في معيار اللغة |
| **`stack_buf_primitives::volatile_zeroize`** | `write_volatile` + `compiler_fence(SeqCst)` معزولة | يُبقي التطبيق تحت `#![forbid(unsafe_code)]` مع تدقيق Miri |
| **`zeroize::Zeroizing<T>`** | `write_volatile` + `SeqCst` + مسح سعة `Vec` | **المعيار الإنتاجي** للمفاتيح المملوكة (السجلات العابرة خارج `Drop`) |

---

## 4. حزمة مساحة العمل المشتركة: بدائية نظافة الأسرار (`secret-primitives`)

**المشكلة:** كيف نفرض في نظام الأنواع — دون أي سطر `unsafe` — ثلاث ضمانات معًا على كل مفتاح سري عبر المستويات: التصفير الحتمي عند الإسقاط، وحجب الطباعة في `Debug`/`Display`، ومنع المقارنة قصيرة الدائرة (`==`) وقت الترجمة؟

**التشبيه:** حزمة [`secret-primitives`](../examples/secret-primitives/src/lib.rs) تشبه **حقيبة دبلوماسية مختومة ذاتية الإتلاف**: لا تكشف محتواها عند الفحص الظاهري (`[REDACTED]`)، وتمنع فتحها للمقارنة السريعة (`==`)، وتتلف أوراقها تلقائيًا فور إغلاق المهمة (`ZeroizeOnDrop`)؛ ويتوقف التشبيه إذا نسخت السر الخام خارج الغلاف بـ `expose_secret()` إلى متغير `Vec<u8>` عادي دون تصفيره.

```rust
// [خارجي: يتطلب secret-primitives] تغليف الأسرار وتصفيرها ومقارنتها بزمن ثابت
use secret_primitives::{Secret, SecretKeyBytes, constant_time_eq};

#[test]
fn secret_primitives_demo() {
    let token = Secret::new("api-key-99".to_string());
    assert_eq!(format!("{token:?}"), "[REDACTED]");
    let k1 = SecretKeyBytes::new([0xAAu8; 32]);
    let k2 = SecretKeyBytes::new([0xAAu8; 32]);
    assert!(constant_time_eq(k1.as_slice(), k2.as_slice()));
    assert!(!constant_time_eq(k1.as_slice(), &[0xBBu8; 32]));
}
```

**شرح خطوةً بخطوة:**
1. يغلّف **`Secret<T>`** أي نوع يطبّق `Zeroize` فيطبع `[REDACTED]` في `Debug`/`Display` ويصفّر الذاكرة تلقائيًا عند `Drop` مع حذف `PartialEq` لمنع `==` قصيرة الدائرة.
2. يغلّف **`SecretKeyBytes<32>`** مصفوفة مفتاح ثابتة الطول، وتقارن **`constant_time_eq`** (فوق `subtle::ConstantTimeEq`) الشريحتَين بزمن ثابت دون تسريب توقيت عبر كل حزم الأمان في مساحة العمل.

---

## مثال عملي: نافذة قراءة محصّنة ضد `Spectre v1` مع بحث ثابت الزمن

**المشكلة:** نريد قراءة قيمة من جدول `S-Box` بلا تسريب عبر الذاكرة المخبأة، وقراءة بايت من نافذة شريحة بلا قراءة تخمينية خارج الحدود.

**التشبيه:** نبني الدفاع على مرحلتين: الأولى **تمسح كل الرفوف بلا تمييز** (`ct_lookup`)، والثانية **تُقفل الفهرس بقناع بتّي مخفي عن المُحسِّن** (`spectre_read_window`)؛ ويتوقف التشبيه التعليمي في `ct_lookup` لأن الإنتاج يعتمد `subtle`.

نبدأ أولًا بالمسح الكامل لجدول `S-Box` بزمن ثابت:

```rust
use std::hint::black_box;

fn ct_lookup(table: &[u8; 8], secret_idx: usize) -> u8 {
    let mut out = 0u8;
    for (i, &val) in table.iter().enumerate() {
        let mask = 0u8.wrapping_sub(((i ^ secret_idx) == 0) as u8);
        out |= black_box(val & mask);
    }
    out
}

let sbox = [0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5];
println!("ct_lookup(3)=0x{:02X}", ct_lookup(&sbox, 3));
// ct_lookup(3)=0x7B
```

**شرح خطوةً بخطوة:**
1. تمرّ الحلقة على كل خانات `sbox` الثماني مهما كانت قيمة `secret_idx`.
2. يصبح `mask` مساويًا `0xFF` عند الخانة المطابقة فقط (`0u8.wrapping_sub(1)`) و`0x00` لغيرها، ثم يدمج `out |=` القيمة المختارة.

والآن نطبّق حارس النافذة المقاوم للتنفيذ التخميني (`spectre_read_window`) مع إخفاء `offset` و`len` عبر `black_box`:

```rust
use std::hint::black_box;
fn spectre_read_window(buf: &[u8], base: usize, offset: usize) -> Option<u8> {
    let window = buf.get(base..)?;
    if window.is_empty() || offset >= window.len() {
        return None;
    }
    let off = black_box(offset);
    let len = black_box(window.len());
    let diff = len.wrapping_sub(1).wrapping_sub(off);
    let mask = !((off | diff) as isize >> (usize::BITS - 1)) as usize;
    Some(window[off & mask])
}
let f = [0xAA, 0xBB, 0x10, 0x20, 0x30];
println!("{:?} {:?}", spectre_read_window(&f, 2, 0), spectre_read_window(&f, 2, usize::MAX));
// Some(16) None
```

**شرح خطوةً بخطوة:**
1. تقتطع `buf.get(base..)?` النافذة وتُخرج `None` فورًا إن كانت فارغة أو تجاوز `offset` الطول.
2. يخفي `black_box` القيمتَين عن LLVM حتى لا يختزل القناع إلى `!0` بعد `if`.
3. يحفظ التعبير `(off | diff) as isize >> (usize::BITS - 1)` بتّ الإشارة ويوسّعه حسابيًا إلى `-1` عند أي تجاوز أو قيمة ضخمة مثل `usize::MAX` وإلى `0` ضمن الحدود؛ ثم يعكسه عامل النفي `!` إلى `mask == 0` (خارج الحدود) أو `usize::MAX` (ضمن الحدود)، فتقيّد `off & mask` أي قراءة تخمينية إلى `window[0]`.

> **تنبيه إنتاجي ومختبر عملي:** القناع اليدوي المبني على `bool` في `ct_lookup` تعليمي فقط لأن LLVM قد يُعيد تحويله لفرع شرطي؛ في الإنتاج اعتمد `subtle` كما في [`examples/level-11-security/src/hardening.rs`](../examples/level-11-security/src/hardening.rs)، وطبّق `array_index_mask_nospec` و`spectre_safe_get` و`SecretBuf<'a>` في [`exercises/ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs).

### خطأ قريب (Near-Miss)

تُخزَّن الثوابت البايتية مثل `b"CONST"` في قسم القراءة فقط (`.rodata`)، وتمنع Rust الكتابة إليها عبر المرجع المشترك `&[u8]` قبل أن يصل البرنامج أصلًا إلى حماية العتاد:

```rust
// ❌ محاولة تعديل شريحة قراءة فقط (.rodata / NX) عبر مرجع مشترك
fn corrupt_rodata(ro: &[u8]) {
    ro[0] = 0x90; // خطأ ترجمة E0594: cannot assign to `ro[_]` behind `&`
}
corrupt_rodata(b"CONST");
```

**لماذا يفشل؟** المرجع `&[u8]` يمنع التعديل وقت الترجمة بالخطأ **`E0594`**، وعلى مستوى العتاد تُوسم صفحات الثوابت للقراءة فقط وصفحات البيانات ببت منع التنفيذ (**`NX`/`DEP`** — No-Execute) لمنع حقن الشيفرة.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوّق قناع `spectre_read_window` على `idx & (len - 1)`؟** القناع `len - 1` ينكسر فورًا عند أي شريحة طولها ليس قوة للعدد 2 أو فارغة؛ بينما قناع بتّ الإشارة يضمن `usize::MAX` لـ `idx < size` و`0` لأي تجاوز أو فراغ.
- **حدود `core::hint::black_box`:** يمنع المُحسِّن من اختزال القناع بأفضل جهد، لكنه لا يُصدر تعليمة عتادية مانعة للتخمين؛ في الأنوية والمسارات التشفيرية الحرجة أقرنه بـ `subtle` أو حاجز عتادي (`sbb`/`cmov`/`lfence` على `x86_64`، و`csdb` على `AArch64`) وتعليمات التشفير العتادية (`AES-NI`/`ARMv8 AES`).
- **متى تعجز جميع دفاعات تدفق التحكم (`CFI`/`CET`/`PAC`)؟** أمام **هجمات البيانات فقط (`Data-Only Attacks`)**: إذا عدّلت ثغرة `unsafe` أو **واجهة الدوال الأجنبية (`FFI`)** متغيرًا مثل `is_admin = true` دون لمس أي مؤشر دالة أو عنوان عودة، يظل تدفق التحكم شرعيًا 100%!

## خطأ شائع

> **الخطأ:** كتابة قناع حماية التنفيذ التكهني (`Spectre`) بحساب `!((size.wrapping_sub(1).wrapping_sub(index)) as isize >> (usize::BITS - 1))` دون `index |`، أو تمرير أعلام `-Z` على سلسلة أدوات `stable`.
> **التصحيح:** حذف `index |` يُسقط الحماية تمامًا عند `index == usize::MAX` (لأن `size - 1 - usize::MAX == size` بموجب `MSB == 0` فيعطي `!0` بدل `0`!)؛ كما أن أعلام `-Z` حصرية لـ `nightly` بينما **التنفيذي المستقل عن الموضع (`PIE`)** و`NX` و**قفل الإزاحات للقراءة فقط (`Full RELRO`)** تعمل على `stable`.

## توقّع النتيجة

ما القيمة الست عشرية التي ينتجها القناع البتّي `0u32.wrapping_sub(flag as u32)` عند `true` وعند `false`، وما ناتج تطبيقه على القيمة `0x1234` بلا أي جملة `if`؟

```rust
fn gate_value(allow: bool, val: u32) -> (u32, u32) {
    let mask = 0u32.wrapping_sub(std::hint::black_box(allow as u32));
    (mask, val & mask)
}
let (m_on, v_on) = gate_value(true, 0x1234);
let (m_off, v_off) = gate_value(false, 0x1234);
println!("on=({m_on:#010x},{v_on:#x}) off=({m_off:#010x},{v_off:#x})");
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`on=(0xffffffff,0x1234) off=(0x00000000,0x0)`**؛ عند `true` يعطي طرح `1` من `0` بالالتفاف (`wrapping_sub`) قناع كلّ-واحدات (`0xFFFF_FFFF`) فيمرّ `val` عبر `&`، وعند `false` يعطي `0x0000_0000` فيصفّر الناتج دون أي فرع `if` في الشيفرة المصدرية.

> **تنبيه إنتاجي:** القناع اليدوي تعليمي فقط لأن LLVM قد يُعيد إدخال فروع شرطية؛ في الإنتاج استخدم `subtle::Choice`/`ConditionallySelectable` ([`hardening.rs`](../examples/level-11-security/src/hardening.rs)).

</details>

## تحدي

اكتب `ct_swap(cond: bool, a: &mut u64, b: &mut u64)` تُبدّل `a` و`b` عند `true` وتتركهما عند `false` **بلا `if`** عبر القناع البتّي و`XOR`، واختبر الحالتين.

<details>
<summary>الحل المقترح</summary>

```rust
fn ct_swap(cond: bool, a: &mut u64, b: &mut u64) {
    let diff = (*a ^ *b) & 0u64.wrapping_sub(std::hint::black_box(cond as u64));
    *a ^= diff;
    *b ^= diff;
}

let mut x = 11;
let mut y = 22;
ct_swap(false, &mut x, &mut y);
assert_eq!((x, y), (11, 22));
ct_swap(true, &mut x, &mut y);
assert_eq!((x, y), (22, 11));
println!("ct_swap verified");
// ct_swap verified
```

**شرح خطوةً بخطوة:**
1. تحسب `ct_swap` قناعًا بتّيًا عبر `0u64.wrapping_sub(black_box(cond as u64))` فتُنتج `0` عند `false` و`u64::MAX` عند `true` دون أي تفرّع شرطي `if`.
2. تطبّق `^= diff` على `*a` و`*b` لتبديل القيمتين عند `true` وإبقائهما دون تغيير عند `false`، ثم تتحقّق الاختبارات من الحالتين.

> **تنبيه إنتاجي:** في الإنتاج اعتمد `subtle::Choice` و`ConditionallySelectable::conditional_swap` ([`hardening.rs`](../examples/level-11-security/src/hardening.rs)).

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

يجمع هذا الملحق دليل أعلام المترجم والرابط والعتاد (`Exploit Mitigations`)، وفروق `CFI`/`KCFI`/`CET`/`PAC+BTI`/`Retpoline`، وأوامر التحقق الثنائي، وتشريح هجمات القنوات الجانبية للمعالج.

### 1. تعريف المصطلحات العتادية وفئات أعلام `-Z` مع `std`

قبل اختيار الأعلام، إليك معنى كل دفاع عتادي وبرمجي باختصار:
- **ثنائي مستقل الموضع وعشوائية العناوين (`PIE` + `ASLR`):** يغيّر النظام عناوين الذاكرة عند كل تشغيل لإحباط استغلال العناوين الثابتة.
- **قفل جدول الإزاحات (`Full RELRO`):** يجعل جدول الإزاحات العام (**`GOT`** — *Global Offset Table*) وجدول الربط (`PLT`) للقراءة فقط قبل `main()` لمنع اختطاف مؤشرات الدوال الديناميكية.
- **حراس المكدس وفحص الصفحات (`Stack Canaries` و`Stack-Clash Probing`):** قيمة حارس عشوائية قبل عنوان العودة لكشف فيضان المكدس، مع لمس كل صفحة `4 KiB` منعًا لقفز الإطارات فوق صفحة الحراسة.
- **سلامة تدفق التحكم (`CFI` / `KCFI`):** تتحقق من أن أهداف الاستدعاءات غير المباشرة دوال صالحة ومطابقة للتوقيع.
- **دفاعات العتاد الحديثة (`Intel CET` و`ARM64 PAC/BTI` و`MTE`):** تفرض على `x86_64` أهداف قفز صالحة (`IBT`) ومكدس ظل عتاديًا (`SHSTK`)، وعلى `ARM64` توقيعًا تشفيريًا لعنوان العودة (`PAC`) وأهداف تفرّع (`BTI`)، بينما يوسم **`MTE`** كتل الذاكرة بوسم `4-بت` لكشف الاستخدام بعد التحرير.

**حقيقة حرجة حول افتراضيات Linux و`std`:** يفعّل `rustc` على `x86_64-unknown-linux-gnu` دفاعات **`PIE`** و **`NX`** و **`Partial RELRO`** افتراضيًا بلا أي `RUSTFLAGS` (وقد تضيف توزيعتك `Full RELRO` عبر الرابط)، لكن نسخ `std` المبنية مسبقًا في `rustup` لا تتضمن أعلام القناة التجريبية الليلية (`Nightly`) العتادية، لذا تنقسم أعلام `-Z` إلى ثلاث فئات تجاه **`-Z build-std`** (مع `rust-src`):
- **فئة (أ) — مغيِّرة للواجهة الثنائية (`ABI`) (إلزامي `-Z build-std` للترجمة):** `-Z retpoline`، `-Z sanitizer=cfi`، `-Z sanitizer=kcfi`، `-Z sanitizer=shadow-call-stack`، و`-Z branch-protection` (`ARM64 PAC+BTI`).
- **فئة (ب) — تقاطع خصائص صيغة الملف التنفيذي (`ELF`) (إلزامي `-Z build-std` للتفعيل الفعلي):** `-Z cf-protection=full` (`Intel CET`) يترجم لكن الرابط يُسقط `IBT`/`SHSTK` من `.note.gnu.property` إن لم يُعَد بناء `std` (وأي ملفات C بـ `-fcf-protection=full`).
- **فئة (ج) — محلية للحزمة (اختياري `-Z build-std`):** `-Z stack-protector` يعمل على حزمتك مباشرةً.

### 2. المصفوفة الشاملة لأعلام التحصين (`Stable -C` مقابل `Nightly -Z`)

| الآلية | القناة | العلم الدقيق (`RUSTFLAGS`) | الهجوم الذي توقفه | الكلفة التقريبية |
| --- | --- | --- | --- | --- |
| **`PIE` + `ASLR`** | **Stable** (افتراضي في Linux) | افتراضي (`-C relocation-model=pic` للتثبيت) | عناوين `.text`/هجمات البرمجة الموجّهة بالعودة (`ROP`) الثابتة | ~1–3% |
| **`NX` / `DEP`** | **Stable** (افتراضي في Linux) | افتراضي (`-C link-arg=-Wl,-z,noexecstack`) | تنفيذ الشيفرة المحقونة (`Shellcode`) على المكدس/الكومة | **0%** |
| **`Full RELRO`** | **Stable** (`Partial` افتراضي) | `-C link-arg=-Wl,-z,relro,-z,now` (لضمان `Full`) | اختطاف `GOT`/`PLT` (`GOT Overwrite`) | طفيفة عند الإقلاع |
| **فحص تصادم المكدّس (`Stack-Clash Probing`)** | **Stable** | مدمج تلقائيًا في LLVM (`4 KiB` probes) | القفز فوق صفحة حراسة المكدس | **~0%** |
| **`Retpoline`** (`x86_64`) | **القناة الليلية (`Nightly`)** | `-Z retpoline` + `-Z build-std` (متعارض مع `SHSTK`) | إفساد مخزن أهداف التفرّع (`BTB` — `Spectre v2`) على المعالجات القديمة | ~5–15% |
| **`Stack Canaries`** | **`Nightly`** | `-Z stack-protector=strong` (أو `all`) | فيضان المكدس الخطي قبل `ret` | ~0.5–1% (`strong`) |
| **سلامة تدفق التحكم للأمام (`Forward-Edge CFI`)** | **`Nightly`** | `-Z sanitizer=cfi -C lto -C embed-bitcode=yes -C codegen-units=1` | اختطاف `Vtable` والمؤشرات (`JOP`/`COP`) | ~1–3% |
| **سلامة تدفق التحكم للنواة (`Kernel KCFI`)** | **`Nightly`** | `-Z sanitizer=kcfi -C panic=abort` + `-Z build-std` | اختطاف الاستدعاءات غير المباشرة بلا تحسين وقت الربط (`LTO`) | ~1–2% |
| **`Intel CET`** (`x86_64`) | **`Nightly`** | `-Z cf-protection=full` + `-Z build-std` (`IBT`+`SHSTK`) | `IBT` لـ JOP/COP؛ `SHSTK` لـ ROP (Linux 6.6+) | ~1–2% |
| **`ARM64 PAC + BTI`** | **`Nightly`** | `-Z branch-protection=bti,pac-ret` + `-Z build-std` (`,leaf`, `,b-key`) | `BTI` لـ JOP/COP؛ `PAC` لتوقيع `x30` ضد ROP | ~1–3% |
| **`Shadow Call Stack`** | **`Nightly`** | `-Z sanitizer=shadow-call-stack` + `-Z fixed-x18` (`AArch64`) | هجمات ROP عند غياب PAC العتادي | ~1–2% |
| **`ARM64 MTE`** | عتاد + نواة | `CONFIG_ARM64_MTE` + `PR_SET_TAGGED_ADDR_CTRL` | كشف **الاستخدام بعد التحرير (`UAF`)** وتجاوز المخزن بوسم `4-بت` | منخفضة (`async`) |

### 3. فروق معمارية حاسمة: `CFI` مقابل `KCFI`، وتعارض `Retpoline` مع `Intel CET`

- **`CFI` مقابل `KCFI`:** يبني `CFI` جداول قفز مركزية وقت الربط عبر **LTO** كامل (يلزم `-C embed-bitcode=yes` لأن Cargo يمرّر `no` افتراضيًا، مع `--target` لعزل `build.rs`)؛ بينما يضع `KCFI` وسم تجزئة `32-bit` قبل مقدمة كل دالة بلا LTO (لكنه يشترط `-C panic=abort`)، لذا هو المعيار في `Rust-for-Linux`.
- **خيارات `ARM64 PAC`:** افتراضيًا توقّع `pac-ret` الدوال غير الورقية بـ `A-Key`؛ وإضافة `leaf` تشمل الورقية، و`b-key` تستخدم `B-Key`.
- **التعارض الحتمي بين `-Z retpoline` و`Intel CET` (`SHSTK`):** تحوّل `Retpoline` الاستدعاء غير المباشر إلى `thunk` يكتب الهدف الفعلي فوق عنوان العودة على المكدس (`movq %r11, (%rsp)`) ثم ينفّذ `retq`. تحت مكدس الظل العتادي (`CONFIG_X86_USER_SHADOW_STACK`)، يكتشف المعالج عدم التطابق ويرفع `#CP` فتموت العملية بـ **خطأ التجزئة (`SIGSEGV`)**.
- **فخّ الترجمة الصامت والقاعدة العملية:** يقبل `rustc` دمج `-Z cf-protection=full -Z retpoline` **بصمت (`exit 0`)** دون تحذير! المعالجات الداعمة لـ CET (`Intel Tiger Lake+` و`AMD Zen 3+`) تعتمد عتاد **`eIBRS`/`AutoIBRS`** ضد Spectre v2 بدل تقنية القفز العكسي العازل (`Retpoline`)؛ احصر `-Z retpoline` في المعالجات القديمة فقط (وتجنّب `-C target-feature=+retpoline*`).
- **`Partial` مقابل `Full RELRO`:** يترك `Partial RELRO` قسم `.got.plt` قابلًا للكتابة للربط الكسول؛ أما `Full RELRO` (`-Wl,-z,relro,-z,now`) فيغلق `.got` و`.got.plt` للقراءة فقط قبل `main()`.

### 4. أوامر البناء والتحقق الثنائي (`readelf`, `objdump`, `checksec`)

لا تخمّن تفعيل الدفاعات — افحص ثنائي `ELF` الناتج مباشرةً بأدوات **`readelf`** القياسية (وتعمل أداة `checksec` كغلاف مريح فوقها):

```bash
# [Stable] PIE و NX و Partial RELRO مفعّلة افتراضيًا على Linux؛
# نمرّر relro + now صراحةً لضمان Full RELRO على جميع الروابط والتوزيعات:
RUSTFLAGS="-C link-arg=-Wl,-z,relro,-z,now" cargo build --release

# التحقق الفعلي من الثنائي الناتج عبر readelf (الأداة المرجعية) ثم objdump و checksec:
readelf -h target/release/my_app | grep Type
# Type: DYN (Position-Independent Executable file)   <-- PIE مفعّل
readelf -lW target/release/my_app | grep -E "GNU_STACK|GNU_RELRO"
# GNU_STACK ... RW (NX مفعّل) | GNU_RELRO ... R (RELRO مفعّل)
readelf -d target/release/my_app | grep -E "BIND_NOW|FLAGS"
# (FLAGS) BIND_NOW / (FLAGS_1) NOW PIE               <-- Full RELRO مفعّل
readelf -n target/release/my_app
objdump -d target/release/my_app | grep -m5 -E "endbr64|paciasp|bti"
checksec --file=target/release/my_app                # غلاف اختياري يقرأ الحقول نفسها

# [Nightly - x86_64] Stack Protector + CFI + Intel CET (يتطلب rust-src لـ build-std).
# تحذير: لا تدمج -Z retpoline مع -Z cf-protection=full/return لتعارضه مع SHSTK.
RUSTFLAGS="-Z stack-protector=strong -Z sanitizer=cfi -Z cf-protection=full \
  -C lto -C embed-bitcode=yes -C codegen-units=1 -C link-arg=-Wl,-z,relro,-z,now" \
  cargo +nightly build --release -Z build-std --target x86_64-unknown-linux-gnu

# [Nightly - ARM64] KCFI (بلا LTO ومع panic=abort) + ARMv8.3 PAC و ARMv8.5 BTI:
RUSTFLAGS="-Z stack-protector=strong -Z sanitizer=kcfi -C panic=abort \
  -Z branch-protection=bti,pac-ret,leaf -C link-arg=-Wl,-z,relro,-z,now" \
  cargo +nightly build --release -Z build-std --target aarch64-unknown-linux-gnu
```

### 5. تشريح القنوات الجانبية للمعالج (`Spectre v1/v2` و`BHI` وقنوات الذاكرة المخبأة)

- **`Spectre v1` (`Bounds Check Bypass`):** يدرّب المهاجم متنبّئ الفروع (`PHT`) بقيم صالحة، ثم يمرّر فهرسًا متجاوزًا بينما `buf.len()` خارج الذاكرة المخبأة؛ يقرأ المعالج تخمينيًا `secret = buf[idx]` ثم `probe[secret * 64]` فيجلب السطر المقابل للسر. رغم التراجع المعماري يبقى السطر محمّلًا، فيستخرجه المهاجم بـ **`Flush+Reload`** (`clflush` + قياس `rdtsc` بذاكرة مشتركة) أو **`Prime+Probe`** (ملء مجموعات `L3` وقياس الطرد بلا ذاكرة مشتركة).
- **الحواجز العتادية في الأنوية (`unsafe` + `asm!`):** على `x86_64` تُستخدم `cmp index, size; sbb mask, mask` (صياغة Intel) أو `cmovae`؛ وعلى `AArch64` تُستخدم `cmp index, size; sbc mask, xzr, xzr` متبوعةً بـ **`csdb`** (*Consumption of Speculative Data Barrier*).
- **`Spectre v2` و`BHI`:** يُسمّم `Spectre v2` جدول أهداف التفرّع غير المباشر (**`BTB`**) لتوجيه `&dyn Trait` تخمينيًا نحو أداة تسريب؛ يُقاوَم بـ `-Z retpoline` (على العتاد القديم) أو **`eIBRS`/`AutoIBRS`** (`Intel`/`AMD`) و **`CSV2`** (`ARM`)، بينما تُقاوَم **`BHI`** (*Branch History Injection*) بمسح سجل تاريخ التفرّع (`BHB`) في النواة عند حدود الامتياز.

---

- استعمل قناع بتّ الإشارة الخالي من التفرّع (`spectre_read_window`) مع فحص `is_empty()` وحاجز `black_box` (و`sbb`/`csdb` في الأنوية)، وتذكّر أن `idx |` هو ما يغلق ثغرة التفاف `usize::MAX`.
- احمِ الأسرار العابرة بحارس تحرير تلقائي (**`RAII`**) يفوّض التصفير إلى `write_volatile` (`stack_buf_primitives::volatile_zeroize` أو `zeroize::Zeroizing`) ويحجب `Debug` لمنع `DSE` وتسريب السجلات.
- ميّز بين أعلام التحصين المستقرة (`PIE`, `NX`, `Full RELRO`) وأعلام `nightly` (`-Z cfi/kcfi/cf-protection/branch-protection/retpoline`)، وتحقّق من الثنائي بـ `readelf` و`objdump` و`checksec`.

**المصادر:** [Linux Kernel `nospec.h` & Spectre Mitigation](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html)، [rustc Exploit Mitigations (`cfi`, `kcfi`, `stack-protector`, `cf-protection`, `branch-protection`)](https://doc.rust-lang.org/rustc/exploit-mitigations.html)، [LLVM CFI Design](https://clang.llvm.org/docs/ControlFlowIntegrity.html)، [ARMv8.3-A PAC & ARMv8.5-A BTI in Linux](https://docs.kernel.org/arch/arm64/pointer-authentication.html)، [Intel CET Shadow Stack in Linux](https://docs.kernel.org/arch/x86/shstk.html)، [`subtle` Docs](https://docs.rs/subtle/)، [`zeroize` Docs](https://docs.rs/zeroize/) | **السابق:** [11.1 الهندسة العكسية ولغة التجميع](01-reverse-engineering-and-assembly.md) | **التالي:** [11.3 النقل الآمن والمفاتيح العتادية](03-secure-transport-and-hardware-keys.md) | **الدليل:** [دليل المستوى](./README.md)
