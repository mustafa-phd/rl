# 9.1 البروتوكولات الثنائية والتحليل الصفري النسخ (`Zero-Copy Parsing`)

عندما يستقبل خادم شبكة حزمة بايتات خام، فإن تحويل كل حقل فيها إلى `Vec` أو `String` مستقل يهدر الذاكرة ووقت المعالج ويفتح بابًا لهجمات استنزاف الموارد. في Rust نعتمد **التحليل الصفري النسخ (`Zero-Copy Parsing`)**: نستعير شرائح `&'a [u8]` مباشرةً من مخزن الاستقبال الأصلي بلا أي تخصيص كومة، ونفكّ الأرقام بترتيب الشبكة الصريح دون `panic!` أو `unsafe`.

**خريطة الدرس:** محلّل إطار صفري النسخ في 13 سطرًا ← ترتيب الشبكة (`Big-Endian`) ← مؤشّر القراءة `Cursor<'a>` ← فحص الأعلام المحجوزة ← التحقق من الترويسة وفصل الحمولة ← أنماط التأطير (`Length-Prefixed` وترميز النوع والطول والقيمة `TLV` والفواصل) ← المحاذاة و `zerocopy` ← تأطير تدفّق بروتوكول التحكم في النقل (`TCP`) عبر `std::net` و `BytesMut` ← مكدّس الشبكة وجسر النقل الآمن ← هندسة `MTU`/`MSS` ← ملحق التحصين الإنتاجي الاختياري.

## محلّل الإطارات الأول: قراءة إطار ثنائي صفري النسخ

**المشكلة:** كيف تقرأ ترويسة وحمولة من حزمة شبكة خام دون نسخ البايتات ودون أن ينهار البرنامج إذا وصلت الحزمة مبتورة؟

**التشبيه:** الأمر يشبه **قصّاصات شفّافة توضع فوق شريط مطبوع**: بدل إعادة كتابة النص على ورقة جديدة، تضع إشارتين تحدّدان بداية الحمولة ونهايتها فوق الشريط الأصلي نفسه؛ ويتوقف التشبيه إذا احتجت إلى تعديل الشريط أو التخلّص منه قبل انتهاء القراءة.

```rust
fn parse_wire(raw: &[u8]) -> Option<(u8, u8, &[u8], &[u8])> {
    let (hdr, body) = raw.split_at_checked(4)?;
    let len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
    let (payload, rest) = body.split_at_checked(len)?;
    Some((hdr[0], hdr[1], payload, rest))
}

let raw = [0x01, 0x04, 0x00, 0x03, b'o', b'k', b'!', 0xFF];
let Some((ver, flags, payload, rest)) = parse_wire(&raw) else { return };
println!("ver={ver} flags={flags} payload={payload:?} rest={rest:02X?}");
// ver=1 flags=4 payload=[111, 107, 33] rest=[FF]
println!("truncated={:?}", parse_wire(&[0x01, 0x04]));
// truncated=None
```

**شرح خطوةً بخطوة:**
1. تقسم `split_at_checked(4)?` الشريحة إلى ترويسة (`4` بايتات) وبقية الرسالة، وتعيد `None` بأمان بدل `panic!` إذا كانت الحزمة أقصر من المطلوب.
2. تقرأ `u16::from_be_bytes` طول الحمولة بترتيب الشبكة القياسي (`Big-Endian` — البايت الأعلى قيمةً أولًا).
3. تعود `payload` و `rest` كشريحتين مستعارتين مباشرةً من `raw` بلا تخصيص كومة؛ لاحظ أن الحزمة المبتورة `[0x01, 0x04]` لم تُسقِط البرنامج بل أعادت `None` فورًا.

---

## 1. ترتيب الشبكة (`Big-Endian` مقابل `Little-Endian`)

**المشكلة:** تخزّن معالجات `x86_64` و `ARM64` الأعداد متعددة البايتات بترتيب **`Little-Endian`** (الأقل قيمةً أولًا)، بينما تعتمد بروتوكولات الإنترنت — بروتوكول الإنترنت (**`IP`**)، وبروتوكول التحكّم بالنقل (**`TCP`**)، وبروتوكول رزم المستخدم (**`UDP`**)، وأمن طبقة النقل (**`TLS`**)، ونظام أسماء النطاقات (**`DNS`**) — ترتيب **`Big-Endian`** (الأعلى قيمةً أولًا).

**التشبيه:** الفرق يشبه **قراءة التاريخ بين بلدين** (`يوم/شهر` مقابل `شهر/يوم`): الرقم نفسه `01/02` يعني معنيين مختلفين ما لم يتفق الطرفان على ترتيب صريح في **صيغة النقل (`Wire Format`)**؛ ويتوقف التشبيه عند بايت واحد (`u8`) لأنه لا يتأثر بالترتيب.

```rust
let wire_len = [0x01u8, 0x00u8]; // 256 في ترتيب Big-Endian
assert_eq!(u16::from_be_bytes(wire_len), 256);
println!("be={}", u16::from_be_bytes(wire_len));
// be=256
```

**شرح خطوةً بخطوة:**
1. البايت الأول `0x01` يمثّل منزلة `256` في ترتيب الشبكة (`Big-Endian`)، والبايت الثاني `0x00` يمثّل منزلة الآحاد.
2. استدعاء `u16::from_be_bytes` يعيد دائمًا `256` على أي معالج مهما كان ترتيبه الداخلي.
3. تجنّب `from_ne_bytes` في محلّلات الشبكة؛ المثال القريب التالي يكشف كيف تقلب القيمة صمتًا على معالجات `Little-Endian`:

```rust
// ❌ [runtime] استخدام from_ne_bytes يقرأ الطول خطأً على معالجات Little-Endian
let wire_len = [0x01u8, 0x00u8];
let wrong = u16::from_ne_bytes(wire_len); // يقرأ 1 بدل 256 على x86_64/ARM64!
assert_eq!(wrong, 256, "from_ne_bytes قرأ {wrong} بدل 256 بسبب اختلاف الترتيب!");
```

---

## 2. مؤشّر القراءة `Cursor<'a>` وفصل عمر المخزن عن `&mut self`

**المشكلة:** تتبّع فهارس رقمية يدويًا (`offset += 4`) عرضة لأخطاء الحساب، وربط الشريحة المرجَعة بعمر `&mut self` يمنعك من قراءة الحقل التالي ما دمت محتفظًا بالحقل الأول.

**التشبيه:** فكّر في `Cursor<'a>` كـ **إصبع يمرّ على سطر كتاب**: يمكنك الإشارة بإصبعك إلى الكلمة الثانية بينما لا تزال تقتبس الكلمة الأولى لأن كلتيهما موجودتان في الصفحة نفسها (`'a`) لا في إصبعك (`&mut self`)؛ ويتوقف التشبيه عند تعديل الصفحة نفسها أثناء القراءة.

```rust
struct Cursor<'a> { buf: &'a [u8] }

impl<'a> Cursor<'a> {
    fn take_bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.buf.split_at_checked(n)?;
        self.buf = tail;
        Some(head)
    }
}

let raw = [0x01, 0x02, 0x03, 0x04];
let mut cur = Cursor { buf: &raw };
let (Some(first), Some(second)) = (cur.take_bytes(2), cur.take_bytes(2)) else { return };
assert_eq!((first, second), (&[0x01, 0x02][..], &[0x03, 0x04][..]));
```

**شرح خطوةً بخطوة:**
1. يحتفظ الهيكل `Cursor<'a>` بالشريحة المتبقية فقط بعمر المخزن الأصلي `'a`.
2. الدالة `take_bytes` تستعير `&mut self` بعمر قصير ينتهي فور العودة، وتُعيد شريحة بعمر `'a` الأطول.
3. لذلك تمكّنا من الاحتفاظ بـ `first` واستدعاء `cur.take_bytes(2)` للحصول على `second` دون تعارض مع مدقّق الاستعارة.

---

## 3. فحص الأعلام المحجوزة (`Bitmask`) وتخطيط الإطار الثنائي

**المشكلة:** تترك البروتوكولات بتّات محجوزة (**`Reserved Bits`**) للتوسّع المستقبلي، وتجاهلها يتيح لحزم غامضة أو معدَّلة المرور صمتًا بين محلّلين مختلفين.

**التشبيه:** قناع الأعلام يشبه **قالب فحص معدني مثقوب فوق أزرار لوحة**: الأزرار المسموحة تمرّ عبر الثقوب (`0x0F`)، أما أي زرّ محجوز مرفوع (`!0x0F`) فيصطدم بالقالب فورًا؛ ويتوقف التشبيه إذا كانت البتّات تحمل قيَمًا عددية متعددة لا أعلامًا مستقلة.

```rust
const ALLOWED_FLAGS_MASK: u8 = 0x0F;

fn check_flags(flags: u8) -> bool {
    (flags & !ALLOWED_FLAGS_MASK) == 0
}

assert!(check_flags(0x05) && !check_flags(0x80));
println!("ok={} bad={}", check_flags(0x05), check_flags(0x80));
// ok=true bad=false
```

**شرح خطوةً بخطوة:**
1. يحدّد الثابت `ALLOWED_FLAGS_MASK = 0x0F` البتّات الأربع الدنيا المسموح بها فقط.
2. يعكس المعامل `!` القناع إلى `0xF0` ليستهدف البتّات المحجوزة الأربع العليا.
3. إذا أعاد التقاطع `flags & !ALLOWED_FLAGS_MASK` قيمة غير صفرية (مثل `0x80`) نرفض الإطار فورًا.

```text
Receive Buffer (&'a [u8]):
+---------+-------+-----------+-------------------------+-------------------+
| ver (1B)| fl(1B)| len (2B)  |     payload (len B)     |  remaining (&'a)  |
|  hdr[0] | hdr[1]| Big-Endian|   &'a [u8] (0-copy)     |  next frame(s)... |
+---------+-------+-----------+-------------------------+-------------------+
|<----- 4-byte Header ------->|
        +--> 1. split_at_checked(4)   -> Truncated if < 4B
        +--> 2. version == 1          -> UnsupportedVersion
        +--> 3. flags & !0x0F == 0    -> InvalidFlags (reserved bits)
        +--> 4. len <= MAX_PAYLOAD    -> PayloadTooLarge(usize)
        +--> 5. split_at_checked(len) -> Truncated if payload incomplete
```

---

## مثال عملي: التحقق من الترويسة وفصل الحمولة بـ `parse_frame`

**المشكلة:** كيف نجمع فحص الإصدار والأعلام وسقف الحمولة `MAX_PAYLOAD` في عقد واحد يرفض الترويسات الفاسدة قبل لمس الحمولة؟

**التشبيه:** الأمر يشبه **بوّابة جمارك تفحص جواز السفر ووزن الحقيبة قبل فتحها**: إن كان الجواز منتهيًا أو الوزن يتجاوز السقف، تُرفَض الحقيبة فورًا دون هدر وقت أو ذاكرة؛ ويتوقف التشبيه عند تيارات `TCP` الجزئية التي تحتاج تخزينًا مؤقتًا حتى تكتمل الترويسة.

```rust
fn parse_frame(input: &[u8]) -> Result<(u8, u8, &[u8], &[u8]), &'static str> {
    let (h, rest) = input.split_at_checked(4).ok_or("truncated header")?;
    let len = usize::from(u16::from_be_bytes([h[2], h[3]]));
    if h[0] != 1 || (h[1] & !0x0F) != 0 || len > 1024 {
        return Err("invalid header or payload too large");
    }
    let (payload, tail) = rest.split_at_checked(len).ok_or("truncated payload")?;
    Ok((h[0], h[1], payload, tail))
}

let raw = [0x01, 0x04, 0x00, 0x03, b'o', b'k', b'!', 0xFF];
let Ok((v, f, p, rem)) = parse_frame(&raw) else { return };
assert_eq!((v, f, p, rem), (1, 4, &b"ok!"[..], &[0xFF][..]));
println!("v={v} f={f} payload={p:?} rem={rem:X?}");
// v=1 f=4 payload=[111, 107, 33] rem=[FF]
```

**شرح خطوةً بخطوة:**
1. نفصل الترويسة الكاملة (`4` بايتات) أولًا، فيُعاد خطأ البتر الموحّد لأي حزمة أقصر من 4 بايتات.
2. نتحقّق من الإصدار (`h[0] == 1`) والأعلام المحجوزة وسقف `1024` بايتًا قبل اقتطاع الحمولة.
3. تفصل `split_at_checked(len)` الحمولة والبايتات المتبقية بلا نسخ، ويمكنك مراجعة التصميم الكامل لـ `FrameHeader` ذي الحقول الخاصة في [`src/framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs).

### خطأ قريب (Near-Miss): إرجاع شريحة من مصفوفة محلية

إذا حاولت إنشاء مصفوفة مؤقتة داخل دالة التحليل وإرجاع شريحة مستعارة منها، يرفض مدقّق الاستعارة الشيفرة فورًا لأن المصفوفة تُحرَّر بنهاية الدالة:

```rust
// ❌ محاولة إرجاع شريحة من مصفوفة مكدس محلية [u8; 16] يُحرَّر إطارها بنهاية الدالة
struct HandshakeSlice<'a> { nonce: &'a [u8] }

fn parse_handshake_nonce<'a>() -> HandshakeSlice<'a> {
    let scratch = [0xA5u8; 16];
    // خطأ ترجمة E0515: cannot return value referencing local variable `scratch`
    HandshakeSlice { nonce: &scratch[4..12] }
}

let _ = parse_handshake_nonce();
```

**لماذا يفشل؟** التحليل الصفري النسخ يشترط أن يعيش المخزن المالك (`scratch`) أطول من `HandshakeSlice<'a>` المشتق منه؛ لذا يجب أن يملك المستدعي المخزن ويمرّر `&'a [u8]` إلى المحلّل.

---

## 4. أنماط التأطير الثنائي (`Length-Prefixed` مقابل `TLV` مقابل الفواصل)

**المشكلة:** كيف يميّز المستقبل نهاية رسالة وبداية الرسالة التالية داخل سيل متواصل من البايتات؟

**التشبيه:** الفرق يشبه **تعبئة طرود بريدية**: إما أن تكتب عدد الصفحات على غلاف الطرد (`Length-Prefixed`)، أو تضع لكل غرض بطاقة `[نوع، طول، محتوى]` (**`TLV` — Type-Length-Value**)، أو تبحث عن فاصل نصي بين الرسائل (`Delimiter`) مع خطر ظهور الفاصل داخل النص نفسه؛ ويتوقف التشبيه عند الحاجة لتخطّي حقول مجهولة، وهنا يتفوّق `TLV`.

| النمط | الشكل عبر الشبكة | سرعة التحليل | القابلية للتوسّع | خطر التهريب/الغموض | متى تختاره؟ |
| --- | --- | --- | --- | --- | --- |
| **مسبوق بالطول** | `[ver][flags][len][payload]` | **الأعلى ($O(1)$)** | متوسطة (`version`/`flags`) | منخفض جدًا مع `MAX_PAYLOAD` | بروتوكولات **استدعاء الإجراءات عن بُعد (`RPC` — Remote Procedure Call)**، أنفاق مشفّرة |
| **النوع-الطول-القيمة (`TLV`)** | `[tag][len][value]...` | عالية (قفز بـ `len`) | **ممتازة** (تخطّي المجهول) | منخفض إن مُنع التكرار | ترويسات متغيّرة، `TLS`، و**الترميز القياسي الحتمي للشهادات (`ASN.1/DER`)** |
| **فواصل نصية** | `...\r\n\r\n` | بطيئة ($O(n)$ مسح) | عالية لكن غامضة | **مرتفع** (تهريب الطلبات `Request Smuggling`) | تجنّبه في البروتوكولات الثنائية |

```rust
fn find_tlv<'a>(mut buf: &'a [u8], wanted: u8) -> Option<&'a [u8]> {
    while let Some((&tag, rest)) = buf.split_first() {
        let (&len, after_len) = rest.split_first()?;
        let (val, tail) = after_len.split_at_checked(usize::from(len))?;
        if tag == wanted {
            return Some(val);
        }
        buf = tail; // قفز فوري فوق الحقول المجهولة دون نسخ
    }
    None
}
let stream = [0x99, 2, 0xAA, 0xBB, 0x02, 2, b'o', b'k'];
let Some(val) = find_tlv(&stream, 0x02) else { return };
println!("tlv_found={val:?}");
// tlv_found=[111, 107]
```

**شرح خطوةً بخطوة:**
1. تقرأ `split_first()` وسم الحقل `tag` ثم طوله `len`، وتقتطع `split_at_checked` القيمة `val` وبقية التدفق `tail` دون أي نسخ أو `panic!`.
2. عند مصادفة وسم مجهول (`0x99`)، تقفز الحلقة مباشرةً إلى `tail` بزمن $O(1)$ لكل حقل دون الحاجة لفهم بنيته الداخلية.
3. حين تطابق `tag == wanted` (`0x02`)، تعيد الدالة شريحة `&'a [u8]` مستعارة مباشرةً من المخزن الأصلي.

---

## 5. المحاذاة (`Alignment`) والتحليل الصفري النسخ عبر `zerocopy`

**المشكلة:** تحويل `&[u8]` مباشرةً إلى `&MyStruct` عبر `unsafe` و `transmute` يسبّب **سلوكًا غير معرّف (`UB` — Undefined Behavior)** فوريًا بسبب خرق المحاذاة، والحشو الداخلي (`Padding`)، وأنماط البتّات المحرّمة (`bool = 2`)، واختلاف الترتيب.

**التشبيه:** الأمر يشبه **إجبار شاحنة عريضة على دخول ممر ضيّق غير ممهّد**: قد تبدو المساحة كافية نظريًا، لكن أي إزاحة بمقدار بايت واحد تكسر المحور فورًا؛ في المقابل تفحص حزمة **`zerocopy`** أبعاد الهيكل وقت الترجمة قبل السماح بالعبور؛ ويتوقف التشبيه عند الحقول متغيّرة الطول التي لا يناسبها التحويل المباشر.

```rust
// [خارجي: يتطلب حزمة zerocopy مع ميزة derive]
use zerocopy::{FromBytes, Immutable, KnownLayout, Unaligned};
use zerocopy::byteorder::network_endian::U16;

#[derive(FromBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct WireHeader {
    version: u8,
    flags: u8,
    len: U16, // Big-Endian صريح ومحاذاة 1 بايت — صفر UB وصفر نسخ
}

fn parse_header_zerocopy(buf: &[u8]) -> Option<(&WireHeader, &[u8])> {
    WireHeader::ref_from_prefix(buf).ok()
}
```

**شرح خطوةً بخطوة:**
1. تضمن السمة `#[repr(C)]` مع أنواع بمحاذاة `1` بايت (`u8` و `U16`) خلوّ الهيكل من أي حشو خفي.
2. تثبت السمات `FromBytes` و `Unaligned` وقت الترجمة أن أي تسلسل بايتات صالح لهذا الهيكل وبأي محاذاة.
3. تُعيد `WireHeader::ref_from_prefix(buf)` مرجعًا مباشرًا للترويسة مع بقية الشريحة بصفر نسخ وبدون `unsafe`.

---

## 6. تأطير تدفّق `TCP` عبر `std::net` و `BytesMut`

**المشكلة:** بروتوكول `TCP` يسلّم بايتات متصلة بلا حدود رسائل؛ فاستدعاء `read` واحد قد يعيد نصف إطار، بينما تخصيص `Vec` وفق طول قادم من الشبكة قبل فحص السقف يفتح **هجوم استنزاف الذاكرة (`OOM DoS` — Out-Of-Memory Denial of Service)**.

**التشبيه:** تخيّل اتصال `TCP` كـ **أنبوب ماء مستمر (`Byte Stream`)** لا كصندوق بريد برسائل منفصلة: قد يصل الإطار على دفعتين أو تندمج رسالتان في قراءة واحدة (**`Coalescing`**)؛ ويتوقف التشبيه لأن `TCP` يوفّر نافذة استقبال تضغط عكسيًا (**`Backpressure`**) على المرسل عند توقف القراءة.

```rust
use std::io::{self, ErrorKind, Read};

fn read_bounded_frame(stream: &mut impl Read, buf: &mut Vec<u8>) -> io::Result<()> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr)?;
    let len = u16::from_be_bytes([hdr[2], hdr[3]]);
    if hdr[0] != 1 || len > 512 {
        return Err(io::Error::from(ErrorKind::InvalidData));
    }
    buf.resize(usize::from(len), 0);
    stream.read_exact(buf)
}
let mut out = Vec::new();
assert!(read_bounded_frame(&mut &[1u8, 0, 0, 2, b'o', b'k'][..], &mut out).is_ok());
assert_eq!(out, b"ok");
```

**شرح خطوةً بخطوة:**
1. تقرأ `read_exact(&mut hdr)` الترويسة كاملةً (`4` بايتات) حتى لو وصلت مجزّأة عبر الشبكة.
2. نفحص الإصدار (`hdr[0] == 1`) وسقف الطول (`len <= 512`) **قبل** أي `buf.resize` ونرفض الترويسة الفاسدة عبر `io::Error::from(ErrorKind::InvalidData)` بصفر تخصيصات كومة (على عكس `io::Error::new` التي تغلّف الخطأ على الكومة).
3. نقرأ الحمولة الكاملة في المخزن المعاد استخدامه (وفي الخوادم غير الحاجزة نستخدم `bytes::BytesMut` مع `advance(4)` و `split_to(len).freeze()` بتكلفة $O(1)$ بدل `Vec::drain`).

### خطأ قريب: `read` واحدة دون `read_exact`

يفترض كثيرون أن استدعاءً واحدًا لـ `Read::read` يعيد الإطار كاملًا، لكن المثال التالي يكشف كيف تعود القراءة بعدد بايتات جزئي فقط:

```rust
// ❌ [runtime] قراءة واحدة بـ Read::read لا تضمن اكتمال الإطار عند تجزئة TCP
use std::io::{Cursor, Read};

let mut partial = Cursor::new([0x01u8, 0x04]); // وصل بايتان فقط من إطار بطول 7 بايتات
let mut buf = [0u8; 16];
let n = partial.read(&mut buf).unwrap();
assert_eq!(n, 7, "read أعادت {n} بايت فقط بدل الإطار الكامل (7 بايت)");
```

- **تطبيق عملي قابل للتشغيل:** جرّب `parse_frame` و `parse_tlv` و `decode_quic_varint` و `read_bounded_frame_with_deadline` في [`src/framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs) ضمن [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `parse_bounded_frame` بصفر تبعيات في [`ex-09-constant-time/src/framing.rs`](../exercises/ex-09-constant-time/src/framing.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

---

## 7. مكدّس الشبكة وميزانية `MTU`/`MSS` وحدود النقل الآمن

**المشكلة:** وضع محلّل إطارات فوق مقبس خام دون احترام طبقات النقل الآمن وميزانية حجم الحزمة يعرّض الاتصال للتنصّت أو التجزئة وفقدان الحزم.

**التشبيه:** مكدّس الشبكة يشبه **مظاريف متداخلة في الشحن**: لكل شاحنة حمولة قصوى (**`MTU`** — أقصى وحدة نقل، `1500` بايت على Ethernet)، وبعد خصم وزن الغلافين (`IP` و `TCP`) تبقى لك سعة الحمولة الفعلية (**`MSS`** — أقصى حجم مقطع، `1460` بايت على `IPv4` و `1440` على `IPv6`)؛ ويتوقف التشبيه عند نقل `UDP` الذي لا يملك ترويسة `TCP` بل ترويسة `8` بايتات فقط.

| الطبقة | المسؤولية | أثرها المباشر على كود Rust |
| --- | --- | --- |
| **IP (الطبقة 3)** | توجيه الحزم (`IPv4`/`IPv6`) ضمن `MTU` | تجاوز الحد يسبّب تجزئة (`Fragmentation`) ترفع الفقدان والتأخير |
| **المنافذ (`Ports`)** | توجيه الحركة للعملية (`443` HTTPS، `53` DNS) | اربط `127.0.0.1:0` في الاختبارات لمنع تعارض المنافذ |
| **TCP مقابل UDP (الطبقة 4)** | **TCP**: تدفّق بايتات موثوق؛ **UDP**: حزم مستقلة سريعة | على TCP يلزم تأطير + مهل؛ وعلى UDP افحص الحجم وتحمّل الفقدان |
| **النقل الآمن (`TLS 1.3` / `QUIC` / `Noise`)** | تشفير ومصادقة النقل (`rustls` / `quinn` / `snow`) | يحمي القناة قبل وصول البايتات لمحلّل الإطارات |
| **الإطار الثنائي (`Frame`)** | ترويسة طول ثابت + حمولة `Big-Endian` وسقف `MAX_PAYLOAD` | استخدم `from_be_bytes` و `split_at_checked` دائمًا |

```rust
fn effective_mss(mtu: u16, ip_hdr: u16, tcp_hdr: u16) -> Option<u16> {
    mtu.checked_sub(ip_hdr)?.checked_sub(tcp_hdr)
}

assert_eq!(effective_mss(1500, 20, 20), Some(1460)); // IPv4
assert_eq!(effective_mss(1500, 40, 20), Some(1440)); // IPv6
assert_eq!(effective_mss(30, 20, 20), None);         // رفض التفاف الطرح
println!("ipv4_mss=1460 ipv6_mss=1440");
// ipv4_mss=1460 ipv6_mss=1440
```

**شرح خطوةً بخطوة:**
1. تطرح `effective_mss` ترويسة `IP` (`20` بايتًا لـ `IPv4` أو `40` لـ `IPv6`) وترويسة `TCP` (`20` بايتًا) عبر `checked_sub` لإرجاع `None` بدل الالتفاف إن كان `MTU` أصغر من الترويسات.
2. **حدّ طبقة التأطير وجسر النقل الآمن:** يبدأ دور محلّل الإطارات **فوق** قناة نقل مشفّرة قياسية (`TLS 1.3` أو `Noise` على `TCP`، أو `QUIC` مع بتّ عدم التجزئة `DF`)؛ والتشريح الكامل لها يغطّيه [الدرس 11.3: النقل الآمن وإدارة المفاتيح العتادية](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).

---

## 8. ميزانية رزم `QUIC` الابتدائية (`RFC 9000 §14.1`) واكتشاف `DPLPMTUD`

**المشكلة:** إذا أرسل عميل **`QUIC`** (نقل مشفّر فوق `UDP`) رزمة ابتدائية أصغر من `1200` بايتًا فُتحت ثغرة تضخيم (`Amplification`)، وإذا تجاوزت سقف `UDP` على المسار تجزّأت الرزمة أو سقطت.

**التشبيه:** رزمة `QUIC` الابتدائية تشبه **حقيبة سفر لها حدّ أدنى وحدّ أقصى صارمان**: يجب ألّا تقلّ عن `1200` بايتًا وألّا تتجاوز سعة `UDP` القصوى بعد خصم ترويستَي `IP` و `UDP` (`1472` بايتًا على `IPv4` و `1452` على `IPv6` عند `MTU = 1500`)؛ ويتوقف التشبيه لأن `QUIC` يوسّع الحدّ ديناميكيًا عبر **اكتشاف أقصى وحدة نقل للمسار عبر طبقة الرزم (`DPLPMTUD` — Datagram Packetization Layer Path MTU Discovery)**.

```rust
fn valid_quic_initial(udp_payload: u16, path_mtu: u16, ip_hdr: u16, udp_hdr: u16) -> bool {
    path_mtu
        .checked_sub(ip_hdr)
        .and_then(|n| n.checked_sub(udp_hdr))
        .is_some_and(|max_udp| (1200..=max_udp).contains(&udp_payload))
}

assert!(valid_quic_initial(1472, 1500, 20, 8) && !valid_quic_initial(1473, 1500, 20, 8));
assert!(valid_quic_initial(1452, 1500, 40, 8) && !valid_quic_initial(1453, 1500, 40, 8));
assert!(valid_quic_initial(1200, 1500, 40, 8) && !valid_quic_initial(1199, 1500, 40, 8));
println!("quic_max_udp=(1472, 1452)");
// quic_max_udp=(1472, 1452)
```

**شرح خطوةً بخطوة:**
1. تطرح `valid_quic_initial` ترويسة `IP` (`20` لـ `IPv4` أو `40` لـ `IPv6`) وترويسة `UDP` (`8` بايتات) من `path_mtu` عبر `checked_sub` لحساب السقف الأقصى (`1472` على `IPv4` و `1452` على `IPv6`).
2. تفرض الدالة نطاق `1200..=max_udp` وفق `RFC 9000 §14.1` فتقبل الحدّين `1200` و `max_udp` وترفض `1199` أو `max_udp + 1` دون التسبب في تجزئة `IP`.

---

## مقارنة طرق التحليل والتعامل مع البايتات

| الأسلوب | التخصيص (Heap) | خطر `panic!` أو التعليق | متى تستخدمه؟ |
| --- | --- | --- | --- |
| **`Cursor<'a>` + `split_at_checked` + `from_be_bytes`** | **صفر** | **معدوم** | محلّلات البروتوكولات الثنائية عالية الموثوقية بلا تبعيات |
| **`read_exact` / `BytesMut` + `MAX_PAYLOAD` + مهل** | مخزن واحد محدود | **معدوم** | قراءة الإطارات من `TcpStream` أو تدفّقات غير حاجزة |
| الفهرسة المباشرة `&input[..len]` أو `stream.read` بلا مهلة | صفر | **مرتفع** (`panic!`/تعليق) | تجنّبه تمامًا على مدخلات ومقابس غير موثوقة! |
| `zerocopy` (`FromBytes`) / `serde` (`#[serde(borrow)]`) / `nom` | صفر أو منخفض | منخفض مع حدود قصوى | ترويسات معقدة أو بروتوكولات قياسية (`TLS`/`ASN.1`) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `from_be_bytes` بدل `from_ne_bytes`؟** بروتوكولات الشبكة تعتمد `Big-Endian`؛ استخدام `from_ne_bytes` يكسر التوافق فورًا بين معالجات `Little-Endian` و `Big-Endian`.
- **متى يتوقف التحليل الصفري النسخ؟** عندما تكون الحمولة **مضغوطة** (`zstd`/`gzip`) أو **مشفّرة** (ما لم تُفكّ موضعيًا `in-place` داخل `&mut [u8]`)، أو عند الحاجة للاحتفاظ بالبيانات بعد إعادة استخدام المخزن.
- **قاعدة التحليل الأمني (`Bounds + Caps + Deadlines`):** لا تُخصّص أبدًا `Vec::with_capacity(len_from_network)` قبل التحقق من `version` و `len <= MAX_PAYLOAD`، ولا تقبل اتصالًا بلا مهلة إجمالية (انظر الملحق الاختياري لتفاصيل الحجز القابل للفشل وتسميم آلة الحالة).

## خطأ شائع

> **الخطأ:** استخدام `unsafe` لتحويل `&[u8]` مباشرةً إلى `&MyStruct` عبر `std::mem::transmute` أو `*(ptr as *const MyStruct)` بحجة تسريع التحليل.
> **التصحيح:** شريحة الشبكة قد لا تطابق محاذاة `MyStruct` وقد تحوي أنماط بتّات غير صالحة (`bool = 2`) وحشوًا غير مهيّأ، مما يسبّب **`UB` فوريًا**؛ استخدم `Cursor<'a>` مع `from_be_bytes` أو حزمة مدقّقة بالترجمة مثل **`zerocopy`** (`FromBytes` + `Unaligned`).

## توقّع النتيجة

ما القيمة العشرية لـ `u16::from_be_bytes([0x01, 0x02])` مقارنةً بـ `u16::from_le_bytes([0x01, 0x02])`؟

```rust
let be = u16::from_be_bytes([0x01, 0x02]);
let le = u16::from_le_bytes([0x01, 0x02]);
println!("BE={be} | LE={le}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`BE=258 | LE=513`**.
في `Big-Endian` البايت الأعلى قيمةً يأتي أولًا (`1 * 256 + 2 = 258`)، بينما في `Little-Endian` البايت الأدنى قيمةً أولًا (`2 * 256 + 1 = 513`).

</details>

## تحدي

اكتب دالة `parse_tlv<'a>(input: &'a [u8]) -> Option<(u8, &'a [u8], &'a [u8])>` تحلّل إطار **TLV** (`[tag: u8][len: u8][value: len bytes]`) بأمان صفري النسخ باستخدام `split_at_checked` دون أي `panic!`، وتحقّق من رفض الإطار المبتور.

<details>
<summary>الحل المقترح</summary>

```rust
fn parse_tlv<'a>(input: &'a [u8]) -> Option<(u8, &'a [u8], &'a [u8])> {
    let (hdr, rest) = input.split_at_checked(2)?;
    let (val, tail) = rest.split_at_checked(usize::from(hdr[1]))?;
    Some((hdr[0], val, tail))
}

assert_eq!(
    parse_tlv(&[0x0A, 2, 0x11, 0x22, 0xFF]),
    Some((0x0A, &[0x11, 0x22][..], &[0xFF][..])),
);
assert_eq!(parse_tlv(&[0x0A, 5, 0x11]), None);
println!("tlv zero-copy parser ok");
// tlv zero-copy parser ok
```

**شرح مختصر:** تقتطع `split_at_checked` الترويسة (`2` بايت) ثم الحمولة بطول `hdr[1]` دون نسخ أو `panic!`، وتعيد `None` فورًا عند بتر الدخل.

</details>

---

## ملحق التحصين الإنتاجي: الترميز القياسي، `BytesMut`، وتسميم الحالة (اختياري ويمكن تخطيه في القراءة الأولى)

> **ملاحظة:** هذا الملحق **اختياري ويمكن تخطيه في القراءة الأولى**؛ يعرض تفاصيل الإنتاج المتقدمة ضد التباين بين المحلّلات، وتهريب الإطارات، وهجمات التباطؤ (`Slowloris`) والإغراق.

### 1. أولوية الترويسة (`Header-First Priority`)، `QUIC Varint` (`RFC 9000 §16`)، وحالات `TLV` العدوانية

- **أولوية الترويسة (`Header-First Priority`):** في محلّلات الإنتاج (مثل `framing.rs`)، افصل الترويسة الكاملة (`4` بايتات) أولًا قبل فحص `version` حتى تُعيد أي قراءة جزئية أقصر من `4` بايتات `Truncated` بحتمية موحّدة.
- **قاعدة `QUIC Varint` الدقيقة في `RFC 9000 §16`:** يحدّد البتّان الأعلى (`first >> 6`) العرض (`1`/`2`/`4`/`8` بايتات بترتيب `Big-Endian`). يسمح المعيار صراحةً بالترميزات غير الدنيا للأعداد المتغيّرة العامة (فالقيمة `37` مقبولة في بايت واحد `0x25` **وكذلك** في بايتين `0x4025`).
- **استثناء نوع الإطار والبروتوكولات الموقَّعة:** يشترط `RFC 9000 §12.4` لـ **حقل نوع الإطار (`Frame Type`)** أقصر تمثيل قياسي، كما تفرض البروتوكولات الموقَّعة (`DER`/`CBOR`) أقصر تمثيل لمنع التمثيلات المتعددة.
- **حالات `TLV` العدوانية:** امنع الوسوم الأحادية المكرّرة بـ `seen_mask`، وافرض سقف تداخل **`MAX_DEPTH`** (مثل `8`)، وارفض أي وسم حرج مجهول (`Critical Bit`) فورًا.

```rust
fn decode_quic_varint(input: &[u8]) -> Option<(u64, &[u8])> {
    let &first = input.first()?;
    let width = 1usize << (first >> 6); // 1, 2, 4, أو 8 بايتات (Big-Endian)
    let (raw, rest) = input.split_at_checked(width)?;
    let mut val = u64::from(raw[0] & 0x3F);
    for &byte in &raw[1..] {
        val = (val << 8) | u64::from(byte);
    }
    Some((val, rest)) // RFC 9000 §16: يقبل الترميزات غير الدنيا للأعداد العامة
}

assert_eq!(decode_quic_varint(&[0x25, 0xFF]), Some((37, &[0xFF][..])));
assert_eq!(decode_quic_varint(&[0x40, 0x25]), Some((37, &[][..])));
println!("RFC 9000 varint ok");
// RFC 9000 varint ok
```

**شرح خطوةً بخطوة:**
1. تستخرج `decode_quic_varint` عرض العدد (`1`/`2`/`4`/`8` بايتات) من البتّين الأعليين `first >> 6` وتقتطع الشريحة بأمان عبر `split_at_checked`.
2. تُقنّع البتّين الأعليين بـ `0x3F` وتجمّع البايتات المتبقية بترتيب `Big-Endian` للحصول على القيمة الصحيحة.
3. تقبل الدالة `[0x40, 0x25]` بوصفه تمثيلًا صالحًا للقيمة `37` وفق نص `RFC 9000 §16` للأعداد المتغيّرة العامة.

أما لحقل **نوع الإطار (`Frame Type`)** حيث يشترط `RFC 9000 §12.4` أقصر تمثيل قياسي، فنضيف فحص الحد الأدنى `min_val` فوق المحلّل العام:

```rust
fn decode_quic_frame_type(input: &[u8]) -> Option<(u64, &[u8])> {
    let &first = input.first()?;
    let (width, min_val) = match first >> 6 {
        0 => (1, 0),
        1 => (2, 0x40),
        2 => (4, 0x4000),
        _ => (8, 0x4000_0000),
    };
    let (raw, rest) = input.split_at_checked(width)?;
    let val = raw[1..].iter().fold(u64::from(raw[0] & 0x3F), |acc, &b| (acc << 8) | u64::from(b));
    (val >= min_val).then_some((val, rest))
}
assert_eq!(decode_quic_frame_type(&[0x25]), Some((37, &[][..])));
assert_eq!(decode_quic_frame_type(&[0x40, 0x25]), None); // مرفوض كنوع إطار غير أدنى
```

**شرح خطوةً بخطوة:**
1. تربط `decode_quic_frame_type` كل عرض (`1`/`2`/`4`/`8` بايتات) بأدنى قيمة مسموح بتمثيلها بهذا العرض (`0`، `0x40`، `0x4000`، `0x4000_0000`).
2. ترفض الدالة `[0x40, 0x25]` بإعادة `None` لأن القيمة `37` أصغر من `0x40` ولا تمثّل أقصر ترميز قياسي لنوع الإطار.
3. يطابق هذا الفصل الصريح تنفيذ `decode_quic_varint` و `decode_quic_frame_type` في [`framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs) ويمنع كسر التوافق الشبكي مع نظراء QUIC.

### 2. التأطير غير الحاجز عبر `bytes::BytesMut`

في الخوادم غير الحاجزة (`Tokio`/`hyper`/`tonic`)، يحرّك `buf.advance(4)` المؤشّر بتكلفة $O(1)$ وتقتطع `buf.split_to(len).freeze()` شريحة `Bytes` مملوكة بلا نسخ؛ وعند أي خطأ ترويسة يجب **إغلاق الاتصال فورًا (`Fail-Closed`)**:

```rust
// [خارجي: يتطلب حزمة bytes (المعتمدة في Tokio و hyper)]
use bytes::{Buf, Bytes, BytesMut};
fn try_decode_zero_copy(buf: &mut BytesMut, max: usize) -> Result<Option<Bytes>, &'static str> {
    let Some(hdr) = buf.get(..4) else { return Ok(None); };
    let len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
    if hdr[0] != 1 || (hdr[1] & !0x0F) != 0 || len > max {
        buf.clear();
        return Err("invalid header or payload too large");
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    buf.advance(4); // O(1): تخطّي الترويسة بلا memmove
    Ok(Some(buf.split_to(len).freeze()))
}
```

**شرح خطوةً بخطوة:**
1. تعيد الدالة `Ok(None)` بأمان إذا لم تكتمل الترويسة (`buf.len() < 4`) أو لم تصل الحمولة كاملةً (`buf.len() < 4 + len`).
2. عند فشل فحص الإصدار أو الأعلام المحجوزة أو سقف `max`، تفرّغ `buf.clear()` المخزن وتعيد خطأً لإغلاق الاتصال فورًا (`Fail-Closed`).
3. تتخطّى `buf.advance(4)` الترويسة وتقتطع `buf.split_to(len).freeze()` شريحة `Bytes` مملوكة بزمن $O(1)$ دون نسخ.

### 3. الحجز المحدود القابل للفشل (`try_reserve_exact`)، التسمّم (`DecoderState::Poisoned`)، وصدّ `EmptyFrameFlood`

في [`FrameDecoder`](../examples/level-09-crypto-pqc/src/framing.rs)، نرفض أي سعة مبدئية تتجاوز السقف الصريح **`MAX_DECODER_MAX_BUF`** (`64 KiB`) عبر **`FrameDecoder::try_with_capacity`** ونحجز المخزن عبر **`Vec::try_reserve_exact`**؛ فيعيد خطأً مهيكلًا من نوع `Copy` (`DecodeError::CapacityLimitExceeded` أو `DecodeError::AllocationFailed`) بدل إجهاض العملية عند نفاد الذاكرة (OOM).

وبعد أي خطأ قاتل (`BadVersion`، `BadFlags`، `TooLarge`، أو تجاوز `8` إطارات فارغة متتالية)، أفرغ المخزن وانتقل نهائيًا إلى حالة التسمّم (`DecoderState::Poisoned`) لرفض كل الاستدعاءات اللاحقة بـ `DecodeErr::Poisoned`. نبدأ ببناء `PoisonableBuffer` الذي يفرّغ المخزن ويمرّر خطأ السبب الصريح عبر `poison`:

```rust
#[derive(Debug, PartialEq)] enum DecodeErr { Truncated, Poisoned }
#[derive(Debug, PartialEq)] enum DecoderState { ReadingHeader, Poisoned }
struct PoisonableBuffer {
    buf: Vec<u8>,
    state: DecoderState,
}
impl PoisonableBuffer {
    fn poison(&mut self, err: DecodeErr) -> DecodeErr {
        self.buf.clear();
        self.state = DecoderState::Poisoned;
        err
    }
}
let mut p = PoisonableBuffer { buf: vec![1, 2], state: DecoderState::ReadingHeader };
assert!(p.poison(DecodeErr::Truncated) != DecodeErr::Poisoned && p.state == DecoderState::Poisoned);
```

**شرح خطوةً بخطوة:**
1. يجمع `PoisonableBuffer` مخزن البايتات `buf` مع الحالة الصريحة `DecoderState` بدل الاعتماد على أعلام متفرّقة.
2. عند أي خطأ قاتل، تفرّغ `poison(err)` المخزن عبر `self.buf.clear()` وتثبّت `self.state` على `DecoderState::Poisoned` ثم تعيد الخطأ الممرَّر `err` بدل تثبيت نوع واحد قسرًا.

وفوق انتقال الحالة هذا، تتحقّق الدالة `finish` عند نهاية التدفق من أن الحالة ليست `DecoderState::Poisoned` ومن تطابق المؤشّر `pos` مع طول `buf` قبل قبول النهاية:

```rust
#[derive(Debug, PartialEq)] enum DecodeErr { Truncated, Poisoned }
#[derive(Debug, PartialEq)] enum DecoderState { ReadingHeader, Poisoned }
fn finish(buf: &mut Vec<u8>, pos: usize, state: &mut DecoderState) -> Result<(), DecodeErr> {
    (*state != DecoderState::Poisoned).then_some(()).ok_or(DecodeErr::Poisoned)?;
    (pos == buf.len()).then_some(()).ok_or_else(|| {
        buf.clear();
        *state = DecoderState::Poisoned;
        DecodeErr::Truncated
    })
}
let (mut buf, mut state) = (vec![0x01, 0x02], DecoderState::ReadingHeader);
assert_eq!(finish(&mut buf, 0, &mut state), Err(DecodeErr::Truncated));
assert_eq!(finish(&mut buf, 0, &mut state), Err(DecodeErr::Poisoned));
assert!(buf.is_empty() && state == DecoderState::Poisoned);
```

**شرح خطوةً بخطوة:**
1. تتحقّق `finish` عند نهاية التدفق من أن الآلة ليست في حالة طرفية معطّلة (`DecoderState::Poisoned`) وأنه لم تبقَ بايتات مبتورة غير مقروءة (`pos == buf.len()`).
2. عند وجود بايتات مبتورة، تفرّغ المخزن `buf` وتنقل `state` نهائيًا إلى `DecoderState::Poisoned` فتعيد `DecodeErr::Truncated` أولًا ثم `DecodeErr::Poisoned` في أي استدعاء لاحق.

وفوق حالة التسمّم هذه، تتحقّق `FrameDecoder` في [`framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs) (`cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`) من الترويسة وسقف `MAX_PAYLOAD` وعدّاد الإطارات الفارغة المتتالية (`empty_run > 8`):

```rust
const MAX_PAYLOAD: usize = 1024;
#[derive(Debug, PartialEq)]
enum FrameErr { BadVersion(u8), BadFlags(u8), TooLarge(usize), EmptyFlood }
fn validate_header(hdr: [u8; 4], empty_run: &mut usize) -> Result<usize, FrameErr> {
    let len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
    (hdr[0] == 1).then_some(()).ok_or(FrameErr::BadVersion(hdr[0]))?;
    ((hdr[1] & !0x0F) == 0).then_some(()).ok_or(FrameErr::BadFlags(hdr[1]))?;
    (len <= MAX_PAYLOAD).then_some(()).ok_or(FrameErr::TooLarge(len))?;
    *empty_run = if len == 0 { *empty_run + 1 } else { 0 };
    (*empty_run <= 8).then_some(len).ok_or(FrameErr::EmptyFlood)
}
let mut empty_run = 0;
assert_eq!(validate_header([1, 1, 0, 2], &mut empty_run), Ok(2));
assert_eq!(validate_header([2, 0, 0, 0], &mut empty_run), Err(FrameErr::BadVersion(2)));
```

**شرح خطوةً بخطوة:**
1. ترفض `validate_header` فورًا مخالفة الإصدار (`hdr[0] != 1`) أو الأعلام المحجوزة أو تجاوز `MAX_PAYLOAD` قبل قراءة الحمولة.
2. يلاحق `empty_run` عدد الإطارات الفارغة المتتالية ويرفض الجلسة بـ `FrameErr::EmptyFlood` فور تجاوز `8` إطارات فارغة متتابعة، ثم يسمّم `FrameDecoder` حالته بالكامل عند أي خطأ.

### 4. نموذج التهديد العدواني وصدّ `Slowloris` بمهلة إجمالية (`Instant::now()`)

| الهجوم | الآلية العدوانية | الدفاع الهندسي الإلزامي |
| --- | --- | --- |
| **تضخيم الذاكرة (`OOM DoS`)** | ترويسة تدّعي `len = 4 GiB` أو سعة مخزن غير محدودة | افحص `version` و `len <= MAX_PAYLOAD`، واستخدم `FrameDecoder::try_with_capacity` (`MAX_DECODER_MAX_BUF` + `try_reserve_exact`) |
| **التباطؤ (`Slowloris`)** | إرسال بايت واحد قبل انتهاء مهلة كل `read` | افرض **مهلة إجمالية للإطار (`Total Frame Deadline`)** عبر `Instant::now()` |
| **تهريب الإطارات (`Smuggling`)** | تعدد حقول الطول أو إعادة ضبط المحلّل بعد خطأ | حقل طول وحيد، رفض الأعلام المحجوزة، وتسميم الحالة (`DecoderState::Poisoned`) |
| **إغراق الإطارات الفارغة** | ضخّ آلاف إطارات `len == 0` دون تجاوز `MAX_PAYLOAD` | سقف `DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES` + تقييد معدل الإطارات |

نبدأ بحساب الميزانية الزمنية المتبقية حتى الموعد النهائي `deadline` عبر دالة مساعدة ترفض أي مهلة منتهية بـ `ErrorKind::TimedOut`:

```rust
use std::io::{self, ErrorKind};
use std::time::{Duration, Instant};

fn remaining_budget(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| io::Error::from(ErrorKind::TimedOut))
}

let Some(past) = Instant::now().checked_sub(Duration::from_millis(1)) else { return };
assert_eq!(remaining_budget(past).unwrap_err().kind(), ErrorKind::TimedOut);
println!("deadline budget helper verified");
// deadline budget helper verified
```

**شرح خطوةً بخطوة:**
1. تحسب `deadline.checked_duration_since(Instant::now())` المدة المتبقية بأمان دون انعكاس أو `panic!` إذا تجاوزت الساعة الموعد النهائي.
2. تستبعد `.filter(|duration| !duration.is_zero())` المهلة الصفرية حتى لا تُمرَّر مهلة `0` إلى `set_read_timeout`.
3. يحوّل `ok_or_else` انتهاء الميزانية مباشرةً إلى `io::Error::from(ErrorKind::TimedOut)` بصفر تخصيصات كومة حتى لا يستنزف هجوم `Slowloris` مخصّص الذاكرة.

ثم نطبّق هذه المهلة الإجمالية داخل حلقة القراءة الكاملة على `TcpStream` لصدّ هجمات `Slowloris`:

```rust
use std::{io::{ErrorKind, Read, Result}, net::TcpStream, time::Instant};
fn read_exact_with_deadline(stream: &mut TcpStream, mut dst: &mut [u8], dl: Instant) -> Result<()> {
    while !dst.is_empty() {
        let remaining = dl.checked_duration_since(Instant::now()).filter(|d| !d.is_zero());
        stream.set_read_timeout(Some(remaining.ok_or(ErrorKind::TimedOut)?))?;
        match stream.read(dst) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => dst = &mut dst[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
let _f: fn(&mut TcpStream, &mut [u8], Instant) -> Result<()> = read_exact_with_deadline;
```

**شرح خطوةً بخطوة:**
1. تُحدّث الحلقة `stream.set_read_timeout(Some(remaining))` في كل دورة قراءة بالوقت المتبقي من المهلة الإجمالية، فلا يتمكّن المهاجم من تمديد الاتصال بإرسال بايت واحد في كل مرة.
2. تُعيد المحاولة فقط عند `ErrorKind::Interrupted`، وتُغلق فورًا عبر `io::Error::from(ErrorKind::UnexpectedEof)` أو `TimedOut` بصفر تخصيصات كومة عند انقطاع الاتصال أو انتهاء المهلة.
3. تتقدّم الشريحة `dst = &mut dst[n..]` دون أي تخصيص إضافي حتى اكتمال جميع البايتات المطلوبة أو انتهاء الموعد النهائي، كما ينفّذ [`examples/level-09-crypto-pqc/src/framing/quic_varint.rs`](../examples/level-09-crypto-pqc/src/framing/quic_varint.rs) (`encode_quic_varint` و`decode_quic_varint` و`EncodedQuicVarint` و`QuicVarintError`) تأطير `QUIC Varint` دون تخصيص كومة.

---

- التحليل الصفري النسخ (`&'a [u8]` + `Cursor<'a>` + `split_at_checked`) يجمع أعلى أداء مع انعدام `panic!` و `UB` على مدخلات الشبكة غير الموثوقة.
- على `TCP`، استخدم `read_exact` أو آلة حالة تراكمية تُغلق بأمان عند الخطأ (`DecoderState::Poisoned`)، وافحص `version` و `len <= MAX_PAYLOAD` قبل أي تخصيص، وطبّق مهلة إجمالية ضد `Slowloris`.
- حدّد `Big-Endian` صراحةً (`from_be_bytes`) ولا تحوّل `&[u8]` إلى `&Struct` بـ `transmute`؛ وضع محلّلك فوق `TLS 1.3` أو `QUIC` أو `Noise` مع احترام `MTU`/`MSS`.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [RFC 8446 (TLS 1.3)](https://datatracker.ietf.org/doc/html/rfc8446)، [RFC 9000 (QUIC)](https://datatracker.ietf.org/doc/html/rfc9000)، [Noise Protocol Framework](https://noiseprotocol.org/)، [`rustls`](https://docs.rs/rustls/)، [`quinn`](https://docs.rs/quinn/)، [`zerocopy`](https://docs.rs/zerocopy/)، [The Rust Performance Book](https://nnethercote.github.io/perf-book/) | **السابق:** [8.5 محلّلات SIMD والأقنعة البتّية والماسحات بلا تفرّع](../level-08-performance-profiling-simd/05-simd-parsers-bitmasks-and-branchless-scanners.md) | **التالي:** [9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار](02-classical-crypto-constant-time-and-zeroize.md) | **الدليل:** [دليل المستوى](./README.md)
