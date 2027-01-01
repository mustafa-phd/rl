# 9.1 البروتوكولات الثنائية والتحليل الصفري النسخ (`Zero-Copy Parsing`)

عندما يستقبل خادم شبكة حزمة بايتات خام، فإن تحويل كل حقل فيها إلى `Vec` أو `String` مستقل يهدر الذاكرة ووقت المعالج ويفتح بابًا لهجمات استنزاف الموارد. في Rust نعتمد **التحليل الصفري النسخ (`Zero-Copy Parsing`)**: نستعير شرائح `&'a [u8]` مباشرةً من مخزن الاستقبال الأصلي بلا أي تخصيص كومة، ونفكّ الأرقام بترتيب الشبكة الصريح دون `panic!` أو `unsafe`.

**خريطة الدرس:** محلّل صفري النسخ ← ترتيب الشبكة (`Big-Endian`) ← `Cursor<'a>` ← الأعلام والترويسة ← التأطير (`Length-Prefixed` وترميز النوع والطول والقيمة `TLV`) ← المحاذاة و`zerocopy` ← تأطير بروتوكول التحكم في النقل (`TCP`) عبر `std::net` و`BytesMut` ← النقل الآمن وهندسة وحدة النقل القصوى (`MTU`) والحجم الأقصى للمقطع (`MSS` — *Maximum Segment Size*) ← ملحق التحصين.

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

fn main() {
    let raw = [0x01, 0x04, 0x00, 0x03, b'o', b'k', b'!', 0xFF];
    let Some((ver, flags, payload, rest)) = parse_wire(&raw) else { return };
    println!("ver={ver} flags={flags} payload={payload:?} rest={rest:02X?}");
    // ver=1 flags=4 payload=[111, 107, 33] rest=[FF]
    println!("truncated={:?}", parse_wire(&[0x01, 0x04]));
    // truncated=None
}
```

**لماذا يحمي هذا الأسلوب المحلّل من الانهيار؟** تقسم `split_at_checked(4)?` الترويسة وتعيد `None` بأمان بدل `panic!` عند البتر، بينما تقرأ `u16::from_be_bytes` الطول بترتيب الشبكة (`Big-Endian` — البايت الأعلى قيمةً أولًا) وتعيد `payload` و`rest` كشريحتين مستعارتين مباشرةً من `raw` بصفر تخصيص كومة.

---

## 1. ترتيب الشبكة (`Big-Endian` مقابل `Little-Endian`)

**المشكلة:** تخزّن معالجات `x86_64` و `ARM64` الأعداد بترتيب **`Little-Endian`** (الأقل قيمةً أولًا)، بينما تعتمد بروتوكولات الشبكة ترتيب **`Big-Endian`** (الأعلى قيمةً أولًا).

**التشبيه:** الفرق يشبه **قراءة التاريخ بين بلدين** (`يوم/شهر` مقابل `شهر/يوم`): الرقم نفسه `01/02` يعني معنيين مختلفين ما لم يتفق الطرفان على ترتيب صريح في **صيغة النقل (`Wire Format`)**؛ ويتوقف التشبيه عند بايت واحد (`u8`) لأنه لا يتأثر بالترتيب.

وتشمل هذه البروتوكولات بروتوكول الإنترنت (**`IP`**)، وبروتوكول التحكّم بالنقل (**`TCP`**)، وبروتوكول رزم المستخدم (**`UDP`**)، وأمن طبقة النقل (**`TLS`**)، ونظام أسماء النطاقات (**`DNS`**).

```rust
let wire_len = [0x01u8, 0x00u8]; // 256 في ترتيب Big-Endian
assert_eq!(u16::from_be_bytes(wire_len), 256);
println!("be={}", u16::from_be_bytes(wire_len));
// be=256
```

**لماذا نلزم `from_be_bytes` هنا؟** يمثّل البايت الأول `0x01` منزلة `256` في ترتيب الشبكة (`Big-Endian`)، فتُعيد `u16::from_be_bytes` دائمًا `256` على أي معالج؛ بخلاف `from_ne_bytes` التي تقلب القيمة صمتًا على معالجات `Little-Endian` كما في المثال القريب التالي:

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
struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take_bytes(&mut self, count: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.buf.split_at_checked(count)?;
        self.buf = tail;
        Some(head)
    }
}

let raw = [0x01, 0x02, 0x03, 0x04];
let mut cursor = Cursor { buf: &raw };
let Some(first) = cursor.take_bytes(2) else {
    return;
};
let Some(second) = cursor.take_bytes(2) else {
    return;
};
assert_eq!(first, &[0x01, 0x02][..]);
assert_eq!(second, &[0x03, 0x04][..]);
```

**لماذا لا يتعارض `first` مع الاستدعاء الثاني؟** لأن `take_bytes` تستعير `&mut self` بعمر قصير ينتهي فور العودة لكنها تعيد شريحة بعمر المخزن الأصلي `'a`؛ فيسمح مدقّق الاستعارة بالاحتفاظ بـ `first` واستخراج `second` دون تعارض.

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

**كيف يصدّ القناع بتّات التهريب؟** يحدّد `ALLOWED_FLAGS_MASK = 0x0F` البتّات الأربع الدنيا المسموح بها، فيعكس `!` القناع إلى `0xF0`؛ وأي قيمة غير صفرية في `flags & !ALLOWED_FLAGS_MASK` تعني وجود بتّ محجوز وتُرفض فورًا.

```text
Receive Buffer (&'a [u8]):
+---------+-------+-----------+-------------------------+-------------------+
| ver (1B)| fl(1B)| len (2B)  |     payload (len B)     |  remaining (&'a)  |
|  hdr[0] | hdr[1]| Big-Endian|   &'a [u8] (0-copy)     |  next frame(s)... |
+---------+-------+-----------+-------------------------+-------------------+
|<----- 4-byte Header ------->|
        +--> 1. split_at_checked(4)   -> HeaderShort if < 4B
        +--> 2. version == 1          -> BadVersion
        +--> 3. flags & !0x0F == 0    -> ReservedFlags (reserved bits)
        +--> 4. len <= MAX_PAYLOAD    -> PayloadOverLimit
        +--> 5. split_at_checked(len) -> PayloadShort if payload incomplete
```

---

## مثال عملي: التحقق من الترويسة وفصل الحمولة بـ `parse_frame`

**المشكلة:** كيف نجمع فحص الإصدار والأعلام وسقف الحمولة `MAX_PAYLOAD` في عقد واحد يرفض الترويسات الفاسدة قبل لمس الحمولة؟

**التشبيه:** الأمر يشبه **بوّابة جمارك تفحص جواز السفر ووزن الحقيبة قبل فتحها**: إن كان الجواز منتهيًا أو الوزن يتجاوز السقف، تُرفَض الحقيبة فورًا دون هدر وقت أو ذاكرة؛ ويتوقف التشبيه عند تيارات `TCP` الجزئية التي تحتاج تخزينًا مؤقتًا حتى تكتمل الترويسة.

```rust
const MAX_PAYLOAD: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseError {
    HeaderShort,
    BadVersion,
    ReservedFlags,
    PayloadOverLimit,
    PayloadShort,
}

#[derive(Debug, PartialEq, Eq)]
struct Frame<'a> {
    version: u8,
    flags: u8,
    payload: &'a [u8],
}

fn parse_frame(input: &[u8]) -> Result<(Frame<'_>, &[u8]), ParseError> {
    let (header, rest) = input
        .split_at_checked(4)
        .ok_or(ParseError::HeaderShort)?;
    let version = header[0];
    let flags = header[1];
    let payload_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if version != 1 {
        return Err(ParseError::BadVersion);
    }
    if (flags & !0x0F) != 0 {
        return Err(ParseError::ReservedFlags);
    }
    if payload_len > MAX_PAYLOAD {
        return Err(ParseError::PayloadOverLimit);
    }
    let (payload, remaining) = rest
        .split_at_checked(payload_len)
        .ok_or(ParseError::PayloadShort)?;
    Ok((Frame { version, flags, payload }, remaining))
}

let raw = [0x01, 0x04, 0x00, 0x03, b'o', b'k', b'!', 0xFF];
let Ok((frame, remaining)) = parse_frame(&raw) else {
    return;
};
assert_eq!(frame.version, 1);
assert_eq!(frame.flags, 4);
assert_eq!(frame.payload, &b"ok!"[..]);
assert_eq!(remaining, &[0xFF][..]);
println!(
    "version={} flags={} payload={:?} remaining={remaining:X?}",
    frame.version, frame.flags, frame.payload
);
// version=1 flags=4 payload=[111, 107, 33] remaining=[FF]
```

**لماذا يحمي هذا الترتيب وتعداد `ParseError` ثابت الأمان؟** تفصل `split_at_checked(4)` الترويسة أولًا فتعطي `ParseError::HeaderShort` لأي حزمة أقصر من 4 بايتات، ثم تفحص الإصدار (`BadVersion`) والأعلام المحجوزة (`ReservedFlags`) وسقف `MAX_PAYLOAD` (`1024` بايتًا عبر `PayloadOverLimit`) قبل اقتطاع الحمولة في `Frame` أو إرجاع `PayloadShort` بلا نسخ.

وللاطلاع على تصميم `FrameHeader` المحصَّن ذي الحقول الخاصة والمُنشئات المُتحقَّق منها ودوال القراءة `const fn` في المثال المرجعي وتمرين المختبر، راجع [`src/framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs) و[`exercises/ex-09-constant-time/src/framing.rs`](../exercises/ex-09-constant-time/src/framing.rs).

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

**كيف يتخطّى المحلّل الوسوم المجهولة بأمان؟** تقرأ `split_first()` الوسم والطول وتقتطع `split_at_checked` القيمة والذيل بلا نسخ أو `panic!`؛ فتقفز الحلقة فوق أي وسم مجهول (`0x99`) بزمن $O(1)$ وتعيد شريحة `&'a [u8]` مباشرةً عند مطابقة `wanted`.

---

## 5. المحاذاة (`Alignment`) والتحليل الصفري النسخ عبر `zerocopy`

**المشكلة:** تحويل `&[u8]` إلى `&MyStruct` عبر `unsafe` و `transmute` يسبّب **سلوكًا غير معرّف (`UB` — Undefined Behavior)** بسبب خرق المحاذاة أو الحشو (`Padding`) أو أنماط البتّات المحرّمة.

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

**لماذا ينعدم الحشو ومخاطر المحاذاة هنا؟** تضمن `#[repr(C)]` مع أنواع بمحاذاة `1` بايت (`u8` و`U16`) خلوّ الهيكل من أي حشو خفي، وتثبت `FromBytes` و`Unaligned` وقت الترجمة صلاحية أي بايتات وبأي محاذاة، فتعيد `ref_from_prefix` مرجعًا مباشرًا بلا `unsafe`.

---

## 6. تأطير تدفّق `TCP` عبر `std::net` و `BytesMut`

**المشكلة:** بروتوكول `TCP` يسلّم بايتات متصلة بلا حدود رسائل؛ فاستدعاء `read` واحد قد يعيد نصف إطار، بينما تخصيص `Vec` وفق طول قادم من الشبكة قبل فحص السقف يفتح **هجوم استنزاف الذاكرة (`OOM DoS` — Out-Of-Memory Denial of Service)**.

**التشبيه:** تخيّل اتصال `TCP` كـ **أنبوب ماء مستمر (`Byte Stream`)** لا كصندوق بريد برسائل منفصلة: قد يصل الإطار على دفعتين أو تندمج رسالتان في قراءة واحدة (**`Coalescing`**)؛ ويتوقف التشبيه لأن `TCP` يوفّر نافذة استقبال تضغط عكسيًا (**`Backpressure`**) على المرسل عند توقف القراءة.

```rust
use std::io::{self, ErrorKind, Read};

fn read_bounded_frame<R: Read>(stream: &mut R, buf: &mut Vec<u8>) -> io::Result<()> {
    buf.clear();
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr)?;
    let len = u16::from_be_bytes([hdr[2], hdr[3]]);
    if hdr[0] != 1 || (hdr[1] & !0x0F) != 0 || len > 512 {
        return Err(io::Error::from(ErrorKind::InvalidData));
    }
    buf.resize(usize::from(len), 0);
    if let Err(err) = stream.read_exact(buf) {
        buf.clear();
        return Err(err);
    }
    Ok(())
}
let mut out = Vec::new();
assert!(read_bounded_frame(&mut &[1u8, 0, 0, 2, b'o', b'k'][..], &mut out).is_ok());
assert_eq!(out, b"ok");
```

**لماذا نفحص السقف والأعلام قبل `buf.resize` ونفرّغ المخزن عند الفشل؟** تقرأ `read_exact` الترويسة كاملةً حتى لو تجزّأت عبر `TCP`، ثم نفحص الإصدار والأعلام المحجوزة `(hdr[1] & !0x0F) != 0` وسقف `512` قبل أي تخصيص مع إرجاع `ErrorKind::InvalidData` بصفر تخصيصات، ونفرّغ `buf` عند خطأ القراءة كي لا تبقى بايتات جزئية فاسدة.

### خطأ قريب: `read` واحدة دون `read_exact`

يفترض كثيرون أن استدعاءً واحدًا لـ `Read::read` يعيد الإطار كاملًا، لكن المثال التالي يكشف كيف تعود القراءة بعدد بايتات جزئي فقط:

```rust,runtime_fail
// ❌ [runtime] قراءة واحدة بـ Read::read لا تضمن اكتمال الإطار عند تجزئة TCP
use std::io::{Cursor, Read};

let mut partial = Cursor::new([0x01u8, 0x04]); // وصل بايتان فقط من إطار بطول 7 بايتات
let mut buf = [0u8; 16];
let bytes_read = partial.read(&mut buf).unwrap();
assert_eq!(bytes_read, 7, "read أعادت {bytes_read} بايت فقط بدل الإطار الكامل (7 بايت)");
```

- **تطبيق عملي قابل للتشغيل:** جرّب `parse_frame` و `parse_tlv` و `decode_quic_varint` و `read_bounded_frame_with_deadline` في [`src/framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs) ضمن [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `parse_bounded_frame` بصفر تبعيات في [`ex-09-constant-time/src/framing.rs`](../exercises/ex-09-constant-time/src/framing.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

## 7. مكدّس الشبكة وميزانية `MTU`/`MSS` وحدود النقل الآمن

**المشكلة:** وضع محلّل إطارات فوق مقبس خام دون احترام طبقات النقل الآمن وميزانية حجم الحزمة يعرّض الاتصال للتنصّت أو التجزئة وفقدان الحزم.

**التشبيه:** مكدّس الشبكة يشبه **مظاريف متداخلة في الشحن**: لكل شاحنة حمولة قصوى (**`MTU`** — أقصى وحدة نقل، `1500` بايت على Ethernet)، وبعد خصم وزن الغلافين (`IP` و `TCP`) تبقى لك سعة الحمولة الفعلية (**`MSS`** — أقصى حجم مقطع، `1460` بايت على `IPv4` و `1440` على `IPv6`)؛ ويتوقف التشبيه عند نقل `UDP` الذي لا يملك ترويسة `TCP` بل ترويسة `8` بايتات فقط.

| الطبقة | المسؤولية | أثرها المباشر على كود Rust |
| --- | --- | --- |
| **IP (الطبقة 3)** | توجيه الحزم (`IPv4`/`IPv6`) ضمن `MTU` | تجاوز الحد يسبّب تجزئة (`Fragmentation`) ترفع الفقدان والتأخير |
| **المنافذ (`Ports`)** | توجيه الحركة للعملية (`443` HTTPS، `53` DNS) | اربط `127.0.0.1:0` في الاختبارات لمنع تعارض المنافذ |
| **TCP مقابل UDP (الطبقة 4)** | **TCP**: تدفّق بايتات موثوق؛ **UDP**: حزم مستقلة سريعة | على TCP يلزم تأطير + مهل؛ وعلى UDP افحص الحجم وتحمّل الفقدان |
| **النقل الآمن (`TLS 1.3` / `QUIC` — نقل سريع مشفّر فوق `UDP` / `Noise` — إطار مصافحة وتشفير)** | تشفير ومصادقة النقل (`rustls` / `quinn` / `snow`) | يحمي القناة قبل وصول البايتات لمحلّل الإطارات |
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

**لماذا نستخدم `checked_sub` لحساب `MSS`؟** طرح ترويستَي `IP` (20 أو 40 بايت) و`TCP` (20 بايت) عبر `checked_sub` يعيد `None` بدل الالتفاف إذا كان `MTU` أصغر من الترويسات.

ويبدأ دور محلّل الإطارات **فوق** قناة نقل مشفّرة قياسية (`TLS 1.3` أو `Noise` أو `QUIC` مع **بتّ منع التجزئة `DF` — *Don't Fragment*** لمنع تقطيع الحزم على المسار) كما نفصّله في [الدرس 11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).

---

## 8. ميزانية رزم `QUIC` الابتدائية (`RFC 9000 §14.1`) ومعلمة `max_udp_payload_size`

**المشكلة:** يخلط كثيرون في **`QUIC`** بين حدَّين مختلفين تمامًا: **الحدّ الأدنى الإلزامي** لرزم `UDP` الحاملة لرزمة ابتدائية (`1200` بايتًا)، و**السقف الأقصى** لحمولة `UDP` المسموح بها على المسار. فإرسال رزمة ابتدائية أصغر من `1200` بايتًا يفتح ثغرة تضخيم (`Amplification`) ولا يثبت صلاحية المسار، بينما تجاوز السقف الأقصى يؤدي إلى تجزئة `IP` أو إسقاط الرزمة.

**التشبيه:** رزمة `QUIC` الابتدائية تشبه **حقيبة سفر لها أرضية دنيا وسقف أعلى مستقلّان**: تفرض المواصفة `RFC 9000 §14.1` **أرضية دنيا (`Minimum Floor`) قدرها `1200` بايتًا** لمنع التضخيم والتأكّد من دعم المسار لأدنى `MTU`.

أما **السقف الأقصى (`Maximum Ceiling`)** فيحدّده الأصغر بين معلمة النقل **`max_udp_payload_size`** وسعة المسار الفعلية (`1472` على `IPv4` و`1452` على `IPv6` عند `MTU = 1500`) لمنع التجزئة؛ ويتوقف التشبيه لأن `QUIC` يختبر رفع السقف لاحقًا عبر **اكتشاف أقصى وحدة نقل للمسار عبر طبقة الرزم (`DPLPMTUD` — Datagram Packetization Layer Path MTU Discovery)**.

```rust
const MIN_INITIAL_UDP_PAYLOAD: u16 = 1_200; // RFC 9000 §14.1: الحدّ الأدنى لرزمة Initial

fn valid_quic_initial(
    udp_payload: u16, path_mtu: u16, ip_header: u16, udp_header: u16, max_udp_payload_size: u16,
) -> bool {
    let Some(path_ceiling) = path_mtu
        .checked_sub(ip_header)
        .and_then(|after_ip| after_ip.checked_sub(udp_header))
    else {
        return false;
    };
    let effective_ceiling = path_ceiling.min(max_udp_payload_size);
    (MIN_INITIAL_UDP_PAYLOAD..=effective_ceiling).contains(&udp_payload)
}

assert!(valid_quic_initial(1472, 1500, 20, 8, 1500));
assert!(!valid_quic_initial(1473, 1500, 20, 8, 1500));
assert!(valid_quic_initial(1350, 1500, 40, 8, 1350));
assert!(!valid_quic_initial(1351, 1500, 40, 8, 1350));
assert!(valid_quic_initial(1200, 1500, 40, 8, 1500));
assert!(!valid_quic_initial(1199, 1500, 40, 8, 1500));
println!("quic_initial_floor=1200 ipv4_ceiling=1472 ipv6_ceiling=1452");
// quic_initial_floor=1200 ipv4_ceiling=1472 ipv6_ceiling=1452
```

**لماذا نفرّق بين الأرضية الدنيا والسقف الأقصى؟** يفرض `MIN_INITIAL_UDP_PAYLOAD = 1_200` الحدّ الأدنى الإلزامي لرزم `UDP` الحاملة لـ `Initial` وفق `RFC 9000 §14.1` (لمنع التضخيم وإثبات أرضية `MTU` للمسار)، بينما يحسب `path_ceiling.min(max_udp_payload_size)` السقف الأقصى الفعلي بعد طرح ترويستَي `IP` و`UDP` عبر `checked_sub` وتقييده بمعلمة النقل `max_udp_payload_size` لمنع تجزئة `IP`.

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

<details><summary>تحقق من توقعك</summary>

سيطبع **`BE=258 | LE=513`**.
في `Big-Endian` البايت الأعلى قيمةً يأتي أولًا (`1 * 256 + 2 = 258`)، بينما في `Little-Endian` البايت الأدنى قيمةً أولًا (`2 * 256 + 1 = 513`).

</details>

## تحدي

اكتب دالة `parse_tlv<'a>(input: &'a [u8]) -> Option<(u8, &'a [u8], &'a [u8])>` تحلّل إطار **TLV** (`[tag: u8][len: u8][value: len bytes]`) بأمان صفري النسخ باستخدام `split_at_checked` دون أي `panic!`، وتحقّق من رفض الإطار المبتور.

<details><summary>الحل المقترح</summary>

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

**لماذا يغلق `split_at_checked` باب البتر هنا؟** تقتطع `input.split_at_checked(2)?` الترويسة ثم تفصل الحمولة والذيل بلا نسخ أو `panic!`، فتعيد `Some((hdr[0], val, tail))` للإطار الصالح و`None` فورًا لأي دخل مبتور مثل `[0x0A, 5, 0x11]`.

</details>

---

## ملحق التحصين الإنتاجي: الترميز القياسي، `BytesMut`، وتسميم الحالة (اختياري ويمكن تخطيه في القراءة الأولى)

> **ملاحظة:** هذا الملحق **اختياري ويمكن تخطيه في القراءة الأولى**؛ يعرض تفاصيل الإنتاج المتقدمة ضد التباين بين المحلّلات، وتهريب الإطارات، وهجمات التباطؤ (`Slowloris`) والإغراق.

### 1. أولوية الترويسة (`Header-First Priority`)، `QUIC Varint` (`RFC 9000 §16`)، وحالات `TLV` العدوانية

- **أولوية الترويسة (`Header-First Priority`):** في محلّلات الإنتاج (مثل `framing.rs`)، افصل الترويسة الكاملة (`4` بايتات) أولًا قبل فحص `version` حتى تُعيد أي قراءة جزئية أقصر من `4` بايتات `Truncated` بحتمية موحّدة.
- **قاعدة `QUIC Varint` الدقيقة في `RFC 9000 §16`:** يحدّد البتّان الأعلى (`first >> 6`) العرض (`1`/`2`/`4`/`8` بايتات بترتيب `Big-Endian`). يسمح المعيار صراحةً بالترميزات غير الدنيا للأعداد المتغيّرة العامة (فالقيمة `37` مقبولة في بايت واحد `0x25` **وكذلك** في بايتين `0x4025`).
- **استثناء نوع الإطار والبروتوكولات الموقَّعة:** يشترط `RFC 9000 §12.4` لـ **حقل نوع الإطار (`Frame Type`)** أقصر تمثيل قياسي، كما تفرض البروتوكولات الموقَّعة مثل قواعد الترميز المميّزة (`DER`) و**التمثيل الثنائي الموجز للكائنات (`CBOR` — *Concise Binary Object Representation*)** أقصر تمثيل لمنع التمثيلات المتعددة.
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

**لماذا تقبل `decode_quic_varint` الترميز غير الأدنى `[0x40, 0x25]`؟** تستخرج الدالة العرض من `first >> 6` وتقنّع البتّين الأعليين بـ `0x3F` لتجميع القيمة بترتيب `Big-Endian`، وتقبل `[0x40, 0x25]` لقيمة `37` التزامًا بنص `RFC 9000 §16` للأعداد المتغيّرة العامة.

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
    let val = raw[1..]
        .iter()
        .fold(u64::from(raw[0] & 0x3F), |acc, &byte| (acc << 8) | u64::from(byte));
    (val >= min_val).then_some((val, rest))
}
assert_eq!(decode_quic_frame_type(&[0x25]), Some((37, &[][..])));
assert_eq!(decode_quic_frame_type(&[0x40, 0x25]), None); // مرفوض كنوع إطار غير أدنى
```

**لماذا ترفض `decode_quic_frame_type` الترميز `[0x40, 0x25]` هنا؟** تربط الدالة كل عرض بأدنى قيمة مسموحة له (`0`، `0x40`، `0x4000`، `0x4000_0000`) فترفض تمثيل `37` في بايتين حفاظًا على أقصر ترميز قياسي لنوع الإطار ومنع التباين مع نظراء QUIC (كما في [`framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs)).

### 2. التأطير غير الحاجز عبر `bytes::BytesMut`

في الخوادم غير الحاجزة (`Tokio`/`hyper`/`tonic`)، يحرّك `buf.advance(4)` المؤشّر بتكلفة $O(1)$ وتقتطع `buf.split_to(len).freeze()` شريحة `Bytes` مملوكة بلا نسخ؛ وعند أي خطأ ترويسة يجب **إغلاق الاتصال فورًا (`Fail-Closed`)**:

```rust
// [خارجي: يتطلب حزمة bytes (المعتمدة في Tokio و hyper)]
use bytes::{Buf, Bytes, BytesMut};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZeroCopyFrameError {
    UnsupportedVersion,
    InvalidFlags,
    PayloadTooLarge,
}

pub fn try_decode_zero_copy(
    buf: &mut BytesMut,
    max_payload: usize,
) -> Result<Option<Bytes>, ZeroCopyFrameError> {
    let Some(header) = buf.get(..4) else {
        return Ok(None);
    };
    let payload_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if header[0] != 1 {
        buf.clear();
        return Err(ZeroCopyFrameError::UnsupportedVersion);
    }
    if (header[1] & !0x0F) != 0 {
        buf.clear();
        return Err(ZeroCopyFrameError::InvalidFlags);
    }
    if payload_len > max_payload {
        buf.clear();
        return Err(ZeroCopyFrameError::PayloadTooLarge);
    }
    if buf.len() < 4 + payload_len {
        return Ok(None);
    }
    buf.advance(4); // O(1): تخطّي الترويسة بلا memmove
    Ok(Some(buf.split_to(payload_len).freeze()))
}
```

**كيف يضمن `BytesMut` الإغلاق الآمن والأداء معًا؟** يعيد المفكّك `Ok(None)` عند عدم اكتمال الإطار، ويفرّغ المخزن بـ `buf.clear()` فور أي مخالفة (`Fail-Closed`) مع متغيّر خطأ محدّد من `ZeroCopyFrameError`، بينما تقتطع `advance(4)` و`split_to(payload_len).freeze()` شريحة `Bytes` مملوكة بزمن $O(1)$ بلا نسخ.

### 3. الحجز المحدود القابل للفشل (`try_reserve_exact`)، التسمّم (`DecoderState::Poisoned`)، وصدّ `EmptyFrameFlood`

في [`FrameDecoder`](../examples/level-09-crypto-pqc/src/framing.rs)، نرفض أي سعة مبدئية تتجاوز السقف الصريح **`MAX_DECODER_MAX_BUF`** (`64 KiB`) عبر **`FrameDecoder::try_with_capacity`** ونحجز المخزن عبر **`Vec::try_reserve_exact`**؛ فيعيد خطأً مهيكلًا من نوع `Copy` (`DecodeError::CapacityLimitExceeded` أو `DecodeError::AllocationFailed`) بدل إجهاض العملية عند نفاد الذاكرة (OOM).

تعمل آلة الحالة الفعلية في الحزمة المرافقة عبر ثلاث عمليات: `push` لتغذية المخزن بسقف `DecodeError::BufferOverflow`، و `next_frame` لاستخراج الإطار التالي وفحص الترويسة (`DecodeError::UnsupportedVersion` و `DecodeError::InvalidFlags` و `DecodeError::PayloadTooLarge`) وسقف الإطارات الفارغة (`DecodeError::EmptyFrameFlood`)، و `finish` لرفض أي بايتات مبتورة عند **نهاية التدفق (`EOF` — End of File)** بـ `DecodeError::Truncated`.

وبعد أي خطأ قاتل أو بتر عند نهاية التدفق، يفرّغ المفكّك المخزن وينتقل نهائيًا إلى حالة التسمّم (`DecoderState::Poisoned`)، فتُرفض جميع الاستدعاءات اللاحقة على `push` و `next_frame` و `finish` عبر `Err(DecodeError::Poisoned)` لمنع تهريب الإطارات.

*(يعرض المقطعان التاليان نموذجين تعليميين مترابطين: الأول لآلة التسمّم وفحص الترويسة وعدّاد الإطارات الفارغة، والثاني لسقف التغذية وكشف البتر عند نهاية التدفق، بينما يتوفّر التنفيذ التراكمي الكامل بواجهات `push`/`next_frame`/`finish` في [`framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`).*

أولًا، يطبّق `MiniDecoder` فحص الترويسة الصارم (الإصدار، الأعلام المحجوزة، سقف الحجم، وعدّاد الإطارات الفارغة المتتالية `MAX_CONSECUTIVE_EMPTY_FRAMES`)، ويستدعي `self.poison(...)` فور أي مخالفة بحيث تُغلق الآلة نهائيًا وترفض كل استدعاء لاحق بـ `MiniError::Poisoned`:

```rust,lib
const MAX_PAYLOAD: usize = 1024;
const MAX_CONSECUTIVE_EMPTY_FRAMES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MiniState {
    ReadingHeader,
    Poisoned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MiniError {
    Poisoned,
    BadVersion,
    ReservedFlagsSet,
    BodyTooLarge,
    EmptyFrameFlood,
}

pub struct MiniDecoder {
    empty_run: usize,
    state: MiniState,
}

impl MiniDecoder {
    pub fn new() -> Self {
        Self { empty_run: 0, state: MiniState::ReadingHeader }
    }

    fn poison(&mut self, error: MiniError) -> MiniError {
        self.state = MiniState::Poisoned;
        error
    }

    pub fn validate_header(&mut self, header: [u8; 4]) -> Result<usize, MiniError> {
        if self.state == MiniState::Poisoned {
            return Err(MiniError::Poisoned);
        }
        let payload_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
        if header[0] != 1 {
            return Err(self.poison(MiniError::BadVersion));
        }
        if (header[1] & !0x0F) != 0 {
            return Err(self.poison(MiniError::ReservedFlagsSet));
        }
        if payload_len > MAX_PAYLOAD {
            return Err(self.poison(MiniError::BodyTooLarge));
        }
        if payload_len == 0 {
            self.empty_run += 1;
            if self.empty_run > MAX_CONSECUTIVE_EMPTY_FRAMES {
                return Err(self.poison(MiniError::EmptyFrameFlood));
            }
        } else {
            self.empty_run = 0;
        }
        Ok(payload_len)
    }
}
```

يُغلق `MiniDecoder` كل مسار خطأ في الترويسة عبر `self.poison(...)` بحيث يتحوّل أي استدعاء لاحق فورًا إلى `MiniError::Poisoned`، ويُعيد تصفير `empty_run` عند وصول أول إطار غير فارغ لصدّ إغراق الإطارات الفارغة دون تعطيل الاتصالات السليمة.

#### حراسة سعة المخزن ونهاية التدفق (`StreamBufferGuard`)

بعد تأمين فحص الترويسة، نحتاج إلى بوابة مستقلّة تحرس المخزن المؤقّت أثناء تغذية البايتات الخام عبر `feed`، وتحرّك مؤشّر القراءة `pos` عبر `consume_frame` عند استهلاك كل إطار مكتمل، وتتحقّق من نظافة الإغلاق عند نهاية التدفق عبر `finish`.

ومطابقةً لسلوك `FrameDecoder::push` في [`framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs)، ترفض `feed` أي دفعة تتجاوز سعة البايتات غير المقروءة (`4 + 1024` بايتًا) بـ `BufferError::BufferOverflow` **دون** تسميم الآلة حتى يتمكّن المستدعي من استهلاك الإطارات المتراكمة أولًا؛ أما بقاء بايتات مبتورة غير مستهلكة عند نهاية التدفق فيُفرّغ المخزن ويُسمّم الحالة فورًا (`BufferError::TruncatedAtEof`):

```rust,lib
const MAX_FRAME_BYTES: usize = 4 + 1024;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferError {
    Poisoned,
    BufferOverflow,
    TruncatedAtEof,
}
pub struct StreamBufferGuard {
    buf: Vec<u8>,
    pos: usize,
    poisoned: bool,
}
impl StreamBufferGuard {
    pub fn new() -> Self {
        Self { buf: Vec::new(), pos: 0, poisoned: false }
    }
    pub fn feed(&mut self, chunk: &[u8]) -> Result<(), BufferError> {
        if self.poisoned {
            return Err(BufferError::Poisoned);
        }
        let unread = self.buf.len().saturating_sub(self.pos);
        if unread.saturating_add(chunk.len()) > MAX_FRAME_BYTES {
            return Err(BufferError::BufferOverflow);
        }
        if self.pos > 0 && self.buf.len().saturating_add(chunk.len()) > MAX_FRAME_BYTES {
            self.buf.copy_within(self.pos.., 0);
            self.buf.truncate(unread);
            self.pos = 0;
        }
        self.buf.extend_from_slice(chunk);
        Ok(())
    }
    pub fn consume_frame(&mut self, frame_len: usize) -> Result<Option<&[u8]>, BufferError> {
        if self.poisoned {
            return Err(BufferError::Poisoned);
        }
        let end = self.pos.checked_add(frame_len).ok_or(BufferError::BufferOverflow)?;
        if end > self.buf.len() {
            return Ok(None);
        }
        let start = self.pos;
        self.pos = end;
        Ok(Some(&self.buf[start..end]))
    }
    pub fn finish(&mut self) -> Result<(), BufferError> {
        if self.poisoned {
            return Err(BufferError::Poisoned);
        }
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
            return Ok(());
        }
        self.buf.clear();
        self.pos = 0;
        self.poisoned = true;
        Err(BufferError::TruncatedAtEof)
    }
}
```

**لماذا نجمع قواعد التسمّم والضغط الخلفي في آلة حالة صارمة؟** في [`FrameDecoder`](../examples/level-09-crypto-pqc/src/framing.rs) تتّحد مسؤوليتا فحص الترويسة (`MiniDecoder`) وحراسة المخزن ونهاية التدفق (`StreamBufferGuard`) داخل حالة واحدة.

يطبّق `feed` ضغطًا خلفيًا قابلًا للاسترداد (`BufferOverflow` بلا تسميم) بينما يحرّك `consume_frame` المؤشّر `pos`، وتُسمّم `StreamBufferGuard::finish` الحالة مباشرةً بضبط `self.poisoned = true` وتفريغ المخزن عند وجود بايتات مبتورة في نهاية التدفق.

وبالمثل يستدعي المحلّل الكامل دالة `FrameDecoder::poison(&mut self)` (بلا معاملات) في [`framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs) لإغلاق الآلة نهائيًا (`Fail-Closed`) عند أي بتر في `finish` أو خطأ ترويسة قاتل.

وتعيد `FrameDecoder::next_frame` في [`examples/level-09-crypto-pqc/src/framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs) النتيجة `Result<Option<Frame<'_>>, DecodeError>` بإطار مستعار صفريّ النسخ (ويمكن تحويله عند الحاجة إلى `OwnedFrame` عبر `From<Frame<'_>>`) وفق إصدار `PROTOCOL_VERSION` وبسقوف `MAX_FRAME_LEN` و`DEFAULT_DECODER_MAX_BUF`.

### 4. نموذج التهديد العدواني وصدّ `Slowloris` بمهلة إجمالية (`Instant::now()`)

| الهجوم | الآلية العدوانية | الدفاع الهندسي الإلزامي |
| --- | --- | --- |
| **تضخيم الذاكرة (`OOM DoS`)** | ترويسة تدّعي `len = 4 GiB` أو سعة مخزن غير محدودة | افحص `version` و `len <= MAX_PAYLOAD`، واستخدم [`FrameDecoder::try_with_capacity`](../examples/level-09-crypto-pqc/src/framing.rs) مع `MAX_DECODER_MAX_BUF` وحجزٍ فاشلٍ بأمان |
| **التباطؤ (`Slowloris`)** | إرسال بايت واحد قبل انتهاء مهلة كل `read` | افرض **مهلة إجمالية للإطار (`Total Frame Deadline`)** عبر `Instant::now()` |
| **تهريب الإطارات (`Smuggling`)** | تعدد حقول الطول أو إعادة ضبط المحلّل بعد خطأ | حقل طول وحيد، رفض الأعلام المحجوزة، وتسميم الحالة (`DecoderState::Poisoned`) |
| **إغراق الإطارات الفارغة** | ضخّ آلاف إطارات `len == 0` دون تجاوز `MAX_PAYLOAD` | سقف `DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES` + تقييد معدل الإطارات |

لصدّ هجمات `Slowloris` دون تكرار منطق الوقت، نحسب الميزانية الزمنية المتبقية في دالة واحدة `remaining_budget` ثم نستدعيها مباشرةً في كل دورة قراءة داخل `read_exact_with_deadline`:

```rust
use std::io::{self, ErrorKind, Read};
use std::net::TcpStream;
use std::time::{Duration, Instant};

fn remaining_budget(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| io::Error::from(ErrorKind::TimedOut))
}

fn read_exact_with_deadline(
    stream: &mut TcpStream,
    mut destination: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !destination.is_empty() {
        let remaining = remaining_budget(deadline)?;
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(destination) {
            Ok(0) => return Err(io::Error::from(ErrorKind::UnexpectedEof)),
            Ok(bytes_read) => destination = &mut destination[bytes_read..],
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

let Some(past) = Instant::now().checked_sub(Duration::from_millis(1)) else {
    return;
};
assert_eq!(remaining_budget(past).unwrap_err().kind(), ErrorKind::TimedOut);
let _reader: fn(&mut TcpStream, &mut [u8], Instant) -> io::Result<()> = read_exact_with_deadline;
println!("deadline budget and reader verified");
// deadline budget and reader verified
```

**كيف تُحبط هذه الحلقة هجوم `Slowloris`؟** تعيد `remaining_budget(deadline)` المدة المتبقية بدقة أو خطأ `ErrorKind::TimedOut` بصفر تخصيصات كومة إذا انقضى الموعد النهائي أو بلغ الصفر، فتُحدّث `read_exact_with_deadline` مهلة القراءة في كل دورة فلا يتمكّن المهاجم من تمديد الاتصال بإرسال بايت واحد في كل مرة. وتعيد الحلقة المحاولة فقط عند `ErrorKind::Interrupted`، وتُغلق فورًا عند `UnexpectedEof` أو `TimedOut`.

*(للاطلاع على تأطير `QUIC Varint` دون تخصيص كومة، راجع [`examples/quic-varint-primitives/src/lib.rs`](../examples/quic-varint-primitives/src/lib.rs)).*

---

- التحليل الصفري النسخ (`&'a [u8]` + `Cursor<'a>` + `split_at_checked`) يجمع أعلى أداء مع انعدام `panic!` و `UB` على مدخلات الشبكة غير الموثوقة.
- على `TCP`، استخدم `read_exact` أو آلة حالة تراكمية تُغلق بأمان عند الخطأ (`DecoderState::Poisoned`)، وافحص `version` و `len <= MAX_PAYLOAD` قبل أي تخصيص، وطبّق مهلة إجمالية ضد `Slowloris`.
- حدّد `Big-Endian` صراحةً (`from_be_bytes`) ولا تحوّل `&[u8]` إلى `&Struct` بـ `transmute`؛ وضع محلّلك فوق `TLS 1.3` أو `QUIC` أو `Noise` مع احترام `MTU`/`MSS`.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [RFC 8446 (TLS 1.3)](https://datatracker.ietf.org/doc/html/rfc8446)، [RFC 9000 (QUIC)](https://datatracker.ietf.org/doc/html/rfc9000)، [Noise Protocol Framework](https://noiseprotocol.org/)، [`rustls`](https://docs.rs/rustls/)، [`quinn`](https://docs.rs/quinn/)، [`zerocopy`](https://docs.rs/zerocopy/)، [The Rust Performance Book](https://nnethercote.github.io/perf-book/) | **السابق:** [8.5 محلّلات SIMD والأقنعة البتّية والماسحات بلا تفرّع](../level-08-performance-profiling-simd/05-simd-parsers-bitmasks-and-branchless-scanners.md) | **التالي:** [9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار](02-classical-crypto-constant-time-and-zeroize.md) | **الدليل:** [دليل المستوى](./README.md)
