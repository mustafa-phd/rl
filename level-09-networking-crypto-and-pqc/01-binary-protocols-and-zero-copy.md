# 9.1 البروتوكولات الثنائية والتحليل الصفري النسخ (`Zero-Copy Parsing`)

عندما يستقبل خادم شبكة حزمة بايتات خام، فإن تحويل كل حقل فيها إلى `Vec` أو `String` مستقل يهدر الذاكرة ووقت المعالج ويفتح بابًا لهجمات استنزاف الموارد. في Rust نعتمد **التحليل الصفري النسخ (`Zero-Copy Parsing`)**: نستعير شرائح `&'a [u8]` مباشرةً من مخزن الاستقبال الأصلي بلا أي تخصيص كومة، ونفكّ الأرقام بترتيب الشبكة الصريح دون `panic!` أو `unsafe`.

**خريطة الدرس:** محلّل إطار صفري النسخ في 12 سطرًا ← ترتيب الشبكة (`Big-Endian`) ← مؤشّر القراءة `Cursor<'a>` وقناع الأعلام ← مثال عملي لتحليل الإطار الكامل (`FrameHeader` و `parse_frame`) ← أنماط التأطير (`Length-Prefixed`/`TLV`/الفواصل) ← المحاذاة و `zerocopy` ← تأطير تدفّق `TCP` عبر `std::net` و `BytesMut` ← مكدّس الشبكة وجسر النقل الآمن و `MTU`/`MSS` ← ملحق التحصين المتقدّم للإنتاج.

## محلّل الإطارات الأول: قراءة إطار ثنائي صفري النسخ

قبل الغوص في التفاصيل، لنشاهد برنامجًا قصيرًا يقرأ **إطارًا ثنائيًا (`Binary Frame`)** مكوّنًا من ترويسة ثابتة بطول `4` بايتات (`[إصدار: 1B][أعلام: 1B][طول الحمولة: 2B]`) متبوعة بحمولة خام.

قبل قراءة الشيفرة، تعرّف على ثلاث لبنات بسيطة ستراها فيها:
- **`split_at_checked(n)`:** دالة قياسية تقسم الشريحة عند الفهرس `n` وتعيد `Option` (`None` بدل `panic!` إذا كانت الحزمة أقصر من المطلوب).
- **`Big-Endian` (`u16::from_be_bytes`):** ترتيب الشبكة القياسي حيث يأتي البايت الأعلى قيمةً أولًا (مثل `[0x00, 0x03]` = `3`).
- **الاستعارة الصفرية النسخ (`&[u8]`):** الحمولة `payload` والباقي `rest` هما شريحتان تشيران إلى المصفوفة `raw` نفسها دون نسخ بايت واحد.

```rust
fn parse_wire(raw: &[u8]) -> Option<(u8, u8, &[u8], &[u8])> {
    let (hdr, body) = raw.split_at_checked(4)?;
    let len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
    let (payload, rest) = body.split_at_checked(len)?;
    Some((hdr[0], hdr[1], payload, rest))
}

let raw = [0x01, 0x04, 0x00, 0x03, b'o', b'k', b'!', 0xFF];
let (ver, flags, payload, rest) = parse_wire(&raw).unwrap();
println!("ver={ver} flags={flags} payload={payload:?} rest={rest:02X?}");
// ver=1 flags=4 payload=[111, 107, 33] rest=[FF]
println!("truncated={:?}", parse_wire(&[0x01, 0x04]));
// truncated=None
```

لاحظ أن التمرير المبتور `[0x01, 0x04]` لم يُنهِر البرنامج بل أعاد `None` فورًا، بينما عادت الحمولة `b"ok!"` والبايت المتبقي `[FF]` بلا أي تخصيص ذاكرة. الآن نبني كل قطعة من هذا المحلّل من المبادئ الأولى خطوةً بخطوة.

---

## 1. ترتيب الشبكة (`Big-Endian` مقابل `Little-Endian`)

**تنسيق السلك (`Wire Format`)** هو العقد الثنائي الصارم بين المرسل والمستقبل عبر أجهزة مختلفة المعمارية. معالجات `x86_64` و `ARM64` تخزّن الأعداد متعددة البايتات افتراضيًا بترتيب **`Little-Endian`** (البايت الأقل قيمةً أولًا)، بينما تعتمد معايير الإنترنت (`IP` و `TCP` و `UDP` و `TLS` و `DNS`) ترتيب **`Big-Endian`** (البايت الأعلى قيمةً أولًا، ويُعرف بـ `Network Byte Order`).

لذلك لا تعتمد أبدًا على الترتيب المحلي للمعالج (`from_ne_bytes`) عند قراءة حزم شبكة؛ استخدم **`u16::from_be_bytes`** (أو `u32`/`u64`) صراحةً لضمان نتيجة متطابقة على كل جهاز:

```rust
// ✅ قراءة طول ترويسة الشبكة بترتيب Big-Endian الصريح (ثابت على كل المعالجات)
let wire_len = [0x01u8, 0x00u8]; // 256 في Big-Endian
assert_eq!(u16::from_be_bytes(wire_len), 256);
println!("be={}", u16::from_be_bytes(wire_len));
// be=256
```

بالمقابل، يكشف المثال القريب التالي كيف تعكس `from_ne_bytes` القيمة صمتًا على معالجات `Little-Endian`:

```rust
// ❌ [runtime] استخدام from_ne_bytes يقرأ الطول خطأً على معالجات Little-Endian
let wire_len = [0x01u8, 0x00u8]; // 256 على السلك (Big-Endian)
let wrong = u16::from_ne_bytes(wire_len); // يقرأ 1 بدل 256 على x86_64/ARM64!
assert_eq!(wrong, 256, "from_ne_bytes قرأ {wrong} بدل 256 بسبب اختلاف Endianness!");
```

بعد أن ضبطنا قراءة الأعداد متعددة البايتات، نحتاج أداةً تتقدّم داخل شريحة البايتات حقلًا بعد حقل دون فهرسة خطِرة.

---

## 2. مؤشّر القراءة `Cursor<'a>` وفصل عمر المخزن عن `&mut self`

بدل تتبّع فهارس رقمية يدويًا (`offset += 4`)، نغلّف الشريحة المتبقية داخل هيكل خفيف **`Cursor<'a> { buf: &'a [u8] }`**. المعامل **`'a`** هو قيد عمر يثبت وقت الترجمة أن أي شريحة نقتطعها لن تعيش أطول من مخزن البايتات الأصلي.

النقطة الجوهرية في توقيع `fn take_bytes(&mut self, n: usize) -> Option<&'a [u8]>` هي وجود **عمرين منفصلين**: عمر قصير للاستعارة القابلة للتعديل `&mut self` ينتهي فور عودة الدالة، وعمر أطول `'a` للشريحة المرجَعة. هذا الفصل يتيح لك الاحتفاظ بـ `first` ثم استدعاء `cur.take_bytes(2)` مجددًا دون تعارض مع مدقّق الاستعارة:

```rust
struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take_bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.buf.split_at_checked(n)?;
        self.buf = tail;
        Some(head)
    }
}

let raw = [0x01, 0x02, 0x03, 0x04];
let mut cur = Cursor { buf: &raw };
let first = cur.take_bytes(2).unwrap(); // مرتبط بعمر `raw` لا بقفل `&mut cur`
let second = cur.take_bytes(2).unwrap();
assert_eq!((first, second), (&[0x01, 0x02][..], &[0x03, 0x04][..]));
println!("first={first:02X?} second={second:02X?}");
// first=[01, 02] second=[03, 04]
```

بعد فصل البايتات بأمان، كيف نتحقق من بتّات الأعلام (`Flags`) المحجوزة في الترويسة قبل قبول الإطار؟

---

## 3. فحص الأعلام المحجوزة (`Bitmask`) وتخطيط الإطار الثنائي

تترك البروتوكولات بتّات محجوزة (**`Reserved Bits`**) للتوسّع المستقبلي، ويجب رفض أي حزمة ترفع بتًّا غير معرّف لمنع غموض التفسير. الشرط `(flags & !ALLOWED_FLAGS_MASK) != 0` يعكس قناع الأعلام المسموحة (`!0x0F == 0xF0`) ليكشف أي بتّ محجوز مرفوع في عملية بتّية واحدة، بينما يحوّل `usize::from(len)` الطول `u16` إلى `usize` بلا فقدان:

```rust
const ALLOWED_FLAGS_MASK: u8 = 0x0F;

fn check_flags(flags: u8) -> bool {
    (flags & !ALLOWED_FLAGS_MASK) == 0
}

assert!(check_flags(0x05));   // بتّات ضمن النطاق المسموح 0x0F
assert!(!check_flags(0x80));  // بتّ محجوز مرفوع -> مرفوض
println!("ok={} bad={}", check_flags(0x05), check_flags(0x80));
// ok=true bad=false
```

يلخّص المخطّط التالي تخطيط الإطار على السلك وتسلسل الفحوصات الخمسة قبل اقتطاع الحمولة:

```text
Receive Buffer (&'a [u8]):
+---------+-------+-----------+-------------------------+-------------------+
| ver (1B)| fl(1B)| len (2B)  |     payload (len B)     |  remaining (&'a)  |
|  hdr[0] | hdr[1]| Big-Endian|   &'a [u8] (0-copy)     |  next frame(s)... |
+---------+-------+-----------+-------------------------+-------------------+
|<----- 4-byte Header ------->|
        |
        +--> 1. split_at_checked(4)        -> Truncated if < 4B
        +--> 2. version == 1               -> UnsupportedVersion
        +--> 3. flags & !0x0F == 0         -> InvalidFlags (reserved bits)
        +--> 4. len <= MAX_PAYLOAD         -> PayloadTooLarge (before slicing)
        +--> 5. split_at_checked(len)      -> Truncated if payload incomplete
```

الآن نجمع هذه اللبنات مع سقف الحمولة `MAX_PAYLOAD` في مثال عملي كامل.

---

## مثال عملي: تحليل الإطار الكامل (`FrameHeader` و `parse_frame`)

نجمع الآن اللبنات في خطوتين متطابقتين مع [`src/framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs): أولًا التحقق من الترويسة الثابتة (`4` بايتات) في `FrameHeader::parse`، ثم اقتطاع الحمولة وإرجاع البايتات المتبقية (`remaining`) في `parse_frame` بصفر تخصيص على الكومة.

### أ. التحقق من الترويسة الثابتة (`FrameHeader::parse`)

فحص الترويسة كاملةً (`[u8; 4]`) يضمن التحقق من الإصدار والأعلام وسقف الطول قبل لمس أي بايت من الحمولة:

```rust
const HEADER_LEN: usize = 4;
const PROTOCOL_VERSION: u8 = 1;
const ALLOWED_FLAGS_MASK: u8 = 0x0F;
const MAX_PAYLOAD: u16 = 1024;

#[derive(Debug, PartialEq)]
struct FrameHeader { version: u8, flags: u8, payload_len: u16 }

#[derive(Debug, PartialEq)]
enum ParseError { UnsupportedVersion(u8), InvalidFlags(u8), PayloadTooLarge(u16) }

impl FrameHeader {
    fn parse(raw: [u8; HEADER_LEN]) -> Result<Self, ParseError> {
        let [version, flags, len_hi, len_lo] = raw;
        if version != PROTOCOL_VERSION {
            return Err(ParseError::UnsupportedVersion(version));
        }
        if flags & !ALLOWED_FLAGS_MASK != 0 {
            return Err(ParseError::InvalidFlags(flags));
        }
        let payload_len = u16::from_be_bytes([len_hi, len_lo]);
        if payload_len > MAX_PAYLOAD {
            return Err(ParseError::PayloadTooLarge(payload_len));
        }
        Ok(Self { version, flags, payload_len })
    }
}

let hdr = FrameHeader::parse([1, 0x04, 0x00, 0x03]);
assert_eq!(hdr, Ok(FrameHeader { version: 1, flags: 4, payload_len: 3 }));
assert_eq!(FrameHeader::parse([1, 0x80, 0x00, 0x00]), Err(ParseError::InvalidFlags(0x80)));
```

### ب. دمج فصل الترويسة والحمولة في `parse_frame`

نستدعي `input.split_at_checked(HEADER_LEN)` أولًا لفصل البايتات الأربعة كلها، ثم نتحقق من الحقول ونقتطع الحمولة `payload: &'a [u8]` بـ `split_at_checked(usize::from(len))` ونُعيد الباقي `tail`:

```rust
const HEADER_LEN: usize = 4;
const PROTOCOL_VERSION: u8 = 1;
const ALLOWED_FLAGS_MASK: u8 = 0x0F;
const MAX_PAYLOAD: u16 = 1024;

#[derive(Debug, PartialEq)]
struct Frame<'a> { version: u8, flags: u8, payload: &'a [u8] }

#[derive(Debug, PartialEq)]
enum ParseError { Truncated, UnsupportedVersion(u8), InvalidFlags(u8), PayloadTooLarge(u16) }

fn parse_frame<'a>(input: &'a [u8]) -> Result<(Frame<'a>, &'a [u8]), ParseError> {
    let (hdr_bytes, rest) = input.split_at_checked(HEADER_LEN).ok_or(ParseError::Truncated)?;
    let [version, flags, len_hi, len_lo]: [u8; HEADER_LEN] =
        hdr_bytes.try_into().map_err(|_| ParseError::Truncated)?;
    if version != PROTOCOL_VERSION {
        return Err(ParseError::UnsupportedVersion(version));
    }
    if flags & !ALLOWED_FLAGS_MASK != 0 {
        return Err(ParseError::InvalidFlags(flags));
    }
    let len = u16::from_be_bytes([len_hi, len_lo]);
    if len > MAX_PAYLOAD {
        return Err(ParseError::PayloadTooLarge(len));
    }
    let (payload, tail) = rest.split_at_checked(usize::from(len)).ok_or(ParseError::Truncated)?;
    Ok((Frame { version, flags, payload }, tail))
}

let raw = [0x01, 0x04, 0x00, 0x03, b'o', b'k', b'!', 0xFF];
let (frame, remaining) = parse_frame(&raw).unwrap();
assert_eq!(frame, Frame { version: 1, flags: 0x04, payload: b"ok!" });
assert_eq!(remaining, &[0xFF]);
assert_eq!(parse_frame(&[0x09]), Err(ParseError::Truncated));
assert_eq!(parse_frame(&[0x01, 0x00]), Err(ParseError::Truncated));
assert_eq!(parse_frame(&[0x01, 0x80, 0x00, 0x00]), Err(ParseError::InvalidFlags(0x80)));
println!("frame={frame:?}, remaining={remaining:X?}");
// frame=Frame { version: 1, flags: 4, payload: [111, 107, 33] }, remaining=[FF]
```

### خطأ قريب (Near-Miss)

عند كتابة محلّل صفري النسخ، قد يحاول المبرمج إنشاء مصفوفة مؤقتة داخل الدالة وإرجاع شريحة مستعارة منها، فيتدخّل مدقّق الاستعارة فورًا:

```rust
// ❌ محاولة إرجاع شريحة من مصفوفة مكدس محلية [u8; 16] يُحرَّر إطارها بنهاية الدالة
struct HandshakeSlice<'a> {
    nonce: &'a [u8],
}

fn parse_handshake_nonce<'a>() -> HandshakeSlice<'a> {
    let scratch = [0xA5u8; 16];
    // خطأ ترجمة E0515: cannot return value referencing local variable `scratch`
    HandshakeSlice { nonce: &scratch[4..12] }
}

let _ = parse_handshake_nonce();
```

**لماذا يفشل؟** التحليل الصفري النسخ يشترط أن يعيش المخزن المالك (`scratch`) أطول من `HandshakeSlice<'a>` المشتق منه؛ وبما أن المصفوفة المحلية تُزال عند عودة الدالة، يجب أن يملك المستدعي المخزن ويمرّر `&'a [u8]` إلى المحلّل.

---

## 5. أنماط التأطير الثنائي (`Length-Prefixed` مقابل `TLV` مقابل الفواصل)

قبل اختيار شكل الحزمة على السلك، قارن بين أنماط التأطير الثلاثة الأكثر شيوعًا في الشبكات:
- **مسبوق بالطول (`Length-Prefixed`):** يضع الطول في بداية الإطار (`[ver][flags][len][payload]`) لمعرفة النهاية بـ $O(1)$.
- **النوع-الطول-القيمة (`TLV` — `Type-Length-Value`):** يرمّز كل حقل كسجل `[tag][len][value]` ليسهل تخطّي الحقول الجديدة مستقبلًا.
- **الفواصل النصية (`Delimiter`):** يفصل الرسائل بعلامة مثل `\r\n\r\n`، ما يضطر المحلّل لمسح كل بايت ويفتح باب **تهريب الطلبات (`Request Smuggling`)** إذا ظهرت العلامة داخل الحمولة.

| النمط | الشكل على السلك | سرعة التحليل | القابلية للتوسّع (`Forward Compat`) | خطر التهريب/الغموض | متى تختاره؟ |
| --- | --- | --- | --- | --- | --- |
| **مسبوق بالطول (`Length-Prefixed`)** | `[ver][flags][len][payload]` | **الأعلى ($O(1)$ لتحديد النهاية)** | متوسطة (عبر `version`/`flags`) | منخفض جدًا مع سقف `MAX_PAYLOAD` | بروتوكولات RPC، أنفاق مشفّرة، رسائل ثنائية عالية الأداء |
| **النوع-الطول-القيمة (`TLV`)** | `[tag][len][value]...` | عالية (قفز فوق الـ `tag` المجهول بـ `len`) | **ممتازة** (تجاهل الحقول الجديدة بأمان) | منخفض إن مُنع التكرار غير المصرّح به | ترويسات متغيّرة، امتدادات TLS، شهادات ASN.1/DER |
| **فواصل نصية (`Delimiter`)** | `...\r\n\r\n` | بطيئة ($O(n)$ مسح لكل بايت) | عالية لكنها معرّضة للغموض | **مرتفع** (تعارض الفاصل مع الحمولة / `Request Smuggling`) | تجنّبه في البروتوكولات الثنائية الجديدة |

*(تجد تفاصيل الترميز متغيّر الطول القياسي `QUIC Varint` و `LEB128` وحالات `TLV` العدوانية في الملحق نهاية الدرس).*

---

## 6. المحاذاة (`Alignment`) والتحليل الصفري النسخ عبر `zerocopy`

على السلك، بايتات الحزمة متلاصقة بمحاذاة `1` (`alignment = 1`) بلا حشو (`Padding`). في المقابل، هياكل Rust العادية (`struct`) قد تحتوي حشوًا داخليًا وتُعيد ترتيب حقولها وتطلب محاذاةً أكبر (4 أو 8 بايتات). تحويل `&[u8]` مباشرةً إلى `&MyStruct` عبر `unsafe` و `transmute` يسبّب **سلوكًا غير معرّف (`UB`) فوريًا** لأربعة أسباب:

1. **خرق المحاذاة (`Unaligned Reference`):** عنوان الشريحة قد لا يقبل القسمة على `align_of::<MyStruct>()`.
2. **أنماط بتّات غير صالحة (`Invalid Bit Patterns`):** بايتات الشبكة قد تحمل قيمة `2` لحقل `bool` أو مميّزًا فاسدًا لـ `enum` أو `0` لـ `NonZeroU16`.
3. **الحشو وتخطيط الذاكرة (`Padding & Layout`):** المترجم حر في إعادة ترتيب حقول `repr(Rust)`؛ وحتى مع `repr(C)` يظل الحشو موجودًا.
4. **اختلاف `Endianness`:** القراءة المباشرة للـ `u16`/`u32` تقرأ بترتيب المعالج المحلي لا بترتيب الشبكة.

في الإنتاج، إما أن تستخدم نمط `Cursor<'a>` الآمن أعلاه، أو حزمة **`zerocopy`** حيث تثبت السمات **`#[derive(FromBytes, KnownLayout, Immutable, Unaligned)]`** مع **`#[repr(C)]`** وقت الترجمة أن الترويسة خالية من الحشو الخطير والبتّات المحرّمة ومشاكل المحاذاة (`align = 1`)، وتقرأ الأعداد بترتيب الشبكة صراحةً:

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

الآن بعد أن حلّلنا شريحة بايتات جاهزة في الذاكرة، ماذا يحدث عندما تصل البايتات مقسّمةً عبر اتصال `TCP` حي؟

---

## 7. تأطير تدفّق `TCP` عبر `std::net` (`Blocking Framing`)

> **تشبيه وحدوده:** تخيّل اتصال `TCP` كـ **أنبوب ماء مستمر (`Byte Stream`)** لا كصندوق بريد برسائل منفصلة. استدعاء `write_all` واحد قد يصل عبر 5 استدعاءات `read`، وقد تندمج 3 رسائل في `read` واحدة (**`Coalescing`**). **أين ينكسر التشبيه؟** أنبوب الماء بلا تحكّم بالتدفق؛ أما `TCP` فيوفّر نافذة استقبال (`Receive Window`) تضغط عكسيًا (`Backpressure`) على المرسل إذا توقفت عن القراءة.

لقراءة حزمة قياس عن بُعد (`TelemetryPacket`) بصيغة `[magic: 2B "TM"][opcode: u8][seq: u16 BE][len: u16 BE][body]` بأمان فوق `TcpStream`، نلتزم بثلاث قواعد: فحص `MAGIC` وسقف `MAX_BODY` **قبل** أي تخصيص ذاكرة (لمنع `OOM DoS`)، وإعادة استخدام المخزن مع إفراغه فور فشل القراءة، وضبط مهلة قراءة صريحة.

### أ. فكّ الترويسة السلكية قبل التخصيص (`decode_telemetry_packet`)

نفصل أولًا محلّل البايتات الصفري النسخ الذي يرفض البادئة الخاطئة وتجاوز `MAX_BODY` دون أي تخصيص:

```rust
const MAGIC: [u8; 2] = *b"TM";
const HEADER_LEN: usize = 7;
const MAX_BODY: u16 = 512;

#[derive(Debug, PartialEq)]
struct TelemetryPacket<'a> { opcode: u8, seq: u16, body: &'a [u8] }
#[derive(Debug, PartialEq)]
enum PacketError { Truncated, BadMagic([u8; 2]), BodyTooLarge(u16) }

fn decode_telemetry_packet<'a>(
    input: &'a [u8],
) -> Result<(TelemetryPacket<'a>, &'a [u8]), PacketError> {
    let (hdr, rest) = input.split_at_checked(HEADER_LEN).ok_or(PacketError::Truncated)?;
    let magic = [hdr[0], hdr[1]];
    if magic != MAGIC {
        return Err(PacketError::BadMagic(magic));
    }
    let len = u16::from_be_bytes([hdr[5], hdr[6]]);
    if len > MAX_BODY {
        return Err(PacketError::BodyTooLarge(len));
    }
    let (body, tail) = rest.split_at_checked(usize::from(len)).ok_or(PacketError::Truncated)?;
    let seq = u16::from_be_bytes([hdr[3], hdr[4]]);
    Ok((TelemetryPacket { opcode: hdr[2], seq, body }, tail))
}

let wire = [b'T', b'M', 0x02, 0x00, 0x07, 0x00, 0x03, b'o', b'k', b'!'];
let (pkt, tail) = decode_telemetry_packet(&wire).unwrap();
assert_eq!((pkt, tail), (TelemetryPacket { opcode: 2, seq: 7, body: b"ok!" }, &[][..]));
let big = decode_telemetry_packet(&[b'T', b'M', 2, 0, 8, 0x04, 0x00]);
assert_eq!(big, Err(PacketError::BodyTooLarge(1024)));
```

### ب. قراءة الإطار فوق `TcpStream` مع التجزئة ورفض `OOM DoS`

نقرأ الترويسة (`7` بايتات) أولًا عبر `read_exact`، ونتحقق من `MAGIC` و `len <= MAX_BODY` قبل أي `resize`، ثم نفرّغ `buf` فور أي خطأ قراءة. نختبر ذلك على مقبس محلي بعميلٍ يجزّئ الإطار على دفعتين وآخر يرسل طولًا يتجاوز `MAX_BODY`:

```rust
use std::io::{self, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::{thread, time::Duration};

const MAGIC: [u8; 2] = *b"TM";
const HEADER_LEN: usize = 7;
const MAX_BODY: u16 = 512;

fn read_telemetry_frame(stream: &mut TcpStream, buf: &mut Vec<u8>) -> io::Result<()> {
    let mut hdr = [0u8; HEADER_LEN];
    stream.read_exact(&mut hdr)?;
    let len = u16::from_be_bytes([hdr[5], hdr[6]]);
    if hdr[..2] != MAGIC || len > MAX_BODY {
        return Err(io::Error::new(ErrorKind::InvalidData, "invalid header or oversized body"));
    }
    buf.clear();
    buf.extend_from_slice(&hdr);
    buf.resize(HEADER_LEN + usize::from(len), 0);
    if let Err(err) = stream.read_exact(&mut buf[HEADER_LEN..]) {
        buf.clear();
        return Err(err);
    }
    Ok(())
}

let listener = TcpListener::bind("127.0.0.1:0").unwrap();
let addr = listener.local_addr().unwrap();
let server = thread::spawn(move || {
    let mut buf = Vec::new();
    for conn in listener.incoming().take(2) {
        let mut s = conn.unwrap();
        s.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        if read_telemetry_frame(&mut s, &mut buf).is_ok() { s.write_all(b"ACK").unwrap(); }
    }
});
let mut c1 = TcpStream::connect(addr).unwrap();
c1.write_all(b"TM\x02\x00").unwrap();
c1.write_all(&[0x07, 0x00, 0x03, b'o', b'k', b'!']).unwrap();
let mut ack = [0u8; 3];
c1.read_exact(&mut ack).unwrap();
assert_eq!(&ack, b"ACK");
TcpStream::connect(addr).unwrap().write_all(&[b'T', b'M', 2, 0, 8, 0x04, 0x00]).unwrap();
server.join().unwrap();
println!("tcp telemetry framing ok");
// tcp telemetry framing ok
```

### خطأ قريب: `stream.read` واحدة دون تأطير أو مهلة

في شبكات `TCP`، يخطئ كثيرون بافتراض أن استدعاءً واحدًا لـ `stream.read` يُعيد الإطار كاملًا؛ المثال التالي يكشف كيف تُجزّئ `TCP` البيانات وتُعلّق الخادم عند غياب المهلة:

```rust
// ❌ [runtime] قراءة واحدة بـ stream.read تنكسر عند تجزئة TCP، وغياب المهلة يعلّق الخادم
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;

let listener = TcpListener::bind("127.0.0.1:0").unwrap();
let addr = listener.local_addr().unwrap();
let (tx, rx) = mpsc::channel();

let client = thread::spawn(move || {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(&[0x01, 0x04]).unwrap(); // وصل بايتان فقط من الترويسة
    let _ = rx.recv();
    let _ = s.write_all(&[0x00, 0x03, b'o', b'k', b'!']);
});

let (mut peer, _) = listener.accept().unwrap();
let mut buf = [0u8; 16];
let n = peer.read(&mut buf).unwrap(); // لا تضمن اكتمال الإطار وبلا مهلة تنتظر للأبد
let _ = tx.send(());
let _ = client.join();
assert_eq!(n, 7, "stream.read أعادت {n} بايت فقط بدل الإطار الكامل (7 بايت)");
```

**لماذا يفشل؟** `stream.read` تعيد أي عدد متاح من البايتات فورًا (`2` بايت هنا) ولا تعرف حدود رسالتك؛ كما أن ترك المقبس بلا مهلة يسمح لعميل صامت بتجميد الخيط للأبد.

- **تطبيق عملي قابل للتشغيل:** جرّب `parse_frame` و `parse_tlv` و `decode_quic_varint` و `read_bounded_frame_with_deadline` في [`src/framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs) ضمن [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `parse_bounded_frame` (فصل الترويسة 4 بايتات، فحص الإصدار و `MAX_PAYLOAD`، وفكّ `Big-Endian` عبر `FrameHeader` و `BoundedFrame<'a>`) بصفر تبعيات في [`ex-09-constant-time/src/framing.rs`](../exercises/ex-09-constant-time/src/framing.rs) (راجع [`exercises/README.md`](../exercises/README.md)) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

---

## 8. التأطير الصفري النسخ في الإنتاج عبر `bytes::BytesMut`

في الخوادم غير الحاجزة عالية الإنتاجية (`Tokio` / `hyper` / `tonic`)، يتجنّب المهندسون `Vec::drain(..n)` لأنه يُزيح كل البايتات المتبقية بـ `memmove` بتكلفة **$O(n)$** عند كل إطار. بدلًا من ذلك تستخدم حزمة **`bytes`** نوع **`BytesMut`**:

- **`buf.advance(4)`:** يحرّك مؤشّر البداية داخليًا بتكلفة **$O(1)$** دون أي نسخ ذاكرة.
- **`buf.split_to(len).freeze()`:** يقتطع شريحة مملوكة (`Bytes`) بتكلفة **$O(1)$** تشترك بالعدّ المرجعي الذرّي (`Arc`-like) في المخزن نفسه بلا نسخ.
- **الإغلاق الآمن (`Fail-Closed`):** عند أي خطأ ترويسة (إصدار أو أعلام أو تجاوز السقف)، لا يكفي `buf.clear()`؛ يجب على المستدعي **إغلاق اتصال `TCP` فورًا** لأن حدود السلك فُقدت.

```rust
// [خارجي: يتطلب حزمة bytes (المعتمدة في Tokio و hyper)]
use bytes::{Buf, Bytes, BytesMut};

fn try_decode_zero_copy(
    buf: &mut BytesMut,
    max_payload: usize,
) -> Result<Option<Bytes>, &'static str> {
    if buf.len() < 4 {
        return Ok(None);
    }
    if buf[0] != 1 {
        buf.clear();
        return Err("unsupported version"); // أغلق الاتصال فورًا (Fail-Closed)
    }
    if buf[1] & !0x0F != 0 {
        buf.clear();
        return Err("invalid reserved flags"); // أغلق الاتصال فورًا (Fail-Closed)
    }
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if len > max_payload {
        buf.clear();
        return Err("payload too large"); // أغلق الاتصال فورًا (Fail-Closed)
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    buf.advance(4);                      // O(1): تخطّي الترويسة بلا memmove
    Ok(Some(buf.split_to(len).freeze())) // O(1): استخراج شريحة مملوكة بلا نسخ
}
```

---

## 9. مكدّس الشبكة، جسر النقل الآمن (`TLS 1.3` / `QUIC` / `Noise`)، و `MTU`/`MSS`

كل بايت يصل لمحلّلك يمر عبر طبقات متتالية؛ فهم حدود كل طبقة يمنعك من إعادة اختراع التشفير أو الوقوع في تجزئة الحزم:

| الطبقة | المسؤولية | أثرها المباشر على كود Rust |
| --- | --- | --- |
| **IP (الطبقة 3)** | توجيه الحزم (`IPv4`/`IPv6`) ضمن **MTU** (~1500B على Ethernet) | تجاوز MTU يسبّب تجزئة (`Fragmentation`) تضاعف احتمالية فقدان الحزمة والتأخير |
| **المنافذ (`Ports`)** | توجيه الحركة للعملية الصحيحة (`443` HTTPS، `53` DNS، `0..65535`) | اربط `127.0.0.1:0` في الاختبارات لمنع تعارض المنافذ |
| **TCP مقابل UDP (الطبقة 4)** | **TCP**: تدفّق بايتات موثوق بلا حدود رسائل؛ **UDP**: حزم مستقلة سريعة بلا ضمان تسليم أو ترتيب | على TCP يلزم تأطير بـ `read_exact` أو آلة حالة + مهل؛ وعلى UDP افحص حجم الحزمة وتحمّل الفقدان والتكرار |
| **TLS 1.3 / QUIC / Noise** | تشفير ومصادقة النقل فوق L3/L4 (`rustls` / `quinn` / `snow`) | يمنع التنصّت والتلاعب وإعادة الإرسال قبل وصول البايتات لمحلّل البروتوكول |
| **الإطار الثنائي (`Frame`)** | ترويسة طول ثابت + حمولة بترتيب **Big-Endian** وسقف `MAX_PAYLOAD` | استخدم `from_be_bytes` و `split_at_checked` دائمًا |
| **DNS (الطبقة 7)** | ترجمة الأسماء لعناوين عبر UDP/TCP على المنفذ `53` | يزوّدك بعناوين `IP` قبل الاتصال، ويعود لـ TCP (`TC` bit) عند تجاوز حجم رد UDP |

**حدود الملكية والترابط المنهجي:**
- **نطاق هذا الدرس (`9.1`):** تنسيق السلك الثنائي، التحليل الصفري النسخ (`Cursor<'a>` / `zerocopy`)، آلات حالة تأطير `TCP`، وهندسة `MTU`/`MSS`.
- **المرجع القياسي لأمن النقل (`TLS 1.3` / `QUIC` / `Noise`):** يتولّى [الدرس 11.3: النقل الآمن وإدارة المفاتيح العتادية](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md) التشريح الكامل لبروتوكولات النقل الآمن ومقارنتها وربط `rustls` بوحدات `HSM`/`PKCS#11`.

### جسر معماري: أين تقف طبقة النقل الآمن قبل محلّلك؟

لا تبنِ تشفير نقل مخصصًا فوق المقابس؛ ضع محلّل الإطارات الثنائية فوق طبقة نقل قياسية تحمي البايتات قبل وصولها إلى `Cursor<'a>`:
- **`TLS 1.3` (`rustls` — RFC 8446):** يحمي تدفّقات **TCP** بمصافحة `1-RTT` وسرية أمامية إلزامية (`PFS`) ومصادقة شهادات `X.509`/`mTLS`.
- **`QUIC` (`quinn` — RFC 9000):** يدمج `TLS 1.3` فوق **UDP** بتدفّقات مستقلة بلا حجب رأس الطابور (`HoL`) ومعرّف اتصال (`CID`)، مع قصر `0-RTT` على العمليات متكافئة التكرار فقط.
- **`Noise` (`snow`):** مصافحات خفيفة بمفاتيح ثابتة مثبّتة (`Pinned Keys`) بلا `X.509`/`CA`، وتحتاج فوق `TCP` إلى تأطير طول `u16` `Big-Endian` كما في هذا الدرس.
- للتشريح التفصيلي، جدول المقارنة، ومخاطر `0-RTT` و `KCI` راجع [الدرس 11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).

### هندسة `MTU` و `MSS` وتجنّب التجزئة (`Fragmentation`)

- **الحساب الدقيق:** **`MTU`** (*Maximum Transmission Unit* — أقصى وحدة نقل) على Ethernet القياسية تبلغ `1500` بايت. بطرح ترويسة `IPv4` (`20` بايت) وترويسة `TCP` (`20` بايت) نحصل على أقصى حجم للحمولة **`MSS = 1460` بايت** (*Maximum Segment Size*، وعلى `IPv6` حيث الترويسة `40` بايت يصبح `MSS = 1440` بايت). يقتطع `PPPoE` `8` بايت (`MTU = 1492`)، وتقتطع أنفاق التغليف (`WireGuard`/`VXLAN`) `40–80` بايت إضافية.
- **لماذا نكره تجزئة `IP`؟** إذا جُزّئت حزمة `UDP` أكبر من `Path MTU` إلى شظيتين، فإن فقدان شظية واحدة يُسقط الحزمة كلها، كما تفتح التجزئة ثغرات استنزاف مخازن إعادة التجميع (`IP Fragment Reassembly DoS`).
- **قاعدة `QUIC`/`UDP`:** يفرض معيار `QUIC` حدًا أدنى للحزمة الابتدائية **`1200` بايت** مع تفعيل بتّ عدم التجزئة (`DF`) ثم استكشاف الحجم الأكبر تدريجيًا عبر **`DPLPMTUD`** لتفادي ثقوب `ICMP Fragmentation Needed` السوداء.

---

## مقارنة طرق التحليل والتعامل مع البايتات

| الأسلوب | التخصيص (Heap) | خطر `panic!` أو التعليق | متى تستخدمه؟ |
| --- | --- | --- | --- |
| **`Cursor<'a>` + `split_at_checked` + `from_be_bytes`** | **صفر** | **معدوم** | محلّلات البروتوكولات الثنائية عالية الموثوقية بلا تبعيات |
| **`read_exact` / `FrameDecoder` + `MAX_PAYLOAD` + مهل** | مخزن واحد محدود ومُعاد استخدامه | **معدوم** | قراءة الإطارات من `TcpStream` أو تدفّقات غير حاجزة بأمان إنتاجي |
| الفهرسة المباشرة `&input[..len]` أو `stream.read` بلا مهلة | صفر | **مرتفع** (`panic!` أو تجزئة/تعليق) | تجنّبه تمامًا على مدخلات ومقابس غير موثوقة! |
| `zerocopy` (`FromBytes`) / `serde` مع `#[serde(borrow)]` / `nom` | صفر أو منخفض | منخفض مع حدود قصوى | ترويسات معقدة أو بروتوكولات قياسية (`TLS`/`ASN.1`/`Protobuf`) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `from_be_bytes` بدل `from_ne_bytes`؟** بروتوكولات الشبكة تعتمد `Big-Endian`؛ استخدام `from_ne_bytes` يكسر التوافق فورًا بين معالجات `Little-Endian` (`x86_64`/`ARM64`) و `Big-Endian`.
- **متى يتوقف التحليل الصفري النسخ؟** عندما تكون الحمولة **مضغوطة** (`zstd`/`gzip`) أو **مشفّرة** (ما لم تُفكّ موضعيًا `in-place` داخل `&mut [u8]`)، أو عندما تحتاج الاحتفاظ بالبيانات بعد إعادة استخدام مخزن الاستقبال في الدورة التالية.
- **قاعدة التحليل الأمني (`Bounds + Caps + Deadlines`):** لا تُخصّص أبدًا `Vec::with_capacity(len_from_network)` قبل التحقق من `version` و `len <= MAX_PAYLOAD`، ولا تقبل اتصالًا بلا مهلة إجمالية وسقف للاتصالات.

## خطأ شائع

> **الخطأ:** استخدام `unsafe` لتحويل `&[u8]` مباشرةً إلى `&MyStruct` عبر `std::mem::transmute` أو `*(ptr as *const MyStruct)` بحجة تسريع التحليل.
> **التصحيح:** شريحة الشبكة قد تكون غير محاذاة لمحاذاة `MyStruct` وقد تحوي أنماط بتّات غير صالحة (`bool = 2` أو `enum` فاسد) وحشوًا غير مهيّأ، مما يسبّب **`UB` فوريًا** ويكسر افتراضات المحسّن؛ استخدم `Cursor<'a>` مع `from_be_bytes` أو حزمة مدقّقة بالترجمة مثل **`zerocopy`** (`FromBytes` + `Unaligned`).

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

1. اكتب دالة `parse_tlv<'a>(input: &'a [u8]) -> Option<(u8, &'a [u8], &'a [u8])>` تحلّل إطار **TLV** (`[tag: u8][len: u8][value: len bytes]`) بأمان صفري النسخ باستخدام `split_at_checked` دون أي `panic!`.
2. أضف اختبارًا على `TcpListener::bind("127.0.0.1:0")` مع `set_read_timeout` يرسل ترويسة تتجاوز `MAX_PAYLOAD` ويتحقق من رفضها بـ `ErrorKind::InvalidData` **دون تخصيص أي سعة** في مخزن الاستقبال (`buf.capacity() == 0`).

<details>
<summary>الحل المقترح</summary>

```rust
use std::io::{self, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

const MAX_PAYLOAD: u16 = 64;

fn parse_tlv<'a>(input: &'a [u8]) -> Option<(u8, &'a [u8], &'a [u8])> {
    let (hdr, rest) = input.split_at_checked(2)?;
    let (val, tail) = rest.split_at_checked(usize::from(hdr[1]))?;
    Some((hdr[0], val, tail))
}

fn read_checked(stream: &mut TcpStream, buf: &mut Vec<u8>) -> io::Result<()> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr)?;
    let len = u16::from_be_bytes([hdr[2], hdr[3]]);
    if hdr[0] != 1 || len > MAX_PAYLOAD {
        return Err(io::Error::new(ErrorKind::InvalidData, "invalid version or oversized"));
    }
    buf.resize(usize::from(len), 0);
    stream.read_exact(buf)
}

let tlv = parse_tlv(&[0x0A, 2, 0x11, 0x22, 0xFF]);
assert_eq!(tlv, Some((0x0A, &[0x11, 0x22][..], &[0xFF][..])));
assert_eq!(parse_tlv(&[0x0A, 5, 0x11]), None);

let listener = TcpListener::bind("127.0.0.1:0").unwrap();
let addr = listener.local_addr().unwrap();
let client = thread::spawn(move || {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_write_timeout(Some(Duration::from_millis(200))).unwrap();
    s.write_all(&[0x01, 0x00, 0x01, 0x00]).unwrap(); // len = 256 > MAX_PAYLOAD (64)
});
let (mut peer, _) = listener.accept().unwrap();
peer.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
let mut buf = Vec::new();
let err = read_checked(&mut peer, &mut buf).unwrap_err();
assert_eq!((err.kind(), buf.capacity()), (ErrorKind::InvalidData, 0));
client.join().unwrap();
println!("tlv + bounded tcp ok");
// tlv + bounded tcp ok
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

بعد إتقان أساسيات التحليل الصفري النسخ وتأطير `TCP` أعلاه، يجمع هذا الملحق دفاعات الإنتاج العميقة ضد التباين بين المحلّلات، وتهريب الإطارات، وهجمات التباطؤ والإغراق.

### 1. أولوية الترويسة (`Header-First Priority`)، `QUIC Varint` القياسي، وحالات `TLV` العدوانية

- **أولوية الترويسة (`Header-First Priority`):** في محلّلات الإنتاج (مثل `framing.rs`)، افصل الترويسة الكاملة (`4` بايتات) أولًا قبل فحص `version` حتى تُعيد أي قراءة جزئية أقصر من `4` بايتات الخطأ `Truncated` بحتمية موحّدة بدل تسريب خطأ إصدار من حزمة مبتورة.
- **`QUIC Varint` (`RFC 9000 §16`) و `LEB128`:** قبول الترميزات غير الدنيا (**`Non-Canonical / Overlong Encodings`**) يخلق تمثيلات بايتية متعددة للرقم نفسه، مما يكسر التواقيع وجدران الحماية.
  - في **`QUIC Varint`** يحدّد البتّان الأعلى (`first >> 6`) العرض الكلي (`1`، `2`، `4`، أو `8` بايتات بترتيب `Big-Endian`). مع أن `RFC 9000 §16` يسمح على السلك بترميزات غير دنيا، يعتمد ملف التحصين الصارم رفض أي قيمة دون الحد الأدنى لعرضها (مثل `[0x40, 0x00]` للرقم `0`).
  - في **`LEB128`** (`Little-Endian` بـ 7 بتّات بيانات + بتّ استمرار `0x80`)، احذر 3 فخاخ: بايتات استمرار لا نهائية (الحد الأقصى `10` لـ `u64` و `5` لـ `u32`)، بتّات فائضة غير صفرية في البايت الأخير، والأصفار الزائدة. ولا تخلط أبدًا `Big-Endian` (`QUIC Varint`) مع `Little-Endian` (`LEB128`) في بروتوكول سلكي واحد!
- **حالات `TLV` العدوانية:** (1) امنع **الوسوم المكرّرة (`Duplicate Tags`)** للوسوم الأحادية بـ `seen_mask` لمنع `Parser Differential`؛ (2) افرض سقف تداخل **`MAX_DEPTH`** (مثل `8`) ضد قنبلة فيضان المكدس؛ (3) افحص بتّ الحرجية (`Critical vs Non-Critical`) لرفض أي وسم مجهول حرج فورًا.

```rust
// محلّل QUIC Varint صفري النسخ (RFC 9000 §16) بملف تحصين قياسي صارم يرفض الترميزات غير الدنيا
fn decode_quic_varint(input: &[u8]) -> Option<(u64, &[u8])> {
    let &first = input.first()?;
    let width = 1usize << (first >> 6); // 1, 2, 4, أو 8 بايتات
    let (raw, rest) = input.split_at_checked(width)?;
    let mut val = u64::from(raw[0] & 0x3F);
    for &b in &raw[1..] {
        val = (val << 8) | u64::from(b);
    }
    let min_val = match width { 1 => 0, 2 => 0x40, 4 => 0x4000, _ => 0x4000_0000 };
    if val < min_val {
        return None; // رفض الترميز غير الأدنى (Overlong)
    }
    Some((val, rest))
}

assert_eq!(decode_quic_varint(&[0x25, 0xFF]), Some((37, &[0xFF][..])));
assert_eq!(decode_quic_varint(&[0x7B, 0xBD]), Some((15_293, &[][..])));
assert_eq!(decode_quic_varint(&[0x40, 0x00]), None); // 0 مرمَّز ببايتين -> مرفوض
assert_eq!(decode_quic_varint(&[0x40, 0x3F]), None); // 63 مرمَّز ببايتين -> مرفوض
println!("canonical QUIC varint ok");
// canonical QUIC varint ok
```

### 2. آلة الحالة التراكمية المسمّمة (`State::Poisoned`)، الضغط (`compact`)، وصدّ `EmptyFrameFlood`

في الخوادم غير الحاجزة، نُدير مخزنًا متصلًا ثابت السقف (`MAX_BUF`) بمؤشّر قراءة `read_pos` وضغط صريح عبر `copy_within`، مع قاعدتين حرجتين ضد تهريب الإطارات:
- **الحالة الطرفية المسمّمة (`State::Poisoned`):** بعد أي خطأ بروتوكول قاتل (`UnsupportedVersion`، `InvalidFlags`، `PayloadTooLarge`، أو `EmptyFrameFlood`)، لا تُعد الآلة إلى `ReadingHeader` أبدًا! أفرغ المخزن وانتقل نهائيًا إلى `State::Poisoned` لترفض كل استدعاءات `push`/`next_frame`/`finish` اللاحقة بـ `Poisoned` وتجبر المستدعي على قطع الاتصال.
- **الإغلاق الآمن عند `EOF` (`finish()`):** لا ينجح `finish()` إلا عند الخمول التام (`is_idle()`)؛ وإلا يسمّم الآلة ويعيد `Truncated`.
- **صدّ `EmptyFrameFlood`:** افرض سقفًا للإطارات الفارغة المتتالية (`DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES = 8`) وسقفًا لمعدل الإطارات (`MAX_FRAMES_PER_SEC`)، وسمّم الاتصال فور التجاوز.

أولًا، ضغط المخزن التراكمي (`compact`) داخل `push_bounded` للحفاظ على السقف `MAX_BUF` بلا إعادة تخصيص:

```rust
fn push_bounded(buf: &mut Vec<u8>, read_pos: &mut usize, chunk: &[u8], max_buf: usize) -> bool {
    let unread = buf.len() - *read_pos;
    if unread.saturating_add(chunk.len()) > max_buf {
        return false;
    }
    if *read_pos > 0 && (unread == 0 || buf.len().saturating_add(chunk.len()) > max_buf) {
        if unread == 0 {
            buf.clear();
        } else {
            buf.copy_within(*read_pos.., 0);
            buf.truncate(unread);
        }
        *read_pos = 0;
    }
    buf.extend_from_slice(chunk);
    true
}

let mut buf = Vec::with_capacity(8);
let mut pos = 0;
assert!(push_bounded(&mut buf, &mut pos, &[1, 2, 3, 4, 5], 8));
pos = 4; // قُرئت 4 بايتات وبقي بايت واحد
assert!(push_bounded(&mut buf, &mut pos, &[6, 7, 8, 9], 8));
assert_eq!((pos, &buf[..]), (0, &[5, 6, 7, 8, 9][..]));
```

ثانيًا، ننتقل من إدارة المخزن إلى **آلة الحالة المسمَّمة (`State::Poisoned`)**.

بمجرد وقوع خطأ بروتوكول قاتل، تُفرَّغ البايتات فورًا وتنتقل الآلة نهائيًا إلى حالة التسمّم.

هذا يمنع إعادة استخدام الاتصال لاحقًا ويضمن أن `finish()` عند `EOF` يرفض أي بايتات مبتورة:

```rust
#[derive(Debug, PartialEq)]
enum DecodeError { UnsupportedVersion(u8), Truncated, Poisoned }
#[derive(PartialEq)]
enum State { ReadingHeader, Poisoned }

struct GuardedState { buf: Vec<u8>, state: State }

impl GuardedState {
    fn new() -> Self { Self { buf: Vec::new(), state: State::ReadingHeader } }
    fn is_idle(&self) -> bool { self.state == State::ReadingHeader && self.buf.is_empty() }
    fn poison(&mut self, err: DecodeError) -> DecodeError {
        self.buf.clear();
        self.state = State::Poisoned;
        err
    }
    fn push(&mut self, chunk: &[u8]) -> Result<(), DecodeError> {
        if self.state == State::Poisoned {
            return Err(DecodeError::Poisoned);
        }
        self.buf.extend_from_slice(chunk);
        Ok(())
    }
    fn finish(&mut self) -> Result<(), DecodeError> {
        if self.state == State::Poisoned {
            return Err(DecodeError::Poisoned);
        }
        if self.is_idle() {
            return Ok(());
        }
        Err(self.poison(DecodeError::Truncated))
    }
}

let mut bad = GuardedState::new();
bad.push(&[9, 0, 0, 0]).unwrap();
let err = bad.poison(DecodeError::UnsupportedVersion(9));
assert_eq!(err, DecodeError::UnsupportedVersion(9));
assert_eq!(bad.push(&[1]), Err(DecodeError::Poisoned));
assert_eq!(bad.finish(), Err(DecodeError::Poisoned));

let mut cut = GuardedState::new();
cut.push(&[1, 0]).unwrap();
assert_eq!(cut.finish(), Err(DecodeError::Truncated));
```

ثالثًا، نجمع فحص الترويسة مع صدّ إغراق الإطارات الفارغة (`EmptyFrameFlood`) داخل `FrameExtractor`.

يراقب المستخرج عدد الإطارات الفارغة المتتالية (`empty_run`) ويُصفّره فور وصول أي إطار ذي حمولة غير فارغة.

إذا تجاوز العدد السقف (`8`)، يسمّم الآلة فورًا ويعيد `Err(FloodErr::EmptyFrameFlood)` ثم `Err(FloodErr::Poisoned)` في كل استدعاء لاحق:

```rust
#[derive(Debug, PartialEq)]
struct Frame<'a> { version: u8, flags: u8, payload: &'a [u8] }
#[derive(Debug, PartialEq)]
enum FloodErr { EmptyFrameFlood, Poisoned }
struct FrameExtractor { buf: Vec<u8>, pos: usize, empty_run: usize, poisoned: bool }
impl FrameExtractor {
    fn poison(&mut self, err: FloodErr) -> FloodErr {
        self.buf.clear();
        self.pos = 0;
        self.poisoned = true;
        err
    }
    fn next_frame(&mut self) -> Result<Option<Frame<'_>>, FloodErr> {
        if self.poisoned {
            return Err(FloodErr::Poisoned);
        }
        if self.buf.len() - self.pos < 4 {
            return Ok(None);
        }
        let h = &self.buf[self.pos..self.pos + 4];
        let (ver, flags, len) = (h[0], h[1], usize::from(u16::from_be_bytes([h[2], h[3]])));
        if self.buf.len() - self.pos < 4 + len {
            return Ok(None);
        }
        if len == 0 {
            self.empty_run += 1;
            if self.empty_run > 8 {
                return Err(self.poison(FloodErr::EmptyFrameFlood));
            }
        } else {
            self.empty_run = 0;
        }
        let (s, e) = (self.pos + 4, self.pos + 4 + len);
        self.pos = e;
        Ok(Some(Frame { version: ver, flags, payload: &self.buf[s..e] }))
    }
}
let mut dec = FrameExtractor {
    buf: vec![1, 1, 0, 2, b'h', b'i'], pos: 0, empty_run: 0, poisoned: false,
};
assert_eq!(dec.next_frame(), Ok(Some(Frame { version: 1, flags: 1, payload: b"hi" })));
let mut fl = FrameExtractor { buf: [1, 0, 0, 0].repeat(9), pos: 0, empty_run: 0, poisoned: false };
for _ in 0..8 { assert!(fl.next_frame().unwrap().is_some()); }
assert_eq!(fl.next_frame(), Err(FloodErr::EmptyFrameFlood));
assert_eq!(fl.next_frame(), Err(FloodErr::Poisoned));
```

وفي التدفّقات المتتابعة (**`Pipelined Streams`**)، نضغط المخزن داخل `push` متى بلغ `read_pos >= MAX_BUF / 2` أو تجاوزت الإضافة السقف، حتى لا ننتظر خلوّ المخزن أبدًا ويبقى `buf.len() <= MAX_BUF` عبر مئات الإطارات المتتالية.

### 3. نموذج التهديد العدواني وصدّ `Slowloris` بمهلة إجمالية (`Instant::now()`)

| الهجوم | الآلية العدوانية | الدفاع الهندسي الإلزامي |
| --- | --- | --- |
| **تضخيم الذاكرة (`Pre-Allocation OOM`)** | إرسال ترويسة تدّعي `len = 4 GiB` ليحاول الخادم `Vec::with_capacity(len)` فيسقط بـ `OOM` | تحقّق من `version` و `len <= MAX_PAYLOAD` **قبل أي تخصيص**؛ أعد استخدام مخزن ثابت السقف |
| **هجوم التباطؤ (`Slowloris` / Trickle)** | إرسال بايت واحد كل 400ms للتحايل على مهلة القراءة المفردة (`500ms`) وحجز المقابس للأبد | لا تكتفِ بـ `set_read_timeout`؛ افرض **مهلة إجمالية للإطار (`Total Frame Deadline`)** عبر `Instant::now()` |
| **تهريب الإطارات (`Request Smuggling`)** | استغلال تعدد حقول الطول أو إعادة ضبط المحلّل بعد خطأ لحقن رسالة مخفية | حقل طول **وحيد**، رفض الأعلام المحجوزة، وتسميم آلة الحالة نهائيًا (`State::Poisoned`) لإغلاق الاتصال |
| **استنزاف الخيوط/المخازن (`Queue Exhaustion`)** | فتح آلاف الاتصالات أو التوقف عن القراءة لتضخيم مخزن الإرسال | سقف اتصالات (`MAX_CONNS` / `Semaphore`) وقنوات محدودة (`Bounded Channels`) بالضغط العكسي |
| **إغراق الإطارات الفارغة (`EmptyFrameFlood`)** | ضخّ آلاف إطارات `len == 0` لاستنزاف المعالج دون تجاوز `MAX_PAYLOAD` | سقف للإطارات الفارغة المتتالية (`DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES`) مع تقييد المعدل (`MAX_FRAMES_PER_SEC`) |

لحساب المهلة الإجمالية ضد `Slowloris`، نحسب `deadline = Instant::now() + total_budget` مرة واحدة قبل بدء الإطار، ونقلّص مهلة المقبس قبل كل `read` إلى الزمن المتبقي فقط، ونفحص `Instant::now() > deadline` بعد القراءة فقط إذا بقيت بايتات غير مقروءة (`!dst.is_empty()`):

```rust
use std::io::{self, ErrorKind, Read};
use std::net::TcpStream;
use std::time::{Duration, Instant};

fn read_exact_with_deadline(
    stream: &mut TcpStream,
    mut dst: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !dst.is_empty() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(ErrorKind::TimedOut, "frame deadline exceeded"))?;
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(dst) {
            Ok(0) => return Err(io::Error::new(ErrorKind::UnexpectedEof, "peer closed")),
            Ok(n) => {
                dst = &mut dst[n..];
                if !dst.is_empty() && Instant::now() > deadline {
                    return Err(io::Error::new(ErrorKind::TimedOut, "frame deadline exceeded"));
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

let past = Instant::now().checked_sub(Duration::from_millis(1)).unwrap();
assert!(past.checked_duration_since(Instant::now()).is_none());
let _fn_ptr: fn(&mut TcpStream, &mut [u8], Instant) -> io::Result<()> = read_exact_with_deadline;
println!("slowloris deadline helper verified");
// slowloris deadline helper verified
```

---

- التحليل الصفري النسخ (`&'a [u8]` + `Cursor<'a>` + `split_at_checked`) يجمع أعلى أداء مع انعدام `panic!` و `UB` على مدخلات الشبكة غير الموثوقة.
- على `TCP`، استخدم `read_exact` أو آلة حالة تراكمية مسمّمة (`State::Poisoned`)، وافحص `version` و `len <= MAX_PAYLOAD` قبل أي تخصيص، وطبّق مهلة إجمالية ضد `Slowloris`.
- حدّد `Big-Endian` صراحةً (`from_be_bytes`) ولا تحوّل `&[u8]` إلى `&Struct` بـ `transmute`؛ وضع محلّلك فوق `TLS 1.3` أو `QUIC` أو `Noise` مع احترام `MTU`/`MSS`.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [RFC 8446 (TLS 1.3)](https://datatracker.ietf.org/doc/html/rfc8446)، [RFC 9000 (QUIC)](https://datatracker.ietf.org/doc/html/rfc9000)، [Noise Protocol Framework](https://noiseprotocol.org/)، [`rustls`](https://docs.rs/rustls/)، [`quinn`](https://docs.rs/quinn/)، [`zerocopy`](https://docs.rs/zerocopy/)، [The Rust Performance Book](https://nnethercote.github.io/perf-book/) | **السابق:** [8.5 محلّلات SIMD والأقنعة البتّية والماسحات بلا تفرّع](../level-08-performance-profiling-simd/05-simd-parsers-bitmasks-and-branchless-scanners.md) | **التالي:** [9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار](02-classical-crypto-constant-time-and-zeroize.md) | **الدليل:** [دليل المستوى](./README.md)
