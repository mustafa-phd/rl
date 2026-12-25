# 9.1 البروتوكولات الثنائية والتحليل الصفري النسخ (`Zero-Copy Parsing`)

عندما يستقبل خادم شبكة حزمة بايتات خام، فإن تحويل كل حقل فيها إلى `Vec` أو `String` مستقل يهدر الذاكرة ووقت المعالج ويفتح بابًا لهجمات استنزاف الموارد. في Rust نعتمد **التحليل الصفري النسخ (`Zero-Copy Parsing`)**: نستعير شرائح `&'a [u8]` مباشرةً من مخزن الاستقبال الأصلي بلا أي تخصيص كومة، ونفكّ الأرقام بترتيب الشبكة الصريح دون `panic!` أو `unsafe`.

**خريطة الدرس:** محلّل إطار صفري النسخ في 12 سطرًا ← ترتيب الشبكة (`Big-Endian`) ← مؤشّر القراءة `Cursor<'a>` ← فحص الأعلام المحجوزة ← مثال عملي لـ `FrameHeader` و `parse_frame` ← أنماط التأطير (`Length-Prefixed` والنوع-الطول-القيمة `TLV` والفواصل) ← المحاذاة و `zerocopy` ← تأطير تدفّق `TCP` عبر `std::net` و `BytesMut` ← مكدّس الشبكة وجسر النقل الآمن ← هندسة `MTU`/`MSS` ← ملحق التحصين المتقدّم للإنتاج.

## محلّل الإطارات الأول: قراءة إطار ثنائي صفري النسخ

قبل الغوص في التفاصيل، لنشاهد برنامجًا قصيرًا يقرأ **إطارًا ثنائيًا (`Binary Frame`)** مكوّنًا من ترويسة ثابتة بطول `4` بايتات (`[إصدار: 1B][أعلام: 1B][طول الحمولة: 2B]`) متبوعة بحمولة خام.

قبل قراءة الشيفرة، تعرّف على ثلاث لبنات بسيطة ستراها فيها:
- **`split_at_checked(n)`:** دالة قياسية تقسم الشريحة عند الفهرس `n` وتعيد `Option` (`None` بدل `panic!` إذا كانت الحزمة أقصر من المطلوب).
- **`Big-Endian` (`u16::from_be_bytes`):** ترتيب الشبكة القياسي حيث يأتي البايت الأعلى قيمةً أولًا (مثل `[0x00, 0x03]` = `3`).
- **الاستعارة الصفرية النسخ (`&[u8]`):** الحمولة `payload` والباقي `rest` شريحتان تشيران إلى المصفوفة `raw` نفسها دون نسخ بايت واحد.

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

لاحظ أن التمرير المبتور `[0x01, 0x04]` لم يُنهِر البرنامج بل أعاد `None` فورًا، بينما عادت الحمولة `b"ok!"` والبايت المتبقي `[FF]` بلا أي تخصيص ذاكرة. الآن نبني كل قطعة من هذا المحلّل خطوةً بخطوة.

---

## 1. ترتيب الشبكة (`Big-Endian` مقابل `Little-Endian`)

**تنسيق السلك (`Wire Format`)** هو العقد الثنائي الصارم بين المرسل والمستقبل عبر أجهزة مختلفة المعمارية. معالجات `x86_64` و `ARM64` تخزّن الأعداد متعددة البايتات افتراضيًا بترتيب **`Little-Endian`** (البايت الأقل قيمةً أولًا)، بينما تعتمد معايير الإنترنت (`IP` و `TCP` و `UDP` و `TLS` و `DNS`) ترتيب **`Big-Endian`** (البايت الأعلى قيمةً أولًا، أو `Network Byte Order`).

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

---

## 2. مؤشّر القراءة `Cursor<'a>` وفصل عمر المخزن عن `&mut self`

بدل تتبّع فهارس رقمية يدويًا (`offset += 4`)، نغلّف الشريحة المتبقية داخل هيكل خفيف **`Cursor<'a> { buf: &'a [u8] }`**. المعامل **`'a`** يثبت وقت الترجمة أن أي شريحة نقتطعها لن تعيش أطول من مخزن البايتات الأصلي.

النقطة الجوهرية في `fn take_bytes(&mut self, n: usize) -> Option<&'a [u8]>` هي وجود **عمرين منفصلين**: عمر قصير للاستعارة القابلة للتعديل `&mut self` ينتهي فور عودة الدالة، وعمر أطول `'a` للشريحة المرجَعة؛ ما يتيح الاحتفاظ بـ `first` ثم استدعاء `cur.take_bytes(2)` مجددًا دون تعارض مع مدقّق الاستعارة:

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

---

## 3. فحص الأعلام المحجوزة (`Bitmask`) وتخطيط الإطار الثنائي

تترك البروتوكولات بتّات محجوزة (**`Reserved Bits`**) للتوسّع المستقبلي، ويجب رفض أي حزمة ترفع بتًّا غير معرّف لمنع غموض التفسير. الشرط `(flags & !ALLOWED_FLAGS_MASK) != 0` يعكس قناع الأعلام المسموحة (`!0x0F == 0xF0`) ليكشف أي بتّ محجوز مرفوع في عملية بتّية واحدة:

```rust
const ALLOWED_FLAGS_MASK: u8 = 0x0F;

fn check_flags(flags: u8) -> bool {
    (flags & !ALLOWED_FLAGS_MASK) == 0
}

assert!(check_flags(0x05) && !check_flags(0x80));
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
        +--> 1. split_at_checked(4)   -> Truncated if < 4B
        +--> 2. version == 1          -> UnsupportedVersion
        +--> 3. flags & !0x0F == 0    -> InvalidFlags (reserved bits)
        +--> 4. len <= MAX_PAYLOAD    -> PayloadTooLarge(usize)
        +--> 5. split_at_checked(len) -> Truncated if payload incomplete
```

---

## مثال عملي: تحليل الإطار الكامل (`FrameHeader` و `parse_frame`)

نجمع الآن اللبنات وفق العقد المطبَّق في [`src/framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs): حقول `FrameHeader` **خاصة** ولا تُنشأ إلا عبر `FrameHeader::new`/`FrameHeader::parse` (بضمان `PayloadTooLarge(usize)` وبوابات قراءة `version()` و `flags()` و `payload_len()`):

```rust
mod wire {
    pub const HEADER_LEN: usize = 4;
    pub const MAX_PAYLOAD: u16 = 1024;
    #[derive(Debug, PartialEq, Eq)]
    pub enum ParseError { UnsupportedVersion(u8), InvalidFlags(u8), PayloadTooLarge(usize) }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct FrameHeader { version: u8, flags: u8, payload_len: u16 }
    impl FrameHeader {
        pub fn new(version: u8, flags: u8, payload_len: usize) -> Result<Self, ParseError> {
            if version != 1 {
                return Err(ParseError::UnsupportedVersion(version));
            }
            if flags & !0x0F != 0 {
                return Err(ParseError::InvalidFlags(flags));
            }
            if payload_len > usize::from(MAX_PAYLOAD) {
                return Err(ParseError::PayloadTooLarge(payload_len));
            }
            Ok(Self { version, flags, payload_len: payload_len as u16 })
        }
        pub fn parse(raw: [u8; HEADER_LEN]) -> Result<Self, ParseError> {
            Self::new(raw[0], raw[1], usize::from(u16::from_be_bytes([raw[2], raw[3]])))
        }
        pub const fn version(self) -> u8 { self.version }
        pub const fn flags(self) -> u8 { self.flags }
        pub const fn payload_len(self) -> u16 { self.payload_len }
    }
}

let hdr = wire::FrameHeader::parse([0x01, 0x04, 0x00, 0x03]).unwrap();
assert_eq!((hdr.version(), hdr.flags(), hdr.payload_len()), (1, 4, 3));
assert_eq!(wire::FrameHeader::parse([1, 0x80, 0, 0]), Err(wire::ParseError::InvalidFlags(0x80)));
assert_eq!(
    wire::FrameHeader::parse([1, 0, 0x04, 0x01]),
    Err(wire::ParseError::PayloadTooLarge(1025)),
);
println!("header ok: v={} flags={} len={}", hdr.version(), hdr.flags(), hdr.payload_len());
// header ok: v=1 flags=4 len=3
```

بعد التحقق من الترويسة، تفصل `parse_frame` الحمولة والبايتات المتبقية بصفر تخصيص على الكومة باستخدام `split_at_checked`.
هذا الفصل يضمن أولوية الترويسة: أي حزمة أقصر من 4 بايتات تعيد `Truncated`، ثم تُفحص القيود قبل اقتطاع الحمولة.
وبذلك يستلم المستدعي `Frame<'a>` مستعارًا مباشرةً من مخزن الاستقبال الأصلي مع شريحة البايتات المتبقية.

```rust
#[derive(Debug, PartialEq, Eq)]
struct Frame<'a> {
    version: u8,
    flags: u8,
    payload: &'a [u8],
}

fn parse_frame<'a>(input: &'a [u8]) -> Result<(Frame<'a>, &'a [u8]), &'static str> {
    let (h, rest) = input.split_at_checked(4).ok_or("truncated header")?;
    if h[0] != 1 {
        return Err("unsupported version");
    }
    if h[1] & !0x0F != 0 {
        return Err("invalid flags");
    }
    let len = usize::from(u16::from_be_bytes([h[2], h[3]]));
    if len > 1024 {
        return Err("payload too large");
    }
    let (payload, tail) = rest.split_at_checked(len).ok_or("truncated payload")?;
    Ok((Frame { version: h[0], flags: h[1], payload }, tail))
}

let raw = [0x01, 0x04, 0x00, 0x03, b'o', b'k', b'!', 0xFF];
let (frame, rem) = parse_frame(&raw).unwrap();
assert_eq!((frame.version, frame.flags, frame.payload, rem), (1, 4, &b"ok!"[..], &[0xFF][..]));
println!("frame={frame:?}, remaining={rem:X?}");
// frame=Frame { version: 1, flags: 4, payload: [111, 107, 33] }, remaining=[FF]
```

### خطأ قريب (Near-Miss)

عند كتابة محلّل صفري النسخ، قد يحاول المبرمج إنشاء مصفوفة مؤقتة داخل الدالة وإرجاع شريحة مستعارة منها، فيتدخّل مدقّق الاستعارة فورًا:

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

**لماذا يفشل؟** التحليل الصفري النسخ يشترط أن يعيش المخزن المالك (`scratch`) أطول من `HandshakeSlice<'a>` المشتق منه؛ وبما أن المصفوفة المحلية تُزال عند عودة الدالة، يجب أن يملك المستدعي المخزن ويمرّر `&'a [u8]` إلى المحلّل.

---

## 4. أنماط التأطير الثنائي (`Length-Prefixed` مقابل `TLV` مقابل الفواصل)

قبل اختيار شكل الحزمة على السلك، قارن بين أنماط التأطير الثلاثة الأكثر شيوعًا في الشبكات:
- **مسبوق بالطول (`Length-Prefixed`):** يضع الطول في بداية الإطار (`[ver][flags][len][payload]`) لمعرفة النهاية بـ $O(1)$.
- **النوع-الطول-القيمة (`TLV` — `Type-Length-Value`):** يرمّز كل حقل كسجل `[tag][len][value]` ليسهل تخطّي الحقول الجديدة مستقبلًا.
- **الفواصل النصية (`Delimiter`):** يفصل الرسائل بعلامة مثل `\r\n\r\n`، ما يضطر المحلّل لمسح كل بايت ويفتح باب **تهريب الطلبات (`Request Smuggling`)** إذا ظهرت العلامة داخل الحمولة.

| النمط | الشكل على السلك | سرعة التحليل | القابلية للتوسّع | خطر التهريب/الغموض | متى تختاره؟ |
| --- | --- | --- | --- | --- | --- |
| **مسبوق بالطول** | `[ver][flags][len][payload]` | **الأعلى ($O(1)$)** | متوسطة (`version`/`flags`) | منخفض جدًا مع `MAX_PAYLOAD` | بروتوكولات RPC، أنفاق مشفّرة |
| **النوع-الطول-القيمة (`TLV`)** | `[tag][len][value]...` | عالية (قفز بـ `len`) | **ممتازة** (تخطّي المجهول) | منخفض إن مُنع التكرار | ترويسات متغيّرة، TLS، ASN.1/DER |
| **فواصل نصية** | `...\r\n\r\n` | بطيئة ($O(n)$ مسح) | عالية لكن غامضة | **مرتفع** (`Request Smuggling`) | تجنّبه في البروتوكولات الثنائية |

*(تجد تفاصيل الترميز متغيّر الطول القياسي `QUIC Varint` و `LEB128` وحالات `TLV` العدوانية في الملحق نهاية الدرس).*

---

## 5. المحاذاة (`Alignment`) والتحليل الصفري النسخ عبر `zerocopy`

على السلك، بايتات الحزمة متلاصقة بمحاذاة `1` (`alignment = 1`) بلا حشو (`Padding`). في المقابل، هياكل Rust العادية (`struct`) قد تحوي حشوًا داخليًا وتُعيد ترتيب حقولها وتطلب محاذاةً أكبر (4 أو 8 بايتات).

لذلك فإن تحويل `&[u8]` مباشرةً إلى `&MyStruct` عبر `unsafe` و `transmute` يسبّب **سلوكًا غير معرّف (`UB`) فوريًا** لأربعة أسباب: خرق المحاذاة (`Unaligned Reference`)، وأنماط بتّات غير صالحة (`bool = 2` أو `enum` فاسد)، والحشو وتخطيط `repr(Rust)`، واختلاف `Endianness`.

في الإنتاج، إما أن تستخدم `Cursor<'a>` الآمن أعلاه، أو حزمة **`zerocopy`** حيث تثبت السمات **`#[derive(FromBytes, KnownLayout, Immutable, Unaligned)]`** مع **`#[repr(C)]`** وقت الترجمة خلوّ الترويسة من الحشو الخطير والبتّات المحرّمة ومشاكل المحاذاة (`align = 1`):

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

---

## 6. تأطير تدفّق `TCP` عبر `std::net` (`Blocking Framing`)

> **تشبيه وحدوده:** تخيّل اتصال `TCP` كـ **أنبوب ماء مستمر (`Byte Stream`)** لا كصندوق بريد برسائل منفصلة. استدعاء `write_all` واحد قد يصل عبر 5 استدعاءات `read`، وقد تندمج 3 رسائل في `read` واحدة (**`Coalescing`**). **أين ينكسر التشبيه؟** أنبوب الماء بلا تحكّم بالتدفق؛ أما `TCP` فيوفّر نافذة استقبال (`Receive Window`) تضغط عكسيًا (`Backpressure`) على المرسل إذا توقفت عن القراءة.

لقراءة إطار قياس عن بُعد (`[magic: 2B "TM"][opcode: u8][seq: u16 BE][len: u16 BE][body]`) بأمان فوق `TcpStream`، نلتزم بثلاث قواعد: فحص `MAGIC` وسقف `MAX_BODY` **قبل** أي تخصيص ذاكرة لمنع **هجوم حجب الخدمة باستنزاف الذاكرة (`OOM DoS` — Out-Of-Memory Denial of Service)**، وإعادة استخدام المخزن مع إفراغه فور فشل القراءة، وضبط مهلة قراءة صريحة:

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

في شبكات `TCP`، يفترض كثيرون أن استدعاءً واحدًا لـ `stream.read` يُعيد الإطار كاملًا؛ المثال التالي يكشف كيف تُجزّئ `TCP` البيانات وتُعلّق الخادم عند غياب المهلة:

```rust
// ❌ [runtime] قراءة واحدة بـ stream.read تنكسر عند تجزئة TCP، وغياب المهلة يعلّق الخادم
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::{sync::mpsc, thread};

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

- **تطبيق عملي قابل للتشغيل:** جرّب `parse_frame` و `parse_tlv` و `decode_quic_varint` و `read_bounded_frame_with_deadline` في [`src/framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs) ضمن [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `parse_bounded_frame` بصفر تبعيات في [`ex-09-constant-time/src/framing.rs`](../exercises/ex-09-constant-time/src/framing.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

---

## 7. التأطير الصفري النسخ في الإنتاج عبر `bytes::BytesMut`

في الخوادم غير الحاجزة عالية الإنتاجية (`Tokio` / `hyper` / `tonic`)، يتجنّب المهندسون `Vec::drain(..n)` لأنه يُزيح البايتات المتبقية بـ `memmove` بتكلفة **$O(n)$** عند كل إطار. بدلًا من ذلك تستخدم حزمة **`bytes`** نوع **`BytesMut`**:
- **`buf.advance(4)`:** يحرّك مؤشّر البداية داخليًا بتكلفة **$O(1)$** دون نسخ ذاكرة.
- **`buf.split_to(len).freeze()`:** يقتطع شريحة مملوكة (`Bytes`) بتكلفة **$O(1)$** تشترك بالعدّ المرجعي الذرّي بلا نسخ.
- **الإغلاق الآمن (`Fail-Closed`):** عند أي خطأ ترويسة، لا يكفي `buf.clear()`؛ يجب **إغلاق اتصال `TCP` فورًا** لأن حدود السلك فُقدت.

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
        return Err("unsupported version");
    }
    if buf[1] & !0x0F != 0 {
        buf.clear();
        return Err("invalid reserved flags");
    }
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if len > max_payload {
        buf.clear();
        return Err("payload too large");
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    buf.advance(4);                      // O(1): تخطّي الترويسة بلا memmove
    Ok(Some(buf.split_to(len).freeze())) // O(1): استخراج شريحة مملوكة بلا نسخ
}
```

---

## 8. مكدّس الشبكة وجسر النقل الآمن (`TLS 1.3` / `QUIC` / `Noise`)

كل بايت يصل لمحلّلك يمر عبر طبقات متتالية؛ فهم حدود كل طبقة يمنعك من إعادة اختراع التشفير:

| الطبقة | المسؤولية | أثرها المباشر على كود Rust |
| --- | --- | --- |
| **IP (الطبقة 3)** | توجيه الحزم (`IPv4`/`IPv6`) ضمن حد الحزمة `MTU` | تجاوز الحد يسبّب تجزئة (`Fragmentation`) ترفع الفقدان والتأخير |
| **المنافذ (`Ports`)** | توجيه الحركة للعملية (`443` HTTPS، `53` DNS) | اربط `127.0.0.1:0` في الاختبارات لمنع تعارض المنافذ |
| **TCP مقابل UDP (الطبقة 4)** | **TCP**: تدفّق بايتات موثوق؛ **UDP**: حزم مستقلة سريعة | على TCP يلزم تأطير + مهل؛ وعلى UDP افحص الحجم وتحمّل الفقدان |
| **TLS 1.3 / QUIC / Noise** | تشفير ومصادقة النقل (`rustls` / `quinn` / `snow`) | يحمي النقل قبل وصول البايتات لمحلّل البروتوكول |
| **الإطار الثنائي (`Frame`)** | ترويسة طول ثابت + حمولة `Big-Endian` وسقف `MAX_PAYLOAD` | استخدم `from_be_bytes` و `split_at_checked` دائمًا |

**حدود الملكية والترابط المنهجي:** لا تبنِ تشفير نقل مخصصًا فوق المقابس؛ ضع محلّل الإطارات فوق طبقة نقل قياسية:
- **`TLS 1.3` (`rustls` — RFC 8446):** يحمي تدفّقات **TCP** بمصافحة `1-RTT` وسرية أمامية إلزامية (`PFS`) ومصادقة شهادات `X.509`/`mTLS`.
- **`QUIC` (`quinn` — RFC 9000):** يدمج `TLS 1.3` فوق **UDP** بتدفّقات مستقلة بلا حجب رأس الطابور (`HoL`) ومعرّف اتصال (`CID`)، مع قصر `0-RTT` على العمليات متكافئة التكرار فقط.
- **`Noise` (`snow`):** مصافحات خفيفة بمفاتيح ثابتة مثبّتة (`Pinned Keys`) بلا `X.509`/`CA`، وتحتاج فوق `TCP` لتأطير طول `u16` `Big-Endian`.
- للتشريح التفصيلي وجدول المقارنة ومخاطر `0-RTT` و**هجمات انتحال الهوية بالمفتاح المخترَق (`KCI` — Key Compromise Impersonation)** راجع [الدرس 11.3: النقل الآمن وإدارة المفاتيح العتادية](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).

---

## 9. هندسة `MTU` و `MSS` وتجنّب التجزئة (`Fragmentation`)

بمجرد وضع محلّلك فوق النقل الآمن، يجب أن تحترم ميزانية حجم الحزمة على الشبكة:
- **الحساب الدقيق:** **`MTU`** (*Maximum Transmission Unit* — أقصى وحدة نقل) على Ethernet القياسية تبلغ `1500` بايت. بطرح ترويسة `IPv4` (`20` بايت) وترويسة `TCP` (`20` بايت) نحصل على أقصى حمولة **`MSS = 1460` بايت** (*Maximum Segment Size*، وعلى `IPv6` حيث الترويسة `40` بايت يصبح `MSS = 1440` بايت). يقتطع `PPPoE` `8` بايت (`MTU = 1492`)، وتقتطع أنفاق التغليف (`WireGuard`/`VXLAN`) `40–80` بايت إضافية.
- **لماذا نكره تجزئة `IP`؟** إذا جُزّئت حزمة `UDP` أكبر من `Path MTU` إلى شظيتين، فإن فقدان شظية واحدة يُسقط الحزمة كلها، كما تفتح التجزئة ثغرات استنزاف مخازن إعادة التجميع (`IP Fragment Reassembly DoS`).
- **قاعدة `QUIC`/`UDP`:** يفرض معيار `QUIC` حدًا أدنى للحزمة الابتدائية **`1200` بايت** مع تفعيل بتّ عدم التجزئة (`DF`) ثم استكشاف الحجم الأكبر تدريجيًا عبر **آلية اكتشاف أقصى وحدة نقل للمسار على طبقة الحزم (`DPLPMTUD` — Datagram Packetization Layer Path MTU Discovery)** لتفادي ثقوب `ICMP Fragmentation Needed` السوداء.

---

## مقارنة طرق التحليل والتعامل مع البايتات

| الأسلوب | التخصيص (Heap) | خطر `panic!` أو التعليق | متى تستخدمه؟ |
| --- | --- | --- | --- |
| **`Cursor<'a>` + `split_at_checked` + `from_be_bytes`** | **صفر** | **معدوم** | محلّلات البروتوكولات الثنائية عالية الموثوقية بلا تبعيات |
| **`read_exact` / `FrameDecoder` + `MAX_PAYLOAD` + مهل** | مخزن واحد محدود | **معدوم** | قراءة الإطارات من `TcpStream` أو تدفّقات غير حاجزة |
| الفهرسة المباشرة `&input[..len]` أو `stream.read` بلا مهلة | صفر | **مرتفع** (`panic!`/تعليق) | تجنّبه تمامًا على مدخلات ومقابس غير موثوقة! |
| `zerocopy` (`FromBytes`) / `serde` (`#[serde(borrow)]`) / `nom` | صفر أو منخفض | منخفض مع حدود قصوى | ترويسات معقدة أو بروتوكولات قياسية (`TLS`/`ASN.1`) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `from_be_bytes` بدل `from_ne_bytes`؟** بروتوكولات الشبكة تعتمد `Big-Endian`؛ استخدام `from_ne_bytes` يكسر التوافق فورًا بين معالجات `Little-Endian` (`x86_64`/`ARM64`) و `Big-Endian`.
- **متى يتوقف التحليل الصفري النسخ؟** عندما تكون الحمولة **مضغوطة** (`zstd`/`gzip`) أو **مشفّرة** (ما لم تُفكّ موضعيًا `in-place` داخل `&mut [u8]`)، أو عند الحاجة للاحتفاظ بالبيانات بعد إعادة استخدام المخزن.
- **قاعدة التحليل الأمني (`Bounds + Caps + Deadlines`):** لا تُخصّص أبدًا `Vec::with_capacity(len_from_network)` قبل التحقق من `version` و `len <= MAX_PAYLOAD`، ولا تقبل اتصالًا بلا مهلة إجمالية وسقف للاتصالات.

## خطأ شائع

> **الخطأ:** استخدام `unsafe` لتحويل `&[u8]` مباشرةً إلى `&MyStruct` عبر `std::mem::transmute` أو `*(ptr as *const MyStruct)` بحجة تسريع التحليل.
> **التصحيح:** شريحة الشبكة قد تكون غير محاذاة لمحاذاة `MyStruct` وقد تحوي أنماط بتّات غير صالحة (`bool = 2` أو `enum` فاسد) وحشوًا غير مهيّأ، مما يسبّب **`UB` فوريًا**؛ استخدم `Cursor<'a>` مع `from_be_bytes` أو حزمة مدقّقة بالترجمة مثل **`zerocopy`** (`FromBytes` + `Unaligned`).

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
use std::{thread, time::Duration};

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

assert_eq!(parse_tlv(&[0x0A, 2, 0x11, 0x22, 0xFF]), Some((0x0A, &[0x11, 0x22][..], &[0xFF][..])));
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

- **أولوية الترويسة (`Header-First Priority`):** في محلّلات الإنتاج (مثل `framing.rs`)، افصل الترويسة الكاملة (`4` بايتات) أولًا قبل فحص `version` حتى تُعيد أي قراءة جزئية أقصر من `4` بايتات `Truncated` بحتمية موحّدة بدل تسريب خطأ إصدار من حزمة مبتورة.
- **`QUIC Varint` (`RFC 9000 §16`) و `LEB128`:** قبول الترميزات غير الدنيا (**`Overlong Encodings`**) يخلق تمثيلات بايتية متعددة للرقم نفسه، ما يكسر التواقيع وجدران الحماية. في `QUIC Varint` يحدّد البتّان الأعلى (`first >> 6`) العرض (`1`/`2`/`4`/`8` بايتات `Big-Endian`)؛ وفي `LEB128` (`Little-Endian`) احذر بايتات الاستمرار اللانهائية والبتّات الفائضة والأصفار الزائدة، ولا تخلطهما في بروتوكول واحد.
- **حالات `TLV` العدوانية:** امنع الوسوم الأحادية المكرّرة بـ `seen_mask`، وافرض سقف تداخل **`MAX_DEPTH`** (مثل `8`) ضد فيضان المكدس، وارفض أي وسم حرج مجهول (`Critical Bit`) فورًا.

```rust
// محلّل QUIC Varint صفري النسخ (RFC 9000 §16) بملف تحصين قياسي صارم يرفض الترميزات غير الدنيا
fn decode_quic_varint(input: &[u8]) -> Option<(u64, &[u8])> {
    let &first = input.first()?;
    let width = 1usize << (first >> 6); // 1, 2, 4, أو 8 بايتات
    let (raw, rest) = input.split_at_checked(width)?;
    let mut val = u64::from(raw[0] & 0x3F);
    for &b in &raw[1..] { val = (val << 8) | u64::from(b); }
    let min_val = match width { 1 => 0, 2 => 0x40, 4 => 0x4000, _ => 0x4000_0000 };
    if val < min_val {
        return None; // رفض الترميز غير الأدنى (Overlong)
    }
    Some((val, rest))
}

assert_eq!(decode_quic_varint(&[0x25, 0xFF]), Some((37, &[0xFF][..])));
assert_eq!(decode_quic_varint(&[0x7B, 0xBD]), Some((15_293, &[][..])));
assert_eq!(decode_quic_varint(&[0x40, 0x00]), None); // 0 مرمَّز ببايتين -> مرفوض
println!("canonical QUIC varint ok");
// canonical QUIC varint ok
```

### 2. آلة الحالة التراكمية المسمّمة (`State::Poisoned`)، الضغط (`compact`)، وصدّ `EmptyFrameFlood`

في الخوادم غير الحاجزة، نُدير مخزنًا متصلًا ثابت السقف (`MAX_BUF`) بمؤشّر قراءة `read_pos` وضغط صريح عبر `copy_within` (داخل `push` متى بلغ `read_pos >= MAX_BUF / 2` أو تجاوزت الإضافة السقف)، مع قاعدتين حرجتين ضد تهريب الإطارات كما في `FrameDecoder` بملف `framing.rs`:
- **الحالة الطرفية المسمّمة (`State::Poisoned`):** بعد أي خطأ قاتل (`UnsupportedVersion`، `InvalidFlags`، `PayloadTooLarge`، أو `EmptyFrameFlood`)، أفرغ المخزن وانتقل نهائيًا إلى حالة التسمّم لترفض كل الاستدعاءات اللاحقة بـ `Poisoned`.
- **الإغلاق الآمن عند `EOF` (`finish()`) وصدّ `EmptyFrameFlood`:** لا ينجح `finish()` إلا عند الخمول التام؛ ويُسمَّم الاتصال فور تجاوز `8` إطارات فارغة متتالية (`DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES`).

يجمع `FrameExtractor` أدناه فحص الترويسة الكامل (`version`، `flags`، `MAX_PAYLOAD`) مع التسميم الفوري وصدّ `EmptyFrameFlood` والإغلاق الآمن عند `EOF`:

```rust
const MAX_PAYLOAD: usize = 1024;
#[derive(Debug, PartialEq)]
enum DecodeErr { BadVersion(u8), BadFlags(u8), TooLarge(usize), EmptyFlood, Truncated, Poisoned }
#[derive(Default)]
struct FrameExtractor { buf: Vec<u8>, pos: usize, empty_run: usize, poisoned: bool }
impl FrameExtractor {
    fn poison(&mut self, err: DecodeErr) -> DecodeErr {
        self.buf.clear();
        self.pos = 0;
        self.poisoned = true;
        err
    }
    fn finish(&mut self) -> Result<(), DecodeErr> {
        match (self.poisoned, self.pos == self.buf.len()) {
            (true, _) => Err(DecodeErr::Poisoned),
            (false, true) => Ok(()),
            (false, false) => Err(self.poison(DecodeErr::Truncated)),
        }
    }
    fn next_frame(&mut self) -> Result<Option<(u8, u8, &[u8])>, DecodeErr> {
        if self.poisoned {
            return Err(DecodeErr::Poisoned);
        }
        let Some((h, body)) = self.buf[self.pos..].split_at_checked(4) else { return Ok(None); };
        let len = usize::from(u16::from_be_bytes([h[2], h[3]]));
        match (h[0], h[1] & !0x0F, len) {
            (v, _, _) if v != 1 => return Err(self.poison(DecodeErr::BadVersion(v))),
            (_, f, _) if f != 0 => return Err(self.poison(DecodeErr::BadFlags(h[1]))),
            (_, _, l) if l > MAX_PAYLOAD => return Err(self.poison(DecodeErr::TooLarge(l))),
            _ if body.len() < len => return Ok(None),
            _ => {}
        }
        self.empty_run = if len == 0 { self.empty_run + 1 } else { 0 };
        if self.empty_run > 8 {
            return Err(self.poison(DecodeErr::EmptyFlood));
        }
        let (s, e) = (self.pos + 4, self.pos + 4 + len);
        self.pos = e;
        Ok(Some((h[0], h[1], &self.buf[s..e])))
    }
}
let mut d = FrameExtractor { buf: vec![1, 1, 0, 2, b'h', b'i'], ..Default::default() };
assert_eq!(d.next_frame(), Ok(Some((1, 1, &b"hi"[..]))));
assert_eq!(d.finish(), Ok(()));
```

### 3. نموذج التهديد العدواني وصدّ `Slowloris` بمهلة إجمالية (`Instant::now()`)

| الهجوم | الآلية العدوانية | الدفاع الهندسي الإلزامي |
| --- | --- | --- |
| **تضخيم الذاكرة (`OOM DoS`)** | ترويسة تدّعي `len = 4 GiB` قبل تخصيص `Vec` | افحص `version` و `len <= MAX_PAYLOAD` قبل أي تخصيص؛ أعد استخدام المخزن |
| **التباطؤ (`Slowloris`)** | إرسال بايت واحد قبل انتهاء مهلة كل `read` | افرض **مهلة إجمالية للإطار (`Total Frame Deadline`)** عبر `Instant::now()` |
| **تهريب الإطارات (`Smuggling`)** | تعدد حقول الطول أو إعادة ضبط المحلّل بعد خطأ | حقل طول وحيد، رفض الأعلام المحجوزة، وتسميم الحالة (`Poisoned`) |
| **إغراق الإطارات الفارغة** | ضخّ آلاف إطارات `len == 0` دون تجاوز `MAX_PAYLOAD` | سقف `DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES` + تقييد معدل الإطارات |

لحساب المهلة الإجمالية ضد `Slowloris`، نحسب `deadline = Instant::now() + total_budget` مرة واحدة قبل بدء الإطار، ونقلّص مهلة المقبس قبل كل `read` إلى الزمن المتبقي فقط، ونفحص `Instant::now() > deadline` بعد القراءة فقط إذا بقيت بايتات غير مقروءة (`!dst.is_empty()`):

```rust
use std::io::{self, ErrorKind, Read};
use std::net::TcpStream;
use std::time::{Duration, Instant};

fn read_exact_with_deadline(
    stream: &mut TcpStream, mut dst: &mut [u8], deadline: Instant,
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
