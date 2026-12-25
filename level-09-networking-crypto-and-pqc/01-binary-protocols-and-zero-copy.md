# 9.1 البروتوكولات الثنائية والتحليل الصفري النسخ (`Zero-Copy Parsing`)

بناء محلّل بروتوكولات شبكية بمستوى إنتاجي في Rust يرتكز على أربع ركائز لا تنفصل: **استعارة الشرائح `&'a [u8]` مباشرةً من مخزن الاستقبال** دون تخصيص `Vec`/`String` لكل حقل، و **فك ترميز صريح لترتيب الشبكة (`Big-Endian`)** عبر `split_at_checked` و`from_be_bytes` بلا `panic!` أو `unsafe`.

وتتكامل معهما **آلة حالة صارمة لتأطير تدفّق TCP** تقاوم التجزئة العشوائية، و **سقوف ومهل دفاعية (`MAX_PAYLOAD`, `MAX_CONNS`, timeouts)** تُفشل هجمات استنزاف الذاكرة والتباطؤ قبل أن تستهلك بايتًا واحدًا.

**خريطة الدرس:** نبدأ بهندسة تنسيق السلك وترتيب الشبكة (`Big-Endian`) من المبادئ الأولى، ثم نبني أدوات التحليل الصفري النسخ تدريجيًا (`Cursor<'a>`، `split_at_checked`، وقناع البتّات المحجوزة) قبل دمجها في مثال عملي كامل، ثم نغطّي أنماط التأطير (`TLV`/`Varint`) ومحاذاة `zerocopy` وتجزئة TCP ونموذج التهديد العدواني ودفاعات DoS ومكدّس الشبكة.

## هندسة تنسيق السلك (`Wire-Format Engineering`)

تنسيق السلك هو العقد الثنائي الصارم بين المرسل والمستقبل عبر شبكات ومعالجات مختلفة المعمارية. أي غموض في ترتيب البايتات أو حدود الحقول أو محاذاة الذاكرة يتحول مباشرةً إلى أخطاء توافق أو ثغرات أمنية.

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

> **أولوية الفحص الإنتاجية (`Header-First Priority`):** في محلّلات الإنتاج (مثل `framing.rs` في المختبر والمثال المرجعي)، افصل الترويسة الكاملة (`4` بايتات) أولًا قبل فحص `version` حتى تُعيد أي قراءة جزئية أقصر من `4` بايتات الخطأ `Truncated` بحتمية موحّدة بدل تسريب خطأ إصدار من حزمة مبتورة.

### 1. ترتيب الشبكة (`Big-Endian` / Network Byte Order)

معالجات `x86_64` و`ARM64` تعمل افتراضيًا بـ **Little-Endian** (البايت الأقل قيمة أولًا)، بينما تعتمد معايير الإنترنت (IP, TCP, UDP, TLS, DNS) **Big-Endian** (البايت الأعلى قيمة أولًا). لا تعتمد أبدًا على الترتيب المحلي (`from_ne_bytes`) عند قراءة حزم شبكة.

```rust
// ✅ قراءة طول ترويسة الشبكة بترتيب Big-Endian الصريح (ثابت على كل المعالجات)
let wire_len = [0x01u8, 0x00u8]; // 256 في Big-Endian
assert_eq!(u16::from_be_bytes(wire_len), 256);
```

بالمقابل، يكشف المثال القريب التالي كيف تعكس `from_ne_bytes` القيمة صمتًا على معالجات `Little-Endian`:

```rust
// ❌ [runtime] استخدام from_ne_bytes (Native Endian) يقرأ الطول خطأً على معالجات Little-Endian (x86/ARM)
let wire_len = [0x01u8, 0x00u8]; // 256 على السلك (Big-Endian)
let wrong = u16::from_ne_bytes(wire_len); // يقرأ 1 بدل 256 على x86_64/ARM64!
assert_eq!(wrong, 256, "from_ne_bytes قرأ {wrong} بدل 256 بسبب اختلاف Endianness!");
```

## بناء التحليل الصفري النسخ من المبادئ الأولى

قبل كتابة محلّل الإطار الكامل، نفكّك الفكرتين الأساسيتين اللتين تجعلانه صفري النسخ وخاليًا من `panic!`:

### 1. مؤشّر القراءة `Cursor<'a>` وفصل عمر المخزن عن `&mut self`

في `struct Cursor<'a> { buf: &'a [u8] }`، المعامل `'a` قيد ترجمة يثبت أن المؤشّر وأي شريحة يقتطعها لا يمكن أن تعيش أطول من مخزن البايتات الأصلي.

النقطة الحاسمة هي توقيع `fn take_bytes(&mut self, n: usize) -> Option<&'a [u8]>`: يوجد هنا **عمران منفصلان** — عمر قصير خفيّ للاستعارة `&'_ mut self` ينتهي بنهاية الدالة، وعمر أطول `'a` للشريحة المرجَعة. كما أن `split_at_checked(n)` تُعيد `Option` بدل `panic!` عند قصر الحزمة:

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
```

### 2. فحص الأعلام المحجوزة (`Bitmask`) وتوسيع الطول بأمان

تترك البروتوكولات بتّات محجوزة (`Reserved Bits`) للتوسّع المستقبلي، ويجب رفض أي حزمة ترفع بتًّا غير مسموح به. الشرط `flags & !ALLOWED_FLAGS_MASK != 0` يعكس قناع الأعلام المسموحة (`!0x0F == 0xF0`) ليكشف أي بتّ محجوز غير صفري في عملية بتّية واحدة، بينما يحوّل `usize::from(len)` الطول `u16` إلى `usize` بلا فقدان:

```rust
const ALLOWED_FLAGS_MASK: u8 = 0x0F;

fn check_flags(flags: u8) -> bool {
    (flags & !ALLOWED_FLAGS_MASK) == 0
}

assert!(check_flags(0x05));   // بتّات ضمن النطاق المسموح 0x0F
assert!(!check_flags(0x80));  // بتّ محجوز مرفوع -> مرفوض
```

الآن اكتملت اللبنات الثلاث للتحليل الصفري النسخ: قراءة `Big-Endian` بـ `from_be_bytes`، وتقسيم الشريحة بـ `Cursor<'a>` دون `panic!`، ورفض البتّات المحجوزة بقناع بتّي صريح.

بقي علينا دمجها مع سقف الحجم `MAX_PAYLOAD` لحماية الذاكرة قبل اقتطاع الحمولة، وإرجاع البايتات المتبقية (`remaining`) للمتصل حتى يواصل تأطير الإطار التالي على التدفق نفسه.

## مثال عملي: تحليل الإطار بأولوية الترويسة (`Header-First`)

نجمع الآن اللبنات الثلاث في خطوتين صغيرتين متطابقتين مع [`src/framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs): أولًا فصل الترويسة الكاملة (`4` بايتات) والتحقق من حقولها قبل لمس الحمولة، ثم اقتطاع الحمولة وإرجاع البايتات المتبقية (`remaining`) بصفر تخصيص على الكومة.

### 1. التحقق من الترويسة الثابتة (`FrameHeader::parse`)

اقتطاع البايتات الأربعة دفعةً واحدة (`[u8; 4]`) قبل فحص `version` يضمن أن أي حزمة مبتورة من بايت واحد إلى ثلاثة بايتات (حتى لو حمل بايتها الأول رقم إصدار خاطئًا مثل `0x09`) تُعيد `ParseError::Truncated` بحتمية موحّدة:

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

assert_eq!(FrameHeader::parse([1, 0x04, 0x00, 0x03]), Ok(FrameHeader { version: 1, flags: 4, payload_len: 3 }));
assert_eq!(FrameHeader::parse([1, 0x80, 0x00, 0x00]), Err(ParseError::InvalidFlags(0x80)));
```

### 2. دمج فصل الترويسة والحمولة في `parse_frame`

في `parse_frame` نستدعي `input.split_at_checked(HEADER_LEN)` أولًا (فحص الترويسة قبل `version`)، ثم نتحقق من `flags` و`MAX_PAYLOAD`، وأخيرًا نقتطع الحمولة `payload: &'a [u8]` بـ `split_at_checked(usize::from(len))` ونُعيد الباقي `tail`:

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
    let [version, flags, len_hi, len_lo]: [u8; HEADER_LEN] = hdr_bytes.try_into().map_err(|_| ParseError::Truncated)?;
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
assert_eq!(parse_frame(&[0x09]), Err(ParseError::Truncated)); // 1 بايت مبتور -> Truncated قبل فحص version
assert_eq!(parse_frame(&[0x01, 0x00]), Err(ParseError::Truncated));
assert_eq!(parse_frame(&[0x01, 0x80, 0x00, 0x00]), Err(ParseError::InvalidFlags(0x80)));
println!("frame={frame:?}, remaining={remaining:X?}");
// frame=Frame { version: 1, flags: 4, payload: [111, 107, 33] }, remaining=[FF]
```

### خطأ قريب (Near-Miss)

عند كتابة محلّل صفري النسخ (`Zero-Copy`)، قد يحاول المبرمج تخصيص مصفوفة مؤقتة داخل الدالة وإرجاع شريحة مستعارة منها، فيتدخّل مدقّق الاستعارة فورًا:

```rust
// ❌ محاولة إرجاع شريحة من مصفوفة مكدس محلية [u8; 16] داخل محلّل مصافحة يُحرَّر إطاره بنهاية الدالة
struct HandshakeSlice<'a> {
    nonce: &'a [u8],
}

fn parse_handshake_nonce<'a>() -> HandshakeSlice<'a> {
    let scratch = [0xA5u8; 16];
    HandshakeSlice { nonce: &scratch[4..12] } // خطأ ترجمة E0515: cannot return value referencing local variable `scratch`
}

let _ = parse_handshake_nonce();
```

**لماذا يفشل؟** التحليل الصفري النسخ يشترط أن يعيش المخزن المالك للبايتات (`scratch`) أطول من `HandshakeSlice<'a>` المشتق منه؛ وبما أن المصفوفة `[u8; 16]` تعيش على إطار مكدس الدالة وتُزال فور العودة، يجب أن يملك المستدعي المخزن ويمرّر `&'a [u8]` إلى المحلّل.

## أنماط التأطير المتقدّمة والمحاذاة (`TLV`، `Varint`، و `zerocopy`)

### 1. مقارنة أنماط التأطير: `Length-Prefixed` مقابل `TLV` مقابل الفواصل (`Delimiter`)

| النمط | الشكل على السلك | سرعة التحليل | القابلية للتوسّع (`Forward Compat`) | خطر التهريب/الغموض | متى تختاره؟ |
| --- | --- | --- | --- | --- | --- |
| **مسبوق بالطول (`Length-Prefixed`)** | `[ver][flags][len][payload]` | **الأعلى ($O(1)$ لتحديد النهاية)** | متوسطة (عبر `version`/`flags`) | منخفض جدًا مع سقف `MAX_PAYLOAD` | بروتوكولات RPC، أنفاق مشفّرة، رسائل ثنائية عالية الأداء |
| **النوع-الطول-القيمة (`TLV`)** | `[tag][len][value]...` | عالية (قفز فوق الـ `tag` المجهول بـ `len`) | **ممتازة** (تجاهل الحقول الجديدة بأمان) | منخفض إن مُنع التكرار غير المصرّح به | ترويسات متغيّرة، امتدادات TLS، شهادات ASN.1/DER |
| **فواصل نصية (`Delimiter`)** | `...\r\n\r\n` | بطيئة ($O(n)$ مسح لكل بايت) | عالية لكنها معرّضة للغموض | **مرتفع** (تعارض الفاصل مع الحمولة / `Request Smuggling`) | تجنّبه في البروتوكولات الثنائية الجديدة |

### 2. الترميز متغيّر الطول (`QUIC Varint` و `LEB128`) وحالات `TLV` العدوانية

عند ترميز أطوال أو معرّفات بأعداد صحيحة متغيّرة الطول، **قبول الترميزات غير الدنيا (`Non-Canonical / Overlong Encodings`) ثغرة أمنية** لأنها تسمح بتمثيلات بايتية متعددة لنفس الرقم (مما يكسر توقيعات الشبكة، وذاكرة التخزين المؤقت، وقواعد جدران الحماية):

- **`QUIC Varint` (RFC 9000 §16):**
  - يحدّد البتّان الأعلى في البايت الأول (`first >> 6`) العرض الكلي (`00` → 1 بايت حتى `63`، `01` → 2 بايت حتى `16,383`، `10` → 4 بايتات حتى `2^30 - 1`، `11` → 8 بايتات حتى `2^62 - 1`) بترتيب **Big-Endian**.
  - مع أن RFC 9000 §16 يسمح على السلك بترميزات غير دنيا (ما لم يمنعها حقل محدد)، يعتمد **ملف التحصين القياسي الصارم (`Strict Canonical Profile`)** رفض أي قيمة تقع دون الحد الأدنى لعرضها (مثل `[0x40, 0x00]` الذي يرمّز `0` في بايتين بدل بايت واحد `[0x00]`) لمنع غموض التمثيل.
- **`LEB128` (المستخدَم في DWARF/Protobuf):** يأخذ 7 بتّات بيانات لكل بايت ويجعل البتّ الثامن (`0x80`) علم استمرار (`Continuation Bit`) بترتيب **Little-Endian**. **ثلاثة فخاخ عدوانية:** (1) بايتات استمرار لا نهائية (يجب فرض حد أقصى `10` بايتات لـ `u64` و`5` لـ `u32`)، (2) بتّات فائضة غير صفرية في البايت الأخير، (3) أصفار زائدة غير قياسية (مثل `[0x80, 0x00]` لتمثيل `0`).
- **تحذير هندسي (لا تخلط `Big-Endian` مع `Little-Endian` على نفس السلك):** تجنّب خلط حقول **`QUIC Varint` (`Big-Endian`)** مع حقول **`LEB128`/Protobuf (`Little-Endian`)** داخل تنسيق سلكي ثنائي واحد؛ هذا الخلط يولّد أخطاء عكس بايتات صامتة وتباينًا بين المحلّلات (`Parser Differentials`) وصعوبة بالغة في التشخيص عبر المنصات. اعتمد ترتيب بايتات قياسيًا واحدًا لكل بروتوكول ووثّقه صراحةً في مواصفة السلك.
- **حالات `TLV` العدوانية (`Adversarial TLV Edge Cases`):**
  1. **الوسوم المكرّرة (`Duplicate Tags`):** إذا قبل المحلّل تكرار نفس الـ `tag`، فقد يأخذ الوكيل الأول القيمة الأولى بينما يأخذ الخادم الخلفي القيمة الأخيرة (**Parser Differential**). افرض رفض التكرار للوسوم الأحادية عبر قناع بتّي (`seen_mask`).
  2. **التداخل العميق (`Nested TLV Depth Bomb`):** السماح بتداخل `TLV` داخل `TLV` بلا سقف يسبّب فيضان مكدّس الاستدعاءات (`Stack Overflow`). افرض حدًا صريحًا `MAX_DEPTH` (مثل `8` مستويات) أو استخدم مكدّسًا تكراريًا محدودًا.
  3. **الوسوم المجهولة الحرجة مقابل الاختيارية (`Critical vs Non-Critical Tags`):** اتبع قاعدة X.509/QUIC: افحص بتّ الحرجية في الـ `tag`؛ أي وسم مجهول **حرج** يجب أن يُفشل التحليل فورًا لمنع تجاوز القيود الأمنية، بينما يُتخطّى الوسم غير الحرج بـ `split_at_checked(len)`.

```rust
// محلّل QUIC Varint صفري النسخ (صيغة RFC 9000 §16) بملف تحصين قياسي صارم يرفض الترميزات غير الدنيا
// (ملحوظة: RFC 9000 §16 يسمح بالترميز غير الأدنى على السلك؛ رفضه هنا خيار تحصين قياسي صارم ضد غموض التمثيل)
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
assert_eq!(decode_quic_varint(&[0x40, 0x00]), None); // 0 مرمَّز ببايتين -> مرفوض!
assert_eq!(decode_quic_varint(&[0x40, 0x3F]), None); // 63 مرمَّز ببايتين -> مرفوض!
println!("canonical QUIC varint ok");
// canonical QUIC varint ok
```

### 3. المحاذاة (`Alignment`) والتحليل الصفري النسخ عبر `zerocopy`

على السلك، بايتات الحزمة متلاصقة بمحاذاة `1` (`alignment = 1`) بلا حشو (`padding`). في المقابل، هياكل Rust العادية (`struct`) قد تحتوي حشوًا داخليًا وتُعيد ترتيب حقولها وتطلب محاذاةً أكبر (مثل 4 أو 8 بايت). تحويل `&[u8]` مباشرةً إلى `&MyStruct` عبر `unsafe` و`transmute` يسبّب **سلوكًا غير معرّف (UB) فوريًا** لأربعة أسباب:

1. **خرق المحاذاة (`Unaligned Reference`):** عنوان الشريحة قد لا يقبل القسمة على `align_of::<MyStruct>()`.
2. **أنماط بتّات غير صالحة (`Invalid Bit Patterns`):** بايتات الشبكة قد تحمل قيمة `2` لحقل `bool` أو مميّزًا فاسدًا لـ `enum` أو `0` لـ `NonZeroU16`.
3. **الحشو وتخطيط الذاكرة (`Padding & Layout`):** المترجم حر في إعادة ترتيب حقول `repr(Rust)`؛ وحتى مع `repr(C)` يظل الحشو موجودًا.
4. **اختلاف Endianness:** القراءة المباشرة للـ `u16`/`u32` تقرأ بترتيب المعالج المحلي لا بترتيب الشبكة.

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

## التأطير وآلة الحالة عبر تجزئة TCP

> **تشبيه وحدوده:** فكّر في اتصال TCP كـ **أنبوب ماء مستمر (Byte Stream)** لا كصندوق بريد يحمل رسائل منفصلة. استدعاء `write_all` واحد من المرسل قد يصل للمستقبل عبر 5 استدعاءات `read`، كما قد تندمج 3 رسائل متتالية في `read` واحدة (**Coalescing**). **أين ينكسر التشبيه؟** أنبوب الماء لا يملك تحكّمًا بالتدفق على مستوى التطبيق؛ أما TCP فيوفّر نافذة استقبال (`Receive Window`) تضغط عكسيًا (`Backpressure`) على المرسل تلقائيًا إذا توقف خادمك عن القراءة.

### 1. التأطير الحاجز (`Blocking Framing`) على `std::net`

**ثلاث قواعد إلزامية قبل قراءة جسم أي حزمة قياس عن بُعد (`TelemetryPacket`) فوق `TcpStream`:**
- **فحص البادئة السحرية وسقف الطول قبل التخصيص (`magic != b"TM"` و `len > MAX_BODY`):** يمنع هجوم `OOM DoS` حيث يرسل مهاجم ترويسة من 7 بايتات تدّعي طولًا ضخمًا دون إرسال الحمولة.
- **إعادة استخدام المخزن (`buf.clear()` + `resize`):** يتفادى تخصيصًا متكررًا لكل حزمة، ويمسح البايتات الجزئية الفاسدة فور فشل `read_exact`.
- **الحدود والمهل (`MAX_CONNS` و `IO_TIMEOUT`):** في نموذج الخيط-لكل-اتصال نقيّد عدد الاتصالات ونضبط مهلة القراءة والكتابة (مع توحيد المهلة الإجمالية ضد `Slowloris` في `read_exact_with_deadline`).

#### أ) فكّ الترويسة السلكية قبل التخصيص (`decode_telemetry_packet`)

نفصل أولًا محلّل البايتات الصفري النسخ لحزمة القياس عن بُعد `[magic: 2B "TM"][opcode: u8][seq: u16 BE][len: u16 BE][body]`، بحيث يرفض البادئة الخاطئة وتجاوز `MAX_BODY` دون أي تخصيص ذاكرة:

```rust
const MAGIC: [u8; 2] = *b"TM";
const HEADER_LEN: usize = 7;
const MAX_BODY: u16 = 512;

#[derive(Debug, PartialEq)]
struct TelemetryPacket<'a> { opcode: u8, seq: u16, body: &'a [u8] }
#[derive(Debug, PartialEq)]
enum PacketError { Truncated, BadMagic([u8; 2]), BodyTooLarge(u16) }

fn decode_telemetry_packet<'a>(input: &'a [u8]) -> Result<(TelemetryPacket<'a>, &'a [u8]), PacketError> {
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
    Ok((TelemetryPacket { opcode: hdr[2], seq: u16::from_be_bytes([hdr[3], hdr[4]]), body }, tail))
}

let wire = [b'T', b'M', 0x02, 0x00, 0x07, 0x00, 0x03, b'o', b'k', b'!'];
let (pkt, tail) = decode_telemetry_packet(&wire).unwrap();
assert_eq!((pkt, tail), (TelemetryPacket { opcode: 2, seq: 7, body: b"ok!" }, &[][..]));
assert_eq!(decode_telemetry_packet(&[b'T', b'M', 2, 0, 8, 0x04, 0x00]), Err(PacketError::BodyTooLarge(1024)));
```

#### ب) قراءة الإطار فوق `TcpStream` مع التجزئة ورفض `OOM DoS`

نقرأ الترويسة (`7` بايتات) أولًا عبر `read_exact`، ونتحقق من `MAGIC` و`len <= MAX_BODY` قبل أي `resize`، ثم نفرّغ `buf` فور أي خطأ قراءة. نختبر ذلك على مقبس محلي بعميلٍ يجزّئ الإطار على دفعتين وآخر يرسل طولًا يتجاوز `MAX_BODY`:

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

- **توحيد المهلة الإجمالية (`deadline: Instant`):** مرّر `deadline` واحدًا إلى `read_telemetry_frame` (عبر `read_exact_with_deadline` أدناه) ليغطّي الترويسة والحمولة معًا، وإلا أعاد كل بايت بطيء ضبط مهلة المقبس.
- **حدّ إغراق الإطارات الفارغة (`len == 0`):** السماح بإطارات `Ping`/`Keepalive` فارغة بلا سقف يفتح ثغرة **`Empty-Frame / Ping Flood`** التي تستنزف المعالج بتحليل ملايين الترويسات الصغيرة؛ افرض سقفًا للإطارات الفارغة المتتالية داخل `FrameDecoder` (مثل `DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES = 8`) مع سقف لمعدل الإطارات على مستوى الاتصال (**`MAX_FRAMES_PER_SEC`**) وافصل المتجاوز فورًا.
- **تطبيق عملي قابل للتشغيل:** جرّب `parse_frame` / `parse_tlv` وفكّ `QUIC Varint` القياسي (`decode_quic_varint`) و`read_bounded_frame_with_deadline` في [`src/framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs) ضمن [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `parse_bounded_frame` (فصل الترويسة 4 بايتات، فحص الإصدار و`MAX_PAYLOAD` قبل الاقتطاع، فكّ `Big-Endian`، ومعالجة البتر الصفري النسخ عبر `FrameHeader` و`BoundedFrame<'a>`) بصفر تبعيات في [`ex-09-constant-time/src/framing.rs`](../exercises/ex-09-constant-time/src/framing.rs) (راجع [`exercises/README.md`](../exercises/README.md)) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

### 2. آلة الحالة التراكمية الصفرية النسخ والحالة الطرفية المسمّمة (`Poisoned State Machine`)

في الخوادم غير الحاجزة (`epoll`/`kqueue`/Tokio) تصل دفعات بايتات عشوائية (من بايت واحد حتى عدة إطارات ملتصقة). الحل الهندسي الصفري التخصيص في الحالة المستقرة هو **آلة حالة فوق مخزن متصل مسبق الحجز (`Vec<u8>`) مع مؤشّر قراءة `read_pos` وضغط صريح (`compact`)**، بحيث تعيد `next_frame(&mut self)` شريحةً مستعارة `Frame<'_>` مباشرةً من المخزن دون نسخ لكل إطار.

**قاعدتان حرجتان ضد تهريب الإطارات (`Frame Smuggling`) والبتر عند `EOF`:**
- **الحالة الطرفية المسمّمة (`State::Poisoned`):** إعادة ضبط المحلّل إلى `ReadingHeader` بعد خطأ ترويسة قاتل (`UnsupportedVersion` أو `InvalidFlags` أو `PayloadTooLarge` أو `EmptyFrameFlood`) تسمح بتفسير بايتات الحمولة اللاحقة على نفس اتصال TCP كـ ترويسات جديدة! لذا يجب الانتقال نهائيًا إلى `State::Poisoned` وإفراغ المخزن بحيث تفشل كل استدعاءات `push` و `next_frame` و `finish` اللاحقة بـ `DecodeError::Poisoned` (وتعيد `is_idle()` القيمة `false`) لإجبار المستدعي على إغلاق الاتصال.
- **الإغلاق الآمن عند `EOF` عبر `finish()`:** لا يكفي `buffered_len() == 0` لأن سحب الترويسة ينقل الآلة إلى `ReadingPayload`؛ لذا ينجح `finish()` فقط عند `is_idle()`، وإلا يسمّم الآلة ويعيد `DecodeError::Truncated`:

#### أ) ضغط المخزن المتراكم (`compact`) قبل استنفاد السقف

لإبقاء المخزن ثابت السقف (`MAX_BUF`) بلا تخصيصات متكررة، نُحرّك مؤشّر `read_pos` أثناء القراءة، وعند الحاجة لمساحة جديدة نُزيح البايتات غير المقروءة فقط إلى بداية المخزن عبر `copy_within(read_pos.., 0)`:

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
assert!(push_bounded(&mut buf, &mut pos, &[6, 7, 8, 9], 8)); // يضغط تلقائيًا دون تجاوز MAX_BUF
assert_eq!((pos, &buf[..]), (0, &[5, 6, 7, 8, 9][..]));
```

#### ب) التسميم الطرفي (`State::Poisoned`) والإغلاق الآمن عند `EOF` (`finish()`)

في آلة الحالة التراكمية، نمنع استعادة المحلّل بعد أي خطأ بروتوكول قاتل.

عند استدعاء `poison(err)` نُفرغ المخزن فورًا ونثبّت الحالة على `State::Poisoned`، فتفشل كل الاستدعاءات اللاحقة (`push` و`finish`) بخطأ `DecodeError::Poisoned` لإجبار الخادم على قطع الاتصال.

وعند `EOF` لا ينجح `finish()` إلا إذا كانت الآلة خاملة تمامًا (`State::ReadingHeader` وبصفر بايتات متبقية)، وإلا يسمّم الآلة ويرجع `DecodeError::Truncated`:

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
assert_eq!(bad.poison(DecodeError::UnsupportedVersion(9)), DecodeError::UnsupportedVersion(9));
assert_eq!(bad.push(&[1]), Err(DecodeError::Poisoned));
assert_eq!(bad.finish(), Err(DecodeError::Poisoned));

let mut cut = GuardedState::new();
cut.push(&[1, 0]).unwrap();
assert_eq!(cut.finish(), Err(DecodeError::Truncated));
```

#### ج) فك الترويسة (`ReadingHeader`)، تسميم الحالة، وصدّ إغراق الإطارات الفارغة (`EmptyFrameFlood`)

بمجرد توفر `HEADER_LEN` بايتات، نفحص الإصدار والأعلام المحجوزة (`flags & !0x0F == 0`) وسقف الحمولة (`MAX_PAYLOAD`) قبل استخراج الإطار. أي خطأ قاتل في الترويسة — أو تجاوز `8` إطارات فارغة متتالية (`EmptyFrameFlood`) — يفرّغ المخزن وينقل الآلة نهائيًا إلى حالة مسمّمة (`poisoned = true`) بحيث ترفض أي استدعاء لاحق بـ `ParseErr::Poisoned` لمنع تهريب الإطارات.

أما عند وصول إطار يحمل بيانات فعلية فنُصفّر عدّاد الإطارات الفارغة ونعيد شريحةً صفرية النسخ `Frame<'_>` مستعارةً مباشرةً من المخزن الداخلي:

```rust
const HEADER_LEN: usize = 4;
const MAX_PAYLOAD: usize = 64;

#[derive(Debug, PartialEq)]
enum ParseErr {
    UnsupportedVersion(u8), InvalidFlags(u8), PayloadTooLarge(u16), Poisoned,
}

struct HeaderStep { buf: Vec<u8>, pos: usize, poisoned: bool }

impl HeaderStep {
    fn poison(&mut self, err: ParseErr) -> ParseErr {
        self.buf.clear();
        self.pos = 0;
        self.poisoned = true;
        err
    }
    fn read_header(&mut self) -> Result<Option<(u8, u8, u16)>, ParseErr> {
        if self.poisoned {
            return Err(ParseErr::Poisoned);
        }
        if self.buf.len() - self.pos < HEADER_LEN {
            return Ok(None);
        }
        let h = &self.buf[self.pos..self.pos + HEADER_LEN];
        let (ver, flags, len) = (h[0], h[1], u16::from_be_bytes([h[2], h[3]]));
        if ver != 1 {
            return Err(self.poison(ParseErr::UnsupportedVersion(ver)));
        }
        if flags & !0x0F != 0 {
            return Err(self.poison(ParseErr::InvalidFlags(flags)));
        }
        if usize::from(len) > MAX_PAYLOAD {
            return Err(self.poison(ParseErr::PayloadTooLarge(len)));
        }
        Ok(Some((ver, flags, len)))
    }
}

let mut ok = HeaderStep { buf: vec![1, 1, 0, 2, b'h', b'i'], pos: 0, poisoned: false };
assert_eq!(ok.read_header(), Ok(Some((1, 1, 2))));
let mut bad = HeaderStep { buf: vec![9, 0, 0, 0], pos: 0, poisoned: false };
assert_eq!(bad.read_header(), Err(ParseErr::UnsupportedVersion(9)));
assert_eq!(bad.read_header(), Err(ParseErr::Poisoned));
```

بعد اجتياز فحص الترويسة، ننتقل إلى استخراج الحمولة وصدّ إغراق الإطارات الفارغة (`EmptyFrameFlood`).

إذا لم تكتمل بايتات الحمولة بعد نُعيد `Ok(None)` لانتظار المزيد من الشبكة، أما إذا كان طول الحمولة صفرًا فنزيد عدّاد `empty_run` ونُسمّم الآلة فور تجاوزه `8` إطارات متتالية.

وعند وصول إطار غير فارغ نُصفّر `empty_run` ونعيد شريحةً صفرية النسخ `Frame<'_>` مستعارةً مباشرةً من المخزن الداخلي:

```rust
const HEADER_LEN: usize = 4;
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
        if self.buf.len() - self.pos < HEADER_LEN {
            return Ok(None);
        }
        let h = &self.buf[self.pos..self.pos + HEADER_LEN];
        let (ver, flags, len) = (h[0], h[1], usize::from(u16::from_be_bytes([h[2], h[3]])));
        if self.buf.len() - self.pos < HEADER_LEN + len {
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
        let (s, e) = (self.pos + HEADER_LEN, self.pos + HEADER_LEN + len);
        self.pos = e;
        Ok(Some(Frame { version: ver, flags, payload: &self.buf[s..e] }))
    }
}

let mut dec = FrameExtractor { buf: vec![1, 1, 0, 2, b'h', b'i'], pos: 0, empty_run: 0, poisoned: false };
assert_eq!(dec.next_frame(), Ok(Some(Frame { version: 1, flags: 1, payload: b"hi" })));
let mut flood = FrameExtractor { buf: [1, 0, 0, 0].repeat(9), pos: 0, empty_run: 0, poisoned: false };
for _ in 0..8 { assert!(flood.next_frame().unwrap().is_some()); }
assert_eq!(flood.next_frame(), Err(FloodErr::EmptyFrameFlood));
assert_eq!(flood.next_frame(), Err(FloodErr::Poisoned));
```

#### د) التدفّق المتتابع (`Pipelined Streams`) والضغط التلقائي تحت سقف `MAX_BUF`

في التدفّقات المتتابعة تبقى دائمًا بايتات جزئية من الإطار التالي داخل المخزن، فلا يصبح المخزن فارغًا أبدًا.

لذلك لا ننتظر وصول `unread == 0` قبل إعادة الاستفادة من المساحة المستهلَكة في بداية `Vec<u8>`.

بل نضغط المخزن داخل `push` متى تقدّم `read_pos` وبلغ `read_pos >= MAX_BUF / 2` أو تجاوزت الإضافة السقف، فيبقى `buf.len() <= MAX_BUF` عبر مئات الإطارات المتتالية دون أي إعادة تخصيص:

```rust
const MAX_BUF: usize = 32;
struct PipelinedBuf { buf: Vec<u8>, pos: usize }
impl PipelinedBuf {
    fn new() -> Self { Self { buf: Vec::with_capacity(MAX_BUF), pos: 0 } }
    fn compact(&mut self) {
        let unread = self.buf.len() - self.pos;
        if unread > 0 { self.buf.copy_within(self.pos.., 0); }
        self.buf.truncate(unread);
        self.pos = 0;
    }
    fn push(&mut self, chunk: &[u8]) -> bool {
        let unread = self.buf.len() - self.pos;
        if unread + chunk.len() > MAX_BUF {
            return false;
        }
        if self.pos > 0 && (self.buf.len() + chunk.len() > MAX_BUF || self.pos >= MAX_BUF / 2) {
            self.compact();
        }
        self.buf.extend_from_slice(chunk);
        true
    }
    fn take_frame(&mut self) -> Option<&[u8]> {
        if self.buf.len() - self.pos < 4 {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([self.buf[self.pos + 2], self.buf[self.pos + 3]]));
        if self.buf.len() - self.pos < 4 + len {
            return None;
        }
        let s = self.pos + 4;
        self.pos = s + len;
        Some(&self.buf[s..self.pos])
    }
}

let mut p = PipelinedBuf::new();
assert!(p.push(&[1, 1, 0]));
assert_eq!(p.take_frame(), None);
for _ in 0..40 {
    assert!(p.push(&[2, b'h', b'i', 1, 1, 0]));
    assert!(p.buf.len() <= MAX_BUF);
    assert_eq!(p.take_frame(), Some(&b"hi"[..]));
}
assert!(p.push(&[2, b'h', b'i']));
assert_eq!(p.take_frame(), Some(&b"hi"[..]));
```

### 3. التأطير الصفري النسخ في الإنتاج بـ `bytes::BytesMut` (`split_to` مقابل `Vec::drain`)

لماذا يتجنّب مهندسو الشبكات `Vec::drain(..n)` في الخوادم عالية الإنتاجية؟ لأن `Vec::drain` يُزيح جميع البايتات المتبقية نحو بداية المخزن عبر `memmove` بتكلفة **$O(n)$** عند كل إطار مستخرَج. في المقابل، تعتمد منظومة `Tokio`/`hyper`/`tonic` على **`bytes::BytesMut`**:

- **`buf.advance(HEADER_LEN)`:** يحرّك مؤشّر البداية داخليًا بتكلفة **$O(1)$** دون أي نسخ ذاكرة.
- **`let frame_bytes = buf.split_to(len).freeze();`:** يقتطع شريحة مملوكة (`Bytes`) بتكلفة **$O(1)$** تشترك بالعدّ المرجعي الذرّي (`Arc`-like) في نفس المخزن الأصلي بلا نسخ، ويعيد استثمار السعة المحرَّرة تلقائيًا عند استدعاء `reserve` إذا لم يبقَ مراجع حيّة للجزء السابق.
- **الإغلاق الآمن (`Fail-Closed`) عند خطأ الترويسة:** تفحص `try_decode_zero_copy` الإصدار (`buf[0] == 1`) وبتّات الأعلام المحجوزة (`buf[1] & !0x0F == 0`) وسقف الحمولة (`len <= max_payload`). وعند أي خطأ، لا يكفي استدعاء `buf.clear()` وحده لإعادة مزامنة التدفّق؛ يجب على المستدعي **إغلاق اتصال TCP فورًا** لأن البايتات اللاحقة في مقبس النواة فقدت حدودها السلكية.

```rust
// [خارجي: يتطلب حزمة bytes (المعتمدة في Tokio و hyper)]
use bytes::{Buf, Bytes, BytesMut};

fn try_decode_zero_copy(buf: &mut BytesMut, max_payload: usize) -> Result<Option<Bytes>, &'static str> {
    if buf.len() < 4 {
        return Ok(None);
    }
    if buf[0] != 1 {
        buf.clear();
        return Err("unsupported version"); // على المستدعي إغلاق الاتصال فورًا (Fail-Closed)
    }
    if buf[1] & !0x0F != 0 {
        buf.clear();
        return Err("invalid reserved flags"); // على المستدعي إغلاق الاتصال فورًا (Fail-Closed)
    }
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if len > max_payload {
        buf.clear();
        return Err("payload too large"); // على المستدعي إغلاق الاتصال فورًا (Fail-Closed)
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    buf.advance(4);                        // O(1): تخطّي الترويسة بلا memmove
    Ok(Some(buf.split_to(len).freeze()))   // O(1): استخراج شريحة مملوكة بلا نسخ
}
```

### خطأ قريب: `stream.read` واحدة دون تأطير أو مهلة

في شبكات `TCP`، يخطئ كثيرون بافتراض أن استدعاءً واحدًا لدالة `stream.read` يُعيد الإطار كاملًا كما أرسله العميل؛ المثال التالي يكشف كيف تُقسّم `TCP` البيانات وتُعلّق الخادم عند غياب المهلة:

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
    s.write_all(&[0x01, 0x04]).unwrap(); // وصل جزأين فقط من الترويسة
    let _ = rx.recv();
    let _ = s.write_all(&[0x00, 0x03, b'o', b'k', b'!']);
});

let (mut peer, _) = listener.accept().unwrap();
let mut buf = [0u8; 16];
let n = peer.read(&mut buf).unwrap(); // لا تضمن اكتمال الإطار، وبلا set_read_timeout تنتظر للأبد لو صمت الطرف الآخر
let _ = tx.send(());
let _ = client.join();
assert_eq!(n, 7, "stream.read أعادت {n} بايت فقط بدل الإطار الكامل (7 بايت)");
```

**لماذا يفشل؟** `stream.read` تعيد أي عدد متاح من البايتات فورًا (`2` بايت هنا) ولا تعرف حدود رسالتك؛ كما أن ترك المقبس بلا مهلة قراءة يسمح لعميل بطيء أو صامت بتجميد الخيط إلى ما لا نهاية.

## نموذج التهديد العدواني ودفاعات حجب الخدمة (`Adversarial Threat Model`)

كل بايت يصل من الشبكة **غير موثوق افتراضيًا**. افترض أن المرسل يحاول إسقاط عمليتك أو استنزاف خيوطك أو إرباك حدود رسائلك:

| الهجوم | الآلية العدوانية | الدفاع الهندسي الإلزامي |
| --- | --- | --- |
| **تضخيم الذاكرة (`Pre-Allocation OOM`)** | إرسال ترويسة من 4 بايت تدّعي `len = 4 GiB` ليحاول الخادم `Vec::with_capacity(len)` فيسقط بـ OOM | تحقّق من `version` و`len <= MAX_PAYLOAD` **قبل أي تخصيص**؛ أعد استخدام مخزن ثابت السقف |
| **هجوم التباطؤ (`Slowloris` / Trickle)** | إرسال بايت واحد كل 400ms للتحايل على مهلة القراءة المفردة (`500ms`) وحجز المقابس للأبد | لا تكتفِ بـ `set_read_timeout` لكل قراءة؛ افرض **مهلة إجمالية للترويسة والإطار الكامل (`Total Frame Deadline`)** عبر `Instant::now()` |
| **عدم تزامن التأطير (`Request Smuggling`)** | استغلال تعدد حقول الطول أو تجاهل بايتات زائدة أو إعادة ضبط المحلّل بعد خطأ لحقن رسالة مخفية | حقل طول **واحد وحيد**، رفض أي بتّات أعلام محجوزة (`ALLOWED_FLAGS_MASK`) أو إصدار مجهول، وتسميم آلة الحالة نهائيًا (`DecoderState::Poisoned`) لإغلاق الاتصال فورًا |
| **استنزاف الخيوط/المخازن (`Queue Exhaustion`)** | فتح آلاف الاتصالات أو التوقف عن القراءة ليتضخم مخزن الإرسال في الخادم | سقف صارم للاتصالات (`MAX_CONNS` / `Semaphore`)، وقنوات محدودة (`Bounded Channels`) تُطبّق **الضغط العكسي (`Backpressure`)** أو تفصل العميل البطيء |
| **إغراق الإطارات الفارغة (`Empty-Frame / Ping Flood`)** | ضخّ آلاف إطارات `len == 0` (`Ping`/`Keepalive`) في الثانية لاستنزاف المعالج دون تجاوز `MAX_PAYLOAD` | سقف للإطارات الفارغة المتتالية داخل `FrameDecoder` (`DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES`) مع تقييد معدل الاتصال (**`MAX_FRAMES_PER_SEC`** / `Token Bucket`) |

### فرض المهلة الإجمالية للإطار ضد `Slowloris` عبر `Instant::now()`

مهلة القراءة المفردة (`set_read_timeout(500ms)`) يعيد ضبطها كل بايت واحد يصل من المهاجم! الحل الهندسي هو حساب **`deadline = Instant::now() + total_budget`** مرة واحدة قبل بدء قراءة الإطار، ثم تقليص مهلة المقبس قبل كل `read` إلى الزمن المتبقي فقط (`deadline.checked_duration_since(Instant::now())`).

وبعد كل قراءة ناجحة، نختصر الشريحة المتبقية `dst = &mut dst[n..]` ثم نفحص `Instant::now() > deadline` **فقط إذا بقيت بايتات غير مقروءة (`!dst.is_empty()`)** (مطابقًا لمنطق `read_exact_until_deadline` في `framing.rs`) حتى لا يُسقَط إطارٌ اكتملت قراءته للتو عند حافة المهلة:

```rust
use std::io::{self, ErrorKind, Read};
use std::net::TcpStream;
use std::time::{Duration, Instant};

fn read_exact_with_deadline(stream: &mut TcpStream, mut dst: &mut [u8], deadline: Instant) -> io::Result<()> {
    while !dst.is_empty() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(ErrorKind::TimedOut, "total frame deadline exceeded"))?;
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(dst) {
            Ok(0) => return Err(io::Error::new(ErrorKind::UnexpectedEof, "peer closed")),
            Ok(n) => {
                dst = &mut dst[n..];
                if !dst.is_empty() && Instant::now() > deadline {
                    return Err(io::Error::new(ErrorKind::TimedOut, "total frame deadline exceeded"));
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

## مكدّس الشبكة، أمن النقل الحديث، وهندسة `MTU`/`MSS`

كل بايت يصل لمحلّلك يمر عبر طبقات متتالية؛ فهم حدود كل طبقة يمنعك من إعادة اختراع التشفير أو الوقوع في تجزئة الحزم:

| الطبقة | المسؤولية | أثرها المباشر على كود Rust |
| --- | --- | --- |
| **IP (الطبقة 3)** | توجيه الحزم (`IPv4`/`IPv6`) ضمن **MTU** (~1500B على Ethernet) | تجاوز MTU يسبّب تجزئة (Fragmentation) تضاعف احتمالية فقدان الحزمة والتأخير |
| **المنافذ (`Ports`)** | توجيه الحركة للعملية الصحيحة (`443` HTTPS، `53` DNS، `0..65535`) | اربط `127.0.0.1:0` في الاختبارات لمنع تعارض المنافذ |
| **TCP مقابل UDP (الطبقة 4)** | **TCP**: تدفّق بايتات موثوق بلا حدود رسائل؛ **UDP**: حزم مستقلة سريعة بلا ضمان تسليم أو ترتيب | على TCP يلزم تأطير بـ `read_exact` أو آلة حالة + مهل؛ وعلى UDP افحص حجم الحزمة وتحمّل الفقدان والتكرار |
| **TLS 1.3 / QUIC / Noise** | تشفير ومصادقة النقل فوق L3/L4 (`rustls` / `quinn` / `snow`) | يمنع التنصّت والتلاعب وإعادة الإرسال قبل وصول البايتات لمحلّل البروتوكول |
| **الإطار الثنائي (`Frame`)** | ترويسة طول ثابت + حمولة بترتيب **Big-Endian** وسقف `MAX_PAYLOAD` | استخدم `from_be_bytes` و`split_at_checked` دائمًا |
| **DNS (الطبقة 7)** | ترجمة الأسماء لعناوين عبر UDP/TCP على المنفذ `53` | يزوّدك بعناوين `IP` قبل الاتصال، ويعود لـ TCP (`TC` bit) عند تجاوز حجم رد UDP |

**حدود الملكية والترابط المنهجي:**

- **نطاق هذا الدرس (`9.1`):** تنسيق السلك الثنائي، التحليل الصفري النسخ (`Cursor<'a>` / `zerocopy`)، آلات حالة تأطير TCP، وهندسة `MTU`/`MSS`.
- **المرجع القياسي لأمن النقل (`TLS 1.3` / `QUIC` / `Noise`):** يتولّى [الدرس 11.3: النقل الآمن وإدارة المفاتيح العتادية](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md) التشريح الكامل لبروتوكولات النقل الآمن ومقارنتها وربط `rustls` بوحدات `HSM`/`PKCS#11`.

### جسر معماري: أين تقف طبقة النقل الآمن (`TLS 1.3` / `QUIC` / `Noise`) قبل محلّلك؟

لا تبنِ تشفير نقل مخصصًا فوق المقابس؛ ضع محلّل الإطارات الثنائية فوق طبقة نقل قياسية تحمي البايتات قبل وصولها إلى `Cursor<'a>`:

- **`TLS 1.3` (`rustls` — RFC 8446):** يحمي تدفّقات **TCP** بمصافحة `1-RTT` وسرية أمامية إلزامية (`PFS`) ومصادقة شهادات `X.509`/`mTLS`.
- **`QUIC` (`quinn` — RFC 9000):** يدمج `TLS 1.3` فوق **UDP** بتدفّقات مستقلة بلا حجب رأس الطابور (`HoL`) ومعرّف اتصال (`CID`)، مع قصر `0-RTT` على العمليات متكافئة التكرار فقط.
- **`Noise` (`snow`):** مصافحات خفيفة بمفاتيح ثابتة مثبّتة (`Pinned Keys`) بلا `X.509`/`CA`، وتحتاج فوق TCP إلى تأطير طول `u16` Big-Endian كما في هذا الدرس.
- للتشريح التفصيلي، جدول المقارنة، ومخاطر `0-RTT` و`KCI` راجع [الدرس 11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).

### هندسة `MTU` و`MSS` وتجنّب التجزئة (`Fragmentation`)

- **الحساب الدقيق:** على شبكة Ethernet القياسية يبلغ `MTU = 1500` بايت. بطرح ترويسة IPv4 (`20` بايت) وترويسة TCP (`20` بايت) نحصل على أقصى حجم للحمولة **`MSS = 1460` بايت** (وعلى IPv6 حيث الترويسة `40` بايت يصبح `MSS = 1440` بايت). ويقتطع `PPPoE` `8` بايت فقط (`MTU = 1492` بايت)، بينما تقتطع أنفاق التغليف (مثل WireGuard وVXLAN) `40–80` بايت إضافية.
- **لماذا نكره تجزئة IP؟** إذا أرسلت حزمة UDP أكبر من `Path MTU` وجُزِّئت إلى شظيتين، فإن فقدان **شظية واحدة** يُسقط الحزمة بأكملها، كما تفتح التجزئة ثغرات استنزاف مخازن إعادة التجميع (`IP Fragment Reassembly DoS`).
- **قاعدة QUIC/UDP العملية:** يفرض معيار QUIC حدًا أدنى للحزمة الابتدائية **`1200` بايت** مع تفعيل بت عدم التجزئة (`DF` — Don't Fragment) ثم استكشاف الحجم الأكبر تدريجيًا عبر **DPLPMTUD** لتفادي ثقوب `ICMP Fragmentation Needed` السوداء في الجدران النارية.

## مقارنة طرق التحليل والتعامل مع البايتات

| الأسلوب | التخصيص (Heap) | خطر `panic!` أو التعليق | متى تستخدمه؟ |
| --- | --- | --- | --- |
| **`Cursor<'a>` + `split_at_checked` + `from_be_bytes`** | **صفر** | **معدوم** | محلّلات البروتوكولات الثنائية عالية الموثوقية بلا تبعيات |
| **`read_exact` / `FrameDecoder` + `MAX_PAYLOAD` + مهل** | مخزن واحد محدود ومُعاد استخدامه | **معدوم** | قراءة الإطارات من `TcpStream` أو تدفّقات غير حاجزة بأمان إنتاجي |
| الفهرسة المباشرة `&input[..len]` أو `stream.read` بلا مهلة | صفر | **مرتفع** (`panic!` أو تجزئة/تعليق) | تجنّبه تمامًا على مدخلات ومقابس غير موثوقة! |
| `zerocopy` (`FromBytes`) / `serde` مع `#[serde(borrow)]` / `nom` | صفر أو منخفض | منخفض مع حدود قصوى | ترويسات معقدة أو بروتوكولات قياسية (TLS/ASN.1/Protobuf) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `from_be_bytes` بدل `from_ne_bytes`؟** بروتوكولات الشبكة تعتمد **Big-Endian**؛ استخدام `from_ne_bytes` يكسر التوافق فورًا بين معالجات Little-Endian (`x86_64`/`ARM64`) وBig-Endian.
- **متى يتوقف التحليل الصفري النسخ؟** عندما تكون الحمولة **مضغوطة** (`zstd`/`gzip`) أو **مشفّرة** (ما لم تُفكّ في المكان `in-place` داخل مخزن قابل للتعديل `&mut [u8]`)، أو عندما تحتاج الاحتفاظ بالبيانات بعد إعادة استخدام مخزن الاستقبال في الدورة التالية.
- **قاعدة التحليل الأمني (`Bounds + Caps + Deadlines`):** لا تُخصّص أبدًا `Vec::with_capacity(len_from_network)` قبل التحقق من `version` و`len <= MAX_PAYLOAD`، ولا تقبل اتصالًا بلا مهلة إجمالية وسقف للاتصالات.

## خطأ شائع

> **الخطأ:** استخدام `unsafe` لتحويل `&[u8]` مباشرةً إلى `&MyStruct` عبر `std::mem::transmute` أو `*(ptr as *const MyStruct)` بحجة تسريع التحليل.
> **التصحيح:** شريحة الشبكة قد تكون غير محاذاة لمحاذاة `MyStruct` وقد تحوي أنماط بتّات غير صالحة (`bool = 2` أو `enum` فاسد) وحشوًا غير مهيّأ، مما يسبّب **UB فوريًا** ويكسر افتراضات المحسّن؛ استخدم `Cursor<'a>` مع `from_be_bytes` أو حزمة مدقّقة بالترجمة مثل **`zerocopy`** (`FromBytes` + `Unaligned`).

## توقّع النتيجة

ما القيمة العشرية لـ `u16::from_be_bytes([0x01, 0x02])` مقارنة بـ `u16::from_le_bytes([0x01, 0x02])`؟

```rust
println!("BE={} | LE={}", u16::from_be_bytes([0x01, 0x02]), u16::from_le_bytes([0x01, 0x02]));
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`BE=258 | LE=513`**.
في Big-Endian البايت الأعلى قيمة يأتي أولًا (`1 * 256 + 2 = 258`)، بينما في Little-Endian البايت الأدنى قيمة أولًا (`2 * 256 + 1 = 513`).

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
        return Err(io::Error::new(ErrorKind::InvalidData, "invalid version or oversized payload"));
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
assert_eq!((err.kind(), buf.capacity()), (ErrorKind::InvalidData, 0)); // لم يُخصَّص أي بايت!
client.join().unwrap();
println!("tlv + bounded tcp ok");
// tlv + bounded tcp ok
```

</details>

---

- التحليل الصفري النسخ (`&'a [u8]` + `Cursor<'a>` + `split_at_checked`) يجمع أعلى أداء مع انعدام `panic!` و`UB` على مدخلات الشبكة غير الموثوقة.
- على TCP، استخدم `read_exact` أو آلة حالة تراكمية محدودة السعة، وافحص `version` و`len <= MAX_PAYLOAD` قبل أي تخصيص، وطبّق مهل قراءة ومهلة إجمالية ضد Slowloris.
- حدّد `Big-Endian` صراحةً (`from_be_bytes`) ولا تحوّل `&[u8]` إلى `&Struct` بـ `transmute`؛ اختر `TLS 1.3`/`QUIC` (بلا عمليات غير متكافئة التكرار في `0-RTT`)/`Noise` مع احترام `MTU`/`MSS`.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [RFC 8446 (TLS 1.3)](https://datatracker.ietf.org/doc/html/rfc8446)، [RFC 9000 (QUIC)](https://datatracker.ietf.org/doc/html/rfc9000)، [Noise Protocol Framework](https://noiseprotocol.org/)، [`rustls`](https://docs.rs/rustls/)، [`quinn`](https://docs.rs/quinn/)، [`zerocopy`](https://docs.rs/zerocopy/)، [The Rust Performance Book](https://nnethercote.github.io/perf-book/) | **السابق:** [8.5 محلّلات SIMD والأقنعة البتّية والماسحات بلا تفرّع](../level-08-performance-profiling-simd/05-simd-parsers-bitmasks-and-branchless-scanners.md) | **التالي:** [9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار](02-classical-crypto-constant-time-and-zeroize.md) | **الدليل:** [دليل المستوى](./README.md)
