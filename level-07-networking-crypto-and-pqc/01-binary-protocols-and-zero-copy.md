# 7.1 البروتوكولات الثنائية والتحليل الصفري النسخ (Zero-Copy Parsing)

تحليل حزم الشبكة بأمان وسرعة عالية يعتمد على **استعارة الشرائح `&'a [u8]` مباشرةً من مخزن الاستقبال** دون تخصيص `Vec`/`String` لكل حقل، مع قراءة صريحة لترتيب البايتات (**Big-Endian / Network Byte Order**) وفحص صارم للحدود يمنع أي `panic!` أو هجوم حجب خدمة (DoS) من حزمة مشوّهة.

## مثال عملي

```rust
// إطار ثنائي: [version: u8][flags: u8][len: u16 big-endian][payload: len bytes]
#[derive(Debug, PartialEq)]
struct Frame<'a> {
    version: u8,
    flags: u8,
    payload: &'a [u8], // صفر نسخ! تشير مباشرةً لبايتات المخزن الأصلي
}

#[derive(Debug, PartialEq)]
enum ParseError { Truncated, UnsupportedVersion(u8), PayloadTooLarge(u16) }

const MAX_PAYLOAD: u16 = 1024; // سقف أمني إلزامي ضد هجمات استنزاف الذاكرة

fn parse_frame<'a>(input: &'a [u8]) -> Result<(Frame<'a>, &'a [u8]), ParseError> {
    // split_at_checked لا تسبب panic أبدًا لو كانت الحزمة أقصر من 4 بايت!
    let (hdr, rest) = input.split_at_checked(4).ok_or(ParseError::Truncated)?;
    let version = hdr[0];
    if version != 1 { return Err(ParseError::UnsupportedVersion(version)); }
    let flags = hdr[1];
    let len = u16::from_be_bytes([hdr[2], hdr[3]]); // Big-Endian (ترتيب الشبكة)
    if len > MAX_PAYLOAD { return Err(ParseError::PayloadTooLarge(len)); }

    let (payload, tail) = rest.split_at_checked(len as usize).ok_or(ParseError::Truncated)?;
    Ok((Frame { version, flags, payload }, tail))
}

fn main() {
    let raw = [0x01, 0x04, 0x00, 0x03, b'o', b'k', b'!', 0xFF];
    let (frame, remaining) = parse_frame(&raw).unwrap();
    println!("frame={frame:?}, remaining={remaining:X?}");
    assert_eq!(parse_frame(&[0x01, 0x00]), Err(ParseError::Truncated));
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة إرجاع Frame<'a> يحمل شريحة تشير إلى Vec محلي يُحرّر بنهاية الدالة
struct Frame<'a> { payload: &'a [u8] }

fn load_frame<'a>() -> Frame<'a> {
    let buf = vec![1u8, 2, 3];
    Frame { payload: &buf[..] } // خطأ ترجمة E0515: cannot return value referencing local variable `buf`
}

fn main() { let _ = load_frame(); }
```

**لماذا يفشل؟** التحليل الصفري النسخ يشترط أن يعيش المخزن الأصلي (`buf`) أطول من الـ `Frame<'a>` المشتق منه؛ لذلك يملك المتصل مخزن القراءة ويمرّر `&[u8]` للمحلّل.

## مقارنة طرق التحليل والتعامل مع البايتات

| الأسلوب | التخصيص (Heap) | خطر `panic!` على مدخل خبيث | متى تستخدمه؟ |
| --- | --- | --- | --- |
| **`input.split_at_checked(n)`** + `from_be_bytes` | **صفر** | **معدوم** (يعيد `Option`) | محلّلات البروتوكولات الثنائية عالية الموثوقية |
| الفهرسة المباشرة `&input[..len]` | صفر | **مرتفع** (`panic!` عند `len > input.len()`) | تجنّبه تمامًا على مدخلات غير موثوقة! |
| `serde` مع `#[serde(borrow)]` / `zerocopy` / `nom` | صفر أو منخفض | منخفض مع حدود قصوى | بروتوكولات معقدة (HTTP/TLS/ASN.1/Protobuf) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `from_be_bytes` بدل `from_ne_bytes`؟** بروتوكولات الشبكة (TCP/IP, TLS, DNS) تعتمد **Big-Endian**؛ استخدام `from_ne_bytes` (Native Endian) يكسر التوافق بين معالجات Little-Endian (x86/ARM) و Big-Endian.
- **قاعدة التحليل الأمني (Bounds + Caps):** لا تُخصّص أبدًا `Vec::with_capacity(len_from_network)` بناءً على رقم قادم من الشبكة قبل التحقق من سقف (`MAX_PAYLOAD`) ومن توفر البيانات الفعلية؛ وإلا يستطيع مهاجم إرسال 4 بايت (`len = 4GB`) لإسقاط خادمك بـ OOM!

## خطأ شائع

> **الخطأ:** استخدام `unsafe` لتحويل `&[u8]` مباشرةً إلى `&MyStruct` عبر `transmute`.
> **التصحيح:** شريحة الشبكة قد لا تكون محاذاةً لمحاذاة `MyStruct` وقد تحوي أنماط بتّات غير صالحة (مثل `bool = 2` أو `enum` فاسد) مما يسبّب **UB فوريًا**؛ استخدم `from_be_bytes` أو حزمة مدقّقة مثل **`zerocopy`** (`FromBytes`).

## توقّع النتيجة

ما القيمة العشرية لـ `u16::from_be_bytes([0x01, 0x02])` مقارنة بـ `u16::from_le_bytes([0x01, 0x02])`؟

```rust
fn main() {
    println!("BE={} | LE={}", u16::from_be_bytes([0x01, 0x02]), u16::from_le_bytes([0x01, 0x02]));
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`BE=258 | LE=513`**.
في Big-Endian البايت الأعلى قيمة يأتي أولًا (`1*256 + 2 = 258`)، بينما في Little-Endian البايت الأدنى قيمة أولًا (`2*256 + 1 = 513`).

</details>

## تحدي

اكتب دالة `parse_tlv<'a>(input: &'a [u8]) -> Option<(u8, &'a [u8], &'a [u8])>` تحلّل إطار **TLV** (`[tag: u8][len: u8][value: len bytes]`) بأمان صفري النسخ باستخدام `split_at_checked` وتُرجع `(tag, value, rest)` دون أي `panic!`، واختبرها بمدخل صالح ومدخل مقطوع.

<details>
<summary>الحل المقترح</summary>

```rust
fn parse_tlv<'a>(input: &'a [u8]) -> Option<(u8, &'a [u8], &'a [u8])> {
    let (hdr, rest) = input.split_at_checked(2)?;
    let (tag, len) = (hdr[0], hdr[1] as usize);
    let (val, tail) = rest.split_at_checked(len)?;
    Some((tag, val, tail))
}

fn main() {
    assert_eq!(parse_tlv(&[0x0A, 0x02, 0x11, 0x22, 0xFF]), Some((0x0A, &[0x11, 0x22][..], &[0xFF][..])));
    assert_eq!(parse_tlv(&[0x0A, 0x05, 0x11]), None);
    println!("tlv ok");
}
```

</details>

---

- التحليل الصفري النسخ (`&'a [u8]` + `split_at_checked`) يجمع أعلى سرعة مع انعدام `panic!` على مدخلات الشبكة.
- حدّد Endianness صراحةً (`from_be_bytes`/`from_le_bytes`) وافرض سقفًا (`MAX_PAYLOAD`) قبل أي تخصيص.
- لا تحوّل `&[u8]` إلى `&Struct` بـ `transmute`؛ استخدم القراءة الصريحة أو `zerocopy`.

**المصادر:** High Assurance Rust، Serde (`#[serde(borrow)]`)، The Rust Performance Book | **التالي:** [7.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار](02-classical-crypto-constant-time-and-zeroize.md)
