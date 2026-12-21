# 8.1 البروتوكولات الثنائية والتحليل الصفري النسخ (Zero-Copy Parsing)

تحليل حزم الشبكة بأمان وسرعة عالية يعتمد على **استعارة الشرائح `&'a [u8]` مباشرةً من مخزن الاستقبال** دون تخصيص `Vec`/`String` لكل حقل، مع **تأطير صريح على تدفّق TCP عبر `read_exact` ومهل قراءة/كتابة** وفحص صارم للحدود (`MAX_PAYLOAD`) وترتيب البايتات (**Big-Endian**) يمنع أي `panic!` أو هجوم حجب خدمة (DoS).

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

## تطبيق عملي على TCP (`std::net`)

TCP هو **تدفّق بايتات مستمر** بلا حدود للرسائل؛ قد تصل حزمة واحدة مجزّأةً على عدة قراءات. لذلك نقرأ الترويسة (4 بايت) عبر `Read::read_exact`، ونتحقق من `len <= MAX_PAYLOAD` **قبل أي تخصيص**، ثم نقرأ الحمولة داخل مخزن قابل لإعادة الاستخدام مع ضبط `set_read_timeout` و`set_write_timeout` وتحديد سقف للاتصالات:

```rust
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

const MAX_PAYLOAD: u16 = 1024;
const MAX_CONNS: usize = 2; // سقف اتصالات يمنع استنزاف الخيوط/المقابس
const IO_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, PartialEq)]
struct Frame<'a> { version: u8, flags: u8, payload: &'a [u8] }

#[derive(Debug, PartialEq)]
enum ParseError { Truncated, UnsupportedVersion(u8), PayloadTooLarge(u16) }

fn parse_frame<'a>(input: &'a [u8]) -> Result<(Frame<'a>, &'a [u8]), ParseError> {
    let (hdr, rest) = input.split_at_checked(4).ok_or(ParseError::Truncated)?;
    if hdr[0] != 1 { return Err(ParseError::UnsupportedVersion(hdr[0])); }
    let len = u16::from_be_bytes([hdr[2], hdr[3]]);
    if len > MAX_PAYLOAD { return Err(ParseError::PayloadTooLarge(len)); }
    let (payload, tail) = rest.split_at_checked(len as usize).ok_or(ParseError::Truncated)?;
    Ok((Frame { version: hdr[0], flags: hdr[1], payload }, tail))
}

fn read_bounded_frame(stream: &mut TcpStream, buf: &mut Vec<u8>) -> io::Result<()> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr)?; // ينتظر اكتمال 4 بايت حتى لو تجزّأت عبر TCP
    if hdr[0] != 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported protocol version"));
    }
    let len = u16::from_be_bytes([hdr[2], hdr[3]]);
    if len > MAX_PAYLOAD {
        // رفض فوري قبل أي resize/تخصيص ذاكرة (حماية من OOM DoS)
        return Err(io::Error::new(io::ErrorKind::InvalidData, "payload exceeds MAX_PAYLOAD"));
    }
    buf.clear();
    buf.extend_from_slice(&hdr);
    buf.resize(4 + len as usize, 0);
    stream.read_exact(&mut buf[4..])?; // قراءة طول الحمولة بدقة في المخزن المعاد استخدامه
    Ok(())
}

fn main() -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?; // منفذ محلي مؤقت بلا تعارض
    let addr = listener.local_addr()?;

    let server = thread::spawn(move || -> io::Result<()> {
        let mut buf = Vec::new();
        for conn in listener.incoming().take(MAX_CONNS) {
            let mut stream = conn?;
            stream.set_read_timeout(Some(IO_TIMEOUT))?;
            stream.set_write_timeout(Some(IO_TIMEOUT))?;
            if read_bounded_frame(&mut stream, &mut buf).is_ok() {
                if let Ok((frame, _)) = parse_frame(&buf) {
                    assert_eq!(frame.payload, b"ok!");
                    stream.write_all(b"ACK")?;
                }
            }
        }
        Ok(())
    });

    // عميل 1: يرسل إطارًا صالحًا على دفعتين لمحاكاة تجزئة TCP
    let mut c1 = TcpStream::connect(addr)?;
    c1.set_read_timeout(Some(IO_TIMEOUT))?;
    c1.set_write_timeout(Some(IO_TIMEOUT))?;
    c1.write_all(&[0x01, 0x04])?;
    c1.write_all(&[0x00, 0x03, b'o', b'k', b'!'])?;
    let mut ack = [0u8; 3];
    c1.read_exact(&mut ack)?;
    assert_eq!(&ack, b"ACK");

    // عميل 2: يرسل ترويسة بطول يتجاوز MAX_PAYLOAD (2048 > 1024) فتُرفض قبل التخصيص
    let mut c2 = TcpStream::connect(addr)?;
    c2.set_write_timeout(Some(IO_TIMEOUT))?;
    c2.write_all(&[0x01, 0x00, 0x08, 0x00])?;
    drop(c2);

    server.join().expect("server thread panicked")?;
    println!("tcp framing ok");
    Ok(())
}
```

> **تطبيق عملي قابل للتشغيل:** جرّب محلّل الإطارات الصفري النسخ (`parse_frame` / `parse_tlv`) وتأطير TCP المحلي مع رفض التجاوز قبل التخصيص في [`src/framing.rs`](../examples/level-08-crypto-pqc/src/framing.rs) ضمن حزمة [`level-08-crypto-pqc`](../examples/level-08-crypto-pqc/) عبر:
> `cargo test --manifest-path examples/Cargo.toml -p level-08-crypto-pqc`

### خطأ قريب: `stream.read` واحدة دون تأطير أو مهلة

```rust
// ❌ [runtime] قراءة واحدة بـ stream.read تنكسر عند تجزئة TCP، وغياب المهلة يعلّق الخادم
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;

fn main() {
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
}
```

**لماذا يفشل؟** `stream.read` تعيد أي عدد متاح من البايتات فورًا (`2` بايت هنا) ولا تعرف حدود رسالتك؛ كما أن ترك المقبس بلا `set_read_timeout`/`set_write_timeout` يسمح لعميل بطيء أو صامت بتجميد الخيط إلى ما لا نهاية (**Slowloris**).

## مكدّس الشبكة من المنظور العتادي والبرمجي

كل بايت يصل لمحلّلك يمر عبر طبقات متتالية في مكدّس الشبكة، وقاعدة السلك الذهبية هي: **ترتيب الشبكة (Network Byte Order) دائمًا Big-Endian**، وحجم الحزمة العتادي المعتاد (**MTU**) يقارب **1500 بايت** على Ethernet.

| الطبقة | المسؤولية | أثرها المباشر على كود Rust |
| --- | --- | --- |
| **IP (الطبقة 3)** | توجيه الحزم (`IPv4`/`IPv6`) ضمن **MTU** (~1500B) | تجاوز MTU يسبّب تجزئة (Fragmentation) تزيد الخسارة والتأخير |
| **المنافذ (`Ports`)** | توجيه الحركة للعملية الصحيحة (`443` HTTPS، `53` DNS، `0..65535`) | اربط `127.0.0.1:0` في الاختبارات لتجنّب تعارض المنافذ |
| **TCP مقابل UDP** | **TCP**: تدفّق بايتات موثوق بلا حدود رسائل؛ **UDP**: حزم مستقلة سريعة بلا ضمان تسليم | على TCP يلزم تأطير بـ `read_exact` ومهل I/O؛ وعلى UDP افحص اكتمال الحزمة |
| **TLS 1.3 / QUIC** | تشفير ومصادقة النقل (`rustls` / `quinn`) فوق TCP أو UDP | يمنع التنصّت والتلاعب قبل وصول البايتات لمحلّل البروتوكول |
| **الإطار الثنائي (`Frame`)** | ترويسة طول ثابت + حمولة بترتيب **Big-Endian** وسقف `MAX_PAYLOAD` | استخدم `from_be_bytes` و `split_at_checked` دائمًا |
| **DNS (الطبقة 7)** | ترجمة الأسماء لعناوين عبر UDP/TCP على المنفذ `53` | يزوّدك بعناوين `IP` قبل الاتصال، وقد يعود لـ TCP عند تجاوز حجم حزمة UDP |

```rust
// ✅ قراءة طول ترويسة الشبكة بترتيب Big-Endian الصريح (ثابت على كل المعالجات)
fn main() {
    let wire_len = [0x01u8, 0x00u8]; // 256 في Big-Endian
    assert_eq!(u16::from_be_bytes(wire_len), 256);
}
```

```rust
// ❌ [runtime] استخدام from_ne_bytes (Native Endian) يقرأ الطول خطأً على معالجات Little-Endian (x86/ARM)
fn main() {
    let wire_len = [0x01u8, 0x00u8]; // 256 على السلك (Big-Endian)
    let wrong = u16::from_ne_bytes(wire_len); // يقرأ 1 بدل 256 على x86_64/ARM64!
    assert_eq!(wrong, 256, "from_ne_bytes قرأ {wrong} بدل 256 بسبب اختلاف Endianness!");
}
```

## مقارنة طرق التحليل والتعامل مع البايتات

| الأسلوب | التخصيص (Heap) | خطر `panic!` أو التعليق | متى تستخدمه؟ |
| --- | --- | --- | --- |
| **`input.split_at_checked(n)`** + `from_be_bytes` | **صفر** | **معدوم** (يعيد `Option`) | محلّلات البروتوكولات الثنائية عالية الموثوقية |
| **`read_exact`** + فحص `MAX_PAYLOAD` + مهل I/O | مخزن واحد معاد استخدامه | **معدوم** (يرفض التجاوز والتباطؤ) | قراءة الإطارات من `TcpStream` بأمان إنتاجي |
| الفهرسة المباشرة `&input[..len]` أو `stream.read` بلا مهلة | صفر | **مرتفع** (`panic!` أو تجزئة/تعليق) | تجنّبه تمامًا على مدخلات ومقابس غير موثوقة! |
| `serde` مع `#[serde(borrow)]` / `zerocopy` / `nom` | صفر أو منخفض | منخفض مع حدود قصوى | بروتوكولات معقدة (HTTP/TLS/ASN.1/Protobuf) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `from_be_bytes` بدل `from_ne_bytes`؟** بروتوكولات الشبكة (TCP/IP, TLS, DNS) تعتمد **Big-Endian**؛ استخدام `from_ne_bytes` (Native Endian) يكسر التوافق بين معالجات Little-Endian (x86/ARM) و Big-Endian.
- **لماذا لا تكفي `stream.read` على TCP؟** TCP يضمن ترتيب البايتات لا حدود الإطارات؛ لذلك نُطوّق الرسالة بطول صريح ونقرأه بـ `read_exact`، مع `set_read_timeout` و`set_write_timeout` وسقف اتصالات لمنع التعليق واستنزاف الموارد.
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
    let (tag, len) = (hdr[0], hdr[1] as usize);
    let (val, tail) = rest.split_at_checked(len)?;
    Some((tag, val, tail))
}

fn read_checked(stream: &mut TcpStream, buf: &mut Vec<u8>) -> io::Result<()> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr)?;
    let len = u16::from_be_bytes([hdr[2], hdr[3]]);
    if len > MAX_PAYLOAD {
        return Err(io::Error::new(ErrorKind::InvalidData, "oversized payload"));
    }
    buf.resize(len as usize, 0);
    stream.read_exact(buf)
}

fn main() -> io::Result<()> {
    // 1) التحليل الصفري النسخ لـ TLV
    assert_eq!(parse_tlv(&[0x0A, 0x02, 0x11, 0x22, 0xFF]), Some((0x0A, &[0x11, 0x22][..], &[0xFF][..])));
    assert_eq!(parse_tlv(&[0x0A, 0x05, 0x11]), None);

    // 2) رفض ترويسة تتجاوز MAX_PAYLOAD على TCP محلي دون تخصيص ذاكرة
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let client = thread::spawn(move || -> io::Result<()> {
        let mut s = TcpStream::connect(addr)?;
        s.set_write_timeout(Some(Duration::from_millis(200)))?;
        s.write_all(&[0x01, 0x00, 0x01, 0x00]) // len = 256 > MAX_PAYLOAD (64)
    });

    let (mut peer, _) = listener.accept()?;
    peer.set_read_timeout(Some(Duration::from_millis(200)))?;
    let mut buf = Vec::new();
    let err = read_checked(&mut peer, &mut buf).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert_eq!(buf.capacity(), 0); // لم يُخصَّص أي بايت على الكومة!

    client.join().expect("client panicked")?;
    println!("tlv + bounded tcp ok");
    Ok(())
}
```

</details>

---

- التحليل الصفري النسخ (`&'a [u8]` + `split_at_checked`) يجمع أعلى سرعة مع انعدام `panic!` على مدخلات الشبكة.
- على مقابس `std::net`، استخدم `read_exact` للتأطير، وافحص `len <= MAX_PAYLOAD` قبل أي تخصيص، واضبط `set_read_timeout` و`set_write_timeout` دائمًا.
- حدّد Endianness صراحةً (`from_be_bytes`/`from_le_bytes`) ولا تحوّل `&[u8]` إلى `&Struct` بـ `transmute`؛ استخدم القراءة الصريحة أو `zerocopy`.

**المصادر:** High Assurance Rust، Serde (`#[serde(borrow)]`)، The Rust Performance Book | **السابق:** [7.6 ميزات إصدار Rust 2024 الحديثة](../level-07-unsafe-ffi-and-miri/06-rust-2024-edition-features.md) | **التالي:** [8.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار](02-classical-crypto-constant-time-and-zeroize.md)
