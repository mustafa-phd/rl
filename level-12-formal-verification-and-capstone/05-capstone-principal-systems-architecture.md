# 12.5 مشروع التخرج المعماري (`Capstone Principal Systems & Security Architecture`)

مهندس النظم الرئيسي لا يبني ميزات متناثرة؛ بل يجمع طبقات المستويات الاثني عشر في **نظام مصغّر متكامل (`capstone_system`)** يفصل النواة النقية القابلة للبرهان الصوري (`protocol` + `queue` تحت `#![forbid(unsafe_code)]`) عن غلاف التشغيل غير المتزامن (`tokio` `service` بالضغط العكسي والإغلاق المنظّم)، ويخضعها جميعًا لطبقات تحقق متدرجة (`proptest` + `fuzz` + `Kani`).

**خريطة الدرس:** برنامج عملي قصير يجمع فك الإطار والضغط العكسي في خط أنابيب واحد ← فكّ الإطارات الصفري للنسخ (`Frame<'a>` و `split_at_checked`) ← المخزن المحدود على المكدس (`BoundedStack<T, const N>` و `from_fn`) ← دورة الإغلاق المنظّم والتفريغ (`Graceful Shutdown`) ← ملحق التحصين المتقدّم للإنتاج (مخطط النظام وخريطة L1–L12، عقود `CapstoneService`، قوائم النشر والمراقبة، ومعيار اعتماد الفريق الأحمر).

## مثال عملي: خط أنابيب تخرج مصغّر (فكّ إطار + ضغط عكسي بلا `panic!`)

قبل أي مخططات معمارية، لنشغّل نواة مصغّرة تجمع أول قاعدتين في نظام التخرج: فكّ ترويسة إطار بطول 6 بايتات عبر `split_at_checked` بلا `panic!`، ثم فرض سقف سعة صريح (**الضغط العكسي — `Backpressure`**، أي رفض المدخلات الجديدة عند الامتلاء بدل استنزاف الذاكرة):

```rust
#![forbid(unsafe_code)]
fn admit_frame(raw: &[u8], q: &mut Vec<u16>, cap: usize) -> Result<u16, &'static str> {
    let (hdr, rest) = raw.split_at_checked(6).ok_or("truncated")?;
    ([hdr[0], hdr[1]] == *b"RL").then_some(()).ok_or("bad_magic")?;
    let seq = u16::from_be_bytes([hdr[2], hdr[3]]);
    let len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
    rest.get(..len).ok_or("truncated")?;
    (q.len() < cap).then_some(()).ok_or("full")?;
    q.push(seq);
    Ok(seq)
}
let mut q = Vec::new();
let ok = admit_frame(b"RL\x00\x07\x00\x02\xAA\xBB", &mut q, 1);
println!("ok={ok:?}, full={:?}, q={q:?}", admit_frame(b"RL\x00\x08\x00\x00", &mut q, 1));
// ok=Ok(7), full=Err("full"), q=[7]
```

شاهد كيف عالجت النواة الحالتين معًا: الإطار الصالح قُبل (`Ok(7)`), والإطار الزائد بعد امتلاء السعة رُفض بضغط عكسي صريح (`Err("full")`) — بصفر `unsafe` وصفر `panic!`. الآن نفصّل كل طبقة وحدها.

---

## 1. طبقة البروتوكول (`protocol`): فكّ الترميز صفري النسخ بلا `panic!`

عند قراءة بايتات غير موثوقة من الشبكة، نريد هدفين متكاملين:
- **استعارة صفرية النسخ (`Zero-Copy Borrowing`):** يحمل `Frame<'a>` شريحة مستعارة `payload: &'a [u8]` من مخزن السلك مباشرةً دون نسخ؛ والرمز **`'_`** (**عمر مُختصر `Elided Lifetime`**) في `Result<Frame<'_>, ProtoErr>` يربط عمر الناتج تلقائيًا بـ `raw` فيمنع أي مؤشر معلّق (`E0597`).
- **فهرسة مغلقة على الفشل (`Fail-Closed Slicing`):** نستخدم `split_at_checked(HEADER_LEN)` و `rest.get(..len)` بدل الفهرسة المباشرة `raw[..len]` التي تطلق `panic!` (ثغرة حجب خدمة `DoS`) عند الحزم المبتورة.

```rust
#![forbid(unsafe_code)]

const MAGIC: [u8; 2] = *b"RL";
const HEADER_LEN: usize = 6;
const MAX_PAYLOAD: usize = 64;

#[derive(Debug, PartialEq, Eq)]
enum ProtoErr { Truncated, BadMagic, TooLarge }

#[derive(Debug, PartialEq, Eq)]
struct Frame<'a> { seq: u16, payload: &'a [u8] }

fn decode_frame(raw: &[u8]) -> Result<Frame<'_>, ProtoErr> {
    let (hdr, rest) = raw.split_at_checked(HEADER_LEN).ok_or(ProtoErr::Truncated)?;
    if [hdr[0], hdr[1]] != MAGIC {
        return Err(ProtoErr::BadMagic);
    }
    let seq = u16::from_be_bytes([hdr[2], hdr[3]]);
    let len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
    if len > MAX_PAYLOAD {
        return Err(ProtoErr::TooLarge);
    }
    let payload = rest.get(..len).ok_or(ProtoErr::Truncated)?;
    Ok(Frame { seq, payload })
}

let wire_ok = [b'R', b'L', 0x00, 0x07, 0x00, 0x02, 0xAA, 0xBB];
let frame = decode_frame(&wire_ok).expect("valid frame");
assert_eq!(decode_frame(b"bad"), Err(ProtoErr::Truncated));
println!("decoded frame: seq={} payload_len={}", frame.seq, frame.payload.len());
// decoded frame: seq=7 payload_len=2
```

---

## 2. طبقة الطابور المحدود (`queue`): `Const Generics` و `core::array::from_fn`

بدل استخدام قناة غير محدودة تنمو حتى نفاد الذاكرة (`OOM`)، نحجز مخزنًا ثابت السعة على المكدس عبر `const N: usize`. لكن لماذا نستخدم **`core::array::from_fn(|_| None)`** بدل `[None; N]`؟

لأن `[None; N]` تنسخ القيمة الأولى `N` مرة وتشترط `Option<T>: Copy`، بينما الإطارات الإنتاجية ليست `Copy` (سواء حملت `String` أم `FixedBuf<MAX_PAYLOAD_LEN>` من `stack-buf-primitives` في `examples/level-12-verification`). تبني `from_fn` كل خانة مستقلة وتعمل حتى عند `N == 0`:

```rust
#![forbid(unsafe_code)]

struct BoundedStack<T, const N: usize> {
    slots: [Option<T>; N],
    top: usize,
}

impl<T, const N: usize> BoundedStack<T, N> {
    fn new() -> Self {
        Self { slots: core::array::from_fn(|_| None), top: 0 }
    }
    fn push(&mut self, item: T) -> Result<(), T> {
        if self.top == N {
            // ضغط عكسي صريح (يشمل N == 0)
            return Err(item);
        }
        self.slots[self.top] = Some(item);
        self.top += 1;
        Ok(())
    }
    fn pop(&mut self) -> Option<T> {
        if self.top == 0 {
            return None;
        }
        self.top -= 1;
        self.slots[self.top].take()
    }
}

let mut stack: BoundedStack<String, 2> = BoundedStack::new();
assert_eq!(stack.push(String::from("f-1")), Ok(()));
assert_eq!(stack.push(String::from("f-2")), Ok(()));
assert_eq!(stack.push(String::from("f-3")), Err(String::from("f-3")));
assert_eq!(stack.pop().as_deref(), Some("f-2"));
println!("bounded stack backpressure verified");
// bounded stack backpressure verified
```

---

## 3. طبقة الخدمة (`service`): دورة الإغلاق المنظّم (`Graceful Shutdown`)

تُغلق خدمة التخرج (`CapstoneService` في `examples/level-12-verification/src/service.rs`) مسار التشغيل بدورة حياة صريحة تمنع الجمود (`Deadlock`) وفقدان الإطارات المقبولة، وتستعين بحارس إسقاط (`WorkerExitGuard` عبر `Drop`) لإيقاظ المنتظرين فور تعثّر العامل:

```text
  آلة حالة الإغلاق المنظّم والتفريغ (Graceful Shutdown / Drain):

  [Running] ── submit() ──► RingQueue (examples/level-12-verification، سعة N، ضغط عكسي BackpressureFull)
      │
      ├── shutdown() ──► [Draining]  (يرفض الجديد بـ ShuttingDown + يوقظ المنتظرين)
      │                      │
      │                      └── يفرّغ الطابور بترتيب FIFO حتى len == 0 ──► [Stopped]
      │
      └── Worker panic / Drop (WorkerExitGuard) ──► [WorkerExited] (إغلاق وإيقاظ فوري)
```

**الحزمة المرجعية القابلة للتشغيل (للمقارنة بعد إكمال `ex-12-invariants`):** استعرض الوحدات الكاملة في [`level-12-verification`](../examples/level-12-verification/):

- البروتوكول المؤطَّر بحمولة مكدّسة `FixedBuf<MAX_PAYLOAD_LEN>` (من `stack-buf-primitives`) ومجموع `Fletcher-16` وبراهين Kani: [`src/protocol.rs`](../examples/level-12-verification/src/protocol.rs)
- الطابور الحلقي `RingQueue<T, N>` واختبار Oracle وبراهين Kani: [`src/queue.rs`](../examples/level-12-verification/src/queue.rs)
- خدمة `Tokio` بالضغط العكسي والإغلاق المنظّم وصفر تخصيص كومة داخل قفل `submit_raw`: [`src/service.rs`](../examples/level-12-verification/src/service.rs) و[`tests/allocation_budgets.rs`](../examples/level-12-verification/tests/allocation_budgets.rs)
- نواة الحساب وضغط RLE وآلة الحالة `VerifiedTx` وبراهين Kani: [`src/math_rle.rs`](../examples/level-12-verification/src/math_rle.rs)، [`src/tx.rs`](../examples/level-12-verification/src/tx.rs)، و[`src/kani_proofs.rs`](../examples/level-12-verification/src/kani_proofs.rs)
- محرك الـ Fuzzing الحتمي وقالب `cargo-fuzz`: [`src/fuzz.rs`](../examples/level-12-verification/src/fuzz.rs)
- المثال التنفيذي الشامل: [`examples/capstone_system.rs`](../examples/level-12-verification/examples/capstone_system.rs)
- مواصفات التحقق الاستنتاجي وسكربت التحقق الموحّد: [`formal/`](../examples/level-12-verification/formal/) و [`verify_formal.sh`](../examples/level-12-verification/verify_formal.sh)
- **مختبر البداية وتحدي الإنجاز غير المحلول (ابدأ هنا أولًا):** نفّذ `RingQueue<T, N>` و `parse_frame_header` وتحدي الإنجاز `src/milestone.rs` (دفتر الثوابت المختوم + `DrainQueue`) وملفات `drills/` الأربعة في [`ex-12-invariants`](../exercises/ex-12-invariants/src/lib.rs).

### خطأ قريب (Near-Miss)

عند فك ترميز إطار صفري النسخ (`Frame<'_>`) داخل نطاق محلي ثم محاولة إخراجه بعد تحرير مخزن البايتات الأصلي `wire`، يتدخّل مدقّق الاستعارة لمنع `Use-After-Free` وقت الترجمة:

```rust
struct Frame<'a> { seq: u16, payload: &'a [u8] }

fn decode_frame(raw: &[u8]) -> Option<Frame<'_>> {
    let payload = raw.get(6..)?;
    Some(Frame { seq: u16::from_be_bytes([raw[2], raw[3]]), payload })
}

// ❌ إرجاع إطار صفري النسخ يستعير من مخزن شبكة محلي ينتهي عمره بنهاية النطاق
let frame = {
    let wire = vec![b'R', b'L', 0x00, 0x07, 0x00, 0x02, 0xAA, 0xBB];
    decode_frame(&wire).unwrap() // خطأ ترجمة E0597: `wire` does not live long enough
};
println!("seq={} payload={:?}", frame.seq, frame.payload);
```

**لماذا يفشل؟** `decode_frame(&wire)` تعيد `Frame<'_>` يستعير `payload` من `wire` دون نسخ؛ وعند خروج `wire` يُحرَّر المخزن، فيمنع المترجم (`E0597`) الاستخدام بعد التحرير.

لذلك تحوّل `capstone_system` (في `examples/level-12-verification`) الإطار إلى `Frame` مملوك يخزّن الحمولة داخل `FixedBuf<MAX_PAYLOAD_LEN>` على المكدّس ويعرضها عبر `payload(&self) -> &[u8]`، فيتجنّب `ServiceHandle::submit_raw` أي تخصيص كومة أثناء حيازة قفل الطابور `MutexGuard`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نفصل `protocol` و `queue` عن `tokio` `service`؟** لأن **Kani** يُثبت غياب `panic!` وحفظ الثوابت على المحلّل والطابور بسرعة، بينما يختبر **Tokio** الضغط العكسي والإغلاق المنظّم، ويهاجم **Fuzzing** مسار الدمج ببايتات مشوّهة.
- **حدود كل أداة بصدق هندسي:** برهان **Kani** محدود بعتبة `#[kani::unwind]`؛ ومجموع `Fletcher-16` يكشف التلف العرضي فقط ولا يُعدّ مصادقة تشفيرية (استبدله بـ AEAD/HMAC ومقارنة ثابتة الزمن في الإنتاج).
- **متى تتوقف عن هذا التعقيد؟** خصّص هذا المستوى من الصرامة لحدود الشبكة، المحلّلات الثنائية، أنظمة الدفع، والبنية التحتية الحساسة — لا لسكربت عابر.

## خطأ شائع

> **الخطأ:** استخدام قناة غير محدودة (`unbounded_channel`) أو فهرسة مباشرة `raw[..len]` مع اختبارات Happy-Path فقط.
> **التصحيح:** القناة غير المحدودة تحوّل بطء المستهلك إلى `OOM`، والفهرسة المباشرة تحوّل حزمة خبيثة إلى `panic!` (`DoS`)؛ افرض سعة محدودة وفحص حدود صريح (`split_at_checked` / `get`).

## توقّع النتيجة

في `CapstoneService` (`examples/level-12-verification`)، إذا أُغلق النظام عبر `shutdown()` بينما يحتوي `RingQueue` على 3 إطارات مقبولة مسبقًا، ثم حاول منتِج إرسال إطار رابع، ماذا يحدث لكل من الإطارات الثلاثة والإطار الرابع؟

```rust
#[derive(Debug, PartialEq, Eq)]
enum Admission { Accepted, ShuttingDown }

fn admit(closed: bool) -> Admission {
    if closed { Admission::ShuttingDown } else { Admission::Accepted }
}

let buffered = 3usize;
let late_submit = admit(true);
println!("late={late_submit:?}, drained={buffered}");
```

<details>
<summary>تحقق من توقعك</summary>

يُرفض الإطار الرابع فورًا بـ **`ShuttingDown`**، ويوقظ النظام أي منتِج متوقف على الضغط العكسي، ثم يواصل العامل تفريغ الإطارات الثلاثة المقبولة مسبقًا بالكامل قبل الخروج — **بلا جمود وبلا فقدان صامت**.

</details>

## تحدي التخرج المعماري (Principal Systems Capstone)

اكتب دالة `encode_and_push(seq: u16, payload: &[u8], q: &mut Vec<u16>, cap: usize) -> Result<(), &'static str>` ترفض أي حمولة أكبر من `16` بايت بـ `Err("payload too large")`، وترفض عند `q.len() >= cap` بـ `Err("backpressure: full")`، وتُدرج `seq` عند اجتياز الفحصين، ثم تحقق من جميع الحالات الثلاث.

<details>
<summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]

fn encode_and_push(
    seq: u16,
    payload: &[u8],
    q: &mut Vec<u16>,
    cap: usize,
) -> Result<(), &'static str> {
    if payload.len() > 16 {
        return Err("payload too large");
    }
    if q.len() >= cap {
        return Err("backpressure: full");
    }
    q.push(seq);
    Ok(())
}

let mut q = Vec::new();
assert_eq!(encode_and_push(1, &[0u8; 17], &mut q, 2), Err("payload too large"));
assert_eq!(encode_and_push(1, b"ok", &mut q, 2), Ok(()));
assert_eq!(encode_and_push(2, b"ok", &mut q, 2), Ok(()));
assert_eq!(encode_and_push(3, b"ok", &mut q, 2), Err("backpressure: full"));
assert_eq!(q, vec![1, 2]);
println!("capstone admission invariants verified");
// capstone admission invariants verified
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

يجمع هذا الملحق المرجع المعماري الكامل لمشروع التخرج: مخطط النظام، مصفوفة تتبّع المستويات L1–L12، عقود `CapstoneService` (`T: 'static` و `Send`/`Sync` و `Pin` و `Kani`)، قائمة النشر والمراقبة، ومعيار اعتماد الفريق الأحمر (`Red-Team Sign-Off`).

### 1. مخطط `capstone_system` ومصفوفة تتبّع المستويات (L1–L12)

يتتبّع المخطط التالي رحلة البايتات غير الموثوقة عبر الطبقات الأربع للنظام المرجعي في `examples/level-12-verification`:

```text
  Untrusted Wire Bytes (&[u8])
               │
               ▼
  ┌──────────────────────────────────────────────────────────┐
  │ 1. protocol (Big-Endian Framed Codec, Zero-Panic)        │
  │    MAGIC("RL") | ver | kind | seq | len | Fletcher-16    │
  └───────────────────────────┬──────────────────────────────┘
                              │ Validated Frame
                              ▼
  ┌──────────────────────────────────────────────────────────┐
  │ 2. queue (RingQueue<Frame, N> — examples/level-12)       │
  │    len <= N, safe wrap-around, N == 0 safe, Err(item)    │
  └───────────────────────────┬──────────────────────────────┘
                              │ Explicit Backpressure / Notify
                              ▼
  ┌──────────────────────────────────────────────────────────┐
  │ 3. service (Tokio CapstoneService + ServiceHandle)       │
  │    RejectWhenFull | WaitWithTimeout + Graceful Shutdown  │
  └───────────────────────────┬──────────────────────────────┘
                              │
         ┌────────────────────┼────────────────────┐
         ▼                    ▼                    ▼
   [proptest]        [fuzz (in-crate &       [Kani Proofs]
   Roundtrip &        cargo-fuzz template)]   #[cfg(kani)]
   VecDeque Oracle    Zero-panic streams      protocol & queue
```

| المستوى | المكوّن في `capstone_system` | القرار الهندسي المطبَّق |
| --- | --- | --- |
| **L1–L2 الملكية والأنواع** | `FrameRef<'a>` و `Frame` و `ProtocolError` | فصل الاستعارة صفرية النسخ عن الملكية المكدّسة (`FixedBuf<MAX_PAYLOAD_LEN>`) وتمثيل الأخطاء بـ `enum` |
| **L3 الهندسة والتنظيم** | تقسيم وحدات `level-12-verification` | حدود وحدات واضحة (`math_rle`/`tx`/`kani_proofs`/`protocol`/`queue`/`service`/`fuzz`) |
| **L4–L5 التزامن والخدمات** | `service::CapstoneService` | قفل قصير غير عابر لـ `.await` بصفر تخصيص كومة داخل `submit_raw` مع `Notify` وضغط عكسي وإغلاق منظّم |
| **L6 أمن التطبيقات (`OWASP`)** | `protocol::decode_frame` و `CapstoneService` | حدود دفاعية للمدخلات المشوّهة وسقف `MAX_PAYLOAD_LEN` ضد `DoS` |
| **L7–L8 السلامة والأداء** | `RingQueue<T, N>` (`examples/level-12-verification`) و `encode_into` | تخزين ثابت السعة على المكدس تحت `#![forbid(unsafe_code)]` |
| **L9–L10 التشفير و `no_std`** | تخطيط Big-Endian وفحص النزاهة | نواة قابلة لـ `core`-only واستبدال المجموع بـ AEAD/PQC في الإنتاج |
| **L11–L12 التحصين والبرهان** | `fuzz` + `proptest` + `#[cfg(kani)]` | اختبار عشوائي حتمي، Oracle للطابور، وبرهان صوري محدود |

### 2. عقود التزامن والتثبيت والبرهان في `CapstoneService`

- **قيود الأعمار (`T: 'a` مقابل `T: 'static`):** `F: 'static` في `spawn` لا يعني أن البيانات تعيش للأبد، بل أنها **لا تحتوي مراجع قصيرة العمر** فتستطيع مهمة `tokio::spawn` امتلاكها وإسقاطها عند الانتهاء.
- **`Send + Sync` وتوقيع `spawn<F, Fut>`:** `T: Send` يضمن أمان النقل بين خيوط مجدول `Tokio`، و `T: Sync` يضمن أمان مشاركة `&T` عبر `Arc<SharedState<N>>`. يُسقَط `MutexGuard` (`!Send`) صراحةً قبل أي `.await`:

```rust
// [خارجي: توقيع من examples/level-12-verification/src/service.rs (يتطلب tokio)]
use core::future::Future;

fn spawn_contract<Frame, ServiceConfig, F, Fut>(
    _config: ServiceConfig,
    mut _handler: F,
) where
    F: FnMut(Frame) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let _ = &mut _handler;
}
```

- **التثبيت (`Pin`) ومنع `Lost Wakeup`:** يسجّل `Notified` عنوانه في قائمة داخلية؛ لذا يثبّته `tokio::pin!(notified)` على المكدس ويفعّله `notified.as_mut().enable()` **قبل** تحرير الـ `Mutex` لمنع ضياع الإشعار:

```rust
// [خارجي: نمط منع Lost Wakeup في examples/level-12-verification/src/service.rs (يتطلب tokio)]
async fn wait_for_space(space_available: &tokio::sync::Notify) {
    let notified = space_available.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    notified.await;
}
```

- **حزمة برهان Kani لمحلّل البروتوكول (`decode_frame`):** تثبت عدم وقوع `panic!` لأي شريحة مشوّهة حتى 24 بايتًا (بحدّ `#[kani::unwind(26)]` يغطّي 22 بايتًا كحد أقصى في `fletcher16` زائد هامش الخروج):

```rust
// [أداة: يتطلب cargo-kani — الملف الكامل في examples/level-12-verification/src/protocol.rs]
#[cfg(kani)]
mod verification {
    use super::decode_frame;

    #[kani::proof]
    #[kani::unwind(26)]
    fn prove_protocol_decode_never_panics() {
        let buf: [u8; 24] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let _ = decode_frame(&buf[..len]);
    }
}
```

### 3. قوائم التحقق للإنتاج والمراقبة ومعيار اعتماد الفريق الأحمر (`Red-Team Sign-Off`)

| البوابة | معيار القبول قبل الإطلاق الإنتاجي | أمر التحقق |
| --- | --- | --- |
| **البناء والانضباط** | صفر تحذيرات تحت `#![forbid(unsafe_code)]` و `-D warnings` | `cargo clippy --all-targets -- -D warnings` |
| **الخصائص والعشوائية** | اجتياز `proptest` + `fuzz` + حفظ بذور `proptest-regressions/` | `cargo test --locked --manifest-path examples/Cargo.toml -p level-12-verification` |
| **البرهان الصوري** | نجاح `Kani` و `Verus` و `Creusot` بلا `UNREACHABLE` مريبة | `./examples/level-12-verification/verify_formal.sh --strict` |
| **المراقبة والضغط العكسي** | عدّادات ذرية (`accepted`/`rejected`/`drained`) وتنبيه عند تشبّع الطابور | مراجعة `ServiceCounters` وسجلات `tracing` المهيكَلة |
| **اعتماد الفريق الأحمر** | مصادقة `HMAC-SHA256`/AEAD بمقارنة ثابتة الزمن، حدود `MAX_PAYLOAD_LEN`، وتصفير `ZeroizeOnDrop` | مراجعة `DomainHmacVerifier` واختبارات حجب الخدمة |

---

- المعمارية عالية الموثوقية تجمع **بروتوكولًا بلا `panic!`** + **طابورًا محدود السعة بضغط عكسي** + **خدمة `Tokio` بإغلاق منظّم** + **تحققًا متدرجًا (`proptest` + `fuzz` + `Kani`)**.
- فصل النواة النقية (`protocol` و `queue`) عن غلاف التشغيل غير المتزامن هو ما يجعل البرهان الصوري والـ Fuzzing عمليين وسريعين.
- صُمِّم هذا المرجع ليكون **بديلًا مرجعيًا تامًا ومستقلًا** يجمع المبادئ الأولى والتحقق الآلي والمختبرات الإنتاجية، بينما تبقى *High Assurance Rust* و *The Rustonomicon* و *Rust Atomics and Locks* **مراسي توثيق وتحقق معيارية** إلى جانب بناء الأنظمة الحقيقية واختبارها.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [Rust for Rustaceans](https://rust-for-rustaceans.com/)، [Kani Docs](https://model-checking.github.io/kani/)، [Tokio Docs](https://tokio.rs/tokio/tutorial)، [Writing an OS in Rust](https://os.phil-opp.com/) | **السابق:** [12.4 تصميم الثوابت الموجَّه بالبرهان](04-proof-oriented-invariant-design.md) | **التالي:** [خريطة الدورة الكاملة](../README.md) | **الدليل:** [دليل المستوى](./README.md)
