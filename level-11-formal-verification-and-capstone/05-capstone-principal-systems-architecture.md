# 11.5 مشروع التخرج المعماري (`Capstone Principal Systems & Security Architecture`)

مهندس النظم الرئيسي لا يبني ميزات متناثرة؛ بل يجمع طبقات المستويات الأحد عشر في **نظام مصغّر متكامل (`capstone_system`)** يفصل النواة النقية القابلة للبرهان الصوري (`protocol` + `queue` تحت `#![forbid(unsafe_code)]`) عن غلاف التشغيل غير المتزامن (`tokio` `service` بالضغط العكسي والإغلاق المنظّم)، ويخضعها جميعًا لطبقات تحقق متدرجة (`proptest` + `fuzz` + `Kani`).

## معمارية نظام التخرج المتكامل (`capstone_system`)

```text
  Untrusted Wire Bytes (&[u8])
               │
               ▼
  ┌──────────────────────────────────────────────────────────┐
  │ 1. protocol (Big-Endian Framed Codec, Zero-Panic)        │
  │    MAGIC("RL") | ver | kind | seq | len | Fletcher-16    │
  │    -> Rejects malformed/oversized input with explicit Err│
  └───────────────────────────┬──────────────────────────────┘
                              │ Validated Frame
                              ▼
  ┌──────────────────────────────────────────────────────────┐
  │ 2. queue (RingQueue<Frame, N>, Bounded FIFO Invariants)  │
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

### خريطة تقاطع المستويات الـ 11 داخل النظام

| المستوى | المكوّن في `capstone_system` | القرار الهندسي المطبَّق |
| --- | --- | --- |
| **L1–L2 الملكية والأنواع** | `FrameRef<'a>` و `Frame` و `ProtocolError` | فصل الاستعارة صفرية النسخ عن الملكية وتمثيل كل حالة خطأ بـ `enum` صريح |
| **L3 الهندسة والتنظيم** | تقسيم الوحدات في `level-11-verification` | حدود وحدات واضحة (`protocol` / `queue` / `service` / `fuzz`) ومثال تشغيل مستقل |
| **L4–L5 التزامن والخدمات** | `service::CapstoneService` | قفل قصير الأمد غير عابر لـ `.await` مع `tokio::sync::Notify` وضغط عكسي وإغلاق منظّم |
| **L6–L7 الأداء والسلامة** | `RingQueue<T, N>` و `encode_into` | تخزين ثابت السعة على المكدس بلا توسّع ذاكرة وبلا أي `unsafe` (`#![forbid(unsafe_code)]`) |
| **L8–L9 التشفير و `no_std`** | تخطيط السلك Big-Endian وفحص النزاهة | قابلية فصل المحلّل والطابور كنواة `core`-only، واستبدال مجموع التحقق بـ AEAD/PQC في الإنتاج |
| **L10–L11 التحصين والبرهان** | `fuzz` + `proptest` + `#[cfg(kani)]` | اختبار عشوائي حتمي للمدخلات المشوّهة، Oracle للطابور، وبرهان صوري محدود ضد `panic!` |

## مثال عملي: خط أنابيب مصغّر (`protocol -> RingQueue`) بلا `panic!`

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
    if [hdr[0], hdr[1]] != MAGIC { return Err(ProtoErr::BadMagic); }
    let seq = u16::from_be_bytes([hdr[2], hdr[3]]);
    let len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
    if len > MAX_PAYLOAD { return Err(ProtoErr::TooLarge); }
    let payload = rest.get(..len).ok_or(ProtoErr::Truncated)?;
    Ok(Frame { seq, payload })
}

struct RingQueue<T, const N: usize> {
    buf: [Option<T>; N],
    head: usize,
    tail: usize,
    len: usize,
}

impl<T, const N: usize> RingQueue<T, N> {
    fn new() -> Self {
        Self { buf: core::array::from_fn(|_| None), head: 0, tail: 0, len: 0 }
    }
    fn try_push(&mut self, item: T) -> Result<(), T> {
        if self.len == N { return Err(item); } // ضغط عكسي صريح عند الامتلاء
        self.buf[self.tail] = Some(item);
        self.tail = if self.tail + 1 == N { 0 } else { self.tail + 1 };
        self.len += 1;
        Ok(())
    }
    fn try_pop(&mut self) -> Option<T> {
        if self.len == 0 { return None; }
        let item = self.buf[self.head].take();
        self.head = if self.head + 1 == N { 0 } else { self.head + 1 };
        self.len -= 1;
        item
    }
}

fn main() {
    let wire_ok = [b'R', b'L', 0x00, 0x07, 0x00, 0x02, 0xAA, 0xBB];
    let frame = decode_frame(&wire_ok).expect("valid frame");
    assert_eq!(decode_frame(b"bad"), Err(ProtoErr::Truncated));

    let mut q: RingQueue<u16, 2> = RingQueue::new();
    assert_eq!(q.try_push(frame.seq), Ok(()));
    assert_eq!(q.try_push(8), Ok(()));
    assert_eq!(q.try_push(9), Err(9)); // رفض صريح بدل OOM أو panic!
    assert_eq!(q.try_pop(), Some(7));
    println!("capstone core ok: seq={} payload_len={}", frame.seq, frame.payload.len());
}
```

> **النظام الكامل القابل للتشغيل في المستودع:** استعرض الوحدات الإنتاجية الكاملة في حزمة [`level-11-verification`](../examples/level-11-verification/):
> - البروتوكول المؤطَّر ومجموع التحقق `Fletcher-16` وبراهين Kani: [`src/protocol.rs`](../examples/level-11-verification/src/protocol.rs)
> - الطابور الحلقي `RingQueue<T, N>` واختبار Oracle وبراهين Kani: [`src/queue.rs`](../examples/level-11-verification/src/queue.rs)
> - خدمة `Tokio` بالضغط العكسي والإغلاق المنظّم: [`src/service.rs`](../examples/level-11-verification/src/service.rs)
> - محرك الـ Fuzzing الحتمي وقالب `cargo-fuzz`: [`src/fuzz.rs`](../examples/level-11-verification/src/fuzz.rs)
> - المثال التنفيذي الشامل: [`examples/capstone_system.rs`](../examples/level-11-verification/examples/capstone_system.rs)
>
> شغّل الاختبارات والمثال عبر:
> `cargo test --locked --manifest-path examples/Cargo.toml -p level-11-verification`
> و `cargo run --locked --manifest-path examples/Cargo.toml -p level-11-verification --example capstone_system`.
>
> **مختبر بداية عملي (`Starter Lab`):** نفّذ `RingQueue<T, N>` ومحلّل ترويسة الإطار `parse_frame_header` من اختبارات فاشلة دون تبعيات خارجية في [`ex-11-invariants`](../exercises/ex-11-invariants/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-11-invariants`.

### خطأ قريب (Near-Miss)

```rust
use core::marker::PhantomData;
struct Unverified;
struct Verified;
struct SecureFrame<'a, S> { payload: &'a [u8], _s: PhantomData<S> }
impl<'a> SecureFrame<'a, Verified> { fn payload(&self) -> &'a [u8] { self.payload } }

// ❌ محاولة قراءة payload من إطار شبكة غير موثّق (Unverified)
fn main() {
    let raw = SecureFrame::<Unverified> { payload: b"untrusted", _s: PhantomData };
    println!("{:?}", raw.payload()); // خطأ ترجمة E0599: الدالة متاحة لحالة Verified فقط!
}
```

**لماذا يفشل؟** لأن `payload()` معرّفة حصريًا على `SecureFrame<'a, Verified>`؛ فيمنع المترجم ثغرة القراءة قبل التحقق (Use-Before-Verify) وقت الترجمة قبل وصول أي بايت إلى الخدمة.

## تشريح تواقيع Rust المتقدمة في نظام التخرج

تُحوّل التواقيع الستة التالية في `capstone_system` ضمانات السلامة (العمر، السعة، حالة البروتوكول، أمان الخيوط، ثبات العنوان في الذاكرة، وحدود البرهان) إلى عقود يُثبتها المترجم وقت البناء **بتكلفة تشغيلية صفرية**:

1. **الاستعارة صفرية النسخ وعمر الشريحة (`FrameRef<'a>` و `fn decode_frame(raw: &[u8]) -> Result<Frame<'_>, ProtoErr>`):**
   - المعامل `'a` يربط عمر الحقل `payload: &'a [u8]` بعمر شريحة الإدخال الأصلية؛ أي يستحيل أن يعيش الإطار المفكوك أطول من مخزن بايتات الشبكة `raw`.
   - الرمز `'_` في `Result<Frame<'_>, ProtoErr>` هو **عمر مُختصر (`Elided Lifetime`)** يُخبر المترجم صراحةً أن الإطار المُعاد يستعير من المدخل الوحيد `raw` دون نسخ أي بايت، بينما يُستخدم `Frame` المملوك (`Vec<u8>`) فقط عند عبور حدود الطابور ومهام `Tokio`.

2. **ثوابت التعميم (`RingQueue<T, const N: usize>`):**
   - `const N: usize` يُدمج السعة الثابتة داخل **النوع نفسه** وقت الترجمة (`buf: [Option<T>; N]`)، فيتحدد حجم الطابور بالكامل على المكدس بلا أي تخصيص على الكومة (`Heap`).
   - نتيجة ذلك أن `RingQueue<u16, 2>` و `RingQueue<u16, 4>` نوعان مختلفان تمامًا؛ لا يمكن خلطهما أو تجاوز السعة ديناميكيًا، وتعمل الحسابات الحلقية على `N` ثابت معروف للمترجم.

3. **بيانات الشبح (`PhantomData<State>` في `SecureFrame<'a, State>`):**
   - `PhantomData<State>` علامة صفرية الحجم (**`0` بايت** في الذاكرة وقت التشغيل) تُقنع المترجم بأن النوع يحمل معامِل الحالة `State` رغم عدم تخزين قيمة فعلية منه.
   - بها نُشفّر آلة الحالة داخل نظام الأنواع (`Unverified` -> `Verified`)؛ فتُرفض محاولة قراءة `payload()` قبل التحقق **وقت الترجمة** بلا أي حقل `bool` أو فحص شرطي وقت التشغيل.

4. **توقيع تشغيل العامل غير المتزامن (`F: FnMut(Frame) -> Fut + Send + 'static` و `Fut: Future<Output = ()> + Send`):**
   - **`FnMut(Frame) -> Fut`:** يسمح للمعالج بتعديل حالته الداخلية الملتقطة بين إطار وآخر وإرجاع `Future` يكتمل بقيمة `()`.
   - **`+ Send` (على `F` و `Fut`):** شرط إلزامي لمشغّل `Tokio` متعدد الخيوط (`Work-Stealing`)؛ لأن المهمة قد تبدأ على خيط وتستأنف بعد `.await` على خيط آخر، فلا بد أن يكون نقلها بين الخيوط آمنًا.
   - **`+ 'static` على قيد النوع (`T: 'static`):** **تصحيح خطأ شائع** — لا يعني «يعيش إلى الأبد في الذاكرة»، بل يعني أن المعالج **يمتلك بياناته بالكامل** (أو لا يحمل سوى مراجع `'static`)، وبالتالي يستحيل أن يحتوي مرجعًا مستعارًا من مكدس قد ينتهي قبل انتهاء مهمة `tokio::spawn`.

5. **التثبيت في الذاكرة (`Pin<&mut T>` و `tokio::pin!(notified)`):**
   - عند استدعاء `.await` أو `.enable()` على `Notify::notified()`، يبني المترجم آلة حالة غير متزامنة **ذاتية الإشارة (`Self-Referential`)** تُسجّل عقدة انتظار داخلية مرتبطة بعنوانها في الذاكرة؛ نقلها إلى عنوان آخر سيكسر المؤشر الداخلي (مؤشر معلّق).
   - `Pin<&mut T>` عقدٌ يمنع نقل القيمة من عنوانها في الذاكرة، وماكرو `tokio::pin!(notified)` يُخفي المتغير الأصلي ويُثبّته على **المكدس** بواجهة `Pin<&mut _>` بأمان تام دون كتابة `unsafe` ودون تكلفة تخصيص `Box::pin` على الكومة.

6. **تواقيع التحقق الصوري (`#[cfg(kani)]`, `#[kani::proof]`, `#[kani::unwind(N)]`):**
   - `#[cfg(kani)]` ترجمة شرطية تعزل وحدة البراهين تمامًا عن `cargo build` و `cargo test` العادية، فلا تدخل في الملف التنفيذي الإنتاجي ولا تتطلب وجود Kani عند البناء الاعتيادي.
   - `#[kani::proof]` يحدّد نقطة دخول البرهان الرمزي، بينما يضبط `#[kani::unwind(N)]` الحد الأقصى لفك الحلقات في **فحص النماذج المحدود (`Bounded Model Checking`)**؛ يجب أن يتجاوز `N` أقصى عدد لتكرارات الحلقة (مثل `#[kani::unwind(26)]` لفحص شرائح حتى `24` بايتًا)، ويكون البرهان قطعيًا ضمن هذا الحد.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نفصل `protocol` و `queue` عن `tokio` `service`؟** لأن **Kani** يُثبت غياب `panic!` وحفظ الثوابت على المحلّل والطابور في نطاق محدود بسرعة، بينما يختبر **Tokio** سلوك الضغط العكسي والإغلاق المنظّم، ويهاجم **Fuzzing** مسار الدمج الكامل ببايتات مشوّهة.
- **حدود كل أداة بصدق هندسي:** برهان **Kani** محدود بالعتبة `#[kani::unwind]` وحجم المدخلات المختار؛ ومجموع `Fletcher-16` يكشف التلف العرضي فقط ولا يُعدّ مصادقة تشفيرية (استبدله بـ AEAD/HMAC ومقارنة زمن ثابت في بيئة الإنتاج).
- **متى تتوقف عن هذا التعقيد؟** لا تبنِ طابورًا حلقيًا وبراهين صورية لسكربت عابر؛ خصّص هذا المستوى من الصرامة لحدود الشبكة، المحلّلات الثنائية، أنظمة الدفع، والبنية التحتية الحساسة.

## خطأ شائع

> **الخطأ:** استخدام قناة غير محدودة (`unbounded_channel`) أو تمرير شريحة الشبكة بفهرسة مباشرة `raw[..len]` ثم الاعتماد على اختبارات Happy-Path فقط.
> **التصحيح:** القناة غير المحدودة تحوّل بطء المستهلك إلى استنزاف ذاكرة (OOM)، والفهرسة المباشرة تحوّل حزمة خبيثة إلى `panic!` (DoS)؛ افرض سعة محدودة (`RingQueue<T, N>`) مع فحص حدود صريح (`split_at_checked` / `get`).

## توقّع النتيجة

في `CapstoneService`، إذا أُغلق النظام عبر `shutdown()` بينما يحتوي `RingQueue` على 3 إطارات مقبولة مسبقًا، ثم حاول منتِج إرسال إطار رابع، ماذا يحدث لكل من الإطارات الثلاثة والإطار الرابع؟

```rust
#[derive(Debug, PartialEq, Eq)]
enum Admission { Accepted, ShuttingDown }

fn admit(closed: bool) -> Admission {
    if closed { Admission::ShuttingDown } else { Admission::Accepted }
}

fn main() {
    let buffered = 3usize;
    let late_submit = admit(true);
    println!("late={late_submit:?}, drained={buffered}");
}
```

<details>
<summary>تحقق من توقعك</summary>

يُرفض الإطار الرابع فورًا بـ **`ShuttingDown`**، ويوقظ النظام أي منتِج متوقف على الضغط العكسي، ثم يواصل العامل استهلاك وتفريغ الإطارات الثلاثة المقبولة مسبقًا بالكامل قبل الخروج — **بلا جمود (`Deadlock`) وبلا فقدان صامت**.

</details>

## تحدي التخرج المعماري (Principal Systems Capstone)

اكتب دالة `encode_and_push(seq: u16, payload: &[u8], q: &mut Vec<u16>, cap: usize) -> Result<(), &'static str>` تفرض ثلاث قواعد متكاملة دون `panic!`:
1. ترفض أي حمولة يتجاوز طولها `16` بايت بـ `Err("payload too large")`.
2. ترفض الإدراج إذا بلغ الطابور `q.len() >= cap` بـ `Err("backpressure: full")`.
3. تُدرج `seq` في `q` وتعيد `Ok(())` فقط عند اجتياز الفحصين، ثم تحقق من جميع الحالات الثلاث في `main`.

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

fn main() {
    let mut q = Vec::new();
    assert_eq!(encode_and_push(1, &[0u8; 17], &mut q, 2), Err("payload too large"));
    assert_eq!(encode_and_push(1, b"ok", &mut q, 2), Ok(()));
    assert_eq!(encode_and_push(2, b"ok", &mut q, 2), Ok(()));
    assert_eq!(encode_and_push(3, b"ok", &mut q, 2), Err("backpressure: full"));
    assert_eq!(q, vec![1, 2]);
    println!("capstone admission invariants verified");
}
```

</details>

---

- المعمارية عالية الموثوقية تجمع **بروتوكولًا بلا `panic!`** + **طابورًا محدود السعة بضغط عكسي** + **خدمة `Tokio` بإغلاق منظّم** + **تحققًا متدرجًا (`proptest` + `fuzz` + `Kani`)**.
- فصل النواة النقية (`protocol` و `queue`) عن غلاف التشغيل غير المتزامن هو ما يجعل البرهان الصوري والـ Fuzzing عمليين وسريعين.
- هذه الدورة **خارطة طريق منظّمة** وليست نهاية المطاف؛ لترسيخ الإتقان واصل القراءة في *High Assurance Rust* و *The Rustonomicon* و *Rust Atomics and Locks* مع بناء أنظمة حقيقية واختبارها.

**المصادر:** High Assurance Rust، Rust for Rustaceans، Kani Docs، Tokio Docs، Writing an OS in Rust | **السابق:** [11.4 تصميم الثوابت الموجَّه بالبرهان](04-proof-oriented-invariant-design.md) | **التالي:** [خريطة الدورة الكاملة](../README.md)
