# 12.5 مشروع التخرج المعماري (`Capstone Principal Systems & Security Architecture`)

مهندس النظم الرئيسي لا يبني ميزات متناثرة؛ بل يجمع طبقات المستويات الاثني عشر في **نظام مصغّر متكامل (`capstone_system`)** يفصل النواة النقية القابلة للبرهان الصوري (`protocol` + `queue` تحت `#![forbid(unsafe_code)]`) عن غلاف التشغيل غير المتزامن (`tokio` `service` بالضغط العكسي والإغلاق المنظّم)، ويخضعها جميعًا لطبقات تحقق متدرجة (`proptest` + `fuzz` + `Kani`).

**خريطة الدرس:** نبدأ بمعمارية نظام التخرج المتكامل (`capstone_system`) الذي يربط المستويات الاثني عشر، ثم نؤسّس لتراكيب النواة النقية (`Frame<'a>` / `'_`، `split_at_checked`، و `const N: usize` مع `core::array::from_fn`) قبل بناء خط الأنابيب المصغّر (`protocol -> BoundedStack`)، ثم نفكّك تواقيع الخدمة المتقدمة (`Send`/`Sync`، `Pin`، `Typestate`، و `Kani`) قبل تحدي التخرج المعماري.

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
  │ 2. queue (RingQueue<Frame, N> — examples/level-12-verification)│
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

### خريطة تقاطع المستويات الـ 12 داخل النظام

| المستوى | المكوّن في `capstone_system` | القرار الهندسي المطبَّق |
| --- | --- | --- |
| **L1–L2 الملكية والأنواع** | `FrameRef<'a>` و `Frame` و `ProtocolError` | فصل الاستعارة صفرية النسخ عن الملكية وتمثيل كل حالة خطأ بـ `enum` صريح |
| **L3 الهندسة والتنظيم** | تقسيم الوحدات في `level-12-verification` | حدود وحدات واضحة (`protocol` / `queue` / `service` / `fuzz`) ومثال تشغيل مستقل |
| **L4–L5 التزامن والخدمات** | `service::CapstoneService` | قفل قصير الأمد غير عابر لـ `.await` مع `tokio::sync::Notify` وضغط عكسي وإغلاق منظّم |
| **L6 أمن الويب والتطبيقات (`OWASP`)** | `protocol::decode_frame` و `CapstoneService` | حدود دفاعية صارمة للمدخلات المشوّهة وغير الموثوقة، سقف حجم الحمولة (`MAX_PAYLOAD_LEN`)، وضغط عكسي ضد هجمات حجب الخدمة (`DoS`) |
| **L7–L8 السلامة والأداء** | `RingQueue<T, N>` (`examples/level-12-verification/src/queue.rs`) و `encode_into` | تخزين ثابت السعة على المكدس بلا توسّع ذاكرة وبلا أي `unsafe` (`#![forbid(unsafe_code)]`) |
| **L9–L10 التشفير و `no_std`** | تخطيط السلك Big-Endian وفحص النزاهة | قابلية فصل المحلّل والطابور كنواة `core`-only، واستبدال مجموع التحقق بـ AEAD/PQC في الإنتاج |
| **L11–L12 التحصين والبرهان** | `fuzz` + `proptest` + `#[cfg(kani)]` | اختبار عشوائي حتمي للمدخلات المشوّهة، Oracle للطابور، وبرهان صوري محدود ضد `panic!` |

## التأسيس التدريجي للنواة النقية (من سالب المطلق): الأعمار الصفرية و `Const Generics` مع `from_fn`

قبل قراءة خط الأنابيب المصغّر (`protocol -> BoundedStack`)، لنبنِ التراكيب الثلاثة التي تضمن صفر نسخ وصفر تخصيص كومة وصفر `panic!`:

### اللبنة 1: الاستعارة صفرية النسخ (`Frame<'a>` و `'_`) والفصل الآمن بـ `split_at_checked`

يحمل `Frame<'a>` شريحة مستعارة `payload: &'a [u8]` من مخزن السلك دون نسخ، ويربط العمر المختصر **`'_`** عمر الناتج تلقائيًا بـ `raw` فيمنع أي مؤشر معلّق (`E0597`). كما تُعيد **`split_at_checked`** القيمة `Option` بدل إطلاق `panic!` عند الحزم المبتورة:

```rust
struct MiniFrame<'a> { payload: &'a [u8] }

fn split_header(raw: &[u8]) -> Option<MiniFrame<'_>> {
    let (_hdr, rest) = raw.split_at_checked(2)?;
    Some(MiniFrame { payload: rest })
}

fn main() {
    assert_eq!(split_header(b"RLok").unwrap().payload, b"ok");
    assert!(split_header(b"R").is_none());
}
```

### اللبنة 2: التعميم بالثوابت (`const N: usize`) لحجز سعة ثابتة على المكدس

عند تمرير `const N: usize` يصبح حجم المصفوفة جزءًا من هوية النوع، فيُحجز المخزن على المكدس بسعة قصوى معروفة وقت الترجمة بلا أي توسّع في الكومة (`Heap`):

```rust
struct FixedSlots<const N: usize> { used: usize }

impl<const N: usize> FixedSlots<N> {
    fn can_push(&self) -> bool { self.used < N }
}

fn main() {
    let s = FixedSlots::<2> { used: 1 };
    assert!(s.can_push());
}
```

### اللبنة 3: تهيئة مصفوفة لأنواع غير `Copy` عبر `core::array::from_fn`

الصيغة `[None; N]` تنسخ القيمة الأولى `N` مرة وتشترط `Option<T>: Copy`، بينما الإطارات الإنتاجية تملك `Vec<u8>` أو `String` (ليست `Copy`). تُنشئ **`core::array::from_fn(|_| None)`** كل خانة مستقلة بلا اشتراط `Copy` أو `Default`:

```rust
fn empty_slots<T, const N: usize>() -> [Option<T>; N] {
    core::array::from_fn(|_| None)
}

fn main() {
    let mut slots: [Option<String>; 2] = empty_slots();
    slots[0] = Some(String::from("frame-1"));
    assert_eq!(slots[0].as_deref(), Some("frame-1"));
}
```

الآن نجمع اللبنات الثلاث في خط الأنابيب المصغّر (`decode_frame` + `BoundedStack<T, N>`) بلا `panic!` وبلا `unsafe`:

## مثال عملي: خط أنابيب مصغّر (`protocol -> BoundedStack`) بلا `panic!`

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

struct BoundedStack<T, const N: usize> {
    slots: [Option<T>; N],
    top: usize,
}

impl<T, const N: usize> BoundedStack<T, N> {
    fn new() -> Self {
        Self { slots: core::array::from_fn(|_| None), top: 0 }
    }
    fn push(&mut self, item: T) -> Result<(), T> {
        if self.top == N { return Err(item); } // ضغط عكسي صريح عند الامتلاء (يشمل N == 0)
        self.slots[self.top] = Some(item);
        self.top += 1;
        Ok(())
    }
    fn pop(&mut self) -> Option<T> {
        if self.top == 0 { return None; }
        self.top -= 1;
        self.slots[self.top].take()
    }
}

fn main() {
    let wire_ok = [b'R', b'L', 0x00, 0x07, 0x00, 0x02, 0xAA, 0xBB];
    let frame = decode_frame(&wire_ok).expect("valid frame");
    assert_eq!(decode_frame(b"bad"), Err(ProtoErr::Truncated));

    let mut stack: BoundedStack<u16, 2> = BoundedStack::new();
    assert_eq!(stack.push(frame.seq), Ok(()));
    assert_eq!(stack.push(8), Ok(()));
    assert_eq!(stack.push(9), Err(9)); // رفض صريح بدل OOM أو panic!
    assert_eq!(stack.pop(), Some(8));
    assert_eq!(stack.pop(), Some(7));
    println!("capstone core ok: seq={} payload_len={}", frame.seq, frame.payload.len());
}
```

**الحزمة المرجعية القابلة للتشغيل (للمقارنة بعد إكمال `ex-12-invariants`):** استعرض الوحدات الإنتاجية الكاملة في [`level-12-verification`](../examples/level-12-verification/):

- البروتوكول المؤطَّر ومجموع التحقق `Fletcher-16` وبراهين Kani: [`src/protocol.rs`](../examples/level-12-verification/src/protocol.rs)
- الطابور الحلقي `RingQueue<T, N>` واختبار Oracle وبراهين Kani: [`src/queue.rs`](../examples/level-12-verification/src/queue.rs)
- خدمة `Tokio` بالضغط العكسي والإغلاق المنظّم: [`src/service.rs`](../examples/level-12-verification/src/service.rs)
- محرك الـ Fuzzing الحتمي وقالب `cargo-fuzz`: [`src/fuzz.rs`](../examples/level-12-verification/src/fuzz.rs)
- المثال التنفيذي الشامل: [`examples/capstone_system.rs`](../examples/level-12-verification/examples/capstone_system.rs)
- مواصفات التحقق الاستنتاجي (`Verus`/`Creusot`) وسكربت التحقق الموحّد: [`formal/`](../examples/level-12-verification/formal/) و [`verify_formal.sh`](../examples/level-12-verification/verify_formal.sh)
- **التشغيل:** شغّل `./examples/level-12-verification/verify_formal.sh` أو مباشرةً `cargo test --locked --manifest-path examples/Cargo.toml -p level-12-verification` و`cargo run --locked --manifest-path examples/Cargo.toml -p level-12-verification --example capstone_system`.
- **مختبر البداية وتحدي الإنجاز غير المحلول (ابدأ هنا أولًا):** نفّذ `RingQueue<T, N>` ومحلّل ترويسة الإطار `parse_frame_header` وتحدي الإنجاز المعماري `src/milestone.rs` (دفتر الثوابت المختوم + `DrainQueue`) وملفات `drills/` الأربعة في [`ex-12-invariants`](../exercises/ex-12-invariants/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants`.

### خطأ قريب (Near-Miss)

```rust
struct Frame<'a> {
    seq: u16,
    payload: &'a [u8],
}

fn decode_frame(raw: &[u8]) -> Option<Frame<'_>> {
    let payload = raw.get(6..)?;
    Some(Frame { seq: u16::from_be_bytes([raw[2], raw[3]]), payload })
}

// ❌ إرجاع إطار صفري النسخ Frame<'a> يستعير من مخزن شبكة محلي ينتهي عمره بنهاية النطاق
fn main() {
    let frame = {
        let wire = vec![b'R', b'L', 0x00, 0x07, 0x00, 0x02, 0xAA, 0xBB];
        decode_frame(&wire).unwrap() // خطأ ترجمة E0597: `wire` does not live long enough
    };
    println!("seq={} payload={:?}", frame.seq, frame.payload);
}
```

**لماذا يفشل؟** لأن `decode_frame(&wire)` تعيد `Frame<'_>` يستعير شريحة `payload: &'a [u8]` مباشرةً من `wire` دون نسخ؛ وعند خروج `wire` من النطاق يُحرَّر المخزن، فيمنع المترجم (`E0597`) ثغرة الاستخدام بعد التحرير (`Use-After-Free`) وقت الترجمة — ولهذا تحوّل `capstone_system` (في `examples/level-12-verification`) الإطار إلى `Frame` مملوك (`Vec<u8>`) قبل إدراجه في `RingQueue` أو نقله إلى مهام `Tokio`.

## تفكيك التواقيع والتراكيب المعقّدة في كود التخرج

يعتمد كود مشروع التخرج على عقودٍ يفرضها مترجم Rust وقت الترجمة **بتكلفة تشغيلية صفرية** — ولا يوجد لها مقابل مباشر في لغات مثل Java أو Python أو Go أو C#؛ كل تركيب منها يحل خطرًا محددًا في الذاكرة أو التزامن أو البرهان الصوري:

| التركيب في كود التخرج | أين يظهر؟ | العقد من المبادئ الأولى |
| --- | --- | --- |
| `'a` و `'_` و `T: 'a` / `T: 'static` | `FrameRef<'a>`، `spawn`، `Error::source` | تحديد حدود بقاء المراجع داخل النوع لمنع المؤشرات المعلّقة عبر الخيوط والمكدس |
| `const N: usize` و `from_fn` | `BoundedStack<T, const N: usize>` أعلاه، و `RingQueue<T, const N: usize>` / `CapstoneService<const N: usize>` في `examples/level-12-verification` | إدماج السعة الثابتة داخل النوع نفسه لتخصيص مصفوفة بلا `Heap` وبلا اشتراط `Copy` |
| `Send` و `Sync` | `spawn<F, Fut>`، `Arc<SharedState<N>>` | وسمان آليان يضمنان أمان نقل الملكية (`Send`) أو مشاركة المراجع (`Sync`) بين خيوط النظام |
| `FnMut(Frame) -> Fut` | `CapstoneService::spawn<F, Fut>` | فصل نوع الدالة المغلقة `F` عن نوع آلة الحالة غير المتزامنة `Fut` التي تُعيدها |
| `Pin` و `tokio::pin!` | `enqueue_with` وعامل `service.rs` | تثبيت عنوان `Future` في الذاكرة ومنع نقله بعد تسجيله في قائمة الانتظار لمنع سباق `Lost Wakeup` |
| `PhantomData<fn() -> S>` + `mod sealed` | أنماط `Typestate` في الدورة (مثل `VerifiedTx<State>` في `level-12-verification` و `SecureFrame<'a, S>` في `level-10-nostd`) | علامة صفرية الحجم (`0` بايت) تربط حالة النوع المختومة بالمترجم بلا تكلفة تشغيل ودون تسرّب `!Send`/`!Sync` |
| `#[kani::proof]` / `unwind` / `any` / `assume` | `protocol.rs` و `queue.rs` | تحويل الدالة إلى معادلة منطقية تثبت خلوّها من `panic!` لكل المدخلات ضمن حدّ معيّن |

### 1. قيود الأعمار المتقدمة على الأنواع (`T: 'a` و `T: 'static` في `CapstoneService`)

- **الانتقال من `FrameRef<'a>` المستعار إلى `Frame` المملوك:** في `protocol.rs` يعيد التوقيع `pub fn decode_frame(input: &[u8]) -> Result<(FrameRef<'_>, usize), ProtocolError>` إطارًا مستعارًا خلف بانيين مفحوصين (`Frame::new` و `FrameRef::new`) لضمان `MAX_PAYLOAD_LEN` وقت البناء، ثم يُحوَّل إلى `Frame` مملوك (`Vec<u8>`) عند عبور حدود الطابور ومهام `Tokio`.
- **الفرق بين قيد النوع `T: 'a` وقيد النوع `T: 'static`:**
  - `T: 'a` يعني: «أي مرجع محتوى داخل `T` يظل صالحًا طوال العمر `'a` على الأقل».
  - `T: 'static` يعني: «النوع `T` **لا يحتوي على أي مراجع قصيرة العمر** (كل ما بداخله مملوك مثل `Vec<u8>` و `Frame` و `Arc<...>`، أو مراجع ثابتة لعمر البرنامج)».
- **تصحيح شائع:** `F: 'static` في `CapstoneService::spawn` **لا يعني** أن الدالة أو بياناتها «تعيش إلى الأبد» أو أنها متغير عام (`global`)؛ بل يعني أنه يجوز لمهمة `tokio::spawn` امتلاكها والبقاء حيّة بعد انتهاء إطار المكدس الذي أنشأها، ثم إسقاطها فور انتهاء المهمة. بالمثل، `Option<&(dyn std::error::Error + 'static)>` في `ServiceError::source` يضمن أن الخطأ الداخلي لا يستعير مراجع مؤقتة قد تموت قبل عرض الخطأ.

### 2. `Send + Sync` وتوقيع `CapstoneService::spawn<F, Fut>`

```rust,ignore
// [خارجي: مقتطف توقيع من examples/level-12-verification (يتطلب tokio)]
pub fn spawn<F, Fut>(config: ServiceConfig, mut handler: F) -> Self
where
    F: FnMut(Frame) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
```

- **`Send` مقابل `Sync`:**
  - **`T: Send`** تعني أنه آمن **نقل ملكية** قيمة من `T` من خيط إلى آخر (شرط إلزامي لمجدول `Tokio` متعدد الخيوط `Work-Stealing` حيث قد تبدأ المهمة على خيط وتُستأنف بعد `.await` على خيط آخر).
  - **`T: Sync`** تعني أنه آمن **مشاركة مرجع `&T`** بين عدة خيوط بالتوازي (`T: Sync` تكافئ رياضيًا `&T: Send`).
  - في `examples/level-12-verification/src/service.rs`: يفصل `SharedState<N>` بين `lifecycle: AtomicU8` وعدادات `ServiceCounters` (`AtomicU64` خالية من القفل + `queued_len: AtomicUsize`) وبين القفل الضيّق `queue: Mutex<RingQueue<Frame, N>>` لمشاركة الحالة عبر `Arc<SharedState<N>>` (`Send + Sync`). أما `MutexGuard` فهو **`!Send`**، ولذلك يُسقَط صراحة (`drop(queue)` أو بنهاية النطاق `{ ... }`) قبل أي `.await`.
- **لماذا معاملان عامّان `F` و `Fut` في `spawn`؟** كل كتلة `async move { ... }` في Rust تولّد نوعًا مخفيًا فريدًا (آلة حالة تنفّذ `Future`). لذلك نفصل العقد إلى شرطين:
  1. `F: FnMut(Frame) -> Fut + Send + 'static`: دالة قابلة للاستدعاء المتكرر وتعديل حالتها الملتقطة (`FnMut`) مع كل `Frame` مملوك، وقابلة للنقل إلى مهمة الخلفية (`Send + 'static`).
  2. `Fut: Future<Output = ()> + Send`: آلة الحالة التي يعيدها `handler(frame)` يجب أن تكون `Send` كي يتمكن `Tokio` من استئنافها على أي خيط بعد نقاط `.await`.

### 3. التثبيت في الذاكرة (`Pin`) واستدعاء `tokio::pin!(notified)`

```rust,ignore
// [خارجي: مقتطف من service.rs داخل examples/level-12-verification (يتطلب tokio)]
let notified = self.shared.space_available.notified();
tokio::pin!(notified);
notified.as_mut().enable();
```

- **من المبادئ الأولى:** في Rust يمكن نقل أي قيمة في الذاكرة (`memcpy`) افتراضيًا. لكن `Notified` في `Tokio` (وكثيرًا من الـ `Future` ذاتية الإشارة `Self-Referential`) يسجّل **عنوانه الفعلي في الذاكرة** داخل قائمة انتظار داخلية (`Intrusive List`)؛ لو نُقل بعد التسجيل لأصبح العنوان المسجّل مؤشرًا معلّقًا!
- **ماذا يفعل `Pin<&mut T>`؟** يفرض عقدًا على مستوى النوع يمنع نقل `T` من عنوانه في الذاكرة حتى لحظة إسقاطه (`Drop`) — وهو يثبّت القيمة في مكانها على المكدس بأمان دون كتابة `unsafe` ودون تكلفة تخصيص `Box::pin` على الكومة (`Heap`).
- **لماذا هذه الأسطر الثلاثة بالترتيب في `service.rs`؟** الماكرو `tokio::pin!(notified)` يُخفي المتغير الأصلي ويثبّته على المكدس ويعيد ربطه بنوع `Pin<&mut Notified>`، ثم `notified.as_mut().enable()` يعيد استعارة التثبيت ويسجّل المنتظر في القائمة **قبل** تحرير الـ `Mutex`؛ بذلك إذا فرّغ العامل خانةً وأطلق `notify_one()` في اللحظة التالية، لا يضيع الإشعار أبدًا (منع سباق `Lost Wakeup`).

### 4. `VerifiedTx<State>` ونمط `Sealed Typestate` ودورة الإغلاق المنظّم (`Graceful Drain`)

- يُطبّق المشروع الختامي (`level-12-verification`) آلة حالة المعاملات `VerifiedTx<State>` بعقد `Typestate` المختوم المشروح بالكامل في [الدرس 12.4](04-proof-oriented-invariant-design.md):
  - **`PhantomData<fn() -> S>` (`0` بايت):** يُشبع خطأ المعامل غير المستخدَم `E0392` مع الحفاظ على التغاير الطردي (`Covariance`) دون ملكية لـ `S`، فلا يُفعّل قيود `dropck` ولا يُسرّب `!Send`/`!Sync` إلى مهام `Tokio` أو طوابير التخرج.
  - **`mod sealed { pub trait Sealed {} }` + حقل علامة خاص `()`:** يمنع أي شيفرة خارجية من تنفيذ سمة الحالة لنوع مزوّر أو بناء حالة `Committed(())` مباشرةً (`E0423` لهيكل الصف، مقابل `E0451` للهياكل المسماة `{ .. }`)، فيفرض تسلسل التحقق والاعتماد وقت الترجمة بصفر كلفة تشغيل.
- وتُغلق خدمة التخرج (`CapstoneService`) مسار التشغيل بدورة حياة صريحة تمنع الجمود (`Deadlock`) وفقدان الإطارات المقبولة عبر `WorkerExitGuard` (`Drop` Guard) عند تعثّر العامل:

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

### 5. تواقيع البرهان الصوري (`Kani`)

```rust,ignore
// [أداة: يتطلب cargo-kani — الملف الكامل في examples/level-12-verification]
#[cfg(kani)]
mod verification {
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

- **`#[cfg(kani)]`:** ترجمة شرطية تعزل الوحدة تمامًا عن `cargo build` و `cargo test` العادية، فلا تدخل في الملف التنفيذي الإنتاجي ولا تتطلب وجود Kani عند البناء الاعتيادي.
- **`#[kani::proof]`:** نقطة دخول لمدقّق النماذج المحدود (`Bounded Model Checking`) يحوّل الدالة إلى صيغة رياضية (`SMT/SAT`) بدل تشغيل عينات محدودة.
- **`kani::any()` مقابل الاختبار العشوائي:** لا تولّد قيمة عشوائية واحدة؛ بل تنشئ **متغيرًا رمزيًا يمثّل جميع تركيبات البتات الممكنة دفعة واحدة** (مثل كل $2^{192}$ حالة للمصفوفة `[u8; 24]`).
- **`kani::assume(cond)` مقابل `assert!(cond)`:** `assume` تقيّد مجال المدخلات المسموح بها (شرط مسبق يُستبعد ما خالفه)، بينما `assert!` خاصية يجب أن تصح لكل الحالات وإلا يقدّم Kani مثالًا مضادًا (`Counterexample`).
- **`#[kani::unwind(26)]`:** يحدد الحد الأقصى لتفكيك الحلقات (`Loop Unwinding`) كي ينتهي البرهان (هنا لمصفوفة `[u8; 24]` تمرّر `decode_frame` إلى `fletcher16` ترويسة `header_prefix` بطول `10` بايتات بالإضافة إلى ما يصل إلى `12` بايت حمولة (`24 - HEADER_LEN`) بمجموع `22` بايتًا كحد أقصى — أي `22` دورة + هامش لشرط التوقف داخل `#[kani::unwind(26)]`)؛ ويكون البرهان قطعيًا ضمن هذا الحد، وإذا أمكن لحلقة تجاوزه ينبّهك Kani بأن البرهان غير مكتمل.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نفصل `protocol` و `queue` عن `tokio` `service`؟** لأن **Kani** يُثبت غياب `panic!` وحفظ الثوابت على المحلّل والطابور في نطاق محدود بسرعة، بينما يختبر **Tokio** سلوك الضغط العكسي والإغلاق المنظّم، ويهاجم **Fuzzing** مسار الدمج الكامل ببايتات مشوّهة.
- **حدود كل أداة بصدق هندسي:** برهان **Kani** محدود بالعتبة `#[kani::unwind]` وحجم المدخلات المختار؛ ومجموع `Fletcher-16` يكشف التلف العرضي فقط ولا يُعدّ مصادقة تشفيرية (استبدله بـ AEAD/HMAC ومقارنة زمن ثابت في بيئة الإنتاج).
- **متى تتوقف عن هذا التعقيد؟** لا تبنِ طابورًا حلقيًا وبراهين صورية لسكربت عابر؛ خصّص هذا المستوى من الصرامة لحدود الشبكة، المحلّلات الثنائية، أنظمة الدفع، والبنية التحتية الحساسة.

## خطأ شائع

> **الخطأ:** استخدام قناة غير محدودة (`unbounded_channel`) أو تمرير شريحة الشبكة بفهرسة مباشرة `raw[..len]` ثم الاعتماد على اختبارات Happy-Path فقط.
> **التصحيح:** القناة غير المحدودة تحوّل بطء المستهلك إلى استنزاف ذاكرة (OOM)، والفهرسة المباشرة تحوّل حزمة خبيثة إلى `panic!` (DoS)؛ افرض سعة محدودة (`BoundedStack<T, N>` أعلاه، أو `RingQueue<T, N>` في `examples/level-12-verification`) مع فحص حدود صريح (`split_at_checked` / `get`).

## توقّع النتيجة

في `CapstoneService` (`examples/level-12-verification`)، إذا أُغلق النظام عبر `shutdown()` بينما يحتوي `RingQueue` على 3 إطارات مقبولة مسبقًا، ثم حاول منتِج إرسال إطار رابع، ماذا يحدث لكل من الإطارات الثلاثة والإطار الرابع؟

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
- صُمِّم هذا المرجع ليكون **بديلًا مرجعيًا تامًا ومستقلًا** يجمع المبادئ الأولى والتحقق الآلي والمختبرات الإنتاجية، بينما تبقى *High Assurance Rust* و *The Rustonomicon* و *Rust Atomics and Locks* **مراسي توثيق وتحقق معيارية** إلى جانب بناء الأنظمة الحقيقية واختبارها.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [Rust for Rustaceans](https://rust-for-rustaceans.com/)، [Kani Docs](https://model-checking.github.io/kani/)، [Tokio Docs](https://tokio.rs/tokio/tutorial)، [Writing an OS in Rust](https://os.phil-opp.com/) | **السابق:** [12.4 تصميم الثوابت الموجَّه بالبرهان](04-proof-oriented-invariant-design.md) | **التالي:** [خريطة الدورة الكاملة](../README.md) | **الدليل:** [دليل المستوى](./README.md)
