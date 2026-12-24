# 4.4 داخليات `async`/`Future`، `Pin`، والمنفّذات (Executors & Reactors)

دالة `async fn` في Rust لا تُنشئ خيطًا ولا تبدأ التنفيذ عند استدعائها؛ بل يحوّلها المترجم `rustc` وقت الترجمة إلى **آلة حالات تعاونية (Cooperative State Machine)** على هيئة `enum` مجهول يطبّق سمة **`Future`**، وتظلّ **كسولةً تمامًا (Lazy / Pull-based)** لا تُنجز عملية واحدة حتى يستدعي المنفّذ (**Executor**) دالة **`Future::poll(self: Pin<&mut Self>, cx: &mut Context<'_>)`** ويسجّل الـ **`Waker`** لدى مفاعل نظام التشغيل (**Reactor**).

**خريطة الدرس:** نفكّك أولًا كيف يحوّل `rustc` الدالة `async fn` إلى `enum` آلة حالات ونقارن كسل `Future` بـ JS `Promise` و Go Goroutines، ثم نشرح تشريح `Future::poll` والمراجع الذاتية و `Pin<&mut Self>` و `!Unpin`، ثم نربط دورة **Executor ↔ Reactor (`Waker` / `epoll`)** بمثال منفّذ حقيقي بلا دوران نشط (`0% CPU`)، ونختم بمخاطر الحجب والضغط العكسي (`Backpressure`).

---

## 1. آلة الحالات التعاونية: كيف يفكّك `rustc` دالة `async fn` ولماذا `Future` كسول؟

عندما تكتب دالة `async fn` تحتوي نقاط `.await`، يقوم المترجم `rustc` بتحويلها وقت الترجمة إلى:
1. دالة عادية تعيد نوعًا مجهولًا يطبّق `Future<Output = T>` (بصفر تخصيص على الكومة افتراضيًا).
2. **`enum` مجهول (State Machine)** يمثّل كل متغيّر (`variant`) فيه حالةَ التنفيذ عند نقطة `.await` محدّدة، ويخزّن **فقط المتغيرات المحلية الحية عبر تلك النقطة** مع الـ `Future` الفرعي الجاري انتظاره.

تأمّل الدالة التالية ذات نقطتَي `.await`:

```rust
// [خارجي: توضيح مفهومي لتحويل async fn قبل تفكيك rustc]
async fn read_header(tag: u16) -> u16 { tag }
async fn read_ack(len: u16) -> u16 { len }

async fn handshake_frame(client_nonce: u16) -> u16 {
    let tag = client_nonce ^ 0xA5A5;           // متغير محلي حيّ عبر نقطتَي .await
    let header_len = read_header(tag).await;   // نقطة التعليق 1
    let ack_mask = read_ack(header_len).await; // نقطة التعليق 2
    tag ^ ack_mask                             // نحتاج `tag` هنا -> يُحفظ داخل الـ enum!
}
```

قبل رؤية آلة الحالات الكاملة التي يولّدها `rustc`، نبني لبناتها خطوةً بخطوة من أبسط وحدة:

### أ) عقد الاستطلاع: `Future::poll` و `Poll::Pending` مقابل `Poll::Ready`

كل قيمة تطبّق `Future` تُستطلَع عبر دالة **`Future::poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output>`**. إذا لم يجهز العمل بعد تعيد **`Poll::Pending`** وتنتظر إيقاظًا؛ وإذا اكتمل تعيد **`Poll::Ready(val)`** مرةً واحدة أخيرة.

### ب) التثبيت في الذاكرة (`Pin<&mut Self>` و `Unpin` و `std::pin::pin!`) وسياق الإيقاظ (`Waker::noop()`)

تطلب `poll` المستقبلَ مثبّتًا داخل **`Pin<&mut Self>`** لأن آلة الحالات قد تحمل مراجع داخلية لحقولها يفسدها النقل في الذاكرة. الأنواع العادية الخالية من المراجع الذاتية تطبّق سمة **`Unpin`** تلقائيًا فتتيح استخراج `&mut Self` بأمان عبر `self.get_mut()`، بينما يثبّت الماكرو **`std::pin::pin!(fut)`** أي `Future` على المكدّس بصفر تخصيص كومة.

لإجراء استطلاع يدوي في الاختبارات دون مفاعل حقيقي، نبني سياقًا خفيفًا عبر **`Context::from_waker(Waker::noop())`** ثم نستدعي `fut.as_mut().poll(&mut cx)`؛ حيث ينشئ `.as_mut()` مرجعًا مثبّتًا مؤقتًا صالحًا لجولة واحدة:

```rust
use std::future::{Future, ready};
use std::task::{Context, Poll, Waker};

let mut fut = std::pin::pin!(ready(42u16));
let mut cx = Context::from_waker(Waker::noop());
assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(42));
```

أما عندما تحتاج آلة الحالات إلى التعليق لخطوة واحدة قبل الإكمال، فإنها تعيد `Poll::Pending` في الجولة الأولى بعد تنبيه المنفّذ عبر `cx.waker().wake_by_ref()`، ثم تعيد `Poll::Ready` في الجولة الثانية:

```rust
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

struct OneYield(bool); // جميع حقوله Unpin -> يسمح بـ self.get_mut()
impl Future for OneYield {
    type Output = &'static str;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if !this.0 {
            this.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready("done")
        }
    }
}

let mut fut = std::pin::pin!(OneYield(false));
let mut cx = Context::from_waker(Waker::noop());
assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready("done"));
```

### ج) تجميع اللبنات في آلة حالات متعددة المراحل (`FrameHandshakeMachine`)

في التطبيقات الواقعية تمرّ الدالة غير المتزامنة بأكثر من نقطة `.await` متتالية، فيحتاج المترجم إلى `enum` يحفظ رقم المرحلة والمتغيرات الحية عبر كل نقطة تعليق فقط.

تُقرأ الحقول المشتركة بين المراحل (مثل `tag`) من المتغير المحفوظ داخل الحالة نفسها دون تخصيص إضافي على الكومة، ثم تُنقل إلى الحالة التالية عند جهوزية كل خطوة.

إليك ما يولّده `rustc` مكافئًا لدالة المصافحة `handshake_frame` ذات نقطتَي `.await` (قابلة للتشغيل والتحقق مباشرةً بـ `rustc`):

```rust
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

// تمثيل مكافئ لما يولّده rustc لدالة مصافحة إطار بروتوكول ذات نقطتَي .await
enum FrameHandshakeMachine {
    Init { client_nonce: u16 },
    WaitingHeader { tag: u16, header_arrived: bool },
    WaitingAck { tag: u16, header_len: u16, ack_arrived: bool },
    Closed,
}

impl Future for FrameHandshakeMachine {
    type Output = u16;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u16> {
        let this = self.get_mut(); // آمن لأن جميع الحقول هنا Unpin
        loop {
            match this {
                FrameHandshakeMachine::Init { client_nonce } => {
                    let tag = *client_nonce ^ 0xA5A5;
                    *this = FrameHandshakeMachine::WaitingHeader {
                        tag,
                        header_arrived: false,
                    };
                }
                FrameHandshakeMachine::WaitingHeader {
                    tag,
                    header_arrived,
                } => {
                    if !*header_arrived {
                        *header_arrived = true;
                        cx.waker().wake_by_ref(); // تنازل تعاوني بانتظار الترويسة
                        return Poll::Pending;
                    }
                    let header_len = (*tag & 0x00FF) + 16;
                    *this = FrameHandshakeMachine::WaitingAck {
                        tag: *tag,
                        header_len,
                        ack_arrived: false,
                    };
                }
                FrameHandshakeMachine::WaitingAck {
                    tag,
                    header_len,
                    ack_arrived,
                } => {
                    if !*ack_arrived {
                        *ack_arrived = true;
                        cx.waker().wake_by_ref(); // تنازل تعاوني بانتظار تأكيد الإطار
                        return Poll::Pending;
                    }
                    let session_token = *tag ^ *header_len;
                    *this = FrameHandshakeMachine::Closed;
                    return Poll::Ready(session_token);
                }
                FrameHandshakeMachine::Closed => {
                    panic!("FrameHandshakeMachine resumed after completion")
                }
            }
        }
    }
}

fn main() {
    // 1) بناء الـ Future كسول تمامًا: لا تنفيذ ولا تغيير حالة قبل أول poll
    let mut fut = std::pin::pin!(FrameHandshakeMachine::Init {
        client_nonce: 0x1234,
    });
    let mut cx = Context::from_waker(Waker::noop());

    assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending); // Init -> WaitingHeader
    assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending); // WaitingHeader -> WaitingAck
    assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(0xB730)); // 0xB791 ^ 0x00A1
    println!(
        "handshake state machine size={} bytes",
        std::mem::size_of_val(&*fut)
    );
    // handshake state machine size=6 bytes
}
```

**نتيجة معمارية حاسمة لحجم الـ `Future`:** حجم آلة الحالات (`std::mem::size_of_val(&fut)`) يساوي **حجم أكبر متغيّر (`variant`)** في الـ `enum` (وليس مجموع كل المتغيرات). أي مصفوفة ضخمة مثل `[u8; 8192]` تبقى حيةً عبر `.await` تُضخّم حجم الـ `Future` على المكدّس وتُنسخ عند تحريكه قبل التثبيت؛ لذلك تُقلّص المتغيرات الحية عبر `.await` أو تُنقل إلى `Box` عند ضخامتها.

### مقارنة الكسل (Lazy / Pull) مقابل التنفيذ الفوري (Eager / Push)

| المعيار | Rust `Future` (**كسول / Pull-based**) | JavaScript `Promise` (**فوري / Push-based**) | Go Goroutine (**فوري / Stackful**) |
| --- | --- | --- | --- |
| متى يبدأ التنفيذ؟ | **صفر عمل** عند البناء؛ لا يتحرك إلا عند أول `poll` | يبدأ **فورًا** بمجرد إنشاء الـ `Promise` | يبدأ **فورًا** بجدولته عبر `go fn()` |
| التخصيص الافتراضي | **صفر Heap** (`enum` مضمَّن على المكدّس أو داخل المهمة الأم) | تخصيص كائن `Promise` على الكومة + GC | مكدّس قابل للنمو (~2 KB مبدئيًا) + GC |
| تكلفة الإلغاء | إسقاط فوري (`drop(fut)`) يحرّر كل الموارد بـ RAII | يتطلب `AbortController` تعاونيًا يدويًا | يتطلب تمرير `context.Context` وفحصه يدويًا |
| التنازل عن المعالج | **تعاوني صريح** عند `.await` فقط | تعاوني عند `await` على حلقة الأحداث | استباقي تعاوني عبر نقاط فحص في Runtime |

> **حدود التشبيه:** تشبيه `Future` بـ «إطار مكدّس مُجمَّد» صحيح في أنه يحفظ المتغيرات المحلية ونقطة الاستئناف، **لكنه يتوقف** عند حقيقة أن Rust `Future` **عديم المكدّس (`Stackless`)**: لا يملك مكدّسًا منفصلًا، ولا يمكن استئنافه من عمق دالة متزامنة اعتباطية؛ الاستئناف لا يحدث إلا عند نقاط `.await` المعروفة وقت الترجمة.

---

## 2. تشريح `Future::poll`، المراجع الذاتية، و `Pin<&mut Self>` مقابل `!Unpin`

توقيع دالة الاستطلاع في المكتبة القياسية مضغوط بدقة هندسية مقصودة:

```rust
// [خارجي: توقيع السمة القياسية std::future::Future للتشريح]
pub trait Future {
    type Output;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output>;
}
```

- **`self: Pin<&mut Self>` (مستقبل مخصّص — Arbitrary Self Type):** يمنع استدعاء `.poll(cx)` مباشرةً على `F` أو `&mut F`؛ يجب أولًا تثبيت الـ `Future` في عنوان ذاكرة ثابت، ثم تمرير مقبض مثبّت في كل جولة عبر `fut.as_mut().poll(&mut cx)`.
- **`cx: &mut Context<'_>`:** غلاف يحمل مرجعًا إلى **`&Waker`** (`cx.waker()`)؛ عندما يعجز الـ `Future` عن الإكمال فورًا، يستنسخ هذا الـ `Waker` ويسجّله لدى الـ Reactor ليُوقظه فور جهوزية الحدث.
- **`Poll<Self::Output>`:** إمّا **`Poll::Ready(val)`** (انتهت آلة الحالات؛ يُحظر استطلاعها مجددًا)، أو **`Poll::Pending`** (علّقت آلة الحالات عند نقطة `.await` وتنتظر إيقاظ `Waker`).

### لماذا تصبح آلات حالات `.await` ذاتية المرجع (`Self-Referential`)؟

تأمّل دالة `async fn` تحجز مصفوفة محلية `buf` ثم تأخذ شريحة `&buf[..]` وتحتفظ بها عبر `.await`:

```text
قبل النقل في الذاكرة (العنوان 0x1000):
┌─────────────────────────────────────────────┐
│ StateMachine::Awaiting                      │
│   buf: [u8; 4] = b"rust"   @ 0x1000         │
│   slice_ptr: *const u8  ──► 0x1000 (صالح)   │
└─────────────────────────────────────────────┘

لو سُمح بنقل الهيكل بـ std::mem::swap إلى العنوان 0x2000:
┌─────────────────────────────────────────────┐
│ StateMachine::Awaiting                      │
│   buf: [u8; 4] = b"rust"   @ 0x2000         │
│   slice_ptr: *const u8  ──► 0x1000 (مؤشر معلّق / UB!) │
└─────────────────────────────────────────────┘
```

بمجرد أن تبدأ آلة الحالات التنفيذ (`poll`) وتُنشئ هذا المؤشر الداخلي، يصبح نقلها إلى عنوان جديد **سلوكًا غير معرَّف (`UB`)**. الحل في Rust بلا جامع قمامة (GC) وبلا فرض تخصيص Heap لكل `Future` هو دمج **`Pin<&mut T>`** مع سمة التمييز **`!Unpin`** (عبر `PhantomPinned`):

```rust
use std::cell::Cell;
use std::marker::PhantomPinned;
use std::pin::Pin;

// هيكل ذاتي المرجع (!Unpin): يربط مؤشرًا داخليًا بحقله `buf` بعد التثبيت فقط
struct SelfRefFrame {
    buf: [u8; 4],
    ptr_to_buf: Cell<*const u8>,
    _pin: PhantomPinned, // يجعل النوع !Unpin -> يمنع Pin::get_mut و std::mem::swap!
}

impl SelfRefFrame {
    fn new(data: [u8; 4]) -> Self {
        Self {
            buf: data,
            ptr_to_buf: Cell::new(std::ptr::null()), // لا يُربط قبل التثبيت لأن القيمة قابلة للنقل
            _pin: PhantomPinned,
        }
    }

    fn init(self: Pin<&Self>) {
        // ربط آمن بعد التثبيت: عنوان self.buf ثابت طوال حياة الهيكل المثبّت
        self.ptr_to_buf.set(self.buf.as_ptr());
    }

    fn as_slice(self: Pin<&Self>) -> &[u8] {
        let ptr = self.ptr_to_buf.get();
        assert!(!ptr.is_null(), "يجب استدعاء init بعد التثبيت");
        // SAFETY: العنوان ثابت بموجب عقد Pin، ولم يُنشأ أي &mut Self بعد init، والطول مطابق لـ self.buf
        unsafe { std::slice::from_raw_parts(ptr, self.buf.len()) }
    }
}

fn main() {
    let frame = std::pin::pin!(SelfRefFrame::new(*b"rust"));
    let pinned = frame.as_ref();
    pinned.init();
    assert_eq!(pinned.as_slice(), b"rust");
    println!("self-referential Pin invariant verified: {:?}", pinned.as_slice());
    // self-referential Pin invariant verified: [114, 117, 115, 116]
}
```

### خطأ قريب (Near-Miss 1): استدعاء `poll` على `Future` غير مثبّت

```rust
use std::future::Future;

// ❌ محاولة تمرير Future غير مثبّت (Pin) مباشرةً إلى poll
fn poll_wrong<F: Future>(mut fut: F, cx: &mut std::task::Context<'_>) {
    let _ = fut.poll(cx); // خطأ ترجمة E0599: الدالة poll تتطلب Pin<&mut Self>!
}
```

**لماذا يفشل؟** لأن `Future::poll` يفرض المستقبل `self: Pin<&mut Self>`؛ يرفض المترجم استدعاءها على `F` أو `&mut F` قبل تثبيته بـ `std::pin::pin!` أو `Box::pin`.

### خطأ قريب (Near-Miss 2): محاولة نقل قيمة `!Unpin` مثبّتة عبر `Pin::get_mut` و `std::mem::swap`

```rust
use std::marker::PhantomPinned;

struct SelfRef {
    _buf: [u8; 4],
    _pin: PhantomPinned,
}

let mut a = std::pin::pin!(SelfRef { _buf: *b"aaaa", _pin: PhantomPinned });
let mut b = std::pin::pin!(SelfRef { _buf: *b"bbbb", _pin: PhantomPinned });
// ❌ خطأ ترجمة E0277: SelfRef لا يطبّق Unpin، لذا ترفض Pin::get_mut إعطاء &mut SelfRef
std::mem::swap(a.as_mut().get_mut(), b.as_mut().get_mut());
```

**لماذا يفشل؟** لأن وجود `PhantomPinned` يُسقط سمة `Unpin` التلقائية؛ فتمنع `Pin::get_mut()` استخراج `&mut SelfRef` آمنًا وتقطع الطريق على `std::mem::swap` وقت الترجمة، فتبقى المؤشرات الداخلية صالحة طوال حياة القيمة.

### `Unpin` مقابل `!Unpin`، والتثبيت على المكدّس (`pin!`) مقابل الكومة (`Box::pin`)

- **`Unpin` (الافتراضي لمعظم الأنواع مثل `u8` و `FrameHandshakeMachine`):** لا يحمل مراجع ذاتية؛ لذا يسمح `Pin<&mut T>` بالحصول على `&mut T` بأمان (`self.get_mut()`).
- **`!Unpin` (آلات حالات `async fn` ذات المراجع الذاتية أو الأنواع الحاملة لـ `PhantomPinned`):** يمنع `Pin<&mut T>` استخراج `&mut T` آمنًا؛ ولتعديل حقولها نستخدم إسقاطًا مثبّتًا هيكليًا (**Structural Pin Projection**) عبر حزمة **`pin-project-lite`** بدل كتابة `unsafe { self.map_unchecked_mut(...) }` يدويًا.
- **ضمان الإسقاط (`Pin` Drop Guarantee) وعلاقته بـ `std::mem::forget`:** ينصّ عقد `Pin` على أن ذاكرة أي قيمة `!Unpin` مثبّتة **لا يجوز تحريرها أو إعادة استخدامها قبل تشغيل `Drop::drop` عليها**. تحجب `std::pin::pin!` المتغير الأصلي داخل النطاق فتضمن تشغيل `drop` قبل الخروج من إطار المكدّس، بينما في `Box::pin` يؤدي `mem::forget` إلى تسريب ذاكرة الكومة دون إعادة استخدامها أبدًا حفاظًا على سلامة المؤشرات.

| أسلوب التثبيت | مكان التخصيص | قابلية نقل المقبض | متى تستخدمه؟ |
| --- | --- | --- | --- |
| **`std::pin::pin!(fut)`** | على **المكدّس (Stack)** — صفر Heap | لا يمكن إرجاعه خارج النطاق (`Pin<&mut F>`) | الاستطلاع المحلي داخل دالة واحدة (`block_on`، `tokio::select!`) |
| **`Box::pin(fut)`** | على **الكومة (Heap)** — تخصيص واحد | `Pin<Box<F>>` يحقّق `Unpin` ويمكن نقله/إرجاعه لأن عنوان `F` ثابت | إرجاع `Future` من دالة، أو تخزين `Pin<Box<dyn Future>>` في `Vec` أو `struct` |

---

## 3. المنفّذ مقابل المفاعل (`Executor` vs. `Reactor`) ودورة الجدولة التعاونية

في أوقات التشغيل الحقيقية مثل **Tokio**، ينقسم التنفيذ إلى مكوّنَين منفصلين يعملان بلا دوران نشط (`0% CPU` أثناء الانتظار):

```text
┌─────────────────── Executor (طابور المهام الجاهزة) ───────────────────┐
│ 1. يسحب مهمة من الطابور ويستدعي fut.poll(cx)                           │
│ 2. تعيد Poll::Pending -> يركن الخيط أو ينتقل لمهمة جاهزة أخرى (0% CPU) │
│ 6. يستقبل المهمة مجددًا في الطابور ويستدعي fut.poll(cx) -> Poll::Ready │
└───────────────────────────────┬──────────────────────▲────────────────┘
                                │ 3. تسجيل Waker       │ 5. waker.wake()
                                ▼                      │
┌─────────────────── Reactor (مفاعل OS: epoll / timer wheel) ───────────┐
│ 4. ينتظر إشعار النواة (epoll_wait / انتهاء مؤقّت) دون استهلاك معالج    │
└───────────────────────────────────────────────────────────────────────┘
```

1. يستدعي الـ **Executor** دالة `poll(pinned, &mut cx)` على المهمة.
2. يُصدر الـ `Future` الطرفي (مثل مقبس غير حاجب) استدعاء نظام غير حاجب؛ إذا أعادت النواة `EAGAIN`/`EWOULDBLOCK`، يستنسخ الـ `Future` مقبض `cx.waker().clone()` ويسجّله لدى الـ **Reactor** ثم يعيد `Poll::Pending`.
3. لا يعيد الـ Executor استطلاع المهمة؛ بل يخدم مهام أخرى جاهزة أو يُركن خيط العامل حتى يُوقَظ.
4. عندما تُعلم النواةُ الـ Reactor (عبر `epoll_wait` على Linux أو انتهاء عجلة المؤقّتات)، يستدعي الـ Reactor **`waker.wake()`**.
5. تدفع `waker.wake()` المهمة مجددًا إلى طابور المهام الجاهزة في الـ Executor وتُوقظ خيط العامل لإعادة استطلاعها حتى `Poll::Ready`.

## مثال عملي: مفاعل مؤقّت قابل للإلغاء (`Drop` + `Condvar`) وحراسة `Waker::will_wake`

قبل بناء مفاعل مؤقّت يعمل في خيط خلفي، نتجنّب فخّين شائعين يُفسدان أغلب أمثلة `Future` اليدوية في الإنتاج: تسريب خيوط نظام التشغيل عند الإسقاط المبكر، واستنساخ `Waker` الزائد في كل استطلاع.

### 1) الإلغاء الآمن لخيوط المفاعل عبر `Drop` و `Condvar`

إذا أطلق `TimerFuture::new` خيطًا ينام عبر `thread::sleep(delay)` ثم أسقط المستدعي المستقبل مبكرًا (مثلًا داخل `tokio::select!` أو مهلة `timeout`)، يظل الخيط الخلفي عالقًا حتى انتهاء المهلة كاملة.

الحل الجذري هو استبدال `thread::sleep` بزوج **`(Mutex<TimerState>, Condvar)`** مع حقل `cancelled: bool`.

عند سقوط `TimerFuture`، يضبط **`Drop::drop`** العلم `cancelled = true` ويستدعي `cvar.notify_one()` فيستيقظ الخيط الخلفي ويخرج فورًا دون تسريب أي خيط.

```rust
use std::sync::{Condvar, Mutex};
let (lock, cvar) = (Mutex::new(false), Condvar::new());
*lock.lock().unwrap() = true;
cvar.notify_one(); // إيقاظ فوري للخيط الخلفي للخروج دون انتظار المهلة
```

### 2) تجنّب استنساخ `Waker` الزائد عبر `Waker::will_wake`

استدعاء `cx.waker().clone()` بلا شرط عند كل `Poll::Pending` يدفع كلفة زيادة عدّاد المراجع الذرّي (`Arc`) وإسقاط النسخة القديمة حتى عندما تستطلع المهمة نفسها الـ `Future` مجددًا.

تفحص الدالة **`Waker::will_wake`** ما إذا كان الـ `Waker` المحفوظ سيوقظ المهمة نفسها بالفعل.

لذا لا نستنسخ `cx.waker()` إلا عند التسجيل الأول أو عند انتقال الـ `Future` إلى مهمة أو منفّذ مختلف.

```rust
use std::task::Waker;
let mut saved: Option<Waker> = None;
let current = Waker::noop();
if !saved.as_ref().is_some_and(|w| w.will_wake(current)) { saved = Some(current.clone()); }
assert!(saved.as_ref().is_some_and(|w| w.will_wake(current)));
```

### 3) المفاعل الكامل وعلاقته بالتزامن المهيكل (`JoinSet`)

القاعدة نفسها تنطبق على مستوى مهام **Tokio** أيضًا: بدل تجميع مقابض `tokio::spawn` الخام في `Vec<JoinHandle>` (التي تنفصل وتتحوّل إلى مهام زومبي عند `panic` أو إسقاط المستقبل)، نستخدم **`tokio::task::JoinSet`** كما في `run_with_semaphore_limit` داخل [`examples/level-04-tokio/src/lib.rs`](../examples/level-04-tokio/src/lib.rs).

عند حدوث `panic` أو إلغاء مبكر، يُجهض `JoinSet` جميع المهام الشقيقة تلقائيًا ويعيد خطأً مكتوب النوع `BoundedRunError` دون ترك أي مهمة شبحية في الخلفية.

والآن نجمع الآليتَين معًا في مفاعل مؤقّت كامل يعمل بصفر `unsafe` وبصفر دوران نشط (`0% CPU`)، يطابق تصميم [`TimerFuture`](../examples/level-04-tokio/src/async_internals.rs) في المختبر المرجعي:

```rust
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::{Duration, Instant};

struct TimerState {
    completed: bool,
    cancelled: bool,
    waker: Option<Waker>,
}

struct TimerFuture {
    shared: Arc<(Mutex<TimerState>, Condvar)>,
}

impl TimerFuture {
    fn new(delay: Duration) -> Self {
        let shared = Arc::new((
            Mutex::new(TimerState { completed: false, cancelled: false, waker: None }),
            Condvar::new(),
        ));
        let reactor = Arc::clone(&shared);
        thread::spawn(move || {
            let (lock, cvar) = &*reactor;
            let deadline = Instant::now() + delay;
            let waker = {
                let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
                loop {
                    if st.cancelled { return; }
                    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                        st.completed = true;
                        break st.waker.take();
                    };
                    if rem.is_zero() { st.completed = true; break st.waker.take(); }
                    st = cvar.wait_timeout(st, rem).unwrap_or_else(PoisonError::into_inner).0;
                }
            }; // سقوط MutexGuard قبل wake() لتفادي الجمود الذاتي
            if let Some(waker) = waker { waker.wake(); }
        });
        Self { shared }
    }
}

impl Drop for TimerFuture {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.shared;
        {
            let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
            st.cancelled = true;
            st.waker = None;
        }
        cvar.notify_one();
    }
}

impl Future for TimerFuture {
    type Output = &'static str;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut st = self.shared.0.lock().unwrap_or_else(PoisonError::into_inner);
        if st.completed {
            Poll::Ready("استيقظت المهمة من الـ Reactor!")
        } else {
            if !st.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                st.waker = Some(cx.waker().clone());
            }
            Poll::Pending
        }
    }
}

struct ThreadUnparker { thread: thread::Thread, ready: AtomicBool }
impl Wake for ThreadUnparker {
    fn wake(self: Arc<Self>) { self.wake_by_ref(); }
    fn wake_by_ref(self: &Arc<Self>) {
        self.ready.store(true, Ordering::Release);
        self.thread.unpark();
    }
}

fn main() {
    let unparker = Arc::new(ThreadUnparker { thread: thread::current(), ready: AtomicBool::new(false) });
    let waker = Waker::from(Arc::clone(&unparker));
    let mut cx = Context::from_waker(&waker);
    let mut timer = std::pin::pin!(TimerFuture::new(Duration::from_millis(15)));

    let msg = loop {
        match timer.as_mut().poll(&mut cx) {
            Poll::Ready(val) => break val,
            Poll::Pending => while !unparker.ready.swap(false, Ordering::Acquire) { thread::park(); },
        }
    };
    println!("{msg}");
    // استيقظت المهمة من الـ Reactor!
}
```

> **تنبيه قفل المفاعل (`Drop Lock Before Wake`):** حرّر `MutexGuard` دائمًا **قبل** استدعاء `waker.wake()`. بعض المنفّذات المتداخلة (**Inline / Re-entrant Executors**) تستطلع الـ `Future` فورًا داخل `wake()` على الخيط نفسه؛ فإذا بقي القفل ممسوكًا، يدخل الخيط في **جمود ذاتي فوري (`Self-Deadlock`)**.

> **تنبيه حرج حول `cx.waker().wake_by_ref()`:** استدعاء `wake_by_ref()` فورًا داخل `poll` صالح **فقط للتنازل التعاوني (`Cooperative Yielding`)** مثل `tokio::task::yield_now()`. استدعاؤه بلا شرط عند انتظار I/O يسبّب **دورانًا نشطًا بنسبة 100% CPU**، بينما إرجاع `Poll::Pending` دون تسجيل `cx.waker()` يسبّب **فقدان الإيقاظ (`Lost Wakeup`)**.

### تفكيك `RawWakerVTable` (ما الذي يخفيه `std::task::Wake` داخليًا؟)

داخليًا يتكوّن `Waker` من مؤشر بيانات معتم `*const ()` (غالبًا مؤشر إلى `Arc<Task>`) وجدول دوال ثابت `&'static RawWakerVTable` يضمّ أربع دوال تحكم ملكية الإيقاظ:

| مؤشر الدالة في `RawWakerVTable` | التوقيع | المسؤولية ودلالات الملكية |
| --- | --- | --- |
| **`clone`** | `unsafe fn(*const ()) -> RawWaker` | ينسخ المقبض بزيادة عدّاد المراجع (`Arc::increment_strong_count`) ويعيد `RawWaker` جديدًا |
| **`wake`** | `unsafe fn(*const ())` | يُوقظ المهمة (يعيدها لطابور المنفّذ) **ويستهلك** ملكية الـ `Waker` |
| **`wake_by_ref`** | `unsafe fn(*const ())` | يُوقظ المهمة **دون استهلاك** الـ `Waker` لتفادي تكلفة `clone + drop` |
| **`drop`** | `unsafe fn(*const ())` | يُنقص عدّاد المراجع ويحرّر الموارد عند إسقاط الـ `Waker` دون استدعاء `wake` |

> **عقد الأمان `Send + Sync` لـ `RawWakerVTable`:** يطبّق `Waker` سمتَي `Send + Sync` بلا شروط؛ لذا يُلزم `Waker::from_raw` أن يكون المؤشر وجميع الدوال الأربع آمنةً للتنفيذ المتزامن عبر الخيوط (كما يضمن `std::task::Wake` عبر `Arc<Self>` حيث `Self: Send + Sync`).

---

## 4. التنازل التعاوني مقابل حجب خيط نظام التشغيل والضغط العكسي

| المعيار | التنازل التعاوني (`tokio::time::sleep`، Async I/O) | حجب خيط OS (`std::thread::sleep`، I/O متزامن، CPU ثقيل) |
| --- | --- | --- |
| سلوك خيط العامل | يعيد `Poll::Pending` فورًا في < 100 µs ويخدم مئات المهام الشقيقة | **يُجمّد كامل خيط العامل في النواة** فلا يُستطلع أي `Future` شقيق |
| أثره تحت الحمل | استجابة مستقرة لآلاف الاتصالات المتزامنة | **مجاعة المهام (`Starvation`)** وتضخم ذيل زمن الاستجابة (`Tail Latency`) |
| أين يُنفَّذ العمل الحاجب؟ | مباشرةً داخل `tokio::spawn` | يُعزل في **`tokio::task::spawn_blocking`** (مقيّدًا بـ `Semaphore`) أو مجمّع **`rayon`** |

- **الضغط العكسي (Backpressure) في الأنظمة الإنتاجية:** استخدم قنوات محدودة (`tokio::sync::mpsc::channel(cap)`) ومحدّدات تزامن (`tokio::sync::Semaphore`) مع `tokio::time::timeout` بدل إطلاق `tokio::spawn` بلا سقف لكل طلب قادم.

```rust
// [خارجي: يتطلب حزمة tokio] نمط Backpressure إنتاجي بـ Semaphore + timeout
use std::{future::Future, sync::Arc, time::Duration};
use tokio::sync::{AcquireError, Semaphore};

async fn dispatch_with_backpressure<Req, Fut>(
    semaphore: Arc<Semaphore>,
    req: Req,
    handle: impl FnOnce(Req) -> Fut + Send + 'static,
) -> Result<(), AcquireError>
where
    Req: Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let permit = semaphore.acquire_owned().await?;
    tokio::spawn(async move {
        let _permit = permit; // يُحرّر تلقائيًا عبر RAII عند انتهاء المهمة أو إلغائها
        let _ = tokio::time::timeout(Duration::from_secs(5), handle(req)).await;
    });
    Ok(())
}
```

> **تطبيق عملي قابل للتشغيل:** جرّب نموذج المفاعل والمستقبِل المؤقَّت (`TimerFuture`) وآلة الحالات اليدوية وضغط `Semaphore` العكسي في حزمة [`level-04-tokio`](../examples/level-04-tokio/):

- **أوامر التشغيل:** `cargo test --manifest-path examples/Cargo.toml -p level-04-tokio` و `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example async_internals_and_cancel_safety`.
- **تعمّق إنتاجي في الدرس التالي ([4.5](05-tokio-runtime-patterns-and-pitfalls.md)):** يفصّل جدولة `Work-Stealing`، وقيود `Send` عبر `.await` واختيار الأقفال، وسلامة الإلغاء (`Cancel Safety`) في `tokio::select!`، وعزل `spawn_blocking`/`rayon` وطوابير المهام الدائمة.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نموذج السحب (`Poll-based`) في Rust فريد؟** لأنه يجمع بين صفر تخصيص افتراضي لآلة الحالات، وسلامة المراجع الذاتية بـ `Pin` + `!Unpin` دون GC، وإلغاءٍ فوريٍّ بمجرد `drop(fut)`.
- **عقود استطلاع المنفّذ (Executor Poll Contracts):**
  - **الإيقاظ الزائف (`Spurious Wakeups`):** يحقّ للمنفّذ استدعاء `poll` حتى لو لم يجهز المورد بعد؛ لذا يجب على كل `Future::poll` إعادة فحص شرط الجاهزية وتخزين أحدث `cx.waker().clone()` قبل إرجاع `Poll::Pending`.
  - **الاستطلاع بعد الاكتمال (`Poll After Ready`):** فور إرجاع `Poll::Ready` تُصبح آلة الحالات منتهية؛ إعادة استطلاعها تنتهك عقد السمة وتُطلق **`panic!`** (`async fn resumed after completion`) ما لم تُغلَّف بـ `FusedFuture`.
- **متى يتوقف نموذج `async` عن كونه مفيدًا؟** للحسابات الكثيفة على المعالج (`CPU-bound`) التي لا تتضمن انتظار I/O، لا يضيف `async` أي مكسب بل قد يُجوّع المفاعل؛ استخدم خيوط OS أو مجمّع `rayon` المعزول.

## خطأ شائع

> **الخطأ:** استدعاء `std::thread::sleep` أو قراءة ملف متزامنة ثقيلة أو الإمساك بقفل `std::sync::Mutex` عبر `.await` داخل مهمة `Tokio`.
> **التصحيح:** استخدم `tokio::time::sleep` وعمليات I/O غير المتزامنة أو انقل العمل الحاجب إلى `tokio::task::spawn_blocking`؛ وحرّر `std::sync::MutexGuard` دائمًا قبل `.await` (داخل كتلة `{ ... }`) لأن `MutexGuard` غير `Send` وقد يُجمّد العامل.

## توقّع النتيجة

هل سيطبع هذا البرنامج `"بدأ التنفيذ"`؟

```rust
async fn work() {
    println!("بدأ التنفيذ");
}

let _fut = work();
println!("انتهى التشغيل");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`انتهى التشغيل` فقط** ولن يطبع `"بدأ التنفيذ"` أبدًا!
لأن `work()` يبني آلة حالات `Future` كسولةً فقط دون استدعاء `poll` عليها (استدعاء `work();` وحده دون ربط يُطلق تحذير `unused_must_use` من المترجم، بينما ربطه بالمتغير `_fut` هنا يُسكت التحذير ويُسقط الـ `Future` دون تشغيله).

</details>

## تحدي

ابنِ هيكلًا مستقلًا `BackoffTicksFuture { remaining: u8, next_delay_ms: u32, schedule: Vec<u32> }` يطبّق `Future<Output = Vec<u32>>` لتوليد جدول تراجع أُسّي خطوةً بخطوة:

- إذا كان `remaining == 0`، أعد `Poll::Ready` بقائمة التأخيرات المتراكمة دون نسخ (`std::mem::take`).
- وإلّا ألحق `next_delay_ms` بالجدول، ضاعفه (`*= 2`)، أنقص `remaining` بـ 1، ثم استدعِ `cx.waker().wake_by_ref()` وأعد `Poll::Pending`.
- ثبّت الـ `Future` بـ `std::pin::pin!` واستطلعه يدويًا مع `Waker::noop()` لـ `3` خطوات تبدأ من `10` مللي ثانية، وتحقق من ثلاث مرات `Poll::Pending` ثم `Poll::Ready(vec![10, 20, 40])`.

<details>
<summary>الحل المقترح</summary>

```rust
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

struct BackoffTicksFuture {
    remaining: u8,
    next_delay_ms: u32,
    schedule: Vec<u32>,
}

impl Future for BackoffTicksFuture {
    type Output = Vec<u32>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.remaining == 0 {
            Poll::Ready(std::mem::take(&mut this.schedule))
        } else {
            this.schedule.push(this.next_delay_ms);
            this.next_delay_ms *= 2;
            this.remaining -= 1;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

fn main() {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = std::pin::pin!(BackoffTicksFuture {
        remaining: 3,
        next_delay_ms: 10,
        schedule: Vec::new(),
    });

    assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
    assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
    assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
    assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(vec![10, 20, 40]));
    println!("backoff=[10, 20, 40]");
    // backoff=[10, 20, 40]
}
```

- **لماذا `cx.waker().wake_by_ref()` قبل `Poll::Pending`؟** لأن أي منفّذ حقيقي ينام بعد `Poll::Pending` ولن يستطلع المهمة مجددًا إلا إذا أُبلغ بجهوزيتها عبر الـ `Waker`.
- **لماذا `std::mem::take` عند `Poll::Ready`؟** لأنه ينقل ملكية `Vec<u32>` من داخل الـ `Future` بصفر نسخ إضافي ويترك متجهًا فارغًا صالحًا في مكانه.

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `SumFuture` و `TwoStageStateMachine` و `poll_to_ready` و `block_on_reactor` في [`ex-04-atomics/src/futures.rs`](../exercises/ex-04-atomics/src/futures.rs)، وأصلح تدريب `Pin`/`!Unpin` في [`ex-04-atomics/drills/04_pin_unpin_self_ref.rs`](../exercises/ex-04-atomics/drills/04_pin_unpin_self_ref.rs).

---

- تحوّل `rustc` كل `async fn` إلى `enum` آلة حالات كسولة (`Future`) تحفظ المتغيرات الحية عبر كل `.await` ولا تبدأ العمل حتى تُستطلَع بـ `poll`.
- يجمع `Pin<&mut Self>` مع `!Unpin` (`PhantomPinned`) لمنع نقل آلات الحالات ذاتية المرجع (`std::mem::swap`) بعد بدء التنفيذ دون GC أو فرض Heap.
- يفصل وقت التشغيل بين **Executor** (طابور مهام جاهزة) و **Reactor** (`epoll` / مؤقّتات) عبر `Waker::wake()` لصفر دوران نشط، بينما أي حجب متزامن يجمّد العامل ويجوّع المهام الشقيقة.

**المصادر:** [The Asynchronous Programming in Rust Book](https://rust-lang.github.io/async-book/)، [std::pin Module Docs](https://doc.rust-lang.org/std/pin/index.html)، [std::future::Future Docs](https://doc.rust-lang.org/std/future/trait.Future.html)، [Tokio Tutorial](https://tokio.rs/tokio/tutorial) | **السابق:** [4.3 الأنماط الخالية من الأقفال (Lock-Free)](03-lock-free-patterns.md) | **التالي:** [4.5 وقت تشغيل Tokio: الأنماط، القنوات، والمزالق](05-tokio-runtime-patterns-and-pitfalls.md) | **الدليل:** [دليل المستوى](./README.md)
