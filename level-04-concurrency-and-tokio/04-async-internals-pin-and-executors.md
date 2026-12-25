# 4.4 داخليات `async`/`Future`، `Pin`، والمنفّذات (Executors & Reactors)

دالة `async fn` في Rust لا تُنشئ خيطًا ولا تبدأ التنفيذ عند استدعائها؛ بل يحوّلها `rustc` إلى **آلة حالات تعاونية** على هيئة `enum` مجهول يطبّق **`std::future::Future`**، وتظلّ **كسولةً تمامًا (`Lazy`)** لا تعمل حتى يستدعي المنفّذ (**Executor**) دالة **`Future::poll`** ويسجّل الـ **`Waker`** لدى المفاعل (**Reactor**).

**خريطة الدرس:** نفكّك أولًا كيف يحوّل `rustc` الدالة `async fn` إلى `enum` آلة حالات ونقارن كسل `Future` بـ JS `Promise` و Go Goroutines، ثم نشرح تشريح `Future::poll` والمراجع الذاتية و`Pin<&mut Self>` و`!Unpin`، ثم نربط دورة **Executor ↔ Reactor (`Waker` / `epoll`)** بمنفّذ مصغّر ومستقبل مؤقّت قابل للإلغاء بـ `std` وحدها، ونختم بالتنازل التعاوني والضغط العكسي (`Backpressure`).

---

## 1. آلة الحالات التعاونية: كيف يفكّك `rustc` دالة `async fn`؟

عندما تكتب دالة `async fn` تحتوي نقاط `.await`، يحوّلها `rustc` وقت الترجمة إلى:
1. دالة عادية تعيد نوعًا مجهولًا يطبّق `Future<Output = T>` بصفر تخصيص على الكومة افتراضيًا.
2. **`enum` مجهول** يمثّل كل متغيّر (`variant`) فيه نقطة تعليق `.await`، ويخزّن **المتغيرات المحلية الحية عبر تلك النقطة فقط** مع الـ `Future` الفرعي الجاري انتظاره.

```rust
// [خارجي: توضيح مفهومي لتحويل async fn قبل تفكيك rustc]
async fn read_header(tag: u16) -> u16 { tag }
async fn read_ack(len: u16) -> u16 { len }

async fn handshake_frame(client_nonce: u16) -> u16 {
    let tag = client_nonce ^ 0xA5A5;           // حيّ عبر نقطتَي .await -> يُحفظ في الـ enum
    let header_len = read_header(tag).await;   // نقطة التعليق 1
    let ack_mask = read_ack(header_len).await; // نقطة التعليق 2
    tag ^ ack_mask
}
```

### أ) عقد الاستطلاع `Future::poll` والتثبيت المحلي `std::pin::pin!`

كل قيمة تطبّق `Future` تُستطلَع عبر **`Future::poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output>`**:
- تعيد **`Poll::Pending`** إن لم يجهز العمل بعد وتنتظر إيقاظًا عبر `cx.waker()`.
- تعيد **`Poll::Ready(val)`** مرةً واحدة أخيرة عند الاكتمال.

تطلب `poll` المستقبلَ مثبّتًا داخل **`Pin<&mut Self>`** لأن آلات الحالات قد تحمل مراجع داخلية يفسدها النقل. الأنواع الخالية من المراجع الذاتية تطبّق **`Unpin`** تلقائيًا فتسمح بـ `self.get_mut()`، بينما يثبّت الماكرو **`std::pin::pin!(fut)`** المستقبل على المكدّس بصفر تخصيص كومة، ويُنشئ **`Context::from_waker(Waker::noop())`** سياق استطلاع خفيفًا للاختبار اليدوي:

```rust
use std::future::{Future, ready};
use std::task::{Context, Poll, Waker};

let mut fut = std::pin::pin!(ready(42u16));
let mut cx = Context::from_waker(Waker::noop());
assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(42));
```

### ب) آلة حالات متعددة المراحل بـ `std` وحدها (`HandshakeMachine`)

إليك نموذجًا مضغوطًا يكافئ ما يولّده `rustc` لدالة مصافحة، ثم نستطلعه يدويًا (وللمثال الكامل مع اختبارات الانتقالات راجع [`examples/level-04-tokio/src/async_internals.rs`](../examples/level-04-tokio/src/async_internals.rs)):

```rust
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

enum HandshakeMachine {
    Init { nonce: u16 },
    WaitingAck { tag: u16, arrived: bool },
    Closed,
}

impl Future for HandshakeMachine {
    type Output = u16;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u16> {
        let this = self.get_mut(); // آمن لأن جميع الحقول هنا Unpin
        loop {
            match this {
                HandshakeMachine::Init { nonce } => {
                    *this = HandshakeMachine::WaitingAck { tag: *nonce ^ 0xA5A5, arrived: false };
                }
                HandshakeMachine::WaitingAck { arrived, .. } if !*arrived => {
                    *arrived = true;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                HandshakeMachine::WaitingAck { tag, .. } => {
                    let token = *tag ^ 0x0010;
                    *this = HandshakeMachine::Closed;
                    return Poll::Ready(token);
                }
                HandshakeMachine::Closed => panic!("polled after completion"),
            }
        }
    }
}
let mut fut = std::pin::pin!(HandshakeMachine::Init { nonce: 0x1234 });
let mut cx = Context::from_waker(Waker::noop());
assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(0xB781));
println!("handshake size={} bytes", std::mem::size_of_val(&*fut));
// handshake size=6 bytes
```

**نتيجة معمارية حاسمة:** حجم الـ `Future` يساوي **حجم أكبر متغيّر (`variant`)** في الـ `enum`؛ لذا فإن إبقاء مصفوفة ضخمة مثل `[u8; 8192]` حيةً عبر `.await` يُضخّم حجم آلة الحالات على المكدّس، والحل هو تقليص عمر المتغيرات قبل `.await` أو وضعها في `Box`.

### ج) مقارنة الكسل (`Lazy / Pull`) مقابل التنفيذ الفوري (`Eager / Push`)

| المعيار | Rust `Future` (**كسول / Pull**) | JS `Promise` (**فوري / Push**) | Go Goroutine (**فوري / Stackful**) |
| --- | --- | --- | --- |
| متى يبدأ العمل؟ | **صفر عمل** حتى أول `poll` | يبدأ **فورًا** عند الإنشاء | يبدأ **فورًا** عند `go fn()` |
| التخصيص الافتراضي | **صفر Heap** (`enum` مضمَّن) | كائن على الكومة + GC | مكدّس قابل للنمو (~2 KB) + GC |
| تكلفة الإلغاء | إسقاط فوري (`drop(fut)`) بـ RAII | `AbortController` يدوي | تمرير `context.Context` يدويًا |
| التنازل عن المعالج | **تعاوني صريح** عند `.await` فقط | تعاوني عند `await` | استباقي تعاوني في وقت التشغيل |

> **حدود التشبيه:** تشبيه `Future` بـ «إطار مكدّس مُجمَّد» صحيح في حفظ المتغيرات المحلية ونقطة الاستئناف، **لكنه يتوقف** عند حقيقة أن Rust `Future` **عديم المكدّس (`Stackless`)**؛ لا يملك مكدّسًا منفصلًا، ولا يُستأنف إلا عند نقاط `.await` المعروفة وقت الترجمة.

---

## 2. المراجع الذاتية، `Pin<&mut Self>`، و`!Unpin`

تأمّل `async fn` تحجز مصفوفة محلية `buf` ثم تحتفظ بشريحة `&buf[..]` عبر `.await`:

```text
قبل النقل (العنوان 0x1000):                 بعد std::mem::swap غير المسموح (0x2000):
┌────────────────────────────────────┐      ┌───────────────────────────────────────────┐
│ buf: [u8; 4] = b"rust"   @ 0x1000  │      │ buf: [u8; 4] = b"rust"   @ 0x2000         │
│ slice_ptr: *const u8 ──► 0x1000 ✓  │      │ slice_ptr: *const u8 ──► 0x1000 (UB!) ✗   │
└────────────────────────────────────┘      └───────────────────────────────────────────┘
```

لو نُقلت آلة الحالات بعد بدء `poll` لأصبح المؤشر الداخلي معلّقًا (**UB**). تحلّ Rust ذلك بلا GC عبر دمج **`Pin<&mut T>`** مع علامة **`!Unpin`** (`PhantomPinned`): بعد التثبيت بـ `std::pin::pin!` يثبت عنوان `buf` طوال حياة القيمة ويرفض المترجم استخراج `&mut Self`:

```rust
use std::marker::PhantomPinned;
use std::pin::Pin;

struct PinnedFrame {
    buf: [u8; 4],
    _pin: PhantomPinned, // يُسقط Unpin فيمنع Pin::get_mut و std::mem::swap
}
impl PinnedFrame {
    fn buf_addr(self: Pin<&Self>) -> usize { self.buf.as_ptr() as usize }
    fn bytes(self: Pin<&Self>) -> &[u8] { &self.get_ref().buf }
}
let frame = std::pin::pin!(PinnedFrame { buf: *b"rust", _pin: PhantomPinned });
let pinned = frame.as_ref();
assert_eq!(pinned.buf_addr(), pinned.buf_addr());
println!("pinned bytes={:?}", pinned.bytes());
// pinned bytes=[114, 117, 115, 116]
```

> **ملاحظة حول المؤشرات الخام:** تحويل عنوان مثبّت إلى شريحة بـ `unsafe` وتدقيقه تحت **Miri** ندرسه تفصيلًا في [7.1 الكود غير الآمن (`unsafe`) والمؤشرات الخام](../level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md).

### خطأ قريب 1: استدعاء `poll` على `Future` غير مثبّت (`E0599`)

تفرض `Future::poll` المستقبل `self: Pin<&mut Self>`؛ لذا يرفض المترجم استدعاءها مباشرةً على قيمة مملوكة `F` أو `&mut F`:

```rust
use std::future::Future;

// ❌ محاولة تمرير Future غير مثبّت إلى poll مباشرةً
fn poll_wrong<F: Future>(mut fut: F, cx: &mut std::task::Context<'_>) {
    let _ = fut.poll(cx); // خطأ ترجمة E0599: poll تتطلب Pin<&mut Self>
}
```

### خطأ قريب 2: محاولة نقل قيمة `!Unpin` مثبّتة عبر `Pin::get_mut` (`E0277`)

بوجود `PhantomPinned` تسقط سمة `Unpin`، فتمنع `Pin::get_mut()` إعطاء `&mut SelfRef` وتقطع الطريق على `std::mem::swap` وقت الترجمة:

```rust
use std::marker::PhantomPinned;

struct SelfRef {
    _buf: [u8; 4],
    _pin: PhantomPinned,
}

let mut a = std::pin::pin!(SelfRef { _buf: *b"aaaa", _pin: PhantomPinned });
let mut b = std::pin::pin!(SelfRef { _buf: *b"bbbb", _pin: PhantomPinned });
// ❌ خطأ ترجمة E0277: SelfRef لا يطبّق Unpin
std::mem::swap(a.as_mut().get_mut(), b.as_mut().get_mut());
```

### ضمان الإسقاط (`Pin` Drop Guarantee) ومقارنة `pin!` مقابل `Box::pin`

ينصّ عقد `Pin` على أن ذاكرة أي قيمة `!Unpin` مثبّتة **لا يجوز تحريرها أو إعادة استخدامها قبل تشغيل `Drop::drop` عليها**. تحجب `std::pin::pin!` المتغير الأصلي فتضمن تشغيل `drop` قبل الخروج من النطاق، أمّا `std::mem::forget` على `Box::pin` فتسرّب ذاكرة الكومة دون إعادة استخدامها حفاظًا على سلامة المؤشرات. ولتعديل حقول نوع `!Unpin` دون كتابة `unsafe` يدوي نستخدم إسقاطًا هيكليًا (**Structural Pin Projection**) مثل حزمة `pin-project-lite`.

| أسلوب التثبيت | مكان التخصيص | قابلية نقل المقبض | متى تستخدمه؟ |
| --- | --- | --- | --- |
| **`std::pin::pin!(fut)`** | **المكدّس (Stack)** — صفر Heap | لا يُرجَع خارج النطاق (`Pin<&mut F>`) | الاستطلاع المحلي داخل دالة واحدة (مثل `block_on` أو حلقة استطلاع) |
| **`Box::pin(fut)`** | **الكومة (Heap)** — تخصيص واحد | `Pin<Box<F>>` يحقق `Unpin` ويمكن نقله | إرجاع `Future` من دالة أو تخزين `Pin<Box<dyn Future>>` في `Vec` |

---

## مثال عملي: المنفّذ والمفاعل (`Executor` vs. `Reactor`) و`Waker`

في أوقات التشغيل غير المتزامنة الحقيقية، ينقسم التنفيذ إلى مكوّنَين يعملان بصفر دوران نشط (`0% CPU` أثناء الانتظار):

```text
┌─────────────────── Executor (طابور المهام الجاهزة) ───────────────────┐
│ 1. يسحب مهمة ويستدعي fut.poll(cx)                                      │
│ 2. تعيد Poll::Pending -> يركن الخيط أو ينتقل لمهمة أخرى (0% CPU)       │
│ 6. يستقبل المهمة مجددًا ويعيد fut.poll(cx) -> Poll::Ready              │
└───────────────────────────────┬──────────────────────▲────────────────┘
                                │ 3. تسجيل Waker       │ 5. waker.wake()
                                ▼                      │
┌─────────────────── Reactor (مفاعل OS: epoll / timer wheel) ───────────┐
│ 4. ينتظر إشعار النواة (epoll_wait / انتهاء مؤقّت) دون استهلاك معالج    │
└───────────────────────────────────────────────────────────────────────┘
```

### أ) منفّذ مصغّر بصفر دوران نشط (`std::task::Wake` + `thread::park`)

تطبّق `ThreadUnparker` سمة `std::task::Wake` بصفر `unsafe`، فتركن الخيط عند `Poll::Pending` ولا توقظه إلا عند استدعاء `wake_by_ref()`:

```rust
use std::future::Future;
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;

struct ThreadUnparker { thread: thread::Thread, ready: AtomicBool }
impl Wake for ThreadUnparker {
    fn wake(self: Arc<Self>) { self.wake_by_ref(); }
    fn wake_by_ref(self: &Arc<Self>) {
        self.ready.store(true, Ordering::Release);
        self.thread.unpark();
    }
}

fn block_on_mini<F: Future>(fut: F) -> F::Output {
    let unparker = Arc::new(ThreadUnparker {
        thread: thread::current(),
        ready: AtomicBool::new(false),
    });
    let waker = Waker::from(Arc::clone(&unparker));
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => {
                while !unparker.ready.swap(false, Ordering::Acquire) {
                    thread::park();
                }
            }
        }
    }
}
assert_eq!(block_on_mini(std::future::ready(42)), 42);
println!("mini_executor_ready=42");
// mini_executor_ready=42
```

### ب) مفاعل مؤقّت قابل للإلغاء (`Drop` + `Condvar`) وحراسة `Waker::will_wake`

عند كتابة `Future` مخصّص يتصل بمفاعل خلفي، نحمي أنفسنا من فخّين شائعين:
1. **الإلغاء الآمن عبر `Drop` + `Condvar`:** بدل نوم الخيط بـ `thread::sleep` (الذي يتسرّب عند الإسقاط المبكر)، نستخدم `(Mutex<TimerState>, Condvar)` مع علم `cancelled` فيستيقظ الخيط ويخرج فور سقوط `TimerFuture`.
2. **تجنّب استنساخ `Waker` الزائد عبر `Waker::will_wake`:** نفحص أولًا هل يوقظ الـ `Waker` المحفوظ المهمةَ نفسها؛ ولا نستنسخ `cx.waker()` إلا عند التسجيل الأول أو انتقال المهمة لمنفّذ آخر.

```rust
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

struct TimerState { completed: bool, cancelled: bool, waker: Option<Waker> }
struct TimerFuture(Arc<(Mutex<TimerState>, Condvar)>);

impl Drop for TimerFuture {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.0;
        let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
        st.cancelled = true;
        st.waker = None;
        drop(st); // تحرير القفل قبل الإشعار
        cvar.notify_one();
    }
}
impl Future for TimerFuture {
    type Output = &'static str;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut st = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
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
let shared = Arc::new((
    Mutex::new(TimerState { completed: true, cancelled: false, waker: None }),
    Condvar::new(),
));
let mut fut = std::pin::pin!(TimerFuture(shared));
let mut cx = Context::from_waker(Waker::noop());
assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready("استيقظت المهمة من الـ Reactor!"));
```

> **قاعدة `Drop Lock Before Wake`:** حرّر `MutexGuard` دائمًا **قبل** استدعاء `waker.wake()`. بعض المنفّذات المتداخلة (**Inline / Re-entrant Executors**) تستطلع الـ `Future` فورًا داخل `wake()` على الخيط نفسه؛ فإذا بقي القفل ممسوكًا، يدخل الخيط في **جمود ذاتي فوري (`Self-Deadlock`)**.

### ج) تشريح `RawWakerVTable` (ماذا يخفي `std::task::Wake` داخليًا؟)

يتكوّن `Waker` داخليًا من مؤشر بيانات `*const ()` وجدول دوال `&'static RawWakerVTable` من أربع دوال يجب أن تكون آمنةً عبر الخيوط لأن `Waker: Send + Sync`:

| الدالة في `RawWakerVTable` | التوقيع | دلالات الملكية والمسؤولية |
| --- | --- | --- |
| **`clone`** | `unsafe fn(*const ()) -> RawWaker` | يزيد عدّاد المراجع (`Arc`) ويعيد مقبض `RawWaker` جديدًا |
| **`wake`** | `unsafe fn(*const ())` | يُعيد المهمة لطابور المنفّذ **ويستهلك** ملكية الـ `Waker` |
| **`wake_by_ref`** | `unsafe fn(*const ())` | يُوقظ المهمة **دون استهلاك** الـ `Waker` لتفادي `clone + drop` |
| **`drop`** | `unsafe fn(*const ())` | يُنقص عدّاد المراجع ويحرّر المورد عند إسقاط `Waker` دون إيقاظ |

---

## 4. التنازل التعاوني والضغط العكسي (`Backpressure`) بـ `std` وحدها

يعمل المنفّذ غير المتزامن بـ **التعدّد التعاوني (`Cooperative Multitasking`)**: لا ينتزع الخيط قسرًا، بل يتوقع أن تعيد كل جولة `poll` النتيجة سريعًا (`< 100 µs`). أي حجب متزامن (مثل `std::thread::sleep` أو حساب CPU ثقيل) يجمّد خيط العامل ويجوّع المهام الشقيقة.

| المعيار | التنازل التعاوني (`Poll::Pending` + `Waker`) | حجب خيط OS (`std::thread::sleep` / CPU ثقيل) |
| --- | --- | --- |
| سلوك خيط العامل | يعيد `Poll::Pending` فورًا ويُتيح استطلاع المهام الشقيقة | **يُجمّد كامل خيط العامل في النواة** |
| أثره تحت الحمل | استجابة مستقرة لآلاف المهام على خيوط قليلة | **مجاعة المهام (`Starvation`)** وتضخم ذيل الكمون |
| كيف يُعالج؟ | ينتظر حدثًا غير متزامن أو يتنازل طوعًا بإيقاظ `Waker` | يُعزل على خيوط OS منفصلة (كما نطبّقه في [الدرس 4.5](05-tokio-runtime-patterns-and-pitfalls.md)) |

حتى قبل أي وقت تشغيل خارجي، نبني التنازل التعاوني (`YieldOnce` باستدعاء `cx.waker().wake_by_ref()` لمرة واحدة) والضغط العكسي المحدود بـ `std::sync::mpsc::sync_channel`:

```rust
use std::future::Future;
use std::pin::Pin;
use std::sync::mpsc;
use std::task::{Context, Poll, Waker};

struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref(); // تنازل تعاوني صريح لإفساح الدور
            Poll::Pending
        }
    }
}

let mut y = std::pin::pin!(YieldOnce(false));
let mut cx = Context::from_waker(Waker::noop());
assert_eq!(y.as_mut().poll(&mut cx), Poll::Pending);
assert_eq!(y.as_mut().poll(&mut cx), Poll::Ready(()));

let (tx, rx) = mpsc::sync_channel::<&str>(2);
tx.try_send("req-1").unwrap();
tx.try_send("req-2").unwrap();
assert!(tx.try_send("req-3").is_err());
println!("yielded=ok, queued={}", rx.try_iter().count());
// yielded=ok, queued=2
```

- **الخطوة التالية في [الدرس 4.5](05-tokio-runtime-patterns-and-pitfalls.md):** ننتقل من هذه المبادئ المستقلة عن وقت التشغيل إلى وقت التشغيل الإنتاجي (مُجدوِل `Work-Stealing`، القنوات غير المتزامنة، سلامة الإلغاء، وعزل الأعمال الحاجبة).
- **تطبيق عملي قابل للتشغيل:** جرّب `TimerFuture` وآلة الحالات في [`examples/level-04-tokio/src/async_internals.rs`](../examples/level-04-tokio/src/async_internals.rs) عبر `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example async_internals_and_cancel_safety`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **عقود الاستطلاع (Executor Poll Contracts):**
  - **الإيقاظ الزائف (`Spurious Wakeups`):** يحقّ للمنفّذ استدعاء `poll` قبل جهوزية المورد؛ لذا يجب إعادة فحص شرط الجاهزية وتحديث `cx.waker()` قبل إرجاع `Poll::Pending`.
  - **الاستطلاع بعد الاكتمال (`Poll After Ready`):** بعد `Poll::Ready` تُصبح آلة الحالات منتهية؛ إعادة استطلاعها تنتهك العقد وتُطلق `panic!`.
- **متى يتوقف نموذج `async` عن كونه مفيدًا؟** للحسابات الكثيفة على المعالج (`CPU-bound`) الخالية من انتظار I/O، استخدم خيوط OS مخصّصة بدل إشغال المنفّذ التعاوني.

## خطأ شائع

> **الخطأ:** إرجاع `Poll::Pending` من `Future::poll` دون تسجيل `cx.waker()` لدى المفاعل (أو استدعاء `waker.wake()` بينما `std::sync::MutexGuard` لا يزال ممسوكًا في المفاعل).
> **التصحيح:** قبل إرجاع `Poll::Pending` سجّل دائمًا أحدث `cx.waker()` (محروسًا بـ `will_wake`) لتفادي **فقدان الإيقاظ (`Lost Wakeup`)** الذي يعلّق المهمة للأبد، وحرّر `MutexGuard` صراحةً قبل `waker.wake()` لمنع **الجمود الذاتي (`Self-Deadlock`)** مع المنفّذات المتداخلة.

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

سيطبع **`انتهى التشغيل` فقط** ولن يطبع `"بدأ التنفيذ"` أبدًا؛ لأن `work()` يبني آلة حالات `Future` كسولةً دون استدعاء `poll` عليها، ثم يسقط `_fut` عند نهاية النطاق.

</details>

## تحدي

ابنِ هيكلًا `BackoffTicksFuture { remaining: u8, next_delay_ms: u32, schedule: Vec<u32> }` يطبّق `Future<Output = Vec<u32>>`: إذا كان `remaining == 0` يعيد `Poll::Ready(std::mem::take(&mut this.schedule))`، وإلا يلحق `next_delay_ms` بالجدول ويضاعفه وينقص `remaining` ويستدعي `cx.waker().wake_by_ref()` ثم يعيد `Poll::Pending`. ثبّته بـ `std::pin::pin!` واستطلعه بـ `Waker::noop()` لـ `3` خطوات تبدأ من `10` مللي ثانية.

<details>
<summary>الحل المقترح</summary>

```rust
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

struct BackoffTicksFuture { remaining: u8, next_delay_ms: u32, schedule: Vec<u32> }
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
```

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `SumFuture` و`TwoStageStateMachine` و`poll_to_ready` و`block_on_reactor` في [`ex-04-atomics/src/futures.rs`](../exercises/ex-04-atomics/src/futures.rs)، وأصلح تدريب `Pin`/`!Unpin` في [`ex-04-atomics/drills/04_pin_unpin_self_ref.rs`](../exercises/ex-04-atomics/drills/04_pin_unpin_self_ref.rs).

---

- تحوّل `rustc` كل `async fn` إلى `enum` آلة حالات كسولة (`Future`) تحفظ المتغيرات الحية عبر كل `.await` ولا تبدأ العمل حتى تُستطلَع بـ `poll`.
- يجمع `Pin<&mut Self>` مع `!Unpin` (`PhantomPinned`) لمنع نقل آلات الحالات ذاتية المرجع (`std::mem::swap`) دون GC أو فرض Heap.
- يفصل وقت التشغيل بين **Executor** و**Reactor** عبر `Waker::wake()` لصفر دوران نشط، بينما نسيان تسجيل `Waker` يسبّب تعليقًا دائمًا وإمساك القفل أثناء `wake()` يسبّب جمودًا ذاتيًا.

**المصادر:** [The Asynchronous Programming in Rust Book](https://rust-lang.github.io/async-book/)، [std::pin Module Docs](https://doc.rust-lang.org/std/pin/index.html)، [std::future::Future Docs](https://doc.rust-lang.org/std/future/trait.Future.html) | **السابق:** [4.3 الأنماط الخالية من الأقفال (Lock-Free)](03-lock-free-patterns.md) | **التالي:** [4.5 وقت تشغيل Tokio: الأنماط، القنوات، والمزالق](05-tokio-runtime-patterns-and-pitfalls.md) | **الدليل:** [دليل المستوى](./README.md)
