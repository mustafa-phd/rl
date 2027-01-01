# 4.4 داخليات `async`/`Future`، `Pin`، والمنفّذات (`Executor` و `Reactor`)

**كيف يخدم خادم واحد 10,000 اتصال شبكة متزامن باستخدام 4 خيوط معالج فقط؟** لو أنشأت خيط نظام تشغيل لكل اتصال لاستنزفت الذاكرة سريعًا بينما يقضي كل خيط 99% من وقته نائمًا بانتظار الشبكة. تحلّ البرمجة غير المتزامنة (`async`) هذه المشكلة بتحويل كل مهمة إلى كائن خفيف يتوقف عند الانتظار ويعيد المعالج فورًا لمهمة أخرى.

**خريطة الدرس:** نبدأ بنموذج المطعم والنادل لفهم لماذا لا تحتاج الخوادم إلى خيط نظام تشغيل لكل اتصال، ثم ننتقل تدريجيًا عبر أربع ركائز مترابطة: كسل `Future` وعقد `Poll`، وتعاون `Executor` و`Reactor` عبر `Waker` بصفر دوران نشط، وسبب وجود `Pin` و`!Unpin` مع المراجع الذاتية، ثم التنازل التعاوني والضغط العكسي. ونختم بقسم متقدم اختياري لتشريح آلات الحالات وبناء منفّذ ومؤقّت مصغّرين.

---

## 1. `Future` و `Poll`: الوعد الكسول الذي لا يعمل حتى تسأله

**المشكلة في جملة:** نريد طريقة لتمثيل عمل لم يكتمل بعد بحيث نقدر على فحصه سريعًا والانصراف لغيره إذا لم يجهز بعد، دون إيقاف الخيط كله.

**تشبيه حسي واضح:** تخيّل نادلًا واحدًا يخدم عشر طاولات في مطعم. يأخذ النادل طلب الطاولة 1 إلى المطبخ؛ لو وقف ينتظر الطبق حتى ينضج لتوقّف المطعم كله! بدل ذلك، يسأل المطبخ: «هل الطبق جاهز؟» فيجيبه: «ليس بعد (`Poll::Pending`)»، فينصرف فورًا لخدمة الطاولة 2. وعندما يجهز الطبق لاحقًا يحصل عليه (`Poll::Ready`).

في Rust، يُمثَّل هذا الطلب بسمة **`Future`**، وهي **كسولة (`Lazy`)**: استدعاء دالة `async fn` لا يبدأ التنفيذ أبدًا، بل يبني كائنًا صغيرًا ينتظر أن يستدعي عليه أحدهم دالة **`poll`**.

**كود قصير:**

```rust
use std::future::{Future, ready};
use std::task::{Context, Poll, Waker};

let mut fut = std::pin::pin!(ready(42u16));
let mut cx = Context::from_waker(Waker::noop());
assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(42));
println!("ready_val=42");
// ready_val=42
```

يُنشئ `ready(42u16)` مستقبلًا جاهزًا فورًا، لكن المترجم لا يسمح باستطلاعه إلا بعد تثبيته في موضعه على المكدّس عبر `std::pin::pin!` حفاظًا على عقد `Pin` الموحّد لكل أنواع `Future`. نمرّر بعدها سياق `Context` مبنيًا حول جرس إيقاظ فارغ `Waker::noop()` (للاختبار فقط)، فيعيد `fut.as_mut().poll(&mut cx)` القيمة `Poll::Ready(42)` مباشرةً.

| المعيار | Rust `Future` (كسول) | JS `Promise` (فوري) | Go Goroutine (مكدّس منفصل) |
| --- | --- | --- | --- |
| متى يبدأ العمل؟ | صفر عمل حتى أول `poll` | يبدأ فور الإنشاء | يبدأ فور `go fn()` |
| التخصيص الافتراضي | صفر كومة (`enum` مضمَّن) | كائن على الكومة | مكدّس ينمو (~2 KB) |
| الإلغاء | إسقاط فوري `drop(fut)` | `AbortController` يدوي | تمرير `context.Context` |

---

## مثال عملي: `Executor` و `Reactor` و `Waker` (جرس المطبخ بلا دوران نشط)

**المشكلة في جملة:** لو ظلّ النادل يركض إلى المطبخ كل مللي ثانية ليسأل «هل جهز الطبق؟»، لأحرق طاقته في سؤال فارغ (دوران نشط `Busy-Waiting`).

**تشبيه حسي واضح:** الحل في المطعم بسيط: عندما ينضج الطبق، يضغط الطاهي على **جرس المطبخ (`Waker`)**! ينقسم المطعم إذًا إلى ثلاثة أدوار واضحة:
- **`Executor` (المنفّذ — النادل):** يسحب المهام الجاهزة ويستدعي `poll` عليها.
- **`Reactor` (المراقِب — المطبخ ونظام التشغيل `epoll` على Linux):** ينتظر أحداث الشبكة والمؤقّتات في الخلفية بصفر استهلاك للمعالج.
- **`Waker` (جرس الإيقاظ):** مقبض خفيف يسلّمه المنفّذ إلى `Reactor`؛ فور جهوزية الحدث يرنّ الجرس `waker.wake()` فيعود المنفّذ لاستدعاء `poll` مرةً أخيرة.

**كود قصير (مستقبل يتنازل مرة واحدة ويرنّ الجرس لنفسه):**

```rust
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

struct YieldOnce {
    yielded: bool,
}

impl Future for YieldOnce {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if std::mem::replace(&mut self.yielded, true) {
            return Poll::Ready(());
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

let mut future = std::pin::pin!(YieldOnce { yielded: false });
let mut cx = Context::from_waker(Waker::noop());
let first_poll = future.as_mut().poll(&mut cx);
let second_poll = future.as_mut().poll(&mut cx);
assert_eq!(first_poll, Poll::Pending);
assert_eq!(second_poll, Poll::Ready(()));
```

جوهر العقد هنا هو الترتيب الإلزامي قبل إرجاع `Poll::Pending`: في الاستطلاع الأول يقلب `std::mem::replace(&mut self.yielded, true)` حالة `YieldOnce` ثم يرنّ الجرس عبر `cx.waker().wake_by_ref()` **قبل** التنازل عن الدور. لو أرجعت `Poll::Pending` دون تسجيل أو إيقاظ `Waker` لنامت المهمة في المنفّذ إلى الأبد؛ أمّا في الاستطلاع الثاني فتجد `self.yielded == true` وتكتمل بـ `Poll::Ready(())`.

---

## 2. المراجع الذاتية و `Pin` و `!Unpin`: لماذا لا نُحرّك المستقبل المثبّت؟

**المشكلة في جملة:** قد تحوي آلة حالات `async fn` مؤشّرًا ذاتيًا إلى حقل آخر داخل الكائن نفسه، فيؤدي نقله في الذاكرة إلى عنوان قديم ميت (**سلوك غير معرَّف `UB`**).

**تشبيه حسي واضح:** تخيّل بطاقة بريدية كُتب عليها: «المفتاح مخبّأ في السطر الثاني من هذه الورقة عند العنوان `0x1000`». لو نقلت الورقة إلى درج آخر (`0x2000`) دون تحديث العنوان، سيذهب من يقرأها إلى الدرج القديم الفارغ! الحل هو **تثبيت الورقة بدبوس (`Pin`)** ومنع نقلها ما دامت تحمل مرجعًا ذاتيًا (`!Unpin`).

**كود قصير:**

```rust
use std::marker::PhantomPinned;
use std::pin::Pin;

struct PinnedFrame {
    buf: [u8; 4],
    _pin: PhantomPinned,
}
impl PinnedFrame {
    fn bytes(self: Pin<&Self>) -> &[u8] {
        &self.get_ref().buf
    }
}
let frame = std::pin::pin!(PinnedFrame { buf: *b"rust", _pin: PhantomPinned });
println!("pinned={:?}", frame.as_ref().bytes());
// pinned=[114, 117, 115, 116]
```

إضافة الحقل `PhantomPinned` تُسقط سمة `Unpin` عن `PinnedFrame` فتُخبر المترجم بأن نقل القيمة بعد تثبيتها يُبطل عناوينها الداخلية. لذلك يحجب `std::pin::pin!` المتغير الأصلي على المكدّس بصفر تخصيص على الكومة، ويسمح بالقراءة الآمنة عبر `Pin<&Self>` فقط بينما يمنع استخراج `&mut PinnedFrame` أو تبديل موضعه في الذاكرة.

### خطأ قريب 1: استدعاء `poll` على مستقبل غير مثبّت (`E0599`)

تشترط `Future::poll` توقيع `self: Pin<&mut Self>`؛ لذا يرفض المترجم استدعاءها على قيمة عادية:

```rust
// ❌ محاولة تمرير Future غير مثبّت إلى poll مباشرةً (E0599)
use std::future::Future;

fn poll_wrong<F: Future>(mut fut: F, cx: &mut std::task::Context<'_>) {
    let _ = fut.poll(cx); // خطأ ترجمة E0599: poll تتطلب Pin<&mut Self>
}
```

لإصلاح هذا الخطأ (`E0599`)، ثبّت المستقبل أوّلًا عبر `std::pin::pin!(fut)` ثم استدعِ `fut.as_mut().poll(cx)` لتمرير `Pin<&mut Self>`.

### خطأ قريب 2: محاولة نقل قيمة `!Unpin` مثبّتة (`E0277`)

بوجود `PhantomPinned` يرفض `Pin::get_mut()` منح `&mut` فيمنع `std::mem::swap` وقت الترجمة:

```rust
// ❌ خطأ ترجمة E0277: SelfRef لا يطبّق Unpin فلا يسمح بـ get_mut() أو mem::swap
use std::marker::PhantomPinned;

struct SelfRef {
    _buf: [u8; 4],
    _pin: PhantomPinned,
}

let mut first = std::pin::pin!(SelfRef { _buf: *b"aaaa", _pin: PhantomPinned });
let mut second = std::pin::pin!(SelfRef { _buf: *b"bbbb", _pin: PhantomPinned });
// ❌ خطأ ترجمة E0277: SelfRef لا يطبّق Unpin
std::mem::swap(first.as_mut().get_mut(), second.as_mut().get_mut());
```

| أسلوب التثبيت | مكان التخصيص | متى تستخدمه؟ |
| --- | --- | --- |
| **`std::pin::pin!(fut)`** | المكدّس (صفر كومة) | الاستطلاع المحلي داخل دالة واحدة |
| **`Box::pin(fut)`** | الكومة (تخصيص واحد) | إرجاع `Future` من دالة أو تخزينه في `Vec` |

---

## 3. التنازل التعاوني والضغط العكسي (`Backpressure`)

**المشكلة في جملة:** المنفّذ غير المتزامن تعاوني لا ينتزع الخيط قسرًا؛ فإذا نامت مهمة واحدة بـ `std::thread::sleep` أو أُغرقت بقنوات غير محدودة، تتجمد مئات المهام الشقيقة أو تمتلئ الذاكرة.

**تشبيه حسي واضح:** في مطعمنا، إذا جلس النادل نفسه يقرأ كتابًا لخمس دقائق (حجب متزامن) تتعطل كل الطاولات العشر. أمّا إذا التزم بإرجاع `Poll::Pending` سريعًا ووضع حدًّا لعدد الطلبات المنتظرة، تبقى الخدمة سريعة ومستقرة.

**كود قصير:**

```rust
use std::sync::mpsc;

let (tx, rx) = mpsc::sync_channel::<&str>(2);
tx.try_send("req-1").unwrap();
tx.try_send("req-2").unwrap();
assert!(tx.try_send("req-3").is_err());
println!("queued={}", rx.try_iter().count());
// queued=2
```

تثبيت سعة القناة عند `2` عبر `mpsc::sync_channel` يحوّل الضغط العكسي إلى ثابت صريح لا يقبل التجاوز: تُقبل `"req-1"` و`"req-2"`، وتُرفض `"req-3"` فورًا بدل تراكم الطلبات في الذاكرة حتى نفادها، وهو الأساس الذي سنبني فوقه وقت تشغيل `Tokio` الكامل في [الدرس 4.5](05-tokio-runtime-patterns-and-pitfalls.md).

---

## قسم متقدم يمكن تخطيه: آلة الحالات، منفّذ مصغّر، `TimerFuture`، و `RawWakerVTable`

> هذا القسم يكشف ما يولّده `rustc` ويبني منفّذًا ومؤقّتًا حقيقيين بـ `std` وحدها؛ يمكنك تخطيه في القراءة الأولى والعودة إليه للتعمّق.

### أ) آلة حالات متعددة المراحل (`Handshake`)

تحوّل `rustc` كل `async fn` إلى تعداد `enum` يخزّن فقط المتغيرات الحية عبر كل `.await`؛ وحجم المستقبل (`Future`) يساوي حجم أكبر متغيّر في التعداد (`enum`).

أولًا، نعرّف حالتي الانتظار والإغلاق ودالة الانتقال `step` التي تعيد `None` في الاستطلاع الأول ثم `Some(token)` وتنتقل إلى `Closed` في الاستطلاع الثاني:

```rust
enum Handshake {
    WaitingAck { tag: u16, arrived: bool },
    Closed,
}

fn step(state: &mut Handshake) -> Option<u16> {
    if let Handshake::WaitingAck { arrived: flag @ false, .. } = state {
        *flag = true;
        return None;
    }
    match std::mem::replace(state, Handshake::Closed) {
        Handshake::WaitingAck { tag, .. } => Some(tag ^ 0x0010),
        Handshake::Closed => panic!("polled after completion"),
    }
}

let mut handshake = Handshake::WaitingAck { tag: 0x1234 ^ 0xA5A5, arrived: false };
assert!(step(&mut handshake).is_none());
assert_eq!(step(&mut handshake), Some(0xB781));
```

تقوم آلة الحالات هنا على ثابت انتقالي صارم يمنع إعادة الاستهلاك: في أول استدعاء لـ `step(&mut handshake)` يكون `arrived == false`، فتقلبه الآلة إلى `true` وتعيد `None` للتعليق المؤقت. وفي الاستدعاء الثاني يستبدل `std::mem::replace` الحالة فورًا بـ `Handshake::Closed` قبل إرجاع `Some(0xB781)`؛ وبذلك يتحوّل أي استطلاع ثالث بعد الاكتمال إلى `panic!` صريح بدل قراءة حالة مستهلكة.

ثانيًا، نحول آلة الحالات نفسها إلى مستقبل فعلي يطبّق `Future` عبر البنية `HandshakeFuture` والتعداد `HandshakeState` بثلاث حالات صريحة (`Init` ← `WaitingAck` ← `Closed`) مطابقةً لعقد `Future::poll`:
- **الاستطلاع الأول (`Init`):** ينقل الآلة إلى `WaitingAck`، ويسجّل الإيقاظ الذاتي عبر `cx.waker().wake_by_ref()` قبل التنازل، ثم يعيد `Poll::Pending`.
- **الاستطلاع الثاني (`WaitingAck`):** يغلق الآلة بالانتقال إلى `Closed`، ثم يعيد النتيجة النهائية `Poll::Ready(0xB781)`.
- **الاستطلاع الثالث (`Closed`):** يذعر برسالة صريحة (`panic!`) التزامًا بعقد `Future::poll` الذي يحظر استطلاع المستقبل بعد اكتماله.

```rust
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

enum HandshakeState {
    Init { tag: u16 },
    WaitingAck { tag: u16 },
    Closed,
}

struct HandshakeFuture {
    state: HandshakeState,
}

impl HandshakeFuture {
    fn new(tag: u16) -> Self {
        Self {
            state: HandshakeState::Init { tag },
        }
    }
}

impl Future for HandshakeFuture {
    type Output = u16;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u16> {
        let this = self.get_mut();
        match this.state {
            HandshakeState::Init { tag } => {
                this.state = HandshakeState::WaitingAck { tag };
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            HandshakeState::WaitingAck { tag } => {
                this.state = HandshakeState::Closed;
                Poll::Ready(tag ^ 0x0010)
            }
            HandshakeState::Closed => panic!("HandshakeFuture polled after completion"),
        }
    }
}

let mut future = std::pin::pin!(HandshakeFuture::new(0x1234 ^ 0xA5A5));
let mut cx = Context::from_waker(Waker::noop());
assert_eq!(future.as_mut().poll(&mut cx), Poll::Pending);
assert_eq!(future.as_mut().poll(&mut cx), Poll::Ready(0xB781));
let third_poll = catch_unwind(AssertUnwindSafe(|| {
    let _ = future.as_mut().poll(&mut cx);
}));
assert!(third_poll.is_err());
```

يمثّل `HandshakeState` دورة حياة المستقبل بالكامل دون ثغرات: في الاستطلاع الأول تنتقل الآلة من `Init` إلى `WaitingAck` وتستدعي `cx.waker().wake_by_ref()` **قبل** إرجاع `Poll::Pending` كي لا تنام المهمة للأبد، وفي الاستطلاع الثاني تنتقل إلى `Closed` قبل إرجاع `Poll::Ready(0xB781)`، أمّا الاستطلاع الثالث فيختبره `catch_unwind` للتأكد من تفعيل الذعر الصريح عند مخالفة عقد ما بعد الاكتمال.

### ب) منفّذ مصغّر بصفر دوران نشط (`std::task::Wake` + `thread::park`)

في المنفّذ الحقيقي نحتاج إلى نوم الخيط عند `Poll::Pending` حتى لا يستهلك المعالج. تطبّق البنية `ThreadUnparker` سمة `Wake` بصفر `unsafe` وتخزّن مقبض الخيط `thread` مع علم ذرّي `ready` يحمي من اليقظة الزائفة.

أولًا، نبني `ThreadUnparker` بحقول مسمّاة واضحة ونختبر تحويله إلى `Waker` عبر `Waker::from`:

```rust
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Wake, Waker};
use std::thread;

struct ThreadUnparker {
    thread: thread::Thread,
    ready: AtomicBool,
}

impl Wake for ThreadUnparker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.ready.store(true, Ordering::Release);
        self.thread.unpark();
    }
}

let unparker = Arc::new(ThreadUnparker {
    thread: thread::current(),
    ready: AtomicBool::new(false),
});
Waker::from(Arc::clone(&unparker)).wake_by_ref();
assert!(unparker.ready.load(Ordering::Acquire));
```

رفع `self.ready.store(true, Ordering::Release)` **قبل** `self.thread.unpark()` هو الثابت الذي يمنع سباق الإيقاظ الضائع: حتى لو استيقظ الخيط استيقاظًا زائفًا أو تحقق من العلم قبل وصول `unpark`، يرى التحديث بترتيب `Acquire` في الطرف الآخر. وتحويل `Arc<ThreadUnparker>` عبر `Waker::from` يبني جدول `Waker` قياسيًا بصفر `unsafe`.

ثانيًا، نركّب الدالة `block_on_mini` التي تستقبل علم الجهوزية و`Waker` المبني أعلاه، وتستطلع المستقبل في حلقة مع `thread::park()` عند `Poll::Pending`:

```rust
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

fn block_on_mini<F: Future>(fut: F, ready: &AtomicBool, waker: &Waker) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(waker);
    loop {
        if let Poll::Ready(val) = fut.as_mut().poll(&mut cx) {
            return val;
        }
        while !ready.swap(false, Ordering::Acquire) {
            std::thread::park();
        }
    }
}

let ready = AtomicBool::new(false);
assert_eq!(block_on_mini(std::future::ready(42), &ready, Waker::noop()), 42);
```

وجود `std::thread::park()` داخل حلقة `while !ready.swap(false, Ordering::Acquire)` يحمي المنفّذ من اليقظة الزائفة (`Spurious Wakeup`) دون أي دوران نشط: لا يعاود استطلاع `fut.as_mut().poll(&mut cx)` إلا بعد أن يستهلك إشارة جهوزية حقيقية أطلقها `Waker`.

### ج) مؤقّت قابل للإلغاء (`Drop` + `Condvar`) وحراسة `Waker::will_wake`

عند ربط `Future` بمؤقّت أو `Reactor` خلفي، قد يسقط المستدعي المستقبل قبل اكتماله. لذلك نفصل تصميم `TimerFuture` إلى جزأين واضحين: الإلغاء الآمن في `Drop` ثم الاستطلاع الآمن في `poll_timer`.

أولًا، نعرّف الحالة المشتركة `TimerState` بحقول مسمّاة صريحة ونطبّق `Drop` على `TimerFuture` لضبط `cancelled` وتحرير القفل قبل إشعار `Condvar`:

```rust
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::Waker;

struct TimerState {
    cancelled: bool,
    waker: Option<Waker>,
}

struct TimerFuture {
    shared: Arc<(Mutex<TimerState>, Condvar)>,
}

impl Drop for TimerFuture {
    fn drop(&mut self) {
        let mut state = self.shared.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.cancelled = true;
        state.waker = None;
        drop(state); // تحرير القفل قبل الإشعار
        self.shared.1.notify_one();
    }
}

let shared = Arc::new((
    Mutex::new(TimerState { cancelled: false, waker: None }),
    Condvar::new(),
));
drop(TimerFuture { shared: Arc::clone(&shared) });
assert!(shared.0.lock().unwrap().cancelled);
```

ثابت السلامة هنا مزدوج: إزالة `state.waker = None` عند الإلغاء تمنع بقاء مرجع زائد لمنفّذ لم يعد ينتظر النتيجة، واستدعاء `drop(state)` لتحرير `MutexGuard` صراحةً **قبل** `self.shared.1.notify_one()` يمنع إيقاظ الخيط الخلفي ليصطدم فورًا بقفل ما زال ممسوكًا.

ثانيًا، نكتب منطق الاستطلاع `poll_timer` بحقل `completed` وحراسة `Waker::will_wake` لتفادي استنساخ `Waker` مكررًا عندما لا يتغيّر المنفّذ:

```rust
use std::sync::{Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

struct TimerState {
    completed: bool,
    waker: Option<Waker>,
}

fn poll_timer(lock: &Mutex<TimerState>, cx: &mut Context<'_>) -> Poll<&'static str> {
    let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
    if state.completed {
        return Poll::Ready("استيقظت المهمة من الـ Reactor!");
    }
    if !state.waker.as_ref().is_some_and(|waker| waker.will_wake(cx.waker())) {
        state.waker = Some(cx.waker().clone());
    }
    Poll::Pending
}

let shared = Mutex::new(TimerState { completed: true, waker: None });
let mut cx = Context::from_waker(Waker::noop());
assert_eq!(poll_timer(&shared, &mut cx), Poll::Ready("استيقظت المهمة من الـ Reactor!"));
```

فحص `state.completed` تحت القفل يضمن عدم ضياع اكتمال سابق، وفحص `will_wake(cx.waker())` يحفظ كفاءة المسار الساخن بتجنّب استنساخ `Waker` ما دام المستقبل يُستطلع من المنفّذ نفسه، بينما يُحدّثه فورًا إذا انتقلت المهمة إلى منفّذ آخر قبل إرجاع `Poll::Pending`.

### د) تشريح `RawWakerVTable` وعقود `Pin`

- يتكوّن `Waker` داخليًا من مؤشر `*const ()` وجدول `RawWakerVTable` من 4 دوال (`clone`، `wake`، `wake_by_ref`، `drop`) يجب أن تكون آمنة عبر الخيوط لأن `Waker: Send + Sync`.
- ينصّ عقد `Pin` على عدم تحرير أو إعادة استخدام ذاكرة قيمة `!Unpin` مثبّتة قبل تشغيل `Drop::drop` عليها؛ وللتعامل مع حقول `!Unpin` دون `unsafe` يدوي تُستخدم حزمة `pin-project-lite`.
- **تطبيق عملي قابل للتشغيل:** جرّب `TimerFuture` وآلة الحالات `TwoPhaseStateMachine` في [`examples/level-04-tokio/src/async_internals.rs`](../examples/level-04-tokio/src/async_internals.rs) عبر `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example async_internals_and_cancel_safety`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **عقود الاستطلاع:** يحقّ للمنفّذ استدعاء `poll` مجددًا قبل جهوزية المورد (إيقاظ زائف)، لذا أعد فحص الشرط وسجّل `cx.waker()` قبل إرجاع `Poll::Pending`؛ وبعد عودة `Poll::Ready` لا يجوز استطلاع المستقبل مرةً أخرى.
- **متى يتوقف نموذج `async` عن كونه مفيدًا؟** للأعمال الحسابية الكثيفة على المعالج الخالية من انتظار الشبكة أو المؤقّتات، استخدم خيوط نظام تشغيل مخصّصة بدل إشغال المنفّذ التعاوني.

## خطأ شائع

> **الخطأ:** إرجاع `Poll::Pending` من `Future::poll` دون تسجيل `cx.waker()` لدى `Reactor`، أو استدعاء `waker.wake()` بينما قفل `MutexGuard` ما زال ممسوكًا.
> **التصحيح:** سجّل دائمًا أحدث `cx.waker()` (محروسًا بـ `will_wake`) قبل إرجاع `Poll::Pending` لتجنّب التعليق الأبدي، وحرّر القفل صراحةً عبر `drop(guard)` قبل `waker.wake()` لمنع الجمود الذاتي.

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

سيطبع **`انتهى التشغيل` فقط** ولن يطبع `"بدأ التنفيذ"` أبدًا؛ لأن `work()` يبني مستقبلًا كسولًا دون استدعاء `poll` عليه، ثم يسقط `_fut` عند نهاية النطاق.

</details>

## تحدي

ابنِ هيكلًا مسمّى `BackoffTicksFuture { remaining_ticks: u8, delays_ms: Vec<u32> }` يطبّق `Future<Output = Vec<u32>>`:

- إذا كان `remaining_ticks == 0` فأعد `Poll::Ready(std::mem::take(&mut this.delays_ms))`، وإلا ألحق `10` (أو ضعف آخر قيمة في `delays_ms`) وأنقص `remaining_ticks` ثم استدعِ `cx.waker().wake_by_ref()` وأعد `Poll::Pending`.
- ثبّت المستقبل عبر `std::pin::pin!` واستطلعه بـ `Waker::noop()` لـ `3` خطوات تبدأ من `10`.

<details>
<summary>الحل المقترح</summary>

```rust,lib
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct BackoffTicksFuture {
    pub remaining_ticks: u8,
    pub delays_ms: Vec<u32>,
}

impl Future for BackoffTicksFuture {
    type Output = Vec<u32>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Vec<u32>> {
        let this = self.get_mut();
        if this.remaining_ticks == 0 {
            return Poll::Ready(std::mem::take(&mut this.delays_ms));
        }
        let next_delay = this.delays_ms.last().map_or(10, |last_delay| last_delay * 2);
        this.delays_ms.push(next_delay);
        this.remaining_ticks -= 1;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
```

استخدام `std::mem::take(&mut this.delays_ms)` عند وصول `remaining_ticks == 0` ينقل ملكية المتجه المتجمّع إلى `Poll::Ready` دون استنساخ، بينما يحفظ استدعاء `cx.waker().wake_by_ref()` قبل كل `Poll::Pending` عقد إعادة الجدولة لدى المنفّذ في كل خطوة تراجع.

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `SumFuture` و `TwoStageStateMachine` و `poll_to_ready` و `block_on_reactor` في [`ex-04-atomics/src/futures.rs`](../exercises/ex-04-atomics/src/futures.rs)، وأصلح تدريب `Pin`/`!Unpin` في [`ex-04-atomics/drills/04_pin_unpin_self_ref.rs`](../exercises/ex-04-atomics/drills/04_pin_unpin_self_ref.rs).

---

- دوال `async fn` في Rust كسولة: لا تبدأ العمل حتى يستدعي المنفّذ `Future::poll`، وتعيد `Poll::Pending` عند الانتظار أو `Poll::Ready` عند الاكتمال.
- يتعاون `Executor` و `Reactor` عبر جرس `Waker` لتشغيل آلاف المهام بصفر دوران نشط، بينما يمنع `Pin` و `!Unpin` نقل آلات الحالات ذاتية المرجع.
- تجنّب أي حجب متزامن داخل `poll`، وسجّل `cx.waker()` قبل `Poll::Pending`، وحرّر الأقفال دائمًا قبل استدعاء `waker.wake()`.

**المصادر:** [The Asynchronous Programming in Rust Book](https://rust-lang.github.io/async-book/)، [std::pin Module Docs](https://doc.rust-lang.org/std/pin/index.html)، [std::future::Future Docs](https://doc.rust-lang.org/std/future/trait.Future.html) | **السابق:** [4.3 الأنماط الخالية من الأقفال (Lock-Free)](03-lock-free-patterns.md) | **التالي:** [4.5 وقت تشغيل Tokio: الأنماط، القنوات، والمزالق](05-tokio-runtime-patterns-and-pitfalls.md) | **الدليل:** [دليل المستوى](./README.md)
