# 4.4 داخليات `async`/`Future`، `Pin`، والمنفّذات (`Executor` و `Reactor`)

**كيف يخدم خادم واحد 10,000 اتصال شبكة متزامن باستخدام 4 خيوط معالج فقط؟** لو أنشأت خيط نظام تشغيل لكل اتصال لاستنزفت الذاكرة سريعًا بينما يقضي كل خيط 99% من وقته نائمًا بانتظار الشبكة. تحلّ البرمجة غير المتزامنة (`async`) هذه المشكلة بتحويل كل مهمة إلى كائن خفيف يتوقف عند الانتظار ويعيد المعالج فورًا لمهمة أخرى.

**خريطة الدرس:** نبدأ بتشبيه المطعم والنادل لفهم الصورة الكاملة دون مصطلحات معقدة، ثم نبني أربعة مفاهيم واحدًا تلو الآخر بأسلوب الخطوات الأربع: `Future` و `Poll`، ثم `Waker` و `Executor` و `Reactor`، ثم `Pin` و `!Unpin`، ثم التنازل التعاوني والضغط العكسي. ونختم بقسم متقدم اختياري لتشريح آلات الحالات وبناء منفّذ مصغّر.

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

**ما يحدث خطوة خطوة:**
1. تُنشئ `ready(42u16)` مستقبلًا (`Future`) جاهزًا فورًا بالقيمة `42`.
2. يثبّت الماكرو `std::pin::pin!(fut)` المستقبل في مكانه على المكدّس (وسنشرح سبب التثبيت في القسم 3).
3. نبني سياق استطلاع `Context` مزوّدًا بجرس إيقاظ فارغ `Waker::noop()` للاختبار.
4. نستدعي `poll(&mut cx)` فتعود فورًا بالنتيجة `Poll::Ready(42)`.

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
use std::{future::Future, pin::Pin, task::{Context, Poll, Waker}};

struct YieldOnce(bool);
impl Future for YieldOnce {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 { return Poll::Ready(()); }
        self.0 = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
let (mut f, mut cx) = (std::pin::pin!(YieldOnce(false)), Context::from_waker(Waker::noop()));
assert_eq!((f.as_mut().poll(&mut cx), f.as_mut().poll(&mut cx)), (Poll::Pending, Poll::Ready(())));
```

**ما يحدث خطوة خطوة:**
1. في أول استدعاء لـ `poll`، تكون `self.0 == false`؛ فيبدّلها المستقبل إلى `true`.
2. يستدعي `cx.waker().wake_by_ref()` ليخبر المنفّذ: «أعد استطلاعي لاحقًا»، ثم يعيد `Poll::Pending` لإفساح الدور لغيره.
3. في الاستدعاء الثاني يجد `self.0 == true` فيعيد `Poll::Ready(())` وتنتهي المهمة.

---

## 3. المراجع الذاتية و `Pin` و `!Unpin`: لماذا لا نُحرّك المستقبل المثبّت؟

**المشكلة في جملة:** عندما يحوّل `rustc` دالة `async fn` إلى آلة حالات (`enum`)، قد يحتوي أحد الحقول على مؤشر يشير إلى حقل آخر داخل الكائن نفسه؛ فإذا نُقل الكائن إلى عنوان جديد في الذاكرة صار المؤشر يشير إلى عنوان قديم ميت (سلوك غير معرَّف `UB`).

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
    fn bytes(self: Pin<&Self>) -> &[u8] { &self.get_ref().buf }
}
let frame = std::pin::pin!(PinnedFrame { buf: *b"rust", _pin: PhantomPinned });
assert_eq!(frame.as_ref().bytes(), b"rust");
println!("pinned={:?}", frame.as_ref().bytes());
// pinned=[114, 117, 115, 116]
```

**ما يحدث خطوة خطوة:**
1. وجود `PhantomPinned` يُسقط سمة `Unpin` عن `PinnedFrame` فيخبر المترجم: «هذا النوع لا يجوز نقله بعد التثبيت».
2. يثبّت `std::pin::pin!` القيمة على المكدّس بصفر تخصيص على الكومة ويحجب المتغير الأصلي.
3. تستطيع القراءة الآمنة عبر `Pin<&Self>`، بينما يمنع المترجم استخراج `&mut PinnedFrame` أو تبديل مكانه.

### خطأ قريب 1: استدعاء `poll` على مستقبل غير مثبّت (`E0599`)

تشترط `Future::poll` توقيع `self: Pin<&mut Self>`؛ لذا يرفض المترجم استدعاءها على قيمة عادية:

```rust
use std::future::Future;

// ❌ محاولة تمرير Future غير مثبّت إلى poll مباشرةً
fn poll_wrong<F: Future>(mut fut: F, cx: &mut std::task::Context<'_>) {
    let _ = fut.poll(cx); // خطأ ترجمة E0599: poll تتطلب Pin<&mut Self>
}
```

لإصلاح هذا الخطأ (`E0599`)، ثبّت المستقبل أوّلًا عبر `std::pin::pin!(fut)` ثم استدعِ `fut.as_mut().poll(cx)` لتمرير `Pin<&mut Self>`.

### خطأ قريب 2: محاولة نقل قيمة `!Unpin` مثبّتة (`E0277`)

بوجود `PhantomPinned` يرفض `Pin::get_mut()` منح `&mut` فيمنع `std::mem::swap` وقت الترجمة:

```rust
use std::marker::PhantomPinned;

struct SelfRef { _buf: [u8; 4], _pin: PhantomPinned }

let mut a = std::pin::pin!(SelfRef { _buf: *b"aaaa", _pin: PhantomPinned });
let mut b = std::pin::pin!(SelfRef { _buf: *b"bbbb", _pin: PhantomPinned });
// ❌ خطأ ترجمة E0277: SelfRef لا يطبّق Unpin
std::mem::swap(a.as_mut().get_mut(), b.as_mut().get_mut());
```

| أسلوب التثبيت | مكان التخصيص | متى تستخدمه؟ |
| --- | --- | --- |
| **`std::pin::pin!(fut)`** | المكدّس (صفر كومة) | الاستطلاع المحلي داخل دالة واحدة |
| **`Box::pin(fut)`** | الكومة (تخصيص واحد) | إرجاع `Future` من دالة أو تخزينه في `Vec` |

---

## 4. التنازل التعاوني والضغط العكسي (`Backpressure`)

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

**ما يحدث خطوة خطوة:**
1. ننشئ قناة محدودة بسعة `2` لفرض ضغط عكسي صريح.
2. ينجح إدخال `"req-1"` و `"req-2"`، بينما يُرفض `"req-3"` فورًا عند امتلاء السعة بدل تضخيم الذاكرة.
3. نتحقق من وجود عنصرين فقط في الطابور قبل الانتقال إلى وقت تشغيل `Tokio` الكامل في [الدرس 4.5](05-tokio-runtime-patterns-and-pitfalls.md).

---

## قسم متقدم يمكن تخطيه: آلة الحالات، منفّذ مصغّر، `TimerFuture`، و `RawWakerVTable`

> هذا القسم يكشف ما يولّده `rustc` ويبني منفّذًا ومؤقّتًا حقيقيين بـ `std` وحدها؛ يمكنك تخطيه في القراءة الأولى والعودة إليه للتعمّق.

### أ) آلة حالات متعددة المراحل (`Handshake`)

تحوّل `rustc` كل `async fn` إلى `enum` يخزّن فقط المتغيرات الحية عبر كل `.await`؛ وحجم الـ `Future` يساوي حجم أكبر متغيّر في الـ `enum`.

أولًا، نعرّف الحالات الثلاث ودالة الانتقال `step` التي تحوّل `Init` إلى `WaitingAck` وتعيد `None` عند وجوب الانتظار أو `Some(token)` عند الاكتمال:

```rust
enum Handshake { Init { nonce: u16 }, WaitingAck { tag: u16, arrived: bool }, Closed }

impl Handshake {
    fn step(&mut self) -> Option<u16> {
        loop {
            match self {
                Self::Init { nonce } => {
                    *self = Self::WaitingAck { tag: *nonce ^ 0xA5A5, arrived: false };
                }
                Self::WaitingAck { arrived, .. } if !*arrived => {
                    *arrived = true;
                    return None;
                }
                Self::WaitingAck { tag, .. } => {
                    let t = *tag ^ 0x0010;
                    *self = Self::Closed;
                    return Some(t);
                }
                Self::Closed => panic!("polled after completion"),
            }
        }
    }
}
let mut hs = Handshake::Init { nonce: 0x1234 };
assert_eq!((hs.step(), hs.step()), (None, Some(0xB781)));
```

**ما يحدث خطوة خطوة:**
1. في الاستدعاء الأول لـ `step()` تنتقل الآلة من `Init` إلى `WaitingAck` مع `tag = 0x1234 ^ 0xA5A5`، ثم تضبط `arrived = true` وتعيد `None` للتوقف مؤقتًا.
2. في الاستدعاء الثاني تعثر على `arrived == true` فتحسب `token = 0xB781` وتنتقل إلى `Closed`، وأي استدعاء ثالث يطلق `panic!` لحماية العقد.

ثانيًا، نغلّف `step()` داخل `Future::poll` كي يوقظ المستقبل نفسه عبر `cx.waker().wake_by_ref()` قبل إرجاع `Poll::Pending`:

```rust
use std::{future::Future, pin::Pin, task::{Context, Poll, Waker}};

enum Handshake { WaitingAck { tag: u16, arrived: bool }, Closed }
impl Future for Handshake {
    type Output = u16;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u16> {
        match self.get_mut() {
            Self::WaitingAck { arrived, .. } if !*arrived => {
                *arrived = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            this @ Self::WaitingAck { .. } => {
                let prev = std::mem::replace(this, Self::Closed);
                let Self::WaitingAck { tag, .. } = prev else { unreachable!() };
                Poll::Ready(tag ^ 0x0010)
            }
            Self::Closed => panic!("polled after completion"),
        }
    }
}
let mut f = std::pin::pin!(Handshake::WaitingAck { tag: 0x1234 ^ 0xA5A5, arrived: false });
let mut cx = Context::from_waker(Waker::noop());
assert_eq!(f.as_mut().poll(&mut cx), Poll::Pending);
assert_eq!(f.as_mut().poll(&mut cx), Poll::Ready(0xB781));
```

**ما يحدث خطوة خطوة:**
1. في الاستطلاع الأول، قبل إرجاع `Poll::Pending`، يسجّل المستقبل إيقاظًا عبر `cx.waker().wake_by_ref()` حتى لا يعلّق المنفّذ للأبد.
2. في الاستطلاع الثاني يستبدل `std::mem::replace` الحالة بـ `Closed` ويعيد `Poll::Ready(0xB781)`.

### ب) منفّذ مصغّر بصفر دوران نشط (`std::task::Wake` + `thread::park`)

في المنفّذ الحقيقي نحتاج إلى نوم الخيط عند `Poll::Pending` حتى لا يستهلك المعالج. تطبّق البنية `ThreadUnparker` سمة `Wake` بصفر `unsafe` وتخزّن علمًا ذرّيًا يحمي من اليقظة الزائفة.

أولًا، نبني `ThreadUnparker` ونختبر تحويله إلى `Waker` عبر `Waker::from`:

```rust
use std::{sync::{Arc, atomic::{AtomicBool, Ordering}}, task::{Wake, Waker}, thread};

struct ThreadUnparker { thread: thread::Thread, ready: AtomicBool }
impl Wake for ThreadUnparker {
    fn wake(self: Arc<Self>) { self.wake_by_ref(); }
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

**ما يحدث خطوة خطوة:**
1. عند استدعاء `wake_by_ref()` يرفع `ThreadUnparker` العلم الذرّي `ready = true` بترتيب `Release` ثم يستدعي `self.thread.unpark()`.
2. يحوّل `Waker::from(Arc::clone(&unparker))` البنية إلى `Waker` قياسي بصفر `unsafe` ويسمح بتمريره إلى `Context`.

ثانيًا، نركّب الدالة `block_on_mini` التي تستطلع المستقبل في حلقة وتُنام الخيط بـ `thread::park()` عند `Poll::Pending`:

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
    let u = Arc::new(ThreadUnparker { thread: thread::current(), ready: AtomicBool::new(false) });
    let (waker, mut fut) = (Waker::from(Arc::clone(&u)), std::pin::pin!(fut));
    let mut cx = Context::from_waker(&waker);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => while !u.ready.swap(false, Ordering::Acquire) { thread::park(); },
        }
    }
}
assert_eq!(block_on_mini(std::future::ready(42)), 42);
```

**ما يحدث خطوة خطوة:**
1. يثبّت `std::pin::pin!(fut)` المستقبل على المكدّس، ثم تدخل الحلقة في `fut.as_mut().poll(&mut cx)` وتعيد `val` فور وصول `Poll::Ready`.
2. عند `Poll::Pending` تنام الحلقة عبر `thread::park()` داخل `while !u.ready.swap(false, Ordering::Acquire)` لتفادي اليقظة الزائفة وصفر دوران نشط.

### ج) مؤقّت قابل للإلغاء (`Drop` + `Condvar`) وحراسة `Waker::will_wake`

عند ربط `Future` بمؤقّت أو `Reactor` خلفي، قد يسقط المستدعي المستقبل قبل اكتماله. لذلك نفصل تصميم `TimerFuture` إلى جزأين واضحين: الإلغاء الآمن في `Drop` ثم الاستطلاع الآمن في `Future::poll`.

أولًا، نعرّف الحالة المشتركة `TimerState` ونطبّق `Drop` لضبط علم الإلغاء وتحرير القفل قبل إشعار `Condvar`:

```rust
use std::{sync::{Arc, Condvar, Mutex, PoisonError}, task::Waker};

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
let state = TimerState { completed: false, cancelled: false, waker: None };
let shared = Arc::new((Mutex::new(state), Condvar::new()));
drop(TimerFuture(Arc::clone(&shared)));
let st = shared.0.lock().unwrap();
assert!(!st.completed && st.cancelled);
```

**ما يحدث خطوة خطوة:**
1. عند إسقاط `TimerFuture`، يقفل `Drop` الحالة المشتركة ويضبط `cancelled = true` ويزيل أي `Waker` مخزّن حتى لا يحتفظ بمرجع زائد.
2. يستدعي `drop(st)` لتحرير `MutexGuard` صراحةً *قبل* `cvar.notify_one()` حتى يستيقظ الخيط الخلفي دون أن يصطدم بقفل ممسوك.

ثانيًا، نطبّق `Future::poll` بحراسة `Waker::will_wake` لتفادي استنساخ `Waker` مكررًا عندما لا يتغيّر المنفّذ:

```rust
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

struct TimerState { completed: bool, waker: Option<Waker> }
struct TimerFuture(Arc<Mutex<TimerState>>);
impl Future for TimerFuture {
    type Output = &'static str;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut st = self.0.lock().unwrap_or_else(PoisonError::into_inner);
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
let shared = Arc::new(Mutex::new(TimerState { completed: true, waker: None }));
let mut fut = std::pin::pin!(TimerFuture(shared));
let mut cx = Context::from_waker(Waker::noop());
assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready("استيقظت المهمة من الـ Reactor!"));
```

**ما يحدث خطوة خطوة:**
1. تفحص `poll` العلم `st.completed` تحت القفل؛ فإن اكتمل المؤقّت تعيد `Poll::Ready(...)` فورًا.
2. إن لم يكتمل بعد، تفحص `will_wake(cx.waker())` فلا تستنسخ `cx.waker()` إلا إذا تغيّر الجرس، ثم تعيد `Poll::Pending`.

### د) تشريح `RawWakerVTable` وعقود `Pin`

- يتكوّن `Waker` داخليًا من مؤشر `*const ()` وجدول `RawWakerVTable` من 4 دوال (`clone`، `wake`، `wake_by_ref`، `drop`) يجب أن تكون آمنة عبر الخيوط لأن `Waker: Send + Sync`.
- ينصّ عقد `Pin` على عدم تحرير أو إعادة استخدام ذاكرة قيمة `!Unpin` مثبّتة قبل تشغيل `Drop::drop` عليها؛ وللتعامل مع حقول `!Unpin` دون `unsafe` يدوي تُستخدم حزمة `pin-project-lite`.
- **تطبيق عملي قابل للتشغيل:** جرّب `TimerFuture` وآلة الحالات في [`examples/level-04-tokio/src/async_internals.rs`](../examples/level-04-tokio/src/async_internals.rs) عبر `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example async_internals_and_cancel_safety`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **عقود الاستطلاع:** يحقّ للمنفّذ استدعاء `poll` مجددًا قبل جهوزية المورد (إيقاظ زائف)، لذا أعد فحص الشرط وسجّل `cx.waker()` قبل إرجاع `Poll::Pending`؛ وبعد عودة `Poll::Ready` لا يجوز استطلاع المستقبل مرةً أخرى.
- **متى يتوقف نموذج `async` عن كونه مفيدًا؟** للأعمال الحسابية الكثيفة على المعالج الخالية من انتظار الشبكة أو المؤقّتات، استخدم خيوط نظام تشغيل مخصّصة بدل إشغال المنفّذ التعاوني.

## خطأ شائع

> **الخطأ:** إرجاع `Poll::Pending` من `Future::poll` دون تسجيل `cx.waker()` لدى الـ `Reactor`، أو استدعاء `waker.wake()` بينما قفل `MutexGuard` ما زال ممسوكًا.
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

ابنِ هيكلًا `BackoffTicksFuture { remaining: u8, next_delay_ms: u32, schedule: Vec<u32> }` يطبّق `Future<Output = Vec<u32>>`: إذا كان `remaining == 0` يعيد `Poll::Ready(std::mem::take(&mut this.schedule))`، وإلا يلحق `next_delay_ms` بالجدول ويضاعفه وينقص `remaining` ويستدعي `cx.waker().wake_by_ref()` ثم يعيد `Poll::Pending`. ثبّته بـ `std::pin::pin!` واستطلعه بـ `Waker::noop()` لـ `3` خطوات تبدأ من `10`.

<details>
<summary>الحل المقترح</summary>

```rust
use std::{future::Future, pin::{pin, Pin}, task::{Context, Poll, Waker}};
struct BackoffTicksFuture { remaining: u8, next_delay_ms: u32, schedule: Vec<u32> }
impl Future for BackoffTicksFuture {
    type Output = Vec<u32>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let t = self.get_mut();
        if t.remaining == 0 { return Poll::Ready(std::mem::take(&mut t.schedule)); }
        t.schedule.push(t.next_delay_ms);
        (t.next_delay_ms, t.remaining) = (t.next_delay_ms * 2, t.remaining - 1);
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
let mut f = pin!(BackoffTicksFuture { remaining: 3, next_delay_ms: 10, schedule: vec![] });
assert!((0..4).map(|_| f.as_mut().poll(&mut Context::from_waker(Waker::noop()))).last().is_some());
```

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `SumFuture` و `TwoStageStateMachine` و `poll_to_ready` و `block_on_reactor` في [`ex-04-atomics/src/futures.rs`](../exercises/ex-04-atomics/src/futures.rs)، وأصلح تدريب `Pin`/`!Unpin` في [`ex-04-atomics/drills/04_pin_unpin_self_ref.rs`](../exercises/ex-04-atomics/drills/04_pin_unpin_self_ref.rs).

---

- دوال `async fn` في Rust كسولة: لا تبدأ العمل حتى يستدعي المنفّذ `Future::poll`، وتعيد `Poll::Pending` عند الانتظار أو `Poll::Ready` عند الاكتمال.
- يتعاون `Executor` و `Reactor` عبر جرس `Waker` لتشغيل آلاف المهام بصفر دوران نشط، بينما يمنع `Pin` و `!Unpin` نقل آلات الحالات ذاتية المرجع.
- تجنّب أي حجب متزامن داخل `poll`، وسجّل `cx.waker()` قبل `Poll::Pending`، وحرّر الأقفال دائمًا قبل استدعاء `waker.wake()`.

**المصادر:** [The Asynchronous Programming in Rust Book](https://rust-lang.github.io/async-book/)، [std::pin Module Docs](https://doc.rust-lang.org/std/pin/index.html)، [std::future::Future Docs](https://doc.rust-lang.org/std/future/trait.Future.html) | **السابق:** [4.3 الأنماط الخالية من الأقفال (Lock-Free)](03-lock-free-patterns.md) | **التالي:** [4.5 وقت تشغيل Tokio: الأنماط، القنوات، والمزالق](05-tokio-runtime-patterns-and-pitfalls.md) | **الدليل:** [دليل المستوى](./README.md)
