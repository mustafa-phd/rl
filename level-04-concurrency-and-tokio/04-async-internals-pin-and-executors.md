# 4.4 داخليات `async`/`Future`، `Pin`، والضغط العكسي (Backpressure)

دالة `async fn` في Rust لا تُشغّل خيطًا ولا تبدأ التنفيذ عند استدعائها؛ هي تُحوَّل وقت الترجمة إلى **آلة حالات (State Machine)** تطبّق سمة **`Future`**، ولا تتقدّم خطوة واحدة إلا عندما يستدعي المنفّذ (**Executor** مثل Tokio) دالة **`poll(Pin<&mut Self>, &mut Context)`**.

**خريطة الدرس:** نبدأ بمثال عملي لـ `Future` و`Poll` و`Waker`، ثم نقارن التزامن بالخيوط مقابل `async`/Tokio ونشرح دور `Pin` في منع نقل الهياكل ذاتية الإشارة وقواعد الضغط العكسي (`Backpressure`).

## مثال عملي

```rust
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

// تنفيذ Future يدويًا لفهم آلية Poll::Pending مقابل Poll::Ready
struct Countdown(u8);

impl Future for Countdown {
    type Output = &'static str;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.0 == 0 {
            Poll::Ready("تمّ الإنجاز!")
        } else {
            self.0 -= 1;
            cx.waker().wake_by_ref(); // يخبر المنفّذ: أيقظني لاحقًا لإعادة الـ poll
            Poll::Pending
        }
    }
}

// منفّذ (Executor) تعليمي مصغّر بـ std فقط (استطلاع نشط للـ Futures الجاهزة محليًا فقط)
fn block_on<F: Future>(fut: F) -> F::Output {
    fn clone(_: *const ()) -> RawWaker { dummy_raw_waker() }
    fn noop(_: *const ()) {}
    fn dummy_raw_waker() -> RawWaker {
        const VT: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        RawWaker::new(std::ptr::null(), &VT)
    }
    let waker = unsafe { Waker::from_raw(dummy_raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut); // تثبيت الـ Future في الذاكرة قبل أول poll
    loop {
        if let Poll::Ready(val) = fut.as_mut().poll(&mut cx) {
            return val;
        }
    }
}

fn main() {
    let result = block_on(Countdown(2));
    println!("{result}");
}
```

> **حدود المنفّذ التعليمي (`block_on`) وتقييد `cx.waker().wake_by_ref()`:**
> - **متى يصحّ `cx.waker().wake_by_ref()` داخل `poll`؟** استدعاء `wake_by_ref()` فورًا قبل إرجاع `Poll::Pending` كما في `Countdown` صالح **فقط للتنازل التعاوني (Cooperative Yielding)** — أي عندما تكون المهمة جاهزة للمتابعة فورًا لكنها تفسح الدور لمهام أخرى (مثل `tokio::task::yield_now()`). **لا يجوز استخدامه أبدًا عند انتظار I/O أو حدث خارجي:** استدعاؤه بلا شرط يسبّب **دورانًا نشطًا بنسبة 100% CPU (Busy-Spin)** لأن المنفّذ يعيد استطلاع المهمة فورًا، بينما إرجاع `Poll::Pending` دون تسجيل `cx.waker()` لدى مفاعل نظام التشغيل أو مصدر الحدث يسبّب **فقدان الإيقاظ (`Lost Wakeup`)** فتعلّق المهمة إلى الأبد.
> - **حدود `block_on` التعليمي:** تعتمد دالة `block_on` هنا على حلقة استطلاع نشط (Busy-Polling) غير محدودة مع `RawWaker` وهمي لا يفعل شيئًا، وهي مخصّصة فقط للـ `Future` التعليمية المتزامنة التي تجهز محليًا. أمّا منفّذات الإنتاج مثل **Tokio** فتُركن الخيط عند `Poll::Pending` ولا تُوقظه إلا عبر مفاعل نظام التشغيل (**OS Reactor**: `epoll`/`kqueue`/`io_uring`) واستدعاء `Waker::wake()`. كما يوفّر Rust 1.85+ الدالة الآمنة `std::task::Waker::noop()` بديلًا عن `unsafe { Waker::from_raw(...) }` (وأبقينا `RawWaker` هنا للتوافق مع الإصدارات الأقدم).

### خطأ قريب (Near-Miss)

```rust
use std::future::Future;

// ❌ محاولة تمرير Future غير مثبّت (Pin) مباشرةً إلى poll
fn poll_wrong<F: Future>(mut fut: F, cx: &mut std::task::Context<'_>) {
    let _ = fut.poll(cx); // خطأ ترجمة E0599: الدالة poll تتطلب Pin<&mut Self>!
}

fn main() {}
```

**لماذا يفشل؟** قد تحتوي آلة الحالات المولّدة من `async fn` على **مراجع ذاتية (Self-Referential Pointers)** عبر نقاط `.await`؛ لو نُقلت الـ `Future` في الذاكرة بعد بدء `poll` لفسدت تلك المراجع. **`Pin<&mut F>`** يمنع نقلها بعد التثبيت.

### تفكيك `async fn` وصيغة `self: Pin<&mut Self>` وآلة الحالات الذاتية المرجع

- **صيغة المستقبل `self: Pin<&mut Self>`:** هي صيغة مستقبل مخصّص (Arbitrary Self Type) تمنع استدعاء `.poll(cx)` مباشرةً على `F` أو `&mut F` (لذلك فشل المثال القريب أعلاه بـ `E0599`)؛ يجب أولًا تثبيت الـ `Future` ثم استعارة `Pin<&mut F>` في كل جولة عبر `fut.as_mut().poll(&mut cx)` دون استهلاك التثبيت.
- **تفكيك `async fn`:** تُحوِّل `rustc` الدالة `async fn read_len() -> usize` إلى دالة عادية `fn read_len() -> impl Future<Output = usize>` تُعيد `enum` مجهولًا (آلة حالات) يمثّل كل متغيّر (`variant`) فيه نقطة تعليق عند `.await` ويحفظ المتغيرات الحية عبر تلك النقطة.
- **لماذا ينكسر النقل عبر `.await`؟** إذا احتفظت الدالة بمرجع لمتغير محلي عبر `.await`، يتحوّل المرجع داخل الـ `enum` إلى مؤشر داخلي يشير إلى عنوان الحقل الآخر داخل نفس الـ `enum`. عند نقل القيمة إلى عنوان جديد في الذاكرة يتغيّر عنوان الحقل بينما يبقى المؤشر الداخلي مشيرًا للعنوان القديم (مؤشر معلّق / UB):

```rust
use std::marker::PhantomPinned;
use std::pin::Pin;

// تمثيل مبسّط لآلة الحالات التي يولّدها المترجم عند الاحتفاظ بمرجع لـ `buf` عبر `.await`
enum SelfRefState {
    Start,
    Awaiting {
        buf: [u8; 4],          // مخزّن مضمَّن داخل الـ enum نفسه (يتغيّر عنوانه عند أي نقل!)
        ptr_to_buf: *const u8, // يشير إلى عنوان `buf` بعد التثبيت؛ أي نقل للـ enum يجعله مؤشرًا معلّقًا!
        _pin: PhantomPinned,   // يجعله !Unpin فيمنع استخراج &mut Self من Pin<&mut Self>
    },
    Done,
}

fn inspect_pinned(state: Pin<&mut SelfRefState>) -> usize {
    match &*state {
        SelfRefState::Start | SelfRefState::Done => 0,
        SelfRefState::Awaiting { buf, ptr_to_buf, .. } => {
            let _ = ptr_to_buf.is_null();
            buf.len()
        }
    }
}

fn main() {
    let mut s = std::pin::pin!(SelfRefState::Start);
    assert_eq!(inspect_pinned(s.as_mut()), 0);
    let mut waiting = std::pin::pin!(SelfRefState::Awaiting {
        buf: *b"rust",
        ptr_to_buf: std::ptr::null(), // يُربط بـ buf.as_ptr() فقط بعد التثبيت
        _pin: PhantomPinned,
    });
    assert_eq!(inspect_pinned(waiting.as_mut()), 4);
    let mut done = std::pin::pin!(SelfRefState::Done);
    assert_eq!(inspect_pinned(done.as_mut()), 0);
    println!("self-referential state machine pinned");
}
```

### `Unpin` مقابل `!Unpin`، والتثبيت على المكدّس (`pin!`) مقابل الكومة (`Box::pin`)

تسمح `Countdown::poll` بتعديل `self.0` مباشرةً عبر `Pin<&mut Self>` لأن `u8` (وبالتالي `Countdown`) يطبّق سمة التمييز التلقائية **`Unpin`**، التي تُعلم المترجم أن نقل القيمة في الذاكرة آمن دائمًا:

- **`Unpin` (الافتراضي لمعظم الأنواع، مثل `u8` و `Countdown`):** لا يحمل مراجع ذاتية، لذلك يتيح `Pin<&mut T>` الحصول على `&mut T` بأمان (عبر `DerefMut` أو `Pin::get_mut`) وتعديل الحقول مباشرةً كما في `self.0 -= 1`.
- **`!Unpin` (الأنواع التي تحتوي `std::marker::PhantomPinned` مثل آلات حالات `async fn` ذات المراجع الذاتية):** يمنع `Pin<&mut T>` استخراج `&mut T` آمنًا حتى لا تُنقل القيمة (مثلًا عبر `std::mem::swap`) فتتلف مؤشراتها الداخلية؛ ولا يُسمح بتعديل حقولها إلا بإسقاط مثبّت هيكلي (**Structural Pin Projection**) عبر حزمة **`pin-project-lite`** الآمنة بدل كتابة `unsafe { self.map_unchecked_mut(...) }` يدويًا.
- **ضمان الإسقاط في `Pin` (`Pin` Drop Guarantee) وعلاقته بـ `std::mem::forget`:** ينصّ عقد `Pin` على أن ذاكرة أي قيمة `!Unpin` مثبّتة **لا يجوز تحريرها أو إعادة استخدامها أبدًا قبل تشغيل `Drop::drop` عليها**. ولأن `std::mem::forget` دالة آمنة تتخطّى `Drop::drop`، لو ثُبّتت قيمة `!Unpin` (مثل مخزن DMA/io_uring أو عقدة قائمة متداخلة) على المكدّس ثم أُسقِط إطار المكدّس بعد `mem::forget` دون تشغيل `Drop::drop`، لأُعيد استخدام ذاكرة المكدّس بينما لا تزال المؤشرات الداخلية أو النواة تشير إليها (**Use-After-Free / UB**)! لذلك تحجب `std::pin::pin!` المتغير الأصلي داخل النطاق وتضمن استدعاء `drop` قبل الخروج، بينما في `Box::pin` يؤدي `mem::forget` إلى تسريب ذاكرة الكومة دون إعادة استخدامها أبدًا حفاظًا على الضمان.

| أسلوب التثبيت | مكان التخصيص | قابلية نقل المقبض | متى تستخدمه؟ |
| --- | --- | --- | --- |
| **`std::pin::pin!(fut)`** | على **المكدّس (Stack)** — صفر تخصيص Heap | لا يمكن إرجاعه خارج النطاق الحالي (`Pin<&mut F>`) | الاستطلاع المحلي داخل دالة واحدة (`block_on`، `tokio::select!`) |
| **`Box::pin(fut)`** | على **الكومة (Heap)** — تخصيص واحد | المقبض `Pin<Box<F>>` يحقّق `Unpin` ويمكن نقله/إرجاعه لأن عنوان `F` على الكومة ثابت | إرجاع `Future` من دالة، تخزين `Pin<Box<dyn Future>>` في `Vec`/`struct`، أو تمريره عبر خيوط |

```rust
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

fn poll_once<F: Future + ?Sized>(fut: Pin<&mut F>) -> Poll<F::Output> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    fut.poll(&mut cx)
}

fn main() {
    // 1) تثبيت على المكدّس: صفر Heap، محصور في النطاق الحالي
    let mut stack_fut = std::pin::pin!(async { 21 + 21 });
    assert_eq!(poll_once(stack_fut.as_mut()), Poll::Ready(42));

    // 2) تثبيت على الكومة: يمكن تخزينه في مصفوفة أو إرجاعه من دالة (Pin<Box<dyn Future>>)
    let mut heap_fut: Pin<Box<dyn Future<Output = u32>>> = Box::pin(async { 7 * 6 });
    assert_eq!(poll_once(heap_fut.as_mut()), Poll::Ready(42));
    println!("stack pin! and heap Box::pin verified");
}
```

### تفكيك `RawWakerVTable` (مؤشرات الدوال الأربع)

يتكوّن `Waker` داخليًا من مؤشر بيانات معتم `*const ()` (غالبًا مؤشر إلى مهمة مغلّفة في `Arc<Task>`) وجدول دوال ثابت `&'static RawWakerVTable` يضمّ أربع دوال تحكم ملكية الإيقاظ وإعادة جدولة المهمة:

| مؤشر الدالة في `RawWakerVTable` | التوقيع | المسؤولية ودلالات الملكية |
| --- | --- | --- |
| **`clone`** | `unsafe fn(*const ()) -> RawWaker` | ينسخ المقبض بزيادة عدّاد المراجع (مثل `Arc::increment_strong_count`) ويعيد `RawWaker` جديدًا لنفس المهمة |
| **`wake`** | `unsafe fn(*const ())` | يُوقظ المهمة (يعيدها لطابور المنفّذ) **ويستهلك** ملكية الـ `Waker` (يُنقص عدّاد المراجع أو يُحرّر المقبض) |
| **`wake_by_ref`** | `unsafe fn(*const ())` | يُوقظ المهمة **دون استهلاك** الـ `Waker` — يتفادى تكلفة `clone + drop` عند الإيقاظ المتكرر |
| **`drop`** | `unsafe fn(*const ())` | يُحرّر الموارد ويُنقص عدّاد المراجع عند إسقاط الـ `Waker` دون استدعاء `wake` |

> **عقد الأمان `Send + Sync` لدوال `RawWakerVTable`:** يطبّق **`Waker`** سمتَي **`Send + Sync`** بلا شروط! لذلك يُلزم العقد غير الآمن لـ `Waker::from_raw` أن يكون مؤشر البيانات `*const ()` **وجميع الدوال الأربع في `RawWakerVTable` (`clone`، `wake`، `wake_by_ref`، `drop`) آمنةً تمامًا للتنفيذ المتزامن عبر الخيوط (`Send + Sync`)** — مثل استخدام عدّاد مراجع ذرّي (`Arc`) وطابور إيقاظ متزامن. استخدام حالة غير متزامنة (مثل `Rc` أو مؤشر محلي لخيط واحد) خلف `RawWaker` يسبّب **سباق بيانات (Data Race UB)** فور إرسال الـ `Waker` أو نسخه عبر خيط آخر.

## مقارنة: التزامن بالخيوط مقابل `async`/Tokio + قواعد الضغط العكسي

| المعيار | خيوط نظام التشغيل (`std::thread`) | `async` + Runtime (مثل **Tokio**) |
| --- | --- | --- |
| المثالي لـ | حسابات ثقيلة على المعالج (CPU-bound) | آلاف الاتصالات المتزامنة (I/O-bound: شبكات، مقابس) |
| تكلفة المهمة | ~2MB Stack لكل خيط + تبديل سياق بالنواة | بضع مئات بايت (State Machine) + تبديل تعاوني سريع |
| خطر الحجب | عادي | **خطير:** أي `std::thread::sleep` أو قفل ثقيل يعطّل كامل خيط العامل في Tokio! |

- **الضغط العكسي (Backpressure) في الأنظمة الإنتاجية:**
  - استخدم قنوات محدودة (`tokio::sync::mpsc::channel(cap)`) ومحدّدات تزامن (`tokio::sync::Semaphore`) بدل إطلاق `tokio::spawn` بلا سقف لكل طلب قادم.
  - ضع مهلة (`tokio::time::timeout`) لكل عملية شبكة، وتذكّر أن إلغاء `Future` يتم ببساطة بإسقاطه (`drop`) عند أي `.await` (**Cancel Safety**).

```rust
// [خارجي: يتطلب حزمة tokio] نمط Backpressure إنتاجي بـ Semaphore + timeout
let permit = semaphore.acquire_owned().await?;
tokio::spawn(async move {
    let _permit = permit; // يُحرّر تلقائيًا عند انتهاء المهمة أو إلغائها
    let _ = tokio::time::timeout(Duration::from_secs(5), handle(req)).await;
});
```

> **تطبيق عملي قابل للتشغيل:** جرّب ضغط `tokio::sync::Semaphore` العكسي بـ `acquire_owned` مع اختبار حتمي يتحقق من عدم تجاوز سقف التزامن في حزمة [`level-04-tokio`](../examples/level-04-tokio/) عبر:
> `cargo test --manifest-path examples/Cargo.toml -p level-04-tokio`
>
> **تعمّق إنتاجي في الدرس التالي ([4.5](05-tokio-runtime-patterns-and-pitfalls.md)):** يغطّي الدرس 4.5 بالتفصيل تقييد `spawn_blocking` بـ `Semaphore` وعزل حسابات المعالج في `rayon::ThreadPool` + `oneshot` ومخاطر `block_in_place`، إضافةً إلى **طوابير المهام الدائمة (Durable Job Queues)** ونمط **Transactional Outbox** وعقود الإيجار (`SKIP LOCKED` / `libsql` WAL) و `DLQ` لأن قنوات `mpsc` في الذاكرة تفقد مهامها عند `OOMKill`/`SIGKILL`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نموذج السحب (Poll-based) في Rust فريد؟** في لغات أخرى تبدأ الـ Promise فورًا وتخصّص Heap؛ في Rust الـ `Future` كسول وصفري التخصيص حتى يُشغَّل، وإلغاء مهمة يعني مجرد `drop(fut)` فتتحرر كل مواردها فورًا.
- **عقود استطلاع المنفّذ (Executor Poll Contracts):**
  - **الإيقاظ الزائف (Spurious Wakeups):** يحقّ للمنفّذ استدعاء `poll` في أي وقت حتى لو لم يجهز المورد بعد؛ لذلك يجب على كل تطبيق `Future::poll` إعادة فحص شرط الجاهزية وتخزين أحدث `cx.waker()` قبل إرجاع `Poll::Pending` (لا تفترض أبدًا أن الاستدعاء يعني الجاهزية).
  - **الاستطلاع بعد `Poll::Ready` (Poll After Ready):** فور إرجاع `Poll::Ready` يُعدّ الـ `Future` منتهيًا؛ إعادة استطلاعه تنتهك عقد السمة وتسبّب **`panic!`** في آلات حالات `async fn` (`async fn resumed after completion`) ما لم يُغلَّف بـ `FusedFuture`. يجب على المنفّذ التوقف عن استطلاعه أو إسقاطه فورًا.
- **خطر Cancel Safety:** إذا أُلغيت مهمة عبر `tokio::select!` أثناء انتظار `.await` بعد أن قرأت نصف بيانات من قناة، قد تُفقد حالة وسيطة إن لم تصمّم المهمة لتكون آمنة للإلغاء.

## خطأ شائع

> **الخطأ:** الإمساك بقفل `std::sync::Mutex` عبر نقطة `.await` داخل `async fn`.
> **التصحيح:** `MutexGuard` لا يطبّق `Send` وقد يعطّل خيط المنفّذ أو يسبّب Deadlock؛ حرّر قفل `std::sync::Mutex` قبل `.await` دائمًا (داخل `{ ... }`)، ولا تستخدم `tokio::sync::Mutex` إلا عند الضرورة القصوى لحماية مورد عبر `.await`.

## توقّع النتيجة

هل سيطبع هذا البرنامج `"بدأ التنفيذ"`؟

```rust
async fn work() {
    println!("بدأ التنفيذ");
}

fn main() {
    let _fut = work();
    println!("انتهى main");
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`انتهى main` فقط** ولن يطبع `"بدأ التنفيذ"` أبدًا!
لأن `work()` يُنشئ `Future` كسولًا فقط دون استدعاء `poll` عليه (استدعاء `work();` وحده دون ربط يُطلق تحذير `unused_must_use` من المترجم، بينما ربطه بالمتغير `_fut` هنا يُسكت هذا التحذير).

</details>

## تحدي

عدّل هيكل `Countdown` من المثال العملي ليحمل رقمًا `n: u32` ويجمع الأرقام من `n` حتى `1` (في كل `poll` يضيف `n` إلى `acc` وينقص `n`) ويعيد `Poll::Ready(acc)` عند `n == 0`، وشغّله عبر `block_on` لـ `n = 4` (النتيجة `10`).

<details>
<summary>الحل المقترح</summary>

```rust
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

struct SumFuture { n: u32, acc: u32 }

impl Future for SumFuture {
    type Output = u32;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u32> {
        if self.n == 0 {
            Poll::Ready(self.acc)
        } else {
            let cur = self.n;
            self.acc += cur;
            self.n -= 1;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

// منفّذ تعليمي بالاستطلاع النشط (Busy-Polling) مع RawWaker صامت:
// مناسب للـ Futures التعليمية الجاهزة محليًا فقط، وليس لمهام I/O الحقيقية (Poll::Pending).
fn block_on<F: Future>(fut: F) -> F::Output {
    fn clone(_: *const ()) -> RawWaker { raw() }
    fn noop(_: *const ()) {}
    fn raw() -> RawWaker {
        const VT: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        RawWaker::new(std::ptr::null(), &VT)
    }
    let waker = unsafe { Waker::from_raw(raw()) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) { return v; }
    }
}

fn main() {
    assert_eq!(block_on(SumFuture { n: 4, acc: 0 }), 10);
    println!("sum=10");
}
```

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `SumFuture` (`Future::poll` مع `Pin<&mut Self>`) و `poll_to_ready` (منفّذ استطلاع آمن بصفر `unsafe` عبر `Waker::noop()`) في [`ex-04-atomics/src/futures.rs`](../exercises/ex-04-atomics/src/futures.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics`.

---

- `async fn` يولّد آلة حالات كسولة (`Future`) لا تتحرك إلا عبر `poll(Pin<&mut Self>, &mut Context)` من Executor.
- `Pin` يحمي الأنواع `!Unpin` (التي تحتوي `PhantomPinned` أو مراجع ذاتية) من النقل في الذاكرة بعد بدء التنفيذ، بينما تسمح الأنواع `Unpin` بالتعديل المباشر عبر `Pin<&mut Self>`.
- في خدمات الإنتاج: لا تحجب خيوط Tokio، حرّر `std::sync::Mutex` قبل `.await`، وطبّق Backpressure بـ Bounded Channels و `Semaphore` و `timeout`.

**المصادر:** [The Asynchronous Programming in Rust Book](https://rust-lang.github.io/async-book/)، [Tokio Tutorial](https://tokio.rs/tokio/tutorial)، Rust for Rustaceans (Ch. 8) | **السابق:** [4.3 الأنماط الخالية من الأقفال (Lock-Free)](03-lock-free-patterns.md) | **التالي:** [4.5 وقت تشغيل Tokio: الأنماط، القنوات، والمزالق](05-tokio-runtime-patterns-and-pitfalls.md)
