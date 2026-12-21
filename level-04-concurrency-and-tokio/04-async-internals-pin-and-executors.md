# 4.4 داخليات `async`/`Future`، `Pin`، والضغط العكسي (Backpressure)

دالة `async fn` في Rust لا تُشغّل خيطًا ولا تبدأ التنفيذ عند استدعائها؛ هي تُحوَّل وقت الترجمة إلى **آلة حالات (State Machine)** تطبّق سمة **`Future`**، ولا تتقدّم خطوة واحدة إلا عندما يستدعي المنفّذ (**Executor** مثل Tokio) دالة **`poll(Pin<&mut Self>, &mut Context)`**.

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

> **حدود المنفّذ التعليمي (`block_on`):** تعتمد دالة `block_on` هنا على حلقة استطلاع نشط (Busy-Polling) غير محدودة مع `RawWaker` وهمي لا يفعل شيئًا، وهي مخصّصة فقط للـ `Future` التعليمية المتزامنة التي تجهز محليًا. لو استُخدمت مع `Future` حقيقي لعمليات I/O يعيد `Poll::Pending` بانتظار الشبكة أو القرص، فستستهلك **100% من المعالج (CPU)** دون ركن الخيط (Thread Parking). أمّا منفّذات الإنتاج مثل **Tokio** فتُركن الخيط عند `Poll::Pending` ولا تُوقظه إلا عبر مفاعل نظام التشغيل (**OS Reactor**: `epoll`/`kqueue`/`io_uring`) واستدعاء `Waker::wake()`. كما يوفّر Rust 1.85+ الدالة الآمنة `std::task::Waker::noop()` بديلًا عن `unsafe { Waker::from_raw(...) }` (وأبقينا `RawWaker` هنا للتوافق مع الإصدارات الأقدم).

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

### `Unpin` مقابل `!Unpin` (`PhantomPinned`)

تسمح `Countdown::poll` بتعديل `self.0` مباشرةً عبر `Pin<&mut Self>` لأن `u8` (وبالتالي `Countdown`) يطبّق سمة التمييز التلقائية **`Unpin`**، التي تُعلم المترجم أن نقل القيمة في الذاكرة آمن دائمًا:

- **`Unpin` (الافتراضي لمعظم الأنواع، مثل `u8` و `Countdown`):** لا يحمل مراجع ذاتية، لذلك يتيح `Pin<&mut T>` الحصول على `&mut T` بأمان (عبر `DerefMut` أو `Pin::get_mut`) وتعديل الحقول مباشرةً كما في `self.0 -= 1`.
- **`!Unpin` (الأنواع التي تحتوي `std::marker::PhantomPinned` مثل آلات حالات `async fn` ذات المراجع الذاتية):** يمنع `Pin<&mut T>` استخراج `&mut T` آمنًا حتى لا تُنقل القيمة (مثلًا عبر `std::mem::swap`) فتتلف مؤشراتها الداخلية؛ ولا يُسمح بتعديل حقولها إلا بإسقاط مثبّت (Pin Projection) آمن أو عبر `unsafe` مع ضمان عدم نقلها.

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

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نموذج السحب (Poll-based) في Rust فريد؟** في لغات أخرى تبدأ الـ Promise فورًا وتخصّص Heap؛ في Rust الـ `Future` كسول وصفري التخصيص حتى يُشغَّل، وإلغاء مهمة يعني مجرد `drop(fut)` فتتحرر كل مواردها فورًا.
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
لأن `work()` يُنشئ `Future` كسولًا فقط دون استدعاء `poll` عليه (وسيحذّرك المترجم أن الـ `Future` لم يُستخدم).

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

**المصادر:** The Asynchronous Programming in Rust Book، Tokio Tutorial، Rust for Rustaceans (Ch. 8) | **التالي:** [4.5 وقت تشغيل Tokio: الأنماط، القنوات، والمزالق](05-tokio-runtime-patterns-and-pitfalls.md)
