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

// منفّذ (Executor) مصغّر بـ std فقط يوضح كيف يشغّل Tokio الـ Future فعليًا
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

### خطأ قريب (Near-Miss)

```rust
use std::future::Future;
use std::pin::Pin;

// ❌ محاولة تمرير Future غير مثبّت (Pin) مباشرةً إلى poll
fn poll_wrong<F: Future>(mut fut: F, cx: &mut std::task::Context<'_>) {
    let _ = fut.poll(cx); // خطأ ترجمة E0599: الدالة poll تتطلب Pin<&mut Self>!
}

fn main() {}
```

**لماذا يفشل؟** قد تحتوي آلة الحالات المولّدة من `async fn` على **مراجع ذاتية (Self-Referential Pointers)** عبر نقاط `.await`؛ لو نُقلت الـ `Future` في الذاكرة بعد بدء `poll` لفسدت تلك المراجع. **`Pin<&mut F>`** يمنع نقلها بعد التثبيت.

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
// let permit = semaphore.acquire_owned().await?;
// tokio::spawn(async move {
//     let _permit = permit; // يُحرّر تلقائيًا عند انتهاء المهمة أو إلغائها
//     let _ = tokio::time::timeout(Duration::from_secs(5), handle(req)).await;
// });
```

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

---

- `async fn` يولّد آلة حالات كسولة (`Future`) لا تتحرك إلا عبر `poll(Pin<&mut Self>, &mut Context)` من Executor.
- `Pin` يحمي المراجع الذاتية داخل الـ `Future` من النقل في الذاكرة بعد بدء التنفيذ.
- في خدمات الإنتاج: لا تحجب خيوط Tokio، حرّر `std::sync::Mutex` قبل `.await`، وطبّق Backpressure بـ Bounded Channels و `Semaphore` و `timeout`.

**المصادر:** The Asynchronous Programming in Rust Book، Tokio Tutorial، Rust for Rustaceans (Ch. 8) | **التالي:** [5.1 المؤشرات الخام وثوابت السلامة](../level-05-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md)
