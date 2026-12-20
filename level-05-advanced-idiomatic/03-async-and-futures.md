# 5.3 البرمجة غير المتزامنة (`async`/`await`, `Future` الكسول، والـ Runtime)

الدالة المعرّفة بـ `async fn` **لا تنفّذ كودها عند استدعائها**؛ بل تُرجع قيمة تطبّق سمة **`Future`** كسولة (Lazy) لا تتحرك خطوة واحدة حتى يقوم مشغّل (**Runtime** مثل **Tokio**) باستدعاء `.poll()` عليها أو تنتظرها بـ `.await`.

## مثال عملي (بمكتبة `std` فقط لفهم الآلية الحقيقية)

```rust
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

async fn compute(x: i32) -> i32 {
    x * 2
}

async fn pipeline() -> i32 {
    let a = compute(10).await;      // .await تسلّم التحكم حتى تجهز القيمة
    let b = compute(a + 1).await;
    b
}

// مشغّل مصغّر (Mini Executor) يوضّح ماذا يفعل Tokio خلف الكواليس
fn run_simple<F: Future>(future: F) -> F::Output {
    let mut fut = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(val) = fut.as_mut().poll(&mut cx) {
            return val;
        }
    }
}

fn main() {
    let result = run_simple(pipeline());
    println!("النتيجة غير المتزامنة: {result}");
}
```

### خطأ قريب (Near-Miss)

```rust
async fn fetch_value() -> i32 {
    42
}

// ❌ استخدام .await داخل دالة عادية غير async
fn main() {
    let v = fetch_value().await; // ❌ خطأ: `.await` is only allowed inside `async` functions and blocks
    println!("{v}");
}
```

**لماذا يفشل؟** `.await` يوقف المهمة الحالية مؤقتًا ويُرجع `Poll::Pending` للمشغّل، وهذا غير ممكن إلا داخل `async fn` أو `async { ... }`؛ في المشاريع الحقيقية تستخدم `#[tokio::main]` لتحويل `main` وتشغيل مشغّل Tokio.

## مقارنة: الخيوط (`std::thread`) مقابل `async`/Tokio

| المعيار | الخيوط (`std::thread`) | البرمجة غير المتزامنة (`async` + Tokio) |
| --- | --- | --- |
| الأنسب لـ | حسابات ثقيلة على المعالج (CPU-bound) | آلاف عمليات الشبكة والملفات المتزامنة (I/O-bound) |
| التكلفة لكل مهمة | مكدس ذاكرة خاص لكل خيط (أكبر) | آلة حالة صغيرة جدًا (State Machine) |
| هل تحتاج مكتبة خارجية؟ | لا (مدمجة في `std`) | نعم لمشغّل عملي (أشهرها **Tokio**) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يوجد Runtime مدمج في `std`؟** لتظل Rust صالحة للأنظمة المدمجة (Embedded) والخوادم الضخمة معًا؛ تختار أنت المشغّل المناسب لبيئتك (مثل `tokio` للخوادم أو `embassy` للأنظمة المدمجة).
- **متى يفسد `async` أداءك؟** عند وضع عملية حجب طويلة (مثل `std::thread::sleep` أو حساب ثقيل) داخل `async fn`؛ فهذا يجمّد خيط الـ Runtime ويعطّل باقي المهام! استخدم `tokio::time::sleep` للانتظار أو `spawn_blocking` للحساب الثقيل.

## خطأ شائع

> **الخطأ:** استدعاء `do_work();` لدالة `async` ونسيان `.await` ظنًا أنها بدأت بالعمل في الخلفية كما في JavaScript `Promise`.
> **التصحيح:** `Future` في Rust كسولة بالكامل (وليس مثل JS Promise النشطة فورًا)؛ استدعاء `do_work();` دون `.await` لا ينفّذ سطرًا واحدًا منها!

## توقّع النتيجة

هل سيطبع الكود التالي `"بدأ العمل!"`؟

```rust
async fn do_work() {
    println!("بدأ العمل!");
}

fn main() {
    let _future = do_work(); // لم نعمل poll أو await
    println!("انتهى main");
}
```

<details>
<summary>تحقق من توقعك</summary>

**لا! سيطبع `انتهى main` فقط.**
لأن `do_work()` أنشأت كائن `Future` فقط ولم يُستدعَ عليها `poll` أبدًا، فلم يُنفّذ جسمها إطلاقًا.

</details>

## تحدي

أضف دالة `async fn add_five(x: i32) -> i32` وأخرى `async fn workflow(start: i32) -> i32` تستدعي `add_five(start).await` ثم تضرب الناتج في `3`، وشغّلها باستخدام `run_simple` من المثال أعلاه للقيمة `5` (النتيجة المتوقعة `30`).

<details>
<summary>الحل المقترح</summary>

```rust
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

async fn add_five(x: i32) -> i32 {
    x + 5
}

async fn workflow(start: i32) -> i32 {
    let step1 = add_five(start).await;
    step1 * 3
}

fn run_simple<F: Future>(future: F) -> F::Output {
    let mut fut = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(val) = fut.as_mut().poll(&mut cx) {
            return val;
        }
    }
}

fn main() {
    println!("النتيجة: {}", run_simple(workflow(5)));
}
```

</details>

---

- `Future` في Rust كسولة: لا يحدث أي تنفيذ حتى يُستدعى `.await` داخل Runtime (مثل Tokio).
- اختر `async` للعمليات الكثيفة بالشبكة والانتظار (I/O-bound)، واختر الخيوط للحسابات الثقيلة (CPU-bound).
- لا تضع عمليات حجب طويلة (`std::thread::sleep`) داخل دوال `async` حتى لا تجمّد خيط المشغّل.

**المصادر:** The Asynchronous Programming in Rust Book، Tokio Tutorial | **التالي:** [5.4 الماكرو، unsafe، وأنماط Rust الاصطلاحية](04-macros-unsafe-and-patterns.md)
