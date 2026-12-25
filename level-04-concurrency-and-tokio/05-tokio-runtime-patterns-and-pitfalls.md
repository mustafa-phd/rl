# 4.5 أوقات التشغيل غير المتزامنة (`Tokio`، `smol`، `async-std`): المعمارية، القنوات، والمزالق

**Tokio** هو وقت التشغيل (`Async Runtime`) القياسي لخدمات الشبكة عالية الأداء في Rust؛ يجمع بين **مُجدوِل يسرق العمل (`Work-Stealing`)** و**مفاعل أحداث (`mio` فوق `epoll`/`kqueue`/`IOCP`)** مع `tokio::spawn` وأربع قنوات متخصصة و`tokio::select!` والضغط العكسي وعزل المهام الحاجبة. وتجاوره خيارات مثل **`smol`** الخفيف، بينما يُعدّ **`async-std`** قديمًا ومتوقّفًا.

> **حدود الملكية والترابط المنهجي:** يركّز هذا الدرس (**4.5**) على أساسيات وقت تشغيل **`Tokio`** ومزالقه.
> أمّا طوابير المهام الدائمة ونمط `Transactional Outbox` وسجلّ `WAL` فيغطّيها الدرس التالي [4.5ب](05b-durable-queues-and-graceful-workers.md)، بينما تغطّي الدروس [5.1](../level-05-web-and-databases/01-web-apis-axum-hyper-reqwest.md) و[5.1ب](../level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md) خدمات الويب و`gRPC`.

**خريطة الدرس:** نبدأ بلبنات `Tokio` الأساسية ومثال الخدمة الإنتاجية، ثم نشرح قيود `Send` عبر `.await` واختيار الأقفال، ثم نقارن أوقات التشغيل ومعمارية `Work-Stealing` و`LocalSet` والقنوات الأربع، ثم نعالج سلامة الإلغاء في `select!` وعزل المهام الحاجبة (`spawn_blocking`/`rayon`) وملاحظة تشخيص `SpanTrace`.

## 1. لبنات `Tokio` الأساسية خطوةً بخطوة

قبل تركيب خدمة `Tokio` كاملة، نثبّت مسؤولية كل لبنة على حدة في خطوة صافية واحدة:

1. **قناة محدودة للضغط العكسي (`tokio::sync::mpsc::channel`):** تُنشئ قناة متعددة المرسِلين ومستقبِل واحد بسعة محدودة؛ عند امتلاء السعة يعلّق `tx.send(...).await` المرسِل تعاونيًا بدل استنزاف الذاكرة.
2. **رمز الإلغاء التعاوني (`tokio_util::sync::CancellationToken`):** يُستنسخ لكل مهمة عاملة، وعند استدعاء `cancel.cancel()` يستيقظ `w_cancel.cancelled().await` لدى جميع المستمعين فورًا.
3. **جدولة المهام (`tokio::spawn` + `async move`):** يُرسل `Future` مستقلًا إلى مُجدوِل `Work-Stealing` بقيد `Send + 'static` حتى يمكن ترحيله بين الخيوط بأمان.
4. **السباق التعاوني (`tokio::select!`) ونقطة الدخول (`#[tokio::main]`):** يستطلع `select!` عدة مستقبلات معًا ويُسقط الفروع الخاسرة فورًا، بينما يحوّل `#[tokio::main]` دالة `async fn main()` إلى منشئ `Runtime` يستدعي `block_on`.

```rust
// [خارجي: يتطلب حزمة tokio] قناة محدودة للضغط العكسي
async fn send_bounded() -> Result<(), tokio::sync::mpsc::error::SendError<String>> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(128);
    tx.send("طلب-1".into()).await?;
    let _first = rx.recv().await;
    Ok(())
}
```

## مثال عملي: خدمة `Tokio` بضغط عكسي وإيقاف سلس

نجمع الآن اللبنات الأربع في خدمة واحدة تستقبل الطلبات عبر قناة محدودة وتُغلق بنظافة عند وصول إشارة `Ctrl+C`:

```rust
// [خارجي: يتطلب حزم tokio و tokio-util]
#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(128);
    let cancel = tokio_util::sync::CancellationToken::new();
    let w_cancel = cancel.clone();
    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = w_cancel.cancelled() => break,
                Some(msg) = rx.recv() => println!("معالجة: {msg}"),
                else => break,
            }
        }
    });
    tx.send("طلب-1".into()).await?;
    cancel.cancel();
    handle.await?;
    Ok(())
}
```

> **تطبيق عملي قابل للتشغيل:** شغّل أمثلة `Tokio` الفعلية في [`examples/level-04-tokio/`](../examples/level-04-tokio/):
> `cargo test --manifest-path examples/Cargo.toml -p level-04-tokio`
> و`cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example tasks_and_channels`
> و`cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example select_and_shutdown`.

### خطأ قريب (Near-Miss 1): تمرير نوع غير `Send` (`Rc`) إلى مهمة متزامنة

في مُجدوِل `Work-Stealing` قد تُستأنف المهمة على خيط عامل مختلف؛ لذا يرفض المترجم التقاط `Rc<i32>` داخل `async move` موجّهة إلى دالة تشترط `Send + 'static`:

<!-- verify: uncoded-compile-fail -->
```rust
use std::rc::Rc;

fn spawn_like<F: std::future::Future<Output = ()> + Send + 'static>(_f: F) {}

let shared = Rc::new(10); // Rc غير آمن للنقل بين الخيوط (!Send)
spawn_like(async move {
    // ❌ خطأ ترجمة: future cannot be sent between threads safely
    println!("{}", shared);
});
```

**لماذا يفشل؟** لأن `Rc<T>` يستخدم عدّاد مراجع غير ذرّي (`!Send`)؛ استبدله بـ `Arc<T>` عند مشاركة البيانات عبر المهام المجدولة.

---

## 2. قيود `Send` عبر `.await` واختيار الأقفال (`std::sync::Mutex` مقابل `tokio::sync::Mutex`)

لأن `rustc` يخزّن كل متغير محلي حيّ عبر `.await` داخل `enum` آلة الحالات، فإن إبقاء **`std::sync::MutexGuard<'_, T>`** (وهو `!Send`) حيًّا عبر `.await` يجعل الـ `Future` كله `!Send` ويرفض المترجم تمريره إلى `tokio::spawn`.

### خطأ قريب (Near-Miss 2): الإمساك بـ `std::sync::MutexGuard` عبر `.await`

حتى عندما يكون القفل داخل `Arc<Mutex<T>>`، فإن إبقاء الحارس حيًّا عبر نقطة التعليق يُفشل قيد `Send`:

<!-- verify: uncoded-compile-fail -->
```rust
use std::sync::{Arc, Mutex};

fn spawn_like<F: std::future::Future<Output = ()> + Send + 'static>(_f: F) {}

let counter = Arc::new(Mutex::new(0u32));
spawn_like(async move {
    let mut guard = counter.lock().unwrap(); // MutexGuard<'_, u32> هو !Send
    *guard += 1;
    // ❌ خطأ ترجمة: future cannot be sent between threads safely لأن guard حيّ عبر .await!
    std::future::ready(()).await;
    drop(guard); // متأخر جدًا: الحارس مخزّن في حالة الـ enum أثناء التعليق
});
```

**قاعدة عمر المؤقّتات (`Temporary Lifetime Extension` في Rust 2024):** يُسقط شرط `if` العادي الحارس المؤقّت قبل جسم الكتلة، بينما يمدّد `if let` و`match` عمر مؤقّت تعبير الفحص عبر فرع المطابقة (مع إسقاطه قبل فرع `else` فقط في Rust 2024). النمط الآمن الموحّد هو نسخ القيمة في متغير محلي أو حصر القفل داخل `{ ... }` قبل `.await`.

| الخيار | سمة `Send` للحارس | التكلفة والميكانيكا | متى تختاره؟ |
| --- | --- | --- | --- |
| **`std::sync::Mutex` (يُسقَط قبل `.await`)** | `!Send` (يُحرَّر قبل التعليق) | أسرع بكثير؛ قفل نظام تشغيل مباشر بلا جدولة async | **الافتراضي** للأقسام الحرجة القصيرة في الذاكرة (عدّادات، `HashMap`) |
| **`tokio::sync::Mutex` (عبر `.await`)** | **`Send`** (آمن للترحيل) | أبطأ نسبيًا؛ طابور انتظار async مع `Waker` | **فقط** عند الحاجة الفعلية لإمساك القفل عبر `.await` (مقبس I/O أو معاملة DB) |
| **مهمة مالكة + `mpsc` (Actor)** | بلا أقفال مشتركة | تمرير رسائل منظّم بضغط عكسي واضح | أنظف لإدارة الموارد غير المتزامنة المشتركة دون تنافس أقفال |

---

## 3. أوقات التشغيل، جدولة `Work-Stealing` و`LocalSet`، والقنوات الأربع

قبل اختيار وقت التشغيل أو القناة، قارن الخصائص التشغيلية لكل خيار في الجدول التالي:

| العنصر | السلوك / الوضع في المنظومة | متى تستخدمه؟ |
| --- | --- | --- |
| **`Tokio`** | المعيار القياسي (`multi_thread` Work-Stealing أو `current_thread`) | خوادم الإنتاج ومنظومة `axum`/`tonic`/`reqwest` |
| **`smol`** | وقت تشغيل خفيف وبسيط ومجزّأ (`async-io`/`async-executor`) | أدوات خفيفة تريد تبعيات أقل وزمن ترجمة أسرع |
| **`async-std`** | **قديم ومتوقّف التطوير (`Legacy/Discontinued`)** | تجنّبه في المشاريع الجديدة؛ هاجر إلى `Tokio` أو `smol` |
| **`mpsc` / `oneshot`** | `mpsc` طابور محدود (`Backpressure`)؛ `oneshot` رد واحد | طوابير عمّال (`mpsc`)، أو Request/Response وإلغاء مفرد (`oneshot`) |
| **`broadcast` / `watch`** | `broadcast` نسخة لكل مستقبِل؛ `watch` يحفظ **آخر قيمة فقط** | بث أحداث (`broadcast`)، أو إعدادات حية وإشارة إيقاف (`watch`) |

- **معمارية `Work-Stealing` والميزانية التعاونية (`tokio::task::coop` و`yield_now`):** يملك كل خيط عامل طابورًا محليًا مع خانة `LIFO` لمحلية الكاش، ويشترك العمّال في طابور عام، وعند فراغ عامل يسرق نصف طابور عامل آخر. كما تُمنح كل جولة `poll` ميزانية `128` عملية على موارد Tokio لإرجاع `Poll::Pending` دوريًا ومنع احتكار الخيط، وإذا احتاجت حلقة حسابية قصيرة إلى التنازل الطوعي الصريح فتستدعي **`tokio::task::yield_now().await`** لإفساح الدور للمهام الشقيقة.
- **`current_thread` و`LocalSet`:** يشغّل `flavor = "current_thread"` المنفّذ والمفاعل على خيط واحد (مثالي للاختبارات و`CLI`). وعند الحاجة لتشغيل `Future` يحمل أنواعًا `!Send` (مثل `Rc<RefCell<T>>`)، استخدم **`tokio::task::LocalSet`** مع **`spawn_local`**.
- **سلوك `broadcast` و`watch`:** في `broadcast` إذا تأخّر مستقبِل وتجاوزت الرسائل السعة يتلقّى **`Err(RecvError::Lagged(n))`** ثم يقفز لأقدم رسالة متاحة (عالِجه صراحةً بدل `unwrap()`). أمّا `watch` فتدمج القيم (`Value Coalescing`) فيرى المستقبِل أحدث قيمة فقط دون `Lagged`.
- **التشخيص الحيّ (`tokio-console` و`taskdump`):** استعمل `tokio-console` لمراقبة أزمنة `poll`، أو `Handle::dump()` لالتقاط تتبّع المكدّس غير المتزامن للمهام العالقة.

### الضغط العكسي بـ `tokio::sync::Semaphore`

يفرض `Arc<Semaphore>` سقفًا صلبًا لعدد المهام المتزامنة؛ انقل `OwnedSemaphorePermit` إلى داخل `tokio::spawn` حتى يتحرّر تلقائيًا عبر `Drop` عند الاكتمال أو الإلغاء أو `panic!`:

```rust
// [خارجي: يتطلب حزمة tokio] ضغط عكسي بـ Semaphore مع تحرير تلقائي عند drop
use std::sync::Arc;
use tokio::sync::{AcquireError, Semaphore};

async fn dispatch_bounded(sem: Arc<Semaphore>, req_id: u64) -> Result<(), AcquireError> {
    let permit = sem.acquire_owned().await?;
    tokio::spawn(async move {
        let _permit = permit; // RAII: يتحرّر المقعد عند الانتهاء أو الإلغاء أو panic
        println!("processing request {req_id}");
    });
    Ok(())
}
```

---

## 4. سلامة الإلغاء (`Cancel Safety`) في `tokio::select!`

إلغاء أي `Future` في Rust يحدث **بإسقاطه (`drop`) فورًا عند نقطة `.await` الحالية**؛ أي شيفرة تلي `.await` لن تُنفَّذ أبدًا. داخل `tokio::select!` تُسقَط الفروع الخاسرة فور فوز أحد الفروع، فتضيع أي بايتات محلية لم تُحفظ خارج `select!`.

```text
غير آمن (read_exact داخل select!):
  [وصلت "AB"] ─► مخزن محلي داخل Future ─► فاز فرع آخر ─► drop(Future) ─► ضاعت "AB"!

آمن للإلغاء (read_buf + BytesMut خارج select!):
  [وصلت "AB"] ─► buf (خارج select!) ─► فاز فرع آخر ─► drop(Future) ─► "AB" محفوظة
  [وصلت "CD"] ─► تُلحق بـ buf       ─► يكتمل الإطار "ABCD" دون فقدان بايت واحد!
```

| العملية داخل فرع `select!` | آمنة للإلغاء؟ | السلوك عند الإسقاط والبديل الآمن |
| --- | --- | --- |
| `mpsc::Receiver::recv` | **نعم (`Cancel-Safe`)** | تسحب رسالة كاملة أو تتركها في القناة دون فقدان |
| `broadcast::recv` / `watch::changed` | **نعم (`Cancel-Safe`)** | لا تفقد الرسائل؛ ثبّت `sleep` خارج الحلقة بـ `tokio::pin!` لمهلة ثابتة |
| `AsyncReadExt::read` / `read_buf` | **نعم (`Cancel-Safe`)** | تقرأ دفعة ذرّية في مخزن خارجي (`BytesMut`) أو لا تقرأ شيئًا |
| `read_exact` / `write_all` | **لا (غير آمن)** | قد تستهلك جزءًا من البايتات ثم تُسقَط؛ استخدم `read_buf` + `BytesMut` أو كاتبًا مستقلًا |

للقراءة الآمنة للإلغاء بصفر نسخ، أبقِ `BytesMut` والمهلة المثبّتة على المكدّس بـ `tokio::pin!` (أو `std::pin::pin!` بصفر تخصيص كومة) خارج `select!` حتى لا تُعاد المهلة من الصفر في كل دورة، ثم افصل الإطار عبر `buf.split_to(frame_len).freeze()`:

```rust
// [خارجي: يتطلب حزم tokio و bytes] قراءة إطار آمنة للإلغاء بصفر نسخ
use bytes::{Bytes, BytesMut};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

async fn read_frame_cancel_safe<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    frame_len: usize,
) -> std::io::Result<Option<Bytes>> {
    let deadline = tokio::time::sleep(Duration::from_secs(2));
    tokio::pin!(deadline); // تثبيت المهلة خارج الحلقة حتى لا تُعاد من الصفر في كل دورة

    while buf.len() < frame_len {
        tokio::select! {
            res = reader.read_buf(buf) => {
                if res? == 0 {
                    return Ok(None);
                }
            }
            _ = &mut deadline => return Ok(None),
        }
    }
    Ok(Some(buf.split_to(frame_len).freeze()))
}
```

- **عدالة الفروع و`biased;`:** افتراضيًا يُعشوائي `select!` ترتيب استطلاع الفروع. إضافة **`biased;`** تفرض استطلاعًا من الأعلى للأسفل (مفيدة لإعطاء أولوية لفرع الإلغاء)، لكن وضع قناة جاهزة باستمرار في الأعلى يسبّب **مجاعة (`Starvation`)** للفروع السفلى.
- **الإيقاف الآمن على مرحلتين:** (1) أوقف الاستقبال الجديد عبر `CancellationToken` وأسقط المرسِلات `drop(tx)`، ثم (2) صرّف القناة عبر `while let Some(m) = rx.recv().await` داخل `tokio::time::timeout`.
- راجع اختبارات سلامة الإلغاء وصفر النسخ في [`examples/level-04-tokio/src/async_internals.rs`](../examples/level-04-tokio/src/async_internals.rs).

---

## 5. عزل المهام الحاجبة (`spawn_blocking` و`rayon`) وتشخيص `SpanTrace`

يدير Tokio مجمّع خيوط OS منفصلًا لـ `spawn_blocking` بسقف افتراضي **`max_blocking_threads(512)`** وطابور FIFO غير محدود بعده. إطلاق `spawn_blocking` بلا سقف تحت الضغط يسبّب **انفجار خيوط (`Thread Explosion`)** واستنزاف الذاكرة وتدهور زمن الاستجابة.

| الأداة / النمط | العمل المناسب | الخطر الرئيسي عند سوء الاستخدام |
| --- | --- | --- |
| **`tokio::spawn`** | I/O غير متزامن، `tokio::time::sleep`، وحسابات قصيرة (`< 100 µs`) | أي حجب متزامن (مثل `std::thread::sleep` أو قراءة ملف متزامنة) يجمّد خيط العامل ويعطّل مئات الاتصالات |
| **`spawn_blocking` + `Semaphore`** | نظام الملفات المتزامن، FFI، ومشغّلات DB المتزامنة | بلا `Semaphore` ينفجر حتى 512 خيطًا وطابور غير محدود |
| **`rayon::ThreadPool` + `oneshot`** | حسابات CPU كثيفة (ضغط، `Argon2`، معالجة صور) | تشغيلها في `spawn_blocking` يُشبع الأنوية ويُبطئ مفاعل I/O |
| **`tokio::task::block_in_place`** | حالة نادرة تحتاج مراجع غير `'static` على `multi_thread` | **ينهار بـ `panic!`** على `current_thread` ويجمّد فروع `select!` |

### تقييد `spawn_blocking` بـ `OwnedSemaphorePermit` وعزل `rayon`

ثبّت ثلاث قواعد قبل التنفيذ:
- **انقل `OwnedSemaphorePermit` إلى داخل الإغلاق:** لأن `acquire().await` يعيد حارسًا مستعارًا غير `'static`، استخدم `acquire_owned()` (للضغط العكسي) أو `try_acquire_owned()` (لإسقاط الحمل بـ `503`) وانقله داخل `spawn_blocking(move || { let _permit = permit; f() })`.
- **تصحيح خرافة `let _ = permit;`:** النمط `_` في `let _ = permit;` **لا ينقل ولا يُسقط** المتغير المحلي فورًا، بل يُبقيه في النطاق المحيط؛ لتحرير فوري استدعِ **`drop(permit)`**. وإذا بقي التصريح في الـ `Future` الخارجي ثم أُلغي المستدعي عبر `timeout`/`select!`, يتحرّر المقعد بينما خيط OS ما زال يعمل فينكسر سقف التزامن!
- **إغلاق مجمّع CPU دون حجب المفاعل:** لا تستدعِ `worker.join()` داخل `Drop` على خيط Tokio؛ وفّر `shutdown().await` ينقل `join()` إلى `spawn_blocking`، واجعل `Drop` يغلق القناة فقط عند الخروج المبكر.

```rust
// [خارجي: يتطلب حزم tokio و rayon] تقييد spawn_blocking وعزل CPU في rayon
use std::sync::Arc;
use tokio::sync::{Semaphore, TryAcquireError, oneshot};

pub async fn run_bounded_blocking<F, R>(
    sem: Arc<Semaphore>,
    shed_load: bool,
    f: F,
) -> Result<R, &'static str>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let permit = if shed_load {
        sem.try_acquire_owned().map_err(|e| match e {
            TryAcquireError::NoPermits => "overloaded_503",
            TryAcquireError::Closed => "pool_closed",
        })?
    } else {
        sem.acquire_owned().await.map_err(|_| "pool_closed")?
    };

    tokio::task::spawn_blocking(move || {
        let _permit = permit; // يبقى محجوزًا طوال عمل خيط OS حتى لو أُلغي المستدعي
        f()
    })
    .await
    .map_err(|_| "blocking_task_panicked")
}

pub async fn offload_cpu_to_rayon<F, R>(
    pool: &rayon::ThreadPool,
    f: F,
) -> Result<R, &'static str>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let (tx, rx) = oneshot::channel();
    pool.spawn(move || {
        let _ = tx.send(f());
    });
    rx.await.map_err(|_| "cpu_worker_panicked")
}
```

### تشخيص الأخطاء عبر `.await` (فارق `SpanTrace` عن الدرس 3.2)

في الكود المتزامن الذي درسناه في [الدرس 3.2](../level-03-tooling-errors-testing-macros/02-error-engineering.md) (حيث بنينا إعداد `color-eyre` و`tracing_error::ErrorLayer` الكامل)، يكشف `Backtrace` مكدّس الخيط الفيزيائي. أمّا في `Tokio` فتُحفظ إطارات المهام المعلّقة على الكومة وتنتقل بين خيوط `Work-Stealing`، فلا يظهر في `Backtrace` سوى حلقة `poll`!

الفارق الحاسم في `async` هو وسم الدوال بـ `#[tracing::instrument]` مع استخدام `tokio::fs` بدل `std::fs`، فتلتقط `ErrorLayer` المسار المنطقي عبر نقاط `.await` داخل **`SpanTrace`** تلقائيًا.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لا تخلط أوقات التشغيل (`Never Mix Runtimes`):** تشغيل I/O أو مؤقّت من `Tokio` داخل `smol` (أو العكس) يسبّب `panic!` (`no reactor running`) أو تعليقًا صامتًا لأن كل وقت تشغيل يربط مهامّه بمفاعله الخاص.
- **جمود `std::sync::Mutex` على `current_thread`:** قد يمرّ الكود من المترجم على `current_thread` أو `LocalSet` لغياب قيد `Send`، لكن إمساك `std::sync::Mutex` عبر `.await` يُجمّد الخيط الوحيد في جمود حتمي (`Deadlock`) فور طلب مهمة شقيقة للقفل نفسه.
- **محدودية قنوات الذاكرة (`mpsc`):** قنوات Tokio متطايرة في RAM ولا تنجو من `SIGKILL` أو `OOMKill`؛ للطوابير الدائمة انتقل مباشرةً إلى [الدرس 4.5ب](05b-durable-queues-and-graceful-workers.md).

## خطأ شائع

> **الخطأ:** استخدام `tokio::sync::Mutex` أو `tokio::sync::RwLock` افتراضيًا في كل مكان ظنًا أنهما أسرع دائمًا من أقفال `std::sync`.
> **التصحيح:** للأقسام الحرجة القصيرة التي لا تعبر `.await`، تبقى أقفال `std::sync` أسرع بكثير لانعدام جدولة `async`؛ احصر `tokio::sync::Mutex`/`RwLock` (الأخير يفضّل الكتّاب `Write-Preferring`) في الموارد التي تتطلب فعلًا إمساك القفل عبر `.await`.

## توقّع النتيجة

لماذا ينجح هذا الكود الذي يستخدم `std::sync::Mutex` داخل `async` مع شرط `Send`؟

```rust
use std::sync::{Arc, Mutex};

fn assert_send<F: std::future::Future + Send>(_f: F) {}

let counter = Arc::new(Mutex::new(0u32));
let c = Arc::clone(&counter);
assert_send(async move {
    {
        let mut guard = c.lock().unwrap();
        *guard += 1;
    }
    std::future::ready(()).await;
});
println!("Send future verified");
```

<details>
<summary>تحقق من توقعك</summary>

**ينجح الكود** لأن `guard` (`MutexGuard` غير المحقق لـ `Send`) سقط عند إغلاق الكتلة `{ ... }` **قبل** نقطة `.await`، فلم يُخزَّن داخل آلة حالات الـ `Future`.

</details>

## تحدي

في قناة `tokio::sync::broadcast` ذات السعة المحدودة، يتلقّى المشترك البطيء خطأ `Lagged(skipped)` عندما تفوته رسائل قديمة ثم يقفز لأقدم رسالة متاحة. ابنِ محاكيًا محليًا بـ `std` يضمّ `RingSubscriber` بسعة `2` وعداد `next_seq`، وأضف دالة `poll_event(&mut self, written_total: u64) -> Result<u64, u64>` تعيد `Err(skipped)` عند التأخر مع تحديث المؤشر لأقدم رسالة متاحة، ثم تعيد `Ok(seq)` في القراءة التالية دون توقف المشترك.

<details>
<summary>الحل المقترح</summary>

```rust
struct RingSubscriber {
    capacity: u64,
    next_seq: u64,
}

impl RingSubscriber {
    fn new(capacity: u64) -> Self {
        Self { capacity, next_seq: 0 }
    }

    fn poll_event(&mut self, written_total: u64) -> Option<Result<u64, u64>> {
        if self.next_seq >= written_total {
            return None;
        }
        let oldest = written_total.saturating_sub(self.capacity);
        if self.next_seq < oldest {
            let skipped = oldest - self.next_seq;
            self.next_seq = oldest;
            return Some(Err(skipped));
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        Some(Ok(seq))
    }
}

let mut sub = RingSubscriber::new(2);
assert_eq!(sub.poll_event(5), Some(Err(3))); // فاتت الرسائل 0، 1، 2
assert_eq!(sub.poll_event(5), Some(Ok(3)));  // استئناف من أقدم رسالة متاحة
assert_eq!(sub.poll_event(5), Some(Ok(4)));
assert_eq!(sub.poll_event(5), None);
println!("recovered from lag at seq={}", sub.next_seq);
// recovered from lag at seq=5
```

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `push_and_len_send` و`CancelSafeFrameAccumulator` و`CancelSafeFrameFuture` في [`async_locks.rs`](../exercises/ex-04-atomics/src/async_locks.rs).
> ثم طبّق `select_frame_or_interrupt` و`BoundedBlockingExecutor` و`run_bounded_workers` في [`tokio_patterns.rs`](../exercises/ex-04-atomics/src/tokio_patterns.rs)، وأصلح [`05_mutex_guard_across_await.rs`](../exercises/ex-04-atomics/drills/05_mutex_guard_across_await.rs) و[`06_borrowed_permit_across_spawn.rs`](../exercises/ex-04-atomics/drills/06_borrowed_permit_across_spawn.rs).

---

- اختر **`Tokio`** للإنتاج، **`smol`** للتطبيقات الخفيفة، وتجنّب **`async-std`** المتوقّف؛ ولا تخلط أوقات التشغيل لتفادي `panic!` والتعليق الصامت.
- حرّر `std::sync::MutexGuard` دائمًا قبل `.await` (بنسخ القيمة أو كتلة `{ ... }`)، واختر القناة بدقة (`mpsc`، `oneshot`، `broadcast` مع معالجة `Lagged`، `watch`).
- حافظ على سلامة الإلغاء في `tokio::select!` بإبقاء `BytesMut` والمهلة المثبّتة (`tokio::pin!`) خارج الحلقة واستخدام `read_buf` بدل `read_exact`.
- قَيِّد **`spawn_blocking`** بـ `Arc<Semaphore>` وانقل `OwnedSemaphorePermit` إلى داخل الإغلاق، واعزل الحسابات الثقيلة في **`rayon::ThreadPool` + `oneshot`**.

**المصادر:** [Tokio Tutorial (`tokio.rs`)](https://tokio.rs/tokio/tutorial)، [Tokio `Builder::max_blocking_threads`](https://docs.rs/tokio/latest/tokio/runtime/struct.Builder.html#method.max_blocking_threads)، [Tokio `task::spawn_blocking`](https://docs.rs/tokio/latest/tokio/task/fn.spawn_blocking.html)، [Tokio `task::block_in_place`](https://docs.rs/tokio/latest/tokio/task/fn.block_in_place.html)، [`docs.rs/smol`](https://docs.rs/smol/)، [The Asynchronous Programming in Rust Book](https://rust-lang.github.io/async-book/) | **السابق:** [4.4 داخليات `async`/`Future`، `Pin`، والمنفّذات](04-async-internals-pin-and-executors.md) | **التالي:** [4.5ب طوابير المهام الدائمة وعمّال الإغلاق الآمن (`Transactional Outbox` و`WAL`)](05b-durable-queues-and-graceful-workers.md) | **الدليل:** [دليل المستوى](./README.md)
