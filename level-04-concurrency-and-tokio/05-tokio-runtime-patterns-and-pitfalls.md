# 4.5 أوقات التشغيل غير المتزامنة (`Tokio`، `smol`، `async-std`): المعمارية، القنوات، والمزالق

**Tokio** هو وقت التشغيل (Async Runtime) القياسي لخدمات الشبكة عالية الأداء في Rust؛ يجمع بين **مُجدوِل يسرق العمل (Work-Stealing)** و**مفاعل أحداث (`mio` فوق `epoll`/`kqueue`/`IOCP`)** مع `tokio::spawn` وأربع قنوات متخصصة و`tokio::select!` والإيقاف الآمن، وتجاوره خيارات مثل **`smol`** الخفيف، بينما يُعدّ **`async-std`** قديمًا ومتوقّفًا.

> **حدود الملكية والترابط المنهجي:** هذا الدرس (**4.5**) هو المرجع الأساسي لمعمارية **`Tokio`** (مُجدوِل Work-Stealing، القنوات، `tokio::select!`، الضغط العكسي، والإيقاف الآمن).

- **خدمات الويب فوق `Tokio` (`Axum`/`hyper`/`reqwest`):** راجع [5.1 واجهات الويب و HTTP](../level-05-web-and-databases/01-web-apis-axum-hyper-reqwest.md).
- **خدمات `gRPC` وطبقات الوسيط (`tonic`/`tower::Service`):** راجع [5.1ب خدمات gRPC وطبقات الوسيط](../level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md).

**خريطة الدرس:** نبدأ بلبنات صياغة `Tokio` ونموذج التشغيل (Work-Stealing والـ Reactor)، ثم نعرض مثال الخدمة الإنتاجية (`Spawn` + `Channels` + `select!` + إيقاف سلس)، ثم نقارن `Tokio` و`smol` ونعالج عزل المهام الحاجبة (`spawn_blocking`/`rayon`) وطوابير المهام الدائمة ونمط `Transactional Outbox`.

## لبنات `Tokio` الأساسية خطوةً بخطوة

قبل تركيب خدمة `Tokio` إنتاجية كاملة، نبني كل لبنة على حدة في خطوة صافية واحدة حتى تتضح مسؤوليتها وحدودها قبل دمجها مع غيرها.

### 1) قناة محدودة للضغط العكسي (`tokio::sync::mpsc::channel`)

تُنشئ **`mpsc::channel::<T>(capacity)`** قناة متعددة المرسِلين ومستقبِل واحد بسعة محدودة. عندما تمتلئ السعة يعلّق `tx.send(...).await` المرسِل تعاونيًا بدل تضخيم الذاكرة بلا سقف (`Backpressure`):

```rust
// [خارجي: يتطلب حزمة tokio]
async fn send_bounded() -> Result<(), tokio::sync::mpsc::error::SendError<String>> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(128);
    tx.send("طلب-1".into()).await?;
    let _first = rx.recv().await;
    Ok(())
}
```

### 2) رمز الإلغاء التعاوني (`tokio_util::sync::CancellationToken`)

لإيقاف المهام الخلفية بنظافة دون بتر مفاجئ، نمرّر نسخة مستنسَخة من **`CancellationToken`** لكل مهمة عاملة. عند استدعاء `cancel.cancel()` من المنسّق، يكتمل المستقبل `w_cancel.cancelled()` لدى جميع المستمعين فورًا:

```rust
// [خارجي: يتطلب حزمة tokio-util]
async fn signal_cancel() {
    let cancel = tokio_util::sync::CancellationToken::new();
    let w_cancel = cancel.clone();
    cancel.cancel(); // يُوقظ كل من ينتظر w_cancel.cancelled().await
    w_cancel.cancelled().await;
}
```

### 3) جدولة المهام ونقل الملكية (`tokio::spawn` و `async move`)

يُرسل **`tokio::spawn`** مهمة مستقلة إلى مُجدوِل **Work-Stealing** متعدد الخيوط؛ لذا يفرض قيد **`Future<Output = T> + Send + 'static`** حتى يمكن ترحيلها بين الخيوط بأمان. تنقل الكتلة **`async move { ... }`** ملكية `rx` و `w_cancel` داخل آلة حالات الـ `Future` بدل استعارة مراجع مكدّس مؤقتة:

```rust
// [خارجي: يتطلب حزمة tokio]
async fn spawn_worker(msg: String) -> Result<(), tokio::task::JoinError> {
    let handle = tokio::spawn(async move {
        println!("معالجة مستقلة: {msg}");
    });
    handle.await
}
```

### 4) السباق التعاوني وإشارة الإيقاف (`tokio::select!` و `tokio::signal::ctrl_c`)

يستطلع الماكرو **`tokio::select!`** عدة `Future`s متزامنًا على المهمة نفسها، وينفّذ فرع أول مستقبل يكتمل ثم يُسقط بقية الفروع فورًا. نجمع بينه وبين **`tokio::signal::ctrl_c()`** لالتقاط `SIGINT` وإبلاغ العامل عبر `CancellationToken` قبل انتظار اكتماله:

```rust
// [خارجي: يتطلب حزم tokio و tokio-util]
async fn race_shutdown(
    mut rx: tokio::sync::mpsc::Receiver<String>,
    w_cancel: tokio_util::sync::CancellationToken,
) {
    tokio::select! {
        _ = w_cancel.cancelled() => println!("إيقاف سلس"),
        maybe_msg = rx.recv() => println!("رسالة: {maybe_msg:?}"),
    }
}
```

### 5) نقطة الدخول غير المتزامنة (`#[tokio::main]`) وتوحيد الأخطاء

يُعيد ماكرو السمة **`#[tokio::main(flavor = "multi_thread", worker_threads = 4)]`** كتابة `async fn main()` إلى `fn main()` عادية تبني `tokio::runtime::Builder::new_multi_thread().worker_threads(4)` وتستدعي `block_on(...)`، بينما يجمع `Result<(), Box<dyn std::error::Error>>` أخطاء `SendError` و `io::Error` و `JoinError` خلف نوع خطأ موحّد ليعمل مشغّل `?`.

## مثال عملي: نمط خدمة `Tokio` الإنتاجية (Spawn + Channels + `select!` + Graceful Shutdown)

نجمع الآن اللبنات الخمس السابقة في خدمة واحدة متكاملة تُعالج الطلبات بضغط عكسي وتُغلق بنظافة عند وصول `Ctrl+C`:

```rust
// [خارجي: يتطلب حزم tokio و tokio-util]
#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(128); // قناة محدودة للضغط العكسي
    let cancel = tokio_util::sync::CancellationToken::new();
    let w_cancel = cancel.clone();
    let handle = tokio::spawn(async move { // تتطلب Send + 'static للانتقال بين خيوط Work-Stealing
        loop { tokio::select! {
            _ = w_cancel.cancelled() => break,
            maybe_msg = rx.recv() => match maybe_msg {
                Some(msg) => println!("معالجة: {msg}"),
                None => break, // نطابق None صراحةً؛ فرع else لا يعمل أبدًا ما دام w_cancel.cancelled() مفعّلًا
            },
        }}
    });
    tx.send("طلب-1".into()).await?;
    tokio::signal::ctrl_c().await?;
    cancel.cancel();
    handle.await?;
    Ok(())
}
```

> **تطبيق عملي قابل للتشغيل:** شغّل أنماط Tokio الفعلية (قنوات `mpsc`/`oneshot`/`broadcast`/`watch`، و `Semaphore`، و `select!` والإيقاف الآمن، وتقييد `spawn_blocking` وطابور المهام الدائم) في حزمة [`level-04-tokio`](../examples/level-04-tokio/):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-04-tokio
> cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example tasks_and_channels
> cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example select_and_shutdown
> cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example durable_queue_and_blocking
> ```

### محاكاة محلية (بـ `std` فقط) للضغط العكسي والإيقاف النظيف

قبل ربط `tokio` في مشروعك، يمكنك التحقق من آلية الضغط العكسي والإيقاف النظيف بالمكتبة القياسية وحدها عبر `std::sync::mpsc::sync_channel`: ترفض القناة المحدودة الطلبات الزائدة بدل استنزاف الذاكرة، وفور إسقاط المرسل (`drop(tx)`) يستنزف المستقبِل ما تبقى في المخزن المؤقت ثم ينهي الحلقة بأمان:

```rust
use std::sync::mpsc;

let (tx, rx) = mpsc::sync_channel::<&str>(2); // سعة 2 تفرض Backpressure
tx.try_send("req-1").unwrap();
tx.try_send("req-2").unwrap();
assert!(tx.try_send("req-3").is_err()); // القناة ممتلئة: لا تخصيص غير محدود!
drop(tx); // إغلاق المرسل يُنهي حلقة المستقبِل بنظافة (Graceful Drain)
let drained: Vec<_> = rx.iter().collect();
assert_eq!(drained, vec!["req-1", "req-2"]);
println!("drained={} (clean shutdown)", drained.len());
// drained=2 (clean shutdown)
```

### خطأ قريب (Near-Miss 1): تمرير نوع غير `Send` (`Rc`) عبر حدود مهمة متزامنة

جرّب تمرير عدّاد مراجع غير متزامن `Rc<i32>` إلى كتلة `async move` تُرسل إلى دالة تشترط `Send + 'static` مثل `tokio::spawn`؛ سيرفض المترجم ذلك قبل التشغيل:

<!-- verify: uncoded-compile-fail -->
```rust
use std::rc::Rc;

fn spawn_like<F: std::future::Future<Output = ()> + Send + 'static>(_f: F) {}

let shared = Rc::new(10); // Rc غير آمن للنقل بين خيوط العمل (!Send)
spawn_like(async move {
    // ❌ خطأ ترجمة: future cannot be sent between threads safely (future created by async block is not Send)
    println!("{}", shared);
});
```
**لماذا يفشل؟** في **Work-Stealing Multi-Thread Runtime** قد تُنقل المهمة لتنفيذها أو استكمالها على خيط آخر؛ لذا يشترط `tokio::spawn` أن تكون كل القيم الملتقطة داخل `async move` أو المحتجزة عبر `.await` محقِّقةً لقيد **`Send + 'static`** (راجع شرح `Send` و `T: 'static` في [الدرس 4.1](01-threads-channels-and-sync.md)). هنا التُقطت `Rc<i32>` داخل `async move` ففشل الـ `Future` في تحقيق `Send`؛ استبدل `Rc` بـ `Arc`.

### قيود `Send` عبر نقاط `.await` واختيار القفل (`std::sync::Mutex` مقابل `tokio::sync::Mutex`)

في مُجدوِل **Work-Stealing** قد تبدأ المهمة على الخيط العامل رقم 1، ثم تتوقف عند `.await`، ثم يستأنفها الخيط العامل رقم 2. لأن `rustc` يُخزّن كل متغير محلي حيّ عبر `.await` داخل حقل في `enum` آلة الحالات، فإن بقاء **أي قيمة `!Send`** (مثل `Rc<T>` أو **`std::sync::MutexGuard<'_, T>`**) حيةً عبر `.await` يجعل الـ `enum` كله `!Send` ويرفض المترجم تمريره إلى `tokio::spawn`.

#### خطأ قريب (Near-Miss 2): الإمساك بـ `std::sync::MutexGuard` عبر نقطة `.await`

حتى لو كان القفل نفسه داخل `Arc<Mutex<T>>`، فإن إبقاء الحارس `MutexGuard` حيًّا عبر نقطة تعليق `.await` يجعل آلة حالة الـ `Future` بأكملها `!Send` ويرفض المترجم إرسالها بين الخيوط:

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
    drop(guard); // متأخر جدًا: guard ما زال مخزّنًا في حالة الـ enum أثناء التعليق
});
```

**التصحيح الدقيق وقواعد عمر المؤقّتات (`Temporary Lifetime Extension` في Rust 2024):**
- **التصحيح العام:** احصر القفل داخل كتلة ضيّقة `{ let mut guard = counter.lock().unwrap(); *guard += 1; }` أو انسخ القيمة في متغير محلي **قبل** `.await`، فلا يدخل `MutexGuard` أصلًا في حالة الـ `enum` المعلّقة.

| التعبير حول `.await` | سلوك Rust 2024 | السبب والتحقق عبر `rustc` |
| --- | --- | --- |
| `if *counter.lock().unwrap() > 0 { do_io().await; }` | **آمن (`Send`)** | شرط `if` العادي يُسقط `MutexGuard` المؤقّت **قبل** دخول جسم الكتلة |
| `if let Some(v) = *opt.lock().unwrap() { do_io(v).await; }` | **يفشل (`!Send`)** | يمدّد `if let` عمر المؤقّت في تعبير الفحص (`scrutinee`) طوال فرع المطابقة عبر `.await` |
| `match *opt.lock().unwrap() { Some(v) => do_io(v).await, None => {} }` | **يفشل (`!Send`)** | يُبقي `match` مؤقّت تعبير الفحص حيًا عبر جميع الأذرع حتى نهاية التعبير |
| `if let Some(_) = *opt.lock().unwrap() {} else { do_io().await; }` | **آمن (`Send`)** | تُسقط Rust 2024 المؤقّت قبل فرع **`else` فقط**، بينما يظل فرع المطابقة `!Send` |
| `let maybe_val = *opt.lock().unwrap(); if let Some(v) = maybe_val { do_io(v).await; }` | **آمن (`Send`)** | **النمط الآمن الموحّد:** نسخ القيمة في متغير محلي يُسقط `MutexGuard` عند الفاصلة المنقوطة قبل `.await` |

| الخيار | سمة `Send` للحارس | التكلفة والميكانيكا | متى تختاره؟ |
| --- | --- | --- | --- |
| **`std::sync::Mutex` (يُسقَط قبل `.await`)** | `!Send` (يُحرَّر قبل التعليق) | أسرع بكثير؛ قفل نظام تشغيل مباشر بلا جدولة async | **الافتراضي** للأقسام الحرجة القصيرة في الذاكرة (تحديث `HashMap`، عدّادات، مخازن) |
| **`tokio::sync::Mutex` (عبر `.await`)** | **`Send`** (آمن للترحيل بين الخيوط) | أبطأ نسبيًا؛ طابور انتظار async مع `Waker` | **فقط** عندما يلزم حقًا إمساك القفل عبر `.await` (مثل حماية مقبس I/O أو معاملة DB مشتركة) |
| **مهمة مالكة + قناة `mpsc` (Actor)** | لا حاجة لأقفال مشتركة | تمرير رسائل منظّم بضغط عكسي واضح | غالبًا أنظف من `tokio::sync::Mutex` لإدارة الموارد غير المتزامنة المشتركة |

## مقارنة أوقات التشغيل (`Tokio` vs `smol` vs `async-std`) وقنوات Tokio

| العنصر | السلوك / الوضع في المنظومة | متى تستخدمه؟ |
| --- | --- | --- |
| **`Tokio`** | المعيار القياسي (`multi_thread` Work-Stealing أو `current_thread`) | خوادم الإنتاج ومنظومة `axum`/`tonic`/`reqwest` |
| **`smol`** | وقت تشغيل خفيف وبسيط ومجزّأ (`async-io`/`async-executor`) | أدوات خفيفة أو أنظمة تريد تبعيات أقل وزمن ترجمة أسرع |
| **`async-std`** | **قديم ومتوقّف التطوير (Legacy/Discontinued)** | تجنّبه في المشاريع الجديدة؛ هاجر إلى `Tokio` أو `smol` |
| **`mpsc` / `oneshot`** | `mpsc` طابور محدود (Backpressure)؛ `oneshot` رسالة رد واحدة | طوابير عمّال (`mpsc`)، أو Request/Response وإلغاء مفرد (`oneshot`) |
| **`broadcast` / `watch`** | `broadcast` نسخة لكل مستقبِل؛ `watch` يحتفظ بـ **آخر قيمة فقط** | بث أحداث (`broadcast`)، أو إعدادات حية وإشارة إيقاف (`watch`) |

### معمارية الجدولة: Work-Stealing مقابل `current_thread` و `LocalSet`

- **طوابير `multi_thread` (Work-Stealing) والميزانية التعاونية (`tokio::task::coop`):**
  - **آلية سرقة العمل:** يملك كل خيط عامل **طابورًا محليًا (Local Queue)** مع خانة LIFO لمحلية الكاش، ويشترك العمّال في **طابور حقن عام (Global Queue)** للمهام القادمة من خارج المنفّذ أو عند امتلاء الطابور المحلي. عندما يفرغ عامل يفحص طابوره المحلي، ثم الطابور العام دوريًا لتفادي المجاعة، ثم **يسرق نصف** الطابور المحلي لعامل آخر عشوائيًا — لهذا تتطلب `tokio::spawn` قيد `Send + 'static`.
  - **الميزانية التعاونية (`tokio::task::coop`):** لمنع مهمة نشطة تقرأ من قناة جاهزة باستمرار من احتكار الخيط، تُمنح كل جولة `poll` ميزانية عمليات محدودة (128 عملية على موارد Tokio)، وعند نفادها تُعيد بدائيات Tokio عمدًا `Poll::Pending` لإفساح الدور (لكن حلقات المعالج الخالصة بلا `.await` تتجاوز هذه الميزانية وتحتاج `spawn_blocking`).
- **`current_thread` و `LocalSet` للمهام غير `Send`:** يشغّل `#[tokio::main(flavor = "current_thread")]` المنفّذ والمفاعل على خيط واحد (مثالي للاختبارات أو أدوات CLI أو بنية Thread-per-Core). وعند الحاجة لتشغيل `Future` يحمل أنواعًا `!Send` (مثل `Rc<RefCell<T>>`)، استخدم **`tokio::task::LocalSet`** مع **`spawn_local`** لتثبيت المهام على خيط واحد دون ترحيل.
- **تشخيص المهام العالقة (`tokio-console` و `taskdump`):** في بيئات التشخيص والإنتاج، استعمل **`tokio-console`** (بـ `RUSTFLAGS="--cfg tokio_unstable"`) لمراقبة أزمنة `poll` والـ `Waker`s واكتشاف المهام التي تحجب العامل، أو ميزة **`taskdump`** (`Handle::dump()`) لالتقاط تتبّع المكدّس غير المتزامن (`async backtrace`) للمهام المتجمّدة (Deadlocks) دون إيقاف الخدمة.

### سلوك `broadcast` و `watch` والضغط العكسي بـ `Semaphore`

- **`broadcast` و `RecvError::Lagged(n)`:** تعمل القناة كمخزن حلقي بسعة ثابتة؛ إذا تأخّر مستقبِل وتراكمت رسائل تتجاوز السعة، تُستبدل الرسائل الأقدم ويتلقّى المستقبِل `Err(RecvError::Lagged(n))` يُخبره بعدد الرسائل التي فاتته ثم يقفز لأقدم رسالة متاحة — تعامل مع `Lagged` صراحةً (سجّل/عوّض وتابع) بدل الـ `unwrap()` أو إنهاء المستقبِل.
- **`watch` ودمج القيم (Value Coalescing):** تحتفظ بخانة واحدة فقط؛ لو أرسل المرسِل `v1 -> v2 -> v3` قبل استيقاظ المستقبِل، يرى المستقبِل آخر قيمة `v3` فقط دون `Lagged` أو حجب للمرسِل — مثالية لتحديث الإعدادات الحية وإشارات الإيقاف.
- **الضغط العكسي بـ `tokio::sync::Semaphore` وتحرير التصريح عند الإسقاط (RAII):** يفرض `Arc<Semaphore>` سقفًا صلبًا لعدد الطلبات المتزامنة؛ استعمل `acquire_owned().await?` لنقل التصريح (`OwnedSemaphorePermit`) إلى داخل `tokio::spawn` بحيث **يتحرّر تلقائيًا عند `drop`** سواء نجحت المهمة أم عادت بخطأ أم أُلغيت أم حدث فيها `panic!`:

```rust
// [خارجي: يتطلب حزمة tokio] ضغط عكسي بـ Semaphore مع تحرير تلقائي عند drop
use std::sync::Arc;
use tokio::sync::Semaphore;

async fn dispatch_bounded(sem: Arc<Semaphore>, req_id: u64) -> Result<(), tokio::sync::AcquireError> {
    let permit = sem.acquire_owned().await?; // ينتظر حتى يتوفر مقعد قبل إنشاء المهمة
    tokio::spawn(async move {
        let _permit = permit; // RAII: يتحرر المقعد تلقائيًا عند انتهاء المهمة أو إلغائها أو panic
        println!("processing request {req_id}");
    });
    Ok(())
}
```

### سلامة الإلغاء (Cancellation Safety) في `tokio::select!`

إلغاء أي `Future` في Rust يحدث **بإسقاطه (`drop`) فورًا عند نقطة التعليق `.await` الحالية**: أي شيفرة تلي `.await` **لن تُنفَّذ أبدًا**، ولا يعمل سوى `Drop::drop` للحقول الحية داخل المتغيّر (`variant`) النشط من آلة الحالات. داخل `tokio::select!`: عندما يفوز أحد الفروع تُسقَط الفروع الخاسرة فورًا وتُفقد أي حالة داخلية غير محفوظة خارجها، كما يوضّح الفرق في الرسم التالي:

```text
غير آمن (read_exact داخل select!):
  [وصلت "AB"] ─► مخزن محلي داخل Future ─► فاز فرع آخر ─► drop(Future) ─► ضاعت "AB" للأبد!

آمن للإلغاء (read_buf + BytesMut خارج select!):
  [وصلت "AB"] ─► buf (خارج select!) ─► فاز فرع آخر ─► drop(Future) ─► "AB" محفوظة في buf
  [وصلت "CD"] ─► تُلحق بـ buf       ─► يكتمل الإطار "ABCD" دون فقدان بايت واحد!
```

| العملية داخل فرع `select!` | آمنة للإلغاء؟ | السلوك عند الإسقاط (`drop`) والبديل الآمن |
| --- | --- | --- |
| `mpsc::Receiver::recv` | **نعم (Cancel-Safe)** | إمّا أن تسحب رسالة كاملة أو تتركها في القناة دون فقدان |
| `broadcast::Receiver::recv` / `watch::Receiver::changed` | **نعم (Cancel-Safe)** | لا تفقد الرسائل غير المقروءة؛ ثبّت `sleep` خارج الحلقة بـ `tokio::pin!` لمهلة ثابتة |
| `AsyncReadExt::read` / `read_buf` | **نعم (Cancel-Safe)** | تُكمل قراءة ذرّية واحدة في مخزن خارجي (`BytesMut`) أو لا تقرأ شيئًا |
| `AsyncReadExt::read_exact` / `read_to_end` | **لا (غير آمن)** | قد تقرأ جزءًا من البايتات ثم تُسقَط فيضيع العدّاد ويتلف التأطير؛ **البديل:** `read_buf` في `BytesMut` أو `tokio_util::codec::Framed` |
| `AsyncWriteExt::write_all` | **لا (غير آمن)** | قد تكتب جزءًا من البايتات للمقبس قبل الإلغاء؛ **البديل:** تتبّع الإزاحة بـ `write()` أو فصل الكاتب في مهمة مستقلة |

#### مثال مقارنة: `read_exact` (غير آمن للإلغاء) مقابل `read_buf` + `BytesMut` و `Bytes` الصفري النسخ

في النمط غير الآمن، لو وصلت أول 2 بايت من إطار طوله 4 بايت ثم فاز فرع `heartbeat.tick()`، يُسقَط `read_exact` فتتبخّر الـ 2 بايت الأولى نهائيًا وتنحرف حدود الإطارات التالية.

في النمط الآمن نُبقي **`BytesMut`** والمهلة المثبّتة عبر **`tokio::pin!`** **خارج `tokio::select!`** فلا تُفقد بايت واحدة عند الإلغاء، ثم نُعيد الإطار كـ **`Bytes`** عبر **`buf.split_to(frame_len).freeze()`** بصفر نسخ بدل `.to_vec()`:

```rust
// [خارجي: يتطلب حزم tokio و bytes] نمط Cancel-Safe صفري النسخ عبر read_buf + BytesMut و split_to().freeze()
use bytes::{Bytes, BytesMut};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

async fn read_frame_cancel_safe<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut, // مخزن دائم خارج select! يحفظ البايتات الجزئية عبر الإلغاءات
    frame_len: usize,
) -> std::io::Result<Option<Bytes>> {
    let deadline = tokio::time::sleep(Duration::from_secs(2));
    tokio::pin!(deadline); // تثبيت المهلة خارج الحلقة حتى لا تُعاد من الصفر في كل دورة!

    while buf.len() < frame_len {
        tokio::select! {
            // ❌ لو وضعنا `reader.read_exact(&mut tmp)` هنا لضاعت البايتات الجزئية عند فوز فرع آخر!
            res = reader.read_buf(buf) => {
                if res? == 0 {
                    return Ok(None); // EOF قبل اكتمال الإطار
                }
            }
            _ = &mut deadline => {
                return Ok(None); // انتهت المهلة الكلية دون فقدان ما قُرئ بالفعل في `buf`
            }
        }
    }
    // split_to + freeze يفصل شريحة الإطار بصفر نسخ بايتات (مشاركة عدّاد مراجع داخلية)
    Ok(Some(buf.split_to(frame_len).freeze()))
}
```

> **تطبيق عملي واختبارات حتمية لسلامة الإلغاء وصفر النسخ:** قارن اختبار فقدان البايتات في `read_exact` مقابل حفظها الكامل وتأطير `Bytes` الصفري النسخ في [`examples/level-04-tokio/src/async_internals.rs`](../examples/level-04-tokio/src/async_internals.rs) واختبار ميزانية التخصيص في [`examples/level-04-tokio/tests/allocation_budgets.rs`](../examples/level-04-tokio/tests/allocation_budgets.rs)، وشغّل المثال عبر:
> `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example async_internals_and_cancel_safety`

- **متى يسبّب `biased;` في `tokio::select!` مجاعةً للفروع السفلى (`Starvation`)؟** افتراضيًا يُعشوائي `tokio::select!` ترتيب استطلاع الفروع في كل دورة لضمان العدالة. إضافة **`biased;`** تفرض استطلاعًا صارمًا من الأعلى للأسفل (مفيدة لإعطاء أولوية قصوى لفرع الإلغاء `cancel.cancelled()` قبل قبول عمل جديد)، **لكن** إذا وُضع فرع ساخن جاهز دائمًا في الأعلى (مثل قناة `mpsc` تحت ضغط مستمر)، فلن يصل الدور أبدًا إلى الفروع السفلى فتدخل في **مجاعة كاملة (`Starvation`)**.

### الإيقاف الآمن على مرحلتين (Two-Phase Graceful Shutdown)

1. **المرحلة 1 — إيقاف الاستقبال الجديد (Stop Intake):** فعّل `CancellationToken` (أو `watch`) لإيقاف حلقة قبول الاتصالات/الطلبات الجديدة، وأسقط جميع مرسِلات القنوات (`drop(tx)`) لإغلاق التدفق وإعلام العمّال بانتهاء الرسائل القادمة.
2. **المرحلة 2 — تصريف المهام والرسائل الجارية بمهلة (Drain with Deadline):** بعد إسقاط `tx`، استكمل قراءة الرسائل المتبقية داخل القناة عبر `while let Some(msg) = rx.recv().await` حتى تعيد `None` (وانتظر `JoinSet` / `TaskTracker`) **داخل `tokio::time::timeout(drain_deadline, ...)`** حتى لا تعلّق مهمة متعثرة إيقاف الخدمة إلى الأبد:

```rust
// [خارجي: يتطلب حزمة tokio] تصريف آمن للقناة بإسقاط المرسل ثم انتظار None داخل timeout
use std::time::Duration;
use tokio::sync::mpsc;

async fn shutdown_and_drain(tx: mpsc::Sender<String>, mut rx: mpsc::Receiver<String>) {
    drop(tx); // 1) إغلاق الطرف المرسل: لا رسائل جديدة بعد الآن
    let drain_deadline = Duration::from_secs(5);
    let _ = tokio::time::timeout(drain_deadline, async {
        while let Some(msg) = rx.recv().await { // 2) تصريف كل ما في المخزن المؤقت حتى None
            println!("draining in-flight message: {msg}");
        }
    })
    .await;
}
```

## عزل المهام الحاجبة الثقيلة (`spawn_blocking`، مجمّع `rayon`، ومخاطر `block_in_place`)

**القاعدة الهندسية المباشرة:** لا تُطلق `tokio::task::spawn_blocking` بلا سقف أبدًا؛ قَيِّده صراحةً بـ `Arc<Semaphore>` (مع `acquire_owned()` للضغط العكسي أو `try_acquire_owned()` لإسقاط الحمل بـ `HTTP 429/503`) لعمليات I/O المتزامنة و FFI، وافصل الحسابات الكثيفة على المعالج (CPU-bound) في مجمّع **`rayon::ThreadPool`** ثابت بحجم أنوية الحاوية يتواصل عبر **`tokio::sync::oneshot`**.

### 1. ميكانيكا مجمّع الحجب في Tokio ولماذا ينهار `spawn_blocking` غير المقيّد

يدير Tokio مجمّع خيوط نظام تشغيل منفصلًا لمهام `spawn_blocking` بضبطَين حاسمَين في `tokio::runtime::Builder`:
- **`max_blocking_threads(512)` (الافتراضي 512 خيطًا):** يُنشئ Tokio خيوط OS عند الطلب حتى هذا السقف؛ وبعد بلوغه تتراكم المهام الإضافية في **طابور FIFO غير محدود في الذاكرة**.
- **`thread_keep_alive(Duration::from_secs(10))` (الافتراضي 10 ثوانٍ):** تبقى الخيوط الخاملة حيةً لهذه المدة قبل إغلاقها، ثم يُعاد إنشاؤها عند الذروة التالية.
- **التكلفة الحقيقية لكل خيط حاجب:** كل خيط OS يستهلك مكدّسًا افتراضيًا (~2 MiB على Linux) + بنية `task_struct` في النواة + واصفات ملفات (FDs) أو اتصالات قاعدة بيانات متزامنة. تحت موجة طلبات، يسبّب `spawn_blocking` غير المقيّد **انفجار خيوط (Thread Explosion)** حتى 512 خيطًا متزامنًا، ما يؤدّي إلى استنزاف الذاكرة و FDs، وتدافع مُجدوِل النواة (**Context-Switch Thrashing**)، وتصاعد متسلسل لزمن الاستجابة (**Cascading Tail Latency**) يضرب حتى خيوط I/O غير المتزامنة على نفس الجهاز.

### 2. مقارنة خيارات العزل: متى تستخدم كل أداة؟

| الأداة / النمط | طبيعة العمل المناسبة | التخصيص والجدولة | الخطر الرئيسي عند سوء الاستخدام |
| --- | --- | --- | --- |
| **`tokio::spawn`** | I/O غير متزامن خالص وحسابات قصيرة (< 10–100 µs) | خيوط Work-Stealing بعدد أنوية CPU | أي حجب متزامن يجمّد عامل Tokio ويعطّل مئات الاتصالات |
| **`spawn_blocking` مقيّد بـ `Semaphore`** | استدعاءات نظام حاجبة، نظام الملفات المتزامن، FFI، ومشغّلات DB المتزامنة | خيوط OS تنام معظم وقتها في النواة انتظارًا لـ I/O | بلا `Semaphore` ينفجر حتى 512 خيطًا + طابور غير محدود |
| **`rayon::ThreadPool` + `oneshot`** | حسابات CPU كثيفة (ضغط `zstd`/`gzip`، تجزئة `Argon2`/`bcrypt`، معالجة صور/PDF) | عدد ثابت من الخيوط مطابق لأنوية/حصة `cgroup` CPU | تشغيل CPU-bound في `spawn_blocking` يُشبع الأنوية ويُبطئ مفاعِل Tokio |
| **`tokio::task::block_in_place`** | استدعاء حاجب نادر يحتاج استعارة مراجع غير `'static` على `multi_thread` فقط | يحوّل العامل الحالي مؤقتًا إلى خيط حاجب ويهجّر طابوره | **ينهار بـ `panic!`** على `current_thread` ويجمّد الفروع الشقيقة في `select!` |

### 3. تقييد `spawn_blocking` بـ `Arc<Semaphore>` وعزل `rayon::ThreadPool` عبر `oneshot`

**القاعدة الجوهرية أولًا:** لحماية مجمّع `spawn_blocking` من انفجار الخيوط عند الضغط — وصون سقف التزامن حتى عند إلغاء المستقبل الخارجي عبر `tokio::select!` أو `timeout` — نغلف كل مهمة حاجبة بتصريح **`OwnedSemaphorePermit`** يُنقَل بالملكية **إلى داخل** إغلاق `spawn_blocking`، بينما نُرحّل الحسابات الكثيفة على المعالج إلى مجمّع **`rayon::ThreadPool`** ثابت ونعيد نتيجتها عبر قناة **`oneshot`** حتى لا تتنافس الحوسبة مع مفاعِل I/O.

قبل قراءة التنفيذ، ثبّت أربع قواعد صياغية وسلوكية تفسّر كل سطر فيه:

- **`OwnedSemaphorePermit` مقابل `SemaphorePermit<'_>`:** التصريح العادي `acquire().await` يحمل مرجعًا مستعارًا `&Semaphore` (غير `'static`) فلا يقبل المترجم نقله إلى `spawn_blocking`؛ أمّا `acquire_owned()` (للضغط العكسي المقيّد) و `try_acquire_owned()` (لإسقاط الحمل الفوري `HTTP 429/503`) فينتجان **`OwnedSemaphorePermit`** يمتلك `Arc<Semaphore>` داخليًا، فيحقّق `Send + 'static` ويتحرّر تلقائيًا عبر `Drop` عند عودة الإغلاق أو حدوث `panic!`.
- **لماذا نشترط `F: FnOnce() -> R + Send + 'static` و `R: Send + 'static`؟** يُنقل الإغلاق `f` عبر حدود خيوط نظام التشغيل إلى خيط الحجب (`spawn_blocking`) أو عامل `rayon`، وتُعاد قيمته `R` عبر قناة داخلية (`JoinHandle` أو `oneshot`) إلى المهمة المستدعية؛ لذا يشترط المترجم كلا القيدين صراحةً.
- **تصحيح خرافة شائعة حول `let _ = permit;`:** النمط `_` في `let _ = permit;` **لا ينقل ولا يُسقط** المتغير المحلي `permit` فورًا! لأنه نمط تجاهل لا يأخذ ملكية تعبير مكان (`Place Expression`)، فيبقى `permit` حيًا في النطاق المحيط حتى نهايته (ويبقى `sem.available_permits() == 0` طوال النطاق). إن أردت إسقاطه فورًا في نفس السطر فاستدعِ **`drop(permit)`** صراحةً.
- **خطر سلامة الإلغاء الحقيقي مع `spawn_blocking`:** لو حجزت `OwnedSemaphorePermit` داخل `async fn` وأبقيته في المستقبل الخارجي (سواء كمتغير محلي أو عبر `let _ = permit;`) بدل نقله إلى إغلاق `spawn_blocking`، فعند إلغاء المستقبل الخارجي عبر `tokio::select!` أو `timeout` يُسقط المستقبل الخارجي `permit` فورًا **بينما خيط نظام التشغيل الحاجب ما زال يعمل**! هكذا ينكسر سقف التزامن وتتراكم المهام الحاجبة بلا حد.

| النمط | هل يُسقط `permit` فورًا؟ | متى يتحرّر التصريح؟ | السلوك عند إلغاء المستقبل الخارجي أثناء `spawn_blocking` |
| --- | --- | --- | --- |
| `let _ = permit;` (على متغير محلي) | **لا** (`available_permits` يبقى `0`) | عند خروج النطاق المحيط بالمتغير | **خطر:** إذا كان في المستقبل الخارجي يتحرّر التصريح بينما الخيط الحاجب ما زال يعمل |
| `drop(permit);` | **نعم** (`available_permits` يعود فورًا) | فورًا عند سطر الاستدعاء | آمن **فقط** إذا استُدعي في نهاية إغلاق `spawn_blocking` بعد انتهاء العمل الحاجب |
| `spawn_blocking(move \|\| { let _hold = permit; f() })` | **لا** (نقل ملكية إلى الخيط الحاجب) | عند انتهاء `f()` أو `panic!` داخل الخيط الحاجب | **النمط الصحيح والآمن للإلغاء:** يبقى التصريح محجوزًا طوال عمل خيط OS حتى لو أُلغي المستقبل الخارجي |

الآن نطبّق القواعد الأربع معًا في دالتين: `run_bounded_blocking` (بنقل `OwnedSemaphorePermit` إلى داخل `spawn_blocking`) و `offload_cpu_to_rayon` (بإرسال النتيجة عبر `oneshot`):

```rust
// [خارجي: يتطلب حزم tokio و rayon] تقييد spawn_blocking بـ Semaphore + عزل CPU في rayon
use std::sync::Arc;
use tokio::sync::{oneshot, Semaphore, TryAcquireError};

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
        // إسقاط حمل فوري (Fast Load Shedding -> HTTP 429/503) عند امتلاء السقف
        sem.try_acquire_owned().map_err(|e| match e {
            TryAcquireError::NoPermits => "overloaded_503",
            TryAcquireError::Closed => "pool_closed",
        })?
    } else {
        // ضغط عكسي مقيّد (Bounded Backpressure)
        sem.acquire_owned().await.map_err(|_| "pool_closed")?
    };

    tokio::task::spawn_blocking(move || {
        let _permit = permit; // يبقى التصريح حيًا طوال التنفيذ ويتحرر عبر RAII عند العودة أو panic!
        f()
    })
    .await
    .map_err(|_| "blocking_task_panicked")
}

pub async fn offload_cpu_to_rayon<F, R>(pool: &rayon::ThreadPool, f: F) -> Result<R, &'static str>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let (tx, rx) = oneshot::channel();
    pool.spawn(move || {
        let _ = tx.send(f()); // إرسال النتيجة إلى عالم Tokio دون حجب أي عامل I/O
    });
    rx.await.map_err(|_| "cpu_worker_panicked")
}
```

#### التحقّق العملي من الفارق بين `let _ = permit;` و `drop(permit)`

يمكن التحقق من القاعدة الثالثة مباشرةً عبر حارس `Drop` بسيط يراقب عدد المقاعد النشطة؛ لاحظ أن `let _ = permit;` لا يُسقط `permit` فورًا بل يُبقي المقعد محجوزًا (`1`)، بينما `drop(permit)` يُحرّره فورًا (`0`):

```rust
use std::sync::atomic::{AtomicUsize, Ordering};

struct PermitGuard<'a>(&'a AtomicUsize);
impl Drop for PermitGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

let active = AtomicUsize::new(1);
let permit = PermitGuard(&active);
let _ = permit; // لا ينقل ولا يُسقط `permit`؛ يبقى المقعد محجوزًا حتى نهاية النطاق
assert_eq!(active.load(Ordering::Acquire), 1);
println!("after let _ = permit: active={}", active.load(Ordering::Acquire));
// after let _ = permit: active=1

drop(permit); // يأخذ الملكية بالقيمة ويُطلق `Drop::drop` فورًا
assert_eq!(active.load(Ordering::Acquire), 0);
println!("after drop(permit): active={}", active.load(Ordering::Acquire));
// after drop(permit): active=0
```

#### مخاطر `tokio::task::block_in_place` الثلاثة

1. **انهيار فوري (`panic!`) على `current_thread`:** يفترض `block_in_place` وجود خيوط عمّال أخرى لسرقة المهام المعلّقة؛ تشغيله داخل `#[tokio::test]` (الذي يستخدم `current_thread` افتراضيًا) أو خدمة خيط واحد يُطلق `panic!` وقت التشغيل.
2. **تجميد الفروع الشقيقة داخل `tokio::select!` و `FuturesUnordered`:** يحجب `block_in_place` **كامل المهمة الحالية** حتى ينتهي الإغلاق؛ أي مستقبلات أخرى مدمجة على نفس المهمة داخل `select!` أو `join!` أو `FuturesUnordered` تتوقف تمامًا ولا تُستطلع طوال مدة الحجب.
3. **تدهور استغلال العمّال (Core-Thread Churn):** الإفراط في استخدامه يضطر Tokio لإنشاء خيوط بديلة متكررة للحفاظ على عدد عمّال الـ `multi_thread`، ما يهدر الذاكرة ويزيد تبديل السياق؛ احصره في الحالات النادرة جدًا والتزم بـ `spawn_blocking` المقيّد أو `rayon`.

### خطأ قريب (Near-Miss): إبقاء التصريح في النطاق الخارجي بدل نقله إلى الخيط الحاجب يكسر سقف التزامن عند الإلغاء

في المثال التالي نحاكي ما يحدث عند إلغاء مستقبل خارجي أثناء عمل خيط حاجب: إذا بقي `permit` في نطاق المُستدعي (حيث يُسقط فور الإلغاء/الخروج المبكر) بدل نقله إلى إغلاق الخيط الحاجب، يتحرّر المقعد قبل انتهاء الخيط الأول فيدخل خيط ثانٍ بالتوازي ويخترق سقف التزامن (`1`):

```rust
// ❌ [runtime] إبقاء `permit` خارج الخيط الحاجب يُحرّر التصريح عند إلغاء المستدعي بينما الخيط الحاجب ما زال يعمل!
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, mpsc};
use std::thread;
use std::time::Duration;

struct Permit(mpsc::SyncSender<()>);
impl Drop for Permit {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

let (tx, rx) = mpsc::sync_channel(1);
tx.send(()).unwrap();
let (active, peak, started) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(Barrier::new(2)));

let h1 = {
    rx.recv().unwrap();
    let _outer_permit = Permit(tx.clone()); // ❌ بقي في النطاق الخارجي بدل نقله إلى الخيط!
    let (a, p, s) = (Arc::clone(&active), Arc::clone(&peak), Arc::clone(&started));
    let h = thread::spawn(move || {
        p.fetch_max(a.fetch_add(1, Ordering::AcqRel) + 1, Ordering::AcqRel);
        s.wait();
        thread::sleep(Duration::from_millis(60));
        a.fetch_sub(1, Ordering::AcqRel);
    });
    started.wait(); // سقط `_outer_permit` هنا فور خروج النطاق بينما الخيط 1 ما زال يعمل!
    h
};

rx.recv().unwrap();
let permit2 = Permit(tx.clone());
let (a, p) = (Arc::clone(&active), Arc::clone(&peak));
let h2 = thread::spawn(move || {
    let _hold = permit2;
    p.fetch_max(a.fetch_add(1, Ordering::AcqRel) + 1, Ordering::AcqRel);
    thread::sleep(Duration::from_millis(30));
    a.fetch_sub(1, Ordering::AcqRel);
});
h1.join().unwrap();
h2.join().unwrap();
assert!(peak.load(Ordering::Acquire) <= 1, "تجاوز سقف التزامن بسبب سقوط التصريح مبكرًا!");
```

**لماذا يفشل وقت التشغيل؟** لأن ملكية `permit` لم تنتقل إلى الخيط الحاجب؛ فعند خروج النطاق الخارجي (المحاكِي لإلغاء `Future` عبر `select!` أو `timeout`) سقط `_outer_permit` فورًا رغم استمرار الخيط الأول، فدخل الطلب الثاني بالتوازي.

التصحيح هو نقل `OwnedSemaphorePermit` مباشرةً إلى إغلاق `spawn_blocking(move || { let _hold = permit; ... })`؛ راجع اختبارات `let _ = permit;` مقابل `drop(permit)` وسلامة إلغاء المستقبل الخارجي في [`examples/level-04-tokio/src/blocking_isolation.rs`](../examples/level-04-tokio/src/blocking_isolation.rs).

#### إغلاق مجمّع خيوط CPU دون حجب المفاعِل (`Non-Blocking Drop` مقابل `shutdown().await`)

**القاعدة المباشرة:** لا تستدعِ `worker.join()` داخل `Drop` لمجمّع خيوط مملوك داخل `async fn`؛ فإسقاط المجمّع على خيط عامل في Tokio (وخاصةً `current_thread`) يجمّد المفاعِل وقد يسبّب جمودًا (`Deadlock`) مع المهام الشقيقة.

- **مسار الإيقاف النظيف (`cpu_pool.shutdown().await`):** يُغلق قناة الإرسال (`self.tx.take()`) ويسحب مقابض الخيوط ثم يستدعي `worker.join()` داخل **`tokio::task::spawn_blocking`** بعيدًا عن المفاعِل، فتبقى المهام غير المتزامنة مستجيبةً حتى تنتهي جميع خيوط المعالج فعليًا.
- **مسار الطوارئ (`impl Drop` غير الحاجب):** عند خروج مبكر عبر `?` أو إلغاء مهمة دون استدعاء `shutdown().await`، يكتفي `Drop` بإغلاق القناة وفصل المقابض (`self.workers.clear()`) دون `join()`، فتُكمل الخيوط الجارية عملها وتخرج بنظافة دون حجب خيط Tokio.

---

## طوابير المهام الدائمة (Durable Job Queues) ونمط صندوق الصادر (Transactional Outbox)

**القاعدة الهندسية المباشرة:** قنوات **`tokio::sync::mpsc`** هي مخازن مؤقتة متطايرة في الذاكرة (Volatile RAM) **وليست طوابير مهام دائمة**؛ أي `OOMKill` أو `SIGKILL` أو تجاوز مهلة `SIGTERM` أو سقوط عقدة يمسح كل المهام المنتظرة في القناة إلى الأبد ويُنتج تضارب **الكتابة المزدوجة (Dual-Write)** بين قاعدة البيانات والطابور.

### 1. لماذا تفشل الكتابة المزدوجة وكيف يحلّها نمط صندوق الصادر (`Transactional Outbox`)؟

إذا نفّذ معالج HTTP عمليتين منفصلتين: (1) `INSERT INTO orders ...` في قاعدة البيانات، ثم (2) `tx.send(job)` إلى قناة `mpsc` أو وسيط رسائل خارجي، فانهيار العملية بين الخطوتين يترك طلبًا مؤكدًا في قاعدة البيانات بلا مهمة إرسال فاتورة/بريد أبدًا.

**الحل الإنتاجي — Transactional Outbox:** اكتب حالة المجال (`orders`) وصفّ المهمة (`outbox_jobs`) داخل **نفس معاملة ACID الواحدة**: إمّا أن يُثبَّت الاثنان معًا على القرص (`COMMIT`) أو يتراجعا معًا (`ROLLBACK`).

### 2. ميكانيكا الطوابير المدعومة بقاعدة البيانات: PostgreSQL مقابل SQLite/`libsql`

- **PostgreSQL (`SELECT ... FOR UPDATE SKIP LOCKED`):** يتجاوز كل عامل الصفوف المقفولة حاليًا لدى عمّال آخرين دون انتظار القفل (**Zero Lock Contention**)، ويسحب عقد إيجار ذرّيًا مع زيادة `attempts` وتحديد `locked_until`:

```sql
WITH expired_dlq AS (
    UPDATE outbox_jobs
    SET status = 'dead_letter',
        last_error = 'lease expired after exhausting max_attempts'
    WHERE id IN (
        SELECT id
        FROM outbox_jobs
        WHERE status = 'leased'
          AND locked_until <= now()
          AND attempts >= max_attempts
        FOR UPDATE SKIP LOCKED
    )
    RETURNING id
),
claimed AS (
    SELECT id
    FROM outbox_jobs
    WHERE (status = 'queued' AND run_at <= now())
       OR (status = 'leased' AND locked_until <= now() AND attempts < max_attempts)
    ORDER BY run_at ASC, id ASC
    FOR UPDATE SKIP LOCKED
    LIMIT 1
)
UPDATE outbox_jobs j
SET status = 'leased',
    lease_owner = $1,
    lease_token = j.lease_token + 1,
    locked_until = now() + ($2 || ' seconds')::interval,
    attempts = j.attempts + 1
FROM claimed
WHERE j.id = claimed.id
RETURNING j.id, j.idempotency_key, j.payload, j.lease_token, j.attempts, j.max_attempts;
```

> **لماذا نقيّد استرداد الإيجار المنتهي بـ `attempts < max_attempts`؟** إذا كانت المهمة رسالة سامة (`Poison Pill`) تتسبّب في انهيار العامل أو تعليقه قبل استدعاء `fail_or_dlq`، فإن استرداد أي صف منتهي الإيجار بلا سقف يعيد تشغيلها إلى الأبد. حارس `attempts < max_attempts` مع تحويل الصفوف المستنفدة إلى `dead_letter` (في `expired_dlq`) يقطع حلقة الانهيار المتكرّر ويحمي بقية الطابور من المجاعة.

- **SQLite / `libsql` (Turso) بوضع WAL و `BEGIN IMMEDIATE`:** لأن SQLite/`libsql` يعتمد كاتبًا واحدًا متسلسلًا (`Single-Writer`)، فعّل `PRAGMA journal_mode = WAL;` و `PRAGMA busy_timeout = 5000;` وابدأ معاملة السحب بـ **`BEGIN IMMEDIATE`** (لحيازة قفل الكتابة `RESERVED` منذ البداية وتفادي جمود الترقية `SQLITE_BUSY`) ثم نفّذ تحديثًا ذرّيًا (`UPDATE outbox_jobs SET ... WHERE id = (SELECT id FROM outbox_jobs WHERE ... LIMIT 1) RETURNING *`).

| آلية الطابور | الديمومة بعد `SIGKILL`/`OOMKill` | ذرّية مع حالة DB (Outbox) | سحب متوازٍ بلا تزاحم أقفال | أنسب استخدام إنتاجي |
| --- | --- | --- | --- | --- |
| **`tokio::sync::mpsc`** | **لا (تُفقد فورًا)** | لا (خطر Dual-Write) | نعم (في الذاكرة فقط) | ضغط عكسي داخلي لمهام قابلة للاستغناء أو إعادة التوليد |
| **PostgreSQL `SKIP LOCKED`** | **نعم (ACID WAL)** | **نعم (نفس المعاملة)** | **نعم (`SKIP LOCKED`)** | الأغلبية العظمى من خوادم الويب حتى آلاف المهام/ثانية |
| **SQLite / `libsql` (`WAL` + `BEGIN IMMEDIATE`)** | **نعم (WAL محلي/موزّع)** | **نعم (نفس المعاملة)** | متسلسل بكفاءة (Single-Writer) | خدمات عقدة واحدة، الحافة (Edge)، أو قواعد `libsql`/Turso المدمجة |
| **وسيط مخصّص (NATS JetStream / Kafka)** | **نعم (مُكرَّر/موزَّع)** | يتطلب Outbox Relay | **نعم (تجزئة أفقية)** | معدلات تدفق ضخمة جدًا أو بث أحداث بين عشرات الخدمات |

### 3. ضمانات التسليم ومعالجة الأعطال (العقود الإنتاجية الأربعة)

1. **التسليم مرة واحدة على الأقل (`At-Least-Once`) + مفاتيح عدم التكرار (`Idempotency Keys`):** التسليم «مرة واحدة بالضبط» عبر الشبكة مستحيل نظريًا عند سقوط العقد بعد تنفيذ الأثر الجانبي وقبل وصول `ACK`. لذلك يضمن الطابور **At-Least-Once** وتُحقِّق الخدمة أثرًا جانبيًا **فعليًا مرة واحدة (`Effectively-Once`)** عبر مفتاح عدم تكرار حتمي محمي بقيد **`UNIQUE`** (مثل `UNIQUE(idempotency_key)` في جدول الفواتير أو المدفوعات).
2. **عقد الإيجار (`Lease` / `locked_until`) + تمديد دوري (`Heartbeat`) + رمز تسييج (`lease_token`):**
   - لا تحذف المهمة عند السحب؛ بل احجزها بعقد إيجار ينتهي عند `locked_until`. إذا قُتل العامل بـ `SIGKILL`/`OOMKill` ينتهي الإيجار ويستردّها عامل آخر تلقائيًا.
   - للمهام البطيئة المشروعة، يُشغِّل العامل **نبض قلب (`Heartbeat`)** مضمّنًا داخل مهمّته عبر `tokio::select!` يمدّد `locked_until` دوريًا بشرط تطابق `lease_token` (التسييج). إذا تجمّد عامل قديم (GC/توقّف شبكة) ثم استيقظ متأخرًا (**Zombie Worker**)، يرفض الطابور تجديده أو تأكيده لأن `lease_token` لم يعد يطابق العقد الجديد — فلا تتلف النتيجة ولا يتكرّر الالتزام.
3. **التراجع الأُسّي مع التشتيت الكامل (`Exponential Backoff + Full Jitter`):** عند خطأ مؤقت (مثل `503` من خدمة خارجية)، أعد الجدولة بمهلة عشوائية في النطاق $[0, \min(\text{cap}, \text{base} \cdot 2^{\text{attempt}-1})]$ لمنع عاصفة المحاولات المتزامنة (**Thundering Herd**) عند تعافي الخدمة المستهدفة.
4. **طابور الرسائل الميتة (`Dead-Letter Queue — DLQ`) للرسائل السامة (`Poison Pills`):** إذا بلغت المهمة `attempts >= max_attempts` (أو فشلت بخطأ دائم كبيانات تالفة)، انقلها إلى حالة `dead` (أو جدول `dead_letter_jobs`) مع حفظ `last_error` للتشخيص اليدوي حتى لا تستنزف الرسائل السامة العمّال وتُجوّع المهام السليمة.

### 4. مجمّع العمّال المحدود والإيقاف الآمن (`Semaphore` + `JoinSet` + `CancellationToken`)

في مجمّع العمّال الإنتاجي نرتّب الحماية بثلاث خطوات مترابطة: نحجز تصريح **`Semaphore`** أولًا *قبل* سحب أي عقد إيجار من قاعدة البيانات حتى لا تتراكم مهام محجوزة بلا عامل، ثم نُطلق كل عامل داخل **`JoinSet<T>`** مع رمز إلغاء فرعي (`child_token`)، وعند وصول `SIGTERM` نوقف السحب فورًا ونُصرّف المهام الجارية ضمن مهلة **`shutdown_grace`**.

قبل قراءة هيكل الحلقة، تعرّف على دور كل لبنة في تنسيق المجمّع والإلغاء:

- **`tokio::task::JoinSet<T>`:** مجموعة مهام متزامنة مملوكة تسمح بإطلاق العمّال عبر `join_set.spawn(...)`، وحصد المكتملين دوريًا دون حجب عبر `try_join_next()` (لمنع نمو المجموعة في الذاكرة)، ثم انتظار المهام الجارية عند الإيقاف عبر `while join_set.join_next().await.is_some() {}`، وإلغاء المتأخرين قسرًا بـ `abort_all()` (بل وتُلغي تلقائيًا جميع المهام عند `drop(join_set)`).
- **`CancellationToken`، الرموز الفرعية (`child_token`)، ونبض القلب المضمّن (`Inline Heartbeat`):**
  - **الإلغاء المتدرّج بـ `child_token()`:** رمز إلغاء آمن للنسخ (`Clone + Send + Sync`) يُنهي حلقة السحب فورًا عند `cancel.cancel()`. لكل عقد مسحوب، نُنشئ رمزًا فرعيًا عبر **`cancel.child_token()`** ونمرّره للمعالج: فإيقاف المجمّع العام يُلغي جميع الرموز الفرعية تلقائيًا، أمّا إذا أعاد `renew_lease().await` القيمة `Ok(false)` (فقدان العقد لعامل آخر) أو `Err(StoreError)` فيستدعي فرع النبض **`job_cancel.cancel()`** لإيقاف تلك المهمة وحدها دون المساس بالمهام الشقيقة.
  - **نبض القلب المضمّن داخل `JoinSet`:** ثبّت المعالج بـ **`tokio::pin!(handler_fut)`** وراوح بينه وبين `heartbeat.tick()` داخل **`tokio::select!`** بـ **`biased;`** مع إيقاف التجديد فور فقدان العقد أو فشل القرص، و **`MissedTickBehavior::Delay`** لمنع رشقات التجديد عند بطء الاستطلاع. وبما أنه داخل نفس مهمة `JoinSet`، يتوقف النبض تلقائيًا عند الاكتمال أو `panic!` أو `join_set.abort_all()` دون مهام يتيمة.
- **محاسبة النتائج المسيَّجة وأعطال المخزن (`WorkerRunReport`):** لا تُهمِل القيم المرتجعة من عمليات المخزن؛ أي رفض بسبب رمز تسييج قديم (`Ok(false)` أو `StaleLeaseIgnored`) يُحتسب في `fenced_stale_lease`، أمّا أخطاء القرص واستنفاد العدّادات (`StoreError`) فتُسجَّل صراحةً في `store_errors` و `last_store_error` و `termination` بدل إسقاطها بصمت أو نقل المهام السليمة إلى `DLQ`.

يجمع الهيكل التالي بين `Semaphore` و `JoinSet<T>` و `CancellationToken` في حلقة عمّال محدودة قابلة للإيقاف النظيف:

```rust
// [خارجي: يتطلب حزم tokio و tokio-util] مجمّع عمّال محدود لطابور دائم مع إيقاف آمن
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

async fn worker_loop_skeleton(max_workers: usize, cancel: CancellationToken, shutdown_grace: Duration) {
    let sem = Arc::new(Semaphore::new(max_workers));
    let mut join_set: JoinSet<()> = JoinSet::new();

    loop {
        while join_set.try_join_next().is_some() {} // تنظيف المهام المكتملة لمنع نمو JoinSet

        // 1) احجز تصريح Semaphore *قبل* سحب عقد إيجار من قاعدة البيانات
        let permit = tokio::select! {
            biased;
            _ = cancel.cancelled() => break, // إشارة SIGTERM: توقف فورًا عن سحب عقود جديدة
            Ok(p) = Arc::clone(&sem).acquire_owned() => p,
            else => break,
        };

        // 2) اسحب عقد إيجار من DB (SKIP LOCKED / BEGIN IMMEDIATE)؛ لو فارغ حرّر التصريح وانتظر
        let job_cancel = cancel.child_token(); // رمز فرعي للمهمة: يُلغى مع إيقاف المجمّع أو عند فقدان الإيجار وحده
        join_set.spawn(async move {
            let _permit = permit;
            // نفّذ المهمة مع نبض Heartbeat مضمّن عبر tokio::select! لتمديد locked_until؛
            // عند Ok(false) من renew_lease يُلغى job_cancel وحده، وعند النجاح -> ack_completed().await؛
            // أما أخطاء القرص StoreError فتُسجّل في WorkerRunReport بدل نقل المهمة إلى DLQ
            let _ = job_cancel.is_cancelled();
        });
    }

    // 3) تصريف المهام الجارية ضمن مهلة الإيقاف الآمن دون فقدان صامت
    let _ = tokio::time::timeout(shutdown_grace, async {
        while join_set.join_next().await.is_some() {}
    })
    .await;
    join_set.abort_all(); // أي مهمة تجاوزت المهلة سينتهي عقد إيجارها وتُسترد تلقائيًا
}
```

### خطأ قريب (Near-Miss): الحذف عند السحب (`ACK-before-commit`) يسبّب فقدانًا صامتًا دائمًا عند الانهيار

انظر ما يحدث عندما يحذف العامل المهمة من الطابور لحظة سحبها ثم ينهار قبل تثبيت الأثر الجانبي؛ يواصل العامل التالي تنفيذ ما تبقى بينما تختفي المهمة الأولى إلى الأبد:

```rust
// ❌ [runtime] حذف المهمة فور سحبها قبل حفظ الأثر الجانبي يُضيعها نهائيًا عند سقوط العامل!
use std::collections::VecDeque;

let mut queue = VecDeque::from(["charge-order-101", "charge-order-102"]);
let mut committed_orders = Vec::new();

// العامل يسحب المهمة الأولى ويحذفها من الطابور قبل التنفيذ (ACK-before-commit)
let job1 = queue.pop_front().unwrap();
let worker_crashed_before_commit = true;
if !worker_crashed_before_commit {
    committed_orders.push(job1);
}
// بعد إعادة التشغيل يكمل عامل جديد ما تبقى في الطابور فقط
while let Some(job) = queue.pop_front() {
    committed_orders.push(job);
}

// ❌ يفشل وقت التشغيل: "charge-order-101" اختفت للأبد ولم تُنفَّذ!
assert_eq!(
    committed_orders.len(),
    2,
    "فقدان صامت للمهمة: نُفّذت {} من أصل 2 فقط!",
    committed_orders.len()
);
```

**لماذا يفشل وقت التشغيل؟** إزالة الصف من الطابور (`DELETE` / `pop_front`) قبل إتمام الأثر الجانبي يعني أن أي انهيار (`OOMKill`/`SIGKILL`) بعد السحب يمحو المهمة بلا أثر ولا إعادة محاولة.

الحل هو الإبقاء على الصف بحالة `leased` مع `locked_until` وعدم تأكيده (`ACK`) إلا **بعد** حفظ الأثر الجانبي.

### 5. سجلّ الكتابة المسبقة (`WAL`)، نقاط التحقّق المضغوطة، ومنع انقسام الحالة في `DurableJobStore`

عندما يكبر الطابور إلى آلاف المهام، يصبح نسخ حالة المخزن كاملةً (`StoreInner::clone`) وإعادة فرز كل السجلات وكتابة ملف لقطة كامل عند كل انتقال أو نبضة قلب (`renew_lease`) عنق زجاجة قاتلًا: تضخّم كتابة **`O(N)`**، وفرز **`O(N log N)`** تحت القفل، وتجميد لخيوط Tokio — حتى في الاستطلاعات الفارغة!

لحل هذه المشكلة من الجذور، يعتمد المخزن المرجعي في [`durable_queue.rs`](../examples/level-04-tokio/src/durable_queue.rs) و[`durable_queue_wal.rs`](../examples/level-04-tokio/src/durable_queue_wal.rs) على أربع ركائز متكاملة:

- **مسار سريع بصفر تخصيصات (`AllocDelta::ZERO`) للعمليات بلا أثر:** لا ينسخ المخزن `StoreInner` أبدًا. عند استدعاء `claim_next` والطابور خامل، أو `enqueue` بمفتاح مكرّر، أو انتقال بـ `lease_token` منتهٍ، يفحص الحالة تحت `std::sync::Mutex` قصير ويعود فورًا بلا تخصيص كومة ولا كتابة قرص.
- **سجلّ كتابة مسبقة ثنائي مؤطّر بـ `CRC32` (`WalEntry` + `wal_seq`):** يُرمَّز كل انتقال فعلي (`Enqueue`، `Claim`، `RenewLease`، `AckCompleted`، `Requeue`، `DeadLetter`، `ReleaseLease`) **خارج** `std::sync::Mutex` في إطار `DJWL0001` يحمل الطول، النسخة، رقم تسلسل رتيب (`wal_seq`)، وذيل `CRC32`.
- **عزل الإلحاق بالقرص بزمن `O(1)` (`spawn_blocking` + `OwnedMutexGuard`):** يُنقل الحارس المملوك لقفل المعاملات (`tokio::sync::Mutex`) إلى داخل `spawn_blocking` لتنفيذ الإلحاق و`sync_data()`؛ ولا تُطبَّق الحركة على الذاكرة إلا **بعد** نجاح القرص، فيبقى خيط Tokio متجاوبًا حتى لو أُلغي مستقبل المستدعي.
- **نقاط تحقّق مضغوطة (`DJOB0003`) وتشذيب السجلات المنتهية:** عند تجاوز عدد سجلات WAL أو حجمه حدود `CompactionPolicy`، تُشذَّب أقدم السجلات المنتهية (`Completed`/`DeadLetter`) وفق سقف احتفاظ محدّد، وتُستخرج بيانات اللقطة تحت قفل خاطف داخل `spawn_blocking` ثم تُرمَّز خارج القفل وتُكتب ذرّيًا.

عند إعادة الفتح بعد انهيار مفاجئ (`SIGKILL`)، يحمّل `open_store_blocking` آخر نقطة تحقّق `DJOB0003` (التي تحفظ `checkpoint_wal_seq` و`next_id` و`next_lease_token`)، ثم يعيد تشغيل إطارات WAL السليمة التي تحقق `wal_seq > checkpoint_wal_seq` فقط.

وإذا انقطع التيار أثناء كتابة آخر إطار فترك **ذيلًا ممزّقًا (`Torn Tail`)** بطول ناقص أو `CRC32` غير مطابق، يقطع الاسترداد الملف حتميًا عند آخر إطار سليم (`set_len` + `sync_data`) دون فقدان أي انتقال مُلتزَم سابقًا.

يوضّح المقطع التالي آلية إعادة تشغيل الإطارات الرتيبة وقطع الذيل الممزّق حتميًا:

```rust
fn checksum(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5u32, |acc, &b| {
        acc.wrapping_mul(0x0100_0193) ^ u32::from(b)
    })
}

fn push_frame(buf: &mut Vec<u8>, seq: u64, payload: &[u8]) {
    let mut body = Vec::with_capacity(8 + payload.len());
    body.extend_from_slice(&seq.to_le_bytes());
    body.extend_from_slice(payload);
    let len = u32::try_from(body.len()).unwrap();
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(&body);
    buf.extend_from_slice(&checksum(&body).to_le_bytes());
}

fn replay_and_truncate(wal: &mut Vec<u8>, ckpt_seq: u64) -> Vec<u64> {
    let (mut off, mut applied) = (0usize, Vec::new());
    while off + 4 <= wal.len() {
        let len = u32::from_le_bytes(wal[off..off + 4].try_into().unwrap()) as usize;
        let end = off.saturating_add(len).saturating_add(8);
        if len < 8 || end > wal.len() { break; }
        let body = &wal[off + 4..off + 4 + len];
        let crc = u32::from_le_bytes(wal[end - 4..end].try_into().unwrap());
        if checksum(body) != crc { break; }
        let seq = u64::from_le_bytes(body[..8].try_into().unwrap());
        if seq > ckpt_seq { applied.push(seq); }
        off = end;
    }
    wal.truncate(off); // قطع الذيل الممزّق عند آخر إطار سليم
    applied
}

let mut wal = Vec::new();
push_frame(&mut wal, 1, b"ack:1");
push_frame(&mut wal, 2, b"claim:2");
wal.extend_from_slice(&[99, 0, 0, 0, 1, 2]); // ذيل ممزّق بعد انهيار
let replayed = replay_and_truncate(&mut wal, 1);
assert_eq!(replayed, vec![2]);
println!("replayed={replayed:?}, clean_wal_len={}", wal.len());
// replayed=[2], clean_wal_len=44
```

يبقى هناك فخّ دقيق أثناء الضغط الذرّي لنقطة التحقّق (`write_tmp` ← `sync_all` ← `rename` ← `dir.sync_all`): ليس كل خطأ قرص يعني أن الحالة القديمة لا تزال سارية على القرص!

- **فشل قبل `rename` (`StoreError::Persistence`):** لم يُستبدل ملف نقطة التحقّق الأصلي بعد، فتبقى الذاكرة والقرص متطابقَين على الحالة السابقة ويمكن حذف الملف المؤقت بأمان.
- **فشل `dir.sync_all()` بعد `rename` (`StoreError::PostRenameDirSync`):** أصبح ملف نقطة التحقّق الجديد مرئيًا فعليًا على القرص بعد `rename`؛ لذلك تبقى حالة الذاكرة متسقة مع اللقطة الجديدة وتُعاد إشارة خطأ ديمومة متخصّصة بدل التظاهر بالتراجع وحدوث انقسام حالة (`Split-Brain`).
- **فصل `StoreError` عن `JobError` ووضع الذاكرة السريع:** يختص `JobError` بنتائج المعالج بينما يختص `StoreError` بأعطال المخزن دون نقل المهام السليمة إلى `DLQ`. أمّا `DurableJobStore::new()` فيعمل بالذاكرة الخالصة بزمن `O(log M)` وصفر تخصيصات على الاستطلاعات الفارغة.

يُبرز المقطع التالي الفرق الجوهري بين الفشل قبل `rename` والفشل في مزامنة المجلد بعد `rename`:

```rust
#[derive(Debug, PartialEq, Eq)]
enum CheckpointErr {
    PreRenameIo,
    PostRenameDirSync,
}

fn compact_step(
    mem_seq: &mut u64,
    disk_seq: &mut u64,
    new_seq: u64,
    rename_ok: bool,
    dir_sync_ok: bool,
) -> Result<(), CheckpointErr> {
    if !rename_ok {
        return Err(CheckpointErr::PreRenameIo);
    }
    *disk_seq = new_seq; // أصبح الملف الجديد مرئيًا على القرص بعد rename
    *mem_seq = new_seq;  // نُبقي الذاكرة متسقة مع القرص لمنع Split-Brain
    if !dir_sync_ok {
        return Err(CheckpointErr::PostRenameDirSync);
    }
    Ok(())
}

let (mut mem, mut disk) = (10u64, 10u64);
let res = compact_step(&mut mem, &mut disk, 15, true, false);
assert_eq!(res, Err(CheckpointErr::PostRenameDirSync));
assert_eq!((mem, disk), (15, 15));
println!("post-rename failure kept mem={mem} == disk={disk}");
// post-rename failure kept mem=15 == disk=15
```

---

## تشخيص الأخطاء عبر نقاط `.await` (`color-eyre` + `tracing-error` `SpanTrace`)

في الكود المتزامن الذي درسناه في [الدرس 3.2](../level-03-tooling-errors-testing-macros/02-error-engineering.md)، يكشف `std::backtrace::Backtrace` سلسلة الاستدعاءات الكاملة من مكدّس الخيط الفيزيائي.

أمّا في الكود غير المتزامن (`async` / `Tokio`) فيفقد المكدّس الفيزيائي سياقه المنطقي: عند كل نقطة `.await` يُفرَّغ إطار الدالة من مكدّس الخيط ويُحفظ داخل آلة حالة `Future` على الكومة (`Heap`)؛ فإذا فشل التنفيذ لاحقًا لا يعرض `Backtrace` سوى حلقة المُجدوِل (`tokio::runtime::task::raw::poll`) بدل المسار المنطقي للطلب (`handle_request` ← `load_tenant` ← `load_policy`).

- **استعادة المسار المنطقي (`SpanTrace` + `color-eyre`):** تلتقط الطبقة **`tracing_error::ErrorLayer`** شجرة الـ Spans النشطة (الموسومة بـ `#[tracing::instrument]`) عبر نقاط `.await` وتنقّل المهمة بين خيوط Work-Stealing مع الحقول المهيكلة (`tenant_id`)؛ وتدمجها **`color-eyre`** تلقائيًا مع `Backtrace` وخطّاف الذعر في تقرير واحد.
- **انضباط I/O غير الحاجز داخل `async fn`:** لاحظ استخدام **`tokio::fs::read_to_string`** بدل `std::fs::read_to_string` داخل `load_policy`؛ لأن استدعاء القرص الحاجز داخل `async fn` يجمّد خيط العامل في المُجدوِل ويعطّل بقية المهام على نفس الخيط.

```rust
// [خارجي: يتطلب حزم tokio و color-eyre و tracing و tracing-subscriber و tracing-error]
use color_eyre::eyre::{Result, WrapErr};
use tracing_error::ErrorLayer;
use tracing_subscriber::prelude::*;

fn init_async_diagnostics() -> Result<()> {
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer())
        .with(ErrorLayer::default()) // يلتقط SpanTrace تلقائيًا عبر نقاط .await
        .init();
    color_eyre::install()?; // يثبّت منسّق التقارير وخطّاف الذعر مع Backtrace + SpanTrace
    Ok(())
}

#[tracing::instrument(fields(tenant_id = %tenant))]
async fn load_policy(tenant: &str) -> Result<String> {
    tokio::fs::read_to_string("policy.toml")
        .await
        .wrap_err("تعذّر قراءة ملف السياسة")
}
```

---

## لماذا يعمل هكذا ومتى يتوقف؟
- **لا تخلط أوقات التشغيل (Never Mix Runtimes):** تشغيل I/O أو مؤقّت من `Tokio` داخل منفّذ `smol` (أو العكس) يسبّب **Panic** فوريًا (`no reactor running`) أو **تعليقًا صامتًا (Hang)** لأن كل Runtime يربط مهامّه بمفاعله (`Reactor`) الخاص؛ اختر وقت تشغيل واحدًا للتطبيق.
- **مزالق Tokio الكلاسيكية الثلاثة:**
  1. **حجب المنفّذ (Blocking) و `block_in_place`:** `std::thread::sleep` أو حساب ثقيل داخل `async fn` يجمّد خيط العامل؛ انقله إلى **`tokio::task::spawn_blocking`** (أو `rayon`). يوفّر Tokio أيضًا **`tokio::task::block_in_place(|| ...)`** لتحويل خيط العامل الحالي مؤقتًا إلى خيط حاجب ونقل مهامه للعمّال الآخرين (مفيد عند استعارة مراجع محلية غير `'static`)، **لكنه ينهار بـ `panic!` وقت التشغيل على `current_thread`** لعدم وجود عمّال آخرين — لذا يبقى `spawn_blocking` الخيار المحمول الافتراضي.
  2. **إمساك `std::sync::Mutex` عبر `.await` (خطأ ترجمة مقابل جمود وقت التشغيل):**
     - **خطأ وقت الترجمة (`!Send`):** مع `tokio::spawn` على `multi_thread` يرفض المترجم الاحتفاظ بـ `MutexGuard` عبر `.await` لأن `MutexGuard` غير `Send`.
     - **جمود وقت التشغيل (Runtime Deadlock):** على `current_thread` أو `LocalSet` أو عند استطلاع مهمتين محليًا دون قيد `Send`، **يمرّ الكود من المترجم**! لكن إذا أمسكت المهمة (أ) بقفل `std::sync::Mutex` وتوقّفت عند `.await` ثم طلبت المهمة (ب) على **نفس الخيط** `.lock()`، يُحجب الخيط بالكامل فلا تعود المهمة (أ) لتحرير القفل أبدًا. حرّر القفل داخل كتلة `{ ... }` قبل `.await` دائمًا، ولا تلجأ لـ `tokio::sync::Mutex` إلا عند الضرورة.
  3. **سلامة الإلغاء (Cancel Safety) في `select!`:** الفروع الخاسرة تُسقَط (`drop`) فورًا؛ التزم بالعمليات الآمنة للإلغاء الموضّحة في المصفوفة أعلاه أو احفظ الحالة الوسيطة خارج `select!`.

## خطأ شائع
> **الخطأ:** استخدام `tokio::sync::Mutex` أو `tokio::sync::RwLock` افتراضيًا في كل مكان ظنًا أنهما أسرع دائمًا من `std::sync::Mutex` و `std::sync::RwLock`.
> **التصحيح:** للأقسام الحرجة القصيرة التي لا تعبر `.await`، تبقى أقفال `std::sync` أسرع بكثير لانعدام تكلفة الجدولة غير المتزامنة (لكن حراسها `!Send`، وعدالة `std::sync::RwLock` تعتمد على نظام التشغيل). أمّا **`tokio::sync::RwLock`** فيُفضّل الكتّاب بترتيب عادل (**Write-Preferring** لمنع مجاعة الكاتب) وحراسه `Send` لعبور `.await` — فاحصره مع `tokio::sync::Mutex` في الموارد التي تتطلب فعلًا إمساك القفل عبر `.await`.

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
<details><summary>تحقق من توقعك</summary>

**ينجح الكود** لأن `guard` (`MutexGuard` غير المحقق لـ `Send`) سقط عند إغلاق الكتلة `{ ... }` **قبل** نقطة `.await`، فلم يُخزَّن داخل آلة حالات الـ `Future`.
</details>

## تحدي
في مجمّع الحجب المقيّد، لماذا لا يكفي إبقاء التصريح في النطاق الخارجي للمستدعي (حتى مع `let _ = permit;`) لحماية سقف التزامن عند إلغاء المستدعي مبكرًا؟ اكتب دالة محاكاة محلية بـ `std` تنقل التصريح إلى خيط العمل الحاجب بحيث يبقى `in_flight == 1` حتى لو توقّف المستدعي عن الانتظار، ولا يعود إلى `0` إلا بعد اكتمال العمل الحاجب.
<details><summary>الحل المقترح</summary>

`let _ = permit;` لا يُسقط `permit` فورًا، لكنه يُبقيه في النطاق الخارجي؛ فإذا أُلغي المستقبل/النطاق الخارجي قبل انتهاء خيط OS الحاجب تحرّر التصريح مبكرًا. الحل هو نقل `permit` بالملكية إلى داخل إغلاق الخيط العامل:

```rust
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

struct OwnedPermit(Arc<AtomicUsize>);
impl Drop for OwnedPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

fn spawn_with_permit(permit: OwnedPermit, work: impl FnOnce() + Send + 'static) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let _hold = permit; // يبقى التصريح حيًا داخل خيط العمل حتى انتهاء `work()`
        work();
    })
}

let in_flight = Arc::new(AtomicUsize::new(1));
let check = Arc::clone(&in_flight);
let handle = spawn_with_permit(OwnedPermit(Arc::clone(&in_flight)), move || {
    assert_eq!(check.load(Ordering::Acquire), 1);
});
handle.join().unwrap();
assert_eq!(in_flight.load(Ordering::Acquire), 0);
println!("owned permit held inside blocking thread");
// owned permit held inside blocking thread
```
</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `push_and_len_send` و`CancelSafeFrameAccumulator` و`CancelSafeFrameFuture` في [`async_locks.rs`](../exercises/ex-04-atomics/src/async_locks.rs).
> ثم طبّق `select_frame_or_interrupt` و`BoundedBlockingExecutor` و`run_bounded_workers` في [`tokio_patterns.rs`](../exercises/ex-04-atomics/src/tokio_patterns.rs)، وأصلح [`05_mutex_guard_across_await.rs`](../exercises/ex-04-atomics/drills/05_mutex_guard_across_await.rs) و[`06_borrowed_permit_across_spawn.rs`](../exercises/ex-04-atomics/drills/06_borrowed_permit_across_spawn.rs).

---
- اختر **`Tokio`** للإنتاج، **`smol`** للتطبيقات الخفيفة قليلة التبعيات، وتجنّب **`async-std`** المتوقّف؛ ولا تخلط أوقات التشغيل لتفادي Panics والتعليق.
- اختر القناة بدقة: `mpsc` للضغط العكسي، `oneshot` لرد واحد، `broadcast` للأحداث، و`watch` لآخر حالة وإشارات الإيقاف.
- قَيِّد **`spawn_blocking`** بـ `Arc<Semaphore>` وانقل `OwnedSemaphorePermit` إلى داخل إغلاق `spawn_blocking` لحماية سقف التزامن عند الإلغاء، واعزل الحسابات الثقيلة في **`rayon::ThreadPool` + `oneshot`**، وتجنّب `block_in_place` على `current_thread` أو داخل `select!`.
- لا تعتمد على `mpsc` كطابور مهام دائم: استخدم **Transactional Outbox** (`SKIP LOCKED` في PostgreSQL أو `WAL` + `BEGIN IMMEDIATE` في SQLite/`libsql`) مع **مفاتيح عدم التكرار (`Idempotency Keys`)**، **عقود إيجار + `Heartbeat` + تسييج**، **تراجع أُسّي مع Full Jitter**، **`DLQ`**، وإيقاف آمن بـ `Semaphore` + `JoinSet` + `CancellationToken`.

**المصادر:** [Tokio Tutorial (`tokio.rs`)](https://tokio.rs/tokio/tutorial)، [Tokio `Builder::max_blocking_threads`](https://docs.rs/tokio/latest/tokio/runtime/struct.Builder.html#method.max_blocking_threads)، [Tokio `task::spawn_blocking`](https://docs.rs/tokio/latest/tokio/task/fn.spawn_blocking.html)، [Tokio `task::block_in_place`](https://docs.rs/tokio/latest/tokio/task/fn.block_in_place.html)، [PostgreSQL `SELECT FOR UPDATE SKIP LOCKED`](https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE)، [AWS Architecture Blog — Exponential Backoff and Jitter](https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/)، [`docs.rs/smol`](https://docs.rs/smol/)، [The Asynchronous Programming in Rust Book](https://rust-lang.github.io/async-book/) | **السابق:** [4.4 داخليات `async`/`Future`، `Pin`، والمنفّذات](04-async-internals-pin-and-executors.md) | **التالي:** [4.6 الإجماع الموزَّع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)](06-distributed-consensus-and-dst.md) | **الدليل:** [دليل المستوى](./README.md)
