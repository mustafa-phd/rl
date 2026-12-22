# 4.5 أوقات التشغيل غير المتزامنة (`Tokio`، `smol`، `async-std`): المعمارية، القنوات، والمزالق

**Tokio** هو وقت التشغيل (Async Runtime) القياسي لخدمات الشبكة عالية الأداء في Rust؛ يجمع بين **مُجدوِل يسرق العمل (Work-Stealing)** و**مفاعل أحداث (`mio` فوق `epoll`/`kqueue`/`IOCP`)** مع `tokio::spawn` وأربع قنوات متخصصة و`tokio::select!` والإيقاف الآمن، وتجاوره خيارات مثل **`smol`** الخفيف، بينما يُعدّ **`async-std`** قديمًا ومتوقّفًا.

> **حدود الملكية والترابط المنهجي:** هذا الدرس (**4.5**) هو المرجع الأساسي لمعمارية وقت تشغيل **`Tokio`** (مُجدوِل Work-Stealing، القنوات، `tokio::select!`، الضغط العكسي، والإيقاف الآمن). لبناء خدمات ويب إنتاجية فوق `Tokio` عبر `Axum`/`hyper`/`reqwest` راجع [5.1 واجهات الويب و HTTP](../level-05-web-and-databases/01-web-apis-axum-hyper-reqwest.md)، ولبناء خدمات `gRPC` وطبقات الوسيط عبر `tonic` و `tower::Service` راجع [5.1ب خدمات gRPC وطبقات الوسيط](../level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md).

## مثال عملي: نمط خدمة Tokio الإنتاجية (Spawn + Channels + `select!` + Graceful Shutdown)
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
    tokio::signal::ctrl_c().await?; cancel.cancel(); handle.await?; Ok(())
}
```

### تفكيك صياغة Rust من المبادئ الأولى (`#[tokio::main]`، `async move`، `Future + Send + 'static`، و `select!`)

- **`#[tokio::main(flavor = "multi_thread", worker_threads = 4)]`:** ماكرو سمة (Attribute Macro) يُعيد كتابة `async fn main()` إلى `fn main()` عادية تبني `tokio::runtime::Builder::new_multi_thread().worker_threads(4)` ثم تستدعي `block_on(...)` على جسم الدالة.
- **`Result<(), Box<dyn std::error::Error>>`:** كائن سمة (`Trait Object`) يجمع أخطاءً متباينة الأنواع (`SendError` و `io::Error` و `JoinError`) خلف نوع خطأ موحّد ليقبلها مشغّل `?` في دالة `main`.
- **`fn spawn_like<F: std::future::Future<Output = ()> + Send + 'static>(_f: F)`:** هذا هو بالضبط قيد `tokio::spawn`: يجب أن ينتج الـ `Future` القيمة `()` (أو `T: Send + 'static`) وأن يكون قابلًا للنقل بين خيوط Work-Stealing (`Send`) وخاليًا من مراجع محلية قصيرة العمر (`'static`).
- **`tokio::spawn(async move { ... })` و `let _permit = permit;`:** تنقل `move` ملكية `rx` و `w_cancel` (أو `OwnedSemaphorePermit`) إلى آلة حالات الـ `Future`؛ وتُبقي `let _permit = permit;` التصريح حيًا حتى نهاية الكتلة (خلافًا لـ `let _ = permit;` التي تُسقطه فورًا في نفس السطر!).
- **`tokio::select! { pat = fut => body, ... }`:** ماكرو يستطلع عدة `Future`s متزامنًا على نفس المهمة، يربط ناتج أول فرع مكتمل بالنمط `pat`، ثم يُسقط (`drop`) بقية الفروع فورًا.

> **تطبيق عملي قابل للتشغيل:** شغّل أنماط Tokio الفعلية (قنوات `mpsc`/`oneshot`/`broadcast`/`watch`، و `Semaphore`، و `select!` والإيقاف الآمن) في حزمة [`level-04-tokio`](../examples/level-04-tokio/):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-04-tokio
> cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example tasks_and_channels
> cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example select_and_shutdown
> ```

### محاكاة محلية (بـ `std` فقط) للضغط العكسي والإيقاف النظيف
```rust
use std::sync::mpsc;
fn main() {
    let (tx, rx) = mpsc::sync_channel::<&str>(2); // سعة 2 تفرض Backpressure
    tx.try_send("req-1").unwrap(); tx.try_send("req-2").unwrap();
    assert!(tx.try_send("req-3").is_err()); // القناة ممتلئة: لا تخصيص غير محدود!
    drop(tx); // إغلاق المرسل يُنهي حلقة المستقبِل بنظافة (Graceful Drain)
    let drained: Vec<_> = rx.iter().collect();
    assert_eq!(drained, vec!["req-1", "req-2"]);
    println!("drained={} (clean shutdown)", drained.len());
}
```

### خطأ قريب (Near-Miss): تمرير نوع غير `Send` (`Rc`) عبر حدود مهمة متزامنة
```rust
use std::rc::Rc;
fn spawn_like<F: std::future::Future<Output = ()> + Send + 'static>(_f: F) {}
fn main() {
    let shared = Rc::new(10); // Rc غير آمن للنقل بين خيوط العمل (!Send)
    spawn_like(async move {
        // ❌ خطأ ترجمة: future cannot be sent between threads safely (future created by async block is not Send)
        println!("{}", shared);
    });
}
```
**لماذا يفشل؟** في **Work-Stealing Multi-Thread Runtime** قد تُنقل المهمة لتنفيذها أو استكمالها على خيط آخر؛ لذا يشترط `tokio::spawn` أن تكون كل القيم الملتقطة داخل `async move` أو المحتجزة عبر `.await` محقِّقةً لقيد **`Send + 'static`** (راجع شرح `Send` و`T: 'static` في [الدرس 4.1](01-threads-channels-and-sync.md)). هنا التُقطت `Rc<i32>` داخل `async move` رغم عدم وجود `.await`، ففشل الـ `Future` في تحقيق `Send`؛ استبدل `Rc` بـ `Arc`.

## مقارنة أوقات التشغيل (`Tokio` vs `smol` vs `async-std`) وقنوات Tokio
| العنصر | السلوك / الوضع في المنظومة | متى تستخدمه؟ |
| --- | --- | --- |
| **`Tokio`** | المعيار القياسي (`multi_thread` Work-Stealing أو `current_thread`) | خوادم الإنتاج ومنظومة `axum`/`tonic`/`reqwest` |
| **`smol`** | وقت تشغيل خفيف وبسيط ومجزّأ (`async-io`/`async-executor`) | أدوات خفيفة أو أنظمة تريد تبعيات أقل وزمن ترجمة أسرع |
| **`async-std`** | **قديم ومتوقّف التطوير (Legacy/Discontinued)** | تجنّبه في المشاريع الجديدة؛ هاجر إلى `Tokio` أو `smol` |
| **`mpsc` / `oneshot`** | `mpsc` طابور محدود (Backpressure)؛ `oneshot` رسالة رد واحدة | طوابير عمّال (`mpsc`)، أو Request/Response وإلغاء مفرد (`oneshot`) |
| **`broadcast` / `watch`** | `broadcast` نسخة لكل مستقبِل؛ `watch` يحتفظ بـ **آخر قيمة فقط** | بث أحداث (`broadcast`)، أو إعدادات حية وإشارة إيقاف (`watch`) |

### معمارية الجدولة: Work-Stealing مقابل `current_thread` و `LocalSet`

- **طوابير `multi_thread` (Work-Stealing) والميزانية التعاونية (`tokio::task::coop`):** يملك كل خيط عامل **طابورًا محليًا (Local Queue)** مع خانة LIFO لمحلية الكاش، ويشترك العمّال في **طابور حقن عام (Global Queue)** للمهام القادمة من خارج المنفّذ أو عند امتلاء الطابور المحلي. عندما يفرغ عامل يفحص طابوره المحلي، ثم الطابور العام دوريًا لتفادي المجاعة، ثم **يسرق نصف** الطابور المحلي لعامل آخر عشوائيًا — لهذا تتطلب `tokio::spawn` قيد `Send + 'static`. ولمنع مهمة نشطة تقرأ من قناة جاهزة باستمرار من احتكار الخيط، يطبّق Tokio **الميزانية التعاونية (`tokio::task::coop`)**: تُمنح كل جولة `poll` ميزانية عمليات محدودة (128 عملية على موارد Tokio)، وعند نفادها تُعيد بدائيات Tokio عمدًا `Poll::Pending` لإفساح الدور (لكن حلقات المعالج الخالصة بلا `.await` تتجاوز هذه الميزانية وتحتاج `spawn_blocking`).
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

### مصفوفة سلامة الإلغاء (Cancel Safety) في `tokio::select!`

عندما يفوز أحد فروع `tokio::select!` تُسقَط (`drop`) الفروع الخاسرة فورًا؛ يجب معرفة أي العمليات آمنة للإلغاء وأيّها تفقد بيانات وسيطة:

| العملية داخل فرع `select!` | آمنة للإلغاء؟ | السلوك عند الإسقاط (`drop`) والبديل الآمن |
| --- | --- | --- |
| `mpsc::Receiver::recv` | **نعم (Cancel-Safe)** | إمّا أن تسحب رسالة كاملة أو تتركها في القناة دون فقدان |
| `broadcast::Receiver::recv` / `watch::Receiver::changed` | **نعم (Cancel-Safe)** | لا تفقد الرسائل غير المقروءة؛ تذكّر تثبيت `sleep` خارج الحلقة إن أردت مهلة ثابتة |
| `AsyncReadExt::read` / `read_buf` | **نعم (Cancel-Safe)** | تُكمل قراءة ذرّية واحدة عند الجاهزية أو لا تقرأ شيئًا |
| `AsyncReadExt::read_exact` / `read_to_end` | **لا (غير آمن)** | قد تقرأ جزءًا من البايتات ثم تُسقَط فيضيع العدّاد ويتلف التأطير؛ **البديل:** `read_buf` في `BytesMut` أو `tokio_util::codec::Framed` |
| `AsyncWriteExt::write_all` | **لا (غير آمن)** | قد تكتب جزءًا من البايتات للمقبس قبل الإلغاء؛ **البديل:** تتبّع الإزاحة بـ `write()` أو فصل الكاتب في مهمة مستقلة |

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
fn main() {
    let counter = Arc::new(Mutex::new(0u32));
    let c = Arc::clone(&counter);
    assert_send(async move {
        { let mut guard = c.lock().unwrap(); *guard += 1; }
        std::future::ready(()).await;
    });
    println!("Send future verified");
}
```
<details><summary>تحقق من توقعك</summary>

**ينجح الكود** لأن `guard` (`MutexGuard` غير المحقق لـ `Send`) سقط عند إغلاق الكتلة `{ ... }` **قبل** نقطة `.await`، فلم يُخزَّن داخل آلة حالات الـ `Future`.
</details>

## تحدي
اكتب دالة `async fn fetch_with_lock(data: Arc<Mutex<Vec<u32>>>) -> usize` تقرأ طول المتجه وتضيف إليه `99` **دون** الإمساك بـ `MutexGuard` عبر `.await`، وتحقّق بـ `assert_send` أنها تحقق `Send` وقت الترجمة.
<details><summary>الحل المقترح</summary>

```rust
use std::sync::{Arc, Mutex};
async fn fetch_with_lock(data: Arc<Mutex<Vec<u32>>>) -> usize {
    let len = { let mut guard = data.lock().unwrap(); guard.push(99); guard.len() }; // سقوط القفل قبل .await
    std::future::ready(len).await
}
fn assert_send<F: std::future::Future + Send>(f: F) -> F { f }
fn main() {
    let data = Arc::new(Mutex::new(vec![1, 2]));
    let _fut = assert_send(fetch_with_lock(data));
    println!("lock-safe async fn compiled");
}
```
</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `push_and_len_send` (تحرير `MutexGuard` قبل `.await` مع تحقق `Send` وقت الترجمة) بصفر تبعيات في [`ex-04-atomics/src/async_locks.rs`](../exercises/ex-04-atomics/src/async_locks.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics`.

---
- اختر **`Tokio`** للإنتاج، **`smol`** للتطبيقات الخفيفة قليلة التبعيات، وتجنّب **`async-std`** المتوقّف؛ ولا تخلط أوقات التشغيل لتفادي Panics والتعليق.
- اختر القناة بدقة: `mpsc` للضغط العكسي، `oneshot` لرد واحد، `broadcast` للأحداث، و`watch` لآخر حالة وإشارات الإيقاف.
- تجنّب المزالق الثلاثة: لا تحجب المنفّذ (`spawn_blocking`)، حرّر `std::sync::Mutex` قبل `.await`، وتحقّق من **Cancel Safety** في `select!`.

**المصادر:** [Tokio Tutorial (`tokio.rs`)](https://tokio.rs/tokio/tutorial)، [`docs.rs/smol`](https://docs.rs/smol/)، [The Asynchronous Programming in Rust Book](https://rust-lang.github.io/async-book/) | **السابق:** [4.4 داخليات `async`/`Future`، `Pin`، والمنفّذات](04-async-internals-pin-and-executors.md) | **التالي:** [4.6 الإجماع الموزَّع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)](06-distributed-consensus-and-dst.md)
