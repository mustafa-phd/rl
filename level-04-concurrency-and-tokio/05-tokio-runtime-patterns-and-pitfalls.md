# 4.5 وقت تشغيل `Tokio`: الأنماط، القنوات، والمزالق

**في الدرس السابق بنينا منفّذًا مصغّرًا بـ `std`، لكن خادم الإنتاج يحتاج إلى مُجدوِل متعدد الخيوط و `Reactor` جاهز للشبكة والمؤقّتات وقنوات غير متزامنة.** يوفّر **`Tokio`** هذه المنظومة كاملة (وبجواره **`smol`** للتطبيقات الخفيفة، بينما يُعدّ **`async-std`** متوقّفًا ويجب تجنّبه في المشاريع الجديدة).

> **حدود هذا الدرس:** نركّز هنا على أساسيات وقت تشغيل `Tokio` ومزالقه، بينما يغطّي [الدرس 4.5ب](05b-durable-queues-and-graceful-workers.md) طوابير المهام الدائمة وسجلّ الكتابة المسبقة (`WAL`).

**خريطة الدرس:** نغطي خمس ركائز عملية لبناء خدمات `Tokio` مستقرة: القنوات المحدودة والإغلاق الآمن الذي يصرّف الطلبات المقبولة دون فقدان، وقيد `Send` مع الأقفال عبر `.await`، والضغط العكسي بـ `Semaphore` (مع التمييز الدقيق لـ `let _ = permit;`)، وسلامة الإلغاء في `select!`، ثم عزل المهام الحاجبة. ونختم بقسم متقدم اختياري لتفاصيل الجدولة والتشخيص.

---

## مثال عملي: المهام والقنوات المحدودة والإغلاق الآمن (`Graceful Shutdown`)

**المشكلة في جملة:** إذا تلقّى الخادم إشارة إيقاف وخرج فورًا من حلقة العمل، فستضيع الطلبات التي قبلها بالفعل وما زالت في القناة منتظرةً للمعالجة.

**تشبيه حسي واضح:** تخيّل متجرًا يُغلق بابه عند الساعة التاسعة: يُنزل الموظف لافتة «مغلق» لمنع دخول زبائن جدد، لكنه **ينهي خدمة كل زبون موجود داخل المتجر بالفعل** قبل إطفاء الأنوار وإغلاق الخزنة.

**كود قصير (نموذج الإغلاق والتصريف القابل للتشغيل فورًا بـ `std`):**

```rust
use std::sync::mpsc;

let (tx, rx) = mpsc::sync_channel(4);
tx.send("job-1").unwrap();
tx.send("job-2").unwrap();
drop(tx); // إيقاف قبول طلبات جديدة مع إبقاء الطلبات المقبولة
let mut drained = Vec::new();
while let Ok(msg) = rx.recv() {
    drained.push(msg);
}
println!("drained={drained:?}");
// drained=["job-1", "job-2"]
```

إسقاط طرف الإرسال عبر `drop(tx)` يغلق بوابة القبول أمام المهام الجديدة دون إتلاف الرسائل الموجودة سلفًا في المخزن المؤقت، ولذلك تواصل حلقة `while let Ok(msg) = rx.recv()` تصريف `"job-1"` و`"job-2"` بالكامل حتى تفرغ القناة وتطبع `drained=["job-1", "job-2"]`.

وفي `Tokio` نطبّق المبدأ نفسه غير المتزامن عبر `CancellationToken` و `rx.close()` لتصريف كل طلب مقبول:

```rust
// [خارجي: يتطلب حزم tokio و tokio-util] إغلاق آمن يصرّف الطلبات
async fn graceful_worker(mut rx: tokio::sync::mpsc::Receiver<String>,
    cancel: tokio_util::sync::CancellationToken) {
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            Some(msg) = rx.recv() => println!("معالجة: {msg}"),
            else => return,
        }
    }
    rx.close();
    while let Some(msg) = rx.recv().await {
        println!("تصريف: {msg}");
    }
}
```

المبدأ نفسه يحكم `graceful_worker` في `Tokio`: عند تفعيل `cancel.cancelled()` لا تُنهي المهمة عملها فورًا بل تستدعي `rx.close()` لإيقاف قبول رسائل جديدة مع الإبقاء على كل رسالة مقبولة في مخزن القناة، ثم تنتقل إلى `while let Some(msg) = rx.recv().await` لتصريفها حتى النهاية بلا طلبات مقطوعة.

> **تطبيق عملي قابل للتشغيل:** شغّل أمثلة `Tokio` في [`examples/level-04-tokio/`](../examples/level-04-tokio/): `cargo test --manifest-path examples/Cargo.toml -p level-04-tokio` و `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example tasks_and_channels` و `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example select_and_shutdown`.

---

## 1. قيد `Send` والأقفال عبر `.await`

**المشكلة في جملة:** لأن `Tokio` قد ينقل المهمة بين خيوط المعالج عند كل `.await`، فإن إبقاء نوع غير قابل للنقل مثل `Rc` أو `std::sync::MutexGuard` حيًّا عبر `.await` يُفشل الترجمة أو يسبّب جمودًا.

**تشبيه حسي واضح:** تخيّل طردًا مسموحًا بنقله بين فروع الشركة (`Send`). إذا وضعت داخله مفتاح خزنة لا يجوز إخراجه من الفرع الحالي (`MutexGuard`)، سيرفض موظف الشحن نقله فورًا! الحل أن تغلق الخزنة وتعيد المفتاح **قبل** تسليم الطرد عند `.await`.

### خطأ قريب 1: تمرير `Rc` إلى مهمة تتطلب `Send`

المؤشر `Rc<i32>` غير آمن للنقل بين الخيوط، لذلك يرفض المترجم تمرير مستقبل يلتقطه إلى دالة تشترط `Send + 'static`:

<!-- verify: uncoded-compile-fail -->
```rust
// ❌ خطأ ترجمة: Rc ليس Send فلا يمكن إرسال المستقبل عبر الخيوط
use std::rc::Rc;

fn spawn_like<F: std::future::Future<Output = ()> + Send + 'static>(f: F) {
    drop(f);
}

let shared = Rc::new(10); // Rc هو !Send
spawn_like(async move {
    // ❌ خطأ ترجمة: future cannot be sent between threads safely
    println!("{}", shared);
});
```

لإصلاح الخطأ، استبدل `Rc::new(10)` بـ `Arc::new(10)` المحقّق لـ `Send + Sync` كي يصبح المستقبل قابلًا للنقل بين خيوط `Tokio`.

### خطأ قريب 2: الإمساك بـ `std::sync::MutexGuard` عبر `.await`

حتى داخل `Arc<Mutex<T>>`، يظل الحارس `MutexGuard` من النوع `!Send` فيُفشل قيد `Send` إذا بقي حيًّا عبر نقطة التعليق:

<!-- verify: uncoded-compile-fail -->
```rust
// ❌ خطأ ترجمة: MutexGuard ليس Send ويبقى حيًّا عبر نقطة التعليق .await
use std::sync::{Arc, Mutex};

fn spawn_like<F: std::future::Future<Output = ()> + Send + 'static>(f: F) {
    drop(f);
}

let counter = Arc::new(Mutex::new(0u32));
spawn_like(async move {
    let mut guard = counter.lock().unwrap(); // MutexGuard هو !Send
    *guard += 1;
    // ❌ خطأ ترجمة: guard ما زال حيًّا عبر نقطة التعليق .await
    std::future::ready(()).await;
    drop(guard);
});
```

السبب الجذري للرفض هو أن المترجم يخزّن كل متغير محلي حيّ عبر `.await` داخل آلة حالات المستقبل (`Future`)؛ فما دام `guard` (`std::sync::MutexGuard` وهو `!Send`) حيًّا بعد `.await` تصبح آلة الحالات نفسها `!Send` ولا تقبلها `tokio::spawn`. الحل القياسي هو حصر القفل داخل كتلة `{ ... }` قصيرة قبل `.await` لإبقاء سرعة `std::sync::Mutex`، وعدم اللجوء إلى `tokio::sync::Mutex` إلا عند الحاجة الفعلية لإمساك القفل عبر عملية انتظار غير متزامنة.

---

## 2. الضغط العكسي بـ `Semaphore` وحقيقة `let _ = permit;`

**المشكلة في جملة:** إطلاق مهمة `tokio::spawn` لكل اتصال وارد دون سقف عددي يستهلك الذاكرة سريعًا، لكن تحرير التصريح مبكرًا بالخطأ يكسر هذا السقف بصمت.

**تشبيه حسي واضح:** تخيّل موقف سيارات فيه 10 بطاقات دخول (`Semaphore`). يأخذ السائق بطاقة مملوكة (`OwnedSemaphorePermit`) ويدخل بها إلى سيارته (`tokio::spawn`)، ولا تعود البطاقة إلى البوابة إلا حين تغادر السيارة الموقف تمامًا.

**كود قصير:**

```rust
// [خارجي: يتطلب حزمة tokio] حجز تصريح مملوك ونقله لداخل المهمة
use std::sync::Arc;
use tokio::sync::{AcquireError, Semaphore};

async fn dispatch_bounded(sem: Arc<Semaphore>, req_id: u64) -> Result<(), AcquireError> {
    let permit = sem.acquire_owned().await?;
    tokio::spawn(async move {
        let _permit = permit; // ينقل الملكية للداخل ويتحرّر عند نهاية المهمة أو إلغائها
        println!("processing request {req_id}");
        // processing request 42
    });
    Ok(())
}
```

ثابت السقف هنا يتوقف بالكامل على عمر `permit` داخل المهمة المُطلَقة:
- **`let _permit = permit;`** (داخل `async move`): ينقل ملكية `permit` إلى داخل المهمة ويُبقيه حيًّا حتى تنتهي أو تُلغى أو تذعر.
- **`let _ = permit;`**: **لا يُسقط `permit` فورًا**؛ النمط `_` لا ينقل ولا يربط متغيرًا محليًا، بل يُبقيه في النطاق الحالي حتى نهايته (وداخل `async move` لا يلتقطه من الخارج أصلًا).
- **`let _ = sem.acquire().await;`**: هنا القيمة **مؤقتة غير مسمّاة**، فتُسقط فورًا عند الفاصلة المنقوطة `;` قبل تنفيذ أي عمل!
- **`drop(permit);`**: الطريقة الصريحة لتحرير `permit` فورًا في تلك اللحظة بالذات.

---

## 3. سلامة الإلغاء (`Cancel Safety`) في `tokio::select!`

**المشكلة في جملة:** عند استخدام `tokio::select!` بين فرعين (مثل قراءة شبكة ومهلة زمنية)، يُسقَط الفرع الخاسر فورًا؛ فإذا كان يخزّن بايتات جزئية داخله ضاعت تلك البايتات للأبد.

**تشبيه حسي واضح:** تخيّل ساعي بريد يضع الرسائل في حقيبته الشخصية (`read_exact`) مقابل ساعي يضع كل رسالة تصل فورًا في صندوق المكتب (`BytesMut` خارج `select!`). إذا استُدعي الساعي الأول فجأةً في منتصف المهمة ضاعت الرسائل التي في حقيبته، بينما تبقى رسائل الصندوق محفوظة بالكامل.

**كود قصير (قراءة آمنة للإلغاء بـ `read_buf` و `BytesMut` خارج `select!`):**

```rust
// [خارجي: يتطلب حزم tokio و bytes] قراءة إطار آمنة للإلغاء
use bytes::{Bytes, BytesMut};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    len: usize,
) -> std::io::Result<Option<Bytes>> {
    let mut deadline = std::pin::pin!(tokio::time::sleep(Duration::from_secs(2)));
    while buf.len() < len {
        let bytes_read = tokio::select! {
            res = reader.read_buf(buf) => res?,
            _ = &mut deadline => 0,
        };
        if bytes_read == 0 {
            return Ok(None);
        }
    }
    Ok(Some(buf.split_to(len).freeze()))
}
```

سلامة الإلغاء هنا تتحقّق لأن الحالة المتراكمة تعيش **خارج** `tokio::select!`: يبقى `buf: &mut BytesMut` والمهلة `deadline` المثبّتة بـ `std::pin::pin!` خارج الحلقة فلا تُعاد المهلة من الصفر في كل دورة، وتُلحق `reader.read_buf(buf)` ما وصل مباشرةً داخل `buf` فلا يضيع بايت واحد إذا فاز فرع آخر.

وفور اكتمال `len` بايتًا يفصل `buf.split_to(len).freeze()` الإطار بصفر نسخ؛ وتذكّر أن `select!` يختار ترتيب استطلاع الفروع عشوائيًا افتراضيًا، بينما تفرض `biased;` الترتيب من الأعلى للأسفل (مع الانتباه لخطر تجويع الفروع السفلى).

---

## 4. عزل المهام الحاجبة (`spawn_blocking` و `rayon`)

**المشكلة في جملة:** استدعاء قراءة ملف متزامنة أو حساب ثقيل على المعالج داخل مهمة `Tokio` يجمّد خيط العامل ويعطّل مئات الاتصالات الشقيقة.

**تشبيه حسي واضح:** النادل المخصّص لتسليم الطلبات السريعة لا يجوز أن يدخل المخزن لرفع صناديق ثقيلة لعشر دقائق؛ بل يسلم المهمة لفريق الشحن (`spawn_blocking` لعمليات الملفات وواجهة الدوال الأجنبية `FFI`، أو `rayon` لحسابات المعالج الثقيلة) ببطاقة سقف محدودة (`Semaphore`) كي لا يمتلئ المخزن بمئات العمّال.

**كود قصير:**

```rust
// [خارجي: يتطلب حزمة tokio] تقييد spawn_blocking بـ OwnedSemaphorePermit
use std::sync::Arc;
use tokio::sync::Semaphore;

async fn run_bounded_blocking<F, R>(sem: Arc<Semaphore>, task: F) -> Result<R, &'static str>
where F: FnOnce() -> R + Send + 'static, R: Send + 'static {
    let permit = sem.acquire_owned().await.map_err(|_| "pool_closed")?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit; // يبقى محجوزًا طوال عمل خيط النظام حتى لو أُلغي المستدعي
        task()
    })
    .await
    .map_err(|_| "blocking_task_panicked")
}
```

حجز `permit` قبل `spawn_blocking` ونقله إلى داخل الدالة المغلقة عبر `let _permit = permit;` يفرض سقفًا صارمًا على عدد خيوط النظام النشطة (فلا ينفجر المجمّع نحو حده الافتراضي `512` خيطًا) ويمنع تحرير المقعد إذا أُلغي المستدعي بـ `timeout` بينما خيط النظام ما زال يعمل.

أمّا حسابات المعالج الكثيفة (مثل الضغط أو تجزئة كلمات المرور واشتقاق مفاتيحها) فتُعزل في مجمّع خيوط مخصّص للمعالج وتعود نتيجتها عبر `tokio::sync::oneshot`.

وفي التطبيق المرجعي `BoundedBlockingPool` و`DedicatedCpuPool::try_compute` ضمن [`blocking_isolation.rs`](../examples/level-04-tokio/src/blocking_isolation.rs) تُحجز السعة تحت قفل قصير بلا تخصيص ثم تُنشأ القناة **خارج القفل** كي تبقى حالات الرفض (`Overloaded`/`Closed`) بصفر تخصيصات.

---

## لماذا يعمل هكذا ومتى يتوقف؟

يلخّص الجدول التالي قنوات `tokio::sync` الأربع من حيث نمط الاتصال والسلوك لتمكينك من اختيار القناة الأنسب لكل حالة:

| القناة | السلوك | متى تختارها؟ |
| --- | --- | --- |
| **`mpsc`** | عدة مرسِلين، مستقبِل واحد، بسعة محدودة | طوابير عمّال وضغط عكسي داخلي |
| **`oneshot`** | رسالة واحدة فقط من مرسِل لمستقبِل | نمط طلب/رد أو استلام نتيجة من `rayon` |
| **`broadcast`** | نسخة لكل مستقبِل (يرى المتأخر `RecvError::Lagged`) | بث أحداث لعدة مشتركين |
| **`watch`** | يحفظ أحدث قيمة فقط ويدمج التحديثات | إعدادات حية أو إشارة إيقاف |

---

## قسم متقدم يمكن تخطيه: `Work-Stealing`، `LocalSet`، `SpanTrace`، وتفاصيل التشغيل

> يمكنك تخطي هذا القسم في القراءة الأولى والعودة إليه عند تشخيص الأداء أو بناء خدمات عالية الحمل.

- **معمارية `Work-Stealing` والميزانية التعاونية (`coop`):** يملك كل خيط عامل طابورًا محليًا، وعند فراغه يسرق نصف طابور عامل آخر. كما تُمنح كل جولة `poll` ميزانية `128` عملية على موارد `Tokio` لإرجاع `Poll::Pending` دوريًا، ويمكن التنازل طوعًا عبر `tokio::task::yield_now().await`.
- **`current_thread` و `LocalSet`:** يشغّل `flavor = "current_thread"` المنفّذ و`Reactor` على خيط واحد (مثالي للاختبارات وأدوات سطر الأوامر `CLI`)؛ وللمهام التي تحمل أنواعًا `!Send` استخدم `LocalSet` مع `spawn_local`.
- **لا تخلط أوقات التشغيل:** تشغيل مؤقّت أو مقبس من `Tokio` داخل `smol` يسبّب `panic!` (`no reactor running`) أو تعليقًا صامتًا لأن كل وقت تشغيل يربط مهامّه بـ `Reactor` خاص به.
- **عمر المؤقّتات في Rust 2024:** يُسقط `if` الحارس المؤقّت قبل جسم الكتلة، بينما يمدّد `if let` و `match` عمره عبر فرع المطابقة؛ احصر القفل دائمًا في `{ ... }` قبل `.await`.
- **التشخيص الحيّ و `SpanTrace`:** في `async` تُحفظ الإطارات على الكومة وتتنقّل بين الخيوط فلا يكفي `Backtrace` وحده؛ استخدم `#[tracing::instrument]` مع `ErrorLayer` لالتقاط `SpanTrace`، و `tokio-console` أو `Handle::dump()` لمراقبة المهام العالقة.
- **حدود `loom` مع `Tokio`:** يختبر `loom` بدائيات تزامن محدودة (مثل الأقفال والقنوات و `Acquire`/`Release`) لكنه لا يحاكي وقت تشغيل شبكة كاملًا، وينمذج `SeqCst` أضعف من مواصفة C++20/Rust.

---

## خطأ شائع

> **الخطأ:** استخدام `tokio::sync::Mutex` افتراضيًا في كل مكان، أو كتابة `let _ = sem.acquire().await;` ظنًا أنه يحجز التصريح طوال الدالة.
> **التصحيح:** استخدم `std::sync::Mutex` للأقسام الحرجة القصيرة التي تُحرَّر قبل `.await`، واحفظ تصريح `Semaphore` في متغير مسمّى (`let _permit = permit;`) لأن `let _ = expr;` يُسقط القيمة المؤقتة فورًا عند `;` بينما `let _ = permit;` لا يُسقط المتغير المحلي أصلًا!

## توقّع النتيجة

لماذا ينجح هذا الكود الذي يستخدم `std::sync::Mutex` داخل `async` مع شرط `Send`؟

```rust
use std::sync::{Arc, Mutex};
fn assert_send<F: std::future::Future + Send>(fut: F) {
    drop(fut);
}
let counter = Arc::new(Mutex::new(0u32));
let shared = Arc::clone(&counter);
assert_send(async move {
    {
        let mut guard = shared.lock().unwrap();
        *guard += 1;
    }
    std::future::ready(()).await;
});
println!("Send future verified");
```

<details>
<summary>تحقق من توقعك</summary>

**ينجح الكود** لأن `guard` (`MutexGuard` غير المحقق لـ `Send`) سقط عند إغلاق الكتلة `{ ... }` **قبل** نقطة `.await`، فلم يُخزَّن داخل آلة حالات المستقبل (`Future`).

</details>

## تحدي

في قناة `tokio::sync::broadcast` ذات السعة المحدودة، يتلقّى المشترك البطيء خطأ `Lagged(skipped)` عندما تفوته رسائل قديمة ثم يقفز لأقدم رسالة متاحة. ابنِ محاكيًا محليًا بـ `std` يضمّ `RingSubscriber` بسعة `2` وعدّاد `next_seq`، وأضف دالة `poll_event(&mut self, written_total: u64) -> Option<Result<u64, u64>>` تعيد `Some(Err(skipped))` عند التأخر مع تحديث المؤشر لأقدم رسالة متاحة، ثم تعيد `Some(Ok(seq))` في القراءة التالية.

<details>
<summary>الحل المقترح</summary>

```rust,lib
pub struct RingSubscriber {
    pub capacity: u64,
    pub next_seq: u64,
}

pub fn poll_event(
    subscriber: &mut RingSubscriber,
    written_total: u64,
) -> Option<Result<u64, u64>> {
    if subscriber.next_seq >= written_total {
        return None;
    }
    let oldest = written_total.saturating_sub(subscriber.capacity);
    if subscriber.next_seq < oldest {
        let skipped = oldest - subscriber.next_seq;
        subscriber.next_seq = oldest;
        return Some(Err(skipped));
    }
    let current = subscriber.next_seq;
    subscriber.next_seq += 1;
    Some(Ok(current))
}
```

يحافظ `poll_event` على ثابت الاتساق في المخزن الحلقي: إذا لم تصل أحداث جديدة بعد `subscriber.next_seq` يعيد `None` فورًا، وإن سُحقت رسائل قديمة قبل `oldest` يقفز `subscriber.next_seq` إلى `oldest` ويعيد `Some(Err(skipped))` لإبلاغ المشترك بعدد الرسائل الفائتة بدقة؛ وبذلك يلتقط الاستدعاء التالي أقدم حدث متاح في `current` ويعيد `Some(Ok(current))`.

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `push_and_len_send` و `CancelSafeFrameAccumulator` و `CancelSafeFrameFuture` في [`async_locks.rs`](../exercises/ex-04-atomics/src/async_locks.rs).
> ثم طبّق `select_frame_or_interrupt` و `BoundedBlockingExecutor` و `run_bounded_workers` في [`tokio_patterns.rs`](../exercises/ex-04-atomics/src/tokio_patterns.rs)، وأصلح [`05_mutex_guard_across_await.rs`](../exercises/ex-04-atomics/drills/05_mutex_guard_across_await.rs) و [`06_borrowed_permit_across_spawn.rs`](../exercises/ex-04-atomics/drills/06_borrowed_permit_across_spawn.rs).

---

- عند الإغلاق الآمن أوقف قبول الطلبات الجديدة (`rx.close()`) ثم صرّف جميع الطلبات المقبولة بالفعل قبل إنهاء المهمة.
- حرّر `std::sync::MutexGuard` قبل `.await`، وميّز بدقة بين `let _permit = permit;` (نقل وبقاء حتى نهاية المهمة) و `let _ = permit;` (لا يُسقط فورًا) و `let _ = sem.acquire().await;` (إسقاط فوري للمؤقت) و `drop(permit);` (إسقاط صريح فوري).
- حافظ على سلامة الإلغاء في `select!` بإبقاء `BytesMut` والمهلة المثبّتة خارج الحلقة، وقيّد `spawn_blocking` بـ `OwnedSemaphorePermit` واعزل حسابات المعالج في `rayon`.

**المصادر:** [Tokio Tutorial (`tokio.rs`)](https://tokio.rs/tokio/tutorial)، [Tokio `Builder::max_blocking_threads`](https://docs.rs/tokio/latest/tokio/runtime/struct.Builder.html#method.max_blocking_threads)، [Tokio `task::spawn_blocking`](https://docs.rs/tokio/latest/tokio/task/fn.spawn_blocking.html)، [Tokio `task::block_in_place`](https://docs.rs/tokio/latest/tokio/task/fn.block_in_place.html)، [The Asynchronous Programming in Rust Book](https://rust-lang.github.io/async-book/) | **السابق:** [4.4 داخليات `async`/`Future`، `Pin`، والمنفّذات](04-async-internals-pin-and-executors.md) | **التالي:** [4.5ب طوابير المهام الدائمة وعمّال الإغلاق الآمن (`Transactional Outbox` و`WAL`)](05b-durable-queues-and-graceful-workers.md) | **الدليل:** [دليل المستوى](./README.md)
