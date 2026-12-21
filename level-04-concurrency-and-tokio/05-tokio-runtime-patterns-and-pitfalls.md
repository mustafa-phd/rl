# 4.5 وقت تشغيل **Tokio**: المعمارية، القنوات، الإيقاف الآمن، والمزالق

**Tokio** هو وقت التشغيل (Async Runtime) القياسي لخدمات الشبكة عالية الأداء في Rust؛ يجمع بين **مُجدوِل مهام يسرق العمل (Work-Stealing Scheduler)** و**مفاعل أحداث شبكة (`mio` فوق `epoll`/`kqueue`/`IOCP`)**، ويوفّر أدوات الإنتاج الأساسية: `tokio::spawn`، أربع قنوات متخصصة، `tokio::select!`، الإيقاف الآمن، والضغط العكسي.

## مثال عملي: نمط خدمة Tokio الإنتاجية (Spawn + Channels + `select!` + Graceful Shutdown + Backpressure)

```rust
// [خارجي: يتطلب حزم tokio و tokio-util]
// #[tokio::main(flavor = "multi_thread", worker_threads = 4)]
// async fn main() -> Result<(), Box<dyn std::error::Error>> {
//     let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(128); // قناة محدودة للضغط العكسي
//     let cancel = tokio_util::sync::CancellationToken::new();
//     let worker_cancel = cancel.clone();
//
//     // إطلاق مهمة خلفية (تتطلب Send + 'static لأنها قد تنتقل بين خيوط Work-Stealing)
//     let handle = tokio::spawn(async move {
//         loop {
//             tokio::select! {
//                 _ = worker_cancel.cancelled() => break, // إيقاف آمن فوري
//                 Some(msg) = rx.recv() => { println!("معالجة: {msg}"); }
//                 else => break,
//             }
//         }
//     });
//
//     tx.send("طلب-1".into()).await?;
//     tokio::signal::ctrl_c().await?; // انتظار إشارة إيقاف النظام (SIGINT)
//     cancel.cancel();                // إعلام كل المهام بالتوقف النظيف
//     handle.await?;                  // انتظار تفريغ المهام قبل الخروج
//     Ok(())
// }
```

### محاكاة محلية (بـ `std` فقط) لمبدأ تعدد الإرسال (`select!`) والضغط العكسي بدون حجب

```rust
use std::sync::mpsc;

// توضيح فكرة القناة المحدودة (Bounded Channel) مع إشارة إيقاف نظيف (Graceful Shutdown)
fn main() {
    let (tx, rx) = mpsc::sync_channel::<&str>(2); // سعة 2 تفرض Backpressure
    tx.try_send("req-1").unwrap();
    tx.try_send("req-2").unwrap();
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

// دالة تحاكي شرط tokio::spawn: أي مهمة تُطلَق على Multi-Thread Runtime يجب أن تحقق Send + 'static
fn spawn_like<F: std::future::Future<Output = ()> + Send + 'static>(_f: F) {}

fn main() {
    let shared = Rc::new(10); // Rc غير آمن للنقل بين خيوط العمل (!Send)
    spawn_like(async move {
        // ❌ خطأ ترجمة: future cannot be sent between threads safely (future created by async block is not Send)
        println!("{}", shared);
    });
}
```

**لماذا يفشل؟** في **Work-Stealing Multi-Thread Runtime** قد تبدأ المهمة على خيط وتُسرق لتُستكمل على خيط آخر بعد `.await`؛ لذا يشترط `tokio::spawn` أن تكون كل القيم المحتجزة عبر `.await` محقّقة لـ **`Send + 'static`**. استبدل `Rc` بـ `Arc`.

## مقارنة معمارية Runtime وقنوات Tokio الأربع

| العنصر | السلوك الدقيق | متى تستخدمه؟ |
| --- | --- | --- |
| **`multi_thread` (Work-Stealing)** | عدة خيوط عمّال؛ الخيط الفارغ يسرق مهامًا من طابور خيط مشغول | خوادم الإنتاج متعددة الأنوية (الافتراضي في `#[tokio::main]`) |
| **`current_thread`** | خيط واحد فقط يدير كل المهام بدون Work-Stealing | اختبارات سريعة، أدوات CLI خفيفة، أو مهام `!Send` (`LocalSet`) |
| **`mpsc`** (Multi-Producer, Single-Consumer) | عدة مرسلين ومستقبِل واحد (بقناة محدودة السعة) | طابور أعمال (Actor / Worker Queue) مع **Backpressure** |
| **`oneshot`** | رسالة واحدة فقط من منتِج لمستهلِك واحد | إرجاع نتيجة طلب واحد (Request/Response) أو إشارة إلغاء مفردة |
| **`broadcast`** | كل مستقبِل يستلم نسخة من كل رسالة (مع كشف التأخر `Lagged`) | بث الأحداث (Event Bus / Chat / Pub-Sub) |
| **`watch`** | يحتفظ بـ **آخر قيمة فقط** دون طابور تاريخي | بث إعدادات حية (Live Config) أو إشارة **Graceful Shutdown** |

## لماذا يعمل هكذا ومتى يتوقف؟

- **مزالق Tokio الكلاسيكية الثلاثة (Classic Async Pitfalls):**
  1. **حجب خيط المنفّذ (Blocking the Executor):** استدعاء `std::thread::sleep` أو قراءة ملف ثقيل أو تشفير مكثف داخل `async fn` يجمّد كامل خيط العامل ويمنع مئات المهام الأخرى من التقدّم. **الحل:** انقل العمل الحاجب/الحسابي إلى **`tokio::task::spawn_blocking`** (أو `rayon` للحسابات الثقيلة).
  2. **الإمساك بـ `std::sync::Mutex` عبر `.await`:** يعيق خيط العامل وقد يسبّب **Deadlock** فوريًا إذا عادت مهمة أخرى على نفس الخيط لطلب القفل. **الحل:** اقرأ/عدّل داخل نطاق قصير `{ let mut g = lock.lock().unwrap(); ... }` قبل `.await`، ولا تستخدم `tokio::sync::Mutex` إلا إذا اضطررت لإبقاء القفل مفتوحًا عبر `.await`.
  3. **سلامة الإلغاء (Cancel Safety) في `tokio::select!`:** عندما يفوز فرع في `select!`، يُسقِط Tokio بقية الفروع (`drop`) فورًا. الدوال مثل `rx.recv()` آمنة للإلغاء (لا تُفقد رسالة)، بينما قراءة نصفية لـ `BufReader` أو حالة مجمّعة يدويًا قد تضيع إذا لم تُصمَّم لتكون **Cancel-Safe**!

## خطأ شائع

> **الخطأ:** استخدام `tokio::sync::Mutex` افتراضيًا في كل مكان ظنًا أنه أسرع أو أفضل دائمًا من `std::sync::Mutex`.
> **التصحيح:** `std::sync::Mutex` أسرع بكثير إذا كان القسم الحرج قصيرًا ولا يعبر أي `.await`! القاعدة الرسمية في توثيق Tokio: استخدم `std::sync::Mutex` للموارد السريعة (مثل `HashMap` في الذاكرة) وحرّر القفل قبل `.await`، واحصر `tokio::sync::Mutex` في الموارد غير المتزامنة (مثل مقبس شبكة مشترك).

## توقّع النتيجة

لماذا ينجح هذا الكود الذي يستخدم `std::sync::Mutex` داخل `async` مع شرط `Send`؟

```rust
use std::sync::{Arc, Mutex};

fn assert_send<F: std::future::Future + Send>(_f: F) {}

fn main() {
    let counter = Arc::new(Mutex::new(0u32));
    let c = Arc::clone(&counter);
    assert_send(async move {
        {
            let mut guard = c.lock().unwrap();
            *guard += 1;
        } // تحرير MutexGuard هنا قبل أي .await!
        std::future::ready(()).await;
    });
    println!("Send future verified");
}
```

<details>
<summary>تحقق من توقعك</summary>

**ينجح الكود** لأن `guard` (`MutexGuard` غير المحقق لـ `Send`) سقط عند إغلاق الكتلة `{ ... }` **قبل** نقطة `.await`، فلم يضطر المترجم لتخزينه داخل آلة الحالات الخاصة بالـ `Future`.

</details>

## تحدي

اكتب دالة `async fn fetch_with_lock(data: Arc<Mutex<Vec<u32>>>) -> usize` تقرأ طول المتجه وتضيف إليه `99` **دون** الإمساك بـ `MutexGuard` عبر `.await`، وتحقّق بـ `assert_send` أنها تحقق `Send` وقت الترجمة.

<details>
<summary>الحل المقترح</summary>

```rust
use std::sync::{Arc, Mutex};

async fn fetch_with_lock(data: Arc<Mutex<Vec<u32>>>) -> usize {
    let len = {
        let mut guard = data.lock().unwrap();
        guard.push(99);
        guard.len()
    }; // سقوط القفل قبل .await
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

---

- اختر `multi_thread` (Work-Stealing) لخوادم الإنتاج و `current_thread` للاختبارات والمهام الخفيفة، وتذكّر شرط `Send + 'static` في `tokio::spawn`.
- اختر القناة بدقة: `mpsc` للطوابير ذات الضغط العكسي، `oneshot` لرد واحد، `broadcast` للأحداث، و `watch` لآخر حالة وإشارات الإيقاف.
- تجنّب مزالق Tokio الثلاثة: لا تحجب المنفّذ (استخدم `spawn_blocking`)، حرّر `std::sync::Mutex` قبل `.await`، وتحقّق من **Cancel Safety** داخل `tokio::select!`.

**المصادر:** Tokio Tutorial (`tokio.rs`)، Tokio Select & Graceful Shutdown Guides، The Asynchronous Programming in Rust Book | **التالي:** [4.6 الإجماع الموزَّع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)](06-distributed-consensus-and-dst.md)
