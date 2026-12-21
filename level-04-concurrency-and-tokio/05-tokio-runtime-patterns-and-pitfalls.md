# 4.5 أوقات التشغيل غير المتزامنة (`Tokio`، `smol`، `async-std`): المعمارية، القنوات، والمزالق

**Tokio** هو وقت التشغيل (Async Runtime) القياسي لخدمات الشبكة عالية الأداء في Rust؛ يجمع بين **مُجدوِل يسرق العمل (Work-Stealing)** و**مفاعل أحداث (`mio` فوق `epoll`/`kqueue`/`IOCP`)** مع `tokio::spawn` وأربع قنوات متخصصة و`tokio::select!` والإيقاف الآمن، وتجاوره خيارات مثل **`smol`** الخفيف، بينما يُعدّ **`async-std`** قديمًا ومتوقّفًا.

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

## لماذا يعمل هكذا ومتى يتوقف؟
- **لا تخلط أوقات التشغيل (Never Mix Runtimes):** تشغيل I/O أو مؤقّت من `Tokio` داخل منفّذ `smol` (أو العكس) يسبّب **Panic** فوريًا (`no reactor running`) أو **تعليقًا صامتًا (Hang)** لأن كل Runtime يربط مهامّه بمفاعله (`Reactor`) الخاص؛ اختر وقت تشغيل واحدًا للتطبيق.
- **مزالق Tokio الكلاسيكية الثلاثة:**
  1. **حجب المنفّذ (Blocking):** `std::thread::sleep` أو حساب ثقيل داخل `async fn` يجمّد خيط العامل؛ انقله إلى **`tokio::task::spawn_blocking`** (أو `rayon`).
  2. **إمساك `std::sync::Mutex` عبر `.await`:** قد يسبّب **Deadlock** فوريًا؛ حرّر القفل داخل كتلة `{ ... }` قبل `.await`، ولا تلجأ لـ `tokio::sync::Mutex` إلا عند الضرورة.
  3. **سلامة الإلغاء (Cancel Safety) في `select!`:** الفروع الخاسرة تُسقَط (`drop`) فورًا؛ `rx.recv()` آمن للإلغاء بينما القراءات الجزئية غير المكتملة قد تفقد بيانات.

## خطأ شائع
> **الخطأ:** استخدام `tokio::sync::Mutex` افتراضيًا في كل مكان ظنًا أنه أسرع دائمًا من `std::sync::Mutex`.
> **التصحيح:** `std::sync::Mutex` أسرع بكثير للأقسام الحرجة القصيرة التي لا تعبر `.await`؛ حرّر القفل قبل `.await`، واحصر `tokio::sync::Mutex` في الموارد غير المتزامنة المشتركة.

## توقّع النتيجة
لماذا ينجح هذا الكود الذي يستخدم `std::sync::Mutex` داخل `async` مع شرط `Send`؟
```rust
use std::sync::{Arc, Mutex};
fn assert_send<F: std::future::Future + Send>(_f: F) {}
fn main() {
    let counter = Arc::new(Mutex::new(0u32));
    let c = Arc::clone(&counter);
    assert_send(async move {
        { let mut guard = c.lock().unwrap(); *guard += 1; } // تحرير MutexGuard قبل .await!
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

**المصادر:** Tokio Tutorial (`tokio.rs`)، `docs.rs/smol`، The Asynchronous Programming in Rust Book | **التالي:** [4.6 الإجماع الموزَّع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)](06-distributed-consensus-and-dst.md)
