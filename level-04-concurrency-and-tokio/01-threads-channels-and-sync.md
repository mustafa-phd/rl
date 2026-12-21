# 4.1 الخيوط، القنوات، وسمتا `Send`/`Sync`

تمنع Rust **سباقات البيانات (Data Races)** وقت الترجمة عبر سمتين تلقائيتين: **`Send`** (آمن لنقل ملكيته إلى خيط آخر) و **`Sync`** (آمن لمشاركة مرجعه `&T` بين الخيوط، أي `&T: Send`)، وتوفر `thread::scope` لاستعارة البيانات المحلية غير الساكنة (`non-'static`) دون `Arc`، وقنوات `mpsc` و `Arc<Mutex/RwLock>` للمشاركة الحية.

## مثال عملي

```rust
use std::sync::{mpsc, Arc, Mutex};
use std::thread;

fn main() {
    // 1) Scoped Threads: تستعير بيانات محلية (&data) بأمان لأن النطاق ينتظر انتهاء كل الخيوط تلقائيًا
    let data = vec![10, 20, 30, 40];
    thread::scope(|s| {
        s.spawn(|| println!("مجموع النصف الأول: {}", data[..2].iter().sum::<i32>()));
        s.spawn(|| println!("مجموع النصف الثاني: {}", data[2..].iter().sum::<i32>()));
    }); // مضمون أن الخيطين انتهيا هنا → لا حاجة لـ Arc أو 'static!

    // 2) قناة محدودة (sync_channel): تفرض ضغطًا عكسيًا (Backpressure) بسعة 2
    let (tx, rx) = mpsc::sync_channel::<&str>(2);
    let h = thread::spawn(move || {
        tx.send("job-1").unwrap();
        tx.send("job-2").unwrap();
    });
    for job in rx { println!("معالجة: {job}"); }
    h.join().unwrap();

    // 3) حالة مشتركة محمية بقفل: البيانات داخل Mutex لا يمكن لمسها إلا عبر .lock()
    let counter = Arc::new(Mutex::new(0u32));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let c = Arc::clone(&counter);
        handles.push(thread::spawn(move || {
            *c.lock().unwrap() += 1; // يُحرّر القفل تلقائيًا فور انتهاء السطر
        }));
    }
    for h in handles { h.join().unwrap(); }
    println!("العدّاد={}", *counter.lock().unwrap());
}
```

### تفكيك صياغة Rust من المبادئ الأولى (`thread::scope`، `move ||`، `::<&str>`، و `Arc<Mutex<T>>`)

- **`thread::scope(|s| { ... })` و `s.spawn(|| ...)`:** تقبل `thread::scope` دالة مغلقة تتسلم نطاقًا `s: &Scope<'scope, 'env>` يضمن انتظار كل الخيوط المولَّدة قبل الخروج؛ لذلك لا يشترط `s.spawn` قيد `'static` ويمكن للإغلاق استعارة `&data` مباشرةً دون `move` أو `Arc`.
- **`mpsc::sync_channel::<&str>(2)` (صياغة Turbofish `::<T>`):** تحدّد نوع الرسائل `&str` صراحةً في موقع الاستدعاء؛ ويعيد الزوج `(SyncSender<&str>, Receiver<&str>)` حيث يفكّ `let (tx, rx) = ...` الصفّ مباشرةً.
- **`thread::spawn(move || { ... })`:** الكلمة **`move`** تُجبر الإغلاق على أخذ **ملكية** المتغيرات الملتقطة (`tx` أو النسخة `c` من `Arc::clone(&counter)`) بدل استعارتها، لأن `thread::spawn` يشترط `F: Send + 'static` وقد يعيش الخيط الجديد أطول من الدالة الحالية.
- **`Arc::clone(&counter)` مقابل `counter.clone()`:** الصيغة المقرونة بالنوع `Arc::clone(&counter)` توضّح للقارئ أنها مجرد زيادة رخيصة لعدّاد المراجع الذرّي وليست نسخًا عميقًا للبيانات داخل `Mutex`.
- **`*c.lock().unwrap() += 1;`:** يُرجع `.lock().unwrap()` حارسًا مؤقتًا `MutexGuard<'_, u32>` يطبّق `DerefMut<Target = u32>`؛ يفكّ `*` الحارس لتعديل العدد، ثم يُسقَط الحارس المؤقت فور الفاصلة المنقوطة `;` فيتحرّر القفل تلقائيًا (RAII).

### خطأ قريب (Near-Miss)

```rust
use std::rc::Rc;
use std::thread;

// ❌ محاولة إرسال Rc<T> عبر خيط آخر (Rc لا يطبّق Send!)
fn main() {
    let shared = Rc::new(99);
    thread::spawn(move || {
        println!("{shared}"); // خطأ ترجمة E0277: `Rc<i32>` cannot be sent between threads safely
    }).join().unwrap();
}
```

**لماذا يفشل؟** `Rc<T>` يحدّث عدّاد المراجع بعمليات غير ذرّية لأجل سرعة الخيط الواحد؛ نقله لخيطين معًا يتلف العدّاد ويسبّب Use-After-Free. البديل هو **`Arc<T>`**.

## مقارنة أدوات التزامن النظمي

| الأداة | القاعدة | متى تختارها؟ |
| --- | --- | --- |
| **`thread::scope`** | تستعير مراجع محلية بدون `'static` أو `Arc` | تقسيم عمل متوازٍ داخل دالة والانتظار قبل الخروج |
| **`mpsc::sync_channel(n)`** | قناة محدودة السعة (Bounded) | تمرير رسائل آمن ضد انفجار الذاكرة (مفضّل على `channel()` غير المحدود) |
| **`Arc<Mutex<T>>`** | قفل حصري لقارئ أو كاتب واحد (`Mutex<T>: Sync` بشرط **`T: Send`** فقط) | حالة مشتركة قصيرة القفل (تعديل متكرر)، أو تغليف نوع `Send + !Sync` مثل `RefCell<T>` |
| **`Arc<RwLock<T>>`** | قراء متعددون معًا أو كاتب واحد حصري (`RwLock<T>: Sync` بشرط **`T: Send + Sync`**) | بيانات تُقرأ كثيرًا ونادرًا ما تتعدل (مثل جداول توجيه) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يشترط `RwLock<T>: Sync` قيدًا أقوى (`T: Send + Sync`) من `Mutex<T>: Sync` (`T: Send`)؟** لأن `Mutex<T>` يمنح وصولًا حصريًا لخيط واحد فقط في كل لحظة، بينما يسمح `RwLock<T>` لعدة خيوط قارئة بحمل `&T` في الوقت نفسه — وهذا يتطلب أن يكون `T: Sync` فوق `T: Send`.
- **ما معنى القيد `T: 'static` في `thread::spawn`؟** يعني أن النوع `T` **لا يحتوي على أي مراجع غير `'static`**؛ فيشمل القيم المملوكة مثل `String` و`Arc<T>` وكذلك المراجع الساكنة مثل `&'static str`، بخلاف المرجع المستعار قصير العمر `&'a T` الذي قد يُسقَط أصله قبل انتهاء الخيط (وهنا تحل `thread::scope` المشكلة بانتظار الخيوط). **تصحيح شائع:** `T: 'static` **لا يعني** أن القيمة متغير عام أو تعيش طوال عمر البرنامج — بل يعني أنها قادرة على البقاء حيّة بالقدر الذي يطلبه الخيط ويمكن إسقاطها (`drop`) في أي وقت.
- **ما الذي تمنعه Rust؟** تمنع **Data Races** (قراءة/كتابة متزامنة غير محمية تسبّب UB)، لكنها **لا تمنع Deadlocks** (خيطان يحجز كل منهما قفلًا وينتظر قفل الآخر).
- **تسمّم القفل (`Mutex Poisoning`) إشارة أمان لا خللًا غير ممنوع:** إذا وقع `panic!` داخل خيط ممسك بالقفل فقد تبقى ثوابت البيانات نصف محدّثة؛ لذا يوسم `Mutex` القفل عمدًا كـ «مسموم» فتُرجع استدعاءات `.lock()` اللاحقة `Err(PoisonError)` بدل كشف حالة فاسدة بصمت. إن استطعت التحقق من الثوابت أو إصلاحها عمدًا، استعد الحارس عبر `PoisonError::into_inner()` هكذا: `lock.lock().unwrap_or_else(|e| e.into_inner())`.
- **قاعدة منع Deadlock الذهبية:** خذ الأقفال دائمًا بترتيب موحّد عالميًا، ولا تمسك قفلًا أبدًا أثناء I/O أو نداء دالة غير معروفة.

## خطأ شائع

> **الخطأ:** استخدام `mpsc::channel()` غير المحدود بين مُنتِج سريع ومستهلك بطيء في خدمة إنتاجية.
> **التصحيح:** القناة غير المحدودة تبتلع الذاكرة حتى ينهار النظام (OOM)؛ استخدم دائمًا قناة محدودة (`sync_channel(cap)`) لتطبيق الضغط العكسي.

## توقّع النتيجة

هل يترجم الكود التالي؟ وماذا يحدث لو استبدلت `T: Send` بـ `T: Sync` للنوع `RefCell<i32>`؟

```rust
use std::cell::RefCell;

fn assert_send<T: Send>() {}

fn main() {
    assert_send::<RefCell<i32>>();
    println!("تم التحقق بنجاح");
}
```

<details>
<summary>تحقق من توقعك</summary>

**نعم، يترجم الكود ويطبع `تم التحقق بنجاح` لأن `RefCell<i32>` يطبّق `Send`، لكنه لا يطبّق `Sync` (استبدال القيد بـ `T: Sync` يفشل وقت الترجمة بـ `E0277`)!**
يمكنك **نقل ملكيته كاملة** إلى خيط واحد آخر (لا أحد غيره يراه)، لكن لا يمكنك مشاركة `&RefCell` بين خيطين لأن عدّاد الاستعارة الداخلي غير ذرّي.

</details>

## تحدي

استخدم `thread::scope` لتشغيل خيطين على نفس شريحة الأرقام `let nums = [3, 9, 1, 7, 4, 8];` دون نسخها ودون `Arc`: الخيط الأول يحسب أكبر قيمة في النصف الأول، والثاني يحسب أكبر قيمة في النصف الثاني، ثم تطبع `main` القيمة العظمى النهائية (`9`).

<details>
<summary>الحل المقترح</summary>

```rust
use std::thread;

fn main() {
    let nums = [3, 9, 1, 7, 4, 8];
    let (left, right) = nums.split_at(nums.len() / 2);
    let max_val = thread::scope(|s| {
        let h1 = s.spawn(|| *left.iter().max().unwrap());
        let h2 = s.spawn(|| *right.iter().max().unwrap());
        h1.join().unwrap().max(h2.join().unwrap())
    });
    println!("max={max_val}");
}
```

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `scoped_parallel_max` (`thread::scope`) و `bounded_try_send_and_drain` (`mpsc::sync_channel`) من اختبارات فاشلة بصفر تبعيات في [`ex-04-atomics/src/threads.rs`](../exercises/ex-04-atomics/src/threads.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics`.

---

- `Send` لنقل الملكية بين الخيوط و `Sync` لمشاركة `&T`؛ المترجم يستنتجهما تلقائيًا ويرفض `Rc`/`RefCell` عند الخطر.
- استخدم `thread::scope` لاستعارة المتغيرات المحلية غير الساكنة (`non-'static`) بأمان دون `Arc`، و `sync_channel(n)` لتفادي استنزاف الذاكرة.
- Rust تمنع Data Races لكنها لا تمنع Deadlocks — وحّد ترتيب الأقفال وقلّص مدة الإمساك بها.

**المصادر:** [Rust Atomics and Locks (Ch. 1)](https://mara.nl/atomics/foreword.html)، [The Rust Programming Language (Ch. 16)](https://doc.rust-lang.org/book/) | **السابق:** [3.6 النشر على `Crates.io` والإصدارات الدلالية (`SemVer`)](../level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md) | **التالي:** [4.2 الذرّيات وترتيب الذاكرة](02-atomics-and-memory-ordering.md)
