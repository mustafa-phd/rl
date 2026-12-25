# 4.1 الخيوط، القنوات، وسمتا `Send`/`Sync`

تمنع Rust **سباقات البيانات (Data Races)** وقت الترجمة عبر سمتين تلقائيتين: **`Send`** (آمن لنقل ملكيته إلى خيط آخر) و **`Sync`** (آمن لمشاركة مرجعه `&T` بين الخيوط، أي `&T: Send`)، وتوفر `thread::scope` لاستعارة البيانات المحلية غير الساكنة (`non-'static`) دون `Arc`، وقنوات `mpsc` و `Arc<Mutex/RwLock>` للمشاركة الحية.

**خريطة الدرس:** نبدأ ببناء النموذج الذهني لسمتي `Send`/`Sync` والخيوط المقيدة (`thread::scope`) والقنوات والأقفال تدريجيًا، ثم نجمعها في المثال العملي، ونقارن أدوات التزامن النظمي (`Mutex`، `RwLock`، `Condvar`، `mpsc`) ونختم بحدود التزامن والأخطاء الشائعة والتحدي.

## لبنات التزامن النظمي من المبادئ الأولى (`thread::scope`، القنوات، و `Arc<Mutex<T>>`)

لأن الخيط المنفصل (`thread::spawn`) قد يعيش أطول من الدالة التي أنشأته، يفرض المترجم قيد `F: Send + 'static` فيمنع استعارة المتغيرات المحلية. أما **`thread::scope`** فيضمن انتظار جميع الخيوط الفرعية قبل الخروج من النطاق؛ لذا يسمح باستعارة مراجع محلية `&data` مباشرةً دون `Arc` أو `move`:

```rust
use std::thread;

let nums = [10, 20, 30, 40];
thread::scope(|s| {
    s.spawn(|| assert_eq!(nums[..2].iter().sum::<i32>(), 30));
    s.spawn(|| assert_eq!(nums[2..].iter().sum::<i32>(), 70));
}); // يُضمن انتهاء الخيطين هنا قبل إسقاط `nums`
```

إلى جانب الخيوط المقيدة، تعتمد أنماط التزامن الحية بين الخيوط المستقلة على أربع لبنات صياغية:

- **`mpsc::sync_channel::<&str>(2)` (صياغة Turbofish `::<T>`):** تحدّد نوع الرسائل `&str` صراحةً وتعيد `(SyncSender<&str>, Receiver<&str>)` حيث يفكّ `let (tx, rx) = ...` الصفّ مباشرةً.
  - **قناة الالتقاء `mpsc::sync_channel(0)` (`Rendezvous Channel`):** سعتها `0`، فتحجب `send()` حتى ينتظر مستقبِل في `recv()` لتسليم الرسالة مباشرةً، وتعيد `try_send()` دائمًا `Err(TrySendError::Full)` ما لم يوجد مستقبِل منتظر لحظة الاستدعاء (كما في `ex-04-atomics/src/threads.rs`).
- **`thread::spawn(move || { ... })`:** الكلمة **`move`** تُجبر الإغلاق على أخذ **ملكية** المتغيرات الملتقطة (`tx` أو النسخة `c` من `Arc::clone(&counter)`) بدل استعارتها، لأن `thread::spawn` يشترط `F: Send + 'static` وقد يعيش الخيط الجديد أطول من الدالة الحالية.
- **`Arc::clone(&counter)` مقابل `counter.clone()`:** الصيغة المقرونة بالنوع `Arc::clone(&counter)` توضّح للقارئ أنها مجرد زيادة رخيصة لعدّاد المراجع الذرّي وليست نسخًا عميقًا للبيانات داخل `Mutex`.
- **`*c.lock().unwrap() += 1;`:** يُرجع `.lock().unwrap()` حارسًا مؤقتًا `MutexGuard<'_, u32>` يطبّق `DerefMut<Target = u32>`؛ يفكّ `*` الحارس لتعديل العدد، ثم يُسقَط الحارس المؤقت فور الفاصلة المنقوطة `;` فيتحرّر القفل تلقائيًا (RAII).

## مثال عملي متدرّج

نبني الأنماط الثلاثة خطوةً بخطوة حتى يرسخ كل نمط في الذهن قبل الانتقال للتالي.

### 1) قناة محدودة (`sync_channel`) للضغط العكسي بين خيطين

تفرض القناة المحدودة بسعة `2` ضغطًا عكسيًا طبيعيًا: إذا امتلأت ينتظر المرسِل حتى يستهلك المستقبِل، وعندما يُسقَط `tx` تنتهي حلقة `for job in rx` تلقائيًا دون رسائل إغلاق يدوية:

```rust
use std::sync::mpsc;
use std::thread;

let (tx, rx) = mpsc::sync_channel::<&str>(2);
let handle = thread::spawn(move || {
    tx.send("job-1").unwrap();
    tx.send("job-2").unwrap();
});
for job in rx {
    println!("معالجة: {job}");
    // معالجة: job-1
    // معالجة: job-2
}
handle.join().unwrap();
```

### 2) حالة مشتركة محمية بقفل (`Arc<Mutex<u32>>`)

يشارك `Arc` ملكية القفل بين 4 خيوط، ولا يسمح `Mutex` بلمس العدد الداخلي إلا عبر حارس `.lock().unwrap()` الذي يتحرّر تلقائيًا بـ RAII فور نهاية السطر:

```rust
use std::sync::{Arc, Mutex};
use std::thread;

let counter = Arc::new(Mutex::new(0u32));
let mut handles = Vec::new();
for _ in 0..4 {
    let c = Arc::clone(&counter);
    handles.push(thread::spawn(move || {
        *c.lock().unwrap() += 1;
    }));
}
for h in handles {
    h.join().unwrap();
}
assert_eq!(*counter.lock().unwrap(), 4);
println!("العدّاد={}", *counter.lock().unwrap());
// العدّاد=4
```

### خطأ قريب (Near-Miss)

ليست كل المؤشرات الذكية قابلة للنقل عبر الخيوط؛ فالمؤشر `Rc<T>` يحدّث عدّاد مراجعه بعمليات غير ذرّية لسرعة الخيط الواحد، ولذلك لا يطبّق سمة `Send`. انظر كيف يوقف المترجم محاولة إرساله إلى خيط جديد عبر `thread::spawn`:

```rust
use std::rc::Rc;
use std::thread;

// ❌ محاولة إرسال Rc<T> عبر خيط آخر (Rc لا يطبّق Send!)
let shared = Rc::new(99);
thread::spawn(move || {
    println!("{shared}"); // خطأ ترجمة E0277: `Rc<i32>` cannot be sent between threads safely
}).join().unwrap();
```

**لماذا يفشل؟** `Rc<T>` يحدّث عدّاد المراجع بعمليات غير ذرّية لأجل سرعة الخيط الواحد؛ نقله لخيطين معًا يتلف العدّاد ويسبّب Use-After-Free. البديل هو **`Arc<T>`**.

## مقارنة أدوات التزامن النظمي

الفرق الحاسم بين `thread::spawn` و `thread::scope` هو عمر الخيوط المنشأة: فالخيط المستقل قد يعيش أطول من الدالة الأم فيفرض قيد `'static` والملكية المشتركة عبر `Arc`، بينما يضمن `thread::scope` إنهاء جميع الخيوط قبل الخروج من النطاق فيتيح استعارة البيانات المحلية بأمان. يختصر الرسم والجدول التاليان هذه الفروق ومتى تختار كل أداة تزامن:

```text
thread::spawn(move || ...)  ──► قد يعيش أطول من الدالة ──► يشترط F: Send + 'static (يحتاج Arc/ملكية)

thread::scope(|s| {
    s.spawn(|| &data[..2]); ──┐
    s.spawn(|| &data[2..]); ──┼──► ينتظر النطاق كل الخيوط تلقائيًا قبل الخروج
});  ◄────────────────────────┘    (لا حاجة لـ 'static أو Arc؛ استعارة &data آمنة)
```

| الأداة | القاعدة | متى تختارها؟ |
| --- | --- | --- |
| **`thread::scope`** | تستعير مراجع محلية بدون `'static` أو `Arc` | تقسيم عمل متوازٍ داخل دالة والانتظار قبل الخروج |
| **`mpsc::sync_channel(n)`** | قناة محدودة السعة (Bounded)؛ و`n = 0` قناة التقاء (`Rendezvous`) بلا مخزن مؤقت | تمرير رسائل آمن ضد انفجار الذاكرة (مفضّل على `channel()` غير المحدود)؛ ولأنماط **MPMC** (عدة مستهلكين) استخدم **`crossbeam-channel`** لأن `std::sync::mpsc::Receiver` لا يطبّق `Sync` (`!Sync`) |
| **`Arc<Mutex<T>>`** | قفل حصري لقارئ أو كاتب واحد (`Mutex<T>: Sync` بشرط **`T: Send`** فقط) | حالة مشتركة قصيرة القفل (تعديل متكرر)، أو تغليف نوع `Send + !Sync` مثل `RefCell<T>` |
| **`Arc<RwLock<T>>`** | قراء متعددون معًا أو كاتب واحد حصري (`RwLock<T>: Sync` بشرط **`T: Send + Sync`**) | بيانات تُقرأ كثيرًا ونادرًا ما تتعدل (مثل جداول توجيه) |
| **`Condvar` (مع `Mutex<T>`)** | متغير شرطي يُنيم الخيط مع تحرير القفل ذرّيًا حتى يتغير شرط ما ويوقظه `notify_one`/`notify_all` | انتظار حدث أو حالة مشتركة دون دوران نشط (Busy-Waiting) مثل طوابير المنتِج/المستهلك |

## تسمّم الأقفال (`Mutex Poisoning`) وقياس الذعر متعدد الخيوط (`panic::set_hook`)

بعد أن رأينا احتواء الذعر المتزامن في [الدرس 3.2](../level-03-tooling-errors-testing-macros/02-error-engineering.md)، يظهر سؤال حاسم عند العمل بعدة خيوط: **ماذا يحدث إذا انهار خيط بـ `panic!` وهو ممسك بقفل `Mutex`، وكيف نسجّل قياسات الانهيار المشتركة دون الوقوع في `Deadlock`؟**

### 1) تسميم `Mutex` تلقائيًا عند الذعر والاسترداد المنضبط

عندما يذعر خيط أثناء حيازة `MutexGuard`، يقوم `Drop` للحارس بوسم القفل كـ **مسموم (`Poisoned`)** قبل تحريره؛ لأن البيانات المشتركة قد تكون نصف محدّثة. عندها تعيد كل استدعاءة `.lock()` لاحقة `Err(PoisonError)` كإنذار صريح يمنعك من قراءة حالة فاسدة بصمت — ولا تستعيد الحارس عبر `into_inner()` إلا بعد التحقق من الثوابت أو إعادة تهيئتها:

```rust
use std::panic;
use std::sync::{Arc, Mutex};

let shared = Arc::new(Mutex::new(vec![10u32, 20]));
let worker = Arc::clone(&shared);

let caught = panic::catch_unwind(move || {
    let mut guard = worker.lock().expect("القفل سليم قبل الذعر");
    guard.push(30);
    panic!("فشل أثناء تحديث السجل المشترك");
});

assert!(caught.is_err() && shared.is_poisoned());
let recovered = shared.lock().unwrap_or_else(|poison| poison.into_inner());
assert_eq!(*recovered, vec![10, 20, 30]);
println!("poisoned={} | recovered_len={}", shared.is_poisoned(), recovered.len());
// poisoned=true | recovered_len=3
```

### 2) قياس الانهيارات المشترك عبر `take_hook` و `set_hook` باستخدام `try_lock()`

خطّاف الذعر (`panic::set_hook`) حالة عالمية تُستدعى من أي خيط ينهار؛ لذا يحتاج السجل المشترك إلى `Arc<Mutex<Vec<String>>>`. القاعدة الذهبية داخل الـ hook هي استخدام **`try_lock()`** بدل `.lock()` الحاجب: فلو كان الخيط المنهار يحوز القفل نفسه أصلًا، سيؤدي `.lock()` إلى **توقف دائم (`Deadlock`)** يمنع خروج العملية، بينما يتخطى `try_lock()` الكتابة بأمان مع إمكانية سلسلة الخطّاف السابق `prev_hook(info)` في الإنتاج:

```rust
use std::panic;
use std::sync::{Arc, Mutex};

let prev_hook = panic::take_hook();
let telemetry = Arc::new(Mutex::new(Vec::<String>::new()));
let sink = Arc::clone(&telemetry);

panic::set_hook(Box::new(move |info| {
    let loc = info
        .location()
        .map(|l| format!("{}:{}", l.file(), l.line()))
        .unwrap_or_else(|| "<unknown>".into());
    let msg = info.payload().downcast_ref::<&str>().copied().unwrap_or("<non-str>");
    if let Ok(mut guard) = sink.try_lock() {
        guard.push(format!("{loc} | {msg}"));
    }
    let _ = &prev_hook; // في الإنتاج نستدعي prev_hook(info) للحفاظ على السلوك الافتراضي
}));

assert!(panic::catch_unwind(|| panic!("فشل فحص التوقيع")).is_err());
let records = telemetry.lock().expect("القفل سليم");
assert!(records.len() == 1 && records[0].contains("فشل فحص التوقيع"));
println!("mt_hook={}", records[0]);
// mt_hook=<file>:<line> | فشل فحص التوقيع
```

## لماذا يعمل هكذا ومتى يتوقف؟

### قيود `Send`/`Sync` و `'static` ونطاقات الخيوط

- **لماذا يشترط `RwLock<T>: Sync` قيدًا أقوى (`T: Send + Sync`) من `Mutex<T>: Sync` (`T: Send`)؟** لأن `Mutex<T>` يمنح وصولًا حصريًا لخيط واحد فقط في كل لحظة، بينما يسمح `RwLock<T>` لعدة خيوط قارئة بحمل `&T` في الوقت نفسه — وهذا يتطلب أن يكون `T: Sync` فوق `T: Send`.
- **ما معنى القيد `T: 'static` في `thread::spawn`؟** يعني أن `T` **لا يحتوي على مراجع غير `'static`** (فيشمل القيم المملوكة مثل `String` و `Arc<T>` والمراجع `&'static str`)، بخلاف `&'a T` الذي قد يُسقَط أصله قبل انتهاء الخيط (وتحله `thread::scope`). **تصحيح شائع:** `T: 'static` لا يعني متغيرًا عامًا يعيش طوال البرنامج، بل قيمة يمكن الاحتفاظ بها وإسقاطها (`drop`) في أي وقت.
- **انتشار `panic!` تلقائيًا في `thread::scope`:** إذا انهار خيط فرعي مُولَّد عبر `s.spawn(...)` بـ `panic!` **ولم يستدعِ المستدعي `.join()` صراحةً** على مقبضه (`ScopedJoinHandle`)، ينتظر `thread::scope` انتهاء بقية الخيوط ثم **يُعيد نشر الـ `panic!` تلقائيًا (`resume_unwind`) عند مغادرة النطاق** — بخلاف `thread::spawn` حيث يُبتلَع `panic!` الخيط غير المنضم بصمت.

### العدالة، تسمّم الأقفال، القنوات، ومنع `Deadlocks`

- **مجاعة الكاتب (`Writer Starvation`) في `RwLock` على Linux/POSIX:** تعتمد سياسة `std::sync::RwLock` على نظام التشغيل؛ في بيئات POSIX المعتمدة على `pthread_rwlock_t` (كإعداد `glibc` الافتراضي `PTHREAD_RWLOCK_PREFER_READER_NP` المُفضِّل للقرّاء) قد يُحجب الكاتب إلى الأبد. استبدلت Rust على Linux الحديث ذلك بـ `futex` يفضّل الكتّاب، لكن الفخ يبقى على أهداف `pthread`؛ لعدالة متسقة عبر المنصات استخدم **`parking_lot::RwLock`**.
- **ما الذي تمنعه Rust؟** تمنع **Data Races** (قراءة/كتابة متزامنة غير محمية تسبّب UB)، لكنها **لا تمنع Deadlocks** (خيطان يحجز كل منهما قفلًا وينتظر قفل الآخر).
- **تسمّم القفل (`Mutex Poisoning`) إشارة أمان — ومقايضة `parking_lot::Mutex`:**
  - **سلوك `std::sync::Mutex`:** إذا وقع `panic!` داخل خيط ممسك بالقفل فقد تبقى ثوابت البيانات نصف محدّثة؛ لذا يوسم القفل عمدًا كـ «مسموم» فتُرجع `.lock()` اللاحقة `Err(PoisonError)` بدل كشف حالة فاسدة بصمت (ويمكنك استعادة الحارس بعد التحقق من الثوابت عبر `lock.lock().unwrap_or_else(|e| e.into_inner())`).
  - **مقايضة `parking_lot::Mutex`:** يلغي التسمّم تمامًا (أصغر حجمًا وأسرع عند انخفاض التنافس ولا يحتاج `.unwrap()`)، **لكن بثمن أمني وهندسي واضح:** تفقد الإشارة التلقائية لاحتمال فساد الثوابت بعد `panic!`، لذا يجب أن تضمن بنفسك أمان الثوابت ضد التفاف المكدس (`Panic Safety`) عند التعديل.
- **متى تتجاوز `std::sync::mpsc` إلى `crossbeam-channel`؟** في المكتبة القياسية يطبّق `Sender`/`SyncSender` النسخ (`Clone`) لتعدد المُنتجين، لكن **`Receiver<T>` هو `!Sync` ولا يطبّق `Clone`** (مستهلك واحد فقط؛ ومشاركته تتطلب تغليفه بقفل `Mutex`). لبناء طوابير عمل متعددة المستهلكين (**MPMC**) مع دعم `select!` وعمليات محدودة عالية الأداء، استخدم **`crossbeam-channel`**.
- **قاعدة `Condvar::wait` / `wait_while` (الاستيقاظ الزائف والضائع):** افحص الشرط دائمًا داخل حلقة `while` (أو استخدم `wait_while(guard, |state| !ready)`) لأن أنظمة التشغيل قد توقظ الخيط عرضيًا (**Spurious Wakeup**) دون تحقق الشرط؛ ولمنع **الاستيقاظ الضائع (`Lost Wakeup`)** عدِّل الشرط دائمًا تحت قفل `Mutex` نفسه قبل استدعاء `notify_one()`/`notify_all()`.
- **قاعدة منع Deadlock الذهبية:** خذ الأقفال دائمًا بترتيب موحّد عالميًا، ولا تمسك قفلًا أبدًا أثناء I/O أو نداء دالة غير معروفة.

## خطأ شائع

> **الخطأ:** استخدام `mpsc::channel()` غير المحدود بين مُنتِج سريع ومستهلك بطيء في خدمة إنتاجية.
> **التصحيح:** القناة غير المحدودة تبتلع الذاكرة حتى ينهار النظام (OOM)؛ استخدم دائمًا قناة محدودة (`sync_channel(cap)`) لتطبيق الضغط العكسي.

## توقّع النتيجة

هل يترجم الكود التالي؟ وماذا يحدث لو استبدلت `T: Send` بـ `T: Sync` للنوع `RefCell<i32>`؟

```rust
use std::cell::RefCell;

fn assert_send<T: Send>() {}

assert_send::<RefCell<i32>>();
println!("تم التحقق بنجاح");
```

<details>
<summary>تحقق من توقعك</summary>

**نعم، يترجم الكود ويطبع `تم التحقق بنجاح` لأن `RefCell<i32>` يطبّق `Send`، لكنه لا يطبّق `Sync` (استبدال القيد بـ `T: Sync` يفشل وقت الترجمة بـ `E0277`)!**
يمكنك **نقل ملكيته كاملة** إلى خيط واحد آخر (لا أحد غيره يراه)، لكن لا يمكنك مشاركة `&RefCell` بين خيطين لأن عدّاد الاستعارة الداخلي غير ذرّي.

</details>

## تحدي

استخدم `thread::scope` لتشغيل خيطين على شريحة السجلات التالية دون نسخها ودون `Arc`:

- الخيط الأول يعدّ الأسطر التي تبدأ بـ `"ERROR"` في النصف الأول من الشريحة.
- الخيط الثاني يعدّ الأسطر التي تبدأ بـ `"ERROR"` في النصف الثاني.
- تجمع `main` العددين وتتحقق من أن المجموع يساوي `3`.

<details>
<summary>الحل المقترح</summary>

```rust
use std::thread;

let logs = [
    "INFO boot",
    "ERROR disk full",
    "WARN retry",
    "ERROR timeout",
    "INFO ok",
    "ERROR auth failed",
];
let (left, right) = logs.split_at(logs.len() / 2);
let total_errors = thread::scope(|s| {
    let h1 = s.spawn(|| left.iter().filter(|line| line.starts_with("ERROR")).count());
    let h2 = s.spawn(|| right.iter().filter(|line| line.starts_with("ERROR")).count());
    h1.join().unwrap() + h2.join().unwrap()
});
assert_eq!(total_errors, 3);
println!("errors={total_errors}");
// errors=3
```

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `scoped_parallel_max` و `bounded_try_send_and_drain` في [`ex-04-atomics/src/threads.rs`](../exercises/ex-04-atomics/src/threads.rs)، وأصلح تدريبات تشخيص المترجم (`01`–`03`) في [`ex-04-atomics/drills/`](../exercises/ex-04-atomics/drills/) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics`.

---

- `Send` لنقل الملكية بين الخيوط و `Sync` لمشاركة `&T`؛ المترجم يستنتجهما تلقائيًا ويرفض `Rc`/`RefCell` عند الخطر.
- استخدم `thread::scope` لاستعارة المتغيرات المحلية غير الساكنة (`non-'static`) بأمان دون `Arc`، و `sync_channel(n)` لتفادي استنزاف الذاكرة.
- Rust تمنع Data Races لكنها لا تمنع Deadlocks — وحّد ترتيب الأقفال وقلّص مدة الإمساك بها.

**المصادر:** [Rust Atomics and Locks (Ch. 1)](https://mara.nl/atomics/foreword.html)، [The Rust Programming Language (Ch. 16)](https://doc.rust-lang.org/book/) | **السابق:** [3.6 النشر على `Crates.io` والإصدارات الدلالية (`SemVer`)](../level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md) | **التالي:** [4.2 الذرّيات وترتيب الذاكرة](02-atomics-and-memory-ordering.md) | **الدليل:** [دليل المستوى](./README.md)
