# 4.1 الخيوط، القنوات، وسمتا `Send`/`Sync`

**تشغيل عدة مهام في وقت واحد يضاعف سرعة البرنامج، لكنه يفتح باب أخطر أخطاء الذاكرة: تعديل البيانات نفسها من خيطين معًا دون تنسيق.** تعالج Rust هذا الخطر وقت الترجمة قبل تشغيل سطر واحد عبر سمتين تلقائيتين هما `Send` و `Sync`، مع ثلاث أدوات عملية: الخيوط النطاقية، والقنوات المحدودة، والأقفال المحمية.

**خريطة الدرس:** نتدرّج عبر أربع ركائز عملية لبناء تزامن آمن وقت الترجمة: الخيوط النطاقية `thread::scope` لاستعارة المكدّس بلا نسخ، والقنوات المحدودة `sync_channel` لفرض الضغط العكسي، والحالة المشتركة المحمية عبر `Arc<Mutex<T>>`، ثم سمتا `Send` و`Sync`. وبعد إتقان الأساس ننتقل إلى قسم متقدم اختياري لتسمّم الأقفال (`Lock Poisoning`) وتفاصيل الإنتاج.

---

## 1. الخيوط النطاقية (`thread::scope`): استعارة البيانات المحلية بأمان

عند إنشاء خيط عادي عبر `thread::spawn` قد يعيش الخيط أطول من الدالة التي أنشأته، لذلك يمنعه المترجم من استعارة المتغيرات المحلية على المكدّس.

تخيّل مديرًا يوزّع أوراقًا من مكتبه على موظفَين، ثم يرفض مغادرة الغرفة وإغلاق المكتب حتى يعيد الموظفان الأوراق كاملةً. ما دام المكتب باقيًا حتى انتهائهما، فاستعارة الأوراق آمنة تمامًا ولا حاجة لنسخها. هكذا تعمل `thread::scope` في Rust:

```rust
use std::thread;

let nums = [10, 20, 30, 40];
thread::scope(|scope| {
    scope.spawn(|| assert_eq!(nums[..2].iter().sum::<i32>(), 30));
    scope.spawn(|| assert_eq!(nums[2..].iter().sum::<i32>(), 70));
});
```

تنجح استعارة `nums` مباشرةً من المكدّس دون `Arc` أو نسخ لأن `thread::scope` يفرض ثابتًا زمنيًا صارمًا: لن تغادر الدالة القوس الختامي `});` ولن تُسقط `nums` إلا بعد انضمام الخيطين الفرعيين وانتهائهما بالكامل.

---

## 2. القنوات المحدودة (`sync_channel`): تمرير الرسائل مع ضغط عكسي

إذا أرسل خيط منتِج ملايين المهام أسرع مما يستطيع المستهلك معالجته، تمتلئ الذاكرة فجأة وينهار البرنامج.

تخيّل نافذة تسليم في مطبخ لا تتسع إلا لطبقين فقط. إذا امتلأت النافذة ينتظر الطاهي لحظة حتى يأخذ النادل طبقًا، وبذلك لا تتكدس الأطباق أبدًا فوق الطاولة. هذا الانتظار المنظّم يسمّى **الضغط العكسي (`Backpressure`)**، وتطبّقه القناة المحدودة `sync_channel` كما يلي:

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

الجمع بين `mpsc::sync_channel::<&str>(2)` ونقل `tx` عبر `move` يضمن ثابتين متكاملين: سعة المخزن لا تتجاوز رسالتين فيُفرض الضغط العكسي تلقائيًا على المرسِل، وعند انتهاء الخيط يسقط `tx` فيُغلق الطرف المرسِل وتنتهي حلقة `for job in rx` تلقائيًا دون انتظار أبدي، قبل أن يؤكّد `handle.join().unwrap()` إغلاق الخيط بنظافة.

أما إذا ضبطت سعة القناة المحدودة على `0` عبر `mpsc::sync_channel(0)`، فإنها تعمل بوصفها **قناة التقاء (`Rendezvous`)** بلا مخزن مؤقت؛ حيث ينتظر المرسِل حتى يلتقي بالمستقبِل في اللحظة نفسها لتسليم الرسالة مباشرةً.

---

## مثال عملي: الحالة المشتركة المحمية (`Arc<Mutex<T>>`)

أحيانًا تحتاج عدة خيوط مستقلة إلى تعديل عدّاد أو سجل واحد مشترك في الذاكرة دون أن يفسد أحدها عمل الآخر.

تخيّل دفتر حسابات واحدًا محفوظًا داخل صندوق زجاجي له مفتاح واحد فقط (`Mutex`)، مع بطاقات دخول مشتركة (`Arc`) تمنح عدة موظفين حق الوصول إلى الصندوق. كل موظف يأخذ المفتاح، يسجّل رقمه، ثم يعيد المفتاح فور مغادرته الصندوق. إليك كيف يظهر ذلك في الشيفرة:

```rust
use std::sync::{Arc, Mutex};
use std::thread;

let counter = Arc::new(Mutex::new(0u32));
let mut handles = Vec::new();
for _ in 0..4 {
    let shared_counter = Arc::clone(&counter);
    handles.push(thread::spawn(move || *shared_counter.lock().unwrap() += 1));
}
for handle in handles {
    handle.join().unwrap();
}
assert_eq!(*counter.lock().unwrap(), 4);
println!("العدّاد={}", *counter.lock().unwrap());
// العدّاد=4
```

تُقسّم المسؤولية هنا إلى طبقتين لا تغني إحداهما عن الأخرى: يشارك `Arc::clone(&counter)` ملكية المؤشر ذرّيًا بين الخيوط دون نسخ القيمة، بينما يفرض `Mutex` وصولًا حصريًا عند استدعاء `shared_counter.lock().unwrap()` ويُحرّر القفل تلقائيًا عند سقوط الحارس المؤقت في نهاية العبارة `;`، فتنتهي الخيوط الأربعة بمجموع دقيق يساوي `4`.

---

## 3. سمتا `Send` و `Sync`: حارس المترجم ضد سباقات البيانات

كيف يعرف المترجم أي نوع يجوز نقله أو مشاركته بين الخيوط وأي نوع سيسبّب تلفًا صامتًا في الذاكرة؟

فكّر في `Send` كـ «طرد بريدي آمن الشحن إلى مدينة أخرى»، وفي `Sync` كـ «لوحة إعلانات آمنة القراءة من عدة أشخاص في وقت واحد». بعض الأشياء تصلح للشحن لخيط واحد، لكنها لا تصلح للقراءة الجماعية المتزامنة.

**القاعدة الدقيقة:**
- **`T: Send`:** يجوز نقل ملكية قيمة من النوع `T` إلى خيط آخر.
- **`T: Sync`:** يجوز مشاركة المرجع `&T` بين عدة خيوط معًا (بمعنى أن `&T` نفسه يحقق `Send`).

### خطأ قريب (Near-Miss): إرسال `Rc<T>` إلى خيط آخر

المؤشر `Rc<T>` يحدّث عدّاد مراجعه بعمليات عادية غير ذرّية ليكون أسرع في الخيط الواحد، ولذلك لا يطبّق `Send`:

```rust
// ❌ محاولة إرسال Rc<T> عبر خيط آخر (Rc لا يطبّق Send!)
use std::rc::Rc;
use std::thread;

let shared = Rc::new(99);
thread::spawn(move || {
    println!("{shared}"); // خطأ ترجمة E0277: `Rc<i32>` cannot be sent between threads safely
}).join().unwrap();
```

يرفض المترجم هذا الكود فورًا بالخطأ `E0277` لأن `thread::spawn` يشترط `Send` على كل قيمة تُنقل إلى الخيط الجديد، بينما يحدّث `Rc<i32>` عدّاد مراجعه بعمليات غير ذرّية قد تتلف الذاكرة عند تعديلها من خيطين معًا؛ استبدال `Rc` بـ `Arc` يوفّر عدّاد مراجع ذرّيًا يحقق `Send`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

يلخّص الجدول التالي أبرز أدوات التزامن في المكتبة القياسية ومتى تكون كل أداة الخيار الأنسب مقارنةً بغيرها:

| الأداة | الفكرة الجوهرية | متى تختارها؟ |
| --- | --- | --- |
| **`thread::scope`** | استعارة مراجع محلية دون `Arc` أو `'static` | تقسيم عمل متوازٍ داخل دالة والانتظار قبل الخروج |
| **`mpsc::sync_channel(n)`** | قناة محدودة السعة بضغط عكسي | تمرير رسائل بين منتجين ومستهلك واحد دون انفجار الذاكرة |
| **`Arc<Mutex<T>>`** | قفل حصري (`Mutex<T>: Sync` بشرط `T: Send`) | حالة مشتركة تُعدَّل باستمرار لقسم حرج قصير |
| **`Arc<RwLock<T>>`** | قراء متعددون أو كاتب واحد (`T: Send + Sync`) | بيانات تُقرأ كثيرًا ونادرًا ما تتغيّر |
| **`Condvar`** | ينيم الخيط مع تحرير القفل حتى يتحقق شرط | انتظار حدث مشترك دون دوران نشط يحرق المعالج |

> **تنبيه مهم:** Rust تمنع **سباقات البيانات (`Data Races`)** وقت الترجمة، لكنها **لا تمنع الجمود (`Deadlock`)** إذا أمسك خيطان بقفلين بترتيب معكوس. القاعدة الذهبية: احجز الأقفال دائمًا بترتيب موحّد، وحرّر القفل قبل أي عملية إدخال/إخراج.

---

## قسم متقدم يمكن تخطيه: تعطّب الأقفال (`Lock Poisoning`)، خطّاف الذعر، وتفاصيل الإنتاج

> يمكنك تخطي هذا القسم في القراءة الأولى والانتقال مباشرةً إلى «خطأ شائع» و«توقّع النتيجة»، ثم العودة إليه عند بناء خدمات إنتاجية متعددة الخيوط.

### أ) تعطّب `Mutex` عند الذعر (`Mutex Poisoning`)

لنفترض أن خيطًا يمسك قفل `Mutex` لتحديث حقلين مرتبطين (مثل إدراج سجل وتحديث فهرس مقابل)، ثم ينهار بـ `panic!` في منتصف العملية. النتيجة تُسمّى **ثابتًا ممزّقًا (`Torn Invariant`)**: حالة صالحة من ناحية الذاكرة في Rust، لكنها مكسورة منطقيًا لأن التحديث لم يكتمل.

لذلك يوسم `MutexGuard` القفل عند سقوطه أثناء الذعر بأنه «مُعطَّب» (`Poisoned`)، فتُرجع كل `.lock()` لاحقة خطأ تسمّم كإنذار صريح يمنع قراءة حالة نصف محدّثة. في شيفرة الإنتاج نعتمد **الفشل المغلق (`Fail-Closed`)** عبر تحويل الخطأ إلى `StoreError::StatePoisoned` بدل الاستمرار بقراءة بيانات غير متسقة:

```rust
use std::panic;
use std::sync::{Arc, Mutex};

#[derive(Debug, PartialEq, Eq)]
enum StoreError {
    StatePoisoned,
}

fn read_len(shared: &Mutex<Vec<u32>>) -> Result<usize, StoreError> {
    let guard = shared.lock().map_err(|_| StoreError::StatePoisoned)?;
    Ok(guard.len())
}

let shared = Arc::new(Mutex::new(vec![10u32, 20]));
let worker = Arc::clone(&shared);
let caught = panic::catch_unwind(move || {
    let mut guard = worker.lock().expect("القفل سليم");
    guard.push(30);
    panic!("فشل أثناء تحديث السجل");
});
assert!(caught.is_err() && shared.is_poisoned());
let outcome = read_len(&shared);
assert_eq!(outcome, Err(StoreError::StatePoisoned));
println!("poisoned={} | err={}", shared.is_poisoned(), outcome.is_err());
// poisoned=true | err=true
```

عندما ينهار الخيط داخل `panic::catch_unwind` أثناء حيازته `guard`، يوسم سقوط الحارس القفل تلقائيًا بأنه مُعطَّب (`is_poisoned() == true`). وعند أي محاولة قراءة لاحقة ترفض `read_len` الوصول فورًا عبر `Err(StoreError::StatePoisoned)` بدل تمرير بيانات قد تكون في حالة وسطية مكسورة؛ ولا يُستدعى `PoisonError::into_inner()` في الإنتاج أبدًا إلا في مسارات إصلاح مخصّصة تعيد بناء الثابت بالكامل وتتحقق منه صراحةً.

### ب) تسجيل الانهيارات بـ `panic::set_hook` دون جمود (`try_lock`)

خطّاف الذعر عالمي يُستدعى من أي خيط ينهار. إذا حاول الخطّاف استدعاء `.lock()` على قفل يحوزه الخيط المنهار نفسه سيحدث **جمود فوري**؛ لذلك نستخدم `try_lock()` داخل الخطّاف:

```rust
use std::panic;
use std::sync::{Arc, Mutex};

let prev_hook = panic::take_hook();
let telemetry = Arc::new(Mutex::new(Vec::<String>::new()));
let sink = Arc::clone(&telemetry);
panic::set_hook(Box::new(move |info| {
    let msg = info.payload().downcast_ref::<&str>().copied().unwrap_or("<non-str>");
    if let Ok(mut guard) = sink.try_lock() {
        guard.push(msg.to_string());
    }
    let _ = &prev_hook; // في الإنتاج نستدعي prev_hook(info)
}));
assert!(panic::catch_unwind(|| panic!("فشل فحص التوقيع")).is_err());
assert_eq!(telemetry.lock().unwrap()[0], "فشل فحص التوقيع");
```

حفظ الخطّاف السابق عبر `panic::take_hook()` ثم الاعتماد على `sink.try_lock()` غير الحاجب داخل خطّاف الذعر يمنع الجمود الذاتي: إذا كان الخيط المنهار نفسه يمسك القفل لحظة الذعر، يتخطّى الخطّاف التسجيل فورًا بدل الانتظار الأبدي على قفل لن يُحرَّر أبدًا.

### ج) نقاط إنتاجية دقيقة

- **معنى `T: 'static` في `thread::spawn`:** يعني أن النوع لا يحتوي مراجع مؤقتة، فيشمل القيم المملوكة مثل `String` و `Arc<T>`؛ لا يعني أن القيمة تعيش إلى الأبد.
- **انتشار الذعر في `thread::scope`:** إذا انهار خيط فرعي ولم تستدعِ `.join()` على مقبضه، يعيد النطاق نشر الذعر تلقائيًا عند الخروج، بخلاف `thread::spawn` الذي يبتلعه بصمت.
- **`RwLock` ومجاعة الكاتب:** على بعض أنظمة يونكس المتوافقة مع معيار واجهات التشغيل القياسي (**`POSIX`**) قد يؤخّر `std::sync::RwLock` الكتّاب لصالح القرّاء؛ لعدالة متسقة عبر المنصات وأقفال أخف بلا تسمّم استخدم `parking_lot` (مع ضمان سلامة الثوابت عند الذعر بنفسك).
- **`Condvar` واليقظة الزائفة:** افحص الشرط دائمًا داخل حلقة `while` أو `wait_while` وعدّل الشرط تحت قفل `Mutex` نفسه قبل `notify_one()`/`notify_all()`.
- **تعدد المستهلكين:** لأن `mpsc::Receiver` لا يطبّق `Sync` ولا `Clone`، استخدم `crossbeam-channel` عندما تحتاج عدة مستهلكين متوازين.

---

## خطأ شائع

> **الخطأ:** استخدام `mpsc::channel()` غير المحدود بين مُنتِج سريع ومستهلك بطيء في خدمة إنتاجية.
> **التصحيح:** القناة غير المحدودة تبتلع الذاكرة حتى ينهار النظام؛ استخدم دائمًا قناة محدودة `sync_channel(cap)` لفرض الضغط العكسي.

## توقّع النتيجة

هل يترجم الكود التالي؟ وماذا يحدث لو استبدلت `T: Send` بـ `T: Sync` للنوع `RefCell<i32>`؟

```rust
use std::cell::RefCell;

fn assert_send<T: Send>() {
    let _ = std::mem::size_of::<T>();
}

assert_send::<RefCell<i32>>();
println!("تم التحقق بنجاح");
```

<details>
<summary>تحقق من توقعك</summary>

**نعم، يترجم الكود ويطبع `تم التحقق بنجاح` لأن `RefCell<i32>` يطبّق `Send`، لكنه لا يطبّق `Sync` (استبدال القيد بـ `T: Sync` يفشل وقت الترجمة بـ `E0277`)!**
يمكنك نقل ملكيته كاملة إلى خيط واحد آخر، لكن لا يمكنك مشاركة `&RefCell` بين خيطين لأن عدّاد الاستعارة الداخلي غير ذرّي.

</details>

## تحدي

استخدم `thread::scope` لتشغيل خيطين على شريحة السجلات التالية دون نسخها ودون `Arc`:

```rust
let logs = [
    "INFO boot", "ERROR disk full", "WARN retry",
    "ERROR timeout", "INFO ok", "ERROR auth failed",
];
assert_eq!(logs.len(), 6);
```

- الخيط الأول يعدّ الأسطر التي تبدأ بـ `"ERROR"` في النصف الأول من الشريحة.
- الخيط الثاني يعدّ الأسطر التي تبدأ بـ `"ERROR"` في النصف الثاني.
- تجمع الدالة العددين وتتحقق من أن المجموع يساوي `3`.

<details>
<summary>الحل المقترح</summary>

```rust
use std::thread;

let logs = [
    "INFO boot", "ERROR disk full", "WARN retry",
    "ERROR timeout", "INFO ok", "ERROR auth failed",
];
let (left, right) = logs.split_at(logs.len() / 2);
let total_errors = thread::scope(|scope| {
    let left_worker = scope.spawn(|| {
        left.iter().filter(|line| line.starts_with("ERROR")).count()
    });
    let right_worker = scope.spawn(|| {
        right.iter().filter(|line| line.starts_with("ERROR")).count()
    });
    left_worker.join().unwrap() + right_worker.join().unwrap()
});
assert_eq!(total_errors, 3);
println!("errors={total_errors}");
// errors=3
```

قسمة المصفوفة عبر `logs.split_at` إلى شريحتين مستقلتين تتيح لـ `thread::scope` استعارتهما مباشرةً دون `Arc` أو نسخ، لأن النطاق يضمن اكتمال `left_worker` و`right_worker` قبل خروج `logs` من المكدّس، ثم يُجمع الناتجان للوصول إلى `3`.

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `scoped_parallel_max` و `bounded_try_send_and_drain` في [`ex-04-atomics/src/threads.rs`](../exercises/ex-04-atomics/src/threads.rs)، وأصلح تدريبات تشخيص المترجم (`01`–`03`) في [`ex-04-atomics/drills/`](../exercises/ex-04-atomics/drills/) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics`.

---

- `Send` لنقل الملكية بين الخيوط و `Sync` لمشاركة `&T`؛ يرفض المترجم `Rc` و `RefCell` فور وجود خطر سباق بيانات.
- استخدم `thread::scope` لاستعارة المتغيرات المحلية بأمان دون `Arc`، و `sync_channel(n)` لفرض الضغط العكسي ومنع استنزاف الذاكرة.
- تمنع Rust سباقات البيانات لا الجمود؛ وحّد ترتيب الأقفال وقلّص مدة الإمساك بها.

**المصادر:** [Rust Atomics and Locks (Ch. 1)](https://mara.nl/atomics/foreword.html)، [The Rust Programming Language (Ch. 16)](https://doc.rust-lang.org/book/) | **السابق:** [3.6 النشر على `Crates.io` والإصدارات الدلالية (`SemVer`)](../level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md) | **التالي:** [4.2 الذرّيات وترتيب الذاكرة](02-atomics-and-memory-ordering.md) | **الدليل:** [دليل المستوى](./README.md)
