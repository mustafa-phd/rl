# 5.2 التزامن الآمن (`thread::spawn`, `mpsc`, `Arc<Mutex<T>>`, `Send`/`Sync`)

Rust تمنع **سباقات البيانات (Data Races)** وقت الترجمة عبر سمتين تلقائيتين: **`Send`** (آمن لنقل ملكيته لخيط آخر) و **`Sync`** (آمن لمشاركة مرجعه `&T` بين الخيوط)؛ وللمشاركة الآمنة بين الخيوط تستخدم قنوات `mpsc` أو `Arc<Mutex<T>>`.

## مثال عملي

```rust
use std::sync::{mpsc, Arc, Mutex};
use std::thread;

fn main() {
    // 1) تمرير الرسائل عبر قناة (Message Passing)
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        tx.send("رسالة من خيط فرعي").unwrap();
    });
    println!("استلمت: {}", rx.recv().unwrap());

    // 2) مشاركة حالة قابلة للتعديل عبر Arc<Mutex<T>>
    let counter = Arc::new(Mutex::new(0));
    let mut handles = vec![];

    for _ in 0..4 {
        let c = Arc::clone(&counter);
        handles.push(thread::spawn(move || {
            let mut num = c.lock().unwrap(); // يحجز القفل ويُحرّره تلقائيًا عند Drop
            *num += 1;
        }));
    }

    for h in handles {
        h.join().unwrap();                   // انتظار انتهاء كل خيط
    }
    println!("العدّاد النهائي: {}", *counter.lock().unwrap());
}
```

### خطأ قريب (Near-Miss)

```rust
use std::rc::Rc;
use std::thread;

// ❌ محاولة نقل Rc<T> إلى خيط آخر (Rc لا يطبّق Send!)
fn main() {
    let data = Rc::new(5);
    let handle = thread::spawn(move || {
        println!("{data}"); // ❌ خطأ: `Rc<i32>` cannot be sent between threads safely
    });
    handle.join().unwrap();
}
```

**لماذا يفشل؟** `Rc<T>` يعدّل عدّاد المراجع بعمليات غير ذرّية (Non-atomic) لأجل السرعة في الخيط الواحد؛ لو نُقل لخيطين معًا لتلف العدّاد. البديل الآمن للخيوط هو **`Arc<T>`** (Atomic Reference Counted).

## مقارنة أدوات التزامن الأساسية

| الأداة | الفكرة | متى تختارها؟ |
| --- | --- | --- |
| **`mpsc::channel()`** | تواصل بتمرير رسائل (مرسلون متعددون، مستلم واحد) | الافتراضي الأنظف لنقل المهام/النتائج بين الخيوط |
| **`Arc<Mutex<T>>`** | ملكية مشتركة ذرّية + قفل حصري للبيانات | عند الحاجة لقراءة وتعديل حالة مشتركة بين خيوط |
| **`AtomicUsize` / `AtomicBool`** | عمليات ذرّية على العتاد مباشرة بدون قفل | لعدّادات بسيطة أو أعلام إيقاف فائقة السرعة |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `Mutex<T>` في Rust يغلّف البيانات بداخله؟** في C++ القفل منفصل عن البيانات فيسهل نسيان قفله؛ في Rust **يستحيل الوصول إلى `T`** إلا باستدعاء `.lock()`، ويُفتح القفل تلقائيًا عند خروج الحارس (`MutexGuard`) من النطاق.
- **ما الذي لا تمنعه Rust؟** Rust تمنع **Data Races**، لكنها لا تمنع **Deadlock** (مثل خيطين ينتظر كل منهما قفل الآخر) — احرص دائمًا على أخذ الأقفال بترتيب موحّد وتقليص مدة الاحتفاظ بالقفل.

## خطأ شائع

> **الخطأ:** نسيان كلمة `move` في `thread::spawn(move || ...)` عند استخدام متغيرات خارجية.
> **التصحيح:** الخيط الجديد قد يعيش أطول من الدالة الحالية، لذا لا يقبل استعارة متغيرات محلية عادية؛ أضف `move` لنقل الملكية (أو نسخة `Arc::clone`) إليه.

## توقّع النتيجة

لماذا يجب استدعاء `h.join().unwrap()` قبل طباعة النتيجة النهائية؟

```rust
use std::thread;

fn main() {
    let handle = thread::spawn(|| 21 * 2);
    let answer = handle.join().unwrap();
    println!("الإجابة: {answer}");
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`الإجابة: 42`**.
بدون `.join()`، قد ينتهي `main` ويُغلق البرنامج كاملًا قبل أن يُكمل الخيط الفرعي عمله؛ كما أن `join()` تعيد القيمة المُرجَعة من الخيط.

</details>

## تحدي

أنشئ قناة `mpsc::channel()` وشغّل خيطين؛ الأول يرسل الأرقام `1` و `2`، والثاني يرسل `3` و `4` (استخدم `tx.clone()` للخيط الثاني ثم `drop(tx)` في `main` حتى تنتهي حلقة الاستقبال)، واجمع كل الأرقام المستلمة في `main` واطبع مجموعها (`10`).

<details>
<summary>الحل المقترح</summary>

```rust
use std::sync::mpsc;
use std::thread;

fn main() {
    let (tx, rx) = mpsc::channel();
    let tx2 = tx.clone();

    thread::spawn(move || {
        for n in [1, 2] { tx.send(n).unwrap(); }
    });
    thread::spawn(move || {
        for n in [3, 4] { tx2.send(n).unwrap(); }
    });

    let total: i32 = rx.iter().sum(); // ينتهي تلقائيًا عند إغلاق كل المرسلين
    println!("المجموع: {total}");
}
```

</details>

---

- المترجم يمنع سباقات البيانات بفضل سمتي `Send` و `Sync` — لذلك يرفض `Rc` بين الخيوط ويطلب `Arc`.
- `Mutex<T>` يحمي البيانات بداخله ويحرر القفل تلقائيًا عند خروج الحارس من النطاق.
- فضّل تمرير الرسائل عبر `mpsc` عندما يناسب التصميم، وتذكّر أن Rust تمنع Data Races لكنها لا تمنع Deadlocks.

**المصادر:** The Rust Programming Language (Ch. 16)، Rust Atomics and Locks | **التالي:** [5.3 البرمجة غير المتزامنة](03-async-and-futures.md)
