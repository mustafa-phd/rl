# 4.2 الذرّيات وترتيب الذاكرة (`Atomic*` & Memory Ordering)

العمليات الذرّية (`AtomicUsize`, `AtomicBool`) تنفّذ قراءة/تعديلًا غير قابل للتقسيم على المعالج دون أقفال نظام التشغيل، لكن **المعالج والمترجم يعيدان ترتيب التعليمات**؛ لذلك تحدد **`Ordering`** ما هي التعديلات الأخرى في الذاكرة التي تصبح مرئية عبر الخيوط (علاقة **Happens-Before**).

## مثال عملي

```rust
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;

static DATA: AtomicU64 = AtomicU64::new(0);
static READY: AtomicBool = AtomicBool::new(false);

fn main() {
    // الخيط المُنتِج: يكتب البيانات ثم ينشرها بـ Release
    let producer = thread::spawn(|| {
        DATA.store(0xCAFE_BABE, Ordering::Relaxed);
        // Release يضمن أن كل كتابة قبله (DATA) لا يمكن إعادة ترتيبها بعده
        READY.store(true, Ordering::Release);
    });

    // الخيط المستهلك: ينتظر العلم بـ Acquire
    let consumer = thread::spawn(|| {
        // Acquire يضمن أنه عند رؤية true، كل ما كُتب قبل Release يصبح مرئيًا هنا
        while !READY.load(Ordering::Acquire) {
            std::hint::spin_loop(); // تلميح للمعالج لتقليل استهلاك الطاقة أثناء الانتظار
        }
        let val = DATA.load(Ordering::Relaxed);
        assert_eq!(val, 0xCAFE_BABE); // مضمون رياضيًا بفضل Release -> Acquire!
        println!("تمت القراءة المتزامنة: {val:#X}");
    });

    producer.join().unwrap();
    consumer.join().unwrap();
}
```

### خطأ قريب (Near-Miss)

```rust
use std::sync::atomic::{AtomicBool, Ordering};

// ❌ تمرير Ordering::Release لعملية load (أو Acquire لعملية store) غير صالح منطقيًا
fn main() {
    let flag = AtomicBool::new(false);
    // في Rust الحديثة هذا يسبب panic فوريًا في load مع Release؛
    // وهنا خطأ ترجمة قريب: محاولة تعديل AtomicBool بنمط mut بدون عملية ذرّية عند المشاركة
    let shared: &AtomicBool = &flag;
    *shared = AtomicBool::new(true); // خطأ ترجمة E0594: لا يمكن الكتابة فوق مرجع مشترك &
}
```

**لماذا يفشل؟** الأنواع الذرّية توفر **تعديلًا داخليًا آمنًا للخيوط** عبر دوالها (`store`, `load`, `fetch_add`) التي تأخذ `&self` و `Ordering` صريحًا، لا عبر إسناد مباشر على `&`.

## مقارنة مستويات ترتيب الذاكرة (`Ordering`)

| المستوى | ماذا يضمن؟ | متى تستخدمه؟ |
| --- | --- | --- |
| **`Relaxed`** | ذرّية العملية فقط؛ لا ترتيب مع متغيرات أخرى | عدّادات إحصائية مستقلة (`metrics`, `req_count`) |
| **`Release`** (للكتابة) + **`Acquire`** (للقراءة) | علاقة **Happens-Before** بين خيط كاتب وخيط قارئ | **الافتراضي للأقفال والقنوات** ونشر البيانات (مثل مثالنا) |
| **`AcqRel`** | يجمع `Acquire` + `Release` في عملية Read-Modify-Write | `fetch_sub` في `Arc::drop` و `compare_exchange` |
| **`SeqCst`** | ترتيب كلي موحّد لكل الخيوط (الأقوى والأبطأ على ARM) | خوارزميات معقدة تتطلب ترتيبًا عالميًا بين عدة ذرّيات (مثل خوارزمية Dekker) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا نستخدم `Relaxed` بدل `Release/Acquire` في المثال؟** على معالجات **ARM64** و **RISC-V** (ضعيفة الترتيب)، قد يعيد المعالج ترتيب `READY.store(true)` قبل `DATA.store(...)`؛ فيقرأ المستهلك `READY == true` ثم يقرأ `DATA == 0`! قد يمر الاختبار على x86-64 ثم ينهار في خادم ARM بالإنتاج.
- **تكلفة False Sharing:** إذا وُضع عدّادان ذرّيان لخيطين مختلفين في نفس خط الكاش (64 بايت)، تتصارع النواتان على امتلاك الخط وتنهار السرعة. افصلهما بـ `#[repr(align(64))]`.

## خطأ شائع

> **الخطأ:** وضع `Ordering::SeqCst` في كل مكان كـ "تأمين شامل" أو وضع `Relaxed` في كل مكان ظنًا أنه "ذرّي إذًا آمن".
> **التصحيح:** `Relaxed` لا ينشئ تزامنًا بين متغيرين مختلفين؛ استخدم زوج **`Release` / `Acquire`** للتزامن بين كاتب وقارئ، واحفظ `Relaxed` للعدّادات المستقلة فقط.

## توقّع النتيجة

ما القيمة التي تُرجعها `fetch_add(1, Ordering::Relaxed)` عندما تكون القيمة الأولية للعدّاد `5`؟

```rust
use std::sync::atomic::{AtomicUsize, Ordering};

fn main() {
    let c = AtomicUsize::new(5);
    let prev = c.fetch_add(1, Ordering::Relaxed);
    println!("prev={prev}, now={}", c.load(Ordering::Relaxed));
}
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`prev=5, now=6`**.
كل دوال `fetch_*` في Rust تُرجع **القيمة القديمة (قبل التعديل)** — وهي ميزة حاسمة عند توزيع المعرّفات الفريدة أو عدّاد المراجع في `Arc`.

</details>

## تحدي

أنشئ عدّادًا `Arc<AtomicUsize>` مشتركًا بين 4 خيوط، يزيده كل خيط `1_000` مرة بـ `fetch_add(1, Ordering::Relaxed)`، ثم بعد `join` تحقّق بـ `assert_eq!` أن النتيجة النهائية تساوي `4_000`.

<details>
<summary>الحل المقترح</summary>

```rust
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

fn main() {
    let counter = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let c = Arc::clone(&counter);
        handles.push(thread::spawn(move || {
            for _ in 0..1_000 {
                c.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }
    for h in handles { h.join().unwrap(); }
    let total = counter.load(Ordering::Relaxed);
    assert_eq!(total, 4_000);
    println!("total={total}");
}
```

</details>

---

- الذرّيات تمنع تمزّق البيانات، لكن `Ordering` هو ما يضبط رؤية بقية الذاكرة عبر الخيوط.
- استخدم `Relaxed` للعدّادات المستقلة، وزوج `Release`/`Acquire` لنشر البيانات بأمان حتى على معالجات ARM64.
- افصل العدّادات الساخنة بـ `#[repr(align(64))]` لتفادي False Sharing، وتذكّر أن `fetch_*` تُرجع القيمة القديمة.

**المصادر:** Rust Atomics and Locks (Ch. 2–3)، The Rust Reference | **التالي:** [4.3 الأنماط الخالية من الأقفال](03-lock-free-patterns.md)
