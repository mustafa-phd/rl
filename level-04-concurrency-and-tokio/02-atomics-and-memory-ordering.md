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

### تفكيك صياغة Rust من المبادئ الأولى (`static Atomic*`، `&self` والتعديل الداخلي، و `Ordering`)

- **`static DATA: AtomicU64 = AtomicU64::new(0);`:** المتغيرات `static` تعيش طوال عمر البرنامج (`'static`) ولها عنوان ذاكري ثابت، ويمكن للخيوط قراءتها مباشرةً دون `Arc` بشرط أن يكون نوعها `Sync` ومُنشأها `const fn` (`AtomicU64::new` هو `const fn` و `AtomicU64: Sync`).
- **تعديل ذرّي عبر مرجع مشترك `&self` (`store(&self, ...)` / `fetch_add(&self, ...)`):** لاحظ أن `DATA` و `READY` ليسا `mut`؛ تسمح الذرّيات بالتعديل عبر `&self` لأنها مبنية على `UnsafeCell` بـ **تعديل داخلي ذرّي (`Interior Mutability`)** آمن ضد سباقات البيانات.
- **`Ordering::Release` و `Ordering::Acquire` (معامل الترتيب الصريح):** `Ordering` تعداد (`enum`) إلزامي في كل عملية ذرّية يخبر المترجم والمعالج بالحواجز المطلوبة (`barriers`)؛ وهو ما يسمح لـ `rustc` برفض تراكيب مستحيلة مثل `load(Ordering::Release)` وقت الترجمة.
- **`std::hint::spin_loop()` و `{val:#X}`:** الأول يصدر تعليمة عتادية (`PAUSE` على x86 / `YIELD` على ARM) تخفّض استهلاك الطاقة وتقلّل اختناق خط الأنابيب أثناء الانتظار الدوّار، والثاني محدّد تنسيق يطبع العدد بالنظام الست عشري مع البادئة `0x`.

### خطأ قريب (Near-Miss)

```rust
use std::sync::atomic::{AtomicBool, Ordering};

// ❌ تمرير Ordering::Release لعملية load غير صالح منطقيًا (عملية قراءة لا تنشر كتابة!)
fn main() {
    let flag = AtomicBool::new(true);
    // خطأ ترجمة (deny(invalid_atomic_ordering)): لا يمكن لـ load استخدام Release أو AcqRel
    let _ = flag.load(Ordering::Release);
}
```

**لماذا يفشل؟** عملية `load` قراءة بحتة لا يمكنها «نشر» كتابات سابقة (`Release`)؛ لذلك تقبل فقط `Relaxed` أو `Acquire` أو `SeqCst` (بينما تقبل `store` فقط `Relaxed` أو `Release` أو `SeqCst`). يلتقط المترجم الترتيب الخاطئ الثابت وقت الترجمة عبر `#[deny(invalid_atomic_ordering)]`، ويُطلق `panic!` وقت التشغيل إذا مُرّر ترتيب غير صالح ديناميكيًا.

## مقارنة مستويات ترتيب الذاكرة (`Ordering`)

| المستوى | ماذا يضمن؟ | متى تستخدمه؟ |
| --- | --- | --- |
| **`Relaxed`** | ذرّية العملية فقط؛ لا ترتيب مع متغيرات أخرى | عدّادات إحصائية مستقلة (`metrics`, `req_count`) |
| **`Release`** (للكتابة) + **`Acquire`** (للقراءة) | علاقة **Happens-Before** بين خيط كاتب وخيط قارئ | **الافتراضي للأقفال والقنوات** ونشر البيانات (مثل مثالنا) |
| **`AcqRel`** | يجمع `Acquire` + `Release` في عملية Read-Modify-Write | عمليات RMW أحادية الترتيب (`swap`، `fetch_*`)، و**ترتيب النجاح فقط (`success`)** في `compare_exchange` / `compare_exchange_weak` (غير صالح لترتيب الفشل) |
| **`SeqCst`** | ترتيب كلي واحد عبر **جميع عمليات `SeqCst`** في كل الخيوط (الأقوى والأبطأ على ARM) | خوارزميات معقدة تتطلب ترتيبًا عالميًا بين عدة ذرّيات (مثل خوارزمية Dekker) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا نستخدم `Relaxed` بدل `Release/Acquire` في المثال؟** على معالجات **ARM64** و **RISC-V** (ضعيفة الترتيب)، قد يعيد المعالج أو المترجم ترتيب `READY.store(true)` قبل `DATA.store(...)`؛ فيقرأ المستهلك `READY == true` ثم يقرأ `DATA == 0`! قد يمر الاختبار على x86-64 ثم ينهار في خادم ARM بالإنتاج.
- **كيف يزامن `std::sync::Arc::drop` فعليًا؟** لا يستخدم `Arc::drop` الترتيب `Ordering::AcqRel` في `fetch_sub`؛ بل ينفّذ `fetch_sub(1, Ordering::Release)` على كل إسقاط، ولا يستدعي `std::sync::atomic::fence(Ordering::Acquire)` إلا عندما تكون القيمة السابقة `1` (قبل تدمير القيمة الداخلية مباشرة) — مما يتجنّب حاجز `Acquire` غير ضروري في كل إسقاط غير نهائي. **لماذا يكفي حاجز واحد؟** لأن كل عملية RMW ذرّية (`fetch_sub`) على العدّاد نفسه تمدّد **سلسلة الإطلاق (Release Sequence)**؛ فيزامن حاجز `Acquire` الأخير مع جميع عمليات `Release` السابقة عبر كل الخيوط ويؤسس علاقة Happens-Before كاملة قبل استدعاء `Drop::drop`.
- **تكلفة False Sharing:** بروتوكول تماسك الكاش (MESI) يعمل على سطور **64 بايت**، لكن معالجات **Apple Silicon** تستخدم سطور كاش **128 بايت** كما تفعّل معالجات **x86-64** المُجلِب المكاني (**Adjacent Cache-Line Spatial Prefetcher**) الذي يجلب زوجَي سطور (128 بايت) معًا؛ لذا إذا وُضع عدّادان ذرّيان لخيطين مختلفين ضمن نفس الـ 128 بايت، تتصارع النواتان على امتلاك السطر وتنهار السرعة. افصلهما بـ `#[repr(align(128))]` (أو `crossbeam_utils::CachePadded`).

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

> **مختبر بداية عملي (`Starter Lab`):** طبّق `OnceSignal` (`Release`/`Acquire`) و `DropBarrier` (`fetch_sub(Release)` + `fence(Acquire)`) من اختبارات فاشلة بصفر تبعيات في [`ex-04-atomics/src/lib.rs`](../exercises/ex-04-atomics/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics`.

---

- الذرّيات تمنع تمزّق البيانات، لكن `Ordering` هو ما يضبط رؤية بقية الذاكرة عبر الخيوط.
- استخدم `Relaxed` للعدّادات المستقلة، وزوج `Release`/`Acquire` لنشر البيانات بأمان حتى على معالجات ARM64.
- افصل العدّادات الساخنة بـ `#[repr(align(128))]` لتفادي False Sharing عبر x86-64 و Apple Silicon، وتذكّر أن `fetch_*` تُرجع القيمة القديمة.

**المصادر:** [Rust Atomics and Locks (Ch. 2–3)](https://mara.nl/atomics/foreword.html)، [The Rust Reference](https://doc.rust-lang.org/reference/) | **السابق:** [4.1 الخيوط، القنوات، وسمتا `Send`/`Sync`](01-threads-channels-and-sync.md) | **التالي:** [4.3 الأنماط الخالية من الأقفال](03-lock-free-patterns.md)
