# 4.2 الذرّيات وترتيب الذاكرة (`Atomic*` & Memory Ordering)

**استخدام `Mutex` لتحديث عدّاد بسيط مكلف عندما تتزاحم عليه عشرات الخيوط، لكن التعديل المباشر بلا قفل يسبّب سباق بيانات؛ كما أن المعالج والمترجم يعيدان ترتيب التعليمات في الخفاء.** تحلّ الأنواع الذرّية (`Atomic*`) ذرّية التعديل، بينما يضبط ترتيب الذاكرة (`Ordering`) متى تصبح كتابات خيط مرئيةً لخيط آخر.

**خريطة الدرس:** نبني الفهم على أربع خطوات متدرّجة: العدّاد الذرّي بـ `Relaxed`، نشر البيانات بـ `Release`/`Acquire`، التحديث المشروط بـ `compare_exchange_weak`، ثم نشر القيم غير الذرّية الآمن. ونختم بقسم متقدم اختياري حول اختبار Store Buffering و `Arc::drop` و `False Sharing` وفحص `loom` وحدوده الدقيقة.

---

## 1. الذرّيات وترتيب `Relaxed`: عدّاد سريع بلا أقفال

**المشكلة في جملة:** قراءة رقم وزيادته ثم كتابته عبر خيطين متزامنين قد تُضيع بعض الزيادات، بينما قفل `Mutex` ثقيل لعدّاد إحصائي بسيط.

**تشبيه حسي واضح:** تخيّل عدّاد زوّار ميكانيكيًا عند باب معرض: كل ضغطة ترفع الرقم خطوةً واحدةً لا تنقسم إلى نصفين حتى لو ضغط عدة أشخاص معًا. لكن هذا العدّاد لا يخبرك شيئًا عمّا حدث داخل القاعات الأخرى؛ إنه يضمن سلامة رقمه فقط. هذا بالضبط ما يقدّمه `Ordering::Relaxed`.

**كود قصير:**

```rust
use std::sync::atomic::{AtomicU64, Ordering};

fn main() {
    let hits = AtomicU64::new(0);
    hits.fetch_add(1, Ordering::Relaxed);
    hits.fetch_add(2, Ordering::Relaxed);
    assert_eq!(hits.load(Ordering::Relaxed), 3);
    println!("hits={}", hits.load(Ordering::Relaxed));
    // hits=3
}
```

**ما يحدث خطوة خطوة:**
1. لاحظ أن `hits` ليست `mut`: الأنواع الذرّية تتيح تعديلًا داخليًا آمنًا عبر مرجع مشترك `&self`.
2. تنفّذ `fetch_add` القراءة والزيادة والكتابة كعملية عتادية واحدة لا تتداخل فيها الخيوط.
3. يضمن `Ordering::Relaxed` ذرّية العدّاد وتماسُك قيمه (لا يتراجع للخلف أبدًا)، لكنه لا يفرض أي ترتيب مع متغيرات أخرى.

---

## 2. نشر البيانات عبر `Release` و `Acquire` (علاقة `Happens-Before`)

**المشكلة في جملة:** إذا كتب خيط منتِج بيانات في متغير ثم رفع علم جاهزية `READY = true` بترتيب `Relaxed`، فقد يعيد المعالج ترتيب العمليتين فيرى المستهلك العلم مرفوعًا قبل وصول البيانات!

**تشبيه حسي واضح:** تخيّل كاتبًا يملأ مظروفًا ببيانات مهمة ثم يختمه بختم شمعي أحمر (`Release`) ويضعه على الطاولة. عندما يرى القارئ الختم سليمًا ويفكّه (`Acquire`)، يضمن أن كل ما وُضع قبل الختم موجود بالكامل داخل المظروف.

**كود قصير:**

```rust
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;

static DATA: AtomicU64 = AtomicU64::new(0);
static READY: AtomicBool = AtomicBool::new(false);
thread::scope(|s| {
    s.spawn(|| {
        DATA.store(0xCAFE_BABE, Ordering::Relaxed);
        READY.store(true, Ordering::Release);
    });
    while !READY.load(Ordering::Acquire) {
        std::hint::spin_loop();
    }
    assert_eq!(DATA.load(Ordering::Relaxed), 0xCAFE_BABE);
});
```

**ما يحدث خطوة خطوة:**
1. يكتب الخيط المنتِج القيمة `0xCAFE_BABE` في `DATA`.
2. يضبط `READY` على `true` بترتيب `Release`، مما يمنع المعالج والمترجم من تأخير كتابة `DATA` لما بعده.
3. يدور الخيط القارئ على `READY.load(Ordering::Acquire)` مستعينًا بـ `spin_loop()` لتخفيف استهلاك الطاقة.
4. لحظة رؤية `true` تتكوّن علاقة **يحدث-قبل (`Happens-Before`)** بين الكتابة والقراءة، فيضمن القارئ رؤية `0xCAFE_BABE` حتى على معالجات ARM64 ضعيفة الترتيب.

### خطأ قريب (Near-Miss): تمرير `Release` لعملية قراءة `load`

عملية `load` قراءة بحتة لا تنشر أي كتابات سابقة، لذلك يرفضها المترجم وقت الترجمة:

<!-- verify: uncoded-compile-fail -->
```rust
use std::sync::atomic::{AtomicBool, Ordering};

// ❌ تمرير Ordering::Release لعملية load غير صالح منطقيًا
let flag = AtomicBool::new(true);
// خطأ ترجمة (deny(invalid_atomic_ordering)): لا تقبل load سوى Relaxed أو Acquire أو SeqCst
let _ = flag.load(Ordering::Release);
```

يرفض المترجم هذا السطر عبر `deny(invalid_atomic_ordering)` لأن `load` قراءة فقط؛ استبدله بـ `Ordering::Acquire` لمزامنة القراءة مع `Release` سابقة.

---

## مثال عملي: التحديث المشروط عبر `compare_exchange_weak`

**المشكلة في جملة:** دوال `fetch_add` و `fetch_sub` تعدّل القيمة دون شرط، لكن ماذا لو أردنا خصم تكلفة من ميزانية فقط إذا كان الرصيد كافيًا؟

**تشبيه حسي واضح:** تخيّل أمين صندوق يقرأ الرصيد على اللوحة (`100`)، يحسب الرصيد الجديد (`85`)، ثم يقول للوحة: «اكتبي `85` فقط إذا كان الرقم المعروض ما زال `100`؛ وإلا أخبريني بالرقم الجديد لأعيد الحساب».

**كود قصير:**

```rust
use std::sync::atomic::{AtomicU64, Ordering};

fn try_reserve(remaining: &AtomicU64, cost: u64) -> Option<u64> {
    let mut cur = remaining.load(Ordering::Acquire);
    loop {
        let next = cur.checked_sub(cost)?;
        match remaining.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(next),
            Err(observed) => cur = observed,
        }
    }
}
let budget = AtomicU64::new(40);
assert_eq!((try_reserve(&budget, 15), try_reserve(&budget, 30)), (Some(25), None));
```

**ما يحدث خطوة خطوة:**
1. تقرأ الدالة القيمة الحالية `cur` وتتحقق عبر `checked_sub` أن الرصيد يكفي دون التفاف سالب.
2. تطلب `compare_exchange_weak` استبدال `cur` بـ `next` ذرّيًا: عند النجاح تستخدم `AcqRel` وتعيد `Some(next)`.
3. إذا غيّر خيط آخر الرصيد في الأثناء (أو حدث فشل عارض على ARM64)، تعيد `Err(observed)` فنحدّث `cur` ونعيد الدورة فورًا.
4. للمحاولة الوحيدة خارج حلقة (مثل حجز علم تهيئة مرة واحدة `false -> true`) استخدم `compare_exchange` القوي لتفادي الفشل العارض.

### خطأ قريب في `compare_exchange_weak`: ترتيب فشل خاطئ

عند الفشل لا تحدث أي كتابة للذاكرة، لذلك لا يقبل معامل الفشل `Release` أو `AcqRel`:

<!-- verify: uncoded-compile-fail -->
```rust
use std::sync::atomic::{AtomicUsize, Ordering};

// ❌ ترتيب الفشل قراءة فقط فلا يقبل Release أو AcqRel
let counter = AtomicUsize::new(0);
let _ = counter.compare_exchange_weak(0, 1, Ordering::AcqRel, Ordering::AcqRel);
```

عند فشل المقارنة لا تُكتب أي قيمة، لذا يقبل المعامل الرابع ترتيبات قراءة فقط (`Acquire` أو `Relaxed` أو `SeqCst`) لا `Release` ولا `AcqRel`.

---

## 4. نشر بيانات غير ذرّية بأمان (`OnceLock` و `mpsc`)

**المشكلة في جملة:** الذرّيات تحمل أرقامًا أو مؤشرات فقط؛ فكيف ننشر قيمة كاملة مثل `String` من خيط لآخر بضمان `Release`/`Acquire` دون كتابة `unsafe`؟

**تشبيه حسي واضح:** بدل بناء خزنة بيدك من صفائح حديدية، تستخدم خزنة معتمدة جاهزة (`OnceLock`) تُغلق مرة واحدة بالمفتاح الصحيح، ثم تسمح للجميع بقراءة محتواها بأمان.

**كود قصير:**

```rust
use std::sync::{OnceLock, mpsc};
use std::thread;

let config: OnceLock<String> = OnceLock::new();
thread::scope(|s| {
    s.spawn(|| {
        let _ = config.set(String::from("إعدادات جاهزة"));
    });
});
assert_eq!(config.get().map(String::as_str), Some("إعدادات جاهزة"));

let (tx, rx) = mpsc::sync_channel::<String>(1);
drop(tx);
assert!(rx.recv().is_err());
```

**ما يحدث خطوة خطوة:**
1. يضبط الخيط الفرعي القيمة داخل `OnceLock` مرة واحدة، وتنفّذ المكتبة القياسية داخليًا تزامن `Release`/`Acquire`.
2. يقرأ الخيط الرئيسي القيمة بأمان دون قفل ودون أي `unsafe`.
3. في الجزء الثاني، إسقاط المرسِل `drop(tx)` يغلق القناة فورًا فتعيد `rx.recv()` خطأً بدل الانتظار إلى الأبد.

---

## لماذا يعمل هكذا ومتى يتوقف؟

يقارن الجدول التالي مستويات ترتيب الذاكرة الأربعة من حيث الضمانات التي تقدّمها ومتى تختار كل مستوى في الكود الإنتاجي:

| المستوى | ماذا يضمن؟ | متى تستخدمه؟ |
| --- | --- | --- |
| **`Relaxed`** | ذرّية وتماسُك للمتغير نفسه فقط دون ترتيب مع غيره | عدّادات إحصائية مستقلة |
| **`Release` / `Acquire`** | علاقة `Happens-Before` بين كاتب وقارئ | الافتراضي للأقفال والقنوات ونشر البيانات |
| **`AcqRel`** | يجمع `Acquire` و `Release` في عملية قراءة وتعديل معًا | عمليات `fetch_*` و `swap` ونجاح `compare_exchange` |
| **`SeqCst`** | ترتيب كلي عالمي واحد بين كل عمليات `SeqCst` | خوارزميات نادرة تتطلب ترتيبًا عالميًا بين عدة ذرّيات |

---

## قسم متقدم يمكن تخطيه: Store Buffering، `Arc::drop`، False Sharing، وفحص `loom`

> هذا القسم يشرح أعماق نموذج الذاكرة العتادي وأدوات الاختبار؛ يمكنك تخطيه في المرور الأول والعودة إليه عند كتابة بدائيات تزامن مخصصة.

### أ) لماذا لا يكفي `Release`/`Acquire` في اختبار مخزن الكتابات المؤقت (`Store Buffering` — `SB`)؟

افترض `X = 0` و `Y = 0`، وكتب الخيط 1 `X = 1 (Release)` ثم قرأ `r1 = Y (Acquire)`، وكتب الخيط 2 `Y = 1 (Release)` ثم قرأ `r2 = X (Acquire)`. قد ينتهي الخيطان بقراءة `r1 == 0 && r2 == 0` حتى على معالجات `x86-64`! السبب أن `Release` لا يمنع انتقال قراءة *لاحقة* قبله، و `Acquire` لا يمنع انتقال كتابة *سابقة* بعده (بسبب مخزن الكتابات العتادي `Store Buffer`). وحده `Ordering::SeqCst` يفرض ترتيبًا كليًا يمنع `r1 == 0 && r2 == 0`.

### ب) كيف يزامن `Arc::drop` وتكلفة `False Sharing`

- **مزامنة `Arc::drop`:** ينفّذ كل إسقاط `fetch_sub(1, Ordering::Release)` فقط، ولا يستدعي `fence(Ordering::Acquire)` إلا عندما يكون الخيط هو الأخير (القيمة السابقة `1`). كل عملية تعديل ذرّي على العدّاد نفسه تمدّد سلسلة الإطلاق (`Release Sequence`) فيزامن الحاجز الأخير مع جميع الإسقاطات السابقة قبل تدمير البيانات.
- **تجنّب التشارك الزائف (`False Sharing`):** تعمل سطور الذاكرة المخبأة بحجم `64` بايت (و `128` بايت على Apple Silicon ومع الجلب المكاني في x86-64). إذا تشارك عدّادان ذرّيان لخيطين السطر نفسه تتصارع النوى وتنهار السرعة؛ افصلهما بـ `#[repr(align(128))]`.

### ج) اختبار التداخلات المحدودة بـ `loom` (ما يتحقّق منه وما لا يتحقّق منه)

على معالجات `x86-64` نادرًا ما تظهر أخطاء `Relaxed` في اختبارات `std::thread` العادية. تساعد أداة [`loom`](https://docs.rs/loom/latest/loom/) بمحاكاة نموذج ذاكرة ضعيف واستكشاف **تداخلات محدودة حتميًا** للأقفال والقنوات وذرّيات `Acquire`/`Release` و `Relaxed`.

أولًا، نكتب دالة مساعدة تستبدل أنواع `std::sync` بنظيرات `loom::sync` وتُشغّل خيطًا منتِجًا ينشر البيانات بـ `Relaxed` الخاطئ:

```rust
// [أداة: loom] يُشغَّل عبر `RUSTFLAGS="--cfg loom"` على حزمة `level-04-loom`
#[cfg(loom)]
use loom::{sync::{Arc, atomic::{AtomicBool, AtomicU64, Ordering::Relaxed}}, thread};
#[cfg(loom)]
fn run_relaxed_pub() {
    let state = Arc::new((AtomicU64::new(0), AtomicBool::new(false)));
    let s = Arc::clone(&state);
    let producer = thread::spawn(move || {
        s.0.store(42, Relaxed);
        s.1.store(true, Relaxed); // ❌ لا ينشئ Happens-Before
    });
    assert!(!state.1.load(Relaxed) || state.0.load(Relaxed) == 42);
    producer.join().unwrap();
}
```

**ما يحدث خطوة خطوة:**
1. تستورد السطور الأولى `Arc` والذرّيات و `thread` من `loom` تحت العلم الشرطي `#[cfg(loom)]` حتى تتتبّع الأداة كل قراءة وكتابة.
2. يكتب الخيط المنتِج `42` ثم يرفع `ready = true` بترتيب `Relaxed`، فيفحص الخيط الرئيسي القيمة دون أي علاقة `Happens-Before`.

ثانيًا، نغلّف الدالة داخل `loom::model(...)` مع `#[should_panic]` حتى تستكشف الأداة التداخلات وتصطاد حالة `ready == true` مع `data == 0`:

```rust
// [أداة: loom] يُشغَّل عبر `RUSTFLAGS="--cfg loom"` على حزمة `level-04-loom`
#[cfg(loom)]
#[test]
#[should_panic]
fn loom_catches_relaxed_publication_bug() {
    loom::model(run_relaxed_pub);
}
```

**ما يحدث خطوة خطوة:**
1. تعيد `loom::model` تشغيل `run_relaxed_pub` على جميع التداخلات المحدودة الممكنة وتُعيد ترتيب قراءات `Relaxed` كما يفعل المعالج الضعيف.
2. فور اكتشاف مسار يرى فيه المستهلك `ready == true` و `data == 0`، يفشل التحقق داخل `run_relaxed_pub` فينجح اختبار `#[should_panic]` ويثبت وجود الخلل.

> **حدود `loom` بدقة (لا تبالغ في الثقة به):** لا يستكشف `loom` *جميع* التداخلات الممكنة تحت مواصفة C++20/Rust؛ بل يفحص فضاء حالات محدودًا (لعدد صغير من الخيوط والخطوات)، كما **ينمذج `Ordering::SeqCst` بشكل أضعف من مواصفة C++20/Rust**، ما يعني أنه قد يرفض برامج `SeqCst` صحيحة وقد يفوّت عللًا في برامج `SeqCst` خاطئة. اعتمد عليه لاختبار تزامن `Acquire`/`Release` والأقفال والقنوات، لا كبرهان رياضي كامل على `SeqCst`.

```bash
RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom
```

- **بناء بدائيات غير ذرّية من الصفر:** يتطلب تعديل قيمة غير ذرّية خلف `&self` استخدام `UnsafeCell<T>` وتدقيق مُفسّر كشف السلوك غير المعرّف (`Miri`)، وهو موضوع [الدرس 7.1](../level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md).

---

## خطأ شائع

> **الخطأ:** وضع `Ordering::SeqCst` في كل مكان كـ «تأمين شامل» أو وضع `Relaxed` في كل مكان ظنًا أنه «ذرّي إذًا آمن».
> **التصحيح:** `Relaxed` لا ينشئ تزامنًا بين متغيرين مختلفين؛ استخدم زوج `Release`/`Acquire` لنشر البيانات، واحفظ `Relaxed` للعدّادات المستقلة فقط.

## توقّع النتيجة

ما القيمة التي تُرجعها `fetch_add(1, Ordering::Relaxed)` عندما تكون القيمة الأولية للعدّاد `5`؟

```rust
use std::sync::atomic::{AtomicUsize, Ordering};

let c = AtomicUsize::new(5);
let prev = c.fetch_add(1, Ordering::Relaxed);
println!("prev={prev}, now={}", c.load(Ordering::Relaxed));
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`prev=5, now=6`**.
كل دوال `fetch_*` في Rust تُرجع **القيمة القديمة (قبل التعديل)**، وهي ميزة أساسية عند توزيع المعرّفات الفريدة أو عدّاد المراجع في `Arc`.

</details>

## تحدي

أنشئ عدّادًا `Arc<AtomicUsize>` مشتركًا بين 4 خيوط، يزيده كل خيط `1_000` مرة بـ `fetch_add(1, Ordering::Relaxed)`، ثم بعد `join` تحقّق بـ `assert_eq!` أن النتيجة النهائية تساوي `4_000`.

<details>
<summary>الحل المقترح</summary>

```rust
use std::{sync::{atomic::{AtomicUsize, Ordering}, Arc}, thread};
let counter = Arc::new(AtomicUsize::new(0));
let handles: Vec<_> = (0..4).map(|_| {
    let c = Arc::clone(&counter);
    thread::spawn(move || {
        for _ in 0..1_000 {
            c.fetch_add(1, Ordering::Relaxed);
        }
    })
}).collect();
for h in handles {
    h.join().unwrap();
}
println!("total={}", counter.load(Ordering::Relaxed));
// total=4000
```

**شرح خطوةً بخطوة:**
1. يشارك `Arc<AtomicUsize>` العداد بين أربعة خيوط، ويزيده كل خيط `1_000` مرة عبر `fetch_add(1, Ordering::Relaxed)`.
2. ننتظر اكتمال جميع الخيوط عبر `h.join().unwrap()` ثم نقرأ المجموع النهائي `4000` بأمان.

</details>

> **مختبر بداية عملي (`Starter Lab`) وفحص `loom`:**
> - طبّق `BoundedCounter` و `OnceSignal` و `DropBarrier` في [`ex-04-atomics/src/lib.rs`](../exercises/ex-04-atomics/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics`.
> - جرّب اختبارات `loom` المحدودة للتداخلات في [`examples/level-04-loom/src/lib.rs`](../examples/level-04-loom/src/lib.rs) عبر `RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom`.

---

- الذرّيات تمنع تمزّق القيم، بينما يضبط `Ordering` رؤية بقية الذاكرة عبر الخيوط؛ استخدم `Release`/`Acquire` لنشر البيانات بأمان حتى على ARM64.
- استخدم `compare_exchange_weak` داخل الحلقات مع ترتيب فشل قرائي فقط (`Acquire` أو `Relaxed`)، و `compare_exchange` للمحاولة الوحيدة.
- يفحص `loom` تداخلات محدودة لـ `Acquire`/`Release` والأقفال والقنوات بكفاءة، لكنه ينمذج `SeqCst` أضعف من مواصفة C++20/Rust ولا يستكشف كل الحالات غير المحدودة.
- افصل العدّادات الساخنة بـ `#[repr(align(128))]` لتفادي التشارك الزائف، وتذكّر أن `fetch_*` تُرجع القيمة القديمة.

**المصادر:** [Rust Atomics and Locks (Ch. 2–5)](https://mara.nl/atomics/foreword.html)، [loom crate](https://docs.rs/loom/latest/loom/)، [The Rust Reference](https://doc.rust-lang.org/reference/) | **السابق:** [4.1 الخيوط، القنوات، وسمتا `Send`/`Sync`](01-threads-channels-and-sync.md) | **التالي:** [4.3 الأنماط الخالية من الأقفال](03-lock-free-patterns.md) | **الدليل:** [دليل المستوى](./README.md)
