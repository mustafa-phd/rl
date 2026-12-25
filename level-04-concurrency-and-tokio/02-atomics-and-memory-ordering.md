# 4.2 الذرّيات وترتيب الذاكرة (`Atomic*` & Memory Ordering)

العمليات الذرّية (`AtomicUsize`, `AtomicBool`) تنفّذ قراءة/تعديلًا غير قابل للتقسيم على المعالج دون أقفال نظام التشغيل، لكن **المعالج والمترجم يعيدان ترتيب التعليمات**؛ لذلك تحدد **`Ordering`** ما هي التعديلات الأخرى في الذاكرة التي تصبح مرئية عبر الخيوط (علاقة **Happens-Before**).

**خريطة الدرس:** نبدأ بلبنات الذرّيات والنموذج الذهني للتعديل الداخلي وترتيب الذاكرة، ثم نطبّق ذلك في مثال المنتِج والمستهلك بـ `Release`/`Acquire` ونقارن مستويات `Ordering`، ثم نشرح حلقات `compare_exchange` ونشر البيانات غير الذرّية الآمن بين الخيوط، ونختم بفحص نماذج التزامن بـ `loom`.

## لبنات الذرّيات والتعديل الداخلي (`Atomic*` و `Ordering`)

بخلاف المتغيرات العادية التي تتطلب `&mut` للتعديل، تتيح الأنواع الذرّية (`AtomicU64`، `AtomicBool`) تعديلًا آمنًا ضد سباقات البيانات عبر مرجع مشترك **`&self`**؛ لكن كل عملية تشترط تمرير مستوى **`Ordering`** يحدّد للمترجم والمعالج قيود إعادة الترتيب.

أخف هذه المستويات هو **`Ordering::Relaxed`**: يضمن ذرّية العملية وتماسُك تعديلات المتغير الذرّي نفسه دون تراجع للخلف، لكنه لا يفرض أي ترتيب بينه وبين متغيرات أخرى — لذا يكفي لعدّاد إحصائي مستقل مثل عدد الطلبات:

```rust
use std::sync::atomic::{AtomicU64, Ordering};

let hits = AtomicU64::new(0); // ليس `mut`: التعديل داخلي وذرّي
hits.fetch_add(1, Ordering::Relaxed);
assert_eq!(hits.load(Ordering::Relaxed), 1);
```

أما عندما نريد نشر بيانات بين خيطَين بحيث يرى القارئ كل ما كتبه المنتِج، فنحتاج إلى أربع لبنات إضافية قبل بناء تزامن `Release`/`Acquire`:

- **`static DATA: AtomicU64 = AtomicU64::new(0);`:** المتغيرات `static` تعيش طوال عمر البرنامج (`'static`) ولها عنوان ذاكري ثابت، ويمكن للخيوط قراءتها مباشرةً دون `Arc` بشرط أن يكون نوعها `Sync` ومُنشأها `const fn` (`AtomicU64::new` هو `const fn` و `AtomicU64: Sync`).
- **تعديل ذرّي عبر مرجع مشترك `&self` (`store(&self, ...)` / `fetch_add(&self, ...)`):** تسمح الذرّيات بالتعديل عبر `&self` لأنها مبنية على `UnsafeCell` بـ **تعديل داخلي ذرّي (`Interior Mutability`)** آمن ضد سباقات البيانات.
- **زوج التزامن `Ordering::Release` و `Ordering::Acquire`:** على خلاف `Ordering::Relaxed`، يربط `Release` عند الكتابة بـ `Acquire` عند القراءة ليمنع إعادة الترتيب العابرة للخيوط؛ ويرفض `rustc` تراكيب مستحيلة مثل `load(Ordering::Release)` وقت الترجمة.
- **`std::hint::spin_loop()` و `{val:#X}`:** الأول يصدر تعليمة عتادية (`PAUSE` على x86 / `YIELD` على ARM) تخفّض استهلاك الطاقة وتقلّل اختناق خط الأنابيب أثناء الانتظار الدوّار، والثاني محدّد تنسيق يطبع العدد بالنظام الست عشري مع البادئة `0x`.

## مثال عملي

نطبّق الآن نشر بيانات بين خيط منتِج وخيط مستهلك عبر زوج `Release` / `Acquire` لإنشاء علاقة **Happens-Before** مضمونة رياضيًا:

```rust
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;

static DATA: AtomicU64 = AtomicU64::new(0);
static READY: AtomicBool = AtomicBool::new(false);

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
        std::hint::spin_loop();
    }
    let val = DATA.load(Ordering::Relaxed);
    assert_eq!(val, 0xCAFE_BABE); // مضمون رياضيًا بفضل Release -> Acquire!
    println!("تمت القراءة المتزامنة: {val:#X}");
    // تمت القراءة المتزامنة: 0xCAFEBABE
});

producer.join().unwrap();
consumer.join().unwrap();
```

### خطأ قريب (Near-Miss)

ترتيب الذاكرة يجب أن يطابق اتجاه العملية الذرّية: فـ `Release` مخصّص لعمليات الكتابة التي تنشر بيانات سابقة، ولا معنى له مع عملية قراءة بحتة مثل `load`. يوضّح المثال التالي كيف يرفض المترجم هذا التناقض وقت الترجمة:

<!-- verify: uncoded-compile-fail -->
```rust
use std::sync::atomic::{AtomicBool, Ordering};

// ❌ تمرير Ordering::Release لعملية load غير صالح منطقيًا (عملية قراءة لا تنشر كتابة!)
let flag = AtomicBool::new(true);
// خطأ ترجمة (deny(invalid_atomic_ordering)): لا يمكن لـ load استخدام Release أو AcqRel
let _ = flag.load(Ordering::Release);
```

**لماذا يفشل؟** عملية `load` قراءة بحتة لا يمكنها «نشر» كتابات سابقة (`Release`)؛ لذلك تقبل فقط `Relaxed` أو `Acquire` أو `SeqCst` (بينما تقبل `store` فقط `Relaxed` أو `Release` أو `SeqCst`). يلتقط المترجم الترتيب الخاطئ الثابت وقت الترجمة عبر `#[deny(invalid_atomic_ordering)]`، ويُطلق `panic!` وقت التشغيل إذا مُرّر ترتيب غير صالح ديناميكيًا.

## مقارنة مستويات ترتيب الذاكرة (`Ordering`)

لرؤية كيف تبني علاقة `Release`/`Acquire` جسرًا سببيًا (**Happens-Before**) بين خيط مُنتِج وآخر مستهلك، تتبّع تدفّق الكتابة والقراءة في المخطط التالي ثم قارن مستويات `Ordering` الأربعة في الجدول أدناه:

```text
الخيط المُنتِج (Producer)                     الخيط المستهلك (Consumer)
─────────────────────────                     ─────────────────────────
DATA.store(0xCAFE_BABE, Relaxed)              while !READY.load(Acquire) {}
        │ (لا يُعاد ترتيبها بعد Release)                  ▲
        ▼                                                 │
READY.store(true, Release) ═══ Synchronizes-With ═════════╝
                               (علاقة Happens-Before)     │ (لا يُعاد ترتيبها قبل Acquire)
                                                          ▼
                                              DATA.load(Relaxed) == 0xCAFE_BABE (مضمون!)
```

| المستوى | ماذا يضمن؟ | متى تستخدمه؟ |
| --- | --- | --- |
| **`Relaxed`** | ذرّية العملية + **ترتيب تعديل واحد متّسق (`Modification Order` / Coherence) لكل متغير ذرّي على حدة** (لا يرى أي خيط قيم نفس المتغير تتراجع للخلف)؛ لكن **بلا أي ترتيب مع متغيرات أخرى** | عدّادات إحصائية مستقلة (`metrics`, `req_count`) |
| **`Release`** (للكتابة) + **`Acquire`** (للقراءة) | علاقة **Happens-Before** بين خيط كاتب وخيط قارئ | **الافتراضي للأقفال والقنوات** ونشر البيانات (مثل مثالنا) |
| **`AcqRel`** | يجمع `Acquire` + `Release` في عملية Read-Modify-Write | عمليات RMW أحادية الترتيب (`swap`، `fetch_*`)، و**ترتيب النجاح فقط (`success`)** في `compare_exchange` / `compare_exchange_weak` (غير صالح لترتيب الفشل) |
| **`SeqCst`** | ترتيب كلي واحد عبر **جميع عمليات `SeqCst`** في كل الخيوط (الأقوى والأبطأ على ARM) | خوارزميات معقدة تتطلب ترتيبًا عالميًا بين عدة ذرّيات (مثل خوارزمية Dekker) |

### اختبار Store Buffering (`SB` Litmus Test): لماذا لا يكفي `Release`/`Acquire` لخوارزمية Dekker؟

يُظهر اختبار **Store Buffering** الحدّ الفاصل بين `Release`/`Acquire` وبين `SeqCst`: هنا يكتب كل خيط إلى متغير ذرّي مستقل ثم يقرأ المتغير الآخر، ومع ذلك يسمح نموذج الذاكرة العتادي بأن يقرأ كلا الخيطين القيمة الابتدائية `0` معًا:

```text
// الحالة الأولية: X = 0, Y = 0
الخيط 1:  X.store(1, Release);   r1 = Y.load(Acquire);
الخيط 2:  Y.store(1, Release);   r2 = X.load(Acquire);
// النتيجة المسموح بها مع Release/Acquire (وحتى على x86-64 TSO!): r1 == 0 && r2 == 0
```

**لماذا يحدث `r1 == 0 && r2 == 0` رغم وجود `Release`/`Acquire`؟** يمنع `Release` انتقال العمليات *السابقة* إلى ما بعد الكتابة، ويمنع `Acquire` انتقال العمليات *اللاحقة* إلى ما قبل القراءة — لكن **لا أحد منهما يمنع إعادة ترتيب `Store` متبوعًا بـ `Load` على عنوان مختلف** (عبر مخزن الكتابات العتادي **Store Buffer** حتى على معالجات x86-64).

لذلك قد يقرأ الخيطان `0` معًا وتنكسر حصريّة خوارزمية **Dekker**. وحده **`Ordering::SeqCst`** يفرض ترتيبًا كليًا عالميًا واحدًا على كل عمليات `SeqCst` (عبر حاجز كامل مثل `MFENCE`/`LOCK` على x86-64 أو دلالات `STLR`/`LDAR` على ARM64)، فيستحيل معه `r1 == 0 && r2 == 0`.

## حلقات المقارنة والاستبدال (`compare_exchange` و `compare_exchange_weak`)

دوال `fetch_add` و `fetch_sub` تكفي للتحديث غير المشروط، لكن أي تحديث مشروط (مثل «اخصم تكلفة `cost` من الميزانية المتبقية فقط إن كان الرصيد كافيًا دون التفاف سالب») يتطلب حلقة **CAS (Compare-And-Swap)**: تقرأ القيمة الحالية، تتحقق من الشرط وتحسب القيمة الجديدة، ثم تطلب من المعالج استبدالها ذرّيًا فقط إذا لم يغيّرها خيط آخر في الأثناء.

**1) حلقة `compare_exchange_weak` لحجز الميزانية تحت التزاحم:** داخل حلقة إعادة المحاولة نستخدم `compare_exchange_weak` لأنها أسرع على معماريات `LL/SC` مثل ARM64، مع `AcqRel` عند النجاح و`Acquire` عند الفشل:

```rust
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;

fn try_reserve_budget(remaining: &AtomicU64, cost: u64) -> Option<u64> {
    let mut current = remaining.load(Ordering::Acquire);
    loop {
        let next = current.checked_sub(cost)?;
        match remaining.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(next),
            Err(observed) => current = observed,
        }
    }
}

let budget = AtomicU64::new(100);
let reserved = AtomicUsize::new(0);
thread::scope(|s| {
    for _ in 0..4 {
        s.spawn(|| {
            while try_reserve_budget(&budget, 15).is_some() {
                reserved.fetch_add(1, Ordering::Relaxed);
            }
        });
    }
});
assert_eq!(reserved.load(Ordering::Relaxed), 6);
assert_eq!(budget.load(Ordering::Acquire), 10);
println!("reserved={}, remaining={}", reserved.load(Ordering::Relaxed), budget.load(Ordering::Acquire));
// reserved=6, remaining=10
```

**2) محاولة وحيدة خارج حلقة (`compare_exchange` القوي):** عندما تريد فائزًا واحدًا فقط (مثل حجز علم تهيئة `false -> true` دون حلقة)، استخدم `compare_exchange` القوي لتفادي الفشل الزائف:

```rust
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

let claimed = AtomicBool::new(false);
let winners = AtomicUsize::new(0);
thread::scope(|s| {
    for _ in 0..4 {
        s.spawn(|| {
            if claimed.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                winners.fetch_add(1, Ordering::Relaxed);
            }
        });
    }
});
assert_eq!(winners.load(Ordering::Relaxed), 1);
println!("init_winners={}", winners.load(Ordering::Relaxed));
// init_winners=1
```

### مقارنة `compare_exchange` مقابل `compare_exchange_weak` وترتيب `(success, failure)`

| الخاصية | `compare_exchange` (القوي) | `compare_exchange_weak` (الضعيف) |
| --- | --- | --- |
| **الفشل الزائف (Spurious Failure)** | لا يفشل أبدًا إذا طابقت القيمة المتوقعة (يولّد حلقة داخلية على ARM64/RISC-V) | قد يرجع `Err(current)` رغم تطابق القيمة بسبب مقاطعة سطر الكاش في تعليمات `LL/SC` |
| **متى تستخدمه؟** | محاولة وحيدة خارج حلقة (مثل حجز علم تهيئة مرة واحدة `false -> true`) | داخل حلقة `loop` تعيد المحاولة تلقائيًا لتجنب حلقتين متداخلتين على ARM64 |
| **أزواج الترتيب الصالحة** | `success`: أي `Ordering` — `failure`: **`Relaxed` أو `Acquire` أو `SeqCst` فقط** | نفس القاعدة؛ لأن الفشل عملية قراءة فقط ولا ينفّذ أي كتابة |

### خطأ قريب في حلقة CAS (Near-Miss)

تأخذ دالة `compare_exchange_weak` ترتيبَي ذاكرة منفصلين: الأول لحالة النجاح (قراءة وكتابة) والثاني لحالة الفشل (قراءة فقط). تمرير `Release` أو `AcqRel` في موضع الفشل غير منطقي لأن الفشل لا ينفّذ أي كتابة، فيرفضه المترجم كما في المثال التالي:

<!-- verify: uncoded-compile-fail -->
```rust
use std::sync::atomic::{AtomicUsize, Ordering};

// ❌ تمرير Ordering::AcqRel (أو Release) كترتيب فشل في compare_exchange_weak غير صالح!
let counter = AtomicUsize::new(0);
// خطأ ترجمة (deny(invalid_atomic_ordering)): ترتيب الفشل لا يكتب شيئًا فلا يقبل Release أو AcqRel
let _ = counter.compare_exchange_weak(0, 1, Ordering::AcqRel, Ordering::AcqRel);
```

**لماذا يفشل؟** عند فشل المقارنة في `compare_exchange_weak`، لا يكتب المعالج أي قيمة إلى الذاكرة بل يكتفي بقراءة القيمة الفعلية وإرجاعها في `Err(observed)`؛ لذلك فإن أي ترتيب يحمل دلالة `Release` (`Release` أو `AcqRel`) غير صالح لترتيب الفشل ويفشل وقت الترجمة عبر `#[deny(invalid_atomic_ordering)]`.

## نشر بيانات غير ذرّية عبر آلة حالات `Release`/`Acquire` (بـ `std` الآمن)

المثال الأول زامَن `AtomicU64` واحدًا فقط، لكن القوة الحقيقية لزوج **`Release`/`Acquire`** هي نشر بيانات غير ذرّية كاملة (مثل `String` أو هيكل متعدد الحقول) بآلة حالات من ثلاث حالات تمنع **التعليق الحيّ (`Livelock`)** إذا أُسقِط المرسِل قبل الإرسال:

```text
EMPTY (0) ──[Sender::send + Release]──► READY (1)  ──[Receiver يقرأ بعد Acquire]
    │
    └──[Drop for Sender دون إرسال]────► CLOSED (2) ──[Receiver يعود بـ Err فورًا]
```

في Rust الآمن تُبنى هذه الفكرة مباشرةً ببدائيات المكتبة القياسية مثل `std::sync::OnceLock<T>` (التي تطبق داخليًا علاقة `Release`/`Acquire` لتهيئة كسولة مرة واحدة) أو `mpsc::sync_channel(1)` لنقل القيمة مع كشف الإغلاق الفوري دون أي `unsafe`:

```rust
use std::sync::{OnceLock, mpsc};
use std::thread;

// 1) نشر قيمة غير ذرّية مرة واحدة بضمان Release/Acquire داخليًا عبر OnceLock
let config: OnceLock<String> = OnceLock::new();
thread::scope(|s| {
    s.spawn(|| {
        let _ = config.set(String::from("بيانات منشورة بـ Release/Acquire"));
    });
});
assert_eq!(config.get().map(String::as_str), Some("بيانات منشورة بـ Release/Acquire"));
println!("published={}", config.get().unwrap());
// published=بيانات منشورة بـ Release/Acquire

// 2) قناة رسالة واحدة تمنع Livelock تلقائيًا عند سقوط المرسِل قبل الإرسال
let (tx, rx) = mpsc::sync_channel::<String>(1);
drop(tx);
assert!(rx.recv().is_err());
```

- **لماذا نستخدم `OnceLock` و `mpsc` هنا بدل بناء قناة يدوية بـ `UnsafeCell`؟** لأن `OnceLock<T>` و `Mutex<T>` و `mpsc` تفرض علاقة `Release`/`Acquire` داخليًا وتثبت للمترجم غياب سباق البيانات بصفر `unsafe`.
- **كيف تُبنى هذه البدائيات من الصفر داخليًا؟** تتطلب الكتابة في ذاكرة غير ذرّية خلف `&self` تغليف القيمة داخل **`UnsafeCell<T>`** وإثبات قواعد سلامة الاستعارة (`Stacked/Tree Borrows`) وتدقيقها عبر **Miri** — وهو ما ندرسه بالتفصيل مع إثباتات السلامة (`// SAFETY:`) في [7.1 الكود غير الآمن (`unsafe`) والمؤشرات الخام](../level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md).

## فحص نماذج التزامن الشامل بـ `loom` (`#[cfg(loom)]`)

اختبارات `std::thread` على معالجات **x86-64** (نموذج TSO القوي) نادرًا ما تكشف أخطاء `Ordering::Relaxed` لأن المعالج لا يعيد ترتيب الكتابات (`Store-Store`) ولا القراءات (`Load-Load`) بنفس حدة **ARM64**. تحل أداة **[`loom`](https://docs.rs/loom/latest/loom/)** هذه الفجوة بمحاكاة نموذج الذاكرة الضعيف واستكشاف **كل التداخلات الممكنة بين الخيوط حتميًا** في أجزاء من الثانية:

```rust
// [أداة: loom] يُشغَّل عبر RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom
#[cfg(loom)]
use loom::sync::{Arc, atomic::{AtomicBool, AtomicU64, Ordering}};
#[cfg(loom)]
use loom::thread;

#[cfg(loom)]
#[test]
#[should_panic]
fn loom_catches_relaxed_publication_bug() {
    loom::model(|| {
        let data = Arc::new(AtomicU64::new(0));
        let ready = Arc::new(AtomicBool::new(false));
        let (d, r) = (Arc::clone(&data), Arc::clone(&ready));
        let producer = thread::spawn(move || {
            d.store(42, Ordering::Relaxed);
            // ❌ Relaxed لا ينشئ Happens-Before: قد يرى المستهلك ready=true و data=0!
            r.store(true, Ordering::Relaxed);
        });
        if ready.load(Ordering::Relaxed) {
            assert_eq!(data.load(Ordering::Relaxed), 42);
        }
        producer.join().unwrap();
    });
}
```

- **لماذا نُفرِد حزمة مستقلة لـ `loom` (`examples/level-04-loom`)؟** لأن حزمًا مثل `tokio` تضم بوابات داخلية `#[cfg(loom)]` تغيّر بناءها عند تمرير `RUSTFLAGS="--cfg loom"` على مستوى مساحة العمل؛ لذلك نعزل نماذج الذرّيات الكاملة في [`examples/level-04-loom/src/lib.rs`](../examples/level-04-loom/src/lib.rs) ونشغّلها مباشرةً بالأمر:

```bash
RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom
```

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا نستخدم `Relaxed` بدل `Release/Acquire` في المثال؟** على معالجات **ARM64** و **RISC-V** (ضعيفة الترتيب)، قد يعيد المعالج أو المترجم ترتيب `READY.store(true)` قبل `DATA.store(...)`؛ فيقرأ المستهلك `READY == true` ثم يقرأ `DATA == 0`! قد يمر الاختبار على x86-64 ثم ينهار في خادم ARM بالإنتاج.
- **كيف يزامن `std::sync::Arc::drop` فعليًا؟**
  - **تجنّب حاجز `Acquire` غير الضروري:** لا يستخدم `Arc::drop` الترتيب `Ordering::AcqRel` في `fetch_sub`؛ بل ينفّذ `fetch_sub(1, Ordering::Release)` على كل إسقاط، ولا يستدعي `std::sync::atomic::fence(Ordering::Acquire)` إلا عندما تكون القيمة السابقة `1` (قبل تدمير القيمة الداخلية مباشرة).
  - **لماذا يكفي حاجز واحد؟** لأن كل عملية RMW ذرّية (`fetch_sub`) على العدّاد نفسه تمدّد **سلسلة الإطلاق (Release Sequence)**؛ فيزامن حاجز `Acquire` الأخير مع جميع عمليات `Release` السابقة عبر كل الخيوط ويؤسس علاقة Happens-Before كاملة قبل استدعاء `Drop::drop`.
- **تكلفة False Sharing:** بروتوكول تماسك الكاش (MESI) يعمل على سطور **64 بايت**، لكن معالجات **Apple Silicon** تستخدم سطور كاش **128 بايت** كما تفعّل معالجات **x86-64** المُجلِب المكاني (**Adjacent Cache-Line Spatial Prefetcher**) الذي يجلب زوجَي سطور (128 بايت) معًا؛ لذا إذا وُضع عدّادان ذرّيان لخيطين مختلفين ضمن نفس الـ 128 بايت، تتصارع النواتان على امتلاك السطر وتنهار السرعة. افصلهما بـ `#[repr(align(128))]` (أو `crossbeam_utils::CachePadded`).

## خطأ شائع

> **الخطأ:** وضع `Ordering::SeqCst` في كل مكان كـ "تأمين شامل" أو وضع `Relaxed` في كل مكان ظنًا أنه "ذرّي إذًا آمن".
> **التصحيح:** `Relaxed` لا ينشئ تزامنًا بين متغيرين مختلفين؛ استخدم زوج **`Release` / `Acquire`** للتزامن بين كاتب وقارئ، واحفظ `Relaxed` للعدّادات المستقلة فقط.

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
// total=4000
```

</details>

> **مختبر بداية عملي (`Starter Lab`) وفحص `loom`:**

- **مختبر البدء (صفر تبعيات افتراضيًا، و`loom = "0.7"` اختياريًا تحت `cfg(loom)`):** طبّق `BoundedCounter` (`compare_exchange_weak`) و `OnceSignal` (`Release`/`Acquire`) و `DropBarrier` (`fetch_sub(Release)` + `fence(Acquire)`) في [`ex-04-atomics/src/lib.rs`](../exercises/ex-04-atomics/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics`.
- **فحص التداخلات الشامل (`loom`):** جرّب CAS و `UnsafeCell` في [`examples/level-04-loom/src/lib.rs`](../examples/level-04-loom/src/lib.rs) عبر `RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom`.

---

- الذرّيات تمنع تمزّق البيانات، لكن `Ordering` هو ما يضبط رؤية بقية الذاكرة عبر الخيوط؛ استخدم `Release`/`Acquire` لنشر البيانات بأمان حتى على ARM64.
- في حلقات التحديث المشروط استخدم `compare_exchange_weak` (لتجنّب حلقتين على LL/SC) مع ترتيب فشل قرائي فقط (`Acquire` أو `Relaxed`، وليس `Release`/`AcqRel`)، واحفظ `compare_exchange` القوي للمحاولات الوحيدة.
- لنشر هياكل غير ذرّية عبر `&self` لا غنى عن `UnsafeCell<T>` مع قيود `Send`/`Sync` الدقيقة لتجنّب UB تحت Miri، واستخدم `loom` لكشف أخطاء `Relaxed` التي تخفيها معالجات x86-64.
- افصل العدّادات الساخنة بـ `#[repr(align(128))]` لتفادي False Sharing عبر x86-64 و Apple Silicon، وتذكّر أن `fetch_*` تُرجع القيمة القديمة.

**المصادر:** [Rust Atomics and Locks (Ch. 2–5)](https://mara.nl/atomics/foreword.html)، [loom crate](https://docs.rs/loom/latest/loom/)، [The Rust Reference](https://doc.rust-lang.org/reference/) | **السابق:** [4.1 الخيوط، القنوات، وسمتا `Send`/`Sync`](01-threads-channels-and-sync.md) | **التالي:** [4.3 الأنماط الخالية من الأقفال](03-lock-free-patterns.md) | **الدليل:** [دليل المستوى](./README.md)
