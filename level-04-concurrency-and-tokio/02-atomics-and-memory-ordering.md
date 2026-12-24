# 4.2 الذرّيات وترتيب الذاكرة (`Atomic*` & Memory Ordering)

العمليات الذرّية (`AtomicUsize`, `AtomicBool`) تنفّذ قراءة/تعديلًا غير قابل للتقسيم على المعالج دون أقفال نظام التشغيل، لكن **المعالج والمترجم يعيدان ترتيب التعليمات**؛ لذلك تحدد **`Ordering`** ما هي التعديلات الأخرى في الذاكرة التي تصبح مرئية عبر الخيوط (علاقة **Happens-Before**).

**خريطة الدرس:** نبدأ بلبنات الذرّيات والنموذج الذهني للتعديل الداخلي وترتيب الذاكرة، ثم نطبّق ذلك في مثال المنتِج والمستهلك بـ `Release`/`Acquire` ونقارن مستويات `Ordering`، ثم نشرح حلقات `compare_exchange` ونشر الذاكرة غير الذرّية عبر `UnsafeCell`، ونختم بفحص نماذج التزامن بـ `loom`.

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
        // تمت القراءة المتزامنة: 0xCAFEBABE
    });

    producer.join().unwrap();
    consumer.join().unwrap();
}
```

### خطأ قريب (Near-Miss)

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

```rust
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

fn try_reserve_budget(remaining: &AtomicU64, cost: u64) -> Option<u64> {
    let mut current = remaining.load(Ordering::Acquire);
    loop {
        let next = current.checked_sub(cost)?;
        // compare_exchange_weak أسرع داخل الحلقات على معماريات LL/SC مثل ARM64
        match remaining.compare_exchange_weak(
            current,
            next,
            Ordering::AcqRel,  // ترتيب النجاح (قراءة + كتابة)
            Ordering::Acquire, // ترتيب الفشل (قراءة فقط للقيمة المُلاحظة)
        ) {
            Ok(_) => return Some(next),
            Err(observed) => current = observed,
        }
    }
}

fn main() {
    // 1) حلقة compare_exchange_weak لحجز ميزانية ذرّيًا تحت التزاحم
    let budget = Arc::new(AtomicU64::new(100));
    let claimed_once = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();

    for _ in 0..4 {
        let b = Arc::clone(&budget);
        let flag = Arc::clone(&claimed_once);
        handles.push(thread::spawn(move || {
            // 2) محاولة وحيدة بدون حلقة: نستخدم compare_exchange القوي لتفادي الفشل الزائف
            let won_init = flag
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok();
            let mut local_reservations = 0usize;
            while try_reserve_budget(&b, 15).is_some() {
                local_reservations += 1;
            }
            (won_init, local_reservations)
        }));
    }

    let mut init_winners = 0usize;
    let mut total_reservations = 0usize;
    for h in handles {
        let (won, reserved) = h.join().unwrap();
        if won {
            init_winners += 1;
        }
        total_reservations += reserved;
    }

    assert_eq!(init_winners, 1);
    assert_eq!(total_reservations, 6);
    assert_eq!(budget.load(Ordering::Acquire), 10);
    println!(
        "init_winners={init_winners}, total_reservations={total_reservations}, remaining={}",
        budget.load(Ordering::Acquire)
    );
    // init_winners=1, total_reservations=6, remaining=10
}
```

### مقارنة `compare_exchange` مقابل `compare_exchange_weak` وترتيب `(success, failure)`

| الخاصية | `compare_exchange` (القوي) | `compare_exchange_weak` (الضعيف) |
| --- | --- | --- |
| **الفشل الزائف (Spurious Failure)** | لا يفشل أبدًا إذا طابقت القيمة المتوقعة (يولّد حلقة داخلية على ARM64/RISC-V) | قد يرجع `Err(current)` رغم تطابق القيمة بسبب مقاطعة سطر الكاش في تعليمات `LL/SC` |
| **متى تستخدمه؟** | محاولة وحيدة خارج حلقة (مثل حجز علم تهيئة مرة واحدة `false -> true`) | داخل حلقة `loop` تعيد المحاولة تلقائيًا لتجنب حلقتين متداخلتين على ARM64 |
| **أزواج الترتيب الصالحة** | `success`: أي `Ordering` — `failure`: **`Relaxed` أو `Acquire` أو `SeqCst` فقط** | نفس القاعدة؛ لأن الفشل عملية قراءة فقط ولا ينفّذ أي كتابة |

### خطأ قريب في حلقة CAS (Near-Miss)

<!-- verify: uncoded-compile-fail -->
```rust
use std::sync::atomic::{AtomicUsize, Ordering};

// ❌ تمرير Ordering::AcqRel (أو Release) كترتيب فشل في compare_exchange_weak غير صالح!
let counter = AtomicUsize::new(0);
// خطأ ترجمة (deny(invalid_atomic_ordering)): ترتيب الفشل لا يكتب شيئًا فلا يقبل Release أو AcqRel
let _ = counter.compare_exchange_weak(0, 1, Ordering::AcqRel, Ordering::AcqRel);
```

**لماذا يفشل؟** عند فشل المقارنة في `compare_exchange_weak`، لا يكتب المعالج أي قيمة إلى الذاكرة بل يكتفي بقراءة القيمة الفعلية وإرجاعها في `Err(observed)`؛ لذلك فإن أي ترتيب يحمل دلالة `Release` (`Release` أو `AcqRel`) غير صالح لترتيب الفشل ويفشل وقت الترجمة عبر `#[deny(invalid_atomic_ordering)]`.

## نشر ذاكرة غير ذرّية عبر `UnsafeCell<T>` و `Release`/`Acquire`

المثال الأول في هذا الدرس زامَن `AtomicU64` واحدًا فقط، لكن القوة الحقيقية لزوج **`Release`/`Acquire`** هي نشر بيانات **غير ذرّية كاملة** (مثل `String` أو هيكل متعدد الحقول) مخزّنة داخل **`UnsafeCell<T>`** مع آلة حالات ذرّية صغيرة (`EMPTY` / `READY` / `CLOSED`) تمنع دخول المستقبِل في **تعليق حيّ (Livelock)** إذا أُسقِط `Sender` قبل `send()`.

ولأن `UnsafeCell<T>` يلغي تطبيق `Sync` تلقائيًا، نُصرّح بـ **`unsafe impl<T: Send> Sync`** لنؤكد للمترجم أننا ضمِنّا مزامنة القراءة والكتابة يدويًا عبر `Release`/`Acquire` دون سباق بيانات (كما هو موثّق في تعليقات `// SAFETY:`):

```rust
use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicU8, Ordering};
use std::thread;

const EMPTY: u8 = 0;
const READY: u8 = 1;
const CLOSED: u8 = 2;

#[derive(Debug, PartialEq, Eq)]
struct RecvError;

struct OneShotSlot<T> {
    data: UnsafeCell<Option<T>>,
    state: AtomicU8,
}

// SAFETY: يكتب `Sender` مرة واحدة قبل `Release` ويأخذ `Receiver` مرة واحدة بعد `Acquire`؛
// حصرية `&mut self` في `split()` تضمن عدم وجود `Sender`/`Receiver` حيّ أثناء إعادة التهيئة،
// ونحتاج `T: Send` فقط لأن ملكية `T` تُنقل حصريًا من خيط المُنتِج إلى خيط المستهلك.
unsafe impl<T: Send> Sync for OneShotSlot<T> {}

struct Sender<'a, T>(&'a OneShotSlot<T>);
struct Receiver<'a, T>(&'a OneShotSlot<T>);

impl<T> OneShotSlot<T> {
    fn new() -> Self {
        Self { data: UnsafeCell::new(None), state: AtomicU8::new(EMPTY) }
    }

    fn split(&mut self) -> (Sender<'_, T>, Receiver<'_, T>) {
        // حصرية `&mut self` تضمن عدم وجود `Sender`/`Receiver` حيّ؛ إعادة التهيئة آمنة وبلا تكلفة ذرّية.
        *self.data.get_mut() = None;
        *self.state.get_mut() = EMPTY;
        (Sender(self), Receiver(self))
    }
}

impl<T> Sender<'_, T> {
    fn send(self, value: T) {
        // SAFETY: `split(&mut self)` أعادت التهيئة إلى `(None, EMPTY)` وأنشأت زوجًا واحدًا؛
        // `send(self)` تستهلك `Sender` بالقيمة ولا يلمس `Receiver` الحقل `data` قبل `READY`.
        unsafe { *self.0.data.get() = Some(value); }
        self.0.state.store(READY, Ordering::Release);
    }
}

impl<T> Drop for Sender<'_, T> {
    fn drop(&mut self) {
        // إذا أُسقِط `Sender` دون `send()` ننقل الحالة `EMPTY -> CLOSED` لمنع تعليق حيّ (Livelock).
        let _ = self.0.state.compare_exchange(EMPTY, CLOSED, Ordering::Release, Ordering::Relaxed);
    }
}

impl<T> Receiver<'_, T> {
    fn recv(self) -> Result<T, RecvError> {
        loop {
            match self.0.state.load(Ordering::Acquire) {
                READY => {
                    // SAFETY: `Acquire` يؤسّس Happens-Before بعد `Release` في `Sender::send`،
                    // و`recv(self)` تستهلك `Receiver` فتضمن أخذًا حصريًا لمرة واحدة.
                    return Ok(unsafe { (*self.0.data.get()).take().expect("payload initialized") });
                }
                CLOSED => return Err(RecvError),
                _ => std::hint::spin_loop(),
            }
        }
    }
}

fn roundtrip(slot: &mut OneShotSlot<String>, msg: &str) -> String {
    let (tx, rx) = slot.split();
    thread::scope(|s| {
        s.spawn(move || tx.send(msg.to_string()));
        s.spawn(move || rx.recv()).join().unwrap().unwrap()
    })
}

fn main() {
    // جولتان متتاليتان عبر نفس الخانة لإثبات أمان إعادة التهيئة في `split()` بعد READY
    let mut slot = OneShotSlot::<String>::new();
    let r1 = roundtrip(&mut slot, "بيانات غير ذرّية منشورة بـ Release/Acquire");
    assert_eq!(r1, "بيانات غير ذرّية منشورة بـ Release/Acquire");
    assert_eq!(roundtrip(&mut slot, "جولة ثانية آمنة بعد READY"), "جولة ثانية آمنة بعد READY");
    println!("تم استلام الحمولة: {r1}");
    // تم استلام الحمولة: بيانات غير ذرّية منشورة بـ Release/Acquire

    // عقد الإغلاق CLOSED / RecvError ثم إعادة استخدام نفس الخانة بأمان
    let mut closed_slot = OneShotSlot::<String>::new();
    let (tx2, rx2) = closed_slot.split();
    drop(tx2);
    assert_eq!(rx2.recv(), Err(RecvError));
    assert_eq!(roundtrip(&mut closed_slot, "جولة ثانية آمنة بعد CLOSED"), "جولة ثانية آمنة بعد CLOSED");
}
```

- **لماذا نُعيد تهيئة `data` و `state` داخل `split(&mut self)` بـ `get_mut()` بدل الاكتفاء بـ `new()`؟**
  - **تعدّد الجولات:** تهيئة `new()` تُنفَّذ **مرة واحدة فقط** عند الإنشاء، بينما يمكن استدعاء `split(&mut self)` الآمنة **عدة مرات متتالية**؛ إذا لم تُعِد `split()` الحالة إلى `EMPTY` والبيانات إلى `None` في كل جولة، ستبقى `READY` أو `CLOSED` عالقة من الجولة السابقة فيتطابق المستقبِل مع حالة قديمة (سباق بيانات غير متزامن `UB` أو `Err(RecvError)` زائف).
  - **حصرية `&mut self`:** يثبت المترجم غياب أي `Sender` أو `Receiver` حيّ، لذا تمنح `UnsafeCell::get_mut()` و `AtomicU8::get_mut()` كتابةً عادية آمنة (بلا `unsafe` وبلا أي حاجز أو تعليمة ذرّية).
- **عقد الحالة `CLOSED` و `RecvError` في `OneShotSlot`:** الاكتفاء بعلم `AtomicBool` (`ready`) يخلق ثغرة **Livelock** إذا أُسقِط `Sender` بسبب خروج مبكر أو `panic!` دون استدعاء `send()`. استخدام `AtomicU8` بثلاث حالات (`EMPTY` → `READY` عند الإرسال، أو `EMPTY` → `CLOSED` في `Drop for Sender` عبر `compare_exchange`) يضمن أن يعود `Receiver::recv()` فورًا بـ `Err(RecvError)` دون تجميد الخيط.
- **لماذا `UnsafeCell<T>` إلزامية حتى مع وجود تزامن ذرّي؟** يفترض المترجم (`LLVM noalias`) أن أي قيمة خلف مرجع مشترك `&T` غير قابلة للتعديل ما لم تكن داخل `UnsafeCell<T>`؛ لذا فإن تحويل `&T` إلى `*mut T` والكتابة فيه دون `UnsafeCell` يسبّب **سلوكًا غير معرّف (UB)** فورًا (يلتقطه **Miri** تحت Stacked/Tree Borrows) حتى لو استعملت `Ordering::SeqCst`!
- **لماذا `T: Send` وليس `T: Sync` في `unsafe impl<T: Send> Sync for OneShotSlot<T>`؟** لأن `OneShotSlot<T>` ينقل ملكية `T` كاملة من خيط إلى آخر (`send` ثم `recv` بالاستهلاك) دون مشاركة `&T` بين خيطين في آنٍ واحد. أما لو أتاح `Receiver` استعارة `&T` لعدة خيوط معًا لوجب تشديد القيد إلى `T: Send + Sync`.

## فحص نماذج التزامن الشامل بـ `loom` (`#[cfg(loom)]`)

اختبارات `std::thread` على معالجات **x86-64** (نموذج TSO القوي) نادرًا ما تكشف أخطاء `Ordering::Relaxed` لأن المعالج لا يعيد ترتيب الكتابات (`Store-Store`) ولا القراءات (`Load-Load`) بنفس حدة **ARM64**. تحل أداة **[`loom`](https://docs.rs/loom/latest/loom/)** هذه الفجوة بمحاكاة نموذج الذاكرة الضعيف واستكشاف **كل التداخلات الممكنة بين الخيوط حتميًا** في أجزاء من الثانية.

```rust
// [أداة: loom] يُشغَّل عبر RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom
#[cfg(loom)]
use loom::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(loom))]
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(loom)]
use loom::{cell::UnsafeCell, sync::Arc, thread};
#[cfg(not(loom))]
use std::{cell::UnsafeCell, sync::Arc, thread};

#[cfg(loom)]
#[test]
#[should_panic]
fn loom_catches_relaxed_publication_bug() {
    loom::model(|| {
        let data = Arc::new(UnsafeCell::new(0u64));
        let ready = Arc::new(AtomicBool::new(false));

        let (d, r) = (Arc::clone(&data), Arc::clone(&ready));
        let producer = thread::spawn(move || {
            d.with_mut(|ptr| unsafe { *ptr = 42 });
            // ❌ Relaxed لا ينشئ Happens-Before: يكتشف loom سباق البيانات حتميًا ويطلق panic!
            r.store(true, Ordering::Relaxed);
        });

        if ready.load(Ordering::Relaxed) {
            let val = data.with_mut(|ptr| unsafe { *ptr });
            assert_eq!(val, 42);
        }
        producer.join().unwrap();
    });
}
```

- **مصدر الدالة `d.with_mut(...)`:** الدالة `with_mut` **ليست** جزءًا من `std::cell::UnsafeCell` القياسية (التي توفر `.get() -> *mut T` فقط)، بل هي واجهة **`loom::cell::UnsafeCell`** التي تُحيط كل قراءة وكتابة بتعقّب سببي لاكتشاف سباقات البيانات حتميًا. وفي [`examples/level-04-loom/src/lib.rs`](../examples/level-04-loom/src/lib.rs) نُغلّف `std::cell::UnsafeCell` بغلاف رقيق `sync::UnsafeCell` يوفر `with_mut` نفسها عند البناء خارج `cfg(loom)` ليبقى الكود واحدًا في الوضعين.
- **لماذا نُفرِد حزمة مستقلة لـ `loom` (`examples/level-04-loom`)؟** لأن حزمًا مثل `tokio` تضم بوابات داخلية `#[cfg(loom)]` تغيّر بناءها عند تمرير `RUSTFLAGS="--cfg loom"` على مستوى مساحة العمل؛ لذلك نعزل نماذج الذرّيات في [`examples/level-04-loom`](../examples/level-04-loom/src/lib.rs) ونشغّلها مباشرةً بالأمر:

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
