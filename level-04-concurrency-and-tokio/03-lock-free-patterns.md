# 4.3 الأنماط الخالية من الأقفال (`compare_exchange`, Spinlock, ABA)

البرمجة الخالية من الأقفال (Lock-Free) تستبدل القفل الشامل بعملية **المقارنة والاستبدال الذرّية (`CAS` — `compare_exchange`)**: تقرأ القيمة الحالية، تحسب القيمة الجديدة، وتطلب من المعالج استبدالها **فقط إن لم يغيّرها خيط آخر في هذه الأثناء**، وإلا تُعيد المحاولة.

**خريطة الدرس:** نبدأ بالنموذج الذهني لعملية المقارنة والاستبدال الذرّية (`CAS`)، ثم نبني عليها المثال العملي لـ `atomic_max` والقفل الدوراني `SpinLock<T>`، ثم نعرض هرمية ضمانات التقدّم (`Wait-Free` / `Lock-Free` / `Obstruction-Free`) ونكشف خطر `ABA` وطرق صدّه.

## كيف تعمل عملية المقارنة والاستبدال (`CAS`)؟

تأخذ الدالة **`compare_exchange(expected, new, success, failure)`** قيمتين: القيمة التي *تتوقع* وجودها الآن في الذاكرة (`expected`)، والقيمة الجديدة التي تريد كتابتها (`new`). إذا تطابقت الذاكرة مع `expected` ينفّذ المعالج الاستبدال ذرّيًا ويعيد `Ok(prev)`؛ وإلا يرفض الكتابة ويعيد `Err(actual)` محمّلةً بالقيمة الفعلية الحالية لتعيد المحاولة بها دون قراءة إضافية:

```rust
use std::sync::atomic::{AtomicU64, Ordering};

let state = AtomicU64::new(1);
assert_eq!(state.compare_exchange(1, 2, Ordering::SeqCst, Ordering::SeqCst), Ok(1));
assert_eq!(state.compare_exchange(1, 3, Ordering::SeqCst, Ordering::SeqCst), Err(2));
```

عند وضع `CAS` داخل حلقة إعادة محاولة، نفضّل **`compare_exchange_weak`** لأنها أسرع على معماريات `LL/SC` مثل ARM64 (حيث تسمح بفشل عارض `Spurious Failure` تتولى الحلقة إعادته تلقائيًا). ولأن فشل `CAS` الحقيقي يعني أن خيطًا آخر قد عدّل القيمة بنجاح، فإن الخوارزمية المبنية على حلقة `CAS` الخالصة تُعدّ **`Lock-Free`** حقيقية (لا يجمّد توقف خيط واحد بقية الخيوط)، بخلاف القفل الدوراني **`SpinLock<T>`** الذي يظل حاجزًا (`Blocking`).

## مثال عملي

### 1) تحديث خالٍ من الأقفال عبر حلقة `CAS` (`atomic_max`)

نطبّق حلقة `compare_exchange_weak` لحساب أكبر قيمة متزامنة عبر عدة خيوط دون أقفال:

```rust
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

// تحديث خالٍ من الأقفال (Lock-Free) لحساب "أكبر قيمة" عبر حلقة CAS (fetch_max يدويًا للتوضيح)
fn atomic_max(target: &AtomicU64, candidate: u64) {
    let mut cur = target.load(Ordering::Relaxed);
    while candidate > cur {
        // compare_exchange_weak أسرع داخل الحلقات على ARM (تسمح بفشل عارض Spurious)
        match target.compare_exchange_weak(
            cur,
            candidate,
            Ordering::Relaxed, // ترتيب عند النجاح
            Ordering::Relaxed, // ترتيب عند الفشل
        ) {
            Ok(_) => break,
            Err(actual) => cur = actual, // خيط آخر عدّل القيمة → أعد المحاولة بالقيمة الفعلية
        }
    }
}

fn main() {
    static PEAK: AtomicU64 = AtomicU64::new(0);
    thread::scope(|s| {
        for v in [15u64, 92, 41, 77] {
            s.spawn(move || atomic_max(&PEAK, v));
        }
    });
    assert_eq!(PEAK.load(Ordering::Relaxed), 92);
    println!("peak={}", PEAK.load(Ordering::Relaxed));
}
// peak=92
```

- **`target.compare_exchange_weak(cur, candidate, success, failure) -> Result<u64, u64>`:** تُعيد `Ok(prev)` عند نجاح الاستبدال الذرّي أو `Err(actual)` بالقيمة الفعلية الحالية في الذاكرة لتحديث `cur` فورًا دون قراءة `load` إضافية.
- **لماذا تُعدّ `atomic_max` خوارزمية `Lock-Free` حقيقية؟** لأن فشل `CAS` في خيط يعني حتمًا أن خيطًا آخر قد أنجز تقدّمًا فعليًا، فلا يمكن لتوقف خيط واحد أن يجمّد بقية الخيوط.
- **الفرق الجوهري مع `SpinLock<T>` التالي:** رغم استخدام الذرّيات، يظل `SpinLock<T>` خوارزمية **حاجزة (Blocking)**؛ فإذا أوقف نظام التشغيل الخيط المالك للقفل، تدور بقية الخيوط في انتظار `Release`.

### 2) قفل دوراني بنمط `TTAS` وحارس `RAII` (`SpinLock<T>`)

يعتمد **`SpinLock<T>`** على الدوران بقراءة `Relaxed` (`TTAS`) لتقليل `Cache Line Bouncing` وحارس `SpinGuard` يضمن تحرير القفل بـ `Ordering::Release` حتى عند `panic!`. قبل قراءة التنفيذ، لاحظ أربع لبنات صياغية تضمن سلامة الذاكرة في هذا البناء:

- **`unsafe impl<T: Send> Sync for SpinLock<T> {}`:** لأن `SpinLock<T>` يحوي `UnsafeCell<T>` (وهو `!Sync` افتراضيًا)، يمنع المترجم مشاركته بين الخيوط؛ كتابة `unsafe impl` إقرار صريح من المبرمج بأن القفل الذرّي يضمن الوصول الحصري متى كان `T: Send`.
- **`_marker: PhantomData<&'a mut T>` في `SpinGuard<'a, T>`:** لأن `SpinLock<T>` يطبّق `Sync` لكل `T: Send`، فاحتواء الحارس على `&'a SpinLock<T>` فقط يجعل المترجم يولّد `Sync` تلقائيًا حتى لو كان `T: !Sync` (مثل `RefCell<i32>`). إضافة `PhantomData<&'a mut T>` تُلزم المترجم بأن يبقى الحارس `Send` متى كان `T: Send` ولا يصبح `Sync` إلا عندما `T: Sync` — مطابقًا لـ `std::sync::MutexGuard`.
- **`struct SpinGuard<'a, T>` و `fn lock(&self) -> SpinGuard<'_, T>`:** العمر المجهول `'_` في ناتج `lock` يربط مدة حياة الحارس بعمر استعارة `&self` للقفل، بحيث يستحيل أن يعيش الحارس بعد إسقاط `SpinLock`.
- **`impl<T> Deref for SpinGuard<'_, T>` و `type Target = T;`:** `Target` نوع مرتبط (`Associated Type`) يحدّد النوع الذي ينكشف عند فك المرجع `*guard`؛ و `unsafe { &mut *self.lock.value.get() }` يحوّل المؤشّر الخام `*mut T` العائد من `UnsafeCell::get()` إلى مرجع حصري `&mut T` محمي بعمر `&mut self`.

```rust
use std::cell::UnsafeCell;
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

struct SpinLock<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: القفل الحصري يضمن أن خيطًا واحدًا فقط يصل إلى `T` في أي لحظة،
// ويكفي `T: Send` لنقل الوصول الحصري بين الخيوط بأمان.
unsafe impl<T: Send> Sync for SpinLock<T> {}

struct SpinGuard<'a, T> {
    lock: &'a SpinLock<T>,
    _marker: PhantomData<&'a mut T>,
}

impl<T> SpinLock<T> {
    const fn new(value: T) -> Self {
        Self { locked: AtomicBool::new(false), value: UnsafeCell::new(value) }
    }
    fn lock(&self) -> SpinGuard<'_, T> {
        loop {
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return SpinGuard { lock: self, _marker: PhantomData };
            }
            // الدوران على قراءة فقط (Relaxed) يُبقي سطر الكاش في حالة Shared ويقلّل Cache Line Bouncing
            while self.locked.load(Ordering::Relaxed) {
                std::hint::spin_loop();
            }
        }
    }
}

impl<T> Deref for SpinGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: وجود الحارس يثبت امتلاك القفل حصريًا لهذا الخيط.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: وجود الحارس يثبت امتلاك القفل حصريًا، و `&mut self` يمنع الترادف.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    fn drop(&mut self) {
        // يُحرَّر القفل تلقائيًا بـ Release حتى لو حدث panic! أثناء التفاف المكدس (Unwinding)
        self.lock.locked.store(false, Ordering::Release);
    }
}

fn main() {
    let total = SpinLock::new(0u64);
    thread::scope(|s| {
        for v in [15u64, 92, 41, 77] {
            let total_ref = &total;
            s.spawn(move || { *total_ref.lock() += v; });
        }
    });
    let sum = *total.lock();
    assert_eq!(sum, 225);
    println!("sum={sum}");
}
// sum=225
```

### خطأ قريب (Near-Miss): مشاركة `&SpinGuard<'_, Cell<u64>>` عبر الخيوط (`E0277`)

```rust
use std::cell::{Cell, UnsafeCell};
use std::marker::PhantomData;
use std::sync::atomic::AtomicBool;

struct SpinLock<T> { locked: AtomicBool, value: UnsafeCell<T> }
unsafe impl<T: Send> Sync for SpinLock<T> {}
struct SpinGuard<'a, T> { lock: &'a SpinLock<T>, _marker: PhantomData<&'a mut T> }

fn require_sync<T: Sync>(_: &T) {}

// ❌ تمرير &SpinGuard<'_, Cell<u64>> إلى دالة تتطلب Sync رغم أن Cell<u64> هو !Sync
fn main() {
    let lock = SpinLock { locked: AtomicBool::new(true), value: UnsafeCell::new(Cell::new(0u64)) };
    let guard = SpinGuard { lock: &lock, _marker: PhantomData };
    // خطأ ترجمة E0277: `Cell<u64>` cannot be shared between threads safely
    require_sync(&guard);
}
```

**لماذا يفشل؟** رغم أن `SpinLock<Cell<u64>>` يطبّق `Sync` (لأن `Cell<u64>: Send`)، فإن وجود `_marker: PhantomData<&'a mut T>` داخل `SpinGuard<'a, T>` يُسقط سمة `Sync` عن الحارس متى كان `T: !Sync`، فيرفض المترجم مشاركة `&guard` بين الخيوط بخطأ `E0277` (`Cell<u64>` cannot be shared between threads safely) ويمنع سباق البيانات عبر `Deref`.

## هرمية ضمانات التقدّم (`Progress Guarantees`)

| الضمان | الشرط الدقيق | أمثلة عملية |
| --- | --- | --- |
| **Wait-Free** (خالٍ من الانتظار) | **كل خيط** يُنهي عمليته في عدد محدود من الخطوات بغض النظر عن بقية الخيوط | `load` / `store` / `fetch_add` الذرّية المفردة |
| **Lock-Free** (خالٍ من الأقفال) | **خيط واحد على الأقل** يُحرز تقدمًا في النظام ككل خلال عدد محدود من الخطوات حتى لو أُوقف غيره | حلقات `compare_exchange_weak` (`atomic_max`، `try_update`) |
| **Obstruction-Free** (خالٍ من الإعاقة) | يُنهي الخيط عمليته في عدد محدود من الخطوات إذا عمل **معزولًا** دون تنافس، لكنه قد يدخل **Livelock** عند التداخل المتزامن | قرّاء `Seqlock` المتفائلون (`SeqPoint::read` أدناه يعيد المحاولة إذا تداخل كاتب نشط) |
| **Blocking** (حاجز / مُقفِل) | توقّف خيط واحد (Preemption أو تعثّر) قد يُجمّد تقدم جميع الخيوط الأخرى | `Mutex`، `RwLock`، و **`SpinLock` (حاجز وليس Lock-Free!)** |

> **تحذير مهم:** بناء **`SpinLock`** بالذرّيات لا يجعله خاليًا من الأقفال! إذا أُوقف الخيط الممسك بالحارس فستدور بقية الخيوط بلا تقدم. كما أن استخدام TTAS (قراءة `Relaxed` قبل CAS) يقلّل إبطال الكاش مقارنةً بـ TAS (`swap` المتكرر)، وحارس RAII (`Drop`) يمنع بقاء القفل مقفلًا للأبد عند حدوث `panic!`.

## مقارنة: `compare_exchange` مقابل `compare_exchange_weak` وخطر ABA

| المفهوم | السلوك الدقيق | القاعدة الهندسية |
| --- | --- | --- |
| **`compare_exchange`** | لا يفشل إلا إذا تغيّرت القيمة فعلًا | استخدمه لعملية واحدة خارج حلقة |
| **`compare_exchange_weak`** | قد يفشل عارضًا (Spurious Failure) على ARM/LL-SC | **الأسرع داخل حلقة `while`** (مثل `atomic_max` و `try_update`) |
| **مشكلة ABA** | تتغير القيمة `A → B → A` فيظن CAS أنها لم تتغير! | خطيرة مع المؤشرات المعاد تدويرها في Heap؛ تُكتشف بـ **عدّاد إصدار (Tagged Pointer)**، بينما تمنع **Epoch-based Reclamation** أو **Hazard Pointers** إعادة تحرير العنوان وتخصيصه مبكرًا |

### تتبّع عملي لمشكلة ABA في مكدس Treiber (`Treiber Stack`)

```text
الحالة الأولية:    head ──► [A] ──► [B] ──► [C]
  1) الخيط 1 يقرأ head=A و A.next=B، ثم يتوقف (Preempted) قبل CAS(head, A, B).
  2) الخيط 2 يسحب A و B ويحرّرهما، ثم يعيد تخصيص العنوان A ويدفعه:
                   head ──► [A (جديدة)] ──► [C]    ([B] محرَّرة!)
  3) الخيط 1 يستأنف: CAS(head, A, B) ينجح خطأً ──► head ──► [B] (Use-After-Free!)
```

افترض مكدسًا خاليًا من الأقفال حالته الأولية `head → A → B → C`:
1. **الخيط 1** يبدأ `pop()`: يقرأ `head = A` ثم يقرأ `A.next = B`، لكنه يتوقف مؤقتًا (Preempted) قبل تنفيذ `CAS(head, A, B)`.
2. **الخيط 2** يسحب `A` ويسحب `B` (فيصبح `head → C`)، ثم يحرّر `A` و `B`؛ بعد ذلك يخصّص عقدة جديدة يعيد المخصِّص فيها استخدام **نفس العنوان `A`**، ويضبط `A.next = C` ويدفعها فتصبح الحالة `head → A → C`.
3. **الخيط 1** يستأنف وينفّذ `CAS(head, A, B)`: يرى أن `head == A` فينجح `CAS` ويضبط **`head = B`** — وهو عنوان محرَّر (**Use-After-Free**) أو مخصَّص لبيانات أخرى!
4. **كيف نمنعها؟** إمّا بإرفاق عدّاد إصدار مع المؤشر (**Tagged Pointer / Double-Width CAS**) ليفشل `CAS` عند تغيّر الإصدار، أو بتأجيل تحرير العقد عبر **Epoch-based Reclamation** (`crossbeam-epoch`) أو **Hazard Pointers** ما دام أي خيط يحمل مؤشرًا إليها.
   - **قيود `Tagged Pointer` على العتاد الحديث:** حشر عدّاد الإصدار في البتّات العليا غير المستخدمة من المؤشر يفترض عنونة افتراضية من 48 بت (4-level paging)، وهو افتراض **ينكسر مع العنونة ذات 5 مستويات (`5-level paging / LA57` — 57 بت)** ما لم تتوفر وتُفعَّل آليات إخفاء العناوين العتادية مثل **ARM TBI (Top Byte Ignore)** أو **Intel LAM (Linear Address Masking)** (كما يتطلب عناية بقواعد Strict Provenance).
   - **بديل `Double-Width CAS` الأكثر متانة:** لعدّاد إصدار واسع استخدم المقارنة والاستبدال مضاعفة العرض عبر تعليمة **`cmpxchg16b`** على x86-64 و **`CASP`** على ARMv8.1 LSE، حيث يُقارَن ويُستبدل زوج `(مؤشر 64-بت، عدّاد إصدار 64-بت)` في عملية ذرّية واحدة.

### نمط `Seqlock` (قراءة متفائلة بلا أقفال للبيانات الصغيرة `Copy`)

للبيانات الصغيرة المنسوخة (`Copy`) التي تُقرأ كثيرًا ونادرًا ما تُعدَّل (مثل طوابع الوقت أو لقطات الإعدادات)، يسمح **`Seqlock`** للقراء بالقراءة دون حجز أي قفل ودون الكتابة في سطر الكاش: يحمل عدّاد تسلسل ذرّي `seq` (**زوجي** = لقطة متسقة، **فردي** = كتابة جارية). في Rust الآمن، يجب أن تكون حقول الحمولة نفسها **ذرّية** (`AtomicU64`) لتجنّب سباق البيانات (Data Race UB) عند تداخل قراءة متفائلة مع كتابة متزامنة:

```rust
use std::sync::atomic::{fence, AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;

struct SeqPoint {
    seq: AtomicU64,         // AtomicU64 بدل AtomicUsize لمنع التفاف ABA النظري على 32-bit
    writer_lock: Mutex<()>, // يُسلسل الكتّاب في Rust الآمن لمنع إفساد `seq` عند الاستدعاء المتزامن
    x: AtomicU64,
    y: AtomicU64,
}

impl SeqPoint {
    const fn new(x: u64, y: u64) -> Self {
        Self {
            seq: AtomicU64::new(0),
            writer_lock: Mutex::new(()),
            x: AtomicU64::new(x),
            y: AtomicU64::new(y),
        }
    }
    // يفرض تسلسل الكتّاب عبر `writer_lock` (أو عبر `&mut self` في تصميم كاتب وحيد مفصول)
    fn write(&self, x: u64, y: u64) {
        let _guard = self.writer_lock.lock().unwrap();
        let s = self.seq.load(Ordering::Relaxed);
        self.seq.store(s.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release); // يفصل وسم البداية الفردي عن كتابة الحقول
        self.x.store(x, Ordering::Relaxed);
        self.y.store(y, Ordering::Relaxed);
        self.seq.store(s.wrapping_add(2), Ordering::Release); // ينشر اللقطة الزوجية المتسقة
    }
    fn read(&self) -> (u64, u64) {
        loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if s1 & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }
            let x = self.x.load(Ordering::Relaxed);
            let y = self.y.load(Ordering::Relaxed);
            fence(Ordering::Acquire); // يمنع إعادة ترتيب القراءات بعد فحص seq الثاني
            if self.seq.load(Ordering::Relaxed) == s1 {
                return (x, y);
            }
        }
    }
}

fn main() {
    let pt = SeqPoint::new(1, 10);
    thread::scope(|s| {
        s.spawn(|| {
            for i in 2..=50 {
                pt.write(i, i * 10);
            }
        });
        let (x, y) = pt.read();
        assert_eq!(y, x * 10); // دائمًا لقطة متسقة بلا أي تمزّق
    });
    assert_eq!(pt.read(), (50, 500));
    println!("seqlock={:?}", pt.read());
}
// seqlock=(50, 500)
```

- **أمان الكاتب وحجم العدّاد وخطر مجاعة القارئ في `Seqlock`:**
  - **فرض كاتب واحد في Rust الآمن:** لو قبلت `write(&self, ...)` دون قفل داخلي (`Mutex<()>`) أو دون فصل الكاتب بمرجع حصري (`&mut self`)، لأتاح المترجم استدعاء `write` من خيطين معًا وإفساد `seq` (فيصبح زوجيًا أثناء كتابة جارية فتقرأ الخيوط لقطة ممزّقة).
  - **لماذا `AtomicU64` لـ `seq` بدل `AtomicUsize`؟** على المعماريات ذات 32 بت، قد يلتف `AtomicUsize` بعد $2^{31}$ كتابة أثناء توقّف طويل لقارئ فيطابق `s1` خطأً (**التفاف ABA نظري**)، بينما يجعل `AtomicU64` ($2^{63}$ دورة) الالتفاف مستحيلًا عمليًا.
  - **القارئ ليس Wait-Free:** تحت معدل كتابة كثيف ومستمر، قد يعيد القارئ المحاولة إلى ما لا نهاية (**Livelock / Starvation — مجاعة القارئ**)؛ لذلك يقتصر `Seqlock` على الأحمال ذات القراءة الكثيفة والكتابة النادرة.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي فصل `load()` عن `store()`؟** قراءة قيمة ثم فحصها ثم كتابتها بعمليتين منفصلتين تخلق ثغرة **TOCTOU** (قد يغيّر خيط آخر القيمة بين القراءة والكتابة)؛ حلقة CAS تضمن أن التعديل لا يثبت إلا إذا بقيت القيمة كما قرأتها.
- **متى يكون `SpinLock` كارثة؟** إذا حجز خيط الـ `SpinLock` ثم أوقفه مجدول نظام التشغيل (Preemption)، ستظل بقية النوى تدور بـ 100% CPU بلا فائدة! لذلك في User-space استخدم `std::sync::Mutex` (الذي ينام عبر بدائيات النظام مثل `futex` على Linux)، واحصر `SpinLock` في النواة أو أقسام حرجة مدتها بضع نانوثوانٍ فقط.
- **ملاحظة (MSRV وترجمة العتاد):** لتحديثات الأرقام المشروطة وفّرت المكتبة القياسية **`Atomic*::try_update`** (استقرّت في **Rust 1.95.0**، وأُهمِلت سابقتها **`fetch_update`** في **Rust 1.99.0**) لتشغيل حلقة CAS داخليًا بأمان؛ أمّا **`fetch_max`** و **`fetch_min`** فتُترجَمان عبر تعليمة LLVM `atomicrmw` إلى تعليمة عتادية مفردة (**`LDUMAX`** على **ARMv8.1 LSE**) مقابل **حلقة CAS** على **x86-64** لعدم وجود تعليمة ذرّية أصلية لـ `max` هناك.

## خطأ شائع

> **الخطأ:** افتراض أن الخوارزمية الخالية من الأقفال (Lock-Free) أسرع دائمًا من `Mutex`.
> **التصحيح:** تحت التنافس الشديد (High Contention)، تفشل حلقات CAS مرارًا وتغرق ناقل الكاش (Cache Coherency Traffic)، فتكون أبطأ من `Mutex`؛ قِس دائمًا تحت الحمل الحقيقي.

## توقّع النتيجة

ما قيمة `x` بعد تنفيذ `try_update` عند تمرير قيمة أولية `10`؟

```rust
use std::sync::atomic::{AtomicU64, Ordering};

let x = AtomicU64::new(10);
let res = x.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
    (v >= 5).then_some(v - 5)
});
println!("res={res:?}, now={}", x.load(Ordering::Relaxed));
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`res=Ok(10), now=5`**.
إذا أعادت الدالة المغلقة `Some(new)` تحاول `try_update` تثبيته عبر CAS وتُرجع `Ok(old)`؛ وإذا أعادت `None` تتوقف فورًا وتُرجع `Err(current)`.

</details>

## تحدي

اكتب دالة `try_debit(balance: &AtomicU64, amount: u64) -> bool` تسحب `amount` من الرصيد بأمان خالٍ من الأقفال باستخدام `try_update` بحيث لا ينخفض الرصيد تحت الصفر أبدًا حتى مع 4 خيوط متزامنة، واختبرها برصيد `100` و 4 خيوط يسحب كل منها `30` (ينجح 3 فقط ويبقى `10`).

<details>
<summary>الحل المقترح</summary>

```rust
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

fn try_debit(balance: &AtomicU64, amount: u64) -> bool {
    balance
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| cur.checked_sub(amount))
        .is_ok()
}

fn main() {
    let balance = AtomicU64::new(100);
    let successes: usize = thread::scope(|s| {
        let hs: Vec<_> = (0..4).map(|_| s.spawn(|| try_debit(&balance, 30))).collect();
        hs.into_iter().map(|h| h.join().unwrap()).filter(|&ok| ok).count()
    });
    assert_eq!(successes, 3);
    assert_eq!(balance.load(Ordering::Relaxed), 10);
    println!("successes={successes}, remaining={}", balance.load(Ordering::Relaxed));
}
// successes=3, remaining=10
```

</details>

- **حزمة عملية (`loom`):** جرّب `BoundedCounter` و `oneshot` مع فحص التداخلات الشامل في [`examples/level-04-loom/`](../examples/level-04-loom/) عبر `cargo test --locked --manifest-path examples/Cargo.toml -p level-04-loom` و `RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `BoundedCounter::try_increment` عبر حلقة `compare_exchange_weak` (صفر تبعيات افتراضيًا، مع `loom = "0.7"` اختياريًا تحت `cfg(loom)`) في [`ex-04-atomics/src/lib.rs`](../exercises/ex-04-atomics/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics`.

---

- ميّز بين **Wait-Free** و **Lock-Free** و **Blocking**: حلقة `compare_exchange_weak` (و `try_update`) خالية من الأقفال، بينما **`SpinLock` حاجز (Blocking)** حتى مع TTAS وحارس RAII (`Drop`).
- احذر من مشكلة **ABA** في الهياكل القائمة على المؤشرات (مثل Treiber Stack)، واستخدم عدّاد إصدار أو Epoch Reclamation / Hazard Pointers، واستفد من **`Seqlock`** للقراءة المتفائلة للبيانات الصغيرة `Copy`.
- لا تستخدم `SpinLock` في User-space بدل `Mutex` إلا بعد قياس حقيقي؛ فالتنافس العالي أو Preemption يحرق المعالج.

**المصادر:** [Rust Atomics and Locks (Ch. 4، Ch. 6–7)](https://mara.nl/atomics/foreword.html)، [Rust for Rustaceans](https://rust-for-rustaceans.com/) | **السابق:** [4.2 الذرّيات وترتيب الذاكرة](02-atomics-and-memory-ordering.md) | **التالي:** [4.4 داخليات Future/Pin والمنفّذات](04-async-internals-pin-and-executors.md) | **الدليل:** [دليل المستوى](./README.md)
