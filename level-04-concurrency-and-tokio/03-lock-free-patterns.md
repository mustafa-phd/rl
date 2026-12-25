# 4.3 الأنماط الخالية من الأقفال (`compare_exchange`, Spinlock, ABA)

البرمجة الخالية من الأقفال (Lock-Free) تستبدل القفل الشامل بعملية **المقارنة والاستبدال الذرّية (`CAS` — `compare_exchange`)**: تقرأ القيمة الحالية، تحسب القيمة الجديدة، وتطلب من المعالج استبدالها **فقط إن لم يغيّرها خيط آخر في هذه الأثناء**، وإلا تُعيد المحاولة.

**خريطة الدرس:** نبدأ بالنموذج الذهني لعملية المقارنة والاستبدال الذرّية (`CAS`)، ثم نبني عليها `atomic_max` والقفل الدوراني `SpinLock<T>`، ثم نعرض هرمية ضمانات التقدّم (`Wait-Free` / `Lock-Free` / `Obstruction-Free` / `Blocking`) ونكشف خطر `ABA` ونمط `Seqlock` الحاجز.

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
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => cur = actual, // خيط آخر عدّل القيمة → أعد المحاولة بالقيمة الفعلية
        }
    }
}

static PEAK: AtomicU64 = AtomicU64::new(0);
thread::scope(|s| {
    for v in [15u64, 92, 41, 77] {
        s.spawn(move || atomic_max(&PEAK, v));
    }
});
assert_eq!(PEAK.load(Ordering::Relaxed), 92);
println!("peak={}", PEAK.load(Ordering::Relaxed));
// peak=92
```

- **لماذا تُعدّ `atomic_max` خوارزمية `Lock-Free` حقيقية؟** لأن فشل `CAS` في خيط يعني حتمًا أن خيطًا آخر قد أنجز تقدّمًا فعليًا، فلا يمكن لتوقف خيط واحد أن يجمّد بقية الخيوط.
- **الفرق الجوهري مع `SpinLock<T>` التالي:** رغم استخدام الذرّيات، يظل `SpinLock<T>` خوارزمية **حاجزة (Blocking)**؛ فإذا أوقف نظام التشغيل الخيط المالك للقفل، تدور بقية الخيوط في انتظار `Release`.

### 2) قفل دوراني بنمط `TTAS` وحارس `RAII` (بـ `std` الآمن)

يعتمد نمط **TTAS (Test-And-Test-And-Set)** على خطوتين ذكيتين لتقليل ارتداد سطر الكاش (`Cache Line Bouncing`): يحاول الخيط حجز العلم الذرّي بـ `compare_exchange_weak(false, true, Acquire, Relaxed)`، وإذا كان القفل مشغولًا يدور على **قراءة `Relaxed` فقط** (تُبقي سطر الكاش في حالة `Shared` بين النوى) مع `std::hint::spin_loop()`. ثم يتكفّل حارس RAII (`SpinGuard<'a>`) بتحرير العلم بـ `Ordering::Release` تلقائيًا في `Drop` حتى عند `panic!`:

```rust
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;

struct TtasFlag(AtomicBool);
struct FlagGuard<'a>(&'a AtomicBool);
impl Drop for FlagGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl TtasFlag {
    const fn new() -> Self { Self(AtomicBool::new(false)) }

    fn lock(&self) -> FlagGuard<'_> {
        loop {
            let cas = self.0.compare_exchange_weak(
                false, true, Ordering::Acquire, Ordering::Relaxed,
            );
            if cas.is_ok() {
                return FlagGuard(&self.0);
            }
            while self.0.load(Ordering::Relaxed) {
                std::hint::spin_loop();
            }
        }
    }
}

let flag = TtasFlag::new();
let total = AtomicU64::new(0);
let (flag_ref, total_ref) = (&flag, &total);
thread::scope(|s| {
    for v in [15u64, 92, 41, 77] {
        s.spawn(move || {
            let _guard = flag_ref.lock();
            total_ref.store(total_ref.load(Ordering::Relaxed) + v, Ordering::Relaxed);
        });
    }
});
assert_eq!(total.load(Ordering::Acquire), 225);
println!("sum={}", total.load(Ordering::Acquire));
// sum=225
```

- **كيف نُغلّف بيانات غير ذرّية `T` داخل `SpinLock<T>` عام؟** في مساحة المستخدم استخدم `std::sync::Mutex<T>` (الذي ينام عبر النظام دون حرق CPU). أما لبناء `SpinLock<T>` مخصّص للنوى أو الأنظمة المدمجة فستحتاج إلى `UnsafeCell<T>`، وتصريح `unsafe impl<T: Send> Sync`، وعلامة `PhantomData<&'a mut T>` لمنع مشاركة حارس يحوي `T: !Sync` — وندرس إثبات سلامتها الكامل مع Miri في [7.1 الكود غير الآمن (`unsafe`) والمؤشرات الخام](../level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md).

### خطأ قريب (Near-Miss): مشاركة نوع `!Sync` (`Cell<u64>`) عبر مرجع مشترك (`E0277`)

ليست كل الأنواع القابلة للنقل (`Send`) صالحةً للمشاركة عبر مرجع مشترك `&T` بين عدة خيوط؛ فـ `Cell<u64>` يتيح تعديلًا داخليًا غير ذرّي يجعله `!Sync`. لاحظ كيف يرفض المترجم تمرير مرجع مشترك إليه إلى دالة تشترط `T: Sync`:

```rust
use std::cell::Cell;

fn require_sync<T: Sync>(_: &T) {}

// ❌ Cell<u64> يتيح تعديلًا داخليًا غير ذرّي؛ لذا فهو !Sync ويرفض المترجم مشاركة مرجعه بين الخيوط
let shared = Cell::new(0u64);
// خطأ ترجمة E0277: `Cell<u64>` cannot be shared between threads safely
require_sync(&shared);
```

**لماذا يفشل؟** رغم أن `Cell<u64>` يحقق `Send` (يمكن نقل ملكيته لخيط واحد آخر)، فإنه **`!Sync`** لأن تعديلاته غير ذرّية؛ مشاركة `&Cell<u64>` بين خيطين تسبّب سباق بيانات فوريًا، ولذلك يرفضها المترجم وقت الترجمة بخطأ `E0277`.

## هرمية ضمانات التقدّم (`Progress Guarantees`)

لا يكفي أن تخلو الشيفرة من `Mutex` حتى تسمّى «خالية من الأقفال». المعيار الحقيقي هو **ضمان التقدّم**: ماذا يحدث لبقية الخيوط لو أوقف نظام التشغيل خيطًا واحدًا في أسوأ لحظة (Preemption) أو تعثّر وتوقّف نهائيًا؟

تُرتَّب الخوارزميات المتزامنة في أربعة مستويات من الأقوى إلى الأضعف:

| الضمان | ماذا يضمن؟ | أمثلة |
| --- | --- | --- |
| **Wait-Free** | **كل خيط** ينهي عمليته في خطوات محدودة | `load`، `store`، `fetch_add` |
| **Lock-Free** | **خيط واحد على الأقل** يتقدّم دائمًا | حلقات `CAS` مثل `atomic_max` |
| **Obstruction-Free** | الخيط **المنفرد** ينهي عمليته بلا انتظار | طوابير متفائلة و **STM** و **DCSS** |
| **Blocking** | تعثّر خيط واحد يجمّد غيره للأبد | `Mutex`، `SpinLock`، و **`Seqlock`** |

التمييز الأدقّ — وموضع الخلط الأشهر — هو بين **Obstruction-Free** و **Blocking**:

- **متى تكون الخوارزمية `Obstruction-Free`؟** حين يعمل خيط **بمفرده** دون خيط آخر يتدخل بنشاط، يجب أن ينهي عمليته في عدد محدود من الخطوات؛ فهو يعيد المحاولة فقط إذا شاكسه خيط نشط في اللحظة نفسها (وقد يقعان في `Livelock` عند التنافس، لكن توقّف خيط آخر لا يعيقه أبدًا).
- **لماذا يندرج `SpinLock` و `Seqlock` ضمن `Blocking`؟** لأن خيطًا واحدًا متوقفًا أو مقتطعًا (Preempted) يترك موردًا في حالة «غير مكتملة» — قفلًا محجوزًا في `SpinLock` أو عدّادًا فرديًا في `Seqlock` — فتدور حتى القراءة المنفردة بلا أي تنافس إلى ما لا نهاية.

> **قاعدة ذهبية:** اختبار `Obstruction-Free` بسيط: أوقِف جميع الخيوط الأخرى في أسوأ سطر، ثم شغّل خيطًا واحدًا منفردًا. إن أنهى عمله في خطوات محدودة فهي `Obstruction-Free` على الأقل؛ وإن علِق يدور بانتظار خيط متوقّف فهي **حاجزة (`Blocking`)** حتى لو كُتبت بالذرّيات الخالصة.

## مقارنة: `compare_exchange` مقابل `compare_exchange_weak` وخطر ABA

| المفهوم | السلوك الدقيق | القاعدة الهندسية |
| --- | --- | --- |
| **`compare_exchange`** | لا يفشل إلا إذا تغيّرت القيمة فعلًا | استخدمه لعملية واحدة خارج حلقة |
| **`compare_exchange_weak`** | قد يفشل عارضًا (Spurious Failure) على ARM/LL-SC | **الأسرع داخل حلقة `while`** (مثل `atomic_max` و `try_update`) |
| **مشكلة ABA** | تتغير القيمة `A → B → A` فيظن CAS أنها لم تتغير! | خطيرة مع المؤشرات المعاد تدويرها في Heap؛ تُكتشف بـ **عدّاد إصدار (Tagged Pointer)**، بينما تمنع **Epoch-based Reclamation** أو **Hazard Pointers** إعادة تحرير العنوان وتخصيصه مبكرًا |

### تتبّع عملي لمشكلة ABA في مكدس Treiber (`Treiber Stack`)

لفهم كيف ينخدع `CAS` حين يُعاد استخدام نفس عنوان الذاكرة بعد تحريره، تتبّع خطوات التداخل بين خيطين على مكدس خالٍ من الأقفال في المخطط التالي ثم تفصيلها خطوةً بخطوة أدناه:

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

### نمط `Seqlock` (قراءة متفائلة — لكنها حاجزة `Blocking`)

تخيّل ساعة نظام أو لقطة إحداثيات صغيرة (`Copy`) تقرؤها مئات الخيوط باستمرار ولا يعدّلها الكاتب إلا نادرًا. مع `RwLock` يضطر كل قارئ إلى تعديل عدّاد القرّاء ذرّيًا، ما يسبّب ارتداد سطر الكاش (`Cache Line Bouncing`) بين النوى حتى لو لم يكتب أحد!

يعالج **`Seqlock`** هذه الكلفة بفكرة ذكية: يحتفظ بعدّاد تسلسل ذرّي `seq` يعمل كـ «راية حالة»:
- **عدد زوجي (`seq & 1 == 0`):** اللقطة مستقرة ومتسقة.
- **عدد فردي (`seq & 1 != 0`):** كاتب يعدّل البيانات الآن؛ انتظر حتى يعود العدّاد زوجيًا.

يقرأ القارئ `s1` (ويتحقق أنه زوجي)، ثم يقرأ الحقول **دون أي كتابة في الكاش**، ثم يقرأ `seq` مجددًا: إن بقي مساويًا لـ `s1` فاللقطة سليمة؛ وإلا يعيد المحاولة. وفي Rust الآمن، يجب أن تكون الحقول نفسها ذرّية (`AtomicU64`) لأن القراءة المتفائلة قد تتداخل مع كتابة متزامنة — ولو كانت الحقول غير ذرّية لوقع سباق بيانات (`Data Race UB`) حتى لو تجاهلنا النتيجة الممزّقة لاحقًا.

نبدأ أولًا ببنية `SeqPoint` وجانب **الكاتب (`write`)**: يحجز الكاتب القفل `writer_lock` لتسلسل الكتّاب، ثم يرفع `seq` بمقدار `1` ليصبح فرديًا، ويضع حاجز `fence(Ordering::Release)` قبل تحديث `x` و `y`، وأخيرًا يرفع `seq` إلى العدد الزوجي التالي بـ `Ordering::Release` لإعلان اكتمال اللقطة:

```rust
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering, fence},
};

struct SeqPoint {
    seq: AtomicU64,         // AtomicU64 يمنع التفاف ABA على الأنظمة 32-bit
    writer_lock: Mutex<()>, // يُسلسل الكتّاب في Rust الآمن لمنع إفساد `seq`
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

    fn write(&self, x: u64, y: u64) {
        let _guard = self.writer_lock.lock().unwrap();
        let s = self.seq.load(Ordering::Relaxed);
        self.seq.store(s.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release); // يفصل الوسم الفردي عن كتابة الحقول
        self.x.store(x, Ordering::Relaxed);
        self.y.store(y, Ordering::Relaxed);
        self.seq.store(s.wrapping_add(2), Ordering::Release); // ينشر اللقطة الزوجية
    }
}

let pt = SeqPoint::new(1, 10);
pt.write(42, 420);
assert_eq!(pt.seq.load(Ordering::Acquire), 2);
assert_eq!((pt.x.load(Ordering::Relaxed), pt.y.load(Ordering::Relaxed)), (42, 420));
```

أما جانب **القارئ المتفائل (`SeqPoint::read`)** فيعمل بحلقة تحقق خالية من أي كتابة في الكاش:
1. يقرأ `s1 = self.seq.load(Ordering::Acquire)`؛ فإن كان فرديًا (`s1 & 1 != 0`) فثمة كاتب نشط الآن، فيستدعي `std::hint::spin_loop()` ويعيد المحاولة.
2. يقرأ الحقلين `x` و `y` بـ `Ordering::Relaxed` دون تعديل أي عدّاد مشترك، ثم يضع حاجز `fence(Ordering::Acquire)` لمنع المعالج أو المترجم من تأخير قراءة الحقول لما بعد الفحص الثاني.
3. يفحص `self.seq.load(Ordering::Relaxed) == s1`؛ فإن تطابقا عاد بلقطة متّسقة تمامًا `(x, y)`، وإلا أعاد الدورة. نتحقق من ذلك تحت التزامن عبر `std::thread::scope`:

```rust
use std::sync::{Mutex, atomic::{AtomicU64, Ordering, fence}};

#[derive(Default)]
struct SeqPoint {
    seq: AtomicU64,
    writer_lock: Mutex<()>,
    x: AtomicU64,
    y: AtomicU64,
}
impl SeqPoint {
    fn write(&self, x: u64, y: u64) {
        let _guard = self.writer_lock.lock().unwrap();
        let s = self.seq.load(Ordering::Relaxed);
        self.seq.store(s.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        self.x.store(x, Ordering::Relaxed);
        self.y.store(y, Ordering::Relaxed);
        self.seq.store(s.wrapping_add(2), Ordering::Release);
    }
    fn read(&self) -> (u64, u64) {
        loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if s1 & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }
            let (x, y) = (self.x.load(Ordering::Relaxed), self.y.load(Ordering::Relaxed));
            fence(Ordering::Acquire); // يمنع إعادة ترتيب القراءات بعد فحص seq الثاني
            if self.seq.load(Ordering::Relaxed) == s1 {
                return (x, y);
            }
        }
    }
}
let pt = SeqPoint::default();
std::thread::scope(|s| {
    s.spawn(|| {
        for i in 1..=50 { pt.write(i, i * 10); }
    });
    let (x, y) = pt.read();
    assert_eq!(y, x * 10);
});
println!("seqlock={:?}", pt.read());
// seqlock=(50, 500)
```

الآن نطبّق **اختبار الخيط المنفرد** على `SeqPoint::read`:

- **لماذا `Seqlock` حاجز (`Blocking`) وليس `Obstruction-Free`؟** افترض أن الكاتب نفّذ `seq.store(s + 1)` فأصبح العدّاد **فرديًا**، ثم أوقفه مجدول النظام (Preemption) أو انهار قبل تنفيذ `seq.store(s + 2)`. الآن حتى لو عمل قارئ **واحد منفرد** بلا أي تنافس، سيبقى عالقًا في شرط `if s1 & 1 != 0` يدور للأبد! وهذا ينقض تعريف `Obstruction-Free` مباشرةً.
- **كيف تحميه النوى والأنظمة الفورية (`Kernel / Real-Time`)؟** في نواة Linux مثلًا يعطّل الكاتب المقاطعات والاقتطاع (`write_seqlock_irqsave`) طوال نافذة الكتابة القصيرة حتى يستحيل إيقافه بينما `seq` فردي. أمّا في مساحة المستخدم (`User-space`) حيث لا تملك تعطيل الاقتطاع، فإذا احتجت ضمان تقدّم حقيقي للقرّاء استخدم **`RCU`** أو **لقطات مزدوجة المخزن (`Wait-Free Snapshots`)** بدلًا منه.
- **قيود تشغيلية إضافية:** يجب تسلسل الكتّاب عبر `writer_lock` (أو `&mut self` لكاتب وحيد) وإلا أفسد كاتبان متزامنان زوجية `seq`؛ ونستخدم `AtomicU64` لمنع التفاف `AtomicUsize` على 32-bit؛ كما قد يعاني القارئ من **مجاعة (`Starvation`)** إذا تدفقت الكتابات بلا توقف.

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

let balance = AtomicU64::new(100);
let successes: usize = thread::scope(|s| {
    let hs: Vec<_> = (0..4).map(|_| s.spawn(|| try_debit(&balance, 30))).collect();
    hs.into_iter().map(|h| h.join().unwrap()).filter(|&ok| ok).count()
});
assert_eq!(successes, 3);
assert_eq!(balance.load(Ordering::Relaxed), 10);
println!("successes={successes}, remaining={}", balance.load(Ordering::Relaxed));
// successes=3, remaining=10
```

</details>

- **حزمة عملية (`loom`):** جرّب `BoundedCounter` و `oneshot` مع فحص التداخلات الشامل في [`examples/level-04-loom/`](../examples/level-04-loom/) عبر `cargo test --locked --manifest-path examples/Cargo.toml -p level-04-loom` و `RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `BoundedCounter::try_increment` عبر حلقة `compare_exchange_weak` (تعتمد الحزمة على `tokio` افتراضيًا، وتفعّل `loom = "0.7"` اختياريًا تحت `cfg(loom)`) في [`ex-04-atomics/src/lib.rs`](../exercises/ex-04-atomics/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics`.

---

- ميّز بين **Wait-Free** و **Lock-Free** و **Obstruction-Free** و **Blocking**: حلقة `compare_exchange_weak` (و `try_update`) خالية من الأقفال، بينما **`SpinLock` و `Seqlock` حاجزان (`Blocking`)** لأن توقّف خيط واحد يجمّد غيره.
- احذر من مشكلة **ABA** في الهياكل القائمة على المؤشرات (مثل Treiber Stack)، واستخدم عدّاد إصدار أو Epoch Reclamation / Hazard Pointers، ولا تستخدم **`Seqlock`** حيث يمكن اقتطاع الكاتب إلا مع تعطيل الاقتطاع في النواة أو استبداله بـ `RCU`/لقطات `Wait-Free`.
- لا تستخدم `SpinLock` في User-space بدل `Mutex` إلا بعد قياس حقيقي؛ فالتنافس العالي أو Preemption يحرق المعالج.

**المصادر:** [Rust Atomics and Locks (Ch. 4، Ch. 6–7)](https://mara.nl/atomics/foreword.html)، [Rust for Rustaceans](https://rust-for-rustaceans.com/) | **السابق:** [4.2 الذرّيات وترتيب الذاكرة](02-atomics-and-memory-ordering.md) | **التالي:** [4.4 داخليات Future/Pin والمنفّذات](04-async-internals-pin-and-executors.md) | **الدليل:** [دليل المستوى](./README.md)
