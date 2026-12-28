# 4.3 الأنماط الخالية من الأقفال (`CAS`, ABA, و `SpinLock`)

**إذا توقّف خيط واحد وهو ممسك بقفل `Mutex`، يتجمد كل خيط ينتظره.** تستبدل البرمجة الخالية من الأقفال (`Lock-Free`) القفل الشامل بعملية **المقارنة والاستبدال الذرّية (`CAS`)**: تقرأ القيمة، تحسب الجديدة، وتثبّتها فقط إن لم يغيّرها أحد في الأثناء.

**خريطة الدرس:** نبدأ بعملية `CAS` وحلقة `atomic_max` بأسلوب الخطوات الأربع، ثم نرتّب ضمانات التقدّم، ثم نشرح مشكلة تغيّر القيمة وعودتها (**`ABA`**) مع **كود عملي قصير لحلّها بعدّاد إصدار**، ونختم بقسم متقدم اختياري للقفل الدوراني `SpinLock` ونمط `Seqlock` وحدود `loom`.

---

## 1. المقارنة والاستبدال الذرّية (`CAS`) وحلقة `atomic_max`

**المشكلة في جملة:** كيف تحدّث عدة خيوط أكبر قيمة مسجّلة في الذاكرة دون قفل ودون أن تمحو قيمة قديمة قيمةً أحدث؟

**تشبيه حسي واضح:** تخيّل لوحة رقم قياسي في سباق جري تعرض الآن `40`. يصل عدّاء سجّل `92`، فيقول للوحة: «إن كان الرقم ما زال `40`، استبدليه بـ `92`». إن سبقه عدّاء آخر وكتب `77`، ترفض اللوحة وتريه `77` فيعيد المحاولة فورًا مع `92 > 77` وينجح.

**كود قصير:**

```rust
use std::sync::atomic::{AtomicU64, Ordering};
fn atomic_max(target: &AtomicU64, candidate: u64) {
    let mut cur = target.load(Ordering::Relaxed);
    while candidate > cur {
        match target.compare_exchange_weak(cur, candidate, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}
let peak = AtomicU64::new(0);
for v in [15u64, 92, 41, 77] {
    atomic_max(&peak, v);
}
println!("peak={}", peak.load(Ordering::Relaxed)); // peak=92
```

**ما يحدث خطوة خطوة:**
1. تقرأ الدالة القيمة الحالية `cur`، وتخرج فورًا إذا لم تكن `candidate` أكبر منها.
2. تستدعي `compare_exchange_weak(cur, candidate, ...)`؛ فإذا تطابقت الذاكرة مع `cur` تُكتب `candidate` ذرّيًا وتنتهي الحلقة.
3. إذا غيّر خيط آخر القيمة (أو حدث فشل عارض على ARM64)، تعيد `Err(actual)` فتحدّث `cur` وتعيد المقارنة.
4. لاحظ أن فشل `CAS` الحقيقي يعني أن خيطًا آخر نجح فعلًا؛ لذلك لا يجمّد توقّف خيط واحد بقية الخيوط.

> **تسهيل قياسي:** لتحديثات الأرقام المشروطة وفّرت Rust 1.95 الدالة `Atomic*::try_update` (التي تشغّل حلقة `CAS` داخليًا بأمان) بدل `fetch_update` المُهمَلة في 1.99، كما تتوفّر `fetch_max` و `fetch_min` مباشرةً.

---

## 2. هرمية ضمانات التقدّم: ليس كل كود بلا `Mutex` خاليًا من الأقفال

**المشكلة في جملة:** كثيرون يظنّون أن استبدال `Mutex` بـ `AtomicBool` يجعل الخوارزمية خالية من الأقفال، لكن توقّف خيط واحد قد يجمّد الجميع إلى الأبد.

**تشبيه حسي واضح:** تخيّل أربعة مسارات عبور عند بوابة:
- **Wait-Free:** كل شخص يعبر في خطوات معدودة بغض النظر عن الآخرين.
- **Lock-Free:** شخص واحد على الأقل يعبر دائمًا حتى لو توقّف أحدهم في منتصف الطريق.
- **Obstruction-Free:** الشخص الذي يعمل وحده يعبر فورًا دون انتظار أحد.
- **Blocking:** لو سقط شخص واحد وبيده المفتاح، يتوقف الجميع خلفه للأبد.

| الضمان | ماذا يضمن عند توقّف خيط؟ | أمثلة |
| --- | --- | --- |
| **Wait-Free** | كل خيط ينهي عمليته في خطوات محدودة | `load`، `store`، `fetch_add` |
| **Lock-Free** | خيط واحد على الأقل يتقدّم دائمًا | حلقات `CAS` مثل `atomic_max` |
| **Obstruction-Free** | الخيط المنفرد ينهي عمله بلا انتظار | خوارزميات متفائلة والذاكرة التبادلية البرمجية (`STM`) |
| **Blocking** | تعثّر خيط واحد يجمّد غيره للأبد | `Mutex`، `SpinLock`، و `Seqlock` |

---

## مثال عملي: مشكلة `ABA` وحلّها العملي بعدّاد الإصدار

**المشكلة في جملة:** تقارن `CAS` القيمة الحالية بالقيمة المتوقعة فقط؛ فإذا تغيّرت القيمة من `A` إلى `B` ثم عادت إلى `A` (مثل إعادة استخدام عنوان ذاكرة مُحرَّر)، تنخدع `CAS` وتظن أن شيئًا لم يتغيّر!

**تشبيه حسي واضح:** تخيّل أنك تركت حقيبةً سوداء على الطاولة والتفتّ لثانية. في تلك الثانية أخذ شخص حقيبتك، وضع حقيبة سوداء أخرى تشبهها تمامًا، وتركها مكانها. لو تحقّقت من اللون فقط ستظن أنها الحقيبة نفسها — أمّا لو وضعت **رقم إصدار متزايدًا** على البطاقة (`#1` ثم `#2`) فستكتشف التبديل فورًا.

**كود قصير لحل `ABA` عبر حزم عدّاد الإصدار (`Tagged State`):**

```rust
use std::sync::atomic::{AtomicU64, Ordering};
const fn pack(ver: u32, val: u32) -> u64 {
    ((ver as u64) << 32) | (val as u64)
}
fn cas_versioned(slot: &AtomicU64, expected: u64, new_val: u32) -> Result<u64, u64> {
    let next_ver = ((expected >> 32) as u32).wrapping_add(1);
    slot.compare_exchange(expected, pack(next_ver, new_val), Ordering::AcqRel, Ordering::Acquire)
}
let head = AtomicU64::new(pack(1, 10)); // القيمة A=10 عند الإصدار 1
let snap = head.load(Ordering::Acquire); // خيط 1 يلتقط (ver=1, val=10)
let v2 = cas_versioned(&head, snap, 20).unwrap(); // خيط 2 يغيّر إلى B=20 (ver=2)
let _ = cas_versioned(&head, pack(2, 20), 10).unwrap(); // ثم يعيد A=10 (ver=3)
assert!(cas_versioned(&head, snap, 99).is_err()); // خيط 1 يكتشف ABA لأن 1 != 3!
assert_eq!(v2, pack(1, 10));
```

**ما يحدث خطوة خطوة:**
1. تحزم الدالة `pack(ver, val)` رقم الإصدار في أعلى 32 بت والقيمة في أدنى 32 بت داخل `AtomicU64` واحد.
2. يلتقط الخيط الأول اللقطة `snap = (ver=1, val=10)` ثم يتوقف مؤقتًا.
3. يبدّل الخيط الثاني القيمة إلى `20` (إصدار `2`) ثم يعيدها إلى `10` (إصدار `3`).
4. عندما يستأنف الخيط الأول بـ `snap`، تفشل `compare_exchange` فورًا لأن الإصدار أصبح `3` بدل `1`، فينجو من فخ `ABA` تمامًا.

### خطأ قريب (Near-Miss): مشاركة نوع `!Sync` (`Cell<u64>`) عبر مرجع مشترك

رغم أن `Cell<u64>` يطبّق `Send`، فإن تعديلاته غير ذرّية فتجعله `!Sync` ويرفض المترجم مشاركة مرجعه بين الخيوط:

```rust
use std::cell::Cell;

fn require_sync<T: Sync>(_: &T) {
    let _ = std::mem::size_of::<T>();
}

// ❌ Cell<u64> يتيح تعديلًا داخليًا غير ذرّي؛ لذا فهو !Sync
let shared = Cell::new(0u64);
// خطأ ترجمة E0277: `Cell<u64>` cannot be shared between threads safely
require_sync(&shared);
```

لإصلاح هذا الخطأ (`E0277`)، استبدل `Cell<u64>` بـ `AtomicU64` (المحقّق لـ `Sync`) أو غلّف القيمة داخل `Mutex<u64>`.

---

## قسم متقدم يمكن تخطيه: `SpinLock`، `Seqlock`، وقيود العتاد لـ `ABA`

> هذا القسم يعرض أنماطًا متخصصة للنوى والأنظمة منخفضة الكمون؛ يمكنك تخطيه في المرور الأول والانتقال إلى «خطأ شائع».

### أ) القفل الدوراني بنمط `TTAS` وحارس تحرير الموارد التلقائي (`RAII`)

في نمط **`TTAS`** (*Test-and-Test-and-Set* — الاختبار قبل محاولة الحجز)، يحاول القفل الدوراني حجز العلم بـ `compare_exchange_weak`، وعند انشغاله يدور على قراءة `Relaxed` فقط لتقليل ارتداد سطر التخزين المؤقت بين النوى، ويعيد حارس **`RAII`** (*Resource Acquisition Is Initialization* — ربط تحرير المورد تلقائيًا بعمر الكائن) يحرّر العلم تلقائيًا في `Drop`.

أولًا، نبني حارس `RAII` (`FlagGuard`) الذي يضمن تحرير العلم بترتيب `Release` تلقائيًا في `Drop` عند مغادرة النطاق:

```rust
use std::sync::atomic::{AtomicBool, Ordering};

struct FlagGuard<'a>(&'a AtomicBool);
impl Drop for FlagGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
let raw = AtomicBool::new(true);
{
    let _g = FlagGuard(&raw);
    assert!(raw.load(Ordering::Relaxed));
}
assert!(!raw.load(Ordering::Acquire));
```

**ما يحدث خطوة خطوة:**
1. يمسك `FlagGuard(&raw)` مرجعًا إلى العلم الذرّي ويحافظ عليه محجوزًا طوال وجوده داخل النطاق.
2. فور خروج `_g` من النطاق يُشغَّل `Drop` تلقائيًا ويخزّن `false` بترتيب `Release` حتى في حال حدوث `panic!`.

ثانيًا، نضيف حلقة الحجز `lock_ttas` التي تجرّب `compare_exchange_weak` بترتيب `Acquire` وتدور على قراءة `Relaxed` مع `spin_loop()` عند الانشغال:

```rust
use std::sync::atomic::{AtomicBool, Ordering::{Acquire, Relaxed, Release}};

fn lock_ttas(flag: &AtomicBool) {
    while flag.compare_exchange_weak(false, true, Acquire, Relaxed).is_err() {
        while flag.load(Relaxed) {
            std::hint::spin_loop();
        }
    }
}
let flag = AtomicBool::new(false);
lock_ttas(&flag);
assert!(flag.load(Relaxed));
flag.store(false, Release);
assert!(!flag.load(Acquire));
```

**ما يحدث خطوة خطوة:**
1. تحاول `compare_exchange_weak(false, true, Acquire, Relaxed)` قلب العلم من `false` إلى `true`؛ وإذا كان محجوزًا تدور الحلقة الداخلية على `load(Relaxed)` مع `spin_loop()` لتفادي ارتداد سطر التخزين المؤقت بين النوى.
2. عند انتهاء المقطع الحرج يُعاد العلم إلى `false` بترتيب `Release` ليصبح متاحًا للخيط التالي.

ثالثًا، نستخدم قفل `TTAS` عبر `std::thread::scope` لمشاركة المتغيّرين المحلّيين `flag` و`total` مباشرةً بالاستعارة (`&flag` و`&total`) بين الخيوط دون حاجة إلى `Arc`:

**المشكلة:** تحديث عدّاد مشترك بقراءة ثم كتابة من عدة خيوط يسبّب فقدان تحديثات ما لم يُحصر المقطع الحرج داخل قفل يفرض حاجزَي `Acquire` و`Release`.

**التشبيه:** استخدام `std::thread::scope` مع قفل `TTAS` يشبه **تشارك دفتر حسابات واحد على طاولة اجتماع محدودة المدة**: يأخذ كل موظف القلم (`&flag`)، يقرأ المجموع (`&total`) ويضيف حصته، ثم يعيد القلم، ولا يُغادر أحد الغرفة قبل انتهاء جميع الموظفين؛ وحدود التشبيه أن قفل الدوران مناسب فقط للمقاطع القصيرة جدًا في الذاكرة.

```rust
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::{Acquire, Relaxed, Release}};
fn add_with_ttas(flag: &AtomicBool, total: &AtomicU64, v: u64) {
    while flag.compare_exchange_weak(false, true, Acquire, Relaxed).is_err() {
        while flag.load(Relaxed) {
            std::hint::spin_loop();
        }
    }
    total.store(total.load(Relaxed) + v, Relaxed);
    flag.store(false, Release);
}
let flag = AtomicBool::new(false);
let total = AtomicU64::new(0);
std::thread::scope(|s| {
    s.spawn(|| add_with_ttas(&flag, &total, 100));
    s.spawn(|| add_with_ttas(&flag, &total, 125));
});
assert_eq!(total.load(Acquire), 225);
```

**شرح خطوةً بخطوة:**
1. يستعير `std::thread::scope` المرجعين `&flag` و`&total` مباشرةً من المكدّس عبر خيطين متوازيين دون الحاجة إلى `Arc`، لأن النطاق يضمن انضمام الخيوط قبل خروج المتغيّرين من النطاق.
2. تحجز `add_with_ttas` العلم `flag` بترتيب `Acquire` قبل قراءة `total` وجمع `v` إليه، ثم تحرّره بترتيب `Release` ليُضمن المجموع `225` بلا سباق بيانات.

- **متى يصبح `SpinLock` كارثة؟** في مساحة المستخدم إذا أوقف نظام التشغيل الخيط المالك للقفل، تحرق بقية النوى 100% من المعالج دون فائدة؛ استخدم `std::sync::Mutex` هناك واحصر `SpinLock` في النوى أو المقاطع البالغة بضع نانوثوانٍ. (تغليف بيانات غير ذرّية بـ `UnsafeCell` ندرسه في [الدرس 7.1](../level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md)).

### ب) نمط `Seqlock` (قراءة متفائلة — لكنها حاجزة `Blocking`)

يحتفظ `Seqlock` بعدّاد تسلسل `seq` يكون زوجيًا عند الاستقرار وفرديًا أثناء الكتابة؛ فيقرأ القارئ الحقول دون أي كتابة في ذاكرة التخزين المؤقت ثم يتحقق أن `seq` لم يتغيّر.

أولًا، نكتب جانب **الكاتب (`write_point`)** الذي يحجز `wlock`، يرفع `seq` إلى رقم فردي، يضع حاجز `Release`، يكتب الحقول، ثم يرفع `seq` إلى الرقم الزوجي التالي:

```rust
use std::sync::{Mutex, atomic::{AtomicU64, Ordering::{Relaxed, Release}, fence}};
#[derive(Default)]
struct SeqPoint {
    seq: AtomicU64,
    wlock: Mutex<()>,
    x: AtomicU64,
    y: AtomicU64,
}
let pt = SeqPoint::default();
let _guard = pt.wlock.lock().unwrap();
let s = pt.seq.fetch_add(1, Relaxed);
fence(Release);
pt.x.store(7, Relaxed);
pt.y.store(9, Relaxed);
pt.seq.store(s.wrapping_add(2), Release);
```

**ما يحدث خطوة خطوة:**
1. يمنع `wlock` تداخل كاتبين في اللحظة نفسها، ثم يبدّل `seq` من `0` إلى `1` (فردي) لإعلان بدء الكتابة.
2. يفصل `fence(Release)` إعلان الرقم الفردي عن كتابة `x` و `y`، ثم يختم التخزين برفع `seq` إلى `2` (زوجي) بترتيب `Release`.

ثانيًا، نضيف جانب **القارئ المتفائل (`read_point`)** الذي يتجنّب الأرقام الفردية ويتحقّق بعد القراءة أن العدّاد لم يتبدّل أثناءها:

```rust
use std::sync::atomic::{AtomicU64, Ordering::{Acquire, Relaxed}, fence};
let seq = AtomicU64::new(0);
let x = AtomicU64::new(0);
let y = AtomicU64::new(0);
let got = loop {
    let s1 = seq.load(Acquire);
    if s1 & 1 == 0 {
        let pair = (x.load(Relaxed), y.load(Relaxed));
        fence(Acquire);
        if seq.load(Relaxed) == s1 {
            break pair;
        }
    }
};
assert_eq!(got, (0, 0));
```

**ما يحدث خطوة خطوة:**
1. يقرأ القارئ `s1` بترتيب `Acquire`؛ فإذا كان زوجيًا (`s1 & 1 == 0`) يقرأ `x` و `y` بلا أي قفل، وإلا يعيد المحاولة في الدورة التالية.
2. يضع `fence(Acquire)` ويتحقق أن `seq` ما زال يساوي `s1`؛ فإن تغيّر يعيد القراءة لضمان لقطة متماسكة.

- **لماذا `Seqlock` حاجز؟** لو أوقف نظام التشغيل الكاتب بينما `seq` فردي، سيبقى حتى قارئ منفرد يدور للأبد؛ لذلك تعطّل النواة المقاطعات أثناء الكتابة، أمّا في مساحة المستخدم فاستخدم القراءة والنسخ والتحديث (**`RCU`** — *Read-Copy-Update*) أو لقطات مزدوجة المخزن.

### ج) حلول `ABA` للمؤشرات الحقيقية على الكومة وقيود العتاد

في الهياكل القائمة على مؤشرات مثل مكدس `Treiber`، حشر عدّاد الإصدار في البتّات العليا من مؤشر 64-بت يفترض عنونة 48-بت وينكسر مع عنونة 57-بت (`LA57`) ما لم تتوفر آليات عتادية لتجاهل البتّات العليا مثل **`ARM TBI`** (*Top Byte Ignore*) أو **`Intel LAM`** (*Linear Address Masking*). الحلول الإنتاجية الأمتن هي:
- **المقارنة والاستبدال مضاعفة العرض:** تعليمة `cmpxchg16b` على معمارية `x86-64` وتعليمة مقارنة واستبدال الزوجين **`CASP`** (*Compare-and-Swap Pair*) على `ARMv8.1` لزوج `(مؤشر 64-بت، إصدار 64-بت)`.
- **تأجيل التحرير:** استرداد قائم على الحِقب (`crossbeam-epoch`) أو مؤشرات الخطر (`Hazard Pointers`) حتى لا يُعاد تدوير العنوان ما دام أي خيط يحمل مؤشرًا إليه.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي فصل `load()` عن `store()`؟** قراءة قيمة ثم فحصها ثم كتابتها بعمليتين منفصلتين تخلق ثغرة **`TOCTOU`** (*Time-of-Check to Time-of-Use* — الفجوة الزمنية بين الفحص والتنفيذ)؛ حلقة `CAS` تضمن أن التعديل لا يثبت إلا إذا بقيت القيمة كما قرأتها.
- **متى تتوقف الأنماط الخالية من الأقفال عن التفوّق؟** عند التنافس الشديد تفشل حلقات `CAS` مرارًا وتُغرق ناقل ذاكرة التخزين المؤقت؛ وعند توقّف خيط ممسك بـ `SpinLock` تحرق النوى المعالج بلا فائدة، لذا قِس دائمًا واختر `Mutex` في مساحة المستخدم عند التنافس العالي.

## خطأ شائع

> **الخطأ:** افتراض أن الخوارزمية الخالية من الأقفال أسرع دائمًا من `Mutex`.
> **التصحيح:** تحت التنافس الشديد تفشل حلقات `CAS` مرارًا وتُغرق ناقل ذاكرة التخزين المؤقت، فتصبح أبطأ من `Mutex`؛ قِس دائمًا تحت الحمل الحقيقي.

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
إذا أعادت الدالة المغلقة `Some(new)` تثبّته `try_update` عبر `CAS` وتعيد `Ok(old)`؛ وإذا أعادت `None` تتوقف فورًا وتعيد `Err(current)`.

</details>

## تحدي

اكتب دالة `try_debit(balance: &AtomicU64, amount: u64) -> bool` تسحب `amount` من الرصيد بأمان خالٍ من الأقفال باستخدام `try_update` بحيث لا ينخفض الرصيد تحت الصفر أبدًا مع 4 خيوط متزامنة، واختبرها برصيد `100` و 4 خيوط يسحب كل منها `30` (ينجح 3 فقط ويبقى `10`).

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
assert_eq!((successes, balance.load(Ordering::Relaxed)), (3, 10));
println!("ok={successes}, rem={}", balance.load(Ordering::Relaxed)); // ok=3, rem=10
```

**شرح خطوةً بخطوة:**
1. تستخدم `try_debit` الدالة الذرّية `try_update` مع `checked_sub(amount)` لخصم الرصيد دون أقفال ورفض السحب عند عدم الكفاية.
2. تطلق `thread::scope` أربعة خيوط يسحب كل منها `30` من رصيد `100`، فتنجح `3` محاولات فقط ويبقى `10`.

</details>

- **حزمة عملية (`loom`):** جرّب `BoundedCounter` و `oneshot` مع فحص التداخلات المحدودة في [`examples/level-04-loom/`](../examples/level-04-loom/) عبر `cargo test --locked --manifest-path examples/Cargo.toml -p level-04-loom` و `RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom` (مع تذكّر أن `loom` يفحص `Acquire`/`Release` بدقة لكنه ينمذج `SeqCst` أضعف من مواصفة C++20/Rust).
- **مختبر بداية عملي (`Starter Lab`):** طبّق `BoundedCounter::try_increment` عبر حلقة `compare_exchange_weak` في [`ex-04-atomics/src/lib.rs`](../exercises/ex-04-atomics/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics`.

---

- ميّز بين **Wait-Free** و **Lock-Free** و **Obstruction-Free** و **Blocking**: حلقات `compare_exchange_weak` و `try_update` خالية من الأقفال، بينما `SpinLock` و `Seqlock` حاجزان.
- امنع مشكلة **ABA** بإرفاق عدّاد إصدار مع القيمة (أو باستخدام `cmpxchg16b` / `crossbeam-epoch` / `Hazard Pointers` مع المؤشرات).
- لا تستبدل `Mutex` بـ `SpinLock` في مساحة المستخدم إلا بعد قياس حقيقي، وتذكّر أن `loom` يختبر تداخلات محدودة وينمذج `SeqCst` أضعف من المواصفة القياسية.

**المصادر:** [Rust Atomics and Locks (Ch. 4، Ch. 6–7)](https://mara.nl/atomics/foreword.html)، [Rust for Rustaceans](https://rust-for-rustaceans.com/) | **السابق:** [4.2 الذرّيات وترتيب الذاكرة](02-atomics-and-memory-ordering.md) | **التالي:** [4.4 داخليات Future/Pin والمنفّذات](04-async-internals-pin-and-executors.md) | **الدليل:** [دليل المستوى](./README.md)
