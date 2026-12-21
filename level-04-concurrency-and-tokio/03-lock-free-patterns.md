# 4.3 الأنماط الخالية من الأقفال (`compare_exchange`, Spinlock, ABA)

البرمجة الخالية من الأقفال (Lock-Free) تستبدل القفل الشامل بعملية **المقارنة والاستبدال الذرّية (`CAS` — `compare_exchange`)**: تقرأ القيمة الحالية، تحسب القيمة الجديدة، وتطلب من المعالج استبدالها **فقط إن لم يغيّرها خيط آخر في هذه الأثناء**، وإلا تُعيد المحاولة.

## مثال عملي

```rust
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;

// 1) تحديث خالٍ من الأقفال لحساب "أكبر قيمة" عبر حلقة CAS (fetch_max يدويًا للتوضيح)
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

// 2) Spinlock بسيط يوضح دور Acquire عند القفل و Release عند التحرير
struct SpinLock { locked: AtomicBool }
impl SpinLock {
    const fn new() -> Self { Self { locked: AtomicBool::new(false) } }
    fn lock(&self) {
        while self.locked.swap(true, Ordering::Acquire) {
            std::hint::spin_loop();
        }
    }
    fn unlock(&self) {
        self.locked.store(false, Ordering::Release);
    }
}

fn main() {
    static PEAK: AtomicU64 = AtomicU64::new(0);
    let lock = SpinLock::new();
    thread::scope(|s| {
        for v in [15u64, 92, 41, 77] {
            s.spawn(move || atomic_max(&PEAK, v));
        }
    });
    lock.lock();
    println!("peak={}", PEAK.load(Ordering::Relaxed));
    lock.unlock();
}
```

### خطأ قريب (Near-Miss)

```rust
use std::sync::atomic::{AtomicU64, Ordering};

// ❌ تمرير Ordering::Release (أو AcqRel) كترتيب فشل (failure ordering) في compare_exchange_weak!
fn main() {
    let x = AtomicU64::new(0);
    // خطأ ترجمة (deny(invalid_atomic_ordering)): فشل CAS لا ينفّذ كتابة أصلًا
    let _ = x.compare_exchange_weak(0, 1, Ordering::AcqRel, Ordering::Release);
}
```

**لماذا يفشل؟** تأخذ `compare_exchange` / `compare_exchange_weak` ترتيبَين منفصلين: `success` و `failure`. عند **الفشل** لا تُكتب أي قيمة جديدة بل تُنفّذ عملية **قراءة (`load`) فقط**؛ لذلك لا يجوز أبدًا تمرير `Release` أو `AcqRel` لترتيب الفشل، بل فقط `Relaxed` أو `Acquire` أو `SeqCst`.

## مقارنة: `compare_exchange` مقابل `compare_exchange_weak` وخطر ABA

| المفهوم | السلوك الدقيق | القاعدة الهندسية |
| --- | --- | --- |
| **`compare_exchange`** | لا يفشل إلا إذا تغيّرت القيمة فعلًا | استخدمه لعملية واحدة خارج حلقة |
| **`compare_exchange_weak`** | قد يفشل عارضًا (Spurious Failure) على ARM/LL-SC | **الأسرع داخل حلقة `while`** (مثل `atomic_max` و `try_update`) |
| **مشكلة ABA** | تتغير القيمة `A → B → A` فيظن CAS أنها لم تتغير! | خطيرة مع المؤشرات المعاد تدويرها في Heap؛ تُكتشف بـ **عدّاد إصدار (Tagged Pointer)**، بينما تمنع **Epoch-based Reclamation** أو **Hazard Pointers** إعادة تحرير العنوان وتخصيصه مبكرًا |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يكفي فصل `load()` عن `store()`؟** قراءة قيمة ثم فحصها ثم كتابتها بعمليتين منفصلتين تخلق ثغرة **TOCTOU** (قد يغيّر خيط آخر القيمة بين القراءة والكتابة)؛ حلقة CAS تضمن أن التعديل لا يثبت إلا إذا بقيت القيمة كما قرأتها.
- **متى يكون `SpinLock` كارثة؟** إذا حجز خيط الـ `SpinLock` ثم أوقفه مجدول نظام التشغيل (Preemption)، ستظل بقية النوى تدور بـ 100% CPU بلا فائدة! لذلك في User-space استخدم `std::sync::Mutex` (الذي ينام عبر بدائيات النظام مثل `futex` على Linux)، واحصر `SpinLock` في النواة أو أقسام حرجة مدتها بضع نانوثوانٍ فقط.
- **ملاحظة:** لتحديثات الأرقام البسيطة وفّرت المكتبة القياسية `try_update` (المعروفة سابقًا بـ `fetch_update`) و `fetch_max` و `fetch_min` المبنية داخليًا على حلقة CAS.

## خطأ شائع

> **الخطأ:** افتراض أن الخوارزمية الخالية من الأقفال (Lock-Free) أسرع دائمًا من `Mutex`.
> **التصحيح:** تحت التنافس الشديد (High Contention)، تفشل حلقات CAS مرارًا وتغرق ناقل الكاش (Cache Coherency Traffic)، فتكون أبطأ من `Mutex`؛ قِس دائمًا تحت الحمل الحقيقي.

## توقّع النتيجة

ما قيمة `x` بعد تنفيذ `try_update` عند تمرير قيمة أولية `10`؟

```rust
use std::sync::atomic::{AtomicU64, Ordering};

fn main() {
    let x = AtomicU64::new(10);
    let res = x.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
        (v >= 5).then_some(v - 5)
    });
    println!("res={res:?}, now={}", x.load(Ordering::Relaxed));
}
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
```

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `BoundedCounter::try_increment` عبر حلقة `compare_exchange_weak` من اختبارات فاشلة بصفر تبعيات في [`ex-04-atomics/src/lib.rs`](../exercises/ex-04-atomics/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics`.

---

- `compare_exchange_weak` (و `try_update`) هو حجر الأساس للتحديثات الذرّية الخالية من الأقفال دون ثغرات TOCTOU.
- احذر من مشكلة **ABA** عند تطبيق هياكل بيانات قائمة على المؤشرات، واستخدم عدّاد إصدار أو Epoch Reclamation.
- لا تستخدم `SpinLock` في User-space بدل `Mutex` إلا بعد قياس حقيقي؛ فالتنافس العالي يحرق المعالج.

**المصادر:** Rust Atomics and Locks (Ch. 4، Ch. 6–7)، Rust for Rustaceans | **التالي:** [4.4 داخليات Future/Pin والمنفّذات](04-async-internals-pin-and-executors.md)
