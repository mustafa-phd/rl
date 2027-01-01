# 12.5 مشروع التخرج المعماري (`Capstone Principal Systems & Security Architecture`)

مهندس النظم الرئيسي لا يبني ميزات متناثرة؛ بل يجمع طبقات المستويات الاثني عشر في **نظام مصغّر متكامل (`capstone_system`)** يفصل النواة النقية القابلة للبرهان الصوري (`protocol` + `queue`) عن غلاف التشغيل غير المتزامن (`tokio` `service` بحوض خانات آمن مخصَّص مسبقًا من `Box<FrameSlot>`، وضغط عكسي محدود، وإغلاق منظّم) — جميعها تحت `#![forbid(unsafe_code)]`.

ويخضع هذا النظام لطبقات تحقق متدرجة تجمع الاختبار الخصائصي (`proptest`) والتشويش (`fuzz`) ومُفسّر Rust الرسمي لكشف السلوك غير المعرّف (`Miri`) وأداة فحص النماذج المحدود (`Kani`).

**خريطة الدرس:** برنامج عملي قصير يجمع فك الإطار والضغط العكسي في خط أنابيب واحد ← فكّ الإطارات الصفري للنسخ ← المخزن المحدود على المكدس ← حوض الخانات المملوكة والنسخ خارج القفل والانتظار الخالي من الاستئجار ودورة الإغلاق المنظّم ← ملحق التحصين المتقدّم للإنتاج.

## مثال عملي: خط أنابيب تخرج مصغّر (فكّ إطار + ضغط عكسي بلا `panic!`)

**المشكلة:** قبول حزم شبكة غير مفحوصة أو تراكمها في طابور بلا سقف يحوّل أي مدخل مبتور أو فيضان طلبات إلى `panic!` أو استنزاف كامل للذاكرة (`OOM`).

**التشبيه:** فكّر في `admit_frame` كـ **بوابة مطار مزدوجة الحراسة**: الحارس الأول يفحص سلامة التذكرة وتطابق وزن الحقيبة تمامًا بلا بايتات زائدة (`split_at_checked(6)` و `rest.len() == payload_len`)، والحارس الثاني يرفض الدخول عند امتلاء الصالة (`if queue.len() >= capacity` — **الضغط العكسي / `Backpressure`**)؛ ويتوقف التشبيه هنا لأن الغلاف غير المتزامن لاحقًا يحتاج أيضًا إلى حوض خانات مخصَّص مسبقًا ونسخ خارج القفل وإغلاق منظّم.

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdmitError {
    TruncatedHeader,
    InvalidFrame,
    QueueFull,
}

fn admit_frame(raw: &[u8], queue: &mut Vec<u16>, capacity: usize) -> Result<u16, AdmitError> {
    let (header, rest) = raw.split_at_checked(6).ok_or(AdmitError::TruncatedHeader)?;
    let payload_len = usize::from(u16::from_be_bytes([header[4], header[5]]));
    if header[0..2] != *b"RL" || rest.len() != payload_len {
        return Err(AdmitError::InvalidFrame);
    }
    if queue.len() >= capacity {
        return Err(AdmitError::QueueFull);
    }
    let seq = u16::from_be_bytes([header[2], header[3]]);
    queue.push(seq);
    Ok(seq)
}

fn main() {
    let mut queue = Vec::new();
    // رفض أي بايتات لاحقة زائدة بعد الحمولة المعلنة (منع تهريب الإطارات)
    assert_eq!(
        admit_frame(b"RL\x00\x07\x00\x00EXTRA", &mut queue, 1),
        Err(AdmitError::InvalidFrame),
    );
    assert_eq!(admit_frame(b"RL\x00\x07\x00\x00", &mut queue, 1), Ok(7));
    assert_eq!(admit_frame(b"RL\x00\x08\x00\x00", &mut queue, 1), Err(AdmitError::QueueFull));
}
```

**لماذا نرفض البايتات اللاحقة صراحةً بـ `rest.len() != payload_len`؟** التحقق بـ `rest.get(..payload_len).is_none()` وحده يقبل صمتًا أي بايتات زائدة بعد الحمولة المعلنة فيفتح باب تهريب الإطارات.

أما مطابقة الطول التام فترفض البايتات الزائدة فورًا بـ `AdmitError::InvalidFrame`، ثم يفرض شرط `queue.len() >= capacity` ضغطًا عكسيًا صريحًا (`Err(AdmitError::QueueFull)`) ويعيد `Ok(seq)` مباشرةً بعد الإدراج بلا مسار خطأ ميت. والآن نفصّل كل طبقة من طبقات نظام التخرج على حدة.

---

## 1. طبقة البروتوكول (`protocol`): فكّ الترميز صفري النسخ بلا `panic!`

**المشكلة:** فهرسة بايتات الشبكة مباشرةً (`raw[..len]`) تحوّل أي حزمة مبتورة من مهاجم إلى `panic!` يُسقط الخدمة (**حجب الخدمة `DoS`**)، بينما نسخ كل حمولة إلى `Vec` جديد يهدر الذاكرة والأداء.

**التشبيه:** يشبه فكّ الترميز الصفري للنسخ مفتّش جمارك يفحص غلاف طرد مختوم ويقرأ ملصق الوزن قبل الإشارة لمحتواه في مكانه دون تفريغه في صندوق جديد؛ فإن كان الملصق ممزقًا أو الوزن مبالغًا فيه رُفض فورًا.

**حدود التشبيه:** استعارة الحمولة مباشرةً (`Frame<'a>`) تقيّد عمر الإطار بعمر مخزن السلك، لذا ينسخ نظام التخرج بايتات الحمولة الفعلية فقط مرةً واحدةً إلى خانة مملوكة مخصَّصة مسبقًا (`Box<FrameSlot>`) ويمرّرها عبر الطابور ثم عبر مقبض `FrameLease` ملموس (`16` بايتًا) بين المهام.

نبدأ بتفكيك الترويسة والتحقق من البصمة السحرية وسقف الحمولة عبر **`split_at_checked`** المغلقة على الفشل:

```rust
#![forbid(unsafe_code)]
enum ProtoErr {
    Truncated,
    Invalid,
}
fn parse_header(raw: &[u8]) -> Result<(u16, usize, &[u8]), ProtoErr> {
    let (hdr, rest) = raw.split_at_checked(6).ok_or(ProtoErr::Truncated)?;
    let seq = u16::from_be_bytes([hdr[2], hdr[3]]);
    let len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
    if [hdr[0], hdr[1]] != *b"RL" || len > 64 {
        return Err(ProtoErr::Invalid);
    }
    Ok((seq, len, rest))
}
assert!(matches!(parse_header(b"RL\x00\x07\x00\x02\xAA\xBB"), Ok((7, 2, [0xAA, 0xBB]))));
```

تفشل `split_at_checked(6)` بأمان عند أي حزمة مبتورة بدل إطلاق `panic!`، وتتحقّق من البصمة السحرية وسقف الحمولة (`64`) بترتيب البايت الأكبر أولًا (`Big-Endian`). الآن نقتطع الحمولة نفسها بصفر نسخ في `Frame<'a>` باستخدام العمر المختصر `'_` و`rest.get(..len)`:

```rust
#[derive(Debug, PartialEq, Eq)]
struct Frame<'a> {
    seq: u16,
    payload: &'a [u8],
}
fn slice_payload(seq: u16, len: usize, rest: &[u8]) -> Option<Frame<'_>> {
    rest.get(..len).map(|payload| Frame { seq, payload })
}
let wire = [0xAAu8, 0xBB];
let frame = slice_payload(7, 2, &wire).expect("valid payload");
assert_eq!(slice_payload(7, 5, &wire), None);
println!("decoded frame: seq={} payload_len={}", frame.seq, frame.payload.len());
// decoded frame: seq=7 payload_len=2
```

**لماذا نستخدم `'_` و`rest.get(..len)` معًا؟** يربط العمر المختصر `'_` عمر `payload` بعمر `rest` فيمنع المؤشرات المعلّقة (`E0597`)، بينما تعيد `get(..len)` القيمة `None` عند نقص البايتات بدل `panic!` الفهرسة المباشرة بصفر نسخ وتخصيص.

---

## 2. طبقة الطابور المحدود (`queue`): `Const Generics` و `core::array::from_fn`

**المشكلة:** استخدام قناة غير محدودة (`unbounded_channel`) يسمح لمنتِج سريع بتكديس ملايين الرسائل عند بطء المستهلك حتى تنفد الذاكرة (`OOM` — *Out of Memory*) وتنهار الخدمة.

**التشبيه:** يشبه الطابور المحدود رفّ تسليم في مطعم يتسع لصينيتين فقط؛ عندما يمتلئ الرف يُعيد الصينية الثالثة للنادل صراحةً (**ضغط عكسي — `Backpressure`**) بدل تكديس الصواني حتى تنهار الطاولة. **حدود التشبيه:** يوضّح `BoundedStack` أدناه الفكرة بترتيب **الداخل أخيرًا يخرج أولًا (`LIFO`)**، بينما يستخدم نظام التخرج (`examples/level-12-verification`) طابورًا حلقيًا بترتيب **الداخل أولًا يخرج أولًا (`FIFO`)**.

نحجز مصفوفة الخانات عبر `const N: usize` ونبنيها بـ **`core::array::from_fn(|_| None)`** بدل `[None; N]` لأن `[None; N]` تشترط `Option<T>: Copy` بينما العناصر المملوكة (`String` أو خانات `Box<FrameSlot>`) ليست `Copy`.

وفي نظام التخرج الإنتاجي لا نُضمّن إطارات بحجم `1 KiB` داخل الطابور على المكدّس، بل نُخزّن مقابض `Box<FrameSlot>` مملوكة مخصَّصة مسبقًا عند الإقلاع (8 بايتات)، فيبقى المكدّس صغيرًا ويقتصر زمن حيازة قفل الطابور على نقل مؤشر مملوك واحد فقط:

```rust
#![forbid(unsafe_code)]
struct BoundedStack<T, const N: usize> {
    slots: [Option<T>; N],
    len: usize,
}

impl<T, const N: usize> BoundedStack<T, N> {
    fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| None),
            len: 0,
        }
    }

    fn push(&mut self, item: T) -> Result<(), T> {
        if self.len >= N {
            return Err(item);
        }
        self.slots[self.len] = Some(item);
        self.len += 1;
        Ok(())
    }

    fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        self.slots[self.len].take() // ينقل الملكية دون اشتراط T: Copy
    }

    fn len(&self) -> usize {
        self.len
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }
}

let mut stack: BoundedStack<String, 2> = BoundedStack::new();
assert!(stack.push(String::from("f-1")).is_ok());
assert!(stack.push(String::from("f-2")).is_ok());
assert_eq!(stack.push(String::from("f-3")), Err(String::from("f-3")));
assert_eq!(stack.len(), 2);
assert_eq!(stack.pop().as_deref(), Some("f-2"));
assert_eq!(stack.pop().as_deref(), Some("f-1"));
assert!(stack.is_empty());
println!("bounded stack backpressure verified");
// bounded stack backpressure verified
```

تُهيئ `core::array::from_fn(|_| None)` كل خانة مستقلة دون اشتراط `Copy` وتعمل حتى عند `N == 0`، وعند الامتلاء تُعيد `push` ملكية العنصر في `Err(item)` كضغط عكسي صريح. وعند السحب يحرس فحص `self.len == 0` الطرح من نقصان الفيضان، بينما تنقل **`Option::take()`** ملكية `String` وتُحلّ `None` مكانها دون `Clone` أو `unsafe`.

---

## 3. طبقة الخدمة (`service`): حوض الخانات المملوكة، النسخ خارج القفل، والإغلاق المنظّم

### 3.1 حوض الخانات المملوكة (`Vec<Box<FrameSlot>>`) والحجز الذرّي الموحّد في `SlotPool`

**المشكلة:** تغليف كل خانة في `Box<[Mutex<FrameSlot>]>` يفرض نسختين كاملتين لكل حمولة `1 KiB` (عند الإدراج ثم إلى `worker_scratch` قبل `.await`) و`7` أقفال لكل إطار؛ ومع تزامن مقبضَي `FrameLease` يسقط المسار إلى `Box::new` على الكومة.

وفي المقابل، فصل عدّاد حجز السعة (`reserved_len` في `AtomicUsize` مستقل) عن قائمة الخانات الحرة (`free_slots` في `Mutex` آخر) يفتح سباق **فقدان إيقاظ (`Lost Wakeup`)** تحت `WaitWithTimeout`: يحجز المنتِج الأول سعةً قبل اكتشاف خلوّ `free_slots`، فإذا سقط `FrameLease` وأيقظ منتِجًا ثانيًا اصطدم بالحجز العابر وعاد للنوم، بينما لا يطلق تراجع الأول إشعارًا تجنبًا للإيقاظ الذاتي — فينتهي الثاني بـ `BackpressureTimeout` زائف رغم توفر خانة وسعة!

**التشبيه (مكتب الصناديق المملوكة والسعة الموحّد):** تخيّل مستودعًا يجهّز عند الإقلاع `N + 1` صندوقًا مملوكًا قابلًا لإعادة الاستخدام (`Box<FrameSlot>`) داخل رفّ الاستقبال `free_slots: Vec<Box<FrameSlot>>` بسقف صلب `max_slots`، ويدير **مكتب استقبال واحد (`Mutex<PoolState>`)** دفتر السعة المحجوزة (`reserved_len` مقابل `queue_capacity`) ومخزون الصناديق الحرة معًا.

لا يصدر المكتب تذكرة حجز طابور أبدًا إلا بتسليم صندوق `Box<FrameSlot>` حقيقي في الخطوة الذرّية نفسها. يكتب المنتِج الحمولة **مرةً واحدةً** عبر `&mut FrameSlot` دون أي قفل، ثم ينقل الصندوق (`8B`) عبر الطابور الحلقي في `service.rs`، ويستلمه العامل داخل `FrameLease` (`Option<Box<FrameSlot>>` + `Arc<SlotPool>` = `16B`) بتخصيص الموارد المرتبط بعمر الكائن (`RAII`) ليعيده تلقائيًا عند `Drop`.

**لماذا يُغني `Box<FrameSlot>` المملوك عن أي `unsafe`؟** لأن ملكية `Box<T>` الحصرية تفرضها قواعد الاستعارة وقت الترجمة، فتعمل كامل حزمة [`level-12-verification`](../examples/level-12-verification/src/slot_pool.rs) تحت `#![forbid(unsafe_code)]` مع ثلاث ضمانات حاسمة:

1. **استحالة التسمية المستعارة (`Aliasing`) بين الأحواض:** نقل `Box<FrameSlot>` يضمن مالكًا وحيدًا للخانة حتى مع تشغيل عدة `SlotPool` متزامنة.
2. **سقف `max_slots` ضد التضخّم:** إذا أُعيدت خانة زائدة إلى حوض ممتلئ تُسقَط خارج القفل فورًا فلا يتضخّم `free_slots` ولا يُعيد تخصيص الكومة.
3. **صفر تخصيص في المسار الساخن:** تُخصَّص الصناديق مرةً واحدةً في `SlotPool::new` وتُعاد تدويرها عبر `Drop` بـ `AllocDelta::ZERO`.

| البُعد المعماري | `Mutex<FrameSlot>` + `worker_scratch` | حوض `Box<FrameSlot>` المملوك + `PoolState` موحّد (`#![forbid(unsafe_code)]`) |
| --- | --- | --- |
| **نسخ الحمولة والأقفال** | نسختان و`7` أقفال لكل إطار | **نسخة واحدة** عبر `&mut FrameSlot` وأقفال قصيرة بلا تعشيش |
| **تزامن عدة `FrameLease`** | تخصيص كومة احتياطي من المقبض الثاني | `AllocDelta::ZERO` حتى تزامن جميع الخانات `N + 1` |
| **الضغط العكسي بلا دوران وبلا فقدان إيقاظ** | حجز منفصل يسبّب إيقاظًا ذاتيًا أو فقدان إيقاظ بين المنتِجين | حجز ذرّي موحّد في `Mutex<PoolState>` وإشعار مشروط بتوفّر السعة والخانة معًا + `Instant::now() >= target` |

القاعدة الحاسمة هنا هي **الثابت الموحّد للحجز والخانة**: لا يُسمح لأي منتِج بأن يحمل حجز سعة (`reserved_len`) دون خانة فعلية (`Box<FrameSlot>`). بجمع `free_slots` و`max_slots` و`reserved_len` و`queue_capacity` داخل `Mutex<PoolState>` واحد في `SlotPool` (ليبقى `FrameLease` مقبضًا ملموسًا بحجم `16` بايتًا و`<= 24` بايتًا)، تتكامل أربع عمليات قصيرة وحاسمة:

- **`try_acquire_reserved`:** تتحقق داخل القفل من `reserved_len < queue_capacity` وتسحب `Box<FrameSlot>` من `free_slots` ثم تزيد `reserved_len` معًا؛ وإن نقص أي شرط عادت بـ `None` دون تعديل أي حالة ودون إطلاق أي إشعار.
- **`release_reserved_slot` (التراجع الذرّي في `EnqueueSlotGuard::drop`):** لأن حارس الإدراج لا يُبنى أصلًا إلا بخانة `Box<FrameSlot>` مملوكة، فإن أي `panic!` أثناء نسخ الحمولة خارج الأقفال أو إغلاق قبل النشر يُنقص `reserved_len` ويعيد الخانة (أو يسقطها خارج القفل عند بلوغ `max_slots`) ويوقظ منتِجًا واحدًا ذرّيًا.
- **`release_capacity` (مسار سحب العامل من الطابور):** يُنقص `reserved_len` ويوقظ منتِجًا واحدًا **فقط** عندما يتحقق الشرطان معًا (`reserved_len < queue_capacity && !free_slots.is_empty()`).
- **`release` (مسار `FrameLease::drop`):** يعيد `Box<FrameSlot>` إلى `free_slots` (أو يسقط الزائد خارج القفل عند بلوغ `max_slots`) ويوقظ منتِجًا واحدًا **فقط** عندما تكون سعة الطابور غير ممتلئة (`reserved_len < queue_capacity`).

يقدّم المثال المصغّر التالي `UnifiedSlotPool` نموذجًا تعليميًا مضغوطًا لثابت `PoolState` الموحّد وحارس التراجع التلقائي `RollbackGuard` ودالة `try_enqueue`، بينما ينقل [`src/slot_pool.rs`](../examples/level-12-verification/src/slot_pool.rs) مقابض `Box<FrameSlot>` المملوكة مباشرةً دون أقفال فردية لكل خانة وتحت `#![forbid(unsafe_code)]`:

```rust
use std::sync::{Mutex, MutexGuard};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnqueueError {
    BackpressureFull,
}
struct FrameSlot(u8);
struct PoolState {
    free_slots: Vec<Box<FrameSlot>>,
    reserved_len: usize,
    queue_capacity: usize,
}
struct UnifiedSlotPool {
    state: Mutex<PoolState>,
    queue: Mutex<Vec<Box<FrameSlot>>>,
}
struct RollbackGuard<'a> {
    state: &'a Mutex<PoolState>,
    slot: Option<Box<FrameSlot>>,
}
impl Drop for RollbackGuard<'_> {
    fn drop(&mut self) {
        if let Some(owned_slot) = self.slot.take() {
            let mut st = lock_unpoison(self.state);
            st.reserved_len = st.reserved_len.saturating_sub(1);
            st.free_slots.push(owned_slot);
        }
    }
}
fn lock_unpoison<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}
fn try_enqueue(pool: &UnifiedSlotPool, byte: u8) -> Result<(), EnqueueError> {
    let owned_slot = {
        let mut st = lock_unpoison(&pool.state);
        if st.reserved_len >= st.queue_capacity {
            return Err(EnqueueError::BackpressureFull);
        }
        let slot = st.free_slots.pop().ok_or(EnqueueError::BackpressureFull)?;
        st.reserved_len += 1;
        slot
    };
    let mut guard = RollbackGuard { state: &pool.state, slot: Some(owned_slot) };
    let _ = guard.slot.as_deref_mut().map(|slot_ref| slot_ref.0 = byte);
    let filled_slot = guard.slot.take().ok_or(EnqueueError::BackpressureFull)?;
    lock_unpoison(&pool.queue).push(filled_slot);
    Ok(())
}
let slot = |val| Box::new(FrameSlot(val));
let rb_state = PoolState { free_slots: vec![slot(0)], reserved_len: 1, queue_capacity: 1 };
let rollback = Mutex::new(rb_state);
drop(RollbackGuard { state: &rollback, slot: Some(slot(7)) });
assert_eq!(lock_unpoison(&rollback).reserved_len, 0);
let init = PoolState { free_slots: vec![slot(0), slot(0)], reserved_len: 0, queue_capacity: 1 };
let pool = UnifiedSlotPool { state: Mutex::new(init), queue: Mutex::new(Vec::new()) };
assert_eq!(try_enqueue(&pool, 42), Ok(()));
assert_eq!(try_enqueue(&pool, 99), Err(EnqueueError::BackpressureFull));
```

تلاحظ أن `RollbackGuard` لا يحتاج حقل `reserved: bool` أصلًا ولا مصفوفة خانات مشتركة بقفلٍ ثانٍ: امتلاك `Box<FrameSlot>` داخل `Some(owned_slot)` يثبت بالملكية الحصرية أن الحجز والخانة مملوكان للمنتِج وحده خارج قفل `PoolState`.

فإذا تعثّرت تعبئة `FrameSlot` بـ `panic!` قبل استهلاك `guard.slot.take()` أعاد `Drop` كلًا من `reserved_len` ومقبض `Box<FrameSlot>` إلى `free_slots` ذرّيًا. وعند امتلاء الطابور أو نفاد الخانات الحرة، تفشل المحاولة فورًا دون رفع `reserved_len` ودون إيقاظ زائف.

وفي `examples/level-12-verification/src/service.rs` و`src/slot_pool.rs` (`SlotPool` و`FrameSlot` و`FrameLease`) يكتمل الضمان بأن يُسقط قفل `PoolState` دائمًا قبل استدعاء `space_available.notify_one()` (عبر `release` و`release_capacity` و`release_reserved_slot`)، وتفحص `enqueue_wait_with_timeout` شرط `Instant::now() >= target` فتنتهي المهلة في زمن محدود بدقة.

### 3.2 دورة الإغلاق المنظّم (`Graceful Shutdown`)

**المشكلة:** إيقاف الخادم فجأةً يُضيع الإطارات المقبولة داخل الطابور، أو يترك المنتجين عالقين للأبد في حالة جمود (`Deadlock`) بانتظار مساحة لن تُفرغ أبدًا.

**التشبيه:** يشبه **الإغلاق المنظّم (`Graceful Shutdown`)** إغلاق مقهى في نهاية الدوام: يُغلق الباب أمام الزبائن الجدد أولًا (`ShuttingDown`)، ثم تُنهى طلبات الزبائن الجالسين بالترتيب (`Draining`) قبل إطفاء الأنوار (`Stopped`). **حدود التشبيه:** في الخدمة الفعلية (`CapstoneService` في `examples/level-12-verification/src/service.rs`) نضيف أيضًا حارس إسقاط (`WorkerExitGuard` عبر `Drop`) لإيقاظ المنتظرين فورًا إذا تعثّر العامل بـ `panic!`.

```rust
#[derive(Debug, PartialEq, Eq)]
enum Phase {
    Running,
    Draining,
    Stopped,
}
fn next_step(phase: Phase, queued: usize, shutdown: bool) -> Phase {
    match (phase, shutdown, queued) {
        (Phase::Running, true, _) => Phase::Draining,
        (Phase::Draining, _, 0) => Phase::Stopped,
        (other, _, _) => other,
    }
}
let next = next_step(Phase::Running, 3, true);
assert_eq!(next, Phase::Draining);
assert_eq!(next_step(Phase::Draining, 0, true), Phase::Stopped);
```

تحظر مرحلة `Draining` قبول إطارات جديدة وتوقظ المنتظرين، ولا يُسمح بالانتقال إلى `Stopped` إلا بعد تفريغ جميع الإطارات المقبولة مسبقًا (`queued == 0`). يلخّص المخطط التالي دورة الحياة الكاملة في `examples/level-12-verification/src/service.rs`:

```text
  آلة حالة الإغلاق المنظّم والتفريغ (Graceful Shutdown / Drain):

  [Running] ── submit() ──► حجز سعة + Box<FrameSlot> ──► نسخ خارج القفل (&mut FrameSlot)
      │                         └──► RingQueue<Box<FrameSlot>, N> (examples/level-12-verification)
      │
      ├── WaitWithTimeout ──► يحرّر القفل فورًا وينتظر notified.await بلا Box<FrameSlot> أو FrameLease
      │
      ├── shutdown() ──► [Draining]  (يرفض الجديد بـ ShuttingDown + يوقظ المنتظرين)
      │                      │
      │                      └── يفرّغ الطابور بترتيب FIFO حتى len == 0 ──► [Stopped]
      │
      └── Worker panic / Drop (WorkerExitGuard) ──► [WorkerExited] (إغلاق وإيقاظ فوري)
```

**الحزمة المرجعية القابلة للتشغيل (للمقارنة بعد إكمال `ex-12-invariants`):** استعرض الوحدات الكاملة في [`level-12-verification`](../examples/level-12-verification/):

- البروتوكول المؤطَّر (`FrameRef` صفري النسخ و`FrameKind` و`encode_into` وثوابت `MAGIC_U16` و`PROTOCOL_VERSION` و`HEADER_LEN` فوق [`stack-buf-primitives`](../examples/stack-buf-primitives/)) ومجموع `fletcher16` بتجميع `u32` وبراهين Kani: [`src/protocol.rs`](../examples/level-12-verification/src/protocol.rs)
- الطابور الحلقي العام `RingQueue<T, N>` واختبار Oracle وبراهين Kani: [`src/queue.rs`](../examples/level-12-verification/src/queue.rs)
- خدمة `Tokio` بحوض خانات آمن مخصَّص مسبقًا (`Vec<Box<FrameSlot>>` تحت `#![forbid(unsafe_code)]`)، ونسخ وحيد خارج الأقفال، وسياسة `BackpressurePolicy` وتقرير `ServiceReport` ومقبض `FrameLease` (`16B`) مع `AllocDelta::ZERO`: [`src/slot_pool.rs`](../examples/level-12-verification/src/slot_pool.rs)، [`src/service.rs`](../examples/level-12-verification/src/service.rs)، و[`tests/allocation_budgets.rs`](../examples/level-12-verification/tests/allocation_budgets.rs)
- نواة الحساب و**ضغط طول السلاسل (RLE — Run-Length Encoding)** وبراهين Kani: [`src/math_rle.rs`](../examples/level-12-verification/src/math_rle.rs) و[`src/kani_proofs.rs`](../examples/level-12-verification/src/kani_proofs.rs)

وتكتمل الحزمة بوحدات المعاملات والمصافحة والاختبار العشوائي والتشغيل:

- آلة الحالة `VerifiedTx` (`TxState` و`Draft` و`Signed` و`TxSignatureVerifier` عبر `DomainHmacVerifier` من [`secret-primitives`](../examples/secret-primitives/)) ونطاق مصافحة `HANDSHAKE_MAC_DOMAIN`: [`src/tx.rs`](../examples/level-12-verification/src/tx.rs) و[`src/handshake.rs`](../examples/level-12-verification/src/handshake.rs)
- محرك الاختبار العشوائي (Fuzzing) الحتمي صفري التخصيص (`fuzz_target_bytes` وتقرير `FuzzReport` عبر `encode_into` وحلقة `try_pop` ومولّد `SplitMix64`): [`src/fuzz.rs`](../examples/level-12-verification/src/fuzz.rs)
- المثال التنفيذي الشامل ومواصفات التحقق الاستنتاجي: [`examples/capstone_system.rs`](../examples/level-12-verification/examples/capstone_system.rs)، [`formal/`](../examples/level-12-verification/formal/)، و[`verify_formal.sh`](../examples/level-12-verification/verify_formal.sh)
- **مختبر البداية وتحدي الإنجاز غير المحلول (ابدأ هنا أولًا):** نفّذ `RingQueue<T, N>` و `parse_frame_header` وتحدي الإنجاز `src/milestone.rs` (دفتر الثوابت المختوم + `DrainQueue`) وملفات `drills/` الأربعة في [`ex-12-invariants`](../exercises/ex-12-invariants/src/lib.rs).

### خطأ قريب (Near-Miss)

عند فك ترميز إطار صفري النسخ (`BorrowedFrame<'_>`) داخل نطاق محلي ثم محاولة إخراجه بعد تحرير مخزن البايتات الأصلي `wire`، يتدخّل مدقّق الاستعارة لمنع الاستخدام بعد التحرير (`Use-After-Free`) وقت الترجمة:

```rust
// ❌ إرجاع إطار صفري النسخ يستعير من مخزن شبكة محلي ينتهي عمره بنهاية النطاق
struct BorrowedFrame<'a> {
    seq: u16,
    payload: &'a [u8],
}
fn decode_borrowed_frame(raw: &[u8]) -> Option<BorrowedFrame<'_>> {
    let payload = raw.get(6..)?;
    Some(BorrowedFrame { seq: u16::from_be_bytes([raw[2], raw[3]]), payload })
}
let frame = {
    let wire = vec![b'R', b'L', 0x00, 0x07, 0x00, 0x02, 0xAA, 0xBB];
    decode_borrowed_frame(&wire).unwrap() // خطأ ترجمة E0597: `wire` does not live long enough
};
println!("seq={} payload={:?}", frame.seq, frame.payload);
```

**لماذا يفشل؟** `decode_borrowed_frame(&wire)` تعيد `BorrowedFrame<'_>` يستعير `payload` من `wire` دون نسخ؛ وعند خروج `wire` يُحرَّر المخزن، فيمنع المترجم (`E0597`) الاستخدام بعد التحرير.

لذلك تخصّص `capstone_system` (في `examples/level-12-verification`) مسبقًا خانات `Box<FrameSlot>` مملوكة داخل `SlotPool` بسقف `max_slots`، فتفرض الملكية الحصرية وقت الترجمة تحت `#![forbid(unsafe_code)]` دون أي كود غير آمن.

وفي `examples/level-12-verification/src/service.rs`، يحجز `submit_raw` سعة الطابور و`Box<FrameSlot>` ذرّيًا معًا عبر `SlotPool::try_acquire_reserved` ثم ينسخ الحمولة **مرةً واحدةً** خارج الأقفال تحت `EnqueueSlotGuard` (الذي يتراجع ذرّيًا عبر `release_reserved_slot` عند أي ذعر أو إغلاق)، ويستلم العامل الخانة في `FrameLease` (`16` بايتًا) ويعيدها إلى `SlotPool` عند `Drop` بـ `AllocDelta::ZERO`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نفصل `protocol` و `queue` عن `tokio` `service`؟** لأن **Kani** يُثبت غياب `panic!` وحفظ الثوابت على المحلّل والطابور بسرعة، بينما يختبر **Tokio** الضغط العكسي والإغلاق المنظّم، ويهاجم **Fuzzing** مسار الدمج ببايتات مشوّهة.
- **حدود كل أداة بصدق هندسي:** برهان **Kani** محدود بعتبة `#[kani::unwind]`؛ ومجموع `Fletcher-16` يكشف التلف العرضي فقط ولا يُعدّ مصادقة تشفيرية (استبدله بالتشفير المصادَق **`AEAD`** أو رمز مصادقة الرسائل **`HMAC`** ومقارنة ثابتة الزمن في الإنتاج).
- **متى تتوقف عن هذا التعقيد؟** خصّص هذا المستوى من الصرامة لحدود الشبكة، المحلّلات الثنائية، أنظمة الدفع، والبنية التحتية الحساسة — لا لسكربت عابر.

## خطأ شائع

> **الخطأ:** استخدام `unbounded_channel`، أو فهرسة `raw[..len]`، أو فصل حجز `reserved_len` عن `free_slots` عبر قفلين منفصلين (مما يسبّب فقدان إيقاظ أو إيقاظًا ذاتيًا)، أو احتجاز `Box<FrameSlot>` عبر `.await`.
> **التصحيح:** افرض سعة محدودة و`split_at_checked`، وانسخ مرةً واحدةً في خانة `Box<FrameSlot>` مملوكة مخصَّصة مسبقًا، ووحّد `free_slots` و`max_slots` و`reserved_len` و`queue_capacity` داخل `Mutex<PoolState>` واحد مع فحص `Instant::now() >= target`.

## توقّع النتيجة

في `CapstoneService` (`examples/level-12-verification`)، إذا أُغلق النظام عبر `shutdown()` بينما يحتوي `RingQueue` على 3 إطارات مقبولة مسبقًا، ثم حاول منتِج إرسال إطار رابع، ماذا يحدث لكل من الإطارات الثلاثة والإطار الرابع؟

```rust
#[derive(Debug, PartialEq, Eq)]
enum Admission {
    Accepted,
    ShuttingDown,
}

fn admit(closed: bool) -> Admission {
    if closed { Admission::ShuttingDown } else { Admission::Accepted }
}

let buffered = 3usize;
let late_submit = admit(true);
println!("late={late_submit:?}, drained={buffered}");
```

<details>
<summary>تحقق من توقعك</summary>

يُرفض الإطار الرابع فورًا بـ **`ShuttingDown`**، ويوقظ النظام أي منتِج متوقف على الضغط العكسي، ثم يواصل العامل تفريغ الإطارات الثلاثة المقبولة مسبقًا بالكامل قبل الخروج — **بلا جمود وبلا فقدان صامت**.

</details>

## تحدي التخرج المعماري (Principal Systems Capstone)

لماذا لا يكفي نوع فارغ `Order<Authorized>` بحجم `0` بايت لإثبات تفويض التسوية؟ إذا قبلت `settle` بطاقة تفويض فارغة مع معاملَين منفصلَين `seq` و `amt` يمرّرهما المستدعي، نقع في **هجوم الوكيل المرتبك (`Confused-Deputy`)**: يمكن استغلال تفويض شرعي لمبلغ `60` لتسوية مبلغ بديل `90` دون أن يكشف المترجم التبديل.

الحل المعماري هو **ربط الحمولة داخل بطاقة التفويض (`Payload-Bound Typestate`)**: نخزّن `(seq, amt)` في حقول خاصة داخل `Order<S>`، ويوقّعهما `ServerGate` ضمن نطاق صريح قبل الترقية إلى `Order<Authorized>`، فلا تقبل `settle` سوى الأمر المفوَّض نفسه وتقرأ منه `order.seq()` و `order.amt()`.

صمّم نواة بوابة تسوية عالية الضمان (`mod capstone_gate`) تحت `#![no_std]` و `#![forbid(unsafe_code)]` تجمع أربع ركائز معمارية وأمنية مترابطة:

1. **آلة حالة مختومة ومربوطة بالحمولة (`Payload-Bound Sealed Typestate`):** مراحل `Pending(()) -> Authorized(())` محمية بـ `mod sealed` و `PhantomData<fn() -> S>` مع حقول خاصة `seq: u64` و `amt: u32` داخل `Order<S>` ودوال قراءة فقط `seq()` و `amt()`، مع تأكيد وقت الترجمة أن علامة الحالة لا تضيف أي بايت فوق الحمولة المربوطة.
2. **مصادقة مملوكة للخادم وتصفير تلقائي للمفتاح:** مدقّق `ServerGate` يصفّر مفتاحه السري (`32` بايتًا) تلقائيًا عند الإسقاط عبر `ZeroizeOnDrop`، ويحسب وسم `HMAC-SHA256` مفصول النطاق فوق `CAPSTONE_DOMAIN` و `seq.to_be_bytes()` و `amt.to_be_bytes()` بمقارنة ثابتة الزمن.
3. **تسوية بلا معاملات منفصلة وذرية الثوابت:** دالة `SettlementCore::settle(&mut self, order: Order<Authorized>)` لا تقبل أي `seq` أو `amt` من المستدعي، وتفرض رتابة التسلسل (`seq > last_seq`) وسقف الحصة (`used <= limit` عبر `checked_add`) دون أي تعديل جزئي عند الفشل.
4. **مسار تدقيق مغلق على الفشل (`Fail-Closed Audit Trail`):** سجل تدقيق محدود السعة (`audit_cap`) يرفض التسوية صراحةً عند امتلائه قبل تعديل أي عدّاد.

**متطلبات الفشل والأمن الإلزامية:** اختبر رفض الوسم الصفري، وتبديل المبلغ بوسم صالح لمبلغ آخر (`Cross-Parameter Tampering`)، وإعادة تشغيل تسلسل قديم، وتجاوز الحصة، وتشبّع سجل التدقيق.

ثم نفّذ محلّل ترويسة الإطار في [`exercises/ex-12-invariants/src/frame.rs`](../exercises/ex-12-invariants/src/frame.rs) والمشروع الكامل في [`exercises/ex-12-invariants/src/milestone.rs`](../exercises/ex-12-invariants/src/milestone.rs) وقارنه بـ [`examples/level-12-verification/`](../examples/level-12-verification/).

قبل فتح الحل المقترح أدناه، تحقّق في تصميمك أن الحقلين `seq` و`amt` خاصّان داخل `Order<S: State>` وأن `mod sealed` مغلقة على `Pending(())` و`Authorized(())`؛ فلا تملك أي شيفرة خارجية طريقًا لترقية `Order<Pending>` إلى `Order<Authorized>` إلا عبر بوابة التوقيع `ServerGate::verify`:

<details>
<summary>الحل المقترح</summary>

نلخّص هنا نواة بوابة التسوية `pub mod capstone_gate` تحت `#![forbid(unsafe_code)]` (وللمنظومة الإنتاجية الكاملة راجع [`examples/level-12-verification/`](../examples/level-12-verification/)):

```rust
// [خارجي: يتطلب حزم hmac و sha2 و zeroize]
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod capstone_gate {
    use core::marker::PhantomData;
    use hmac::{digest::KeyInit, Hmac, Mac};
    use zeroize::{ZeroizeOnDrop, Zeroizing};

    mod sealed {
        pub trait Sealed {}
    }
    pub trait State: sealed::Sealed {}
    pub struct Pending(());
    pub struct Authorized(());
    impl sealed::Sealed for Pending {}
    impl sealed::Sealed for Authorized {}
    impl<T: sealed::Sealed> State for T {}

    pub struct Order<S: State> {
        seq: u64,
        amt: u32,
        _state: PhantomData<fn() -> S>,
    }
    impl Order<Pending> {
        pub const fn new(seq: u64, amt: u32) -> Self {
            Self { seq, amt, _state: PhantomData }
        }
    }
    impl<S: State> Order<S> {
        pub const fn seq(&self) -> u64 {
            self.seq
        }
        pub const fn amt(&self) -> u32 {
            self.amt
        }
    }
    const _: () = assert!(
        core::mem::size_of::<Order<Authorized>>() == core::mem::size_of::<Order<Pending>>()
    );

    pub const CAPSTONE_DOMAIN: &[u8] = b"capstone-order-v1";

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum GateError {
        InvalidOrderTag,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SettlementError {
        ReplayDetected,
        AuditLogFull,
        QuotaExceeded,
    }

    #[derive(ZeroizeOnDrop)]
    pub struct ServerGate {
        key: [u8; 32],
    }
    impl ServerGate {
        pub const fn new(key: [u8; 32]) -> Self {
            Self { key }
        }

        fn mac_for(&self, seq: u64, amt: u32) -> Hmac<sha2::Sha256> {
            let mut block = Zeroizing::new([0u8; 64]);
            block[..32].copy_from_slice(&self.key);
            let mut mac = Hmac::<sha2::Sha256>::new((&*block).into());
            mac.update(CAPSTONE_DOMAIN);
            mac.update(&seq.to_be_bytes());
            mac.update(&amt.to_be_bytes());
            mac
        }

        pub fn sign(&self, seq: u64, amt: u32) -> [u8; 32] {
            self.mac_for(seq, amt).finalize().into_bytes().into()
        }

        pub fn verify(
            &self,
            order: Order<Pending>,
            tag: &[u8],
        ) -> Result<Order<Authorized>, GateError> {
            self.mac_for(order.seq, order.amt)
                .verify_slice(tag)
                .map_err(|_| GateError::InvalidOrderTag)?;
            Ok(Order { seq: order.seq, amt: order.amt, _state: PhantomData })
        }
    }

    pub struct SettlementCore {
        used: u32,
        limit: u32,
        last_seq: u64,
        audit_len: usize,
        audit_cap: usize,
    }
    impl SettlementCore {
        pub const fn new(limit: u32, audit_cap: usize) -> Self {
            Self { used: 0, limit, last_seq: 0, audit_len: 0, audit_cap }
        }

        pub fn settle(&mut self, order: Order<Authorized>) -> Result<u32, SettlementError> {
            if order.seq() <= self.last_seq {
                return Err(SettlementError::ReplayDetected);
            }
            if self.audit_len >= self.audit_cap {
                return Err(SettlementError::AuditLogFull);
            }
            let next_used = self
                .used
                .checked_add(order.amt())
                .filter(|&updated| updated <= self.limit)
                .ok_or(SettlementError::QuotaExceeded)?;
            self.used = next_used;
            self.last_seq = order.seq();
            self.audit_len += 1;
            Ok(next_used)
        }
    }
}

#[test]
fn verify_capstone_invariants() {
    use capstone_gate::{GateError, Order, ServerGate, SettlementCore, SettlementError};

    let gate = ServerGate::new([7u8; 32]);
    let sig = gate.sign(1, 60);

    assert_eq!(gate.verify(Order::new(1, 60), &[0u8; 32]).err(), Some(GateError::InvalidOrderTag));
    assert_eq!(gate.verify(Order::new(1, 90), &sig).err(), Some(GateError::InvalidOrderTag));

    let authorized = gate.verify(Order::new(1, 60), &sig).unwrap();
    let mut core = SettlementCore::new(100, 1);
    assert_eq!(core.settle(authorized), Ok(60));

    let replay = gate.verify(Order::new(1, 10), &gate.sign(1, 10)).unwrap();
    assert_eq!(core.settle(replay), Err(SettlementError::ReplayDetected));

    let audit_overflow = gate.verify(Order::new(2, 10), &gate.sign(2, 10)).unwrap();
    assert_eq!(core.settle(audit_overflow), Err(SettlementError::AuditLogFull));

    let mut tight_core = SettlementCore::new(50, 2);
    let over_quota = gate.verify(Order::new(1, 60), &sig).unwrap();
    assert_eq!(tight_core.settle(over_quota), Err(SettlementError::QuotaExceeded));
}
```

**لماذا تغلق هذه الوحدة الثغرات المعمارية الأربع معًا؟**
- **آلة حالة مختومة ومربوطة بالحمولة:** `mod sealed` والحقول الخاصة داخل `Order<S: State>` تمنع تزوير `Order<Authorized>` أو تبديل المبلغ، ويُثبت `size_of` أن `PhantomData<fn() -> S>` صفري الكلفة.
- **حماية المفتاح وفصل النطاق:** يصفّر `#[derive(ZeroizeOnDrop)]` مفتاح `ServerGate` وكتلة `Zeroizing<[u8; 64]>` تلقائيًا، ويربط `HMAC-SHA256` نطاق `CAPSTONE_DOMAIN` مع `(seq, amt)` لمنع `Cross-Parameter Tampering`.
- **ذرية التسوية وإغلاق التدقيق على الفشل:** تفحص `SettlementCore::settle(&mut self, order: Order<Authorized>)` الرتابة وسعة التدقيق وسقف الحصة بـ `checked_add` قبل أي تعديل للحالة.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

يجمع هذا الملحق المرجع المعماري الكامل لمشروع التخرج في `examples/level-12-verification`: مخطط النظام، مصفوفة تتبّع المستويات L1–L12، عقود `CapstoneService` (`T: 'static` و `Send`/`Sync` و `Pin` و `Kani`)، قائمة النشر والمراقبة، ومعيار اعتماد الفريق الأحمر (`Red-Team Sign-Off`).

### 1. مخطط `capstone_system` ومصفوفة تتبّع المستويات (L1–L12)

يتتبّع المخطط التالي رحلة البايتات غير الموثوقة عبر الطبقات الأربع للنظام المرجعي في `examples/level-12-verification`:

```text
  Untrusted Wire Bytes (&[u8])
               │
               ▼
  ┌──────────────────────────────────────────────────────────┐
  │ 1. protocol (Big-Endian Framed Codec, Zero-Panic)        │
  │    MAGIC("RL") | ver | kind | seq | len | Fletcher-16 u16│
  └───────────────────────────┬──────────────────────────────┘
                              │ FrameRef -> reserve Box<FrameSlot> -> lock-free write_from -> push Box
                              ▼
  ┌───────────────────────────────────────────────────────────────────────────────────────────────┐
  │ 2. Owned Slot Pool & Queue (examples/level-12-verification: SlotPool + RingQueue<Box, N>)     │
  │    Pre-allocated Box<FrameSlot>, 8B move, len <= N, 0 leased across .await, forbid(unsafe)    │
  └───────────────────────────┬───────────────────────────────────────────────────────────────────┘
                              │ Lease-Free WaitWithTimeout / Concrete FrameLease (RAII, no dyn)
                              ▼
  ┌──────────────────────────────────────────────────────────┐
  │ 3. service (Tokio CapstoneService + ServiceHandle)       │
  │    RejectWhenFull | WaitWithTimeout + Graceful Shutdown  │
  └───────────────────────────┬──────────────────────────────┘
                              │
         ┌────────────────────┼────────────────────┐
         ▼                    ▼                    ▼
   [proptest]        [zero-alloc fuzz &      [Kani Proofs]
   Roundtrip &        cargo-fuzz template]    #[cfg(kani)]
   VecDeque Oracle    Zero-panic streams      protocol & queue
```

| المستوى | المكوّن في `capstone_system` | القرار الهندسي المطبَّق |
| --- | --- | --- |
| **L1–L2 الملكية والأنواع** | `FrameRef<'a>` و `FrameLease` و `ProtocolError` (`examples/level-12-verification`) | فصل الاستعارة صفرية النسخ عن مقبض استئجار RAII (`<= 24` بايتًا) وتمثيل الأخطاء بـ `enum` |
| **L3 الهندسة والتنظيم** | تقسيم وحدات `level-12-verification` | حدود وحدات واضحة (`math_rle`/`tx`/`kani_proofs`/`protocol`/`queue`/`slot_pool`/`service`/`fuzz`) |
| **L4–L5 التزامن والخدمات** | `service::CapstoneService` (`examples/level-12-verification`) | حوض خانات مخصَّص مسبقًا ونسخ حمولة خارج القفل وانتظار خالٍ من استئجار `Box<FrameSlot>` عبر `.await` مع `Notify` وإغلاق منظّم |
| **L6 أمن التطبيقات (`OWASP`)** | `protocol::decode_frame` و `CapstoneService` (`examples/level-12-verification`) | حدود دفاعية للمدخلات المشوّهة وسقف `MAX_PAYLOAD_LEN` ضد `DoS` |
| **L7–L8 السلامة والأداء** | `SlotPool` + `RingQueue<Box<FrameSlot>, N>` (`examples/level-12-verification`) + `fletcher16` + `encode_into` | تخصيص مسبق لـ `Box<FrameSlot>` عند الإقلاع، صفر تخصيص في المسار الساخن، مقبض `FrameLease` بحجم `16` بايتًا بلا `dyn`، وجذر `#![forbid(unsafe_code)]` لكامل الحزمة |
| **L9–L10 التشفير و `no_std`** | تخطيط Big-Endian وفحص النزاهة | نواة قابلة لـ `core`-only واستبدال المجموع بـ `AEAD` و**التشفير ما بعد الكمّي (`PQC`)** في الإنتاج |
| **L11–L12 التحصين والبرهان** | `fuzz` + `proptest` + `#[cfg(kani)]` | اختبار عشوائي صفري التخصيص (`fuzz_target_bytes`)، Oracle للطابور، وبرهان صوري محدود |

### 2. عقود التزامن والتثبيت والبرهان في `CapstoneService` (`examples/level-12-verification/src/service.rs`)

- **قيود الأعمار (`T: 'a` مقابل `T: 'static`):** `F: 'static` في `spawn` لا يعني أن البيانات تعيش للأبد، بل أنها **لا تحتوي مراجع قصيرة العمر** فتستطيع مهمة `tokio::spawn` امتلاكها وإسقاطها عند الانتهاء.
- **`Send + Sync` وعقد `FrameLease` الملموس:** `T: Send` يضمن أمان النقل بين خيوط مجدول `Tokio`، و `T: Sync` يضمن أمان مشاركة `&T` عبر `Arc`. يُسقَط `MutexGuard` (`!Send`) صراحةً قبل نسخ الحمولة وقبل أي `.await`، ولا يحتفظ أي منتِج بـ `Box<FrameSlot>` أثناء الانتظار؛ بينما يمرّر العامل وحده `FrameLease` ملموسًا (`Option<Box<FrameSlot>>` + `Arc<SlotPool>` بحجم `16` بايتًا بلا `dyn` وبصفر تخصيص إضافي) للمعالج فيُعيد الخانة إلى `SlotPool` عند `Drop` حتى عند `panic!`:

```rust
// [خارجي: توقيع من examples/level-12-verification/src/service.rs (يتطلب tokio)]
use core::future::Future;
fn spawn_contract<FrameLease, ServiceConfig, F, Fut>(
    _config: ServiceConfig,
    mut _handler: F,
) where
    F: FnMut(FrameLease) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let _ = &mut _handler;
}
```

يضمن قيد `F: Send + 'static` إمكانية نقل المعالج إلى مهمة `tokio::spawn` مستقلة بلا مراجع قصيرة العمر، بينما يضمن `Fut: Send` سلامة تنقّل المستقبل الناتج بين خيوط المجدول عبر نقاط `.await`.
- **التثبيت (`Pin`) ومنع `Lost Wakeup`:** يسجّل `Notified` عنوانه في قائمة داخلية؛ لذا يثبّته `tokio::pin!(notified)` على المكدس ويفعّله `notified.as_mut().enable()` **قبل** تحرير قفل `Mutex` لمنع ضياع الإشعار:

```rust
// [خارجي: نمط منع Lost Wakeup في examples/level-12-verification/src/service.rs (يتطلب tokio)]
async fn wait_for_space(space_available: &tokio::sync::Notify) {
    let notified = space_available.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    notified.await;
}
```

**لماذا نستدعي `enable()` قبل تحرير القفل؟** لأن `tokio::pin!(notified)` يثبّت عنوان المستقبل على المكدس ثم يسجّله `enable()` في قائمة الإشعار قبل تحرير القفل، فيستحيل ضياع الإشعار (`Lost Wakeup`) بين التحقق والانتظار.
- **حزمة برهان Kani لمحلّل البروتوكول (`decode_frame`):** تثبت عدم وقوع `panic!` لأي شريحة مشوّهة حتى 24 بايتًا (بحدّ `#[kani::unwind(26)]` يغطّي 22 بايتًا كحد أقصى في `fletcher16` زائد هامش الخروج):

```rust
// [أداة: يتطلب cargo-kani — الملف الكامل في examples/level-12-verification/src/protocol.rs]
#[cfg(kani)]
mod verification {
    use super::decode_frame;
    #[kani::proof]
    #[kani::unwind(26)]
    fn prove_protocol_decode_never_panics() {
        let buf: [u8; 24] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let _ = decode_frame(&buf[..len]);
    }
}
```

يمثّل الزوج الرمزي `(buf, len)` جميع الإطارات الصالحة والمشوّهة حتى `24` بايتًا، فيُبرهن Kani تحت `#[kani::unwind(26)]` استحالة وقوع أي `panic!` أو فيضان أو قراءة خارج الحدود داخل `decode_frame`.

### 3. قوائم التحقق للإنتاج والمراقبة ومعيار اعتماد الفريق الأحمر (`Red-Team Sign-Off`)

| البوابة | معيار القبول قبل الإطلاق الإنتاجي | أمر التحقق |
| --- | --- | --- |
| **البناء والانضباط** | صفر تحذيرات تحت `#![forbid(unsafe_code)]` على كامل الحزمة و`-D warnings` | `cargo clippy --all-targets -- -D warnings` |
| **الخصائص والعشوائية** | اجتياز `proptest` + `fuzz` + حفظ بذور `proptest-regressions/` | `cargo test --locked --manifest-path examples/Cargo.toml -p level-12-verification` |
| **البرهان الصوري** | نجاح `Kani` و `Verus` و `Creusot` بلا `UNREACHABLE` مريبة | `./examples/level-12-verification/verify_formal.sh --strict` |
| **المراقبة والضغط العكسي** | عدّادات ذرية (`accepted`/`rejected`/`drained`) وتنبيه عند تشبّع الطابور | مراجعة `ServiceCounters` وسجلات `tracing` المهيكَلة |
| **اعتماد الفريق الأحمر** | رمز مصادقة الرسالة `HMAC-SHA256`/AEAD بمقارنة ثابتة الزمن، حدود `MAX_PAYLOAD_LEN`، وتصفير `ZeroizeOnDrop` | مراجعة `DomainHmacVerifier` واختبارات حجب الخدمة |

لتثبيت هذه البوابات دون كود اختبار مكرّر، تعتمد `level-12-verification` على [`examples/rl-test-utils/src/lib.rs`](../examples/rl-test-utils/src/lib.rs) (`SplitMix64` و`assert_send_sync`) لبناء حزم الاختبار الحتمي وتأكيدات التزامن السكونية، وعلى [`examples/rl-alloc-counter/src/lib.rs`](../examples/rl-alloc-counter/src/lib.rs) (`CountingAllocator` و`assert_zero_allocs`) للبرهنة العملية على انعدام التخصيص في المسارات الساخنة.

---

- المعمارية عالية الموثوقية تجمع **بروتوكولًا بلا `panic!`** + **طابورًا محدود السعة بضغط عكسي** + **خدمة `Tokio` بإغلاق منظّم** + **تحققًا متدرجًا (`proptest` + `fuzz` + `Kani`)**.
- فصل النواة النقية (`protocol` و `queue`) عن غلاف التشغيل غير المتزامن هو ما يجعل البرهان الصوري والاختبار العشوائي (`Fuzzing`) عمليين وسريعين.
- صُمِّم هذا المرجع ليكون **بديلًا مرجعيًا تامًا ومستقلًا** يجمع المبادئ الأولى والتحقق الآلي والمختبرات الإنتاجية، بينما تبقى *High Assurance Rust* و *The Rustonomicon* و *Rust Atomics and Locks* **مراسي توثيق وتحقق معيارية** إلى جانب بناء الأنظمة الحقيقية واختبارها.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [Rust for Rustaceans](https://rust-for-rustaceans.com/)، [Kani Docs](https://model-checking.github.io/kani/)، [Tokio Docs](https://tokio.rs/tokio/tutorial)، [Writing an OS in Rust](https://os.phil-opp.com/) | **السابق:** [12.4 تصميم الثوابت الموجَّه بالبرهان](04-proof-oriented-invariant-design.md) | **التالي:** [20.1 طبقة الربط، العنونة، وترجمة عناوين الشبكة (`NAT`)](../level-20-network-edge-and-protocols/01-ip-link-and-addressing.md) | **الدليل:** [دليل المستوى](./README.md)
