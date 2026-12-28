# 12.5 مشروع التخرج المعماري (`Capstone Principal Systems & Security Architecture`)

مهندس النظم الرئيسي لا يبني ميزات متناثرة؛ بل يجمع طبقات المستويات الاثني عشر في **نظام مصغّر متكامل (`capstone_system`)** يفصل النواة النقية القابلة للبرهان الصوري (`protocol` + `queue` تحت `#![forbid(unsafe_code)]`) عن غلاف التشغيل غير المتزامن (`tokio` `service` بالضغط العكسي والإغلاق المنظّم)، ويخضعها جميعًا لطبقات تحقق متدرجة (`proptest` + `fuzz` + `Kani`).

**خريطة الدرس:** برنامج عملي قصير يجمع فك الإطار والضغط العكسي في خط أنابيب واحد ← فكّ الإطارات الصفري للنسخ ← المخزن المحدود على المكدس ← القفل الموحّد والانتظار الخالي من الاستئجار ودورة الإغلاق المنظّم ← ملحق التحصين المتقدّم للإنتاج.

## مثال عملي: خط أنابيب تخرج مصغّر (فكّ إطار + ضغط عكسي بلا `panic!`)

**المشكلة:** قبول حزم شبكة غير مفحوصة أو تراكمها في طابور بلا سقف يحوّل أي مدخل مبتور أو فيضان طلبات إلى `panic!` أو استنزاف كامل للذاكرة (`OOM`).

**التشبيه:** فكّر في `admit_frame` كـ **بوابة مطار مزدوجة الحراسة**: الحارس الأول يفحص سلامة التذكرة ومقاس الحقيبة (`split_at_checked(6)` و `rest.get(..len)`)، والحارس الثاني يرفض الدخول عند امتلاء الصالة (`if q.len() >= cap` — **الضغط العكسي / `Backpressure`**)؛ ويتوقف التشبيه هنا لأن الغلاف غير المتزامن لاحقًا يحتاج أيضًا إلى قفل موحّد وإغلاق منظّم.

```rust
fn admit_frame(raw: &[u8], q: &mut Vec<u16>, cap: usize) -> Result<u16, &'static str> {
    let (h, rest) = raw.split_at_checked(6).ok_or("truncated")?;
    if h[0..2] != *b"RL" || rest.get(..usize::from(u16::from_be_bytes([h[4], h[5]]))).is_none() {
        return Err("invalid_frame");
    }
    if q.len() >= cap {
        return Err("full");
    }
    q.push(u16::from_be_bytes([h[2], h[3]]));
    q.last().copied().ok_or("full")
}
fn main() {
    let mut q = Vec::new();
    assert_eq!([b"RL\x00\x07\x00\x00"; 2].map(|f| admit_frame(f, &mut q, 1)), [Ok(7), Err("full")]);
}
```

**شرح خطوةً بخطوة:**
1. تفصل `split_at_checked(6)` الترويسة وتتحقق من البصمة السحرية `*b"RL"` وطول الحمولة بصفر `unsafe` وصفر `panic!`.
2. يفحص الشرط `q.len() >= cap` سقف السعة، فيُقبل الإطار الأول (`Ok(7)`) ويُرفض الإطار الثاني بضغط عكسي صريح (`Err("full")`).
3. يثبت `assert_eq!` النتيجة `[Ok(7), Err("full")]`؛ والآن نفصّل كل طبقة من طبقات نظام التخرج على حدة.

---

## 1. طبقة البروتوكول (`protocol`): فكّ الترميز صفري النسخ بلا `panic!`

**المشكلة:** فهرسة بايتات الشبكة مباشرةً (`raw[..len]`) تحوّل أي حزمة مبتورة من مهاجم إلى `panic!` يُسقط الخدمة (**حجب الخدمة `DoS`**)، بينما نسخ كل حمولة إلى `Vec` جديد يهدر الذاكرة والأداء.

**التشبيه:** يشبه فكّ الترميز الصفري للنسخ مفتّش جمارك يفحص غلاف طرد مختوم ويقرأ ملصق الوزن قبل الإشارة لمحتواه في مكانه دون تفريغه في صندوق جديد؛ فإن كان الملصق ممزقًا أو الوزن مبالغًا فيه رُفض فورًا. **حدود التشبيه:** استعارة الحمولة مباشرةً (`Frame<'a>`) تقيّد عمر الإطار بعمر مخزن السلك، لذا ينسخ نظام التخرج بايتات الحمولة الفعلية فقط إلى حوض خانات مخصَّص مسبقًا على الكومة ويمرّر مقبض `FrameLease` مضغوطًا عبر المهام.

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

**شرح خطوةً بخطوة:**
1. تقسم `split_at_checked(6)` الشريحة بأمان وتعيد `Err(ProtoErr::Truncated)` إذا قلّ طول الحزمة عن 6 بايتات دون أي `panic!`.
2. تفحص الدالة البصمة السحرية `*b"RL"` وتقرأ `seq` و `len` بترتيب `Big-Endian`، ثم ترفض أي طول يتجاوز السقف `64`.
3. الآن نقتطع الحمولة نفسها بصفر نسخ في `Frame<'a>` باستخدام العمر المختصر `'_` و `rest.get(..len)`:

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

**شرح خطوةً بخطوة:**
1. يربط العمر المختصر `'_` في `Option<Frame<'_>>` عمر `payload` بعمر الشريحة `rest` تلقائيًا فيمنع أي مؤشر معلّق (`E0597`).
2. تعيد `rest.get(..len)` القيمة `None` عند نقص البايتات (`len = 5` على شريحة بطول 2) بدل `panic!` الفهرسة المباشرة.
3. ينتج `Frame { seq: 7, payload }` بصفر تخصيص كومة وصفر نسخ لبايتات الحمولة.

---

## 2. طبقة الطابور المحدود (`queue`): `Const Generics` و `core::array::from_fn`

**المشكلة:** استخدام قناة غير محدودة (`unbounded_channel`) يسمح لمنتِج سريع بتكديس ملايين الرسائل عند بطء المستهلك حتى تنفد الذاكرة (`OOM` — *Out of Memory*) وتنهار الخدمة.

**التشبيه:** يشبه الطابور المحدود رفّ تسليم في مطعم يتسع لصينيتين فقط؛ عندما يمتلئ الرف يُعيد الصينية الثالثة للنادل صراحةً (**ضغط عكسي — `Backpressure`**) بدل تكديس الصواني حتى تنهار الطاولة. **حدود التشبيه:** يوضّح `BoundedStack` أدناه الفكرة بترتيب **الداخل أخيرًا يخرج أولًا (`LIFO`)**، بينما يستخدم نظام التخرج (`examples/level-12-verification`) طابورًا حلقيًا بترتيب **الداخل أولًا يخرج أولًا (`FIFO`)**.

نحجز مصفوفة الخانات عبر `const N: usize` ونبنيها بـ **`core::array::from_fn(|_| None)`** بدل `[None; N]` لأن `[None; N]` تشترط `Option<T>: Copy` بينما العناصر المملوكة (`String` أو مقابض الخانات) ليست `Copy`. وفي نظام التخرج الإنتاجي لا نُضمّن إطارات بحجم `1 KiB` داخل الطابور على المكدّس، بل نُخزّن مقابض خانات مضغوطة (8 بايتات) تشير إلى حوض مخصَّص مرة واحدة على الكومة، فيبقى المكدّس صغيرًا ويقتصر زمن حيازة قفل الطابور على نقل 8 بايتات فقط:

```rust
#![forbid(unsafe_code)]
struct BoundedStack<T, const N: usize>([Option<T>; N], usize);
impl<T, const N: usize> BoundedStack<T, N> {
    fn push(&mut self, item: T) -> Result<(), T> {
        if self.1 >= N {
            return Err(item);
        }
        self.0[self.1] = Some(item);
        self.1 += 1;
        Ok(())
    }
}
let mut s: BoundedStack<String, 2> = BoundedStack(core::array::from_fn(|_| None), 0);
assert!(s.push("a".into()).is_ok() && s.push("b".into()).is_ok() && s.push("c".into()).is_err());
```

**شرح خطوةً بخطوة:**
1. تُنشئ `core::array::from_fn(|_| None)` كل خانة مستقلة دون نسخ، وتعمل بأمان حتى عند `N == 0`.
2. عند امتلاء السعة (`self.1 == N`) ترفض `push` العنصر وتعيد ملكيته في `Err(item)` ليقرر المنتِج الانتظار أو إسقاطه.
3. وعند سحب عنصر غير `Copy` من المصفوفة، نستخدم **`Option::take()`** لنقل الملكية وإحلال `None` مكانها بلا `unsafe`:

```rust
fn pop_slot<T>(slots: &mut [Option<T>], top: &mut usize) -> Option<T> {
    if *top == 0 {
        return None;
    }
    *top -= 1;
    slots[*top].take() // ينقل الملكية دون اشتراط T: Copy
}
let mut slots = [Some(String::from("f-1")), Some(String::from("f-2"))];
let mut top = 2;
assert_eq!(pop_slot(&mut slots, &mut top).as_deref(), Some("f-2"));
assert_eq!(pop_slot(&mut slots, &mut top).as_deref(), Some("f-1"));
println!("bounded stack backpressure verified");
// bounded stack backpressure verified
```

**شرح خطوةً بخطوة:**
1. يفحص السطر الثاني خلوّ المكدس (`*top == 0`) لتفادي نقصان الفيضان (`underflow`) في `usize`.
2. تستبدل `slots[*top].take()` القيمة `Some(String)` بـ `None` وتعيد ملكية `String` بأمان تام دون الحاجة لـ `Clone` أو `Copy`.
3. تضمن هذه البنية معًا سعة ثابتة على المكدس بصفر `unsafe` وضغط عكسي صريح.

---

## 3. طبقة الخدمة (`service`): القفل الموحّد، الانتظار الخالي من الاستئجار، والإغلاق المنظّم

### 3.1 القفل الموحّد (`Unified Lock`) والانتظار الخالي من الاستئجار (`Lease-Free .await`)

**القاعدة الجوهرية:** دمج قائمة الخانات الحرة والطابور الحلقي تحت قفل `Mutex` واحد، مع حظر احتجاز أي مقبض خانة (`FrameLease`) عبر `.await`، يُخفّض حيازات القفل عند الإدراج إلى النصف ويلغي تجويع المنتجين (**`Slot Starvation`**) رياضيًا.

**المشكلة:** فصل قفل الحوض عن قفل الطابور يضاعف حيازات القفل وزمن الذيل (**`Tail Latency`**)، كما أن احتجاز خانة عبر `.await` أثناء امتلاء الطابور يُجوّع المنتجين النشطين.

**التشبيه:** يشبه القفل الموحّد شباك استقبال يجمع سجلّ الغرف ومفاتيحها في نافذة واحدة؛ فلا يتسلّم النزيل مفتاحًا قبل تأكيد توفر غرفة شاغرة، ومن ينتظر في الصالة لا يحتفظ بمفتاح في جيبه. **حدود التشبيه:** في `CapstoneService`، عند توفر السعة، ينسخ المنتِج الحمولة (`<= 1 KiB`) ويدفع مقبض الخانة داخل القسم الحرج الموحّد نفسه ثم يحرّر القفل فورًا، بينما يحتفظ العامل وحده بمقبض `FrameLease` (بأمان `RAII` عند `Drop`) خارج القفل.

| البُعد المعماري | قفلان منفصلان + استئجار عبر `.await` | قفل حالة موحّد + انتظار خالٍ من الاستئجار |
| --- | --- | --- |
| **حيازات القفل عند الإدراج** | حيازتان (الحوض ثم الطابور) | حيازة واحدة (حالة موحّدة) |
| **احتجاز خانة عبر `.await`** | يحتفظ المنتِج بـ `FrameLease` أثناء الانتظار | صفر خانات محجوزة لدى المنتظرين |
| **تجويع المنتجين (`Starvation`)** | ممكن تحت ضغط عكسي متزامن | مستحيل لثبات `free + queued + worker == N + 1` |
| **أمان `RAII` عند `panic!`** | يُعيد الخانة عند `Drop` | يُعيد الخانة إلى الحوض الموحّد عند `Drop` |

يمثّل المثال التالي نواة الحالة الموحّدة: قفل واحد يحرس قائمة الخانات الحرة والطابور معًا، ويرفض عند الامتلاء دون حجز أي خانة:

```rust
struct UnifiedState {
    free_slots: Vec<u8>,
    queue: Vec<u8>,
    cap: usize,
}
fn try_enqueue(state: &std::sync::Mutex<UnifiedState>, seq: u8) -> Result<(), &'static str> {
    let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
    if g.queue.len() >= g.cap {
        return Err("full");
    }
    g.free_slots.pop().ok_or("no_slot").map(|_| g.queue.push(seq))
}
let st = std::sync::Mutex::new(UnifiedState { free_slots: vec![1, 2], queue: vec![], cap: 1 });
assert_eq!((try_enqueue(&st, 9), try_enqueue(&st, 10)), (Ok(()), Err("full")));
```

**شرح خطوةً بخطوة:**
1. تفحص `try_enqueue` سعة الطابور (`g.queue.len() >= g.cap`) **قبل** سحب أي خانة من `free_slots` داخل القسم الحرج الموحّد نفسه.
2. عند امتلاء الطابور يعيد الاستدعاء الثاني `try_enqueue(&st, 10)` الخطأ `Err("full")`، وتبقى الخانة الحرة المتبقية داخل `free_slots` ولا تُحجز عبر أي انتظار، فلا يحدث أي تجويع للمنتجين أو للعامل.
3. بعد مغادرة الدالة يُسقَط `g` تلقائيًا، ما يضمن عدم حمل `MutexGuard` ولا أي خانة عبر `notified.await` أو `tokio::time::timeout_at`.

### 3.2 دورة الإغلاق المنظّم (`Graceful Shutdown`)

**المشكلة:** إيقاف الخادم فجأةً يُضيع الإطارات المقبولة داخل الطابور، أو يترك المنتجين عالقين للأبد في حالة جمود (`Deadlock`) بانتظار مساحة لن تُفرغ أبدًا.

**التشبيه:** يشبه **الإغلاق المنظّم (`Graceful Shutdown`)** إغلاق مقهى في نهاية الدوام: يُغلق الباب أمام الزبائن الجدد أولًا (`ShuttingDown`)، ثم تُنهى طلبات الزبائن الجالسين بالترتيب (`Draining`) قبل إطفاء الأنوار (`Stopped`). **حدود التشبيه:** في الخدمة الفعلية (`CapstoneService`) نضيف أيضًا حارس إسقاط (`WorkerExitGuard` عبر `Drop`) لإيقاظ المنتظرين فورًا إذا تعثّر العامل بـ `panic!`.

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
        (p, _, _) => p,
    }
}
let p = next_step(Phase::Running, 3, true);
assert_eq!((p, next_step(Phase::Draining, 0, true)), (Phase::Draining, Phase::Stopped));
```

**شرح خطوةً بخطوة:**
1. عند تلقي إشارة الإغلاق (`shutdown == true`) تنتقل الخدمة من `Running` إلى `Draining` فترفض الطلبات الجديدة وتوقظ أي منتظر.
2. لا تنتقل الخدمة إلى `Stopped` إلا بعد تفريغ جميع الإطارات المقبولة مسبقًا (`queued == 0`)، مما يمنع الفقدان الصامت.
3. يلخّص المخطط التالي دورة الحياة الكاملة في `examples/level-12-verification/src/service.rs`:

```text
  آلة حالة الإغلاق المنظّم والتفريغ (Graceful Shutdown / Drain):

  [Running] ── submit() ──► القفل الموحّد (examples/level-12-verification: free_slots + RingQueue، سعة N)
      │
      ├── WaitWithTimeout ──► يحرّر القفل فورًا وينتظر notified.await بلا FrameLease
      │
      ├── shutdown() ──► [Draining]  (يرفض الجديد بـ ShuttingDown + يوقظ المنتظرين)
      │                      │
      │                      └── يفرّغ الطابور بترتيب FIFO حتى len == 0 ──► [Stopped]
      │
      └── Worker panic / Drop (WorkerExitGuard) ──► [WorkerExited] (إغلاق وإيقاظ فوري)
```

**الحزمة المرجعية القابلة للتشغيل (للمقارنة بعد إكمال `ex-12-invariants`):** استعرض الوحدات الكاملة في [`level-12-verification`](../examples/level-12-verification/):

- البروتوكول المؤطَّر (`FrameRef` صفري النسخ و `encode_into` فوق مخازن [`stack-buf-primitives`](../examples/stack-buf-primitives/)) ومجموع `fletcher16` بتجميع `u32` مؤجّل الطيّ (بلا قسمة `% 255` لكل بايت) وبراهين Kani: [`src/protocol.rs`](../examples/level-12-verification/src/protocol.rs)
- الطابور الحلقي العام `RingQueue<T, N>` واختبار Oracle وبراهين Kani: [`src/queue.rs`](../examples/level-12-verification/src/queue.rs)
- خدمة `Tokio` بقفل حالة موحّد للحوض والطابور، وانتظار خالٍ من الاستئجار عبر `.await`، ومقبض `FrameLease` (`<= 32` بايتًا يعيد الخانة تلقائيًا عند `Drop`) مع `AllocDelta::ZERO`: [`src/slot_pool.rs`](../examples/level-12-verification/src/slot_pool.rs)، [`src/service.rs`](../examples/level-12-verification/src/service.rs)، و[`tests/allocation_budgets.rs`](../examples/level-12-verification/tests/allocation_budgets.rs)
- نواة الحساب و**ضغط طول السلاسل (RLE — Run-Length Encoding)** وآلة الحالة `VerifiedTx` (عبر `DomainHmacVerifier` من [`secret-primitives`](../examples/secret-primitives/)) وبراهين Kani: [`src/math_rle.rs`](../examples/level-12-verification/src/math_rle.rs)، [`src/tx.rs`](../examples/level-12-verification/src/tx.rs)، و[`src/kani_proofs.rs`](../examples/level-12-verification/src/kani_proofs.rs)
- محرك الـ Fuzzing الحتمي صفري التخصيص (`fuzz_target_bytes` عبر `encode_into` وحلقة `try_pop` ومولّد `SplitMix64`) وقالب `cargo-fuzz`: [`src/fuzz.rs`](../examples/level-12-verification/src/fuzz.rs)
- المثال التنفيذي الشامل: [`examples/capstone_system.rs`](../examples/level-12-verification/examples/capstone_system.rs)
- مواصفات التحقق الاستنتاجي وسكربت التحقق الموحّد: [`formal/`](../examples/level-12-verification/formal/) و [`verify_formal.sh`](../examples/level-12-verification/verify_formal.sh)
- **مختبر البداية وتحدي الإنجاز غير المحلول (ابدأ هنا أولًا):** نفّذ `RingQueue<T, N>` و `parse_frame_header` وتحدي الإنجاز `src/milestone.rs` (دفتر الثوابت المختوم + `DrainQueue`) وملفات `drills/` الأربعة في [`ex-12-invariants`](../exercises/ex-12-invariants/src/lib.rs).

### خطأ قريب (Near-Miss)

عند فك ترميز إطار صفري النسخ (`Frame<'_>`) داخل نطاق محلي ثم محاولة إخراجه بعد تحرير مخزن البايتات الأصلي `wire`، يتدخّل مدقّق الاستعارة لمنع `Use-After-Free` وقت الترجمة:

```rust
struct Frame<'a> {
    seq: u16,
    payload: &'a [u8],
}
fn decode_frame(raw: &[u8]) -> Option<Frame<'_>> {
    let payload = raw.get(6..)?;
    Some(Frame { seq: u16::from_be_bytes([raw[2], raw[3]]), payload })
}
// ❌ إرجاع إطار صفري النسخ يستعير من مخزن شبكة محلي ينتهي عمره بنهاية النطاق
let frame = {
    let wire = vec![b'R', b'L', 0x00, 0x07, 0x00, 0x02, 0xAA, 0xBB];
    decode_frame(&wire).unwrap() // خطأ ترجمة E0597: `wire` does not live long enough
};
println!("seq={} payload={:?}", frame.seq, frame.payload);
```

**لماذا يفشل؟** `decode_frame(&wire)` تعيد `Frame<'_>` يستعير `payload` من `wire` دون نسخ؛ وعند خروج `wire` يُحرَّر المخزن، فيمنع المترجم (`E0597`) الاستخدام بعد التحرير.

لذلك تخصّص `capstone_system` (في `examples/level-12-verification`) حوض خانات قابلًا لإعادة الاستخدام مرة واحدة على الكومة تحت قفل موحّد مع الطابور؛ فعند توفر سعة مضمونة، ينسخ `ServiceHandle::submit_raw` الحمولة الفعلية فقط ويدفع مقبضها ضمن قفل واحد بلا احتجاز `FrameLease` عبر `.await`، بينما يمرّر العامل `FrameLease` (`<= 32` بايتًا) للمعالج ليُعيد الخانة عند `Drop` بصفر تخصيصات كومة.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نفصل `protocol` و `queue` عن `tokio` `service`؟** لأن **Kani** يُثبت غياب `panic!` وحفظ الثوابت على المحلّل والطابور بسرعة، بينما يختبر **Tokio** الضغط العكسي والإغلاق المنظّم، ويهاجم **Fuzzing** مسار الدمج ببايتات مشوّهة.
- **حدود كل أداة بصدق هندسي:** برهان **Kani** محدود بعتبة `#[kani::unwind]`؛ ومجموع `Fletcher-16` يكشف التلف العرضي فقط ولا يُعدّ مصادقة تشفيرية (استبدله بالتشفير المصادَق **`AEAD`** أو رمز مصادقة الرسائل **`HMAC`** ومقارنة ثابتة الزمن في الإنتاج).
- **متى تتوقف عن هذا التعقيد؟** خصّص هذا المستوى من الصرامة لحدود الشبكة، المحلّلات الثنائية، أنظمة الدفع، والبنية التحتية الحساسة — لا لسكربت عابر.

## خطأ شائع

> **الخطأ:** استخدام قناة غير محدودة (`unbounded_channel`)، أو فهرسة مباشرة `raw[..len]`، أو الاحتفاظ بمقبض مورد مستأجر (`FrameLease`) أو قفل `MutexGuard` عبر `.await`.
> **التصحيح:** افرض سعة محدودة وفحص حدود صريح (`split_at_checked` / `get`)، ووحّد قفل الحوض والطابور، وتأكّد من تحرير القفل وعدم استئجار أي خانة قبل الدخول في `notified.await` أو `timeout_at`.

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

**متطلبات الفشل والأمن الإلزامية:** اختبر رفض الوسم الصفري، وتبديل المبلغ بوسم صالح لمبلغ آخر (`Cross-Parameter Tampering`)، وإعادة تشغيل تسلسل قديم، وتجاوز الحصة، وتشبّع سجل التدقيق. ثم نفّذ المشروع الكامل في [`exercises/ex-12-invariants/src/milestone.rs`](../exercises/ex-12-invariants/src/milestone.rs) وقارنه بـ [`examples/level-12-verification/`](../examples/level-12-verification/).

<details>
<summary>الحل المقترح</summary>

### الخطوة 1: ختم حالات الأمر داخل `mod capstone_states`

نبدأ بتعريف وحدة `pub mod capstone_states` تحت `#![no_std]` و `#![forbid(unsafe_code)]` مع سمة مختومة عبر `mod sealed`، بحيث يستحيل على أي وحدة خارجية اختراع حالة ثالثة أو بناء `Pending(())` و `Authorized(())` من خارج البوابة:

```rust
#![no_std]
#![forbid(unsafe_code)]
pub mod capstone_states {
    mod sealed {
        pub trait Sealed {}
    }
    pub trait State: sealed::Sealed {}
    pub struct Pending(());
    pub struct Authorized(());
    impl sealed::Sealed for Pending {}
    impl sealed::Sealed for Authorized {}
    impl<T: sealed::Sealed> State for T {}
}
```

**شرح خطوةً بخطوة:**
1. تُغلق `mod sealed` والسمة `State` دائرة الحالات المسموحة على `Pending(())` و `Authorized(())` فقط داخل `pub mod capstone_states`.
2. يمنع الحقل الخاص `()` في كل حالة أي كود خارجي من إنشاء قيمة حالة جديدة أو تمرير نوع مزيَّف.

### الخطوة 2: ربط `(seq, amt)` داخل `Order<S>` وإثبات انعدام كلفة العلامة

داخل وحدة `capstone_order` نعرّف `Order<S: State>` بحقلَين خاصَّين `seq: u64` و `amt: u32` إلى جانب علامة الحالة `PhantomData<fn() -> S>` المحمية بـ `mod sealed`:

```rust
// [خارجي: تمهيد لتعريف Order داخل وحدة capstone_gate الموحَّدة]
pub mod capstone_order {
    mod sealed {
        pub trait Sealed {}
    }
    pub trait State: sealed::Sealed {}
    pub struct Order<S: State> {
        seq: u64,
        amt: u32,
        _state: core::marker::PhantomData<fn() -> S>,
    }
}
```

**شرح خطوةً بخطوة:**
1. يربط `Order<S: State>` الحقلَين الخاصَّين `seq` و `amt` بعلامة الحالة `PhantomData<fn() -> S>` داخل الوحدة، فتُحفظ الحمولة المصادَق عليها داخل بطاقة التفويض نفسها.
2. لأن الحقول خاصة داخل `mod capstone_order`، يستحيل خارجيًا بناء `Order<Authorized>` أو تعديل `seq` أو `amt`.

ولأن `Order<Authorized>` يحمل الحمولة نفسها، لم يعد بحجم `0` بايت؛ بل نُثبت وقت الترجمة داخل `pub mod capstone_gate` المحمية بـ `mod sealed` أن علامة الحالة لا تضيف أي بايت إضافي مقارنةً بـ `Order<Pending>`:

```rust,lib
pub mod capstone_gate {
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    pub struct Pending(());
    pub struct Authorized(());
    impl sealed::Sealed for Pending {}
    impl sealed::Sealed for Authorized {}
    impl<T: sealed::Sealed> State for T {}
    pub struct Order<S: State>((u64, u32), core::marker::PhantomData<fn() -> S>);
    pub const fn parts<S: State>(o: &Order<S>) -> (u64, u32) {
        o.0
    }
    const _: () = assert!(size_of::<Order<Authorized>>() == size_of::<Order<Pending>>());
}
```

**شرح خطوةً بخطوة:**
1. يُثبت التحقّق الثابت `size_of::<Order<Authorized>>() == size_of::<Order<Pending>>()` أن `PhantomData<fn() -> S>` صفري الحجم ولا يضيف أي بايت فوق الحمولة `(seq, amt)`.
2. تحصر الوحدة `capstone_gate` مع `mod sealed` الحالات في `Pending` و`Authorized` فقط دون أي طريق خارجي لبناء `Order<Authorized>` مباشرةً.

ثم نكشف دوال قراءة فقط `seq()` و `amt()` حتى تقرأ نواة التسوية القيم المربوطة مباشرةً من الأمر دون السماح بتغييرها:

```rust,lib
pub struct Order<S> {
    seq: u64,
    amt: u32,
    _state: core::marker::PhantomData<fn() -> S>,
}
impl<S> Order<S> {
    pub const fn seq(&self) -> u64 {
        self.seq
    }
    pub const fn amt(&self) -> u32 {
        self.amt
    }
}
```

**شرح خطوةً بخطوة:**
1. تتيح `seq(&self)` و `amt(&self)` قراءة رقم التسلسل والمبلغ في أي حالة (`Pending` أو `Authorized`) دون كشف حقول قابلة للتعديل.
2. يضمن ذلك أن القيم التي تُفحص تشفيريًا في `ServerGate::verify` هي بعينها القيم التي تُسوّيها `SettlementCore::settle` لاحقًا.

### الخطوة 3: بوابة `ServerGate` مع تصفير المفتاح ووسم `HMAC-SHA256` مفصول النطاق

لحماية المفتاح السري من البقاء في الذاكرة بعد إسقاط البوابة، نشتق `ZeroizeOnDrop` على `ServerGate` (كما في `examples/level-12-verification/src/tx.rs`) ونعرّف تسمية النطاق `CAPSTONE_DOMAIN` لمنع إعادة استخدام الوسوم عبر سياقات أخرى:

```rust
// [خارجي: يتطلب zeroize داخل وحدة capstone_gate أعلاه]
use zeroize::ZeroizeOnDrop;
pub const CAPSTONE_DOMAIN: &[u8] = b"capstone-order-v1";
#[derive(ZeroizeOnDrop)]
pub struct ServerGate {
    key: [u8; 32],
}
impl ServerGate {
    pub const fn new(key: [u8; 32]) -> Self {
        Self { key }
    }
}
```

**شرح خطوةً بخطوة:**
1. يصفّر `#[derive(ZeroizeOnDrop)]` بايتات `key` تلقائيًا بكتابة متطايرة عند خروج `ServerGate` من النطاق.
2. يحتفظ `ServerGate` بالمفتاح السري في حقل خاص، وتُفصل `CAPSTONE_DOMAIN` وسوم هذه البوابة تشفيريًا عن أي بروتوكول آخر يشارك المفتاح نفسه.

بعد ذلك تستهلك `ServerGate::verify` الأمر المختوم `Order<Pending>` بالقيمة داخل `capstone_gate` (معتمدةً على `ServerGate` المشتق عليه `#[derive(ZeroizeOnDrop)]` أعلاه بحقله الخاص `key`)، وتُدخل `CAPSTONE_DOMAIN` ثم `order.seq.to_be_bytes()` ثم `order.amt.to_be_bytes()` في `HMAC-SHA256`، وتتحقّق من الوسم بزمن ثابت قبل ترقيته إلى `Order<Authorized>` بالحمولة ذاتها:

```rust
// [خارجي: يتطلب hmac و sha2 داخل وحدة capstone_gate أعلاه]
use capstone_gate::{Authorized, CAPSTONE_DOMAIN, Order, Pending, ServerGate};
use hmac::{digest::KeyInit, Hmac, Mac};
impl ServerGate {
    pub fn verify(
        &self, order: Order<Pending>, tag: &[u8],
    ) -> Result<Order<Authorized>, &'static str> {
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&self.key).map_err(|_| "bad_key")?;
        mac.update(CAPSTONE_DOMAIN);
        mac.update(&order.seq.to_be_bytes());
        mac.update(&order.amt.to_be_bytes());
        mac.verify_slice(tag).map_err(|_| "bad_tag")?;
        Ok(Order { seq: order.seq, amt: order.amt, _state: core::marker::PhantomData })
    }
}
```
**شرح خطوةً بخطوة:**
1. تقرأ `verify` المفتاح من الحقل الخاص `self.key` (المصفَّر تلقائيًا بـ `ZeroizeOnDrop`) وتربط `CAPSTONE_DOMAIN` و `order.seq.to_be_bytes()` و `order.amt.to_be_bytes()` بالوسم لمنع أي تبديل في المبلغ أو التسلسل.
2. تفحص `verify_slice(tag)` الوسم بزمن ثابت وترفض الوسم الصفري أو المزوَّر بـ `"bad_tag"`، وعند النجاح فقط تُنتج `Order<Authorized>` حاملًا القيم المصادَق عليها ذاتها.

### الخطوة 4: نواة التسوية الذرّية واختبار تبديل المعاملات والثوابت

نعرّف `SettlementCore` بحقول خاصة بالكامل (`used` و `limit` و `last_seq` و `audit_len` و `audit_cap`) ومنشئ `new` يضبط سقفي الحصة وسجل التدقيق:

```rust
// [خارجي: تُستكمل بدالة settle في المقطع التالي]
pub struct SettlementCore {
    used: u32,
    limit: u32,
    last_seq: u64,
    audit_len: usize,
    audit_cap: usize,
}
impl SettlementCore {
    pub fn new(limit: u32, audit_cap: usize) -> Self {
        Self { used: 0, limit, last_seq: 0, audit_len: 0, audit_cap }
    }
}
```
**شرح خطوةً بخطوة:**
1. تحمي الحقول الخاصة في `SettlementCore` جميع عدّادات الحصة والتسلسل وسجل التدقيق من أي تعديل خارجي.
2. يبدأ المنشئ `SettlementCore::new` من حالة صفرية نظيفة ويحفظ سقفي `limit` و `audit_cap`.

والآن تقبل `SettlementCore::settle` معاملًا واحدًا فقط بعد `&mut self` هو الأمر المختوم `order: Order<Authorized>` دون أي `seq` أو `amt` منفصلَين، فتقرأ `order.seq()` و `order.amt()` وتفحص كل الثوابت على الحقول المسمّاة قبل التحديث الذرّي:

```rust
// [خارجي: يتطلب Order و Authorized من capstone_gate و SettlementCore أعلاه]
use capstone_gate::{Authorized, Order, SettlementCore};
impl SettlementCore {
    pub fn settle(&mut self, order: Order<Authorized>) -> Result<u32, &'static str> {
        let (seq, amt) = (order.seq(), order.amt());
        match (seq <= self.last_seq, self.audit_len >= self.audit_cap) {
            (true, _) => return Err("replay"),
            (_, true) => return Err("audit_full"),
            (false, false) => {}
        }
        let next = self.used.checked_add(amt).filter(|&u| u <= self.limit).ok_or("quota")?;
        (self.used, self.last_seq, self.audit_len) = (next, seq, self.audit_len + 1);
        Ok(next)
    }
}
```
**شرح خطوةً بخطوة:**
1. إزالة معاملي `seq` و `amt` المنفصلَين من توقيع `settle` تغلق هجوم الوكيل المرتبك نهائيًا وقت الترجمة؛ إذ تقرأ الدالة القيم مباشرةً من `order: Order<Authorized>` عبر `order.seq()` و `order.amt()`.
2. تفحص الدالة رتابة التسلسل (`"replay"`) وسعة سجل التدقيق (`"audit_full"`) وسقف الحصة (`"quota"` عبر `checked_add`) قبل تحديث `self.used` و `self.last_seq` و `self.audit_len` معًا بلا تعديل جزئي.

أخيرًا نكتب دالة التوقيع الاختبارية `sign_order` لإنتاج وسم `HMAC-SHA256` مفصول النطاق لـ `(seq, amt)`، ثم نتحقّق في اختبارَي ثوابت حقيقيين يمرّان فعليًا عبر `Order::new` و `ServerGate::verify` و `SettlementCore::settle` من جميع متطلبات الأمن والفشل:

```rust
// [خارجي: يتطلب hmac و sha2 مع CAPSTONE_DOMAIN من capstone_gate]
use hmac::{digest::KeyInit, Hmac, Mac};
pub fn sign_order(key: &[u8; 32], seq: u64, amt: u32) -> [u8; 32] {
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).unwrap();
    mac.update(b"capstone-order-v1");
    mac.update(&seq.to_be_bytes());
    mac.update(&amt.to_be_bytes());
    mac.finalize().into_bytes().into()
}
```
**شرح خطوةً بخطوة:**
1. تُنشئ `sign_order` نسخة `HMAC-SHA256` بالمفتاح الاختباري `key` وتُمرّر تسمية النطاق `"capstone-order-v1"` متبوعةً ببايتات `seq` و `amt` بترتيب Big-Endian.
2. تُعيد الدالة مصفوفة وسم ثابتة الطول `[u8; 32]` لاختبار بوابة `ServerGate::verify` ضد التزوير وتبديل المعاملات.

نختبر الآن في `verify_capstone_invariants` رفض الوسم الصفري وتبديل المبلغ ثم نجاح التسوية الصالحة ورفض إعادة التشغيل عبر الأنواع الحقيقية `Order` و `ServerGate` و `SettlementCore`:

```rust
// [خارجي: يتطلب capstone_gate و sign_order أعلاه]
use capstone_gate::{Order, ServerGate, SettlementCore, sign_order};
#[test]
fn verify_capstone_invariants() {
    let key = [7u8; 32];
    let gate = ServerGate::new(key);
    let sig = sign_order(&key, 1, 60);
    assert_eq!(gate.verify(Order::new(1, 60), &[0u8; 32]).err(), Some("bad_tag"));
    assert_eq!(gate.verify(Order::new(1, 90), &sig).err(), Some("bad_tag"));
    let auth = gate.verify(Order::new(1, 60), &sig).unwrap();
    let mut core = SettlementCore::new(100, 1);
    assert_eq!(core.settle(auth), Ok(60));
    let replay = gate.verify(Order::new(1, 10), &sign_order(&key, 1, 10)).unwrap();
    assert_eq!(core.settle(replay), Err("replay"));
}
```
**شرح خطوةً بخطوة:**
1. يُثبت الاختبار رفض `gate.verify` للوسم الصفري `[0u8; 32]` ورفض تبديل المبلغ (`Order::new(1, 90)` بوسم `(1, 60)`) بالخطأ `"bad_tag"`.
2. يمرّر الأمر المصادَق `auth` إلى `core.settle(auth)` فتنجح التسوية بـ `Ok(60)`، ثم يُرفض أمر الإعادة `replay` بالتسلسل `1` بالخطأ `Err("replay")`.

ونُكمّل الاختبار بالتحقّق من فشل امتلاء سجل التدقيق (`"audit_full"`) وتجاوز سقف الحصة (`"quota"`) عبر المسار الحقيقي نفسه:

```rust
// [خارجي: يتطلب capstone_gate و sign_order أعلاه]
use capstone_gate::{Order, ServerGate, SettlementCore, sign_order};
#[test]
fn verify_quota_and_audit_bounds() {
    let key = [7u8; 32];
    let gate = ServerGate::new(key);
    let mut full = SettlementCore::new(100, 1);
    let first = gate.verify(Order::new(1, 60), &sign_order(&key, 1, 60)).unwrap();
    assert_eq!(full.settle(first), Ok(60));
    let second = gate.verify(Order::new(2, 10), &sign_order(&key, 2, 10)).unwrap();
    assert_eq!(full.settle(second), Err("audit_full"));
    let mut tight = SettlementCore::new(50, 2);
    let over = gate.verify(Order::new(1, 60), &sign_order(&key, 1, 60)).unwrap();
    assert_eq!(tight.settle(over), Err("quota"));
}
```
**شرح خطوةً بخطوة:**
1. بعد تسوية الأمر الأول `first` في نواة بسعة تدقيق `1`، يرفض `full.settle(second)` الأمر الثاني ذي التسلسل `2` صراحةً بـ `Err("audit_full")`.
2. في نواة ذات سقف حصة `50`، يرفض `tight.settle(over)` الأمر المصادَق بمبلغ `60` بـ `Err("quota")` دون أي تعديل جزئي في الحالة.
</details>

---

## ملحق: التحصين المتقدّم للإنتاج

يجمع هذا الملحق المرجع المعماري الكامل لمشروع التخرج: مخطط النظام، مصفوفة تتبّع المستويات L1–L12، عقود `CapstoneService` (`T: 'static` و `Send`/`Sync` و `Pin` و `Kani`)، قائمة النشر والمراقبة، ومعيار اعتماد الفريق الأحمر (`Red-Team Sign-Off`).

### 1. مخطط `capstone_system` ومصفوفة تتبّع المستويات (L1–L12)

يتتبّع المخطط التالي رحلة البايتات غير الموثوقة عبر الطبقات الأربع للنظام المرجعي في `examples/level-12-verification`:

```text
  Untrusted Wire Bytes (&[u8])
               │
               ▼
  ┌──────────────────────────────────────────────────────────┐
  │ 1. protocol (Big-Endian Framed Codec, Zero-Panic)        │
  │    MAGIC("RL") | ver | kind | seq | len | Fletcher-16 u32│
  └───────────────────────────┬──────────────────────────────┘
                              │ FrameRef -> unified lock: reserve slot + copy + push
                              ▼
  ┌──────────────────────────────────────────────────────────┐
  │ 2. Unified State (examples/level-12-verification: Mutex<free_slots + RingQueue<slot, N>>) │
  │    8B handle, len <= N, safe wrap-around, 0 leased across .await                          │
  └───────────────────────────┬──────────────────────────────┘
                              │ Lease-Free WaitWithTimeout / Worker FrameLease (RAII)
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
| **L1–L2 الملكية والأنواع** | `FrameRef<'a>` و `FrameLease` و `ProtocolError` | فصل الاستعارة صفرية النسخ عن مقبض استئجار RAII (`<= 32` بايتًا) وتمثيل الأخطاء بـ `enum` |
| **L3 الهندسة والتنظيم** | تقسيم وحدات `level-12-verification` | حدود وحدات واضحة (`math_rle`/`tx`/`kani_proofs`/`protocol`/`queue`/`slot_pool`/`service`/`fuzz`) |
| **L4–L5 التزامن والخدمات** | `service::CapstoneService` | قفل حالة موحّد للحوض والطابور وانتظار خالٍ من استئجار `FrameLease` عبر `.await` مع `Notify` وإغلاق منظّم |
| **L6 أمن التطبيقات (`OWASP`)** | `protocol::decode_frame` و `CapstoneService` | حدود دفاعية للمدخلات المشوّهة وسقف `MAX_PAYLOAD_LEN` ضد `DoS` |
| **L7–L8 السلامة والأداء** | حوض الخانات + `RingQueue<T, N>` (`examples/level-12-verification`) + `fletcher16` + `encode_into` | صفر تخصيص كومة في المسار الساخن، طيّ `u32` مؤجّل بلا `% 255`، وتحت `#![forbid(unsafe_code)]` |
| **L9–L10 التشفير و `no_std`** | تخطيط Big-Endian وفحص النزاهة | نواة قابلة لـ `core`-only واستبدال المجموع بـ `AEAD` و**التشفير ما بعد الكمّي (`PQC`)** في الإنتاج |
| **L11–L12 التحصين والبرهان** | `fuzz` + `proptest` + `#[cfg(kani)]` | اختبار عشوائي صفري التخصيص (`fuzz_target_bytes`)، Oracle للطابور، وبرهان صوري محدود |

### 2. عقود التزامن والتثبيت والبرهان في `CapstoneService`

- **قيود الأعمار (`T: 'a` مقابل `T: 'static`):** `F: 'static` في `spawn` لا يعني أن البيانات تعيش للأبد، بل أنها **لا تحتوي مراجع قصيرة العمر** فتستطيع مهمة `tokio::spawn` امتلاكها وإسقاطها عند الانتهاء.
- **`Send + Sync` وعقد `FrameLease` الموحّد:** `T: Send` يضمن أمان النقل بين خيوط مجدول `Tokio`، و `T: Sync` يضمن أمان مشاركة `&T` عبر `Arc`. يُسقَط `MutexGuard` (`!Send`) صراحةً قبل أي `.await`، ولا يحتفظ أي منتِج بـ `FrameLease` أثناء الانتظار؛ بينما يمرّر العامل وحده `FrameLease` (`<= 32` بايتًا بصفر تخصيص إضافي) للمعالج فيُعيد الخانة للقفل الموحّد عند `Drop` حتى عند `panic!`:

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

**شرح خطوةً بخطوة:**
1. يقيّد التوقيع `spawn_contract` المعالج `F` بـ `Send + 'static` حتى يمكن نقله بأمان إلى مهمة `tokio::spawn` مستقلة بلا مراجع قصيرة العمر.
2. يشترط القيد `Fut: Future<Output = ()> + Send` أن يبقى المستقبل الناتج عن المعالج قابلًا للنقل بين خيوط المجدول عبر نقاط `.await`.

- **التثبيت (`Pin`) ومنع `Lost Wakeup`:** يسجّل `Notified` عنوانه في قائمة داخلية؛ لذا يثبّته `tokio::pin!(notified)` على المكدس ويفعّله `notified.as_mut().enable()` **قبل** تحرير الـ `Mutex` لمنع ضياع الإشعار:

```rust
// [خارجي: نمط منع Lost Wakeup في examples/level-12-verification/src/service.rs (يتطلب tokio)]
async fn wait_for_space(space_available: &tokio::sync::Notify) {
    let notified = space_available.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    notified.await;
}
```

**شرح خطوةً بخطوة:**
1. تنشئ `space_available.notified()` مستقبل الانتظار `notified` ثم تثبّته `tokio::pin!(notified)` على المكدس لمنع تحريك عنوانه في الذاكرة.
2. يسجّل الاستدعاء `notified.as_mut().enable()` المهمة في قائمة الإشعار قبل تحرير القفل، ثم تنتظر `notified.await` استيقاظها دون خطر ضياع الإشعار (`Lost Wakeup`).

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

**شرح خطوةً بخطوة:**
1. يولّد `kani::any()` مصفوفة رمزية `buf` بطول `24` بايتًا وطولًا رمزيًا `len` مقيّدًا بـ `kani::assume(len <= buf.len())` لتمثيل كل الإطارات الصالحة والمشوّهة.
2. يبرهن `#[kani::unwind(26)]` أن `decode_frame(&buf[..len])` لا يُطلق أي `panic!` أو فيضان أو قراءة خارج الحدود عبر جميع التركيبات الممكنة.

### 3. قوائم التحقق للإنتاج والمراقبة ومعيار اعتماد الفريق الأحمر (`Red-Team Sign-Off`)

| البوابة | معيار القبول قبل الإطلاق الإنتاجي | أمر التحقق |
| --- | --- | --- |
| **البناء والانضباط** | صفر تحذيرات تحت `#![forbid(unsafe_code)]` و `-D warnings` | `cargo clippy --all-targets -- -D warnings` |
| **الخصائص والعشوائية** | اجتياز `proptest` + `fuzz` + حفظ بذور `proptest-regressions/` | `cargo test --locked --manifest-path examples/Cargo.toml -p level-12-verification` |
| **البرهان الصوري** | نجاح `Kani` و `Verus` و `Creusot` بلا `UNREACHABLE` مريبة | `./examples/level-12-verification/verify_formal.sh --strict` |
| **المراقبة والضغط العكسي** | عدّادات ذرية (`accepted`/`rejected`/`drained`) وتنبيه عند تشبّع الطابور | مراجعة `ServiceCounters` وسجلات `tracing` المهيكَلة |
| **اعتماد الفريق الأحمر** | رمز مصادقة الرسالة `HMAC-SHA256`/AEAD بمقارنة ثابتة الزمن، حدود `MAX_PAYLOAD_LEN`، وتصفير `ZeroizeOnDrop` | مراجعة `DomainHmacVerifier` واختبارات حجب الخدمة |

لتثبيت هذه البوابات دون كود اختبار مكرّر، تعتمد `level-12-verification` على [`examples/rl-test-utils/src/lib.rs`](../examples/rl-test-utils/src/lib.rs) (`SplitMix64` و`assert_send_sync`) لبناء حزم الاختبار الحتمي وتأكيدات التزامن السكونية، وعلى [`examples/rl-alloc-counter/src/lib.rs`](../examples/rl-alloc-counter/src/lib.rs) (`CountingAllocator` و`assert_zero_allocs`) للبرهنة العملية على انعدام التخصيص في المسارات الساخنة.

---

- المعمارية عالية الموثوقية تجمع **بروتوكولًا بلا `panic!`** + **طابورًا محدود السعة بضغط عكسي** + **خدمة `Tokio` بإغلاق منظّم** + **تحققًا متدرجًا (`proptest` + `fuzz` + `Kani`)**.
- فصل النواة النقية (`protocol` و `queue`) عن غلاف التشغيل غير المتزامن هو ما يجعل البرهان الصوري والـ Fuzzing عمليين وسريعين.
- صُمِّم هذا المرجع ليكون **بديلًا مرجعيًا تامًا ومستقلًا** يجمع المبادئ الأولى والتحقق الآلي والمختبرات الإنتاجية، بينما تبقى *High Assurance Rust* و *The Rustonomicon* و *Rust Atomics and Locks* **مراسي توثيق وتحقق معيارية** إلى جانب بناء الأنظمة الحقيقية واختبارها.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [Rust for Rustaceans](https://rust-for-rustaceans.com/)، [Kani Docs](https://model-checking.github.io/kani/)، [Tokio Docs](https://tokio.rs/tokio/tutorial)، [Writing an OS in Rust](https://os.phil-opp.com/) | **السابق:** [12.4 تصميم الثوابت الموجَّه بالبرهان](04-proof-oriented-invariant-design.md) | **التالي:** [20.1 طبقة الربط، العنونة، والـ NAT](../level-20-network-edge-and-protocols/01-ip-link-and-addressing.md) | **الدليل:** [دليل المستوى](./README.md)
