# 12.3 التحقق الاستنتاجي والعقود الصورية (`Verus` / `Creusot` / `Prusti`)

فحص النماذج المحدود (**Kani**) يقف عند حدّ معين للحلقات؛ فإن بلغ طول الشريحة مليون عنصر استحال فكّها. **التحقق الاستنتاجي (`Deductive Verification`)** عبر **Verus** و **Creusot** و **Prusti** يحل ذلك بـ **الاستقراء الرياضي**: تكتب عقودًا رياضية فيُثبتها محرّك حسم منطقي (**`SMT`** — *Satisfiability Modulo Theories*، مثل **Z3**) لكل الأحجام إلى ما لا نهاية!

**خريطة الدرس:** برنامج عملي قصير يجسّد أركان العقد الأربعة في البحث الثنائي ← النموذج الذهني للاستقراء الرياضي وأركان العقد ← أوضاع Verus وبرهان أكبر عنصر ← ثلاثيات هور وأضعف شرط مسبق ← ملحق التحصين المتقدّم للإنتاج (الموارد الشبحية، و**منطق النبوءة — `Prophecy Logic`** أي تتبّع القيمة النهائية للمرجع الحصري عند انتهاء الاستعارة، ومصفوفة اختيار الأدوات).

## مثال عملي: عقود `requires` / `invariant` / `decreases` / `ensures` في البحث الثنائي

**المشكلة:** تعليقات الكود و`debug_assert!` تفحص عيّنة تشغيل واحدة فقط، ولا تثبت أن البحث الثنائي ينتهي ويعيد نتيجةً صحيحةً لكل شريحة مرتّبة بأي طول `n`.

**التشبيه:** فكّر في **أركان العقد الأربعة** كـ **عقد هندسي من أربعة بنود لعملية بحث في مكتبة مرتّبة**: شرط دخول (`requires`: الرفوف مرتّبة)، قاعدة حفظ (`invariant`: الكتاب المطلوب ما زال داخل النطاق الحالي)، ضمان اقتراب (`decreases`: النطاق يصغر في كل خطوة)، وشرط تسليم (`ensures`: الفهرس العائد يطابق الهدف)؛ ويتوقف التشبيه هنا لأن `debug_assert!` يفحص التشغيل فقط بينما يبرهن `Verus`/`Z3` العقد استاتيكيًا لكل `n`.

```rust
fn binary_search(slice: &[u32], target: u32) -> Option<usize> {
    debug_assert!(slice.windows(2).all(|win| win[0] <= win[1])); // requires: sorted
    let mut lo = 0usize;
    let mut hi = slice.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2; // invariant & decreases: hi - lo
        (lo, hi) = if slice[mid] < target { (mid + 1, hi) } else { (lo, mid) };
    }
    (lo < slice.len() && slice[lo] == target).then_some(lo) // ensures: slice[lo] == target
}
fn main() {
    println!("{:?} {:?}", binary_search(&[2, 5, 9, 14], 14), binary_search(&[2, 5, 9, 14], 7));
    // Some(3) None
}
```

**كيف تتحول هذه التعليقات إلى برهان؟** يمثّل `debug_assert!` الشرط المسبق (`requires`)، وتُقلّص كل دورة النطاق `hi - lo` (`decreases`) مع بقاء الهدف داخل `slice[lo..hi]` (`invariant`) وحساب المنتصف بلا فيضان. في التحقق الاستنتاجي نحول هذه الأركان الأربعة إلى عقود يبرهنها Z3 لكل طول ممكن.

---

## 1. النموذج الذهني: كيف يثبت الاستقراء الرياضي صحة الحلقة لكل `n`؟

**المشكلة:** فكّ الحلقات المحدود في Kani يتوقف عند حد `unwind(N)`؛ فإذا كان طول المصفوفة مليون عنصر استحال فكّها دورةً بدورة.

**التشبيه:** يشبه الاستقراء الرياضي صعود سُلّم لا نهائي: إذا أثبتَّ أنك تقف بأمان على الدرجة الأولى، وأن أي خطوة من الدرجة `k` توصلك بأمان إلى `k + 1`، فقد أثبتَّ الصعود لكل الدرجات دون عدّها. **حدود التشبيه:** للخروج من الحلقة بأمان تحتاج أيضًا إلى مقياس تناقص (`decreases`) يثبت أن السُلّم ينتهي عند هدفك ولا يدور للأبد.

يطلب التحقق الاستنتاجي منك أربع حقائق منطقية فقط:
1. **الشرط المسبق (`requires`):** الحقيقة التي يضمنها المستدعي قبل الدخول (مثل: «الشريحة مرتّبة تصاعديًا»).
2. **ثابت الحلقة (`invariant`):** قاعدة تصحّ **قبل** أول دورة وتظل صحيحة **بعد** كل دورة؛ بها يعمّم محرّك SMT البرهان لأي طول `n`.
3. **مقياس التناقص (`decreases`):** قيمة غير سالبة تنقص بصرامة في كل دورة (مثل `hi - lo`) لإثبات التوقف (`Termination`).
4. **الشرط اللاحق (`ensures`):** النتيجة التي تلتزم الدالة بضمانها عند العودة (مثل: `slice[idx] == target`).

```rust
let lo = usize::MAX - 4;
let hi = usize::MAX;
assert_eq!(lo.checked_add(hi), None); // (lo + hi) / 2 تفيض عند القيم الكبيرة!
let mid = lo + (hi - lo) / 2;         // آمنة من الفيضان وتحفظ تناقص (hi - lo)
assert!(lo <= mid && mid < hi);
```

**لماذا لا نكتب `(lo + hi) / 2`؟** يفيض الجمع المباشر عند القيم القريبة من `usize::MAX` فيكسر البرهان، أما حساب الفرق أولًا في `lo + (hi - lo) / 2` فيبقى آمنًا من الفيضان ويضمن `lo <= mid < hi` لتناقص `hi - lo` بصرامة في كل دورة.

---

## 2. أوضاع Verus الثلاثة (`spec` / `proof` / `exec`) وبرهان `max_slice`

**المشكلة:** كيف نكتب مواصفات وبراهين رياضية غنية بجوار كود Rust دون أن تضيف بايتًا واحدًا أو دورة معالج واحدة في الثنائي الإنتاجي؟

**التشبيه:** تشبه أوضاع Verus السقالات الهندسية حول مبنى أثناء التشييد: تضمن استقامة الجدران وقت البناء (`spec` و `proof`) ثم تُفكّ بالكامل قبل تسليم المبنى فلا يبقى إلا الكود التنفيذي (`exec`). **حدود التشبيه:** على عكس السقالات الجاهزة، يكتب المهندس ثوابت الحلقة بنفسه ليوجّه محرك Z3.

تفصل **Verus** الرياضيات عن الإنتاج بثلاثة أوضاع: **`spec fn`** (دوال رياضية نقية على `int`/`Seq` لا تُنفَّذ)، و **`proof fn`** (لمّات توجّه Z3 وتُمحى قبل كود الآلة)، و **`exec fn`** (كود Rust الفعلي). نبدأ بتحديد **العقد الرياضي** لدالة `max_slice` عبر المكمّمين `forall` و `exists`:

```rust
// [أداة: يتطلب مدقّق Verus (verus-lang) فوق محرك Z3]
use vstd::prelude::*;
verus! {
    fn max_slice(slice: &[u64]) -> (res: u64)
        requires
            slice.len() > 0,                                         // شرط مسبق: ليست فارغة
        ensures
            forall|i: int| 0 <= i < slice.len() ==> res >= slice[i], // res >= كل عنصر
            exists|i: int| 0 <= i < slice.len() && res == slice[i],  // الانتماء: res في الشريحة
    // ... جسم الحلقة المبرهَن في الشريحة التالية
}
```

**لماذا نحتاج `exists` بجانب `forall`؟** يضمن `requires slice.len() > 0` أمان الوصول إلى `slice[0]`، بينما يغلق `exists` ثغرة **العقد الناقص (`Underspecification`)** التي كانت ستسمح لدالة معطوبة بإرجاع `u64::MAX` دائمًا! والآن نكتب جسم الحلقة لـ `max_slice` نفسها مع ثابت الحلقة `invariant` ومقياس التوقف `decreases`:

```rust
// [أداة: يتطلب مدقّق Verus — تكملة جسم max_slice أعلاه]
verus! {
    fn max_slice(slice: &[u64]) -> u64 {
        let mut best = slice[0];
        let mut idx = 1;
        while idx < slice.len()
            invariant
                1 <= idx <= slice.len(),
                forall|j: int| 0 <= j < idx ==> best >= slice[j],
                exists|j: int| 0 <= j < idx && best == slice[j],
            decreases
                slice.len() - idx,
        {
            if slice[idx] > best {
                best = slice[idx];
            }
            idx += 1;
        }
        best
    }
}
```

**كيف يُغلق الاستقراء البرهان لأي طول؟** عند الدخول (`idx == 1`) يتحقق `invariant` تلقائيًا على `slice[0..1]` بفضل `slice.len() > 0`، وتُحافظ كل دورة عليه مع تناقص `slice.len() - idx` بصرامة؛ وعند الخروج (`idx == slice.len()`) يتطابق الثابت تمامًا مع شرطي `ensures` أعلاه فيثبت Z3 الصحة إلى ما لا نهاية.

- **حزمة مرجعية جاهزة:** توفر [`level-12-verification`](../examples/level-12-verification/) ([`README.md`](../examples/level-12-verification/README.md)) اختبارات `proptest` وحزم Kani في [`src/lib.rs`](../examples/level-12-verification/src/lib.rs) و [`src/protocol.rs`](../examples/level-12-verification/src/protocol.rs) و [`src/queue.rs`](../examples/level-12-verification/src/queue.rs).
- **مواصفات استنتاجية وسكربت موحّد:** راجع [`formal/verus_ring_buffer.rs`](../examples/level-12-verification/formal/verus_ring_buffer.rs) لـ Verus و [`formal/creusot_bounded_counter.rs`](../examples/level-12-verification/formal/creusot_bounded_counter.rs) لـ Creusot وسكربت [`verify_formal.sh`](../examples/level-12-verification/verify_formal.sh).
- **مختبر البداية العملي (`Starter Lab`):** طبّق البحث الثنائي المحروس بعقود `debug_assert!` (`binary_search_sorted`) في [`ex-12-invariants`](../exercises/ex-12-invariants/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants`.

---

## 3. الأساس الرياضي: ثلاثيات هور (`{P} C {Q}`) وأضعف شرط مسبق (`wp`)

**المشكلة:** كيف يحوّل Verus أو Creusot دالةً أمريةً مليئةً بالمتغيرات والحلقات إلى سؤال منطقي واحد يجيب عنه Z3 بـ «صحيح لكل القيم»؟

**التشبيه:** يشبه حساب **أضعف شرط مسبق (`wp`)** التخطيط العكسي لرحلة وصول لموعد محدد: تبدأ من شرط الوصول النهائي `Q` وترجع خطوةً للوراء لمعرفة أبسط شرط يكفي عند البداية لضمان الوصول. **حدود التشبيه:** التخطيط العكسي يعمل تلقائيًا على الأسطر المتتابعة، لكنه يتوقف عند الحلقات حتى يزوّده المهندس بثابت `I` ومقياس `V`.

تعتمد كل أدوات التحقق الاستنتاجي على قاعدتين كلاسيكيتين:

1. **ثلاثية هور (`{P} C {Q}`):** تعني «إذا تحقق الشرط المسبق `P` قبل تنفيذ الشيفرة `C` وتوقفت `C`، فإن الشرط اللاحق `Q` يتحقق حتمًا».
2. **أضعف شرط مسبق (`wp(C, Q)`):** يعمل المدقّق **عكسيًا** من `Q` صعودًا نحو بداية الدالة، ويولّد للحلقة ثلاث التزامات استقراء مستقلة: **التهيئة** (`P ==> I`)، **الحفظ والتوقف** (`I && cond ==> wp(body, I && 0 <= V' < V)`)، و**الخروج** (`I && !cond ==> Q`).
3. أخيرًا يسأل Z3: «هل يوجد مدخل واحد يحقق `P && !wp(C, Q)`؟» إذا أجاب Z3 بـ **`UNSAT`** (غير قابل للتحقيق)، فقد ثبت البرهان لكل المدخلات إلى ما لا نهاية!

```text
  الفرق الجوهري في برهنة الحلقات بين Kani (محدود) و Verus/Creusot (استقراء غير محدود):

  Kani (BMC):          iter 0 ─► iter 1 ─► ... ─► iter (N-1) ─► [Unwinding Assertion]
                       (آلي بالكامل، لكنه مقصور على حد N)

  Verus / Creusot:     (1) Initiation:   P  ==> I
                       (2) Preservation: I && cond ==> wp(body, I && 0 <= V' < V)
                       (3) Exit:         I && !cond ==> Q
                       (يثبت الصحة لكل N إلى ما لا نهاية عبر محرّك SMT: UNSAT!)
```

### خطأ قريب (Near-Miss)

من أشهر أخطاء البحث الثنائي تهيئة `hi = slice.len() - 1` داخل حلقة تعتمد نطاقًا نصف مفتوح (`while lo < hi`)، مما يكسر ثابت الحلقة ويُقصي العنصر الأخير:

```rust
// ❌ [runtime] كسر ثابت الحلقة بتقليص hi إلى slice.len() - 1 في نطاق نصف مفتوح
fn binary_search_buggy(slice: &[u32], target: u32) -> Option<usize> {
    let mut lo = 0usize;
    let mut hi = slice.len() - 1; // يستثني العنصر الأخير!
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if slice[mid] < target {
            lo = mid + 1;
        } else if slice[mid] > target {
            hi = mid;
        } else {
            return Some(mid);
        }
    }
    None
}
let xs = [2, 5, 9, 14, 21];
assert_eq!(binary_search_buggy(&xs, 14), Some(3)); // ينجح على عنصر داخلي
assert_eq!(binary_search_buggy(&xs, 21), Some(4)); // يفشل وقت التشغيل: يعيد None!
```

**لماذا تفشل التهيئة هنا؟** تعتمد الحلقة نطاقًا نصف مفتوح `slice[lo..hi]`، لذا فإن تهيئة `hi = slice.len() - 1` تُقصي العنصر الأخير (`21`) فتكسر `invariant` منذ الخطوة الأولى؛ ولهذا يرفض Verus أو Creusot البرهان قبل التشغيل أصلًا.

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما كلفة الكود الشبح (`spec`/`proof`) في الإنتاج؟** تُحذف جميع المواصفات والبراهين بالكامل قبل توليد كود الآلة — صفر بايت وصفر دورة معالج.
- **لماذا يتطلب التحقق الاستنتاجي جهدًا بشريًا أكبر من Kani؟** لأن محرّك SMT لا يستنتج وحده **ثابت الحلقة (`invariant`)** ومقياس التوقف (`decreases`)؛ أنت تكتب الثابت، والمحرّك يتحقق من البرهان لكل الأحجام غير المحدودة.

## خطأ شائع

> **الخطأ:** كتابة شرط لاحق ناقص (`Underspecification`) مثل `forall|i| res >= s[i]` دون شرط الانتماء `exists`، أو الاعتقاد بأن `debug_assert!` يكافئ العقد الصوري.
> **التصحيح:** العقد الناقص يمرّر دالة معطوبة تُرجع `u64::MAX`! و `debug_assert!` يُفحص فقط على عينات التشغيل ويُحذف في `release`، بينما عقد Verus/Creusot يُبرهَن استاتيكيًا لكل المدخلات.

## توقّع النتيجة

ما الشرط الذي يضمن **توقف (`Termination`)** حلقة `while lo < hi` في البحث الثنائي؟

```rust
let lo = 0usize;
let mut hi = 10usize;
let mut steps = 0;
while lo < hi {
    let mid = lo + (hi - lo) / 2;
    hi = mid;
    steps += 1;
}
println!("terminated in {steps} steps");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`terminated in 4 steps`**؛ لأن التعبير **`hi - lo`** (متغير `decreases`) يتناقص بصرامة في كل دورة (`10 -> 5 -> 2 -> 1 -> 0`) إذ إن `mid < hi` ما دام `lo < hi` فينكمش النطاق دائمًا حتى في أصعب حالة، لذا يستحيل وقوع حلقة لا نهائية.

</details>

## تحدي

اكتب دالة `linear_max(slice: &[u64]) -> Option<u64>` مع تعليقات واضحة تحدد `requires` و `invariant` (الحد الأعلى والانتماء) و `ensures` (`forall` و `exists`)، وتحقق أن النتيجة `>=` كل عنصر وتنتمي فعلًا للشريحة.

<details>
<summary>الحل المقترح</summary>

```rust
// requires: لا شروط مسبقة
// ensures: Some(v) ==> (exists i. slice[i] == v) && (forall i. v >= slice[i])
fn linear_max(slice: &[u64]) -> Option<u64> {
    let (&first, rest) = slice.split_first()?;
    let mut best = first;
    // invariant: (forall j < idx. best >= slice[j]) && (exists j < idx. best == slice[j])
    for &item in rest {
        best = best.max(item);
    }
    Some(best)
}

assert_eq!(linear_max(&[]), None);
let data = [4, 99, 12, 99, 3];
let max_value = linear_max(&data).expect("non-empty slice");
assert!(data.contains(&max_value));
assert!(data.iter().all(|&item| max_value >= item));
println!("max={max_value} contract verified");
// max=99 contract verified
```

تعزل `split_first()` حالة الشريحة الفارغة بإرجاع `None`، ثم يحفظ ثابت الحلقة كلاً من الحد الأعلى والانتماء في `best`، وهو ما تتحقّق منه التأكيدات النهائية بـ `contains` و`all`.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

يغطّي هذا الملحق الأدوات والأنماط الاستنتاجية المتقدمة لنوى الأنظمة: الأذونات الخطّية (`Ghost`/`Tracked`) في Verus، و**منطق النبوءة (`Prophecy Logic` — تمثيل القيمة النهائية للمرجع الحصري `&mut T` لحظة انتهاء استعارته)** في Creusot، ومُحفّزات Z3 وتشخيص انتهاء المهلة، و`Prusti` ومصفوفة اختيار الأدوات.

### 1. الموارد الشبحية (`Ghost<T>` مقابل `Tracked<T>`) وبرهان الطابور الحلقي في Verus

كلا النوعين **صفري الحجم ويُمحى قبل كود الآلة**، لكن:
- **`Ghost<T>`:** يحمل قيمة رياضية (`spec`) قابلة للنسخ بحرية (مثل نموذج **الداخل أولًا يخرج أولًا `FIFO`** `Seq<u64>`).
- **`Tracked<T>`:** يحمل **إذنًا خطيًا (`Linear Ghost Resource`)** يخضع لمدقّق الاستعارة في Rust! يُستخدم لتمثيل أذونات الذاكرة أو أذونات الكتابة الحصرية (مثل `WritePermit` المقترن بمورد فريد `GhostVarAuth::new(())` يمنع التزوير).

في [`formal/verus_ring_buffer.rs`](../examples/level-12-verification/formal/verus_ring_buffer.rs)، يحوّل المعامل **`@`** مخزن `Vec<u64>` إلى تسلسل `Seq<u64>`، وتُخفي دوال **`pub closed spec fn`** الحقول الخاصة خلف التغليف:

نجمع هنا البنية الكاملة للطابور الحلقي `BoundedRingBuffer` مع إذن الكتابة الخطّي `WritePermit`، ودوال المواصفات المغلقة `well_formed` و`slot_index`، والمُنشئ `new(cap)` الذي يؤسّس الثابت عند البناء عبر حلقة مثبَتة التوقف (`decreases cap - buf.len()`) وزوج المورد الفريد `GhostVarAuth::new(())`:

```rust
// [أداة: يتطلب Verus — الملف الكامل في examples/level-12-verification/formal/verus_ring_buffer.rs]
pub mod ring_buffer {
    use vstd::prelude::*;
    use vstd::resource::{
        Loc,
        ghost_var::{GhostVar, GhostVarAuth},
    };

    verus! {
    pub tracked struct WritePermit {
        token: GhostVar<()>,
    }

    impl WritePermit {
        pub closed spec fn id(&self) -> Loc {
            self.token.id()
        }
    }

    pub struct BoundedRingBuffer {
        buf: Vec<u64>,
        cap: usize,
        head: usize,
        len: usize,
        next_seq: u64,
        model: Ghost<Seq<u64>>,          // نموذج FIFO مجرد يُمحى قبل كود الآلة
        auth: Tracked<GhostVarAuth<()>>, // سلطة الهوية الفريدة المقترنة بإذن الكتابة
    }

    impl BoundedRingBuffer {
        pub closed spec fn slot_index(&self, offset: int) -> int {
            (self.head as int + offset) % (self.cap as int)
        }

        pub closed spec fn well_formed(&self) -> bool {
            &&& self.cap > 0
            &&& self.buf@.len() == self.cap as int
            &&& self.head < self.cap
            &&& self.len <= self.cap
            &&& self.model@.len() == self.len as int
            &&& forall|i: int| 0 <= i < self.len as int ==>
                #[trigger] self.model@[i] == self.buf@[self.slot_index(i)]
        }

        pub closed spec fn view(&self) -> Seq<u64> { self.model@ }
        pub closed spec fn cap_spec(&self) -> nat { self.cap as nat }
        pub closed spec fn id_spec(&self) -> Loc { self.auth@.id() }
        pub closed spec fn next_seq_spec(&self) -> nat { self.next_seq as nat }

        pub fn new(cap: usize) -> (res: (Self, Tracked<WritePermit>))
            requires
                cap > 0,
            ensures
                res.0.well_formed(),
                res.0.view() == Seq::<u64>::empty(),
                res.0.cap_spec() == cap as nat,
                res.0.next_seq_spec() == 0,
                res.1@.id() == res.0.id_spec(),
        {
            let mut buf: Vec<u64> = Vec::new();
            while buf.len() < cap
                invariant
                    buf@.len() <= cap,
                decreases
                    cap - buf.len(),
            {
                buf.push(0u64);
            }
            let tracked (auth, permit_token) = GhostVarAuth::new(());
            let rb = Self {
                buf,
                cap,
                head: 0,
                len: 0,
                next_seq: 0,
                model: Ghost(Seq::empty()),
                auth: Tracked(auth),
            };
            (rb, Tracked(WritePermit { token: permit_token }))
        }
    }
    }
}
```

**لماذا نجمع التغليف المغلق مع الإذن الخطّي في وحدة واحدة؟** تُخفي دوال `pub closed spec fn` الحقول الخاصة خلف الرؤية المنطقية `view` و`well_formed` حتى لا يكسر المستدعي التمثيل الداخلي، بينما يقرن `GhostVarAuth::new(())` الطابور بإذن `WritePermit` فريد لا يمكن تزويره من طابور وهمي، وتثبت حلقة التهيئة التوقف عبر `decreases cap - buf.len()`.

عند إدراج عنصر جديد في الطابور الحلقي، يحتاج محرّك Z3 إلى دليل رياضي يثبت أن خانة الذيل لا تصطدم بأي خانة حيّة ما دام `len < cap`.

لأن الحساب المعياري `% cap` غير خطّي على محرّكات SMT، نفكّكه إلى ثلاث حالات منفصلة داخل لمّة البرهان `lemma_tail_distinct_from_live_slots`.

تستخدم اللمّة التلميح `by (nonlinear_arith)` لإغلاق كل حالة معيارية بسرعة وحتمية:

```rust
// [أداة: يتطلب Verus — لمّة عدم التصادم في formal/verus_ring_buffer.rs]
verus! {
proof fn lemma_tail_distinct_from_live_slots(&self, index: int)
    requires
        self.well_formed(),
        self.len < self.cap,
        0 <= index < self.len as int,
    ensures
        self.slot_index(index) != self.slot_index(self.len as int),
{
    let head = self.head as int;
    let cap = self.cap as int;
    let len = self.len as int;
    assert(0 <= index < len < cap);
    assert(0 < len - index < cap);
    if head + index < cap && head + len < cap {
        assert((head + index) % cap == head + index) by (nonlinear_arith)
            requires 0 <= head + index < cap;
        assert((head + len) % cap == head + len) by (nonlinear_arith)
            requires 0 <= head + len < cap;
    } else if head + index < cap && head + len >= cap {
        assert((head + index) % cap == head + index) by (nonlinear_arith)
            requires 0 <= head + index < cap;
        assert((head + len) % cap == head + len - cap) by (nonlinear_arith)
            requires cap <= head + len < 2 * cap;
        assert(head + len - cap < head + index);
    } else {
        assert((head + index) % cap == head + index - cap) by (nonlinear_arith)
            requires cap <= head + index < 2 * cap;
        assert((head + len) % cap == head + len - cap) by (nonlinear_arith)
            requires cap <= head + len < 2 * cap;
    }
}
}
```

**لماذا نفكّك الحساب المعياري إلى ثلاث حالات مع `by (nonlinear_arith)`؟** لأن المعامل `% cap` غير خطّي على محرّكات SMT؛ فعزل الحالات الثلاث (كلا الفهرسين قبل الالتفاف، أو الذيل فقط بعد الالتفاف، أو كلاهما بعد الالتفاف) يُحوّل كل باقي قسمة إلى طرح خطّي بسيط يثبته Z3 بسرعة وحتمية.

بعد برهان عدم التصادم في اللمّة السابقة، ننتقل إلى الدالة التنفيذية `allocate_seq` التي تخصّص رقم تسلسل رتيبًا (`next_seq`).

تشترط الدالة امتلاك الإذن الخطّي الصحيح (`permit.id() == old(self).id_spec()`) وتضمن ثبات محتوى الطابور (`view()`).

وبفضل الفحص `self.next_seq < u64::MAX`، يبرهن Z3 تلقائيًا استحالة الفيضان عند تنفيذ `current + 1`:

```rust
// [أداة: يتطلب Verus — allocate_seq في formal/verus_ring_buffer.rs]
verus! {
pub fn allocate_seq(&mut self, Tracked(permit): Tracked<&WritePermit>) -> (res: Option<u64>)
    requires
        old(self).well_formed(),
        permit.id() == old(self).id_spec(),
    ensures
        final(self).well_formed(),
        final(self).cap_spec() == old(self).cap_spec(),
        final(self).id_spec() == old(self).id_spec(),
        final(self).view() == old(self).view(),
        match res {
            Some(seq) => {
                &&& seq as nat == old(self).next_seq_spec()
                &&& final(self).next_seq_spec() == old(self).next_seq_spec() + 1
            }
            None => {
                &&& old(self).next_seq_spec() == u64::MAX as nat
                &&& final(self).next_seq_spec() == old(self).next_seq_spec()
            }
        },
{
    if self.next_seq == u64::MAX {
        None
    } else {
        let current = self.next_seq;
        self.next_seq = current + 1;
        Some(current)
    }
}
}
```

**لماذا نحتاج شروط الإطار (`Frame Conditions`) كاملةً هنا؟**
لا يكفي أن نُثبت زيادة `next_seq_spec()` فحسب؛ فلو أغفلنا شروط الإطار `cap_spec()` و`id_spec()` و`view()` في `ensures` لسمح العقد المنقوص للدالة بمسح محتوى الطابور أو تبديل معرّفه دون اعتراض من Z3. ومع اكتمال الفرعين `Some(seq)` و`None` (بما في ذلك ثبات `next_seq_spec()` عند الوصول إلى `u64::MAX`)، يبرهن Z3 استحالة الفيضان وسلامة الطابور معًا.

### 2. مُحفّزات المكمّمات (`#[trigger]`) وتشخيص مهلة Z3 (`--rlimit` / `--profile`)

يعتمد Z3 مع المكمّم `forall` على **مطابقة الأنماط (`E-Matching`)**: ينتظر ظهور تعبير مُحفِّز (`#[trigger]`) مثل `s[i]` في السياق ليولّد نسخةً منه. إذا أدّى المُحفِّز إلى توليد نفسه بشكل أعمق (مثل `f(i) == f(i + 1)`) وقعت **حلقة مطابقة (`Matching Loop`)** واستُنفد `--rlimit`.

```rust
// [أداة: يتطلب مدقّق Verus (verus-lang)]
use vstd::prelude::*;
verus! {
    spec fn is_sorted(seq: Seq<u64>) -> bool {
        forall|i: int, j: int| 0 <= i < j < seq.len() ==> #[trigger] seq[i] <= #[trigger] seq[j]
    }
    proof fn lemma_first_le_last(seq: Seq<u64>)
        requires seq.len() >= 2, is_sorted(seq),
        ensures seq[0] <= seq[seq.len() - 1],
    {
        assert(seq[0] <= seq[seq.len() - 1]) by {
            assert(0 <= 0 < seq.len() - 1 < seq.len());
        };
    }
}
```

**كيف يمنع `#[trigger]` انتهاء المهلة؟** يقيّد وضع `#[trigger]` على `seq[i]` و`seq[j]` استحضار المكمّم بظهور فهرسة فعلية دون حلقات مطابقة، ثم تعزل كتلة `assert(...) by` حقيقة الترتيب لتُغلق البرهان فورًا.

| رسالة فشل Verus / Z3 | السبب الجذري المعتاد | الإصلاح المباشر |
| --- | --- | --- |
| `invariant not satisfied before loop` | التهيئة قبل `while` لا تحقق الثابت | صحّح التهيئة أو الحد الأدنى في `invariant` |
| `invariant not satisfied at end of loop body` | جسم الحلقة كسر الثابت أو فقد `exists` | أضف `assert(...)` وسيطة لتوجيه Z3 |
| `postcondition not satisfied` | ثابت الحلقة أضعف مما يستلزم `ensures` | قوِّ `invariant` بحيث يستلزم `ensures` |
| `possible arithmetic underflow/overflow` | عملية `exec` بلا حد علوي مثبَت | أضف حدًا في `requires` أو `invariant` |
| `rlimit exceeded` | حلقة مطابقة في `forall` أو تكدّس حقائق | اضبط `#[trigger]`، اعزل بـ `assert(...) by` و `opaque`، وقِس بـ `--profile` |

### 3. منطق النبوءة (`Prophecy Logic`) في Creusot و `Prusti` (`Viper/Silicon`)

في **Creusot** (`v0.16.0` مع لغة **Pearlite** فوق **Why3**)، لكل مرجع حصري `x: &mut T` قيمتان: **`*x`** (القيمة الحالية عند الدخول) و **`^x`** (**النبوءة / القيمة النهائية** عند انتهاء الاستعارة). ولأن ملكية Rust تمنع الترادف بين `&mut src` و `&mut dst`، يبرهن Creusot حفظ المجموع في `transfer_usage` مباشرةً (انظر [`formal/creusot_bounded_counter.rs`](../examples/level-12-verification/formal/creusot_bounded_counter.rs)):

```rust
// [أداة: يتطلب مدقّق Creusot v0.16.0 (creusot-std = "=0.16.0") فوق Why3]
use creusot_std::prelude::*;

pub struct BoundedCounter {
    used: u64,
    limit: u64,
}

impl BoundedCounter {
    #[logic(open(self))]
    pub fn used_spec(self) -> Int {
        pearlite! { self.used@ }
    }

    #[logic(open(self))]
    pub fn limit_spec(self) -> Int {
        pearlite! { self.limit@ }
    }

    #[logic(open)]
    pub fn invariant(self) -> bool {
        pearlite! { 0 <= self.used_spec() && self.used_spec() <= self.limit_spec() }
    }
}
```

**لماذا نجمع دوال المواصفات مع الثابت `invariant`؟** تُسقط `used_spec` و`limit_spec` الحقلين الخاصين إلى أعداد صحيحة رياضية غير محدودة (`Int`) عبر `pearlite!` دون كشف الحقول للتعديل، بينما يتيح وسم `#[logic(open)]` على `invariant` لمحرّك Creusot تفكيك الثابت تلقائيًا في عقود `transfer_usage` التالية.

بعد تعريف الهيكل `BoundedCounter` ودوال المواصفات المغلقة، نطبّق الآن نبوءة Pearlite (`^src` و `^dst`) على دالة التحويل `transfer_usage`.

بفضل منع الترادف بين المرجعين الحصريين `&mut src` و `&mut dst` في Rust، يبرهن Creusot حفظ المجموع الكلي وثبات السقفين دون أي فرضية إضافية:

```rust
// [أداة: يتطلب Creusot v0.16.0 — تكملة formal/creusot_bounded_counter.rs]
#[requires((*src).invariant() && (*dst).invariant())]
#[ensures((^src).invariant() && (^dst).invariant())]
#[ensures((^src).limit_spec() == (*src).limit_spec()
    && (^dst).limit_spec() == (*dst).limit_spec())]
#[ensures(result ==> (^src).used_spec() == (*src).used_spec() - amount@
    && (^dst).used_spec() == (*dst).used_spec() + amount@)]
#[ensures(result ==> (^src).used_spec() + (^dst).used_spec()
    == (*src).used_spec() + (*dst).used_spec())]
#[ensures(!result ==> (amount@ > (*src).used_spec()
    || (*dst).used_spec() + amount@ > (*dst).limit_spec())
    && (^src).used_spec() == (*src).used_spec()
    && (^dst).used_spec() == (*dst).used_spec())]
pub fn transfer_usage(src: &mut BoundedCounter, dst: &mut BoundedCounter, amount: u64) -> bool {
    if amount > src.used {
        return false;
    }
    let dst_remaining = dst.limit - dst.used;
    if amount > dst_remaining {
        return false;
    }
    src.used -= amount;
    dst.used += amount;
    true
}
```

**لماذا لا يكفي إثبات حفظ المجموع وحده؟**

لو اكتفينا بشرط `(^src).used_spec() + (^dst).used_spec() == (*src).used_spec() + (*dst).used_spec()` فقط، لنجح تنفيذ لا ينقل شيئًا أو ينقل في الاتجاه العكسي في اجتياز البرهان!

لذلك يفرض العقد الكامل التحديث الدقيق لكل عدّاد على حدة (`(*src).used_spec() - amount@` و`(*dst).used_spec() + amount@`) عند النجاح، كما يُثبت عند الرفض (`!result`) أن سبب الرفض حقيقي وأن كلا العدّادين بقيا دون أي تعديل، مستفيدًا من حصرية المرجعين `&mut src` و`&mut dst` في Rust.

أما **Prusti** (فوق **Viper / Silicon**) فيوفّر عقودًا قريبة جدًا من Rust الآمن عبر `#[pure]` و `body_invariant!`:

```rust
// [أداة: يتطلب مدقّق Prusti (prusti_contracts) فوق محرك Viper/Silicon]
#[pure]
fn is_even(num: u32) -> bool {
    num % 2 == 0
}

#[requires(num <= 10_000)]
#[ensures(result == num * 2 && is_even(result))]
pub fn double_checked(num: u32) -> u32 {
    let mut acc = 0u32;
    let mut step = 0u32;
    while step < num {
        body_invariant!(step <= num && acc == step * 2);
        acc += 2;
        step += 1;
    }
    acc
}
```

**كيف يثبت `Prusti` زوجية الناتج دون فيضان؟** تجعل السمة `#[pure]` الدالة `is_even` قابلةً للاستدعاء داخل `#[ensures]`، بينما يمنع الشرط المسبق `num <= 10_000` فيضان `num * 2` داخل `u32` ويربط `body_invariant!(step <= num && acc == step * 2)` العدّاد بالمجموع حتى انتهاء الحلقة (`step == num`).

### 4. مصفوفة اختيار أداة التحقق وأوامر التشغيل الموحّدة (`verify_formal.sh`)

| المعيار | **Kani** (فحص النماذج المحدود `BMC`) | **Verus** | **Creusot** | **Prusti** |
| --- | --- | --- | --- | --- |
| **المحرك** | محرّك **`CBMC`** (محلّل الإشباع المنطقي `SAT`/`SMT`) | **Z3** + `Ghost`/`Tracked` | **Why3** + **النبوءة المنطقية (`Prophecy` — `^x`)** | **Viper / Silicon** |
| **نطاق الحلقات** | محدود بـ `unwind(N)` | **غير محدود** (استقراء) | **غير محدود** (استقراء) | **غير محدود** (استقراء) |
| **الأتمتة** | الأعلى (Harness فقط) | يتطلب `invariant`/`#[trigger]` | عقود Pearlite و `#[invariant]` | عقود قريبة من Rust الآمن |
| **الأمثل لـ** | محلّلات بروتوكول والتكامل المستمر (**CI**) اليومي | نوى OS، التزامن، أذونات خطّية | خوارزميات `&mut` والسمات | مكتبات Rust آمنة صغيرة |

```bash
# السكربت الموحّد في المستودع (يكتشف ويشغّل kani/verus/creusot تلقائيًا):
./examples/level-12-verification/verify_formal.sh
./examples/level-12-verification/verify_formal.sh --strict
./examples/level-12-verification/verify_formal.sh --only verus --strict
./examples/level-12-verification/verify_formal.sh --only creusot --strict

# تشغيل معزول لـ Verus مع قياس الأداء:
verus --profile examples/level-12-verification/formal/verus_ring_buffer.rs
```

---

- **Verus** و **Creusot** و **Prusti** تُبرهن صحة الكود لكل الأحجام عبر ثلاثيات هور (`{P} C {Q}`) وأضعف الشروط المسبقة (`wp`) بدل فكّ الحلقات المحدود.
- اكتمال العقد ضروري بقدر البرهان: أضف شرط الانتماء `exists` بجانب `forall`، واضبط `#[trigger]` و `assert(...) by { ... }` لتفادي انتهاء مهلة Z3.
- استوعب الفرق بين أوضاع Verus (`spec`/`proof`/`exec`) و `Ghost` مقابل `Tracked`، وبين `*x` و `^x` في Creusot، فجميعها تُمحى وقت الترجمة بصفر كلفة تشغيل.

**المصادر:** [Verus Guide (`verus-lang.github.io`)](https://verus-lang.github.io/verus/guide/)، [Creusot Documentation](https://github.com/creusot-rs/creusot)، [Prusti User Guide (ETH Zürich)](https://viperproject.github.io/prusti-dev/user-guide/) | **السابق:** [12.2 فحص النماذج المحدود بـ **Kani** (`Bounded Model Checking`)](02-bounded-model-checking-kani.md) | **التالي:** [12.4 تصميم الثوابت الموجَّه بالبرهان (`Proof-Oriented Invariant Design`)](04-proof-oriented-invariant-design.md) | **الدليل:** [دليل المستوى](./README.md)
