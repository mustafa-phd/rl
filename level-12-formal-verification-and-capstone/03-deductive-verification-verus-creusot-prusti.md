# 12.3 التحقق الاستنتاجي والعقود الصورية (`Verus` / `Creusot` / `Prusti`)

فحص النماذج المحدود (**Kani**) يقف عند حدّ معين للفّات الحلقات (`unwind(N)`)؛ أما **التحقق الاستنتاجي (`Deductive Verification`)** عبر **Verus** و **Creusot** و **Prusti** فيُبرهن صحة الدالة **لكل الأحجام والمدخلات إلى ما لا نهاية** عبر كتابة **عقود رياضية** (`requires` / `ensures` / `invariant` / `decreases`) تُحوَّل إلى شروط تحقق (`Verification Conditions`) يُثبتها محرك SMT (**Z3** / **CVC5** / **Alt-Ergo**) بالاستقراء الرياضي (**Induction**)!

**خريطة الدرس:** نبدأ بالنموذج الذهني للبرهان الاستنتاجي وثلاثية العقد من المبادئ الأولى، ثم نطبّقه على البحث الثنائي القياسي. بعدها نشرح بدائيات التحقق الاستنتاجي (`requires`/`ensures`/`invariant`/`decreases`، وأوضاع `spec`/`proof`/`exec`، و `Ghost`/`Tracked`) قبل عقد **Verus** لـ `max_slice`، ثم نبرهن طابورًا حلقيًا بإذن خطّي ونقارن الأدوات مع [`verify_formal.sh`](../examples/level-12-verification/verify_formal.sh).

## النموذج الذهني من المبادئ الأولى: البرهان الاستنتاجي وثلاثية العقد

في الدرس السابق احتجنا في Kani إلى فكّ الحلقة عددًا محدودًا من المرات عبر `#[kani::unwind(N)]`؛ فإذا كان طول الشريحة مليون عنصر، لا يستطيع فحص النماذج المحدود فكّ الحلقة مليون مرة. الحل الرياضي الذي يعتمد عليه **التحقق الاستنتاجي** هو **الاستقراء الرياضي (`Mathematical Induction`)** عبر أربع ركائز في عقد الدالة:

1. **الشرط المسبق (`Precondition` / `requires`):** الحقيقة التي يجب أن يضمنها المستدعي قبل الدخول إلى الدالة (مثل: «الشريحة مرتّبة تصاعديًا» في البحث الثنائي).
2. **ثابت الحلقة (`Loop Invariant` / `invariant`):** خاصية تظل صحيحة **قبل** بدء الحلقة و **بعد** كل دورة فيها؛ بها يبرهن محرك SMT (مثل Z3) صحة الحلقة لأي طول `n` دون فكّها دورةً بدورة.
3. **مقياس التناقص (`Termination Measure` / `decreases`):** قيمة غير سالبة تنقص حتمًا في كل دورة (مثل `hi - lo`) لإثبات أن الحلقة تنتهي دائمًا ولا تدخل في دوران لا نهائي.
4. **الشرط اللاحق (`Postcondition` / `ensures`):** النتيجة التي تلتزم الدالة بضمانها عند العودة (مثل: «إذا أرجعت `Some(idx)` فإن `slice[idx] == target`»).

قبل أن نكتب هذه البنود بلغة `verus!` المخصّصة، شاهد كيف يضمن حساب المنتصف الآمن `lo + (hi - lo) / 2` تجنّب فيضان `(lo + hi) / 2` ويحفظ مقياس التناقص (`hi - lo`):

```rust
let (lo, hi) = (usize::MAX - 4, usize::MAX);
assert_eq!(lo.checked_add(hi), None); // (lo + hi) / 2 تفيض عند القيم الكبيرة!
let mid = lo + (hi - lo) / 2;         // آمنة من الفيضان وتحفظ تناقص (hi - lo)
assert!(lo <= mid && mid < hi);
```

## مثال عملي: محاكاة عقود `requires` / `ensures` / `invariant` في Rust القياسي

يجسّد المثال التالي الركائز الأربع نفسها (`requires` و `invariant` و `decreases` و `ensures`) داخل دالة بحث ثنائي قياسية في Rust:

```rust
// البحث الثنائي: مثال كلاسيكي تُثبَت صحته استنتاجيًا في Verus/Creusot لكل طول شريحة n (حتى لو مليون!)
fn binary_search(slice: &[u32], target: u32) -> Option<usize> {
    // Precondition (requires): يجب أن تكون الشريحة مرتّبة تصاعديًا
    debug_assert!(slice.windows(2).all(|w| w[0] <= w[1]));

    let (mut lo, mut hi) = (0usize, slice.len());
    while lo < hi {
        // Loop Invariant: إذا كان target موجودًا، فهو حتمًا داخل النطاق slice[lo..hi]
        let mid = lo + (hi - lo) / 2; // بلا فيضان + ينقص (hi - lo) في كل دورة (Termination!)
        if slice[mid] < target {
            lo = mid + 1;
        } else if slice[mid] > target {
            hi = mid;
        } else {
            return Some(mid); // Postcondition (ensures): slice[idx] == target
        }
    }
    None
}

let xs = [2, 5, 9, 14, 21];
assert_eq!(binary_search(&xs, 14), Some(3));
assert_eq!(binary_search(&xs, 7), None);
println!("binary search contract verified");
// binary search contract verified
```

### عقود وأوضاع Verus و Creusot (`spec` / `proof` / `exec` و `Ghost` / `Tracked`)

قبل قراءة أول كتلة `verus!`، تُضيف أدوات التحقق الاستنتاجي مفاهيم لغوية فوق نظام ملكية Rust لتحقيق برهان بصفر كلفة وقت التشغيل:

#### أ. توطئة Verus، بنود العقد، وأوضاع `spec` / `proof` / `exec`

- **توطئة `vstd::prelude::*` وماكرو `verus!` وبنود العقد:** يستورد `use vstd::prelude::*;` الماكرو `verus!` وأنواع المواصفات الرياضية (`int` غير المحدود، `nat`، `Seq`، `View`). وداخل `verus! { ... }` نُلحق بالدالة بنود **`requires`** (الشرط المسبق)، **`ensures`** (الشرط اللاحق)، **`invariant`** (ثابت الحلقة)، و **`decreases`** (مقدار يتناقص لإثبات التوقف)، مع **`forall|i: int|`** و **`exists|i: int|`**.
- **أوضاع Verus الثلاثة (`spec` / `proof` / `exec`):**
  1. **`spec fn` (وضع المواصفات):** دوال رياضية نقية تعمل على أعداد صحيحة رياضية غير محدودة (`int`, `nat`) ومجموعات غير منتهية (`Seq`, `Set`)؛ لا تُنفَّذ أبدًا ولا تتحقق من الفيضان، بل تصف «ماذا» يجب أن يتحقق.
  2. **`proof fn` (وضع البرهان / اللمات `Lemmas`):** دوال تحتوي خطوات إثبات وإرشادات لمحرك Z3 (`assert`, استدعاء لمات مساعدة)؛ تُفحص استاتيكيًا ثم **تُمحى بالكامل قبل توليد كود الآلة**.
  3. **`exec fn` (وضع التنفيذ — Rust القياسي):** الكود الفعلي الذي يُترجم إلى كود آلة ويعمل في الإنتاج على أنواع محدودة (`u64`, `usize`).

#### ب. الموارد الشبحية (`Ghost`/`Tracked`) ومنطق النبوءة في Creusot

- **الفرق الجوهري في Verus بين `Ghost<T>` و `Tracked<T>`:** كلاهما **صفري الحجم (`Zero-Sized`) ويُحذف بالكامل وقت الترجمة**، لكن:
  - **`Ghost<T>`** يحمل قيمة رياضية (`spec`) قابلة للنسخ بحرية (`Copy` دائمًا) مثل تاريخ منطقي أو عدّاد مجرد، ولا يخضع لقيود الملكية الخطية.
  - **`Tracked<T>`** يحمل **إذنًا خطيًا (`Linear / Affine Ghost Resource`)** يخضع لمدقّق الاستعارة في Rust (`Borrow Checker`)! يُستخدم لتمثيل أذونات الذاكرة (`PointsTo<T>`) أو أقفال التزامن في نوى الأنظمة (مثل Asterinas) لضمان أن مؤشرًا خامًا لا يُكتب إليه إلا بوجود إذن شبح حصري واحد.
- **صياغة النبوءة (`Prophecy Logic`) في Creusot / Pearlite (`^x` مقابل `*x`):**
  - لأي مرجع حصري `x: &mut T`، يمثّل **`*x`** القيمة **الحالية** عند دخول الدالة (بداية الاستعارة).
  - بينما يمثّل **`^x`** (تُقرأ *final value* أو *prophecy of `x`*) القيمة **النهائية** التي سيحملها المتغير عند **انتهاء الاستعارة الحصرية**.
  - لماذا يعمل هذا بأناقة فريدة في Rust؟ لأن نظام الملكية يضمن عدم وجود أي مرجع آخر يقرأ أو يكتب إلى `x` طوال عمر `&mut T` (لا `Aliasing`)؛ فبمجرد انتهاء الاستعارة تُربط النبوءة `^x` بقيمتها النهائية وتنتقل بسلاسة إلى الدالة المستدعية دون الحاجة إلى منطق فصل معقّد للذاكرة!

### عقود رياضية كاملة في **Verus** (مع `vstd::prelude::*` وشرط الانتماء `exists`)

يُثبت Verus صحة الشروط المسبقة (`requires`) واللاحقة (`ensures`) وثوابت الحلقات استنباطيًا عبر محرك `Z3` لكل أحجام الإدخال بلا حدّ علوي:

```rust
// [أداة: يتطلب مدقّق Verus (verus-lang) فوق محرك Z3]
use vstd::prelude::*;

verus! {
    fn max_slice(s: &[u64]) -> (res: u64)
        requires
            s.len() > 0,                                           // شرط مسبق: ليست فارغة
        ensures
            forall|i: int| 0 <= i < s.len() ==> res >= s[i],       // res >= كل عنصر
            exists|i: int| 0 <= i < s.len() && res == s[i],        // شرط الانتماء: res عنصر حقيقي في s!
    {
        let mut best = s[0];
        let mut idx = 1;
        while idx < s.len()
            invariant
                1 <= idx <= s.len(),
                forall|j: int| 0 <= j < idx ==> best >= s[j],      // ثابت الاستقراء: الحد الأعلى
                exists|j: int| 0 <= j < idx && best == s[j],       // ثابت الاستقراء: الانتماء للشريحة!
            decreases s.len() - idx,                               // برهان التوقف (Termination)
        {
            if s[idx] > best {
                best = s[idx];
            }
            idx += 1;
        }
        best
    }
}
```

**لماذا يُعد شرط الانتماء `exists|i: int| 0 <= i < s.len() && res == s[i]` ضروريًا رياضيًا؟**

- **إغلاق العقد الناقص (`Underspecification`):** لو كتبت `forall|i: int| 0 <= i < s.len() ==> res >= s[i]` وحدها، فإن دالة معطوبة تُرجع **`u64::MAX`** دائمًا (دون قراءة الشريحة!) تجتاز البرهان لأن `u64::MAX >= s[i]` صحيحة دائمًا؛ إضافة `exists` في `ensures` و`invariant` تُثبت أن `res` هو فعلًا القيمة العظمى داخل `s`.

**حزمة مرافقة ومواصفات صورية جاهزة في المستودع:** توفر [`level-12-verification`](../examples/level-12-verification/) ([`README.md`](../examples/level-12-verification/README.md)) كل طبقات التحقق جنبًا إلى جنب:

- اختبارات `proptest` وحزم **Kani** (`#[cfg(kani)]`) في [`src/lib.rs`](../examples/level-12-verification/src/lib.rs)، [`src/protocol.rs`](../examples/level-12-verification/src/protocol.rs)، و [`src/queue.rs`](../examples/level-12-verification/src/queue.rs).
- مواصفات استنتاجية مستقلة جاهزة للتشغيل: [`formal/verus_ring_buffer.rs`](../examples/level-12-verification/formal/verus_ring_buffer.rs) لـ **Verus** و [`formal/creusot_bounded_counter.rs`](../examples/level-12-verification/formal/creusot_bounded_counter.rs) لـ **Creusot**.
- سكربت التحقق الموحّد [`verify_formal.sh`](../examples/level-12-verification/verify_formal.sh) لتشغيل Rust/`proptest` تلقائيًا مع كشف وتنفيذ `kani`/`verus`/`creusot` إن وُجدت.
- **مختبر بداية عملي (`Starter Lab`):** طبّق البحث الثنائي المحروس بعقود `debug_assert!` وثابت الحلقة (`binary_search_sorted`) في [`ex-12-invariants`](../exercises/ex-12-invariants/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants`.

---

## برهان ثابت نظمي وأمني حقيقي في **Verus**: طابور حلقي + إذن خطّي (`Tracked`) + تسلسل رتيب

في أنظمة الإنتاج والأمن، لا نبرهن دوال رياضية معزولة فحسب؛ بل نربط **الحالة التنفيذية (`exec`)** بـ **نموذج رياضي شبح (`Ghost<Seq<u64>>`)** و **إذن كتابة خطّي (`Tracked<WritePermit>`)** بحيث يثبت Z3 لكل سعة `cap > 0` استحالة تجاوز الحدود أو الفيضان أو الكتابة دون إذن القناة الصحيح:

### الخطوة 1: إذن الكتابة الخطّي (`WritePermit`) والثابت التمثيلي (`well_formed`) والمُنشئ `new`

قبل قراءة كود `BoundedRingBuffer`، لاحظ رمزين قياسيين في Verus: المعامل **`@`** (اختصار لسمة `View::view`) يحوّل `Vec<u64>` أو `Ghost<Seq<u64>>` إلى تسلسل رياضي `Seq<u64>` داخل العقود (مثل `self.buf@.len()`)، بينما يوجّه **`#[trigger]`** محرك Z3 إلى النمط الذي يُفعّل استنساخ المكمّم `forall` (وستتعمّق في مُحفّزات Z3 لاحقًا في هذا الدرس).

نُغلّف البنية داخل وحدة مغلقة `pub mod ring_buffer` ونعرّف إذن الكتابة الخطّي (`pub tracked struct WritePermit { token: GhostVar<()> }` في [`formal/verus_ring_buffer.rs`](../examples/level-12-verification/formal/verus_ring_buffer.rs)) ونخصّص زوج المورد الفريد `GhostVarAuth::new(())` داخليًا حتى يستحيل تزوير الإذن، مع برهان تأسيس الثابت `well_formed` عند البناء:

```rust
// [أداة: يتطلب مدقّق Verus (verus-lang) — الملف الكامل في examples/level-12-verification/formal/verus_ring_buffer.rs]
pub mod ring_buffer {
    use vstd::prelude::*;
    use vstd::resource::Loc;
    use vstd::resource::ghost_var::{GhostVar, GhostVarAuth};

    verus! {
    impl WritePermit {
        pub closed spec fn id(&self) -> Loc { self.token.id() }
    }

    pub struct BoundedRingBuffer {
        buf: Vec<u64>, cap: usize, head: usize, len: usize, next_seq: u64,
        model: Ghost<Seq<u64>>,          // نموذج FIFO مجرد: يُمحى قبل كود الآلة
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
    }
    }
}
```

بعد تعريف الثابت التمثيلي `well_formed` ودوال المواصفات المغلقة، يتكفّل المُنشئ `new(cap)` بتأسيس هذا الثابت من اللحظة الأولى.

يخصّص `new` زوج القدرة الفريد `(auth, permit_token)` عبر `GhostVarAuth::new(())` داخليًا، ويثبت بـ `invariant` و`decreases` أن الحلقة تبني مخزنًا بطول `cap` دقيقًا مع اقتران هوية الإذن بهوية الطابور:

```rust
// [أداة: يتطلب مدقّق Verus (verus-lang) — تكملة impl BoundedRingBuffer في formal/verus_ring_buffer.rs]
pub fn new(cap: usize) -> (res: (Self, Tracked<WritePermit>))
    requires cap > 0,
    ensures
        res.0.well_formed(),
        res.0.view() == Seq::<u64>::empty(),
        res.0.cap_spec() == cap as nat,
        res.0.next_seq_spec() == 0,
        res.1@.id() == res.0.id_spec(),
{
    let mut buf: Vec<u64> = Vec::new();
    let mut i: usize = 0;
    while i < cap
        invariant i <= cap, buf@.len() == i as int,
        decreases cap - i,
    {
        buf.push(0u64);
        i += 1;
    }
    let tracked (auth, permit_token) = GhostVarAuth::new(());
    let rb = BoundedRingBuffer {
        buf, cap, head: 0, len: 0, next_seq: 0,
        model: Ghost(Seq::empty()), auth: Tracked(auth),
    };
    (rb, Tracked(WritePermit { token: permit_token }))
}
```

### الخطوة 2: لمّة عدم التصادم (`lemma_tail_distinct_from_live_slots`) وتخصيص التسلسل الرتيب (`allocate_seq`)

**نقطة فحص على الثابت التمثيلي قبل البرهان غير الخطي:**
- **لماذا نغلق دوال المواصفات (`pub closed spec fn`)؟** إخفاء الحقول الخاصة وراء `view()` و`id_spec()` يمنع العقود الخارجية من الاعتماد على تفاصيل التمثيل الداخلي مع إبقاء `#[trigger]` جاهزًا لـ Z3.
- **منع تزوير الإذن بـ `GhostVarAuth::new(())`:** توليد `Loc` فريد داخليًا يضمن استحالة إنشاء طابور وهمي يصدر `WritePermit` مطابقًا لطابور آخر.
- **تفكيك الحساب المعياري بـ `nonlinear_arith`:** داخل الكتلة نفسها `impl BoundedRingBuffer` (الملف الكامل في [`formal/verus_ring_buffer.rs`](../examples/level-12-verification/formal/verus_ring_buffer.rs))، نقسّم `(head + offset) % cap` إلى ثلاث حالات لإثبات عدم تصادم الذيل مع أي خانة حيّة، ثم نبرهن `allocate_seq` بلا فيضان.

```rust
// [أداة: يتطلب مدقّق Verus (verus-lang) — تكملة impl BoundedRingBuffer في formal/verus_ring_buffer.rs]
/// لمّة برهان (proof fn): تبرهن أن خانة الذيل لا تصطدم بأي خانة حيّة عند len < cap
proof fn lemma_tail_distinct_from_live_slots(&self, i: int)
    requires
        self.well_formed(),
        self.len < self.cap,
        0 <= i < self.len as int,
    ensures
        self.slot_index(i) != self.slot_index(self.len as int),
{
    let (h, c, l) = (self.head as int, self.cap as int, self.len as int);
    assert(0 < l - i < c);
    if h + i < c && h + l < c {
        assert((h + i) % c == h + i) by (nonlinear_arith) requires 0 <= h + i < c;
        assert((h + l) % c == h + l) by (nonlinear_arith) requires 0 <= h + l < c;
    } else if h + i < c && h + l >= c {
        assert((h + i) % c == h + i) by (nonlinear_arith) requires 0 <= h + i < c;
        assert((h + l) % c == h + l - c) by (nonlinear_arith) requires c <= h + l < 2 * c;
        assert(h + l - c < h + i);
    } else {
        assert((h + i) % c == h + i - c) by (nonlinear_arith) requires c <= h + i < 2 * c;
        assert((h + l) % c == h + l - c) by (nonlinear_arith) requires c <= h + l < 2 * c;
    }
}
```

إلى جانب لمّة عدم التصادم (`proof fn`)، تُبيّن الدالة التنفيذية `allocate_seq` كيف يفرض Verus امتلاك الإذن الخطّي الصحيح (`permit.id() == old(self).id_spec()`).

بفضل الفحص `self.next_seq == u64::MAX`، يبرهن محرك Z3 تلقائيًا استحالة الفيضان عند تنفيذ `current + 1` مع ثبات محتوى الطابور (`view()`):

```rust
// [أداة: يتطلب مدقّق Verus (verus-lang) — تكملة impl BoundedRingBuffer في formal/verus_ring_buffer.rs]
/// دالة تنفيذية (exec fn): تخصيص رقم تسلسل رتيب بلا فيضان ومشروط بإذن خطّي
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
            Some(seq) => seq as nat == old(self).next_seq_spec()
                      && final(self).next_seq_spec() == old(self).next_seq_spec() + 1,
            None      => old(self).next_seq_spec() == u64::MAX as nat
                      && final(self).next_seq_spec() == old(self).next_seq_spec(),
        },
{
    if self.next_seq == u64::MAX {
        None
    } else {
        let current = self.next_seq;
        self.next_seq = current + 1; // يثبت Z3 عدم الفيضان لأن current < u64::MAX
        Some(current)
    }
}
```

**لماذا يُعد هذا النمط معيارًا في نوى الأنظمة والأمن؟**
1. **حساب الذيل بلا فيضان (`tail = if len < cap - head { head + len } else { len - (cap - head) }`):** في التنفيذ الكامل داخل [`formal/verus_ring_buffer.rs`](../examples/level-12-verification/formal/verus_ring_buffer.rs)، لا نكتب `(head + len) % cap` لأن جمع `head + len` قد يفيض عند قيم `usize` القريبة من `usize::MAX`؛ بل نستخدم الطرح الآمن ثم نبرهن في كتلة `proof { ... }` تطابقه مع `slot_index(len)`.
2. **فصل `Ghost<Seq<u64>>` عن زوج القدرة `GhostVarAuth<()>` / `GhostVar<()>`:** المتغير `model: Ghost<Seq<u64>>` نموذج FIFO قابل للنسخ تُقارَن به كل عملية `try_push`/`try_pop`، بينما يخصّص `BoundedRingBuffer::new(cap)` زوجًا خطيًا فريدًا عبر `GhostVarAuth::new(())` — فيحتفظ الطابور بـ `Tracked<GhostVarAuth<()>>` ويُغلَّف `GhostVar<()>` داخل `WritePermit` — بحيث تشترط `try_push` و`allocate_seq` تطابق `permit.id() == old(self).id_spec()` مع **0 بايت** في الثنائي النهائي!
3. **لماذا لا يكفي إغلاق الوحدة (`pub mod ring_buffer`) وحده لمنع تزوير الإذن؟**
   - **ثغرة تمرير المعرّف خارجيًا:** لو أُخفي حقل `ghost channel_id: nat` داخل الوحدة لكن ظل المُنشئ يقبل معرفًا يختاره المستدعي (`BoundedRingBuffer::new(cap, Ghost(channel_id))`) مع كشف المعرف عبر `channel_spec()`، لاستطاع أي مستدعٍ خارجي لديه `&mut rb` استدعاء `BoundedRingBuffer::new(1, Ghost(rb.channel_spec()))` لإصدار `WritePermit` ثانٍ مزوّر يطابق `rb` ويجتاز العقد!
   - **الحل بتوليد مورد فريد داخليًا:** إزالة المعامل الخارجي وتوليد زوج `(GhostVarAuth<()>, GhostVar<()>)` داخليًا عبر `GhostVarAuth::new(())` يُنتج موقع مورد فريدًا (`vstd::resource::Loc`) لكل طابور، فلا يستطيع أي طابور وهمي مطابقة `rb.id_spec()`، بينما تضمن خصوصية `token: GhostVar<()>` وخطّية `Tracked` استحالة بناء الإذن أو نسخه خارج الوحدة.

### خطأ قريب (Near-Miss)

من أشهر أخطاء البحث الثنائي تهيئة الحد الأعلى `hi` بقيمة `slice.len() - 1` مع حلقة تعتمد نطاقًا نصف مفتوح (`while lo < hi`)، مما يكسر ثابت الحلقة ويُقصي العنصر الأخير:

```rust
// ❌ [runtime] كسر ثابت الحلقة (invariant) بتقليص الحد الأعلى hi إلى slice.len() - 1 في نطاق نصف مفتوح
fn binary_search_buggy(slice: &[u32], target: u32) -> Option<usize> {
    let (mut lo, mut hi) = (0usize, slice.len() - 1); // خطأ: يستثني العنصر الأخير من slice[lo..hi]!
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
assert_eq!(binary_search_buggy(&xs, 21), Some(4)); // يفشل وقت التشغيل: يعيد None للعنصر الحدّي!
```

**لماذا يفشل؟** الحلقة تعتمد النطاق نصف المفتوح `slice[lo..hi]` (`while lo < hi`)، لكن تهيئة `hi = slice.len() - 1` تكسر **ثابت الحلقة (`invariant`)** منذ اللحظة الأولى لأن العنصر الأخير (`21`) يقع خارج النطاق. ينجح البحث على عنصر داخلي (`14`) ويفشل على الحافة (`21`) فينكسر **الشرط اللاحق (`ensures`)**؛ وفي **Verus/Creusot/Prusti** يرفض المحرك البرهان فورًا عند فحص تهيئة `invariant` قبل تشغيل البرنامج أصلًا.

---

## الأساس الرياضي: ثلاثيات هور (`Hoare Triples`) وأضعف شرط مسبق (`Weakest Precondition`)

كيف يحوّل Verus أو Creusot دالة Rust إلى سؤال منطقي يجيب عنه محرك Z3 بـ «صحيح لكل القيم»؟ عبر قاعدتين كلاسيكيتين:

1. **ثلاثية هور (`{P} C {Q}`):** تعني «إذا تحقق الشرط المسبق `P` (`requires`) قبل تنفيذ الشيفرة `C`، وتوقفت `C`، فإن الشرط اللاحق `Q` (`ensures`) يتحقق حتمًا بعد التنفيذ».
2. **أضعف شرط مسبق (`wp(C, Q)`):** يعمل المدقّق **عكسيًا** من الشرط اللاحق `Q` صعودًا نحو بداية الدالة ليحسب أضعف شرط يكفي لضمان `Q`:
   - للإسناد `x = e`: يكون `wp(x = e, Q) = Q[x := e]` (استبدل كل `x` في `Q` بـ `e`).
   - للتسلسل `C1; C2`: يكون `wp(C1; C2, Q) = wp(C1, wp(C2, Q))`.
   - للشرط `if b { C1 } else { C2 }`: يكون `(b ==> wp(C1, Q)) && (!b ==> wp(C2, Q))`.
   - **للحلقة `while cond` بثابت `I` ومتغير توقف `V`:** يولّد المدقّق ثلاث التزامات استقراء مستقلة بدل فكّ الحلقة:
     1. **التهيئة (`Initiation`):** `P ==> I` (الثابت صحيح قبل أول دورة).
     2. **الحفظ والتوقف (`Preservation & Termination`):** `I && cond ==> wp(body, I && 0 <= V_new < V_old)`.
     3. **النتيجة (`Postcondition`):** `I && !cond ==> Q` (عند خروج الحلقة يثبت الشرط اللاحق).
3. أخيرًا يرسل المدقّق إلى محرك SMT شرط التحقق النهائي `P ==> wp(C, Q)`؛ وبالتحديد يسأل Z3: **«هل يوجد نموذج واحد يحقق `P && !wp(C, Q)`؟»** إذا أجاب Z3 بـ **`UNSAT`**، فقد ثبت البرهان رياضيًا لكل المدخلات إلى ما لا نهاية!

```text
  كيف تختلف برهنة الحلقات بين Kani (فكّ محدود) و Verus/Creusot (استقراء غير محدود)؟

  Kani (BMC):          iter 0 ─► iter 1 ─► ... ─► iter (N-1) ─► [Unwinding Assertion]
                       (آلي بالكامل، لكنه مقصور على حد N)

  Verus / Creusot:     (1) Initiation:   P  ==> I
                       (2) Preservation: I && cond ==> wp(body, I && 0 <= V' < V)
                       (3) Exit:         I && !cond ==> Q
                       (يثبت الصحة لكل N إلى ما لا نهاية عبر محرك SMT: UNSAT!)
```

---

## مُحفّزات المكمّمات (`#[trigger]`) وتشخيص انتهاء مهلة Z3 (`Timeout Triage`)

أكبر عائق عملي عند كتابة براهين **Verus** هو بطء محرك SMT أو انتهاء المهلة (`rlimit exceeded`) عند استخدام المكمّمات `forall` و `exists`:

- **كيف يتعامل Z3 مع `forall`؟** يستخدم Z3 آلية **مطابقة الأنماط (`E-Matching`)**: لا يُطبّق القاعدة `forall|i| ...` على كل الأعداد، بل ينتظر ظهور **تعبير مُحفِّز (`Trigger`)** في السياق (مثل `s[i]` أو `f(i)`) ثم يولّد نسخة من المكمّم لتلك القيمة.
- **لماذا تحدث حلقة المطابقة (`Matching Loop`)؟** إذا كتبت `forall|i: int| #[trigger] f(i) == f(i + 1)`، فكل مرة يرى Z3 التعبير `f(0)` يولّد `f(1)` ثم `f(2)` ثم `f(3)` إلى ما لا نهاية حتى ينفد حد الموارد (`rlimit`)!
- **تحديد المُحفِّز صراحةً (`#[trigger]`) أو قبول الاستنتاج التلقائي (`#![auto]`):** في Verus يمكنك وسم التعبير الآمن (الذي لا يولّد استدعاءات أعمق) بـ `#[trigger]` كسمة خارجية على التعبير، أو وضع السمة الداخلية `#![auto]` على مستوى المكمّم قبل جسم `forall` لقبول المُحفِّز الذي يستنتجه Verus تلقائيًا (مع توفر `#[auto_trigger]` و `#[all_triggers]` للتحكم في استنتاج المُحفِّزات على مستوى المكمّم):

```rust
// [أداة: يتطلب مدقّق Verus (verus-lang)]
use vstd::prelude::*;

verus! {
    spec fn is_sorted(s: Seq<u64>) -> bool {
        forall|i: int, j: int| 0 <= i < j < s.len() ==> #[trigger] s[i] <= #[trigger] s[j]
    }

    // عزل برهان محلي بـ `assert(...) by { ... }` لمنع تسرب حقائق زائدة لبقية الدالة
    proof fn lemma_first_le_last(s: Seq<u64>)
        requires s.len() >= 2, is_sorted(s),
        ensures s[0] <= s[s.len() - 1],
    {
        assert(s[0] <= s[s.len() - 1]) by {
            // يطابق Z3 المُحفّزين s[0] و s[s.len() - 1] فورًا دون تلويث السياق الخارجي
            assert(0 <= 0 < s.len() - 1 < s.len());
        };
    }
}
```

**قائمة تشخيص سريعة لانتهاء مهلة Z3 (`Timeout Triage`) وأخطاء البرهان:**
1. **اقسم البرهان محليًا:** لفّ الخطوات الفرعية بـ `assert(P) by { ... }` أو افصلها في `proof fn` مستقلة؛ الحقائق الداخلية لا تُثقل بقية الدالة.
2. **أخفِ المواصفات الثقيلة (`#[verifier::opaque]` + `reveal(...)`):** لا تكشف جسم دالة `spec fn` معقّدة إلا في السطر الذي تحتاجها فيه.
3. **قِس الاستهلاك بـ `--profile` / `--rlimit`:** شغّل Verus مع `--profile` لتعرف أي مكمّم استهلك آلاف الاستدعاءات، وأصلح `#[trigger]` بدل رفع `--rlimit` عشوائيًا!
4. **اربط `exec` بـ `spec` عبر سمة `View` (`@`):** في كلٍّ من Verus و Creusot، يُحوّل عامل الرؤية `v@` بنية تنفيذية محدودة (مثل `&[u64]` أو `Vec<u64>`) إلى متتالية رياضية نقية `Seq<u64>` خالية من تفاصيل الذاكرة لتبسيط شروط التحقق.

| رسالة فشل Verus / Z3 | السبب الجذري المعتاد | الإصلاح المباشر |
| --- | --- | --- |
| `invariant not satisfied before loop` | التهيئة قبل `while` لا تحقق ثابت الحلقة (مثل `idx = 0` مع `1 <= idx`) | صحّح التهيئة أو عدّل الحد الأدنى في `invariant` |
| `invariant not satisfied at end of loop body` | جسم الحلقة كسر الثابت أو نسي خطوة استقراء (مثل فقدان `exists` للانتماء) | أضف `assert(...)` وسيطة داخل الحلقة لتوجيه Z3 للفرع الجديد |
| `postcondition not satisfied` | ثابت الحلقة أضعف مما يلزم لاستنتاج `ensures` بعد خروج الحلقة | قوِّ `invariant` بحيث يستلزم `invariant && !cond ==> ensures` |
| `possible arithmetic underflow/overflow` | عملية حسابية في وضع `exec` قد تتجاوز حدود `u64`/`usize` | أضف حدًا علويًا في `requires` أو `invariant` (مثل `idx < s.len()`) |
| `rlimit exceeded` (انتهاء المهلة) | حلقة مطابقة (`Matching Loop`) في `forall` أو تكدّس حقائق في دالة ضخمة | اضبط `#[trigger]`، واعزل الخطوات بـ `assert(...) by { ... }` و `opaque` |

---

## عقود عملية في **Creusot** و **Prusti** جنبًا إلى جنب مع Verus

لتتضح الفروق الهندسية بين الأدوات الثلاث، انظر كيف يُكتب عقد تعديل مرجع حصري (`&mut`) في **Creusot** وعقد دالة نقية في **Prusti**:

### 1. عقد **Creusot** باستخدام نبوءة Pearlite (`*x` و `^x`) والنموذج العميق (`@`)

في **Creusot** (`v0.16.0` مع `creusot-std = "=0.16.0"`) تكتب العقود بلغة **Pearlite** داخل سمات Rust (`#[requires]`، `#[ensures]`، `#[invariant]`، `#[variant]`، `#[logic(open)]`، `#[logic(open(self))]`)، ويُترجمها المحرك إلى **Why3** الذي يوزّع التزامات البرهان على **Z3** و **CVC5** و **Alt-Ergo**.

وتظهر قوته الفريدة عند التعامل مع **مراجع حصرية متعددة (`&mut`)** كما في تحويل رصيد حصة مع إثبات **حفظ المجموع الكلي** (الملف الكامل في [`formal/creusot_bounded_counter.rs`](../examples/level-12-verification/formal/creusot_bounded_counter.rs)):

```rust
// [أداة: يتطلب مدقّق Creusot v0.16.0 (creusot-std = "=0.16.0") فوق Why3]
use creusot_std::prelude::*;

pub struct BoundedCounter {
    used: u64,
    limit: u64,
}

impl BoundedCounter {
    /// دوال منطقية مغلقة (`#[logic(open(self))]`) تكشف النموذج المجرد وتُخفي الحقول الخاصة
    #[logic(open(self))]
    pub fn used_spec(self) -> Int { pearlite! { self.used@ } }

    #[logic(open(self))]
    pub fn limit_spec(self) -> Int { pearlite! { self.limit@ } }

    /// الثابت التمثيلي (`Invariant`): في Creusot v0.16.0 يُكتب بـ `#[logic(open)]` ويعيد `bool`
    #[logic(open)]
    pub fn invariant(self) -> bool {
        pearlite! { 0 <= self.used_spec() && self.used_spec() <= self.limit_spec() }
    }
}
```

الآن نطبّق نبوءة Pearlite (`^src` و`^dst` للقيم النهائية عند انتهاء الاستعارتين الحصريتين `&mut`) لإثبات حفظ المجموع الكلي وثبات السقفين في دالة `transfer_usage`.

ولأن نظام ملكية Rust يمنع الترادف (`Aliasing`) بين `&mut src` و`&mut dst`، يبرهن Creusot حفظ المجموع مباشرةً دون أي فرضية إضافية حول عدم تداخل المؤشّرين:

```rust
// [أداة: يتطلب مدقّق Creusot v0.16.0 — تكملة formal/creusot_bounded_counter.rs]
#[requires((*src).invariant() && (*dst).invariant())]
#[ensures((^src).invariant() && (^dst).invariant())]
#[ensures((^src).limit_spec() == (*src).limit_spec() && (^dst).limit_spec() == (*dst).limit_spec())]
#[ensures(result ==> (^src).used_spec() == (*src).used_spec() - amount@
                  && (^dst).used_spec() == (*dst).used_spec() + amount@)]
#[ensures(result ==> (^src).used_spec() + (^dst).used_spec() == (*src).used_spec() + (*dst).used_spec())]
#[ensures(!result ==> (amount@ > (*src).used_spec() || (*dst).used_spec() + amount@ > (*dst).limit_spec())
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

**ضوابط صياغة العقود العامة والتغليف:**

- **لماذا لا تكفي معادلة حفظ المجموع وحدها؟**
  - لو حذفتَ مقدار التحويل (`- amount@` / `+ amount@`) أو شرط الرفض عند `!result` أو شرطَي الإطار (`limit_spec`)، لاجتاز تنفيذ معطوب يُرجع `false` أو `true` بلا عمل أو يعدّل `limit` البرهان (**Underspecification**)!
  - اكتمال هذه البنود هو ما يمكّن `transfer_usage_verified_caller` في [`formal/creusot_bounded_counter.rs`](../examples/level-12-verification/formal/creusot_bounded_counter.rs) من برهان `result == true` وثبات السقفين اعتمادًا على العقد العام وحده.
- **لماذا تُخفي العقود العامة الحقول الخاصة؟** عقد `pub fn` جزء من الواجهة العامة؛ فإن قرأ حقلًا خاصًا مباشرةً (`self.cap` في Verus أو `self.used@` في Creusot) رفضه المدقّق لكسره التغليف (**Encapsulation**). الحل هو كشف **دوال مواصفات مغلقة** (`pub closed spec fn` في Verus أو `#[logic(open(self))]` في Creusot) يرى جسمها المدقّق داخل الوحدة فقط، وتضمين `0 <= self.used_spec()` صراحةً في `invariant()` لأن المستدعي الخارجي يرى `Int` لا `u64`.

### 2. عقد **Prusti** باستخدام `#[requires]`, `#[ensures]`, `#[pure]`, و `body_invariant!` فوق **Viper / Silicon**

يبني **Prusti** (من ETH Zürich) شروط التحقق فوق منصة **Viper** ومحرك التنفيذ الرمزي **Silicon** (الذي يعتمد بدوره على Z3 مع منطق **Implicit Dynamic Frames** لاستنتاج أذونات الذاكرة تلقائيًا من قواعد استعارة Rust). ميزته الأساسية هي **كتابة عقود مقروءة قريبة جدًا من Rust القياسي** عبر `#[pure]` لدوال الاستعلام النقية و `body_invariant!` لثوابت الحلقات:

```rust
// [أداة: يتطلب مدقّق Prusti (prusti_contracts) فوق محرك Viper/Silicon]
use prusti_contracts::*;

#[pure] // دالة نقية يُسمح باستدعائها داخل العقود الرياضية (بلا آثار جانبية)
fn is_even(n: u32) -> bool {
    n % 2 == 0
}

#[requires(n <= 10_000)]
#[ensures(result == n * 2 && is_even(result))]
pub fn double_checked(n: u32) -> u32 {
    let mut acc = 0u32;
    let mut i = 0u32;
    while i < n {
        body_invariant!(i <= n && acc == i * 2);
        acc += 2;
        i += 1;
    }
    acc
}
```

## مصفوفة القرار الإنتاجية: متى تختار **Kani** مقابل **Verus** مقابل **Creusot** مقابل **Prusti**؟

مهندس الأمن الرئيسي لا يختار أداة التحقق بالتعصّب بل **بتكلفة البرهان مقابل نطاق الضمان** وطبيعة الشيفرة المستهدفة:

| المعيار الهندسي | **Kani** (`BMC`) | **Verus** (`Deductive`) | **Creusot** (`Deductive`) | **Prusti** (`Deductive`) |
| --- | --- | --- | --- | --- |
| **المحرك والمنطق** | `CBMC` (SAT/SMT) عبر `MIR -> GotoC` | **Z3** + `spec`/`proof`/`exec` + `Ghost`/`Tracked` | **Why3** (`Z3`/`CVC5`/`Alt-Ergo`) + **Prophecy (`^x`)** | **Viper / Silicon** (`Implicit Dynamic Frames`) |
| **نطاق الضمان للحلقات** | **محدود** بـ `#[kani::unwind(N)]` | **غير محدود** (استقراء رياضي لكل `N`) | **غير محدود** (استقراء رياضي لكل `N`) | **غير محدود** (استقراء رياضي لكل `N`) |
| **أتمتة مقابل جهد المهندس** | **الأعلى أتمتة** (تكتب Harness فقط بلا `invariant` للحلقات) | مرتفع (تكتب `spec`/`proof`/`invariant`/`#[trigger]`) | متوسط إلى مرتفع (تكتب عقود Pearlite و `#[invariant]`) | متوسط (عقود قريبة من Rust لكن تغطية اللغة أضيق) |
| **دعم `&mut` و `Traits` و `unsafe`** | يدعم `unsafe` ومؤشرات خام و`FFI` محدودة جيدًا | **الأقوى في التزامن و`unsafe` المحروس بـ `Tracked`** (نوى OS و Distributed Systems) | **الأقوى في `&mut` المعقّدة والسمات (`Traits`) والهياكل الوظيفية** | يركّز على **Rust الآمن** والدوال النقية (`#[pure]`) |
| **الاستخدام الإنتاجي الأمثل** | محلّلات بروتوكول، `no_std`، التحقق السريع من خلوّ `panic!`/overflow في CI | نوى أنظمة تشغيل (Asterinas)، أنظمة موزّعة (IronKV)، مخازن متزامنة، وأذونات أمنية خطّية | خوارزميات معقّدة، هياكل بيانات غنية بـ `&mut`، ومكتبات `std`/تشفير خوارزمي | فرق تبدأ بإدخال العقود الصورية على مكتبات Rust آمنة صغيرة أو لأغراض التدقيق المنهجي |

> **قاعدة التدرّج العملي في الإنتاج:** ابدأ دائمًا بـ **`proptest` + `Kani`** في خط CI اليومي لالتقاط أخطاء الحدود والفيضان في دقائق، ثم انقل **النواة الأمنية الحرجة فقط** (التي تتطلب برهانًا غير محدود السعة أو تزامنًا/إذنًا خطّيًا) إلى **Verus** (للأنظمة والتزامن) أو **Creusot** (للخوارزميات والمراجع الحصرية `&mut`).

---

## دليل التشغيل والتحقق المحلي القابل لإعادة الإنتاج (`verify_formal.sh` والحاويات)

عزلنا مواصفات **Verus** و **Creusot** داخل مجلد [`examples/level-12-verification/formal/`](../examples/level-12-verification/formal/) بحيث يبقى بناء مساحة العمل القياسية (`cargo test --locked`) سريعًا بصفر تبعيات إضافية، بينما يجمع سكربت [`examples/level-12-verification/verify_formal.sh`](../examples/level-12-verification/verify_formal.sh) جميع طبقات التحقق في أمر واحد:

```bash
# 1) تشغيل السكربت الموحّد (يعمل فورًا على أي جهاز وفي CI):
#    يشغّل unit + proptest + capstone_system، ثم يكتشف ويشغّل kani/verus/creusot تلقائيًا
./examples/level-12-verification/verify_formal.sh

# 2) وضع صارم (يفشل إذا غابت إحدى أدوات التحقق الصوري الاختيارية):
./examples/level-12-verification/verify_formal.sh --strict

# 3) تشغيل مدقّق واحد بصرامة (كما في مهام CI المتوازية):
./examples/level-12-verification/verify_formal.sh --only kani --strict
./examples/level-12-verification/verify_formal.sh --only verus --strict
./examples/level-12-verification/verify_formal.sh --only creusot --strict
```

**أوامر التثبيت والتشغيل المعزولة (قابلة لإعادة الإنتاج محليًا أو عبر Docker):**

```bash
# Kani (Bounded Model Checking مع عقود الدوال على src/lib.rs و src/protocol.rs و src/queue.rs)
cargo install --locked kani-verifier && cargo kani setup
cargo kani -Z function-contracts -Z stubbing --manifest-path examples/Cargo.toml -p level-12-verification

# Verus (نزّل إصدارًا مثبّتًا من https://github.com/verus-lang/verus/releases)
verus examples/level-12-verification/formal/verus_ring_buffer.rs
verus --profile examples/level-12-verification/formal/verus_ring_buffer.rs

# Creusot v0.16.0 (بعد تثبيت cargo-creusot من وسم v0.16.0 و Why3 ومحرك SMT مثل Z3/Alt-Ergo)
(cd /tmp && cargo creusot new creusot-l12)
cp examples/level-12-verification/formal/creusot_bounded_counter.rs /tmp/creusot-l12/src/lib.rs
cat > /tmp/creusot-l12/Cargo.toml <<'EOF'
[package]
name = "creusot-l12"
version = "0.1.0"
edition = "2024"

[dependencies]
creusot-std = "=0.16.0"

[lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(creusot)'] }
EOF
(cd /tmp/creusot-l12 && cargo creusot)
```

راجع الدليل الكامل وأوامر الحاويات داخل [`examples/level-12-verification/README.md`](../examples/level-12-verification/README.md).

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما هو الكود الشبح (`Ghost` / `Tracked` / `spec fn`) في Verus؟** هو دوال وأذونات رياضية تُكتب فقط لإثبات البرهان وقت التحقق، ثم **تُحذف بالكامل قبل توليد كود الآلة** — صفر بايت وصفر دورة معالج في الإنتاج!
- **لماذا يتطلب التحقق الاستنتاجي جهدًا بشريًا أكبر من Kani؟** لأن محرك SMT لا يستنتج وحده **ثابت الحلقة (`invariant`)** و **برهان التوقف (`decreases`)** و **مُحفّزات المكمّمات (`#[trigger]`)**؛ المهندس يكتب العقد وثابت الحلقة، والمحرك يتحقق من البرهان آليًا **لكل الأحجام غير المحدودة**.

## خطأ شائع

> **الخطأ:** كتابة شرط لاحق ناقص (`Underspecification`) مثل `forall|i| res >= s[i]` دون شرط الانتماء `exists|i| res == s[i]`، أو الاعتقاد بأن `debug_assert!` يكافئ العقود الصورية.
> **التصحيح:** العقد الناقص يسمح لدالة معطوبة (تُرجع `u64::MAX`) باجتياز البرهان! دقّق دائمًا في اكتمال `ensures`، وتذكّر أن `debug_assert!` يُفحص فقط على المدخلات التي شغّلتها في وضع `debug` ويُحذف في `release`، بينما عقد Verus/Creusot/Prusti يُبرهَن استاتيكيًا لكل المدخلات إلى ما لا نهاية.

## توقّع النتيجة

ما الشرط الذي يضمن **توقف (`Termination`)** حلقة `while lo < hi` في البحث الثنائي أعلاه؟

```rust
let (lo, mut hi) = (0usize, 10usize);
let mut steps = 0;
while lo < hi {
    let mid = lo + (hi - lo) / 2;
    hi = mid; // أصعب حالة: النطاق ينكمش دائمًا لأن mid < hi ما دام lo < hi
    steps += 1;
}
println!("terminated in {steps} steps");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`terminated in 4 steps`**؛ لأن التعبير **`hi - lo`** (متغير `decreases`) يتناقص بصرامة في كل دورة (`10 -> 5 -> 2 -> 1 -> 0`): ففي الفرع الأول `lo` يصبح `mid + 1 > lo`، وفي الفرع الثاني `hi` يصبح `mid < hi` (لأن القسمة الصحيحة تُقرّب لأسفل)، لذا يستحيل وقوع حلقة لا نهائية!

</details>

## تحدي

اكتب دالة `linear_max(s: &[u64]) -> Option<u64>` مع تعليقات واضحة تحدد: الشرط المسبق (`requires`)، ثابت الحلقة (`invariant` شاملًا الحد الأعلى والانتماء)، والشرط اللاحق (`ensures` شاملًا `forall` و `exists`)، وتحقق أن النتيجة `>=` كل عنصر وتنتمي فعلًا للشريحة.

<details>
<summary>الحل المقترح</summary>

```rust
// requires: لا شروط مسبقة (تقبل شريحة فارغة بأمان)
// ensures: None iff s.is_empty(); Some(m) ==> (exists i. s[i] == m) && (forall i. m >= s[i])
fn linear_max(s: &[u64]) -> Option<u64> {
    let (&first, rest) = s.split_first()?;
    let mut best = first;
    // invariant: (forall j < idx. best >= s[j]) && (exists j < idx. best == s[j])
    for &x in rest {
        if x > best { best = x; }
    }
    Some(best)
}

assert_eq!(linear_max(&[]), None);
let data = [4, 99, 12, 99, 3];
let m = linear_max(&data).unwrap();
assert!(data.contains(&m) && data.iter().all(|&x| m >= x));
println!("max={m} contract verified");
// max=99 contract verified
```

</details>

---

- **Verus** و **Creusot** و **Prusti** تُبرهن صحة الكود لكل الأحجام (بلا حدّ `unwind`) عبر تحويل ثلاثيات هور (`{P} C {Q}`) وأضعف الشروط المسبقة (`wp`) إلى شروط تحقق لـ Z3/Why3/Viper.
- اكتمال العقد ضروري بقدر البرهان: أضف شرط الانتماء `exists` بجانب `forall` في `ensures` و `invariant`، واستخدم `use vstd::prelude::*;` في Verus، واضبط `#[trigger]` و `assert(...) by { ... }` لتفادي انتهاء مهلة Z3.
- استوعب الفرق بين أوضاع Verus (`spec`/`proof`/`exec`) و `Ghost` مقابل `Tracked`، وبين `*x` (القيمة الحالية) و `^x` (القيمة النهائية/النبوءة) في Creusot، فجميعها تُمحى وقت الترجمة بصفر كلفة تشغيل.

**المصادر:** [Verus Guide (`verus-lang.github.io`)](https://verus-lang.github.io/verus/guide/)، [Creusot Documentation](https://github.com/creusot-rs/creusot)، [Prusti User Guide (ETH Zürich)](https://viperproject.github.io/prusti-dev/user-guide/) | **السابق:** [12.2 فحص النماذج المحدود بـ **Kani** (`Bounded Model Checking`)](02-bounded-model-checking-kani.md) | **التالي:** [12.4 تصميم الثوابت الموجَّه بالبرهان (`Proof-Oriented Invariant Design`)](04-proof-oriented-invariant-design.md) | **الدليل:** [دليل المستوى](./README.md)
