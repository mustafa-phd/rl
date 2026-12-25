# 7.2 الترادف ونموذج Stacked/Tree Borrows و `UnsafeCell`

مترجم Rust يمرّر لمحسّن LLVM ضمانًا صارمًا (**`noalias`**): كل مرجع `&mut T` **فريد وحصري** لا يشير إليه أي مؤشر نشط آخر، وكل `&T` **ثابت لا يتغيّر** ما لم يكن داخل **`UnsafeCell<T>`** — وخرق هذا العقد عبر المؤشرات الخام هو **UB فوري** حتى في خيط واحد!

**خريطة الدرس:** نبدأ بقواعد `Stacked`/`Tree Borrows` الثلاث لتأسيس النموذج الذهني للترادف (`noalias`)، ثم نبني تدريجيًا التعديل الداخلي بـ `UnsafeCell` واشتقاق المؤشّرات بحفظ `Provenance` حتى المثال العملي الجامع، ثم ننتقل إلى `Strict Provenance` وتتبع مكدّس الاستعارة مع **Miri** و`PhantomPinned`/`UnsafePinned`.

## نموذج Stacked Borrows / Tree Borrows في 3 قواعد

يتتبع نموذج الترادف في Rust **منشأ المؤشر (Provenance)** ومكدّس الصلاحيات فوق كل بايت في الذاكرة؛ وهذه القواعد الثلاث هي الأساس الذي يسبق أي كود:

| القاعدة | ماذا تمنع؟ | البديل السليم |
| --- | --- | --- |
| **1. لا تكتب عبر `&T` (خارج `UnsafeCell`)** | تحويل `&x as *const T as *mut T` والكتابة فيه = **UB فوري** | غلّف القيمة بـ `UnsafeCell<T>` (أو استخدم `&mut T`) |
| **2. لا تُنشئ `&mut T` متداخلين** | وجود مرجعين `&mut` لنفس الذاكرة في نفس اللحظة = **UB فوري تحت Stacked Borrows حتى بدون كتابة** (وتحت Tree Borrows يبقى المرجع الجديد `Reserved` حتى أول كتابة ثم يصبح أي تداخل UB — لذا يظل محظورًا تمامًا) | استخدم مؤشرات خام `*mut T` عند التداخل، أو قسّم النطاقات بـ `split_at_mut` |
| **3. حافظ على Provenance** | تحويل مؤشر لعدد صحيح `usize` ثم إعادته (`as usize as *const T`) أو الخروج عن حدود `&arr[0]` للوصول لـ `arr[1]` | اشتق من أصل يملك كامل النطاق (`arr.as_mut_ptr()` أو عاملي `&raw const`/`&raw mut` — [7.6](06-rust-2024-edition-features.md))، واستخدم واجهات **Strict Provenance** (`addr` / `with_addr` / `map_addr`) لتعديل العنوان دون فقدان الـ Provenance |

## البناء المتدرّج: `UnsafeCell` واشتقاق المؤشّر بحفظ `Provenance`

بعد فهم القواعد الثلاث، نبني اللبنتين الأساسيتين كلًّا منهما بأصغر مثال ممكن قبل الجمع بينهما.

### الخطوة 1: لماذا `UnsafeCell<T>` هو الاستثناء الوحيد في اللغة؟

افتراضيًا يُخبر مترجم Rust محسّن LLVM بأن الذاكرة خلف `&T` ثابتة لا تتغير (`readonly`)؛ لذلك فإن أي كتابة عبر `&T` تُحدث UB فوريًا. **`UnsafeCell<T>`** هو النوع الوحيد في اللغة الذي يُوقف هذا الافتراض، وتُعيد دالته **`.get(&self) -> *mut T`** مؤشّرًا قابلًا للتعديل من مرجع مشترك:

```rust
use std::cell::UnsafeCell;

let cell = UnsafeCell::new(10i32);
let ptr: *mut i32 = cell.get(); // مؤشّر خام مسموح بالكتابة من `&cell`
// SAFETY: وصول وحيد الخيط ولا يوجد مرجع `&i32` أو `&mut i32` متداخل.
unsafe { *ptr += 5; }
assert_eq!(cell.into_inner(), 15);
```

بهذا السطر الواحد نرى دور `UnsafeCell`: هو لا يوفّر مزامنة تلقائية، بل يرفع فقط افتراض ثبات `&T` ويجعل نوعك `!Sync` افتراضيًا.

### الخطوة 2: اشتقاق مؤشّر بـ `Provenance` لكامل المصفوفة (`as_mut_ptr`)

في Rust لا يحمل المؤشّر عنوانًا عدديًا فقط، بل يحمل **نطاق صلاحية (`Provenance`)**. إذا اشتققت مؤشّرًا من عنصر واحد (`&mut arr[0] as *mut i32`) انحصرت صلاحيته في العنصر `0` وحده، فتصبح قراءة `arr[1]` عبره UB تحت Miri. أما **`arr.as_mut_ptr()`** فيشتق مؤشّرًا يحمل صلاحية **كامل المصفوفة**:

```rust
let mut arr = [10, 20];
let base: *mut i32 = arr.as_mut_ptr(); // Provenance لكامل [i32; 2]
// SAFETY: الإزاحة `1` ضمن حدود المصفوفة ولا يوجد مرجع متداخل نشط.
unsafe { *base.add(1) += 2; }
assert_eq!(arr, [10, 22]);
```

الآن نجمع اللبنتين في مثال عملي واحد يغلّف `UnsafeCell<T>` داخل هيكل آمن وحيد الخيط ويطبّق الاشتقاق الموحّد على مصفوفة.

## مثال عملي

يُظهر المثال التالي كيف تتيح `UnsafeCell` التعديل الداخلي المشروع عبر مؤشرات خام دون خرق قواعد التسمية البديلة (`Aliasing`) في Stacked Borrows وTree Borrows:

```rust
use std::cell::UnsafeCell;

// الطريقة الوحيدة السليمة (Sound) للتعديل عبر مرجع مشترك `&Self` هي UnsafeCell<T>
struct LocalGauge {
    reading: UnsafeCell<i64>,
}

impl LocalGauge {
    fn new(initial: i64) -> Self { Self { reading: UnsafeCell::new(initial) } }

    fn record_delta(&self, delta: i64) -> i64 {
        // SAFETY: `LocalGauge` لا يطبّق Sync، فلا يصل إليه إلا خيط واحد،
        // ولا نُخرج أي مرجع طويل العمر لـ `reading` خارج هذه الدالة.
        unsafe {
            let ptr: *mut i64 = self.reading.get(); // مؤشر خام مشتق من UnsafeCell (مسموح بالكتابة)
            *ptr += delta;
            *ptr
        }
    }
}

let g = LocalGauge::new(10);
println!("1) {}", g.record_delta(5));
// 1) 15
println!("2) {}", g.record_delta(-3));
// 2) 12

// اشتقاق مؤشرين خام من أصل واحد عبر &mut ثم استخدامهما دون إعادة إنشاء &mut متداخل
let mut arr = [10, 20];
let base: *mut i32 = arr.as_mut_ptr(); // مصدر واحد بـ Provenance لكامل المصفوفة
// SAFETY: `base` مشتق من `arr.as_mut_ptr()` بـ Provenance لكامل `[i32; 2]`،
// والإزاحتان `0` و`1` ضمن الحدود والمؤشر محاذى لـ `i32` ولا يوجد مرجع متداخل نشط.
unsafe {
    *base.add(0) += 1;
    *base.add(1) += 2;
}
println!("arr={arr:?}");
// arr=[11, 22]
```

> **تطبيق عملي قابل للتشغيل:** جرّب `MiniCell` و`TaggedPtr` و`TaggedRef<'a, T>` (بواجهات Strict Provenance) واختباراتها تحت Miri في [`cell.rs`](../examples/level-07-unsafe-miri/src/cell.rs) و[`tagged_ptr.rs`](../examples/level-07-unsafe-miri/src/tagged_ptr.rs):
> `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri`

### خطأ قريب (Near-Miss)

لأن `UnsafeCell<T>` يسمح بالتعديل الداخلي عبر مرجع مشترك، يسحب المترجم منه سمة `Sync` تلقائيًا ويرفض مشاركته بين الخيوط دون مزامنة صريحة (`E0277`):

```rust
// ❌ محاولة تمرير UnsafeCell إلى خيط آخر دون مزامنة (UnsafeCell يُلغي Sync تلقائيًا!)
use std::cell::UnsafeCell;
use std::thread;

let cell = UnsafeCell::new(0);
let r = &cell;
thread::scope(|s| {
    s.spawn(|| {
        let _p = r.get(); // خطأ ترجمة E0277: `UnsafeCell<i32>` cannot be shared between threads safely
    });
});
```

**لماذا يفشل؟** `UnsafeCell<T>` هو الأساس الذي بُني عليه `Cell` و `RefCell` و `Mutex` و `Atomic*`؛ ولأنه يفتح باب التعديل عبر `&T`، يسلب المترجم منه سمة `Sync` تلقائيًا حتى تضع أنت قفلًا أو ذرّية وتطبّق `unsafe impl Sync` بمسؤوليتك.

## واجهات Strict Provenance المستقرة في Rust 1.84+ ووسم المؤشرات

استقرّت في **Rust 1.84** دوال `std::ptr` للتلاعب بعناوين المؤشرات دون كسر **Provenance** (أصل المؤشر وصلاحية وصوله للتخصيص):

| الدالة | الغرض الدقيق | ملاحظة الأمان / Miri |
| --- | --- | --- |
| **`ptr::from_ref(&x)` / `ptr::from_mut(&mut x)`** | تحويل مرجع `&T` إلى `*const T` أو `&mut T` إلى `*mut T` مع حفظ Provenance | بديل صريح وآمن النوع عن التحويل العام `as *const T` / `as *mut T` |
| **`ptr.addr()`** | استخراج العنوان كـ `usize` دون كشف Provenance | بديل آمن لـ `ptr as usize` عند فحص المحاذاة أو استخراج وسم |
| **`ptr.with_addr(addr)`** | بناء مؤشر جديد بالعنوان `addr` مع الاحتفاظ بـ Provenance المؤشر الأصلي | لا يُنشئ صلاحية جديدة؛ يجب أن يقع العنوان داخل نفس التخصيص عند فك الإشارة |
| **`ptr.map_addr(f)`** | تطبيق دالة على العنوان (`with_addr(f(self.addr()))`) مع الحفاظ على Provenance | مثالي للمؤشرات الموسومة (**Tagged Pointers**) |
| **`ptr::without_provenance(addr)`** | إنشاء مؤشر بلا Provenance (وكذلك `without_provenance_mut`) | للقيم الحارسة أو العناوين المعلّقة التي **لا يُفكّ إشارتها أبدًا** |
| **`expose_provenance()` / `with_exposed_provenance(addr)`** | مخرج طوارئ لتحويل مؤشر ↔ `usize` عبر حدود C (`uintptr_t`) | يُضعف تحسينات LLVM ويرفضه `-Zmiri-strict-provenance` — تجنّبه داخل Rust النقي |

قبل تطبيق المثال، لاحظ كيف نُنشئ مجال الوسم: تفرض السمة **`#[repr(align(8))]`** أن يبدأ عنوان الهيكل بمضاعف للعدد `8` (تعود به الدالة القياسية `align_of::<T>()`، فتكون البتّات الثلاث الدنيا صفرية دائمًا `TAG_MASK = 8 - 1 = 0b111`). وبذلك ندمج الوسم عبر المعامل البتّي **`|`** (`addr | 0b101`)، ونقرؤه عبر **`&`** (`addr & TAG_MASK`)، ونمسحه قبل فكّ الإشارة عبر **`& !`** (`addr & !TAG_MASK`) مع الحفاظ التام على Provenance عبر `map_addr`:

```rust
use std::ptr;

#[repr(align(8))]
struct AlignedNode {
    value: u64,
}

const TAG_MASK: usize = align_of::<AlignedNode>() - 1; // 0b111 (3 بتّات وسم)
let node = AlignedNode { value: 0xCAFE };
let base: *const AlignedNode = ptr::from_ref(&node);
assert_eq!(base.addr() & TAG_MASK, 0);

// تخزين الوسم 0b101 داخل البتّات الدنيا مع الحفاظ الكامل على Provenance عبر map_addr
let tagged: *const AlignedNode = base.map_addr(|addr| addr | 0b101);
assert_eq!(tagged.addr() & TAG_MASK, 0b101);

// استرجاع المؤشر الأصلي بمسح بتّات الوسم ثم قراءة القيمة بأمان
let untagged: *const AlignedNode = tagged.map_addr(|addr| addr & !TAG_MASK);
// SAFETY: `untagged` يستعيد العنوان المحاذى والـ Provenance الأصلي لـ `node` الحيّ دون تداخل `&mut`.
let val = unsafe { (*untagged).value };
println!("tag={:#b}, value={val:#X}", tagged.addr() & TAG_MASK);
// tag=0b101, value=0xCAFE
```

> **قابلية النقل (`TaggedPtr` في [`ex-07-unsafe-ffi`](../exercises/ex-07-unsafe-ffi/src/pointers.rs) — CHERI 128-bit مقابل Stacked Borrows):** تكفي **`addr()`** لاستخراج الوسم تحت **Stacked Borrows**، أمّا عند تعديل العنوان فعلى معماريات القدرات العتادية كـ **CHERI** يُعدّ **`map_addr`** (و`with_addr`) السبيل المحمول الوحيد لحفظ **وسم القدرة العتادي (`capability tag`)**.

### متى يصبح المؤشّر الموسوم آمنًا عبر الخيوط؟ لماذا يشترط `TaggedRef<'a, T>` قيد `T: Sync` لكلٍّ من `Send` و `Sync`؟

المؤشّر الخام الموسوم **`TaggedPtr<T>`** يظل **`!Send`** و **`!Sync`** عمدًا لأنه لا يحمل مدة صلاحية ولا يثبت غياب الترادف الكتابي. أما عند تغليفه داخل **`TaggedRef<'a, T>`** مع **`PhantomData<&'a T>`** (كما في [`tagged_ptr.rs`](../examples/level-07-unsafe-miri/src/tagged_ptr.rs))، فإنه يكتسب الدلالة الدقيقة للمرجع المشترك **`&'a T`** نفسها — ولذلك يتطلّب **`T: Sync`** لكلٍّ من **`Send`** و **`Sync`**.

لماذا يشترط **`Send`** هنا `T: Sync` بدلًا من `T: Send`؟ لأن `TaggedRef<'a, T>` لا **يملك** القيمة `T` بل **يستعيرها** مع إمكانية نسخه (`Copy`). نقل نسخة من `TaggedRef<'a, T>` إلى خيط ثانٍ يمنح خيطين وصولًا مشتركًا متزامنًا إلى **نفس القيمة `T`**؛ فلو كان `T` نوعًا غير متزامن مثل `Cell<u64>` (`!Sync`)، لوقعت **حالة سباق بيانات (Data Race = UB)** فوريًا!

| النوع | مدة الصلاحية والقراءة | شرط `Send` | شرط `Sync` | السبب الهندسي |
| --- | --- | --- | --- | --- |
| **`TaggedPtr<T>`** | مؤشّر خام بلا عمر؛ قراءة عبر إغلاق HRTB (`unsafe fn with_ref` يقبل `for<'a> FnOnce(&'a T) -> R` لمنع تهريب `&'a T`) | **`!Send`** | **`!Sync`** | لا يضمن عمر الكائن أو غياب الترادف الكتابي |
| **`TaggedRef<'a, T>`** | مقيّد بـ `'a` مع قراءة آمنة (`Deref`) | **`T: Sync`** | **`T: Sync`** | يطابق `&'a T`: نقله أو مشاركته يمنح قراءة مشتركة لـ `T` عبر الخيوط |
| **`&'a T`** (المرجع القياسي) | مقيّد بـ `'a` مع قراءة آمنة | **`T: Sync`** | **`T: Sync`** | المعيار المرجعي الذي تحاكيه واجهة `TaggedRef<'a, T>` |

بهذا القيد الصارم يمكنك تمرير `TaggedRef<'a, T>` عبر **`std::thread::scope`** لقراءة الوسم والقيمة من عدة خيوط بأمان، بينما يرفض المترجم تلقائيًا أي محاولة لنقل أو مشاركة `TaggedRef<'_, Cell<u64>>`:

```rust
use std::{marker::PhantomData, ptr::NonNull, thread};

#[derive(Clone, Copy)]
struct TaggedPtr<T>(NonNull<T>); // يظل !Send و !Sync تلقائيًا (يغلّف NonNull<T>)

#[derive(Clone, Copy)]
struct TaggedRef<'a, T> { inner: TaggedPtr<T>, _marker: PhantomData<&'a T> }

impl<'a, T> TaggedRef<'a, T> {
    fn from_ref(target: &'a T, tag: usize) -> Self {
        let mask = align_of::<T>() - 1;
        assert!(tag <= mask);
        let tagged = (target as *const T).map_addr(|addr| addr | tag).cast_mut();
        // SAFETY: `target` مرجع حيّ غير صفري ومحاذٍ، لذا `addr | tag` غير صفري.
        let ptr = unsafe { NonNull::new_unchecked(tagged) };
        Self { inner: TaggedPtr(ptr), _marker: PhantomData }
    }
    fn tag(self) -> usize { self.inner.0.as_ptr().addr() & (align_of::<T>() - 1) }
    fn get(self) -> &'a T {
        let mask = align_of::<T>() - 1;
        let clean = self.inner.0.as_ptr().map_addr(|addr| addr & !mask);
        // SAFETY: بُني من `&'a T` حيّ وخالٍ من الترادف الكتابي واستُعيد العنوان المحاذى مع Provenance.
        unsafe { &*clean }
    }
}

// SAFETY: يطابق `&'a T` (قراءة مشتركة فقط ومقيّدة بـ `'a`)؛ لذا نقله أو مشاركته آمن متى كان `T: Sync`.
unsafe impl<T: Sync> Send for TaggedRef<'_, T> {}
// SAFETY: مشاركة `&TaggedRef<'a, T>` لا تمنح إلا `&T` وقراءة وسم ثابت دون تعديل داخلي.
unsafe impl<T: Sync> Sync for TaggedRef<'_, T> {}

let value: u64 = 42;
let tagged = TaggedRef::from_ref(&value, 0b101);
let (t1, t2) = thread::scope(|s| {
    let a = s.spawn(move || (tagged.tag(), *tagged.get()));
    let b = s.spawn(|| (tagged.tag(), *tagged.get()));
    (a.join().unwrap(), b.join().unwrap())
});
println!("send={t1:?}, sync={t2:?}");
// send=(5, 42), sync=(5, 42)
```

لاحظ أن التوقيعين `unsafe impl<T: Sync> Send` و `unsafe impl<T: Sync> Sync` يمنحان الخيوط قراءة متزامنة بلا تكلفة إضافية مع إغلاق باب سباق البيانات في وقت الترجمة لأي نوع `!Sync` مثل `Cell<u64>`.

## تتبّع مكدّس الاستعارة خطوة بخطوة (`Borrow Stack Trace`) ومخرج **Miri** الفعلي

في نموذج **Stacked Borrows** يحتفظ المحرّك لكل بايت في الذاكرة بـ **مكدّس صلاحيات (`Borrow Stack`)** مرتّب من القاع (الأصل) إلى القمة (أحدث اشتقاق). يحمل كل مؤشّر أو مرجع **وسمًا فريدًا (`Tag`)** وإحدى أربع حالات صلاحية:

| الحالة (`Permission`) | من يحصل عليها؟ | القراءة (`Read`) | الكتابة (`Write`) | متى تُزال (`Pop`) أو تُعطَّل؟ |
| --- | --- | --- | --- | --- |
| **`Unique`** | `&mut T` (أو المالك الأصلي `x`) | مسموحة | مسموحة | أي وصول عبر وسم أسفل منها يطردها (`Pop`) فورًا |
| **`SharedReadWrite`** | `*mut T` المشتق من `&mut T` أو `&UnsafeCell<T>` | مسموحة | مسموحة | وصول عبر `Unique` أسفل منها يطردها؛ قراءة عبر `SharedReadOnly` أسفل منها تمنع الكتابة عبرها |
| **`SharedReadOnly`** | `&T` (خارج `UnsafeCell`) | مسموحة | **ممنوعة (UB)** | أي كتابة عبر وسم أسفل منها تطردها فورًا |
| **`Disabled`** | صلاحية أُبطلت أو مُنع استخدامها للوصول | **ممنوعة (UB)** | **ممنوعة (UB)** | تبقى كحاجز/أثر إبطال في تتبّع الصلاحيات ولا تعود صالحة أبدًا |

### مثال التتبّع خطوة بخطوة (إبطال مؤشّر خام بلمس المالك الأصلي)

يوضّح التسلسل التالي كيف يُسقط لمس المتغير الأصلي `x` وسم المؤشر الخام المشتق منه في مكدس الاستعارات، فيكشفه `Miri` فور إعادة القراءة عبر ذلك المؤشر:

```rust
// [أداة: مثال UB تعليمي للتحقق بـ `cargo +nightly miri run` — لا يصحّ تشغيله ككود سليم]
let mut x: i32 = 10;          // (1) تخصيص x بوسم <2840>
let r1: &mut i32 = &mut x;    // (2) إعادة وسم (Retag) -> <2841>
let p: *mut i32 = r1;         // (3) اشتقاق مؤشّر خام -> <2842>
let _v = x;                   // (4) قراءة مباشرة عبر المالك <2840> -> طرد (Pop) كل ما فوقه!
unsafe {
    *p = 20;                  // (5) ❌ UB فوري: الوسم <2842> لم يعد في المكدّس!
}
```

| الخطوة | العملية في Rust | حالة مكدّس الاستعارة للبايتات `x` (من القاع إلى القمة) | الحدث الدقيق في Stacked Borrows |
| --- | --- | --- | --- |
| **1** | `let mut x = 10;` | `[ <2840>: Unique ]` | إنشاء التخصيص بوسم المالك الأصلي `<2840>` |
| **2** | `let r1 = &mut x;` | `[ <2840>: Unique, <2841>: Unique ]` | **Retag**: دفع `Unique` جديد لـ `r1` فوق `<2840>` |
| **3** | `let p: *mut i32 = r1;` | `[ <2840>: Unique, <2841>: Unique, <2842>: SharedReadWrite ]` | اشتقاق مؤشّر خام `*mut` يأخذ صلاحية `SharedReadWrite` |
| **4** | `let _v = x;` | `[ <2840>: Unique ]`\* | قراءة عبر `<2840>`: يُبطَل كل ما فوقه (`<2842>` و `<2841>`)؛ وفي Tree Borrows ينتقل `<2841>`/`<2842>` إلى **`Disabled`** عند تضارب الكتابة |
| **5** | `unsafe { *p = 20; }` | `[ <2840>: Unique ]` (`<2842>` غير صالح للكتابة!) | **Undefined Behavior فوري** — محاولة كتابة بوسم أُبطِل من المكدّس |

> **\*ملاحظة دقة لنموذج `Stacked Borrows 2.1` (الخطوة 4):** عند **الكتابة** عبر وسم مانح يُطرد (**`Pop`**) كل ما يعلوه من المكدّس؛ أمّا عند **القراءة** (`let _v = x;`) في النموذج الرسمي لـ **`Stacked Borrows 2.1`** فتُحوَّل عناصر **`Unique`** التي تعلو الوسم المانح إلى **`Disabled`** بدل طردها (حتى لا تندمج كتلتا `SharedReadWrite` منفصلتان)، بينما يبقى `<2842>` غير صالح للكتابة ويُطلق خطأ Miri (`attempting a write access`).

**مخرج Miri الفعلي المطابق لهذا الانتهاك (`cargo +nightly miri run`):**

```text
error: Undefined Behavior: attempting a write access using <2842> at alloc1205[0x0], but that tag does not exist in the borrow stack for this location
 --> src/main.rs:7:9
  |
7 |         *p = 20;
  |         ^^^^^^^ this error occurs as part of an access at alloc1205[0x0..0x4]
  |
help: <2842> was created by a SharedReadWrite retag at offsets [0x0..0x4]
 --> src/main.rs:4:23
  |
4 |     let p: *mut i32 = r1;
  |                       ^^
help: <2842> was later invalidated at offsets [0x0..0x4] by a Unique read access
 --> src/main.rs:5:14
  |
5 |     let _v = x;
  |              ^
```

> **القاعدة العملية:** إذا اشتققتَ مؤشّرًا خامًا `p` من `r1`، فأنجز **جميع** عملياتك عبر `p` (أو عبر مؤشّرات مشتقّة من `p`) قبل لمس `x` أو `r1` مجددًا — وإلا أطاح الوصول الأبوي بوسم `p` من المكدّس فورًا.

يوضّح المخطط التالي الفارق البنيوي بين الإبطال الفوري في **Stacked Borrows** والتفعيل الكسول في **Tree Borrows**:

```text
Stacked Borrows (مكدّس خطّي — إبطال فوري):
  [ <owner>: Unique ] -> push &mut -> [ Unique, <r1>: Unique ] -> push *mut
  -> [ Unique, Unique, <p>: SharedReadWrite ]
  -- قراءة عبر <owner> --> إبطال <r1> و <p> فورًا  ==>  *p = 20 (❌ UB)

Tree Borrows (شجرة صلاحيات — تفعيل كسول لـ &mut):
  Reserved ──(أول كتابة محلية)──> Active ──(كتابة أجنبية)──> Disabled (❌ UB)
     │                               │
     └─(قراءة أجنبية قبل الكتابة)────┴─(قراءة أجنبية بعد Active)─> Frozen (قراءة فقط)
```

بناءً على هذا التمييز، يضمن تجنّب تداخل `&mut` والالتزام باشتقاق مؤشّرات خام غير متقاطعة اجتياز الكود تحت النموذجين معًا.

---

## الغوص في سمات LLVM IR: كيف يُترجم Rust المراجع، وكيف يُفسد المحسّن كود الـ UB؟

عندما يولّد `rustc` تمثيل **LLVM IR** (مثلًا عبر `rustc --emit=llvm-ir -O`)، يترجم مراجع Rust إلى معاملات مؤشّرات مرفقة بسمات عقدية صارمة. انظر إلى هذه الدالة البسيطة:

```rust
pub fn update_and_read(a: &mut u64, b: &u64) -> u64 {
    *a = 42;
    *b
}

let mut x = 1;
let y = 2;
assert_eq!(update_and_read(&mut x, &y), 2);
assert_eq!(x, 42);
```

يولّد لها `rustc -O` تمثيل LLVM IR التالي حرفيًا:

```llvm
define noundef i64 @update_and_read(
    ptr noalias nofree noundef writeonly align 8 dereferenceable(8) %a,
    ptr noalias nofree noundef readonly  align 8 dereferenceable(8) %b
) {
  store i64 42, ptr %a, align 8
  %_0 = load i64, ptr %b, align 8, !noundef !5
  ret i64 %_0
}
```

| سمة LLVM IR | أصلها في نظام أنواع Rust | ماذا تفترض تمريرات التحسين (LLVM Passes)؟ |
| --- | --- | --- |
| **`noalias`** | `&mut T` متى كان **`T: Unpin`** (ويُعطَّل لـ `!Unpin`)، و `&T` فقط عندما يكون **`T: Freeze`** (خارج `UnsafeCell`) | كتابة `*a = 42` **يستحيل** أن تغيّر القيمة التي يشير إليها `%b`؛ يجوز إعادة ترتيب القراءات والكتابات بحرّية |
| **`dereferenceable(N)`** | المرجع يشير دائمًا لتخصيص حيّ بحجم لا يقل عن `size_of::<T>()` بايت (`N = 8` لـ `u64`) | يجوز للمحسّن تنفيذ **تحميل تخميني (`Speculative Load`)** قبل `if` دون خوف من `SIGSEGV` |
| **`align N`** | المرجع محاذٍ دائمًا لـ `align_of::<T>()` (`8` لـ `u64`) | توليد تعليمات SIMD/تحميل محاذية صارمة؛ خرقها بمرجع غير محاذٍ في `#[repr(packed)]` يسبّب UB/عطلًا فوريًا |
| **`noundef`** | المراجع و`u64`/`bool` ليست `undef`/`poison` أبدًا | يفترض المحسّن أن القيمة مهيّأة وصالحة دائمًا (تمرير بايت غير مهيّأ أو `bool` قيمته `2` = UB فوري) |

### كيف تُفسد تمريرات LLVM كودًا يخرق `noalias` بصمت؟

لو أجبرتَ `a` و `b` (عبر `unsafe`) على الإشارة إلى نفس العنوان `x = 10` ثم استدعيت `update_and_read(a, b)`:
1. **رفع التحميل (`Load Hoisting`):** لأن `%a` و `%b` يحملان `noalias`، يجوز لـ LLVM رفع `load %b` **قبل** `store 42, %a`؛ فتُعيد الدالة **`10`** بدل **`42`** في `--release` بينما تعيد `42` في `debug`!
2. **حذف المخزن الميت (`Dead-Store Elimination — DSE`):** إذا كتبتَ `*a = 1; *b_alias_via_raw = 2; *a = 3;` ولم يرَ LLVM علاقة بين المؤشّرين بسبب `noalias`، فقد يحذف الكتابة الأولى أو يعيد ترتيب الكتابات فتضيع التحديثات.
3. **رفع الثوابت خارج الحلقة (`LICM — Loop-Invariant Code Motion`):** إذا قرأتَ `*b` داخل حلقة بينما تكتب عبر مؤشّر مترادف يخرق `noalias`، يرفع LLVM قراءة `*b` **مرة واحدة قبل الحلقة** في سجل المعالج ولا يرى التغييرات داخل الحلقة أبدًا (قد ينتج حلقة لا نهائية!).

---

## `PhantomPinned` و `UnsafePinned`: لماذا يربط `rustc` تعطيل `noalias` بـ `!Unpin`، وكيف يفصلهما `UnsafePinned<T>`؟

### 1. كيف يمنع `PhantomPinned` (`!Unpin`) نقل الأنواع ذاتية الإشارة (`Self-Referential Types`)؟

النوع ذو الإشارة الذاتية يحتوي حقلًا يشير إلى عنوان حقل آخر داخل **نفس الهيكل** (كما يحدث في آلات حالة `async fn` المولّدة). لو نُقِل الهيكل في الذاكرة (`mem::swap` أو `mem::replace`) لتغيّر عنوان الحقل الداخلي وبقي المؤشّر الذاتي يشير إلى العنوان القديم (**Dangling Pointer / UAF**!).

- جميع الأنواع في Rust تطبّق السمة التلقائية `Unpin` افتراضيًا (مما يسمح بالحصول على `&mut T` من `Pin<&mut T>` عبر `Pin::get_mut` ثم نقل القيمة بـ `mem::swap`).
- إضافة الحقل صفري الحجم **`PhantomPinned`** (`std::marker::PhantomPinned`) تُسقط سمة `Unpin` (`!Unpin`)، فيمنع المترجم استدعاء `Pin::get_mut` أو `mem::swap` على `Pin<&mut Self>` وقت الترجمة!

```rust
use std::{cell::{Cell, UnsafeCell}, marker::PhantomPinned, pin::Pin, ptr::NonNull, rc::Rc};

// هيكل قياسات ذاتي الإشارة: `peak_ptr` يشير مباشرةً إلى العنصر الأعلى داخل `samples` في التخصيص نفسه
struct PinnedSensorFrame {
    samples: UnsafeCell<[i32; 4]>,
    peak_ptr: Cell<Option<NonNull<i32>>>,
    _pin: PhantomPinned,
}

impl PinnedSensorFrame {
    fn new(samples: [i32; 4]) -> Pin<Rc<Self>> {
        let peak_idx = samples.iter().enumerate().max_by_key(|&(_, v)| v).map_or(0, |(i, _)| i);
        let pinned = Rc::pin(Self {
            samples: UnsafeCell::new(samples),
            peak_ptr: Cell::new(None),
            _pin: PhantomPinned,
        });
        // تهيئة المؤشّر الذاتي عبر مرجع مشترك `Pin<&Self>` و `Cell::set` بصفر كتل `unsafe` ودون `&mut Self`.
        let shared: Pin<&Self> = pinned.as_ref();
        let peak_raw = shared.samples.get().cast::<i32>().wrapping_add(peak_idx);
        shared.peak_ptr.set(NonNull::new(peak_raw));
        pinned
    }

    fn peak(self: Pin<&Self>) -> i32 {
        let p = self.peak_ptr.get().expect("PinnedSensorFrame::new always initializes peak_ptr");
        // SAFETY: `self` مثبّت داخل `Pin<Rc<Self>>` ولم يُنقل منذ `new()`، ولا يمكن في Rust الآمن
        // إنشاء `&mut Self` أو `Pin<&mut Self>`، و `peak_ptr` يشير إلى عنصر صالح داخل `samples`.
        unsafe { *p.as_ptr() }
    }
}

let frame = PinnedSensorFrame::new([12, 47, 31, 19]);
let cloned = frame.clone();
assert_eq!(cloned.as_ref().peak(), 47);
println!("peak_sample={}", cloned.as_ref().peak());
// peak_sample=47
```

**لماذا نُعيد `Pin<Rc<Self>>` مباشرةً من `new` بدلًا من `Self` أو `Pin<Box<Self>>`؟** لأن `Pin<Rc<Self>>` يمنع الوصول الحصري القابل للتعديل (`&mut Self` / `Box<Self>`) على مستوى نظام الأنواع نفسه، فيُبقي المؤشّر الذاتي آمنًا تحت **Stacked Borrows** دون الاعتماد على استثناءات `!Unpin` أو انتظار استقرار **`UnsafePinned<T>`** (RFC 3467):

- **منع `DerefMut` وقت الترجمة:** لا يطبّق `Rc<T>` السمة `DerefMut`، ومع `PhantomPinned` (`!Unpin`) يرفض المترجم كلًّا من `as_mut()` و `Pin::into_inner()`، فلا يستطيع أي مستدعٍ آمن انتزاع القيمة لنقلها أو الحصول على وصول حصري قابل للتعديل بعد تهيئة `peak_ptr`.
- **تجنّب إعادة وسم `Box` بـ `Unique` عند النقل:** على عكس `Rc<T>`، يطبّق `Box<T>` السمة `DerefMut` (فيسمح بـ `p.as_mut()` الآمن) ويحمل دلالة ملكية حصرية **`Unique`**؛ لذا فإن مجرد نقل `Pin<Box<Self>>` في **Stacked Borrows** يعيد وسم التخصيص بـ `Unique` ويُبطِل المؤشّر الذاتي الداخلي، بينما نقل أو تبديل أو استنساخ `Pin<Rc<Self>>` ينقل مقبضًا مشتركًا غير موسوم بـ `Unique`.
- **تهيئة ذرّية بلا حالة غير مهيّأة ولا `unsafe` في `new`:** إزالة دالة `init` العامة وتهيئة `peak_ptr` داخل `new` عبر `Pin<&Self>` و `Cell::set` يضمنان عدم وجود كائن غير مهيّأ أبدًا — وهو المبدأ نفسه الذي ستطبّقه على مجال مختلف في مختبر [`ex-07-unsafe-ffi`](../exercises/ex-07-unsafe-ffi/src/pointers.rs).

يبين المخطط الذاكري التالي سبب ثبات العنوان الداخلي عند نقل أو تبديل `Pin<Rc<PinnedSensorFrame>>` دون إبطال المؤشّر الذاتي:

```text
Stack (المكدّس — يتحرّك بأمان)           Heap (الكومة — ثابت العنوان، !Unpin)
┌──────────────────────────────┐        ┌────────────────────────────────────────────┐
│ frame:  Pin<Rc<SensorFrame>> │───────>│ RcBox { strong: 2, weak: 1 }               │
│ cloned: Pin<Rc<SensorFrame>> │───────>│ ┌────────────────────────────────────────┐ │
└──────────────────────────────┘        │ │ samples: UnsafeCell<[i32; 4]> @ 0x..10 │ │
  mem::swap(&mut a, &mut b)             │ │ peak_ptr: Cell(Some(0x..14)) ────┐     │ │
  ينقل المقبض فقط بلا Unique retag       │ │ _pin: PhantomPinned (!Unpin)     │     │ │
                                        │ └──────────────────────────────────┼─────┘ │
                                        │       └──── يشير إلى samples[1] ───┘       │
                                        └────────────────────────────────────────────┘
```

بفضل عدم تطبيق `Rc<T>` لسمة `DerefMut` مع إسقاط `Unpin` عبر `PhantomPinned`، لا يظهر أي `&mut Self` بعد التخصيص ولا تنكسر صلاحيات `peak_ptr` تحت Miri.

### خطأ قريب إضافي: محاولة استدعاء `as_mut()` على `Pin<Rc<SensorFrame>>` (`E0599`)

عند محاولة الحصول على مرجع قابل للتعديل `Pin<&mut SensorFrame>` من غلاف مشترك `Pin<Rc<SensorFrame>>`، يصدّك المترجم بخطأ `E0599` لأن `Rc<T>` لا يطبّق `DerefMut`:

```rust
// ❌ Rc<T> لا يطبّق DerefMut، فيرفض المترجم Pin<Rc<SensorFrame>>::as_mut() لمنع أي &mut Self مبطل للمؤشّر الذاتي
use std::cell::{Cell, UnsafeCell};
use std::marker::PhantomPinned;
use std::pin::Pin;
use std::rc::Rc;

struct SensorFrame {
    _samples: UnsafeCell<[i32; 4]>,
    _peak: Cell<Option<*const i32>>,
    _pin: PhantomPinned,
}

let mut frame: Pin<Rc<SensorFrame>> = Rc::pin(SensorFrame {
    _samples: UnsafeCell::new([1, 2, 3, 4]),
    _peak: Cell::new(None),
    _pin: PhantomPinned,
});
let _mut_pin = frame.as_mut(); // خطأ ترجمة E0599: `Rc<SensorFrame>: DerefMut` is not satisfied
```

**لماذا يفشل؟** الدالة `Pin::as_mut(&mut self)` مشروطة بقيد `P: DerefMut`، و`Rc<T>` لا يطبّق `DerefMut` عمدًا لأنه مؤشّر مشاركة؛ لذلك يرفض المترجم الاستدعاء بخطأ `E0599` ويحفظ `SensorFrame` من أي مرجع حصري `&mut Self` قد يعيد وسم الذاكرة ويُبطِل `peak_ptr` تحت **Stacked Borrows**.

### 2. الحلّ المؤقت عبر `!Unpin` مقابل الفصل النظيف في **`UnsafePinned<T>`** (RFC 3467)

لأن `Pin<&mut T>` هو غلاف `#[repr(transparent)]` حول **`&mut T`**، احتاج `rustc` إلى منع إبطال المؤشّرات الذاتية أو المترادفة عند استدعاء دوال مثل `Future::poll(self: Pin<&mut Self>)`:
- **قاعدة `rustc` الحالية (حلّ سلامة مؤقت):** يُصدر المترجم سمة **`noalias`** لـ `&mut T` فقط عندما يكون **`T: Unpin`**، ويُعطّلها تلقائيًا لكل نوع **`!Unpin`** (مثل الأنواع التي تحوي `PhantomPinned`) حتى لا يُفسد المحسّن الأنواع ذاتية الإشارة والمستقبلات (`Future`).
- **محدودية هذا الربط:** ربط تعطيل `noalias` بـ `!Unpin` يخلط بين مفهومين مختلفين — منع النقل (`Pin`) مقابل السماح بالترادف عبر `&mut T`؛ فهو يحرم أنواع `!Unpin` غير المترادفة من تحسين `noalias`، ويضطرّ أنواعًا تحتاج فقط إلى تعطيل `noalias` للتنكّر كـ `!Unpin`.
- **الحلّ الهندسي القياسي (`UnsafePinned<T>` — RFC 3467، متاح على `nightly` فقط ولم يستقر بعد في Rust المستقر):** كما أن **`UnsafeCell<T>`** هو البوابة الوحيدة لإلغاء `noalias`/`readonly` عن **`&T`** (إسقاط `Freeze`)، يفصل **`UnsafePinned<T>`** تعطيل `noalias` عن **`&mut T`** و **`Pin<&mut T>`** بشكل صريح ونظيف عن مجرد كون النوع `!Unpin`.

| الغلاف (`Lang Item`) | المرجع الذي يُعدّل دلالاته | أثره الفعلي في `rustc` / LLVM | الاستخدام المعماري |
| --- | --- | --- | --- |
| **`UnsafeCell<T>`** | `&T` (المرجع المشترك) | يُسقط `Freeze` ويُلغي `readonly` و `noalias` عن `&UnsafeCell<T>` | التعديل الداخلي (`Cell`, `RefCell`, `Mutex`, `Atomic*`) |
| **`PhantomPinned`** | `Pin<P>` (و `&mut T` كحلّ مؤقت) | يُسقط `Unpin` لمنع النقل الآمن؛ ويُعطّل `rustc` معه `noalias` على `&mut T` **كحلّ سلامة مؤقت** | منع النقل الآمن عبر `Pin::get_mut` / `mem::swap` على Rust المستقر |
| **`UnsafePinned<T>`** *(nightly فقط — غير مستقر)* | `&mut T` و `Pin<&mut T>` | يفصل تعطيل `noalias` على `&mut T` بشكل صريح عن مجرد `!Unpin` (مع إسقاط `Unpin` افتراضيًا) | الأنواع ذاتية الإشارة الحقيقية، القوائم المتداخلة (`Intrusive Lists`)، ومستقبلات `async` |

```rust
// [ليلي: يتطلب #![feature(unsafe_pinned)] على Rust nightly — RFC 3467]
#![feature(unsafe_pinned)]
use std::pin::{Pin, UnsafePinned};

struct IntrusiveNode {
    // UnsafePinned<T> يُلغي noalias عن `&mut` و `Pin<&mut Self>` ويُسقط Unpin تلقائيًا،
    // فيسمح بوجود مؤشّرات مترادفة (مثل عقد جارة في قائمة متداخلة) دون إبطالها عند Retag.
    value: UnsafePinned<u64>,
}

impl IntrusiveNode {
    fn get_mut_raw(self: Pin<&mut Self>) -> *mut u64 {
        // SAFETY: لا ننقل `Self`؛ و `UnsafePinned::get_mut_unchecked` يعيد `*mut u64` دون فرض `noalias`.
        let this = unsafe { self.get_unchecked_mut() };
        this.value.get_mut_unchecked()
    }
}
```

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يهتم LLVM بـ `noalias`؟** لأنه يتيح للمترجم إبقاء قيم `&T` في سجلات المعالج (Registers) وإعادة ترتيب القراءات دون إعادة قراءة الذاكرة بعد كل استدعاء دالة؛ لو كتبتَ سرًا عبر `&T` بدون `UnsafeCell` فسينتج الكود المحسّن نتائج خاطئة بصمت!
- **التوفيق بين القاعدة 2 والفرق السلوكي بين Stacked Borrows و Tree Borrows:**
  - **Stacked Borrows (المكدّس الخطّي — الافتراضي في Miri):** يفرض إبطالًا فوريًا؛ بمجرد إنشاء `&mut` متداخل أو إعادة وسمه تُزال (Pop) صلاحيات المراجع والمؤشرات الخام المتداخلة من المكدّس، فيقع **UB فورًا حتى لو لم تكتب شيئًا**، مما قد يرفض أحيانًا أنماطًا كـ Two-Phase Borrows.
  - **Tree Borrows (شجرة الصلاحيات بالتفعيل الكسول — تجريبي اختياري):** يبدأ `&mut` الجديد بحالة **`Reserved`** (مسموح بالقراءة الخارجية حتى أول كتابة فعلية)، ولا ينتقل إلى **`Active`** إلا عند أول كتابة — وعندها يُبطِل أي مرجع أو مؤشر متداخل (ويصبح أي ترادف كتابي أو وجود `&mut` متداخلين نشطين **UB**).
  - **القاعدة الهندسية الآمنة:** لأن Tree Borrows ما يزال تجريبيًا وStacked Borrows يرفض التداخل فورًا، **لا تعتمد أبدًا على وجود مرجعين `&mut` متداخلين** حتى بدون كتابة؛ استخدم مؤشرات خام `*mut T` عند الحاجة للتداخل واختبر تحت النموذجين (مثلًا عبر `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance"`).

## خطأ شائع

> **الخطأ:** كتابة `let p = &mut x as *mut i32;` ثم استخدام `x` مباشرةً ثم الكتابة عبر `*p = 5;`.
> **التصحيح:** استخدام `x` مباشرةً يُبطِل المؤشر الخام `p` في مكدّس الاستعارة (Pop from borrow stack)، فتصبح الكتابة اللاحقة عبر `*p` سلوكًا غير معرّف يكتشفه Miri فورًا! أنشئ `*mut` واستخدمه أولًا قبل لمس `x` مجددًا.

## توقّع النتيجة

لماذا يجب استخدام `&raw mut` / `&raw const` مع `write_unaligned` و`std::ptr::read_unaligned` بدل `&mut` / `&` عند الوصول إلى حقل داخل هيكل موسوم بـ **`#[repr(C, packed)]`** (تخطيط بترتيب C يُزيل حشو المحاذاة بين الحقول، كما سنفصّل في [7.3](03-c-ffi-and-abi.md))؟

```rust
use std::ptr;

#[repr(C, packed)]
struct Header { tag: u8, len: u32 }

let mut h = Header { tag: 1, len: 100 };

// اشتقاق *mut u32 مباشرة دون إنشاء مرجع وسيط `&mut u32` غير محاذى
let p_mut: *mut u32 = &raw mut h.len;
// SAFETY: `p_mut` يشير إلى حقل `h.len` الحيّ؛ و`write_unaligned` لا يشترط محاذاة 4 بايت.
unsafe { p_mut.write_unaligned(200); }

// اشتقاق *const u32 مباشرة دون إنشاء مرجع وسيط `&u32` غير محاذى
let p_const: *const u32 = &raw const h.len;
// SAFETY: `p_const` يشير إلى `h.len` المهيّأ؛ و`read_unaligned` يقرأ بأمان دون شرط محاذاة.
let val = unsafe { ptr::read_unaligned(p_const) };

let tag = h.tag;
println!("tag={tag}, len={val}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`tag=1, len=200`** بأمان تام وتحت Miri!
لأن `&raw mut h.len` و `&raw const h.len` يُنشئان مؤشرين خام `*mut u32` و `*const u32` **مباشرةً دون إنشاء مرجع وسيط `&mut u32` أو `&u32`** (الذي كان سيُحدث UB فورًا بسبب خرق محاذاة `u32` داخل `#[repr(packed)]`)، ثم تؤدي `write_unaligned` و `std::ptr::read_unaligned` الكتابة والقراءة بأمان دون افتراض محاذاة، كما أن نسخ `h.tag` يتفادى استعارة الحقل المضغوط.

</details>

## تحدي

اكتب هيكلًا `RawPair { a: i32, b: i32 }` ودالة آمنة `swap_fields(&mut self)` تستخدم `&raw mut` ومؤشرات خام مع `std::ptr::swap` لتبديل `a` و `b` دون إنشاء مرجعين `&mut` متداخلين، واختبرها بـ `assert_eq!`.

<details>
<summary>الحل المقترح</summary>

```rust
struct RawPair { a: i32, b: i32 }

impl RawPair {
    fn swap_fields(&mut self) {
        let base: *mut Self = self;
        // SAFETY: `a` و `b` حقلان متباعدان داخل نفس الكائن الصالح والمحاذى `self`.
        unsafe {
            let pa = &raw mut (*base).a;
            let pb = &raw mut (*base).b;
            std::ptr::swap(pa, pb);
        }
    }
}

let mut p = RawPair { a: 1, b: 9 };
p.swap_fields();
assert_eq!((p.a, p.b), (9, 1));
println!("a={}, b={}", p.a, p.b);
// a=9, b=1
```

</details>

> **مختبر بداية عملي (`Starter Lab`) في [`ex-07-unsafe-ffi/src/pointers.rs`](../exercises/ex-07-unsafe-ffi/src/pointers.rs):**

- **التمارين (بصفر تبعيات):** طبّق `SharedCounter` (`UnsafeCell<u64>`)، و`write_packed_len`/`read_packed_len` (`#[repr(packed)]` مع `&raw mut`/`&raw const` و`write_unaligned`/`read_unaligned`)، و`TaggedPtr` (**Strict Provenance**: `addr`/`with_addr`/`map_addr`)، و`PinnedSelfRef` (`PhantomPinned`/`Pin`/`UnsafeCell`).
- **أوامر التحقق:** `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` ثم `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

- يصدر `rustc` ضمان **`noalias`** لـ `&mut T` متى كان **`T: Unpin`** (ويُعطّله لـ `!Unpin` كحلّ مؤقت ريثما يفصل **`UnsafePinned<T>`** بينهما)، ولـ `&T` فقط عندما يكون **`T: Freeze`** (خارج `UnsafeCell`)؛ وتجنّب إنشاء `&mut` متداخلين أبدًا (فهو UB فوري تحت Stacked Borrows حتى بدون كتابة، وينقلب إلى UB تحت Tree Borrows فور أول كتابة تنقل المرجع من `Reserved` إلى `Active`).
- **`UnsafeCell<T>`** هو البوابة الوحيدة السليمة لإسقاط `Freeze` والتعديل عبر `&T`، ويسلب `Sync` تلقائيًا لحمايتك.
- حافظ على Provenance باستخدام واجهات **Strict Provenance** (`addr`/`with_addr`/`map_addr`/`without_provenance`) وتجنّب `as usize as *const T`، واستخدم عاملي `&raw const`/`&raw mut` ([7.6](06-rust-2024-edition-features.md)) لتجنب إنشاء مراجع وسيطة غير صالحة.

**المصادر:** [The Rustonomicon (Aliasing)](https://doc.rust-lang.org/nomicon/)، [`std::ptr` Strict Provenance Docs](https://doc.rust-lang.org/std/ptr/index.html#strict-provenance)، [Rust for Rustaceans (Ch. 9)](https://rust-for-rustaceans.com/)، [Stacked Borrows](https://plv.mpi-sws.org/rustbelt/stacked-borrows/) / [Tree Borrows](https://perso.crans.org/vanille/treebor/) | **السابق:** [7.1 المؤشرات الخام وثوابت السلامة](01-raw-pointers-and-soundness.md) | **التالي:** [7.3 التكامل مع C و ABI](03-c-ffi-and-abi.md) | **الدليل:** [دليل المستوى](./README.md)
