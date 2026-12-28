# 7.4 المخصصات المخصصة (`GlobalAlloc`, `MaybeUninit`) والتحقق بـ Miri

تتيح Rust تهيئة الذاكرة غير المهيّأة بأمان عبر **`MaybeUninit<T>`**، والتخصيص اليدوي الدقيق عبر **`Layout`** و **`GlobalAlloc`**، والتحقق الآلي من السلوك غير المعرّف (**UB**) وتسريب الذاكرة عبر مفسّر **Miri**.

**خريطة الدرس:** برنامج عملي قصير يهيّئ `MaybeUninit<T>` ويخصّص ذاكرة بـ `Layout` ← الفرق بين `ptr.write` و`*ptr = val` ← تهيئة المصفوفات والتفكيك الآمن ضد الذعر (`StageGuard`) ← سلامة التحرير عند الانهيار (`DeallocGuard`) ← ملحق التحصين (`MIRIFLAGS` و`dropck`/`PhantomData<T>` و`Send`/`Sync` وعقد `GlobalAlloc`).

## برنامجك الأول: تهيئة `MaybeUninit<T>` والتخصيص اليدوي بـ `Layout`

**المشكلة:** قراءة ذاكرة غير مهيّأة أو تحرير كتلة كومة بمقاس مختلف عن مقاس تخصيصها يولّد سلوكًا غير معرّف (`UB`) فوريًا.

**التشبيه:** فكّر في `MaybeUninit<T>` و`Layout` كـ **صندوق شحن فارغ مرفق ببطاقة أبعاد دقيقة**: لا تفتح الصندوق لقراءته قبل وضع البضاعة فيه (`write`)، وعند إعادته للمستودع (`dealloc`) تسلّم البطاقة نفسها تمامًا، ويتوقف التشبيه هنا لأن خطأ الأبعاد لا يرفضه المترجم بل يفسد الكومة بصمت.

```rust
use std::{alloc::{Layout, alloc, dealloc, handle_alloc_error}, mem::MaybeUninit, ptr::NonNull};
fn main() {
    let mut slot = MaybeUninit::<u32>::uninit();
    let layout = Layout::new::<u64>();
    let stack_val = *slot.write(42);
    // SAFETY: `layout` بحجم 8 بايت > 0.
    let raw = unsafe { alloc(layout).cast::<u64>() };
    let ptr = NonNull::new(raw).unwrap_or_else(|| handle_alloc_error(layout));
    // SAFETY: `ptr` غير صفري ومحاذٍ وصالح للكتابة والقراءة ثم التحرير بنفس `layout`.
    unsafe {
        ptr.write(0x1337);
        println!("stack={stack_val}, heap={:#X}", ptr.read());
        // stack=42, heap=0x1337
        dealloc(ptr.as_ptr().cast(), layout);
    }
}
```

**شرح خطوةً بخطوة:**
1. يهيّئ `slot.write(42)` خانة المكدّس ويعيد مرجعًا آمنًا للقيمة المهيّأة، بينما يصف `Layout::new::<u64>()` الحجم والمحاذاة المطلوبين على الكومة.
2. يفحص `NonNull::new(raw)` فشل التخصيص ويستدعي `handle_alloc_error` عند الصفرية بدل التفكيك الأعمى، ثم تكتب `ptr.write(0x1337)` القيمة دون استدعاء `Drop` على ذاكرة عشوائية.
3. نقرأ القيمة ثم نحرّر الكتلة بالـ `layout` نفسه عبر `dealloc` فتُطبع النتيجة `stack=42, heap=0x1337`؛ والآن نبني كل قاعدة بتدرّج.

---

## 1. لماذا `ptr.write(val)` إلزامي بدل `*ptr = val` على ذاكرة جديدة؟

عندما تكتب **`*ptr = val`** في Rust، يُشغّل المترجم دالة **`Drop::drop`** على القيمة القديمة الموجودة في `*ptr` قبل استبدالها. إذا كانت الذاكرة جديدة وغير مهيّأة (قادمة من `alloc` أو `MaybeUninit`)، فستحاول Rust إسقاط بايتات غير مهيّأة — وهو **UB فوري**!

| العملية | السلوك الفعلي | متى تختارها؟ |
| --- | --- | --- |
| **`*ptr = val`** | يُشغّل `drop()` على القديم ثم يكتب `val` | فقط عندما يكون `*ptr` مهيّأً مسبقًا |
| **`ptr.write(val)`** | يكتب `val` مباشرةً دون إسقاط القديم | **إجباري** على ذاكرة جديدة غير مهيّأة |
| **`handle_alloc_error(layout)`** | يتعامل مع فشل التخصيص دون إعادة دخول `alloc` | عند عودة `alloc` بمؤشّر `null` |

---

## 2. تهيئة المصفوفات الثابتة عبر `MaybeUninit` و`inline const`

**المشكلة:** كيف نبني مصفوفة ثابتة `[T; 4]` عنصرًا فعنصرًا دون تهيئة مزدوجة ودون اشتراط سمة `Copy` على النوع `T`؟

**التشبيه:** الأمر يشبه **صينية من 4 قوالب فارغة**: بدل ملئها بالماء أولًا ثم تفريغه لصبّ الخرسانة (تهيئة مزدوجة)، نبدأ بقوالب غير مهيّأة عبر **`[const { MaybeUninit::uninit() }; 4]`** ونصبّ القيمة النهائية في كل قالب مباشرةً بـ `slot.write(...)`؛ ويتوقف التشبيه إذا أخرجت الصينية (`assume_init`) قبل امتلاء جميع القوالب، فهذا UB فوري.

```rust
use std::mem::MaybeUninit;

fn init_squares() -> [u32; 4] {
    let mut buf: [MaybeUninit<u32>; 4] = [const { MaybeUninit::uninit() }; 4];
    for (i, slot) in buf.iter_mut().enumerate() {
        slot.write(((i + 1) * (i + 1)) as u32);
    }
    // SAFETY: كُتبت جميع العناصر الأربعة بالكامل في الحلقة أعلاه.
    buf.map(|slot| unsafe { slot.assume_init() })
}

let sq = init_squares();
assert_eq!(sq, [1, 4, 9, 16]);
println!("squares={sq:?}");
// squares=[1, 4, 9, 16]
```

**شرح خطوةً بخطوة:**
1. تُنشئ الكتلة الثابتة `[const { MaybeUninit::uninit() }; 4]` مصفوفة غير مهيّأة دون اشتراط `T: Copy`.
2. تملأ الحلقة كل خانة بـ `slot.write(...)` في كود آمن تمامًا.
3. بعد اكتمال الخانات الأربع نحولها بـ `buf.map(|slot| unsafe { slot.assume_init() })` فتطبع `[1, 4, 9, 16]`.

### خطأ قريب (Near-Miss): معاملة `MaybeUninit<u32>` كقيمة `u32` مباشرةً

يمنع نظام الأنواع قراءة `MaybeUninit<u32>` مباشرةً كـ `u32` بخطأ `E0308` لحمايتك من قراءة ذاكرة غير مهيّأة:

```rust
use std::mem::MaybeUninit;

// ❌ محاولة قراءة MaybeUninit مباشرة كـ u32 بدون assume_init داخل unsafe
let x: MaybeUninit<u32> = MaybeUninit::uninit();
let y: u32 = x; // خطأ ترجمة E0308: expected `u32`, found `MaybeUninit<u32>`
println!("{y}");
```

**لماذا يفشل؟** `MaybeUninit<T>` حاجز نوعي يمنع القراءة العرضية لبايتات غير مهيّأة (وهو UB فوري حتى لـ `u8`) ويمنع تشغيل `Drop` التلقائي عليها.

---

## مثال عملي: حارس التفكيك `StageGuard` عند الانهيار في تهيئة مرحلية

**المشكلة:** لأن `MaybeUninit<A>` لا يُسقط محتواه تلقائيًا، فإن أي `panic!` أثناء تهيئة المرحلة الثانية في `init_pair` سيسرّب القيمة المهيّأة في المرحلة الأولى.

**التشبيه:** فكّر في **`StageGuard`** كـ **صمام أمان تلقائي**: بمجرد ملء المرحلة الأولى نفعّل الصمام، فإذا انهار البرنامج أثناء المرحلة الثانية يفرّغ الصمام المرحلة الأولى تلقائيًا عبر `assume_init_drop()`، وعند نجاح المرحلتين نُبطِل الصمام بـ **`std::mem::forget(guard)`**؛ ويتوقف التشبيه هنا لأن نسيان `mem::forget(guard)` يسبّب إسقاطًا مزدوجًا (**Double-Free = UB**).

```rust
use std::mem::{self, MaybeUninit};
struct StageGuard<'a, A>(&'a mut MaybeUninit<A>);
impl<A> Drop for StageGuard<'_, A> {
    fn drop(&mut self) {
        // SAFETY: كُتبت قيمة `A` صالحة داخل `self.0` قبل إنشاء الحارس.
        unsafe { self.0.assume_init_drop(); }
    }
}
let mut first = MaybeUninit::new(String::from("ok"));
let guard = StageGuard(&mut first);
let second = 7u8; // عند panic هنا يُسقط StageGuard قيمة `first` تلقائيًا
mem::forget(guard);
// SAFETY: `first` مهيّأة ولم تُسقط لأن الحارس أُبطِل بـ `mem::forget`.
println!("pair={:?}", (unsafe { first.assume_init() }, second));
// pair=("ok", 7)
```

**شرح خطوةً بخطوة:**
1. نهيّئ `first` بـ `MaybeUninit::new(String::from("ok"))` ثم نُنشئ الحارس `StageGuard(&mut first)`.
2. إذا أطلقت المرحلة الثانية ذعرًا قبل `mem::forget`، يتفكك المكدّس ويُشغّل `StageGuard::drop` لإسقاط `first` بـ `assume_init_drop()`.
3. عند نجاح المرحلة الثانية نعطّل الحارس بـ `mem::forget(guard)` ونستخرج القيمة بـ `first.assume_init()`. *(النسخة المعمّمة واختبار مسار الانهيار بـ `catch_unwind` في الملحق أدناه وفي [`uninit.rs`](../examples/level-07-unsafe-miri/src/uninit.rs)).*

يوضّح المخطط التالي مساري النجاح والانهيار في `StageGuard`:

```text
first: MaybeUninit<A>
  1) first.write(make_a())  -> [ Init(A) ]
  2) guard = StageGuard(&mut first)
  3) make_b() ──┬── panic! ──> StageGuard::drop() يسقط `first` بـ assume_init_drop()
                └── Ok(B)  ──> mem::forget(guard) -> (first.assume_init(), B)
```

وبنفس مبدأ الحارس تمامًا نحمي تحرير الكومة عند حدوث ذعر أثناء `Drop::drop` كما نرى تاليًا.

---

## 3. سلامة التحرير عند الانهيار (`DeallocGuard`)

**المشكلة:** عند كتابة `Drop::drop` لغلاف يخصّص ذاكرة على الكومة، إذا أطلق `T::drop` ذعرًا داخل `drop_in_place` فلن يصل التنفيذ إلى `dealloc` فتُسرَّب الكتلة للأبد.

**التشبيه:** تخيّل عاملَين يغادران ورشة عمل: إذا انقطع التيار أثناء تنظيف المعدات (`drop_in_place`) فلن يُغلق الباب (`dealloc`) إلا إذا وُكّل حارس مستقل (**`DeallocGuard`**) يُنشأ **قبل** `drop_in_place` فيعمل حتميًا بترتيب التفكيك العكسي (الداخل آخرًا يخرج أولًا — `LIFO`)؛ ويتوقف التشبيه إذا كانت القيمة نوعًا صفري الحجم (`ZST`، أي `size_of::<T>() == 0`) حيث يجب تخطّي `dealloc` تمامًا.

```rust
// [أداة: مثال تسريب ذاكرة عند التفكيك يكشفه Miri — لا يُستخدم في الإنتاج]
use std::alloc::{Layout, dealloc};
use std::ptr::NonNull;
struct LeakySlot<T> { ptr: NonNull<T> }
impl<T> Drop for LeakySlot<T> {
    fn drop(&mut self) {
        // ❌ إذا أطلق `T::drop` ذعرًا هنا فلن يصل التنفيذ إلى `dealloc` -> تسريب!
        unsafe { self.ptr.as_ptr().drop_in_place(); }
        if std::mem::size_of::<T>() != 0 {
            unsafe { dealloc(self.ptr.as_ptr().cast::<u8>(), Layout::new::<T>()); }
        }
    }
}
```

**شرح خطوةً بخطوة:**
1. يستدعي `LeakySlot::drop` الدالة `drop_in_place()` مباشرةً قبل `dealloc`.
2. إذا أطلق `T::drop` ذعرًا، يتوقف الجسم فورًا ويُتخطّى `dealloc` فيسجّل Miri تسريب ذاكرة.
3. الحل الكامل بحارس `DeallocGuard` (الذي يُنشأ قبل `drop_in_place`) مشروح ومُختبَر بالكامل في الملحق أدناه.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **حماية الأنواع صفرية الحجم (`ZST`):** تمرير حجم `0` إلى `alloc` أو `dealloc` يُحدث **UB فوريًا**؛ أعد دائمًا `NonNull::dangling()` عند `size_of::<T>() == 0` وتجاوز `dealloc`.
- **تطابق `Layout` تمامًا:** يجب أن يطابق `Layout` الممرَّر إلى `dealloc` نفس الحجم والمحاذاة التي استُخدمت في `alloc`، وإلا أفسدت الكومة فورًا.
- **حدود Miri:** لا ينفّذ دوال C (`extern "C"`) ولا `asm!` ويفحص مسارًا واحدًا للتزامن؛ لحدود C استخدم معقّمات البنية الخلفية للمترجم **LLVM** ([7.5](05-sanitizers-tracing-and-core-dumps.md)) ولتداخلات الخيوط استخدم **`loom`** (مع الانتباه إلى أن `loom` دقيق مع `Relaxed`/`Acquire`/`Release`/`AcqRel` لكنه لا يُنمذج الترتيب الكلّي لـ `SeqCst` بدقة كاملة في جميع التداخلات).

## خطأ شائع

> **الخطأ:** استخدام `std::mem::zeroed::<&T>()` أو `uninitialized()` (المهجورة) لتهيئة هيكل يحوي مراجع أو `NonNull<T>`.
> **التصحيح:** القيمة `0` غير صالحة للمراجع فيقع **UB فوريًا** بمجرد الإنشاء؛ استخدم **`MaybeUninit<T>`** دائمًا.

## توقّع النتيجة

لماذا نستخدم `ptr.write(String::from("hi"))` بدل `*ptr = String::from("hi")` على ذاكرة مخصّصة بـ `alloc`؟

```rust
use std::alloc::{Layout, alloc, dealloc};

let layout = Layout::new::<String>();
// SAFETY: `layout` غير صفري لـ `String`؛ نتحقق من `!ptr.is_null()`
// قبل `write`، ونستدعي `drop_in_place` قبل `dealloc` بنفس `layout`.
unsafe {
    let ptr = alloc(layout).cast::<String>();
    assert!(!ptr.is_null(), "فشل تخصيص الذاكرة");
    ptr.write(String::from("hi"));
    println!("{}", &*ptr);
    ptr.drop_in_place();
    dealloc(ptr.cast::<u8>(), layout);
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`hi`** بلا تسريب ولا UB! لأن `*ptr = ...` كان سيستدعي `Drop` على بايتات غير مهيّأة كأنها `String` قديم، كما أن `ptr.drop_in_place()` يحرّر مخزن `String` الداخلي قبل `dealloc`.
</details>

## تحدي

اكتب دالة `make_zero_to_n()` تبني مصفوفة `[usize; 5]` قيمها `[0, 1, 2, 3, 4]` باستخدام `[const { MaybeUninit::uninit() }; 5]` و`slot.write(i)` ثم `assume_init()`، وتحقّق بـ `assert_eq!`.

<details>
<summary>الحل المقترح</summary>

```rust
use std::mem::MaybeUninit;

fn make_zero_to_n() -> [usize; 5] {
    let mut arr: [MaybeUninit<usize>; 5] = [const { MaybeUninit::uninit() }; 5];
    for (i, slot) in arr.iter_mut().enumerate() {
        slot.write(i);
    }
    // SAFETY: جميع الخانات الخمس كُتبت قيمها في الحلقة أعلاه.
    arr.map(|s| unsafe { s.assume_init() })
}

assert_eq!(make_zero_to_n(), [0, 1, 2, 3, 4]);
println!("{:?}", make_zero_to_n());
// [0, 1, 2, 3, 4]
```

**شرح خطوةً بخطوة:**
1. تنشئ `make_zero_to_n` مصفوفة غير مهيّأة `[const { MaybeUninit::uninit() }; 5]` ثم تملأ جميع خاناتها الخمس في حلقة عبر `slot.write(i)`.
2. بعد اكتمال تهيئة جميع الخانات، تحوّل `arr.map(|s| unsafe { s.assume_init() })` كل عنصر إلى `usize` صالح بأمان، فتُطبع `[0, 1, 2, 3, 4]`.

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `init_array` و`try_init_array_panic_safe` و`OwnedBox<T>` (`NonNull<T>` + `PhantomData<T>`) في [`ex-07-unsafe-ffi/src/memory.rs`](../exercises/ex-07-unsafe-ffi/src/memory.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` و`cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

## ملحق: خيارات `MIRIFLAGS`، فحص الإسقاط `dropck`، وعقد `GlobalAlloc`

### 1. التحقق بـ Miri وخيارات `MIRIFLAGS` العملية

يكتشف Miri فورًا: Use-after-free، Out-of-bounds، القراءة من ذاكرة غير مهيّأة، عدم المحاذاة، انتهاكات Stacked/Tree Borrows، سباقات البيانات، وتسريب الذاكرة (`dealloc` مفقود أو `Layout` غير مطابق):

| خيار `MIRIFLAGS` | ماذا يفحص؟ | متى تستخدمه؟ |
| --- | --- | --- |
| **`-Zmiri-tree-borrows`** | يبدّل نموذج الترادف إلى **Tree Borrows** (تجريبي اختياري) | اختبار توافق `unsafe` مع النموذج الأحدث بجانب الافتراضي |
| **`-Zmiri-strict-provenance`** | يمنع تحويل `usize` إلى مؤشّر (`as *const T` / `with_exposed_provenance`) | فرض واجهات **Strict Provenance** في المؤشّرات الموسومة |
| **`-Zmiri-symbolic-alignment-check`** | يفحص المحاذاة **رمزيًا** من محاذاة التخصيص لا العنوان المصادف | كشف أخطاء محاذاة خفية تصدف نجاحها عدديًا |
| **`-Zmiri-preemption-rate=<0.0..=1.0>`** | يزيد تبديل الخيوط العشوائي أثناء التنفيذ (مثل `0.5`) | كشف سباقات البيانات وأخطاء الترتيب الذرّي |
| **`-Zmiri-disable-isolation`** | يعطّل العزل الافتراضي للسماح بالإدخال والإخراج (**I/O**) أو الساعة الحقيقية | اختبارات تحتاج بيئة حقيقية (يكسر الحتمية) |

جرّب مخصّص `GlobalAlloc` في [`counting_allocator.rs`](../examples/level-07-unsafe-miri/examples/counting_allocator.rs).

واختبر وحدات Miri في [`uninit.rs`](../examples/level-07-unsafe-miri/src/uninit.rs) و[`raw_box.rs`](../examples/level-07-unsafe-miri/src/raw_box.rs) و[`cell.rs`](../examples/level-07-unsafe-miri/src/cell.rs) و[`tagged_ptr.rs`](../examples/level-07-unsafe-miri/src/tagged_ptr.rs) و[`pinned.rs`](../examples/level-07-unsafe-miri/src/pinned.rs) و[`ffi.rs`](../examples/level-07-unsafe-miri/src/ffi.rs):

```bash
rustup +nightly component add miri
cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example counting_allocator
cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --lib
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" \
  cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri
MIRIFLAGS="-Zmiri-preemption-rate=0.5" \
  cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri
```

### 2. فحص الإسقاط (`dropck`) و`PhantomData<T>` واستعادة `Send`/`Sync` على `RawBox<T>`

- **`PhantomData<T>` مقابل `PhantomData<*mut T>`:** المؤشّر `NonNull<T>` لا يخبر مدقّق الإسقاط (**`dropck`**) بأن هيكلك يملك `T` وسيُسقطه؛ بدون `_marker: PhantomData<T>` قد يحمل `T` مرجعًا ينتهي عمره قبل `Drop::drop` (ثغرة **استخدام بعد التحرير — `UAF`**). بينما يفرض `PhantomData<*mut T>` عدم التغاير دون إعلان ملكية `dropck`.
- **استعادة `Send`/`Sync` على `RawBox<T>`:** يظل `NonNull<T>` غير `Send` وغير `Sync`؛ فنعيد `unsafe impl<T: Send> Send for RawBox<T>` (فقط لأن الملكية حصرية وبشرط `T: Send` كي لا يُنقل `Rc<u32>`) و`unsafe impl<T: Sync> Sync for RawBox<T>` (لأن `&RawBox<T>` يمنح `&T` فقط).
- **مثال كامل يجمع محاذاة سطر التخزين المؤقت (`64` بايت) وحماية `ZST` وحارس `DeallocGuard` و`PhantomData<T>`:**

```rust
use std::{alloc::{Layout, alloc, dealloc, handle_alloc_error}, ptr::NonNull};
fn alloc_aligned64<T>() -> NonNull<T> {
    if size_of::<T>() == 0 {
        return NonNull::dangling();
    }
    let layout = Layout::from_size_align(size_of::<T>(), align_of::<T>().max(64)).unwrap();
    // SAFETY: `size_of::<T>() > 0` والمحاذاة 64 بايت قوة للعدد 2.
    let raw = unsafe { alloc(layout).cast::<T>() };
    NonNull::new(raw).unwrap_or_else(|| handle_alloc_error(layout))
}
let p = alloc_aligned64::<u64>();
let layout = Layout::from_size_align(size_of::<u64>(), 64).unwrap();
// SAFETY: خُصّص `p` عبر `alloc_aligned64` بنفس التخطيط `layout`.
unsafe { dealloc(p.as_ptr().cast::<u8>(), layout) };
assert_eq!(alloc_aligned64::<()>(), NonNull::dangling());
```

**شرح خطوةً بخطوة:**
1. تعيد `alloc_aligned64` المؤشّر `NonNull::dangling()` للأنواع صفرية الحجم (`ZST`) لتجنّب تمرير حجم صفري إلى `alloc`.
2. لغيرها ترفع المحاذاة إلى 64 بايت وتستدعي `handle_alloc_error` عند فشل التخصيص، ثم نحرّر الكتلة بنفس التخطيط `layout`.

ونبني الآن حارس التحرير **`DeallocGuard`** ودالة الإسقاط الآمن **`drop_slot<T>`** لضمان استدعاء `dealloc` حتى عند اندلاع ذعر داخل `Drop` (وللمقارنة مع التنفيذ المرجعي الكامل الداعم للأنواع صفرية الحجم ZST راجع الحزمة المرافقة عبر `cargo test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri`):

```rust
struct DeallocGuard(std::ptr::NonNull<u8>, std::alloc::Layout);
impl Drop for DeallocGuard {
    fn drop(&mut self) {
        // SAFETY: خُصّص `self.0` بنفس `self.1` وأُسقطت القيمة قبل الحارس.
        unsafe { std::alloc::dealloc(self.0.as_ptr(), self.1) };
    }
}
/// # Safety: `ptr` مهيَّأ ومخصَّص بـ `layout` (أو معلَّق لنوع صفري الحجم).
unsafe fn drop_slot<T>(ptr: std::ptr::NonNull<T>, layout: std::alloc::Layout) {
    let _guard = (layout.size() > 0).then(|| DeallocGuard(ptr.cast(), layout));
    // SAFETY: يضمن المستدعي صلاحية `ptr` ويضمن `_guard` استدعاء `dealloc`.
    unsafe { std::ptr::drop_in_place(ptr.as_ptr()) };
}
// SAFETY: `()` صفري الحجم فلا يُلغى مرجعه أو يُحرَّر.
unsafe { drop_slot(std::ptr::NonNull::<()>::dangling(), std::alloc::Layout::new::<()>()) };
```

**شرح خطوةً بخطوة:**
1. تحمل الدالة `unsafe fn drop_slot` عقد `# Safety` صريحًا لأنها تتسلّم مؤشّرًا خامًا وتنشئ الحارس `_guard` قبل استدعاء `ptr::drop_in_place`.
2. إذا أطلق `T::drop` ذعرًا، يستمر تفريغ المكدّس ليُنفّذ `DeallocGuard::drop` ويستدعي `dealloc` بلا تسريب.

وعندما يندلع ذعر متعمّد أثناء التنفيذ، يعمل التفكيك العكسي للمتغيرات المحلية (`LIFO`) لصالحنا:
- يُنشأ الحارس `_guard` (`CleanupFlag`) قبل اندلاع الذعر فيُدفَع في مكدّس التفكيك أولًا.
- عند تنفيذ `panic!("ذعر متعمد")`، يستمر تفريغ المكدّس فيُنفَّذ `CleanupFlag::drop` ويرفع العدّاد `freed` بلا تسريب.
- نتحقّق من هذا السلوك عمليًا عبر `catch_unwind` وعدّاد `Cell<usize>`:

```rust
use std::{cell::Cell, panic::{AssertUnwindSafe, catch_unwind}};
struct CleanupFlag<'a>(&'a Cell<usize>);
impl Drop for CleanupFlag<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}
let freed = Cell::new(0usize);
let res = catch_unwind(AssertUnwindSafe(|| {
    let _guard = CleanupFlag(&freed);
    panic!("ذعر متعمد");
}));
assert!(res.is_err() && freed.get() == 1);
println!("freed={}", freed.get());
// freed=1
```

**شرح خطوةً بخطوة:**
1. يُنشأ الحارس `_guard` قبل اندلاع الذعر فيُدفع في مكدّس التفكيك بترتيب `LIFO`.
2. عند وقوع الذعر يستمر تفريغ المكدّس ليُشغّل `CleanupFlag::drop` ويؤكّد `freed.get() == 1`.

### 3. عقد `unsafe impl GlobalAlloc` (أربعة شروط قاتلة عند خرقها)

قبل الانتقال إلى عقد `GlobalAlloc`، لاحظ كيف يطبّق `StageGuard` المبدأ نفسه على التهيئة الجزئية لزوج `(first, second)`:
- إذا فشلت تهيئة المرحلة الثانية بذعر بعد تهيئة `first`، يُسقط `StageGuard` القيمة المهيّأة `first` عبر `assume_init_drop()` تلقائيًا.
- أما إذا نجحت المرحلة الثانية فنُبطل الحارس بـ `mem::forget(guard)` حتى لا يُسقط القيمة مرتين عند بناء الزوج `pair`.
- نبدأ بتعريف `StageGuard` واختبار المسار الناجح:

```rust
use std::mem::{self, MaybeUninit};
struct StageGuard<'a, A>(&'a mut MaybeUninit<A>);
impl<A> Drop for StageGuard<'_, A> {
    fn drop(&mut self) {
        // SAFETY: كُتبت قيمة `A` صالحة داخل `self.0` قبل إنشاء الحارس.
        unsafe { self.0.assume_init_drop(); }
    }
}
let mut first = MaybeUninit::new(10u8);
let guard = StageGuard(&mut first);
let second = 20u8;
mem::forget(guard);
// SAFETY: `first` مهيّأة ولم تُسقط لأن الحارس أُبطِل بـ `mem::forget`.
let pair = (unsafe { first.assume_init() }, second);
assert_eq!(pair, (10, 20));
```

**شرح خطوةً بخطوة:**
1. نُهيّئ `first` داخل `MaybeUninit` ونثبّت `guard = StageGuard(&mut first)` قبل تجهيز المرحلة الثانية `second`.
2. عند نجاح المرحلة الثانية نُبطل الحارس بـ `mem::forget(guard)` ونبني الزوج `pair = (10, 20)` بلا إسقاط مزدوج.

وعند فشل المرحلة الثانية بذعر متعمّد، نتحقّق عبر `catch_unwind` وعدّاد `drops` أن الحارس يُسقط `first` مرةً واحدةً بالضبط (`drops == 1`):

```rust
use std::{cell::Cell, mem::MaybeUninit, panic::{AssertUnwindSafe, catch_unwind}};
struct StageGuard<'a>(&'a mut MaybeUninit<u8>, &'a Cell<usize>);
impl Drop for StageGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: كُتبت قيمة صالحة داخل `self.0` قبل إنشاء الحارس.
        unsafe { self.0.assume_init_drop(); }
        self.1.set(self.1.get() + 1);
    }
}
let drops = Cell::new(0usize);
assert!(catch_unwind(AssertUnwindSafe(|| {
    let mut first = MaybeUninit::new(42u8);
    let _g = StageGuard(&mut first, &drops);
    panic!("فشل متعمد");
})).is_err() && drops.get() == 1);
```

**شرح خطوةً بخطوة:**
1. يبدأ الإغلاق بتهيئة `first` وتثبيت `_g = StageGuard(&mut first, &drops)` قبل إطلاق الذعر المتعمّد.
2. يُنفّذ `StageGuard::drop` تلقائيًا أثناء تفريغ الذعر ليُسقط `first` عبر `assume_init_drop()` ويزيد العدّاد `drops` إلى `1`.

وبعد ضبط حراس التفكيك للتهيئة والتحرير، التزم بأربعة شروط صارمة عند تنفيذ `unsafe impl GlobalAlloc`:

1. **`Sync` عند `#[global_allocator]`:** لا يفرض `GlobalAlloc` نفسه `: Sync`، لكن تسجيله في `static` بسمة `#[global_allocator]` يفرض `Sync` لأنه يُشارَك بين جميع الخيوط دون قفل خارجي.
2. **منع التفريغ (`No Unwinding`) وقاعدة `Layout`:** لا يجوز لـ `alloc`/`dealloc` تفريغ `panic!` خارجها، وتمرير حجم `0` إلى `alloc` أو `Layout` مختلف إلى `dealloc` يُعدّ **UB فوريًا**.
3. **إعادة تطبيق `alloc_zeroed` و`realloc`:** عند تغليف `System` (مثل `CountingAllocator`) فوّض `alloc_zeroed` و`realloc` مباشرةً إلى `System` بدل الاعتماد على التنفيذ الافتراضي الأبطأ.
4. **ممنوع إعادة الدخول (`Re-entrancy`) داخل `alloc`/`dealloc`:** يُحظر أي تخصيص (`Vec`, `String`, `format!`, `println!`, `backtrace`, `tracing`) أو قفل غير قابل لإعادة الدخول داخل المخصّص وإلا وقع فيضان مكدّس أو جمود فوري؛ استخدم `handle_alloc_error(layout)` عند نفاد الذاكرة.

- **توحيد عدّاد التخصيص عبر الدورة:** توحّد الحزمة المشتركة [`examples/rl-alloc-counter/src/lib.rs`](../examples/rl-alloc-counter/src/lib.rs) تنفيذ `CountingAllocator` فوق `System` مع عدّادات محلية للخيط (`AllocStats` و`AllocDelta` و`assert_zero_allocs`).
- **بوابة المستوى 7 والاختبارات الحتمية:** تجمع [`examples/level-07-unsafe-miri/src/lib.rs`](../examples/level-07-unsafe-miri/src/lib.rs) وحدات المستوى السابع (`c_bridge` و`cell` و`ffi` و`pinned` و`raw_box` و`tagged_ptr` و`uninit`) مع الاعتماد في `[dev-dependencies]` على [`examples/rl-test-utils/src/lib.rs`](../examples/rl-test-utils/src/lib.rs) (`assert_send_sync` و`SplitMix64`) تحت `Miri`.

---

- استخدم `MaybeUninit<T>` و`ptr.write` للذاكرة غير المهيّأة، و`ptr.drop_in_place` قبل `dealloc` مع حارس `DeallocGuard` للسلامة عند الانهيار.
- لا تستدعِ `alloc` بحجم `0` (استخدم `NonNull::dangling()` لـ `ZST`) وطابِق `Layout` تمامًا بين `alloc` و`dealloc`.
- أضف `PhantomData<T>` لإبلاغ `dropck` بملكية `T`، واجعل **`cargo +nightly miri test`** بوابة تكامل مستمر (**CI**) إجبارية لكل كود `unsafe`.

**المصادر:** [The Rustonomicon (Unchecked Uninit)](https://doc.rust-lang.org/nomicon/)، [Miri Docs](https://github.com/rust-lang/miri)، [The Rust Reference (GlobalAlloc)](https://doc.rust-lang.org/reference/) | **السابق:** [7.3 التكامل مع C و ABI](03-c-ffi-and-abi.md) | **التالي:** [7.5 المعقّمات (`ASan`/`TSan`/`MSan`)، التتبع المهيكَل (`tracing`)، وتفريغ الذاكرة](05-sanitizers-tracing-and-core-dumps.md) | **الدليل:** [دليل المستوى](./README.md)
