# 7.4 المخصصات المخصصة (`GlobalAlloc`, `MaybeUninit`) والتحقق بـ Miri

تسمح Rust باستبدال مخصّص الذاكرة عبر **`GlobalAlloc`** وتهيئة الذاكرة غير المهيأة بأمان عبر **`MaybeUninit<T>`** دون قراءة بايتات عشوائية، وتوفّر أداة **Miri** (مفسّر Rust الوسيط) لاكتشاف السلوك غير المعرّف (UB) وانتهاكات الترادف وتسريب الذاكرة آليًا.

**خريطة الدرس:** نبدأ بالفرق الجوهري بين `ptr::write` و`*ptr = v` ودور **Miri** وخيارات `MIRIFLAGS`، ثم نبني تدريجيًا تهيئة `MaybeUninit<T>` والتخصيص اليدوي بـ `Layout` حتى المثال العملي الجامع، ونختم باستعادة `Send`/`Sync` وحارس التفكيك `StageGuard` وفحص الإسقاط (`dropck`).

## مقارنة: `ptr::write` مقابل `*ptr = v` ودور Miri

قبل لمس الذاكرة غير المهيّأة أو المخصّص العام، افهم لماذا تفشل الكتابة الاعتيادية `*ptr = val` على ذاكرة جديدة:

| العملية | السلوك الحقيقي | متى تختارها؟ |
| --- | --- | --- |
| **`*ptr = val`** | يُشغّل **`drop()` على القيمة القديمة** في `*ptr` ثم يكتب `val` | فقط عندما يكون `*ptr` مهيأً مسبقًا |
| **`ptr.write(val)`** | يكتب `val` مباشرةً **دون استدعاء `drop` للقديم** | **إجباري** عند الكتابة في ذاكرة جديدة غير مهيأة |
| **`#[global_allocator]`** | يستبدل مخصّص النظام (`System`) بـ `GlobalAlloc` (مثل `jemalloc`/`mimalloc`/مخصّص تتبع) | أنظمة منخفضة الكمون أو بيئات `no_std` |

- **التحقق بـ Miri وخيارات `MIRIFLAGS` العملية:**
  ```bash
  rustup +nightly component add miri
  cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri
  ```
  يكتشف Miri فورًا: Use-after-free، Out-of-bounds، القراءة من ذاكرة غير مهيأة، عدم المحاذاة، انتهاكات Stacked/Tree Borrows، سباقات البيانات، وتسريب الذاكرة (`dealloc` مفقود أو `Layout` غير مطابق). ولرفع صرامة التدقيق في كود الأنظمة، مرّر خيارات **`MIRIFLAGS`**:

  | خيار `MIRIFLAGS` | ماذا يفحص؟ | متى تستخدمه؟ |
  | --- | --- | --- |
  | **`-Zmiri-tree-borrows`** | يبدّل نموذج الترادف من Stacked Borrows (الافتراضي في Miri) إلى **Tree Borrows** بوصفه **نموذجًا تجريبيًا اختياريًا (`experimental opt-in`)** | اختبار توافق كود `unsafe` مع نموذج الترادف التجريبي الأحدث بجانب التشغيل الافتراضي |
  | **`-Zmiri-strict-provenance`** | يمنع تحويل الأعداد الصحيحة إلى مؤشرات (`as *const T` و`with_exposed_provenance`) | فرض واجهات **Strict Provenance** (`addr`/`with_addr`/`map_addr`) في كل المؤشرات الموسومة |
  | **`-Zmiri-symbolic-alignment-check`** | يفحص محاذاة المؤشرات **رمزيًا** بناءً على محاذاة التخصيص نفسه بدل العنوان العددي المصادف في الذاكرة | كشف أخطاء محاذاة خفية قد تصدف نجاحها عدديًا على عنوان محاذى بالصدفة |
  | **`-Zmiri-preemption-rate=<0.0..=1.0>`** | يزيد وتيرة تبديل الخيوط العشوائي أثناء التنفيذ (مثل `0.5`) | زيادة فرص كشف سباقات البيانات وأخطاء ترتيب الذاكرة الذرّية في كود التزامن `unsafe` |
  | **`-Zmiri-disable-isolation`** | يعطّل العزل الافتراضي في Miri ليسمح بالوصول المؤقت لنظام الملفات أو الساعة الحقيقية أو متغيرات البيئة | اختبارات تحتاج I/O أو وقتًا حقيقيًا (مع تذكّر أنه يكسر حتمية الاختبار) |

- **تطبيق عملي جاهز في المستودع:**
  - **مخصّص `GlobalAlloc`:** جرّب [`counting_allocator.rs`](../examples/level-07-unsafe-miri/examples/counting_allocator.rs).
  - **وحدات Miri:** [`uninit.rs`](../examples/level-07-unsafe-miri/src/uninit.rs)، [`raw_box.rs`](../examples/level-07-unsafe-miri/src/raw_box.rs)، [`cell.rs`](../examples/level-07-unsafe-miri/src/cell.rs)، [`tagged_ptr.rs`](../examples/level-07-unsafe-miri/src/tagged_ptr.rs)، [`pinned.rs`](../examples/level-07-unsafe-miri/src/pinned.rs)، و[`ffi.rs`](../examples/level-07-unsafe-miri/src/ffi.rs):
  ```bash
  cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example counting_allocator
  cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --lib
  MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri
  MIRIFLAGS="-Zmiri-preemption-rate=0.5" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri
  ```

## البناء المتدرّج: `MaybeUninit<T>` والتخصيص اليدوي بـ `Layout`

الآن نبني اللبنتين الأساسيتين — تهيئة خانة غير مهيّأة، ثم وصف وتخصيص كتلة على الكومة — بأصغر مثال لكل منهما.

### الخطوة 1: تهيئة خانة واحدة عبر `MaybeUninit<T>`

يحجز **`MaybeUninit::uninit()`** مساحة بحجم ومحاذاة `T` دون كتابة أي بايتات ودون تشغيل `Drop`. نملأها بأمان عبر **`slot.write(val)`**، وفقط بعد التأكّد من اكتمال التهيئة نستخرج القيمة عبر **`unsafe { slot.assume_init() }`** (ولمصوفة كاملة نستخدم كتلة `const { ... }` المضمّنة: `[const { MaybeUninit::uninit() }; N]` دون اشتراط `Copy`):

```rust
use std::mem::MaybeUninit;

let mut slot: MaybeUninit<u32> = MaybeUninit::uninit();
slot.write(42);
// SAFETY: كتبنا قيمة `u32` صالحة في `slot` في السطر السابق مباشرة.
let val = unsafe { slot.assume_init() };
assert_eq!(val, 42);
```

بذلك نتجنب أي تهيئة مزدوجة مع بقاء نوع `MaybeUninit<u32>` حاجزًا يمنع القراءة العرضية قبل الكتابة.

### الخطوة 2: وصف الحجم والمحاذاة بـ `Layout` والتخصيص اليدوي

عندما تطلب ذاكرة مباشرة من المخصّص العام عبر **`alloc(layout)`**، يجب وصف الحجم والمحاذاة بدقة باستخدام **`Layout::new::<T>()`** (مع اشتراط حجم غير صفري). وإذا عادت `alloc` بـ `null` عند نفاد الذاكرة نستدعي **`handle_alloc_error(layout)`** بدل `panic!` لأن تنسيق رسالة الذعر قد يطلب تخصيصًا جديدًا؛ وعند التحرير نمرّر **نفس `Layout` بالضبط** إلى `dealloc(ptr, layout)`:

```rust
use std::alloc::Layout;

let layout = Layout::new::<u64>();
assert_eq!((layout.size(), layout.align()), (8, 8));
```

الآن نجمع `MaybeUninit` و`Layout` مع `alloc`/`ptr.write`/`ptr.read`/`dealloc` في المثال العملي الكامل.

## مثال عملي

يوضح المثال التالي كيف نغلف استدعاءات المخصّص الخام (`alloc`/`dealloc`) داخل بنية آمنة تتعامل مع `Layout` و`MaybeUninit` وتضمن عدم تسريب أو قراءة ذاكرة غير مهيّأة:

```rust
use std::alloc::{alloc, dealloc, handle_alloc_error, Layout};
use std::mem::MaybeUninit;

// 1) تهيئة مصفوفة ثابتة بحجم 4 دون تهيئة مسبقة مزدوجة عبر MaybeUninit
fn init_squares() -> [u32; 4] {
    let mut buf: [MaybeUninit<u32>; 4] = [const { MaybeUninit::uninit() }; 4];
    for (i, slot) in buf.iter_mut().enumerate() {
        slot.write(((i + 1) * (i + 1)) as u32); // كتابة آمنة داخل الذاكرة غير المهيأة
    }
    // SAFETY: تمت كتابة جميع العناصر الأربعة بالكامل في الحلقة أعلاه.
    buf.map(|slot| unsafe { slot.assume_init() })
}

// 2) تخصيص يدوي بـ Layout والتحرير المطابق تمامًا (نفس الـ Layout!)
fn manual_alloc_demo() -> u64 {
    let layout = Layout::new::<u64>();
    // SAFETY: الحجم غير صفري (`size_of::<u64>() == 8`) والـ Layout صالح.
    let ptr = unsafe { alloc(layout) as *mut u64 };
    if ptr.is_null() {
        handle_alloc_error(layout); // بدل panic!/unwrap() التي قد تعيد الدخول إلى alloc عند نفاد الذاكرة
    }
    // SAFETY: تحققنا من `!ptr.is_null()` و`ptr` محاذى ومخصّص بـ `layout`؛ نهيّئ عبر `write` ثم نقرأ ونحرّر بنفس `layout`.
    unsafe {
        ptr.write(0x1337);          // write وليس `*ptr = ...` لتفادي drop لقيمة غير مهيأة!
        let val = ptr.read();
        dealloc(ptr as *mut u8, layout); // تحرير بنفس الـ Layout بالضبط
        val
    }
}

println!("squares={:?}, manual={:#X}", init_squares(), manual_alloc_demo());
// squares=[1, 4, 9, 16], manual=0x1337
```

### خطأ قريب (Near-Miss)

تُغري بساطة النوع `MaybeUninit<u32>` بعض المطورين بمعاملته كقيمة `u32` عادية مباشرةً، لكن المترجم يمنع هذا الخلط بـ `E0308` لحمايتك من قراءة ذاكرة غير مهيّأة:

```rust
use std::mem::MaybeUninit;

// ❌ محاولة قراءة MaybeUninit مباشرة كـ u32 بدون استدعاء assume_init داخل unsafe
let x: MaybeUninit<u32> = MaybeUninit::uninit();
let y: u32 = x; // خطأ ترجمة E0308: متوقع u32 ووُجد MaybeUninit<u32>
println!("{y}");
```

**لماذا يفشل؟** `MaybeUninit<T>` يغلّف القيمة لحمايتك من قراءة ذاكرة غير مهيأة (وهو **UB فوري** حتى لـ `u8` أو `bool`) ويمنع تشغيل `Drop` تلقائيًا على ذاكرة غير مهيأة.

## استعادة `Send` و `Sync` يدويًا على أغلفة `NonNull<T>` المالكة (مثل `RawBox<T>`)

غطّينا في [7.1 المؤشرات الخام وثوابت السلامة](01-raw-pointers-and-soundness.md) المبادئ الأولى لكلٍّ من **`NonNull<T>`** (ثابت عدم الفراغ، تحسين النيش **NPO**، التغاير المشترك، `NonNull::dangling()` للأنواع `ZST`، وكونه `!Send + !Sync` افتراضيًا) و **`MaybeUninit<T>`**.

عند بناء مخصّص أو غلاف مالك على الكومة مثل **`RawBox<T>`** في [`src/raw_box.rs`](../examples/level-07-unsafe-miri/src/raw_box.rs)، تبقى مسؤولية إثبات التزامن يدويًا عبر `// SAFETY:` على عاتقك:

- **`unsafe impl<T: Send> Send for RawBox<T> {}`** — سليم فقط لأن `RawBox<T>` يملك `T` **ملكية حصرية فريدة** (بلا ترادف مخفي)، و`Drop` يحرّر الكومة عبر المخصّص العام الآمن للخيوط، و`T: Send` يضمن سلامة نقل `T` وإسقاطه على خيط آخر.
- **`unsafe impl<T: Sync> Sync for RawBox<T> {}`** — سليم فقط لأن `&RawBox<T>` لا يمنح إلا `&T` عبر `Deref` دون تعديل داخلي غير متزامن، فـ `T: Sync` يضمن أمان القراءة المشتركة.
- **فخ قريب:** كتابة `unsafe impl<T> Send for RawBox<T>` دون قيد `T: Send` تسمح بنقل `RawBox<Rc<u32>>` بين الخيوط وتسبّب سباق بيانات (**UB**) على عدّاد المراجع غير الذرّي!

## التهيئة الآمنة ضد الانهيار (`StageGuard`) وفحص الإسقاط (`PhantomData<T>` و `dropck`)

هناك عقدان حرجان لا يفرضهما المترجم تلقائيًا عند بناء هياكل منخفضة المستوى حول `MaybeUninit<T>` و`NonNull<T>`:

1. **تنظيف `MaybeUninit<A>` عند `panic!` في تهيئة متعددة المراحل (`StageGuard` + `assume_init_drop` + `mem::forget`):** لأن `MaybeUninit<A>` لا يُسقط محتواه تلقائيًا، فإن أي `panic!` أثناء تهيئة المرحلة الثانية في `init_pair<A, B>` يسرّب القيمة المهيّأة في المرحلة الأولى. الحل هو حارس `Drop` محلي (`StageGuard<'a, A>`) يستدعي **`assume_init_drop()`** على `first` عند الانهيار فقط، ثم نُعطّله بـ **`std::mem::forget(guard)`** فور نجاح المرحلة الثانية قبل استدعاء `assume_init()`.
2. **إبلاغ مدقق الإسقاط (`dropck`) بالملكية عبر `PhantomData<T>` وحارس التحرير `DeallocGuard` على أغلفة `NonNull<T>`:**
   - المؤشر الخام `NonNull<T>` لا يخبر **`dropck`** أن الهيكل (مثل `CacheLineRecord<T>`) **يملك `T`** وسيُشغّل `Drop::drop` عليه عند التحرير؛ دون `_marker: PhantomData<T>` قد يسمح المترجم لقيمة داخل `T` بحمل مرجع ينتهي عمره قبل تشغيل `Drop` (ثغرة Use-After-Free عند الإسقاط).
   - لاحظ الفرق: **`PhantomData<T>`** يعلن الملكية لـ `dropck` (مع بقاء التغاير مشتركًا)، بينما **`PhantomData<*mut T>`** يفرض عدم التغاير (`Invariant`) دون إعلان ملكية `dropck`.
   - وعند تنفيذ `Drop::drop` لغلاف يخصّص ذاكرة على الكومة، يجب تغليف `dealloc` داخل حارس RAII محلي **`DeallocGuard`** يُنشأ **قبل** `ptr::drop_in_place` حتى تتحرّر الذاكرة حتميًا حتى لو أطلق `T::drop` ذعرًا (`panic!`) أثناء التفكيك.

أولًا نبني حارس الإسقاط المرحلي **`StageGuard<'a, A>`** ودالة التهيئة **`init_pair`** التي تُبطل الحارس عبر `mem::forget(guard)` فور نجاح المرحلتين وتعيد الزوج مهيّأً بالكامل:

```rust
use std::mem::{self, MaybeUninit};

struct StageGuard<'a, A> {
    first: &'a mut MaybeUninit<A>,
}

impl<A> Drop for StageGuard<'_, A> {
    fn drop(&mut self) {
        // SAFETY: كُتبت قيمة `A` صالحة داخل `self.first` قبل إنشاء الحارس.
        unsafe { self.first.assume_init_drop(); }
    }
}

fn init_pair<A, B, FA, FB>(make_a: FA, make_b: FB) -> (A, B)
where
    FA: FnOnce() -> A,
    FB: FnOnce() -> B,
{
    let mut first = MaybeUninit::uninit();
    first.write(make_a());
    let guard = StageGuard { first: &mut first };
    let second = make_b(); // عند حدوث panic هنا، يُسقط StageGuard قيمة `first`
    mem::forget(guard); // نجاح المرحلتين: عطّل الحارس حتى لا تُسقط `first` مرتين
    // SAFETY: كُتبت `first` بالكامل أعلاه ولم تُسقط لأن الحارس أُبطِل بـ `mem::forget`.
    (unsafe { first.assume_init() }, second)
}

let (ok_a, ok_b) = init_pair(|| String::from("ok"), || 7u8);
assert_eq!((ok_a.as_str(), ok_b), ("ok", 7));
```

ولإثبات سلامة التفكيك عند الانهيار فعليًا، نختبر مسار الذعر المتعمد عبر `catch_unwind` وعدّاد `DropCount`:

- **تشغيل `Drop` مرة واحدة فقط:** عند فشل المرحلة الثانية، يتكفل `StageGuard` بإسقاط `first` دون تسريب ودون إسقاط مزدوج.
- **التحقق الحتمي:** يؤكد العدّاد `drops.get() == 1` أن المورد المُهيَّأ في المرحلة الأولى حُرّر بالكامل أثناء التفكيك.
- **التكامل مع `Miri`:** يمرّ هذا الاختبار تحت `Miri` بصفر تسريب ذاكرة وبلا سلوك غير معرّف.

```rust
use std::cell::Cell;
use std::mem::{self, MaybeUninit};
use std::panic::{AssertUnwindSafe, catch_unwind};

struct StageGuard<'a, A>(&'a mut MaybeUninit<A>);
impl<A> Drop for StageGuard<'_, A> {
    fn drop(&mut self) {
        // SAFETY: كُتبت قيمة `A` صالحة داخل `self.0` قبل إنشاء الحارس.
        unsafe { self.0.assume_init_drop(); }
    }
}

struct DropCount<'a>(&'a Cell<usize>);
impl Drop for DropCount<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

let drops = Cell::new(0usize);
let make_second = || -> u8 { panic!("فشل متعمد في المرحلة الثانية") };
let res = catch_unwind(AssertUnwindSafe(|| {
    let mut first = MaybeUninit::uninit();
    first.write(DropCount(&drops));
    let guard = StageGuard(&mut first);
    let _second = make_second();
    mem::forget(guard);
}));

assert!(res.is_err());
assert_eq!(drops.get(), 1); // نُظّفت المرحلة الأولى فقط دون تسريب
println!("unwind_drops={}", drops.get());
// unwind_drops=1
```

الآن نطبّق مبدأ **`PhantomData<T>`** وحارس التفكيك **`DeallocGuard`** على غلاف تخصيص مخصّص بمحاذاة خط الكاش (**64 بايت**) عبر `Layout::from_size_align` في خطوتين مركّزتين.

تجد التطبيق الإنتاجي الكامل لـ `RawBox<T>` في [`examples/level-07-unsafe-miri/src/raw_box.rs`](../examples/level-07-unsafe-miri/src/raw_box.rs) ويمكنك اختباره مباشرةً عبر `cargo test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri`.

### 1) التخصيص بمحاذاة خط الكاش (64 بايت) والتعامل مع `ZST`

في الخطوة الأولى نبني الهيكل `CacheLineRecord<T>` ونحافظ على قاعدتين حاسمتين في المخصّص العام:
- لا نستدعي `alloc` أبدًا للأنواع صفرية الحجم (`size_of::<T>() == 0`) بل نكتفي بمؤشّر معلّق محاذٍ (`NonNull::dangling()`).
- نُحاذي الأنواع غير الصفرية على مضاعف 64 بايت (`align_of::<T>().max(64)`) لمنع المشاركة الزائفة بين أنوية المعالج.

```rust
use std::{alloc::{alloc, dealloc, handle_alloc_error, Layout}, marker::PhantomData, mem::{align_of, size_of}, ptr::{self, NonNull}};

struct CacheLineRecord<T> { ptr: NonNull<T>, _marker: PhantomData<T> }

impl<T> CacheLineRecord<T> {
    fn record_layout() -> Layout {
        Layout::from_size_align(size_of::<T>(), align_of::<T>().max(64)).expect("layout")
    }
    fn new(value: T) -> Self {
        let ptr = if size_of::<T>() == 0 {
            NonNull::dangling()
        } else {
            let layout = Self::record_layout();
            // SAFETY: `size_of::<T>() > 0` والـ `Layout` محاذٍ على مضاعف 64 بايت.
            let raw = unsafe { alloc(layout).cast::<T>() };
            NonNull::new(raw).unwrap_or_else(|| handle_alloc_error(layout))
        };
        // SAFETY: `ptr` محاذًى وصالح للكتابة لـ `T` (بما في ذلك ZST عبر `NonNull::dangling()`).
        unsafe { ptr.as_ptr().write(value); }
        Self { ptr, _marker: PhantomData }
    }
    fn as_ref(&self) -> &T {
        // SAFETY: `self.ptr` محاذًى ومملوك حصريًا وصالح للقراءة طوال `&self`.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T> Drop for CacheLineRecord<T> {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` مهيأ؛ ثم نُحرّر الكومة إذا لم يكن ZST.
        unsafe {
            ptr::drop_in_place(self.ptr.as_ptr());
            if size_of::<T>() > 0 { dealloc(self.ptr.as_ptr().cast::<u8>(), Self::record_layout()); }
        }
    }
}

let (rec, zst) = (CacheLineRecord::new(42u64), CacheLineRecord::new(()));
assert_eq!((*rec.as_ref(), *zst.as_ref()), (42, ()));
```

### 2) سلامة التفكيك (`Unwind Safety`) عبر حارس `DeallocGuard`

في تنفيذ `Drop` السابق لـ `CacheLineRecord<T>`، لو أطلق `T::drop` ذعرًا (`panic!`) أثناء التفكيك فلن يصل التنفيذ أبدًا إلى `dealloc(...)`، مما يسبّب تسريبًا للذاكرة يرصده Miri فورًا.

لبناء غلاف سليم بالكامل (`SafeSlot<T>`)، نجمع ثلاث قواعد معًا: نُنشئ حارسًا محليًا **`DeallocGuard`** **قبل** `ptr::drop_in_place` لضمان التحرير الحتمي بترتيب التفكيك العكسي (`LIFO`)، ونُبقي **`_marker: PhantomData<T>`** لإبلاغ `dropck` بملكية `T`، ونتفادى `alloc`/`dealloc` عند `size_of::<T>() == 0` عبر **`NonNull::dangling()`** منعًا للسلوك غير المعرّف.

نُفصّل الآن بناء **`SafeSlot<T>`** واختباره تحت `Miri` في خطوتين مركّزتين. أولًا نبني حارس التحرير **`DeallocGuard<T>`** والهيكل **`SafeSlot<T>`** نفسه مع مسار النوع صفري الحجم `SafeSlot::new(())` ومسار الكومة العادي:

```rust
use std::alloc::{Layout, alloc, dealloc, handle_alloc_error};
use std::marker::PhantomData;
use std::ptr::{self, NonNull};

struct DeallocGuard<T>(NonNull<T>);

impl<T> Drop for DeallocGuard<T> {
    fn drop(&mut self) {
        if size_of::<T>() > 0 {
            let layout = Layout::from_size_align(size_of::<T>(), align_of::<T>().max(64)).unwrap();
            // SAFETY: خُصّص بنفس `Layout` وأُسقطت القيمة قبل تشغيل هذا الحارس.
            unsafe { dealloc(self.0.as_ptr().cast::<u8>(), layout) };
        }
    }
}

struct SafeSlot<T> { ptr: NonNull<T>, _marker: PhantomData<T> }

impl<T> SafeSlot<T> {
    fn new(v: T) -> Self {
        let ptr = if size_of::<T>() == 0 {
            NonNull::dangling()
        } else {
            let layout = Layout::from_size_align(size_of::<T>(), align_of::<T>().max(64)).unwrap();
            // SAFETY: `size_of::<T>() > 0` والمحاذاة 64 بايت صالحة.
            NonNull::new(unsafe { alloc(layout).cast::<T>() }).unwrap_or_else(|| handle_alloc_error(layout))
        };
        // SAFETY: `ptr` محاذٍ وصالح للكتابة لـ `T` (بما في ذلك ZST عبر `NonNull::dangling()`).
        unsafe { ptr.as_ptr().write(v) };
        Self { ptr, _marker: PhantomData }
    }
}

impl<T> Drop for SafeSlot<T> {
    fn drop(&mut self) {
        let _guard = DeallocGuard(self.ptr);
        // SAFETY: `_guard` يضمن `dealloc` حتى لو أطلق `T::drop` ذعرًا أثناء التفكيك.
        unsafe { ptr::drop_in_place(self.ptr.as_ptr()) };
    }
}

drop(SafeSlot::new(()));
drop(SafeSlot::new(42u64));
```

ثانيًا نتحقّق من صمود ترتيب التفكيك العكسي (`LIFO`) عندما يُطلق **`T::drop`** ذعرًا متعمدًا داخل `SafeSlot<T>`:

- **تثبيت حارس التحرير مسبقًا:** إنشاء `_guard` قبل `ptr::drop_in_place` يضمن تشغيل `dealloc` حتميًا حتى أثناء تفكيك الذعر (`unwinding`).
- **إثبات عدم التسريب:** يتحقق `catch_unwind` من وقوع الذعر مع عدّاد `drops.get() == 1`، بينما يتحقق `Miri` من تحرير الكتلة المخصّصة بالكامل.
- **الاتساق مع `ZST`:** تبقى القاعدة نفسها آمنة سواء كان `T` نوعًا على الكومة أو نوعًا صفري الحجم.

```rust
use std::alloc::{Layout, alloc, dealloc, handle_alloc_error};
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{self, NonNull};

struct DeallocGuard<T>(NonNull<T>);
impl<T> Drop for DeallocGuard<T> {
    fn drop(&mut self) {
        if size_of::<T>() > 0 {
            let layout = Layout::from_size_align(size_of::<T>(), align_of::<T>().max(64)).unwrap();
            // SAFETY: خُصّص بنفس `Layout` وأُسقطت القيمة قبل تشغيل هذا الحارس.
            unsafe { dealloc(self.0.as_ptr().cast::<u8>(), layout) };
        }
    }
}

struct PanicOnDrop<'a>(&'a Cell<usize>);
impl Drop for PanicOnDrop<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
        panic!("ذعر متعمد داخل Drop");
    }
}

let drops = Cell::new(0usize);
let res = catch_unwind(AssertUnwindSafe(|| {
    let layout = Layout::from_size_align(size_of::<PanicOnDrop<'_>>(), align_of::<PanicOnDrop<'_>>().max(64)).unwrap();
    // SAFETY: `size_of::<PanicOnDrop>() > 0` والمحاذاة 64 بايت صالحة.
    let ptr = NonNull::new(unsafe { alloc(layout).cast::<PanicOnDrop<'_>>() })
        .unwrap_or_else(|| handle_alloc_error(layout));
    // SAFETY: `ptr` مخصّص ومحاذٍ وصالح للكتابة؛ `_guard` يحرّر الكومة حتى عند ذعر `drop_in_place`.
    unsafe {
        ptr.as_ptr().write(PanicOnDrop(&drops));
        let _guard = DeallocGuard(ptr);
        ptr::drop_in_place(ptr.as_ptr());
    }
}));
assert!(res.is_err() && drops.get() == 1);
```

> **ملاحظة تصميمية على `SafeSlot<T>` (و`CacheLineRecord<T>` من الخطوة 1):** لا يلزم **`#[repr(transparent)]`** على غلاف تخصيص داخلي ما لم يعبر حدود FFI؛ كما تغفل هذه الأغلفة (ومثيلها `OwnedBox<T>` في [`memory.rs`](../exercises/ex-07-unsafe-ffi/src/memory.rs)) تطبيق **`Send`/`Sync`** عمدًا (فتبقى **`!Send + !Sync`** بسبب `NonNull<T>`) حتى يثبت المبرمج شروط التزامن يدويًا كما في `RawBox<T>`.

**لماذا يصمد `SafeSlot<T>` أمام Miri في كلتا الحالتين؟**

- **التحرير الحتمي عند الانهيار (`DeallocGuard`):** ينفّذ Rust دوال `Drop` للمتغيرات المحلية بترتيب عكسي (`LIFO`) سواء انتهت الدالة طبيعيًا أم عبر تفكيك الذعر؛ وبإنشاء `_guard` قبل `ptr::drop_in_place` يتحرّر التخصيص بنفس `Layout` دائمًا دون تسريب.
- **حماية الأنواع صفرية الحجم (`ZST`):** تمرير حجم `0` إلى `alloc` أو `dealloc` يسبّب سلوكًا غير معرّف فوريًا، لذا يعيد `SafeSlot::new` المؤشّر المحاذى **`NonNull::dangling()`** عند `size_of::<T>() == 0`، ويتجاوز `DeallocGuard::drop` استدعاء `dealloc` بينما يعمل `ptr::write` و `ptr::drop_in_place` بأمان.
- **سلامة `dropck` عبر `PhantomData<T>`:** يخبر الحقل `_marker: PhantomData<T>` مدقق الإسقاط أن `SafeSlot<T>` يملك `T` وسيُسقطه، فيمنع بقاء مراجع معلّقة داخل `T` وقت التفكيك؛ ويتحقق Miri من مسار `SafeSlot::new(())` ومسار تفكيك `PanicOnDrop` معًا بلا UB ولا تسريب.

### خطأ قريب (Near-Miss): استدعاء `drop_in_place` قبل `dealloc` دون حارس `DeallocGuard`

إذا كتبت `drop_in_place` ثم `dealloc` كسطرين متتابعين داخل `Drop::drop` دون حارس RAII محلي، فإن أي ذعر يطلقه `T::drop` يقطع التنفيذ فورًا قبل الوصول إلى `dealloc` ويخلّف تسريب ذاكرة مؤكدًا:

```rust
// [أداة: مثال تسريب ذاكرة عند التفكيك يكشفه Miri — لا يُستخدم في الإنتاج]
use std::alloc::{dealloc, Layout};
use std::ptr::NonNull;

struct LeakySlot<T> {
    ptr: NonNull<T>,
}

impl<T> Drop for LeakySlot<T> {
    fn drop(&mut self) {
        // ❌ إذا أطلق `T::drop` ذعرًا (`panic!`) هنا، يقفز التفكيك خارج `drop`
        // ولا يصل التنفيذ أبدًا إلى `dealloc` أدناه -> تسريب ذاكرة مؤكد!
        unsafe { self.ptr.as_ptr().drop_in_place(); }
        if std::mem::size_of::<T>() != 0 {
            unsafe { dealloc(self.ptr.as_ptr().cast::<u8>(), Layout::new::<T>()); }
        }
    }
}
```

**السبب الجذري للتسريب:**

- عندما يُطلق `drop_in_place` ذعرًا أثناء التفكيك، يتوقف تنفيذ بقية جسم `Drop::drop` فورًا وتُستدعى دوال `Drop` للمتغيرات المحلية الحيّة فقط.
- وضع `dealloc` كسطر عادي بعد `drop_in_place` يترك كتلة الكومة مخصّصة للأبد، فيكشفه Miri فورًا كتسريب ذاكرة.
- الحل الحتمي هو إنشاء حارس محلي **`DeallocGuard`** قبل `drop_in_place` كما طبّقناه في **`SafeSlot`** أعلاه، وبالنمط نفسه في **`RawBox`** داخل [`examples/level-07-unsafe-miri/src/raw_box.rs`](../examples/level-07-unsafe-miri/src/raw_box.rs).

### مخطط دورة حياة `MaybeUninit<A>` مع حارس التفكيك `StageGuard`

يوضّح المخطط التالي كيف يضمن `StageGuard` إسقاط المرحلة الأولى المهيّأة عند حدوث `panic!` في المرحلة الثانية دون تسريب أو إسقاط مزدوج:

```text
first: MaybeUninit<A>
  1) first.write(make_a())  -> [ Init(A) ]
  2) guard = StageGuard { first: &mut first }
  3) make_b() ──┬── panic! ──> StageGuard::drop() يسقط `first` عبر assume_init_drop()
                │              (لا تسريب لـ A عند التفكيك)
                └── Ok(B)  ──> mem::forget(guard)   (تعطيل الحارس)
                           ──> (first.assume_init(), B)  (إرجاع الزوج بأمان)
```

بهذا النمط لا يقع تسريب ذاكرة عند التفكيك ولا تُستدعى `Drop` مرتين على القيمة نفسها، سواء في التهيئة المرحلية على المكدس أو عند تعميم الحارس على مصفوفات أو مخازن على الكومة.

## لماذا يعمل هكذا ومتى يتوقف؟

### عقد `unsafe impl GlobalAlloc` (أربعة شروط قاتلة عند خرقها)

- **عقد `pub unsafe trait GlobalAlloc` مقابل شرط `Sync` في `#[global_allocator]`:** لا يفرض `core::alloc::GlobalAlloc` سمةً أبًا `: Sync` (يمكن تطبيق `unsafe impl GlobalAlloc` لنوع `!Sync` مثل غلاف `Cell<usize>`)، وإنما يفرض Rust شرط **`Sync`** عند تسجيل المخصّص في عنصر **`static`** بسمة `#[global_allocator]` لأنه يُشارَك بين جميع الخيوط دون قفل خارجي (باستخدام ذرّيات أو مزامنة محصّنة ضد إعادة الدخول).
- **منع التفريغ (`No Unwinding`) وقاعدة `Layout`:** لا يجوز لأي دالة في `GlobalAlloc` أن تُفرّغ `panic!` خارجها (إجهاض/UB)، وتمرير `Layout` بحجم `0` إلى `alloc` هو **UB**، كما أن تمرير `Layout` مختلف إلى `dealloc` هو **UB**.
- **تدهور الدوال الافتراضية (`alloc_zeroed` و `realloc`):** يوفّر `GlobalAlloc` تنفيذًا افتراضيًا لكلٍ من `alloc_zeroed` (يستدعي `alloc` ثم يصفر البايتات يدويًا بدل صفحات الصفر من نظام التشغيل/`calloc`) و`realloc` (يستدعي `alloc` ثم `copy_nonoverlapping` ثم `dealloc` بدل التوسيع في المكان/`mremap`). عند تغليف `System` (مثل `CountingAllocator`)، أعد تطبيق `alloc_zeroed` و`realloc` بالتفويض المباشر إلى `System` لتجنب التدهور الصامت في الأداء ودقة العدّادات.
- **مخاطر إعادة الدخول في التخصيص والأقفال (`Allocation & Lock Re-entrancy`):** ليس `println!` وحده الممنوع داخل `alloc`/`dealloc` — بل **أي** عملية قد تخصّص ذاكرة (`Vec`، `String`، `Box`، `format!`، `eprintln!`، تهيئة `backtrace`، أو تنسيق `tracing`) أو تستحوذ على قفل غير قابل لإعادة الدخول يحمله الخيط نفسه أثناء التخصيص ستؤدي فورًا إلى استدعاء لا نهائي (Stack Overflow) أو جمود (Deadlock)!
- **معالجة فشل التخصيص (`handle_alloc_error`):** عند فشل التخصيص في مخصّص مخصّص أو غلاف مثل `RawBox`، استدعِ **`std::alloc::handle_alloc_error(layout)`** بدل `unwrap()` أو `panic!` لأن تفريغ الذعر وتنسيق رسالته قد يعيدان الدخول إلى `alloc`.

### حدود Miri (ما لا يغطيه)

- **لا ينفّذ دوال C الخارجية (`extern "C"`) ولا التجميع المضمّن (`asm!`):** اعزل حدود FFI و`asm!` في طبقة رقيقة واختبر المنطق الخام تحت Miri (واستخدم معقّمات LLVM في [7.5](05-sanitizers-tracing-and-core-dumps.md) لحدود C).
- **محاكاة استكشافية لمسار واحد في التزامن مقابل `Loom`:** ينفّذ Miri مسارًا واحدًا في كل تشغيل ويستخدم محاكاة استكشافية لترتيب الذاكرة الضعيف (`weak-memory emulation`) مع `-Zmiri-preemption-rate`، لكنه **لا يفحص جميع تداخلات الخيوط الممكنة**؛ للتحقق الشامل من تداخلات التزامن الذرّي (`Relaxed`/`Acquire`/`Release`) استخدم أداة فحص النماذج **`loom`** بجانب Miri.

## خطأ شائع

> **الخطأ:** استخدام `std::mem::zeroed::<&T>()` أو `uninitialized()` (المهجورة) لتهيئة هيكل يحوي مراجع أو `NonNull`.
> **التصحيح:** `0` ليس قيمة صالحة للمراجع `&T` فيقع **UB فوريًا** بمجرد إنشاء القيمة؛ استخدم **`MaybeUninit<T>`** دائمًا.

## توقّع النتيجة

لماذا نستخدم `ptr.write(String::from("hi"))` بدل `*ptr = String::from("hi")` على ذاكرة مخصصة بـ `alloc`؟

```rust
use std::alloc::{alloc, dealloc, Layout};

let layout = Layout::new::<String>();
// SAFETY: `layout` غير صفري لـ `String`؛ نتحقق من `!ptr.is_null()` قبل `write`، ونستدعي `drop_in_place` قبل `dealloc` بنفس `layout`.
unsafe {
    let ptr = alloc(layout) as *mut String;
    assert!(!ptr.is_null(), "فشل تخصيص الذاكرة");
    ptr.write(String::from("hi"));
    println!("{}", &*ptr);
    ptr.drop_in_place(); // تحرير String الداخلي قبل تحرير الـ Heap
    dealloc(ptr as *mut u8, layout);
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`hi`** دون أي تسريب أو UB!
لو كتبنا `*ptr = String::from("hi")` لحاولت Rust استدعاء `Drop` على البايتات العشوائية الموجودة في `*ptr` كأنها `String` قديم، مما يؤدي لتحرير مؤشر عشوائي وانهيار فوري! ولاحظ استدعاء `ptr.drop_in_place()` قبل `dealloc` لمنع تسريب ذاكرة الـ `String` الداخلية.

</details>

## تحدي

اكتب دالة `make_zero_to_n()` تبني مصفوفة `[usize; 5]` قيمها `[0, 1, 2, 3, 4]` باستخدام `[const { MaybeUninit::uninit() }; 5]` و `slot.write(i)` ثم `assume_init()`، وتحقّق من النتيجة بـ `assert_eq!`.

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

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `init_array` و`try_init_array_panic_safe` (تنظيف `Drop` الجزئي لـ `MaybeUninit<T>` عند `panic!`) و`OwnedBox<T>` (`NonNull<T>` + `PhantomData<T>`) في [`ex-07-unsafe-ffi/src/memory.rs`](../exercises/ex-07-unsafe-ffi/src/memory.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` و`cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

- استخدم `MaybeUninit<T>` و `ptr::write` لتهيئة الذاكرة غير المهيأة، و `ptr::drop_in_place` قبل `dealloc` للأنواع التي تطبّق `Drop`.
- لا تستدعِ `alloc` بحجم `0` وطابِق `Layout` تمامًا بين `alloc` و `dealloc`.
- اجعل **`cargo +nightly miri test`** بوابة إجبارية في CI لأي مشروع يحتوي على `unsafe`.

**المصادر:** [The Rustonomicon (Unchecked Uninit)](https://doc.rust-lang.org/nomicon/)، [Miri Docs](https://github.com/rust-lang/miri)، [The Rust Reference (GlobalAlloc)](https://doc.rust-lang.org/reference/) | **السابق:** [7.3 التكامل مع C و ABI](03-c-ffi-and-abi.md) | **التالي:** [7.5 المعقّمات (`ASan`/`TSan`/`MSan`)، التتبع المهيكَل (`tracing`)، وتفريغ النواة](05-sanitizers-tracing-and-core-dumps.md) | **الدليل:** [دليل المستوى](./README.md)
