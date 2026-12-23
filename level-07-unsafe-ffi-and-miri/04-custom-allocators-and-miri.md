# 7.4 المخصصات المخصصة (`GlobalAlloc`, `MaybeUninit`) والتحقق بـ Miri

تسمح Rust باستبدال مخصّص الذاكرة عبر **`GlobalAlloc`** وتهيئة الذاكرة غير المهيأة بأمان عبر **`MaybeUninit<T>`** دون قراءة بايتات عشوائية، وتوفّر أداة **Miri** (مفسّر Rust الوسيط) لاكتشاف السلوك غير المعرّف (UB) وانتهاكات الترادف وتسريب الذاكرة آليًا.

**خريطة الدرس:** نبدأ بمثال `GlobalAlloc` و`MaybeUninit<T>`، ثم نقارن `ptr::write` بـ `*ptr = v` ودور **Miri**، ونشرح استعادة `Send`/`Sync` على `NonNull<T>`، ونختم بحارس التهيئة `InitGuard` وفحص الإسقاط (`dropck`).

## مثال عملي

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
    unsafe {
        ptr.write(0x1337);          // write وليس `*ptr = ...` لتفادي drop لقيمة غير مهيأة!
        let val = ptr.read();
        dealloc(ptr as *mut u8, layout); // تحرير بنفس الـ Layout بالضبط
        val
    }
}

fn main() {
    println!("squares={:?}, manual={:#X}", init_squares(), manual_alloc_demo());
}
```

### خطأ قريب (Near-Miss)

```rust
use std::mem::MaybeUninit;

// ❌ محاولة قراءة MaybeUninit مباشرة كـ u32 بدون استدعاء assume_init داخل unsafe
fn main() {
    let x: MaybeUninit<u32> = MaybeUninit::uninit();
    let y: u32 = x; // خطأ ترجمة E0308: متوقع u32 ووُجد MaybeUninit<u32>
    println!("{y}");
}
```

**لماذا يفشل؟** `MaybeUninit<T>` يغلّف القيمة لحمايتك من قراءة ذاكرة غير مهيأة (وهو **UB فوري** حتى لـ `u8` أو `bool`) ويمنع تشغيل `Drop` تلقائيًا على ذاكرة غير مهيأة.

## مقارنة: `ptr::write` مقابل `*ptr = v` ودور Miri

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

- **تطبيق عملي جاهز في المستودع:** جرّب مخصّص `GlobalAlloc` الكامل في [`counting_allocator.rs`](../examples/level-07-unsafe-miri/examples/counting_allocator.rs) واختبارات `MaybeUninit`/`RawBox`/`MiniCell`/`TaggedPtr` ومساعدات سلامة FFI تحت Miri في [`level-07-unsafe-miri`](../examples/level-07-unsafe-miri/src/lib.rs):
  ```bash
  cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example counting_allocator
  cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --lib
  MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri
  MIRIFLAGS="-Zmiri-preemption-rate=0.5" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri
  ```

## استعادة `Send` و `Sync` يدويًا على أغلفة `NonNull<T>` المالكة (مثل `RawBox<T>`)

غطّينا في [7.1 المؤشرات الخام وثوابت السلامة](01-raw-pointers-and-soundness.md) المبادئ الأولى لكلٍّ من **`NonNull<T>`** (ثابت عدم الفراغ، تحسين النيش **NPO**، التغاير المشترك، `NonNull::dangling()` للأنواع `ZST`، وكونه `!Send + !Sync` افتراضيًا) و **`MaybeUninit<T>`**.

عند بناء مخصّص أو غلاف مالك على الكومة مثل **`RawBox<T>`** في [`src/lib.rs`](../examples/level-07-unsafe-miri/src/lib.rs)، تبقى مسؤولية إثبات التزامن يدويًا عبر `// SAFETY:` على عاتقك:

- **`unsafe impl<T: Send> Send for RawBox<T> {}`** — سليم فقط لأن `RawBox<T>` يملك `T` **ملكية حصرية فريدة** (بلا ترادف مخفي)، و`Drop` يحرّر الكومة عبر المخصّص العام الآمن للخيوط، و`T: Send` يضمن سلامة نقل `T` وإسقاطه على خيط آخر.
- **`unsafe impl<T: Sync> Sync for RawBox<T> {}`** — سليم فقط لأن `&RawBox<T>` لا يمنح إلا `&T` عبر `Deref` دون تعديل داخلي غير متزامن، فـ `T: Sync` يضمن أمان القراءة المشتركة.
- **فخ قريب:** كتابة `unsafe impl<T> Send for RawBox<T>` دون قيد `T: Send` تسمح بنقل `RawBox<Rc<u32>>` بين الخيوط وتسبّب سباق بيانات (**UB**) على عدّاد المراجع غير الذرّي!

## التهيئة الآمنة ضد الانهيار (`InitGuard`) وفحص الإسقاط (`PhantomData<T>` و `dropck`)

هناك عقدان حرجان لا يفرضهما المترجم تلقائيًا عند بناء هياكل منخفضة المستوى حول `MaybeUninit<T>` و`NonNull<T>`:

1. **تنظيف `MaybeUninit<T>` الجزئي عند `panic!` (`InitGuard` + `assume_init_drop` + `mem::forget`):** لأن `MaybeUninit<T>` لا يُسقط محتواه تلقائيًا، فإن أي `panic!` أثناء تهيئة العنصر `k` من `[MaybeUninit<T>; N]` يسرّب العناصر `0..k` المهيأة مسبقًا. الحل هو حارس `Drop` محلي (`InitGuard`) يتتبع `initialized` ويستدعي **`assume_init_drop()`** على `0..self.initialized` فقط عند الانهيار، ثم نُعطّله بـ **`std::mem::forget(guard)`** فور اكتمال جميع العناصر `N` قبل استدعاء `assume_init()`.
2. **إبلاغ مدقق الإسقاط (`dropck`) بالملكية عبر `PhantomData<T>` على أغلفة `NonNull<T>`:** المؤشر الخام `NonNull<T>` لا يخبر **`dropck`** أن الهيكل (مثل `OwnedBox<T>`) **يملك `T`** وسيُشغّل `Drop::drop` عليه عند التحرير؛ دون `_marker: PhantomData<T>` قد يسمح المترجم لقيمة داخل `T` بحمل مرجع ينتهي عمره قبل تشغيل `Drop` (ثغرة Use-After-Free عند الإسقاط). لاحظ الفرق: **`PhantomData<T>`** يعلن الملكية لـ `dropck` (مع بقاء التغاير مشتركًا)، بينما **`PhantomData<*mut T>`** يفرض عدم التغاير (`Invariant`) دون إعلان ملكية `dropck`.

```rust
use std::cell::Cell;
use std::marker::PhantomData;
use std::mem::{self, MaybeUninit};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr::NonNull;

// 1) حارس Drop لتنظيف الخانات المهيأة جزئيًا فقط عند حدوث panic
struct InitGuard<'a, T, const N: usize> {
    buf: &'a mut [MaybeUninit<T>; N],
    initialized: usize,
}

impl<T, const N: usize> Drop for InitGuard<'_, T, N> {
    fn drop(&mut self) {
        for slot in &mut self.buf[..self.initialized] {
            // SAFETY: الخانات `0..self.initialized` كُتبت فيها قيم `T` صالحة قبل الانهيار.
            unsafe { slot.assume_init_drop(); }
        }
    }
}

fn try_init_array<T, const N: usize>(mut init: impl FnMut(usize) -> T) -> [T; N] {
    let mut buf: [MaybeUninit<T>; N] = [const { MaybeUninit::uninit() }; N];
    let mut guard = InitGuard { buf: &mut buf, initialized: 0 };
    for i in 0..N {
        guard.buf[i].write(init(i));
        guard.initialized += 1;
    }
    mem::forget(guard); // نجاح كامل: عطّل الحارس حتى لا يسقط العناصر المهيأة
    // SAFETY: جميع الخانات الـ `N` مهيأة بالكامل بعد انتهاء الحلقة دون panic.
    buf.map(|slot| unsafe { slot.assume_init() })
}

// 2) غلاف مالك حول NonNull<T> مع PhantomData<T> لإبلاغ dropck بالملكية
struct OwnedBox<T> {
    ptr: NonNull<T>,
    _marker: PhantomData<T>,
}

impl<T> OwnedBox<T> {
    fn new(value: T) -> Self {
        // SAFETY: `Box::into_raw` يعيد دائمًا مؤشرًا غير صفري ومحاذًى.
        let ptr = unsafe { NonNull::new_unchecked(Box::into_raw(Box::new(value))) };
        Self { ptr, _marker: PhantomData }
    }
    fn get(&self) -> &T {
        // SAFETY: `self.ptr` مملوك حصريًا وصالح طوال عمر `&self`.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T> Drop for OwnedBox<T> {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` أُنشئ عبر `Box::into_raw` ويُحرّر هنا مرة واحدة فقط.
        unsafe { drop(Box::from_raw(self.ptr.as_ptr())); }
    }
}

struct DropCount<'a>(&'a Cell<usize>);
impl Drop for DropCount<'_> {
    fn drop(&mut self) { self.0.set(self.0.get() + 1); }
}

fn main() {
    let drops = Cell::new(0usize);
    let res = catch_unwind(AssertUnwindSafe(|| {
        let _arr: [DropCount<'_>; 4] = try_init_array(|i| {
            assert!(i != 2, "فشل متعمد عند العنصر 2");
            DropCount(&drops)
        });
    }));
    assert!(res.is_err());
    assert_eq!(drops.get(), 2); // نُظّف العنصران 0 و 1 فقط دون تسريب أو إسقاط غير مهيأ

    let boxed = OwnedBox::new(42u32);
    assert_eq!(*boxed.get(), 42);
    println!("partial_drops={}, boxed={}", drops.get(), boxed.get());
}
```

> **ملاحظة تصميمية على `OwnedBox<T>`:** لا يلزم وضع **`#[repr(transparent)]`** على `OwnedBox<T>` ما لم يعبر حدود FFI؛ كما أن `OwnedBox<T>` في المختبر [`memory.rs`](../exercises/ex-07-unsafe-ffi/src/memory.rs) يغفل تطبيق **`Send`/`Sync`** عمدًا (فيبقى **`!Send + !Sync`** تلقائيًا بسبب `NonNull<T>`) حتى يثبت المبرمج شروط التزامن ويطبّقهما يدويًا كما في `RawBox<T>`.

### مخطط دورة حياة `MaybeUninit<T>` مع حارس التفكيك `InitGuard`

يوضّح المخطط التالي كيف يضمن `InitGuard` إسقاط البادئة المهيّأة فقط عند حدوث `panic!` في منتصف التهيئة دون لمس الخانات غير المهيّأة:

```text
buf: [ MaybeUninit<T>; 4 ]   (guard.initialized = 0)
  i = 0 -> write(T0) -> initialized = 1  [ Init | Uninit | Uninit | Uninit ]
  i = 1 -> write(T1) -> initialized = 2  [ Init | Init   | Uninit | Uninit ]
  i = 2 -> init(2) ──┬── panic! ──> InitGuard::drop() يسقط [0..2] فقط عبر assume_init_drop()
                     │              (لا تسريب لـ 0..2 ولا UB على 2..4)
                     └── Ok(T2), Ok(T3) -> initialized = 4
                                        -> mem::forget(guard)  (تعطيل الحارس)
                                        -> assume_init()       (إرجاع [T; 4])
```

بهذا النمط لا يقع تسريب ذاكرة عند التفكيك ولا تُستدعى `Drop` على أي خانة غير مهيّأة، سواء في التخصيص المكدسي أو على الكومة.

## لماذا يعمل هكذا ومتى يتوقف؟

- **تفكيك عقد `unsafe impl GlobalAlloc` (أربعة شروط قاتلة عند خرقها):**
  - **عقد `pub unsafe trait GlobalAlloc` مقابل شرط `Sync` في `#[global_allocator]`:** لا يفرض `core::alloc::GlobalAlloc` سمةً أبًا `: Sync` (يمكن تطبيق `unsafe impl GlobalAlloc` لنوع `!Sync` مثل غلاف `Cell<usize>`)، وإنما يفرض Rust شرط **`Sync`** عند تسجيل المخصّص في عنصر **`static`** بسمة `#[global_allocator]` لأنه يُشارَك بين جميع الخيوط دون قفل خارجي (باستخدام ذرّيات أو مزامنة محصّنة ضد إعادة الدخول).
  - **منع التفريغ (`No Unwinding`) وقاعدة `Layout`:** لا يجوز لأي دالة في `GlobalAlloc` أن تُفرّغ `panic!` خارجها (إجهاض/UB)، وتمرير `Layout` بحجم `0` إلى `alloc` هو **UB**، كما أن تمرير `Layout` مختلف إلى `dealloc` هو **UB**.
  - **تدهور الدوال الافتراضية (`alloc_zeroed` و `realloc`):** يوفّر `GlobalAlloc` تنفيذًا افتراضيًا لكلٍ من `alloc_zeroed` (يستدعي `alloc` ثم يصفر البايتات يدويًا بدل صفحات الصفر من نظام التشغيل/`calloc`) و`realloc` (يستدعي `alloc` ثم `copy_nonoverlapping` ثم `dealloc` بدل التوسيع في المكان/`mremap`). عند تغليف `System` (مثل `CountingAllocator`)، أعد تطبيق `alloc_zeroed` و`realloc` بالتفويض المباشر إلى `System` لتجنب التدهور الصامت في الأداء ودقة العدّادات.
  - **مخاطر إعادة الدخول في التخصيص والأقفال (`Allocation & Lock Re-entrancy`):** ليس `println!` وحده الممنوع داخل `alloc`/`dealloc` — بل **أي** عملية قد تخصّص ذاكرة (`Vec`، `String`، `Box`، `format!`، `eprintln!`، تهيئة `backtrace`، أو تنسيق `tracing`) أو تستحوذ على قفل غير قابل لإعادة الدخول يحمله الخيط نفسه أثناء التخصيص ستؤدي فورًا إلى استدعاء لا نهائي (Stack Overflow) أو جمود (Deadlock)!
  - **معالجة فشل التخصيص (`handle_alloc_error`):** عند فشل التخصيص في مخصّص مخصّص أو غلاف مثل `RawBox`، استدعِ **`std::alloc::handle_alloc_error(layout)`** بدل `unwrap()` أو `panic!` لأن تفريغ الذعر وتنسيق رسالته قد يعيدان الدخول إلى `alloc`.
- **حدود Miri (ما لا يغطيه):**
  - **لا ينفّذ دوال C الخارجية (`extern "C"`) ولا التجميع المضمّن (`asm!`):** اعزل حدود FFI و`asm!` في طبقة رقيقة واختبر المنطق الخام تحت Miri (واستخدم معقّمات LLVM في [7.5](05-sanitizers-tracing-and-core-dumps.md) لحدود C).
  - **محاكاة استكشافية لمسار واحد في التزامن مقابل `Loom`:** ينفّذ Miri مسارًا واحدًا في كل تشغيل ويستخدم محاكاة استكشافية لترتيب الذاكرة الضعيف (`weak-memory emulation`) مع `-Zmiri-preemption-rate`، لكنه **لا يفحص جميع تداخلات الخيوط الممكنة**؛ للتحقق الشامل من تداخلات التزامن الذرّي (`Relaxed`/`Acquire`/`Release`) استخدم أداة فحص النماذج **`loom`** بجانب Miri.

## خطأ شائع

> **الخطأ:** استخدام `std::mem::zeroed::<&T>()` أو `uninitialized()` (المهجورة) لتهيئة هيكل يحوي مراجع أو `NonNull`.
> **التصحيح:** `0` ليس قيمة صالحة للمراجع `&T` فيقع **UB فوريًا** بمجرد إنشاء القيمة؛ استخدم **`MaybeUninit<T>`** دائمًا.

## توقّع النتيجة

لماذا نستخدم `ptr.write(String::from("hi"))` بدل `*ptr = String::from("hi")` على ذاكرة مخصصة بـ `alloc`؟

```rust
use std::alloc::{alloc, dealloc, Layout};

fn main() {
    let layout = Layout::new::<String>();
    unsafe {
        let ptr = alloc(layout) as *mut String;
        assert!(!ptr.is_null(), "فشل تخصيص الذاكرة");
        ptr.write(String::from("hi"));
        println!("{}", &*ptr);
        ptr.drop_in_place(); // تحرير String الداخلي قبل تحرير الـ Heap
        dealloc(ptr as *mut u8, layout);
    }
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`hi`** دون أي تسريب أو UB!
لو كتبنا `*ptr = String::from("hi")` لحاولت Rust استدعاء `Drop` على البايتات العشوائية الموجودة في `*ptr` كأنها `String` قديم، مما يؤدي لتحرير مؤشر عشوائي وانهيار فوري! ولاحظ استدعاء `ptr.drop_in_place()` قبل `dealloc` لمنع تسريب ذاكرة الـ `String` الداخلية.

</details>

## تحدي

اكتب دالة `make_zero_to_n()` تبني مصفوفة `[usize; 5]` قيمها `[0, 1, 2, 3, 4]` باستخدام `[const { MaybeUninit::uninit() }; 5]` و `slot.write(i)` ثم `assume_init()`، وتحقّق من النتيجة في `main`.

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

fn main() {
    assert_eq!(make_zero_to_n(), [0, 1, 2, 3, 4]);
    println!("{:?}", make_zero_to_n());
}
```

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `init_array` و`try_init_array_panic_safe` (تنظيف `Drop` الجزئي لـ `MaybeUninit<T>` عند `panic!`) و`OwnedBox<T>` (`NonNull<T>` + `PhantomData<T>`) في [`ex-07-unsafe-ffi/src/memory.rs`](../exercises/ex-07-unsafe-ffi/src/memory.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` و`cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

- استخدم `MaybeUninit<T>` و `ptr::write` لتهيئة الذاكرة غير المهيأة، و `ptr::drop_in_place` قبل `dealloc` للأنواع التي تطبّق `Drop`.
- لا تستدعِ `alloc` بحجم `0` وطابِق `Layout` تمامًا بين `alloc` و `dealloc`.
- اجعل **`cargo +nightly miri test`** بوابة إجبارية في CI لأي مشروع يحتوي على `unsafe`.

**المصادر:** [The Rustonomicon (Unchecked Uninit)](https://doc.rust-lang.org/nomicon/)، [Miri Docs](https://github.com/rust-lang/miri)، [The Rust Reference (GlobalAlloc)](https://doc.rust-lang.org/reference/) | **السابق:** [7.3 التكامل مع C و ABI](03-c-ffi-and-abi.md) | **التالي:** [7.5 المعقّمات (`ASan`/`TSan`/`MSan`)، التتبع المهيكَل (`tracing`)، وتفريغ النواة](05-sanitizers-tracing-and-core-dumps.md) | **الدليل:** [دليل المستوى](./README.md)
