# 7.4 المخصصات المخصصة (`GlobalAlloc`, `MaybeUninit`) والتحقق بـ Miri

تسمح Rust باستبدال مخصّص الذاكرة عبر **`GlobalAlloc`** وتهيئة الذاكرة غير المهيأة بأمان عبر **`MaybeUninit<T>`** دون قراءة بايتات عشوائية، وتوفّر أداة **Miri** (مفسّر Rust الوسيط) لاكتشاف السلوك غير المعرّف (UB) وانتهاكات الترادف وتسريب الذاكرة آليًا.

## مثال عملي

```rust
use std::alloc::{alloc, dealloc, Layout};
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
    assert!(!ptr.is_null(), "فشل التخصيص");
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
  | **`-Zmiri-tree-borrows`** | يبدّل نموذج الترادف من Stacked Borrows إلى **Tree Borrows** | التحقق من توافق كود `unsafe` مع النموذج الأحدث المعتمد في CI |
  | **`-Zmiri-strict-provenance`** | يمنع تحويل الأعداد الصحيحة إلى مؤشرات (`as *const T` و`with_exposed_provenance`) | فرض واجهات **Strict Provenance** (`addr`/`with_addr`/`map_addr`) في كل المؤشرات الموسومة |
  | **`-Zmiri-preemption-rate=<0.0..=1.0>`** | يزيد وتيرة تبديل الخيوط العشوائي أثناء التنفيذ (مثل `0.5`) | كشف سباقات البيانات وأخطاء ترتيب الذاكرة الذرّية في كود التزامن `unsafe` |

- **تطبيق عملي جاهز في المستودع:** جرّب مخصّص `GlobalAlloc` الكامل في [`counting_allocator.rs`](../examples/level-07-unsafe-miri/examples/counting_allocator.rs) واختبارات `MaybeUninit`/`RawBox`/`MiniCell`/`TaggedPtr` ومساعدات سلامة FFI تحت Miri في [`level-07-unsafe-miri`](../examples/level-07-unsafe-miri/src/lib.rs):
  ```bash
  cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example counting_allocator
  cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --lib
  MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri
  MIRIFLAGS="-Zmiri-preemption-rate=0.5" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri
  ```

## تفكيك `NonNull<T>`: لماذا نفضّله على `*mut T` في الهياكل المالكة؟

`NonNull<T>` هو غلاف صفري التكلفة حول `*const T` يفرض ثباتًا واحدًا صارمًا: **المؤشر غير صفري أبدًا (`non-null`)**، مما يجعله اللبنة القياسية لبناء `Box<T>` و`Vec<T>` و`RawBox<T>` في [`src/lib.rs`](../examples/level-07-unsafe-miri/src/lib.rs):

| الخاصية | سلوك `NonNull<T>` | الأثر العملي والفخ القريب |
| --- | --- | --- |
| **تحسين المؤشر الصفري (Niche Optimization)** | قيمة `0` محظورة، فيستغلها المترجم لتمثيل `None`. | `size_of::<Option<NonNull<T>>>() == size_of::<*mut T>()` بصفر بايت إضافي. |
| **التغاير المشترك (`Covariant` على `T`)** | بخلاف `*mut T` غير المتغاير (`Invariant`)، يتقلّص عمر `NonNull<&'static str>` تلقائيًا إلى `NonNull<&'a str>`. | مفيد للهياكل المالكة مثل `Box<T>`؛ لكن إن سمح نوعك بالكتابة في مرجع داخلي فالتغاير يخرق السلامة ما لم تقيّده بـ `PhantomData<*mut T>`. |
| **علامتا `!Send` و `!Sync` افتراضيًا** | مجرد مؤشر خام لا يثبت للمترجم ملكية حصرية أو تزامنًا آمنًا. | أي هيكل يحوي `NonNull<T>` (مثل `RawBox<T>`) يبقى `!Send` و`!Sync` حتى تثبت سلامته يدويًا. |
| **`NonNull::dangling()` للأنواع `ZST`** | يعيد مؤشرًا غير صفري ومحاذًى لـ `align_of::<T>()` دون استدعاء `alloc`. | يمنع **UB** تمرير `Layout` بحجم `0` إلى `alloc`؛ **فخ قريب:** استدعاء `dealloc` على `NonNull::dangling()` يُحدث UB فوريًا. |

- **استعادة `Send` و`Sync` يدويًا وشروط إثباتهما (`// SAFETY:`):**
  - **`unsafe impl<T: Send> Send for RawBox<T> {}`** — سليم فقط لأن `RawBox<T>` يملك `T` **ملكية حصرية فريدة** (بلا ترادف مخفي)، و`Drop` يحرّر الكومة عبر المخصّص العام الآمن للخيوط، و`T: Send` يضمن سلامة نقل `T` وإسقاطه على خيط آخر.
  - **`unsafe impl<T: Sync> Sync for RawBox<T> {}`** — سليم فقط لأن `&RawBox<T>` لا يمنح إلا `&T` عبر `Deref` دون تعديل داخلي غير متزامن، فـ `T: Sync` يضمن أمان القراءة المشتركة.
  - **فخ قريب:** كتابة `unsafe impl<T> Send for RawBox<T>` دون قيد `T: Send` تسمح بنقل `RawBox<Rc<u32>>` بين الخيوط وتسبّب سباق بيانات (**UB**) على عدّاد المراجع غير الذرّي!

## لماذا يعمل هكذا ومتى يتوقف؟

- **عقد `GlobalAlloc` الصارم:** تمرير `Layout` بحجم `0` إلى `alloc` هو **UB**؛ كما أن استدعاء `dealloc` بـ `Layout` مختلف عن الذي استُخدم في `alloc` هو **UB**؛ ولا يجوز لـ `GlobalAlloc::alloc` استدعاء `println!` (لأنه قد يخصّص ذاكرة فيدخل في استدعاء لا نهائي!).
- **حدود Miri:** Miri ممتاز لكل كود Rust + `unsafe`، لكنه **لا ينفّذ دوال C الخارجية (`extern "C"`)**؛ لذا اعزل كود FFI في طبقة رقيقة واختبر المنطق الخام بـ Miri.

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

> **مختبر بداية عملي (`Starter Lab`):** طبّق `init_array` و `try_init_array_panic_safe` (تنظيف `Drop` الجزئي لـ `MaybeUninit<T>` عند `panic!`) و `OwnedBox<T>` (`NonNull<T>` + `PhantomData<T>`) من اختبارات فاشلة بصفر تبعيات في [`ex-07-unsafe-ffi/src/memory.rs`](../exercises/ex-07-unsafe-ffi/src/memory.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` و `cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

- استخدم `MaybeUninit<T>` و `ptr::write` لتهيئة الذاكرة غير المهيأة، و `ptr::drop_in_place` قبل `dealloc` للأنواع التي تطبّق `Drop`.
- لا تستدعِ `alloc` بحجم `0` وطابِق `Layout` تمامًا بين `alloc` و `dealloc`.
- اجعل **`cargo +nightly miri test`** بوابة إجبارية في CI لأي مشروع يحتوي على `unsafe`.

**المصادر:** The Rustonomicon (Unchecked Uninit)، Miri Docs، The Rust Reference (GlobalAlloc) | **السابق:** [7.3 التكامل مع C و ABI](03-c-ffi-and-abi.md) | **التالي:** [7.5 المعقّمات (`ASan`/`TSan`/`MSan`)، التتبع المهيكَل (`tracing`)، وتفريغ النواة](05-sanitizers-tracing-and-core-dumps.md)
